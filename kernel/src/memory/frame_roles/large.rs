//! The large run of an on-demand backing (DW2 large-memory plan §18.1
//! decisions 3 and 5, §18.2).
//!
//! Under an on-demand root an entry is one page at its place, or the
//! *large run*: [`LARGE_PAGES`] pages at a place that is a multiple of
//! [`LARGE_PAGES`], physically aligned to its size, one `ObjectPage` role
//! slot. Its place is its leaf's first page, and every entry of that leaf
//! names it, so a leaf holds one large run and nothing else, or no large
//! run at all (I3). It is charged its 512 pages and its nodes.
//!
//! A large run is made whole by [`FrameRoleManager::commit_large`] and
//! freed whole by a decommit covering it or by a release step. A decommit
//! of part of it splits it first ([`FrameRoleManager::split_large`]): its
//! record narrows to its first page, 511 single-page slots are occupied
//! and the entries rewritten. That takes no frame; it needs 511 free role
//! slots, checked first, and without them the run is skipped, whole and
//! still committed, and counted ([`LargeCounts`]).

use super::index::{INDEX_MAX_COMMIT_FRAMES, IndexStep, Taken, entry_span, node_place};
use super::*;

/// Pages of a large run: one leaf's entries, 2 MiB.
pub(crate) const LARGE_PAGES: u64 = 512;
/// The buddy order of a large run.
pub(crate) const LARGE_ORDER: u32 = 9;
/// Bytes of a large run, its physical alignment.
const LARGE_BYTES: u64 = LARGE_PAGES * BASE_PAGE_SIZE;
const _: () = assert!(LARGE_PAGES == INDEX_FANOUT);
const _: () = assert!(1_u64 << LARGE_ORDER == LARGE_PAGES);

/// How an index entry's frames must be placed at the object page asked
/// for (replacing a `run: bool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EntryRule {
    /// One page at exactly the place: a node, or an on-demand page where a
    /// large run cannot be (a leaf already known to hold single pages).
    Page,
    /// A run of an eager root, starting at or below the place and holding
    /// it (DW2 §12.10 part 2 item 2).
    EagerRun,
    /// An on-demand entry: one page at exactly the place, or the large run
    /// holding it.
    PageOrLarge,
}

impl EntryRule {
    /// The rule of a level-0 entry under an eager (`eager`) or on-demand
    /// root.
    pub(super) const fn leaf(eager: bool) -> Self {
        if eager {
            Self::EagerRun
        } else {
            Self::PageOrLarge
        }
    }

    /// The rule of an entry at `level` of an index being freed whole,
    /// eager (`runs`) or on demand.
    pub(super) const fn freed(level: u8, runs: bool) -> Self {
        if level != 0 {
            Self::Page
        } else {
            Self::leaf(runs)
        }
    }

    /// Whether frames `range` whose link place is `first` are placed as
    /// this rule requires at object page `place`.
    #[inline]
    pub(super) fn places(self, first: u64, range: PageRange, place: u64) -> bool {
        let pages = range.page_count();
        let page = first == place && pages == 1;
        let holds = place
            .checked_sub(first)
            .is_some_and(|offset| offset < pages);
        match self {
            Self::Page => page,
            Self::EagerRun => holds,
            Self::PageOrLarge => {
                page || (pages == LARGE_PAGES
                    && first.is_multiple_of(LARGE_PAGES)
                    && range.start.is_multiple_of(LARGE_BYTES)
                    && holds)
            }
        }
    }
}

/// An index count (DW2 §18.2): role slots, and the frames they hold. A
/// large run is one slot and [`LARGE_PAGES`] frames; every other entry
/// counted is one of each.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct IndexCount {
    pub(super) slots: u64,
    pub(super) frames: u64,
}

impl core::ops::AddAssign for IndexCount {
    fn add_assign(&mut self, other: Self) {
        self.slots += other.slots;
        self.frames += other.frames;
    }
}

/// What decommits did to large runs since the manager was made (DW2 §18.1
/// decision 5; the report's `split=` and `split-skipped=`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LargeCounts {
    /// Runs split into single pages.
    pub(crate) split: u64,
    /// Runs a split skipped for want of free role slots: left whole and
    /// committed.
    pub(crate) split_skipped: u64,
}

impl LargeCounts {
    pub(super) const ZERO: Self = Self {
        split: 0,
        split_skipped: 0,
    };
}

/// The frames a walk found: their identity, their run and its place.
type Found = (FrameRoleIdentity, PageRange, u64);

impl<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>
{
    /// What decommits have done to large runs so far.
    #[cfg_attr(
        not(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "the live release step, which reports it, is its only caller outside tests"
        )
    )]
    pub(crate) const fn large_counts(&self) -> LargeCounts {
        self.large
    }

    /// Whether a large run's block is free now: a buddy block of at least
    /// [`LARGE_ORDER`]. Always `false` before the buddy allocator has
    /// taken over.
    #[cfg_attr(
        not(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "the live large serve is its only caller outside tests"
        )
    )]
    pub(crate) fn has_large_block(&self) -> bool {
        self.allocator.has_free_order(LARGE_ORDER)
    }

    /// The walk to the large slot at `first_page` of the on-demand root
    /// `head`: its deepest step and the frames found at `first_page`, if
    /// any. The slot must be aligned and lie wholly in the object.
    fn large_slot(
        &self,
        head: FrameRoleIdentity,
        first_page: u64,
    ) -> Result<(IndexStep, Option<Found>), FrameRoleError> {
        let (_, root) = self.index_root(head, RootUse::OnDemand)?;
        let fits = first_page.is_multiple_of(LARGE_PAGES)
            && first_page
                .checked_add(LARGE_PAGES)
                .is_some_and(|end| end <= root.pages);
        if !fits {
            return Err(FrameRoleError::WrongRole);
        }
        let (steps, found) = self.index_walk(head, first_page, RootUse::OnDemand)?;
        let deepest = *steps
            .iter()
            .flatten()
            .last()
            .ok_or(FrameRoleError::InvariantViolation)?;
        Ok((deepest, found))
    }

    /// Whether every entry of the node at `node` is empty.
    fn leaf_empty(memory: &dyn IndexMemory, node: u64) -> bool {
        (0..INDEX_FANOUT as usize).all(|entry| memory.read(node, entry) == 0)
    }

    /// Frames committing the large slot at `first_page` of the on-demand
    /// `backing` would take (DW2 §18.2): [`LARGE_PAGES`] and each node
    /// missing down to its leaf, or `None` when any entry of its leaf is
    /// set. Refused for an eager root and for a slot that is not aligned or
    /// not wholly inside the object.
    #[cfg_attr(
        not(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "the live large serve is its only caller outside tests"
        )
    )]
    pub(crate) fn large_slot_cost(
        &self,
        backing: BackingIdentity,
        first_page: u64,
    ) -> Result<Option<u64>, FrameRoleError> {
        let (deepest, found) = self.large_slot(backing.0, first_page)?;
        let memory = self.memory()?;
        if found.is_some() || (deepest.level == 0 && !Self::leaf_empty(memory, deepest.node)) {
            return Ok(None);
        }
        Ok(Some(LARGE_PAGES + u64::from(deepest.level)))
    }

    /// Commits the large slot at `first_page` of the on-demand `backing`
    /// (DW2 §18.2), all or nothing: the nodes its leaf lacks, then one
    /// aligned run of [`LARGE_PAGES`] pages in one `ObjectPage` slot,
    /// zeroed by [`IndexMemory::zero_run`], then the nodes linked and the
    /// leaf's every entry written. `None`, taking nothing, when
    /// [`Self::large_slot_cost`] is; on any refusal every frame taken is
    /// given back. A caller admits the cost first, in the same hold.
    #[cfg_attr(
        not(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "the live large serve is its only caller outside tests"
        )
    )]
    pub(crate) fn commit_large(
        &mut self,
        backing: BackingIdentity,
        first_page: u64,
    ) -> Result<Option<OnDemandCommit>, FrameRoleError> {
        let head = backing.0;
        let (deepest, found) = self.large_slot(head, first_page)?;
        let memory = self.memory()?;
        if found.is_some() || (deepest.level == 0 && !Self::leaf_empty(memory, deepest.node)) {
            return Ok(None);
        }
        // The nodes, top-down: one for each level below the deepest
        // existing node's.
        let mut taken: [Option<Taken>; INDEX_MAX_COMMIT_FRAMES] = [None; INDEX_MAX_COMMIT_FRAMES];
        for (index, level) in (0..deepest.level).rev().enumerate() {
            let span = entry_span(level + 1);
            let role = FrameRole::IndexNode(IndexEntryLink {
                owner: head.raw,
                place: node_place(first_page / span * span, level),
            });
            match self.take_index_frame(memory, role) {
                Ok(frame) => taken[index] = Some(frame),
                Err(error) => {
                    self.untake_frames(&taken);
                    return Err(error);
                }
            }
        }
        // The run.
        let run = match self.take_large_run(memory, head, first_page) {
            Ok(run) => run,
            Err(error) => {
                self.untake_frames(&taken);
                return Err(error);
            }
        };
        // Nothing fails from here. Link the nodes, each into its parent,
        // the first into the deepest existing node; every node is zeroed,
        // so a new one is empty.
        let mut parent = (deepest.node, deepest.entry);
        let mut level = deepest.level;
        let mut frames = LARGE_PAGES;
        for frame in taken.iter().flatten() {
            #[allow(
                unsafe_code,
                reason = "the manager owns its index nodes exclusively under `&mut self`"
            )]
            // SAFETY: `parent` is a node of this backing, which the manager
            // owns exclusively under `&mut self`.
            unsafe {
                memory.write(parent.0, parent.1, frame.identity.raw)
            };
            frames += 1;
            level -= 1;
            let entry = ((first_page / entry_span(level)) % INDEX_FANOUT) as usize;
            parent = (frame.range.start, entry);
        }
        // `parent` is now the leaf's first entry: the slot is the leaf.
        debug_assert!(level == 0 && parent.1 == 0);
        #[allow(
            unsafe_code,
            reason = "the manager owns its index nodes exclusively under `&mut self`"
        )]
        // SAFETY: `parent.0` is the slot's leaf, a node of this backing,
        // which the manager owns exclusively under `&mut self`; its 512
        // entries are the node's.
        unsafe {
            memory.write_run(parent.0, 0, LARGE_PAGES as usize, run.identity.raw)
        };
        Ok(Some(OnDemandCommit {
            physical_start: run.range.start,
            frames,
        }))
    }

    /// Gives back frames [`Self::take_index_frame`] took, before any entry
    /// names them.
    fn untake_frames(&mut self, taken: &[Option<Taken>]) {
        for frame in taken.iter().flatten() {
            self.untake_index_frame(*frame);
        }
    }

    /// Takes one aligned run of [`LARGE_PAGES`] pages, zeroes it and
    /// publishes it as the large run of `head` at `first_page`.
    fn take_large_run(
        &mut self,
        memory: &'static dyn IndexMemory,
        head: FrameRoleIdentity,
        first_page: u64,
    ) -> Result<Taken, FrameRoleError> {
        let (slot, generation) = self.next_slot()?;
        let identity = self.identity(slot, generation)?;
        let range = self.allocator.allocate_aligned_run(LARGE_ORDER)?;
        #[allow(
            unsafe_code,
            reason = "a run just taken from the free list is owned by nothing else"
        )]
        // SAFETY: the run was just taken from the free list; nothing else
        // owns or maps it.
        if !unsafe { memory.zero_run(range.start, LARGE_PAGES) } {
            self.allocator
                .free_run(range)
                .expect("a run just taken frees");
            return Err(FrameRoleError::InitializationFailed);
        }
        self.occupy(
            slot,
            generation,
            RoleRecord {
                range,
                role: FrameRole::ObjectPage(IndexEntryLink {
                    owner: head.raw,
                    place: first_page,
                }),
            },
        );
        Ok(Taken {
            slot,
            identity,
            range,
        })
    }

    /// The large run holding object page `page` of the on-demand `backing`,
    /// if one does: its physical start and its first object page (for the
    /// journal's authorisation and the serve, DW2 §18.2). `None` for an
    /// absent page and a single page.
    pub(crate) fn large_run_at(
        &self,
        backing: BackingIdentity,
        page: u64,
    ) -> Result<Option<(u64, u64)>, FrameRoleError> {
        let (_, found) = self.index_walk(backing.0, page, RootUse::OnDemand)?;
        Ok(found
            .filter(|(_, range, _)| range.page_count() == LARGE_PAGES)
            .map(|(_, range, place)| (range.start, place)))
    }

    /// Splits the large run at `first_page` of the on-demand `backing`
    /// into single pages (DW2 §18.1 decision 5): `true` once split, `false`
    /// with nothing changed (and counted) when fewer than 511 role slots
    /// are free. Refused when no large run starts there.
    #[allow(
        dead_code,
        reason = "DW2 M10 step 1: production splits only through a decommit; tests split directly"
    )]
    pub(crate) fn split_large(
        &mut self,
        backing: BackingIdentity,
        first_page: u64,
    ) -> Result<bool, FrameRoleError> {
        let head = backing.0;
        let (deepest, found) = self.large_slot(head, first_page)?;
        let memory = self.memory()?;
        match found {
            Some((identity, range, place))
                if range.page_count() == LARGE_PAGES && place == first_page =>
            {
                Ok(self.split_large_at(memory, head, deepest.node, identity, place))
            }
            Some(_) | None => Err(FrameRoleError::WrongRole),
        }
    }

    /// [`Self::split_large`] of the checked large run `identity` of `head`
    /// at `place`, in the leaf at `leaf`. Takes no frame and, past its
    /// check of the free slots, cannot fail. Counts what it did.
    fn split_large_at(
        &mut self,
        memory: &'static dyn IndexMemory,
        head: FrameRoleIdentity,
        leaf: u64,
        identity: FrameRoleIdentity,
        place: u64,
    ) -> bool {
        // 511 free slots: the free list reaches that deep. A slot on the
        // free list never has a spent generation, so each occupy below
        // finds its slot.
        if self.free_slot(LARGE_PAGES as usize - 2).is_err() {
            self.large.split_skipped += 1;
            return false;
        }
        let slot = self
            .slot(identity)
            .expect("a large run just walked to is live");
        let run = self
            .run_at(slot)
            .expect("a large run just walked to is live");
        self.narrow_record(slot, 1);
        for offset in 1..LARGE_PAGES {
            let (free, generation) = self.next_slot().expect("511 free slots were checked");
            let page = self
                .identity(free, generation)
                .expect("a free slot's number fits an identity");
            let start = run.start + offset * BASE_PAGE_SIZE;
            self.occupy(
                free,
                generation,
                RoleRecord {
                    range: PageRange {
                        start,
                        end: start + BASE_PAGE_SIZE,
                    },
                    role: FrameRole::ObjectPage(IndexEntryLink {
                        owner: head.raw,
                        place: place + offset,
                    }),
                },
            );
            #[allow(
                unsafe_code,
                reason = "the manager owns its index nodes exclusively under `&mut self`"
            )]
            // SAFETY: `leaf` is the run's leaf, a node of this backing, which
            // the manager owns exclusively under `&mut self`; the entry is
            // below `INDEX_FANOUT`.
            unsafe {
                memory.write(leaf, offset as usize, page.raw)
            };
        }
        self.large.split += 1;
        true
    }

    /// Frees the large run `identity` whole, clearing its leaf's entries
    /// first when `clear` (a leaf that stays).
    pub(super) fn free_large(
        &mut self,
        memory: &'static dyn IndexMemory,
        leaf: u64,
        identity: FrameRoleIdentity,
        clear: bool,
    ) {
        if clear {
            #[allow(
                unsafe_code,
                reason = "the manager owns its index nodes exclusively under `&mut self`"
            )]
            // SAFETY: `leaf` is the run's leaf, a node of this backing, which
            // the manager owns exclusively under `&mut self`.
            unsafe {
                memory.write_run(leaf, 0, LARGE_PAGES as usize, 0)
            };
        }
        let slot = self
            .slot(identity)
            .expect("a large run just walked to is live");
        self.free_index_slot(slot);
    }

    /// A decommit of `[cursor, end)` reaching the large run `identity` of
    /// `head` at `place`, in the leaf at `leaf` (DW2 §18.1 decision 5): a
    /// range covering it frees it whole; otherwise it is split, and the
    /// cursor stays for the next walk, or, without free slots, skipped.
    /// Returns the next cursor and the pages freed.
    #[allow(
        clippy::too_many_arguments,
        reason = "the decommit's walk hands over the run, its leaf and the range"
    )]
    pub(super) fn decommit_large(
        &mut self,
        memory: &'static dyn IndexMemory,
        head: FrameRoleIdentity,
        leaf: u64,
        identity: FrameRoleIdentity,
        place: u64,
        cursor: u64,
        end: u64,
    ) -> (u64, u64) {
        let run_end = place + LARGE_PAGES;
        if cursor == place && run_end <= end {
            self.free_large(memory, leaf, identity, true);
            return (run_end, LARGE_PAGES);
        }
        if self.split_large_at(memory, head, leaf, identity, place) {
            (cursor, 0)
        } else {
            (run_end, 0)
        }
    }

    /// The count's check of a large run `raw` met at entry `entry` of the
    /// leaf at `node`, whose first page is `first_page`, under a root of
    /// `pages` pages: it is the leaf's first entry, every entry names it,
    /// and the slot lies in the object (I3).
    pub(super) fn check_large_leaf(
        memory: &dyn IndexMemory,
        node: u64,
        entry: usize,
        raw: u64,
        first_page: u64,
        pages: u64,
    ) -> Result<(), FrameRoleError> {
        let inside = first_page
            .checked_add(LARGE_PAGES)
            .is_some_and(|end| end <= pages);
        if entry != 0
            || !inside
            || (1..INDEX_FANOUT as usize).any(|entry| memory.read(node, entry) != raw)
        {
            return Err(FrameRoleError::WrongRole);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "large_tests.rs"]
mod tests;
