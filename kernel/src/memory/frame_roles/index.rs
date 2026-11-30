//! Object backing held as a per-object radix index: on-demand backings
//! (DW2 M6 §8.3) and eager backings of many runs (DW2 §12.10 part 2).
//!
//! The backing is a tree of 512-entry node pages keyed by object page,
//! sized at creation to the object (at most four levels). The root node
//! holds the backing's identity and its state. An entry is the raw role
//! identity of a child node or, at level 0, of the frames holding that
//! page; zero is empty, and no identity is zero. Under an on-demand root a
//! level-0 entry names a committed page of exactly one page at exactly its
//! place, or the large run of its leaf, which every entry of that leaf
//! names (DW2 §18.1 decision 3, `large.rs`); under an eager root it names
//! the run holding the page, whose
//! place is the run's first object page, so a run of n pages is named by n
//! entries. Every step checks the entry's role against the root (`owner`)
//! and the place it must hold, so a stale, foreign or misplaced entry fails
//! as a chain walk does. Pages and nodes are added only through `&mut
//! self`, each zeroed before any entry names it.

use super::large::{EntryRule, IndexCount, LARGE_PAGES};
use super::*;

/// Entries per index node.
pub(crate) const INDEX_FANOUT: u64 = 512;
/// The deepest tree: 2^36 pages.
pub(crate) const INDEX_MAX_LEVELS: u8 = 4;
/// Pages the largest on-demand backing may hold.
pub(crate) const INDEX_MAX_PAGES: u64 = 1 << 36;
/// Frames one commit allocates at most: a node per level below the root,
/// and the page.
pub(crate) const INDEX_MAX_COMMIT_FRAMES: usize = INDEX_MAX_LEVELS as usize;
/// An eager backing whose allocation took more runs than this is held as
/// an index; one of this many runs or fewer stays a chain (DW2 §12.10).
/// It is also the most runs an allocation's first hold takes (DW2 §12.11).
pub(crate) const INDEX_RUN_THRESHOLD: u64 = 16;
/// One building step links runs until it has linked this many (DW2
/// §12.11 part 2 item 3)...
pub(crate) const BUILD_STEP_RUNS: u64 = 512;
/// ...or this many pages, or the request is covered.
pub(crate) const BUILD_STEP_PAGES: u64 = 32_768;
/// The most pages one run linked into a building index holds: the size of
/// a zeroing step. A longer run of the first hold is split.
pub(crate) const RUN_CAP: u64 = 4096;
/// The most nodes linking one run can need: a leaf for each 512 pages it
/// covers and one more it may start inside, and one node on each level
/// above, since a run is shorter than a level-1 node's span.
pub(super) const LINK_MAX_NODES: usize =
    (RUN_CAP / INDEX_FANOUT) as usize + 1 + (INDEX_MAX_LEVELS as usize - 1);

const PLACE_LEVEL_SHIFT: u32 = 60;
const _: () = assert!(INDEX_MAX_PAGES < 1 << PLACE_LEVEL_SHIFT);
const _: () = assert!(INDEX_FANOUT * 8 == BASE_PAGE_SIZE);
const _: () = assert!(RUN_CAP < INDEX_FANOUT * INDEX_FANOUT);

/// Reads, writes and zeroes index node pages and committed pages by
/// physical address: the direct map in the kernel, a model in host tests.
#[allow(
    unsafe_code,
    reason = "writing and zeroing physical pages is exclusive-ownership authority the caller attests"
)]
pub(crate) trait IndexMemory: Sync {
    /// Entry `entry` of the node page at physical `node`.
    fn read(&self, node: u64, entry: usize) -> u64;

    /// Writes entry `entry` of the node page at physical `node`.
    ///
    /// # Safety
    ///
    /// The caller must own the node page exclusively, as the role manager
    /// does for a page in an index role while it holds `&mut self`.
    unsafe fn write(&self, node: u64, entry: usize, value: u64);

    /// Writes `value` to entries `[first_entry, first_entry + count)` of the
    /// node page at physical `node`, which must not pass the node's
    /// [`INDEX_FANOUT`] entries (asserted). By default, one
    /// [`Self::write`] per entry.
    ///
    /// # Safety
    ///
    /// [`Self::write`]'s, for every entry of the run.
    unsafe fn write_run(&self, node: u64, first_entry: usize, count: usize, value: u64) {
        assert!(
            first_entry
                .checked_add(count)
                .is_some_and(|end| end <= INDEX_FANOUT as usize),
            "an index run lies in its node"
        );
        for entry in first_entry..first_entry + count {
            // SAFETY: the caller owns the node exclusively (this function's
            // contract), and the entry lies in it (asserted above).
            unsafe { self.write(node, entry, value) };
        }
    }

    /// Zeroes the whole base page at physical `page`, with any cache
    /// maintenance it needs, or returns `false`.
    ///
    /// # Safety
    ///
    /// The caller must own the page exclusively and no mapping may name it.
    unsafe fn zero(&self, page: u64) -> bool;

    /// Zeroes the `pages` base pages from physical `start`, as
    /// [`Self::zero`] does each, or returns `false` (DW2 §18.2: a large
    /// run). By default, one [`Self::zero`] per page, in order.
    ///
    /// # Safety
    ///
    /// [`Self::zero`]'s, for every page of the run.
    unsafe fn zero_run(&self, start: u64, pages: u64) -> bool {
        (0..pages).all(|page| {
            page.checked_mul(BASE_PAGE_SIZE)
                .and_then(|offset| start.checked_add(offset))
                // SAFETY: the caller owns every page of the run exclusively
                // and no mapping names one (this function's contract).
                .is_some_and(|address| unsafe { self.zero(address) })
        })
    }
}

/// What an index root's backing is (DW2 §12.10 part 2 item 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IndexRootState {
    /// An on-demand backing: pages are committed one at a time.
    OnDemand,
    /// An eager backing being allocated in steps (DW2 §12.11 part 2 item
    /// 1): its entries name whole runs, gapless from page 0 to the pages
    /// linked so far, which may be fewer than `pages`. Nothing resolves it;
    /// only its building steps, its abandonment and the invariant check
    /// take it.
    EagerBuilding,
    /// An eager backing whose runs are taken and not yet zeroed: it
    /// resolves for its zeroing only.
    EagerAllocated,
    /// An eager backing, every page held by a run.
    Eager,
    /// An eager backing being freed in steps: the pages before the release
    /// cursor have no entries. Nothing resolves it; only its release steps,
    /// its final release and the invariant check take it.
    EagerFreeing,
}

/// The root of an indexed backing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IndexRootLink {
    /// The object's size in pages.
    pub(super) pages: u64,
    /// Levels of the tree, 1 to 4; the root's level is `levels - 1`.
    pub(super) levels: u8,
    pub(super) state: IndexRootState,
}

/// Which roots a caller takes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RootUse {
    /// On-demand roots only: commit, decommit and their costs.
    OnDemand,
    /// Zeroed eager roots, being freed or not: their final release.
    Eager,
    /// Eager roots not yet zeroed only: their zeroing and cancellation.
    Allocated,
    /// Eager roots being built only: a building step.
    Building,
    /// Eager roots being built or not yet zeroed: an allocation abandoned
    /// or cancelled.
    Unfinished,
    /// On-demand and zeroed eager roots not being freed: lookups.
    Live,
    /// On-demand and zeroed eager roots, being freed or not: release steps.
    Release,
    /// Every root: the invariant check.
    #[allow(
        dead_code,
        reason = "only the invariant check and host tests name it; making it cfg(test) means splitting the or-pattern in RootUse::accepts, left until the m10-large lane's index.rs changes are merged (DW2 §17, package D)"
    )]
    Any,
}

impl RootUse {
    #[inline]
    const fn accepts(self, state: IndexRootState) -> bool {
        matches!(
            (self, state),
            (
                Self::OnDemand | Self::Live | Self::Release,
                IndexRootState::OnDemand
            ) | (
                Self::Eager | Self::Live | Self::Release,
                IndexRootState::Eager
            ) | (Self::Eager | Self::Release, IndexRootState::EagerFreeing)
                | (
                    Self::Allocated | Self::Unfinished,
                    IndexRootState::EagerAllocated
                )
                | (
                    Self::Building | Self::Unfinished,
                    IndexRootState::EagerBuilding
                )
                | (Self::Any, _)
        )
    }
}

/// A node below the root, or a committed page: its root and its place. A
/// node's place is its first object page with its level in the top bits; a
/// page's is its object page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IndexEntryLink {
    pub(super) owner: u64,
    pub(super) place: u64,
}

pub(super) const fn node_place(first_page: u64, level: u8) -> u64 {
    first_page | ((level as u64) << PLACE_LEVEL_SHIFT)
}

/// Pages one entry of a node at `level` covers.
pub(super) const fn entry_span(level: u8) -> u64 {
    1 << (9 * level as u32)
}

/// The fewest levels that cover `pages`.
pub(super) fn levels_for(pages: u64) -> Option<u8> {
    (1..=INDEX_MAX_LEVELS).find(|&levels| pages <= entry_span(levels))
}

/// What a commit made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OnDemandCommit {
    /// The committed page.
    pub(crate) physical_start: u64,
    /// Frames this commit allocated, page and nodes: zero when the page
    /// was already committed.
    pub(crate) frames: u64,
}

/// What a commit over a page range within a frame limit made (DW2 §15.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OnDemandRangeCommit {
    /// Frames taken, pages and nodes.
    pub(crate) frames: u64,
    /// Pages covered from the range's first, in order: each committed by
    /// this call or already.
    pub(crate) pages: u64,
    /// What refused the page after the last covered, when it was not the
    /// limit. The pages before it stay committed.
    pub(crate) refused: Option<FrameRoleError>,
}

/// One frame taken for a commit or a run's nodes, not yet linked.
#[derive(Clone, Copy)]
pub(super) struct Taken {
    pub(super) slot: usize,
    pub(super) identity: FrameRoleIdentity,
    pub(super) range: PageRange,
}

/// A validated step of a walk from the root.
#[derive(Clone, Copy)]
pub(super) struct IndexStep {
    /// The node holding the entry.
    pub(super) node: u64,
    /// The node's identity: [`FrameRoleIdentity::EMPTY`] for the root.
    pub(super) identity: FrameRoleIdentity,
    pub(super) entry: usize,
    pub(super) level: u8,
    /// The first object page the entry covers.
    pub(super) first_page: u64,
}

/// The steps an index walk took, and the frames it reached, if any: their
/// identity, their run and the object page the run starts at (the page
/// itself under an on-demand root).
pub(super) type IndexWalk = (
    [Option<IndexStep>; INDEX_MAX_LEVELS as usize],
    Option<(FrameRoleIdentity, PageRange, u64)>,
);
impl<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>
{
    /// Gives the manager its access to index pages. Until it has one, no
    /// on-demand backing can be made or read.
    pub(crate) fn set_index_memory(&mut self, memory: &'static dyn IndexMemory) {
        self.index_memory = Some(memory);
    }

    pub(super) fn memory(&self) -> Result<&'static dyn IndexMemory, FrameRoleError> {
        self.index_memory.ok_or(FrameRoleError::WrongRole)
    }

    /// Makes an on-demand backing of `page_count` pages: one zeroed root
    /// node and no pages (DW2 M6 §8.3).
    pub(crate) fn allocate_on_demand_backing(
        &mut self,
        page_count: u64,
    ) -> Result<ObjectBackingGrant, FrameRoleError> {
        let levels = (page_count != 0)
            .then(|| levels_for(page_count))
            .flatten()
            .ok_or(FrameRoleError::Physical(
                PhysicalMemoryError::InvalidPageRange,
            ))?;
        let memory = self.memory()?;
        let root = self.take_index_frame(
            memory,
            FrameRole::IndexRoot(IndexRootLink {
                pages: page_count,
                levels,
                state: IndexRootState::OnDemand,
            }),
        )?;
        Ok(ObjectBackingGrant {
            identity: BackingIdentity(root.identity),
            range: root.range,
            kind: ObjectBackingKind::OnDemand,
            pages: page_count,
            runs: 1,
        })
    }

    /// The root of the indexed backing `head`, if its state is one `wanted`
    /// takes.
    #[inline]
    pub(super) fn index_root(
        &self,
        head: FrameRoleIdentity,
        wanted: RootUse,
    ) -> Result<(PageRange, IndexRootLink), FrameRoleError> {
        match self.index_root_at(self.slot(head)?) {
            Some(root) if head.domain == self.domain && wanted.accepts(root.1.state) => Ok(root),
            Some(_) | None => Err(FrameRoleError::WrongRole),
        }
    }

    /// Checks that `[offset, offset + byte_len)` lies in `backing`, page
    /// aligned and nonempty, and that a writable use is allowed, without
    /// requiring an on-demand backing's pages to have frames (DW2 M6 §8.6).
    pub(crate) fn validate_object_range(
        &self,
        backing: BackingIdentity,
        offset: u64,
        byte_len: u64,
        writable: bool,
    ) -> Result<(), FrameRoleError> {
        let Ok((_, root)) = self.index_root(backing.0, RootUse::Live) else {
            return self
                .object_segments(backing, offset, byte_len, writable)
                .map(|_| ());
        };
        let pages = |bytes: u64| {
            bytes
                .is_multiple_of(BASE_PAGE_SIZE)
                .then_some(bytes / BASE_PAGE_SIZE)
        };
        let first = pages(offset).ok_or(FrameRoleError::WrongRole)?;
        let count = pages(byte_len)
            .filter(|count| *count != 0)
            .ok_or(FrameRoleError::WrongRole)?;
        match first.checked_add(count) {
            Some(end) if end <= root.pages => Ok(()),
            _ => Err(FrameRoleError::WrongRole),
        }
    }

    /// Whether `backing` is on demand: an eager root is not.
    pub(crate) fn is_on_demand(&self, backing: BackingIdentity) -> bool {
        self.index_root(backing.0, RootUse::OnDemand).is_ok()
    }

    /// The entry `raw` names, checked to hold `role` under the root
    /// `owner` and to be placed as `rule` requires at `place`: a node, or a
    /// page, is one page at exactly `place`; a run of an eager root starts
    /// at or below the object page `place` and holds it (DW2 §12.10 part 2
    /// item 2); an on-demand entry is either, or the large run holding
    /// `place` (DW2 §18.1 decision 3).
    #[inline]
    pub(super) fn index_entry(
        &self,
        owner: FrameRoleIdentity,
        raw: u64,
        node: bool,
        place: u64,
        rule: EntryRule,
    ) -> Result<(FrameRoleIdentity, PageRange, IndexEntryLink), FrameRoleError> {
        let identity = FrameRoleIdentity {
            domain: self.domain,
            raw,
        };
        let facts = self
            .index_entry_at(self.slot(identity)?)
            .filter(|facts| facts.node == node)
            .ok_or(FrameRoleError::WrongRole)?;
        let link = facts.link;
        if link.owner != owner.raw || !rule.places(link.place, facts.range, place) {
            return Err(FrameRoleError::WrongRole);
        }
        Ok((identity, facts.range, link))
    }

    /// Walks from the root of `head`, if `wanted` takes it, towards `page`.
    /// Returns the steps taken down to the deepest node that exists, and
    /// the frames holding the page if the walk reached them. Under an eager
    /// root every page has an entry, so an empty one is refused.
    pub(super) fn index_walk(
        &self,
        head: FrameRoleIdentity,
        page: u64,
        wanted: RootUse,
    ) -> Result<IndexWalk, FrameRoleError> {
        let (root_range, root) = self.index_root(head, wanted)?;
        self.index_walk_from(head, root_range, root, page)
    }

    /// [`Self::index_walk`] from the root `root_range` of `head`, already
    /// taken.
    fn index_walk_from(
        &self,
        head: FrameRoleIdentity,
        root_range: PageRange,
        root: IndexRootLink,
        page: u64,
    ) -> Result<IndexWalk, FrameRoleError> {
        if page >= root.pages {
            return Err(FrameRoleError::WrongRole);
        }
        let eager = root.state != IndexRootState::OnDemand;
        let memory = self.memory()?;
        let mut steps = [None; INDEX_MAX_LEVELS as usize];
        let mut node = root_range.start;
        let mut node_identity = FrameRoleIdentity::EMPTY;
        let mut node_first = 0_u64;
        for (depth, level) in (0..root.levels).rev().enumerate() {
            let span = entry_span(level);
            let entry = ((page - node_first) / span) as usize;
            let first_page = node_first + entry as u64 * span;
            steps[depth] = Some(IndexStep {
                node,
                identity: node_identity,
                entry,
                level,
                first_page,
            });
            let raw = memory.read(node, entry);
            if raw == 0 {
                if eager {
                    return Err(FrameRoleError::WrongRole);
                }
                return Ok((steps, None));
            }
            if level == 0 {
                let (identity, range, link) =
                    self.index_entry(head, raw, false, page, EntryRule::leaf(eager))?;
                return Ok((steps, Some((identity, range, link.place))));
            }
            let (identity, range, _) = self.index_entry(
                head,
                raw,
                true,
                node_place(first_page, level - 1),
                EntryRule::Page,
            )?;
            node = range.start;
            node_identity = identity;
            node_first = first_page;
        }
        Err(FrameRoleError::InvariantViolation)
    }

    /// The frames at object page `page` of the on-demand or zeroed eager
    /// backing `cursor` walks: the run holding it and its physical address,
    /// or [`FrameRoleError::Absent`] when an on-demand page has none yet
    /// (DW2 §12.12 item 5a).
    ///
    /// The root is taken and the page checked against it first. Then the
    /// cursor's run is tried, then its leaf, then a walk from the root; a
    /// place that fails a check is passed over, never an error by itself.
    /// The cursor is left at the run and leaf found, or with none.
    pub(super) fn index_resolve_at(
        &self,
        cursor: &mut BackingCursor,
        page: u64,
    ) -> Result<(FrameRoleIdentity, u64), FrameRoleError> {
        let head = cursor.head;
        let (root_range, root) = self.index_root(head, RootUse::Live)?;
        if page >= root.pages {
            return Err(FrameRoleError::WrongRole);
        }
        let eager = root.state != IndexRootState::OnDemand;
        // The same run: no node is read.
        if let Some(found) = self.place_run(cursor, page) {
            return Ok(found);
        }
        // The same leaf: one entry is read, and checked as the walk's last
        // level checks it.
        if root.levels > 1
            && let Some(raw) = self.place_leaf_entry(cursor, page)
        {
            if raw == 0 {
                if !eager {
                    cursor.run = head;
                    cursor.run_page = 0;
                    return Err(FrameRoleError::Absent);
                }
            } else if let Ok((identity, range, link)) =
                self.index_entry(head, raw, false, page, EntryRule::leaf(eager))
            {
                cursor.run = identity;
                cursor.run_page = link.place;
                // `index_entry` checked `place <= page` inside the run.
                return Ok((identity, range.start + (page - link.place) * BASE_PAGE_SIZE));
            }
        }
        // The walk.
        cursor.run = head;
        cursor.run_page = 0;
        cursor.leaf = FrameRoleIdentity::EMPTY;
        cursor.leaf_first = 0;
        let (steps, found) = self.index_walk_from(head, root_range, root, page)?;
        if let Some(leaf) = steps
            .iter()
            .flatten()
            .last()
            .filter(|step| step.level == 0 && step.identity != FrameRoleIdentity::EMPTY)
        {
            cursor.leaf = leaf.identity;
            cursor.leaf_first = leaf.first_page - leaf.entry as u64;
        }
        match found {
            // `index_entry` checked `place <= page` inside the run.
            Some((identity, range, place)) => {
                cursor.run = identity;
                cursor.run_page = place;
                Ok((identity, range.start + (page - place) * BASE_PAGE_SIZE))
            }
            None => Err(FrameRoleError::Absent),
        }
    }

    /// The run or committed page `cursor` names and the address of `page`
    /// in it, if its slot is live, it is an object page of the cursor's
    /// head at the cursor's run page, and it holds `page`.
    #[inline]
    fn place_run(&self, cursor: &BackingCursor, page: u64) -> Option<(FrameRoleIdentity, u64)> {
        if cursor.run == cursor.head {
            return None;
        }
        let facts = self.index_entry_at(self.slot(cursor.run).ok()?)?;
        let offset = page.checked_sub(cursor.run_page)?;
        let link = facts.link;
        (!facts.node
            && link.owner == cursor.head.raw
            && link.place == cursor.run_page
            && offset < facts.range.page_count())
        .then(|| (cursor.run, facts.range.start + offset * BASE_PAGE_SIZE))
    }

    /// The raw entry for `page` in the leaf `cursor` names, if the page
    /// lies in the leaf's pages and its slot is live and is an index node
    /// of the cursor's head, of one page, at the leaf's place.
    #[inline]
    fn place_leaf_entry(&self, cursor: &BackingCursor, page: u64) -> Option<u64> {
        if cursor.leaf == FrameRoleIdentity::EMPTY {
            return None;
        }
        let entry = page
            .checked_sub(cursor.leaf_first)
            .filter(|offset| *offset < INDEX_FANOUT)?;
        let facts = self.index_entry_at(self.slot(cursor.leaf).ok()?)?;
        let link = facts.link;
        if !facts.node
            || link.owner != cursor.head.raw
            || link.place != node_place(cursor.leaf_first, 0)
            || facts.range.page_count() != 1
        {
            return None;
        }
        Some(self.memory().ok()?.read(facts.range.start, entry as usize))
    }

    /// Frames committing `page` would allocate: zero when it is committed,
    /// else one per missing node and one for the page. A caller admits this
    /// many before [`Self::commit_on_demand_page`], in the same hold.
    pub(crate) fn on_demand_commit_cost(
        &self,
        backing: BackingIdentity,
        page: u64,
    ) -> Result<u64, FrameRoleError> {
        let (steps, found) = self.index_walk(backing.0, page, RootUse::OnDemand)?;
        if found.is_some() {
            return Ok(0);
        }
        let deepest = steps
            .iter()
            .flatten()
            .last()
            .ok_or(FrameRoleError::InvariantViolation)?;
        Ok(u64::from(deepest.level) + 1)
    }

    /// Frames committing every page of `[first, first + count)` one after
    /// another would take: each absent page, and each node missing on their
    /// paths counted once, though several pages need it. A commit step
    /// admits this once instead of each page against the registry.
    pub(crate) fn on_demand_commit_range_cost(
        &self,
        backing: BackingIdentity,
        first: u64,
        count: u64,
    ) -> Result<u64, FrameRoleError> {
        let end = first
            .checked_add(count)
            .ok_or(FrameRoleError::InvariantViolation)?;
        // An eager root is refused even for an empty range.
        self.index_root(backing.0, RootUse::OnDemand)?;
        // The node last counted at each height (1 = a leaf node): the pages
        // run in order, so a node a page shares is the one counted last.
        let mut counted: [Option<u64>; INDEX_MAX_COMMIT_FRAMES] = [None; INDEX_MAX_COMMIT_FRAMES];
        let mut total = 0_u64;
        for page in first..end {
            let (steps, found) = self.index_walk(backing.0, page, RootUse::OnDemand)?;
            if found.is_some() {
                continue;
            }
            let deepest = steps
                .iter()
                .flatten()
                .last()
                .ok_or(FrameRoleError::InvariantViolation)?;
            total += 1;
            // The deepest existing node is at height `level + 1`; nodes of
            // heights 1..=level are missing.
            for height in 1..=u32::from(deepest.level) {
                let key = page >> (9 * height);
                let slot = &mut counted[height as usize];
                if *slot != Some(key) {
                    *slot = Some(key);
                    total += 1;
                }
            }
        }
        Ok(total)
    }

    /// Gives object page `page` of an on-demand backing a zeroed frame,
    /// with any nodes on its path. Either every frame is taken, zeroed and
    /// linked, or nothing changes. A page already committed is returned as
    /// it is.
    pub(crate) fn commit_on_demand_page(
        &mut self,
        backing: BackingIdentity,
        page: u64,
    ) -> Result<OnDemandCommit, FrameRoleError> {
        self.commit_on_demand_page_within(backing, page, u64::MAX)?
            .ok_or(FrameRoleError::InvariantViolation)
    }

    /// As [`Self::commit_on_demand_page`], but takes nothing and returns
    /// `None` when the commit would take more than `limit` frames. One walk
    /// answers the cost and makes the commit (DW2 §13.18 part f1): a page
    /// already committed is its frame and zero frames whatever the limit;
    /// otherwise the frames needed are those [`Self::on_demand_commit_cost`]
    /// counts.
    pub(crate) fn commit_on_demand_page_within(
        &mut self,
        backing: BackingIdentity,
        page: u64,
        limit: u64,
    ) -> Result<Option<OnDemandCommit>, FrameRoleError> {
        let head = backing.0;
        let (steps, found) = self.index_walk(head, page, RootUse::OnDemand)?;
        if let Some((_, range, place)) = found {
            // A page or, inside a large run, its page of the run; the walk
            // checked `place <= page` inside it.
            return Ok(Some(OnDemandCommit {
                physical_start: range.start + (page - place) * BASE_PAGE_SIZE,
                frames: 0,
            }));
        }
        let deepest = *steps
            .iter()
            .flatten()
            .last()
            .ok_or(FrameRoleError::InvariantViolation)?;
        // As `on_demand_commit_cost` counts: a node for each level below
        // the deepest existing one, and the page.
        if u64::from(deepest.level) + 1 > limit {
            return Ok(None);
        }
        let memory = self.memory()?;
        // Take the frames top-down: a node for each level below the deepest
        // existing one, then the page. On failure, give back what was taken.
        let mut taken: [Option<Taken>; INDEX_MAX_COMMIT_FRAMES] = [None; INDEX_MAX_COMMIT_FRAMES];
        let mut first_page = deepest.first_page;
        for (index, level) in (0..=deepest.level).rev().enumerate() {
            let role = if level == 0 {
                FrameRole::ObjectPage(IndexEntryLink {
                    owner: head.raw,
                    place: page,
                })
            } else {
                FrameRole::IndexNode(IndexEntryLink {
                    owner: head.raw,
                    place: node_place(first_page, level - 1),
                })
            };
            match self.take_index_frame(memory, role) {
                Ok(frame) => taken[index] = Some(frame),
                Err(error) => {
                    for frame in taken.iter().flatten() {
                        self.untake_index_frame(*frame);
                    }
                    return Err(error);
                }
            }
            if level != 0 {
                let span = entry_span(level - 1);
                first_page += (page - first_page) / span * span;
            }
        }
        // Link them: each into its parent, the first into the deepest
        // existing node. Every frame is zeroed, so a new node is empty.
        let mut parent = (deepest.node, deepest.entry);
        let mut level = deepest.level;
        let mut node_first = deepest.first_page;
        let mut frames = 0_u64;
        let mut physical_start = 0;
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
            physical_start = frame.range.start;
            if level != 0 {
                let span = entry_span(level - 1);
                let entry = ((page - node_first) / span) as usize;
                parent = (frame.range.start, entry);
                node_first += entry as u64 * span;
                level -= 1;
            }
        }
        Ok(Some(OnDemandCommit {
            physical_start,
            frames,
        }))
    }

    /// Commits the pages of `[first, first + count)` of an on-demand
    /// backing in address order, taking at most `limit` frames in all (DW2
    /// §15.6, a commit ahead of a stream). Each page is
    /// [`Self::commit_on_demand_page_within`] with what is left of the
    /// limit, one walk of the index a page: a page already committed takes
    /// nothing and is covered, whatever is left. It stops at the first page
    /// that would take more than is left, or that is refused; what it took
    /// before stays committed and is reported, so the caller can account
    /// for it.
    pub(crate) fn commit_on_demand_range_within(
        &mut self,
        backing: BackingIdentity,
        first: u64,
        count: u64,
        limit: u64,
    ) -> OnDemandRangeCommit {
        let mut done = OnDemandRangeCommit {
            frames: 0,
            pages: 0,
            refused: None,
        };
        while done.pages < count {
            let Some(page) = first.checked_add(done.pages) else {
                done.refused = Some(FrameRoleError::InvariantViolation);
                break;
            };
            // Each commit is within what was left, so this never wraps.
            let left = limit - done.frames;
            match self.commit_on_demand_page_within(backing, page, left) {
                Ok(Some(commit)) => {
                    done.frames += commit.frames;
                    done.pages += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    done.refused = Some(error);
                    break;
                }
            }
        }
        done
    }

    /// Takes one zeroed page and publishes `role` on it.
    pub(super) fn take_index_frame(
        &mut self,
        memory: &'static dyn IndexMemory,
        role: FrameRole,
    ) -> Result<Taken, FrameRoleError> {
        let (slot, generation, identity, range) = self.take_run(1)?;
        #[allow(
            unsafe_code,
            reason = "a run just taken from the free list is owned by nothing else"
        )]
        // SAFETY: the run was just taken from the free list; nothing else
        // owns or maps it.
        if !unsafe { memory.zero(range.start) } {
            self.allocator
                .free_run(range)
                .expect("a run just taken frees");
            return Err(FrameRoleError::InitializationFailed);
        }
        self.occupy(slot, generation, RoleRecord { range, role });
        Ok(Taken {
            slot,
            identity,
            range,
        })
    }

    /// Gives back a frame [`Self::take_index_frame`] took, before any entry
    /// names it.
    pub(super) fn untake_index_frame(&mut self, frame: Taken) {
        self.allocator
            .free_run(frame.range)
            .expect("a live run frees: the boot free list is sized by the role slots (M1), and the buddy allocator links every page");
        self.vacate(frame.slot);
    }

    /// Counts every node below the root of `head`, if `wanted` takes it,
    /// and each committed page of an on-demand root or each run of an eager
    /// one, checking each (DW2 §12.10 part 2 item 9).
    pub(super) fn index_count(
        &self,
        head: FrameRoleIdentity,
        wanted: RootUse,
    ) -> Result<u64, FrameRoleError> {
        self.index_counts(head, wanted).map(|count| count.slots)
    }

    /// [`Self::index_count`]'s count as role slots and as frames: a large
    /// run is one slot and 512 frames (DW2 §18.2); every other entry
    /// counted is one of each.
    pub(super) fn index_counts(
        &self,
        head: FrameRoleIdentity,
        wanted: RootUse,
    ) -> Result<IndexCount, FrameRoleError> {
        let (root_range, root) = self.index_root(head, wanted)?;
        let memory = self.memory()?;
        let mut runs = (root.state != IndexRootState::OnDemand).then_some(RunScan {
            partial: root.state == IndexRootState::EagerFreeing,
            building: root.state == IndexRootState::EagerBuilding,
            ..RunScan::default()
        });
        let frames = self.index_count_node(
            memory,
            head,
            root_range.start,
            root.levels - 1,
            0,
            root.pages,
            &mut runs,
        )?;
        match runs {
            Some(scan) if !scan.whole(root.pages) => Err(FrameRoleError::WrongRole),
            Some(_) | None => Ok(frames),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one recursive walk carries the root, the node's place and the eager scan"
    )]
    fn index_count_node(
        &self,
        memory: &'static dyn IndexMemory,
        head: FrameRoleIdentity,
        node: u64,
        level: u8,
        first_page: u64,
        pages: u64,
        runs: &mut Option<RunScan>,
    ) -> Result<IndexCount, FrameRoleError> {
        let span = entry_span(level);
        let mut frames = IndexCount::default();
        for entry in 0..INDEX_FANOUT as usize {
            let raw = memory.read(node, entry);
            if raw == 0 {
                continue;
            }
            let entry_first = first_page + entry as u64 * span;
            if entry_first >= pages {
                return Err(FrameRoleError::WrongRole);
            }
            if level == 0 {
                match runs {
                    Some(scan) => {
                        if !self.scan_run(head, raw, entry_first, scan)? {
                            continue;
                        }
                    }
                    None => {
                        let (_, range, _) = self.index_entry(
                            head,
                            raw,
                            false,
                            entry_first,
                            EntryRule::PageOrLarge,
                        )?;
                        if range.page_count() == LARGE_PAGES {
                            // The whole leaf names it: one slot, its frames.
                            Self::check_large_leaf(memory, node, entry, raw, entry_first, pages)?;
                            return Ok(IndexCount {
                                slots: 1,
                                frames: LARGE_PAGES,
                            });
                        }
                    }
                }
            } else {
                let (_, range, _) = self.index_entry(
                    head,
                    raw,
                    true,
                    node_place(entry_first, level - 1),
                    EntryRule::Page,
                )?;
                frames += self.index_count_node(
                    memory,
                    head,
                    range.start,
                    level - 1,
                    entry_first,
                    pages,
                    runs,
                )?;
            }
            frames += IndexCount {
                slots: 1,
                frames: 1,
            };
        }
        Ok(frames)
    }

    /// Checks the entry `raw` at object page `page` of an eager root,
    /// entries arriving in page order: no page after the first is missing,
    /// each run is reached at its first page right where the last ended,
    /// and every entry inside a run names that run. `true` if the entry
    /// starts a run, which is then counted once.
    fn scan_run(
        &self,
        head: FrameRoleIdentity,
        raw: u64,
        page: u64,
        scan: &mut RunScan,
    ) -> Result<bool, FrameRoleError> {
        if scan.seen && page != scan.next {
            return Err(FrameRoleError::WrongRole);
        }
        scan.next = page + 1;
        if scan.seen && raw == scan.run {
            return if page < scan.run_end {
                Ok(false)
            } else {
                Err(FrameRoleError::WrongRole)
            };
        }
        let (_, range, link) = self.index_entry(head, raw, false, page, EntryRule::EagerRun)?;
        let starts_here = link.place == page;
        let fits = if scan.seen {
            starts_here && scan.run_end == page
        } else {
            // The first entry: page 0, unless a stepped release has freed
            // the pages before it (a root being freed only).
            scan.partial || (page == 0 && starts_here)
        };
        if !fits {
            return Err(FrameRoleError::WrongRole);
        }
        scan.seen = true;
        scan.run = raw;
        scan.run_end = link.place + range.page_count();
        Ok(true)
    }

    /// The frames an on-demand backing holds: its root, nodes and committed
    /// pages, the weight its object is charged (DW2 M6 §8.4). An eager root
    /// is refused.
    #[cfg(test)]
    pub(crate) fn on_demand_frames(&self, backing: BackingIdentity) -> Result<u64, FrameRoleError> {
        Ok(self.index_counts(backing.0, RootUse::OnDemand)?.frames + 1)
    }

    /// Frees the committed pages of the on-demand backing in object pages
    /// `[start, end)` (clamped to the object), visiting at most `budget`
    /// index entries: a committed page, or an absent entry, whose whole span
    /// is skipped at once, or a large run, freed whole when the range covers
    /// it and otherwise split or, without free role slots, skipped (DW2
    /// §18.1 decision 5; one visit). Nodes stay. Returns the first page not examined,
    /// the pages freed and the entries visited (DW2 §10.9 item 5). An eager
    /// root is refused. A leaf is walked to once, and its entries from the
    /// cursor are read from it directly (DW2 §12.12 item 5).
    ///
    /// The caller guarantees no mapping, TLB, device or kernel access can
    /// still reach a page of the range.
    pub(crate) fn decommit_on_demand_range(
        &mut self,
        backing: BackingIdentity,
        start: u64,
        end: u64,
        budget: u64,
    ) -> Result<(u64, u64, u64), FrameRoleError> {
        let head = backing.0;
        let (_, root) = self.index_root(head, RootUse::OnDemand)?;
        let end = end.min(root.pages);
        let memory = self.memory()?;
        let mut cursor = start;
        let mut freed = 0_u64;
        let mut visited = 0_u64;
        while cursor < end && visited < budget {
            let (steps, found) = self.index_walk(head, cursor, RootUse::OnDemand)?;
            let mut deepest = *steps
                .iter()
                .flatten()
                .last()
                .ok_or(FrameRoleError::InvariantViolation)?;
            // A large run: freed whole, split, or skipped, one visit; a
            // split leaves the cursor for the next walk (DW2 §18.1 decision
            // 5). A leaf holding a large run holds nothing else, so the
            // leaf loop below never meets one.
            if let Some((identity, range, place)) = found
                && range.page_count() == LARGE_PAGES
            {
                visited += 1;
                let (next, pages) =
                    self.decommit_large(memory, head, deepest.node, identity, place, cursor, end);
                freed += pages;
                cursor = next;
                continue;
            }
            // The leaf the walk reached, if it reached one: its entries from
            // the cursor are handled from this one walk, each read and
            // checked as the walk's last level checks it, until the leaf or
            // the range ends or the budget is spent (DW2 §12.12 item 5).
            let leaf_first = deepest.first_page - deepest.entry as u64;
            let leaf_end = leaf_first
                .checked_add(INDEX_FANOUT)
                .ok_or(FrameRoleError::InvariantViolation)?
                .min(end);
            let mut found = found.map(|(identity, _, _)| identity);
            loop {
                visited += 1;
                match found {
                    Some(identity) => {
                        #[allow(
                            unsafe_code,
                            reason = "the manager owns its index nodes exclusively under `&mut self`"
                        )]
                        // SAFETY: `deepest.node` is a node of this backing, which
                        // the manager owns exclusively under `&mut self`.
                        unsafe {
                            memory.write(deepest.node, deepest.entry, 0)
                        };
                        let slot = self.slot(identity)?;
                        self.free_index_slot(slot);
                        freed += 1;
                        cursor += 1;
                    }
                    None => {
                        cursor = deepest
                            .first_page
                            .checked_add(entry_span(deepest.level))
                            .ok_or(FrameRoleError::InvariantViolation)?;
                    }
                }
                if deepest.level != 0 || cursor >= leaf_end || visited >= budget {
                    break;
                }
                // `deepest` becomes the cursor's entry in the leaf.
                let entry = (cursor - leaf_first) as usize;
                deepest = IndexStep {
                    entry,
                    first_page: cursor,
                    ..deepest
                };
                let raw = memory.read(deepest.node, entry);
                found = if raw == 0 {
                    None
                } else {
                    let (identity, _, _) =
                        self.index_entry(head, raw, false, cursor, EntryRule::Page)?;
                    Some(identity)
                };
            }
        }
        Ok((cursor.min(end.max(start)), freed, visited))
    }

    /// One step of finalizing an on-demand or zeroed eager backing (DW2
    /// §10.12 item 2, §12.10 part 2 item 6): frees its frames and nodes in
    /// object-page order from `cursor`, visiting at most `budget` entries.
    ///
    /// A zeroed eager root becomes a root being freed on the first step, so
    /// nothing resolves it from then on.
    ///
    /// Under an on-demand root a committed page is unlinked and freed and
    /// an absent entry skips its span. Under an eager root the entry at the
    /// cursor names a run: a run that goes on past the cursor's leaf moves
    /// the cursor to the leaf's end (one visit); a run that ends with a
    /// leaf below the root is freed whole with the cursor moved to its end
    /// (one visit); a run that ends inside its leaf, or in a root that is
    /// its own leaf, has its entries from the cursor cleared (one visit
    /// each, as far as the budget goes) and is freed once all are. A run is
    /// so freed at its last leaf, after the leaves before it, which named
    /// it, were freed. A leaf is walked to once, and its entries from the
    /// cursor are read from it directly (DW2 §12.12 item 5b).
    ///
    /// Once the cursor reaches the end of a node below the root (its span,
    /// clamped to the object), that node is empty of live entries and is
    /// freed with its parent entry cleared, cascading upward before the
    /// budget is checked again, so a step may visit up to
    /// `INDEX_MAX_LEVELS - 1` entries past `budget`. The root stays.
    /// Returns the new cursor, what was freed (on demand: the frames,
    /// pages and nodes; eager: the run pages only, the object's charge,
    /// since its nodes are not charged) and the entries visited; the index
    /// below the root is empty once the cursor reaches the object's end.
    ///
    /// The caller guarantees nothing can commit into the backing or reach
    /// its pages: its object is finalizing.
    pub(crate) fn release_index_step(
        &mut self,
        backing: BackingIdentity,
        cursor: u64,
        budget: u64,
    ) -> Result<(u64, u64, u64), FrameRoleError> {
        let head = backing.0;
        let (root_range, root) = self.index_root(head, RootUse::Release)?;
        let eager = root.state != IndexRootState::OnDemand;
        if root.state == IndexRootState::Eager {
            // From the first step on, nothing resolves the backing: the
            // pages before the cursor lose their entries.
            let slot = self.slot(head)?;
            self.replace_record(
                slot,
                RoleRecord {
                    range: root_range,
                    role: FrameRole::IndexRoot(IndexRootLink {
                        state: IndexRootState::EagerFreeing,
                        ..root
                    }),
                },
            );
        }
        let pages = root.pages;
        let memory = self.memory()?;
        let mut cursor = cursor.min(pages);
        let mut freed = 0_u64;
        let mut visited = 0_u64;
        while cursor < pages && visited < budget {
            let (steps, found) = self.index_walk(head, cursor, RootUse::Release)?;
            let depth = steps
                .iter()
                .rposition(Option::is_some)
                .ok_or(FrameRoleError::InvariantViolation)?;
            let mut deepest = steps[depth].ok_or(FrameRoleError::InvariantViolation)?;
            // The leaf the walk reached, if it reached one: its entries from
            // the cursor are handled from this one walk, each read and
            // checked as the walk's last level checks it, until the leaf
            // ends or the budget is spent.
            let leaf_first = deepest.first_page - deepest.entry as u64;
            let leaf_end = leaf_first
                .checked_add(INDEX_FANOUT)
                .ok_or(FrameRoleError::InvariantViolation)?
                .min(pages);
            let mut found = found;
            loop {
                match found {
                    Some((identity, range, place)) if eager => {
                        // `deepest` is the cursor's entry in its leaf.
                        let run_end = place
                            .checked_add(range.page_count())
                            .ok_or(FrameRoleError::InvariantViolation)?;
                        if run_end > leaf_end {
                            cursor = leaf_end;
                            visited += 1;
                        } else if depth != 0 && run_end == leaf_end {
                            let slot = self.slot(identity)?;
                            self.free_index_slot(slot);
                            freed += range.page_count();
                            cursor = run_end;
                            visited += 1;
                        } else {
                            let stop = run_end.min(cursor + (budget - visited));
                            #[allow(
                                unsafe_code,
                                reason = "the manager owns its index nodes exclusively under `&mut self`"
                            )]
                            // SAFETY: `deepest.node` is a leaf of this backing,
                            // which the manager owns exclusively under
                            // `&mut self`; the entries `[cursor, stop)` lie in it,
                            // since `stop <= run_end <= leaf_end`.
                            unsafe {
                                memory.write_run(
                                    deepest.node,
                                    (cursor - leaf_first) as usize,
                                    (stop - cursor) as usize,
                                    0,
                                )
                            };
                            visited += stop - cursor;
                            cursor = stop;
                            if cursor == run_end {
                                let slot = self.slot(identity)?;
                                self.free_index_slot(slot);
                                freed += range.page_count();
                            }
                        }
                    }
                    Some((identity, range, place)) if range.page_count() == LARGE_PAGES => {
                        // A large run fills its leaf (DW2 §18.1 decision 3):
                        // freed whole, one visit. Its entries are cleared
                        // only when the leaf is the root, which stays; a
                        // leaf below the root is freed below, the cursor
                        // having reached its end.
                        visited += 1;
                        self.free_large(memory, deepest.node, identity, depth == 0);
                        freed += LARGE_PAGES;
                        cursor = place + LARGE_PAGES;
                    }
                    Some((identity, _, _)) => {
                        visited += 1;
                        #[allow(
                            unsafe_code,
                            reason = "the manager owns its index nodes exclusively under `&mut self`"
                        )]
                        // SAFETY: `deepest.node` is a node of this backing, which
                        // the manager owns exclusively under `&mut self`.
                        unsafe {
                            memory.write(deepest.node, deepest.entry, 0)
                        };
                        let slot = self.slot(identity)?;
                        self.free_index_slot(slot);
                        freed += 1;
                        cursor += 1;
                    }
                    None => {
                        visited += 1;
                        cursor = deepest
                            .first_page
                            .checked_add(entry_span(deepest.level))
                            .ok_or(FrameRoleError::InvariantViolation)?
                            .min(pages);
                    }
                }
                if deepest.level != 0 || cursor >= leaf_end || visited >= budget {
                    break;
                }
                // `deepest` becomes the cursor's entry in the leaf.
                let entry = (cursor - leaf_first) as usize;
                deepest = IndexStep {
                    entry,
                    first_page: cursor,
                    ..deepest
                };
                let raw = memory.read(deepest.node, entry);
                found = if raw == 0 {
                    if eager {
                        return Err(FrameRoleError::WrongRole);
                    }
                    None
                } else {
                    let (identity, range, link) =
                        self.index_entry(head, raw, false, cursor, EntryRule::leaf(eager))?;
                    Some((identity, range, link.place))
                };
            }
            // The node at each depth below the root is the child its parent
            // step's entry names; it ends where that entry's span ends.
            for level in (1..=depth).rev() {
                let parent = steps[level - 1].ok_or(FrameRoleError::InvariantViolation)?;
                let end = parent
                    .first_page
                    .checked_add(entry_span(parent.level))
                    .ok_or(FrameRoleError::InvariantViolation)?
                    .min(pages);
                if cursor < end {
                    break;
                }
                let raw = memory.read(parent.node, parent.entry);
                let (identity, _, _) = self.index_entry(
                    head,
                    raw,
                    true,
                    node_place(parent.first_page, parent.level - 1),
                    EntryRule::Page,
                )?;
                #[allow(
                    unsafe_code,
                    reason = "the manager owns its index nodes exclusively under `&mut self`"
                )]
                // SAFETY: `parent.node` is a node of this backing, which the
                // manager owns exclusively under `&mut self`.
                unsafe {
                    memory.write(parent.node, parent.entry, 0)
                };
                let slot = self.slot(identity)?;
                self.free_index_slot(slot);
                if !eager {
                    freed += 1;
                }
                visited += 1;
            }
        }
        Ok((cursor, freed, visited))
    }

    /// Frees an indexed backing whose root `wanted` takes whole, after
    /// checking every node, page and run.
    pub(super) fn release_index(
        &mut self,
        head: FrameRoleIdentity,
        wanted: RootUse,
    ) -> Result<(), FrameRoleError> {
        self.index_count(head, wanted)?;
        let (root_range, root) = self.index_root(head, wanted)?;
        let memory = self.memory()?;
        self.index_free_node(
            memory,
            head,
            root_range.start,
            root.levels - 1,
            0,
            root.state != IndexRootState::OnDemand,
            &mut 0,
        );
        let root_slot = self.slot(head)?;
        self.free_index_slot(root_slot);
        Ok(())
    }

    /// [`Self::release_index`] for an eager root of `pages` pages.
    pub(super) fn release_eager_index(
        &mut self,
        head: FrameRoleIdentity,
        wanted: RootUse,
        pages: u64,
    ) -> Result<(), FrameRoleError> {
        match self.index_root(head, wanted) {
            Ok((_, root)) if root.pages == pages => self.release_index(head, wanted),
            Ok(_) => Err(FrameRoleError::WrongRole),
            Err(error) => Err(error),
        }
    }

    /// Frees every frame below the checked node at `node`, children first.
    /// Under an eager root (`runs`) each run, and under an on-demand root a
    /// large run, is freed at the first entry naming it; the entries after
    /// it, which name it too, are passed by (`last` is the run last freed).
    #[allow(
        clippy::too_many_arguments,
        reason = "one recursive walk carries the root, the node's place and the last run freed"
    )]
    fn index_free_node(
        &mut self,
        memory: &'static dyn IndexMemory,
        head: FrameRoleIdentity,
        node: u64,
        level: u8,
        first_page: u64,
        runs: bool,
        last: &mut u64,
    ) {
        let span = entry_span(level);
        for entry in 0..INDEX_FANOUT as usize {
            let raw = memory.read(node, entry);
            if raw == 0 || (level == 0 && raw == *last) {
                continue;
            }
            let entry_first = first_page + entry as u64 * span;
            let place = if level == 0 {
                entry_first
            } else {
                node_place(entry_first, level - 1)
            };
            let (identity, range, _) = self
                .index_entry(head, raw, level != 0, place, EntryRule::freed(level, runs))
                .expect("a checked index stays whole while it is freed");
            if level != 0 {
                self.index_free_node(
                    memory,
                    head,
                    range.start,
                    level - 1,
                    entry_first,
                    runs,
                    last,
                );
            } else {
                *last = raw;
            }
            let slot = self.slot(identity).expect("a checked entry is live");
            self.free_index_slot(slot);
        }
    }

    pub(super) fn free_index_slot(&mut self, slot: usize) {
        let range = self.run_at(slot).expect("a freed index frame is live");
        self.allocator
            .free_run(range)
            .expect("a live run frees: the boot free list is sized by the role slots (M1), and the buddy allocator links every page");
        self.vacate(slot);
    }

    /// Writes the entries of object pages `[first, first + count)` of the
    /// index `index` to name `run` (DW2 §12.11 part 2 item 3, second pass);
    /// every node on their paths is linked. `leaf` keeps the leaf last
    /// written, by its number, so a leaf is found once for the pages it
    /// holds.
    pub(super) fn write_run_entries(
        &mut self,
        index: &EagerIndex,
        run: FrameRoleIdentity,
        first: u64,
        count: u64,
        leaf: &mut Option<(u64, u64)>,
    ) {
        let end = first + count;
        let mut page = first;
        // One run of entries per leaf the pages reach.
        while page < end {
            let number = page / INDEX_FANOUT;
            let node = match *leaf {
                Some((known, node)) if known == number => node,
                Some(_) | None => {
                    let node = self.node_at(index, page, 0);
                    *leaf = Some((number, node));
                    node
                }
            };
            let segment_end = end.min((number + 1) * INDEX_FANOUT);
            #[allow(
                unsafe_code,
                reason = "the manager owns its index nodes exclusively under `&mut self`"
            )]
            // SAFETY: `node` is a leaf of this new index, which the manager
            // owns exclusively under `&mut self`; pages `[page, segment_end)`
            // lie in leaf `number`, so their entries lie in the node.
            unsafe {
                index.memory.write_run(
                    node,
                    (page % INDEX_FANOUT) as usize,
                    (segment_end - page) as usize,
                    run.raw,
                )
            };
            page = segment_end;
        }
    }

    /// The node of level `target` of the index `index` being built that
    /// holds object page `page`; it must be linked.
    pub(super) fn node_at(&self, index: &EagerIndex, page: u64, target: u8) -> u64 {
        let mut node = index.node;
        for level in (target + 1..index.levels).rev() {
            let span = entry_span(level);
            let first = page / span * span;
            let raw = index
                .memory
                .read(node, ((page / span) % INDEX_FANOUT) as usize);
            let (_, range, _) = self
                .index_entry(
                    index.root,
                    raw,
                    true,
                    node_place(first, level - 1),
                    EntryRule::Page,
                )
                .expect("a node an index being built has linked is whole");
            node = range.start;
        }
        node
    }

    /// Has `zero` clear pages `[first, end)` of the eager index allocation
    /// `root` of `pages` pages, run by run from `first` (DW2 §12.10 part 2
    /// item 5). `false` if a page fails or the root is not one.
    pub(super) fn zero_index_pages(
        &self,
        root: FrameRoleIdentity,
        pages: u64,
        first: u64,
        end: u64,
        zero: &mut dyn FnMut(u64) -> bool,
    ) -> bool {
        if !self
            .index_root(root, RootUse::Allocated)
            .is_ok_and(|(_, link)| link.pages == pages)
        {
            return false;
        }
        let mut page = first;
        while page < end {
            let Ok((_, Some((_, range, place)))) = self.index_walk(root, page, RootUse::Allocated)
            else {
                return false;
            };
            let stop = (place + range.page_count()).min(end);
            if !(page..stop).all(|page| zero(range.start + (page - place) * BASE_PAGE_SIZE)) {
                return false;
            }
            page = stop;
        }
        true
    }

    /// Makes a zeroed eager index allocation one object backing: its root
    /// changes state, one write (DW2 §12.10 part 2 item 5).
    pub(super) fn assume_index_zeroed(
        &mut self,
        allocation: BackingAllocation,
    ) -> Result<ObjectBackingGrant, GrantTransitionError<BackingAllocation>> {
        let head = allocation.head;
        let (range, link) = match self.index_root(head, RootUse::Allocated) {
            Ok(root) if root.1.pages == allocation.pages => root,
            Ok(_) => {
                return Err(GrantTransitionError::new(
                    FrameRoleError::WrongRole,
                    allocation,
                ));
            }
            Err(error) => return Err(GrantTransitionError::new(error, allocation)),
        };
        let slot = self.slot(head).expect("a root just read is live");
        self.replace_record(
            slot,
            RoleRecord {
                range,
                role: FrameRole::IndexRoot(IndexRootLink {
                    state: IndexRootState::Eager,
                    ..link
                }),
            },
        );
        Ok(ObjectBackingGrant {
            identity: BackingIdentity(head),
            range,
            kind: ObjectBackingKind::AllocatorIndexed,
            pages: allocation.pages,
            runs: allocation.runs,
        })
    }

    /// Every index node, committed page and eager run is reached from
    /// exactly one root's walk, and every eager root is whole.
    #[cfg(test)]
    pub(super) fn check_indexes(&self) -> Result<(), FrameRoleError> {
        let mut linked = 0_u64;
        let mut reached = 0_u64;
        for (slot, entry) in self.slot_views() {
            let Some(record) = entry.record else {
                continue;
            };
            match record.role {
                FrameRole::IndexNode(_) | FrameRole::ObjectPage(_) => linked += 1,
                FrameRole::IndexRoot(_) => {
                    let identity = self.identity(slot, entry.generation)?;
                    reached += self
                        .index_count(identity, RootUse::Any)
                        .map_err(|_| FrameRoleError::InvariantViolation)?;
                }
                FrameRole::AllocatedUninitialized
                | FrameRole::Zeroed
                | FrameRole::BackingAllocated(_)
                | FrameRole::ObjectBacking(_)
                | FrameRole::ArchitectureBootstrap(_)
                | FrameRole::TableCandidate { .. }
                | FrameRole::PageTable { .. }
                | FrameRole::External(_)
                | FrameRole::ExternalDeviceMmio
                | FrameRole::RoleTableStorage => {}
            }
        }
        if linked != reached {
            return Err(FrameRoleError::InvariantViolation);
        }
        Ok(())
    }
}

/// An eager index being built, for linking its runs' nodes and entries.
pub(super) struct EagerIndex {
    pub(super) memory: &'static dyn IndexMemory,
    pub(super) root: FrameRoleIdentity,
    /// The root node's physical address.
    pub(super) node: u64,
    pub(super) levels: u8,
}

/// What a count of an eager root's entries has seen, in page order.
#[derive(Clone, Copy, Default)]
struct RunScan {
    /// Whether the root is being freed: its first entry may then lie
    /// inside a run, past page 0, or there may be none.
    partial: bool,
    /// Whether the root is being built: its entries may then end before
    /// its pages do, at a run's end, or there may be none.
    building: bool,
    seen: bool,
    /// The page after the last entry seen.
    next: u64,
    /// The run the last entry named, and the page after its end.
    run: u64,
    run_end: u64,
}

impl RunScan {
    /// Whether the entries seen reach the end of an object of `pages`
    /// pages, or, while it is being built, the end of the last run; none
    /// at all only once a stepped release has freed them all, or before a
    /// building step has linked any.
    const fn whole(self, pages: u64) -> bool {
        if self.seen {
            self.next == self.run_end && (self.next == pages || self.building)
        } else {
            self.partial || self.building
        }
    }
}

#[cfg(test)]
#[path = "index_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "indexed_tests.rs"]
mod indexed_tests;

#[cfg(test)]
#[path = "place_tests.rs"]
mod place_tests;

#[cfg(test)]
#[path = "release_step_tests.rs"]
mod release_step_tests;

#[cfg(test)]
#[path = "decommit_step_tests.rs"]
mod decommit_step_tests;
