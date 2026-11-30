//! Fixed-capacity atomic journal for x86 page-table publication.
//!
//! Planning reads observe an in-memory overlay. No target entry changes until
//! [`PageTableJournal::publish`] revalidates every original observation and
//! submits one atomic child-before-parent write batch. SMP consumers place the
//! resulting [`X86AddressSpacePublisher`] beneath the portable
//! [`CoherentAddressSpacePublisher`](crate::memory::address_region::CoherentAddressSpacePublisher);
//! that adapter closes root residency before this journal writes and withholds
//! mapping lease release until the exact generation's resident-CPU
//! acknowledgements complete.

use super::{
    CommitError, EntryAssertion, EntryMutation, FrameAddress, MAX_MUTATIONS, MAX_PATH_ASSERTIONS,
    MutationPlan, PageTableTransaction, PhysicalAddressLimit, VirtualPage, decode_intermediate,
    decode_intermediate_any,
};
use crate::memory::address_region::{
    AddressSpaceKey, AddressSpacePublisher, Mapping, RegionKey, publisher_seal,
};
use crate::memory::frame_roles::{
    BackingCursor, BackingIdentity, FrameRoleError, FrameRoleManager, StagedTableCommit,
    TableCandidateGrant, TableCommitParent, TableIdentity, TableLevel,
};

#[path = "journal/large_leaf.rs"]
mod large_leaf;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
#[path = "journal/pin_tracked.rs"]
mod pin_tracked;
#[path = "journal/publisher.rs"]
mod publisher;
#[path = "journal/touched_leaf.rs"]
mod touched_leaf;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub(crate) use pin_tracked::{PinTrackedError, PinTrackedTarget};

use crate::memory::physical::BASE_PAGE_SIZE;
pub(crate) use publisher::{X86AddressSpacePublishError, X86AddressSpacePublisher};
#[cfg(test)]
use publisher::{first_mapping_start, mapping_at, next_boundary, next_mapping_start};
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub(crate) use touched_leaf::TouchedLeaf;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use touched_leaf::{TouchedLeafPlace, TouchedLeafWriter};

const ENTRY_COUNT: usize = 512;

pub(super) mod target_seal {
    pub trait Sealed {}
}

/// The architecture-owned final publication boundary beneath the journal.
///
/// # Safety
///
/// An implementation must serialize one page-table root for the complete
/// borrow, and `apply` must either publish every supplied write followed by
/// every invalidation or return an error with every owned-root entry unchanged
/// and no requested mapping invalidation or other mapping-visible TLB effect.
/// An error may follow private scratch-leaf CAS and private-window `invlpg`
/// maintenance only when that scratch state is fully restored before return.
/// Writes are supplied child-before-parent and never contain duplicate
/// locations.
///
/// The unsafe boundary which pairs a target with a publisher must additionally
/// attest that this serialization domain is the exact supplied root and
/// address-space authority domain. This trait cannot introspect that identity.
///
/// `zero_table_frame` must, on success, leave all 512 entries of `frame`
/// zero: the publisher then hands the frame to the role manager as zeroed.
///
/// `apply_if_empty` must read the one entry it names and, only when that
/// read is 0, store the write, with nothing of this target between the
/// read and the store. When the entry read is nonzero it stores nothing
/// and has no TLB effect. On an error every owned-root entry is unchanged,
/// as for `apply`. It invalidates nothing, so it is only for a store into
/// an entry that must be empty (empty to present needs no invalidation).
#[allow(
    unsafe_code,
    reason = "atomic page-table writes and TLB invalidation are architecture facts"
)]
pub(crate) unsafe trait AtomicPageTableTarget: target_seal::Sealed {
    type Error;

    fn read_entry(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error>;

    fn apply(
        &mut self,
        writes: &[JournalWrite],
        invalidations: &[VirtualPage],
    ) -> Result<(), Self::Error>;

    /// Zeroes a freshly allocated frame that the publisher turns into a
    /// table candidate between batches (DW2 M4).
    fn zero_table_frame(&mut self, frame: FrameAddress) -> Result<(), Self::Error>;

    /// Keeps `[start, start + byte_len)` closed to new user pins across
    /// every `apply` until `end_mutation_span`, so a mapping published in
    /// batches can always be undone (DW2 M4). Each `apply` meanwhile must
    /// lie inside the span. A target without pins has nothing to hold.
    fn begin_mutation_span(&mut self, _start: u64, _byte_len: u64) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Ends the span `begin_mutation_span` opened.
    fn end_mutation_span(&mut self) {}

    /// Stores `write`, with no invalidation, only if its entry reads 0, and
    /// returns `None`; otherwise returns `Some` of the entry it read and
    /// stores nothing (DW2 §15.2: a touched leaf is stored only while it is
    /// still empty). See the trait's safety contract.
    ///
    /// This default reads with `read_entry` and stores with `apply`, so it
    /// meets the contract for any target whose `read_entry` and `apply`
    /// meet theirs, given that the caller holds the target, and so nothing
    /// of it runs between the two. A target whose `apply` already reads the
    /// location before it stores may override it to make that one read.
    fn apply_if_empty(&mut self, write: JournalWrite) -> Result<Option<u64>, Self::Error> {
        let found = self.read_entry(write.table(), write.index())?;
        if found != 0 {
            return Ok(Some(found));
        }
        self.apply(&[write], &[]).map(|()| None)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JournalWrite {
    table: FrameAddress,
    index: usize,
    value: u64,
}

impl JournalWrite {
    pub(super) const fn new(table: FrameAddress, index: usize, value: u64) -> Self {
        Self {
            table,
            index,
            value,
        }
    }

    #[cfg(test)]
    pub(crate) const fn test_new(table: FrameAddress, index: usize, value: u64) -> Self {
        Self::new(table, index, value)
    }

    pub(crate) const fn table(self) -> FrameAddress {
        self.table
    }

    pub(crate) const fn index(self) -> usize {
        self.index
    }

    pub(crate) const fn value(self) -> u64 {
        self.value
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PageTableJournalError<E> {
    Access(E),
    Capacity,
    Conflict,
    InvalidIndex,
}

#[derive(Clone, Copy)]
struct EntryState {
    table: FrameAddress,
    index: usize,
    expected: u64,
    compare_mask: u64,
    replacement: u64,
    preserve_mask: u64,
    logical: u64,
    written: bool,
}

const EMPTY_ENTRY: EntryState = EntryState {
    table: FrameAddress(0),
    index: 0,
    expected: 0,
    compare_mask: 0,
    replacement: 0,
    preserve_mask: 0,
    logical: 0,
    written: false,
};

#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        dead_code,
        reason = "the host library build has no caller: the kernel target's live paging state creates the storage"
    )
)]
const EMPTY_PAGE: VirtualPage = VirtualPage(0);
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        dead_code,
        reason = "the host library build has no caller: the kernel target's live paging state creates the storage"
    )
)]
const EMPTY_WRITE: JournalWrite = JournalWrite {
    table: FrameAddress(0),
    index: 0,
    value: 0,
};

/// The arrays a journal stages into and publishes from. A journal borrows
/// them rather than owning them, so one large enough for a whole job-sized
/// mapping never lives on a kernel stack (Deepwyrm D7): the live paging state
/// keeps one in static storage, used only beneath the paging lock P.
pub(crate) struct JournalStorage<const ENTRY_CAPACITY: usize, const INVALIDATION_CAPACITY: usize> {
    entries: [EntryState; ENTRY_CAPACITY],
    invalidations: [VirtualPage; INVALIDATION_CAPACITY],
    /// `publish`'s revalidated entry values, by entry.
    actual: [u64; ENTRY_CAPACITY],
    /// `publish`'s write batch.
    writes: [JournalWrite; ENTRY_CAPACITY],
    /// Staged entries by (table, index): each bucket holds the journal
    /// generation that wrote it in its high half and one more than the slot
    /// of its newest entry in its low half (zero for none), and `next`
    /// chains each entry to the one staged before it in the same bucket. A
    /// bucket from another generation is empty, so a new journal clears
    /// nothing. Lookups walk a chain instead of every staged entry, which
    /// made a full batch quadratic (DW2 §10.6, probe 14).
    buckets: [u64; ENTRY_CAPACITY],
    next: [u32; ENTRY_CAPACITY],
    generation: u32,
}

#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        dead_code,
        reason = "the host library build has no caller: the kernel target's live paging state creates the storage"
    )
)]
impl<const ENTRY_CAPACITY: usize, const INVALIDATION_CAPACITY: usize>
    JournalStorage<ENTRY_CAPACITY, INVALIDATION_CAPACITY>
{
    pub(crate) const fn new() -> Self {
        Self {
            entries: [EMPTY_ENTRY; ENTRY_CAPACITY],
            invalidations: [EMPTY_PAGE; INVALIDATION_CAPACITY],
            actual: [0; ENTRY_CAPACITY],
            writes: [EMPTY_WRITE; ENTRY_CAPACITY],
            buckets: [0; ENTRY_CAPACITY],
            next: [0; ENTRY_CAPACITY],
            generation: 0,
        }
    }

    /// Starts a new journal's generation; every bucket is then empty.
    fn begin(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            // Wrapped: buckets of the generation about to be reused go.
            self.buckets.fill(0);
            self.generation = 1;
        }
    }

    fn head(&self, bucket: usize) -> u32 {
        let value = self.buckets[bucket];
        if (value >> 32) as u32 == self.generation {
            value as u32
        } else {
            0
        }
    }

    fn set_head(&mut self, bucket: usize, link: u32) {
        self.buckets[bucket] = (u64::from(self.generation) << 32) | u64::from(link);
    }

    fn bucket(table: FrameAddress, index: usize) -> usize {
        // Table frames are page aligned, so their low bits carry nothing.
        let key = (table.0 >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ index as u64;
        (key % ENTRY_CAPACITY as u64) as usize
    }

    /// The slot of the staged entry for (`table`, `index`) among the first
    /// `count`, if there is one.
    fn find(&self, count: usize, table: FrameAddress, index: usize) -> Option<usize> {
        if ENTRY_CAPACITY == 0 {
            return None;
        }
        let mut link = self.head(Self::bucket(table, index));
        while link != 0 {
            let slot = link as usize - 1;
            let entry = &self.entries[slot];
            if slot < count && entry.table == table && entry.index == index {
                return Some(slot);
            }
            link = self.next[slot];
        }
        None
    }

    /// Links a newly staged `slot` into its bucket.
    fn link(&mut self, slot: usize) {
        let bucket = Self::bucket(self.entries[slot].table, self.entries[slot].index);
        self.next[slot] = self.head(bucket);
        self.set_head(bucket, slot as u32 + 1);
    }

    /// Unlinks the newest staged `slot`, which heads its bucket.
    fn unlink(&mut self, slot: usize) {
        let bucket = Self::bucket(self.entries[slot].table, self.entries[slot].index);
        debug_assert_eq!(self.head(bucket), slot as u32 + 1);
        self.set_head(bucket, self.next[slot]);
    }

    /// Initializes storage in place, so no whole-value temporary exists on
    /// the caller's stack.
    ///
    /// # Safety
    ///
    /// `storage` is valid for writes of one whole `Self`.
    #[allow(
        unsafe_code,
        reason = "zero-fills the storage in place; all-zero bytes are its empty value"
    )]
    pub(crate) unsafe fn init_in_place(storage: *mut Self) {
        // SAFETY: the caller makes `storage` valid for writes of one `Self`. Every field is an
        // array of integers, integer newtypes and one `bool`, so all-zero bytes are a valid value,
        // and exactly `EMPTY_ENTRY`, `EMPTY_PAGE`, `EMPTY_WRITE` and 0.
        unsafe { storage.write_bytes(0, 1) }
    }
}

/// The page tables a new mapping of `byte_len` bytes may have to create, by
/// level, for a map to prepare as candidates (Deepwyrm D7). A range touches at
/// most one more table at each level than it spans, since it need not start
/// on a table boundary, so a page needs six and 16 MiB thirteen. `None` when
/// they would not fit `capacity`.
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        dead_code,
        reason = "the host library build has no caller: the kernel target's map syscall sizes its candidates"
    )
)]
pub(crate) fn table_candidates_for(
    byte_len: u64,
    capacity: usize,
) -> Option<[(TableLevel, usize); 3]> {
    const PT_SPAN: u64 = 512 * BASE_PAGE_SIZE;
    const PD_SPAN: u64 = 512 * PT_SPAN;
    const PDPT_SPAN: u64 = 512 * PD_SPAN;
    let tables = |span: u64| -> Option<usize> {
        usize::try_from(byte_len.div_ceil(span))
            .ok()?
            .checked_add(1)
    };
    let levels = [
        (TableLevel::Pdpt, tables(PDPT_SPAN)?),
        (TableLevel::Pd, tables(PD_SPAN)?),
        (TableLevel::Pt, tables(PT_SPAN)?),
    ];
    let total = levels
        .iter()
        .try_fold(0_usize, |total, (_, count)| total.checked_add(*count))?;
    (total <= capacity).then_some(levels)
}

/// The existing entries one staged plan may change: each assertion and each
/// mutation touches at most one.
const UNDO_CAPACITY: usize = MAX_PATH_ASSERTIONS + MAX_MUTATIONS;

/// The entries one page's plan observes or writes, one per level.
const PAGE_PLAN_ENTRIES: usize = 4;

/// One unpublished journal over an exclusively borrowed atomic target.
pub(crate) struct PageTableJournal<
    'a,
    T,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
> {
    target: &'a mut T,
    storage: &'a mut JournalStorage<ENTRY_CAPACITY, INVALIDATION_CAPACITY>,
    entry_count: usize,
    invalidation_count: usize,
    /// While a plan stages, the entries below this count existed before it,
    /// and `undo` keeps the first value of each one it changes, so a failed
    /// plan restores them without copying the whole journal.
    undo_base: Option<usize>,
    undo: [(usize, EntryState); UNDO_CAPACITY],
    undo_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnedPageTableJournalError<E> {
    Target(E),
    JournalCapacity,
    JournalConflict,
    FrameRole(FrameRoleError),
    InvalidCandidateEntry { level_index: usize, entry: u64 },
    InvalidPlan,
    UnauthorizedLeaf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TableReference {
    Committed(TableIdentity),
    Candidate(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CandidateUse {
    candidate_slot: usize,
    level: TableLevel,
    parent: TableReference,
}

const EMPTY_CANDIDATE_USE: CandidateUse = CandidateUse {
    candidate_slot: usize::MAX,
    level: TableLevel::Pml4,
    parent: TableReference::Candidate(usize::MAX),
};

#[derive(Clone, Copy)]
struct LeafAuthorization {
    /// At the authorized page's run, so the recheck is one step.
    cursor: BackingCursor,
    object_offset: u64,
    physical_start: u64,
    /// `Some(backing)` for a large leaf's authorisation
    /// ([`OwnedPageTableJournal::authorize_large_leaf`]): only a large
    /// plan accepts it, and a large plan accepts nothing else (DW2 §18.2).
    large: Option<BackingIdentity>,
}

/// A role-authenticated journal for exactly one committed four-level root.
///
/// Candidate grants remain in the caller-owned pool on every pre-publication
/// error. Successful target publication is immediately followed by infallible
/// frame-role publication while the manager remains exclusively borrowed.
pub(crate) struct OwnedPageTableJournal<
    'a,
    'target,
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
> {
    journal: PageTableJournal<'target, T, ENTRY_CAPACITY, INVALIDATION_CAPACITY>,
    roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    root: TableIdentity,
    physical_limit: PhysicalAddressLimit,
    candidates: &'a mut [Option<TableCandidateGrant>; CANDIDATE_CAPACITY],
    uses: [CandidateUse; CANDIDATE_CAPACITY],
    use_count: usize,
    leaf_authorization: Option<LeafAuthorization>,
    /// Where the last authorized leaf's backing page was: leaves are
    /// authorized in address order, so successive pages of one mapping cost
    /// one step each (DW2 M3 review D1).
    leaf_cursor: Option<BackingCursor>,
}

impl<
    'a,
    'target,
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
>
    OwnedPageTableJournal<
        'a,
        'target,
        T,
        RANGE_CAPACITY,
        ROLE_CAPACITY,
        CANDIDATE_CAPACITY,
        ENTRY_CAPACITY,
        INVALIDATION_CAPACITY,
    >
where
    T: AtomicPageTableTarget,
{
    pub(crate) fn new(
        target: &'target mut T,
        storage: &'target mut JournalStorage<ENTRY_CAPACITY, INVALIDATION_CAPACITY>,
        roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
        root: TableIdentity,
        physical_limit: PhysicalAddressLimit,
        candidates: &'a mut [Option<TableCandidateGrant>; CANDIDATE_CAPACITY],
    ) -> Result<Self, FrameRoleError> {
        roles.validate_table_identity(root)?;
        if root.level() != TableLevel::Pml4 {
            return Err(FrameRoleError::WrongRole);
        }
        Ok(Self {
            journal: PageTableJournal::new(target, storage),
            roles,
            root,
            physical_limit,
            candidates,
            uses: [EMPTY_CANDIDATE_USE; CANDIDATE_CAPACITY],
            use_count: 0,
            leaf_authorization: None,
            leaf_cursor: None,
        })
    }

    /// Authorizes the next leaf to name `physical_start`, which must be the
    /// page of `backing` at `object_offset` (DW2 M3: a backing may be
    /// several runs, so the page is resolved through its chain).
    pub(crate) fn authorize_leaf(
        &mut self,
        backing: BackingIdentity,
        object_offset: u64,
        physical_start: u64,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        let mut cursor = BackingCursor::for_backing(self.leaf_cursor, backing);
        self.check_leaf(&mut cursor, object_offset, physical_start)?;
        self.leaf_cursor = Some(cursor);
        self.leaf_authorization = Some(LeafAuthorization {
            cursor,
            object_offset,
            physical_start,
            large: None,
        });
        Ok(())
    }

    /// The role manager this journal holds, for resolving object pages.
    pub(crate) fn roles(&self) -> &FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY> {
        self.roles
    }

    /// The target this journal publishes to.
    pub(super) fn target_mut(&mut self) -> &mut T {
        self.journal.target
    }

    /// Whether one more page surely fits: every page's plan stages exactly
    /// `PAGE_PLAN_ENTRIES` entries and one invalidation (DW2 M4).
    pub(super) fn has_room_for_page(&self) -> bool {
        self.journal.entry_count + PAGE_PLAN_ENTRIES <= ENTRY_CAPACITY
            && self.journal.invalidation_count < INVALIDATION_CAPACITY
    }

    fn check_leaf(
        &self,
        cursor: &mut BackingCursor,
        object_offset: u64,
        physical_start: u64,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        let page = self
            .roles
            .resolve_at(cursor, object_offset)
            .map_err(OwnedPageTableJournalError::FrameRole)?;
        if page.physical_start != physical_start {
            return Err(OwnedPageTableJournalError::FrameRole(
                FrameRoleError::WrongRole,
            ));
        }
        Ok(())
    }

    pub(crate) fn clear_leaf_authorization(&mut self) {
        self.leaf_authorization = None;
    }

    pub(crate) fn candidate_addresses_for_page(
        &mut self,
        root: &super::PageTableRoot,
        page: VirtualPage,
    ) -> Result<([u64; 3], usize), OwnedPageTableJournalError<T::Error>> {
        self.candidate_addresses_above(root, page, 0)
    }

    /// The candidates a plan whose leaf is at `leaf_level` (0: a page
    /// table's, 1: a page directory's, DW2 §18.2) needs at `page`: one for
    /// each table missing below the first empty entry above the leaf.
    pub(super) fn candidate_addresses_above(
        &mut self,
        root: &super::PageTableRoot,
        page: VirtualPage,
        leaf_level: usize,
    ) -> Result<([u64; 3], usize), OwnedPageTableJournalError<T::Error>> {
        let mut addresses = [0_u64; 3];
        let mut count = 0;
        let mut current = root.frame();
        let lowest = leaf_level + 1;
        for level_index in (lowest..=3).rev() {
            let entry = self
                .journal
                .read_entry(current, page.index(level_index))
                .map_err(journal_error)?;
            if entry == 0 {
                for missing_parent_level in (lowest..=level_index).rev() {
                    let needed = level_for_index(missing_parent_level - 1);
                    let candidate = self
                        .candidates
                        .iter()
                        .enumerate()
                        .find(|(slot, candidate)| {
                            !self.uses[..self.use_count]
                                .iter()
                                .any(|used| used.candidate_slot == *slot)
                                && !addresses[..count].iter().any(|address| {
                                    candidate.as_ref().is_some_and(|candidate| {
                                        candidate.physical_start() == *address
                                    })
                                })
                                && candidate.as_ref().is_some_and(|candidate| {
                                    candidate.owner() == self.root.owner()
                                        && candidate.level() == needed
                                })
                        });
                    let Some((_, candidate)) = candidate else {
                        return Ok((addresses, count));
                    };
                    addresses[count] = candidate
                        .as_ref()
                        .expect("selected candidate slot is populated")
                        .physical_start();
                    count += 1;
                }
                return Ok((addresses, count));
            }
            current = decode_intermediate_any(entry, self.physical_limit)
                .map_err(|_| OwnedPageTableJournalError::InvalidCandidateEntry {
                    level_index,
                    entry,
                })?
                .0;
        }
        Ok((addresses, count))
    }

    pub(crate) fn publish(mut self) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        self.roles
            .validate_table_identity(self.root)
            .map_err(OwnedPageTableJournalError::FrameRole)?;

        let mut staged: [Option<StagedTableCommit>; CANDIDATE_CAPACITY] =
            [const { None }; CANDIDATE_CAPACITY];
        for use_index in (0..self.use_count).rev() {
            let candidate_use = self.uses[use_index];
            let grant = self.candidates[candidate_use.candidate_slot]
                .take()
                .expect("validated candidate remains in its exclusive pool slot");
            let parent = match candidate_use.parent {
                TableReference::Committed(parent) => TableCommitParent::Committed(parent),
                TableReference::Candidate(parent_slot) => {
                    let parent = self.candidates[parent_slot]
                        .as_ref()
                        .expect("reverse staging retains every candidate parent");
                    TableCommitParent::Candidate(parent)
                }
            };
            match self.roles.stage_table_commit(grant, Some(parent)) {
                Ok(commit) => staged[use_index] = Some(commit),
                Err(error) => {
                    let role_error = error.error();
                    self.candidates[candidate_use.candidate_slot] = Some(error.into_grant());
                    self.restore_staged(&mut staged);
                    return Err(OwnedPageTableJournalError::FrameRole(role_error));
                }
            }
        }

        if let Err(error) = self.journal.publish() {
            self.restore_staged(&mut staged);
            return Err(journal_error(error));
        }

        for commit in staged[..self.use_count].iter_mut() {
            let commit = commit
                .take()
                .expect("every used candidate has one staged role commit");
            let _ = self.roles.publish_staged_table(commit);
        }
        Ok(())
    }

    fn restore_staged(&mut self, staged: &mut [Option<StagedTableCommit>; CANDIDATE_CAPACITY]) {
        for (use_index, commit) in staged[..self.use_count].iter_mut().enumerate() {
            let Some(commit) = commit.take() else {
                continue;
            };
            let slot = self.uses[use_index].candidate_slot;
            assert!(
                self.candidates[slot].is_none(),
                "staged candidate pool slot changed before rollback"
            );
            self.candidates[slot] = Some(commit.into_candidate());
        }
    }

    fn validate_plan(
        &mut self,
        plan: &MutationPlan,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        // A 4 KiB plan's leaf is in a page table (level 0) and its path has
        // three ancestor entries; a large plan's leaf is in a page directory
        // (level 1) and its path has two (DW2 §18.2). No other level is a
        // plan's.
        let leaf_level = plan.leaf_level();
        if leaf_level > 1
            || plan.root().address() != self.root.physical_start()
            || plan.mutations().is_empty()
            || plan.assertions().len() + plan.mutations().len() != PAGE_PLAN_ENTRIES - leaf_level
            || plan.new_tables().len() >= plan.mutations().len()
        {
            return Err(OwnedPageTableJournalError::InvalidPlan);
        }
        self.roles
            .validate_table_identity(self.root)
            .map_err(OwnedPageTableJournalError::FrameRole)?;

        let authorization = self
            .leaf_authorization
            .ok_or(OwnedPageTableJournalError::UnauthorizedLeaf)?;
        let leaf = plan
            .leaf_data()
            .ok_or(OwnedPageTableJournalError::UnauthorizedLeaf)?;
        if leaf.address() != authorization.physical_start {
            return Err(OwnedPageTableJournalError::UnauthorizedLeaf);
        }
        let leaf_mutation = *plan
            .mutations()
            .last()
            .ok_or(OwnedPageTableJournalError::InvalidPlan)?;
        let mut cursor = authorization.cursor;
        // A large authorisation authorises only a large plan, and a large
        // plan only with one: its leaf and its run are checked again here,
        // at commit (I1).
        match (authorization.large, leaf_level) {
            (None, 0) => self.check_leaf(
                &mut cursor,
                authorization.object_offset,
                authorization.physical_start,
            )?,
            (Some(backing), 1) => {
                self.check_large_leaf_mutation(plan.page(), leaf_mutation, leaf)?;
                self.check_large_run(
                    backing,
                    &mut cursor,
                    authorization.object_offset,
                    authorization.physical_start,
                )?;
            }
            _ => return Err(OwnedPageTableJournalError::UnauthorizedLeaf),
        }

        let ancestor_mutations = &plan.mutations()[..plan.mutations().len() - 1];
        let mut assertion_index = 0;
        let mut mutation_index = 0;
        let mut new_table_index = 0;
        let mut current = TableReference::Committed(self.root);
        let mut current_address = self.root.physical_start();
        for level_index in (leaf_level + 1..=3).rev() {
            let page_index = plan.page().index(level_index);
            let assertion_matches = plan.assertions().get(assertion_index).is_some_and(|entry| {
                entry.table().address() == current_address && entry.index() == page_index
            });
            let mutation_matches = ancestor_mutations.get(mutation_index).is_some_and(|entry| {
                entry.table().address() == current_address && entry.index() == page_index
            });
            if assertion_matches == mutation_matches {
                return Err(OwnedPageTableJournalError::InvalidPlan);
            }

            let child_level = level_for_index(level_index - 1);
            if assertion_matches {
                let assertion = plan.assertions()[assertion_index];
                let (frame, entry_user) =
                    decode_intermediate_any(assertion.expected(), self.physical_limit)
                        .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
                if plan.page().is_user_half() && !entry_user {
                    return Err(OwnedPageTableJournalError::InvalidPlan);
                }
                let child = self.table_reference(frame.address(), child_level)?;
                self.validate_parent(current, child)?;
                current = child;
                current_address = frame.address();
                assertion_index += 1;
                continue;
            }

            let mutation = ancestor_mutations[mutation_index];
            mutation_index += 1;
            if mutation.expected() == 0 {
                if mutation.compare_mask() != u64::MAX || mutation.preserve_mask() != 0 {
                    return Err(OwnedPageTableJournalError::InvalidPlan);
                }
                let frame = decode_intermediate(
                    mutation.replacement(),
                    plan.page().is_user_half(),
                    self.physical_limit,
                )
                .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
                if plan.new_tables().get(new_table_index) != Some(&frame) {
                    return Err(OwnedPageTableJournalError::InvalidPlan);
                }
                let slot = self.candidate_slot(frame.address(), child_level)?;
                self.record_candidate_use(slot, child_level, current)?;
                current = TableReference::Candidate(slot);
                current_address = frame.address();
                new_table_index += 1;
                continue;
            }

            if !plan.page().is_user_half()
                || mutation.compare_mask() != !super::ACCESSED
                || mutation.preserve_mask() != super::ACCESSED
                || mutation.replacement() != (mutation.expected() & !super::ACCESSED) | super::USER
            {
                return Err(OwnedPageTableJournalError::InvalidPlan);
            }
            let (before, before_user) =
                decode_intermediate_any(mutation.expected(), self.physical_limit)
                    .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
            let after = decode_intermediate(mutation.replacement(), true, self.physical_limit)
                .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
            if before_user || before != after {
                return Err(OwnedPageTableJournalError::InvalidPlan);
            }
            let child = self.table_reference(after.address(), child_level)?;
            self.validate_parent(current, child)?;
            current = child;
            current_address = after.address();
        }

        if assertion_index != plan.assertions().len()
            || mutation_index != ancestor_mutations.len()
            || new_table_index != plan.new_tables().len()
        {
            return Err(OwnedPageTableJournalError::InvalidPlan);
        }

        if leaf_mutation.table().address() != current_address
            || leaf_mutation.index() != plan.page().index(leaf_level)
            || (leaf_mutation.expected() | leaf_mutation.replacement()) & super::GLOBAL != 0
            || self.table_level(current)? != level_for_index(leaf_level)
        {
            return Err(OwnedPageTableJournalError::InvalidPlan);
        }
        Ok(())
    }

    fn candidate_slot(
        &self,
        physical_start: u64,
        level: TableLevel,
    ) -> Result<usize, OwnedPageTableJournalError<T::Error>> {
        self.candidates
            .iter()
            .position(|candidate| {
                candidate.as_ref().is_some_and(|candidate| {
                    candidate.physical_start() == physical_start
                        && candidate.owner() == self.root.owner()
                        && candidate.level() == level
                })
            })
            .ok_or(OwnedPageTableJournalError::InvalidPlan)
    }

    fn record_candidate_use(
        &mut self,
        candidate_slot: usize,
        level: TableLevel,
        parent: TableReference,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        if let Some(existing) = self.uses[..self.use_count]
            .iter()
            .find(|candidate| candidate.candidate_slot == candidate_slot)
        {
            return if existing.level == level && existing.parent == parent {
                Ok(())
            } else {
                Err(OwnedPageTableJournalError::InvalidPlan)
            };
        }
        if self.use_count == CANDIDATE_CAPACITY {
            return Err(OwnedPageTableJournalError::JournalCapacity);
        }
        self.uses[self.use_count] = CandidateUse {
            candidate_slot,
            level,
            parent,
        };
        self.use_count += 1;
        Ok(())
    }

    fn table_reference(
        &self,
        physical_start: u64,
        level: TableLevel,
    ) -> Result<TableReference, OwnedPageTableJournalError<T::Error>> {
        if let Some(candidate) = self.uses[..self.use_count].iter().find(|candidate| {
            candidate.level == level
                && self.candidates[candidate.candidate_slot]
                    .as_ref()
                    .is_some_and(|grant| grant.physical_start() == physical_start)
        }) {
            return Ok(TableReference::Candidate(candidate.candidate_slot));
        }
        self.roles
            .table_identity(self.root.owner(), level, physical_start)
            .map(TableReference::Committed)
            .map_err(OwnedPageTableJournalError::FrameRole)
    }

    fn validate_parent(
        &self,
        parent: TableReference,
        child: TableReference,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        match (parent, child) {
            (TableReference::Committed(parent), TableReference::Committed(child)) => self
                .roles
                .validate_table_child(parent, child)
                .map_err(OwnedPageTableJournalError::FrameRole),
            (_, TableReference::Candidate(slot)) => {
                let candidate = self.uses[..self.use_count]
                    .iter()
                    .find(|candidate| candidate.candidate_slot == slot)
                    .ok_or(OwnedPageTableJournalError::InvalidPlan)?;
                if candidate.parent == parent {
                    Ok(())
                } else {
                    Err(OwnedPageTableJournalError::InvalidPlan)
                }
            }
            (TableReference::Candidate(_), TableReference::Committed(_)) => {
                Err(OwnedPageTableJournalError::InvalidPlan)
            }
        }
    }

    /// Checks that every table on `page`'s present path is this root's own,
    /// at its level and under its parent, as a plan's walked entries are
    /// checked. A read-only walk that finds a present leaf trusts nothing
    /// until this passes (DW2 §5.3a: a root never links another owner's
    /// table).
    pub(super) fn validate_present_path(
        &mut self,
        page: VirtualPage,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        let mut current = TableReference::Committed(self.root);
        let mut current_address = self.root.physical_start();
        for level_index in (1..=3).rev() {
            let table = FrameAddress::new(current_address, self.physical_limit)
                .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
            let entry = self
                .journal
                .read_entry(table, page.index(level_index))
                .map_err(journal_error)?;
            let frame = decode_intermediate(entry, page.is_user_half(), self.physical_limit)
                .map_err(|_| OwnedPageTableJournalError::InvalidPlan)?;
            let child = self.table_reference(frame.address(), level_for_index(level_index - 1))?;
            self.validate_parent(current, child)?;
            current = child;
            current_address = frame.address();
        }
        Ok(())
    }

    fn table_level(
        &self,
        table: TableReference,
    ) -> Result<TableLevel, OwnedPageTableJournalError<T::Error>> {
        match table {
            TableReference::Committed(table) => Ok(table.level()),
            TableReference::Candidate(slot) => self.uses[..self.use_count]
                .iter()
                .find(|candidate| candidate.candidate_slot == slot)
                .map(|candidate| candidate.level)
                .ok_or(OwnedPageTableJournalError::InvalidPlan),
        }
    }
}

impl<
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
> PageTableTransaction
    for OwnedPageTableJournal<
        '_,
        '_,
        T,
        RANGE_CAPACITY,
        ROLE_CAPACITY,
        CANDIDATE_CAPACITY,
        ENTRY_CAPACITY,
        INVALIDATION_CAPACITY,
    >
where
    T: AtomicPageTableTarget,
{
    type Error = OwnedPageTableJournalError<T::Error>;

    fn read_entry(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error> {
        self.journal.read_entry(table, index).map_err(journal_error)
    }

    fn commit(&mut self, plan: &MutationPlan) -> Result<(), CommitError<Self::Error>> {
        let saved_uses = self.uses;
        let saved_use_count = self.use_count;
        if self.validate_plan(plan).is_err() {
            self.uses = saved_uses;
            self.use_count = saved_use_count;
            self.leaf_authorization = None;
            return Err(CommitError::TableClaimRejected);
        }
        let result = self.journal.commit(plan).map_err(|error| match error {
            CommitError::Access(error) => CommitError::Access(journal_error(error)),
            CommitError::JournalConflict => CommitError::JournalConflict,
            CommitError::TableClaimRejected => CommitError::TableClaimRejected,
        });
        self.leaf_authorization = None;
        if result.is_err() {
            self.uses = saved_uses;
            self.use_count = saved_use_count;
        }
        result
    }
}

fn journal_error<E>(error: PageTableJournalError<E>) -> OwnedPageTableJournalError<E> {
    match error {
        PageTableJournalError::Access(error) => OwnedPageTableJournalError::Target(error),
        PageTableJournalError::Capacity | PageTableJournalError::InvalidIndex => {
            OwnedPageTableJournalError::JournalCapacity
        }
        PageTableJournalError::Conflict => OwnedPageTableJournalError::JournalConflict,
    }
}

const fn level_for_index(index: usize) -> TableLevel {
    match index {
        3 => TableLevel::Pml4,
        2 => TableLevel::Pdpt,
        1 => TableLevel::Pd,
        0 => TableLevel::Pt,
        _ => panic!("invalid four-level page-table index"),
    }
}

impl<'a, T, const ENTRY_CAPACITY: usize, const INVALIDATION_CAPACITY: usize>
    PageTableJournal<'a, T, ENTRY_CAPACITY, INVALIDATION_CAPACITY>
where
    T: AtomicPageTableTarget,
{
    /// An empty journal staging into `storage`, whatever it held before.
    pub(crate) fn new(
        target: &'a mut T,
        storage: &'a mut JournalStorage<ENTRY_CAPACITY, INVALIDATION_CAPACITY>,
    ) -> Self {
        // Entries left by an earlier journal are not this one's.
        storage.begin();
        Self {
            target,
            storage,
            entry_count: 0,
            invalidation_count: 0,
            undo_base: None,
            undo: [(0, EMPTY_ENTRY); UNDO_CAPACITY],
            undo_count: 0,
        }
    }

    /// Revalidates all original observations and atomically publishes the
    /// complete journal. The target remains unchanged on every returned error.
    pub(crate) fn publish(&mut self) -> Result<(), PageTableJournalError<T::Error>> {
        let storage = &mut *self.storage;
        for index in 0..self.entry_count {
            let entry = storage.entries[index];
            let value = self
                .target
                .read_entry(entry.table, entry.index)
                .map_err(PageTableJournalError::Access)?;
            if value & entry.compare_mask != entry.expected & entry.compare_mask {
                return Err(PageTableJournalError::Conflict);
            }
            storage.actual[index] = value;
        }

        let mut write_count = 0;
        for index in (0..self.entry_count).rev() {
            let entry = storage.entries[index];
            if !entry.written {
                continue;
            }
            storage.writes[write_count] = JournalWrite {
                table: entry.table,
                index: entry.index,
                value: entry.replacement | (storage.actual[index] & entry.preserve_mask),
            };
            write_count += 1;
        }
        self.target
            .apply(
                &storage.writes[..write_count],
                &storage.invalidations[..self.invalidation_count],
            )
            .map_err(PageTableJournalError::Access)
    }

    fn logical_entry(
        &mut self,
        table: FrameAddress,
        index: usize,
    ) -> Result<u64, PageTableJournalError<T::Error>> {
        if index >= ENTRY_COUNT {
            return Err(PageTableJournalError::InvalidIndex);
        }
        if let Some(slot) = self.storage.find(self.entry_count, table, index) {
            return Ok(self.storage.entries[slot].logical);
        }
        self.target
            .read_entry(table, index)
            .map_err(PageTableJournalError::Access)
    }

    fn stage_plan(&mut self, plan: &MutationPlan) -> Result<(), PageTableJournalError<T::Error>> {
        let original_entry_count = self.entry_count;
        let original_invalidation_count = self.invalidation_count;
        self.undo_base = Some(original_entry_count);
        self.undo_count = 0;

        let result = self.stage_plan_inner(plan);
        self.undo_base = None;
        if result.is_err() {
            // Entries and invalidations added by the plan are dropped by the
            // counts; existing entries it changed get their first values back.
            while self.undo_count != 0 {
                self.undo_count -= 1;
                let (slot, entry) = self.undo[self.undo_count];
                self.storage.entries[slot] = entry;
            }
            // The plan's own entries head their buckets: unlink them newest
            // first.
            for slot in (original_entry_count..self.entry_count).rev() {
                self.storage.unlink(slot);
            }
            self.entry_count = original_entry_count;
            self.invalidation_count = original_invalidation_count;
        }
        result
    }

    /// Keeps `slot`'s current value for the staging plan's rollback, if the
    /// slot existed before the plan and this is its first change.
    fn remember(&mut self, slot: usize) -> Result<(), PageTableJournalError<T::Error>> {
        let Some(base) = self.undo_base else {
            return Ok(());
        };
        if slot >= base
            || self.undo[..self.undo_count]
                .iter()
                .any(|(kept, _)| *kept == slot)
        {
            return Ok(());
        }
        if self.undo_count == UNDO_CAPACITY {
            return Err(PageTableJournalError::Capacity);
        }
        self.undo[self.undo_count] = (slot, self.storage.entries[slot]);
        self.undo_count += 1;
        Ok(())
    }

    fn stage_plan_inner(
        &mut self,
        plan: &MutationPlan,
    ) -> Result<(), PageTableJournalError<T::Error>> {
        for assertion in plan.assertions().iter().copied() {
            self.stage_assertion(assertion)?;
        }
        for mutation in plan.mutations().iter().copied() {
            self.stage_mutation(mutation)?;
        }
        if !self.storage.invalidations[..self.invalidation_count].contains(&plan.page()) {
            if self.invalidation_count == INVALIDATION_CAPACITY {
                return Err(PageTableJournalError::Capacity);
            }
            self.storage.invalidations[self.invalidation_count] = plan.page();
            self.invalidation_count += 1;
        }
        Ok(())
    }

    fn stage_assertion(
        &mut self,
        assertion: EntryAssertion,
    ) -> Result<(), PageTableJournalError<T::Error>> {
        let logical = self.logical_entry(assertion.table(), assertion.index())?;
        if logical & assertion.compare_mask() != assertion.expected() & assertion.compare_mask() {
            return Err(PageTableJournalError::Conflict);
        }
        self.record_observation(
            assertion.table(),
            assertion.index(),
            assertion.expected(),
            assertion.compare_mask(),
            logical,
        )?;
        Ok(())
    }

    fn stage_mutation(
        &mut self,
        mutation: EntryMutation,
    ) -> Result<(), PageTableJournalError<T::Error>> {
        let logical = self.logical_entry(mutation.table(), mutation.index())?;
        if logical & mutation.compare_mask() != mutation.expected() & mutation.compare_mask() {
            return Err(PageTableJournalError::Conflict);
        }
        let slot = self.record_observation(
            mutation.table(),
            mutation.index(),
            mutation.expected(),
            mutation.compare_mask(),
            logical,
        )?;
        self.remember(slot)?;
        let entry = &mut self.storage.entries[slot];
        if entry.written {
            entry.replacement =
                mutation.replacement() | (entry.replacement & mutation.preserve_mask());
            entry.preserve_mask &= mutation.preserve_mask();
        } else {
            entry.replacement = mutation.replacement();
            entry.preserve_mask = mutation.preserve_mask();
            entry.written = true;
        }
        entry.logical = mutation.replacement() | (logical & mutation.preserve_mask());
        Ok(())
    }

    fn record_observation(
        &mut self,
        table: FrameAddress,
        index: usize,
        expected: u64,
        compare_mask: u64,
        logical: u64,
    ) -> Result<usize, PageTableJournalError<T::Error>> {
        if let Some(slot) = self.storage.find(self.entry_count, table, index) {
            let entry = self.storage.entries[slot];
            if !entry.written {
                let overlap = entry.compare_mask & compare_mask;
                if (entry.expected ^ expected) & overlap != 0 {
                    return Err(PageTableJournalError::Conflict);
                }
                self.remember(slot)?;
                let entry = &mut self.storage.entries[slot];
                entry.expected = (entry.expected & entry.compare_mask) | (expected & compare_mask);
                entry.compare_mask |= compare_mask;
            }
            return Ok(slot);
        }
        if self.entry_count == ENTRY_CAPACITY {
            return Err(PageTableJournalError::Capacity);
        }
        let slot = self.entry_count;
        self.storage.entries[slot] = EntryState {
            table,
            index,
            expected,
            compare_mask,
            replacement: 0,
            preserve_mask: 0,
            logical,
            written: false,
        };
        self.storage.link(slot);
        self.entry_count += 1;
        Ok(slot)
    }
}

impl<T, const ENTRY_CAPACITY: usize, const INVALIDATION_CAPACITY: usize> PageTableTransaction
    for PageTableJournal<'_, T, ENTRY_CAPACITY, INVALIDATION_CAPACITY>
where
    T: AtomicPageTableTarget,
{
    type Error = PageTableJournalError<T::Error>;

    fn read_entry(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error> {
        self.logical_entry(table, index)
    }

    fn commit(&mut self, plan: &MutationPlan) -> Result<(), CommitError<Self::Error>> {
        self.stage_plan(plan).map_err(|error| match error {
            PageTableJournalError::Conflict => CommitError::JournalConflict,
            PageTableJournalError::Capacity | PageTableJournalError::InvalidIndex => {
                CommitError::TableClaimRejected
            }
            PageTableJournalError::Access(error) => {
                CommitError::Access(PageTableJournalError::Access(error))
            }
        })
    }
}

#[cfg(test)]
mod tests;
