//! The journal's large leaf (DW2 large-memory plan §18.1 decisions 3, 4
//! and 6, §18.2, §18.3).
//!
//! A large plan is three entries: the PML4 and PDPT entries above the slot,
//! asserted or built as a 4 KiB plan's are, and its leaf mutation, in a
//! page directory of this root, whose replacement is a large leaf (a map)
//! or 0 (a clear). Its authorisation ([`OwnedPageTableJournal::authorize_large_leaf`])
//! names the object's large run, and is checked again at commit: the
//! object's entry at the slot's first page is the large run, it starts at
//! that page and at the leaf's frame, and so all 512 entries of the slot
//! name it (I1, I3). Its invalidation is the slot's base page, and an
//! `invlpg` of any address in a 2 MiB translation drops all of it.
//!
//! What may meet a large leaf, and how each handles one:
//! - a publish that changes any page of a slot a large leaf maps clears the
//!   leaf in its own journal ([`clear_large_leaf`], decision 4), with the
//!   pin span widened to the slot ([`widen_span`]); the 4 KiB walk that
//!   follows reads the cleared entry and finds no leaf (I2, I6);
//! - a touch finds it as [`TouchedLeaf::Large`] ([`touched_large_leaf`]);
//! - the user walk (`walk_user_leaf`) and the retiring root's teardown
//!   read it in their own files.

use super::super::{LARGE_PAGE_SIZE, MapError, PageTableRoot, decode_large_leaf, leaf_entry_large};
use super::publisher::{mapping_permissions, validate_mapping_batch};
use super::touched_leaf::TouchedLeaf;
use super::*;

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
    /// Authorises the next plan, a large one, to name `physical_start`,
    /// which must be the start of the large run of `backing` whose first
    /// object page is at `object_offset` (DW2 §18.2). A 4 KiB plan refuses
    /// this authorisation, and a large plan refuses any other.
    pub(crate) fn authorize_large_leaf(
        &mut self,
        backing: BackingIdentity,
        object_offset: u64,
        physical_start: u64,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        let mut cursor = BackingCursor::for_backing(self.leaf_cursor, backing);
        self.check_large_run(backing, &mut cursor, object_offset, physical_start, false)?;
        self.leaf_cursor = Some(cursor);
        self.leaf_authorization = Some(LeafAuthorization {
            cursor,
            object_offset,
            physical_start,
            large: Some(backing),
        });
        Ok(())
    }

    /// I1's object half: the page of `backing` at `object_offset` resolves,
    /// with `writable` checked as a 4 KiB leaf's is, to `physical_start`,
    /// and it is the first page of a large run of `backing` that starts at
    /// `physical_start`: one `ObjectPage` slot of 512 pages, at an object
    /// page that is a multiple of 512, physically 2 MiB-aligned, named by
    /// every entry of its leaf (the index's I3, `check_indexes`).
    pub(super) fn check_large_run(
        &self,
        backing: BackingIdentity,
        cursor: &mut BackingCursor,
        object_offset: u64,
        physical_start: u64,
        writable: bool,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        self.check_leaf(cursor, object_offset, physical_start, writable)?;
        let first = object_offset / BASE_PAGE_SIZE;
        match self.roles.large_run_at(backing, first) {
            Ok(Some((start, place))) if start == physical_start && place == first => Ok(()),
            Ok(_) => Err(OwnedPageTableJournalError::FrameRole(
                FrameRoleError::WrongRole,
            )),
            Err(error) => Err(OwnedPageTableJournalError::FrameRole(error)),
        }
    }

    /// A large plan's leaf mutation, at a 2 MiB base page of the user half
    /// (I7): a clear, expecting a valid large leaf of `leaf` and replacing
    /// it with 0, or a map, expecting 0 and writing a valid large leaf of
    /// `leaf`. `decode_large_leaf` makes "valid": present, PS, user,
    /// no-execute (I1), not global, write-back, aligned. The caller has
    /// checked the mutation's table and index (a page directory of this
    /// root, the slot's entry) and `leaf` against the authorisation.
    ///
    /// No table of the path can lie inside the run: the run is one
    /// `ObjectPage` role slot over its 512 pages and every table is checked
    /// as a table role of this root, and a frame has one role.
    pub(super) fn check_large_leaf_mutation(
        &self,
        page: VirtualPage,
        mutation: EntryMutation,
        leaf: FrameAddress,
    ) -> Result<(), OwnedPageTableJournalError<T::Error>> {
        let invalid = Err(OwnedPageTableJournalError::InvalidPlan);
        if !page.is_user_half() || !page.address().is_multiple_of(LARGE_PAGE_SIZE) {
            return invalid;
        }
        let decodes_to_leaf =
            |entry: u64| decode_large_leaf(entry, self.physical_limit) == Ok(leaf);
        let shaped = if mutation.replacement() == 0 {
            mutation.compare_mask() == !(super::super::ACCESSED | super::super::DIRTY)
                && mutation.preserve_mask() == 0
                && decodes_to_leaf(mutation.expected())
        } else {
            mutation.expected() == 0
                && mutation.compare_mask() == u64::MAX
                && mutation.preserve_mask() == 0
                && decodes_to_leaf(mutation.replacement())
        };
        if shaped { Ok(()) } else { invalid }
    }
}

/// Clears, in `journal`, the large leaf mapping the slot of `address`, if
/// one does (DW2 §18.1 decision 4, I2): `Ok(true)` when a clear is staged,
/// `Ok(false)` when the slot has no large leaf. `mapping` is the `before`
/// mapping at `address`, on demand. The clear is authorised as the large
/// run of `mapping`'s object at the slot: the slot must lie wholly inside
/// `mapping` (I1), and a leaf that does not is `FrameMismatch`, as a 4 KiB
/// leaf of another frame is. The clear takes no candidate and no frame
/// (I6); the caller has room for one page's plan, and a clear stages three
/// entries and one invalidation.
pub(super) fn clear_large_leaf<
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
>(
    root: &PageTableRoot,
    journal: &mut OwnedPageTableJournal<
        '_,
        '_,
        T,
        RANGE_CAPACITY,
        ROLE_CAPACITY,
        CANDIDATE_CAPACITY,
        ENTRY_CAPACITY,
        INVALIDATION_CAPACITY,
    >,
    mapping: &Mapping,
    address: u64,
) -> Result<bool, X86AddressSpacePublishError<T::Error>>
where
    T: AtomicPageTableTarget,
{
    let page =
        VirtualPage::new(address).map_err(|_| X86AddressSpacePublishError::InvalidMapping)?;
    let Some((frame, _)) = root
        .large_leaf_at(journal, page)
        .map_err(X86AddressSpacePublishError::Map)?
    else {
        return Ok(false);
    };
    let slot = address & !(LARGE_PAGE_SIZE - 1);
    let object_offset = slot_object_offset(mapping, slot)
        .ok_or(X86AddressSpacePublishError::Map(MapError::FrameMismatch))?;
    journal
        .authorize_large_leaf(
            mapping.backing().backing_identity(),
            object_offset,
            frame.address(),
        )
        .map_err(X86AddressSpacePublishError::Journal)?;
    let slot_page =
        VirtualPage::new(slot).map_err(|_| X86AddressSpacePublishError::InvalidMapping)?;
    match root.clear_large_page(journal, slot_page) {
        Ok(removed) if removed == frame => Ok(true),
        // `large_leaf_at` and the clear read the same entry in one
        // journal; a different frame is a broken journal.
        Ok(_) => Err(X86AddressSpacePublishError::Map(MapError::FrameMismatch)),
        Err(error) => {
            journal.clear_leaf_authorization();
            Err(X86AddressSpacePublishError::Map(error))
        }
    }
}

/// Stages in `journal` the large leaf of the 2 MiB slot at `slot` of
/// `mapping` (DW2 §18.1 decisions 2 and 6), for the large serve. Each check
/// is I1's, made here again under the hold that publishes, whatever the
/// serve decided:
/// - the mapping is valid for this address space and region (the caller
///   checked it with `validate_mapping_batch`);
/// - `slot` is a 2 MiB base and the slot lies wholly inside `mapping`, so
///   inside the object (`slot_object_offset`), else `InvalidMapping`;
/// - the slot's object offset is a multiple of 2 MiB: the address agrees
///   with the object offset modulo 2 MiB, else `InvalidMapping`;
/// - the backing is on demand, else `InvalidMapping`;
/// - the object's entries at the slot are one large run whose first page is
///   the slot's (`large_run_at`), else `FrameRole(Absent)`;
/// - the leaf is non-executable, write-back, user, in the user half, and the
///   slot's page-directory entry is 0 (`map_large_page`, I7), with at most
///   the PDPT and PD built from the journal's candidates;
/// - the journal checks the plan against the authorisation, the run again
///   and the leaf's writability at commit (`validate_plan`).
///
/// Nothing is staged on an error.
pub(super) fn publish_large_leaf<
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
>(
    root: &PageTableRoot,
    journal: &mut OwnedPageTableJournal<
        '_,
        '_,
        T,
        RANGE_CAPACITY,
        ROLE_CAPACITY,
        CANDIDATE_CAPACITY,
        ENTRY_CAPACITY,
        INVALIDATION_CAPACITY,
    >,
    mapping: &Mapping,
    slot: u64,
) -> Result<(), X86AddressSpacePublishError<T::Error>>
where
    T: AtomicPageTableTarget,
{
    let invalid = || X86AddressSpacePublishError::InvalidMapping;
    if !slot.is_multiple_of(LARGE_PAGE_SIZE) {
        return Err(invalid());
    }
    let object_offset = slot_object_offset(mapping, slot).ok_or_else(invalid)?;
    if !object_offset.is_multiple_of(LARGE_PAGE_SIZE) {
        return Err(invalid());
    }
    let backing = mapping.backing().backing_identity();
    if !journal.roles().is_on_demand(backing) {
        return Err(invalid());
    }
    let first = object_offset / BASE_PAGE_SIZE;
    let physical_start = match journal.roles().large_run_at(backing, first) {
        Ok(Some((start, place))) if place == first => start,
        Ok(_) => {
            return Err(X86AddressSpacePublishError::FrameRole(
                FrameRoleError::Absent,
            ));
        }
        Err(error) => return Err(X86AddressSpacePublishError::FrameRole(error)),
    };
    let page = VirtualPage::new(slot).map_err(|_| invalid())?;
    journal
        .authorize_large_leaf(backing, object_offset, physical_start)
        .map_err(X86AddressSpacePublishError::Journal)?;
    let staged = journal
        .candidate_addresses_above(root, page, 1)
        .map_err(X86AddressSpacePublishError::Journal)
        .and_then(|(candidates, count)| {
            root.map_large_page(
                journal,
                page,
                physical_start,
                mapping_permissions(mapping),
                &candidates[..count],
            )
            .map_err(X86AddressSpacePublishError::Map)
        });
    if staged.is_err() {
        journal.clear_leaf_authorization();
    }
    staged
}

/// The object offset of the 2 MiB slot at `slot` in `mapping`, when the
/// slot lies wholly inside `mapping` (I1); `None` otherwise or on overflow.
fn slot_object_offset(mapping: &Mapping, slot: u64) -> Option<u64> {
    let end = mapping.virtual_start().checked_add(mapping.byte_len())?;
    let slot_end = slot.checked_add(LARGE_PAGE_SIZE)?;
    if slot < mapping.virtual_start() || slot_end > end {
        return None;
    }
    (slot - mapping.virtual_start()).checked_add(mapping.backing().object_offset())
}

/// `span`, as `(start, byte_len)`, widened at either end to the 2 MiB slot
/// there when a large leaf maps that slot (DW2 §18.2, I2): clearing it
/// takes away the translations of the slot's pages outside the changed
/// ones, so a user pin on any of them must refuse the publish. Large
/// leaves wholly inside the span need nothing. Reads only.
pub(super) fn widen_span<
    T,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
    const CANDIDATE_CAPACITY: usize,
    const ENTRY_CAPACITY: usize,
    const INVALIDATION_CAPACITY: usize,
>(
    root: &PageTableRoot,
    journal: &mut OwnedPageTableJournal<
        '_,
        '_,
        T,
        RANGE_CAPACITY,
        ROLE_CAPACITY,
        CANDIDATE_CAPACITY,
        ENTRY_CAPACITY,
        INVALIDATION_CAPACITY,
    >,
    (start, byte_len): (u64, u64),
) -> Result<(u64, u64), X86AddressSpacePublishError<T::Error>>
where
    T: AtomicPageTableTarget,
{
    let invalid = || X86AddressSpacePublishError::InvalidMapping;
    let end = start.checked_add(byte_len).ok_or_else(invalid)?;
    let last = end.checked_sub(BASE_PAGE_SIZE).ok_or_else(invalid)?;
    let mut has_leaf = |address: u64| {
        let page = VirtualPage::new(address).map_err(|_| invalid())?;
        root.large_leaf_at(journal, page)
            .map(|leaf| leaf.is_some())
            .map_err(X86AddressSpacePublishError::Map)
    };
    let widened_start = if has_leaf(start)? {
        start & !(LARGE_PAGE_SIZE - 1)
    } else {
        start
    };
    let widened_end = if has_leaf(last)? {
        (last & !(LARGE_PAGE_SIZE - 1))
            .checked_add(LARGE_PAGE_SIZE)
            .ok_or_else(invalid)?
    } else {
        end
    };
    Ok((widened_start, widened_end - widened_start))
}

/// What a touch at `page` of `mapping` finds where the walk met a PS entry
/// `entry` in this root's page directory (DW2 §18.2): `TouchedLeaf::Large`
/// when it is exactly the large leaf this mapping's run gets there, which
/// the serve answers as already present. Checked as a present 4 KiB leaf
/// is (`present_leaf` and `write_touched_leaf`'s checks): a valid large
/// leaf (else `InvalidPath`), a path without a repeated table (else
/// `InvalidPath`) and of this root's own tables (else the role error), the
/// mapping valid for this address space and region; then I1: the slot lies
/// wholly in the mapping, the backing is on demand, the object's entries
/// there are one large run starting at the leaf's frame, and the leaf is
/// exactly `leaf_entry_large` of that frame with the mapping's permissions
/// apart from the accessed and dirty bits. Anything else is `FrameMismatch`.
#[allow(
    clippy::too_many_arguments,
    reason = "the walk hands over what it read and what it authenticated"
)]
#[cfg_attr(
    not(all(target_os = "none", target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "the live fault gate's walk is its only caller outside tests"
    )
)]
pub(super) fn touched_large_leaf<'p, E, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>(
    roles: &FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    address_space: AddressSpaceKey,
    region: RegionKey,
    mapping: &Mapping,
    page: VirtualPage,
    entry: u64,
    limit: PhysicalAddressLimit,
    revisits: bool,
    unauthenticated: Option<FrameRoleError>,
) -> Result<TouchedLeaf<'p>, X86AddressSpacePublishError<E>> {
    let mismatch = || X86AddressSpacePublishError::Map(MapError::FrameMismatch);
    let frame = decode_large_leaf(entry, limit)
        .map_err(|()| X86AddressSpacePublishError::Map(MapError::InvalidPath))?;
    if revisits {
        return Err(X86AddressSpacePublishError::Map(MapError::InvalidPath));
    }
    if let Some(error) = unauthenticated {
        return Err(X86AddressSpacePublishError::Journal(
            OwnedPageTableJournalError::FrameRole(error),
        ));
    }
    validate_mapping_batch(roles, address_space, region, core::slice::from_ref(mapping))?;
    let address = page.address();
    if address < mapping.virtual_start() || address - mapping.virtual_start() >= mapping.byte_len()
    {
        return Err(X86AddressSpacePublishError::InvalidMapping);
    }
    let backing = mapping.backing().backing_identity();
    let slot = address & !(LARGE_PAGE_SIZE - 1);
    let object_offset = slot_object_offset(mapping, slot).ok_or_else(mismatch)?;
    if !roles.is_on_demand(backing) || !object_offset.is_multiple_of(BASE_PAGE_SIZE) {
        return Err(mismatch());
    }
    let first = object_offset / BASE_PAGE_SIZE;
    match roles.large_run_at(backing, first) {
        Ok(Some((start, place))) if start == frame.address() && place == first => {}
        Ok(_) => return Err(mismatch()),
        Err(error) => return Err(X86AddressSpacePublishError::FrameRole(error)),
    }
    let ignored = super::super::ACCESSED | super::super::DIRTY;
    if entry & !ignored != leaf_entry_large(frame, mapping_permissions(mapping)) {
        return Err(mismatch());
    }
    Ok(TouchedLeaf::Large { frame, entry })
}

/// Counts `cleared` large leaves a published journal cleared, for the
/// step report's `fault-large cleared=` (DW2 §18.2).
pub(super) fn report_cleared(cleared: u64) {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    if cleared != 0 {
        crate::arch::x86_64::step_report::large_leaves_cleared(cleared);
    }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    let _ = cleared;
}
