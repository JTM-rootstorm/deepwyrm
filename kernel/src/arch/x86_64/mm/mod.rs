//! Transactional four-level x86_64 page-table policy.
//!
//! Physical table access and publication are injected through
//! [`PageTableTransaction`]; after activation the live backend reaches
//! allocator frames through the direct map ([`direct_map`], DW2 M2).
//! The transaction backend is the only component allowed to publish entries:
//! it must serialize the owned root, authenticate and claim every new table
//! frame as zeroed and exclusive, revalidate the complete journal, apply it,
//! and invalidate the local translation before returning success.
//!
//! DW0-C mutates one BSP address space with maskable interrupts disabled. The
//! contract is intentionally not SMP-safe; cross-CPU shootdown is mandatory
//! before this interface can be used after secondary CPUs are online.

use crate::memory::physical::{BASE_PAGE_SIZE, PhysicalAddressLimit};

pub(crate) const AP_TRAMPOLINE_LIMIT: u64 = 0x10_0000;

pub(crate) mod direct_map;
mod journal;
pub(crate) mod table_map;
pub(crate) mod transition;

#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub(crate) use transition::ActiveRootSelection;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use transition::LiveActivePagingTarget;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unused_imports,
    reason = "the C2 one-shot activation facade is wired by later bootstrap sequencing"
)]
pub(crate) use transition::activate_bootstrap_deep_paging;
#[allow(
    unused_imports,
    reason = "the C2 activation typestate precedes its target-only CR3 backend"
)]
pub(crate) use transition::{
    ActivationCpuState, ActivationPrepareError, ActiveDeepPaging, Cr3ActivationTarget,
    InactiveRootAuthority, PreparedActivation,
};

#[cfg(test)]
pub(crate) use journal::OwnedPageTableJournalError;
#[allow(
    unused_imports,
    reason = "DW0-C exposes the sealed publisher before the live temporary mapper is wired"
)]
pub(crate) use journal::{
    AtomicPageTableTarget, JournalStorage, X86AddressSpacePublishError, X86AddressSpacePublisher,
    table_candidates_for,
};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use journal::{
    PinTrackedError, PinTrackedTarget, TouchedLeaf, TouchedLeafPlace, TouchedLeafWriter,
};
#[allow(
    unused_imports,
    reason = "the one-shot C1 claim is wired by the later bootstrap integration"
)]
pub(crate) use transition::claim_live_transition_mapper;
#[allow(
    unused_imports,
    reason = "the C1 linear facade and terminal handoff precede their C2 consumer"
)]
pub(crate) use transition::{LiveTransitionMapper, TransitionActivationHandoff};

const PAGE_SIZE: u64 = BASE_PAGE_SIZE;
const MAX_MUTATIONS: usize = 4;
const MAX_NEW_TABLES: usize = 3;
const MAX_PATH_ASSERTIONS: usize = 3;
const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const WRITE_THROUGH: u64 = 1 << 3;
const CACHE_DISABLE: u64 = 1 << 4;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const HUGE: u64 = 1 << 7;
const GLOBAL: u64 = 1 << 8;
const NO_EXECUTE: u64 = 1 << 63;
const SOFTWARE_LOW: u64 = 0b111 << 9;
const SOFTWARE_HIGH: u64 = 0x7ff << 52;
const LEAF_NON_PERMISSION_ATTRIBUTES: u64 =
    WRITE_THROUGH | CACHE_DISABLE | HUGE | GLOBAL | SOFTWARE_LOW | SOFTWARE_HIGH;
const PERMITTED_ENTRY_FLAGS: u64 = PRESENT
    | WRITABLE
    | USER
    | WRITE_THROUGH
    | CACHE_DISABLE
    | ACCESSED
    | DIRTY
    | HUGE
    | GLOBAL
    | SOFTWARE_LOW
    | SOFTWARE_HIGH
    | NO_EXECUTE;

/// Bytes one large user leaf maps: a page directory entry's span, 2 MiB
/// (DW2 §18.1 decision 3).
pub(crate) const LARGE_PAGE_SIZE: u64 = 512 * PAGE_SIZE;
/// Bits 12 to 20 of a large leaf: its PAT bit (12) and the address bits
/// below 2 MiB. Zero in every large leaf this kernel writes or accepts, so
/// a large leaf is write-back and its frame 2 MiB-aligned.
const LARGE_LOW_BITS: u64 = (LARGE_PAGE_SIZE - 1) & !(PAGE_SIZE - 1);

/// A checked physical base-page address. It is never dereferenced directly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct FrameAddress(u64);

impl FrameAddress {
    pub fn new(address: u64, limit: PhysicalAddressLimit) -> Result<Self, AddressError> {
        if address == 0 || !address.is_multiple_of(PAGE_SIZE) || address >= limit.exclusive() {
            return Err(AddressError::InvalidPhysicalFrame(address));
        }
        Ok(Self(address))
    }

    pub const fn address(self) -> u64 {
        self.0
    }
}

/// A canonical base-page virtual address in locked four-level paging mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct VirtualPage(u64);

impl VirtualPage {
    pub const fn new(address: u64) -> Result<Self, AddressError> {
        if address & (PAGE_SIZE - 1) != 0 || !is_canonical(address) {
            return Err(AddressError::InvalidVirtualPage(address));
        }
        Ok(Self(address))
    }

    pub const fn containing(address: u64) -> Result<Self, AddressError> {
        if !is_canonical(address) {
            return Err(AddressError::InvalidVirtualPage(address));
        }
        Ok(Self(address & !(PAGE_SIZE - 1)))
    }

    pub const fn address(self) -> u64 {
        self.0
    }

    const fn index(self, level: usize) -> usize {
        ((self.0 >> (12 + level * 9)) & 0x1ff) as usize
    }

    pub const fn is_user_half(self) -> bool {
        self.0 < 0x0000_8000_0000_0000
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressError {
    InvalidPhysicalFrame(u64),
    InvalidVirtualPage(u64),
    InvalidPhysicalWidth(u8),
    FourLevelPagingRequired,
    NoExecuteRequired,
    WriteProtectRequired,
    InterruptsMustBeDisabled,
}

/// One validated x86_64 paging fact shared with sanitization and allocation.
/// The target-specific CPUID/control-register boundary supplies these inputs;
/// portable callers cannot independently select a page-table width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagingCapabilities {
    physical_limit: PhysicalAddressLimit,
}

impl PagingCapabilities {
    #[allow(
        dead_code,
        reason = "used by the target-only bootstrap observer and host policy tests"
    )]
    fn validate(
        max_physical_address_bits: u8,
        four_level_paging: bool,
        no_execute_enabled: bool,
        write_protect_enabled: bool,
    ) -> Result<Self, AddressError> {
        if !four_level_paging {
            return Err(AddressError::FourLevelPagingRequired);
        }
        if !no_execute_enabled {
            return Err(AddressError::NoExecuteRequired);
        }
        if !write_protect_enabled {
            return Err(AddressError::WriteProtectRequired);
        }
        let physical_limit = PhysicalAddressLimit::from_address_bits(max_physical_address_bits)
            .map_err(|_| AddressError::InvalidPhysicalWidth(max_physical_address_bits))?;
        Ok(Self { physical_limit })
    }

    pub const fn physical_limit(self) -> PhysicalAddressLimit {
        self.physical_limit
    }
}

/// Observes the locked bootstrap CPU state and produces the only production
/// paging-capability token.
///
/// # Safety
///
/// The caller must be the BSP on the non-reentrant early entry path, before
/// any AP is started, with CPL0 and maskable interrupts already disabled. No
/// caller may cache the returned fact across a CPU-mode transition.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "audited CPUID/control-register observation at the early x86 paging boundary"
)]
#[allow(
    dead_code,
    reason = "consumed by the pending owned-CR3 transaction backend in DW0-C"
)]
pub(crate) unsafe fn observe_bootstrap_paging_capabilities()
-> Result<PagingCapabilities, AddressError> {
    use core::arch::asm;
    use core::arch::x86_64::__cpuid;

    let highest_extended = __cpuid(0x8000_0000).eax;
    if highest_extended < 0x8000_0008 {
        return Err(AddressError::InvalidPhysicalWidth(0));
    }
    let max_physical_address_bits = (__cpuid(0x8000_0008).eax & 0xff) as u8;
    let cr0: u64;
    let cr4: u64;
    let rflags: u64;
    let efer_low: u32;
    let efer_high: u32;
    // SAFETY: privileged register reads are confined to the documented CPL0
    // bootstrap boundary and do not mutate architectural state.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        asm!(
            "rdmsr",
            in("ecx") 0xc000_0080_u32,
            out("eax") efer_low,
            out("edx") efer_high,
            options(nomem, nostack, preserves_flags),
        );
    }
    let efer = u64::from(efer_low) | (u64::from(efer_high) << 32);
    if rflags & (1 << 9) != 0 {
        return Err(AddressError::InterruptsMustBeDisabled);
    }
    PagingCapabilities::validate(
        max_physical_address_bits,
        cr4 & (1 << 12) == 0,
        efer & (1 << 11) != 0,
        cr0 & (1 << 16) != 0,
    )
}

/// Requested effective permissions. x86_64 supports only R, RW, and RX here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingPermissions {
    pub user: bool,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    /// Device registers: PCD|PWT with PAT clear, which the boot PAT check
    /// guarantees selects strong uncacheable (PA3 = UC).
    pub uncached: bool,
}

impl MappingPermissions {
    pub const USER_READ_ONLY: Self = Self {
        user: true,
        readable: true,
        writable: false,
        executable: false,
        uncached: false,
    };
    pub const USER_READ_WRITE: Self = Self {
        user: true,
        readable: true,
        writable: true,
        executable: false,
        uncached: false,
    };
    pub const KERNEL_READ_EXECUTE: Self = Self {
        user: false,
        readable: true,
        writable: false,
        executable: true,
        uncached: false,
    };
    pub const KERNEL_READ_WRITE: Self = Self {
        user: false,
        readable: true,
        writable: true,
        executable: false,
        uncached: false,
    };
}

/// One expected-old/new entry mutation in an atomic publication request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryMutation {
    table: FrameAddress,
    index: usize,
    expected: u64,
    compare_mask: u64,
    replacement: u64,
    preserve_mask: u64,
}

impl EntryMutation {
    pub const fn table(self) -> FrameAddress {
        self.table
    }
    pub const fn index(self) -> usize {
        self.index
    }
    pub const fn expected(self) -> u64 {
        self.expected
    }
    pub const fn compare_mask(self) -> u64 {
        self.compare_mask
    }
    pub const fn replacement(self) -> u64 {
        self.replacement
    }
    pub const fn preserve_mask(self) -> u64 {
        self.preserve_mask
    }
}

const EMPTY_FRAME: FrameAddress = FrameAddress(0);
const EMPTY_MUTATION: EntryMutation = EntryMutation {
    table: EMPTY_FRAME,
    index: 0,
    expected: 0,
    compare_mask: u64::MAX,
    replacement: 0,
    preserve_mask: 0,
};

/// An unchanged ancestor entry that must still reach the journaled leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryAssertion {
    table: FrameAddress,
    index: usize,
    expected: u64,
    compare_mask: u64,
}

impl EntryAssertion {
    pub const fn table(self) -> FrameAddress {
        self.table
    }
    pub const fn index(self) -> usize {
        self.index
    }
    pub const fn expected(self) -> u64 {
        self.expected
    }
    pub const fn compare_mask(self) -> u64 {
        self.compare_mask
    }
}

const EMPTY_ASSERTION: EntryAssertion = EntryAssertion {
    table: EMPTY_FRAME,
    index: 0,
    expected: 0,
    compare_mask: u64::MAX,
};

/// Complete one-page publication plan supplied to the serialized backend.
pub struct MutationPlan {
    root: FrameAddress,
    page: VirtualPage,
    leaf_data: Option<FrameAddress>,
    assertions: [EntryAssertion; MAX_PATH_ASSERTIONS],
    assertion_count: usize,
    mutations: [EntryMutation; MAX_MUTATIONS],
    mutation_count: usize,
    new_tables: [FrameAddress; MAX_NEW_TABLES],
    new_table_count: usize,
    /// The level of the table its leaf mutation is in: 0, a page table's
    /// 4 KiB leaf; 1, a page directory's large leaf (DW2 §18.2).
    leaf_level: usize,
}

impl MutationPlan {
    pub const fn root(&self) -> FrameAddress {
        self.root
    }
    pub const fn page(&self) -> VirtualPage {
        self.page
    }
    pub fn mutations(&self) -> &[EntryMutation] {
        &self.mutations[..self.mutation_count]
    }
    pub fn new_tables(&self) -> &[FrameAddress] {
        &self.new_tables[..self.new_table_count]
    }
    pub const fn leaf_data(&self) -> Option<FrameAddress> {
        self.leaf_data
    }
    pub fn assertions(&self) -> &[EntryAssertion] {
        &self.assertions[..self.assertion_count]
    }
    /// The level of the table holding the leaf: 0 for a 4 KiB leaf in a
    /// page table, 1 for a large leaf in a page directory (DW2 §18.2). Its
    /// path has `3 - leaf_level` ancestor entries.
    pub const fn leaf_level(&self) -> usize {
        self.leaf_level
    }

    fn empty(root: FrameAddress, page: VirtualPage) -> Self {
        Self {
            root,
            page,
            leaf_data: None,
            assertions: [EMPTY_ASSERTION; MAX_PATH_ASSERTIONS],
            assertion_count: 0,
            mutations: [EMPTY_MUTATION; MAX_MUTATIONS],
            mutation_count: 0,
            new_tables: [EMPTY_FRAME; MAX_NEW_TABLES],
            new_table_count: 0,
            leaf_level: 0,
        }
    }

    fn push_mutation(&mut self, mutation: EntryMutation) {
        debug_assert!(self.mutation_count < MAX_MUTATIONS);
        self.mutations[self.mutation_count] = mutation;
        self.mutation_count += 1;
    }

    fn push_new_table(&mut self, frame: FrameAddress) {
        debug_assert!(self.new_table_count < MAX_NEW_TABLES);
        self.new_tables[self.new_table_count] = frame;
        self.new_table_count += 1;
    }

    fn push_assertion(&mut self, assertion: EntryAssertion) {
        debug_assert!(self.assertion_count < MAX_PATH_ASSERTIONS);
        self.assertions[self.assertion_count] = assertion;
        self.assertion_count += 1;
    }
}

/// Backend failure before any page-table state may be considered committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitError<E> {
    Access(E),
    JournalConflict,
    TableClaimRejected,
}

/// Serialized access and atomic publication for one owned page-table root.
///
/// `commit` must first authenticate `plan.root` as the uniquely owned active
/// root for this serialization domain and every journal table as a table
/// reachable from it or a newly claimed child. It must reject `leaf_data` if
/// that frame has a table role anywhere in the owned address space.
///
/// It must then, under one root-mutation lock: revalidate every mutation with
/// `(actual & compare_mask) == (expected & compare_mask)`; prove every
/// `new_table` is allocator-issued, zeroed, exclusive, and not already linked;
/// apply child-table entries before publishing their parent links while
/// preserving `actual & preserve_mask`; execute a local invalidation for
/// `plan.page`; and only then return success. Any
/// error must leave entries and frame claims exactly unchanged. Callers must
/// keep all candidate frames allocated until the result is known.
pub trait PageTableTransaction {
    type Error;

    fn read_entry(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error>;
    fn commit(&mut self, plan: &MutationPlan) -> Result<(), CommitError<Self::Error>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError<E> {
    Access(E),
    CommitConflict,
    TableClaimRejected,
    PageZero,
    UserKernelSplit,
    WritableExecutable,
    UnsupportedPermission,
    ExistingMapping,
    MissingMapping,
    ParentConflict,
    InvalidPath,
    InsufficientTableFrames,
    FrameMismatch,
}

/// A four-level root whose state can change only through an atomic backend.
#[derive(Debug, Eq, PartialEq)]
pub struct PageTableRoot {
    frame: FrameAddress,
    capabilities: PagingCapabilities,
}

impl PageTableRoot {
    /// Establishes ownership of one inactive or serialized active root.
    ///
    /// # Safety
    ///
    /// `physical_start` must name a committed, typed PML4 exclusively owned by
    /// this address-space instance. The caller must retain that unique root
    /// ownership in its architecture binding and must not make the root active
    /// before publishing H0 residency. Every later table access must use the
    /// one serialization domain bound to that exact root. The DW0-C caller
    /// additionally keeps APs offline and IF clear during bootstrap mutation;
    /// a runtime child caller instead supplies a fresh inactive root, copies
    /// only the lifetime-pinned supervisor half, and publishes it solely
    /// through the H0 root-switch transaction.
    #[allow(
        unsafe_code,
        reason = "audited ownership transfer for an architecture page-table root"
    )]
    #[allow(
        dead_code,
        reason = "DW0-C target transaction backend will become the sole root constructor"
    )]
    pub(crate) unsafe fn from_owned_root(
        physical_start: u64,
        capabilities: PagingCapabilities,
    ) -> Result<Self, AddressError> {
        Ok(Self {
            frame: FrameAddress::new(physical_start, capabilities.physical_limit())?,
            capabilities,
        })
    }

    pub const fn frame(&self) -> FrameAddress {
        self.frame
    }

    pub const fn physical_limit(&self) -> PhysicalAddressLimit {
        self.capabilities.physical_limit()
    }

    /// Maps one base page. Candidate table frames are consumed only by a
    /// successful backend commit; unused candidates remain caller-owned.
    pub fn map_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        physical_start: u64,
        permissions: MappingPermissions,
        candidate_tables: &[u64],
    ) -> Result<(), MapError<A::Error>> {
        validate_mapping(page, permissions).map_err(policy_error)?;
        let physical_limit = self.physical_limit();
        let data =
            FrameAddress::new(physical_start, physical_limit).map_err(|_| MapError::InvalidPath)?;
        if data == self.frame {
            return Err(MapError::InvalidPath);
        }
        let mut candidates = [EMPTY_FRAME; MAX_NEW_TABLES];
        if candidate_tables.len() > MAX_NEW_TABLES {
            return Err(MapError::InvalidPath);
        }
        for (index, address) in candidate_tables.iter().copied().enumerate() {
            let frame =
                FrameAddress::new(address, physical_limit).map_err(|_| MapError::InvalidPath)?;
            if frame == self.frame || frame == data || candidates[..index].contains(&frame) {
                return Err(MapError::InvalidPath);
            }
            candidates[index] = frame;
        }

        let mut plan = MutationPlan::empty(self.frame, page);
        let mut current = self.frame;
        let mut current_is_new = false;
        let mut traversed = [EMPTY_FRAME; 4];
        traversed[0] = self.frame;
        let mut candidate_index = 0;
        for (depth, level) in (1..=3).rev().enumerate() {
            let traversed_count = depth + 1;
            let index = page.index(level);
            let old = if current_is_new {
                0
            } else {
                access
                    .read_entry(current, index)
                    .map_err(MapError::Access)?
            };
            let child_is_new = old == 0;
            let child = if child_is_new {
                let child = *candidates
                    .get(candidate_index)
                    .filter(|frame| **frame != EMPTY_FRAME)
                    .ok_or(MapError::InsufficientTableFrames)?;
                if traversed[..traversed_count].contains(&child) {
                    return Err(MapError::InvalidPath);
                }
                candidate_index += 1;
                plan.push_new_table(child);
                plan.push_mutation(EntryMutation {
                    table: current,
                    index,
                    expected: 0,
                    compare_mask: u64::MAX,
                    replacement: intermediate_entry(child, permissions.user),
                    preserve_mask: 0,
                });
                child
            } else {
                let (child, ancestor_user) = decode_intermediate_any(old, physical_limit)
                    .map_err(|_| MapError::ParentConflict)?;
                if child == data
                    || traversed[..traversed_count].contains(&child)
                    || candidates[..candidate_tables.len()].contains(&child)
                {
                    return Err(MapError::InvalidPath);
                }
                if permissions.user && !ancestor_user {
                    plan.push_mutation(EntryMutation {
                        table: current,
                        index,
                        expected: old,
                        compare_mask: !ACCESSED,
                        replacement: (old & !ACCESSED) | USER,
                        preserve_mask: ACCESSED,
                    });
                } else {
                    plan.push_assertion(EntryAssertion {
                        table: current,
                        index,
                        expected: old,
                        compare_mask: !ACCESSED,
                    });
                }
                child
            };
            traversed[traversed_count] = child;
            current = child;
            current_is_new = child_is_new;
        }

        let leaf_index = page.index(0);
        let old = if current_is_new {
            0
        } else {
            access
                .read_entry(current, leaf_index)
                .map_err(MapError::Access)?
        };
        if old != 0 {
            return Err(MapError::ExistingMapping);
        }
        plan.push_mutation(EntryMutation {
            table: current,
            index: leaf_index,
            expected: 0,
            compare_mask: u64::MAX,
            replacement: leaf_entry(data, permissions),
            preserve_mask: 0,
        });
        plan.leaf_data = Some(data);
        commit(access, &plan)
    }

    /// Removes one present base-page mapping after rewalking from this root.
    pub fn unmap_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<FrameAddress, MapError<A::Error>> {
        validate_page_half(page)?;
        let mut plan = MutationPlan::empty(self.frame, page);
        let (leaf_table, old) = self.walk_leaf(access, page, &mut plan)?;
        let frame = decode_leaf(old, page.is_user_half(), self.physical_limit())?;
        plan.push_mutation(EntryMutation {
            table: leaf_table,
            index: page.index(0),
            expected: old,
            compare_mask: !(ACCESSED | DIRTY),
            replacement: 0,
            preserve_mask: 0,
        });
        plan.leaf_data = Some(frame);
        commit(access, &plan)?;
        Ok(frame)
    }

    /// Retires the one supervisor-only low identity leaf used to enter the
    /// higher-half AP bootstrap path. This deliberately does not accept a
    /// general supervisor mapping: the virtual page must equal the expected
    /// frame, every ancestor must remain supervisor-only, and the leaf may
    /// carry only hardware A/D drift in addition to `PRESENT`.
    #[allow(
        dead_code,
        reason = "the AP trampoline retirement path is target-integrated and host-model tested"
    )]
    pub(crate) fn retire_architecture_bootstrap_identity_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        expected_physical_start: u64,
    ) -> Result<(), MapError<A::Error>> {
        let expected = FrameAddress::new(expected_physical_start, self.physical_limit())
            .map_err(|_| MapError::InvalidPath)?;
        if page.address() != expected.address()
            || page.address() == 0
            || page.address() >= AP_TRAMPOLINE_LIMIT
        {
            return Err(MapError::InvalidPath);
        }

        let mut plan = MutationPlan::empty(self.frame, page);
        let mut current = self.frame;
        let mut traversed = [EMPTY_FRAME; 4];
        traversed[0] = current;
        for (depth, level) in (1..=3).rev().enumerate() {
            let old = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            let (child, user) = decode_intermediate_any(old, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
            if user || traversed[..=depth].contains(&child) {
                return Err(MapError::InvalidPath);
            }
            plan.push_assertion(EntryAssertion {
                table: current,
                index: page.index(level),
                expected: old,
                compare_mask: !ACCESSED,
            });
            traversed[depth + 1] = child;
            current = child;
        }

        let old = access
            .read_entry(current, page.index(0))
            .map_err(MapError::Access)?;
        validate_entry_bits(old, self.physical_limit()).map_err(|_| MapError::InvalidPath)?;
        if old & !(address_mask(self.physical_limit()) | ACCESSED | DIRTY) != PRESENT
            || old & address_mask(self.physical_limit()) != expected.address()
        {
            return Err(MapError::InvalidPath);
        }
        plan.push_mutation(EntryMutation {
            table: current,
            index: page.index(0),
            expected: old,
            compare_mask: !(ACCESSED | DIRTY),
            replacement: 0,
            preserve_mask: 0,
        });
        plan.leaf_data = Some(expected);
        commit(access, &plan)
    }

    /// Changes one present base-page mapping without changing its frame.
    pub fn protect_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        permissions: MappingPermissions,
    ) -> Result<(), MapError<A::Error>> {
        validate_mapping(page, permissions).map_err(policy_error)?;
        let mut plan = MutationPlan::empty(self.frame, page);
        let (leaf_table, old) = self.walk_leaf(access, page, &mut plan)?;
        let frame = decode_leaf(old, permissions.user, self.physical_limit())?;
        plan.push_mutation(EntryMutation {
            table: leaf_table,
            index: page.index(0),
            expected: old,
            compare_mask: !(ACCESSED | DIRTY),
            replacement: leaf_entry(frame, permissions),
            preserve_mask: ACCESSED | DIRTY | LEAF_NON_PERMISSION_ATTRIBUTES,
        });
        plan.leaf_data = Some(frame);
        commit(access, &plan)
    }

    /// Atomically replaces one present base-page frame and its permissions.
    pub fn replace_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        expected_physical_start: u64,
        replacement_physical_start: u64,
        permissions: MappingPermissions,
    ) -> Result<(), MapError<A::Error>> {
        validate_mapping(page, permissions).map_err(policy_error)?;
        let expected = FrameAddress::new(expected_physical_start, self.physical_limit())
            .map_err(|_| MapError::InvalidPath)?;
        let replacement = FrameAddress::new(replacement_physical_start, self.physical_limit())
            .map_err(|_| MapError::InvalidPath)?;
        if replacement == self.frame {
            return Err(MapError::InvalidPath);
        }
        let mut plan = MutationPlan::empty(self.frame, page);
        let (leaf_table, old) = self.walk_leaf(access, page, &mut plan)?;
        let actual = decode_leaf(old, permissions.user, self.physical_limit())?;
        if actual != expected {
            return Err(MapError::FrameMismatch);
        }
        plan.push_mutation(EntryMutation {
            table: leaf_table,
            index: page.index(0),
            expected: old,
            compare_mask: !(ACCESSED | DIRTY),
            replacement: leaf_entry(replacement, permissions),
            preserve_mask: 0,
        });
        plan.leaf_data = Some(replacement);
        commit(access, &plan)
    }

    /// How many page tables mapping `page` would build: the levels below the
    /// first empty entry on its path, 0 to 3 (DW2 M6 §8.4).
    pub fn missing_tables<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<usize, MapError<A::Error>> {
        validate_page_half(page)?;
        let user = page.is_user_half();
        let mut current = self.frame;
        for (depth, level) in (1..=3).rev().enumerate() {
            let entry = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            if entry == 0 {
                return Ok(3 - depth);
            }
            current = decode_intermediate(entry, user, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
        }
        Ok(0)
    }

    /// The frame of the present leaf at `page`, or `None` when the leaf or
    /// any table above it is empty. A page of an on-demand object may be
    /// present in one address space and absent in another (DW2 M6 §8.6).
    pub fn present_leaf<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<Option<FrameAddress>, MapError<A::Error>> {
        Ok(self
            .present_leaf_entry(access, page)?
            .map(|(frame, _)| frame))
    }

    /// Whether the present leaf at `page` is exactly the leaf `map_page`
    /// would write for `frame` with `permissions`, ignoring the accessed and
    /// dirty bits the CPU sets. `None` when no leaf is present. Tables above
    /// a user leaf are always present, writable and executable, so a leaf
    /// that matches grants every access `permissions` allows.
    pub fn present_leaf_matches<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        frame: FrameAddress,
        permissions: MappingPermissions,
    ) -> Result<Option<bool>, MapError<A::Error>> {
        Ok(self
            .present_leaf_entry(access, page)?
            .map(|(_, entry)| entry & !(ACCESSED | DIRTY) == leaf_entry(frame, permissions)))
    }

    fn present_leaf_entry<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<Option<(FrameAddress, u64)>, MapError<A::Error>> {
        validate_page_half(page)?;
        let user = page.is_user_half();
        let mut current = self.frame;
        let mut traversed = [EMPTY_FRAME; 4];
        traversed[0] = current;
        for (depth, level) in (1..=3).rev().enumerate() {
            let old = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            if old == 0 {
                return Ok(None);
            }
            let child = decode_intermediate(old, user, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
            if traversed[..=depth].contains(&child) {
                return Err(MapError::InvalidPath);
            }
            traversed[depth + 1] = child;
            current = child;
        }
        let old = access
            .read_entry(current, page.index(0))
            .map_err(MapError::Access)?;
        if old == 0 {
            return Ok(None);
        }
        decode_leaf(old, user, self.physical_limit()).map(|frame| Some((frame, old)))
    }

    fn walk_leaf<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        plan: &mut MutationPlan,
    ) -> Result<(FrameAddress, u64), MapError<A::Error>> {
        let user = page.is_user_half();
        let mut current = self.frame;
        let mut traversed = [EMPTY_FRAME; 4];
        traversed[0] = current;
        for (depth, level) in (1..=3).rev().enumerate() {
            let old = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            let child = decode_intermediate(old, user, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
            if traversed[..=depth].contains(&child) {
                return Err(MapError::InvalidPath);
            }
            plan.push_assertion(EntryAssertion {
                table: current,
                index: page.index(level),
                expected: old,
                compare_mask: !ACCESSED,
            });
            traversed[depth + 1] = child;
            current = child;
        }
        let old = access
            .read_entry(current, page.index(0))
            .map_err(MapError::Access)?;
        if old == 0 {
            return Err(MapError::MissingMapping);
        }
        decode_leaf(old, user, self.physical_limit())?;
        Ok((current, old))
    }

    /// Maps the 2 MiB slot at `page` with one large leaf of the frames
    /// `[physical_start, physical_start + 2 MiB)` (DW2 §18.2). The slot's
    /// page-directory entry must be 0; at most two tables (a PDPT and a PD)
    /// are built, from `candidate_tables`. Only a user, non-executable,
    /// write-back leaf in the user half is written (I1, I7), at a 2 MiB
    /// `page` of a 2 MiB-aligned run; no table on the path may lie inside
    /// the run. As `map_page`, candidates are consumed only by a successful
    /// commit. The plan's leaf level is 1, and the journal authorises it
    /// against the object's large run (`authorize_large_leaf`).
    pub fn map_large_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        physical_start: u64,
        permissions: MappingPermissions,
        candidate_tables: &[u64],
    ) -> Result<(), MapError<A::Error>> {
        validate_large_mapping(page, permissions).map_err(policy_error)?;
        let physical_limit = self.physical_limit();
        let data = large_frame(physical_start, physical_limit).ok_or(MapError::InvalidPath)?;
        let inside_data = |frame: FrameAddress| {
            frame.address() >= data.address() && frame.address() - data.address() < LARGE_PAGE_SIZE
        };
        if inside_data(self.frame) || candidate_tables.len() > MAX_NEW_TABLES - 1 {
            return Err(MapError::InvalidPath);
        }
        let mut candidates = [EMPTY_FRAME; MAX_NEW_TABLES - 1];
        for (index, address) in candidate_tables.iter().copied().enumerate() {
            let frame =
                FrameAddress::new(address, physical_limit).map_err(|_| MapError::InvalidPath)?;
            if frame == self.frame || inside_data(frame) || candidates[..index].contains(&frame) {
                return Err(MapError::InvalidPath);
            }
            candidates[index] = frame;
        }

        let mut plan = MutationPlan::empty(self.frame, page);
        plan.leaf_level = 1;
        let mut current = self.frame;
        let mut current_is_new = false;
        let mut traversed = [EMPTY_FRAME; 3];
        traversed[0] = self.frame;
        let mut candidate_index = 0;
        // The PML4 and PDPT entries: as `map_page`'s first two levels.
        for (depth, level) in (2..=3).rev().enumerate() {
            let traversed_count = depth + 1;
            let index = page.index(level);
            let old = if current_is_new {
                0
            } else {
                access
                    .read_entry(current, index)
                    .map_err(MapError::Access)?
            };
            let child_is_new = old == 0;
            let child = if child_is_new {
                let child = *candidates
                    .get(candidate_index)
                    .filter(|frame| **frame != EMPTY_FRAME)
                    .ok_or(MapError::InsufficientTableFrames)?;
                if traversed[..traversed_count].contains(&child) {
                    return Err(MapError::InvalidPath);
                }
                candidate_index += 1;
                plan.push_new_table(child);
                plan.push_mutation(EntryMutation {
                    table: current,
                    index,
                    expected: 0,
                    compare_mask: u64::MAX,
                    replacement: intermediate_entry(child, true),
                    preserve_mask: 0,
                });
                child
            } else {
                // A large leaf above the page directory (a PS entry here)
                // is refused by the decode (I7).
                let (child, ancestor_user) = decode_intermediate_any(old, physical_limit)
                    .map_err(|_| MapError::ParentConflict)?;
                if inside_data(child)
                    || traversed[..traversed_count].contains(&child)
                    || candidates[..candidate_tables.len()].contains(&child)
                {
                    return Err(MapError::InvalidPath);
                }
                if !ancestor_user {
                    plan.push_mutation(EntryMutation {
                        table: current,
                        index,
                        expected: old,
                        compare_mask: !ACCESSED,
                        replacement: (old & !ACCESSED) | USER,
                        preserve_mask: ACCESSED,
                    });
                } else {
                    plan.push_assertion(EntryAssertion {
                        table: current,
                        index,
                        expected: old,
                        compare_mask: !ACCESSED,
                    });
                }
                child
            };
            traversed[traversed_count] = child;
            current = child;
            current_is_new = child_is_new;
        }

        let leaf_index = page.index(1);
        let old = if current_is_new {
            0
        } else {
            access
                .read_entry(current, leaf_index)
                .map_err(MapError::Access)?
        };
        if old != 0 {
            return Err(MapError::ExistingMapping);
        }
        plan.push_mutation(EntryMutation {
            table: current,
            index: leaf_index,
            expected: 0,
            compare_mask: u64::MAX,
            replacement: leaf_entry_large(data, permissions),
            preserve_mask: 0,
        });
        plan.leaf_data = Some(data);
        commit(access, &plan)
    }

    /// Clears the large leaf of the 2 MiB slot at `page` (DW2 §18.1
    /// decision 4) after rewalking from this root, and returns its frame.
    /// The plan's leaf level is 1, its replacement 0; the journal
    /// authorises it against the object's large run, and its invalidation
    /// is the slot's base page, which drops the whole 2 MiB translation.
    /// Needs no table and no frame (I6). Refused for a kernel-half page
    /// (I7), a page that is not a slot's base, a missing path and an entry
    /// that is not a large leaf.
    pub fn clear_large_page<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<FrameAddress, MapError<A::Error>> {
        validate_page_half(page)?;
        if !page.is_user_half() {
            return Err(MapError::UserKernelSplit);
        }
        if !page.address().is_multiple_of(LARGE_PAGE_SIZE) {
            return Err(MapError::InvalidPath);
        }
        let mut plan = MutationPlan::empty(self.frame, page);
        plan.leaf_level = 1;
        let directory = self.walk_directory(access, page, Some(&mut plan))?;
        let old = access
            .read_entry(directory, page.index(1))
            .map_err(MapError::Access)?;
        if old == 0 {
            return Err(MapError::MissingMapping);
        }
        let frame =
            decode_large_leaf(old, self.physical_limit()).map_err(|()| MapError::InvalidPath)?;
        plan.push_mutation(EntryMutation {
            table: directory,
            index: page.index(1),
            expected: old,
            compare_mask: !(ACCESSED | DIRTY),
            replacement: 0,
            preserve_mask: 0,
        });
        plan.leaf_data = Some(frame);
        commit(access, &plan)?;
        Ok(frame)
    }

    /// The large leaf mapping `page`'s 2 MiB slot, with its entry, or
    /// `None` when the slot's page-directory entry, or a table above it, is
    /// empty, or a table above it is supervisor-only, or that entry names a
    /// page table (DW2 §18.2). Writes nothing.
    /// A kernel-half page has no user large leaf and is `None` without a
    /// read (I7: the kernel half's large pages are not user leaves). A PS
    /// entry in the PML4 or a PDPT, or a PS entry in the page directory
    /// that is not a valid user large leaf, is `InvalidPath`.
    pub fn large_leaf_at<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<Option<(FrameAddress, u64)>, MapError<A::Error>> {
        validate_page_half(page)?;
        if !page.is_user_half() {
            return Ok(None);
        }
        let mut current = self.frame;
        for level in (2..=3).rev() {
            let entry = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            if entry == 0 {
                return Ok(None);
            }
            let (child, user) = decode_intermediate_any(entry, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
            // A supervisor-only table in the user half (the primordial
            // root keeps the retired AP trampoline's PML4, PDPT and PD
            // entries supervisor-only) has no large user leaf below it:
            // `map_large_page` gives every ancestor of one the user bit.
            if !user {
                return Ok(None);
            }
            if child == current || child == self.frame {
                return Err(MapError::InvalidPath);
            }
            current = child;
        }
        let entry = access
            .read_entry(current, page.index(1))
            .map_err(MapError::Access)?;
        if entry & HUGE == 0 {
            return Ok(None);
        }
        decode_large_leaf(entry, self.physical_limit())
            .map(|frame| Some((frame, entry)))
            .map_err(|()| MapError::InvalidPath)
    }

    /// How many tables `map_large_page` at `page` would build: the PDPT
    /// and PD levels below the first empty entry on its path, 0 to 2 (DW2
    /// §18.2).
    #[allow(
        dead_code,
        reason = "DW2 M10 step 2: used from step 3, by the large serve's admission"
    )]
    pub fn missing_tables_large<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
    ) -> Result<usize, MapError<A::Error>> {
        validate_page_half(page)?;
        if !page.is_user_half() {
            return Err(MapError::UserKernelSplit);
        }
        let mut current = self.frame;
        for (depth, level) in (2..=3).rev().enumerate() {
            let entry = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            if entry == 0 {
                return Ok(2 - depth);
            }
            current = decode_intermediate(entry, true, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
        }
        Ok(0)
    }

    /// Walks the PML4 and PDPT entries above `page`'s slot to its page
    /// directory, as `walk_leaf` walks to a page table, asserting each
    /// entry in `plan` when one is given.
    fn walk_directory<A: PageTableTransaction>(
        &self,
        access: &mut A,
        page: VirtualPage,
        mut plan: Option<&mut MutationPlan>,
    ) -> Result<FrameAddress, MapError<A::Error>> {
        let mut current = self.frame;
        let mut traversed = [EMPTY_FRAME; 3];
        traversed[0] = current;
        for (depth, level) in (2..=3).rev().enumerate() {
            let old = access
                .read_entry(current, page.index(level))
                .map_err(MapError::Access)?;
            if old == 0 {
                return Err(MapError::MissingMapping);
            }
            let child = decode_intermediate(old, true, self.physical_limit())
                .map_err(|_| MapError::InvalidPath)?;
            if traversed[..=depth].contains(&child) {
                return Err(MapError::InvalidPath);
            }
            if let Some(plan) = plan.as_deref_mut() {
                plan.push_assertion(EntryAssertion {
                    table: current,
                    index: page.index(level),
                    expected: old,
                    compare_mask: !ACCESSED,
                });
            }
            traversed[depth + 1] = child;
            current = child;
        }
        Ok(current)
    }
}

/// The policy of a large leaf (I1, I7): `validate_mapping`'s, and a user,
/// non-executable, write-back mapping in the user half. An executable large
/// leaf is refused because demoting one is the iTLB-multihit class (DW2
/// §18.1 decision 2); an uncached one because its PAT bit moves to bit 12.
fn validate_large_mapping(
    page: VirtualPage,
    permissions: MappingPermissions,
) -> Result<(), PolicyError> {
    validate_mapping(page, permissions)?;
    if !permissions.user || !page.is_user_half() {
        return Err(PolicyError::UserKernelSplit);
    }
    if permissions.executable
        || permissions.uncached
        || !page.address().is_multiple_of(LARGE_PAGE_SIZE)
    {
        return Err(PolicyError::UnsupportedPermission);
    }
    Ok(())
}

/// `physical_start` as the frame of a large leaf: nonzero, 2 MiB-aligned,
/// and its whole 2 MiB below `limit`.
fn large_frame(physical_start: u64, limit: PhysicalAddressLimit) -> Option<FrameAddress> {
    let end = physical_start.checked_add(LARGE_PAGE_SIZE)?;
    if !physical_start.is_multiple_of(LARGE_PAGE_SIZE) || end > limit.exclusive() {
        return None;
    }
    FrameAddress::new(physical_start, limit).ok()
}

/// The large leaf `map_large_page` writes for `frame` with `permissions`,
/// which `validate_large_mapping` has accepted: `leaf_entry`'s bits with
/// PS. PAT (bit 12) stays clear.
fn leaf_entry_large(frame: FrameAddress, permissions: MappingPermissions) -> u64 {
    leaf_entry(frame, permissions) | HUGE
}

/// The 4 KiB frame a large user leaf `entry` maps at `page` (DW2 §18.2):
/// the run's base, from `decode_large_leaf`, plus `page`'s offset in its
/// 2 MiB slot. The user walk's step at a page-directory large leaf.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "the live user walk is its only caller outside tests"
    )
)]
fn large_leaf_page_frame(
    entry: u64,
    page: VirtualPage,
    limit: PhysicalAddressLimit,
) -> Result<FrameAddress, ()> {
    let base = decode_large_leaf(entry, limit)?;
    // Below 2 MiB, inside the run `decode_large_leaf` checked.
    let offset = page.address() & (LARGE_PAGE_SIZE - 1);
    Ok(FrameAddress(base.address() + offset))
}

/// The frame of a large user leaf (DW2 §18.2, I7): a page-directory entry
/// that is present, PS, user, no-execute, neither global nor write-through
/// nor uncached, with bits 12 to 20 (PAT and the address below 2 MiB)
/// zero, only the bits `validate_entry_bits` permits, and its whole 2 MiB
/// below `limit`. Any other entry is refused. The caller has read it from
/// a page directory of the user half; nothing here knows the level.
fn decode_large_leaf(entry: u64, limit: PhysicalAddressLimit) -> Result<FrameAddress, ()> {
    validate_entry_bits(entry, limit)?;
    let required = PRESENT | HUGE | USER | NO_EXECUTE;
    if entry & required != required
        || entry & (GLOBAL | WRITE_THROUGH | CACHE_DISABLE | LARGE_LOW_BITS) != 0
    {
        return Err(());
    }
    large_frame(entry & address_mask(limit), limit).ok_or(())
}

fn commit<A: PageTableTransaction>(
    access: &mut A,
    plan: &MutationPlan,
) -> Result<(), MapError<A::Error>> {
    access.commit(plan).map_err(|error| match error {
        CommitError::Access(error) => MapError::Access(error),
        CommitError::JournalConflict => MapError::CommitConflict,
        CommitError::TableClaimRejected => MapError::TableClaimRejected,
    })
}

/// A stack mapping with one intentionally absent page on each side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuardedStackLayout {
    pub guard_low: VirtualPage,
    pub first_stack_page: VirtualPage,
    pub page_count: u64,
    pub guard_high: VirtualPage,
}

impl GuardedStackLayout {
    pub fn new(first_stack_page: VirtualPage, page_count: u64) -> Result<Self, AddressError> {
        if page_count == 0 {
            return Err(AddressError::InvalidVirtualPage(first_stack_page.address()));
        }
        let low = first_stack_page
            .address()
            .checked_sub(PAGE_SIZE)
            .ok_or(AddressError::InvalidVirtualPage(0))?;
        let stack_bytes = page_count
            .checked_mul(PAGE_SIZE)
            .ok_or(AddressError::InvalidVirtualPage(first_stack_page.address()))?;
        let high = first_stack_page
            .address()
            .checked_add(stack_bytes)
            .ok_or(AddressError::InvalidVirtualPage(first_stack_page.address()))?;
        Ok(Self {
            guard_low: VirtualPage::new(low)?,
            first_stack_page,
            page_count,
            guard_high: VirtualPage::new(high)?,
        })
    }
}

#[derive(Clone, Copy)]
enum PolicyError {
    PageZero,
    UserKernelSplit,
    WritableExecutable,
    UnsupportedPermission,
}

fn policy_error<E>(error: PolicyError) -> MapError<E> {
    match error {
        PolicyError::PageZero => MapError::PageZero,
        PolicyError::UserKernelSplit => MapError::UserKernelSplit,
        PolicyError::WritableExecutable => MapError::WritableExecutable,
        PolicyError::UnsupportedPermission => MapError::UnsupportedPermission,
    }
}

fn validate_page_half<E>(page: VirtualPage) -> Result<(), MapError<E>> {
    if page.address() == 0 {
        return Err(MapError::PageZero);
    }
    Ok(())
}

fn validate_mapping(page: VirtualPage, permissions: MappingPermissions) -> Result<(), PolicyError> {
    if page.address() == 0 {
        return Err(PolicyError::PageZero);
    }
    if page.is_user_half() != permissions.user {
        return Err(PolicyError::UserKernelSplit);
    }
    if permissions.writable && permissions.executable {
        return Err(PolicyError::WritableExecutable);
    }
    if !permissions.readable || (permissions.uncached && permissions.executable) {
        return Err(PolicyError::UnsupportedPermission);
    }
    Ok(())
}

fn intermediate_entry(frame: FrameAddress, user: bool) -> u64 {
    frame.address() | PRESENT | WRITABLE | if user { USER } else { 0 }
}

fn leaf_entry(frame: FrameAddress, permissions: MappingPermissions) -> u64 {
    frame.address()
        | PRESENT
        | if permissions.writable { WRITABLE } else { 0 }
        | if permissions.user { USER } else { 0 }
        | if permissions.executable {
            0
        } else {
            NO_EXECUTE
        }
        | if permissions.uncached {
            WRITE_THROUGH | CACHE_DISABLE
        } else {
            0
        }
}

fn address_mask(limit: PhysicalAddressLimit) -> u64 {
    (limit.exclusive() - PAGE_SIZE) & !(PAGE_SIZE - 1)
}

fn validate_entry_bits(entry: u64, limit: PhysicalAddressLimit) -> Result<(), ()> {
    let address = entry & !(PAGE_SIZE - 1) & !NO_EXECUTE;
    if entry & !(address_mask(limit) | PERMITTED_ENTRY_FLAGS) != 0
        || address == 0
        || address >= limit.exclusive()
    {
        return Err(());
    }
    Ok(())
}

fn decode_intermediate(
    entry: u64,
    user: bool,
    limit: PhysicalAddressLimit,
) -> Result<FrameAddress, ()> {
    let (frame, entry_user) = decode_intermediate_any(entry, limit)?;
    if entry_user != user {
        return Err(());
    }
    Ok(frame)
}

fn decode_intermediate_any(
    entry: u64,
    limit: PhysicalAddressLimit,
) -> Result<(FrameAddress, bool), ()> {
    validate_entry_bits(entry, limit)?;
    if entry & PRESENT == 0 || entry & HUGE != 0 {
        return Err(());
    }
    let frame = FrameAddress::new(entry & address_mask(limit), limit).map_err(|_| ())?;
    Ok((frame, entry & USER != 0))
}

fn decode_leaf<E>(
    entry: u64,
    user: bool,
    limit: PhysicalAddressLimit,
) -> Result<FrameAddress, MapError<E>> {
    validate_entry_bits(entry, limit).map_err(|_| MapError::InvalidPath)?;
    // Bit 7 is PAT in a base-page leaf, not the intermediate huge-page bit.
    if entry & PRESENT == 0 || (entry & USER != 0) != user {
        return Err(MapError::InvalidPath);
    }
    FrameAddress::new(entry & address_mask(limit), limit).map_err(|_| MapError::InvalidPath)
}

const fn is_canonical(address: u64) -> bool {
    let sign_extended = address >> 47;
    sign_extended == 0 || sign_extended == 0x1ffff
}

#[cfg(test)]
mod tests;
