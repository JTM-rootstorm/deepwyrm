//! Linear activation of one validated, inactive Deepwyrm page-table root.
//!
//! Preparation is the only fallible phase. It retains both the live-transition
//! handoff and the target backend on failure. A prepared activation owns all
//! authority needed for one infallible CR3 publication, after which the
//! transition handoff is consumed and cannot be recovered.

#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
use crate::memory::boot_map::{BootstrapMemoryWitness, KernelImageBoundaryError};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use crate::memory::frame_roles::TableOwnerKey;
use crate::memory::frame_roles::{
    ArchitectureBootstrapGrant, FrameRoleError, FrameRoleManager, KernelImageRoleSet,
    KernelImageSegment, StagedKernelImageRoles, TableIdentity, TableLevel,
};
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
use crate::memory::physical::PhysicalRange;

use super::super::VirtualPage;
use super::super::journal::{
    AtomicPageTableTarget, JournalWrite, target_seal as journal_target_seal,
};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use super::super::journal::{JournalStorage, PageTableJournal};
use super::super::{
    ACCESSED, AddressError, CACHE_DISABLE, DIRTY, FrameAddress, GLOBAL, HUGE, NO_EXECUTE,
    PAGE_SIZE, PERMITTED_ENTRY_FLAGS, PRESENT, PageTableRoot, PagingCapabilities, SOFTWARE_HIGH,
    SOFTWARE_LOW, USER, WRITABLE, WRITE_THROUGH,
};
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
#[path = "activation/address_space.rs"]
mod address_space;
#[path = "activation/graph.rs"]
mod graph;
#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
#[path = "activation/primordial.rs"]
mod primordial;
// The primordial Process's handle-table geometry `primordial.rs` sizes from,
// host-compiled under `test` so its capacity model runs (S3).
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
#[path = "activation/handle_capacity.rs"]
mod handle_capacity;
// The primordial carrier's move-only root-switch transactions, host-compiled
// under `test` and generic over `RootSwitchTarget` (S2K-2).
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
#[path = "activation/root_switch.rs"]
mod root_switch;
// The per-CPU runtime facts other CPUs read under the runtime authority, with
// owner-only mutation, host-compiled under `test` (S2K-6).
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
#[path = "activation/cpu_slots.rs"]
mod cpu_slots;
// The primordial runtime's coarse authority lock and its per-CPU handles,
// host-compiled under `test` (S2K-3).
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
#[path = "activation/runtime_authority.rs"]
mod runtime_authority;
// A coherent publisher's settlement releases the shootdown-initiator lock S
// (D1 option B, design §11.2.9).
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
impl runtime_authority::ShootdownSettled for crate::memory::address_region::ShootdownOutcome {}
// The e2 TLB mailbox `user_access.rs` uses, host-compiled under `test` so its
// tests run (S2K-0).
#[cfg(any(test, deepwyrm_production_product))]
#[path = "activation/production_pools.rs"]
mod production_pools;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
#[path = "activation/tlb_mailbox.rs"]
mod tlb_mailbox;
// The fast serve's decision (DW2 §13.16 part e3), host-compiled under `test`.
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
#[path = "activation/fault_window.rs"]
mod fault_window;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[path = "activation/user_access.rs"]
mod user_access;
// The 2 MiB serve's decision (DW2 §18.1), host-compiled under `test`.
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
#[path = "activation/large_serve.rs"]
mod large_serve;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
use crate::arch::x86_64::syscall::GuardFree;
#[allow(
    unused_imports,
    reason = "I0 root-binding typestates are consumed by the integrated carrier and focused host models"
)]
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub(crate) use address_space::{
    ActiveKernelExecutionRoot, ActiveRootSelection, AddressSpaceRootBindings,
    ExecutedKernelExecutionRootSwitch, ExecutedKernelRootEntry, ExecutedKernelToProcessRootSwitch,
    ExecutedProcessRootSwitch, KernelExecutionRoot, KernelExecutionRoots, KernelHalfBinding,
    KernelRootSelectionFailure, PreparedKernelExecutionRootSwitch, PreparedKernelRootEntry,
    PreparedKernelToProcessRootSwitch, PreparedProcessRootSwitch, PreparedRootSelection,
    RootBindingError, RootSelectionFailure, RootSwitchTarget, UserCopyRoot,
};
use graph::*;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use user_access::LiveProcessAddressSpace;
#[path = "activation/build.rs"]
mod build;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use build::build_and_bind_deep_root;

use super::private::TransitionActivationHandoff;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use super::private::{
    LiveTransitionError, LiveTransitionMapper, TransitionActivationAccessError,
    TransitionZeroError, claim_live_transition_mapper,
};

const ENTRY_COUNT: usize = 512;
// The permanent xAPIC and q35 IOAPIC controllers, and each VT-d remapping
// unit, receive a distinct kernel-only UC/NX leaf.  These are stationary
// mappings, never a reusable temporary window and never a userspace capability.
// The unit count is `acpi::dmar::MAX_DMAR_UNITS`; a DMAR with more units is
// refused at parse time, and running out of leaves stops the boot.
const VTD_UNIT_MMIO_LEAF_COUNT: u64 = 8;
// RAM never gets one of these leaves: the VT-d table pool is reached through
// the direct map (DW2 M2), and a UC leaf over direct-mapped RAM is refused.
const PER_CPU_SCRATCH_MMIO_LEAF_COUNT: u64 = 2 + VTD_UNIT_MMIO_LEAF_COUNT;
// Mapping-stability pins are a kernel-global resource shared by every live
// Process address space.  A designated-VM trace proved that the former capacity
// of eight rejected the ninth actor load after seven blocked receives retained
// pins and ChannelCreate atomically requested two more for valid output ranges.
// Keep bounded production headroom for overlapping blocked outputs and atomic
// words rather than a capacity measured for one workload.
const E5_USER_PIN_CAPACITY: usize = 32;
#[cfg(test)]
const DW1C_RETAINED_RECEIVE_PINS: usize = 10;
#[cfg(test)]
const DW1C_CHANNEL_CREATE_OUTPUT_PINS: usize = 2;
#[cfg(test)]
const DW1C_LIVE_USER_PIN_FLOOR: usize =
    DW1C_RETAINED_RECEIVE_PINS + DW1C_CHANNEL_CREATE_OUTPUT_PINS;
// Root bindings and Process identities come from the same pool, so they
// cannot drift apart.
#[cfg(deepwyrm_production_product)]
const LIVE_ADDRESS_SPACE_CAPACITY: usize = production_pools::IDENTITIES;
// The image, the scratch window and the trampoline need a few tables; the
// direct map needs at most a PT and a PD at each end of each range plus one
// PD per GiB it maps without 1 GiB pages (DW2 M2).
const MAX_DEEP_TABLE_FRAMES: usize = 2048;
const ADDRESS_OFFSET_MASK: u64 = PAGE_SIZE - 1;
const HARDWARE_MUTABLE: u64 = ACCESSED | DIRTY;
const MIN_ACTIVATION_STACK_HEADROOM: u64 = PAGE_SIZE;
const DISALLOWED_COMMON: u64 =
    USER | WRITE_THROUGH | CACHE_DISABLE | HUGE | GLOBAL | SOFTWARE_LOW | SOFTWARE_HIGH;

/// One exact linker-owned descending IST stack and its low guard page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IstStackBounds {
    pub(crate) guard_page: u64,
    pub(crate) bottom: u64,
    pub(crate) top: u64,
}

/// The only three IST ranges retained by the first Deep-owned root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IstStackLayout {
    pub(crate) double_fault: IstStackBounds,
    pub(crate) non_maskable_interrupt: IstStackBounds,
    pub(crate) machine_check: IstStackBounds,
}

impl IstStackLayout {
    pub(crate) const fn stacks(self) -> [IstStackBounds; 3] {
        [
            self.double_fault,
            self.non_maskable_interrupt,
            self.machine_check,
        ]
    }

    pub(crate) fn has_exact_shape(self) -> bool {
        let stacks = self.stacks();
        stacks.iter().all(|stack| {
            stack.guard_page >= 0xffff_8000_0000_0000
                && stack.guard_page.is_multiple_of(PAGE_SIZE)
                && stack.bottom == stack.guard_page.checked_add(PAGE_SIZE).unwrap_or(0)
                && stack.top == stack.bottom.checked_add(16 * 1024).unwrap_or(0)
        }) && stacks[0].top == stacks[1].guard_page
            && stacks[1].top == stacks[2].guard_page
    }
}

#[derive(Clone, Copy)]
pub(super) struct DeepScratchBinding {
    window_page: u64,
    control_page: u64,
    pt: TableIdentity,
}

/// Stationary description of the four disjoint scratch slots that are copied
/// through every Process and retained kernel root's typed kernel half.  The
/// table is shared as immutable topology; its mutable leaves are selected only
/// through a CPU-branded binding below.
#[derive(Clone, Copy)]
pub(super) struct PerCpuScratchBindings {
    base: DeepScratchBinding,
    /// The kernel's direct map, once the deep root has one (DW2 M2). Live
    /// targets reach allocator frames through it instead of a scratch leaf.
    direct: Option<&'static crate::arch::x86_64::mm::direct_map::DirectMap>,
    /// The grown role table's mapping, once the deep root has one (DW2 M7
    /// §12.9): the graph check holds its leaves to it, and growth adopts the
    /// table at its base.
    table: Option<&'static crate::arch::x86_64::mm::table_map::TableMap>,
}

/// One CPU-private scratch leaf/control pair.  It is deliberately distinct
/// from stationary `PerCpuScratchBindings`: carrying a slot requires naming
/// the CPU that owns its mutable PTEs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScratchBinding {
    cpu: crate::cpu::CpuIndex,
    window_page: u64,
    control_page: u64,
    pt: TableIdentity,
}

impl PerCpuScratchBindings {
    const SLOT_PAGES: u64 = 2 + PER_CPU_SCRATCH_MMIO_LEAF_COUNT;

    fn new(base: DeepScratchBinding) -> Self {
        Self {
            base,
            direct: None,
            table: None,
        }
    }

    fn with_direct_map(
        self,
        direct: &'static crate::arch::x86_64::mm::direct_map::DirectMap,
    ) -> Self {
        Self {
            direct: Some(direct),
            ..self
        }
    }

    fn with_table_map(self, table: &'static crate::arch::x86_64::mm::table_map::TableMap) -> Self {
        Self {
            table: Some(table),
            ..self
        }
    }

    fn for_cpu(self, cpu: crate::cpu::CpuIndex) -> Option<ScratchBinding> {
        let offset = (cpu.index() as u64).checked_mul(Self::SLOT_PAGES * PAGE_SIZE)?;
        let window_page = self.base.window_page.checked_add(offset)?;
        let control_page = window_page.checked_add(PAGE_SIZE)?;
        let last_mmio_page =
            control_page.checked_add(PER_CPU_SCRATCH_MMIO_LEAF_COUNT.checked_mul(PAGE_SIZE)?)?;
        if window_page >> 21 != self.base.window_page >> 21
            || control_page >> 21 != self.base.window_page >> 21
            || last_mmio_page >> 21 != self.base.window_page >> 21
            || ((last_mmio_page >> 12) & 0x1ff) >= 0x1fe
        {
            return None;
        }
        Some(ScratchBinding {
            cpu,
            window_page,
            control_page,
            pt: self.base.pt,
        })
    }

    fn slots(self) -> Option<[ScratchBinding; crate::cpu::CPU_CAPACITY]> {
        let mut slots = [self.for_cpu(crate::cpu::CpuIndex::BOOTSTRAP)?; crate::cpu::CPU_CAPACITY];
        for (index, slot) in slots.iter_mut().enumerate() {
            *slot = self.for_cpu(crate::cpu::CpuIndex::new(index)?)?;
        }
        Some(slots)
    }

    /// Selects one immutable binding from the executing CPU identity observed
    /// by `io`. The returned target retains that exact binding and every leaf
    /// access re-attests the identity, so a later migration rejects instead of
    /// retargeting shared mutable state.
    fn target_for_current_cpu<I: ActiveScratchIo>(
        self,
        io: I,
    ) -> Result<ActiveScratchTarget<I>, LiveActiveTargetError> {
        let cpu = io.current_cpu().ok_or(LiveActiveTargetError::WrongCpu)?;
        let scratch = self
            .for_cpu(cpu)
            .ok_or(LiveActiveTargetError::InvalidIndex)?;
        Ok(ActiveScratchTarget {
            scratch,
            direct: self.direct,
            io,
            poisoned: false,
            _not_send_sync: core::marker::PhantomData,
        })
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
struct BuildEdge {
    parent: TableIdentity,
    index: usize,
    child: TableIdentity,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
struct BuildWorkspace(core::cell::UnsafeCell<[Option<BuildEdge>; MAX_DEEP_TABLE_FRAMES]>);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl BuildWorkspace {
    const fn new() -> Self {
        Self(core::cell::UnsafeCell::new([None; MAX_DEEP_TABLE_FRAMES]))
    }
}

// SAFETY: the sole unsafe bootstrap activation session owns this workspace;
// APs are offline and C1's atomic claim excludes a second initializer.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "one-shot BSP activation serializes the static graph-build workspace"
)]
unsafe impl Sync for BuildWorkspace {}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
static BUILD_WORKSPACE: BuildWorkspace = BuildWorkspace::new();

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DeepRootBuildError {
    Capacity,
    InvalidKernelLayout,
    MappingMismatch,
    BootBoundary(KernelImageBoundaryError),
    FrameRole(FrameRoleError),
    Transition,
    Root(AddressError),
    DirectMap(crate::arch::x86_64::mm::direct_map::DirectMapError),
    TableMap(crate::arch::x86_64::mm::table_map::TableMapError),
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) struct DeepRootBuildFailure {
    error: DeepRootBuildError,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl DeepRootBuildFailure {
    pub(crate) const fn error(&self) -> &DeepRootBuildError {
        &self.error
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActivationCpuState {
    processor_id: u8,
    physical_address_width: u8,
    current_root: FrameAddress,
    cpl: u8,
    paging_enabled: bool,
    long_mode_active: bool,
    four_level_paging: bool,
    no_execute_enabled: bool,
    write_protect_enabled: bool,
    interrupts_enabled: bool,
    pcid_enabled: bool,
    global_pages_enabled: bool,
    smap_enabled: bool,
    access_flag_set: bool,
    pat_supported: bool,
    pat_entry_zero: u8,
    stack_pointer: u64,
    code_selector: u16,
    gdt_base: u64,
    gdt_limit: u16,
    idt_base: u64,
    idt_limit: u16,
    task_register: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ActivationPrepareError<E> {
    FrameRole(FrameRoleError),
    Root(AddressError),
    WrongProcessorState,
    WrongControlState,
    ActiveRootReused,
    InterruptsEnabled,
    PcidEnabled,
    GlobalPagesEnabled,
    Target(E),
}

struct InactiveDeepRoot {
    root: PageTableRoot,
    identity: TableIdentity,
}

/// Serialized authority for the exact inactive root built through the live C1
/// target. It owns the terminal transition handoff and exclusively borrows the
/// role registry, so no sibling can mutate roles or the graph between C2
/// preflight and activation.
pub(crate) struct InactiveRootAuthority<'a, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
{
    handoff: TransitionActivationHandoff<'a>,
    root: PageTableRoot,
    identity: TableIdentity,
    scratch: PerCpuScratchBindings,
    kernel_roles: KernelImageRoleSet,
    ap_trampoline: ArchitectureBootstrapGrant,
    roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

impl<'a, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    InactiveRootAuthority<'a, RANGE_CAPACITY, ROLE_CAPACITY>
{
    #[allow(
        clippy::result_large_err,
        reason = "the allocation-free linear failure path must return the unique transition handoff and root authority"
    )]
    pub(super) fn bind(
        handoff: TransitionActivationHandoff<'a>,
        root: PageTableRoot,
        identity: TableIdentity,
        scratch: PerCpuScratchBindings,
        kernel_roles: KernelImageRoleSet,
        ap_trampoline: ArchitectureBootstrapGrant,
        roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    ) -> Result<
        Self,
        (
            FrameRoleError,
            TransitionActivationHandoff<'a>,
            PageTableRoot,
        ),
    > {
        if root.frame().address() != identity.physical_start()
            || root.physical_limit().exclusive() == 0
            || identity.level() != TableLevel::Pml4
            || scratch.base.pt.level() != TableLevel::Pt
            || scratch.base.pt.owner() != identity.owner()
            || scratch.base.control_page != scratch.base.window_page + PAGE_SIZE
        {
            return Err((FrameRoleError::WrongRole, handoff, root));
        }
        if let Err(error) = roles.validate_table_identity(identity) {
            return Err((error, handoff, root));
        }
        if let Err(error) = roles.validate_table_identity(scratch.base.pt) {
            return Err((error, handoff, root));
        }
        Ok(Self {
            handoff,
            root,
            identity,
            scratch,
            kernel_roles,
            ap_trampoline,
            roles,
            _not_send_sync: core::marker::PhantomData,
        })
    }
}

impl InactiveDeepRoot {
    fn validate(
        root: &PageTableRoot,
        identity: TableIdentity,
        capabilities: PagingCapabilities,
        cpu: ActivationCpuState,
    ) -> Result<(), ActivationPrepareError<core::convert::Infallible>> {
        if identity.level() != TableLevel::Pml4
            || root.frame().address() != identity.physical_start()
            || root.physical_limit() != capabilities.physical_limit()
        {
            return Err(ActivationPrepareError::FrameRole(FrameRoleError::WrongRole));
        }
        if root.frame() == cpu.current_root {
            return Err(ActivationPrepareError::ActiveRootReused);
        }
        if cpu.cpl != 0 {
            return Err(ActivationPrepareError::WrongProcessorState);
        }
        if !cpu.paging_enabled
            || !cpu.long_mode_active
            || !cpu.four_level_paging
            || !cpu.no_execute_enabled
            || !cpu.write_protect_enabled
            || cpu.smap_enabled
            || cpu.access_flag_set
            || !cpu.pat_supported
            || cpu.pat_entry_zero != 6
            || Some(capabilities.physical_limit().exclusive())
                != 1_u64.checked_shl(u32::from(cpu.physical_address_width))
        {
            return Err(ActivationPrepareError::WrongControlState);
        }
        if cpu.interrupts_enabled {
            return Err(ActivationPrepareError::InterruptsEnabled);
        }
        if cpu.pcid_enabled {
            return Err(ActivationPrepareError::PcidEnabled);
        }
        if cpu.global_pages_enabled {
            return Err(ActivationPrepareError::GlobalPagesEnabled);
        }
        Ok(())
    }
}

mod target_seal {
    pub trait Sealed {}
}

/// Architecture backend for the single irreversible C2 publication step.
///
/// # Safety
///
/// Implementations must make `preflight` validate every condition needed to
/// continue executing through `activate`: the complete inactive graph, its
/// frame roles, the current instruction/control/stack mappings, and the
/// Deep-owned scratch path. Once `preflight` succeeds, `activate` must perform
/// exactly one CR3 write, perform no fallible operation, and return only after
/// the new root is usable. PCID and global pages remain disabled in DW0-C2.
#[allow(
    unsafe_code,
    reason = "exactly one architecture CR3 write is the audited C2 commit boundary"
)]
pub(crate) unsafe trait Cr3ActivationTarget<H>: target_seal::Sealed + Sized {
    type Error;
    type Active;

    fn observe(
        &mut self,
        handoff: &mut H,
    ) -> Result<(ActivationCpuState, PagingCapabilities), Self::Error>;

    fn preflight(
        &mut self,
        handoff: &mut H,
        root: &PageTableRoot,
        identity: TableIdentity,
    ) -> Result<(), Self::Error>;

    /// Performs the sole irreversible CR3 publication.
    ///
    /// # Safety
    ///
    /// The caller must have completed `preflight` on this exact backend and
    /// root without permitting intervening mutation or CPU-state drift.
    unsafe fn activate(self, handoff: H, root: FrameAddress) -> Self::Active;
}

pub(crate) struct PreparedActivation<H, T: Cr3ActivationTarget<H>> {
    handoff: H,
    target: T,
    inactive: InactiveDeepRoot,
}

pub(crate) struct ActivationPrepareFailure<H, T, E> {
    error: ActivationPrepareError<E>,
    handoff: H,
    target: T,
    root: PageTableRoot,
    identity: TableIdentity,
}

impl<H, T, E> ActivationPrepareFailure<H, T, E> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        ActivationPrepareError<E>,
        H,
        T,
        PageTableRoot,
        TableIdentity,
    ) {
        (
            self.error,
            self.handoff,
            self.target,
            self.root,
            self.identity,
        )
    }
}

pub(crate) struct ActiveDeepPaging<A> {
    target: A,
    root: PageTableRoot,
    identity: TableIdentity,
    #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
    user_pins: crate::memory::usercopy::UserPinTracker<E5_USER_PIN_CAPACITY>,
    #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
    root_bindings:
        AddressSpaceRootBindings<LIVE_ADDRESS_SPACE_CAPACITY, { crate::cpu::CPU_CAPACITY }>,
    #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
    kernel_execution_roots: KernelExecutionRoots<{ crate::cpu::CPU_CAPACITY }>,
    /// The journal every live publisher stages into (Deepwyrm D7), lent to
    /// one session at a time, so the paging lock P serializes its use.
    #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
    journal: &'static mut user_access::LiveJournalStorage,
    /// One fault window per CPU (DW2 §13.16 part e3), so P serializes them.
    #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
    fault_windows: user_access::LiveFaultWindows,
}

/// The live journal's storage: the kernel's one live paging state takes it
/// once, when it activates.
#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
static LIVE_JOURNAL: crate::one_shot::OneShotStorage<user_access::LiveJournalStorage> =
    crate::one_shot::OneShotStorage::new();

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum LiveActivationError {
    WrongProcessorState,
    WrongControlState,
    Transition,
    Graph,
    InvalidKernelLayout,
    KernelRoles(FrameRoleError),
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) struct LiveCr3ActivationTarget<
    'a,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
> {
    roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    kernel_roles: Option<KernelImageRoleSet>,
    ap_trampoline: Option<ArchitectureBootstrapGrant>,
    scratch: PerCpuScratchBindings,
    root_identity: Option<TableIdentity>,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) struct LiveActivePagingTarget<
    'a,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
> {
    roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    _kernel_roles: KernelImageRoleSet,
    ap_trampoline: ArchitectureBootstrapGrant,
    ap_trampoline_mapped: bool,
    scratch_bindings: PerCpuScratchBindings,
    bootstrap_scratch_available: bool,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

pub(crate) struct ActiveScratchTarget<I> {
    scratch: ScratchBinding,
    /// Allocator frames are reached here, without touching a leaf.
    direct: Option<&'static crate::arch::x86_64::mm::direct_map::DirectMap>,
    io: I,
    poisoned: bool,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

/// Why a live process session could not be built (DW2 §13.16 part e3): the
/// fast serve declines on each; every other caller panics as before.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiveSessionError {
    /// This CPU has no installed architecture slot.
    NoCpuBinding,
    /// The copied root is not this CPU's current root of the Process.
    Root(RootBindingError),
    /// This CPU's scratch target could not be selected.
    Scratch(LiveActiveTargetError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiveActiveTargetError {
    Busy,
    WrongCpu,
    InvalidIndex,
    ReservedScratchEntry,
}

pub(crate) trait ActiveScratchIo {
    fn current_cpu(&self) -> Option<crate::cpu::CpuIndex>;
    fn load(&mut self, address: u64) -> u64;
    fn store(&mut self, address: u64, value: u64);
    fn compare_exchange(&mut self, address: u64, current: u64, new: u64) -> Result<(), u64>;
    fn invalidate(&mut self, virtual_address: u64);
    /// Zeroes the page at `address`.
    fn zero_page(&mut self, address: u64) {
        for index in 0..ENTRY_COUNT as u64 {
            self.store(address + index * 8, 0);
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) struct LiveActiveScratchIo;

/// Early one-shot BSP scratch access before the runtime CPU slot and SYSCALL
/// GS identity exist. This type never escapes the bootstrap-only helpers; the
/// live SMP carrier uses `LiveActiveScratchIo` and re-attests hardware-current
/// CPU identity at every leaf operation.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
struct BootstrapActiveScratchIo;

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
struct LiveRootSwitchTarget;

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
impl address_space::root_switch_seal::Sealed for LiveRootSwitchTarget {}

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "the sealed implementation performs the audited no-PCID/no-global-pages CR3 switch"
)]
unsafe impl RootSwitchTarget for LiveRootSwitchTarget {
    fn current_cpu(&self) -> Option<crate::cpu::CpuIndex> {
        crate::arch::x86_64::syscall::current_cpu_index_for_diagnostics()
            .and_then(crate::cpu::CpuIndex::new)
    }

    fn current_root_physical_start(&self) -> Option<u64> {
        let root: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, cr3",
                out(reg) root,
                options(nomem, nostack, preserves_flags),
            );
        }
        Some(root & !(super::PAGE_SIZE - 1))
    }

    #[allow(
        unsafe_code,
        reason = "DW0-H selects one typed resident PML4 with PCID and global pages disabled"
    )]
    fn load_cr3_full_flush(&mut self, root_physical_start: u64) {
        unsafe {
            core::arch::asm!(
                "mov cr3, {}",
                in(reg) root_physical_start,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize> target_seal::Sealed
    for LiveCr3ActivationTarget<'_, RANGE_CAPACITY, ROLE_CAPACITY>
{
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "the authenticated control/window aliases provide aligned atomic PTE access and local invalidation"
)]
impl ActiveScratchIo for LiveActiveScratchIo {
    fn current_cpu(&self) -> Option<crate::cpu::CpuIndex> {
        crate::arch::x86_64::syscall::current_cpu_index_for_diagnostics()
            .and_then(crate::cpu::CpuIndex::new)
    }

    fn load(&mut self, address: u64) -> u64 {
        unsafe {
            (&*(address as *const core::sync::atomic::AtomicU64))
                .load(core::sync::atomic::Ordering::SeqCst)
        }
    }

    fn store(&mut self, address: u64, value: u64) {
        unsafe {
            (&*(address as *const core::sync::atomic::AtomicU64))
                .store(value, core::sync::atomic::Ordering::SeqCst);
        }
    }

    fn compare_exchange(&mut self, address: u64, current: u64, new: u64) -> Result<(), u64> {
        unsafe { &*(address as *const core::sync::atomic::AtomicU64) }
            .compare_exchange(
                current,
                new,
                core::sync::atomic::Ordering::SeqCst,
                core::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
    }

    fn invalidate(&mut self, virtual_address: u64) {
        unsafe {
            core::arch::asm!(
                "invlpg [{}]",
                in(reg) virtual_address,
                options(nostack, preserves_flags),
            );
        }
    }
    fn zero_page(&mut self, address: u64) {
        // SAFETY: `address` is a whole direct-map page of an allocator
        // frame the caller owns; `rep stosq` writes exactly its 512 words.
        unsafe {
            core::arch::asm!(
                "rep stosq",
                inout("rdi") address => _,
                inout("rcx") ENTRY_COUNT as u64 => _,
                in("rax") 0_u64,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "the one-shot BSP bootstrap uses the same authenticated atomic scratch cells before runtime CPU identity exists"
)]
impl ActiveScratchIo for BootstrapActiveScratchIo {
    fn current_cpu(&self) -> Option<crate::cpu::CpuIndex> {
        Some(crate::cpu::CpuIndex::BOOTSTRAP)
    }

    fn load(&mut self, address: u64) -> u64 {
        unsafe {
            (&*(address as *const core::sync::atomic::AtomicU64))
                .load(core::sync::atomic::Ordering::SeqCst)
        }
    }

    fn store(&mut self, address: u64, value: u64) {
        unsafe {
            (&*(address as *const core::sync::atomic::AtomicU64))
                .store(value, core::sync::atomic::Ordering::SeqCst);
        }
    }

    fn compare_exchange(&mut self, address: u64, current: u64, new: u64) -> Result<(), u64> {
        unsafe { &*(address as *const core::sync::atomic::AtomicU64) }
            .compare_exchange(
                current,
                new,
                core::sync::atomic::Ordering::SeqCst,
                core::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
    }

    fn invalidate(&mut self, virtual_address: u64) {
        unsafe {
            core::arch::asm!(
                "invlpg [{}]",
                in(reg) virtual_address,
                options(nostack, preserves_flags),
            );
        }
    }
    fn zero_page(&mut self, address: u64) {
        // SAFETY: `address` is a whole direct-map page of an allocator
        // frame the caller owns; `rep stosq` writes exactly its 512 words.
        unsafe {
            core::arch::asm!(
                "rep stosq",
                inout("rdi") address => _,
                inout("rcx") ENTRY_COUNT as u64 => _,
                in("rax") 0_u64,
                options(nostack, preserves_flags),
            );
        }
    }
}

impl<I: ActiveScratchIo> journal_target_seal::Sealed for ActiveScratchTarget<I> {}

impl<I: ActiveScratchIo> ActiveScratchTarget<I> {
    /// The CPU whose scratch slot this target was selected for; every
    /// access re-attests that it runs there.
    #[cfg_attr(
        not(all(target_os = "none", target_arch = "x86_64")),
        allow(dead_code, reason = "only the live sessions build tracked targets")
    )]
    pub(crate) fn cpu(&self) -> crate::cpu::CpuIndex {
        self.scratch.cpu
    }

    fn require_owning_cpu(&self) -> Result<(), LiveActiveTargetError> {
        if self.io.current_cpu() != Some(self.scratch.cpu) {
            return Err(LiveActiveTargetError::WrongCpu);
        }
        Ok(())
    }

    fn scratch_leaf_index(&self) -> usize {
        ((self.scratch.window_page >> 12) & 0x1ff) as usize
    }

    fn scratch_control_index(&self) -> usize {
        ((self.scratch.control_page >> 12) & 0x1ff) as usize
    }

    fn mmio_page(&self, slot: u64) -> u64 {
        debug_assert!(slot < PER_CPU_SCRATCH_MMIO_LEAF_COUNT);
        self.scratch.control_page + (slot + 1) * PAGE_SIZE
    }

    fn mmio_leaf_index(&self, slot: u64) -> usize {
        ((self.mmio_page(slot) >> 12) & 0x1ff) as usize
    }

    /// The direct-map address of `length` bytes of `frame` at `offset`,
    /// when the frame is RAM the allocator owns.
    fn direct_address(&self, frame: FrameAddress, offset: u64, length: u64) -> Option<u64> {
        self.direct?
            .virtual_address(frame.address().checked_add(offset)?, length)
    }

    /// Whether any byte of `frame` is direct-mapped RAM, which must never
    /// get a second, uncached mapping.
    fn is_direct_mapped(&self, frame: FrameAddress) -> bool {
        self.direct
            .is_some_and(|direct| direct.overlaps(frame.address(), PAGE_SIZE))
    }

    fn scratch_leaf_address(&self) -> u64 {
        self.scratch.control_page + (self.scratch_leaf_index() as u64) * 8
    }

    fn restore_scratch_mapping(&mut self, installed: u64) {
        let leaf = self.scratch_leaf_address();
        let mut expected = installed;
        for _ in 0..3 {
            match self.io.compare_exchange(leaf, expected, 0) {
                Ok(()) => {
                    self.io.invalidate(self.scratch.window_page);
                    return;
                }
                Err(observed) if observed & !(ACCESSED | DIRTY) == installed => {
                    expected = observed;
                }
                Err(observed) => {
                    self.poisoned = true;
                    panic!("hostile active scratch leaf drift: observed {observed:#018x}");
                }
            }
        }
        self.poisoned = true;
        panic!("active scratch leaf did not converge after A/D drift");
    }

    #[allow(
        unsafe_code,
        reason = "the active Deep-owned scratch window performs bounded volatile table access and local invlpg"
    )]
    fn access_frame_entry(
        &mut self,
        frame: FrameAddress,
        index: usize,
        replacement: Option<u64>,
    ) -> Result<u64, LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        if frame.address() != self.scratch.pt.physical_start()
            && let Some(address) = self.direct_address(frame, (index as u64) * 8, 8)
        {
            let result = self.io.load(address);
            if let Some(value) = replacement {
                self.io.store(address, value);
            }
            return Ok(result);
        }
        let (base, installed) = if frame.address() == self.scratch.pt.physical_start() {
            (self.scratch.control_page, None)
        } else {
            let installed = frame.address() | PRESENT | WRITABLE | NO_EXECUTE;
            let leaf = self.scratch_leaf_address();
            if self.io.compare_exchange(leaf, 0, installed).is_err() {
                return Err(LiveActiveTargetError::Busy);
            }
            self.io.invalidate(self.scratch.window_page);
            (self.scratch.window_page, Some(installed))
        };
        let address = base + (index as u64) * 8;
        let result = self.io.load(address);
        if let Some(value) = replacement {
            self.io.store(address, value);
        }
        let Some(installed) = installed else {
            return Ok(result);
        };
        self.restore_scratch_mapping(installed);
        Ok(result)
    }

    fn zero_allocator_frame(&mut self, frame: FrameAddress) -> Result<(), LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        if frame.address() == self.scratch.pt.physical_start() {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        if let Some(address) = self.direct_address(frame, 0, PAGE_SIZE) {
            self.io.zero_page(address);
            return Ok(());
        }
        let installed = frame.address() | PRESENT | WRITABLE | NO_EXECUTE;
        let leaf = self.scratch_leaf_address();
        if self.io.compare_exchange(leaf, 0, installed).is_err() {
            return Err(LiveActiveTargetError::Busy);
        }
        self.io.invalidate(self.scratch.window_page);
        for index in 0..ENTRY_COUNT {
            self.io
                .store(self.scratch.window_page + (index as u64) * 8, 0);
        }
        self.restore_scratch_mapping(installed);
        Ok(())
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(
        unsafe_code,
        reason = "F3 reads bounded firmware table bytes through the authenticated transient Deep scratch leaf"
    )]
    fn read_physical_bytes(
        &mut self,
        frame: FrameAddress,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<(), LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        if frame.address() == self.scratch.pt.physical_start()
            || offset
                .checked_add(destination.len())
                .is_none_or(|end| end > PAGE_SIZE as usize)
        {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        if destination.is_empty() {
            return Ok(());
        }
        if let Some(address) = self.direct_address(frame, offset as u64, destination.len() as u64) {
            // SAFETY: the bytes lie inside one direct-mapped allocator frame.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    address as *const u8,
                    destination.as_mut_ptr(),
                    destination.len(),
                );
            }
            return Ok(());
        }
        let installed = frame.address() | PRESENT | NO_EXECUTE;
        let leaf = self.scratch_leaf_address();
        if self.io.compare_exchange(leaf, 0, installed).is_err() {
            return Err(LiveActiveTargetError::Busy);
        }
        self.io.invalidate(self.scratch.window_page);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.scratch.window_page as usize + offset) as *const u8,
                destination.as_mut_ptr(),
                destination.len(),
            );
        }
        self.restore_scratch_mapping(installed);
        Ok(())
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(
        unsafe_code,
        reason = "G3 initializes exclusively owned object backing through the authenticated transient Deep scratch leaf"
    )]
    fn write_physical_bytes(
        &mut self,
        frame: FrameAddress,
        offset: usize,
        source: &[u8],
    ) -> Result<(), LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        if frame.address() == self.scratch.pt.physical_start()
            || offset
                .checked_add(source.len())
                .is_none_or(|end| end > PAGE_SIZE as usize)
        {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        if source.is_empty() {
            return Ok(());
        }
        if let Some(address) = self.direct_address(frame, offset as u64, source.len() as u64) {
            // SAFETY: the bytes lie inside one direct-mapped allocator frame
            // the caller exclusively owns.
            unsafe {
                core::ptr::copy_nonoverlapping(source.as_ptr(), address as *mut u8, source.len());
            }
            return Ok(());
        }
        let installed = frame.address() | PRESENT | WRITABLE | NO_EXECUTE;
        let leaf = self.scratch_leaf_address();
        if self.io.compare_exchange(leaf, 0, installed).is_err() {
            return Err(LiveActiveTargetError::Busy);
        }
        self.io.invalidate(self.scratch.window_page);
        unsafe {
            core::ptr::copy_nonoverlapping(
                source.as_ptr(),
                (self.scratch.window_page as usize + offset) as *mut u8,
                source.len(),
            );
        }
        self.restore_scratch_mapping(installed);
        Ok(())
    }

    fn install_mmio_frame(&mut self, frame: FrameAddress) -> Result<u64, LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        // RAM the direct map holds write-back never gets an uncached alias:
        // two memory types for one frame are undefined (SDM 11.12.4).
        if frame.address() == self.scratch.pt.physical_start() || self.is_direct_mapped(frame) {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        let installed =
            frame.address() | PRESENT | WRITABLE | WRITE_THROUGH | CACHE_DISABLE | NO_EXECUTE;
        for slot in 0..PER_CPU_SCRATCH_MMIO_LEAF_COUNT {
            let leaf = self.scratch.control_page + (self.mmio_leaf_index(slot) as u64) * 8;
            if self.io.compare_exchange(leaf, 0, installed).is_ok() {
                let page = self.mmio_page(slot);
                self.io.invalidate(page);
                return Ok(page);
            }
        }
        Err(LiveActiveTargetError::Busy)
    }

    /// Performs one bounded UC/NX controller probe through the CPU-private
    /// transient leaf.  The mapping is removed before this function returns;
    /// callers must install a separate permanent MMIO leaf before retaining a
    /// controller owner.
    fn with_temporary_mmio_frame<T>(
        &mut self,
        frame: FrameAddress,
        operation: impl FnOnce(u64) -> T,
    ) -> Result<T, LiveActiveTargetError> {
        assert!(!self.poisoned, "active Deep scratch mapper is poisoned");
        self.require_owning_cpu()?;
        // RAM the direct map holds write-back never gets an uncached alias:
        // two memory types for one frame are undefined (SDM 11.12.4).
        if frame.address() == self.scratch.pt.physical_start() || self.is_direct_mapped(frame) {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        let installed =
            frame.address() | PRESENT | WRITABLE | WRITE_THROUGH | CACHE_DISABLE | NO_EXECUTE;
        let leaf = self.scratch_leaf_address();
        if self.io.compare_exchange(leaf, 0, installed).is_err() {
            return Err(LiveActiveTargetError::Busy);
        }
        self.io.invalidate(self.scratch.window_page);
        let result = operation(self.scratch.window_page);
        self.restore_scratch_mapping(installed);
        Ok(result)
    }

    fn validate_location(
        &self,
        table: FrameAddress,
        index: usize,
    ) -> Result<(), LiveActiveTargetError> {
        if index >= ENTRY_COUNT {
            return Err(LiveActiveTargetError::InvalidIndex);
        }
        // All four CPU control aliases reach one physical PT.  A generic
        // journal may never name that table: its only permitted mutations are
        // the selected carrier's private scratch/MMIO leaf CAS operations.
        if table.address() == self.scratch.pt.physical_start() {
            return Err(LiveActiveTargetError::ReservedScratchEntry);
        }
        Ok(())
    }

    #[allow(
        unsafe_code,
        reason = "aligned active page-table entries are accessed atomically through the authenticated scratch mapping"
    )]
    fn read_location(
        &mut self,
        table: FrameAddress,
        index: usize,
    ) -> Result<u64, LiveActiveTargetError> {
        self.validate_location(table, index)?;
        self.access_frame_entry(table, index, None)
    }

    #[allow(
        unsafe_code,
        reason = "serialized journal publication stores one aligned PTE through the authenticated scratch mapping"
    )]
    fn write_location(
        &mut self,
        table: FrameAddress,
        index: usize,
        value: u64,
    ) -> Result<(), LiveActiveTargetError> {
        self.validate_location(table, index)?;
        self.access_frame_entry(table, index, Some(value))
            .map(|_| ())
    }

    /// The check `apply` and `apply_if_empty` make of each write before any
    /// store: its location is valid, and is read now; the entry read.
    fn preflight_write(&mut self, write: &JournalWrite) -> Result<u64, LiveActiveTargetError> {
        self.validate_location(write.table(), write.index())?;
        self.read_location(write.table(), write.index())
    }

    /// The check `apply` and `apply_if_empty` make after the preflight reads
    /// and before any store: this CPU's scratch leaf is not installed.
    fn require_scratch_leaf_free(&mut self) -> Result<(), LiveActiveTargetError> {
        if self.io.load(self.scratch_leaf_address()) != 0 {
            return Err(LiveActiveTargetError::Busy);
        }
        Ok(())
    }
}

// SAFETY: this target is linear, root/role bound, and uses the authenticated
// Deep-owned control alias to preflight every access. After its first target
// entry write, any impossible scratch conflict is fail-stop rather than Err.
#[allow(
    unsafe_code,
    reason = "sealed active root publication implements the journal's exact all-or-fail-stop contract"
)]
unsafe impl<I: ActiveScratchIo> AtomicPageTableTarget for ActiveScratchTarget<I> {
    type Error = LiveActiveTargetError;

    fn zero_table_frame(&mut self, frame: FrameAddress) -> Result<(), Self::Error> {
        self.zero_allocator_frame(frame)
    }

    fn read_entry(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error> {
        self.read_location(table, index)
    }

    fn apply(
        &mut self,
        writes: &[JournalWrite],
        invalidations: &[VirtualPage],
    ) -> Result<(), Self::Error> {
        self.require_owning_cpu()?;
        for write in writes {
            let _ = self.preflight_write(write)?;
        }
        self.require_scratch_leaf_free()?;

        let mut wrote = false;
        for write in writes {
            if let Err(error) = self.write_location(write.table(), write.index(), write.value()) {
                if wrote {
                    panic!("active scratch access failed after page-table publication began");
                }
                return Err(error);
            }
            wrote = true;
        }
        for page in invalidations {
            self.io.invalidate(page.address());
        }
        Ok(())
    }

    /// `apply`'s checks for one write and no invalidation, in its order:
    /// this CPU, the write's location (valid, and read now), and this CPU's
    /// scratch leaf free; then, only when the location read 0, its one
    /// store. The preflight read is the read the contract asks for, so the
    /// entry is read once (DW2 §15.2).
    fn apply_if_empty(&mut self, write: JournalWrite) -> Result<Option<u64>, Self::Error> {
        self.require_owning_cpu()?;
        let found = self.preflight_write(&write)?;
        if found != 0 {
            return Ok(Some(found));
        }
        self.require_scratch_leaf_free()?;
        self.write_location(write.table(), write.index(), write.value())?;
        Ok(None)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
struct LiveGraphAccess<'borrow, 'handoff>(&'borrow mut TransitionActivationHandoff<'handoff>);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl ActivationGraphAccess for LiveGraphAccess<'_, '_> {
    type Error = TransitionActivationAccessError;

    fn read_transition(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error> {
        self.0.read_transition_entry(table, index)
    }

    fn read_inactive(&mut self, table: FrameAddress, index: usize) -> Result<u64, Self::Error> {
        self.0
            .read_inactive_entry(table, index)
            .map_err(TransitionActivationAccessError::Scratch)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn page_aligned_end(end: u64) -> Option<u64> {
    end.checked_add(ADDRESS_OFFSET_MASK)
        .map(|value| value & !ADDRESS_OFFSET_MASK)
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "linker-defined kernel segment bounds are immutable activation facts"
)]
fn live_kernel_segments() -> Result<[KernelSegment; 3], LiveActivationError> {
    unsafe extern "C" {
        static __dw_text_start: u8;
        static __dw_text_end: u8;
        static __dw_rodata_start: u8;
        static __dw_rodata_end: u8;
        static __dw_data_start: u8;
        static __dw_data_end: u8;
    }
    let text_start = core::ptr::addr_of!(__dw_text_start) as u64;
    let text_end = page_aligned_end(core::ptr::addr_of!(__dw_text_end) as u64)
        .ok_or(LiveActivationError::InvalidKernelLayout)?;
    let rodata_start = core::ptr::addr_of!(__dw_rodata_start) as u64;
    let rodata_end = page_aligned_end(core::ptr::addr_of!(__dw_rodata_end) as u64)
        .ok_or(LiveActivationError::InvalidKernelLayout)?;
    let data_start = core::ptr::addr_of!(__dw_data_start) as u64;
    let data_end = page_aligned_end(core::ptr::addr_of!(__dw_data_end) as u64)
        .ok_or(LiveActivationError::InvalidKernelLayout)?;
    Ok([
        KernelSegment {
            start: text_start,
            end: text_end,
            kind: SegmentKind::Text,
        },
        KernelSegment {
            start: rodata_start,
            end: rodata_end,
            kind: SegmentKind::ReadOnly,
        },
        KernelSegment {
            start: data_start,
            end: data_end,
            kind: SegmentKind::Writable,
        },
    ])
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "C2 reobserves privileged CPU state at the sealed one-shot boundary"
)]
unsafe fn observe_activation_cpu(
    capabilities: PagingCapabilities,
) -> Result<ActivationCpuState, LiveActivationError> {
    use core::arch::asm;
    use core::arch::x86_64::__cpuid;

    let maximum_basic = __cpuid(0).eax;
    let maximum_extended = __cpuid(0x8000_0000).eax;
    if maximum_basic < 1 || maximum_extended < 0x8000_0008 {
        return Err(LiveActivationError::WrongControlState);
    }
    let leaf_one = __cpuid(1);
    let pat_supported = leaf_one.edx & (1 << 16) != 0;
    let physical_address_width = (__cpuid(0x8000_0008).eax & 0xff) as u8;
    let cr0: u64;
    let cr3: u64;
    let cr4: u64;
    let rflags: u64;
    let stack_pointer: u64;
    let cs: u16;
    let task_register: u16;
    let mut gdtr = [0_u8; 10];
    let mut idtr = [0_u8; 10];
    let efer_low: u32;
    let efer_high: u32;
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        asm!("mov {}, rsp", out(reg) stack_pointer, options(nomem, nostack, preserves_flags));
        asm!("mov {:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
        asm!("str {:x}", out(reg) task_register, options(nomem, nostack, preserves_flags));
        asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
        asm!("sidt [{}]", in(reg) idtr.as_mut_ptr(), options(nostack, preserves_flags));
        asm!(
            "rdmsr",
            in("ecx") 0xc000_0080_u32,
            out("eax") efer_low,
            out("edx") efer_high,
            options(nomem, nostack, preserves_flags),
        );
    }
    let pat_entry_zero = if pat_supported {
        let pat_low: u32;
        let pat_high: u32;
        unsafe {
            asm!(
                "rdmsr",
                in("ecx") 0x277_u32,
                out("eax") pat_low,
                out("edx") pat_high,
                options(nomem, nostack, preserves_flags),
            );
        }
        let _ = pat_high;
        pat_low as u8
    } else {
        0
    };
    let current_root = FrameAddress::new(cr3, capabilities.physical_limit())
        .map_err(|_| LiveActivationError::WrongControlState)?;
    let efer = u64::from(efer_low) | (u64::from(efer_high) << 32);
    let gdt_limit = u16::from_le_bytes(gdtr[..2].try_into().expect("GDTR limit is two bytes"));
    let gdt_base = u64::from_le_bytes(gdtr[2..].try_into().expect("GDTR base is eight bytes"));
    let idt_limit = u16::from_le_bytes(idtr[..2].try_into().expect("IDTR limit is two bytes"));
    let idt_base = u64::from_le_bytes(idtr[2..].try_into().expect("IDTR base is eight bytes"));
    Ok(ActivationCpuState {
        processor_id: (leaf_one.ebx >> 24) as u8,
        physical_address_width,
        current_root,
        cpl: (cs & 3) as u8,
        paging_enabled: cr0 & (1 << 31) != 0,
        long_mode_active: efer & (1 << 10) != 0,
        four_level_paging: cr4 & (1 << 12) == 0,
        no_execute_enabled: efer & (1 << 11) != 0,
        write_protect_enabled: cr0 & (1 << 16) != 0,
        interrupts_enabled: rflags & (1 << 9) != 0,
        pcid_enabled: cr4 & (1 << 17) != 0,
        global_pages_enabled: cr4 & (1 << 7) != 0,
        smap_enabled: cr4 & (1 << 21) != 0,
        access_flag_set: rflags & (1 << 18) != 0,
        pat_supported,
        pat_entry_zero,
        stack_pointer,
        code_selector: cs,
        gdt_base,
        gdt_limit,
        idt_base,
        idt_limit,
        task_register,
    })
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn validate_execution_carriers(
    cpu: ActivationCpuState,
    segments: &[KernelSegment; 3],
) -> Result<(), LiveActivationError> {
    let descriptors = crate::arch::x86_64::early_descriptor_addresses()
        .ok_or(LiveActivationError::WrongControlState)?;
    let (stack_bottom, stack_top) = live_boot_stack_bounds()?;
    let facts = ExecutionCarrierFacts {
        stack_bottom,
        stack_top,
        gdt_base: descriptors.gdt,
        gdt_limit: descriptors.gdt_limit,
        idt_base: descriptors.idt,
        idt_limit: descriptors.idt_limit,
        tss_base: descriptors.tss,
        tss_limit: descriptors.tss_limit,
        code_selector: crate::arch::x86_64::gdt::KERNEL_CODE_SELECTOR.bits(),
        task_register: crate::arch::x86_64::gdt::KERNEL_TSS_SELECTOR.bits(),
        ist: descriptors.ist,
        installed_ist_tops: descriptors.installed_ist_tops,
        privilege_entry: crate::arch::x86_64::linked_privilege_entry_stack_layout()
            .map_err(|_| LiveActivationError::InvalidKernelLayout)?,
        installed_privilege_stack0: descriptors.privilege_stack0,
    };
    if !execution_carriers_match(cpu, segments, facts) {
        return Err(LiveActivationError::WrongControlState);
    }
    Ok(())
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "linker-owned boot-stack bounds are immutable activation facts"
)]
fn live_boot_stack_bounds() -> Result<(u64, u64), LiveActivationError> {
    unsafe extern "C" {
        static __dw_boot_stack_bottom: u8;
        static __dw_boot_stack_top: u8;
    }
    let bottom = core::ptr::addr_of!(__dw_boot_stack_bottom) as u64;
    let top = core::ptr::addr_of!(__dw_boot_stack_top) as u64;
    if bottom >= top || !bottom.is_multiple_of(PAGE_SIZE) {
        return Err(LiveActivationError::InvalidKernelLayout);
    }
    Ok((bottom, top))
}

fn range_avoids_ist_guards(ist: IstStackLayout, start: u64, end: u64) -> bool {
    start < end
        && ist.stacks().iter().all(|stack| {
            let guard_end = stack.guard_page + PAGE_SIZE;
            end <= stack.guard_page || start >= guard_end
        })
}

fn range_is_retained_writable(
    writable: KernelSegment,
    ist: IstStackLayout,
    start: u64,
    inclusive_limit: u16,
) -> bool {
    start
        .checked_add(u64::from(inclusive_limit) + 1)
        .is_some_and(|end| {
            start >= writable.start
                && end <= writable.end
                && range_avoids_ist_guards(ist, start, end)
        })
}

fn execution_carriers_match(
    cpu: ActivationCpuState,
    segments: &[KernelSegment; 3],
    facts: ExecutionCarrierFacts,
) -> bool {
    let Some(writable) = segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::Writable)
    else {
        return false;
    };
    let stack_has_headroom = cpu
        .stack_pointer
        .checked_sub(MIN_ACTIVATION_STACK_HEADROOM)
        .is_some_and(|lowest_push| lowest_push >= facts.stack_bottom)
        && cpu.stack_pointer <= facts.stack_top
        && range_avoids_ist_guards(facts.ist, facts.stack_bottom, facts.stack_top);
    let ist_stacks = facts.ist.stacks();
    let ist_tops_match =
        facts.installed_ist_tops == [ist_stacks[0].top, ist_stacks[1].top, ist_stacks[2].top];
    let ist_stacks_retained = ist_stacks.iter().all(|stack| {
        stack.bottom >= writable.start
            && stack.top <= writable.end
            && stack.bottom < stack.top
            && range_avoids_ist_guards(facts.ist, stack.bottom, stack.top)
    });
    let privilege_entry_retained = facts.privilege_entry.bottom >= writable.start
        && facts.privilege_entry.top <= writable.end
        && facts.privilege_entry.bottom < facts.privilege_entry.top
        && facts.installed_privilege_stack0 == facts.privilege_entry.top
        && range_avoids_ist_guards(
            facts.ist,
            facts.privilege_entry.bottom,
            facts.privilege_entry.top,
        );
    stack_has_headroom
        && facts.ist.has_exact_shape()
        && ist_tops_match
        && ist_stacks_retained
        && privilege_entry_retained
        && cpu.code_selector == facts.code_selector
        && cpu.gdt_base == facts.gdt_base
        && cpu.gdt_limit == facts.gdt_limit
        && cpu.idt_base == facts.idt_base
        && cpu.idt_limit == facts.idt_limit
        && cpu.task_register == facts.task_register
        && range_is_retained_writable(*writable, facts.ist, facts.gdt_base, facts.gdt_limit)
        && range_is_retained_writable(*writable, facts.ist, facts.idt_base, facts.idt_limit)
        && range_is_retained_writable(*writable, facts.ist, facts.tss_base, facts.tss_limit)
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn validate_live_observation(
    cpu: ActivationCpuState,
    handoff: &TransitionActivationHandoff,
) -> Result<(), LiveActivationError> {
    if cpu.processor_id != handoff.processor_id() || cpu.cpl != 0 {
        return Err(LiveActivationError::WrongProcessorState);
    }
    if cpu.current_root != handoff.transition_root()
        || cpu.physical_address_width
            != handoff.capabilities().physical_limit().exclusive().ilog2() as u8
        || !cpu.paging_enabled
        || !cpu.long_mode_active
        || !cpu.four_level_paging
        || !cpu.no_execute_enabled
        || !cpu.write_protect_enabled
        || cpu.interrupts_enabled
        || cpu.pcid_enabled
        || cpu.global_pages_enabled
        || cpu.smap_enabled
        || cpu.access_flag_set
        || !cpu.pat_supported
        || cpu.pat_entry_zero != 6
    {
        return Err(LiveActivationError::WrongControlState);
    }
    Ok(())
}

// SAFETY: the implementation is sealed in the C1 transition authority module.
// It revalidates every recoverable fact before exposing a prepared typestate;
// its commit retires that authority before one CR3 write and has no post-write
// failure or destructor path.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "privileged observation and the sole CR3 write form the audited C2 boundary"
)]
unsafe impl<'a, 'handoff, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    Cr3ActivationTarget<TransitionActivationHandoff<'handoff>>
    for LiveCr3ActivationTarget<'a, RANGE_CAPACITY, ROLE_CAPACITY>
{
    type Error = LiveActivationError;
    type Active = LiveActivePagingTarget<'a, RANGE_CAPACITY, ROLE_CAPACITY>;

    fn observe(
        &mut self,
        handoff: &mut TransitionActivationHandoff,
    ) -> Result<(ActivationCpuState, PagingCapabilities), Self::Error> {
        let capabilities = handoff.capabilities();
        let cpu = unsafe { observe_activation_cpu(capabilities) }?;
        validate_live_observation(cpu, handoff)?;
        handoff
            .revalidate_temporary_path(cpu.current_root)
            .map_err(|_| LiveActivationError::Transition)?;
        Ok((cpu, capabilities))
    }

    fn preflight(
        &mut self,
        handoff: &mut TransitionActivationHandoff,
        root: &PageTableRoot,
        identity: TableIdentity,
    ) -> Result<(), Self::Error> {
        let kernel_roles = self
            .kernel_roles
            .as_ref()
            .ok_or(LiveActivationError::WrongControlState)?;
        let ap_trampoline = self
            .ap_trampoline
            .as_ref()
            .ok_or(LiveActivationError::WrongControlState)?;
        let segments = live_kernel_segments()?;
        let ist = crate::arch::x86_64::linked_ist_stack_layout()
            .map_err(|_| LiveActivationError::InvalidKernelLayout)?;
        let thread_stacks = crate::arch::x86_64::linked_thread_kernel_stack_layout()
            .map_err(|_| LiveActivationError::InvalidKernelLayout)?;
        let privilege_entry = crate::arch::x86_64::linked_privilege_entry_stack_layout()
            .map_err(|_| LiveActivationError::InvalidKernelLayout)?;
        crate::arch::x86_64::linked_terminal_reaper_stack_layout()
            .map_err(|_| LiveActivationError::InvalidKernelLayout)?;
        let carrier_cpu = unsafe { observe_activation_cpu(handoff.capabilities()) }?;
        validate_live_observation(carrier_cpu, handoff)?;
        validate_execution_carriers(carrier_cpu, &segments)?;
        let capabilities = handoff.capabilities();
        let transition_root = handoff.transition_root();
        let graph_pending = unsafe { &mut *GRAPH_VALIDATION_WORKSPACE.pending.get() };
        let graph_visited = unsafe { &mut *GRAPH_VALIDATION_WORKSPACE.visited.get() };
        validate_inactive_graph_with_workspace(
            &mut LiveGraphAccess(handoff),
            &*self.roles,
            kernel_roles,
            Some(ap_trampoline),
            identity,
            transition_root,
            self.scratch,
            &segments,
            ist,
            &thread_stacks,
            privilege_entry,
            capabilities,
            graph_pending,
            graph_visited,
        )
        .map_err(|_| LiveActivationError::Graph)?;
        if root.frame().address() != identity.physical_start() {
            return Err(LiveActivationError::WrongControlState);
        }

        // This is the last recoverable observation after all scratch-window
        // reads. It proves the old root/path/empty leaf were restored before a
        // prepared activation can escape.
        let cpu = unsafe { observe_activation_cpu(capabilities) }?;
        validate_live_observation(cpu, handoff)?;
        validate_execution_carriers(cpu, &segments)?;
        handoff
            .revalidate_temporary_path(cpu.current_root)
            .map_err(|_| LiveActivationError::Transition)?;
        self.root_identity = Some(identity);
        Ok(())
    }

    unsafe fn activate(
        self,
        mut handoff: TransitionActivationHandoff,
        root: FrameAddress,
    ) -> Self::Active {
        // Final drift checks are deliberately fail-stop and occur before the
        // retirement CAS or irreversible CR3 write.
        let capabilities = handoff.capabilities();
        let cpu = unsafe { observe_activation_cpu(capabilities) }
            .expect("C2 CPU state drifted after successful preflight");
        validate_live_observation(cpu, &handoff)
            .expect("C2 processor/control state drifted after successful preflight");
        let segments = live_kernel_segments()
            .expect("C2 linker segment layout drifted after successful preflight");
        validate_execution_carriers(cpu, &segments)
            .expect("C2 stack or descriptor carrier drifted after successful preflight");
        handoff
            .revalidate_temporary_path(cpu.current_root)
            .expect("C2 transition path drifted after successful preflight");
        let kernel_roles = self
            .kernel_roles
            .expect("C2 kernel image roles were not published during preflight");
        let ap_trampoline = self
            .ap_trampoline
            .expect("C2 AP trampoline ownership was not retained during preflight");
        let _root_identity = self
            .root_identity
            .expect("C2 root identity was not retained during preflight");
        handoff.retire_before_activation();
        unsafe {
            core::arch::asm!(
                "mov cr3, {}",
                in(reg) root.address(),
                options(nostack, preserves_flags),
            );
        }
        LiveActivePagingTarget {
            roles: self.roles,
            _kernel_roles: kernel_roles,
            ap_trampoline,
            ap_trampoline_mapped: true,
            scratch_bindings: self.scratch,
            bootstrap_scratch_available: true,
            _not_send_sync: core::marker::PhantomData,
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    LiveActivePagingTarget<'_, RANGE_CAPACITY, ROLE_CAPACITY>
{
    fn bootstrap_scratch_target(
        &self,
    ) -> Result<ActiveScratchTarget<BootstrapActiveScratchIo>, LiveActiveTargetError> {
        if !self.bootstrap_scratch_available {
            return Err(LiveActiveTargetError::WrongCpu);
        }
        self.scratch_bindings
            .target_for_current_cpu(BootstrapActiveScratchIo)
    }

    fn current_scratch_target(
        &self,
    ) -> Result<ActiveScratchTarget<LiveActiveScratchIo>, LiveActiveTargetError> {
        self.scratch_bindings
            .target_for_current_cpu(LiveActiveScratchIo)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn read_physical_bytes_with_scratch<I: ActiveScratchIo>(
    root: &PageTableRoot,
    scratch: &mut ActiveScratchTarget<I>,
    physical_start: u64,
    destination: &mut [u8],
) -> Result<(), LiveActiveTargetError> {
    let mut physical = physical_start;
    let mut copied = 0_usize;
    while copied < destination.len() {
        let page = physical & !(PAGE_SIZE - 1);
        let offset = usize::try_from(physical & (PAGE_SIZE - 1))
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        let take = (PAGE_SIZE as usize - offset).min(destination.len() - copied);
        let frame = FrameAddress::new(page, root.physical_limit())
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        scratch.read_physical_bytes(frame, offset, &mut destination[copied..copied + take])?;
        physical = physical
            .checked_add(take as u64)
            .ok_or(LiveActiveTargetError::InvalidIndex)?;
        copied += take;
    }
    Ok(())
}

/// What growing the frame-role table left: its slots, the runs of RAM it
/// lives in, and the allocator's free pages and largest free block, in
/// pages, right after the move.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct FrameRoleGrowth {
    pub(crate) slots: usize,
    pub(crate) pieces: usize,
    pub(crate) free_pages: u64,
    pub(crate) largest_free_pages: u64,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl<'root, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
    ActiveDeepPaging<LiveActivePagingTarget<'root, RANGE_CAPACITY, ROLE_CAPACITY>>
{
    /// Permanently closes the fixed-BSP scratch bootstrap boundary once slot
    /// zero's runtime identity is installed. AP release and all later carrier
    /// work may then construct scratch targets only from hardware-current CPU
    /// identity.
    pub(crate) fn retire_bootstrap_scratch_binding(&mut self) -> Result<(), LiveActiveTargetError> {
        let current = crate::arch::x86_64::syscall::current_cpu_index_for_diagnostics()
            .and_then(crate::cpu::CpuIndex::new);
        if current != Some(crate::cpu::CpuIndex::BOOTSTRAP)
            || !self.target.bootstrap_scratch_available
        {
            return Err(LiveActiveTargetError::WrongCpu);
        }
        self.target.bootstrap_scratch_available = false;
        Ok(())
    }

    pub(crate) fn install_ap_trampoline_image(
        &mut self,
        image: &[u8; PAGE_SIZE as usize],
    ) -> Result<(), LiveActiveTargetError> {
        self.target
            .roles
            .validate_architecture_bootstrap(&self.target.ap_trampoline)
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        if !self.target.ap_trampoline_mapped {
            return Err(LiveActiveTargetError::InvalidIndex);
        }
        let frame = FrameAddress::new(
            self.target.ap_trampoline.physical_start(),
            self.root.physical_limit(),
        )
        .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        self.target
            .current_scratch_target()?
            .write_physical_bytes(frame, 0, image)
    }

    pub(crate) fn ap_trampoline_physical_start(&self) -> u64 {
        assert!(
            self.target.ap_trampoline_mapped,
            "AP trampoline mapping was already retired"
        );
        self.target.ap_trampoline.physical_start()
    }

    /// Removes the low identity leaf once every AP has reached its private
    /// higher-half parked carrier. The live-mapping state is consumed exactly
    /// once so no later caller can reinstall or execute the retired trampoline.
    pub(crate) fn retire_ap_trampoline_mapping(&mut self) -> Result<(), LiveActiveTargetError> {
        if !self.target.ap_trampoline_mapped {
            return Err(LiveActiveTargetError::InvalidIndex);
        }
        let grant = &self.target.ap_trampoline;
        if self
            .target
            .roles
            .validate_architecture_bootstrap(grant)
            .is_err()
            || grant.byte_len() != PAGE_SIZE
        {
            return Err(LiveActiveTargetError::InvalidIndex);
        }
        let page = match VirtualPage::new(grant.physical_start()) {
            Ok(page) => page,
            Err(_) => return Err(LiveActiveTargetError::InvalidIndex),
        };
        let mut scratch = self.target.current_scratch_target()?;
        let mut storage = JournalStorage::<4, 1>::new();
        let mut journal = PageTableJournal::<_, 4, 1>::new(&mut scratch, &mut storage);
        let result = self.root.retire_architecture_bootstrap_identity_page(
            &mut journal,
            page,
            grant.physical_start(),
        );
        match result.and_then(|()| journal.publish().map_err(super::super::MapError::Access)) {
            Ok(()) => {
                self.target.ap_trampoline_mapped = false;
                Ok(())
            }
            Err(_) => Err(LiveActiveTargetError::InvalidIndex),
        }
    }

    pub(crate) fn read_physical_bytes(
        &mut self,
        physical_start: u64,
        destination: &mut [u8],
    ) -> Result<(), LiveActiveTargetError> {
        let mut scratch = self.target.current_scratch_target()?;
        read_physical_bytes_with_scratch(&self.root, &mut scratch, physical_start, destination)
    }

    /// Early one-shot BSP physical access used before runtime CPU identity is
    /// installed. No AP can execute while this helper is reachable.
    pub(crate) fn read_bootstrap_physical_bytes(
        &mut self,
        physical_start: u64,
        destination: &mut [u8],
    ) -> Result<(), LiveActiveTargetError> {
        let mut scratch = self.target.bootstrap_scratch_target()?;
        read_physical_bytes_with_scratch(&self.root, &mut scratch, physical_start, destination)
    }

    /// Whether any page of `[start, end)` is RAM the kernel accounts for
    /// (allocator candidates, its image, modules, tables, object backing).
    pub(crate) fn owns_physical(&self, start: u64, end: u64) -> bool {
        end.checked_sub(start)
            .and_then(|len| crate::memory::physical::PhysicalRange::new(start, len).ok())
            .map_or(true, |range| self.target.roles.owns_any(range))
    }

    /// The direct-map address of one whole frame of allocator RAM, such as
    /// an architecture frame the kernel keeps for good (DW2 M2).
    pub(crate) fn direct_map_page(&self, frame: FrameAddress) -> Option<u64> {
        self.target
            .scratch_bindings
            .direct?
            .virtual_address(frame.address(), PAGE_SIZE)
    }

    /// Moves the frame-role table into the runs of RAM staged for it while
    /// the deep root was built, at the table map's one virtual range (DW2 M7
    /// §12.9), which also switches the frame allocator to the buddy
    /// allocator (DW2 M7 §12.2), and returns the slot count, the runs, and
    /// the free memory after the move. The early BSP is the only CPU
    /// running.
    #[allow(
        unsafe_code,
        reason = "the table map is the role table's mapping of the runs the manager staged"
    )]
    pub(crate) fn grow_frame_roles(&mut self) -> Result<FrameRoleGrowth, LiveActiveTargetError> {
        use crate::arch::x86_64::mm::table_map::TABLE_MAP_BASE;
        let roles = &mut *self.target.roles;
        let layout = roles
            .grown_layout()
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        let Some(table) = self.target.scratch_bindings.table else {
            return Err(LiveActiveTargetError::InvalidIndex);
        };
        if !table
            .pieces()
            .iter()
            .map(|piece| (piece.physical, piece.bytes / PAGE_SIZE))
            .eq(roles.staged_growth_parts())
        {
            return Err(LiveActiveTargetError::InvalidIndex);
        }
        // SAFETY: the active root passed the inactive graph check with this
        // table map bound (DW2 M7 §12.9 item 5): its leaves map exactly the
        // map's pieces, back to back from `TABLE_MAP_BASE` (page-aligned),
        // read-write and supervisor-only, and the pieces are the manager's
        // staged runs in staging order (checked there and again above).
        // Every other root copies the kernel half, so the mapping is the same
        // in every address space and never changes. The runs are the
        // manager's own allocations, which it keeps for good; nothing hands
        // out another address for them.
        unsafe { roles.adopt_storage(TABLE_MAP_BASE as *mut u8) }
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        // On-demand backings reach their index pages through the direct map
        // (DW2 M6 §8.3), once every allocator range is checked to lie in it.
        if let Some(direct) = self.target.scratch_bindings.direct {
            let memory = DirectMapIndexMemory::new(direct, roles.allocator_ranges());
            roles.set_index_memory(DIRECT_MAP_INDEX_MEMORY.init(memory));
        }
        Ok(FrameRoleGrowth {
            slots: layout.slot_count(),
            pieces: table.pieces().len(),
            free_pages: roles.available_frames(),
            largest_free_pages: roles.largest_free_pages(),
        })
    }

    pub(crate) fn install_kernel_mmio_page(
        &mut self,
        frame: FrameAddress,
    ) -> Result<u64, LiveActiveTargetError> {
        let page = self
            .target
            .bootstrap_scratch_target()?
            .install_mmio_frame(frame)?;
        // No PCI BAR may later be admitted over a kernel MMIO page.
        crate::device::pci::KERNEL_MMIO.record(frame.address());
        Ok(page)
    }

    /// Gives one admitted PCI memory BAR a permanent device-MMIO frame role
    /// (storage K3). The early BSP is the only CPU running.
    ///
    /// # Safety
    ///
    /// `[base, base + size)` must be a BAR the boot PCI probe sized and
    /// admitted: page-granular, below the physical limit, and clear of every
    /// memory-map range that is not MMIO.
    #[allow(
        unsafe_code,
        reason = "BAR provenance is the caller's boot-time PCI probe"
    )]
    pub(crate) unsafe fn import_device_mmio(
        &mut self,
        base: u64,
        size: u64,
    ) -> Result<crate::memory::frame_roles::ObjectBackingGrant, LiveActiveTargetError> {
        let range = crate::memory::physical::PhysicalRange::new(base, size)
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        // SAFETY: forwarded from this function's contract.
        unsafe { self.target.roles.import_device_mmio(range) }
            .map_err(|_| LiveActiveTargetError::InvalidIndex)
    }

    /// Allocates one frame below `exclusive_ceiling`, zeroes it through the
    /// bootstrap scratch leaf, and retains it for a permanent architecture
    /// structure. The early BSP is the only CPU running.
    #[allow(
        unsafe_code,
        reason = "the bootstrap scratch session zeroes the exclusive allocation before its typed role transition"
    )]
    pub(crate) fn allocate_zeroed_architecture_frame(
        &mut self,
        kind: crate::memory::frame_roles::ArchitectureBootstrapKind,
        exclusive_ceiling: u64,
    ) -> Result<ArchitectureBootstrapGrant, LiveActiveTargetError> {
        let allocation = self
            .target
            .roles
            .allocate_below(1, exclusive_ceiling)
            .map_err(|_| LiveActiveTargetError::InvalidIndex)?;
        let zeroed = FrameAddress::new(allocation.physical_start(), self.root.physical_limit())
            .map_err(|_| LiveActiveTargetError::InvalidIndex)
            .and_then(|frame| {
                self.target
                    .bootstrap_scratch_target()?
                    .zero_allocator_frame(frame)
            });
        if let Err(error) = zeroed {
            self.target
                .roles
                .cancel_allocation(allocation)
                .unwrap_or_else(|_| {
                    panic!("architecture frame rollback lost allocation authority")
                });
            return Err(error);
        }
        // SAFETY: the whole one-page allocation was zeroed immediately above
        // through the authenticated bootstrap scratch mapping.
        unsafe {
            self.target
                .roles
                .assume_architecture_bootstrap_initialized(allocation, kind)
        }
        .map_err(|_| LiveActiveTargetError::InvalidIndex)
    }

    /// Makes a one-shot UC/NX probe mapping while the early BSP still owns the
    /// bootstrap scratch binding.  It intentionally cannot return a raw
    /// controller pointer beyond `operation`.
    pub(crate) fn with_bootstrap_kernel_mmio_page<T>(
        &mut self,
        frame: FrameAddress,
        operation: impl FnOnce(u64) -> T,
    ) -> Result<T, LiveActiveTargetError> {
        self.target
            .bootstrap_scratch_target()?
            .with_temporary_mmio_frame(frame, operation)
    }

    /// Revalidates a retained move-only selection against the physical CPU and
    /// CR3 without manufacturing a second residency token. Same-Process
    /// sibling switches use this before updating only carrier Thread state.
    #[allow(
        unsafe_code,
        reason = "the retained active-root token is checked against current CPU identity and CR3"
    )]
    pub(crate) fn validate_current_process_root_selection(
        &self,
        active_root: &ActiveRootSelection,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<(), RootBindingError> {
        let cpu = crate::arch::x86_64::syscall::current_cpu_index_for_diagnostics()
            .and_then(crate::cpu::CpuIndex::new)
            .ok_or(RootBindingError::CpuMismatch)?;
        let observed_root: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, cr3",
                out(reg) observed_root,
                options(nostack, preserves_flags),
            );
        }
        let (_, _, selected_address_space) = self.root_bindings.active_root_for_process(
            &self.root,
            active_root,
            cpu,
            observed_root,
            process,
        )?;
        if selected_address_space != address_space {
            return Err(RootBindingError::RootMismatch);
        }
        Ok(())
    }

    pub(crate) fn bind_primordial_address_space(
        &mut self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<(), RootBindingError> {
        if self.root_bindings.kernel_half().is_err() {
            let mut scratch = self
                .target
                .current_scratch_target()
                .map_err(|_| RootBindingError::CpuMismatch)?;
            let kernel_half = KernelHalfBinding::capture(
                &mut scratch,
                &*self.target.roles,
                &self.root,
                self.identity,
            )?;
            self.root_bindings.install_kernel_half(kernel_half)?;
        }
        self.root_bindings.bind_primordial(
            &*self.target.roles,
            address_space,
            process,
            &self.root,
            self.identity,
        )
    }

    /// Constructs the permanently retained architecture-private root for every
    /// fixed CPU slot. This is intentionally separate from Process binding:
    /// the resulting roots have no portable address-space identity.
    #[allow(
        unsafe_code,
        reason = "the committed typed PML4 grant becomes a permanently retained CPU execution root"
    )]
    pub(crate) fn reserve_kernel_execution_roots(&mut self) -> Result<(), RootBindingError> {
        for index in 0..crate::cpu::CPU_CAPACITY {
            let cpu = crate::cpu::CpuIndex::new(index)
                .unwrap_or_else(|| panic!("fixed CPU capacity contains invalid index"));
            let mut scratch = self
                .target
                .current_scratch_target()
                .map_err(|_| RootBindingError::CpuMismatch)?;
            reserve_kernel_execution_root_parts(
                &self.root,
                &self.root_bindings,
                &mut self.kernel_execution_roots,
                self.target.roles,
                &mut scratch,
                cpu,
            )?;
        }
        Ok(())
    }

    pub(crate) fn kernel_execution_root(
        &self,
        cpu: crate::cpu::CpuIndex,
    ) -> Result<&KernelExecutionRoot, RootBindingError> {
        self.kernel_execution_roots.get(cpu)
    }

    pub(crate) fn validates_cpu_scratch_binding(&self, cpu: crate::cpu::CpuIndex) -> bool {
        self.target
            .scratch_bindings
            .for_cpu(cpu)
            .is_some_and(|binding| {
                binding.cpu == cpu
                    && binding.window_page != 0
                    && binding.control_page == binding.window_page + PAGE_SIZE
                    && binding.pt.physical_start() != 0
            })
    }

    pub(crate) fn prepare_ap_kernel_root_entry(
        &self,
        cpu: crate::cpu::CpuIndex,
    ) -> Result<PreparedKernelRootEntry, RootBindingError> {
        self.kernel_execution_roots
            .prepare_entry(cpu, self.root.frame().address())
    }

    pub(crate) fn commit_ap_kernel_root_entry(
        &self,
        executed: ExecutedKernelRootEntry,
    ) -> ActiveKernelExecutionRoot {
        self.kernel_execution_roots.commit_entry(executed)
    }

    /// Audited Process->CPU-kernel-root transition. The move-only Process
    /// selection is consumed; callers must retain the returned kernel token
    /// before performing any reaper work.
    pub(crate) fn enter_kernel_execution_root(
        &self,
        active: ActiveRootSelection,
    ) -> Result<ActiveKernelExecutionRoot, (RootBindingError, ActiveRootSelection)> {
        let kernel = match self.kernel_execution_root(active.cpu()) {
            Ok(kernel) => kernel,
            Err(error) => return Err((error, active)),
        };
        self.root_bindings
            .activate_kernel_execution_root(kernel, active, &mut LiveRootSwitchTarget)
    }

    pub(crate) fn prepare_kernel_execution_root_switch(
        &self,
        active: ActiveRootSelection,
    ) -> Result<PreparedKernelExecutionRootSwitch, (RootBindingError, ActiveRootSelection)> {
        let kernel = match self.kernel_execution_root(active.cpu()) {
            Ok(kernel) => kernel,
            Err(error) => return Err((error, active)),
        };
        self.root_bindings
            .prepare_kernel_execution_root_switch(kernel, active)
    }

    pub(crate) fn execute_kernel_execution_root_switch(
        prepared: PreparedKernelExecutionRootSwitch,
    ) -> Result<ExecutedKernelExecutionRootSwitch, (RootBindingError, ActiveRootSelection)> {
        prepared.execute(&mut LiveRootSwitchTarget)
    }

    pub(crate) fn commit_kernel_execution_root_switch(
        &self,
        executed: ExecutedKernelExecutionRootSwitch,
    ) -> ActiveKernelExecutionRoot {
        self.root_bindings
            .commit_kernel_execution_root_switch(executed)
    }

    /// Reserves a distinct child PML4, initializes only its supervisor half
    /// from the typed primordial kernel-half borrow, then publishes the exact
    /// portable-key/Process binding. Every failure before root publication
    /// returns the allocation to the role manager.
    #[allow(
        unsafe_code,
        reason = "the committed typed PML4 grant becomes one linearly owned PageTableRoot"
    )]
    pub(crate) fn reserve_child_address_space(
        &mut self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<(), RootBindingError> {
        let mut scratch = self
            .target
            .current_scratch_target()
            .map_err(|_| RootBindingError::CpuMismatch)?;
        reserve_child_address_space_parts(
            &self.root,
            &mut self.root_bindings,
            self.target.roles,
            &mut scratch,
            process,
            address_space,
        )
    }

    pub(crate) fn prepare_process_root_selection(
        &self,
        cpu: crate::cpu::CpuIndex,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<PreparedRootSelection, RootBindingError> {
        self.root_bindings
            .prepare_selection(cpu, process, address_space)
    }

    #[allow(
        clippy::result_large_err,
        reason = "the allocation-free carrier must recover both move-only root-selection tokens"
    )]
    pub(crate) fn activate_process_root_selection(
        &self,
        prepared: PreparedRootSelection,
        previous: Option<ActiveRootSelection>,
    ) -> Result<ActiveRootSelection, RootSelectionFailure> {
        self.root_bindings
            .activate_selection(prepared, previous, &mut LiveRootSwitchTarget)
    }

    pub(crate) fn prepare_process_root_switch(
        &self,
        prepared: PreparedRootSelection,
        previous: Option<ActiveRootSelection>,
    ) -> Result<PreparedProcessRootSwitch, RootSelectionFailure> {
        self.root_bindings
            .prepare_selection_switch(prepared, previous)
    }

    pub(crate) fn execute_process_root_switch(
        prepared: PreparedProcessRootSwitch,
    ) -> Result<ExecutedProcessRootSwitch, RootSelectionFailure> {
        prepared.execute(&mut LiveRootSwitchTarget)
    }

    pub(crate) fn commit_process_root_switch(
        &self,
        executed: ExecutedProcessRootSwitch,
    ) -> ActiveRootSelection {
        self.root_bindings.commit_selection_switch(executed)
    }

    /// Audited CPU-kernel-root -> Process transition. The kernel-root token is
    /// move-only and the live target observes both CPU identity and CR3 before
    /// accepting it, so a stale token cannot leak a different Process
    /// residency through the carrier.
    #[allow(
        clippy::result_large_err,
        reason = "the allocation-free carrier must recover both move-only root-selection tokens"
    )]
    pub(crate) fn activate_from_kernel_execution_root(
        &self,
        prepared: PreparedRootSelection,
        previous: ActiveKernelExecutionRoot,
    ) -> Result<ActiveRootSelection, KernelRootSelectionFailure> {
        self.root_bindings.activate_from_kernel_execution_root(
            prepared,
            previous,
            &mut LiveRootSwitchTarget,
        )
    }

    pub(crate) fn prepare_from_kernel_execution_root_switch(
        &self,
        prepared: PreparedRootSelection,
        previous: ActiveKernelExecutionRoot,
    ) -> Result<PreparedKernelToProcessRootSwitch, KernelRootSelectionFailure> {
        self.root_bindings
            .prepare_from_kernel_execution_root_switch(prepared, previous)
    }

    pub(crate) fn execute_from_kernel_execution_root_switch(
        prepared: PreparedKernelToProcessRootSwitch,
    ) -> Result<ExecutedKernelToProcessRootSwitch, KernelRootSelectionFailure> {
        prepared.execute(&mut LiveRootSwitchTarget)
    }

    pub(crate) fn commit_from_kernel_execution_root_switch(
        &self,
        executed: ExecutedKernelToProcessRootSwitch,
    ) -> ActiveRootSelection {
        self.root_bindings
            .commit_from_kernel_execution_root_switch(executed)
    }

    pub(crate) fn abandon_process_root_selection(
        &self,
        prepared: PreparedRootSelection,
    ) -> Result<(), RootBindingError> {
        self.root_bindings.abandon_selection(prepared)
    }

    /// How many CPUs are resident on an exited child's root (design §11.2.12
    /// rule 3); its teardown waits until none is.
    pub(crate) fn child_root_resident_count(
        &self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<usize, RootBindingError> {
        self.root_bindings.resident_count(process, address_space)
    }

    /// Retires an exited child's empty root. Returns the teardown barrier's
    /// permit, which releases the shootdown-initiator lock S its caller took
    /// beneath P (D1 option B4); an error means nothing was published.
    pub(crate) fn teardown_empty_child_address_space(
        &mut self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<crate::memory::address_region::ReclaimPermit, RootBindingError> {
        let reservation = self
            .user_pins
            .reserve_teardown(address_space)
            .map_err(|_| RootBindingError::MutationInFlight)?;
        let mut scratch = self
            .target
            .current_scratch_target()
            .map_err(|_| RootBindingError::CpuMismatch)?;
        self.root_bindings.teardown_empty_owned_settled(
            self.target.roles,
            &mut scratch,
            process,
            address_space,
            &self.user_pins,
            reservation,
        )
    }

    /// Starts an owed teardown step on an exited child's root: moves it one
    /// way into retiring (DW2 §10.14 revision 2 item 0; repeated on every
    /// later step, it changes nothing), or reports the CPU resident or the
    /// mutation in flight that holds it back (§10.17 B-1).
    pub(crate) fn begin_child_root_teardown_step(
        &self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<address_space::TeardownStepStart, RootBindingError> {
        self.root_bindings
            .begin_teardown_step(process, address_space)
    }

    /// Whether an exited child's root is retiring.
    pub(crate) fn child_root_is_retiring(
        &self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<bool, RootBindingError> {
        self.root_bindings.is_retiring(process, address_space)
    }

    /// Whether any user pin or mutation holds part of `address_space`.
    pub(crate) fn user_pins_hold_any(
        &self,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> bool {
        self.user_pins.holds_any(address_space)
    }

    /// The sealed teardown publisher of a retiring child root (DW2 §10.14
    /// revision 2 item 1), alive only within this paging lock hold.
    pub(crate) fn retiring_teardown_publisher(
        &self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
        proof: &crate::task::ProcessQuiescenceProof,
    ) -> Result<address_space::RetiringRootPublisher<'_>, RootBindingError> {
        self.root_bindings
            .retiring_teardown_publisher(process, address_space, proof)
    }

    /// One table step of a retiring child root (DW2 §10.14 revision 2
    /// item 2), holding the pin reservation for this step only.
    pub(crate) fn teardown_retiring_tables_step(
        &mut self,
        process: crate::task::ProcessKey,
        address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<address_space::TableTeardownStep, RootBindingError> {
        let reservation = self
            .user_pins
            .reserve_teardown(address_space)
            .map_err(|_| RootBindingError::MutationInFlight)?;
        let mut scratch = self
            .target
            .current_scratch_target()
            .map_err(|_| RootBindingError::CpuMismatch)?;
        self.root_bindings.teardown_tables_step(
            self.target.roles,
            &mut scratch,
            process,
            address_space,
            &self.user_pins,
            reservation,
        )
    }
}

/// The live process session's builder and every constructor of a session
/// over it, sealed in one module (D1 commit 9): the builder is private here,
/// so outside this module a usercopy session exists only through
/// `GuardFreeValue::usercopy_process_address_space`, whose token only a
/// guard-free P guard mints. "No usercopy under T" (H0 §12.8) is therefore a
/// type fact for the primordial runtime. The page-table mutation,
/// return-validation and pin-settlement sessions wrap the same builder and
/// expose no copy.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod live_sessions {
    use super::*;

    /// What [`ActiveDeepPaging::live_session_checks`] produced: the root
    /// bound to the copied identity, that identity and its address space,
    /// and this CPU's scratch target and slot.
    struct LiveSessionChecks<'a> {
        root: &'a PageTableRoot,
        identity: TableIdentity,
        address_space: crate::memory::address_region::AddressSpaceKey,
        scratch: ActiveScratchTarget<LiveActiveScratchIo>,
        cpu: crate::cpu::CpuIndex,
    }

    impl<'root, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
        ActiveDeepPaging<LiveActivePagingTarget<'root, RANGE_CAPACITY, ROLE_CAPACITY>>
    {
        /// The page-table mutation session for `process`'s current root (D1
        /// option B3): root selection, table candidates and the coherent
        /// publisher, with no usercopy.
        pub(crate) fn page_table_mutation_session(
            &mut self,
            active_root: &ActiveRootSelection,
            process: crate::task::ProcessKey,
        ) -> user_access::PageTableMutationSession<'_, 'root, RANGE_CAPACITY, ROLE_CAPACITY>
        {
            user_access::PageTableMutationSession::new(
                self.build_live_session(active_root.usercopy_root(), process),
            )
        }

        /// The pin-settlement session for `process`'s current root (D1 commit
        /// 9): discards owned pins, with no usercopy.
        pub(crate) fn pin_settlement_session(
            &mut self,
            active_root: &ActiveRootSelection,
            process: crate::task::ProcessKey,
        ) -> user_access::PinSettlementSession<'_, 'root, RANGE_CAPACITY, ROLE_CAPACITY> {
            user_access::PinSettlementSession::new(
                self.build_live_session(active_root.usercopy_root(), process),
            )
        }

        /// The user-return validation session for `process`'s current root (D1
        /// commit 9): read-only page-table walks, with no usercopy.
        pub(crate) fn return_validation_session(
            &mut self,
            active_root: &ActiveRootSelection,
            process: crate::task::ProcessKey,
        ) -> user_access::ReturnValidationSession<'_, 'root, RANGE_CAPACITY, ROLE_CAPACITY>
        {
            user_access::ReturnValidationSession::new(
                self.build_live_session(active_root.usercopy_root(), process),
            )
        }

        /// The one builder of a live process session (D1 commit 5, sealed in D1
        /// commit 9). The copied root identity is revalidated against the live
        /// binding, this CPU, CR3 and the residency epoch before the session
        /// exists. It is private to this module: a usercopy session reaches the
        /// primordial runtime only through [`GuardFreeValue`]'s constructor, and
        /// every other constructor here wraps it in a session with no usercopy.
        fn build_live_session(
            &mut self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> LiveProcessAddressSpace<'_, 'root, RANGE_CAPACITY, ROLE_CAPACITY> {
            self.try_build_live_session(active_root, process)
                .unwrap_or_else(|error| match error {
                    LiveSessionError::NoCpuBinding => {
                        panic!("usercopy has no current architecture CPU binding")
                    }
                    LiveSessionError::Root(error) => {
                        panic!("process usercopy root is not current on this CPU: {error:?}")
                    }
                    LiveSessionError::Scratch(error) => {
                        panic!("usercopy scratch CPU selection failed: {error:?}")
                    }
                })
        }

        /// The checks every live session is built after (D1 commit 5; DW2
        /// §15.2), in their order: this CPU's binding, CR3, the copied root
        /// identity against the live binding, this CPU and the residency
        /// epoch, then this CPU's scratch target. It reads only, so both the
        /// exclusive builder and the shared one make it. Inlined into each,
        /// so neither returns the checks' results through memory, as the
        /// exclusive builder did not before it was shared.
        #[inline(always)]
        #[allow(
            unsafe_code,
            reason = "the copied active-root identity is checked against current CPU identity and CR3 before raw-VA usercopy"
        )]
        fn live_session_checks(
            &self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> Result<LiveSessionChecks<'_>, LiveSessionError> {
            let cpu = crate::arch::x86_64::syscall::current_cpu_index_for_diagnostics()
                .and_then(crate::cpu::CpuIndex::new)
                .ok_or(LiveSessionError::NoCpuBinding)?;
            let observed_root: u64;
            unsafe {
                core::arch::asm!(
                    "mov {}, cr3",
                    out(reg) observed_root,
                    options(nostack, preserves_flags),
                );
            }
            let (root, identity, address_space) = self
                .root_bindings
                .usercopy_root_for_process(&self.root, active_root, cpu, observed_root, process)
                .map_err(LiveSessionError::Root)?;
            let scratch = self
                .target
                .current_scratch_target()
                .map_err(LiveSessionError::Scratch)?;
            Ok(LiveSessionChecks {
                root,
                identity,
                address_space,
                scratch,
                cpu,
            })
        }

        /// [`Self::build_live_session`] returning every mismatch instead of
        /// panicking, for the fast serve, whose copied root may be stale and
        /// which then declines (DW2 §13.16 part e3).
        fn try_build_live_session(
            &mut self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> Result<
            LiveProcessAddressSpace<'_, 'root, RANGE_CAPACITY, ROLE_CAPACITY>,
            LiveSessionError,
        > {
            let LiveSessionChecks {
                root,
                identity,
                address_space,
                scratch,
                cpu,
            } = self.live_session_checks(active_root, process)?;
            let root = core::ptr::from_ref(root);
            let target = &mut self.target;
            Ok(LiveProcessAddressSpace {
                root,
                primordial_root: &self.root,
                identity,
                address_space,
                process,
                root_bindings: &mut self.root_bindings,
                roles: target.roles,
                target: user_access::TrackedActiveTarget {
                    scratch,
                    pins: &self.user_pins,
                    address_space,
                    span: None,
                    cpu,
                },
                journal: &mut *self.journal,
                windows: &mut self.fault_windows,
                _root: core::marker::PhantomData,
            })
        }

        /// The fast serve's session under a shared hold of P (DW2 §15.2):
        /// the checks of [`Self::try_build_live_session`], in its order,
        /// then shared references to the role manager, the pin tracker and
        /// the fault windows, the checked root, and this CPU's own scratch
        /// target, pin-tracked in this CPU's slot as the exclusive
        /// session's is. No journal and no root bindings: nothing after the
        /// checks needs the table.
        pub(crate) fn try_build_shared_fault_session(
            &self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> Result<
            user_access::SharedFaultSession<'_, RANGE_CAPACITY, ROLE_CAPACITY>,
            LiveSessionError,
        > {
            let LiveSessionChecks {
                root,
                identity,
                address_space,
                scratch,
                cpu,
            } = self.live_session_checks(active_root, process)?;
            Ok(user_access::SharedFaultSession {
                root,
                identity,
                address_space,
                roles: &*self.target.roles,
                windows: &self.fault_windows,
                target: user_access::TrackedActiveTarget {
                    scratch,
                    pins: &self.user_pins,
                    address_space,
                    span: None,
                    cpu,
                },
            })
        }

        /// Closes every CPU's fault window copied from `address_space`'s
        /// mapping records, returning their credit through `charges`, for a
        /// hold that holds P with no session (DW2 §13.16 part e3).
        pub(crate) fn close_fault_windows(
            &mut self,
            address_space: crate::memory::address_region::AddressSpaceKey,
            charges: &mut impl crate::memory::address_region::WindowCharges,
        ) -> crate::memory::address_region::WindowsClosed {
            let closed = self
                .fault_windows
                .close_address_space(address_space, charges);
            crate::arch::x86_64::step_report::windows_changed(0, closed.closed() as u64);
            crate::arch::x86_64::step_report::streams_changed(
                self.fault_windows.take_stream_changes(),
            );
            closed
        }

        /// Closes every CPU's fault window, for a hold that holds P with no
        /// session (DW2 §13.16 part e3). Returns how many it closed.
        pub(crate) fn close_all_fault_windows(
            &mut self,
            charges: &mut impl crate::memory::address_region::WindowCharges,
        ) -> usize {
            let closed = self.fault_windows.close_all(charges);
            crate::arch::x86_64::step_report::windows_changed(0, closed as u64);
            crate::arch::x86_64::step_report::streams_changed(
                self.fault_windows.take_stream_changes(),
            );
            closed
        }

        /// P's fault windows, to read.
        pub(crate) fn fault_windows(&self) -> &user_access::LiveFaultWindows {
            &self.fault_windows
        }
    }

    #[cfg(deepwyrm_integrated)]
    impl<'v, 'root, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>
        super::runtime_authority::GuardFreeValue<
            'v,
            ActiveDeepPaging<LiveActivePagingTarget<'root, RANGE_CAPACITY, ROLE_CAPACITY>>,
        >
    {
        /// The usercopy session for `process`, from a copied root identity:
        /// the only way the primordial runtime builds one, and only with P
        /// taken guard-free.
        pub(crate) fn usercopy_process_address_space(
            self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> LiveProcessAddressSpace<'v, 'root, RANGE_CAPACITY, ROLE_CAPACITY> {
            self.into_inner().build_live_session(active_root, process)
        }

        /// CPU slot `cpu`'s fault window, copied (DW2 §13.16 part e3).
        pub(crate) fn fault_window(
            &self,
            cpu: usize,
        ) -> Option<crate::memory::address_region::FaultWindow<address_space::UserCopyRoot>>
        {
            self.value().fault_windows.window(cpu).copied()
        }

        /// The usercopy session for `process` from a copied root identity,
        /// or why it cannot be built: the fast serve's, which declines on
        /// any mismatch rather than panicking (DW2 §13.16 part e3).
        pub(crate) fn try_usercopy_process_address_space(
            self,
            active_root: address_space::UserCopyRoot,
            process: crate::task::ProcessKey,
        ) -> Result<
            LiveProcessAddressSpace<'v, 'root, RANGE_CAPACITY, ROLE_CAPACITY>,
            LiveSessionError,
        > {
            self.into_inner()
                .try_build_live_session(active_root, process)
        }
    }
}

/// The one paging target the primordial runtime runs on: the BSP's, over the
/// frame-role manager `kernel_main` owns for the kernel's lifetime
/// (`crate::BOOTSTRAP_ROLE_MANAGER`), hence `'static` and the bootstrap
/// capacities. The runtime's permanent storage (S2K-4) needs this one
/// concrete type.
#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
pub(crate) type PrimordialActivePaging = ActiveDeepPaging<
    LiveActivePagingTarget<
        'static,
        { crate::BOOTSTRAP_FRAME_RANGE_CAPACITY },
        { crate::BOOTSTRAP_FRAME_ROLE_CAPACITY },
    >,
>;

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
impl PrimordialActivePaging {
    pub(crate) fn run_primordial(
        self,
        modules: crate::boot::primordial::PrimordialBootModules,
        boot_resource_grants: crate::boot::BootResourceGrants,
    ) -> ! {
        primordial::enter(self, modules, boot_resource_grants)
    }
}

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "the committed typed PML4 grant becomes one linearly owned PageTableRoot"
)]
fn reserve_kernel_execution_root_parts<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>(
    primordial_root: &PageTableRoot,
    root_bindings: &AddressSpaceRootBindings<
        LIVE_ADDRESS_SPACE_CAPACITY,
        { crate::cpu::CPU_CAPACITY },
    >,
    execution_roots: &mut KernelExecutionRoots<{ crate::cpu::CPU_CAPACITY }>,
    roles: &mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    scratch: &mut ActiveScratchTarget<LiveActiveScratchIo>,
    cpu: crate::cpu::CpuIndex,
) -> Result<(), RootBindingError> {
    if execution_roots.get(cpu).is_ok() {
        return Err(RootBindingError::AlreadyActive);
    }
    let kernel_half = root_bindings.kernel_half()?;
    let owner = roles
        .create_table_owner()
        .map_err(RootBindingError::FrameRole)?;
    let allocation = roles.allocate(1).map_err(RootBindingError::FrameRole)?;
    let frame = match FrameAddress::new(
        allocation.physical_start(),
        primordial_root.physical_limit(),
    ) {
        Ok(frame) => frame,
        Err(_) => {
            roles
                .cancel_allocation(allocation)
                .unwrap_or_else(|_| panic!("invalid execution-root allocation rollback drifted"));
            return Err(RootBindingError::RootMismatch);
        }
    };
    if scratch.zero_allocator_frame(frame).is_err() {
        roles
            .cancel_allocation(allocation)
            .unwrap_or_else(|_| panic!("execution-root allocation rollback drifted"));
        return Err(RootBindingError::RootMismatch);
    }
    let zeroed = unsafe { roles.assume_zeroed(allocation) }
        .unwrap_or_else(|_| panic!("execution-root zeroed transition drifted"));
    let candidate = match roles.prepare_table(zeroed, owner, TableLevel::Pml4) {
        Ok(candidate) => candidate,
        Err(failure) => {
            let error = failure.error();
            roles
                .cancel_zeroed(failure.into_grant())
                .unwrap_or_else(|_| panic!("execution-root candidate rollback drifted"));
            return Err(RootBindingError::FrameRole(error));
        }
    };
    if let Err(error) = kernel_half.install(scratch, frame) {
        roles
            .cancel_table_candidate(candidate)
            .unwrap_or_else(|_| panic!("execution-root kernel-half rollback drifted"));
        return Err(error);
    }
    let identity = match roles.commit_table(candidate, None) {
        Ok(identity) => identity,
        Err(failure) => {
            let error = failure.error();
            roles
                .cancel_table_candidate(failure.into_grant())
                .unwrap_or_else(|_| panic!("execution-root commit rollback drifted"));
            return Err(RootBindingError::FrameRole(error));
        }
    };
    let root = unsafe {
        PageTableRoot::from_owned_root(identity.physical_start(), primordial_root.capabilities)
    }
    .unwrap_or_else(|_| panic!("typed execution-root PML4 address became invalid"));
    execution_roots
        .bind(cpu, root, identity)
        .unwrap_or_else(|error| {
            panic!("preflighted execution-root binding rejected after commit: {error:?}")
        });
    Ok(())
}

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "the committed typed PML4 grant becomes one linearly owned PageTableRoot"
)]
fn reserve_child_address_space_parts<const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>(
    primordial_root: &PageTableRoot,
    root_bindings: &mut AddressSpaceRootBindings<
        LIVE_ADDRESS_SPACE_CAPACITY,
        { crate::cpu::CPU_CAPACITY },
    >,
    roles: &mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    scratch: &mut ActiveScratchTarget<LiveActiveScratchIo>,
    process: crate::task::ProcessKey,
    address_space: crate::memory::address_region::AddressSpaceKey,
) -> Result<(), RootBindingError> {
    root_bindings.preflight_new_binding(address_space, process)?;
    root_bindings.kernel_half()?;
    let owner = roles
        .create_table_owner()
        .map_err(RootBindingError::FrameRole)?;
    let allocation = roles.allocate(1).map_err(RootBindingError::FrameRole)?;
    let frame = match FrameAddress::new(
        allocation.physical_start(),
        primordial_root.physical_limit(),
    ) {
        Ok(frame) => frame,
        Err(_) => {
            roles
                .cancel_allocation(allocation)
                .unwrap_or_else(|_| panic!("invalid child-root allocation rollback drifted"));
            return Err(RootBindingError::RootMismatch);
        }
    };
    if scratch.zero_allocator_frame(frame).is_err() {
        roles
            .cancel_allocation(allocation)
            .unwrap_or_else(|_| panic!("child-root allocation rollback drifted"));
        return Err(RootBindingError::RootMismatch);
    }
    let zeroed = unsafe { roles.assume_zeroed(allocation) }
        .unwrap_or_else(|_| panic!("child-root zeroed transition drifted"));
    let candidate = match roles.prepare_table(zeroed, owner, TableLevel::Pml4) {
        Ok(candidate) => candidate,
        Err(failure) => {
            let error = failure.error();
            roles
                .cancel_zeroed(failure.into_grant())
                .unwrap_or_else(|_| panic!("child-root candidate rollback drifted"));
            return Err(RootBindingError::FrameRole(error));
        }
    };
    if let Err(error) = root_bindings
        .kernel_half()
        .unwrap_or_else(|_| panic!("preflighted kernel-half binding disappeared"))
        .install(scratch, frame)
    {
        roles
            .cancel_table_candidate(candidate)
            .unwrap_or_else(|_| panic!("child-root kernel-half rollback drifted"));
        return Err(error);
    }
    let identity = match roles.commit_table(candidate, None) {
        Ok(identity) => identity,
        Err(failure) => {
            let error = failure.error();
            roles
                .cancel_table_candidate(failure.into_grant())
                .unwrap_or_else(|_| panic!("child-root commit rollback drifted"));
            return Err(RootBindingError::FrameRole(error));
        }
    };
    let root = unsafe {
        PageTableRoot::from_owned_root(identity.physical_start(), primordial_root.capabilities)
    }
    .unwrap_or_else(|_| panic!("typed child PML4 address became invalid"));
    if let Err((error, _root)) =
        root_bindings.bind_owned(&*roles, address_space, process, root, identity)
    {
        panic!("preflighted child-root binding rejected after commit: {error:?}");
    }
    Ok(())
}

impl<A> ActiveDeepPaging<A> {
    pub(crate) const fn root(&self) -> &PageTableRoot {
        &self.root
    }

    pub(crate) const fn identity(&self) -> TableIdentity {
        self.identity
    }
}

impl<H, T: Cr3ActivationTarget<H>> PreparedActivation<H, T> {
    /// Publishes the prepared root. There is deliberately no recoverable error
    /// path after the architecture backend begins the CR3 transition.
    #[allow(
        unsafe_code,
        reason = "the prepared typestate proves the backend preflight completed"
    )]
    pub(crate) fn activate(self) -> ActiveDeepPaging<T::Active> {
        let Self {
            handoff,
            target,
            inactive,
        } = self;
        let InactiveDeepRoot { root, identity } = inactive;
        // SAFETY: construction of `PreparedActivation` is private to the
        // successful preflight path and owns both backend and root linearly.
        let target = unsafe { target.activate(handoff, root.frame()) };
        ActiveDeepPaging {
            target,
            root,
            identity,
            #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
            user_pins: crate::memory::usercopy::UserPinTracker::new(),
            #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
            root_bindings: AddressSpaceRootBindings::new(),
            #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
            kernel_execution_roots: KernelExecutionRoots::new(),
            #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
            fault_windows: user_access::LiveFaultWindows::new(),
            #[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
            journal: {
                #[allow(
                    unsafe_code,
                    reason = "zero-fills the journal storage in place, with no stack temporary"
                )]
                // SAFETY: `init_in_place` hands the closure the storage's one pointer, valid for
                // writes of a whole `LiveJournalStorage`, which `JournalStorage::init_in_place`
                // fully initializes and does not read.
                unsafe {
                    LIVE_JOURNAL.init_in_place(|storage| {
                        crate::arch::x86_64::mm::JournalStorage::init_in_place(storage)
                    })
                }
            },
        }
    }
}

fn prepare_activation<H, T: Cr3ActivationTarget<H>>(
    mut handoff: H,
    mut target: T,
    root: PageTableRoot,
    identity: TableIdentity,
) -> Result<PreparedActivation<H, T>, ActivationPrepareFailure<H, T, T::Error>> {
    let (cpu, capabilities) = match target.observe(&mut handoff) {
        Ok(preflight) => preflight,
        Err(error) => {
            return Err(ActivationPrepareFailure {
                error: ActivationPrepareError::Target(error),
                handoff,
                target,
                root,
                identity,
            });
        }
    };
    if let Err(error) = InactiveDeepRoot::validate(&root, identity, capabilities, cpu) {
        let error = match error {
            ActivationPrepareError::FrameRole(error) => ActivationPrepareError::FrameRole(error),
            ActivationPrepareError::Root(error) => ActivationPrepareError::Root(error),
            ActivationPrepareError::WrongProcessorState => {
                ActivationPrepareError::WrongProcessorState
            }
            ActivationPrepareError::WrongControlState => ActivationPrepareError::WrongControlState,
            ActivationPrepareError::ActiveRootReused => ActivationPrepareError::ActiveRootReused,
            ActivationPrepareError::InterruptsEnabled => ActivationPrepareError::InterruptsEnabled,
            ActivationPrepareError::PcidEnabled => ActivationPrepareError::PcidEnabled,
            ActivationPrepareError::GlobalPagesEnabled => {
                ActivationPrepareError::GlobalPagesEnabled
            }
            ActivationPrepareError::Target(never) => match never {},
        };
        return Err(ActivationPrepareFailure {
            error,
            handoff,
            target,
            root,
            identity,
        });
    }
    let inactive = InactiveDeepRoot { root, identity };
    if let Err(error) = target.preflight(&mut handoff, &inactive.root, inactive.identity) {
        return Err(ActivationPrepareFailure {
            error: ActivationPrepareError::Target(error),
            handoff,
            target,
            root: inactive.root,
            identity: inactive.identity,
        });
    }
    Ok(PreparedActivation {
        handoff,
        target,
        inactive,
    })
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
struct DeepActivationPrepareFailure<'a, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize> {
    error: ActivationPrepareError<LiveActivationError>,
    authority: InactiveRootAuthority<'a, RANGE_CAPACITY, ROLE_CAPACITY>,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn prepare_deep_activation<'a, const RANGE_CAPACITY: usize, const ROLE_CAPACITY: usize>(
    authority: InactiveRootAuthority<'a, RANGE_CAPACITY, ROLE_CAPACITY>,
) -> Result<
    PreparedActivation<
        TransitionActivationHandoff<'a>,
        LiveCr3ActivationTarget<'a, RANGE_CAPACITY, ROLE_CAPACITY>,
    >,
    DeepActivationPrepareFailure<'a, RANGE_CAPACITY, ROLE_CAPACITY>,
> {
    let InactiveRootAuthority {
        handoff,
        root,
        identity,
        scratch,
        kernel_roles,
        ap_trampoline,
        roles,
        _not_send_sync: _,
    } = authority;
    let target = LiveCr3ActivationTarget {
        roles,
        kernel_roles: Some(kernel_roles),
        ap_trampoline: Some(ap_trampoline),
        scratch,
        root_identity: None,
        _not_send_sync: core::marker::PhantomData,
    };
    prepare_activation(handoff, target, root, identity).map_err(|failure| {
        let (error, handoff, target, root, identity) = failure.into_parts();
        DeepActivationPrepareFailure {
            error,
            authority: InactiveRootAuthority {
                handoff,
                root,
                identity,
                scratch: target.scratch,
                kernel_roles: target
                    .kernel_roles
                    .expect("preflight failure retains imported kernel roles"),
                ap_trampoline: target
                    .ap_trampoline
                    .expect("preflight failure retains AP trampoline ownership"),
                roles: target.roles,
                _not_send_sync: core::marker::PhantomData,
            },
        }
    })
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum BootstrapDeepPagingError {
    Transition(LiveTransitionError),
    Build(DeepRootBuildError),
    Prepare(ActivationPrepareError<LiveActivationError>),
}

/// Performs the complete one-shot early-bootstrap paging transition and
/// returns the only live Deep-owned paging session.
///
/// # Safety
///
/// The caller must own the sole boot-memory manager on the BSP with APs
/// offline, CPL0, and IF clear. From entry until return it must not move or
/// replace the current kernel stack, GDT, IDT, TSS, transition root, or any
/// referenced page-table storage. The accepted loader's C1 integrity contract
/// must remain valid until this function consumes it. Failure is terminal for
/// the boot attempt; no transition mapper or partially built root escapes.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "one unsafe bootstrap session encloses C1 claim, inactive construction, carrier preflight, and the sole CR3 write"
)]
pub(crate) unsafe fn activate_bootstrap_deep_paging<
    'a,
    const RANGE_CAPACITY: usize,
    const ROLE_CAPACITY: usize,
>(
    handoff: &'a crate::boot::ValidatedPagingHandoff,
    roles: &'a mut FrameRoleManager<RANGE_CAPACITY, ROLE_CAPACITY>,
    memory_witness: BootstrapMemoryWitness<'_>,
) -> Result<
    ActiveDeepPaging<LiveActivePagingTarget<'a, RANGE_CAPACITY, ROLE_CAPACITY>>,
    BootstrapDeepPagingError,
> {
    // SAFETY: this facade's contract is exactly the stronger C1 ownership and
    // CPU-state contract required by the one-shot claim.
    let mapper = unsafe { claim_live_transition_mapper(handoff, roles) }
        .map_err(BootstrapDeepPagingError::Transition)?;
    let authority = build_and_bind_deep_root(mapper, roles, memory_witness)
        .map_err(|failure| BootstrapDeepPagingError::Build(failure.error))?;
    let prepared = prepare_deep_activation(authority).map_err(|failure| {
        let DeepActivationPrepareFailure {
            error,
            authority: _terminal_authority,
        } = failure;
        BootstrapDeepPagingError::Prepare(error)
    })?;
    Ok(prepared.activate())
}

#[cfg(test)]
#[path = "activation/tests.rs"]
mod tests;

/// On-demand index pages and committed pages, reached through the direct
/// map (DW2 M6 §8.3). The role manager calls it only for pages it owns, in
/// an index role (the trait's contract), and those are allocator pages.
///
/// Checked once, when it is made ([`Self::new`]): every initial allocator
/// range of the role manager lies inside one direct-map range, so every page
/// the allocator can hand out, index nodes included, is mapped. Checked on
/// every node access ([`Self::word`]): the entry lies in its node, and the
/// node's page lies between the lowest mapped byte and the end of the highest
/// mapped range, so no address, however wild, is added to
/// the direct map's base to land in another kernel region. A page in a hole
/// between two mapped ranges passes that check but is not mapped: an access
/// to it faults. `zero` still looks its page up in the map.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
struct DirectMapIndexMemory {
    map: &'static crate::arch::x86_64::mm::direct_map::DirectMap,
    /// The lowest mapped physical byte.
    lowest: u64,
    /// The highest physical page start whose whole page lies at or below
    /// the end of the highest mapped range.
    last_page: u64,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
static DIRECT_MAP_INDEX_MEMORY: crate::one_shot::OneShotStorage<DirectMapIndexMemory> =
    crate::one_shot::OneShotStorage::new();

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl DirectMapIndexMemory {
    /// Index memory over `map`, after checking that every initial allocator
    /// range `allocator` names lies inside `map`; panics if one does not.
    fn new(
        map: &'static crate::arch::x86_64::mm::direct_map::DirectMap,
        allocator: impl IntoIterator<Item = PhysicalRange>,
    ) -> Self {
        for range in allocator {
            assert!(
                map.contains(range.physical_start(), range.byte_len()),
                "every initial allocator range lies in the direct map (DW2 M2)"
            );
        }
        let ranges = map.ranges();
        let (Some(&(lowest, _)), Some(&(_, highest_end))) = (ranges.first(), ranges.last()) else {
            panic!("the direct map maps the allocator's RAM");
        };
        Self {
            map,
            lowest,
            // A direct-map range is a whole, non-empty number of pages.
            last_page: highest_end - PAGE_SIZE,
        }
    }

    fn word(&self, page: u64, entry: usize) -> *mut u64 {
        assert!(entry < ENTRY_COUNT, "an index entry lies in its node");
        assert!(
            self.lowest <= page && page <= self.last_page,
            "an index page lies within the direct map's extent"
        );
        (crate::arch::x86_64::mm::direct_map::DIRECT_MAP_BASE + page + 8 * entry as u64) as *mut u64
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[allow(
    unsafe_code,
    reason = "index pages are allocator RAM the role manager owns, reached through the direct map"
)]
impl crate::memory::frame_roles::IndexMemory for DirectMapIndexMemory {
    fn read(&self, node: u64, entry: usize) -> u64 {
        // SAFETY: the role manager passes only a node page it owns in an
        // index role, an allocator page, which the check in `new` proved
        // mapped; `word` checked the entry lies in the page and the page in
        // the direct map's extent. Nodes change only under the manager's
        // exclusive borrow.
        unsafe { self.word(node, entry).read_volatile() }
    }

    unsafe fn write(&self, node: u64, entry: usize, value: u64) {
        // SAFETY: the caller owns the node exclusively (trait contract), an
        // allocator page the check in `new` proved mapped; `word` checked the
        // entry lies in the page and the page in the direct map's extent.
        unsafe { self.word(node, entry).write_volatile(value) }
    }

    unsafe fn write_run(&self, node: u64, first_entry: usize, count: usize, value: u64) {
        assert!(
            first_entry
                .checked_add(count)
                .is_some_and(|end| end <= ENTRY_COUNT),
            "an index run lies in its node"
        );
        // One address computation for the run; `word` checks the node page.
        let base = self.word(node, 0);
        for entry in first_entry..first_entry + count {
            // SAFETY: as in `write`, for each entry of the run: the caller
            // owns the node exclusively (trait contract), an allocator page
            // the check in `new` proved mapped; `word` checked the page lies
            // in the direct map's extent, and the entry is below
            // `ENTRY_COUNT` (asserted above), so the word lies in the page.
            unsafe { base.add(entry).write_volatile(value) };
        }
    }

    unsafe fn zero(&self, page: u64) -> bool {
        let Some(address) = self.map.virtual_address(page, PAGE_SIZE) else {
            return false;
        };
        // SAFETY: a whole direct-map page the caller owns exclusively, with
        // no mapping naming it (trait contract); `rep stosq` writes exactly
        // its 512 words.
        unsafe {
            core::arch::asm!(
                "rep stosq",
                inout("rdi") address => _,
                inout("rcx") ENTRY_COUNT as u64 => _,
                in("rax") 0_u64,
                options(nostack, preserves_flags),
            );
        }
        true
    }
}
