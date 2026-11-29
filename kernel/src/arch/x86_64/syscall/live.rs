//! Target-only per-CPU DW0-H1 SYSCALL installation and entry ownership.

use core::cell::UnsafeCell;
use core::convert::Infallible;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::memory::kernel_stack::KernelStackBounds;
use crate::syscall::native::DivergentCarrier;

use super::frame::{PerCpuEntryState, RawSyscallFrame, ValidatedUserReturn};
use super::msr::{
    IA32_EFER, IA32_TSC_AUX, SyscallMsrAccess, SyscallMsrPlan, SyscallMsrPlanError,
    SyscallMsrProgramError, TscAuxSupport, cpu_index_from_tsc_aux, cpu_may_join,
    program_and_verify, tsc_aux_support, verify,
};
use super::runtime_binding::{
    RuntimeCarrierClaimError, RuntimeCarrierClaims, RuntimeCarrierLifecycle,
    RuntimeCarrierLifecycles,
};
use crate::arch::x86_64::user_state::{
    CR4_FSGSBASE, FpPolicyError, FpSaveMode, SavedUserState, cr0_enforces_user_fp,
    cr4_enforces_user_fp, normalize_cr0_for_user_fp, normalize_cr4_for_user_fp,
};

// Safety notes (S2K). Each SAFETY comment on an unsafe block below cites one of these shared
// justifications by its bracketed tag.
//
// [ASM] Inline assembly here runs only in kernel code, at CPL0. CR0/CR4 moves, RDMSR/WRMSR of the
// SYSCALL and GS-base MSRs and IA32_TSC_AUX, RDPID, PUSHFQ/POP, and copying RSP neither read nor
// write memory Rust can observe, so `nomem` is accurate for them. The STI;HLT;CLI idle window is the exception and
// omits `nomem`; see `wait_for_suspend_interrupt`. The kernel target (`x86_64-unknown-none`,
// `red_zone = false` in `kernel/arch/x86_64/layout.toml`) has no red zone, so PUSHFQ, and any
// interrupt taken inside a STI window, only write below RSP.
//
// [PER-CPU-SLOT] `ENTRY_STATE`, `EXPECTED_PLAN`, `RUNTIME`, `TERMINAL_ACTION` and
// `RENDEZVOUS_ACTION` are per-CPU `UnsafeCell` slots. A CPU selects a slot by `current_cpu_index`,
// i.e. by the GS / KERNEL_GS_BASE value that `install_syscall_boundary_for_slot` programmed to that
// slot's own `ENTRY_STATE` address, so a CPU only ever selects its own slot. Each slot's atomic
// state word orders it: the writer claims the word, writes, then stores the published state with
// Release; a reader observes that state with Acquire before reading.
//
// [ENTRY-REF] `current_entry_state` returns `&'static` and `current_entry_state_mut` returns
// `&'static mut` to the same per-CPU record. Neither lifetime is real. Soundness rests on every
// caller using the reference transiently and never across the two Rust writers
// (`bind_current_thread_stack`, `bind_current_switch_stack`), which holds for every caller in this
// file today, and on the assembly writing the record's staged-user fields only when no kernel
// frame on this CPU will use either reference again: SYSCALL entry from CPL3, and
// `dw_x86_64_iret_to_user`, which stages the IRET words there on its divergent path to CPL3. The
// S2K design should narrow these lifetimes.
//
// [CARRIER] A published context is the address of one pinned, stationary carrier `R`.
// `publish_syscall_runtime` writes it once per CPU slot, together with handlers monomorphized for
// that same `R`, so every cast back to `R` is to the right type, and `RUNTIME_CARRIER_CLAIMS`
// rejects publishing one address for two slots. Only the owning CPU dereferences it (via
// `runtime_binding`). Each `&mut *context` reborrow is scoped to one block that ends before any
// kernel-context switch, stack pivot or divergent handoff, and after a switch the context is
// re-read from the destination CPU's binding. The `bind_*` and `enter_native_syscall_runtime`
// callers owe the stationarity and no-other-reference contract.
//
// [DIVERGENT] (closes the former [CARRIER] gap (1), S2K-6) A divergent entry (`terminate_current`,
// `enter_scheduled_fresh_thread`, `enter_idle_scheduler`, `rendezvous_stop`) abandons its frame
// instead of returning, and the carrier is later reborrowed through the published pointer. So a
// divergent entry never receives the carrier as a `&mut` argument, whose protector would outlive
// the abandoned frame: it takes a `DivergentCarrier` (a raw pointer, which passing neither retags
// nor protects) and borrows the carrier from it only for returning work. The divergent boundaries
// (`enter_bound_validated_user`, `enter_bound_idle_scheduler`,
// `handoff_current_rendezvous_from_carrier`, `context::abandon_to_kernel_continuation`) take a
// `CarrierRelease`, which safe code obtains only by consuming that handle
// (`DivergentCarrier::release`). A `&mut self` method has no handle and cannot make one from a
// reference, so no divergence can happen inside a method or closure holding the carrier; root
// frames that never held a carrier mint the release with the unsafe `CarrierRelease::new`.
//
// [QUANTUM-EXPIRY] (closes the former gap (2), S2K-6) Quantum expiry is published from the timer
// interrupt and from synchronous quantum cancellation, both of which can run while a `&mut self`
// method of this CPU's carrier is suspended and will resume (the idle STI window; draining a
// cancellation). Its context is therefore not the carrier: each CPU publishes a separate
// `NativeQuantumExpiry` object with its binding (`quantum_expiry_context`), and only
// `native_runtime_quantum_expiry` reborrows it. No carrier frame holds a reference to it, and
// publication does not re-enter quantum expiry, so its reborrow never overlaps another. Since D1
// commit 2 it takes no runtime-authority lock, only the scheduler's own `IrqSpinMutex`.
//
// [GUARD-FREE] Crate-visible physical boundaries here (`enter_bound_validated_user`,
// `enter_bound_idle_scheduler`, `handoff_current_rendezvous_from_carrier`), and
// `context::abandon_to_kernel_continuation`, take a `GuardFree` token, so a carrier cannot reach
// them while it holds its runtime-authority guard. The private boundaries (`switch_kernel_context`,
// `handoff_to_rendezvous_reaper`, `handoff_to_terminal_reaper`) are guard-free by construction:
// only this file's trampolines call them, this file cannot name `RuntimeAuthorityGuard`
// (`pub(super)` in `mm::activation`), and no runtime trait method can return one. The facade's
// `RuntimeAuthorityHandle` is a CPU's only way to lock (the quantum-expiry publisher takes no
// runtime lock since D1 commit 2), and only it mints a token. The remaining mints are
// `GuardFree::assume` in root
// frames that hold no guard by construction (the AP entry in `lib.rs` and the dw1c detached idle
// entry here).
//
// [FRAME] `dw_x86_64_syscall_dispatch` and `dw_x86_64_timer_pre_iret_gate` receive frame pointers
// from assembly (`syscall_entry.S`, `exceptions.S`). Rust checks them for null and alignment. That
// each points to one complete frame, owned by this entry and living on the current Thread's bound
// kernel stack, is the assembly's contract.

const INSTALL_UNSTARTED: u8 = 0;
const INSTALLING: u8 = 1;
const INSTALLED: u8 = 2;
const RFLAGS_IF: u64 = 1 << 9;
const CPUID_EXTENDED_FEATURES: u32 = 0x8000_0001;
const CPUID_SYSCALL_SYSRET: u32 = 1 << 11;
const RFLAGS_AC: u64 = 1 << 18;

/// Whether `current_cpu_index` asks RDPID first (DW2 M8 step 3d, §13.13
/// part d). Decided once, by the BSP's install from its own CPUID, and set
/// after its boundary MSRs, IA32_TSC_AUX among them, are programmed and read
/// back. An AP whose CPU lacks RDPID while this is set fails its install.
/// Until it is set, every lookup is the GS pair's.
static RDPID_CPU_INDEX: AtomicBool = AtomicBool::new(false);

/// A CPU-private native-dispatch window.  e1 may latch while this is held,
/// but no safe-point may consume Stop/HoldSafe until the dispatch has dropped
/// the guard and no adapter can still be in usercopy.
static NATIVE_USERCOPY_WINDOW: [AtomicU8; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { AtomicU8::new(0) }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];

#[must_use = "the native usercopy window must close before a carrier safe point"]
struct NativeUsercopyWindow {
    cpu_index: usize,
}

impl NativeUsercopyWindow {
    /// Opens the window. Only after the entry's safe-point poll found no
    /// remote Stop: an adapter must never copy for a Thread already stopped.
    fn enter_current(_safe_point: super::SafePointClear) -> Result<Self, ()> {
        let cpu_index = current_cpu_index_for_diagnostics().ok_or(())?;
        NATIVE_USERCOPY_WINDOW[cpu_index]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ())?;
        Ok(Self { cpu_index })
    }
}

impl Drop for NativeUsercopyWindow {
    fn drop(&mut self) {
        NATIVE_USERCOPY_WINDOW[self.cpu_index]
            .compare_exchange(1, 0, Ordering::Release, Ordering::Acquire)
            .unwrap_or_else(|_| panic!("native usercopy window state drifted"));
    }
}

struct EntryStateStorage(UnsafeCell<PerCpuEntryState>);

impl EntryStateStorage {
    const fn new() -> Self {
        Self(UnsafeCell::new(PerCpuEntryState::empty()))
    }
}

#[allow(
    unsafe_code,
    reason = "DW0-E4 BSP entry state is single-CPU and assembly/Rust access is serialized with IF clear"
)]
unsafe impl Sync for EntryStateStorage {}

struct PlanStorage(UnsafeCell<MaybeUninit<SyscallMsrPlan>>);

impl PlanStorage {
    const fn uninit() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

#[allow(
    unsafe_code,
    reason = "the one-shot install state publishes the immutable expected MSR plan"
)]
unsafe impl Sync for PlanStorage {}

static INSTALL_STATE: [AtomicU8; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { AtomicU8::new(INSTALL_UNSTARTED) }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static ENTRY_STATE: [EntryStateStorage; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { EntryStateStorage::new() }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static EXPECTED_PLAN: [PlanStorage; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { PlanStorage::uninit() }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];

const ENTRY_STATE_TERMINAL_REAPER_INDEX: usize = 0;
const ENTRY_STATE_CPU_INDEX: usize = 1;

const RUNTIME_UNBOUND: u8 = 0;
const RUNTIME_BINDING: u8 = 1;
const RUNTIME_BOUND: u8 = 2;

pub(crate) type SyscallRuntimeHandler = unsafe fn(*mut (), &mut RawSyscallFrame);
type FreshThreadRuntimeHandler = unsafe fn(*mut ()) -> !;
type IdleSchedulerRuntimeHandler = unsafe fn(*mut ()) -> !;
type UserExceptionRuntimeHandler =
    unsafe fn(*mut (), crate::arch::x86_64::exceptions::UserExceptionRecord) -> !;
type RendezvousGateHandler = unsafe fn(*mut ()) -> u8;
type RendezvousReaperHandler = unsafe fn(*mut ()) -> !;
type QuantumExpiryHandler = unsafe fn(*mut (), crate::task::SchedulerQuantumTicket) -> bool;
type PrepareQuantumHandler = unsafe fn(*mut ()) -> Option<crate::task::SchedulerQuantumTicket>;
type TimerPreIretHandler = unsafe fn(*mut (), &mut super::frame::RawCpl3TimerReturnFrame);
type UserPageFaultHandler =
    unsafe fn(*mut (), &mut super::frame::RawCpl3TimerReturnFrame, u64, u64);

#[derive(Clone, Copy)]
struct RuntimeBindingState {
    context: *mut (),
    handler: SyscallRuntimeHandler,
    fresh_thread_handler: FreshThreadRuntimeHandler,
    idle_scheduler_handler: IdleSchedulerRuntimeHandler,
    user_exception_handler: UserExceptionRuntimeHandler,
    rendezvous_gate_handler: RendezvousGateHandler,
    rendezvous_reaper_handler: RendezvousReaperHandler,
    /// This CPU's quantum-expiry publisher: a separate object from `context`
    /// (`NativeQuantumExpiry`), reached only by `quantum_expiry_handler`.
    quantum_expiry_context: *mut (),
    quantum_expiry_handler: QuantumExpiryHandler,
    prepare_quantum_handler: PrepareQuantumHandler,
    timer_pre_iret_handler: TimerPreIretHandler,
    user_page_fault_handler: UserPageFaultHandler,
}

struct RuntimeStorage(UnsafeCell<MaybeUninit<RuntimeBindingState>>);

impl RuntimeStorage {
    const fn uninit() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

#[allow(
    unsafe_code,
    reason = "one CPU publishes each immutable carrier pointer/function pair before that slot's CPL3 entry and IF-clear dispatch only reads its own slot"
)]
unsafe impl Sync for RuntimeStorage {}

static RUNTIME_STATE: [AtomicU8; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { AtomicU8::new(RUNTIME_UNBOUND) }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static RUNTIME: [RuntimeStorage; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { RuntimeStorage::uninit() }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static RUNTIME_CARRIER_CLAIMS: RuntimeCarrierClaims<
    { crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT },
> = RuntimeCarrierClaims::new();
static RUNTIME_CARRIER_LIFECYCLES: RuntimeCarrierLifecycles<
    { crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT },
> = RuntimeCarrierLifecycles::new();

const TERMINAL_ACTION_EMPTY: u8 = 0;
const TERMINAL_ACTION_WRITING: u8 = 1;
const TERMINAL_ACTION_READY: u8 = 2;
const TERMINAL_ACTION_READING: u8 = 3;

#[derive(Clone, Copy)]
enum TerminalAction {
    CompleteCurrent,
    InvalidReturn(super::frame::UserReturnError),
    UserException(crate::arch::x86_64::exceptions::UserExceptionRecord),
    /// A fault on an on-demand page that could not be given a frame (DW2 M6
    /// §8.2): the process ends with `DW_TERMINATION_RESOURCE_POLICY`.
    UserResourceFault(crate::arch::x86_64::exceptions::UserExceptionRecord),
}

const RENDEZVOUS_ACTION_EMPTY: u8 = 0;
const RENDEZVOUS_ACTION_WRITING: u8 = 1;
const RENDEZVOUS_ACTION_READY: u8 = 2;
const RENDEZVOUS_ACTION_READING: u8 = 3;

#[derive(Clone, Copy)]
struct RendezvousAction(crate::arch::x86_64::rendezvous::StopRequest);

struct RendezvousActionStorage(UnsafeCell<MaybeUninit<RendezvousAction>>);

impl RendezvousActionStorage {
    const fn uninit() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

#[allow(
    unsafe_code,
    reason = "each GS-selected CPU owns its rendezvous-action slot and atomic state publishes the Copy request across the dedicated reaper pivot"
)]
unsafe impl Sync for RendezvousActionStorage {}

static RENDEZVOUS_ACTION_STATE: [AtomicU8; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { AtomicU8::new(RENDEZVOUS_ACTION_EMPTY) };
        crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static RENDEZVOUS_ACTION: [RendezvousActionStorage;
    crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { RendezvousActionStorage::uninit() }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];

struct TerminalActionStorage(UnsafeCell<MaybeUninit<TerminalAction>>);

impl TerminalActionStorage {
    const fn uninit() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

#[allow(
    unsafe_code,
    reason = "each GS-selected CPU owns its terminal-action slot and atomic state publishes the staged Copy payload across the stack pivot"
)]
unsafe impl Sync for TerminalActionStorage {}

static TERMINAL_ACTION_STATE: [AtomicU8; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { AtomicU8::new(TERMINAL_ACTION_EMPTY) };
        crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];
static TERMINAL_ACTION: [TerminalActionStorage; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT] =
    [const { TerminalActionStorage::uninit() }; crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT];

/// The carrier a CPU enters with, held as the raw pointer every later access
/// uses (F1): no `&mut R` is retagged over it after publication.
struct NativeSyscallRuntimeEntry<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
> {
    runtime: core::ptr::NonNull<R>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyscallRuntimeBindError {
    AlreadyBound,
    BoundaryNotInstalled,
    ContextAlreadyBound,
    InvalidCpu,
    NullContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyscallInstallError {
    AlreadyInstallingOrInstalled,
    DescriptorState,
    UnsupportedCpu,
    /// The installing context was not ring 0.
    ///
    /// Distinct from `InterruptsEnabled`: that one is an atomicity failure,
    /// this one is an authority failure, and they were reported as the same
    /// value until the check was split.
    UnprivilegedContext,
    InterruptsEnabled,
    FsgsbaseNotCleared,
    FpSimdPolicyNotEnforced,
    /// The CPU has a different set of SMEP and SMAP than the first CPU,
    /// or one of them did not stay set.
    SupervisorProtections,
    /// The CPU is affected by Meltdown (an Intel CPU without RDCL_NO), so
    /// user code could read the direct map (DW2 M2).
    RogueDataCacheLoad,
    /// The CPU cannot run psABI user code, or chose a different FP save mode
    /// than the bootstrap CPU.
    FpMode(FpPolicyError),
    InvalidMsrPlan(SyscallMsrPlanError),
    MsrReadback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EntryBindingError {
    BoundaryNotInstalled,
    ForeignKernelStack,
    GenerationExhausted,
}

struct LiveMsrAccess;

#[allow(
    unsafe_code,
    reason = "the target-only MSR access implementation delegates to the audited RDMSR/WRMSR primitives"
)]
impl SyscallMsrAccess for LiveMsrAccess {
    type Error = Infallible;

    fn read(&mut self, msr: u32) -> Result<u64, Self::Error> {
        // SAFETY: [ASM] `LiveMsrAccess` is used only by `install_syscall_boundary_for_slot` and
        // `validate_live_syscall_boundary`, at CPL0 on a CPU with SYSCALL support, for the
        // architectural MSRs `SyscallMsrPlan` names.
        Ok(unsafe { read_msr(msr) })
    }

    fn write(&mut self, msr: u32, value: u64) -> Result<(), Self::Error> {
        // SAFETY: [ASM] only `program_and_verify` writes, inside
        // `install_syscall_boundary_for_slot` after CPL0 and IF-clear were checked; values come
        // from a `SyscallMsrPlan` whose addresses `SyscallMsrPlan::new` checked non-zero and
        // canonical.
        unsafe { write_msr(msr, value) };
        Ok(())
    }
}

#[allow(
    unsafe_code,
    reason = "RDMSR is the audited E4 privileged MSR read boundary"
)]
unsafe fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: [ASM] RDMSR of an MSR the caller guarantees exists (only the SYSCALL/GS-base set is
    // used); results come back in registers.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

#[allow(
    unsafe_code,
    reason = "WRMSR is the audited E4 privileged MSR write boundary"
)]
unsafe fn write_msr(msr: u32, value: u64) {
    // SAFETY: [ASM] WRMSR of an MSR and value the caller guarantees valid (see
    // `LiveMsrAccess::write`); no memory or stack access.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}

#[allow(
    unsafe_code,
    reason = "CR0 enables native user FP/SIMD (D2): no lazy TS trap, no emulation, native x87 errors"
)]
unsafe fn enforce_live_user_fp_cr0() -> Result<(), SyscallInstallError> {
    let before: u64;
    // SAFETY: [ASM] side-effect-free CR0 read; the only caller has already checked CPL0.
    unsafe {
        core::arch::asm!(
            "mov {}, cr0",
            out(reg) before,
            options(nomem, nostack, preserves_flags)
        );
    }
    let expected = normalize_cr0_for_user_fp(before);
    if before != expected {
        // SAFETY: [ASM] changes only CR0.MP/EM/TS/NE (`normalize_cr0_for_user_fp`). The kernel
        // target is soft-float (`-mno-sse` for C), so no kernel FP/SIMD instruction depends on them;
        // user FP state is saved per Thread by `user_state`.
        unsafe {
            core::arch::asm!(
                "mov cr0, {}",
                in(reg) expected,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
    let observed: u64;
    // SAFETY: [ASM] side-effect-free CR0 read, as above.
    unsafe {
        core::arch::asm!(
            "mov {}, cr0",
            out(reg) observed,
            options(nomem, nostack, preserves_flags)
        );
    }
    if observed != expected || !cr0_enforces_user_fp(observed) {
        return Err(SyscallInstallError::FpSimdPolicyNotEnforced);
    }
    Ok(())
}

/// CR0 still lets user code use FP/SIMD natively and CR4 still holds exactly
/// the agreed user FP policy (`normalize_cr4_for_user_fp`): the per-Thread
/// save in `switch_kernel_context` depends on both, and a CR4 bit outside
/// that policy (PKE, CET) would hand user code unswitched per-CPU state.
#[allow(
    unsafe_code,
    reason = "IF-clear syscall and switch boundaries check that the user FP policy is still installed"
)]
fn live_user_fp_is_enforced() -> bool {
    let cr0: u64;
    let cr4: u64;
    // SAFETY: [ASM] side-effect-free CR0/CR4 reads; every caller is kernel code at CPL0.
    unsafe {
        core::arch::asm!(
            "mov {}, cr0",
            "mov {}, cr4",
            out(reg) cr0,
            out(reg) cr4,
            options(nomem, nostack, preserves_flags)
        );
    }
    cr0_enforces_user_fp(cr0)
        && crate::arch::x86_64::user_state::current_fp_mode()
            .is_some_and(|mode| cr4_enforces_user_fp(cr4, mode))
        && crate::arch::x86_64::user_state::cr4_enforces_supervisor_protections(
            cr4,
            published_supervisor_protections(),
        )
}

/// The SMEP and SMAP bits every CPU runs with, as the first CPU to install
/// its syscall boundary found them; [`PROTECTIONS_UNSET`] before that.
static SUPERVISOR_PROTECTIONS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(PROTECTIONS_UNSET);
const PROTECTIONS_UNSET: u64 = u64::MAX;

/// Whether this CPU keeps supervisor-only pages from user code under
/// speculation (`cpu_resists_rogue_data_cache_load`).
#[allow(
    unsafe_code,
    reason = "RDMSR of IA32_ARCH_CAPABILITIES, which CPUID says exists"
)]
fn local_cpu_resists_rogue_data_cache_load() -> bool {
    use crate::arch::x86_64::user_state::{
        CPUID7_EDX_ARCH_CAPABILITIES, MSR_ARCH_CAPABILITIES, cpu_resists_rogue_data_cache_load,
    };
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let vendor = __cpuid(0);
    // "GenuineIntel" in EBX, EDX, ECX.
    let intel = vendor.ebx == 0x756e_6547 && vendor.edx == 0x4965_6e69 && vendor.ecx == 0x6c65_746e;
    // Only Intel CPUs can be affected, so only they need the MSR.
    let arch_capabilities =
        (intel && vendor.eax >= 7 && __cpuid_count(7, 0).edx & CPUID7_EDX_ARCH_CAPABILITIES != 0)
            .then(|| {
                let (low, high): (u32, u32);
                // SAFETY: [ASM] CPUID reports the MSR; RDMSR at CPL0 reads it and has no other effect.
                unsafe {
                    core::arch::asm!(
                        "rdmsr",
                        in("ecx") MSR_ARCH_CAPABILITIES,
                        out("eax") low,
                        out("edx") high,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                u64::from(high) << 32 | u64::from(low)
            });
    cpu_resists_rogue_data_cache_load(intel, arch_capabilities)
}

/// This CPU's SMEP and SMAP, from CPUID leaf 7.
fn local_supervisor_protections() -> u64 {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    if __cpuid(0).eax < 7 {
        return 0;
    }
    crate::arch::x86_64::user_state::supervisor_protections(__cpuid_count(7, 0).ebx)
}

/// The serial record of the protections every CPU agreed on (DW2 M2), so a
/// boot shows whether SMEP and SMAP are really on.
pub(crate) fn supervisor_protections_record() -> &'static str {
    use crate::arch::x86_64::user_state::{CR4_SMAP, CR4_SMEP};
    let protections = published_supervisor_protections();
    match (protections & CR4_SMEP != 0, protections & CR4_SMAP != 0) {
        (true, true) => "smep and smap on",
        (true, false) => "smep on, no smap",
        (false, true) => "smap on, no smep",
        (false, false) => "no smep or smap",
    }
}

/// The protections every CPU agreed on, or none before any CPU installed.
fn published_supervisor_protections() -> u64 {
    match SUPERVISOR_PROTECTIONS.load(Ordering::Acquire) {
        PROTECTIONS_UNSET => 0,
        protections => protections,
    }
}

#[allow(
    unsafe_code,
    reason = "CR4 normalization keeps FSGSBASE off (E4), turns on the user FP state the save mode needs (D2) and clears every bit outside the kept set, and sets SMEP and SMAP (DW2 M2)"
)]
unsafe fn normalize_live_cr4(mode: FpSaveMode) -> Result<(), SyscallInstallError> {
    // Every root maps all allocator RAM supervisor-only and there is no
    // KPTI, so a Meltdown-affected CPU never runs user code.
    if !local_cpu_resists_rogue_data_cache_load() {
        return Err(SyscallInstallError::RogueDataCacheLoad);
    }
    // Every CPU runs with the same protections: a CPU lacking one the first
    // CPU has fails its install, before any user code runs on it.
    let protections = local_supervisor_protections();
    match SUPERVISOR_PROTECTIONS.compare_exchange(
        PROTECTIONS_UNSET,
        protections,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {}
        Err(published) if published == protections => {}
        Err(_) => return Err(SyscallInstallError::SupervisorProtections),
    }
    let before: u64;
    // SAFETY: [ASM] side-effect-free CR4 read; the only caller has already checked CPL0.
    unsafe {
        core::arch::asm!(
            "mov {}, cr4",
            out(reg) before,
            options(nomem, nostack, preserves_flags)
        );
    }
    let expected = normalize_cr4_for_user_fp(before, mode) | protections;
    if before != expected {
        // The write keeps only the `CR4_KEPT` bits as found (so PAE, LA57, PCIDE, VMXE and SMXE,
        // whose change could fault, never change), sets OSFXSR/OSXMMEXCPT, and OSXSAVE exactly
        // when the CPU has XSAVE (`plan_fp_mode`).
        // SAFETY: [ASM] every bit cleared may be cleared outside VMX/SMX operation; no kernel code
        // uses RD/WR{FS,GS}BASE, SSE, protection keys, CET, FRED, LASS or LAM; SMEP and SMAP are
        // set where present, as the kernel never executes or touches user pages (direct map only).
        unsafe {
            core::arch::asm!(
                "mov cr4, {}",
                in(reg) expected,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
    let observed: u64;
    // SAFETY: [ASM] side-effect-free CR4 read, as above.
    unsafe {
        core::arch::asm!(
            "mov {}, cr4",
            out(reg) observed,
            options(nomem, nostack, preserves_flags)
        );
    }
    if observed & CR4_FSGSBASE != 0 {
        return Err(SyscallInstallError::FsgsbaseNotCleared);
    }
    if observed != expected || !cr4_enforces_user_fp(observed, mode) {
        return Err(SyscallInstallError::FpSimdPolicyNotEnforced);
    }
    if !crate::arch::x86_64::user_state::cr4_enforces_supervisor_protections(observed, protections)
    {
        return Err(SyscallInstallError::SupervisorProtections);
    }
    Ok(())
}

/// Checks the two independent preconditions the installation context owes, and
/// reports which one failed.
///
/// They are separate obligations and are now reported separately. Ring 0 is an
/// *authority* precondition: only kernel context may install the syscall
/// boundary at all. IF-clear is an *atomicity* precondition: the CR4 and MSR
/// programming sequence that follows must not be interrupted partway. Nothing
/// about either implies the other.
///
/// This was one `bool`, and its only caller turned any failure into
/// `InterruptsEnabled`. A ring-3 caller therefore reported the one thing that
/// was not wrong, which is the cause erasure
/// `Plans/DIAGNOSTIC_CAUSE_CARRIAGE_CONTRACT.md` exists to stop -- and it sat
/// on `install_syscall_boundary_for_slot`, where the authority half is the
/// security-relevant one. A single name over two invariants also means a later
/// edit to one half can drop the other without the name reading any
/// differently.
#[allow(
    unsafe_code,
    reason = "RFLAGS/CS observation verifies the privileged IF-clear installation context"
)]
unsafe fn verify_installation_cpu_state() -> Result<(), SyscallInstallError> {
    let rflags: u64;
    let cs: u16;
    // SAFETY: [ASM] PUSHFQ/POP writes only below RSP (no `nostack`, no red zone) and reading CS is
    // unprivileged; no Rust-visible memory is touched.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
            options(nomem, preserves_flags)
        );
        core::arch::asm!(
            "mov {:x}, cs",
            out(reg) cs,
            options(nomem, nostack, preserves_flags)
        );
    }
    if cs & 3 != 0 {
        return Err(SyscallInstallError::UnprivilegedContext);
    }
    if rflags & RFLAGS_IF != 0 {
        return Err(SyscallInstallError::InterruptsEnabled);
    }
    Ok(())
}

fn cpu_supports_syscall() -> bool {
    use core::arch::x86_64::__cpuid;
    let maximum = __cpuid(0x8000_0000).eax;
    maximum >= CPUID_EXTENDED_FEATURES
        && __cpuid(CPUID_EXTENDED_FEATURES).edx & CPUID_SYSCALL_SYSRET != 0
}

fn entry_state_address(cpu_index: usize) -> Option<u64> {
    ENTRY_STATE.get(cpu_index).map(|state| state.0.get() as u64)
}

#[allow(
    unsafe_code,
    reason = "one-shot BSP initialization writes the supervisor-only GS entry record before publishing the swapgs MSR pair"
)]
unsafe fn initialize_entry_state(
    cpu_index: usize,
    entry_stack_top: u64,
    terminal_reaper_top: u64,
) -> Result<(), SyscallInstallError> {
    let state = ENTRY_STATE
        .get(cpu_index)
        .ok_or(SyscallInstallError::DescriptorState)?;
    // SAFETY: [PER-CPU-SLOT] the caller won this slot's UNSTARTED->INSTALLING exchange, so it is
    // the only writer, and it runs on this CPU with IF clear, so no entry through GS can read the
    // record mid-write. No reference to the record exists.
    unsafe {
        state.0.get().write(PerCpuEntryState {
            entry_stack_top,
            reserved: [terminal_reaper_top, cpu_index as u64],
            ..PerCpuEntryState::empty()
        });
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "installed-state Acquire publication makes the expected MSR plan immutable"
)]
unsafe fn expected_plan(cpu_index: usize) -> Option<SyscallMsrPlan> {
    let plan = EXPECTED_PLAN.get(cpu_index)?;
    // SAFETY: [PER-CPU-SLOT] callers first observe INSTALLED with Acquire;
    // `install_syscall_boundary_for_slot` stores it with Release only after writing this plan,
    // which is never rewritten. The plan is `Copy`.
    Some(unsafe { (*plan.0.get()).assume_init() })
}

fn map_program_error(error: SyscallMsrProgramError<Infallible>) -> SyscallInstallError {
    match error {
        SyscallMsrProgramError::Access(never) => match never {},
        SyscallMsrProgramError::Readback { .. } => SyscallInstallError::MsrReadback,
    }
}

#[allow(
    unsafe_code,
    reason = "fixed assembly symbol address is the IA32_LSTAR target"
)]
fn syscall_entry_address() -> u64 {
    unsafe extern "C" {
        static dw_x86_64_syscall_entry: u8;
    }
    core::ptr::addr_of!(dw_x86_64_syscall_entry) as u64
}

#[allow(
    unsafe_code,
    reason = "fixed assembly symbol address is the IA32_CSTAR target"
)]
fn compat_syscall_entry_address() -> u64 {
    unsafe extern "C" {
        static dw_x86_64_compat_syscall_entry: u8;
    }
    core::ptr::addr_of!(dw_x86_64_compat_syscall_entry) as u64
}

fn cpu_index_for_entry_state_address(address: u64) -> Option<usize> {
    ENTRY_STATE
        .iter()
        .position(|state| state.0.get() as u64 == address)
}

/// Finds the current CPU's private entry record from the architectural GS
/// pair. Kernel-origin paths use IA32_GS_BASE; a CPL3 exception that has not
/// executed SWAPGS yet retains the same record in IA32_KERNEL_GS_BASE.
#[allow(
    unsafe_code,
    reason = "RDMSR reads the current CPU's architectural GS base pair without mutating it"
)]
fn current_cpu_index() -> Option<usize> {
    if RDPID_CPU_INDEX.load(Ordering::Relaxed) {
        // SAFETY: [ASM] the flag is set only on a BSP that reports RDPID, and every AP that
        // installs while it is set reports RDPID too (`install_syscall_boundary_for_slot`).
        let value = unsafe { read_processor_id() };
        // The value names this CPU only once its own install wrote it: every CPU zeroes
        // IA32_TSC_AUX at its entry (`prepare_cpu_identity_at_cpu_entry`), and its install writes its
        // slot plus one before publishing that slot INSTALLED. Anything else falls back.
        if let Some(cpu_index) = cpu_index_from_tsc_aux(
            value,
            crate::arch::x86_64::H1_RUNTIME_CPU_SLOT_COUNT,
            |slot| INSTALL_STATE[slot].load(Ordering::Acquire) == INSTALLED,
        ) {
            return Some(cpu_index);
        }
    }
    // SAFETY: [ASM] IA32_GS_BASE exists on every x86-64 CPU and reading it has no side effects.
    let gs_base = unsafe { read_msr(super::msr::IA32_GS_BASE) };
    cpu_index_for_entry_state_address(gs_base).or_else(|| {
        // SAFETY: [ASM] IA32_KERNEL_GS_BASE exists on every x86-64 CPU and reading it has no side
        // effects.
        let kernel_gs_base = unsafe { read_msr(super::msr::IA32_KERNEL_GS_BASE) };
        cpu_index_for_entry_state_address(kernel_gs_base)
    })
}

/// Executes RDPID: IA32_TSC_AUX, zero-extended.
///
/// # Safety
///
/// The CPU reports RDPID (CPUID leaf 7 subleaf 0 ECX bit 22); otherwise the
/// instruction raises #UD.
#[allow(unsafe_code, reason = "RDPID reads IA32_TSC_AUX without side effects")]
#[inline(always)]
unsafe fn read_processor_id() -> u64 {
    let value: u64;
    // SAFETY: [ASM] RDPID (F3 0F C7 /7) writes only its register operand; the caller guarantees
    // the CPU has it.
    unsafe {
        core::arch::asm!(
            "rdpid {}",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// This CPU's CPUID answer for IA32_TSC_AUX and RDPID. Runs CPUID, which
/// cannot fault or panic, so it is safe at a CPU's first instruction.
fn local_tsc_aux_support() -> TscAuxSupport {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let max_basic = __cpuid(0).eax;
    let leaf7_ecx = if max_basic >= 7 {
        __cpuid_count(7, 0).ecx
    } else {
        0
    };
    let max_extended = __cpuid(0x8000_0000).eax;
    let extended_edx = if max_extended >= CPUID_EXTENDED_FEATURES {
        __cpuid(CPUID_EXTENDED_FEATURES).edx
    } else {
        0
    };
    tsc_aux_support(max_basic, leaf7_ecx, max_extended, extended_edx)
}

/// Zeroes IA32_TSC_AUX on a CPU that has it (DW2 M8 step 3d, §13.13 part
/// d), so a value left by firmware or an earlier OS cannot name an installed
/// slot before this CPU's own install writes its slot plus one. Then says
/// whether this CPU may run a CPU-index lookup at all: `false` iff the BSP
/// has already chosen RDPID and this CPU does not report it, so its first
/// lookup would raise #UD ([`cpu_may_join`]). On `false` the caller must
/// stop the CPU before anything that can look up the CPU index or panic.
///
/// Every CPU calls it as the first thing of its first Rust frame: the BSP in
/// `dw_kernel_rust_entry`, an AP in `dw_x86_64_ap_higher_half_entry`. Nothing
/// of ours that can report a CPU's identity runs before it: before it run
/// only `entry.S` (BSP) or `ap_trampoline.S` (AP), which load a stack and
/// segment state, switch modes and jump, with no IDT of ours loaded and no
/// Rust code, so no exception or panic of ours can be reported there. It
/// runs CPUID and WRMSR only: no allocation, no logging, no panic.
///
/// # Safety
///
/// CPL0, at the CPU's entry, before any of its CPU-identity lookups.
#[allow(
    unsafe_code,
    reason = "WRMSR zeroes IA32_TSC_AUX at a CPU's entry, before its install"
)]
#[must_use = "a CPU that may not join must be stopped before any CPU-index lookup"]
pub(crate) unsafe fn prepare_cpu_identity_at_cpu_entry() -> bool {
    let support = local_tsc_aux_support();
    if support.msr {
        // SAFETY: [ASM] CPL0 (this function's contract) and the CPU reports RDTSCP or RDPID, so
        // IA32_TSC_AUX exists; zero is a valid value.
        unsafe { write_msr(IA32_TSC_AUX, 0) };
    }
    cpu_may_join(RDPID_CPU_INDEX.load(Ordering::Acquire), support)
}

/// Returns the installed logical CPU slot selected by the current
/// GS/KERNEL_GS_BASE entry-record identity.
///
/// Early bootstrap and malformed architectural state deliberately return
/// `None`; diagnostics must remain best-effort before the per-CPU boundary is
/// installed.
pub(crate) fn current_cpu_index_for_diagnostics() -> Option<usize> {
    let cpu_index = current_cpu_index()?;
    (INSTALL_STATE.get(cpu_index)?.load(Ordering::Acquire) == INSTALLED).then_some(cpu_index)
}

/// Resolves the exact CPU that is publishing scheduler work. CPU0 is accepted
/// without GS identity only before syscall-boundary installation has started;
/// once any live boundary exists, malformed current-CPU state fails closed.
pub(crate) fn current_cpu_index_for_scheduler_request() -> Option<usize> {
    current_cpu_index_for_diagnostics()
        .or_else(|| (INSTALL_STATE[0].load(Ordering::Acquire) == INSTALL_UNSTARTED).then_some(0))
}

/// Observes the carrier-local condition required before an e1 stop safe point:
/// native dispatch has released every usercopy-capable adapter borrow, and the
/// architectural AC flag remains clear. The kernel never sets AC: it copies
/// user memory through the direct map, so SMAP, where the CPU has it, is
/// never lifted (DW2 M2).
pub(crate) fn current_native_usercopy_is_quiescent() -> bool {
    let Some(cpu_index) = current_cpu_index_for_diagnostics() else {
        return false;
    };
    let rflags: u64;
    #[allow(
        unsafe_code,
        reason = "PUSHFQ/POP observes the current CPU flag word without changing it"
    )]
    // SAFETY: [ASM] PUSHFQ/POP writes only below RSP (no `nostack`, no red zone); no Rust-visible
    // memory is touched.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
            options(nomem, preserves_flags)
        );
    }
    NATIVE_USERCOPY_WINDOW[cpu_index].load(Ordering::Acquire) == 0 && rflags & RFLAGS_AC == 0
}

/// Whether RFLAGS.AC is clear on this CPU, as every kernel entry leaves it.
pub(crate) fn kernel_alignment_flag_is_clear() -> bool {
    let rflags: u64;
    #[allow(
        unsafe_code,
        reason = "PUSHFQ/POP observes the current CPU flag word without changing it"
    )]
    // SAFETY: [ASM] PUSHFQ/POP writes only below RSP (no `nostack`, no red zone); no Rust-visible
    // memory is touched.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
            options(nomem, preserves_flags)
        );
    }
    rflags & RFLAGS_AC == 0
}

/// Confirms that this CPU reached Rust through its own guarded rendezvous
/// reaper stack rather than the interrupted Thread or entry stack.
pub(crate) fn current_cpu_is_on_terminal_reaper_stack() -> bool {
    let Some(cpu_index) = current_cpu_index_for_diagnostics() else {
        return false;
    };
    let Some(state) = current_entry_state() else {
        return false;
    };
    let Ok(layouts) = crate::arch::x86_64::linked_runtime_cpu_stack_layout() else {
        return false;
    };
    let Some(stack) = layouts.get(cpu_index).map(|layout| layout.terminal_reaper) else {
        return false;
    };
    let stack_pointer: u64;
    #[allow(
        unsafe_code,
        reason = "the reaper proof observes the current stack pointer without changing execution state"
    )]
    // SAFETY: [ASM] copies RSP into a register; no memory or flags change.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) stack_pointer, options(nomem, nostack, preserves_flags));
    }
    state.reserved[ENTRY_STATE_TERMINAL_REAPER_INDEX] == stack.top
        && stack_pointer >= stack.bottom
        && stack_pointer <= stack.top
}

#[allow(
    unsafe_code,
    reason = "the exact architectural GS base selects one release-published static per-CPU entry record"
)]
fn current_entry_state() -> Option<&'static PerCpuEntryState> {
    let cpu_index = current_cpu_index()?;
    let state = ENTRY_STATE.get(cpu_index)?;
    // SAFETY: [PER-CPU-SLOT] this CPU's own record, written before its GS base was programmed. See
    // [ENTRY-REF] for why the `'static` reference is only sound while callers keep it transient.
    Some(unsafe { &*state.0.get() })
}

#[allow(
    unsafe_code,
    reason = "the current CPU exclusively updates its GS-selected entry record while IF remains clear"
)]
unsafe fn current_entry_state_mut() -> Option<(usize, &'static mut PerCpuEntryState)> {
    let cpu_index = current_cpu_index()?;
    let state = ENTRY_STATE.get(cpu_index)?;
    // SAFETY: [PER-CPU-SLOT] this CPU's own record. See [ENTRY-REF]: both callers write two fields
    // and return, and no `current_entry_state` reference is live across them.
    Some((cpu_index, unsafe { &mut *state.0.get() }))
}

/// Installs one runtime CPU's private DW0-H1 SYSCALL/GS boundary.
///
/// # Safety
///
/// Must run at CPL0 on `cpu_index` with IF clear after that CPU's private
/// runtime GDT/TSS/IDT is active. The selected entry record and MSR plan must
/// not have been initialized before.
#[allow(
    unsafe_code,
    reason = "H1 programs CPU-local CR4/MSRs and publishes the swapgs-protected private GS entry-state base"
)]
pub(crate) unsafe fn install_syscall_boundary_for_slot(
    cpu_index: usize,
    stacks: crate::arch::x86_64::RuntimeCpuStackLayout,
) -> Result<(), SyscallInstallError> {
    let install_state = INSTALL_STATE
        .get(cpu_index)
        .ok_or(SyscallInstallError::DescriptorState)?;
    if install_state
        .compare_exchange(
            INSTALL_UNSTARTED,
            INSTALLING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return Err(SyscallInstallError::AlreadyInstallingOrInstalled);
    }
    let result = (|| {
        // SAFETY: [ASM] the callee only observes RFLAGS and CS, which kernel code may always do.
        unsafe { verify_installation_cpu_state() }?;
        if crate::arch::x86_64::runtime_cpu_descriptor_lifecycle(cpu_index)
            != Some(crate::arch::x86_64::RuntimeCpuDescriptorLifecycle::DescriptorsActive)
        {
            return Err(SyscallInstallError::DescriptorState);
        }
        if !cpu_supports_syscall() {
            return Err(SyscallInstallError::UnsupportedCpu);
        }
        // Decided once for this CPU (DW2 §13.13 part d). Once the BSP has chosen RDPID for the
        // CPU index, every CPU reads it, so a CPU without it cannot join.
        let tsc_aux_support = local_tsc_aux_support();
        if cpu_index != 0 && RDPID_CPU_INDEX.load(Ordering::Acquire) && !tsc_aux_support.rdpid {
            return Err(SyscallInstallError::UnsupportedCpu);
        }
        let fp_mode = crate::arch::x86_64::user_state::plan_local_fp_mode()
            .map_err(SyscallInstallError::FpMode)?;
        // SAFETY: CPL0 and IF clear were just checked, which is what the callee's CR0 write needs.
        unsafe { enforce_live_user_fp_cr0()? };
        // SAFETY: CPL0 and IF clear were just checked, which is what the callee's CR4 write needs.
        unsafe { normalize_live_cr4(fp_mode)? };
        // SAFETY: CPL0, and CR4.OSXSAVE is set for an XSAVE mode by the normalization above.
        unsafe { crate::arch::x86_64::user_state::install_xcr0(fp_mode) }
            .map_err(SyscallInstallError::FpMode)?;
        // SAFETY: CPL0, and CR4.OSFXSR is set by the normalization above. A CPU whose mode or
        // MXCSR_MASK differs from the first CPU's fails its install here, before any user code.
        unsafe { crate::arch::x86_64::user_state::agree_on_fp_policy(fp_mode) }
            .map_err(SyscallInstallError::FpMode)?;
        // SAFETY: this call won the slot's UNSTARTED->INSTALLING exchange above, so it is the
        // record's only writer; see `initialize_entry_state`.
        unsafe {
            initialize_entry_state(
                cpu_index,
                stacks.privilege_entry.top,
                stacks.terminal_reaper.top,
            )?
        };

        let mut access = LiveMsrAccess;
        let current_efer = match access.read(IA32_EFER) {
            Ok(value) => value,
            Err(never) => match never {},
        };
        let entry_state_base =
            entry_state_address(cpu_index).ok_or(SyscallInstallError::DescriptorState)?;
        let plan = SyscallMsrPlan::new(
            current_efer,
            syscall_entry_address(),
            compat_syscall_entry_address(),
            entry_state_base,
            // The slot plus one, so zero stays "not installed".
            tsc_aux_support.msr.then(|| cpu_index as u64 + 1),
        )
        .map_err(SyscallInstallError::InvalidMsrPlan)?;
        program_and_verify(&mut access, plan).map_err(map_program_error)?;
        if cpu_index == 0 && tsc_aux_support.rdpid {
            // Before this slot is published INSTALLED, so the first RDPID that can answer finds
            // the value just read back.
            RDPID_CPU_INDEX.store(true, Ordering::Release);
        }
        let expected = EXPECTED_PLAN
            .get(cpu_index)
            .ok_or(SyscallInstallError::DescriptorState)?;
        // SAFETY: [PER-CPU-SLOT] the INSTALLING claim makes this the slot's only writer;
        // `expected_plan` readers wait for the INSTALLED Release store below.
        unsafe { (*expected.0.get()).write(plan) };
        Ok(())
    })();

    match result {
        Ok(()) => {
            install_state.store(INSTALLED, Ordering::Release);
            Ok(())
        }
        Err(error) => {
            install_state.store(INSTALL_UNSTARTED, Ordering::Release);
            Err(error)
        }
    }
}

/// Installs the BSP's private runtime-slot-zero SYSCALL boundary.
///
/// # Safety
///
/// Must run on the BSP with IF clear after
/// `migrate_bsp_to_runtime_slot0_after_deep_paging`.
#[allow(
    unsafe_code,
    reason = "the BSP wrapper binds the already-active runtime slot zero to CPU-local SYSCALL MSRs"
)]
pub(crate) unsafe fn install_syscall_boundary() -> Result<(), SyscallInstallError> {
    let stacks = crate::arch::x86_64::runtime_cpu_stack_layout(0)
        .map_err(|_| SyscallInstallError::DescriptorState)?;
    // SAFETY: forwarded from this function's `# Safety` (BSP, IF clear, slot 0 descriptors active
    // after `migrate_bsp_to_runtime_slot0_after_deep_paging`), which is what the callee requires.
    unsafe { install_syscall_boundary_for_slot(0, stacks) }?;
    crate::arch::x86_64::publish_runtime_cpu_online(0)
        .map_err(|_| SyscallInstallError::DescriptorState)
}

#[allow(
    unsafe_code,
    reason = "live E4 revalidation reads CR4 and the one-shot published expected MSR plan"
)]
pub(crate) fn validate_live_syscall_boundary() -> Result<(), SyscallInstallError> {
    let cpu_index = current_cpu_index().ok_or(SyscallInstallError::DescriptorState)?;
    if INSTALL_STATE[cpu_index].load(Ordering::Acquire) != INSTALLED
        || crate::arch::x86_64::runtime_cpu_descriptor_lifecycle(cpu_index)
            != Some(crate::arch::x86_64::RuntimeCpuDescriptorLifecycle::Online)
    {
        return Err(SyscallInstallError::DescriptorState);
    }
    let cr4: u64;
    // SAFETY: [ASM] side-effect-free CR4 read; the slot is installed, so this is kernel code at
    // CPL0.
    unsafe {
        core::arch::asm!(
            "mov {}, cr4",
            out(reg) cr4,
            options(nomem, nostack, preserves_flags)
        );
    }
    if cr4 & CR4_FSGSBASE != 0 {
        return Err(SyscallInstallError::FsgsbaseNotCleared);
    }
    if !live_user_fp_is_enforced() {
        return Err(SyscallInstallError::FpSimdPolicyNotEnforced);
    }
    // SAFETY: INSTALL_STATE for this slot was just observed INSTALLED with Acquire, which is what
    // `expected_plan` requires.
    let plan = unsafe { expected_plan(cpu_index) }.ok_or(SyscallInstallError::DescriptorState)?;
    verify(&mut LiveMsrAccess, plan).map_err(map_program_error)
}

#[allow(
    unsafe_code,
    reason = "the current CPU's scheduler linearization updates only its GS-selected assembly entry record with IF clear"
)]
pub(crate) unsafe fn bind_current_thread_stack(
    stack: KernelStackBounds,
) -> Result<super::BoundKernelStack, EntryBindingError> {
    let (cpu_index, state) =
        // SAFETY: [ENTRY-REF] the reference is used only inside this function and callers hold no
        // `current_entry_state` reference across the call; entry assembly writes the record only on
        // SYSCALL from CPL3.
        unsafe { current_entry_state_mut() }.ok_or(EntryBindingError::BoundaryNotInstalled)?;
    if INSTALL_STATE[cpu_index].load(Ordering::Acquire) != INSTALLED {
        return Err(EntryBindingError::BoundaryNotInstalled);
    }
    let linked = crate::arch::x86_64::linked_thread_kernel_stack_layout()
        .map_err(|_| EntryBindingError::ForeignKernelStack)?;
    if !linked.contains(&stack) {
        return Err(EntryBindingError::ForeignKernelStack);
    }
    let next = state
        .binding_generation
        .checked_add(1)
        .filter(|generation| *generation != 0)
        .ok_or(EntryBindingError::GenerationExhausted)?;
    state.current_kernel_stack_top = stack.top;
    state.binding_generation = next;
    // SAFETY: the two stores above made `stack` this CPU's current kernel stack.
    Ok(unsafe { super::BoundKernelStack::assume(stack) })
}

/// Publishes a stationary carrier for an installed CPU while it remains parked
/// in CPL0.
///
/// This establishes the bounded per-CPU runtime identity before later H2
/// integration releases APs into scheduler work. It does not bind a Thread
/// stack or enter userspace.
///
/// # Safety
///
/// `runtime` points to a live `R` that stays stationary for the full kernel
/// lifetime. From this call on, every access to it uses this pointer's
/// provenance (the pointer or one derived from it), and no reference derived
/// from it outlives one scoped use, so the published address is never
/// invalidated by a later retag (F1). The caller must prove that `cpu_index`
/// cannot execute userspace or otherwise reach the carrier callbacks during
/// publication. Binding only publishes a `Parked` lifecycle state; a later
/// explicit release is required before dispatch can observe the binding.
#[allow(
    unsafe_code,
    reason = "one-shot AP carrier binding erases a unique pinned static address only after the CPU-private boundary is installed"
)]
pub(crate) unsafe fn bind_native_runtime_carrier_for_slot<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    cpu_index: crate::cpu::CpuIndex,
    runtime: core::ptr::NonNull<R>,
    quantum_expiry: core::ptr::NonNull<R::QuantumExpiry>,
) -> Result<(), SyscallRuntimeBindError> {
    let cpu_index = cpu_index.index();
    if INSTALL_STATE
        .get(cpu_index)
        .is_none_or(|state| state.load(Ordering::Acquire) != INSTALLED)
        || crate::arch::x86_64::runtime_cpu_descriptor_lifecycle(cpu_index)
            != Some(crate::arch::x86_64::RuntimeCpuDescriptorLifecycle::Online)
    {
        return Err(SyscallRuntimeBindError::BoundaryNotInstalled);
    }
    // The caller's pointer itself is published: no reference is created here.
    let context = runtime.as_ptr();
    // SAFETY: [CARRIER] this function's `# Safety` supplies the callee's: a stationary carrier
    // owned by `cpu_index` and reached only through this pointer's provenance, with every handler
    // monomorphized for the same `R`.
    unsafe {
        publish_syscall_runtime(
            cpu_index,
            context.cast::<()>(),
            native_runtime_trampoline::<R>,
            native_runtime_fresh_thread::<R>,
            native_runtime_idle_scheduler::<R>,
            native_runtime_user_exception::<R>,
            native_runtime_rendezvous_gate::<R>,
            native_runtime_rendezvous_reaper::<R>,
            quantum_expiry.as_ptr().cast::<()>(),
            native_runtime_quantum_expiry::<R::QuantumExpiry>,
            native_runtime_prepare_quantum::<R>,
            native_runtime_timer_pre_iret::<R>,
            native_runtime_user_page_fault::<R>,
        )
    }?;
    RUNTIME_CARRIER_LIFECYCLES
        .bind_parked(cpu_index)
        .map_err(|_| SyscallRuntimeBindError::AlreadyBound)
}

/// Publishes CPU0's already-running native carrier without placing it in the
/// AP holding protocol. The two one-shot lifecycle stores are adjacent: CPU0
/// never waits in `Parked`, and scheduler normalization separately proves its
/// existing Running claim before AP release.
///
/// # Safety
///
/// As `bind_native_runtime_carrier_for_slot`.
#[allow(
    unsafe_code,
    reason = "CPU0 uses the same stationary one-shot carrier publication as APs but has an already-running scheduler claim"
)]
pub(crate) unsafe fn bind_running_native_runtime_carrier_for_slot<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    cpu: crate::cpu::CpuIndex,
    runtime: core::ptr::NonNull<R>,
    quantum_expiry: core::ptr::NonNull<R::QuantumExpiry>,
) -> Result<(), SyscallRuntimeBindError> {
    if cpu != crate::cpu::CpuIndex::BOOTSTRAP {
        return Err(SyscallRuntimeBindError::InvalidCpu);
    }
    // SAFETY: forwarded: this function's `# Safety` is `bind_native_runtime_carrier_for_slot`'s.
    unsafe { bind_native_runtime_carrier_for_slot(cpu, runtime, quantum_expiry) }?;
    release_native_runtime_carrier_for_slot(cpu)
}

/// Releases one already-bound carrier after the complete SMP runtime join.
///
/// This intentionally does not wake an AP, choose runnable work, or publish
/// scheduler ownership. The H2 join must establish remote-stop and TLB
/// acknowledgement before it invokes this final gate on a non-BSP CPU.
pub(crate) fn release_native_runtime_carrier_for_slot(
    cpu: crate::cpu::CpuIndex,
) -> Result<(), SyscallRuntimeBindError> {
    let cpu_index = cpu.index();
    if RUNTIME_STATE
        .get(cpu_index)
        .is_none_or(|state| state.load(Ordering::Acquire) != RUNTIME_BOUND)
    {
        return Err(SyscallRuntimeBindError::BoundaryNotInstalled);
    }
    RUNTIME_CARRIER_LIFECYCLES
        .release(cpu_index)
        .map_err(|_| SyscallRuntimeBindError::AlreadyBound)
}

pub(crate) fn native_runtime_carrier_lifecycle(
    cpu: crate::cpu::CpuIndex,
) -> Option<RuntimeCarrierLifecycle> {
    RUNTIME_CARRIER_LIFECYCLES.lifecycle(cpu.index())
}

#[allow(
    unsafe_code,
    reason = "SYSCALL dispatch reads the current CPU's private binding generation while FMASK keeps IF clear"
)]
pub(crate) fn current_binding_generation() -> u64 {
    current_entry_state().map_or(0, |state| state.binding_generation)
}

/// Publishes one CPU's private syscall execution carrier.
///
/// # Safety
///
/// The caller must keep `context` stationary and exclusively owned by
/// `cpu_index` for the full nonreturning lifetime of that CPU's private
/// native-runtime entry frame. Shared runtime state reachable through the
/// carrier must use its own bounded interior synchronization.
#[allow(
    unsafe_code,
    reason = "per-CPU one-shot publication stores a unique pinned carrier address plus its monomorphized dispatcher"
)]
unsafe fn publish_syscall_runtime(
    cpu_index: usize,
    context: *mut (),
    handler: SyscallRuntimeHandler,
    fresh_thread_handler: FreshThreadRuntimeHandler,
    idle_scheduler_handler: IdleSchedulerRuntimeHandler,
    user_exception_handler: UserExceptionRuntimeHandler,
    rendezvous_gate_handler: RendezvousGateHandler,
    rendezvous_reaper_handler: RendezvousReaperHandler,
    quantum_expiry_context: *mut (),
    quantum_expiry_handler: QuantumExpiryHandler,
    prepare_quantum_handler: PrepareQuantumHandler,
    timer_pre_iret_handler: TimerPreIretHandler,
    user_page_fault_handler: UserPageFaultHandler,
) -> Result<(), SyscallRuntimeBindError> {
    if quantum_expiry_context.is_null() {
        return Err(SyscallRuntimeBindError::NullContext);
    }
    let state = RUNTIME_STATE
        .get(cpu_index)
        .ok_or(SyscallRuntimeBindError::InvalidCpu)?;
    let storage = RUNTIME
        .get(cpu_index)
        .ok_or(SyscallRuntimeBindError::InvalidCpu)?;
    if state
        .compare_exchange(
            RUNTIME_UNBOUND,
            RUNTIME_BINDING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return Err(SyscallRuntimeBindError::AlreadyBound);
    }
    if let Err(error) = RUNTIME_CARRIER_CLAIMS.claim(cpu_index, context) {
        state.store(RUNTIME_UNBOUND, Ordering::Release);
        return Err(match error {
            RuntimeCarrierClaimError::InvalidSlot => SyscallRuntimeBindError::InvalidCpu,
            RuntimeCarrierClaimError::NullContext => SyscallRuntimeBindError::NullContext,
            RuntimeCarrierClaimError::SlotAlreadyClaimed => SyscallRuntimeBindError::AlreadyBound,
            RuntimeCarrierClaimError::ContextAlreadyClaimed => {
                SyscallRuntimeBindError::ContextAlreadyBound
            }
        });
    }
    // SAFETY: [PER-CPU-SLOT] the UNBOUND->BINDING exchange above makes this the slot's only writer,
    // and readers wait for the BOUND Release store below. BOUND is never undone, so the slot is
    // never rewritten.
    unsafe {
        (*storage.0.get()).write(RuntimeBindingState {
            context,
            handler,
            fresh_thread_handler,
            idle_scheduler_handler,
            user_exception_handler,
            rendezvous_gate_handler,
            rendezvous_reaper_handler,
            quantum_expiry_context,
            quantum_expiry_handler,
            prepare_quantum_handler,
            timer_pre_iret_handler,
            user_page_fault_handler,
        });
    }
    state.store(RUNTIME_BOUND, Ordering::Release);
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "Acquire observes only the current CPU's immutable one-shot carrier binding published before its CPL3 entry"
)]
fn runtime_binding() -> Option<RuntimeBindingState> {
    let cpu_index = current_cpu_index_for_diagnostics()?;
    if RUNTIME_STATE.get(cpu_index)?.load(Ordering::Acquire) != RUNTIME_BOUND {
        return None;
    }
    if RUNTIME_CARRIER_LIFECYCLES.lifecycle(cpu_index) != Some(RuntimeCarrierLifecycle::Executing) {
        return None;
    }
    let storage = RUNTIME.get(cpu_index)?;
    // SAFETY: [PER-CPU-SLOT] BOUND was loaded with Acquire, so `publish_syscall_runtime`'s one
    // write is visible and never changes; `RuntimeBindingState` is `Copy`.
    Some(unsafe { (*storage.0.get()).assume_init() })
}

/// Reacquires the erased runtime carrier published for the physical CPU on
/// which a suspended kernel continuation actually resumed. Kernel stack
/// continuations may migrate, so the raw pointer saved in the outgoing Rust
/// frame is not destination authority after a context switch returns.
fn current_runtime_context<R>() -> Option<*mut ()>
where
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
{
    let binding = runtime_binding()?;
    let expected = native_runtime_trampoline::<R> as SyscallRuntimeHandler as usize;
    (binding.handler as usize == expected).then_some(binding.context)
}

#[allow(
    unsafe_code,
    reason = "the CPU-private action slot is published before the divergent reaper consumes it"
)]
fn stage_rendezvous_action(action: RendezvousAction) -> Result<(), ()> {
    let cpu_index = current_cpu_index_for_diagnostics().ok_or(())?;
    let state = RENDEZVOUS_ACTION_STATE.get(cpu_index).ok_or(())?;
    let storage = RENDEZVOUS_ACTION.get(cpu_index).ok_or(())?;
    state
        .compare_exchange(
            RENDEZVOUS_ACTION_EMPTY,
            RENDEZVOUS_ACTION_WRITING,
            Ordering::Acquire,
            Ordering::Acquire,
        )
        .map_err(|_| ())?;
    // SAFETY: [PER-CPU-SLOT] the EMPTY->WRITING exchange gives exclusive write access to this CPU's
    // slot; the READY Release store below publishes it.
    unsafe { (*storage.0.get()).write(action) };
    state.store(RENDEZVOUS_ACTION_READY, Ordering::Release);
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "the CPU-private reaper acquires and consumes exactly one staged rendezvous action"
)]
fn take_rendezvous_action() -> Option<RendezvousAction> {
    let cpu_index = current_cpu_index_for_diagnostics()?;
    let state = RENDEZVOUS_ACTION_STATE.get(cpu_index)?;
    let storage = RENDEZVOUS_ACTION.get(cpu_index)?;
    state
        .compare_exchange(
            RENDEZVOUS_ACTION_READY,
            RENDEZVOUS_ACTION_READING,
            Ordering::Acquire,
            Ordering::Acquire,
        )
        .ok()?;
    // SAFETY: [PER-CPU-SLOT] READY->READING (Acquire) pairs with `stage_rendezvous_action`'s READY
    // Release store, so the `Copy` payload is initialized; it is read once before the slot returns
    // to EMPTY.
    let action = unsafe { (*storage.0.get()).assume_init_read() };
    state.store(RENDEZVOUS_ACTION_EMPTY, Ordering::Release);
    Some(action)
}

#[allow(
    unsafe_code,
    reason = "the IPI pre-IRET gate invokes only its immutable current-CPU carrier callback"
)]
unsafe fn native_runtime_rendezvous_gate<R: crate::syscall::native::NativeRendezvousRuntime>(
    context: *mut (),
) -> u8 {
    match crate::time::service_current_rendezvous_latch().unwrap_or_else(|_| halt_forever()) {
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake => 0,
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            // The assembly immediately pivots away from the interrupted IPI
            // frame; a nonzero result is never allowed to IRET to CPL3.
            let _ = context;
            1
        }
        // The exact request has already been acknowledged by a stopped
        // carrier and remains only to gate initiator reclaim. A replacement
        // carrier on this CPU must neither acknowledge it again nor inherit
        // the stopped IPI frame.
        crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => 0,
    }
}

/// The syscall entry's first safe point: the only place a `SafePointClear`
/// is minted, and so the only way to open the native usercopy window.
#[allow(
    unsafe_code,
    reason = "the proof is minted only from a mailbox observation that was not a Stop"
)]
fn poll_entry_safe_point()
-> Result<super::SafePointClear, crate::arch::x86_64::rendezvous::StopRequest> {
    match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {
            // SAFETY: the authoritative mailbox was just polled and held no Stop.
            Ok(unsafe { super::SafePointClear::assume() })
        }
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => Err(request),
    }
}

#[allow(
    unsafe_code,
    reason = "the dedicated rendezvous reaper receives the immutable current-CPU carrier context"
)]
unsafe fn native_runtime_rendezvous_reaper<R: crate::syscall::native::NativeRendezvousRuntime>(
    context: *mut (),
) -> ! {
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
    let RendezvousAction(request) = take_rendezvous_action().unwrap_or_else(|| halt_forever());
    let reaper = crate::arch::x86_64::rendezvous::verify_native_rendezvous_reaper_entry()
        .unwrap_or_else(|| halt_forever());
    let carrier = core::ptr::NonNull::new(context.cast::<R>()).unwrap_or_else(|| halt_forever());
    // SAFETY: [DIVERGENT] `context` is this CPU's binding (`dw_x86_64_rendezvous_reaper`) and the
    // pivot abandoned the interrupted frame, so no frame that resumes holds a reference to it.
    R::rendezvous_stop(
        unsafe { DivergentCarrier::published(carrier) },
        request,
        reaper,
    )
}

/// Abandons the current continuation for the separate e1 reaper seam.  The
/// staged request and immutable bound carrier are both selected by the current
/// CPU; unlike terminal syscall cleanup, no syscall terminal action crosses
/// this boundary.
#[allow(
    unsafe_code,
    reason = "the private ABI declaration and call enter the audited divergent e1 reaper pivot"
)]
fn handoff_to_rendezvous_reaper(context: *mut ()) -> ! {
    unsafe extern "sysv64" {
        fn dw_x86_64_rendezvous_reaper_handoff() -> !;
    }
    let _ = context;
    #[allow(
        unsafe_code,
        reason = "the audited assembly pivot selects the current CPU's private reaper stack and never returns"
    )]
    // SAFETY: the assembly (`syscall_entry.S`) clears IF, moves to this CPU's reaper stack and
    // never returns; every caller staged the rendezvous action first, and the reaper halts if none
    // is staged.
    unsafe {
        dw_x86_64_rendezvous_reaper_handoff()
    }
}

/// Pivots a detached carrier entry onto the dedicated rendezvous reaper after
/// scheduler synchronization observes an exact remote Stop. Detached entries
/// have no syscall/timer frame to return through, so they must consume the
/// same stationary mailbox authority directly and abandon their carrier stack.
///
/// Takes a `CarrierRelease`: a carrier must drop its runtime-authority guard,
/// and consume its divergent-entry handle, before it abandons its stack for
/// the reaper.
pub(crate) fn handoff_current_rendezvous_from_carrier(_release: super::CarrierRelease<'_>) -> ! {
    match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(core::ptr::null_mut())
        }
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => halt_forever(),
    }
}

/// Called by the CPL3-origin e1 assembly boundary after EOI/latch and before
/// GS restoration/IRET. Zero permits return; one enters the dedicated reaper.
#[allow(
    unsafe_code,
    reason = "the audited assembly gate calls this exact fixed symbol and immutable callback"
)]
#[unsafe(no_mangle)]
pub(crate) extern "sysv64" fn dw_x86_64_rendezvous_pre_iret_gate() -> u8 {
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] `runtime_binding` returned this CPU's immutable binding; the handler is
    // `native_runtime_rendezvous_gate::<R>` for the `R` behind `context`.
    unsafe { (binding.rendezvous_gate_handler)(binding.context) }
}

/// Diverges from the interrupted IPI frame onto the CPU-private reaper stack.
#[allow(
    unsafe_code,
    reason = "the audited assembly reaper calls this exact fixed symbol and immutable callback"
)]
#[unsafe(no_mangle)]
pub(crate) extern "sysv64" fn dw_x86_64_rendezvous_reaper() -> ! {
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] `runtime_binding` returned this CPU's immutable binding; the handler is
    // `native_runtime_rendezvous_reaper::<R>` for the `R` behind `context`.
    unsafe { (binding.rendezvous_reaper_handler)(binding.context) }
}

#[allow(
    unsafe_code,
    reason = "the interrupt dispatcher invokes only the immutable CPU-local carrier callback with an exact scheduler ticket"
)]
unsafe fn native_runtime_quantum_expiry<P: crate::syscall::native::NativeQuantumExpiry>(
    context: *mut (),
    ticket: crate::task::SchedulerQuantumTicket,
) -> bool {
    // SAFETY: [QUANTUM-EXPIRY] `context` is this CPU's publisher, bound with this handler
    // monomorphized for its `P`; no carrier frame holds a reference to it, and this is its only,
    // non-reentrant, reborrow.
    let publisher = unsafe { &mut *context.cast::<P>() };
    publisher
        .publish_quantum_expiry(ticket)
        .unwrap_or_else(|_| halt_forever())
}

#[allow(
    unsafe_code,
    reason = "the guard-free quantum-arm seam briefly reborrows the current CPU's unique carrier"
)]
unsafe fn native_runtime_prepare_quantum<R: crate::syscall::native::NativeSyscallFrameRuntime>(
    context: *mut (),
) -> Option<crate::task::SchedulerQuantumTicket> {
    // SAFETY: [CARRIER] reached only from `arm_current_normal_quantum`, whose callers hold no
    // reborrow of the carrier at that point; the reborrow ends with this function.
    let runtime = unsafe { &mut *context.cast::<R>() };
    runtime
        .prepare_quantum(|| crate::time::monotonic_now().unwrap_or_else(|_| halt_forever()))
        .unwrap_or_else(|_| halt_forever())
}

#[allow(
    unsafe_code,
    reason = "the immutable CPU-local binding pairs the exact ticket with its monomorphized runtime callback"
)]
pub(crate) fn publish_current_quantum_expiry(
    ticket: crate::task::SchedulerQuantumTicket,
) -> Result<bool, ()> {
    let binding = runtime_binding().ok_or(())?;
    // SAFETY: this CPU's immutable binding pairs its quantum-expiry publisher with the matching
    // `native_runtime_quantum_expiry::<P>`, whose contract that publisher meets.
    Ok(unsafe { (binding.quantum_expiry_handler)(binding.quantum_expiry_context, ticket) })
}

/// Begins a fresh exact quantum only after all runtime/scheduler guards have
/// been released. The time service performs LAPIC MMIO through its own
/// guard-free prepare/program/revalidate sequence. A synchronous expiry is
/// returned to the caller; it must be consumed before returning to CPL3.
#[allow(
    unsafe_code,
    reason = "the immutable CPU-local binding briefly reborrows its unique carrier to mint one exact scheduler ticket"
)]
fn arm_current_normal_quantum() -> bool {
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] this CPU's immutable binding; the handler is
    // `native_runtime_prepare_quantum::<R>`, and no carrier reborrow is live in the callers at this
    // point.
    if let Some(ticket) = unsafe { (binding.prepare_quantum_handler)(binding.context) } {
        return crate::time::arm_scheduler_quantum(ticket).unwrap_or_else(|_| halt_forever());
    }
    false
}

/// Goes to the rendezvous reaper for the Stop a runtime hold found in this
/// CPU's mailbox. The mailbox keeps a requested Stop until its precommit, so
/// it is still there; anything else is a broken invariant.
fn service_published_stop(context: *mut ()) -> ! {
    match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(context)
        }
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => halt_forever(),
    }
}

fn poll_timer_return_stop(context: *mut ()) {
    match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {}
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(context);
        }
    }
}

#[allow(
    unsafe_code,
    reason = "the timer frame remains on the current Thread's bound stack while the lifetime-branded switch plan is consumed immediately"
)]
unsafe fn native_runtime_timer_pre_iret<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    mut context: *mut (),
    frame: &mut super::frame::RawCpl3TimerReturnFrame,
) {
    allow_teardown_step_here();
    loop {
        drain_source_here(crate::arch::x86_64::step_report::DrainSource::Gate);
        poll_timer_return_stop(context);
        validate_live_syscall_boundary().unwrap_or_else(|_| halt_forever());
        {
            // SAFETY: [CARRIER] scoped reborrow of this CPU's carrier; the IRQ-origin gate has no
            // other Rust frame on this CPU that holds one.
            let runtime = unsafe { &mut *context.cast::<R>() };
            if let Err(error) = runtime.authorize_timer_return(frame) {
                invalid_bound_return::<R>(context, error);
            }
        }
        let has_request = {
            // SAFETY: [CARRIER] scoped reborrow of this CPU's carrier; the previous one has ended.
            let runtime = unsafe { &mut *context.cast::<R>() };
            runtime.has_reschedule_request()
        };
        if has_request {
            let plan = {
                // SAFETY: [CARRIER] scoped reborrow of this CPU's carrier; the previous one has
                // ended.
                let runtime = unsafe { &mut *context.cast::<R>() };
                // SAFETY: this is the timer safe-boundary gate on the current Thread's bound kernel
                // stack, which is the trait method's `# Safety`; the plan is consumed immediately
                // below.
                unsafe { runtime.prepare_preemption() }
            };
            match plan {
                crate::syscall::native::NativePreemptionPlan::Return => {}
                crate::syscall::native::NativePreemptionPlan::Switch(plan) => {
                    switch_kernel_context(plan);
                    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Gate);
                    context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
                    // SAFETY: [CARRIER] `context` was just re-read from the destination CPU's
                    // binding after the switch.
                    let runtime = unsafe { &mut *context.cast::<R>() };
                    if let Err(error) = runtime.resume_timer_preemption(frame) {
                        invalid_bound_return::<R>(context, error);
                    }
                }
            }
        }
        poll_timer_return_stop(context);
        let expired_during_arm = arm_current_normal_quantum();
        poll_timer_return_stop(context);
        if !expired_during_arm {
            break;
        }
    }
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
}

/// Fixed assembly seam for CPL3-origin Local APIC timer return. Returning from
/// this function means the retained frame was revalidated for the exact
/// scheduler-current Thread and owns a fresh quantum source.
#[allow(
    unsafe_code,
    reason = "the audited assembly supplies the complete in-place 160-byte timer frame"
)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "sysv64" fn dw_x86_64_timer_pre_iret_gate(
    frame: *mut super::frame::RawCpl3TimerReturnFrame,
) {
    if frame.is_null() || (frame as usize) & 7 != 0 {
        halt_forever();
    }
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] this CPU's immutable binding and its matching handler. [FRAME] the frame
    // was checked non-null and aligned above.
    unsafe { (binding.timer_pre_iret_handler)(binding.context, &mut *frame) }
}

/// The record a CPL3 page fault ends with when it is not served: exactly
/// the one the terminal exception path builds (DW2 M6 §8.5).
fn user_page_fault_record(
    frame: &super::frame::RawCpl3TimerReturnFrame,
    cr2: u64,
    error: u64,
) -> crate::arch::x86_64::exceptions::UserExceptionRecord {
    crate::arch::x86_64::exceptions::UserExceptionRecord::user_page_fault(
        error, cr2, frame.rip, frame.rsp,
    )
}

#[allow(
    unsafe_code,
    reason = "the terminal action is staged in CPU-local storage and the faulting Thread's stack is abandoned before runtime mutation"
)]
fn end_user_page_fault<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
    action: TerminalAction,
) -> ! {
    stage_terminal_action(action).unwrap_or_else(|_| halt_forever());
    handoff_to_terminal_reaper::<R>(context)
}

/// Serves a CPL3 page fault on an on-demand page and returns to the faulting
/// instruction, or ends the process (DW2 M6 §8.5). Every fault the runtime
/// does not serve ends with the record the terminal path would have built.
///
/// A fault, like a syscall, does not run `validate_live_syscall_boundary`
/// itself: it relies on the timer gate's check, which runs before every
/// `iretq` of a timer interrupt taken from userspace (DW2 §13.13 part a).
/// That is sound because the checked control registers and MSRs are
/// writable only at CPL0 and no path a fault runs writes them, so a fault
/// cannot leave them other than the kernel installed them.
#[allow(
    unsafe_code,
    reason = "the fault frame stays on the current Thread's bound stack; carrier reborrows are scoped"
)]
unsafe fn native_runtime_user_page_fault<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    mut context: *mut (),
    frame: &mut super::frame::RawCpl3TimerReturnFrame,
    cr2: u64,
    error: u64,
) {
    use crate::arch::x86_64::step_report;
    use crate::syscall::native::{FaultGateAction, UserPageFaultOutcome, fault_gate_action};
    // The step report times this fault from here (DW2 §13.5).
    let cpu = current_cpu_index();
    if let Some(cpu) = cpu {
        step_report::fault_entered(cpu);
        step_report::set_drain_source(cpu, step_report::DrainSource::Fault);
    }
    let untimed = || {
        if let Some(cpu) = cpu {
            step_report::fault_untimed(cpu);
        }
    };
    let record = user_page_fault_record(frame, cr2, error);
    if !crate::arch::x86_64::exceptions::page_fault_may_be_served(error, cr2) {
        untimed();
        end_user_page_fault::<R>(context, TerminalAction::UserException(record));
    }
    // One pass is one hold of T (DW2 §13.13 parts b and c): the serve and,
    // for an outcome that returns, the frame's authorisation and the
    // reschedule read.
    let (action, served, fast, waiting) = loop {
        poll_timer_return_stop(context);
        // SAFETY: [CARRIER] scoped reborrow of this CPU's carrier; the fault gate has no other
        // Rust frame on this CPU that holds one.
        let runtime = unsafe { &mut *context.cast::<R>() };
        // The fast serve first, with P alone inside this CPU's fault
        // window (DW2 §13.16 part e3); `None` is the serve under T.
        let (pass, fast) = match runtime.serve_user_page_fault_fast(cr2, error, frame) {
            Some(pass) => {
                step_report::fault_pass_fast();
                (pass, true)
            }
            None => (runtime.serve_user_page_fault(cr2, error, frame), false),
        };
        step_report::fault_pass(match pass.outcome() {
            UserPageFaultOutcome::Served => step_report::FaultPass::Served,
            UserPageFaultOutcome::AlreadyPresent => step_report::FaultPass::AlreadyPresent,
            UserPageFaultOutcome::Released => step_report::FaultPass::Released,
            UserPageFaultOutcome::Retry => step_report::FaultPass::Retry,
            UserPageFaultOutcome::Unserved => step_report::FaultPass::Unserved,
            UserPageFaultOutcome::Exhausted(_) => step_report::FaultPass::Exhausted,
            UserPageFaultOutcome::Waiting => step_report::FaultPass::Waiting,
        });
        match fault_gate_action(&pass) {
            FaultGateAction::Retry => continue,
            action => {
                break (
                    action,
                    matches!(pass.outcome(), UserPageFaultOutcome::Served),
                    fast,
                    matches!(pass.outcome(), UserPageFaultOutcome::Waiting),
                );
            }
        }
    };
    let has_request = match action {
        // Served, or published by another touch since this one faulted: the
        // leaf now grants the access. A served fault was a not-present one,
        // so the retry either succeeds or faults on a present leaf, which is
        // never served; it cannot loop here (DW2 M6 §8.5).
        FaultGateAction::Return { reschedule } => reschedule,
        FaultGateAction::EndException => {
            untimed();
            end_user_page_fault::<R>(context, TerminalAction::UserException(record));
        }
        FaultGateAction::EndResourceFault => {
            untimed();
            end_user_page_fault::<R>(context, TerminalAction::UserResourceFault(record));
        }
        FaultGateAction::InvalidReturn(error) => {
            untimed();
            invalid_bound_return::<R>(context, error);
        }
        FaultGateAction::Retry => unreachable!("the serve loop retries"),
    };
    // The fault's time ends here: its return part holds the authorisation,
    // the reschedule read and T's release.
    if let Some(cpu) = cpu {
        step_report::fault_returned(cpu, served, fast);
    }
    // A touch a pool refused waits by faulting again (DW2 §16.5): it pauses
    // with no lock held, then gives the CPU away only as a parked call
    // does, when its quantum is spent or a wake asks for it.
    if waiting {
        // SAFETY: the frame is still on this Thread's bound stack.
        unsafe { return_after_waiting::<R>(context, frame) };
        return;
    }
    // Return as the timer gate does, but without a fresh quantum: a thread
    // that faults often must still expire. Only a switch arms one, for the
    // Thread that resumes.
    //
    // No Stop poll sits between the serve's hold and here (DW2 §13.13 part
    // c). A Stop published after that hold is taken by the final poll
    // below: `prepare_preemption` returns `Return` for a Stop published
    // before its hold, and a Stop published after it is refused at
    // publication while its switch is prepared. On the switch path the
    // resumed Thread's timer gate loop polls its own mailbox.
    if has_request {
        let plan = {
            // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
            let runtime = unsafe { &mut *context.cast::<R>() };
            // SAFETY: this is a safe-boundary gate on the current Thread's bound kernel stack, the
            // trait method's `# Safety`; the plan is consumed immediately below.
            unsafe { runtime.prepare_preemption() }
        };
        match plan {
            crate::syscall::native::NativePreemptionPlan::Return => {}
            crate::syscall::native::NativePreemptionPlan::Switch(plan) => {
                switch_kernel_context(plan);
                drain_source_here(crate::arch::x86_64::step_report::DrainSource::Fault);
                context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
                // SAFETY: [CARRIER] `context` was re-read from this CPU's binding after the switch.
                let runtime = unsafe { &mut *context.cast::<R>() };
                if let Err(error) = runtime.resume_timer_preemption(frame) {
                    invalid_bound_return::<R>(context, error);
                }
                // The resumed Thread gets its quantum through the timer
                // gate's own loop, as after a timer switch.
                // SAFETY: the frame is still on this Thread's bound stack.
                unsafe { native_runtime_timer_pre_iret::<R>(context, frame) };
                return;
            }
        }
    }
    poll_timer_return_stop(context);
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
}

/// The return of a waiting touch (DW2 §16.5), after its pause: as the
/// timer gate returns, it gives the CPU away when a request is pending and
/// arms a quantum when none is armed, looping until the arm reports no
/// expiry, since an expiry during the arm must be consumed before CPL3
/// (`arm_current_normal_quantum`). Then the frame is authorised again (the
/// pause and these holds came after the serve's) and the final Stop poll
/// runs. A switch hands the frame to the timer gate's own loop for the
/// Thread that resumes, as the fault gate's switch does.
///
/// The timer gate's loop is not reused as it is: it would also allow a
/// teardown step and file this CPU's holds under the gate's drain source.
///
/// # Safety
///
/// The caller is the fault gate on the current Thread's bound kernel stack,
/// with `frame` on that stack and no carrier reborrow live.
#[allow(
    unsafe_code,
    reason = "the fault frame stays on the current Thread's bound stack; carrier reborrows are scoped"
)]
unsafe fn return_after_waiting<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    mut context: *mut (),
    frame: &mut super::frame::RawCpl3TimerReturnFrame,
) {
    let mut has_request = wait_before_touching_again::<R>(context);
    loop {
        if has_request {
            let plan = {
                // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
                let runtime = unsafe { &mut *context.cast::<R>() };
                // SAFETY: this is a safe-boundary gate on the current Thread's bound kernel
                // stack, the trait method's `# Safety`; the plan is consumed immediately below.
                unsafe { runtime.prepare_preemption() }
            };
            match plan {
                crate::syscall::native::NativePreemptionPlan::Return => {}
                crate::syscall::native::NativePreemptionPlan::Switch(plan) => {
                    switch_kernel_context(plan);
                    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Fault);
                    context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
                    // SAFETY: [CARRIER] `context` was re-read from this CPU's binding after the
                    // switch.
                    let runtime = unsafe { &mut *context.cast::<R>() };
                    if let Err(error) = runtime.resume_timer_preemption(frame) {
                        invalid_bound_return::<R>(context, error);
                    }
                    // SAFETY: the frame is still on this Thread's bound stack.
                    unsafe { native_runtime_timer_pre_iret::<R>(context, frame) };
                    return;
                }
            }
        }
        poll_timer_return_stop(context);
        let expired_during_arm = arm_current_normal_quantum();
        poll_timer_return_stop(context);
        if !expired_during_arm {
            break;
        }
        has_request = {
            // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
            let runtime = unsafe { &mut *context.cast::<R>() };
            runtime.has_reschedule_request()
        };
    }
    {
        // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
        let runtime = unsafe { &mut *context.cast::<R>() };
        if let Err(error) = runtime.authorize_timer_return(frame) {
            invalid_bound_return::<R>(context, error);
        }
    }
    poll_timer_return_stop(context);
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
}

/// A waiting touch's pause and its reschedule read (DW2 §16.5). It holds
/// no lock while it pauses: T, P and S are all released when the serve's
/// hold ends, so a Stop reaches this Thread at the poll here, or at the
/// gate's final one, as it reaches any faulting Thread. The quantum
/// deadline is serviced first because IF is clear in the gate, so a
/// quantum that ended while this Thread kept faulting is published here and
/// the request read after it sees it, as `yield_parked_call` does.
#[allow(
    unsafe_code,
    reason = "the fault gate briefly reborrows this CPU's unique carrier; no other reborrow is live"
)]
fn wait_before_touching_again<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
) -> bool {
    {
        // SAFETY: [CARRIER] scoped reborrow; the serve loop's has ended.
        let runtime = unsafe { &mut *context.cast::<R>() };
        runtime.pause_before_touching_again();
    }
    poll_timer_return_stop(context);
    crate::time::service_current_scheduler_quantum_deadline().unwrap_or_else(|_| halt_forever());
    // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
    let runtime = unsafe { &mut *context.cast::<R>() };
    runtime.has_reschedule_request()
}

/// Fixed assembly seam for a CPL3 page fault (DW2 M6 §8.5). `frame` is the
/// interrupted context, copied onto the Thread's bound stack in the timer
/// frame's layout; `cr2` and `error` were captured at entry. Returning means
/// the fault was served and the frame revalidated for the scheduler-current
/// Thread; otherwise this never returns.
#[allow(
    unsafe_code,
    reason = "the audited assembly supplies the complete in-place 160-byte frame"
)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "sysv64" fn dw_x86_64_user_page_fault_gate(
    frame: *mut super::frame::RawCpl3TimerReturnFrame,
    cr2: u64,
    error: u64,
) {
    if frame.is_null() || (frame as usize) & 7 != 0 {
        halt_forever();
    }
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] this CPU's immutable binding and its matching handler. [FRAME] the frame
    // was checked non-null and aligned above.
    unsafe { (binding.user_page_fault_handler)(binding.context, &mut *frame, cr2, error) }
}

#[allow(
    unsafe_code,
    reason = "the current CPU exclusively stages one Copy terminal action before Release publication to its GS-selected reaper"
)]
fn stage_terminal_action(action: TerminalAction) -> Result<(), ()> {
    let cpu_index = current_cpu_index_for_diagnostics().ok_or(())?;
    let state = TERMINAL_ACTION_STATE.get(cpu_index).ok_or(())?;
    let storage = TERMINAL_ACTION.get(cpu_index).ok_or(())?;
    state
        .compare_exchange(
            TERMINAL_ACTION_EMPTY,
            TERMINAL_ACTION_WRITING,
            Ordering::Acquire,
            Ordering::Acquire,
        )
        .map_err(|_| ())?;
    // SAFETY: [PER-CPU-SLOT] the EMPTY->WRITING exchange gives exclusive write access to this CPU's
    // slot; the READY Release store below publishes it.
    unsafe { (*storage.0.get()).write(action) };
    state.store(TERMINAL_ACTION_READY, Ordering::Release);
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "Acquire claims the current CPU's Copy terminal payload after the assembly stack pivot and no other CPU can select this GS-owned slot"
)]
fn take_terminal_action() -> Option<TerminalAction> {
    let cpu_index = current_cpu_index_for_diagnostics()?;
    let state = TERMINAL_ACTION_STATE.get(cpu_index)?;
    let storage = TERMINAL_ACTION.get(cpu_index)?;
    state
        .compare_exchange(
            TERMINAL_ACTION_READY,
            TERMINAL_ACTION_READING,
            Ordering::Acquire,
            Ordering::Acquire,
        )
        .ok()?;
    // SAFETY: [PER-CPU-SLOT] READY->READING (Acquire) pairs with `stage_terminal_action`'s READY
    // Release store, so the `Copy` payload is initialized; it is read once before the slot returns
    // to EMPTY.
    let action = unsafe { (*storage.0.get()).assume_init_read() };
    state.store(TERMINAL_ACTION_EMPTY, Ordering::Release);
    Some(action)
}

#[allow(
    unsafe_code,
    reason = "the private divergent entry retains this CPU's pinned carrier owner while the terminal action is staged without reborrowing it"
)]
fn invalid_bound_return<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
    error: super::frame::UserReturnError,
) -> ! {
    stage_terminal_action(TerminalAction::InvalidReturn(error)).unwrap_or_else(|_| halt_forever());
    handoff_to_terminal_reaper::<R>(context)
}

#[allow(
    unsafe_code,
    reason = "the exception callback stages a Copy record in CPU-local storage and abandons the faulting stack before runtime mutation"
)]
unsafe fn native_runtime_user_exception<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
    record: crate::arch::x86_64::exceptions::UserExceptionRecord,
) -> ! {
    stage_terminal_action(TerminalAction::UserException(record)).unwrap_or_else(|_| halt_forever());
    handoff_to_terminal_reaper::<R>(context)
}

#[allow(
    unsafe_code,
    reason = "the immutable runtime binding pairs its erased context with the monomorphized exception handler published before CPL3 entry"
)]
fn dispatch_bound_native_runtime_user_exception(
    record: crate::arch::x86_64::exceptions::UserExceptionRecord,
) -> ! {
    let Some(binding) = runtime_binding() else {
        halt_forever();
    };
    // SAFETY: [CARRIER] this CPU's immutable binding; the handler is
    // `native_runtime_user_exception::<R>` for the `R` behind `context`. The CPL3 fault left no
    // Rust frame holding the carrier.
    unsafe { (binding.user_exception_handler)(binding.context, record) }
}

/// Binds CPL3 exception dispatch to the current CPU's one-shot carrier identity
/// published by `enter_native_syscall_runtime` before userspace can execute.
pub(crate) fn bind_native_runtime_user_exception_handler() -> Result<
    crate::arch::x86_64::exceptions::UserExceptionBinding,
    crate::arch::x86_64::exceptions::UserExceptionBindError,
> {
    crate::arch::x86_64::exceptions::bind_user_exception_handler(
        dispatch_bound_native_runtime_user_exception,
    )
}

#[allow(
    unsafe_code,
    reason = "the fixed first-run entry reborrows only the current CPU's uniquely published carrier for one divergent fresh-Thread launch"
)]
unsafe fn native_runtime_fresh_thread<R: crate::syscall::native::NativeSyscallFrameRuntime>(
    context: *mut (),
) -> ! {
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
    let carrier = core::ptr::NonNull::new(context.cast::<R>()).unwrap_or_else(|| halt_forever());
    // SAFETY: [DIVERGENT] reached only through `dw_x86_64_first_run_thread_entry` on a fresh
    // Thread's stack, so no frame that resumes holds a reference to this CPU's carrier.
    R::enter_scheduled_fresh_thread(unsafe { DivergentCarrier::published(carrier) })
}

#[allow(
    unsafe_code,
    reason = "the AP scheduler entry reborrows only its uniquely published CPU-local carrier"
)]
unsafe fn native_runtime_idle_scheduler<R: crate::syscall::native::NativeSyscallFrameRuntime>(
    context: *mut (),
) -> ! {
    let carrier = core::ptr::NonNull::new(context.cast::<R>()).unwrap_or_else(|| halt_forever());
    // SAFETY: [DIVERGENT] reached only through `enter_bound_idle_scheduler`, whose callers are
    // divergent entries holding the carrier only as a local, so no frame that resumes holds a
    // reference to it.
    R::enter_idle_scheduler(unsafe { DivergentCarrier::published(carrier) })
}

#[allow(
    unsafe_code,
    reason = "the assembly handoff has abandoned the deferred Thread stack before the per-CPU staged terminal action mutates its uniquely bound carrier"
)]
unsafe extern "sysv64" fn native_runtime_terminal_reaper<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
) -> ! {
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
    let Some(action) = take_terminal_action() else {
        halt_forever();
    };
    let carrier = core::ptr::NonNull::new(context.cast::<R>()).unwrap_or_else(|| halt_forever());
    // SAFETY: [DIVERGENT] `context` is this CPU's binding, passed through the reaper handoff, which
    // abandoned the deferred Thread stack and every reborrow on it.
    let mut carrier = unsafe { DivergentCarrier::published(carrier) };
    let ended = match action {
        TerminalAction::CompleteCurrent => crate::syscall::native::ExceptionTermination::Terminated,
        TerminalAction::InvalidReturn(error) => carrier.get().invalid_return(error),
        TerminalAction::UserException(record) => carrier.get().user_exception(record),
        TerminalAction::UserResourceFault(record) => carrier.get().user_resource_fault(record),
    };
    match ended {
        crate::syscall::native::ExceptionTermination::Terminated => R::terminate_current(carrier),
        // Another termination's Stop came first: the exception's own
        // termination was dropped and the Thread ends at the rendezvous
        // reaper (DW2 §10.16 revision 2 item 4).
        crate::syscall::native::ExceptionTermination::Stopped => {
            R::service_current_rendezvous(carrier)
        }
    }
}

#[allow(
    unsafe_code,
    reason = "the audited assembly boundary clears IF, switches to the guarded linker-owned reaper stack, and never returns to the deferred Thread stack"
)]
fn handoff_to_terminal_reaper<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
) -> ! {
    unsafe extern "sysv64" {
        fn dw_x86_64_terminal_reaper_handoff(
            context: *mut (),
            callback: unsafe extern "sysv64" fn(*mut ()) -> !,
        ) -> !;
    }
    let Some(state) = current_entry_state() else {
        halt_forever();
    };
    if state.reserved[ENTRY_STATE_TERMINAL_REAPER_INDEX] == 0
        || usize::try_from(state.reserved[ENTRY_STATE_CPU_INDEX])
            .ok()
            .and_then(|index| ENTRY_STATE.get(index))
            .is_none()
    {
        halt_forever();
    }
    // SAFETY: the reaper stack top was checked non-zero above; the assembly (`syscall_entry.S`)
    // clears IF, switches to it and calls the callback, which matches `R`. Callers staged the
    // action first.
    unsafe { dw_x86_64_terminal_reaper_handoff(context, native_runtime_terminal_reaper::<R>) }
}

#[allow(
    unsafe_code,
    reason = "the current CPU's unique carrier is reborrowed only in bounded regions that do not span a kernel-context switch"
)]
unsafe fn native_runtime_trampoline<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    mut context: *mut (),
    frame: &mut RawSyscallFrame,
) {
    if !crate::time::timer_service_is_healthy()
        || !crate::arch::x86_64::idle::live_idle_wake_is_healthy()
    {
        halt_forever();
    }
    end_teardown_allowance_here();
    syscall_source_here(frame);
    // The syscall gate entered with IF clear. A remote Stop may therefore be
    // published in the stationary mailbox while its e1 delivery is still
    // pending in the local APIC. Poll the authoritative mailbox before any
    // usercopy or syscall authority can observe terminal task state.
    let safe_point = match poll_entry_safe_point() {
        Ok(clear) => clear,
        Err(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(context);
        }
    };
    let usercopy_window =
        NativeUsercopyWindow::enter_current(safe_point).unwrap_or_else(|_| halt_forever());
    let control = {
        // SAFETY: [CARRIER] first scoped reborrow in this trampoline; the SYSCALL entry left no
        // other Rust frame on this CPU holding one.
        let runtime = unsafe { &mut *context.cast::<R>() };
        crate::syscall::native::dispatch_frame(runtime, frame, current_binding_generation())
    };
    // `dispatch_frame` may authorize a frame, but the raw assembly has not
    // returned to it yet. Dropping this guard makes that authorization
    // revocable by the following e1 safe point.
    drop(usercopy_window);
    let mut control = settle_dispatched_control::<R>(context, frame, control);
    // DW2 §10.8: a call in steps whose quantum expired parked its state.
    // Give the CPU away as the return path does, then continue the call,
    // possibly on another CPU, after a fresh entry safe point.
    while control == crate::syscall::native::SyscallControl::YieldCurrent {
        yield_parked_call::<R>(&mut context, frame);
        let safe_point = match poll_entry_safe_point() {
            Ok(clear) => clear,
            Err(request) => {
                stage_rendezvous_action(RendezvousAction(request))
                    .unwrap_or_else(|_| halt_forever());
                handoff_to_rendezvous_reaper(context);
            }
        };
        let usercopy_window =
            NativeUsercopyWindow::enter_current(safe_point).unwrap_or_else(|_| halt_forever());
        let continued = {
            // SAFETY: [CARRIER] scoped reborrow, re-read after any switch; the previous one has
            // ended.
            let runtime = unsafe { &mut *context.cast::<R>() };
            crate::syscall::native::continue_frame(runtime, frame, current_binding_generation())
        };
        drop(usercopy_window);
        control = settle_dispatched_control::<R>(context, frame, continued);
    }
    match control {
        crate::syscall::native::SyscallControl::ReturnToCaller => {}
        crate::syscall::native::SyscallControl::TerminateCurrent => {
            stage_terminal_action(TerminalAction::CompleteCurrent)
                .unwrap_or_else(|_| halt_forever());
            handoff_to_terminal_reaper::<R>(context)
        }
        crate::syscall::native::SyscallControl::SuspendCurrent => {
            let plan = {
                // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
                let runtime = unsafe { &mut *context.cast::<R>() };
                // SAFETY: the syscall assembly transferred this exact current
                // Thread frame to its bound kernel stack before entering the
                // trampoline; the runtime implementation is required to pass
                // only the fixed architecture-owned first-run entry.
                unsafe { runtime.prepare_suspend(frame) }
            };
            match plan {
                crate::syscall::native::NativeSuspendPlan::Switch(plan) => {
                    switch_kernel_context(plan);
                }
                // DW2 §10.16 revision 2 item 2: a Stop came before the
                // suspension; its precommit retires the pending control.
                crate::syscall::native::NativeSuspendPlan::ServiceRendezvous => {
                    service_published_stop(context)
                }
                crate::syscall::native::NativeSuspendPlan::IdleCurrent => {
                    loop {
                        // Idling on this blocked Thread's root.
                        drain_source_here(crate::arch::x86_64::step_report::DrainSource::Idle);
                        let idle = crate::arch::x86_64::idle::prepare_current_idle()
                            .unwrap_or_else(|_| halt_forever());
                        let poll = {
                            // SAFETY: [CARRIER] scoped reborrow inside the idle loop; no other
                            // reborrow is live.
                            let runtime = unsafe { &mut *context.cast::<R>() };
                            // SAFETY: this loop has not left the suspended current
                            // continuation; IRQ polling may change logical state but
                            // not the physically active kernel-stack carrier.
                            unsafe { runtime.poll_idle_suspend(frame) }
                        };
                        match poll {
                            crate::syscall::native::NativeIdleSuspendPoll::Continue => {
                                let work_remains = {
                                    // SAFETY: [CARRIER] scoped reborrow; no other reborrow is live.
                                    let runtime = unsafe { &mut *context.cast::<R>() };
                                    runtime.idle_work_remains()
                                };
                                if work_remains {
                                    // Owed teardown (DW2 §10.10 item 5): no halt.
                                    // Take any pending interrupt, then poll again.
                                    crate::arch::x86_64::idle::cancel_current_idle(idle)
                                        .unwrap_or_else(|_| halt_forever());
                                    interrupt_window();
                                    match crate::time::service_current_rendezvous_latch()
                                        .unwrap_or_else(|_| halt_forever())
                                    {
                                        crate::arch::x86_64::rendezvous::MailboxNotification::None
                                        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
                                        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {
                                            continue;
                                        }
                                        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
                                            stage_rendezvous_action(RendezvousAction(request))
                                                .unwrap_or_else(|_| halt_forever());
                                            handoff_to_rendezvous_reaper(context);
                                        }
                                    }
                                }
                                // SYSCALL FMASK keeps IF clear from the final
                                // scheduler rescan through this commit. The only
                                // re-enable is the atomic sti; hlt sequence below,
                                // so an e1 Wake cannot be consumed and lost in
                                // between publication and the architectural halt.
                                let idle_commit =
                                    crate::arch::x86_64::idle::commit_current_idle(idle);
                                let halt = match idle_commit {
                                    Ok(halt) => halt,
                                    Err(failure)
                                        if failure.error()
                                            == crate::arch::x86_64::idle::IdleWakeError::RescanRequired =>
                                    {
                                        // A rendezvous IRQ completed EOI before this
                                        // carrier reached `sti; hlt`. Consume its
                                        // latch and repeat the scheduler rescan; do
                                        // not sleep awaiting a second IPI.
                                        let preparation = failure.into_preparation();
                                        match crate::time::service_current_rendezvous_latch()
                                            .unwrap_or_else(|_| halt_forever())
                                        {
                                            crate::arch::x86_64::rendezvous::MailboxNotification::None
                                            | crate::arch::x86_64::rendezvous::MailboxNotification::Wake => {
                                                crate::arch::x86_64::idle::cancel_current_idle(
                                                    preparation,
                                                )
                                                .unwrap_or_else(|_| halt_forever());
                                                continue;
                                            }
                                            crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
                                                crate::arch::x86_64::idle::cancel_current_idle(
                                                    preparation,
                                                )
                                                .unwrap_or_else(|_| halt_forever());
                                                stage_rendezvous_action(RendezvousAction(request))
                                                    .unwrap_or_else(|_| halt_forever());
                                                handoff_to_rendezvous_reaper(context);
                                            }
                                            crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {
                                                crate::arch::x86_64::idle::cancel_current_idle(
                                                    preparation,
                                                )
                                                .unwrap_or_else(|_| halt_forever());
                                                continue;
                                            }
                                        }
                                    }
                                    Err(_) => halt_forever(),
                                };
                                let idle_accounting = {
                                    let started_at_ns = crate::time::monotonic_now()
                                        .unwrap_or_else(|_| halt_forever());
                                    // SAFETY: [CARRIER] scoped reborrow; no other reborrow is live.
                                    let runtime = unsafe { &mut *context.cast::<R>() };
                                    runtime
                                        .publish_scheduler_idle(started_at_ns)
                                        .unwrap_or_else(|_| halt_forever())
                                };
                                wait_for_suspend_interrupt();
                                // `hlt` returned with interrupts masked again.
                                // First complete the exact idle generation, then
                                // Acquire-consume its post-EOI latch before any
                                // scheduler poll or user-return work.
                                crate::arch::x86_64::idle::finish_current_idle(halt)
                                    .unwrap_or_else(|_| halt_forever());
                                let finished_at_ns =
                                    crate::time::monotonic_now().unwrap_or_else(|_| halt_forever());
                                {
                                    // SAFETY: [CARRIER] scoped reborrow; no other reborrow is live.
                                    let runtime = unsafe { &mut *context.cast::<R>() };
                                    runtime
                                        .finish_scheduler_idle(idle_accounting, finished_at_ns)
                                        .unwrap_or_else(|_| halt_forever());
                                }
                                match crate::time::service_current_rendezvous_latch()
                                    .unwrap_or_else(|_| halt_forever())
                                {
                                crate::arch::x86_64::rendezvous::MailboxNotification::None
                                | crate::arch::x86_64::rendezvous::MailboxNotification::Wake => {}
                                crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
                                    stage_rendezvous_action(RendezvousAction(request))
                                        .unwrap_or_else(|_| halt_forever());
                                    handoff_to_rendezvous_reaper(context);
                                }
                                crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {}
                                }
                            }
                            crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent => {
                                crate::arch::x86_64::idle::cancel_current_idle(idle)
                                    .unwrap_or_else(|_| halt_forever());
                                break;
                            }
                            crate::syscall::native::NativeIdleSuspendPoll::Switch(plan) => {
                                crate::arch::x86_64::idle::cancel_current_idle(idle)
                                    .unwrap_or_else(|_| halt_forever());
                                switch_kernel_context(plan);
                                break;
                            }
                            // DW2 §10.16 revision 2 item 2: the poll's hold
                            // found a Stop; its precommit retires the idle
                            // suspension.
                            crate::syscall::native::NativeIdleSuspendPoll::ServiceRendezvous => {
                                crate::arch::x86_64::idle::cancel_current_idle(idle)
                                    .unwrap_or_else(|_| halt_forever());
                                service_published_stop(context)
                            }
                        }
                    }
                }
            }
            // `switch_kernel_context` returns on the destination CPU. The
            // outgoing stack frame still contains its source facade pointer;
            // reacquire the destination's one-shot published carrier before
            // any scheduler, terminal, mapping, or user-return operation.
            syscall_source_here(frame);
            context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
            let result = {
                // SAFETY: [CARRIER] `context` was just re-read from the destination CPU's binding
                // after the switch.
                let runtime = unsafe { &mut *context.cast::<R>() };
                match runtime.resume_suspended(frame) {
                    crate::syscall::native::NativeResumeOutcome::Resumed => {
                        let generation = current_binding_generation();
                        if let Err(error) = frame.rebind_after_kernel_resume(generation) {
                            invalid_bound_return::<R>(context, error);
                        }
                        runtime.authorize_return(frame, generation)
                    }
                    crate::syscall::native::NativeResumeOutcome::ServiceRendezvous => {
                        match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
                            crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
                                stage_rendezvous_action(RendezvousAction(request))
                                    .unwrap_or_else(|_| halt_forever());
                                handoff_to_rendezvous_reaper(context);
                            }
                            crate::arch::x86_64::rendezvous::MailboxNotification::None
                            | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
                            | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {
                                halt_forever()
                            }
                        }
                    }
                    crate::syscall::native::NativeResumeOutcome::TerminateCurrent => {
                        stage_terminal_action(TerminalAction::CompleteCurrent)
                            .unwrap_or_else(|_| halt_forever());
                        handoff_to_terminal_reaper::<R>(context)
                    }
                }
            };
            if let Err(error) = result {
                invalid_bound_return::<R>(context, error);
            }
        }
        crate::syscall::native::SyscallControl::CompleteRemoteStop => halt_forever(),
        crate::syscall::native::SyscallControl::ServiceRendezvous => halt_forever(),
        crate::syscall::native::SyscallControl::YieldCurrent => halt_forever(),
    }
    service_syscall_return_preemption::<R>(&mut context, frame);
    drain_source_here(crate::arch::x86_64::step_report::DrainSource::Other);
}

/// The checks after a dispatched or continued call, before its control is
/// acted on: the authoritative mailbox and rendezvous latch are polled for a
/// Stop published while the call held the runtime, a Stop-serviced call goes
/// to the rendezvous reaper, and a termination that published remote Stops
/// completes them.
#[allow(
    unsafe_code,
    reason = "the current CPU's unique carrier is reborrowed only in a bounded region that does not span a kernel-context switch"
)]
fn settle_dispatched_control<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: *mut (),
    frame: &mut RawSyscallFrame,
    control: crate::syscall::native::SyscallControl,
) -> crate::syscall::native::SyscallControl {
    // Recheck the authoritative mailbox after the guarded syscall/return
    // transaction. The initiator may have published terminal state and Stop
    // while this CPU was waiting to reacquire the shared runtime authority for
    // return authorization, before e1 could run with IF clear.
    match crate::arch::x86_64::idle::take_current_notification_at_safe_point() {
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake
        | crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {}
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(context);
        }
    }
    match crate::time::service_current_rendezvous_latch().unwrap_or_else(|_| halt_forever()) {
        crate::arch::x86_64::rendezvous::MailboxNotification::None
        | crate::arch::x86_64::rendezvous::MailboxNotification::Wake => {}
        crate::arch::x86_64::rendezvous::MailboxNotification::Stop(request) => {
            stage_rendezvous_action(RendezvousAction(request)).unwrap_or_else(|_| halt_forever());
            handoff_to_rendezvous_reaper(context);
        }
        crate::arch::x86_64::rendezvous::MailboxNotification::HoldSafe(_) => {}
    }
    let control = if control == crate::syscall::native::SyscallControl::CompleteRemoteStop {
        // SAFETY: [CARRIER] scoped reborrow; the trampoline holds no other one.
        let runtime = unsafe { &mut *context.cast::<R>() };
        runtime.complete_remote_stop(frame, current_binding_generation())
    } else {
        control
    };
    // A Stop-serviced call, or a completed termination whose return was
    // refused and whose exception then found a Stop (DW2 §10.16 revision 2
    // item 4).
    if control == crate::syscall::native::SyscallControl::ServiceRendezvous {
        service_published_stop(context);
    }
    control
}

/// Gives the CPU to the next runnable Thread for a call parked between
/// steps (DW2 §10.8 item 4), as the syscall return path does, but with no
/// return authorized: when this Thread runs again, possibly on another CPU,
/// its arrival is acknowledged and its frame rebound there, and a fresh
/// quantum is armed. A Stop at any of these safe points goes to the
/// rendezvous reaper, leaving the call parked for termination to settle.
#[allow(
    unsafe_code,
    reason = "the parked call's raw syscall frame stays on its Thread-owned stack while a lifetime-branded preemption plan is consumed"
)]
fn yield_parked_call<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: &mut *mut (),
    frame: &mut RawSyscallFrame,
) {
    poll_timer_return_stop(*context);
    crate::time::service_current_scheduler_quantum_deadline().unwrap_or_else(|_| halt_forever());
    let has_request = {
        // SAFETY: [CARRIER] scoped reborrow; the trampoline holds no other one.
        let runtime = unsafe { &mut *(*context).cast::<R>() };
        runtime.has_reschedule_request()
    };
    if has_request {
        let plan = {
            // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
            let runtime = unsafe { &mut *(*context).cast::<R>() };
            // SAFETY: this is the syscall safe-boundary trampoline on the current Thread's
            // bound kernel stack, which is the trait method's `# Safety`; the plan is consumed
            // immediately below.
            unsafe { runtime.prepare_preemption() }
        };
        if let crate::syscall::native::NativePreemptionPlan::Switch(plan) = plan {
            switch_kernel_context(plan);
            syscall_source_here(frame);
            *context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
            // SAFETY: [CARRIER] `*context` was just re-read from the destination CPU's binding
            // after the switch.
            let runtime = unsafe { &mut *(*context).cast::<R>() };
            if let Err(error) = runtime.resume_yielded_call(frame) {
                invalid_bound_return::<R>(*context, error);
            }
        }
    }
    poll_timer_return_stop(*context);
    // The call's next safe point sees an expiry during the arm.
    let _expired_during_arm = arm_current_normal_quantum();
    poll_timer_return_stop(*context);
}

#[allow(
    unsafe_code,
    reason = "the authorized raw syscall frame remains on its Thread-owned stack while an exact lifetime-branded preemption plan is consumed"
)]
fn service_syscall_return_preemption<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    context: &mut *mut (),
    frame: &mut RawSyscallFrame,
) {
    loop {
        poll_timer_return_stop(*context);
        crate::time::service_current_scheduler_quantum_deadline()
            .unwrap_or_else(|_| halt_forever());
        let has_request = {
            // SAFETY: [CARRIER] scoped reborrow; the trampoline holds no other one.
            let runtime = unsafe { &mut *(*context).cast::<R>() };
            runtime.has_reschedule_request()
        };
        if has_request {
            let plan = {
                // SAFETY: [CARRIER] scoped reborrow; the previous one has ended.
                let runtime = unsafe { &mut *(*context).cast::<R>() };
                // SAFETY: this is the syscall safe-boundary trampoline on the current Thread's
                // bound kernel stack, which is the trait method's `# Safety`; the plan is consumed
                // immediately below.
                unsafe { runtime.prepare_preemption() }
            };
            if let crate::syscall::native::NativePreemptionPlan::Switch(plan) = plan {
                frame.revoke_authorized_return();
                switch_kernel_context(plan);
                syscall_source_here(frame);
                *context = current_runtime_context::<R>().unwrap_or_else(|| halt_forever());
                // SAFETY: [CARRIER] `*context` was just re-read from the destination CPU's binding
                // after the switch.
                let runtime = unsafe { &mut *(*context).cast::<R>() };
                if let Err(error) = runtime.resume_syscall_preemption(frame) {
                    invalid_bound_return::<R>(*context, error);
                }
            }
        }
        poll_timer_return_stop(*context);
        let expired_during_arm = arm_current_normal_quantum();
        poll_timer_return_stop(*context);
        if !expired_during_arm {
            break;
        }
    }
}

#[allow(
    unsafe_code,
    reason = "the lifetime-branded switch plan keeps execution-owner save storage stationary through immediate authenticated switch consumption"
)]
fn switch_kernel_context(plan: crate::arch::x86_64::context::KernelSwitchPlan<'_>) {
    // SAFETY: [ENTRY-REF] callers (syscall trampoline, timer gate) run with IF clear and hold no
    // record reference; the stack bound is the one `execute_kernel_switch` below switches to.
    unsafe { bind_current_thread_stack(plan.next_stack()) }.unwrap_or_else(|_| halt_forever());
    if !live_user_fp_is_enforced() {
        halt_forever();
    }
    // The outgoing Thread's user FP state, FS base and DS/ES/FS/GS selectors are still in this
    // CPU's registers (the kernel is soft-float and never writes FS or the selectors). They live
    // in this frame while the Thread is suspended and come back when the frame resumes, on
    // whichever CPU that is.
    let mut saved = SavedUserState::for_save();
    // SAFETY: CPL0 on a CPU whose boundary installed the user FP policy (checked above);
    // `saved.fp` is zeroed.
    unsafe { crate::arch::x86_64::user_state::dw_x86_64_user_state_save(&mut saved) };
    // SAFETY: the plan came from a runtime `prepare_*` method whose `# Safety` the caller met, and
    // is consumed immediately; the assembly also rejects a save frame outside `current_stack` with
    // `ud2`.
    unsafe { crate::arch::x86_64::context::execute_kernel_switch(plan) };
    if !live_user_fp_is_enforced() {
        halt_forever();
    }
    // SAFETY: every CPU installed the same policy (`agree_on_fp_policy`), IF is clear on this
    // path, and `saved` is this Thread's own state, saved above.
    unsafe { crate::arch::x86_64::user_state::dw_x86_64_user_state_restore(&saved) };
}

/// A timer interrupt of user code on the BSP: one queued teardown step may
/// run before the next (DW2 §10.10 items 2 and 7). Only the BSP's gate
/// drains (its timer service), so an AP's tick grants nothing: an allowance
/// with no drain behind it would be spent by a later, unrelated entry.
fn allow_teardown_step_here() {
    if current_cpu_index() == Some(crate::cpu::CpuIndex::BOOTSTRAP.index()) {
        crate::arch::x86_64::step_report::allow_teardown_step(
            crate::cpu::CpuIndex::BOOTSTRAP.index(),
        );
    }
}

/// A syscall entry on this CPU: it grants no teardown step (DW2 §10.10
/// item 2), and ends any allowance an earlier entry left unspent, so its own
/// drains cannot step on that entry's behalf (step-5 review D-1).
fn end_teardown_allowance_here() {
    if let Some(cpu) = current_cpu_index() {
        crate::arch::x86_64::step_report::take_teardown_step(cpu);
    }
}

/// This CPU's drains are `source`'s from here, for the step report's count
/// of finalize steps by what drained (DW2 §10.19 revision 2 item 3). Set
/// at each entry and wherever a switched-out Thread resumes, so a resumed
/// path counts as its own entry.
fn drain_source_here(source: crate::arch::x86_64::step_report::DrainSource) {
    if let Some(cpu) = current_cpu_index() {
        crate::arch::x86_64::step_report::set_drain_source(cpu, source);
    }
}

/// This CPU drains as a syscall, in `frame`'s syscall: the step report's
/// `t-longest` line names it (DW2 §16.6). A number that is no `u32` is
/// named 0, as outside a syscall.
fn syscall_source_here(frame: &RawSyscallFrame) {
    if let Some(cpu) = current_cpu_index() {
        let number = frame.request().map_or(0, |(id, _)| id.0);
        crate::arch::x86_64::step_report::set_syscall_source(cpu, number);
    }
}

#[allow(
    unsafe_code,
    reason = "STI;NOP;CLI opens exactly one interrupt window in the IF-clear syscall runtime"
)]
fn interrupt_window() {
    // SAFETY: [ASM] CPL0 with IF clear. STI's shadow covers the NOP, so a pending interrupt is
    // taken after it and before CLI restores IF clear. Handlers write memory read after the
    // window, so the block omits `nomem`, as in `wait_for_suspend_interrupt`.
    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack)) };
}

#[allow(
    unsafe_code,
    reason = "STI immediately followed by HLT is the race-free x86 idle sequence; CLI restores the IF-clear syscall runtime before polling kernel state"
)]
fn wait_for_suspend_interrupt() {
    // Handlers taken inside the STI window write memory the caller reads after it (wake latches,
    // mailboxes, timer state), so this block deliberately omits `nomem`: the compiler must treat
    // it as reading and writing memory, and may neither cache such a load across the halt nor sink
    // an earlier store below it. Linux's `safe_halt` carries a "memory" clobber for the same reason.
    // SAFETY: [ASM] CPL0 with IF clear (the syscall runtime's state), so STI's one-instruction
    // shadow makes STI;HLT race-free and CLI restores IF clear before kernel state is read.
    // `nostack` holds: the block pushes nothing, and a handler taken in the window writes only
    // below RSP.
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack)) };
}

/// Fixed trusted return target used by F7 synthetic first-run kernel frames.
/// The frame contains no erased runtime pointer; this symbol re-reads the
/// current CPU's one-shot immutable carrier binding and dispatches through its
/// monomorphized fresh-thread handler.
#[allow(
    unsafe_code,
    reason = "the one-shot runtime binding authenticates the erased context and fresh-thread function pointer before the divergent launch"
)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "sysv64" fn dw_x86_64_first_run_thread_entry() -> ! {
    validate_live_syscall_boundary().unwrap_or_else(|_| halt_forever());
    if !crate::arch::x86_64::exceptions::user_exception_runtime_is_bound()
        || !live_user_fp_is_enforced()
    {
        halt_forever();
    }
    let Some(binding) = runtime_binding() else {
        halt_forever();
    };
    // SAFETY: [CARRIER] this CPU's immutable binding and its matching
    // `native_runtime_fresh_thread::<R>`, checked after the boundary and exception runtime were
    // validated above.
    unsafe { (binding.fresh_thread_handler)(binding.context) }
}

/// Enters the bound cooperative scheduler, abandoning the caller's frame. The
/// caller proves it holds no runtime-authority guard: a carrier with its
/// handle's token, and the two execution roots (AP bring-up and the detached
/// idle entry) with the token they mint at their root frame.
#[allow(
    unsafe_code,
    reason = "the immutable current-CPU binding pairs its carrier with the monomorphized divergent scheduler callback"
)]
pub(crate) fn enter_bound_idle_scheduler(_release: super::CarrierRelease<'_>) -> ! {
    validate_live_syscall_boundary().unwrap_or_else(|_| halt_forever());
    let binding = runtime_binding().unwrap_or_else(|| halt_forever());
    // SAFETY: [CARRIER] this CPU's immutable binding and its matching
    // `native_runtime_idle_scheduler::<R>`.
    unsafe { (binding.idle_scheduler_handler)(binding.context) }
}

#[allow(
    dead_code,
    reason = "multi-thread F7/F12 runtimes use the first-run continuation; the single-thread G3 runtime does not"
)]
pub(crate) fn first_run_thread_entry_rip() -> u64 {
    dw_x86_64_first_run_thread_entry as *const () as usize as u64
}

/// Out of line because `xtask kernel-check` resolves this function's indirect
/// call into the carrier's trampoline by its symbol; inlined into its one
/// caller (as happened once `halt_forever` took a line), the stack bound
/// would lose that edge and the check fails closed.
#[inline(never)]
#[allow(
    dead_code,
    unsafe_code,
    reason = "the private divergent entry retains the CPU-local pinned carrier owner for every dispatch through that slot's context/function pair"
)]
unsafe fn dispatch_bound_runtime(frame: &mut RawSyscallFrame) {
    let Some(binding) = runtime_binding() else {
        halt_forever();
    };
    // SAFETY: [CARRIER] this CPU's immutable binding and its matching trampoline; [FRAME] `frame`
    // is the caller's validated raw frame.
    unsafe { (binding.handler)(binding.context, frame) };
}

#[allow(
    dead_code,
    unsafe_code,
    reason = "F7 first-run entry checks the IF-clear BSP entry-state stack identity established by the context-switch boundary"
)]
fn current_kernel_stack_is(stack: KernelStackBounds) -> bool {
    current_entry_state().is_some_and(|state| state.current_kernel_stack_top == stack.top)
}

/// The proof for a binding a kernel context switch made: the first-run path
/// starts on the stack `switch_kernel_context` bound before the switch, in a
/// frame the proof could not cross. Halts if this CPU does not bind `stack`,
/// exactly as `enter_bound_validated_user` always has.
#[allow(
    unsafe_code,
    reason = "the token is minted only after the entry record was checked to bind the stack"
)]
pub(crate) fn current_bound_kernel_stack(stack: KernelStackBounds) -> super::BoundKernelStack {
    if !current_kernel_stack_is(stack) {
        halt_forever();
    }
    // SAFETY: the check above found this CPU's entry record binding `stack`.
    unsafe { super::BoundKernelStack::assume(stack) }
}

#[allow(
    dead_code,
    unsafe_code,
    reason = "F7 fresh-Thread launch reuses the already-installed exception/syscall runtimes and the stack binding established by the kernel context switch"
)]
pub(crate) unsafe fn enter_bound_validated_user(
    state: &ValidatedUserReturn,
    stack: super::BoundKernelStack,
    _release: super::CarrierRelease<'_>,
) -> ! {
    validate_live_syscall_boundary().unwrap_or_else(|_| halt_forever());
    // The token proves a binding happened; the check proves it is still the current one.
    if runtime_binding().is_none()
        || !crate::arch::x86_64::exceptions::user_exception_runtime_is_bound()
        || !current_kernel_stack_is(stack.stack())
    {
        halt_forever();
    }
    // SAFETY: the boundary, the runtime binding, the exception runtime and the stack binding were
    // all checked above; `state` is a `ValidatedUserReturn`, which `iret_validated_user` reads in
    // full before it writes the bound stack.
    unsafe { iret_validated_user(state) }
}

#[allow(
    unsafe_code,
    reason = "the caller has already validated user state and established the exact current kernel-stack/runtime ownership"
)]
unsafe fn iret_validated_user(state: &ValidatedUserReturn) -> ! {
    unsafe extern "sysv64" {
        fn dw_x86_64_iret_to_user(state: *const super::frame::RawUserReturnContext) -> !;
    }
    // The assembly helper reads the whole context, then pivots from the bootstrap/idle/reaper
    // carrier (or, on the first-run path, from lower on the same stack) to the bound Thread stack
    // top and runs the ordinary pre-IRET gate there.
    // Only a Thread that has never run enters user mode here, so it starts from the initial FP
    // state, FS base 0 and null selectors rather than whatever the previous Thread on this CPU
    // left.
    if !live_user_fp_is_enforced() {
        halt_forever();
    }
    // SAFETY: CPL0 on a CPU whose boundary installed the user FP policy (checked above), in the
    // IF-clear syscall runtime (it enables interrupts only inside `wait_for_suspend_interrupt`).
    unsafe { crate::arch::x86_64::user_state::load_initial_user_state() };
    // SAFETY: `state` is a `ValidatedUserReturn`, and the caller established the stack binding and
    // runtime ownership. The helper finishes every read of `*state` before its pivot and its first
    // stack write, so the frames it builds cannot clobber the context wherever it lives.
    unsafe { dw_x86_64_iret_to_user(state.raw()) }
}

/// Enters CPL3 on a carrier its caller already published with
/// `bind_running_native_runtime_carrier_for_slot`, through the same pointer,
/// so no reference is retagged over the published address (F1).
///
/// # Safety
///
/// `stack` is the exact live E3 kernel-stack carrier of the selected Thread,
/// and `runtime` is the pointer this CPU's carrier was published with, under
/// `bind_native_runtime_carrier_for_slot`'s `# Safety`.
#[allow(
    unsafe_code,
    reason = "the divergent entry keeps the published carrier pointer and transfers through audited IRETQ assembly"
)]
pub(crate) unsafe fn enter_published_native_syscall_runtime<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
>(
    runtime: core::ptr::NonNull<R>,
    state: &ValidatedUserReturn,
    stack: KernelStackBounds,
    exception_binding: &crate::arch::x86_64::exceptions::UserExceptionBinding,
) -> ! {
    let entry = NativeSyscallRuntimeEntry { runtime };
    // SAFETY: forwarded from this function's `# Safety`; `enter` checks the pointer against the
    // published binding and halts on a mismatch.
    unsafe { entry.enter(state, stack, exception_binding) }
}

impl<
    R: crate::syscall::native::NativeSyscallFrameRuntime
        + crate::syscall::native::NativeRendezvousRuntime,
> NativeSyscallRuntimeEntry<R>
{
    #[allow(
        unsafe_code,
        reason = "the private divergent entry owns one CPU's pinned carrier borrow for every path after unique per-CPU raw-pointer publication"
    )]
    unsafe fn enter(
        self,
        state: &ValidatedUserReturn,
        stack: KernelStackBounds,
        exception_binding: &crate::arch::x86_64::exceptions::UserExceptionBinding,
    ) -> ! {
        validate_live_syscall_boundary().unwrap_or_else(|_| halt_forever());
        if !crate::arch::x86_64::exceptions::user_exception_binding_is_current(exception_binding) {
            halt_forever();
        }
        // SAFETY: [ENTRY-REF] no record reference is live here; `stack` is the selected Thread's
        // live stack per this function's caller contract.
        unsafe { bind_current_thread_stack(stack) }.unwrap_or_else(|_| halt_forever());
        // The entry's pointer is compared with the published binding: no reference is created
        // over the carrier here.
        let context = self.runtime.as_ptr();
        let cpu_index = current_cpu_index_for_diagnostics().unwrap_or_else(|| halt_forever());
        let binding = RUNTIME
            .get(cpu_index)
            .filter(|_| {
                RUNTIME_STATE[cpu_index].load(Ordering::Acquire) == RUNTIME_BOUND
                    && RUNTIME_CARRIER_LIFECYCLES.lifecycle(cpu_index)
                        == Some(RuntimeCarrierLifecycle::Executing)
            })
            // SAFETY: [PER-CPU-SLOT] the filter observed BOUND with Acquire, so the one-shot
            // binding is initialized and immutable; it is `Copy`.
            .map(|storage| unsafe { (*storage.0.get()).assume_init() })
            .unwrap_or_else(|| halt_forever());
        if binding.context != context.cast::<()>()
            || binding.handler as usize != native_runtime_trampoline::<R> as *const () as usize
            || binding.idle_scheduler_handler as usize
                != native_runtime_idle_scheduler::<R> as *const () as usize
        {
            halt_forever();
        }
        // SAFETY: the boundary was validated, `stack` was bound above per the caller's contract,
        // and `state` is a `ValidatedUserReturn`; the primordial caller keeps it on the boot stack,
        // off the bound stack.
        unsafe { iret_validated_user(state) }
    }
}

#[allow(
    unsafe_code,
    reason = "fixed assembly symbol consumes only an assembly-built aligned raw syscall frame"
)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "sysv64" fn dw_x86_64_syscall_dispatch(frame: *mut RawSyscallFrame) {
    if frame.is_null() || (frame as usize) & 0xf != 0 {
        halt_forever();
    }
    // SAFETY: [FRAME] checked non-null and 16-byte aligned above; the entry assembly passes its own
    // frame and keeps no other reference to it.
    let frame = unsafe { &mut *frame };
    if !frame.validates_entry()
        || frame.binding_generation() != current_binding_generation()
        || !live_user_fp_is_enforced()
    {
        halt_forever();
    }
    // SAFETY: the frame's entry signature and binding generation were validated above;
    // `dispatch_bound_runtime` halts if this CPU has no binding.
    unsafe { dispatch_bound_runtime(frame) };
    if !live_user_fp_is_enforced() {
        halt_forever();
    }
    // A returning runtime handler must have authorized this exact frame after
    // current-Process mapping validation. Assembly fails stopped otherwise.
}

/// Writes `halt line=<line>`, the caller's line in this file, as one error
/// record, then stops this CPU with interrupts disabled. `#[track_caller]`
/// names the call site, including one inside a closure such as
/// `unwrap_or_else(|| halt_forever())`, so no call site passes anything.
#[track_caller]
fn halt_forever() -> ! {
    halt_at_line(core::panic::Location::caller().line())
}

/// [`halt_forever`]'s body, out of line so each call site stays one call
/// with its line number. The record waits for another CPU's record only up
/// to the output gate's bound, so it cannot keep the CPU from halting.
#[cold]
#[inline(never)]
#[allow(
    unsafe_code,
    reason = "invalid E4 entry state is terminal with interrupts disabled"
)]
fn halt_at_line(line: u32) -> ! {
    {
        let message = crate::debug::HaltLineMessage::new(line);
        let _ = crate::debug::emit_early_record(
            crate::debug::DiagnosticLevel::Error,
            "syscall",
            message.as_str(),
        );
    }
    loop {
        // SAFETY: [ASM] CLI then HLT, with nothing after it; neither touches memory or the stack.
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}
