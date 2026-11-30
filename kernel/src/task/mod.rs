//! Fixed-capacity DW0-E task payload and lifetime authority.
//!
//! `ObjectRegistry` remains the sole strong-liveness authority. This module
//! owns TaskGroup/Process/Thread payload state and consumes typed parent pins;
//! it never maintains an independent reference count.

use deepwyrm_abi::{
    DW_OBJECT_TYPE_PROCESS, DW_OBJECT_TYPE_TASK_GROUP, DW_OBJECT_TYPE_THREAD,
    DW_TASK_STATE_CREATED, DW_TASK_STATE_EXITED, DW_TASK_STATE_RUNNING,
    DW_TASK_TERMINATION_INFO_V1_SIZE, DW_TERMINATION_AUTHORIZED, DW_TERMINATION_NORMAL_EXIT,
    DwExceptionType, DwTaskState, DwTaskTerminationInfoV1, DwTerminationReason,
};

use crate::handle::{DrainResult, HandleTable};
use crate::object::{
    CreationRef, FinalRelease, HandleRef, InternalRef, ObjectId, ObjectRegistry,
    ObjectRegistryError,
};

mod authority;
mod blocked_operation;
mod execution;
#[cfg_attr(
    not(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")),
    allow(dead_code, reason = "only the live fault gate records a pool refusal")
)]
pub(crate) mod pressure;
pub(crate) mod quota;
mod scheduler;
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
mod terminal_handoff;
#[allow(
    unused_imports,
    reason = "Daybreak DB-04 blocked-operation ownership is consumed by F4/F7/F9 before live blocking publication"
)]
pub(crate) use blocked_operation::{
    BlockedOperation, BlockedOperationError, BlockedOperationRegistry, BlockedOperationWinner,
    BlockedOperationsDrained,
};
#[allow(
    unused_imports,
    reason = "E3 execution state is consumed by E4 architecture entry and later task syscall adapters"
)]
pub(crate) use execution::{
    DeferredCurrentExecutionResources, ExecutionDomain, ExecutionResourceError,
    ExecutionSwitchError, FpSimdPolicy, GeneralPurposeRegisters, PreparedThreadStart,
    RetiredExitPins, RetiredProcessException, SavedThreadContext, StartThreadError, UserTlsPolicy,
};
#[allow(
    unused_imports,
    reason = "E3 scheduler surface is consumed by the execution coordinator added in this phase"
)]
pub(crate) use scheduler::{
    BlockReservation, BlockReservationFailure, BlockToken, BlockWakeKey, CarrierAdmissionError,
    CarrierAdmissionLifecycle, CarrierAdmissionSnapshot, CarrierAdmissionTicket,
    CarrierDeadlineState, CarrierResourceTuple, CarrierRuntimeState, CooperativeScheduler,
    DEFAULT_NORMAL_QUANTUM_NS, IdleScheduleDecision, RunnablePublication, ScheduleDecision,
    SchedulerCounters, SchedulerCpuId, SchedulerError, SchedulerExecutionClaim,
    SchedulerIdleAccountingToken, SchedulerPreemptionDecision, SchedulerPreemptionSnapshot,
    SchedulerQuantumTicket, SchedulerReservation, SchedulerReservationFailure,
    SchedulerThreadState,
};
#[cfg(any(
    test,
    all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64")
))]
pub(crate) use terminal_handoff::{
    ExitedRootTeardown, TerminalHandoffRoute, exited_root_teardown, terminal_handoff_route,
};

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use scheduler::SchedulerMigrationRejectionReason;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn scheduler_requester_cpu() -> SchedulerCpuId {
    crate::arch::x86_64::syscall::current_cpu_index_for_scheduler_request()
        .and_then(SchedulerCpuId::new)
        .unwrap_or_else(|| panic!("scheduler runnable publication has no exact current CPU"))
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn scheduler_requester_cpu() -> SchedulerCpuId {
    SchedulerCpuId::BOOTSTRAP
}

/// The monotonic time at which a Thread blocks, so it keeps its unused
/// quantum (D8). `None` before the live clock exists or when it faults; the
/// block then keeps nothing, as before D8.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn scheduler_block_time_ns() -> Option<u64> {
    crate::time::monotonic_now().ok()
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn scheduler_block_time_ns() -> Option<u64> {
    None
}

/// Notifies an exact continuation owner, or eligible remote idle CPUs for
/// unpinned Runnable work. This is intentionally a no-op in host/model builds;
/// their deterministic idle-wake controller tests drive the protocol directly.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
static PENDING_RUNNABLE_WAKE_MASK: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
static PENDING_GENERIC_RUNNABLE_WAKES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
fn notify_runnable_work(affinity: Option<SchedulerCpuId>) {
    match affinity {
        Some(target) => {
            PENDING_RUNNABLE_WAKE_MASK.fetch_or(
                1_u64 << target.index(),
                core::sync::atomic::Ordering::Release,
            );
        }
        None => {
            let _ = PENDING_GENERIC_RUNNABLE_WAKES.fetch_update(
                core::sync::atomic::Ordering::Release,
                core::sync::atomic::Ordering::Relaxed,
                |pending| Some(pending.saturating_add(1).min(crate::cpu::CPU_CAPACITY)),
            );
        }
    }
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn notify_runnable_work(_affinity: Option<SchedulerCpuId>) {}

/// Performs queued e1 delivery only after the caller has dropped stationary
/// runtime authority. Queue ownership is already committed before staging.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn drain_runnable_work_notifications() {
    let pending = PENDING_RUNNABLE_WAKE_MASK.swap(0, core::sync::atomic::Ordering::AcqRel);
    for cpu_index in 0..crate::cpu::CPU_CAPACITY {
        if pending & (1_u64 << cpu_index) != 0 {
            let cpu = SchedulerCpuId::new(cpu_index).expect("bounded scheduler CPU index");
            crate::arch::x86_64::idle::notify_runnable_work(Some(cpu));
        }
    }
    let generic = PENDING_GENERIC_RUNNABLE_WAKES.swap(0, core::sync::atomic::Ordering::AcqRel);
    for _ in 0..generic {
        crate::arch::x86_64::idle::notify_runnable_work(None);
    }
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub(crate) fn drain_runnable_work_notifications() {}

pub(crate) fn notify_completed_switch_runnable(publication: Option<RunnablePublication>) {
    if let Some(publication) = publication {
        notify_runnable_work(publication.wake_affinity());
        drain_runnable_work_notifications();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TaskExceptionRecord {
    pub(crate) exception_type: DwExceptionType,
    pub(crate) detail: u32,
    pub(crate) fault_address: u64,
    /// `DW_TERMINATION_UNHANDLED_EXCEPTION`, or `DW_TERMINATION_RESOURCE_POLICY`
    /// for a fault on an on-demand page that could not be given a frame
    /// (DW2 M6 §8.2).
    pub(crate) reason: deepwyrm_abi::DwTerminationReason,
}

impl TaskExceptionRecord {
    pub(crate) const fn new(
        exception_type: DwExceptionType,
        detail: u32,
        fault_address: u64,
    ) -> Self {
        Self {
            exception_type,
            detail,
            fault_address,
            reason: deepwyrm_abi::DW_TERMINATION_UNHANDLED_EXCEPTION,
        }
    }

    /// The same fault, ending the process for a resource it could not get.
    pub(crate) const fn resource_policy(self) -> Self {
        Self {
            reason: deepwyrm_abi::DW_TERMINATION_RESOURCE_POLICY,
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TaskError {
    Capacity,
    OperationsInFlight,
    InvalidParent,
    ParentTerminating,
    InvalidTask,
    BadState,
    WrongObjectType,
    Reference,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessGateError {
    Task(TaskError),
    OperationsInFlight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessLifecycleState {
    AcceptingOperations,
    Quiescing,
    Exited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TaskGroupState {
    Active,
    Terminating,
    Terminated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResourceClaimMembershipError {
    AccessDenied,
    BadState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResourceClaimMembershipProof {
    authority_domain: u64,
    process: ProcessKey,
    owner: TaskGroupKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TaskGroupKey(ObjectId);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessKey(ObjectId);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ThreadKey(ObjectId);

impl TaskGroupKey {
    pub(crate) const fn from_object_id(object: ObjectId) -> Self {
        Self(object)
    }

    pub(crate) const fn object_id(self) -> ObjectId {
        self.0
    }
}
impl ProcessKey {
    pub(crate) const fn from_object_id(object: ObjectId) -> Self {
        Self(object)
    }
    pub(crate) const fn object_id(self) -> ObjectId {
        self.0
    }
}
impl ThreadKey {
    pub(crate) const fn from_object_id(object: ObjectId) -> Self {
        Self(object)
    }

    pub(crate) const fn object_id(self) -> ObjectId {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KernelStackId(u64);
impl KernelStackId {
    pub(in crate::task) const fn from_raw(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Identity word for diagnostic reporting only; see
    /// `ObjectId::diagnostic_identity`. Never an authority token.
    pub(crate) const fn diagnostic_identity(self) -> u64 {
        self.0
    }

    pub(in crate::task) const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ThreadContextId(u64);
impl ThreadContextId {
    pub(in crate::task) const fn from_raw(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Identity word for diagnostic reporting only; see
    /// `ObjectId::diagnostic_identity`. Never an authority token.
    pub(crate) const fn diagnostic_identity(self) -> u64 {
        self.0
    }

    pub(in crate::task) const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ThreadStartState {
    entry: u64,
    stack_pointer: u64,
    argument0: u64,
    argument1: u64,
}

impl ThreadStartState {
    pub(crate) const fn from_validated_user_state(
        entry: u64,
        stack_pointer: u64,
        argument0: u64,
        argument1: u64,
    ) -> Self {
        Self {
            entry,
            stack_pointer,
            argument0,
            argument1,
        }
    }

    pub(crate) const fn entry(self) -> u64 {
        self.entry
    }
    pub(crate) const fn stack_pointer(self) -> u64 {
        self.stack_pointer
    }
    pub(crate) const fn argument0(self) -> u64 {
        self.argument0
    }
    pub(crate) const fn argument1(self) -> u64 {
        self.argument1
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ThreadExecutionResources {
    pub(in crate::task) kernel_stack: KernelStackId,
    pub(in crate::task) context: ThreadContextId,
}

impl ThreadExecutionResources {
    pub(crate) const fn kernel_stack(&self) -> KernelStackId {
        self.kernel_stack
    }
    pub(crate) const fn context(&self) -> ThreadContextId {
        self.context
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TerminationRecord {
    reason: DwTerminationReason,
    application_code: u32,
    exception_type: DwExceptionType,
    detail: u32,
    fault_address: u64,
}

impl TerminationRecord {
    const fn normal(code: u32) -> Self {
        Self {
            reason: DW_TERMINATION_NORMAL_EXIT,
            application_code: code,
            exception_type: DwExceptionType(0),
            detail: 0,
            fault_address: 0,
        }
    }

    const fn authorized(detail: u32) -> Self {
        Self {
            reason: DW_TERMINATION_AUTHORIZED,
            application_code: 0,
            exception_type: DwExceptionType(0),
            detail,
            fault_address: 0,
        }
    }

    const fn task_group_teardown() -> Self {
        Self {
            reason: deepwyrm_abi::DW_TERMINATION_TASK_GROUP_TEARDOWN,
            application_code: 0,
            exception_type: DwExceptionType(0),
            detail: 0,
            fault_address: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TaskStateRecord {
    state: DwTaskState,
    termination: Option<TerminationRecord>,
}

impl TaskStateRecord {
    const fn created() -> Self {
        Self {
            state: DW_TASK_STATE_CREATED,
            termination: None,
        }
    }

    fn mark_running(&mut self) -> Result<(), TaskError> {
        if self.state != DW_TASK_STATE_CREATED {
            return Err(TaskError::BadState);
        }
        self.state = DW_TASK_STATE_RUNNING;
        Ok(())
    }

    fn terminate(&mut self, termination: TerminationRecord) -> Result<(), TaskError> {
        if self.state == DW_TASK_STATE_EXITED {
            return Err(TaskError::BadState);
        }
        self.state = DW_TASK_STATE_EXITED;
        self.termination = Some(termination);
        Ok(())
    }

    fn abi(self) -> DwTaskTerminationInfoV1 {
        let termination = self.termination.unwrap_or(TerminationRecord {
            reason: DwTerminationReason(0),
            application_code: 0,
            exception_type: DwExceptionType(0),
            detail: 0,
            fault_address: 0,
        });
        DwTaskTerminationInfoV1 {
            size: DW_TASK_TERMINATION_INFO_V1_SIZE,
            version: 1,
            state: self.state,
            reason: termination.reason,
            application_code: termination.application_code,
            exception_type: termination.exception_type,
            detail: termination.detail,
            reserved0: 0,
            fault_address: termination.fault_address,
            reserved: [0; 3],
        }
    }
}

struct TaskGroupRecord<const GROUPS: usize, const PROCESSES: usize> {
    object: ObjectId,
    parent: Option<InternalRef>,
    state: TaskGroupState,
    child_groups: [Option<ObjectId>; GROUPS],
    processes: [Option<ObjectId>; PROCESSES],
    reserved_processes: [Option<ObjectId>; PROCESSES],
    /// `task_group_limit` limits, indexed by class; see [`quota`].
    limits: [u32; quota::LIMIT_CLASSES],
    /// Pool refusals at this group (DW2 §16.3), written only under T.
    pressure: pressure::Pressure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessHierarchyState {
    Reserved(usize),
    Attached(usize),
}

struct ProcessRecord<const THREADS: usize, const HANDLES: usize> {
    object: ObjectId,
    parent: InternalRef,
    state: TaskStateRecord,
    execution_pin: Option<InternalRef>,
    root_region: Option<ObjectId>,
    root_region_reserved: bool,
    hierarchy: ProcessHierarchyState,
    threads: [Option<ObjectId>; THREADS],
    handles: HandleTable<HANDLES>,
    operations: ProcessOperationState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessOperationState {
    phase: ProcessLifecycleState,
    generation: u64,
    active: u32,
    pending_termination: Option<TerminationRecord>,
}

impl ProcessOperationState {
    const fn accepting() -> Self {
        Self {
            phase: ProcessLifecycleState::AcceptingOperations,
            generation: 1,
            active: 0,
            pending_termination: None,
        }
    }
}

/// Move-only authority for one process operation that may publish shared state.
///
/// The token carries no lock. It keeps the process lifecycle gate open while
/// setup temporarily crosses usercopy, blocking, or callback boundaries.
#[must_use = "process operation leases must be released through TaskAuthority"]
#[derive(Debug)]
pub(crate) struct ProcessOperationLease {
    authority_domain: u64,
    process: ProcessKey,
    generation: u64,
    completed: bool,
}

impl Drop for ProcessOperationLease {
    fn drop(&mut self) {
        assert!(
            self.completed,
            "process operation lease dropped without release"
        );
    }
}

/// Generation-bound evidence that a process gate is closed and has no active
/// operation leases. The proof remains valid after the process reaches EXITED.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessQuiescenceProof {
    authority_domain: u64,
    process: ProcessKey,
    generation: u64,
}

impl ProcessQuiescenceProof {
    /// The Process this proof is for. Only the task authority validates
    /// the proof itself.
    pub(crate) const fn process(&self) -> ProcessKey {
        self.process
    }
}

/// A fully bound CREATED Process whose parent hierarchy slot is reserved but
/// not yet discoverable through normal TaskGroup traversal.
///
/// The token owns the uninstalled Process handle reference. It must be
/// committed only after every surrounding F10 preparation succeeds, or
/// cancelled after any prepared root-region state has been removed.
#[must_use = "prepared Processes must be committed or cancelled exactly once"]
pub(crate) struct PreparedProcess {
    key: ProcessKey,
    handle: Option<HandleRef>,
    completed: bool,
}

/// A CREATED Thread attached only to an unpublished Process.
///
/// G2 keeps this token until every primordial mapping, capability transfer,
/// and execution resource has been prepared. Cancellation removes the Thread
/// payload and returns all object/task capacity before the Process can become
/// discoverable.
#[must_use = "prepared Threads must be committed or cancelled exactly once"]
pub(crate) struct PreparedThread {
    key: ThreadKey,
    handle: Option<HandleRef>,
    completed: bool,
}

impl PreparedThread {
    pub(crate) const fn key(&self) -> ThreadKey {
        self.key
    }

    pub(crate) fn handle(&self) -> &HandleRef {
        self.handle
            .as_ref()
            .expect("prepared Thread retains its unpublished handle")
    }
}

impl Drop for PreparedThread {
    fn drop(&mut self) {
        assert!(
            self.completed,
            "prepared Thread dropped without commit or cancellation"
        );
    }
}

impl PreparedProcess {
    pub(crate) const fn key(&self) -> ProcessKey {
        self.key
    }

    pub(crate) fn handle(&self) -> &HandleRef {
        self.handle
            .as_ref()
            .expect("prepared Process retains its unpublished handle")
    }
}

/// Reserves the one root-AddressRegion attachment of an unpublished Process
/// without borrowing its TaskAuthority across F10 HandleTable preparation.
#[must_use = "prepared root-region attachments must be committed or cancelled exactly once"]
pub(crate) struct PreparedRootRegionAttachment {
    process: ProcessKey,
    completed: bool,
}

impl Drop for PreparedRootRegionAttachment {
    fn drop(&mut self) {
        assert!(
            self.completed,
            "prepared root-region attachment dropped without commit or cancellation"
        );
    }
}

impl Drop for PreparedProcess {
    fn drop(&mut self) {
        assert!(
            self.completed,
            "prepared Process dropped without hierarchy commit or cancellation"
        );
    }
}

struct ThreadRecord {
    object: ObjectId,
    parent: InternalRef,
    state: TaskStateRecord,
    execution_pin: Option<InternalRef>,
    start: Option<ThreadStartState>,
    kernel_stack: Option<KernelStackId>,
    context: Option<ThreadContextId>,
}

#[must_use = "task payload bindings must be sealed by ObjectRegistry before first publication"]
pub(crate) enum TaskPayloadBinding {
    TaskGroup {
        creation: CreationRef,
        key: TaskGroupKey,
    },
    Process {
        creation: CreationRef,
        key: ProcessKey,
    },
    Thread {
        creation: CreationRef,
        key: ThreadKey,
    },
}

impl TaskPayloadBinding {
    pub(crate) const fn task_group_key(&self) -> Option<TaskGroupKey> {
        match self {
            Self::TaskGroup { key, .. } => Some(*key),
            _ => None,
        }
    }
    pub(crate) const fn process_key(&self) -> Option<ProcessKey> {
        match self {
            Self::Process { key, .. } => Some(*key),
            _ => None,
        }
    }
    pub(crate) const fn thread_key(&self) -> Option<ThreadKey> {
        match self {
            Self::Thread { key, .. } => Some(*key),
            _ => None,
        }
    }
    pub(crate) fn into_creation(self) -> CreationRef {
        match self {
            Self::TaskGroup { creation, .. }
            | Self::Process { creation, .. }
            | Self::Thread { creation, .. } => creation,
        }
    }
}

#[must_use = "typed task cleanup must be consumed by ObjectRegistry"]
pub(crate) struct TaskPayloadCleanup {
    final_release: FinalRelease,
}
impl TaskPayloadCleanup {
    pub(crate) fn into_final_release(self) -> FinalRelease {
        self.final_release
    }
}

pub(crate) struct TaskFinalization {
    final_release: FinalRelease,
    parent: Option<InternalRef>,
}

#[must_use = "terminal execution pins must be released only after the task is no longer runnable"]
pub(crate) struct ExitPins<const THREADS: usize> {
    process: Option<InternalRef>,
    threads: [Option<InternalRef>; THREADS],
    resources: [Option<ThreadExecutionResources>; THREADS],
    count: usize,
}

impl<const THREADS: usize> ExitPins<THREADS> {
    fn empty() -> Self {
        Self {
            process: None,
            threads: core::array::from_fn(|_| None),
            resources: core::array::from_fn(|_| None),
            count: 0,
        }
    }
    fn push_thread(&mut self, pin: InternalRef, resources: Option<ThreadExecutionResources>) {
        assert!(self.count < THREADS, "terminal thread pin batch overflow");
        self.threads[self.count] = Some(pin);
        self.resources[self.count] = resources;
        self.count += 1;
    }
    pub(crate) fn thread_keys(&self) -> [Option<ThreadKey>; THREADS] {
        core::array::from_fn(|index| {
            self.threads[index]
                .as_ref()
                .map(|pin| ThreadKey::from_object_id(pin.id()))
        })
    }

    pub(crate) const fn exits_process(&self) -> bool {
        self.process.is_some()
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Option<InternalRef>,
        [Option<InternalRef>; THREADS],
        [Option<ThreadExecutionResources>; THREADS],
    ) {
        (self.process, self.threads, self.resources)
    }
}

pub(crate) struct TaskAuthority<
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
> {
    operation_domain: u64,
    groups: [Option<TaskGroupRecord<GROUPS, PROCESSES>>; GROUPS],
    processes: [Option<ProcessRecord<THREADS, HANDLES>>; PROCESSES],
    threads: [Option<ThreadRecord>; THREADS],
}

#[cfg(deepwyrm_integrated)]
pub(crate) fn complete_task_finalization<const OBJECTS: usize>(
    registry: &mut ObjectRegistry<OBJECTS>,
    finalization: TaskFinalization,
) -> Option<FinalRelease> {
    let TaskFinalization {
        final_release,
        parent,
    } = finalization;
    let parent_final = parent.and_then(|pin| {
        registry.release_internal(pin).unwrap_or_else(|failure| {
            panic!(
                "task parent pin release violated object invariants: {:?}",
                failure.error()
            )
        })
    });
    if let Err(failure) =
        registry.complete_payload_finalization(TaskPayloadCleanup { final_release })
    {
        panic!(
            "generic task finalization became invalid after typed payload cleanup: {:?}",
            failure.error()
        );
    }
    parent_final
}

pub(crate) mod termination;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub(crate) struct TaskFinalizationError {
    error: TaskError,
    final_release: FinalRelease,
}
impl TaskFinalizationError {
    pub(crate) const fn error(&self) -> TaskError {
        self.error
    }
    pub(crate) fn into_final_release(self) -> FinalRelease {
        self.final_release
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TaskCreateError {
    Registry(ObjectRegistryError),
    Task(TaskError),
}

/// The Processes and Threads one TaskGroup teardown made terminal.
///
/// This replaces the `[ProcessExitEffects; PROCESSES]` batch reset card R5C
/// removed. That batch carried every Process's handle finalizers and execution
/// pins by value, so it measured 365,064 bytes at the E8 geometry and was moved
/// through four frames. What a caller actually needs across the prepare/complete
/// boundary is *which* Processes and Threads went terminal: the obligations
/// themselves stay in the task records, and the caller takes them one Process at
/// a time when it retires that Process.
#[must_use = "a gated TaskGroup teardown must be driven to completion or its terminal records keep their execution pins"]
pub(crate) struct GroupTeardown<const PROCESSES: usize, const THREADS: usize> {
    processes: [Option<ProcessKey>; PROCESSES],
    threads: [Option<ThreadKey>; THREADS],
    process_count: usize,
    thread_count: usize,
}

impl<const PROCESSES: usize, const THREADS: usize> GroupTeardown<PROCESSES, THREADS> {
    fn empty() -> Self {
        Self {
            processes: [None; PROCESSES],
            threads: [None; THREADS],
            process_count: 0,
            thread_count: 0,
        }
    }

    fn push_process(&mut self, process: ProcessKey) {
        assert!(
            self.process_count < PROCESSES,
            "TaskGroup teardown Process list overflow"
        );
        self.processes[self.process_count] = Some(process);
        self.process_count += 1;
    }

    fn push_thread(&mut self, thread: ThreadKey) {
        assert!(
            self.thread_count < THREADS,
            "TaskGroup teardown Thread list overflow"
        );
        self.threads[self.thread_count] = Some(thread);
        self.thread_count += 1;
    }

    pub(crate) const fn len(&self) -> usize {
        self.process_count
    }

    pub(crate) const fn process_keys(&self) -> [Option<ProcessKey>; PROCESSES] {
        self.processes
    }

    pub(crate) const fn thread_keys(&self) -> [Option<ThreadKey>; THREADS] {
        self.threads
    }
}
