//! DW0-E4 x86_64 privilege transition, SYSCALL, and IRETQ contracts.

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod boundary_tokens;
mod frame;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
mod guard_free;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod live;
mod msr;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
mod runtime_binding;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
mod stationary_runtime;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use stationary_runtime::RuntimePhaseReservation;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use boundary_tokens::{BoundKernelStack, SafePointClear};
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub(crate) use guard_free::{CarrierRelease, GuardFree};

#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "the host library build has no user of UserReturnMappingValidation's path: the kernel target's serve uses it"
    )
)]
pub(crate) use frame::{
    ProcessUserReturnMappingValidation, RawCpl3TimerReturnFrame, RawSyscallFrame, UserReturnError,
    UserReturnMappingValidation, ValidatedUserReturn,
};
#[cfg(test)]
pub(crate) use frame::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use live::{
    SyscallInstallError, bind_current_thread_stack, bind_native_runtime_carrier_for_slot,
    bind_native_runtime_user_exception_handler, bind_running_native_runtime_carrier_for_slot,
    current_binding_generation, current_bound_kernel_stack, current_cpu_index_for_diagnostics,
    current_cpu_index_for_scheduler_request, current_cpu_is_on_terminal_reaper_stack,
    current_native_usercopy_is_quiescent, enter_bound_idle_scheduler, enter_bound_validated_user,
    enter_published_native_syscall_runtime, first_run_thread_entry_rip,
    handoff_current_rendezvous_from_carrier, install_syscall_boundary,
    install_syscall_boundary_for_slot, kernel_alignment_flag_is_clear,
    native_runtime_carrier_lifecycle, prepare_cpu_identity_at_cpu_entry,
    publish_current_quantum_expiry, release_native_runtime_carrier_for_slot,
    supervisor_protections_record, validate_live_syscall_boundary,
};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use runtime_binding::RuntimeCarrierLifecycle;

#[cfg(test)]
#[path = "syscall/tests.rs"]
mod tests;
