//! DW0-F3 monotonic clock and finite-deadline foundation.
//!
//! ABI time is absolute nanoseconds. The reference x86_64 backend extends the
//! ACPI PM timer and uses a calibrated Local APIC one-shot only as the wakeup
//! source; timer objects and generic wait registration remain later F phases.

mod arbiter;
mod deadline;
mod init_state;
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use timer::{
    TimerAuthority, TimerCreateError, TimerDeadlineAuthority, TimerDeadlineError, TimerError,
    TimerExpiryToken, TimerKey, TimerPayloadBinding, TimerPayloadCleanup, TimerWaitOutcome,
    complete_timer_finalization,
};

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod live;
mod pm_timer;
mod service;
mod timer;
#[cfg_attr(
    not(all(target_os = "none", target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "the live clock is target-only; host tests cover the model"
    )
)]
mod tsc;

#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use deadline::{
    ApicOneShot, DEADLINE_QUEUE_CAPACITY, DeadlineQueue, DeadlineQueueError, DeadlineRegistration,
    apic_one_shot_for_delta,
};
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use init_state::TimeInitState;
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use pm_timer::{MonotonicSample, PmTimerDescriptor, PmTimerState, PmTimerWidth};

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) use live::{
    DeadlineWakeTarget, LiveTimeError, LiveTimerDeadlineAuthority, TimerExpiryTarget,
    ap_scheduler_timer_is_masked, arm_scheduler_quantum, bind_deadline_wake_target,
    bind_timer_expiry_target, bsp_local_apic_identity, busy_wait_nanoseconds, cancel_deadline,
    cancel_scheduler_quantum, deliver_bsp_owed_work_wake, initialize, initialize_ap_local_apic,
    mark_bsp_owed_event, measured_tsc_hz, monotonic_now, raw_tsc, register_deadline, send_bsp_ipi,
    service_current_rendezvous_latch, service_current_scheduler_quantum_deadline,
    settle_bsp_owed_events, timer_arm_counts, timer_service_is_healthy,
};
#[cfg(all(target_os = "none", target_arch = "x86_64", deepwyrm_dw1e_platform))]
pub(crate) use live::{
    complete_q35_bsp_retirement_check, notify_q35_bsp_retirement_check,
    pending_q35_bsp_retirement_check, publish_q35_bsp_retirement_check, q35_bsp_vector_is_clear,
    q35_current_cpu_is_bsp,
};
