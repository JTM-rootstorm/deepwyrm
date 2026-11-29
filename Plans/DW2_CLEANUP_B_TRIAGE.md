# Cleanup B triage: every production-dead item, with its disposition

Read at Deepwyrm `461b028` (main, clean). Input: `.tmp/coord/cl-deadcode.log` (forced `dead_code`/`unused_imports`, production kernel at `5288dba`, 280 places in 68 files). Read-only triage; nothing built, nothing run. Method: each log entry located in the current tree by name; every reference found by a scripted, comment- and string-stripped token search over `kernel/src`, `kernel/tests` (UI fixtures and integration tests) and `tools/xtask`, with each reference marked production or test (test = `tests.rs`, `*_tests.rs`, `tests/` dirs, `kernel/tests/**`, or inside a `#[cfg(test)]`/`#[cfg(all(test, …))]` item); then the code and the tests read by hand.

Classes: **D** delete (with the tests named); **T** move under `cfg(test)` (or repoint the tests at the production entry and then delete); **K** keep, reason given; **P** production uses it (log wrong/stale); **?** undecided, what is needed is said. Imports are classed the same way: D-import (re-export no build uses), T-import (only test code uses the re-export path), K-import (a compile-fail fixture names the path).

**Every log item still exists at `461b028`.** None is gone or renamed; line numbers in the scheduler (−830 lines, DW1-C fixture removed), `task/mod.rs` (−10), `task/execution.rs` (−51) and `runtime_authority.rs` (rewritten as a reader–writer lock) moved. `DeadlineRegistrationFailure::error` (time/live.rs) went in §14.1 part 1, but it was never a log entry; the log's import of `DeadlineRegistrationFailure` remains. **No item is P**: no log item is used by any cfg the production product sets (`deepwyrm_integrated`, `deepwyrm_dw1e_platform`, `deepwyrm_production_product`, target `none`).

Caveat on the five "multiple methods/associated items are never used" warnings (`frame_roles/manager.rs:6`, `task/authority.rs:391`, `task/execution.rs:649`, `task/scheduler.rs:2174`, `termination.rs:235`): rustc did not name the members. The sets below were reconstructed by reference scan (method with no production caller outside other dead items); the worker must confirm each set with the forced lint (`tools/pinned-cargo target rustc … -- --force-warn dead_code --force-warn unused_imports`) before acting. Accessor rows marked "(compiler confirms)" have a common method name whose test call sites could not be tied to the type by text alone.

## 1. Summary

Counts are per item (an item = one fn/method/const/variant/field/type or one imported name), not per log line. Rough, because the five "multiple" sets are reconstructed.

| class | items | |
|---|---|---|
| D | ~150 (of which ~55 imported names) | delete |
| T | ~205 (of which ~20 imported names) | move under `cfg(test)` or repoint tests |
| K | ~10 (all: a compile-fail fixture names the item/path, or the GDB-read static) | keep, reason beside it |
| P | 0 | |
| ? | ~25 (5 decisions, listed in §5) | |

Per file (D / T / K / ?): `syscall/adapters.rs` 13 / 30 / 0 / 1 · `syscall/adapters/address_region.rs` 0 / 4 · `syscall/mod.rs` 20 / 0 · `syscall/f_services.rs` 1 / 3 · `syscall/native.rs` 0 / 2 · `syscall/hold_end.rs` 0 / 1 · `syscall/parked_calls.rs` 0 / 1 · `task/termination.rs` 13 (whole file) · `task/scheduler.rs` 4 / 24 / 1 / 4 · `task/scheduler/carrier_admission.rs` 1 / 1 · `task/execution.rs` 6 / 16 · `task/authority.rs` 4 / 6 · `task/mod.rs` 7 / 1 · `debug/liveness.rs` 1 / 12 / – / 1 · `debug/mod.rs` 1 · `device/interrupt.rs` 1 / 13 · `device/q35_interrupt.rs` freeze (D, decided per §14.1) / 1 / – / 1 · `device/resource.rs` 0 / 2 · `device/pci.rs` 1 / 1 · `device/mod.rs` 7 / 7 · `arch/x86_64/smp.rs` 10 · `arch/x86_64/context.rs` 11 / 1 · `arch/x86_64/rendezvous.rs` 1 / 3 (+1 trait method) · `arch/x86_64/idle.rs` 2 · `arch/x86_64/syscall.rs` 14 / 2 · `arch/x86_64/mm/mod.rs` 6 / 0 / 4 · `arch/x86_64/mm/transition.rs` 5 · `arch/x86_64/mm/transition/private.rs` 2 / 2 · `arch/x86_64/mm/activation.rs` 8 / 2 · `…/activation/address_space.rs` 5 / 10 · `…/retiring_root.rs` 0 / 3 · `…/primordial.rs` 2 (+1 impl) · `…/runtime_authority.rs` 0 / 6 (1 fixture) · `…/user_access.rs` 2 · `arch/x86_64/syscall/stationary_runtime.rs` 1 · `arch/x86_64/acpi.rs` 0 / 3 · `arch/x86_64/acpi/sleep.rs` 1 / 6 · `boot/primordial/construction.rs` 0 / 2 · `…/construction/authority.rs` 0 / 2 · `atomic_wait.rs` 1 · `handle/mod.rs` 7 · `handle/table.rs` 0 / 8 · `memory/address_region.rs` 4 / 8 / 1 · `…/coherency.rs` 1 / 12 · `…/region.rs` 0 / 1 · `…/fault_window.rs` 0 / 3 · `…/object_adapter.rs` 0 / 1 · `memory/object.rs` 4 / 7 / – / 1 · `memory/object/owed.rs` 0 / 2 · `memory/object/release.rs` 0 / 2 · `memory/frame_roles.rs` 4 / 5 / – / 1 · `…/manager.rs` 1 / 6 / – / 3 · `…/chain.rs`, `index.rs`, `slot.rs`, `storage.rs` 0 / 10 · `…/tables.rs` 1 · `memory/growable.rs` 0 / 1 · `memory/physical.rs` + `buddy.rs` 0 / 6 · `memory/boot_map.rs` 0 / 1 (fixture) · `memory/user_range.rs` 6 / 3 · `memory/usercopy.rs` 1 / 2 · `object/mod.rs` 0 / 1 / 2 (fixture) / 1 · `time/mod.rs` 5 · `time/timer.rs` 0 / 1 · `wait/mod.rs` 0 / 7 · `wait/operation.rs` 0 / 1.

Three things the triage turned up beyond the log, each production state never set (the same kind as the q35 freeze):
- **Scheduler preemption depth** (`preemption_disable_depth`): only `preemption_disable_on`/`preemption_enable_on` change it and both are production-dead, but production reads it (`scheduler.rs:2205` in the preempt path, `:2140` in the snapshot). §5 item 3.
- **Q35 interrupt counters** (`Q35InterruptCounters`): incremented on every production interrupt, read only by `counter_snapshot_locked` (tests and the freeze). §5 item 2.
- **Immutable boot modules** (`import_immutable_module`, `ObjectBackingKind::ImmutableModule`, `MemoryObjectKind::ImmutableBootModule`, `FrameRole::ExternalImmutableModule`): the plan says "no production caller" (`Plans/DW2_LARGE_MEMORY_PLAN.md` line 138), yet their match arms are in production code. §5 item 4.

And one cfg arm no build compiles (scope-A kind, missed by A): `primordial.rs:219-220` and `:3144-3145`, `cfg(not(deepwyrm_dw1e_platform))` in a target-only file, where `deepwyrm_dw1e_platform` is set for every target build. D.

## 2. Tables, per file

Columns: item | kind | lines | class | references / reason | tests that go or move. "prod" = the production entry that does the same work.

### syscall/adapters.rs (9,484 lines)

| item | kind | lines | class | references / reason | tests that go or move |
|---|---|---|---|---|---|
| import `address_region::queue_mapping_releases` (l.99) | import | 5 | ? | its allow says it exists only to make a facade duplicate fail to compile; dead in every build. D unless Mike wants the guard | – |
| imports `AddressRegionMutationTarget`, `PreparedAddressRegionMutation`, `address_region_map_model` (l.105) | import | 3 names | D | no build uses them through `adapters::` | – |
| imports `AddressSpacePublishStatus`, `address_region_map`, `address_region_mutation_target`, `address_region_protect`, `address_region_unmap`, `process_handle_target` (l.105) | import | 6 names | T | `adapters/tests.rs` reaches them via `use super::*` | – |
| `NoTerminalWaitCleanup` (+ its `TerminalWaitCleanup` impl) | struct | 25 | T | host no-op wait cleanup; prod passes the carrier's cleanup; 45 uses in adapters/tests.rs | moves with tests of thread/process termination (e.g. process_exit_defers_current_execution_bundle_until_reaper_completion) |
| `WaitTerminalCleanup` + `::new` | struct+fn | ~60 | T | 6 uses in adapters/tests.rs; prod cleanup lives in the carrier/f_services | |
| `abi_get_info` | fn | 8 | T | = `abi_get_info_with_features(…, 0)` (prod) | abi_get_info_reports_size_and_writes_only_after_pointer_validation; test could call `_with_features` directly → then D |
| `clock_get` | fn (target) | 10 | D | target-only wrapper; prod uses `clock_get_with`; no test can call it | – |
| `object_get_info_v1`, `_with_devices`, `_with_device_objects` | fn | 36+37+38 | D | no caller in any build (the `handle/service.rs` and `native.rs` functions of the same name are other items) | – |
| `object_get_info_v1_impl` | fn | 70 | T | sole oracle of a_split_object_info_query_matches_the_combined_adapter, the only host test of prod `object_get_info_v1_query_with_device_objects` + `_copy_out`; D only if that test gets explicit expectations | a_split_object_info_query_matches_the_combined_adapter |
| `object_info_required_size` | const fn | 13 | D | none | – |
| `complete_deferred_current_reclaim` | fn | 14 | T | prod `complete_deferred_current_reclaim_on` | 6 tests incl. caller_containing_group_termination_defers_execution_bundle_until_reaper_completion, self_thread_termination_with_live_sibling_never_returns_to_reclaimed_context |
| `DeferredCurrentRetirement::Model` | variant | 1 (+4 arms) | T | constructed only by the fn above | with it |
| `PreparedThreadTermination::target`, `::target_process` | methods | 3+3 | T | adapters/tests.rs (4 and 1 uses) | |
| `process_create_with_root` | fn | 46 | D | prod `process_create_with_root_prepared`; no test calls it | – |
| `channel_send` | fn | 47 | T | prod `channel_send_snapshot` + `channel_send_commit` | 13+ channel tests (channel_queue_full_preserves_transfer_source_authority, channel_long_cycle_in_multi_handle_batch_rolls_back_every_source, …) and f_services process_create_dispatch_publishes_created_root_and_child_bootstrap |
| `prepare_wait_suspend_plan`, `poll_wait_idle_suspend` | fn | 35+45 | T | the host suspend path; prod suspends in the target-only carrier | public_finite_wait_idles_then_timeout_resumes_in_place_and_discards_output, deferred_signal_after_timeout_resume_releases_stale_registration_pins, repeated_duplicate_wait_many_signal_trace_selects_index_zero_once |
| `NativeWaitControl::prepare_suspend`, `::poll_idle` | methods | ~45+~20 | T + fixtures | as above. **Three compile-fail fixtures call `prepare_suspend`**: `ui/f13_safe_suspend_facade_requires_unsafe.rs`, `f13_execution_owner_move_with_switch_plan.rs`, `f13_execution_owner_replace_with_switch_plan.rs` (run by `f11_ipc_ui.rs`, no `--test`). Under `cfg(test)` they fail with E0599 instead of their expected error. They assert the contract of a facade production does not use: delete them with it, or keep the method (K) | the three f13 fixtures |
| `wait_one_begin_with_interrupts`, `wait_one_begin`, `wait_many_begin_with_interrupts`, `wait_many_begin` | fn | 70+51+64+56 | T | prod `wait_prepared_begin` (via f_services `settle_wait_begin`) | wait_one_ready_beats_now_and_unsignaled_now_times_out, wait_many_validates_full_array_and_selects_lowest_ready_index, 7 termination tests that block a thread first |
| `wait_one_syscall`, `wait_many_syscall` | fn | 52+54 | T | prod `wait_one_input`/`wait_many_input` + `PreparedWait` in the carrier | public_wait_one_* (5), public_wait_many_obeys_scalar_snapshot_output_then_handle_failure_order, retired_channel_generations_cannot_mutate_reused_endpoint_state, f_services terminal_generic_and_atomic_cleanup_leave_the_service_quiescent |
| `task_group_terminate` | fn | 52 | T | prod `prepare_task_group_terminate` + `complete_prepared_task_group_termination_after_remote_stops_on` | caller_containing_group_termination_defers_execution_bundle_until_reaper_completion, mixed_group_termination_defers_only_the_caller_process_batch |
| `complete_prepared_task_group_termination` | fn | 49 | T | same | task_group_termination_inspection_omits_exited_sibling_in_nested_live_process |
| `process_unhandled_exception`, `_on` | fn | 51+55 | T | prod `prepare_process_unhandled_exception` | unhandled_user_exception_defers_current_stack_and_records_structured_exit, live_unhandled_exception_preserves_the_exact_ap_execution_bundle |
| `process_terminate` | fn | 54 | T | prod `prepare_process_terminate` + `…_after_remote_stops_on` | authorized_process_termination_drains_two_generic_waits_in_one_process, non_current_process_termination_reclaims_only_the_target_batch, noncurrent_unstarted_child_termination_is_immediately_quiescent |
| `complete_prepared_process_termination` | fn | 37 | T | same | process_termination_inspection_omits_exited_sibling_from_live_target |
| `complete_prepared_process_termination_after_remote_stops` | fn | 19 | T | prod `…_on` | prepared_process_termination_preserves_remote_execution_until_exact_stop (could call `_on`) |
| `thread_exit` | fn | 47 | T | prod `thread_exit_on` | terminal_retirement_precedes_deferred_signal_completion_without_resurrection, termination_rejects_reason_type_and_rights_before_target_mutation |
| `thread_start` | fn | 74 | D | prod `thread_start_input` + `thread_start_prepared`; no test calls it | – |
| `thread_start_with_access` | fn | 32 | T | same prod | thread_start_validates_the_target_process_address_space |
| `InterruptCreateError::Publication` match arm (l.3508) | arm | 1 | D | goes with the variant (device) | – |

### syscall/adapters/address_region.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `PreparedAddressRegionMutation::abort` | method | 1 | T | adapters/tests.rs:2714 | the region-target test there |
| `process_handle_target` | fn | ~25 | T | 1 adapters test | |
| `address_region_map` | fn | ~65 | T | prod `address_region_map_prepared_model`; 5 adapters tests | |
| `address_region_map_preflighted` | fn | ~60 | T | only from `address_region_map` | with it |

### syscall/mod.rs re-exports

| item | kind | lines | class | references / reason |
|---|---|---|---|---|
| l.75 `FServiceDispatch`, `FServiceOperationOwner`, `FServiceResumeError`, `FServiceResume`, `FServiceTerminalCleanup` | import | 5 names | D | every user imports from `f_services`/`adapters` directly |
| l.85 `TerminalWaitCleanup`, `WaitControlHandoff`, `WaitSuspendError`, `WaitSuspendState`, `WaitSyscallAction`, `WaitTerminalCleanup`, `resume_wait_thread_syscall`, `timer_cancel`, `timer_set`, `wait_many_syscall`, `wait_one_syscall` | import | 11 names | D | no `crate::syscall::` user; tests are inside `adapters`/`f_services` |
| l.133 `MemoryObjectBackingAccess`, `process_create_with_root`, `process_terminate`, `thread_start_with_access` | import (target-only cfg) | 4 names | D | target-only re-export; its own reason says no caller |

### syscall/f_services.rs, native.rs, hold_end.rs, parked_calls.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `PreparedFServiceDispatch::abort` | method | 1 | D | none | – |
| `FServiceDispatch::prepare_suspend`, `::poll_idle_suspend`, `::is_quiescent` | methods | ~60 | T | host suspend harness of the F-service state machine (10, 4, 17 uses in f_services/tests.rs) | f_services tests |
| `native::NoQuantumExpiry` (+impl) | struct | ~10 | T | native/tests.rs | the fault-gate tests |
| `NativeSyscallResult::returning` (l.1612 = `FaultReturn`/`FaultPass::returning`, compiler confirms) | method | 3 | T | 4 native tests (fault_gate_action_*) | |
| `OwedWake::any` | method | 3 | T | hold_end/tests.rs | |
| `ParkedCalls::parked` | method | 3 | T | parked_calls/tests.rs (2) | |

### task/termination.rs (428 lines) + termination/tests.rs (273)

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| whole module: `TERMINATION_WORK_WINDOW`, `TerminationSubject`, `TerminationStage`, `TerminationWork`, `TerminationCursor`, `TerminationError`, `TerminationToken` (+`slot`, `generation`), `TerminationSlot` (+`new`, `validate`), `TerminationArena` (+all items), static `TERMINATION_ARENA` | module | 428 | D | nothing outside the module names it; R5's bounded drain windows replaced it ("R5D decides…" never adopted it). Not read by GDB | all of termination/tests.rs (273) |

### task/scheduler.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| import task/mod.rs `DEFAULT_NORMAL_QUANTUM_NS`, `SchedulerCounters`, `SchedulerReservationFailure` | import | 3 names | D | scheduler tests use `super::*` of scheduler | – |
| `SchedulerError::PreemptionDisabled` | variant | 1 | D | never constructed anywhere | – |
| `SchedulerError::PreemptionDepthOverflow`, `PreemptionDepthUnderflow` | variant | 2 | ? | constructed only by `preemption_disable_on`/`enable_on`; see §5 item 3 | dw1b_checked_preemption_depth_defers_exact_request |
| `SchedulerQuantumTicket::thread` | method | 3 | T | scheduler tests (compiler confirms) | |
| `BlockWakeKey::token` | method | 3 | D | no caller in any build | – |
| `BlockReservationFailure.reservation` + `into_reservation` | field+method | 4 | T | duplicate_capacity_and_foreign_reservations_fail_closed | |
| `BlockToken` (+`wake_key`, `into_wake_key`) | struct | ~15 | T + K-fixture | returned only by the test entries `block_current(_on)`; ~40 tests across wait/engine, atomic_wait, blocked_operation, execution, adapters. **`ui/f11_block_token_clone.rs` imports `scheduler::BlockToken`** (non-test build): keep the type outside `cfg(test)` with a reason, or delete that fixture | |
| `SchedulerWakePublication::target`, `::source`, `::generation` | methods | 9 | T | scheduler tests ~2099-2183 | |
| `SchedulerCompletedSwitch::generation`, `::incoming_claim`, `::involuntary_preemption` | methods | 9 | T | completed_switch_generation_is_exact_and_stale_completion_cannot_advance_it | |
| `SchedulerDispatch::migration`, `SchedulerIdleDispatch::migration` | methods | 6 | T | completed_switch_makes_outgoing_continuation_claimable_by_an_idle_cpu, dw1c3_idle_steal_is_cyclic_oldest_and_transactionally_accounted | |
| `RunnablePublication::target` | method | 3 | T | scheduler tests 2099, 2105 | |
| `SchedulerReservationFailure.reservation` + `into_reservation` | field+method | 4 | T | same test as BlockReservationFailure | |
| `SCHEDULER_TRACE_CAPACITY` | const | 1 | T | only the `cfg(test)` trace uses it | |
| `SchedulerTraceKind::Yield` | variant | 1 | T | only `yield_current_on` | with yield |
| `SchedulerEvent::VoluntaryYield` | variant | 1 (+arm) | T | only `yield_current_on`; prod's `voluntary_yields` counter is therefore always 0 | with yield |
| "multiple methods" at old l.2174 (reconstructed): `yield_current`, `yield_current_on` | methods | ~120 | T | prod never yields through the scheduler | cooperative_transitions_update_exact_cpu_accounting, fifo_yield_and_retire_keep_states_disjoint, f_services a_stop_is_refused_across_a_yield_switch, h3_concurrency_stress (integration, compiled as a test) |
| … `schedule_next`, `block_current`, `block_current_on`, `retire`, `suspended_on_cpu` | methods | ~110 | T | test entries; prod uses the reservation/dispatch entries | widely (64, 27, 21, 6 call sites) |
| … `runnable_start_generation`, `observe_instrumentation_time_on` | methods | ~40 | T | scheduler tests | |
| … `preemption_disable_on`, `preemption_enable_on` | methods | ~20 | ? | §5 item 3 | dw1b_checked_preemption_depth_defers_exact_request, dw1b_preemption_snapshot_is_exact_and_kernel_private |
| migration-exclusion fixture (not in the log; all `cfg(test)`): `QueueEntry.migration_exclusion`, `set_migration_exclusion`, `clear_migration_exclusion`, `selector_migration_attempt`, the `cfg(test)` arm in `entry_migratable`, `SchedulerMigrationRejectionReason` (+ re-export in task/mod.rs l.71) | fixture | ~150 | D (§14.1 item 2) | see §4.2 | dw1c4_external_authority_exclusions_leave_the_source_queued, selector_migration_exclusion_set_probe_clear_is_generation_exact_and_retryable (check the dw1c4 one for live assertions first, per §14.1 part 2's rule) |

### task/scheduler/carrier_admission.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `CarrierAdmissionTicket::online_generation` | method | 3 | D | no caller (the `cpu_online_generation` calls are StopIdentity's) | – |
| `carrier_accepts_runnable_target` (+ ExecutionDomain wrapper) | method | 6 | T | observer of prod admission state | four_cpu_admission_requires_exact_carrier_ready_tuple and 5 more in carrier_admission.rs |

### task/execution.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| import task/mod.rs `RetiredProcessException` | import | 1 | D | | – |
| `ExecutionResourceError::AlreadyAllocated` | variant | 1 | D | never constructed | – |
| `::ContinuationAlreadyInitialized`, `::ContinuationOutsideStack` | variants | 2 | T | constructed only by test-reached entries (`store`, `prepare_kernel_switch`) | execution/tests 488, 1142-1155 |
| `ThreadContextPool::store` | method | ~20 | T | context_pool_preserves_exact_saved_state_and_retires_generation | |
| `RetiredProcessException` | struct | 5 | T | built by `ExecutionDomain::terminate_process_exception` | with it |
| `ExecutionDomain::from_linked_x86_64_stacks` | fn (target) | 6 | D | no caller | – |
| "multiple methods" at old l.649 (reconstructed), T: `schedule_next`, `terminal_reaper_next`, `runnable_start_generation`, `carrier_accepts_runnable_target`, `preemption_disable_on`/`enable_on` (→ §5.3), `block_current`, `block_current_on`, `yield_current(_on)`, `retire_exit_pins`, `retire_exit_pins_defer_current`, `retire_exit_pins_defer_current_on`, `retire_exit_pins_defer_current_after_remote_stops_on`, `prepare_kernel_switch`, `prepare_blocking_kernel_switch(_on)`, `prepare_idle_kernel_switch`, `prepare_idle_blocking_kernel_switch(_on)`, `terminate_process_exception` | methods | ~420 | T | test entries or callees of the T adapters; prod uses the `_on`/stationary forms through the carrier. (`terminate_process_exception` on ExecutionDomain is not the TaskAuthority method of the same name, which prod uses) | terminal_reaper_reuses_replacement_selected_by_deferred_retirement, switch_plan_requires_live_seeded_destination_continuation, ap_exception_retires_exact_cpu_generation_before_reclaim, authorized_process_termination_waits_for_exact_remote_stop_ack, … |
| … D: `retire_exit_pins_on`, `retire_exit_pins_after_remote_stops`, `prepare_kernel_switch_on`, `prepare_idle_kernel_switch_on`, `store_context` | methods | ~110 | D | no caller in any build | – |

### task/authority.rs and task/mod.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| "multiple methods" at old l.391 (reconstructed), T: `process_handle_count`, `process_lifecycle`, `thread_start_state`, `drain_exited_process_handles`, `drain_process_handles` | methods | ~60 | T | 64 / 4 / 2 test uses; the drain pair is used by the T `terminate_process_exception` | r5b_a_full_handle_table_drains_across_bounded_steps, … |
| … D: `attach_root_region`, `rollback_root_region_attachment`, `process_has_live_threads` | methods | ~50 | D | no caller in any build | – |
| `TaskAuthority::create_process` | method | ~70 | T | fixture constructor in 100+ tests; prod creates through `process_create_with_root_prepared` | |
| `PreparedThread::handle` | method | 5 | D | none | – |
| `TaskFinalizationError.final_release` + `into_final_release` | field+method | 4 | D | never read; production panics with `error()` | – |
| `GroupTeardown::len` | method | 3 | T | task/tests.rs:1226 | |

### debug/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `DiagnosticLevel::Panic` | variant | 2 (+arm) | D | never constructed, no test | – |
| `LivenessEvent::QuantumExpired` | variant | 2 | ? | prod never publishes it; tests use it as an arbitrary event and pin ordinal 3 for "the gdb script and serial records". D (renumbering nothing: ordinals are explicit) unless the ordinal is to stay reserved (K) | publication_leaves_an_even_sequence_and_counts_publications (repoint), event_ordinals_are_stable_… (one line) |
| `CpuLivenessRecord` | struct | 20 | T | returned by `read_cpu_on` | |
| `channel_refusals` | fn | 3 | D | no caller in any build; its allow claims interactive GDB use, but an unreachable `pub(crate)` fn is not code-generated, so GDB cannot call it. `tools/gdb/r1-liveness.gdb` (root repo) reads `LIVENESS.*` fields directly and calls nothing | – |
| `channel_refusals_on`, `runtime_authority_on`, `read_cpu_on`, `format_snapshot_on`, `SNAPSHOT_MAX_BYTES`, `Cursor` (+`literal`, `hex64`, `decimal`) | fns etc. | ~190 | T | read back what prod `publish_*`/`note_*` wrote; this is the test of the layout GDB reads | publication_round_trips_every_mirrored_field, format_snapshot_*, the_serial_record_reports_every_scheduler_fact, … |
| `runtime_authority`, `read_cpu`, `format_snapshot` | fn | 3 each | T | the_global_entry_points_target_the_shared_mirror (asserts prod writes the static GDB reads) | |
| static `LIVENESS` and its fields | static | – | K (not in log) | read by GDB from memory; live already through the publishers | |

### device/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| mod.rs imports `InterruptAckTransaction`, `InterruptFinalization`, `InterruptWaitFailure`, `DeviceResourceFinalization`, `DeviceResourceGrantLease` | import | 5 names | D | no build uses the `device::` path | – |
| mod.rs import `InterruptDelivery` | import | 1 | D (compiler confirms) | q35_interrupt imports `super::interrupt` directly | – |
| mod.rs imports `InterruptAckOutcome`, `InterruptKey`, `InterruptPlatformAck`, `prepare_interrupt_ack`, `DeviceResourceCreateError`, `DeviceResourceKey` | import | 6 names | T | interrupt_tests.rs / tests.rs `use super::*` | |
| mod.rs import `InterruptPlatformModel` | import | 1 | T | `crate::device::InterruptPlatformModel` in tests of wait/engine.rs, object/finalizer.rs, syscall/adapters/tests.rs | |
| mod.rs imports `Q35InterruptCounterSnapshot`, `Q35TerminalFreeze` | import | 2 names | D | with the freeze (§4.1) | |
| `InterruptPlatformModel` (+`new`, `prepare_delivery`, `PlatformSourceState`, `PlatformSourceRecord`, `PlatformSourceSlot`, `exact_platform_slot_mut`, `exact_platform_record_mut`, its `InterruptPlatform` impl) | struct+impl | ~190 | T | the host double of `InterruptPlatform`; drives prod `interrupt_create`/`interrupt_ack`/finalization; prod uses `Q35InterruptPlatform` | interrupt_tests.rs (most), wait/engine.rs, object/finalizer.rs region test, adapters/tests.rs:6253 |
| `InterruptCreateError::Publication` | variant | 1 | D | never constructed (+ arm in adapters.rs:3508) | – |
| `InterruptAuthority::deliver` | method | 7 | T | wrapper of prod `deliver_classified` | interrupt_tests (15 uses), wait/engine tests; could call `deliver_classified` → D |
| `InterruptWaitOutcome::Ready.observed` | field | 1 | T | interrupt_tests.rs:746; prod ignores it | |
| `PciBar::prefetchable` | method | 3 | D | none | – |
| `PciFunction::ids` | method | 3 | T | pci/tests.rs:94 asserts the prod probe | |
| `DeviceResourceCreateError` | enum | 6 | T | result of `create` only | |
| `DeviceResourceAuthority::create` | method | ~80 | T | prod creates through `bind_claim` (boot grants); device/tests.rs helper (l.108) builds resources for tests of prod `pio_read`/`pio_write`/finalization | device/tests.rs ~486 tests `create`'s own Publication rollback and would go if `create` were deleted |
| q35 terminal freeze, counters | | | see §4.1 | | |

### arch/x86_64/smp.rs, context.rs, idle.rs, rendezvous.rs, syscall.rs, syscall/stationary_runtime.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `AP_BOOTSTRAP_STACK_BYTES`, `IST_STACK_BYTES`, `PRIVILEGE_ENTRY_STACK_BYTES`, `TERMINAL_REAPER_STACK_BYTES`, `STACKS_PER_CPU_BYTES` | const | 13 | D | only the layout model uses them; real stacks come from `task_layout.toml` through build.rs | – |
| `GuardedStack`, `PerCpuStackLayout` (+`from_arena`, `arena_bytes`), `PerCpuLayoutError`, `next_stack` | types/fn | ~75 | D | an H1 layout model nothing adopted | every_cpu_stack_and_guard_range_is_private (~35) |
| `KERNEL_CONTEXT_{R15,R14,R13,R12,RBP,RBX,RFLAGS,RETURN_RIP}_OFFSET` | const | 8 | D | no reference in Rust, assembly, tests or xtask | – |
| `InitialKernelContinuation::stack` | method | 3 | D | none | – |
| `KernelSwitchPlan::current_stack`, `::current_rsp_out` | methods | 6 | D | none | – |
| `KernelSwitchPlan::next_rsp` | method | 3 | T | execution/tests switch_plan_requires_live_seeded_destination_continuation, idle_switch_plan_can_save_a_woken_waiter_behind_an_earlier_fifo_winner; adapters/tests:8440 | |
| `IdleWakeSet::complete_stop_at_safe_point` | method | 13 | D | only from the next row | – |
| `complete_current_rendezvous_stop` | fn (target) | 11 | D | prod uses `prepare_`/`commit_current_rendezvous_stop` | – |
| `StopRequest::mailbox_generation` | method | 3 | T | rendezvous tests | |
| `RemoteStopReclaimPermit::target_cpu` | method | 3 | D | none | – |
| `RendezvousMailbox::new` | fn | 7 | T | rendezvous tests (11); prod `for_cpu` | |
| `RendezvousMailbox::complete_stop_at_safe_point` | method | 10 | T, better D | = `prepare_stop_at_safe_point` + `release_root_residency` + `commit_prepared_stop_at_safe_point`, the two prod entries | safe_point_stop_orders_return_root_running_before_release_ack, safe_point_stop_requires_private_stack_and_disabled_user_access, safe_point_stop_rejects_wrong_duplicate_and_already_terminal_target, stop_request_has_priority_over_wake_and_requires_exact_safe_tuple, target_polls_racing_initiator_reclaim_never_see_safe_without_its_request: repoint to prepare+commit, then D |
| `RemoteStopSafePoint::release_root_residency` | trait method | 1 (+ prod impl primordial.rs:7553, 14 lines; test impl) | D with the row above | its only caller is `complete_stop_at_safe_point`; the prod impl calls dead `enter_kernel_execution_root` | – |
| syscall.rs imports `RawUserReturnContext`, `is_lower_canonical_user_address`, `sanitize_user_rflags`, `E4_FMASK`, `SyscallMsrPlan`, `UserExceptionBindError`, `UserExceptionBinding`, `UserExceptionHandler`, `bind_user_exception_handler` | import | 9 names | D | arch syscall tests import `frame::*`/`msr::*` directly; the last four are target-only | – |
| syscall.rs imports `USER_CODE_SELECTOR`, `USER_DATA_SELECTOR` | import | 2 names | T | syscall/native/tests.rs:977-980 uses the `arch::x86_64::syscall::` path | |
| `RuntimePhaseReservation::abort` | method | 1 | D | none | – |

### arch/x86_64/mm/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| mod.rs imports `ActivationCpuState`, `ActivationPrepareError`, `Cr3ActivationTarget`, `PreparedActivation`, `TransitionActivationHandoff` | import | 5 names | D | no user of the `mm::` path | – |
| mod.rs import `InactiveRootAuthority` | import | 1 | K | ui `inactive_root_authority_send.rs`, `_sync.rs`, `private_inactive_root_authority_bind.rs` `use mm::InactiveRootAuthority` (non-test build). Or `cfg(not(deepwyrm_production_product))` | |
| mod.rs import `claim_live_transition_mapper` | import | 1 | K | ui `safe_claim_live_transition_mapper.rs` `use mm::claim_live_transition_mapper` | |
| mod.rs import `LiveTransitionMapper` | import | 1 | K | 7 transition_* ui fixtures `use mm::LiveTransitionMapper` | |
| mod.rs import `AtomicPageTableTarget` | import | 1 | K | ui `safe_x86_address_space_publisher_new.rs` `use mm::{AtomicPageTableTarget, …}` | |
| `observe_bootstrap_paging_capabilities` | unsafe fn | ~44 | D | none; its allow names a DW0-C consumer that never came | – |
| transition.rs imports `LiveTransitionError`, `TransitionAttestationError`, `TransitionScratchError`, `TransitionZeroError`, `TransitionZeroFailure` | import | 5 names | D | private/tests uses `super::*` of private | – |
| `AttestedTransition::capabilities`, `::temporary_pt_frame` | methods | 6 | T | private/tests.rs 164-167 | |
| `TransitionScratchError::Access` | variant | 1 | D | never constructed | – |
| `TransitionActivationHandoff::temporary_virtual_address` | method | 3 | D | none | – |
| activation.rs `DeepRootBuildFailure::error` | method (target) | 3 | D | none | – |
| `ActivationPrepareError::Root` | variant | 1 (+ map arm l.3054) | D | never constructed | – |
| `LiveActivationError::KernelRoles` | variant (target) | 1 | D | never constructed | – |
| `ActiveScratchTarget::scratch_control_index` | method | 3 | T | active_scratch_reserves_the_entire_shared_control_pt_without_io | |
| `ActiveDeepPaging::enter_kernel_execution_root` | method | ~22 | D | only caller is the dead `release_root_residency` impl | – |
| `ActiveDeepPaging::execute_kernel_execution_root_switch`, `::reserve_child_address_space`, `::execute_process_root_switch`, `::execute_from_kernel_execution_root_switch` | methods | ~45 | D | none (same-named calls elsewhere are other types') | – |
| `ActiveDeepPaging::identity` | method | 3 | T | retirement_before_one_infallible_write | |
| address_space.rs import `TEARDOWN_FIRST_FREE_ENTRIES`, `TEARDOWN_STEP_ENTRIES`, `TEARDOWN_STEP_TABLES` | import | 3 names | D | retiring_root_tests use `super::*` of retiring_root | – |
| `KernelHalfBinding.primordial_identity` + `::primordial_identity()` | field+method | 4 | T | kernel_half_copy_is_supervisor_only_and_leaves_child_low_half_empty | |
| `KernelExecutionRoot::identity` | method | 3 | D | none | – |
| `AddressSpaceRootBindings::activate_kernel_execution_root` | method | 12 | T | = prod `prepare_` + `execute` + `commit_kernel_execution_root_switch` | kernel_execution_root_isolated_from_process_bindings_and_switches_both_directions (could call the three steps → D) |
| `PreparedRootSelection::cpu`, `::binding_generation` | methods | 6 | T | key_root_mismatch_is_rejected_and_residency_blocks_teardown, owned_root_rebind_mints_a_distinct_nonzero_binding_epoch, binding_generation_exhaustion_fails_closed_without_publishing_a_root | |
| `ActiveKernelExecutionRoot::cpu`, `::root_physical_start` | methods | 6 | T | activation/tests 2327-2329, 2404, 2422 | |
| `KernelRootSelectionFailure::error` | method | 3 | T (≈D) | only a test's panic message (2341); use `into_parts` and D | |
| `ActiveRootSelection::root_physical_start` | method | 3 | D | none | – |
| `ActiveRootSelection::identity` | method | 3 | T | exact_roots_isolate_same_virtual_address_and_switch_a_b_a | |
| retiring_root.rs `TEARDOWN_FIRST_FREE_ENTRIES` | const | 4 | T | retiring_root_tests 220, 314 assert the prod step bound | |
| `TableTeardownStep::read`, `::remaining` | methods | 6 | T | retiring_root_tests | |
| primordial.rs `TerminalRetirementState.retired_root_key` | field | 2 | D | written, never read | – |
| primordial.rs `merge_cleanup` | method | 3 | D | none | – |
| primordial.rs l.219-220, 3144-3145 `cfg(not(deepwyrm_dw1e_platform))` arms (not in log) | cfg arm | 4 | D | no build compiles them | – |
| runtime_authority.rs `RuntimeAuthorityLock::new` | fn | 12 | T | lock tests, tlb_mailbox tests; prod `init_in_place` | |
| `PagingTiming::NONE`, `untimed_now`, `untimed_release`, `PagingLock::new` | const/fns | 12 | T | lock tests; prod `new_timed` | |
| `PagingLock::acquire` | method | 6 | T + fixture | host lock tests. **ui `paging_without_guard.rs` (root_switch_ui.rs) expects "E0624 method `acquire` is private"**; under `cfg(test)` it gets E0599. Repoint the fixture at `acquire_in`, or keep (K) | |
| user_access.rs `OwnedLiveAtomicU32::address`, `OwnedLiveUserOutput::process` | methods (target) | 6 | D | none | – |

### arch/x86_64/acpi.rs, acpi/sleep.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `PmTimerProposal::port`, `::width` | methods | 6 | T | acpi.rs tests of prod `parse_fadt_pm_timer`/discovery (1592-1642); `PmTimerProposal` is `Eq`, so a whole-value compare would do | |
| `AcpiSnapshotWorkspace::new` | fn | 7 | T | acpi and sleep tests (`workspace()`); prod initializes in place | |
| `S5Proposal::pm1a_control_port`, `pm1b_control_port`, `pm1a_slp_typ` | methods | 9 | T | sleep tests of prod `discover_s5_proposal` | |
| `S5Proposal::pm1b_slp_typ` | method | 3 | D | no test reads it | – |
| `S5SoftOff::pm1a_control_port`, `pm1a_value`, `pm1b` | methods | 9 | T | sleep tests of prod `authorize_q35_s5` | |

### boot/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `construct_primordial` | fn | 19 | T | Historical-profile wrapper of prod `construct_primordial_with_profile` | construction/tests.rs (6), authority/tests.rs (3); could call `_with_profile` → D |
| `validate_primordial_retirement_facts_with_ready` | fn | ~35 | T | only callers are already `cfg(test)` | |
| `AuthorityPrimordialMonitor.segment_ranges`, `.stack_range` | fields | 4 | T | authority/tests.rs 484-490, 581-584 | |

### atomic_wait.rs, handle/, wait/, time/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `AtomicWaitOperation.process` | field | ~6 (+callers) | D | never read; allowed already; removal changes `settle_atomic_wait`'s signature | – |
| handle/mod.rs imports `HandleBatchReservation`, `HandlePairPublishError`, `HandleReferencePublishError`, `HandleTransferPublishError`, `InstallError`, `PreparedHandleMoveRollback`, `PublishedHandleInfo` | import | 7 names | D | no `crate::handle::` user; the ui fixture uses `table::PreparedHandleMoveRollback` | – |
| `AcceptedObjectTypes::Set` | variant | 1 (+arm) | T | already `cfg_attr(not(test))`; handle/table/tests | |
| `DrainResult` + `HandleTable::drain` | struct+method | ~25 | T | whole-table drain over prod `drain_window`; table/tests 64, 521 | |
| `HandleTransferPublishError.token`, `HandlePairPublishError.references` | fields | 2 | T | already `cfg_attr(not(test))`; accessors already `cfg(test)` | |
| `HandleReferencePublishError.reference` + `into_reference` | field+method | 4 | T | table/tests 81, 196, 462, 926 recover it from prod `try_publish_reference`; prod panics on failure | |
| `HandleTable::len` | method | 3 | T | widely in tests | |
| `WaitError::ForeignRegistration`, `::StaleRegistration` | variants | 2 | T | built only by the host cancel path | |
| `WaitRegistration.domain`, `.slot`, `.generation`, `.identity` | fields | 4 | T | read only by the host cancel path; in prod the token is move-only | |
| `EventWaitOutcome::Ready.observed`, `TimerWaitOutcome::Ready.observed` | fields | 2 | T | already `cfg_attr(not(test))` | |
| `WaitOperation.process` | field | 1 | T | already `cfg_attr(not(test))` | |
| time/mod.rs imports `TimerWaitFailure`, `ACPI_PM_TIMER_HZ`, `PmTimerError`, `ticks_to_nanoseconds`, `DeadlineRegistrationFailure` | import | 5 names | D | no `crate::time::` user (pm_timer tests are inline) | – |

### memory/

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| address_region.rs imports `FAULT_WINDOW_FRAMES`, `CpuSet`, `LeavePublication`, `MutationTransaction`, `ShootdownBarrier` | import | 5 names | D | | – |
| imports `CpuIndex`, `InvalidationScope`, `MappingMutation`, `ShootdownAcknowledgement` | import | 4 names | T | address_region/tests.rs (`super::*`), tlb_mailbox and retiring_root tests by path | |
| import `NothingPublished` | import | 1 | K | ui `d1_nothing_published_forged.rs` names `memory::address_region::NothingPublished` | |
| `AtomicWaitKey::object`, `::object_offset` | methods | 6 | T | address_region/tests 862 | |
| `AddressSpaceTransactionFailure::into_final_releases` | method | 3 | T | journal tests 1002, batch_tests 216, address_region tests 1243, 1271; prod `into_parts` | |
| `Mapping::lease` | method | 3 | T | address_region/tests 1224 (its allow's reason is stale) | |
| coherency.rs `ShootdownRequest::address_space` | method | 3 | D | none | – |
| `ShootdownRequest::generation`, `::mutation`, `::scope`; `Residency.observed_shootdown_generation` + method; `LeavePublication::acknowledged_generation`; `AddressSpaceCoherency::published_generation`; `ShootdownBarrier::pending_targets`; `ReclaimPermit::request`, `::target_count`; `ShootdownDriver::finish`; `PendingShootdown::request` | methods/field | ~45 | T | coherency inline tests and address_region/tlb_mailbox tests (compiler confirms each) | |
| region.rs `map_anywhere` | method | ~40 | T | address_region tests (`test_map_anywhere`) | |
| fault_window.rs `WindowsClosed::address_space`, `FaultWindows::close`, `::credit_toward` | methods | ~45 | T | fault_window_tests (both copies) | |
| object_adapter.rs `create_root_region` | fn | ~45 | T | fixture constructor in 7 tests; prod `prepare_root_region` + commit | |
| object.rs `MemoryObjectCreateError` (+`error`, `into_backing`) | struct | ~15 | T | returned only by `cfg(test)` `grant_backing` | |
| `MemoryObjectBinding::key` | method | 3 | T | object/tests 153, 1242 | |
| `MapAuthorizationCreateError::error` | method | 3 | ? | type is prod (region.rs:110); no test call found by text; compiler confirms D or T | |
| `MapAuthorizationCreateError::into_resolved` | method | 3 | D | none | – |
| `MemoryObjectFinalizationError::into_final_release` | method | 3 | T | object/tests 1168 | |
| `MemoryObjectFinalization::backing_physical_start` | method | 3 | D | none | – |
| `MemoryObjectKind::ImmutableBootModule` | variant | 1 (+arms) | ? | §5 item 4 | |
| `MemoryObjectInfo::rounded_byte_len` | method | 3 | T | object/tests 387, 482 | |
| `MemoryObjectInfo::protection_ceiling` | method | 3 | D | none | – |
| `LeaseMetadata.mapping_authority` | field | 5 | D | never read; allow cites "future replacement paths" | – |
| owed.rs `owed_backing_count`, `finalize_owed_step` (MemoryObjectAuthority's) | methods | ~30 | T | object/tests (the owed-step tests); prod steps through the carrier | |
| release.rs two `len` | methods | 6 | T | object/tests (compiler confirms) | |
| frame_roles.rs `FrameRoleError::DynamicOutsideAllocator` | variant | 1 | D | never constructed | – |
| `ObjectBackingKind::ImmutableModule` | variant | 3 (+arms) | ? | §5 item 4 | |
| `FrameRoleKind`, `FrameRole::kind` | enum+method | ~40 | T | `role()` in tests | |
| `TransitionTableRoleSet::len` | method | 3 | T | transition_table_set_import_is_atomic_and_exact | |
| `ArchitectureBootstrapGrant::kind` | method | 3 | T | frame_roles/tests 479, 597 | |
| `BackingAllocation::byte_len` | method | 3 | D (compiler confirms) | no test found | – |
| `BackingCursor::backing` | method | 3 | D | none | – |
| `StagedTableCommit::candidate` | method | 3 | D | none | – |
| manager.rs "multiple associated items" (reconstructed): `new` | fn | ~35 | T + fixture | test constructor everywhere; **ui `private_frame_role_manager_new.rs` expects E0624 "associated function `new` is private"** (E0599 under `cfg(test)`) | |
| … `from_boot_map` | unsafe fn | 12 | ? (K or D) | prod uses target-only `from_boot_map_in`. **ui `safe_frame_role_manager_init.rs` (E0133) and `reused_sanitized_map.rs` (E0382) assert its contract**; they cannot name `from_boot_map_in` (host build). Keep with that reason, or delete twin and both fixtures | |
| … `assign_object_backing`, `import_external`, `validate_kernel_image_page`, `role` | methods | ~80 | T | 23 / 6 / 4 / 13 test uses | |
| … `import_immutable_module`, `validate_immutable_module_range` | methods | ~45 | ? | §5 item 4 | chain_tests external_backings_are_one_run_and_a_module_is_read_only, the_object_paths_keep_their_errors_and_their_order, journal owned_journal_derives_writability_from_the_leaf_replacement |
| chain.rs `resolve_object_page`, `check_chains`; index.rs `RootUse::Any`, `on_demand_frames`, `check_indexes`; slot.rs `slot_view`, `check_slot_lists`; storage.rs `check_invariants`, `check_storage` | methods | ~250 | T | invariant oracles and observers (check_invariants: 343 test uses) | |
| tables.rs `cancel_staged_table` | method | ~20 | D | none | – |
| growable.rs `GrowableStore::new` | fn | 6 | T | via `FrameRoleManager::new` | |
| physical.rs `from_candidates`, `check_buddy`, `contains_initial`, `overlaps_free`; buddy.rs `overlaps_free`, `check` | fns | ~120 | T | test fixtures and oracles | |
| boot_map.rs `initialize_frame_allocator` | fn | 18 | T + fixture | boot_map/tests every_reservation_kind_is_subtracted_before_frames_become_free. **ui `raw_allocator_initializer.rs` expects E0603 "function `initialize_frame_allocator` is private"** | |
| user_range.rs `UserAccess::READ_WRITE` | const | 1 | D | no user (the `USER_READ_WRITE` hits are `MappingPermissions`) | – |
| `EmptyAddressRule::NullOnly`, `UserOnly`, `Ignored` | variants | 3 (+arms) | D | prod selects only `Reject`/`NullOrUser`; the tests of these arms test only them | user_range/tests 67-79 (lines, not whole tests) |
| `UserRangeError::InvalidStride`, `ByteLengthOverflow` | variants | 2 | D | built only by `from_count_stride` | |
| `UserRange::from_count_stride` | fn | ~25 | D | none in prod | checks_alignment_and_count_times_stride |
| `UserAddressSpace::minimum_address`, `end_exclusive`, `page_size` | methods | 9 | T | user_range/tests 22-24 assert prod `x86_64_four_level` | |
| usercopy.rs `DeferredUserOutput::new`, `::written` | fns | ~12 | T | a_deferred_output_* tests; prod `batch`/`written_at` | |
| `UserRangePin::into_owned` | method | 5 | D | prod never detaches a borrowed pin | borrowed_pin_can_detach_into_owned_token_without_unpinning |

### object/mod.rs

| item | kind | lines | class | references / reason | tests |
|---|---|---|---|---|---|
| `BoundCreation::id`, `::object_type` | methods | 6 | K | already `cfg_attr(deepwyrm_production_product, allow)`: UI fixtures (`object_handle_ref_forge.rs`, object_registry_ui) build object/mod.rs without `cfg(test)` | |
| `ObjectRegistry::handle_into_internal` | method | ~20 | T | object/tests 96, adapters limited-group tests | |
| `ObjectRegistry::release_creation` | method | ~15 | ? (T + fixture) | 14 tests; **ui `object_finalization_direct_complete.rs` calls it in a non-test build**: keep (K) or rewrite the fixture's setup | |

## 3. The `allow(dead_code)` attributes

196 attributes in kernel/src name `dead_code` (the ~70 in the brief counts only single-line forms). What decides whether one hides production-dead code is whether its condition holds in the production build:

- **Active in production (97):** unconditional `allow`, `cfg_attr(not(test), …)`, `cfg_attr(target_os = "none", …)`, `cfg_attr(deepwyrm_production_product, …)`. These are the ones B removes.
- **Inactive in production (99):** `cfg_attr(not(deepwyrm_production_product), …)`, `cfg_attr(not(all(target_os = "none", …)), …)`, `cfg_attr(not(any(test, all(target_os = "none", …))), …)`, `cfg_attr(test, …)`, `cfg_attr(not(all(deepwyrm_integrated, target_os = "none", …)), …)`. They hide dead code only in the host library build (`cargo check/clippy --lib` on the host: no target-only consumer such as `primordial.rs` is compiled, so whole modules have no caller), the host test build (each test binary uses a subset), and the compile-fail harnesses. **The nine `not(deepwyrm_production_product)` allows in lib.rs** (atomic_wait, handle, ipc, object, service, sync, time, wait) are of this kind: correct as they are, and they do not stop the production gate. They stay. The same holds for `syscall/mod.rs`'s six `not(all(deepwyrm_integrated, target, …))` module allows and `arch/x86_64/mod.rs`'s three `not(any(test, target))` ones.

Production-active, module-wide (the ones that matter most):

| attribute | covers (log items) | after B |
|---|---|---|
| lib.rs `#[allow(dead_code)] mod device` | 21 | off after WP-A |
| lib.rs `#[allow(dead_code)] mod syscall` | 50 | off after WP-B |
| lib.rs `#[allow(dead_code)] mod task` | 46 | off after WP-C |
| `#![allow(dead_code)]` arch/x86_64/smp.rs | 10 | off (all D) |
| `#![allow(dead_code)]` arch/x86_64/context.rs | 10 | off |
| `#![cfg_attr(target_os = "none", allow(dead_code))]` debug/liveness.rs | 13 | off once the read side is `cfg(test)`; the static is live |
| `#![allow(dead_code)]` task/termination.rs | 13 | file deleted |
| `#![allow(dead_code)]` memory/frame_roles.rs | 9 | off |
| `#![allow(dead_code)]` memory/object.rs | 9 | off (after §5.4) |
| `#![allow(dead_code)]` memory/address_region.rs | 6 | off |
| `#![cfg_attr(not(test), allow(dead_code))]` memory/user_range.rs, memory/usercopy.rs | 5, 2 | off |
| `#![allow(dead_code)]` arch/x86_64/mm/transition.rs, syscall/stationary_runtime.rs | 1, 1 | off |
| `#![allow(dead_code)]` arch/x86_64/ioapic_live.rs, object/finalizer.rs | 0, 0 | stale in production; off, but check the host-lib build first (convert to `cfg_attr(not(deepwyrm_production_product), …)` if host-dead) |
| arch/x86_64/mod.rs `allow` on `mod idle`, `mod rendezvous` | 2, 4 | off |
| arch/x86_64/mod.rs `allow` on `mod external_interrupt`, `mod ipi` | 0, 0 | stale in production; same host-lib check |
| boot/primordial.rs `allow` on `mod construction` | 2 (T) | off |

Item-level production-active allows: those covering a log item go with the item (acpi.rs 703/726, sleep.rs 88/118, atomic_wait.rs 335, debug/liveness.rs 217, debug/mod.rs 152, memory/address_region.rs 281, memory/object.rs 335/656, object/mod.rs 111/1130, handle/table.rs 50/148/304/344, wait/mod.rs 46/433/873, wait/operation.rs 21, time/timer.rs 665, runtime_authority.rs 417, mm/mod.rs 212). About 55 cover nothing in the log: apic.rs (4), exceptions.rs, mm/journal.rs (5), journal/publisher.rs, mm/mod.rs (170, 511, 683), transition/private.rs:102, arch/x86_64/mod.rs (441-524, the runtime stack arena: 7), syscall/live.rs (4), boot/boot_grant.rs (9), boot/mod.rs:290, debug/mod.rs:197, interrupt/mod.rs:21, memory/address_region.rs 252/264, memory/boot_map.rs (3), memory/kernel_stack.rs:8, memory/object.rs 478/537, adapters.rs:2012, scheduler.rs:385 (`SchedulerMigrationRejectionReason`, `cfg(test)` already). The items are production-live, so these allows are stale **for production**; most say "host … builds do not consume", i.e. they hide host-lib deadness. For each: remove if the host-lib build stays clean, else narrow to `cfg_attr(not(deepwyrm_production_product), allow(dead_code, …))`. Needs one host `--lib` build to decide; not decidable by reading.

## 4. The three things §14.1 passed to B

### 4.1 q35 terminal freeze (`device/q35_interrupt.rs`, `time/live.rs`)

Set only by `freeze_dw1e_terminal` (`cfg(test)`, l.591-786). Compiled into production and never set: `Q35SourceState.terminal_request`, `.terminal_request_published`, `.terminal_freeze`, `.terminal_snapshot`; `Q35TerminalFreezeState` (the log's five never-constructed variants); `Q35TerminalFreeze`; `terminal_ack_permitted` (always true); the checks in `snapshot_delivery` (l.479), `record_pending_delivery` (528), `reserve_source` (1072) and `record_userspace_ack` (1199-1216); `request_terminal_retry` (795-835); `Q35InterruptController::request_terminal_bsp_check` with the target impl (255) and two test impls (1390, 1549); `time::request_q35_bsp_terminal_check` (live.rs:569) and its re-export (time/mod.rs:79).

**D, all of it**, with `restore_terminal_masked` and four tests: selector_terminal_freeze_masks_u2_and_returns_one_stable_snapshot, terminal_freeze_allows_a_pre_freeze_handler_to_complete, terminal_freeze_defers_for_pending_u2_then_allows_the_exact_masked_ack, off_bsp_terminal_claim_defers_then_completes_after_cpu0_migration (≈300 lines). About 650 lines in all. Production change: the interrupt path loses one `Option::is_some` per snapshot and the assert and retry branch in the ack; behaviour unchanged since the state is always `None`. `.text` will shrink; that difference is the expected one.

The counters are the open part: `Q35InterruptCounters` (10 atomics, incremented on every production delivery, ack, mask, release) are read only by `counter_snapshot_locked`, i.e. by the freeze and by tests (edge_route_stays_unmasked_across_ack_and_quarantines_until_exact_clear_proof 1743-1745; also `counters.route_masks`/`.pending_deliveries` read directly at 1632, 1828-1830, 1953). §5 item 2.

### 4.2 `SchedulerState::entry_migratable` (`task/scheduler.rs:1003`)

The `cfg(test)` half reads `QueueEntry.migration_exclusion`, a `cfg(test)` field that only the test-only `set_migration_exclusion`/`clear_migration_exclusion` (l.3388-3480) change. In production the field does not exist and the conjunct is `true`. It is a retired-selector fixture of exactly §14.1 part 2's kind. **D**: the field, its four `None` initialisers (1663, 1998, 2305, 2518), set/clear, `selector_migration_attempt`, the `cfg(test)` block in `entry_migratable` (which then equals `entry_migratable_without_external_exclusion`; fold the two), `SchedulerMigrationRejectionReason` if nothing else is left using it (l.3446 filters it in another test-only path: check) and its task/mod.rs re-export; tests selector_migration_exclusion_set_probe_clear_is_generation_exact_and_retryable and dw1c4_external_authority_exclusions_leave_the_source_queued, applying §14.1's rule (stop and report if the dw1c4 test also asserts live behaviour no other test covers). Production `.text` should be identical (the field is absent there).

### 4.3 The compile-fail harnesses and `deepwyrm_integrated`

The five UI harnesses (`f11_ipc_ui`, `memory_authority_ui`, `object_registry_ui`, `physical_ownership_ui`, `root_switch_ui`, plus `irq_guard_ui`, `task_authority_ui`) run `rustc` on kernel files by path, with neither `--test` nor `deepwyrm_production_product`, and with `deepwyrm_integrated` only for the integrated f11 cases. Without it they compile a subset (`object/mod.rs` without `finalizer`, `kernel_stack.rs` without the env!-checked layout). They check only the first error (or success); warnings are ignored. Consequences for B:
1. Removing an `allow(dead_code)` cannot break a harness.
2. **Moving an item to `cfg(test)` removes it from every harness build.** The fixtures that name a log item: `paging_without_guard.rs` (`PagingLock::acquire`), `raw_allocator_initializer.rs` (`initialize_frame_allocator`), `private_frame_role_manager_new.rs` (`FrameRoleManager::new`), `safe_frame_role_manager_init.rs` and `reused_sanitized_map.rs` (`from_boot_map`), `object_finalization_direct_complete.rs` (`release_creation`), `f11_block_token_clone.rs` (`BlockToken`), the three `f13_*` fixtures (`NativeWaitControl::prepare_suspend`), and the re-export paths in `inactive_root_authority_*`, `private_inactive_root_authority_bind`, `safe_claim_live_transition_mapper`, seven `transition_*`, `safe_x86_address_space_publisher_new`, `d1_nothing_published_forged`. Each is K above or flagged "+ fixture".
3. B must not touch `deepwyrm_integrated` itself; nothing in this triage needs to.
4. An item used only under `cfg(deepwyrm_integrated)` is production-live (Cargo sets it for every build), so none is misclassed by it.
Run all UI harnesses after every package.

## 5. Decisions needed (the "?" rows)

1. **`queue_mapping_releases` import guard** (adapters.rs:99): D, or keep as a deliberate name guard.
2. **Q35 counters**: D with the freeze (the production interrupt path loses ~8 atomic increments; the counter assertions in three live tests become lifecycle assertions or go), or K as test observation points.
3. **Scheduler preemption depth**: never raised in production but read in the preempt path. D (the depth, `preemption_disable_on`/`enable_on` in scheduler and execution, `PreemptionDepthOverflow`/`Underflow`, the 2205 check, the snapshot field; tests dw1b_checked_preemption_depth_defers_exact_request and the depth part of dw1b_preemption_snapshot_is_exact_and_kernel_private), or T (keep the mechanism, test-only mutators). Like 4.1, D changes the production preempt path's code but not its behaviour.
4. **Immutable boot modules**: "no production caller" (plan l.138). D the whole chain (`import_immutable_module`, `validate_immutable_module_range`, `ObjectBackingKind::ImmutableModule`, `MemoryObjectKind::ImmutableBootModule`, `FrameRole(Kind)::ExternalImmutableModule` and their arms in frame_roles.rs, slot.rs, manager.rs, object.rs), repointing the mixed tests to `DeviceMmio` as the external backing; or K if a bootfs module mapping is planned.
5. **Fixture-only constructors**: `FrameRoleManager::from_boot_map` (and its fixtures) and `ObjectRegistry::release_creation`; keep with a fixture reason, or delete/rewrite the fixtures. Similarly `LivenessEvent::QuantumExpired` (D or a reserved ordinal) and `MapAuthorizationCreateError::error` (compiler decides).

## 6. Work packages

Disjoint files. **`lib.rs` is shared**: its three module allows come off in a last coordinator commit, one per package as each lands. **Order matters**: moving an item to `cfg(test)` breaks the production build while a non-test (dead) caller of it remains in another package's file, so callers go first: B (syscall) → C (task) → A (device, time) → D (memory, object, handle, wait) and E (arch, boot, debug) last except for its self-contained parts. Within a package, an item whose only remaining non-test caller is in a later package is left for that package (move it to `cfg(test)` there).

| WP | files | deleted lines (est.) | moved under cfg(test) | risk to production behaviour |
|---|---|---|---|---|
| **B. syscall** | syscall/adapters.rs, adapters/address_region.rs, syscall/mod.rs, f_services.rs, native.rs, hold_end.rs, parked_calls.rs, adapters/tests*, f_services/tests; ui f13_* fixtures | ~350 (clock_get, the three object_get_info_v1 wrappers, object_info_required_size, process_create_with_root, thread_start, PreparedFServiceDispatch::abort, ~25 imports) + f13 fixtures if deleted | ~1,600 (the synchronous wait/termination/channel entries and their callees) | Low: nothing deleted is reachable; a `cfg(test)` move that misses a production caller fails the build, not the boot. `.text` should be identical; any difference is a mistake. The `a_split_object_info_query…` oracle must stay |
| **C. task** | task/termination.rs (+tests), task/mod.rs, authority.rs, execution.rs (+tests), scheduler.rs (+tests), carrier_admission.rs; ui f11_block_token_clone | ~700 (termination) + ~150 (migration-exclusion fixture) + ~180 small D; +~150 if §5.3 is D | ~900 | Low for D and T; `.text` identical except §5.3 (D changes the preempt path). Scheduler tests are numerous: apply §14.1's "a test that also asserts live behaviour is reported, not deleted" |
| **A. device and time** | device/*.rs (+tests), time/live.rs, time/mod.rs, time/timer.rs | ~650 (q35 freeze incl. 4 tests ≈300) + ~80 counters if §5.2 is D + ~20 small | ~300 (InterruptPlatformModel, DeviceResourceAuthority::create) | Medium: the freeze removal edits the live interrupt path (snapshot, pending, reserve, ack). Expected `.text` shrink; boot `--kvm --smp` with the COM2 interrupt path exercised |
| **D. memory, object, handle, wait, atomic_wait** | memory/** (address_region, coherency, region, fault_window, object_adapter, object, owed, release, frame_roles/*, growable, physical, buddy, boot_map, user_range, usercopy), object/mod.rs, handle/**, wait/**, atomic_wait.rs; ui physical_ownership fixtures, d1_nothing_published_forged | ~120 + ~200 if §5.4 is D | ~700 (invariant checkers, test constructors, accessors) | Low; §5.4 edits production match arms. `AtomicWaitOperation.process` changes a signature across files: keep it inside this package |
| **E. arch, boot, debug** | arch/x86_64/{smp, context, idle, rendezvous, syscall.rs, syscall/stationary_runtime, acpi, acpi/sleep}.rs, mm/{mod, transition, transition/private, activation, activation/*}.rs incl. primordial.rs and runtime_authority.rs, boot/**, debug/**; ui paging_without_guard and the mm re-export fixtures | ~330 (smp model ~130, context 15, ActiveDeepPaging dead switches ~70, primordial ~25 + dead cfg arms, idle ~25, observe_bootstrap_paging_capabilities ~45, small accessors) | ~500 (liveness read side, rendezvous helpers, lock constructors, root-selection accessors) | Low–medium: primordial.rs is the live carrier; only dead methods, a dead field and no-build cfg arms go. `.text` change expected only from `release_root_residency`'s removal (a trait-impl method production never calls, possibly still emitted) |

Total: about 2,100 lines deleted (up to ~2,600 with §5.2-5.4 as D) and about 4,000 moved under `cfg(test)`; then 97 production-active allows reduce to the K-reasoned few.

Checks per package (as §14.1): fmt, clippy (ratchet rows lowered), kernel-check, host tests, all UI harnesses, the forced-lint rerun showing that package's entries gone, `.text` compared (identical expected for B, C-without-§5.3, D-without-§5.4; explained difference for A, E), then `dev-boot --check` (plain, `--kvm`, `--kvm --smp`) at the end of A and E.
