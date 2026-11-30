extern crate std;

use super::*;
use crate::device::InterruptFinalizer;
use crate::memory::address_region::{
    AddressRegionObjectAuthority, AddressSpaceAuthority, complete_address_region_finalization,
};
use crate::memory::user_range::UserPageChunk;
use crate::memory::usercopy::{PinnedUserBatchPages, PinnedUserPages, UserPageBatchAccess};
use crate::object::ObjectRegistry;
use crate::task::{BlockedOperation, BlockedOperationWinner, TaskAuthority};
use deepwyrm_abi::{DW_RIGHT_DUPLICATE, DW_RIGHT_INSPECT, DW_RIGHT_MODIFY};

/// Mints one real `FinalRelease` by creating an object and dropping its only
/// reference. R5D's queue tests route genuine obligations rather than stand-ins.
fn final_release_for_test<const OBJECTS: usize>(
    registry: &mut ObjectRegistry<OBJECTS>,
    object_type: deepwyrm_abi::DwObjectType,
) -> crate::object::FinalRelease {
    let creation = registry.create(object_type).unwrap();
    let reference = registry.creation_into_handle(creation).unwrap();
    registry
        .release_handle(reference)
        .unwrap()
        .expect("the only reference to a new object finalizes")
}

const BASE: u64 = 0x4000;
const BYTES: usize = 4096;

fn terminal_outcome(
    outcome: (
        DwStatus,
        SyscallControl,
        Option<DeferredCurrentExecutionResources>,
    ),
    status: DwStatus,
    control: SyscallControl,
) -> Option<DeferredCurrentExecutionResources> {
    let (actual_status, actual_control, deferred) = outcome;
    assert_eq!(actual_status, status);
    assert_eq!(actual_control, control);
    assert_eq!(
        deferred.is_some(),
        control == SyscallControl::TerminateCurrent,
        "terminal control and deferred current ownership diverged"
    );
    deferred
}

struct FakeUserMemory {
    bytes: [u8; BYTES],
    deny_read: bool,
    deny_write: bool,
    deny_write_at: Option<u64>,
    owned_outputs: usize,
    validation_process: Option<ProcessKey>,
    validation_process_override: Option<ProcessKey>,
}

struct FakeOwnedOutput {
    range: UserRange,
}

struct FakePinned<'a> {
    memory: &'a mut FakeUserMemory,
}

struct FakePinnedBatch<'a> {
    memory: &'a mut FakeUserMemory,
    ranges: [Option<UserRange>; 3],
}

impl FakeUserMemory {
    fn new() -> Self {
        Self {
            bytes: [0; BYTES],
            deny_read: false,
            deny_write: false,
            deny_write_at: None,
            owned_outputs: 0,
            validation_process: None,
            validation_process_override: None,
        }
    }

    fn offset(address: u64, len: usize) -> usize {
        let offset = usize::try_from(address - BASE).unwrap();
        assert!(offset + len <= BYTES);
        offset
    }

    fn write_is_denied(&self, address: u64, byte_len: u64) -> bool {
        self.deny_write
            || self.deny_write_at.is_some_and(|denied| {
                let end = address
                    .checked_add(byte_len)
                    .expect("fake user write range cannot overflow");
                address <= denied && denied < end
            })
    }
}

impl UserPageAccess for FakeUserMemory {
    type Error = ();
    type Pinned<'a>
        = FakePinned<'a>
    where
        Self: 'a;

    fn pin(&mut self, _range: UserRange) -> Result<Self::Pinned<'_>, Self::Error> {
        Ok(FakePinned { memory: self })
    }
}

impl OwnedUserOutputAccess for FakeUserMemory {
    type OwnedOutput = FakeOwnedOutput;

    fn preflight_owned_output(
        &mut self,
        range: UserRange,
    ) -> Result<Self::OwnedOutput, Self::Error> {
        if !range.access().includes(UserAccess::WRITE)
            || self.write_is_denied(range.start(), range.byte_len())
        {
            return Err(());
        }
        let len = usize::try_from(range.byte_len()).map_err(|_| ())?;
        let _ = Self::offset(range.start(), len);
        self.owned_outputs += 1;
        Ok(FakeOwnedOutput { range })
    }

    fn commit_owned_output(&mut self, output: Self::OwnedOutput, source: &[u8]) {
        assert_eq!(
            usize::try_from(output.range.byte_len()).unwrap(),
            source.len()
        );
        let offset = Self::offset(output.range.start(), source.len());
        self.bytes[offset..offset + source.len()].copy_from_slice(source);
        self.owned_outputs = self
            .owned_outputs
            .checked_sub(1)
            .expect("owned fake output commit underflow");
    }

    fn discard_owned_output(&mut self, _output: Self::OwnedOutput) {
        self.owned_outputs = self
            .owned_outputs
            .checked_sub(1)
            .expect("owned fake output discard underflow");
    }
}

impl crate::arch::x86_64::syscall::UserReturnMappingValidation for FakeUserMemory {
    fn executable_at(&mut self, _instruction_pointer: u64) -> bool {
        true
    }

    fn writable_byte_below(&mut self, _stack_pointer: u64) -> bool {
        true
    }
}

impl crate::arch::x86_64::syscall::ProcessUserReturnMappingValidation for FakeUserMemory {
    fn process_key(&self) -> ProcessKey {
        self.validation_process
            .expect("fake validation process was not selected")
    }
}

impl ThreadStartMappingAccess for FakeUserMemory {
    fn select_process_for_return_validation(
        &mut self,
        process: ProcessKey,
    ) -> Result<(), DwStatus> {
        self.validation_process = Some(self.validation_process_override.unwrap_or(process));
        Ok(())
    }
}

impl UserPageBatchAccess for FakeUserMemory {
    type PinnedBatch<'a>
        = FakePinnedBatch<'a>
    where
        Self: 'a;

    fn pin_batch(
        &mut self,
        ranges: [Option<UserRange>; 3],
    ) -> Result<Self::PinnedBatch<'_>, Self::Error> {
        for left in 0..ranges.len() {
            let Some(left_range) = ranges[left] else {
                continue;
            };
            if left_range.is_empty() {
                continue;
            }
            for right_range in ranges[left + 1..].iter().flatten().copied() {
                if right_range.is_empty() {
                    continue;
                }
                if left_range.start() < right_range.end_exclusive()
                    && right_range.start() < left_range.end_exclusive()
                {
                    return Err(());
                }
            }
        }
        Ok(FakePinnedBatch {
            memory: self,
            ranges,
        })
    }
}

impl PinnedUserPages for FakePinned<'_> {
    type Error = ();

    fn preflight(&mut self, chunk: UserPageChunk) -> Result<(), Self::Error> {
        if self.memory.deny_read && chunk.access().includes(UserAccess::READ) {
            return Err(());
        }
        if chunk.access().includes(UserAccess::WRITE)
            && self
                .memory
                .write_is_denied(chunk.address(), chunk.byte_len())
        {
            return Err(());
        }
        let _ = FakeUserMemory::offset(chunk.address(), usize::try_from(chunk.byte_len()).unwrap());
        Ok(())
    }

    fn read_exact(&mut self, range: UserRange, destination: &mut [u8]) {
        let offset = FakeUserMemory::offset(range.start(), destination.len());
        destination.copy_from_slice(&self.memory.bytes[offset..offset + destination.len()]);
    }

    fn write_exact(&mut self, range: UserRange, source: &[u8]) {
        let offset = FakeUserMemory::offset(range.start(), source.len());
        self.memory.bytes[offset..offset + source.len()].copy_from_slice(source);
    }
}

impl PinnedUserBatchPages for FakePinnedBatch<'_> {
    type Error = ();

    fn preflight(&mut self, index: usize, chunk: UserPageChunk) -> Result<(), Self::Error> {
        let range = self.ranges.get(index).copied().flatten().ok_or(())?;
        if chunk.access().includes(UserAccess::WRITE)
            && self
                .memory
                .write_is_denied(chunk.address(), chunk.byte_len())
        {
            return Err(());
        }
        let end = chunk.address().checked_add(chunk.byte_len()).ok_or(())?;
        if chunk.address() < range.start() || end > range.end_exclusive() {
            return Err(());
        }
        let _ = FakeUserMemory::offset(chunk.address(), usize::try_from(chunk.byte_len()).unwrap());
        Ok(())
    }

    fn write_exact(&mut self, index: usize, range: UserRange, source: &[u8]) {
        let allowed = self.ranges.get(index).copied().flatten().unwrap();
        assert_eq!(range.start(), allowed.start());
        assert!(range.end_exclusive() <= allowed.end_exclusive());
        let offset = FakeUserMemory::offset(range.start(), source.len());
        self.memory.bytes[offset..offset + source.len()].copy_from_slice(source);
    }
}

fn u64_at(memory: &FakeUserMemory, address: u64) -> u64 {
    let offset = FakeUserMemory::offset(address, 8);
    u64::from_le_bytes(memory.bytes[offset..offset + 8].try_into().unwrap())
}

fn u32_at(memory: &FakeUserMemory, address: u64) -> u32 {
    let offset = FakeUserMemory::offset(address, 4);
    u32::from_le_bytes(memory.bytes[offset..offset + 4].try_into().unwrap())
}

fn write_handle_transfer(
    memory: &mut FakeUserMemory,
    address: u64,
    record: deepwyrm_abi::DwHandleTransferV1,
) {
    let offset = FakeUserMemory::offset(address, deepwyrm_abi::DW_HANDLE_TRANSFER_V1_SIZE as usize);
    memory.bytes[offset..offset + 8].copy_from_slice(&record.handle.0.to_le_bytes());
    memory.bytes[offset + 8..offset + 16].copy_from_slice(&record.requested_rights.0.to_le_bytes());
    memory.bytes[offset + 16..offset + 20].copy_from_slice(&record.operation.0.to_le_bytes());
    memory.bytes[offset + 20..offset + 24].copy_from_slice(&record.reserved0.to_le_bytes());
    memory.bytes[offset + 24..offset + 32].copy_from_slice(&record.reserved[0].to_le_bytes());
    memory.bytes[offset + 32..offset + 40].copy_from_slice(&record.reserved[1].to_le_bytes());
}

#[test]
fn abi_get_info_reports_size_and_writes_only_after_pointer_validation() {
    let mut user = FakeUserMemory::new();
    assert_eq!(
        abi_get_info_with_features(
            &mut user,
            DwUserAddress(BASE + 0x100),
            8,
            DwUserAddress(BASE + 0x20),
            0,
        ),
        DW_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(
        u64_at(&user, BASE + 0x20),
        u64::from(deepwyrm_abi::DW_ABI_INFO_V1_SIZE)
    );
    assert_eq!(&user.bytes[0x100..0x140], &[0; 64]);

    user.deny_write = true;
    let before = user.bytes;
    assert_eq!(
        abi_get_info_with_features(
            &mut user,
            DwUserAddress(BASE + 0x100),
            64,
            DwUserAddress(BASE + 0x20),
            0,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(user.bytes, before);
}

#[test]
fn kernel_get_limits_shares_the_discovery_contract() {
    let limits = deepwyrm_abi::DwKernelLimitsV1 {
        size: deepwyrm_abi::DW_KERNEL_LIMITS_V1_SIZE,
        version: 1,
        handles_per_process: 96,
        ..Default::default()
    };
    let mut user = FakeUserMemory::new();
    assert_eq!(
        kernel_get_limits_with(
            &mut user,
            DwUserAddress(BASE + 0x100),
            64,
            DwUserAddress(BASE + 0x20),
            &limits,
        ),
        DW_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(u64_at(&user, BASE + 0x20), 96);
    assert_eq!(&user.bytes[0x100..0x160], &[0; 96]);

    assert_eq!(
        kernel_get_limits_with(
            &mut user,
            DwUserAddress(BASE + 0x100),
            96,
            DwUserAddress(BASE + 0x20),
            &limits,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(&user.bytes[0x100..0x104], &96_u32.to_le_bytes());
    assert_eq!(&user.bytes[0x108..0x10c], &96_u32.to_le_bytes());

    user.deny_write = true;
    let before = user.bytes;
    assert_eq!(
        kernel_get_limits_with(
            &mut user,
            DwUserAddress(BASE + 0x200),
            96,
            DwUserAddress(BASE + 0x20),
            &limits,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(user.bytes, before);
}

#[test]
fn clock_get_validates_domain_and_output_before_reading_clock() {
    let mut user = FakeUserMemory::new();
    let mut called = false;
    assert_eq!(
        clock_get_with(
            &mut user,
            deepwyrm_abi::DW_CLOCK_BOOTTIME,
            DwUserAddress(BASE + 0x40),
            || {
                called = true;
                Ok(1)
            },
        ),
        DW_STATUS_NOT_SUPPORTED
    );
    assert!(!called);

    user.deny_write = true;
    assert_eq!(
        clock_get_with(
            &mut user,
            deepwyrm_abi::DW_CLOCK_MONOTONIC_ACTIVE,
            DwUserAddress(BASE + 0x40),
            || {
                called = true;
                Ok(2)
            },
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert!(!called);
    user.deny_write = false;
    assert_eq!(
        clock_get_with(
            &mut user,
            deepwyrm_abi::DW_CLOCK_MONOTONIC_ACTIVE,
            DwUserAddress(BASE + 0x40),
            || Ok(0x1122_3344_5566_7788),
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(u64_at(&user, BASE + 0x40), 0x1122_3344_5566_7788);
}

#[test]
fn atomic_wake_zero_count_preserves_address_key_output_and_dispatch_order() {
    use std::cell::RefCell;

    let mut user = FakeUserMemory::new();
    let trace = RefCell::new(std::vec::Vec::new());
    let out_woken = BASE + 0x80;
    user.bytes[FakeUserMemory::offset(out_woken, 4)..FakeUserMemory::offset(out_woken, 4) + 4]
        .fill(0xa5);

    assert_eq!(
        atomic_wake_with(
            &mut user,
            DwUserAddress(BASE + 0x40),
            0,
            DwUserAddress(out_woken),
            |_, address| {
                trace.borrow_mut().push("pin");
                assert_eq!(address, DwUserAddress(BASE + 0x40));
                Ok(0x11_u32)
            },
            |address, pin| {
                trace.borrow_mut().push("key");
                assert_eq!(address, DwUserAddress(BASE + 0x40));
                assert_eq!(*pin, 0x11);
                Ok(0x22_u32)
            },
            |_, pin| {
                trace.borrow_mut().push("release");
                assert_eq!(pin, 0x11);
            },
            |key, count| {
                trace.borrow_mut().push("wake");
                assert_eq!(key, 0x22);
                assert_eq!(count, 0);
                Ok(0)
            },
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(&*trace.borrow(), &["pin", "key", "wake", "release"]);
    assert_eq!(u32_at(&user, out_woken), 0);
    assert_eq!(user.owned_outputs, 0);
}

#[test]
fn atomic_wake_validation_failures_release_pins_without_wake_or_copyout() {
    use std::cell::RefCell;

    // A zero count is not a shortcut: the address pin, key, output range and
    // output preflight are validated exactly as for a nonzero count.
    for count in [0_u32, 1] {
        let out_woken = BASE + 0x80;

        let mut user = FakeUserMemory::new();
        user.bytes[FakeUserMemory::offset(out_woken, 4)..FakeUserMemory::offset(out_woken, 4) + 4]
            .fill(0xa5);
        let trace = RefCell::new(std::vec::Vec::new());
        assert_eq!(
            atomic_wake_with(
                &mut user,
                DwUserAddress(BASE + 0x40),
                count,
                DwUserAddress(out_woken),
                |_, _| {
                    trace.borrow_mut().push("pin");
                    Err::<u32, _>(DW_STATUS_BAD_ADDRESS)
                },
                |_, _| {
                    trace.borrow_mut().push("key");
                    Ok(0_u32)
                },
                |_, _| trace.borrow_mut().push("release"),
                |_, _| {
                    trace.borrow_mut().push("wake");
                    Ok(1)
                },
            ),
            DW_STATUS_BAD_ADDRESS
        );
        assert_eq!(&*trace.borrow(), &["pin"]);
        assert_eq!(
            &user.bytes[FakeUserMemory::offset(out_woken, 4)..][..4],
            &[0xa5; 4]
        );

        let trace = RefCell::new(std::vec::Vec::new());
        assert_eq!(
            atomic_wake_with(
                &mut user,
                DwUserAddress(BASE + 0x40),
                count,
                DwUserAddress(out_woken),
                |_, _| {
                    trace.borrow_mut().push("pin");
                    Ok(0x11_u32)
                },
                |_, _| {
                    trace.borrow_mut().push("key");
                    Err::<u32, _>(DW_STATUS_BAD_ADDRESS)
                },
                |_, pin| {
                    trace.borrow_mut().push("release");
                    assert_eq!(pin, 0x11);
                },
                |_, _| {
                    trace.borrow_mut().push("wake");
                    Ok(1)
                },
            ),
            DW_STATUS_BAD_ADDRESS
        );
        assert_eq!(&*trace.borrow(), &["pin", "key", "release"]);
        assert_eq!(
            &user.bytes[FakeUserMemory::offset(out_woken, 4)..][..4],
            &[0xa5; 4]
        );

        for denied_output in [DwUserAddress(out_woken + 1), DwUserAddress(out_woken)] {
            user.deny_write_at = (denied_output == DwUserAddress(out_woken)).then_some(out_woken);
            let trace = RefCell::new(std::vec::Vec::new());
            assert_eq!(
                atomic_wake_with(
                    &mut user,
                    DwUserAddress(BASE + 0x40),
                    count,
                    denied_output,
                    |_, _| {
                        trace.borrow_mut().push("pin");
                        Ok(0x11_u32)
                    },
                    |_, _| {
                        trace.borrow_mut().push("key");
                        Ok(0x22_u32)
                    },
                    |_, pin| {
                        trace.borrow_mut().push("release");
                        assert_eq!(pin, 0x11);
                    },
                    |_, _| {
                        trace.borrow_mut().push("wake");
                        Ok(1)
                    },
                ),
                DW_STATUS_BAD_ADDRESS
            );
            assert_eq!(&*trace.borrow(), &["pin", "key", "release"]);
            assert_eq!(
                &user.bytes[FakeUserMemory::offset(out_woken, 4)..][..4],
                &[0xa5; 4]
            );
            assert_eq!(user.owned_outputs, 0);
        }
    }
}

#[test]
fn atomic_wake_failure_discards_output_and_success_commits_exact_count() {
    use std::cell::RefCell;

    let mut user = FakeUserMemory::new();
    let out_woken = BASE + 0x80;
    user.bytes[FakeUserMemory::offset(out_woken, 4)..FakeUserMemory::offset(out_woken, 4) + 4]
        .fill(0xa5);
    let trace = RefCell::new(std::vec::Vec::new());
    assert_eq!(
        atomic_wake_with(
            &mut user,
            DwUserAddress(BASE + 0x40),
            3,
            DwUserAddress(out_woken),
            |_, _| {
                trace.borrow_mut().push("pin");
                Ok(0x11_u32)
            },
            |_, _| {
                trace.borrow_mut().push("key");
                Ok(0x22_u32)
            },
            |_, _| trace.borrow_mut().push("release"),
            |key, count| {
                trace.borrow_mut().push("wake");
                assert_eq!((key, count), (0x22, 3));
                Err(DW_STATUS_BAD_STATE)
            },
        ),
        DW_STATUS_BAD_STATE
    );
    assert_eq!(&*trace.borrow(), &["pin", "key", "wake", "release"]);
    assert_eq!(
        &user.bytes[FakeUserMemory::offset(out_woken, 4)..][..4],
        &[0xa5; 4]
    );
    assert_eq!(user.owned_outputs, 0);

    assert_eq!(
        atomic_wake_with(
            &mut user,
            DwUserAddress(BASE + 0x40),
            3,
            DwUserAddress(out_woken),
            |_, _| Ok(0x11_u32),
            |_, _| Ok(0x22_u32),
            |_, pin| assert_eq!(pin, 0x11),
            |key, count| {
                assert_eq!((key, count), (0x22, 3));
                Ok(2)
            },
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(u32_at(&user, out_woken), 2);
    assert_eq!(user.owned_outputs, 0);
}

type Tasks = TaskAuthority<2, 2, 2, 8>;

fn process_fixture() -> (ObjectRegistry<16>, Tasks, ProcessKey, DwHandle) {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    assert!(registry.release_internal(root_owner).unwrap().is_none());
    let rights = DwRights(DW_RIGHT_DUPLICATE.0 | DW_RIGHT_INSPECT.0 | DW_RIGHT_MODIFY.0);
    let handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(process_ref, rights)
        .unwrap();
    (registry, tasks, process, handle)
}

#[test]
fn event_create_preflights_output_before_object_and_handle_publication() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_EVENT, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let events = EventAuthority::<2>::new();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let requested = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0);
    let generations = registry.test_slot_generations();
    let handle_count = tasks.process_handle_count(process).unwrap();

    user.deny_write = true;
    assert_eq!(
        event_create(
            &mut user,
            &mut registry,
            &events,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(registry.test_slot_generations(), generations);
    assert_eq!(tasks.process_handle_count(process).unwrap(), handle_count);

    user.deny_write = false;
    assert_eq!(
        event_create(
            &mut user,
            &mut registry,
            &events,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let event = DwHandle(u64_at(&user, BASE + 0x180));
    assert_ne!(event.0, 0);
    assert_eq!(
        tasks.process_handle_count(process).unwrap(),
        handle_count + 1
    );

    let waits = WaitRegistry::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    assert_eq!(
        event_signal(
            &mut registry,
            &events,
            &waits,
            &tasks,
            &execution,
            process,
            event,
            deepwyrm_abi::DwSignals(0),
            deepwyrm_abi::DW_SIGNAL_SIGNALED,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        event,
        DW_OBJECT_TYPE_EVENT,
        DW_RIGHT_SIGNAL,
    )
    .unwrap();
    let key = EventKey::from_object_id(pin.id());
    assert_eq!(
        events.current_signals(key).unwrap(),
        deepwyrm_abi::DW_SIGNAL_SIGNALED
    );
    release_lookup_pin(&mut registry, pin, &mut cleanup);

    assert_eq!(
        event_signal(
            &mut registry,
            &events,
            &waits,
            &tasks,
            &execution,
            process,
            event,
            deepwyrm_abi::DW_SIGNAL_SIGNALED,
            deepwyrm_abi::DwSignals(0),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        event,
        DW_OBJECT_TYPE_EVENT,
        DW_RIGHT_SIGNAL,
    )
    .unwrap();
    let key = EventKey::from_object_id(pin.id());
    assert_eq!(
        events.current_signals(key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );
    release_lookup_pin(&mut registry, pin, &mut cleanup);

    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, event, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        assert_eq!(release.object_type(), DW_OBJECT_TYPE_EVENT);
        let finalization = events.take_finalization(release).unwrap();
        crate::wait::complete_event_finalization(&mut registry, finalization);
    }
}

fn install_event_for_test<const EVENTS: usize>(
    registry: &mut ObjectRegistry<16>,
    tasks: &mut Tasks,
    process: ProcessKey,
    events: &EventAuthority<EVENTS>,
    rights: DwRights,
) -> DwHandle {
    let (_key, reference) = events.create_event(registry).unwrap();
    tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, rights)
        .unwrap()
}

fn close_event_for_test<const EVENTS: usize>(
    registry: &mut ObjectRegistry<16>,
    tasks: &mut Tasks,
    process: ProcessKey,
    events: &EventAuthority<EVENTS>,
    handle: DwHandle,
) {
    let release = tasks
        .process_handles_mut(process)
        .unwrap()
        .close(registry, handle)
        .unwrap()
        .unwrap();
    let finalization = events.take_finalization(release).unwrap();
    crate::wait::complete_event_finalization(registry, finalization);
}

fn close_channel_for_test<
    const OBJECTS: usize,
    const PAIRS: usize,
    const DEPTH: usize,
    const WAITERS: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &mut Tasks,
    process: ProcessKey,
    channels: &ChannelAuthority<PAIRS, DEPTH>,
    waits: &WaitRegistry<WAITERS>,
    handle: DwHandle,
) {
    let release = tasks
        .process_handles_mut(process)
        .unwrap()
        .close(registry, handle)
        .unwrap()
        .unwrap();
    let mut wakes = crate::wait::WakeBatch::empty();
    let finalization = channels
        .take_finalization(release, waits, &mut wakes)
        .unwrap();
    let releases = crate::ipc::collect_channel_releases(registry, finalization);
    assert_eq!(wakes.len(), 0);
    assert!(releases.into_iter().flatten().next().is_none());
}

fn create_channel_pair_for_test<const PAIRS: usize, const DEPTH: usize>(
    user: &mut FakeUserMemory,
    registry: &mut ObjectRegistry<16>,
    channels: &ChannelAuthority<PAIRS, DEPTH>,
    tasks: &mut Tasks,
    process: ProcessKey,
    rights: DwRights,
    first_output: u64,
) -> [DwHandle; 2] {
    assert_eq!(
        channel_create(
            user,
            registry,
            channels,
            tasks,
            process,
            rights,
            DwUserAddress(first_output),
            DwUserAddress(first_output + 8),
        ),
        DW_STATUS_SUCCESS
    );
    [
        DwHandle(u64_at(user, first_output)),
        DwHandle(u64_at(user, first_output + 8)),
    ]
}

fn complete_channel_cleanup_for_test<
    const PAIRS: usize,
    const DEPTH: usize,
    const WAITERS: usize,
>(
    registry: &mut ObjectRegistry<16>,
    channels: &ChannelAuthority<PAIRS, DEPTH>,
    waits: &WaitRegistry<WAITERS>,
    mut cleanup: CleanupQueue<16>,
) {
    let mut pending = std::vec::Vec::new();
    while let Some(release) = cleanup.pop() {
        pending.push(release);
    }
    while let Some(release) = pending.pop() {
        assert_eq!(release.object_type(), deepwyrm_abi::DW_OBJECT_TYPE_CHANNEL);
        let mut wakes = crate::wait::WakeBatch::empty();
        let finalization = channels
            .take_finalization(release, waits, &mut wakes)
            .unwrap();
        let releases = crate::ipc::collect_channel_releases(registry, finalization);
        assert_eq!(wakes.len(), 0);
        pending.extend(releases.into_iter().flatten());
    }
}

#[test]
fn channel_create_preflights_both_outputs_before_pair_publication() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0);
    let generations = registry.test_slot_generations();
    let before = tasks.process_handle_count(process).unwrap();

    user.deny_write = true;
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(registry.test_slot_generations(), generations);
    assert_eq!(tasks.process_handle_count(process).unwrap(), before);

    user.deny_write = false;
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x180),
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(registry.test_slot_generations(), generations);
    assert_eq!(tasks.process_handle_count(process).unwrap(), before);

    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    assert_ne!(endpoint0, endpoint1);
    assert_eq!(tasks.process_handle_count(process).unwrap(), before + 2);

    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert!(cleanup.is_empty());
}

#[test]
fn channel_create_pair_capacity_failure_cancels_destination_permits() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let unavailable = ChannelAuthority::<1, 4>::new();
    let channels = ChannelAuthority::<1, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0);
    let [blocking0, blocking1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &unavailable,
        &mut tasks,
        process,
        requested,
        BASE + 0x140,
    );
    let before = tasks.process_handle_count(process).unwrap();

    for _ in 0..3 {
        assert_eq!(
            channel_create(
                &mut user,
                &mut registry,
                &unavailable,
                &mut tasks,
                process,
                requested,
                DwUserAddress(BASE + 0x180),
                DwUserAddress(BASE + 0x188),
            ),
            DW_STATUS_NO_RESOURCES
        );
        assert_eq!(tasks.process_handle_count(process).unwrap(), before);
    }

    let [endpoint0, endpoint1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        requested,
        BASE + 0x180,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &unavailable,
        &waits,
        blocking0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &unavailable,
        &waits,
        blocking1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut CleanupQueue::new(),
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_send_receive_and_buffer_too_small_are_transactional() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0);
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let input = FakeUserMemory::offset(BASE + 0x300, 6);
    user.bytes[input..input + 6].copy_from_slice(b"dragon");
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x300),
            6,
            DwUserAddress(0),
            0,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );

    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(0),
            4,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(u32_at(&user, BASE + 0x500 + 8), 0);
    assert_eq!(u32_at(&user, BASE + 0x500 + 16), 6);

    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            // Only the six bytes in the reserved head need to be pinned. The
            // caller-declared capacity extends beyond FakeUserMemory and would
            // fail if receive incorrectly preflighted the whole capacity.
            DwUserAddress(BASE + BYTES as u64 - 6),
            8,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let output = FakeUserMemory::offset(BASE + BYTES as u64 - 6, 6);
    assert_eq!(&user.bytes[output..output + 6], b"dragon");
    assert_eq!(u32_at(&user, BASE + 0x500 + 8), 6);
    assert_eq!(u32_at(&user, BASE + 0x500 + 16), 6);

    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_send_reports_peer_closed_after_peer_finalization() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0);
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    let input = FakeUserMemory::offset(BASE + 0x300, 1);
    user.bytes[input] = 0x5a;
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x300),
            1,
            DwUserAddress(0),
            0,
            0,
            &mut cleanup,
        ),
        DW_STATUS_PEER_CLOSED
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn retired_channel_generations_cannot_mutate_reused_endpoint_state() {
    use deepwyrm_abi::{
        DW_DEADLINE_NOW, DW_HANDLE_INVALID, DW_RIGHT_READ, DW_RIGHT_WAIT, DW_RIGHT_WRITE,
        DW_SIGNAL_READABLE, DW_SIGNAL_WRITABLE,
    };

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let mut user = FakeUserMemory::new();
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_WAIT.0);
    let retired_payloads = [
        std::vec![0x31_u8; 48],
        std::vec![0x52_u8; 160],
        std::vec![0x73_u8; 192],
    ];
    let replacement_probe = std::vec![0x94_u8; 64];
    let mut retired: std::vec::Vec<([DwHandle; 2], [ChannelEndpointKey; 2], [u64; 2])> =
        std::vec::Vec::new();

    for generation_index in 0..=retired_payloads.len() {
        let payload = retired_payloads
            .get(generation_index)
            .unwrap_or(&replacement_probe);
        let output = BASE + 0x180;
        assert_eq!(
            channel_create(
                &mut user,
                &mut registry,
                &channels,
                &mut tasks,
                process,
                requested,
                DwUserAddress(output),
                DwUserAddress(output + 8),
            ),
            DW_STATUS_SUCCESS
        );
        let handles = [
            DwHandle(u64_at(&user, output)),
            DwHandle(u64_at(&user, output + 8)),
        ];
        let objects = handles.map(|handle| {
            inspect_current_object_id(&tasks, process, handle, DW_OBJECT_TYPE_CHANNEL, DwRights(0))
                .unwrap()
        });
        let keys = objects.map(ChannelEndpointKey::from_object_id);
        let identities = objects.map(|object| object.evidence_identity());

        if let Some((prior_handles, _, prior_identities)) = retired.last() {
            for side in 0..2 {
                assert_eq!(handles[side].0 as u32, prior_handles[side].0 as u32);
                assert!(handles[side].0 >> 32 > prior_handles[side].0 >> 32);
                assert_eq!(identities[side] as u32, prior_identities[side] as u32);
                assert!(identities[side] >> 32 > prior_identities[side] >> 32);
            }
        }

        let empty_signals = [
            channels.current_signals(keys[0]).unwrap(),
            channels.current_signals(keys[1]).unwrap(),
        ];
        assert_eq!(empty_signals, [DW_SIGNAL_WRITABLE, DW_SIGNAL_WRITABLE]);
        assert_eq!(
            channels.peek_receive(keys[1]),
            Err(ChannelError::WouldBlock)
        );
        let handle_count = tasks.process_handle_count(process).unwrap();
        let object_generations = registry.test_slot_generations();

        for (retired_handles, retired_keys, _) in &retired {
            let input = BASE + 0x300;
            let input_start = FakeUserMemory::offset(input, payload.len());
            user.bytes[input_start..input_start + payload.len()].copy_from_slice(payload);
            let mut stale_cleanup = CleanupQueue::<16>::new();
            assert_eq!(
                channel_send(
                    &mut user,
                    &mut staging,
                    &mut registry,
                    &channels,
                    &waits,
                    &mut tasks,
                    &execution,
                    process,
                    retired_handles[0],
                    DwUserAddress(input),
                    u32::try_from(payload.len()).unwrap(),
                    DwUserAddress(0),
                    0,
                    0,
                    &mut stale_cleanup,
                ),
                DW_STATUS_BAD_HANDLE
            );

            let receive_result = BASE + 0x600;
            let receive_start =
                FakeUserMemory::offset(receive_result, DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize);
            user.bytes[receive_start..receive_start + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
                .fill(0xa5);
            assert_eq!(
                channel_receive(
                    &mut user,
                    &mut staging,
                    &mut registry,
                    &channels,
                    &waits,
                    &mut tasks,
                    &execution,
                    process,
                    retired_handles[1],
                    DwUserAddress(BASE + 0x800),
                    DW_CHANNEL_MAX_PAYLOAD,
                    DwUserAddress(0),
                    0,
                    DwUserAddress(receive_result),
                    &mut stale_cleanup,
                ),
                DW_STATUS_BAD_HANDLE
            );
            assert!(
                user.bytes
                    [receive_start..receive_start + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
                    .iter()
                    .all(|byte| *byte == 0xa5)
            );

            let wait_result = BASE + 0x700;
            let wait_start = FakeUserMemory::offset(wait_result, DW_WAIT_RESULT_V1_SIZE as usize);
            user.bytes[wait_start..wait_start + DW_WAIT_RESULT_V1_SIZE as usize].fill(0x5a);
            assert_eq!(
                wait_one_syscall(
                    &mut user,
                    &mut registry,
                    &mut tasks,
                    &events,
                    &timers,
                    &channels,
                    &waits,
                    &execution,
                    &mut operations,
                    None,
                    process,
                    thread,
                    retired_handles[1],
                    DW_SIGNAL_READABLE,
                    DW_DEADLINE_NOW,
                    DwUserAddress(wait_result),
                ),
                WaitSyscallAction::Returning(DW_STATUS_BAD_HANDLE)
            );
            assert!(
                user.bytes[wait_start..wait_start + DW_WAIT_RESULT_V1_SIZE as usize]
                    .iter()
                    .all(|byte| *byte == 0x5a)
            );
            assert_eq!(user.owned_outputs, 0);
            assert!(!operations.contains_thread(thread));
            assert_eq!(waits.len(), 0);

            assert!(matches!(
                channels.send(retired_keys[0], payload, &waits),
                Err(ChannelError::InvalidEndpoint)
            ));
            assert_eq!(
                channels.current_signals(retired_keys[1]),
                Err(ChannelError::InvalidEndpoint)
            );
            assert_eq!(
                channels.peek_receive(keys[1]),
                Err(ChannelError::WouldBlock)
            );
            assert_eq!(channels.current_signals(keys[0]).unwrap(), empty_signals[0]);
            assert_eq!(channels.current_signals(keys[1]).unwrap(), empty_signals[1]);
            assert_eq!(tasks.process_handle_count(process).unwrap(), handle_count);
            assert_eq!(registry.test_slot_generations(), object_generations);
            assert!(stale_cleanup.is_empty());
        }

        if generation_index < retired_payloads.len() {
            let input = BASE + 0x300;
            let input_start = FakeUserMemory::offset(input, payload.len());
            user.bytes[input_start..input_start + payload.len()].copy_from_slice(payload);
            let mut cleanup = CleanupQueue::<16>::new();
            assert_eq!(
                channel_send(
                    &mut user,
                    &mut staging,
                    &mut registry,
                    &channels,
                    &waits,
                    &mut tasks,
                    &execution,
                    process,
                    handles[0],
                    DwUserAddress(input),
                    u32::try_from(payload.len()).unwrap(),
                    DwUserAddress(0),
                    0,
                    0,
                    &mut cleanup,
                ),
                DW_STATUS_SUCCESS
            );
            assert_ne!(
                channels.current_signals(keys[1]).unwrap().0 & DW_SIGNAL_READABLE.0,
                0
            );
            assert!(cleanup.is_empty());
            retired.push((handles, keys, identities));
        }
        close_channel_for_test(
            &mut registry,
            &mut tasks,
            process,
            &channels,
            &waits,
            handles[1],
        );
        close_channel_for_test(
            &mut registry,
            &mut tasks,
            process,
            &channels,
            &waits,
            handles[0],
        );
        assert_eq!(
            retired.len(),
            generation_index.min(retired_payloads.len() - 1) + 1
        );
    }

    assert_eq!(retired.len(), 3);
    assert!(retired.iter().all(|(handles, _, _)| {
        handles[0] != DW_HANDLE_INVALID && handles[1] != DW_HANDLE_INVALID
    }));
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert!(cleanup.is_empty());
}

#[test]
fn timer_syscalls_preserve_validation_rights_and_level_state() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_OBJECT_TYPE_TIMER, DW_RIGHT_MODIFY, DW_RIGHT_WAIT,
        DW_SIGNAL_SIGNALED, DwRights,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let timers = TimerAuthority::<2>::new();
    let waits = WaitRegistry::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut deadlines = AdapterTimerDeadline::<2>::new(10);
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let out = DwUserAddress(BASE + 0x1c0);
    let generations = registry.test_slot_generations();

    user.deny_write = true;
    assert_eq!(
        timer_create(
            &mut user,
            &mut registry,
            &timers,
            &mut tasks,
            process,
            DwRights(0),
            out,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(registry.test_slot_generations(), generations);

    let full_rights = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_MODIFY.0);
    assert_eq!(
        timer_create(
            &mut user,
            &mut registry,
            &timers,
            &mut tasks,
            process,
            full_rights,
            out,
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(registry.test_slot_generations(), generations);

    user.deny_write = false;
    assert_eq!(
        timer_create(
            &mut user,
            &mut registry,
            &timers,
            &mut tasks,
            process,
            full_rights,
            out,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let timer = DwHandle(u64_at(&user, out.0));
    let timer_pin = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            timer,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_TIMER),
            DW_RIGHT_WAIT,
        )
        .unwrap();
    let timer_key = TimerKey::from_object_id(timer_pin.object_id());
    release_lookup_pin(&mut registry, timer_pin.into_internal(), &mut cleanup);
    assert_eq!(
        timers.current_signals(timer_key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );

    assert_eq!(
        timer_set(
            &mut registry,
            &timers,
            &mut deadlines,
            &waits,
            &tasks,
            &execution,
            process,
            DwHandle(u64::MAX),
            DW_DEADLINE_INFINITE,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        timer_set(
            &mut registry,
            &timers,
            &mut deadlines,
            &waits,
            &tasks,
            &execution,
            process,
            process_handle,
            deepwyrm_abi::DwDeadline(100),
            &mut cleanup,
        ),
        DW_STATUS_WRONG_OBJECT_TYPE
    );
    assert_eq!(
        timer_set(
            &mut registry,
            &timers,
            &mut deadlines,
            &waits,
            &tasks,
            &execution,
            process,
            timer,
            deepwyrm_abi::DwDeadline(100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        timers.current_signals(timer_key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );
    assert_eq!(deadlines.queue.earliest(), Some(100));

    assert_eq!(
        timer_set(
            &mut registry,
            &timers,
            &mut deadlines,
            &waits,
            &tasks,
            &execution,
            process,
            timer,
            deepwyrm_abi::DwDeadline(10),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        timers.current_signals(timer_key).unwrap(),
        DW_SIGNAL_SIGNALED
    );
    assert_eq!(deadlines.queue.earliest(), None);
    assert_eq!(
        timer_cancel(
            &mut registry,
            &timers,
            &mut deadlines,
            &tasks,
            process,
            timer,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        timers.current_signals(timer_key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );

    let second_out = DwUserAddress(BASE + 0x1d0);
    assert_eq!(
        timer_create(
            &mut user,
            &mut registry,
            &timers,
            &mut tasks,
            process,
            DW_RIGHT_WAIT,
            second_out,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let wait_only = DwHandle(u64_at(&user, second_out.0));
    assert_eq!(
        timer_set(
            &mut registry,
            &timers,
            &mut deadlines,
            &waits,
            &tasks,
            &execution,
            process,
            wait_only,
            deepwyrm_abi::DwDeadline(200),
            &mut cleanup,
        ),
        DW_STATUS_ACCESS_DENIED
    );

    for handle in [timer, wait_only] {
        let release = tasks
            .process_handles_mut(process)
            .unwrap()
            .close(&mut registry, handle)
            .unwrap()
            .expect("unarmed Timer handle is final");
        let finalization = timers.take_finalization(release, &mut deadlines).unwrap();
        crate::time::complete_timer_finalization(&mut registry, finalization);
    }
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

struct NativeTimerHarness<'a> {
    user: &'a mut FakeUserMemory,
    registry: &'a mut ObjectRegistry<16>,
    timers: &'a TimerAuthority<2>,
    deadlines: &'a mut AdapterTimerDeadline<2>,
    waits: &'a WaitRegistry<2>,
    tasks: &'a mut Tasks,
    execution: &'a ExecutionDomain<1>,
    process: ProcessKey,
    cleanup: &'a mut CleanupQueue<16>,
}

impl crate::syscall::native::NativeSyscallHandler for NativeTimerHarness<'_> {
    fn handle(
        &mut self,
        request: crate::syscall::native::NativeSyscallRequest,
    ) -> crate::syscall::native::NativeSyscallResult {
        let status = match request {
            crate::syscall::native::NativeSyscallRequest::TimerCreate {
                requested_rights,
                out_timer,
            } => timer_create(
                self.user,
                self.registry,
                self.timers,
                self.tasks,
                self.process,
                requested_rights,
                out_timer,
                self.cleanup,
            ),
            crate::syscall::native::NativeSyscallRequest::TimerSet { timer, deadline } => {
                timer_set(
                    self.registry,
                    self.timers,
                    self.deadlines,
                    self.waits,
                    self.tasks,
                    self.execution,
                    self.process,
                    timer,
                    deadline,
                    self.cleanup,
                )
            }
            crate::syscall::native::NativeSyscallRequest::TimerCancel { timer } => timer_cancel(
                self.registry,
                self.timers,
                self.deadlines,
                self.tasks,
                self.process,
                timer,
                self.cleanup,
            ),
            _ => panic!("native F8 harness received a non-Timer request"),
        };
        crate::syscall::native::NativeSyscallResult::returning(status)
    }
}

#[test]
fn native_timer_ids_route_through_real_timer_transactions() {
    use deepwyrm_abi::{DW_RIGHT_MODIFY, DW_RIGHT_WAIT, DwKnownSyscall, DwRights};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let timers = TimerAuthority::<2>::new();
    let waits = WaitRegistry::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut deadlines = AdapterTimerDeadline::<2>::new(10);
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let out = BASE + 0x1e0;

    {
        let mut harness = NativeTimerHarness {
            user: &mut user,
            registry: &mut registry,
            timers: &timers,
            deadlines: &mut deadlines,
            waits: &waits,
            tasks: &mut tasks,
            execution: &execution,
            process,
            cleanup: &mut cleanup,
        };
        let create = crate::syscall::native::dispatch_native(
            &mut harness,
            DwKnownSyscall::TimerCreate.id(),
            crate::syscall::RawSyscallArguments::new([
                DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_MODIFY.0).0,
                out,
                0,
                0,
                0,
                0,
            ]),
        );
        assert_eq!(create.status, DW_STATUS_SUCCESS);
        assert_eq!(create.control, SyscallControl::ReturnToCaller);
    }
    let timer = DwHandle(u64_at(&user, out));

    {
        let mut harness = NativeTimerHarness {
            user: &mut user,
            registry: &mut registry,
            timers: &timers,
            deadlines: &mut deadlines,
            waits: &waits,
            tasks: &mut tasks,
            execution: &execution,
            process,
            cleanup: &mut cleanup,
        };
        for (syscall, arguments) in [
            (DwKnownSyscall::TimerSet, [timer.0, 100, 0, 0, 0, 0]),
            (DwKnownSyscall::TimerSet, [timer.0, 10, 0, 0, 0, 0]),
            (DwKnownSyscall::TimerCancel, [timer.0, 0, 0, 0, 0, 0]),
        ] {
            let result = crate::syscall::native::dispatch_native(
                &mut harness,
                syscall.id(),
                crate::syscall::RawSyscallArguments::new(arguments),
            );
            assert_eq!(result.status, DW_STATUS_SUCCESS, "{syscall:?}");
            assert_eq!(result.control, SyscallControl::ReturnToCaller);
        }
    }

    let release = tasks
        .process_handles_mut(process)
        .unwrap()
        .close(&mut registry, timer)
        .unwrap()
        .expect("native Timer handle is final");
    let finalization = timers.take_finalization(release, &mut deadlines).unwrap();
    crate::time::complete_timer_finalization(&mut registry, finalization);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn event_signal_rejects_invalid_masks_and_missing_signal_right_before_mutation() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_EVENT, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let events = EventAuthority::<1>::new();
    let waits = WaitRegistry::<1>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let (key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DW_RIGHT_WAIT)
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();

    assert_eq!(
        event_signal(
            &mut registry,
            &events,
            &waits,
            &tasks,
            &execution,
            process,
            DwHandle(u64::MAX),
            deepwyrm_abi::DwSignals(0),
            deepwyrm_abi::DwSignals(0),
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        events.current_signals(key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );

    assert_eq!(
        event_signal(
            &mut registry,
            &events,
            &waits,
            &tasks,
            &execution,
            process,
            event,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &mut cleanup,
        ),
        DW_STATUS_ACCESS_DENIED
    );
    assert_eq!(
        events.current_signals(key).unwrap(),
        deepwyrm_abi::DwSignals(0)
    );

    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, event, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        assert_eq!(release.object_type(), DW_OBJECT_TYPE_EVENT);
        let finalization = events.take_finalization(release).unwrap();
        crate::wait::complete_event_finalization(&mut registry, finalization);
    }
}

#[test]
fn duplicate_does_not_mutate_handle_table_until_output_is_preflighted() {
    let (mut registry, mut tasks, process, source) = process_fixture();
    let mut user = FakeUserMemory::new();
    user.deny_write = true;
    let before = tasks.process_handle_count(process).unwrap();
    assert_eq!(
        handle_duplicate(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            source,
            DW_RIGHT_INSPECT,
            DwUserAddress(BASE + 0x80),
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(tasks.process_handle_count(process).unwrap(), before);
    user.deny_write = false;
    assert_eq!(
        handle_duplicate(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            source,
            DW_RIGHT_INSPECT,
            DwUserAddress(BASE + 0x80),
        ),
        DW_STATUS_SUCCESS
    );
    let duplicate = DwHandle(u64_at(&user, BASE + 0x80));
    assert_ne!(duplicate.0, 0);
    assert_eq!(tasks.process_handle_count(process).unwrap(), before + 1);

    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, duplicate, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, source, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    assert_eq!(tasks.process_handle_count(process).unwrap(), 0);
}

struct TestBacking {
    roles: crate::memory::frame_roles::FrameRoleManager<1, 8>,
    allocations: usize,
}

impl TestBacking {
    fn new() -> Self {
        Self {
            roles: crate::memory::frame_roles::synthetic_frame_role_manager::<1, 8>(0x20_000, 8),
            allocations: 0,
        }
    }
}

impl MemoryObjectBackingAccess for TestBacking {
    fn usable_frames(&self) -> u64 {
        self.roles.initial_frames()
    }

    #[allow(
        unsafe_code,
        reason = "the host fixture models the production post-zeroing typed role transition"
    )]
    fn allocate_zeroed_backing(
        &mut self,
        page_count: u64,
    ) -> Result<crate::memory::frame_roles::ObjectBackingGrant, DwStatus> {
        self.allocations += 1;
        let allocation = self
            .roles
            .allocate(page_count)
            .map_err(|_| deepwyrm_abi::DW_STATUS_NO_MEMORY)?;
        let zeroed = unsafe { self.roles.assume_zeroed(allocation) }.unwrap();
        self.roles
            .assign_object_backing(zeroed)
            .map_err(|_| deepwyrm_abi::DW_STATUS_NO_MEMORY)
    }

    fn rollback_object_backing(&mut self, backing: crate::memory::frame_roles::ObjectBackingGrant) {
        self.roles.cancel_object_backing(backing).unwrap();
    }
}

/// Drives the production `memory_object_create_owned` with a split fake user
/// memory and backing, the shape the older tests were written against.
struct SplitMemoryObjectAccess<'a, B> {
    user: &'a mut FakeUserMemory,
    backing: &'a mut B,
}

impl<B> OwnedUserOutputAccess for SplitMemoryObjectAccess<'_, B> {
    type OwnedOutput = FakeOwnedOutput;

    fn preflight_owned_output(
        &mut self,
        range: UserRange,
    ) -> Result<Self::OwnedOutput, Self::Error> {
        self.user.preflight_owned_output(range)
    }

    fn commit_owned_output(&mut self, output: Self::OwnedOutput, source: &[u8]) {
        self.user.commit_owned_output(output, source);
    }

    fn discard_owned_output(&mut self, output: Self::OwnedOutput) {
        self.user.discard_owned_output(output);
    }
}

impl<B> UserPageAccess for SplitMemoryObjectAccess<'_, B> {
    type Error = ();
    type Pinned<'a>
        = FakePinned<'a>
    where
        Self: 'a;

    fn pin(&mut self, range: UserRange) -> Result<Self::Pinned<'_>, Self::Error> {
        self.user.pin(range)
    }
}

impl<B: MemoryObjectBackingAccess> MemoryObjectBackingAccess for SplitMemoryObjectAccess<'_, B> {
    fn usable_frames(&self) -> u64 {
        self.backing.usable_frames()
    }

    fn allocate_zeroed_backing(
        &mut self,
        page_count: u64,
    ) -> Result<crate::memory::frame_roles::ObjectBackingGrant, DwStatus> {
        self.backing.allocate_zeroed_backing(page_count)
    }

    fn rollback_object_backing(&mut self, backing: crate::memory::frame_roles::ObjectBackingGrant) {
        self.backing.rollback_object_backing(backing);
    }
}

#[allow(clippy::too_many_arguments)]
fn memory_object_create<
    B: MemoryObjectBackingAccess,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    user: &mut FakeUserMemory,
    backing: &mut B,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    current_process: ProcessKey,
    byte_len: u64,
    flags: u32,
    requested_rights: DwRights,
    out_handle: DwUserAddress,
    cleanup: &mut CleanupQueue<OBJECTS>,
) -> DwStatus {
    memory_object_create_owned(
        &mut SplitMemoryObjectAccess { user, backing },
        registry,
        memory,
        tasks,
        current_process,
        byte_len,
        flags,
        requested_rights,
        out_handle,
        cleanup,
    )
}

#[test]
fn memory_object_create_preflights_output_before_backing_allocation() {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let mut user = FakeUserMemory::new();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 4>::new();
    let rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0);
    let mut cleanup = CleanupQueue::<16>::new();

    user.deny_write = true;
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            rights,
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(backing.allocations, 0);
    assert_eq!(tasks.process_handle_count(process).unwrap(), 1);
    user.deny_write = false;
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            rights,
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let memory_handle = DwHandle(u64_at(&user, BASE + 0x100));
    assert_ne!(memory_handle.0, 0);
    assert_eq!(backing.allocations, 1);
    assert_eq!(tasks.process_handle_count(process).unwrap(), 2);

    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            memory_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut backing.roles,
                finalization,
            )
            .is_none()
        );
    }
    let mut final_cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut final_cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}
#[test]
fn x86_publisher_capacity_is_not_reported_as_state_corruption() {
    use crate::arch::x86_64::mm::X86AddressSpacePublishError;
    use crate::memory::address_region::AddressSpaceTransactionError;

    assert_eq!(
        super::address_transaction_status(&AddressSpaceTransactionError::Publish(
            X86AddressSpacePublishError::<()>::Capacity,
        )),
        DW_STATUS_NO_RESOURCES
    );
    assert_eq!(
        super::address_transaction_status(&AddressSpaceTransactionError::Publish(
            X86AddressSpacePublishError::<()>::Identity,
        )),
        DW_STATUS_BAD_STATE
    );
}

struct FakePublisher {
    address_space: crate::memory::address_region::AddressSpaceKey,
    region: crate::memory::address_region::RegionKey,
    replacements: usize,
}

impl crate::memory::address_region::publisher_seal::Sealed for FakePublisher {}

#[allow(
    unsafe_code,
    reason = "the host fixture atomically accepts only its exact authority-issued address-space/region pair"
)]
unsafe impl crate::memory::address_region::AddressSpacePublisher for FakePublisher {
    type Error = ();

    fn address_space_key(&self) -> crate::memory::address_region::AddressSpaceKey {
        self.address_space
    }

    fn publish_replace(
        &mut self,
        address_space: crate::memory::address_region::AddressSpaceKey,
        region: crate::memory::address_region::RegionKey,
        _before: &[crate::memory::address_region::Mapping],
        _after: &[crate::memory::address_region::Mapping],
    ) -> Result<(), Self::Error> {
        assert_eq!(address_space, self.address_space);
        assert_eq!(region, self.region);
        self.replacements += 1;
        Ok(())
    }
}
#[allow(
    unsafe_code,
    reason = "test-local AddressSpaceAuthority uniquely owns its synthetic E5 address-space identities"
)]
fn region_fixture() -> (
    ObjectRegistry<24>,
    Tasks,
    ProcessKey,
    DwHandle,
    crate::memory::address_region::AddressSpaceAuthority<2, 2>,
    crate::memory::address_region::AddressRegionObjectAuthority<2, 8>,
    crate::memory::address_region::AddressRegionObjectKey,
    DwHandle,
) {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_MODIFY};

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    assert!(registry.release_internal(root_owner).unwrap().is_none());
    let mut spaces = unsafe { crate::memory::address_region::AddressSpaceAuthority::<2, 2>::new() };
    let mut regions = crate::memory::address_region::AddressRegionObjectAuthority::<2, 8>::new();
    let (region_key, region_ref) = regions
        .create_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            process,
            &process_ref,
        )
        .unwrap();
    let process_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(
            process_ref,
            DwRights(DW_RIGHT_DUPLICATE.0 | DW_RIGHT_INSPECT.0 | DW_RIGHT_MODIFY.0),
        )
        .unwrap();
    let region_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(region_ref, DwRights(DW_RIGHT_MAP.0 | DW_RIGHT_MODIFY.0))
        .unwrap();
    (
        registry,
        tasks,
        process,
        process_handle,
        spaces,
        regions,
        region_key,
        region_handle,
    )
}

fn write_map_args(memory: &mut FakeUserMemory, address: u64, protections: u32) {
    let offset = FakeUserMemory::offset(address, super::super::abi_bytes::ADDRESS_REGION_MAP_BYTES);
    let bytes =
        &mut memory.bytes[offset..offset + super::super::abi_bytes::ADDRESS_REGION_MAP_BYTES];
    bytes.fill(0);
    bytes[0..4].copy_from_slice(&deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE.to_le_bytes());
    bytes[4..8].copy_from_slice(&1_u32.to_le_bytes());
    bytes[16..24].copy_from_slice(&4096_u64.to_le_bytes());
    bytes[32..36].copy_from_slice(&protections.to_le_bytes());
}
#[test]
fn address_region_map_preflights_copyout_and_preserves_mapping_leases() {
    use deepwyrm_abi::{
        DW_MEMORY_PROTECTION_READ, DW_MEMORY_PROTECTION_WRITE, DW_RIGHT_MAP, DW_RIGHT_READ,
        DW_RIGHT_WRITE,
    };

    let (
        mut registry,
        mut tasks,
        process,
        process_handle,
        _spaces,
        mut regions,
        region_key,
        region_handle,
    ) = region_fixture();
    let mut user = FakeUserMemory::new();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 8>::new();
    let mut cleanup = CleanupQueue::<24>::new();
    let memory_rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0);
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            memory_rights,
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let memory_handle = DwHandle(u64_at(&user, BASE + 0x100));
    write_map_args(
        &mut user,
        BASE + 0x200,
        DW_MEMORY_PROTECTION_READ.0 | DW_MEMORY_PROTECTION_WRITE.0,
    );
    let region_model = regions.region(region_key).unwrap();
    let mut publisher = FakePublisher {
        address_space: region_model.address_space_key(),
        region: region_model.region_key(),
        replacements: 0,
    };

    user.deny_write = true;
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_map(
                &mut user,
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                process,
                region_handle,
                memory_handle,
                DwUserAddress(BASE + 0x200),
                u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE),
                DwUserAddress(BASE + 0x300),
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(publisher.replacements, 0);
    assert!(
        regions
            .region(region_key)
            .unwrap()
            .mappings()
            .iter()
            .all(Option::is_none)
    );
    user.deny_write = false;
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_map(
                &mut user,
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                process,
                region_handle,
                memory_handle,
                DwUserAddress(BASE + 0x200),
                u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE),
                DwUserAddress(BASE + 0x300),
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    let mapped = u64_at(&user, BASE + 0x300);
    assert_eq!(mapped, 4096);
    assert_eq!(publisher.replacements, 1);
    assert_eq!(
        regions
            .region(region_key)
            .unwrap()
            .mappings()
            .iter()
            .flatten()
            .count(),
        1
    );

    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_protect(
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                process,
                region_handle,
                DwUserAddress(mapped),
                4096,
                DW_MEMORY_PROTECTION_READ.0,
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    assert_eq!(publisher.replacements, 2);
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_unmap(
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                process,
                region_handle,
                DwUserAddress(mapped),
                4096,
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    assert_eq!(publisher.replacements, 3);
    assert!(
        regions
            .region(region_key)
            .unwrap()
            .mappings()
            .iter()
            .all(Option::is_none)
    );

    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            memory_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut backing.roles,
                finalization,
            )
            .is_none()
        );
    }
    let mut final_cleanup = CleanupQueue::<24>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            region_handle,
            &mut final_cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut final_cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(tasks.process_handle_count(process).unwrap(), 0);
}

#[test]
#[allow(
    unsafe_code,
    reason = "the test-local authority uniquely owns both synthetic address-space identities"
)]
fn delegated_child_region_maps_under_child_gate_and_exact_publisher() {
    use deepwyrm_abi::{DW_MEMORY_PROTECTION_READ, DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_group, group_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (caller, caller_ref) = tasks.create_process(&mut registry, &group_owner).unwrap();
    let (child, child_ref) = tasks.create_process(&mut registry, &group_owner).unwrap();
    assert!(registry.release_internal(group_owner).unwrap().is_none());
    let mut spaces = unsafe { crate::memory::address_region::AddressSpaceAuthority::<2, 2>::new() };
    let mut regions = crate::memory::address_region::AddressRegionObjectAuthority::<2, 8>::new();
    let (child_region, child_region_ref) = regions
        .create_root_region(&mut registry, &mut tasks, &mut spaces, child, &child_ref)
        .unwrap();
    let caller_handle = tasks
        .process_handles_mut(caller)
        .unwrap()
        .install(caller_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let child_handle = tasks
        .process_handles_mut(caller)
        .unwrap()
        .install(child_ref, DW_RIGHT_INSPECT)
        .unwrap();
    let child_region_handle = tasks
        .process_handles_mut(caller)
        .unwrap()
        .install(
            child_region_ref,
            DwRights(DW_RIGHT_MAP.0 | DW_RIGHT_MODIFY.0),
        )
        .unwrap();

    let mut user = FakeUserMemory::new();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 8>::new();
    let mut cleanup = CleanupQueue::<24>::new();
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            caller,
            4096,
            0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let memory_handle = DwHandle(u64_at(&user, BASE + 0x100));
    write_map_args(&mut user, BASE + 0x200, DW_MEMORY_PROTECTION_READ.0);
    let child_model = regions.region(child_region).unwrap();
    let child_address_space = child_model.address_space_key();
    let mut publisher = FakePublisher {
        address_space: child_address_space,
        region: child_model.region_key(),
        replacements: 0,
    };
    let target = address_region_mutation_target(
        &mut registry,
        &tasks,
        &regions,
        caller,
        child_region_handle,
        DwRights(DW_RIGHT_MAP.0 | DW_RIGHT_MODIFY.0),
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(target.process, child);
    assert_eq!(target.address_space, child_address_space);
    assert_eq!(target.region, child_region);

    let prepared = prepare_address_region_mutation(
        &mut registry,
        &tasks,
        &regions,
        caller,
        child_region_handle,
        DwRights(DW_RIGHT_MAP.0 | DW_RIGHT_MODIFY.0),
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.target(), target);
    // The prepare phase owns no long-lived lookup pin or mutable authority;
    // it can cross the guard-free usercopy/root-selection interval and must
    // still name the exact region at commit time.
    assert_eq!(prepared.revalidate(&regions), Ok(()));
    prepared.abort();

    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_map(
                &mut user,
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                caller,
                child_region_handle,
                memory_handle,
                DwUserAddress(BASE + 0x200),
                u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE),
                DwUserAddress(BASE + 0x300),
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    let mapped = u64_at(&user, BASE + 0x300);
    assert_eq!(publisher.replacements, 1);
    assert_eq!(regions.region_process(child_region).unwrap(), child);
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_protect(
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                caller,
                child_region_handle,
                DwUserAddress(mapped),
                4096,
                DW_MEMORY_PROTECTION_READ.0,
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    assert_eq!(publisher.replacements, 2);

    // Termination closes the child gate, not the delegated caller's gate.
    // A caller retaining this handle must therefore be rejected before the
    // region model or publisher sees another mutation.
    let child_operation = tasks.acquire_process_operation(child).unwrap();
    assert!(matches!(
        tasks.terminate_process_authorized(child, 0x71),
        Err(crate::task::TaskError::OperationsInFlight)
    ));
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_protect(
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                caller,
                child_region_handle,
                DwUserAddress(mapped),
                4096,
                DW_MEMORY_PROTECTION_READ.0,
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_BAD_STATE
    );
    assert_eq!(publisher.replacements, 2);
    tasks.release_process_operation(child_operation).unwrap();

    let effects = tasks.terminate_process_authorized(child, 0x71).unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, child)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(resources.into_iter().flatten().next().is_none());
    cleanup.push_optional(registry.release_internal(process_pin.unwrap()).unwrap());

    // The terminal target remains unavailable even after the last old
    // operation drains.
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_protect(
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                caller,
                child_region_handle,
                DwUserAddress(mapped),
                4096,
                DW_MEMORY_PROTECTION_READ.0,
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_BAD_STATE
    );
    assert_eq!(publisher.replacements, 2);

    for handle in [
        memory_handle,
        child_region_handle,
        child_handle,
        caller_handle,
    ] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, caller, handle, &mut cleanup,),
            DW_STATUS_SUCCESS
        );
    }
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT {
            let finalization = memory.take_finalization(release).unwrap();
            assert!(
                crate::memory::object::complete_memory_finalization(
                    &mut registry,
                    &mut backing.roles,
                    finalization,
                )
                .is_none()
            );
        }
    }
    assert_eq!(tasks.process_handle_count(caller).unwrap(), 0);
}

/// D1 option B2 (design §11.2.9 item 4): a family-G adapter pushes its
/// releases into the transaction's `HeldReleases`, never into the shared
/// cleanup queue. An unmap of the last mapping of a closed MemoryObject
/// yields that object's final release, which reaches the shared queue only
/// when the held set is merged. Dropping an unmerged set panics.
#[test]
fn a_family_g_unmap_holds_its_final_release_until_merged() {
    use deepwyrm_abi::{
        DW_MEMORY_PROTECTION_READ, DW_MEMORY_PROTECTION_WRITE, DW_RIGHT_MAP, DW_RIGHT_READ,
        DW_RIGHT_WRITE,
    };

    let (
        mut registry,
        mut tasks,
        process,
        process_handle,
        _spaces,
        mut regions,
        region_key,
        region_handle,
    ) = region_fixture();
    let mut user = FakeUserMemory::new();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 8>::new();
    let mut cleanup = CleanupQueue::<24>::new();
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let memory_handle = DwHandle(u64_at(&user, BASE + 0x100));
    write_map_args(
        &mut user,
        BASE + 0x200,
        DW_MEMORY_PROTECTION_READ.0 | DW_MEMORY_PROTECTION_WRITE.0,
    );
    let region_model = regions.region(region_key).unwrap();
    let mut publisher = FakePublisher {
        address_space: region_model.address_space_key(),
        region: region_model.region_key(),
        replacements: 0,
    };
    let mut held = HeldReleases::new();
    let closed = crate::memory::address_region::test_windows_closed(
        crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
    );
    assert_eq!(
        address_region_map(
            &mut user,
            &mut publisher,
            &mut registry,
            &mut memory,
            &mut tasks,
            &mut regions,
            process,
            region_handle,
            memory_handle,
            DwUserAddress(BASE + 0x200),
            u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE),
            DwUserAddress(BASE + 0x300),
            &mut held,
            closed,
        ),
        DW_STATUS_SUCCESS
    );
    held.merge_without_shootdown(&mut registry, &mut cleanup);
    let mapped = u64_at(&user, BASE + 0x300);

    // The unmap runs through a coherent publisher, as the live one does, with
    // no CPU resident, so its shootdown completes at once.
    struct NoRemoteTargets;
    impl crate::memory::address_region::ShootdownDriver<4> for NoRemoteTargets {
        fn initiating_cpu(&self) -> crate::cpu::CpuIndex {
            crate::cpu::CpuIndex::BOOTSTRAP
        }

        fn notify_remote(
            &mut self,
            _coherency: &crate::memory::address_region::AddressSpaceCoherency<4>,
            _target: crate::cpu::CpuIndex,
            _request: crate::memory::address_region::ShootdownRequest,
        ) {
            unreachable!("no CPU is resident")
        }

        fn wait_step(
            &mut self,
            _coherency: &crate::memory::address_region::AddressSpaceCoherency<4>,
        ) {
            unreachable!("a shootdown with no targets completes at once")
        }
    }
    let coherency = crate::memory::address_region::AddressSpaceCoherency::<4>::new(
        regions.region(region_key).unwrap().address_space_key(),
    );
    let mut driver = NoRemoteTargets;
    let mut coherent =
        crate::memory::address_region::CoherentAddressSpacePublisher::<_, _, 4, 1>::new(
            &mut publisher,
            &coherency,
            &mut driver,
        );
    let closed = crate::memory::address_region::test_windows_closed(
        crate::memory::address_region::AddressSpacePublisher::address_space_key(&coherent),
    );
    assert_eq!(
        address_region_unmap(
            &mut coherent,
            &mut registry,
            &mut memory,
            &mut tasks,
            &mut regions,
            process,
            region_handle,
            DwUserAddress(mapped),
            4096,
            &mut held,
            closed,
        ),
        DW_STATUS_SUCCESS
    );
    assert!(
        cleanup.is_empty(),
        "a family-G adapter pushed a release past its held set"
    );
    assert_eq!(held.unmapped_pins(), 1);
    // The MemoryObject's handle closes while the unmap's shootdown is still
    // unsettled: the held lease pin keeps it alive, so this close is not the
    // last release and no finalizer can free frames a remote TLB may still
    // map (DW2 §10.9 review, finding F1).
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            memory_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert!(
        cleanup.is_empty(),
        "an object finalized before its unmap's shootdown settled"
    );
    let settlement = coherent.finish();
    assert!(matches!(
        settlement,
        crate::memory::address_region::ShootdownOutcome::Completed(_)
    ));
    held.merge(settlement, &mut registry, &mut cleanup);
    assert!(held.is_empty());
    let release = cleanup.pop().expect("the merged final release");
    assert_eq!(
        release.object_type(),
        deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT
    );
    assert!(cleanup.is_empty());
    let finalization = memory.take_finalization(release).unwrap();
    assert!(
        crate::memory::object::complete_memory_finalization(
            &mut registry,
            &mut backing.roles,
            finalization,
        )
        .is_none()
    );

    // An unmerged held set fails stop. A fresh MemoryObject whose only
    // handle is closed supplies a final release to hold.
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let doomed = DwHandle(u64_at(&user, BASE + 0x100));
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, doomed, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    let mut unmerged = HeldReleases::<24>::new();
    unmerged.hold_for_test(
        cleanup
            .pop()
            .expect("the closed MemoryObject's final release"),
    );
    let _ = (region_handle, process_handle);
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(unmerged)));
    let message = dropped.expect_err("unmerged releases must panic");
    assert_eq!(
        message.downcast_ref::<&str>().copied(),
        Some("family-G releases were dropped before their shootdown settled")
    );
    core::mem::forget(tasks);
}

fn test_stack_bounds<const N: usize>() -> [crate::memory::kernel_stack::KernelStackBounds; N] {
    core::array::from_fn(|index| {
        let stride = 0x11_000_u64;
        let guard = 0xffff_9100_0000_0000 + u64::try_from(index).unwrap() * stride;
        crate::memory::kernel_stack::KernelStackBounds::new(guard, guard + 0x1000, guard + stride)
            .unwrap()
    })
}

fn test_start(seed: u64) -> ThreadStartState {
    ThreadStartState::from_validated_user_state(
        0x0000_0000_4000_0000 + seed * 0x1000,
        0x0000_0000_5000_0000 + seed * 0x1000,
        seed,
        seed + 1,
    )
}

fn finish_task_cleanup<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    mut cleanup: CleanupQueue<OBJECTS>,
) {
    while let Some(release) = cleanup.pop() {
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(registry, finalization);
        }
    }
}

#[test]
fn process_exit_defers_current_execution_bundle_until_reaper_completion() {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, current, test_start(0x10))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(current));
    let (stack, context) = tasks.thread_execution_resources(current).unwrap().unwrap();

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            process,
            current,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(stack).is_ok());
    assert!(execution.load_context(context).is_ok());
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn unhandled_user_exception_defers_current_stack_and_records_structured_exit() {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, current, test_start(0x20))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(current));
    let (stack, context) = tasks.thread_execution_resources(current).unwrap().unwrap();

    let deferred = terminal_outcome(
        process_unhandled_exception(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            process,
            current,
            crate::task::TaskExceptionRecord::new(
                deepwyrm_abi::DW_EXCEPTION_PAGE_FAULT,
                0x44,
                0x5555,
            ),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    let info = tasks.process_info(process).unwrap();
    assert_eq!(
        info.reason,
        deepwyrm_abi::DW_TERMINATION_UNHANDLED_EXCEPTION
    );
    assert_eq!(info.exception_type, deepwyrm_abi::DW_EXCEPTION_PAGE_FAULT);
    assert_eq!(info.detail, 0x44);
    assert_eq!(info.fault_address, 0x5555);
    assert!(execution.stack_bounds(stack).is_ok());
    assert!(execution.load_context(context).is_ok());

    complete_deferred_current_reclaim(&mut registry, &execution, &waits, deferred, &mut cleanup);
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn live_unhandled_exception_preserves_the_exact_ap_execution_bundle() {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, current, test_start(0x21))
        .unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(current)
    );
    let (stack, context) = tasks.thread_execution_resources(current).unwrap().unwrap();

    let deferred = terminal_outcome(
        process_unhandled_exception_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            cpu1,
            process,
            current,
            crate::task::TaskExceptionRecord::new(
                deepwyrm_abi::DW_EXCEPTION_ILLEGAL_INSTRUCTION,
                0,
                0,
            ),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(stack).is_ok());
    assert!(execution.load_context(context).is_ok());
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn live_current_process_termination_preserves_the_exact_ap_execution_bundle() {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, current, test_start(0x11))
        .unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(current)
    );
    let (stack, context) = tasks.thread_execution_resources(current).unwrap().unwrap();
    let before = tasks.process_info(process).unwrap();
    let inspected = inspect_process_termination_threads(
        &tasks,
        &execution,
        process,
        current,
        process_handle,
        DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(inspected[0], Some(current));
    assert!(inspected[1..].iter().all(Option::is_none));
    assert_eq!(tasks.process_info(process).unwrap(), before);
    assert_eq!(
        execution.scheduler_state(current),
        Some(SchedulerThreadState::Running)
    );

    let prepared = prepare_process_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        process,
        current,
        process_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
        0x20,
        &mut cleanup,
    )
    .unwrap();
    let deferred = terminal_outcome(
        complete_prepared_process_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            cpu1,
            process,
            current,
            prepared,
            core::array::from_fn(|_| None),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(stack).is_ok());
    assert!(execution.load_context(context).is_ok());
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn non_current_process_termination_reclaims_only_the_target_batch() {
    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (_target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (target_thread, target_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<24>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x13))
        .unwrap();
    execution
        .start_thread(&mut tasks, target_thread, test_start(0x14))
        .unwrap();
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );
    let (current_stack, current_context) = tasks
        .thread_execution_resources(current_thread)
        .unwrap()
        .unwrap();
    let (target_stack, target_context) = tasks
        .thread_execution_resources(target_thread)
        .unwrap()
        .unwrap();

    assert!(
        terminal_outcome(
            process_terminate(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                current_process,
                current_thread,
                target_handle,
                deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
                0x21,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert!(execution.stack_bounds(current_stack).is_ok());
    assert!(execution.load_context(current_context).is_ok());
    assert!(execution.stack_bounds(target_stack).is_err());
    assert!(execution.load_context(target_context).is_err());

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn non_current_process_termination_drains_a_suspended_wait_lease() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_TERMINATION_AUTHORIZED,
    };

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (target_thread, target_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let events = EventAuthority::<2>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let (_event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(event_ref, DW_RIGHT_WAIT)
        .unwrap();
    let mut operations = WaitOperationRegistry::<u32, 2>::new();
    let mut cleanup = CleanupQueue::<24>::new();

    execution
        .start_thread(&mut tasks, target_thread, test_start(0x15))
        .unwrap();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x16))
        .unwrap();
    let (target_stack, _target_context) = tasks
        .thread_execution_resources(target_thread)
        .unwrap()
        .unwrap();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(target_thread)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(current_thread)
    );
    assert!(matches!(
        wait_one_begin(
            0xbeef_u32,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            cpu1,
            target_process,
            target_thread,
            event,
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_INFINITE,
        ),
        WaitSyscallBegin::Suspended { .. }
    ));
    let switched_target = execution
        .suspended_claim_on(cpu1)
        .expect("blocked target retains its continuation until stack handoff");
    assert_eq!(switched_target.thread(), target_thread);
    assert_eq!(execution.running_claim_on(cpu1), None);
    assert_eq!(
        execution.running_claim_on(cpu0).unwrap().thread(),
        current_thread
    );
    assert!(operations.contains_thread(target_thread));
    assert_eq!(waits.len(), 1);

    let mut discarded = None;
    {
        let mut terminal_waits = WaitTerminalCleanup::new(&mut operations, None, |output| {
            assert!(discarded.replace(output).is_none());
        });
        let prepared = prepare_process_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            current_process,
            current_thread,
            target_handle,
            DW_TERMINATION_AUTHORIZED,
            0x22,
            &mut cleanup,
        )
        .unwrap();
        assert_eq!(execution.suspended_claim_on(cpu1), Some(switched_target));
        assert!(execution.stack_bounds(target_stack).is_ok());
        execution.stop_suspended_claim_on(switched_target).unwrap();
        execution.complete_switch_on(switched_target).unwrap();
        let mut permits = core::array::from_fn(|_| None);
        permits[cpu1.index()] =
            Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(target_thread));
        assert!(
            terminal_outcome(
                complete_prepared_process_termination_after_remote_stops_on(
                    &mut registry,
                    &mut tasks,
                    &execution,
                    &waits,
                    &mut terminal_waits,
                    cpu0,
                    current_process,
                    current_thread,
                    prepared,
                    permits,
                    &mut cleanup,
                ),
                DW_STATUS_SUCCESS,
                SyscallControl::ReturnToCaller,
            )
            .is_none()
        );
    }
    assert_eq!(discarded, Some(0xbeef));
    assert!(!operations.contains_thread(target_thread));
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(target_thread));
    assert_eq!(execution.scheduler_state(target_thread), None);
    assert!(execution.stack_bounds(target_stack).is_err());
    assert_eq!(
        tasks.process_info(target_process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_EXITED
    );
    assert_eq!(
        tasks.process_info(target_process).unwrap().reason,
        DW_TERMINATION_AUTHORIZED
    );

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_EVENT {
            let finalization = events.take_finalization(release).unwrap();
            crate::wait::complete_event_finalization(&mut registry, finalization);
            continue;
        }
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(&mut registry, finalization);
        }
    }
}

#[test]
fn external_final_blocked_thread_cleanup_precedes_process_quiescence_and_reclaim() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_TERMINATION_AUTHORIZED,
    };

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (caller_process, caller_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let caller_owner = registry
        .retain_internal_from_handle(&caller_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (target, target_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (caller, caller_ref) = tasks.create_thread(&mut registry, &caller_owner).unwrap();
    assert!(registry.release_internal(caller_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(caller_process)
        .unwrap()
        .install(target_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<4>::new();
    let (_event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(event_ref, DW_RIGHT_WAIT)
        .unwrap();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    execution
        .start_thread(&mut tasks, target, test_start(0xd7))
        .unwrap();
    execution
        .start_thread(&mut tasks, caller, test_start(0xd8))
        .unwrap();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(target)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(caller)
    );
    let mut operations = WaitOperationRegistry::<u32, 2>::new();
    let wake = match wait_one_begin(
        0xd9,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        cpu1,
        target_process,
        target,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_INFINITE,
    ) {
        WaitSyscallBegin::Suspended { wake, .. } => wake,
        _ => panic!("final target wait did not suspend"),
    };
    let switched = execution.suspended_claim_on(cpu1).unwrap();
    assert_eq!(switched.thread(), target);
    assert_eq!(execution.running_claim_on(cpu1), None);

    let mut cleanup = CleanupQueue::<24>::new();
    let mut discarded = None;
    {
        let mut terminal = WaitTerminalCleanup::new(&mut operations, None, |output| {
            assert!(discarded.replace(output).is_none());
        });
        let prepared = prepare_thread_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal,
            caller_process,
            caller,
            target_handle,
            DW_TERMINATION_AUTHORIZED,
            0xda,
            &mut cleanup,
        )
        .unwrap();
        assert_eq!(prepared.exited_process(), Some(target_process));
        assert_eq!(execution.suspended_claim_on(cpu1), Some(switched));
        execution.stop_suspended_claim_on(switched).unwrap();
        execution.complete_switch_on(switched).unwrap();
        let mut permits = core::array::from_fn(|_| None);
        permits[cpu1.index()] =
            Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(target));
        assert!(
            terminal_outcome(
                complete_prepared_thread_termination_after_remote_stops_on(
                    &mut registry,
                    &mut tasks,
                    &execution,
                    &waits,
                    &mut terminal,
                    cpu0,
                    caller_process,
                    caller,
                    prepared,
                    permits,
                    &mut cleanup,
                ),
                DW_STATUS_SUCCESS,
                SyscallControl::ReturnToCaller,
            )
            .is_none()
        );
    }
    assert_eq!(discarded, Some(0xd9));
    assert!(operations.is_empty());
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(target));
    assert_eq!(execution.scheduler_state(target), None);
    assert_eq!(
        execution.blocked_operations().winner(wake),
        Err(crate::task::BlockedOperationError::StaleReservation)
    );
    let thread_info = tasks.thread_info(target).unwrap();
    assert_eq!(thread_info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(thread_info.detail, 0xda);
    let process_info = tasks.process_info(target_process).unwrap();
    assert_eq!(process_info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(process_info.detail, 0xda);

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            caller_process,
            caller,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(caller_ref).unwrap());
    cleanup.push_optional(registry.release_handle(caller_process_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_EVENT {
            let finalization = events.take_finalization(release).unwrap();
            crate::wait::complete_event_finalization(&mut registry, finalization);
            continue;
        }
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(&mut registry, finalization);
        }
    }
}

#[test]
#[allow(
    unsafe_code,
    reason = "the test-local authority uniquely owns its single synthetic address-space identity"
)]
fn final_external_thread_exit_preserves_process_identity_for_mapped_root_recycling() {
    use deepwyrm_abi::{
        DW_MEMORY_PROTECTION_READ, DW_RIGHT_MAP, DW_RIGHT_MODIFY, DW_RIGHT_READ,
        DW_TERMINATION_AUTHORIZED,
    };

    type RecyclingTasks = TaskAuthority<2, 3, 2, 8>;
    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = RecyclingTasks::new();
    let (_group, group_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (caller_process, caller_process_ref) =
        tasks.create_process(&mut registry, &group_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &group_owner).unwrap();
    let mut spaces = unsafe { AddressSpaceAuthority::<1, 1>::new() };
    let mut regions = AddressRegionObjectAuthority::<1, 2>::new();
    let (root_key, root_ref) = regions
        .create_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            target_process,
            &target_process_ref,
        )
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (target_thread, target_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    assert!(
        registry
            .release_handle(target_process_ref)
            .unwrap()
            .is_none()
    );
    let caller_owner = registry
        .retain_internal_from_handle(&caller_process_ref)
        .unwrap();
    let (caller_thread, _caller_thread_ref) =
        tasks.create_thread(&mut registry, &caller_owner).unwrap();
    assert!(registry.release_internal(caller_owner).unwrap().is_none());
    let target_thread_handle = tasks
        .process_handles_mut(caller_process)
        .unwrap()
        .install(target_thread_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let target_root_handle = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(root_ref, DwRights(DW_RIGHT_MAP.0 | DW_RIGHT_MODIFY.0))
        .unwrap();

    let mut user = FakeUserMemory::new();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<1, 2>::new();
    let mut cleanup = CleanupQueue::<24>::new();
    assert_eq!(
        memory_object_create(
            &mut user,
            &mut backing,
            &mut registry,
            &mut memory,
            &mut tasks,
            target_process,
            4096,
            0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_MAP.0),
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let memory_handle = DwHandle(u64_at(&user, BASE + 0x100));
    write_map_args(&mut user, BASE + 0x200, DW_MEMORY_PROTECTION_READ.0);
    let root = regions.region(root_key).unwrap();
    let mut publisher = FakePublisher {
        address_space: root.address_space_key(),
        region: root.region_key(),
        replacements: 0,
    };
    assert_eq!(
        {
            let mut held = HeldReleases::new();
            let closed = crate::memory::address_region::test_windows_closed(
                crate::memory::address_region::AddressSpacePublisher::address_space_key(&publisher),
            );
            let result = address_region_map(
                &mut user,
                &mut publisher,
                &mut registry,
                &mut memory,
                &mut tasks,
                &mut regions,
                target_process,
                target_root_handle,
                memory_handle,
                DwUserAddress(BASE + 0x200),
                u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE),
                DwUserAddress(BASE + 0x300),
                &mut held,
                closed,
            );
            held.merge_without_shootdown(&mut registry, &mut cleanup);
            result
        },
        DW_STATUS_SUCCESS
    );
    let mapped = u64_at(&user, BASE + 0x300);

    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    execution
        .start_thread(&mut tasks, caller_thread, test_start(0xdc))
        .unwrap();
    assert_eq!(
        execution
            .schedule_next_on(crate::cpu::CpuIndex::new(0).unwrap())
            .unwrap()
            .current,
        Some(caller_thread)
    );
    let waits = WaitRegistry::<2>::new();
    let mut terminal = NoTerminalWaitCleanup;
    let prepared = prepare_thread_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal,
        caller_process,
        caller_thread,
        target_thread_handle,
        DW_TERMINATION_AUTHORIZED,
        0xdb,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.target(), target_thread);
    assert_eq!(prepared.exited_process(), Some(target_process));
    assert!(
        terminal_outcome(
            complete_prepared_thread_termination_after_remote_stops_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal,
                crate::cpu::CpuIndex::new(0).unwrap(),
                caller_process,
                caller_thread,
                prepared,
                core::array::from_fn(|_| None),
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );

    let proof = tasks.process_quiescence_proof(target_process).unwrap();
    let drained = execution
        .blocked_operations_drained(&tasks, &proof)
        .unwrap();
    let releases = regions
        .region_mut_for_quiesced_teardown(
            &tasks,
            &proof,
            root_key,
            crate::memory::address_region::test_windows_closed(
                regions.region(root_key).unwrap().address_space_key(),
            ),
        )
        .unwrap()
        .unmap(&mut memory, &mut registry, &mut publisher, mapped, 4096)
        .unwrap()
        .settle_locally(&mut registry);
    for release in releases.into_items().into_iter().flatten() {
        cleanup.push(release);
    }
    while let Some(release) = cleanup.pop() {
        assert_eq!(
            release.object_type(),
            deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT
        );
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut backing.roles,
                finalization,
            )
            .is_none()
        );
    }
    let closed = crate::memory::address_region::test_windows_closed(
        regions.region(root_key).unwrap().address_space_key(),
    );
    let root_pin = regions
        .retire_quiesced_root(
            &mut tasks,
            target_process,
            &proof,
            execution.blocked_operations(),
            drained,
            closed,
        )
        .unwrap();
    let root_final = registry.release_internal(root_pin).unwrap().unwrap();
    let root_finalization = regions.take_finalization(&mut spaces, root_final).unwrap();
    assert!(complete_address_region_finalization(&mut registry, root_finalization).is_none());
    assert_eq!(tasks.root_region(target_process), Ok(None));
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            caller_process,
            target_thread_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
    assert_eq!(
        tasks.process_info(target_process),
        Err(crate::task::TaskError::InvalidTask)
    );

    let (replacement, replacement_ref) = tasks.create_process(&mut registry, &group_owner).unwrap();
    let (replacement_root, _replacement_root_ref) = regions
        .create_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            replacement,
            &replacement_ref,
        )
        .unwrap();
    assert_ne!(replacement_root, root_key);
}

fn terminate_current_process_with_blocked_sibling(exception: bool) {
    use deepwyrm_abi::{DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<4>::new();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let (event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(event_ref, DW_RIGHT_WAIT)
        .unwrap();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let (sibling, sibling_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, current, test_start(0xe1))
        .unwrap();
    execution
        .start_thread(&mut tasks, sibling, test_start(0xe2))
        .unwrap();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(current)
    );
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(sibling)
    );

    let mut operations = WaitOperationRegistry::<u32, 2>::new();
    let mut deadlines = AdapterDeadline::<2>::new();
    assert!(matches!(
        wait_one_begin(
            0xe3,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            Some(&mut deadlines),
            cpu1,
            process,
            sibling,
            event,
            DW_SIGNAL_SIGNALED,
            deepwyrm_abi::DwDeadline(10_000),
        ),
        WaitSyscallBegin::Suspended { .. }
    ));
    let switched = execution.suspended_claim_on(cpu1).unwrap();
    assert_eq!(switched.thread(), sibling);
    assert_eq!(execution.running_claim_on(cpu1), None);

    let mut discarded = std::vec::Vec::new();
    let prepared = {
        let mut terminal =
            WaitTerminalCleanup::new(&mut operations, Some(&mut deadlines), |output| {
                discarded.push(output)
            });
        if exception {
            prepare_process_unhandled_exception(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal,
                process,
                current,
                crate::task::TaskExceptionRecord::new(
                    deepwyrm_abi::DW_EXCEPTION_PAGE_FAULT,
                    0xe4,
                    0xe5,
                ),
                &mut cleanup,
            )
        } else {
            prepare_process_exit(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal,
                process,
                current,
                0xe6,
                &mut cleanup,
            )
        }
        .unwrap()
    };
    assert_eq!(discarded, std::vec![0xe3]);
    assert!(operations.is_empty());
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(sibling));
    assert_eq!(execution.suspended_claim_on(cpu1), Some(switched));
    execution.stop_suspended_claim_on(switched).unwrap();
    execution.complete_switch_on(switched).unwrap();
    let mut permits = core::array::from_fn(|_| None);
    permits[cpu1.index()] =
        Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(sibling));
    let deferred = terminal_outcome(
        complete_prepared_process_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            current,
            prepared,
            permits,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    let info = tasks.process_info(process).unwrap();
    if exception {
        assert_eq!(
            info.reason,
            deepwyrm_abi::DW_TERMINATION_UNHANDLED_EXCEPTION
        );
        assert_eq!(info.detail, 0xe4);
        assert_eq!(info.fault_address, 0xe5);
    } else {
        assert_eq!(info.reason, deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT);
        assert_eq!(info.application_code, 0xe6);
    }
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    cleanup.push_optional(registry.release_handle(sibling_ref).unwrap());
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_EVENT {
            let finalization = events.take_finalization(release).unwrap();
            crate::wait::complete_event_finalization(&mut registry, finalization);
            continue;
        }
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(&mut registry, finalization);
        }
    }
    let _ = event_key;
}

#[test]
fn process_exit_drains_blocked_sibling_finite_wait_before_retrying_selected_exit() {
    terminate_current_process_with_blocked_sibling(false);
}

#[test]
fn process_exception_drains_blocked_sibling_wait_before_retrying_selected_fault() {
    terminate_current_process_with_blocked_sibling(true);
}

#[test]
fn authorized_process_termination_drains_two_generic_waits_in_one_process() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_TERMINATION_AUTHORIZED,
    };

    type MultiWaitTasks = TaskAuthority<2, 2, 3, 12>;
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = MultiWaitTasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (caller_process, caller_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let caller_owner = registry
        .retain_internal_from_handle(&caller_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (target_a, target_a_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (target_b, target_b_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (caller, caller_ref) = tasks.create_thread(&mut registry, &caller_owner).unwrap();
    assert!(registry.release_internal(caller_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(caller_process)
        .unwrap()
        .install(target_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let events = EventAuthority::<2>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let (event_a_key, event_a_ref) = events.create_event(&mut registry).unwrap();
    let (event_b_key, event_b_ref) = events.create_event(&mut registry).unwrap();
    let event_a = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(event_a_ref, DW_RIGHT_WAIT)
        .unwrap();
    let event_b = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(event_b_ref, DW_RIGHT_WAIT)
        .unwrap();
    let execution = ExecutionDomain::<3>::new(test_stack_bounds::<3>()).unwrap();
    execution
        .start_thread(&mut tasks, target_a, test_start(0xf1))
        .unwrap();
    execution
        .start_thread(&mut tasks, target_b, test_start(0xf2))
        .unwrap();
    execution
        .start_thread(&mut tasks, caller, test_start(0xf3))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(target_a));

    let mut operations = WaitOperationRegistry::<u32, 3>::new();
    let mut deadlines = AdapterDeadline::<2>::new();
    for (thread, event, output, deadline) in [
        (target_a, event_a, 0xfa, deepwyrm_abi::DwDeadline(20_000)),
        (target_b, event_b, 0xfb, DW_DEADLINE_INFINITE),
    ] {
        assert!(matches!(
            wait_one_begin(
                output,
                &mut registry,
                &mut tasks,
                &events,
                &timers,
                &channels,
                &waits,
                &execution,
                &mut operations,
                Some(&mut deadlines),
                crate::cpu::CpuIndex::BOOTSTRAP,
                target_process,
                thread,
                event,
                DW_SIGNAL_SIGNALED,
                deadline,
            ),
            WaitSyscallBegin::Suspended { .. }
        ));
        let switched = execution
            .suspended_claim_on(crate::cpu::CpuIndex::BOOTSTRAP)
            .unwrap();
        assert_eq!(switched.thread(), thread);
        execution.complete_switch_on(switched).unwrap();
    }
    assert_eq!(
        execution.scheduler_state(caller),
        Some(SchedulerThreadState::Running)
    );
    assert_eq!(operations.len(), 2);

    let mut cleanup = CleanupQueue::<32>::new();
    let mut discarded = std::vec::Vec::new();
    {
        let mut terminal =
            WaitTerminalCleanup::new(&mut operations, Some(&mut deadlines), |output| {
                discarded.push(output)
            });
        assert!(
            terminal_outcome(
                process_terminate(
                    &mut registry,
                    &mut tasks,
                    &execution,
                    &waits,
                    &mut terminal,
                    caller_process,
                    caller,
                    target_handle,
                    DW_TERMINATION_AUTHORIZED,
                    0xfc,
                    &mut cleanup,
                ),
                DW_STATUS_SUCCESS,
                SyscallControl::ReturnToCaller,
            )
            .is_none()
        );
    }
    discarded.sort_unstable();
    assert_eq!(discarded, std::vec![0xfa, 0xfb]);
    assert!(operations.is_empty());
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(target_a));
    assert!(!execution.blocked_operations().has_thread(target_b));
    let info = tasks.process_info(target_process).unwrap();
    assert_eq!(info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(info.detail, 0xfc);

    // Preserve the target final releases while retiring the caller cleanly.
    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            crate::cpu::CpuIndex::BOOTSTRAP,
            caller_process,
            caller,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    for reference in [target_a_ref, target_b_ref, caller_ref, caller_process_ref] {
        cleanup.push_optional(registry.release_handle(reference).unwrap());
    }
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_EVENT {
            let finalization = events.take_finalization(release).unwrap();
            crate::wait::complete_event_finalization(&mut registry, finalization);
            continue;
        }
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(&mut registry, finalization);
        }
    }
    let _ = (event_a_key, event_b_key);
}

#[test]
fn prepared_process_termination_preserves_remote_execution_until_exact_stop() {
    type RemoteTerminationTasks = TaskAuthority<2, 2, 3, 8>;
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = RemoteTerminationTasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (target_thread, target_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (target_queued, target_queued_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<3>::new(test_stack_bounds::<3>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<32>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x31))
        .unwrap();
    execution
        .start_thread(&mut tasks, target_thread, test_start(0x32))
        .unwrap();
    execution
        .start_thread(&mut tasks, target_queued, test_start(0x33))
        .unwrap();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    let cpu2 = crate::cpu::CpuIndex::new(2).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(current_thread)
    );
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(target_thread)
    );
    let target_claim = execution.running_claim_on(cpu1).unwrap();
    let (target_stack, target_context) = tasks
        .thread_execution_resources(target_thread)
        .unwrap()
        .unwrap();
    let (queued_stack, queued_context) = tasks
        .thread_execution_resources(target_queued)
        .unwrap()
        .unwrap();
    assert_eq!(
        execution.scheduler_state(target_queued),
        Some(SchedulerThreadState::Runnable)
    );

    let prepared = prepare_process_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        current_process,
        current_thread,
        target_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
        0x33,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.target(), target_process);
    assert!(prepared.thread_keys().contains(&Some(target_thread)));
    assert!(prepared.thread_keys().contains(&Some(target_queued)));
    assert_eq!(execution.running_claim_on(cpu1), Some(target_claim));
    assert_eq!(execution.scheduler_state(target_queued), None);
    assert_eq!(execution.schedule_next_on(cpu2).unwrap().current, None);
    assert!(execution.stack_bounds(target_stack).is_ok());
    assert!(execution.load_context(target_context).is_ok());
    assert!(execution.stack_bounds(queued_stack).is_ok());
    assert!(execution.load_context(queued_context).is_ok());

    execution.stop_running_claim_on(target_claim).unwrap();
    execution.complete_switch_on(target_claim).unwrap();
    let mut permits = core::array::from_fn(|_| None);
    permits[1] =
        Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(target_thread));
    assert!(
        terminal_outcome(
            complete_prepared_process_termination_after_remote_stops(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                current_process,
                current_thread,
                prepared,
                permits,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert!(execution.stack_bounds(target_stack).is_err());
    assert!(execution.load_context(target_context).is_err());
    assert!(execution.stack_bounds(queued_stack).is_err());
    assert!(execution.load_context(queued_context).is_err());

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_queued_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn noncurrent_unstarted_child_termination_is_immediately_quiescent() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (child_process, child_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    let _current_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(current_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let child_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(child_process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x15))
        .unwrap();
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );
    let waits = WaitRegistry::<1>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();

    assert!(
        terminal_outcome(
            process_terminate(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                current_process,
                current_thread,
                child_handle,
                deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
                0x22,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert_eq!(
        process_handle_target(
            &mut registry,
            &tasks,
            current_process,
            child_handle,
            &mut cleanup,
        )
        .unwrap(),
        child_process
    );
    assert!(tasks.process_quiescence_proof(child_process).is_ok());
    assert_eq!(
        tasks.process_info(child_process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_EXITED
    );

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn caller_containing_group_termination_defers_execution_bundle_until_reaper_completion() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_handle_owner = registry.retain_internal(&root_owner).unwrap();
    let root_handle_ref = registry.internal_into_handle(root_handle_owner).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let process_owner = registry.retain_internal_from_handle(&process_ref).unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_owner).unwrap();
    assert!(registry.release_internal(process_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(root_handle_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let _process_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    execution
        .start_thread(&mut tasks, current, test_start(0x12))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(current));
    let (stack, context) = tasks.thread_execution_resources(current).unwrap().unwrap();

    let deferred = terminal_outcome(
        task_group_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            process,
            current,
            group_handle,
            deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(stack).is_ok());
    assert!(execution.load_context(context).is_ok());
    complete_deferred_current_reclaim(&mut registry, &execution, &waits, deferred, &mut cleanup);
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn mixed_group_termination_defers_only_the_caller_process_batch() {
    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_handle_owner = registry.retain_internal(&root_owner).unwrap();
    let root_handle_ref = registry.internal_into_handle(root_handle_owner).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (_remote_process, remote_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let remote_owner = registry
        .retain_internal_from_handle(&remote_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (remote_thread, remote_thread_ref) =
        tasks.create_thread(&mut registry, &remote_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(remote_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(root_handle_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<24>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x15))
        .unwrap();
    execution
        .start_thread(&mut tasks, remote_thread, test_start(0x16))
        .unwrap();
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );
    let (current_stack, current_context) = tasks
        .thread_execution_resources(current_thread)
        .unwrap()
        .unwrap();
    let (remote_stack, remote_context) = tasks
        .thread_execution_resources(remote_thread)
        .unwrap()
        .unwrap();

    let deferred = terminal_outcome(
        task_group_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            current_process,
            current_thread,
            group_handle,
            deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(current_stack).is_ok());
    assert!(execution.load_context(current_context).is_ok());
    assert!(execution.stack_bounds(remote_stack).is_err());
    assert!(execution.load_context(remote_context).is_err());
    complete_deferred_current_reclaim(&mut registry, &execution, &waits, deferred, &mut cleanup);
    assert!(execution.stack_bounds(current_stack).is_err());
    assert!(execution.load_context(current_context).is_err());
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(remote_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_handle(remote_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn prepared_group_termination_waits_for_remote_owners_before_reclaim() {
    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_handle_owner = registry.retain_internal(&root_owner).unwrap();
    let root_handle_ref = registry.internal_into_handle(root_handle_owner).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (remote_process, remote_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let remote_owner = registry
        .retain_internal_from_handle(&remote_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (remote_thread, remote_thread_ref) =
        tasks.create_thread(&mut registry, &remote_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(remote_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(root_handle_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<24>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x41))
        .unwrap();
    execution
        .start_thread(&mut tasks, remote_thread, test_start(0x42))
        .unwrap();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(current_thread)
    );
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(remote_thread)
    );
    let remote_claim = execution.running_claim_on(cpu1).unwrap();
    let (current_stack, current_context) = tasks
        .thread_execution_resources(current_thread)
        .unwrap()
        .unwrap();
    let (remote_stack, remote_context) = tasks
        .thread_execution_resources(remote_thread)
        .unwrap()
        .unwrap();

    let prepared = prepare_task_group_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        current_process,
        current_thread,
        group_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
        &mut cleanup,
    )
    .unwrap();
    assert!(prepared.process_keys().contains(&Some(current_process)));
    assert!(prepared.process_keys().contains(&Some(remote_process)));
    assert!(prepared.contains_thread(current_thread));
    assert!(prepared.contains_thread(remote_thread));
    assert_eq!(execution.running_claim_on(cpu1), Some(remote_claim));
    assert!(execution.stack_bounds(remote_stack).is_ok());

    execution.stop_running_claim_on(remote_claim).unwrap();
    execution.complete_switch_on(remote_claim).unwrap();
    let mut permits = core::array::from_fn(|_| None);
    permits[1] =
        Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(remote_thread));
    let deferred = terminal_outcome(
        complete_prepared_task_group_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            cpu0,
            current_process,
            current_thread,
            prepared,
            permits,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(execution.stack_bounds(current_stack).is_ok());
    assert!(execution.load_context(current_context).is_ok());
    assert!(execution.stack_bounds(remote_stack).is_err());
    assert!(execution.load_context(remote_context).is_err());

    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    assert!(execution.stack_bounds(current_stack).is_err());
    assert!(execution.load_context(current_context).is_err());
    cleanup.push_optional(registry.release_handle(current_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(remote_thread_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_handle(remote_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn process_termination_inspection_omits_exited_sibling_from_live_target() {
    type TerminationTasks = TaskAuthority<1, 2, 3, 8>;

    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = TerminationTasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (exited_thread, exited_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (live_thread, live_thread_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let target_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_process_ref, DW_RIGHT_MODIFY)
        .unwrap();

    let execution = ExecutionDomain::<3>::new(test_stack_bounds::<3>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x40))
        .unwrap();
    execution
        .start_thread(&mut tasks, exited_thread, test_start(0x41))
        .unwrap();
    execution
        .start_thread(&mut tasks, live_thread, test_start(0x42))
        .unwrap();
    let exited = tasks
        .terminate_thread_authorized(exited_thread, 0x70)
        .unwrap();
    let retired = execution.retire_exit_pins(exited);
    let mut retired = retired;
    while let Some(pin) = retired.pop() {
        cleanup.push_optional(registry.release_internal(pin).unwrap());
    }
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );

    assert_eq!(
        tasks.process_thread_keys(target_process).unwrap(),
        [Some(exited_thread), Some(live_thread), None]
    );
    let inspected = inspect_process_termination_threads(
        &tasks,
        &execution,
        current_process,
        current_thread,
        target_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(inspected, [Some(live_thread), None, None]);

    let prepared = prepare_process_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        current_process,
        current_thread,
        target_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
        0x71,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.target(), target_process);
    assert_eq!(prepared.thread_keys(), inspected);
    assert!(
        terminal_outcome(
            complete_prepared_process_termination(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                current_process,
                current_thread,
                prepared,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    for handle in [
        current_thread_ref,
        exited_thread_ref,
        live_thread_ref,
        current_process_ref,
    ] {
        cleanup.push_optional(registry.release_handle(handle).unwrap());
    }
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn task_group_termination_inspection_omits_exited_sibling_in_nested_live_process() {
    type TerminationTasks = TaskAuthority<3, 2, 3, 8>;

    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = TerminationTasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (target_group, target_group_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let target_group_owner = registry
        .retain_internal_from_handle(&target_group_ref)
        .unwrap();
    let (_nested_group, nested_group_ref) = tasks
        .create_child_group(&mut registry, &target_group_owner)
        .unwrap();
    assert!(
        registry
            .release_internal(target_group_owner)
            .unwrap()
            .is_none()
    );
    let nested_group_owner = registry
        .retain_internal_from_handle(&nested_group_ref)
        .unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) = tasks
        .create_process(&mut registry, &nested_group_owner)
        .unwrap();
    assert!(
        registry
            .release_internal(nested_group_owner)
            .unwrap()
            .is_none()
    );
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (exited_thread, exited_thread_ref) =
        tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (live_thread, live_thread_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_group_ref, DW_RIGHT_MODIFY)
        .unwrap();

    let execution = ExecutionDomain::<3>::new(test_stack_bounds::<3>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x43))
        .unwrap();
    execution
        .start_thread(&mut tasks, exited_thread, test_start(0x44))
        .unwrap();
    execution
        .start_thread(&mut tasks, live_thread, test_start(0x45))
        .unwrap();
    let exited = tasks
        .terminate_thread_authorized(exited_thread, 0x72)
        .unwrap();
    let retired = execution.retire_exit_pins(exited);
    let mut retired = retired;
    while let Some(pin) = retired.pop() {
        cleanup.push_optional(registry.release_internal(pin).unwrap());
    }
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );

    assert_eq!(
        tasks.task_group_thread_keys(target_group).unwrap(),
        [Some(exited_thread), Some(live_thread), None]
    );
    let inspected = inspect_task_group_termination_threads(
        &tasks,
        &execution,
        current_process,
        current_thread,
        group_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(inspected, [Some(live_thread), None, None]);

    let prepared = prepare_task_group_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        current_process,
        current_thread,
        group_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.process_keys(), [Some(target_process), None]);
    assert_eq!(prepared.thread_keys(), inspected);
    assert!(
        terminal_outcome(
            complete_prepared_task_group_termination(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                current_process,
                current_thread,
                prepared,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    for handle in [
        current_thread_ref,
        exited_thread_ref,
        live_thread_ref,
        current_process_ref,
        target_process_ref,
        nested_group_ref,
    ] {
        cleanup.push_optional(registry.release_handle(handle).unwrap());
    }
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn task_group_termination_inspection_omits_retained_exited_descendants() {
    type TerminationTasks = TaskAuthority<3, 2, 2, 8>;

    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = TerminationTasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (target_group, target_group_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let target_group_owner = registry
        .retain_internal_from_handle(&target_group_ref)
        .unwrap();
    let (_nested_group, nested_group_ref) = tasks
        .create_child_group(&mut registry, &target_group_owner)
        .unwrap();
    let nested_group_owner = registry
        .retain_internal_from_handle(&nested_group_ref)
        .unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (exited_process, exited_process_ref) = tasks
        .create_process(&mut registry, &nested_group_owner)
        .unwrap();
    assert!(
        registry
            .release_internal(target_group_owner)
            .unwrap()
            .is_none()
    );
    assert!(
        registry
            .release_internal(nested_group_owner)
            .unwrap()
            .is_none()
    );
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let exited_owner = registry
        .retain_internal_from_handle(&exited_process_ref)
        .unwrap();
    let (current_thread, current_thread_ref) =
        tasks.create_thread(&mut registry, &current_owner).unwrap();
    let (exited_thread, exited_thread_ref) =
        tasks.create_thread(&mut registry, &exited_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(exited_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(target_group_ref, DW_RIGHT_MODIFY)
        .unwrap();

    let exited = tasks
        .terminate_process_authorized(exited_process, 0)
        .unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, exited_process)
        .unwrap();
    assert_eq!(drained, 0);
    assert_eq!(exited.thread_keys(), [Some(exited_thread), None]);
    assert!(exited.exits_process());
    let (process_pin, thread_pins, resources) = exited.into_parts();
    assert!(resources.into_iter().all(|resource| resource.is_none()));
    for pin in thread_pins.into_iter().flatten().chain(process_pin) {
        assert!(registry.release_internal(pin).unwrap().is_none());
    }

    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let waits = WaitRegistry::<2>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    execution
        .start_thread(&mut tasks, current_thread, test_start(0x40))
        .unwrap();
    assert_eq!(
        execution.schedule_next().unwrap().current,
        Some(current_thread)
    );

    let inspected = inspect_task_group_termination_threads(
        &tasks,
        &execution,
        current_process,
        current_thread,
        group_handle,
        deepwyrm_abi::DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(inspected, [None; 2]);
    assert_eq!(
        tasks.task_group_thread_keys(target_group).unwrap(),
        [Some(exited_thread), None]
    );
    let prepared = tasks.terminate_group(target_group).unwrap();
    assert_eq!(prepared.len(), 0);
    assert_eq!(prepared.thread_keys(), inspected);

    let deferred = terminal_outcome(
        process_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            crate::cpu::CpuIndex::BOOTSTRAP,
            current_process,
            current_thread,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        crate::cpu::CpuIndex::BOOTSTRAP,
        deferred,
        &mut cleanup,
    );
    for handle in [
        current_thread_ref,
        exited_thread_ref,
        current_process_ref,
        exited_process_ref,
        nested_group_ref,
    ] {
        cleanup.push_optional(registry.release_handle(handle).unwrap());
    }
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn task_group_termination_drains_blocked_descendant_wait_before_terminal_batches() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_TERMINATION_AUTHORIZED,
    };

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_handle_owner = registry.retain_internal(&root_owner).unwrap();
    let root_handle_ref = registry.internal_into_handle(root_handle_owner).unwrap();
    let (current_process, current_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target_process, target_process_ref) =
        tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_owner = registry
        .retain_internal_from_handle(&current_process_ref)
        .unwrap();
    let target_owner = registry
        .retain_internal_from_handle(&target_process_ref)
        .unwrap();
    let (target, target_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &current_owner).unwrap();
    assert!(registry.release_internal(current_owner).unwrap().is_none());
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    let group_handle = tasks
        .process_handles_mut(current_process)
        .unwrap()
        .install(root_handle_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<4>::new();
    let (_event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(target_process)
        .unwrap()
        .install(event_ref, DW_RIGHT_WAIT)
        .unwrap();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let cpu0 = crate::cpu::CpuIndex::BOOTSTRAP;
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    execution
        .start_thread(&mut tasks, target, test_start(0xb7))
        .unwrap();
    execution
        .start_thread(&mut tasks, current, test_start(0xb8))
        .unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(target)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(current)
    );
    let mut operations = WaitOperationRegistry::<u32, 2>::new();
    assert!(matches!(
        wait_one_begin(
            0xb9,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            cpu1,
            target_process,
            target,
            event,
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_INFINITE,
        ),
        WaitSyscallBegin::Suspended { .. }
    ));
    let switched = execution.suspended_claim_on(cpu1).unwrap();
    assert_eq!(switched.thread(), target);
    assert_eq!(execution.running_claim_on(cpu0).unwrap().thread(), current);

    let mut cleanup = CleanupQueue::<24>::new();
    let mut discarded = None;
    let prepared = {
        let mut terminal = WaitTerminalCleanup::new(&mut operations, None, |output| {
            assert!(discarded.replace(output).is_none());
        });
        prepare_task_group_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal,
            current_process,
            current,
            group_handle,
            DW_TERMINATION_AUTHORIZED,
            &mut cleanup,
        )
        .unwrap()
    };
    assert_eq!(discarded, Some(0xb9));
    assert!(operations.is_empty());
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(target));
    assert_eq!(
        tasks.group_state(root),
        Ok(crate::task::TaskGroupState::Terminated)
    );
    assert!(prepared.contains_thread(target));
    assert!(prepared.contains_thread(current));
    assert_eq!(execution.suspended_claim_on(cpu1), Some(switched));

    execution.stop_suspended_claim_on(switched).unwrap();
    execution.complete_switch_on(switched).unwrap();
    let mut permits = core::array::from_fn(|_| None);
    permits[cpu1.index()] =
        Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(target));
    let deferred = terminal_outcome(
        complete_prepared_task_group_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            current_process,
            current,
            prepared,
            permits,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    cleanup.push_optional(registry.release_handle(target_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_ref).unwrap());
    cleanup.push_optional(registry.release_handle(current_process_ref).unwrap());
    cleanup.push_optional(registry.release_handle(target_process_ref).unwrap());
    cleanup.push_optional(registry.release_internal(root_owner).unwrap());
    while let Some(release) = cleanup.pop() {
        if release.object_type() == deepwyrm_abi::DW_OBJECT_TYPE_EVENT {
            let finalization = events.take_finalization(release).unwrap();
            crate::wait::complete_event_finalization(&mut registry, finalization);
            continue;
        }
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(&mut registry, finalization);
        }
    }
}

#[test]
fn invalid_task_creation_rights_do_not_burn_object_generations() {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let mut user = FakeUserMemory::new();
    let before = registry.test_slot_generations();
    let mut cleanup = CleanupQueue::<16>::new();

    assert_eq!(
        thread_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            DwRights(0),
            DwUserAddress(BASE + 0x180),
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(registry.test_slot_generations(), before);
    assert_eq!(tasks.process_handle_count(process).unwrap(), 1);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn self_thread_termination_with_live_sibling_never_returns_to_reclaimed_context() {
    use deepwyrm_abi::{
        DW_OBJECT_TYPE_PROCESS, DW_OBJECT_TYPE_THREAD, DW_RIGHT_MODIFY, DW_RIGHT_WAIT,
        DW_SIGNAL_EXITED, DW_TERMINATION_AUTHORIZED,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let waits = WaitRegistry::<8>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let (sibling, sibling_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    let current_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(current_ref, DwRights(DW_RIGHT_MODIFY.0 | DW_RIGHT_WAIT.0))
        .unwrap();
    let sibling_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(sibling_ref, DW_RIGHT_MODIFY)
        .unwrap();

    execution
        .start_thread(&mut tasks, current, test_start(1))
        .unwrap();
    execution
        .start_thread(&mut tasks, sibling, test_start(2))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(current));

    // Let the sibling block on the current Thread's EXITED level signal, then
    // return execution to current so its terminal transition must wake sibling.
    assert_eq!(
        execution.yield_current(current).unwrap().current,
        Some(sibling)
    );
    let target = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            current_handle,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_THREAD),
            DW_RIGHT_WAIT,
        )
        .unwrap();
    let (blocked, decision) = execution.block_current(sibling).unwrap();
    assert_eq!(decision.current, Some(current));
    let wake = blocked.into_wake_key();
    let blocked_owner =
        BlockedOperation::publish(execution.blocked_operations(), process, sibling, wake, ())
            .unwrap();
    let _registration = waits
        .register(target.into_internal(), DW_SIGNAL_EXITED, 0, sibling, wake)
        .unwrap();

    let (current_stack, current_context) =
        tasks.thread_execution_resources(current).unwrap().unwrap();
    let (sibling_stack, sibling_context) =
        tasks.thread_execution_resources(sibling).unwrap().unwrap();
    let deferred = terminal_outcome(
        thread_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            process,
            current,
            current_handle,
            DW_TERMINATION_AUTHORIZED,
            0x51,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    );
    assert_eq!(execution.scheduler_state(current), None);
    assert!(execution.stack_bounds(current_stack).is_ok());
    assert!(execution.load_context(current_context).is_ok());
    assert_eq!(
        execution.scheduler_state(sibling),
        Some(SchedulerThreadState::Blocked)
    );
    complete_deferred_current_reclaim(
        &mut registry,
        &execution,
        &waits,
        deferred.unwrap(),
        &mut cleanup,
    );
    assert!(execution.stack_bounds(current_stack).is_err());
    assert!(execution.load_context(current_context).is_err());
    assert_eq!(
        execution.scheduler_state(sibling),
        Some(SchedulerThreadState::Runnable)
    );
    let winner = execution
        .blocked_operations()
        .winner(wake)
        .unwrap()
        .expect("EXITED transition claimed sibling wait");
    assert_eq!(
        winner,
        BlockedOperationWinner::Signal {
            item_index: 0,
            observed: DW_SIGNAL_EXITED,
        }
    );
    blocked_owner
        .complete_with(execution.blocked_operations(), winner, |()| ())
        .unwrap();
    assert_eq!(waits.len(), 0);
    assert_eq!(execution.schedule_next().unwrap().current, Some(sibling));
    assert_ne!(
        tasks.process_info(process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_EXITED
    );

    let deferred = terminal_outcome(
        thread_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut terminal_waits,
            process,
            sibling,
            sibling_handle,
            DW_TERMINATION_AUTHORIZED,
            0x52,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    );
    assert_eq!(execution.scheduler_state(sibling), None);
    assert!(execution.stack_bounds(sibling_stack).is_ok());
    assert!(execution.load_context(sibling_context).is_ok());
    complete_deferred_current_reclaim(
        &mut registry,
        &execution,
        &waits,
        deferred.unwrap(),
        &mut cleanup,
    );
    assert!(execution.stack_bounds(sibling_stack).is_err());
    assert!(execution.load_context(sibling_context).is_err());
    assert_eq!(tasks.process_handle_count(process).unwrap(), 0);
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

fn write_thread_start_args(
    memory: &mut FakeUserMemory,
    address: u64,
    thread: DwHandle,
    entry: u64,
    stack_pointer: u64,
) {
    let offset = FakeUserMemory::offset(address, THREAD_START_BYTES);
    let bytes = &mut memory.bytes[offset..offset + THREAD_START_BYTES];
    bytes.fill(0);
    bytes[0..4].copy_from_slice(&(THREAD_START_BYTES as u32).to_le_bytes());
    bytes[4..8].copy_from_slice(&1_u32.to_le_bytes());
    bytes[8..16].copy_from_slice(&thread.0.to_le_bytes());
    bytes[16..24].copy_from_slice(&entry.to_le_bytes());
    bytes[24..32].copy_from_slice(&stack_pointer.to_le_bytes());
    bytes[56..60].copy_from_slice(&deepwyrm_abi::DW_EXECUTION_MODE_X86_64.0.to_le_bytes());
}

#[test]
fn thread_start_input_admits_only_the_x86_64_execution_mode() {
    let address = BASE + 0x280;
    let offset = FakeUserMemory::offset(address, THREAD_START_BYTES);
    let mut user = FakeUserMemory::new();
    let cases = [
        (deepwyrm_abi::DW_EXECUTION_MODE_X86_64.0, None),
        (
            deepwyrm_abi::DW_EXECUTION_MODE_X86_COMPAT32.0,
            Some(DW_STATUS_NOT_SUPPORTED),
        ),
        (0, Some(DW_STATUS_INVALID_ARGUMENT)),
        (3, Some(DW_STATUS_INVALID_ARGUMENT)),
        (u32::MAX, Some(DW_STATUS_INVALID_ARGUMENT)),
    ];
    for (mode, refusal) in cases {
        write_thread_start_args(&mut user, address, DwHandle(0x55), 0x4000_1000, 0x5000_2000);
        user.bytes[offset + 56..offset + 60].copy_from_slice(&mode.to_le_bytes());
        let result =
            thread_start_input(&mut user, DwUserAddress(address), THREAD_START_BYTES as u64);
        match refusal {
            None => assert_eq!(
                result.map(|args| args.execution_mode),
                Ok(deepwyrm_abi::DW_EXECUTION_MODE_X86_64)
            ),
            Some(status) => assert_eq!(result.map(|_| ()), Err(status), "mode {mode}"),
        }
    }
    // The word after the mode stays reserved.
    write_thread_start_args(&mut user, address, DwHandle(0x55), 0x4000_1000, 0x5000_2000);
    user.bytes[offset + 60] = 1;
    assert_eq!(
        thread_start_input(&mut user, DwUserAddress(address), THREAD_START_BYTES as u64)
            .map(|_| ()),
        Err(DW_STATUS_INVALID_ARGUMENT)
    );
}

#[test]
fn thread_start_validates_the_target_process_address_space() {
    use deepwyrm_abi::DW_RIGHT_EXECUTE;

    let mut registry = ObjectRegistry::<24>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (caller, caller_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let (target, target_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let target_owner = registry.retain_internal_from_handle(&target_ref).unwrap();
    let (thread, thread_ref) = tasks.create_thread(&mut registry, &target_owner).unwrap();
    assert!(registry.release_internal(target_owner).unwrap().is_none());
    assert!(registry.release_internal(root_owner).unwrap().is_none());
    assert!(registry.release_handle(target_ref).unwrap().is_none());

    let caller_handle = tasks
        .process_handles_mut(caller)
        .unwrap()
        .install(caller_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let thread_handle = tasks
        .process_handles_mut(caller)
        .unwrap()
        .install(thread_ref, DW_RIGHT_EXECUTE)
        .unwrap();
    let mut user = FakeUserMemory::new();
    write_thread_start_args(
        &mut user,
        BASE + 0x280,
        thread_handle,
        0x4000_1000,
        0x5000_2000,
    );
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut cleanup = CleanupQueue::<24>::new();

    user.validation_process_override = Some(caller);
    assert_eq!(
        thread_start_with_access(
            &mut user,
            &mut registry,
            &mut tasks,
            &execution,
            caller,
            DwUserAddress(BASE + 0x280),
            THREAD_START_BYTES as u64,
            &mut cleanup,
        ),
        DW_STATUS_BAD_STATE
    );
    assert_eq!(execution.scheduler_state(thread), None);
    assert_eq!(
        tasks.thread_info(thread).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_CREATED
    );
    assert_eq!(user.validation_process, Some(caller));

    user.validation_process_override = None;
    assert_eq!(
        thread_start_with_access(
            &mut user,
            &mut registry,
            &mut tasks,
            &execution,
            caller,
            DwUserAddress(BASE + 0x280),
            THREAD_START_BYTES as u64,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(user.validation_process, Some(target));
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Runnable)
    );
    assert_eq!(
        thread_start_with_access(
            &mut user,
            &mut registry,
            &mut tasks,
            &execution,
            caller,
            DwUserAddress(BASE + 0x280),
            THREAD_START_BYTES as u64,
            &mut cleanup,
        ),
        DW_STATUS_BAD_STATE
    );
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Runnable)
    );
    assert_eq!(execution.schedule_next().unwrap().current, Some(thread));
    let pins = tasks.exit_thread(thread, 0).unwrap();
    let (retired, deferred) = execution.retire_exit_pins_defer_current(pins, thread);
    let mut retired = retired;
    while let Some(pin) = retired.pop() {
        cleanup.push_optional(registry.release_internal(pin).unwrap());
    }
    let deferred_pins = execution.reclaim_deferred_current(deferred);
    let mut deferred_pins = deferred_pins;
    while let Some(pin) = deferred_pins.pop() {
        cleanup.push_optional(registry.release_internal(pin).unwrap());
    }
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            caller,
            thread_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            caller,
            caller_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
    assert_eq!(tasks.process_handle_count(caller).unwrap(), 0);
    assert_eq!(tasks.thread_process(thread), Err(TaskError::InvalidTask));
}

#[test]
fn task_create_output_preflight_precedes_generation_and_handle_mutation() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_handle_owner = registry.retain_internal(&root_owner).unwrap();
    let root_handle_ref = registry.internal_into_handle(root_handle_owner).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let root_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(root_handle_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let process_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(process_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let before_generations = registry.test_slot_generations();
    let before_handles = tasks.process_handle_count(process).unwrap();
    let mut user = FakeUserMemory::new();
    user.deny_write = true;
    let mut cleanup = CleanupQueue::<16>::new();

    assert_eq!(
        task_group_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            root_handle,
            DW_RIGHT_INSPECT,
            DwUserAddress(BASE + 0x100),
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(
        thread_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            DW_RIGHT_INSPECT,
            DwUserAddress(BASE + 0x180),
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    assert_eq!(registry.test_slot_generations(), before_generations);
    assert_eq!(tasks.process_handle_count(process).unwrap(), before_handles);

    for handle in [root_handle, process_handle] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
    let effects = tasks.terminate_process_authorized(process, 0x40).unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, process)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(resources.into_iter().flatten().next().is_none());
    cleanup.push_optional(registry.release_internal(process_pin.unwrap()).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
    let root_final = registry.release_internal(root_owner).unwrap().unwrap();
    let mut root_cleanup = CleanupQueue::<16>::new();
    root_cleanup.push(root_final);
    finish_task_cleanup(&mut registry, &mut tasks, root_cleanup);
}

#[test]
fn task_group_create_cannot_manufacture_resource_authority() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let root_pin = registry.retain_internal(&root_owner).unwrap();
    let root_handle = registry.internal_into_handle(root_pin).unwrap();
    let (process, _process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let parent = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(
            root_handle,
            DwRights(DW_RIGHT_MODIFY.0 | deepwyrm_abi::DW_RIGHT_RESOURCE.0),
        )
        .unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let before = tasks.process_handle_count(process).unwrap();
    assert_eq!(
        task_group_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            parent,
            DwRights(DW_RIGHT_INSPECT.0 | deepwyrm_abi::DW_RIGHT_RESOURCE.0),
            DwUserAddress(BASE),
            &mut cleanup,
        ),
        DW_STATUS_ACCESS_DENIED
    );
    assert_eq!(tasks.process_handle_count(process).unwrap(), before);
    assert!(
        tasks
            .process_handles_mut(process)
            .unwrap()
            .close(&mut registry, parent)
            .unwrap()
            .is_none()
    );
}

#[test]
fn device_resource_claim_requires_domain_membership_and_reclaims_exact_lease() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (domain, domain_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let init_domain_handle = registry.retain_handle(&domain_handle).unwrap();
    let domain_parent = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let owner = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let (member, _member_ref) = tasks.create_process(&mut registry, &domain_parent).unwrap();
    let (init, _init_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let domain_cap = tasks
        .process_handles_mut(member)
        .unwrap()
        .install(
            domain_handle,
            DwRights(deepwyrm_abi::DW_RIGHT_RESOURCE.0 | DW_RIGHT_INSPECT.0),
        )
        .unwrap();
    let snapshot =
        crate::boot::BootResourceGrants::materialize(&[crate::boot::BootResourceDescriptor {
            resource_id: 77,
            device_correlation_id: 77,
            kind: deepwyrm_abi::DW_DEVICE_RESOURCE_KIND_X86_PIO_WITH_PLATFORM_INTERRUPT,
            pio_base: 0x2f8,
            pio_length: 8,
            interrupt_source: 3,
            pci_address: 0,
            pci_ids: 0,
        }])
        .unwrap();
    let grants = crate::boot::BootResourceGrantAuthority::new(snapshot);
    grants.bind_owner(domain, owner).unwrap();
    let resources = DeviceResourceAuthority::<2>::new();
    let mut user = FakeUserMemory::new();
    let rights =
        deepwyrm_abi::dw_object_compatible_rights(deepwyrm_abi::DW_OBJECT_TYPE_DEVICE_RESOURCE);
    let init_cap = tasks
        .process_handles_mut(init)
        .unwrap()
        .install(
            init_domain_handle,
            DwRights(
                deepwyrm_abi::DW_RIGHT_RESOURCE.0
                    | DW_RIGHT_MODIFY.0
                    | DW_RIGHT_DUPLICATE.0
                    | deepwyrm_abi::DW_RIGHT_TRANSFER.0
                    | DW_RIGHT_INSPECT.0,
            ),
        )
        .unwrap();
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            init,
            init_cap,
            77,
            rights,
            DwUserAddress(BASE + 32),
        ),
        DW_STATUS_ACCESS_DENIED
    );
    assert!(
        tasks
            .process_handles_mut(init)
            .unwrap()
            .close(&mut registry, init_cap)
            .unwrap()
            .is_none()
    );

    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            member,
            domain_cap,
            77,
            rights,
            DwUserAddress(BASE),
        ),
        DW_STATUS_SUCCESS
    );
    let first = DwHandle(u64::from_le_bytes(user.bytes[..8].try_into().unwrap()));
    let interrupts = InterruptAuthority::<1>::new();
    let platform = crate::device::InterruptPlatformModel::<1>::new();
    let (_, interrupt) = crate::device::interrupt_create(
        tasks.process_handles_mut(member).unwrap(),
        &mut registry,
        &resources,
        &interrupts,
        &platform,
        first,
        deepwyrm_abi::dw_object_compatible_rights(deepwyrm_abi::DW_OBJECT_TYPE_INTERRUPT),
    )
    .unwrap();
    assert!(
        tasks
            .process_handles_mut(member)
            .unwrap()
            .close(&mut registry, first)
            .unwrap()
            .is_none(),
        "derived Interrupt retains the exact DeviceResource parent"
    );
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            member,
            domain_cap,
            77,
            rights,
            DwUserAddress(BASE + 8),
        ),
        deepwyrm_abi::DW_STATUS_ALREADY_EXISTS
    );
    let interrupt_release = tasks
        .process_handles_mut(member)
        .unwrap()
        .close(&mut registry, interrupt)
        .unwrap()
        .unwrap();
    let interrupt_finalization = interrupts
        .take_finalization(interrupt_release, &platform)
        .unwrap();
    let final_release =
        crate::device::complete_interrupt_finalization(&mut registry, interrupt_finalization)
            .expect("Interrupt finalization releases the last DeviceResource parent pin");
    let finalization = resources.take_finalization(final_release).unwrap();
    crate::device::complete_device_resource_finalization_with_grants(
        &mut registry,
        &grants,
        finalization,
    );
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            member,
            domain_cap,
            77,
            rights,
            DwUserAddress(BASE + 16),
        ),
        DW_STATUS_SUCCESS
    );
    let second = DwHandle(u64::from_le_bytes(user.bytes[16..24].try_into().unwrap()));
    let final_release = tasks
        .process_handles_mut(member)
        .unwrap()
        .close(&mut registry, second)
        .unwrap()
        .unwrap();
    let finalization = resources.take_finalization(final_release).unwrap();
    crate::device::complete_device_resource_finalization_with_grants(
        &mut registry,
        &grants,
        finalization,
    );
    assert!(
        tasks
            .process_handles_mut(member)
            .unwrap()
            .close(&mut registry, domain_cap)
            .unwrap()
            .is_none()
    );
}

#[test]
fn device_resource_claim_handle_errors_precede_terminating_caller_state() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (domain, domain_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let domain_parent = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let owner = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &domain_parent).unwrap();
    let domain_cap = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(
            domain_handle,
            DwRights(deepwyrm_abi::DW_RIGHT_RESOURCE.0 | DW_RIGHT_INSPECT.0),
        )
        .unwrap();
    let wrong_type = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(process_ref, DW_RIGHT_INSPECT)
        .unwrap();
    let snapshot =
        crate::boot::BootResourceGrants::materialize(&[crate::boot::BootResourceDescriptor {
            resource_id: 91,
            device_correlation_id: 91,
            kind: deepwyrm_abi::DW_DEVICE_RESOURCE_KIND_X86_PIO_WITH_PLATFORM_INTERRUPT,
            pio_base: 0x2f8,
            pio_length: 8,
            interrupt_source: 3,
            pci_address: 0,
            pci_ids: 0,
        }])
        .unwrap();
    let grants = crate::boot::BootResourceGrantAuthority::new(snapshot);
    grants.bind_owner(domain, owner).unwrap();
    let resources = DeviceResourceAuthority::<1>::new();
    let rights =
        deepwyrm_abi::dw_object_compatible_rights(deepwyrm_abi::DW_OBJECT_TYPE_DEVICE_RESOURCE);
    let mut user = FakeUserMemory::new();

    let in_flight = tasks.acquire_process_operation(process).unwrap();
    assert!(matches!(
        tasks.terminate_process_authorized(process, 0x51),
        Err(crate::task::TaskError::OperationsInFlight)
    ));
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            process,
            DwHandle(u64::MAX),
            91,
            rights,
            DwUserAddress(BASE),
        ),
        DW_STATUS_BAD_HANDLE
    );
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            process,
            wrong_type,
            91,
            rights,
            DwUserAddress(BASE),
        ),
        DW_STATUS_WRONG_OBJECT_TYPE
    );
    assert_eq!(
        device_resource_claim(
            &mut user,
            &mut registry,
            &mut tasks,
            &grants,
            &resources,
            process,
            domain_cap,
            91,
            rights,
            DwUserAddress(BASE),
        ),
        DW_STATUS_BAD_STATE
    );
    let mut cleanup = CleanupQueue::<16>::new();
    for handle in [domain_cap, wrong_type] {
        cleanup.push_optional(
            tasks
                .process_handles_mut_for_operation(&in_flight, process)
                .unwrap()
                .close(&mut registry, handle)
                .unwrap(),
        );
    }
    tasks.release_process_operation(in_flight).unwrap();
    let effects = tasks.terminate_process_authorized(process, 0x51).unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, process)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(resources.into_iter().flatten().next().is_none());
    cleanup.push_optional(registry.release_internal(process_pin.unwrap()).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn device_resource_claim_publication_failures_use_typed_close_and_restore_capacity() {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (domain, domain_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let domain_parent = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let owner = registry
        .retain_internal_from_handle(&domain_handle)
        .unwrap();
    let (process, _process_ref) = tasks.create_process(&mut registry, &domain_parent).unwrap();
    let domain_cap = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(
            domain_handle,
            DwRights(deepwyrm_abi::DW_RIGHT_RESOURCE.0 | DW_RIGHT_INSPECT.0),
        )
        .unwrap();
    let snapshot =
        crate::boot::BootResourceGrants::materialize(&[crate::boot::BootResourceDescriptor {
            resource_id: 101,
            device_correlation_id: 101,
            kind: deepwyrm_abi::DW_DEVICE_RESOURCE_KIND_X86_PIO_WITH_PLATFORM_INTERRUPT,
            pio_base: 0x2f8,
            pio_length: 8,
            interrupt_source: 3,
            pci_address: 0,
            pci_ids: 0,
        }])
        .unwrap();
    let grants = crate::boot::BootResourceGrantAuthority::new(snapshot);
    grants.bind_owner(domain, owner).unwrap();
    let resources = DeviceResourceAuthority::<1>::new();
    let rights =
        deepwyrm_abi::dw_object_compatible_rights(deepwyrm_abi::DW_OBJECT_TYPE_DEVICE_RESOURCE);
    let baseline_handles = tasks.process_handle_count(process).unwrap();

    for failure in [
        DeviceResourceClaimCommitFailure::Publication,
        DeviceResourceClaimCommitFailure::PostPublication,
    ] {
        let operation = tasks.acquire_process_operation(process).unwrap();
        assert_eq!(
            device_resource_claim_under_operation(
                &mut registry,
                &mut tasks,
                &grants,
                &resources,
                &operation,
                process,
                domain_cap,
                101,
                rights,
                Some(failure),
            ),
            Err(DW_STATUS_NO_RESOURCES)
        );
        tasks.release_process_operation(operation).unwrap();
        assert_eq!(
            grants.state_for(101).unwrap().1,
            crate::boot::BootResourceGrantState::Available
        );
        assert_eq!(resources.live_count(), 0);
        assert_eq!(
            tasks.process_handle_count(process).unwrap(),
            baseline_handles
        );
    }

    let operation = tasks.acquire_process_operation(process).unwrap();
    let resource = device_resource_claim_under_operation(
        &mut registry,
        &mut tasks,
        &grants,
        &resources,
        &operation,
        process,
        domain_cap,
        101,
        rights,
        None,
    )
    .unwrap();
    let final_release = tasks
        .process_handles_mut_for_operation(&operation, process)
        .unwrap()
        .close(&mut registry, resource)
        .unwrap()
        .unwrap();
    let finalization = resources.take_finalization(final_release).unwrap();
    crate::device::complete_device_resource_finalization_with_grants(
        &mut registry,
        &grants,
        finalization,
    );
    let mut cleanup = CleanupQueue::<16>::new();
    cleanup.push_optional(
        tasks
            .process_handles_mut_for_operation(&operation, process)
            .unwrap()
            .close(&mut registry, domain_cap)
            .unwrap(),
    );
    tasks.release_process_operation(operation).unwrap();
    let effects = tasks.terminate_process_authorized(process, 0x52).unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, process)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, retired_resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(retired_resources.into_iter().flatten().next().is_none());
    cleanup.push_optional(registry.release_internal(process_pin.unwrap()).unwrap());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn termination_rejects_reason_type_and_rights_before_target_mutation() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_PROCESS, DW_TERMINATION_AUTHORIZED};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let waits = WaitRegistry::<8>::new();
    let mut terminal_waits = NoTerminalWaitCleanup;
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (current, current_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let (target, target_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    let current_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(current_ref, DW_RIGHT_MODIFY)
        .unwrap();
    let target_full = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(
            target_ref,
            DwRights(DW_RIGHT_DUPLICATE.0 | DW_RIGHT_INSPECT.0 | DW_RIGHT_MODIFY.0),
        )
        .unwrap();
    let target_inspect = tasks
        .process_handles_mut(process)
        .unwrap()
        .duplicate(&mut registry, target_full, DW_RIGHT_INSPECT)
        .unwrap();

    execution
        .start_thread(&mut tasks, current, test_start(0x41))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(current));

    assert!(
        terminal_outcome(
            thread_terminate(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                process,
                current,
                target_full,
                deepwyrm_abi::DwTerminationReason(u32::MAX),
                1,
                &mut cleanup,
            ),
            DW_STATUS_INVALID_ARGUMENT,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert_eq!(
        tasks.thread_info(target).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_CREATED
    );
    assert!(
        terminal_outcome(
            thread_terminate(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                process,
                current,
                process_handle,
                DW_TERMINATION_AUTHORIZED,
                2,
                &mut cleanup,
            ),
            DW_STATUS_WRONG_OBJECT_TYPE,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert!(
        terminal_outcome(
            thread_terminate(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                process,
                current,
                target_inspect,
                DW_TERMINATION_AUTHORIZED,
                3,
                &mut cleanup,
            ),
            DW_STATUS_ACCESS_DENIED,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert_eq!(
        tasks.thread_info(target).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_CREATED
    );
    let prepared = prepare_thread_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut terminal_waits,
        process,
        current,
        target_full,
        DW_TERMINATION_AUTHORIZED,
        0x44,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.target_process(), process);
    assert_eq!(prepared.exited_process(), None);
    assert!(
        terminal_outcome(
            complete_prepared_thread_termination_after_remote_stops_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut terminal_waits,
                crate::cpu::CpuIndex::new(0).unwrap(),
                process,
                current,
                prepared,
                core::array::from_fn(|_| None),
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    let target_info = tasks.thread_info(target).unwrap();
    assert_eq!(target_info.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(target_info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(target_info.detail, 0x44);
    assert_eq!(
        execution.scheduler_state(current),
        Some(SchedulerThreadState::Running)
    );

    for handle in [target_full, target_inspect] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
    let (current_stack, current_context) =
        tasks.thread_execution_resources(current).unwrap().unwrap();
    let deferred = terminal_outcome(
        thread_exit(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            process,
            current,
            0x55,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    );
    assert_eq!(execution.scheduler_state(current), None);
    assert!(execution.stack_bounds(current_stack).is_ok());
    assert!(execution.load_context(current_context).is_ok());
    complete_deferred_current_reclaim(
        &mut registry,
        &execution,
        &waits,
        deferred.unwrap(),
        &mut cleanup,
    );
    assert!(execution.stack_bounds(current_stack).is_err());
    assert!(execution.load_context(current_context).is_err());
    let _ = current_handle;
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

#[test]
fn channel_transfer_moves_event_and_publishes_reduced_receiver_rights() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_OBJECT_TYPE_EVENT, DW_RIGHT_INSPECT, DW_RIGHT_READ,
        DW_RIGHT_TRANSFER, DW_RIGHT_WAIT, DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let channel_rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0);
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            channel_rights,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let source = install_event_for_test(
        &mut registry,
        &mut tasks,
        process,
        &events,
        DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0),
    );
    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: source,
            requested_rights: DW_RIGHT_WAIT,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    user.bytes[FakeUserMemory::offset(BASE + 0x380, 1)] = 0x6b;
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x380),
            1,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(source),
        Err(HandleTableError::InvalidHandle)
    );

    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(BASE + 0x400),
            1,
            DwUserAddress(BASE + 0x480),
            1,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(user.bytes[FakeUserMemory::offset(BASE + 0x400, 1)], 0x6b);
    let received = DwHandle(u64_at(&user, BASE + 0x480));
    assert_ne!(received, source);
    assert_eq!(u64_at(&user, BASE + 0x488), DW_RIGHT_WAIT.0);
    assert_eq!(u32_at(&user, BASE + 0x490), DW_OBJECT_TYPE_EVENT.0);
    assert_eq!(u32_at(&user, BASE + 0x500 + 12), 1);
    assert_eq!(u32_at(&user, BASE + 0x500 + 20), 1);
    let resolved = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            received,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_EVENT),
            DW_RIGHT_WAIT,
        )
        .unwrap();
    assert_eq!(resolved.rights(), DW_RIGHT_WAIT);
    assert!(
        registry
            .release_internal(resolved.into_internal())
            .unwrap()
            .is_none()
    );

    close_event_for_test(&mut registry, &mut tasks, process, &events, received);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_transfer_descriptor_validation_precedes_source_mutation() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_INSPECT, DW_RIGHT_READ, DW_RIGHT_TRANSFER, DW_RIGHT_WAIT,
        DW_RIGHT_WRITE, DwHandleTransferOperation,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let source_rights = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0);
    let source = install_event_for_test(&mut registry, &mut tasks, process, &events, source_rights);
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: DwHandle(u64::MAX),
            requested_rights: DW_RIGHT_WAIT,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 1,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: source,
            requested_rights: DW_RIGHT_WAIT,
            operation: DwHandleTransferOperation(99),
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );

    for address in [BASE + 0x300, BASE + 0x328] {
        write_handle_transfer(
            &mut user,
            address,
            deepwyrm_abi::DwHandleTransferV1 {
                handle: source,
                requested_rights: DW_RIGHT_WAIT,
                operation: DW_HANDLE_TRANSFER_MOVE,
                reserved0: 0,
                reserved: [0; 2],
            },
        );
    }
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            2,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(source)
            .unwrap()
            .rights,
        source_rights
    );

    close_event_for_test(&mut registry, &mut tasks, process, &events, source);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_queue_full_preserves_transfer_source_authority() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_INSPECT, DW_RIGHT_READ, DW_RIGHT_TRANSFER, DW_RIGHT_WAIT,
        DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let source_rights = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0);
    let source = install_event_for_test(&mut registry, &mut tasks, process, &events, source_rights);
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    for _ in 0..4 {
        assert_eq!(
            channel_send(
                &mut user,
                &mut staging,
                &mut registry,
                &channels,
                &waits,
                &mut tasks,
                &execution,
                process,
                endpoint0,
                DwUserAddress(0),
                0,
                DwUserAddress(0),
                0,
                0,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }
    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: source,
            requested_rights: DW_RIGHT_WAIT,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_WOULD_BLOCK
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(source)
            .unwrap()
            .rights,
        source_rights
    );

    close_event_for_test(&mut registry, &mut tasks, process, &events, source);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_peer_self_reference_is_rejected_but_sending_endpoint_move_succeeds() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_OBJECT_TYPE_CHANNEL, DW_RIGHT_READ, DW_RIGHT_TRANSFER,
        DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let channel_rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0);
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            channel_rights,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: endpoint1,
            requested_rights: DW_RIGHT_READ,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    let peer_pin = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            endpoint1,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_CHANNEL),
            DW_RIGHT_READ,
        )
        .unwrap();
    assert!(
        registry
            .release_internal(peer_pin.into_internal())
            .unwrap()
            .is_none()
    );

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: endpoint0,
            requested_rights: DW_RIGHT_WRITE,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(endpoint0),
        Err(HandleTableError::InvalidHandle)
    );
    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x480),
            1,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let moved_endpoint0 = DwHandle(u64_at(&user, BASE + 0x480));
    assert_ne!(moved_endpoint0, endpoint0);
    assert_eq!(u64_at(&user, BASE + 0x488), DW_RIGHT_WRITE.0);
    assert_eq!(u32_at(&user, BASE + 0x490), DW_OBJECT_TYPE_CHANNEL.0);

    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        moved_endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_cross_pair_cycle_is_rejected_and_all_authority_is_recyclable() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_INSPECT, DW_RIGHT_READ, DW_RIGHT_TRANSFER, DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let rights =
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0);
    let [a0, a1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        rights,
        BASE + 0x180,
    );
    let [b0, b1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        rights,
        BASE + 0x1a0,
    );
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: b0,
            requested_rights: DW_RIGHT_READ,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            a1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        tasks.process_handles(process).unwrap().inspect_basic(b0),
        Err(HandleTableError::InvalidHandle)
    );

    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: a0,
            requested_rights: DW_RIGHT_READ,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            b1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(a0)
            .unwrap()
            .rights,
        rights
    );

    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, a0, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    complete_channel_cleanup_for_test(&mut registry, &channels, &waits, cleanup);
    for handle in [a1, b1] {
        let mut close_cleanup = CleanupQueue::<16>::new();
        assert_eq!(
            handle_close(
                &mut registry,
                &mut tasks,
                process,
                handle,
                &mut close_cleanup,
            ),
            DW_STATUS_SUCCESS
        );
        complete_channel_cleanup_for_test(&mut registry, &channels, &waits, close_cleanup);
    }
    assert_eq!(tasks.process_handle_count(process).unwrap(), 1);

    let recycled_a = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        rights,
        BASE + 0x1c0,
    );
    let recycled_b = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        rights,
        BASE + 0x1e0,
    );
    for handle in recycled_a.into_iter().chain(recycled_b) {
        close_channel_for_test(
            &mut registry,
            &mut tasks,
            process,
            &channels,
            &waits,
            handle,
        );
    }
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut CleanupQueue::new(),
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_long_cycle_in_multi_handle_batch_rolls_back_every_source() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_INSPECT, DW_RIGHT_READ, DW_RIGHT_TRANSFER, DW_RIGHT_WAIT,
        DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<3, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<1>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let channel_rights =
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0);
    let [a0, a1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        channel_rights,
        BASE + 0x180,
    );
    let [b0, b1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        channel_rights,
        BASE + 0x1a0,
    );
    let [c0, c1] = create_channel_pair_for_test(
        &mut user,
        &mut registry,
        &channels,
        &mut tasks,
        process,
        channel_rights,
        BASE + 0x1c0,
    );
    let event_rights = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0);
    let event = install_event_for_test(&mut registry, &mut tasks, process, &events, event_rights);
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    for (sender, transferred) in [(a1, b0), (b1, c0)] {
        write_handle_transfer(
            &mut user,
            BASE + 0x300,
            deepwyrm_abi::DwHandleTransferV1 {
                handle: transferred,
                requested_rights: DW_RIGHT_READ,
                operation: DW_HANDLE_TRANSFER_MOVE,
                reserved0: 0,
                reserved: [0; 2],
            },
        );
        assert_eq!(
            channel_send(
                &mut user,
                &mut staging,
                &mut registry,
                &channels,
                &waits,
                &mut tasks,
                &execution,
                process,
                sender,
                DwUserAddress(0),
                0,
                DwUserAddress(BASE + 0x300),
                1,
                0,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }

    for (index, (handle, requested_rights)) in [(event, DW_RIGHT_WAIT), (a0, DW_RIGHT_READ)]
        .into_iter()
        .enumerate()
    {
        write_handle_transfer(
            &mut user,
            BASE + 0x300 + (index as u64 * 40),
            deepwyrm_abi::DwHandleTransferV1 {
                handle,
                requested_rights,
                operation: DW_HANDLE_TRANSFER_MOVE,
                reserved0: 0,
                reserved: [0; 2],
            },
        );
    }
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            c1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            2,
            0,
            &mut cleanup,
        ),
        DW_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(event)
            .unwrap()
            .rights,
        event_rights
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(a0)
            .unwrap()
            .rights,
        channel_rights
    );

    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    for handle in [a0, a1, b1, c1] {
        let mut close_cleanup = CleanupQueue::<16>::new();
        assert_eq!(
            handle_close(
                &mut registry,
                &mut tasks,
                process,
                handle,
                &mut close_cleanup,
            ),
            DW_STATUS_SUCCESS
        );
        complete_channel_cleanup_for_test(&mut registry, &channels, &waits, close_cleanup);
    }
    assert_eq!(tasks.process_handle_count(process).unwrap(), 1);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut CleanupQueue::new(),
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_receive_denied_outputs_preserve_head_transfer_and_receiver_table() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_OBJECT_TYPE_EVENT, DW_RIGHT_INSPECT, DW_RIGHT_READ,
        DW_RIGHT_TRANSFER, DW_RIGHT_WAIT, DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<2>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let receiver_pin = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            endpoint1,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_CHANNEL),
            DW_RIGHT_READ,
        )
        .unwrap();
    let receiver_key = ChannelEndpointKey::from_object_id(receiver_pin.object_id());

    let source = install_event_for_test(
        &mut registry,
        &mut tasks,
        process,
        &events,
        DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0),
    );
    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: source,
            requested_rights: DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_INSPECT.0),
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    let head_input = FakeUserMemory::offset(BASE + 0x380, 4);
    user.bytes[head_input..head_input + 4].copy_from_slice(b"head");
    let tail_input = FakeUserMemory::offset(BASE + 0x390, 4);
    user.bytes[tail_input..tail_input + 4].copy_from_slice(b"tail");
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x380),
            4,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x390),
            4,
            DwUserAddress(0),
            0,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(source),
        Err(HandleTableError::InvalidHandle)
    );
    let receiver_handle_count = tasks.process_handle_count(process).unwrap();

    let out_bytes = BASE + 0x500;
    let out_handles = BASE + 0x580;
    let out_result = BASE + 0x680;
    let byte_output = FakeUserMemory::offset(out_bytes, 4);
    let handle_output =
        FakeUserMemory::offset(out_handles, DW_RECEIVED_HANDLE_INFO_V1_SIZE as usize);
    let result_output =
        FakeUserMemory::offset(out_result, DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize);
    for denied in [out_result, out_bytes, out_handles] {
        user.bytes[byte_output..byte_output + 4].fill(0xa5);
        user.bytes[handle_output..handle_output + DW_RECEIVED_HANDLE_INFO_V1_SIZE as usize]
            .fill(0xa5);
        user.bytes[result_output..result_output + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
            .fill(0xa5);
        user.deny_write_at = Some(denied);
        assert_eq!(
            channel_receive(
                &mut user,
                &mut staging,
                &mut registry,
                &channels,
                &waits,
                &mut tasks,
                &execution,
                process,
                endpoint1,
                DwUserAddress(out_bytes),
                4,
                DwUserAddress(out_handles),
                1,
                DwUserAddress(out_result),
                &mut cleanup,
            ),
            DW_STATUS_BAD_ADDRESS
        );
        user.deny_write_at = None;

        assert!(
            user.bytes[byte_output..byte_output + 4]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        assert!(
            user.bytes[handle_output..handle_output + DW_RECEIVED_HANDLE_INFO_V1_SIZE as usize]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        assert!(
            user.bytes[result_output..result_output + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        assert_eq!(
            tasks.process_handle_count(process).unwrap(),
            receiver_handle_count
        );
        let head = channels.peek_receive(receiver_key).unwrap();
        assert_eq!(head.required_bytes, 4);
        assert_eq!(head.required_handles, 1);
    }

    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(out_bytes),
            4,
            DwUserAddress(out_handles),
            1,
            DwUserAddress(out_result),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(&user.bytes[byte_output..byte_output + 4], b"head");
    let received = DwHandle(u64_at(&user, out_handles));
    assert_eq!(
        tasks
            .process_handles(process)
            .unwrap()
            .inspect_basic(received)
            .unwrap()
            .rights,
        DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_INSPECT.0)
    );
    assert_eq!(u32_at(&user, out_handles + 16), DW_OBJECT_TYPE_EVENT.0);
    assert_eq!(
        tasks.process_handle_count(process).unwrap(),
        receiver_handle_count + 1
    );
    assert_eq!(u32_at(&user, out_result + 8), 4);
    assert_eq!(u32_at(&user, out_result + 12), 1);

    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(out_bytes),
            4,
            DwUserAddress(0),
            0,
            DwUserAddress(out_result),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(&user.bytes[byte_output..byte_output + 4], b"tail");
    assert_eq!(u32_at(&user, out_result + 12), 0);

    close_event_for_test(&mut registry, &mut tasks, process, &events, received);
    assert!(
        registry
            .release_internal(receiver_pin.into_internal())
            .unwrap()
            .is_none()
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn channel_receive_handle_capacity_failure_preserves_queued_datagram() {
    use deepwyrm_abi::{
        DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_INSPECT, DW_RIGHT_READ, DW_RIGHT_TRANSFER, DW_RIGHT_WAIT,
        DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let events = EventAuthority::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let source = install_event_for_test(
        &mut registry,
        &mut tasks,
        process,
        &events,
        DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0),
    );
    write_handle_transfer(
        &mut user,
        BASE + 0x300,
        deepwyrm_abi::DwHandleTransferV1 {
            handle: source,
            requested_rights: DW_RIGHT_WAIT,
            operation: DW_HANDLE_TRANSFER_MOVE,
            reserved0: 0,
            reserved: [0; 2],
        },
    );
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x300),
            1,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );

    let mut fillers = [DwHandle(0); 5];
    for filler in &mut fillers {
        *filler =
            install_event_for_test(&mut registry, &mut tasks, process, &events, DW_RIGHT_WAIT);
    }
    assert_eq!(tasks.process_handle_count(process).unwrap(), 8);
    let result_offset =
        FakeUserMemory::offset(BASE + 0x700, DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize);
    user.bytes[result_offset..result_offset + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
        .fill(0xa5);
    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x600),
            1,
            DwUserAddress(BASE + 0x700),
            &mut cleanup,
        ),
        DW_STATUS_NO_RESOURCES
    );
    assert!(
        user.bytes[result_offset..result_offset + DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize]
            .iter()
            .all(|byte| *byte == 0xa5)
    );
    assert_eq!(tasks.process_handle_count(process).unwrap(), 8);

    close_event_for_test(&mut registry, &mut tasks, process, &events, fillers[0]);
    assert_eq!(tasks.process_handle_count(process).unwrap(), 7);
    assert_eq!(
        channel_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(0),
            0,
            DwUserAddress(BASE + 0x600),
            1,
            DwUserAddress(BASE + 0x700),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let received = DwHandle(u64_at(&user, BASE + 0x600));
    assert_eq!(u32_at(&user, BASE + 0x700 + 12), 1);
    assert_eq!(u32_at(&user, BASE + 0x700 + 20), 1);
    assert_eq!(tasks.process_handle_count(process).unwrap(), 8);

    close_event_for_test(&mut registry, &mut tasks, process, &events, received);
    for filler in fillers.into_iter().skip(1) {
        close_event_for_test(&mut registry, &mut tasks, process, &events, filler);
    }
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn deferred_signal_before_block_commit_is_completed_without_a_stale_wake_panic() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_EVENT, DW_RIGHT_MODIFY, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (thread, thread_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    execution
        .start_thread(&mut tasks, thread, test_start(0x71))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(thread));

    let events = EventAuthority::<1>::new();
    let waits = WaitRegistry::<2>::new();
    let (event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(event_ref, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();

    let block = execution.prepare_block_current(thread).unwrap();
    let wake = block.wake_key();
    let operation = crate::task::BlockedOperation::publish(
        execution.blocked_operations(),
        process,
        thread,
        wake,
        (),
    )
    .unwrap();
    let target = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            event_handle,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_EVENT),
            DW_RIGHT_WAIT,
        )
        .unwrap();
    assert!(matches!(
        events
            .register_wait(
                &waits,
                target,
                deepwyrm_abi::DW_SIGNAL_SIGNALED,
                0,
                thread,
                wake
            )
            .unwrap(),
        crate::wait::EventWaitOutcome::Registered(_)
    ));
    let wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            deepwyrm_abi::DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
    assert_eq!(waits.len(), 0);
    let winner = crate::task::BlockedOperationWinner::Signal {
        item_index: 0,
        observed: deepwyrm_abi::DW_SIGNAL_SIGNALED,
    };
    assert_eq!(
        execution.blocked_operations().winner(wake),
        Ok(Some(winner))
    );
    assert_eq!(
        execution
            .blocked_operations()
            .try_claim_winner(wake, crate::task::BlockedOperationWinner::Timeout),
        Ok(false)
    );
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Running)
    );
    assert_eq!(
        operation.complete_with(execution.blocked_operations(), winner, |_| ()),
        Ok(())
    );
    execution.cancel_block(block).unwrap();

    let event_final = tasks
        .process_handles_mut(process)
        .unwrap()
        .close(&mut registry, event_handle)
        .unwrap()
        .unwrap();
    crate::wait::complete_event_finalization(
        &mut registry,
        events.take_finalization(event_final).unwrap(),
    );
    assert!(
        tasks
            .process_handles_mut(process)
            .unwrap()
            .close(&mut registry, process_handle)
            .unwrap()
            .is_none()
    );
    assert!(registry.release_handle(thread_ref).unwrap().is_none());
}

#[test]
#[should_panic(
    expected = "wait registration carried a foreign or unissued wake key: ForeignBlockToken"
)]
fn deferred_signal_routed_to_a_foreign_execution_domain_fails_stopped() {
    let mut registry = ObjectRegistry::<16>::new();
    let events = EventAuthority::<1>::new();
    let waits = WaitRegistry::<1>::new();
    let (event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let wait_pin = registry.retain_internal_from_handle(&event_ref).unwrap();
    let thread_creation = registry
        .create(deepwyrm_abi::DW_OBJECT_TYPE_THREAD)
        .unwrap();
    let thread = ThreadKey::from_object_id(thread_creation.id());
    registry.cancel_creation(thread_creation).unwrap();

    let foreign_scheduler = crate::task::CooperativeScheduler::<1>::new();
    let reservation = foreign_scheduler.reserve(thread).unwrap();
    foreign_scheduler.commit(reservation).unwrap();
    foreign_scheduler.schedule_next().unwrap();
    let block = foreign_scheduler.prepare_block_current(thread).unwrap();
    let _registration = waits
        .register(
            wait_pin,
            deepwyrm_abi::DW_SIGNAL_SIGNALED,
            0,
            thread,
            block.wake_key(),
        )
        .unwrap();
    let wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            deepwyrm_abi::DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();

    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    complete_wait_wakes(
        &mut registry,
        &execution,
        wakes,
        &mut CleanupQueue::<16>::new(),
    );
}

fn wait_running_fixture() -> (
    ObjectRegistry<16>,
    Tasks,
    ExecutionDomain<1>,
    ProcessKey,
    ThreadKey,
    DwHandle,
) {
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let parent = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            process_handle,
            AcceptedObjectTypes::One(deepwyrm_abi::DW_OBJECT_TYPE_PROCESS),
            DW_RIGHT_MODIFY,
        )
        .unwrap();
    let (thread, thread_ref) = tasks
        .create_thread(&mut registry, &parent.into_internal())
        .unwrap();
    assert!(registry.release_handle(thread_ref).unwrap().is_none());
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    execution
        .start_thread(&mut tasks, thread, test_start(0xd1))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(thread));
    (registry, tasks, execution, process, thread, process_handle)
}

fn write_wait_item(
    user: &mut FakeUserMemory,
    address: u64,
    index: usize,
    handle: DwHandle,
    signals: deepwyrm_abi::DwSignals,
) {
    let start =
        FakeUserMemory::offset(address, (index + 1) * WAIT_ITEM_BYTES) + index * WAIT_ITEM_BYTES;
    user.bytes[start..start + 8].copy_from_slice(&handle.0.to_le_bytes());
    user.bytes[start + 8..start + 16].copy_from_slice(&signals.0.to_le_bytes());
}

#[test]
#[allow(
    unsafe_code,
    reason = "the test gives the F7 suspend coordinator process-owned aligned stack carriers and inspects the fresh destination plan"
)]
fn wait_suspend_plan_switches_to_fresh_runnable_sibling() {
    extern crate std;
    #[repr(align(4096))]
    struct Region([u8; 0x12_000]);

    fn owned_bounds(region: &mut Region) -> crate::memory::kernel_stack::KernelStackBounds {
        let guard = region.0.as_mut_ptr() as u64;
        crate::memory::kernel_stack::KernelStackBounds::new(guard, guard + 0x1000, guard + 0x11_000)
            .unwrap()
    }

    let mut first_region = std::boxed::Box::new(Region([0; 0x12_000]));
    let mut second_region = std::boxed::Box::new(Region([0; 0x12_000]));
    let first_bounds = owned_bounds(&mut first_region);
    let second_bounds = owned_bounds(&mut second_region);

    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (_process, process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let process_owner = registry.retain_internal_from_handle(&process_ref).unwrap();
    let (first, _first_ref) = tasks.create_thread(&mut registry, &process_owner).unwrap();
    let (second, _second_ref) = tasks.create_thread(&mut registry, &process_owner).unwrap();
    assert!(registry.release_internal(process_owner).unwrap().is_none());
    assert!(registry.release_internal(root_owner).unwrap().is_none());

    let execution = ExecutionDomain::<2>::new([first_bounds, second_bounds]).unwrap();
    execution
        .start_thread(&mut tasks, first, test_start(0xe1))
        .unwrap();
    execution
        .start_thread(&mut tasks, second, test_start(0xe2))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(first));
    let (_second_stack, second_context) =
        tasks.thread_execution_resources(second).unwrap().unwrap();
    assert_eq!(execution.kernel_continuation_rsp(second_context), Ok(0));

    let (blocked, decision) = execution.block_current(first).unwrap();
    let state = WaitSuspendState {
        wake: blocked.into_wake_key(),
        decision,
    };
    let trusted_entry = 0xffff_8000_0012_3000;
    let plan = match unsafe { prepare_wait_suspend_plan(&tasks, &execution, state, trusted_entry) }
        .unwrap()
    {
        crate::syscall::native::NativeSuspendPlan::Switch(plan) => plan,
        crate::syscall::native::NativeSuspendPlan::IdleCurrent
        | crate::syscall::native::NativeSuspendPlan::ServiceRendezvous => {
            panic!("fresh runnable sibling must be selected instead of idle")
        }
    };
    assert_eq!(plan.next_stack(), second_bounds);
    assert_eq!(plan.next_rsp() & 0xf, 8);
    assert_eq!(execution.kernel_continuation_rsp(second_context), Ok(0));
}

struct AdapterDeadline<const N: usize> {
    queue: crate::time::DeadlineQueue<N>,
}

impl<const N: usize> AdapterDeadline<N> {
    fn new() -> Self {
        Self {
            queue: crate::time::DeadlineQueue::new(),
        }
    }
}

struct AdapterTimerDeadline<const N: usize> {
    now_ns: u64,
    queue: crate::time::DeadlineQueue<N, crate::time::TimerExpiryToken>,
}

impl<const N: usize> AdapterTimerDeadline<N> {
    fn new(now_ns: u64) -> Self {
        Self {
            now_ns,
            queue: crate::time::DeadlineQueue::new(),
        }
    }

    fn expire_at(&mut self, now_ns: u64) -> [Option<crate::time::TimerExpiryToken>; N] {
        self.now_ns = now_ns;
        let mut expired = core::array::from_fn(|_| None);
        self.queue.expire(now_ns, &mut expired);
        expired
    }
}

impl<const N: usize> crate::time::TimerDeadlineAuthority for AdapterTimerDeadline<N> {
    fn replace_timer_deadline(
        &mut self,
        old: Option<&crate::time::DeadlineRegistration>,
        deadline_ns: u64,
        token: crate::time::TimerExpiryToken,
    ) -> Result<Option<crate::time::DeadlineRegistration>, crate::time::TimerDeadlineError> {
        if deadline_ns <= self.now_ns {
            if let Some(old) = old {
                self.queue
                    .cancel_if_live_ref(old)
                    .map_err(|_| crate::time::TimerDeadlineError::Fault)?;
            }
            return Ok(None);
        }
        if let Some(old) = old
            && let Some(registration) = self
                .queue
                .replace_if_live(old, deadline_ns, token)
                .map_err(|error| match error {
                    crate::time::DeadlineQueueError::Capacity => {
                        crate::time::TimerDeadlineError::Capacity
                    }
                    _ => crate::time::TimerDeadlineError::Fault,
                })?
        {
            return Ok(Some(registration));
        }
        self.queue
            .register(deadline_ns, token)
            .map(Some)
            .map_err(|error| match error {
                crate::time::DeadlineQueueError::Capacity => {
                    crate::time::TimerDeadlineError::Capacity
                }
                _ => crate::time::TimerDeadlineError::Fault,
            })
    }

    fn cancel_timer_deadline(
        &mut self,
        registration: &crate::time::DeadlineRegistration,
    ) -> Result<(), crate::time::TimerDeadlineError> {
        self.queue
            .cancel_if_live_ref(registration)
            .map(|_| ())
            .map_err(|_| crate::time::TimerDeadlineError::Fault)
    }
}

impl<const N: usize> crate::wait::engine::WaitDeadlineAuthority for AdapterDeadline<N> {
    fn register_wait_deadline(
        &mut self,
        deadline_ns: u64,
        wake: crate::task::BlockWakeKey,
    ) -> Result<crate::time::DeadlineRegistration, crate::wait::engine::WaitDeadlineError> {
        self.queue
            .register(deadline_ns, wake)
            .map_err(|error| match error {
                crate::time::DeadlineQueueError::Capacity => {
                    crate::wait::engine::WaitDeadlineError::Capacity
                }
                _ => crate::wait::engine::WaitDeadlineError::Fault,
            })
    }

    fn cancel_wait_deadline(
        &mut self,
        registration: crate::time::DeadlineRegistration,
    ) -> Result<(), crate::wait::engine::WaitDeadlineError> {
        self.queue
            .cancel_if_live(registration)
            .map(|_| ())
            .map_err(|_| crate::wait::engine::WaitDeadlineError::Fault)
    }
}

#[test]
#[allow(
    unsafe_code,
    reason = "the fixture retains the blocked Thread's physical idle continuation and fixed synthetic entry"
)]
fn signal_timeout_race_has_exactly_one_winner_in_both_orders() {
    use deepwyrm_abi::{DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    fn run(timeout_first: bool) {
        let (mut registry, mut tasks, execution, process, thread, process_handle) =
            wait_running_fixture();
        let events = EventAuthority::<1>::new();
        let timers = TimerAuthority::<1>::new();
        let channels = ChannelAuthority::<1, 2>::new();
        let waits = WaitRegistry::<8>::new();
        let mut user = FakeUserMemory::new();
        let (event_key, reference) = events.create_event(&mut registry).unwrap();
        let event = tasks
            .process_handles_mut(process)
            .unwrap()
            .install(reference, DW_RIGHT_WAIT)
            .unwrap();
        let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
        let mut deadlines = AdapterDeadline::<2>::new();
        let out = BASE + 0x980;
        let state = match wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            Some(&mut deadlines),
            process,
            thread,
            event,
            DW_SIGNAL_SIGNALED,
            deepwyrm_abi::DwDeadline(50),
            DwUserAddress(out),
        ) {
            WaitSyscallAction::Suspended(state) => state,
            other => panic!("finite race wait did not suspend: {other:?}"),
        };
        assert_eq!(user.owned_outputs, 1);
        assert_eq!(waits.len(), 1);

        let mut expired = [None; 2];
        let mut cleanup = CleanupQueue::<16>::new();
        if timeout_first {
            assert_eq!(deadlines.queue.expire(50, &mut expired), 1);
            assert_eq!(expired[0], Some(state.wake_key()));
            assert!(
                crate::wait::engine::claim_timeout_and_wake(&execution, state.wake_key()).unwrap()
            );
            let wakes = events
                .signal(
                    event_key,
                    deepwyrm_abi::DwSignals(0),
                    DW_SIGNAL_SIGNALED,
                    &waits,
                )
                .unwrap();
            complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
        } else {
            let wakes = events
                .signal(
                    event_key,
                    deepwyrm_abi::DwSignals(0),
                    DW_SIGNAL_SIGNALED,
                    &waits,
                )
                .unwrap();
            complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
            assert_eq!(deadlines.queue.expire(50, &mut expired), 1);
            assert_eq!(expired[0], Some(state.wake_key()));
            assert!(
                !crate::wait::engine::claim_timeout_and_wake(&execution, state.wake_key()).unwrap()
            );
        }

        assert_eq!(waits.len(), 0);
        assert_eq!(
            execution.scheduler_state(thread),
            Some(SchedulerThreadState::Runnable)
        );
        assert!(matches!(
            unsafe { poll_wait_idle_suspend(&tasks, &execution, state, 0xffff_8000_0012_3000) }
                .unwrap(),
            crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent
        ));
        let status = resume_wait_thread_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            Some(&mut deadlines),
            thread,
            &mut cleanup,
        )
        .unwrap();
        assert_eq!(user.owned_outputs, 0);
        assert!(!operations.contains_thread(thread));
        if timeout_first {
            assert_eq!(status, DW_STATUS_TIMED_OUT);
            assert_eq!(u32_at(&user, out), 0);
        } else {
            assert_eq!(status, DW_STATUS_SUCCESS);
            assert_eq!(u32_at(&user, out + 8), 0);
            assert_eq!(u64_at(&user, out + 16), DW_SIGNAL_SIGNALED.0);
        }

        close_event_for_test(&mut registry, &mut tasks, process, &events, event);
        assert_eq!(
            handle_close(
                &mut registry,
                &mut tasks,
                process,
                process_handle,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }

    run(false);
    run(true);
}

#[test]
#[allow(
    unsafe_code,
    reason = "the fixture retains the blocked Thread's physical idle continuation and fixed synthetic entry"
)]
fn deferred_signal_after_timeout_resume_releases_stale_registration_pins() {
    use deepwyrm_abi::{DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let mut deadlines = AdapterDeadline::<2>::new();
    let out = BASE + 0x980;
    let state = match wait_one_syscall(
        &mut user,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        Some(&mut deadlines),
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        deepwyrm_abi::DwDeadline(50),
        DwUserAddress(out),
    ) {
        WaitSyscallAction::Suspended(state) => state,
        other => panic!("finite stale-ledger wait did not suspend: {other:?}"),
    };

    let delayed_wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    assert_eq!(waits.len(), 0);

    let mut expired = [None; 2];
    assert_eq!(deadlines.queue.expire(50, &mut expired), 1);
    assert_eq!(expired[0], Some(state.wake_key()));
    assert!(crate::wait::engine::claim_timeout_and_wake(&execution, state.wake_key()).unwrap());
    assert!(matches!(
        unsafe { poll_wait_idle_suspend(&tasks, &execution, state, 0xffff_8000_0012_3000) }
            .unwrap(),
        crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent
    ));

    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        resume_wait_thread_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            Some(&mut deadlines),
            thread,
            &mut cleanup,
        )
        .unwrap(),
        DW_STATUS_TIMED_OUT
    );
    assert_eq!(
        execution.blocked_operations().winner(state.wake_key()),
        Err(crate::task::BlockedOperationError::StaleReservation)
    );

    complete_wait_wakes(&mut registry, &execution, delayed_wakes, &mut cleanup);
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
#[allow(
    unsafe_code,
    reason = "the fixture retains the blocked Thread's physical idle continuation and fixed synthetic entry"
)]
fn public_finite_wait_idles_then_timeout_resumes_in_place_and_discards_output() {
    use deepwyrm_abi::{DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (_event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DW_RIGHT_WAIT)
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let mut deadlines = AdapterDeadline::<2>::new();
    let out = BASE + 0x980;

    let suspended = match wait_one_syscall(
        &mut user,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        Some(&mut deadlines),
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        DwDeadline(50),
        DwUserAddress(out),
    ) {
        WaitSyscallAction::Suspended(state) => state,
        other => panic!("finite public wait did not suspend: {other:?}"),
    };
    assert_eq!(user.owned_outputs, 1);
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Blocked)
    );
    assert!(matches!(
        unsafe { prepare_wait_suspend_plan(&tasks, &execution, suspended, 0xffff_8000_0012_3000) },
        Ok(crate::syscall::native::NativeSuspendPlan::IdleCurrent)
    ));

    let mut expired = [None; 2];
    assert_eq!(deadlines.queue.expire(50, &mut expired), 1);
    assert_eq!(expired[0], Some(suspended.wake_key()));
    assert!(crate::wait::engine::claim_timeout_and_wake(&execution, suspended.wake_key()).unwrap());
    assert!(matches!(
        unsafe { poll_wait_idle_suspend(&tasks, &execution, suspended, 0xffff_8000_0012_3000) }
            .unwrap(),
        crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent
    ));
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Running)
    );

    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        resume_wait_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            Some(&mut deadlines),
            suspended.wake_key(),
            &mut cleanup,
        )
        .unwrap(),
        DW_STATUS_TIMED_OUT
    );
    assert_eq!(user.owned_outputs, 0);
    assert_eq!(
        &user.bytes[0x980..0x980 + DW_WAIT_RESULT_V1_SIZE as usize],
        &[0; DW_WAIT_RESULT_V1_SIZE as usize]
    );
    assert!(!operations.contains_thread(thread));
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

struct NativeWaitHarness<'a> {
    user: &'a mut FakeUserMemory,
    registry: &'a mut ObjectRegistry<16>,
    tasks: &'a mut Tasks,
    events: &'a EventAuthority<1>,
    timers: &'a TimerAuthority<1>,
    channels: &'a ChannelAuthority<1, 2>,
    waits: &'a WaitRegistry<8>,
    execution: &'a ExecutionDomain<1>,
    operations: &'a mut WaitOperationRegistry<FakeOwnedOutput, 1>,
    process: ProcessKey,
    thread: ThreadKey,
    control: NativeWaitControl,
}

impl crate::syscall::native::NativeSyscallHandler for NativeWaitHarness<'_> {
    fn handle(
        &mut self,
        request: crate::syscall::native::NativeSyscallRequest,
    ) -> crate::syscall::native::NativeSyscallResult {
        let action = match request {
            crate::syscall::native::NativeSyscallRequest::WaitOne {
                handle,
                signals,
                deadline,
                out_result,
            } => wait_one_syscall(
                self.user,
                self.registry,
                self.tasks,
                self.events,
                self.timers,
                self.channels,
                self.waits,
                self.execution,
                self.operations,
                None,
                self.process,
                self.thread,
                handle,
                signals,
                deadline,
                out_result,
            ),
            crate::syscall::native::NativeSyscallRequest::WaitMany {
                items,
                item_count,
                mode,
                deadline,
                out_result,
            } => wait_many_syscall(
                self.user,
                self.registry,
                self.tasks,
                self.events,
                self.timers,
                self.channels,
                self.waits,
                self.execution,
                self.operations,
                None,
                self.process,
                self.thread,
                items,
                item_count,
                mode,
                deadline,
                out_result,
            ),
            _ => panic!("native F7 harness received a non-wait request"),
        };
        self.control.accept(action)
    }
}

#[test]
#[allow(
    unsafe_code,
    reason = "the fixture retains the blocked Thread's physical idle continuation and fixed synthetic entry"
)]
fn native_wait_ids_route_through_real_wait_transactions_and_resume_control() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_DEADLINE_NOW, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_WAIT_MODE_ANY,
        DwKnownSyscall,
    };

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DW_RIGHT_WAIT)
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let out_one = BASE + 0x900;

    let mut control = {
        let mut harness = NativeWaitHarness {
            user: &mut user,
            registry: &mut registry,
            tasks: &mut tasks,
            events: &events,
            timers: &timers,
            channels: &channels,
            waits: &waits,
            execution: &execution,
            operations: &mut operations,
            process,
            thread,
            control: NativeWaitControl::new(),
        };
        let begin = crate::syscall::native::dispatch_native(
            &mut harness,
            DwKnownSyscall::WaitOne.id(),
            crate::syscall::RawSyscallArguments::new([
                event.0,
                DW_SIGNAL_SIGNALED.0,
                DW_DEADLINE_INFINITE.0,
                out_one,
                0,
                0,
            ]),
        );
        assert_eq!(begin.status, DW_STATUS_SUCCESS);
        assert_eq!(begin.control, SyscallControl::SuspendCurrent);
        core::mem::replace(&mut harness.control, NativeWaitControl::new())
    };
    assert!(matches!(
        unsafe { control.prepare_suspend(&tasks, &execution, 0xffff_8000_0012_3000) }.unwrap(),
        crate::syscall::native::NativeSuspendPlan::IdleCurrent
    ));

    let wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
    assert!(matches!(
        unsafe { control.poll_idle(&tasks, &execution, 0xffff_8000_0012_3000) }.unwrap(),
        crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent
    ));
    assert!(control.is_clear());
    assert_eq!(
        resume_wait_thread_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            None,
            thread,
            &mut cleanup,
        )
        .unwrap(),
        DW_STATUS_SUCCESS
    );
    assert_eq!(u32_at(&user, out_one + 8), 0);
    assert_eq!(u64_at(&user, out_one + 16), DW_SIGNAL_SIGNALED.0);

    let items = BASE + 0xa00;
    let out_many = BASE + 0xb00;
    write_wait_item(&mut user, items, 0, event, DW_SIGNAL_SIGNALED);
    let immediate = {
        let mut harness = NativeWaitHarness {
            user: &mut user,
            registry: &mut registry,
            tasks: &mut tasks,
            events: &events,
            timers: &timers,
            channels: &channels,
            waits: &waits,
            execution: &execution,
            operations: &mut operations,
            process,
            thread,
            control,
        };
        let immediate = crate::syscall::native::dispatch_native(
            &mut harness,
            DwKnownSyscall::WaitMany.id(),
            crate::syscall::RawSyscallArguments::new([
                items,
                1,
                u64::from(DW_WAIT_MODE_ANY),
                DW_DEADLINE_NOW.0,
                out_many,
                0,
            ]),
        );
        assert!(harness.control.is_clear());
        immediate
    };
    assert_eq!(immediate.status, DW_STATUS_SUCCESS);
    assert_eq!(immediate.control, SyscallControl::ReturnToCaller);
    assert_eq!(u32_at(&user, out_many + 8), 0);
    assert_eq!(u64_at(&user, out_many + 16), DW_SIGNAL_SIGNALED.0);

    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn public_wait_one_preflights_owned_output_before_handle_resolution_and_commits_ready() {
    use deepwyrm_abi::{DW_DEADLINE_NOW, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let out = BASE + 0x900;

    user.deny_write = true;
    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwHandle(u64::MAX),
            deepwyrm_abi::DwSignals(0),
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_INVALID_ARGUMENT)
    );
    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwHandle(u64::MAX),
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_BAD_ADDRESS)
    );
    assert_eq!(user.owned_outputs, 0);

    user.deny_write = false;
    assert_eq!(
        events
            .signal(
                event_key,
                deepwyrm_abi::DwSignals(0),
                DW_SIGNAL_SIGNALED,
                &waits,
            )
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            event,
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_SUCCESS)
    );
    assert_eq!(user.owned_outputs, 0);
    assert_eq!(u32_at(&user, out), DW_WAIT_RESULT_V1_SIZE);
    assert_eq!(u32_at(&user, out + 8), 0);
    assert_eq!(u64_at(&user, out + 16), DW_SIGNAL_SIGNALED.0);
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn public_timer_wait_handles_level_ready_and_irq_expiry_resume() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_DEADLINE_NOW, DW_RIGHT_MODIFY, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED,
        DwRights,
    };

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let mut deadlines = AdapterTimerDeadline::<2>::new(10);
    let (timer_key, reference) = timers.create_timer(&mut registry).unwrap();
    let timer = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_MODIFY.0))
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();

    let immediate = timers
        .set(
            timer_key,
            deepwyrm_abi::DwDeadline(10),
            &mut deadlines,
            &waits,
        )
        .unwrap();
    assert_eq!(immediate.len(), 0);
    let (wakes, pins) = immediate.into_parts();
    assert!(wakes.into_iter().flatten().next().is_none());
    assert!(pins.into_iter().flatten().next().is_none());

    let ready_out = BASE + 0xc00;
    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            timer,
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_NOW,
            DwUserAddress(ready_out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_SUCCESS)
    );
    assert_eq!(u64_at(&user, ready_out + 16), DW_SIGNAL_SIGNALED.0);

    let reset = timers
        .set(
            timer_key,
            deepwyrm_abi::DwDeadline(50),
            &mut deadlines,
            &waits,
        )
        .unwrap();
    assert_eq!(reset.len(), 0);
    let (wakes, pins) = reset.into_parts();
    assert!(wakes.into_iter().flatten().next().is_none());
    assert!(pins.into_iter().flatten().next().is_none());

    let blocked_out = BASE + 0xc80;
    let suspended = match wait_one_syscall(
        &mut user,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        process,
        thread,
        timer,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_INFINITE,
        DwUserAddress(blocked_out),
    ) {
        WaitSyscallAction::Suspended(state) => state,
        other => panic!("armed Timer wait did not suspend: {other:?}"),
    };
    assert_eq!(user.owned_outputs, 1);
    assert_eq!(waits.len(), 1);

    let mut expired = deadlines.expire_at(50).into_iter().flatten();
    let token = expired.next().expect("future Timer arm expires once");
    assert!(expired.next().is_none());
    let wakes = timers.expire(token, &waits).unwrap();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes.pin_len(), 0);
    let mut cleanup = CleanupQueue::<16>::new();
    crate::wait::complete_irq_signal_wakes(&execution, wakes);
    assert_eq!(
        resume_wait_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            None,
            suspended.wake_key(),
            &mut cleanup,
        )
        .unwrap(),
        DW_STATUS_SUCCESS
    );
    assert_eq!(user.owned_outputs, 0);
    assert_eq!(waits.len(), 0);
    assert_eq!(u64_at(&user, blocked_out + 16), DW_SIGNAL_SIGNALED.0);

    let final_release = tasks
        .process_handles_mut(process)
        .unwrap()
        .close(&mut registry, timer)
        .unwrap()
        .expect("Timer handle is final after wait cleanup");
    let finalization = timers
        .take_finalization(final_release, &mut deadlines)
        .unwrap();
    crate::time::complete_timer_finalization(&mut registry, finalization);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn public_wait_one_suspend_keeps_owned_output_until_exact_resume() {
    use deepwyrm_abi::{DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DW_RIGHT_WAIT)
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let out = BASE + 0x980;

    let suspended = match wait_one_syscall(
        &mut user,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_INFINITE,
        DwUserAddress(out),
    ) {
        WaitSyscallAction::Suspended(state) => state,
        other => panic!("unsignaled public wait did not suspend: {other:?}"),
    };
    assert_eq!(user.owned_outputs, 1);
    assert!(operations.contains_thread(thread));
    assert_eq!(
        execution.scheduler_state(thread),
        Some(SchedulerThreadState::Blocked)
    );

    let wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
    assert_eq!(
        resume_wait_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &waits,
            &execution,
            &mut operations,
            None,
            suspended.wake_key(),
            &mut cleanup,
        )
        .unwrap(),
        DW_STATUS_SUCCESS
    );
    assert_eq!(user.owned_outputs, 0);
    assert!(!operations.contains_thread(thread));
    assert_eq!(u32_at(&user, out + 8), 0);
    assert_eq!(u64_at(&user, out + 16), DW_SIGNAL_SIGNALED.0);
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn public_wait_one_observes_channel_writable_and_peer_closed() {
    use deepwyrm_abi::{DW_DEADLINE_NOW, DW_RIGHT_WAIT, DW_SIGNAL_PEER_CLOSED, DW_SIGNAL_WRITABLE};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (_keys, [first_ref, second_ref]) = channels.create_pair(&mut registry).unwrap();
    let first = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(first_ref, DW_RIGHT_WAIT)
        .unwrap();
    let second = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(second_ref, DW_RIGHT_WAIT)
        .unwrap();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let out = BASE + 0x900;

    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            first,
            DW_SIGNAL_WRITABLE,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_SUCCESS)
    );
    assert_ne!(u64_at(&user, out + 16) & DW_SIGNAL_WRITABLE.0, 0);

    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        second,
    );
    assert_eq!(
        wait_one_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            first,
            DW_SIGNAL_PEER_CLOSED,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_SUCCESS)
    );
    assert_ne!(u64_at(&user, out + 16) & DW_SIGNAL_PEER_CLOSED.0, 0);
    assert_eq!(user.owned_outputs, 0);

    close_channel_for_test(&mut registry, &mut tasks, process, &channels, &waits, first);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
#[allow(
    unsafe_code,
    reason = "the fixture retains the blocked Thread's physical idle continuation and fixed synthetic entry"
)]
fn repeated_duplicate_wait_many_signal_trace_selects_index_zero_once() {
    use deepwyrm_abi::{DW_DEADLINE_INFINITE, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_WAIT_MODE_ANY};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DW_RIGHT_WAIT)
        .unwrap();
    let items = BASE + 0x700;
    let out = BASE + 0x900;
    write_wait_item(&mut user, items, 0, event, DW_SIGNAL_SIGNALED);
    write_wait_item(&mut user, items, 1, event, DW_SIGNAL_SIGNALED);
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let mut cleanup = CleanupQueue::<16>::new();

    for _ in 0..64 {
        let suspended = match wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            2,
            DW_WAIT_MODE_ANY,
            DW_DEADLINE_INFINITE,
            DwUserAddress(out),
        ) {
            WaitSyscallAction::Suspended(state) => state,
            other => panic!("duplicate wait_many did not suspend: {other:?}"),
        };
        assert_eq!(user.owned_outputs, 1);
        assert_eq!(waits.len(), 2);

        let wakes = events
            .signal(
                event_key,
                deepwyrm_abi::DwSignals(0),
                DW_SIGNAL_SIGNALED,
                &waits,
            )
            .unwrap();
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes.pin_len(), 2);
        complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
        assert!(matches!(
            unsafe { poll_wait_idle_suspend(&tasks, &execution, suspended, 0xffff_8000_0012_3000) }
                .unwrap(),
            crate::syscall::native::NativeIdleSuspendPoll::ResumeCurrent
        ));
        assert_eq!(
            resume_wait_syscall(
                &mut user,
                &mut registry,
                &mut tasks,
                &waits,
                &execution,
                &mut operations,
                None,
                suspended.wake_key(),
                &mut cleanup,
            )
            .unwrap(),
            DW_STATUS_SUCCESS
        );
        assert_eq!(u32_at(&user, out + 8), 0);
        assert_eq!(user.owned_outputs, 0);
        assert_eq!(waits.len(), 0);
        assert!(!operations.contains_thread(thread));

        let reset = events
            .signal(
                event_key,
                DW_SIGNAL_SIGNALED,
                deepwyrm_abi::DwSignals(0),
                &waits,
            )
            .unwrap();
        assert_eq!(reset.len(), 0);
    }

    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn public_wait_many_obeys_scalar_snapshot_output_then_handle_failure_order() {
    use deepwyrm_abi::{DW_DEADLINE_NOW, DW_SIGNAL_SIGNALED, DW_WAIT_MODE_ALL, DW_WAIT_MODE_ANY};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut operations = WaitOperationRegistry::<FakeOwnedOutput, 1>::new();
    let mut user = FakeUserMemory::new();
    let items = BASE + 0x700;
    let out = BASE + 0x900;

    user.deny_write = true;
    assert_eq!(
        wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            0,
            DW_WAIT_MODE_ANY,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_INVALID_ARGUMENT)
    );
    assert_eq!(user.owned_outputs, 0);

    assert_eq!(
        wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            1,
            DW_WAIT_MODE_ALL,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_NOT_SUPPORTED)
    );
    assert_eq!(user.owned_outputs, 0);

    write_wait_item(
        &mut user,
        items,
        0,
        DwHandle(u64::MAX),
        deepwyrm_abi::DwSignals(0),
    );
    assert_eq!(
        wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            1,
            DW_WAIT_MODE_ANY,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_INVALID_ARGUMENT)
    );
    assert_eq!(user.owned_outputs, 0);

    write_wait_item(&mut user, items, 0, DwHandle(u64::MAX), DW_SIGNAL_SIGNALED);
    assert_eq!(
        wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            1,
            DW_WAIT_MODE_ANY,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_BAD_ADDRESS)
    );
    assert_eq!(user.owned_outputs, 0);

    user.deny_write = false;
    assert_eq!(
        wait_many_syscall(
            &mut user,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            process,
            thread,
            DwUserAddress(items),
            1,
            DW_WAIT_MODE_ANY,
            DW_DEADLINE_NOW,
            DwUserAddress(out),
        ),
        WaitSyscallAction::Returning(DW_STATUS_BAD_HANDLE)
    );
    assert_eq!(user.owned_outputs, 0);

    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn wait_one_ready_beats_now_and_unsignaled_now_times_out() {
    use deepwyrm_abi::{DW_DEADLINE_NOW, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();
    let initial = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    assert_eq!(initial.len(), 0);
    let mut operations = crate::wait::operation::WaitOperationRegistry::<u32, 1>::new();

    match wait_one_begin(
        0x41,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_NOW,
    ) {
        WaitSyscallBegin::Returning {
            status,
            output,
            result: Some(result),
        } => {
            assert_eq!(status, DW_STATUS_SUCCESS);
            assert_eq!(output, 0x41);
            assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), 0);
            assert_eq!(
                u64::from_le_bytes(result[16..24].try_into().unwrap()),
                DW_SIGNAL_SIGNALED.0
            );
        }
        _ => panic!("ready wait_one did not return success"),
    }

    let cleared = events
        .signal(
            event_key,
            DW_SIGNAL_SIGNALED,
            deepwyrm_abi::DwSignals(0),
            &waits,
        )
        .unwrap();
    assert_eq!(cleared.len(), 0);
    match wait_one_begin(
        0x42,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_NOW,
    ) {
        WaitSyscallBegin::Returning {
            status,
            output,
            result: None,
        } => {
            assert_eq!(status, DW_STATUS_TIMED_OUT);
            assert_eq!(output, 0x42);
        }
        _ => panic!("unsignaled NOW wait_one did not time out"),
    }
    assert_eq!(operations.len(), 0);
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn wait_many_validates_full_array_and_selects_lowest_ready_index() {
    use deepwyrm_abi::{
        DW_DEADLINE_NOW, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED, DW_WAIT_MODE_ALL,
        DW_WAIT_MODE_ANY,
    };

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<2>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    let rights = DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0);
    let (first_key, first_ref) = events.create_event(&mut registry).unwrap();
    let first = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(first_ref, rights)
        .unwrap();
    let (second_key, second_ref) = events.create_event(&mut registry).unwrap();
    let second = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(second_ref, rights)
        .unwrap();
    assert_eq!(
        events
            .signal(
                first_key,
                deepwyrm_abi::DwSignals(0),
                DW_SIGNAL_SIGNALED,
                &waits
            )
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        events
            .signal(
                second_key,
                deepwyrm_abi::DwSignals(0),
                DW_SIGNAL_SIGNALED,
                &waits
            )
            .unwrap()
            .len(),
        0
    );
    let items = BASE + 0x700;
    write_wait_item(&mut user, items, 0, second, DW_SIGNAL_SIGNALED);
    write_wait_item(&mut user, items, 1, first, DW_SIGNAL_SIGNALED);
    let mut operations = crate::wait::operation::WaitOperationRegistry::<u32, 1>::new();

    for (count, mode, expected) in [
        (0, DW_WAIT_MODE_ANY, DW_STATUS_INVALID_ARGUMENT),
        (1, DW_WAIT_MODE_ALL, DW_STATUS_NOT_SUPPORTED),
        (1, u32::MAX, DW_STATUS_INVALID_ARGUMENT),
        (
            DW_WAIT_MANY_MAX_ITEMS + 1,
            DW_WAIT_MODE_ANY,
            DW_STATUS_INVALID_ARGUMENT,
        ),
    ] {
        match wait_many_begin(
            &mut user,
            0x51,
            &mut registry,
            &mut tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            crate::cpu::CpuIndex::BOOTSTRAP,
            process,
            thread,
            DwUserAddress(items),
            count,
            mode,
            DW_DEADLINE_NOW,
        ) {
            WaitSyscallBegin::Returning { status, .. } => assert_eq!(status, expected),
            _ => panic!("invalid wait_many request suspended"),
        }
    }

    write_wait_item(&mut user, items, 1, DwHandle(u64::MAX), DW_SIGNAL_SIGNALED);
    match wait_many_begin(
        &mut user,
        0x52,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        thread,
        DwUserAddress(items),
        2,
        DW_WAIT_MODE_ANY,
        DW_DEADLINE_NOW,
    ) {
        WaitSyscallBegin::Returning { status, .. } => assert_eq!(status, DW_STATUS_BAD_HANDLE),
        _ => panic!("invalid later wait item did not fail full validation"),
    }

    write_wait_item(&mut user, items, 1, first, DW_SIGNAL_SIGNALED);
    match wait_many_begin(
        &mut user,
        0x53,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        thread,
        DwUserAddress(items),
        2,
        DW_WAIT_MODE_ANY,
        DW_DEADLINE_NOW,
    ) {
        WaitSyscallBegin::Returning {
            status,
            result: Some(result),
            ..
        } => {
            assert_eq!(status, DW_STATUS_SUCCESS);
            assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), 0);
        }
        _ => panic!("ready wait_many did not return deterministically"),
    }
    close_event_for_test(&mut registry, &mut tasks, process, &events, first);
    close_event_for_test(&mut registry, &mut tasks, process, &events, second);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn wait_one_suspend_transfers_output_owner_until_signal_resume() {
    use deepwyrm_abi::{DW_DEADLINE_INFINITE, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let (mut registry, mut tasks, execution, process, thread, process_handle) =
        wait_running_fixture();
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let (event_key, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();
    let mut operations = crate::wait::operation::WaitOperationRegistry::<u32, 1>::new();
    let wake = match wait_one_begin(
        0x61,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        thread,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_INFINITE,
    ) {
        WaitSyscallBegin::Suspended { wake, .. } => wake,
        _ => panic!("unsignaled infinite wait_one did not suspend"),
    };
    assert!(operations.contains_thread(thread));
    let wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    complete_wait_wakes(&mut registry, &execution, wakes, &mut cleanup);
    let (output, winner, releases) = crate::wait::engine::finish_wait_operation(
        &mut registry,
        &mut tasks,
        &waits,
        &execution,
        &mut operations,
        None,
        wake,
    )
    .unwrap();
    assert_eq!(output, 0x61);
    assert_eq!(
        winner,
        BlockedOperationWinner::Signal {
            item_index: 0,
            observed: DW_SIGNAL_SIGNALED,
        }
    );
    assert!(releases.is_empty());
    assert_eq!(execution.schedule_next().unwrap().current, Some(thread));
    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

#[test]
fn terminal_retirement_precedes_deferred_signal_completion_without_resurrection() {
    use deepwyrm_abi::{
        DW_DEADLINE_INFINITE, DW_RIGHT_MODIFY, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED,
        DW_TERMINATION_AUTHORIZED,
    };

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let events = EventAuthority::<2>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let (event_key, event_ref) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(event_ref, DW_RIGHT_WAIT)
        .unwrap();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (target, target_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let (killer, killer_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    let target_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(target_ref, DW_RIGHT_MODIFY)
        .unwrap();
    // Keep the killer's public reference out of the Process table; its execution
    // pin is sufficient for this kernel-model test and the reference is released
    // after its execution resources retire.
    assert!(registry.release_handle(killer_ref).unwrap().is_none());

    execution
        .start_thread(&mut tasks, target, test_start(0xd1))
        .unwrap();
    execution
        .start_thread(&mut tasks, killer, test_start(0xd2))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(target));

    let mut operations = WaitOperationRegistry::<u32, 2>::new();
    let wake = match wait_one_begin(
        0xfeed_u32,
        &mut registry,
        &mut tasks,
        &events,
        &timers,
        &channels,
        &waits,
        &execution,
        &mut operations,
        None,
        crate::cpu::CpuIndex::BOOTSTRAP,
        process,
        target,
        event,
        DW_SIGNAL_SIGNALED,
        DW_DEADLINE_INFINITE,
    ) {
        WaitSyscallBegin::Suspended { wake, decision } => {
            assert_eq!(decision.previous, Some(target));
            assert_eq!(decision.current, Some(killer));
            wake
        }
        _ => panic!("unsignaled target wait did not suspend"),
    };
    assert_eq!(
        execution.scheduler_state(target),
        Some(SchedulerThreadState::Blocked)
    );
    assert_eq!(
        execution.scheduler_state(killer),
        Some(SchedulerThreadState::Running)
    );
    let switched_target = execution
        .suspended_claim_on(crate::cpu::CpuIndex::BOOTSTRAP)
        .expect("model switch retains target continuation until stack handoff");
    assert_eq!(switched_target.thread(), target);
    execution.complete_switch_on(switched_target).unwrap();
    assert!(operations.contains_thread(target));
    assert_eq!(waits.len(), 1);

    let delayed_wakes = events
        .signal(
            event_key,
            deepwyrm_abi::DwSignals(0),
            DW_SIGNAL_SIGNALED,
            &waits,
        )
        .unwrap();
    assert_eq!(waits.len(), 0);

    let mut discarded = None;
    {
        let mut terminal_waits = WaitTerminalCleanup::new(&mut operations, None, |output| {
            discarded = Some(output);
        });
        assert!(
            terminal_outcome(
                thread_terminate(
                    &mut registry,
                    &mut tasks,
                    &execution,
                    &waits,
                    &mut terminal_waits,
                    process,
                    killer,
                    target_handle,
                    DW_TERMINATION_AUTHORIZED,
                    0xd3,
                    &mut cleanup,
                ),
                DW_STATUS_SUCCESS,
                SyscallControl::ReturnToCaller,
            )
            .is_none()
        );
    }
    assert_eq!(discarded, Some(0xfeed));
    assert!(!operations.contains_thread(target));
    assert_eq!(waits.len(), 0);
    assert!(!execution.blocked_operations().has_thread(target));
    assert_eq!(execution.scheduler_state(target), None);
    assert_eq!(
        execution.scheduler_state(killer),
        Some(SchedulerThreadState::Running)
    );
    assert_eq!(
        execution.blocked_operations().winner(wake),
        Err(crate::task::BlockedOperationError::StaleReservation)
    );
    complete_wait_wakes(&mut registry, &execution, delayed_wakes, &mut cleanup);
    assert_eq!(execution.scheduler_state(target), None);

    close_event_for_test(&mut registry, &mut tasks, process, &events, event);
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            target_handle,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let (killer_stack, killer_context) = tasks.thread_execution_resources(killer).unwrap().unwrap();
    let deferred = terminal_outcome(
        thread_exit(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            process,
            killer,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    );
    assert!(execution.stack_bounds(killer_stack).is_ok());
    assert!(execution.load_context(killer_context).is_ok());
    complete_deferred_current_reclaim(
        &mut registry,
        &execution,
        &waits,
        deferred.unwrap(),
        &mut cleanup,
    );
    assert!(execution.stack_bounds(killer_stack).is_err());
    assert!(execution.load_context(killer_context).is_err());
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

// F10 uses a separate fixture because the target TaskGroup is intentionally
// distinct from the caller's parent. This makes the child-table reservation
// dependency observable without changing the established F5-F9 fixtures.
type F10Tasks = TaskAuthority<2, 3, 2, 8>;

struct F10Fixture {
    registry: ObjectRegistry<16>,
    tasks: F10Tasks,
    regions: AddressRegionObjectAuthority<2, 4>,
    spaces: AddressSpaceAuthority<2, 4>,
    channels: ChannelAuthority<2, 4>,
    waits: WaitRegistry<8>,
    user: FakeUserMemory,
    current: ProcessKey,
    current_process: DwHandle,
    parent_group: DwHandle,
    bootstrap: DwHandle,
    peer: DwHandle,
}

#[allow(
    unsafe_code,
    reason = "the F10 fixture uniquely owns its synthetic AddressSpaceAuthority identities"
)]
fn f10_fixture() -> F10Fixture {
    f10_fixture_with_rights(
        DwRights(DW_RIGHT_MODIFY.0 | DW_RIGHT_INSPECT.0),
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0),
    )
}

#[allow(
    unsafe_code,
    reason = "the F10 fixture uniquely owns its synthetic AddressSpaceAuthority identities"
)]
fn f10_fixture_with_rights(
    parent_group_rights: DwRights,
    bootstrap_rights: DwRights,
) -> F10Fixture {
    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = F10Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (current, current_reference) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let current_process = tasks
        .process_handles_mut(current)
        .unwrap()
        .install(
            current_reference,
            DwRights(DW_RIGHT_DUPLICATE.0 | DW_RIGHT_INSPECT.0 | DW_RIGHT_MODIFY.0),
        )
        .unwrap();
    let (_parent, parent_reference) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let parent_group = tasks
        .process_handles_mut(current)
        .unwrap()
        .install(parent_reference, parent_group_rights)
        .unwrap();
    assert!(registry.release_internal(root_owner).unwrap().is_none());

    let channels = ChannelAuthority::<2, 4>::new();
    let mut user = FakeUserMemory::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            current,
            bootstrap_rights,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );

    F10Fixture {
        registry,
        tasks,
        regions: AddressRegionObjectAuthority::new(),
        // SAFETY: this test-local authority owns only synthetic identities.
        spaces: unsafe { AddressSpaceAuthority::new() },
        channels,
        waits: WaitRegistry::new(),
        bootstrap: DwHandle(u64_at(&user, BASE + 0x180)),
        peer: DwHandle(u64_at(&user, BASE + 0x188)),
        user,
        current,
        current_process,
        parent_group,
    }
}

fn write_process_create_args(
    user: &mut FakeUserMemory,
    address: u64,
    task_group: DwHandle,
    bootstrap_channel: DwHandle,
    process_rights: DwRights,
    root_region_rights: DwRights,
    child_bootstrap_rights: DwRights,
) {
    use deepwyrm_abi::DW_PROCESS_CREATE_ARGS_V1_SIZE;

    let offset = FakeUserMemory::offset(address, DW_PROCESS_CREATE_ARGS_V1_SIZE as usize);
    let bytes = &mut user.bytes[offset..offset + DW_PROCESS_CREATE_ARGS_V1_SIZE as usize];
    bytes.fill(0);
    bytes[0..4].copy_from_slice(&DW_PROCESS_CREATE_ARGS_V1_SIZE.to_le_bytes());
    bytes[4..8].copy_from_slice(&1_u32.to_le_bytes());
    bytes[8..16].copy_from_slice(&task_group.0.to_le_bytes());
    bytes[16..24].copy_from_slice(&bootstrap_channel.0.to_le_bytes());
    bytes[24..32].copy_from_slice(&process_rights.0.to_le_bytes());
    bytes[32..40].copy_from_slice(&root_region_rights.0.to_le_bytes());
    bytes[40..48].copy_from_slice(&child_bootstrap_rights.0.to_le_bytes());
}

fn f10_rights() -> (DwRights, DwRights, DwRights) {
    use deepwyrm_abi::{DW_RIGHT_INSPECT, DW_RIGHT_READ};
    (DW_RIGHT_INSPECT, DW_RIGHT_INSPECT, DW_RIGHT_READ)
}

fn write_valid_f10_args(fixture: &mut F10Fixture, args_address: u64) {
    let (process_rights, root_rights, bootstrap_rights) = f10_rights();
    write_process_create_args(
        &mut fixture.user,
        args_address,
        fixture.parent_group,
        fixture.bootstrap,
        process_rights,
        root_rights,
        bootstrap_rights,
    );
}

fn assert_f10_failure_preserves_caller(
    fixture: &F10Fixture,
    output_address: u64,
    output_before: [u8; 64],
    caller_handles: usize,
    bootstrap: crate::handle::BasicHandleInfo,
) {
    assert_eq!(fixture.user.owned_outputs, 0);
    assert_eq!(
        fixture.tasks.process_handle_count(fixture.current).unwrap(),
        caller_handles
    );
    assert_eq!(
        fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap(),
        bootstrap
    );
    let offset = FakeUserMemory::offset(output_address, output_before.len());
    assert_eq!(
        &fixture.user.bytes[offset..offset + output_before.len()],
        &output_before
    );
}

fn close_f10_channel(fixture: &mut F10Fixture, process: ProcessKey, handle: DwHandle) {
    let release = fixture
        .tasks
        .process_handles_mut(process)
        .unwrap()
        .close(&mut fixture.registry, handle)
        .unwrap()
        .unwrap();
    let mut wakes = crate::wait::WakeBatch::empty();
    let finalization = fixture
        .channels
        .take_finalization(release, &fixture.waits, &mut wakes)
        .unwrap();
    let _ = crate::ipc::collect_channel_releases(&mut fixture.registry, finalization);
    assert_eq!(wakes.len(), 0);
}

fn close_f10_fixture_with_open_channels(
    mut fixture: F10Fixture,
    bootstrap_open: bool,
    peer_open: bool,
    parent_group_open: bool,
) {
    let mut cleanup = CleanupQueue::<16>::new();
    let current = fixture.current;
    let bootstrap = fixture.bootstrap;
    let peer = fixture.peer;
    let parent_group = fixture.parent_group;
    let current_process = fixture.current_process;
    if bootstrap_open {
        close_f10_channel(&mut fixture, current, bootstrap);
    }
    if peer_open {
        close_f10_channel(&mut fixture, current, peer);
    }
    if parent_group_open {
        assert_eq!(
            handle_close(
                &mut fixture.registry,
                &mut fixture.tasks,
                current,
                parent_group,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }
    assert_eq!(
        handle_close(
            &mut fixture.registry,
            &mut fixture.tasks,
            current,
            current_process,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
}

fn close_f10_fixture(fixture: F10Fixture) {
    close_f10_fixture_with_open_channels(fixture, true, true, true);
}

fn finish_f10_task_cleanup<const OBJECTS: usize>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &mut F10Tasks,
    mut cleanup: CleanupQueue<OBJECTS>,
) {
    while let Some(release) = cleanup.pop() {
        let mut pending = Some(release);
        while let Some(release) = pending.take() {
            let finalization = tasks.take_finalization(release).unwrap();
            pending = crate::task::complete_task_finalization(registry, finalization);
        }
    }
}

fn retire_f10_created_process(
    fixture: &mut F10Fixture,
    child: ProcessKey,
    result_process: DwHandle,
    result_root: DwHandle,
    child_bootstrap: DwHandle,
    cleanup: &mut CleanupQueue<16>,
) {
    close_f10_channel(fixture, child, child_bootstrap);
    for handle in [result_root, result_process] {
        assert_eq!(
            handle_close(
                &mut fixture.registry,
                &mut fixture.tasks,
                fixture.current,
                handle,
                cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }

    let effects = fixture
        .tasks
        .terminate_process_authorized(child, 0x10)
        .unwrap();
    let (_, drained) = fixture
        .tasks
        .drain_exited_process_handles_stepwise(&mut fixture.registry, child)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(resources.into_iter().flatten().next().is_none());
    cleanup.push_optional(
        fixture
            .registry
            .release_internal(process_pin.unwrap())
            .unwrap(),
    );

    let blocked = crate::task::BlockedOperationRegistry::<2>::new();
    let drained = blocked.drained(child).unwrap();
    let closed = crate::memory::address_region::test_windows_closed(
        fixture
            .regions
            .region(
                crate::memory::address_region::AddressRegionObjectKey::from_object_id(
                    fixture.tasks.root_region(child).unwrap().unwrap(),
                ),
            )
            .unwrap()
            .address_space_key(),
    );
    let runtime_pin = fixture
        .regions
        .retire_exited_root(&mut fixture.tasks, child, &blocked, drained, closed)
        .unwrap();
    let root_final = fixture
        .registry
        .release_internal(runtime_pin)
        .unwrap()
        .unwrap();
    let root_finalization = fixture
        .regions
        .take_finalization(&mut fixture.spaces, root_final)
        .unwrap();
    cleanup.push_optional(complete_address_region_finalization(
        &mut fixture.registry,
        root_finalization,
    ));
    let completed = core::mem::replace(cleanup, CleanupQueue::new());
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, completed);
    assert_eq!(
        fixture.tasks.process_info(child),
        Err(crate::task::TaskError::InvalidTask)
    );
}

struct NativeProcessCreateHarness<'a> {
    user: &'a mut FakeUserMemory,
    registry: &'a mut ObjectRegistry<16>,
    tasks: &'a mut F10Tasks,
    regions: &'a mut AddressRegionObjectAuthority<2, 4>,
    spaces: &'a mut AddressSpaceAuthority<2, 4>,
    current: ProcessKey,
    cleanup: &'a mut CleanupQueue<16>,
}

impl crate::syscall::native::NativeSyscallHandler for NativeProcessCreateHarness<'_> {
    fn handle(
        &mut self,
        request: crate::syscall::native::NativeSyscallRequest,
    ) -> crate::syscall::native::NativeSyscallResult {
        let status = match request {
            crate::syscall::native::NativeSyscallRequest::ProcessCreate {
                args,
                args_size,
                out_result,
                result_size,
            } => process_create(
                self.user,
                self.registry,
                self.tasks,
                self.regions,
                self.spaces,
                self.current,
                args,
                args_size,
                out_result,
                result_size,
                self.cleanup,
            ),
            _ => panic!("native F10 harness received a non-ProcessCreate request"),
        };
        crate::syscall::native::NativeSyscallResult::returning(status)
    }
}

#[test]
fn native_process_create_id_routes_through_the_real_transaction() {
    use crate::syscall::RawSyscallArguments;
    use crate::syscall::native::dispatch_native;
    use deepwyrm_abi::{
        DW_OBJECT_TYPE_PROCESS, DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE,
        DwKnownSyscall,
    };

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;

    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    let mut cleanup = CleanupQueue::<16>::new();
    let result = {
        let mut harness = NativeProcessCreateHarness {
            user: &mut fixture.user,
            registry: &mut fixture.registry,
            tasks: &mut fixture.tasks,
            regions: &mut fixture.regions,
            spaces: &mut fixture.spaces,
            current: fixture.current,
            cleanup: &mut cleanup,
        };
        dispatch_native(
            &mut harness,
            DwKnownSyscall::ProcessCreate.id(),
            RawSyscallArguments::new([
                ARGS,
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                OUT,
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                0,
                0,
            ]),
        )
    };
    assert_eq!(result.status, DW_STATUS_SUCCESS);
    assert_eq!(result.control, SyscallControl::ReturnToCaller);
    let result_process = DwHandle(u64_at(&fixture.user, OUT + 8));
    let result_root = DwHandle(u64_at(&fixture.user, OUT + 16));
    let child_bootstrap = DwHandle(u64_at(&fixture.user, OUT + 24));
    let child_pin = resolve_current_handle(
        &fixture.tasks,
        &mut fixture.registry,
        fixture.current,
        result_process,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_INSPECT,
    )
    .unwrap();
    let child = ProcessKey::from_object_id(child_pin.id());
    release_lookup_pin(&mut fixture.registry, child_pin, &mut cleanup);
    retire_f10_created_process(
        &mut fixture,
        child,
        result_process,
        result_root,
        child_bootstrap,
        &mut cleanup,
    );
    close_f10_fixture_with_open_channels(fixture, false, true, true);

    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
        .fill(0xa5);
    let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
    let source = fixture
        .tasks
        .process_handles(fixture.current)
        .unwrap()
        .inspect_basic(fixture.bootstrap)
        .unwrap();
    fixture.user.deny_write = true;
    let mut cleanup = CleanupQueue::<16>::new();
    let result = {
        let mut harness = NativeProcessCreateHarness {
            user: &mut fixture.user,
            registry: &mut fixture.registry,
            tasks: &mut fixture.tasks,
            regions: &mut fixture.regions,
            spaces: &mut fixture.spaces,
            current: fixture.current,
            cleanup: &mut cleanup,
        };
        dispatch_native(
            &mut harness,
            DwKnownSyscall::ProcessCreate.id(),
            RawSyscallArguments::new([
                ARGS,
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                OUT,
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                0,
                0,
            ]),
        )
    };
    assert_eq!(result.status, DW_STATUS_BAD_ADDRESS);
    assert_eq!(result.control, SyscallControl::ReturnToCaller);
    assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, source);
    fixture.user.deny_write = false;
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture(fixture);
}

#[test]
fn process_create_validates_record_output_and_handle_order_without_publication() {
    use deepwyrm_abi::{
        DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE, DW_RIGHT_DUPLICATE,
    };

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;
    for case in [
        (
            "args-size",
            DW_STATUS_INVALID_ARGUMENT,
            0_u64,
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
        ),
        (
            "result-size",
            DW_STATUS_INVALID_ARGUMENT,
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            0_u64,
        ),
    ] {
        let mut fixture = f10_fixture();
        write_valid_f10_args(&mut fixture, ARGS);
        fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
            .fill(0xa5);
        let before = [0xa5; 64];
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let bootstrap = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                case.2,
                DwUserAddress(OUT),
                case.3,
                &mut CleanupQueue::new(),
            ),
            case.1,
            "{0}",
            case.0
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, before, handles, bootstrap);
        close_f10_fixture(fixture);
    }

    let malformed = [
        (0_usize, 0_u8), // size
        (4, 2),          // version
        (48, 1),         // flags
        (56, 1),         // reserved
    ];
    for (offset, value) in malformed {
        let mut fixture = f10_fixture();
        write_valid_f10_args(&mut fixture, ARGS);
        fixture.user.bytes[FakeUserMemory::offset(ARGS + offset as u64, 1)] = value;
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let bootstrap = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut CleanupQueue::new()
            ),
            DW_STATUS_INVALID_ARGUMENT
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, [0; 64], handles, bootstrap);
        close_f10_fixture(fixture);
    }

    for (which, rights, expected) in [
        (24_u64, DwRights(0), DW_STATUS_INVALID_ARGUMENT),
        (32, DwRights(1 << 63), DW_STATUS_INVALID_ARGUMENT),
        (40, DwRights(DW_RIGHT_DUPLICATE.0), DW_STATUS_ACCESS_DENIED),
    ] {
        let mut fixture = f10_fixture();
        write_valid_f10_args(&mut fixture, ARGS);
        let offset = FakeUserMemory::offset(ARGS + which, 8);
        fixture.user.bytes[offset..offset + 8].copy_from_slice(&rights.0.to_le_bytes());
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let bootstrap = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut CleanupQueue::new()
            ),
            expected
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, [0; 64], handles, bootstrap);
        close_f10_fixture(fixture);
    }

    for (name, deny_read, deny_write) in
        [("copy-in", true, false), ("output-preflight", false, true)]
    {
        let mut fixture = f10_fixture();
        write_valid_f10_args(&mut fixture, ARGS);
        fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
            .fill(0xa5);
        let generations = fixture.registry.test_slot_generations();
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let bootstrap = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        fixture.user.deny_read = deny_read;
        fixture.user.deny_write = deny_write;
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut CleanupQueue::new()
            ),
            DW_STATUS_BAD_ADDRESS,
            "{name}"
        );
        assert_eq!(
            fixture.registry.test_slot_generations(),
            generations,
            "{name}"
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, bootstrap);
        fixture.user.deny_read = false;
        fixture.user.deny_write = false;
        close_f10_fixture(fixture);
    }
}

#[test]
fn process_create_resolves_authorities_in_contract_order_without_publication() {
    use deepwyrm_abi::{DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE};

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;

    for (name, task_group, bootstrap_channel) in [
        ("task-group-wrong-type", "bootstrap", "bootstrap"),
        ("bootstrap-wrong-type", "parent", "parent"),
    ] {
        let mut fixture = f10_fixture();
        let (process_rights, root_rights, child_rights) = f10_rights();
        let task_group = if task_group == "bootstrap" {
            fixture.bootstrap
        } else {
            fixture.parent_group
        };
        let bootstrap_channel = if bootstrap_channel == "bootstrap" {
            fixture.bootstrap
        } else {
            fixture.parent_group
        };
        write_process_create_args(
            &mut fixture.user,
            ARGS,
            task_group,
            bootstrap_channel,
            process_rights,
            root_rights,
            child_rights,
        );
        fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
            .fill(0xa5);
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let source = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut CleanupQueue::new(),
            ),
            DW_STATUS_WRONG_OBJECT_TYPE,
            "{name}"
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, source);
        close_f10_fixture(fixture);
    }

    for (name, parent_rights, source_rights, expected) in [
        (
            "task-group-missing-modify",
            DwRights(DW_RIGHT_INSPECT.0),
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_TRANSFER.0 | DW_RIGHT_INSPECT.0),
            DW_STATUS_ACCESS_DENIED,
        ),
        (
            "bootstrap-missing-transfer",
            DwRights(DW_RIGHT_MODIFY.0 | DW_RIGHT_INSPECT.0),
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_INSPECT.0),
            DW_STATUS_ACCESS_DENIED,
        ),
    ] {
        let mut fixture = f10_fixture_with_rights(parent_rights, source_rights);
        write_valid_f10_args(&mut fixture, ARGS);
        fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
            .fill(0xa5);
        let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let source = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut CleanupQueue::new(),
            ),
            expected,
            "{name}"
        );
        assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, source);
        close_f10_fixture(fixture);
    }

    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
        .fill(0xa5);
    let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
    let source = fixture
        .tasks
        .process_handles(fixture.current)
        .unwrap()
        .inspect_basic(fixture.bootstrap)
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    let parent_pin = resolve_current_handle(
        &fixture.tasks,
        &mut fixture.registry,
        fixture.current,
        fixture.parent_group,
        DW_OBJECT_TYPE_TASK_GROUP,
        DW_RIGHT_INSPECT,
    )
    .unwrap();
    let parent = TaskGroupKey::from_object_id(parent_pin.id());
    release_lookup_pin(&mut fixture.registry, parent_pin, &mut cleanup);
    assert_eq!(fixture.tasks.terminate_group(parent).unwrap().len(), 0);
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_BAD_STATE,
        "terminated task group"
    );
    assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, source);
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture(fixture);

    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
        .fill(0xa5);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut fixture.registry,
            &mut fixture.tasks,
            fixture.current,
            fixture.parent_group,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
    let source = fixture
        .tasks
        .process_handles(fixture.current)
        .unwrap()
        .inspect_basic(fixture.bootstrap)
        .unwrap();
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_BAD_HANDLE,
        "stale task group"
    );
    assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], handles, source);
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture_with_open_channels(fixture, true, true, false);

    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
        .fill(0xa5);
    let mut cleanup = CleanupQueue::<16>::new();
    let current = fixture.current;
    let bootstrap = fixture.bootstrap;
    close_f10_channel(&mut fixture, current, bootstrap);
    let handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_BAD_HANDLE,
        "stale bootstrap"
    );
    assert_eq!(fixture.user.owned_outputs, 0);
    assert_eq!(
        fixture.tasks.process_handle_count(fixture.current).unwrap(),
        handles
    );
    assert_eq!(
        fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap),
        Err(crate::handle::HandleTableError::InvalidHandle)
    );
    assert_eq!(
        &fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64],
        &[0xa5; 64]
    );
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture_with_open_channels(fixture, false, true, true);
}

#[test]
fn process_create_parent_result_capacity_failure_rolls_back_before_source_move() {
    use deepwyrm_abi::{DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE};

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;
    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
        .fill(0xa5);
    let mut fillers = [DwHandle(0); 3];
    for (index, filler) in fillers.iter_mut().enumerate() {
        let output = BASE + 0x300 + u64::try_from(index).unwrap() * 8;
        assert_eq!(
            handle_duplicate(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                fixture.current,
                fixture.current_process,
                DW_RIGHT_INSPECT,
                DwUserAddress(output),
            ),
            DW_STATUS_SUCCESS
        );
        *filler = DwHandle(u64_at(&fixture.user, output));
    }
    assert_eq!(
        fixture.tasks.process_handle_count(fixture.current).unwrap(),
        7
    );
    let source = fixture
        .tasks
        .process_handles(fixture.current)
        .unwrap()
        .inspect_basic(fixture.bootstrap)
        .unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_NO_RESOURCES
    );
    assert_f10_failure_preserves_caller(&fixture, OUT, [0xa5; 64], 7, source);
    for filler in fillers {
        assert_eq!(
            handle_close(
                &mut fixture.registry,
                &mut fixture.tasks,
                fixture.current,
                filler,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture(fixture);
}

#[test]
fn process_create_injected_precommit_boundaries_rollback_every_authority() {
    use deepwyrm_abi::{DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE};

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;
    for stage in [
        ProcessCreatePreparation::BootstrapMove,
        ProcessCreatePreparation::ProcessShell,
        ProcessCreatePreparation::ChildBootstrapSlot,
        ProcessCreatePreparation::RootRegion,
        ProcessCreatePreparation::ParentResultSlots,
    ] {
        let mut fixture = f10_fixture();
        write_valid_f10_args(&mut fixture, ARGS);
        fixture.user.bytes[FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64]
            .fill(0xa5);
        let caller_handles = fixture.tasks.process_handle_count(fixture.current).unwrap();
        let bootstrap = fixture
            .tasks
            .process_handles(fixture.current)
            .unwrap()
            .inspect_basic(fixture.bootstrap)
            .unwrap();
        let generations = fixture.registry.test_slot_generations();

        // Three retries exercise the two spare Process/root/address-space slots.
        // A cancelled reservation leak would turn one of these into an early
        // capacity failure instead of reaching this exact injection boundary.
        for retry in 0..3 {
            let mut cleanup = CleanupQueue::<16>::new();
            let mut observed = false;
            let mut committed_child = None;
            let reserved_roots = core::cell::Cell::new(0_u32);
            let rolled_back_roots = core::cell::Cell::new(0_u32);
            assert_eq!(
                process_create_transaction(
                    &mut fixture.user,
                    &mut fixture.registry,
                    &mut fixture.tasks,
                    &mut fixture.regions,
                    &mut fixture.spaces,
                    fixture.current,
                    DwUserAddress(ARGS),
                    u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                    DwUserAddress(OUT),
                    u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                    &mut cleanup,
                    |_, _, _| {
                        reserved_roots.set(reserved_roots.get() + 1);
                        Ok(())
                    },
                    |_, _, _| {
                        rolled_back_roots.set(rolled_back_roots.get() + 1);
                    },
                    |candidate| {
                        if candidate == stage {
                            observed = true;
                            Err(DW_STATUS_NO_RESOURCES)
                        } else {
                            Ok(())
                        }
                    },
                    |child| committed_child = Some(child),
                ),
                DW_STATUS_NO_RESOURCES,
                "{stage:?} retry {retry}"
            );
            assert!(observed, "{stage:?} retry {retry} was not reached");
            assert_eq!(committed_child, None);
            let expected_architecture_reservation =
                u32::from(stage == ProcessCreatePreparation::ParentResultSlots);
            assert_eq!(reserved_roots.get(), expected_architecture_reservation);
            assert_eq!(rolled_back_roots.get(), expected_architecture_reservation);
            assert_f10_failure_preserves_caller(
                &fixture,
                OUT,
                [0xa5; 64],
                caller_handles,
                bootstrap,
            );
            finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
        }
        let after_failures = fixture.registry.test_slot_generations();
        assert!(
            after_failures
                .iter()
                .zip(generations)
                .all(|(after, before)| after >= &before),
            "{stage:?} rollback regressed an object generation"
        );

        // The ordinary success probe proves that cancellation returned every
        // Process/root/address-space capacity, not merely caller-visible state.
        let mut cleanup = CleanupQueue::<16>::new();
        assert_eq!(
            process_create(
                &mut fixture.user,
                &mut fixture.registry,
                &mut fixture.tasks,
                &mut fixture.regions,
                &mut fixture.spaces,
                fixture.current,
                DwUserAddress(ARGS),
                u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
                DwUserAddress(OUT),
                u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            "{stage:?} capacity retry"
        );
        let child_pin = resolve_current_handle(
            &fixture.tasks,
            &mut fixture.registry,
            fixture.current,
            DwHandle(u64_at(&fixture.user, OUT + 8)),
            DW_OBJECT_TYPE_PROCESS,
            DW_RIGHT_INSPECT,
        )
        .unwrap();
        let child = ProcessKey::from_object_id(child_pin.id());
        release_lookup_pin(&mut fixture.registry, child_pin, &mut cleanup);
        let result_process = DwHandle(u64_at(&fixture.user, OUT + 8));
        let result_root = DwHandle(u64_at(&fixture.user, OUT + 16));
        let child_bootstrap = DwHandle(u64_at(&fixture.user, OUT + 24));
        retire_f10_created_process(
            &mut fixture,
            child,
            result_process,
            result_root,
            child_bootstrap,
            &mut cleanup,
        );
        close_f10_fixture_with_open_channels(fixture, false, true, true);
    }
}

#[test]
fn process_create_commits_typed_results_and_child_bootstrap_metadata() {
    use deepwyrm_abi::{
        DW_OBJECT_TYPE_ADDRESS_REGION, DW_OBJECT_TYPE_PROCESS, DW_PROCESS_CREATE_ARGS_V1_SIZE,
        DW_PROCESS_CREATE_RESULT_V1_SIZE, DW_RIGHT_READ, DW_TASK_STATE_CREATED,
    };

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;
    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    let (process_rights, root_rights, bootstrap_rights) = f10_rights();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    assert_eq!(fixture.user.owned_outputs, 0);
    let result_process = DwHandle(u64_at(&fixture.user, OUT + 8));
    let result_root = DwHandle(u64_at(&fixture.user, OUT + 16));
    let child_bootstrap = DwHandle(u64_at(&fixture.user, OUT + 24));
    assert_eq!(u32_at(&fixture.user, OUT), DW_PROCESS_CREATE_RESULT_V1_SIZE);
    assert_eq!(u32_at(&fixture.user, OUT + 4), 1);
    assert_eq!(
        &fixture.user.bytes
            [FakeUserMemory::offset(OUT + 32, 32)..FakeUserMemory::offset(OUT + 32, 32) + 32],
        &[0; 32]
    );

    let parent_handles = fixture.tasks.process_handles(fixture.current).unwrap();
    assert_eq!(
        parent_handles
            .inspect_basic(result_process)
            .unwrap()
            .object_type,
        DW_OBJECT_TYPE_PROCESS
    );
    assert_eq!(
        parent_handles.inspect_basic(result_process).unwrap().rights,
        process_rights
    );
    assert_eq!(
        parent_handles
            .inspect_basic(result_root)
            .unwrap()
            .object_type,
        DW_OBJECT_TYPE_ADDRESS_REGION
    );
    assert_eq!(
        parent_handles.inspect_basic(result_root).unwrap().rights,
        root_rights
    );
    assert_eq!(
        parent_handles.inspect_basic(fixture.bootstrap),
        Err(crate::handle::HandleTableError::InvalidHandle)
    );

    let child_pin = resolve_current_handle(
        &fixture.tasks,
        &mut fixture.registry,
        fixture.current,
        result_process,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_INSPECT,
    )
    .unwrap();
    let child = ProcessKey::from_object_id(child_pin.id());
    release_lookup_pin(&mut fixture.registry, child_pin, &mut cleanup);
    assert_eq!(
        fixture.tasks.process_info(child).unwrap().state,
        DW_TASK_STATE_CREATED
    );
    assert!(fixture.tasks.root_region(child).unwrap().is_some());
    let child_bootstrap_pin = fixture
        .tasks
        .process_handles(child)
        .unwrap()
        .lookup(
            &mut fixture.registry,
            child_bootstrap,
            AcceptedObjectTypes::One(deepwyrm_abi::DW_OBJECT_TYPE_CHANNEL),
            DW_RIGHT_READ,
        )
        .unwrap();
    assert_eq!(child_bootstrap_pin.rights(), bootstrap_rights);
    release_lookup_pin(
        &mut fixture.registry,
        child_bootstrap_pin.into_internal(),
        &mut cleanup,
    );

    // The bootstrap raw value is child-table metadata, not an authority in the
    // creating table. Only the moved source is required to be stale there.
    retire_f10_created_process(
        &mut fixture,
        child,
        result_process,
        result_root,
        child_bootstrap,
        &mut cleanup,
    );

    // Reuse the surviving peer as the second source. This immediately proves
    // that the terminated child returned both Process and root-region capacity.
    write_process_create_args(
        &mut fixture.user,
        ARGS,
        fixture.parent_group,
        fixture.peer,
        process_rights,
        root_rights,
        bootstrap_rights,
    );
    assert_eq!(
        process_create(
            &mut fixture.user,
            &mut fixture.registry,
            &mut fixture.tasks,
            &mut fixture.regions,
            &mut fixture.spaces,
            fixture.current,
            DwUserAddress(ARGS),
            u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
            DwUserAddress(OUT),
            u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let retry_process = DwHandle(u64_at(&fixture.user, OUT + 8));
    let retry_root = DwHandle(u64_at(&fixture.user, OUT + 16));
    let retry_bootstrap = DwHandle(u64_at(&fixture.user, OUT + 24));
    let retry_pin = resolve_current_handle(
        &fixture.tasks,
        &mut fixture.registry,
        fixture.current,
        retry_process,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_INSPECT,
    )
    .unwrap();
    let retry_child = ProcessKey::from_object_id(retry_pin.id());
    release_lookup_pin(&mut fixture.registry, retry_pin, &mut cleanup);
    retire_f10_created_process(
        &mut fixture,
        retry_child,
        retry_process,
        retry_root,
        retry_bootstrap,
        &mut cleanup,
    );
    close_f10_fixture_with_open_channels(fixture, false, false, true);
}

/// R5B: what the Process termination path costs a frame, and that the cost no
/// longer tracks `HANDLES`.
///
/// Before this card `PreparedProcessTermination` carried a `DrainResult<HANDLES>`
/// alongside the pins and was moved through three frames -- `prepare`, the
/// completion, and `collect_process_effects`. Measured at the E8 geometry
/// (`HANDLES = THREADS = 64`):
///
/// | | Bytes |
/// | --- | ---: |
/// | `ExitPins<64>` | 3,624 |
/// | `PreRetiredTerminalThreads<64>` | 1,536 |
/// | `PreparedProcessTermination<64>` | 5,176 |
/// | the `DrainResult<64>` it no longer carries | 2,056 |
/// | one staged drain window | 1,024 |
///
/// The second assertion is the one that matters: doubling `HANDLES` leaves both
/// the prepared record and the drain window exactly where they were.
#[test]
fn r5b_the_prepared_process_record_no_longer_scales_with_handle_capacity() {
    assert_eq!(size_of::<crate::task::ExitPins<64>>(), 3_624);
    assert_eq!(size_of::<super::PreRetiredTerminalThreads<64>>(), 1_536);
    assert_eq!(size_of::<super::PreparedProcessTermination<64>>(), 5_176);
    assert_eq!(size_of::<crate::handle::DrainResult<64>>(), 2_056);
    assert_eq!(
        size_of::<[Option<crate::object::FinalRelease>; super::TERMINAL_DRAIN_WINDOW]>(),
        1_024
    );

    // The record is generic in THREADS alone, and the window is a constant, so
    // handle capacity cannot reach either one.
    assert_eq!(
        size_of::<super::PreparedProcessTermination<64>>(),
        size_of::<crate::task::ExitPins<64>>()
            + size_of::<super::PreRetiredTerminalThreads<64>>()
            + size_of::<ProcessKey>()
    );
    assert_eq!(size_of::<crate::handle::DrainResult<128>>(), 4_104);
}

/// R5C: what crosses the TaskGroup teardown's prepare/complete boundary, and
/// that it no longer scales as `PROCESSES x HANDLES`.
///
/// `PreparedTaskGroupTermination` used to carry a
/// `TaskGroupTerminationEffects<PROCESSES, HANDLES, THREADS>` -- every Process's
/// handle finalizers and execution pins, by value -- and was moved through
/// `prepare`, the completion, and `collect_group_effects`. Measured at the E8
/// geometry (`PROCESSES = THREADS = HANDLES = 64`):
///
/// | | Bytes |
/// | --- | ---: |
/// | the batch it carried, before | 365,064 |
/// | `PreparedTaskGroupTermination`, before | 366,600 |
/// | `PreparedTaskGroupTermination`, after | 4,624 |
/// | `GroupTeardown<64, 64>` | 3,088 |
///
/// The obligations did not move to another frame: they stay in the task records
/// until `retire_one_group_process` takes one Process's worth at a time, so the
/// live cost is `GroupTeardown` plus a single `ExitPins` plus one drain window.
#[test]
fn r5c_the_prepared_group_record_no_longer_scales_with_process_capacity() {
    assert_eq!(size_of::<crate::task::GroupTeardown<64, 64>>(), 3_088);
    assert_eq!(
        size_of::<super::PreparedTaskGroupTermination<64, 64>>(),
        4_624
    );
    assert_eq!(
        size_of::<super::PreparedTaskGroupTermination<64, 64>>(),
        size_of::<crate::task::GroupTeardown<64, 64>>()
            + size_of::<super::PreRetiredTerminalThreads<64>>()
    );

    // Handle capacity cannot reach the record at all: it is no longer one of the
    // record's parameters. Process capacity reaches only a key list.
    assert_eq!(
        size_of::<super::PreparedTaskGroupTermination<128, 64>>()
            - size_of::<super::PreparedTaskGroupTermination<64, 64>>(),
        64 * size_of::<Option<ProcessKey>>()
    );

    // One Process's worth of live obligations, which is the peak the loop holds.
    assert_eq!(size_of::<crate::task::ExitPins<64>>(), 3_624);
}

/// R5D: the cleanup queue is FIFO, so a finalizer cascade is visited in the same
/// order the snapshot-per-generation loop visited it.
///
/// Pushing while draining is the case that matters: finalizing one release
/// produces its parents, and they must come after everything already queued, not
/// before it. A stack would reverse that.
#[test]
fn r5d_the_cleanup_queue_drains_oldest_first_while_being_pushed_to() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_CHANNEL, DW_OBJECT_TYPE_EVENT, DW_OBJECT_TYPE_TIMER};
    let mut registry = ObjectRegistry::<8>::new();
    let mut queue = CleanupQueue::<8>::new();
    let mut order = std::vec::Vec::new();

    let first = final_release_for_test(&mut registry, DW_OBJECT_TYPE_EVENT);
    let second = final_release_for_test(&mut registry, DW_OBJECT_TYPE_TIMER);
    let first_id = first.id();
    let second_id = second.id();
    queue.push(first);
    queue.push(second);

    // Drain one, then push a "cascade" release mid-drain.
    let popped = queue.pop().unwrap();
    assert_eq!(popped.id(), first_id);
    order.push(popped);
    let cascaded = final_release_for_test(&mut registry, DW_OBJECT_TYPE_CHANNEL);
    let cascaded_id = cascaded.id();
    queue.push(cascaded);

    // The release queued before the cascade still comes first.
    let popped = queue.pop().unwrap();
    assert_eq!(popped.id(), second_id);
    order.push(popped);
    let popped = queue.pop().unwrap();
    assert_eq!(popped.id(), cascaded_id);
    order.push(popped);

    assert!(queue.pop().is_none());
    assert!(queue.is_empty());
    for release in order {
        registry.complete_finalization(release).unwrap();
    }
}

/// R5D: the queue is a ring, so a push reuses a drained slot behind the head.
///
/// The queue must never be empty at the moment of the wrapping push -- that is
/// the only case that distinguishes a ring from a queue that walks off the end of
/// its array. Here A and B fill a two-slot queue, A is drained, and C must land
/// in A's old slot while B is still live.
#[test]
fn r5d_a_push_behind_the_head_reuses_a_drained_slot() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_EVENT, DW_OBJECT_TYPE_TIMER};
    let mut registry = ObjectRegistry::<8>::new();
    let mut queue = CleanupQueue::<2>::new();

    let first = final_release_for_test(&mut registry, DW_OBJECT_TYPE_EVENT);
    let second = final_release_for_test(&mut registry, DW_OBJECT_TYPE_TIMER);
    let second_id = second.id();
    queue.push(first);
    queue.push(second);

    let popped = queue.pop().unwrap();
    registry.complete_finalization(popped).unwrap();
    assert!(!queue.is_empty());

    // One slot free, and it is the one before the head.
    let third = final_release_for_test(&mut registry, DW_OBJECT_TYPE_EVENT);
    let third_id = third.id();
    queue.push(third);

    let popped = queue.pop().unwrap();
    assert_eq!(popped.id(), second_id);
    registry.complete_finalization(popped).unwrap();
    let popped = queue.pop().unwrap();
    assert_eq!(popped.id(), third_id);
    registry.complete_finalization(popped).unwrap();
    assert!(queue.is_empty());
}

/// R5D: what the finalizer and thread-pin traversals used to cost a frame.
///
/// Both were read by moving a capacity-sized array out of its owner. Measured at
/// the E8 registry geometry (`REGISTRY_OBJECTS = 160`, `THREADS = 64`):
///
/// | Moved by value, per drain site, before R5D | Bytes |
/// | --- | ---: |
/// | `CleanupQueue<160>` | 5,128 |
/// | `RetiredExitPins<64>` | 2,080 |
///
/// The queue crossed a frame twice per drain -- out of its owner, then again as a
/// bare array -- and two of those sites were on the ordinary F-service dispatch
/// path rather than a terminal one. Both types are now drained in place, so
/// neither figure lands on a frame at all.
///
/// Each grew by the 8-byte cursor that replaced the move, which is the whole
/// trade: 8 bytes once in the owner against two capacity-sized copies per drain.
#[test]
fn r5d_the_finalizer_and_pin_traversals_no_longer_move_their_arrays() {
    assert_eq!(size_of::<CleanupQueue<160>>(), 5_128 + size_of::<usize>());
    assert_eq!(
        size_of::<crate::task::RetiredExitPins<64>>(),
        2_080 + size_of::<usize>()
    );

    // A queue's cost is still proportional to its capacity — it has to hold the
    // obligations somewhere. What changed is that the holder never moves.
    assert_eq!(
        size_of::<CleanupQueue<320>>() - size_of::<CleanupQueue<160>>(),
        160 * size_of::<Option<crate::object::FinalRelease>>()
    );
}

/// F3A.6w. Every capacity source reachable from `address_region_map` that
/// collapses into one `DW_STATUS_NO_RESOURCES` must name a *distinct*
/// resource, or the transcript still cannot say which wall the production
/// bootstrap hit while mapping bootfs (F3A.6u).
///
/// The pairing is asserted against the status, not in isolation: a variant
/// that names a resource must actually produce `NO_RESOURCES`, and one that
/// produces it must name a resource. That is the property a reader depends on.
#[test]
fn every_map_capacity_source_names_a_distinct_resource() {
    use crate::memory::address_region::{AddressRegionError, AddressRegionObjectError};
    use crate::object::ObjectRegistryError;

    let region_cases = [(AddressRegionError::Capacity, "region-mapping-slots")];
    let object_cases = [
        (AddressRegionObjectError::Capacity, "region-objects"),
        (
            AddressRegionObjectError::Registry(ObjectRegistryError::Capacity),
            "object-registry",
        ),
        (
            AddressRegionObjectError::Registry(ObjectRegistryError::ReferenceCountExhausted),
            "object-registry-refcount",
        ),
        (
            AddressRegionObjectError::Model(AddressRegionError::Capacity),
            "region-mapping-slots",
        ),
    ];

    let mut names = std::vec::Vec::new();
    for (error, expected) in region_cases {
        assert_eq!(
            super::address_region::address_region_status(error),
            deepwyrm_abi::DW_STATUS_NO_RESOURCES,
            "{expected} must be a NO_RESOURCES source"
        );
        let named = super::address_region::address_region_capacity_resource(error);
        assert_eq!(named, Some(expected));
        names.push(expected);
    }
    for (error, expected) in object_cases {
        assert_eq!(
            super::address_region::address_region_object_status(error),
            deepwyrm_abi::DW_STATUS_NO_RESOURCES,
            "{expected} must be a NO_RESOURCES source"
        );
        assert_eq!(
            super::address_region::address_region_object_capacity_resource(error),
            Some(expected)
        );
        names.push(expected);
    }

    // A non-capacity error must name nothing, or a reader would be told a
    // resource was exhausted when the refusal was about authority or state.
    assert_eq!(
        super::address_region::address_region_capacity_resource(AddressRegionError::Overlap),
        None
    );
    assert_eq!(
        super::address_region::address_region_object_capacity_resource(
            AddressRegionObjectError::WrongObjectType
        ),
        None
    );

    // `Model(Capacity)` deliberately shares `region-mapping-slots` with the
    // direct variant -- it is the same wall reached through a delegation --
    // so uniqueness is asserted over the distinct walls, not the arm count.
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        4,
        "four distinct walls reach NO_RESOURCES on the region path: {names:?}"
    );
}

/// D1 commit 6 (design §11.2.8 decision 1): a family-B output stays pinned
/// outside the runtime authority, so a sibling's unmap or protect can now
/// meet it. The live publisher's mutation permit refuses the overlap with
/// `UserPinError::Conflict` before any page-table write, and that failure is
/// the documented `BAD_STATE`, never `NO_RESOURCES`.
#[test]
fn a_pinned_range_conflict_fails_unmap_and_protect_with_bad_state() {
    use crate::arch::x86_64::mm::OwnedPageTableJournalError;
    use crate::arch::x86_64::mm::X86AddressSpacePublishError;
    use crate::memory::usercopy::UserPinError;
    use address_region::AddressSpacePublishStatus;

    let journal = X86AddressSpacePublishError::Journal(OwnedPageTableJournalError::Target(
        UserPinError::Conflict,
    ));
    assert_eq!(journal.syscall_status(), DW_STATUS_BAD_STATE);
    assert_eq!(journal.capacity_resource(), None);
    let mapped = X86AddressSpacePublishError::Map(crate::arch::x86_64::mm::MapError::Access(
        OwnedPageTableJournalError::Target(UserPinError::Conflict),
    ));
    assert_eq!(mapped.syscall_status(), DW_STATUS_BAD_STATE);
    let coherent = crate::memory::address_region::CoherentPublishError::Publish(journal);
    assert_eq!(coherent.syscall_status(), DW_STATUS_BAD_STATE);
}

/// D1 commit 6c: MemoryObjectCreate against a backing allocated, and an
/// output pinned, before the runtime authority keeps its statuses. It
/// consumes the early backing on success, and returns it for rollback when
/// the adapter never reaches its allocation.
#[test]
fn a_deferred_memory_object_create_consumes_or_returns_its_early_backing() {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let mut backing = TestBacking::new();
    // One object slot, so a second creation fails at its binding.
    let mut memory = MemoryObjectAuthority::<1, 4>::new();
    let rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0);
    let mut cleanup = CleanupQueue::<16>::new();
    let out = DwUserAddress(BASE + 0x100);
    let range = output_range(out, 8, 8).unwrap();
    let deferred = || crate::memory::usercopy::DeferredUserOutput::new(Some(range));
    let mut create = |access: &mut DeferredMemoryObjectAccess,
                      registry: &mut ObjectRegistry<16>,
                      memory: &mut MemoryObjectAuthority<1, 4>,
                      tasks: &mut _,
                      flags: u32| {
        memory_object_create_owned(
            access,
            registry,
            memory,
            tasks,
            process,
            4096,
            flags,
            rights,
            out,
            &mut cleanup,
        )
    };

    // Success consumes the early backing and records the handle.
    let early = backing.allocate_zeroed_backing(1);
    let mut access = DeferredMemoryObjectAccess::new(deferred(), 1, Some(early), u64::MAX);
    assert_eq!(
        create(&mut access, &mut registry, &mut memory, &mut tasks, 0),
        DW_STATUS_SUCCESS
    );
    let (output, unused) = access.into_parts();
    assert!(unused.is_none());
    let memory_handle = DwHandle(u64::from_le_bytes(
        output
            .written()
            .expect("handle written")
            .try_into()
            .unwrap(),
    ));

    // A binding failure: the adapter rolls the backing back, and the deferred
    // access keeps it for the caller's rollback.
    let early = backing.allocate_zeroed_backing(1);
    let mut access = DeferredMemoryObjectAccess::new(deferred(), 1, Some(early), u64::MAX);
    assert_eq!(
        create(&mut access, &mut registry, &mut memory, &mut tasks, 0),
        DW_STATUS_NO_RESOURCES
    );
    let (output, rolled_back) = access.into_parts();
    assert_eq!(output.written(), None);
    backing.rollback_object_backing(rolled_back.expect("rolled-back backing kept"));

    // Unknown flags fail before the allocation: the early backing returns.
    let early = backing.allocate_zeroed_backing(1);
    let mut access = DeferredMemoryObjectAccess::new(deferred(), 1, Some(early), u64::MAX);
    assert_eq!(
        create(&mut access, &mut registry, &mut memory, &mut tasks, 2),
        DW_STATUS_INVALID_ARGUMENT
    );
    let (output, unused) = access.into_parts();
    assert_eq!(output.written(), None);
    backing.rollback_object_backing(unused.expect("unused early backing returned"));

    // An early allocation failure is the adapter's allocation status.
    let mut access = DeferredMemoryObjectAccess::new(
        deferred(),
        1,
        Some(Err(deepwyrm_abi::DW_STATUS_NO_MEMORY)),
        u64::MAX,
    );
    assert_eq!(
        create(&mut access, &mut registry, &mut memory, &mut tasks, 0),
        deepwyrm_abi::DW_STATUS_NO_MEMORY
    );
    let (output, unused) = access.into_parts();
    assert!(unused.is_none());
    assert_eq!(output.written(), None);

    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            memory_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut backing.roles,
                finalization,
            )
            .is_none()
        );
    }
    let mut final_cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut final_cleanup,
        ),
        DW_STATUS_SUCCESS
    );
}

/// D1 commit 6d: `ObjectGetInfoV1` split into its read-only query and its
/// copy-out, with the required-size output pinned first, produces exactly the
/// combined adapter's statuses and bytes.
#[test]
fn a_split_object_info_query_matches_the_combined_adapter() {
    use deepwyrm_abi::DW_OBJECT_INFO_BASIC_V1;

    let memory = MemoryObjectAuthority::<1, 1>::new();
    let required_address = DwUserAddress(BASE + 0x100);
    let info_address = DwUserAddress(BASE + 0x200);
    let cases = [
        // (handle is the inspected process, out_size, deny_write_at)
        (true, 256, None),
        (true, 8, None),
        (true, 256, Some(BASE + 0x200)),
        (false, 256, None),
    ];
    for (valid_handle, out_size, deny_write_at) in cases {
        let (mut registry, tasks, process, process_handle) = process_fixture();
        let handle = if valid_handle {
            process_handle
        } else {
            DwHandle(0)
        };

        let mut combined = FakeUserMemory::new();
        combined.deny_write_at = deny_write_at;
        let combined_status = object_get_info_v1_impl(
            &mut combined,
            &mut registry,
            &memory,
            &tasks,
            None,
            None,
            process,
            handle,
            DW_OBJECT_INFO_BASIC_V1,
            info_address,
            out_size,
            required_address,
        );

        let mut split = FakeUserMemory::new();
        split.deny_write_at = deny_write_at;
        let required = split
            .preflight_owned_output(output_range(required_address, 8, 8).unwrap())
            .unwrap();
        let split_status = match object_info_query(
            &mut registry,
            &memory,
            &tasks,
            None,
            None,
            process,
            handle,
            DW_OBJECT_INFO_BASIC_V1,
            &|_| 0,
        ) {
            Ok(encoded) => {
                object_get_info_v1_copy_out(&mut split, required, &encoded, info_address, out_size)
            }
            Err(status) => {
                split.discard_owned_output(required);
                status
            }
        };
        assert_eq!(split_status, combined_status);
        assert_eq!(split.bytes, combined.bytes);

        let mut tasks = tasks;
        let mut cleanup = CleanupQueue::<16>::new();
        assert_eq!(
            handle_close(
                &mut registry,
                &mut tasks,
                process,
                process_handle,
                &mut cleanup
            ),
            DW_STATUS_SUCCESS
        );
    }
}

/// D1 commit 7: `ChannelSend`'s first half, which the live runtime runs with
/// no runtime lock held, rejects malformed transfer records and an
/// unreadable payload before any authority work, and snapshots a valid
/// payload into the caller's staging.
#[test]
fn a_channel_send_snapshot_validates_and_copies_before_any_authority() {
    use deepwyrm_abi::{DW_HANDLE_TRANSFER_MOVE, DW_RIGHT_WAIT};

    let record = |handle| deepwyrm_abi::DwHandleTransferV1 {
        handle: DwHandle(handle),
        requested_rights: DW_RIGHT_WAIT,
        operation: DW_HANDLE_TRANSFER_MOVE,
        reserved0: 0,
        reserved: [0; 2],
    };
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];

    // Two records naming one handle.
    let mut user = FakeUserMemory::new();
    write_handle_transfer(&mut user, BASE + 0x300, record(5));
    write_handle_transfer(
        &mut user,
        BASE + 0x300 + u64::from(DW_HANDLE_TRANSFER_V1_SIZE),
        record(5),
    );
    assert!(matches!(
        channel_send_snapshot(
            &mut user,
            &mut staging,
            DwUserAddress(BASE + 0x380),
            1,
            DwUserAddress(BASE + 0x300),
            2,
            0,
        ),
        Err(DW_STATUS_INVALID_ARGUMENT)
    ));

    // An unreadable payload.
    let mut user = FakeUserMemory::new();
    user.deny_read = true;
    assert!(matches!(
        channel_send_snapshot(
            &mut user,
            &mut staging,
            DwUserAddress(BASE + 0x380),
            1,
            DwUserAddress(0),
            0,
            0,
        ),
        Err(DW_STATUS_BAD_ADDRESS)
    ));

    // A valid payload lands in the staging.
    let mut user = FakeUserMemory::new();
    user.bytes[FakeUserMemory::offset(BASE + 0x380, 1)] = 0x6b;
    assert!(
        channel_send_snapshot(
            &mut user,
            &mut staging,
            DwUserAddress(BASE + 0x380),
            1,
            DwUserAddress(0),
            0,
            0,
        )
        .is_ok()
    );
    assert_eq!(staging[0], 0x6b);
}

/// The live runtime's two-phase `ChannelReceive` (D1 commit 7b), composed
/// as the facade composes it: precheck, then reserve, then form and pin the
/// outputs all or nothing, then commit, too-small or abandon, then write
/// the pinned outputs.
#[allow(clippy::too_many_arguments, reason = "mirrors the receive syscall")]
fn two_phase_receive(
    user: &mut FakeUserMemory,
    staging: &mut [u8],
    registry: &mut ObjectRegistry<16>,
    channels: &ChannelAuthority<2, 4>,
    waits: &WaitRegistry<8>,
    tasks: &mut Tasks,
    execution: &ExecutionDomain<1>,
    process: ProcessKey,
    channel: DwHandle,
    out_bytes: DwUserAddress,
    byte_capacity: u32,
    out_result: DwUserAddress,
    cleanup: &mut CleanupQueue<16>,
) -> DwStatus {
    if let Err(status) = channel_receive_precheck(user, byte_capacity, 0, out_result) {
        return status;
    }
    let hold = match channel_receive_reserve(registry, channels, tasks, process, channel, cleanup) {
        Ok(hold) => hold,
        Err(status) => return status,
    };
    let outputs = channel_receive_output_ranges(
        hold.info(),
        byte_capacity,
        0,
        out_bytes,
        DwUserAddress(0),
        out_result,
    );
    let mut pins = [None, None, None];
    let pinned = outputs.and_then(|outputs| {
        let (too_small, ranges) = match outputs {
            ChannelReceiveOutputs::TooSmall(range) => (true, [None, None, Some(range)]),
            ChannelReceiveOutputs::Fits(ranges) => (
                false,
                ranges.map(|(range, len)| (len != 0).then_some(range)),
            ),
        };
        for (index, range) in ranges.into_iter().enumerate() {
            if let Some(range) = range {
                match user.preflight_owned_output(range) {
                    Ok(output) => pins[index] = Some(output),
                    Err(_) => {
                        for output in pins.iter_mut().filter_map(Option::take) {
                            user.discard_owned_output(output);
                        }
                        return Err(DW_STATUS_BAD_ADDRESS);
                    }
                }
            }
        }
        Ok(too_small)
    });
    let (status, written): (DwStatus, Option<std::vec::Vec<std::vec::Vec<u8>>>) = match pinned {
        Err(status) => (hold.abandon(status, registry, channels, cleanup), None),
        Ok(true) => {
            let result = hold.too_small(registry, channels, cleanup);
            (
                DW_STATUS_BUFFER_TOO_SMALL,
                Some(std::vec![std::vec![], std::vec![], result.to_vec()]),
            )
        }
        Ok(false) => match hold.commit(
            staging, registry, channels, waits, tasks, execution, process, cleanup,
        ) {
            Ok(copy) => (
                DW_STATUS_SUCCESS,
                Some(
                    (0..3)
                        .map(|index| copy.output(index, staging).to_vec())
                        .collect(),
                ),
            ),
            Err(status) => (status, None),
        },
    };
    for (index, output) in pins.into_iter().enumerate() {
        if let Some(output) = output {
            match &written {
                Some(bytes) => user.commit_owned_output(output, &bytes[index]),
                None => user.discard_owned_output(output),
            }
        }
    }
    status
}

/// D1 commit 7b (design §11.2.8 decision 4): the two-phase receive keeps
/// `channel_receive`'s statuses and outputs. An abandoned receive (its
/// outputs cannot be pinned) cancels the reservation without dequeuing. While
/// one receiver holds the head, a second gets `WOULD_BLOCK` and never takes
/// a later message.
#[test]
fn a_two_phase_receive_reserves_the_head_and_abandons_without_dequeuing() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    let requested = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0);
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            requested,
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    for (offset, message) in [(0x300, b"dragon"), (0x310, b"wyvern")] {
        let input = FakeUserMemory::offset(BASE + offset, 6);
        user.bytes[input..input + 6].copy_from_slice(message);
        assert_eq!(
            channel_send(
                &mut user,
                &mut staging,
                &mut registry,
                &channels,
                &waits,
                &mut tasks,
                &execution,
                process,
                endpoint0,
                DwUserAddress(BASE + offset),
                6,
                DwUserAddress(0),
                0,
                0,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
    }

    // Too small: the result alone, and the head stays queued.
    assert_eq!(
        two_phase_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(0),
            4,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(u32_at(&user, BASE + 0x500 + 16), 6);

    // A held head: a second receiver on the same end gets WOULD_BLOCK.
    let hold = channel_receive_reserve(
        &mut registry,
        &channels,
        &tasks,
        process,
        endpoint1,
        &mut cleanup,
    )
    .unwrap();
    assert!(matches!(
        channel_receive_reserve(
            &mut registry,
            &channels,
            &tasks,
            process,
            endpoint1,
            &mut cleanup,
        ),
        Err(deepwyrm_abi::DW_STATUS_WOULD_BLOCK)
    ));
    assert_eq!(
        hold.abandon(
            deepwyrm_abi::DW_STATUS_BAD_ADDRESS,
            &mut registry,
            &channels,
            &mut cleanup,
        ),
        deepwyrm_abi::DW_STATUS_BAD_ADDRESS
    );

    // Abandoned: the payload output cannot be pinned, so nothing dequeues.
    user.deny_write_at = Some(BASE + 0x600);
    assert_eq!(
        two_phase_receive(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint1,
            DwUserAddress(BASE + 0x600),
            8,
            DwUserAddress(BASE + 0x500),
            &mut cleanup,
        ),
        DW_STATUS_BAD_ADDRESS
    );
    user.deny_write_at = None;

    // The head is still the first message, received in order.
    for expected in [b"dragon", b"wyvern"] {
        assert_eq!(
            two_phase_receive(
                &mut user,
                &mut staging,
                &mut registry,
                &channels,
                &waits,
                &mut tasks,
                &execution,
                process,
                endpoint1,
                DwUserAddress(BASE + 0x600),
                8,
                DwUserAddress(BASE + 0x500),
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS
        );
        let output = FakeUserMemory::offset(BASE + 0x600, 6);
        assert_eq!(&user.bytes[output..output + 6], expected);
        assert_eq!(u32_at(&user, BASE + 0x500 + 8), 6);
    }

    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint0,
    );
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        endpoint1,
    );
    assert_eq!(
        handle_close(
            &mut registry,
            &mut tasks,
            process,
            process_handle,
            &mut cleanup
        ),
        DW_STATUS_SUCCESS
    );
}

/// A receive reservation never outlives its syscall: an unconsumed hold
/// panics when dropped.
#[test]
fn an_unconsumed_receive_hold_panics() {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, process, _process_handle) = process_fixture();
    let channels = ChannelAuthority::<2, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        channel_create(
            &mut user,
            &mut registry,
            &channels,
            &mut tasks,
            process,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
            DwUserAddress(BASE + 0x180),
            DwUserAddress(BASE + 0x188),
        ),
        DW_STATUS_SUCCESS
    );
    let endpoint0 = DwHandle(u64_at(&user, BASE + 0x180));
    let endpoint1 = DwHandle(u64_at(&user, BASE + 0x188));
    let mut staging = std::vec![0_u8; DW_CHANNEL_MAX_PAYLOAD as usize];
    let input = FakeUserMemory::offset(BASE + 0x300, 1);
    user.bytes[input] = 7;
    assert_eq!(
        channel_send(
            &mut user,
            &mut staging,
            &mut registry,
            &channels,
            &waits,
            &mut tasks,
            &execution,
            process,
            endpoint0,
            DwUserAddress(BASE + 0x300),
            1,
            DwUserAddress(0),
            0,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let hold = channel_receive_reserve(
        &mut registry,
        &channels,
        &tasks,
        process,
        endpoint1,
        &mut cleanup,
    )
    .unwrap();
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(hold)));
    let message = dropped.expect_err("an unconsumed hold must panic");
    assert_eq!(
        message.downcast_ref::<&str>().copied(),
        Some("a Channel receive reservation outlived its syscall")
    );
    // The leaked reservation and pin leave the fixture unclosable, which is
    // the failure the panic exists to stop; skip its teardown checks.
    core::mem::forget(tasks);
}

impl ProcessRootReservation for FakeUserMemory {
    fn reserve_child_root(
        &mut self,
        _process: ProcessKey,
        _address_space: crate::memory::address_region::AddressSpaceKey,
    ) -> Result<(), DwStatus> {
        Ok(())
    }

    fn rollback_empty_child_root(
        &mut self,
        _process: ProcessKey,
        _address_space: crate::memory::address_region::AddressSpaceKey,
    ) {
    }
}

/// D1 commit 7c: `ProcessCreate` with its input copied and output pinned
/// before the runtime authority writes nothing during its transaction. It
/// returns the result for the caller to commit afterwards, and a failed
/// transaction returns its output for discard.
#[test]
fn a_deferred_process_create_settles_its_output_after_the_transaction() {
    use deepwyrm_abi::{
        DW_OBJECT_TYPE_PROCESS, DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE,
    };

    const ARGS: u64 = BASE + 0x600;
    const OUT: u64 = BASE + 0x700;
    let out_bytes = FakeUserMemory::offset(OUT, 64)..FakeUserMemory::offset(OUT, 64) + 64;

    // Success: nothing is written until the caller commits the result.
    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    fixture.user.bytes[out_bytes.clone()].fill(0xa5);
    let mut cleanup = CleanupQueue::<16>::new();
    let prepared = process_create_input(
        &mut fixture.user,
        DwUserAddress(ARGS),
        u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
        DwUserAddress(OUT),
        u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
    )
    .unwrap();
    let mut access = DeferredProcessCreateAccess::new(&mut fixture.user);
    let status = process_create_with_root_prepared(
        prepared,
        &mut access,
        &mut fixture.registry,
        &mut fixture.tasks,
        &mut fixture.regions,
        &mut fixture.spaces,
        fixture.current,
        &mut cleanup,
        |_| {},
    );
    let (output, result) = access.into_pending();
    assert_eq!(status, DW_STATUS_SUCCESS);
    assert!(
        fixture.user.bytes[out_bytes.clone()]
            .iter()
            .all(|byte| *byte == 0xa5)
    );
    fixture
        .user
        .commit_owned_output(output, &result.expect("a created Process has a result"));
    let result_process = DwHandle(u64_at(&fixture.user, OUT + 8));
    let result_root = DwHandle(u64_at(&fixture.user, OUT + 16));
    let child_bootstrap = DwHandle(u64_at(&fixture.user, OUT + 24));
    let child_pin = resolve_current_handle(
        &fixture.tasks,
        &mut fixture.registry,
        fixture.current,
        result_process,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_INSPECT,
    )
    .unwrap();
    let child = ProcessKey::from_object_id(child_pin.id());
    release_lookup_pin(&mut fixture.registry, child_pin, &mut cleanup);
    retire_f10_created_process(
        &mut fixture,
        child,
        result_process,
        result_root,
        child_bootstrap,
        &mut cleanup,
    );
    close_f10_fixture_with_open_channels(fixture, false, true, true);

    // A failed transaction (a stale task group) returns its output for discard.
    let mut fixture = f10_fixture();
    write_valid_f10_args(&mut fixture, ARGS);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(
            &mut fixture.registry,
            &mut fixture.tasks,
            fixture.current,
            fixture.parent_group,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS
    );
    let prepared = process_create_input(
        &mut fixture.user,
        DwUserAddress(ARGS),
        u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE),
        DwUserAddress(OUT),
        u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE),
    )
    .unwrap();
    let mut access = DeferredProcessCreateAccess::new(&mut fixture.user);
    let status = process_create_with_root_prepared(
        prepared,
        &mut access,
        &mut fixture.registry,
        &mut fixture.tasks,
        &mut fixture.regions,
        &mut fixture.spaces,
        fixture.current,
        &mut cleanup,
        |_| {},
    );
    let (output, result) = access.into_pending();
    assert_eq!(status, DW_STATUS_BAD_HANDLE);
    assert!(result.is_none());
    fixture.user.discard_owned_output(output);
    assert_eq!(fixture.user.owned_outputs, 0);
    finish_f10_task_cleanup(&mut fixture.registry, &mut fixture.tasks, cleanup);
    close_f10_fixture_with_open_channels(fixture, true, true, false);
}

/// Stage 7's smp panic: one Process termination stopped two CPUs at once --
/// Thread B running on one, Thread A's suspended continuation on another --
/// and the second stopped CPU's precommit met the first one's single staged
/// slot. Each stopped CPU stages and finishes in its own runtime holds, so the
/// interleaving below is the live one: X stages, Y stages, X finishes, Y
/// finishes. Neither release may be finalizable before the last finish.
#[test]
fn two_concurrent_remote_stops_stage_and_finish_without_early_finalization() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_EVENT, DW_OBJECT_TYPE_TIMER};
    let mut registry = ObjectRegistry::<8>::new();
    let mut cleanup = CleanupQueue::<8>::new();
    let mut staged = StagedStopCleanup::<8>::new();
    assert!(!staged.is_staged());

    let x_release = final_release_for_test(&mut registry, DW_OBJECT_TYPE_EVENT);
    let x_id = x_release.id();
    cleanup.push(x_release);
    staged.stage(&mut cleanup, 4);
    assert!(cleanup.is_empty());
    assert!(staged.is_staged());

    let y_release = final_release_for_test(&mut registry, DW_OBJECT_TYPE_TIMER);
    let y_id = y_release.id();
    cleanup.push(y_release);
    staged.stage(&mut cleanup, 4);
    assert!(cleanup.is_empty());

    // X's post-ack continuation: Y has not acknowledged, so nothing returns.
    assert!(!staged.finish(&mut cleanup));
    assert!(
        cleanup.is_empty(),
        "a staged release became finalizable early"
    );
    assert!(staged.is_staged());

    // Y's post-ack continuation: both releases return, in order.
    assert!(staged.finish(&mut cleanup));
    assert!(!staged.is_staged());
    let first = cleanup.pop().unwrap();
    let second = cleanup.pop().unwrap();
    assert_eq!((first.id(), second.id()), (x_id, y_id));
    assert!(cleanup.pop().is_none());
    registry.complete_finalization(first).unwrap();
    registry.complete_finalization(second).unwrap();

    // A lone stop still round-trips in one stage/finish pair.
    staged.stage(&mut cleanup, 4);
    assert!(staged.finish(&mut cleanup));
    assert!(!staged.is_staged());
}

#[test]
#[should_panic(expected = "remote stop staged more cleanups than CPU slots")]
fn staged_stop_cleanup_refuses_more_stops_than_cpu_slots() {
    let mut cleanup = CleanupQueue::<2>::new();
    let mut staged = StagedStopCleanup::<2>::new();
    staged.stage(&mut cleanup, 1);
    staged.stage(&mut cleanup, 1);
}

#[test]
#[should_panic(expected = "post-ack carrier omitted staged cleanup")]
fn staged_stop_cleanup_refuses_a_finish_without_a_stage() {
    let mut cleanup = CleanupQueue::<2>::new();
    let mut staged = StagedStopCleanup::<2>::new();
    let _ = staged.finish(&mut cleanup);
}

/// Two started Threads of one Process on a two-CPU domain, with a WAIT|MODIFY
/// handle to each, for the live ThreadExit models (design §11.2.11).
#[allow(clippy::type_complexity, reason = "test fixture tuple")]
fn thread_exit_fixture() -> (
    ObjectRegistry<16>,
    Tasks,
    ProcessKey,
    ExecutionDomain<2>,
    (ThreadKey, DwHandle),
    (ThreadKey, DwHandle),
    CleanupQueue<16>,
) {
    thread_exit_fixture_starting(true)
}

/// As [`thread_exit_fixture`]; with `start_second` false the second Thread is
/// created but never started.
#[allow(clippy::type_complexity, reason = "test fixture tuple")]
fn thread_exit_fixture_starting(
    start_second: bool,
) -> (
    ObjectRegistry<16>,
    Tasks,
    ProcessKey,
    ExecutionDomain<2>,
    (ThreadKey, DwHandle),
    (ThreadKey, DwHandle),
    CleanupQueue<16>,
) {
    use deepwyrm_abi::{DW_OBJECT_TYPE_PROCESS, DW_RIGHT_WAIT};
    let (mut registry, mut tasks, process, process_handle) = process_fixture();
    let execution = ExecutionDomain::<2>::new(test_stack_bounds::<2>()).unwrap();
    let mut cleanup = CleanupQueue::<16>::new();
    let process_pin = resolve_current_handle(
        &tasks,
        &mut registry,
        process,
        process_handle,
        DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )
    .unwrap();
    let (first, first_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    let (second, second_ref) = tasks.create_thread(&mut registry, &process_pin).unwrap();
    release_lookup_pin(&mut registry, process_pin, &mut cleanup);
    let rights = DwRights(DW_RIGHT_MODIFY.0 | DW_RIGHT_WAIT.0);
    let first_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(first_ref, rights)
        .unwrap();
    let second_handle = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(second_ref, rights)
        .unwrap();
    execution
        .start_thread(&mut tasks, first, test_start(0x61))
        .unwrap();
    if start_second {
        execution
            .start_thread(&mut tasks, second, test_start(0x62))
            .unwrap();
    }
    (
        registry,
        tasks,
        process,
        execution,
        (first, first_handle),
        (second, second_handle),
        cleanup,
    )
}

/// A non-final ThreadExit on an AP retires only the caller, records
/// NORMAL_EXIT with its code, and leaves the Process and the sibling live.
#[test]
fn live_non_final_thread_exit_retires_only_the_caller() {
    let (mut registry, mut tasks, process, execution, (exiting, _), (sibling, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exiting)
    );
    let (stack, context) = tasks.thread_execution_resources(exiting).unwrap().unwrap();
    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exiting,
            0x5a,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .expect("a self exit defers its current execution resources");
    let info = tasks.thread_info(exiting).unwrap();
    assert_eq!(info.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(info.reason, deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(info.application_code, 0x5a);
    assert_eq!(
        tasks.process_info(process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_RUNNING
    );
    assert_eq!(
        execution.scheduler_state(sibling),
        Some(SchedulerThreadState::Runnable)
    );
    assert!(execution.stack_bounds(stack).is_ok());
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    assert!(execution.stack_bounds(stack).is_err());
    assert!(execution.load_context(context).is_err());
    assert_eq!(execution.scheduler_state(exiting), None);
    // The reaper's successor on this CPU is the live sibling.
    assert_eq!(execution.terminal_reaper_next_on(cpu1), Some(sibling));
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu1,
        sibling,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Exits `thread`, the Process's last live Thread, on `cpu` and reclaims it,
/// returning the Process's terminal record.
#[allow(
    clippy::too_many_arguments,
    reason = "test helper over live authorities"
)]
fn finish_live_thread_exit_process(
    registry: &mut ObjectRegistry<16>,
    tasks: &mut Tasks,
    process: ProcessKey,
    execution: &ExecutionDomain<2>,
    waits: &WaitRegistry<4>,
    cpu: crate::cpu::CpuIndex,
    thread: ThreadKey,
    code: u32,
    cleanup: &mut CleanupQueue<16>,
) -> deepwyrm_abi::DwTaskTerminationInfoV1 {
    let deferred = terminal_outcome(
        thread_exit_on(
            registry,
            tasks,
            execution,
            waits,
            &mut NoTerminalWaitCleanup,
            cpu,
            process,
            thread,
            code,
            cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .expect("the final Thread's exit defers its current execution resources");
    complete_deferred_current_reclaim_on(registry, execution, waits, cpu, deferred, cleanup);
    tasks.process_info(process).unwrap()
}

/// The last live Thread's ThreadExit exits its Process with the same
/// NORMAL_EXIT record ProcessExit would write.
#[test]
fn live_final_thread_exit_exits_the_process_normally_with_its_code() {
    let (mut registry, mut tasks, process, execution, (first, _), (second, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(first)
    );
    let info = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        first,
        0x11,
        &mut cleanup,
    );
    assert_eq!(info.state, deepwyrm_abi::DW_TASK_STATE_RUNNING);
    assert_eq!(execution.terminal_reaper_next_on(cpu0), Some(second));
    let info = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        second,
        0x7700_0042,
        &mut cleanup,
    );
    assert_eq!(info.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(info.reason, deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(info.application_code, 0x7700_0042);
    let thread = tasks.thread_info(second).unwrap();
    assert_eq!(thread.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(thread.application_code, 0x7700_0042);
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Self-exit first: the sibling's later ThreadTerminate of the exited Thread
/// is refused, and the NORMAL_EXIT record stands.
#[test]
fn live_thread_exit_before_a_terminate_keeps_the_exit_record() {
    use deepwyrm_abi::DW_TERMINATION_AUTHORIZED;
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (exiting, exiting_handle),
        (sibling, _),
        mut cleanup,
    ) = thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exiting)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(sibling)
    );
    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exiting,
            0x5a,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    // The terminator runs before the exiting CPU's reaper reclaims it.
    assert_eq!(
        prepare_thread_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            process,
            sibling,
            exiting_handle,
            DW_TERMINATION_AUTHORIZED,
            0x33,
            &mut cleanup,
        )
        .err(),
        Some(DW_STATUS_BAD_STATE)
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    let info = tasks.thread_info(exiting).unwrap();
    assert_eq!(info.reason, deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(info.application_code, 0x5a);
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        sibling,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Terminate first: the target's ThreadExit, still running on its own CPU
/// until its Stop is serviced, is refused, and the AUTHORIZED record stands.
#[test]
fn live_terminate_before_a_thread_exit_keeps_the_terminate_record() {
    use deepwyrm_abi::DW_TERMINATION_AUTHORIZED;
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (exiting, exiting_handle),
        (sibling, _),
        mut cleanup,
    ) = thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exiting)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(sibling)
    );
    let (stack, _) = tasks.thread_execution_resources(exiting).unwrap().unwrap();
    let prepared = prepare_thread_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut NoTerminalWaitCleanup,
        process,
        sibling,
        exiting_handle,
        DW_TERMINATION_AUTHORIZED,
        0x33,
        &mut cleanup,
    )
    .unwrap();
    // The target entered its syscall before seeing the Stop.
    assert!(
        terminal_outcome(
            thread_exit_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut NoTerminalWaitCleanup,
                cpu1,
                process,
                exiting,
                0x5a,
                &mut cleanup,
            ),
            DW_STATUS_BAD_STATE,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    // Its return safe point services the Stop.
    let running = execution.running_claim_on(cpu1).unwrap();
    assert_eq!(running.thread(), exiting);
    let _ = execution.stop_running_claim_on(running).unwrap();
    execution.complete_switch_on(running).unwrap();
    let mut permits = core::array::from_fn(|_| None);
    permits[cpu1.index()] =
        Some(crate::arch::x86_64::rendezvous::RemoteStopReclaimPermit::for_test(exiting));
    assert!(
        terminal_outcome(
            complete_prepared_thread_termination_after_remote_stops_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut NoTerminalWaitCleanup,
                cpu0,
                process,
                sibling,
                prepared,
                permits,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    let info = tasks.thread_info(exiting).unwrap();
    assert_eq!(info.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(info.detail, 0x33);
    assert!(execution.stack_bounds(stack).is_err());
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        sibling,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// A sibling blocked on the exiting Thread's EXITED is claimed by the exit
/// and becomes runnable at the deferred reclaim, observing EXITED.
#[test]
fn live_thread_exit_wakes_a_waiter_on_its_exited_signal() {
    use deepwyrm_abi::{DW_OBJECT_TYPE_THREAD, DW_RIGHT_WAIT, DW_SIGNAL_EXITED};
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (exiting, exiting_handle),
        (waiter, _),
        mut cleanup,
    ) = thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exiting)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(waiter)
    );
    let target = tasks
        .process_handles(process)
        .unwrap()
        .lookup(
            &mut registry,
            exiting_handle,
            AcceptedObjectTypes::One(DW_OBJECT_TYPE_THREAD),
            DW_RIGHT_WAIT,
        )
        .unwrap();
    let (blocked, _) = execution.block_current(waiter).unwrap();
    let wake = blocked.into_wake_key();
    let blocked_owner =
        BlockedOperation::publish(execution.blocked_operations(), process, waiter, wake, ())
            .unwrap();
    let _registration = waits
        .register(target.into_internal(), DW_SIGNAL_EXITED, 0, waiter, wake)
        .unwrap();
    // The waiter's CPU has switched away from it.
    let switched = execution.suspended_claim_on(cpu0).unwrap();
    execution.complete_switch_on(switched).unwrap();

    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exiting,
            0x5a,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert_eq!(
        execution.scheduler_state(waiter),
        Some(SchedulerThreadState::Blocked)
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    assert_eq!(
        execution.scheduler_state(waiter),
        Some(SchedulerThreadState::Runnable)
    );
    let winner = execution
        .blocked_operations()
        .winner(wake)
        .unwrap()
        .expect("the EXITED transition claimed the waiter");
    assert_eq!(
        winner,
        BlockedOperationWinner::Signal {
            item_index: 0,
            observed: DW_SIGNAL_EXITED,
        }
    );
    blocked_owner
        .complete_with(execution.blocked_operations(), winner, |()| ())
        .unwrap();
    assert_eq!(waits.len(), 0);
    assert_eq!(execution.terminal_reaper_next_on(cpu1), Some(waiter));
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu1,
        waiter,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Stage 7's third panic: a sibling self-exits, then the last Thread calls
/// ProcessExit. The snapshot the live carrier hands `terminal_stop_plan` must
/// be the live set, which is exactly the ProcessExit pin batch; the member
/// list still names the exited sibling (design §11.2.12).
#[test]
fn process_exit_snapshot_after_a_sibling_self_exit_matches_its_pin_batch() {
    let (mut registry, mut tasks, process, execution, (exited, _), (last, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exited)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(last)
    );
    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exited,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    // The exited sibling's handoff has not run yet when ProcessExit begins.
    let snapshot = inspect_process_exit_threads(&tasks, process).unwrap();
    assert_eq!(snapshot, [Some(last), None]);
    assert_eq!(
        tasks.process_thread_keys(process).unwrap(),
        [Some(exited), Some(last)]
    );
    let prepared = prepare_process_exit(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut NoTerminalWaitCleanup,
        process,
        last,
        0x2207_0000,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.thread_keys(), snapshot);
    let last_deferred = terminal_outcome(
        complete_prepared_process_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            last,
            prepared,
            core::array::from_fn(|_| None),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        last_deferred,
        &mut cleanup,
    );
    let info = tasks.process_info(process).unwrap();
    assert_eq!(info.state, deepwyrm_abi::DW_TASK_STATE_EXITED);
    assert_eq!(info.application_code, 0x2207_0000);
    assert_eq!(
        tasks.thread_info(exited).unwrap().reason,
        deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Sweep row 13: a final ThreadExit's hold and its deferred reclaim leave
/// final releases queued -- the drained Process handles and the retired
/// Thread's pins. The live terminal handoff therefore drains `core.cleanup`
/// before it releases T (design §11.2.12 rule 4); a concurrent remote stop's
/// commit requires the shared queue empty.
#[test]
fn final_thread_exit_reclaim_leaves_releases_for_the_handoff_to_drain() {
    let (mut registry, mut tasks, process, execution, (first, _), (last, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(first)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(last)
    );
    let non_final = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            first,
            1,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        non_final,
        &mut cleanup,
    );
    assert!(
        cleanup.is_empty(),
        "a non-final exit's handles stay installed, so nothing is final"
    );
    let last_deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            last,
            2,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert_eq!(
        tasks.process_info(process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_EXITED
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        last_deferred,
        &mut cleanup,
    );
    assert!(
        !cleanup.is_empty(),
        "the handoff inherits final releases it must drain before releasing T"
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Design §11.2.12 rule 2, stage 7's ordering: a sibling's non-final
/// ThreadExit, then the last Thread's ProcessExit, both before either
/// handoff. At handoff time both CPUs see the Process `EXITED`; only the
/// ProcessExit bundle carries the Process pin, so exactly one handoff
/// retires the Process and the other leaves the root.
#[test]
fn only_the_process_exit_owner_routes_its_handoff_to_retirement() {
    use crate::task::{TerminalHandoffRoute, terminal_handoff_route};
    let (mut registry, mut tasks, process, execution, (exited, _), (last, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exited)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(last)
    );
    let sibling = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exited,
            0,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(
        !sibling.exits_process(),
        "a non-final exit owns no Process exit"
    );
    let prepared = prepare_process_exit(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut NoTerminalWaitCleanup,
        process,
        last,
        0x2207_0001,
        &mut cleanup,
    )
    .unwrap();
    let owner = terminal_outcome(
        complete_prepared_process_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            last,
            prepared,
            core::array::from_fn(|_| None),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    // Both handoffs now meet an exited Process; re-reading it cannot tell
    // the owner apart.
    assert_eq!(
        tasks.process_info(process).unwrap().state,
        deepwyrm_abi::DW_TASK_STATE_EXITED
    );
    assert!(owner.exits_process());
    assert!(!sibling.exits_process());
    let routes = [owner.exits_process(), sibling.exits_process()]
        .map(|exits_process| terminal_handoff_route(false, exits_process));
    assert_eq!(
        routes,
        [
            TerminalHandoffRoute::RetireProcess,
            TerminalHandoffRoute::LeaveRoot
        ]
    );
    // A successor wins over either proof.
    for exits_process in [false, true] {
        assert_eq!(
            terminal_handoff_route(true, exits_process),
            TerminalHandoffRoute::Successor
        );
    }
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        sibling,
        &mut cleanup,
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        owner,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// A final ThreadExit owns its Process's exit exactly as ProcessExit does.
#[test]
fn a_final_thread_exit_owns_its_process_exit() {
    let (mut registry, mut tasks, process, execution, (first, _), (last, _), mut cleanup) =
        thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    execution.schedule_next_on(cpu1).unwrap();
    execution.schedule_next_on(cpu0).unwrap();
    let mut proofs = [None, None];
    for (index, (cpu, thread)) in [(cpu1, first), (cpu0, last)].into_iter().enumerate() {
        let deferred = terminal_outcome(
            thread_exit_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut NoTerminalWaitCleanup,
                cpu,
                process,
                thread,
                7,
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::TerminateCurrent,
        )
        .unwrap();
        proofs[index] = Some(deferred.exits_process());
        complete_deferred_current_reclaim_on(
            &mut registry,
            &execution,
            &waits,
            cpu,
            deferred,
            &mut cleanup,
        );
    }
    assert_eq!(proofs, [Some(false), Some(true)]);
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Sweep row 14, design §11.2.12 rule 5: ThreadTerminate of a Thread that
/// already exited is BAD_STATE from the preflight, exactly as
/// `prepare_thread_terminate` refuses it, even while the target's CPU still
/// holds its claim (its terminal handoff has not run). A live target still
/// passes the preflight.
#[test]
fn thread_terminate_preflight_refuses_an_exited_target_as_bad_state() {
    use deepwyrm_abi::DW_TERMINATION_AUTHORIZED;
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (exiting, exiting_handle),
        (sibling, _),
        mut cleanup,
    ) = thread_exit_fixture();
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    let cpu1 = crate::cpu::CpuIndex::new(1).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu1).unwrap().current,
        Some(exiting)
    );
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(sibling)
    );
    // Before the exit, the sibling's terminate of `exiting` passes.
    let live = inspect_thread_termination_threads(
        &tasks,
        &execution,
        process,
        sibling,
        exiting_handle,
        DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(live[0], Some(exiting));
    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu1,
            process,
            exiting,
            0x14,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    // The exited Thread's CPU still holds its claim.
    assert!(execution.suspended_claim_on(cpu1).is_some());
    assert_eq!(
        inspect_thread_termination_threads(
            &tasks,
            &execution,
            process,
            sibling,
            exiting_handle,
            DW_TERMINATION_AUTHORIZED,
        ),
        Err(DW_STATUS_BAD_STATE)
    );
    assert_eq!(
        prepare_thread_terminate(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            process,
            sibling,
            exiting_handle,
            DW_TERMINATION_AUTHORIZED,
            0x33,
            &mut cleanup,
        )
        .err(),
        Some(DW_STATUS_BAD_STATE)
    );
    // The refusal changes nothing: the exit record stands.
    let info = tasks.thread_info(exiting).unwrap();
    assert_eq!(info.reason, deepwyrm_abi::DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(info.application_code, 0x14);
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu1,
        deferred,
        &mut cleanup,
    );
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        sibling,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Design §11.2.12 rule 6 (Mike's decision of 2026-10-22, sweep row 16): the
/// last *started* Thread's ThreadExit is final. The Process exits with
/// NORMAL_EXIT and the code, as ProcessExit records it, and the never-started
/// sibling is retired with AUTHORIZED and code 0.
#[test]
fn the_last_started_threads_exit_retires_a_never_started_sibling() {
    use deepwyrm_abi::{
        DW_TASK_STATE_CREATED, DW_TERMINATION_AUTHORIZED, DW_TERMINATION_NORMAL_EXIT,
    };
    let (mut registry, mut tasks, process, execution, (started, _), (unstarted, _), mut cleanup) =
        thread_exit_fixture_starting(false);
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(started)
    );
    assert_eq!(
        tasks.thread_info(unstarted).unwrap().state,
        DW_TASK_STATE_CREATED
    );
    let deferred = terminal_outcome(
        thread_exit_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            started,
            0x16,
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(
        deferred.exits_process(),
        "the exit is final and owns the Process"
    );
    let info = tasks.process_info(process).unwrap();
    assert_eq!(info.state, DW_TASK_STATE_EXITED);
    assert_eq!(info.reason, DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(info.application_code, 0x16);
    let caller = tasks.thread_info(started).unwrap();
    assert_eq!(caller.reason, DW_TERMINATION_NORMAL_EXIT);
    assert_eq!(caller.application_code, 0x16);
    let sibling = tasks.thread_info(unstarted).unwrap();
    assert_eq!(sibling.state, DW_TASK_STATE_EXITED);
    assert_eq!(sibling.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(sibling.application_code, 0);
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Rule 6 for a self ThreadTerminate: the last started Thread terminating
/// itself exits the Process with the authorized record, retires the
/// never-started sibling with AUTHORIZED and code 0, and the preflight's
/// snapshot is that transition's whole Thread set, as the live carrier asserts.
#[test]
fn the_last_started_threads_self_terminate_retires_a_never_started_sibling() {
    use deepwyrm_abi::{DW_TASK_STATE_RUNNING, DW_TERMINATION_AUTHORIZED};
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (started, started_handle),
        (unstarted, _),
        mut cleanup,
    ) = thread_exit_fixture_starting(false);
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(started)
    );
    let snapshot = inspect_thread_termination_threads(
        &tasks,
        &execution,
        process,
        started,
        started_handle,
        DW_TERMINATION_AUTHORIZED,
    )
    .unwrap();
    assert_eq!(snapshot, [Some(started), Some(unstarted)]);
    let prepared = prepare_thread_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut NoTerminalWaitCleanup,
        process,
        started,
        started_handle,
        DW_TERMINATION_AUTHORIZED,
        0x61,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.thread_keys(), snapshot);
    assert_eq!(prepared.exited_process(), Some(process));
    let deferred = terminal_outcome(
        complete_prepared_thread_termination_after_remote_stops_on(
            &mut registry,
            &mut tasks,
            &execution,
            &waits,
            &mut NoTerminalWaitCleanup,
            cpu0,
            process,
            started,
            prepared,
            core::array::from_fn(|_| None),
            &mut cleanup,
        ),
        DW_STATUS_SUCCESS,
        SyscallControl::TerminateCurrent,
    )
    .unwrap();
    assert!(deferred.exits_process());
    let info = tasks.process_info(process).unwrap();
    assert_eq!(info.state, DW_TASK_STATE_EXITED);
    assert_eq!(info.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(info.detail, 0x61);
    let sibling = tasks.thread_info(unstarted).unwrap();
    assert_eq!(sibling.state, DW_TASK_STATE_EXITED);
    assert_eq!(sibling.reason, DW_TERMINATION_AUTHORIZED);
    assert_eq!(sibling.application_code, 0);
    assert_eq!(sibling.detail, 0);
    assert_ne!(
        tasks.thread_info(started).unwrap().state,
        DW_TASK_STATE_RUNNING
    );
    complete_deferred_current_reclaim_on(
        &mut registry,
        &execution,
        &waits,
        cpu0,
        deferred,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// Rule 6 keeps the live-Thread rule for termination of an unstarted Thread:
/// terminating the never-started sibling leaves the Process live.
#[test]
fn terminating_a_never_started_thread_keeps_its_process_live() {
    use deepwyrm_abi::{DW_TASK_STATE_RUNNING, DW_TERMINATION_AUTHORIZED};
    let (
        mut registry,
        mut tasks,
        process,
        execution,
        (started, _),
        (_, unstarted_handle),
        mut cleanup,
    ) = thread_exit_fixture_starting(false);
    let waits = WaitRegistry::<4>::new();
    let cpu0 = crate::cpu::CpuIndex::new(0).unwrap();
    assert_eq!(
        execution.schedule_next_on(cpu0).unwrap().current,
        Some(started)
    );
    let prepared = prepare_thread_terminate(
        &mut registry,
        &mut tasks,
        &execution,
        &waits,
        &mut NoTerminalWaitCleanup,
        process,
        started,
        unstarted_handle,
        DW_TERMINATION_AUTHORIZED,
        0x62,
        &mut cleanup,
    )
    .unwrap();
    assert_eq!(prepared.exited_process(), None);
    assert!(
        terminal_outcome(
            complete_prepared_thread_termination_after_remote_stops_on(
                &mut registry,
                &mut tasks,
                &execution,
                &waits,
                &mut NoTerminalWaitCleanup,
                cpu0,
                process,
                started,
                prepared,
                core::array::from_fn(|_| None),
                &mut cleanup,
            ),
            DW_STATUS_SUCCESS,
            SyscallControl::ReturnToCaller,
        )
        .is_none()
    );
    assert_eq!(
        tasks.process_info(process).unwrap().state,
        DW_TASK_STATE_RUNNING
    );
    let _ = finish_live_thread_exit_process(
        &mut registry,
        &mut tasks,
        process,
        &execution,
        &waits,
        cpu0,
        started,
        0,
        &mut cleanup,
    );
    finish_task_cleanup(&mut registry, &mut tasks, cleanup);
}

/// A root group, a child "jobs" group and one process inside the jobs group.
fn limited_fixture() -> (
    ObjectRegistry<32>,
    Tasks,
    TaskGroupKey,
    TaskGroupKey,
    ProcessKey,
    InternalRef,
) {
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (jobs, jobs_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let jobs_owner = registry.handle_into_internal(jobs_ref).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &jobs_owner).unwrap();
    let process_owner = registry.handle_into_internal(process_ref).unwrap();
    (registry, tasks, root, jobs, process, process_owner)
}

fn try_channel_pair(
    user: &mut FakeUserMemory,
    registry: &mut ObjectRegistry<32>,
    channels: &ChannelAuthority<8, 4>,
    tasks: &mut Tasks,
    process: ProcessKey,
) -> Result<[DwHandle; 2], DwStatus> {
    use deepwyrm_abi::{DW_RIGHT_READ, DW_RIGHT_WRITE};
    let status = channel_create(
        user,
        registry,
        channels,
        tasks,
        process,
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
        DwUserAddress(BASE + 0x180),
        DwUserAddress(BASE + 0x188),
    );
    if status != DW_STATUS_SUCCESS {
        return Err(status);
    }
    Ok([
        DwHandle(u64_at(user, BASE + 0x180)),
        DwHandle(u64_at(user, BASE + 0x188)),
    ])
}

/// F4 DW1-F4-M1: a jobs group limited to one channel pair refuses the
/// second, publishes nothing for it, and admits a new pair once the first
/// is finalized. The charge is the live slot, so it needs no release step.
#[test]
fn task_group_channel_limit_bounds_live_endpoints() {
    let (mut registry, mut tasks, _root, jobs, process, _) = limited_fixture();
    let channels = ChannelAuthority::<8, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_CHANNEL, 2)
        .unwrap();
    let [first, second] =
        try_channel_pair(&mut user, &mut registry, &channels, &mut tasks, process).unwrap();
    let handles = tasks.process_handle_count(process).unwrap();
    let generations = registry.test_slot_generations();
    for _ in 0..3 {
        assert_eq!(
            try_channel_pair(&mut user, &mut registry, &channels, &mut tasks, process),
            Err(DW_STATUS_NO_RESOURCES)
        );
        assert_eq!(tasks.process_handle_count(process).unwrap(), handles);
        assert_eq!(registry.test_slot_generations(), generations);
    }
    close_channel_for_test(&mut registry, &mut tasks, process, &channels, &waits, first);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        second,
    );
    let [first, second] =
        try_channel_pair(&mut user, &mut registry, &channels, &mut tasks, process).unwrap();
    close_channel_for_test(&mut registry, &mut tasks, process, &channels, &waits, first);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        second,
    );
}

/// A limit on an ancestor bounds every process below it, and a zero limit
/// refuses even the first object.
#[test]
fn task_group_limit_on_an_ancestor_bounds_the_subtree() {
    let (mut registry, mut tasks, root, _jobs, process, _) = limited_fixture();
    let channels = ChannelAuthority::<8, 4>::new();
    let mut user = FakeUserMemory::new();
    tasks
        .lower_group_limit(root, deepwyrm_abi::DW_TASK_GROUP_LIMIT_CHANNEL, 0)
        .unwrap();
    assert_eq!(
        try_channel_pair(&mut user, &mut registry, &channels, &mut tasks, process),
        Err(DW_STATUS_NO_RESOURCES)
    );
}

/// An unlimited tree charges nothing and admits as before.
#[test]
fn unlimited_groups_tag_nothing() {
    let (mut registry, mut tasks, _root, _jobs, process, _) = limited_fixture();
    let channels = ChannelAuthority::<8, 4>::new();
    let waits = WaitRegistry::<8>::new();
    let mut user = FakeUserMemory::new();
    assert!(tasks.charge_tag(process).unwrap().is_empty());
    let [first, second] =
        try_channel_pair(&mut user, &mut registry, &channels, &mut tasks, process).unwrap();
    close_channel_for_test(&mut registry, &mut tasks, process, &channels, &waits, first);
    close_channel_for_test(
        &mut registry,
        &mut tasks,
        process,
        &channels,
        &waits,
        second,
    );
}

/// Limits only fall; an unknown class is refused.
#[test]
fn task_group_limits_only_fall() {
    use crate::task::quota::LimitError;
    let (_registry, mut tasks, _root, jobs, _process, _) = limited_fixture();
    let channel = deepwyrm_abi::DW_TASK_GROUP_LIMIT_CHANNEL;
    tasks.lower_group_limit(jobs, channel, 4).unwrap();
    tasks.lower_group_limit(jobs, channel, 4).unwrap();
    assert_eq!(
        tasks.lower_group_limit(jobs, channel, 5),
        Err(LimitError::InvalidArgument)
    );
    assert_eq!(
        tasks.lower_group_limit(jobs, channel, u32::MAX),
        Err(LimitError::InvalidArgument)
    );
    tasks.lower_group_limit(jobs, channel, 0).unwrap();
    assert_eq!(
        tasks.lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_CLASS_COUNT, 0),
        Err(LimitError::InvalidArgument)
    );
}

/// More than four limited ancestors is refused rather than dropping one
/// from the tag, which would let the dropped group's subtree escape it.
#[test]
fn too_many_limited_ancestors_refuse_creation() {
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = TaskAuthority::<8, 2, 2, 8>::new();
    let (root, mut owner) = tasks.create_root_group(&mut registry).unwrap();
    let mut groups = [root; 5];
    for group in groups.iter_mut().skip(1) {
        let (key, handle) = tasks.create_child_group(&mut registry, &owner).unwrap();
        owner = registry.handle_into_internal(handle).unwrap();
        *group = key;
    }
    for group in &groups[..4] {
        tasks
            .lower_group_limit(*group, deepwyrm_abi::DW_TASK_GROUP_LIMIT_EVENT, 8)
            .unwrap();
    }
    let (process, _) = tasks.create_process(&mut registry, &owner).unwrap();
    assert!(tasks.charge_tag(process).is_ok());
    tasks
        .lower_group_limit(groups[4], deepwyrm_abi::DW_TASK_GROUP_LIMIT_EVENT, 8)
        .unwrap();
    assert_eq!(
        tasks.charge_tag(process),
        Err(crate::task::quota::QuotaError::TooDeep)
    );
}

/// Wait admission counts the requested items against the WAIT limit.
#[test]
fn wait_limit_admits_items_up_to_the_limit() {
    let (mut registry, mut tasks, _root, jobs, _process, process_owner) = limited_fixture();
    let waits = WaitRegistry::<8>::new();
    let (thread, _) = tasks.create_thread(&mut registry, &process_owner).unwrap();
    assert_eq!(admit_waits(&tasks, &waits, thread, 64), Ok(()));
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_WAIT, 4)
        .unwrap();
    assert_eq!(admit_waits(&tasks, &waits, thread, 4), Ok(()));
    assert_eq!(
        admit_waits(&tasks, &waits, thread, 5),
        Err(DW_STATUS_NO_RESOURCES)
    );
}

/// F4 DW1-F4-M1 rereview D1: the live MemoryObjectCreate path is charged. A
/// group at its memory-object limit is refused, publishes nothing, and keeps
/// the early backing for the caller's rollback.
#[test]
fn the_live_memory_object_create_path_is_limited() {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, _root, jobs, process, _) = limited_fixture();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 4>::new();
    let rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0);
    let mut cleanup = CleanupQueue::<32>::new();
    let out = DwUserAddress(BASE + 0x100);
    let range = output_range(out, 8, 8).unwrap();
    let class = deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_OBJECT;
    let mut attempt =
        |registry: &mut ObjectRegistry<32>, tasks: &mut Tasks, backing: &mut TestBacking| {
            let early = backing.allocate_zeroed_backing(1);
            let mut access = DeferredMemoryObjectAccess::new(
                crate::memory::usercopy::DeferredUserOutput::new(Some(range)),
                1,
                Some(early),
                u64::MAX,
            );
            let status = memory_object_create_owned(
                &mut access,
                registry,
                &mut memory,
                tasks,
                process,
                4096,
                0,
                rights,
                out,
                &mut cleanup,
            );
            let (output, unused) = access.into_parts();
            let handle = output
                .written()
                .map(|bytes| DwHandle(u64::from_le_bytes(bytes.try_into().unwrap())));
            (status, handle, unused)
        };

    tasks.lower_group_limit(jobs, class, 1).unwrap();
    let (status, created, unused) = attempt(&mut registry, &mut tasks, &mut backing);
    assert_eq!(status, DW_STATUS_SUCCESS);
    assert!(unused.is_none());
    let created = created.expect("handle written");
    let handles = tasks.process_handle_count(process).unwrap();
    let generations = registry.test_slot_generations();

    let (status, written, unused) = attempt(&mut registry, &mut tasks, &mut backing);
    assert_eq!(status, DW_STATUS_NO_RESOURCES);
    assert!(written.is_none());
    backing.rollback_object_backing(unused.expect("refused backing kept for rollback"));
    assert_eq!(tasks.process_handle_count(process).unwrap(), handles);
    assert_eq!(registry.test_slot_generations(), generations);

    tasks.lower_group_limit(jobs, class, 0).unwrap();
    let (status, _, unused) = attempt(&mut registry, &mut tasks, &mut backing);
    assert_eq!(status, DW_STATUS_NO_RESOURCES);
    backing.rollback_object_backing(unused.expect("refused backing kept for rollback"));

    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, created, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut backing.roles,
                finalization,
            )
            .is_none()
        );
    }
}

/// F4 residual: a limited process cannot escape its limits by creating into
/// a TaskGroup or Process outside its limited subtree, but may still create
/// inside it.
#[test]
fn limited_creation_stays_inside_the_limited_subtree() {
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = TaskAuthority::<4, 3, 3, 8>::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (jobs, jobs_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let jobs_owner = registry.handle_into_internal(jobs_ref).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &jobs_owner).unwrap();
    let (outside, outside_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_CHANNEL, 0)
        .unwrap();

    let install = |tasks: &mut TaskAuthority<4, 3, 3, 8>, reference| {
        tasks
            .process_handles_mut(process)
            .unwrap()
            .install(reference, DW_RIGHT_MODIFY)
            .unwrap()
    };
    let root_pin = registry.retain_internal(&root_owner).unwrap();
    let root_handle = install(&mut tasks, registry.internal_into_handle(root_pin).unwrap());
    let jobs_pin = registry.retain_internal(&jobs_owner).unwrap();
    let jobs_handle = install(&mut tasks, registry.internal_into_handle(jobs_pin).unwrap());
    let own_handle = install(&mut tasks, process_ref);
    let outside_handle = install(&mut tasks, outside_ref);

    let mut user = FakeUserMemory::new();
    let mut cleanup = CleanupQueue::<32>::new();
    let out = DwUserAddress(BASE + 0x100);
    let generations = registry.test_slot_generations();
    let handles = tasks.process_handle_count(process).unwrap();
    assert_eq!(
        task_group_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            root_handle,
            DW_RIGHT_INSPECT,
            out,
            &mut cleanup,
        ),
        DW_STATUS_ACCESS_DENIED
    );
    assert_eq!(
        thread_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            outside_handle,
            DW_RIGHT_INSPECT,
            out,
            &mut cleanup,
        ),
        DW_STATUS_ACCESS_DENIED
    );
    assert_eq!(registry.test_slot_generations(), generations);
    assert_eq!(tasks.process_handle_count(process).unwrap(), handles);
    assert_eq!(
        confine_creation(&tasks, process, tasks.group_charge_tag(root_owner.id())),
        Err(DW_STATUS_ACCESS_DENIED)
    );
    assert_eq!(
        confine_creation(&tasks, outside, tasks.group_charge_tag(jobs_owner.id())),
        Ok(())
    );

    let mut created = [DwHandle(0); 2];
    for (index, status) in [
        task_group_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            jobs_handle,
            DW_RIGHT_INSPECT,
            out,
            &mut cleanup,
        ),
        thread_create(
            &mut user,
            &mut registry,
            &mut tasks,
            process,
            own_handle,
            DW_RIGHT_INSPECT,
            DwUserAddress(BASE + 0x108),
            &mut cleanup,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(status, DW_STATUS_SUCCESS);
        created[index] = DwHandle(u64_at(&user, BASE + 0x100 + 8 * index as u64));
    }
    for handle in [root_handle, jobs_handle, outside_handle, own_handle]
        .into_iter()
        .chain(created)
    {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
}

/// F4 residual: a wait at its limit still reports a bad handle as one, and a
/// refused wait over good handles releases what resolution pinned.
#[test]
fn wait_admission_follows_handle_resolution() {
    use deepwyrm_abi::{DW_DEADLINE_NOW, DW_RIGHT_SIGNAL, DW_RIGHT_WAIT, DW_SIGNAL_SIGNALED};

    let mut registry = ObjectRegistry::<16>::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (process, _process_ref) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let process_owner = registry.handle_into_internal(_process_ref).unwrap();
    let (thread, thread_ref) = tasks.create_thread(&mut registry, &process_owner).unwrap();
    assert!(registry.release_handle(thread_ref).unwrap().is_none());
    let execution = ExecutionDomain::<1>::new(test_stack_bounds::<1>()).unwrap();
    execution
        .start_thread(&mut tasks, thread, test_start(0xd2))
        .unwrap();
    assert_eq!(execution.schedule_next().unwrap().current, Some(thread));
    let events = EventAuthority::<1>::new();
    let timers = TimerAuthority::<1>::new();
    let channels = ChannelAuthority::<1, 2>::new();
    let waits = WaitRegistry::<8>::new();
    let (_event, reference) = events.create_event(&mut registry).unwrap();
    let event = tasks
        .process_handles_mut(process)
        .unwrap()
        .install(reference, DwRights(DW_RIGHT_WAIT.0 | DW_RIGHT_SIGNAL.0))
        .unwrap();
    let mut operations = WaitOperationRegistry::<(), 1>::new();
    tasks
        .lower_group_limit(root, deepwyrm_abi::DW_TASK_GROUP_LIMIT_WAIT, 0)
        .unwrap();

    let mut wait =
        |registry: &mut ObjectRegistry<16>, tasks: &mut Tasks, handle| match wait_one_begin(
            (),
            registry,
            tasks,
            &events,
            &timers,
            &channels,
            &waits,
            &execution,
            &mut operations,
            None,
            crate::cpu::CpuIndex::BOOTSTRAP,
            process,
            thread,
            handle,
            DW_SIGNAL_SIGNALED,
            DW_DEADLINE_NOW,
        ) {
            WaitSyscallBegin::Returning { status, .. } => status,
            WaitSyscallBegin::Suspended { .. } => panic!("a refused wait suspended"),
        };
    assert_eq!(
        wait(&mut registry, &mut tasks, DwHandle(0x7777)),
        DW_STATUS_BAD_HANDLE
    );
    let references = registry.test_snapshot();
    assert_eq!(
        wait(&mut registry, &mut tasks, event),
        DW_STATUS_NO_RESOURCES
    );
    assert_eq!(registry.test_snapshot(), references);
    let mut cleanup = CleanupQueue::<16>::new();
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, event, &mut cleanup),
        DW_STATUS_SUCCESS
    );
}

/// D6: the page class weighs a MemoryObject by its pages. A group at its
/// page limit refuses a larger object before any frame is taken, admits one
/// that fits, and gets the pages back once the object finalizes. The object
/// count alone would have admitted every request here.
#[test]
fn memory_object_pages_are_limited_and_released() {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, _root, jobs, process, _) = limited_fixture();
    let mut backing = TestBacking::new();
    let mut memory = MemoryObjectAuthority::<4, 4>::new();
    let rights = DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0);
    let mut cleanup = CleanupQueue::<32>::new();
    let out = DwUserAddress(BASE + 0x100);
    let range = output_range(out, 8, 8).unwrap();
    let attempt = |registry: &mut ObjectRegistry<32>,
                   tasks: &mut Tasks,
                   backing: &mut TestBacking,
                   memory: &mut MemoryObjectAuthority<4, 4>,
                   cleanup: &mut CleanupQueue<32>,
                   pages: u64| {
        let early = backing.allocate_zeroed_backing(pages);
        let mut access = DeferredMemoryObjectAccess::new(
            crate::memory::usercopy::DeferredUserOutput::new(Some(range)),
            pages,
            Some(early),
            u64::MAX,
        );
        let status = memory_object_create_owned(
            &mut access,
            registry,
            memory,
            tasks,
            process,
            pages * 4096,
            0,
            rights,
            out,
            cleanup,
        );
        let (output, unused) = access.into_parts();
        let handle = output
            .written()
            .map(|bytes| DwHandle(u64::from_le_bytes(bytes.try_into().unwrap())));
        if let Some(unused) = unused {
            backing.rollback_object_backing(unused);
        }
        (status, handle)
    };

    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 3)
        .unwrap();
    assert!(memory_object_quota_allows(&registry, &tasks, process, 3));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 4));
    let (status, two) = attempt(
        &mut registry,
        &mut tasks,
        &mut backing,
        &mut memory,
        &mut cleanup,
        2,
    );
    assert_eq!(status, DW_STATUS_SUCCESS);
    let two = two.expect("handle written");
    // Two of three pages are used: two more do not fit, one does.
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 2));
    assert!(memory_object_quota_allows(&registry, &tasks, process, 1));
    let handles = tasks.process_handle_count(process).unwrap();
    let (status, written) = attempt(
        &mut registry,
        &mut tasks,
        &mut backing,
        &mut memory,
        &mut cleanup,
        2,
    );
    assert_eq!(status, DW_STATUS_NO_RESOURCES);
    assert!(written.is_none());
    assert_eq!(tasks.process_handle_count(process).unwrap(), handles);
    let (status, one) = attempt(
        &mut registry,
        &mut tasks,
        &mut backing,
        &mut memory,
        &mut cleanup,
        1,
    );
    assert_eq!(status, DW_STATUS_SUCCESS);
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 1));

    // Finalizing returns the pages. (Closed newest first: the fixture's
    // frame allocator keeps one free range.)
    let mut close = |registry: &mut ObjectRegistry<32>,
                     tasks: &mut Tasks,
                     backing: &mut TestBacking,
                     handle: DwHandle| {
        assert_eq!(
            handle_close(registry, tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
        while let Some(release) = cleanup.pop() {
            let finalization = memory.take_finalization(release).unwrap();
            assert!(
                crate::memory::object::complete_memory_finalization(
                    registry,
                    &mut backing.roles,
                    finalization,
                )
                .is_none()
            );
        }
    };
    close(
        &mut registry,
        &mut tasks,
        &mut backing,
        one.expect("handle written"),
    );
    assert!(memory_object_quota_allows(&registry, &tasks, process, 1));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 2));
    close(&mut registry, &mut tasks, &mut backing, two);
    assert!(memory_object_quota_allows(&registry, &tasks, process, 3));
}

/// Index pages for an on-demand backing in a host test: zero once zeroed.
#[derive(Default)]
struct OnDemandIndexModel {
    zeroed: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    entries: std::sync::Mutex<std::collections::BTreeMap<(u64, usize), u64>>,
}

impl crate::memory::frame_roles::IndexMemory for OnDemandIndexModel {
    fn read(&self, node: u64, entry: usize) -> u64 {
        assert!(self.zeroed.lock().unwrap().contains(&node));
        self.entries
            .lock()
            .unwrap()
            .get(&(node, entry))
            .copied()
            .unwrap_or(0)
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn write(&self, node: u64, entry: usize, value: u64) {
        self.entries.lock().unwrap().insert((node, entry), value);
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn zero(&self, page: u64) -> bool {
        self.entries
            .lock()
            .unwrap()
            .retain(|(node, _), _| *node != page);
        self.zeroed.lock().unwrap().insert(page);
        true
    }
}

/// DW2 M6 §8.4: an on-demand object is admitted as its one root page,
/// however large; each commit is admitted against the creator's tag and
/// raises the object's weight by the frames it took, nodes included; and
/// finalizing the object gives them all back.
#[test]
fn an_on_demand_object_charges_its_creator_per_commit() {
    use deepwyrm_abi::{
        DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND, DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE,
    };

    let (mut registry, mut tasks, _root, jobs, process, _) = limited_fixture();
    let mut roles =
        crate::memory::frame_roles::synthetic_frame_role_manager::<16, 16>(0x40_000, 16);
    roles.set_index_memory(std::boxed::Box::leak(
        std::boxed::Box::<OnDemandIndexModel>::default(),
    ));
    let initial_frames = roles.available_frames();
    let mut memory = MemoryObjectAuthority::<4, 4>::new();
    let mut cleanup = CleanupQueue::<32>::new();
    let out = DwUserAddress(BASE + 0x100);
    let range = output_range(out, 8, 8).unwrap();
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 4)
        .unwrap();

    // 1 GiB, far over the four-page limit: a two-level index, one page now.
    let pages = 1_u64 << 18;
    let create = |registry: &mut ObjectRegistry<32>,
                  tasks: &mut Tasks,
                  roles: &mut crate::memory::frame_roles::FrameRoleManager<16, 16>,
                  memory: &mut MemoryObjectAuthority<4, 4>,
                  cleanup: &mut CleanupQueue<32>,
                  rights: DwRights| {
        let early = roles.allocate_on_demand_backing(pages);
        let mut access = DeferredMemoryObjectAccess::new(
            crate::memory::usercopy::DeferredUserOutput::new(Some(range)),
            pages,
            Some(early.map_err(|_| deepwyrm_abi::DW_STATUS_NO_MEMORY)),
            u64::MAX,
        );
        let status = memory_object_create_owned(
            &mut access,
            registry,
            memory,
            tasks,
            process,
            pages * 4096,
            DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND.0,
            rights,
            out,
            cleanup,
        );
        let (output, unused) = access.into_parts();
        assert!(unused.is_none());
        assert_eq!(status, DW_STATUS_SUCCESS);
        DwHandle(u64::from_le_bytes(
            output.written().unwrap().try_into().unwrap(),
        ))
    };
    let handle = create(
        &mut registry,
        &mut tasks,
        &mut roles,
        &mut memory,
        &mut cleanup,
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
    );
    assert!(memory_object_quota_allows(&registry, &tasks, process, 3));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 4));
    // A fault's page and tables share the group: each fits alone, the sum
    // does not (review M6-4).
    let object_id = |registry: &mut ObjectRegistry<32>, tasks: &mut Tasks| {
        memory_object_commit_target(
            registry,
            tasks,
            &memory,
            process,
            handle,
            0,
            4096,
            deepwyrm_abi::DW_RIGHT_MAP,
        )
        .unwrap()
        .unwrap()
        .1
    };
    let charged = object_id(&mut registry, &mut tasks);
    // A live Process is charged to its group, as a created one is.
    let process_tag = tasks.charge_tag(process).unwrap();
    registry
        .set_charge_tag(process.object_id(), process_tag)
        .unwrap();
    let room = (0..=4)
        .rev()
        .find(|&pages| memory_object_quota_allows(&registry, &tasks, process, pages))
        .unwrap();
    assert!(room >= 2);
    for (pages, tables, admitted) in [
        (room, 1, false),
        (1, room, false),
        (room - 1, 1, true),
        (0, room, true),
    ] {
        assert!(admit_charged_pages(&registry, &tasks, charged, pages.min(room)).is_ok());
        assert_eq!(
            admit_charged_pages_together(
                &registry,
                &tasks,
                (charged, pages),
                (process.object_id(), tables),
            )
            .is_ok(),
            admitted,
            "{pages} pages and {tables} tables with {room} free"
        );
    }
    registry
        .set_charge_tag(process.object_id(), crate::task::quota::ChargeTag::EMPTY)
        .unwrap();

    // Ranges are checked as a map's are.
    for (offset, byte_len) in [
        (1, 4096),
        (0, 0),
        (0, (pages + 1) * 4096),
        (!4095_u64, 8192),
    ] {
        assert_eq!(
            memory_object_commit_target(
                &mut registry,
                &mut tasks,
                &memory,
                process,
                handle,
                offset,
                byte_len,
                deepwyrm_abi::DW_RIGHT_MAP,
            ),
            Err(DW_STATUS_INVALID_ARGUMENT),
            "offset {offset:#x} length {byte_len:#x}"
        );
    }
    let (backing, object) = memory_object_commit_target(
        &mut registry,
        &mut tasks,
        &memory,
        process,
        handle,
        0,
        pages * 4096,
        deepwyrm_abi::DW_RIGHT_MAP,
    )
    .unwrap()
    .expect("an on-demand target");
    let commit = |registry: &mut ObjectRegistry<32>,
                  roles: &mut crate::memory::frame_roles::FrameRoleManager<16, 16>,
                  page: u64| {
        let cost = roles.on_demand_commit_cost(backing, page).unwrap();
        admit_charged_pages(registry, &tasks, object, cost)?;
        let frames = roles.commit_on_demand_page(backing, page).unwrap().frames;
        assert_eq!(frames, cost);
        record_charged_pages(registry, object, frames);
        Ok::<u64, DwStatus>(frames)
    };
    // A leaf node and the page, then a neighbour in the same leaf.
    assert_eq!(commit(&mut registry, &mut roles, 0), Ok(2));
    assert_eq!(commit(&mut registry, &mut roles, 1), Ok(1));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 1));
    // Another leaf would take two more frames: refused, nothing taken.
    let free = roles.available_frames();
    assert_eq!(
        commit(&mut registry, &mut roles, 512),
        Err(DW_STATUS_NO_RESOURCES)
    );
    assert_eq!(roles.available_frames(), free);
    // A committed page costs nothing more.
    assert_eq!(commit(&mut registry, &mut roles, 1), Ok(0));
    assert_eq!(roles.on_demand_frames(backing), Ok(4));
    // The slot's weight is exactly the backing's frames, root included
    // (§8.11): what quota counts is what the object holds.
    assert_eq!(
        registry.charge(object).map(|(_, pages)| pages),
        Ok(roles.on_demand_frames(backing).unwrap())
    );

    // Finalizing gives back every frame and every page of quota.
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut roles,
                finalization
            )
            .is_none()
        );
    }
    assert_eq!(roles.available_frames(), initial_frames);
    assert!(memory_object_quota_allows(&registry, &tasks, process, 4));
    assert_eq!(roles.check_invariants(), Ok(()));

    // Committing needs MAP on the handle.
    let unmappable = create(
        &mut registry,
        &mut tasks,
        &mut roles,
        &mut memory,
        &mut cleanup,
        DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0),
    );
    assert_eq!(
        memory_object_commit_target(
            &mut registry,
            &mut tasks,
            &memory,
            process,
            unmappable,
            0,
            4096,
            deepwyrm_abi::DW_RIGHT_MAP,
        ),
        Err(deepwyrm_abi::DW_STATUS_ACCESS_DENIED)
    );
    assert_eq!(
        handle_close(&mut registry, &mut tasks, process, unmappable, &mut cleanup),
        DW_STATUS_SUCCESS
    );
    while let Some(release) = cleanup.pop() {
        let finalization = memory.take_finalization(release).unwrap();
        assert!(
            crate::memory::object::complete_memory_finalization(
                &mut registry,
                &mut roles,
                finalization
            )
            .is_none()
        );
    }
    assert_eq!(roles.available_frames(), initial_frames);
}

/// F4 residual: when the live facade's early quota check refused and left
/// no frames, but usage fell before the adapter's own admission, the request
/// fails with NO_RESOURCES instead of reaching for backing that is absent.
#[test]
fn a_quota_refused_early_backing_fails_closed() {
    use deepwyrm_abi::{DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE};

    let (mut registry, mut tasks, _root, _jobs, process, _) = limited_fixture();
    let mut memory = MemoryObjectAuthority::<4, 4>::new();
    let mut cleanup = CleanupQueue::<32>::new();
    let out = DwUserAddress(BASE + 0x100);
    let range = output_range(out, 8, 8).unwrap();
    let mut access = DeferredMemoryObjectAccess::new(
        crate::memory::usercopy::DeferredUserOutput::new(Some(range)),
        1,
        Some(Err(DW_STATUS_NO_RESOURCES)),
        u64::MAX,
    );
    let handles = tasks.process_handle_count(process).unwrap();
    assert!(memory_object_quota_allows(&registry, &tasks, process, 1));
    assert_eq!(
        memory_object_create_owned(
            &mut access,
            &mut registry,
            &mut memory,
            &mut tasks,
            process,
            4096,
            0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
            out,
            &mut cleanup,
        ),
        DW_STATUS_NO_RESOURCES
    );
    let (output, unused) = access.into_parts();
    assert!(output.written().is_none());
    assert!(unused.is_none());
    assert_eq!(tasks.process_handle_count(process).unwrap(), handles);
}

mod dma;
mod overcommit;
mod owed_refusal;
mod pressure_info;

/// DW2 §7.3 R7: two threads' creates admitted before either allocates see
/// each other's reservation, so together they cannot pass the group's limit.
/// Reservations are per thread (M5 §10.8 D1): a create that yields and
/// resumes elsewhere keeps its own, and another thread's create, on any CPU,
/// neither replaces nor releases it.
#[test]
fn concurrent_create_reservations_share_the_limit() {
    let (mut registry, mut tasks, root, jobs, process, _) = limited_fixture();
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 4)
        .unwrap();
    // Distinct thread identities; the reservation keys on identity alone.
    let first = crate::task::ThreadKey::from_object_id(root.object_id());
    let second = crate::task::ThreadKey::from_object_id(jobs.object_id());
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        3,
        first
    ));
    // Alone each would fit; with the first thread's three pages reserved,
    // two do not.
    assert!(!reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        2,
        second
    ));
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        1,
        second
    ));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 1));
    // Releasing the second thread's leaves the first thread's charged.
    registry.release_reserved_pages(second.object_id());
    assert!(memory_object_quota_allows(&registry, &tasks, process, 1));
    assert!(!memory_object_quota_allows(&registry, &tasks, process, 2));
    // A thread's new reservation replaces its old one rather than adding.
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        2,
        first
    ));
    assert!(memory_object_quota_allows(&registry, &tasks, process, 2));
    // The creating hold releases its own before the adapter admits again.
    registry.release_reserved_pages(first.object_id());
    assert!(memory_object_quota_allows(&registry, &tasks, process, 4));
}

/// DW2 §12.11 part 2 item 8: an abandoned create's frames stay charged.
/// Its Thread's reservation passes, in place with its slot and tag, to the
/// owed backing, which usage counts as it counts a Thread's; the Thread
/// reserving again does not disturb it; it falls as pages are freed and
/// ends with the root. With every slot held, a create is refused.
#[test]
fn an_owed_backing_keeps_its_create_s_reservation_until_freed() {
    use crate::object::charge::ChargeTag;
    use crate::object::{ObjectRegistryError, RESERVATION_THREADS};
    let (mut registry, mut tasks, root, jobs, process, _) = limited_fixture();
    tasks
        .lower_group_limit(jobs, deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 10)
        .unwrap();
    let thread = crate::task::ThreadKey::from_object_id(root.object_id());
    let allows = |registry: &ObjectRegistry<32>, tasks: &Tasks, pages| {
        memory_object_quota_allows(registry, tasks, process, pages)
    };
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        6,
        thread
    ));
    // Re-keyed to the backing, charged the 4 pages it holds.
    assert!(registry.rekey_reservation_to_owed_backing(thread.object_id(), 77, 4));
    assert!(!registry.rekey_reservation_to_owed_backing(thread.object_id(), 78, 1));
    assert!(allows(&registry, &tasks, 6) && !allows(&registry, &tasks, 7));
    // The Thread reserves again; ending its reservation leaves the owed one.
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        5,
        thread
    ));
    assert!(allows(&registry, &tasks, 1) && !allows(&registry, &tasks, 2));
    registry.release_reserved_pages(thread.object_id());
    assert!(allows(&registry, &tasks, 6) && !allows(&registry, &tasks, 7));
    // Lowered as its pages are freed, and ended with its root.
    registry.lower_owed_backing_pages(77, 3).unwrap();
    assert!(allows(&registry, &tasks, 9) && !allows(&registry, &tasks, 10));
    assert_eq!(
        registry.lower_owed_backing_pages(77, 2),
        Err(ObjectRegistryError::ReferenceCountUnderflow)
    );
    assert_eq!(
        registry.lower_owed_backing_pages(78, 1),
        Err(ObjectRegistryError::StaleReference)
    );
    registry.end_owed_backing_reservation(77);
    assert!(allows(&registry, &tasks, 10));
    // A rolled-back create's backing reserves with the creator's tag and
    // is not refused by the limit: its frames are already held.
    let tag = tasks.charge_tag(process).unwrap();
    assert!(registry.reserve_owed_backing_pages(79, tag, 12));
    assert!(!allows(&registry, &tasks, 1));
    registry.end_owed_backing_reservation(79);
    // Every slot but one held by owed backings: the Thread takes the last,
    // and re-keying it needs no other slot.
    for key in 1..RESERVATION_THREADS as u64 {
        assert!(registry.reserve_owed_backing_pages(1000 + key, ChargeTag::EMPTY, 0));
    }
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        1,
        thread
    ));
    assert!(registry.rekey_reservation_to_owed_backing(thread.object_id(), 2000, 1));
    // Every slot held: a create is refused until one ends.
    assert!(!registry.reserve_owed_backing_pages(3000, ChargeTag::EMPTY, 0));
    assert!(!reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        1,
        thread
    ));
    registry.end_owed_backing_reservation(1001);
    assert!(reserve_memory_object_pages(
        &mut registry,
        &tasks,
        process,
        1,
        thread
    ));
    // The re-keyed reservation kept its tag: still charged to the jobs.
    assert!(allows(&registry, &tasks, 8) && !allows(&registry, &tasks, 9));
}

/// DW2 M5: the TaskGroup memory topic reports a group's own MEMORY_PAGES
/// limit, its usage as admission counts it, and the least headroom at and
/// above it. Only the root group's record asks for free frames, so a job
/// given INSPECT on its own group learns nothing system-wide.
#[test]
fn task_group_memory_info_reports_budget_and_scopes_free_frames_to_the_root() {
    use deepwyrm_abi::{
        DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1, DW_STATUS_WRONG_OBJECT_TYPE,
        DW_TASK_GROUP_LIMIT_MEMORY_PAGES, DW_TASK_GROUP_LIMIT_UNLIMITED,
    };

    let memory = MemoryObjectAuthority::<1, 1>::new();
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = TaskAuthority::<3, 1, 1, 8>::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (jobs, jobs_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let jobs_owner = registry.retain_internal_from_handle(&jobs_ref).unwrap();
    let (job, job_ref) = tasks
        .create_child_group(&mut registry, &jobs_owner)
        .unwrap();
    let job_owner = registry.retain_internal_from_handle(&job_ref).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &job_owner).unwrap();
    let root_ref = registry.internal_into_handle(root_owner).unwrap();
    let rights = DwRights(DW_RIGHT_INSPECT.0);
    let table = tasks.process_handles_mut(process).unwrap();
    let root_handle = table.install(root_ref, rights).unwrap();
    let jobs_handle = table.install(jobs_ref, rights).unwrap();
    let job_handle = table.install(job_ref, rights).unwrap();
    let process_handle = table.install(process_ref, rights).unwrap();

    tasks
        .lower_group_limit(jobs, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 100)
        .unwrap();
    tasks
        .lower_group_limit(job, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 60)
        .unwrap();
    // Thirty pages charged to the job (and so to jobs, which its tag names).
    let tag = tasks.charge_tag(process).unwrap();
    let reserving = process.object_id();
    assert!(registry.reserve_pages(reserving, tag, 30));

    let query = |registry: &mut ObjectRegistry<32>, handle| {
        object_info_query(
            registry,
            &memory,
            &tasks,
            None,
            None,
            process,
            handle,
            DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1,
            &|_| 0,
        )
    };
    let read = |encoded: &super::super::abi_bytes::EncodedObjectInfo| {
        let bytes = encoded.bytes();
        assert_eq!(bytes.len(), 48);
        let u32_at =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let u64_at =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        assert_eq!((u32_at(0), u32_at(4), u32_at(12)), (48, 1, 0));
        assert_eq!(u64_at(40), 0);
        (u32_at(8), u64_at(16), u64_at(24), u64_at(32))
    };

    // The job: its own limit and usage; headroom is the least of 60 - 30
    // and 100 - 30. No free frames, even when a caller tries to fill them.
    let mut job_info = query(&mut registry, job_handle).unwrap();
    assert!(!job_info.wants_free_pages());
    job_info.fill_free_pages(12_345);
    assert_eq!(read(&job_info), (60, 30, 30, 0));

    // The jobs group: 100 - 30.
    let jobs_info = query(&mut registry, jobs_handle).unwrap();
    assert!(!jobs_info.wants_free_pages());
    assert_eq!(read(&jobs_info), (100, 30, 70, 0));

    // The root: unlimited, never named by a charge, no headroom bound, and
    // the only record that carries free frames.
    let mut root_info = query(&mut registry, root_handle).unwrap();
    assert!(root_info.wants_free_pages());
    root_info.fill_free_pages(12_345);
    assert_eq!(
        read(&root_info),
        (DW_TASK_GROUP_LIMIT_UNLIMITED, 0, u64::MAX, 12_345)
    );

    // Released usage shows at once.
    registry.release_reserved_pages(reserving);
    assert_eq!(
        read(&query(&mut registry, job_handle).unwrap()),
        (60, 0, 60, 0)
    );

    // Any other object type is refused.
    assert_eq!(
        query(&mut registry, process_handle).unwrap_err(),
        DW_STATUS_WRONG_OBJECT_TYPE
    );
    let mut cleanup = CleanupQueue::<32>::new();
    for handle in [process_handle, job_handle, jobs_handle, root_handle] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
    drop((jobs_owner, job_owner));
}

/// DW2 §13.16 part e3, as decided: a TaskGroup's memory record reports
/// usage as it would stand with every fault window closed, so opening,
/// topping up and spending a window never move the reported usage away
/// from the frames committed, while admission still counts the credit.
#[test]
fn task_group_memory_info_reports_usage_with_every_fault_window_closed() {
    use crate::memory::address_region::{
        AddressSpaceKey, FaultWindows, Protection, WindowOpening, test_mapping,
    };
    use deepwyrm_abi::{DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1, DW_TASK_GROUP_LIMIT_MEMORY_PAGES};

    let memory = MemoryObjectAuthority::<1, 1>::new();
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = TaskAuthority::<3, 1, 1, 8>::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (job, job_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let job_owner = registry.retain_internal_from_handle(&job_ref).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &job_owner).unwrap();
    let table = tasks.process_handles_mut(process).unwrap();
    let job_handle = table
        .install(job_ref, DwRights(DW_RIGHT_INSPECT.0))
        .unwrap();
    let process_handle = table
        .install(process_ref, DwRights(DW_RIGHT_INSPECT.0))
        .unwrap();
    tasks
        .lower_group_limit(job, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 1000)
        .unwrap();
    // An on-demand object charged to the job, its index root committed.
    let object = registry
        .create(deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT)
        .unwrap()
        .id();
    registry
        .set_charge_tag(object, tasks.charge_tag(process).unwrap())
        .unwrap();
    registry.set_charge_pages(object, 1).unwrap();
    let mut committed = 1_u64;

    let mut windows = FaultWindows::<(), 2>::new();
    let mapping = test_mapping(
        AddressSpaceKey::for_test(5, 1),
        0x40_0000,
        300,
        Protection::READ_WRITE,
    );
    let opening = |address| WindowOpening {
        thread: crate::task::ThreadKey::from_object_id(object),
        process,
        root_epoch: 1,
        root: (),
        mapping,
        object,
        address,
    };
    let reported = |registry: &mut ObjectRegistry<32>, windows: &FaultWindows<(), 2>| {
        let credit = crate::syscall::WindowCredit::of(windows, registry);
        let encoded = object_info_query(
            registry,
            &memory,
            &tasks,
            None,
            None,
            process,
            job_handle,
            DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1,
            &|group| credit.toward(group),
        )
        .unwrap();
        let bytes = encoded.bytes();
        let u64_at =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        (u64_at(16), u64_at(24))
    };
    let charges = |registry: &mut ObjectRegistry<32>| -> u64 {
        u64::try_from(registry.charged_pages(job.object_id())).unwrap()
    };
    assert_eq!(
        reported(&mut registry, &windows),
        (committed, 1000 - committed)
    );

    // Opening charges 64 frames ahead: admission sees them, the record not.
    windows.open(
        0,
        opening(0x40_0000),
        &mut crate::syscall::RegistryWindowCharges {
            registry: &mut registry,
            tasks: &tasks,
        },
    );
    assert_eq!(charges(&mut registry), committed + 64);
    assert_eq!(
        reported(&mut registry, &windows),
        (committed, 1000 - committed)
    );

    // Fast serves spend the credit under P alone; the weight stays, the
    // committed frames rise, and the record follows them.
    for frames in [1, 2, 1] {
        windows.spend(0, frames);
        committed += frames;
        assert_eq!(charges(&mut registry), 1 + 64);
        assert_eq!(
            reported(&mut registry, &windows),
            (committed, 1000 - committed)
        );
    }

    // Topping up charges the difference again; the record does not move.
    windows.open(
        0,
        opening(0x40_0000 + 10 * 4096),
        &mut crate::syscall::RegistryWindowCharges {
            registry: &mut registry,
            tasks: &tasks,
        },
    );
    assert_eq!(windows.window(0).unwrap().credit(), 64);
    assert_eq!(charges(&mut registry), committed + 64);
    assert_eq!(
        reported(&mut registry, &windows),
        (committed, 1000 - committed)
    );

    // Closing returns the credit: kept and reported agree again.
    windows.close_all(&mut crate::syscall::RegistryWindowCharges {
        registry: &mut registry,
        tasks: &tasks,
    });
    assert_eq!(charges(&mut registry), committed);
    assert_eq!(
        reported(&mut registry, &windows),
        (committed, 1000 - committed)
    );

    let mut cleanup = CleanupQueue::<32>::new();
    for handle in [process_handle, job_handle] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
    drop((job_owner, root_owner));
}
