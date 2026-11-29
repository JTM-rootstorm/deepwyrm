extern crate std;

use super::*;

fn args(values: [u64; 6]) -> RawSyscallArguments {
    RawSyscallArguments::new(values)
}

#[test]
fn every_schema_active_through_d1_has_a_typed_request() {
    let active = [
        DwKnownSyscall::AbiGetInfo,
        DwKnownSyscall::HandleClose,
        DwKnownSyscall::HandleDuplicate,
        DwKnownSyscall::ObjectGetInfoV1,
        DwKnownSyscall::TaskGroupCreate,
        DwKnownSyscall::TaskGroupTerminate,
        DwKnownSyscall::ProcessExit,
        DwKnownSyscall::ProcessTerminate,
        DwKnownSyscall::ThreadCreate,
        DwKnownSyscall::ThreadStart,
        DwKnownSyscall::ThreadExit,
        DwKnownSyscall::ThreadTerminate,
        DwKnownSyscall::MemoryObjectCreate,
        DwKnownSyscall::AddressRegionMap,
        DwKnownSyscall::AddressRegionUnmap,
        DwKnownSyscall::AddressRegionProtect,
        DwKnownSyscall::ProcessCreate,
        DwKnownSyscall::ChannelCreate,
        DwKnownSyscall::ChannelSend,
        DwKnownSyscall::ChannelReceive,
        DwKnownSyscall::WaitOne,
        DwKnownSyscall::WaitMany,
        DwKnownSyscall::EventCreate,
        DwKnownSyscall::EventSignal,
        DwKnownSyscall::AtomicWait32,
        DwKnownSyscall::AtomicWake,
        DwKnownSyscall::ClockGet,
        DwKnownSyscall::TimerCreate,
        DwKnownSyscall::TimerSet,
        DwKnownSyscall::TimerCancel,
        DwKnownSyscall::DeviceResourceClaim,
        DwKnownSyscall::DevicePioRead,
        DwKnownSyscall::DevicePioWrite,
        DwKnownSyscall::InterruptCreate,
        DwKnownSyscall::InterruptAck,
    ];
    for syscall in active {
        assert!(
            decode_native(syscall.id(), args([0; 6])).is_ok(),
            "missing typed F request for {syscall:?}"
        );
    }
}

#[test]
fn unknown_syscalls_remain_not_supported() {
    assert_eq!(
        decode_native(DwSyscallId(0xffff_fffe), args([0; 6])),
        Err(DW_STATUS_NOT_SUPPORTED)
    );
}

#[test]
fn d1_device_syscalls_decode_after_runtime_activation() {
    for syscall in [
        DwKnownSyscall::DeviceResourceClaim,
        DwKnownSyscall::DevicePioRead,
        DwKnownSyscall::DevicePioWrite,
        DwKnownSyscall::InterruptCreate,
        DwKnownSyscall::InterruptAck,
    ] {
        assert!(decode_native(syscall.id(), args([0; 6])).is_ok());
    }
}

#[test]
fn narrow_scalar_arguments_reject_nonzero_upper_bits() {
    assert_eq!(
        decode_native(
            DwKnownSyscall::ProcessExit.id(),
            args([u64::from(u32::MAX) + 1, 0, 0, 0, 0, 0]),
        ),
        Err(DW_STATUS_INVALID_ARGUMENT)
    );
}
#[test]
fn typed_requests_preserve_raw_register_order() {
    assert_eq!(
        decode_native(
            DwKnownSyscall::AddressRegionProtect.id(),
            args([11, 22, 33, 4, 0, 0]),
        ),
        Ok(NativeSyscallRequest::AddressRegionProtect {
            address_region: DwHandle(11),
            address: DwUserAddress(22),
            byte_len: 33,
            protections: 4,
        })
    );
}

#[test]
fn f_typed_requests_preserve_register_widths_and_order() {
    assert_eq!(
        decode_native(
            DwKnownSyscall::ProcessCreate.id(),
            args([0x11, 88, 0x2200, 64, 0, 0]),
        ),
        Ok(NativeSyscallRequest::ProcessCreate {
            args: DwUserAddress(0x11),
            args_size: 88,
            out_result: DwUserAddress(0x2200),
            result_size: 64,
        })
    );
    assert_eq!(
        decode_native(
            DwKnownSyscall::ChannelSend.id(),
            args([11, 22, 33, 44, 5, 66]),
        ),
        Ok(NativeSyscallRequest::ChannelSend {
            channel: DwHandle(11),
            bytes: DwUserAddress(22),
            byte_len: 33,
            transfers: DwUserAddress(44),
            transfer_count: 5,
            flags: 66,
        })
    );
    assert_eq!(
        decode_native(
            DwKnownSyscall::WaitMany.id(),
            args([0x1000, 7, 0, 99, 0x2000, 0]),
        ),
        Ok(NativeSyscallRequest::WaitMany {
            items: DwUserAddress(0x1000),
            item_count: 7,
            mode: 0,
            deadline: DwDeadline(99),
            out_result: DwUserAddress(0x2000),
        })
    );
    assert_eq!(
        decode_native(DwKnownSyscall::ClockGet.id(), args([3, 0x3000, 0, 0, 0, 0]),),
        Ok(NativeSyscallRequest::ClockGet {
            clock_id: DwClockId(3),
            out_nanoseconds: DwUserAddress(0x3000),
        })
    );
}

#[test]
fn f_narrow_scalars_reject_upper_bits_before_handler_dispatch() {
    let over = u64::from(u32::MAX) + 1;
    for (syscall, arguments) in [
        (DwKnownSyscall::ChannelSend, [1, 2, over, 4, 0, 0]),
        (DwKnownSyscall::WaitMany, [1, over, 0, 0, 0, 0]),
        (DwKnownSyscall::AtomicWake, [1, over, 0, 0, 0, 0]),
        (DwKnownSyscall::ClockGet, [over, 0, 0, 0, 0, 0]),
    ] {
        assert_eq!(
            decode_native(syscall.id(), args(arguments)),
            Err(DW_STATUS_INVALID_ARGUMENT),
            "{syscall:?} accepted non-u32 scalar bits"
        );
    }
}

struct RecordingHandler {
    last: Option<NativeSyscallRequest>,
}

impl NativeSyscallHandler for RecordingHandler {
    fn handle(&mut self, request: NativeSyscallRequest) -> NativeSyscallResult {
        self.last = Some(request);
        NativeSyscallResult {
            status: deepwyrm_abi::DW_STATUS_SUCCESS,
            control: SyscallControl::ReturnToCaller,
        }
    }
}

#[test]
fn dispatch_routes_typed_requests_and_handles_decode_failures_locally() {
    let mut handler = RecordingHandler { last: None };
    let success = dispatch_native(
        &mut handler,
        DwKnownSyscall::HandleClose.id(),
        args([0x55, 0, 0, 0, 0, 0]),
    );
    assert_eq!(success.status, deepwyrm_abi::DW_STATUS_SUCCESS);
    assert_eq!(
        handler.last,
        Some(NativeSyscallRequest::HandleClose {
            handle: DwHandle(0x55)
        })
    );
    handler.last = None;
    let rejected = dispatch_native(&mut handler, DwSyscallId(0xffff_fffe), args([0; 6]));
    assert_eq!(rejected.status, DW_STATUS_NOT_SUPPORTED);
    assert_eq!(rejected.control, SyscallControl::ReturnToCaller);
    assert_eq!(handler.last, None);
}

struct FrameRuntime {
    handled: usize,
    executable: bool,
    writable_stack: bool,
    invalid_return: Option<crate::arch::x86_64::syscall::UserReturnError>,
}

impl NativeSyscallHandler for FrameRuntime {
    fn handle(&mut self, _request: NativeSyscallRequest) -> NativeSyscallResult {
        self.handled += 1;
        NativeSyscallResult::returning(deepwyrm_abi::DW_STATUS_SUCCESS)
    }
}

impl crate::arch::x86_64::syscall::UserReturnMappingValidation for FrameRuntime {
    fn executable_at(&mut self, _instruction_pointer: u64) -> bool {
        self.executable
    }

    fn writable_byte_below(&mut self, _stack_pointer: u64) -> bool {
        self.writable_stack
    }
}
#[allow(
    unsafe_code,
    reason = "the host fixture implements the runtime suspension boundary without producing a live plan"
)]
impl NativeSyscallFrameRuntime for FrameRuntime {
    type QuantumExpiry = super::NoQuantumExpiry;

    fn authorize_return(
        &mut self,
        frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
        current_binding_generation: u64,
    ) -> Result<(), crate::arch::x86_64::syscall::UserReturnError> {
        frame.authorize_return(current_binding_generation, self)
    }

    fn invalid_return(
        &mut self,
        error: crate::arch::x86_64::syscall::UserReturnError,
    ) -> crate::syscall::native::ExceptionTermination {
        assert!(self.invalid_return.replace(error).is_none());
        crate::syscall::native::ExceptionTermination::Terminated
    }

    fn user_exception(
        &mut self,
        _record: crate::arch::x86_64::exceptions::UserExceptionRecord,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected synthetic user exception")
    }

    fn terminate_current(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("unexpected synthetic termination")
    }

    fn enter_scheduled_fresh_thread(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("unexpected synthetic fresh-thread entry")
    }

    unsafe fn prepare_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeSuspendPlan<'owner> {
        panic!("unexpected synthetic suspension")
    }

    unsafe fn poll_idle_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeIdleSuspendPoll<'owner> {
        panic!("unexpected synthetic idle suspension")
    }

    fn resume_suspended(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeResumeOutcome {
        panic!("unexpected synthetic resume")
    }
}

#[test]
fn frame_dispatch_sets_status_then_authorizes_exact_return() {
    let mut runtime = FrameRuntime {
        handled: 0,
        executable: true,
        writable_stack: true,
        invalid_return: None,
    };
    let mut frame = crate::arch::x86_64::syscall::RawSyscallFrame::synthetic(
        u64::from(DwKnownSyscall::HandleClose.id().0),
        [0x77, 0, 0, 0, 0, 0],
        0x4000,
        0x8000,
        u64::MAX,
        9,
    );
    assert_eq!(
        dispatch_frame(&mut runtime, &mut frame, 9),
        SyscallControl::ReturnToCaller
    );
    assert_eq!(runtime.handled, 1);
    assert_eq!(frame.test_status_bits(), 0);
    assert_eq!(frame.test_return_authorized(), 1);
}

#[test]
fn frame_dispatch_turns_invalid_return_into_terminal_control_without_panicking() {
    let mut runtime = FrameRuntime {
        handled: 0,
        executable: true,
        writable_stack: true,
        invalid_return: None,
    };
    let mut frame = crate::arch::x86_64::syscall::RawSyscallFrame::synthetic(
        u64::from(DwKnownSyscall::HandleClose.id().0),
        [0x77, 0, 0, 0, 0, 0],
        0x4000,
        0x8000,
        0x202,
        9,
    );
    assert_eq!(
        dispatch_frame(&mut runtime, &mut frame, 10),
        SyscallControl::TerminateCurrent
    );
    assert_eq!(runtime.handled, 1);
    assert_eq!(frame.test_return_authorized(), 0);
    assert_eq!(
        runtime.invalid_return,
        Some(crate::arch::x86_64::syscall::UserReturnError::BindingChanged)
    );
}

struct SuspendingRuntime;

impl NativeSyscallHandler for SuspendingRuntime {
    fn handle(&mut self, _request: NativeSyscallRequest) -> NativeSyscallResult {
        NativeSyscallResult {
            status: deepwyrm_abi::DW_STATUS_SUCCESS,
            control: SyscallControl::SuspendCurrent,
        }
    }
}

#[allow(
    unsafe_code,
    reason = "the host fixture implements the runtime suspension boundary without producing a live plan"
)]
impl NativeSyscallFrameRuntime for SuspendingRuntime {
    type QuantumExpiry = super::NoQuantumExpiry;

    fn authorize_return(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
        _current_binding_generation: u64,
    ) -> Result<(), crate::arch::x86_64::syscall::UserReturnError> {
        panic!("suspended dispatch must not authorize before resume")
    }

    fn invalid_return(
        &mut self,
        error: crate::arch::x86_64::syscall::UserReturnError,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected invalid suspended return: {error:?}")
    }

    fn user_exception(
        &mut self,
        _record: crate::arch::x86_64::exceptions::UserExceptionRecord,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected suspended user exception")
    }

    fn terminate_current(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("suspended dispatch must not terminate")
    }

    fn enter_scheduled_fresh_thread(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("direct dispatch test never launches a fresh Thread")
    }

    unsafe fn prepare_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeSuspendPlan<'owner> {
        panic!("direct dispatch test stops before trampoline suspension")
    }

    unsafe fn poll_idle_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeIdleSuspendPoll<'owner> {
        panic!("direct dispatch test never enters idle suspension")
    }

    fn resume_suspended(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeResumeOutcome {
        panic!("direct dispatch test never resumes")
    }
}

#[test]
fn suspended_dispatch_returns_control_without_authorizing_the_user_frame() {
    let mut runtime = SuspendingRuntime;
    let mut frame = crate::arch::x86_64::syscall::RawSyscallFrame::synthetic(
        u64::from(DwKnownSyscall::HandleClose.id().0),
        [0x55, 0, 0, 0, 0, 0],
        0x4000,
        0x8000,
        0x202,
        3,
    );
    assert_eq!(
        dispatch_frame(&mut runtime, &mut frame, 3),
        SyscallControl::SuspendCurrent
    );
    assert_eq!(frame.test_status_bits(), 0);
    assert_eq!(frame.test_return_authorized(), 0);
}

/// A runtime whose call yields twice between steps and then returns
/// (DW2 §10.8): the frame is authorized only by the continuation that
/// finishes the call.
struct YieldingRuntime {
    handled: usize,
    yields_left: usize,
    continued: usize,
}

impl NativeSyscallHandler for YieldingRuntime {
    fn handle(&mut self, _request: NativeSyscallRequest) -> NativeSyscallResult {
        self.handled += 1;
        ReturnReady::yield_current().into_result()
    }
}

impl crate::arch::x86_64::syscall::UserReturnMappingValidation for YieldingRuntime {
    fn executable_at(&mut self, _instruction_pointer: u64) -> bool {
        true
    }

    fn writable_byte_below(&mut self, _stack_pointer: u64) -> bool {
        true
    }
}

#[allow(
    unsafe_code,
    reason = "the host fixture implements the runtime suspension boundary without producing a live plan"
)]
impl NativeSyscallFrameRuntime for YieldingRuntime {
    type QuantumExpiry = super::NoQuantumExpiry;

    fn authorize_return(
        &mut self,
        frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
        current_binding_generation: u64,
    ) -> Result<(), crate::arch::x86_64::syscall::UserReturnError> {
        assert_eq!(self.yields_left, 0, "a parked call authorized a return");
        frame.authorize_return(current_binding_generation, self)
    }

    fn continue_parked_call(&mut self) -> NativeSyscallResult {
        self.continued += 1;
        if self.yields_left > 0 {
            self.yields_left -= 1;
        }
        if self.yields_left > 0 {
            return ReturnReady::yield_current().into_result();
        }
        NativeSyscallResult::returning(deepwyrm_abi::DW_STATUS_NO_RESOURCES)
    }

    fn invalid_return(
        &mut self,
        error: crate::arch::x86_64::syscall::UserReturnError,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected invalid return: {error:?}")
    }

    fn user_exception(
        &mut self,
        _record: crate::arch::x86_64::exceptions::UserExceptionRecord,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected user exception")
    }

    fn terminate_current(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("a yielding call does not terminate")
    }

    fn enter_scheduled_fresh_thread(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("direct dispatch test never launches a fresh Thread")
    }

    unsafe fn prepare_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeSuspendPlan<'owner> {
        panic!("a yielding call does not suspend")
    }

    unsafe fn poll_idle_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeIdleSuspendPoll<'owner> {
        panic!("a yielding call does not idle")
    }

    fn resume_suspended(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeResumeOutcome {
        panic!("a yielding call is not a suspended one")
    }
}

#[test]
fn a_yielded_call_is_authorized_only_when_its_continuation_finishes() {
    let mut runtime = YieldingRuntime {
        handled: 0,
        yields_left: 2,
        continued: 0,
    };
    let mut frame = crate::arch::x86_64::syscall::RawSyscallFrame::synthetic(
        u64::from(DwKnownSyscall::HandleClose.id().0),
        [0x55, 0, 0, 0, 0, 0],
        0x4000,
        0x8000,
        0x202,
        3,
    );
    assert_eq!(
        dispatch_frame(&mut runtime, &mut frame, 3),
        SyscallControl::YieldCurrent
    );
    assert_eq!(frame.test_return_authorized(), 0);
    assert_eq!(
        continue_frame(&mut runtime, &mut frame, 3),
        SyscallControl::YieldCurrent
    );
    assert_eq!(frame.test_return_authorized(), 0);
    assert_eq!(
        continue_frame(&mut runtime, &mut frame, 3),
        SyscallControl::ReturnToCaller
    );
    assert_eq!((runtime.handled, runtime.continued), (1, 2));
    assert_eq!(
        frame.test_status_bits(),
        i64::from(deepwyrm_abi::DW_STATUS_NO_RESOURCES.0) as u64
    );
    assert_eq!(frame.test_return_authorized(), 1);
}

/// DW2 M6 §8.6: the fill-in phase covers exactly the buffers a syscall
/// copies, with the lengths its arguments give and the direction it copies.
#[test]
fn user_buffers_are_the_copied_ranges() {
    use deepwyrm_abi::{
        DW_CHANNEL_RECEIVE_RESULT_V1_SIZE, DW_HANDLE_TRANSFER_V1_SIZE,
        DW_RECEIVED_HANDLE_INFO_V1_SIZE,
    };
    let buffer = |address, byte_len, write| {
        Some(UserBuffer {
            address,
            byte_len,
            write,
        })
    };
    let receive = NativeSyscallRequest::ChannelReceive {
        channel: DwHandle(1),
        out_bytes: DwUserAddress(0x1000),
        byte_capacity: 300,
        out_handles: DwUserAddress(0x2000),
        handle_capacity: 3,
        out_result: DwUserAddress(0x3000),
    };
    assert_eq!(
        receive.user_buffers(),
        [
            buffer(0x1000, 300, true),
            buffer(0x2000, 3 * u64::from(DW_RECEIVED_HANDLE_INFO_V1_SIZE), true),
            buffer(0x3000, u64::from(DW_CHANNEL_RECEIVE_RESULT_V1_SIZE), true),
        ]
    );
    let send = NativeSyscallRequest::ChannelSend {
        channel: DwHandle(1),
        bytes: DwUserAddress(0x4000),
        byte_len: 12,
        transfers: DwUserAddress(0x5000),
        transfer_count: 2,
        flags: 0,
    };
    assert_eq!(
        send.user_buffers(),
        [
            buffer(0x4000, 12, false),
            buffer(0x5000, 2 * u64::from(DW_HANDLE_TRANSFER_V1_SIZE), false),
            None,
        ]
    );
    // The limits record is wider than the object-info records; the fill-in
    // pass must cover all of it (security review 2026-11-13, D2).
    let limits = NativeSyscallRequest::KernelGetLimits {
        out_info: DwUserAddress(0x6fc0),
        out_size: 4096,
        out_required_size: DwUserAddress(0x7000),
    };
    assert_eq!(
        limits.user_buffers(),
        [
            buffer(
                0x6fc0,
                u64::from(deepwyrm_abi::DW_KERNEL_LIMITS_V1_SIZE),
                true
            ),
            buffer(0x7000, 8, true),
            None,
        ]
    );
    // Unmap names a target range it does not copy.
    let unmap = NativeSyscallRequest::AddressRegionUnmap {
        address_region: DwHandle(2),
        address: DwUserAddress(0x10_0000),
        byte_len: 0x1000,
    };
    assert_eq!(unmap.user_buffers(), [None, None, None]);
    let wake = NativeSyscallRequest::AtomicWake {
        address: DwUserAddress(0x6000),
        count: 1,
        out_woken: DwUserAddress(0x7000),
    };
    assert_eq!(
        wake.user_buffers(),
        [buffer(0x6000, 4, false), buffer(0x7000, 4, true), None]
    );
}

/// Review M6-2: a caller's length never makes the fill-in walk more than
/// the syscall can copy.
#[test]
fn user_buffers_are_capped_at_what_the_syscall_copies() {
    use deepwyrm_abi::{
        DW_ABI_INFO_V1_SIZE, DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE, DW_CHANNEL_MAX_HANDLES,
        DW_CHANNEL_MAX_PAYLOAD, DW_HANDLE_TRANSFER_V1_SIZE, DW_PROCESS_CREATE_ARGS_V1_SIZE,
        DW_PROCESS_CREATE_RESULT_V1_SIZE, DW_RECEIVED_HANDLE_INFO_V1_SIZE,
        DW_THREAD_START_ARGS_V1_SIZE, DW_WAIT_ITEM_V1_SIZE, DW_WAIT_MANY_MAX_ITEMS,
    };
    let huge = 1_u64 << 47;
    let lengths = |request: NativeSyscallRequest| {
        request
            .user_buffers()
            .map(|buffer| buffer.map(|buffer| buffer.byte_len))
    };
    let info = lengths(NativeSyscallRequest::AbiGetInfo {
        out_info: DwUserAddress(0x1000),
        out_size: huge,
        out_required_size: DwUserAddress(0x2000),
    });
    assert_eq!(info, [Some(u64::from(DW_ABI_INFO_V1_SIZE)), Some(8), None]);
    let limits = lengths(NativeSyscallRequest::KernelGetLimits {
        out_info: DwUserAddress(0x1000),
        out_size: huge,
        out_required_size: DwUserAddress(0x2000),
    });
    assert_eq!(
        limits,
        [
            Some(u64::from(deepwyrm_abi::DW_KERNEL_LIMITS_V1_SIZE)),
            Some(8),
            None
        ]
    );
    let object_info = lengths(NativeSyscallRequest::ObjectGetInfoV1 {
        handle: DwHandle(1),
        topic: 0,
        out_info: DwUserAddress(0x1000),
        out_size: huge,
        out_required_size: DwUserAddress(0x2000),
    });
    assert_eq!(object_info[0], Some(64));
    let create = lengths(NativeSyscallRequest::ProcessCreate {
        args: DwUserAddress(0x1000),
        args_size: huge,
        out_result: DwUserAddress(0x2000),
        result_size: huge,
    });
    assert_eq!(
        create,
        [
            Some(u64::from(DW_PROCESS_CREATE_ARGS_V1_SIZE)),
            Some(u64::from(DW_PROCESS_CREATE_RESULT_V1_SIZE)),
            None
        ]
    );
    let start = lengths(NativeSyscallRequest::ThreadStart {
        args: DwUserAddress(0x1000),
        args_size: huge,
    });
    assert_eq!(start[0], Some(u64::from(DW_THREAD_START_ARGS_V1_SIZE)));
    let map = lengths(NativeSyscallRequest::AddressRegionMap {
        address_region: DwHandle(1),
        memory_object: DwHandle(2),
        args: DwUserAddress(0x1000),
        args_size: huge,
        out_address: DwUserAddress(0x2000),
    });
    assert_eq!(map[0], Some(u64::from(DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE)));
    let send = lengths(NativeSyscallRequest::ChannelSend {
        channel: DwHandle(1),
        bytes: DwUserAddress(0x1000),
        byte_len: u32::MAX,
        transfers: DwUserAddress(0x2000),
        transfer_count: u32::MAX,
        flags: 0,
    });
    assert_eq!(
        send,
        [
            Some(u64::from(DW_CHANNEL_MAX_PAYLOAD)),
            Some(u64::from(
                DW_CHANNEL_MAX_HANDLES * DW_HANDLE_TRANSFER_V1_SIZE
            )),
            None
        ]
    );
    let receive = lengths(NativeSyscallRequest::ChannelReceive {
        channel: DwHandle(1),
        out_bytes: DwUserAddress(0x1000),
        byte_capacity: u32::MAX,
        out_handles: DwUserAddress(0x2000),
        handle_capacity: u32::MAX,
        out_result: DwUserAddress(0x3000),
    });
    assert_eq!(receive[0], Some(u64::from(DW_CHANNEL_MAX_PAYLOAD)));
    assert_eq!(
        receive[1],
        Some(u64::from(
            DW_CHANNEL_MAX_HANDLES * DW_RECEIVED_HANDLE_INFO_V1_SIZE
        ))
    );
    let wait = lengths(NativeSyscallRequest::WaitMany {
        items: DwUserAddress(0x1000),
        item_count: u32::MAX,
        mode: 0,
        deadline: DwDeadline(0),
        out_result: DwUserAddress(0x2000),
    });
    assert_eq!(
        wait[0],
        Some(u64::from(DW_WAIT_MANY_MAX_ITEMS * DW_WAIT_ITEM_V1_SIZE))
    );
}

// The fault gate's decisions (DW2 §13.13 part c, §13.8's carried item).

const RETURNING_OUTCOMES: [UserPageFaultOutcome; 3] = [
    UserPageFaultOutcome::Served,
    UserPageFaultOutcome::AlreadyPresent,
    UserPageFaultOutcome::Released,
];

const ENDING_OUTCOMES: [UserPageFaultOutcome; 3] = [
    UserPageFaultOutcome::Retry,
    UserPageFaultOutcome::Unserved,
    UserPageFaultOutcome::Exhausted(deepwyrm_abi::DW_STATUS_NO_MEMORY),
];

fn fault_return(
    authorized: Result<(), crate::arch::x86_64::syscall::UserReturnError>,
    reschedule: bool,
) -> FaultReturn {
    FaultReturn {
        authorized,
        reschedule,
    }
}

#[test]
fn fault_gate_action_ends_or_retries_every_outcome_that_does_not_return() {
    assert_eq!(
        fault_gate_action(&FaultPass::retry()),
        FaultGateAction::Retry
    );
    let expected = [
        FaultGateAction::Retry,
        FaultGateAction::EndException,
        FaultGateAction::EndResourceFault,
    ];
    for (outcome, expected) in ENDING_OUTCOMES.into_iter().zip(expected) {
        let pass = FaultPass::new(outcome, || {
            panic!("an outcome that does not return authorised a return")
        });
        assert_eq!(pass.outcome(), outcome);
        assert_eq!(pass.returning(), None, "{outcome:?}");
        assert_eq!(fault_gate_action(&pass), expected, "{outcome:?}");
    }
}

#[test]
fn fault_gate_action_returns_only_an_authorised_return_and_carries_its_reschedule() {
    let refused = crate::arch::x86_64::syscall::UserReturnError::InstructionNotExecutable;
    for outcome in RETURNING_OUTCOMES {
        for reschedule in [false, true] {
            let pass = FaultPass::new(outcome, || fault_return(Ok(()), reschedule));
            assert_eq!(pass.returning(), Some(fault_return(Ok(()), reschedule)));
            assert_eq!(
                fault_gate_action(&pass),
                FaultGateAction::Return { reschedule },
                "{outcome:?}"
            );
        }
        let pass = FaultPass::new(outcome, || fault_return(Err(refused), false));
        assert_eq!(
            fault_gate_action(&pass),
            FaultGateAction::InvalidReturn(refused),
            "{outcome:?}"
        );
    }
}

/// A runtime whose serve is scripted: it returns `outcome` and, as the live
/// runtime does in the serve's hold, authorises the frame and reads the
/// reschedule request only for an outcome that returns, counting each.
struct ScriptedFaultRuntime {
    outcome: UserPageFaultOutcome,
    executable: bool,
    reschedule: bool,
    authorizations: usize,
    reschedule_reads: usize,
}

impl ScriptedFaultRuntime {
    fn new(outcome: UserPageFaultOutcome, executable: bool, reschedule: bool) -> Self {
        Self {
            outcome,
            executable,
            reschedule,
            authorizations: 0,
            reschedule_reads: 0,
        }
    }
}

impl NativeSyscallHandler for ScriptedFaultRuntime {
    fn handle(&mut self, _request: NativeSyscallRequest) -> NativeSyscallResult {
        panic!("unexpected synthetic syscall")
    }
}

impl crate::arch::x86_64::syscall::UserReturnMappingValidation for ScriptedFaultRuntime {
    fn executable_at(&mut self, _instruction_pointer: u64) -> bool {
        self.executable
    }

    fn writable_byte_below(&mut self, _stack_pointer: u64) -> bool {
        true
    }
}

#[allow(
    unsafe_code,
    reason = "the host fixture implements the runtime suspension boundary without producing a live plan"
)]
impl NativeSyscallFrameRuntime for ScriptedFaultRuntime {
    type QuantumExpiry = super::NoQuantumExpiry;

    fn has_reschedule_request(&mut self) -> bool {
        self.reschedule_reads += 1;
        self.reschedule
    }

    fn authorize_timer_return(
        &mut self,
        frame: &mut crate::arch::x86_64::syscall::RawCpl3TimerReturnFrame,
    ) -> Result<(), crate::arch::x86_64::syscall::UserReturnError> {
        self.authorizations += 1;
        frame.validate_and_sanitize(self)
    }

    fn serve_user_page_fault(
        &mut self,
        _cr2: u64,
        _error: u64,
        frame: &mut crate::arch::x86_64::syscall::RawCpl3TimerReturnFrame,
    ) -> FaultPass {
        let outcome = self.outcome;
        FaultPass::new(outcome, || {
            let authorized = self.authorize_timer_return(frame);
            FaultReturn {
                authorized,
                reschedule: authorized.is_ok() && self.has_reschedule_request(),
            }
        })
    }

    fn authorize_return(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
        _current_binding_generation: u64,
    ) -> Result<(), crate::arch::x86_64::syscall::UserReturnError> {
        panic!("unexpected synthetic syscall return")
    }

    fn invalid_return(
        &mut self,
        _error: crate::arch::x86_64::syscall::UserReturnError,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected synthetic invalid return")
    }

    fn user_exception(
        &mut self,
        _record: crate::arch::x86_64::exceptions::UserExceptionRecord,
    ) -> crate::syscall::native::ExceptionTermination {
        panic!("unexpected synthetic user exception")
    }

    fn terminate_current(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("unexpected synthetic termination")
    }

    fn enter_scheduled_fresh_thread(_this: DivergentCarrier<'_, Self>) -> ! {
        panic!("unexpected synthetic fresh-thread entry")
    }

    unsafe fn prepare_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeSuspendPlan<'owner> {
        panic!("unexpected synthetic suspension")
    }

    unsafe fn poll_idle_suspend<'owner>(
        &'owner mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeIdleSuspendPoll<'owner> {
        panic!("unexpected synthetic idle suspension")
    }

    fn resume_suspended(
        &mut self,
        _frame: &mut crate::arch::x86_64::syscall::RawSyscallFrame,
    ) -> NativeResumeOutcome {
        panic!("unexpected synthetic resume")
    }
}

fn fault_frame() -> crate::arch::x86_64::syscall::RawCpl3TimerReturnFrame {
    crate::arch::x86_64::syscall::RawCpl3TimerReturnFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: 0,
        rdi: 0,
        rsi: 0,
        rdx: 0,
        rcx: 0,
        rbx: 0,
        rax: 0,
        rip: 0x4000,
        cs: crate::arch::x86_64::syscall::USER_CODE_SELECTOR,
        rflags: 0x202,
        rsp: 0x8000,
        ss: crate::arch::x86_64::syscall::USER_DATA_SELECTOR,
    }
}

#[test]
fn a_scripted_serve_authorises_and_reads_reschedule_exactly_for_returning_outcomes() {
    for outcome in ENDING_OUTCOMES {
        let mut runtime = ScriptedFaultRuntime::new(outcome, true, true);
        let mut frame = fault_frame();
        let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
        assert_eq!(pass.outcome(), outcome);
        assert_eq!(pass.returning(), None, "{outcome:?}");
        assert_eq!(
            (runtime.authorizations, runtime.reschedule_reads),
            (0, 0),
            "{outcome:?}"
        );
    }
    for outcome in RETURNING_OUTCOMES {
        for reschedule in [false, true] {
            let mut runtime = ScriptedFaultRuntime::new(outcome, true, reschedule);
            let mut frame = fault_frame();
            let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
            assert_eq!(pass.outcome(), outcome);
            assert_eq!(pass.returning(), Some(fault_return(Ok(()), reschedule)));
            assert_eq!((runtime.authorizations, runtime.reschedule_reads), (1, 1));
            assert_eq!(
                fault_gate_action(&pass),
                FaultGateAction::Return { reschedule }
            );
        }
        // A refused return reads no reschedule request and ends the
        // process through the invalid-return path.
        let mut runtime = ScriptedFaultRuntime::new(outcome, false, true);
        let mut frame = fault_frame();
        let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
        let refused = crate::arch::x86_64::syscall::UserReturnError::InstructionNotExecutable;
        assert_eq!(pass.returning(), Some(fault_return(Err(refused), false)));
        assert_eq!((runtime.authorizations, runtime.reschedule_reads), (1, 0));
        assert_eq!(
            fault_gate_action(&pass),
            FaultGateAction::InvalidReturn(refused)
        );
    }
}

#[test]
fn the_default_serve_serves_nothing_and_authorises_no_return() {
    // `FrameRuntime` keeps the trait's default serve and its panicking
    // default `authorize_timer_return`, so an authorisation would panic.
    let mut runtime = FrameRuntime {
        handled: 0,
        executable: true,
        writable_stack: true,
        invalid_return: None,
    };
    let mut frame = fault_frame();
    let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
    assert_eq!(pass.outcome(), UserPageFaultOutcome::Unserved);
    assert_eq!(pass.returning(), None);
    assert_eq!(fault_gate_action(&pass), FaultGateAction::EndException);
}

/// DW2 §16.5: a pool refusal that waits returns to the program, as
/// `Released` does, with its return authorised in the serve's hold; an
/// authorised return always takes the preemption path, whatever the hold
/// read, and a refused one ends through the invalid-return path.
#[test]
fn a_waiting_pass_returns_through_the_preemption_path_only_when_authorised() {
    assert!(UserPageFaultOutcome::Waiting.returns_to_program());
    for reschedule in [false, true] {
        let mut runtime =
            ScriptedFaultRuntime::new(UserPageFaultOutcome::Waiting, true, reschedule);
        let mut frame = fault_frame();
        let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
        assert_eq!(pass.outcome(), UserPageFaultOutcome::Waiting);
        assert_eq!(pass.returning(), Some(fault_return(Ok(()), reschedule)));
        assert_eq!((runtime.authorizations, runtime.reschedule_reads), (1, 1));
        assert_eq!(
            fault_gate_action(&pass),
            FaultGateAction::Return { reschedule: true }
        );
    }
    let refused = crate::arch::x86_64::syscall::UserReturnError::InstructionNotExecutable;
    let mut runtime = ScriptedFaultRuntime::new(UserPageFaultOutcome::Waiting, false, true);
    let mut frame = fault_frame();
    let pass = runtime.serve_user_page_fault(0x5000, 0b110, &mut frame);
    assert_eq!(pass.returning(), Some(fault_return(Err(refused), false)));
    assert_eq!((runtime.authorizations, runtime.reschedule_reads), (1, 0));
    assert_eq!(
        fault_gate_action(&pass),
        FaultGateAction::InvalidReturn(refused)
    );
}
