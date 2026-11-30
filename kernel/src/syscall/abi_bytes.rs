use deepwyrm_abi::{
    DW_ABI_FINGERPRINT, DW_ABI_INFO_V1_SIZE, DW_ABI_VERSION, DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE,
    DW_BASE_PAGE_SIZE, DW_CHANNEL_MAX_HANDLES, DW_CHANNEL_MAX_PAYLOAD,
    DW_CHANNEL_RECEIVE_RESULT_V1_SIZE, DW_DEVICE_RESOURCE_INFO_V1_SIZE, DW_HANDLE_TRANSFER_V1_SIZE,
    DW_INTERRUPT_INFO_V1_SIZE, DW_KERNEL_LIMITS_V1_SIZE, DW_MEMORY_OBJECT_INFO_V1_SIZE,
    DW_OBJECT_INFO_V1_SIZE, DW_PROCESS_CREATE_ARGS_V1_SIZE, DW_PROCESS_CREATE_RESULT_V1_SIZE,
    DW_RECEIVED_HANDLE_INFO_V1_SIZE, DW_TASK_GROUP_MEMORY_INFO_V1_SIZE,
    DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE, DW_TASK_TERMINATION_INFO_V1_SIZE,
    DW_THREAD_START_ARGS_V1_SIZE, DW_WAIT_ITEM_V1_SIZE, DW_WAIT_RESULT_V1_SIZE, DwAbiInfoV1,
    DwAddressRegionMapArgsV1, DwChannelReceiveResultV1, DwDeviceResourceInfoV1, DwHandle,
    DwHandleTransferOperation, DwHandleTransferV1, DwInterruptInfoV1, DwKernelLimitsV1,
    DwMemoryObjectInfoV1, DwObjectInfoV1, DwProcessCreateArgsV1, DwProcessCreateResultV1,
    DwReceivedHandleInfoV1, DwRights, DwSignals, DwTaskGroupMemoryInfoV1, DwTaskTerminationInfoV1,
    DwThreadStartArgsV1, DwWaitItemV1, DwWaitResultV1,
};

use crate::service::ObjectInfoResult;

pub(crate) const MAX_OBJECT_INFO_BYTES: usize = DW_TASK_TERMINATION_INFO_V1_SIZE as usize;
pub(crate) const THREAD_START_BYTES: usize = DW_THREAD_START_ARGS_V1_SIZE as usize;
pub(crate) const ADDRESS_REGION_MAP_BYTES: usize = DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE as usize;
pub(crate) const PROCESS_CREATE_ARGS_BYTES: usize = DW_PROCESS_CREATE_ARGS_V1_SIZE as usize;
pub(crate) const HANDLE_TRANSFER_BYTES: usize = DW_HANDLE_TRANSFER_V1_SIZE as usize;
pub(crate) const WAIT_ITEM_BYTES: usize = DW_WAIT_ITEM_V1_SIZE as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EncodedObjectInfo {
    bytes: [u8; MAX_OBJECT_INFO_BYTES],
    len: usize,
    /// The root TaskGroup's memory record, whose `free_pages` the caller
    /// fills from the frame allocator under P (DW2 M5).
    wants_free_pages: bool,
    /// A TaskGroup's pressure record, whose `waiting_ns` the caller fills
    /// from the monotonic clock (DW2 M9).
    pressure: Option<crate::task::pressure::Pressure>,
}

/// Byte offset of `DwTaskGroupMemoryInfoV1::free_pages`.
const TASK_GROUP_MEMORY_FREE_PAGES_OFFSET: usize = 32;

const _: () = assert!(DW_TASK_GROUP_MEMORY_INFO_V1_SIZE as usize <= MAX_OBJECT_INFO_BYTES);

/// Byte offset of `DwTaskGroupPressureInfoV1::waiting_ns`.
const TASK_GROUP_PRESSURE_WAITING_OFFSET: usize = 16;

const _: () = assert!(DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE as usize <= MAX_OBJECT_INFO_BYTES);

impl EncodedObjectInfo {
    pub(crate) const fn bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Whether this is the root TaskGroup's memory record, which needs the
    /// free frame count.
    pub(crate) const fn wants_free_pages(&self) -> bool {
        self.wants_free_pages
    }

    /// Fills the root TaskGroup's `free_pages`. Does nothing for any other
    /// record, so a non-root group never reports system-wide free frames.
    pub(crate) fn fill_free_pages(&mut self, pages: u64) {
        if self.wants_free_pages {
            put_u64(&mut self.bytes, TASK_GROUP_MEMORY_FREE_PAGES_OFFSET, pages);
        }
    }

    /// Fills a TaskGroup pressure record's `waiting_ns`: the age at `now`
    /// of the episode open when the record was copied. Does nothing for any
    /// other record.
    pub(crate) fn fill_waiting_ns(&mut self, now: u64) {
        if let Some(pressure) = self.pressure {
            put_u64(
                &mut self.bytes,
                TASK_GROUP_PRESSURE_WAITING_OFFSET,
                pressure.waiting_ns(now),
            );
        }
    }
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn encode_abi_info(feature_bits: u64) -> [u8; DW_ABI_INFO_V1_SIZE as usize] {
    let info = DwAbiInfoV1 {
        size: DW_ABI_INFO_V1_SIZE,
        version: 1,
        abi_version: DW_ABI_VERSION,
        page_size: DW_BASE_PAGE_SIZE,
        feature_bits,
        max_channel_payload: DW_CHANNEL_MAX_PAYLOAD,
        max_channel_handles: DW_CHANNEL_MAX_HANDLES,
        abi_fingerprint: DW_ABI_FINGERPRINT,
    };
    let mut bytes = [0; DW_ABI_INFO_V1_SIZE as usize];
    put_u32(&mut bytes, 0, info.size);
    put_u32(&mut bytes, 4, info.version);
    put_u32(&mut bytes, 8, info.abi_version);
    put_u32(&mut bytes, 12, info.page_size);
    put_u64(&mut bytes, 16, info.feature_bits);
    put_u32(&mut bytes, 24, info.max_channel_payload);
    put_u32(&mut bytes, 28, info.max_channel_handles);
    bytes[32..64].copy_from_slice(&info.abi_fingerprint);
    bytes
}

/// The running kernel's pool capacities (`kernel_get_limits`).
pub(crate) fn encode_kernel_limits(
    limits: &DwKernelLimitsV1,
) -> [u8; DW_KERNEL_LIMITS_V1_SIZE as usize] {
    let DwKernelLimitsV1 {
        size,
        version,
        handles_per_process,
        processes,
        threads,
        task_groups,
        registry_objects,
        memory_objects,
        mapping_leases,
        region_slots,
        channel_pairs,
        channel_depth,
        wait_registrations,
        timers,
        events,
        reserved0,
        reserved,
    } = *limits;
    let mut bytes = [0; DW_KERNEL_LIMITS_V1_SIZE as usize];
    let words = [
        size,
        version,
        handles_per_process,
        processes,
        threads,
        task_groups,
        registry_objects,
        memory_objects,
        mapping_leases,
        region_slots,
        channel_pairs,
        channel_depth,
        wait_registrations,
        timers,
        events,
        reserved0,
    ];
    for (index, word) in words.into_iter().enumerate() {
        put_u32(&mut bytes, index * 4, word);
    }
    for (index, word) in reserved.into_iter().enumerate() {
        put_u64(&mut bytes, 64 + index * 8, word);
    }
    bytes
}

pub(crate) fn encode_handle(handle: DwHandle) -> [u8; 8] {
    handle.0.to_le_bytes()
}

pub(crate) fn encode_u64(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

pub(crate) fn encode_u32(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

pub(crate) fn encode_object_info(result: ObjectInfoResult) -> EncodedObjectInfo {
    let mut bytes = [0; MAX_OBJECT_INFO_BYTES];
    let mut wants_free_pages = false;
    let mut pressure = None;
    let len = match result {
        ObjectInfoResult::Basic(info) => {
            encode_basic_info(&mut bytes, info);
            DW_OBJECT_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::TaskState(info) => {
            encode_task_info(&mut bytes, info);
            DW_TASK_TERMINATION_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::MemoryObject(info) => {
            encode_memory_info(&mut bytes, info);
            DW_MEMORY_OBJECT_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::DeviceResource(info) => {
            encode_device_resource_info(&mut bytes, info);
            DW_DEVICE_RESOURCE_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::Interrupt(info) => {
            encode_interrupt_info(&mut bytes, info);
            DW_INTERRUPT_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::TaskGroupMemory { info, root } => {
            encode_task_group_memory_info(&mut bytes, info);
            wants_free_pages = root;
            DW_TASK_GROUP_MEMORY_INFO_V1_SIZE as usize
        }
        ObjectInfoResult::TaskGroupPressure(record) => {
            encode_task_group_pressure_info(&mut bytes, record);
            pressure = Some(record);
            DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE as usize
        }
    };
    EncodedObjectInfo {
        bytes,
        len,
        wants_free_pages,
        pressure,
    }
}

/// `DwTaskGroupPressureInfoV1`, little-endian, with `waiting_ns` zero until
/// [`EncodedObjectInfo::fill_waiting_ns`].
fn encode_task_group_pressure_info(
    bytes: &mut [u8; MAX_OBJECT_INFO_BYTES],
    record: crate::task::pressure::Pressure,
) {
    put_u32(bytes, 0, DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE);
    put_u32(bytes, 4, 1);
    put_u64(bytes, 8, record.refusals());
    put_u64(bytes, TASK_GROUP_PRESSURE_WAITING_OFFSET, 0);
    put_u64(bytes, 24, record.expired());
    put_u64(bytes, 32, 0);
}

fn encode_task_group_memory_info(
    bytes: &mut [u8; MAX_OBJECT_INFO_BYTES],
    info: DwTaskGroupMemoryInfoV1,
) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u32(bytes, 8, info.limit);
    put_u32(bytes, 12, info.reserved0);
    put_u64(bytes, 16, info.usage);
    put_u64(bytes, 24, info.headroom);
    put_u64(bytes, TASK_GROUP_MEMORY_FREE_PAGES_OFFSET, info.free_pages);
    put_u64(bytes, 40, info.reserved);
}

fn encode_basic_info(bytes: &mut [u8; MAX_OBJECT_INFO_BYTES], info: DwObjectInfoV1) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u32(bytes, 8, info.object_type.0);
    put_u32(bytes, 12, info.reserved0);
    put_u64(bytes, 16, info.rights.0);
    for (index, value) in info.reserved.into_iter().enumerate() {
        put_u64(bytes, 24 + index * 8, value);
    }
}

fn encode_task_info(bytes: &mut [u8; MAX_OBJECT_INFO_BYTES], info: DwTaskTerminationInfoV1) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u32(bytes, 8, info.state.0);
    put_u32(bytes, 12, info.reason.0);
    put_u32(bytes, 16, info.application_code);
    put_u32(bytes, 20, info.exception_type.0);
    put_u32(bytes, 24, info.detail);
    put_u32(bytes, 28, info.reserved0);
    put_u64(bytes, 32, info.fault_address);
    for (index, value) in info.reserved.into_iter().enumerate() {
        put_u64(bytes, 40 + index * 8, value);
    }
}

fn encode_memory_info(bytes: &mut [u8; MAX_OBJECT_INFO_BYTES], info: DwMemoryObjectInfoV1) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u64(bytes, 8, info.byte_size);
    put_u32(bytes, 16, info.flags.0);
    put_u32(bytes, 20, info.reserved0);
    put_u64(bytes, 24, info.reserved);
}

fn encode_device_resource_info(
    bytes: &mut [u8; MAX_OBJECT_INFO_BYTES],
    info: DwDeviceResourceInfoV1,
) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u32(bytes, 8, info.kind.0);
    put_u32(bytes, 12, info.flags);
    put_u64(bytes, 16, info.resource_id);
    put_u64(bytes, 24, info.lease_generation);
    bytes[32..34].copy_from_slice(&info.pio_base.to_le_bytes());
    bytes[34..36].copy_from_slice(&info.pio_length.to_le_bytes());
    put_u32(bytes, 36, info.interrupt_source);
    put_u64(bytes, 40, info.reserved);
}

fn encode_interrupt_info(bytes: &mut [u8; MAX_OBJECT_INFO_BYTES], info: DwInterruptInfoV1) {
    put_u32(bytes, 0, info.size);
    put_u32(bytes, 4, info.version);
    put_u32(bytes, 8, info.source);
    put_u32(bytes, 12, info.state.0);
    put_u64(bytes, 16, info.object_generation);
    put_u64(bytes, 24, info.binding_generation);
    put_u64(bytes, 32, info.parent_resource_id);
    put_u64(bytes, 40, info.parent_lease_generation);
    put_u32(bytes, 48, info.flags.0);
    put_u32(bytes, 52, info.reserved0);
    put_u64(bytes, 56, info.reserved);
}

fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("fixed u32 field"),
    )
}

fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("fixed u64 field"),
    )
}

pub(crate) fn decode_process_create_args(
    bytes: &[u8; PROCESS_CREATE_ARGS_BYTES],
) -> DwProcessCreateArgsV1 {
    DwProcessCreateArgsV1 {
        size: get_u32(bytes, 0),
        version: get_u32(bytes, 4),
        task_group: DwHandle(get_u64(bytes, 8)),
        bootstrap_channel: DwHandle(get_u64(bytes, 16)),
        process_rights: DwRights(get_u64(bytes, 24)),
        root_region_rights: DwRights(get_u64(bytes, 32)),
        child_bootstrap_rights: DwRights(get_u64(bytes, 40)),
        flags: get_u64(bytes, 48),
        reserved: [
            get_u64(bytes, 56),
            get_u64(bytes, 64),
            get_u64(bytes, 72),
            get_u64(bytes, 80),
        ],
    }
}

pub(crate) fn encode_process_create_result(
    result: DwProcessCreateResultV1,
) -> [u8; DW_PROCESS_CREATE_RESULT_V1_SIZE as usize] {
    let mut bytes = [0; DW_PROCESS_CREATE_RESULT_V1_SIZE as usize];
    put_u32(&mut bytes, 0, result.size);
    put_u32(&mut bytes, 4, result.version);
    put_u64(&mut bytes, 8, result.process.0);
    put_u64(&mut bytes, 16, result.root_address_region.0);
    put_u64(&mut bytes, 24, result.child_bootstrap_handle.0);
    for (index, value) in result.reserved.into_iter().enumerate() {
        put_u64(&mut bytes, 32 + index * 8, value);
    }
    bytes
}

pub(crate) fn decode_handle_transfer(bytes: &[u8; HANDLE_TRANSFER_BYTES]) -> DwHandleTransferV1 {
    DwHandleTransferV1 {
        handle: DwHandle(get_u64(bytes, 0)),
        requested_rights: DwRights(get_u64(bytes, 8)),
        operation: DwHandleTransferOperation(get_u32(bytes, 16)),
        reserved0: get_u32(bytes, 20),
        reserved: [get_u64(bytes, 24), get_u64(bytes, 32)],
    }
}

pub(crate) fn encode_received_handle_info(
    info: DwReceivedHandleInfoV1,
) -> [u8; DW_RECEIVED_HANDLE_INFO_V1_SIZE as usize] {
    let mut bytes = [0; DW_RECEIVED_HANDLE_INFO_V1_SIZE as usize];
    put_u64(&mut bytes, 0, info.handle.0);
    put_u64(&mut bytes, 8, info.rights.0);
    put_u32(&mut bytes, 16, info.object_type.0);
    put_u32(&mut bytes, 20, info.reserved0);
    for (index, value) in info.reserved.into_iter().enumerate() {
        put_u64(&mut bytes, 24 + index * 8, value);
    }
    bytes
}

pub(crate) fn encode_channel_receive_result(
    result: DwChannelReceiveResultV1,
) -> [u8; DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize] {
    let mut bytes = [0; DW_CHANNEL_RECEIVE_RESULT_V1_SIZE as usize];
    put_u32(&mut bytes, 0, result.size);
    put_u32(&mut bytes, 4, result.version);
    put_u32(&mut bytes, 8, result.actual_bytes);
    put_u32(&mut bytes, 12, result.actual_handles);
    put_u32(&mut bytes, 16, result.required_bytes);
    put_u32(&mut bytes, 20, result.required_handles);
    for (index, value) in result.reserved.into_iter().enumerate() {
        put_u64(&mut bytes, 24 + index * 8, value);
    }
    bytes
}

pub(crate) fn decode_wait_item(bytes: &[u8; WAIT_ITEM_BYTES]) -> DwWaitItemV1 {
    DwWaitItemV1 {
        handle: DwHandle(get_u64(bytes, 0)),
        signals: DwSignals(get_u64(bytes, 8)),
    }
}

pub(crate) fn encode_wait_result(result: DwWaitResultV1) -> [u8; DW_WAIT_RESULT_V1_SIZE as usize] {
    let mut bytes = [0; DW_WAIT_RESULT_V1_SIZE as usize];
    put_u32(&mut bytes, 0, result.size);
    put_u32(&mut bytes, 4, result.version);
    put_u32(&mut bytes, 8, result.index);
    put_u32(&mut bytes, 12, result.reserved0);
    put_u64(&mut bytes, 16, result.observed.0);
    for (index, value) in result.reserved.into_iter().enumerate() {
        put_u64(&mut bytes, 24 + index * 8, value);
    }
    bytes
}

pub(crate) fn decode_thread_start(bytes: &[u8; THREAD_START_BYTES]) -> DwThreadStartArgsV1 {
    DwThreadStartArgsV1 {
        size: get_u32(bytes, 0),
        version: get_u32(bytes, 4),
        thread: DwHandle(get_u64(bytes, 8)),
        entry: deepwyrm_abi::DwUserAddress(get_u64(bytes, 16)),
        stack_pointer: deepwyrm_abi::DwUserAddress(get_u64(bytes, 24)),
        startup_argument0: get_u64(bytes, 32),
        startup_argument1: get_u64(bytes, 40),
        flags: get_u64(bytes, 48),
        execution_mode: deepwyrm_abi::DwExecutionMode(get_u32(bytes, 56)),
        reserved0: get_u32(bytes, 60),
        reserved: [get_u64(bytes, 64), get_u64(bytes, 72)],
    }
}

pub(crate) fn decode_address_region_map(
    bytes: &[u8; ADDRESS_REGION_MAP_BYTES],
) -> DwAddressRegionMapArgsV1 {
    DwAddressRegionMapArgsV1 {
        size: get_u32(bytes, 0),
        version: get_u32(bytes, 4),
        memory_object_offset: deepwyrm_abi::DwOffset(get_u64(bytes, 8)),
        byte_len: deepwyrm_abi::DwSize(get_u64(bytes, 16)),
        requested_address: deepwyrm_abi::DwUserAddress(get_u64(bytes, 24)),
        protections: deepwyrm_abi::DwMemoryProtection(get_u32(bytes, 32)),
        flags: deepwyrm_abi::DwAddressRegionMapFlags(get_u32(bytes, 36)),
        reserved: [
            get_u64(bytes, 40),
            get_u64(bytes, 48),
            get_u64(bytes, 56),
            get_u64(bytes, 64),
        ],
    }
}

#[cfg(test)]
mod tests;
