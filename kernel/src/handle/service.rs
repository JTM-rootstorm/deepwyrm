//! Syscall-independent DW0-D handle and object-info service semantics.
//!
//! DW0-E may adapt these operations to userspace pointers and syscall return
//! conventions, but it must not duplicate their validation or authority rules.

use deepwyrm_abi::{
    DW_MEMORY_OBJECT_INFO_V1_SIZE, DW_OBJECT_INFO_BASIC_V1, DW_OBJECT_INFO_DEVICE_RESOURCE_V1,
    DW_OBJECT_INFO_INTERRUPT_V1, DW_OBJECT_INFO_MEMORY_OBJECT_V1,
    DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1, DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1,
    DW_OBJECT_INFO_TASK_STATE_V1, DW_OBJECT_INFO_V1_SIZE, DW_OBJECT_TYPE_DEVICE_RESOURCE,
    DW_OBJECT_TYPE_INTERRUPT, DW_OBJECT_TYPE_MEMORY_OBJECT, DW_OBJECT_TYPE_PROCESS,
    DW_OBJECT_TYPE_TASK_GROUP, DW_OBJECT_TYPE_THREAD, DW_RIGHT_INSPECT, DW_STATUS_ACCESS_DENIED,
    DW_STATUS_BAD_HANDLE, DW_STATUS_INVALID_ARGUMENT, DW_STATUS_NO_RESOURCES,
    DW_STATUS_NOT_SUPPORTED, DW_STATUS_WRONG_OBJECT_TYPE, DW_TASK_GROUP_MEMORY_INFO_V1_SIZE,
    DwDeviceResourceInfoV1, DwHandle, DwInterruptInfoV1, DwMemoryObjectInfoV1, DwObjectInfoV1,
    DwRights, DwStatus, DwTaskGroupMemoryInfoV1, DwTaskTerminationInfoV1,
};

use crate::device::{DeviceResourceInfoProvider, InterruptInfoProvider};
use crate::memory::object::MemoryObjectAuthority;
use crate::object::{FinalRelease, ObjectId, ObjectRegistry};

use crate::handle::{AcceptedObjectTypes, HandleTable, HandleTableError, ResolvedHandle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ObjectInfoResult {
    Basic(DwObjectInfoV1),
    TaskState(DwTaskTerminationInfoV1),
    MemoryObject(DwMemoryObjectInfoV1),
    DeviceResource(DwDeviceResourceInfoV1),
    Interrupt(DwInterruptInfoV1),
    /// DW2 M5. `root` asks the caller to fill `free_pages` from the frame
    /// allocator, which this service cannot reach (it is P's, not T's).
    TaskGroupMemory {
        info: DwTaskGroupMemoryInfoV1,
        root: bool,
    },
    /// DW2 M9: the group's pressure record, copied under T. The caller
    /// fills the episode's age from the monotonic clock, which this service
    /// does not read.
    TaskGroupPressure(crate::task::pressure::Pressure),
}

pub(crate) fn handle_close<const HANDLES: usize, const OBJECTS: usize>(
    table: &mut HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    handle: DwHandle,
) -> Result<Option<FinalRelease>, DwStatus> {
    table.close(registry, handle).map_err(table_status)
}

pub(crate) fn handle_duplicate<const HANDLES: usize, const OBJECTS: usize>(
    table: &mut HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    source: DwHandle,
    requested_rights: DwRights,
) -> Result<DwHandle, DwStatus> {
    table
        .duplicate(registry, source, requested_rights)
        .map_err(table_status)
}

#[cfg(test)]
pub(crate) fn object_get_info_v1<
    const HANDLES: usize,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
>(
    table: &HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    handle: DwHandle,
    topic: u32,
) -> Result<ObjectInfoResult, DwStatus> {
    object_get_info_v1_impl(
        table,
        registry,
        memory,
        None,
        None,
        handle,
        topic,
        task_info_reserved,
    )
}

pub(crate) fn object_get_info_v1_with_tasks<
    const HANDLES: usize,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
>(
    table: &HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    handle: DwHandle,
    topic: u32,
    credit: &dyn Fn(ObjectId) -> u64,
) -> Result<ObjectInfoResult, DwStatus> {
    object_get_info_v1_impl(
        table,
        registry,
        memory,
        None,
        None,
        handle,
        topic,
        |topic, resolved, registry| task_info(tasks, topic, resolved, registry, credit),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the object-info service keeps each typed authority explicit"
)]
pub(crate) fn object_get_info_v1_with_tasks_and_devices<
    const HANDLES: usize,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
>(
    table: &HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    devices: &dyn DeviceResourceInfoProvider,
    handle: DwHandle,
    topic: u32,
    credit: &dyn Fn(ObjectId) -> u64,
) -> Result<ObjectInfoResult, DwStatus> {
    object_get_info_v1_impl(
        table,
        registry,
        memory,
        Some(devices),
        None,
        handle,
        topic,
        |topic, resolved, registry| task_info(tasks, topic, resolved, registry, credit),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the object-info service keeps each typed authority explicit"
)]
pub(crate) fn object_get_info_v1_with_tasks_and_device_objects<
    const HANDLES: usize,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
>(
    table: &HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    devices: &dyn DeviceResourceInfoProvider,
    interrupts: &dyn InterruptInfoProvider,
    handle: DwHandle,
    topic: u32,
    credit: &dyn Fn(ObjectId) -> u64,
) -> Result<ObjectInfoResult, DwStatus> {
    object_get_info_v1_impl(
        table,
        registry,
        memory,
        Some(devices),
        Some(interrupts),
        handle,
        topic,
        |topic, resolved, registry| task_info(tasks, topic, resolved, registry, credit),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the internal object-info dispatcher keeps authority availability explicit"
)]
fn object_get_info_v1_impl<
    const HANDLES: usize,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    F,
>(
    table: &HandleTable<HANDLES>,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    devices: Option<&dyn DeviceResourceInfoProvider>,
    interrupts: Option<&dyn InterruptInfoProvider>,
    handle: DwHandle,
    topic: u32,
    task_state: F,
) -> Result<ObjectInfoResult, DwStatus>
where
    F: FnOnce(u32, &ResolvedHandle, &ObjectRegistry<OBJECTS>) -> Result<ObjectInfoResult, DwStatus>,
{
    let resolved = table
        .lookup(registry, handle, AcceptedObjectTypes::Any, DW_RIGHT_INSPECT)
        .map_err(table_status)?;

    let result = match topic {
        DW_OBJECT_INFO_BASIC_V1 => Ok(ObjectInfoResult::Basic(basic_info(&resolved))),
        DW_OBJECT_INFO_MEMORY_OBJECT_V1 => memory_info(memory, &resolved),
        DW_OBJECT_INFO_DEVICE_RESOURCE_V1 => device_resource_info(devices, &resolved),
        DW_OBJECT_INFO_INTERRUPT_V1 => interrupt_info(interrupts, &resolved),
        DW_OBJECT_INFO_TASK_STATE_V1
        | DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1
        | DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1 => task_state(topic, &resolved, registry),
        _ => Err(DW_STATUS_NOT_SUPPORTED),
    };

    release_query_pin(registry, resolved);
    result
}

fn interrupt_info(
    interrupts: Option<&dyn InterruptInfoProvider>,
    resolved: &ResolvedHandle,
) -> Result<ObjectInfoResult, DwStatus> {
    if resolved.object_type() != DW_OBJECT_TYPE_INTERRUPT {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    let interrupts = interrupts.ok_or(DW_STATUS_NOT_SUPPORTED)?;
    let info = interrupts
        .object_info_for_resolved(resolved)
        .unwrap_or_else(|error| {
            panic!("live Interrupt handle has no matching payload record: {error:?}")
        });
    Ok(ObjectInfoResult::Interrupt(info))
}

fn device_resource_info(
    devices: Option<&dyn DeviceResourceInfoProvider>,
    resolved: &ResolvedHandle,
) -> Result<ObjectInfoResult, DwStatus> {
    if resolved.object_type() != DW_OBJECT_TYPE_DEVICE_RESOURCE {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    let devices = devices.ok_or(DW_STATUS_NOT_SUPPORTED)?;
    let info = devices
        .object_info_for_resolved(resolved)
        .unwrap_or_else(|error| {
            panic!("live DeviceResource handle has no matching payload record: {error:?}")
        });
    Ok(ObjectInfoResult::DeviceResource(info))
}

fn basic_info(resolved: &ResolvedHandle) -> DwObjectInfoV1 {
    DwObjectInfoV1 {
        size: DW_OBJECT_INFO_V1_SIZE,
        version: 1,
        object_type: resolved.object_type(),
        reserved0: 0,
        rights: resolved.rights(),
        reserved: [0; 4],
    }
}

fn memory_info<const MEMORY_OBJECTS: usize, const LEASES: usize>(
    memory: &MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    resolved: &ResolvedHandle,
) -> Result<ObjectInfoResult, DwStatus> {
    if resolved.object_type() != DW_OBJECT_TYPE_MEMORY_OBJECT {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    let info = memory
        .object_info_for_resolved(resolved)
        .unwrap_or_else(|error| {
            panic!("live MemoryObject handle has no matching payload record: {error:?}")
        });
    Ok(ObjectInfoResult::MemoryObject(DwMemoryObjectInfoV1 {
        size: DW_MEMORY_OBJECT_INFO_V1_SIZE,
        version: 1,
        byte_size: info.logical_byte_len(),
        flags: if info.kind() == crate::memory::object::MemoryObjectKind::OnDemand {
            deepwyrm_abi::DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND
        } else {
            deepwyrm_abi::DwMemoryObjectCreateFlags(0)
        },
        reserved0: 0,
        reserved: 0,
    }))
}

fn task_state_info<
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    resolved: &ResolvedHandle,
) -> Result<ObjectInfoResult, DwStatus> {
    let info = if resolved.object_type() == DW_OBJECT_TYPE_PROCESS {
        tasks
            .process_info(crate::task::ProcessKey::from_object_id(
                resolved.object_id(),
            ))
            .unwrap_or_else(|error| panic!("live Process handle lost E2 task payload: {error:?}"))
    } else if resolved.object_type() == DW_OBJECT_TYPE_THREAD {
        tasks
            .thread_info(crate::task::ThreadKey::from_object_id(resolved.object_id()))
            .unwrap_or_else(|error| panic!("live Thread handle lost E2 task payload: {error:?}"))
    } else {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    };
    Ok(ObjectInfoResult::TaskState(info))
}

fn task_info<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    topic: u32,
    resolved: &ResolvedHandle,
    registry: &ObjectRegistry<OBJECTS>,
    credit: &dyn Fn(ObjectId) -> u64,
) -> Result<ObjectInfoResult, DwStatus> {
    match topic {
        DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1 => {
            task_group_memory_info(tasks, resolved, registry, credit)
        }
        DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1 => task_group_pressure_info(tasks, resolved),
        _ => task_state_info(tasks, resolved),
    }
}

/// DW2 M9's pressure record (§16.6): the group's pool refusals.
fn task_group_pressure_info<
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    resolved: &ResolvedHandle,
) -> Result<ObjectInfoResult, DwStatus> {
    if resolved.object_type() != DW_OBJECT_TYPE_TASK_GROUP {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    let pressure = tasks
        .group_pressure(resolved.object_id())
        .unwrap_or_else(|error| panic!("live TaskGroup handle lost its task payload: {error:?}"));
    Ok(ObjectInfoResult::TaskGroupPressure(pressure))
}

/// DW2 M5's budget record: the group's MEMORY_PAGES limit and usage as
/// admission counts them, and the least headroom at and above it.
fn task_group_memory_info<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &crate::task::TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    resolved: &ResolvedHandle,
    registry: &ObjectRegistry<OBJECTS>,
    credit: &dyn Fn(ObjectId) -> u64,
) -> Result<ObjectInfoResult, DwStatus> {
    if resolved.object_type() != DW_OBJECT_TYPE_TASK_GROUP {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    // Usage as it would stand with every fault window closed (DW2 §13.16
    // part e3): `credit` is the window credit each group's kept usage
    // counts. Admission and the owed rule keep the kept figure.
    let budget = tasks
        .group_memory_budget(resolved.object_id(), |group| {
            crate::memory::address_region::usage_without_credit(
                registry.charged_pages(group),
                credit(group),
            )
        })
        .unwrap_or_else(|error| panic!("live TaskGroup handle lost its task payload: {error:?}"));
    Ok(ObjectInfoResult::TaskGroupMemory {
        info: DwTaskGroupMemoryInfoV1 {
            size: DW_TASK_GROUP_MEMORY_INFO_V1_SIZE,
            version: 1,
            limit: budget.limit,
            reserved0: 0,
            usage: budget.usage,
            headroom: budget.headroom,
            free_pages: 0,
            reserved: 0,
        },
        root: budget.root,
    })
}

#[cfg(test)]
fn task_info_reserved<const OBJECTS: usize>(
    topic: u32,
    resolved: &ResolvedHandle,
    _registry: &ObjectRegistry<OBJECTS>,
) -> Result<ObjectInfoResult, DwStatus> {
    let accepted = if topic == DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1
        || topic == DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1
    {
        resolved.object_type() == DW_OBJECT_TYPE_TASK_GROUP
    } else {
        matches!(
            resolved.object_type(),
            DW_OBJECT_TYPE_PROCESS | DW_OBJECT_TYPE_THREAD
        )
    };
    if !accepted {
        return Err(DW_STATUS_WRONG_OBJECT_TYPE);
    }
    Err(DW_STATUS_NOT_SUPPORTED)
}

fn release_query_pin<const OBJECTS: usize>(
    registry: &mut ObjectRegistry<OBJECTS>,
    resolved: ResolvedHandle,
) {
    match registry.release_internal(resolved.into_internal()) {
        Ok(None) => {}
        Ok(Some(_)) => panic!(
            "object-info lookup pin became final while its source handle remained table-owned"
        ),
        Err(error) => panic!(
            "object-info lookup pin violated generic object lifetime invariants: {:?}",
            error.error()
        ),
    }
}

fn table_status(error: HandleTableError) -> DwStatus {
    match error {
        HandleTableError::InvalidHandle => DW_STATUS_BAD_HANDLE,
        HandleTableError::InvalidRights => DW_STATUS_INVALID_ARGUMENT,
        HandleTableError::WrongObjectType => DW_STATUS_WRONG_OBJECT_TYPE,
        HandleTableError::AccessDenied => DW_STATUS_ACCESS_DENIED,
        HandleTableError::Capacity | HandleTableError::ReferenceCapacity => DW_STATUS_NO_RESOURCES,
    }
}

#[cfg(test)]
#[path = "service/tests.rs"]
mod tests;
