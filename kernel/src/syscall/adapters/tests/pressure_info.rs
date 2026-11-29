//! DW2 §16.6: `DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1`, the TaskGroup topic a
//! policy service reads to learn of pool refusals.

use super::*;
use crate::task::pressure::{GRACE_NS, QUIET_NS};
use deepwyrm_abi::{
    DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1, DW_STATUS_WRONG_OBJECT_TYPE,
    DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE,
};

const MS: u64 = 1_000_000;

/// The record's four figures, after checking its size, version and
/// reserved word: refusals, waiting_ns, expired.
fn read(encoded: &crate::syscall::abi_bytes::EncodedObjectInfo) -> (u64, u64, u64) {
    let bytes = encoded.bytes();
    assert_eq!(bytes.len(), DW_TASK_GROUP_PRESSURE_INFO_V1_SIZE as usize);
    assert_eq!(bytes.len(), 40);
    let u32_at = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let u64_at = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    assert_eq!((u32_at(0), u32_at(4)), (40, 1));
    assert_eq!(u64_at(32), 0);
    (u64_at(8), u64_at(16), u64_at(24))
}

#[test]
fn the_pressure_topic_reports_a_group_s_refusals_and_its_open_episode() {
    let memory = MemoryObjectAuthority::<1, 1>::new();
    let mut registry = ObjectRegistry::<32>::new();
    let mut tasks = TaskAuthority::<3, 1, 1, 8>::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (jobs, jobs_ref) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let jobs_owner = registry.retain_internal_from_handle(&jobs_ref).unwrap();
    let (process, process_ref) = tasks.create_process(&mut registry, &jobs_owner).unwrap();
    let rights = DwRights(DW_RIGHT_INSPECT.0);
    let table = tasks.process_handles_mut(process).unwrap();
    let jobs_handle = table.install(jobs_ref, rights).unwrap();
    let process_handle = table.install(process_ref, rights).unwrap();
    assert_eq!(
        object_info_required_size(DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1),
        Some(40)
    );

    let query = |registry: &mut ObjectRegistry<32>, tasks: &Tasks3, handle| {
        object_info_query(
            registry,
            &memory,
            tasks,
            None,
            None,
            process,
            handle,
            DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1,
            &|_| 0,
        )
    };

    // Nothing refused: all zero, whatever the clock says.
    let mut info = query(&mut registry, &tasks, jobs_handle).unwrap();
    assert!(!info.wants_free_pages());
    info.fill_waiting_ns(9_000 * MS);
    assert_eq!(read(&info), (0, 0, 0));

    // Two refusals 100 ms apart, the second past nothing: an open episode.
    let start = 1_000 * MS;
    let jobs_id = jobs.object_id();
    tasks.refuse_pressure(jobs_id, start).unwrap();
    tasks.refuse_pressure(jobs_id, start + 100 * MS).unwrap();
    let encoded = query(&mut registry, &tasks, jobs_handle).unwrap();
    // Before the caller fills it, the age is zero.
    assert_eq!(read(&encoded), (2, 0, 0));
    let mut filled = encoded;
    filled.fill_waiting_ns(start + 150 * MS);
    assert_eq!(read(&filled), (2, 150 * MS, 0));
    // Read after a quiet gap, the episode is over.
    let mut quiet = encoded;
    quiet.fill_waiting_ns(start + 100 * MS + QUIET_NS + 1);
    assert_eq!(read(&quiet), (2, 0, 0));

    // Refusals kept coming to the grace: the last one expired.
    let mut now = start + 100 * MS;
    while now + 200 * MS < start + GRACE_NS {
        now += 200 * MS;
        tasks.refuse_pressure(jobs_id, now).unwrap();
    }
    tasks.refuse_pressure(jobs_id, start + GRACE_NS).unwrap();
    let mut info = query(&mut registry, &tasks, jobs_handle).unwrap();
    info.fill_waiting_ns(start + GRACE_NS);
    let (refusals, waiting, expired) = read(&info);
    assert_eq!((waiting, expired), (GRACE_NS, 1));
    assert!(refusals > 2);

    // Any other object type is refused.
    assert_eq!(
        query(&mut registry, &tasks, process_handle).unwrap_err(),
        DW_STATUS_WRONG_OBJECT_TYPE
    );
    let mut cleanup = CleanupQueue::<32>::new();
    for handle in [process_handle, jobs_handle] {
        assert_eq!(
            handle_close(&mut registry, &mut tasks, process, handle, &mut cleanup),
            DW_STATUS_SUCCESS
        );
    }
    drop((root_owner, jobs_owner));
}

type Tasks3 = TaskAuthority<3, 1, 1, 8>;
