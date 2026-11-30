//! DW2 §16.2 decision 10: the heuristic overcommit check. An on-demand
//! create of more pages than the machine's usable frames is refused with
//! `NO_MEMORY` before any admission; one of exactly that many is admitted.

use super::*;
use deepwyrm_abi::{
    DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND, DW_RIGHT_MAP, DW_RIGHT_READ, DW_RIGHT_WRITE,
    DW_TASK_GROUP_LIMIT_MEMORY_PAGES,
};

type Roles = crate::memory::frame_roles::FrameRoleManager<16, 16>;

struct Fixture {
    registry: ObjectRegistry<32>,
    tasks: Tasks,
    jobs: TaskGroupKey,
    process: ProcessKey,
    roles: Roles,
    memory: MemoryObjectAuthority<4, 4>,
    cleanup: CleanupQueue<32>,
}

impl Fixture {
    fn new() -> Self {
        let (registry, mut tasks, _root, jobs, process, _) = limited_fixture();
        // A limit the root page always fits, so only the size can refuse.
        tasks
            .lower_group_limit(jobs, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 64)
            .unwrap();
        let mut roles =
            crate::memory::frame_roles::synthetic_frame_role_manager::<16, 16>(0x40_000, 16);
        roles.set_index_memory(std::boxed::Box::leak(
            std::boxed::Box::<OnDemandIndexModel>::default(),
        ));
        Self {
            registry,
            tasks,
            jobs,
            process,
            roles,
            memory: MemoryObjectAuthority::new(),
            cleanup: CleanupQueue::new(),
        }
    }

    /// Creates an on-demand object of `pages` pages through the live
    /// create's access, told the machine has `usable` frames: the status,
    /// the handle written, and whether the early backing came back unused
    /// (it is abandoned here, as the live caller does).
    fn create(&mut self, pages: u64, usable: u64) -> (DwStatus, Option<DwHandle>, bool) {
        let out = DwUserAddress(BASE + 0x100);
        let range = output_range(out, 8, 8).unwrap();
        let early = self
            .roles
            .allocate_on_demand_backing(pages)
            .map_err(|_| deepwyrm_abi::DW_STATUS_NO_MEMORY);
        let mut access = DeferredMemoryObjectAccess::new(
            crate::memory::usercopy::DeferredUserOutput::new(Some(range)),
            pages,
            Some(early),
            usable,
        );
        let status = memory_object_create_owned(
            &mut access,
            &mut self.registry,
            &mut self.memory,
            &mut self.tasks,
            self.process,
            pages * 4096,
            DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND.0,
            DwRights(DW_RIGHT_READ.0 | DW_RIGHT_WRITE.0 | DW_RIGHT_MAP.0),
            out,
            &mut self.cleanup,
        );
        let (output, unused) = access.into_parts();
        let handle = output
            .written()
            .map(|bytes| DwHandle(u64::from_le_bytes(bytes.try_into().unwrap())));
        let returned = unused.is_some();
        if let Some(unused) = unused {
            self.roles.cancel_object_backing(unused).unwrap();
        }
        (status, handle, returned)
    }

    fn jobs_usage(&self) -> usize {
        self.registry.charged_pages(self.jobs.object_id())
    }

    /// Closes `handle` and runs its finalization to the end.
    fn close(&mut self, handle: DwHandle) {
        assert_eq!(
            handle_close(
                &mut self.registry,
                &mut self.tasks,
                self.process,
                handle,
                &mut self.cleanup,
            ),
            DW_STATUS_SUCCESS
        );
        while let Some(release) = self.cleanup.pop() {
            let finalization = self.memory.take_finalization(release).unwrap();
            assert!(
                crate::memory::object::complete_memory_finalization(
                    &mut self.registry,
                    &mut self.roles,
                    finalization
                )
                .is_none()
            );
        }
    }
}

#[test]
fn an_on_demand_create_larger_than_the_usable_frames_is_refused_at_the_boundary() {
    let mut fixture = Fixture::new();
    let handles = fixture.tasks.process_handle_count(fixture.process).unwrap();
    // One page more than the machine has: refused, nothing published or
    // charged, and the early backing comes back for the caller to abandon.
    assert_eq!(
        fixture.create(4_097, 4_096),
        (deepwyrm_abi::DW_STATUS_NO_MEMORY, None, true)
    );
    assert_eq!(
        fixture.tasks.process_handle_count(fixture.process).unwrap(),
        handles
    );
    assert_eq!(fixture.jobs_usage(), 0);
    // Exactly the machine's frames: admitted, charged its one root page.
    let (status, handle, returned) = fixture.create(4_096, 4_096);
    assert_eq!((status, returned), (DW_STATUS_SUCCESS, false));
    assert_eq!(
        fixture.tasks.process_handle_count(fixture.process).unwrap(),
        handles + 1
    );
    assert_eq!(fixture.jobs_usage(), 1);
    fixture.close(handle.unwrap());
    assert_eq!(fixture.jobs_usage(), 0);
}
