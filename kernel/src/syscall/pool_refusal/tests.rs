//! DW2 §16.4: a first touch's refusal classified through the registry's
//! kept usage, as the fault gate asks it.

extern crate std;

use super::*;
use crate::task::TaskGroupKey;
use crate::task::pressure::{GRACE_NS, QUIET_NS};
use deepwyrm_abi::DW_TASK_GROUP_LIMIT_MEMORY_PAGES;

type Tasks = TaskAuthority<8, 4, 8, 4>;
type Registry = ObjectRegistry<32>;

const MS: u64 = 1_000_000;

/// The check boot's shape in small: an unlimited root, a jobs pool limited
/// to `pool` pages, and two jobs in it, each limited to `job` pages, with a
/// process in each. Each process is its own charge (its page tables), so
/// its slot weight is what its job and the pool are charged.
struct Fixture {
    registry: Registry,
    tasks: Tasks,
    root: ObjectId,
    pool: ObjectId,
    job: ObjectId,
    other_job: ObjectId,
    process: ProcessKey,
    other: ProcessKey,
}

fn fixture(pool: u32, job: u32) -> Fixture {
    let mut registry = Registry::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (pool_key, pool_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let pool_owner = registry.retain_internal_from_handle(&pool_handle).unwrap();
    let job_in_pool = |registry: &mut Registry, tasks: &mut Tasks| -> (TaskGroupKey, ProcessKey) {
        let (group, handle) = tasks.create_child_group(registry, &pool_owner).unwrap();
        let owner = registry.retain_internal_from_handle(&handle).unwrap();
        let (process, _) = tasks.create_process(registry, &owner).unwrap();
        (group, process)
    };
    let (job_key, process) = job_in_pool(&mut registry, &mut tasks);
    let (other_key, other) = job_in_pool(&mut registry, &mut tasks);
    for (group, limit) in [(pool_key, pool), (job_key, job), (other_key, job)] {
        tasks
            .lower_group_limit(group, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, limit)
            .unwrap();
    }
    for process in [process, other] {
        let tag = tasks.charge_tag(process).unwrap();
        registry.set_charge_tag(process.object_id(), tag).unwrap();
    }
    Fixture {
        registry,
        tasks,
        root: root.object_id(),
        pool: pool_key.object_id(),
        job: job_key.object_id(),
        other_job: other_key.object_id(),
        process,
        other,
    }
}

impl Fixture {
    /// Charges `pages` to `process` (and so to its job and the pool).
    fn charge(&mut self, process: ProcessKey, pages: u64) {
        self.registry
            .set_charge_pages(process.object_id(), pages)
            .unwrap();
    }

    /// The fault's two charges: `page` against the touching process and
    /// `tables` against the same process, as a fault on its own object.
    fn classify(&mut self, page: u64, tables: u64, now: u64) -> Classified {
        let object = self.process.object_id();
        assert!(
            crate::syscall::adapters::admit_charged_pages_together(
                &self.registry,
                &self.tasks,
                (object, page),
                (object, tables)
            )
            .is_err(),
            "the fixture's refusal is real"
        );
        classify_quota_refusal(
            &self.registry,
            &mut self.tasks,
            (object, page),
            (object, tables),
            now,
        )
    }

    fn refusals(&self, group: ObjectId) -> (u64, u64) {
        let record = self.tasks.group_pressure(group).unwrap();
        (record.refusals(), record.expired())
    }
}

#[test]
fn a_refusal_by_the_job_s_own_limit_ends_it_and_records_nothing() {
    let mut fixture = fixture(1_000, 100);
    fixture.charge(fixture.process, 100);
    let classified = fixture.classify(1, 0, 1_000 * MS);
    assert_eq!(classified, Classified::OWN);
    for group in [fixture.root, fixture.pool, fixture.job, fixture.other_job] {
        assert_eq!(fixture.refusals(group), (0, 0));
    }
}

#[test]
fn a_full_pool_makes_a_job_under_its_budget_wait_then_expire_after_the_grace() {
    let mut fixture = fixture(150, 100);
    // The other job holds 90, this one 60: each under its own 100, the
    // pool at 150.
    fixture.charge(fixture.other, 90);
    fixture.charge(fixture.process, 60);
    let start = 3_000 * MS;
    assert_eq!(
        fixture.classify(1, 0, start),
        Classified {
            refusal: PoolRefusal::Wait,
            opened: 1
        }
    );
    // Only the pool's record is written.
    assert_eq!(fixture.refusals(fixture.pool), (1, 0));
    assert_eq!(fixture.refusals(fixture.job), (0, 0));
    assert_eq!(fixture.refusals(fixture.root), (0, 0));
    let mut now = start;
    while now + 200 * MS < start + GRACE_NS {
        now += 200 * MS;
        assert_eq!(
            fixture.classify(1, 0, now).refusal,
            PoolRefusal::Wait,
            "at {now}"
        );
    }
    assert_eq!(
        fixture.classify(1, 0, start + GRACE_NS),
        Classified {
            refusal: PoolRefusal::Expire,
            opened: 0
        }
    );
    // The policy freed the pool: the next touch is admitted, and after a
    // quiet gap a new refusal opens a new episode that waits.
    fixture.charge(fixture.other, 0);
    assert!(
        crate::syscall::adapters::admit_charged_pages_together(
            &fixture.registry,
            &fixture.tasks,
            (fixture.process.object_id(), 1),
            (fixture.process.object_id(), 0)
        )
        .is_ok()
    );
    fixture.charge(fixture.other, 90);
    let later = start + GRACE_NS + QUIET_NS + 1;
    assert_eq!(
        fixture.classify(1, 0, later),
        Classified {
            refusal: PoolRefusal::Wait,
            opened: 1
        }
    );
    let (refusals, expired) = fixture.refusals(fixture.pool);
    assert_eq!(expired, 1);
    assert!(refusals > 2);
}

#[test]
fn the_tables_charge_counts_the_page_in_a_shared_group_as_admission_does() {
    let mut fixture = fixture(150, 100);
    fixture.charge(fixture.other, 89);
    fixture.charge(fixture.process, 60);
    // The page alone fits the pool (149 + 1); the page and two tables
    // together do not (149 + 1 + 2): a pool refusal by the second charge.
    assert!(
        crate::syscall::adapters::admit_charged_pages_together(
            &fixture.registry,
            &fixture.tasks,
            (fixture.process.object_id(), 1),
            (fixture.process.object_id(), 0)
        )
        .is_ok()
    );
    let refusers = fault_refusers(
        &fixture.registry,
        &fixture.tasks,
        (fixture.process.object_id(), 1),
        (fixture.process.object_id(), 2),
    )
    .unwrap();
    assert_eq!(refusers[0], Refusers::default());
    assert!(!refusers[1].nearest);
    assert_eq!(
        refusers[1].farther.groups().collect::<std::vec::Vec<_>>(),
        [fixture.pool]
    );
    assert_eq!(fixture.classify(1, 2, 1).refusal, PoolRefusal::Wait);
    // Both charges refused by the pool: it is recorded once.
    assert_eq!(fixture.classify(2, 2, 2).refusal, PoolRefusal::Wait);
    assert_eq!(fixture.refusals(fixture.pool), (2, 0));
    // The second charge's own job refuses (60 + 1 + 40 > 100): the job's.
    assert_eq!(fixture.classify(1, 40, 3), Classified::OWN);
    assert_eq!(fixture.refusals(fixture.pool), (2, 0));
}

#[test]
fn a_frame_refusal_is_recorded_at_the_root_group_above_the_toucher() {
    let mut fixture = fixture(150, 100);
    let start = 7_000 * MS;
    assert_eq!(
        classify_memory_refusal(&mut fixture.tasks, fixture.process, start),
        Classified {
            refusal: PoolRefusal::Wait,
            opened: 1
        }
    );
    // Another job's frame refusal joins the same episode at the root.
    assert_eq!(
        classify_memory_refusal(&mut fixture.tasks, fixture.other, start + 100 * MS),
        Classified {
            refusal: PoolRefusal::Wait,
            opened: 0
        }
    );
    assert_eq!(fixture.refusals(fixture.root), (2, 0));
    assert_eq!(fixture.refusals(fixture.pool), (0, 0));
    let mut now = start + 100 * MS;
    while now + 200 * MS < start + GRACE_NS {
        now += 200 * MS;
        classify_memory_refusal(&mut fixture.tasks, fixture.process, now);
    }
    assert_eq!(
        classify_memory_refusal(&mut fixture.tasks, fixture.other, start + GRACE_NS).refusal,
        PoolRefusal::Expire
    );
}

#[test]
fn a_refusal_whose_charge_or_process_is_gone_ends_the_toucher() {
    let mut fixture = fixture(150, 100);
    let gone = fixture
        .registry
        .create(deepwyrm_abi::DW_OBJECT_TYPE_EVENT)
        .unwrap()
        .id();
    assert_eq!(
        classify_quota_refusal(
            &fixture.registry,
            &mut fixture.tasks,
            (gone, 1),
            (gone, 0),
            1
        ),
        Classified::OWN
    );
    assert_eq!(
        classify_memory_refusal(&mut fixture.tasks, ProcessKey::from_object_id(gone), 1),
        Classified::OWN
    );
    assert_eq!(fixture.refusals(fixture.root), (0, 0));
}

/// DW2 §16.4, per class: a job's group that limits only another class sets
/// no page budget, so the first group that limits pages (the pool) holds the
/// job's budget, and its refusal is the job's own, recorded nowhere.
#[test]
fn a_job_limited_only_in_another_class_is_refused_as_its_own_by_the_pool() {
    let mut registry = Registry::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (pool, pool_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let pool_owner = registry.retain_internal_from_handle(&pool_handle).unwrap();
    let (job, job_handle) = tasks
        .create_child_group(&mut registry, &pool_owner)
        .unwrap();
    let job_owner = registry.retain_internal_from_handle(&job_handle).unwrap();
    let (process, _) = tasks.create_process(&mut registry, &job_owner).unwrap();
    tasks
        .lower_group_limit(pool, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 150)
        .unwrap();
    tasks
        .lower_group_limit(job, deepwyrm_abi::DW_TASK_GROUP_LIMIT_THREAD, 4)
        .unwrap();
    let tag = tasks.charge_tag(process).unwrap();
    registry.set_charge_tag(process.object_id(), tag).unwrap();
    registry.set_charge_pages(process.object_id(), 150).unwrap();
    let object = process.object_id();
    assert!(
        crate::syscall::adapters::admit_charged_pages_together(
            &registry,
            &tasks,
            (object, 1),
            (object, 0)
        )
        .is_err()
    );
    assert_eq!(
        classify_quota_refusal(&registry, &mut tasks, (object, 1), (object, 0), 1),
        Classified::OWN
    );
    for group in [root.object_id(), pool.object_id(), job.object_id()] {
        assert_eq!(tasks.group_pressure(group).unwrap().refusals(), 0);
    }
}
