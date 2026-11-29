//! DW2 §16.3 and §16.4: the pressure record's episodes, and which groups of
//! a tag refuse an admission.

extern crate std;

use super::*;
use crate::task::quota::MEMORY_PAGES_CLASS;
use deepwyrm_abi::{DW_TASK_GROUP_LIMIT_MEMORY_PAGES, DW_TASK_GROUP_LIMIT_THREAD};

const OBJECTS: usize = 16;
type Tasks = TaskAuthority<4, 4, 8, 4>;

const MS: u64 = 1_000_000;

#[test]
fn the_first_refusal_opens_an_episode_and_waits() {
    let mut pressure = Pressure::default();
    assert_eq!(pressure.waiting_ns(5_000 * MS), 0);
    assert_eq!(pressure.refuse(5_000 * MS), Verdict::Wait);
    assert_eq!(pressure.refusals(), 1);
    assert_eq!(pressure.expired(), 0);
    // An episode just opened is at least one nanosecond old.
    assert_eq!(pressure.waiting_ns(5_000 * MS), 1);
    assert_eq!(pressure.waiting_ns(5_100 * MS), 100 * MS);
}

#[test]
fn refusals_inside_the_grace_wait_and_each_at_or_past_it_expires() {
    let mut pressure = Pressure::default();
    let start = 10_000 * MS;
    // One every 200 ms (under QUIET_NS), up to just before the grace.
    let mut now = start;
    while now - start < GRACE_NS {
        assert_eq!(pressure.refuse(now), Verdict::Wait, "at {now}");
        now += 200 * MS;
    }
    assert_eq!(pressure.expired(), 0);
    // Exactly at the grace, and every refusal after it while they keep
    // coming, expires.
    assert_eq!(pressure.refuse(start + GRACE_NS), Verdict::Expire);
    assert_eq!(
        pressure.refuse(start + GRACE_NS + 100 * MS),
        Verdict::Expire
    );
    assert_eq!(
        pressure.refuse(start + GRACE_NS + 300 * MS),
        Verdict::Expire
    );
    assert_eq!(pressure.expired(), 3);
    assert_eq!(
        pressure.waiting_ns(start + GRACE_NS + 300 * MS),
        GRACE_NS + 300 * MS
    );
    // Just under the grace, in a fresh episode, waits.
    let mut fresh = Pressure::default();
    assert_eq!(fresh.refuse(start), Verdict::Wait);
    assert_eq!(fresh.refuse(start + 200 * MS), Verdict::Wait);
    let mut at = start + 200 * MS;
    while at + 200 * MS < start + GRACE_NS {
        at += 200 * MS;
        fresh.refuse(at);
    }
    assert_eq!(fresh.refuse(start + GRACE_NS - 1), Verdict::Wait);
}

#[test]
fn a_gap_longer_than_quiet_opens_a_new_episode_that_waits() {
    let mut pressure = Pressure::default();
    let start = 1_000 * MS;
    let mut now = start;
    while now - start <= GRACE_NS {
        pressure.refuse(now);
        now += 100 * MS;
    }
    let last = now - 100 * MS;
    assert_eq!(pressure.refuse(last + 1), Verdict::Expire);
    // Quiet for exactly QUIET_NS: still the same episode.
    assert_ne!(pressure.waiting_ns(last + 1 + QUIET_NS), 0);
    // Longer: the episode is over, and the next refusal opens a new one.
    assert_eq!(pressure.waiting_ns(last + 2 + QUIET_NS), 0);
    let reopened = last + 2 + QUIET_NS;
    assert_eq!(pressure.refuse(reopened), Verdict::Wait);
    assert_eq!(pressure.waiting_ns(reopened), 1);
    assert_eq!(pressure.waiting_ns(reopened + 50 * MS), 50 * MS);
    // The counts span episodes.
    assert_eq!(pressure.expired(), 2);
}

#[test]
fn a_clock_read_earlier_than_the_last_refusal_counts_as_equal_to_it() {
    let mut pressure = Pressure::default();
    assert_eq!(pressure.refuse(u64::MAX - 1), Verdict::Wait);
    assert_eq!(pressure.refuse(0), Verdict::Wait);
    assert_eq!(pressure.waiting_ns(0), 1);
    assert_eq!(pressure.refuse(u64::MAX), Verdict::Wait);
    assert_eq!(pressure.waiting_ns(u64::MAX), 1);
    assert_eq!(pressure.refusals(), 3);
}

/// Root (unlimited), a pool limited to `pool` pages, and two jobs in it,
/// each limited to `job` pages; a process in the first job. The tag of that
/// process names the job, then the pool.
struct Groups {
    registry: ObjectRegistry<OBJECTS>,
    tasks: Tasks,
    root: ObjectId,
    pool: ObjectId,
    job: ObjectId,
    other: ObjectId,
    process: ProcessKey,
}

fn groups(pool: u32, job: u32) -> Groups {
    let mut registry = ObjectRegistry::<OBJECTS>::new();
    let mut tasks = Tasks::new();
    let (root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (pool_key, pool_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let pool_owner = registry.retain_internal_from_handle(&pool_handle).unwrap();
    let (job_key, job_handle) = tasks
        .create_child_group(&mut registry, &pool_owner)
        .unwrap();
    let (other_key, _) = tasks
        .create_child_group(&mut registry, &pool_owner)
        .unwrap();
    let job_owner = registry.retain_internal_from_handle(&job_handle).unwrap();
    let (process, _) = tasks.create_process(&mut registry, &job_owner).unwrap();
    for (group, limit) in [(pool_key, pool), (job_key, job), (other_key, job)] {
        tasks
            .lower_group_limit(group, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, limit)
            .unwrap();
    }
    Groups {
        registry,
        tasks,
        root: root.object_id(),
        pool: pool_key.object_id(),
        job: job_key.object_id(),
        other: other_key.object_id(),
        process,
    }
}

impl Groups {
    fn refusers(&self, needed: usize, usage: [usize; 2]) -> Refusers {
        let tag = self.tasks.charge_tag(self.process).unwrap();
        let (job, pool) = (self.job, self.pool);
        self.tasks
            .quota_refusers(&tag, MEMORY_PAGES_CLASS, needed, |group| {
                if group == job {
                    usage[0]
                } else if group == pool {
                    usage[1]
                } else {
                    panic!("a group outside the tag was asked")
                }
            })
    }
}

#[test]
fn a_refusal_by_the_job_s_own_group_is_nearest_and_by_the_pool_is_farther() {
    let fixture = groups(100, 60);
    let tag = fixture.tasks.charge_tag(fixture.process).unwrap();
    assert_eq!(
        tag.groups().collect::<std::vec::Vec<_>>(),
        [fixture.job, fixture.pool]
    );
    // Nothing refuses.
    assert_eq!(fixture.refusers(10, [50, 90]), Refusers::default());
    // The job's own limit: nearest, the pool admits.
    let own = fixture.refusers(10, [55, 60]);
    assert!(own.nearest);
    assert!(own.farther.is_empty());
    // The pool alone: not nearest, the pool is the one farther refuser.
    let pool = fixture.refusers(10, [20, 95]);
    assert!(!pool.nearest);
    assert_eq!(
        pool.farther.groups().collect::<std::vec::Vec<_>>(),
        [fixture.pool]
    );
    // Both: nearest, and the pool still listed.
    let both = fixture.refusers(10, [55, 95]);
    assert!(both.nearest);
    assert_eq!(
        both.farther.groups().collect::<std::vec::Vec<_>>(),
        [fixture.pool]
    );
}

#[test]
fn a_group_not_limiting_the_class_is_skipped_and_so_is_a_dead_one() {
    let mut fixture = groups(100, 60);
    // The job's group limits only threads: the tag names it first, but it
    // sets no page limit, so the pool is the first group that limits pages
    // and its refusal is the job's own.
    let mut registry = ObjectRegistry::<OBJECTS>::new();
    let mut tasks = Tasks::new();
    let (_, root_owner) = tasks.create_root_group(&mut registry).unwrap();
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
        .lower_group_limit(pool, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 10)
        .unwrap();
    tasks
        .lower_group_limit(job, DW_TASK_GROUP_LIMIT_THREAD, 4)
        .unwrap();
    let tag = tasks.charge_tag(process).unwrap();
    assert_eq!(
        tag.groups().collect::<std::vec::Vec<_>>(),
        [job.object_id(), pool.object_id()]
    );
    let refusers = tasks.quota_refusers(&tag, MEMORY_PAGES_CLASS, 5, |_| 9);
    assert!(refusers.nearest);
    assert!(refusers.farther.is_empty());
    // The thread class asks the job's group, which limits it.
    let threads = tasks.quota_refusers(
        &tag,
        quota::object_class(deepwyrm_abi::DW_OBJECT_TYPE_THREAD).unwrap(),
        1,
        |_| 4,
    );
    assert!(threads.nearest);
    assert!(threads.farther.is_empty());
    // A tag naming a group that is gone: it is skipped, and the next live
    // group is the nearest.
    // An identity no TaskGroup record holds stands for a group that is gone.
    let mut stale = ChargeTag::EMPTY;
    let gone = fixture
        .registry
        .create(deepwyrm_abi::DW_OBJECT_TYPE_EVENT)
        .unwrap()
        .id();
    assert!(stale.push(gone));
    assert!(stale.push(fixture.pool));
    let refusers = fixture
        .tasks
        .quota_refusers(&stale, MEMORY_PAGES_CLASS, 10, |_| 95);
    assert!(refusers.nearest);
    assert!(refusers.farther.is_empty());
    // The record of a group not live is not written.
    assert_eq!(fixture.tasks.refuse_pressure(gone, 1), None);
    assert_eq!(
        fixture.tasks.refuse_pressure(fixture.other, 1),
        Some((Verdict::Wait, true))
    );
}

#[test]
fn each_group_keeps_its_own_record_and_the_root_is_found_from_a_process() {
    let mut fixture = groups(100, 60);
    assert_eq!(
        fixture.tasks.root_group_of(fixture.process),
        Ok(fixture.root)
    );
    let (pool, job) = (fixture.pool, fixture.job);
    assert_eq!(
        fixture.tasks.refuse_pressure(pool, 1_000 * MS),
        Some((Verdict::Wait, true))
    );
    // Refusals every 200 ms keep the episode open up to the grace.
    let mut now = 1_000 * MS;
    while now + 200 * MS < 1_000 * MS + GRACE_NS {
        now += 200 * MS;
        assert_eq!(
            fixture.tasks.refuse_pressure(pool, now),
            Some((Verdict::Wait, false))
        );
    }
    assert_eq!(
        fixture.tasks.refuse_pressure(pool, 1_000 * MS + GRACE_NS),
        Some((Verdict::Expire, false))
    );
    let record = fixture.tasks.group_pressure(pool).unwrap();
    assert_eq!(record.refusals(), 11);
    assert_eq!(record.expired(), 1);
    assert_eq!(record.waiting_ns(1_000 * MS + GRACE_NS), GRACE_NS);
    // The job's record is untouched.
    assert_eq!(
        fixture.tasks.group_pressure(job).unwrap(),
        Pressure::default()
    );
    assert_eq!(
        fixture.tasks.refuse_pressure(job, 1_000 * MS + GRACE_NS),
        Some((Verdict::Wait, true))
    );
}

/// An inner group with no page limit, made inside the job's group (as a job
/// able to create groups could), does not shield the job's budget group:
/// that group is still the nearest for pages, and its refusal the job's own.
#[test]
fn an_inner_group_without_a_page_limit_does_not_shield_the_budget_group() {
    let mut registry = ObjectRegistry::<OBJECTS>::new();
    let mut tasks = Tasks::new();
    let (_, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (pool, pool_handle) = tasks
        .create_child_group(&mut registry, &root_owner)
        .unwrap();
    let pool_owner = registry.retain_internal_from_handle(&pool_handle).unwrap();
    let (job, job_handle) = tasks
        .create_child_group(&mut registry, &pool_owner)
        .unwrap();
    let job_owner = registry.retain_internal_from_handle(&job_handle).unwrap();
    let (inner, inner_handle) = tasks.create_child_group(&mut registry, &job_owner).unwrap();
    let inner_owner = registry.retain_internal_from_handle(&inner_handle).unwrap();
    let (process, _) = tasks.create_process(&mut registry, &inner_owner).unwrap();
    tasks
        .lower_group_limit(pool, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 100)
        .unwrap();
    tasks
        .lower_group_limit(job, DW_TASK_GROUP_LIMIT_MEMORY_PAGES, 60)
        .unwrap();
    tasks
        .lower_group_limit(inner, DW_TASK_GROUP_LIMIT_THREAD, 4)
        .unwrap();
    let tag = tasks.charge_tag(process).unwrap();
    assert_eq!(
        tag.groups().collect::<std::vec::Vec<_>>(),
        [inner.object_id(), job.object_id(), pool.object_id()]
    );
    let (job_id, pool_id) = (job.object_id(), pool.object_id());
    let usage = |job_usage: usize, pool_usage: usize| {
        move |group: ObjectId| {
            if group == job_id {
                job_usage
            } else if group == pool_id {
                pool_usage
            } else {
                0
            }
        }
    };
    // The job's own budget refuses: the job's, not the pool's.
    let own = tasks.quota_refusers(&tag, MEMORY_PAGES_CLASS, 10, usage(55, 60));
    assert!(own.nearest);
    assert!(own.farther.is_empty());
    // The pool alone refuses: a pool refusal, the pool farther.
    let pooled = tasks.quota_refusers(&tag, MEMORY_PAGES_CLASS, 10, usage(20, 95));
    assert!(!pooled.nearest);
    assert_eq!(
        pooled.farther.groups().collect::<std::vec::Vec<_>>(),
        [pool_id]
    );
}
