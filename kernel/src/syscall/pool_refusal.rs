//! DW2 M9 (§16.2 decisions 1 to 3, §16.4): what a first touch's refusal
//! does once it is found not owed.
//!
//! A refusal is the job's *own* when the nearest live limited group of
//! either charge's tag refuses: the job spent its budget, and its Process
//! ends as before. It is a *pool* refusal when only farther groups refuse,
//! or when no frame is free (`NO_MEMORY`, recorded at the root TaskGroup
//! above the toucher). A pool refusal is recorded on every refusing
//! group's pressure record ([`crate::task::pressure`]); it waits by faulting
//! again unless any record says its episode is past the grace.
//!
//! Only the page-fault gate asks this. A syscall's fill-in, commit, create
//! or map returns its status as before and opens no episode (decision 9).

use crate::object::{ObjectId, ObjectRegistry};
use crate::task::pressure::{Refusers, Verdict};
use crate::task::{ProcessKey, TaskAuthority};

/// What a refusal the owed rule did not cure does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PoolRefusal {
    /// The job's own group refused, or no pool refusal could be recorded:
    /// the Process ends as before M9.
    Own,
    /// A pool refusal inside its episode's grace: fault again.
    Wait,
    /// A pool refusal past the grace: the Process ends as before M9.
    Expire,
}

/// A classified refusal, and how many episodes recording it opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Classified {
    pub(crate) refusal: PoolRefusal,
    pub(crate) opened: u64,
}

impl Classified {
    const OWN: Self = Self {
        refusal: PoolRefusal::Own,
        opened: 0,
    };
}

/// Which groups refuse each of the two charges a fault admits together
/// (`admit_charged_pages_together`), asked with the same usage the
/// admission used: the second counts the first's pages in a group both tags
/// share. A charge of zero pages is not admitted and refuses nothing.
/// `None` when either object has lost its charge slot.
pub(crate) fn fault_refusers<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    registry: &ObjectRegistry<OBJECTS>,
    tasks: &TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    first: (ObjectId, u64),
    second: (ObjectId, u64),
) -> Option<[Refusers; 2]> {
    let class = crate::task::quota::MEMORY_PAGES_CLASS;
    let (first_tag, _) = registry.charge(first.0).ok()?;
    let (second_tag, _) = registry.charge(second.0).ok()?;
    let first_needed = usize::try_from(first.1).ok()?;
    let second_needed = usize::try_from(second.1).ok()?;
    let first_refusers = if first_needed == 0 {
        Refusers::default()
    } else {
        tasks.quota_refusers(&first_tag, class, first_needed, |group| {
            registry.charged_pages(group)
        })
    };
    let second_refusers = if second_needed == 0 {
        Refusers::default()
    } else {
        tasks.quota_refusers(&second_tag, class, second_needed, |group| {
            let shared = first_tag.groups().any(|first| first == group);
            registry
                .charged_pages(group)
                .saturating_add(if shared { first_needed } else { 0 })
        })
    };
    Some([first_refusers, second_refusers])
}

/// A fault's quota refusal (`NO_RESOURCES`) of the two charges `first` and
/// `second`, found not owed, at `now`: the job's own when either charge's
/// nearest group refuses; else a pool refusal, recorded once on each
/// refusing group (a group both charges name is recorded once).
pub(crate) fn classify_quota_refusal<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    registry: &ObjectRegistry<OBJECTS>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    first: (ObjectId, u64),
    second: (ObjectId, u64),
    now: u64,
) -> Classified {
    let Some(refusers) = fault_refusers(registry, tasks, first, second) else {
        return Classified::OWN;
    };
    if refusers.iter().any(|refusers| refusers.nearest) {
        return Classified::OWN;
    }
    let mut groups = [None; 2 * crate::object::charge::MAX_LIMITED_ANCESTORS];
    let mut count = 0;
    for group in refusers
        .iter()
        .flat_map(|refusers| refusers.farther.groups())
    {
        if !groups[..count].contains(&Some(group)) {
            groups[count] = Some(group);
            count += 1;
        }
    }
    record(tasks, groups.iter().flatten().copied(), now)
}

/// A fault's frame refusal (`NO_MEMORY`), found not owed, at `now`: a pool
/// refusal recorded at the root TaskGroup above `process`.
pub(crate) fn classify_memory_refusal<
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    process: ProcessKey,
    now: u64,
) -> Classified {
    match tasks.root_group_of(process) {
        Ok(root) => record(tasks, core::iter::once(root), now),
        Err(_) => Classified::OWN,
    }
}

/// Records one pool refusal at `now` on every group of `groups`: `Expire`
/// if any record expires it, `Wait` otherwise, and `Own` when no group was
/// live to record it.
fn record<
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    groups: impl Iterator<Item = ObjectId>,
    now: u64,
) -> Classified {
    let mut classified = Classified::OWN;
    for group in groups {
        let Some((verdict, opened)) = tasks.refuse_pressure(group, now) else {
            continue;
        };
        if opened {
            classified.opened = classified.opened.saturating_add(1);
        }
        classified.refusal = match (classified.refusal, verdict) {
            (PoolRefusal::Expire, _) | (_, Verdict::Expire) => PoolRefusal::Expire,
            (PoolRefusal::Own | PoolRefusal::Wait, Verdict::Wait) => PoolRefusal::Wait,
        };
    }
    classified
}

#[cfg(test)]
#[path = "pool_refusal/tests.rs"]
mod tests;
