//! DW2 M9 (§16.3, §16.4): a TaskGroup's pressure record, and which groups
//! refuse a quota admission.
//!
//! A first touch refused by a pool (a limited group farther than the job's
//! own, or no free frame) waits by faulting again instead of ending its
//! Process. The wait is bounded here: each TaskGroup record keeps one
//! [`Pressure`], written only under T, that opens an episode at the first
//! pool refusal and expires every refusal that comes [`GRACE_NS`] or more
//! after it while they keep coming. A gap longer than [`QUIET_NS`] ends the
//! episode: the waiters stopped coming. Userspace reads the record through
//! `DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1` and picks a job to end; with no
//! policy, or one that cannot act, the kernel ends the toucher as before
//! once the grace is spent.
//!
//! Which refusal is the job's own is decided per class: the nearest group
//! is the first live group of the tag that sets a limit for the refused
//! class. A tag names every group limited in any class, so a group that
//! limits only another class is passed over, as admission in effect passes
//! over it; a group limited in some other class can neither shield the
//! group that holds the job's budget for this class nor turn a farther
//! group's refusal into the job's own.

use super::quota::{self, ChargeTag};
use super::*;

/// How long a pool refusal may wait from the start of its episode.
pub(crate) const GRACE_NS: u64 = 2_000_000_000;
/// A gap between refusals longer than this ends the episode.
pub(crate) const QUIET_NS: u64 = 250_000_000;

/// One TaskGroup's pool refusals (DW2 §16.3). All arithmetic saturates, and
/// a `now` earlier than the last refusal counts as equal to it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Pressure {
    /// When the open episode began; `None` before any refusal.
    since: Option<u64>,
    /// The last refusal.
    last: u64,
    /// Refusals since the group was created.
    refusals: u64,
    /// Refusals that expired (ended their Process).
    expired: u64,
}

/// What one pool refusal does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Verdict {
    /// Inside the grace: the touch faults again.
    Wait,
    /// Past the grace: the touching Process ends as before M9.
    Expire,
}

impl Pressure {
    /// Whether no episode is open at `now`: none began, or the last refusal
    /// is more than [`QUIET_NS`] old.
    fn quiet(&self, now: u64) -> bool {
        self.since.is_none() || now.saturating_sub(self.last) > QUIET_NS
    }

    /// One pool refusal at `now` (monotonic ns).
    pub(crate) fn refuse(&mut self, now: u64) -> Verdict {
        let now = now.max(self.last);
        if self.quiet(now) {
            self.since = Some(now);
        }
        self.last = now;
        self.refusals = self.refusals.saturating_add(1);
        let since = self.since.unwrap_or(now);
        if now.saturating_sub(since) >= GRACE_NS {
            self.expired = self.expired.saturating_add(1);
            Verdict::Expire
        } else {
            Verdict::Wait
        }
    }

    /// Age of the open episode at `now`; 0 when none is open.
    pub(crate) fn waiting_ns(&self, now: u64) -> u64 {
        let now = now.max(self.last);
        match self.since {
            Some(since) if !self.quiet(now) => now.saturating_sub(since).max(1),
            _ => 0,
        }
    }

    /// Refusals since the group was created.
    pub(crate) const fn refusals(&self) -> u64 {
        self.refusals
    }

    /// Refusals that expired.
    pub(crate) const fn expired(&self) -> u64 {
        self.expired
    }
}

/// Which groups of a tag refuse one admission (DW2 §16.4).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Refusers {
    /// The nearest group refuses: the first live group of the tag that
    /// limits the class, the one holding the job's own budget for it.
    pub(crate) nearest: bool,
    /// The live groups after it that refuse, nearest first.
    pub(crate) farther: ChargeTag,
}

impl<const GROUPS: usize, const PROCESSES: usize, const THREADS: usize, const HANDLES: usize>
    TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>
{
    /// Which groups of `tag` refuse `needed` more of `class` given each
    /// group's `usage`, walking the tag as [`Self::admit_quota`] does: a
    /// group that has finalized is skipped, and so is a group that sets no
    /// limit for `class`, which never refuses it. The first live group that
    /// limits `class` is the nearest.
    pub(crate) fn quota_refusers(
        &self,
        tag: &ChargeTag,
        class: usize,
        needed: usize,
        mut usage: impl FnMut(ObjectId) -> usize,
    ) -> Refusers {
        let mut refusers = Refusers::default();
        let mut first = true;
        for object in tag.groups() {
            let Ok(slot) = self.group_slot(TaskGroupKey(object)) else {
                continue;
            };
            let limit = self.groups[slot]
                .as_ref()
                .expect("validated group slot")
                .limits
                .get(class)
                .copied()
                .unwrap_or(quota::UNLIMITED);
            if limit == quota::UNLIMITED {
                continue;
            }
            let refuses = usage(object).saturating_add(needed) > limit as usize;
            if first {
                refusers.nearest = refuses;
                first = false;
            } else if refuses {
                // A tag holds at most as many groups as it can name, so a
                // copy of part of it always fits.
                let pushed = refusers.farther.push(object);
                debug_assert!(pushed, "a tag's refusers outgrew a tag");
            }
        }
        refusers
    }

    /// One pool refusal at `now` on `group`'s record, under T: the verdict
    /// and whether it opened an episode. `None` when `group` is not live.
    pub(crate) fn refuse_pressure(&mut self, group: ObjectId, now: u64) -> Option<(Verdict, bool)> {
        let slot = self.group_slot(TaskGroupKey(group)).ok()?;
        let pressure = &mut self.groups[slot]
            .as_mut()
            .expect("validated group slot")
            .pressure;
        let opened = pressure.waiting_ns(now) == 0;
        Some((pressure.refuse(now), opened))
    }

    /// `group`'s pressure record.
    pub(crate) fn group_pressure(&self, group: ObjectId) -> Result<Pressure, TaskError> {
        let slot = self.group_slot(TaskGroupKey(group))?;
        Ok(self.groups[slot]
            .as_ref()
            .expect("validated group slot")
            .pressure)
    }

    /// The root TaskGroup above `process`: the top of its group's chain.
    pub(crate) fn root_group_of(&self, process: ProcessKey) -> Result<ObjectId, TaskError> {
        let mut group = self.process(process)?.parent.id();
        loop {
            let slot = self.group_slot(TaskGroupKey(group))?;
            match self.groups[slot]
                .as_ref()
                .expect("validated group slot")
                .parent
                .as_ref()
            {
                Some(parent) => group = parent.id(),
                None => return Ok(group),
            }
        }
    }
}

#[cfg(test)]
#[path = "pressure/tests.rs"]
mod tests;
