//! The step report's M10 lines (DW2 large-memory plan §18.2): 2 MiB serves,
//! large leaves mapped and cleared, the role manager's splits of large runs,
//! and why a touch was served at 4 KiB instead.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::memory::frame_roles::LargeCounts;

/// Why a touch that could have been a 2 MiB serve was served at 4 KiB
/// (DW2 §18.1 decision 2), in the `fault-large-fallback` line's order.
#[allow(
    dead_code,
    reason = "DW2 M10 step 2: recorded from step 3, by the large serve"
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LargeFallback {
    /// No free order-9 block.
    Block = 0,
    /// A charge tag did not admit the 512 pages and the tables.
    Quota = 1,
    /// A page of the slot is already committed.
    Committed = 2,
    /// The slot's page-directory entry is not 0: a page table is there.
    Tables = 3,
    /// The slot is not wholly in the mapping and the object, or the
    /// address and the object offset disagree modulo 2 MiB, or the mapping
    /// is executable.
    Shape = 4,
}

const FALLBACKS: usize = 5;

/// The M10 counts. Relaxed atomics; the split counts are the role
/// manager's own, copied in after each release step.
pub(crate) struct LargeTally {
    served: AtomicU64,
    mapped: AtomicU64,
    cleared: AtomicU64,
    split: AtomicU64,
    split_skipped: AtomicU64,
    fallbacks: [AtomicU64; FALLBACKS],
}

impl LargeTally {
    pub(crate) const fn new() -> Self {
        Self {
            served: AtomicU64::new(0),
            mapped: AtomicU64::new(0),
            cleared: AtomicU64::new(0),
            split: AtomicU64::new(0),
            split_skipped: AtomicU64::new(0),
            fallbacks: [const { AtomicU64::new(0) }; FALLBACKS],
        }
    }

    /// A touch was served with a new 2 MiB run and its large leaf.
    #[allow(
        dead_code,
        reason = "DW2 M10 step 2: recorded from step 3, by the large serve"
    )]
    pub(crate) fn served(&self) {
        self.served.fetch_add(1, Ordering::Relaxed);
    }

    /// A touch mapped an already-committed large run with one large leaf
    /// (DW2 §18.1 decision 6).
    #[allow(
        dead_code,
        reason = "DW2 M10 step 2: recorded from step 3, by the large serve"
    )]
    pub(crate) fn mapped(&self) {
        self.mapped.fetch_add(1, Ordering::Relaxed);
    }

    /// A published journal cleared `count` large leaves (decision 4).
    pub(crate) fn cleared(&self, count: u64) {
        self.cleared.fetch_add(count, Ordering::Relaxed);
    }

    /// The role manager's split counts now: they only grow, and replace
    /// what was kept.
    pub(crate) fn split_counted(&self, counts: LargeCounts) {
        self.split.store(counts.split, Ordering::Relaxed);
        self.split_skipped
            .store(counts.split_skipped, Ordering::Relaxed);
    }

    /// A touch fell back to 4 KiB for `why`.
    #[allow(
        dead_code,
        reason = "DW2 M10 step 2: recorded from step 3, by the large serve"
    )]
    pub(crate) fn fell_back(&self, why: LargeFallback) {
        self.fallbacks[why as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The `fault-large` and `fault-large-fallback` lines: always written,
    /// zeros when nothing was recorded.
    pub(crate) fn write_lines(&self, mut line: impl FnMut(core::fmt::Arguments<'_>)) {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        line(format_args!(
            "fault-large served={} mapped={} cleared={} split={} split-skipped={}",
            load(&self.served),
            load(&self.mapped),
            load(&self.cleared),
            load(&self.split),
            load(&self.split_skipped),
        ));
        let [block, quota, committed, tables, shape] = self.fallbacks.each_ref().map(load);
        line(format_args!(
            "fault-large-fallback block={block} quota={quota} committed={committed} tables={tables} shape={shape}"
        ));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;
    use std::vec::Vec;

    const LARGEST: u64 = 99_999_999_999_999_999;

    fn lines(tally: &LargeTally) -> Vec<String> {
        let mut lines = Vec::new();
        tally.write_lines(|arguments| lines.push(std::fmt::format(arguments)));
        lines
    }

    /// Both lines are written with nothing recorded, as zeros.
    #[test]
    fn the_m10_lines_are_zero_before_anything_is_recorded() {
        assert_eq!(
            lines(&LargeTally::new()),
            [
                "fault-large served=0 mapped=0 cleared=0 split=0 split-skipped=0",
                "fault-large-fallback block=0 quota=0 committed=0 tables=0 shape=0",
            ]
        );
    }

    /// Each count lands in its field: serves, maps and clears add, the
    /// split counts are replaced by the manager's, each fallback is its own.
    #[test]
    fn each_m10_count_lands_in_its_field() {
        let tally = LargeTally::new();
        tally.served();
        tally.served();
        tally.mapped();
        tally.cleared(3);
        tally.cleared(4);
        tally.split_counted(LargeCounts {
            split: 9,
            split_skipped: 1,
        });
        tally.split_counted(LargeCounts {
            split: 11,
            split_skipped: 2,
        });
        for (why, times) in [
            (LargeFallback::Block, 1),
            (LargeFallback::Quota, 2),
            (LargeFallback::Committed, 3),
            (LargeFallback::Tables, 4),
            (LargeFallback::Shape, 5),
        ] {
            for _ in 0..times {
                tally.fell_back(why);
            }
        }
        assert_eq!(
            lines(&tally),
            [
                "fault-large served=2 mapped=1 cleared=7 split=11 split-skipped=2",
                "fault-large-fallback block=1 quota=2 committed=3 tables=4 shape=5",
            ]
        );
    }

    /// Both lines, every value at 17 digits, fit a diagnostic record's 192
    /// bytes.
    #[test]
    fn the_m10_lines_fit_a_record_at_seventeen_digit_values() {
        let tally = LargeTally::new();
        for count in [&tally.served, &tally.mapped, &tally.cleared]
            .into_iter()
            .chain(&tally.fallbacks)
        {
            count.store(LARGEST, Ordering::Relaxed);
        }
        tally.split_counted(LargeCounts {
            split: LARGEST,
            split_skipped: LARGEST,
        });
        let lines = lines(&tally);
        assert_eq!(lines.len(), 2);
        for line in &lines {
            assert!(line.len() <= 192, "{} bytes: {line}", line.len());
            assert_eq!(line.matches(&std::format!("={LARGEST}")).count(), 5);
        }
    }
}
