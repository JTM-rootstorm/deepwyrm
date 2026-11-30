//! The step report's M9 lines (DW2 §16.6): the fault gate's pool refusals,
//! and the longest hold of T outside a step with the syscall it was in.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Pool refusals the fault gate recorded (DW2 §16.4): those that waited,
/// those past the grace that ended their Process, and the episodes their
/// records opened.
pub(crate) struct PoolTally {
    waits: AtomicU64,
    expired: AtomicU64,
    episodes: AtomicU64,
}

impl PoolTally {
    pub(crate) const fn new() -> Self {
        Self {
            waits: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            episodes: AtomicU64::new(0),
        }
    }

    /// One pool refusal that `waited` or `expired` (neither: the job's own,
    /// not counted), whose records opened `opened` episodes.
    pub(crate) fn refused(&self, opened: u64, waited: bool, expired: bool) {
        if waited {
            self.waits.fetch_add(1, Ordering::Relaxed);
        }
        if expired {
            self.expired.fetch_add(1, Ordering::Relaxed);
        }
        if opened != 0 {
            self.episodes.fetch_add(opened, Ordering::Relaxed);
        }
    }

    /// The `pressure` line: always written.
    pub(crate) fn write_line(&self, mut line: impl FnMut(core::fmt::Arguments<'_>)) {
        line(format_args!(
            "pressure waits={} expired={} episodes={}",
            self.waits.load(Ordering::Relaxed),
            self.expired.load(Ordering::Relaxed),
            self.episodes.load(Ordering::Relaxed),
        ));
    }
}

/// Per CPU, the syscall it is in and its longest hold of T outside a step
/// (DW2 §15.9's look, §16.6). Each CPU writes only its own entries; the
/// report reads them at power-off.
pub(crate) struct LongestHold<const CPUS: usize> {
    /// The syscall number this CPU is in; 0 outside a syscall (no syscall
    /// has number 0).
    call: [AtomicU32; CPUS],
    /// The longest hold outside a step, in ticks, and the call it was in.
    held: [AtomicU64; CPUS],
    held_call: [AtomicU32; CPUS],
}

impl<const CPUS: usize> LongestHold<CPUS> {
    pub(crate) const fn new() -> Self {
        Self {
            call: [const { AtomicU32::new(0) }; CPUS],
            held: [const { AtomicU64::new(0) }; CPUS],
            held_call: [const { AtomicU32::new(0) }; CPUS],
        }
    }

    /// `cpu` is now in syscall `number`, or outside any (0).
    pub(crate) fn entered(&self, cpu: usize, number: u32) {
        if let Some(call) = self.call.get(cpu) {
            call.store(number, Ordering::Relaxed);
        }
    }

    /// `cpu` released T after `held` ticks outside any step: kept, with the
    /// call it was in, if it is that CPU's longest; the first on a tie.
    pub(crate) fn released(&self, cpu: usize, held: u64) {
        let (Some(call), Some(longest), Some(longest_call)) = (
            self.call.get(cpu),
            self.held.get(cpu),
            self.held_call.get(cpu),
        ) else {
            return;
        };
        if held > longest.load(Ordering::Relaxed) {
            longest.store(held, Ordering::Relaxed);
            longest_call.store(call.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    /// The `t-longest` line, the longest over every CPU (the lowest CPU on
    /// a tie), its time converted with `us`: always written, zeros when no
    /// hold was timed.
    pub(crate) fn write_line(
        &self,
        us: impl Fn(u64) -> u64,
        mut line: impl FnMut(core::fmt::Arguments<'_>),
    ) {
        let (held, call) = self
            .held
            .iter()
            .zip(&self.held_call)
            .map(|(held, call)| (held.load(Ordering::Relaxed), call.load(Ordering::Relaxed)))
            .fold(
                (0, 0),
                |kept, next| if next.0 > kept.0 { next } else { kept },
            );
        line(format_args!("t-longest call={call} us={}", us(held)));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;
    use std::vec::Vec;

    const LARGEST: u64 = 99_999_999_999_999_999;

    /// Both M9 lines, every value at 17 digits (the call at its widest),
    /// fit a diagnostic record's 192 bytes.
    #[test]
    fn the_m9_lines_fit_a_record_at_seventeen_digit_values() {
        let pool = PoolTally::new();
        for count in [&pool.waits, &pool.expired, &pool.episodes] {
            count.store(LARGEST, Ordering::Relaxed);
        }
        let held = LongestHold::<2>::new();
        held.entered(1, u32::MAX);
        held.released(1, LARGEST);
        let mut lines: Vec<String> = Vec::new();
        pool.write_line(|arguments| lines.push(std::fmt::format(arguments)));
        held.write_line(
            |ticks| ticks,
            |arguments| lines.push(std::fmt::format(arguments)),
        );
        assert_eq!(
            lines,
            [
                std::format!("pressure waits={LARGEST} expired={LARGEST} episodes={LARGEST}"),
                std::format!("t-longest call={} us={LARGEST}", u32::MAX),
            ]
        );
        for line in &lines {
            assert!(line.len() <= 192, "{} bytes: {line}", line.len());
        }
    }

    /// A CPU keeps its first longest hold on a tie, and the line keeps the
    /// lowest CPU's on a tie between CPUs.
    #[test]
    fn ties_keep_the_first_hold_and_the_lowest_cpu() {
        let held = LongestHold::<2>::new();
        held.entered(0, 5);
        held.released(0, 100);
        held.entered(0, 6);
        held.released(0, 100);
        held.entered(1, 7);
        held.released(1, 100);
        let mut lines: Vec<String> = Vec::new();
        held.write_line(
            |ticks| ticks,
            |arguments| lines.push(std::fmt::format(arguments)),
        );
        assert_eq!(lines, ["t-longest call=5 us=100"]);
    }
}
