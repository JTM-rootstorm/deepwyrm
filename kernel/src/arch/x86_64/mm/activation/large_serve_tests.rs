//! DW2 §18.4 step 3: the 2 MiB serve's decision and decision 7's clip, as
//! tables of cases; and what the serve does after the decision (commit,
//! charge, publish, count) and its publish's table candidates, over
//! recording fakes. The live implementations of those operations run only
//! in the kernel; the journal half of the publish is tested in
//! `journal/large_leaf_tests.rs`.

extern crate std;

use super::*;
use std::vec::Vec;

const MIB2: u64 = LARGE_PAGE_SIZE;
const PAGE: u64 = BASE_PAGE_SIZE;

/// A read-write mapping of `byte_len` bytes at `virtual_start`, at object
/// offset `object_offset`.
const fn shape(virtual_start: u64, byte_len: u64, object_offset: u64) -> MappingShape {
    MappingShape {
        virtual_start,
        byte_len,
        object_offset,
        executable: false,
        uncached: false,
    }
}

/// Every shape case: the slot found, or why not.
#[test]
fn the_slot_qualifies_only_wholly_inside_a_non_executable_agreeing_mapping() {
    let aligned = shape(0x4000_0000, 3 * MIB2, 0);
    let slot = |base: u64, first_page: u64| SlotShape::Slot(LargeSlot { base, first_page });
    let cases: &[(&str, MappingShape, u64, SlotShape)] = &[
        ("first slot", aligned, 0x4000_0000, slot(0x4000_0000, 0)),
        (
            "last page of a slot",
            aligned,
            0x4040_0000 - PAGE,
            slot(0x4020_0000, 512),
        ),
        ("third slot", aligned, 0x4040_1000, slot(0x4040_0000, 1024)),
        (
            "object offset of two slots",
            shape(0x4000_0000, 2 * MIB2, 2 * MIB2),
            0x4020_0000,
            slot(0x4020_0000, 1536),
        ),
        (
            "unaligned mapping, agreeing offset",
            shape(0x4000_1000, 4 * MIB2, 0x1000),
            0x4020_0000,
            slot(0x4020_0000, 512),
        ),
        (
            "unaligned mapping, slot over its start",
            shape(0x4000_1000, 4 * MIB2, 0x1000),
            0x4000_1000,
            SlotShape::Refused,
        ),
        (
            "unaligned mapping, slot over its end",
            shape(0x4000_1000, 4 * MIB2, 0x1000),
            0x4080_0000,
            SlotShape::Refused,
        ),
        (
            "aligned mapping, disagreeing offset",
            shape(0x4000_0000, 4 * MIB2, 0x1000),
            0x4020_0000,
            SlotShape::Refused,
        ),
        (
            "unaligned mapping, offset 0",
            shape(0x4000_1000, 4 * MIB2, 0),
            0x4020_0000,
            SlotShape::Refused,
        ),
        (
            "executable",
            MappingShape {
                executable: true,
                ..aligned
            },
            0x4000_0000,
            SlotShape::Refused,
        ),
        (
            "uncached",
            MappingShape {
                uncached: true,
                ..aligned
            },
            0x4000_0000,
            SlotShape::Refused,
        ),
        (
            "shorter than a slot",
            shape(0x4000_0000, MIB2 - PAGE, 0),
            0x4000_0000,
            SlotShape::Small,
        ),
        (
            "address below the mapping",
            aligned,
            0x3fff_f000,
            SlotShape::Refused,
        ),
        (
            "address past the mapping",
            aligned,
            0x4060_0000,
            SlotShape::Refused,
        ),
        (
            "end overflows",
            shape(u64::MAX - MIB2 + 1, 2 * MIB2, 0),
            !(PAGE - 1),
            SlotShape::Refused,
        ),
        (
            "object offset overflows",
            shape(0x4000_0000, 2 * MIB2, !(MIB2 - 1)),
            0x4020_0000,
            SlotShape::Refused,
        ),
    ];
    for (name, mapping, address, expected) in cases {
        assert_eq!(large_slot(mapping, *address), *expected, "{name}");
    }
}

/// The facts of one case, and what the plan asked of them.
#[derive(Clone, Copy)]
struct Facts {
    directory: SlotDirectory,
    index: SlotIndex,
    block: bool,
    admits: bool,
}

#[derive(Default)]
struct Asked {
    directory: bool,
    index: Option<u64>,
    block: bool,
    admitted: Option<(u64, u64)>,
}

struct Recorded {
    facts: Facts,
    asked: Asked,
}

impl LargeFacts for Recorded {
    fn directory(&mut self) -> SlotDirectory {
        assert!(!self.asked.directory, "asked twice");
        self.asked.directory = true;
        self.facts.directory
    }

    fn index(&mut self, first_page: u64) -> SlotIndex {
        assert!(
            self.asked.index.replace(first_page).is_none(),
            "asked twice"
        );
        self.facts.index
    }

    fn has_block(&mut self) -> bool {
        assert!(!self.asked.block, "asked twice");
        self.asked.block = true;
        self.facts.block
    }

    fn admits(&mut self, pages: u64, tables: u64) -> bool {
        assert!(
            self.asked.admitted.replace((pages, tables)).is_none(),
            "asked twice"
        );
        self.facts.admits
    }
}

const EMPTY: Facts = Facts {
    directory: SlotDirectory::Empty { tables: 1 },
    index: SlotIndex::Empty { cost: 513 },
    block: true,
    admits: true,
};

/// Every decision, in the order of the checks: what is decided, and that a
/// check is asked only when every check before it passed, each at most once.
/// "D/I/B/A" in the expectations: whether the directory, index (at the slot's
/// first page), block and admission (with its pages and tables) were asked.
#[test]
fn the_plan_decides_each_case_in_the_order_of_its_checks() {
    let mapping = shape(0x4000_0000, 4 * MIB2, 0);
    let address = 0x4020_3000;
    let slot = LargeSlot {
        base: 0x4020_0000,
        first_page: 512,
    };
    type Expected = (LargePlan, bool, Option<u64>, bool, Option<(u64, u64)>);
    let cases: Vec<(&str, bool, MappingShape, Facts, Expected)> = std::vec![
        (
            "served",
            true,
            mapping,
            EMPTY,
            (
                LargePlan::Serve {
                    slot,
                    cost: 513,
                    tables: 1,
                },
                true,
                Some(512),
                true,
                Some((513, 1)),
            ),
        ),
        (
            "a fill-in's serve",
            false,
            mapping,
            EMPTY,
            (LargePlan::Skip, false, None, false, None),
        ),
        (
            "a mapping shorter than a slot",
            true,
            shape(0x4000_0000, MIB2 - PAGE, 0),
            EMPTY,
            (LargePlan::Skip, false, None, false, None),
        ),
        (
            "an executable mapping",
            true,
            MappingShape {
                executable: true,
                ..mapping
            },
            EMPTY,
            (
                LargePlan::Fall(LargeFallback::Shape),
                false,
                None,
                false,
                None,
            ),
        ),
        (
            "disagreeing offset",
            true,
            shape(0x4000_0000, 4 * MIB2, PAGE),
            EMPTY,
            (
                LargePlan::Fall(LargeFallback::Shape),
                false,
                None,
                false,
                None,
            ),
        ),
        (
            "a page table in the slot",
            true,
            mapping,
            Facts {
                directory: SlotDirectory::Table,
                ..EMPTY
            },
            (
                LargePlan::Fall(LargeFallback::Tables),
                true,
                None,
                false,
                None,
            ),
        ),
        (
            "a large leaf or a failed walk",
            true,
            mapping,
            Facts {
                directory: SlotDirectory::Other,
                ..EMPTY
            },
            (LargePlan::Skip, true, None, false, None),
        ),
        (
            "more than two tables missing above a directory",
            true,
            mapping,
            Facts {
                directory: SlotDirectory::Empty { tables: 3 },
                ..EMPTY
            },
            (LargePlan::Skip, true, None, false, None),
        ),
        (
            "a page of the slot committed",
            true,
            mapping,
            Facts {
                index: SlotIndex::Committed,
                ..EMPTY
            },
            (
                LargePlan::Fall(LargeFallback::Committed),
                true,
                Some(512),
                false,
                None,
            ),
        ),
        (
            "an index that is not on demand",
            true,
            mapping,
            Facts {
                index: SlotIndex::Other,
                ..EMPTY
            },
            (LargePlan::Skip, true, Some(512), false, None),
        ),
        (
            "no order-9 block",
            true,
            mapping,
            Facts {
                block: false,
                ..EMPTY
            },
            (
                LargePlan::Fall(LargeFallback::Block),
                true,
                Some(512),
                true,
                None,
            ),
        ),
        (
            "a tag refusing the run",
            true,
            mapping,
            Facts {
                admits: false,
                directory: SlotDirectory::Empty { tables: 2 },
                ..EMPTY
            },
            (
                LargePlan::Fall(LargeFallback::Quota),
                true,
                Some(512),
                true,
                Some((513, 2)),
            ),
        ),
        (
            "decision 6: a committed run, no block needed",
            true,
            mapping,
            Facts {
                index: SlotIndex::Run {
                    physical_start: 0x80_0000,
                },
                block: false,
                directory: SlotDirectory::Empty { tables: 0 },
                ..EMPTY
            },
            (
                LargePlan::Map {
                    slot,
                    physical_start: 0x80_0000,
                    tables: 0,
                },
                true,
                Some(512),
                false,
                Some((0, 0)),
            ),
        ),
        (
            "decision 6 refused its tables",
            true,
            mapping,
            Facts {
                index: SlotIndex::Run {
                    physical_start: 0x80_0000,
                },
                admits: false,
                ..EMPTY
            },
            (
                LargePlan::Fall(LargeFallback::Quota),
                true,
                Some(512),
                false,
                Some((0, 1)),
            ),
        ),
    ];
    for (name, fault, mapping, facts, expected) in cases {
        let mut recorded = Recorded {
            facts,
            asked: Asked::default(),
        };
        let plan = large_serve_plan(fault, &mapping, address, &mut recorded);
        let asked = recorded.asked;
        assert_eq!(
            (
                plan,
                asked.directory,
                asked.index,
                asked.block,
                asked.admitted
            ),
            expected,
            "{name}"
        );
    }
}

/// Decision 7: a commit ahead stops at the next slot boundary when that
/// slot qualifies, and is unchanged otherwise.
#[test]
fn the_commit_ahead_stops_at_a_qualifying_slot_boundary() {
    let mapping = shape(0x4000_0000, 4 * MIB2, 0);
    // The touched page is 10 pages before the second slot's base.
    let near = 0x4020_0000 - 10 * PAGE;
    let cases: &[(&str, MappingShape, u64, u64, bool, u64)] = &[
        ("short of the boundary", mapping, near, 9, true, 9),
        ("clipped at the boundary", mapping, near, 64, true, 9),
        (
            "touch just before the boundary",
            mapping,
            0x4020_0000 - PAGE,
            64,
            true,
            0,
        ),
        ("touch at a slot's base", mapping, 0x4020_0000, 64, true, 64),
        ("no order-9 block", mapping, near, 64, false, 64),
        (
            "next slot past the mapping's end",
            shape(0x4000_0000, MIB2 + 4 * PAGE, 0),
            near,
            64,
            true,
            64,
        ),
        (
            "next slot disagrees with the offset",
            shape(0x4000_0000, 4 * MIB2, PAGE),
            near,
            64,
            true,
            64,
        ),
        (
            "executable",
            MappingShape {
                executable: true,
                ..mapping
            },
            near,
            64,
            true,
            64,
        ),
    ];
    for (name, mapping, address, count, block, expected) in cases {
        assert_eq!(
            clip_ahead(mapping, *address, *count, *block),
            *expected,
            "{name}"
        );
    }
}

/// A call [`serve_large_plan`] made of its operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Commit(u64),
    Publish(LargeSlot, u64),
    Pages(u64),
    Tables(u64),
    Stamp(FaultStamp),
    Count(LargeCount),
}

/// Operations that answer as told and record every call, in order.
struct RecordingServe {
    commit: Result<Option<u64>, ()>,
    publish: Option<u64>,
    calls: Vec<Call>,
}

impl RecordingServe {
    fn new(commit: Result<Option<u64>, ()>, publish: Option<u64>) -> Self {
        Self {
            commit,
            publish,
            calls: Vec::new(),
        }
    }
}

impl LargeServeOps for RecordingServe {
    fn commit_run(&mut self, first_page: u64) -> Result<Option<u64>, ()> {
        self.calls.push(Call::Commit(first_page));
        self.commit
    }

    fn publish(&mut self, slot: LargeSlot, tables: u64) -> Option<u64> {
        self.calls.push(Call::Publish(slot, tables));
        self.publish
    }

    fn record_pages(&mut self, frames: u64) {
        self.calls.push(Call::Pages(frames));
    }

    fn record_tables(&mut self, tables: u64) {
        self.calls.push(Call::Tables(tables));
    }

    fn stamp(&mut self, stamp: FaultStamp) {
        self.calls.push(Call::Stamp(stamp));
    }

    fn count(&mut self, count: LargeCount) {
        self.calls.push(Call::Count(count));
    }
}

const SLOT: LargeSlot = LargeSlot {
    base: 0x4020_0000,
    first_page: 512,
};

/// A run of 512 pages and one index node.
const COST: u64 = 513;

const SERVE: LargePlan = LargePlan::Serve {
    slot: SLOT,
    cost: COST,
    tables: 2,
};

const MAP: LargePlan = LargePlan::Map {
    slot: SLOT,
    physical_start: 0x80_0000,
    tables: 1,
};

fn serve(plan: LargePlan, ops: &mut RecordingServe) -> (LargeServe, Vec<Call>) {
    let outcome = serve_large_plan(plan, ops);
    (outcome, core::mem::take(&mut ops.calls))
}

/// A serve commits the run, records its frames, publishes, records the
/// tables built, and counts `served`, stamping the commit's and the serve's
/// ends between.
#[test]
fn a_serve_commits_charges_publishes_and_counts_served() {
    let mut ops = RecordingServe::new(Ok(Some(COST)), Some(1));
    assert_eq!(
        serve(SERVE, &mut ops),
        (
            LargeServe::Served,
            std::vec![
                Call::Commit(512),
                Call::Pages(COST),
                Call::Stamp(FaultStamp::CommitEnded),
                Call::Publish(SLOT, 2),
                Call::Tables(1),
                Call::Stamp(FaultStamp::ServeEnded),
                Call::Count(LargeCount::Served),
            ]
        )
    );
}

/// I4: a serve whose publish fails keeps the run committed and charged,
/// records no tables, counts nothing, and is `Unpublished`.
#[test]
fn a_serve_whose_publish_fails_stays_charged_and_records_no_tables() {
    let mut ops = RecordingServe::new(Ok(Some(COST)), None);
    assert_eq!(
        serve(SERVE, &mut ops),
        (
            LargeServe::Unpublished,
            std::vec![
                Call::Commit(512),
                Call::Pages(COST),
                Call::Stamp(FaultStamp::CommitEnded),
                Call::Publish(SLOT, 2),
            ]
        )
    );
}

/// A serve whose commit finds a page committed records nothing, publishes
/// nothing, and counts `committed`.
#[test]
fn a_serve_whose_slot_was_committed_falls_and_counts_committed() {
    let mut ops = RecordingServe::new(Ok(None), Some(2));
    assert_eq!(
        serve(SERVE, &mut ops),
        (
            LargeServe::Fell,
            std::vec![
                Call::Commit(512),
                Call::Count(LargeCount::Fell(LargeFallback::Committed)),
            ]
        )
    );
}

/// A serve whose commit is refused a frame records nothing, publishes
/// nothing, and counts `block`.
#[test]
fn a_serve_whose_commit_is_refused_falls_and_counts_block() {
    let mut ops = RecordingServe::new(Err(()), Some(2));
    assert_eq!(
        serve(SERVE, &mut ops),
        (
            LargeServe::Fell,
            std::vec![
                Call::Commit(512),
                Call::Count(LargeCount::Fell(LargeFallback::Block)),
            ]
        )
    );
}

/// Decision 6: a map commits nothing and records no pages; it publishes,
/// records the tables built and counts `mapped`.
#[test]
fn a_map_publishes_without_committing_and_counts_mapped() {
    let mut ops = RecordingServe::new(Ok(Some(COST)), Some(1));
    assert_eq!(
        serve(MAP, &mut ops),
        (
            LargeServe::Mapped,
            std::vec![
                Call::Publish(SLOT, 1),
                Call::Tables(1),
                Call::Stamp(FaultStamp::ServeEnded),
                Call::Count(LargeCount::Mapped),
            ]
        )
    );
}

/// A map whose publish fails took nothing: nothing recorded or counted.
#[test]
fn a_map_whose_publish_fails_falls_with_nothing_recorded() {
    let mut ops = RecordingServe::new(Ok(Some(COST)), None);
    assert_eq!(
        serve(MAP, &mut ops),
        (LargeServe::Fell, std::vec![Call::Publish(SLOT, 1)])
    );
}

/// A fallback counts its reason and nothing else; a skip does nothing.
#[test]
fn a_fallback_only_counts_and_a_skip_does_nothing() {
    for why in [
        LargeFallback::Block,
        LargeFallback::Quota,
        LargeFallback::Committed,
        LargeFallback::Tables,
        LargeFallback::Shape,
    ] {
        let mut ops = RecordingServe::new(Ok(Some(COST)), Some(2));
        assert_eq!(
            serve(LargePlan::Fall(why), &mut ops),
            (
                LargeServe::Fell,
                std::vec![Call::Count(LargeCount::Fell(why))]
            ),
            "{why:?}"
        );
    }
    let mut ops = RecordingServe::new(Ok(Some(COST)), Some(2));
    assert_eq!(
        serve(LargePlan::Skip, &mut ops),
        (LargeServe::Fell, std::vec![])
    );
}

/// A call [`publish_with_candidates`] made of its operations. Candidates
/// are numbered from 1 in the order they were prepared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidateCall {
    Prepare(TableLevel),
    /// The publish, with the candidates it was handed.
    Publish([Option<u32>; 3]),
    Recycle(u32),
}

/// Candidates that are refused from the `refuse_at`th prepare on (counted
/// from 0), and a publish that takes its first `takes` candidates or, when
/// `None`, is refused and takes none.
struct RecordingCandidates {
    refuse_at: Option<usize>,
    takes: Option<usize>,
    prepared: u32,
    calls: Vec<CandidateCall>,
}

impl RecordingCandidates {
    fn new(refuse_at: Option<usize>, takes: Option<usize>) -> Self {
        Self {
            refuse_at,
            takes,
            prepared: 0,
            calls: Vec::new(),
        }
    }
}

impl LeafCandidates for RecordingCandidates {
    type Candidate = u32;

    fn prepare(&mut self, level: TableLevel) -> Option<u32> {
        self.calls.push(CandidateCall::Prepare(level));
        if self.refuse_at == usize::try_from(self.prepared).ok() {
            return None;
        }
        self.prepared += 1;
        Some(self.prepared)
    }

    fn publish(&mut self, candidates: &mut [Option<u32>; 3]) -> bool {
        self.calls.push(CandidateCall::Publish(*candidates));
        let Some(takes) = self.takes else {
            return false;
        };
        for candidate in candidates.iter_mut().filter(|c| c.is_some()).take(takes) {
            *candidate = None;
        }
        true
    }

    fn recycle(&mut self, candidate: u32) {
        self.calls.push(CandidateCall::Recycle(candidate));
    }
}

/// A case of a large leaf's publish: its name, the tables asked, how the
/// candidates or the publish answer, what is expected, and the calls made.
type PublishCase<'a, T> = (&'a str, u64, Option<usize>, T, &'a [CandidateCall]);

/// The levels each table count asks for: none, the PD, the PDPT then the
/// PD; above 2 refused.
#[test]
fn a_large_leaf_asks_for_the_lowest_missing_levels() {
    assert_eq!(large_leaf_levels(0), Some(&[][..]));
    assert_eq!(large_leaf_levels(1), Some(&[TableLevel::Pd][..]));
    assert_eq!(
        large_leaf_levels(2),
        Some(&[TableLevel::Pdpt, TableLevel::Pd][..])
    );
    assert_eq!(large_leaf_levels(3), None);
    assert_eq!(large_leaf_levels(u64::MAX), None);
}

/// A publish with each table count: a candidate prepared for each level
/// asked, the publish handed them in order, the tables built counted by
/// what it took, and every candidate it left recycled.
#[test]
fn a_large_leaf_publish_builds_what_it_takes_and_recycles_the_rest() {
    use CandidateCall::{Prepare, Publish, Recycle};
    use TableLevel::{Pd, Pdpt};
    let cases: &[PublishCase<Option<u64>>] = &[
        (
            "no table",
            0,
            Some(0),
            Some(0),
            &[Publish([None, None, None])],
        ),
        (
            "the PD built",
            1,
            Some(1),
            Some(1),
            &[Prepare(Pd), Publish([Some(1), None, None])],
        ),
        (
            "both built",
            2,
            Some(2),
            Some(2),
            &[
                Prepare(Pdpt),
                Prepare(Pd),
                Publish([Some(1), Some(2), None]),
            ],
        ),
        (
            "one of two built, the other recycled",
            2,
            Some(1),
            Some(1),
            &[
                Prepare(Pdpt),
                Prepare(Pd),
                Publish([Some(1), Some(2), None]),
                Recycle(2),
            ],
        ),
        (
            "none of two built",
            2,
            Some(0),
            Some(0),
            &[
                Prepare(Pdpt),
                Prepare(Pd),
                Publish([Some(1), Some(2), None]),
                Recycle(1),
                Recycle(2),
            ],
        ),
    ];
    for (name, tables, takes, expected, calls) in cases {
        let mut ops = RecordingCandidates::new(None, *takes);
        assert_eq!(
            publish_with_candidates(&mut ops, *tables),
            *expected,
            "{name}"
        );
        assert_eq!(ops.calls, *calls, "{name}");
    }
}

/// A publish that fails at each point publishes nothing and recycles every
/// candidate prepared: more than two tables (nothing asked), the first or
/// the second candidate refused, and the publish refused.
#[test]
fn a_large_leaf_publish_that_fails_recycles_every_candidate() {
    use CandidateCall::{Prepare, Publish, Recycle};
    use TableLevel::{Pd, Pdpt};
    let cases: &[PublishCase<Option<usize>>] = &[
        ("three tables", 3, None, Some(3), &[]),
        (
            "the only candidate refused",
            1,
            Some(0),
            Some(1),
            &[Prepare(Pd)],
        ),
        (
            "the first of two refused",
            2,
            Some(0),
            Some(2),
            &[Prepare(Pdpt)],
        ),
        (
            "the second of two refused",
            2,
            Some(1),
            Some(2),
            &[Prepare(Pdpt), Prepare(Pd), Recycle(1)],
        ),
        (
            "the publish refused",
            2,
            None,
            None,
            &[
                Prepare(Pdpt),
                Prepare(Pd),
                Publish([Some(1), Some(2), None]),
                Recycle(1),
                Recycle(2),
            ],
        ),
        (
            "the publish refused with no table",
            0,
            None,
            None,
            &[Publish([None, None, None])],
        ),
    ];
    for (name, tables, refuse_at, takes, calls) in cases {
        let mut ops = RecordingCandidates::new(*refuse_at, *takes);
        assert_eq!(publish_with_candidates(&mut ops, *tables), None, "{name}");
        assert_eq!(ops.calls, *calls, "{name}");
    }
}
