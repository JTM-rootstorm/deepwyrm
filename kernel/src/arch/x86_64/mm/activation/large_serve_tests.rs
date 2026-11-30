//! DW2 §18.4 step 3: the 2 MiB serve's decision and decision 7's clip, as
//! tables of cases. The live serve that acts on the decision (commit,
//! charge, publish) runs only in the kernel; its journal half is tested in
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
