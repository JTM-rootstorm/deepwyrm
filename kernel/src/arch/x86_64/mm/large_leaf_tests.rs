//! DW2 §18.4 step 2: the large user leaf in the host page-table model:
//! mapped, found and cleared through a plan whose leaf is a page
//! directory's, and every shape I1 and I7 refuse.

use super::*;

/// A 2 MiB-aligned user slot and a 2 MiB-aligned run.
const SLOT: u64 = 0x4000_0000;
const RUN: u64 = 0x20_0000;

fn slot() -> VirtualPage {
    VirtualPage::new(SLOT).unwrap()
}

/// An owned root with zeroed candidates for a PDPT and a PD, and the slot
/// mapped by one large leaf of `RUN`.
fn mapped() -> FakeTables {
    let mut tables = FakeTables::owned_root();
    tables.mark_zero_exclusive(&[0x2000, 0x3000]);
    assert_eq!(root().missing_tables_large(&mut tables, slot()), Ok(2));
    root()
        .map_large_page(
            &mut tables,
            slot(),
            RUN,
            MappingPermissions::USER_READ_WRITE,
            &[0x2000, 0x3000],
        )
        .unwrap();
    tables
}

/// A large leaf is built with two tables and one plan of three entries at
/// leaf level 1, invalidating the slot's base; it is found from any page of
/// the slot with its exact entry; the 4 KiB walks still refuse it; and its
/// clear rewrites only its entry, returns its frame and leaves no leaf.
#[test]
fn a_large_leaf_is_mapped_found_and_cleared() {
    let mut tables = mapped();
    let leaf = RUN | PRESENT | WRITABLE | USER | NO_EXECUTE | HUGE;
    assert_eq!(tables.entry(0x3000, slot().index(1)), leaf);
    assert_eq!(
        tables.entry(0x1000, slot().index(3)),
        0x2000 | PRESENT | WRITABLE | USER
    );
    assert_eq!(
        tables.entry(0x2000, slot().index(2)),
        0x3000 | PRESENT | WRITABLE | USER
    );
    assert_eq!(tables.invalidated, [SLOT]);
    assert_eq!(root().missing_tables_large(&mut tables, slot()), Ok(0));

    for address in [SLOT, SLOT + 0x1000, SLOT + LARGE_PAGE_SIZE - 0x1000] {
        let page = VirtualPage::new(address).unwrap();
        assert_eq!(
            root().large_leaf_at(&mut tables, page),
            Ok(Some((FrameAddress(RUN), leaf)))
        );
        // `present_leaf` and the 4 KiB unmap still refuse a PS entry.
        assert_eq!(
            root().present_leaf(&mut tables, page),
            Err(MapError::InvalidPath)
        );
        assert_eq!(
            root().unmap_page(&mut tables, page),
            Err(MapError::InvalidPath)
        );
    }
    // The next slot has no leaf: its PD entry is empty.
    let next = VirtualPage::new(SLOT + LARGE_PAGE_SIZE).unwrap();
    assert_eq!(root().large_leaf_at(&mut tables, next), Ok(None));

    // The CPU's accessed and dirty bits do not stop the clear.
    tables
        .entries
        .insert((0x3000, slot().index(1)), leaf | ACCESSED | DIRTY);
    let entries = tables.entries.clone();
    assert_eq!(
        root().clear_large_page(&mut tables, slot()),
        Ok(FrameAddress(RUN))
    );
    assert_eq!(tables.entry(0x3000, slot().index(1)), 0);
    let changed: Vec<_> = tables
        .entries
        .iter()
        .filter(|(location, value)| entries.get(location) != Some(value))
        .collect();
    assert_eq!(changed, [(&(0x3000, slot().index(1)), &0)]);
    assert_eq!(tables.invalidated, [SLOT, SLOT]);
    assert_eq!(root().large_leaf_at(&mut tables, slot()), Ok(None));
    assert_eq!(
        root().clear_large_page(&mut tables, slot()),
        Err(MapError::MissingMapping)
    );
}

/// I1 and I7 at the writer: only a user, non-executable, write-back large
/// leaf at a 2 MiB page of the user half, over a 2 MiB-aligned run inside
/// the physical limit with no table of its path inside it, into an empty
/// page-directory entry. Nothing is written on a refusal.
#[test]
fn a_large_leaf_of_any_other_shape_is_refused() {
    let map = |tables: &mut FakeTables, page: u64, run: u64, permissions, candidates: &[u64]| {
        root().map_large_page(
            tables,
            VirtualPage::new(page).unwrap(),
            run,
            permissions,
            candidates,
        )
    };
    let read_execute = MappingPermissions {
        user: true,
        readable: true,
        writable: false,
        executable: true,
        uncached: false,
    };
    let uncached = MappingPermissions {
        uncached: true,
        ..MappingPermissions::USER_READ_WRITE
    };
    let fresh = || {
        let mut tables = FakeTables::owned_root();
        tables.mark_zero_exclusive(&[0x2000, 0x3000]);
        tables
    };
    let rw = MappingPermissions::USER_READ_WRITE;
    type Case = (u64, u64, MappingPermissions, &'static [u64], MapError<()>);
    let cases: [Case; 9] = [
        // Executable or uncached (I1).
        (
            SLOT,
            RUN,
            read_execute,
            &[0x2000, 0x3000],
            MapError::UnsupportedPermission,
        ),
        (
            SLOT,
            RUN,
            uncached,
            &[0x2000, 0x3000],
            MapError::UnsupportedPermission,
        ),
        // Kernel half, or a supervisor leaf (I7).
        (
            0xffff_8000_0000_0000,
            RUN,
            MappingPermissions::KERNEL_READ_WRITE,
            &[0x2000, 0x3000],
            MapError::UserKernelSplit,
        ),
        (
            0xffff_8000_0000_0000,
            RUN,
            rw,
            &[0x2000, 0x3000],
            MapError::UserKernelSplit,
        ),
        // Not a slot's base page.
        (
            SLOT + 0x1000,
            RUN,
            rw,
            &[0x2000, 0x3000],
            MapError::UnsupportedPermission,
        ),
        // A run that is not 2 MiB-aligned, or runs past the limit.
        (
            SLOT,
            RUN + 0x1000,
            rw,
            &[0x2000, 0x3000],
            MapError::InvalidPath,
        ),
        (
            SLOT,
            (1 << 40) - 0x1000,
            rw,
            &[0x2000, 0x3000],
            MapError::InvalidPath,
        ),
        // A candidate table inside the run, or three candidates.
        (
            SLOT,
            RUN,
            rw,
            &[0x2000, RUN + 0x5000],
            MapError::InvalidPath,
        ),
        (
            SLOT,
            RUN,
            rw,
            &[0x2000, 0x3000, 0x6000],
            MapError::InvalidPath,
        ),
    ];
    for (page, run, permissions, candidates, error) in cases {
        let mut tables = fresh();
        assert_eq!(
            map(&mut tables, page, run, permissions, candidates),
            Err(error),
            "page {page:#x} run {run:#x}"
        );
        assert!(tables.entries.is_empty());
    }

    // An existing page table in the slot's entry: the slot is taken.
    let mut tables = FakeTables::owned_root();
    tables.mark_zero_exclusive(&[0x2000, 0x3000, 0x4000]);
    root()
        .map_page(&mut tables, slot(), 0x9000, rw, &[0x2000, 0x3000, 0x4000])
        .unwrap();
    let entries = tables.entries.clone();
    assert_eq!(
        map(&mut tables, SLOT, RUN, rw, &[]),
        Err(MapError::ExistingMapping)
    );
    assert_eq!(tables.entries, entries);
    // A large leaf there already: also taken.
    let mut tables = mapped();
    assert_eq!(
        map(&mut tables, SLOT, 0x40_0000, rw, &[]),
        Err(MapError::ExistingMapping)
    );
    // An existing table of the path inside the run.
    let mut tables = FakeTables::owned_root();
    tables.claimed.insert(RUN + 0x2000);
    tables.entries.insert(
        (0x1000, slot().index(3)),
        (RUN + 0x2000) | PRESENT | WRITABLE | USER,
    );
    tables.mark_zero_exclusive(&[0x3000]);
    assert_eq!(
        map(&mut tables, SLOT, RUN, rw, &[0x3000]),
        Err(MapError::InvalidPath)
    );
}

/// `decode_large_leaf` (I1, I7): present, PS, user, no-execute, not global,
/// write-back, PAT clear, 2 MiB-aligned, inside the limit; anything else is
/// refused. `large_leaf_at` refuses such an entry in the page directory,
/// refuses a PS entry in a PDPT, and does not read the kernel half.
#[test]
fn only_a_valid_large_user_leaf_decodes() {
    let limit = root().physical_limit();
    let good = RUN | PRESENT | WRITABLE | USER | NO_EXECUTE | HUGE;
    assert_eq!(decode_large_leaf(good, limit), Ok(FrameAddress(RUN)));
    assert_eq!(
        decode_large_leaf(good & !WRITABLE | ACCESSED | DIRTY, limit),
        Ok(FrameAddress(RUN))
    );
    for bad in [
        good & !PRESENT,
        good & !HUGE,
        good & !USER,
        good & !NO_EXECUTE,
        good | GLOBAL,
        good | WRITE_THROUGH,
        good | CACHE_DISABLE,
        good | 1 << 12,
        good + 0x1000,
        good + 0x10_0000,
        (good & !RUN) | 1 << 40,
        good & !RUN,
    ] {
        assert_eq!(decode_large_leaf(bad, limit), Err(()), "{bad:#x}");
    }

    let mut tables = mapped();
    tables
        .entries
        .insert((0x3000, slot().index(1)), good | GLOBAL);
    assert_eq!(
        root().large_leaf_at(&mut tables, slot()),
        Err(MapError::InvalidPath)
    );
    assert_eq!(
        root().clear_large_page(&mut tables, slot()),
        Err(MapError::InvalidPath)
    );
    // A PS entry in the PDPT (a 1 GiB leaf) is no large user leaf.
    let mut tables = FakeTables::owned_root();
    tables.claimed.insert(0x2000);
    tables.entries.insert(
        (0x1000, slot().index(3)),
        0x2000 | PRESENT | WRITABLE | USER,
    );
    tables.entries.insert(
        (0x2000, slot().index(2)),
        0x4000_0000 | PRESENT | USER | HUGE,
    );
    assert_eq!(
        root().large_leaf_at(&mut tables, slot()),
        Err(MapError::InvalidPath)
    );
    assert_eq!(
        root().missing_tables_large(&mut tables, slot()),
        Err(MapError::InvalidPath)
    );
    // The kernel half is not read.
    let mut tables = FakeTables::owned_root();
    tables.fail_read = Some((0x1000, 256));
    let kernel = VirtualPage::new(0xffff_8000_0000_0000).unwrap();
    assert_eq!(root().large_leaf_at(&mut tables, kernel), Ok(None));
    assert_eq!(
        root().clear_large_page(&mut tables, kernel),
        Err(MapError::UserKernelSplit)
    );
}

/// The user walk's step at a large leaf: each page of the slot is its own
/// page of the run, at the page's offset in the slot; an entry that is no
/// valid large user leaf gives no frame.
#[test]
fn each_page_of_a_large_leafs_slot_is_its_page_of_the_run() {
    let limit = root().physical_limit();
    let leaf = RUN | PRESENT | USER | NO_EXECUTE | HUGE | ACCESSED;
    for offset in [0, 0x1000, 0x12_3000, LARGE_PAGE_SIZE - 0x1000] {
        let page = VirtualPage::new(SLOT + offset).unwrap();
        assert_eq!(
            large_leaf_page_frame(leaf, page, limit),
            Ok(FrameAddress(RUN + offset))
        );
    }
    for bad in [
        leaf & !USER,
        leaf & !NO_EXECUTE,
        leaf | 1 << 12,
        leaf & !HUGE,
    ] {
        assert_eq!(large_leaf_page_frame(bad, slot(), limit), Err(()));
    }
}

/// A supervisor-only table above a user-half slot (the primordial root
/// keeps the retired AP trampoline's PML4, PDPT and PD entries that way) has
/// no large user leaf below it: `large_leaf_at` answers `None` at each level
/// instead of refusing the path, so a publish over such a slot never fails
/// on it. A user table below a supervisor one is still not read.
#[test]
fn a_supervisor_table_above_a_slot_holds_no_large_leaf() {
    let supervisor = PRESENT | WRITABLE;
    // PML4[0], PDPT[0] and PD[0] supervisor-only, as the trampoline's.
    let mut tables = FakeTables::owned_root();
    tables.entries.insert((0x1000, 0), 0x2000 | supervisor);
    tables.entries.insert((0x2000, 0), 0x3000 | supervisor);
    tables.entries.insert((0x3000, 0), 0x4000 | supervisor);
    for address in [0x10_0000, 0x20_0000, SLOT] {
        let page = VirtualPage::new(address).unwrap();
        assert_eq!(
            root().large_leaf_at(&mut tables, page),
            Ok(None),
            "{address:#x}"
        );
    }
    // A user PML4 entry over a supervisor PDPT entry.
    tables
        .entries
        .insert((0x1000, 0), 0x2000 | supervisor | USER);
    tables
        .entries
        .insert((0x2000, slot().index(2)), 0x3000 | supervisor);
    tables.fail_read = Some((0x3000, slot().index(1)));
    assert_eq!(root().large_leaf_at(&mut tables, slot()), Ok(None));
}
