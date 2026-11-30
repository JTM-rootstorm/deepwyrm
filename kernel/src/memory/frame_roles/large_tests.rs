//! The large run of an on-demand backing (DW2 large-memory plan §18.4
//! step 1): its cost, its all-or-nothing commit, resolution inside it, the
//! split of a partial decommit and its skip, and release across an index
//! that mixes large runs, split runs and single pages. Every test checks
//! the manager's invariants, `check_indexes` among them, after each change.

extern crate std;

use super::super::super::physical::PhysicalAddressLimit;
use super::super::index::INDEX_MAX_LEVELS;
use super::*;
use std::boxed::Box;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::vec::Vec;

const PAGE: u64 = BASE_PAGE_SIZE;
/// What a page that was never zeroed reads as.
const GARBAGE: u64 = 0xdead_beef_0000_0001;
/// A root of three levels: a slot's leaf and its level-1 node are missing
/// in a new backing.
const THREE_LEVELS: u64 = 512 * 512 + 1;
type Manager = FrameRoleManager<8, 64>;

/// Index memory that reads garbage until zeroed, counts zeroings and can
/// fail one.
#[derive(Default)]
struct Model {
    zeroed: Mutex<BTreeSet<u64>>,
    entries: Mutex<BTreeMap<(u64, usize), u64>>,
    zeroes: AtomicU64,
    /// The zeroing, counted from 0, that fails.
    fail_zero_at: Mutex<Option<u64>>,
}

impl IndexMemory for Model {
    fn read(&self, node: u64, entry: usize) -> u64 {
        if let Some(value) = self.entries.lock().unwrap().get(&(node, entry)) {
            return *value;
        }
        if self.zeroed.lock().unwrap().contains(&node) {
            0
        } else {
            GARBAGE
        }
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn write(&self, node: u64, entry: usize, value: u64) {
        assert!(
            self.zeroed.lock().unwrap().contains(&node),
            "an entry is written only into a zeroed node"
        );
        self.entries.lock().unwrap().insert((node, entry), value);
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn zero(&self, page: u64) -> bool {
        let call = self.zeroes.fetch_add(1, Ordering::Relaxed);
        if *self.fail_zero_at.lock().unwrap() == Some(call) {
            return false;
        }
        self.entries
            .lock()
            .unwrap()
            .retain(|(node, _), _| *node != page);
        self.zeroed.lock().unwrap().insert(page);
        true
    }
}

impl Model {
    fn zeroes(&self) -> u64 {
        self.zeroes.load(Ordering::Relaxed)
    }

    fn fail_zero_after(&self, calls: u64) {
        *self.fail_zero_at.lock().unwrap() = Some(self.zeroes() + calls);
    }

    fn is_zeroed(&self, page: u64) -> bool {
        self.zeroed.lock().unwrap().contains(&page)
    }

    #[allow(
        unsafe_code,
        reason = "a test corrupts an index entry the manager owns"
    )]
    fn poke(&self, node: u64, entry: usize, value: u64) {
        // SAFETY: host memory only; the test owns the manager.
        unsafe { self.write(node, entry, value) };
    }
}

/// A grown manager (the buddy allocator) over 4096 pages from page 512,
/// with blocks of order 9 free, and its index memory set.
fn grown() -> (Manager, &'static Model) {
    let limit = PhysicalAddressLimit::new(1_u64 << 40).unwrap();
    let candidate = PageRange::from_page_count(512 * PAGE, 4096, limit).unwrap();
    let allocator = PhysicalFrameAllocator::from_candidates(&[candidate], limit, []).unwrap();
    let mut roles = Manager::new(allocator).unwrap();
    test_support::grow_in_leaked_runs(&mut roles, 1);
    let model: &'static Model = Box::leak(Box::default());
    roles.set_index_memory(model);
    assert!(roles.has_large_block());
    assert_eq!(roles.check_invariants(), Ok(()));
    (roles, model)
}

fn resolve(roles: &Manager, backing: BackingIdentity, page: u64) -> Result<u64, FrameRoleError> {
    roles
        .resolve_object_page(backing, page * PAGE, true)
        .map(|segment| segment.physical_start)
}

fn free_blocks(roles: &Manager) -> Vec<(u64, u32)> {
    roles.allocator.free_blocks().collect()
}

/// The leaf holding object page `page`, which must exist.
fn leaf_of(roles: &Manager, backing: BackingIdentity, page: u64) -> u64 {
    let (steps, _) = roles
        .index_walk(backing.0, page, RootUse::OnDemand)
        .unwrap();
    let deepest = steps.iter().flatten().last().unwrap();
    assert_eq!(deepest.level, 0, "the walk reaches a leaf");
    deepest.node
}

/// Every page of the slot at `first` resolves to its page of the run at
/// `physical`, and through one cursor as well.
fn assert_run_resolves(roles: &Manager, backing: BackingIdentity, first: u64, physical: u64) {
    let mut cursor = BackingCursor::new(backing);
    for offset in 0..LARGE_PAGES {
        let expected = physical + offset * PAGE;
        assert_eq!(resolve(roles, backing, first + offset), Ok(expected));
        assert_eq!(
            roles
                .resolve_at(&mut cursor, (first + offset) * PAGE, true)
                .map(|segment| segment.physical_start),
            Ok(expected)
        );
    }
}

#[test]
fn a_large_commit_resolves_every_page_inside_its_run() {
    let (mut roles, model) = grown();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    let before = roles.available_frames();
    assert_eq!(roles.large_slot_cost(backing, 1024), Ok(Some(512 + 2)));
    let commit = roles.commit_large(backing, 1024).unwrap().unwrap();
    assert_eq!(commit.frames, 512 + 2, "the run and two nodes");
    assert_eq!(roles.available_frames(), before - commit.frames);
    let physical = commit.physical_start;
    assert_eq!(physical % (512 * PAGE), 0, "physically 2 MiB-aligned");
    assert!((0..LARGE_PAGES).all(|offset| model.is_zeroed(physical + offset * PAGE)));
    assert_eq!(roles.check_invariants(), Ok(()));

    assert_run_resolves(&roles, backing, 1024, physical);
    for outside in [1023, 1536] {
        assert_eq!(
            resolve(&roles, backing, outside),
            Err(FrameRoleError::Absent)
        );
    }
    // A page inside the run is committed: it costs nothing and commits to
    // its page of the run.
    assert_eq!(roles.on_demand_commit_cost(backing, 1300), Ok(0));
    assert_eq!(roles.on_demand_commit_range_cost(backing, 1100, 50), Ok(0));
    assert_eq!(
        roles.commit_on_demand_page(backing, 1300),
        Ok(OnDemandCommit {
            physical_start: physical + 276 * PAGE,
            frames: 0
        })
    );
    assert_eq!(
        roles.large_run_at(backing, 1535),
        Ok(Some((physical, 1024)))
    );
    assert_eq!(roles.large_run_at(backing, 1536), Ok(None));
    // The slot is taken: no second commit, and nothing changes.
    assert_eq!(roles.large_slot_cost(backing, 1024), Ok(None));
    assert_eq!(roles.commit_large(backing, 1024), Ok(None));
    // Weight: the root, two nodes, 512 pages; slots: two nodes, one run.
    assert_eq!(roles.on_demand_frames(backing), Ok(1 + 2 + 512));
    assert_eq!(roles.index_count(backing.0, RootUse::OnDemand), Ok(3));
    assert_eq!(roles.available_frames(), before - commit.frames);
    assert_eq!(roles.check_invariants(), Ok(()));

    // A single page beside it shares its level-1 node.
    let single = roles.commit_on_demand_page(backing, 600).unwrap();
    assert_eq!(single.frames, 2, "a leaf and the page");
    assert_eq!(roles.on_demand_frames(backing), Ok(1 + 3 + 513));
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.available_frames(), before + 1);
    assert_eq!(roles.check_invariants(), Ok(()));
}

#[test]
fn a_large_slot_costs_its_pages_and_missing_nodes_or_nothing_once_its_leaf_is_used() {
    let (mut roles, _) = grown();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    assert_eq!(roles.large_slot_cost(backing, 0), Ok(Some(514)));
    // Misaligned, or not wholly inside the object: refused.
    for first in [1, 511, 512 * 512, THREE_LEVELS] {
        assert_eq!(
            roles.large_slot_cost(backing, first),
            Err(FrameRoleError::WrongRole),
            "slot at {first}"
        );
    }
    assert_eq!(roles.large_slot_cost(backing, 512 * 511), Ok(Some(514)));

    // One committed page: its slot is not free; the next slot lacks only
    // its leaf.
    roles.commit_on_demand_page(backing, 5).unwrap();
    assert_eq!(roles.large_slot_cost(backing, 0), Ok(None));
    assert_eq!(roles.commit_large(backing, 0), Ok(None));
    assert_eq!(roles.large_slot_cost(backing, 512), Ok(Some(513)));
    assert_eq!(roles.check_invariants(), Ok(()));

    // The page decommitted, its leaf stays and is empty: the run alone.
    assert_eq!(
        roles.decommit_on_demand_range(backing, 5, 6, 16),
        Ok((6, 1, 1))
    );
    assert_eq!(roles.on_demand_frames(backing), Ok(1 + 2));
    assert_eq!(roles.large_slot_cost(backing, 0), Ok(Some(512)));
    let commit = roles.commit_large(backing, 0).unwrap().unwrap();
    assert_eq!(commit.frames, 512);
    assert_eq!(roles.on_demand_frames(backing), Ok(1 + 2 + 512));
    assert_eq!(roles.check_invariants(), Ok(()));

    // A root that is its own leaf: an object of one slot.
    let small = roles.allocate_on_demand_backing(512).unwrap();
    assert_eq!(roles.large_slot_cost(small.identity(), 0), Ok(Some(512)));
    let short = roles.allocate_on_demand_backing(511).unwrap();
    assert_eq!(
        roles.large_slot_cost(short.identity(), 0),
        Err(FrameRoleError::WrongRole)
    );

    // An eager backing has no large slot.
    let allocation = roles.allocate_backing(4).unwrap();
    #[allow(
        unsafe_code,
        reason = "the host model never dereferences synthetic physical memory"
    )]
    // SAFETY: the host model never dereferences the synthetic runs.
    let eager = unsafe { roles.assume_backing_zeroed(allocation) }.unwrap();
    assert_eq!(
        roles.large_slot_cost(eager.identity(), 0),
        Err(FrameRoleError::WrongRole)
    );
    roles.cancel_object_backing(eager).unwrap();
    roles.cancel_object_backing(short).unwrap();
    roles.cancel_object_backing(small).unwrap();
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
}

#[test]
fn a_large_commit_is_all_or_nothing() {
    let (mut roles, model) = grown();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    let before = roles.available_frames();
    let blocks = free_blocks(&roles);
    let unchanged = |roles: &Manager| {
        assert_eq!(roles.available_frames(), before);
        assert_eq!(free_blocks(roles), blocks);
        assert_eq!(roles.on_demand_frames(backing), Ok(1));
        assert_eq!(roles.index_count(backing.0, RootUse::OnDemand), Ok(0));
        assert_eq!(roles.large_slot_cost(backing, 0), Ok(Some(514)));
        assert_eq!(resolve(roles, backing, 0), Err(FrameRoleError::Absent));
        assert_eq!(roles.check_invariants(), Ok(()));
    };

    // The second node cannot be taken: the first is given back.
    model.fail_zero_after(1);
    assert_eq!(
        roles.commit_large(backing, 0),
        Err(FrameRoleError::InitializationFailed)
    );
    unchanged(&roles);

    // The run's zeroing fails at its 100th page: both nodes and the run go
    // back.
    model.fail_zero_after(2 + 99);
    assert_eq!(
        roles.commit_large(backing, 0),
        Err(FrameRoleError::InitializationFailed)
    );
    unchanged(&roles);

    // No block of order 9 is free: the nodes go back.
    let mut held = Vec::new();
    while roles.has_large_block() {
        held.push(roles.allocate(512).unwrap());
    }
    let before_held = roles.available_frames();
    let blocks_held = free_blocks(&roles);
    assert_eq!(
        roles.commit_large(backing, 0),
        Err(FrameRoleError::Physical(
            PhysicalMemoryError::NoFramesAvailable
        ))
    );
    assert_eq!(roles.available_frames(), before_held);
    assert_eq!(free_blocks(&roles), blocks_held);
    assert_eq!(roles.on_demand_frames(backing), Ok(1));
    assert_eq!(roles.check_invariants(), Ok(()));
    for grant in held {
        roles.cancel_allocation(grant).unwrap();
    }
    unchanged(&roles);

    // With nothing failing, the same commit succeeds.
    let commit = roles.commit_large(backing, 0).unwrap().unwrap();
    assert_eq!(roles.available_frames(), before - commit.frames);
    assert_run_resolves(&roles, backing, 0, commit.physical_start);
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.available_frames(), before + 1);
}

#[test]
fn a_split_then_a_three_page_decommit_frees_three_pages_and_keeps_the_rest() {
    let (mut roles, _) = grown();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    let commit = roles.commit_large(backing, 1024).unwrap().unwrap();
    let physical = commit.physical_start;
    let weight = roles.on_demand_frames(backing).unwrap();
    assert_eq!(weight, 1 + 2 + 512);
    let available = roles.available_frames();

    assert_eq!(
        roles.decommit_on_demand_range(backing, 1030, 1033, 4096),
        Ok((1033, 3, 4)),
        "one visit for the split, one for each page"
    );
    assert_eq!(
        roles.large_counts(),
        LargeCounts {
            split: 1,
            split_skipped: 0
        }
    );
    assert_eq!(roles.on_demand_frames(backing), Ok(weight - 3));
    assert_eq!(roles.available_frames(), available + 3);
    assert_eq!(
        roles.index_count(backing.0, RootUse::OnDemand),
        Ok(2 + 509),
        "two nodes and 509 single pages"
    );
    assert_eq!(roles.check_invariants(), Ok(()));
    for page in 1024..1536 {
        let expected = if (1030..1033).contains(&page) {
            Err(FrameRoleError::Absent)
        } else {
            Ok(physical + (page - 1024) * PAGE)
        };
        assert_eq!(resolve(&roles, backing, page), expected, "page {page}");
    }
    assert_eq!(roles.large_run_at(backing, 1024), Ok(None));
    assert_eq!(roles.large_slot_cost(backing, 1024), Ok(None));

    // The same pages committed one by one weigh the same.
    let reference = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    for page in (1024..1536).filter(|page| !(1030..1033).contains(page)) {
        roles
            .commit_on_demand_page(reference.identity(), page)
            .unwrap();
    }
    assert_eq!(
        roles.on_demand_frames(reference.identity()),
        roles.on_demand_frames(backing)
    );

    // A decommit of budget one splits first and frees nothing; the next
    // frees a page of the split run.
    let second = roles.commit_large(backing, 2048).unwrap().unwrap();
    let weight = roles.on_demand_frames(backing).unwrap();
    assert_eq!(
        roles.decommit_on_demand_range(backing, 2048, 2050, 1),
        Ok((2048, 0, 1))
    );
    assert_eq!(roles.large_counts().split, 2);
    assert_eq!(roles.on_demand_frames(backing), Ok(weight));
    assert_eq!(roles.check_invariants(), Ok(()));
    assert_eq!(
        roles.decommit_on_demand_range(backing, 2048, 2050, 1),
        Ok((2049, 1, 1))
    );
    assert_eq!(roles.on_demand_frames(backing), Ok(weight - 1));
    assert_eq!(
        resolve(&roles, backing, 2049),
        Ok(second.physical_start + PAGE)
    );
    assert_eq!(roles.check_invariants(), Ok(()));

    roles.cancel_object_backing(reference).unwrap();
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
}

#[test]
fn a_decommit_covering_a_large_run_frees_it_whole_in_one_visit() {
    let (mut roles, _) = grown();
    let grant = roles.allocate_on_demand_backing(2048).unwrap();
    let backing = grant.identity();
    let before = roles.available_frames();
    let commit = roles.commit_large(backing, 512).unwrap().unwrap();
    assert_eq!(commit.frames, 513, "the run and its leaf");
    assert_eq!(
        roles.decommit_on_demand_range(backing, 512, 1024, 1),
        Ok((1024, 512, 1))
    );
    assert_eq!(roles.large_counts(), LargeCounts::default());
    assert_eq!(roles.available_frames(), before - 1, "the leaf stays");
    assert_eq!(roles.on_demand_frames(backing), Ok(2));
    assert_eq!(resolve(&roles, backing, 700), Err(FrameRoleError::Absent));
    assert_eq!(roles.large_slot_cost(backing, 512), Ok(Some(512)));
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.available_frames(), before + 1);
}

#[test]
fn a_split_without_free_slots_skips_the_run_and_counts_it() {
    let (mut roles, _) = grown();
    let grant = roles.allocate_on_demand_backing(1024).unwrap();
    let backing = grant.identity();
    let commit = roles.commit_large(backing, 0).unwrap().unwrap();
    let weight = roles.on_demand_frames(backing).unwrap();
    let available = roles.available_frames();

    // 510 free slots, one short.
    let free_slots = roles.free_slot_count;
    assert!(free_slots >= 511);
    roles.free_slot_count = 510;
    assert_eq!(
        roles.decommit_on_demand_range(backing, 3, 6, 4096),
        Ok((6, 0, 1)),
        "the run is passed over whole"
    );
    assert_eq!(roles.split_large(backing, 0), Ok(false));
    roles.free_slot_count = free_slots;
    assert_eq!(
        roles.large_counts(),
        LargeCounts {
            split: 0,
            split_skipped: 2
        }
    );
    assert_eq!(roles.on_demand_frames(backing), Ok(weight));
    assert_eq!(roles.available_frames(), available);
    assert_eq!(
        roles.large_run_at(backing, 4),
        Ok(Some((commit.physical_start, 0)))
    );
    assert_run_resolves(&roles, backing, 0, commit.physical_start);
    assert_eq!(roles.check_invariants(), Ok(()));

    // With the slots, the split happens and the run is single pages.
    assert_eq!(
        roles.split_large(backing, 1),
        Err(FrameRoleError::WrongRole)
    );
    assert_eq!(
        roles.split_large(backing, 512),
        Err(FrameRoleError::WrongRole)
    );
    assert_eq!(roles.split_large(backing, 0), Ok(true));
    assert_eq!(
        roles.split_large(backing, 0),
        Err(FrameRoleError::WrongRole)
    );
    assert_eq!(roles.large_counts().split, 1);
    assert_eq!(roles.on_demand_frames(backing), Ok(weight));
    assert_eq!(roles.index_count(backing.0, RootUse::OnDemand), Ok(1 + 512));
    assert_run_resolves(&roles, backing, 0, commit.physical_start);
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
}

#[test]
fn the_invariant_check_refuses_a_large_leaf_that_is_not_whole() {
    let (mut roles, model) = grown();
    let grant = roles.allocate_on_demand_backing(2048).unwrap();
    let backing = grant.identity();
    roles.commit_large(backing, 1024).unwrap().unwrap();
    let leaf = leaf_of(&roles, backing, 1024);
    let raw = model.read(leaf, 0);
    for entry in [0, 7, 511] {
        model.poke(leaf, entry, 0);
        assert_eq!(
            roles.check_invariants(),
            Err(FrameRoleError::InvariantViolation),
            "entry {entry} cleared"
        );
        model.poke(leaf, entry, raw);
        assert_eq!(roles.check_invariants(), Ok(()));
    }
    roles.cancel_object_backing(grant).unwrap();
}

/// Release in steps of `budget` across an index of large runs, a split
/// run and single pages, with a root that is its own leaf beside it.
fn release_mixed(budget: u64) {
    let (mut roles, _) = grown();
    let before = roles.available_frames();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    roles.commit_large(backing, 0).unwrap().unwrap();
    roles.commit_on_demand_page(backing, 600).unwrap();
    roles.commit_on_demand_page(backing, 601).unwrap();
    roles.commit_large(backing, 1024).unwrap().unwrap();
    assert_eq!(roles.split_large(backing, 1024), Ok(true));
    roles.commit_large(backing, 2048).unwrap().unwrap();
    roles
        .commit_on_demand_page(backing, THREE_LEVELS - 1)
        .unwrap();
    let small = roles.allocate_on_demand_backing(512).unwrap();
    roles.commit_large(small.identity(), 0).unwrap().unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));

    for (grant, pages) in [(grant, THREE_LEVELS), (small, 512)] {
        let backing = grant.identity();
        let weight = roles.on_demand_frames(backing).unwrap();
        let mut cursor = 0;
        let mut freed = 0;
        while cursor < pages {
            let (next, pages_freed, visited) =
                roles.release_index_step(backing, cursor, budget).unwrap();
            assert!(next > cursor || visited > 0, "a step makes progress");
            assert!(visited <= budget + u64::from(INDEX_MAX_LEVELS - 1));
            cursor = next;
            freed += pages_freed;
            // The index check after each step; the whole check (quadratic
            // in the live slots) once the backing is released.
            assert_eq!(roles.check_indexes(), Ok(()), "budget {budget}");
        }
        assert_eq!(roles.check_invariants(), Ok(()));
        assert_eq!(freed, weight - 1, "every frame but the root");
        assert_eq!(roles.on_demand_frames(backing), Ok(1));
        roles.cancel_object_backing(grant).unwrap();
        assert_eq!(roles.check_invariants(), Ok(()));
    }
    assert_eq!(roles.available_frames(), before);
}

#[test]
fn release_steps_free_a_mixed_index_whole_at_every_budget() {
    for budget in [1, 2, 7, 512, 4096] {
        release_mixed(budget);
    }
}

#[test]
fn a_whole_release_frees_large_runs_once() {
    let (mut roles, _) = grown();
    let before = roles.available_frames();
    let grant = roles.allocate_on_demand_backing(THREE_LEVELS).unwrap();
    let backing = grant.identity();
    roles.commit_large(backing, 0).unwrap().unwrap();
    roles.commit_large(backing, 512).unwrap().unwrap();
    assert_eq!(roles.split_large(backing, 512), Ok(true));
    roles.commit_on_demand_page(backing, 5000).unwrap();
    let small = roles.allocate_on_demand_backing(512).unwrap();
    roles.commit_large(small.identity(), 0).unwrap().unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(grant).unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
    roles.cancel_object_backing(small).unwrap();
    assert_eq!(roles.check_invariants(), Ok(()));
    assert_eq!(roles.available_frames(), before);
}
