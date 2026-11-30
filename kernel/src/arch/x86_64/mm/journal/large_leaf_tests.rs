//! DW2 §18.4 step 2: the journal's large plan and every publish that meets
//! a large leaf. No production path makes one yet, so these tests write
//! one through the journal as the large serve will (`map_large`), over a
//! run committed by `commit_large`.
//!
//! Checked: a large plan is refused unless it is the authorised run's leaf
//! in a page directory of this root (I1, I7); a touch finds exactly its
//! mapping's large leaf; a partial or whole unmap or protect clears it in
//! its own journal and changes nothing else (I2), with a pin anywhere in
//! the slot refusing it; a whole-mapping unmap clears it with no candidate
//! (I6); an undone batched publish leaves it cleared; two address spaces
//! hold their own leaves of one run.

use super::super::super::{LARGE_PAGE_SIZE, MapError, MutationPlan};
use super::*;
use crate::memory::address_region::{AddressRegion, AddressSpaceTransactionError, Mapping};
use crate::memory::frame_roles::{
    BackingIdentity, IndexMemory, synthetic_grown_frame_role_manager,
};
use crate::memory::user_range::{EmptyAddressRule, UserAccess, UserAddressSpace, UserRange};
use crate::memory::usercopy::{UserPinError, UserPinTracker};
use crate::object::InternalRef;
use std::boxed::Box;
use std::collections::BTreeSet;
use std::sync::Mutex;

const PAGE: u64 = BASE_PAGE_SIZE;
const LARGE_PAGES: u64 = 512;
/// One mapping of a three-slot on-demand object, from a 2 MiB boundary.
const START: u64 = 0x4000_0000;
const SLOTS: u64 = 3;
const PAGES: u64 = SLOTS * LARGE_PAGES;
const SPAN: u64 = PAGES * PAGE;
const ENTRIES: usize = 64;

type Roles = FrameRoleManager<8, 64>;
type Publisher<'a, T, const E: usize> = X86AddressSpacePublisher<'a, T, 8, 64, 3, E, 16>;
type Pins = UserPinTracker<4>;

const fn slot(index: u64) -> u64 {
    START + index * LARGE_PAGE_SIZE
}

/// Index pages as physical memory, zero once zeroed.
#[derive(Default)]
struct Model {
    zeroed: Mutex<BTreeSet<u64>>,
    entries: Mutex<BTreeMap<(u64, usize), u64>>,
}

impl IndexMemory for Model {
    fn read(&self, node: u64, entry: usize) -> u64 {
        let entries = self.entries.lock().unwrap();
        match entries.get(&(node, entry)) {
            Some(value) => *value,
            None if self.zeroed.lock().unwrap().contains(&node) => 0,
            None => panic!("an index node is read before it is zeroed"),
        }
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn write(&self, node: u64, entry: usize, value: u64) {
        self.entries.lock().unwrap().insert((node, entry), value);
    }

    #[allow(
        unsafe_code,
        reason = "the model implements the trait's unsafe methods"
    )]
    unsafe fn zero(&self, page: u64) -> bool {
        self.entries
            .lock()
            .unwrap()
            .retain(|(node, _), _| *node != page);
        self.zeroed.lock().unwrap().insert(page);
        true
    }
}

/// One Process's view: its root, candidates and region.
struct Space {
    root: TableIdentity,
    page_tables: PageTableRoot,
    candidates: [Option<TableCandidateGrant>; 3],
    region: AddressRegion<4>,
    target: FakeTarget,
}

struct Fixture {
    roles: Roles,
    backing: BackingIdentity,
    registry: ObjectRegistry<1>,
    objects: MemoryObjectAuthority<1, 4>,
    owner: Option<InternalRef>,
    spaces: AddressSpaceAuthority<2, 2>,
    /// The address space every helper uses, and the other one, if made.
    space: Space,
    other: Option<Space>,
}

/// A candidate of `level` for `owner`, zeroed by assertion.
#[allow(unsafe_code, reason = "the host model attests synthetic frame zeroing")]
fn candidate(
    roles: &mut Roles,
    owner: crate::memory::frame_roles::TableOwnerKey,
    level: TableLevel,
) -> TableCandidateGrant {
    let allocation = roles.allocate(1).unwrap();
    // SAFETY: an unused synthetic allocation is zero by construction.
    let zeroed = unsafe { roles.assume_zeroed(allocation) }.unwrap();
    roles.prepare_table(zeroed, owner, level).unwrap()
}

#[allow(
    unsafe_code,
    reason = "the host model attests synthetic frame zeroing and root ownership"
)]
fn new_space(roles: &mut Roles, spaces: &mut AddressSpaceAuthority<2, 2>) -> Space {
    let limit = PhysicalAddressLimit::new(1_u64 << 40).unwrap();
    let owner = roles.create_table_owner().unwrap();
    let allocation = roles.allocate(1).unwrap();
    // SAFETY: an unused synthetic allocation is zero by construction.
    let root = unsafe { roles.assume_zeroed(allocation) }.unwrap();
    let root = roles.prepare_table(root, owner, TableLevel::Pml4).unwrap();
    let root = roles.commit_table(root, None).unwrap();
    // SAFETY: `root` is the committed PML4 this model owns exclusively.
    let page_tables = unsafe {
        PageTableRoot::from_owned_root(
            root.physical_start(),
            PagingCapabilities {
                physical_limit: limit,
            },
        )
    }
    .unwrap();
    let candidates = [TableLevel::Pdpt, TableLevel::Pd, TableLevel::Pt]
        .map(|level| Some(candidate(roles, owner, level)));
    let address_space = spaces.create_address_space().unwrap();
    let region = spaces
        .create_region::<4>(address_space, START, SPAN)
        .unwrap();
    Space {
        root,
        page_tables,
        candidates,
        region,
        target: FakeTarget::default(),
    }
}

impl Fixture {
    /// One address space mapping the whole object read-write at `START`,
    /// nothing committed.
    #[allow(
        unsafe_code,
        reason = "the host model creates the only address-space authority it uses"
    )]
    fn new() -> Self {
        let mut roles = synthetic_grown_frame_role_manager::<8, 64>(0x20_0000, 8192);
        roles.set_index_memory(Box::leak(Box::<Model>::default()));
        assert!(roles.has_large_block());
        let grant = roles.allocate_on_demand_backing(PAGES).unwrap();
        let backing = grant.identity();
        let mut registry = ObjectRegistry::<1>::new();
        let creation = registry.create(DW_OBJECT_TYPE_MEMORY_OBJECT).unwrap();
        let mut objects = MemoryObjectAuthority::<1, 4>::new();
        objects
            .grant_backing(
                &creation,
                grant,
                SPAN,
                MemoryObjectKind::OnDemand,
                Protection::READ_WRITE,
            )
            .unwrap();
        let owner = registry.creation_into_internal(creation).unwrap();
        // SAFETY: this model creates the only address-space authority it uses.
        let mut spaces = unsafe { AddressSpaceAuthority::<2, 2>::new() };
        let space = new_space(&mut roles, &mut spaces);
        let mut fixture = Self {
            roles,
            backing,
            registry,
            objects,
            owner: Some(owner),
            spaces,
            space,
            other: None,
        };
        fixture.map();
        fixture
    }

    /// A second address space mapping the object at `START` too.
    fn add_space(&mut self) {
        let space = new_space(&mut self.roles, &mut self.spaces);
        self.other = Some(space);
        self.swap_space();
        self.map();
        self.swap_space();
    }

    fn swap_space(&mut self) {
        core::mem::swap(
            &mut self.space,
            self.other.as_mut().expect("a second space"),
        );
    }

    /// The publisher of `space`'s root and region over `target`: it
    /// borrows the root's tables and candidates, and only reads the
    /// region's keys.
    #[allow(
        unsafe_code,
        reason = "the keys were issued for the root and region this binds"
    )]
    fn publisher<'a, T: AtomicPageTableTarget<Error: core::fmt::Debug>, const E: usize>(
        roles: &'a mut Roles,
        root: TableIdentity,
        page_tables: &'a PageTableRoot,
        candidates: &'a mut [Option<TableCandidateGrant>; 3],
        region: &AddressRegion<4>,
        target: &'a mut T,
    ) -> Publisher<'a, T, E> {
        // SAFETY: the keys were issued for the root and region this binds.
        unsafe {
            X86AddressSpacePublisher::new(
                region.address_space_key(),
                region.region_key(),
                page_tables,
                root,
                roles,
                target,
                candidates,
                storage(),
            )
        }
        .unwrap()
    }

    fn map(&mut self) {
        self.map_at(START, 0, SPAN);
    }

    /// Maps `byte_len` bytes of the object from `object_offset` at `at`.
    fn map_at(&mut self, at: u64, object_offset: u64, byte_len: u64) {
        let mut target = core::mem::take(&mut self.space.target);
        let resolved = crate::handle::resolve_test_internal_owner(
            &mut self.registry,
            self.owner.as_ref().expect("an owner to map through"),
            deepwyrm_abi::dw_object_compatible_rights(DW_OBJECT_TYPE_MEMORY_OBJECT),
        );
        let authorization = self
            .space
            .region
            .authorize_map(&self.objects, resolved, Protection::READ_WRITE)
            .unwrap();
        let Space {
            root,
            page_tables,
            candidates,
            region,
            ..
        } = &mut self.space;
        let mut publisher = Self::publisher::<_, ENTRIES>(
            &mut self.roles,
            *root,
            page_tables,
            candidates,
            region,
            &mut target,
        );
        let mapped = region.map(
            &mut self.objects,
            &mut self.registry,
            &mut publisher,
            at,
            authorization,
            object_offset,
            byte_len,
            Protection::READ_WRITE,
        );
        assert!(mapped.is_ok(), "the object maps");
        self.space.target = target;
    }

    /// Unmaps (`None`) or protects `[at, at + byte_len)` through `target`
    /// with a journal of `E` entries.
    fn change_through<T: AtomicPageTableTarget<Error: core::fmt::Debug + Copy>, const E: usize>(
        &mut self,
        target: &mut T,
        at: u64,
        byte_len: u64,
        protection: Option<Protection>,
    ) -> Result<(), X86AddressSpacePublishError<T::Error>> {
        let Space {
            root,
            page_tables,
            candidates,
            region,
            ..
        } = &mut self.space;
        let mut publisher = Self::publisher::<_, E>(
            &mut self.roles,
            *root,
            page_tables,
            candidates,
            region,
            target,
        );
        let changed = match protection {
            None => region.unmap(
                &mut self.objects,
                &mut self.registry,
                &mut publisher,
                at,
                byte_len,
            ),
            Some(protection) => region.protect(
                &mut self.objects,
                &mut self.registry,
                &mut publisher,
                at,
                byte_len,
                protection,
            ),
        };
        match changed {
            Ok(releases) => {
                drop(releases.settle_locally(&mut self.registry));
                Ok(())
            }
            Err(failure) => match failure.error() {
                AddressSpaceTransactionError::Publish(error) => Err(*error),
                other => panic!("change failed outside the publisher: {other:?}"),
            },
        }
    }

    fn change(
        &mut self,
        at: u64,
        byte_len: u64,
        protection: Option<Protection>,
    ) -> Result<(), X86AddressSpacePublishError<()>> {
        let mut target = core::mem::take(&mut self.space.target);
        let result = self.change_through::<_, ENTRIES>(&mut target, at, byte_len, protection);
        self.space.target = target;
        result
    }

    /// Refills this space's candidate pool, one per level.
    fn refill(&mut self) {
        let owner = self.space.root.owner();
        for (slot, level) in [TableLevel::Pdpt, TableLevel::Pd, TableLevel::Pt]
            .into_iter()
            .enumerate()
        {
            if self.space.candidates[slot].is_none() {
                self.space.candidates[slot] = Some(candidate(&mut self.roles, owner, level));
            }
        }
    }

    /// A 4 KiB page committed and touched, as today's serve does.
    fn touch(&mut self, page: u64) -> u64 {
        let frame = self
            .roles
            .commit_on_demand_page(self.backing, page)
            .unwrap()
            .physical_start;
        let address = START + page * PAGE;
        let mapping = self.mapping_at(address);
        let mut target = core::mem::take(&mut self.space.target);
        let Space {
            root,
            page_tables,
            candidates,
            region,
            ..
        } = &mut self.space;
        let published = Self::publisher::<_, ENTRIES>(
            &mut self.roles,
            *root,
            page_tables,
            candidates,
            region,
            &mut target,
        )
        .publish_touched_leaf(&mapping, address);
        self.space.target = target;
        assert_eq!(published, Ok(true));
        self.refill();
        frame
    }

    /// The mapping covering `address`.
    fn mapping_at(&self, address: u64) -> Mapping {
        self.space
            .region
            .mappings()
            .iter()
            .flatten()
            .copied()
            .find(|mapping| {
                mapping.virtual_start() <= address
                    && address - mapping.virtual_start() < mapping.byte_len()
            })
            .expect("a mapping covers the address")
    }

    /// The large leaf of `slot(index)` written as the large serve will:
    /// the slot's run, committed whole if it is not, authorised, its
    /// tables from the pool, one journal. Returns the run.
    fn map_large(&mut self, index: u64) -> u64 {
        let first = index * LARGE_PAGES;
        let run = match self.roles.large_run_at(self.backing, first).unwrap() {
            Some((run, _)) => run,
            None => {
                self.roles
                    .commit_large(self.backing, first)
                    .unwrap()
                    .expect("the slot is empty")
                    .physical_start
            }
        };
        let pool: Vec<(TableLevel, u64)> = self
            .space
            .candidates
            .iter()
            .flatten()
            .map(|candidate| (candidate.level(), candidate.physical_start()))
            .collect();
        let page = VirtualPage::new(slot(index)).unwrap();
        let limit = self.space.page_tables.physical_limit();
        let mut journal = OwnedPageTableJournal::<_, 8, 64, 3, ENTRIES, 16>::new(
            &mut self.space.target,
            storage(),
            &mut self.roles,
            self.space.root,
            limit,
            &mut self.space.candidates,
        )
        .unwrap();
        let missing = self
            .space
            .page_tables
            .missing_tables_large(&mut journal, page)
            .unwrap();
        let tables: Vec<u64> = [TableLevel::Pdpt, TableLevel::Pd][2 - missing..]
            .iter()
            .map(|level| pool.iter().find(|(have, _)| have == level).unwrap().1)
            .collect();
        journal
            .authorize_large_leaf(self.backing, first * PAGE, run)
            .unwrap();
        self.space
            .page_tables
            .map_large_page(
                &mut journal,
                page,
                run,
                MappingPermissions::USER_READ_WRITE,
                &tables,
            )
            .unwrap();
        journal.publish().unwrap();
        self.refill();
        run
    }

    /// The large serve's publish of the slot at `base` (DW2 §18.4 step 3),
    /// through this space's publisher; the pool is refilled after.
    fn publish_large(&mut self, base: u64) -> Result<(), X86AddressSpacePublishError<()>> {
        let mut target = core::mem::take(&mut self.space.target);
        let published = self.publish_large_through(&mut target, base);
        self.space.target = target;
        published
    }

    fn publish_large_through<T: AtomicPageTableTarget<Error: core::fmt::Debug>>(
        &mut self,
        target: &mut T,
        base: u64,
    ) -> Result<(), X86AddressSpacePublishError<T::Error>> {
        let mapping = self.mapping_at(base);
        let Space {
            root,
            page_tables,
            candidates,
            region,
            ..
        } = &mut self.space;
        let published = Self::publisher::<_, ENTRIES>(
            &mut self.roles,
            *root,
            page_tables,
            candidates,
            region,
            target,
        )
        .publish_large_leaf(&mapping, base);
        self.refill();
        published
    }

    /// The candidates left in this space's pool, by level.
    fn pool(&self) -> Vec<TableLevel> {
        self.space
            .candidates
            .iter()
            .flatten()
            .map(TableCandidateGrant::level)
            .collect()
    }

    /// The page-directory entry of `address`'s slot, 0 when it or a table
    /// above it is absent.
    fn directory_entry(&self, address: u64) -> u64 {
        let mask = ((1_u64 << 40) - 1) & !(PAGE - 1);
        let entries = &self.space.target.entries;
        let mut table = self.space.root.physical_start();
        for level in [3_u64, 2] {
            let index = ((address >> (12 + level * 9)) & 0x1ff) as usize;
            table = entries.get(&(table, index)).copied().unwrap_or(0) & mask;
            if table == 0 {
                return 0;
            }
        }
        entries
            .get(&(table, ((address >> 21) & 0x1ff) as usize))
            .copied()
            .unwrap_or(0)
    }

    /// The 4 KiB leaf of `address`, and whether it is writable.
    fn leaf(&self, address: u64) -> Option<(u64, bool)> {
        let mask = ((1_u64 << 40) - 1) & !(PAGE - 1);
        let entry = self.directory_entry(address);
        if entry & super::super::super::HUGE != 0 || entry == 0 {
            return None;
        }
        let leaf = self
            .space
            .target
            .entries
            .get(&(entry & mask, ((address >> 12) & 0x1ff) as usize))
            .copied()?;
        (leaf != 0).then_some((leaf & mask, leaf & 0b10 != 0))
    }

    /// What a touch at `address` finds.
    fn find(&mut self, address: u64) -> Result<Found, X86AddressSpacePublishError<()>> {
        let mapping = self.mapping_at(address);
        let mut target = core::mem::take(&mut self.space.target);
        let Space {
            root,
            page_tables,
            candidates,
            region,
            ..
        } = &mut self.space;
        let found = Self::publisher::<_, ENTRIES>(
            &mut self.roles,
            *root,
            page_tables,
            candidates,
            region,
            &mut target,
        )
        .find_touched_leaf(&mapping, address)
        .map(|found| match found {
            TouchedLeaf::Found(_) => Found::Place,
            TouchedLeaf::MissingTables(tables) => Found::Missing(tables),
            TouchedLeaf::Large { frame, entry } => Found::Large(frame.address(), entry),
        });
        self.space.target = target;
        found
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Found {
    Place,
    Missing(usize),
    Large(u64, u64),
}

const fn large_leaf(run: u64, writable: bool) -> u64 {
    use super::super::super::{HUGE, NO_EXECUTE, PRESENT, USER, WRITABLE};
    run | PRESENT | USER | NO_EXECUTE | HUGE | if writable { WRITABLE } else { 0 }
}

/// A hand-made plan at `address`: the PML4 and PDPT entries this space has
/// there as assertions (`ancestors` of them), then `mutation`, at
/// `leaf_level`, naming `leaf`.
fn plan(
    fixture: &Fixture,
    address: u64,
    ancestors: usize,
    mutation: EntryMutation,
    leaf_level: usize,
    leaf: u64,
) -> MutationPlan {
    let mask = ((1_u64 << 40) - 1) & !(PAGE - 1);
    let mut plan = MutationPlan::empty(
        FrameAddress(fixture.space.root.physical_start()),
        VirtualPage(address),
    );
    plan.leaf_level = leaf_level;
    let mut table = fixture.space.root.physical_start();
    for level in [3_u64, 2].into_iter().take(ancestors) {
        let index = ((address >> (12 + level * 9)) & 0x1ff) as usize;
        let entry = fixture.space.target.entries[&(table, index)];
        plan.push_assertion(EntryAssertion {
            table: FrameAddress(table),
            index,
            expected: entry,
            compare_mask: !super::super::super::ACCESSED,
        });
        table = entry & mask;
    }
    plan.push_mutation(mutation);
    plan.leaf_data = Some(FrameAddress(leaf));
    plan
}

/// The page directory or page table holding `address`'s entry at `level`.
fn table_of(fixture: &Fixture, address: u64, level: u64) -> u64 {
    let mask = ((1_u64 << 40) - 1) & !(PAGE - 1);
    let mut table = fixture.space.root.physical_start();
    for walked in (level + 1..=3).rev() {
        let index = ((address >> (12 + walked * 9)) & 0x1ff) as usize;
        table = fixture.space.target.entries[&(table, index)] & mask;
    }
    table
}

type Journal<'a, 't> = OwnedPageTableJournal<'a, 't, FakeTarget, 8, 64, 3, ENTRIES, 16>;

/// Runs `body` over a fresh journal of this space, which it may publish.
fn with_journal<R>(
    fixture: &mut Fixture,
    body: impl FnOnce(Journal<'_, '_>, &PageTableRoot) -> R,
) -> R {
    let limit = fixture.space.page_tables.physical_limit();
    let journal = OwnedPageTableJournal::<_, 8, 64, 3, ENTRIES, 16>::new(
        &mut fixture.space.target,
        storage(),
        &mut fixture.roles,
        fixture.space.root,
        limit,
        &mut fixture.space.candidates,
    )
    .unwrap();
    body(journal, &fixture.space.page_tables)
}

/// I1 and I7 at the journal: a large plan commits only as the authorised
/// run's leaf in this root's page directory, at a 2 MiB base page, with a
/// valid large leaf. A 4 KiB authorisation does not authorise it, a large
/// one does not authorise a 4 KiB plan, an authorisation must name a run
/// at its first page, and a plan in a page table, in a PDPT, at another
/// level, at a page inside the slot, with an executable leaf, or clearing
/// another run's leaf is refused. Nothing is written by a refusal.
#[test]
fn a_large_plan_commits_only_as_the_authorised_runs_leaf_in_a_page_directory() {
    let mut fixture = Fixture::new();
    let run0 = fixture.map_large(0);
    // Slot 1: a large run with no leaf; slot 2: single pages under a page
    // table.
    let run1 = fixture
        .roles
        .commit_large(fixture.backing, LARGE_PAGES)
        .unwrap()
        .unwrap()
        .physical_start;
    let single = fixture.touch(2 * LARGE_PAGES);
    let directory = table_of(&fixture, slot(1), 1);
    let page_table = table_of(&fixture, slot(2), 0);
    let pdpt = table_of(&fixture, slot(1), 2);
    let pt_candidate = fixture.space.candidates[2]
        .as_ref()
        .unwrap()
        .physical_start();
    let backing = fixture.backing;
    let rw = MappingPermissions::USER_READ_WRITE;
    let refused = Err(MapError::TableClaimRejected);
    let entries = fixture.space.target.entries.clone();

    // A 4 KiB authorisation of the run's first page, a large plan.
    with_journal(&mut fixture, |mut journal, root| {
        journal
            .authorize_leaf(backing, LARGE_PAGES * PAGE, run1)
            .unwrap();
        let page = VirtualPage::new(slot(1)).unwrap();
        assert_eq!(
            root.map_large_page(&mut journal, page, run1, rw, &[]),
            refused
        );
    });
    // A large authorisation, a 4 KiB plan of the same frame.
    with_journal(&mut fixture, |mut journal, root| {
        journal
            .authorize_large_leaf(backing, LARGE_PAGES * PAGE, run1)
            .unwrap();
        let page = VirtualPage::new(slot(1)).unwrap();
        assert_eq!(
            root.map_page(&mut journal, page, run1, rw, &[pt_candidate]),
            refused
        );
    });
    // No authorisation; an authorisation of another run.
    with_journal(&mut fixture, |mut journal, root| {
        let page = VirtualPage::new(slot(1)).unwrap();
        assert_eq!(
            root.map_large_page(&mut journal, page, run1, rw, &[]),
            refused
        );
        journal
            .authorize_large_leaf(backing, LARGE_PAGES * PAGE, run1)
            .unwrap();
        assert_eq!(
            root.map_large_page(&mut journal, page, run0, rw, &[]),
            refused
        );
    });
    // Authorisations that name no run at its first page.
    with_journal(&mut fixture, |mut journal, _| {
        let wrong_role = Err(OwnedPageTableJournalError::FrameRole(
            FrameRoleError::WrongRole,
        ));
        for (offset, physical) in [
            // The next 2 MiB of frames.
            (LARGE_PAGES * PAGE, run1 + LARGE_PAGE_SIZE),
            // A slot of single pages.
            (2 * LARGE_PAGES * PAGE, single),
            // The run's second page.
            ((LARGE_PAGES + 1) * PAGE, run1 + PAGE),
        ] {
            assert_eq!(
                journal.authorize_large_leaf(backing, offset, physical),
                wrong_role,
                "{offset:#x}"
            );
        }
    });

    let mutation = |table: u64, index: usize, expected: u64, replacement: u64| EntryMutation {
        table: FrameAddress(table),
        index,
        expected,
        compare_mask: if replacement == 0 {
            !(super::super::super::ACCESSED | super::super::super::DIRTY)
        } else {
            u64::MAX
        },
        replacement,
        preserve_mask: 0,
    };
    let directory_index = ((slot(1) >> 21) & 0x1ff) as usize;
    let leaf1 = large_leaf(run1, true);
    let hand_made = [
        // In a page table, at leaf level 1.
        plan(
            &fixture,
            slot(2),
            2,
            mutation(page_table, 1, 0, leaf1),
            1,
            run1,
        ),
        // In a page table, at leaf level 0, with a large authorisation.
        {
            let mut plan = plan(&fixture, slot(2) + PAGE, 2, mutation(0, 0, 0, 0), 0, run1);
            plan.mutation_count = 0;
            plan.push_assertion(EntryAssertion {
                table: FrameAddress(table_of(&fixture, slot(2), 1)),
                index: ((slot(2) >> 21) & 0x1ff) as usize,
                expected: fixture.directory_entry(slot(2)),
                compare_mask: !super::super::super::ACCESSED,
            });
            plan.push_mutation(mutation(page_table, 1, 0, leaf1));
            plan
        },
        // In a PDPT, as a leaf-level-1 plan of two entries.
        plan(
            &fixture,
            slot(1),
            1,
            mutation(
                pdpt,
                ((slot(1) >> 30) & 0x1ff) as usize,
                directory | 0x7,
                leaf1,
            ),
            1,
            run1,
        ),
        // In a PDPT, at leaf level 2.
        plan(
            &fixture,
            slot(1),
            1,
            mutation(
                pdpt,
                ((slot(1) >> 30) & 0x1ff) as usize,
                directory | 0x7,
                leaf1,
            ),
            2,
            run1,
        ),
        // At a page inside the slot.
        plan(
            &fixture,
            slot(1) + PAGE,
            2,
            mutation(directory, directory_index, 0, leaf1),
            1,
            run1,
        ),
        // An executable leaf.
        plan(
            &fixture,
            slot(1),
            2,
            mutation(
                directory,
                directory_index,
                0,
                leaf1 & !super::super::super::NO_EXECUTE,
            ),
            1,
            run1,
        ),
        // A global leaf.
        plan(
            &fixture,
            slot(1),
            2,
            mutation(
                directory,
                directory_index,
                0,
                leaf1 | super::super::super::GLOBAL,
            ),
            1,
            run1,
        ),
        // A clear of slot 0's leaf, which names the other run.
        plan(
            &fixture,
            slot(0),
            2,
            mutation(
                directory,
                ((slot(0) >> 21) & 0x1ff) as usize,
                large_leaf(run0, true),
                0,
            ),
            1,
            run1,
        ),
    ];
    for (case, plan) in hand_made.iter().enumerate() {
        with_journal(&mut fixture, |mut journal, _| {
            journal
                .authorize_large_leaf(backing, LARGE_PAGES * PAGE, run1)
                .unwrap();
            assert_eq!(
                journal.commit(plan),
                Err(CommitError::TableClaimRejected),
                "case {case}"
            );
        });
    }
    assert_eq!(fixture.space.target.entries, entries, "a refusal wrote");

    // The same hand-made plan, well formed, commits and publishes.
    let good = plan(
        &fixture,
        slot(1),
        2,
        mutation(directory, directory_index, 0, leaf1),
        1,
        run1,
    );
    with_journal(&mut fixture, |mut journal, _| {
        journal
            .authorize_large_leaf(backing, LARGE_PAGES * PAGE, run1)
            .unwrap();
        journal.commit(&good).unwrap();
        journal.publish().unwrap();
    });
    assert_eq!(fixture.directory_entry(slot(1)), leaf1);
    assert_eq!(fixture.space.target.invalidated.last(), Some(&slot(1)));
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// A touch at any page of a slot with a large leaf finds it as
/// `TouchedLeaf::Large` when it is exactly this mapping's run's leaf,
/// accessed and dirty bits apart; a leaf with other permissions, of other
/// frames, over single pages, or that is no valid large leaf is refused.
#[test]
fn a_touch_finds_exactly_its_mappings_large_leaf() {
    let mut fixture = Fixture::new();
    let run = fixture.map_large(0);
    let leaf = large_leaf(run, true);
    for page in [0, 7, LARGE_PAGES - 1] {
        assert_eq!(
            fixture.find(slot(0) + page * PAGE),
            Ok(Found::Large(run, leaf))
        );
    }
    assert_eq!(fixture.find(slot(1)), Ok(Found::Missing(1)));
    let directory = table_of(&fixture, slot(0), 1);
    let index = ((slot(0) >> 21) & 0x1ff) as usize;
    let set = |fixture: &mut Fixture, entry: u64| {
        fixture
            .space
            .target
            .entries
            .insert((directory, index), entry);
    };
    let accessed = leaf | super::super::super::ACCESSED | super::super::super::DIRTY;
    set(&mut fixture, accessed);
    assert_eq!(
        fixture.find(slot(0) + PAGE),
        Ok(Found::Large(run, accessed))
    );
    let mismatch = Err(X86AddressSpacePublishError::Map(MapError::FrameMismatch));
    // Read-only where the mapping is read-write; the next 2 MiB of frames.
    for entry in [
        large_leaf(run, false),
        large_leaf(run + LARGE_PAGE_SIZE, true),
    ] {
        set(&mut fixture, entry);
        assert_eq!(fixture.find(slot(0) + PAGE), mismatch, "{entry:#x}");
    }
    // PAT set: no valid large leaf.
    set(&mut fixture, leaf | 1 << 12);
    assert_eq!(
        fixture.find(slot(0)),
        Err(X86AddressSpacePublishError::Map(MapError::InvalidPath))
    );
    // A large leaf over a slot of single pages.
    set(&mut fixture, leaf);
    let single = fixture.touch(2 * LARGE_PAGES) & !(LARGE_PAGE_SIZE - 1);
    let index2 = ((slot(2) >> 21) & 0x1ff) as usize;
    fixture
        .space
        .target
        .entries
        .insert((directory, index2), large_leaf(single, true));
    assert_eq!(fixture.find(slot(2)), mismatch);
}

/// Bytes of every entry that differs between `before` and `after`.
fn changed(
    before: &BTreeMap<(u64, usize), u64>,
    after: &BTreeMap<(u64, usize), u64>,
) -> Vec<((u64, usize), u64)> {
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    keys.into_iter()
        .filter(|key| before.get(key) != after.get(key))
        .map(|key| (key, after.get(&key).copied().unwrap_or(0)))
        .collect()
}

/// Slots 0 and 1 with large leaves, slot 2 with two 4 KiB leaves.
fn two_large() -> (Fixture, u64, u64) {
    let mut fixture = Fixture::new();
    let run0 = fixture.map_large(0);
    let run1 = fixture.map_large(1);
    fixture.touch(2 * LARGE_PAGES);
    fixture.touch(2 * LARGE_PAGES + 1);
    (fixture, run0, run1)
}

/// I2 and decision 4: an unmap or protect of part or all of a slot with a
/// large leaf clears the leaf in its own journal, invalidating the slot's
/// base, and changes no other entry; a stretch crossing two slots clears
/// both. The cleared slot refaults at 4 KiB, its run still committed.
#[test]
fn unmap_and_protect_over_a_large_leaf_clear_it_and_nothing_else() {
    let directory_key = |fixture: &Fixture, index: u64| {
        (
            table_of(fixture, slot(index), 1),
            ((slot(index) >> 21) & 0x1ff) as usize,
        )
    };
    type Change = (u64, u64, Option<Protection>, &'static [u64]);
    let cases: [Change; 5] = [
        // Three pages inside slot 0.
        (slot(0) + 3 * PAGE, 3 * PAGE, None, &[0]),
        // One page in the middle of slot 1, read-only.
        (slot(1) + 100 * PAGE, PAGE, Some(Protection::READ), &[1]),
        // All of slot 0, read-only.
        (slot(0), LARGE_PAGE_SIZE, Some(Protection::READ), &[0]),
        // The last page of slot 0 and the first of slot 1.
        (slot(1) - PAGE, 2 * PAGE, None, &[0, 1]),
        // The first page of the mapping.
        (START, PAGE, None, &[0]),
    ];
    for (at, byte_len, protection, cleared) in cases {
        let (mut fixture, run0, run1) = two_large();
        let before = fixture.space.target.entries.clone();
        fixture.space.target.invalidated.clear();
        fixture.change(at, byte_len, protection).unwrap();
        let expected: Vec<_> = cleared
            .iter()
            .map(|index| (directory_key(&fixture, *index), 0))
            .collect();
        assert_eq!(
            changed(&before, &fixture.space.target.entries),
            expected,
            "{at:#x}+{byte_len:#x}"
        );
        for &index in cleared {
            assert!(fixture.space.target.invalidated.contains(&slot(index)));
            assert_eq!(fixture.find(slot(index) + 9 * PAGE), Ok(Found::Missing(1)));
        }
        assert_eq!(
            fixture.roles.large_run_at(fixture.backing, 0),
            Ok(Some((run0, 0)))
        );
        assert_eq!(
            fixture.roles.large_run_at(fixture.backing, LARGE_PAGES),
            Ok(Some((run1, LARGE_PAGES)))
        );
        assert_eq!(fixture.roles.check_invariants(), Ok(()));
    }
}

/// I6: a whole-mapping unmap, the synchronous teardown's, clears every
/// large leaf and 4 KiB leaf with an empty candidate pool: a clear takes no
/// table and no frame.
#[test]
fn a_whole_mapping_unmap_clears_large_leaves_without_candidates() {
    let (mut fixture, _, _) = two_large();
    for candidate in fixture.space.candidates.iter_mut() {
        let grant = candidate.take().unwrap();
        fixture.roles.cancel_table_candidate(grant).unwrap();
    }
    let free = fixture.roles.available_frames();
    fixture.change(START, SPAN, None).unwrap();
    for index in 0..SLOTS - 1 {
        assert_eq!(fixture.directory_entry(slot(index)), 0);
    }
    assert_eq!(fixture.leaf(slot(2)), None);
    assert_eq!(fixture.leaf(slot(2) + PAGE), None);
    assert!(fixture.space.candidates.iter().all(Option::is_none));
    assert_eq!(fixture.roles.available_frames(), free);
    assert!(fixture.space.region.mappings().iter().all(Option::is_none));
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// A readable word at `address`, for a user pin.
fn word(address: u64) -> UserRange {
    UserRange::new(
        UserAddressSpace::x86_64_four_level(PAGE).unwrap(),
        address,
        4,
        4,
        UserAccess::READ,
        EmptyAddressRule::Reject,
    )
    .unwrap()
}

/// I2's pin span: a clear takes away every translation of its slot, so a
/// user pin anywhere in the slot refuses an unmap of other pages of it,
/// with nothing changed; a pin in the next slot, which has no large leaf,
/// does not. Every span is ended.
#[test]
fn a_pin_anywhere_in_a_large_leafs_slot_refuses_its_clear() {
    let mut fixture = Fixture::new();
    fixture.map_large(0);
    let pins = Pins::new();
    let space = fixture.space.region.address_space_key();
    let unmap_first_pages = |fixture: &mut Fixture| {
        let mut tracked = PinTrackedTarget {
            scratch: core::mem::take(&mut fixture.space.target),
            pins: &pins,
            address_space: space,
            span: None,
            cpu: crate::cpu::CpuIndex::BOOTSTRAP,
        };
        let result = fixture.change_through::<_, ENTRIES>(&mut tracked, START, 2 * PAGE, None);
        assert!(tracked.span.is_none(), "a span was left held");
        fixture.space.target = tracked.scratch;
        result
    };
    // Far from the changed pages, in the slot's other half.
    let pin = pins.pin_owned(space, word(slot(0) + 300 * PAGE)).unwrap();
    let entries = fixture.space.target.entries.clone();
    assert_eq!(
        unmap_first_pages(&mut fixture),
        Err(X86AddressSpacePublishError::Journal(
            OwnedPageTableJournalError::Target(PinTrackedError::Pin(UserPinError::Conflict))
        ))
    );
    assert_eq!(fixture.space.target.entries, entries);
    pins.release_owned(space, pin).unwrap();
    // In the next slot: outside the widened span.
    let pin = pins.pin_owned(space, word(slot(1) + 8)).unwrap();
    assert_eq!(unmap_first_pages(&mut fixture), Ok(()));
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    pins.release_owned(space, pin).unwrap();
}

/// A protect published in batches whose second batch fails is undone
/// (DW2 M4): the first batch's 4 KiB leaves get their old permissions back
/// and the large leaf it cleared stays cleared, which the undo needs no
/// table for and which refaults at 4 KiB. Nothing panics.
#[test]
fn an_undone_batched_publish_leaves_the_large_leaf_cleared() {
    let mut fixture = Fixture::new();
    fixture.map_large(0);
    let frames: Vec<u64> = (0..6)
        .map(|page| fixture.touch(LARGE_PAGES + page))
        .collect();
    let mut target = core::mem::take(&mut fixture.space.target);
    // The first batch is the clear and slot 1's first page; the next fails.
    target.fail_apply_at = Some(target.apply_count + 2);
    let result = fixture.change_through::<_, 8>(
        &mut target,
        START,
        LARGE_PAGE_SIZE + 6 * PAGE,
        Some(Protection::READ),
    );
    let applies = target.apply_count;
    fixture.space.target = target;
    assert_eq!(
        result,
        Err(X86AddressSpacePublishError::Journal(
            OwnedPageTableJournalError::Target(())
        ))
    );
    assert!(applies >= 3, "a batch, the failed one and the undo applied");
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    for (page, frame) in frames.into_iter().enumerate() {
        assert_eq!(
            fixture.leaf(slot(1) + page as u64 * PAGE),
            Some((frame, true)),
            "page {page}"
        );
    }
    assert_eq!(fixture.find(slot(0) + PAGE), Ok(Found::Missing(1)));
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// Decision 6 and I1 in two address spaces: each holds its own large leaf
/// of the one run; clearing one, by a partial unmap, leaves the other, which
/// a touch still finds; the run stays whole and committed; the other's
/// whole unmap clears its own.
#[test]
fn two_address_spaces_hold_their_own_large_leaves_of_one_run() {
    let mut fixture = Fixture::new();
    let run = fixture.map_large(0);
    fixture.add_space();
    fixture.swap_space();
    assert_eq!(fixture.map_large(0), run);
    fixture.swap_space();
    let leaf = large_leaf(run, true);

    fixture.change(slot(0) + 5 * PAGE, PAGE, None).unwrap();
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    fixture.swap_space();
    assert_eq!(fixture.directory_entry(slot(0)), leaf);
    assert_eq!(
        fixture.find(slot(0) + 5 * PAGE),
        Ok(Found::Large(run, leaf))
    );
    assert_eq!(
        fixture.roles.large_run_at(fixture.backing, 0),
        Ok(Some((run, 0)))
    );
    fixture.change(START, SPAN, None).unwrap();
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    fixture.swap_space();
    assert_eq!(fixture.find(slot(0)), Ok(Found::Missing(1)));
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// DW2 §18.4 step 3: the large serve's publish of a run it committed. A
/// fresh root takes a PDPT and a PD from the pool and no page table; the
/// leaf is the run's, writable as the mapping is, and a touch anywhere in
/// the slot finds it. The next slot needs no table.
#[test]
fn the_large_serves_publish_maps_the_run_with_only_the_tables_it_needs() {
    let mut fixture = Fixture::new();
    let run = fixture
        .roles
        .commit_large(fixture.backing, 0)
        .unwrap()
        .expect("the slot is empty")
        .physical_start;
    assert_eq!(
        fixture.pool(),
        [TableLevel::Pdpt, TableLevel::Pd, TableLevel::Pt]
    );
    let [pdpt, pd, pt] = fixture
        .space
        .candidates
        .each_ref()
        .map(|candidate| candidate.as_ref().unwrap().physical_start());
    assert_eq!(fixture.publish_large(slot(0)), Ok(()));
    let leaf = large_leaf(run, true);
    assert_eq!(fixture.directory_entry(slot(0)), leaf);
    assert_eq!(
        fixture.find(slot(0) + 300 * PAGE),
        Ok(Found::Large(run, leaf))
    );
    // The PDPT and the PD are the pool's; its page table was not taken.
    assert_eq!(table_of(&fixture, slot(0), 2), pdpt);
    assert_eq!(table_of(&fixture, slot(0), 1), pd);
    assert_eq!(
        fixture.space.candidates[2]
            .as_ref()
            .map(TableCandidateGrant::physical_start),
        Some(pt)
    );

    let second = fixture
        .roles
        .commit_large(fixture.backing, LARGE_PAGES)
        .unwrap()
        .expect("the slot is empty")
        .physical_start;
    let before: Vec<u64> = fixture
        .space
        .candidates
        .iter()
        .flatten()
        .map(TableCandidateGrant::physical_start)
        .collect();
    assert_eq!(fixture.publish_large(slot(1)), Ok(()));
    let after: Vec<u64> = fixture
        .space
        .candidates
        .iter()
        .flatten()
        .map(TableCandidateGrant::physical_start)
        .collect();
    assert_eq!(before, after, "no table was taken for the second slot");
    assert_eq!(fixture.directory_entry(slot(1)), large_leaf(second, true));
    assert_eq!(fixture.directory_entry(slot(0)), leaf);
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// Each refusal of the large serve's publish (I1): it stages nothing, takes
/// no candidate and leaves the page tables as they were.
#[test]
fn the_large_serves_publish_refuses_and_changes_nothing() {
    let refused = |fixture: &mut Fixture, base: u64, expected| {
        let entries = fixture.space.target.entries.clone();
        let pool: Vec<u64> = fixture
            .space
            .candidates
            .iter()
            .flatten()
            .map(TableCandidateGrant::physical_start)
            .collect();
        assert_eq!(fixture.publish_large(base), Err(expected), "{base:#x}");
        assert_eq!(fixture.space.target.entries, entries, "{base:#x}");
        let after: Vec<u64> = fixture
            .space
            .candidates
            .iter()
            .flatten()
            .map(TableCandidateGrant::physical_start)
            .collect();
        assert_eq!(after, pool, "{base:#x}");
    };
    let mut fixture = Fixture::new();
    // No run: the slot is empty, or holds single pages.
    refused(
        &mut fixture,
        slot(0),
        X86AddressSpacePublishError::FrameRole(FrameRoleError::Absent),
    );
    fixture
        .roles
        .commit_on_demand_page(fixture.backing, LARGE_PAGES + 3)
        .unwrap();
    refused(
        &mut fixture,
        slot(1),
        X86AddressSpacePublishError::FrameRole(FrameRoleError::Absent),
    );
    // Not a slot's base.
    fixture.roles.commit_large(fixture.backing, 0).unwrap();
    refused(
        &mut fixture,
        slot(0) + PAGE,
        X86AddressSpacePublishError::InvalidMapping,
    );
    // A page table in the slot: a 4 KiB leaf of the run is there.
    fixture.touch(3);
    refused(
        &mut fixture,
        slot(0),
        X86AddressSpacePublishError::Map(MapError::ExistingMapping),
    );
    assert_eq!(fixture.roles.check_invariants(), Ok(()));

    // A mapping that ends inside the last slot.
    let mut fixture = Fixture::new();
    fixture
        .roles
        .commit_large(fixture.backing, 2 * LARGE_PAGES)
        .unwrap();
    fixture
        .change(slot(2) + 8 * PAGE, LARGE_PAGE_SIZE - 8 * PAGE, None)
        .unwrap();
    refused(
        &mut fixture,
        slot(2),
        X86AddressSpacePublishError::InvalidMapping,
    );

    // A mapping whose addresses disagree with its object offsets modulo
    // 2 MiB: one page above `START`, from object offset 0.
    let mut fixture = Fixture::new();
    fixture.change(START, SPAN, None).unwrap();
    fixture.map_at(START + PAGE, 0, SPAN - PAGE);
    fixture.roles.commit_large(fixture.backing, 0).unwrap();
    refused(
        &mut fixture,
        slot(1),
        X86AddressSpacePublishError::InvalidMapping,
    );
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}

/// Decision 6 and the serve's recovery: a run committed whose journal
/// failed to publish stays committed and whole, the slot's entry stays 0,
/// and the next publish maps the run with nothing committed again. After a
/// whole-slot protect clears the leaf, a publish maps it again, read-only
/// now, and a second address space maps the same run.
#[test]
fn a_committed_run_without_a_leaf_is_mapped_by_decision_6() {
    let mut fixture = Fixture::new();
    let run = fixture
        .roles
        .commit_large(fixture.backing, 0)
        .unwrap()
        .expect("the slot is empty")
        .physical_start;
    let mut target = core::mem::take(&mut fixture.space.target);
    target.fail_apply_at = Some(target.apply_count + 1);
    let failed = fixture.publish_large_through(&mut target, slot(0));
    target.fail_apply_at = None;
    fixture.space.target = target;
    assert_eq!(
        failed,
        Err(X86AddressSpacePublishError::Journal(
            OwnedPageTableJournalError::Target(())
        ))
    );
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    assert_eq!(
        fixture.roles.large_run_at(fixture.backing, 0),
        Ok(Some((run, 0)))
    );
    assert_eq!(fixture.find(slot(0) + 9 * PAGE), Ok(Found::Missing(3)));
    assert_eq!(fixture.roles.check_invariants(), Ok(()));

    assert_eq!(fixture.publish_large(slot(0)), Ok(()));
    assert_eq!(fixture.directory_entry(slot(0)), large_leaf(run, true));

    fixture
        .change(slot(0), LARGE_PAGE_SIZE, Some(Protection::READ))
        .unwrap();
    assert_eq!(fixture.directory_entry(slot(0)), 0);
    assert_eq!(fixture.publish_large(slot(0)), Ok(()));
    assert_eq!(fixture.directory_entry(slot(0)), large_leaf(run, false));

    fixture.add_space();
    fixture.swap_space();
    assert_eq!(fixture.publish_large(slot(0)), Ok(()));
    assert_eq!(fixture.directory_entry(slot(0)), large_leaf(run, true));
    assert_eq!(
        fixture.roles.large_run_at(fixture.backing, 0),
        Ok(Some((run, 0)))
    );
    assert_eq!(fixture.roles.check_invariants(), Ok(()));
}
