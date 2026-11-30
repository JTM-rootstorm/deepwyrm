//! The 2 MiB serve of an on-demand first touch (DW2 large-memory plan §18.1
//! decisions 2, 6 and 7, §18.2, §18.3).
//!
//! [`large_serve_plan`] is the whole decision, made once, in one place, over
//! [`LargeFacts`], which the live session implements over its page tables,
//! role manager and charge tags, and the host tests implement over a table
//! of cases. Its checks, in order, each the invariant it keeps:
//!
//! 1. only a fault's serve, never a fill-in's (I8);
//! 2. the slot's shape ([`large_slot`], I1): a non-executable, write-back
//!    mapping, the 2 MiB slot around the address wholly inside it (so inside
//!    the object), and the address and the object offset agreeing modulo
//!    2 MiB;
//! 3. this address space's page-directory entry for the slot is 0, with the
//!    tables above it counted (`map_large_page` writes a leaf only over 0);
//! 4. the object's entries for the slot: one large run already (decision 6,
//!    mapped as it is, I1 and I3), or none set (decision 2), or any page
//!    committed (4 KiB, I3: pages are never merged);
//! 5. an order-9 block is free (no compaction, decision 6);
//! 6. both charge tags admit the 512 pages and nodes and the tables
//!    together, through an admission that records no refusal and touches no
//!    pressure record (I5).
//!
//! A refusal at any of them takes nothing and leaves the touch to today's
//! 4 KiB serve unchanged. [`serve_large_plan`] then acts on the plan over
//! [`LargeServeOps`]: it commits the run, charges it, and publishes its
//! leaf through [`publish_with_candidates`]; the live serve (`serve_large`)
//! implements both over the session, the charges and the step report.
//! After either large outcome the caller opens no window and commits
//! nothing ahead (I8).
//!
//! [`clip_ahead`] is decision 7: a 4 KiB serve's commit ahead stops at the
//! next slot boundary when that slot qualifies, so a stream's next slot is
//! still empty when its first touch comes.

use crate::arch::x86_64::mm::LARGE_PAGE_SIZE;
use crate::arch::x86_64::step_report::{FaultStamp, LargeFallback};
use crate::memory::address_region::Mapping;
use crate::memory::frame_roles::TableLevel;
use crate::memory::physical::BASE_PAGE_SIZE;

/// What the 2 MiB serve reads of a mapping (DW2 §18.1 decision 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MappingShape {
    pub(crate) virtual_start: u64,
    pub(crate) byte_len: u64,
    /// The object offset at `virtual_start`.
    pub(crate) object_offset: u64,
    pub(crate) executable: bool,
    /// Device memory, mapped uncacheable.
    pub(crate) uncached: bool,
}

impl MappingShape {
    pub(crate) fn of(mapping: &Mapping) -> Self {
        Self {
            virtual_start: mapping.virtual_start(),
            byte_len: mapping.byte_len(),
            object_offset: mapping.backing().object_offset(),
            executable: mapping.protection().executable(),
            uncached: mapping.backing().uncached(),
        }
    }
}

/// A 2 MiB slot of a mapping: its base address and the object page there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LargeSlot {
    pub(crate) base: u64,
    pub(crate) first_page: u64,
}

/// What a mapping's shape says of the slot around an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotShape {
    /// The slot qualifies by shape.
    Slot(LargeSlot),
    /// The mapping is shorter than 2 MiB: no slot of it ever could, and
    /// the touch is not counted as a fallback.
    Small,
    /// The slot does not qualify (counted `shape`).
    Refused,
}

/// The slot around `address` in a mapping of `shape`, when its shape lets
/// it be served with 2 MiB (DW2 §18.1 decision 2, I1): the mapping is not
/// executable (demoting an executable large leaf is the iTLB-multihit
/// class) and not uncached (a large leaf is write-back), the slot lies
/// wholly inside the mapping, and so inside the object, and the slot's
/// object offset is a multiple of 2 MiB (the address and the object offset
/// agree modulo 2 MiB). Checked arithmetic: an overflow refuses.
pub(crate) fn large_slot(shape: &MappingShape, address: u64) -> SlotShape {
    if shape.byte_len < LARGE_PAGE_SIZE {
        return SlotShape::Small;
    }
    let Some(end) = shape.virtual_start.checked_add(shape.byte_len) else {
        return SlotShape::Refused;
    };
    if shape.executable || shape.uncached || address < shape.virtual_start || address >= end {
        return SlotShape::Refused;
    }
    let base = address & !(LARGE_PAGE_SIZE - 1);
    let inside = base >= shape.virtual_start
        && base
            .checked_add(LARGE_PAGE_SIZE)
            .is_some_and(|slot_end| slot_end <= end);
    if !inside {
        return SlotShape::Refused;
    }
    match (base - shape.virtual_start).checked_add(shape.object_offset) {
        Some(offset) if offset.is_multiple_of(LARGE_PAGE_SIZE) => SlotShape::Slot(LargeSlot {
            base,
            first_page: offset / BASE_PAGE_SIZE,
        }),
        Some(_) | None => SlotShape::Refused,
    }
}

/// This address space's page-directory entry for a slot (decision 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotDirectory {
    /// 0, or a table above it absent: `tables` of the PDPT and PD are
    /// missing (0 to 2).
    Empty { tables: u64 },
    /// A page table: the slot was served at 4 KiB here (counted `tables`;
    /// decision 9, unmap never frees it).
    Table,
    /// Anything else: a large leaf (the 4 KiB serve answers it as already
    /// present), or a walk that failed (the 4 KiB serve reports it).
    Other,
}

/// The object's entries for a slot (decision 2, I3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotIndex {
    /// One large run whose first page is the slot's, at `physical_start`.
    Run { physical_start: u64 },
    /// No entry set: committing the run would take `cost` frames, its 512
    /// pages and its missing nodes.
    Empty { cost: u64 },
    /// A page of the slot is committed (counted `committed`).
    Committed,
    /// Not an on-demand index, or a walk that failed: not counted, and the
    /// 4 KiB serve reports it.
    Other,
}

/// What [`large_serve_plan`] asks, in its order. Each is asked at most once,
/// and only when every check before it passed.
pub(crate) trait LargeFacts {
    /// The slot's page-directory entry in this address space.
    fn directory(&mut self) -> SlotDirectory;
    /// The object's entries for the slot at `first_page`.
    fn index(&mut self, first_page: u64) -> SlotIndex;
    /// Whether an order-9 block is free.
    fn has_block(&mut self) -> bool;
    /// Whether the object's tag admits `pages` and this Process's tag
    /// admits `tables`, together. It must record no refusal and touch no
    /// pressure record (I5).
    fn admits(&mut self, pages: u64, tables: u64) -> bool;
}

/// The decision of [`large_serve_plan`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LargePlan {
    /// Commit the slot's run (`cost` frames, admitted) and publish its leaf
    /// with `tables` new tables (admitted).
    Serve {
        slot: LargeSlot,
        cost: u64,
        tables: u64,
    },
    /// Decision 6: publish the leaf of the run already at `physical_start`
    /// with `tables` new tables (admitted).
    Map {
        slot: LargeSlot,
        physical_start: u64,
        tables: u64,
    },
    /// Served at 4 KiB, counted for this reason.
    Fall(LargeFallback),
    /// Served at 4 KiB, not counted: a fill-in, a mapping shorter than
    /// 2 MiB, or a state the 4 KiB serve answers itself.
    Skip,
}

/// Whether the touch at `address` of a mapping of `shape` is served with
/// 2 MiB, and how (DW2 §18.1 decisions 2 and 6): the module's six checks, in
/// order. `fault`: the serve is a fault's, not a fill-in's.
pub(crate) fn large_serve_plan(
    fault: bool,
    shape: &MappingShape,
    address: u64,
    facts: &mut impl LargeFacts,
) -> LargePlan {
    // 1. I8: no 2 MiB serve under a fill-in.
    if !fault {
        return LargePlan::Skip;
    }
    // 2. I1: the slot's shape.
    let slot = match large_slot(shape, address) {
        SlotShape::Slot(slot) => slot,
        SlotShape::Small => return LargePlan::Skip,
        SlotShape::Refused => return LargePlan::Fall(LargeFallback::Shape),
    };
    // 3. The page-directory entry is 0.
    let tables = match facts.directory() {
        SlotDirectory::Empty { tables } if tables <= 2 => tables,
        SlotDirectory::Empty { .. } | SlotDirectory::Other => return LargePlan::Skip,
        SlotDirectory::Table => return LargePlan::Fall(LargeFallback::Tables),
    };
    // 4. The object's entries: one run (decision 6), or none (decision 2).
    match facts.index(slot.first_page) {
        SlotIndex::Run { physical_start } => {
            // 6. The tables alone are admitted: the run is charged already.
            if facts.admits(0, tables) {
                LargePlan::Map {
                    slot,
                    physical_start,
                    tables,
                }
            } else {
                LargePlan::Fall(LargeFallback::Quota)
            }
        }
        SlotIndex::Empty { cost } => {
            // 5. An order-9 block, then 6. the run, its nodes and the tables.
            if !facts.has_block() {
                LargePlan::Fall(LargeFallback::Block)
            } else if !facts.admits(cost, tables) {
                LargePlan::Fall(LargeFallback::Quota)
            } else {
                LargePlan::Serve { slot, cost, tables }
            }
        }
        SlotIndex::Committed => LargePlan::Fall(LargeFallback::Committed),
        SlotIndex::Other => LargePlan::Skip,
    }
}

/// Decision 7: of a 4 KiB serve's commit ahead of `count` pages after the
/// page at `address` in a mapping of `shape`, the pages before the next 2 MiB
/// boundary when the slot there qualifies by shape and `block` (an order-9
/// block is free); `count` otherwise. A commit ahead is at most a window's
/// credit, well below 512 pages, so it meets one boundary at most.
pub(crate) fn clip_ahead(shape: &MappingShape, address: u64, count: u64, block: bool) -> u64 {
    if !block {
        return count;
    }
    let Some(boundary) = (address & !(LARGE_PAGE_SIZE - 1)).checked_add(LARGE_PAGE_SIZE) else {
        return count;
    };
    // The pages strictly after `address` and before the boundary.
    let before = (boundary - address) / BASE_PAGE_SIZE - 1;
    if count <= before {
        return count;
    }
    match large_slot(shape, boundary) {
        SlotShape::Slot(_) => before,
        SlotShape::Small | SlotShape::Refused => count,
    }
}

/// What a 2 MiB attempt did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LargeServe {
    /// A new run committed, charged and mapped by one large leaf
    /// (`served`).
    Served,
    /// An already-committed run mapped by one large leaf (decision 6,
    /// `mapped`).
    Mapped,
    /// A new run committed and charged whose leaf could not be published:
    /// nothing else changed, the slot's page-directory entry is still 0, and
    /// the touch comes again and maps the run by decision 6, or, if that
    /// fails too, takes a 4 KiB page of it.
    Unpublished,
    /// Nothing taken, nothing charged: the 4 KiB serve runs as today.
    Fell,
}

/// A count of the step report's `fault-large` and `fault-large-fallback`
/// lines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LargeCount {
    /// `served`.
    Served,
    /// `mapped`.
    Mapped,
    /// A fallback, by its reason.
    Fell(LargeFallback),
}

/// What [`serve_large_plan`] does after the plan, in its order (DW2 §18.1
/// decisions 2 and 6). The live serve implements it over the session, the
/// charges and the step report; the host tests over a recording fake.
pub(crate) trait LargeServeOps {
    /// Commits the run of the slot at `first_page`, all or nothing:
    /// `Ok(Some(frames))` taken, `Ok(None)` when a page of the slot is
    /// committed, `Err(())` when a frame could not be taken or the run not
    /// zeroed (nothing taken).
    fn commit_run(&mut self, first_page: u64) -> Result<Option<u64>, ()>;
    /// Publishes the slot's large leaf with `tables` new tables, all or
    /// nothing: the tables built, or `None` with nothing published.
    fn publish(&mut self, slot: LargeSlot, tables: u64) -> Option<u64>;
    /// Adds `frames` to the object's weight (I4).
    fn record_pages(&mut self, frames: u64);
    /// Adds `tables` built to this Process's weight (I4).
    fn record_tables(&mut self, tables: u64);
    /// Stamps the fault's pass.
    fn stamp(&mut self, stamp: FaultStamp);
    /// Counts in the step report.
    fn count(&mut self, count: LargeCount);
}

/// Acts on `plan` (DW2 §18.1 decisions 2 and 6): commits, charges and
/// publishes as it says, counting each outcome.
///
/// - `Serve`: the run committed (a page committed meanwhile is `committed`,
///   a frame refused `block`, either taking nothing), its frames recorded,
///   then its leaf published and the tables built recorded. A publish that
///   fails leaves the run committed and charged (I4) and the entry 0: the
///   touch comes again and maps it by decision 6.
/// - `Map`: the leaf published over the run already there and the tables
///   recorded; a failed publish took nothing.
/// - `Fall` counts its reason; `Skip` does nothing.
pub(crate) fn serve_large_plan(plan: LargePlan, ops: &mut impl LargeServeOps) -> LargeServe {
    match plan {
        LargePlan::Skip => LargeServe::Fell,
        LargePlan::Fall(why) => {
            ops.count(LargeCount::Fell(why));
            LargeServe::Fell
        }
        LargePlan::Map { slot, tables, .. } => {
            // Decision 6: nothing is committed, so a failure here takes
            // nothing and the 4 KiB serve maps a page of the run.
            match ops.publish(slot, tables) {
                Some(built) => {
                    ops.record_tables(built);
                    ops.stamp(FaultStamp::ServeEnded);
                    ops.count(LargeCount::Mapped);
                    LargeServe::Mapped
                }
                None => LargeServe::Fell,
            }
        }
        LargePlan::Serve { slot, cost, tables } => {
            // The cost was asked in this hold of P and nothing changed the
            // index since, so the commit takes exactly it, or nothing.
            match ops.commit_run(slot.first_page) {
                Ok(Some(frames)) => {
                    debug_assert_eq!(frames, cost, "a large commit took its cost");
                    ops.record_pages(frames);
                }
                Ok(None) => {
                    ops.count(LargeCount::Fell(LargeFallback::Committed));
                    return LargeServe::Fell;
                }
                // A node's frame or the block could not be taken, or the run
                // not zeroed: all or nothing, so nothing was.
                Err(()) => {
                    ops.count(LargeCount::Fell(LargeFallback::Block));
                    return LargeServe::Fell;
                }
            }
            ops.stamp(FaultStamp::CommitEnded);
            match ops.publish(slot, tables) {
                Some(built) => {
                    ops.record_tables(built);
                    ops.stamp(FaultStamp::ServeEnded);
                    ops.count(LargeCount::Served);
                    LargeServe::Served
                }
                // The run stays committed and charged, the entry 0: the
                // touch comes again and takes decision 6.
                None => LargeServe::Unpublished,
            }
        }
    }
}

/// The table candidates of a large leaf's publish, and the publish itself
/// (the live session implements it; the host tests over a recording fake).
pub(crate) trait LeafCandidates {
    /// A prepared candidate table.
    type Candidate;
    /// Prepares a candidate table for `level`, or `None`.
    fn prepare(&mut self, level: TableLevel) -> Option<Self::Candidate>;
    /// Publishes the leaf, taking from `candidates` the tables it builds;
    /// whether it did. On failure it published nothing.
    fn publish(&mut self, candidates: &mut [Option<Self::Candidate>; 3]) -> bool;
    /// Gives back a candidate the publish did not take.
    fn recycle(&mut self, candidate: Self::Candidate);
}

/// The levels a large leaf's publish with `tables` new tables needs: none,
/// the PD, or the PDPT and the PD. `None` above 2.
pub(crate) fn large_leaf_levels(tables: u64) -> Option<&'static [TableLevel]> {
    static LEVELS: [TableLevel; 2] = [TableLevel::Pdpt, TableLevel::Pd];
    LEVELS.get(2_usize.checked_sub(usize::try_from(tables).ok()?)?..)
}

/// Publishes a large leaf with `tables` new tables (0 to 2: the PD, then
/// the PDPT above it), all or nothing: a candidate prepared for each level
/// [`large_leaf_levels`] names, in its order, then the publish; every
/// candidate left is recycled, on success and at each failure. The tables
/// built (`tables` less the candidates left), or `None` with nothing
/// published: `tables` above 2, a candidate not prepared, or the publish
/// refused.
pub(crate) fn publish_with_candidates<O: LeafCandidates>(ops: &mut O, tables: u64) -> Option<u64> {
    let needed = large_leaf_levels(tables)?;
    let mut candidates: [Option<O::Candidate>; 3] = [const { None }; 3];
    let mut prepared = true;
    for (slot, level) in candidates.iter_mut().zip(needed) {
        match ops.prepare(*level) {
            Some(candidate) => *slot = Some(candidate),
            None => {
                prepared = false;
                break;
            }
        }
    }
    let published = prepared && ops.publish(&mut candidates);
    let unused = candidates.iter().flatten().count() as u64;
    for candidate in candidates.iter_mut().filter_map(Option::take) {
        ops.recycle(candidate);
    }
    published.then(|| tables.saturating_sub(unused))
}

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
pub(crate) use live::{LargeCharges, note_table_fallback, serve_large};

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
mod live {
    use super::super::user_access::PageTableMutationSession;
    use super::*;
    use crate::arch::x86_64::step_report;
    use crate::memory::frame_roles::TableCandidateGrant;

    /// The charges of a 2 MiB serve, over the registry and the task
    /// authority (the runtime implements it).
    pub(crate) trait LargeCharges {
        /// [`LargeFacts::admits`]: through `admit_charged_pages_together`
        /// directly, never the fault's admission, so no refusal is recorded
        /// and no pressure record touched (I5).
        fn admits(&self, pages: u64, tables: u64) -> bool;
        /// Adds `frames` to the object's weight (I4).
        fn record_pages(&mut self, frames: u64);
        /// Adds `tables` built to this Process's weight (I4).
        fn record_tables(&mut self, tables: u64);
    }

    /// The live facts: the page-directory entry the 4 KiB serve's own walk
    /// read, the role manager under P, the faulting mapping and the charges.
    struct LiveFacts<'s, 'b, 'r, const R: usize, const C: usize, G> {
        directory: SlotDirectory,
        session: &'s PageTableMutationSession<'b, 'r, R, C>,
        mapping: &'s Mapping,
        charges: &'s G,
    }

    impl<const R: usize, const C: usize, G: LargeCharges> LargeFacts
        for LiveFacts<'_, '_, '_, R, C, G>
    {
        fn directory(&mut self) -> SlotDirectory {
            self.directory
        }

        fn index(&mut self, first_page: u64) -> SlotIndex {
            let roles = &*self.session.session.roles;
            let backing = self.mapping.backing().backing_identity();
            match roles.large_run_at(backing, first_page) {
                Ok(Some((physical_start, place))) if place == first_page => {
                    SlotIndex::Run { physical_start }
                }
                Ok(Some(_)) | Err(_) => SlotIndex::Other,
                Ok(None) => match roles.large_slot_cost(backing, first_page) {
                    Ok(Some(cost)) => SlotIndex::Empty { cost },
                    Ok(None) => SlotIndex::Committed,
                    Err(_) => SlotIndex::Other,
                },
            }
        }

        fn has_block(&mut self) -> bool {
            self.session.session.roles.has_large_block()
        }

        fn admits(&mut self, pages: u64, tables: u64) -> bool {
            self.charges.admits(pages, tables)
        }
    }

    /// Facts of a slot whose page-directory entry is known to be a page
    /// table: the plan stops at check 3 and asks nothing else.
    struct TableFacts;

    impl LargeFacts for TableFacts {
        fn directory(&mut self) -> SlotDirectory {
            SlotDirectory::Table
        }

        fn index(&mut self, _: u64) -> SlotIndex {
            SlotIndex::Other
        }

        fn has_block(&mut self) -> bool {
            false
        }

        fn admits(&mut self, _: u64, _: u64) -> bool {
            false
        }
    }

    /// Counts why a touch whose walk found every table, the page table of
    /// its slot included, is not a 2 MiB serve (`shape` or `tables`), as
    /// [`large_serve_plan`] decides it. Takes and changes nothing else.
    pub(crate) fn note_table_fallback(fault: bool, mapping: &Mapping, address: u64) {
        if let LargePlan::Fall(why) =
            large_serve_plan(fault, &MappingShape::of(mapping), address, &mut TableFacts)
        {
            step_report::large_fell_back(why);
        }
    }

    /// [`serve_large_plan`]'s operations over the session, the charges and
    /// the step report.
    struct LiveServe<'a, 'b, 'r, const R: usize, const C: usize, G> {
        session: &'a mut PageTableMutationSession<'b, 'r, R, C>,
        cpu: usize,
        mapping: &'a Mapping,
        charges: &'a mut G,
    }

    impl<const R: usize, const C: usize, G: LargeCharges> LargeServeOps
        for LiveServe<'_, '_, '_, R, C, G>
    {
        fn commit_run(&mut self, first_page: u64) -> Result<Option<u64>, ()> {
            let backing = self.mapping.backing().backing_identity();
            match self.session.session.roles.commit_large(backing, first_page) {
                Ok(commit) => Ok(commit.map(|commit| commit.frames)),
                Err(_) => Err(()),
            }
        }

        fn publish(&mut self, slot: LargeSlot, tables: u64) -> Option<u64> {
            publish_with_candidates(
                &mut LiveCandidates {
                    session: &mut *self.session,
                    mapping: self.mapping,
                    slot,
                },
                tables,
            )
        }

        fn record_pages(&mut self, frames: u64) {
            self.charges.record_pages(frames);
        }

        fn record_tables(&mut self, tables: u64) {
            self.charges.record_tables(tables);
        }

        fn stamp(&mut self, stamp: FaultStamp) {
            step_report::fault_stamped(self.cpu, stamp);
        }

        fn count(&mut self, count: LargeCount) {
            match count {
                LargeCount::Served => step_report::large_served(),
                LargeCount::Mapped => step_report::large_mapped(),
                LargeCount::Fell(why) => step_report::large_fell_back(why),
            }
        }
    }

    /// [`publish_with_candidates`]'s operations over the session: the
    /// candidates from its table candidates, the publish through a
    /// publisher of the mapping's address space.
    struct LiveCandidates<'a, 'b, 'r, const R: usize, const C: usize> {
        session: &'a mut PageTableMutationSession<'b, 'r, R, C>,
        mapping: &'a Mapping,
        slot: LargeSlot,
    }

    impl<const R: usize, const C: usize> LeafCandidates for LiveCandidates<'_, '_, '_, R, C> {
        type Candidate = TableCandidateGrant;

        fn prepare(&mut self, level: TableLevel) -> Option<TableCandidateGrant> {
            self.session.prepare_table_candidate(level).ok()
        }

        fn publish(&mut self, candidates: &mut [Option<TableCandidateGrant>; 3]) -> bool {
            self.session
                .publisher::<3>(
                    self.mapping.address_space(),
                    self.mapping.region(),
                    candidates,
                )
                .and_then(|mut publisher| {
                    publisher.publish_large_leaf(self.mapping, self.slot.base)
                })
                .is_ok()
        }

        fn recycle(&mut self, candidate: TableCandidateGrant) {
            self.session.recycle_table_candidate(candidate);
        }
    }

    /// The 2 MiB attempt of a touch at `address` of `mapping` on `cpu`,
    /// under T and P (DW2 §18.1 decisions 2 and 6), after the 4 KiB serve's
    /// walk found `missing` tables missing on the path to the page's leaf
    /// (`TouchedLeaf::MissingTables`): [`large_serve_plan`], then
    /// [`serve_large_plan`]: the run committed and charged (I4), the tables
    /// taken from candidates and charged as tables are, and the leaf
    /// published through the journal. Counts each outcome and each fallback
    /// reason. `fault`: the serve is a fault's, not a fill-in's.
    pub(crate) fn serve_large<const R: usize, const C: usize>(
        session: &mut PageTableMutationSession<'_, '_, R, C>,
        cpu: usize,
        fault: bool,
        mapping: &Mapping,
        address: u64,
        missing: u64,
        charges: &mut impl LargeCharges,
    ) -> LargeServe {
        // At least the page table is missing: the page-directory entry, or
        // a table above it, is 0, and `missing - 1` of the PDPT and PD are.
        let directory = missing
            .checked_sub(1)
            .map_or(SlotDirectory::Other, |tables| SlotDirectory::Empty {
                tables,
            });
        let plan = large_serve_plan(
            fault,
            &MappingShape::of(mapping),
            address,
            &mut LiveFacts {
                directory,
                session: &*session,
                mapping,
                charges: &*charges,
            },
        );
        serve_large_plan(
            plan,
            &mut LiveServe {
                session,
                cpu,
                mapping,
                charges,
            },
        )
    }
}

#[cfg(test)]
#[path = "large_serve_tests.rs"]
mod tests;
