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
//! 4 KiB serve unchanged. The live serve ([`serve_large`]) then commits the
//! run, charges it, and publishes its leaf; after either large outcome it
//! opens no window and commits nothing ahead (I8).
//!
//! [`clip_ahead`] is decision 7: a 4 KiB serve's commit ahead stops at the
//! next slot boundary when that slot qualifies, so a stream's next slot is
//! still empty when its first touch comes.

use crate::arch::x86_64::mm::LARGE_PAGE_SIZE;
use crate::arch::x86_64::step_report::LargeFallback;
use crate::memory::address_region::Mapping;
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

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
pub(crate) use live::{LargeCharges, LargeServe, note_table_fallback, serve_large};

#[cfg(all(deepwyrm_integrated, target_os = "none", target_arch = "x86_64"))]
mod live {
    use super::super::user_access::PageTableMutationSession;
    use super::*;
    use crate::arch::x86_64::step_report::{self, FaultStamp};
    use crate::memory::frame_roles::{TableCandidateGrant, TableLevel};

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

    /// What a 2 MiB attempt did.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum LargeServe {
        /// A new run committed, charged and mapped by one large leaf
        /// (`served`).
        Served,
        /// An already-committed run mapped by one large leaf (decision 6,
        /// `mapped`).
        Mapped,
        /// A new run committed and charged whose leaf could not be
        /// published: nothing else changed, the slot's page-directory entry
        /// is still 0, and the touch comes again and maps the run by
        /// decision 6, or, if that fails too, takes a 4 KiB page of it.
        Unpublished,
        /// Nothing taken, nothing charged: the 4 KiB serve runs as today.
        Fell,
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

    /// The 2 MiB attempt of a touch at `address` of `mapping` on `cpu`,
    /// under T and P (DW2 §18.1 decisions 2 and 6), after the 4 KiB serve's
    /// walk found `missing` tables missing on the path to the page's leaf
    /// (`TouchedLeaf::MissingTables`): [`large_serve_plan`], then the run
    /// committed and charged (I4), the tables taken from candidates and
    /// charged as tables are, and the leaf published through the journal.
    /// Counts each outcome and each fallback reason. `fault`: the serve is
    /// a fault's, not a fill-in's.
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
        match plan {
            LargePlan::Skip => LargeServe::Fell,
            LargePlan::Fall(why) => {
                step_report::large_fell_back(why);
                LargeServe::Fell
            }
            LargePlan::Map { slot, tables, .. } => {
                // Decision 6: nothing is committed, so a failure here takes
                // nothing and the 4 KiB serve maps a page of the run.
                match publish_large_leaf(session, mapping, slot, tables) {
                    Some(built) => {
                        charges.record_tables(built);
                        step_report::fault_stamped(cpu, FaultStamp::ServeEnded);
                        step_report::large_mapped();
                        LargeServe::Mapped
                    }
                    None => LargeServe::Fell,
                }
            }
            LargePlan::Serve { slot, cost, tables } => {
                let backing = mapping.backing().backing_identity();
                // The cost was asked in this hold of P and nothing changed
                // the index since, so the commit takes exactly it, or
                // nothing.
                match session.session.roles.commit_large(backing, slot.first_page) {
                    Ok(Some(commit)) => {
                        debug_assert_eq!(commit.frames, cost, "a large commit took its cost");
                        charges.record_pages(commit.frames);
                    }
                    Ok(None) => {
                        step_report::large_fell_back(LargeFallback::Committed);
                        return LargeServe::Fell;
                    }
                    // A node's frame or the block could not be taken, or
                    // the run not zeroed: all or nothing, so nothing was.
                    Err(_) => {
                        step_report::large_fell_back(LargeFallback::Block);
                        return LargeServe::Fell;
                    }
                }
                step_report::fault_stamped(cpu, FaultStamp::CommitEnded);
                match publish_large_leaf(session, mapping, slot, tables) {
                    Some(built) => {
                        charges.record_tables(built);
                        step_report::fault_stamped(cpu, FaultStamp::ServeEnded);
                        step_report::large_served();
                        LargeServe::Served
                    }
                    // The run stays committed and charged, the entry 0:
                    // the touch comes again and takes decision 6.
                    None => LargeServe::Unpublished,
                }
            }
        }
    }

    /// Publishes the large leaf of `slot` of `mapping` with `tables` new
    /// tables (0 to 2: the PD, then the PDPT above it), all or nothing: the
    /// tables built, or `None` with every candidate given back and nothing
    /// published.
    fn publish_large_leaf<const R: usize, const C: usize>(
        session: &mut PageTableMutationSession<'_, '_, R, C>,
        mapping: &Mapping,
        slot: LargeSlot,
        tables: u64,
    ) -> Option<u64> {
        let levels = [TableLevel::Pdpt, TableLevel::Pd];
        let needed = levels.get(2_usize.checked_sub(usize::try_from(tables).ok()?)?..)?;
        let mut candidates: [Option<TableCandidateGrant>; 3] = [const { None }; 3];
        let mut prepared = true;
        for (index, level) in needed.iter().enumerate() {
            match session.prepare_table_candidate(*level) {
                Ok(candidate) => candidates[index] = Some(candidate),
                Err(_) => {
                    prepared = false;
                    break;
                }
            }
        }
        let published = prepared
            && session
                .publisher::<3>(mapping.address_space(), mapping.region(), &mut candidates)
                .and_then(|mut publisher| publisher.publish_large_leaf(mapping, slot.base))
                .is_ok();
        let unused = candidates.iter().flatten().count() as u64;
        for candidate in candidates.iter_mut().filter_map(Option::take) {
            session.recycle_table_candidate(candidate);
        }
        published.then(|| tables.saturating_sub(unused))
    }
}

#[cfg(test)]
#[path = "large_serve_tests.rs"]
mod tests;
