//! DW2 §18.4 step 3, decision 8: a map without FIXED of an on-demand
//! object, 2 MiB or more and not executable, first looks for a gap at an
//! address agreeing with the object offset modulo 2 MiB, then falls back to
//! the lowest-address search. FIXED is unchanged.

use super::*;
use crate::memory::frame_roles::{IndexMemory, synthetic_frame_role_manager};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const MIB2: u64 = 512 * PAGE_SIZE;
/// A region starting one page above a 2 MiB boundary.
const START: u64 = 0x4000_1000;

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

fn new_region(start: u64, byte_len: u64) -> AddressRegion<4> {
    region::<4>(start, byte_len)
}

/// An on-demand object of `pages` pages.
fn on_demand<const OBJECTS: usize, const LEASES: usize>(
    objects: &mut TestObjects<OBJECTS, LEASES>,
    pages: u64,
    ceiling: Protection,
) -> MemoryObjectKey {
    let roles = Box::leak(Box::new(synthetic_frame_role_manager::<2, 8>(
        0x10_0000, 16,
    )));
    roles.set_index_memory(Box::leak(Box::<Model>::default()));
    let backing = roles.allocate_on_demand_backing(pages).unwrap();
    let creation = objects
        .registry
        .create(DW_OBJECT_TYPE_MEMORY_OBJECT)
        .unwrap();
    let key = objects
        .authority
        .grant_backing(
            &creation,
            backing,
            pages * PAGE_SIZE,
            MemoryObjectKind::OnDemand,
            ceiling,
        )
        .unwrap();
    let owner = objects.registry.creation_into_internal(creation).unwrap();
    objects.insert_owner(owner);
    key
}

/// A page-backed object of `pages` pages.
fn eager<const OBJECTS: usize, const LEASES: usize>(
    objects: &mut TestObjects<OBJECTS, LEASES>,
    pages: u64,
) -> MemoryObjectKey {
    let backing = crate::memory::frame_roles::synthetic_allocator_backing(0x100_0000, pages);
    let creation = objects
        .registry
        .create(DW_OBJECT_TYPE_MEMORY_OBJECT)
        .unwrap();
    let key = objects
        .authority
        .grant_backing(
            &creation,
            backing,
            pages * PAGE_SIZE,
            MemoryObjectKind::PageBacked,
            Protection::READ_WRITE,
        )
        .unwrap();
    let owner = objects.registry.creation_into_internal(creation).unwrap();
    objects.insert_owner(owner);
    key
}

/// Where a map without FIXED of `byte_len` bytes, placed with `room`, lands.
#[allow(
    clippy::too_many_arguments,
    reason = "the helper mirrors the map's own arguments"
)]
fn anywhere<const OBJECTS: usize, const LEASES: usize>(
    region: &mut AddressRegion<4>,
    objects: &mut TestObjects<OBJECTS, LEASES>,
    object: MemoryObjectKey,
    ceiling: Protection,
    object_offset: u64,
    byte_len: u64,
    room: u64,
    protection: Protection,
) -> Result<u64, AddressSpaceTransactionError<()>> {
    let mut publisher = FakePublisher::for_region(region);
    let authorization = authorization(objects, object, region, ceiling);
    let (authority, registry) = objects.split_mut();
    match region.map_anywhere_with_room(
        authority,
        registry,
        &mut publisher,
        authorization,
        object_offset,
        byte_len,
        room,
        protection,
    ) {
        Ok((address, releases)) => {
            assert!(releases.is_empty());
            Ok(address)
        }
        Err(failure) => {
            assert!(failure.final_releases.is_empty());
            Err(failure.error)
        }
    }
}

/// An on-demand object of 2 MiB or more lands at the lowest address that
/// agrees with its offset modulo 2 MiB, past mappings in the way; the
/// placement room decides, not the first step's length.
#[test]
fn an_on_demand_map_lands_where_its_offset_agrees_modulo_two_mib() {
    let rw = Protection::READ_WRITE;
    let mut objects = TestObjects::<4, 8>::new();
    let object = on_demand(&mut objects, 2048, rw);
    let mut region = new_region(START, 16 * MIB2);
    // Offset 0: the first 2 MiB boundary above the region's start.
    assert_eq!(
        anywhere(
            &mut region,
            &mut objects,
            object,
            rw,
            0,
            2 * MIB2,
            2 * MIB2,
            rw
        ),
        Ok(0x4020_0000)
    );
    // Offset three pages: the first address three pages above a boundary,
    // past the mapping above.
    assert_eq!(
        anywhere(
            &mut region,
            &mut objects,
            object,
            rw,
            3 * PAGE_SIZE,
            MIB2,
            MIB2,
            rw
        ),
        Ok(0x4060_3000)
    );
    // A first step of 16 pages placed with 4 MiB of room.
    assert_eq!(
        anywhere(
            &mut region,
            &mut objects,
            object,
            rw,
            0,
            16 * PAGE_SIZE,
            2 * MIB2,
            rw
        ),
        Ok(0x40a0_0000)
    );
}

/// Today's lowest-address search, unchanged: when no agreeing address has
/// room, for an executable map, an eager object, and a map under 2 MiB.
#[test]
fn other_maps_and_a_region_without_an_agreeing_gap_take_the_lowest_address() {
    let rw = Protection::READ_WRITE;
    let rx = Protection::READ_EXECUTE;
    let mut objects = TestObjects::<4, 8>::new();
    let object = on_demand(&mut objects, 1024, rw);
    // Exactly one slot of room, one page above a boundary: no agreeing gap.
    let mut region = new_region(START, MIB2);
    assert_eq!(
        anywhere(&mut region, &mut objects, object, rw, 0, MIB2, MIB2, rw),
        Ok(START)
    );

    let executable = on_demand(&mut objects, 1024, rx);
    let mut region = new_region(START, 8 * MIB2);
    assert_eq!(
        anywhere(&mut region, &mut objects, executable, rx, 0, MIB2, MIB2, rx),
        Ok(START)
    );

    let page_backed = eager(&mut objects, 512);
    let mut region = new_region(START, 8 * MIB2);
    assert_eq!(
        anywhere(
            &mut region,
            &mut objects,
            page_backed,
            rw,
            0,
            MIB2,
            MIB2,
            rw
        ),
        Ok(START)
    );

    let mut region = new_region(START, 8 * MIB2);
    assert_eq!(
        anywhere(
            &mut region,
            &mut objects,
            object,
            rw,
            0,
            MIB2 - PAGE_SIZE,
            MIB2 - PAGE_SIZE,
            rw
        ),
        Ok(START)
    );
}

/// FIXED places an on-demand map of 2 MiB or more where it is asked, at an
/// address that disagrees with its offset, as before.
#[test]
fn a_fixed_map_is_placed_where_it_is_asked() {
    let rw = Protection::READ_WRITE;
    let mut objects = TestObjects::<4, 8>::new();
    let object = on_demand(&mut objects, 1024, rw);
    let mut region = new_region(START, 8 * MIB2);
    let mut publisher = FakePublisher::for_region(&region);
    let authorization = authorization(&mut objects, object, &region, rw);
    test_map(
        &mut region,
        &mut objects,
        &mut publisher,
        START + PAGE_SIZE,
        authorization,
        0,
        2 * MIB2,
        rw,
    )
    .unwrap();
    assert_eq!(
        region.mappings()[0].map(|mapping| mapping.virtual_start()),
        Some(START + PAGE_SIZE)
    );
}
