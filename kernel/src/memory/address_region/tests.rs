extern crate std;

use super::super::object::MemoryObjectKind;
use super::*;
use crate::object::{InternalRef, ObjectRegistry};
use crate::task::{ProcessLifecycleState, TaskAuthority, TaskError, complete_task_finalization};
use deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT;
use std::boxed::Box;
use std::ops::{Deref, DerefMut};
use std::vec::Vec;

struct FakePublisher {
    address_space: AddressSpaceKey,
    calls: usize,
    fail: bool,
    /// A failure reports that batches were published and undone (DW2 M4).
    undone: bool,
    last_before: usize,
    last_after: usize,
}

impl FakePublisher {
    fn for_region<const SLOTS: usize>(region: &AddressRegion<SLOTS>) -> Self {
        Self {
            address_space: region.address_space,
            calls: 0,
            fail: false,
            undone: false,
            last_before: 0,
            last_after: 0,
        }
    }
}

impl publisher_seal::Sealed for FakePublisher {}

#[allow(
    unsafe_code,
    reason = "the synthetic publisher preserves the supplied root identity"
)]
unsafe impl AddressSpacePublisher for FakePublisher {
    type Error = ();

    fn address_space_key(&self) -> AddressSpaceKey {
        self.address_space
    }

    fn publish_replace(
        &mut self,
        address_space: AddressSpaceKey,
        _region: RegionKey,
        before: &[Mapping],
        after: &[Mapping],
    ) -> Result<(), Self::Error> {
        if address_space != self.address_space {
            return Err(());
        }
        self.calls += 1;
        self.last_before = before.len();
        self.last_after = after.len();
        if self.fail { Err(()) } else { Ok(()) }
    }

    fn failed_after_publishing(&mut self) -> bool {
        self.fail && core::mem::take(&mut self.undone)
    }
}

struct DeterministicShootdownDriver {
    initiating_cpu: CpuIndex,
    pending: Vec<(CpuIndex, ShootdownRequest)>,
    delivered: Vec<(CpuIndex, ShootdownRequest)>,
    wait_steps: usize,
}

impl DeterministicShootdownDriver {
    fn new(initiating_cpu: CpuIndex) -> Self {
        Self {
            initiating_cpu,
            pending: Vec::new(),
            delivered: Vec::new(),
            wait_steps: 0,
        }
    }
}

impl<const CPUS: usize> ShootdownDriver<CPUS> for DeterministicShootdownDriver {
    fn initiating_cpu(&self) -> CpuIndex {
        self.initiating_cpu
    }

    fn notify_remote(
        &mut self,
        _coherency: &AddressSpaceCoherency<CPUS>,
        target: CpuIndex,
        request: ShootdownRequest,
    ) {
        self.pending.push((target, request));
        self.delivered.push((target, request));
    }

    fn wait_step(&mut self, coherency: &AddressSpaceCoherency<CPUS>) {
        self.wait_steps += 1;
        if self.pending.is_empty() {
            return;
        }
        let (target, notified) = self.pending.remove(0);
        let acquired = coherency
            .request_for_cpu(target)
            .expect("notified target acquires its exact pending mailbox request");
        assert_eq!(acquired, notified);
        assert_eq!(
            coherency.acknowledge(target, acquired),
            Ok(ShootdownAcknowledgement::Recorded)
        );
    }
}

struct TestObjects<const OBJECTS: usize, const LEASES: usize> {
    registry: ObjectRegistry<OBJECTS>,
    authority: MemoryObjectAuthority<OBJECTS, LEASES>,
    owners: [Option<InternalRef>; OBJECTS],
}

impl<const OBJECTS: usize, const LEASES: usize> TestObjects<OBJECTS, LEASES> {
    fn new() -> Self {
        Self {
            registry: ObjectRegistry::new(),
            authority: MemoryObjectAuthority::new(),
            owners: core::array::from_fn(|_| None),
        }
    }

    fn insert_owner(&mut self, owner: InternalRef) {
        let slot = self
            .owners
            .iter()
            .position(Option::is_none)
            .expect("test object owner capacity matches payload capacity");
        self.owners[slot] = Some(owner);
    }

    fn split_mut(
        &mut self,
    ) -> (
        &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        &mut ObjectRegistry<OBJECTS>,
    ) {
        (&mut self.authority, &mut self.registry)
    }
}

impl<const OBJECTS: usize, const LEASES: usize> Deref for TestObjects<OBJECTS, LEASES> {
    type Target = MemoryObjectAuthority<OBJECTS, LEASES>;

    fn deref(&self) -> &Self::Target {
        &self.authority
    }
}

impl<const OBJECTS: usize, const LEASES: usize> DerefMut for TestObjects<OBJECTS, LEASES> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.authority
    }
}

fn object<const OBJECTS: usize, const LEASES: usize>(
    authority: &mut TestObjects<OBJECTS, LEASES>,
    ceiling: Protection,
) -> MemoryObjectKey {
    object_at(authority, 0x20_000, ceiling)
}

fn object_at<const OBJECTS: usize, const LEASES: usize>(
    authority: &mut TestObjects<OBJECTS, LEASES>,
    physical_start: u64,
    ceiling: Protection,
) -> MemoryObjectKey {
    let backing = crate::memory::frame_roles::synthetic_allocator_backing(physical_start, 8);
    let creation = authority
        .registry
        .create(DW_OBJECT_TYPE_MEMORY_OBJECT)
        .unwrap();
    let key = authority
        .authority
        .grant_backing(
            &creation,
            backing,
            PAGE_SIZE * 8,
            MemoryObjectKind::PageBacked,
            ceiling,
        )
        .unwrap();
    let owner = authority.registry.creation_into_internal(creation).unwrap();
    authority.insert_owner(owner);
    key
}

fn authorization<const OBJECTS: usize, const LEASES: usize, const SLOTS: usize>(
    objects: &mut TestObjects<OBJECTS, LEASES>,
    object: MemoryObjectKey,
    region: &AddressRegion<SLOTS>,
    ceiling: Protection,
) -> MapAuthorization {
    let object_id = object.object_id().expect("test MemoryObject key is live");
    let owner_slot = objects
        .owners
        .iter()
        .position(|owner| owner.as_ref().is_some_and(|owner| owner.id() == object_id))
        .expect("test MemoryObject has a generic owner");
    let TestObjects {
        registry,
        authority,
        owners,
    } = objects;
    let owner = owners[owner_slot].as_ref().unwrap();
    let resolved = crate::handle::resolve_test_internal_owner(
        registry,
        owner,
        deepwyrm_abi::dw_object_compatible_rights(DW_OBJECT_TYPE_MEMORY_OBJECT),
    );
    region.authorize_map(authority, resolved, ceiling).unwrap()
}

#[allow(
    clippy::too_many_arguments,
    reason = "the test adapter mirrors the explicit production map authority boundary while asserting no finalizer is discarded"
)]
fn test_map<
    const OBJECTS: usize,
    const LEASES: usize,
    const SLOTS: usize,
    P: AddressSpacePublisher,
>(
    region: &mut AddressRegion<SLOTS>,
    objects: &mut TestObjects<OBJECTS, LEASES>,
    publisher: &mut P,
    virtual_start: u64,
    authorization: MapAuthorization,
    object_offset: u64,
    byte_len: u64,
    protection: Protection,
) -> Result<(), AddressSpaceTransactionError<P::Error>> {
    let (authority, registry) = objects.split_mut();
    match region.map(
        authority,
        registry,
        publisher,
        virtual_start,
        authorization,
        object_offset,
        byte_len,
        protection,
    ) {
        Ok(final_releases) => {
            assert!(final_releases.settle_locally(registry).is_empty());
            Ok(())
        }
        Err(failure) => {
            assert!(failure.final_releases.is_empty());
            Err(failure.error)
        }
    }
}

fn test_map_anywhere<
    const OBJECTS: usize,
    const LEASES: usize,
    const SLOTS: usize,
    P: AddressSpacePublisher,
>(
    region: &mut AddressRegion<SLOTS>,
    objects: &mut TestObjects<OBJECTS, LEASES>,
    publisher: &mut P,
    authorization: MapAuthorization,
    object_offset: u64,
    byte_len: u64,
    protection: Protection,
) -> Result<u64, AddressSpaceTransactionError<P::Error>> {
    let (authority, registry) = objects.split_mut();
    match region.map_anywhere(
        authority,
        registry,
        publisher,
        authorization,
        object_offset,
        byte_len,
        protection,
    ) {
        Ok((address, final_releases)) => {
            assert!(final_releases.is_empty());
            Ok(address)
        }
        Err(failure) => {
            assert!(failure.final_releases.is_empty());
            Err(failure.error)
        }
    }
}

fn test_unmap<
    const OBJECTS: usize,
    const LEASES: usize,
    const SLOTS: usize,
    P: AddressSpacePublisher,
>(
    region: &mut AddressRegion<SLOTS>,
    objects: &mut TestObjects<OBJECTS, LEASES>,
    publisher: &mut P,
    start: u64,
    byte_len: u64,
) -> Result<(), AddressSpaceTransactionError<P::Error>> {
    let (authority, registry) = objects.split_mut();
    match region.unmap(authority, registry, publisher, start, byte_len) {
        Ok(final_releases) => {
            assert!(final_releases.settle_locally(registry).is_empty());
            Ok(())
        }
        Err(failure) => {
            assert!(failure.final_releases.is_empty());
            Err(failure.error)
        }
    }
}

fn test_protect<
    const OBJECTS: usize,
    const LEASES: usize,
    const SLOTS: usize,
    P: AddressSpacePublisher,
>(
    region: &mut AddressRegion<SLOTS>,
    objects: &mut TestObjects<OBJECTS, LEASES>,
    publisher: &mut P,
    start: u64,
    byte_len: u64,
    protection: Protection,
) -> Result<(), AddressSpaceTransactionError<P::Error>> {
    let (authority, registry) = objects.split_mut();
    match region.protect(authority, registry, publisher, start, byte_len, protection) {
        Ok(final_releases) => {
            assert!(final_releases.settle_locally(registry).is_empty());
            Ok(())
        }
        Err(failure) => {
            assert!(failure.final_releases.is_empty());
            Err(failure.error)
        }
    }
}

#[allow(
    unsafe_code,
    reason = "test-local registries uniquely own their synthetic address-space roots"
)]
fn space_authority<const SPACES: usize, const REGIONS: usize>()
-> AddressSpaceAuthority<SPACES, REGIONS> {
    // SAFETY: each returned test registry is the only issuer for its
    // synthetic roots and remains live while its regions are created.
    unsafe { AddressSpaceAuthority::new() }
}

fn region<const SLOTS: usize>(start: u64, byte_len: u64) -> AddressRegion<SLOTS> {
    let spaces = Box::leak(Box::new(space_authority::<1, 1>()));
    let space = spaces.create_address_space().unwrap();
    spaces.create_region(space, start, byte_len).unwrap()
}

#[test]
fn rejects_page_zero_and_upper_canonical_regions() {
    assert!(matches!(
        AddressRegion::<2>::validate_region_interval(0, PAGE_SIZE),
        Err(AddressRegionError::PageZero)
    ));
    assert!(matches!(
        AddressRegion::<2>::validate_region_interval(USER_CANONICAL_END - PAGE_SIZE, PAGE_SIZE * 2),
        Err(AddressRegionError::OutsideRegion)
    ));
    assert_eq!(
        MemoryProtection::mapping(Protection::WRITE.bits()),
        Err(MemoryObjectError::UnsupportedProtection)
    );
    assert_eq!(
        MemoryProtection::mapping(Protection::EXECUTE.bits()),
        Err(MemoryObjectError::UnsupportedProtection)
    );
}

#[test]
fn replacement_publishes_model_and_lease_together() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE_EXECUTE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 8);
    let token = authorization(
        &mut authority,
        object,
        &region,
        Protection::READ_WRITE_EXECUTE,
    );
    let mut publisher = FakePublisher::for_region(&region);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        token,
        0,
        PAGE_SIZE * 2,
        Protection::READ_WRITE,
    )
    .unwrap();
    assert_eq!(publisher.last_before, 0);
    assert_eq!(publisher.last_after, 1);
    assert_eq!(authority.active_lease_count(), 1);
    test_protect(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE * 2,
        Protection::READ_EXECUTE,
    )
    .unwrap();
    assert_eq!(
        region.mappings()[0].unwrap().protection(),
        Protection::READ_EXECUTE
    );
    assert_eq!(authority.active_lease_count(), 1);
}

/// D1 option B1: a coherent publisher hands back the settlement of the one
/// shootdown it published, which releases S: the permit of a published
/// mutation, or proof that nothing was published (an unchanged replacement,
/// or an inner publication that failed before the request was published).
#[test]
fn a_coherent_publisher_finishes_with_its_settlement() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let coherency = AddressSpaceCoherency::<4>::new(region.address_space_key());
    let cpu0 = CpuIndex::new(0).unwrap();
    let cpu1 = CpuIndex::new(1).unwrap();
    let _resident0 = coherency.enter(cpu0).unwrap();
    let _resident1 = coherency.enter(cpu1).unwrap();
    let mut base = FakePublisher::for_region(&region);
    let mut driver = DeterministicShootdownDriver::new(cpu0);

    let authorization = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    let mut publisher =
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        authorization,
        0,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    let ShootdownOutcome::Completed(permit) = publisher.finish() else {
        panic!("a published map finished without its permit")
    };
    assert_eq!(permit.request().generation(), 1);
    assert_eq!(permit.request().mutation(), MappingMutation::Map);
    assert_eq!(permit.target_count(), 2);

    // An unchanged replacement publishes nothing.
    let mut publisher =
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
    publisher
        .publish_replace(region.address_space_key(), region.region_key(), &[], &[])
        .unwrap();
    assert!(matches!(
        publisher.finish(),
        ShootdownOutcome::NothingPublished(_)
    ));

    // A failed inner publication publishes nothing, and leaves no mutation
    // in flight.
    base.fail = true;
    let mut publisher =
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
    assert!(
        test_protect(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            PAGE_SIZE,
            Protection::READ,
        )
        .is_err()
    );
    assert!(matches!(
        publisher.finish(),
        ShootdownOutcome::NothingPublished(_)
    ));
    assert_eq!(coherency.published_generation(), 1);
    base.fail = false;
    let mut publisher =
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
    test_unmap(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
    )
    .unwrap();
    assert!(matches!(publisher.finish(), ShootdownOutcome::Completed(_)));
    assert_eq!(authority.active_lease_count(), 0);
}

/// DW2 M4: an inner publication that fails after publishing batches and
/// undoing them still shoots the span down, since other CPUs may cache the
/// undone entries, and still returns the error.
#[test]
fn a_failure_after_undone_batches_still_shoots_down() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let coherency = AddressSpaceCoherency::<4>::new(region.address_space_key());
    let cpu0 = CpuIndex::new(0).unwrap();
    let cpu1 = CpuIndex::new(1).unwrap();
    let _resident0 = coherency.enter(cpu0).unwrap();
    let _resident1 = coherency.enter(cpu1).unwrap();
    let mut base = FakePublisher::for_region(&region);
    let mut driver = DeterministicShootdownDriver::new(cpu0);

    base.fail = true;
    base.undone = true;
    let authorization = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    let mut publisher =
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
    assert!(
        test_map(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            authorization,
            0,
            PAGE_SIZE,
            Protection::READ_WRITE,
        )
        .is_err()
    );
    let ShootdownOutcome::Completed(permit) = publisher.finish() else {
        panic!("undone batches finished without a shootdown")
    };
    assert_eq!(permit.request().generation(), 1);
    assert_eq!(permit.target_count(), 2);
    assert_eq!(coherency.published_generation(), 1);
    assert!(driver.delivered.iter().any(|(cpu, _)| *cpu == cpu1));
    assert!(region.mappings().iter().all(Option::is_none));
    assert_eq!(authority.active_lease_count(), 0);
}

/// D1 option B3: a deferred coherent publisher returns after notifying its
/// targets, and hands the published request back as a `PendingShootdown`;
/// awaiting it, with no lock of the publisher's held, drives the targets and
/// mints the permit. A publication whose targets are all acknowledged at
/// once (here, only the initiator is resident) settles immediately, and one
/// that publishes nothing settles as such.
#[test]
#[allow(
    unsafe_code,
    reason = "the test's coherency domain outlives every pending shootdown it hands back"
)]
fn a_deferred_coherent_publisher_hands_back_its_pending_shootdown() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let coherency = AddressSpaceCoherency::<4>::new(region.address_space_key());
    let cpu0 = CpuIndex::new(0).unwrap();
    let cpu1 = CpuIndex::new(1).unwrap();
    let _resident0 = coherency.enter(cpu0).unwrap();
    let resident1 = coherency.enter(cpu1).unwrap();
    let mut base = FakePublisher::for_region(&region);
    let mut driver = DeterministicShootdownDriver::new(cpu0);

    let authorization = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    // SAFETY: `coherency` outlives every pending shootdown in this test.
    let mut publisher = unsafe {
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new_deferred(
            &mut base,
            &coherency,
            &mut driver,
        )
    };
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        authorization,
        0,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    // The model and page tables are committed, the target is notified, and
    // nothing has waited.
    let PublishedShootdown::Pending(pending) = publisher.finish_deferred() else {
        panic!("a map with a remote resident did not leave a pending shootdown")
    };
    assert_eq!(driver.wait_steps, 0);
    assert_eq!(driver.delivered.len(), 1);
    assert_eq!(pending.request().generation(), 1);
    // A second mutation meets the published one.
    assert_eq!(
        coherency
            .prepare_mutation(
                MappingMutation::Protect,
                InvalidationScope::pages(PAGE_SIZE, PAGE_SIZE).unwrap()
            )
            .err(),
        Some(AddressSpaceCoherencyError::MutationInFlight)
    );
    let pending = pending
        .try_complete()
        .expect_err("the remote target has not acknowledged");
    let permit = pending.await_permit::<_, 8>(&mut driver);
    assert_eq!(permit.request().mutation(), MappingMutation::Map);
    assert_eq!(permit.target_count(), 2);
    assert_eq!(driver.wait_steps, 1);

    // With only the initiator resident, the publication settles at once.
    coherency.leave_after_local_flush(resident1).unwrap();
    // SAFETY: as above.
    let mut publisher = unsafe {
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new_deferred(
            &mut base,
            &coherency,
            &mut driver,
        )
    };
    test_protect(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    assert!(matches!(
        publisher.finish_deferred(),
        PublishedShootdown::Settled(ShootdownOutcome::Completed(_))
    ));
    // An unchanged replacement publishes nothing.
    // SAFETY: as above.
    let mut publisher = unsafe {
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new_deferred(
            &mut base,
            &coherency,
            &mut driver,
        )
    };
    publisher
        .publish_replace(region.address_space_key(), region.region_key(), &[], &[])
        .unwrap();
    assert!(matches!(
        publisher.finish_deferred(),
        PublishedShootdown::Settled(ShootdownOutcome::NothingPublished(_))
    ));
    // SAFETY: as above.
    let mut publisher = unsafe {
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new_deferred(
            &mut base,
            &coherency,
            &mut driver,
        )
    };
    test_unmap(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
    )
    .unwrap();
    assert!(matches!(
        publisher.finish_deferred(),
        PublishedShootdown::Settled(ShootdownOutcome::Completed(_))
    ));
}

/// D1 option B3: a pending shootdown is awaited for its permit; dropping one
/// unacknowledged fails stop.
#[test]
#[allow(
    unsafe_code,
    reason = "the test's coherency domain outlives every pending shootdown it hands back"
)]
fn an_unawaited_pending_shootdown_panics() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let coherency = AddressSpaceCoherency::<4>::new(region.address_space_key());
    let cpu0 = CpuIndex::new(0).unwrap();
    let cpu1 = CpuIndex::new(1).unwrap();
    let _resident1 = coherency.enter(cpu1).unwrap();
    let mut base = FakePublisher::for_region(&region);
    let mut driver = DeterministicShootdownDriver::new(cpu0);
    let authorization = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    // SAFETY: `coherency` outlives every pending shootdown in this test.
    let mut publisher = unsafe {
        CoherentAddressSpacePublisher::<_, _, 4, 8>::new_deferred(
            &mut base,
            &coherency,
            &mut driver,
        )
    };
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        authorization,
        0,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    let PublishedShootdown::Pending(pending) = publisher.finish_deferred() else {
        panic!("a remote resident left nothing pending")
    };
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(pending)));
    assert_eq!(
        dropped
            .expect_err("an unawaited shootdown must panic")
            .downcast_ref::<&str>()
            .copied(),
        Some("a published shootdown was dropped before its acknowledgement")
    );
}

#[test]
fn coherent_map_protect_unmap_wait_for_cross_cpu_acknowledgements() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let coherency = AddressSpaceCoherency::<4>::new(region.address_space_key());
    let cpu0 = CpuIndex::new(0).unwrap();
    let cpu1 = CpuIndex::new(1).unwrap();
    let cpu2 = CpuIndex::new(2).unwrap();
    let _resident0 = coherency.enter(cpu0).unwrap();
    let _resident1 = coherency.enter(cpu1).unwrap();
    let _resident2 = coherency.enter(cpu2).unwrap();
    let mut base = FakePublisher::for_region(&region);
    let mut driver = DeterministicShootdownDriver::new(cpu0);

    let authorization = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    {
        let mut publisher =
            CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
        test_map(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            authorization,
            0,
            PAGE_SIZE * 2,
            Protection::READ_WRITE,
        )
        .unwrap();
    }
    assert_eq!(coherency.published_generation(), 1);
    assert_eq!(authority.active_lease_count(), 1);

    {
        let mut publisher =
            CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
        test_protect(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            PAGE_SIZE * 2,
            Protection::READ,
        )
        .unwrap();
    }
    assert_eq!(coherency.published_generation(), 2);
    assert_eq!(authority.active_lease_count(), 1);

    {
        let mut publisher =
            CoherentAddressSpacePublisher::<_, _, 4, 8>::new(&mut base, &coherency, &mut driver);
        test_unmap(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            PAGE_SIZE * 2,
        )
        .unwrap();
    }
    assert_eq!(coherency.published_generation(), 3);
    assert_eq!(authority.active_lease_count(), 0);
    assert!(region.mappings().iter().all(Option::is_none));
    assert_eq!(driver.wait_steps, 6);
    assert_eq!(driver.delivered.len(), 6);
    for (index, (target, request)) in driver.delivered.iter().copied().enumerate() {
        assert!(target == cpu1 || target == cpu2);
        assert_eq!(request.generation(), u64::try_from(index / 2 + 1).unwrap());
        assert_eq!(
            request.mutation(),
            [
                MappingMutation::Map,
                MappingMutation::Protect,
                MappingMutation::Unmap,
            ][index / 2]
        );
        assert_eq!(
            request.scope(),
            InvalidationScope::Pages {
                start: PAGE_SIZE,
                byte_len: PAGE_SIZE * 2,
            }
        );
    }
}

#[test]
fn atomic_wait_key_uses_object_identity_and_byte_offset() {
    let mut authority = TestObjects::<2, 4>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<2>(PAGE_SIZE, PAGE_SIZE * 4);
    let token = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    let mut publisher = FakePublisher::for_region(&region);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        token,
        PAGE_SIZE * 2,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    let alias = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE * 2,
        alias,
        PAGE_SIZE * 2,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();

    let key = region.resolve_atomic_wait_key(PAGE_SIZE + 0x124).unwrap();
    assert_eq!(key.object(), object.object_id().unwrap());
    assert_eq!(key.object_offset(), PAGE_SIZE * 2 + 0x124);
    assert_eq!(
        region
            .resolve_atomic_wait_key(PAGE_SIZE * 2 + 0x124)
            .unwrap(),
        key
    );
    assert_eq!(
        region.resolve_atomic_wait_key(PAGE_SIZE + PAGE_SIZE - 2),
        Err(AddressRegionError::Unmapped)
    );
    assert_eq!(
        region.resolve_atomic_wait_key(u64::MAX - 1),
        Err(AddressRegionError::Overflow)
    );
}

#[test]
fn mapping_authority_is_captured_across_protect_and_split_replacements() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE_EXECUTE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 8);
    let read = authorization(&mut authority, object, &region, Protection::READ);
    let mut publisher = FakePublisher::for_region(&region);

    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        read,
        0,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    assert!(matches!(
        test_protect(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE,
            PAGE_SIZE,
            Protection::READ_WRITE,
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::Object(MemoryObjectError::ProtectionCeiling)
        ))
    ));
    test_unmap(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
    )
    .unwrap();

    let read_write = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        read_write,
        0,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    let read_execute = authorization(&mut authority, object, &region, Protection::READ_EXECUTE);
    test_protect(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    test_unmap(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
    )
    .unwrap();

    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        read_execute,
        0,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    test_protect(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
        Protection::READ_EXECUTE,
    )
    .unwrap();
}

#[test]
fn object_wide_wx_aliases_and_publisher_failures_are_rejected_without_mutation() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE_EXECUTE);
    let mut first = region::<2>(PAGE_SIZE, PAGE_SIZE * 4);
    let read_write = authorization(&mut authority, object, &first, Protection::READ_WRITE);
    let mut publisher = FakePublisher::for_region(&first);
    test_map(
        &mut first,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        read_write,
        0,
        PAGE_SIZE,
        Protection::READ_WRITE,
    )
    .unwrap();
    let mut second = region::<2>(PAGE_SIZE * 5, PAGE_SIZE * 2);
    let read_execute = authorization(&mut authority, object, &second, Protection::READ_EXECUTE);
    let mut second_publisher = FakePublisher::for_region(&second);
    assert!(matches!(
        test_map(
            &mut second,
            &mut authority,
            &mut second_publisher,
            PAGE_SIZE * 5,
            read_execute,
            PAGE_SIZE,
            PAGE_SIZE,
            Protection::READ_EXECUTE,
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::Object(MemoryObjectError::WritableExecutableAlias)
        ))
    ));
    assert_eq!(authority.active_lease_count(), 1);

    let mut failed = region::<2>(PAGE_SIZE * 8, PAGE_SIZE * 2);
    let read_write_execute = authorization(
        &mut authority,
        object,
        &failed,
        Protection::READ_WRITE_EXECUTE,
    );
    let mut failed_publisher = FakePublisher::for_region(&failed);
    failed_publisher.fail = true;
    assert_eq!(
        test_map(
            &mut failed,
            &mut authority,
            &mut failed_publisher,
            PAGE_SIZE * 8,
            read_write_execute,
            PAGE_SIZE * 2,
            PAGE_SIZE,
            Protection::READ,
        ),
        Err(AddressSpaceTransactionError::Publish(()))
    );
    assert!(failed.mappings().iter().all(Option::is_none));
    assert_eq!(authority.active_lease_count(), 1);

    let retry = authorization(
        &mut authority,
        object,
        &failed,
        Protection::READ_WRITE_EXECUTE,
    );
    failed_publisher.fail = false;
    test_map(
        &mut failed,
        &mut authority,
        &mut failed_publisher,
        PAGE_SIZE * 8,
        retry,
        PAGE_SIZE * 2,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(failed_publisher.calls, 2);
    assert_eq!(failed.mappings().iter().flatten().count(), 1);
    assert_eq!(authority.active_lease_count(), 2);
}

#[test]
fn partial_unmap_needs_split_capacity_and_rolls_back_before_publication() {
    let mut authority = TestObjects::<2, 4>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<1>(PAGE_SIZE, PAGE_SIZE * 4);
    let read_write = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    let mut publisher = FakePublisher::for_region(&region);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE,
        read_write,
        0,
        PAGE_SIZE * 3,
        Protection::READ,
    )
    .unwrap();
    let calls_before = publisher.calls;
    assert_eq!(
        test_unmap(
            &mut region,
            &mut authority,
            &mut publisher,
            PAGE_SIZE * 2,
            PAGE_SIZE
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::Capacity
        ))
    );
    assert_eq!(publisher.calls, calls_before);
    assert_eq!(region.mappings()[0].unwrap().byte_len(), PAGE_SIZE * 3);
    assert_eq!(authority.active_lease_count(), 1);
}

#[test]
fn map_anywhere_uses_first_fit_and_reports_fragmented_exhaustion() {
    let mut authority = TestObjects::<2, 8>::new();
    let object = object(&mut authority, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 4);
    let mut publisher = FakePublisher::for_region(&region);

    for virtual_start in [PAGE_SIZE, PAGE_SIZE * 3] {
        let read_write = authorization(&mut authority, object, &region, Protection::READ_WRITE);
        test_map(
            &mut region,
            &mut authority,
            &mut publisher,
            virtual_start,
            read_write,
            0,
            PAGE_SIZE,
            Protection::READ,
        )
        .unwrap();
    }
    let anywhere = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    assert_eq!(
        test_map_anywhere(
            &mut region,
            &mut authority,
            &mut publisher,
            anywhere,
            0,
            PAGE_SIZE,
            Protection::READ,
        )
        .unwrap(),
        PAGE_SIZE * 2
    );
    let last_fixed = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    test_map(
        &mut region,
        &mut authority,
        &mut publisher,
        PAGE_SIZE * 4,
        last_fixed,
        0,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    let exhausted = authorization(&mut authority, object, &region, Protection::READ_WRITE);
    assert!(matches!(
        test_map_anywhere(
            &mut region,
            &mut authority,
            &mut publisher,
            exhausted,
            0,
            PAGE_SIZE,
            Protection::READ,
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::NoSpace
        ))
    ));
}

#[test]
fn space_region_and_lease_identities_reject_swaps_overlaps_and_stale_releases() {
    let mut spaces = space_authority::<2, 3>();
    let first_space = spaces.create_address_space().unwrap();
    let recreated_space = {
        let mut transient = space_authority::<1, 1>();
        transient.create_address_space().unwrap()
    };
    let mut other_registry = space_authority::<1, 1>();
    let other_space = other_registry.create_address_space().unwrap();
    assert_ne!(first_space, recreated_space);
    assert_ne!(first_space, other_space);
    let second_space = spaces.create_address_space().unwrap();
    let mut first: AddressRegion<2> = spaces
        .create_region(first_space, PAGE_SIZE, PAGE_SIZE * 2)
        .unwrap();
    assert!(matches!(
        spaces.create_region::<2>(first_space, PAGE_SIZE * 2, PAGE_SIZE),
        Err(AddressRegionError::Overlap)
    ));
    let second: AddressRegion<2> = spaces
        .create_region(first_space, PAGE_SIZE * 4, PAGE_SIZE * 2)
        .unwrap();

    let mut objects = TestObjects::<1, 4>::new();
    let object = object(&mut objects, Protection::READ_WRITE_EXECUTE);
    let read = authorization(&mut objects, object, &first, Protection::READ);
    let mut swapped_publisher = FakePublisher {
        address_space: second_space,
        calls: 0,
        fail: false,
        undone: false,
        last_before: 0,
        last_after: 0,
    };
    assert!(matches!(
        test_map(
            &mut first,
            &mut objects,
            &mut swapped_publisher,
            PAGE_SIZE,
            read,
            0,
            PAGE_SIZE,
            Protection::READ,
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::PublisherIdentity
        ))
    ));
    assert_eq!(swapped_publisher.calls, 0);

    let mut publisher = FakePublisher::for_region(&first);
    let read = authorization(&mut objects, object, &first, Protection::READ);
    test_map(
        &mut first,
        &mut objects,
        &mut publisher,
        PAGE_SIZE,
        read,
        0,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    let stale_lease = first.mappings()[0].unwrap().lease();
    let error = {
        let (authority, registry) = objects.split_mut();
        let mut plan = ReplacePlan::<2>::new();
        authority
            .prepare_replace::<2, 1>(
                registry,
                &mut plan,
                first_space,
                second.region,
                &[stale_lease],
                &[],
                &[],
                None,
            )
            .err()
            .expect("foreign-region lease replacement must fail")
    };
    assert_eq!(error.error(), MemoryObjectError::ForeignLease);
    assert!(error.into_final_releases().is_empty());
    test_protect(
        &mut first,
        &mut objects,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE,
        Protection::READ,
    )
    .unwrap();
    let error = {
        let (authority, registry) = objects.split_mut();
        let mut plan = ReplacePlan::<2>::new();
        authority
            .prepare_replace::<2, 1>(
                registry,
                &mut plan,
                first_space,
                first.region,
                &[stale_lease],
                &[],
                &[],
                None,
            )
            .err()
            .expect("stale lease replacement must fail")
    };
    assert_eq!(error.error(), MemoryObjectError::InvalidLease);
    assert!(error.into_final_releases().is_empty());
}

#[test]
fn object_authorizations_cannot_replay_across_authority_domains() {
    let mut spaces = space_authority::<1, 1>();
    let space = spaces.create_address_space().unwrap();
    let mut region: AddressRegion<1> = spaces.create_region(space, PAGE_SIZE, PAGE_SIZE).unwrap();

    let mut registry = ObjectRegistry::<2>::new();
    let first_creation = registry.create(DW_OBJECT_TYPE_MEMORY_OBJECT).unwrap();
    let mut first = MemoryObjectAuthority::<1, 1>::new();
    let first_backing = crate::memory::frame_roles::synthetic_allocator_backing(0x20_000, 1);
    let first_object = first
        .grant_backing(
            &first_creation,
            first_backing,
            PAGE_SIZE,
            MemoryObjectKind::PageBacked,
            Protection::READ,
        )
        .unwrap();
    let first_owner = registry.creation_into_internal(first_creation).unwrap();
    assert_eq!(first_object.object_id(), Some(first_owner.id()));
    let resolved = crate::handle::resolve_test_internal_owner(
        &mut registry,
        &first_owner,
        deepwyrm_abi::dw_object_compatible_rights(DW_OBJECT_TYPE_MEMORY_OBJECT),
    );
    let authorization = region
        .authorize_map(&first, resolved, Protection::READ)
        .unwrap();

    let second_creation = registry.create(DW_OBJECT_TYPE_MEMORY_OBJECT).unwrap();
    let mut second = MemoryObjectAuthority::<1, 1>::new();
    let second_backing = crate::memory::frame_roles::synthetic_allocator_backing(0x40_000, 1);
    let second_object = second
        .grant_backing(
            &second_creation,
            second_backing,
            PAGE_SIZE,
            MemoryObjectKind::PageBacked,
            Protection::READ,
        )
        .unwrap();
    let _second_owner = registry.creation_into_internal(second_creation).unwrap();
    assert_ne!(first_object, second_object);

    let mut publisher = FakePublisher::for_region(&region);
    let failure = region
        .map(
            &mut second,
            &mut registry,
            &mut publisher,
            PAGE_SIZE,
            authorization,
            0,
            PAGE_SIZE,
            Protection::READ,
        )
        .unwrap_err();
    assert!(matches!(
        failure.error(),
        AddressSpaceTransactionError::Model(AddressRegionError::Object(
            MemoryObjectError::InvalidObjectKey
        ))
    ));
    assert!(failure.into_final_releases().is_empty());
    assert_eq!(publisher.calls, 0);
    assert_eq!(second.active_lease_count(), 0);
}

#[test]
#[allow(
    unsafe_code,
    reason = "test-local AddressSpaceAuthority uniquely owns its synthetic address-space identities"
)]
fn root_region_handle_close_preserves_address_space_until_process_exit() {
    type Tasks = TaskAuthority<2, 2, 2, 2>;
    let mut registry = ObjectRegistry::<8>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let (process, process_handle) = tasks.create_process(&mut registry, &root_owner).unwrap();
    let mut spaces = unsafe { AddressSpaceAuthority::<2, 2>::new() };
    let mut regions = AddressRegionObjectAuthority::<2, 4>::new();

    let (region_key, region_handle): (AddressRegionObjectKey, _) = regions
        .create_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            process,
            &process_handle,
        )
        .unwrap();
    assert_eq!(
        tasks.root_region(process).unwrap(),
        Some(region_key.object_id())
    );
    assert_eq!(
        regions
            .region(region_key)
            .unwrap()
            .mappings()
            .iter()
            .flatten()
            .count(),
        0
    );
    assert!(registry.release_handle(region_handle).unwrap().is_none());
    assert!(matches!(
        regions.create_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            process,
            &process_handle
        ),
        Err(AddressRegionObjectError::Task(TaskError::BadState))
    ));

    let operation = tasks.acquire_process_operation(process).unwrap();
    assert!(
        regions
            .region_mut_for_operation(
                &tasks,
                &operation,
                region_key,
                crate::memory::address_region::test_windows_closed(
                    regions.region(region_key).unwrap().address_space_key()
                )
            )
            .is_ok()
    );
    assert!(
        regions
            .resolve_atomic_wait_key_for_operation(&tasks, &operation, process, 0)
            .is_err()
    );
    assert!(matches!(
        tasks.terminate_process_authorized(process, 0x77),
        Err(TaskError::OperationsInFlight)
    ));
    assert_eq!(
        tasks.process_lifecycle(process),
        Ok(ProcessLifecycleState::Quiescing)
    );
    // Work admitted before gate-close retains exact access authority, while a
    // new mapping/atomic setup cannot start.
    assert!(
        regions
            .region_mut_for_operation(
                &tasks,
                &operation,
                region_key,
                crate::memory::address_region::test_windows_closed(
                    regions.region(region_key).unwrap().address_space_key()
                )
            )
            .is_ok()
    );
    assert_eq!(
        tasks.acquire_process_operation(process).err(),
        Some(TaskError::BadState)
    );
    tasks.release_process_operation(operation).unwrap();

    let effects = tasks.terminate_process_authorized(process, 0x77).unwrap();
    let (_, drained) = tasks
        .drain_exited_process_handles_stepwise(&mut registry, process)
        .unwrap();
    assert_eq!(drained, 0);
    let (process_pin, thread_pins, resources) = effects.into_parts();
    assert!(thread_pins.into_iter().flatten().next().is_none());
    assert!(resources.into_iter().flatten().next().is_none());
    assert!(
        registry
            .release_internal(process_pin.unwrap())
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        regions.region_mut_for_live_process(
            &tasks,
            region_key,
            crate::memory::address_region::test_windows_closed(
                regions.region(region_key).unwrap().address_space_key()
            )
        ),
        Err(AddressRegionObjectError::Task(TaskError::BadState))
    ));

    let quiescence = tasks.process_quiescence_proof(process).unwrap();
    assert!(
        regions
            .region_mut_for_quiesced_teardown(
                &tasks,
                &quiescence,
                region_key,
                crate::memory::address_region::test_windows_closed(
                    regions.region(region_key).unwrap().address_space_key()
                )
            )
            .is_ok()
    );

    let blocked = crate::task::BlockedOperationRegistry::<2>::new();
    let drained = blocked.drained_after_quiesce(&tasks, &quiescence).unwrap();
    let closed = crate::memory::address_region::test_windows_closed(
        regions.region(region_key).unwrap().address_space_key(),
    );
    let runtime_pin = regions
        .retire_quiesced_root(&mut tasks, process, &quiescence, &blocked, drained, closed)
        .unwrap();
    let region_final = registry.release_internal(runtime_pin).unwrap().unwrap();
    let finalization = regions
        .take_finalization(&mut spaces, region_final)
        .unwrap();
    assert!(complete_address_region_finalization(&mut registry, finalization).is_none());
    assert_eq!(tasks.root_region(process), Ok(None));

    let process_final = registry.release_handle(process_handle).unwrap().unwrap();
    let task_finalization = tasks.take_finalization(process_final).unwrap();
    assert!(complete_task_finalization(&mut registry, task_finalization).is_none());
    let root_final = registry.release_internal(root_owner).unwrap().unwrap();
    let root_finalization = tasks.take_finalization(root_final).unwrap();
    assert!(complete_task_finalization(&mut registry, root_finalization).is_none());
}

#[test]
#[allow(
    unsafe_code,
    reason = "test-local AddressSpaceAuthority uniquely owns its synthetic address-space identities"
)]
fn prepared_root_region_cancel_restores_process_and_address_space_capacity() {
    type Tasks = TaskAuthority<2, 2, 2, 2>;
    let mut registry = ObjectRegistry::<8>::new();
    let mut tasks = Tasks::new();
    let (_root, root_owner) = tasks.create_root_group(&mut registry).unwrap();
    let prepared_process = tasks.prepare_process(&mut registry, &root_owner).unwrap();
    let attachment = prepared_process
        .reserve_root_region_attachment(&mut tasks)
        .unwrap();
    let mut spaces = unsafe { AddressSpaceAuthority::<1, 1>::new() };
    let mut regions = AddressRegionObjectAuthority::<1, 4>::new();

    let prepared_region = regions
        .prepare_root_region(
            &mut registry,
            &mut tasks,
            &mut spaces,
            prepared_process.key(),
            prepared_process.handle(),
            attachment,
        )
        .unwrap();
    assert_eq!(tasks.root_region(prepared_process.key()).unwrap(), None);
    prepared_region.cancel(&mut registry, &mut tasks, &mut spaces, &mut regions);
    assert_eq!(tasks.root_region(prepared_process.key()).unwrap(), None);

    let space = spaces.create_address_space().unwrap();
    spaces.release_address_space(space).unwrap();
    assert!(prepared_process.cancel(&mut tasks, &mut registry).is_none());
    let root_final = registry.release_internal(root_owner).unwrap().unwrap();
    let root_finalization = tasks.take_finalization(root_final).unwrap();
    assert!(complete_task_finalization(&mut registry, root_finalization).is_none());
}

#[test]
#[allow(
    unsafe_code,
    reason = "test-local AddressSpaceAuthority uniquely owns its synthetic address-space identities"
)]
fn address_space_identity_release_refuses_live_region_records() {
    let mut spaces = unsafe { AddressSpaceAuthority::<1, 1>::new() };
    let address_space = spaces.create_address_space().unwrap();
    let region = spaces
        .create_region::<1>(address_space, PAGE_SIZE, PAGE_SIZE)
        .unwrap();
    assert_eq!(
        spaces.release_address_space(address_space),
        Err(AddressRegionError::LiveRegions)
    );
    spaces.release_region(&region).unwrap();
    spaces.release_address_space(address_space).unwrap();
    assert_eq!(
        spaces.release_address_space(address_space),
        Err(AddressRegionError::OutsideRegion)
    );
}

/// D1 commit 5: a copied residency witness is revalidated against the live
/// residency, so a copy outlives neither the residency it names nor a later
/// entry by the same CPU.
#[test]
fn a_residency_witness_is_valid_only_for_its_live_epoch() {
    let coherency = AddressSpaceCoherency::<2>::new(AddressSpaceKey::for_test(21, 23));
    let cpu = CpuIndex::new(1).unwrap();
    let residency = coherency.enter(cpu).unwrap();
    let witness = residency.witness();
    assert_eq!(witness.cpu(), cpu);
    assert_eq!(coherency.validate_residency(witness), Ok(()));
    coherency.leave_after_local_flush(residency).unwrap();
    assert_eq!(
        coherency.validate_residency(witness),
        Err(AddressSpaceCoherencyError::NotResident)
    );
    let again = coherency.enter(cpu).unwrap();
    assert_eq!(
        coherency.validate_residency(witness),
        Err(AddressSpaceCoherencyError::StaleResidency)
    );
    assert_eq!(coherency.validate_residency(again.witness()), Ok(()));
    coherency.leave_after_local_flush(again).unwrap();
}

/// DW2 M4b: a map, protect or unmap made in steps leaves the slots and
/// leases one step would. Pieces of one object that continue each other
/// in address, offset, authority and protection merge; anything else
/// stays apart.
#[test]
fn pieces_that_continue_each_other_merge_into_one_mapping() {
    let mut objects = TestObjects::<2, 8>::new();
    let object = object(&mut objects, Protection::READ_WRITE);
    // Two slots: four separate pieces could not fit.
    let mut region = region::<2>(PAGE_SIZE, PAGE_SIZE * 8);
    let mut publisher = FakePublisher::for_region(&region);
    for step in 0..4 {
        let authorization = authorization(&mut objects, object, &region, Protection::READ_WRITE);
        test_map(
            &mut region,
            &mut objects,
            &mut publisher,
            PAGE_SIZE * (1 + 2 * step),
            authorization,
            PAGE_SIZE * 2 * step,
            PAGE_SIZE * 2,
            Protection::READ_WRITE,
        )
        .unwrap();
    }
    let only = |region: &AddressRegion<2>| {
        let mut mappings = region.mappings().iter().flatten();
        let mapping = *mappings.next().unwrap();
        assert!(mappings.next().is_none());
        (mapping.virtual_start(), mapping.byte_len())
    };
    assert_eq!(only(&region), (PAGE_SIZE, PAGE_SIZE * 8));
    assert_eq!(objects.active_lease_count(), 1);

    // A protect in two steps splits, then merges again.
    test_protect(
        &mut region,
        &mut objects,
        &mut publisher,
        PAGE_SIZE,
        PAGE_SIZE * 4,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(region.mappings().iter().flatten().count(), 2);
    test_protect(
        &mut region,
        &mut objects,
        &mut publisher,
        PAGE_SIZE * 5,
        PAGE_SIZE * 4,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(only(&region), (PAGE_SIZE, PAGE_SIZE * 8));
    assert_eq!(objects.active_lease_count(), 1);

    // Unmapping the middle splits it into two mappings with a lease each.
    test_unmap(
        &mut region,
        &mut objects,
        &mut publisher,
        PAGE_SIZE * 3,
        PAGE_SIZE * 2,
    )
    .unwrap();
    assert_eq!(region.mappings().iter().flatten().count(), 2);
    assert_eq!(objects.active_lease_count(), 2);

    // The hole refilled from the wrong object offset, or with another
    // protection, continues neither side: with both slots used it is
    // refused.
    for (offset, protection) in [
        (0, Protection::READ),
        (PAGE_SIZE * 2, Protection::READ_WRITE),
    ] {
        let authorization = authorization(&mut objects, object, &region, Protection::READ_WRITE);
        assert_eq!(
            test_map(
                &mut region,
                &mut objects,
                &mut publisher,
                PAGE_SIZE * 3,
                authorization,
                offset,
                PAGE_SIZE * 2,
                protection,
            ),
            Err(AddressSpaceTransactionError::Model(
                AddressRegionError::Capacity
            ))
        );
    }
    // From the right offset with the same protection it joins both sides.
    let authorization = authorization(&mut objects, object, &region, Protection::READ_WRITE);
    test_map(
        &mut region,
        &mut objects,
        &mut publisher,
        PAGE_SIZE * 3,
        authorization,
        PAGE_SIZE * 2,
        PAGE_SIZE * 2,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(only(&region), (PAGE_SIZE, PAGE_SIZE * 8));
    assert_eq!(objects.active_lease_count(), 1);
}

/// DW2 §7.3 test gap: a mapping merged from four steps holds one lease, and
/// once the object's owner is gone, unmapping it hands back exactly one
/// final release, which finalizes the object once.
#[test]
fn an_object_finalizes_once_after_its_merged_mapping_is_unmapped() {
    let mut objects = TestObjects::<2, 8>::new();
    let object = object(&mut objects, Protection::READ_WRITE);
    let mut region = region::<2>(PAGE_SIZE, PAGE_SIZE * 8);
    let mut publisher = FakePublisher::for_region(&region);
    for step in 0..4 {
        let authorization = authorization(&mut objects, object, &region, Protection::READ_WRITE);
        test_map(
            &mut region,
            &mut objects,
            &mut publisher,
            PAGE_SIZE * (1 + 2 * step),
            authorization,
            PAGE_SIZE * 2 * step,
            PAGE_SIZE * 2,
            Protection::READ_WRITE,
        )
        .unwrap();
    }
    assert_eq!(region.mappings().iter().flatten().count(), 1);
    assert_eq!(objects.active_lease_count(), 1);
    // The owner goes; the merged mapping's lease keeps the object alive.
    let owner = objects.owners[0].take().unwrap();
    assert!(objects.registry.release_internal(owner).unwrap().is_none());
    let (authority, registry) = objects.split_mut();
    let releases = region
        .unmap(
            authority,
            registry,
            &mut publisher,
            PAGE_SIZE,
            PAGE_SIZE * 8,
        )
        .unwrap();
    // The removed lease's pin is held, not released, until the removal is
    // acknowledged: the object cannot finalize before then (DW2 §10.9 review
    // F1).
    assert_eq!(releases.len(), 0);
    assert!(!releases.is_empty());
    assert_eq!(objects.active_lease_count(), 0);
    let releases = releases.settle_locally(&mut objects.registry);
    assert_eq!(releases.len(), 1);
    let release = releases.into_items().into_iter().flatten().next().unwrap();
    assert!(objects.authority.take_finalization(release).is_ok());
    assert!(region.mappings().iter().flatten().next().is_none());
}

/// DW2 M4b review D1 and D3: the whole-range check refuses a gap or a
/// range past the region's end; a full region reports `Capacity` before
/// `Overlap` unless the piece merges; a different ceiling never merges.
#[test]
fn whole_range_checks_capacity_order_and_ceilings() {
    let mut objects = TestObjects::<2, 8>::new();
    let object = object(&mut objects, Protection::READ_WRITE);
    let mut region = region::<2>(PAGE_SIZE, PAGE_SIZE * 8);
    let mut publisher = FakePublisher::for_region(&region);
    let mut map = |region: &mut AddressRegion<2>,
                   objects: &mut TestObjects<2, 8>,
                   at: u64,
                   offset: u64,
                   pages: u64,
                   ceiling: Protection| {
        let authorization = authorization(objects, object, region, ceiling);
        test_map(
            region,
            objects,
            &mut publisher,
            at,
            authorization,
            offset,
            PAGE_SIZE * pages,
            Protection::READ,
        )
    };
    map(
        &mut region,
        &mut objects,
        PAGE_SIZE,
        0,
        2,
        Protection::READ_WRITE,
    )
    .unwrap();
    // The same object and protection under another ceiling stays apart.
    map(
        &mut region,
        &mut objects,
        PAGE_SIZE * 3,
        PAGE_SIZE * 2,
        2,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(region.mappings().iter().flatten().count(), 2);

    // Mapped: [1, 5) pages. A gap or a range past the end is refused whole.
    assert_eq!(region.check_covered(PAGE_SIZE, PAGE_SIZE * 4), Ok(()));
    assert_eq!(
        region.check_covered(PAGE_SIZE, PAGE_SIZE * 5),
        Err(AddressRegionError::Unmapped)
    );
    assert_eq!(
        region.check_covered(PAGE_SIZE * 7, PAGE_SIZE * 4),
        Err(AddressRegionError::OutsideRegion)
    );

    // Full: an overlapping piece that merges with nothing is `Capacity`,
    // as before pieces merged; one that continues a mapping still fits.
    assert_eq!(
        map(
            &mut region,
            &mut objects,
            PAGE_SIZE,
            4 * PAGE_SIZE,
            1,
            Protection::READ_WRITE
        ),
        Err(AddressSpaceTransactionError::Model(
            AddressRegionError::Capacity
        ))
    );
    map(
        &mut region,
        &mut objects,
        PAGE_SIZE * 5,
        PAGE_SIZE * 4,
        2,
        Protection::READ,
    )
    .unwrap();
    assert_eq!(region.mappings().iter().flatten().count(), 2);
}

#[test]
fn removed_translations_follow_the_offset_even_above_the_address() {
    // Code review L1: an object offset above the virtual address made the
    // address-to-offset delta wrap, and the page arithmetic overflowed.
    let page = PAGE_SIZE;
    let mapping = Mapping {
        virtual_start: page,
        byte_len: 4 * page,
        backing: MemoryObjectRange::for_test(16 * page, 4 * page),
        ..EMPTY_MAPPING
    };
    let removed = |specs: &[Option<MappingSpec>]| {
        let (ranges, len) = region::removed_translations::<4>(&[mapping], specs);
        ranges[..len]
            .iter()
            .map(|range| (range.first_page, range.end_page))
            .collect::<Vec<_>>()
    };
    // The whole mapping goes.
    assert_eq!(removed(&[]), [(16, 20)]);
    // The same translations again remove nothing.
    assert_eq!(removed(&[Some(mapping.spec())]), []);
    // Its first and last pages stay at the same delta; a piece at another
    // delta reproduces nothing.
    let keep_low = MappingSpec {
        byte_len: page,
        ..mapping.spec()
    };
    let keep_high = MappingSpec {
        virtual_start: 4 * page,
        byte_len: page,
        object_offset: 19 * page,
        ..mapping.spec()
    };
    let moved = MappingSpec {
        virtual_start: 2 * page,
        byte_len: page,
        object_offset: 16 * page,
        ..mapping.spec()
    };
    assert_eq!(
        removed(&[Some(keep_low), Some(keep_high), Some(moved)]),
        [(17, 19)]
    );
}

/// Stands for a retiring root in the host model (DW2 §10.14 revision 2
/// item 1).
struct TestTeardown {
    address_space: AddressSpaceKey,
}

impl detached_seal::Sealed for TestTeardown {}

#[allow(
    unsafe_code,
    reason = "the host model has no CPU that could walk the region's root"
)]
// SAFETY: the host model has no CPU and no page tables, so nothing can walk
// the region's root.
unsafe impl DetachedTeardown for TestTeardown {
    fn address_space_key(&self) -> AddressSpaceKey {
        self.address_space
    }
}

/// DW2 §10.14 revision 2 item 1: a retiring root's mapping is removed whole
/// in one transaction, whatever its size, through the same lease
/// replacement as an unmap: an alias of the same object keeps it alive, the
/// last lease's pin is held until settled locally, and the object then
/// finalizes once. A start that is not a mapping's, or a teardown for
/// another root, changes nothing.
#[test]
fn a_retiring_roots_mapping_is_removed_whole_in_one_transaction() {
    let mut objects = TestObjects::<2, 8>::new();
    let object = object(&mut objects, Protection::READ_WRITE);
    let mut region = region::<4>(PAGE_SIZE, PAGE_SIZE * 64);
    let mut publisher = FakePublisher::for_region(&region);
    for (start, length) in [(PAGE_SIZE, PAGE_SIZE * 8), (PAGE_SIZE * 32, PAGE_SIZE * 4)] {
        let authorization = authorization(&mut objects, object, &region, Protection::READ_WRITE);
        test_map(
            &mut region,
            &mut objects,
            &mut publisher,
            start,
            authorization,
            0,
            length,
            Protection::READ_WRITE,
        )
        .unwrap();
    }
    let publications = publisher.calls;
    assert_eq!(objects.active_lease_count(), 2);
    let owner = objects.owners[0].take().unwrap();
    assert!(objects.registry.release_internal(owner).unwrap().is_none());

    let teardown = TestTeardown {
        address_space: region.address_space_key(),
    };
    let elsewhere = TestTeardown {
        address_space: AddressSpaceKey::EMPTY,
    };
    let (authority, registry) = objects.split_mut();
    for (refused, start, error) in [
        (&teardown, PAGE_SIZE * 2, AddressRegionError::Unmapped),
        (&elsewhere, PAGE_SIZE, AddressRegionError::PublisherIdentity),
    ] {
        let failure = region
            .remove_mapping_detached(authority, registry, refused, start)
            .unwrap_err();
        assert!(matches!(
            failure.error(),
            AddressSpaceTransactionError::Model(found) if *found == error
        ));
        assert!(failure.into_final_releases().is_empty());
        assert_eq!(region.mappings().iter().flatten().count(), 2);
        assert_eq!(authority.active_lease_count(), 2);
    }

    // The 8-page mapping goes in one transaction; its alias keeps the
    // object.
    let releases = region
        .remove_mapping_detached(authority, registry, &teardown, PAGE_SIZE)
        .unwrap();
    assert!(releases.settle_locally(registry).is_empty());
    assert_eq!(authority.active_lease_count(), 1);
    let left: Vec<_> = region
        .mappings()
        .iter()
        .flatten()
        .map(|mapping| (mapping.virtual_start(), mapping.byte_len()))
        .collect();
    assert_eq!(left, [(PAGE_SIZE * 32, PAGE_SIZE * 4)]);

    // The last lease's pin is held until the caller settles it.
    let releases = region
        .remove_mapping_detached(authority, registry, &teardown, PAGE_SIZE * 32)
        .unwrap();
    assert_eq!(releases.len(), 0);
    assert!(!releases.is_empty());
    assert_eq!(authority.active_lease_count(), 0);
    let releases = releases.settle_locally(registry);
    assert_eq!(releases.len(), 1);
    let release = releases.into_items().into_iter().flatten().next().unwrap();
    assert!(objects.authority.take_finalization(release).is_ok());
    assert!(region.mappings().iter().flatten().next().is_none());
    // Nothing was published to the page tables.
    assert_eq!(publisher.calls, publications);
}

#[path = "large_gap_tests.rs"]
mod large_gap;
