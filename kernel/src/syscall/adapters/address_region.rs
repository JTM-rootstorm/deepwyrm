//! Address-region syscall decoding, authority preparation, and mutation adapters.
//!
//! Common usercopy, handle-pin, cleanup-queue, and task-status machinery remains
//! in the parent facade so this module owns only address-region transaction policy.

use super::*;

/// Every final release of one family-G transaction, held back from the
/// shared cleanup queue until that transaction's shootdown is settled (D1
/// option B2, design §11.2.9 item 4).
///
/// The adapters push into it, never into the shared queue: the mapping
/// releases of the mutation, and the lookup-pin releases of its handles. A
/// lookup pin can be the last reference to its AddressRegion or MemoryObject,
/// whose finalizer reclaims mappings, tables or backing. Any CPU that takes
/// the runtime authority drains the shared queue, so once B3 releases it
/// before the acknowledgement, a release pushed there could be reclaimed
/// first. `merge` moves the held releases only on a `ShootdownOutcome`: the
/// reclaim permit of the published shootdown, or the publisher's proof that
/// it published none. So acknowledgement precedes reclamation (H0 §12.6) is a
/// type fact for every family-G release. Dropping unmerged releases panics.
///
/// It also holds the pins of the leases the transaction removed. Until they
/// are released no other holder's release can be the last, so no object
/// whose frames a remote TLB may still map can finalize (DW2 §10.9 review,
/// finding F1). `merge` releases them under the registry.
#[must_use = "held family-G releases reach the cleanup queue only on their shootdown's settlement"]
pub(crate) struct HeldReleases<const OBJECTS: usize> {
    queue: CleanupQueue<OBJECTS>,
    unmapped: crate::memory::object::UnmappedLeasePins,
}

impl<const OBJECTS: usize> HeldReleases<OBJECTS> {
    pub(crate) fn new() -> Self {
        Self {
            queue: CleanupQueue::new(),
            unmapped: crate::memory::object::UnmappedLeasePins::empty(),
        }
    }

    fn parts(
        &mut self,
    ) -> (
        &mut CleanupQueue<OBJECTS>,
        &mut crate::memory::object::UnmappedLeasePins,
    ) {
        (&mut self.queue, &mut self.unmapped)
    }

    /// Releases every held lease pin and moves every held release into
    /// `cleanup` on the settlement of the transaction's shootdown, which this
    /// consumes.
    pub(crate) fn merge<const REGISTRY: usize, const OTHER: usize>(
        &mut self,
        _settlement: crate::memory::address_region::ShootdownOutcome,
        registry: &mut ObjectRegistry<REGISTRY>,
        cleanup: &mut CleanupQueue<OTHER>,
    ) {
        self.settle(registry, cleanup);
    }

    fn settle<const REGISTRY: usize, const OTHER: usize>(
        &mut self,
        registry: &mut ObjectRegistry<REGISTRY>,
        cleanup: &mut CleanupQueue<OTHER>,
    ) {
        self.queue.drain_into(cleanup);
        self.unmapped
            .release(registry, |release| cleanup.push(release));
    }

    #[cfg(test)]
    pub(super) fn hold_for_test(&mut self, release: FinalRelease) {
        self.queue.push(release);
    }

    #[cfg(test)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.unmapped.is_empty()
    }

    #[cfg(test)]
    pub(crate) const fn unmapped_pins(&self) -> usize {
        self.unmapped.len()
    }

    /// Host adapters drive non-coherent publishers, which publish no
    /// shootdown and so settle none.
    #[cfg(test)]
    pub(crate) fn merge_without_shootdown<const REGISTRY: usize, const OTHER: usize>(
        &mut self,
        registry: &mut ObjectRegistry<REGISTRY>,
        cleanup: &mut CleanupQueue<OTHER>,
    ) {
        self.settle(registry, cleanup);
    }
}

impl<const OBJECTS: usize> Drop for HeldReleases<OBJECTS> {
    fn drop(&mut self) {
        if !self.queue.is_empty() || !self.unmapped.is_empty() {
            // The releases and pins are leaked, not dropped: each would fail
            // stop on its own and turn this report into a double panic.
            let _leaked = core::mem::ManuallyDrop::new((
                core::mem::replace(&mut self.queue, CleanupQueue::new()),
                core::mem::replace(
                    &mut self.unmapped,
                    crate::memory::object::UnmappedLeasePins::empty(),
                ),
            ));
            panic!("family-G releases were dropped before their shootdown settled");
        }
    }
}

/// Queues a transaction's final releases and holds its unmapped lease pins,
/// both until the transaction's shootdown settles.
pub(super) fn queue_mapping_releases<const OBJECTS: usize>(
    (cleanup, unmapped): (
        &mut CleanupQueue<OBJECTS>,
        &mut crate::memory::object::UnmappedLeasePins,
    ),
    releases: crate::memory::object::MappingFinalReleases,
) {
    let (items, mut pins) = releases.into_parts();
    for release in items.into_iter().flatten() {
        cleanup.push(release);
    }
    unmapped.absorb(&mut pins);
}

pub(super) fn address_region_status(
    error: crate::memory::address_region::AddressRegionError,
) -> DwStatus {
    use crate::memory::address_region::AddressRegionError;
    use crate::memory::object::MemoryObjectError;
    match error {
        AddressRegionError::Empty
        | AddressRegionError::Unaligned
        | AddressRegionError::Overflow
        | AddressRegionError::InvalidProtection => DW_STATUS_INVALID_ARGUMENT,
        AddressRegionError::PageZero | AddressRegionError::OutsideRegion => DW_STATUS_BAD_ADDRESS,
        AddressRegionError::Overlap => deepwyrm_abi::DW_STATUS_ALREADY_EXISTS,
        AddressRegionError::Unmapped => deepwyrm_abi::DW_STATUS_NOT_FOUND,
        AddressRegionError::NoSpace => deepwyrm_abi::DW_STATUS_NO_MEMORY,
        AddressRegionError::Capacity => DW_STATUS_NO_RESOURCES,
        AddressRegionError::UnsupportedProtection => DW_STATUS_NOT_SUPPORTED,
        AddressRegionError::Object(MemoryObjectError::InsufficientRights)
        | AddressRegionError::Object(MemoryObjectError::ProtectionCeiling) => {
            DW_STATUS_ACCESS_DENIED
        }
        AddressRegionError::Object(MemoryObjectError::BackingTooSmall)
        | AddressRegionError::Object(MemoryObjectError::Empty)
        | AddressRegionError::Object(MemoryObjectError::Unaligned)
        | AddressRegionError::Object(MemoryObjectError::Overflow)
        | AddressRegionError::Object(MemoryObjectError::InvalidProtection)
        | AddressRegionError::Object(MemoryObjectError::WritableExecutableAlias) => {
            DW_STATUS_INVALID_ARGUMENT
        }
        AddressRegionError::Object(MemoryObjectError::UnsupportedProtection) => {
            DW_STATUS_NOT_SUPPORTED
        }
        AddressRegionError::LiveMappings
        | AddressRegionError::LiveRegions
        | AddressRegionError::PublisherIdentity
        | AddressRegionError::Object(_) => DW_STATUS_BAD_STATE,
    }
}

pub(crate) trait AddressSpacePublishStatus {
    fn syscall_status(&self) -> DwStatus;

    /// Names the exhausted resource when `syscall_status` is
    /// `DW_STATUS_NO_RESOURCES`, and `None` otherwise.
    ///
    /// F3A.6w. On the trait rather than beside it so a new publisher cannot
    /// answer the status question without answering the reader's, per
    /// `DIAGNOSTIC_CAUSE_CARRIAGE_CONTRACT.md` §3.2.
    fn capacity_resource(&self) -> Option<&'static str>;
}

impl AddressSpacePublishStatus for () {
    fn syscall_status(&self) -> DwStatus {
        DW_STATUS_BAD_STATE
    }

    fn capacity_resource(&self) -> Option<&'static str> {
        None
    }
}

impl<E> AddressSpacePublishStatus for crate::arch::x86_64::mm::X86AddressSpacePublishError<E> {
    fn syscall_status(&self) -> DwStatus {
        if self.is_capacity_error() {
            DW_STATUS_NO_RESOURCES
        } else {
            DW_STATUS_BAD_STATE
        }
    }

    fn capacity_resource(&self) -> Option<&'static str> {
        crate::arch::x86_64::mm::X86AddressSpacePublishError::capacity_resource(self)
    }
}

impl<E: AddressSpacePublishStatus> AddressSpacePublishStatus
    for crate::memory::address_region::CoherentPublishError<E>
{
    fn syscall_status(&self) -> DwStatus {
        match self {
            Self::Publish(error) => error.syscall_status(),
            Self::Coherency(
                crate::memory::address_region::AddressSpaceCoherencyError::GenerationExhausted,
            ) => DW_STATUS_NO_RESOURCES,
            Self::Identity | Self::InvalidBatch | Self::Coherency(_) => DW_STATUS_BAD_STATE,
        }
    }

    fn capacity_resource(&self) -> Option<&'static str> {
        match self {
            Self::Publish(error) => error.capacity_resource(),
            Self::Coherency(
                crate::memory::address_region::AddressSpaceCoherencyError::GenerationExhausted,
            ) => Some("address-space-generation"),
            Self::Identity | Self::InvalidBatch | Self::Coherency(_) => None,
        }
    }
}

/// Names the exhausted resource behind an `AddressRegionError`-derived
/// `NO_RESOURCES`. Exhaustive so a new capacity variant cannot inherit `None`.
pub(super) fn address_region_capacity_resource(
    error: crate::memory::address_region::AddressRegionError,
) -> Option<&'static str> {
    use crate::memory::address_region::AddressRegionError;
    match error {
        AddressRegionError::Capacity => Some("region-mapping-slots"),
        AddressRegionError::Empty
        | AddressRegionError::Unaligned
        | AddressRegionError::Overflow
        | AddressRegionError::InvalidProtection
        | AddressRegionError::PageZero
        | AddressRegionError::OutsideRegion
        | AddressRegionError::Overlap
        | AddressRegionError::Unmapped
        | AddressRegionError::NoSpace
        | AddressRegionError::UnsupportedProtection
        | AddressRegionError::LiveMappings
        | AddressRegionError::LiveRegions
        | AddressRegionError::PublisherIdentity
        | AddressRegionError::Object(_) => None,
    }
}

/// Names the exhausted resource behind an `AddressRegionObjectError`-derived
/// `NO_RESOURCES`. Three distinct walls reach one status here: the region
/// object table, the object registry, and a registry reference count.
pub(super) fn address_region_object_capacity_resource(
    error: crate::memory::address_region::AddressRegionObjectError,
) -> Option<&'static str> {
    use crate::memory::address_region::AddressRegionObjectError;
    match error {
        AddressRegionObjectError::Capacity => Some("region-objects"),
        AddressRegionObjectError::Registry(ObjectRegistryError::Capacity) => {
            Some("object-registry")
        }
        AddressRegionObjectError::Registry(ObjectRegistryError::ReferenceCountExhausted) => {
            Some("object-registry-refcount")
        }
        // Only `TaskError::Capacity` reaches `NO_RESOURCES` through
        // `task_status`, so the task authority needs no finer classifier here.
        AddressRegionObjectError::Task(_) => Some("task-authority"),
        AddressRegionObjectError::Model(error) => address_region_capacity_resource(error),
        AddressRegionObjectError::WrongObjectType
        | AddressRegionObjectError::WrongProcess
        | AddressRegionObjectError::RuntimePin
        | AddressRegionObjectError::LiveMappings
        | AddressRegionObjectError::BlockedOperation(_)
        | AddressRegionObjectError::Registry(_) => None,
    }
}

fn address_transaction_capacity_resource<E: AddressSpacePublishStatus>(
    error: &crate::memory::address_region::AddressSpaceTransactionError<E>,
) -> Option<&'static str> {
    match error {
        crate::memory::address_region::AddressSpaceTransactionError::Model(error) => {
            address_region_capacity_resource(*error)
        }
        crate::memory::address_region::AddressSpaceTransactionError::Publish(error) => {
            error.capacity_resource()
        }
    }
}

const MAP_SITE_REGION_RESOLVE: u8 = 0x01;
const MAP_SITE_REGION_PROCESS: u8 = 0x02;
const MAP_SITE_OPERATION_LEASE: u8 = 0x03;
const MAP_SITE_REGION_FOR_OPERATION: u8 = 0x04;
const MAP_SITE_PUBLISH: u8 = 0x06;

/// Writes the exhausted resource to the reader's transcript when a map
/// boundary collapses a typed capacity error into `DW_STATUS_NO_RESOURCES`.
///
/// F3A.6w. `site` distinguishes which of the map model's boundaries reported
/// it, and `None` renders as `unclassified` rather than being suppressed --
/// the handle-resolution boundary returns a bare status with no error value
/// left to classify, and a transcript that says so is what makes the
/// experiment decisive either way.
fn note_map_capacity(status: DwStatus, resource: Option<&'static str>, site: u8) -> DwStatus {
    if status.0 == DW_STATUS_NO_RESOURCES.0 {
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        let _ = crate::debug::emit_early_capacity_record(resource.unwrap_or("unclassified"), site);
        #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
        let _ = (resource, site);
    }
    status
}

pub(super) fn address_transaction_status<E: AddressSpacePublishStatus>(
    error: &crate::memory::address_region::AddressSpaceTransactionError<E>,
) -> DwStatus {
    match error {
        crate::memory::address_region::AddressSpaceTransactionError::Model(error) => {
            address_region_status(*error)
        }
        crate::memory::address_region::AddressSpaceTransactionError::Publish(error) => {
            error.syscall_status()
        }
    }
}
pub(super) fn address_region_object_status(
    error: crate::memory::address_region::AddressRegionObjectError,
) -> DwStatus {
    use crate::memory::address_region::AddressRegionObjectError;
    match error {
        AddressRegionObjectError::Capacity => DW_STATUS_NO_RESOURCES,
        AddressRegionObjectError::WrongObjectType => DW_STATUS_WRONG_OBJECT_TYPE,
        AddressRegionObjectError::WrongProcess => DW_STATUS_BAD_HANDLE,
        AddressRegionObjectError::RuntimePin
        | AddressRegionObjectError::LiveMappings
        | AddressRegionObjectError::BlockedOperation(_) => DW_STATUS_BAD_STATE,
        AddressRegionObjectError::Task(error) => task_status(error),
        AddressRegionObjectError::Model(error) => address_region_status(error),
        AddressRegionObjectError::Registry(ObjectRegistryError::Capacity)
        | AddressRegionObjectError::Registry(ObjectRegistryError::ReferenceCountExhausted) => {
            DW_STATUS_NO_RESOURCES
        }
        AddressRegionObjectError::Registry(_) => DW_STATUS_BAD_STATE,
    }
}

pub(crate) fn decode_map_args<U: UserPageAccess>(
    user: &mut U,
    args_address: DwUserAddress,
    args_size: u64,
) -> Result<deepwyrm_abi::DwAddressRegionMapArgsV1, DwStatus> {
    if args_size != u64::from(deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE) {
        return Err(DW_STATUS_INVALID_ARGUMENT);
    }
    let bytes = copy_input::<U, { crate::syscall::abi_bytes::ADDRESS_REGION_MAP_BYTES }>(
        user,
        args_address,
        8,
    )?;
    let args = crate::syscall::abi_bytes::decode_address_region_map(&bytes);
    if args.size != deepwyrm_abi::DW_ADDRESS_REGION_MAP_ARGS_V1_SIZE
        || args.version != 1
        || args.reserved != [0; 4]
        || args.flags.0 & !deepwyrm_abi::DW_ADDRESS_REGION_MAP_FLAGS_SUPPORTED_MASK.0 != 0
        || args.protections.0 & !deepwyrm_abi::DW_MEMORY_PROTECTION_SUPPORTED_MASK.0 != 0
    {
        return Err(DW_STATUS_INVALID_ARGUMENT);
    }
    let fixed = args.flags.0 == deepwyrm_abi::DW_ADDRESS_REGION_MAP_FLAG_FIXED.0;
    if (!fixed && args.requested_address.0 != 0) || (fixed && args.requested_address.0 == 0) {
        return Err(DW_STATUS_INVALID_ARGUMENT);
    }
    Ok(args)
}

fn map_required_rights(protection: crate::memory::address_region::Protection) -> DwRights {
    let mut bits = deepwyrm_abi::DW_RIGHT_MAP.0 | deepwyrm_abi::DW_RIGHT_READ.0;
    if protection.writable() {
        bits |= deepwyrm_abi::DW_RIGHT_WRITE.0;
    }
    if protection.executable() {
        bits |= deepwyrm_abi::DW_RIGHT_EXECUTE.0;
    }
    DwRights(bits)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AddressRegionMutationTarget {
    pub(crate) process: ProcessKey,
    pub(crate) region: crate::memory::address_region::AddressRegionObjectKey,
    pub(crate) address_space: crate::memory::address_region::AddressSpaceKey,
    pub(crate) region_key: crate::memory::address_region::RegionKey,
}

/// Move-only preparation for a delegated address-region mutation.
///
/// Handle lookup and root selection are intentionally separated from the
/// later publisher work.  The commit adapter revalidates this exact target
/// before it touches a live address-space transaction, so a guard-free
/// usercopy/paging interval cannot silently retarget a mutation.
#[must_use = "prepared address-region authority must be committed or aborted"]
pub(crate) struct PreparedAddressRegionMutation {
    target: AddressRegionMutationTarget,
}

impl PreparedAddressRegionMutation {
    pub(crate) fn target(&self) -> AddressRegionMutationTarget {
        self.target
    }

    pub(super) fn revalidate<const REGION_OBJECTS: usize, const REGION_SLOTS: usize>(
        &self,
        regions: &AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    ) -> Result<(), DwStatus> {
        let process = regions
            .region_process(self.target.region)
            .map_err(address_region_object_status)?;
        let region = regions
            .region(self.target.region)
            .map_err(address_region_object_status)?;
        if process != self.target.process
            || region.address_space_key() != self.target.address_space
            || region.region_key() != self.target.region_key
        {
            return Err(DW_STATUS_BAD_STATE);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn abort(self) {}
}

/// Resolves delegated handle authority while preserving the target Process
/// whose operation gate and architecture root own the actual mutation.
pub(crate) fn address_region_mutation_target<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    required_rights: DwRights,
    cleanup: &mut CleanupQueue<OBJECTS>,
) -> Result<AddressRegionMutationTarget, DwStatus> {
    let resolved = resolve_current(
        tasks,
        registry,
        current_process,
        address_region,
        deepwyrm_abi::DW_OBJECT_TYPE_ADDRESS_REGION,
        required_rights,
    )?;
    let region_key =
        crate::memory::address_region::AddressRegionObjectKey::from_object_id(resolved.object_id());
    let target = (|| {
        let process = regions
            .region_process(region_key)
            .map_err(address_region_object_status)?;
        let region = regions
            .region(region_key)
            .map_err(address_region_object_status)?;
        Ok(AddressRegionMutationTarget {
            process,
            region: region_key,
            address_space: region.address_space_key(),
            region_key: region.region_key(),
        })
    })();
    release_lookup_pin(registry, resolved.into_internal(), cleanup);
    target
}

/// Before the first step of an unmap or protect in steps (DW2 M4b): the
/// checks the whole call makes before changing anything (the region's
/// rights, the range in the region and wholly mapped), and the protections
/// over the range, which a protect restores if a later step fails. `Err`
/// is the status one call would have returned.
#[allow(
    clippy::type_complexity,
    reason = "the snapshot is a fixed array of (start, length, protection) pieces"
)]
pub(crate) fn address_region_range_snapshot<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    required_rights: DwRights,
    start: u64,
    byte_len: u64,
    cleanup: &mut CleanupQueue<OBJECTS>,
) -> Result<[Option<(u64, u64, u32)>; REGION_SLOTS], DwStatus> {
    let target = address_region_mutation_target(
        registry,
        tasks,
        regions,
        current_process,
        address_region,
        required_rights,
        cleanup,
    )?;
    let region = regions
        .region(target.region)
        .map_err(address_region_object_status)?;
    region
        .check_covered(start, byte_len)
        .map_err(address_region_status)?;
    let end = start + byte_len;
    let mut pieces = [None; REGION_SLOTS];
    for (slot, mapping) in region.mappings().iter().flatten().enumerate() {
        let piece_start = mapping.virtual_start().max(start);
        let piece_end = (mapping.virtual_start() + mapping.byte_len()).min(end);
        if piece_start < piece_end {
            pieces[slot] = Some((
                piece_start,
                piece_end - piece_start,
                u32::from(mapping.protection().bits()),
            ));
        }
    }
    Ok(pieces)
}

/// Short authority phase for delegated mapping or unmapping.
pub(crate) fn prepare_address_region_mutation<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    required_rights: DwRights,
    cleanup: &mut CleanupQueue<OBJECTS>,
) -> Result<PreparedAddressRegionMutation, DwStatus> {
    address_region_mutation_target(
        registry,
        tasks,
        regions,
        current_process,
        address_region,
        required_rights,
        cleanup,
    )
    .map(|target| PreparedAddressRegionMutation { target })
}

#[cfg(test)]
pub(crate) fn process_handle_target<
    const OBJECTS: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
>(
    registry: &mut ObjectRegistry<OBJECTS>,
    tasks: &TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    current_process: ProcessKey,
    process: DwHandle,
    cleanup: &mut CleanupQueue<OBJECTS>,
) -> Result<ProcessKey, DwStatus> {
    let resolved = resolve_current(
        tasks,
        registry,
        current_process,
        process,
        deepwyrm_abi::DW_OBJECT_TYPE_PROCESS,
        DW_RIGHT_MODIFY,
    )?;
    let target = ProcessKey::from_object_id(resolved.object_id());
    release_lookup_pin(registry, resolved.into_internal(), cleanup);
    Ok(target)
}

#[cfg(test)]
pub(crate) fn address_region_map<
    U: UserPageAccess,
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    user: &mut U,
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut crate::memory::address_region::AddressRegionObjectAuthority<
        REGION_OBJECTS,
        REGION_SLOTS,
    >,
    current_process: ProcessKey,
    address_region: DwHandle,
    memory_object: DwHandle,
    args_address: DwUserAddress,
    args_size: u64,
    out_address: DwUserAddress,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    let args = match decode_map_args(user, args_address, args_size) {
        Ok(args) => args,
        Err(status) => return status,
    };
    let protection =
        match crate::memory::object::MemoryProtection::mapping(args.protections.0 as u8) {
            Ok(protection) => protection,
            Err(crate::memory::object::MemoryObjectError::UnsupportedProtection) => {
                return DW_STATUS_NOT_SUPPORTED;
            }
            Err(_) => return DW_STATUS_INVALID_ARGUMENT,
        };
    let output = match preflight_output(user, out_address, 8, 8) {
        Ok(output) => output,
        Err(status) => return status,
    };
    address_region_map_preflighted(
        output,
        publisher,
        registry,
        memory,
        tasks,
        regions,
        current_process,
        address_region,
        memory_object,
        args,
        protection,
        held,
        closed,
    )
}

#[cfg(test)]
fn address_region_map_preflighted<
    PIN: crate::memory::usercopy::PinnedUserPages,
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    output: PinnedUserOutput<PIN>,
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut crate::memory::address_region::AddressRegionObjectAuthority<
        REGION_OBJECTS,
        REGION_SLOTS,
    >,
    current_process: ProcessKey,
    address_region: DwHandle,
    memory_object: DwHandle,
    args: deepwyrm_abi::DwAddressRegionMapArgsV1,
    protection: crate::memory::address_region::Protection,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    match address_region_map_model(
        publisher,
        registry,
        memory,
        tasks,
        regions,
        current_process,
        address_region,
        memory_object,
        args,
        protection,
        args.byte_len.0,
        held,
        closed,
    ) {
        Ok(address) => {
            output.commit(&encode_u64(address));
            DW_STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn address_region_map_model<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut crate::memory::address_region::AddressRegionObjectAuthority<
        REGION_OBJECTS,
        REGION_SLOTS,
    >,
    current_process: ProcessKey,
    address_region: DwHandle,
    memory_object: DwHandle,
    args: deepwyrm_abi::DwAddressRegionMapArgsV1,
    protection: crate::memory::address_region::Protection,
    room: u64,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> Result<u64, DwStatus>
where
    P::Error: AddressSpacePublishStatus,
{
    let (cleanup, unmapped) = held.parts();
    let region_resolved = resolve_current(
        tasks,
        registry,
        current_process,
        address_region,
        deepwyrm_abi::DW_OBJECT_TYPE_ADDRESS_REGION,
        DwRights(deepwyrm_abi::DW_RIGHT_MAP.0 | deepwyrm_abi::DW_RIGHT_MODIFY.0),
    )
    .map_err(|status| note_map_capacity(status, None, MAP_SITE_REGION_RESOLVE))?;
    let region_key = crate::memory::address_region::AddressRegionObjectKey::from_object_id(
        region_resolved.object_id(),
    );
    let memory_resolved = match resolve_current(
        tasks,
        registry,
        current_process,
        memory_object,
        deepwyrm_abi::DW_OBJECT_TYPE_MEMORY_OBJECT,
        map_required_rights(protection),
    ) {
        Ok(resolved) => resolved,
        Err(status) => {
            release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
            return Err(status);
        }
    };
    let target_process = match regions.region_process(region_key) {
        Ok(process) => process,
        Err(error) => {
            release_lookup_pin(registry, memory_resolved.into_internal(), cleanup);
            release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
            return Err(note_map_capacity(
                address_region_object_status(error),
                address_region_object_capacity_resource(error),
                MAP_SITE_REGION_PROCESS,
            ));
        }
    };
    let operation_lease = match tasks.acquire_process_operation(target_process) {
        Ok(lease) => lease,
        Err(error) => {
            release_lookup_pin(registry, memory_resolved.into_internal(), cleanup);
            release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
            return Err(note_map_capacity(
                task_status(error),
                Some("task-authority"),
                MAP_SITE_OPERATION_LEASE,
            ));
        }
    };
    let region = match regions.region_mut_for_operation(tasks, &operation_lease, region_key, closed)
    {
        Ok(region) => region,
        Err(error) => {
            tasks
                .release_process_operation(operation_lease)
                .unwrap_or_else(|(release_error, _)| {
                    panic!("F11 map region lookup leaked process lease: {release_error:?}")
                });
            release_lookup_pin(registry, memory_resolved.into_internal(), cleanup);
            release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
            return Err(note_map_capacity(
                address_region_object_status(error),
                address_region_object_capacity_resource(error),
                MAP_SITE_REGION_FOR_OPERATION,
            ));
        }
    };
    let authorization = match region.authorize_map(memory, memory_resolved, protection) {
        Ok(authorization) => authorization,
        Err(error) => {
            let (memory_error, releases) = error.release(registry);
            tasks
                .release_process_operation(operation_lease)
                .unwrap_or_else(|(release_error, _)| {
                    panic!("F11 map authorization leaked process lease: {release_error:?}")
                });
            queue_mapping_releases((cleanup, unmapped), releases);
            release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
            return Err(match memory_error {
                crate::memory::object::MemoryObjectError::InsufficientRights
                | crate::memory::object::MemoryObjectError::ProtectionCeiling => {
                    DW_STATUS_ACCESS_DENIED
                }
                crate::memory::object::MemoryObjectError::UnsupportedProtection => {
                    DW_STATUS_NOT_SUPPORTED
                }
                crate::memory::object::MemoryObjectError::BackingTooSmall
                | crate::memory::object::MemoryObjectError::Empty
                | crate::memory::object::MemoryObjectError::Unaligned
                | crate::memory::object::MemoryObjectError::Overflow
                | crate::memory::object::MemoryObjectError::InvalidProtection
                | crate::memory::object::MemoryObjectError::WritableExecutableAlias => {
                    DW_STATUS_INVALID_ARGUMENT
                }
                _ => DW_STATUS_BAD_STATE,
            });
        }
    };
    let fixed = args.flags.0 == deepwyrm_abi::DW_ADDRESS_REGION_MAP_FLAG_FIXED.0;
    let result = if fixed {
        region
            .map(
                memory,
                registry,
                publisher,
                args.requested_address.0,
                authorization,
                args.memory_object_offset.0,
                args.byte_len.0,
                protection,
            )
            .map(|releases| (args.requested_address.0, releases))
    } else {
        region.map_anywhere_with_room(
            memory,
            registry,
            publisher,
            authorization,
            args.memory_object_offset.0,
            args.byte_len.0,
            room,
            protection,
        )
    };
    tasks
        .release_process_operation(operation_lease)
        .unwrap_or_else(|(error, _)| panic!("F11 map leaked process lease: {error:?}"));
    release_lookup_pin(registry, region_resolved.into_internal(), cleanup);
    match result {
        Ok((address, releases)) => {
            queue_mapping_releases((cleanup, unmapped), releases);
            Ok(address)
        }
        Err(failure) => {
            let (error, releases) = failure.into_parts();
            queue_mapping_releases((cleanup, unmapped), releases);
            Err(note_map_capacity(
                address_transaction_status(&error),
                address_transaction_capacity_resource(&error),
                MAP_SITE_PUBLISH,
            ))
        }
    }
}

/// Commit a previously prepared map after guard-free usercopy/root work.
#[allow(clippy::too_many_arguments)]
pub(crate) fn address_region_map_prepared_model<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    prepared: PreparedAddressRegionMutation,
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    memory_object: DwHandle,
    args: deepwyrm_abi::DwAddressRegionMapArgsV1,
    protection: crate::memory::address_region::Protection,
    room: u64,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> Result<u64, DwStatus>
where
    P::Error: AddressSpacePublishStatus,
{
    prepared.revalidate(regions)?;
    address_region_map_model(
        publisher,
        registry,
        memory,
        tasks,
        regions,
        current_process,
        address_region,
        memory_object,
        args,
        protection,
        room,
        held,
        closed,
    )
}

pub(crate) fn address_region_unmap<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut crate::memory::address_region::AddressRegionObjectAuthority<
        REGION_OBJECTS,
        REGION_SLOTS,
    >,
    current_process: ProcessKey,
    address_region: DwHandle,
    address: DwUserAddress,
    byte_len: u64,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    let (cleanup, unmapped) = held.parts();
    let resolved = match resolve_current(
        tasks,
        registry,
        current_process,
        address_region,
        deepwyrm_abi::DW_OBJECT_TYPE_ADDRESS_REGION,
        DW_RIGHT_MODIFY,
    ) {
        Ok(resolved) => resolved,
        Err(status) => return status,
    };
    let key =
        crate::memory::address_region::AddressRegionObjectKey::from_object_id(resolved.object_id());
    let target_process = match regions.region_process(key) {
        Ok(process) => process,
        Err(error) => {
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return address_region_object_status(error);
        }
    };
    let operation_lease = match tasks.acquire_process_operation(target_process) {
        Ok(lease) => lease,
        Err(error) => {
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return task_status(error);
        }
    };
    let region = match regions.region_mut_for_operation(tasks, &operation_lease, key, closed) {
        Ok(region) => region,
        Err(error) => {
            tasks
                .release_process_operation(operation_lease)
                .unwrap_or_else(|(release_error, _)| {
                    panic!("F11 unmap region lookup leaked process lease: {release_error:?}")
                });
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return address_region_object_status(error);
        }
    };
    let result = region.unmap(memory, registry, publisher, address.0, byte_len);
    tasks
        .release_process_operation(operation_lease)
        .unwrap_or_else(|(error, _)| panic!("F11 unmap leaked process lease: {error:?}"));
    release_lookup_pin(registry, resolved.into_internal(), cleanup);
    match result {
        Ok(releases) => {
            queue_mapping_releases((cleanup, unmapped), releases);
            DW_STATUS_SUCCESS
        }
        Err(failure) => {
            let (error, releases) = failure.into_parts();
            queue_mapping_releases((cleanup, unmapped), releases);
            address_transaction_status(&error)
        }
    }
}

/// Commit a previously prepared unmap after guard-free root selection.
#[allow(clippy::too_many_arguments)]
pub(crate) fn address_region_unmap_prepared<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    prepared: PreparedAddressRegionMutation,
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    address: DwUserAddress,
    byte_len: u64,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    if let Err(status) = prepared.revalidate(regions) {
        return status;
    }
    address_region_unmap(
        publisher,
        registry,
        memory,
        tasks,
        regions,
        current_process,
        address_region,
        address,
        byte_len,
        held,
        closed,
    )
}
pub(crate) fn address_region_protect<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut crate::memory::address_region::AddressRegionObjectAuthority<
        REGION_OBJECTS,
        REGION_SLOTS,
    >,
    current_process: ProcessKey,
    address_region: DwHandle,
    address: DwUserAddress,
    byte_len: u64,
    protections: u32,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    let (cleanup, unmapped) = held.parts();
    if protections & !deepwyrm_abi::DW_MEMORY_PROTECTION_SUPPORTED_MASK.0 != 0 {
        return DW_STATUS_INVALID_ARGUMENT;
    }
    let protection = match crate::memory::object::MemoryProtection::mapping(protections as u8) {
        Ok(protection) => protection,
        Err(crate::memory::object::MemoryObjectError::UnsupportedProtection) => {
            return DW_STATUS_NOT_SUPPORTED;
        }
        Err(_) => return DW_STATUS_INVALID_ARGUMENT,
    };
    let resolved = match resolve_current(
        tasks,
        registry,
        current_process,
        address_region,
        deepwyrm_abi::DW_OBJECT_TYPE_ADDRESS_REGION,
        DW_RIGHT_MODIFY,
    ) {
        Ok(resolved) => resolved,
        Err(status) => return status,
    };
    let key =
        crate::memory::address_region::AddressRegionObjectKey::from_object_id(resolved.object_id());
    let target_process = match regions.region_process(key) {
        Ok(process) => process,
        Err(error) => {
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return address_region_object_status(error);
        }
    };
    let operation_lease = match tasks.acquire_process_operation(target_process) {
        Ok(lease) => lease,
        Err(error) => {
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return task_status(error);
        }
    };
    let region = match regions.region_mut_for_operation(tasks, &operation_lease, key, closed) {
        Ok(region) => region,
        Err(error) => {
            tasks
                .release_process_operation(operation_lease)
                .unwrap_or_else(|(release_error, _)| {
                    panic!("F11 protect region lookup leaked process lease: {release_error:?}")
                });
            release_lookup_pin(registry, resolved.into_internal(), cleanup);
            return address_region_object_status(error);
        }
    };
    let result = region.protect(memory, registry, publisher, address.0, byte_len, protection);
    tasks
        .release_process_operation(operation_lease)
        .unwrap_or_else(|(error, _)| panic!("F11 protect leaked process lease: {error:?}"));
    release_lookup_pin(registry, resolved.into_internal(), cleanup);
    match result {
        Ok(releases) => {
            queue_mapping_releases((cleanup, unmapped), releases);
            DW_STATUS_SUCCESS
        }
        Err(failure) => {
            let (error, releases) = failure.into_parts();
            queue_mapping_releases((cleanup, unmapped), releases);
            address_transaction_status(&error)
        }
    }
}

/// Commit a previously prepared protection change after guard-free root selection.
#[allow(clippy::too_many_arguments)]
pub(crate) fn address_region_protect_prepared<
    P: crate::memory::address_region::AddressSpacePublisher,
    const OBJECTS: usize,
    const MEMORY_OBJECTS: usize,
    const LEASES: usize,
    const GROUPS: usize,
    const PROCESSES: usize,
    const THREADS: usize,
    const HANDLES: usize,
    const REGION_OBJECTS: usize,
    const REGION_SLOTS: usize,
>(
    prepared: PreparedAddressRegionMutation,
    publisher: &mut P,
    registry: &mut ObjectRegistry<OBJECTS>,
    memory: &mut MemoryObjectAuthority<MEMORY_OBJECTS, LEASES>,
    tasks: &mut TaskAuthority<GROUPS, PROCESSES, THREADS, HANDLES>,
    regions: &mut AddressRegionObjectAuthority<REGION_OBJECTS, REGION_SLOTS>,
    current_process: ProcessKey,
    address_region: DwHandle,
    address: DwUserAddress,
    byte_len: u64,
    protections: u32,
    held: &mut HeldReleases<OBJECTS>,
    closed: crate::memory::address_region::WindowsClosed,
) -> DwStatus
where
    P::Error: AddressSpacePublishStatus,
{
    if let Err(status) = prepared.revalidate(regions) {
        return status;
    }
    address_region_protect(
        publisher,
        registry,
        memory,
        tasks,
        regions,
        current_process,
        address_region,
        address,
        byte_len,
        protections,
        held,
        closed,
    )
}
