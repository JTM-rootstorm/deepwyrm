use super::*;

/// The alignment of a large user page (DW2 §18.1 decision 8).
const LARGE_GAP_ALIGN: u64 = 512 * PAGE_SIZE;

impl<const SLOTS: usize> AddressRegion<SLOTS> {
    pub(crate) const fn address_space_key(&self) -> AddressSpaceKey {
        self.address_space
    }

    pub(crate) const fn region_key(&self) -> RegionKey {
        self.region
    }
    pub(super) const fn new(
        address_space: AddressSpaceKey,
        region: RegionKey,
        start: u64,
        byte_len: u64,
    ) -> Self {
        Self {
            address_space,
            region,
            start,
            byte_len,
            mappings: [None; SLOTS],
        }
    }

    pub(super) const fn validate_region_interval(
        start: u64,
        byte_len: u64,
    ) -> Result<(), AddressRegionError> {
        if byte_len == 0 {
            return Err(AddressRegionError::Empty);
        }
        if start == 0 {
            return Err(AddressRegionError::PageZero);
        }
        if !start.is_multiple_of(PAGE_SIZE) || !byte_len.is_multiple_of(PAGE_SIZE) {
            return Err(AddressRegionError::Unaligned);
        }
        let end = match start.checked_add(byte_len) {
            Some(end) => end,
            None => return Err(AddressRegionError::Overflow),
        };
        if start >= USER_CANONICAL_END || end > USER_CANONICAL_END {
            return Err(AddressRegionError::OutsideRegion);
        }
        Ok(())
    }

    pub(crate) const fn mappings(&self) -> &[Option<Mapping>; SLOTS] {
        &self.mappings
    }

    /// Resolves one four-byte, readable mapped word to its stable object key.
    ///
    /// The mapping containing `virtual_address`, if any (DW2 M6 §8.5).
    pub(crate) fn mapping_containing(&self, virtual_address: u64) -> Option<Mapping> {
        self.mappings
            .iter()
            .flatten()
            .find(|mapping| {
                mapping.virtual_start <= virtual_address && virtual_address < mapping.end()
            })
            .copied()
    }

    /// Callers must first validate and hold a live user-range pin for this
    /// exact word.  That pin excludes overlapping publication, so the mapping
    /// and its lease-backed `MemoryObject` remain stable through use of the
    /// returned identity.
    pub(crate) fn resolve_atomic_wait_key(
        &self,
        virtual_address: u64,
    ) -> Result<AtomicWaitKey, AddressRegionError> {
        const ATOMIC_WORD_BYTES: u64 = 4;

        let end = virtual_address
            .checked_add(ATOMIC_WORD_BYTES)
            .ok_or(AddressRegionError::Overflow)?;
        let mapping = self
            .mappings
            .iter()
            .flatten()
            .find(|mapping| {
                mapping.virtual_start <= virtual_address
                    && end <= mapping.end()
                    && mapping.protection.contains(Protection::READ)
            })
            .ok_or(AddressRegionError::Unmapped)?;
        let offset = virtual_address
            .checked_sub(mapping.virtual_start)
            .and_then(|offset| mapping.backing.object_offset().checked_add(offset))
            .ok_or(AddressRegionError::Overflow)?;
        let object = mapping
            .object
            .object_id()
            .ok_or(AddressRegionError::Object(
                MemoryObjectError::InvalidObjectKey,
            ))?;
        Ok(AtomicWaitKey::new(object, offset))
    }

    /// Consumes one D3-resolved handle into a one-shot authorization bound to
    /// this exact region. The lookup pin becomes the mapping pre-publication
    /// lifetime owner; validation failure returns the resolved handle intact.
    pub(crate) fn authorize_map<const OBJECTS: usize, const LEASES: usize>(
        &self,
        authority: &MemoryObjectAuthority<OBJECTS, LEASES>,
        resolved: ResolvedHandle,
        ceiling: Protection,
    ) -> Result<MapAuthorization, MapAuthorizationCreateError> {
        authority.issue_map_authorization(resolved, self.address_space, self.region, ceiling)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the mapping contract keeps virtual address, backing range, effective protection, and captured source ceiling explicit at the authority boundary"
    )]
    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn map<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: AddressSpacePublisher,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        virtual_start: u64,
        authorization: MapAuthorization,
        object_offset: u64,
        byte_len: u64,
        protection: Protection,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<P::Error>> {
        let mapping_authority = match authorization.capture(self.address_space, self.region) {
            Ok(authority) => authority,
            Err(error) => {
                return Err(authorization_failure(
                    registry,
                    authorization,
                    AddressRegionError::Object(error),
                ));
            }
        };
        if let Err(error) = self.validate_interval(virtual_start, byte_len) {
            return Err(authorization_failure(registry, authorization, error));
        }
        if let Err(error) = MemoryProtection::mapping(protection.bits()) {
            return Err(authorization_failure(
                registry,
                authorization,
                protection_error(error),
            ));
        }
        let mut staged = self.current_specs();
        let length = self.mapping_count();
        let candidate = MappingSpec {
            address_space: self.address_space,
            region: self.region,
            virtual_start,
            byte_len,
            object: mapping_authority.object(),
            object_offset,
            protection,
            mapping_authority,
        };
        // A full region refuses a piece that merges with nothing before
        // looking for overlap, as it did before pieces merged.
        if length == SLOTS
            && !staged[..length].iter().flatten().any(|current| {
                super::continues(*current, candidate) || super::continues(candidate, *current)
            })
        {
            return Err(authorization_failure(
                registry,
                authorization,
                AddressRegionError::Capacity,
            ));
        }
        if staged[..length]
            .iter()
            .flatten()
            .any(|current| intersects_specs(*current, candidate))
        {
            return Err(authorization_failure(
                registry,
                authorization,
                AddressRegionError::Overlap,
            ));
        }
        let mut staged_len = length;
        if let Err(error) = push_spec(&mut staged, &mut staged_len, candidate) {
            return Err(authorization_failure(registry, authorization, error));
        }
        self.commit_specs(
            authority,
            registry,
            &mut Publishing(publisher),
            &staged,
            staged_len,
            Some(authorization),
        )
    }

    /// Maps at the lowest available page-aligned address in this region.
    ///
    /// This is the `flags = 0` allocator-chosen placement path. It advances
    /// only past existing mappings, so it considers no more than `SLOTS`
    /// occupied intervals and never searches page-by-page.
    #[cfg(test)]
    #[allow(
        clippy::too_many_arguments,
        reason = "the allocator-chosen variant intentionally mirrors the explicit fixed-map authority contract"
    )]
    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn map_anywhere<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: AddressSpacePublisher,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        authorization: MapAuthorization,
        object_offset: u64,
        byte_len: u64,
        protection: Protection,
    ) -> Result<(u64, MappingFinalReleases), AddressSpaceTransactionFailure<P::Error>> {
        self.map_anywhere_with_room(
            authority,
            registry,
            publisher,
            authorization,
            object_offset,
            byte_len,
            byte_len,
            protection,
        )
    }

    /// `map_anywhere`, at the lowest address with `room` bytes free, of
    /// which it maps the first `byte_len`: the first step of a map made in
    /// steps places the whole map (DW2 M4b).
    #[allow(
        clippy::too_many_arguments,
        reason = "the allocator-chosen variant mirrors the explicit fixed-map authority contract"
    )]
    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn map_anywhere_with_room<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: AddressSpacePublisher,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        authorization: MapAuthorization,
        object_offset: u64,
        byte_len: u64,
        room: u64,
        protection: Protection,
    ) -> Result<(u64, MappingFinalReleases), AddressSpaceTransactionFailure<P::Error>> {
        if room < byte_len || !room.is_multiple_of(PAGE_SIZE) {
            return Err(authorization_failure(
                registry,
                authorization,
                AddressRegionError::Unaligned,
            ));
        }
        if byte_len == 0 {
            return Err(authorization_failure(
                registry,
                authorization,
                AddressRegionError::Empty,
            ));
        }
        if !byte_len.is_multiple_of(PAGE_SIZE) {
            return Err(authorization_failure(
                registry,
                authorization,
                AddressRegionError::Unaligned,
            ));
        }
        if let Err(error) = MemoryProtection::mapping(protection.bits()) {
            return Err(authorization_failure(
                registry,
                authorization,
                protection_error(error),
            ));
        }
        let region_end = match self.start.checked_add(self.byte_len) {
            Some(end) => end,
            None => {
                return Err(authorization_failure(
                    registry,
                    authorization,
                    AddressRegionError::Overflow,
                ));
            }
        };
        // DW2 §18.1 decision 8: a gap where 2 MiB serves can be made first.
        let large_gap = if self.wants_large_gap(authority, &authorization, room, protection) {
            self.large_gap(region_end, room, object_offset)
        } else {
            None
        };
        if let Some(candidate) = large_gap {
            let final_releases = self.map(
                authority,
                registry,
                publisher,
                candidate,
                authorization,
                object_offset,
                byte_len,
                protection,
            )?;
            return Ok((candidate, final_releases));
        }
        let mut candidate = self.start;
        for _ in 0..SLOTS {
            let candidate_end = match candidate.checked_add(room) {
                Some(end) => end,
                None => {
                    return Err(authorization_failure(
                        registry,
                        authorization,
                        AddressRegionError::NoSpace,
                    ));
                }
            };
            if candidate_end > region_end {
                return Err(authorization_failure(
                    registry,
                    authorization,
                    AddressRegionError::NoSpace,
                ));
            }

            let mut next_candidate = candidate;
            for mapping in self.mappings.iter().flatten().copied() {
                if candidate < mapping.end() && mapping.virtual_start < candidate_end {
                    next_candidate = next_candidate.max(mapping.end());
                }
            }
            if next_candidate == candidate {
                let final_releases = self.map(
                    authority,
                    registry,
                    publisher,
                    candidate,
                    authorization,
                    object_offset,
                    byte_len,
                    protection,
                )?;
                return Ok((candidate, final_releases));
            }
            candidate = next_candidate;
        }
        Err(authorization_failure(
            registry,
            authorization,
            AddressRegionError::NoSpace,
        ))
    }

    /// Whether a map without FIXED of `room` bytes looks first for a gap
    /// where 2 MiB serves can be made (DW2 §18.1 decision 8): the object is
    /// on demand, the map is at least 2 MiB, so the object is too, and it is
    /// not executable (a large leaf never is).
    fn wants_large_gap<const OBJECTS: usize, const LEASES: usize>(
        &self,
        authority: &MemoryObjectAuthority<OBJECTS, LEASES>,
        authorization: &MapAuthorization,
        room: u64,
        protection: Protection,
    ) -> bool {
        room >= LARGE_GAP_ALIGN
            && !protection.executable()
            && authorization
                .capture(self.address_space, self.region)
                .ok()
                .and_then(|captured| authority.object_info(captured.object()).ok())
                .is_some_and(|info| info.kind() == super::super::object::MemoryObjectKind::OnDemand)
    }

    /// The lowest address in this region, inside `[self.start, region_end)`,
    /// where `room` bytes are free and which agrees with `object_offset`
    /// modulo 2 MiB (DW2 §18.1 decision 8), or `None`. Like the search of
    /// `map_anywhere_with_room`, it advances only past existing mappings,
    /// each time to the next agreeing address, so it considers at most
    /// `SLOTS + 1` candidates.
    fn large_gap(&self, region_end: u64, room: u64, object_offset: u64) -> Option<u64> {
        // The first address at or after `from` agreeing with the offset.
        let agreeing =
            |from: u64| from.checked_add(object_offset.wrapping_sub(from) & (LARGE_GAP_ALIGN - 1));
        let mut candidate = agreeing(self.start)?;
        for _ in 0..=SLOTS {
            let candidate_end = candidate.checked_add(room)?;
            if candidate_end > region_end {
                return None;
            }
            let mut next = candidate;
            for mapping in self.mappings.iter().flatten().copied() {
                if candidate < mapping.end() && mapping.virtual_start < candidate_end {
                    next = next.max(mapping.end());
                }
            }
            if next == candidate {
                return Some(candidate);
            }
            candidate = agreeing(next)?;
        }
        None
    }

    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn unmap<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: AddressSpacePublisher,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        start: u64,
        byte_len: u64,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<P::Error>> {
        let end = self
            .checked_interval_end(start, byte_len)
            .map_err(model_failure)?;
        self.require_covered(start, end).map_err(model_failure)?;
        self.rebuild(
            authority,
            registry,
            &mut Publishing(publisher),
            start,
            end,
            None,
        )
    }

    /// Removes the whole mapping that starts at `start` from a retiring
    /// root, through the same transaction as [`Self::unmap`] (the same lease
    /// replacement, removed-translation hulls and coverage pins, and final
    /// releases for the caller to settle locally), but publishing nothing:
    /// `teardown` writes no leaf, allocates no table and reclaims none (DW2
    /// §10.14 revision 2 item 1). Its cost does not depend on the mapping's
    /// size.
    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn remove_mapping_detached<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        D: DetachedTeardown,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        teardown: &D,
        start: u64,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<core::convert::Infallible>>
    {
        let mapping = self
            .mappings
            .iter()
            .flatten()
            .find(|mapping| mapping.virtual_start == start)
            .copied()
            .ok_or_else(|| model_failure(AddressRegionError::Unmapped))?;
        let end = mapping.spec().end();
        self.rebuild(
            authority,
            registry,
            &mut Detached(teardown),
            start,
            end,
            None,
        )
    }

    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    pub(crate) fn protect<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: AddressSpacePublisher,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        start: u64,
        byte_len: u64,
        protection: Protection,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<P::Error>> {
        MemoryProtection::mapping(protection.bits())
            .map_err(|error| model_failure(protection_error(error)))?;
        let end = self
            .checked_interval_end(start, byte_len)
            .map_err(model_failure)?;
        self.require_covered(start, end).map_err(model_failure)?;
        self.rebuild(
            authority,
            registry,
            &mut Publishing(publisher),
            start,
            end,
            Some(protection),
        )
    }

    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    fn rebuild<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: Publication,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        start: u64,
        end: u64,
        replacement_protection: Option<Protection>,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<P::Error>> {
        let mut staged = [None; SLOTS];
        let mut staged_len = 0;
        for mapping in self.mappings.iter().flatten().copied() {
            let spec = mapping.spec();
            if spec.end() <= start || spec.virtual_start >= end {
                push_spec(&mut staged, &mut staged_len, spec).map_err(model_failure)?;
                continue;
            }
            if spec.virtual_start < start {
                let slice = spec
                    .slice(
                        spec.virtual_start,
                        start - spec.virtual_start,
                        spec.protection,
                    )
                    .map_err(model_failure)?;
                push_spec(&mut staged, &mut staged_len, slice).map_err(model_failure)?;
            }
            let overlap_start = spec.virtual_start.max(start);
            let overlap_end = spec.end().min(end);
            if let Some(protection) = replacement_protection {
                let slice = spec
                    .slice(overlap_start, overlap_end - overlap_start, protection)
                    .map_err(model_failure)?;
                push_spec(&mut staged, &mut staged_len, slice).map_err(model_failure)?;
            }
            if spec.end() > end {
                let slice = spec
                    .slice(end, spec.end() - end, spec.protection)
                    .map_err(model_failure)?;
                push_spec(&mut staged, &mut staged_len, slice).map_err(model_failure)?;
            }
        }
        self.commit_specs(authority, registry, publisher, &staged, staged_len, None)
    }

    #[allow(
        clippy::result_large_err,
        reason = "both sides carry one transaction's final-release batch; the kernel has no heap to box it into"
    )]
    fn commit_specs<
        const OBJECTS: usize,
        const LEASES: usize,
        const REGISTRY_OBJECTS: usize,
        P: Publication,
    >(
        &mut self,
        authority: &mut MemoryObjectAuthority<OBJECTS, LEASES>,
        registry: &mut ObjectRegistry<REGISTRY_OBJECTS>,
        publisher: &mut P,
        specs: &[Option<MappingSpec>; SLOTS],
        spec_len: usize,
        authorization: Option<MapAuthorization>,
    ) -> Result<MappingFinalReleases, AddressSpaceTransactionFailure<P::Error>> {
        let old_len = self.mapping_count();
        let mut released = [EMPTY_LEASE; SLOTS];
        let mut old = [EMPTY_MAPPING; SLOTS];
        for (index, mapping) in self.mappings.iter().flatten().copied().enumerate() {
            released[index] = mapping.lease;
            old[index] = mapping;
        }
        let mut requests = [LeaseRequest::EMPTY; SLOTS];
        for (index, spec) in specs[..spec_len].iter().flatten().copied().enumerate() {
            requests[index] = LeaseRequest::new(
                spec.address_space,
                spec.region,
                spec.mapping_authority,
                spec.object_offset,
                spec.byte_len,
                spec.protection,
            );
        }
        let (removed, removed_len) =
            removed_translations::<SLOTS>(&old[..old_len], &specs[..spec_len]);
        let mut plan = ReplacePlan::<SLOTS>::new();
        let prepared = match authority.prepare_replace::<SLOTS, REGISTRY_OBJECTS>(
            registry,
            &mut plan,
            self.address_space,
            self.region,
            &released[..old_len],
            &requests[..spec_len],
            &removed[..removed_len],
            authorization,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                let model_error = error.error();
                return Err(AddressSpaceTransactionFailure {
                    error: AddressSpaceTransactionError::Model(AddressRegionError::Object(
                        model_error,
                    )),
                    final_releases: error.into_final_releases(),
                });
            }
        };
        let mut next_dense = [EMPTY_MAPPING; SLOTS];
        for (index, (spec, ticket)) in specs[..spec_len]
            .iter()
            .flatten()
            .copied()
            .zip(prepared.tickets().iter().flatten().copied())
            .enumerate()
        {
            let mapping = Mapping {
                address_space: spec.address_space,
                region: spec.region,
                virtual_start: spec.virtual_start,
                byte_len: spec.byte_len,
                object: ticket.object(),
                backing: ticket.range(),
                protection: ticket.protection(),
                mapping_authority: ticket.mapping_authority(),
                lease: ticket.lease(),
            };
            next_dense[index] = mapping;
        }
        if publisher.address_space_key() != self.address_space {
            let final_releases = prepared.rollback();
            return Err(AddressSpaceTransactionFailure {
                error: AddressSpaceTransactionError::Model(AddressRegionError::PublisherIdentity),
                final_releases,
            });
        }
        if let Err(error) = publisher.publish(
            self.address_space,
            self.region,
            &old[..old_len],
            &next_dense[..spec_len],
        ) {
            let final_releases = prepared.rollback();
            return Err(AddressSpaceTransactionFailure {
                error: AddressSpaceTransactionError::Publish(error),
                final_releases,
            });
        }

        // Publication succeeded. From this point the reference transaction is
        // infallible except for fail-stop invariant corruption.
        for (index, slot) in self.mappings.iter_mut().enumerate() {
            *slot = (index < spec_len).then(|| next_dense[index]);
        }
        Ok(prepared.commit())
    }

    fn mapping_count(&self) -> usize {
        self.mappings.iter().flatten().count()
    }

    fn current_specs(&self) -> [Option<MappingSpec>; SLOTS] {
        let mut specs = [None; SLOTS];
        for (index, mapping) in self.mappings.iter().flatten().copied().enumerate() {
            specs[index] = Some(mapping.spec());
        }
        specs
    }

    /// The checks an unmap or protect of `[start, start + byte_len)` makes
    /// before changing anything: the range is in the region and wholly
    /// mapped. A call in steps makes them once for the whole range (DW2
    /// M4b review D1), so a gap refuses it before its first step.
    pub(crate) fn check_covered(
        &self,
        start: u64,
        byte_len: u64,
    ) -> Result<(), AddressRegionError> {
        let end = self.checked_interval_end(start, byte_len)?;
        self.require_covered(start, end)
    }

    fn checked_interval_end(&self, start: u64, byte_len: u64) -> Result<u64, AddressRegionError> {
        self.validate_interval(start, byte_len)?;
        start
            .checked_add(byte_len)
            .ok_or(AddressRegionError::Overflow)
    }

    fn validate_interval(&self, start: u64, byte_len: u64) -> Result<(), AddressRegionError> {
        if byte_len == 0 {
            return Err(AddressRegionError::Empty);
        }
        if start == 0 {
            return Err(AddressRegionError::PageZero);
        }
        if !start.is_multiple_of(PAGE_SIZE) || !byte_len.is_multiple_of(PAGE_SIZE) {
            return Err(AddressRegionError::Unaligned);
        }
        let end = start
            .checked_add(byte_len)
            .ok_or(AddressRegionError::Overflow)?;
        let region_end = self
            .start
            .checked_add(self.byte_len)
            .ok_or(AddressRegionError::Overflow)?;
        if start < self.start || end > region_end || end > USER_CANONICAL_END {
            return Err(AddressRegionError::OutsideRegion);
        }
        Ok(())
    }

    fn require_covered(&self, start: u64, end: u64) -> Result<(), AddressRegionError> {
        let mut cursor = start;
        while cursor < end {
            let mapping = self
                .mappings
                .iter()
                .flatten()
                .find(|mapping| mapping.virtual_start <= cursor && cursor < mapping.end())
                .ok_or(AddressRegionError::Unmapped)?;
            cursor = mapping.end().min(end);
        }
        Ok(())
    }
}

/// How one region transaction makes its replacement visible: through an
/// [`AddressSpacePublisher`], or, for a retiring root, not at all.
trait Publication {
    type Error;

    fn address_space_key(&self) -> AddressSpaceKey;

    fn publish(
        &mut self,
        address_space: AddressSpaceKey,
        region: RegionKey,
        before: &[Mapping],
        after: &[Mapping],
    ) -> Result<(), Self::Error>;
}

/// The page-table publication every live mutation makes.
struct Publishing<'a, P>(&'a mut P);

impl<P: AddressSpacePublisher> Publication for Publishing<'_, P> {
    type Error = P::Error;

    fn address_space_key(&self) -> AddressSpaceKey {
        self.0.address_space_key()
    }

    fn publish(
        &mut self,
        address_space: AddressSpaceKey,
        region: RegionKey,
        before: &[Mapping],
        after: &[Mapping],
    ) -> Result<(), Self::Error> {
        self.0.publish_replace(address_space, region, before, after)
    }
}

/// A retiring root's lease removal (DW2 §10.14 revision 2 item 1): the
/// tables keep whatever they held until they are freed whole.
struct Detached<'a, D>(&'a D);

impl<D: DetachedTeardown> Publication for Detached<'_, D> {
    type Error = core::convert::Infallible;

    fn address_space_key(&self) -> AddressSpaceKey {
        self.0.address_space_key()
    }

    fn publish(
        &mut self,
        _address_space: AddressSpaceKey,
        _region: RegionKey,
        _before: &[Mapping],
        _after: &[Mapping],
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Per old mapping, the hull of the object pages whose (virtual address,
/// object offset) translations no new mapping reproduces (DW2 §10.9 item 1).
/// A new mapping reproduces a translation when it maps the same object at
/// the same address-to-offset delta over that address. Pages another lease
/// still covers through a different address count as removed: the release
/// judges coverage separately.
pub(super) fn removed_translations<const SLOTS: usize>(
    old: &[Mapping],
    specs: &[Option<MappingSpec>],
) -> ([RemovedRange; SLOTS], usize) {
    let mut removed = [RemovedRange::EMPTY; SLOTS];
    let mut len = 0;
    for mapping in old {
        let start = mapping.virtual_start;
        let end = start + mapping.byte_len;
        let offset = mapping.backing.object_offset();
        // The same translations: same object, same delta. Addresses and
        // offsets are page-aligned and bounded, so the deltas compare as
        // wrapping differences.
        let delta = start.wrapping_sub(offset);
        let covers = || {
            specs.iter().flatten().filter(move |spec| {
                spec.object == mapping.object
                    && spec.virtual_start.wrapping_sub(spec.object_offset) == delta
            })
        };
        let mut low = start;
        while let Some(spec) = covers().find(|spec| spec.virtual_start <= low && low < spec.end()) {
            low = spec.end();
        }
        if low >= end {
            continue;
        }
        let mut high = end;
        while let Some(spec) = covers().find(|spec| spec.virtual_start < high && high <= spec.end())
        {
            high = spec.virtual_start;
        }
        // `start <= low < high <= end`: the pages follow from the mapping's
        // own offset, with no wrapping arithmetic (code review L1).
        let page_at = |address: u64| {
            offset
                .checked_add(address - start)
                .expect("a validated mapping's object range does not overflow")
                / PAGE_SIZE
        };
        removed[len] = RemovedRange::new(mapping.object, page_at(low), page_at(high));
        len += 1;
    }
    (removed, len)
}
