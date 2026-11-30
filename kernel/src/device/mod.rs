//! DW1-D typed device-resource and synthetic Interrupt authorities.

pub(crate) mod dma;
mod interrupt;
pub(crate) mod pci;
#[cfg(any(test, deepwyrm_dw1e_platform))]
mod q35_interrupt;
mod resource;

pub(crate) use interrupt::InterruptPayloadBinding;
#[cfg(test)]
pub(crate) use interrupt::{
    InterruptAckOutcome, InterruptKey, InterruptPlatformAck, InterruptPlatformModel,
    prepare_interrupt_ack,
};
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use interrupt::{
    InterruptAuthority, InterruptCleanup, InterruptCreateError, InterruptDeliveryDisposition,
    InterruptError, InterruptFinalizer, InterruptInfoProvider, InterruptPlatform,
    InterruptPlatformError, InterruptWaitOutcome, InterruptWaitSource,
    complete_interrupt_finalization, interrupt_ack, interrupt_create,
};

#[cfg(any(test, deepwyrm_dw1e_platform))]
#[cfg_attr(
    not(deepwyrm_production_product),
    allow(
        unused_imports,
        reason = "only the production product links the whole kernel; host-library and host-test builds each use a subset"
    )
)]
pub(crate) use q35_interrupt::{
    Q35BspCheckRequest, Q35BspRetirementCarrier, Q35DeliverySnapshot, Q35InterruptPlatform,
    Q35RetirementRequestStatus,
};

pub(crate) use interrupt::InterruptBinding;

pub(crate) use resource::DeviceResourceBinding;
pub(crate) use resource::{
    DeviceResourceAuthority, DeviceResourceCleanup, DeviceResourceDescriptor, DeviceResourceError,
    DeviceResourceFinalizer, DeviceResourceInfoProvider, cancel_unpublished_device_resource_claim,
    complete_device_resource_finalization, complete_device_resource_finalization_with_grants,
    pci_command, pci_config_read, pio_read, pio_write,
};
#[cfg(test)]
pub(crate) use resource::{DeviceResourceCreateError, DeviceResourceKey};

#[cfg(test)]
mod interrupt_tests;
#[cfg(test)]
mod tests;
