//! DW0-C physical-memory foundations.
//!
//! This module is intentionally limited to sanitized physical allocation
//! facts. Page-table publication remains an architecture-owned boundary, while
//! user ranges, exact copies, `MemoryObject`, and `AddressRegion` stay portable.

pub(crate) mod kernel_stack;
mod ownership;
mod vm;

pub(crate) use ownership::frame_roles;
pub use ownership::{boot_map, physical};

pub(crate) use vm::address_region;
pub(crate) use vm::object;
pub(crate) mod user_range;
pub(crate) mod usercopy;
