//! Prepared IPsec control primitives. Namespace reservations do not establish
//! ownership of kernel SAs/policies or authorize their deletion.
mod config;
mod control;
mod namespace;
#[cfg(target_os = "macos")]
pub mod pfkey;
#[cfg(target_os = "macos")]
mod producer;
mod snapshot;
pub use config::Config;
pub use control::{Control, Peer, Phase};
pub use namespace::{Observer, Registry, Reservation};
#[cfg(target_os = "macos")]
pub use producer::{
    Admission, InterfaceObservation, KernelClaims, NativeContext, NativeLedger, NativeObserver,
    NativePeer, ResourceClaims, RetainedInterface, UserspaceObserver,
};
pub use snapshot::Candidate;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Busy,
    /// The VIP/address refusal: the address is already on `interface`. The
    /// pair is the refusal predicate's own, shape-checked by
    /// `AddressConflict::checked`; every other `Busy` meaning stays `Busy`.
    AddressConflict(crate::helper::protocol::AddressConflict),
    Exhausted,
    Changed,
    Unavailable,
    Canceled,
    Timeout,
    Incompatible,
    Rejected,
    PermissionDenied,
}

#[cfg(test)]
mod tests;
