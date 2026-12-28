//! Linux update pieces. A signed manifest is checked here before any
//! package of it is read.

pub mod installer;
pub mod manifest;
pub mod program;

pub use installer::{Installed, Installer, Prepared, Reason};
