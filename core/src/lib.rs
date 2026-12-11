//! Skeptical engine: tweak catalogue, execution, backup and Windows integration.
//!
//! The desktop application depends on this crate for all system work. UI code
//! never touches the registry, services or the file system directly.

pub mod backup;
pub mod catalogue;
pub mod engine;
pub mod model;
pub mod platform;
pub mod system;
pub mod util;

pub use catalogue::{all as catalogue, stats as catalogue_stats};
pub use engine::{Engine, OperationOutcome, TweakStatus};
pub use model::{Category, Risk, Tweak};
