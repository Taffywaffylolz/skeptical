//! Backup and rollback engine. Every change writes a restore record *before*
//! the system is touched. Records keep exact values and types.

pub mod manager;
pub mod restore;
pub mod snapshots;

pub use manager::{Activity, ActivityKind, BackupEntry, BackupFile, BackupStore, OriginalState};
