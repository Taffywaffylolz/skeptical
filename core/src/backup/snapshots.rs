//! Integrity validation and human-readable manifests for backup files.

use anyhow::{bail, Result};

use super::manager::BackupFile;

/// A backup must have a timestamp, a label and at least one restore record.
pub fn validate(file: &BackupFile) -> Result<()> {
    if file.entries.is_empty() {
        bail!("Backup has no entries");
    }
    if file.created_at.trim().is_empty() {
        bail!("Backup has no creation time");
    }
    for entry in &file.entries {
        if entry.tweak_id.trim().is_empty() {
            bail!("Backup contains a record without a tweak id");
        }
        if entry.tweak_name.trim().is_empty() {
            bail!("Backup contains a record without a label");
        }
    }
    Ok(())
}

pub fn manifest(file: &BackupFile) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Skeptical backup\n{}\n{}\n\n",
        file.label, file.created_at
    ));
    for entry in &file.entries {
        out.push_str(&format!(
            "- {} [{}]\n  {}\n  created {}\n",
            entry.tweak_name,
            entry.tweak_id,
            entry.original.restore_label(),
            entry.created_at
        ));
    }
    out
}
