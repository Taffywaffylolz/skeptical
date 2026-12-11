//! Restore captured values through the same supported interfaces the tweak used.

use anyhow::{bail, Context, Result};

use super::manager::OriginalState;
use crate::model::{Action, Hive, RegistryAction};
use crate::platform::{registry, win};

/// Write a captured original state back to Windows.
pub fn restore_original(action: &Action, original: &OriginalState) -> Result<()> {
    match (action, original) {
        (Action::Registry(reg), OriginalState::Registry { existed, value }) => {
            restore_registry(reg, *existed, value.as_ref())
        }
        (Action::ServiceStart { service, .. }, OriginalState::ServiceStart { start }) => {
            let Some(start) = start else {
                bail!("No original service start type was recorded");
            };
            let kind = crate::model::ServiceStart::from_raw(*start)
                .context("recorded service start type is invalid")?;
            win::set_service_start(service, kind)
        }
        (Action::ScheduledTask { path, .. }, OriginalState::TaskEnabled { enabled }) => {
            win::set_task_enabled(path, *enabled)
        }
        (
            Action::PowerSetting {
                subgroup, setting, ..
            },
            OriginalState::PowerValues { ac, dc },
        ) => {
            let (ac, dc) = (
                ac.ok_or_else(|| anyhow::anyhow!("No original AC value recorded"))?,
                dc.ok_or_else(|| anyhow::anyhow!("No original battery value recorded"))?,
            );
            win::set_power_value(subgroup, setting, ac, dc)
        }
        (Action::SystemParameter { setting, .. }, OriginalState::SystemParameter { value }) => {
            win::spi_set(*setting, *value)
        }
        (Action::OptionalFeature { feature, .. }, OriginalState::Feature { enabled }) => {
            win::set_feature_enabled(feature, *enabled)
        }
        (Action::Capability { capability, .. }, OriginalState::Capability { value }) => {
            match value.as_deref() {
                Some(value) => registry::write(
                    Hive::CurrentUser,
                    &format!(
                        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capability}"
                    ),
                    "Value",
                    &crate::model::RegValue::String(value.to_string()),
                ),
                None => registry::delete_value(
                    Hive::CurrentUser,
                    &format!(
                        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capability}"
                    ),
                    "Value",
                ),
            }
        }
        _ => bail!("The backup record does not match its tweak action"),
    }
}

fn restore_registry(
    reg: &RegistryAction,
    existed: bool,
    value: Option<&crate::model::RegValue>,
) -> Result<()> {
    if !existed {
        registry::delete_value(reg.hive, &reg.path, &reg.name)
    } else {
        let value =
            value.ok_or_else(|| anyhow::anyhow!("Backup has no original registry value"))?;
        registry::write(reg.hive, &reg.path, &reg.name, value)
    }
}

/// Read the current state of an action, used to verify a restore.
pub fn current_matches(action: &Action, original: &OriginalState) -> Result<bool> {
    Ok(match (action, original) {
        (Action::Registry(reg), OriginalState::Registry { existed, value }) => {
            let current = registry::read(reg.hive, &reg.path, &reg.name)?;
            if !existed {
                current.is_none()
            } else {
                current.as_ref() == value.as_ref()
            }
        }
        (Action::ServiceStart { service, .. }, OriginalState::ServiceStart { start }) => {
            let current = win::service_start(service)?.map(|s| s as u32);
            current == *start
        }
        (Action::ScheduledTask { path, .. }, OriginalState::TaskEnabled { enabled }) => {
            win::task_states()?
                .get(path)
                .map(|current| current == enabled)
                .unwrap_or(false)
        }
        (
            Action::PowerSetting {
                subgroup, setting, ..
            },
            OriginalState::PowerValues { ac, dc },
        ) => match win::power_value(subgroup, setting)? {
            Some(current) => Some(current.0) == *ac && Some(current.1) == *dc,
            None => false,
        },
        (Action::SystemParameter { setting, .. }, OriginalState::SystemParameter { value }) => {
            win::spi_get(*setting)? == *value
        }
        (Action::OptionalFeature { feature, .. }, OriginalState::Feature { enabled }) => {
            win::feature_states()?
                .get(feature)
                .map(|current| current == enabled)
                .unwrap_or(false)
        }
        (Action::Capability { capability, .. }, OriginalState::Capability { value }) => {
            win::capability_value(capability)?.as_deref() == value.as_deref()
        }
        _ => false,
    })
}

/// Restore a Windows restore point where System Restore is available.
pub fn checkpoint(label: &str) -> Result<()> {
    win::create_restore_point(label)
}
