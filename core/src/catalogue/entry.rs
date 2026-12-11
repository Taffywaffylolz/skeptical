//! Builder helpers used by the catalogue data modules.

use anyhow::{bail, Result};

use crate::model::{
    registry_location, Action, Category, Hive, RegValue, RegistryAction, Restart, Risk,
    ServiceStart, SpiSetting, Tweak,
};

/// Create a registry tweak with a full, specific explanation.
pub fn registry(
    id: &str,
    name: &str,
    category: Category,
    risk: Risk,
    hive: Hive,
    path: &str,
    value_name: &str,
    value: RegValue,
    benefit: &str,
) -> Tweak {
    let action = Action::Registry(RegistryAction {
        hive,
        path: path.into(),
        name: value_name.into(),
        value: value.clone(),
        delete: false,
    });
    let location = format!("{}\\{}\\{}", hive.short(), path, value_name);
    let mut tweak = Tweak::new(id, name, category, risk, action).benefit(benefit);
    tweak.explanation = format!(
        "{name} writes {location} and sets it to {}. {benefit} Skeptical saves the existing value first, reads the new value back from Windows, and can restore the original at any time. Nothing else in Windows is changed.",
        value.describe()
    );
    tweak
}

/// Create a registry tweak that removes a value rather than setting one.
pub fn registry_delete(
    id: &str,
    name: &str,
    category: Category,
    risk: Risk,
    hive: Hive,
    path: &str,
    value_name: &str,
    benefit: &str,
) -> Tweak {
    let action = Action::Registry(RegistryAction {
        hive,
        path: path.into(),
        name: value_name.into(),
        value: RegValue::Dword(0),
        delete: true,
    });
    let mut tweak = Tweak::new(id, name, category, risk, action).benefit(benefit);
    tweak.explanation = format!(
        "{name} removes {}\\{}\\{} so Windows returns to its built-in default. {benefit} The previous value is saved first and restored by rollback.",
        hive.short(),
        path,
        value_name
    );
    tweak
}

pub fn service(
    id: &str,
    display: &str,
    service_name: &str,
    start: ServiceStart,
    risk: Risk,
    benefit: &str,
    detail: &str,
) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        display,
        Category::Services,
        risk,
        Action::ServiceStart {
            service: service_name.into(),
            start,
        },
    )
    .benefit(benefit)
    .admin();
    tweak.explanation = format!(
        "Sets the Windows service \"{service_name}\" to {} startup through the Service Control Manager. {detail} {benefit} Skeptical records the old startup type, verifies the change, and can restore it. Core security services are never included in the catalogue.",
        start.label()
    );
    tweak
}

pub fn task(id: &str, display: &str, path: &str, risk: Risk, benefit: &str, detail: &str) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        display,
        Category::Startup,
        risk,
        Action::ScheduledTask {
            path: path.into(),
            disable: true,
        },
    )
    .benefit(benefit)
    .admin();
    tweak.explanation = format!(
        "Disables the scheduled task {path} through Task Scheduler. {detail} {benefit} The task definition stays on disk; Skeptical records whether it was enabled and rollback turns it back on. Windows Update, Defender and servicing tasks are not listed.",
    );
    tweak
}

pub fn power(
    id: &str,
    name: &str,
    category: Category,
    subgroup: &str,
    setting: &str,
    ac: u32,
    dc: u32,
    risk: Risk,
    detail: &str,
) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        name,
        category,
        risk,
        Action::PowerSetting {
            subgroup: subgroup.into(),
            setting: setting.into(),
            ac,
            dc,
        },
    )
    .benefit(detail)
    .admin();
    tweak.explanation = format!(
        "Changes a power management value on the active scheme for both wall power and battery. AC value {ac}, battery value {dc}. {detail} Skeptical uses powercfg, reads the value back, and restores the previous AC/DC pair on rollback. Some values only apply after a restart.",
    );
    tweak
}

pub fn system_param(
    id: &str,
    name: &str,
    category: Category,
    setting: SpiSetting,
    value: bool,
    risk: Risk,
    benefit: &str,
    detail: &str,
) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        name,
        category,
        risk,
        Action::SystemParameter { setting, value },
    )
    .benefit(benefit)
    .restart(Restart::Explorer);
    tweak.explanation = format!(
        "Changes the Windows setting \"{}\" with SystemParametersInfo, the supported Win32 interface for this preference, instead of writing the registry directly. {detail} Skeptical reads the current value first and can switch it back. Explorer restart makes the change visible immediately.",
        setting.label()
    );
    tweak
}

pub fn feature(
    id: &str,
    name: &str,
    feature_name: &str,
    enable: bool,
    risk: Risk,
    benefit: &str,
    detail: &str,
) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        name,
        Category::Windows,
        risk,
        Action::OptionalFeature {
            feature: feature_name.into(),
            enable,
        },
    )
    .benefit(benefit)
    .restart(Restart::Reboot)
    .admin();
    tweak.explanation = format!(
        "{} the Windows optional feature {feature_name} through DISM, the supported servicing interface. {detail} {benefit} DISM reports the new state, which Skeptical verifies. Rollback restores the earlier state. Windows may ask for a restart.",
        if enable { "Enables" } else { "Disables" }
    );
    tweak
}

pub fn capability(
    id: &str,
    name: &str,
    capability_name: &str,
    allow: bool,
    benefit: &str,
    detail: &str,
) -> Tweak {
    let mut tweak = Tweak::new(
        id,
        name,
        Category::Privacy,
        Risk::Low,
        Action::Capability {
            capability: capability_name.into(),
            allow,
        },
    )
    .benefit(benefit);
    tweak.explanation = format!(
        "Changes the Windows-wide privacy permission for {capability_name} through the Capability Access Manager. {detail} Apps that ask for this permission later receive {} without a prompt. Skeptical saves the previous permission, verifies the change and can restore it. Individual apps keep their own per-app choice.",
        if allow { "access" } else { "a denial" }
    );
    tweak
}

/// Basic structural checks applied to every catalogue entry.
pub fn validate(tweak: &Tweak) -> Result<()> {
    if tweak.id.trim().is_empty() {
        bail!("empty id");
    }
    if tweak.name.trim().is_empty() {
        bail!("empty name");
    }
    if !tweak
        .id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("id '{}' is not kebab-case", tweak.id);
    }
    match &tweak.action {
        Action::Registry(reg) => {
            if reg.path.trim().is_empty() || reg.name.trim().is_empty() {
                bail!("empty registry target");
            }
        }
        Action::ServiceStart { service, .. } => {
            if service.trim().is_empty() {
                bail!("empty service name");
            }
        }
        Action::ScheduledTask { path, .. } => {
            if !path.starts_with('\\') || path.len() < 3 {
                bail!("invalid task path");
            }
        }
        Action::PowerSetting {
            subgroup, setting, ..
        } => {
            if subgroup.len() < 36 || setting.len() < 36 {
                bail!("invalid power GUID");
            }
        }
        Action::OptionalFeature { feature, .. } => {
            if feature.trim().is_empty() {
                bail!("empty feature name");
            }
        }
        Action::Capability { capability, .. } => {
            if capability.trim().is_empty() {
                bail!("empty capability");
            }
        }
        Action::SystemParameter { .. } => {}
    }
    Ok(())
}

pub fn location(tweak: &Tweak) -> String {
    match &tweak.action {
        Action::Registry(reg) => registry_location(reg),
        Action::ServiceStart { service, .. } => format!("Service {service}"),
        Action::ScheduledTask { path, .. } => format!("Task Scheduler {path}"),
        Action::PowerSetting {
            subgroup, setting, ..
        } => format!("Power scheme {subgroup}\\{setting}"),
        Action::SystemParameter { setting, .. } => {
            format!("SystemParametersInfo {}", setting.label())
        }
        Action::OptionalFeature { feature, .. } => format!("DISM feature {feature}"),
        Action::Capability { capability, .. } => format!("ConsentStore\\{capability}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_targets() {
        let tweak = registry(
            "valid-id",
            "Test",
            Category::Windows,
            Risk::Low,
            Hive::CurrentUser,
            r"Software\Test",
            "Value",
            RegValue::Dword(1),
            "Testing.",
        );
        assert!(validate(&tweak).is_ok());
        let mut bad = tweak;
        bad.id = "Not Kebab".into();
        assert!(validate(&bad).is_err());
    }
}
