//! Core tweak model: what a tweak is, what it changes, and how it is classified.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The user-facing library section a tweak belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Windows,
    Gaming,
    Cpu,
    Gpu,
    Ram,
    Storage,
    Network,
    Privacy,
    Services,
    Startup,
    Power,
    Cleanup,
    SystemTools,
}

impl Category {
    pub const ALL: [Category; 13] = [
        Category::Windows,
        Category::Gaming,
        Category::Cpu,
        Category::Gpu,
        Category::Ram,
        Category::Storage,
        Category::Network,
        Category::Privacy,
        Category::Services,
        Category::Startup,
        Category::Power,
        Category::Cleanup,
        Category::SystemTools,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Windows => "Windows",
            Category::Gaming => "Gaming",
            Category::Cpu => "CPU",
            Category::Gpu => "GPU",
            Category::Ram => "RAM",
            Category::Storage => "Storage",
            Category::Network => "Network",
            Category::Privacy => "Privacy",
            Category::Services => "Services",
            Category::Startup => "Startup",
            Category::Power => "Power",
            Category::Cleanup => "Cleanup",
            Category::SystemTools => "System Tools",
        }
    }

    /// Stable key used by the UI.
    pub fn key(self) -> &'static str {
        match self {
            Category::Windows => "windows",
            Category::Gaming => "gaming",
            Category::Cpu => "cpu",
            Category::Gpu => "gpu",
            Category::Ram => "ram",
            Category::Storage => "storage",
            Category::Network => "network",
            Category::Privacy => "privacy",
            Category::Services => "services",
            Category::Startup => "startup",
            Category::Power => "power",
            Category::Cleanup => "cleanup",
            Category::SystemTools => "system-tools",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How risky a change is. High-risk changes always need explicit confirmation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Low => "Low",
            Risk::Medium => "Medium",
            Risk::High => "High",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

/// When a change takes effect.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restart {
    None,
    Explorer,
    SignOut,
    Reboot,
}

impl Restart {
    pub fn label(self) -> &'static str {
        match self {
            Restart::None => "No restart",
            Restart::Explorer => "Restart Explorer",
            Restart::SignOut => "Sign out",
            Restart::Reboot => "Restart Windows",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hive {
    LocalMachine,
    CurrentUser,
    ClassesRoot,
    Users,
}

impl Hive {
    pub fn short(self) -> &'static str {
        match self {
            Hive::LocalMachine => "HKLM",
            Hive::CurrentUser => "HKCU",
            Hive::ClassesRoot => "HKCR",
            Hive::Users => "HKU",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegValue {
    Dword(u32),
    Qword(u64),
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    Binary(Vec<u8>),
}

impl RegValue {
    pub fn describe(&self) -> String {
        match self {
            RegValue::Dword(v) => format!("DWORD {v} (0x{v:08X})"),
            RegValue::Qword(v) => format!("QWORD {v}"),
            RegValue::String(v) => format!("\"{v}\""),
            RegValue::ExpandString(v) => format!("\"{v}\""),
            RegValue::MultiString(v) => v.join("; "),
            RegValue::Binary(v) => v
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryAction {
    pub hive: Hive,
    pub path: String,
    pub name: String,
    pub value: RegValue,
    /// When true the named value is removed; the backup keeps the original.
    pub delete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStart {
    Boot = 0,
    System = 1,
    Automatic = 2,
    Manual = 3,
    Disabled = 4,
}

impl ServiceStart {
    pub fn from_raw(v: u32) -> Option<Self> {
        Some(match v {
            0 => ServiceStart::Boot,
            1 => ServiceStart::System,
            2 => ServiceStart::Automatic,
            3 => ServiceStart::Manual,
            4 => ServiceStart::Disabled,
            _ => return None,
        })
    }
    pub fn label(self) -> &'static str {
        match self {
            ServiceStart::Boot => "Boot",
            ServiceStart::System => "System",
            ServiceStart::Automatic => "Automatic",
            ServiceStart::Manual => "Manual",
            ServiceStart::Disabled => "Disabled",
        }
    }
}

/// A boolean Windows setting configured through a supported system interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SpiSetting {
    UIEffects,
    MenuAnimation,
    ComboBoxAnimation,
    ListBoxSmoothScrolling,
    GradientCaptions,
    KeyboardCues,
    ActiveWindowTracking,
    MenuFade,
    SelectionFade,
    TooltipAnimation,
    ClientAreaAnimation,
    DragFullWindows,
    FontSmoothing,
    IconTitleWrap,
    ScreenSaverActive,
    LowPowerActive,
    PowerOffActive,
}

impl SpiSetting {
    pub fn label(self) -> &'static str {
        match self {
            SpiSetting::UIEffects => "UI effects",
            SpiSetting::MenuAnimation => "Menu animation",
            SpiSetting::ComboBoxAnimation => "Combo box animation",
            SpiSetting::ListBoxSmoothScrolling => "Smooth list scrolling",
            SpiSetting::GradientCaptions => "Caption gradients",
            SpiSetting::KeyboardCues => "Keyboard cues",
            SpiSetting::ActiveWindowTracking => "Active window tracking",
            SpiSetting::MenuFade => "Menu fade",
            SpiSetting::SelectionFade => "Selection fade",
            SpiSetting::TooltipAnimation => "Tooltip animation",
            SpiSetting::ClientAreaAnimation => "Window animations",
            SpiSetting::DragFullWindows => "Full window drag",
            SpiSetting::FontSmoothing => "Font smoothing",
            SpiSetting::IconTitleWrap => "Icon title wrap",
            SpiSetting::ScreenSaverActive => "Screen saver",
            SpiSetting::LowPowerActive => "Low power alarm",
            SpiSetting::PowerOffActive => "Critical battery alarm",
        }
    }

    pub fn requires_explorer(self) -> bool {
        true
    }
}

/// What a tweak actually does. Every variant has a matching detector, applier
/// and rollback path in `engine`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Registry(RegistryAction),
    ServiceStart {
        service: String,
        start: ServiceStart,
    },
    ScheduledTask {
        path: String,
        disable: bool,
    },
    PowerSetting {
        subgroup: String,
        setting: String,
        ac: u32,
        dc: u32,
    },
    SystemParameter {
        setting: SpiSetting,
        value: bool,
    },
    OptionalFeature {
        feature: String,
        enable: bool,
    },
    Capability {
        capability: String,
        allow: bool,
    },
}

impl Action {
    pub fn kind_key(&self) -> &'static str {
        match self {
            Action::Registry(_) => "registry",
            Action::ServiceStart { .. } => "service",
            Action::ScheduledTask { .. } => "task",
            Action::PowerSetting { .. } => "power",
            Action::SystemParameter { .. } => "system",
            Action::OptionalFeature { .. } => "feature",
            Action::Capability { .. } => "capability",
        }
    }
}

/// A single, genuine optimisation operation.
#[derive(Clone, Debug)]
pub struct Tweak {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub explanation: String,
    pub category: Category,
    pub benefit: String,
    pub risk: Risk,
    pub requires_admin: bool,
    pub restart: Restart,
    pub min_build: u32,
    pub action: Action,
    pub tags: Vec<String>,
    /// False when the operation cannot be undone (for example temp file removal).
    pub reversible: bool,
    /// Curated entries are shipped with the app; inventory entries come from the OS.
    pub curated: bool,
}

impl Tweak {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        category: Category,
        risk: Risk,
        action: Action,
    ) -> Self {
        let id = id.into();
        let name = name.into();
        let summary = match &action {
            Action::Registry(r) => format!("Sets {} to {}.", r.name, r.value.describe()),
            Action::ServiceStart { service, start } => {
                format!("Sets service {service} to {} startup.", start.label())
            }
            Action::ScheduledTask { path, disable } => {
                format!(
                    "{} scheduled task {path}.",
                    if *disable { "Disables" } else { "Enables" }
                )
            }
            Action::PowerSetting {
                setting, ac, dc, ..
            } => {
                format!("Sets power setting {setting} to {ac} (AC) / {dc} (battery).")
            }
            Action::SystemParameter { setting, value } => {
                format!(
                    "Turns {} {}.",
                    setting.label().to_lowercase(),
                    if *value { "on" } else { "off" }
                )
            }
            Action::OptionalFeature { feature, enable } => {
                format!(
                    "{} optional Windows feature {feature}.",
                    if *enable { "Enables" } else { "Disables" }
                )
            }
            Action::Capability { capability, allow } => {
                format!(
                    "{} global access to {capability}.",
                    if *allow { "Allows" } else { "Denies" }
                )
            }
        };
        let explanation = format!(
            "{summary} Skeptical records the current value before it changes anything, verifies the new state afterwards, and can restore the captured value."
        );
        Self {
            id,
            name,
            summary,
            explanation,
            category,
            benefit: String::new(),
            risk,
            requires_admin: false,
            restart: Restart::None,
            min_build: 10240,
            action,
            tags: Vec::new(),
            reversible: true,
            curated: true,
        }
    }

    pub fn benefit(mut self, benefit: impl Into<String>) -> Self {
        self.benefit = benefit.into();
        self
    }
    pub fn explain(mut self, text: impl Into<String>) -> Self {
        self.explanation = text.into();
        self
    }
    pub fn admin(mut self) -> Self {
        self.requires_admin = true;
        self
    }
    pub fn restart(mut self, restart: Restart) -> Self {
        self.restart = restart;
        self
    }
    pub fn min_build(mut self, build: u32) -> Self {
        self.min_build = build;
        self
    }
    pub fn tags(mut self, tags: &[&str]) -> Self {
        self.tags = tags.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn irreversible(mut self) -> Self {
        self.reversible = false;
        self
    }

    pub fn is_registry(&self) -> bool {
        matches!(self.action, Action::Registry(_))
    }

    pub fn compatibility(&self, build: u32) -> bool {
        build >= self.min_build
    }
}

use crate::platform::registry_escape;

/// Human readable location for a registry action.
pub fn registry_location(action: &RegistryAction) -> String {
    format!(
        "{}\\{}\\{}",
        action.hive.short(),
        registry_escape(&action.path),
        action.name
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_have_unique_keys() {
        let mut keys = std::collections::HashSet::new();
        for c in Category::ALL {
            assert!(keys.insert(c.key()));
        }
    }

    #[test]
    fn risk_ordering_is_safe_first() {
        assert!(Risk::Low < Risk::Medium && Risk::Medium < Risk::High);
    }
}
