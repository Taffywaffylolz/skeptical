//! The curated Skeptical tweak catalogue.
//!
//! Each entry maps to one concrete Windows operation with a detector, an
//! applier and a rollback path. Entries are grouped by domain so the library
//! stays readable and auditable.

mod capabilities;
mod cpu;
pub mod entry;
mod features;
mod gaming;
mod gpu;
mod network;
mod power;
mod privacy;
mod ram;
mod services;
mod storage;
mod system_params;
mod tasks;
mod windows;

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::model::{Action, Category, Risk, Tweak};

static CATALOGUE: OnceLock<Vec<Tweak>> = OnceLock::new();

/// Build every curated tweak once. Disabled entries never reach this function.
pub fn all() -> &'static [Tweak] {
    CATALOGUE.get_or_init(|| {
        let mut out = Vec::with_capacity(900);
        out.extend(windows::tweaks());
        out.extend(gaming::tweaks());
        out.extend(cpu::tweaks());
        out.extend(gpu::tweaks());
        out.extend(ram::tweaks());
        out.extend(storage::tweaks());
        out.extend(network::tweaks());
        out.extend(privacy::tweaks());
        out.extend(services::tweaks());
        out.extend(tasks::tweaks());
        out.extend(power::tweaks());
        out.extend(features::tweaks());
        out.extend(capabilities::tweaks());
        out.extend(system_params::tweaks());

        let mut seen = HashSet::with_capacity(out.len());
        out.retain(|tweak| {
            let valid = entry::validate(tweak).is_ok();
            if !valid {
                tracing::warn!("ignoring invalid tweak {}", tweak.id);
            }
            valid && seen.insert(tweak.id.clone())
        });
        out.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        out
    })
}

pub struct Stats {
    pub total: usize,
    pub registry: usize,
    pub non_registry: usize,
    pub low_risk: usize,
    pub medium_risk: usize,
    pub high_risk: usize,
}

pub fn stats() -> Stats {
    let all = all();
    let registry = all.iter().filter(|t| t.is_registry()).count();
    Stats {
        total: all.len(),
        registry,
        non_registry: all.len() - registry,
        low_risk: all.iter().filter(|t| t.risk == Risk::Low).count(),
        medium_risk: all.iter().filter(|t| t.risk == Risk::Medium).count(),
        high_risk: all.iter().filter(|t| t.risk == Risk::High).count(),
    }
}

/// Search across names, summaries, benefits and tags. Empty query keeps all.
pub fn matches(tweak: &Tweak, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {}",
        tweak.name,
        tweak.summary,
        tweak.benefit,
        tweak.category.label(),
        tweak.tags.join(" ")
    )
    .to_lowercase();
    query.split_whitespace().all(|word| haystack.contains(word))
}

/// Recommendations used by Quick Optimisation: low risk, safe defaults, and
/// broadly useful. High-risk tweaks are deliberately excluded.
pub fn recommended_ids() -> &'static [&'static str] {
    &[
        "win-show-file-extensions",
        "win-open-this-pc",
        "win-disable-widgets",
        "win-disable-tips",
        "win-disable-suggested-content",
        "win-disable-lockscreen-spotlight",
        "win-disable-notifications",
        "win-disable-search-highlights",
        "win-disable-bing-web-search",
        "win-enable-storage-sense",
        "win-disable-background-apps",
        "win-disable-welcome-experience",
        "privacy-disable-advertising-id",
        "privacy-disable-activity-history",
        "privacy-disable-online-speech",
        "privacy-disable-inking-personalization",
        "gaming-enable-game-mode",
        "gaming-disable-game-dvr",
        "task-ceip-consolidator",
        "task-ceip-usb",
        "task-feedback-dmclient",
        "task-appraiser",
        "task-program-data-updater",
        "gpu-enable-hw-scheduling",
        "win-menu-show-delay",
    ]
}

pub fn by_id(id: &str) -> Option<&'static Tweak> {
    all().iter().find(|t| t.id == id)
}

pub fn curated_count() -> usize {
    all().len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::validate_registry_path;
    use crate::model::{Action, Hive, RegValue};

    #[test]
    fn identifiers_are_unique() {
        let mut ids = HashSet::new();
        for tweak in all() {
            assert!(
                ids.insert(tweak.id.clone()),
                "duplicate tweak id: {}",
                tweak.id
            );
        }
        assert!(all().len() > 300, "catalogue is unexpectedly small");
    }

    #[test]
    fn every_entry_has_copy() {
        for tweak in all() {
            assert!(!tweak.name.trim().is_empty(), "{} has no name", tweak.id);
            assert!(
                tweak.summary.len() > 10,
                "{} has no meaningful summary",
                tweak.id
            );
            assert!(
                tweak.explanation.len() > 30,
                "{} has no explanation",
                tweak.id
            );
            assert!(
                !tweak.benefit.trim().is_empty(),
                "{} has no benefit",
                tweak.id
            );
        }
    }

    #[test]
    fn registry_tweaks_stay_within_the_limit() {
        let stats = stats();
        assert!(
            stats.registry <= 500,
            "registry catalogue exceeds 500 entries ({})",
            stats.registry
        );
        assert!(
            stats.non_registry > stats.registry,
            "non-registry tweaks must remain the majority"
        );
    }

    #[test]
    fn every_registry_tweak_is_valid_and_reversible() {
        for tweak in all() {
            if let Action::Registry(reg) = &tweak.action {
                validate_registry_path(&reg.path)
                    .unwrap_or_else(|e| panic!("{} has an invalid registry path: {e}", tweak.id));
                assert!(!reg.name.trim().is_empty());
                if let RegValue::Dword(_) = reg.value {
                } else if let RegValue::String(s) = &reg.value {
                    assert!(s.len() < 4096);
                }
                assert!(tweak.reversible, "{} is not reversible", tweak.id);
            }
        }
    }

    #[test]
    fn services_are_named_and_have_rollbacks() {
        for tweak in all() {
            if let Action::ScheduledTask { path, .. } = &tweak.action {
                assert!(
                    path.starts_with('\\'),
                    "{} has a relative task path",
                    tweak.id
                );
            }
            if let Action::ServiceStart { service, .. } = &tweak.action {
                assert!(!service.trim().is_empty());
                assert!(tweak.reversible);
            }
        }
    }

    #[test]
    fn recommendations_exist_and_are_safe() {
        for id in recommended_ids() {
            let tweak = by_id(id).unwrap_or_else(|| panic!("missing recommended tweak {id}"));
            assert!(tweak.risk != Risk::High, "{id} must not be high risk");
        }
    }

    #[test]
    fn search_matches_words_across_fields() {
        let tweak = by_id("win-show-file-extensions").unwrap();
        assert!(matches(tweak, "file extensions"));
        assert!(!matches(tweak, "definitely-absent-term"));
    }

    #[test]
    fn categories_cover_every_catalogue_entry() {
        let stats = stats();
        assert_eq!(stats.total, all().len());
        assert!(all().iter().any(|t| t.category == Category::Gaming));
        assert!(all().iter().any(|t| t.category == Category::Privacy));
        assert!(all()
            .iter()
            .any(|t| matches!(t.action, Action::ServiceStart { .. })));
        assert!(all()
            .iter()
            .any(|t| matches!(t.action, Action::ScheduledTask { .. })));
        assert!(all()
            .iter()
            .any(|t| matches!(t.action, Action::PowerSetting { .. })));
        assert!(all()
            .iter()
            .any(|t| matches!(t.action, Action::SystemParameter { .. })));
        assert!(all()
            .iter()
            .any(|t| matches!(t.action, Action::Registry(_))));
        assert!(all().iter().any(|t| t.min_build > 10240));
        let _ = Hive::LocalMachine;
    }
}
