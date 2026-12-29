use anyhow::Result;
use macsweep_core::model::{ActionKind, Finding, SafetyTier, Warning};
use macsweep_core::{perms, scanner};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Deserialize)]
pub struct UserConfig {
    #[serde(default)]
    pub workspace_roots: Vec<PathBuf>,
    #[serde(default)]
    pub rules: Vec<CustomRule>,
}

#[derive(Debug, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub title: String,
    #[serde(default = "default_category")]
    pub category: String,
    pub path: String,
    #[serde(default = "default_tier")]
    pub tier: String,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub regeneration_note: String,
}

fn default_category() -> String {
    "custom".to_string()
}

fn default_tier() -> String {
    "review".to_string()
}

fn default_action() -> String {
    "trash".to_string()
}

pub fn config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/macsweep/rules.toml"))
}

pub fn load_user_config() -> Result<UserConfig> {
    let Some(path) = config_path() else {
        return Ok(UserConfig::default());
    };
    if !path.exists() {
        return Ok(UserConfig::default());
    }
    let text = fs::read_to_string(path)?;
    let cfg: UserConfig = toml::from_str(&text)?;
    Ok(cfg)
}

pub fn evaluate_custom_rules(cfg: &UserConfig, home: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in &cfg.rules {
        let expanded = expand_tilde(&rule.path, home);
        if !expanded.exists() {
            continue;
        }
        let stats = scanner::scan_path(&expanded);
        if stats.allocated_bytes == 0 {
            continue;
        }
        let tier = SafetyTier::parse_loose(&rule.tier).unwrap_or(SafetyTier::Review);
        let action = match rule.action.as_str() {
            "remove_dir" | "rm_rf" => ActionKind::RemoveDir,
            "remove_children" => ActionKind::RemoveChildren,
            _ => ActionKind::Trash,
        };
        let mut warnings = Vec::new();
        if let Some(issue) = perms::check_app_management_blocker(&expanded) {
            warnings.push(Warning {
                code: "app_management".to_string(),
                message: format!("{} — {}", issue.kind, issue.remediation),
                blocks_auto: true,
            });
        }
        out.push(Finding {
            id: format!("custom:{}:{}", rule.id, expanded.display()),
            rule_id: format!("custom.{}", rule.id),
            category: rule.category.clone(),
            title: rule.title.clone(),
            path: Some(expanded),
            allocated_bytes: stats.allocated_bytes,
            file_count: stats.file_count,
            tier,
            action,
            reason: if rule.reason.is_empty() {
                "Matched user TOML rule".to_string()
            } else {
                rule.reason.clone()
            },
            regeneration_note: rule.regeneration_note.clone(),
            warnings,
        });
    }
    out
}

fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(raw)
    }
}
