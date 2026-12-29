use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyTier {
    /// Obsolete, duplicate, or orphaned leftovers with minimal/no workflow impact.
    QuickWin,
    /// Pure caches or build outputs that tools regenerate automatically.
    Regenerable,
    /// Large items that might still be wanted (emulators, SDKs, archives, media).
    Review,
    /// System/protected/unremovable paths reported for visibility only.
    System,
}

impl SafetyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            SafetyTier::QuickWin => "quick-win",
            SafetyTier::Regenerable => "regenerable",
            SafetyTier::Review => "review",
            SafetyTier::System => "system",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            SafetyTier::QuickWin => "Quick Win",
            SafetyTier::Regenerable => "Regenerable",
            SafetyTier::Review => "Review",
            SafetyTier::System => "System / Report-Only",
        }
    }

    pub fn parse_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "quick-win" | "quick_win" | "quickwin" | "safe" => Some(Self::QuickWin),
            "regenerable" | "cache" | "dev-cache" | "dev_cache" => Some(Self::Regenerable),
            "review" | "caution" => Some(Self::Review),
            "system" | "protected" => Some(Self::System),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionKind {
    RemoveDir,
    RemoveChildren,
    Trash,
    NativeCommand { program: String, args: Vec<String> },
    ManualGuidance { instructions: String },
}

impl ActionKind {
    pub fn describe(&self) -> String {
        match self {
            ActionKind::RemoveDir => "rm -rf target".to_string(),
            ActionKind::RemoveChildren => "rm -rf contents".to_string(),
            ActionKind::Trash => "move to Trash".to_string(),
            ActionKind::NativeCommand { program, args } => {
                format!("{} {}", program, args.join(" "))
            }
            ActionKind::ManualGuidance { instructions } => format!("manual: {instructions}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Warning {
    pub code: String,
    pub message: String,
    /// When true, `--apply` skips this item unless `--force` is supplied.
    pub blocks_auto: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub title: String,
    pub path: Option<PathBuf>,
    pub allocated_bytes: u64,
    pub file_count: u64,
    pub tier: SafetyTier,
    pub action: ActionKind,
    pub reason: String,
    pub regeneration_note: String,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApfsVolumeInfo {
    pub device: String,
    pub name: String,
    pub roles: Vec<String>,
    pub mount_point: Option<String>,
    pub capacity_consumed_bytes: u64,
    pub file_vault: bool,
    pub sealed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApfsSummary {
    pub container_ref: String,
    pub size_bytes: u64,
    pub in_use_bytes: u64,
    pub free_bytes: u64,
    pub volumes: Vec<ApfsVolumeInfo>,
    /// Separate mounted simulator/cryptex volumes (not counted in root Data total).
    pub mounted_runtime_volumes: Vec<ApfsVolumeInfo>,
    pub data_volume_used_bytes: u64,
    pub data_volume_avail_bytes: u64,
    pub data_inodes_used: Option<u64>,
    pub data_inodes_free: Option<u64>,
    pub local_snapshots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirStats {
    pub path: PathBuf,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub permission_errors: Vec<String>,
    pub skipped_cross_device: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntrySummary {
    pub path: PathBuf,
    pub allocated_bytes: u64,
    pub file_count: u64,
    pub permission_errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionIssue {
    pub path: PathBuf,
    pub kind: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub timestamp: DateTime<Utc>,
    pub apfs: ApfsSummary,
    pub top_data_entries: Vec<DirEntrySummary>,
    pub top_home_entries: Vec<DirEntrySummary>,
    pub scanned_data_bytes: u64,
    pub unaccounted_data_bytes: i64,
    pub permission_issues: Vec<PermissionIssue>,
    pub scan_duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub timestamp: DateTime<Utc>,
    pub apfs: ApfsSummary,
    pub findings: Vec<Finding>,
    pub reclaimable_quick_win_bytes: u64,
    pub reclaimable_regenerable_bytes: u64,
    pub review_bytes: u64,
    pub permission_issues: Vec<PermissionIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub timestamp: DateTime<Utc>,
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub path: Option<PathBuf>,
    pub action: String,
    pub status: String,
    pub estimated_bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub timestamp: DateTime<Utc>,
    pub data_used_bytes: u64,
    pub data_avail_bytes: u64,
    pub inodes_used: Option<u64>,
    pub container_in_use_bytes: u64,
    pub container_free_bytes: u64,
    pub top_home_entries: Vec<DirEntrySummary>,
    #[serde(default)]
    pub rule_bytes: std::collections::BTreeMap<String, u64>,
}
