pub mod builtin;
pub mod config;

use macsweep_core::model::{Finding, SafetyTier};
use std::path::PathBuf;

pub struct RuleContext {
    pub home: PathBuf,
    pub workspace_roots: Vec<PathBuf>,
    pub min_leftover_bytes: u64,
}

impl RuleContext {
    pub fn default_for_home(home: PathBuf) -> Self {
        let mut workspace_roots = Vec::new();
        for name in ["Code", "Projects", "Developer", "dev", "src", "lensconnect"] {
            let p = home.join(name);
            if p.is_dir() {
                workspace_roots.push(p);
            }
        }
        Self {
            home,
            workspace_roots,
            min_leftover_bytes: 25 * 1_000_000, // 25 MB
        }
    }
}

/// Evaluate built-in macOS + developer rules plus optional user TOML rules.
pub fn run_all_rules(ctx: &RuleContext) -> Vec<Finding> {
    let mut findings = builtin::evaluate_builtin_rules(ctx);
    let custom_cfg = config::load_user_config();
    if let Ok(cfg) = custom_cfg {
        findings.extend(config::evaluate_custom_rules(&cfg, &ctx.home));
    }

    // Sort by safety tier (quick-win first), then largest size first.
    findings.sort_by(|a, b| {
        tier_rank(a.tier)
            .cmp(&tier_rank(b.tier))
            .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
    });
    findings
}

fn tier_rank(t: SafetyTier) -> u8 {
    match t {
        SafetyTier::QuickWin => 0,
        SafetyTier::Regenerable => 1,
        SafetyTier::Review => 2,
        SafetyTier::System => 3,
    }
}
