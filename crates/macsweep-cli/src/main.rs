use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use macsweep_core::format::{fmt_iec, fmt_si, fmt_si_delta};
use macsweep_core::model::{AuditReport, Finding, SafetyTier, ScanReport, ScanSnapshot};
use macsweep_core::{apfs, executor, history, perms, scanner};
use macsweep_rules::RuleContext;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "macsweep",
    version,
    about = "Fast, safety-first macOS storage auditor and developer cache cleaner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan APFS volumes, top directories, and report df vs du gap
    Scan {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Number of top entries to show per section
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// Do not save this scan as a history snapshot
        #[arg(long)]
        no_save: bool,
        /// Include TCC-protected folders (Photos, Music, Mail, Desktop, etc.) — may trigger macOS prompts
        #[arg(long)]
        include_protected: bool,
    },
    /// Classify reclaimable storage with macOS & developer rules
    Audit {
        /// Filter by tier(s): quick-win, regenerable, review, system
        #[arg(long, value_delimiter = ',')]
        tier: Vec<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Show detailed reasons and warnings
        #[arg(long, short)]
        verbose: bool,
    },
    /// Check macOS permissions (Full Disk Access, App Management) and tooling
    Doctor,
    /// Launch interactive terminal UI (dual-pane Audit checklist + Storage Tree)
    Ui,
    /// Plan or execute safe cleanup actions (dry-run by default)
    Clean {
        /// Tiers to target (default: quick-win,regenerable)
        #[arg(long, value_delimiter = ',')]
        tier: Vec<String>,
        /// Filter to specific rule ID prefix(es) (e.g. xcode,gradle,vscode)
        #[arg(long, value_delimiter = ',')]
        rule: Vec<String>,
        /// Target exact finding ID(s) (used by GUIs/scripts)
        #[arg(long, value_delimiter = ',')]
        id: Vec<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Execute actions (without this flag, prints dry-run plan only)
        #[arg(long)]
        apply: bool,
        /// Skip interactive confirmation prompt when --apply is set
        #[arg(long, short = 'y')]
        yes: bool,
        /// Move removed folders/files to macOS Trash instead of permanent delete
        #[arg(long)]
        trash: bool,
        /// Override blocking warnings (e.g. active processes)
        #[arg(long)]
        force: bool,
    },
    /// View saved scan snapshots and cleanup history
    History {
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Compare current disk usage against the last saved scan snapshot
    Diff,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = dirs::home_dir().context("could not resolve home directory")?;

    match cli.command {
        Commands::Scan {
            json,
            top,
            no_save,
            include_protected,
        } => cmd_scan(&home, json, top, !no_save, include_protected),
        Commands::Audit {
            tier,
            json,
            verbose,
        } => cmd_audit(&home, &tier, json, verbose),
        Commands::Doctor => cmd_doctor(&home),
        Commands::Ui => macsweep_tui::run(&home),
        Commands::Clean {
            tier,
            rule,
            id,
            json,
            apply,
            yes,
            trash,
            force,
        } => cmd_clean(&home, &tier, &rule, &id, json, apply, yes, trash, force),
        Commands::History { limit } => cmd_history(limit),
        Commands::Diff => cmd_diff(&home),
    }
}

fn cmd_scan(
    home: &Path,
    json: bool,
    top: usize,
    save: bool,
    include_protected: bool,
) -> Result<()> {
    let start = Instant::now();
    let opts = scanner::ScanOptions {
        skip_tcc: !include_protected,
    };
    let apfs_info = apfs::read_apfs_summary()?;
    let (data_entries, data_errs) =
        scanner::scan_children_with_options(Path::new("/System/Volumes/Data"), opts);
    let (home_entries, home_errs) = scanner::scan_children_with_options(home, opts);

    let scanned_data_bytes: u64 = data_entries.iter().map(|e| e.allocated_bytes).sum();
    let unaccounted = apfs_info.data_volume_used_bytes as i64 - scanned_data_bytes as i64;
    let mut permission_issues = perms::check_tcc_paths(home);
    if !data_errs.is_empty() || !home_errs.is_empty() {
        // Keep summary concise; doctor shows full detail.
        let total = data_errs.len() + home_errs.len();
        if permission_issues.is_empty() {
            permission_issues.push(macsweep_core::PermissionIssue {
                path: home.to_path_buf(),
                kind: format!("{total} unreadable path(s) encountered"),
                remediation: "Run `macsweep doctor` for permission guidance.".to_string(),
            });
        }
    }

    let report = ScanReport {
        timestamp: Utc::now(),
        apfs: apfs_info,
        top_data_entries: data_entries,
        top_home_entries: home_entries,
        scanned_data_bytes,
        unaccounted_data_bytes: unaccounted,
        permission_issues,
        scan_duration_ms: start.elapsed().as_millis(),
    };

    if save {
        let snap = ScanSnapshot {
            timestamp: report.timestamp,
            data_used_bytes: report.apfs.data_volume_used_bytes,
            data_avail_bytes: report.apfs.data_volume_avail_bytes,
            inodes_used: report.apfs.data_inodes_used,
            container_in_use_bytes: report.apfs.in_use_bytes,
            container_free_bytes: report.apfs.free_bytes,
            top_home_entries: report.top_home_entries.iter().take(20).cloned().collect(),
            rule_bytes: BTreeMap::new(),
        };
        let _ = history::save_snapshot(&snap);
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print_apfs_header(&report.apfs);
    println!();
    println!(
        "Data volume accounting: {} used  |  {} scanned  |  {} unaccounted (TCC/purgeable/metadata)",
        fmt_si(report.apfs.data_volume_used_bytes),
        fmt_si(report.scanned_data_bytes),
        fmt_si_delta(report.unaccounted_data_bytes),
    );
    println!(
        "Scan completed in {:.2}s",
        report.scan_duration_ms as f64 / 1000.0
    );

    println!("\nTop /System/Volumes/Data entries:");
    for e in report.top_data_entries.iter().take(top) {
        if e.allocated_bytes == 0 {
            continue;
        }
        println!(
            "  {:>9}  {:>9} files  {}",
            fmt_si(e.allocated_bytes),
            e.file_count,
            e.path.display()
        );
    }

    println!("\nTop {} entries:", home.display());
    for e in report.top_home_entries.iter().take(top) {
        if e.allocated_bytes == 0 {
            continue;
        }
        println!(
            "  {:>9}  {:>9} files  {}",
            fmt_si(e.allocated_bytes),
            e.file_count,
            e.path.display()
        );
    }

    if !report.permission_issues.is_empty() {
        println!(
            "\nNote: {} TCC/permission notice(s) detected. Run `macsweep doctor` for details.",
            report.permission_issues.len()
        );
    }
    Ok(())
}

fn cmd_audit(home: &Path, tier_filters: &[String], json: bool, verbose: bool) -> Result<()> {
    let apfs_info = apfs::read_apfs_summary()?;
    let ctx = RuleContext::default_for_home(home.to_path_buf());
    let mut findings = macsweep_rules::run_all_rules(&ctx);

    let filter_tiers = parse_tiers(tier_filters)?;
    if !filter_tiers.is_empty() {
        findings.retain(|f| filter_tiers.contains(&f.tier));
    }

    let quick_win: u64 = findings
        .iter()
        .filter(|f| f.tier == SafetyTier::QuickWin)
        .map(|f| f.allocated_bytes)
        .sum();
    let regen: u64 = findings
        .iter()
        .filter(|f| f.tier == SafetyTier::Regenerable)
        .map(|f| f.allocated_bytes)
        .sum();
    let review: u64 = findings
        .iter()
        .filter(|f| f.tier == SafetyTier::Review)
        .map(|f| f.allocated_bytes)
        .sum();

    let report = AuditReport {
        timestamp: Utc::now(),
        apfs: apfs_info,
        findings,
        reclaimable_quick_win_bytes: quick_win,
        reclaimable_regenerable_bytes: regen,
        review_bytes: review,
        permission_issues: perms::check_tcc_paths(home),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print_apfs_header(&report.apfs);
    println!();
    println!(
        "Potential savings: Quick Win {}  |  Regenerable {}  |  Review {}",
        fmt_si(report.reclaimable_quick_win_bytes),
        fmt_si(report.reclaimable_regenerable_bytes),
        fmt_si(report.review_bytes),
    );

    for tier in [
        SafetyTier::QuickWin,
        SafetyTier::Regenerable,
        SafetyTier::Review,
        SafetyTier::System,
    ] {
        let items: Vec<&Finding> = report.findings.iter().filter(|f| f.tier == tier).collect();
        if items.is_empty() {
            continue;
        }
        println!("\n=== {} ({}) ===", tier.label(), items.len());
        for f in items {
            let size_str = if f.allocated_bytes > 0 {
                fmt_si(f.allocated_bytes)
            } else {
                "preview".to_string()
            };
            println!("  {:>9}  [{}] {}", size_str, f.rule_id, f.title);
            if let Some(p) = &f.path {
                println!("             path: {}", p.display());
            }
            if verbose || !f.warnings.is_empty() {
                println!("             action: {}", f.action.describe());
                println!("             why: {}", f.reason);
            }
            for w in &f.warnings {
                let tag = if w.blocks_auto { "BLOCKED" } else { "WARN" };
                println!("             [{tag}] {}", w.message);
            }
        }
    }

    Ok(())
}

fn cmd_doctor(home: &Path) -> Result<()> {
    println!("macsweep doctor");
    println!("---------------");

    match apfs::read_apfs_summary() {
        Ok(a) => {
            println!(
                "[OK] APFS container {} ({} / {} used)",
                a.container_ref,
                fmt_si(a.in_use_bytes),
                fmt_si(a.size_bytes)
            );
            if a.local_snapshots.is_empty() {
                println!("[OK] No local Time Machine snapshots");
            } else {
                println!(
                    "[INFO] {} local Time Machine snapshot(s) present",
                    a.local_snapshots.len()
                );
            }
        }
        Err(e) => println!("[ERR] APFS check failed: {e}"),
    }

    let tcc = perms::check_tcc_paths(home);
    if tcc.is_empty() {
        println!("[OK] No TCC blocks detected on standard user folders");
    } else {
        println!("\n[WARN] {} TCC-protected folder(s) unreadable:", tcc.len());
        for issue in tcc {
            println!("  - {} ({})", issue.path.display(), issue.kind);
            println!("    fix: {}", issue.remediation);
        }
    }

    // Check known cache dirs for App Management blockers (`com.apple.macl`)
    let dotslash = home.join("Library/Caches/dotslash");
    if dotslash.exists() {
        if let Some(issue) = perms::check_app_management_blocker(&dotslash) {
            println!("\n[WARN] Nested .app blocker detected:");
            println!("  - {} ({})", issue.path.display(), issue.kind);
            println!("    fix: {}", issue.remediation);
        }
    }

    println!("\nWorkspace roots detected:");
    let ctx = RuleContext::default_for_home(home.to_path_buf());
    for r in &ctx.workspace_roots {
        println!("  - {}", r.display());
    }
    if let Some(cfg) = macsweep_rules::config::config_path() {
        if cfg.exists() {
            println!("\n[OK] Custom rules config: {}", cfg.display());
        } else {
            println!(
                "\n[INFO] No custom rules file yet (optional: {})",
                cfg.display()
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_clean(
    home: &Path,
    tier_filters: &[String],
    rule_filters: &[String],
    id_filters: &[String],
    json: bool,
    apply: bool,
    yes: bool,
    use_trash: bool,
    force: bool,
) -> Result<()> {
    let default_tiers = vec![SafetyTier::QuickWin, SafetyTier::Regenerable];
    let target_tiers = if tier_filters.is_empty() && id_filters.is_empty() {
        default_tiers
    } else if !tier_filters.is_empty() {
        parse_tiers(tier_filters)?
    } else {
        vec![
            SafetyTier::QuickWin,
            SafetyTier::Regenerable,
            SafetyTier::Review,
            SafetyTier::System,
        ]
    };

    let ctx = RuleContext::default_for_home(home.to_path_buf());
    let mut targets: Vec<Finding> = macsweep_rules::run_all_rules(&ctx)
        .into_iter()
        .filter(|f| {
            if !id_filters.is_empty() {
                id_filters.iter().any(|wanted| &f.id == wanted)
            } else {
                target_tiers.contains(&f.tier)
                    && (rule_filters.is_empty()
                        || rule_filters.iter().any(|rf| f.rule_id.starts_with(rf)))
            }
        })
        .collect();

    targets.retain(|f| {
        f.allocated_bytes > 0 || matches!(f.action, macsweep_core::ActionKind::NativeCommand { .. })
    });

    if targets.is_empty() {
        if json {
            println!("[]");
        } else {
            println!("Nothing matched the selected tiers/rules.");
        }
        return Ok(());
    }

    let total_bytes: u64 = targets.iter().map(|f| f.allocated_bytes).sum();
    if !json {
        let mode_label = if apply {
            "EXECUTION PLAN"
        } else {
            "DRY-RUN PLAN"
        };
        println!(
            "=== {mode_label} ({} item(s), est. {}) ===",
            targets.len(),
            fmt_si(total_bytes)
        );
        for f in &targets {
            let act = if use_trash
                && matches!(
                    f.action,
                    macsweep_core::ActionKind::RemoveDir
                        | macsweep_core::ActionKind::RemoveChildren
                ) {
                "move to Trash".to_string()
            } else {
                f.action.describe()
            };
            println!(
                "  {:>9}  [{}] {}  ->  {}",
                if f.allocated_bytes > 0 {
                    fmt_si(f.allocated_bytes)
                } else {
                    "native".to_string()
                },
                f.tier.as_str(),
                f.title,
                act
            );
            for w in &f.warnings {
                let tag = if w.blocks_auto { "BLOCKED" } else { "WARN" };
                println!("             [{tag}] {}", w.message);
            }
        }
    }

    if !apply {
        if json {
            println!("{}", serde_json::to_string_pretty(&targets)?);
        } else {
            println!(
                "\nDry-run only. Re-run with `--apply` to execute (add `--trash` to use Trash)."
            );
        }
        return Ok(());
    }

    if !yes && !json {
        print!("\nProceed with cleanup? [y/N]: ");
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        if !matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    }

    let before = apfs::read_apfs_summary().ok();
    let mut results = Vec::with_capacity(targets.len());
    for f in &targets {
        let res = executor::execute_finding(f, home, use_trash, force);
        if !json {
            println!("  [{:>15}] {} — {}", res.status, res.title, res.detail);
        }
        results.push(res);
    }
    history::append_action_results(&results)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(());
    }

    if let (Some(b), Ok(a)) = (before, apfs::read_apfs_summary()) {
        let delta = a.data_volume_used_bytes as i64 - b.data_volume_used_bytes as i64;
        println!(
            "\nData volume used: {} -> {} ({})",
            fmt_si(b.data_volume_used_bytes),
            fmt_si(a.data_volume_used_bytes),
            fmt_si_delta(delta)
        );
    }
    Ok(())
}

fn cmd_history(limit: usize) -> Result<()> {
    let snaps = history::load_snapshots(limit)?;
    println!("Recent scan snapshots ({}):", snaps.len());
    for s in &snaps {
        println!(
            "  {}  used: {}  avail: {}  inodes: {}",
            s.timestamp.format("%Y-%m-%d %H:%M"),
            fmt_si(s.data_used_bytes),
            fmt_si(s.data_avail_bytes),
            s.inodes_used
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
    }

    let actions = history::load_action_results(limit)?;
    println!("\nRecent cleanup actions ({}):", actions.len());
    for a in &actions {
        println!(
            "  {}  [{}] {} ({}) — {}",
            a.timestamp.format("%Y-%m-%d %H:%M"),
            a.status,
            a.title,
            fmt_si(a.estimated_bytes),
            a.action
        );
    }
    Ok(())
}

fn cmd_diff(home: &Path) -> Result<()> {
    let Some(prev) = history::load_last_snapshot()? else {
        println!("No saved snapshot found. Run `macsweep scan` first.");
        return Ok(());
    };
    let apfs_now = apfs::read_apfs_summary()?;
    let (home_now, _) = scanner::scan_children(home);

    let used_delta = apfs_now.data_volume_used_bytes as i64 - prev.data_used_bytes as i64;
    let avail_delta = apfs_now.data_volume_avail_bytes as i64 - prev.data_avail_bytes as i64;
    println!(
        "Comparing against snapshot from {}:",
        prev.timestamp.format("%Y-%m-%d %H:%M")
    );
    println!(
        "  Data used:  {} -> {} ({})",
        fmt_si(prev.data_used_bytes),
        fmt_si(apfs_now.data_volume_used_bytes),
        fmt_si_delta(used_delta)
    );
    println!(
        "  Available:  {} -> {} ({})",
        fmt_si(prev.data_avail_bytes),
        fmt_si(apfs_now.data_volume_avail_bytes),
        fmt_si_delta(avail_delta)
    );

    let prev_map: BTreeMap<String, u64> = prev
        .top_home_entries
        .into_iter()
        .map(|e| (e.path.display().to_string(), e.allocated_bytes))
        .collect();
    let mut deltas: Vec<(String, i64, u64)> = home_now
        .into_iter()
        .map(|e| {
            let key = e.path.display().to_string();
            let old = prev_map.get(&key).copied().unwrap_or(0);
            (
                key,
                e.allocated_bytes as i64 - old as i64,
                e.allocated_bytes,
            )
        })
        .filter(|(_, d, _)| d.abs() >= 10 * 1_000_000)
        .collect();
    deltas.sort_by_key(|a| std::cmp::Reverse(a.1.abs()));

    if !deltas.is_empty() {
        println!("\nNotable home folder changes (>= 10 MB):");
        for (path, delta, now) in deltas.into_iter().take(15) {
            println!(
                "  {:>10}  (now {:>9})  {}",
                fmt_si_delta(delta),
                fmt_si(now),
                path
            );
        }
    }
    Ok(())
}

fn print_apfs_header(a: &macsweep_core::ApfsSummary) {
    let pct = if a.size_bytes > 0 {
        (a.in_use_bytes as f64 / a.size_bytes as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "APFS {} ({} / {}): {} used ({:.1}%)  |  {} free ({})",
        a.container_ref,
        fmt_si(a.size_bytes),
        fmt_iec(a.size_bytes),
        fmt_si(a.in_use_bytes),
        pct,
        fmt_si(a.free_bytes),
        fmt_iec(a.free_bytes),
    );
    if !a.mounted_runtime_volumes.is_empty() {
        let names: Vec<String> = a
            .mounted_runtime_volumes
            .iter()
            .map(|v| format!("{} ({})", v.name, fmt_si(v.capacity_consumed_bytes)))
            .collect();
        println!(
            "Mounted runtime volumes (excluded from Data total): {}",
            names.join(", ")
        );
    }
}

fn parse_tiers(inputs: &[String]) -> Result<Vec<SafetyTier>> {
    let mut out = Vec::new();
    for s in inputs {
        let Some(t) = SafetyTier::parse_loose(s) else {
            bail!("unknown tier '{s}' (expected: quick-win, regenerable, review, system)");
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}
