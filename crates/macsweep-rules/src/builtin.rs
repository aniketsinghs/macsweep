use crate::RuleContext;
use macsweep_core::model::{ActionKind, Finding, SafetyTier, Warning};
use macsweep_core::process::{self, RunningProcess};
use macsweep_core::{perms, scanner};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn evaluate_builtin_rules(ctx: &RuleContext) -> Vec<Finding> {
    let procs = process::list_running_processes();
    let mut findings = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    // 1. Xcode
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "xcode.derived_data",
        "xcode",
        "Xcode DerivedData",
        ctx.home.join("Library/Developer/Xcode/DerivedData"),
        SafetyTier::Regenerable,
        ActionKind::RemoveChildren,
        "Intermediate build products and index caches",
        "Rebuilds automatically on next Xcode build.",
        &procs,
        &["Xcode", "xcodebuild"],
        true,
    );
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "xcode.device_support",
        "xcode",
        "Xcode iOS DeviceSupport",
        ctx.home.join("Library/Developer/Xcode/iOS DeviceSupport"),
        SafetyTier::Regenerable,
        ActionKind::RemoveChildren,
        "Debug symbols copied from attached iOS devices",
        "Re-extracted automatically when a device reconnects.",
        &procs,
        &["Xcode"],
        false,
    );
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "xcode.archives",
        "xcode",
        "Xcode Archives",
        ctx.home.join("Library/Developer/Xcode/Archives"),
        SafetyTier::Review,
        ActionKind::ManualGuidance {
            instructions: "Inspect in Xcode Organizer before deleting release archives."
                .to_string(),
        },
        "Saved app release archives (.xcarchive)",
        "Cannot be regenerated without rebuilding the exact release commit.",
        &procs,
        &[],
        false,
    );
    check_unavailable_simulators(&mut findings);
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "xcode.simulator_devices",
        "xcode",
        "iOS Simulator Devices",
        ctx.home.join("Library/Developer/CoreSimulator/Devices"),
        SafetyTier::Review,
        ActionKind::ManualGuidance {
            instructions:
                "Erase specific simulators via `xcrun simctl erase <UDID>` or Xcode Devices."
                    .to_string(),
        },
        "Installed iOS Simulator device data",
        "Erasing resets simulator app data and settings.",
        &procs,
        &["Simulator"],
        false,
    );

    // 2. Android & Gradle (project-aware!)
    let active_gradle_versions = detect_active_gradle_versions(&ctx.workspace_roots);
    check_gradle(
        &ctx.home,
        &active_gradle_versions,
        &procs,
        &mut findings,
        &mut seen_paths,
    );
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "android.avd",
        "android",
        "Android Virtual Devices (AVDs)",
        ctx.home.join(".android/avd"),
        SafetyTier::Review,
        ActionKind::ManualGuidance {
            instructions: "Delete or wipe unused AVDs in Android Studio Device Manager."
                .to_string(),
        },
        "Emulator disk images (.qcow2 / snapshots)",
        "Wiping resets emulator state; deleting requires re-creating the AVD.",
        &procs,
        &["qemu-system", "emulator"],
        false,
    );
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "android.sdk",
        "android",
        "Android SDK",
        ctx.home.join("Library/Android/sdk"),
        SafetyTier::Review,
        ActionKind::ManualGuidance {
            instructions: "Remove unused NDKs or system images via Android Studio SDK Manager."
                .to_string(),
        },
        "NDK, system images, emulator, and platform tools",
        "Required for local Android builds; re-downloads via SDK Manager.",
        &procs,
        &[],
        false,
    );

    // 3. Project build artifacts (Flutter, Node, Rust)
    check_workspace_artifacts(&ctx.workspace_roots, &procs, &mut findings, &mut seen_paths);

    // 4. Dart / Flutter global caches (guarded when live Dart LSP/MCP runs!)
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "dart.pub_cache",
        "flutter",
        "Dart/Flutter pub cache",
        ctx.home.join(".pub-cache"),
        SafetyTier::Regenerable,
        ActionKind::RemoveDir,
        "Downloaded Dart and Flutter packages",
        "Restored by running `flutter pub get` / `dart pub get`.",
        &procs,
        &["dart language-server", "dart mcp-server"],
        true,
    );
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "dart.server_cache",
        "flutter",
        "Dart Analysis Server cache",
        ctx.home.join(".dartServer"),
        SafetyTier::Regenerable,
        ActionKind::RemoveDir,
        "Cached static analysis results",
        "Rebuilt automatically by the Dart analysis server.",
        &procs,
        &["dart language-server"],
        true,
    );

    // 5. Package managers & dev caches
    struct SimpleCacheRule {
        rule_id: &'static str,
        category: &'static str,
        title: &'static str,
        rel_path: &'static str,
        proc_needles: &'static [&'static str],
        blocks: bool,
    }
    let simple_caches: &[SimpleCacheRule] = &[
        SimpleCacheRule {
            rule_id: "npm.cacache",
            category: "node",
            title: "npm download cache",
            rel_path: ".npm/_cacache",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "npm.npx",
            category: "node",
            title: "npx temporary packages",
            rel_path: ".npm/_npx",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "python.uv_cache",
            category: "python",
            title: "uv package cache",
            rel_path: ".cache/uv",
            proc_needles: &["uv "],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "python.pip_cache",
            category: "python",
            title: "pip download cache",
            rel_path: "Library/Caches/pip",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "swift.swiftpm_cache",
            category: "xcode",
            title: "SwiftPM cache",
            rel_path: "Library/Caches/org.swift.swiftpm",
            proc_needles: &["swift-build", "xcodebuild"],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "playwright.browsers",
            category: "dev_cache",
            title: "Playwright browser cache",
            rel_path: "Library/Caches/ms-playwright",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "playwright.go",
            category: "dev_cache",
            title: "Playwright Go browser cache",
            rel_path: "Library/Caches/ms-playwright-go",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "typescript.cache",
            category: "node",
            title: "TypeScript type cache",
            rel_path: "Library/Caches/typescript",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "dotslash.cache",
            category: "dev_cache",
            title: "dotslash tool cache",
            rel_path: "Library/Caches/dotslash",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "antigravity.updater",
            category: "app_cache",
            title: "Antigravity updater cache",
            rel_path: "Library/Caches/antigravity-updater",
            proc_needles: &[],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "chrome.cache",
            category: "browser",
            title: "Google Chrome cache",
            rel_path: "Library/Caches/Google/Chrome",
            proc_needles: &["Google Chrome"],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "codex.runtimes",
            category: "ai_tools",
            title: "Codex runtime cache",
            rel_path: ".cache/codex-runtimes",
            proc_needles: &["codex"],
            blocks: true,
        },
        SimpleCacheRule {
            rule_id: "copilot.cache",
            category: "ai_tools",
            title: "GitHub Copilot cache",
            rel_path: "Library/Caches/copilot",
            proc_needles: &["copilot"],
            blocks: false,
        },
        SimpleCacheRule {
            rule_id: "copilot.sdk_cache",
            category: "ai_tools",
            title: "GitHub Copilot SDK cache",
            rel_path: "Library/Caches/copilot-sdk",
            proc_needles: &["copilot"],
            blocks: false,
        },
    ];

    for c in simple_caches {
        check_dir_rule(
            &mut findings,
            &mut seen_paths,
            c.rule_id,
            c.category,
            c.title,
            ctx.home.join(c.rel_path),
            SafetyTier::Regenerable,
            ActionKind::RemoveDir,
            "Regenerable developer/app cache",
            "Automatically re-created/re-downloaded when needed.",
            &procs,
            c.proc_needles,
            c.blocks,
        );
    }

    // 6. Surgical GoogleUpdater crx_cache + old Android Studio profiles
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "google.updater_crx_cache",
        "app_cache",
        "GoogleUpdater crx_cache",
        ctx.home
            .join("Library/Application Support/Google/GoogleUpdater/crx_cache"),
        SafetyTier::QuickWin,
        ActionKind::RemoveDir,
        "Cached Google update payloads (preserves active updater binary)",
        "Safe to delete; GoogleUpdater re-downloads only when updating.",
        &procs,
        &[],
        false,
    );
    check_old_android_studio_profiles(&ctx.home, &mut findings, &mut seen_paths);

    // 7. VS Code obsolete extensions & cached VSIXs
    check_vscode_extensions(&ctx.home, &mut findings, &mut seen_paths);
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "vscode.cached_vsix",
        "vscode",
        "VS Code cached extension installers",
        ctx.home
            .join("Library/Application Support/Code/CachedExtensionVSIXs"),
        SafetyTier::QuickWin,
        ActionKind::RemoveDir,
        "Downloaded .vsix installer archives kept after install",
        "Safe to remove; installed extensions are unaffected.",
        &procs,
        &[],
        false,
    );

    // 8. AI agent task backups (verify live repo still exists!)
    check_gemini_task_backups(&ctx.home, &mut findings, &mut seen_paths);

    // 9. Homebrew cleanup preview
    check_homebrew(&mut findings);

    // 10. Uninstalled app leftovers (conservative Review tier)
    check_uninstalled_app_leftovers(ctx, &mut findings, &seen_paths);

    // 11. System / media visibility (report-only / review)
    check_dir_rule(
        &mut findings,
        &mut seen_paths,
        "macos.wallpapers",
        "media",
        "macOS Aerial / Live Wallpapers",
        ctx.home
            .join("Library/Application Support/com.apple.wallpaper"),
        SafetyTier::Review,
        ActionKind::ManualGuidance {
            instructions: "Remove unused aerial videos via System Settings -> Wallpaper."
                .to_string(),
        },
        "Downloaded dynamic/aerial video wallpapers",
        "Re-downloads automatically if selected again.",
        &procs,
        &[],
        false,
    );
    check_system_readonly(
        &mut findings,
        "macos.assets_v2",
        "macOS System Assets (AssetsV2)",
        PathBuf::from("/System/Library/AssetsV2"),
        "Apple Intelligence/Siri models, voices, simulator image assets, etc.",
    );
    check_system_readonly(
        &mut findings,
        "macos.vm_swap",
        "macOS VM Swap (/private/var/vm)",
        PathBuf::from("/private/var/vm"),
        "Virtual memory swap files managed by macOS.",
    );

    findings
}

#[allow(clippy::too_many_arguments)]
fn check_dir_rule(
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
    rule_id: &str,
    category: &str,
    title: &str,
    path: PathBuf,
    tier: SafetyTier,
    action: ActionKind,
    reason: &str,
    regen: &str,
    procs: &[RunningProcess],
    proc_needles: &[&str],
    blocks_if_running: bool,
) {
    if !path.exists() {
        return;
    }
    let stats = scanner::scan_path(&path);
    if stats.allocated_bytes == 0 {
        return;
    }
    let mut warnings = Vec::new();
    if !proc_needles.is_empty() {
        let matches = process::find_matching(procs, proc_needles);
        if !matches.is_empty() {
            warnings.push(Warning {
                code: "active_process".to_string(),
                message: format!(
                    "Active process detected ({} matching process(es), e.g. pid {}) — close before cleaning.",
                    matches.len(),
                    matches[0].pid
                ),
                blocks_auto: blocks_if_running,
            });
        }
    }
    if !matches!(action, ActionKind::ManualGuidance { .. }) {
        if let Some(issue) = perms::check_app_management_blocker(&path) {
            warnings.push(Warning {
                code: "app_management".to_string(),
                message: format!("{} — {}", issue.kind, issue.remediation),
                blocks_auto: true,
            });
        }
    }
    seen_paths.insert(path.clone());
    findings.push(Finding {
        id: format!("{rule_id}:{}", path.display()),
        rule_id: rule_id.to_string(),
        category: category.to_string(),
        title: title.to_string(),
        path: Some(path),
        allocated_bytes: stats.allocated_bytes,
        file_count: stats.file_count,
        tier,
        action,
        reason: reason.to_string(),
        regeneration_note: regen.to_string(),
        warnings,
    });
}

fn check_system_readonly(
    findings: &mut Vec<Finding>,
    rule_id: &str,
    title: &str,
    path: PathBuf,
    reason: &str,
) {
    if !path.exists() {
        return;
    }
    let stats = scanner::scan_path(&path);
    if stats.allocated_bytes < 100 * 1_000_000 {
        return;
    }
    findings.push(Finding {
        id: format!("{rule_id}:{}", path.display()),
        rule_id: rule_id.to_string(),
        category: "system".to_string(),
        title: title.to_string(),
        path: Some(path),
        allocated_bytes: stats.allocated_bytes,
        file_count: stats.file_count,
        tier: SafetyTier::System,
        action: ActionKind::ManualGuidance {
            instructions: "Managed by macOS; report-only.".to_string(),
        },
        reason: reason.to_string(),
        regeneration_note: "Do not delete manually.".to_string(),
        warnings: Vec::new(),
    });
}

fn check_unavailable_simulators(findings: &mut Vec<Finding>) {
    let Ok(out) = Command::new("xcrun")
        .args(["simctl", "list", "devices", "unavailable", "-j"])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let Ok(json): Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout) else {
        return;
    };
    let mut count = 0u64;
    if let Some(devices) = json.get("devices").and_then(|v| v.as_object()) {
        for (_runtime, list) in devices {
            if let Some(arr) = list.as_array() {
                count += arr.len() as u64;
            }
        }
    }
    if count > 0 {
        findings.push(Finding {
            id: "xcode.unavailable_simulators".to_string(),
            rule_id: "xcode.unavailable_simulators".to_string(),
            category: "xcode".to_string(),
            title: format!("{count} unavailable iOS Simulator(s)"),
            path: None,
            allocated_bytes: count * 17 * 1_000_000, // rough estimate for reporting
            file_count: count,
            tier: SafetyTier::QuickWin,
            action: ActionKind::NativeCommand {
                program: "xcrun".to_string(),
                args: vec!["simctl".into(), "delete".into(), "unavailable".into()],
            },
            reason: "Simulators whose runtime profile is no longer installed.".to_string(),
            regeneration_note: "Safe to delete; cannot be booted without their old runtime."
                .to_string(),
            warnings: Vec::new(),
        });
    }
}

fn detect_active_gradle_versions(roots: &[PathBuf]) -> HashSet<String> {
    let mut versions = HashSet::new();
    for root in roots {
        find_gradle_wrappers(root, 0, &mut versions);
    }
    versions
}

fn find_gradle_wrappers(dir: &Path, depth: usize, out: &mut HashSet<String>) {
    if depth > 5 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "node_modules" | "build" | "target" | ".dart_tool" | ".venv"
        ) {
            continue;
        }
        if p.is_file() && name_str == "gradle-wrapper.properties" {
            if let Ok(text) = fs::read_to_string(&p) {
                for line in text.lines() {
                    if let Some(ver) = extract_gradle_version(line) {
                        out.insert(ver);
                    }
                }
            }
        } else if p.is_dir() {
            find_gradle_wrappers(&p, depth + 1, out);
        }
    }
}

fn extract_gradle_version(line: &str) -> Option<String> {
    if !line.trim_start().starts_with("distributionUrl=") {
        return None;
    }
    let (_, rest) = line.split_once("gradle-")?;
    let ver = rest.split('-').next()?.trim().to_string();
    if ver
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        Some(ver)
    } else {
        None
    }
}

fn check_gradle(
    home: &Path,
    active_versions: &HashSet<String>,
    procs: &[RunningProcess],
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let gradle_procs = process::find_matching(procs, &["gradle", "GradleDaemon"]);
    let caches = home.join(".gradle/caches");
    if caches.is_dir() {
        seen_paths.insert(caches.clone());
        if let Ok(rd) = fs::read_dir(&caches) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let is_version = name
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false);
                let stats = scanner::scan_path(&p);
                if stats.allocated_bytes < 5 * 1_000_000 {
                    continue;
                }

                let (tier, reason) = if is_version && !active_versions.is_empty() {
                    if active_versions.contains(&name) {
                        (
                            SafetyTier::Regenerable,
                            format!("Active Gradle {name} cache (used by a detected project)."),
                        )
                    } else {
                        (
                            SafetyTier::QuickWin,
                            format!(
                                "Stale Gradle {name} cache (not referenced by any detected gradle-wrapper.properties; active: {}).",
                                active_versions.iter().cloned().collect::<Vec<_>>().join(", ")
                            ),
                        )
                    }
                } else {
                    (
                        SafetyTier::Regenerable,
                        "Gradle dependency/build cache.".to_string(),
                    )
                };

                let mut warnings = Vec::new();
                if !gradle_procs.is_empty() {
                    warnings.push(Warning {
                        code: "active_process".to_string(),
                        message: format!(
                            "Active Gradle daemon detected (pid {}) — run `./gradlew --stop` first.",
                            gradle_procs[0].pid
                        ),
                        blocks_auto: true,
                    });
                }

                findings.push(Finding {
                    id: format!("gradle.cache:{name}"),
                    rule_id: "gradle.cache".to_string(),
                    category: "android".to_string(),
                    title: format!("Gradle cache: {name}"),
                    path: Some(p),
                    allocated_bytes: stats.allocated_bytes,
                    file_count: stats.file_count,
                    tier,
                    action: ActionKind::RemoveDir,
                    reason,
                    regeneration_note: "Re-downloaded/rebuilt automatically on next Gradle build."
                        .to_string(),
                    warnings,
                });
            }
        }
    }

    // Check stale wrapper dists (never touch active ones!)
    let dists = home.join(".gradle/wrapper/dists");
    if dists.is_dir() && !active_versions.is_empty() {
        if let Ok(rd) = fs::read_dir(&dists) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let ver = name
                    .strip_prefix("gradle-")
                    .and_then(|r| r.split('-').next())
                    .unwrap_or("");
                if !ver.is_empty() && !active_versions.contains(ver) {
                    let stats = scanner::scan_path(&p);
                    if stats.allocated_bytes > 5 * 1_000_000 {
                        findings.push(Finding {
                            id: format!("gradle.wrapper:{name}"),
                            rule_id: "gradle.wrapper".to_string(),
                            category: "android".to_string(),
                            title: format!("Unused Gradle wrapper: {name}"),
                            path: Some(p),
                            allocated_bytes: stats.allocated_bytes,
                            file_count: stats.file_count,
                            tier: SafetyTier::QuickWin,
                            action: ActionKind::RemoveDir,
                            reason: format!(
                                "Not referenced in detected workspace roots (active: {}).",
                                active_versions
                                    .iter()
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            regeneration_note:
                                "Re-downloaded automatically if an older project needs it."
                                    .to_string(),
                            warnings: Vec::new(),
                        });
                    }
                }
            }
        }
    }
}

fn check_workspace_artifacts(
    roots: &[PathBuf],
    _procs: &[RunningProcess],
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    for root in roots {
        scan_project_dir(root, 0, findings, seen_paths);
    }
}

fn scan_project_dir(
    dir: &Path,
    depth: usize,
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    if depth > 4 {
        return;
    }
    let has_pubspec = dir.join("pubspec.yaml").is_file();
    let has_cargo = dir.join("Cargo.toml").is_file();

    if has_pubspec {
        for sub in ["build", ".dart_tool"] {
            let p = dir.join(sub);
            if p.is_dir() && seen_paths.insert(p.clone()) {
                let stats = scanner::scan_path(&p);
                if stats.allocated_bytes >= 10 * 1_000_000 {
                    findings.push(Finding {
                        id: format!("flutter.artifact:{}", p.display()),
                        rule_id: "flutter.artifact".to_string(),
                        category: "flutter".to_string(),
                        title: format!(
                            "Flutter {sub}: {}",
                            dir.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        path: Some(p),
                        allocated_bytes: stats.allocated_bytes,
                        file_count: stats.file_count,
                        tier: SafetyTier::Regenerable,
                        action: ActionKind::RemoveDir,
                        reason: format!(
                            "Regenerable Flutter/Dart build artifact in {}",
                            dir.display()
                        ),
                        regeneration_note: "Regenerated by `flutter pub get` / `flutter build`."
                            .to_string(),
                        warnings: Vec::new(),
                    });
                }
            }
        }
    }

    if has_cargo {
        let target = dir.join("target");
        if target.is_dir() && seen_paths.insert(target.clone()) {
            let stats = scanner::scan_path(&target);
            if stats.allocated_bytes >= 25 * 1_000_000 {
                findings.push(Finding {
                    id: format!("rust.target:{}", target.display()),
                    rule_id: "rust.target".to_string(),
                    category: "rust".to_string(),
                    title: format!(
                        "Cargo target/: {}",
                        dir.file_name().unwrap_or_default().to_string_lossy()
                    ),
                    path: Some(target),
                    allocated_bytes: stats.allocated_bytes,
                    file_count: stats.file_count,
                    tier: SafetyTier::Regenerable,
                    action: ActionKind::RemoveDir,
                    reason: format!("Rust compiled artifacts in {}", dir.display()),
                    regeneration_note: "Rebuilt on next `cargo build`.".to_string(),
                    warnings: Vec::new(),
                });
            }
        }
    }

    let nm = dir.join("node_modules");
    if nm.is_dir() && seen_paths.insert(nm.clone()) {
        let stats = scanner::scan_path(&nm);
        if stats.allocated_bytes >= 25 * 1_000_000 {
            findings.push(Finding {
                id: format!("node.modules:{}", nm.display()),
                rule_id: "node.modules".to_string(),
                category: "node".to_string(),
                title: format!(
                    "node_modules: {}",
                    dir.file_name().unwrap_or_default().to_string_lossy()
                ),
                path: Some(nm),
                allocated_bytes: stats.allocated_bytes,
                file_count: stats.file_count,
                tier: SafetyTier::Regenerable,
                action: ActionKind::RemoveDir,
                reason: format!("Installed npm dependencies in {}", dir.display()),
                regeneration_note: "Restored by `npm install` / `pnpm install`.".to_string(),
                warnings: Vec::new(),
            });
        }
    }

    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let n = name.to_string_lossy();
        if matches!(
            n.as_ref(),
            ".git" | "node_modules" | "build" | "target" | ".dart_tool" | ".venv" | "Pods"
        ) {
            continue;
        }
        scan_project_dir(&p, depth + 1, findings, seen_paths);
    }
}

fn check_old_android_studio_profiles(
    home: &Path,
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let google = home.join("Library/Application Support/Google");
    let Ok(rd) = fs::read_dir(&google) else {
        return;
    };
    let mut profiles: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() {
                return None;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("AndroidStudio") {
                Some((name, p))
            } else {
                None
            }
        })
        .collect();
    if profiles.len() <= 1 {
        return;
    }
    profiles.sort_by(|a, b| a.0.cmp(&b.0));
    // Keep newest profile; mark older ones as quick wins.
    profiles.pop();
    for (name, path) in profiles {
        let stats = scanner::scan_path(&path);
        if stats.allocated_bytes >= 5 * 1_000_000 {
            seen_paths.insert(path.clone());
            findings.push(Finding {
                id: format!("android.old_studio_profile:{name}"),
                rule_id: "android.old_studio_profile".to_string(),
                category: "android".to_string(),
                title: format!("Old Android Studio profile: {name}"),
                path: Some(path),
                allocated_bytes: stats.allocated_bytes,
                file_count: stats.file_count,
                tier: SafetyTier::QuickWin,
                action: ActionKind::Trash,
                reason: "Older version profile superseded by a newer AndroidStudio* folder."
                    .to_string(),
                regeneration_note: "Safe to remove if the newer Android Studio works cleanly."
                    .to_string(),
                warnings: Vec::new(),
            });
        }
    }
}

fn check_vscode_extensions(
    home: &Path,
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let ext_dir = home.join(".vscode/extensions");
    let obsolete_path = ext_dir.join(".obsolete");
    if !obsolete_path.is_file() {
        return;
    }
    let Ok(obs_text) = fs::read_to_string(&obsolete_path) else {
        return;
    };
    let Ok(obs_json): Result<serde_json::Value, _> = serde_json::from_str(&obs_text) else {
        return;
    };
    let Some(obs_map) = obs_json.as_object() else {
        return;
    };

    // Parse active extensions.json so we NEVER remove an active extension.
    let mut active_locs: HashSet<String> = HashSet::new();
    let idx_path = ext_dir.join("extensions.json");
    if let Ok(idx_text) = fs::read_to_string(&idx_path) {
        if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str(&idx_text) {
            for item in arr {
                if let Some(loc) = item.get("relativeLocation").and_then(|v| v.as_str()) {
                    active_locs.insert(loc.to_string());
                }
            }
        }
    }

    for (name, flag) in obs_map {
        if flag.as_bool() != Some(true) {
            continue;
        }
        if active_locs.contains(name) {
            continue;
        }
        let p = ext_dir.join(name);
        if !p.exists() {
            continue;
        }
        let stats = scanner::scan_path(&p);
        if stats.allocated_bytes >= 1_000_000 {
            seen_paths.insert(p.clone());
            findings.push(Finding {
                id: format!("vscode.obsolete_ext:{name}"),
                rule_id: "vscode.obsolete_ext".to_string(),
                category: "vscode".to_string(),
                title: format!("Obsolete VS Code extension: {name}"),
                path: Some(p),
                allocated_bytes: stats.allocated_bytes,
                file_count: stats.file_count,
                tier: SafetyTier::QuickWin,
                action: ActionKind::RemoveDir,
                reason: "Marked true in .obsolete and absent from active extensions.json."
                    .to_string(),
                regeneration_note: "Safe to remove; already uninstalled/superseded by VS Code."
                    .to_string(),
                warnings: Vec::new(),
            });
        }
    }
}

fn check_gemini_task_backups(
    home: &Path,
    findings: &mut Vec<Finding>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let users_dir = home.join(".gemini/tasks/users");
    let Ok(users) = fs::read_dir(&users_dir) else {
        return;
    };
    for user in users.flatten() {
        let Ok(tasks) = fs::read_dir(user.path()) else {
            continue;
        };
        for task in tasks.flatten() {
            let backup = task.path().join("backup");
            if !backup.is_dir() {
                continue;
            }
            let stats = scanner::scan_path(&backup);
            if stats.allocated_bytes < 50 * 1_000_000 {
                continue;
            }
            // Verify live original exists inside backup/Users/<username>/<entry>
            let live_verified = verify_backup_originals_exist(&backup);
            let (tier, reason, warnings) = if live_verified {
                (
                    SafetyTier::QuickWin,
                    "Task backup snapshot whose original workspace path still exists.".to_string(),
                    Vec::new(),
                )
            } else {
                (
                    SafetyTier::Review,
                    "Task backup snapshot — could not confirm original path still exists."
                        .to_string(),
                    vec![Warning {
                        code: "unverified_backup".to_string(),
                        message: "Original path missing or unverifiable; inspect before deleting."
                            .to_string(),
                        blocks_auto: true,
                    }],
                )
            };
            seen_paths.insert(backup.clone());
            findings.push(Finding {
                id: format!("gemini.task_backup:{}", task.file_name().to_string_lossy()),
                rule_id: "gemini.task_backup".to_string(),
                category: "ai_tools".to_string(),
                title: format!("Gemini task backup: {}", task.file_name().to_string_lossy()),
                path: Some(backup),
                allocated_bytes: stats.allocated_bytes,
                file_count: stats.file_count,
                tier,
                action: ActionKind::Trash,
                reason,
                regeneration_note: "Point-in-time task rollback snapshot.".to_string(),
                warnings,
            });
        }
    }
}

fn verify_backup_originals_exist(backup_root: &Path) -> bool {
    let users = backup_root.join("Users");
    let Ok(rd_users) = fs::read_dir(&users) else {
        return false;
    };
    let mut found_any = false;
    for u in rd_users.flatten() {
        let Ok(rd_items) = fs::read_dir(u.path()) else {
            continue;
        };
        for item in rd_items.flatten() {
            found_any = true;
            let live = Path::new("/Users")
                .join(u.file_name())
                .join(item.file_name());
            if !live.exists() {
                return false;
            }
        }
    }
    found_any
}

fn check_homebrew(findings: &mut Vec<Finding>) {
    let Ok(out) = Command::new("brew").args(["cleanup", "-n"]).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("Would remove:"))
        .collect();
    if lines.is_empty() {
        return;
    }
    findings.push(Finding {
        id: "homebrew.cleanup".to_string(),
        rule_id: "homebrew.cleanup".to_string(),
        category: "homebrew".to_string(),
        title: format!(
            "Homebrew outdated downloads/bottles ({} item(s))",
            lines.len()
        ),
        path: None,
        allocated_bytes: 0,
        file_count: lines.len() as u64,
        tier: SafetyTier::Regenerable,
        action: ActionKind::NativeCommand {
            program: "brew".to_string(),
            args: vec!["cleanup".to_string()],
        },
        reason: "Outdated Homebrew caches and superseded keg versions.".to_string(),
        regeneration_note: "Safe to clean via `brew cleanup`.".to_string(),
        warnings: Vec::new(),
    });
}

fn check_uninstalled_app_leftovers(
    ctx: &RuleContext,
    findings: &mut Vec<Finding>,
    seen_paths: &HashSet<PathBuf>,
) {
    let (bundle_ids, app_names) = collect_installed_apps(&ctx.home);
    if bundle_ids.is_empty() && app_names.is_empty() {
        return;
    }

    let skip_exact: HashSet<&str> = [
        "Google",
        "Code",
        "Caches",
        "Homebrew",
        "GeoServices",
        "CrashReporter",
        "CloudKit",
        "Animoji",
        "Dart",
        "Codex",
        "Antigravity",
        "Antigravity IDE",
        "Docker Desktop",
        "Knowledge",
        "FileProvider",
        "AddressBook",
        "CallHistoryDB",
        "MobileSync",
        "SyncServices",
        "QuickLook",
    ]
    .into_iter()
    .collect();

    for (rel, label) in [
        ("Library/Caches", "Cache"),
        ("Library/Application Support", "App Support"),
    ] {
        let base = ctx.home.join(rel);
        let Ok(rd) = fs::read_dir(&base) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() || seen_paths.contains(&p) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("com.apple.")
                || name.starts_with('.')
                || skip_exact.contains(name.as_str())
            {
                continue;
            }
            // Only flag entries that look like reverse-DNS bundle IDs or standalone app names
            // not matched by any installed app.
            let name_lower = name.to_ascii_lowercase();
            let matched_bundle = bundle_ids
                .iter()
                .any(|id| name_lower == *id || name_lower.starts_with(&format!("{id}.")));
            let matched_name = app_names
                .iter()
                .any(|an| name_lower == *an || name_lower.contains(an));
            if matched_bundle || matched_name {
                continue;
            }

            // Skip generic CLI/system cache names (only check bundle-ID style or capitalized app folders).
            let looks_like_app = name.contains('.') && !name.ends_with(".log")
                || name
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_uppercase())
                    .unwrap_or(false);
            if !looks_like_app {
                continue;
            }

            let stats = scanner::scan_path(&p);
            if stats.allocated_bytes < ctx.min_leftover_bytes {
                continue;
            }

            let mut warnings = Vec::new();
            if let Some(issue) = perms::check_app_management_blocker(&p) {
                warnings.push(Warning {
                    code: "app_management".to_string(),
                    message: format!("{} — {}", issue.kind, issue.remediation),
                    blocks_auto: true,
                });
            }

            findings.push(Finding {
                id: format!("leftover.{}:{name}", rel.replace(' ', "_")),
                rule_id: "leftover.uninstalled_app".to_string(),
                category: "leftovers".to_string(),
                title: format!("Possible leftover {label}: {name}"),
                path: Some(p),
                allocated_bytes: stats.allocated_bytes,
                file_count: stats.file_count,
                tier: SafetyTier::Review,
                action: ActionKind::Trash,
                reason: "No matching app bundle found in /Applications, /System/Applications, or ~/Applications.".to_string(),
                regeneration_note: "Verify the app is uninstalled before removing; defaults to Trash.".to_string(),
                warnings,
            });
        }
    }
}

fn collect_installed_apps(home: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut bundle_ids = HashSet::new();
    let mut names = HashSet::new();
    let app_dirs = [
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
        home.join("Applications"),
    ];

    for dir in app_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                let lower = stem.to_ascii_lowercase();
                if lower.len() >= 3 {
                    names.insert(lower.clone());
                    let compact: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
                    if compact.len() >= 3 {
                        names.insert(compact);
                    }
                }
            }
            let plist_path = p.join("Contents/Info.plist");
            if let Ok(val) = plist::Value::from_file(&plist_path) {
                if let Some(id) = val
                    .as_dictionary()
                    .and_then(|d| d.get("CFBundleIdentifier"))
                    .and_then(|v| v.as_string())
                {
                    bundle_ids.insert(id.to_ascii_lowercase());
                }
            }
        }
    }
    (bundle_ids, names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gradle_wrapper_version() {
        assert_eq!(
            extract_gradle_version(
                r"distributionUrl=https\://services.gradle.org/distributions/gradle-9.7.1-bin.zip"
            ),
            Some("9.7.1".to_string())
        );
        assert_eq!(
            extract_gradle_version(
                r"distributionUrl=https\://services.gradle.org/distributions/gradle-8.14-all.zip"
            ),
            Some("8.14".to_string())
        );
    }
}
