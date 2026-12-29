use crate::model::PermissionIssue;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Return known macOS TCC-protected folders without calling `read_dir()` on them
/// (which triggers repeated macOS privacy popups on Photos, Music, Mail, Desktop, etc.).
pub fn check_tcc_paths(home: &Path) -> Vec<PermissionIssue> {
    if has_full_disk_access(home) {
        return Vec::new();
    }

    let candidates: &[(&str, &str)] = &[
        ("Library/Mail", "Full Disk Access"),
        ("Library/Messages", "Full Disk Access"),
        ("Library/Safari", "Full Disk Access"),
        ("Library/Group Containers", "Full Disk Access"),
        ("Pictures", "Full Disk Access (skipped by default)"),
        ("Music", "Full Disk Access (skipped by default)"),
        ("Movies", "Full Disk Access (skipped by default)"),
        ("Desktop", "Full Disk Access (skipped by default)"),
        ("Documents", "Full Disk Access (skipped by default)"),
        ("Downloads", "Full Disk Access (skipped by default)"),
    ];

    candidates
        .iter()
        .filter_map(|(rel, perm)| {
            let p = home.join(rel);
            if !p.exists() {
                return None;
            }
            Some(PermissionIssue {
                path: p,
                kind: format!("TCC ({perm})"),
                remediation: "Skipped by default to avoid macOS permission popups. Grant Full Disk Access in System Settings -> Privacy & Security and pass --include-protected to scan.".to_string(),
            })
        })
        .collect()
}

/// Non-invasive Full Disk Access probe: checks metadata/open on the system TCC.db
/// (never triggers a per-app Photos/Music/Mail popup).
pub fn has_full_disk_access(_home: &Path) -> bool {
    fs::File::open("/Library/Application Support/com.apple.TCC/TCC.db").is_ok()
}

/// Inspect a cleanup target for macOS App Management blockers (`com.apple.macl`
/// or read-only `.app` bundles nested inside caches like `dotslash`).
pub fn check_app_management_blocker(path: &Path) -> Option<PermissionIssue> {
    let blocker = find_protected_app_bundle(path, 0)?;
    Some(PermissionIssue {
        path: blocker,
        kind: "App Management / com.apple.macl".to_string(),
        remediation: format!(
            "Delete '{}' via Finder (Cmd+Shift+G), or grant your terminal app App Management in System Settings -> Privacy & Security.",
            path.display()
        ),
    })
}

fn find_protected_app_bundle(path: &Path, depth: usize) -> Option<PathBuf> {
    if depth > 4 {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }

    let is_app = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("app"))
        .unwrap_or(false);

    if is_app {
        let has_macl = xattr::get(path, "com.apple.macl").ok().flatten().is_some();
        let read_only = (meta.permissions().mode() & 0o200) == 0;
        if has_macl || read_only {
            return Some(path.to_path_buf());
        }
    }

    if meta.is_dir() && depth < 4 {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                if let Some(found) = find_protected_app_bundle(&entry.path(), depth + 1) {
                    return Some(found);
                }
            }
        }
    }

    None
}
