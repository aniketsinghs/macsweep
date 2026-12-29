use crate::model::{DirEntrySummary, DirStats};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Default)]
struct WalkAcc {
    allocated_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    permission_errors: Vec<String>,
    skipped_cross_device: Vec<PathBuf>,
}

impl WalkAcc {
    fn merge(&mut self, other: WalkAcc) {
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.apparent_bytes = self.apparent_bytes.saturating_add(other.apparent_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        self.permission_errors.extend(other.permission_errors);
        self.skipped_cross_device.extend(other.skipped_cross_device);
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOptions {
    /// When true, skip directories that commonly trigger macOS TCC privacy dialogs
    /// (Photos, Music, Movies, Mail, Messages, Desktop, Documents, Downloads, etc.).
    pub skip_tcc: bool,
}

/// Relative paths under `$HOME` that trigger macOS TCC popups when enumerated.
const HOME_TCC_REL_PATHS: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Library/Mail",
    "Library/Messages",
    "Library/Calendars",
    "Library/Reminders",
    "Library/Contacts",
    "Library/Photos",
    "Library/Safari",
    "Library/Group Containers",
    "Library/HomeKit",
    "Library/IdentityServices",
    "Library/PersonalizationPortrait",
    "Library/Suggestions",
    "Library/Biome",
    "Library/DuetExpertCenter",
    "Library/Accounts",
    "Library/Autosave Information",
    "Library/CoreFollowUp",
    "Library/Cookies",
    "Library/Metadata/CoreSpotlight",
    "Library/Application Support/MobileSync",
    "Library/Application Support/AddressBook",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/CallHistoryTransactions",
    "Library/Application Support/CloudDocs",
    "Library/Application Support/Knowledge",
    "Library/Application Support/FileProvider",
    "Library/Application Support/DifferentialPrivacy",
    "Library/Application Support/FaceTime",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/com.apple.sharedfilelist",
];

/// Returns true if `path` is a known macOS TCC-prompting directory under `home`
/// (also handles the `/System/Volumes/Data` firmlink prefix).
pub fn is_tcc_sensitive_path(path: &Path, home: Option<&Path>) -> bool {
    let Some(home) = home else {
        return false;
    };
    let normalized = path
        .strip_prefix("/System/Volumes/Data")
        .map(|rel| Path::new("/").join(rel))
        .unwrap_or_else(|_| path.to_path_buf());
    let Ok(rel) = normalized.strip_prefix(home) else {
        return false;
    };
    let rel_str = rel.to_string_lossy();
    HOME_TCC_REL_PATHS
        .iter()
        .any(|p| rel_str == *p || rel_str.starts_with(&format!("{p}/")))
}

/// Measure allocated APFS block size (`st_blocks * 512`) of a file or directory.
/// - Never follows symlinks.
/// - Never crosses mount/device boundaries (`st_dev != root_dev`).
/// - Deduplicates Unix hardlinks (`nlink > 1`).
/// - Collects `EPERM`/`EACCES` errors without failing the entire scan.
pub fn scan_path(root: &Path) -> DirStats {
    scan_path_with_options(root, ScanOptions { skip_tcc: true })
}

pub fn scan_path_with_options(root: &Path, opts: ScanOptions) -> DirStats {
    let home = dirs::home_dir();
    if opts.skip_tcc && is_tcc_sensitive_path(root, home.as_deref()) {
        return DirStats {
            path: root.to_path_buf(),
            allocated_bytes: 0,
            apparent_bytes: 0,
            file_count: 0,
            dir_count: 0,
            permission_errors: Vec::new(),
            skipped_cross_device: Vec::new(),
        };
    }
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            let mut errs = Vec::new();
            if is_perm_err(&e) {
                errs.push(root.display().to_string());
            }
            return DirStats {
                path: root.to_path_buf(),
                allocated_bytes: 0,
                apparent_bytes: 0,
                file_count: 0,
                dir_count: 0,
                permission_errors: errs,
                skipped_cross_device: Vec::new(),
            };
        }
    };

    if !meta.is_dir() {
        return DirStats {
            path: root.to_path_buf(),
            allocated_bytes: meta.blocks().saturating_mul(512),
            apparent_bytes: meta.len(),
            file_count: 1,
            dir_count: 0,
            permission_errors: Vec::new(),
            skipped_cross_device: Vec::new(),
        };
    }

    let root_dev = meta.dev();
    let seen_hardlinks: Mutex<HashSet<(u64, u64)>> = Mutex::new(HashSet::new());
    let skip_home = if opts.skip_tcc { home.as_deref() } else { None };
    let acc = walk_dir(root, root_dev, &seen_hardlinks, 0, skip_home);

    DirStats {
        path: root.to_path_buf(),
        allocated_bytes: acc.allocated_bytes,
        apparent_bytes: acc.apparent_bytes,
        file_count: acc.file_count,
        dir_count: acc.dir_count,
        permission_errors: acc.permission_errors,
        skipped_cross_device: acc.skipped_cross_device,
    }
}

/// Measure every immediate child of `dir` in parallel, sorted largest-first.
pub fn scan_children(dir: &Path) -> (Vec<DirEntrySummary>, Vec<String>) {
    scan_children_with_options(dir, ScanOptions { skip_tcc: true })
}

pub fn scan_children_with_options(
    dir: &Path,
    opts: ScanOptions,
) -> (Vec<DirEntrySummary>, Vec<String>) {
    let home = dirs::home_dir();
    if opts.skip_tcc && is_tcc_sensitive_path(dir, home.as_deref()) {
        return (Vec::new(), Vec::new());
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            let errs = if is_perm_err(&e) {
                vec![dir.display().to_string()]
            } else {
                Vec::new()
            };
            return (Vec::new(), errs);
        }
    };

    let root_dev = fs::symlink_metadata(dir).map(|m| m.dev()).ok();
    let mut children = Vec::new();
    let mut root_errors = Vec::new();

    for entry in entries {
        match entry {
            Ok(e) => {
                let p = e.path();
                if let (Some(rd), Ok(m)) = (root_dev, fs::symlink_metadata(&p)) {
                    if m.dev() != rd && m.is_dir() {
                        continue;
                    }
                }
                children.push(p);
            }
            Err(e) => {
                if is_perm_err(&e) {
                    root_errors.push(dir.display().to_string());
                }
            }
        }
    }

    let results: Vec<(DirEntrySummary, Vec<String>)> = children
        .par_iter()
        .map(|p| {
            let stats = scan_path_with_options(p, opts);
            let perm_count = stats.permission_errors.len();
            (
                DirEntrySummary {
                    path: stats.path,
                    allocated_bytes: stats.allocated_bytes,
                    file_count: stats.file_count,
                    permission_errors: perm_count,
                },
                stats.permission_errors,
            )
        })
        .collect();

    let mut summaries = Vec::with_capacity(results.len());
    for (summary, errs) in results {
        root_errors.extend(errs);
        summaries.push(summary);
    }

    summaries.sort_by_key(|a| std::cmp::Reverse(a.allocated_bytes));
    (summaries, root_errors)
}

fn walk_dir(
    dir: &Path,
    root_dev: u64,
    seen_hardlinks: &Mutex<HashSet<(u64, u64)>>,
    depth: usize,
    skip_tcc_home: Option<&Path>,
) -> WalkAcc {
    if skip_tcc_home.is_some() && is_tcc_sensitive_path(dir, skip_tcc_home) {
        return WalkAcc::default();
    }
    let mut acc = WalkAcc {
        dir_count: 1,
        ..Default::default()
    };

    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            if is_perm_err(&e) {
                acc.permission_errors.push(dir.display().to_string());
            }
            return acc;
        }
    };

    let mut subdirs = Vec::new();

    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                if is_perm_err(&e) {
                    acc.permission_errors.push(dir.display().to_string());
                }
                continue;
            }
        };

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                if is_perm_err(&e) {
                    acc.permission_errors.push(path.display().to_string());
                }
                continue;
            }
        };

        let ft = meta.file_type();
        if ft.is_symlink() {
            // Symlinks occupy minimal metadata only and must never be followed.
            acc.allocated_bytes = acc
                .allocated_bytes
                .saturating_add(meta.blocks().saturating_mul(512));
            acc.file_count += 1;
            continue;
        }

        if ft.is_dir() {
            if meta.dev() != root_dev {
                acc.skipped_cross_device.push(path);
                continue;
            }
            if skip_tcc_home.is_some() && is_tcc_sensitive_path(&path, skip_tcc_home) {
                continue;
            }
            subdirs.push(path);
        } else {
            if meta.nlink() > 1 {
                let key = (meta.dev(), meta.ino());
                if let Ok(mut seen) = seen_hardlinks.lock() {
                    if !seen.insert(key) {
                        continue;
                    }
                }
            }
            acc.allocated_bytes = acc
                .allocated_bytes
                .saturating_add(meta.blocks().saturating_mul(512));
            acc.apparent_bytes = acc.apparent_bytes.saturating_add(meta.len());
            acc.file_count += 1;
        }
    }

    // Parallelize top levels to saturate Apple Silicon cores without oversubscribing.
    if depth < 3 && subdirs.len() >= 2 {
        let sub_acc = subdirs
            .par_iter()
            .map(|sub| walk_dir(sub, root_dev, seen_hardlinks, depth + 1, skip_tcc_home))
            .reduce(WalkAcc::default, |mut a, b| {
                a.merge(b);
                a
            });
        acc.merge(sub_acc);
    } else {
        for sub in subdirs {
            let sub_acc = walk_dir(&sub, root_dev, seen_hardlinks, depth + 1, skip_tcc_home);
            acc.merge(sub_acc);
        }
    }

    acc
}

fn is_perm_err(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(1) | Some(13))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn scans_temp_tree_and_ignores_symlink_loops() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("macsweep_test_{stamp}"));
        let sub = base.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(base.join("a.bin"), vec![1u8; 8192]).unwrap();
        fs::write(sub.join("b.bin"), vec![2u8; 4096]).unwrap();
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&base, sub.join("loop"));

        let stats = scan_path(&base);
        assert!(stats.allocated_bytes >= 12288);
        assert_eq!(stats.file_count, 3); // 2 regular files + 1 symlink
        assert!(stats.permission_errors.is_empty());

        let (children, _) = scan_children(&base);
        assert_eq!(children.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn detects_tcc_paths_with_firmlink_prefix() {
        let home = Path::new("/Users/tester");
        assert!(is_tcc_sensitive_path(
            Path::new("/Users/tester/Pictures"),
            Some(home)
        ));
        assert!(is_tcc_sensitive_path(
            Path::new("/System/Volumes/Data/Users/tester/Library/Mail/V10"),
            Some(home)
        ));
        assert!(is_tcc_sensitive_path(
            Path::new("/System/Volumes/Data/Users/tester/Music/Music"),
            Some(home)
        ));
        assert!(!is_tcc_sensitive_path(
            Path::new("/Users/tester/Library/Caches/Google"),
            Some(home)
        ));
    }
}
