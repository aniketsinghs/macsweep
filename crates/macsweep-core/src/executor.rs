use crate::model::{ActionKind, ActionResult, Finding};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Hard-blocked paths that macsweep must never delete directly.
const PROTECTED_EXACT: &[&str] = &[
    "/",
    "/System",
    "/System/Volumes/Data",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/private",
    "/private/var",
    "/Library",
    "/Library/Apple",
    "/Applications",
    "/Users",
];

pub fn validate_target_path(path: &Path, home: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if PROTECTED_EXACT.iter().any(|p| *p == raw.as_ref()) {
        bail!(
            "refusing to modify protected system path: {}",
            path.display()
        );
    }
    if path == home {
        bail!("refusing to delete home directory root: {}", path.display());
    }
    if path.starts_with("/System") || path.starts_with("/usr") || path.starts_with("/Library/Apple")
    {
        bail!("refusing to modify SIP/system path: {}", path.display());
    }
    Ok(())
}

pub fn execute_finding(
    finding: &Finding,
    home: &Path,
    use_trash: bool,
    force: bool,
) -> ActionResult {
    let now = Utc::now();
    let action_desc = if use_trash
        && matches!(
            finding.action,
            ActionKind::RemoveDir | ActionKind::RemoveChildren
        ) {
        "move to Trash".to_string()
    } else {
        finding.action.describe()
    };

    if finding.warnings.iter().any(|w| w.blocks_auto) && !force {
        let msg = finding
            .warnings
            .iter()
            .filter(|w| w.blocks_auto)
            .map(|w| w.message.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return ActionResult {
            timestamp: now,
            finding_id: finding.id.clone(),
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            path: finding.path.clone(),
            action: action_desc,
            status: "skipped_blocked".to_string(),
            estimated_bytes: finding.allocated_bytes,
            detail: msg,
        };
    }

    let result: Result<String> = match &finding.action {
        ActionKind::ManualGuidance { instructions } => {
            return ActionResult {
                timestamp: now,
                finding_id: finding.id.clone(),
                rule_id: finding.rule_id.clone(),
                title: finding.title.clone(),
                path: finding.path.clone(),
                action: action_desc,
                status: "manual_required".to_string(),
                estimated_bytes: finding.allocated_bytes,
                detail: instructions.clone(),
            };
        }
        ActionKind::NativeCommand { program, args } => run_native(program, args),
        ActionKind::Trash => {
            let Some(p) = &finding.path else {
                return ActionResult {
                    timestamp: now,
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    title: finding.title.clone(),
                    path: None,
                    action: action_desc,
                    status: "error".to_string(),
                    estimated_bytes: finding.allocated_bytes,
                    detail: "missing target path".to_string(),
                };
            };
            move_to_trash(p, home)
        }
        ActionKind::RemoveDir => {
            let Some(p) = &finding.path else {
                return ActionResult {
                    timestamp: now,
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    title: finding.title.clone(),
                    path: None,
                    action: action_desc,
                    status: "error".to_string(),
                    estimated_bytes: finding.allocated_bytes,
                    detail: "missing target path".to_string(),
                };
            };
            if use_trash {
                move_to_trash(p, home)
            } else {
                remove_dir_or_file(p, home)
            }
        }
        ActionKind::RemoveChildren => {
            let Some(p) = &finding.path else {
                return ActionResult {
                    timestamp: now,
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    title: finding.title.clone(),
                    path: None,
                    action: action_desc,
                    status: "error".to_string(),
                    estimated_bytes: finding.allocated_bytes,
                    detail: "missing target path".to_string(),
                };
            };
            if use_trash {
                trash_children(p, home)
            } else {
                remove_children(p, home)
            }
        }
    };

    match result {
        Ok(detail) => ActionResult {
            timestamp: now,
            finding_id: finding.id.clone(),
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            path: finding.path.clone(),
            action: action_desc,
            status: "ok".to_string(),
            estimated_bytes: finding.allocated_bytes,
            detail,
        },
        Err(e) => ActionResult {
            timestamp: now,
            finding_id: finding.id.clone(),
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            path: finding.path.clone(),
            action: action_desc,
            status: "error".to_string(),
            estimated_bytes: finding.allocated_bytes,
            detail: e.to_string(),
        },
    }
}

fn remove_dir_or_file(path: &Path, home: &Path) -> Result<String> {
    validate_target_path(path, home)?;
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok("already removed".to_string());
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path).with_context(|| format!("failed to remove {}", path.display()))?;
    } else {
        fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))?;
    }
    Ok(format!("removed {}", path.display()))
}

fn remove_children(dir: &Path, home: &Path) -> Result<String> {
    validate_target_path(dir, home)?;
    if !dir.exists() {
        return Ok("directory does not exist".to_string());
    }
    let mut removed = 0usize;
    let mut errs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if let Err(e) = remove_dir_or_file(&p, home) {
            errs.push(format!("{}: {e}", p.display()));
        } else {
            removed += 1;
        }
    }
    if !errs.is_empty() {
        bail!("removed {removed} item(s), errors: {}", errs.join(" | "));
    }
    Ok(format!(
        "removed {removed} item(s) inside {}",
        dir.display()
    ))
}

fn move_to_trash(path: &Path, home: &Path) -> Result<String> {
    validate_target_path(path, home)?;
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok("already removed".to_string());
    }
    trash::delete(path).with_context(|| format!("failed to move {} to Trash", path.display()))?;
    Ok(format!("moved {} to Trash", path.display()))
}

fn trash_children(dir: &Path, home: &Path) -> Result<String> {
    validate_target_path(dir, home)?;
    if !dir.exists() {
        return Ok("directory does not exist".to_string());
    }
    let mut moved = 0usize;
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        trash::delete(&p).with_context(|| format!("failed to move {} to Trash", p.display()))?;
        moved += 1;
    }
    Ok(format!("moved {moved} item(s) to Trash"))
}

fn run_native(program: &str, args: &[String]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{program} exited {}: {}", out.status, stderr.trim());
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if stdout.is_empty() {
        format!("ran {} {}", program, args.join(" "))
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_protected_paths() {
        let home = Path::new("/Users/tester");
        assert!(validate_target_path(Path::new("/"), home).is_err());
        assert!(validate_target_path(Path::new("/System/Library"), home).is_err());
        assert!(validate_target_path(home, home).is_err());
        assert!(validate_target_path(Path::new("/Users/tester/Library/Caches/foo"), home).is_ok());
    }
}
