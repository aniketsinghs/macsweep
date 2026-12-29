use crate::model::{ActionResult, ScanSnapshot};
use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub fn state_dir() -> Result<PathBuf> {
    let base = dirs::home_dir().context("could not determine home directory")?;
    let dir = base.join(".local/state/macsweep");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn save_snapshot(snapshot: &ScanSnapshot) -> Result<PathBuf> {
    let dir = state_dir()?;
    let path = dir.join("last_snapshot.json");
    let json = serde_json::to_string_pretty(snapshot)?;
    fs::write(&path, &json)?;

    // Append to rolling snapshots log for trend history.
    let log_path = dir.join("snapshots.jsonl");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    writeln!(file, "{}", serde_json::to_string(snapshot)?)?;
    Ok(path)
}

pub fn load_last_snapshot() -> Result<Option<ScanSnapshot>> {
    let path = state_dir()?.join("last_snapshot.json");
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read_to_string(path)?;
    let snap = serde_json::from_str(&data)?;
    Ok(Some(snap))
}

pub fn load_snapshots(limit: usize) -> Result<Vec<ScanSnapshot>> {
    let path = state_dir()?.join("snapshots.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = fs::read_to_string(path)?;
    let mut all: Vec<ScanSnapshot> = data
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if all.len() > limit {
        all = all.split_off(all.len() - limit);
    }
    Ok(all)
}

pub fn append_action_results(results: &[ActionResult]) -> Result<()> {
    if results.is_empty() {
        return Ok(());
    }
    let path = state_dir()?.join("history.jsonl");
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    for r in results {
        writeln!(file, "{}", serde_json::to_string(r)?)?;
    }
    Ok(())
}

pub fn load_action_results(limit: usize) -> Result<Vec<ActionResult>> {
    let path = state_dir()?.join("history.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = fs::read_to_string(path)?;
    let mut all: Vec<ActionResult> = data
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if all.len() > limit {
        all = all.split_off(all.len() - limit);
    }
    Ok(all)
}
