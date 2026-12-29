use std::process::Command;

#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub pid: u32,
    pub command: String,
    pub args: String,
}

/// Snapshot currently running processes via `ps`.
pub fn list_running_processes() -> Vec<RunningProcess> {
    let Ok(out) = Command::new("ps")
        .args(["-axo", "pid=,comm=,args="])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.splitn(3, char::is_whitespace);
            let pid = parts.next()?.trim().parse::<u32>().ok()?;
            let rest = parts.next().unwrap_or("").trim().to_string();
            let args = parts.next().unwrap_or("").trim().to_string();
            Some(RunningProcess {
                pid,
                command: rest,
                args,
            })
        })
        .collect()
}

/// Return matching process labels if any running process matches `needle` (case-insensitive).
pub fn find_matching<'a>(procs: &'a [RunningProcess], needles: &[&str]) -> Vec<&'a RunningProcess> {
    procs
        .iter()
        .filter(|p| {
            let hay_cmd = p.command.to_ascii_lowercase();
            let hay_args = p.args.to_ascii_lowercase();
            needles.iter().any(|n| {
                let nl = n.to_ascii_lowercase();
                hay_cmd.contains(&nl) || hay_args.contains(&nl)
            })
        })
        .collect()
}
