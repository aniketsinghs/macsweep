use crate::model::{ApfsSummary, ApfsVolumeInfo};
use anyhow::{Context, Result};
use plist::Value;
use std::process::Command;

/// Query macOS APFS layout (`diskutil apfs list -plist`), inode stats (`df`),
/// and local Time Machine snapshots (`tmutil listlocalsnapshots /`).
pub fn read_apfs_summary() -> Result<ApfsSummary> {
    let output = Command::new("diskutil")
        .args(["apfs", "list", "-plist"])
        .output()
        .context("failed to run diskutil apfs list -plist")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("diskutil exited with {}: {}", output.status, stderr.trim());
    }

    let root = Value::from_reader_xml(output.stdout.as_slice())
        .context("failed to parse diskutil plist XML")?;

    let mut summary = parse_apfs_plist(&root)?;
    let (df_used, df_avail, iused, ifree) = read_df_data_volume();
    if summary.data_volume_used_bytes == 0 {
        summary.data_volume_used_bytes = df_used;
    }
    summary.data_volume_avail_bytes = if df_avail > 0 {
        df_avail
    } else {
        summary.free_bytes
    };
    summary.data_inodes_used = iused;
    summary.data_inodes_free = ifree;
    summary.local_snapshots = read_local_snapshots();

    Ok(summary)
}

fn parse_apfs_plist(root: &Value) -> Result<ApfsSummary> {
    let dict = root
        .as_dictionary()
        .context("diskutil plist root is not a dictionary")?;
    let containers = dict
        .get("Containers")
        .and_then(Value::as_array)
        .context("diskutil plist missing Containers array")?;

    let mut main_container: Option<(String, u64, u64, u64, Vec<ApfsVolumeInfo>)> = None;
    let mut runtime_volumes = Vec::new();

    for c in containers {
        let Some(cd) = c.as_dictionary() else {
            continue;
        };
        let cref = get_str(cd, "ContainerReference").unwrap_or_default();
        let size = get_u64(cd, "CapacityCeiling").unwrap_or(0);
        let free = get_u64(cd, "CapacityFree").unwrap_or(0);
        let in_use = size.saturating_sub(free);

        let mut vols = Vec::new();
        let mut contains_data = false;

        if let Some(arr) = cd.get("Volumes").and_then(Value::as_array) {
            for v in arr {
                let Some(vd) = v.as_dictionary() else {
                    continue;
                };
                let roles = vd
                    .get("Roles")
                    .and_then(Value::as_array)
                    .map(|r| {
                        r.iter()
                            .filter_map(Value::as_string)
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let mount = get_str(vd, "MountPoint");
                if mount.as_deref() == Some("/System/Volumes/Data")
                    || roles.iter().any(|r| r == "Data")
                {
                    contains_data = true;
                }
                vols.push(ApfsVolumeInfo {
                    device: get_str(vd, "DeviceIdentifier").unwrap_or_default(),
                    name: get_str(vd, "Name").unwrap_or_default(),
                    roles,
                    mount_point: mount,
                    capacity_consumed_bytes: get_u64(vd, "CapacityInUse").unwrap_or(0),
                    file_vault: vd
                        .get("FileVault")
                        .and_then(Value::as_boolean)
                        .unwrap_or(false),
                    sealed: vd
                        .get("Sealed")
                        .and_then(Value::as_string)
                        .map(|s| s.eq_ignore_ascii_case("Yes"))
                        .unwrap_or(false),
                });
            }
        }

        if contains_data {
            main_container = Some((cref, size, in_use, free, vols));
        } else {
            for v in vols {
                if v.mount_point.is_some()
                    || v.name.to_ascii_lowercase().contains("simulator")
                    || v.name.to_ascii_lowercase().contains("runtime")
                {
                    runtime_volumes.push(v);
                }
            }
        }
    }

    let (container_ref, size_bytes, in_use_bytes, free_bytes, volumes) =
        main_container.context("could not find APFS container hosting /System/Volumes/Data")?;

    let data_volume_used_bytes = volumes
        .iter()
        .find(|v| {
            v.mount_point.as_deref() == Some("/System/Volumes/Data")
                || v.roles.iter().any(|r| r == "Data")
        })
        .map(|v| v.capacity_consumed_bytes)
        .unwrap_or(0);

    Ok(ApfsSummary {
        container_ref,
        size_bytes,
        in_use_bytes,
        free_bytes,
        volumes,
        mounted_runtime_volumes: runtime_volumes,
        data_volume_used_bytes,
        data_volume_avail_bytes: free_bytes,
        data_inodes_used: None,
        data_inodes_free: None,
        local_snapshots: Vec::new(),
    })
}

fn read_df_data_volume() -> (u64, u64, Option<u64>, Option<u64>) {
    let Ok(out) = Command::new("df")
        .args(["-k", "/System/Volumes/Data"])
        .output()
    else {
        return (0, 0, None, None);
    };
    if !out.status.success() {
        return (0, 0, None, None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(line) = text.lines().nth(1) else {
        return (0, 0, None, None);
    };
    let cols: Vec<&str> = line.split_whitespace().collect();
    // Filesystem 1024-blocks Used Available Capacity iused ifree %iused Mounted
    if cols.len() < 8 {
        return (0, 0, None, None);
    }
    let used = cols[2].parse::<u64>().unwrap_or(0) * 1024;
    let avail = cols[3].parse::<u64>().unwrap_or(0) * 1024;
    let iused = cols[5].parse::<u64>().ok();
    let ifree = cols[6].parse::<u64>().ok();
    (used, avail, iused, ifree)
}

pub fn read_local_snapshots() -> Vec<String> {
    let Ok(out) = Command::new("tmutil")
        .args(["listlocalsnapshots", "/"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Snapshots for disk"))
        .map(str::to_string)
        .collect()
}

fn get_str(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key).and_then(Value::as_string).map(str::to_string)
}

fn get_u64(dict: &plist::Dictionary, key: &str) -> Option<u64> {
    dict.get(key).and_then(Value::as_unsigned_integer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample_apfs_plist() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Containers</key><array>
  <dict>
    <key>ContainerReference</key><string>disk3</string>
    <key>CapacityCeiling</key><integer>500000000000</integer>
    <key>CapacityFree</key><integer>300000000000</integer>
    <key>Volumes</key><array>
      <dict>
        <key>DeviceIdentifier</key><string>disk3s5</string>
        <key>Name</key><string>Data</string>
        <key>CapacityInUse</key><integer>170000000000</integer>
        <key>Roles</key><array><string>Data</string></array>
        <key>FileVault</key><true/>
        <key>Sealed</key><string>No</string>
      </dict>
    </array>
  </dict>
  <dict>
    <key>ContainerReference</key><string>disk5</string>
    <key>CapacityCeiling</key><integer>20000000000</integer>
    <key>CapacityFree</key><integer>500000000</integer>
    <key>Volumes</key><array>
      <dict>
        <key>DeviceIdentifier</key><string>disk5s1</string>
        <key>Name</key><string>iOS 27.3 Simulator</string>
        <key>MountPoint</key><string>/private/var/run/com.apple.security.cryptexd/mnt/sim</string>
        <key>CapacityInUse</key><integer>19500000000</integer>
        <key>Roles</key><array/>
        <key>FileVault</key><false/>
        <key>Sealed</key><string>Yes</string>
      </dict>
    </array>
  </dict>
</array></dict></plist>"#;
        let value = Value::from_reader_xml(xml.as_bytes()).unwrap();
        let parsed = parse_apfs_plist(&value).unwrap();
        assert_eq!(parsed.container_ref, "disk3");
        assert_eq!(parsed.in_use_bytes, 200_000_000_000);
        assert_eq!(parsed.data_volume_used_bytes, 170_000_000_000);
        assert_eq!(parsed.mounted_runtime_volumes.len(), 1);
    }
}
