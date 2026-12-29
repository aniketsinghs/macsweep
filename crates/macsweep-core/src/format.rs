const KB: f64 = 1_000.0;
const MB: f64 = 1_000_000.0;
const GB: f64 = 1_000_000_000.0;
const TB: f64 = 1_000_000_000_000.0;

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

/// Format bytes using decimal SI units (matches Finder and `diskutil`).
pub fn fmt_si(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format bytes using binary IEC units (matches `df -h`).
pub fn fmt_iec(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a signed byte delta in decimal SI units.
pub fn fmt_si_delta(bytes: i64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    let sign = if bytes > 0 { "+" } else { "-" };
    format!("{sign}{}", fmt_si(bytes.unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_si_and_iec() {
        assert_eq!(fmt_si(0), "0 B");
        assert_eq!(fmt_si(1_500_000_000), "1.5 GB");
        assert_eq!(fmt_iec(1_073_741_824), "1.0 GiB");
        assert_eq!(fmt_si_delta(-2_000_000_000), "-2.0 GB");
    }
}
