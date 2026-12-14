//! Pressure Stall Information (PSI): memory and CPU pressure.
//!
//! Reads `/proc/pressure/memory` and `/proc/pressure/cpu` (system-wide) and `/proc/<pid>/pressure/memory`
//! (per-process; cgroup v2 + kernel >= 5.2). PSI exposes how much wall-clock time
//! tasks spent waiting on memory — a direct "is the workload memory-pressured?"
//! signal that doesn't need any capability beyond reading the file.
//!
//! File format (two lines):
//! ```text
//! some avg10=0.00 avg60=0.00 avg300=0.00 total=0
//! full avg10=0.00 avg60=0.00 avg300=0.00 total=0
//! ```
//! `some` = at least one task stalled. `full` = every runnable task stalled.
//! Kernels before 5.13 have no `full` line in the CPU file; it then reads 0,
//! which is also what newer kernels report for system-wide CPU `full`.

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
const SYSTEM_PSI_PATH: &str = "/proc/pressure/memory";
#[cfg(target_os = "linux")]
const SYSTEM_PSI_CPU_PATH: &str = "/proc/pressure/cpu";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiMem {
    /// Fraction of the last 10s window in which at least one task stalled on memory.
    pub some_avg10: f32,
    /// Fraction of the last 10s window in which every runnable task was stalled.
    pub full_avg10: f32,
    /// Cumulative `some` stall time in microseconds (`total=`). Unsmoothed:
    /// last minus first sample is the stall time of the run.
    #[serde(default)]
    pub some_total_us: u64,
    /// Cumulative `full` stall time in microseconds.
    #[serde(default)]
    pub full_total_us: u64,
}

#[cfg(target_os = "linux")]
fn parse(content: &str) -> Option<PsiMem> {
    let mut some = (None, 0);
    let mut full = (None, 0);
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let kind = it.next()?;
        let target = match kind {
            "some" => &mut some,
            "full" => &mut full,
            _ => continue,
        };
        for tok in it {
            if let Some(v) = tok.strip_prefix("avg10=") {
                target.0 = v.parse::<f32>().ok();
            } else if let Some(v) = tok.strip_prefix("total=") {
                target.1 = v.parse::<u64>().unwrap_or(0);
            }
        }
    }
    Some(PsiMem {
        some_avg10: some.0?,
        full_avg10: full.0.unwrap_or(0.0), // no `full` line: CPU on kernels < 5.13
        some_total_us: some.1,
        full_total_us: full.1,
    })
}

#[cfg(target_os = "linux")]
pub fn read_system() -> Option<PsiMem> {
    let content = std::fs::read_to_string(SYSTEM_PSI_PATH).ok()?;
    parse(&content)
}

/// System-wide CPU pressure.
#[cfg(target_os = "linux")]
pub fn read_system_cpu() -> Option<PsiMem> {
    let content = std::fs::read_to_string(SYSTEM_PSI_CPU_PATH).ok()?;
    parse(&content)
}

#[cfg(target_os = "linux")]
pub fn read_process(pid: usize) -> Option<PsiMem> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/pressure/memory")).ok()?;
    parse(&content)
}

#[cfg(not(target_os = "linux"))]
pub fn read_system() -> Option<PsiMem> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn read_system_cpu() -> Option<PsiMem> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn read_process(_pid: usize) -> Option<PsiMem> {
    None
}

/// Capability detection result for the manifest in the JSONL header.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PsiCapability {
    pub system: bool,
    /// Whether `/proc/pressure/cpu` exists (per-sample `psi_cpu`).
    #[serde(default)]
    pub cpu: bool,
    pub per_process: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn detect(pid: usize) -> PsiCapability {
    #[cfg(target_os = "linux")]
    {
        let system = std::path::Path::new(SYSTEM_PSI_PATH).exists();
        let per_process = std::path::Path::new(&format!("/proc/{pid}/pressure/memory")).exists();
        let reason = if !system {
            Some("kernel does not expose /proc/pressure/memory (PSI disabled?)".to_string())
        } else if !per_process {
            Some("per-process PSI unavailable (kernel < 5.2 or not in cgroup v2)".to_string())
        } else {
            None
        };
        PsiCapability {
            system,
            cpu: std::path::Path::new(SYSTEM_PSI_CPU_PATH).exists(),
            per_process,
            reason,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        PsiCapability {
            system: false,
            cpu: false,
            per_process: false,
            reason: Some("PSI is Linux-only".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_format() {
        let s = "some avg10=1.23 avg60=4.56 avg300=7.89 total=42\n\
                 full avg10=0.10 avg60=0.20 avg300=0.30 total=7\n";
        #[cfg(target_os = "linux")]
        {
            let p = parse(s).unwrap();
            assert!((p.some_avg10 - 1.23).abs() < 1e-4);
            assert!((p.full_avg10 - 0.10).abs() < 1e-4);
            assert_eq!((p.some_total_us, p.full_total_us), (42, 7));
        }
        let _ = s;
    }

    #[test]
    fn rejects_garbage() {
        #[cfg(target_os = "linux")]
        {
            assert!(parse("not a psi file").is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_missing_full_line_reads_zero() {
        // CPU pressure on kernels < 5.13 has only a `some` line.
        let s = "some avg10=1.0 avg60=0.0 avg300=0.0 total=99\n";
        let p = parse(s).unwrap();
        assert_eq!(p.full_avg10, 0.0);
        assert_eq!(p.some_total_us, 99);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_missing_some_line_returns_none() {
        let s = "full avg10=1.0 avg60=0.0 avg300=0.0 total=0\n";
        assert!(parse(s).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_missing_avg10_token_returns_none() {
        // Lines without `avg10=` token leave the target unset.
        let s = "some avg60=1.0 avg300=0.0 total=0\n\
                 full avg60=0.5 avg300=0.0 total=0\n";
        assert!(parse(s).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_skips_unknown_kind() {
        // The `weird` line should be skipped, then `some`/`full` parse normally.
        let s = "weird avg10=9.0\n\
                 some avg10=0.5 avg60=0.0 avg300=0.0 total=0\n\
                 full avg10=0.1 avg60=0.0 avg300=0.0 total=0\n";
        let p = parse(s).unwrap();
        assert!((p.some_avg10 - 0.5).abs() < 1e-4);
        assert!((p.full_avg10 - 0.1).abs() < 1e-4);
    }

    #[test]
    fn detect_does_not_panic() {
        let cap = detect(std::process::id() as usize);
        // On non-linux both flags are false; on linux at least one of the
        // booleans corresponds to reality. Either way, calling is safe.
        if !cap.system {
            assert!(cap.reason.is_some());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_process_for_nonexistent_pid_returns_none() {
        // PID 0 has no /proc entry — read should fail gracefully.
        assert!(read_process(0).is_none());
    }
}
