//! Host/NUMA/affinity environment snapshot for reproducibility.
//!
//! A one-shot `env` record captured at the start of monitoring. Fields are
//! best-effort: anything not readable (containers, non-x86, non-Linux)
//! degrades to `None` or empty.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EnvRecord {
    pub ts_ms: u64,
    pub host: String,
    pub kernel: String,
    pub lscpu: LsCpu,
    pub numa: Numa,
    /// CPU affinity inherited by the monitoring process, as a range list
    /// (e.g. "0-3,7-9"). Empty string if unknown.
    pub affinity_inherited: String,
    /// CPUs the per-CPU fields below refer to, as a range list: those the
    /// monitored process may run on (its affinity) that expose cpufreq.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpufreq_cpus: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_governor: Option<Vec<String>>,
    /// Current frequency per CPU in `cpufreq_cpus`. With some drivers (e.g.
    /// acpi-cpufreq) each read measures the frequency on demand, ~20 ms per CPU.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_freq_khz: Option<Vec<u64>>,
    /// Maximum frequency per CPU in `cpufreq_cpus` (static, cheap to read).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_max_freq_khz: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thp_enabled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smt_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct LsCpu {
    pub sockets: u32,
    pub cores_per_socket: u32,
    pub threads_per_core: u32,
    pub model: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Numa {
    pub nodes: u32,
    pub distances: Vec<Vec<u32>>,
    pub node_sizes_mb: Vec<u64>,
}

impl EnvRecord {
    /// Collect the environment snapshot. `pid` is used to look up cgroup
    /// membership; pass the monitored PID (not the monitor's own PID).
    pub fn collect(pid: u32) -> Self {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let cpus = cpufreq_cpus(pid);
        let sys = Path::new(SYS_CPU);
        Self {
            ts_ms,
            host: hostname(),
            kernel: kernel_release(),
            lscpu: lscpu(),
            numa: numa(),
            affinity_inherited: affinity_range_list(),
            cpufreq_cpus: (!cpus.is_empty()).then(|| format_range_list(&cpus)),
            cpu_governor: read_cpu_attr(sys, &cpus, "scaling_governor", |s| {
                Some(s.trim().to_string())
            }),
            cpu_freq_khz: read_cpu_attr(sys, &cpus, "scaling_cur_freq", |s| s.trim().parse().ok()),
            cpu_max_freq_khz: read_cpu_attr(sys, &cpus, "cpuinfo_max_freq", |s| {
                s.trim().parse().ok()
            }),
            thp_enabled: fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
                .ok()
                .map(|s| s.trim().to_string()),
            smt_active: fs::read_to_string("/sys/devices/system/cpu/smt/active")
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok().map(|n| n != 0)),
            cgroup: fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .ok()
                .map(|s| s.trim().to_string()),
        }
    }
}

// ---------- low-level collectors ----------

fn hostname() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/sys/kernel/hostname") {
            return s.trim().to_string();
        }
    }
    String::new()
}

fn kernel_release() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/sys/kernel/osrelease") {
            return s.trim().to_string();
        }
    }
    String::new()
}

fn lscpu() -> LsCpu {
    let model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| parse_cpu_model(&s))
        .unwrap_or_default();

    let (sockets, cores_per_socket, threads_per_core) = cpu_topology().unwrap_or((0, 0, 0));

    LsCpu {
        sockets,
        cores_per_socket,
        threads_per_core,
        model,
    }
}

fn numa() -> Numa {
    let mut node_ids: Vec<u32> = match fs::read_dir("/sys/devices/system/node") {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name();
                let s = n.to_str()?;
                s.strip_prefix("node")?.parse::<u32>().ok()
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    node_ids.sort_unstable();

    let nodes = node_ids.len() as u32;
    let distances: Vec<Vec<u32>> = node_ids
        .iter()
        .map(|id| {
            fs::read_to_string(format!("/sys/devices/system/node/node{id}/distance"))
                .ok()
                .map(|s| parse_distance_row(&s))
                .unwrap_or_default()
        })
        .collect();
    let node_sizes_mb: Vec<u64> = node_ids
        .iter()
        .map(|id| {
            fs::read_to_string(format!("/sys/devices/system/node/node{id}/meminfo"))
                .ok()
                .and_then(|s| parse_node_memtotal_mb(&s))
                .unwrap_or(0)
        })
        .collect();

    Numa {
        nodes,
        distances,
        node_sizes_mb,
    }
}

fn cpu_topology() -> Option<(u32, u32, u32)> {
    use std::collections::BTreeSet;
    let cpus = fs::read_dir("/sys/devices/system/cpu").ok()?;
    let mut sockets: BTreeSet<u32> = BTreeSet::new();
    let mut cores_per_socket: std::collections::HashMap<u32, BTreeSet<u32>> = Default::default();
    let mut siblings_count: Option<u32> = None;
    let mut total_cpus: u32 = 0;

    for entry in cpus.flatten() {
        let name = entry.file_name();
        let name = match name.to_str() {
            Some(s) => s.to_string(),
            None => continue,
        };
        if !name.starts_with("cpu") || !name[3..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let topo = entry.path().join("topology");
        let pkg = fs::read_to_string(topo.join("physical_package_id"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let core = fs::read_to_string(topo.join("core_id"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let sibs = fs::read_to_string(topo.join("thread_siblings_list")).ok();

        if let (Some(p), Some(c)) = (pkg, core) {
            sockets.insert(p);
            cores_per_socket.entry(p).or_default().insert(c);
            total_cpus += 1;
            if siblings_count.is_none() {
                if let Some(list) = sibs {
                    siblings_count = Some(count_range_list(list.trim()) as u32);
                }
            }
        }
    }

    if total_cpus == 0 {
        return None;
    }
    let n_sockets = sockets.len() as u32;
    let cores = cores_per_socket
        .values()
        .map(|s| s.len() as u32)
        .max()
        .unwrap_or(0);
    let threads = siblings_count.unwrap_or(1).max(1);
    Some((n_sockets, cores, threads))
}

const SYS_CPU: &str = "/sys/devices/system/cpu";

/// Read one cpufreq attribute for each CPU in `cpus`. All-or-nothing, so the
/// result stays aligned with `cpus`: None if any CPU's value is missing.
fn read_cpu_attr<T, F>(root: &Path, cpus: &[u32], attr: &str, mut parse: F) -> Option<Vec<T>>
where
    F: FnMut(&str) -> Option<T>,
{
    if cpus.is_empty() {
        return None;
    }
    cpus.iter()
        .map(|cpu| {
            fs::read_to_string(root.join(format!("cpu{cpu}/cpufreq/{attr}")))
                .ok()
                .and_then(|s| parse(&s))
        })
        .collect()
}

/// CPUs to report cpufreq for: the monitored process's affinity (its
/// allocation, on a cluster) intersected with the CPUs that expose cpufreq.
/// Falls back to all cpufreq CPUs if the affinity cannot be read.
fn cpufreq_cpus(pid: u32) -> Vec<u32> {
    let available = cpufreq_available(Path::new(SYS_CPU));
    match affinity_cpus(pid as i32) {
        Some(affinity) => select_cpus(&affinity, &available),
        None => available,
    }
}

/// CPUs with a cpufreq directory, found by listing rather than counting up
/// from 0, so an offline CPU in the middle does not truncate the list.
fn cpufreq_available(root: &Path) -> Vec<u32> {
    let mut cpus: Vec<u32> = fs::read_dir(root)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    let n: u32 = name.strip_prefix("cpu")?.parse().ok()?;
                    e.path().join("cpufreq").is_dir().then_some(n)
                })
                .collect()
        })
        .unwrap_or_default();
    cpus.sort_unstable();
    cpus
}

/// Sorted intersection of an affinity set with the available CPUs.
fn select_cpus(affinity: &[u32], available: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = available
        .iter()
        .copied()
        .filter(|c| affinity.contains(c))
        .collect();
    out.sort_unstable();
    out
}

#[cfg(target_os = "linux")]
pub(crate) fn affinity_cpus(pid: i32) -> Option<Vec<u32>> {
    let mut set = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    let rc =
        unsafe { libc::sched_getaffinity(pid, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc != 0 {
        return None;
    }
    let max = libc::CPU_SETSIZE as usize;
    Some(
        (0..max)
            .filter(|&i| unsafe { libc::CPU_ISSET(i, &set) })
            .map(|i| i as u32)
            .collect(),
    )
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn affinity_cpus(_pid: i32) -> Option<Vec<u32>> {
    None
}

#[cfg(target_os = "linux")]
fn affinity_range_list() -> String {
    affinity_cpus(0)
        .map(|cpus| format_range_list(&cpus))
        .unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn affinity_range_list() -> String {
    String::new()
}

// ---------- pure parsers (unit-testable) ----------

/// Parse the first `model name` line out of /proc/cpuinfo content.
pub fn parse_cpu_model(cpuinfo: &str) -> Option<String> {
    for line in cpuinfo.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            let v = rest.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Parse a `/sys/.../node{i}/distance` row: whitespace-separated u32s.
pub fn parse_distance_row(s: &str) -> Vec<u32> {
    s.split_whitespace()
        .filter_map(|t| t.parse::<u32>().ok())
        .collect()
}

/// Parse `MemTotal:` (in kB) out of a `/sys/.../node{i}/meminfo` and return MB.
pub fn parse_node_memtotal_mb(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        // Format: "Node 0 MemTotal:       65814528 kB"
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("memtotal:") {
            let rest = &line[idx + "memtotal:".len()..];
            let mut it = rest.split_whitespace();
            if let Some(kb) = it.next().and_then(|t| t.parse::<u64>().ok()) {
                return Some(kb / 1024);
            }
        }
    }
    None
}

/// Format a sorted-or-unsorted list of CPU ids as a range list:
/// `[0,1,2,3,7,8,9] -> "0-3,7-9"`. Empty input returns "".
pub fn format_range_list(cpus: &[u32]) -> String {
    if cpus.is_empty() {
        return String::new();
    }
    let mut v = cpus.to_vec();
    v.sort_unstable();
    v.dedup();

    let mut out = String::new();
    let mut start = v[0];
    let mut prev = v[0];
    for &n in &v[1..] {
        if n == prev + 1 {
            prev = n;
            continue;
        }
        push_range(&mut out, start, prev);
        start = n;
        prev = n;
    }
    push_range(&mut out, start, prev);
    out
}

fn push_range(out: &mut String, start: u32, end: u32) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        out.push_str(&start.to_string());
    } else {
        out.push_str(&format!("{start}-{end}"));
    }
}

/// Count the CPUs in a range-list string like "0,2-4,7" -> 5.
pub fn count_range_list(s: &str) -> usize {
    let mut total = 0;
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let (a, b) = (a.parse::<u32>().ok(), b.parse::<u32>().ok());
            if let (Some(a), Some(b)) = (a, b) {
                if b >= a {
                    total += (b - a + 1) as usize;
                }
            }
        } else if part.parse::<u32>().is_ok() {
            total += 1;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affinity_range_compression_basic() {
        assert_eq!(format_range_list(&[0, 1, 2, 3]), "0-3");
        assert_eq!(format_range_list(&[0, 1, 2, 3, 7, 8, 9]), "0-3,7-9");
        assert_eq!(format_range_list(&[5]), "5");
        assert_eq!(format_range_list(&[]), "");
    }

    #[test]
    fn affinity_range_compression_unsorted_and_duplicates() {
        assert_eq!(format_range_list(&[3, 0, 2, 1, 1]), "0-3");
        assert_eq!(format_range_list(&[7, 9, 8]), "7-9");
    }

    #[test]
    fn affinity_range_compression_singletons_mixed() {
        assert_eq!(format_range_list(&[0, 2, 4]), "0,2,4");
        assert_eq!(format_range_list(&[0, 1, 4, 5]), "0-1,4-5");
    }

    #[test]
    fn count_range_list_roundtrip() {
        assert_eq!(count_range_list("0-3,7-9"), 7);
        assert_eq!(count_range_list("0,2,4"), 3);
        assert_eq!(count_range_list("5"), 1);
        assert_eq!(count_range_list(""), 0);
    }

    #[test]
    fn count_range_list_handles_malformed_parts() {
        assert_eq!(count_range_list("0, ,2"), 2);
        assert_eq!(count_range_list("5-3"), 0); // inverted range
        assert_eq!(count_range_list("a-b,2"), 1);
    }

    #[test]
    fn numa_distance_parser_square_row() {
        assert_eq!(parse_distance_row("10 12 12 12"), vec![10, 12, 12, 12]);
        assert_eq!(parse_distance_row("10\n12\n12"), vec![10, 12, 12]);
        assert_eq!(parse_distance_row(""), Vec::<u32>::new());
    }

    #[test]
    fn meminfo_parses_memtotal_in_mb() {
        let s = "Node 0 MemTotal:       65814528 kB\nNode 0 Other: 0 kB\n";
        assert_eq!(parse_node_memtotal_mb(s), Some(64272));
    }

    #[test]
    fn meminfo_missing_returns_none() {
        assert_eq!(parse_node_memtotal_mb("Node 0 Free: 1 kB"), None);
    }

    #[test]
    fn cpu_model_parsed_from_proc_cpuinfo() {
        let s = "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 7742 64-Core Processor\ncache size\t: 512 KB\n";
        assert_eq!(
            parse_cpu_model(s),
            Some("AMD EPYC 7742 64-Core Processor".to_string())
        );
    }

    #[test]
    fn cpu_model_missing_returns_none() {
        assert_eq!(parse_cpu_model("processor: 0\n"), None);
    }

    #[test]
    fn env_record_serializes_with_optional_fields() {
        let env = EnvRecord {
            ts_ms: 1_700_000_000_000,
            host: "omnibenchmark".into(),
            kernel: "6.18.7-test".into(),
            lscpu: LsCpu {
                sockets: 1,
                cores_per_socket: 64,
                threads_per_core: 2,
                model: "AMD EPYC 7742".into(),
            },
            numa: Numa {
                nodes: 4,
                distances: vec![
                    vec![10, 12, 12, 12],
                    vec![12, 10, 12, 12],
                    vec![12, 12, 10, 12],
                    vec![12, 12, 12, 10],
                ],
                node_sizes_mb: vec![64272, 64500, 64500, 64481],
            },
            affinity_inherited: "0-127".into(),
            cpufreq_cpus: Some("0".into()),
            cpu_governor: Some(vec!["performance".into()]),
            cpu_freq_khz: Some(vec![2_400_000]),
            cpu_max_freq_khz: Some(vec![3_200_000]),
            thp_enabled: Some("always [madvise] never".into()),
            smt_active: Some(true),
            cgroup: Some("0::/user.slice".into()),
        };
        let s = serde_json::to_string(&env).unwrap();
        assert!(s.contains("\"host\":\"omnibenchmark\""));
        assert!(s.contains("\"affinity_inherited\":\"0-127\""));
        assert!(s.contains("\"smt_active\":true"));

        // Optional Nones get elided.
        let mut env2 = env.clone();
        env2.cpu_governor = None;
        env2.cpu_freq_khz = None;
        env2.thp_enabled = None;
        env2.smt_active = None;
        env2.cgroup = None;
        let s2 = serde_json::to_string(&env2).unwrap();
        assert!(!s2.contains("cpu_governor"));
        assert!(!s2.contains("thp_enabled"));

        // Roundtrip preserves NUMA matrix.
        let back: EnvRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.numa.distances[1][0], 12);
        assert_eq!(back.lscpu.cores_per_socket, 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn collect_env_smoke_linux() {
        let env = EnvRecord::collect(std::process::id());
        assert!(!env.host.is_empty(), "host should be non-empty");
        assert!(!env.kernel.is_empty(), "kernel should be non-empty");
        assert!(
            !env.lscpu.model.is_empty(),
            "CPU model should be readable from /proc/cpuinfo"
        );
        assert!(env.ts_ms > 0);
        assert!(
            !env.affinity_inherited.is_empty(),
            "sched_getaffinity should populate affinity_inherited"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn affinity_range_list_returns_nonempty_on_linux() {
        let s = affinity_range_list();
        assert!(!s.is_empty());
        // Whatever subset is returned, count must match a positive number.
        assert!(count_range_list(&s) > 0);
    }

    #[test]
    fn select_cpus_keeps_only_allowed_cpus_across_gaps() {
        // cpu5 offline (absent from `available`), job allowed 2-7
        let available = [0, 1, 2, 3, 4, 6, 7, 8];
        let affinity = [2, 3, 4, 5, 6, 7];
        assert_eq!(select_cpus(&affinity, &available), vec![2, 3, 4, 6, 7]);
    }

    #[test]
    fn cpufreq_reads_listed_cpus_all_or_nothing() {
        // cpu0, cpu1, cpu3 have cpufreq; cpu2 is offline (no cpufreq dir)
        let root = tempfile::tempdir().unwrap();
        for (cpu, gov) in [(0, "performance"), (1, "powersave"), (3, "performance")] {
            let dir = root.path().join(format!("cpu{cpu}/cpufreq"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("scaling_governor"), format!("{gov}\n")).unwrap();
        }
        fs::create_dir_all(root.path().join("cpu2")).unwrap();
        fs::create_dir_all(root.path().join("cpufreq")).unwrap(); // not a cpu

        let cpus = cpufreq_available(root.path());
        assert_eq!(cpus, [0, 1, 3]);
        let gov = |cpus: &[u32]| {
            read_cpu_attr(root.path(), cpus, "scaling_governor", |s| {
                Some(s.trim().to_string())
            })
        };
        assert_eq!(
            gov(&cpus).unwrap(),
            ["performance", "powersave", "performance"]
        );
        assert_eq!(gov(&[0, 2]), None); // one missing value drops the field
        assert_eq!(gov(&[]), None);
    }

    #[test]
    fn cpufreq_cpus_falls_back_when_affinity_unreadable() {
        // no such pid: sched_getaffinity fails, so every cpufreq CPU is reported
        assert_eq!(
            cpufreq_cpus(i32::MAX as u32),
            cpufreq_available(Path::new(SYS_CPU))
        );
    }

    #[test]
    fn cpu_topology_returns_some_on_linux_or_none_off() {
        // Non-fatal smoke test: the function shouldn't panic regardless.
        let _ = cpu_topology();
    }
}
