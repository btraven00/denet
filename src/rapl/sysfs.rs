//! Powercap sysfs plumbing for RAPL. Excluded from coverage (see codecov.yml):
//! reading `energy_uj` needs root, so CI can't exercise these paths. The pure
//! logic these methods call lives in the parent module and is covered there.

#[cfg(target_os = "linux")]
use super::{counter_delta, joules_for_packages, packages_of, parse_package_name};
use super::{RaplCapability, RaplEnergy};
#[cfg(target_os = "linux")]
use std::collections::HashMap;

#[cfg(target_os = "linux")]
const POWERCAP_DIR: &str = "/sys/class/powercap";

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Zone {
    energy_path: std::path::PathBuf,
    /// Package (socket) id, from the package zone's `name`.
    package: Option<u32>,
    max_uj: u64,
    last_uj: u64,
}

#[cfg(target_os = "linux")]
fn read_uj(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// A package zone is `intel-rapl:<N>` — top level, no second `:` component.
#[cfg(target_os = "linux")]
fn is_package_zone(name: &str) -> bool {
    match name.strip_prefix("intel-rapl:") {
        Some(rest) => !rest.is_empty() && !rest.contains(':'),
        None => false,
    }
}

/// The package zone a sub-zone belongs to: `intel-rapl:0:1` -> `intel-rapl:0`.
#[cfg(target_os = "linux")]
fn parent_zone(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("intel-rapl:")?;
    let (pkg, sub) = rest.split_once(':')?;
    (!pkg.is_empty() && !sub.is_empty()).then(|| &name[..name.len() - sub.len() - 1])
}

#[cfg(target_os = "linux")]
fn zone_name(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("name"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Read a zone's counter; `None` if `energy_uj` is unreadable (permissions).
#[cfg(target_os = "linux")]
fn open_zone(dir: &std::path::Path, package: Option<u32>) -> Option<Zone> {
    let energy_path = dir.join("energy_uj");
    let last_uj = read_uj(&energy_path)?;
    let max_uj = read_uj(&dir.join("max_energy_range_uj")).unwrap_or(0);
    Some(Zone {
        energy_path,
        package,
        max_uj,
        last_uj,
    })
}

/// `cpu -> physical_package_id` for every CPU sysfs lists.
#[cfg(target_os = "linux")]
fn cpu_packages() -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return map;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(cpu) = name
            .to_str()
            .and_then(|n| n.strip_prefix("cpu"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(pkg) = read_uj(&entry.path().join("topology/physical_package_id")) {
            map.insert(cpu, pkg as u32);
        }
    }
    map
}

/// Per-zone `(package, microjoules)` since the previous read.
#[cfg(target_os = "linux")]
fn read_deltas(zones: &mut [Zone]) -> Option<Vec<(Option<u32>, u64)>> {
    let mut out = Vec::with_capacity(zones.len());
    for z in zones {
        let cur = read_uj(&z.energy_path)?;
        out.push((z.package, counter_delta(z.last_uj, cur, z.max_uj)));
        z.last_uj = cur;
    }
    Some(out)
}

#[cfg(target_os = "linux")]
fn total_joules(deltas: &[(Option<u32>, u64)]) -> f64 {
    deltas.iter().map(|d| d.1).sum::<u64>() as f64 / 1_000_000.0
}

/// Stateful RAPL reader. Holds the previous counter per package and DRAM zone.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RaplSampler {
    zones: Vec<Zone>,
    dram: Vec<Zone>,
    cpu_package: HashMap<u32, u32>,
    ncpus: usize,
}

#[cfg(target_os = "linux")]
impl RaplSampler {
    /// Discover readable package zones and take the initial reading. Returns
    /// `None` if the interface is absent or no zone's `energy_uj` is readable
    /// (typically: not root).
    pub fn new() -> Option<Self> {
        let root = std::path::Path::new(POWERCAP_DIR);
        let (mut zones, mut dram) = (Vec::new(), Vec::new());
        for entry in std::fs::read_dir(root).ok()?.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let dir = entry.path();
            // Unreadable zones (permissions) are skipped.
            if is_package_zone(&name) {
                let pkg = parse_package_name(&zone_name(&dir));
                zones.extend(open_zone(&dir, pkg));
            } else if let Some(parent) = parent_zone(&name) {
                if zone_name(&dir) == "dram" {
                    let pkg = parse_package_name(&zone_name(&root.join(parent)));
                    dram.extend(open_zone(&dir, pkg));
                }
            }
        }
        if zones.is_empty() {
            return None;
        }
        let ncpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Some(Self {
            zones,
            dram,
            cpu_package: cpu_packages(),
            ncpus,
        })
    }

    /// Energy since the previous call. First call after `new()` returns a small
    /// nonzero delta (time between construction and first sample). `cpus` is
    /// the process's affinity set; the per-socket fields need it.
    pub fn sample_delta(&mut self, cpu_usage: f32, cpus: Option<&[u32]>) -> Option<RaplEnergy> {
        let pkg = read_deltas(&mut self.zones)?;
        let dram = if self.dram.is_empty() {
            None
        } else {
            read_deltas(&mut self.dram)
        };
        let sel = cpus.and_then(|c| packages_of(c, &self.cpu_package));
        let mut e = self.attribute(total_joules(&pkg), cpu_usage);
        e.affinity_package_joules = sel.as_deref().and_then(|p| joules_for_packages(&pkg, p));
        if let Some(d) = dram {
            e.dram_joules = Some(total_joules(&d));
            e.affinity_dram_joules = sel.as_deref().and_then(|p| joules_for_packages(&d, p));
        }
        Some(e)
    }

    /// Split an already-read package total by `cpu_usage`'s share of the machine.
    /// The tree sampler calls this again with the whole tree's CPU, so the counter
    /// is read once per tick but attributed to every monitored process.
    pub fn attribute(&self, package_joules: f64, cpu_usage: f32) -> RaplEnergy {
        super::attribute(package_joules, cpu_usage, self.ncpus)
    }

    /// Sampler over a single fake counter file, so tests can drive RAPL
    /// without root.
    #[cfg(test)]
    pub(crate) fn from_counter(energy_path: std::path::PathBuf, ncpus: usize) -> Self {
        Self::from_counters(vec![(energy_path, 0)], vec![], HashMap::new(), ncpus)
    }

    /// Sampler over fake `(counter file, package)` zones.
    #[cfg(test)]
    pub(crate) fn from_counters(
        packages: Vec<(std::path::PathBuf, u32)>,
        dram: Vec<(std::path::PathBuf, u32)>,
        cpu_package: HashMap<u32, u32>,
        ncpus: usize,
    ) -> Self {
        let open = |v: Vec<(std::path::PathBuf, u32)>| -> Vec<Zone> {
            v.into_iter()
                .map(|(energy_path, pkg)| Zone {
                    last_uj: read_uj(&energy_path).expect("readable fake counter"),
                    energy_path,
                    package: Some(pkg),
                    max_uj: u64::MAX,
                })
                .collect()
        };
        Self {
            zones: open(packages),
            dram: open(dram),
            cpu_package,
            ncpus,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn detect() -> RaplCapability {
    match RaplSampler::new() {
        Some(s) => RaplCapability {
            available: true,
            zones: s.zones.len(),
            packages: s.zones.iter().filter_map(|z| z.package).collect(),
            dram_zones: s.dram.len(),
            reason: None,
        },
        None => RaplCapability {
            available: false,
            zones: 0,
            packages: vec![],
            dram_zones: 0,
            reason: Some(
                "no readable intel-rapl package zone (interface absent or needs root)".to_string(),
            ),
        },
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct RaplSampler;

#[cfg(not(target_os = "linux"))]
impl RaplSampler {
    pub fn new() -> Option<Self> {
        None
    }
    pub fn sample_delta(&mut self, _cpu_usage: f32, _cpus: Option<&[u32]>) -> Option<RaplEnergy> {
        None
    }
    pub fn attribute(&self, package_joules: f64, _cpu_usage: f32) -> RaplEnergy {
        RaplEnergy {
            package_joules,
            ..Default::default()
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn detect() -> RaplCapability {
    RaplCapability {
        available: false,
        zones: 0,
        packages: vec![],
        dram_zones: 0,
        reason: Some("RAPL is Linux-only".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn zone_name_matching() {
        assert!(is_package_zone("intel-rapl:0"));
        assert!(is_package_zone("intel-rapl:1"));
        assert!(!is_package_zone("intel-rapl:0:0")); // sub-zone (core/dram)
        assert!(!is_package_zone("intel-rapl-mmio:0")); // mmio mirror
        assert!(!is_package_zone("intel-rapl:")); // malformed
        assert!(!is_package_zone("other"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parent_zone_names() {
        assert_eq!(parent_zone("intel-rapl:0:1"), Some("intel-rapl:0"));
        assert_eq!(parent_zone("intel-rapl:12:0"), Some("intel-rapl:12"));
        assert_eq!(parent_zone("intel-rapl:0"), None);
        assert_eq!(parent_zone("intel-rapl-mmio:0:0"), None);
    }

    /// Two sockets: a job pinned to package 0 reports package 0's energy, and
    /// that value does not move when only package 1 burns energy.
    #[cfg(target_os = "linux")]
    #[test]
    fn affinity_energy_ignores_other_socket() {
        let dir = tempfile::tempdir().unwrap();
        let f = |n: &str| {
            let p = dir.path().join(n);
            std::fs::write(&p, "0").unwrap();
            p
        };
        let (p0, p1, d0, d1) = (f("p0"), f("p1"), f("d0"), f("d1"));
        let cpu_package = (0..8).map(|c| (c, c / 4)).collect();
        let mut s = RaplSampler::from_counters(
            vec![(p0.clone(), 0), (p1.clone(), 1)],
            vec![(d0.clone(), 0), (d1.clone(), 1)],
            cpu_package,
            8,
        );
        let job: &[u32] = &[0, 1];

        std::fs::write(&p0, "3000000").unwrap();
        std::fs::write(&p1, "1000000").unwrap();
        std::fs::write(&d0, "500000").unwrap();
        let e = s.sample_delta(0.0, Some(job)).unwrap();
        assert_eq!(e.package_joules, 4.0);
        assert_eq!(e.affinity_package_joules, Some(3.0));
        assert_eq!(e.dram_joules, Some(0.5));
        assert_eq!(e.affinity_dram_joules, Some(0.5));

        // Only socket 1 is loaded now.
        std::fs::write(&p1, "9000000").unwrap();
        std::fs::write(&d1, "2000000").unwrap();
        let e = s.sample_delta(0.0, Some(job)).unwrap();
        assert_eq!(e.package_joules, 8.0);
        assert_eq!(e.affinity_package_joules, Some(0.0));
        assert_eq!(e.affinity_dram_joules, Some(0.0));

        // No affinity known: totals only.
        let e = s.sample_delta(0.0, None).unwrap();
        assert_eq!(e.affinity_package_joules, None);
        assert_eq!(e.dram_joules, Some(0.0));
    }

    #[test]
    fn detect_does_not_panic() {
        // On a box without root/RAPL this is unavailable with a reason.
        let cap = detect();
        if !cap.available {
            assert!(cap.reason.is_some());
        }
    }
}
