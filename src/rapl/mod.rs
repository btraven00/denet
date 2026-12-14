//! CPU energy via Intel/AMD RAPL exposed through the powercap sysfs interface.
//!
//! `/sys/class/powercap/intel-rapl:<N>/energy_uj` is a **cumulative** microjoule
//! counter per CPU package (socket). It wraps at `max_energy_range_uj`. We read
//! every top-level package zone, diff against the previous sample (wrap-safe),
//! and sum to get the package energy spent this interval — the *total*.
//!
//! We then attribute a *slice* of that total to the monitored process by its
//! share of machine CPU capacity: `(cpu_usage% / 100) / ncpus`. This is a
//! first-order linear model — it ignores per-core DVFS, uncore/DRAM domains,
//! and that an idle package still burns static power.
//!
//! ponytail: linear cpu-share attribution. Upgrade path if it proves too coarse:
//! weight by per-core `intel-rapl:N:0` (pp0/core) energy, or by cpu-time against
//! `/proc/stat` busy time instead of capacity. Left as a knob, not built yet.
//!
//! Reading `energy_uj` is root-only on most kernels (CVE-2020-8694 mitigation),
//! so absence is the common case and degrades to `None`, never an error.
//!
//! Per socket: each package zone's `name` is `package-N`, and each CPU's
//! `topology/physical_package_id` names its package. `affinity_package_joules`
//! sums only the packages that hold CPUs of the monitored process's affinity
//! set, so on a reserved socket it excludes the other sockets' tenants. DRAM
//! sub-zones (`intel-rapl:N:M` named `dram`), where present, are reported
//! separately: the package counter does not include memory.
//!
//! The powercap sysfs plumbing lives in `sysfs.rs`, which is excluded from
//! coverage — CI runners can't read `energy_uj` without root. The pure logic
//! it consumes (`cpu_share`, `counter_delta`) lives here and IS covered.

use serde::{Deserialize, Serialize};

mod sysfs;
pub use sysfs::{detect, RaplSampler};

/// Energy spent during one sample interval, in joules.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct RaplEnergy {
    /// Total package (socket) energy over the interval — all cores, all processes.
    pub package_joules: f64,
    /// Estimated slice attributed to the monitored process (see module docs).
    pub process_joules: f64,
    /// Energy of the packages holding CPUs of the process's affinity set.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub affinity_package_joules: Option<f64>,
    /// DRAM energy of all packages, where a `dram` zone exists.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dram_joules: Option<f64>,
    /// DRAM energy of the packages holding CPUs of the affinity set.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub affinity_dram_joules: Option<f64>,
}

/// Capability manifest entry for the JSONL header.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RaplCapability {
    pub available: bool,
    /// Number of package zones being read.
    pub zones: usize,
    /// Package ids of those zones, from their `name` (`package-N`).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub packages: Vec<u32>,
    /// Number of readable DRAM zones.
    #[serde(skip_serializing_if = "is_zero", default)]
    pub dram_zones: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Package id from a package zone's `name`: `package-0`, or `package-1-die-0`
/// on multi-die parts.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_package_name(name: &str) -> Option<u32> {
    name.trim()
        .strip_prefix("package-")?
        .split('-')
        .next()?
        .parse()
        .ok()
}

/// Sorted, deduplicated packages holding any of `cpus`. `None` if some CPU's
/// package is unknown: a partial answer would read as a valid per-socket value.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn packages_of(
    cpus: &[u32],
    cpu_package: &std::collections::HashMap<u32, u32>,
) -> Option<Vec<u32>> {
    let mut pkgs = cpus
        .iter()
        .map(|c| cpu_package.get(c).copied())
        .collect::<Option<Vec<u32>>>()?;
    pkgs.sort_unstable();
    pkgs.dedup();
    Some(pkgs)
}

/// Joules of the zones whose package is in `pkgs`, from per-zone
/// `(package, microjoules)` deltas. `None` if a zone's package is unknown.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn joules_for_packages(deltas: &[(Option<u32>, u64)], pkgs: &[u32]) -> Option<f64> {
    let mut uj = 0u64;
    for (pkg, d) in deltas {
        if pkgs.contains(&(*pkg)?) {
            uj += d;
        }
    }
    Some(uj as f64 / 1_000_000.0)
}

/// Process share of total machine CPU capacity, clamped to [0, 1].
/// `cpu_usage` is percent where 100 = one full core (may exceed 100).
/// Only used by the Linux-gated sampler; `test` keeps it for cross-platform tests.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn cpu_share(cpu_usage: f32, ncpus: usize) -> f64 {
    if ncpus == 0 {
        return 0.0;
    }
    ((cpu_usage as f64 / 100.0) / ncpus as f64).clamp(0.0, 1.0)
}

/// Split a package total by `cpu_usage`'s share of an `ncpus` machine.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn attribute(package_joules: f64, cpu_usage: f32, ncpus: usize) -> RaplEnergy {
    RaplEnergy {
        package_joules,
        process_joules: package_joules * cpu_share(cpu_usage, ncpus),
        ..Default::default()
    }
}

/// Wrap-safe delta of a cumulative counter that resets at `max`.
/// Only used by the Linux-gated sampler; `test` keeps it for cross-platform tests.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn counter_delta(prev: u64, cur: u64, max: u64) -> u64 {
    if cur >= prev {
        cur - prev
    } else if max > 0 {
        // Counter wrapped past its range.
        max - prev + cur
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_delta_normal() {
        assert_eq!(counter_delta(100, 300, 1000), 200);
    }

    #[test]
    fn wrap_delta_wraps() {
        // prev near max, cur small → wrapped once.
        assert_eq!(counter_delta(900, 100, 1000), 200);
    }

    #[test]
    fn wrap_delta_no_max_clamps_to_zero() {
        // Decreasing counter with no known range: can't tell, report 0.
        assert_eq!(counter_delta(500, 100, 0), 0);
    }

    #[test]
    fn share_single_core_of_four() {
        // 100% (one full core) on a 4-core box = 1/4 of capacity.
        assert!((cpu_share(100.0, 4) - 0.25).abs() < 1e-9);
    }

    #[test]
    fn attribute_splits_by_cpu_share() {
        // Two full cores of four → half the package energy.
        let e = attribute(8.0, 200.0, 4);
        assert_eq!(e.package_joules, 8.0);
        assert_eq!(e.process_joules, 4.0);
    }

    #[test]
    fn package_names() {
        assert_eq!(parse_package_name("package-0\n"), Some(0));
        assert_eq!(parse_package_name("package-1-die-0"), Some(1));
        assert_eq!(parse_package_name("dram"), None);
        assert_eq!(parse_package_name("psys"), None);
    }

    #[test]
    fn packages_of_affinity() {
        // CPUs 0-3 on package 0, 4-7 on package 1.
        let map = (0..8).map(|c| (c, c / 4)).collect();
        assert_eq!(packages_of(&[1, 2], &map), Some(vec![0]));
        assert_eq!(packages_of(&[3, 4, 5], &map), Some(vec![0, 1]));
        assert_eq!(packages_of(&[9], &map), None); // unknown CPU
    }

    #[test]
    fn joules_only_for_selected_packages() {
        let d = [(Some(0), 2_000_000), (Some(1), 5_000_000)];
        assert_eq!(joules_for_packages(&d, &[0]), Some(2.0));
        assert_eq!(joules_for_packages(&d, &[0, 1]), Some(7.0));
        assert_eq!(joules_for_packages(&[(None, 1)], &[0]), None);
    }

    #[test]
    fn share_clamps_and_guards() {
        assert_eq!(cpu_share(100.0, 0), 0.0); // no divide-by-zero
        assert_eq!(cpu_share(1000.0, 4), 1.0); // over-100% multi-thread clamps
        assert_eq!(cpu_share(0.0, 8), 0.0);
    }
}
