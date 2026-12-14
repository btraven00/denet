//! Foreign CPU time: CPU time spent on the monitored process's CPU set by
//! processes outside the monitored tree.
//!
//! Per tick: busy time of the CPUs in the affinity set (per-CPU lines of
//! `/proc/stat`, busy = total − idle − iowait) minus the CPU time the tree used
//! over the same interval. Both are in `USER_HZ` ticks, converted to seconds
//! on output.
//!
//! Tree CPU time is cumulative `utime+stime+cutime+cstime` summed over the
//! tree's pids, so a child's first interval and the time of children reaped by
//! a tree member are both credited to the tree. The sum can drop when a child
//! exits without being reaped by the tree; a high-water mark keeps that from
//! producing a negative interval (the lost time then counts as foreign).
//!
//! It is an upper bound: interrupts and kernel work on those CPUs, steal time,
//! and children that exit unreaped all count as foreign. The subtraction only
//! means something when the job is pinned to a strict subset of the machine's
//! CPUs; `pinned` says whether it was.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Foreign CPU time over one sample interval.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuContention {
    /// Busy CPU seconds on the set not accounted for by the monitored tree.
    pub foreign_cpu_secs: f64,
    /// CPU seconds available on the set over the interval (CPUs × wall time).
    pub capacity_cpu_secs: f64,
    /// Whether the affinity set was a strict subset of the online CPUs.
    pub pinned: bool,
}

/// End-of-run roll-up of [`CpuContention`] samples.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
pub struct ContentionSummary {
    pub foreign_cpu_secs: f64,
    pub capacity_cpu_secs: f64,
    /// True only if every sample was pinned.
    pub pinned: bool,
    /// `foreign_cpu_secs / capacity_cpu_secs`. Absent when the job was not
    /// pinned for the whole run: without pinning the number is meaningless.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub foreign_cpu_fraction: Option<f64>,
}

/// Sum per-sample contention. `None` if no sample carried it.
pub fn summarize(samples: impl IntoIterator<Item = CpuContention>) -> Option<ContentionSummary> {
    let mut seen = false;
    let (mut foreign, mut capacity, mut pinned) = (0.0, 0.0, true);
    for s in samples {
        seen = true;
        foreign += s.foreign_cpu_secs;
        capacity += s.capacity_cpu_secs;
        pinned &= s.pinned;
    }
    seen.then(|| ContentionSummary {
        foreign_cpu_secs: foreign,
        capacity_cpu_secs: capacity,
        pinned,
        foreign_cpu_fraction: (pinned && capacity > 0.0).then(|| foreign / capacity),
    })
}

/// Capability manifest entry for the JSONL header.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ContentionCapability {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn detect() -> ContentionCapability {
    let ok = std::fs::read_to_string("/proc/stat")
        .map(|s| !parse_proc_stat(&s).is_empty())
        .unwrap_or(false);
    ContentionCapability {
        available: ok,
        reason: (!ok).then(|| "no per-CPU lines in /proc/stat (Linux-only)".to_string()),
    }
}

/// Per-CPU `(busy, total)` ticks from `/proc/stat`. Offline CPUs have no line.
/// `guest`/`guest_nice` are already included in `user`/`nice`, so only the
/// first eight fields count toward the total.
pub(crate) fn parse_proc_stat(s: &str) -> BTreeMap<u32, (u64, u64)> {
    let mut out = BTreeMap::new();
    for line in s.lines() {
        let mut it = line.split_whitespace();
        let Some(cpu) = it
            .next()
            .and_then(|k| k.strip_prefix("cpu"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue; // aggregate `cpu` line or a non-CPU line
        };
        let f: Vec<u64> = it.take(8).filter_map(|v| v.parse().ok()).collect();
        if f.len() < 5 {
            continue;
        }
        let total: u64 = f.iter().sum();
        let busy = total.saturating_sub(f[3] + f[4]); // idle, iowait
        out.insert(cpu, (busy, total));
    }
    out
}

/// Busy and total tick deltas over `cpus` between two readings. CPUs missing
/// from either reading (offline, hot-unplugged) are skipped.
fn set_delta(
    prev: &BTreeMap<u32, (u64, u64)>,
    cur: &BTreeMap<u32, (u64, u64)>,
    cpus: &[u32],
) -> (u64, u64) {
    let (mut busy, mut total) = (0, 0);
    for c in cpus {
        if let (Some(p), Some(n)) = (prev.get(c), cur.get(c)) {
            busy += n.0.saturating_sub(p.0);
            total += n.1.saturating_sub(p.1);
        }
    }
    (busy, total)
}

/// Whether some online CPU is outside the affinity set.
fn is_pinned(stat: &BTreeMap<u32, (u64, u64)>, cpus: &[u32]) -> bool {
    stat.keys().any(|c| !cpus.contains(c))
}

/// Stateful reader: previous `/proc/stat` reading and the tree's tick
/// high-water mark. The first call only takes the baseline.
#[derive(Debug)]
pub struct ContentionSampler {
    prev_stat: Option<BTreeMap<u32, (u64, u64)>>,
    tree_hw: u64,
    ticks_per_sec: f64,
}

impl ContentionSampler {
    pub fn new(ticks_per_sec: u64) -> Self {
        Self {
            prev_stat: None,
            tree_hw: 0,
            ticks_per_sec: ticks_per_sec.max(1) as f64,
        }
    }

    /// Read `/proc/stat` and compute contention for this interval.
    pub fn sample(&mut self, cpus: &[u32], tree_ticks: u64) -> Option<CpuContention> {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        self.sample_from(&stat, cpus, tree_ticks)
    }

    /// [`Self::sample`] over an already-read `/proc/stat`.
    pub(crate) fn sample_from(
        &mut self,
        stat: &str,
        cpus: &[u32],
        tree_ticks: u64,
    ) -> Option<CpuContention> {
        let cur = parse_proc_stat(stat);
        if cur.is_empty() {
            return None;
        }
        let tree_delta = tree_ticks.saturating_sub(self.tree_hw);
        self.tree_hw = self.tree_hw.max(tree_ticks);
        let prev = self.prev_stat.replace(cur);
        let cur = self.prev_stat.as_ref()?;
        let (busy, total) = set_delta(prev.as_ref()?, cur, cpus);
        Some(CpuContention {
            // The two readings are not atomic: clamp a negative interval to 0.
            foreign_cpu_secs: busy.saturating_sub(tree_delta) as f64 / self.ticks_per_sec,
            capacity_cpu_secs: total as f64 / self.ticks_per_sec,
            pinned: is_pinned(cur, cpus),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Four CPUs; `busy` per CPU, idle fills the rest of `total`.
    fn stat(busy: [u64; 4], total: u64) -> String {
        let mut s = String::from("cpu  0 0 0 0 0 0 0 0 0 0\n");
        for (i, b) in busy.iter().enumerate() {
            // user nice system idle iowait irq softirq steal guest guest_nice
            s += &format!("cpu{i} {b} 0 0 {} 0 0 0 0 7 7\n", total - b);
        }
        s + "intr 1 2 3\nctxt 5\n"
    }

    #[test]
    fn parses_per_cpu_lines_and_ignores_guest() {
        let p = parse_proc_stat(
            "cpu  9 9 9 9 9 9 9 9 9 9\n\
             cpu0 10 1 2 100 5 1 1 0 4 4\n\
             cpu3 1 0 0 9 0 0 0 0\n\
             intr 0\n",
        );
        assert_eq!(p.len(), 2);
        // total = 10+1+2+100+5+1+1+0 = 120, busy = 120-100-5 = 15
        assert_eq!(p[&0], (15, 120));
        assert_eq!(p[&3], (1, 10)); // gap in numbering: offline CPUs 1, 2
    }

    #[test]
    fn first_call_is_baseline() {
        let mut s = ContentionSampler::new(100);
        assert!(s.sample_from(&stat([0; 4], 100), &[0, 1], 0).is_none());
    }

    #[test]
    fn pinned_set_subtracts_tree_time() {
        let mut s = ContentionSampler::new(100);
        s.sample_from(&stat([0; 4], 100), &[0, 1], 50);
        // CPUs 0,1 busy 100+60 ticks; tree used 120 ticks; CPU 3 busy is outside.
        let c = s
            .sample_from(&stat([100, 60, 0, 99], 200), &[0, 1], 170)
            .unwrap();
        assert!(c.pinned);
        assert!((c.foreign_cpu_secs - 0.4).abs() < 1e-9); // 160 - 120 ticks
        assert!((c.capacity_cpu_secs - 2.0).abs() < 1e-9); // 2 CPUs × 100 ticks
    }

    #[test]
    fn unpinned_process_is_flagged() {
        let mut s = ContentionSampler::new(100);
        let all = [0, 1, 2, 3];
        s.sample_from(&stat([0; 4], 100), &all, 0);
        let c = s.sample_from(&stat([10; 4], 200), &all, 0).unwrap();
        assert!(!c.pinned);
        let sum = summarize([c]).unwrap();
        assert!(!sum.pinned);
        assert_eq!(sum.foreign_cpu_fraction, None);
    }

    #[test]
    fn negative_interval_clamps_to_zero() {
        let mut s = ContentionSampler::new(100);
        s.sample_from(&stat([0; 4], 100), &[0], 0);
        // Tree reports more ticks than the CPU was busy (non-atomic reads).
        let c = s.sample_from(&stat([10, 0, 0, 0], 200), &[0], 30).unwrap();
        assert_eq!(c.foreign_cpu_secs, 0.0);
    }

    #[test]
    fn tree_ticks_dropping_does_not_go_negative() {
        let mut s = ContentionSampler::new(100);
        s.sample_from(&stat([0; 4], 100), &[0], 100);
        // An unreaped child left the tree: sum falls 100 -> 40. Its lost time
        // is not credited again; the CPU's busy ticks all count as foreign.
        let c = s.sample_from(&stat([20, 0, 0, 0], 200), &[0], 40).unwrap();
        assert!((c.foreign_cpu_secs - 0.2).abs() < 1e-9);
        // Growth only counts once the old high-water mark is passed.
        let c = s.sample_from(&stat([40, 0, 0, 0], 300), &[0], 110).unwrap();
        assert!((c.foreign_cpu_secs - 0.1).abs() < 1e-9); // 20 busy - 10 tree
    }

    #[test]
    fn summary_fraction_over_pinned_run() {
        let s = |f, cap| CpuContention {
            foreign_cpu_secs: f,
            capacity_cpu_secs: cap,
            pinned: true,
        };
        let sum = summarize([s(0.1, 2.0), s(0.3, 2.0)]).unwrap();
        assert!((sum.foreign_cpu_fraction.unwrap() - 0.1).abs() < 1e-9);
        assert!(summarize([]).is_none());
    }
}
