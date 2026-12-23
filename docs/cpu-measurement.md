# CPU Measurement in Denet

## Problem and Solution

### The Problem with sysinfo

The original implementation of denet used the `sysinfo` crate for CPU measurement, which was found to significantly underreport CPU usage:

- For an 8-core CPU burn test, system tools like `psrecord` reported ~800% CPU usage
- denet with sysinfo only reported ~280% maximum CPU usage
- Individual processes showed only 30-50% CPU instead of ~100% when fully utilizing a core

The issue was not with timing or configuration, but rather with how sysinfo fundamentally calculates CPU percentages, which differs from standard tools like `top`, `htop`, and `psutil`.

### The Solution: Direct procfs Reading

To solve this problem, we've implemented a new CPU measurement system that reads directly from the procfs filesystem on Linux. This approach:

1. Matches the calculation method used by standard system tools
2. Provides accurate per-core CPU percentages (0-100% per core)
3. Correctly reports aggregate CPU usage for multi-threaded processes

## Implementation Details

### Architecture

The CPU measurement system consists of:

1. **CpuSampler module**: A standalone component that handles CPU usage calculation
2. **ProcessMonitor integration**: Uses the sampler on Linux, with fallback to sysinfo on other platforms
3. **Cross-platform design**: Structure allows for future implementations on other operating systems

### How It Works

The CPU measurement follows these steps:

1. **First measurement**: Establish a baseline by reading CPU times
2. **Subsequent measurements**: Calculate the delta between readings
3. **Percentage calculation**: `CPU % = (delta_cpu_time / delta_real_time) * 100`

The calculation uses jiffies (clock ticks) from the `/proc/[pid]/stat` file, specifically:
- `utime`: User mode CPU time
- `stime`: System mode CPU time

### Benefits

1. **Accuracy**: Measurements now match what `top` and `htop` report
2. **Efficiency**: No artificial delays between measurements needed
3. **Responsiveness**: Faster sampling without waiting for refresh cycles
4. **Predictability**: Transparent calculation method instead of a black box
5. **Lower overhead**: No need for system-wide CPU refresh operations

## Cross-platform Strategy

While the current implementation is Linux-specific, we have a roadmap for supporting other platforms:

### Linux (Current)
- Uses `procfs` crate to read `/proc/[pid]/stat`
- Gets CPU jiffies and calculates percentage based on time delta
- Matches the calculation method used by tools like `top` and `htop`

### macOS (Planned)
- Will use `host_processor_info()` from libproc
- Will use `proc_pidinfo()` to get `task_info`
- Calculation will be based on CPU ticks delta / time delta
- Will match the calculation method used by Activity Monitor

### Windows (Planned)
- Will use `GetProcessTimes()` for process CPU times
- Will use `GetSystemTimes()` for system-wide times
- Performance Counters API as fallback
- Will match the calculation method used by Task Manager

## Usage

The CPU sampler is used automatically by the ProcessMonitor on Linux systems. No changes to your code are needed to benefit from the improved measurements.

## Testing

The implementation has been verified with several test strategies:

1. **Unit tests**: Test the sampler directly with CPU-intensive processes
2. **Integration tests**: Multi-core stress tests to verify aggregate CPU reporting
3. **Comparison tests**: Scripts to compare measurements with system tools

## Examples

Here's an example of the improved CPU measurement in action:

```rust
// CPU measurement happens automatically when you use ProcessMonitor
let mut monitor = ProcessMonitor::from_pid(pid, interval, max_interval)?;
let metrics = monitor.sample_metrics().unwrap();
println!("CPU Usage: {}%", metrics.cpu_usage);
```

For multi-threaded processes using multiple cores, the reported CPU usage can exceed 100%:

```
CPU Usage: 376.2%  // A process using ~3.8 cores fully
```

## Technical Implementation Notes

### Key Improvements

1. **No artificial delays**: Removed unnecessary sleep operations
2. **Direct source access**: Reading CPU times directly instead of relying on abstractions
3. **Proper time delta calculation**: Ensuring accurate measurement of CPU time changes
4. **Clean stale process tracking**: Automatic cleanup of terminated processes

### Recommendations

- For accurate CPU measurements over time, it's recommended to sample at regular intervals
- First measurement establishes a baseline and returns no CPU usage value
- Process tree measurements automatically track and cleanup child processes

## Foreign CPU Time (contention)

On a shared machine, a job pinned to a set of CPUs can still lose time to
other processes scheduled on those CPUs. Each aggregated sample carries
`cpu_contention` (see `docs/data-format.md`), and the end-of-run summary
reports `foreign_cpu_fraction`: CPU time used on the job's CPU set by
processes outside the monitored tree, as a share of that set's capacity.
This section is the reference for how it is computed; `docs/contention.md` is
the guide to using it.

Per tree sample:

- **CPU set**: the affinity of the monitored process (`sched_getaffinity`),
  read every sample, so `numactl`/`taskset` wrappers that pin and then `exec`
  are picked up.
- **Busy time** of those CPUs since the previous sample, from the per-CPU lines
  of `/proc/stat`: total − idle − iowait (`guest` fields are already part of
  `user`/`nice`).
- **Tree CPU time** over the same interval: the sum over the tree's pids of
  `utime + stime + cutime + cstime` from `/proc/<pid>/stat`. Being cumulative,
  it credits a new child's first interval and the time of children reaped by
  a tree member to the tree.
- **Foreign** = busy − tree, where a negative interval is carried into the next.

Pinning is required. The summary sets `pinned: false` and leaves the fraction
out if any sample's affinity covered every online CPU. If denet runs
inside the set (a cgroup cpuset or batch allocation it shares with the job),
its own CPU time is subtracted as well. That needs denet's whole affinity to be
inside the set; with a partial overlap its time counts as foreign, so then pin
the job rather than denet: `denet run -- taskset -c 0-7 cmd`.

An interval can come out negative, because the two readings are not atomic and
`/proc/stat` counts whole ticks. The deficit is carried into the next interval
(up to one interval's capacity), so the per-sample values sum to busy − tree
over the run and the fraction does not depend on the sampling interval.

Known limits. The value is an **upper bound**:

- Interrupts, softirqs and other kernel work on those CPUs count as foreign,
  and so does steal time on a VM.
- A child that exits without being reaped by a tree member (e.g. reparented to
  init) drops out of the tree sum; its CPU time then counts as foreign. A
  high-water mark keeps that drop from producing a negative interval.
- Only the main thread's affinity is read. Tree CPU time spent outside the set
  (a child that widens its own affinity) is still subtracted.
- The first tree sample only takes the baseline.

## CPU Energy (RAPL)

When available, each sample carries a `rapl` field with CPU-package energy for
the interval (see `docs/data-format.md`). Source: the cumulative microjoule
counters at `/sys/class/powercap/intel-rapl:*/energy_uj`, diffed per sample
(wrap-safe against `max_energy_range_uj`) and summed across package sockets.

Two numbers:

- **`package_joules`** — total socket energy: all cores, all processes, plus
  static/uncore power. This is measured, not modeled.
- **`process_joules`** — the slice attributed to the monitored process, as
  `package_joules × (cpu_usage/100)/ncpus`.

The attribution is a deliberate first-order model: it assumes package power
tracks CPU-capacity share linearly. It ignores per-core DVFS, that an idle
package still draws static power, and DRAM/uncore domains. Treat
`process_joules` as an estimate and `package_joules` as ground truth. Upgrade
paths (per-core `intel-rapl:N:0` energy, or cpu-time weighting against
`/proc/stat` busy time) are noted in `src/rapl/mod.rs`.

**Access:** `energy_uj` is root-owned `0400` on current kernels
(CVE-2020-8694), so `rapl` resolves only under **root** or with
**`CAP_DAC_READ_SEARCH`**. `scripts/setup_ebpf_caps.sh` grants that capability
alongside the eBPF ones, so a caps-configured binary gets energy for free.
Without it, the capability manifest reports `available: false` with a reason
and the field is simply omitted.

### Per socket and DRAM

`package_joules` sums every socket, so on a machine where only one socket is
reserved for the job it includes the other tenants. `affinity_package_joules`
sums only the package zones whose package holds a CPU of the monitored
process's affinity set. The zone's package comes from its `name`
(`package-N`); a CPU's from
`/sys/devices/system/cpu/cpuN/topology/physical_package_id`. If either is
unknown the field is left out rather than reporting a partial sum.

Where the CPU exposes a `dram` sub-zone (`intel-rapl:N:M` with `name` `dram`;
common on Xeon, absent on most client parts), `dram_joules` and
`affinity_dram_joules` report memory energy the same way. The package counter
does not include DRAM. The capability entry lists `packages` and `dram_zones`.
