# Denet JSON Data Format

Denet outputs JSON in a streaming format optimized for efficiency and time-series analysis.

## Format Structure

Every line carries a `"kind"` discriminator so downstream tooling can dispatch by type. The possible values are `env`, `metadata`, `child`, `sample`, `tree`, and `exit`.

**Optional first line** (when `--write-env` is set): host/NUMA/affinity snapshot, emitted once.
```json
{"kind":"env","ts_ms":1748542000000,"host":"omnibenchmark","kernel":"6.18.7-...","lscpu":{...},"numa":{...},"affinity_inherited":"0-127", ...}
```

**Header line**: Process metadata, emitted once.
```json
{"kind":"metadata","pid":1234,"cmd":["sleep","5"],"executable":"/usr/bin/sleep","t0_ms":1748542000000}
```

**Subsequent lines**: Process tree metrics, streamed continuously.
```json
{"kind":"tree","ts_ms":1748542001000,"parent":{...},"children":[...],"aggregated":{...}}
```

**Child records**: one per child process, written just before the tree record of the sample in which the child first appears, and again if its command line changes (`exec`).
```json
{"kind":"child","ts_ms":1748542001000,"pid":1240,"ppid":1234,"cmd":["samtools","sort","-n","-@","2","in.bam"],"exe":"/usr/bin/samtools"}
```

**Exit record**: last line, written once when the monitored process exited (absent on Ctrl-C or `--duration` timeout). See [Final interval](#final-interval).
```json
{"kind":"exit","ts_ms":1748542005020,"last_sample_to_exit_ms":20}
```

Single-process mode (`--exclude-children`) emits `{"kind":"sample",...}` records instead, and no child records.

> **Back-compat:** files written before the `kind` field existed are still readable by the `stats` / `summary` subcommands and by the Python reader — parsers fall back to the legacy untagged shapes when no `kind` is present.

## Env Record (reproducibility snapshot)

Enabled with `--write-env` on the CLI or `write_env=True` in the Python binding. Captured once at the start of monitoring; useful for benchmark reproducibility (NUMA placement, CPU governor, hyperthreading, cgroup limits).

| Field | Type | Description |
|-------|------|-------------|
| `ts_ms` | number | Capture timestamp (Unix milliseconds) |
| `host` | string | Hostname (`/proc/sys/kernel/hostname`) |
| `kernel` | string | Kernel release (`/proc/sys/kernel/osrelease`) |
| `lscpu.sockets` | number | Physical sockets |
| `lscpu.cores_per_socket` | number | Cores per socket |
| `lscpu.threads_per_core` | number | Threads per core (SMT siblings) |
| `lscpu.model` | string | First `model name` from `/proc/cpuinfo` |
| `numa.nodes` | number | NUMA node count |
| `numa.distances` | number[][] | Square distance matrix from `/sys/.../node*/distance` |
| `numa.node_sizes_mb` | number[] | `MemTotal` per node, in MB |
| `affinity_inherited` | string | CPU affinity of the monitor process as a range list (e.g. `"0-3,7-9"`) |
| `cpufreq_cpus` | string? | CPUs the per-CPU fields refer to, as a range list: the monitored process's affinity intersected with CPUs that expose cpufreq |
| `cpu_governor` | string[]? | `scaling_governor` per CPU in `cpufreq_cpus` (omitted if cpufreq is unavailable) |
| `cpu_freq_khz` | number[]? | `scaling_cur_freq` per CPU in `cpufreq_cpus`; with some drivers (e.g. acpi-cpufreq) each read takes ~20 ms |
| `cpu_max_freq_khz` | number[]? | `cpuinfo_max_freq` per CPU in `cpufreq_cpus` |
| `thp_enabled` | string? | `/sys/kernel/mm/transparent_hugepage/enabled` raw value |
| `smt_active` | bool? | `/sys/devices/system/cpu/smt/active` |
| `cgroup` | string? | `/proc/<pid>/cgroup` of the monitored process |

Optional fields degrade to `null`/absent on kernels, distros, or containers where the source file is missing. On non-Linux platforms only `ts_ms`/`host`/`kernel` are populated.

## Metadata Fields

| Field | Type | Description |
|-------|------|-------------|
| `pid` | number | Process ID |
| `cmd` | string[] | Command line arguments |
| `executable` | string | Executable path |
| `t0_ms` | number | Process start time (Unix milliseconds) |
| `capabilities` | object? | Manifest of optional metric sources detected at startup. See below. |

### Capabilities (optional)

Tells consumers which optional per-sample fields to expect. Each entry is `{available, reason?}` plus source-specific metadata.

| Source | Per-sample field | Notes |
|---|---|---|
| `psi` | `psi_mem`, `psi_cpu` | `/proc/pressure/memory` (system or per-process) and `/proc/pressure/cpu` (system-wide; `cpu` says whether it exists). Always Linux-only. |
| `perf_hw` | `perf` | `perf_event_open` hardware counters. Requires `perf_event_paranoid <= 2` or `CAP_PERFMON`. The `events` array lists which counters opened — `cycles` and `instructions` are required, the rest degrade gracefully if the CPU doesn't expose them. |
| `rapl` | `rapl` | Intel/AMD RAPL CPU-package energy via `/sys/class/powercap/intel-rapl:*/energy_uj`. `energy_uj` is root-owned `0400` on current kernels (CVE-2020-8694), so needs **root** or **`CAP_DAC_READ_SEARCH`** — `scripts/setup_ebpf_caps.sh` already grants it. The `zones` field counts package sockets being read, `packages` lists their package ids (from each zone's `name`, `package-N`), and `dram_zones` counts readable DRAM sub-zones (absent when 0). |
| `cpu_contention` | `cpu_contention` (aggregate only) | Per-CPU lines of `/proc/stat`. No privileges needed. Linux-only. |

## Child Record Fields

Identifies each child in the tree, so per-child metrics (`tree.children[]`, keyed by `pid`) can be told apart when several children share a name, e.g. two `samtools sort` in one pipeline. Written once per child rather than in every sample, to keep wide trees (`make -j`, workflow managers) small.

| Field | Type | Description |
|-------|------|-------------|
| `ts_ms` | number | Timestamp of the sample that first saw this argv |
| `pid` | number | Child process ID |
| `ppid` | number? | Parent process ID; rebuilds the pipeline structure (`sh -c 'a \| b'` gives `a` and `b` the shell's PID) |
| `cmd` | string[] | Full command line, same shape as the metadata `cmd`; non-UTF-8 bytes are lossy-converted |
| `exe` | string? | Executable path; absent when unreadable (zombies, other users' processes) |

- A child whose command line can't be read (zombie, another user's process) gets `cmd: [name]`, the kernel's 15-character process name.
- A child sampled between `fork` and `exec` shows its parent's argv. The record written after the `exec` has the real one.
- A child living shorter than one sampling interval may have no record at all.
- A reused PID (same `pid`, different start time) gets a fresh record. For a PID seen more than once, the latest child record before a tree sample describes it.

## Metrics Fields

### Tree Structure
| Field | Type | Description |
|-------|------|-------------|
| `ts_ms` | number | Sample timestamp (Unix milliseconds) |
| `parent` | Metrics? | Parent process metrics (null if terminated) |
| `children` | ChildMetrics[] | Child process metrics |
| `aggregated` | AggregatedMetrics? | Combined parent + children metrics |

### Individual Process Metrics
| Field | Type | Description |
|-------|------|-------------|
| `ts_ms` | number | Sample timestamp |
| `cpu_usage` | number | CPU usage percentage |
| `mem_rss_kb` | number | Resident memory (KB) |
| `mem_vms_kb` | number | Virtual memory (KB) |
| `disk_read_bytes` | number | Disk bytes read |
| `disk_write_bytes` | number | Disk bytes written |
| `syscall_read_bytes` | number? | Bytes read via read()-family syscalls (`rchar` from `/proc/<pid>/io`; includes page-cache hits). Linux only. |
| `syscall_write_bytes` | number? | Bytes written via write()-family syscalls (`wchar`; counts data moved into the kernel, not flushed to storage). Linux only. |
| `page_faults_cached` | number? | Minor page-fault count (warm-mmap / lazy anonymous). Event count, not bytes. Linux only. |
| `page_faults_disk` | number? | Major page-fault count (cold-mmap / swap-in reads). Event count, not bytes. Linux only. |
| `sys_net_rx_bytes` | number | System-wide network bytes received (alias `net_rx_bytes` accepted for legacy files). |
| `sys_net_tx_bytes` | number | System-wide network bytes transmitted (alias `net_tx_bytes` accepted for legacy files). |
| `thread_count` | number | Number of threads |
| `uptime_secs` | number | Process uptime (seconds) |
| `cpu_core` | number? | Last CPU core the process ran on, if known. |
| `gpu` | object? | Per-process GPU metrics (only when the `gpu` feature is enabled and an NVIDIA GPU is present). May include `gpu_energy: {package_joules, process_joules}` — whole-board energy over the interval plus the slice attributed by GPU-util share (Volta+; see `docs/gpu.md`). Each `system_metrics[]` device may carry `pcie_tx_kbps` / `pcie_rx_kbps` (device-wide PCIe KB/s, Maxwell+). |

### Child Process Metrics
| Field | Type | Description |
|-------|------|-------------|
| `pid` | number | Child process ID |
| `command` | string | Child process name (from `/proc/<pid>/comm`, max 15 characters). See the `child` record for the full command line. |
| `metrics` | Metrics | Child process metrics |

### Optional Memory-Characterization Fields

Both Individual and Aggregated metrics may include these when the corresponding source resolved at startup (see `capabilities` in the header):

| Field | Type | Description |
|-------|------|-------------|
| `psi_mem` | object? | `{some_avg10, full_avg10, some_total_us, full_total_us}`. `*_avg10`: fraction of the last 10s window in which at least one task / every task stalled on memory (a moving average). `*_total_us`: cumulative stall time in microseconds since boot; last minus first sample is the stall time of the run, with no smoothing. Files written before 0.12 have no `*_total_us`. |
| `psi_cpu` | object? | Same shape as `psi_mem`, from `/proc/pressure/cpu`, always system-wide. `full_*` is 0 on kernels before 5.13 (no `full` line) and for system-wide CPU on later kernels. It cannot tell the job's own oversubscription from another tenant's load: context, not a contention measure (see `cpu_contention`). |
| `perf` | object? | `{cycles, instructions, cache_refs, cache_misses, stalled_backend}` — counter **deltas since the previous sample**. IPC = `instructions/cycles`. LLC miss rate = `cache_misses/cache_refs`. |
| `rapl` | object? | `{package_joules, process_joules}` — CPU-package energy **over the sample interval** (joules). `package_joules` is the whole socket (all cores/processes); `process_joules` is the slice attributed to this process by CPU-capacity share `(cpu_usage/100)/ncpus`. A first-order model — see `docs/cpu-measurement.md`. Optional, in joules over the same interval: `affinity_package_joules` — only the packages (sockets) that hold CPUs of the monitored process's affinity set, so a job on a reserved socket excludes the other sockets; absent if a CPU's or zone's package is unknown. `dram_joules` / `affinity_dram_joules` — memory energy from the `dram` sub-zones, all packages / the affinity packages; absent where the CPU has no `dram` zone. The package counter does not include DRAM. |

### Aggregated Metrics
Includes all fields from Individual Process Metrics plus:
| Field | Type | Description |
|-------|------|-------------|
| `process_count` | number | Total processes (parent + children) |
| `tcp_rx_bytes`, `tcp_tx_bytes` | number? | TCP bytes received / sent (acknowledged) by the tree's own sockets since monitoring started, from `tcp_info` via `NETLINK_SOCK_DIAG`; no privileges needed. Linux, and only when the tree shares denet's network namespace. TCP only (UDP and unix sockets have no per-socket byte counters); bytes after a socket's last sample before it closes are missed. Network filesystems (NFS, Lustre, GPFS) are kernel traffic and appear in neither these nor `sys_net_*`. |
| `ebpf` | object? | eBPF profiling counters (only when the `ebpf` feature is enabled and `--enable-ebpf` is passed). |
| `gpu` | object? | GPU metrics aggregated across all monitored processes (only with the `gpu` feature). |
| `cpu_contention` | object? | `{foreign_cpu_secs, capacity_cpu_secs, pinned}` over the sample interval. `foreign_cpu_secs`: busy time of the CPUs in the monitored process's affinity set (`/proc/stat`, busy = total − idle − iowait) minus the CPU time of the monitored tree. `capacity_cpu_secs`: CPUs in the set × wall time. `pinned`: the affinity set was a strict subset of the online CPUs; without pinning the subtraction is not meaningful. An upper bound; see `docs/cpu-measurement.md`. Absent on the first sample (baseline). With `--exclude-children` it is on the `sample` record, still measured against the whole tree. Linux only. |

## I/O Accounting

- **Default**: Shows delta I/O since monitoring started
- **`--since-process-start`**: Shows cumulative I/O since process start
- **Network I/O**: `sys_net_*` fields are a system-wide approximation (not per-process). With the `ebpf` feature and `--enable-ebpf`, per-process bytes appear under `ebpf.network` (see docs/ebpf.md).

### Final interval

Liveness is polled every 20 ms, independently of the (adaptive) sampling interval, and one more sample is taken as soon as exit is seen. That sample still captures the last interval of `page_faults_*` (from `/proc/<pid>/stat`) and `rapl`. `/proc/<pid>/io` is unreadable once a process has exited, however, so what the last sample holds for the fields read from it depends on the mode:

| Field | `run` | `attach` |
|-------|-------|----------|
| `disk_read_bytes`, `disk_write_bytes` | exact, from the exit rusage (up to 511 B short: 512-byte units) | last `/proc/<pid>/io` read |
| `syscall_read_bytes`, `syscall_write_bytes` | last `/proc/<pid>/io` read | last `/proc/<pid>/io` read |

The `exit` record's `last_sample_to_exit_ms` is the time between the last sample that read `/proc/<pid>/io` and exit detection, so the fields marked "last read" miss at most that window of I/O. The process exited at most one liveness poll before `ts_ms`. In attach mode, a parent that reaps the process within that poll leaves it gone before the final sample, so page faults and RAPL also stop at the previous sample.

## Output Options

- **Default**: Update metrics in-place in the terminal. No file is written unless `--out` is given.
- **`--json`**: Output JSON format to stdout (suppresses the in-place UI)
- **`--no-update`**: Print new lines instead of updating in-place
- **`--quiet`**: Suppress stdout output (except when used with `--json`)
- **`--out FILE`**: Write JSONL output to specified file
- **`--write-env`**: Prepend a one-shot `env` record (host/NUMA/affinity/governor/THP/SMT/cgroup) for reproducibility

## Example Complete Record

The output is [JSON Lines](https://jsonlines.org/) — one JSON object per line, newline-delimited. Each line is a self-contained record and can be parsed independently (e.g. with `jq`).

Lines are tagged with `"kind"`. When `--write-env` is set, an `env` header precedes the `metadata` header; otherwise the file starts at `metadata`. All subsequent lines are `sample` (single-process) or `tree` (process tree, default).

Timestamps use Unix milliseconds (ms since 1970-01-01 00:00:00 UTC):
- `t0_ms`: process start time, in the `metadata` line only
- `ts_ms`: capture/sample timestamp in every other line

To get the elapsed time of a sample relative to process start: `elapsed_ms = ts_ms - t0_ms`.

```json
{"kind":"env","ts_ms":1748542000000,"host":"omnibenchmark","kernel":"6.18.7-76061807-generic","lscpu":{"sockets":1,"cores_per_socket":64,"threads_per_core":2,"model":"AMD EPYC 7742 64-Core Processor"},"numa":{"nodes":4,"distances":[[10,12,12,12],[12,10,12,12],[12,12,10,12],[12,12,12,10]],"node_sizes_mb":[64272,64500,64500,64481]},"affinity_inherited":"0-127","cpu_governor":["performance"],"thp_enabled":"always [madvise] never","smt_active":true,"cgroup":"0::/user.slice"}
{"kind":"metadata","pid":1234,"cmd":["python","script.py"],"executable":"/usr/bin/python3","t0_ms":1748542000000}
{"kind":"tree","ts_ms":1748542001000,"parent":{"ts_ms":1748542001050,"cpu_usage":15.2,"mem_rss_kb":8192,"mem_vms_kb":32768,"disk_read_bytes":1024,"disk_write_bytes":2048,"sys_net_rx_bytes":512,"sys_net_tx_bytes":256,"thread_count":3,"uptime_secs":1},"children":[{"pid":1235,"command":"worker","metrics":{"ts_ms":1748542001060,"cpu_usage":5.1,"mem_rss_kb":4096,"mem_vms_kb":16384,"disk_read_bytes":512,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":1,"uptime_secs":1}}],"aggregated":{"ts_ms":1748542001000,"cpu_usage":20.3,"mem_rss_kb":12288,"mem_vms_kb":49152,"disk_read_bytes":1536,"disk_write_bytes":2048,"sys_net_rx_bytes":512,"sys_net_tx_bytes":256,"thread_count":4,"process_count":2,"uptime_secs":1}}
```

## Statistics Output

When a monitoring session completes, statistics are calculated and can be shown or saved:

```json
{
  "total_time_secs": 10.5,
  "sample_count": 42,
  "max_processes": 3,
  "max_threads": 8,
  "total_disk_read_bytes": 1536,
  "total_disk_write_bytes": 2048, 
  "total_net_rx_bytes": 512,
  "total_net_tx_bytes": 256,
  "peak_mem_rss_kb": 12288,
  "avg_cpu_usage": 18.7,
  "memory_characterization": {
    "mean_ipc": 4.73,
    "llc_miss_rate": 0.128,
    "backend_stall_ratio": 0.61,
    "psi_some_fraction": 0.0,
    "verdict": "memory-bound"
  },
  "cpu_contention": {
    "foreign_cpu_secs": 0.05,
    "capacity_cpu_secs": 21.0,
    "pinned": true,
    "foreign_cpu_fraction": 0.0024
  }
}
```

`cpu_contention` sums the per-sample values over the run. `foreign_cpu_fraction` = `foreign_cpu_secs / capacity_cpu_secs`, the share of the job's CPU set used by processes outside the monitored tree. It is present only when every sample was `pinned`; otherwise `pinned` is `false` and the fraction is left out, because the number would look valid without meaning anything. The CLI summary prints it as "Foreign CPU time".

`memory_characterization` is also exposed via `denet::MemoryCharacterization::from_metrics(&[Metrics])` and `from_aggregated(&[AggregatedMetrics])`, so downstream code can compute the same roll-up over arbitrary windows (e.g. per pipeline stage), not just end-of-run. The `verdict` is a coarse classification: `memory-bound`, `cpu-bound`, `mixed`, or `insufficient-data`.

The `stats` command can be used to generate these statistics from a saved JSON file.
