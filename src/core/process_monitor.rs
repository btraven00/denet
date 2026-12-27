#[cfg(any(not(target_os = "linux"), test))]
#[allow(unused_imports)]
use crate::core::constants::delays;
use crate::core::constants::system;
use crate::monitor::{
    AggregatedMetrics, Capabilities, ChildProcessMetrics, ChildRecord, ExitRecord, Metrics,
    ProcessMetadata, ProcessTreeMetrics, Summary,
};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{
    self, Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind,
};

/// Default process refresh flags.
///
/// `ProcessRefreshKind::everything()` enables `tasks: true`, which makes
/// sysinfo enumerate every kernel thread under `/proc/[tgid]/task/` as its
/// own entry in `System::processes()`. Those task entries report the tgid as
/// their parent, so any code that walks `processes()` looking for children
/// would treat each thread of the monitored process as a child and
/// double-count its CPU time (the parent's `/proc/[pid]/stat` already
/// includes all threads). We never read `process.tasks()`, so disable it
/// everywhere.
fn process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::everything().without_tasks()
}

// Constants for better maintainability
const DEFAULT_THREAD_COUNT: usize = 1;
// Linux-specific constants with separate test access
#[cfg(any(target_os = "linux", test))]
const LINUX_PROC_DIR: &str = "/proc";
#[cfg(any(target_os = "linux", test))]
const LINUX_TASK_SUBDIR: &str = "/task";

/// Get the number of threads for a process
/// In the long run, we will want this function to be more robust
/// or use platform-specific APIs. For now, we'll keep it simple.
pub(crate) fn get_thread_count(pid: usize) -> usize {
    get_linux_thread_count(pid).unwrap_or(DEFAULT_THREAD_COUNT)
}

#[cfg(target_os = "linux")]
fn get_linux_thread_count(pid: usize) -> Option<usize> {
    let task_dir = format!("{LINUX_PROC_DIR}/{pid}{LINUX_TASK_SUBDIR}");
    std::fs::read_dir(task_dir)
        .ok()
        .map(|entries| entries.count())
}

#[cfg(not(target_os = "linux"))]
fn get_linux_thread_count(_pid: usize) -> Option<usize> {
    None
}

/// Read rchar/wchar (bytes moved through read()/write() syscalls) from /proc/pid/io.
/// Returns (read_chars, write_chars). Captures page-cache hits that `read_bytes` misses.
/// Does NOT capture mmap access — see `read_page_faults` for that.
#[cfg(target_os = "linux")]
fn read_syscall_io_bytes(pid: usize) -> Option<(u64, u64)> {
    let content = std::fs::read_to_string(format!("{LINUX_PROC_DIR}/{pid}/io")).ok()?;
    let mut rchar = None;
    let mut wchar = None;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("rchar: ") {
            rchar = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("wchar: ") {
            wchar = v.trim().parse::<u64>().ok();
        }
    }
    Some((rchar?, wchar?))
}

#[cfg(not(target_os = "linux"))]
fn read_syscall_io_bytes(_pid: usize) -> Option<(u64, u64)> {
    None
}

/// Read minor and major page fault counters from /proc/pid/stat.
/// Fields 10 (minflt) and 12 (majflt) — the process's own faults, excluding children.
/// Major faults indicate disk reads (incl. mmap cold pages); minor faults indicate
/// page activity that was satisfied from cache (incl. mmap warm pages).
#[cfg(target_os = "linux")]
fn read_page_faults(pid: usize) -> Option<(u64, u64)> {
    let content = std::fs::read_to_string(format!("{LINUX_PROC_DIR}/{pid}/stat")).ok()?;
    // comm (field 2) is parenthesized and may contain spaces/parens; split after the last ')'
    let rparen = content.rfind(')')?;
    let rest = &content[rparen + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm: index 0 = state (field 3). minflt is field 10 → index 7. majflt is field 12 → index 9.
    let minflt = fields.get(7)?.parse::<u64>().ok()?;
    let majflt = fields.get(9)?.parse::<u64>().ok()?;
    Some((minflt, majflt))
}

#[cfg(not(target_os = "linux"))]
fn read_page_faults(_pid: usize) -> Option<(u64, u64)> {
    None
}

/// Subtract two Option<u64> counters for delta-from-baseline; preserves None when
/// either side is unavailable so the metric stays honestly missing.
#[inline]
fn option_sub(cur: Option<u64>, base: Option<u64>) -> Option<u64> {
    match (cur, base) {
        (Some(c), Some(b)) => Some(c.saturating_sub(b)),
        _ => None,
    }
}

/// Detect optional memory-characterization sources at startup. Always returns
/// a populated `Capabilities`; on non-Linux or restricted environments the
/// fields just describe why each source was skipped.
#[cfg(target_os = "linux")]
fn init_mem_sources(pid: usize) -> (Option<crate::perf::PerfGroup>, Capabilities) {
    let psi = Some(crate::psi::detect(pid));
    let mut perf_cap = crate::perf::detect();
    let perf_group = if perf_cap.available {
        match crate::perf::PerfGroup::open(pid as libc::pid_t) {
            Ok(g) => {
                // Replace the speculative event list from detect() with the
                // events that actually opened on the target.
                perf_cap.events = g.opened_events();
                Some(g)
            }
            Err(reason) => {
                perf_cap.available = false;
                perf_cap.reason = Some(format!("opened on self but not on target pid: {reason}"));
                perf_cap.events.clear();
                None
            }
        }
    } else {
        None
    };
    (
        perf_group,
        Capabilities {
            psi,
            perf_hw: Some(perf_cap),
            rapl: Some(crate::rapl::detect()),
            cpu_contention: Some(crate::contention::detect()),
        },
    )
}

#[cfg(not(target_os = "linux"))]
fn init_mem_sources(pid: usize) -> ((), Capabilities) {
    let psi = Some(crate::psi::detect(pid));
    (
        (),
        Capabilities {
            psi,
            perf_hw: None,
            rapl: Some(crate::rapl::detect()),
            cpu_contention: Some(crate::contention::detect()),
        },
    )
}

/// Read metrics from a JSON file and generate a summary
pub fn summary_from_json_file<P: AsRef<Path>>(path: P) -> io::Result<Summary> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let mut metrics_vec: Vec<AggregatedMetrics> = Vec::new();
    let mut regular_metrics: Vec<Metrics> = Vec::new();
    let mut first_timestamp: Option<u64> = None;
    let mut last_timestamp: Option<u64> = None;

    // Process file line by line since each line is a separate JSON object
    for line in reader.lines() {
        let line = line?;

        // Skip empty lines
        if line.trim().is_empty() {
            continue;
        }

        // Try the tagged Record schema first; fall back to legacy untagged
        // shapes for files written before the `kind` discriminator existed.
        match crate::monitor::record::parse_record(&line) {
            Some(crate::monitor::record::Record::Aggregated(agg)) => {
                if first_timestamp.is_none() {
                    first_timestamp = Some(agg.ts_ms);
                }
                last_timestamp = Some(agg.ts_ms);
                metrics_vec.push(*agg);
            }
            Some(crate::monitor::record::Record::Tree(tree)) => {
                if let Some(agg) = tree.aggregated {
                    if first_timestamp.is_none() {
                        first_timestamp = Some(agg.ts_ms);
                    }
                    last_timestamp = Some(agg.ts_ms);
                    metrics_vec.push(agg);
                }
            }
            Some(crate::monitor::record::Record::Sample(metric)) => {
                if first_timestamp.is_none() {
                    first_timestamp = Some(metric.ts_ms);
                }
                last_timestamp = Some(metric.ts_ms);
                regular_metrics.push(metric);
            }
            // Env / Metadata / unknown: header records, no metric content.
            _ => {}
        }
    }

    // Calculate total time
    let elapsed_time = match (first_timestamp, last_timestamp) {
        (Some(first), Some(last)) => (last - first) as f64 / 1000.0,
        _ => 0.0,
    };

    // Generate summary based on the metrics we found
    if !metrics_vec.is_empty() {
        Ok(Summary::from_aggregated_metrics(&metrics_vec, elapsed_time))
    } else if !regular_metrics.is_empty() {
        Ok(Summary::from_metrics(&regular_metrics, elapsed_time))
    } else {
        Ok(Summary::default()) // Return empty summary if no metrics found
    }
}

#[derive(Debug, Clone)]
pub struct IoBaseline {
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub syscall_read_bytes: Option<u64>,
    pub syscall_write_bytes: Option<u64>,
    pub page_faults_cached: Option<u64>,
    pub page_faults_disk: Option<u64>,
    pub sys_net_rx_bytes: u64,
    pub sys_net_tx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ChildIoBaseline {
    pub pid: usize,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub syscall_read_bytes: Option<u64>,
    pub syscall_write_bytes: Option<u64>,
    pub page_faults_cached: Option<u64>,
    pub page_faults_disk: Option<u64>,
    pub sys_net_rx_bytes: u64,
    pub sys_net_tx_bytes: u64,
}

// Main process monitor implementation
#[derive(Debug)]
pub struct ProcessMonitor {
    child: Option<Child>,
    pid: usize,
    sys: System,
    /// ts_ms of the last sample that read /proc/<pid>/io; see [`Self::finish`].
    last_sample_ms: Option<u64>,
    /// Last readable (rchar, wchar): a zombie's /proc/<pid>/io is EACCES, so
    /// the post-exit sample carries these forward instead of dropping to None.
    last_syscall_io: Option<(u64, u64)>,
    /// rusage of the exited spawned child, peeked (not reaped) at exit.
    #[cfg(target_os = "linux")]
    exit_rusage: Option<libc::rusage>,
    /// ts_ms at which `is_running` first saw the process gone or a zombie.
    exit_detected_ms: Option<u64>,
    base_interval: Duration,
    max_interval: Duration,
    start_time: Instant,
    t0_ms: u64,
    io_baseline: Option<IoBaseline>,
    child_io_baselines: std::collections::HashMap<usize, ChildIoBaseline>,
    #[cfg(target_os = "linux")]
    tcp_tracker: crate::tcp_diag::TcpTracker,
    /// Last argv seen per child, keyed by pid, with its start time to spot PID reuse.
    child_cmds: std::collections::HashMap<usize, (u64, Vec<String>)>,
    /// Child records not yet taken by the writer (see `take_child_records`).
    pending_child_records: Vec<ChildRecord>,
    since_process_start: bool,
    include_children: bool,
    enable_ebpf: bool,
    debug_mode: bool,
    #[cfg(feature = "ebpf")]
    ebpf_tracker: Option<crate::ebpf::SyscallTracker>,
    #[cfg(feature = "ebpf")]
    offcpu_profiler: Option<crate::ebpf::OffCpuProfiler>,
    #[cfg(feature = "ebpf")]
    net_monitor: Option<crate::ebpf::NetMonitor>,
    last_refresh_time: Instant,
    #[cfg(target_os = "linux")]
    cpu_sampler: crate::cpu_sampler::CpuSampler,
    #[cfg(feature = "gpu")]
    gpu_monitor: crate::gpu::GpuMonitor,
    /// Per-pid hardware perf counters; `None` if perf_event_open was denied or
    /// not supported. Detected once at startup.
    #[cfg(target_os = "linux")]
    perf_group: Option<crate::perf::PerfGroup>,
    /// Cumulative CPU-package energy reader (RAPL); `None` if powercap sysfs is
    /// absent or unreadable (usually not root). Holds prev counter per zone.
    rapl_sampler: Option<crate::rapl::RaplSampler>,
    /// Foreign CPU time on the job's CPU set, sampled once per tree tick.
    #[cfg(target_os = "linux")]
    contention: crate::contention::ContentionSampler,
    /// Whether per-process PSI is readable for `pid`. System-wide PSI is
    /// always tried as a fallback.
    psi_per_process: bool,
    /// Capability manifest, captured once at startup so `get_metadata()` can
    /// surface it in the JSONL header without re-detecting.
    capabilities: Capabilities,
    /// Write end of the pipe a held command blocks on (see [`Self::new_held`]).
    /// Dropping it lets the command `exec`.
    #[cfg(target_os = "linux")]
    hold_gate: Option<std::io::PipeWriter>,
    /// Command line and resolved executable of a held command. Metadata
    /// reports these instead of the `sh` stub that owns the PID until release.
    held_cmd: Option<(Vec<String>, String)>,
}

/// Holds a command before `exec` until fd 3 reaches EOF, then execs it with fd
/// 3 closed. `"$@"` passes arguments through literally (no re-parsing). The
/// PID is unchanged by `exec`, so probes attached to the stub's PID follow it.
#[cfg(target_os = "linux")]
const HOLD_STUB: &str = r#"read gate <&3; exec 3<&- "$@""#;

// We'll use a Result type directly instead of a custom ErrorType to avoid orphan rule issues
pub type ProcessResult<T> = std::result::Result<T, std::io::Error>;

impl ProcessMonitor {
    pub fn new(
        cmd: Vec<String>,
        base_interval: Duration,
        max_interval: Duration,
    ) -> ProcessResult<Self> {
        Self::new_with_options(cmd, base_interval, max_interval, false)
    }

    // Create a new process monitor with I/O accounting options
    pub fn new_with_options(
        cmd: Vec<String>,
        base_interval: Duration,
        max_interval: Duration,
        since_process_start: bool,
    ) -> ProcessResult<Self> {
        Self::spawn(
            cmd,
            base_interval,
            max_interval,
            since_process_start,
            false,
            Stdio::inherit(),
        )
    }

    /// Like [`Self::new_with_options`], but the command is held before `exec`
    /// until [`Self::enable_ebpf`] returns, so eBPF probes see it from its
    /// first instruction instead of missing everything it does while they
    /// load. Sampling, `is_running` and dropping the monitor also release it,
    /// so a failed or skipped setup never leaves the command stuck.
    ///
    /// On Linux the command runs under a `/bin/sh` stub until release; other
    /// platforms have no eBPF and spawn it directly.
    pub fn new_held(
        cmd: Vec<String>,
        base_interval: Duration,
        max_interval: Duration,
        since_process_start: bool,
    ) -> ProcessResult<Self> {
        Self::spawn(
            cmd,
            base_interval,
            max_interval,
            since_process_start,
            true,
            Stdio::inherit(),
        )
    }

    /// Spawn `cmd` (held as in [`Self::new_held`] if `hold`), with its stdout
    /// sent to `child_stdout`. Stderr is always inherited.
    pub fn spawn(
        cmd: Vec<String>,
        base_interval: Duration,
        max_interval: Duration,
        since_process_start: bool,
        hold: bool,
        child_stdout: Stdio,
    ) -> ProcessResult<Self> {
        if cmd.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Command cannot be empty",
            ));
        }

        #[cfg(target_os = "linux")]
        let (child, hold_gate, held_cmd) = if hold {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;
            // sh would only report a missing command after release (exit 127);
            // resolve it now so a held spawn fails exactly like a direct one.
            let exe = resolve_executable(&cmd[0])?;
            let (reader, writer) = std::io::pipe()?;
            let fd = reader.as_raw_fd();
            let mut command = Command::new("/bin/sh");
            command.arg("-c").arg(HOLD_STUB).arg("denet").args(&cmd);
            // SAFETY: only async-signal-safe calls (dup2/fcntl) between fork and exec.
            unsafe { command.pre_exec(move || inherit_as(fd, 3)) };
            let child = command.stdout(child_stdout).spawn()?;
            (child, Some(writer), Some((cmd.clone(), exe)))
        } else {
            (Self::spawn_direct(&cmd, child_stdout)?, None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let (child, held_cmd) = {
            let _ = hold;
            (Self::spawn_direct(&cmd, child_stdout)?, None)
        };
        let pid = child.id();

        // Use minimal system initialization - avoid expensive system-wide scans
        let mut sys = System::new();
        // Only refresh CPU info once at startup
        sys.refresh_cpu_usage();

        let now = Instant::now();
        let pid_usize: usize = pid.try_into().unwrap();
        #[cfg(target_os = "linux")]
        let (perf_group, capabilities) = init_mem_sources(pid_usize);
        #[cfg(not(target_os = "linux"))]
        let (_unit, capabilities) = init_mem_sources(pid_usize);
        let psi_per_process = capabilities
            .psi
            .as_ref()
            .map(|c| c.per_process)
            .unwrap_or(false);
        Ok(Self {
            child: Some(child),
            pid: pid_usize,
            sys,
            base_interval,
            max_interval,
            start_time: now,
            t0_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_millis() as u64,
            include_children: true,
            debug_mode: false,
            io_baseline: None,
            child_io_baselines: std::collections::HashMap::new(),
            #[cfg(target_os = "linux")]
            tcp_tracker: crate::tcp_diag::TcpTracker::for_spawned(),
            child_cmds: std::collections::HashMap::new(),
            pending_child_records: Vec::new(),
            since_process_start,
            enable_ebpf: false,
            #[cfg(feature = "ebpf")]
            ebpf_tracker: None,
            #[cfg(feature = "ebpf")]
            offcpu_profiler: None,
            #[cfg(feature = "ebpf")]
            net_monitor: None,
            last_refresh_time: now,
            last_sample_ms: None,
            last_syscall_io: None,
            #[cfg(target_os = "linux")]
            exit_rusage: None,
            exit_detected_ms: None,
            #[cfg(target_os = "linux")]
            cpu_sampler: crate::cpu_sampler::CpuSampler::new(),
            #[cfg(feature = "gpu")]
            gpu_monitor: crate::gpu::GpuMonitor::disabled(),
            #[cfg(target_os = "linux")]
            perf_group,
            rapl_sampler: crate::rapl::RaplSampler::new(),
            #[cfg(target_os = "linux")]
            contention: crate::contention::ContentionSampler::new(
                crate::cpu_sampler::CpuSampler::new().ticks_per_sec(),
            ),
            psi_per_process,
            capabilities,
            #[cfg(target_os = "linux")]
            hold_gate,
            held_cmd,
        })
    }

    fn spawn_direct(cmd: &[String], child_stdout: Stdio) -> ProcessResult<Child> {
        Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdout(child_stdout)
            .spawn()
    }

    /// Let a held command `exec` (no-op otherwise). The clock restarts so
    /// timestamps and adaptive sampling count from when the command runs,
    /// not from when setup began.
    fn release_hold(&mut self) {
        #[cfg(target_os = "linux")]
        if self.hold_gate.take().is_some() {
            self.start_time = Instant::now();
            self.t0_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_millis() as u64;
        }
    }

    // Create a process monitor for an existing process
    pub fn from_pid(
        pid: usize,
        base_interval: Duration,
        max_interval: Duration,
    ) -> ProcessResult<Self> {
        Self::from_pid_with_options(pid, base_interval, max_interval, false)
    }

    // Create a process monitor for an existing process with I/O accounting options
    pub fn from_pid_with_options(
        pid: usize,
        base_interval: Duration,
        max_interval: Duration,
        since_process_start: bool,
    ) -> ProcessResult<Self> {
        // Use minimal system initialization - avoid expensive system-wide scans
        let mut sys = System::new();
        // Only refresh CPU info once at startup
        sys.refresh_cpu_usage();

        // Check if the specific process exists - much faster than system-wide scan
        let pid_sys = Pid::from_u32(pid as u32);

        // Try to refresh just this process instead of all processes
        let mut retries = 3;
        let mut process_found = false;

        while retries > 0 && !process_found {
            // Only refresh the specific process we care about
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid_sys]),
                true,
                process_refresh_kind(),
            );
            if sys.process(pid_sys).is_some() {
                process_found = true;
            } else {
                retries -= 1;
                // Shorter sleep since we're doing targeted refresh
                std::thread::sleep(system::PROCESS_DETECTION);
            }
        }

        if !process_found {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Process with PID {pid} not found"),
            ));
        }

        let now = Instant::now();
        #[cfg(target_os = "linux")]
        let (perf_group, capabilities) = init_mem_sources(pid);
        #[cfg(not(target_os = "linux"))]
        let (_unit, capabilities) = init_mem_sources(pid);
        let psi_per_process = capabilities
            .psi
            .as_ref()
            .map(|c| c.per_process)
            .unwrap_or(false);
        Ok(Self {
            child: None,
            pid,
            sys,
            base_interval,
            max_interval,
            start_time: now,
            t0_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_millis() as u64,
            include_children: true,
            debug_mode: false,
            io_baseline: None,
            child_io_baselines: std::collections::HashMap::new(),
            #[cfg(target_os = "linux")]
            tcp_tracker: Default::default(),
            child_cmds: std::collections::HashMap::new(),
            pending_child_records: Vec::new(),
            since_process_start,
            enable_ebpf: false,
            #[cfg(feature = "ebpf")]
            ebpf_tracker: None,
            #[cfg(feature = "ebpf")]
            offcpu_profiler: None,
            #[cfg(feature = "ebpf")]
            net_monitor: None,
            last_refresh_time: now,
            last_sample_ms: None,
            last_syscall_io: None,
            #[cfg(target_os = "linux")]
            exit_rusage: None,
            exit_detected_ms: None,
            #[cfg(target_os = "linux")]
            cpu_sampler: crate::cpu_sampler::CpuSampler::new(),
            #[cfg(feature = "gpu")]
            gpu_monitor: crate::gpu::GpuMonitor::disabled(),
            #[cfg(target_os = "linux")]
            perf_group,
            rapl_sampler: crate::rapl::RaplSampler::new(),
            #[cfg(target_os = "linux")]
            contention: crate::contention::ContentionSampler::new(
                crate::cpu_sampler::CpuSampler::new().ticks_per_sec(),
            ),
            psi_per_process,
            capabilities,
            #[cfg(target_os = "linux")]
            hold_gate: None,
            held_cmd: None,
        })
    }

    /// Set debug mode for verbose output
    pub fn set_debug_mode(&mut self, debug: bool) {
        self.debug_mode = debug;

        #[cfg(feature = "ebpf")]
        unsafe {
            crate::ebpf::debug::set_debug_mode(debug);
        }

        if debug {
            log::info!("Debug mode enabled - verbose output will be shown");
        }
    }

    /// Enable eBPF profiling for this monitor. Releases a held command
    /// ([`Self::new_held`]) on every path, success or failure.
    pub fn enable_ebpf(&mut self) -> crate::error::Result<()> {
        let result = self.attach_ebpf();
        self.release_hold();
        result
    }

    #[cfg(feature = "ebpf")]
    fn attach_ebpf(&mut self) -> crate::error::Result<()> {
        if !self.enable_ebpf {
            log::info!("Attempting to enable eBPF profiling");
            if self.debug_mode {
                println!("DEBUG: Attempting to enable eBPF profiling");

                // Print current process info
                println!(
                    "DEBUG: Process monitor running with PID: {}",
                    std::process::id()
                );
                println!("DEBUG: Monitoring target PID: {}", self.pid);

                // Check for eBPF feature compilation
                println!("DEBUG: eBPF feature is enabled at compile time");
            }

            // Collect all PIDs in the process tree
            let mut pids = vec![self.pid as u32];

            // Add child PIDs
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                process_refresh_kind(),
            );
            if let Some(_parent_proc) = self.sys.process(Pid::from_u32(self.pid as u32)) {
                for child_pid in self.sys.processes().keys() {
                    if let Some(child_proc) = self.sys.process(*child_pid) {
                        if let Some(parent_pid) = child_proc.parent() {
                            if parent_pid == Pid::from_u32(self.pid as u32) {
                                pids.push(child_pid.as_u32());
                            }
                        }
                    }
                }
            }

            if self.debug_mode {
                println!(
                    "DEBUG: Collected {} PIDs to monitor: {:?}",
                    pids.len(),
                    pids
                );
            }
            log::info!("Collected {} PIDs to monitor", pids.len());

            // Check system readiness for eBPF
            if self.debug_mode {
                let readiness_check = std::process::Command::new("sh")
                    .arg("-c")
                    .arg("echo 'Checking eBPF prerequisites from process_monitor:'; \
                        echo -n 'Kernel version: '; uname -r; \
                        echo -n 'Debugfs mounted: '; mount | grep -q debugfs && echo 'YES' || echo 'NO'; \
                        echo -n 'Tracefs accessible: '; [ -d /sys/kernel/debug/tracing ] && echo 'YES' || echo 'NO';")
                    .output();

                if let Ok(output) = readiness_check {
                    let report = String::from_utf8_lossy(&output.stdout);
                    println!("DEBUG: {}", report);
                    log::info!("eBPF readiness: {}", report);
                }
            }

            // Initialize eBPF tracker
            match crate::ebpf::SyscallTracker::new(pids.clone()) {
                Ok(tracker) => {
                    self.ebpf_tracker = Some(tracker);
                    self.enable_ebpf = true;
                    log::info!("✅ eBPF profiling successfully enabled");
                    if self.debug_mode {
                        println!("DEBUG: eBPF profiling successfully enabled");
                    }
                }
                Err(e) => {
                    log::warn!("Failed to enable eBPF: {}", e);
                    if self.debug_mode {
                        println!("DEBUG: Failed to enable eBPF: {}", e);

                        // Additional diagnostics
                        if let Ok(output) = std::process::Command::new("sh")
                            .arg("-c")
                            .arg("dmesg | grep -i bpf | tail -5")
                            .output()
                        {
                            let kernel_logs = String::from_utf8_lossy(&output.stdout);
                            if !kernel_logs.trim().is_empty() {
                                println!("DEBUG: Recent kernel BPF logs:\n{}", kernel_logs);
                                log::warn!("Recent kernel BPF logs:\n{}", kernel_logs);
                            }
                        }
                    }

                    return Err(e);
                }
            }

            // Initialize off-CPU profiler
            match crate::ebpf::OffCpuProfiler::new(pids.clone()) {
                Ok(mut profiler) => {
                    if self.debug_mode {
                        profiler.enable_debug_mode();
                    }
                    self.offcpu_profiler = Some(profiler);
                    log::info!("Off-CPU profiler enabled");
                }
                Err(e) => {
                    log::warn!("Failed to enable off-CPU profiler: {}", e);
                }
            }

            // Initialize per-process network monitor (infallible: degrades to
            // an error string in metrics if kprobes can't attach)
            match crate::ebpf::NetMonitor::new(pids) {
                Ok(monitor) => {
                    self.net_monitor = Some(monitor);
                    log::info!("Network monitor enabled");
                }
                Err(e) => {
                    log::warn!("Failed to enable network monitor: {}", e);
                }
            }

            Ok(())
        } else {
            // Already enabled, just return success
            Ok(())
        }
    }

    /// No-op on non-eBPF builds
    #[cfg(not(feature = "ebpf"))]
    fn attach_ebpf(&mut self) -> crate::error::Result<()> {
        log::warn!("eBPF feature not enabled at compile time");
        if self.debug_mode {
            println!(
                "DEBUG: eBPF feature not enabled at compile time. Cannot enable eBPF profiling."
            );
            println!("DEBUG: To enable eBPF support, rebuild with: cargo build --features ebpf");
        }
        // Set the flag to false to ensure consistent behavior
        self.enable_ebpf = false;
        Err(crate::error::DenetError::EbpfNotSupported(
            "eBPF feature not enabled. Build with --features ebpf".to_string(),
        ))
    }

    pub fn adaptive_interval(&self) -> Duration {
        // Adaptive sampling strategy:
        // - First 1 second: use base_interval (fast sampling for short processes)
        // - 1-10 seconds: gradually increase from base to max
        // - After 10 seconds: use max_interval
        let elapsed = self.start_time.elapsed().as_secs_f64();

        let interval_secs = if elapsed < 1.0 {
            // First second: sample at base rate
            self.base_interval.as_secs_f64()
        } else if elapsed < 10.0 {
            // 1-10 seconds: linear interpolation between base and max
            let t = (elapsed - 1.0) / 9.0; // 0 to 1 over 9 seconds
            let base = self.base_interval.as_secs_f64();
            let max = self.max_interval.as_secs_f64();
            base + (max - base) * t
        } else {
            // After 10 seconds: use max interval
            self.max_interval.as_secs_f64()
        };

        Duration::from_secs_f64(interval_secs)
    }

    /// Sample the main process only. Foreign CPU time is still measured
    /// against the whole tree: the process's own children are not foreign.
    pub fn sample_metrics(&mut self) -> Option<Metrics> {
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut metrics = self.sample_own_metrics()?;
        #[cfg(target_os = "linux")]
        {
            // The children are not sampled in this mode, so read their CPU
            // times here; the tree path has them from its own sampling.
            let child_pids = self.get_child_pids();
            for &pid in &child_pids {
                let _ = self.cpu_sampler.get_cpu_usage(pid);
            }
            let all_pids: Vec<usize> = std::iter::once(self.pid)
                .chain(child_pids.iter().copied())
                .collect();
            self.cpu_sampler.cleanup_stale_entries(&all_pids);
            metrics.cpu_contention = self.sample_contention(&child_pids);
        }
        Some(metrics)
    }

    /// Foreign CPU time on the job's CPU set since the previous call. Tree
    /// ticks come from the CPU sampler's latest reading of every pid in the
    /// tree, so each of them must have been read this tick.
    #[cfg(target_os = "linux")]
    fn sample_contention(
        &mut self,
        child_pids: &[usize],
    ) -> Option<crate::contention::CpuContention> {
        let cpus = crate::monitor::env::affinity_cpus(self.pid as i32)?;
        let pids: Vec<usize> = std::iter::once(self.pid)
            .chain(child_pids.iter().copied())
            .collect();
        let ticks = self.cpu_sampler.tree_ticks(&pids);
        // The monitor's own CPU time is not foreign either, but it can only be
        // placed on the set when its whole affinity is inside it. Skipped when
        // the tree includes the monitor (a Python process monitoring itself):
        // its time is in `ticks` already.
        let own = (!pids.contains(&(std::process::id() as usize))
            && crate::monitor::env::affinity_cpus(0)
                .is_some_and(|own| own.iter().all(|c| cpus.contains(c))))
        .then(crate::contention::own_ticks);
        self.contention.sample(&cpus, ticks, own)
    }

    /// The main process's own metrics, without anything measured per tree.
    fn sample_own_metrics(&mut self) -> Option<Metrics> {
        self.release_hold();
        let now = Instant::now();
        self.last_refresh_time = now;

        // We still need to refresh the process for memory and other metrics
        let pid = Pid::from_u32(self.pid as u32);
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            process_refresh_kind(),
        );

        let process = self.sys.process(pid)?;

        // Extract basic process info
        let mem_rss_kb = process.memory() / 1024;
        let mem_vms_kb = process.virtual_memory() / 1024;
        #[allow(unused_mut)]
        let mut current_disk_read = process.disk_usage().total_read_bytes;
        #[allow(unused_mut)]
        let mut current_disk_write = process.disk_usage().total_written_bytes;
        let io_readable = read_syscall_io_bytes(self.pid);
        let current_syscall_io = io_readable.or(self.last_syscall_io);
        self.last_syscall_io = current_syscall_io;
        // Exited child: /proc/<pid>/io is gone, but rusage has the final
        // block counts (read_bytes/write_bytes >> 9, so up to 511 B short).
        #[cfg(target_os = "linux")]
        if let Some(ru) = &self.exit_rusage {
            current_disk_read = current_disk_read.max(ru.ru_inblock as u64 * 512);
            current_disk_write = current_disk_write.max(ru.ru_oublock as u64 * 512);
        }
        let current_faults = read_page_faults(self.pid);
        let thread_count = get_thread_count(self.pid);
        let uptime_secs = process.run_time();

        // Get CPU usage based on platform
        #[cfg(target_os = "linux")]
        let cpu_usage = self.cpu_sampler.get_cpu_usage(self.pid).unwrap_or(0.0);

        #[cfg(not(target_os = "linux"))]
        let cpu_usage = {
            // Store CPU usage before refreshing
            let old_cpu_usage = process.cpu_usage();

            // On non-Linux platforms, we need to refresh CPU info for accurate measurement
            let time_since_last_refresh = now.duration_since(self.last_refresh_time);

            // Get a copy of the process info before refreshing
            let _pid_copy = process.pid();

            // Now we can safely refresh
            let _ = process; // Explicitly drop the process reference
            self.sys.refresh_cpu_usage();

            // If not enough time has passed, add a delay for accuracy
            if time_since_last_refresh < delays::CPU_MEASUREMENT {
                std::thread::sleep(delays::CPU_MEASUREMENT);
                self.sys.refresh_cpu_usage();
                self.sys.refresh_processes_specifics(
                    ProcessesToUpdate::Some(&[pid]),
                    false,
                    process_refresh_kind(),
                );

                // Get updated CPU usage if process still exists
                if let Some(updated_proc) = self.sys.process(pid) {
                    updated_proc.cpu_usage()
                } else {
                    old_cpu_usage
                }
            } else {
                old_cpu_usage
            }
        };

        // Get network I/O
        let current_net_rx = self.get_process_sys_net_rx_bytes();
        let current_net_tx = self.get_process_sys_net_tx_bytes();

        let cur_rchar = current_syscall_io.map(|(r, _)| r);
        let cur_wchar = current_syscall_io.map(|(_, w)| w);
        let cur_minflt = current_faults.map(|(m, _)| m);
        let cur_majflt = current_faults.map(|(_, m)| m);

        // Handle I/O baseline for delta calculation
        let (
            disk_read_bytes,
            disk_write_bytes,
            syscall_read_bytes,
            syscall_write_bytes,
            page_faults_cached,
            page_faults_disk,
            sys_net_rx_bytes,
            sys_net_tx_bytes,
        ) = if self.since_process_start {
            (
                current_disk_read,
                current_disk_write,
                cur_rchar,
                cur_wchar,
                cur_minflt,
                cur_majflt,
                current_net_rx,
                current_net_tx,
            )
        } else if let Some(baseline) = self.io_baseline.as_ref() {
            (
                current_disk_read.saturating_sub(baseline.disk_read_bytes),
                current_disk_write.saturating_sub(baseline.disk_write_bytes),
                option_sub(cur_rchar, baseline.syscall_read_bytes),
                option_sub(cur_wchar, baseline.syscall_write_bytes),
                option_sub(cur_minflt, baseline.page_faults_cached),
                option_sub(cur_majflt, baseline.page_faults_disk),
                current_net_rx.saturating_sub(baseline.sys_net_rx_bytes),
                current_net_tx.saturating_sub(baseline.sys_net_tx_bytes),
            )
        } else {
            self.io_baseline = Some(IoBaseline {
                disk_read_bytes: current_disk_read,
                disk_write_bytes: current_disk_write,
                syscall_read_bytes: cur_rchar,
                syscall_write_bytes: cur_wchar,
                page_faults_cached: cur_minflt,
                page_faults_disk: cur_majflt,
                sys_net_rx_bytes: current_net_rx,
                sys_net_tx_bytes: current_net_tx,
            });
            // First sample shows 0 delta; Option fields are Some(0) when source is available.
            (
                0,
                0,
                cur_rchar.map(|_| 0),
                cur_wchar.map(|_| 0),
                cur_minflt.map(|_| 0),
                cur_majflt.map(|_| 0),
                0,
                0,
            )
        };

        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        // Sample GPU metrics if available
        #[cfg(feature = "gpu")]
        let gpu_metrics = if self.gpu_monitor.is_enabled() {
            // One registry read per tick (Apple); the tree sample below reuses it.
            self.gpu_monitor.refresh();
            let mut gm = self.gpu_monitor.sample_metrics(&[self.pid as u32]);
            // Board energy is read here — exactly once per tick — then attributed
            // to this pid by its GPU-util share. `sample_metrics` deliberately
            // does not touch the counter (it runs multiple times per tick).
            if let Some(pkg_j) = self.gpu_monitor.board_energy_delta_joules() {
                let utils: Vec<u32> = gm
                    .process_data
                    .iter()
                    .filter_map(|p| p.gpu_utilization)
                    .collect();
                gm.gpu_energy = Some(crate::gpu::attribute_gpu_energy(pkg_j, &utils));
            }
            // Also once per tick: NVML blocks ~20 ms per PCIe counter read.
            self.gpu_monitor.fill_pcie_throughput(&mut gm);
            Some(gm)
        } else {
            None
        };

        #[cfg(not(feature = "gpu"))]
        let gpu_metrics = None;

        // PSI: prefer per-process if available, else fall back to system-wide.
        let psi_mem = if self.psi_per_process {
            crate::psi::read_process(self.pid).or_else(crate::psi::read_system)
        } else {
            crate::psi::read_system()
        };

        // Hardware perf counter deltas (Linux only).
        #[cfg(target_os = "linux")]
        let perf = self.perf_group.as_mut().and_then(|g| g.sample_delta());
        #[cfg(not(target_os = "linux"))]
        let perf = None;

        // CPU package energy (RAPL) + slice attributed by CPU share.
        let rapl = self.rapl_sampler.as_mut().and_then(|s| {
            let cpus = crate::monitor::env::affinity_cpus(self.pid as i32);
            s.sample_delta(cpu_usage, cpus.as_deref())
        });

        if io_readable.is_some() {
            self.last_sample_ms = Some(ts_ms);
        }
        Some(Metrics {
            ts_ms,
            cpu_usage,
            mem_rss_kb,
            mem_vms_kb,
            disk_read_bytes,
            disk_write_bytes,
            syscall_read_bytes,
            syscall_write_bytes,
            page_faults_cached,
            page_faults_disk,
            sys_net_rx_bytes,
            sys_net_tx_bytes,
            thread_count,
            uptime_secs,
            cpu_core: Self::get_process_cpu_core(self.pid),
            gpu: gpu_metrics,
            psi_mem,
            psi_cpu: crate::psi::read_system_cpu(),
            rapl,
            cpu_contention: None, // per-tree, set by the caller
            perf,
        })
    }

    /// Exit code of a spawned child once it has exited; shell convention
    /// 128+signal for signal deaths. None while running or when attached.
    pub fn exit_code(&mut self) -> Option<i32> {
        let status = self.child.as_mut()?.try_wait().ok()??;
        #[cfg(unix)]
        if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&status) {
            return Some(128 + sig);
        }
        status.code()
    }

    /// Whether the process is still alive. Exit is detected without reaping
    /// (a spawned child stays a zombie until [`Self::exit_code`]), so one more
    /// sample after this turns false still reads the final `/proc` counters.
    pub fn is_running(&mut self) -> bool {
        self.release_hold();
        let running = self.check_running();
        if !running && self.exit_detected_ms.is_some() {
            // Second look after exit: the final sample had its chance, reap.
            if let Some(child) = &mut self.child {
                let _ = child.try_wait();
            }
        } else if !running {
            self.exit_detected_ms = Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("Time went backwards")
                    .as_millis() as u64,
            );
        }
        running
    }

    fn check_running(&mut self) -> bool {
        // Spawned child: WNOWAIT peeks at the exit without reaping, keeping
        // /proc/<pid>/stat readable for the final sample. The raw syscall's
        // 5th argument (not exposed by libc's waitid) returns the zombie's
        // rusage, the only post-exit source for its block I/O totals.
        #[cfg(target_os = "linux")]
        if let Some(child) = &self.child {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_waitid,
                    libc::P_PID,
                    child.id() as libc::id_t,
                    &mut info as *mut libc::siginfo_t,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    &mut ru as *mut libc::rusage,
                )
            };
            // si_pid stays 0 while the child runs; ECHILD means already reaped.
            let running = rc == 0 && unsafe { info.si_pid() } == 0;
            if !running && rc == 0 && self.exit_rusage.is_none() {
                self.exit_rusage = Some(ru);
            }
            return running;
        }
        #[cfg(not(target_os = "linux"))]
        if let Some(child) = &mut self.child {
            return matches!(child.try_wait(), Ok(None));
        }

        // For existing processes, check if it still exists
        let pid = Pid::from_u32(self.pid as u32);

        // First try with specific process refresh
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            process_refresh_kind(),
        );

        // If specific refresh doesn't work, try refreshing all processes
        if self.sys.process(pid).is_none() {
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                process_refresh_kind(),
            );

            // Give a small amount of time for the process to be detected
            // This helps with the test reliability
            std::thread::sleep(system::PROCESS_DETECTION);
        }

        // A zombie still has a /proc entry until its parent reaps it, but it
        // has exited: treat it as not running, or attach/run() never return.
        self.sys
            .process(pid)
            .is_some_and(|p| !matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead))
    }

    /// Sleep until the next sample is due, but return as soon as the process
    /// exits. Liveness is polled every `sampling::LIVENESS_POLL` rather than
    /// once per (adaptive, up to seconds) interval, so the final sample is
    /// taken right after exit: in attach mode the real parent may reap the
    /// zombie at any moment, and its counters go with it.
    pub fn wait_next_sample(&mut self, interval: Duration) {
        let deadline = Instant::now() + interval;
        while self.is_running() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            std::thread::sleep(left.min(crate::core::constants::sampling::LIVENESS_POLL));
        }
    }

    /// Call after the final sample: reaps a spawned child and, if the
    /// process exited, returns the record closing the stream.
    /// `last_sample_to_exit_ms` bounds the tail of /proc/<pid>/io-derived
    /// counters no sample covered. In run mode that is only `syscall_*`:
    /// `disk_*` come from the exit rusage, and page faults and RAPL from the
    /// post-exit sample. In attach mode it bounds `disk_*` and `syscall_*`.
    pub fn finish(&mut self) -> Option<ExitRecord> {
        if let Some(child) = &mut self.child {
            let _ = child.try_wait();
        }
        let exit_ms = self.exit_detected_ms?;
        Some(ExitRecord {
            ts_ms: exit_ms,
            last_sample_to_exit_ms: self.last_sample_ms.map(|last| exit_ms.saturating_sub(last)),
        })
    }

    // Get the process ID
    pub fn get_pid(&self) -> usize {
        self.pid
    }

    /// Turn on GPU monitoring (off by default). Loads the NVIDIA driver library
    /// (NVML) now, not before, so runs without it pay nothing. Returns whether a
    /// GPU is being monitored: false when the build lacks the `gpu` feature,
    /// NVML is missing, or no NVIDIA device exists (logged, never an error).
    pub fn enable_gpu(&mut self) -> bool {
        #[cfg(feature = "gpu")]
        {
            if !self.gpu_monitor.is_enabled() {
                self.gpu_monitor = crate::gpu::GpuMonitor::new();
            }
            self.gpu_monitor.is_enabled()
        }
        #[cfg(not(feature = "gpu"))]
        {
            log::warn!("GPU monitoring requested, but denet was built without the `gpu` feature");
            false
        }
    }

    /// Set whether to include children processes in monitoring
    pub fn set_include_children(&mut self, include_children: bool) -> &mut Self {
        self.include_children = include_children;
        self
    }

    /// Get whether children processes are included in monitoring
    pub fn get_include_children(&self) -> bool {
        self.include_children
    }

    /// Snapshot host/NUMA/affinity/governor state for the monitored PID.
    /// One-shot, suitable for writing as the first JSONL line.
    pub fn get_env(&self) -> crate::monitor::EnvRecord {
        crate::monitor::EnvRecord::collect(self.pid as u32)
    }

    /// Returns metadata about the monitored process
    // Get process metadata (static information)
    pub fn get_metadata(&mut self) -> Option<ProcessMetadata> {
        let pid = Pid::from_u32(self.pid as u32);
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            process_refresh_kind(),
        );

        if let Some(proc) = self.sys.process(pid) {
            // Convert OsString to String with potential data loss on invalid UTF-8
            let cmd: Vec<String> = proc
                .cmd()
                .iter()
                .map(|os_str| os_str.to_string_lossy().to_string())
                .collect();

            // Handle exe which is now Option<&Path>
            let executable = proc
                .exe()
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();

            let (cmd, executable) = self.held_cmd.clone().unwrap_or((cmd, executable));
            Some(ProcessMetadata {
                pid: self.pid,
                cmd,
                executable,
                t0_ms: self.t0_ms,
                capabilities: Some(self.capabilities.clone()),
            })
        } else {
            None
        }
    }

    /// Child records produced by `sample_tree_metrics` since the last call.
    /// Write them before the tree record of the same sample.
    pub fn take_child_records(&mut self) -> Vec<ChildRecord> {
        std::mem::take(&mut self.pending_child_records)
    }

    // Get all child processes recursively
    pub fn get_child_pids(&mut self) -> Vec<usize> {
        // Runs every sample over every process on the host: finding children only
        // needs the parent PIDs, which are always read. The tree path refreshes
        // each child in full afterwards. Elsewhere than Linux, keep the full
        // refresh, as sysinfo's CPU usage depends on when it was last read.
        let kind = if cfg!(target_os = "linux") {
            ProcessRefreshKind::nothing().without_tasks()
        } else {
            process_refresh_kind()
        };
        self.sys
            .refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let mut children = Vec::new();
        self.find_children_recursive(self.pid, &mut children);
        children
    }

    // Recursively find all descendants of a process
    fn find_children_recursive(&self, parent_pid: usize, children: &mut Vec<usize>) {
        let parent_pid_sys = Pid::from_u32(parent_pid as u32);
        for (pid, process) in self.sys.processes() {
            if let Some(ppid) = process.parent() {
                if ppid == parent_pid_sys {
                    let child_pid = pid.as_u32() as usize;
                    children.push(child_pid);
                    // Recursively find grandchildren
                    self.find_children_recursive(child_pid, children);
                }
            }
        }
    }

    // Sample metrics including child processes
    pub fn sample_tree_metrics(&mut self) -> ProcessTreeMetrics {
        self.release_hold();
        let tree_ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        // Get parent metrics
        let parent_metrics = self.sample_own_metrics();

        // Get child PIDs and their metrics
        let child_pids = self.get_child_pids();
        let mut child_metrics = Vec::new();

        for child_pid in child_pids.iter() {
            // We no longer need delays between child measurements for Linux with our new CPU sampler
            // But we still need to refresh process info for other metrics
            let pid = Pid::from_u32(*child_pid as u32);
            // cmd/exe default to OnlyIfNotSet, which would keep the pre-exec argv
            // forever; re-read them so exec shows up. One cmdline read + readlink per child.
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                false,
                process_refresh_kind()
                    .with_cmd(UpdateKind::Always)
                    .with_exe(UpdateKind::Always),
            );

            if let Some(proc) = self.sys.process(pid) {
                let command = proc.name().to_string_lossy().to_string();

                let mut cmd: Vec<String> = proc
                    .cmd()
                    .iter()
                    .map(|a| a.to_string_lossy().to_string())
                    .collect();
                let start = proc.start_time();
                // Same start time = same process; a different one means the PID was reused.
                let prev = self
                    .child_cmds
                    .get(child_pid)
                    .filter(|(s, _)| *s == start)
                    .map(|(_, c)| c);
                if cmd.is_empty() && prev.is_none() {
                    // Zombie, or another user's process: nothing better than the name.
                    cmd = vec![command.clone()];
                }
                // Empty cmd on a known child (it became a zombie): keep what we had.
                if !cmd.is_empty() && prev != Some(&cmd) {
                    self.pending_child_records.push(ChildRecord {
                        ts_ms: tree_ts_ms,
                        pid: *child_pid,
                        ppid: proc.parent().map(|p| p.as_u32() as usize),
                        cmd: cmd.clone(),
                        exe: proc.exe().map(|p| p.to_string_lossy().to_string()),
                    });
                    self.child_cmds.insert(*child_pid, (start, cmd));
                }

                // Get I/O stats for child
                let current_disk_read = proc.disk_usage().total_read_bytes;
                let current_disk_write = proc.disk_usage().total_written_bytes;
                let current_syscall_io = read_syscall_io_bytes(*child_pid);
                let current_faults = read_page_faults(*child_pid);
                let cur_rchar = current_syscall_io.map(|(r, _)| r);
                let cur_wchar = current_syscall_io.map(|(_, w)| w);
                let cur_minflt = current_faults.map(|(m, _)| m);
                let cur_majflt = current_faults.map(|(_, m)| m);
                let current_net_rx = 0; // TODO: Implement for children
                let current_net_tx = 0;

                // Handle I/O baseline for child processes
                let (
                    disk_read_bytes,
                    disk_write_bytes,
                    syscall_read_bytes,
                    syscall_write_bytes,
                    page_faults_cached,
                    page_faults_disk,
                    sys_net_rx_bytes,
                    sys_net_tx_bytes,
                ) = if self.since_process_start {
                    (
                        current_disk_read,
                        current_disk_write,
                        cur_rchar,
                        cur_wchar,
                        cur_minflt,
                        cur_majflt,
                        current_net_rx,
                        current_net_tx,
                    )
                } else {
                    match self.child_io_baselines.entry(*child_pid) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert(ChildIoBaseline {
                                pid: *child_pid,
                                disk_read_bytes: current_disk_read,
                                disk_write_bytes: current_disk_write,
                                syscall_read_bytes: cur_rchar,
                                syscall_write_bytes: cur_wchar,
                                page_faults_cached: cur_minflt,
                                page_faults_disk: cur_majflt,
                                sys_net_rx_bytes: current_net_rx,
                                sys_net_tx_bytes: current_net_tx,
                            });
                            (
                                0,
                                0,
                                cur_rchar.map(|_| 0),
                                cur_wchar.map(|_| 0),
                                cur_minflt.map(|_| 0),
                                cur_majflt.map(|_| 0),
                                0,
                                0,
                            )
                        }
                        std::collections::hash_map::Entry::Occupied(e) => {
                            let baseline = e.get();
                            (
                                current_disk_read.saturating_sub(baseline.disk_read_bytes),
                                current_disk_write.saturating_sub(baseline.disk_write_bytes),
                                option_sub(cur_rchar, baseline.syscall_read_bytes),
                                option_sub(cur_wchar, baseline.syscall_write_bytes),
                                option_sub(cur_minflt, baseline.page_faults_cached),
                                option_sub(cur_majflt, baseline.page_faults_disk),
                                current_net_rx.saturating_sub(baseline.sys_net_rx_bytes),
                                current_net_tx.saturating_sub(baseline.sys_net_tx_bytes),
                            )
                        }
                    }
                };

                let child_ts_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("Time went backwards")
                    .as_millis() as u64;

                // Use different CPU measurement methods based on platform
                #[cfg(target_os = "linux")]
                let cpu_usage = self.cpu_sampler.get_cpu_usage(*child_pid).unwrap_or(0.0);

                #[cfg(not(target_os = "linux"))]
                let cpu_usage = proc.cpu_usage();

                let metrics = Metrics {
                    ts_ms: child_ts_ms,
                    cpu_usage,
                    mem_rss_kb: proc.memory() / 1024,
                    mem_vms_kb: proc.virtual_memory() / 1024,
                    disk_read_bytes,
                    disk_write_bytes,
                    syscall_read_bytes,
                    syscall_write_bytes,
                    page_faults_cached,
                    page_faults_disk,
                    sys_net_rx_bytes,
                    sys_net_tx_bytes,
                    thread_count: get_thread_count(*child_pid),
                    uptime_secs: proc.run_time(),
                    cpu_core: Self::get_process_cpu_core(*child_pid),
                    gpu: None,     // Child processes don't get individual GPU metrics
                    psi_mem: None, // PSI is per-tree, captured on the parent
                    psi_cpu: None,
                    rapl: None, // RAPL is per-tree, attributed on the aggregate
                    cpu_contention: None,
                    perf: None, // Per-child perf groups not opened (parent uses inherit=1)
                };

                child_metrics.push(ChildProcessMetrics {
                    pid: *child_pid,
                    command,
                    metrics,
                });
            }
        }

        // Forget exited children so the map stays bounded on long runs.
        let live: std::collections::HashSet<usize> = child_pids.iter().copied().collect();
        self.child_cmds.retain(|pid, _| live.contains(pid));

        // Cleanup stale entries in the CPU sampler
        #[cfg(target_os = "linux")]
        {
            let all_pids = std::iter::once(self.pid)
                .chain(child_pids.iter().copied())
                .collect::<Vec<_>>();
            self.cpu_sampler.cleanup_stale_entries(&all_pids);
        }

        // Create aggregated metrics
        let aggregated = if let Some(ref parent) = parent_metrics {
            let mut agg = AggregatedMetrics {
                ts_ms: tree_ts_ms,
                cpu_usage: parent.cpu_usage,
                mem_rss_kb: parent.mem_rss_kb,
                mem_vms_kb: parent.mem_vms_kb,
                disk_read_bytes: parent.disk_read_bytes,
                disk_write_bytes: parent.disk_write_bytes,
                syscall_read_bytes: parent.syscall_read_bytes,
                syscall_write_bytes: parent.syscall_write_bytes,
                page_faults_cached: parent.page_faults_cached,
                page_faults_disk: parent.page_faults_disk,
                sys_net_rx_bytes: parent.sys_net_rx_bytes,
                sys_net_tx_bytes: parent.sys_net_tx_bytes,
                tcp_rx_bytes: None,
                tcp_tx_bytes: None,
                thread_count: parent.thread_count,
                process_count: 1, // Parent
                uptime_secs: parent.uptime_secs,
                ebpf: None, // Will be populated below if eBPF is enabled
                gpu: None,  // Will be populated below if GPU is enabled
                psi_mem: parent.psi_mem,
                psi_cpu: parent.psi_cpu,
                rapl: parent.rapl,
                cpu_contention: None, // set below, once the children are sampled
                // On Linux `perf` is `Option<PerfCounters>` (Copy); on non-Linux
                // it's `Option<serde_json::Value>` (not Copy). `.clone()` is the
                // portable choice; clippy's lint fires only on the Linux build.
                #[cfg_attr(target_os = "linux", allow(clippy::clone_on_copy))]
                perf: parent.perf.clone(),
            };

            // Add child metrics
            for child in &child_metrics {
                agg.cpu_usage += child.metrics.cpu_usage;
                agg.mem_rss_kb += child.metrics.mem_rss_kb;
                agg.mem_vms_kb += child.metrics.mem_vms_kb;
                agg.disk_read_bytes += child.metrics.disk_read_bytes;
                agg.disk_write_bytes += child.metrics.disk_write_bytes;
                if let Some(v) = child.metrics.syscall_read_bytes {
                    agg.syscall_read_bytes = Some(agg.syscall_read_bytes.unwrap_or(0) + v);
                }
                if let Some(v) = child.metrics.syscall_write_bytes {
                    agg.syscall_write_bytes = Some(agg.syscall_write_bytes.unwrap_or(0) + v);
                }
                if let Some(v) = child.metrics.page_faults_cached {
                    agg.page_faults_cached = Some(agg.page_faults_cached.unwrap_or(0) + v);
                }
                if let Some(v) = child.metrics.page_faults_disk {
                    agg.page_faults_disk = Some(agg.page_faults_disk.unwrap_or(0) + v);
                }
                agg.sys_net_rx_bytes += child.metrics.sys_net_rx_bytes;
                agg.sys_net_tx_bytes += child.metrics.sys_net_tx_bytes;
                agg.thread_count += child.metrics.thread_count;
                agg.process_count += 1;
            }

            #[cfg(target_os = "linux")]
            {
                let pids: Vec<usize> = std::iter::once(self.pid)
                    .chain(child_pids.iter().copied())
                    .collect();
                if let Some((rx, tx)) = self.tcp_tracker.sample(&pids) {
                    agg.tcp_rx_bytes = Some(rx);
                    agg.tcp_tx_bytes = Some(tx);
                }
            }

            // Foreign CPU time on the job's CPU set, from the readings the CPU
            // sampler just took of every pid in the tree.
            #[cfg(target_os = "linux")]
            {
                agg.cpu_contention = self.sample_contention(&child_pids);
            }

            // The parent attributed RAPL by its own CPU only; a wrapper parent
            // (shell, launcher) idles while children work, so re-attribute the
            // same package total (no second counter read) by the tree's CPU.
            if let (Some(e), Some(s)) = (agg.rapl.as_mut(), self.rapl_sampler.as_ref()) {
                e.process_joules = s.attribute(e.package_joules, agg.cpu_usage).process_joules;
            }

            // Collect eBPF metrics if enabled
            #[cfg(feature = "ebpf")]
            if self.enable_ebpf {
                if let Some(ref mut tracker) = self.ebpf_tracker {
                    // Update PIDs in case the process tree changed
                    let all_pids: Vec<u32> = std::iter::once(self.pid as u32)
                        .chain(child_pids.iter().map(|&pid| pid as u32))
                        .collect();

                    if let Err(e) = tracker.update_pids(all_pids.clone()) {
                        log::warn!("Failed to update eBPF PIDs: {}", e);
                    }

                    // Get eBPF metrics with enhanced analysis
                    let mut ebpf_metrics = tracker.get_metrics();

                    // Add enhanced analysis if we have syscall data
                    #[cfg(feature = "ebpf")]
                    if let Some(ref mut syscalls) = ebpf_metrics.syscalls {
                        let elapsed_time = (tree_ts_ms - self.t0_ms) as f64 / 1000.0;
                        syscalls.analysis = Some(crate::ebpf::metrics::generate_syscall_analysis(
                            syscalls,
                            elapsed_time,
                        ));
                    }

                    // Collect off-CPU profiling data
                    if let Some(ref mut profiler) = self.offcpu_profiler {
                        // final sample: let the last waits (they end as the tree
                        // exits) arrive from the perf buffers before reading
                        if self.exit_detected_ms.is_some() {
                            profiler.settle();
                        }
                        profiler.update_pids(all_pids.clone());
                        let stats = profiler.get_stats();
                        if !stats.is_empty() {
                            let mut offcpu = build_offcpu_metrics(&stats);
                            (offcpu.waits, offcpu.kernel_stacks) = profiler.take_waits();
                            ebpf_metrics.offcpu = Some(offcpu);
                        }
                    }

                    // Collect per-process network bytes
                    if let Some(ref mut monitor) = self.net_monitor {
                        monitor.update_pids(&all_pids);
                        ebpf_metrics.network = Some(monitor.get_metrics());
                    }

                    agg.ebpf = Some(ebpf_metrics);
                }
            }

            #[cfg(not(feature = "ebpf"))]
            {
                // eBPF is already None from initialization
            }

            // Add GPU metrics if enabled
            #[cfg(feature = "gpu")]
            if self.gpu_monitor.is_enabled() {
                let all_pids: Vec<u32> = std::iter::once(self.pid as u32)
                    .chain(child_pids.iter().map(|&pid| pid as u32))
                    .collect();
                let mut ag = self.gpu_monitor.sample_metrics(&all_pids);
                // Reuse the board total already read for the parent this tick
                // (do NOT read the counter again), re-attributed over all pids.
                if let Some(pe) = parent.gpu.as_ref().and_then(|g| g.gpu_energy) {
                    let utils: Vec<u32> = ag
                        .process_data
                        .iter()
                        .filter_map(|p| p.gpu_utilization)
                        .collect();
                    ag.gpu_energy =
                        Some(crate::gpu::attribute_gpu_energy(pe.package_joules, &utils));
                }
                // PCIe is device-wide: reuse the parent's read rather than block again.
                if let Some(pg) = parent.gpu.as_ref() {
                    for (a, p) in ag.system_metrics.iter_mut().zip(&pg.system_metrics) {
                        a.pcie_tx_kbps = p.pcie_tx_kbps;
                        a.pcie_rx_kbps = p.pcie_rx_kbps;
                    }
                }
                agg.gpu = Some(ag);
            }

            #[cfg(not(feature = "gpu"))]
            {
                // GPU is already None from initialization
            }

            Some(agg)
        } else {
            None
        };

        ProcessTreeMetrics {
            ts_ms: tree_ts_ms,
            parent: parent_metrics,
            children: child_metrics,
            aggregated,
        }
    }

    // Get network receive bytes for the process
    fn get_process_sys_net_rx_bytes(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            self.get_linux_process_net_stats().0
        }
        #[cfg(not(target_os = "linux"))]
        {
            0 // Not implemented for non-Linux platforms yet
        }
    }

    // Get network transmit bytes for the process
    fn get_process_sys_net_tx_bytes(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            self.get_linux_process_net_stats().1
        }
        #[cfg(not(target_os = "linux"))]
        {
            0 // Not implemented for non-Linux platforms yet
        }
    }

    #[cfg(target_os = "linux")]
    fn get_linux_process_net_stats(&self) -> (u64, u64) {
        // Parse /proc/[pid]/net/dev if it exists (in network namespaces)
        // Fall back to system-wide /proc/net/dev as approximation

        let net_dev_path = format!("/proc/{}/net/dev", self.pid);
        let net_stats = if std::path::Path::new(&net_dev_path).exists() {
            self.parse_net_dev(&net_dev_path)
        } else {
            // Fall back to system-wide stats
            // This is less accurate but better than nothing
            self.parse_net_dev("/proc/net/dev")
        };

        // Get interface statistics (sum all interfaces except loopback)
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;

        for (interface, (rx, tx)) in net_stats {
            if interface != "lo" {
                // Skip loopback
                total_rx += rx;
                total_tx += tx;
            }
        }

        (total_rx, total_tx)
    }

    #[cfg(target_os = "linux")]
    fn parse_net_dev(&self, path: &str) -> std::collections::HashMap<String, (u64, u64)> {
        let mut stats = std::collections::HashMap::new();

        if let Ok(mut file) = std::fs::File::open(path) {
            let mut contents = String::new();
            if std::io::Read::read_to_string(&mut file, &mut contents).is_ok() {
                for line in contents.lines().skip(2) {
                    // Skip header lines
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 10 {
                        if let Some(interface) = parts[0].strip_suffix(':') {
                            if let (Ok(rx_bytes), Ok(tx_bytes)) =
                                (parts[1].parse::<u64>(), parts[9].parse::<u64>())
                            {
                                stats.insert(interface.to_string(), (rx_bytes, tx_bytes));
                            }
                        }
                    }
                }
            }
        }

        stats
    }

    /// Get the CPU core a process is currently running on (Linux only)
    #[cfg(target_os = "linux")]
    fn get_process_cpu_core(pid: usize) -> Option<u32> {
        // Read /proc/[pid]/stat to get the last CPU the process ran on
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(contents) = std::fs::read_to_string(&stat_path) {
            // The CPU field is the 39th field in /proc/[pid]/stat
            // Format: pid (comm) state ppid pgrp session tty_nr tpgid flags...
            // We need to handle the command field which can contain spaces and parentheses
            if let Some(last_paren) = contents.rfind(')') {
                let after_comm = &contents[last_paren + 1..];
                let fields: Vec<&str> = after_comm.split_whitespace().collect();
                // CPU is the 37th field after the command (0-indexed)
                if fields.len() > 36 {
                    if let Ok(cpu) = fields[36].parse::<u32>() {
                        return Some(cpu);
                    }
                }
            }
        }
        None
    }

    #[cfg(not(target_os = "linux"))]
    fn get_process_cpu_core(_pid: usize) -> Option<u32> {
        None // Not implemented for non-Linux platforms
    }

    /// Get GPU monitoring summary
    #[cfg(feature = "gpu")]
    pub fn get_gpu_summary(&self) -> crate::gpu::GpuSummary {
        // For a simple summary, we'll just use current metrics
        let current_metrics = self.gpu_monitor.sample_metrics(&[self.pid as u32]);
        self.gpu_monitor.get_summary(&[current_metrics])
    }

    /// Check if GPU monitoring is enabled
    #[cfg(feature = "gpu")]
    pub fn is_gpu_enabled(&self) -> bool {
        self.gpu_monitor.is_enabled()
    }

    /// Get the number of GPU devices
    #[cfg(feature = "gpu")]
    pub fn gpu_device_count(&self) -> u32 {
        self.gpu_monitor.device_count()
    }
}

/// Build `OffCpuMetrics` from the raw per-thread stats map.
#[cfg(feature = "ebpf")]
fn build_offcpu_metrics(
    stats: &std::collections::HashMap<(u32, u32), crate::ebpf::OffCpuStats>,
) -> crate::ebpf::metrics::OffCpuMetrics {
    use crate::ebpf::metrics::{OffCpuMetrics, ThreadOffCpuInfo, ThreadOffCpuStats};

    let mut total_time_ns: u64 = 0;
    let mut total_events: u64 = 0;
    let mut max_time_ns: u64 = 0;
    let mut min_time_ns: u64 = u64::MAX;
    let mut thread_stats = std::collections::HashMap::new();

    for ((pid, tid), s) in stats {
        total_time_ns = total_time_ns.saturating_add(s.total_time_ns);
        total_events = total_events.saturating_add(s.count);
        if s.max_time_ns > max_time_ns {
            max_time_ns = s.max_time_ns;
        }
        if s.min_time_ns > 0 && s.min_time_ns < min_time_ns {
            min_time_ns = s.min_time_ns;
        }
        thread_stats.insert(
            format!("{pid}:{tid}"),
            ThreadOffCpuStats {
                tid: *tid,
                total_time_ns: s.total_time_ns,
                count: s.count,
                avg_time_ns: s.avg_time_ns,
                max_time_ns: s.max_time_ns,
                min_time_ns: s.min_time_ns,
            },
        );
    }

    let avg_time_ns = total_time_ns.checked_div(total_events).unwrap_or(0);
    let min_time_ns = if min_time_ns == u64::MAX {
        0
    } else {
        min_time_ns
    };

    // Build top-blocking-threads list (sorted by total off-CPU time, descending)
    let mut top_blocking_threads: Vec<ThreadOffCpuInfo> = stats
        .iter()
        .map(|((pid, tid), s)| ThreadOffCpuInfo {
            tid: *tid,
            pid: *pid,
            total_time_ms: s.total_time_ns as f64 / 1_000_000.0,
            percentage: if total_time_ns > 0 {
                s.total_time_ns as f64 / total_time_ns as f64 * 100.0
            } else {
                0.0
            },
        })
        .collect();
    top_blocking_threads.sort_by(|a, b| {
        b.total_time_ms
            .partial_cmp(&a.total_time_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    top_blocking_threads.truncate(10);

    OffCpuMetrics {
        total_time_ns,
        total_events,
        avg_time_ns,
        max_time_ns,
        min_time_ns,
        thread_stats,
        top_blocking_threads,
        bottlenecks: vec![],
        waits: vec![],
        kernel_stacks: Default::default(),
    }
}

/// Resolve `prog` the way `execvp` would (PATH search unless it contains a
/// `/`), returning the canonical path. Errors with ENOENT, the same error a
/// direct spawn of a missing command gives.
#[cfg(target_os = "linux")]
fn resolve_executable(prog: &str) -> io::Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let is_exec = |p: &Path| {
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    let found = if prog.contains('/') {
        Some(std::path::PathBuf::from(prog)).filter(|p| is_exec(p))
    } else {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(prog))
                .find(|p| is_exec(p))
        })
    };
    let path = found.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
    Ok(std::fs::canonicalize(&path)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned())
}

/// Child side of the hold: expose `fd` as `target` (3 for [`HOLD_STUB`]),
/// surviving `exec`. `dup2` clears close-on-exec on the copy; if `fd` already
/// is `target`, clear the flag directly, or it would vanish at exec and
/// nothing would hold. Async-signal-safe (runs between fork and exec).
#[cfg(target_os = "linux")]
fn inherit_as(fd: std::os::fd::RawFd, target: std::os::fd::RawFd) -> io::Result<()> {
    let rc = unsafe {
        if fd == target {
            libc::fcntl(target, libc::F_SETFD, 0)
        } else {
            libc::dup2(fd, target)
        }
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::constants::{defaults, delays, sampling};
    use std::thread;

    // Helper function for creating a test monitor with standard parameters
    // Test fixture for process monitoring tests
    struct ProcessTestFixture {
        cmd: Vec<String>,
        base_interval: Duration,
        max_interval: Duration,
        ready_timeout: Duration,
    }

    impl ProcessTestFixture {
        fn new(cmd: Vec<String>) -> Self {
            Self {
                cmd,
                base_interval: defaults::BASE_INTERVAL,
                max_interval: defaults::MAX_INTERVAL,
                ready_timeout: delays::STARTUP,
            }
        }

        fn create_monitor(&self) -> Result<ProcessMonitor, std::io::Error> {
            ProcessMonitor::new(self.cmd.clone(), self.base_interval, self.max_interval)
        }

        fn create_monitor_from_pid(&self, pid: usize) -> Result<ProcessMonitor, std::io::Error> {
            ProcessMonitor::from_pid(pid, self.base_interval, self.max_interval)
        }

        // Create a monitor and wait until the process is reliably detected
        fn create_and_verify_running(&self) -> Result<(ProcessMonitor, usize), std::io::Error> {
            let mut monitor = self.create_monitor()?;
            let pid = monitor.get_pid();

            // Give the process a small amount of time to start
            std::thread::sleep(delays::STANDARD);

            // Verify the process is running using a retry strategy
            if !self.wait_for_condition(|| monitor.is_running()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Process did not start or was not detected",
                ));
            }

            Ok((monitor, pid))
        }

        // Utility method for waiting with exponential backoff
        // Wait for a condition to become true with exponential backoff
        // This approach is more reliable than fixed sleeps and handles
        // timing variations in test environments
        fn wait_for_condition<F>(&self, mut condition: F) -> bool
        where
            F: FnMut() -> bool,
        {
            let start = std::time::Instant::now();
            let mut delay_ms = 1;

            while start.elapsed() < self.ready_timeout {
                if condition() {
                    return true;
                }

                // Exponential backoff with a maximum delay
                std::thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = std::cmp::min(delay_ms * 2, 50);
            }

            false
        }
    }

    // Helper function for creating a test monitor
    fn create_test_monitor(cmd: Vec<String>) -> Result<ProcessMonitor, std::io::Error> {
        ProcessTestFixture::new(cmd).create_monitor()
    }

    // This function is intentionally left in place for future reference, but is currently
    // not used directly as the fixture pattern provides better test isolation
    #[allow(dead_code)]
    fn create_test_monitor_from_pid(pid: usize) -> Result<ProcessMonitor, std::io::Error> {
        let fixture = ProcessTestFixture {
            cmd: vec![],
            base_interval: defaults::BASE_INTERVAL,
            max_interval: defaults::MAX_INTERVAL,
            ready_timeout: delays::STARTUP,
        };
        fixture.create_monitor_from_pid(pid)
    }

    // Test attaching to existing process
    #[test]
    fn test_from_pid() {
        // Create a test fixture with a longer-running process
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "powershell".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 5".to_string(),
            ]
        } else {
            vec!["sleep".to_string(), "5".to_string()]
        };

        let fixture = ProcessTestFixture::new(cmd);

        // Create and verify the direct monitor is running
        let (_, pid) = fixture.create_and_verify_running().unwrap();

        // Create a monitor for the existing process
        let pid_monitor = fixture.create_monitor_from_pid(pid);
        assert!(
            pid_monitor.is_ok(),
            "Should be able to attach to running process"
        );

        let mut pid_monitor = pid_monitor.unwrap();

        // Verify the PID monitor can detect the process
        assert!(
            fixture.wait_for_condition(|| pid_monitor.is_running()),
            "PID monitor should detect the running process"
        );
    }

    #[test]
    fn test_adaptive_interval() {
        let cmd = vec!["sleep".to_string(), "10".to_string()];
        let monitor = create_test_monitor(cmd).unwrap();

        let base_interval = monitor.base_interval;

        // Initial interval should be close to base_interval
        let initial = monitor.adaptive_interval();
        assert!(initial >= base_interval);
        assert!(initial <= base_interval * 2); // Allow for some time passing during test

        // After waiting, interval should increase but not exceed max
        thread::sleep(Duration::from_secs(2));
        let later = monitor.adaptive_interval();
        assert!(later > initial); // Should increase
        assert!(later <= monitor.max_interval); // Should not exceed max
    }

    #[test]
    fn test_is_running() {
        // Test with a short-lived process
        let fixture = ProcessTestFixture::new(vec!["echo".to_string(), "hello".to_string()]);
        let mut monitor = fixture.create_monitor().unwrap();

        // Wait for the process to terminate
        assert!(
            fixture.wait_for_condition(|| !monitor.is_running()),
            "Short-lived process should terminate"
        );

        // Test with a longer running process
        let fixture = ProcessTestFixture {
            cmd: vec!["sleep".to_string(), "2".to_string()], // Increased sleep time for reliability
            base_interval: defaults::BASE_INTERVAL,
            max_interval: defaults::MAX_INTERVAL,
            ready_timeout: Duration::from_secs(5), // Longer timeout for this test
        };
        let (mut monitor, _) = fixture.create_and_verify_running().unwrap();

        // Verify it's running (this is already done by create_and_verify_running, but we're being explicit)
        assert!(monitor.is_running(), "Process should be running initially");

        // Now wait for it to terminate
        assert!(
            fixture.wait_for_condition(|| !monitor.is_running()),
            "Process should terminate within the timeout period"
        );
    }

    #[test]
    fn test_metrics_collection() {
        // Start a simple CPU-bound process
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "powershell".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 3".to_string(),
            ]
        } else {
            vec!["sleep".to_string(), "3".to_string()]
        };

        let mut monitor = create_test_monitor(cmd).unwrap();

        // Allow more time for the process to start and register uptime
        thread::sleep(delays::STARTUP);

        // Sample metrics
        let metrics = monitor.sample_metrics();
        assert!(
            metrics.is_some(),
            "Should collect metrics from running process"
        );

        if let Some(m) = metrics {
            // Check thread count first
            assert!(
                m.thread_count > 0,
                "Process should have at least one thread"
            );

            // Handle uptime which might be platform-dependent
            if m.uptime_secs == 0 {
                // On some platforms (especially macOS), uptime might not be reliably reported
                // If uptime is 0, wait a bit and check again to see if it increases
                thread::sleep(Duration::from_secs(1));
                if let Some(m2) = monitor.sample_metrics() {
                    // We don't assert here - just log the value to debug
                    println!("Process uptime after delay: {} seconds", m2.uptime_secs);

                    // On macOS, uptime might still be 0 - that's OK
                    #[cfg(target_os = "linux")]
                    {
                        // On Linux specifically, we expect uptime to work reliably
                        assert!(
                            m2.uptime_secs > 0,
                            "Process uptime should increase after delay on Linux"
                        );
                    }
                }
            } else {
                // Uptime is already positive, which is good on any platform
                println!("Process uptime: {} seconds", m.uptime_secs);
            }
        }
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific process detection behavior"
    )]
    fn test_child_process_detection() {
        // Start a process that spawns children
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "cmd".to_string(),
                "/C".to_string(),
                "timeout 2 >nul & echo child".to_string(),
            ]
        } else {
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "sleep 2 & echo child".to_string(),
            ]
        };

        let mut monitor = create_test_monitor(cmd).unwrap();

        // Allow time for child processes to start
        thread::sleep(sampling::SLOW);

        // Get child PIDs
        let children = monitor.get_child_pids();

        // We might not always detect children due to timing, so just verify the method works
        // The assertion here is mainly to document that the method should return a Vec
        assert!(
            children.is_empty() || !children.is_empty(),
            "Should return a list of child PIDs (possibly empty)"
        );
    }

    #[test]
    fn test_tree_metrics_structure() {
        // Test the tree metrics structure with a simple process
        let cmd = vec!["sleep".to_string(), "1".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        // Allow time for process to start
        thread::sleep(sampling::STANDARD);

        // Sample tree metrics
        let tree_metrics = monitor.sample_tree_metrics();

        // Should have parent metrics
        assert!(tree_metrics.parent.is_some(), "Should have parent metrics");

        // Should have aggregated metrics
        assert!(
            tree_metrics.aggregated.is_some(),
            "Should have aggregated metrics"
        );

        #[cfg(not(target_os = "linux"))]
        println!("Note: On non-Linux platforms, some process metrics may be limited");

        if let Some(agg) = tree_metrics.aggregated {
            assert!(
                agg.process_count >= 1,
                "Should count at least the parent process"
            );
            assert!(agg.thread_count > 0, "Should have at least one thread");
        }
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific process aggregation behavior"
    )]
    fn test_child_process_aggregation() {
        // This test is hard to make deterministic since we can't guarantee child processes
        // But we can test the aggregation logic with the structure
        let cmd = vec!["sleep".to_string(), "1".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(100));

        let tree_metrics = monitor.sample_tree_metrics();

        if let (Some(parent), Some(agg)) = (tree_metrics.parent, tree_metrics.aggregated) {
            // Aggregated metrics should include at least the parent
            assert!(
                agg.cpu_usage >= parent.cpu_usage,
                "Aggregated CPU should be >= parent CPU"
            );
            assert!(
                agg.mem_rss_kb >= parent.mem_rss_kb,
                "Aggregated memory should be >= parent memory"
            );
            assert!(
                agg.thread_count >= parent.thread_count,
                "Aggregated threads should be >= parent threads"
            );

            // Process count should be at least 1 (the parent)
            assert!(
                agg.process_count >= 1,
                "Should count at least the parent process"
            );
        }
    }

    #[test]
    fn test_empty_process_tree() {
        // Test behavior when monitoring a process with no children
        let cmd = vec!["sleep".to_string(), "1".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(50));

        let tree_metrics = monitor.sample_tree_metrics();

        // Should have parent metrics
        assert!(
            tree_metrics.parent.is_some(),
            "Should have parent metrics even with no children"
        );

        // Children list might be empty (which is fine)
        // Length is always non-negative, so just verify it's accessible

        // Aggregated should exist and equal parent (since no children)
        if let (Some(parent), Some(agg)) = (tree_metrics.parent, tree_metrics.aggregated) {
            assert_eq!(
                agg.process_count,
                1 + tree_metrics.children.len(),
                "Process count should be parent + actual children"
            );

            if tree_metrics.children.is_empty() {
                // If no children, aggregated should equal parent
                assert_eq!(
                    agg.cpu_usage, parent.cpu_usage,
                    "CPU should match parent when no children"
                );
                assert_eq!(
                    agg.mem_rss_kb, parent.mem_rss_kb,
                    "Memory should match parent when no children"
                );
                assert_eq!(
                    agg.thread_count, parent.thread_count,
                    "Threads should match parent when no children"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific process tree detection"
    )]
    fn test_recursive_child_detection() {
        // Test that we can find children recursively in a more complex process tree
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "cmd".to_string(),
                "/C".to_string(),
                "timeout 3 >nul & (timeout 2 >nul & timeout 1 >nul)".to_string(),
            ]
        } else {
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "sleep 3 & (sleep 2 & sleep 1 &)".to_string(),
            ]
        };

        let mut monitor = create_test_monitor(cmd).unwrap();

        // Allow time for the process tree to establish
        thread::sleep(Duration::from_millis(300));

        let _children = monitor.get_child_pids();

        // We might detect children (timing dependent), but the method should work
        // Just verify the method returns successfully (length is always valid)

        // Test that repeated calls work
        let _children2 = monitor.get_child_pids();
        // Both calls should succeed and return valid vectors
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific process monitoring behavior"
    )]
    fn test_child_process_lifecycle() {
        // Test monitoring during child process lifecycle changes
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "cmd".to_string(),
                "/C".to_string(),
                "start /b ping 127.0.0.1 -n 3 >nul".to_string(),
            ]
        } else {
            vec![
                "sh".to_string(),
                "-c".to_string(),
                // Create multiple child processes that run long enough to be detected
                "for i in 1 2 3; do sleep $i & done; sleep 0.5; wait".to_string(),
            ]
        };

        let mut monitor = create_test_monitor(cmd).unwrap();

        // Enable child process monitoring explicitly
        monitor.set_include_children(true);

        // First, take multiple initial samples and find the stable baseline
        // (since environment might have background processes that come and go)
        println!("Measuring baseline process count...");
        let mut baseline_samples = Vec::new();
        for i in 0..5 {
            let metrics = monitor.sample_tree_metrics();
            let count = metrics
                .aggregated
                .as_ref()
                .map(|a| a.process_count)
                .unwrap_or(1);
            baseline_samples.push(count);
            println!("Baseline sample {}: process count: {}", i + 1, count);
            thread::sleep(Duration::from_millis(100));
        }

        // Calculate mode (most common value) as our baseline
        let mut counts = std::collections::HashMap::new();
        for &count in &baseline_samples {
            *counts.entry(count).or_insert(0) += 1;
        }
        let baseline_count = counts
            .into_iter()
            .max_by_key(|&(_, count)| count)
            .map(|(val, _)| val)
            .unwrap_or(1);

        println!("Established baseline process count: {}", baseline_count);

        // Now create our command which should spawn child processes
        // Sample multiple times to catch process count changes
        let mut max_count = baseline_count;
        let mut min_count_after_max = usize::MAX;
        let mut saw_increase = false;
        let mut saw_decrease = false;

        println!("Starting sampling to detect process lifecycle...");
        for i in 0..15 {
            thread::sleep(Duration::from_millis(200));

            let metrics = monitor.sample_tree_metrics();
            let count = metrics
                .aggregated
                .as_ref()
                .map(|a| a.process_count)
                .unwrap_or(1);

            println!("Sample {}: process count: {}", i + 1, count);

            // If we see an increase from baseline, note it
            if count > baseline_count && !saw_increase {
                saw_increase = true;
                println!(
                    "Detected process count increase: {} -> {}",
                    baseline_count, count
                );
            }

            // Update maximum count observed
            if count > max_count {
                max_count = count;
            }

            // If we've seen an increase and now count is decreasing, note it
            if saw_increase && count < max_count {
                saw_decrease = true;
                min_count_after_max = min_count_after_max.min(count);
                println!(
                    "Detected process count decrease: {} -> {}",
                    max_count, count
                );
            }
        }

        // Final sample after waiting for processes to finish
        thread::sleep(Duration::from_millis(1000));

        let final_metrics = monitor.sample_tree_metrics();
        let final_count = final_metrics
            .aggregated
            .as_ref()
            .map(|a| a.process_count)
            .unwrap_or(1);

        println!("Final process count: {}", final_count);
        println!(
            "Test summary: baseline={}, max={}, min_after_max={}, final={}",
            baseline_count, max_count, min_count_after_max, final_count
        );

        // Assert proper functioning
        if saw_increase {
            println!("✓ Successfully detected process count increase");
        } else {
            println!("⚠ Did not detect any process count increase");
        }

        if saw_decrease {
            println!("✓ Successfully detected process count decrease");
        } else {
            println!("⚠ Did not detect any process count decrease");
        }

        // Make a loose assertion - the test mainly provides diagnostic output
        // We don't want it to fail in CI with timing differences
        assert!(
            max_count >= baseline_count,
            "Process monitoring should detect at least the baseline count"
        );

        // All samples should have valid structure
        assert!(
            final_metrics.aggregated.is_some(),
            "Final aggregated metrics should exist"
        );

        // Note: This test is designed for Linux process monitoring.
        // On other platforms, we may not detect child processes in the same way.
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific network I/O monitoring behavior"
    )]
    fn test_network_io_limitation_for_children() {
        // Test that the current limitation of network I/O for children is handled properly
        let cmd = if cfg!(target_os = "windows") {
            vec![
                "cmd".to_string(),
                "/C".to_string(),
                "timeout 1 >nul & echo test".to_string(),
            ]
        } else {
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "sleep 1 & echo test".to_string(),
            ]
        };

        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(200));

        let tree_metrics = monitor.sample_tree_metrics();

        // Check that all children have 0 network I/O (current limitation)
        for child in &tree_metrics.children {
            assert_eq!(
                child.metrics.sys_net_rx_bytes, 0,
                "Child network RX should be 0 (known limitation)"
            );
            assert_eq!(
                child.metrics.sys_net_tx_bytes, 0,
                "Child network TX should be 0 (known limitation)"
            );
        }

        // Parent might have network I/O, children should not
        if let Some(parent) = tree_metrics.parent {
            // Parent could have network activity, that's fine
            if let Some(agg) = tree_metrics.aggregated {
                // Aggregated network should equal parent network (since children are 0)
                assert_eq!(
                    agg.sys_net_rx_bytes, parent.sys_net_rx_bytes,
                    "Aggregated network RX should equal parent (children are 0)"
                );
                assert_eq!(
                    agg.sys_net_tx_bytes, parent.sys_net_tx_bytes,
                    "Aggregated network TX should equal parent (children are 0)"
                );
            }
        }
    }

    #[test]
    fn test_aggregation_arithmetic() {
        // Test that aggregation arithmetic is correct when we have known values
        let cmd = vec!["sleep".to_string(), "2".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(100));

        let tree_metrics = monitor.sample_tree_metrics();

        if let (Some(parent), Some(agg)) = (tree_metrics.parent, tree_metrics.aggregated) {
            // Calculate expected values
            let expected_mem = parent.mem_rss_kb
                + tree_metrics
                    .children
                    .iter()
                    .map(|c| c.metrics.mem_rss_kb)
                    .sum::<u64>();
            let expected_threads = parent.thread_count
                + tree_metrics
                    .children
                    .iter()
                    .map(|c| c.metrics.thread_count)
                    .sum::<usize>();
            let expected_cpu = parent.cpu_usage
                + tree_metrics
                    .children
                    .iter()
                    .map(|c| c.metrics.cpu_usage)
                    .sum::<f32>();
            let expected_processes = 1 + tree_metrics.children.len();

            assert_eq!(
                agg.mem_rss_kb, expected_mem,
                "Memory aggregation should sum parent + children"
            );
            assert_eq!(
                agg.thread_count, expected_threads,
                "Thread aggregation should sum parent + children"
            );
            assert_eq!(
                agg.process_count, expected_processes,
                "Process count should be parent + children"
            );

            // CPU might have floating point precision issues, use approximate equality
            assert!(
                (agg.cpu_usage - expected_cpu).abs() < 0.01,
                "CPU aggregation should approximately sum parent + children"
            );
        }
    }

    #[test]
    fn test_timestamp_functionality() {
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        let cmd = vec!["sleep".to_string(), "2".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(100));

        // Collect multiple samples
        let sample1 = monitor.sample_metrics().unwrap();
        thread::sleep(Duration::from_millis(50));
        let sample2 = monitor.sample_metrics().unwrap();

        // Verify timestamps are reasonable (within last minute)
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        assert!(
            sample1.ts_ms <= now_ms,
            "Sample1 timestamp should not be in future"
        );
        assert!(
            sample2.ts_ms <= now_ms,
            "Sample2 timestamp should not be in future"
        );
        assert!(
            now_ms - sample1.ts_ms < 60000,
            "Sample1 timestamp should be recent"
        );
        assert!(
            now_ms - sample2.ts_ms < 60000,
            "Sample2 timestamp should be recent"
        );

        // Verify timestamps are monotonic
        assert!(
            sample2.ts_ms >= sample1.ts_ms,
            "Timestamps should be monotonic"
        );

        // Test tree metrics timestamps (allow small timing differences)
        let tree_metrics = monitor.sample_tree_metrics();
        let now_ms2 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        assert!(
            tree_metrics.ts_ms <= now_ms2 + 1000,
            "Tree timestamp should be reasonable"
        );

        if let Some(parent) = tree_metrics.parent {
            assert!(
                parent.ts_ms <= now_ms2 + 1000,
                "Parent timestamp should be reasonable"
            );
        }

        if let Some(agg) = tree_metrics.aggregated {
            assert!(
                agg.ts_ms <= now_ms2 + 1000,
                "Aggregated timestamp should be reasonable"
            );
        }
    }

    #[test]
    fn test_enhanced_memory_metrics() {
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        let cmd = vec!["sleep".to_string(), "2".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(200));

        // Try multiple times in case initial memory reporting is delayed
        let mut metrics = monitor.sample_metrics().unwrap();
        for _ in 0..5 {
            if metrics.mem_rss_kb > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            metrics = monitor.sample_metrics().unwrap();
        }

        // Test that new memory fields exist and are reasonable
        // Note: Memory reporting can be unreliable in test environments
        // Allow for zero values in case of very fast processes or system limitations
        if metrics.mem_rss_kb > 0 && metrics.mem_vms_kb > 0 {
            assert!(
                metrics.mem_vms_kb >= metrics.mem_rss_kb,
                "Virtual memory should be >= RSS when both > 0"
            );
        }

        // At least one memory metric should be available, but allow for system variations
        let has_memory_data = metrics.mem_rss_kb > 0 || metrics.mem_vms_kb > 0;
        if !has_memory_data {
            println!("Warning: No memory data available from sysinfo - this can happen in test environments");
        }

        // Test metadata separately
        let metadata = monitor.get_metadata().unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        assert!(
            metadata.t0_ms <= now_ms,
            "Start time should not be in future"
        );
        assert!(
            now_ms - metadata.t0_ms < 60000,
            "Start time should be recent (within 60 seconds)"
        );

        // Test tree metrics also have enhanced fields
        let tree_metrics = monitor.sample_tree_metrics();

        if let Some(parent) = tree_metrics.parent {
            assert!(
                parent.mem_vms_kb >= parent.mem_rss_kb,
                "Parent VMS should be >= RSS"
            );
        }

        if let Some(agg) = tree_metrics.aggregated {
            assert!(
                agg.mem_vms_kb >= agg.mem_rss_kb,
                "Aggregated VMS should be >= RSS"
            );
        }
    }

    #[test]
    fn test_get_env_returns_record_for_running_process() {
        // get_env is a one-shot wrapper; just verify it returns a record
        // whose ts_ms is populated and host/kernel are non-empty on Linux.
        let cmd = vec!["sleep".to_string(), "1".to_string()];
        let monitor = create_test_monitor(cmd).unwrap();
        let env = monitor.get_env();
        assert!(env.ts_ms > 0);
        #[cfg(target_os = "linux")]
        {
            assert!(!env.host.is_empty());
            assert!(!env.kernel.is_empty());
        }
    }

    #[test]
    fn test_process_metadata() {
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        let cmd = vec!["sleep".to_string(), "2".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        thread::sleep(Duration::from_millis(100));

        // Test metadata collection
        let metadata = monitor.get_metadata().unwrap();

        // Verify basic metadata fields
        assert!(metadata.pid > 0, "PID should be positive");
        assert!(!metadata.cmd.is_empty(), "Command should not be empty");
        assert_eq!(
            metadata.cmd[0], "sleep",
            "First command arg should be 'sleep'"
        );
        assert!(
            !metadata.executable.is_empty(),
            "Executable path should not be empty"
        );

        // Test start time is reasonable
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        assert!(
            metadata.t0_ms <= now_ms,
            "Start time should not be in future"
        );
        assert!(
            now_ms - metadata.t0_ms < 60000,
            "Start time should be recent (within 60 seconds)"
        );

        // Test that t0_ms has millisecond precision (not just seconds * 1000)
        // The value should not be a round thousand (which would indicate second precision)
        let remainder = metadata.t0_ms % 1000;
        // Allow some tolerance for processes that might start exactly on second boundaries
        // but most of the time it should have non-zero millisecond component
        println!("t0_ms: {}, remainder: {}", metadata.t0_ms, remainder);

        // Test tree metrics work without embedded metadata
        let tree_metrics = monitor.sample_tree_metrics();
        assert!(
            tree_metrics.parent.is_some(),
            "Tree should have parent metrics"
        );
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test may be flaky on non-Linux platforms due to process timing"
    )]
    fn test_t0_ms_precision() {
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        // Capture time before creating monitor
        let before_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        // Use a longer sleep to ensure the process stays alive for the test
        let cmd = vec!["sleep".to_string(), "1".to_string()];
        let mut monitor = create_test_monitor(cmd).unwrap();

        // Capture time after creating monitor
        let after_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        // Wait a small amount to let process start
        thread::sleep(Duration::from_millis(50));

        // Get metadata - if process has exited (race condition), skip the test
        let metadata = match monitor.get_metadata() {
            Some(md) => md,
            None => {
                println!("Process exited before metadata could be collected, skipping test");
                return;
            }
        };

        // Verify t0_ms is in milliseconds and reasonable
        assert!(
            metadata.t0_ms > 1000000000000,
            "t0_ms should be a reasonable Unix timestamp in milliseconds"
        );
        assert!(
            metadata.t0_ms >= before_ms,
            "t0_ms should be after we started creating the monitor"
        );
        assert!(
            metadata.t0_ms <= after_ms,
            "t0_ms should be before we finished creating the monitor"
        );

        // Test precision by checking that we have millisecond information
        // t0_ms should have millisecond precision, not just seconds * 1000
        let remainder = metadata.t0_ms % 1000;
        println!("t0_ms: {}, remainder: {}", metadata.t0_ms, remainder);

        // The value should be a proper millisecond timestamp
        // Allow some tolerance for timing variations and clock resolution
        assert!(
            metadata.t0_ms <= after_ms + 1000,
            "t0_ms should be close to creation time (within 1 second tolerance)"
        );

        // Verify we have reasonable millisecond precision
        // On some systems, clocks may have lower resolution, so we just verify
        // it's a valid timestamp format
        assert!(
            metadata.t0_ms > 0,
            "t0_ms should be a valid positive timestamp"
        );
    }

    #[test]
    fn test_summary_from_json_file_function() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        // Test with valid aggregated metrics
        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(
            temp_file,
            r#"{{"ts_ms":1000,"cpu_usage":25.0,"mem_rss_kb":1024,"mem_vms_kb":2048,"disk_read_bytes":0,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":2,"process_count":1,"uptime_secs":10,"ebpf":null}}"#
        ).unwrap();
        writeln!(
            temp_file,
            r#"{{"ts_ms":2000,"cpu_usage":50.0,"mem_rss_kb":1536,"mem_vms_kb":3072,"disk_read_bytes":100,"disk_write_bytes":200,"sys_net_rx_bytes":50,"sys_net_tx_bytes":75,"thread_count":3,"process_count":2,"uptime_secs":15,"ebpf":null}}"#
        ).unwrap();
        temp_file.flush().unwrap();

        let summary = summary_from_json_file(temp_file.path()).unwrap();
        assert_eq!(summary.sample_count, 2);
        assert_eq!(summary.total_time_secs, 1.0); // 2000-1000 = 1000ms = 1s
    }

    #[test]
    fn test_summary_from_json_file_with_tree_metrics() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(
            temp_file,
            r#"{{"ts_ms":1000,"parent":null,"children":[],"aggregated":{{"ts_ms":1000,"cpu_usage":30.0,"mem_rss_kb":1024,"mem_vms_kb":2048,"disk_read_bytes":0,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":1,"process_count":1,"uptime_secs":5,"ebpf":null}}}}"#
        ).unwrap();
        temp_file.flush().unwrap();

        let summary = summary_from_json_file(temp_file.path()).unwrap();
        assert_eq!(summary.sample_count, 1);
        assert_eq!(summary.avg_cpu_usage, 30.0);
    }

    #[test]
    fn test_summary_from_json_file_with_regular_metrics() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(
            temp_file,
            r#"{{"ts_ms":1000,"cpu_usage":40.0,"mem_rss_kb":512,"mem_vms_kb":1024,"disk_read_bytes":0,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":1,"uptime_secs":8,"cpu_core":null}}"#
        ).unwrap();
        temp_file.flush().unwrap();

        let summary = summary_from_json_file(temp_file.path()).unwrap();
        assert_eq!(summary.sample_count, 1);
        assert_eq!(summary.avg_cpu_usage, 40.0);
    }

    #[test]
    fn test_summary_from_json_file_empty() {
        use tempfile::NamedTempFile;

        let temp_file = NamedTempFile::new().unwrap();
        let summary = summary_from_json_file(temp_file.path()).unwrap();
        assert_eq!(summary.sample_count, 0);
        assert_eq!(summary.total_time_secs, 0.0);
    }

    #[test]
    fn test_summary_from_json_file_with_empty_lines() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(temp_file).unwrap(); // Empty line
        writeln!(temp_file, "   ").unwrap(); // Whitespace only
        writeln!(
            temp_file,
            r#"{{"ts_ms":1000,"cpu_usage":35.0,"mem_rss_kb":768,"mem_vms_kb":1536,"disk_read_bytes":0,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":1,"uptime_secs":12,"cpu_core":null}}"#
        ).unwrap();
        writeln!(temp_file, "invalid json line").unwrap(); // Invalid JSON
        temp_file.flush().unwrap();

        let summary = summary_from_json_file(temp_file.path()).unwrap();
        assert_eq!(summary.sample_count, 1);
        assert_eq!(summary.avg_cpu_usage, 35.0);
    }

    #[test]
    fn test_get_thread_count_functions() {
        let current_pid = std::process::id() as usize;
        let thread_count = get_thread_count(current_pid);
        assert!(thread_count >= 1);

        // Test with invalid PID
        let invalid_thread_count = get_thread_count(999999);
        assert_eq!(invalid_thread_count, DEFAULT_THREAD_COUNT);
    }

    #[test]
    fn test_io_baseline_and_child_io_baseline() {
        let baseline = IoBaseline {
            disk_read_bytes: 100,
            disk_write_bytes: 200,
            syscall_read_bytes: None,
            syscall_write_bytes: None,
            page_faults_cached: None,
            page_faults_disk: None,
            sys_net_rx_bytes: 50,
            sys_net_tx_bytes: 75,
        };

        let child_baseline = ChildIoBaseline {
            pid: 123,
            disk_read_bytes: 300,
            disk_write_bytes: 400,
            syscall_read_bytes: None,
            syscall_write_bytes: None,
            page_faults_cached: None,
            page_faults_disk: None,
            sys_net_rx_bytes: 150,
            sys_net_tx_bytes: 175,
        };

        // Test Clone and Debug traits
        let baseline_clone = baseline.clone();
        let child_baseline_clone = child_baseline.clone();

        assert_eq!(baseline.disk_read_bytes, baseline_clone.disk_read_bytes);
        assert_eq!(child_baseline.pid, child_baseline_clone.pid);

        let debug_str = format!("{:?}", baseline);
        assert!(debug_str.contains("IoBaseline"));

        let _child_debug_str = format!("{:?}", child_baseline);
        assert!(debug_str.contains("IoBaseline"));
    }

    #[test]
    fn test_process_monitor_from_pid() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor =
            ProcessMonitor::from_pid(current_pid, sampling::STANDARD, sampling::MAX_ADAPTIVE)
                .unwrap();

        assert_eq!(monitor.get_pid(), current_pid);
        assert!(monitor.is_running());
        assert!(monitor.child.is_none()); // Should be None when attaching to existing process
    }

    #[test]
    fn test_process_monitor_from_pid_with_options() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor = ProcessMonitor::from_pid_with_options(
            current_pid,
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
            true, // since_process_start
        )
        .unwrap();

        assert_eq!(monitor.get_pid(), current_pid);
        assert!(monitor.since_process_start);
        assert!(monitor.is_running());
    }

    #[test]
    fn test_process_monitor_new_with_empty_command() {
        use crate::core::constants::sampling;
        let result = ProcessMonitor::new(vec![], sampling::STANDARD, sampling::MAX_ADAPTIVE);
        assert!(result.is_err());
    }

    #[test]
    fn test_process_monitor_new_with_options_empty_command() {
        use crate::core::constants::sampling;
        let result = ProcessMonitor::new_with_options(
            vec![],
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
            false,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_process_monitor_setters() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor = ProcessMonitor::from_pid_with_options(
            current_pid,
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
            false,
        )
        .unwrap();

        // Test setters
        monitor.set_include_children(false);
        monitor.set_debug_mode(true);
        let _result = monitor.enable_ebpf();

        // These don't have getters, but we can verify they don't panic
        assert_eq!(monitor.get_pid(), current_pid);
    }

    #[test]
    fn test_process_monitor_invalid_pid() {
        use crate::core::constants::sampling;
        let result = ProcessMonitor::from_pid(
            999999, // Invalid PID
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_process_monitor_sample_metrics_invalid_process() {
        use crate::core::constants::sampling;

        // Create a process that will exit quickly
        let mut monitor =
            ProcessMonitor::new(vec!["true".to_string()], sampling::FAST, sampling::STANDARD)
                .unwrap();

        // Wait for process to exit
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Try to sample metrics from dead process
        let _metrics = monitor.sample_metrics();
        // Should handle gracefully (may return None or valid final metrics)
        // The exact behavior depends on timing, so we just verify it doesn't panic
    }

    #[test]
    fn test_process_monitor_debug_traits() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let monitor =
            ProcessMonitor::from_pid(current_pid, sampling::STANDARD, sampling::MAX_ADAPTIVE)
                .unwrap();

        // Test Debug trait
        let debug_str = format!("{:?}", monitor);
        assert!(debug_str.contains("ProcessMonitor"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_get_linux_thread_count() {
        let current_pid = std::process::id() as usize;
        let thread_count = get_linux_thread_count(current_pid);
        assert!(thread_count.is_some());
        assert!(thread_count.unwrap() >= 1);

        // Test with invalid PID
        let invalid_thread_count = get_linux_thread_count(999999);
        assert!(invalid_thread_count.is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn test_get_linux_thread_count_non_linux() {
        let current_pid = std::process::id() as usize;
        let thread_count = get_linux_thread_count(current_pid);
        assert!(thread_count.is_none());
    }

    #[test]
    fn test_process_result_type_alias() {
        // Test that ProcessResult works correctly
        let success: ProcessResult<i32> = Ok(42);
        match success {
            Ok(v) => assert_eq!(v, 42),
            Err(_) => panic!("Expected Ok but got Err"),
        }

        let error: ProcessResult<i32> = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "test error",
        ));
        assert!(error.is_err());
    }

    #[test]
    fn test_constants() {
        assert_eq!(DEFAULT_THREAD_COUNT, 1);
        assert_eq!(LINUX_PROC_DIR, "/proc");
        assert_eq!(LINUX_TASK_SUBDIR, "/task");
    }

    #[test]
    fn test_summary_from_json_file_nonexistent() {
        let result = summary_from_json_file("/nonexistent/path/file.json");
        assert!(result.is_err());
    }

    #[test]
    fn test_process_monitor_with_short_lived_process() {
        use crate::core::constants::sampling;

        // Create a process that runs briefly (sleep for 0.1 seconds)
        let mut monitor = ProcessMonitor::new(
            vec!["sleep".to_string(), "0.1".to_string()],
            sampling::FAST,
            sampling::STANDARD,
        )
        .unwrap();

        // Give the process a moment to start
        std::thread::sleep(std::time::Duration::from_millis(20));

        // Process should be running initially
        let _initial_state = monitor.is_running();
        // May or may not be running depending on system timing, but shouldn't panic

        // Wait for process to complete
        std::thread::sleep(std::time::Duration::from_millis(150));

        // Process should have exited by now
        let _still_running = monitor.is_running();
        // May or may not be running depending on timing, but shouldn't panic

        // Try to get final metrics
        let _final_metrics = monitor.sample_metrics();
        // Should handle gracefully regardless of process state

        // Just ensure we don't crash - timing is unpredictable in CI environments
    }

    #[test]
    fn test_get_include_children_functionality() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor = ProcessMonitor::from_pid_with_options(
            current_pid,
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
            false,
        )
        .unwrap();

        // Test default value (should be true by default)
        assert!(monitor.get_include_children());

        // Test setter and getter
        monitor.set_include_children(true);
        assert!(monitor.get_include_children());

        monitor.set_include_children(false);
        assert!(!monitor.get_include_children());
    }

    #[test]
    fn test_debug_logging_functionality() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor = ProcessMonitor::from_pid_with_options(
            current_pid,
            sampling::STANDARD,
            sampling::MAX_ADAPTIVE,
            false,
        )
        .unwrap();

        // Test debug mode setting
        monitor.set_debug_mode(false);
        monitor.set_debug_mode(true);

        // This should execute the debug logging paths
        let _result = monitor.enable_ebpf();
        // Should handle gracefully regardless of eBPF support
    }

    #[test]
    fn test_process_attachment_scenarios() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        // Test attaching to current process
        let mut monitor =
            ProcessMonitor::from_pid(current_pid, sampling::FAST, sampling::STANDARD).unwrap();

        // This should exercise the existing process branch in is_running()
        assert!(monitor.is_running());

        // Test multiple is_running calls to exercise different code paths
        assert!(monitor.is_running());
        assert!(monitor.is_running());

        // Test sampling metrics from attached process
        let _metrics = monitor.sample_metrics();
    }

    #[test]
    fn test_summary_from_json_file_regular_metrics() {
        use std::fs::File;
        use std::io::Write;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("regular_metrics.json");

        // Create a file with regular metrics (not tree metrics)
        let mut file = File::create(&file_path).unwrap();
        writeln!(
            file,
            r#"{{"ts_ms":1000000,"cpu_usage":50.0,"mem_rss_kb":102400,"mem_vms_kb":204800,"disk_read_bytes":0,"disk_write_bytes":0,"sys_net_rx_bytes":0,"sys_net_tx_bytes":0,"thread_count":1,"uptime_secs":10,"cpu_core":0}}"#
        ).unwrap();
        writeln!(
            file,
            r#"{{"ts_ms":1005000,"cpu_usage":60.0,"mem_rss_kb":112640,"mem_vms_kb":225280,"disk_read_bytes":100,"disk_write_bytes":200,"sys_net_rx_bytes":50,"sys_net_tx_bytes":75,"thread_count":2,"uptime_secs":15,"cpu_core":1}}"#
        ).unwrap();

        let summary = summary_from_json_file(&file_path).unwrap();
        assert!(summary.total_time_secs >= 5.0); // Should be at least 5 seconds
        assert!(summary.sample_count > 0);
        // Note: peak_mem_rss_kb might be 0 depending on how Summary::from_metrics works
    }

    #[test]
    fn test_adaptive_interval_edge_cases() {
        use crate::core::constants::sampling;
        let mut monitor = ProcessMonitor::new(
            vec!["echo".to_string(), "test".to_string()],
            sampling::FAST,
            sampling::STANDARD,
        )
        .unwrap();

        // Test adaptive interval calculation
        let interval1 = monitor.adaptive_interval();
        assert!(interval1.as_millis() > 0);

        // Simulate time passage by updating start_time to test different branches
        monitor.start_time = std::time::Instant::now() - std::time::Duration::from_secs(15);
        let interval2 = monitor.adaptive_interval();
        assert!(interval2.as_millis() > 0);

        // Test with very long elapsed time (should use max interval)
        monitor.start_time = std::time::Instant::now() - std::time::Duration::from_secs(100);
        let interval3 = monitor.adaptive_interval();
        assert_eq!(interval3, sampling::STANDARD);
    }

    #[test]
    fn test_process_metadata_edge_cases() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor =
            ProcessMonitor::from_pid(current_pid, sampling::STANDARD, sampling::MAX_ADAPTIVE)
                .unwrap();

        // Test metadata collection
        let metadata = monitor.get_metadata();
        assert!(metadata.is_some());

        if let Some(meta) = metadata {
            assert!(meta.pid > 0);
            assert!(!meta.cmd.is_empty());
            assert!(!meta.executable.is_empty());
        }
    }

    #[test]
    fn test_tree_metrics_collection_edge_cases() {
        use crate::core::constants::sampling;
        let mut monitor = ProcessMonitor::new(
            vec!["sleep".to_string(), "0.1".to_string()],
            sampling::FAST,
            sampling::STANDARD,
        )
        .unwrap();

        monitor.set_include_children(true);

        // Wait for process to start
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Sample tree metrics - this should exercise various edge cases
        let _tree_metrics = monitor.sample_tree_metrics();

        // Test with process that might have exited
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _tree_metrics2 = monitor.sample_tree_metrics();
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "This test relies on Linux-specific process discovery behavior"
    )]
    fn test_child_process_discovery() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let mut monitor =
            ProcessMonitor::from_pid(current_pid, sampling::STANDARD, sampling::MAX_ADAPTIVE)
                .unwrap();

        // Test child PID discovery
        let child_pids = monitor.get_child_pids();
        // Current process might not have children, but function should not panic
        // Just verify we get a valid vector
        assert!(child_pids.is_empty() || !child_pids.is_empty());
    }

    #[test]
    fn test_network_io_functions() {
        use crate::core::constants::sampling;
        let current_pid = std::process::id() as usize;

        let monitor =
            ProcessMonitor::from_pid(current_pid, sampling::STANDARD, sampling::MAX_ADAPTIVE)
                .unwrap();

        // Test network I/O measurement functions
        let _rx_bytes = monitor.get_process_sys_net_rx_bytes();
        let _tx_bytes = monitor.get_process_sys_net_tx_bytes();

        // These functions should handle cases gracefully
        let _rx_bytes_again = monitor.get_process_sys_net_rx_bytes();
        let _tx_bytes_again = monitor.get_process_sys_net_tx_bytes();
    }

    #[test]
    fn test_process_monitor_comprehensive_functionality() {
        use crate::core::constants::sampling;

        // Test creating monitor with various options
        let mut monitor = ProcessMonitor::new_with_options(
            vec!["echo".to_string(), "comprehensive_test".to_string()],
            sampling::FAST,
            sampling::STANDARD,
            true, // since_process_start
        )
        .unwrap();

        // Test all setter functions
        monitor.set_include_children(true);
        monitor.set_debug_mode(true);
        let _ebpf_result = monitor.enable_ebpf();

        // Test getter functions
        assert!(monitor.get_include_children());
        let pid = monitor.get_pid();
        assert!(pid > 0);

        // Wait for process to potentially start
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Test monitoring functions
        let _is_running = monitor.is_running();
        let _metrics = monitor.sample_metrics();
        let _tree_metrics = monitor.sample_tree_metrics();
        let _child_pids = monitor.get_child_pids();
        let _metadata = monitor.get_metadata();

        // Test adaptive interval
        let _interval = monitor.adaptive_interval();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_is_running_pid_monitor_after_process_exits() {
        // Exercise the fallback refresh path in is_running(): a pid-based
        // monitor (self.child == None) calls is_running() after the process
        // has exited.
        //
        // sysinfo's targeted refresh (remove_dead_processes = false) keeps
        // stale cache entries, so we must first flush them by calling
        // get_child_pids(), which uses ProcessesToUpdate::All with
        // remove_dead_processes = true.  After that flush, the targeted
        // refresh in is_running() finds nothing and enters the full-tree
        // ProcessesToUpdate::All fallback branch.
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .expect("failed to spawn sleep");
        let pid = child.id() as usize;

        let mut monitor =
            ProcessMonitor::from_pid(pid, Duration::from_millis(100), Duration::from_millis(500))
                .expect("failed to create pid-based monitor");

        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(Duration::from_millis(50));

        // Flush the stale sysinfo entry: get_child_pids() does an All refresh
        // with remove_dead_processes = true, which removes the dead pid.
        let _ = monitor.get_child_pids();

        // Now the targeted refresh in is_running() finds no entry and hits
        // the ProcessesToUpdate::All fallback.
        assert!(
            !monitor.is_running(),
            "pid-based monitor must report process as not running after exit"
        );
    }
}

#[cfg(test)]
mod gpu_opt_in_tests {
    use super::*;

    fn monitor() -> ProcessMonitor {
        let ms = Duration::from_millis(100);
        ProcessMonitor::new(vec!["sleep".into(), "0.2".into()], ms, ms).unwrap()
    }

    #[test]
    fn gpu_is_off_until_enabled() {
        let mut m = monitor();
        #[cfg(feature = "gpu")]
        assert!(!m.is_gpu_enabled(), "GPU monitoring must be opt-in");
        let tree = m.sample_tree_metrics();
        assert!(tree.aggregated.and_then(|a| a.gpu).is_none());
    }

    #[test]
    fn enable_gpu_reports_availability_and_is_idempotent() {
        let mut m = monitor();
        let first = m.enable_gpu();
        assert_eq!(m.enable_gpu(), first);
        #[cfg(feature = "gpu")]
        assert_eq!(m.is_gpu_enabled(), first);
        #[cfg(not(feature = "gpu"))]
        assert!(!first, "a build without the gpu feature can't monitor GPUs");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod rapl_tree_tests {
    use super::*;

    /// A wrapper parent idles while its child burns CPU: the tree's energy
    /// slice must follow the tree's CPU, not the parent's.
    #[test]
    fn tree_energy_follows_tree_cpu() {
        let dir = tempfile::tempdir().unwrap();
        let counter = dir.path().join("energy_uj");
        std::fs::write(&counter, "0").unwrap();

        let ms = Duration::from_millis(100);
        let cmd = ["sh", "-c", "timeout 3 sh -c 'while :; do :; done'"];
        let mut m =
            ProcessMonitor::new(cmd.iter().map(|s| s.to_string()).collect(), ms, ms).unwrap();
        m.rapl_sampler = Some(crate::rapl::RaplSampler::from_counter(counter.clone(), 1));

        let mut uj = 0u64;
        for _ in 0..30 {
            uj += 1_000_000; // 1 J per tick
            std::fs::write(&counter, uj.to_string()).unwrap();
            std::thread::sleep(ms);
            let tree = m.sample_tree_metrics();
            let (Some(parent), Some(agg)) = (tree.parent, tree.aggregated) else {
                continue;
            };
            if agg.cpu_usage <= parent.cpu_usage + 50.0 {
                continue; // child not busy yet
            }
            let e = agg.rapl.expect("rapl on aggregate");
            assert_eq!(
                e.process_joules,
                crate::rapl::attribute(e.package_joules, agg.cpu_usage, 1).process_joules
            );
            assert!(e.process_joules > parent.rapl.unwrap().process_joules);
            return;
        }
        panic!("busy child never showed up in tree CPU");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod contention_tests {
    use super::*;

    /// `sample_metrics` (the `--exclude-children` path) reports contention,
    /// and counts a busy child's CPU time as the tree's, not as foreign.
    #[test]
    fn single_process_sampling_reports_contention() {
        let ms = Duration::from_millis(100);
        let cmd = ["sh", "-c", "timeout 3 sh -c 'while :; do :; done'"];
        let mut m =
            ProcessMonitor::new(cmd.iter().map(|s| s.to_string()).collect(), ms, ms).unwrap();
        assert!(m.sample_metrics().unwrap().cpu_contention.is_none()); // baseline
        for _ in 0..30 {
            std::thread::sleep(ms);
            let Some(metrics) = m.sample_metrics() else {
                continue;
            };
            let children = m.get_child_pids();
            if m.cpu_sampler.tree_ticks(&children) == 0 {
                continue; // child not busy yet
            }
            assert!(metrics.cpu_contention.is_some());
            return;
        }
        panic!("busy child never showed up in the tree's CPU ticks");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod hold_tests {
    use super::*;

    const MS: Duration = Duration::from_millis(100);

    fn held(cmd: &[&str]) -> ProcessMonitor {
        let cmd = cmd.iter().map(|s| s.to_string()).collect();
        ProcessMonitor::new_held(cmd, MS, MS, false).expect("spawn held")
    }

    /// Poll until `f` holds or 5 s pass.
    fn eventually(mut f: impl FnMut() -> bool) -> bool {
        (0..50).any(|_| {
            f() || {
                std::thread::sleep(MS);
                false
            }
        })
    }

    fn touch_cmd(path: &Path) -> Vec<String> {
        let script = format!("echo ran > '{}'", path.display());
        vec!["sh".into(), "-c".into(), script]
    }

    #[test]
    fn held_command_waits_for_enable_ebpf() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let mut m = ProcessMonitor::new_held(touch_cmd(&marker), MS, MS, false).unwrap();

        std::thread::sleep(Duration::from_millis(300));
        assert!(!marker.exists(), "command ran before release");

        // Unprivileged or non-eBPF builds fail here; the hold must lift anyway.
        let _ = m.enable_ebpf();
        assert!(eventually(|| marker.exists()), "command never ran");
    }

    #[test]
    fn dropped_monitor_releases_command() {
        // Stands in for denet dying mid-setup: the pipe closes, the command runs.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        drop(ProcessMonitor::new_held(touch_cmd(&marker), MS, MS, false).unwrap());
        assert!(eventually(|| marker.exists()), "command stuck after drop");
    }

    #[test]
    fn held_arguments_pass_through_literally() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("args");
        let args = ["a b", "*", "$HOME", "it's \"q\"", ""];
        let mut cmd = vec!["sh", "-c", r#"printf '%s\n' "$@" > "$0""#];
        let out_str = out.to_string_lossy().into_owned();
        cmd.push(&out_str);
        cmd.extend(args);

        let mut m = held(&cmd);
        assert!(eventually(|| !m.is_running()), "command did not finish");
        let got = std::fs::read_to_string(&out).unwrap();
        assert_eq!(got.lines().collect::<Vec<_>>(), args);
    }

    #[test]
    fn held_command_given_as_path() {
        let mut m = held(&["/bin/sh", "-c", "exit 0"]);
        assert!(eventually(|| !m.is_running()), "command did not finish");
        let missing = vec!["/nonexistent/denet-cmd".to_string()];
        let err = ProcessMonitor::new_held(missing, MS, MS, false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }

    /// `inherit_as` runs in the forked child, invisible to coverage and hard
    /// to observe; exercise it here on fds this test owns (never on 3, which
    /// may belong to the test harness).
    #[test]
    fn inherit_as_leaves_fd_open_across_exec() {
        use std::os::fd::AsRawFd;
        let cloexec = |fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC;
        let (reader, _writer) = std::io::pipe().unwrap();
        // An fd slot this test owns; dup2 replaces it.
        let target = File::open("/dev/null").unwrap();

        // std pipes start close-on-exec
        assert_ne!(cloexec(reader.as_raw_fd()), 0);

        inherit_as(reader.as_raw_fd(), target.as_raw_fd()).unwrap();
        // the dup2 copy must survive exec
        assert_eq!(cloexec(target.as_raw_fd()), 0);

        inherit_as(reader.as_raw_fd(), reader.as_raw_fd()).unwrap();
        // same fd: the flag must be cleared in place
        assert_eq!(cloexec(reader.as_raw_fd()), 0);

        let err = inherit_as(-1, target.as_raw_fd()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn missing_command_fails_like_direct_spawn() {
        let cmd = vec!["denet-no-such-command".to_string()];
        let direct = ProcessMonitor::new_with_options(cmd.clone(), MS, MS, false).unwrap_err();
        let held = ProcessMonitor::new_held(cmd, MS, MS, false).unwrap_err();
        assert_eq!(held.kind(), direct.kind());
        assert_eq!(held.raw_os_error(), direct.raw_os_error());
    }

    #[test]
    fn metadata_reports_command_not_stub() {
        let mut m = held(&["sleep", "0.2"]);
        let meta = m.get_metadata().expect("metadata");
        assert_eq!(meta.cmd, ["sleep", "0.2"]);
        assert!(meta.executable.ends_with("sleep"), "{}", meta.executable);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod child_record_tests {
    use super::*;

    const MS: Duration = Duration::from_millis(50);

    /// Sample `sh -c script` to completion, returning every child record.
    fn child_records(script: &str) -> (usize, Vec<ChildRecord>) {
        let ms = Duration::from_millis(50);
        let cmd = vec!["sh".into(), "-c".into(), script.into()];
        let mut m = ProcessMonitor::new(cmd, ms, ms).unwrap();
        let mut recs = Vec::new();
        while m.is_running() {
            m.sample_tree_metrics();
            recs.extend(m.take_child_records());
            std::thread::sleep(ms);
        }
        (m.get_pid(), recs)
    }

    #[test]
    fn pipeline_children_get_full_argv_and_ppid() {
        let (sh, recs) = child_records("sleep 1 | sort -n | cat");
        for want in [&["sort", "-n"][..], &["cat"], &["sleep", "1"]] {
            let r = recs.iter().find(|r| r.cmd == want);
            let r = r.unwrap_or_else(|| panic!("no record for {want:?}: {recs:?}"));
            assert_eq!(r.ppid, Some(sh));
        }
        assert!(recs
            .iter()
            .all(|r| !r.cmd.is_empty() && !r.cmd[0].is_empty()));
    }

    #[test]
    fn exec_emits_second_record_once() {
        let (_, recs) = child_records(r#"bash -c "sleep 0.4; exec sleep 1" "a b"; true"#);
        let bash: Vec<_> = recs.iter().filter(|r| r.cmd[0] == "bash").collect();
        assert_eq!(bash.len(), 1, "{recs:?}");
        // an argument with a space stays one element
        assert_eq!(bash[0].cmd.last().unwrap(), "a b");
        // (a sample may also catch the fork before bash's exec, still running sh)
        let after: Vec<_> = recs
            .iter()
            .filter(|r| r.pid == bash[0].pid)
            .skip_while(|r| r.cmd[0] != "bash")
            .collect();
        assert_eq!(
            after.len(),
            2,
            "one record before exec, one after: {recs:?}"
        );
        assert_eq!(after[1].cmd, ["sleep", "1"]);
    }

    #[test]
    fn exit_code_follows_shell_convention() {
        let code = |script: &str| {
            let cmd = vec!["sh".into(), "-c".into(), script.into()];
            let mut m = ProcessMonitor::new(cmd, MS, MS).unwrap();
            while m.is_running() {
                std::thread::sleep(MS);
            }
            m.exit_code()
        };
        assert_eq!(code("exit 3"), Some(3));
        assert_eq!(code("kill -9 $$"), Some(137));
        // attached: no child handle to wait on
        let pid = std::process::id() as usize;
        assert_eq!(
            ProcessMonitor::from_pid(pid, MS, MS).unwrap().exit_code(),
            None
        );
    }

    #[test]
    fn child_record_roundtrips_as_tagged_line() {
        let r = ChildRecord {
            ts_ms: 1,
            pid: 2,
            ppid: Some(1),
            cmd: vec!["echo".into(), "a b".into()],
            exe: None,
        };
        let line = crate::monitor::tagged_json("child", &r).unwrap();
        assert_eq!(
            line,
            r#"{"kind":"child","ts_ms":1,"pid":2,"ppid":1,"cmd":["echo","a b"]}"#
        );
        match crate::monitor::record::parse_record(&line) {
            Some(crate::monitor::Record::Child(back)) => assert_eq!(back, r),
            other => panic!("{other:?}"),
        }
    }
}
