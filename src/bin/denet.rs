use clap::{Parser, Subcommand};
use colored::Colorize;
#[cfg(feature = "ebpf")]
use denet::ebpf::debug;
use denet::error::Result;
use denet::monitor::{tagged_json, AggregatedMetrics, Metrics, Summary, SummaryGenerator};
use denet::ProcessMonitor;
use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{exit, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tabled::{builder::Builder, settings::Style};

#[path = "denet/tui.rs"]
mod tui;

/// What `--version` prints after the name: the version, then the optional
/// features this binary was built with, e.g. `0.11.1 (features: gpu, ebpf)`.
/// The version stays the second word, for scripts that read it.
fn version() -> &'static str {
    let features: Vec<&str> = [
        cfg!(feature = "gpu").then_some("gpu"),
        cfg!(feature = "ebpf").then_some("ebpf"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let features = if features.is_empty() {
        "none".to_string()
    } else {
        features.join(", ")
    };
    // leaked once per run: clap wants a &'static str
    Box::leak(format!("{} (features: {features})", env!("CARGO_PKG_VERSION")).into_boxed_str())
}

/// Dynamic Explorer of Nested Executions Tool (DENET)
#[derive(Parser, Debug)]
#[clap(author, version = version(), about, long_about = None)]
struct Args {
    /// Output in JSON format
    #[clap(short, long)]
    json: bool,

    /// Write output to file
    #[clap(short, long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Base sampling interval in milliseconds (default: 100)
    #[clap(short, long, default_value = "100")]
    interval: u64,

    /// Maximum sampling interval in milliseconds (default: 1000)
    #[clap(short, long, default_value = "1000")]
    max_interval: u64,

    /// Print new lines instead of updating in place
    #[clap(short, long)]
    no_update: bool,

    /// Maximum duration to monitor in seconds (0 = unlimited)
    #[clap(short, long, default_value = "0")]
    duration: u64,

    /// Show I/O since process start instead of since monitoring start
    #[clap(long)]
    since_process_start: bool,

    /// Exclude child processes from monitoring (monitor only the main process)
    #[clap(long)]
    exclude_children: bool,

    /// Quiet mode: no output to stdout (except with --json)
    #[clap(short, long)]
    quiet: bool,

    /// Enable eBPF profiling (requires root privileges or CAP_BPF capability)
    #[clap(long)]
    enable_ebpf: bool,

    /// Monitor the GPU: NVIDIA via NVML, or Apple Silicon (experimental).
    /// Off by default: loading the NVIDIA driver library costs tens of MB of
    /// memory, so it is only loaded when asked for
    #[clap(long)]
    gpu: bool,

    /// Enable debug mode with verbose output (especially for eBPF diagnostics)
    #[clap(long)]
    debug: bool,

    /// Disable polling - wait until process completion for pure event-driven collection
    #[clap(long)]
    no_polling: bool,

    /// Write a host/NUMA/affinity `env` record before metadata (for reproducibility)
    #[clap(long)]
    write_env: bool,

    /// Live full-screen graphs of the process tree: CPU, memory, disk, TCP
    /// (and GPU with --gpu). Samples every --max-interval; q stops, m changes
    /// the graph style. The command's output goes to a log file, named on exit
    #[clap(long, conflicts_with_all = ["json", "quiet", "no_update", "exclude_children", "no_polling"])]
    tui: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run and monitor a new process
    Run {
        /// Command to run and monitor
        #[clap(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Monitor an existing process by PID
    Attach {
        /// Process ID (PID) to monitor
        #[clap(required = true)]
        pid: usize,
    },

    /// Generate statistics from a previously saved metrics file
    Stats {
        /// Path to the metrics file
        #[clap(required = true)]
        file: PathBuf,
    },

    /// Draw a report (HTML, PNG or SVG) from a saved metrics file
    ///
    /// Runs the Python `denet-report` from `pip install 'denet[report]'` if it
    /// is on PATH, otherwise the same version as this binary through `uvx`.
    /// Every argument is passed on: `denet report --help` shows its options.
    #[command(disable_help_flag = true)]
    Report {
        /// Metrics file, then the report's own options
        #[clap(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Export a saved run's off-CPU stacks, for flamegraph tools
    ///
    /// Prints one folded stack a line (command, kernel frames, milliseconds
    /// waited), the input of inferno, flamegraph.pl and speedscope. Needs a
    /// run recorded with --enable-ebpf. See docs/flamegraphs.md
    Stacks {
        /// Path to the metrics file
        #[clap(required = true)]
        file: PathBuf,
    },
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();

    if let Commands::Report { args } = &args.command {
        return Ok(run_report(args));
    }

    // Fail before starting anything: a run recorded without the eBPF data it
    // was asked for is only found out afterwards. -q must not hide this.
    if args.enable_ebpf
        && !cfg!(feature = "ebpf")
        && !matches!(
            args.command,
            Commands::Stats { .. } | Commands::Stacks { .. }
        )
    {
        eprintln!(
            "Error: --enable-ebpf, but this denet was built without the `ebpf` feature (Linux only). \
             Reinstall with `cargo install denet --features ebpf`, or use a release binary"
        );
        exit(1);
    }

    if let Commands::Stats { file } = &args.command {
        handle_stats_command(file, &args)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Commands::Stacks { file } = &args.command {
        return handle_stacks_command(file, &args);
    }

    // Propagate the monitored command's status so `denet run false` fails.
    let code = handle_monitoring_commands(&args)?;
    Ok(ExitCode::from(code.clamp(0, 255) as u8))
}

/// Hand off to the Python report: `denet-report` on PATH, else this version
/// of it through `uvx`. The report lives in Python only (pandas + Altair).
fn run_report(args: &[String]) -> ExitCode {
    use std::os::unix::process::CommandExt;

    // exec only returns on failure; NotFound means try the next way
    let err = std::process::Command::new("denet-report").args(args).exec();
    if err.kind() != io::ErrorKind::NotFound {
        eprintln!("Error: could not run denet-report: {err}");
        return ExitCode::FAILURE;
    }
    let package = format!("denet[report]=={}", env!("CARGO_PKG_VERSION"));
    let err = std::process::Command::new("uvx")
        .args(["--from", &package, "denet-report"])
        .args(args)
        .exec();
    if err.kind() == io::ErrorKind::NotFound {
        eprintln!(
            "Error: denet report needs the Python package. Either:\n  \
             pip install '{package}'   (puts denet-report on PATH)\n  \
             or install uv (https://docs.astral.sh/uv/) and denet runs it for you"
        );
    } else {
        eprintln!("Error: could not run uvx: {err}");
    }
    ExitCode::FAILURE
}

fn handle_stats_command(file: &PathBuf, args: &Args) -> Result<()> {
    generate_summary_from_file(file, args.json, args.out.as_ref())
}

/// Milliseconds off-CPU per command and kernel stack, one folded stack a line
fn handle_stacks_command(file: &PathBuf, args: &Args) -> Result<ExitCode> {
    let lines = denet::monitor::folded::folded_offcpu(io::BufReader::new(File::open(file)?))?;
    if lines.is_empty() {
        // An empty file would make a flamegraph tool fail with no hint why
        eprintln!(
            "Error: no off-CPU stacks in {}: record the run with --enable-ebpf",
            file.display()
        );
        return Ok(ExitCode::FAILURE);
    }
    let mut out: Box<dyn Write> = match &args.out {
        Some(path) => Box::new(File::create(path)?),
        None => Box::new(io::stdout().lock()),
    };
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Handle monitoring commands (run and attach); returns the process exit code
fn handle_monitoring_commands(args: &Args) -> Result<i32> {
    let file_handles = setup_output_files(args)?;
    if args.tui {
        if !io::stdout().is_terminal() {
            eprintln!("Error: --tui needs stdout to be a terminal");
            exit(1);
        }
        tui::stderr_to_log()?;
    }
    let monitor = create_monitor_from_args(args)?;
    execute_monitoring_with_output(monitor, file_handles, args)
}

/// Output file handles for monitoring
struct OutputHandles {
    out_file: Option<File>,
}

/// Set up output files based on command line arguments
fn setup_output_files(args: &Args) -> Result<OutputHandles> {
    let out_file = args.out.as_ref().map(|path| {
        File::create(path).unwrap_or_else(|err| {
            eprintln!("Error creating output file: {err}");
            exit(1);
        })
    });

    Ok(OutputHandles { out_file })
}

/// Create a ProcessMonitor based on command line arguments
fn create_monitor_from_args(args: &Args) -> Result<ProcessMonitor> {
    match &args.command {
        Commands::Run { command } => create_monitor_for_command(command, args),
        Commands::Attach { pid } => create_monitor_for_pid(*pid, args),
        Commands::Stats { .. } | Commands::Report { .. } | Commands::Stacks { .. } => {
            unreachable!()
        }
    }
}

/// Create monitor for a new command
fn create_monitor_for_command(command: &[String], args: &Args) -> Result<ProcessMonitor> {
    if command.is_empty() {
        eprintln!("Error: Empty command");
        exit(1);
    }

    // The child inherits stdout/stderr, like `time` or `perf stat`; under
    // --json its stdout goes to stderr so ours stays parseable JSONL; under
    // --tui stderr is the log file.
    let child_stdout = if args.json || args.tui {
        io::stderr().into()
    } else {
        std::process::Stdio::inherit()
    };
    match ProcessMonitor::spawn(
        command.to_vec(),
        Duration::from_millis(args.interval),
        Duration::from_millis(args.max_interval),
        args.since_process_start,
        // With eBPF, hold the command until the probes are attached so its
        // first bytes/syscalls are not lost while they load.
        args.enable_ebpf,
        child_stdout,
    ) {
        Ok(monitor) => {
            if args.debug && !args.quiet && !args.json {
                println!("Monitoring process: {}", command.join(" ").cyan());
            }
            Ok(monitor)
        }
        Err(err) => {
            tui::restore_stderr();
            eprintln!("Error starting command: {err}");
            exit(1);
        }
    }
}

/// Create monitor for existing process by PID
fn create_monitor_for_pid(pid: usize, args: &Args) -> Result<ProcessMonitor> {
    match ProcessMonitor::from_pid_with_options(
        pid,
        Duration::from_millis(args.interval),
        Duration::from_millis(args.max_interval),
        args.since_process_start,
    ) {
        Ok(monitor) => {
            if !args.quiet && !args.json {
                println!(
                    "Monitoring existing process with PID: {}",
                    pid.to_string().cyan()
                );
            }
            Ok(monitor)
        }
        Err(err) => {
            tui::restore_stderr();
            eprintln!("Error attaching to process {pid}: {err}");
            exit(1);
        }
    }
}

/// Execute monitoring with output handling
fn execute_monitoring_with_output(
    mut monitor: ProcessMonitor,
    mut file_handles: OutputHandles,
    args: &Args,
) -> Result<i32> {
    // In JSON mode all human-readable UI is suppressed so stdout stays
    // parseable (e.g. piping to jq). Errors still go to stderr.
    let ui_quiet = args.quiet || args.json;

    // Set debug mode if requested
    if args.debug {
        monitor.set_debug_mode(true);
        if !ui_quiet {
            println!("Debug mode enabled - verbose output will be shown");
        }
    }

    // Set debug mode for eBPF if requested
    #[cfg(feature = "ebpf")]
    {
        unsafe {
            debug::set_debug_mode(args.debug);
        }
        if args.debug && !ui_quiet {
            println!("Debug mode enabled for eBPF profiling - verbose output will be shown");
        }
    }

    if args.gpu && !args.quiet {
        match (monitor.enable_gpu(), cfg!(target_os = "macos")) {
            _ if !cfg!(feature = "gpu") => eprintln!("Warning: --gpu ignored: this denet was built without the `gpu` feature. Reinstall with `cargo install denet --features gpu`"),
            (true, true) => eprintln!("Note: Apple Silicon GPU monitoring is experimental"),
            (true, false) => {}
            (false, true) => eprintln!("Warning: --gpu given, but no Apple Silicon GPU could be monitored (no AGXAccelerator)"),
            (false, false) => eprintln!("Warning: --gpu given, but no NVIDIA GPU could be monitored (driver library missing or no device)"),
        }
    } else if args.gpu {
        monitor.enable_gpu();
    }

    // Enable eBPF profiling if requested
    if args.enable_ebpf {
        if let Err(e) = monitor.enable_ebpf() {
            if !args.quiet {
                eprintln!("Warning: Failed to enable eBPF profiling: {e}");
                eprintln!("Hint: Try running with sudo or setting CAP_BPF capability:");
                eprintln!("  sudo setcap cap_bpf+ep target/release/denet");

                if args.debug {
                    eprintln!("\nFor detailed diagnostics, run: cargo run --bin ebpf_diag --features ebpf");
                    eprintln!("(Add --debug flag for even more verbose output)");
                } else {
                    eprintln!("Run with --debug flag for more detailed error information");
                }

                eprintln!("Continuing without eBPF profiling...");
            }
        } else if !ui_quiet {
            println!("eBPF profiling enabled");
        }
    }

    // Setup signal handling for clean shutdown
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let announce_ctrlc = !ui_quiet && !args.tui;

    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        if announce_ctrlc {
            println!("\nReceived Ctrl-C, finishing...");
        }
    })
    .expect("Error setting Ctrl-C handler");

    if !ui_quiet {
        println!("Press Ctrl+C to stop monitoring");
        println!();
    }

    // For in-place updates - use a sophisticated approach
    let mut terminal_width = 80; // Default fallback
    if let Ok((w, _)) = crossterm::terminal::size() {
        terminal_width = w as usize;
    }
    let update_in_place = !args.no_update && !args.json;
    let mut needs_newline_on_exit = false;

    // Progress indicator for in-place updates
    let progress_chars = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let mut progress_index = 0;

    // Variables for collecting results
    let start_time = Instant::now();
    let mut metrics_count = 0;
    let mut results = Vec::new();
    let mut aggregated_metrics: Vec<AggregatedMetrics> = Vec::new();

    // Calculate timeout if duration is specified
    let timeout = if args.duration > 0 {
        Some(Duration::from_secs(args.duration))
    } else {
        None
    };

    // Emit env record first (if requested) — captures host/NUMA/affinity for reproducibility.
    if args.write_env {
        let env_json = tagged_json("env", &monitor.get_env()).unwrap();
        if let Some(file) = &mut file_handles.out_file {
            writeln!(file, "{env_json}")?;
        }
        if args.json {
            println!("{env_json}");
        }
    }

    // Get metadata
    let metadata = monitor.get_metadata();

    // Emit metadata (always for files, only output to console if JSON mode)
    if let Some(metadata_ref) = &metadata {
        let metadata_json = tagged_json("metadata", metadata_ref).unwrap();
        if let Some(file) = &mut file_handles.out_file {
            writeln!(file, "{metadata_json}")?;
        }
        if args.json {
            println!("{metadata_json}");
        }
    }

    // Check for no-polling mode
    if args.no_polling {
        if !ui_quiet {
            println!("🚀 Pure event-driven mode: eBPF collecting syscalls until completion...");
        }

        // Simple wait loop without any output
        while monitor.is_running() && running.load(Ordering::SeqCst) {
            if let Some(timeout_duration) = timeout {
                if start_time.elapsed() >= timeout_duration {
                    if !ui_quiet {
                        println!("\nTimeout reached after {} seconds", args.duration);
                    }
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // Generate final summary
        if !ui_quiet {
            println!("✅ Process completed. Generating comprehensive summary...");
        }

        let final_tree_metrics = monitor.sample_tree_metrics();
        if args.json {
            let json = tagged_json("tree", &final_tree_metrics).unwrap();
            println!("{json}");
        } else if let Some(agg) = final_tree_metrics.aggregated {
            results.push(convert_aggregated_to_metrics(&agg));
            metrics_count = 1;
        }
    } else {
        let mut tui = args.tui.then(|| {
            tui::Tui::new(match &args.command {
                Commands::Run { command } => command.join(" "),
                _ => format!("pid {}", monitor.get_pid()),
            })
        });
        // Regular adaptive polling mode. The sample after exit is detected is
        // the last one: it still reads the exited process's final counters.
        let mut exited = false;
        while !exited && running.load(Ordering::SeqCst) {
            exited = !monitor.is_running();
            // Check timeout
            if let Some(timeout_duration) = timeout {
                if start_time.elapsed() >= timeout_duration {
                    if !ui_quiet && tui.is_none() {
                        println!("\nTimeout reached after {} seconds", args.duration);
                    }
                    break;
                }
            }

            if args.exclude_children {
                // Monitor only the main process
                if let Some(metrics) = monitor.sample_metrics() {
                    metrics_count += 1;

                    // Store metrics for final summary
                    results.push(metrics.clone());

                    // Format and display metrics
                    if args.json {
                        let json = tagged_json("sample", &metrics).unwrap();
                        if let Some(file) = &mut file_handles.out_file {
                            writeln!(file, "{json}")?;
                        }
                        println!("{json}");
                    } else {
                        let formatted = format_metrics(&metrics);
                        if let Some(file) = &mut file_handles.out_file {
                            writeln!(file, "{}", tagged_json("sample", &metrics).unwrap())?;
                        }
                        if !args.quiet {
                            if update_in_place {
                                // Use compact format for in-place updates
                                let formatted_compact = format_metrics_compact(&metrics);
                                let spinner = progress_chars[progress_index % progress_chars.len()];
                                let elapsed = start_time.elapsed().as_secs();
                                print!(
                                    "\r{}\r{} [{}s] {}",
                                    " ".repeat(terminal_width.saturating_sub(1)),
                                    spinner.to_string().cyan(),
                                    elapsed.to_string().bright_black(),
                                    formatted_compact
                                );
                                io::stdout().flush()?;
                                needs_newline_on_exit = true;
                                progress_index += 1;
                            } else {
                                println!("{formatted}");
                            }
                        }
                    }
                }
            } else {
                // Monitor process tree (default behavior)
                let tree_metrics = monitor.sample_tree_metrics();
                // New or exec'd children: one record each, ahead of this sample's tree.
                for child in monitor.take_child_records() {
                    let json = tagged_json("child", &child).unwrap();
                    if let Some(file) = &mut file_handles.out_file {
                        writeln!(file, "{json}")?;
                    }
                    if args.json {
                        println!("{json}");
                    }
                }
                if let Some(agg_metrics) = tree_metrics.aggregated.as_ref() {
                    metrics_count += 1;

                    // Store aggregated metrics for final summary
                    // Convert aggregated metrics to regular metrics for storage compatibility
                    let storage_metrics = convert_aggregated_to_metrics(agg_metrics);
                    results.push(storage_metrics);

                    // Also store for specialized aggregated stats
                    aggregated_metrics.push(agg_metrics.clone());

                    // Format and display tree metrics
                    if args.json {
                        let json = tagged_json("tree", &tree_metrics).unwrap();
                        if let Some(file) = &mut file_handles.out_file {
                            writeln!(file, "{json}")?;
                        }
                        println!("{json}");
                    } else {
                        // Format and display tree metrics with parent and children
                        let formatted = format_aggregated_metrics(agg_metrics);
                        if let Some(file) = &mut file_handles.out_file {
                            writeln!(file, "{}", tagged_json("tree", &tree_metrics).unwrap())?;
                        }
                        if let Some(tui) = tui.as_mut() {
                            tui.update(agg_metrics)?;
                        } else if !args.quiet {
                            if update_in_place {
                                // Use compact format for in-place updates
                                let formatted_compact =
                                    format_aggregated_metrics_compact(agg_metrics);
                                let spinner = progress_chars[progress_index % progress_chars.len()];
                                let elapsed = start_time.elapsed().as_secs();
                                print!(
                                    "\r{}\r{} [{}s] {}",
                                    " ".repeat(terminal_width.saturating_sub(1)),
                                    spinner.to_string().cyan(),
                                    elapsed.to_string().bright_black(),
                                    formatted_compact
                                );
                                io::stdout().flush()?;
                                needs_newline_on_exit = true;
                                progress_index += 1;
                            } else {
                                println!("{formatted}");
                            }
                        }
                    }
                }
            }

            if !exited {
                // The TUI scrolls one dot per sample, so adaptive back-off would
                // slow the scrolling down; it samples at a fixed --max-interval
                // (cheap, like btop's 2 s default; lower it to scroll faster).
                let interval = match tui {
                    Some(_) => Duration::from_millis(args.max_interval),
                    None => monitor.adaptive_interval(),
                };
                match tui.as_mut() {
                    Some(tui) => tui.wait(&mut monitor, interval, &running)?,
                    None => monitor.wait_next_sample(interval),
                }
            }
        }
        drop(tui); // restore the terminal before the summary
    } // End of polling mode else block

    if let Some(exit) = monitor.finish() {
        let json = tagged_json("exit", &exit).unwrap();
        if let Some(file) = &mut file_handles.out_file {
            writeln!(file, "{json}")?;
        }
        if args.json {
            println!("{json}");
        }
    }

    // Calculate summary
    let runtime = start_time.elapsed();

    // Only print if not in quiet/json mode
    if !args.quiet && !args.json {
        // Clean up and ensure we have a newline if we were updating in place
        if needs_newline_on_exit {
            println!();
        }

        println!(
            "\n✅ {} {}",
            "Monitoring complete after".green(),
            format!("{:.1} seconds", runtime.as_secs_f64())
                .cyan()
                .bold()
        );
        println!(
            "📊 {} {}",
            "Collected".green(),
            format!("{metrics_count} metric samples").cyan().bold()
        );

        // If we wrote to a file, print the path
        if let Some(path) = &args.out {
            println!("Results written to {}", path.display().to_string().green());
        }

        // Generate and print summary
        if !results.is_empty() {
            print_summary(&results, runtime.as_secs_f64());
        }
    }

    // Child still running means we stopped early: 130 on Ctrl-C, 124 on
    // --duration timeout (as timeout(1)). Attach has no child: 0.
    let stopped = !running.load(Ordering::SeqCst);
    let exit_code = monitor.exit_code();
    // The TUI hid the command's output: if it failed on its own, show why.
    if let (true, false, Some(code @ 1..)) = (args.tui, stopped, exit_code) {
        tui::print_log_tail(code);
    }
    Ok(match (&args.command, exit_code) {
        (_, Some(code)) => code,
        (Commands::Run { .. }, None) if stopped => 130,
        (Commands::Run { .. }, None) => 124,
        _ => 0,
    })
}

fn color_for_cpu(cpu: f32) -> &'static str {
    if cpu < 10.0 {
        "green"
    } else if cpu < 50.0 {
        "yellow"
    } else {
        "red"
    }
}

fn color_for_mem(mem_mb: f64) -> &'static str {
    if mem_mb < 100.0 {
        "green"
    } else if mem_mb < 500.0 {
        "yellow"
    } else {
        "red"
    }
}

#[cfg(feature = "gpu")]
fn color_for_util(util: u32) -> &'static str {
    if util < 30 {
        "green"
    } else if util < 70 {
        "yellow"
    } else {
        "red"
    }
}

#[allow(clippy::too_many_arguments)]
fn format_base(
    cpu_usage: f32,
    mem_rss_kb: u64,
    thread_count: usize,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
    sys_net_rx_bytes: u64,
    sys_net_tx_bytes: u64,
    uptime_secs: u64,
    process_count: Option<usize>,
    compact: bool,
) -> String {
    let cpu_color = color_for_cpu(cpu_usage);
    let mem_mb = mem_rss_kb as f64 / 1024.0;
    let mem_color = color_for_mem(mem_mb);

    let prefix = match (process_count, compact) {
        (Some(n), false) => format!("Tree ({n} procs): "),
        (Some(n), true) => format!("Tree({n}): "),
        (None, _) => String::new(),
    };

    if compact {
        format!(
            "{prefix}CPU {} | Mem {} | Threads {} | Disk {} rd, {} wr | Sys Net {} rx, {} tx",
            format!("{:.1}%", cpu_usage).color(cpu_color),
            format!("{mem_mb:.0}M").color(mem_color),
            thread_count,
            format_bytes(disk_read_bytes).cyan(),
            format_bytes(disk_write_bytes).cyan(),
            format_bytes(sys_net_rx_bytes).green(),
            format_bytes(sys_net_tx_bytes).green(),
        )
    } else {
        format!(
            "{prefix}CPU: {} | Memory: {} | Threads: {} | Disk: {} rd, {} wr | Sys Net: {} rx, {} tx | Uptime: {}s",
            format!("{:.1}%", cpu_usage).color(cpu_color),
            format!("{mem_mb:.1} MB").color(mem_color),
            thread_count,
            format_bytes(disk_read_bytes).cyan(),
            format_bytes(disk_write_bytes).cyan(),
            format_bytes(sys_net_rx_bytes).green(),
            format_bytes(sys_net_tx_bytes).green(),
            uptime_secs,
        )
    }
}

#[cfg(feature = "gpu")]
fn append_gpu_suffix(base: String, gpu: Option<&denet::gpu::GpuMetrics>, compact: bool) -> String {
    let Some(gpu_metrics) = gpu else { return base };
    if gpu_metrics.has_process_data {
        if let Some(util) = gpu_metrics.max_process_utilization() {
            let mem = gpu_metrics.total_process_memory_usage();
            let color = color_for_util(util);
            if compact {
                return format!("{base} | GPU {}%", format!("{util}").color(color));
            } else {
                let gb = mem as f64 / (1024.0 * 1024.0 * 1024.0);
                return format!(
                    "{base} | GPU: {}%, {gb:.1}GB",
                    format!("{util}").color(color)
                );
            }
        } else if gpu_metrics.total_process_memory_usage() > 0 {
            let mem = gpu_metrics.total_process_memory_usage();
            if compact {
                let mb = mem as f64 / (1024.0 * 1024.0);
                return format!("{base} | GPU {mb:.0}M");
            } else {
                let gb = mem as f64 / (1024.0 * 1024.0 * 1024.0);
                return format!("{base} | GPU: {gb:.1}GB");
            }
        }
    } else if let Some(util) = gpu_metrics.max_system_utilization() {
        let color = color_for_util(util);
        let sep = if compact { "" } else { ":" };
        return format!(
            "{base} | GPU{sep} {}% (sys)",
            format!("{util}").color(color)
        );
    }
    base
}

fn format_metrics(metrics: &Metrics) -> String {
    let base = format_base(
        metrics.cpu_usage,
        metrics.mem_rss_kb,
        metrics.thread_count,
        metrics.disk_read_bytes,
        metrics.disk_write_bytes,
        metrics.sys_net_rx_bytes,
        metrics.sys_net_tx_bytes,
        metrics.uptime_secs,
        None,
        false,
    );
    #[cfg(feature = "gpu")]
    return append_gpu_suffix(base, metrics.gpu.as_ref(), false);
    #[cfg(not(feature = "gpu"))]
    base
}

fn format_metrics_compact(metrics: &Metrics) -> String {
    let base = format_base(
        metrics.cpu_usage,
        metrics.mem_rss_kb,
        metrics.thread_count,
        metrics.disk_read_bytes,
        metrics.disk_write_bytes,
        metrics.sys_net_rx_bytes,
        metrics.sys_net_tx_bytes,
        metrics.uptime_secs,
        None,
        true,
    );
    #[cfg(feature = "gpu")]
    return append_gpu_suffix(base, metrics.gpu.as_ref(), true);
    #[cfg(not(feature = "gpu"))]
    base
}

fn format_aggregated_metrics(metrics: &AggregatedMetrics) -> String {
    let base = format_base(
        metrics.cpu_usage,
        metrics.mem_rss_kb,
        metrics.thread_count,
        metrics.disk_read_bytes,
        metrics.disk_write_bytes,
        metrics.sys_net_rx_bytes,
        metrics.sys_net_tx_bytes,
        metrics.uptime_secs,
        Some(metrics.process_count),
        false,
    );
    #[cfg(feature = "gpu")]
    return append_gpu_suffix(base, metrics.gpu.as_ref(), false);
    #[cfg(not(feature = "gpu"))]
    base
}

fn format_aggregated_metrics_compact(metrics: &AggregatedMetrics) -> String {
    let base = format_base(
        metrics.cpu_usage,
        metrics.mem_rss_kb,
        metrics.thread_count,
        metrics.disk_read_bytes,
        metrics.disk_write_bytes,
        metrics.sys_net_rx_bytes,
        metrics.sys_net_tx_bytes,
        metrics.uptime_secs,
        Some(metrics.process_count),
        true,
    );
    #[cfg(feature = "gpu")]
    return append_gpu_suffix(base, metrics.gpu.as_ref(), true);
    #[cfg(not(feature = "gpu"))]
    base
}

fn convert_aggregated_to_metrics(agg: &AggregatedMetrics) -> Metrics {
    Metrics {
        ts_ms: agg.ts_ms,
        cpu_usage: agg.cpu_usage,
        mem_rss_kb: agg.mem_rss_kb,
        mem_vms_kb: agg.mem_vms_kb,
        disk_read_bytes: agg.disk_read_bytes,
        disk_write_bytes: agg.disk_write_bytes,
        syscall_read_bytes: agg.syscall_read_bytes,
        syscall_write_bytes: agg.syscall_write_bytes,
        page_faults_cached: agg.page_faults_cached,
        page_faults_disk: agg.page_faults_disk,
        sys_net_rx_bytes: agg.sys_net_rx_bytes,
        sys_net_tx_bytes: agg.sys_net_tx_bytes,
        thread_count: agg.thread_count,
        uptime_secs: agg.uptime_secs,
        cpu_core: None,
        gpu: agg.gpu.clone(),
        psi_mem: agg.psi_mem,
        psi_cpu: agg.psi_cpu,
        rapl: agg.rapl,
        cpu_contention: agg.cpu_contention,
        #[cfg_attr(target_os = "linux", allow(clippy::clone_on_copy))]
        perf: agg.perf.clone(),
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1}GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Generate and print a summary from metrics
/// Print a summary of collected metrics
fn summary_rows(summary: &Summary) -> Vec<(&'static str, String)> {
    #[allow(unused_mut)]
    let mut rows = vec![
        (
            "Duration",
            format!("{:.2} seconds", summary.total_time_secs),
        ),
        ("Samples", format!("{}", summary.sample_count)),
        ("Max Processes", format!("{}", summary.max_processes)),
        ("Max Threads", format!("{}", summary.max_threads)),
        (
            "Peak Memory",
            format!("{} MB", (summary.peak_mem_rss_kb as f64 / 1024.0).round()),
        ),
        ("Avg CPU Usage", format!("{:.1}%", summary.avg_cpu_usage)),
        ("Disk Read", format_bytes(summary.total_disk_read_bytes)),
        ("Disk Write", format_bytes(summary.total_disk_write_bytes)),
        (
            "System network Received",
            format_bytes(summary.total_sys_net_rx_bytes),
        ),
        (
            "System network Sent",
            format_bytes(summary.total_sys_net_tx_bytes),
        ),
    ];
    if let (Some(rx), Some(tx)) = (summary.total_tcp_rx_bytes, summary.total_tcp_tx_bytes) {
        rows.push(("TCP bytes received", format_bytes(rx)));
        rows.push(("TCP bytes sent", format_bytes(tx)));
    }

    if let Some(ref mc) = summary.memory_characterization {
        rows.push(("Mem Verdict", mc.verdict.clone()));
        if let Some(ipc) = mc.mean_ipc {
            rows.push(("Mean IPC", format!("{ipc:.2}")));
        }
        if let Some(rate) = mc.llc_miss_rate {
            rows.push(("LLC Miss Rate", format!("{:.1}%", rate * 100.0)));
        }
        if let Some(stall) = mc.backend_stall_ratio {
            rows.push(("Backend Stalls", format!("{:.1}%", stall * 100.0)));
        }
        if let Some(psi) = mc.psi_some_fraction {
            rows.push(("PSI mem-stall samples", format!("{:.1}%", psi * 100.0)));
        }
    }

    if let Some(c) = summary.cpu_contention {
        let v = match c.foreign_cpu_fraction {
            Some(f) => format!("{:.2}% of the job's CPUs", f * 100.0),
            None => "n/a (job not pinned)".to_string(),
        };
        rows.push(("Foreign CPU time", v));
    }

    #[cfg(feature = "gpu")]
    if let Some(ref gpu) = summary.gpu {
        if gpu.enabled {
            rows.push(("GPU Devices", format!("{}", gpu.device_count)));
            // Apple Silicon has unified memory: no total to show.
            let vram = if gpu.total_memory_gb > 0.0 {
                format!(
                    "{:.2} GB / {:.1} GB",
                    gpu.peak_used_memory_gb, gpu.total_memory_gb
                )
            } else {
                format!("{:.2} GB", gpu.peak_used_memory_gb)
            };
            rows.push(("Peak GPU VRAM Used", vram));
            rows.push((
                "Peak GPU Utilization",
                format!("{}%", gpu.max_system_gpu_utilization),
            ));
            if let Some(proc_util) = gpu.max_process_gpu_utilization {
                rows.push(("Peak Process GPU", format!("{}%", proc_util)));
            }
            if let Some(secs) = gpu.process_gpu_seconds {
                rows.push(("Process GPU Time", format!("{secs:.2} s")));
            }
            if let Some(temp) = gpu.max_temperature_c {
                rows.push(("Peak GPU Temperature", format!("{temp} C")));
            }
            if let (Some(tx), Some(rx)) = (gpu.max_pcie_tx_kbps, gpu.max_pcie_rx_kbps) {
                rows.push((
                    "Peak GPU PCIe TX/RX",
                    format!("{:.1} / {:.1} MB/s", tx as f64 / 1024.0, rx as f64 / 1024.0),
                ));
            }
            if gpu.process_memory_usage_gb > 0.0 {
                rows.push((
                    "Process GPU Memory",
                    format!("{:.2} GB", gpu.process_memory_usage_gb),
                ));
            }
        }
    }

    rows
}

fn print_summary_rows(summary: &Summary) {
    let rows = summary_rows(summary);
    let mut builder = Builder::default();
    for (key, val) in &rows {
        builder.push_record([key, val.as_str()]);
    }
    let mut table = builder.build();
    table.with(Style::blank());
    println!("{table}");
}

fn print_summary(metrics: &[Metrics], duration: f64) {
    let summary = Summary::from_metrics(metrics, duration);
    println!("\n{}", "EXECUTION SUMMARY".cyan().bold());
    print_summary_rows(&summary);
}

/// Generate a summary from a JSON file with metrics
fn generate_summary_from_file(
    file_path: &PathBuf,
    json_output: bool,
    out_file: Option<&PathBuf>,
) -> Result<()> {
    if !json_output {
        println!("Generating statistics from file: {}", file_path.display());
    }

    match SummaryGenerator::from_json_file(file_path) {
        Ok(summary) => {
            if json_output {
                let json = serde_json::to_string_pretty(&summary)?;

                // If out file is specified, write JSON to the file
                if let Some(out_path) = out_file {
                    let mut file = File::create(out_path)?;
                    writeln!(file, "{json}")?;
                } else {
                    // Otherwise print to stdout
                    println!("{json}");
                }
            } else {
                // If out file is specified, write human-readable output to the file
                if let Some(out_path) = out_file {
                    let mut file = File::create(out_path)?;
                    writeln!(file, "\n{}", "FILE STATISTICS".bold())?;
                    writeln!(file, "{}", "===============".bold())?;
                    writeln!(file, "Duration: {:.2} seconds", summary.total_time_secs)?;
                    writeln!(file, "Samples: {}", summary.sample_count)?;
                    writeln!(file, "Max processes: {}", summary.max_processes)?;
                    writeln!(file, "Max threads: {}", summary.max_threads)?;
                    writeln!(
                        file,
                        "Peak memory usage: {} MB",
                        (summary.peak_mem_rss_kb as f64 / 1024.0).round()
                    )?;
                    writeln!(file, "Average CPU usage: {:.1}%", summary.avg_cpu_usage)?;
                    writeln!(
                        file,
                        "Total disk read: {}",
                        format_bytes(summary.total_disk_read_bytes)
                    )?;
                    writeln!(
                        file,
                        "Total disk write: {}",
                        format_bytes(summary.total_disk_write_bytes)
                    )?;
                    writeln!(
                        file,
                        "Total network received: {}",
                        format_bytes(summary.total_sys_net_rx_bytes)
                    )?;
                    writeln!(
                        file,
                        "Total network sent: {}",
                        format_bytes(summary.total_sys_net_tx_bytes)
                    )?;
                } else {
                    // Otherwise print to stdout
                    println!("\n{}", "FILE STATISTICS".cyan().bold());
                    print_summary_rows(&summary);
                }
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("Error processing metrics file: {e}");
            Err(e)
        }
    }
}
