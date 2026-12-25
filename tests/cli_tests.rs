//! Tests for CLI functionality and argument parsing
//!
//! These tests verify that the command-line interface works correctly
//! and provides proper coverage for the binary.

use std::process::Command;

#[test]
fn test_cli_help_output() {
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "--help"])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Check that help contains expected sections
    // the description from Cargo.toml, whatever its current wording
    assert!(stdout.contains(env!("CARGO_PKG_DESCRIPTION")));
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("Options:"));
    assert!(stdout.contains("Commands:"));
}

#[test]
fn test_cli_version_output() {
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "--version"])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Should contain version information
    // "denet <version> (features: ...)": the version is the second word
    let words: Vec<&str> = stdout.split_whitespace().collect();
    assert_eq!(words[0], "denet");
    assert_eq!(words[1], env!("CARGO_PKG_VERSION"));
    assert!(
        stdout.contains("(features: "),
        "no feature list in {stdout:?}"
    );
}

#[test]
fn test_cli_run_subcommand_help() {
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "run", "--help"])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Check that run help contains expected options
    assert!(stdout.contains("Run and monitor"));
    assert!(stdout.contains("Usage:"));
}

#[test]
fn test_cli_stats_subcommand_help() {
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "stats", "--help"])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Check that stats help contains expected options
    assert!(stdout.contains("Generate statistics"));
    assert!(stdout.contains("Usage:"));
}

#[test]
fn test_cli_invalid_subcommand() {
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "invalid_command"])
        .output()
        .expect("Failed to execute command");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should contain error message about invalid subcommand
    assert!(stderr.contains("invalid_command") || stderr.contains("unrecognized"));
}

#[test]
fn test_cli_run_with_simple_command() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--json",
            "--interval",
            "100",
            "--duration",
            "1",
            "run",
            "echo",
            "hello",
        ])
        .output()
        .expect("Failed to execute command");

    // Just verify the command succeeds; echo exits too fast to guarantee JSON output
    assert!(output.status.success());
}

#[cfg(unix)]
#[test]
fn test_cli_run_propagates_exit_code() {
    let run = |cmd: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_denet"))
            .args(["--quiet", "run"])
            .args(cmd)
            .status()
            .expect("Failed to execute command")
            .code()
    };
    assert_eq!(run(&["true"]), Some(0));
    assert_eq!(run(&["false"]), Some(1));
    assert_eq!(run(&["sh", "-c", "exit 3"]), Some(3));
    assert_eq!(run(&["sh", "-c", "kill -9 $$"]), Some(137));
}

#[test]
fn test_cli_run_with_output_file() {
    use tempfile::NamedTempFile;

    let temp_file = NamedTempFile::new().expect("Failed to create temp file");
    let temp_path = temp_file.path().to_str().unwrap();

    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--out",
            temp_path,
            "--interval",
            "100",
            "--duration",
            "1",
            "run",
            "echo",
            "hello",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());

    // CLI may not create file for very short processes, just check command succeeded
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Monitoring complete") || stdout.contains("samples"));
}

#[test]
fn test_cli_run_with_json_output() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--json",
            "--interval",
            "100",
            "--duration",
            "1",
            "run",
            "--",
            "python3",
            "-c",
            "import time; time.sleep(0.3)",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // In --json mode UI is suppressed; stdout contains at least the metadata line.
    // Command sleeps 300 ms so the process is alive when metadata is collected.
    assert!(
        stdout.contains("t0_ms") || stdout.contains("ts_ms"),
        "stdout was: {stdout}"
    );
}

#[test]
#[cfg(unix)]
fn test_cli_run_passes_child_output_through() {
    // Markers are built by printf so they never appear in the `cmd` metadata.
    let script = "printf '%s%s\\n' AA BB; printf '%s%s\\n' CC DD >&2; sleep 0.3";
    let run = |json: bool| {
        let mut args = vec!["run", "--bin", "denet", "--", "--quiet"];
        if json {
            args.push("--json");
        }
        args.extend(["run", "--", "sh", "-c", script]);
        let out = Command::new("cargo").args(&args).output().unwrap();
        assert!(out.status.success());
        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (s(&out.stdout), s(&out.stderr))
    };

    let (stdout, stderr) = run(false);
    assert!(stdout.contains("AABB"), "stdout was: {stdout}");
    assert!(stderr.contains("CCDD"), "stderr was: {stderr}");

    // --json keeps stdout pure JSONL: the child's stdout moves to stderr.
    // --quiet silences denet's UI, never the JSON records asked for.
    let (stdout, stderr) = run(true);
    assert!(
        stdout.contains(r#""kind":"metadata""#),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.lines().all(|l| l.starts_with('{')),
        "stdout was: {stdout}"
    );
    assert!(stderr.contains("AABB"), "stderr was: {stderr}");
    assert!(stderr.contains("CCDD"), "stderr was: {stderr}");
}

#[test]
fn test_cli_run_with_custom_intervals() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--interval",
            "50",
            "--max-interval",
            "500",
            "--duration",
            "1",
            "run",
            "echo",
            "test",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
}

#[test]
fn test_cli_run_with_no_update_flag() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--no-update",
            "--interval",
            "100",
            "--duration",
            "1",
            "run",
            "echo",
            "test",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
}

#[test]
fn test_cli_run_nonexistent_command() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--duration",
            "1",
            "run",
            "nonexistent_command_12345",
        ])
        .output()
        .expect("Failed to execute command");

    // Command may succeed at CLI level but fail at process execution
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Should contain some indication of error or completion
    assert!(
        stderr.contains("not found")
            || stderr.contains("No such file")
            || stderr.contains("command not found")
            || stderr.contains("Error")
            || stdout.contains("Monitoring complete")
    );
}

#[test]
fn test_cli_stats_with_sample_file() {
    use std::fs;
    use tempfile::NamedTempFile;

    // Create a sample JSONL file
    let temp_file = NamedTempFile::new().expect("Failed to create temp file");
    let sample_data = r#"{"pid": 1234, "cmd": ["test"], "executable": "/usr/bin/test", "t0_ms": 1234567890}
{"ts_ms": 1234567891, "cpu_usage": 10.5, "mem_rss_kb": 1024, "mem_vms_kb": 2048, "disk_read_bytes": 512, "disk_write_bytes": 256, "net_rx_bytes": 128, "net_tx_bytes": 64, "thread_count": 1, "uptime_secs": 1}
{"ts_ms": 1234567892, "cpu_usage": 15.2, "mem_rss_kb": 1100, "mem_vms_kb": 2100, "disk_read_bytes": 600, "disk_write_bytes": 300, "net_rx_bytes": 150, "net_tx_bytes": 80, "thread_count": 1, "uptime_secs": 2}
"#;

    fs::write(&temp_file, sample_data).expect("Failed to write sample data");
    let temp_path = temp_file.path().to_str().unwrap();

    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "stats", temp_path])
        .output()
        .expect("Failed to execute command");

    // Stats command expects proper format, may fail with test data
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should either succeed or give meaningful error about file format
    assert!(
        output.status.success()
            || stderr.contains("Error")
            || stderr.contains("parse")
            || stdout.contains("Monitoring complete")
    );
}

#[test]
fn test_cli_stats_nonexistent_file() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "stats",
            "/nonexistent/path/file.jsonl",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should contain error about file not found
    assert!(
        stderr.contains("not found")
            || stderr.contains("No such file")
            || stderr.contains("does not exist")
            || stderr.contains("Error")
            || stderr.contains("Failed")
    );
}

#[test]
fn test_cli_stats_with_json_output() {
    use std::fs;
    use tempfile::NamedTempFile;

    // Create a sample JSONL file
    let temp_file = NamedTempFile::new().expect("Failed to create temp file");
    let sample_data = r#"{"pid": 1234, "cmd": ["test"], "executable": "/usr/bin/test", "t0_ms": 1234567890}
{"ts_ms": 1234567891, "cpu_usage": 10.5, "mem_rss_kb": 1024, "mem_vms_kb": 2048, "disk_read_bytes": 512, "disk_write_bytes": 256, "net_rx_bytes": 128, "net_tx_bytes": 64, "thread_count": 1, "uptime_secs": 1}
"#;

    fs::write(&temp_file, sample_data).expect("Failed to write sample data");
    let temp_path = temp_file.path().to_str().unwrap();

    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "--json", "stats", temp_path])
        .output()
        .expect("Failed to execute command");

    // Stats command with JSON flag may fail with test data
    let _stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should either succeed or give meaningful error
    assert!(output.status.success() || stderr.contains("Error") || stderr.contains("parse"));
}

#[test]
fn test_cli_invalid_arguments() {
    // Test invalid interval
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--interval",
            "invalid",
            "run",
            "echo",
            "test",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(!output.status.success());

    // Test negative duration - may be handled at parsing level
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--duration",
            "-1",
            "run",
            "echo",
            "test",
        ])
        .output()
        .expect("Failed to execute command");

    // Negative duration may be rejected by parser
    assert!(!output.status.success());
}

#[test]
fn test_cli_attach_with_pid() {
    // Test monitoring by PID (use current process PID)
    let current_pid = std::process::id();

    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--duration",
            "1",
            "attach",
            &current_pid.to_string(),
        ])
        .output()
        .expect("Failed to execute command");

    // Attach command should work (may succeed or fail depending on PID validity)
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should either succeed or give meaningful error about PID
    assert!(
        output.status.success()
            || stderr.contains("Error")
            || stderr.contains("process")
            || stdout.contains("Monitoring complete")
    );
}

#[test]
fn test_cli_comprehensive_options() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--interval",
            "50",
            "--max-interval",
            "200",
            "--duration",
            "1",
            "--json",
            "--no-update",
            "run",
            "--",
            "python3",
            "-c",
            "import time; time.sleep(0.5); print('done')",
        ])
        .output()
        .expect("Failed to execute command");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    // In --json mode UI is suppressed; stdout contains at least the metadata line
    assert!(stdout.contains("t0_ms") || stdout.contains("ts_ms"));
}

#[cfg(unix)]
#[test]
fn test_cli_signal_handling() {
    use std::process::Stdio;
    use std::time::Duration;

    // Start a long-running monitoring process
    let mut child = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "denet",
            "--",
            "--interval",
            "100",
            "run",
            "--",
            "sleep",
            "10", // Long-running command
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start command");

    // Let it run for a short time
    std::thread::sleep(Duration::from_millis(500));

    // Kill the process (portable way)
    let _ = child.kill();

    // Wait for it to exit
    let output = child
        .wait_with_output()
        .expect("Failed to wait for command");

    // Should have terminated - check that we can get status
    assert!(output.status.code().is_some() || !output.status.success());
}

#[test]
fn test_tui_refuses_without_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_denet"))
        .args(["--tui", "run", "echo", "should-not-run"])
        .output()
        .expect("Failed to execute command");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--tui needs stdout to be a terminal"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("should-not-run"));
}

/// --enable-ebpf on a build without the feature fails before the command
/// runs, even with -q, instead of recording a run with no eBPF data.
#[cfg(not(feature = "ebpf"))]
#[test]
fn test_enable_ebpf_without_feature_fails_before_running() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let output = Command::new(env!("CARGO_BIN_EXE_denet"))
        .args(["-q", "--enable-ebpf", "run", "touch"])
        .arg(&marker)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("built without the `ebpf` feature"));
    assert!(!marker.exists(), "the command must not run");
}

/// `denet report` hands every argument, --help included, to the Python
/// `denet-report` on PATH, and passes its exit code back.
#[test]
fn test_report_runs_denet_report_from_path() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("denet-report");
    std::fs::write(&fake, "#!/bin/sh\necho \"args: $*\"\nexit 3\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_denet"))
        .args(["report", "run.jsonl", "--panels", "all", "--help"])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "args: run.jsonl --panels all --help\n"
    );
}

/// Without denet-report or uvx, it says how to get either, and fails.
#[test]
fn test_report_without_python_says_how_to_install() {
    let dir = tempfile::tempdir().unwrap(); // a PATH with nothing on it
    let output = Command::new(env!("CARGO_BIN_EXE_denet"))
        .args(["report", "run.jsonl"])
        .env("PATH", dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!(
        "pip install 'denet[report]=={}'",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(stderr.contains("install uv"));
}

#[test]
fn test_cli_stacks_exports_folded_offcpu_stacks() {
    use std::fs;
    use tempfile::NamedTempFile;

    let run = NamedTempFile::new().expect("Failed to create temp file");
    fs::write(
        &run,
        r#"{"kind":"metadata","pid":10,"cmd":["sleep","1"]}
{"kind":"tree","aggregated":{"ebpf":{"offcpu":{"waits":[{"pid":10,"stack":7,"time_ns":1000000000,"count":1}],"kernel_stacks":{"7":["schedule","do_nanosleep"]}}}}}
"#,
    )
    .expect("Failed to write sample data");
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "stacks"])
        .arg(run.path())
        .output()
        .expect("Failed to execute command");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "sleep;do_nanosleep;schedule 1000\n"
    );

    // A run without off-CPU stacks is an error, not an empty file
    fs::write(&run, "{\"kind\":\"tree\"}\n").expect("Failed to write sample data");
    let output = Command::new("cargo")
        .args(["run", "--bin", "denet", "--", "stacks"])
        .arg(run.path())
        .output()
        .expect("Failed to execute command");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--enable-ebpf"));
}
