//! Integration tests for trace validation.
//!
//! These tests run the full systing recording pipeline and validate the output.
//! They require root/BPF privileges and are marked as `#[ignore]` by default.
//!
//! Tests are consolidated so that each systing recording is reused by multiple
//! checks, minimizing BPF setup/teardown overhead.
//!
//! To run these tests:
//! ```
//! ./scripts/run-integration-tests.sh trace_validation
//! ```

mod common;

use arrow::array::Array;
use common::workload::{stoppable_workload, wait_until, SLOW_MACHINE_BUDGET};
use common::{
    assert_poll_events_recorded, validate_network_trace, NetnsTestEnv, NetworkTestConfig,
};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use systing::systing_core::{kernel_release_major_minor, needs_classic_tracepoint};
use systing::{
    systing, validate_duckdb, validate_parquet_dir, validate_perfetto_trace, Config, KernelHooks,
};
use tempfile::TempDir;

/// Total recording duration for netns tests (seconds). Workloads loop until
/// teardown, so this only needs to exceed BPF attach latency.
const NETNS_RECORDING_DURATION_SECS: u64 = 10;

/// Recording duration for the basic validation suite (seconds).
/// Set to 4s to give the exit workload time to generate EXIT_DEAD/EXIT_ZOMBIE
/// states during the trace; the workload loops until told to stop, so it
/// overlaps the window regardless of BPF attach latency.
const VALIDATION_SUITE_DURATION_SECS: u64 = 4;

/// Recording duration for the network suite (seconds).
const NETWORK_SUITE_DURATION_SECS: u64 = 3;

/// Read the current process's cgroup v2 path (relative to the cgroup root, e.g.
/// "/system.slice/foo.service") from `/proc/self/cgroup`. Returns `None` on a
/// system without a cgroup v2 unified hierarchy (no `0::` line).
fn current_cgroup_v2_path() -> Option<String> {
    let contents = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    contents
        .lines()
        .find_map(|line| line.strip_prefix("0::").map(|p| p.to_string()))
}

/// Python versions used by pystacks integration tests.
/// Install these via: ./scripts/setup-pystacks.sh
///
/// Per-version tests (test_pystacks_python38 .. test_pystacks_python314)
/// exercise each version individually so failures can be narrowed down.
const PYTHON_38_VERSION: &str = "3.8.20";
const PYTHON_39_VERSION: &str = "3.9.25";
const PYTHON_310_VERSION: &str = "3.10.19";
const PYTHON_311_VERSION: &str = "3.11.14";
const PYTHON_312_VERSION: &str = "3.12.12";
const PYTHON_313_VERSION: &str = "3.13.11";
const PYTHON_314_VERSION: &str = "3.14.6";

/// Get the path to a pyenv-installed Python binary.
///
/// Checks `$PYENV_ROOT/versions/<version>/bin/python<major.minor>` first
/// (works under sudo -E where HOME is reset but PYENV_ROOT is preserved),
/// then falls back to `$HOME/.pyenv/versions/<version>/bin/python<major.minor>`.
/// Returns `None` if the binary is not found (caller decides whether to skip or panic).
fn try_pyenv_python(version: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let short = format!("{}.{}", parts[0], parts[1]);

    // Prefer PYENV_ROOT (preserved by sudo -E even when HOME is reset to /root)
    let pyenv_root = std::env::var("PYENV_ROOT")
        .ok()
        .or_else(|| std::env::var("HOME").ok().map(|h| format!("{h}/.pyenv")))?;

    let path = PathBuf::from(format!("{pyenv_root}/versions/{version}/bin/python{short}"));
    path.exists().then_some(path)
}

/// Get the path to a pyenv-installed Python binary, panicking if not found.
fn pyenv_python(version: &str) -> PathBuf {
    try_pyenv_python(version).unwrap_or_else(|| {
        panic!("Python {version} not found. Install it with: ./scripts/setup-pystacks.sh")
    })
}

/// A Python process running `loop_body` forever. Killed on drop.
struct PythonWorkload {
    child: std::process::Child,
    pid: u32,
}

impl Drop for PythonWorkload {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn a Python process that runs `loop_body` in an infinite loop, blocking
/// until the interpreter has fully initialized and executed one warm-up
/// iteration. Replaces the flaky "spawn, sleep 1s, hope pyenv shim +
/// Py_Initialize finished" pattern. The returned handle kills the child on
/// drop.
fn spawn_python_workload(
    python_bin: impl AsRef<std::ffi::OsStr>,
    dir: &std::path::Path,
    script_name: &str,
    defs: &str,
    loop_body: &str,
) -> PythonWorkload {
    let indent = |s: &str, n| {
        let pad = " ".repeat(n);
        s.lines()
            .map(|l| format!("{pad}{l}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // One warm-up iteration before writing the ready marker: proves the
    // workload is actually executing, not just that the interpreter finished
    // init. Pystacks discovery and the recorder both start only once this
    // fires, so every sample is known-good.
    let script = format!(
        "import sys, time\n\
         {defs}\n\
         if __name__ == \"__main__\":\n\
         {warmup}\n    \
             with open(sys.argv[1], \"w\") as f:\n        \
                 f.write(\"ready\")\n    \
             while True:\n\
         {body}\n",
        warmup = indent(loop_body, 4),
        body = indent(loop_body, 8),
    );
    let script_path = dir.join(script_name);
    std::fs::write(&script_path, &script).expect("write python script");
    let ready_marker = dir.join(format!("{script_name}.ready"));
    let _ = std::fs::remove_file(&ready_marker);

    let mut child = std::process::Command::new(python_bin)
        .arg(&script_path)
        .arg(&ready_marker)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python");
    let pid = child.id();

    // No fixed estimate here: the warm-up iteration is real work (some tests
    // burn tens of millions of bytecodes) and scales with machine speed.
    wait_until("python ready marker", || {
        if let Ok(Some(status)) = child.try_wait() {
            let mut stderr = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut e, &mut stderr);
            }
            panic!("python exited before ready: {status:?}\nstderr:\n{stderr}");
        }
        ready_marker.exists()
    });
    PythonWorkload { child, pid }
}

/// Scan a stack.parquet file for Python symbols and a specific target function name.
/// Returns `(found_python_symbols, found_target_function)`.
fn find_python_symbols_in_parquet(
    parquet_path: &std::path::Path,
    target_function: &str,
) -> (bool, bool) {
    use arrow::array::ListArray;
    use arrow::array::StringArray;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let file = std::fs::File::open(parquet_path).expect("Failed to open stack.parquet");
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
    let reader = builder.build().expect("Failed to build reader");

    let mut found_python_symbols = false;
    let mut found_target_function = false;

    for batch_result in reader {
        let batch = batch_result.expect("Failed to read batch");

        if let Some(frame_names_col) = batch.column_by_name("frame_names") {
            let list_array = frame_names_col
                .as_any()
                .downcast_ref::<ListArray>()
                .expect("frame_names should be a ListArray");

            for i in 0..list_array.len() {
                if list_array.is_null(i) {
                    continue;
                }

                let inner = list_array.value(i);
                let string_array = inner
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .expect("frame_names inner should be StringArray");

                for j in 0..string_array.len() {
                    if string_array.is_null(j) {
                        continue;
                    }
                    let func_name = string_array.value(j);
                    if func_name.contains("(python)") {
                        found_python_symbols = true;
                    }
                    if func_name.contains(target_function) {
                        found_target_function = true;
                    }
                }

                if found_python_symbols && found_target_function {
                    return (true, true);
                }
            }
        }
    }

    (found_python_symbols, found_target_function)
}

// =============================================================================
// Non-privileged tests (no systing recording needed)
// =============================================================================

#[test]
fn test_validate_nonexistent_path() {
    let result = validate_parquet_dir(Path::new("/nonexistent/path"));
    let _ = result;
}

#[test]
fn test_validate_unrecognized_file() {
    use std::io::Write;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let bad_file = dir.path().join("test.txt");

    std::fs::File::create(&bad_file)
        .unwrap()
        .write_all(b"not a trace file")
        .unwrap();

    let result = validate_perfetto_trace(&bad_file);
    assert!(
        result.has_errors(),
        "Expected validation errors for invalid file, got: {result:?}"
    );
}

#[test]
fn test_validate_duckdb_nonexistent() {
    let result = validate_duckdb(Path::new("/nonexistent/path/trace.duckdb"));
    assert!(
        result.has_errors(),
        "Expected error for nonexistent DuckDB file"
    );
    let error_str = format!("{:?}", result.errors);
    assert!(
        error_str.contains("database") || error_str.contains("open"),
        "Error should mention database opening: {error_str}"
    );
}

#[test]
fn test_validate_duckdb_invalid() {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let bad_db = dir.path().join("bad.duckdb");
    std::fs::write(&bad_db, b"not a duckdb file").expect("Failed to write file");

    let result = validate_duckdb(&bad_db);
    assert!(
        result.has_errors(),
        "Expected error for invalid DuckDB file, got: {result:?}"
    );
}

#[test]
fn test_run_command_not_found() {
    let result = systing::traced_command::spawn_traced_child(&["nonexistent_cmd_xyz".to_string()]);
    assert!(result.is_err(), "Expected error for nonexistent command");
    let err = result.err().unwrap();
    let err_msg = format!("{:#}", err);
    assert!(
        err_msg.contains("not found"),
        "Expected 'not found' in error message, got: {}",
        err_msg
    );
}

#[test]
fn test_is_python_command() {
    use systing::traced_command::is_python_command;

    assert!(is_python_command(&[
        "python3".to_string(),
        "script.py".to_string()
    ]));
    assert!(is_python_command(&["python".to_string()]));
    assert!(is_python_command(&["/usr/bin/python3.11".to_string()]));
    assert!(!is_python_command(&["bash".to_string()]));
    assert!(!is_python_command(&["sleep".to_string(), "1".to_string()]));
    assert!(!is_python_command(&[]));
}

#[test]
fn test_run_command_not_executable() {
    use std::io::Write;
    let dir = TempDir::new().expect("Failed to create temp dir");
    let not_exec = dir.path().join("not_executable.sh");
    {
        let mut f = std::fs::File::create(&not_exec).expect("Failed to create file");
        writeln!(f, "#!/bin/sh\necho hello").expect("Failed to write");
    }

    let result =
        systing::traced_command::spawn_traced_child(&[not_exec.to_str().unwrap().to_string()]);
    assert!(result.is_err(), "Expected error for non-executable file");
    let err_msg = format!("{:#}", result.err().unwrap());
    assert!(
        err_msg.contains("not executable"),
        "Expected 'not executable' in error, got: {}",
        err_msg
    );
}

// =============================================================================
// Consolidated validation suite
//
// Records ONE trace (2s, parquet+perfetto, with exit workload) and runs all
// basic validation checks against it. This replaces 9 separate tests that
// each recorded their own trace.
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_validation_suite() {
    use arrow::array::Int32Array;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use perfetto_protos::trace::Trace;
    use protobuf::Message;
    use std::fs::File;
    use std::io::Read as IoRead;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;
    use systing::validation::ValidationWarning;

    const EXIT_DEAD: i32 = 16;
    const EXIT_ZOMBIE: i32 = 32;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    // Spawn exit workload to generate EXIT_DEAD/EXIT_ZOMBIE states. Loop until
    // told to stop so the workload is guaranteed to overlap the full record
    // window regardless of BPF attach latency.
    let workload = stoppable_workload(move |stop| {
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let mut child = Command::new("bash")
                .arg("-c")
                .arg("for i in $(seq 1 50); do (exit 0) & done; wait")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("Failed to spawn workload");
            child.wait().expect("Failed to wait for workload");
            thread::sleep(Duration::from_millis(50));
        }
    });

    // Record a trace with both parquet and perfetto output
    eprintln!(
        "Recording trace ({}s, with exit workload)...",
        VALIDATION_SUITE_DURATION_SECS
    );
    let config = Config {
        duration: VALIDATION_SUITE_DURATION_SECS,
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    workload.stop();
    eprintln!("Recording complete.\n");

    // --- Check: parquet files exist (test_e2e_parquet_validation, test_e2e_with_perfetto) ---
    eprintln!("  parquet files exist...");
    assert!(
        dir.path().join("process.parquet").exists(),
        "[parquet files] process.parquet not found"
    );
    assert!(
        dir.path().join("thread.parquet").exists(),
        "[parquet files] thread.parquet not found"
    );
    assert!(
        dir.path().join("sched_slice.parquet").exists(),
        "[parquet files] sched_slice.parquet not found"
    );

    // --- Check: perfetto file exists (test_e2e_perfetto_validation, test_e2e_with_perfetto) ---
    eprintln!("  perfetto file exists...");
    assert!(
        trace_path.exists(),
        "[perfetto file] trace.pb not found after parquet-to-perfetto conversion"
    );

    // --- Check: parquet validation (test_e2e_parquet_validation) ---
    eprintln!("  parquet validation...");
    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "[parquet validation] failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    // --- Check: standalone parquet_to_perfetto::convert() (test_e2e_duckdb) ---
    // Tests the standalone conversion function directly, separate from the integrated recording path.
    eprintln!("  parquet -> perfetto (standalone convert)...");
    let manual_perfetto_path = dir.path().join("manual_convert.pb");
    systing::parquet_to_perfetto::convert(dir.path(), &manual_perfetto_path)
        .expect("Standalone parquet_to_perfetto::convert() failed");
    assert!(
        manual_perfetto_path.exists(),
        "[parquet->perfetto convert] manual_convert.pb not created by standalone convert()"
    );
    let manual_perfetto_result = validate_perfetto_trace(&manual_perfetto_path);
    assert!(
        manual_perfetto_result.is_valid(),
        "[parquet->perfetto convert] validation failed:\nErrors: {:?}\nWarnings: {:?}",
        manual_perfetto_result.errors,
        manual_perfetto_result.warnings
    );

    // --- Check: perfetto validation (test_e2e_perfetto_validation) ---
    eprintln!("  perfetto validation...");
    let perfetto_result = validate_perfetto_trace(&trace_path);
    assert!(
        perfetto_result.is_valid(),
        "[perfetto validation] failed:\nErrors: {:?}\nWarnings: {:?}",
        perfetto_result.errors,
        perfetto_result.warnings
    );

    // --- Check: exit states in parquet (test_e2e_task_exit_states) ---
    eprintln!("  exit states (parquet)...");
    {
        let sched_slice_path = dir.path().join("sched_slice.parquet");
        assert!(
            sched_slice_path.exists(),
            "[exit states parquet] sched_slice.parquet not found"
        );

        let file = File::open(&sched_slice_path).expect("Failed to open sched_slice.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        let mut total_slices = 0;
        let mut exit_dead_count = 0;
        let mut exit_zombie_count = 0;

        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");
            total_slices += batch.num_rows();

            if let Some(end_state_col) = batch.column_by_name("end_state") {
                let end_state_array = end_state_col
                    .as_any()
                    .downcast_ref::<Int32Array>()
                    .expect("end_state should be Int32");

                for i in 0..end_state_array.len() {
                    if !end_state_array.is_null(i) {
                        match end_state_array.value(i) {
                            EXIT_DEAD => exit_dead_count += 1,
                            EXIT_ZOMBIE => exit_zombie_count += 1,
                            _ => {}
                        }
                    }
                }
            }
        }

        let total_exits = exit_dead_count + exit_zombie_count;
        assert!(
            total_exits > 0,
            "[exit states parquet] No exit states (EXIT_DEAD or EXIT_ZOMBIE) found in sched_slice.parquet ({total_slices} total slices)"
        );
        eprintln!(
            "    found {} exit states ({} EXIT_DEAD, {} EXIT_ZOMBIE)",
            total_exits, exit_dead_count, exit_zombie_count
        );
    }

    // --- Check: process_exit.parquet exists and has entries ---
    eprintln!("  process exit events...");
    {
        let process_exit_path = dir.path().join("process_exit.parquet");
        assert!(
            process_exit_path.exists(),
            "[process exit] process_exit.parquet not found"
        );

        let file = File::open(&process_exit_path).expect("Failed to open process_exit.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        let mut process_exit_count = 0;
        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");
            process_exit_count += batch.num_rows();
        }

        assert!(
            process_exit_count > 0,
            "[process exit] No entries in process_exit.parquet"
        );
        eprintln!("    found {} process exit events", process_exit_count);
    }

    // --- Check: exit states in perfetto (test_e2e_task_exit_states) ---
    eprintln!("  exit states (perfetto)...");
    {
        let mut trace_data = Vec::new();
        File::open(&trace_path)
            .expect("Failed to open trace.pb")
            .read_to_end(&mut trace_data)
            .expect("Failed to read trace.pb");

        let trace = Trace::parse_from_bytes(&trace_data).expect("Failed to parse Perfetto trace");

        let mut perfetto_exit_dead = 0;
        let mut perfetto_exit_zombie = 0;

        for packet in trace.packet.iter() {
            if packet.has_ftrace_events() {
                let ftrace_events = packet.ftrace_events();
                if let Some(compact_sched) = ftrace_events.compact_sched.as_ref() {
                    for &prev_state in compact_sched.switch_prev_state.iter() {
                        match prev_state as i32 {
                            EXIT_DEAD => perfetto_exit_dead += 1,
                            EXIT_ZOMBIE => perfetto_exit_zombie += 1,
                            _ => {}
                        }
                    }
                }
            }
        }

        let perfetto_total_exits = perfetto_exit_dead + perfetto_exit_zombie;
        assert!(
            perfetto_total_exits > 0,
            "[exit states perfetto] No exit states found in Perfetto compact_sched events"
        );
        eprintln!(
            "    found {} exit states ({} EXIT_DEAD, {} EXIT_ZOMBIE)",
            perfetto_total_exits, perfetto_exit_dead, perfetto_exit_zombie
        );
    }

    // --- Check: DuckDB validation via parquet->duckdb (test_e2e_duckdb_validation, test_e2e_duckdb) ---
    eprintln!("  duckdb from parquet...");
    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "test_trace")
        .expect("DuckDB conversion failed");
    assert!(
        duckdb_path.exists(),
        "[duckdb from parquet] trace.duckdb not found"
    );

    let metadata = std::fs::metadata(&duckdb_path).expect("Failed to get file metadata");
    assert!(
        metadata.len() > 1024,
        "[duckdb from parquet] DuckDB file is too small ({} bytes)",
        metadata.len()
    );

    let duckdb_result = validate_duckdb(&duckdb_path);
    assert!(
        duckdb_result.is_valid(),
        "[duckdb from parquet] validation failed:\nErrors: {:?}\nWarnings: {:?}",
        duckdb_result.errors,
        duckdb_result.warnings
    );

    // --- Check: profile export from both producers agrees (test_e2e_profile_export) ---
    // The parquet reader and the DuckDB reader must serialize the same
    // recording to the same profile: identical header semantics and identical
    // sample tallies once stacks are resolved to frame-name sequences (frame
    // ids are producer-internal).
    eprintln!("  profile export (parquet + duckdb producers)...");
    {
        use std::collections::HashMap;

        let from_parquet = dir.path().join("from_parquet.systing");
        systing::profile_export::parquet_to_profile_export(dir.path(), &from_parquet, "test_trace")
            .expect("parquet -> profile export failed");
        let from_duckdb = dir.path().join("from_duckdb.systing");
        systing::profile_export::duckdb_to_profile_export(&duckdb_path, &from_duckdb, None)
            .expect("duckdb -> profile export failed");

        // Canonical view of one export: (utid, leaf-first frame names, event
        // type) -> summed count, plus the header for field checks.
        type Tallies = HashMap<(i64, Vec<String>, i64), i64>;
        fn canonicalize(path: &Path) -> (serde_json::Value, Tallies) {
            let text = std::fs::read_to_string(path).expect("Failed to read profile export");
            let mut lines = text.lines();
            let header: serde_json::Value =
                serde_json::from_str(lines.next().expect("[profile export] empty file"))
                    .expect("[profile export] header is not JSON");

            let mut frames: HashMap<i64, String> = HashMap::new();
            let mut stacks: HashMap<i64, Vec<String>> = HashMap::new();
            let mut tallies: Tallies = HashMap::new();
            for line in lines {
                let record: serde_json::Value =
                    serde_json::from_str(line).expect("[profile export] record is not JSON");
                let tag = record[0].as_str().expect("[profile export] tagless record");
                match tag {
                    "f" => {
                        frames.insert(
                            record[1].as_i64().unwrap(),
                            record[2].as_str().unwrap().to_string(),
                        );
                    }
                    "s" => {
                        // Define-before-use: every frame id must already be
                        // interned.
                        let names = record[2]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|id| {
                                frames
                                    .get(&id.as_i64().unwrap())
                                    .expect("[profile export] stack references undefined frame")
                                    .clone()
                            })
                            .collect();
                        stacks.insert(record[1].as_i64().unwrap(), names);
                    }
                    "x" => {
                        let names = stacks
                            .get(&record[2].as_i64().unwrap())
                            .expect("[profile export] sample references undefined stack")
                            .clone();
                        let event_type = record[3].as_i64().unwrap();
                        assert!(
                            (0..=2).contains(&event_type),
                            "[profile export] unknown event type {event_type}"
                        );
                        *tallies
                            .entry((record[1].as_i64().unwrap(), names, event_type))
                            .or_insert(0) += record[4].as_i64().unwrap();
                    }
                    _ => {}
                }
            }
            (header, tallies)
        }

        let (parquet_header, parquet_tallies) = canonicalize(&from_parquet);
        let (duckdb_header, duckdb_tallies) = canonicalize(&from_duckdb);

        assert_eq!(
            parquet_header["systing_profile_export"], 1,
            "[profile export] unexpected format version"
        );
        assert_eq!(
            parquet_header["stack_order"], "leaf_first",
            "[profile export] unexpected stack order"
        );
        for key in [
            "source_schema_version",
            "sample_event",
            "sample_period",
            "start_ts",
            "end_ts",
        ] {
            assert_eq!(
                parquet_header[key], duckdb_header[key],
                "[profile export] producers disagree on header {key}"
            );
        }
        assert!(
            !parquet_tallies.is_empty(),
            "[profile export] no sample tallies exported"
        );
        assert_eq!(
            parquet_tallies, duckdb_tallies,
            "[profile export] parquet and duckdb producers disagree on tallies"
        );
    }

    // --- Check: cgroup ids recorded and resolved to paths (test_e2e_cgroup_resolution) ---
    eprintln!("  cgroup id resolution (duckdb)...");
    {
        use std::os::unix::fs::MetadataExt;

        let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

        if systing::cgroup::cgroup2_root().is_none() {
            eprintln!("    skipping: no cgroup v2 unified hierarchy on this system");
        } else {
            // cgroup_id is captured in-kernel for every task; cgroup_path is resolved
            // by walking the live cgroup hierarchy when the trace is written. At least
            // some processes must therefore end up with a resolved cgroup_path.
            let resolved: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM process \
                     WHERE cgroup_id != 0 AND cgroup_path IS NOT NULL",
                    [],
                    |row| row.get(0),
                )
                .expect("Failed to query process cgroup columns");
            assert!(
                resolved > 0,
                "[cgroup resolution] no processes had a resolved cgroup_path"
            );
            eprintln!("    {resolved} processes have a resolved cgroup_path");

            // Correctness: every distinct (cgroup_id, cgroup_path) stored in the trace
            // must match what the live cgroup hierarchy resolves that id to. cgroups
            // that have since been removed simply won't be in the live map, so we skip
            // those and require at least one positive match.
            let live_map = systing::cgroup::build_cgroup_id_map();
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT cgroup_id, cgroup_path FROM process \
                     WHERE cgroup_path IS NOT NULL",
                )
                .expect("Failed to prepare distinct cgroup query");
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, u64>(0)?, row.get::<_, String>(1)?))
                })
                .expect("Failed to query distinct cgroups");

            let mut matched = 0usize;
            for row in rows {
                let (id, path) = row.expect("Failed to read cgroup row");
                if let Some(live_path) = live_map.get(&id) {
                    assert_eq!(
                        &path, live_path,
                        "[cgroup resolution] cgroup_id {id} resolved to {path:?} in the trace \
                         but {live_path:?} in the live hierarchy"
                    );
                    matched += 1;
                }
            }
            assert!(
                matched > 0,
                "[cgroup resolution] no recorded cgroup id could be cross-checked against \
                 the live cgroup hierarchy"
            );
            eprintln!("    cross-checked {matched} cgroup id(s) against the live hierarchy");

            // Strongest check: the test harness drives the recording in-process, so its
            // own pid is captured. Verify the recorded id/path exactly match the cgroup
            // the test is running in, derived independently from /proc/self/cgroup.
            //
            // Assumption: the cgroup2 mount root equals this process's cgroup-namespace
            // root, so mount-relative paths (what build_cgroup_id_map produces) agree
            // with the namespace-relative `0::` path from /proc/self/cgroup. This holds
            // for the normal/container cases but can diverge if the host hierarchy is
            // bind-mounted in without a cgroup namespace; the broader `matched > 0`
            // cross-check above does not depend on it.
            if let Some(expected_path) = current_cgroup_v2_path() {
                let cgroup_root = systing::cgroup::cgroup2_root()
                    .expect("cgroup v2 path present but no cgroup2 mount found");
                let abs = if expected_path == "/" {
                    cgroup_root
                } else {
                    cgroup_root.join(expected_path.trim_start_matches('/'))
                };
                let expected_id = std::fs::metadata(&abs)
                    .unwrap_or_else(|e| panic!("Failed to stat cgroup dir {}: {e}", abs.display()))
                    .ino();

                let my_pid = std::process::id() as i32;
                let present: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM process WHERE pid = ?",
                        [my_pid],
                        |row| row.get(0),
                    )
                    .expect("Failed to count current pid in process table");
                if present > 0 {
                    let (db_id, db_path): (u64, Option<String>) = conn
                        .query_row(
                            "SELECT cgroup_id, cgroup_path FROM process WHERE pid = ?",
                            [my_pid],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .expect("Failed to query current process row");
                    assert_eq!(
                        db_id, expected_id,
                        "[cgroup resolution] cgroup_id mismatch for the current process"
                    );
                    assert_eq!(
                        db_path.as_deref(),
                        Some(expected_path.as_str()),
                        "[cgroup resolution] cgroup_path mismatch for the current process"
                    );
                    eprintln!(
                        "    current process cgroup resolved: id={db_id} path={expected_path}"
                    );
                } else {
                    eprintln!("    current pid {my_pid} not captured; skipping self check");
                }
            }
        }
    }

    // --- Check: exit states in duckdb (test_e2e_task_exit_states) ---
    eprintln!("  exit states (duckdb)...");
    {
        let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

        let (duckdb_exit_dead, duckdb_exit_zombie): (i64, i64) = conn
            .query_row(
                "SELECT
                    COUNT(*) FILTER (WHERE end_state = 16),
                    COUNT(*) FILTER (WHERE end_state = 32)
                 FROM sched_slice",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("Failed to query sched_slice");

        let duckdb_total_exits = duckdb_exit_dead + duckdb_exit_zombie;
        assert!(
            duckdb_total_exits > 0,
            "[exit states duckdb] No exit states found in DuckDB sched_slice table"
        );
        eprintln!(
            "    found {} exit states ({} EXIT_DEAD, {} EXIT_ZOMBIE)",
            duckdb_total_exits, duckdb_exit_dead, duckdb_exit_zombie
        );
    }

    // --- Check: sched_migrate rows (schema 16) ---
    // The fork/exit workload on a multi-CPU host moves tasks between CPUs at
    // wakeup and via the balancer; a single-CPU host has nothing to migrate,
    // so the row count is only asserted with two or more CPUs in the trace.
    // Every row must name a known thread (utid FK integrity).
    eprintln!("  sched_migrate (duckdb)...");
    {
        let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
        let (migrates, orphans, cpus): (i64, i64, i64) = conn
            .query_row(
                "SELECT
                    (SELECT COUNT(*) FROM sched_migrate),
                    (SELECT COUNT(*) FROM sched_migrate m
                      WHERE NOT EXISTS (SELECT 1 FROM thread t WHERE t.utid = m.utid)),
                    (SELECT COUNT(DISTINCT cpu) FROM sched_slice)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("Failed to query sched_migrate");
        assert_eq!(
            orphans, 0,
            "[sched_migrate duckdb] {orphans} rows reference a utid missing from thread"
        );
        if cpus >= 2 {
            assert!(
                migrates > 0,
                "[sched_migrate duckdb] No sched_migrate rows although the trace saw {cpus} CPUs"
            );
        }
        eprintln!("    found {migrates} sched_migrate rows over {cpus} CPUs, {orphans} orphans");
    }

    // --- Check: perfetto->duckdb preserves end_state (test_e2e_perfetto_to_duckdb_preserves_end_state) ---
    eprintln!("  perfetto -> duckdb end_state...");
    {
        let duckdb_from_perfetto = dir.path().join("from_perfetto.duckdb");
        let output = Command::new(env!("CARGO_BIN_EXE_systing-util"))
            .args([
                "convert",
                "-o",
                duckdb_from_perfetto.to_str().unwrap(),
                trace_path.to_str().unwrap(),
            ])
            .output()
            .expect("Failed to run systing-util convert");

        assert!(
            output.status.success(),
            "[perfetto->duckdb] systing-util convert failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            duckdb_from_perfetto.exists(),
            "[perfetto->duckdb] DuckDB not created from perfetto"
        );

        let result = validate_duckdb(&duckdb_from_perfetto);
        assert!(
            result.is_valid(),
            "[perfetto->duckdb] validation failed: {:?}",
            result.errors
        );

        // Check for the specific warning about all-NULL end_state
        let has_all_null_warning = result.warnings.iter().any(|w| {
            matches!(
                w,
                ValidationWarning::AllNullColumn {
                    table,
                    column,
                    ..
                } if table == "sched_slice" && column == "end_state"
            )
        });

        assert!(
            !has_all_null_warning,
            "[perfetto->duckdb] DuckDB has all-NULL end_state warning. Warnings: {:?}",
            result.warnings
        );

        // Verify end_state is populated
        let conn = duckdb::Connection::open(&duckdb_from_perfetto).expect("Failed to open DuckDB");

        let (total, non_null): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(end_state) FROM sched_slice",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("Failed to query sched_slice");

        assert!(
            total > 0,
            "[perfetto->duckdb] Expected sched_slice to have rows"
        );

        let non_null_pct = (non_null as f64 / total as f64) * 100.0;
        assert!(
            non_null_pct > 50.0,
            "[perfetto->duckdb] Expected >50% non-null end_state values, got {:.1}% ({}/{})",
            non_null_pct,
            non_null,
            total
        );
    }

    // --- Check: duckdb->perfetto conversion (test_e2e_duckdb_to_perfetto) ---
    eprintln!("  duckdb -> perfetto...");
    {
        let perfetto_from_duckdb = dir.path().join("from_duckdb.pb");
        let output = Command::new(env!("CARGO_BIN_EXE_systing-util"))
            .args([
                "convert",
                "-o",
                perfetto_from_duckdb.to_str().unwrap(),
                duckdb_path.to_str().unwrap(),
            ])
            .output()
            .expect("Failed to run systing-util convert");

        assert!(
            output.status.success(),
            "[duckdb->perfetto] systing-util convert failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(
            perfetto_from_duckdb.exists(),
            "[duckdb->perfetto] Perfetto trace not created from DuckDB"
        );

        let perfetto_result = validate_perfetto_trace(&perfetto_from_duckdb);
        assert!(
            perfetto_result.is_valid(),
            "[duckdb->perfetto] validation failed:\nErrors: {:?}\nWarnings: {:?}",
            perfetto_result.errors,
            perfetto_result.warnings
        );

        // Verify expected content
        let mut trace_data = Vec::new();
        File::open(&perfetto_from_duckdb)
            .expect("Failed to open perfetto trace")
            .read_to_end(&mut trace_data)
            .expect("Failed to read perfetto trace");

        let trace = Trace::parse_from_bytes(&trace_data).expect("Failed to parse Perfetto trace");

        let mut has_process_descriptor = false;
        let mut has_thread_descriptor = false;
        let mut has_ftrace_events = false;

        for packet in trace.packet.iter() {
            if packet.has_track_descriptor() {
                let td = packet.track_descriptor();
                if td.process.is_some() {
                    has_process_descriptor = true;
                }
                if td.thread.is_some() {
                    has_thread_descriptor = true;
                }
            }
            if packet.has_ftrace_events() {
                has_ftrace_events = true;
            }
        }

        assert!(
            has_process_descriptor,
            "[duckdb->perfetto] Missing process descriptors"
        );
        assert!(
            has_thread_descriptor,
            "[duckdb->perfetto] Missing thread descriptors"
        );
        assert!(
            has_ftrace_events,
            "[duckdb->perfetto] Missing ftrace events"
        );
    }

    eprintln!("\n  All validation suite checks passed");
}

// =============================================================================
// --cgroup filter: membership decided by the kernel
//
// Regression test for the start-time-snapshot bug: the filter used to load the
// ids of the target cgroup and its descendants *as they existed when the trace
// started* and match a task's leaf cgroup id exactly, so a task in a cgroup
// created after that snapshot (a nested container runtime making cgroups inside
// a pod) was never traced and the whole --cgroup trace came back empty. The
// filter now asks the kernel (bpf_current_task_under_cgroup() /
// bpf_task_under_cgroup(): is the task's cgroup the target or below it?), so
// only the target itself is handed over and a leaf created mid-trace still
// matches.
// =============================================================================

/// Recording duration for the cgroup filter tests (seconds). The late cgroup and
/// its workload are created `CGROUP_LATE_CREATE_DELAY_SECS` in, which is after
/// `systing()` has resolved the `--cgroup` targets (the first thing it does —
/// in legacy mode that is the start-time snapshot, so the delay must exceed
/// the time to reach it, not the whole set-up, which runs tens of seconds on
/// an emulated guest), and leaves the rest of the window for the workload to
/// be sampled.
const CGROUP_FILTER_DURATION_SECS: u64 = 10;
const CGROUP_LATE_CREATE_DELAY_SECS: u64 = 3;

/// Cgroup directories created by the cgroup filter test, removed (deepest first)
/// when the guard drops — on the test's panic path too, so a failed run does not
/// leave cgroups behind. Removal is best-effort with a few retries because a
/// cgroup stays "populated" for a moment after its last task is reaped.
struct CgroupFixture {
    dirs: Vec<PathBuf>,
}

impl CgroupFixture {
    fn create(&mut self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir(dir)?;
        self.dirs.push(dir.to_path_buf());
        Ok(())
    }
}

impl Drop for CgroupFixture {
    fn drop(&mut self) {
        for dir in self.dirs.iter().rev() {
            for _ in 0..50 {
                match std::fs::remove_dir(dir) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
                }
            }
        }
    }
}

/// A busy-loop child process placed into `cgroup` by writing its pid to that
/// cgroup's `cgroup.procs`, killed and reaped when the guard drops.
struct CgroupWorkload {
    child: std::process::Child,
}

impl CgroupWorkload {
    fn spawn_in(cgroup: &Path) -> CgroupWorkload {
        use std::process::{Command, Stdio};
        let child = Command::new("sh")
            .arg("-c")
            .arg("while :; do :; done")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Failed to spawn cgroup workload");
        let procs = cgroup.join("cgroup.procs");
        std::fs::write(&procs, child.id().to_string()).unwrap_or_else(|e| {
            panic!(
                "Failed to move workload pid {} into {}: {e}",
                child.id(),
                procs.display()
            )
        });
        // Read back: the move is what the test is about, so prove it happened.
        let listed = std::fs::read_to_string(&procs).expect("Failed to read cgroup.procs");
        assert!(
            listed.lines().any(|l| l.trim() == child.id().to_string()),
            "workload pid {} not listed in {} after the move (contents: {listed:?})",
            child.id(),
            procs.display()
        );
        CgroupWorkload { child }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }
}

impl Drop for CgroupWorkload {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_cgroup_filter_follows_cgroups_created_after_start() {
    use std::os::unix::fs::MetadataExt;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let Some(cgroup_root) = systing::cgroup::cgroup2_root() else {
        eprintln!("skipping: no cgroup v2 unified hierarchy on this system");
        return;
    };
    // Build the fixture under this process's own cgroup (the root when the
    // test runs in a plain VM), so it needs no delegation beyond what a root
    // test already has:
    //   <base>/systing-cgf-<pid>/                 <- the --cgroup target
    //   <base>/systing-cgf-<pid>/mid/late/        <- created AFTER the trace starts
    //   <base>/systing-cgf-<pid>-outside/leaf/    <- sibling, must NOT be traced
    // The traced workload sits two levels below the target, so the match has to
    // come from ancestors[level - 2], not from the target being the task's own
    // cgroup or its parent.
    let base = match current_cgroup_v2_path() {
        Some(p) if p != "/" => cgroup_root.join(p.trim_start_matches('/')),
        _ => cgroup_root,
    };
    let tag = format!("systing-cgf-{}", std::process::id());
    let target = base.join(&tag);
    let mid = target.join("mid");
    let late = mid.join("late");
    let outside = base.join(format!("{tag}-outside"));
    let outside_leaf = outside.join("leaf");

    let mut fixture = CgroupFixture { dirs: Vec::new() };
    match fixture.create(&target) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            eprintln!(
                "skipping: cannot create a cgroup under {} ({e})",
                base.display()
            );
            return;
        }
        Err(e) => panic!("Failed to create cgroup {}: {e}", target.display()),
    }
    fixture
        .create(&outside)
        .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", outside.display()));
    fixture
        .create(&outside_leaf)
        .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", outside_leaf.display()));
    let target_id = std::fs::metadata(&target)
        .expect("Failed to stat target cgroup")
        .ino();

    // The negative control exists from the start: a busy task in a sibling
    // hierarchy the filter must keep excluding.
    let outside_workload = CgroupWorkload::spawn_in(&outside_leaf);

    // Mid-trace: create the nested cgroups and put a busy task in the leaf. This
    // runs on a helper thread because `systing()` blocks for the whole trace.
    // The helper hands the created dirs back so the fixture removes them.
    let (tx, rx) = mpsc::channel();
    let (mid_t, late_t) = (mid.clone(), late.clone());
    let creator = thread::spawn(move || {
        thread::sleep(Duration::from_secs(CGROUP_LATE_CREATE_DELAY_SECS));
        let mut created = Vec::new();
        for dir in [&mid_t, &late_t] {
            std::fs::create_dir(dir)
                .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", dir.display()));
            created.push(dir.clone());
        }
        let workload = CgroupWorkload::spawn_in(&late_t);
        tx.send(created).expect("test thread went away");
        workload
    });

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");
    eprintln!(
        "Recording trace ({CGROUP_FILTER_DURATION_SECS}s, --cgroup {}, late cgroup at +{CGROUP_LATE_CREATE_DELAY_SECS}s)...",
        target.display()
    );
    let config = Config {
        duration: CGROUP_FILTER_DURATION_SECS,
        output_dir: dir.path().to_path_buf(),
        output: trace_path,
        cgroup: vec![target.to_string_lossy().into_owned()],
        ..Config::default()
    };
    let result = systing(config, None);

    // Collect the helper's state before asserting anything so cleanup always runs.
    // A helper that panicked before reporting re-raises its own panic below.
    if let Ok(late_dirs) = rx.recv() {
        fixture.dirs.extend(late_dirs);
    }
    let late_workload = match creator.join() {
        Ok(workload) => workload,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    result.expect("systing recording failed");
    let late_pid = late_workload.pid();
    let outside_pid = outside_workload.pid();
    let late_id = std::fs::metadata(&late)
        .expect("Failed to stat late cgroup")
        .ino();
    drop(late_workload);
    drop(outside_workload);
    eprintln!("Recording complete.\n");

    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "cgroup_filter")
        .expect("parquet -> duckdb failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

    // The task in the cgroup created after the trace started was traced...
    let late_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [late_pid],
            |row| row.get(0),
        )
        .expect("Failed to count late workload process rows");
    assert!(
        late_rows > 0,
        "[cgroup filter] workload pid {late_pid} in a cgroup created after the trace \
         started (two levels below the --cgroup target) was not traced: the filter is \
         matching a start-time snapshot of leaf ids, not the kernel's own membership test"
    );
    // ...and it was recorded in its own (new) leaf cgroup, not in the target: the
    // kernel matched it through its ancestors, which is the whole point.
    let late_cgroup_id: u64 = conn
        .query_row(
            "SELECT cgroup_id FROM process WHERE pid = ? LIMIT 1",
            [late_pid],
            |row| row.get(0),
        )
        .expect("Failed to query late workload cgroup_id");
    assert_eq!(
        late_cgroup_id, late_id,
        "[cgroup filter] workload pid {late_pid} recorded with cgroup_id {late_cgroup_id}, \
         expected its leaf {late_id} (target is {target_id})"
    );
    // Its activity was recorded, not just its existence.
    let late_events: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM stack_sample s JOIN thread t USING (utid) \
                     JOIN process p USING (upid) WHERE p.pid = ?) \
                  + (SELECT COUNT(*) FROM sched_slice s JOIN thread t USING (utid) \
                     JOIN process p USING (upid) WHERE p.pid = ?)",
            [late_pid, late_pid],
            |row| row.get(0),
        )
        .expect("Failed to count late workload events");
    assert!(
        late_events > 0,
        "[cgroup filter] workload pid {late_pid} has a process row but no stack samples or \
         sched slices"
    );
    eprintln!(
        "  late workload pid {late_pid}: traced, cgroup_id {late_cgroup_id} (leaf), \
         {late_events} stack samples + sched slices"
    );

    // The sibling hierarchy is still excluded: kernel-side matching must not widen
    // the filter beyond the target's subtree.
    let outside_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [outside_pid],
            |row| row.get(0),
        )
        .expect("Failed to query outside workload process row");
    assert_eq!(
        outside_rows, 0,
        "[cgroup filter] workload pid {outside_pid} outside the --cgroup target was traced"
    );
    eprintln!("  outside workload pid {outside_pid}: not traced (correct)");
}

/// Sets `SYSTING_CGROUP_FILTER_LEGACY` for the duration of one test and clears
/// it on drop (the panic path included), so the kernel-mode test in this file
/// never inherits the forced fallback. The integration runner executes these
/// tests with `--test-threads=1`.
struct LegacyCgroupFilterEnv;

impl LegacyCgroupFilterEnv {
    fn set() -> LegacyCgroupFilterEnv {
        std::env::set_var("SYSTING_CGROUP_FILTER_LEGACY", "1");
        LegacyCgroupFilterEnv
    }
}

impl Drop for LegacyCgroupFilterEnv {
    fn drop(&mut self) {
        std::env::remove_var("SYSTING_CGROUP_FILTER_LEGACY");
    }
}

/// The legacy (pre-kfunc) `--cgroup` matching, forced through
/// `SYSTING_CGROUP_FILTER_LEGACY` so it runs on any kernel: the fixture of the
/// test above plus a leaf that exists under the target BEFORE the trace starts.
/// The early task must be traced (the start-time snapshot includes the target's
/// descendants), the late task must NOT be (a cgroup created after the snapshot
/// is invisible to this mode — the known limitation, and the discriminator that
/// proves the fallback was in effect), and the sibling hierarchy stays excluded.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_cgroup_filter_legacy_snapshot_fallback() {
    use std::os::unix::fs::MetadataExt;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let Some(cgroup_root) = systing::cgroup::cgroup2_root() else {
        eprintln!("skipping: no cgroup v2 unified hierarchy on this system");
        return;
    };
    let base = match current_cgroup_v2_path() {
        Some(p) if p != "/" => cgroup_root.join(p.trim_start_matches('/')),
        _ => cgroup_root,
    };
    //   <base>/systing-cgl-<pid>/                 <- the --cgroup target
    //   <base>/systing-cgl-<pid>/early/           <- exists BEFORE the trace starts
    //   <base>/systing-cgl-<pid>/mid/late/        <- created AFTER the trace starts
    //   <base>/systing-cgl-<pid>-outside/leaf/    <- sibling, must NOT be traced
    let tag = format!("systing-cgl-{}", std::process::id());
    let target = base.join(&tag);
    let early = target.join("early");
    let mid = target.join("mid");
    let late = mid.join("late");
    let outside = base.join(format!("{tag}-outside"));
    let outside_leaf = outside.join("leaf");

    let mut fixture = CgroupFixture { dirs: Vec::new() };
    match fixture.create(&target) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            eprintln!(
                "skipping: cannot create a cgroup under {} ({e})",
                base.display()
            );
            return;
        }
        Err(e) => panic!("Failed to create cgroup {}: {e}", target.display()),
    }
    for dir in [&early, &outside, &outside_leaf] {
        fixture
            .create(dir)
            .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", dir.display()));
    }
    let early_id = std::fs::metadata(&early)
        .expect("Failed to stat early cgroup")
        .ino();

    let early_workload = CgroupWorkload::spawn_in(&early);
    let outside_workload = CgroupWorkload::spawn_in(&outside_leaf);

    let (tx, rx) = mpsc::channel();
    let (mid_t, late_t) = (mid.clone(), late.clone());
    let creator = thread::spawn(move || {
        thread::sleep(Duration::from_secs(CGROUP_LATE_CREATE_DELAY_SECS));
        let mut created = Vec::new();
        for dir in [&mid_t, &late_t] {
            std::fs::create_dir(dir)
                .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", dir.display()));
            created.push(dir.clone());
        }
        let workload = CgroupWorkload::spawn_in(&late_t);
        tx.send(created).expect("test thread went away");
        workload
    });

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");
    eprintln!(
        "Recording trace ({CGROUP_FILTER_DURATION_SECS}s, --cgroup {}, LEGACY mode forced, \
         late cgroup at +{CGROUP_LATE_CREATE_DELAY_SECS}s)...",
        target.display()
    );
    let config = Config {
        duration: CGROUP_FILTER_DURATION_SECS,
        output_dir: dir.path().to_path_buf(),
        output: trace_path,
        cgroup: vec![target.to_string_lossy().into_owned()],
        ..Config::default()
    };
    let result = {
        let _legacy = LegacyCgroupFilterEnv::set();
        systing(config, None)
    };

    if let Ok(late_dirs) = rx.recv() {
        fixture.dirs.extend(late_dirs);
    }
    let late_workload = match creator.join() {
        Ok(workload) => workload,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    result.expect("systing recording failed");
    let early_pid = early_workload.pid();
    let late_pid = late_workload.pid();
    let outside_pid = outside_workload.pid();
    drop(early_workload);
    drop(late_workload);
    drop(outside_workload);
    eprintln!("Recording complete.\n");

    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "cgroup_filter_legacy")
        .expect("parquet -> duckdb failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

    // The task in a descendant that existed at start was traced, in its own
    // leaf: the snapshot covers the subtree as it was.
    let early_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [early_pid],
            |row| row.get(0),
        )
        .expect("Failed to count early workload process rows");
    assert!(
        early_rows > 0,
        "[cgroup filter, legacy] workload pid {early_pid} in a leaf that existed under the \
         --cgroup target before the trace started was not traced"
    );
    let early_cgroup_id: u64 = conn
        .query_row(
            "SELECT cgroup_id FROM process WHERE pid = ? LIMIT 1",
            [early_pid],
            |row| row.get(0),
        )
        .expect("Failed to query early workload cgroup_id");
    assert_eq!(
        early_cgroup_id, early_id,
        "[cgroup filter, legacy] workload pid {early_pid} recorded with cgroup_id \
         {early_cgroup_id}, expected its leaf {early_id}"
    );
    let early_events: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM stack_sample s JOIN thread t USING (utid) \
                     JOIN process p USING (upid) WHERE p.pid = ?) \
                  + (SELECT COUNT(*) FROM sched_slice s JOIN thread t USING (utid) \
                     JOIN process p USING (upid) WHERE p.pid = ?)",
            [early_pid, early_pid],
            |row| row.get(0),
        )
        .expect("Failed to count early workload events");
    assert!(
        early_events > 0,
        "[cgroup filter, legacy] workload pid {early_pid} has a process row but no stack \
         samples or sched slices"
    );
    eprintln!(
        "  early workload pid {early_pid}: traced, cgroup_id {early_cgroup_id} (leaf), \
         {early_events} stack samples + sched slices"
    );

    // The task in the cgroup created after the trace started was NOT traced:
    // that is the legacy mode's known loss, and the proof that legacy mode ran
    // (the kernel-side matching would have caught it).
    let late_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [late_pid],
            |row| row.get(0),
        )
        .expect("Failed to count late workload process rows");
    assert_eq!(
        late_rows, 0,
        "[cgroup filter, legacy] workload pid {late_pid} in a cgroup created after the \
         trace started was traced: the forced legacy mode is not in effect"
    );
    eprintln!("  late workload pid {late_pid}: not traced (the legacy mode's known loss)");

    let outside_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [outside_pid],
            |row| row.get(0),
        )
        .expect("Failed to query outside workload process row");
    assert_eq!(
        outside_rows, 0,
        "[cgroup filter, legacy] workload pid {outside_pid} outside the --cgroup target was \
         traced"
    );
    eprintln!("  outside workload pid {outside_pid}: not traced (correct)");
}

/// Kernel-mode `--cgroup` from a private cgroup namespace whose root does not
/// contain the target. What the kernel does with that depends on its
/// version: before the backport of upstream 2c8951339506 (6.6.117 / 6.12.58 /
/// 6.18) `bpf_cgroup_from_id()` resolves the target within the caller's
/// namespace, so it cannot be found and systing must say so and name the
/// fallback instead of failing on a bare map check; from those kernels on
/// any cgroup id resolves and the trace simply runs. The test branches on
/// the outcome and proves whichever one it got — a refusal must carry the
/// cause, a success must have traced the target — rather than pinning the
/// pre-backport behaviour. Runs systing as a child process (the test
/// process's own namespaces are left alone): the child joins a leaf cgroup,
/// unshares its cgroup namespace there, and asks for a sibling of that leaf,
/// in which a busy workload runs so "traced" means rows for its pid. The
/// last half runs the same command with the fallback forced and expects a
/// trace of that workload on every kernel.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_cgroup_filter_outside_cgroupns_names_the_cause() {
    use std::process::Command;

    let Some(cgroup_root) = systing::cgroup::cgroup2_root() else {
        eprintln!("skipping: no cgroup v2 unified hierarchy on this system");
        return;
    };
    if !Path::new("/usr/bin/unshare").exists() {
        eprintln!("skipping: no /usr/bin/unshare on this system");
        return;
    }
    let base = match current_cgroup_v2_path() {
        Some(p) if p != "/" => cgroup_root.join(p.trim_start_matches('/')),
        _ => cgroup_root,
    };
    //   <base>/systing-cgn-<pid>/inside/   <- the child joins this, then unshares
    //                                         its cgroup namespace: this leaf is
    //                                         the namespace's root
    //   <base>/systing-cgn-<pid>/outside/  <- the --cgroup target: a sibling,
    //                                         outside that root, with a busy
    //                                         workload in it
    let tag = format!("systing-cgn-{}", std::process::id());
    let parent = base.join(&tag);
    let inside = parent.join("inside");
    let outside = parent.join("outside");

    let mut fixture = CgroupFixture { dirs: Vec::new() };
    match fixture.create(&parent) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            eprintln!(
                "skipping: cannot create a cgroup under {} ({e})",
                base.display()
            );
            return;
        }
        Err(e) => panic!("Failed to create cgroup {}: {e}", parent.display()),
    }
    for dir in [&inside, &outside] {
        fixture
            .create(dir)
            .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", dir.display()));
    }
    // The target has something to trace, so a run that succeeds can be
    // checked for having traced it rather than for exit status alone.
    let workload = CgroupWorkload::spawn_in(&outside);
    let workload_pid = workload.pid();

    // One output directory per run: each run's parquet is read back on its own.
    let run = |force_legacy: bool| {
        let out_dir = TempDir::new().expect("Failed to create temp dir");
        let script = format!(
            "echo $$ > {procs} && exec /usr/bin/unshare -C {systing} --cgroup {target} \
             --duration 2 --no-stack-traces --output-dir {out} --output {out}/trace.pb",
            procs = inside.join("cgroup.procs").display(),
            systing = env!("CARGO_BIN_EXE_systing"),
            target = outside.display(),
            out = out_dir.path().display(),
        );
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(&script);
        if force_legacy {
            cmd.env("SYSTING_CGROUP_FILTER_LEGACY", "1");
        } else {
            cmd.env_remove("SYSTING_CGROUP_FILTER_LEGACY");
        }
        let output = cmd
            .output()
            .expect("Failed to run systing in a cgroup namespace");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).to_string(),
            out_dir,
        )
    };
    // Rows for the workload's pid in a run's output: the proof that the
    // target was traced, not merely that systing exited 0.
    let workload_rows = |out_dir: &TempDir, label: &str| -> i64 {
        let duckdb_path = out_dir.path().join("trace.duckdb");
        systing::duckdb::parquet_to_duckdb(out_dir.path(), &duckdb_path, label)
            .expect("parquet -> duckdb failed");
        let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
        conn.query_row(
            "SELECT COUNT(*) FROM process WHERE pid = ?",
            [workload_pid],
            |row| row.get(0),
        )
        .expect("Failed to count the workload's process rows")
    };

    eprintln!(
        "Running systing --cgroup {} from a private cgroup namespace rooted at {}",
        outside.display(),
        inside.display()
    );
    let (ok, stderr, out_dir) = run(false);
    if stderr.contains("does not export bpf_task_under_cgroup") {
        eprintln!("kernel mode unavailable on this kernel; the namespace check only applies there");
    } else if ok {
        // A kernel with the backport: the id resolved from inside the
        // namespace and the trace ran in kernel mode against the target.
        assert!(
            stderr.contains("membership decided by the kernel"),
            "[cgroupns] a successful run must have used kernel mode:\n{stderr}"
        );
        let rows = workload_rows(&out_dir, "cgroupns_kernel");
        assert!(
            rows > 0,
            "[cgroupns] systing exited 0 from the private cgroup namespace but did not \
             trace workload pid {workload_pid} in the target:\n{stderr}"
        );
        eprintln!(
            "  resolved from the private namespace (a kernel with the bpf_cgroup_from_id \
             namespace fix): traced the target, {rows} process row(s) for pid {workload_pid}"
        );
    } else {
        // A kernel without it: the refusal must name the cause and the cure.
        assert!(
            stderr.contains("tracer's cgroup namespace"),
            "[cgroupns] the refusal must name the cause:\n{stderr}"
        );
        assert!(
            stderr.contains("SYSTING_CGROUP_FILTER_LEGACY"),
            "[cgroupns] the refusal must name the fallback:\n{stderr}"
        );
        eprintln!("  refused with the cause named (a kernel without the namespace fix)");
    }

    let (ok, stderr, out_dir) = run(true);
    assert!(
        ok,
        "[cgroupns] the forced fallback should trace the same target:\n{stderr}"
    );
    assert!(
        stderr.contains("SYSTING_CGROUP_FILTER_LEGACY is set"),
        "[cgroupns] the fallback run must announce its mode:\n{stderr}"
    );
    let rows = workload_rows(&out_dir, "cgroupns_legacy");
    assert!(
        rows > 0,
        "[cgroupns] the forced fallback exited 0 but did not trace workload pid \
         {workload_pid} in the target:\n{stderr}"
    );
    drop(workload);
    eprintln!("  forced fallback traced it: {rows} process row(s) for pid {workload_pid}");
}

// =============================================================================
// Consolidated network suite
//
// Records ONE trace (3s, network=true, with traffic) and runs all network
// validation checks. Replaces 3 separate tests.
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_network_suite() {
    use std::fs::File;
    use std::io::Read;
    use std::net::TcpStream;
    use std::thread;
    use std::time::Duration;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    // Record a trace with network enabled and traffic generation
    // network_packets defaults to false, so only TCP state tracking probes are
    // loaded (not the heavier packet-level kprobes). This keeps the test fast
    // while still exercising the network state change and DuckDB validation paths.
    let config = Config {
        duration: NETWORK_SUITE_DURATION_SECS,
        parquet_only: false,
        network: true,
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    // Spawn traffic generation thread that runs continuously until signaled to stop.
    // BPF setup with network probes can take several seconds, so the thread must
    // keep generating connections throughout the entire recording window.
    // We sleep 200ms between rounds to keep traffic volume reasonable.
    use std::sync::atomic::Ordering;
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind traffic listener");
    let addr = listener.local_addr().unwrap();
    let traffic = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            // Make a single TCP connection per iteration
            if let Ok(_stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                let _ = listener.accept();
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    eprintln!(
        "Recording trace ({}s, network=true, with traffic)...",
        NETWORK_SUITE_DURATION_SECS
    );
    systing(config, None).expect("systing recording failed");
    traffic.stop();
    eprintln!("Recording complete.\n");

    // --- Check: basic parquet files exist ---
    eprintln!("  basic parquet files exist...");
    assert!(
        dir.path().join("process.parquet").exists(),
        "[network parquet] process.parquet not found"
    );
    assert!(
        dir.path().join("thread.parquet").exists(),
        "[network parquet] thread.parquet not found"
    );

    // --- Check: network parquet files exist (test_e2e_with_network_recorder) ---
    eprintln!("  network parquet files exist...");
    assert!(
        dir.path().join("network_interface.parquet").exists(),
        "[network] network_interface.parquet not found"
    );
    assert!(
        dir.path().join("network_socket.parquet").exists(),
        "[network] network_socket.parquet not found"
    );

    // --- Check: perfetto trace has network tracks (test_e2e_with_network_recorder) ---
    eprintln!("  perfetto network tracks...");
    assert!(trace_path.exists(), "[network perfetto] trace.pb not found");
    {
        let mut trace_data = Vec::new();
        File::open(&trace_path)
            .expect("Failed to open trace.pb")
            .read_to_end(&mut trace_data)
            .expect("Failed to read trace.pb");

        use perfetto_protos::trace::Trace;
        use protobuf::Message;

        let trace = Trace::parse_from_bytes(&trace_data).expect("Failed to parse Perfetto trace");

        let track_names: Vec<String> = trace
            .packet
            .iter()
            .filter(|p| p.has_track_descriptor())
            .map(|p| p.track_descriptor().name().to_string())
            .collect();

        // Verify "Network Interfaces" root track exists
        assert!(
            track_names.iter().any(|n| n == "Network Interfaces"),
            "[network perfetto] Missing 'Network Interfaces' root track. Found tracks: {track_names:?}"
        );

        // Verify at least one namespace track exists
        assert!(
            track_names
                .iter()
                .any(|n| n == "host" || n.starts_with("netns:") || n.starts_with("container:")),
            "[network perfetto] Missing network namespace track. Found tracks: {track_names:?}"
        );

        // Check for optional network packet tracks (test_e2e_network_packets_with_traffic)
        if track_names.iter().any(|n| n == "Network Packets") {
            eprintln!("    found 'Network Packets' track with socket data");

            let socket_tracks: Vec<_> = track_names
                .iter()
                .filter(|n| {
                    n.starts_with("TCP ") || n.starts_with("UDP ") || n.starts_with("Socket ")
                })
                .collect();
            if !socket_tracks.is_empty() {
                eprintln!("    found {} socket tracks", socket_tracks.len());
            }
        } else {
            eprintln!("    note: 'Network Packets' track not present (no socket events captured)");
        }
    }

    // --- Check: parquet and perfetto validation ---
    eprintln!("  parquet validation...");
    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "[network parquet validation] failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    eprintln!("  perfetto validation...");
    let perfetto_result = validate_perfetto_trace(&trace_path);
    assert!(
        perfetto_result.is_valid(),
        "[network perfetto validation] failed:\nErrors: {:?}\nWarnings: {:?}",
        perfetto_result.errors,
        perfetto_result.warnings
    );

    // --- Check: DuckDB with network recording (test_e2e_duckdb_with_network_recording) ---
    eprintln!("  duckdb with network recording...");
    {
        let duckdb_path = dir.path().join("trace.duckdb");
        systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "network_test")
            .expect("DuckDB conversion failed");

        let result = validate_duckdb(&duckdb_path);
        assert!(
            result.is_valid(),
            "[network duckdb] validation failed:\nErrors: {:?}\nWarnings: {:?}",
            result.errors,
            result.warnings
        );

        let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

        let interface_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM network_interface", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);

        assert!(
            interface_count > 0,
            "[network duckdb] network_interface table is empty"
        );
        eprintln!("    {} interfaces in DuckDB", interface_count);

        // --- Check: every network_syscall/network_poll utid joins to thread.utid ---
        let orphaned_utids: i64 = conn
            .query_row(
                "SELECT
                   (SELECT COUNT(*) FROM network_syscall s WHERE NOT EXISTS (SELECT 1 FROM thread t WHERE t.utid = s.utid))
                 + (SELECT COUNT(*) FROM network_poll    p WHERE NOT EXISTS (SELECT 1 FROM thread t WHERE t.utid = p.utid))",
                [],
                |row| row.get(0),
            )
            .expect("Failed to query utid FK integrity");
        assert_eq!(
            orphaned_utids, 0,
            "[network duckdb] {orphaned_utids} network_syscall/poll rows have utid not in thread"
        );

        // Check for TCP state change events
        let state_change_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_packet WHERE event_type = 'TCP state_change'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        eprintln!(
            "    {} TCP state change events in DuckDB",
            state_change_count
        );

        assert!(
            state_change_count > 0,
            "[network duckdb] No TCP state change events recorded. \
             The inet_sock_set_state tracepoint should capture connection lifecycle events."
        );

        // Verify state change events have valid old_state_str and new_state_str values
        let valid_states_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_packet \
                 WHERE event_type = 'TCP state_change' \
                 AND old_state_str IS NOT NULL \
                 AND new_state_str IS NOT NULL \
                 AND old_state_str != 'UNKNOWN' \
                 AND new_state_str != 'UNKNOWN'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        assert!(
            valid_states_count > 0,
            "[network duckdb] TCP state change events have no valid state strings"
        );

        // Check that we see at least ESTABLISHED transitions (from connection setup)
        let established_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_packet \
                 WHERE event_type = 'TCP state_change' \
                 AND new_state_str = 'ESTABLISHED'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        eprintln!("    {} transitions to ESTABLISHED state", established_count);
        assert!(
            established_count > 0,
            "[network duckdb] No ESTABLISHED state transitions found. \
             TCP connections should produce SYN_SENT/SYN_RECV -> ESTABLISHED transitions."
        );

        assert_one_socket_id_per_connect(&conn, addr.port());

        // Check that TIME_WAIT transitions are captured (via tcp_time_wait kprobe rewrite)
        let time_wait_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_packet \
                 WHERE event_type = 'TCP state_change' \
                 AND new_state_str = 'TIME_WAIT'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        eprintln!("    {} transitions to TIME_WAIT state", time_wait_count);
        assert!(
            time_wait_count > 0,
            "[network duckdb] No TIME_WAIT state transitions found. \
             TCP connections should produce FIN_WAIT2/CLOSING -> TIME_WAIT transitions."
        );

        // Check that TIME_WAIT -> CLOSE transitions exist (via inet_twsk_deschedule_put kprobe).
        // Note: these only appear if TIME_WAIT sockets are destroyed during the trace.
        // With short-lived connections on loopback, tw_reuse or RST may destroy them quickly.
        let tw_close_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_packet \
                 WHERE event_type = 'TCP state_change' \
                 AND old_state_str = 'TIME_WAIT' \
                 AND new_state_str = 'CLOSE'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        eprintln!("    {} transitions from TIME_WAIT to CLOSE", tw_close_count);
        // Don't assert on tw_close_count > 0 because TIME_WAIT lasts 60s and
        // the test trace is only 3s. TIME_WAIT → CLOSE may not happen during the trace.

        // The TIME_WAIT rows above came through the leg's default program
        // set, and sysinfo says so: the plain `kprobe` (the trampoline form
        // is opt-in, exercised by `test_e2e_network_tw_leg_trampoline_opt_in`
        // and the forced-fallback test below). Never off — the TIME_WAIT
        // assertion above could not have passed with the leg off.
        let tw_leg: Option<String> = conn
            .query_row("SELECT network_tw_leg FROM sysinfo", [], |row| row.get(0))
            .expect("[network duckdb] sysinfo row missing");
        eprintln!("    network_tw_leg = {tw_leg:?}");
        let tw_leg = tw_leg.expect(
            "[network duckdb] sysinfo.network_tw_leg must be recorded when the network recorder ran",
        );
        assert_eq!(
            tw_leg, "kprobe",
            "[network duckdb] network_tw_leg = {tw_leg}: the classic kprobe set is the default \
             form of the TIME_WAIT leg"
        );

        // This capture ran the state tier only (network_packets is off), so
        // sysinfo says the packets recorder did not run: NULL, never a
        // default of 1 — a consumer scaling by the column must be able to
        // tell "unsampled" from "no packet tables at all". The rate itself
        // is recorded by `test_e2e_network_packet_sample_rate`.
        let packet_sample_rate: Option<i64> = conn
            .query_row(
                "SELECT network_packet_sample_rate FROM sysinfo",
                [],
                |row| row.get(0),
            )
            .expect("[network duckdb] sysinfo row missing");
        eprintln!("    network_packet_sample_rate = {packet_sample_rate:?}");
        assert_eq!(
            packet_sample_rate, None,
            "[network duckdb] sysinfo.network_packet_sample_rate must be NULL when the packets \
             recorder did not run"
        );
    }

    eprintln!("\n  All network suite checks passed");
}

/// The ids of the sockets that one thread connected to 127.0.0.1 and `port`, one
/// after the other: each holds exactly one connect's start. Ids first seen before
/// the first recorded start belong to connects that began before the capture.
fn assert_one_socket_id_per_connect(conn: &duckdb::Connection, port: u16) {
    let (ids, bad): (i64, i64) = conn
        .query_row(
            "WITH event AS ( \
                 SELECT socket_id, ts, \
                        old_state_str = 'CLOSE' AND new_state_str = 'SYN_SENT' AS is_start \
                 FROM network_packet \
                 UNION ALL SELECT socket_id, ts, false FROM network_syscall \
                 UNION ALL SELECT socket_id, ts, false FROM network_poll), \
             client AS ( \
                 SELECT * FROM event WHERE socket_id IN \
                 (SELECT socket_id FROM network_socket \
                  WHERE dest_ip = '127.0.0.1' AND dest_port = ?)), \
             id AS ( \
                 SELECT COUNT(*) FILTER (is_start) AS starts FROM client GROUP BY socket_id \
                 HAVING MIN(ts) >= (SELECT MIN(ts) FROM client WHERE is_start)) \
             SELECT COUNT(*), COUNT(*) FILTER (starts <> 1) FROM id",
            [port],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("Failed to query the connects' socket ids");
    eprintln!("    {ids} socket ids of connects to port {port}");
    assert!(ids > 0, "[network] no connect to port {port} recorded");
    assert_eq!(
        bad, 0,
        "[network] {bad} of {ids} socket ids do not hold exactly one connect's start"
    );
}

/// One connection, one socket id, with the packets recorder on: its start, its
/// SYN, its sends and receives, and, for a connect whose SYN gets no answer,
/// the SYN's timeout. The second listener's accept queue holds two connections,
/// which nobody accepts, so it drops every later SYN.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_network_one_socket_id_per_connect() {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let duckdb_path = dir.path().join("trace.duckdb");
    let config = Config {
        duration: NETWORK_SUITE_DURATION_SECS + 2,
        network: true,
        network_packets: true,
        output_dir: dir.path().to_path_buf(),
        output: duckdb_path.clone(),
        ..Config::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind traffic listener");
    let addr = listener.local_addr().unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").expect("Failed to bind silent listener");
    let silent_addr = silent.local_addr().unwrap();
    // SAFETY: a valid listening socket; this only makes its accept queue shorter.
    assert_eq!(unsafe { libc::listen(silent.as_raw_fd(), 1) }, 0);
    let _queued =
        [(); 2].map(|()| TcpStream::connect(silent_addr).expect("Failed to fill the accept queue"));

    let traffic = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            {
                let mut client = TcpStream::connect(addr).expect("Failed to connect");
                let (mut server, _) = listener.accept().expect("Failed to accept");
                let mut buf = [0u8; 4];
                client.write_all(b"ping").unwrap();
                server.read_exact(&mut buf).unwrap();
                server.write_all(b"pong").unwrap();
                client.read_exact(&mut buf).unwrap();
            }
            thread::sleep(Duration::from_millis(100));
            // Polls the socket while its SYN, which times out after one
            // second, gets no answer.
            TcpStream::connect_timeout(&silent_addr, Duration::from_millis(1200))
                .expect_err("the silent listener answered");
            thread::sleep(Duration::from_millis(100));
        }
    });

    eprintln!("Recording trace (network + packets, connects with and without an answer)...");
    let recorded = systing(config, None);
    traffic.stop();
    recorded.expect("systing recording failed");

    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let syn = "event_type = 'TCP packet_enqueue' AND tcp_flags LIKE 'SYN%'";
    for (port, table, condition) in [
        (addr.port(), "network_packet", syn),
        (addr.port(), "network_syscall", "event_type = 'sendmsg'"),
        (addr.port(), "network_syscall", "event_type = 'recvmsg'"),
        (silent_addr.port(), "network_packet", syn),
        (
            silent_addr.port(),
            "network_packet",
            "event_type = 'TCP rto_timeout'",
        ),
    ] {
        let rows: i64 = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM {table} WHERE {condition} \
                     AND socket_id IN (SELECT socket_id FROM network_socket \
                     WHERE dest_ip = '127.0.0.1' AND dest_port = {port}) \
                     AND socket_id IN (SELECT socket_id FROM network_packet \
                     WHERE old_state_str = 'CLOSE' AND new_state_str = 'SYN_SENT')"
                ),
                [],
                |row| row.get(0),
            )
            .expect("Failed to query the connects' rows");
        eprintln!("    port {port}: {rows} rows in {table} with {condition}");
        assert!(
            rows > 0,
            "no row in {table} with {condition} on a connect's id"
        );
    }
    assert_one_socket_id_per_connect(&conn, addr.port());
    assert_one_socket_id_per_connect(&conn, silent_addr.port());
}

/// One capture with the packets recorder on and `packet_sample_rate = 4`
/// over a TCP ping/pong workload. The rate is rodata, so this is the only
/// capture that loads the BPF object with the sampling arm live (the
/// default-rate captures verify it as dead code); the capture must run,
/// sysinfo must carry the rate for the consumer to scale by, and the
/// diagnostic rows (TCP state changes) — never sampled — must be there in
/// full beside whatever share of the data-path events the hash kept.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_network_packet_sample_rate() {
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let duckdb_path = dir.path().join("trace.duckdb");
    let config = Config {
        duration: NETWORK_SUITE_DURATION_SECS,
        network: true,
        network_packets: true,
        packet_sample_rate: 4,
        output_dir: dir.path().to_path_buf(),
        output: duckdb_path.clone(),
        ..Config::default()
    };

    let traffic = stoppable_workload(|stop| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind traffic listener");
        let addr = listener.local_addr().unwrap();
        while !stop.load(Ordering::Relaxed) {
            if let Ok(mut client) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                if let Ok((mut server, _)) = listener.accept() {
                    let _ = client.write_all(b"ping");
                    let mut buf = [0u8; 4];
                    let _ = server.read_exact(&mut buf);
                    let _ = server.write_all(b"pong");
                    let _ = client.read_exact(&mut buf);
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    eprintln!(
        "Recording trace ({}s, network + packets, packet sample rate 1/4)...",
        NETWORK_SUITE_DURATION_SECS
    );
    let recorded = systing(config, None);
    traffic.stop();
    recorded.expect("systing recording (packets recorder, sample rate 4) failed");

    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let packet_sample_rate: Option<i64> = conn
        .query_row(
            "SELECT network_packet_sample_rate FROM sysinfo",
            [],
            |row| row.get(0),
        )
        .expect("[packet sample] sysinfo row missing");
    eprintln!("    network_packet_sample_rate = {packet_sample_rate:?}");
    assert_eq!(
        packet_sample_rate,
        Some(4),
        "[packet sample] sysinfo.network_packet_sample_rate must record the rate the packets \
         recorder ran with"
    );

    let state_changes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM network_packet WHERE event_type = 'TCP state_change'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    let data_path: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM network_packet WHERE event_type IN \
             ('TCP packet_enqueue', 'TCP packet_send', 'TCP packet_rcv_established', \
              'TCP packet_queue_rcv', 'TCP buffer_queue')",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    eprintln!(
        "    {state_changes} TCP state changes (never sampled), {data_path} data-path packet \
         events kept at 1/4"
    );
    assert!(
        state_changes > 0,
        "[packet sample] the diagnostic rows are never sampled: the connect/close workload \
         must produce TCP state changes at any rate"
    );
}

/// One network capture over a TCP connect/close workload with the opt-in
/// trampoline form of the TIME_WAIT leg (`kernel_hooks: Trampoline`), with
/// the testing-only attach-failure switch on or off. Returns the trace's
/// DuckDB connection and the `sysinfo.network_tw_leg` value.
fn record_network_trampoline_capture(
    dir: &TempDir,
    label: &str,
    force_fallback: bool,
) -> (duckdb::Connection, String) {
    use std::net::TcpStream;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    let config = Config {
        duration: NETWORK_SUITE_DURATION_SECS,
        parquet_only: true,
        network: true,
        kernel_hooks: KernelHooks::Trampoline,
        network_tw_force_fallback: force_fallback,
        output_dir: dir.path().to_path_buf(),
        output: dir.path().join("trace.pb"),
        ..Config::default()
    };

    let traffic = stoppable_workload(move |stop| {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind traffic listener");
        let addr = listener.local_addr().unwrap();
        while !stop.load(Ordering::Relaxed) {
            if let Ok(_stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                let _ = listener.accept();
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    eprintln!("Recording trace ({label})...");
    let recorded = systing(config, None);
    traffic.stop();
    recorded.expect("systing recording (trampoline TIME_WAIT leg) failed");

    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, label)
        .expect("DuckDB conversion failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let tw_leg: Option<String> = conn
        .query_row("SELECT network_tw_leg FROM sysinfo", [], |row| row.get(0))
        .expect("[network tw] sysinfo row missing");
    let tw_leg = tw_leg.expect("[network tw] sysinfo.network_tw_leg must be recorded");
    (conn, tw_leg)
}

/// The TIME_WAIT transitions the trace must carry whichever set attached.
fn assert_time_wait_rows(conn: &duckdb::Connection, form: &str) -> i64 {
    let time_wait_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM network_packet \
             WHERE event_type = 'TCP state_change' \
             AND new_state_str = 'TIME_WAIT'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    eprintln!("    {time_wait_count} transitions to TIME_WAIT state ({form})");
    assert!(
        time_wait_count > 0,
        "[network tw] the {form} must produce the TIME_WAIT transitions"
    );
    time_wait_count
}

/// The opt-in trampoline form of the TIME_WAIT leg (`--kernel-hooks
/// trampoline`): the fentry set attaches on a kernel whose BTF describes the
/// three functions and that can build a trampoline (the rig guest), the
/// trace carries the TIME_WAIT transitions, and sysinfo reads `fentry`
/// (`kprobe:nobtf` only on a kernel whose BTF lacks a function).
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_network_tw_leg_trampoline_opt_in() {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let (conn, tw_leg) = record_network_trampoline_capture(&dir, "network_tw_trampoline", false);
    eprintln!("    network_tw_leg = {tw_leg}");
    assert!(
        tw_leg == "fentry" || tw_leg == "kprobe:nobtf",
        "[network tw trampoline] network_tw_leg = {tw_leg}: the opted-in trampoline form \
         must run (or name why its set was not loaded)"
    );
    assert_time_wait_rows(&conn, "trampoline form");
}

/// The trampoline form's fallback path, forced: with the testing-only
/// switch the trampoline set fails at attach after its first program
/// attached (the partial links dropped, exactly as on a kernel that refuses
/// the trampoline), the kprobe set attaches instead, the trace carries the
/// same TIME_WAIT transitions, and sysinfo names the path the way that host
/// would (`kprobe:notramp`). The positive control for the fallback; runs
/// under the same rig as the network suite.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_network_tw_leg_kprobe_fallback() {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let (conn, tw_leg) = record_network_trampoline_capture(&dir, "network_tw_fallback", true);
    assert_eq!(
        tw_leg, "kprobe:notramp",
        "[network tw fallback] the switch must route the leg through the kprobe set"
    );
    assert_time_wait_rows(&conn, "kprobe set");
}

// =============================================================================
// Network namespace test (unchanged, needs its own recording)
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_network_recording_with_netns() {
    use std::thread;
    use std::time::Duration;

    let netns_env = NetnsTestEnv::new(NetworkTestConfig::default())
        .expect("Failed to create network namespace test environment");

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let config = Config {
        duration: NETNS_RECORDING_DURATION_SECS,
        parquet_only: false,
        network: true,
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    let dest_ip = netns_env.config.ns_ip.to_string();
    let dest_port = netns_env.server_port;

    let server_addr = netns_env.server_addr();
    let traffic = stoppable_workload(move |stop| {
        let mut i = 0u64;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let message = format!("Hello from netns test round {i}");
            if let Ok(mut stream) = std::net::TcpStream::connect(&server_addr) {
                let _ = stream.write_all(message.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut response = Vec::new();
                let _ = stream.read_to_end(&mut response);
            }
            thread::sleep(Duration::from_millis(200));
            i += 1;
        }
    });

    systing(config, None).expect("systing recording failed");
    traffic.stop();
    drop(netns_env);

    // === STRICT ASSERTIONS ===

    assert!(
        dir.path().join("network_socket.parquet").exists(),
        "network_socket.parquet not found"
    );

    let validation_result =
        validate_network_trace(dir.path()).expect("Failed to validate network trace");

    assert!(
        validation_result.socket_count > 0,
        "No sockets recorded. Expected at least one socket for {dest_ip}:{dest_port}",
    );

    assert!(
        validation_result.syscall_count > 0 || validation_result.packet_count > 0,
        "No network activity recorded. syscall_count={}, packet_count={}",
        validation_result.syscall_count,
        validation_result.packet_count
    );

    let poll_count =
        match assert_poll_events_recorded(dir.path(), NetworkTestConfig::TEST_NETWORK_PREFIX) {
            Ok(count) => {
                eprintln!("  Found {count} poll events for test network traffic");
                count
            }
            Err(e) => {
                eprintln!("  Note: poll event validation skipped: {e}");
                0
            }
        };

    // Check traffic through veth (not loopback)
    let socket_path = dir.path().join("network_socket.parquet");
    if socket_path.exists() {
        use arrow::array::StringArray;
        use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
        use std::fs::File;

        let file = File::open(&socket_path).expect("Failed to open network_socket.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        let mut found_netns_traffic = false;
        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");

            if let Some(dest_ips) = batch
                .column_by_name("dest_ip")
                .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            {
                for i in 0..dest_ips.len() {
                    let ip = dest_ips.value(i);
                    if ip.starts_with(NetworkTestConfig::TEST_NETWORK_PREFIX) {
                        found_netns_traffic = true;
                        break;
                    }
                }
            }

            if found_netns_traffic {
                break;
            }
        }

        assert!(
            found_netns_traffic,
            "No traffic to 10.200.x.x network found"
        );
    }

    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    let perfetto_result = validate_perfetto_trace(&trace_path);
    assert!(
        perfetto_result.is_valid(),
        "Perfetto validation failed:\nErrors: {:?}\nWarnings: {:?}",
        perfetto_result.errors,
        perfetto_result.warnings
    );

    eprintln!(
        "  Network namespace test passed: {} sockets, {} syscalls, {} packets, {} poll events",
        validation_result.socket_count,
        validation_result.syscall_count,
        validation_result.packet_count,
        poll_count
    );
}

// =============================================================================
// Pystacks tests (each needs its own Python process)
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_symbol_resolution() {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::fs::File;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let defs = r#"
def systing_test_leaf_function():
    """Leaf function that does busy work to show up in profiling."""
    total = 0
    for i in range(1000000):
        total += i * i
    return total

def systing_test_middle_function():
    """Middle function that calls the leaf."""
    result = 0
    for _ in range(50):
        result += systing_test_leaf_function()
    return result

def systing_test_outer_function():
    """Outer function that calls middle."""
    return systing_test_middle_function()
"#;

    let workload = spawn_python_workload(
        pyenv_python(PYTHON_313_VERSION),
        dir.path(),
        "test_pystacks.py",
        defs,
        "systing_test_outer_function()",
    );
    eprintln!("Started Python process with PID: {}", workload.pid);

    let config = Config {
        duration: 3,
        parquet_only: false,
        collect_pystacks: true,
        pystacks_pids: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    // === VALIDATE PARQUET OUTPUT ===

    // List output files for diagnostic purposes
    eprintln!("  Output files:");
    if let Ok(entries) = std::fs::read_dir(dir.path()) {
        for entry in entries.flatten() {
            eprintln!("    {}", entry.file_name().to_string_lossy());
        }
    }

    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[pystacks symbol] stack.parquet not found"
    );

    let file = File::open(&stack_parquet).expect("Failed to open stack.parquet");
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
    let reader = builder.build().expect("Failed to build reader");

    let mut found_python_symbols = false;
    let mut found_test_functions: Vec<String> = Vec::new();
    let mut all_function_names: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let expected_functions = [
        "systing_test_leaf_function",
        "systing_test_middle_function",
        "systing_test_outer_function",
    ];

    for batch_result in reader {
        let batch = batch_result.expect("Failed to read batch");

        if let Some(frame_names_col) = batch.column_by_name("frame_names") {
            use arrow::array::{ListArray, StringArray};

            let list_array = frame_names_col
                .as_any()
                .downcast_ref::<ListArray>()
                .expect("frame_names should be a ListArray");

            for i in 0..list_array.len() {
                if list_array.is_null(i) {
                    continue;
                }

                let inner = list_array.value(i);
                let string_array = inner
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .expect("frame_names inner should be StringArray");

                for j in 0..string_array.len() {
                    if string_array.is_null(j) {
                        continue;
                    }
                    let func_name = string_array.value(j);

                    if func_name.contains("(python)") {
                        found_python_symbols = true;
                        all_function_names.insert(func_name.to_string());

                        for expected in &expected_functions {
                            if func_name.contains(expected)
                                && !found_test_functions.contains(&expected.to_string())
                            {
                                found_test_functions.push(expected.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // Log discovered function names for CI debugging
    let sample_names: Vec<_> = all_function_names.iter().take(20).collect();
    eprintln!(
        "  Found {} unique Python function names (first 20): {:?}",
        all_function_names.len(),
        sample_names
    );

    assert!(
        found_python_symbols,
        "[pystacks symbol] No Python symbols found in stack.parquet"
    );

    assert!(
        !found_test_functions.is_empty(),
        "[pystacks symbol] No expected test functions found. Expected at least one of: {:?}",
        expected_functions
    );

    // Verify stack_sample.parquet has samples
    let stack_sample_parquet = dir.path().join("stack_sample.parquet");
    assert!(
        stack_sample_parquet.exists(),
        "[pystacks symbol] stack_sample.parquet not found"
    );

    let file = File::open(&stack_sample_parquet).expect("Failed to open stack_sample.parquet");
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
    let reader = builder.build().expect("Failed to build reader");

    let mut sample_count = 0;
    for batch_result in reader {
        let batch = batch_result.expect("Failed to read batch");
        sample_count += batch.num_rows();
    }

    assert!(sample_count > 0, "[pystacks symbol] No stack samples found");

    // === VALIDATE PERFETTO OUTPUT ===

    assert!(trace_path.exists(), "trace.pb not found");

    use perfetto_protos::trace::Trace;
    use protobuf::Message;
    use std::io::Read;

    let mut trace_data = Vec::new();
    File::open(&trace_path)
        .expect("Failed to open trace.pb")
        .read_to_end(&mut trace_data)
        .expect("Failed to read trace.pb");

    let trace = Trace::parse_from_bytes(&trace_data).expect("Failed to parse Perfetto trace");

    let mut found_python_interned = false;
    for packet in trace.packet.iter() {
        if let Some(interned) = packet.interned_data.as_ref() {
            for func_name in interned.function_names.iter() {
                if let Some(name_bytes) = &func_name.str {
                    if let Ok(name) = std::str::from_utf8(name_bytes) {
                        if name.contains("(python)") {
                            found_python_interned = true;
                            break;
                        }
                    }
                }
            }
        }
        if found_python_interned {
            break;
        }
    }

    assert!(
        found_python_interned,
        "[pystacks symbol] No Python symbols found in Perfetto interned data"
    );

    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "[pystacks symbol] Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    let perfetto_result = validate_perfetto_trace(&trace_path);
    assert!(
        perfetto_result.is_valid(),
        "[pystacks symbol] Perfetto validation failed:\nErrors: {:?}\nWarnings: {:?}",
        perfetto_result.errors,
        perfetto_result.warnings
    );

    eprintln!(
        "  Pystacks symbol resolution passed: {} samples, {} test functions",
        sample_count,
        found_test_functions.len()
    );
}

#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_sleep_stacks() {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::collections::HashMap;
    use std::fs::File;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let defs = r#"
def systing_sleep_leaf_function():
    """Leaf function that sleeps - should appear in STACK_SLEEP samples."""
    time.sleep(0.05)

def systing_sleep_middle_function():
    """Middle function that calls the sleep leaf."""
    for _ in range(2):
        systing_sleep_leaf_function()

def systing_cpu_leaf_function():
    """Leaf function that does CPU work - should appear in STACK_RUNNING samples."""
    total = 0
    for i in range(100000):
        total += i * i
    return total

def systing_cpu_middle_function():
    """Middle function that calls the CPU leaf."""
    return systing_cpu_leaf_function()
"#;

    // The assertions need samples of BOTH phases inside the trace window, so
    // each loop iteration keeps both phases short: a long CPU phase (CPU work
    // runs 10-20x slower under emulation) can otherwise swallow the whole
    // window and leave zero sleep samples, depending on where the window
    // lands relative to the alternation.
    let workload = spawn_python_workload(
        pyenv_python(PYTHON_313_VERSION),
        dir.path(),
        "test_sleep_pystacks.py",
        defs,
        "systing_cpu_middle_function()\nsysting_sleep_middle_function()",
    );
    eprintln!("Started Python process with PID: {}", workload.pid);

    let config = Config {
        duration: 5,
        parquet_only: false,
        collect_pystacks: true,
        pystacks_pids: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    // === LOAD STACK.PARQUET INTO A MAP ===
    let stack_parquet = dir.path().join("stack.parquet");
    assert!(stack_parquet.exists(), "stack.parquet not found");

    let mut stack_frames: HashMap<i64, Vec<String>> = HashMap::new();
    {
        let file = File::open(&stack_parquet).expect("Failed to open stack.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");

            let id_col = batch
                .column_by_name("id")
                .expect("id column missing")
                .as_any()
                .downcast_ref::<arrow::array::Int64Array>()
                .expect("id should be Int64");

            let frame_names_col = batch
                .column_by_name("frame_names")
                .expect("frame_names column missing")
                .as_any()
                .downcast_ref::<arrow::array::ListArray>()
                .expect("frame_names should be ListArray");

            for i in 0..batch.num_rows() {
                let stack_id = id_col.value(i);
                let mut frames = Vec::new();

                if !frame_names_col.is_null(i) {
                    let inner = frame_names_col.value(i);
                    let string_array = inner
                        .as_any()
                        .downcast_ref::<arrow::array::StringArray>()
                        .expect("inner should be StringArray");

                    for j in 0..string_array.len() {
                        if !string_array.is_null(j) {
                            frames.push(string_array.value(j).to_string());
                        }
                    }
                }

                stack_frames.insert(stack_id, frames);
            }
        }
    }

    // === ANALYZE STACK_SAMPLE.PARQUET ===
    let stack_sample_parquet = dir.path().join("stack_sample.parquet");
    assert!(
        stack_sample_parquet.exists(),
        "stack_sample.parquet not found"
    );

    let mut sleep_samples_total = 0;
    let mut sleep_samples_with_python = 0;
    let mut running_samples_total = 0;
    let mut running_samples_with_python = 0;

    {
        let file = File::open(&stack_sample_parquet).expect("Failed to open stack_sample.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");

            let stack_id_col = batch
                .column_by_name("stack_id")
                .expect("stack_id column missing")
                .as_any()
                .downcast_ref::<arrow::array::Int64Array>()
                .expect("stack_id should be Int64");

            let stack_event_type_col = batch
                .column_by_name("stack_event_type")
                .expect("stack_event_type column missing")
                .as_any()
                .downcast_ref::<arrow::array::Int8Array>()
                .expect("stack_event_type should be Int8");

            for i in 0..batch.num_rows() {
                let stack_id = stack_id_col.value(i);
                let stack_event_type = stack_event_type_col.value(i);

                let frames = stack_frames.get(&stack_id).cloned().unwrap_or_default();
                let has_python = frames.iter().any(|f| f.contains("(python)"));

                match stack_event_type {
                    0 | 2 => {
                        sleep_samples_total += 1;
                        if has_python {
                            sleep_samples_with_python += 1;
                        }
                    }
                    1 => {
                        running_samples_total += 1;
                        if has_python {
                            running_samples_with_python += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    assert!(
        running_samples_total > 0,
        "No STACK_RUNNING samples captured"
    );
    assert!(sleep_samples_total > 0, "No STACK_SLEEP samples captured");

    assert!(
        running_samples_with_python > 0,
        "No Python symbols in STACK_RUNNING samples"
    );

    assert!(
        sleep_samples_with_python > 0,
        "No Python symbols in STACK_SLEEP samples"
    );

    eprintln!(
        "  Pystacks sleep stacks passed: running={}/{}, sleep={}/{}",
        running_samples_with_python,
        running_samples_total,
        sleep_samples_with_python,
        sleep_samples_total
    );
}

#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_frame_error_rate() {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::fs::File;

    let python_bin = match try_pyenv_python(PYTHON_311_VERSION) {
        Some(p) => p,
        None => {
            println!(
                "SKIPPED: Python {} not installed. Install with: ./scripts/setup-pystacks.sh",
                PYTHON_311_VERSION
            );
            return;
        }
    };

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let defs = r#"
def level3():
    total = 0
    for i in range(100000):
        total += i * i
    return total

def level2():
    return level3()

def level1():
    return level2()
"#;

    let workload = spawn_python_workload(
        &python_bin,
        dir.path(),
        "test_frame_error.py",
        defs,
        "level1()",
    );

    let config = Config {
        duration: 3,
        parquet_only: false,
        collect_pystacks: true,
        pystacks_pids: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    let stack_parquet = dir.path().join("stack.parquet");
    assert!(stack_parquet.exists(), "stack.parquet not found");

    let file = File::open(&stack_parquet).expect("Failed to open stack.parquet");
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
    let reader = builder.build().expect("Failed to build reader");

    let mut total_python_stacks = 0;
    let mut frame_error_not_at_bottom = 0;
    let mut expected_functions_found = 0;
    let mut total_rows = 0;
    let mut sample_other: Option<Vec<String>> = None;

    for batch_result in reader {
        let batch = batch_result.expect("Failed to read batch");

        let frame_names_col = batch
            .column_by_name("frame_names")
            .expect("frame_names column missing")
            .as_any()
            .downcast_ref::<arrow::array::ListArray>()
            .expect("frame_names should be ListArray");

        for i in 0..batch.num_rows() {
            if frame_names_col.is_null(i) {
                continue;
            }
            total_rows += 1;

            let inner = frame_names_col.value(i);
            let string_array = inner
                .as_any()
                .downcast_ref::<arrow::array::StringArray>()
                .expect("inner should be StringArray");

            let frames: Vec<String> = (0..string_array.len())
                .filter_map(|j| {
                    if string_array.is_null(j) {
                        None
                    } else {
                        Some(string_array.value(j).to_string())
                    }
                })
                .collect();

            let is_our_stack = frames.iter().any(|f| f.contains("test_frame_error.py"));
            if !is_our_stack {
                if sample_other.is_none() && frames.iter().any(|f| f.contains("(python)")) {
                    sample_other = Some(frames.clone());
                }
                continue;
            }

            total_python_stacks += 1;

            let has_frame_error = frames.iter().any(|f| f.contains("Frame Error"));
            if has_frame_error {
                for (idx, frame) in frames.iter().enumerate() {
                    if frame.contains("Frame Error") {
                        let python_frames_before = frames[..idx]
                            .iter()
                            .filter(|f| f.contains("(python)"))
                            .count();
                        if python_frames_before < 2 {
                            frame_error_not_at_bottom += 1;
                        }
                        break;
                    }
                }
            }

            let has_level3 = frames.iter().any(|f| f.contains("level3"));
            let has_level2 = frames.iter().any(|f| f.contains("level2"));
            let has_level1 = frames.iter().any(|f| f.contains("level1"));
            if has_level3 && has_level2 && has_level1 {
                expected_functions_found += 1;
            }
        }
    }

    assert!(
        total_python_stacks > 0,
        "No Python stacks captured: {total_rows} total stack rows, sample (python) stack that \
         didn't match test_frame_error.py: {sample_other:?}"
    );

    assert!(
        expected_functions_found > 0,
        "No stacks with expected level1/level2/level3 functions"
    );

    assert!(
        frame_error_not_at_bottom == 0,
        "{} stacks have Frame Error at unexpected positions",
        frame_error_not_at_bottom
    );
}

/// Records on-CPU stacks of `pid`, with Python frames, for `duration` seconds in
/// `dir`. Returns a function that counts rows of the view `python_stack`: one row
/// per distinct stack, with `names` its Python function names, root first.
fn count_in_sampled_python_stacks(dir: &TempDir, pid: u32, duration: u64) -> impl Fn(&str) -> i64 {
    let config = Config {
        duration,
        pid: vec![pid],
        pystacks_pids: vec![pid],
        output_dir: dir.path().to_path_buf(),
        sample_freq: 1999,
        no_sched: true,
        no_irq: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        collect_pystacks: true,
        parquet_only: true,
        ..Config::default()
    };
    systing(config, None).expect("systing recording failed");
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    conn.execute_batch(&format!(
        "CREATE VIEW python_stack AS SELECT * FROM (SELECT list_transform( \
             list_filter(frame_names, f -> contains(f, ' (python) [')), \
             f -> f[:strpos(f, ' (python) [') - 1]) AS names \
         FROM read_parquet('{}')) WHERE len(names) > 0",
        dir.path().join("stack.parquet").display()
    ))
    .expect("Failed to read the stacks");
    move |from_where: &str| {
        conn.query_row(&format!("SELECT count(*) FROM {from_where}"), [], |row| {
            row.get(0)
        })
        .expect("Failed to count")
    }
}

/// A sample's walk goes on past a frame whose code object cannot be read: the
/// frame shows as "[Frame Error]" and its callers are all there.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_pystacks_walk_goes_on_past_a_code_object_that_cannot_be_read() {
    let defs = r#"
import ctypes, gc, mmap
gc.disable()
libc = ctypes.CDLL(None)
libc.mallopt(-3, 65536)  # M_MMAP_THRESHOLD
def leaf():
    page = id(middle.__code__) & ~(mmap.PAGESIZE - 1)
    assert id(middle.__code__) - page == 16, "the code object shares its first page"
    assert libc.mprotect(ctypes.c_void_p(page), mmap.PAGESIZE, 0) == 0
    with open(sys.argv[1], "w") as f:
        f.write("ready")
    while True:
        pass
exec("def middle():\n" + "    x = 1\n" * 50000 + "    leaf()\n")
def outer():
    middle()
"#;
    for version in [PYTHON_312_VERSION, PYTHON_313_VERSION] {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let workload = spawn_python_workload(
            pyenv_python(version),
            dir.path(),
            "unreadable_code.py",
            defs,
            "outer()",
        );
        let count = count_in_sampled_python_stacks(&dir, workload.pid, 3);
        drop(workload);

        assert!(
            count("python_stack WHERE names = ['<module>', 'outer', '[Frame Error]', 'leaf']") > 0,
            "[{version}] no stack with the callers of the frame that cannot be read"
        );
        assert_eq!(
            count("python_stack WHERE names[1] != '<module>'"),
            0,
            "[{version}] stacks that do not reach <module>"
        );
    }
}

// =============================================================================
// Per-version pystacks tests
//
// Each test validates that pystacks works with a specific Python version.
// Run individually to narrow down version-specific issues:
//   ./scripts/run-integration-tests.sh trace_validation test_pystacks_python38
//   ./scripts/run-integration-tests.sh trace_validation test_pystacks_python313
// =============================================================================

/// Helper: trace a Python script with pystacks and verify symbols appear.
fn run_pystacks_version_test(full_ver: &str) {
    let python_bin = pyenv_python(full_ver);

    let defs = r#"
def pystacks_version_test_function():
    """Function that does busy work to show up in profiling."""
    total = 0
    for i in range(1000000):
        total += i * i
    return total
"#;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let workload = spawn_python_workload(
        &python_bin,
        dir.path(),
        "test_version.py",
        defs,
        "pystacks_version_test_function()",
    );
    eprintln!("Started Python {} with PID: {}", full_ver, workload.pid);

    let config = Config {
        duration: 3,
        parquet_only: true,
        collect_pystacks: true,
        pystacks_pids: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[Python {}] stack.parquet not found",
        full_ver
    );

    let (found_python_symbols, found_test_function) =
        find_python_symbols_in_parquet(&stack_parquet, "pystacks_version_test_function");

    assert!(
        found_python_symbols,
        "[Python {}] No Python symbols found in stack.parquet. \
         The offsets for this version may be wrong.",
        full_ver
    );

    assert!(
        found_test_function,
        "[Python {}] Expected function 'pystacks_version_test_function' not found. \
         Python symbols were found but the target function was not resolved.",
        full_ver
    );

    eprintln!("  Python {} passed", full_ver);
}

#[test]
#[ignore]
fn test_pystacks_python38() {
    run_pystacks_version_test(PYTHON_38_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python39() {
    run_pystacks_version_test(PYTHON_39_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python310() {
    run_pystacks_version_test(PYTHON_310_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python311() {
    run_pystacks_version_test(PYTHON_311_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python312() {
    run_pystacks_version_test(PYTHON_312_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python313() {
    run_pystacks_version_test(PYTHON_313_VERSION);
}

#[test]
#[ignore]
fn test_pystacks_python314() {
    run_pystacks_version_test(PYTHON_314_VERSION);
}

/// Every mmap and munmap row keeps the frames that belong to it, though
/// threads are scheduled out in mid-walk. Each worker says who it
/// is twice, in its function names and in the length of its mappings. To make
/// walks overlap, the workers share one CPU, map from the bottom of a deep
/// stack, and lose the CPU thousands of times a second to a real-time thread.
/// The trampoline hooks can be preempted wherever the kernel preempts kernel
/// code (not with preempt=none or voluntary); the default hooks from Linux 7.2.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_memory_rows_keep_their_frames() {
    const WORKERS: i64 = 6;
    /// Worker `n` maps `FIRST_PAGES + n` pages: lengths nothing else asks for.
    const FIRST_PAGES: i64 = 101;

    let Some(cpu) = spare_cpu() else {
        eprintln!("skipping: needs two CPUs, one for the workers and one for the recorder");
        return;
    };
    let dir = TempDir::new().expect("Failed to create temp dir");
    let python = pyenv_python(PYTHON_313_VERSION);

    let waker = spawn_python_workload(
        &python,
        dir.path(),
        "waker.py",
        &format!("import os\nos.sched_setaffinity(0, {{{cpu}}})"),
        "time.sleep(0.0002)",
    );
    let param = libc::sched_param { sched_priority: 1 };
    // SAFETY: `param` outlives the call, which only reads it.
    if unsafe { libc::sched_setscheduler(waker.pid as i32, libc::SCHED_FIFO, &param) } != 0 {
        eprintln!(
            "skipping: cannot make the waker real-time ({})",
            std::io::Error::last_os_error()
        );
        return;
    }
    let workers: Vec<PythonWorkload> = (0..WORKERS)
        .map(|n| {
            let defs = format!(
                "import mmap, os\n\
                 os.sched_setaffinity(0, {{{cpu}}})\n\
                 def systing_own_{n}_leaf():\n\
                 \x20   for _ in range(200):\n\
                 \x20       mmap.mmap(-1, {length}).close()\n\
                 def systing_own_{n}_rec(depth):\n\
                 \x20   if depth:\n\
                 \x20       systing_own_{n}_rec(depth - 1)\n\
                 \x20   else:\n\
                 \x20       systing_own_{n}_leaf()\n",
                length = 4096 * (FIRST_PAGES + n),
            );
            spawn_python_workload(
                &python,
                dir.path(),
                &format!("own_{n}.py"),
                &defs,
                &format!("systing_own_{n}_rec(60)"),
            )
        })
        .collect();

    let config = Config {
        duration: 5,
        parquet_only: true,
        collect_pystacks: true,
        memory: true,
        kernel_hooks: KernelHooks::Trampoline,
        pid: workers.iter().map(|worker| worker.pid).collect(),
        output_dir: dir.path().to_path_buf(),
        output: dir.path().join("trace.pb"),
        ..Config::default()
    };
    systing(config, None).expect("systing recording failed");
    drop(workers);
    drop(waker);

    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "memory_rows")
        .expect("DuckDB conversion failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let (own, foreign, seen): (i64, i64, i64) = conn
        .query_row(
            &format!(
                "WITH named AS (
                     SELECT s.id AS stack_id,
                            CAST(regexp_extract(f.name, 'systing_own_([0-9]+)_', 1) AS BIGINT)
                                AS worker
                     FROM (SELECT id, unnest(frame_ids) AS frame_id FROM stack) s
                     JOIN frame f ON f.id = s.frame_id
                     WHERE regexp_matches(f.name, 'systing_own_[0-9]+_')
                 ), calls AS (
                     SELECT stack_id, size // 4096 - {FIRST_PAGES} AS worker
                     FROM memory_map
                     WHERE size % 4096 = 0
                 )
                 SELECT COUNT(*) FILTER (WHERE n.worker = c.worker),
                        COUNT(*) FILTER (WHERE n.worker <> c.worker),
                        COUNT(DISTINCT c.worker)
                 FROM calls c
                 JOIN named n USING (stack_id)
                 WHERE c.worker BETWEEN 0 AND {WORKERS} - 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("Failed to query the workers' memory_map rows");
    // A skipped run mostly means that a thread was scheduled out inside a
    // program, which is how walks come to overlap.
    let last_of = |track: &str| -> Option<f64> {
        conn.query_row(
            "SELECT MAX(c.value)
             FROM counter c
             JOIN counter_track t ON c.track_id = t.id
             WHERE t.name = ?",
            [track],
            |row| row.get(0),
        )
        .expect("Failed to query a missed-events track")
    };
    let skipped = last_of("Missed kernel-skipped events");
    let refused = last_of("Missed python-stack events");
    eprintln!(
        "{own} frames in the right rows, {foreign} in the wrong ones, {seen} workers; \
         runs skipped by the kernel: {skipped:?}, walks without a scratch slot: {refused:?}"
    );
    if skipped == Some(0.0) {
        eprintln!(
            "the kernel skipped no run, so walks may not have overlapped: this proves little"
        );
    }

    assert_eq!(
        seen, WORKERS,
        "not every worker has rows with Python frames"
    );
    assert!(own > 10_000, "too few frames to tell: {own}");
    assert_eq!(foreign, 0, "memory_map rows show the wrong Python frames");
    assert!(
        refused.is_some(),
        "no track of walks without a scratch slot"
    );
}

// =============================================================================
// Pystacks dynamic process discovery
//
// These tests exercise the paths where Python work runs in a process that did
// NOT exist (or was not yet a Python process) when systing started. The
// recorder must keep the BPF `targeted_pids` / `pystacks_pid_config` maps in
// sync as the process tree changes:
//
//   - new threads share the parent's tgid, so they "just work" once the
//     process is registered (test_pystacks_threads validates this stays true)
//   - forked children get a new tgid, so the BPF fork tracepoint must
//     propagate the parent's pystacks config to the child
//     (test_pystacks_fork, test_pystacks_multiprocessing)
//   - fork+exec into a different python (subprocess re-exec) must re-discover
//     via the exec event handler (test_pystacks_fork_exec)
// =============================================================================

/// Run a pystacks workload, record a trace, and assert that `target_function`
/// shows up as a Python frame in `stack.parquet`.
///
/// `defs` and `loop_body` are passed straight to `spawn_python_workload`.
fn run_pystacks_workload_and_check(
    test_label: &str,
    defs: &str,
    loop_body: &str,
    target_function: &str,
    duration: u64,
) {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let workload = spawn_python_workload(
        pyenv_python(PYTHON_313_VERSION),
        dir.path(),
        &format!("{test_label}.py"),
        defs,
        loop_body,
    );
    eprintln!("[{test_label}] Started Python parent PID: {}", workload.pid);

    let config = Config {
        duration,
        parquet_only: true,
        collect_pystacks: true,
        // Filter to the workload pid so the trace stays small. Forked
        // descendants are added to the BPF `pids` map automatically by the
        // sched_process_fork tracepoint, so they remain in scope. We do NOT
        // pass `pystacks_pids` so the `--pid` filter path is exercised
        // (the more common usage and the one that drives auto-discovery).
        pid: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[{test_label}] stack.parquet not found"
    );

    let (found_python_symbols, found_target) =
        find_python_symbols_in_parquet(&stack_parquet, target_function);

    assert!(
        found_python_symbols,
        "[{test_label}] No Python symbols found in stack.parquet at all"
    );
    assert!(
        found_target,
        "[{test_label}] Expected python function '{target_function}' not found in stack.parquet. \
         Python stacks for the spawned worker were not captured."
    );

    eprintln!("[{test_label}] passed");
}

/// New threads share the parent's tgid, so the `targeted_pids` /
/// `pystacks_pid_config` lookups (keyed by tgid) cover them automatically.
/// This is a regression guard so that future changes don't accidentally key
/// on the per-thread pid.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_threads() {
    let defs = r#"
import threading

state = {"calls": 0}

def systing_thread_worker_function():
    """Runs only on the spawned thread; must show up in pystacks samples."""
    while True:
        total = 0
        for i in range(1000000):
            total += i * i

def systing_thread_step():
    state["calls"] += 1
    if state["calls"] == 1:
        # Warm-up iteration runs before the ready marker is written -- just
        # busy spin so the parent looks like a real python process.
        total = 0
        for i in range(1000000):
            total += i * i
        return
    if state["calls"] == 2:
        # Spawn the worker thread on the first post-ready iteration so it's
        # born after systing has started (and possibly after BPF attach).
        # Either way the tgid lookup covers it -- that's what the test
        # asserts -- but spawning here exercises the "thread born during
        # the trace" case rather than only "thread already alive at attach."
        t = threading.Thread(target=systing_thread_worker_function, daemon=True)
        t.start()
        return
    # Steady state: parent stays mostly idle so the worker thread gets the GIL.
    time.sleep(0.1)
"#;

    run_pystacks_workload_and_check(
        "test_pystacks_threads",
        defs,
        "systing_thread_step()",
        "systing_thread_worker_function",
        5,
    );
}

/// `os.fork()` children get a new tgid. The BPF sched_process_fork tracepoint
/// must propagate the parent's pystacks config to the child or all of the
/// child's Python stacks are dropped.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_fork() {
    let defs = r#"
import os

state = {"calls": 0, "worker": None}
PARENT_PID = os.getpid()

def systing_fork_worker_function():
    """Runs only in the forked child; must show up in pystacks samples."""
    total = 0
    for i in range(1000000):
        total += i * i
    return total

def systing_fork_step():
    state["calls"] += 1
    if state["calls"] == 1:
        # Warm-up iteration runs before the ready marker is written -- just
        # busy spin so the parent looks like a real python process.
        total = 0
        for i in range(1000000):
            total += i * i
        return
    # Kill the previous worker (if any) and fork a fresh one. systing's BPF
    # setup time is variable (skel.load() alone can take 2-3s on a debug
    # build), so a single fork at a fixed delay races against the
    # sched_process_fork tracepoint attaching. Re-forking once a second is
    # robust: at least one fork lands after the tracepoint is live, and
    # that fork's pystacks config gets propagated.
    if state["worker"] is not None:
        try:
            os.kill(state["worker"], 9)
            os.waitpid(state["worker"], 0)
        except (OSError, ChildProcessError):
            pass
    pid = os.fork()
    if pid == 0:
        # Exit when the parent disappears (drop() SIGKILLs it) so we
        # don't leave an orphan spinning forever after the test ends.
        while os.getppid() == PARENT_PID:
            systing_fork_worker_function()
        os._exit(0)
    state["worker"] = pid
    time.sleep(1.0)
"#;

    run_pystacks_workload_and_check(
        "test_pystacks_fork",
        defs,
        "systing_fork_step()",
        "systing_fork_worker_function",
        6,
    );
}

/// `multiprocessing.Process` with the (Linux default) `fork` start method
/// is the most common way Python apps fan out CPU work. It's the same
/// kernel-level fork as `os.fork()`, but goes through the multiprocessing
/// bootstrap, so it exercises a deeper Python stack and a longer setup
/// window before the worker reaches its target function.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_multiprocessing() {
    let defs = r#"
import multiprocessing, os

state = {"calls": 0, "worker": None}
PARENT_PID = os.getpid()

def systing_mp_worker_function():
    """multiprocessing target; must show up in pystacks samples."""
    # Exit when the parent disappears (drop() SIGKILLs it -- bypasses
    # multiprocessing's own daemon cleanup, which uses atexit).
    while os.getppid() == PARENT_PID:
        total = 0
        for i in range(1000000):
            total += i * i

def systing_mp_step():
    state["calls"] += 1
    if state["calls"] == 1:
        # Warm-up iteration: just busy spin (see test_pystacks_fork).
        total = 0
        for i in range(1000000):
            total += i * i
        return
    # Re-fork once a second so at least one fork lands after BPF attach
    # (see test_pystacks_fork for why a fixed delay is racy).
    if state["worker"] is not None:
        try:
            state["worker"].kill()
            state["worker"].join(timeout=2)
        except Exception:
            pass
    ctx = multiprocessing.get_context("fork")
    p = ctx.Process(target=systing_mp_worker_function, daemon=True)
    p.start()
    state["worker"] = p
    time.sleep(1.0)
"#;

    run_pystacks_workload_and_check(
        "test_pystacks_multiprocessing",
        defs,
        "systing_mp_step()",
        "systing_mp_worker_function",
        6,
    );
}

/// fork + exec into a fresh python (`subprocess.Popen([sys.executable, ...])`)
/// — the most common subprocess pattern for Python services. The forked child
/// inherits the parent's pystacks config (from the fork tracepoint) but then
/// execs into a brand new address space, so the inherited config is stale and
/// must be cleared. The exec event handler should then re-discover the new
/// python and re-register it.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_fork_exec() {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    // The subprocess script: a busy loop with a unique function name so we
    // can find it in stack.parquet.
    let child_script = dir.path().join("test_pystacks_fork_exec_child.py");
    std::fs::write(
        &child_script,
        r#"
import os
_initial_ppid = os.getppid()

def systing_fork_exec_child_function():
    total = 0
    for i in range(1000000):
        total += i * i
    return total

# Exit when the parent disappears so we don't leave an orphan spinning forever.
while os.getppid() == _initial_ppid:
    systing_fork_exec_child_function()
"#,
    )
    .expect("write child script");
    let child_script_str = child_script.to_string_lossy();

    let defs = format!(
        r#"
import os, subprocess

state = {{"calls": 0, "worker": None}}
CHILD_SCRIPT = "{child_script_str}"

def systing_fork_exec_step():
    state["calls"] += 1
    if state["calls"] == 1:
        total = 0
        for i in range(1000000):
            total += i * i
        return
    # Re-fork+exec once a second so at least one lands after BPF attach
    # (see test_pystacks_fork for why a fixed delay is racy).
    if state["worker"] is not None:
        try:
            state["worker"].kill()
            state["worker"].wait(timeout=2)
        except Exception:
            pass
    # subprocess.Popen forks then execs into a fresh python. The forked
    # child briefly inherits the parent's pystacks config (correct, since
    # the address space is shared CoW until exec) and then execs into a
    # brand new address space (the inherited config must be cleared).
    p = subprocess.Popen([sys.executable, CHILD_SCRIPT])
    state["worker"] = p
    time.sleep(1.0)
"#
    );

    let workload = spawn_python_workload(
        pyenv_python(PYTHON_313_VERSION),
        dir.path(),
        "test_pystacks_fork_exec.py",
        &defs,
        "systing_fork_exec_step()",
    );
    eprintln!(
        "[test_pystacks_fork_exec] Started Python parent PID: {}",
        workload.pid
    );

    let config = Config {
        // Longer duration: the exec re-discovery path goes through userspace
        // (read /proc/<pid>/maps, parse ELF, ...) and may need the retry
        // backoff (~100ms). Give it plenty of room.
        duration: 8,
        parquet_only: true,
        collect_pystacks: true,
        pid: vec![workload.pid],
        output_dir: dir.path().to_path_buf(),
        output: trace_path,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    drop(workload);

    // subprocess child can outlive the workload's drop; clean it up so it
    // doesn't keep burning CPU after the test.
    let _ = std::process::Command::new("pkill")
        .args(["-f", &child_script_str])
        .status();

    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[test_pystacks_fork_exec] stack.parquet not found"
    );

    let (found_python_symbols, found_target) =
        find_python_symbols_in_parquet(&stack_parquet, "systing_fork_exec_child_function");

    assert!(
        found_python_symbols,
        "[test_pystacks_fork_exec] No Python symbols found in stack.parquet at all"
    );
    assert!(
        found_target,
        "[test_pystacks_fork_exec] Expected python function 'systing_fork_exec_child_function' \
         not found in stack.parquet. The exec-event re-discovery path is not registering the \
         re-exec'd python."
    );

    eprintln!("[test_pystacks_fork_exec] passed");
}

// =============================================================================
// Consolidated run command suite
//
// Tests the `systing -- <command>` mode. Each sub-test needs its own systing
// invocation (different commands), but they're consolidated into one test
// function to reduce overhead. Also includes the parquet_only mode check.
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_run_command_suite() {
    use arrow::array::{Int32Array, StringArray};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::fs::File;

    // --- Sub-test: basic command with perfetto output (combines basic + perfetto_output) ---
    eprintln!("\n  run command: basic (sleep 0.5, with perfetto)...");
    {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let trace_path = dir.path().join("trace.pb");

        let run_cmd = vec!["sleep".to_string(), "0.5".to_string()];
        let traced_child =
            systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");
        let child_pid = traced_child.pid;

        let config = Config {
            parquet_only: false,
            output_dir: dir.path().to_path_buf(),
            output: trace_path.clone(),
            ..Config::default()
        };

        let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
        assert_eq!(
            exit_code, 0,
            "[run cmd basic] sleep should exit with code 0"
        );

        // Check parquet output
        assert!(
            dir.path().join("process.parquet").exists(),
            "[run cmd basic] process.parquet not found"
        );
        assert!(
            dir.path().join("sched_slice.parquet").exists(),
            "[run cmd basic] sched_slice.parquet not found"
        );

        // Verify traced command appears in process.parquet
        let file =
            File::open(dir.path().join("process.parquet")).expect("Failed to open process.parquet");
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
        let reader = builder.build().expect("Failed to build reader");

        let mut found_child = false;
        for batch_result in reader {
            let batch = batch_result.expect("Failed to read batch");

            let pids = batch
                .column_by_name("pid")
                .and_then(|c| c.as_any().downcast_ref::<Int32Array>());
            let names = batch
                .column_by_name("name")
                .and_then(|c| c.as_any().downcast_ref::<StringArray>());

            if let (Some(pids), Some(_names)) = (pids, names) {
                for i in 0..batch.num_rows() {
                    if pids.value(i) == child_pid as i32 {
                        found_child = true;
                    }
                }
            }
        }

        assert!(
            found_child,
            "[run cmd basic] Traced command (PID {}) not found in process.parquet",
            child_pid
        );

        // Validate parquet
        let result = validate_parquet_dir(dir.path());
        assert!(
            result.is_valid(),
            "[run cmd basic] Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
            result.errors,
            result.warnings
        );

        // Validate perfetto
        assert!(trace_path.exists(), "[run cmd basic] trace.pb not found");
        let perfetto_result = validate_perfetto_trace(&trace_path);
        assert!(
            perfetto_result.is_valid(),
            "[run cmd basic] Perfetto validation failed:\nErrors: {:?}\nWarnings: {:?}",
            perfetto_result.errors,
            perfetto_result.warnings
        );
    }

    // --- Sub-test: exit code propagation + parquet_only mode check ---
    eprintln!("  run command: exit code (false, parquet_only)...");
    {
        let dir = TempDir::new().expect("Failed to create temp dir");

        let run_cmd = vec!["false".to_string()];
        let traced_child =
            systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

        let config = Config {
            parquet_only: true,
            output_dir: dir.path().to_path_buf(),
            output: dir.path().join("trace.pb"),
            ..Config::default()
        };

        let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
        assert_eq!(
            exit_code, 1,
            "Expected exit code 1 from 'false', got {}",
            exit_code
        );

        // Also verify parquet_only mode: trace.pb should NOT exist
        assert!(
            !dir.path().join("trace.pb").exists(),
            "[parquet_only] trace.pb should not exist in parquet_only mode"
        );

        // All core parquet files should exist in parquet_only mode
        assert!(
            dir.path().join("process.parquet").exists(),
            "[parquet_only] process.parquet not found"
        );
        assert!(
            dir.path().join("thread.parquet").exists(),
            "[parquet_only] thread.parquet not found"
        );
        assert!(
            dir.path().join("sched_slice.parquet").exists(),
            "[parquet_only] sched_slice.parquet not found"
        );
    }

    // --- Sub-test: child process tracking ---
    eprintln!("  run command: child tracking...");
    {
        let dir = TempDir::new().expect("Failed to create temp dir");

        let run_cmd = vec![
            "bash".to_string(),
            "-c".to_string(),
            "sleep 0.3 & sleep 0.3 & wait".to_string(),
        ];
        let traced_child =
            systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

        let config = Config {
            parquet_only: true,
            output_dir: dir.path().to_path_buf(),
            output: dir.path().join("trace.pb"),
            ..Config::default()
        };

        let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
        assert_eq!(
            exit_code, 0,
            "[run cmd child tracking] bash should exit with code 0"
        );

        // Count distinct TIDs in thread.parquet
        let thread_file =
            File::open(dir.path().join("thread.parquet")).expect("Failed to open thread.parquet");
        let thread_builder =
            ParquetRecordBatchReaderBuilder::try_new(thread_file).expect("Failed to create reader");
        let thread_reader = thread_builder.build().expect("Failed to build reader");

        let mut traced_tids = std::collections::HashSet::new();
        for batch_result in thread_reader {
            let batch = batch_result.expect("Failed to read batch");
            let tids = batch
                .column_by_name("tid")
                .and_then(|c| c.as_any().downcast_ref::<Int32Array>());
            if let Some(tids) = tids {
                for i in 0..tids.len() {
                    traced_tids.insert(tids.value(i));
                }
            }
        }

        assert!(
            traced_tids.len() >= 3,
            "[run cmd child tracking] Expected at least 3 traced threads (bash + 2 sleep children), got {}",
            traced_tids.len()
        );
    }

    // --- Sub-test: duration override ---
    eprintln!("  run command: duration override...");
    {
        let dir = TempDir::new().expect("Failed to create temp dir");

        let run_cmd = vec!["sleep".to_string(), "300".to_string()];
        let traced_child =
            systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

        let config = Config {
            duration: 1,
            parquet_only: true,
            output_dir: dir.path().to_path_buf(),
            output: dir.path().join("trace.pb"),
            ..Config::default()
        };

        let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");

        assert_ne!(
            exit_code, 0,
            "[run cmd duration] Expected non-zero exit code (child should have been interrupted by duration)"
        );

        assert!(
            dir.path().join("process.parquet").exists(),
            "[run cmd duration] process.parquet not found"
        );

        let result = validate_parquet_dir(dir.path());
        assert!(
            result.is_valid(),
            "[run cmd duration] Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
            result.errors,
            result.warnings
        );
    }

    // --- Sub-test: signal exit code ---
    eprintln!("  run command: signal exit code...");
    {
        let dir = TempDir::new().expect("Failed to create temp dir");

        let run_cmd = vec!["sh".to_string(), "-c".to_string(), "kill -9 $$".to_string()];
        let traced_child =
            systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

        let config = Config {
            parquet_only: true,
            output_dir: dir.path().to_path_buf(),
            output: dir.path().join("trace.pb"),
            ..Config::default()
        };

        let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
        assert_eq!(
            exit_code, 137,
            "[run cmd signal] Expected exit code 137 (128 + SIGKILL=9), got {}",
            exit_code
        );
    }

    eprintln!("\n  All run command checks passed");
}

// =============================================================================
// Pystacks + run-and-trace mode (regression test for Arc::get_mut failure)
// =============================================================================

#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_run_and_trace() {
    use std::fs::File;
    use std::io::Write;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    let python_script = dir.path().join("test_pystacks_run_trace.py");
    let script_content = r#"
import time

def systing_run_trace_function():
    """Function that does busy work to show up in profiling."""
    total = 0
    for i in range(1000000):
        total += i * i
    return total

def main():
    start_time = time.time()
    while time.time() - start_time < 5:
        systing_run_trace_function()

if __name__ == "__main__":
    main()
"#;

    {
        let mut file = File::create(&python_script).expect("Failed to create Python script");
        file.write_all(script_content.as_bytes())
            .expect("Failed to write Python script");
    }

    let python_bin = pyenv_python(PYTHON_313_VERSION);
    let run_cmd = vec![
        python_bin.to_str().unwrap().to_string(),
        python_script.to_str().unwrap().to_string(),
    ];
    let traced_child =
        systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

    let config = Config {
        parquet_only: false,
        collect_pystacks: true,
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    // This previously failed with "Unable to initialize pystacks - Arc is already shared"
    let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
    assert_eq!(
        exit_code, 0,
        "[pystacks run-trace] Python script should exit with code 0"
    );

    // Verify Python symbols appear in stack.parquet
    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[pystacks run-trace] stack.parquet not found"
    );

    let (found_python_symbols, found_test_function) =
        find_python_symbols_in_parquet(&stack_parquet, "systing_run_trace_function");

    assert!(
        found_python_symbols,
        "[pystacks run-trace] No Python symbols found in stack.parquet"
    );

    assert!(
        found_test_function,
        "[pystacks run-trace] Expected function 'systing_run_trace_function' not found"
    );

    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "[pystacks run-trace] Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    eprintln!("  Pystacks run-and-trace mode passed");
}

// =============================================================================
// Pystacks exec event dynamic discovery (wrapper script → Python)
// =============================================================================

/// Tests that the BPF sched_process_exec handler dynamically discovers Python
/// when the traced command is a shell wrapper that forks a child which execs
/// into Python. This exercises the exec event ringbuf → handle_exec_events()
/// → add_pid() path.
///
/// The wrapper script backgrounds Python (`python script.py &`), creating a
/// new child PID that execs into Python. This new PID was not seen during
/// pystacks init, so it must be dynamically discovered via the exec event
/// handler.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_pystacks_exec_discovery() {
    use std::fs::File;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("Failed to create temp dir");
    let trace_path = dir.path().join("trace.pb");

    // Create a Python script with a distinctive function name
    let python_script = dir.path().join("test_exec_discovery.py");
    let script_content = r#"
import time

def exec_discovery_target_function():
    """Function that does busy work to show up in profiling."""
    total = 0
    for i in range(1000000):
        total += i * i
    return total

def main():
    start_time = time.time()
    while time.time() - start_time < 5:
        exec_discovery_target_function()

if __name__ == "__main__":
    main()
"#;
    {
        let mut file = File::create(&python_script).expect("Failed to create Python script");
        file.write_all(script_content.as_bytes())
            .expect("Failed to write Python script");
    }

    // Create a wrapper that forks a child which execs into Python.
    // The traced PID is the wrapper (sh), but the Python work happens in
    // a forked child — a NEW PID that was not seen during pystacks init.
    // The exec handler must detect this child's exec into Python and call
    // add_pid() for the child PID.
    let wrapper_script = dir.path().join("wrapper.sh");
    let python_bin = pyenv_python(PYTHON_313_VERSION);
    let wrapper_content = format!(
        "#!/bin/sh\n{} {} &\nPYPID=$!\nwait $PYPID\n",
        python_bin.display(),
        python_script.display()
    );
    {
        let mut file = File::create(&wrapper_script).expect("Failed to create wrapper script");
        file.write_all(wrapper_content.as_bytes())
            .expect("Failed to write wrapper script");
        let mut perms = file.metadata().unwrap().permissions();
        perms.set_mode(0o755);
        file.set_permissions(perms).unwrap();
    }

    // Trace the wrapper script, NOT Python directly
    let run_cmd = vec![wrapper_script.to_str().unwrap().to_string()];
    let traced_child =
        systing::traced_command::spawn_traced_child(&run_cmd).expect("Failed to spawn child");

    let config = Config {
        parquet_only: false,
        collect_pystacks: true,
        // pystacks_pids is intentionally empty — discovery must happen
        // via the BPF exec event handler detecting the child's exec into Python
        output_dir: dir.path().to_path_buf(),
        output: trace_path.clone(),
        ..Config::default()
    };

    let exit_code = systing(config, Some(traced_child)).expect("systing recording failed");
    assert_eq!(
        exit_code, 0,
        "[pystacks exec-discovery] Wrapper script should exit with code 0"
    );

    // Verify Python symbols appear in stack.parquet — this proves the exec
    // handler dynamically discovered the child Python PID
    let stack_parquet = dir.path().join("stack.parquet");
    assert!(
        stack_parquet.exists(),
        "[pystacks exec-discovery] stack.parquet not found"
    );

    let (found_python_symbols, found_test_function) =
        find_python_symbols_in_parquet(&stack_parquet, "exec_discovery_target_function");

    assert!(
        found_python_symbols,
        "[pystacks exec-discovery] No Python symbols found in stack.parquet. \
         The exec event handler should have detected the child's exec into Python."
    );

    assert!(
        found_test_function,
        "[pystacks exec-discovery] Expected function 'exec_discovery_target_function' not found. \
         The exec event handler should have added the child Python PID for stack walking."
    );

    let parquet_result = validate_parquet_dir(dir.path());
    assert!(
        parquet_result.is_valid(),
        "[pystacks exec-discovery] Parquet validation failed:\nErrors: {:?}\nWarnings: {:?}",
        parquet_result.errors,
        parquet_result.warnings
    );

    eprintln!("  Pystacks exec event discovery passed");
}

// =============================================================================
// Marker recording integration test
// =============================================================================

/// Recording duration for marker tests (seconds).
/// 3s provides ~10+ loop iterations at 250ms/iteration, giving ample margin
/// for events to be captured after BPF initialization (~500ms).
const MARKER_RECORDING_DURATION_SECS: u64 = 3;

/// Search a parquet file's column for a row matching a predicate.
/// Returns true if any matching row is found.
fn parquet_column_matches(
    path: &std::path::Path,
    column: &str,
    pred: impl Fn(&str) -> bool,
) -> bool {
    use arrow::array::StringArray;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let file = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("Failed to open {}: {e}", path.display()));
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("Failed to create reader")
        .build()
        .expect("Failed to build reader");

    for batch in reader {
        let batch = batch.expect("Failed to read batch");
        if let Some(col) = batch.column_by_name(column) {
            let arr = col
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("column is not StringArray");
            for i in 0..arr.len() {
                if !arr.is_null(i) && pred(arr.value(i)) {
                    return true;
                }
            }
        }
    }
    false
}

fn parquet_column_contains(path: &std::path::Path, column: &str, target: &str) -> bool {
    parquet_column_matches(path, column, |v| v == target)
}

/// Check whether a parquet file contains a specific i64 value in a named column.
fn parquet_int_column_contains(path: &std::path::Path, column: &str, target: i64) -> bool {
    use arrow::array::Int64Array;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let file = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("Failed to open {}: {e}", path.display()));
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("Failed to create reader")
        .build()
        .expect("Failed to build reader");

    for batch in reader {
        let batch = batch.expect("Failed to read batch");
        if let Some(col) = batch.column_by_name(column) {
            let arr = col
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("column is not Int64Array");
            for i in 0..arr.len() {
                if !arr.is_null(i) && arr.value(i) == target {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether any non-null element of a list-of-strings column satisfies `pred`.
fn parquet_list_column_contains(
    path: &std::path::Path,
    column: &str,
    pred: impl Fn(&str) -> bool,
) -> bool {
    use arrow::array::{Array, ListArray, StringArray};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let file = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("Failed to open {}: {e}", path.display()));
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("Failed to create reader")
        .build()
        .expect("Failed to build reader");
    for batch in reader {
        let batch = batch.expect("Failed to read batch");
        let Some(lists) = batch
            .column_by_name(column)
            .and_then(|c| c.as_any().downcast_ref::<ListArray>())
        else {
            continue;
        };
        for i in (0..lists.len()).filter(|&i| !lists.is_null(i)) {
            let inner = lists.value(i);
            let strings = inner
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("list of strings");
            if (0..strings.len()).any(|j| !strings.is_null(j) && pred(strings.value(j))) {
                return true;
            }
        }
    }
    false
}

fn parquet_column_contains_prefix(path: &std::path::Path, column: &str, prefix: &str) -> bool {
    parquet_column_matches(path, column, |v| v.starts_with(prefix))
}

/// Parameters for a marker workload used by [`run_marker_recording`].
struct MarkerWorkloadConfig {
    /// Syscall mode value passed as arg 2 to faccessat2.
    /// Use `-975i64` for the C sign-extended form, or `(-975i32 as u32) as i64` for
    /// the zero-extended form produced by Python ctypes and some JVM runtimes.
    mode: i64,
    /// Pathname for START/END range events. Format: `"Track:event"` or just `"event"`
    /// to use the default `"Markers"` track.
    range_name: &'static str,
    /// Pathname for INSTANT events.
    instant_name: &'static str,
    /// Info value passed as arg 3 (flags) for range START/END events.
    range_info: i64,
    /// Info value passed as arg 3 (flags) for INSTANT events.
    instant_info: i64,
    /// Also enable syscall tracing (`--syscalls`). The probe recorder then streams
    /// syscall slices into the same track/slice tables the markers are written to.
    syscalls: bool,
}

/// Run a marker-only systing recording while a workload thread emits faccessat2 marker events.
///
/// Spawns a thread that loops: START range → sleep 50 ms → END range → INSTANT → sleep 200 ms,
/// running until the recording completes so the events span BPF attach.
///
/// Returns the [`TempDir`] holding the output Parquet files. The caller is responsible
/// for asserting the expected contents.
fn run_marker_recording(cfg: MarkerWorkloadConfig) -> TempDir {
    use std::ffi::CString;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;
    use syscalls::Sysno;

    let dir = TempDir::new().expect("Failed to create temp dir");

    let mode = cfg.mode;
    let range_info = cfg.range_info;
    let instant_info = cfg.instant_info;
    let range_name = CString::new(cfg.range_name).unwrap();
    let instant_name = CString::new(cfg.instant_name).unwrap();
    let sysno = Sysno::faccessat2 as i64;

    // The loop spans BPF attach (markers emitted before the probes are live
    // are simply not recorded), so no head-start delay is needed.
    let workload = stoppable_workload(move |stop| {
        // SAFETY: CString pointers remain valid for the duration of each syscall.
        // faccessat2 reads the pathname argument but does not store the pointer.
        while !stop.load(Ordering::Relaxed) {
            unsafe {
                libc::syscall(sysno, 0i64, range_name.as_ptr(), mode, range_info);
                // START
            }
            thread::sleep(Duration::from_millis(50));
            unsafe {
                libc::syscall(sysno, 1i64, range_name.as_ptr(), mode, range_info);
                // END
            }
            unsafe {
                libc::syscall(sysno, 2i64, instant_name.as_ptr(), mode, instant_info);
                // INSTANT
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    let config = Config {
        duration: MARKER_RECORDING_DURATION_SECS,
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        network: false,
        collect_pystacks: false,
        markers: true,
        syscalls: cfg.syscalls,
        parquet_only: true,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    workload.stop();

    dir
}

#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_marker_recording() {
    // Pass mode as i64 = -975: libc::syscall promotes this to a 64-bit register
    // value of 0xFFFFFFFFFFFFFC31 (sign-extended). This exercises the sign-extended
    // calling convention. See test_e2e_marker_recording_zero_extended for the
    // zero-extended path (e.g. Python ctypes, some JVM runtimes).

    let dir = run_marker_recording(MarkerWorkloadConfig {
        mode: -975i64,
        range_name: "MyTrack:range_event",
        instant_name: "checkpoint",
        range_info: 42,
        instant_info: 77,
        syscalls: false,
    });

    // --- Validate slice.parquet contains the range event ---
    eprintln!("  marker recording: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - marker range event was not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "range_event"),
        "range_event not found in slice.parquet"
    );

    // --- Validate instant.parquet contains the instant event ---
    eprintln!("  marker recording: validating instant.parquet...");
    let instant_path = dir.path().join("instant.parquet");
    assert!(
        instant_path.exists(),
        "instant.parquet not found - marker instant event was not recorded"
    );
    assert!(
        parquet_column_contains(&instant_path, "name", "checkpoint"),
        "checkpoint instant not found in instant.parquet"
    );

    // --- Validate track.parquet has both track names ---
    eprintln!("  marker recording: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "MyTrack"),
        "MyTrack not found in track.parquet"
    );
    assert!(
        parquet_column_contains(&track_path, "name", "Markers"),
        "Markers track not found in track.parquet"
    );

    // --- Validate args.parquet contains the info value for the range event ---
    eprintln!("  marker recording: validating args.parquet...");
    let args_path = dir.path().join("args.parquet");
    assert!(
        args_path.exists(),
        "args.parquet not found - marker info was not recorded"
    );
    assert!(
        parquet_column_contains(&args_path, "key", "info"),
        "info key not found in args.parquet"
    );
    assert!(
        parquet_int_column_contains(&args_path, "int_value", 42),
        "info value 42 not found in args.parquet"
    );

    // --- Validate instant_args.parquet contains the info value for the instant event ---
    eprintln!("  marker recording: validating instant_args.parquet...");
    let instant_args_path = dir.path().join("instant_args.parquet");
    assert!(
        instant_args_path.exists(),
        "instant_args.parquet not found - marker instant info was not recorded"
    );
    assert!(
        parquet_column_contains(&instant_args_path, "key", "info"),
        "info key not found in instant_args.parquet"
    );
    assert!(
        parquet_int_column_contains(&instant_args_path, "int_value", 77),
        "info value 77 not found in instant_args.parquet"
    );

    eprintln!("  All marker recording checks passed");
}

/// Regression test for the zero-extended calling convention.
///
/// Some language runtimes (Python ctypes, certain JVM variants) pass a 32-bit
/// mode argument as an unsigned zero-extended 64-bit value. For -975, that
/// puts 0x00000000FFFFFC31 in the register instead of 0xFFFFFFFFFFFFFC31
/// (sign-extended, as C default-argument promotion produces). The BPF sentinel
/// check must use a 32-bit comparison to match both forms; this test exercises
/// the zero-extended path to ensure it is never broken again.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_marker_recording_zero_extended() {
    // Cast i32(-975) to u32 (0xFFFFFC31), then to i64 (4294966321 = 0x00000000FFFFFC31).
    // libc::syscall places this directly in the register, simulating runtimes that
    // do not sign-extend their mode argument.
    let mode_zero_extended: i64 = (-975i32 as u32) as i64;
    debug_assert_ne!(
        mode_zero_extended,
        -975i64,
        "zero-extended and sign-extended representations must differ for this test to be meaningful"
    );

    let dir = run_marker_recording(MarkerWorkloadConfig {
        mode: mode_zero_extended,
        range_name: "ZETrack:ze_range",
        instant_name: "ze_instant",
        range_info: 0,
        instant_info: 0,
        syscalls: false,
    });

    eprintln!("  zero-extended marker: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - zero-extended marker range was not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "ze_range"),
        "ze_range not found in slice.parquet - zero-extended sentinel comparison failed"
    );

    eprintln!("  zero-extended marker: validating instant.parquet...");
    let instant_path = dir.path().join("instant.parquet");
    assert!(
        instant_path.exists(),
        "instant.parquet not found - zero-extended marker instant was not recorded"
    );
    assert!(
        parquet_column_contains(&instant_path, "name", "ze_instant"),
        "ze_instant not found in instant.parquet"
    );

    eprintln!("  zero-extended marker: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "ZETrack"),
        "ZETrack not found in track.parquet"
    );

    eprintln!("  All zero-extended marker recording checks passed");
}

/// Regression test: markers and syscall tracing (probe recorder) enabled together.
///
/// Both the probe recorder (which streams syscall slices during recording) and the
/// marker recorder (which writes buffered markers at trace-generation time) emit rows
/// into the same track/slice/instant/args tables. They used to write through two
/// separate parquet writers targeting the same files, so whichever writer closed last
/// silently clobbered the other's data (markers won; all syscall slices were lost).
/// They also allocated track/slice/instant IDs from independent counters starting at
/// 1, so even without the clobber the merged tables would have had colliding IDs.
///
/// This test records with both enabled and verifies both data sets survive with
/// unique, mutually-consistent IDs.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_marker_syscall_no_clobber() {
    // The marker workload's own syscalls (faccessat2 + nanosleep) provide the
    // syscall activity, so no extra workload is needed.
    let dir = run_marker_recording(MarkerWorkloadConfig {
        mode: -975i64,
        range_name: "ClobberTrack:clobber_range",
        instant_name: "clobber_checkpoint",
        range_info: 42,
        instant_info: 77,
        syscalls: true,
    });

    // --- Convert to DuckDB for SQL assertions ---
    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "marker_syscall")
        .expect("DuckDB conversion failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

    // --- Check: syscall slices (probe recorder) survived ---
    eprintln!("  syscall slices...");
    let syscall_slices: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM slice WHERE category = 'syscall'",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query syscall slices");
    assert!(
        syscall_slices > 0,
        "no syscall slices in the trace - the marker writer clobbered the probe \
         recorder's slice data"
    );
    eprintln!("    {syscall_slices} syscall slices");

    // --- Check: marker slices and instants (marker recorder) survived ---
    eprintln!("  marker slices and instants...");
    let marker_slices: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM slice WHERE name = 'clobber_range'",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query marker slices");
    assert!(
        marker_slices > 0,
        "no marker range slices in the trace - the probe writer clobbered the marker data"
    );
    let marker_instants: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM instant WHERE name = 'clobber_checkpoint'",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query marker instants");
    assert!(marker_instants > 0, "no marker instants in the trace");
    eprintln!("    {marker_slices} marker slices, {marker_instants} marker instants");

    // --- Check: tracks from both recorders coexist ---
    eprintln!("  tracks from both recorders...");
    for track in ["syscalls", "ClobberTrack"] {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM track WHERE name = ?",
                [track],
                |row| row.get(0),
            )
            .expect("Failed to query track");
        assert!(count > 0, "track '{track}' missing from track table");
    }

    // --- Check: IDs are unique across both recorders ---
    eprintln!("  id uniqueness...");
    for table in ["track", "slice", "instant"] {
        let duplicates: i64 = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM (SELECT id FROM {table} GROUP BY id HAVING COUNT(*) > 1)"
                ),
                [],
                |row| row.get(0),
            )
            .expect("Failed to query duplicate ids");
        assert_eq!(
            duplicates, 0,
            "{table} table has duplicate ids (probe and marker recorders must allocate \
             from a shared id sequence)"
        );
    }

    // --- Check: referential integrity across the merged tables ---
    eprintln!("  referential integrity...");
    let orphan_slices: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM slice s LEFT JOIN track t ON s.track_id = t.id \
             WHERE t.id IS NULL",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query orphan slices");
    assert_eq!(orphan_slices, 0, "slice rows reference missing track ids");
    let orphan_args: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM args a LEFT JOIN slice s ON a.slice_id = s.id \
             WHERE s.id IS NULL",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query orphan args");
    assert_eq!(orphan_args, 0, "args rows reference missing slice ids");
    let orphan_instant_args: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM instant_args ia LEFT JOIN instant i \
             ON ia.instant_id = i.id WHERE i.id IS NULL",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query orphan instant_args");
    assert_eq!(
        orphan_instant_args, 0,
        "instant_args rows reference missing instant ids"
    );

    // --- Check: thread attribution survives for both recorders' rows ---
    // Both syscall slices and marker slices/instants carry a utid; every non-null
    // utid must resolve to a thread row.
    eprintln!("  utid attribution...");
    let orphan_utids: i64 = conn
        .query_row(
            "SELECT \
               (SELECT COUNT(*) FROM slice s LEFT JOIN thread t ON s.utid = t.utid \
                WHERE s.utid IS NOT NULL AND t.utid IS NULL) + \
               (SELECT COUNT(*) FROM instant i LEFT JOIN thread t ON i.utid = t.utid \
                WHERE i.utid IS NOT NULL AND t.utid IS NULL)",
            [],
            |row| row.get(0),
        )
        .expect("Failed to query orphan utids");
    assert_eq!(
        orphan_utids, 0,
        "slice/instant rows reference utids missing from the thread table"
    );

    eprintln!("  All marker+syscall coexistence checks passed");
}

/// Count rows in a parquet file.
fn parquet_row_count(path: &std::path::Path) -> usize {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let file = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("Failed to open {}: {e}", path.display()));
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("Failed to create reader")
        .build()
        .expect("Failed to build reader");

    reader
        .into_iter()
        .map(|batch| batch.expect("Failed to read batch").num_rows())
        .sum()
}

/// Integration test for marker threshold (instant event counting) in continuous mode.
///
/// Configures systing with `--continuous 3` (3-second ring buffer window) and
/// `--marker-threshold 3` (stop after 3 instant marker events). A workload
/// thread emits instant events in a loop. After the third instant event
/// the threshold triggers and systing stops. We validate that the trace
/// contains the expected instant events.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_marker_threshold() {
    use std::ffi::CString;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};
    use syscalls::Sysno;

    let dir = TempDir::new().expect("Failed to create temp dir");

    let mode = -975i64;
    let instant_name = CString::new("Threshold:ping").unwrap();
    let sysno = Sysno::faccessat2 as i64;

    // Workload: emit INSTANT events in a loop with 500ms pauses.
    // With marker_threshold=3 the third instant after BPF attach triggers
    // shutdown; the loop spans attach, so no head-start delay is needed.
    let workload = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            unsafe {
                libc::syscall(sysno, 2i64, instant_name.as_ptr(), mode, 0i64); // INSTANT
            }
            thread::sleep(Duration::from_millis(500));
        }
    });

    let start = Instant::now();

    let config = Config {
        continuous: 3,             // 3-second ring buffer window
        marker_threshold: Some(3), // Stop after 3 instant events
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        network: false,
        collect_pystacks: false,
        markers: true,
        parquet_only: true,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    let elapsed = start.elapsed();
    workload.stop();

    eprintln!(
        "  marker threshold: recording took {:.1}s",
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < SLOW_MACHINE_BUDGET,
        "Threshold should have triggered well before timeout; took {:.1}s",
        elapsed.as_secs_f64()
    );

    // --- Validate instant.parquet contains the instant events ---
    eprintln!("  marker threshold: validating instant.parquet...");
    let instant_path = dir.path().join("instant.parquet");
    assert!(
        instant_path.exists(),
        "instant.parquet not found - marker instant events were not recorded"
    );
    assert!(
        parquet_column_contains(&instant_path, "name", "ping"),
        "ping not found in instant.parquet"
    );
    let instant_count = parquet_row_count(&instant_path);
    assert!(
        instant_count >= 3,
        "Expected at least 3 instant events, got {instant_count}"
    );

    // --- Validate track.parquet has the threshold track ---
    eprintln!("  marker threshold: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "Threshold"),
        "Threshold track not found in track.parquet"
    );

    eprintln!("  All marker threshold checks passed");
}

/// Integration test for marker duration threshold in continuous mode.
///
/// Configures systing with `--continuous 3` and `--marker-duration-threshold 800`
/// (stop when any marker range exceeds 800ms). A workload thread continuously
/// emits short ranges (200ms) followed by a long range (1000ms) in a loop.
/// The long range exceeds the 800ms threshold and triggers shutdown.
/// We validate that the trace captured the expected events and that the
/// triggering range's duration is >= 800ms.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_marker_duration_threshold() {
    use std::ffi::CString;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};
    use syscalls::Sysno;

    use arrow::array::Int64Array;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let dir = TempDir::new().expect("Failed to create temp dir");

    let mode = -975i64;
    let range_name = CString::new("DurTest:slow_op").unwrap();
    let sysno = Sysno::faccessat2 as i64;

    // Workload: continuously emit a short range (200ms) then a long range (1000ms).
    // The long range exceeds the 800ms threshold and triggers shutdown.
    // The loop repeats until stopped and spans BPF attach.
    let workload = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            // Short range (below threshold)
            unsafe {
                libc::syscall(sysno, 0i64, range_name.as_ptr(), mode, 0i64); // START
            }
            thread::sleep(Duration::from_millis(200));
            unsafe {
                libc::syscall(sysno, 1i64, range_name.as_ptr(), mode, 0i64); // END
            }
            thread::sleep(Duration::from_millis(50));

            if stop.load(Ordering::Relaxed) {
                break;
            }

            // Long range (exceeds 800ms threshold)
            unsafe {
                libc::syscall(sysno, 0i64, range_name.as_ptr(), mode, 0i64); // START
            }
            thread::sleep(Duration::from_millis(1000));
            unsafe {
                libc::syscall(sysno, 1i64, range_name.as_ptr(), mode, 0i64); // END
            }
            thread::sleep(Duration::from_millis(100));
        }
    });

    let start = Instant::now();

    let config = Config {
        continuous: 3,                        // 3-second ring buffer window
        marker_duration_threshold: Some(800), // Stop when any range >= 800ms
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        network: false,
        collect_pystacks: false,
        markers: true,
        parquet_only: true,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    let elapsed = start.elapsed();
    workload.stop();

    // The duration threshold should trigger once BPF captures a 1000ms range.
    eprintln!(
        "  marker duration threshold: recording took {:.1}s",
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < SLOW_MACHINE_BUDGET,
        "Duration threshold should have triggered well before timeout; took {:.1}s",
        elapsed.as_secs_f64()
    );

    // --- Validate slice.parquet contains the range events ---
    eprintln!("  marker duration threshold: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - marker range events were not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "slow_op"),
        "slow_op not found in slice.parquet"
    );

    // At least the triggering range should be present
    let range_count = parquet_row_count(&slice_path);
    assert!(
        range_count >= 1,
        "Expected at least 1 completed range, got {range_count}"
    );

    // Verify that at least one range has dur >= 800ms (800_000_000 ns)
    let file = std::fs::File::open(&slice_path).expect("Failed to open slice.parquet");
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("Failed to create reader")
        .build()
        .expect("Failed to build reader");

    let mut found_long_range = false;
    for batch in reader {
        let batch = batch.expect("Failed to read batch");
        if let Some(col) = batch.column_by_name("dur") {
            let arr = col
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("dur column is not Int64Array");
            for i in 0..arr.len() {
                if !arr.is_null(i) && arr.value(i) >= 800_000_000 {
                    found_long_range = true;
                    eprintln!(
                        "  marker duration threshold: found range with dur={}ms",
                        arr.value(i) / 1_000_000
                    );
                }
            }
        }
    }
    assert!(
        found_long_range,
        "No range with duration >= 800ms found in slice.parquet"
    );

    // --- Validate track.parquet has the DurTest track ---
    eprintln!("  marker duration threshold: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "DurTest"),
        "DurTest track not found in track.parquet"
    );

    eprintln!("  All marker duration threshold checks passed");
}

// =============================================================================
// Events / Probe integration tests
// =============================================================================

/// Recording duration for events integration tests (seconds).
const EVENTS_RECORDING_DURATION_SECS: u64 = 3;

/// Workload type for events integration tests.
enum EventsWorkload {
    /// Open /dev/null in a loop (triggers openat/do_sys_openat2).
    FileOpen,
    /// Send SIGUSR1 to self in a loop (triggers signal_generate).
    Signal,
    /// Touch fresh pages, each at an address of its own, and give them back, one in four
    /// of them late. Collects each address with the page frame number that
    /// /proc/self/pagemap gives for it.
    TouchPages(std::sync::Arc<std::sync::Mutex<Vec<(i64, i64)>>>),
}

/// Helper to run a systing recording with a workload and custom config overrides.
///
/// Spawns a workload thread of the specified type and records for
/// EVENTS_RECORDING_DURATION_SECS. The `customize` closure can modify the
/// Config before recording starts (e.g. to set trace_event_config or syscalls).
fn run_events_recording_with(
    workload: EventsWorkload,
    customize: impl FnOnce(&mut Config),
) -> TempDir {
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    let dir = TempDir::new().expect("Failed to create temp dir");

    let workload = stoppable_workload(move |stop| match workload {
        EventsWorkload::FileOpen => {
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::File::open("/dev/null");
                thread::sleep(Duration::from_millis(10));
            }
        }
        EventsWorkload::Signal => {
            let pid = unsafe { libc::getpid() };
            let prev = unsafe { libc::signal(libc::SIGUSR1, libc::SIG_IGN) };
            while !stop.load(Ordering::Relaxed) {
                unsafe {
                    libc::kill(pid, libc::SIGUSR1);
                }
                thread::sleep(Duration::from_millis(10));
            }
            unsafe {
                libc::signal(libc::SIGUSR1, prev);
            }
        }
        EventsWorkload::TouchPages(touched) => {
            use std::os::unix::fs::FileExt;
            // SAFETY: sysconf is always safe to call; _SC_PAGESIZE cannot fail.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            let round_len = 16 * page_size;
            // More rounds than SLOW_MACHINE_BUDGET allows for. Only a touched page costs memory.
            let len = (1 << 16) * round_len;
            let pagemap = std::fs::File::open("/proc/self/pagemap").expect("open pagemap");
            // SAFETY: a new anonymous mapping, which only this thread knows of.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            assert_ne!(start, libc::MAP_FAILED);
            // Keeps each fault to one page, so that the kprobe sees every page.
            // SAFETY: as for every call below, the range is in that mapping.
            unsafe { libc::madvise(start, len, libc::MADV_NOHUGEPAGE) };
            for round in (start as usize..start as usize + len).step_by(round_len) {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                for addr in (round..round + round_len).step_by(page_size) {
                    unsafe { std::ptr::write_volatile(addr as *mut u8, 1) };
                    let mut entry = [0; 8];
                    pagemap
                        .read_exact_at(&mut entry, (addr / page_size * 8) as u64)
                        .expect("read pagemap");
                    // Bits 0 to 54 of a present page's entry.
                    let pfn = u64::from_ne_bytes(entry) & ((1 << 55) - 1);
                    assert_ne!(pfn, 0, "pagemap hides page frame numbers");
                    touched.lock().unwrap().push((addr as i64, pfn as i64));
                }
                // Later addresses get these frames again, so a frame is seen twice. The other
                // four stay mapped for 256 rounds, so the frames in use spread past one block.
                unsafe { libc::madvise(round as *mut _, 12 * page_size, libc::MADV_DONTNEED) };
                if round - start as usize >= 256 * round_len {
                    let kept = round - 256 * round_len + 12 * page_size;
                    unsafe { libc::madvise(kept as *mut _, 4 * page_size, libc::MADV_DONTNEED) };
                }
                thread::sleep(Duration::from_millis(10));
            }
            unsafe { libc::munmap(start, len) };
        }
    });

    let mut config = Config {
        duration: EVENTS_RECORDING_DURATION_SECS,
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        network: false,
        collect_pystacks: false,
        parquet_only: true,
        ..Config::default()
    };
    customize(&mut config);

    systing(config, None).expect("systing recording failed");
    workload.stop();

    dir
}

/// Helper to run a systing recording with a JSON events config file.
///
/// Writes `config_json` to a temp file and delegates to run_events_recording_with.
fn run_events_recording(config_json: &str, workload: EventsWorkload) -> TempDir {
    // Write the JSON config to a temp file that outlives the recording
    let config_file = tempfile::NamedTempFile::new().expect("Failed to create temp config file");
    std::fs::write(config_file.path(), config_json).expect("Failed to write events config");
    let config_path = config_file.path().to_string_lossy().to_string();

    run_events_recording_with(workload, |config| {
        config.trace_event_config = vec![config_path];
    })
}

/// Integration test: tracepoint as instant event via JSON config.
///
/// Attaches `signal:signal_generate` as an instant event on a custom track.
/// A workload sends SIGUSR1 to itself in a loop to generate events.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_tracepoint_instant() {
    let config_json = r#"
    {
        "events": [
            { "name": "sig_generate", "event": "tracepoint:signal:signal_generate" }
        ],
        "tracks": [
            { "track_name": "SignalEvents", "instants": [{ "event": "sig_generate" }] }
        ]
    }
    "#;

    let dir = run_events_recording(config_json, EventsWorkload::Signal);

    // --- Validate instant.parquet contains the tracepoint events ---
    eprintln!("  tracepoint instant: validating instant.parquet...");
    let instant_path = dir.path().join("instant.parquet");
    assert!(
        instant_path.exists(),
        "instant.parquet not found - tracepoint instant events were not recorded"
    );
    assert!(
        parquet_column_contains(&instant_path, "name", "tracepoint:signal:signal_generate"),
        "tracepoint:signal:signal_generate not found in instant.parquet"
    );

    // --- Validate track.parquet has the custom track ---
    eprintln!("  tracepoint instant: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "SignalEvents"),
        "SignalEvents not found in track.parquet"
    );

    eprintln!("  All tracepoint instant checks passed");
}

/// Integration test: the "id" arg type, against /proc/self/pagemap.
///
/// Ids must tell pages apart as page frame numbers do, and with a `group_shift` that
/// spans the `struct page`s of 512 pages, their groups must be the blocks of 512 pages.
/// No allocation is sure to fail, so an allocation's order of 0 stands in for a NULL page.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_id_arg() {
    use libbpf_rs::btf::HasSize;
    use std::collections::{HashMap, HashSet};

    // `group_shift` stays 0 where 512 `struct page`s do not fill a power of two bytes, since no
    // group could then match a block.
    let pages_span = libbpf_rs::btf::Btf::from_vmlinux()
        .ok()
        .and_then(|btf| {
            btf.type_by_name::<libbpf_rs::btf::types::Struct<'_>>("page")
                .map(|page| 512 * page.size())
        })
        .filter(|span| span.is_power_of_two());
    let group_shift = pages_span.map_or(0, usize::trailing_zeros);

    let (tracepoints, tracepoint_instants) = if needs_classic_tracepoint(
        kernel_release_major_minor(),
    ) {
        (String::new(), "")
    } else {
        (
            format!(
                r#",
            {{
                "name": "alloc",
                "event": "tracepoint:kmem:mm_page_alloc",
                "args": [
                    {{ "arg_index": 0, "arg_type": "id", "group_shift": {group_shift}, "arg_name": "page" }},
                    {{ "arg_index": 1, "arg_type": "long", "arg_name": "order" }},
                    {{ "arg_index": 1, "arg_type": "id", "group_shift": {group_shift}, "arg_name": "order_id" }}
                ]
            }}"#
            ),
            r#", { "event": "alloc" }"#,
        )
    };
    let config_json = format!(
        r#"
    {{
        "events": [
            {{
                "name": "new_anon_page",
                "event": "kprobe:folio_add_new_anon_rmap",
                "args": [
                    {{ "arg_index": 0, "arg_type": "id", "group_shift": {group_shift}, "arg_name": "folio" }},
                    {{ "arg_index": 2, "arg_type": "long", "arg_name": "address" }}
                ]
            }}{tracepoints}
        ],
        "tracks": [
            {{ "track_name": "Pages", "instants": [{{ "event": "new_anon_page" }}{tracepoint_instants}] }}
        ]
    }}
    "#
    );

    let touched = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let dir = run_events_recording(&config_json, EventsWorkload::TouchPages(touched.clone()));
    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "id")
        .expect("DuckDB conversion failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let rows = |sql: &str| -> Vec<[i64; 3]> {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?]))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };

    // Each new page of the workload, with the page that its thread allocated last, which should
    // be the same page. The last column is -2 on kernels that need classic tracepoints,
    // since the config then has no tracepoint.
    let new_pages = rows(
        "WITH ids AS (
             SELECT i.id, i.ts, i.utid, x.key, x.int_value AS value
             FROM instant i JOIN instant_args x ON x.instant_id = i.id)
         SELECT address.value, folio.value, coalesce(page.value, -2)
         FROM (SELECT * FROM ids WHERE key = 'folio') folio
         JOIN (SELECT * FROM ids WHERE key = 'address') address USING (id)
         ASOF LEFT JOIN (SELECT * FROM ids WHERE key = 'page') page
             ON folio.utid = page.utid AND folio.ts > page.ts",
    );
    // A raw address would leave gaps.
    let groups = rows(&format!(
        "SELECT count(DISTINCT int_value >> {group_shift}), max(int_value >> {group_shift}), 0
         FROM instant_args WHERE key IN ('folio', 'page', 'order_id') AND int_value != 0"
    ));
    assert_eq!(
        groups[0][0], groups[0][1],
        "the groups are not numbered 1, 2, 3 ..."
    );

    let pfn_at: HashMap<i64, i64> = touched.lock().unwrap().drain(..).collect();
    let mut pfn_of_id = HashMap::new();
    let mut id_of_pfn = HashMap::new();
    let (mut hits, mut as_allocated) = (0, 0);
    for [address, id, allocated] in new_pages {
        let Some(pfn) = pfn_at.get(&address) else {
            continue;
        };
        assert_eq!(
            pfn_of_id.insert(id, *pfn).unwrap_or(*pfn),
            *pfn,
            "id {id:#x} stands for two pages"
        );
        assert_eq!(
            id_of_pfn.insert(*pfn, id).unwrap_or(id),
            id,
            "page {pfn:#x} has two ids"
        );
        hits += 1;
        as_allocated += (allocated == id) as usize;
    }
    eprintln!(
        "  id arg: {hits} new pages on {} page frames",
        id_of_pfn.len()
    );
    assert!(
        id_of_pfn.len() > 512,
        "too few page frames to lie in more than one block"
    );
    assert!(hits > id_of_pfn.len(), "no page frame was used twice");

    if pages_span.is_some() {
        let mut block_of_group = HashMap::new();
        let mut group_of_block = HashMap::new();
        for (id, pfn) in &pfn_of_id {
            let (group, block) = (id >> group_shift, pfn >> 9);
            assert_eq!(
                block_of_group.insert(group, block).unwrap_or(block),
                block,
                "group {group} spans two blocks"
            );
            assert_eq!(
                group_of_block.insert(block, group).unwrap_or(group),
                group,
                "block {block:#x} has two groups"
            );
        }
        eprintln!("  id arg: in {} blocks", group_of_block.len());
        assert!(
            group_of_block.len() < pfn_of_id.len(),
            "no two page frames share a block"
        );
    }
    if tracepoints.is_empty() {
        return;
    }

    // An interrupt's allocation may come between a page's own and its mapping.
    eprintln!("  id arg: {as_allocated} have the id of the page just allocated");
    assert!(
        as_allocated * 100 >= hits * 99,
        "the tracepoint and the kprobe differ on {} of {hits} pages",
        hits - as_allocated
    );

    let orders = rows(
        "SELECT value.int_value, id.int_value, 0 FROM instant_args value
         JOIN instant_args id USING (instant_id) WHERE value.key = 'order' AND id.key = 'order_id'",
    );
    let pairs: HashSet<(i64, i64)> = orders.iter().map(|r| (r[0], r[1])).collect();
    let values: HashSet<i64> = orders.iter().map(|r| r[0]).collect();
    let ids: HashSet<i64> = orders.iter().map(|r| r[1]).collect();
    eprintln!("  id arg: {} orders", values.len());
    assert!(values.contains(&0), "the allocations have no order of 0");
    assert!(
        pairs.iter().all(|(order, id)| (*order == 0) == (*id == 0)),
        "an id arg must read 0 for 0, and only for 0"
    );
    assert!(
        pairs.len() == values.len() && pairs.len() == ids.len(),
        "some id stands for two orders, or some order has two ids"
    );
}

/// Integration test: tracepoint range event via JSON config.
///
/// Uses `raw_syscalls:sys_enter` as the start event and
/// `raw_syscalls:sys_exit` as the end event to form a range.
/// These are raw tracepoints that fire for every syscall.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_tracepoint_range() {
    let config_json = r#"
    {
        "events": [
            { "name": "sys_enter", "event": "tracepoint:raw_syscalls:sys_enter" },
            { "name": "sys_exit", "event": "tracepoint:raw_syscalls:sys_exit" }
        ],
        "tracks": [
            {
                "track_name": "SyscallRanges",
                "ranges": [{ "name": "syscall_range", "start": "sys_enter", "end": "sys_exit" }]
            }
        ]
    }
    "#;

    let dir = run_events_recording(config_json, EventsWorkload::FileOpen);

    // --- Validate slice.parquet contains the range events ---
    eprintln!("  tracepoint range: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - tracepoint range events were not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "syscall_range"),
        "syscall_range not found in slice.parquet"
    );

    // --- Validate track.parquet has the custom track ---
    eprintln!("  tracepoint range: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "SyscallRanges"),
        "SyscallRanges not found in track.parquet"
    );

    eprintln!("  All tracepoint range checks passed");
}

/// Integration test: kprobe/kretprobe range event via JSON config.
///
/// Uses `kprobe:do_sys_openat2` as the start event and
/// `kretprobe:do_sys_openat2` as the end event to form a range.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_kprobe_range() {
    let config_json = r#"
    {
        "events": [
            { "name": "kp_openat", "event": "kprobe:do_sys_openat2" },
            { "name": "kretp_openat", "event": "kretprobe:do_sys_openat2" }
        ],
        "tracks": [
            {
                "track_name": "KprobeRanges",
                "ranges": [{ "name": "kp_openat_call", "start": "kp_openat", "end": "kretp_openat" }]
            }
        ]
    }
    "#;

    let dir = run_events_recording(config_json, EventsWorkload::FileOpen);

    // --- Validate slice.parquet contains the range events ---
    eprintln!("  kprobe range: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - kprobe range events were not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "kp_openat_call"),
        "kp_openat_call not found in slice.parquet"
    );

    // --- Validate track.parquet has the custom track ---
    eprintln!("  kprobe range: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "KprobeRanges"),
        "KprobeRanges not found in track.parquet"
    );

    eprintln!("  All kprobe range checks passed");
}

/// The raw tracepoint links that this process holds: each one's tracepoint, with the id of the BPF
/// program attached to it.
fn raw_tracepoint_programs() -> std::collections::HashMap<String, u32> {
    let mut programs = std::collections::HashMap::new();
    for entry in std::fs::read_dir("/proc/self/fdinfo").unwrap().flatten() {
        // A descriptor can close between the listing and the read.
        let Ok(info) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let field = |key: &str| {
            info.lines()
                .find_map(|l| l.strip_prefix(key))
                .map(str::trim)
        };
        // Newer kernels print a tp_name for the classic program's links too.
        if field("link_type:") != Some("raw_tracepoint") {
            continue;
        }
        if let (Some(tracepoint), Some(program)) = (field("tp_name:"), field("prog_id:")) {
            programs.insert(tracepoint.to_string(), program.parse().unwrap());
        }
    }
    programs
}

/// Integration test: two tracepoints in one capture, one with a stack and one without.
///
/// Both must record, and only the hits of the first must have a stack. Where they attach as raw
/// tracepoints, they must run two different BPF programs.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_tracepoint_with_and_without_stack() {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    let config_json = r#"
    {
        "events": [
            { "name": "with", "event": "tracepoint:signal:signal_generate", "stack": true },
            { "name": "without", "event": "tracepoint:raw_syscalls:sys_enter" }
        ],
        "tracks": [
            { "track_name": "WithStack", "instants": [{ "event": "with" }] },
            { "track_name": "WithoutStack", "instants": [{ "event": "without" }] }
        ]
    }
    "#;

    // systing runs in this process, so its links are among this process's descriptors.
    let links = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let seen = links.clone();
    let watcher = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            seen.lock().unwrap().extend(raw_tracepoint_programs());
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });
    let dir = run_events_recording(config_json, EventsWorkload::Signal);
    watcher.stop();

    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "stack")
        .expect("DuckDB conversion failed");
    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    let instants = |track: &str| {
        count(&format!(
            "SELECT count(*) FROM instant i JOIN track t ON i.track_id = t.id
             WHERE t.name = '{track}'"
        ))
    };

    let (with, without) = (instants("WithStack"), instants("WithoutStack"));
    // No other source of stacks is on.
    let stacks = count("SELECT count(*) FROM stack_sample");
    eprintln!(
        "  tracepoint stacks: {with} instants with a stack, {without} without, {stacks} stacks"
    );
    // The workload sends a signal and sleeps, about 300 times, with a system call for each.
    assert!(with > 100, "too few hits of the tracepoint with a stack");
    assert!(
        without > 100,
        "too few hits of the tracepoint without a stack"
    );
    // A hit at the very end of the capture can leave its instant without its stack.
    assert!(
        (with - stacks).abs() <= 2,
        "the hits of the tracepoint with a stack, and no others, must have one stack each"
    );

    // Where systing attaches the classic program, it holds no such links.
    let links = links.lock().unwrap();
    let programs = (links.get("signal_generate"), links.get("sys_enter"));
    eprintln!("  tracepoint stacks: the two tracepoints' programs are {programs:?}");
    if programs != (None, None) {
        assert!(
            programs.0.is_some() && programs.1.is_some() && programs.0 != programs.1,
            "the two tracepoints must run two different programs"
        );
    }
}

/// Integration test: syscall tracking via `--syscalls` flag.
///
/// Enables built-in syscall tracking (no JSON config needed). A workload opens
/// `/dev/null` in a loop so `openat` syscalls appear in the trace.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_syscall_tracking() {
    let dir = run_events_recording_with(EventsWorkload::FileOpen, |config| {
        config.syscalls = true;
    });

    // --- Validate slice.parquet contains syscall events ---
    eprintln!("  syscall tracking: validating slice.parquet...");
    let slice_path = dir.path().join("slice.parquet");
    assert!(
        slice_path.exists(),
        "slice.parquet not found - syscall events were not recorded"
    );
    assert!(
        parquet_column_contains(&slice_path, "name", "openat"),
        "openat syscall not found in slice.parquet"
    );

    // --- Validate track.parquet has the syscalls track ---
    eprintln!("  syscall tracking: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains(&track_path, "name", "syscalls"),
        "syscalls track not found in track.parquet"
    );

    eprintln!("  All syscall tracking checks passed");
}

/// Integration test: CPU scope tracepoint instant event.
///
/// Attaches `signal:signal_generate` with `"scope": "cpu"` so events
/// appear on per-CPU tracks rather than per-thread tracks.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_event_scope_cpu() {
    let config_json = r#"
    {
        "events": [
            { "name": "sig_generate", "event": "tracepoint:signal:signal_generate", "scope": "cpu" }
        ],
        "tracks": [
            { "track_name": "CpuSignal", "instants": [{ "event": "sig_generate" }] }
        ]
    }
    "#;

    let dir = run_events_recording(config_json, EventsWorkload::Signal);

    // --- Validate instant.parquet contains the CPU-scoped events ---
    eprintln!("  event scope cpu: validating instant.parquet...");
    let instant_path = dir.path().join("instant.parquet");
    assert!(
        instant_path.exists(),
        "instant.parquet not found - CPU-scoped instant events were not recorded"
    );
    assert!(
        parquet_column_contains(&instant_path, "name", "tracepoint:signal:signal_generate"),
        "tracepoint:signal:signal_generate not found in instant.parquet"
    );

    // --- Validate track.parquet has the custom track ---
    eprintln!("  event scope cpu: validating track.parquet...");
    let track_path = dir.path().join("track.parquet");
    assert!(track_path.exists(), "track.parquet not found");
    assert!(
        parquet_column_contains_prefix(&track_path, "name", "CpuSignal CPU "),
        "CpuSignal CPU track not found in track.parquet"
    );

    eprintln!("  All event scope cpu checks passed");
}

/// Test that DNS resolution populates the network_dns table.
///
/// This test enables `resolve_addresses` and generates traffic to a well-known
/// hostname (google.com) so that at least one IP address resolves to a hostname.
/// It then validates that:
/// 1. The network_dns.parquet file is produced
/// 2. The network_dns DuckDB table has at least one entry
/// 3. The resolved hostname is not just the raw IP address
#[test]
#[ignore]
fn test_network_dns_resolution() {
    use std::net::TcpStream;
    use std::net::ToSocketAddrs;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    // Skip (rather than fail) when the environment has no DNS/network —
    // common in CI sandboxes and hermetic test VMs. Everything below needs
    // a resolvable, reachable google.com.
    let Ok(mut addrs) = "google.com:80".to_socket_addrs() else {
        eprintln!("SKIPPED: DNS resolution unavailable (no network access)");
        return;
    };
    let addr = addrs
        .next()
        .expect("resolved google.com but got no addresses");

    let dir = TempDir::new().expect("Failed to create temp dir");

    let config = Config {
        duration: NETWORK_SUITE_DURATION_SECS,
        parquet_only: true,
        network: true,
        resolve_addresses: true,
        output_dir: dir.path().to_path_buf(),
        output: dir.path().join("trace.duckdb"),
        ..Config::default()
    };

    // Spawn traffic thread that connects to google.com:80 repeatedly.
    // This ensures we have at least one socket with a publicly-resolvable IP.
    let traffic = stoppable_workload(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            // Connect to google.com on HTTP port - we just need the TCP handshake
            // to create a socket with a resolvable IP address.
            if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                drop(stream);
            }
            thread::sleep(Duration::from_millis(500));
        }
    });

    eprintln!(
        "Recording trace ({}s, network=true, resolve_addresses=true)...",
        NETWORK_SUITE_DURATION_SECS
    );
    systing(config, None).expect("systing recording failed");
    traffic.stop();

    // Validate network_dns.parquet exists
    let dns_parquet = dir.path().join("network_dns.parquet");
    assert!(
        dns_parquet.exists(),
        "network_dns.parquet not found in output directory"
    );

    // Convert to DuckDB and query
    let duckdb_path = dir.path().join("trace.duckdb");
    systing::duckdb::parquet_to_duckdb(dir.path(), &duckdb_path, "dns_test")
        .expect("DuckDB conversion failed");

    let conn = duckdb::Connection::open(&duckdb_path).expect("Failed to open DuckDB");

    // Check that network_dns table has entries
    let dns_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM network_dns", [], |row| row.get(0))
        .unwrap_or(0);

    eprintln!("  network_dns table has {dns_count} entries");
    assert!(
        dns_count > 0,
        "network_dns table is empty - DNS resolution produced no results"
    );

    // Verify that the hostname column contains something that is NOT just an IP address
    // (i.e., at least one entry actually resolved to a hostname)
    let has_hostname: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM network_dns WHERE hostname != ip_address",
            [],
            |row| row.get(0),
        )
        .unwrap_or(false);

    assert!(
        has_hostname,
        "network_dns has entries but none resolved to a hostname different from the IP"
    );

    // Log some entries for debugging
    let mut stmt = conn
        .prepare("SELECT ip_address, hostname FROM network_dns LIMIT 10")
        .expect("Failed to prepare query");
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0).unwrap_or_default(),
                row.get::<_, String>(1).unwrap_or_default(),
            ))
        })
        .expect("Failed to query");
    for (ip, hostname) in rows.flatten() {
        eprintln!("    {ip} -> {hostname}");
    }

    eprintln!("  All DNS resolution checks passed");
}

/// Regression test: `--only-recorder cpu-stacks` must still emit STACK_RUNNING
/// samples even though the scheduler recorder is disabled.
///
/// CPU stack samples are gated in BPF by `cpu_running_pid`, which is populated
/// by `systing_sched_switch`. If the sched programs are not loaded when only
/// cpu-stacks is requested, `cpu_running_pid` stays empty and every
/// STACK_RUNNING sample from the perf clock is dropped. The fix is to load the
/// sched_switch program when stack collection is enabled and to gate the
/// scheduler `task_event` emission separately on the sched recorder.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_only_cpu_stacks_emits_samples() {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::fs::File;
    use std::sync::atomic::Ordering;

    let dir = TempDir::new().expect("Failed to create temp dir");

    // CPU-bound workload to give the perf clock something to sample.
    let workload = stoppable_workload(|stop| {
        let mut acc: u64 = 0;
        while !stop.load(Ordering::Relaxed) {
            for i in 0..100_000u64 {
                acc = acc.wrapping_add(i.wrapping_mul(i));
            }
            std::hint::black_box(acc);
        }
    });

    // Mirror what `--only-recorder cpu-stacks` produces in main.rs:
    // every other recorder is off, including the scheduler.
    let config = Config {
        duration: 4,
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_cpu_stack_traces: false,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        syscalls: false,
        memory: false,
        memory_alloc: false,
        network: false,
        network_packets: false,
        markers: false,
        collect_pystacks: false,
        parquet_only: true,
        ..Config::default()
    };

    systing(config, None).expect("systing recording failed");
    workload.stop();

    let stack_sample_path = dir.path().join("stack_sample.parquet");
    assert!(
        stack_sample_path.exists(),
        "stack_sample.parquet not produced by --only-recorder cpu-stacks"
    );

    let file = File::open(&stack_sample_path).expect("Failed to open stack_sample.parquet");
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).expect("Failed to create reader");
    let reader = builder.build().expect("Failed to build reader");

    let mut running_samples = 0u64;
    let mut other_samples = 0u64;
    for batch_result in reader {
        let batch = batch_result.expect("Failed to read batch");
        let event_type_col = batch
            .column_by_name("stack_event_type")
            .expect("stack_event_type column missing")
            .as_any()
            .downcast_ref::<arrow::array::Int8Array>()
            .expect("stack_event_type should be Int8");
        for i in 0..batch.num_rows() {
            match event_type_col.value(i) {
                1 => running_samples += 1,
                _ => other_samples += 1,
            }
        }
    }

    eprintln!(
        "  --only-recorder cpu-stacks produced running={running_samples}, other={other_samples}"
    );
    // The perf clock samples at ~1 kHz per CPU and the workload pegs a core
    // for 4s, so we expect hundreds of samples. Setting a floor (rather than
    // `> 0`) catches a "only one CPU's cpu_running_pid ever populated"
    // regression that a single sample would mask.
    assert!(
        running_samples > 10,
        "--only-recorder cpu-stacks produced too few STACK_RUNNING samples \
         (running={running_samples}, other={other_samples}); \
         sched_switch must load to populate cpu_running_pid on every CPU"
    );

    // Scheduler recorder is off, so no sleep stacks should sneak in.
    assert_eq!(
        other_samples, 0,
        "Unexpected non-RUNNING stack samples emitted while --only-recorder cpu-stacks: \
         got {other_samples}"
    );

    // Sanity: scheduler outputs must not be produced when sched is disabled.
    let sched_slice = dir.path().join("sched_slice.parquet");
    if sched_slice.exists() {
        let file = File::open(&sched_slice).expect("Failed to open sched_slice.parquet");
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .expect("Failed to create sched_slice reader");
        let reader = builder.build().expect("Failed to build sched_slice reader");
        let mut sched_rows = 0u64;
        for batch_result in reader {
            let batch = batch_result.expect("Failed to read sched_slice batch");
            sched_rows += batch.num_rows() as u64;
        }
        assert_eq!(
            sched_rows, 0,
            "--only-recorder cpu-stacks produced {sched_rows} sched_slice rows; \
             scheduler events should not be emitted to userspace when sched is off"
        );
    }
}

/// The last CPU this process may run on, unless it is the only one: a CPU a
/// test can take up with a spinner and leave the recorder the others.
fn spare_cpu() -> Option<usize> {
    // SAFETY: the set is plain data, which the call fills in.
    let allowed = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        let got = libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set);
        assert_eq!(got, 0, "Failed to read this process's CPUs");
        (0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| libc::CPU_ISSET(cpu, &set))
            .collect::<Vec<_>>()
    };
    allowed.last().copied().filter(|_| allowed.len() > 1)
}

/// A thread that waits for a CPU has not run, so its stack has not moved: its
/// snapshots extend one event as a sleeping thread's do, and read none of its
/// memory. The thread is kept waiting by a real-time spinner on its one CPU,
/// which leaves it the few tens of milliseconds a second that the kernel holds
/// back for other tasks, so it does run now and then: few events, not one.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_extends_a_thread_that_waits_for_a_cpu() {
    /// A spinner pinned to one CPU, stopped when the test ends, by a failed
    /// assert too: left behind, a real-time one would keep that CPU for good.
    struct Spinner(std::process::Child);

    impl Spinner {
        fn on(cpu: usize) -> Self {
            let child = std::process::Command::new("sh")
                .args(["-c", "while :; do :; done"])
                .spawn()
                .expect("Failed to spawn a spinner");
            let spinner = Spinner(child);
            // SAFETY: the set is plain data, and the call only reads it.
            let pinned = unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu, &mut set);
                libc::sched_setaffinity(spinner.pid(), std::mem::size_of_val(&set), &set)
            };
            assert_eq!(pinned, 0, "Failed to pin a spinner to CPU {cpu}");
            spinner
        }

        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }

    impl Drop for Spinner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let Some(cpu) = spare_cpu() else {
        eprintln!("skipping: one CPU, which the spinner would take from the recorder too");
        return;
    };

    let dir = TempDir::new().expect("Failed to create temp dir");
    let waiter = Spinner::on(cpu);
    let hog = Spinner::on(cpu);
    let param = libc::sched_param { sched_priority: 1 };
    // SAFETY: `param` outlives the call, which only reads it.
    let raised = unsafe { libc::sched_setscheduler(hog.pid(), libc::SCHED_FIFO, &param) };
    if raised != 0 {
        eprintln!(
            "skipping: cannot make a spinner real-time ({})",
            std::io::Error::last_os_error()
        );
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(200));

    let config = Config {
        duration: 2,
        pid: vec![waiter.pid() as u32],
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_irq: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        collect_pystacks: false,
        task_stacks: true,
        task_stacks_interval_ms: 100,
        parquet_only: true,
        ..Config::default()
    };
    let result = systing(config, None);
    drop(hog);
    drop(waiter);
    result.expect("systing recording failed");

    let events_path = dir.path().join("task_stack_event.parquet");
    // 2 s at 100 ms is 20 iterations, and a thread that was walked at each of
    // them would have 20 events.
    let events = parquet_row_count(&events_path);
    assert!(
        (1..15).contains(&events),
        "expected the waiting thread's iterations to share events, got {events} events for 20 iterations"
    );
    assert!(
        parquet_int_column_contains(&events_path, "end_iteration", 20),
        "no event reaches iteration 20: too few snapshots for the count to say anything"
    );
    assert!(
        parquet_column_contains(&events_path, "state", "R"),
        "the waiting thread was never recorded in state R"
    );
    eprintln!("[waits for a CPU] {events} events for 20 iterations");
}

/// Wait in the kernel, with `frame_pointer` in the register, for `word` to stop
/// being 0. A thread's frame pointer is what the walk reads a stack from, so
/// this is how a test says what the walk finds there, in a test binary built
/// without frame pointers. A private futex: a shared one can look its word up
/// under the process's memory-map lock, and a thread here waits while that is
/// held.
#[cfg(target_arch = "x86_64")]
fn wait_with_frame_pointer(word: &std::sync::atomic::AtomicU32, frame_pointer: u64) {
    // SAFETY: the frame pointer is saved and restored around the system call,
    // nothing in between uses the stack, and the call only reads `word`, which
    // outlives it.
    unsafe {
        std::arch::asm!(
            "push rbp",
            "mov rbp, {frame_pointer}",
            "2:",
            "mov rax, {futex}",
            "syscall",
            "cmp dword ptr [rdi], 0",
            "je 2b",
            "pop rbp",
            frame_pointer = in(reg) frame_pointer,
            futex = const libc::SYS_futex,
            in("rdi") word.as_ptr(),
            in("rsi") libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            in("rdx") 0,
            in("r10") 0,
            out("rax") _,
            out("rcx") _,
            out("r11") _,
        );
    }
}

/// Let what waits on `word` go.
#[cfg(target_arch = "x86_64")]
fn wake_waiters(word: &std::sync::atomic::AtomicU32) {
    word.store(1, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: a wake on a word of this process's, which only wakes.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            i32::MAX,
        )
    };
}

/// The body of the process `test_e2e_task_stacks_goes_on_past_a_busy_lock`
/// forks: it holds its own memory-map lock for writing for `hold`, with no
/// privilege or kernel option, and never returns. mprotect() holds the lock
/// while it rewrites every page-table entry of a range, and here it does so
/// under SCHED_IDLE on a CPU that a thread of normal priority then takes up, so
/// a call of a fraction of a second lasts for as long as that thread spins.
///
/// One byte on `ready` says it is set up; one byte from `go` starts it. One
/// thread sleeps across the hold and wakes once in the middle of it, with a
/// frame on its stack for the walk to read: a record is cut only by a read that
/// was going to be made, and without one nothing would say the thread's stack
/// was not whole.
#[cfg(target_arch = "x86_64")]
fn hold_own_memory_map_lock(mut ready: std::fs::File, mut go: std::fs::File, cpu: usize) {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    const SPAN: usize = 16 << 30;
    // Off the beat of the 100 ms snapshots, so that the hold starts between
    // two walks and not on one: see the attempts in the test.
    const LEAD: Duration = Duration::from_millis(350);
    const HOLD: Duration = Duration::from_secs(2);

    fn pin(cpu: usize) {
        // SAFETY: the set is plain data, and the call only reads it.
        let pinned = unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set)
        };
        assert_eq!(pinned, 0, "Failed to pin to CPU {cpu}");
    }

    // SAFETY: a new mapping, and calls on that mapping alone: every page of it
    // maps the shared zero page, so it costs page tables and no memory.
    let span = unsafe {
        let span = libc::mmap(
            std::ptr::null_mut(),
            SPAN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        );
        assert_ne!(span, libc::MAP_FAILED, "Failed to map the range");
        libc::madvise(span, SPAN, libc::MADV_NOHUGEPAGE);
        assert_eq!(
            libc::madvise(span, SPAN, libc::MADV_POPULATE_READ),
            0,
            "Failed to fill the range's page tables"
        );
        span as usize
    };

    static HOLDING: AtomicBool = AtomicBool::new(false);
    std::thread::spawn(move || {
        pin(cpu);
        let param = libc::sched_param { sched_priority: 0 };
        // SAFETY: `param` outlives the call, which only reads it.
        let idle = unsafe { libc::sched_setscheduler(0, libc::SCHED_IDLE, &param) };
        assert_eq!(idle, 0, "Failed to take on SCHED_IDLE");
        while !HOLDING.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // SAFETY: the mapping above, which nothing else uses.
        unsafe { libc::mprotect(span as *mut libc::c_void, SPAN, libc::PROT_READ) };
    });
    static MIDDLE: AtomicU32 = AtomicU32::new(0);
    static NEVER: AtomicU32 = AtomicU32::new(0);
    std::thread::spawn(|| {
        // The last frame of a chain: no next one, and a return address.
        let frame = [0u64, 0x1000];
        let at = std::hint::black_box(frame.as_ptr() as u64);
        // One call site: a page of code not yet run would have to be faulted
        // in, in the middle of the hold.
        for word in [&MIDDLE, &NEVER] {
            wait_with_frame_pointer(word, at);
        }
        std::hint::black_box(&frame);
    });

    fn spin_for(time: Duration) {
        let start = Instant::now();
        while start.elapsed() < time {
            std::hint::spin_loop();
        }
    }

    // Once for nothing, before the hold, and then for real. A forked child
    // starts with no code mapped, so what spins would fault at the lock on its
    // first time through, and leave the holder the CPU to finish in a moment.
    static REHEARSAL: AtomicU32 = AtomicU32::new(0);
    pin(cpu);
    for (rehearsal, word, half) in [
        (true, &REHEARSAL, Duration::from_millis(1)),
        (false, &MIDDLE, HOLD / 2),
    ] {
        if !rehearsal {
            ready.write_all(b"y").expect("Failed to say it is ready");
            go.read_exact(&mut [0]).expect("Failed to hear the go");
            std::thread::sleep(LEAD);
            HOLDING.store(true, Ordering::Release);
        }
        std::thread::sleep(Duration::from_millis(3));
        spin_for(half);
        wake_waiters(word);
        spin_for(half);
    }
    std::thread::sleep(Duration::from_secs(1000));
}

/// A target that holds its memory-map lock for writing for 2 s of a 5 s
/// capture: the walk does not wait at the lock. Every snapshot is taken, and
/// the records that reach the lock while it is held are cut short and say so.
/// The word that tells a busy lock is the kernel's own, read by hand, so the
/// same target with its lock left alone has to come out with none cut: a
/// kernel on which the look read every lock as busy would cut every stack.
/// A thread that sleeps through the end of the hold, its one record since the
/// start having been cut, is walked again with no CPU time to its name.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_goes_on_past_a_busy_lock() {
    use std::io::BufRead;
    use std::os::fd::{FromRawFd, RawFd};
    use std::process::{Command, Stdio};

    // Killed when the test ends, by a failed assert too.
    struct Holder(libc::pid_t);

    impl Drop for Holder {
        fn drop(&mut self) {
            // SAFETY: a child of this process, not reaped before this.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, std::ptr::null_mut(), 0);
            }
        }
    }

    fn pipe() -> (std::fs::File, std::fs::File) {
        let mut fds: [RawFd; 2] = [0; 2];
        // SAFETY: the call fills in the array, and hands over both descriptors.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "Failed to make a pipe");
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    }

    // A capture of `seconds` of the holder, whose `on_start` runs once the
    // recorder has said which walk it is taking.
    fn capture(pid: libc::pid_t, seconds: u32, on_start: impl FnOnce()) -> (String, TempDir) {
        let out_dir = TempDir::new().expect("Failed to create temp dir");
        let mut child = Command::new(env!("CARGO_BIN_EXE_systing"))
            .args([
                "--only-recorder",
                "task-stacks",
                "--task-stacks-frames",
                "native",
                "--task-stacks-interval-ms",
                "100",
                "--parquet-only",
                "--duration",
            ])
            .arg(seconds.to_string())
            .arg("--output-dir")
            .arg(out_dir.path())
            .arg("--pid")
            .arg(pid.to_string())
            .env_remove("SYSTING_TASK_STACKS_FULL_WALK")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Failed to run systing");
        let lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let mut stderr = String::new();
        let mut on_start = Some(on_start);
        for line in lines {
            let line = line.expect("Failed to read systing's stderr");
            if line.starts_with("task-stacks: walking ") {
                if let Some(on_start) = on_start.take() {
                    on_start();
                }
            }
            stderr.push_str(&line);
            stderr.push('\n');
        }
        let status = child.wait().expect("Failed to wait for systing");
        assert!(status.success(), "systing failed:\n{stderr}");
        (stderr, out_dir)
    }

    // The last snapshot any event reaches, the events of a sleeping thread that
    // opened after the first snapshot with no time on a CPU to explain it, and
    // all the events.
    fn walks(out_dir: &TempDir) -> (i64, i64, i64) {
        let events = out_dir.path().join("task_stack_event.parquet");
        duckdb::Connection::open_in_memory()
            .expect("Failed to open DuckDB")
            .query_row(
                &format!(
                    "SELECT max(end_iteration), count(*) FILTER (WHERE state = 'S' \
                     AND runtime_delta_ns = 0 AND start_iteration > 1), count(*) \
                     FROM read_parquet('{}')",
                    events.display()
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("Failed to read the events")
    }

    fn event_rows(out_dir: &TempDir) -> String {
        let events = out_dir.path().join("task_stack_event.parquet");
        let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
        let mut rows = conn
            .prepare(&format!(
                "SELECT utid, start_iteration, end_iteration, state, runtime_delta_ns \
                 FROM read_parquet('{}') ORDER BY utid, start_iteration",
                events.display()
            ))
            .expect("Failed to read the events");
        rows.query_map([], |row| {
            Ok(format!(
                "{:?}",
                (
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                )
            ))
        })
        .expect("Failed to read the events")
        .map(|row| row.expect("Failed to read an event"))
        .collect::<Vec<_>>()
        .join("\n")
    }

    let Some(cpu) = spare_cpu() else {
        eprintln!("skipping: one CPU, which the holder takes up, and the recorder needs one");
        return;
    };
    if std::path::Path::new("/sys/kernel/realtime").exists() {
        eprintln!("skipping: a PREEMPT_RT kernel has no lock word to look at");
        return;
    }
    // A look is no guarantee: a hold that starts between a look and its read
    // does stall the walk, for that one hold, and a hold that starts on a walk
    // can do that. So a capture may lose that race, and all of them not: the
    // walk that waits at every lock is the one that loses every time.
    let mut last = 0;
    for attempt in 1..=3 {
        let (mut ready_rx, ready_tx) = pipe();
        let (go_rx, mut go_tx) = pipe();
        // SAFETY: the child calls nothing that a fork from a process with other
        // threads leaves unusable: it runs on the allocator, which glibc mends at a
        // fork, and it ends here, whatever happens, not in the test harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "Failed to fork");
        if pid == 0 {
            let _ = std::panic::catch_unwind(|| hold_own_memory_map_lock(ready_tx, go_rx, cpu));
            unsafe { libc::_exit(1) };
        }
        let _holder = Holder(pid);
        drop(ready_tx);
        drop(go_rx);
        ready_rx
            .read_exact(&mut [0])
            .expect("The holder died setting up");

        let (stderr, dir) = capture(pid, 2, || {});
        if task_stacks_remote_reads(&dir).as_deref() != Some("on") {
            eprintln!("skipping: this capture does not read other tasks' memory");
            return;
        }
        let quiet = task_stacks_cut_count(&stderr);
        assert_eq!(quiet, 0, "records cut with the lock left alone:\n{stderr}");

        let (stderr, dir) = capture(pid, 5, || {
            go_tx.write_all(b"g").expect("Failed to start the hold");
        });
        let cut = task_stacks_cut_count(&stderr);
        let (rewalked, events);
        (last, rewalked, events) = walks(&dir);
        if last < 45 {
            eprintln!("[busy lock] attempt {attempt}: stalled, snapshot {last} of 50");
            continue;
        }
        assert!(cut > 0, "no record was cut short:\n{stderr}");
        assert!(
            rewalked > 0,
            "no thread was walked again once the lock was free; the events, as \
             (utid, first, last, state, ns on a CPU):\n{}",
            event_rows(&dir)
        );
        // The trace says what the closing line does, and its total is the
        // rows it holds, or the share a reader works out means nothing.
        let (records, cut_in_trace, _) = task_stacks_sysinfo_counts(&dir);
        assert_eq!(cut_in_trace, cut, "sysinfo against the closing line");
        assert_eq!(records, events as u64, "sysinfo against the rows");
        assert!(
            records > cut,
            "{cut} records cut of {records}: the ones from before the hold were whole"
        );
        eprintln!("[busy lock] {cut} records cut, {last} of 50 snapshots, {rewalked} walked again");
        return;
    }
    panic!("the capture reached snapshot {last} of 50, each time: the walk waited at the lock");
}

/// Frame pointers that leave the thread's stack are not followed, so the page
/// they point at is not touched: a page of a mapping just above the thread's
/// stack, and one further up, stay out of the address space, which mincore()
/// would show had the walk read them. A chain of 100 frames on the stack is
/// followed to its end. Each thread here sets its frame pointer by hand and
/// waits in a system call with it until the test is done.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_keeps_to_the_threads_stack() {
    use std::sync::atomic::{AtomicU32, Ordering};

    const PAGE: usize = 4096;
    const MAPPING: usize = 32 << 20;
    const CHAIN: usize = 100;
    /// Where the chain's return addresses start: nothing maps it, so each is
    /// a frame of its own, symbolized or not.
    const NOT_CODE: u64 = 0x1000;

    // SAFETY: a new mapping that nothing else uses. It comes before the
    // threads' stacks, which are mapped below it, the first of them right
    // below it where the address space has no hole to take it.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            MAPPING,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED, "Failed to map");
    let base = mapping as u64;
    let targets = [base, base + (MAPPING as u64) / 2];

    static DONE: AtomicU32 = AtomicU32::new(0);
    DONE.store(0, Ordering::SeqCst);
    let mut threads: Vec<_> = targets
        .iter()
        .map(|&target| std::thread::spawn(move || wait_with_frame_pointer(&DONE, target)))
        .collect();
    threads.push(std::thread::spawn(|| {
        let mut frames = [[0u64; 2]; CHAIN];
        let at = frames.as_ptr() as u64;
        for (i, frame) in frames.iter_mut().enumerate() {
            let next = at + 16 * (i as u64 + 1);
            *frame = [if i + 1 < CHAIN { next } else { 0 }, NOT_CODE + i as u64];
        }
        wait_with_frame_pointer(&DONE, std::hint::black_box(at));
        std::hint::black_box(&frames);
    }));
    std::thread::sleep(std::time::Duration::from_millis(200));

    let pid = std::process::id().to_string();
    let capture = std::panic::catch_unwind(|| task_stacks_capture(&["--pid", &pid], 100, 1, false));
    wake_waiters(&DONE);
    for thread in threads {
        thread.join().expect("A thread panicked");
    }
    let (stderr, dir) = capture.expect("The capture failed");

    for target in targets {
        let mut resident = 0u8;
        // SAFETY: one page of the mapping above, and one byte to say of it.
        let got =
            unsafe { libc::mincore(target as usize as *mut libc::c_void, PAGE, &mut resident) };
        assert_eq!(got, 0, "mincore failed");
        assert_eq!(
            resident & 1,
            0,
            "the walk read {target:#x}, off the thread's stack"
        );
    }
    let off_stack = task_stacks_off_stack_count(&stderr);
    assert!(
        off_stack >= 2,
        "too few stacks stopped off their thread's stack:\n{stderr}"
    );

    let deepest: i64 = duckdb::Connection::open_in_memory()
        .expect("Failed to open DuckDB")
        .query_row(
            &format!(
                "SELECT max(len(list_filter(frame_names, f -> NOT contains(f, '[kernel]')))) \
                 FROM read_parquet('{}')",
                dir.path().join("stack.parquet").display()
            ),
            [],
            |row| row.get(0),
        )
        .expect("Failed to read the stacks");
    assert!(
        deepest > CHAIN as i64,
        "the deepest user stack has {deepest} frames, of the {CHAIN} on the thread's stack"
    );
    let (records, _, off_stack_in_trace) = task_stacks_sysinfo_counts(&dir);
    assert_eq!(
        off_stack_in_trace, off_stack,
        "sysinfo against the closing line"
    );
    assert_eq!(
        records,
        parquet_row_count(&dir.path().join("task_stack_event.parquet")) as u64,
        "sysinfo against the rows"
    );
    eprintln!("[off the stack] {off_stack} stopped, both pages untouched, deepest {deepest}");
}

/// The task-stacks recorder end to end: a task-iterator-only recording
/// targeted at a child process must land the child's thread in the
/// task_stack_event table, its iterations spanned by few events because it
/// sleeps, with its symbolized stack in the stack table, and register the
/// thread's name through process discovery.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_recording() {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("Failed to spawn sleep");

    let config = Config {
        duration: 3,
        pid: vec![child.id()],
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_irq: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        collect_pystacks: false,
        task_stacks: true,
        task_stacks_interval_ms: 500,
        parquet_only: true,
        ..Config::default()
    };
    let result = systing(config, None);
    let _ = child.kill();
    let _ = child.wait();
    result.expect("systing recording failed");

    let events_path = dir.path().join("task_stack_event.parquet");
    assert!(
        events_path.exists(),
        "task_stack_event.parquet not found - no task-stacks snapshot was recorded"
    );
    // 3 s at 500 ms is iterations 1-6, but the thread sleeps through them:
    // once it has settled, its snapshots find it unchanged and extend one
    // event instead of adding five.
    let events = parquet_row_count(&events_path);
    assert!(
        (1..6).contains(&events),
        "expected the sleeping thread's unchanged iterations to share an event, got {events} events for 6 iterations"
    );
    assert!(
        parquet_int_column_contains(&events_path, "start_iteration", 1),
        "no event starts at iteration 1"
    );
    assert!(
        parquet_int_column_contains(&events_path, "end_iteration", 6),
        "no event reaches iteration 6"
    );
    assert!(
        parquet_column_contains(&events_path, "state", "S"),
        "the sleeping thread was never recorded in state S"
    );
    assert!(
        parquet_column_contains(&dir.path().join("thread.parquet"), "name", "sleep"),
        "the targeted thread's name did not reach thread.parquet"
    );
    // The sleeping thread's stack, symbolized with the other recorders': it
    // is blocked in the kernel's nanosleep.
    let stack_path = dir.path().join("stack.parquet");
    assert!(
        stack_path.exists(),
        "the task-stacks stacks were not symbolized into stack.parquet"
    );
    assert!(
        parquet_column_matches(&stack_path, "leaf_name", |v| v.contains("nanosleep")
            && v.contains("([kernel])")),
        "no stack ends in the kernel's nanosleep"
    );
    // What the thread was waiting in, without reading its frames: asleep in
    // a nanosleep call (clock_nanosleep under a current glibc), which is no
    // wait for I/O; and nothing to say of a GIL, with no Python walk run.
    assert_eq!(
        task_stack_events_where(
            &events_path,
            "state = 'S' AND syscall LIKE '%nanosleep' AND syscall_nr IS NOT NULL"
        ),
        task_stack_events_where(&events_path, "state = 'S'"),
        "a row of the sleeping thread does not name the nanosleep call it sleeps in"
    );
    assert_eq!(
        task_stack_events_where(&events_path, "in_iowait OR holds_gil IS NOT NULL"),
        0,
        "a row of a thread asleep on a timer is in an I/O wait, or knows of a GIL"
    );
    // Nothing is drawn at record time: the Perfetto converter does that.
    assert!(
        !dir.path().join("slice.parquet").exists(),
        "the task-stacks recorder wrote slices"
    );
}

/// How many rows of a `task_stack_event.parquet` a SQL condition holds for.
fn task_stack_events_where(events: &Path, condition: &str) -> i64 {
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    conn.query_row(
        &format!(
            "SELECT count(*) FROM read_parquet('{}') WHERE {condition}",
            events.display()
        ),
        [],
        |row| row.get(0),
    )
    .unwrap_or_else(|e| panic!("Failed to count task_stack_event rows where {condition}: {e}"))
}

/// One task-stacks capture by the binary, so that each has its own
/// environment: what it printed, and where it wrote.
fn task_stacks_capture(
    target: &[&str],
    interval_ms: u32,
    duration_s: u32,
    full_walk: bool,
) -> (String, TempDir) {
    let out_dir = TempDir::new().expect("Failed to create temp dir");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_systing"));
    cmd.args([
        "--only-recorder",
        "task-stacks",
        "--task-stacks-frames",
        "native",
        "--task-stacks-interval-ms",
    ])
    .arg(interval_ms.to_string())
    .arg("--duration")
    .arg(duration_s.to_string())
    .args(["--parquet-only", "--output-dir"])
    .arg(out_dir.path())
    .args(target)
    .env_remove("SYSTING_CGROUP_FILTER_LEGACY");
    if full_walk {
        cmd.env("SYSTING_TASK_STACKS_FULL_WALK", "1");
    } else {
        cmd.env_remove("SYSTING_TASK_STACKS_FULL_WALK");
    }
    let output = cmd.output().expect("Failed to run systing");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "systing {target:?} (full walk forced: {full_walk}) failed:\n{stderr}"
    );
    // Every capture the recorder ran in says whether it read other tasks'
    // memory, since nothing in its rows does. Off aarch64 it always reads it;
    // on aarch64 either value is a true one, by the kernel's release.
    let said = task_stacks_remote_reads(&out_dir);
    let expected: &[&str] = if cfg!(target_arch = "aarch64") {
        &["on", "off:kernel-release"]
    } else {
        &["on"]
    };
    assert!(
        said.as_deref().is_some_and(|said| expected.contains(&said)),
        "sysinfo.task_stacks_remote_reads = {said:?} after systing {target:?}: \
         expected one of {expected:?}"
    );
    (stderr, out_dir)
}

/// What a capture recorded about its own user stacks
/// (`sysinfo.task_stacks_remote_reads`).
fn task_stacks_remote_reads(out_dir: &TempDir) -> Option<String> {
    let sysinfo = out_dir.path().join("sysinfo.parquet");
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    conn.query_row(
        &format!(
            "SELECT task_stacks_remote_reads FROM read_parquet('{}')",
            sysinfo.display()
        ),
        [],
        |row| row.get(0),
    )
    .expect("Failed to read sysinfo.task_stacks_remote_reads")
}

/// The task-stacks recorder's closing line out of what a capture printed.
fn task_stacks_closing_line(stderr: &str) -> &str {
    stderr
        .lines()
        .find(|line| line.starts_with("task-stacks: walked "))
        .unwrap_or_else(|| panic!("the recorder printed no closing line:\n{stderr}"))
}

/// Why a task-stacks capture with targets may walk every thread on the host
/// and nothing be wrong: what the recorder prints at start for each reason it
/// knows before it loads anything. A kernel that refuses a program the capture
/// asked it to load ends up on that walk too, with none of these, and a test
/// that took any reason for a fallback would pass on that refusal.
const TASK_STACKS_NOT_ROOT_PID_NS: &str =
    "systing is not in the root pid namespace, which the targets' pids are counted in";
const TASK_STACKS_START_TIME_CGROUPS: &str =
    "--cgroup is matched against a start-time snapshot of cgroup ids here";
const TASK_STACKS_NO_CSS_TASK_KFUNC: &str =
    "this kernel's BTF does not export bpf_iter_css_task_new";
const TASK_STACKS_THREADED_SUBTREE: &str =
    "a --cgroup target is in a threaded subtree, where a thread need not be in its process's cgroup";

/// The reason a capture gave at start for walking every thread on the host, if
/// it gave one.
fn task_stacks_full_walk_reason(stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .find_map(|line| line.strip_prefix("task-stacks: walking every thread on the host: "))
}

/// The tasks a capture's walks visited, and those of them it found targeted,
/// from the recorder's closing line.
fn task_stacks_walk_counts(stderr: &str) -> (u64, u64) {
    let line = task_stacks_closing_line(stderr);
    let number_after = |marker: &str| -> u64 {
        let at = line
            .find(marker)
            .unwrap_or_else(|| panic!("no {marker:?} in {line:?}"))
            + marker.len();
        line[at..]
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no number after {marker:?} in {line:?}"))
    };
    (number_after("visited "), number_after(" tasks for "))
}

/// The walks of a process that came up short and were read again, and those
/// of them that came up short the second time too, from the same line: it
/// says nothing of either when there were none.
fn task_stacks_reread_counts(stderr: &str) -> (u64, u64) {
    (
        task_stacks_closing_count(stderr, " walks of a process came up short"),
        task_stacks_closing_count(stderr, " of them short the second time too"),
    )
}

/// The number before `marker` in the closing line, which says nothing of what
/// there was none of.
fn task_stacks_closing_count(stderr: &str, marker: &str) -> u64 {
    let line = task_stacks_closing_line(stderr);
    let Some(at) = line.find(marker) else {
        return 0;
    };
    let head = &line[..at];
    let digits = head.len() - head.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    head[head.len() - digits..]
        .parse()
        .unwrap_or_else(|_| panic!("no number before {marker:?} in {line:?}"))
}

/// What a capture left in `sysinfo`: its full records, those of them cut short
/// and those stopped off the thread's stack.
#[cfg(target_arch = "x86_64")]
fn task_stacks_sysinfo_counts(out_dir: &TempDir) -> (u64, u64, u64) {
    let sysinfo = out_dir.path().join("sysinfo.parquet");
    duckdb::Connection::open_in_memory()
        .expect("Failed to open DuckDB")
        .query_row(
            &format!(
                "SELECT task_stacks_full_records, task_stacks_cut_records, \
                 task_stacks_off_stack_records FROM read_parquet('{}')",
                sysinfo.display()
            ),
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, i64>(2)? as u64,
                ))
            },
        )
        .expect("every capture with an iterator has the task-stacks counts in sysinfo")
}

/// The records a capture cut short at a busy lock.
#[cfg(target_arch = "x86_64")]
fn task_stacks_cut_count(stderr: &str) -> u64 {
    task_stacks_closing_count(stderr, " records were cut short at a busy memory-map lock")
}

/// The user stacks a capture stopped at a frame pointer off the thread's stack.
#[cfg(target_arch = "x86_64")]
fn task_stacks_off_stack_count(stderr: &str) -> u64 {
    task_stacks_closing_count(
        stderr,
        " user stacks stopped at a frame pointer off the thread's stack",
    )
}

/// What a recording says of its own coverage, over every thread in it. Counted
/// per iteration and not from each thread's totals, where a snapshot a thread
/// is missing from and a snapshot that states it twice would cancel.
struct TaskStacksCoverage {
    /// The threads that have any event.
    threads: i64,
    /// The thread-snapshots their events state, each counted once.
    covered: i64,
    /// The iterations between a thread's first and last that none of its
    /// events covers: each a snapshot the thread is missing from though it was
    /// there before and after.
    misses: i64,
    /// The statements beyond the first of a thread in one iteration: a thread
    /// stated twice in one snapshot.
    twice: i64,
}

fn task_stacks_coverage(out_dir: &TempDir) -> TaskStacksCoverage {
    let events = out_dir.path().join("task_stack_event.parquet");
    assert!(
        events.exists(),
        "no task_stack_event.parquet in {}",
        out_dir.path().display()
    );
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    conn.query_row(
        &format!(
            "SELECT CAST(COUNT(*) AS BIGINT), \
                    CAST(COALESCE(SUM(stated), 0) AS BIGINT), \
                    CAST(COALESCE(SUM(span - stated), 0) AS BIGINT), \
                    CAST(COALESCE(SUM(statements - stated), 0) AS BIGINT) \
             FROM (SELECT CAST(MAX(it) - MIN(it) + 1 AS BIGINT) AS span, \
                          CAST(COUNT(DISTINCT it) AS BIGINT) AS stated, \
                          CAST(COUNT(*) AS BIGINT) AS statements \
                   FROM (SELECT utid, \
                                UNNEST(range(start_iteration, end_iteration + 1)) AS it \
                         FROM read_parquet('{}')) \
                   GROUP BY utid)",
            events.display()
        ),
        [],
        |row| {
            Ok(TaskStacksCoverage {
                threads: row.get(0)?,
                covered: row.get(1)?,
                misses: row.get(2)?,
                twice: row.get(3)?,
            })
        },
    )
    .expect("Failed to read the recording's coverage")
}

/// The task-stacks walks scoped to the capture's targets, beside the walk over
/// every thread on the host that they stand in for. The same capture run both
/// ways (`SYSTING_TASK_STACKS_FULL_WALK` forces the second) has to record the
/// same threads, the processes the target forks during the capture among them,
/// and the scoped run has to have visited a fraction of the tasks the full one
/// did. Once with `--pid` and once with `--cgroup`. On a kernel without the
/// css_task iterator the `--cgroup` run is the fallback's own test: it has to
/// say which walk it took and why, and record the same.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_scoped_walks_record_what_the_full_walk_does() {
    use std::process::{Command, Stdio};

    // A shell that forks a short sleep a second, for good: whenever the
    // capture starts, its children are forked during it. Killed and reaped
    // when the guard drops, on the test's panic path too, so that the cgroup
    // it was put in can go.
    struct ForkingShell(std::process::Child);

    impl ForkingShell {
        fn spawn() -> ForkingShell {
            ForkingShell(
                Command::new("sh")
                    .arg("-c")
                    .arg("while :; do sleep 1; done")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("Failed to spawn the forking shell"),
            )
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    impl Drop for ForkingShell {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Each capture: six seconds of a snapshot every 250 ms.
    fn capture(target: &[&str], full_walk: bool) -> (String, TempDir) {
        task_stacks_capture(target, 250, 6, full_walk)
    }

    // What a capture recorded of the shell and of anything else: the
    // shell's events, and the other threads that have any.
    fn recorded(out_dir: &TempDir, shell: u32) -> (i64, i64) {
        let events = out_dir.path().join("task_stack_event.parquet");
        let threads = out_dir.path().join("thread.parquet");
        assert!(
            events.exists() && threads.exists(),
            "no task_stack_event.parquet / thread.parquet in {}",
            out_dir.path().display()
        );
        let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
        let count = |select: &str, relation: &str| -> i64 {
            conn.query_row(
                &format!(
                    "SELECT {select} FROM read_parquet('{}') e JOIN read_parquet('{}') t \
                     ON t.utid = e.utid WHERE t.tid {relation} {shell}",
                    events.display(),
                    threads.display()
                ),
                [],
                |row| row.get(0),
            )
            .expect("Failed to count the recorded threads")
        };
        (count("COUNT(*)", "="), count("COUNT(DISTINCT t.tid)", "<>"))
    }

    // Both walks of one targeting, read the same way. `scoped_line` is what
    // the capture prints at start when it takes the scoped walk, and
    // `healthy_fallbacks` the reasons for which it may take the other one
    // with nothing wrong.
    fn check(
        label: &str,
        target: &[&str],
        shell: u32,
        scoped_line: &str,
        healthy_fallbacks: &[&str],
    ) {
        let (stderr, out_dir) = capture(target, false);
        let (visited, targeted) = task_stacks_walk_counts(&stderr);
        let (shell_events, others) = recorded(&out_dir, shell);
        eprintln!(
            "[{label}] as it comes: visited {visited} for {targeted} targeted; \
             {shell_events} events of the shell's, {others} other threads"
        );
        let (full_stderr, full_dir) = capture(target, true);
        let (full_visited, full_targeted) = task_stacks_walk_counts(&full_stderr);
        let (full_shell_events, full_others) = recorded(&full_dir, shell);
        eprintln!(
            "[{label}] full walk forced: visited {full_visited} for {full_targeted} targeted; \
             {full_shell_events} events of the shell's, {full_others} other threads"
        );

        assert!(
            full_stderr
                .contains("walking every thread on the host: SYSTING_TASK_STACKS_FULL_WALK is set"),
            "[{label}] the forced run must say which walk it took and why:\n{full_stderr}"
        );
        // The same threads either way: the shell, and the sleeps it forked
        // while each capture ran (six seconds of one a second, less the edges).
        for (run, shell_events, others) in [
            ("as it comes", shell_events, others),
            ("full walk forced", full_shell_events, full_others),
        ] {
            assert!(
                shell_events > 0,
                "[{label}, {run}] the shell (tid {shell}) was not recorded"
            );
            assert!(
                others >= 3,
                "[{label}, {run}] {others} threads other than the shell recorded: \
                 the processes it forked during the capture are missing"
            );
        }
        if stderr.contains(scoped_line) {
            // Visits are per snapshot: what the scoped walks were handed is
            // about what was targeted, what the full walk was handed is
            // every thread on the host, two dozen times over.
            assert!(
                visited <= targeted + 4 * 24,
                "[{label}] the scoped walks visited {visited} tasks for {targeted} targeted"
            );
            assert!(
                visited * 4 < full_visited,
                "[{label}] the scoped walks visited {visited} tasks, the full walk {full_visited}: \
                 no fraction of it"
            );
            eprintln!("[{label}] scoped: {visited} visits against the full walk's {full_visited}");
        } else {
            // The fallback's own leg: a host the scoped walk does not run on
            // has to say so, and has recorded the same above. Only a reason
            // known before anything is loaded counts. A kernel that refuses
            // the iterator falls back as well, and that is a failure: on a
            // kernel that has the iterator it is the only sign of one.
            let why = task_stacks_full_walk_reason(&stderr).unwrap_or_else(|| {
                panic!(
                    "[{label}] a capture with targets that walks every thread must say why:\n{stderr}"
                )
            });
            assert!(
                healthy_fallbacks.contains(&why),
                "[{label}] the capture walked every thread on the host for a reason no healthy \
                 host gives ({why:?}):\n{stderr}"
            );
            eprintln!("[{label}] this host took the full walk ({why}); recorded the same");
        }
    }

    {
        let shell = ForkingShell::spawn();
        let pid = shell.pid().to_string();
        check(
            "--pid",
            &["--pid", &pid],
            shell.pid(),
            "task-stacks: walking the --pid targets' threads alone",
            &[TASK_STACKS_NOT_ROOT_PID_NS],
        );
    }

    let Some(cgroup_root) = systing::cgroup::cgroup2_root() else {
        eprintln!("skipping the --cgroup half: no cgroup v2 unified hierarchy on this system");
        return;
    };
    let base = match current_cgroup_v2_path() {
        Some(p) if p != "/" => cgroup_root.join(p.trim_start_matches('/')),
        _ => cgroup_root,
    };
    let target = base.join(format!("systing-tsw-{}", std::process::id()));
    let mut fixture = CgroupFixture { dirs: Vec::new() };
    match fixture.create(&target) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            eprintln!(
                "skipping the --cgroup half: cannot create a cgroup under {} ({e})",
                base.display()
            );
            return;
        }
        Err(e) => panic!("Failed to create cgroup {}: {e}", target.display()),
    }
    // After the fixture, so dropped before it: the cgroup empties, then goes.
    // The sleep the shell forked before the move stays where it was born;
    // the ones it forks from here on are born in the target.
    let shell = ForkingShell::spawn();
    std::fs::write(target.join("cgroup.procs"), shell.pid().to_string())
        .unwrap_or_else(|e| panic!("Failed to move the shell into {}: {e}", target.display()));
    let target_path = target.to_str().expect("a cgroup path in UTF-8").to_string();
    check(
        "--cgroup",
        &["--cgroup", &target_path],
        shell.pid(),
        "task-stacks: walking the --cgroup targets' processes alone",
        &[
            TASK_STACKS_NOT_ROOT_PID_NS,
            TASK_STACKS_START_TIME_CGROUPS,
            TASK_STACKS_NO_CSS_TASK_KFUNC,
            TASK_STACKS_THREADED_SUBTREE,
        ],
    );
}

/// A `--cgroup` target with cgroups below it, which is how a container runtime
/// lays a workload out: a cgroup for the whole of it and one below for each
/// container. The recorder lists such a target's processes with one read of a
/// cgroup iterator that walks the target and every cgroup below it, and that
/// iterator has a single read session: the kernel ends it as soon as what it
/// has gathered reaches the length the reader asked for, and a session that
/// ended before the last cgroup cannot be picked up again. A reader that asks
/// for little therefore loses the listing of any target whose first cgroups
/// hold a few processes and that has a cgroup after them, and every snapshot
/// of such a capture walks every thread on the host instead. The target here
/// is a cgroup with two below it, nine processes in the first and one in the
/// second, none in the target itself. The listing has to come back whole at
/// every snapshot, so that not one of them takes the other walk, and the
/// process in the second cgroup has to be in the recording.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_scoped_walk_lists_the_cgroups_below_the_target() {
    use std::process::{Command, Stdio};

    // A process asleep in a cgroup, put there by writing its pid to the
    // cgroup's `cgroup.procs`. Killed and reaped when the guard drops, on the
    // test's panic path too, so that the cgroup it is in can go.
    struct Sleeper(std::process::Child);

    impl Sleeper {
        fn spawn_in(cgroup: &Path) -> Sleeper {
            let sleeper = Sleeper(
                Command::new("sleep")
                    .arg("600")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("Failed to spawn a sleeper"),
            );
            let procs = cgroup.join("cgroup.procs");
            std::fs::write(&procs, sleeper.pid().to_string()).unwrap_or_else(|e| {
                panic!(
                    "Failed to move pid {} into {}: {e}",
                    sleeper.pid(),
                    procs.display()
                )
            });
            sleeper
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let Some(cgroup_root) = systing::cgroup::cgroup2_root() else {
        eprintln!("skipping: no cgroup v2 unified hierarchy on this system");
        return;
    };
    let base = match current_cgroup_v2_path() {
        Some(p) if p != "/" => cgroup_root.join(p.trim_start_matches('/')),
        _ => cgroup_root,
    };
    let target = base.join(format!("systing-tsm-{}", std::process::id()));
    let (first, second) = (target.join("first"), target.join("second"));
    let mut fixture = CgroupFixture { dirs: Vec::new() };
    match fixture.create(&target) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            eprintln!(
                "skipping: cannot create a cgroup under {} ({e})",
                base.display()
            );
            return;
        }
        Err(e) => panic!("Failed to create cgroup {}: {e}", target.display()),
    }
    // In this order: the kernel lists a cgroup's children oldest first, so the
    // nine are listed before the cgroup that comes after them.
    for below in [&first, &second] {
        fixture
            .create(below)
            .unwrap_or_else(|e| panic!("Failed to create cgroup {}: {e}", below.display()));
    }
    // After the fixture, so dropped before it: the cgroups empty, then go.
    let in_first: Vec<Sleeper> = (0..9).map(|_| Sleeper::spawn_in(&first)).collect();
    let in_second = Sleeper::spawn_in(&second);

    // Four seconds of a snapshot every 250 ms.
    let target_path = target.to_str().expect("a cgroup path in UTF-8").to_string();
    let (stderr, out_dir) = task_stacks_capture(&["--cgroup", &target_path], 250, 4, false);

    if !stderr.contains("task-stacks: walking the --cgroup targets' processes alone") {
        // A host the scoped walk does not run on says why at start, and only
        // a reason known before anything is loaded counts: a kernel that
        // refuses the iterator ends up on the other walk too.
        let why = task_stacks_full_walk_reason(&stderr).unwrap_or_else(|| {
            panic!("a capture with targets that walks every thread must say why:\n{stderr}")
        });
        assert!(
            [
                TASK_STACKS_NOT_ROOT_PID_NS,
                TASK_STACKS_START_TIME_CGROUPS,
                TASK_STACKS_NO_CSS_TASK_KFUNC,
                TASK_STACKS_THREADED_SUBTREE,
            ]
            .contains(&why),
            "the capture walked every thread on the host for a reason no healthy host gives \
             ({why:?}):\n{stderr}"
        );
        eprintln!("skipping: this host took the walk over every thread ({why})");
        return;
    }
    // Both the line a capture prints the first time a snapshot takes the other
    // walk and the count of them in its closing line say this.
    assert!(
        !stderr.contains("walked every thread on the host instead"),
        "the listing of a target with cgroups below it did not come back whole, and a snapshot \
         walked every thread on the host instead:\n{stderr}"
    );

    let events = out_dir.path().join("task_stack_event.parquet");
    let threads = out_dir.path().join("thread.parquet");
    assert!(
        events.exists() && threads.exists(),
        "no task_stack_event.parquet / thread.parquet in {}",
        out_dir.path().display()
    );
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    let recorded = |pid: u32| -> i64 {
        conn.query_row(
            &format!(
                "SELECT CAST(COUNT(*) AS BIGINT) \
                 FROM read_parquet('{}') e JOIN read_parquet('{}') t ON t.utid = e.utid \
                 WHERE t.tid = {pid}",
                events.display(),
                threads.display()
            ),
            [],
            |row| row.get(0),
        )
        .expect("Failed to count a sleeper's events")
    };
    for (below, sleeper) in in_first
        .iter()
        .map(|sleeper| ("first", sleeper))
        .chain(std::iter::once(("second", &in_second)))
    {
        assert!(
            recorded(sleeper.pid()) > 0,
            "the sleeper {} in the {below} cgroup below the target is not in the recording",
            sleeper.pid()
        );
    }
    eprintln!(
        "the listing came back whole: {} processes in two cgroups below the target, all recorded",
        in_first.len() + 1
    );
}

/// A scoped walk of a process that retires threads all the time. The kernel
/// ends the walk of one process early when the thread it has just handed over
/// exits before it advances; the recorder reads a process whose walk came up
/// short once more, and what that leaves is checked against the recording
/// itself. The target is this process, with short-lived threads exiting all
/// the time at no fixed place in its thread list. A thread the recording has
/// at one snapshot and at a later one was there for every snapshot between
/// them, so a snapshot it is missing from is a miss nothing else explains. The
/// walk over every thread on the host, forced, is the control: it steps over a
/// thread that has gone, so it must show none. The scoped run may show one
/// only where some process came up short both times it was read, which is what
/// the design says of it, and the two figures of the closing line are printed
/// beside the misses counted this way, since they count more than the walks
/// that were cut.
///
/// Twice, at two rates. With a few hundred threads alive and better than a
/// thousand exiting every second, most walks see a thread exit and so do most
/// second walks: that run exercises the re-read and the merge of the two
/// walks, and its last check cannot fail. With some forty alive and a hundred
/// exiting every second, most walks are whole and a second walk short as well
/// is rare: there a thread missing from a snapshot in a capture where no
/// process came up short twice would be a cut the visit count did not see.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_scoped_walk_of_a_process_that_retires_threads() {
    // One capture of this process: twelve seconds of a snapshot every 50 ms.
    struct Run {
        stderr: String,
        rereads: u64,
        still_short: u64,
        coverage: TaskStacksCoverage,
    }

    fn run(label: &str, full_walk: bool) -> Run {
        let pid = std::process::id().to_string();
        let (stderr, out_dir) = task_stacks_capture(&["--pid", &pid], 50, 12, full_walk);
        let (visited, targeted) = task_stacks_walk_counts(&stderr);
        let (rereads, still_short) = task_stacks_reread_counts(&stderr);
        let coverage = task_stacks_coverage(&out_dir);
        eprintln!(
            "[{label}] visited {visited} for {targeted} targeted; {rereads} walks came up short \
             and were read again, {still_short} of them short the second time too; \
             {} threads over {} thread-snapshots, {} of them missed between two that were \
             not, {} stated twice",
            coverage.threads, coverage.covered, coverage.misses, coverage.twice
        );
        Run {
            stderr,
            rereads,
            still_short,
            coverage,
        }
    }

    // One rate: `spawners` threads that each start one every `every_ms`, which
    // lives for 50 to 750 ms and wakes every 10 ms, so that every one of them
    // has run between any two snapshots and none waits on another; then the
    // capture as it comes and the one with the full walk forced, and what the
    // two recordings have to show. At the higher rate fewer than twenty
    // thousand threads start during one capture, so that no thread id comes
    // round again inside it where the kernel's ids run to 32768.
    fn at_rate(rate: &str, spawners: u64, every_ms: u64, least_threads: i64) {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let _churn: Vec<_> = (0..spawners)
            .map(|spawner| {
                stoppable_workload(move |stop| {
                    let live = Arc::new(AtomicU64::new(0));
                    let quit = Arc::new(AtomicBool::new(false));
                    let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (spawner + 1);
                    while !stop.load(Ordering::Relaxed) {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        let until = Instant::now() + Duration::from_millis(50 + seed % 700);
                        let (live_in, quit_in) = (live.clone(), quit.clone());
                        live.fetch_add(1, Ordering::Relaxed);
                        let started = std::thread::Builder::new()
                            .name("tsw-churn".to_string())
                            .stack_size(64 * 1024)
                            .spawn(move || {
                                while Instant::now() < until && !quit_in.load(Ordering::Relaxed) {
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                                live_in.fetch_sub(1, Ordering::Relaxed);
                            });
                        if started.is_err() {
                            live.fetch_sub(1, Ordering::Relaxed);
                        }
                        std::thread::sleep(Duration::from_millis(every_ms));
                    }
                    quit.store(true, Ordering::Relaxed);
                    wait_until("the short-lived threads to exit", || {
                        live.load(Ordering::Relaxed) == 0
                    });
                })
            })
            .collect();
        // Up to their steady number before the first capture starts.
        std::thread::sleep(Duration::from_secs(1));

        let scoped = run(&format!("{rate}, as it comes"), false);
        let full = run(&format!("{rate}, full walk forced"), true);

        // Both saw the threads come and go.
        for (label, threads) in [
            ("as it comes", scoped.coverage.threads),
            ("full walk forced", full.coverage.threads),
        ] {
            assert!(
                threads >= least_threads,
                "[{rate}, {label}] {threads} threads recorded: the short-lived threads are not in it"
            );
        }
        // The control first: if the walk over every thread misses a thread
        // between two snapshots that have it, the count above is not one of
        // misses and says nothing about the scoped walk either.
        assert_eq!(
            (full.coverage.misses, full.coverage.twice),
            (0, 0),
            "[{rate}] the walk over every thread on the host missed a thread between two \
             snapshots that have it, or stated one twice:\n{}",
            full.stderr
        );
        assert_eq!(
            scoped.coverage.twice, 0,
            "[{rate}] a snapshot of scoped walks stated a thread twice:\n{}",
            scoped.stderr
        );
        if !scoped
            .stderr
            .contains("task-stacks: walking the --pid targets' threads alone")
        {
            // Nothing scoped to check, for the one reason a healthy host can
            // give a `--pid` capture; any other is a failure, not a skip.
            assert_eq!(
                task_stacks_full_walk_reason(&scoped.stderr),
                Some(TASK_STACKS_NOT_ROOT_PID_NS),
                "[{rate}] a --pid capture walked every thread on the host for a reason no \
                 healthy host gives:\n{}",
                scoped.stderr
            );
            eprintln!(
                "[{rate}] this capture took the walk over every thread on the host \
                 ({TASK_STACKS_NOT_ROOT_PID_NS}): nothing scoped to check"
            );
            return;
        }
        assert!(
            scoped.still_short <= scoped.rereads,
            "[{rate}] more second walks came up short ({}) than walks were read again ({})",
            scoped.still_short,
            scoped.rereads
        );
        // A cut that drops a thread which was there when the walk began leaves
        // the walk short of the count, and the process is read again: only a
        // second walk cut as well can leave such a thread out of the snapshot.
        assert!(
            scoped.coverage.misses == 0 || scoped.still_short > 0,
            "[{rate}] {} thread-snapshots missed between two that were not, and no process \
             came up short both times it was read:\n{}",
            scoped.coverage.misses,
            scoped.stderr
        );
        // Which of the three this run was, since the check above binds in one
        // of them only.
        if scoped.rereads == 0 {
            eprintln!(
                "[{rate}] no walk came up short in this run: too few threads exited under the \
                 walks to exercise the re-read on this host"
            );
        } else if scoped.still_short == 0 {
            eprintln!(
                "[{rate}] no process came up short both times it was read, and no thread is \
                 missing between two snapshots that have it: here a miss would have been a cut \
                 the visit count did not see"
            );
        } else {
            eprintln!(
                "[{rate}] some process came up short both times it was read: a thread missing \
                 from a snapshot is within what the design allows here, and the check above \
                 could not have failed"
            );
        }
    }

    at_rate("most walks cut", 4, 3, 1000);
    at_rate("most walks whole", 1, 10, 300);
}

/// A target that forks children by the thousand, each gone at once: the
/// capture has to stay on the scoped walk from its first snapshot to its
/// last. The `pids` map gains a key at every fork and nothing in the kernel
/// takes one out, so a walk that counted every key ever added would pass the
/// most processes a snapshot walks one at a time (1024) within seconds and
/// walk every thread on the host from then on: the children a target forked
/// that have since gone must not count, and the recorder drops their keys.
/// The same capture with the full walk forced is the control for the rows.
/// The target is the capture's own command, which joins the `--pid` targets:
/// the recorder holds it back until every program is attached and ends the
/// capture when it exits, so every child it forks comes and goes inside the
/// capture on a host of any speed, and nothing here is timed or measured.
/// It forks twice the cap and exits 0 only if it forked them all; and one
/// process it forked has to be in the scoped recording, where only its key
/// puts it.
#[test]
#[ignore] // Requires root/BPF privileges
fn test_e2e_task_stacks_scoped_walk_stays_scoped_past_a_thousand_forks() {
    use std::time::{Duration, Instant};

    const LABEL: &str = "--pid, forks past the cap";
    // Twice the recorder's SCOPED_WALK_MAX_PROCESSES (1024), in four loops
    // that run side by side.
    const FORKS_EACH: u64 = 512;
    const FORKS: u64 = 4 * FORKS_EACH;

    // What the capture runs, and so targets: a shell that starts four loops
    // in the background, each forking, exec'ing and reaping a child that
    // exits at once (by path, so that no shell answers with a builtin), and
    // waits for each loop by its pid. A loop that could not spawn a child or
    // did not reach its end leaves the shell a status other than 0, and the
    // shell's status is the capture's.
    let script = format!(
        "pids=''; \
         for forker in 1 2 3 4; do \
         ( i=0; while [ \"$i\" -lt {FORKS_EACH} ]; do /bin/true || exit 1; i=$((i+1)); done ) & \
         pids=\"$pids $!\"; \
         done; \
         for pid in $pids; do wait \"$pid\" || exit 1; done"
    );
    // A backstop against a hang, not a length: the capture ends when its
    // command does. If it is ever reached the command is interrupted, its
    // status is not 0, and the capture fails for it.
    let backstop_secs = SLOW_MACHINE_BUDGET.as_secs() as u32;

    // The pid systing names as its command's. That process lives for the
    // whole capture, so a recorded thread that is not it belongs to a process
    // it forked.
    let command_pid = |stderr: &str| -> u32 {
        stderr
            .lines()
            .find_map(|line| line.strip_prefix("Traced command started (PID "))
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(|pid| pid.parse().ok())
            .unwrap_or_else(|| panic!("[{LABEL}] no line names the command's pid:\n{stderr}"))
    };
    // Whether the target itself is in a recording, and the recorded threads
    // that are not it.
    let recorded = |out_dir: &TempDir, target: u32| -> (bool, i64) {
        let events = out_dir.path().join("task_stack_event.parquet");
        let threads = out_dir.path().join("thread.parquet");
        let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
        conn.query_row(
            &format!(
                "SELECT CAST(COUNT(DISTINCT CASE WHEN t.tid = {target} THEN t.tid END) AS BIGINT), \
                        CAST(COUNT(DISTINCT CASE WHEN t.tid <> {target} THEN t.tid END) AS BIGINT) \
                 FROM read_parquet('{}') e JOIN read_parquet('{}') t ON t.utid = e.utid",
                events.display(),
                threads.display()
            ),
            [],
            |row| Ok((row.get::<_, i64>(0)? > 0, row.get::<_, i64>(1)?)),
        )
        .expect("Failed to count the recorded threads")
    };

    // One capture of the command, and how long the binary ran: its start-up
    // and wind-down are in that figure, which is printed and judged nowhere.
    let run = |full_walk: bool| -> (String, TempDir, Duration) {
        let started = Instant::now();
        let (stderr, out_dir) = task_stacks_capture(
            &["--", "/bin/sh", "-c", &script],
            250,
            backstop_secs,
            full_walk,
        );
        (stderr, out_dir, started.elapsed())
    };

    let (stderr, out_dir, ran) = run(false);
    let (visited, targeted) = task_stacks_walk_counts(&stderr);
    let coverage = task_stacks_coverage(&out_dir);
    let (target_recorded, forked_recorded) = recorded(&out_dir, command_pid(&stderr));
    eprintln!(
        "[{LABEL}] as it comes: {FORKS} children forked and reaped inside the capture, in the \
         {:.1} s the binary ran; visited {visited} for {targeted} targeted; {} threads recorded, \
         {forked_recorded} of them in processes the target forked",
        ran.as_secs_f64(),
        coverage.threads
    );
    let (full_stderr, full_dir, full_ran) = run(true);
    let (full_visited, _) = task_stacks_walk_counts(&full_stderr);
    let full_coverage = task_stacks_coverage(&full_dir);
    let (full_target_recorded, _) = recorded(&full_dir, command_pid(&full_stderr));
    eprintln!(
        "[{LABEL}] full walk forced: the same {FORKS} in {:.1} s; visited {full_visited}; {} \
         threads recorded",
        full_ran.as_secs_f64(),
        full_coverage.threads
    );

    // That the forks outran the cap while the fork hook was attached needs no
    // assertion here: the command starts after the hook and the capture ends
    // after the command, and a capture whose command did not fork them all
    // has already failed for its status. What is left to show is that the
    // keys the forks added reached the walk: a process the target forked is
    // in the recording only through its key.
    assert!(
        forked_recorded > 0,
        "[{LABEL}] no process the target forked is in the scoped recording: the keys the forks \
         add never reached the walk, and the cap was never in play"
    );
    // Both recordings hold the target itself, which stays for the whole
    // capture.
    for (which, there) in [
        ("as it comes", target_recorded),
        ("full walk forced", full_target_recorded),
    ] {
        assert!(
            there,
            "[{LABEL}, {which}] the target's own thread is not in the recording"
        );
    }
    if !stderr.contains("task-stacks: walking the --pid targets' threads alone") {
        // Nothing scoped to check, for the one reason a healthy host can
        // give a `--pid` capture; any other is a failure, not a skip.
        assert_eq!(
            task_stacks_full_walk_reason(&stderr),
            Some(TASK_STACKS_NOT_ROOT_PID_NS),
            "[{LABEL}] a --pid capture walked every thread on the host for a reason no healthy \
             host gives:\n{stderr}"
        );
        eprintln!(
            "[{LABEL}] this capture took the walk over every thread on the host \
             ({TASK_STACKS_NOT_ROOT_PID_NS}): nothing scoped to check"
        );
        return;
    }
    // Scoped at start, and at every snapshot after it: neither the line a
    // snapshot prints the first time it gives the scoped walk up, nor the
    // closing line's count of such snapshots.
    assert!(
        !stderr.contains("walked every thread on the host instead"),
        "[{LABEL}] {FORKS} children forked and gone, and a snapshot walked every thread on the \
         host instead:\n{stderr}"
    );
    // What staying scoped is worth: a fraction of the full walk's visits.
    assert!(
        visited * 4 < full_visited,
        "[{LABEL}] the scoped walks visited {visited} tasks, the full walk {full_visited}: no \
         fraction of it"
    );
    eprintln!(
        "[{LABEL}] scoped: {FORKS} children forked and gone inside the capture, \
         {forked_recorded} recorded threads in processes the target forked, and no snapshot left \
         the scoped walk; {visited} visits against the full walk's {full_visited}"
    );
}

/// The names a process gave its threads, read out of live interpreters: the
/// `threading` module found through sys.modules, its `_active` dict, and each
/// Thread's `_name` and `_native_id` wherever this instance keeps its
/// attributes. Once as it is, and once in a pid namespace of its own, as a
/// container's process is: there `_native_id` is the tid the process sees,
/// and the names have to come back under the host's.
#[test]
#[ignore] // Reads another process's memory; unshare(1) wants root
fn test_pystacks_thread_names() {
    use std::collections::{HashMap, HashSet};
    use systing::pystacks::{discovery, thread_names::ThreadNames};

    // The tids of `pid`'s threads as it sees them, to the host's: the last
    // and the first id of each task's NSpid line.
    fn host_tids_by_inner(pid: i32) -> HashMap<i32, i32> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .expect("the workload's tasks")
            .flatten()
            .filter_map(|task| {
                let status = std::fs::read_to_string(task.path().join("status")).ok()?;
                let ids: Vec<i32> = status
                    .lines()
                    .find_map(|line| line.strip_prefix("NSpid:"))?
                    .split_whitespace()
                    .filter_map(|id| id.parse().ok())
                    .collect();
                Some((*ids.last()?, *ids.first()?))
            })
            .collect()
    }

    for (version, in_pid_namespace) in [
        (PYTHON_313_VERSION, false),
        (PYTHON_314_VERSION, false),
        (PYTHON_313_VERSION, true),
    ] {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let expected_path = dir.path().join("expected");
        // Threads of every kind an instance's attributes come in, one of them
        // running a subinterpreter that has a `threading` of its own (where
        // that thread is "MainThread": not the name to find), then a file of
        // "tid name" lines for what the reader should find.
        let defs = format!(
            r#"import threading, _interpreters
stop = threading.Event()
in_sub = threading.Event()
def run_subinterpreter():
    interp = _interpreters.create()
    _interpreters.run_string(interp, "import threading")
    in_sub.set()
    _interpreters.run_string(interp, "import time\ntime.sleep(3600)")
class Worker(threading.Thread):          # its own class, its own shared keys
    def __init__(self, name):
        super().__init__(name=name, target=stop.wait)
        self.extra = 1
threads = [
    threading.Thread(target=stop.wait, name="plain"),
    threading.Thread(target=stop.wait, name="wörker-ü"),      # Latin-1
    threading.Thread(target=stop.wait, name="工作线程-🧵"),      # wider characters
    threading.Thread(target=stop.wait),                        # Thread-N (wait)
    Worker("subclass"),
    threading.Thread(target=stop.wait, name="before"),
    threading.Thread(target=stop.wait, name="has-a-dict"),
    threading.Thread(target=stop.wait, name="crowded"),
    threading.Thread(target=run_subinterpreter, name="runs-a-subinterpreter", daemon=True),
]
for t in threads:
    t.start()
in_sub.wait()
threads[5].name = "renamed"
vars(threads[6])                          # its __dict__ now exists as a dict
for i in range(40):                       # more attributes than keys are shared
    setattr(threads[7], f"attr{{i}}", i)
never_started = threading.Thread(target=stop.wait, name="never-started")
with open({expected:?}, "w") as f:
    for t in threading.enumerate():
        f.write(f"{{t.native_id}} {{t.name}}\n")
"#,
            expected = expected_path.to_str().unwrap()
        );
        // In a pid namespace: what is spawned is unshare(1), and the
        // interpreter is its child, pid 1 in there.
        let python = pyenv_python(version);
        let launcher = dir.path().join("python-in-a-pid-namespace");
        if in_pid_namespace {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(
                &launcher,
                format!(
                    "#!/bin/sh\nexec unshare --pid --fork --kill-child {} \"$@\"\n",
                    std::path::Path::new(&python).display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let workload = if in_pid_namespace {
            spawn_python_workload(
                &launcher,
                dir.path(),
                "thread_names.py",
                &defs,
                "time.sleep(0.05)",
            )
        } else {
            spawn_python_workload(
                &python,
                dir.path(),
                "thread_names.py",
                &defs,
                "time.sleep(0.05)",
            )
        };
        let pid = if in_pid_namespace {
            let children = format!("/proc/{0}/task/{0}/children", workload.pid);
            std::fs::read_to_string(&children)
                .ok()
                .and_then(|c| c.split_whitespace().next()?.parse().ok())
                .unwrap_or_else(|| panic!("[{version}] unshare(1) has no child in {children}"))
        } else {
            workload.pid as i32
        };

        // By the tid the workload sees; by the host's, which is what the
        // reader answers in, a line further down.
        let expected: HashMap<i32, String> = std::fs::read_to_string(&expected_path)
            .expect("the workload's own list of its threads")
            .lines()
            .map(|line| {
                let (tid, name) = line.split_once(' ').unwrap();
                (tid.parse().unwrap(), name.to_string())
            })
            .collect();
        assert_eq!(expected.len(), 10, "[{version}] main and nine threads");
        let expected: HashMap<i32, String> = if in_pid_namespace {
            assert!(
                expected.contains_key(&1),
                "[{version}] not in a pid namespace"
            );
            let host = host_tids_by_inner(pid);
            expected
                .into_iter()
                .map(|(inner, name)| (host[&inner], name))
                .collect()
        } else {
            expected
        };

        let info = discovery::check_python_process(pid)
            .unwrap_or_else(|| panic!("[{version}] not found to be a Python process"));
        let mut names = ThreadNames::open(
            pid,
            info.pid_data.py_runtime_addr,
            info.version_major,
            info.version_minor,
        )
        .unwrap_or_else(|| panic!("[{version}] no thread name reader"));
        // Its own threads, and one that is not: no name for that one.
        let mut tids: HashSet<i32> = expected.keys().copied().collect();
        tids.insert(1);
        let got = names.read(&tids, &tids);
        assert_eq!(got, expected, "[{version}] thread names by tid");
        // And again at once: nothing has been read again, so nothing is new.
        assert!(
            names.read(&tids, &tids).is_empty(),
            "[{version}] second read"
        );
    }
}

/// A Python process with one thread parked for good and two, the main thread
/// among them, that forever call 30 levels deep through eight functions and
/// return. One of the two runs while the other waits for the GIL.
fn spawn_python_that_calls_and_returns(version: &str, dir: &std::path::Path) -> PythonWorkload {
    let defs = r#"
import threading
payload = tuple(range(1000, 1024))
for k in range(8):
    exec(f"def hop_{k}(i, d, t):\n" + "".join(f"    v{n} = t\n" for n in range(3 * k)) +
         "    return d and HOPS[(i + d * (i % 5 + 1)) % 8](i, d - 1, t)\n")
HOPS = [globals()[f"hop_{k}"] for k in range(8)]
def spin():
    i = 0
    while True:
        i += 1
        HOPS[i % 8](i, 30, payload)
def parked():
    threading.Event().wait()
threading.Thread(target=parked, daemon=True).start()
threading.Thread(target=spin, daemon=True).start()
i = 0
"#;
    spawn_python_workload(
        pyenv_python(version),
        dir,
        "calls_and_returns.py",
        defs,
        "i += 1\nHOPS[i % 8](i, 30, payload)",
    )
}

/// Captures the Python frames of `pid` every 10 ms for 3 s into `dir`, and returns
/// a function that counts rows: of `stack` (id, frame_names, root first), or of
/// `frame` (f, one row per frame of a distinct stack). `None`, with a `skipping:`
/// line, where a capture reads no Python frames.
fn count_in_python_task_stacks(dir: &TempDir, pid: u32) -> Option<impl Fn(&str) -> i64> {
    use systing::task_stacks_recorder::TaskStackFrames;

    let config = Config {
        duration: 3,
        pid: vec![pid],
        pystacks_pids: vec![pid],
        output_dir: dir.path().to_path_buf(),
        no_sched: true,
        no_irq: true,
        no_cpu_stack_traces: true,
        no_sleep_stack_traces: true,
        no_interruptible_stack_traces: true,
        collect_pystacks: true,
        task_stacks_frames: Some(TaskStackFrames::Python),
        task_stacks: true,
        task_stacks_interval_ms: 10,
        parquet_only: true,
        ..Config::default()
    };
    systing(config, None).expect("systing recording failed");
    match task_stacks_remote_reads(dir).as_deref() {
        Some("on") => {}
        Some("off:kernel-release") => {
            eprintln!("skipping: on this kernel a capture reads no Python frames");
            return None;
        }
        other => panic!("sysinfo.task_stacks_remote_reads = {other:?}"),
    }
    let conn = duckdb::Connection::open_in_memory().expect("Failed to open DuckDB");
    conn.execute_batch(&format!(
        "CREATE VIEW stack AS SELECT id, frame_names FROM read_parquet('{}'); \
         CREATE VIEW frame AS SELECT unnest(frame_names) AS f FROM stack",
        dir.path().join("stack.parquet").display()
    ))
    .expect("Failed to read the stacks");
    Some(move |from_where: &str| {
        conn.query_row(&format!("SELECT count(*) FROM {from_where}"), [], |row| {
            row.get(0)
        })
        .expect("Failed to count")
    })
}

/// Every frame of a thread that calls and returns during the walk has one of the
/// program's names or says that it has none.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_names_of_a_running_thread() {
    for version in [PYTHON_312_VERSION, PYTHON_313_VERSION] {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let workload = spawn_python_that_calls_and_returns(version, dir.path());
        let count = count_in_python_task_stacks(&dir, workload.pid);
        drop(workload);
        let Some(count) = count else { return };

        eprintln!(
            "[running thread, {version}] {} stacks, {} frames, {} of them hop_*, {} \"<unknown python>\"",
            count("stack"),
            count("frame"),
            count("frame WHERE starts_with(f, 'hop_')"),
            count("frame WHERE starts_with(f, '<unknown python>')")
        );
        assert_eq!(
            count(
                "frame WHERE NOT regexp_full_match(f, \
                 'hop_[0-7] \\(python\\) \\[<string>(:[0-9]+)?\\]\
                 |(<module>|spin|parked) \\(python\\) \\[calls_and_returns\\.py(:[0-9]+)?\\]\
                 |threading:[A-Za-z_.]+ \\(python\\) \\[threading\\.py(:[0-9]+)?\\]\
                 |(\\[Frame Error\\]|<unknown python>) \\(python\\) \\[unknown(:[0-9]+)?\\]')"
            ),
            0,
            "frames that are not the program's, \"[Frame Error]\" or \"<unknown python>\""
        );
        assert_eq!(
            count(
                "stack WHERE \
                 len(list_filter(frame_names, f -> starts_with(f, '[Frame Error]'))) > 1"
            ),
            0,
            "stacks with more than one \"[Frame Error]\""
        );
        // The parked thread is read whole, with its names.
        assert!(
            count(
                "stack WHERE starts_with(frame_names[1], 'threading:Thread._bootstrap ') \
                 AND list_contains(list_transform(frame_names, f -> split_part(f, ' ', 1)), 'parked') \
                 AND len(list_filter(frame_names, f -> f[1] IN ('[', '<'))) = 0"
            ) > 0,
            "the parked thread's stack is not there, whole and with its names"
        );
        assert!(
            count("frame WHERE starts_with(f, 'hop_')") > 0,
            "none of the functions that the two threads call has its name"
        );
    }
}

/// A thread that makes no system call has its names: its frames' code objects pass
/// the check before and after the names are read. Once it runs Python, and once
/// SIGSTOP holds it where it ran.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_keeps_the_names_of_a_busy_thread() {
    for (version, stop) in [
        (PYTHON_312_VERSION, false),
        (PYTHON_312_VERSION, true),
        (PYTHON_313_VERSION, false),
        (PYTHON_313_VERSION, true),
    ] {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let workload = spawn_python_workload(
            pyenv_python(version),
            dir.path(),
            "busy.py",
            "def spin_here():\n    for _ in range(100000):\n        pass\n",
            "spin_here()",
        );
        if stop {
            // The marker is there before the program has left open().
            std::thread::sleep(std::time::Duration::from_millis(100));
            // SAFETY: a signal to a child of this test, which dropping it kills.
            let stopped = unsafe { libc::kill(workload.pid as i32, libc::SIGSTOP) };
            assert_eq!(stopped, 0, "Failed to stop the workload");
        }
        let count = count_in_python_task_stacks(&dir, workload.pid);
        drop(workload);
        let Some(count) = count else { return };

        assert!(
            count("frame WHERE starts_with(f, '<module> ')") > 0,
            "{version}, stopped: {stop}: the thread's outermost frame has no name"
        );
        // A stopped thread can stand in <module>, between two calls.
        assert!(
            stop || count("frame WHERE starts_with(f, 'spin_here ')") > 0,
            "{version}: the function that the thread runs has no name"
        );
        assert_eq!(
            count(
                "frame WHERE NOT regexp_full_match(f, \
                 '(<module>|spin_here) \\(python\\) \\[busy\\.py(:[0-9]+)?\\]\
                 |(\\[Frame Error\\]|<unknown python>) \\(python\\) \\[unknown(:[0-9]+)?\\]')"
            ),
            0,
            "{version}, stopped: {stop}: frames that are not the program's, \
             \"[Frame Error]\" or \"<unknown python>\""
        );
    }
}

/// Functions whose file name lies at the end of readable memory have their names.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_keeps_a_file_name_at_the_end_of_readable_memory() {
    let defs = r#"
import bisect, threading
def readable_behind(strings):
    spans = []
    for line in open("/proc/self/maps"):
        span, perms = line.split()[:2]
        if "r" in perms:
            start, end = (int(x, 16) for x in span.split("-"))
            if spans and spans[-1][1] == start:
                spans[-1][1] = end
            else:
                spans.append([start, end])
    starts = [start for start, _ in spans]
    # The text of a compact ASCII str begins 40 bytes into the object.
    return [(spans[bisect.bisect_right(starts, id(s) + 40) - 1][1] - id(s) - 40, s) for s in strings]
forever = threading.Event()
kept, edge = [], None
for n in range(60):
    threading.Thread(target=forever.wait, daemon=True).start()
    kept.append([f"edge_{n}_{i:06}_{'x' * 20}.py" for i in range(40000)])
    edge = min(readable_behind(kept[-1]))
    if edge[0] < 200:
        break
def no_edge_found():
    forever.wait()
def leaf():
    forever.wait()
source = "".join(f"def edgy_{d}():\n    {f'edgy_{d + 1}' if d < 19 else 'leaf'}()\n" for d in range(20))
exec(compile(source, edge[1], "exec"))
threading.Thread(target=edgy_0 if edge[0] < 200 else no_edge_found, daemon=True).start()
"#;
    let dir = TempDir::new().expect("Failed to create temp dir");
    let workload = spawn_python_workload(
        pyenv_python(PYTHON_313_VERSION),
        dir.path(),
        "edge.py",
        defs,
        "time.sleep(0.05)",
    );
    let count = count_in_python_task_stacks(&dir, workload.pid);
    drop(workload);
    let Some(count) = count else { return };
    if count("frame WHERE starts_with(f, 'no_edge_found ')") > 0 {
        eprintln!("skipping: no string came to lie at the end of readable memory");
        return;
    }

    // Not all 20: a name can be held back for other reasons.
    let named = count("(SELECT DISTINCT f FROM frame WHERE starts_with(f, 'edgy_'))");
    assert!(
        named >= 15,
        "only {named} of the 20 functions have their names"
    );
}

/// On 3.14 a walk goes on past a frame that has returned.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_walk_past_a_frame_that_has_returned_on_3_14() {
    let defs = "def leaf():\n    pass\n\
                def middle():\n    leaf()\n\
                def outer():\n    for _ in range(1000):\n        middle()\n";
    let dir = TempDir::new().expect("Failed to create temp dir");
    let workload = spawn_python_workload(
        pyenv_python(PYTHON_314_VERSION),
        dir.path(),
        "calls.py",
        defs,
        "outer()",
    );
    let count = count_in_python_task_stacks(&dir, workload.pid);
    drop(workload);
    if count.is_none() {
        return;
    }

    // Frames stand root first, so a walk that was cut short has its "[Frame Error]"
    // in the first place.
    let events = dir.path().join("task_stack_event.parquet");
    let cut_short = task_stack_events_where(
        &events,
        &format!(
            "stack_id IN (SELECT id FROM read_parquet('{}') \
             WHERE starts_with(frame_names[1], '[Frame Error]'))",
            dir.path().join("stack.parquet").display()
        ),
    );
    let all = task_stack_events_where(&events, "stack_id IS NOT NULL");
    eprintln!("[returned frames, 3.14] {cut_short} of {all} events have a stack cut short");
    assert!(all > 100, "only {all} events have a stack");
    assert!(
        cut_short * 10 < all,
        "{cut_short} of {all} events have a stack that was cut short"
    );
}

/// The frames around a Python `__init__` are all there, with their names. The frame
/// that a specialized call of a class pushes below it has a code object that
/// CPython defines statically, and on 3.14 a tagged code pointer.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_frames_around_an_init() {
    // The call site has to be warm to be specialized. The last call stays in.
    let defs = r#"
class Widget:
    def __init__(self, stay):
        if stay:
            with open(sys.argv[1], "w") as f:
                f.write("ready")
            while True:
                time.sleep(0.1)
def outer():
    for i in range(20000):
        Widget(i == 19999)
"#;
    for version in [PYTHON_313_VERSION, PYTHON_314_VERSION] {
        let dir = TempDir::new().expect("Failed to create temp dir");
        let workload = spawn_python_workload(
            pyenv_python(version),
            dir.path(),
            "in_init.py",
            defs,
            "outer()",
        );
        let count = count_in_python_task_stacks(&dir, workload.pid);
        drop(workload);
        let Some(count) = count else { return };

        assert!(
            count(
                "stack WHERE starts_with(frame_names[1], '<module> ') \
                 AND starts_with(frame_names[2], 'outer ') \
                 AND starts_with(frame_names[-1], 'Widget.__init__ ') \
                 AND len(list_filter(frame_names, f -> \
                     f[1] = '[' OR starts_with(f, '<unknown python>'))) = 0"
            ) > 0,
            "{version}: no stack from <module> to Widget.__init__ has all its names"
        );
    }
}

/// The task-stacks recorder with pystacks: `--collect-pystacks` merges each
/// thread's Python frames with its native and kernel frames, and
/// `--task-stacks-frames python` records the Python frames alone. Either way
/// the thread table has the name the process gave the thread.
#[test]
#[ignore] // Requires root/BPF privileges and pyenv Python (./scripts/setup-pystacks.sh)
fn test_e2e_task_stacks_python_frames() {
    let python_bin = pyenv_python(PYTHON_313_VERSION);
    let defs = r#"
import threading
threading.current_thread().name = "renamed-main"
def task_stacks_marker():
    time.sleep(0.2)
"#;
    use systing::task_stacks_recorder::TaskStackFrames;
    // `None` with collect_pystacks is `all`.
    for frames in [
        None,
        Some(TaskStackFrames::All),
        Some(TaskStackFrames::Python),
    ] {
        let python_only = frames == Some(TaskStackFrames::Python);
        let dir = TempDir::new().expect("Failed to create temp dir");
        let workload = spawn_python_workload(
            &python_bin,
            dir.path(),
            "task_stacks.py",
            defs,
            "task_stacks_marker()",
        );
        let config = Config {
            duration: 2,
            pid: vec![workload.pid],
            pystacks_pids: vec![workload.pid],
            output_dir: dir.path().to_path_buf(),
            no_sched: true,
            no_irq: true,
            no_cpu_stack_traces: true,
            no_sleep_stack_traces: true,
            no_interruptible_stack_traces: true,
            collect_pystacks: true,
            task_stacks_frames: frames,
            task_stacks: true,
            task_stacks_interval_ms: 500,
            parquet_only: true,
            ..Config::default()
        };
        systing(config, None).expect("systing recording failed");
        drop(workload);

        assert!(
            dir.path().join("task_stack_event.parquet").exists(),
            "[frames={frames:?}] task_stack_event.parquet not found"
        );
        let stack_path = dir.path().join("stack.parquet");
        let (python_frames, marker) =
            find_python_symbols_in_parquet(&stack_path, "task_stacks_marker (python)");
        assert!(
            python_frames && marker,
            "[frames={frames:?}] the thread's Python frame is in none of its stacks"
        );
        // Beside the names, the Python frames' full paths: the workload's
        // script is in the temp dir, which its name alone does not say.
        assert!(
            parquet_list_column_contains(&stack_path, "frame_files", |file| file.starts_with('/')
                && file.ends_with("task_stacks.py")),
            "[frames={frames:?}] no full path to the workload's script in stack.frame_files"
        );
        // The name the process gave its thread, beside the kernel's
        // `python3.13`, on the thread table.
        assert!(
            parquet_column_contains_prefix(
                &dir.path().join("thread.parquet"),
                "py_name",
                "renamed-main"
            ),
            "[frames={frames:?}] the thread's Python name is on no row of the thread table"
        );
        let (_, has_kernel_frames) = find_python_symbols_in_parquet(&stack_path, "([kernel])");
        assert_eq!(
            has_kernel_frames, !python_only,
            "[frames={frames:?}] kernel frames present: {has_kernel_frames}"
        );
        // The Python walk says who holds the GIL: not a thread asleep in
        // time.sleep(), which lets go of it for the call. (That no such row
        // says it does is not asserted: the state and the GIL are read at
        // two instants of a thread that is not stopped.)
        let events_path = dir.path().join("task_stack_event.parquet");
        assert!(
            task_stack_events_where(&events_path, "state = 'S' AND NOT holds_gil") > 0,
            "[frames={frames:?}] no row of the sleeping Python thread says it does not hold the GIL"
        );
    }
}
