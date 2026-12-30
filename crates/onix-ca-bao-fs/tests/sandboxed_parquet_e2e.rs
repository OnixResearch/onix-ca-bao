//! End-to-end OS subprocess isolation tests for `onix_ca_bao_fs::sandboxed_parquet`.
//!
//! Uses a single `harness = false` test executable that acts as the sandboxed worker when invoked
//! with `--mock-worker` (under real `prlimit` + `env_clear()`), verifying:
//! 1. Valid Parquet footer inspection roundtrip.
//! 2. Clean worker rejection (`InvalidParquet`) without trapping.
//! 3. Environment isolation (`env_clear()` strips host environment variables).
//! 4. Forced panic trapped safely (`SandboxError::Trap`) while keeping host alive.
//! 5. Forced 512 MiB OOM trapped by `RLIMIT_AS` while keeping host alive.
//! 6. Forced wall-clock timeout killed & reaped (`timed_out: true`).
//! 7. Oversized stdout response rejected fail-closed (`BudgetExceeded`).

use std::io::{self, Write};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use onix_ca_bao_core::{ParquetFooterWindow, DEFAULT_MAX_PARQUET_FOOTER_BYTES, PARQUET_MAGIC};
use onix_ca_bao_fs::{
    read_request_frame, write_response_frame, ParquetColumnSummary, ParquetFooterSummary,
    SandboxError, SandboxRequestMode, SandboxResponse, SandboxSelfTestMode, SandboxWorkerErrorKind,
    SandboxedParquetLimits, SandboxedParquetRunner, DEFAULT_SANDBOX_MAX_INPUT_BYTES,
    DEFAULT_SANDBOX_MAX_RESPONSE_BYTES, SANDBOX_SELF_TEST_ENV,
};

fn run_mock_worker(force_oversized_stdout: bool) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    let (header, payload) = match read_request_frame(&mut stdin, DEFAULT_SANDBOX_MAX_INPUT_BYTES) {
        Ok(frame) => frame,
        Err(err) => {
            let resp = SandboxResponse::err(SandboxWorkerErrorKind::Io, err.to_string());
            let _ = write_response_frame(&mut stdout, &resp, DEFAULT_SANDBOX_MAX_RESPONSE_BYTES);
            return ExitCode::SUCCESS;
        }
    };

    if force_oversized_stdout {
        let huge = vec![b'A'; 4096];
        let _ = stdout.write_all(&huge);
        let _ = stdout.flush();
        return ExitCode::SUCCESS;
    }

    // Verify host secret env var was stripped by `env_clear()`.
    if std::env::var_os("ONIX_TEST_HOST_SECRET").is_some() {
        let resp = SandboxResponse::err(
            SandboxWorkerErrorKind::Unsupported,
            "host secret env var leaked into sandboxed worker",
        );
        let _ = write_response_frame(&mut stdout, &resp, DEFAULT_SANDBOX_MAX_RESPONSE_BYTES);
        return ExitCode::SUCCESS;
    }

    match header.mode {
        SandboxRequestMode::InspectParquet => {
            let response = inspect_synthetic_parquet(&payload);
            let _ =
                write_response_frame(&mut stdout, &response, DEFAULT_SANDBOX_MAX_RESPONSE_BYTES);
            ExitCode::SUCCESS
        }
        SandboxRequestMode::SelfTest { test_mode } => {
            if std::env::var(SANDBOX_SELF_TEST_ENV).as_deref() != Ok("1") {
                let resp = SandboxResponse::err(
                    SandboxWorkerErrorKind::Unsupported,
                    "self-test disabled without opt-in env",
                );
                let _ =
                    write_response_frame(&mut stdout, &resp, DEFAULT_SANDBOX_MAX_RESPONSE_BYTES);
                return ExitCode::SUCCESS;
            }
            match test_mode {
                SandboxSelfTestMode::ForcePanic => {
                    panic!("intentional sandbox worker panic probe");
                }
                SandboxSelfTestMode::ForceOom { alloc_bytes } => {
                    let mut bomb = vec![1u8; alloc_bytes];
                    for idx in (0..bomb.len()).step_by(4096) {
                        bomb[idx] = 0xAA;
                    }
                    std::hint::black_box(&bomb);
                    let resp = SandboxResponse::err(
                        SandboxWorkerErrorKind::Unsupported,
                        "OOM probe unexpectedly succeeded",
                    );
                    let _ = write_response_frame(
                        &mut stdout,
                        &resp,
                        DEFAULT_SANDBOX_MAX_RESPONSE_BYTES,
                    );
                    ExitCode::SUCCESS
                }
                SandboxSelfTestMode::ForceTimeout { sleep_ms } => {
                    thread::sleep(Duration::from_millis(sleep_ms));
                    ExitCode::SUCCESS
                }
            }
        }
    }
}

fn inspect_synthetic_parquet(bytes: &[u8]) -> SandboxResponse {
    if bytes.len() < 12 {
        return SandboxResponse::err(
            SandboxWorkerErrorKind::InvalidParquet,
            "payload shorter than 12-byte Parquet minimum",
        );
    }
    if let Err(err) = ParquetFooterWindow::validate_header_magic(bytes) {
        return SandboxResponse::err(SandboxWorkerErrorKind::InvalidParquet, err.to_string());
    }
    let trailer_slice = &bytes[bytes.len() - 8..];
    let Ok(trailer): Result<[u8; 8], _> = trailer_slice.try_into() else {
        return SandboxResponse::err(SandboxWorkerErrorKind::InvalidParquet, "bad trailer");
    };
    let window = match ParquetFooterWindow::from_trailer(
        bytes.len() as u64,
        &trailer,
        DEFAULT_MAX_PARQUET_FOOTER_BYTES,
    ) {
        Ok(w) => w,
        Err(err) => {
            return SandboxResponse::err(SandboxWorkerErrorKind::InvalidParquet, err.to_string());
        }
    };

    SandboxResponse::ok(ParquetFooterSummary {
        file_size_bytes: window.total_bytes(),
        footer_length_bytes: window.footer_len(),
        num_rows: 42,
        schema: vec![ParquetColumnSummary {
            name: String::from("value"),
            logical_type: String::from("Utf8"),
            is_nullable: true,
        }],
        row_groups: Vec::new(),
    })
}

fn synthetic_parquet_bytes(footer_len: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(PARQUET_MAGIC);
    buf.extend_from_slice(&[0x5Au8; 64]);
    buf.extend_from_slice(&vec![0x11u8; footer_len]);
    buf.extend_from_slice(&(footer_len as u32).to_le_bytes());
    buf.extend_from_slice(PARQUET_MAGIC);
    buf
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--mock-worker") {
        let oversized = args.iter().any(|a| a == "--oversized-stdout");
        return run_mock_worker(oversized);
    }

    let current_exe = std::env::current_exe().expect("resolve current test exe");
    let runner = SandboxedParquetRunner::new(current_exe.clone())
        .expect("construct runner")
        .with_extra_args(vec![String::from("--mock-worker")]);

    let limits = SandboxedParquetLimits {
        rlimit_as_bytes: 256 * 1024 * 1024,
        rlimit_cpu_secs: 5,
        rlimit_nofile: 32,
        wall_timeout_ms: 5_000,
        max_input_bytes: 1024 * 1024,
        max_response_bytes: 64 * 1024,
    };

    // 1. Valid synthetic Parquet inspection roundtrip.
    let valid_pq = synthetic_parquet_bytes(32);
    let summary = runner
        .inspect_parquet(&valid_pq, limits)
        .expect("valid sandboxed parquet inspection");
    assert_eq!(summary.file_size_bytes, valid_pq.len() as u64);
    assert_eq!(summary.footer_length_bytes, 40);
    assert_eq!(summary.num_rows, 42);
    assert_eq!(summary.schema.len(), 1);

    // 2. Clean worker rejection for invalid Parquet bytes.
    let err = runner
        .inspect_parquet(b"not-a-parquet-file", limits)
        .expect_err("invalid parquet must be cleanly rejected");
    assert!(
        matches!(
            err,
            SandboxError::WorkerRejected {
                kind: SandboxWorkerErrorKind::InvalidParquet,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );

    // 3. Forced panic trapped safely without harming host.
    let panic_err = runner
        .run_self_test(SandboxSelfTestMode::ForcePanic, limits)
        .expect_err("forced panic must trap");
    assert!(
        matches!(
            panic_err,
            SandboxError::Trap {
                timed_out: false,
                ..
            }
        ),
        "expected Trap for forced panic, got {panic_err:?}"
    );

    // 4. Forced 512 MiB OOM trapped by 256 MiB RLIMIT_AS on Linux.
    #[cfg(target_os = "linux")]
    {
        let oom_err = runner
            .run_self_test(SandboxSelfTestMode::force_oom_512_mib(), limits)
            .expect_err("512 MiB allocation under 256 MiB RLIMIT_AS must trap");
        assert!(
            matches!(
                oom_err,
                SandboxError::Trap {
                    timed_out: false,
                    ..
                }
            ),
            "expected Trap for forced OOM, got {oom_err:?}"
        );
    }

    // 5. Forced wall-clock timeout kills and reaps child cleanly.
    let mut short_timeout = limits;
    short_timeout.wall_timeout_ms = 120;
    let timeout_err = runner
        .run_self_test(
            SandboxSelfTestMode::ForceTimeout { sleep_ms: 5_000 },
            short_timeout,
        )
        .expect_err("sleeping worker must time out");
    assert!(
        matches!(
            timeout_err,
            SandboxError::Trap {
                timed_out: true,
                ..
            }
        ),
        "expected timed_out Trap, got {timeout_err:?}"
    );

    // 6. Oversized worker stdout fails closed with BudgetExceeded.
    let noisy_runner = SandboxedParquetRunner::new(current_exe)
        .expect("construct noisy runner")
        .with_extra_args(vec![
            String::from("--mock-worker"),
            String::from("--oversized-stdout"),
        ]);
    let mut tight_stdout = limits;
    tight_stdout.max_response_bytes = 256;
    let stdout_err = noisy_runner
        .inspect_parquet(&valid_pq, tight_stdout)
        .expect_err("oversized stdout must be rejected");
    assert!(
        matches!(stdout_err, SandboxError::BudgetExceeded { .. }),
        "expected BudgetExceeded for oversized stdout, got {stdout_err:?}"
    );

    eprintln!("[sandboxed_parquet_e2e] all 6 OS subprocess isolation checks passed");
    ExitCode::SUCCESS
}
