use std::io::Cursor;

use onix_ca_bao_fs::{
    read_request_frame, read_response_frame, write_request_frame, write_response_frame,
    ParquetColumnChunkSummary, ParquetColumnStatsSummary, ParquetColumnSummary,
    ParquetFooterSummary, ParquetRowGroupSummary, SandboxError, SandboxRequestHeader,
    SandboxRequestMode, SandboxResponse, SandboxSelfTestMode, SandboxWorkerErrorKind,
    SandboxedParquetLimits, MAX_SANDBOX_HEADER_BYTES, SANDBOX_REQ_MAGIC, SANDBOX_RESP_MAGIC,
};

fn sample_summary() -> ParquetFooterSummary {
    ParquetFooterSummary {
        file_size_bytes: 131_072,
        footer_length_bytes: 512,
        num_rows: 1_000,
        schema: vec![ParquetColumnSummary {
            name: String::from("id"),
            logical_type: String::from("Int64"),
            is_nullable: false,
        }],
        row_groups: vec![ParquetRowGroupSummary {
            row_group_index: 0,
            num_rows: 1_000,
            byte_range_start: 4,
            byte_range_end: 65_000,
            compressed_bytes: 64_996,
            uncompressed_bytes: 120_000,
            columns: vec![ParquetColumnChunkSummary {
                column_path: String::from("id"),
                byte_range_start: 4,
                byte_range_end: 65_000,
                compressed_bytes: 64_996,
                uncompressed_bytes: 120_000,
                num_values: 1_000,
                statistics: Some(ParquetColumnStatsSummary {
                    null_count: Some(0),
                    distinct_count: Some(1_000),
                    min_value: Some(String::from("1")),
                    max_value: Some(String::from("1000")),
                }),
            }],
        }],
    }
}

#[test]
fn request_and_response_frames_roundtrip_and_reject_hostile_framing() {
    let payload = b"PAR1sample-parquet-bytesPAR1".to_vec();
    let header = SandboxRequestHeader {
        mode: SandboxRequestMode::InspectParquet,
        payload_len: payload.len() as u64,
    };

    let mut wire = Vec::new();
    write_request_frame(&mut wire, &header, &payload, 1024).expect("write request");
    let (decoded_header, decoded_payload) =
        read_request_frame(&mut Cursor::new(&wire), 1024).expect("read request");
    assert_eq!(decoded_header, header);
    assert_eq!(decoded_payload, payload);

    // Reject bad magic.
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        read_request_frame(&mut Cursor::new(&bad_magic), 1024),
        Err(SandboxError::InvalidFrame { .. })
    ));

    // Reject trailing bytes after request payload.
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(matches!(
        read_request_frame(&mut Cursor::new(&trailing), 1024),
        Err(SandboxError::InvalidFrame { .. })
    ));

    // Reject payload exceeding max_input_bytes.
    assert!(matches!(
        read_request_frame(&mut Cursor::new(&wire), payload.len() - 1),
        Err(SandboxError::BudgetExceeded { .. })
    ));

    // Reject oversized header length before allocating.
    let mut huge_header = Vec::new();
    huge_header.extend_from_slice(SANDBOX_REQ_MAGIC);
    huge_header.extend_from_slice(&((MAX_SANDBOX_HEADER_BYTES as u32) + 1).to_le_bytes());
    assert!(matches!(
        read_request_frame(&mut Cursor::new(&huge_header), 1024),
        Err(SandboxError::BudgetExceeded { .. })
    ));

    // Reject truncated frame claiming a large payload (no OOM preallocation).
    let truncated_header = SandboxRequestHeader {
        mode: SandboxRequestMode::InspectParquet,
        payload_len: 16 * 1024 * 1024,
    };
    let hdr_json = serde_json::to_vec(&truncated_header).expect("hdr json");
    let mut truncated_wire = Vec::new();
    truncated_wire.extend_from_slice(SANDBOX_REQ_MAGIC);
    truncated_wire.extend_from_slice(&(hdr_json.len() as u32).to_le_bytes());
    truncated_wire.extend_from_slice(&hdr_json);
    truncated_wire.extend_from_slice(b"short");
    assert!(matches!(
        read_request_frame(&mut Cursor::new(&truncated_wire), 32 * 1024 * 1024),
        Err(SandboxError::InvalidFrame { .. })
    ));

    // Response frame roundtrip (Ok & Err).
    let ok_resp = SandboxResponse::ok(sample_summary());
    let mut resp_wire = Vec::new();
    write_response_frame(&mut resp_wire, &ok_resp, 64 * 1024).expect("write ok resp");
    let parsed_ok = read_response_frame(&mut Cursor::new(&resp_wire), 64 * 1024).expect("read ok");
    assert_eq!(
        parsed_ok.into_result().expect("ok summary"),
        sample_summary()
    );

    let err_resp = SandboxResponse::err(
        SandboxWorkerErrorKind::InvalidParquet,
        "missing trailing PAR1 magic",
    );
    let mut err_wire = Vec::new();
    write_response_frame(&mut err_wire, &err_resp, 64 * 1024).expect("write err resp");
    let parsed_err = read_response_frame(&mut Cursor::new(&err_wire), 64 * 1024).expect("read err");
    assert!(matches!(
        parsed_err.into_result(),
        Err(SandboxError::WorkerRejected {
            kind: SandboxWorkerErrorKind::InvalidParquet,
            ..
        })
    ));

    // Reject response with trailing byte or bad magic.
    let mut bad_resp = resp_wire.clone();
    bad_resp.push(b'!');
    assert!(matches!(
        read_response_frame(&mut Cursor::new(&bad_resp), 64 * 1024),
        Err(SandboxError::InvalidFrame { .. })
    ));
    let mut wrong_resp_magic = Vec::new();
    wrong_resp_magic.extend_from_slice(b"NOPE");
    wrong_resp_magic.extend_from_slice(&10u32.to_le_bytes());
    assert!(matches!(
        read_response_frame(&mut Cursor::new(&wrong_resp_magic), 64 * 1024),
        Err(SandboxError::InvalidFrame { .. })
    ));

    // Reject oversized response body before reading.
    let mut huge_resp = Vec::new();
    huge_resp.extend_from_slice(SANDBOX_RESP_MAGIC);
    huge_resp.extend_from_slice(&1_000_000u32.to_le_bytes());
    assert!(matches!(
        read_response_frame(&mut Cursor::new(&huge_resp), 4096),
        Err(SandboxError::BudgetExceeded { .. })
    ));
}

#[test]
fn limits_validation_inconsistent_envelopes_and_deny_unknown_fields() {
    let default_limits = SandboxedParquetLimits::default();
    default_limits.validate().expect("default limits valid");

    let mut bad_as = default_limits;
    bad_as.rlimit_as_bytes = 1024;
    assert!(matches!(
        bad_as.validate(),
        Err(SandboxError::InvalidLimits { .. })
    ));

    let mut bad_cpu = default_limits;
    bad_cpu.rlimit_cpu_secs = 0;
    assert!(matches!(
        bad_cpu.validate(),
        Err(SandboxError::InvalidLimits { .. })
    ));

    let mut bad_nofile = default_limits;
    bad_nofile.rlimit_nofile = 4;
    assert!(matches!(
        bad_nofile.validate(),
        Err(SandboxError::InvalidLimits { .. })
    ));

    let mut bad_timeout = default_limits;
    bad_timeout.wall_timeout_ms = 0;
    assert!(matches!(
        bad_timeout.validate(),
        Err(SandboxError::InvalidLimits { .. })
    ));

    let mut bad_resp = default_limits;
    bad_resp.max_response_bytes = 16;
    assert!(matches!(
        bad_resp.validate(),
        Err(SandboxError::InvalidLimits { .. })
    ));

    // Inconsistent SandboxResponse fails closed.
    let both_present = SandboxResponse {
        summary: Some(sample_summary()),
        error_kind: Some(SandboxWorkerErrorKind::Io),
        error_reason: Some(String::from("conflict")),
    };
    assert!(matches!(
        both_present.into_result(),
        Err(SandboxError::InvalidFrame { .. })
    ));
    let both_absent = SandboxResponse {
        summary: None,
        error_kind: None,
        error_reason: None,
    };
    assert!(matches!(
        both_absent.into_result(),
        Err(SandboxError::InvalidFrame { .. })
    ));

    // All wire DTOs reject unknown fields.
    assert!(serde_json::from_str::<SandboxRequestHeader>(
        r#"{"mode":{"kind":"inspect_parquet"},"payload_len":0,"rogue":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SandboxResponse>(
        r#"{"summary":null,"error_kind":"io","error_reason":"x","rogue":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SandboxedParquetLimits>(
        r#"{"rlimit_as_bytes":268435456,"rlimit_cpu_secs":5,"rlimit_nofile":32,"wall_timeout_ms":5000,"max_input_bytes":1024,"max_response_bytes":1024,"rogue":1}"#
    )
    .is_err());

    assert_eq!(
        SandboxSelfTestMode::force_oom_512_mib(),
        SandboxSelfTestMode::ForceOom {
            alloc_bytes: 512 * 1024 * 1024
        }
    );
}
