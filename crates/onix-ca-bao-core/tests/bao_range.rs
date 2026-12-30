use onix_ca_bao_core::{
    assemble_verified_range_from_leaf_hexes, assemble_verified_range_with_proofs,
    build_inclusion_proof_from_leaf_hexes, compute_bao_leaf_hexes, compute_bao_root_hex,
    plan_chunk_range, plan_chunk_ranges, verify_and_extract_parquet_footer_envelope, BaoCoreError,
    BaoRangeMetrics, ByteRange, ParquetFooterWindow, BAO_CHUNK_BYTES,
    DEFAULT_MAX_PARQUET_FOOTER_BYTES, DEFAULT_MAX_RANGE_BYTES, PARQUET_MAGIC,
};

fn deterministic_blob(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(31).wrapping_add(7)) as u8))
        .collect()
}

fn synthetic_parquet_blob(payload_len: usize, footer_meta: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload_len + footer_meta.len() + 8);
    out.extend_from_slice(PARQUET_MAGIC);
    out.extend_from_slice(&deterministic_blob(0x42, payload_len));
    out.extend_from_slice(footer_meta);
    let meta_len_u32 = u32::try_from(footer_meta.len()).expect("footer len fits u32");
    out.extend_from_slice(&meta_len_u32.to_le_bytes());
    out.extend_from_slice(PARQUET_MAGIC);
    out
}

#[test]
fn byte_range_overflow_bounds_merge_and_serde_guards() {
    // Overflow rejection.
    assert!(matches!(
        ByteRange::new(u64::MAX, 1),
        Err(BaoCoreError::ArithmeticOverflow { .. })
    ));
    assert!(matches!(
        ByteRange::new(u64::MAX - 10, 11),
        Err(BaoCoreError::ArithmeticOverflow { .. })
    ));
    assert_eq!(
        ByteRange::new(u64::MAX, 0).expect("zero len at max").end(),
        u64::MAX
    );

    // Inverted endpoints rejected.
    assert!(matches!(
        ByteRange::from_start_end(100, 99),
        Err(BaoCoreError::RangeOutOfBounds { .. })
    ));

    // Bounded constructor enforces max_bytes and total_bytes.
    assert!(matches!(
        ByteRange::new_bounded(0, 101, 1_000, 100),
        Err(BaoCoreError::LimitExceeded { .. })
    ));
    assert!(matches!(
        ByteRange::new_bounded(950, 51, 1_000, 100),
        Err(BaoCoreError::RangeOutOfBounds { .. })
    ));

    // Serde enforces checked arithmetic and deny_unknown_fields.
    let overflow_json = format!(r#"{{"offset":{},"len":5}}"#, u64::MAX);
    assert!(serde_json::from_str::<ByteRange>(&overflow_json).is_err());
    assert!(serde_json::from_str::<ByteRange>(r#"{"offset":0,"len":10,"extra":1}"#).is_err());
    let valid: ByteRange = serde_json::from_str(r#"{"offset":12,"len":34}"#).expect("valid range");
    assert_eq!(valid.offset(), 12);
    assert_eq!(valid.len(), 34);
    assert_eq!(valid.end(), 46);

    // Merge overlapping, adjacent, unsorted, and empty ranges.
    let ranges = vec![
        ByteRange::new(200, 50).expect("r1"),
        ByteRange::new(50, 0).expect("empty"),
        ByteRange::new(10, 20).expect("r2"),
        ByteRange::new(30, 15).expect("adjacent"),
        ByteRange::new(20, 35).expect("overlap"),
    ];
    let merged = ByteRange::merge_sorted(&ranges, 1_000).expect("merge");
    assert_eq!(
        merged,
        vec![
            ByteRange::new(10, 45).expect("10..55"),
            ByteRange::new(200, 50).expect("200..250"),
        ]
    );

    // Cumulative cap exceeded fails closed.
    assert!(matches!(
        ByteRange::merge_sorted(&ranges, 94),
        Err(BaoCoreError::LimitExceeded { .. })
    ));
}

#[test]
fn plan_chunk_range_boundaries_and_caps() {
    let total = (BAO_CHUNK_BYTES as u64) * 5 + 321;

    // Empty range plans to 0 chunks.
    let empty =
        plan_chunk_range(ByteRange::new(123, 0).expect("empty"), total, 1024).expect("empty span");
    assert!(empty.is_empty());
    assert_eq!(empty.chunk_count(), 0);
    assert_eq!(empty.chunk_indices(), 0..0);

    // Exact single-chunk boundary [16384, 32768) -> chunk 1 only.
    let exact_one = plan_chunk_range(
        ByteRange::new(BAO_CHUNK_BYTES as u64, BAO_CHUNK_BYTES as u64).expect("chunk 1"),
        total,
        DEFAULT_MAX_RANGE_BYTES,
    )
    .expect("exact chunk 1");
    assert_eq!(exact_one.start_chunk(), 1);
    assert_eq!(exact_one.end_chunk_exclusive(), 2);
    assert_eq!(exact_one.chunk_count(), 1);
    assert_eq!(exact_one.first_chunk_offset(), 0);
    assert_eq!(exact_one.last_chunk_end(), BAO_CHUNK_BYTES);

    // Cross-boundary range spanning chunks 1, 2, 3.
    let cross = plan_chunk_range(
        ByteRange::new(
            BAO_CHUNK_BYTES as u64 + 100,
            BAO_CHUNK_BYTES as u64 * 2 + 50,
        )
        .expect("cross"),
        total,
        DEFAULT_MAX_RANGE_BYTES,
    )
    .expect("cross span");
    assert_eq!(cross.start_chunk(), 1);
    assert_eq!(cross.end_chunk_exclusive(), 4);
    assert_eq!(cross.chunk_count(), 3);
    assert_eq!(cross.first_chunk_offset(), 100);
    assert_eq!(cross.last_chunk_end(), 150);
    assert_eq!(
        cross
            .slice_bounds_for_chunk(1, BAO_CHUNK_BYTES)
            .expect("c1"),
        100..BAO_CHUNK_BYTES
    );
    assert_eq!(
        cross
            .slice_bounds_for_chunk(2, BAO_CHUNK_BYTES)
            .expect("c2"),
        0..BAO_CHUNK_BYTES
    );
    assert_eq!(
        cross
            .slice_bounds_for_chunk(3, BAO_CHUNK_BYTES)
            .expect("c3"),
        0..150
    );

    // Multi-range planning merges adjacent ranges into minimal spans.
    let spans = plan_chunk_ranges(
        &[
            ByteRange::new(10, 20).expect("a"),
            ByteRange::new(30, 40).expect("b"),
            ByteRange::new(BAO_CHUNK_BYTES as u64 * 4, 100).expect("c"),
        ],
        total,
        1_024,
    )
    .expect("plan ranges");
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].range(), ByteRange::new(10, 60).expect("merged ab"));
    assert_eq!(spans[1].start_chunk(), 4);

    // Cap and out-of-bounds failures.
    assert!(matches!(
        plan_chunk_range(ByteRange::new(0, 100).expect("r"), total, 99),
        Err(BaoCoreError::LimitExceeded { .. })
    ));
    assert!(matches!(
        plan_chunk_range(ByteRange::new(total, 1).expect("oob"), total, 100),
        Err(BaoCoreError::RangeOutOfBounds { .. })
    ));
}

#[test]
fn parquet_footer_window_and_verified_envelope_assembly() {
    let footer_meta = deterministic_blob(0x99, 20_000); // > 16 KiB so footer spans 2+ chunks
    let blob = synthetic_parquet_blob(BAO_CHUNK_BYTES * 6 + 500, &footer_meta);
    let total_bytes = blob.len() as u64;
    let leaf_hexes = compute_bao_leaf_hexes(&blob);
    let root_hex = compute_bao_root_hex(&blob);

    // Plan header + trailer spans.
    let header_span = ParquetFooterWindow::plan_header_span(total_bytes).expect("header span");
    assert_eq!(header_span.start_chunk(), 0);
    assert_eq!(header_span.end_chunk_exclusive(), 1);

    let trailer_span = ParquetFooterWindow::plan_trailer_span(total_bytes).expect("trailer span");
    let trailer_chunks: Vec<(u64, &[u8])> = trailer_span
        .chunk_indices()
        .map(|idx| {
            let start = (idx as usize) * BAO_CHUNK_BYTES;
            let end = (start + BAO_CHUNK_BYTES).min(blob.len());
            (idx, &blob[start..end])
        })
        .collect();
    let trailer_vec =
        assemble_verified_range_from_leaf_hexes(&trailer_span, &leaf_hexes, &trailer_chunks)
            .expect("verified trailer");
    let trailer: [u8; 8] = trailer_vec.try_into().expect("8-byte trailer");

    let window =
        ParquetFooterWindow::from_trailer(total_bytes, &trailer, DEFAULT_MAX_PARQUET_FOOTER_BYTES)
            .expect("footer window");
    assert_eq!(window.metadata_len(), footer_meta.len() as u64);
    assert_eq!(window.footer_len(), footer_meta.len() as u64 + 8);
    assert_eq!(window.footer_start(), total_bytes - window.footer_len());
    assert!(window.footer_span().chunk_count() >= 2);
    assert_eq!(window.required_chunk_indices()[0], 0);

    // Assemble compact footer envelope using ONLY chunk 0 + footer chunks (zero middle chunks!).
    let footer_chunks: Vec<(u64, &[u8])> = window
        .footer_span()
        .chunk_indices()
        .map(|idx| {
            let start = (idx as usize) * BAO_CHUNK_BYTES;
            let end = (start + BAO_CHUNK_BYTES).min(blob.len());
            (idx, &blob[start..end])
        })
        .collect();
    let chunk_zero = &blob[..BAO_CHUNK_BYTES];
    let envelope = verify_and_extract_parquet_footer_envelope(
        &window,
        &leaf_hexes,
        chunk_zero,
        &footer_chunks,
    )
    .expect("footer envelope");
    assert_eq!(&envelope[..4], PARQUET_MAGIC);
    assert_eq!(&envelope[4..4 + footer_meta.len()], footer_meta.as_slice());
    assert_eq!(&envelope[envelope.len() - 4..], PARQUET_MAGIC);

    // Also verify O(log N) proof-based range assembly for an arbitrary interior column span.
    let col_span = window
        .plan_column_chunk_span(BAO_CHUNK_BYTES as u64 + 17, 19_000, DEFAULT_MAX_RANGE_BYTES)
        .expect("column span");
    let proofs: Vec<_> = col_span
        .chunk_indices()
        .map(|idx| {
            build_inclusion_proof_from_leaf_hexes(&leaf_hexes, total_bytes, idx).expect("proof")
        })
        .collect();
    let proven_pairs: Vec<_> = col_span
        .chunk_indices()
        .zip(proofs.iter())
        .map(|(idx, proof)| {
            let start = (idx as usize) * BAO_CHUNK_BYTES;
            let end = (start + BAO_CHUNK_BYTES).min(blob.len());
            (proof, &blob[start..end])
        })
        .collect();
    let assembled = assemble_verified_range_with_proofs(&col_span, &root_hex, &proven_pairs)
        .expect("proof-verified column slice");
    let expected_start = BAO_CHUNK_BYTES + 17;
    assert_eq!(assembled, &blob[expected_start..expected_start + 19_000]);

    // 1-bit tamper in a chunk fails closed before returning any bytes.
    let mut tampered_chunk = blob[BAO_CHUNK_BYTES..BAO_CHUNK_BYTES * 2].to_vec();
    tampered_chunk[5] ^= 0x01;
    let mut tampered_pairs = proven_pairs.clone();
    tampered_pairs[0].1 = &tampered_chunk;
    assert!(matches!(
        assemble_verified_range_with_proofs(&col_span, &root_hex, &tampered_pairs),
        Err(BaoCoreError::ProofRootMismatch { .. })
    ));

    // Reject hostile column ranges overlapping header or footer.
    assert!(matches!(
        window.plan_column_chunk_span(0, 10, 1_024),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));
    assert!(matches!(
        window.plan_column_chunk_span(window.footer_start() - 5, 10, 1_024),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));
}

#[test]
fn parquet_footer_window_rejects_hostile_trailers_and_metrics_wire_strictness() {
    // Too small container (< 12 bytes).
    assert!(matches!(
        ParquetFooterWindow::plan_header_span(11),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));
    assert!(matches!(
        ParquetFooterWindow::plan_trailer_span(11),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));

    // Bad magic.
    assert!(matches!(
        ParquetFooterWindow::from_trailer(1_024, b"\x10\x00\x00\x00BAD!", 4096),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));

    // Zero metadata length.
    assert!(matches!(
        ParquetFooterWindow::from_trailer(1_024, b"\x00\x00\x00\x00PAR1", 4096),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));

    // Exceeds max_footer_bytes cap.
    let mut big_trailer = [0u8; 8];
    big_trailer[..4].copy_from_slice(&5_000u32.to_le_bytes());
    big_trailer[4..8].copy_from_slice(PARQUET_MAGIC);
    assert!(matches!(
        ParquetFooterWindow::from_trailer(100_000, &big_trailer, 4_096),
        Err(BaoCoreError::LimitExceeded { .. })
    ));

    // Footer overlaps leading PAR1 header (metadata_len + 8 + 4 > total_bytes).
    let mut overlap_trailer = [0u8; 8];
    overlap_trailer[..4].copy_from_slice(&100u32.to_le_bytes());
    overlap_trailer[4..8].copy_from_slice(PARQUET_MAGIC);
    assert!(matches!(
        ParquetFooterWindow::from_trailer(111, &overlap_trailer, 4_096),
        Err(BaoCoreError::InvalidParquetFooter { .. })
    ));

    // BaoRangeMetrics denies unknown wire fields and computes savings cleanly.
    assert!(serde_json::from_str::<BaoRangeMetrics>(
        r#"{"chunks_fetched":1,"bytes_fetched":16384,"cache_hits":0,"total_blob_bytes":65536,"rogue":true}"#
    )
    .is_err());
    let metrics = BaoRangeMetrics {
        chunks_fetched: 1,
        bytes_fetched: 16_384,
        cache_hits: 2,
        total_blob_bytes: 65_536,
    };
    assert!((metrics.fetched_fraction() - 0.25).abs() < 1e-9);
    assert!((metrics.bandwidth_saved_fraction() - 0.75).abs() < 1e-9);
}
