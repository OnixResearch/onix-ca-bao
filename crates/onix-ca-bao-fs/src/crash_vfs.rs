//! Deterministic syscall-level crash-point model checker (`CrashFs`, `FaultInjectingFs`,
//! `verify_crash_points`) and `CrashCheckedCaPool` reference model.
//!
//! Models every mutating filesystem syscall (`stage_temp`, `commit_rename`, `commit_link`,
//! `remove_temp`, `unlink`, `sync_dir`) sequentially (`Op 1..=N`) and exhaustively injects
//! power-loss crashes at **every** syscall boundary `k = 1..=N`, leaving committed entries
//! durable and uncommitted staged temp files as `.tmp.*` debris.

use std::collections::{BTreeMap, BTreeSet};

use onix_ca_bao_core::{
    compute_bao_leaf_hexes, compute_bao_root_hex, encode_blake3_hex, fold_bao_root_from_leaf_hexes,
    hash_bao_leaf, is_canonical_blake3_hex, RetentionPolicy, BAO_CHUNK_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::error::BaoFsError;

/// Abstract filesystem interface exercised by crash-checked storage operations.
pub trait CrashFs {
    /// Atomically create or replace `rel_path` with `bytes` via staged temp file + rename.
    fn write_file_atomic(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError>;

    /// Atomically create `rel_path` ONLY if it does not already exist (`AlreadyExists` otherwise).
    fn write_file_create_new(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError>;

    /// Unlink `rel_path`, returning `NotFound` if absent.
    fn remove_file(&mut self, rel_path: &str) -> Result<(), BaoFsError>;

    /// `fsync` the directory `rel_dir` so preceding directory mutations are durable.
    fn sync_dir(&mut self, rel_dir: &str) -> Result<(), BaoFsError>;

    /// Read committed file `rel_path`, returning `NotFound` if absent.
    fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, BaoFsError>;

    /// Read exact byte slice `[offset, offset + len)` from committed file `rel_path`.
    ///
    /// Defaults to reading the full file and slicing; disk-backed implementations override this
    /// with `O(1)` seek + bounded read.
    fn read_file_range(
        &self,
        rel_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BaoFsError> {
        let raw = self.read_file(rel_path)?;
        let start = usize::try_from(offset).map_err(|_| BaoFsError::SizeExceeded {
            actual: offset,
            max: raw.len() as u64,
        })?;
        let end = start.checked_add(len).ok_or(BaoFsError::SizeExceeded {
            actual: u64::MAX,
            max: raw.len() as u64,
        })?;
        let slice = raw.get(start..end).ok_or(BaoFsError::SizeExceeded {
            actual: end as u64,
            max: raw.len() as u64,
        })?;
        Ok(slice.to_vec())
    }

    /// Return `true` iff `rel_path` currently exists as a committed file.
    fn exists(&self, rel_path: &str) -> bool;

    /// List all entries directly under `rel_dir` (including any post-crash `.tmp.*` debris),
    /// returned as sorted relative paths.
    fn list_files(&self, rel_dir: &str) -> Vec<String>;
}

/// Deterministic in-memory filesystem with exact syscall-level power-loss fault injection.
///
/// Each mutating operation is decomposed into its underlying POSIX syscalls:
/// - `write_file_atomic`: (1) `stage_temp`, (2) `commit_rename`.
/// - `write_file_create_new`: (1) `stage_temp`, (2) `commit_link`, (3) `remove_temp`.
/// - `remove_file`: (1) `unlink`.
/// - `sync_dir`: (1) `sync_dir`.
///
/// When `crash_after_op == Some(k)`, the `k`-th mutating syscall returns
/// [`BaoFsError::CrashInjected`]: mutations from syscalls `1..k` remain durable, while any
/// uncommitted staged `.tmp.*` files remain on disk as crash debris.
#[derive(Debug, Clone, Default)]
pub struct FaultInjectingFs {
    durable: BTreeMap<String, Vec<u8>>,
    temp_files: BTreeMap<String, Vec<u8>>,
    unsynced_dirs: BTreeSet<String>,
    op_count: usize,
    crash_after_op: Option<usize>,
    crashed: bool,
    op_log: Vec<String>,
}

impl FaultInjectingFs {
    /// Create an empty `FaultInjectingFs` with no crash point armed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm deterministic crash injection on the 1-based `op_index`-th mutating syscall.
    pub fn arm_crash_at_op(&mut self, op_index: usize) {
        self.crash_after_op = Some(op_index);
        self.crashed = false;
    }

    /// Disarm crash injection and reset the syscall counter/log while preserving disk state.
    pub fn disarm_and_reset_op_counter(&mut self) {
        self.crash_after_op = None;
        self.crashed = false;
        self.op_count = 0;
        self.op_log.clear();
    }

    /// Number of mutating syscalls attempted since creation or last counter reset.
    #[must_use]
    pub fn op_count(&self) -> usize {
        self.op_count
    }

    /// Ordered audit log of every mutating syscall executed.
    #[must_use]
    pub fn op_log(&self) -> &[String] {
        &self.op_log
    }

    /// Return `true` iff a deterministic crash has already fired.
    #[must_use]
    pub fn is_crashed(&self) -> bool {
        self.crashed
    }

    /// Inspect uncommitted `.tmp.*` debris left behind by crashes during staging.
    #[must_use]
    pub fn temp_files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.temp_files
    }

    /// Inspect committed durable files.
    #[must_use]
    pub fn durable_files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.durable
    }

    /// Inspect directories that have had mutations without a subsequent `sync_dir`.
    #[must_use]
    pub fn unsynced_dirs(&self) -> &BTreeSet<String> {
        &self.unsynced_dirs
    }

    /// Inject a raw committed file directly into initial fixture state (bypasses syscall log).
    pub fn seed_file(&mut self, rel_path: impl Into<String>, bytes: Vec<u8>) {
        self.durable
            .insert(normalize_rel_path(&rel_path.into()), bytes);
    }

    fn record_mutating_op(&mut self, op_name: String) -> Result<usize, BaoFsError> {
        if self.crashed {
            return Err(BaoFsError::CrashInjected {
                op_index: self.op_count,
                op_name,
            });
        }
        self.op_count += 1;
        let current = self.op_count;
        self.op_log.push(format!("#{current}: {op_name}"));
        if self.crash_after_op == Some(current) {
            self.crashed = true;
            return Err(BaoFsError::CrashInjected {
                op_index: current,
                op_name,
            });
        }
        Ok(current)
    }
}

impl CrashFs for FaultInjectingFs {
    fn write_file_atomic(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        let path = normalize_rel_path(rel_path);
        let dir = parent_dir(&path);
        let tmp_path = temp_sibling_path(&path, self.op_count + 1);

        // Syscall 1: stage partial/full bytes into `.tmp.*` sibling file.
        // If crash fires on syscall 1, partial temp debris is left on disk while `path` is untouched.
        let partial_len = bytes.len() / 2;
        self.temp_files
            .insert(tmp_path.clone(), bytes[..partial_len].to_vec());
        self.unsynced_dirs.insert(dir.clone());
        self.record_mutating_op(format!("stage_temp({tmp_path})"))?;
        self.temp_files.insert(tmp_path.clone(), bytes.to_vec());

        // Syscall 2: atomic rename temp -> target.
        // If crash fires on syscall 2, temp file stays on disk and `path` still holds its old contents.
        self.record_mutating_op(format!("commit_rename({tmp_path} -> {path})"))?;
        let staged = self
            .temp_files
            .remove(&tmp_path)
            .unwrap_or_else(|| bytes.to_vec());
        self.durable.insert(path, staged);
        self.unsynced_dirs.insert(dir);
        Ok(())
    }

    fn write_file_create_new(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        let path = normalize_rel_path(rel_path);
        let dir = parent_dir(&path);
        let tmp_path = temp_sibling_path(&path, self.op_count + 1);

        // Syscall 1: stage temp file.
        let partial_len = bytes.len() / 2;
        self.temp_files
            .insert(tmp_path.clone(), bytes[..partial_len].to_vec());
        self.unsynced_dirs.insert(dir.clone());
        self.record_mutating_op(format!("stage_temp({tmp_path})"))?;
        self.temp_files.insert(tmp_path.clone(), bytes.to_vec());

        // Syscall 2: atomic link temp -> target (`EEXIST` if already present).
        self.record_mutating_op(format!("commit_link({tmp_path} -> {path})"))?;
        if self.durable.contains_key(&path) {
            self.temp_files.remove(&tmp_path);
            return Err(BaoFsError::AlreadyExists(format!(
                "file {path:?} already exists"
            )));
        }
        let staged = self
            .temp_files
            .get(&tmp_path)
            .cloned()
            .unwrap_or_else(|| bytes.to_vec());
        self.durable.insert(path, staged);
        self.unsynced_dirs.insert(dir.clone());

        // Syscall 3: unlink staging temp name.
        // If crash fires here, `path` is already durably linked and `.tmp.*` is harmless debris.
        self.record_mutating_op(format!("remove_temp({tmp_path})"))?;
        self.temp_files.remove(&tmp_path);
        self.unsynced_dirs.insert(dir);
        Ok(())
    }

    fn remove_file(&mut self, rel_path: &str) -> Result<(), BaoFsError> {
        let path = normalize_rel_path(rel_path);
        let dir = parent_dir(&path);
        self.record_mutating_op(format!("unlink({path})"))?;
        if self.durable.remove(&path).is_none() {
            return Err(BaoFsError::NotFound(format!("file {path:?} not found")));
        }
        self.unsynced_dirs.insert(dir);
        Ok(())
    }

    fn sync_dir(&mut self, rel_dir: &str) -> Result<(), BaoFsError> {
        let dir = normalize_rel_path(rel_dir);
        self.record_mutating_op(format!("sync_dir({dir})"))?;
        self.unsynced_dirs.remove(&dir);
        Ok(())
    }

    fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, BaoFsError> {
        let path = normalize_rel_path(rel_path);
        self.durable
            .get(&path)
            .cloned()
            .ok_or_else(|| BaoFsError::NotFound(format!("file {path:?} not found")))
    }

    fn exists(&self, rel_path: &str) -> bool {
        let path = normalize_rel_path(rel_path);
        self.durable.contains_key(&path)
    }

    fn list_files(&self, rel_dir: &str) -> Vec<String> {
        let dir = normalize_rel_path(rel_dir);
        let mut results = BTreeSet::new();
        for key in self.durable.keys().chain(self.temp_files.keys()) {
            if parent_dir(key) == dir {
                results.insert(key.clone());
            }
        }
        results.into_iter().collect()
    }
}

/// Summary returned by [`verify_crash_points`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashVerificationReport {
    /// Total mutating syscalls performed by the baseline run.
    pub total_mutating_syscalls: usize,
    /// Number of distinct crash points (`1..=total_mutating_syscalls`) exhaustively checked.
    pub crash_points_verified: usize,
    /// Ordered syscall trace from the baseline run.
    pub syscalls: Vec<String>,
}

/// Exhaustively verify an operation across **every** mutating syscall crash point `k = 1..=N`.
///
/// 1. Executes `operation` once without fault injection to discover `N` and asserts invariants on
///    the clean completion state.
/// 2. For every `k in 1..=N`, reconstructs a fresh `FaultInjectingFs` from `setup()`, arms crash
///    injection at syscall `k`, verifies `operation` returns `Err(BaoFsError::CrashInjected { op_index: k, .. })`,
///    and invokes `assert_invariants(&fs, k)` on the resulting crashed state.
pub fn verify_crash_points<S, O, I>(
    setup: S,
    operation: O,
    assert_invariants: I,
) -> CrashVerificationReport
where
    S: Fn() -> FaultInjectingFs,
    O: Fn(&mut FaultInjectingFs) -> Result<(), BaoFsError>,
    I: Fn(&FaultInjectingFs, usize),
{
    let mut baseline = setup();
    baseline.disarm_and_reset_op_counter();
    operation(&mut baseline).expect("baseline crash-model operation must succeed");
    let total_ops = baseline.op_count();
    let syscalls = baseline.op_log().to_vec();
    assert_invariants(&baseline, total_ops);

    for k in 1..=total_ops {
        let mut crashed_fs = setup();
        crashed_fs.disarm_and_reset_op_counter();
        crashed_fs.arm_crash_at_op(k);
        let outcome = operation(&mut crashed_fs);
        match outcome {
            Err(BaoFsError::CrashInjected { op_index, .. }) => {
                assert_eq!(
                    op_index, k,
                    "expected deterministic crash at op #{k}, observed op #{op_index}"
                );
            }
            other => {
                panic!("expected CrashInjected at op #{k}/{total_ops}, got {other:?}");
            }
        }
        assert_invariants(&crashed_fs, k);
    }

    CrashVerificationReport {
        total_mutating_syscalls: total_ops,
        crash_points_verified: total_ops,
        syscalls,
    }
}

/// On-disk manifest stored at `manifests/<root_hex>.json` in [`CrashCheckedCaPool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolManifest {
    /// Canonical 64-character lowercase `ca-bao.16k.v1` root digest.
    pub root_hex: String,
    /// Total unchunked blob byte length.
    pub total_bytes: u64,
    /// Ordered 16 KiB `ca-bao.16k.v1` leaf digests.
    pub leaf_hexes: Vec<String>,
}

/// Single chunk offset/length entry inside a `.idx.json` pack index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackIndexEntry {
    /// Byte offset inside `<pack_id>.baopack`.
    pub offset: u64,
    /// Byte length of the chunk.
    pub len: u64,
}

/// On-disk pack index stored at `packs/<pack_id>.idx.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackIndex {
    /// Pack identifier matching `packs/<pack_id>.baopack`.
    pub pack_id: String,
    /// Map of `leaf_hex -> PackIndexEntry`.
    pub entries: BTreeMap<String, PackIndexEntry>,
}

/// On-disk retention pin table stored at `meta/pins.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinTable {
    /// Map of `root_hex -> RetentionPolicy`.
    pub pins: BTreeMap<String, RetentionPolicy>,
}

/// Summary of entries removed during [`CrashCheckedCaPool::gc_unpinned`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcSummary {
    /// Unpinned manifests removed.
    pub removed_manifests: usize,
    /// Dead packs removed (both `.idx.json` and `.baopack`).
    pub removed_packs: usize,
    /// Unreferenced loose chunks removed.
    pub removed_loose_chunks: usize,
}

/// Crash-safe reference implementation of a `ca-bao.16k.v1` content-addressed pool operating over
/// any [`CrashFs`].
///
/// Enforces strict write/unlink ordering invariants:
/// - `put_blob` / `import_bundle`: chunks written + synced BEFORE manifest; existing manifests are
///   verified against `root_hex` + `leaf_hexes` and never overwritten with a conflicting root.
/// - `pack_chunks`: `.baopack` written + synced -> `.idx.json` written + synced -> loose chunks
///   unlinked + synced (zero chunk loss at any crash point).
/// - `gc_unpinned`: unpinned manifests unlinked -> dead `.idx.json` unlinked + synced -> dead
///   `.baopack` unlinked + synced -> unreferenced loose chunks unlinked + synced -> `pins.json`
///   atomically updated (zero orphaned `.idx.json` and zero lost compliance holds at any crash point).
pub struct CrashCheckedCaPool;

impl CrashCheckedCaPool {
    /// Store `data` into the pool, returning its canonical `ca-bao.16k.v1` `root_hex`.
    pub fn put_blob<F: CrashFs>(fs: &mut F, data: &[u8]) -> Result<String, BaoFsError> {
        let root_hex = compute_bao_root_hex(data);
        let leaf_hexes = compute_bao_leaf_hexes(data);
        let manifest_path = manifest_path(&root_hex);

        if fs.exists(&manifest_path) {
            Self::verify_existing_manifest_matches(
                fs,
                &manifest_path,
                &root_hex,
                data.len() as u64,
                &leaf_hexes,
            )?;
            return Ok(root_hex);
        }

        let mut wrote_any_chunk = false;
        for (idx, (chunk_bytes, leaf_hex)) in
            data.chunks(BAO_CHUNK_BYTES).zip(&leaf_hexes).enumerate()
        {
            let chunk_path = chunk_path(leaf_hex);
            match fs.write_file_create_new(&chunk_path, chunk_bytes) {
                Ok(()) => wrote_any_chunk = true,
                Err(BaoFsError::AlreadyExists(_)) => {
                    let existing = fs.read_file(&chunk_path)?;
                    let actual_leaf = encode_blake3_hex(&hash_bao_leaf(idx as u64, &existing));
                    if actual_leaf != *leaf_hex {
                        return Err(BaoFsError::Io(format!(
                            "conflicting chunk content already present at {chunk_path}"
                        )));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        if wrote_any_chunk {
            fs.sync_dir("chunks")?;
        }

        let manifest = PoolManifest {
            root_hex: root_hex.clone(),
            total_bytes: data.len() as u64,
            leaf_hexes: leaf_hexes.clone(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| BaoFsError::Io(format!("failed to encode manifest: {err}")))?;
        match fs.write_file_create_new(&manifest_path, &manifest_bytes) {
            Ok(()) => {}
            Err(BaoFsError::AlreadyExists(_)) => {
                Self::verify_existing_manifest_matches(
                    fs,
                    &manifest_path,
                    &root_hex,
                    data.len() as u64,
                    &leaf_hexes,
                )?;
            }
            Err(err) => return Err(err),
        }
        fs.sync_dir("manifests")?;
        Ok(root_hex)
    }

    /// Pin an existing blob with a validated [`RetentionPolicy`], joining monotonically with any
    /// existing policy for `root_hex`.
    pub fn pin_with_hold<F: CrashFs>(
        fs: &mut F,
        root_hex: &str,
        policy: RetentionPolicy,
    ) -> Result<(), BaoFsError> {
        policy.validate()?;
        if !is_canonical_blake3_hex(root_hex) {
            return Err(BaoFsError::UnsafePath(String::from(
                "root_hex must be canonical 64-character lowercase hex",
            )));
        }
        if !fs.exists(&manifest_path(root_hex)) {
            return Err(BaoFsError::NotFound(format!(
                "manifest for {root_hex} does not exist"
            )));
        }
        let mut table = Self::load_pins(fs)?;
        let merged = match table.pins.get(root_hex).copied() {
            Some(existing) => existing.merge_monotonic(policy),
            None => policy,
        };
        table.pins.insert(root_hex.to_owned(), merged);
        Self::save_pins(fs, &table)
    }

    /// Monotonically extend a compliance hold on `root_hex` to at least `new_until_epoch_secs`.
    pub fn extend_hold<F: CrashFs>(
        fs: &mut F,
        root_hex: &str,
        new_until_epoch_secs: u64,
    ) -> Result<(), BaoFsError> {
        let hold = RetentionPolicy::timed_hold(new_until_epoch_secs)?;
        Self::pin_with_hold(fs, root_hex, hold)
    }

    /// Pack all loose chunks into `packs/<pack_id>.baopack` + `packs/<pack_id>.idx.json`, then
    /// unlink packed loose chunks in strict crash-safe order. Returns packed chunk count.
    pub fn pack_chunks<F: CrashFs>(fs: &mut F, pack_id: &str) -> Result<usize, BaoFsError> {
        let mut loose_chunks: Vec<(String, String)> = Vec::new();
        for rel in fs.list_files("chunks") {
            let Some(file_name) = rel.strip_prefix("chunks/") else {
                continue;
            };
            if file_name.starts_with('.') {
                continue;
            }
            let Some(leaf_hex) = file_name.strip_suffix(".bin") else {
                continue;
            };
            if is_canonical_blake3_hex(leaf_hex) && fs.exists(&rel) {
                loose_chunks.push((leaf_hex.to_owned(), rel));
            }
        }
        if loose_chunks.is_empty() {
            return Ok(0);
        }

        let mut pack_bytes = Vec::new();
        let mut entries = BTreeMap::new();
        for (leaf_hex, rel) in &loose_chunks {
            let chunk = fs.read_file(rel)?;
            let offset = pack_bytes.len() as u64;
            let len = chunk.len() as u64;
            pack_bytes.extend_from_slice(&chunk);
            entries.insert(leaf_hex.clone(), PackIndexEntry { offset, len });
        }

        // Step 1: write `.baopack` payload first and sync `packs/`.
        let data_path = format!("packs/{pack_id}.baopack");
        fs.write_file_create_new(&data_path, &pack_bytes)?;
        fs.sync_dir("packs")?;

        // Step 2: write `.idx.json` ONLY AFTER `.baopack` is durable, then sync `packs/`.
        let idx = PackIndex {
            pack_id: pack_id.to_owned(),
            entries,
        };
        let idx_bytes = serde_json::to_vec(&idx)
            .map_err(|err| BaoFsError::Io(format!("failed to encode pack index: {err}")))?;
        let idx_path = format!("packs/{pack_id}.idx.json");
        fs.write_file_create_new(&idx_path, &idx_bytes)?;
        fs.sync_dir("packs")?;

        // Step 3: unlink loose chunks ONLY AFTER `.idx.json` is durable, then sync `chunks/`.
        for (_, rel) in &loose_chunks {
            fs.remove_file(rel)?;
        }
        fs.sync_dir("chunks")?;
        Ok(loose_chunks.len())
    }

    /// Garbage-collect unpinned blobs and unreferenced packs/chunks at `now_epoch_secs` in strict
    /// crash-safe order:
    /// 1. Unlink unpinned manifests + `sync_dir("manifests")`.
    /// 2. For dead packs (no referenced leaves): unlink `.idx.json` + `sync_dir("packs")`, then
    ///    unlink `.baopack` + `sync_dir("packs")`.
    /// 3. Unlink unreferenced loose chunks + `sync_dir("chunks")`.
    /// 4. Atomically persist pruned `meta/pins.json` + `sync_dir("meta")`.
    pub fn gc_unpinned<F: CrashFs>(
        fs: &mut F,
        now_epoch_secs: u64,
    ) -> Result<GcSummary, BaoFsError> {
        let mut summary = GcSummary::default();
        let existing_pins = Self::load_pins(fs)?;
        let mut next_pins = PinTable::default();
        let mut live_roots = BTreeSet::new();
        for (root, policy) in &existing_pins.pins {
            if let Some(retained) = policy.expire_hold_at(now_epoch_secs) {
                live_roots.insert(root.clone());
                next_pins.pins.insert(root.clone(), retained);
            }
        }

        // Collect all manifests and separate live vs unpinned.
        let mut live_leaves = BTreeSet::new();
        let mut dead_manifests = Vec::new();
        for rel in fs.list_files("manifests") {
            let Some(file_name) = rel.strip_prefix("manifests/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(root_hex) = file_name.strip_suffix(".json") else {
                continue;
            };
            if live_roots.contains(root_hex) {
                let raw = fs.read_file(&rel)?;
                let manifest: PoolManifest = serde_json::from_slice(&raw)
                    .map_err(|err| BaoFsError::Io(format!("corrupt manifest {rel}: {err}")))?;
                for leaf in manifest.leaf_hexes {
                    live_leaves.insert(leaf);
                }
            } else {
                dead_manifests.push(rel);
            }
        }

        // Step 1: unlink unpinned manifests first.
        for rel in dead_manifests {
            fs.remove_file(&rel)?;
            summary.removed_manifests += 1;
        }
        if summary.removed_manifests > 0 {
            fs.sync_dir("manifests")?;
        }

        // Step 2: identify packs whose leaves are all unreferenced, then unlink `.idx.json` BEFORE `.baopack`.
        let mut dead_packs = Vec::new();
        for rel in fs.list_files("packs") {
            let Some(file_name) = rel.strip_prefix("packs/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(pack_id) = file_name.strip_suffix(".idx.json") else {
                continue;
            };
            let raw = fs.read_file(&rel)?;
            let idx: PackIndex = serde_json::from_slice(&raw)
                .map_err(|err| BaoFsError::Io(format!("corrupt pack index {rel}: {err}")))?;
            let any_live = idx.entries.keys().any(|leaf| live_leaves.contains(leaf));
            if !any_live {
                dead_packs.push(pack_id.to_owned());
            }
        }

        for pack_id in dead_packs {
            let idx_path = format!("packs/{pack_id}.idx.json");
            let data_path = format!("packs/{pack_id}.baopack");
            // CRITICAL ORDER: unlink `.idx.json` FIRST and sync before removing `.baopack`.
            fs.remove_file(&idx_path)?;
            fs.sync_dir("packs")?;
            if fs.exists(&data_path) {
                fs.remove_file(&data_path)?;
                fs.sync_dir("packs")?;
            }
            summary.removed_packs += 1;
        }

        // Step 3: unlink unreferenced loose chunks.
        let mut dead_chunks = Vec::new();
        for rel in fs.list_files("chunks") {
            let Some(file_name) = rel.strip_prefix("chunks/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(leaf_hex) = file_name.strip_suffix(".bin") else {
                continue;
            };
            if !live_leaves.contains(leaf_hex) {
                dead_chunks.push(rel);
            }
        }
        for rel in dead_chunks {
            fs.remove_file(&rel)?;
            summary.removed_loose_chunks += 1;
        }
        if summary.removed_loose_chunks > 0 {
            fs.sync_dir("chunks")?;
        }

        // Step 4: persist pruned `pins.json` last.
        if next_pins != existing_pins {
            Self::save_pins(fs, &next_pins)?;
        }
        Ok(summary)
    }

    /// Import a bundle of `(payload, optional_policy)` entries, guaranteeing no conflicting
    /// overwrite of any existing manifest and no exposed manifest with missing chunks.
    pub fn import_bundle<F: CrashFs>(
        fs: &mut F,
        bundle: &[(Vec<u8>, Option<RetentionPolicy>)],
    ) -> Result<Vec<String>, BaoFsError> {
        let mut imported_roots = Vec::with_capacity(bundle.len());
        for (payload, opt_policy) in bundle {
            if let Some(policy) = opt_policy {
                policy.validate()?;
            }
            let root_hex = Self::put_blob(fs, payload)?;
            if let Some(policy) = *opt_policy {
                Self::pin_with_hold(fs, &root_hex, policy)?;
            }
            imported_roots.push(root_hex);
        }
        Ok(imported_roots)
    }

    /// Reconstruct and Merkle-verify a blob by `root_hex` from loose chunks or committed packs.
    pub fn read_blob<F: CrashFs>(fs: &F, root_hex: &str) -> Result<Vec<u8>, BaoFsError> {
        let raw_manifest = fs.read_file(&manifest_path(root_hex))?;
        let manifest: PoolManifest = serde_json::from_slice(&raw_manifest)
            .map_err(|err| BaoFsError::Io(format!("corrupt manifest: {err}")))?;
        if manifest.root_hex != root_hex {
            return Err(BaoFsError::Io(format!(
                "manifest root mismatch: expected {root_hex}, found {}",
                manifest.root_hex
            )));
        }

        let pack_lookup = Self::load_pack_lookup(fs)?;
        let mut out = Vec::with_capacity(usize::try_from(manifest.total_bytes).unwrap_or(0));
        for (idx, leaf_hex) in manifest.leaf_hexes.iter().enumerate() {
            let chunk = Self::read_chunk(fs, &pack_lookup, leaf_hex)?;
            let actual_leaf = encode_blake3_hex(&hash_bao_leaf(idx as u64, &chunk));
            if actual_leaf != *leaf_hex {
                return Err(BaoFsError::Io(format!(
                    "chunk {idx} leaf digest mismatch: expected {leaf_hex}, got {actual_leaf}"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        if out.len() as u64 != manifest.total_bytes {
            return Err(BaoFsError::Io(format!(
                "reconstructed byte length {} != manifest total_bytes {}",
                out.len(),
                manifest.total_bytes
            )));
        }
        let folded = fold_bao_root_from_leaf_hexes(&manifest.leaf_hexes, manifest.total_bytes)?;
        if folded != root_hex {
            return Err(BaoFsError::Io(format!(
                "folded Merkle root {folded} != expected {root_hex}"
            )));
        }
        Ok(out)
    }

    /// Load `meta/pins.json` (returning an empty table if absent).
    pub fn load_pins<F: CrashFs>(fs: &F) -> Result<PinTable, BaoFsError> {
        if !fs.exists("meta/pins.json") {
            return Ok(PinTable::default());
        }
        let raw = fs.read_file("meta/pins.json")?;
        let table: PinTable = serde_json::from_slice(&raw)
            .map_err(|err| BaoFsError::Io(format!("corrupt pins.json: {err}")))?;
        for policy in table.pins.values() {
            policy.validate()?;
        }
        Ok(table)
    }

    /// Assert ALL storage invariants on `fs` after a crash at `crash_op`:
    /// 1. Zero orphaned `.idx.json` files referencing a missing or truncated `.baopack`.
    /// 2. Every committed manifest resolves all its chunks and Merkle-verifies bit-for-bit.
    /// 3. Every `(root_hex, expected_bytes)` in `must_survive_blobs` is intact and readable.
    /// 4. `meta/pins.json` (if present) parses cleanly and preserves every required compliance hold.
    pub fn assert_pool_invariants<F: CrashFs>(
        fs: &F,
        must_survive_blobs: &[(String, Vec<u8>)],
        must_retain_holds_at: Option<(u64, &[String])>,
        crash_op: usize,
    ) {
        // Invariant 1: Every committed `.idx.json` MUST have a backing `.baopack` covering every entry.
        for rel in fs.list_files("packs") {
            let Some(file_name) = rel.strip_prefix("packs/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(pack_id) = file_name.strip_suffix(".idx.json") else {
                continue;
            };
            let data_path = format!("packs/{pack_id}.baopack");
            assert!(
                fs.exists(&data_path),
                "crash op #{crash_op}: orphaned pack index {rel} references missing {data_path}"
            );
            let idx_raw = fs.read_file(&rel).expect("read pack index");
            let idx: PackIndex = serde_json::from_slice(&idx_raw)
                .unwrap_or_else(|e| panic!("crash op #{crash_op}: corrupt pack index {rel}: {e}"));
            let data_raw = fs.read_file(&data_path).expect("read pack data");
            for (leaf, entry) in &idx.entries {
                let end = entry
                    .offset
                    .checked_add(entry.len)
                    .expect("pack offset overflow");
                assert!(
                    end <= data_raw.len() as u64,
                    "crash op #{crash_op}: pack index {rel} entry {leaf} exceeds {data_path} length"
                );
            }
        }

        // Invariant 2: Every committed manifest resolves all chunks and Merkle-verifies.
        for rel in fs.list_files("manifests") {
            let Some(file_name) = rel.strip_prefix("manifests/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(root_hex) = file_name.strip_suffix(".json") else {
                continue;
            };
            Self::read_blob(fs, root_hex).unwrap_or_else(|err| {
                panic!("crash op #{crash_op}: committed manifest {rel} failed verification: {err}")
            });
        }

        // Invariant 3: Every required blob survives with bit-exact contents.
        for (root_hex, expected_bytes) in must_survive_blobs {
            let actual = Self::read_blob(fs, root_hex).unwrap_or_else(|err| {
                panic!("crash op #{crash_op}: required blob {root_hex} lost or unreadable: {err}")
            });
            assert_eq!(
                actual, *expected_bytes,
                "crash op #{crash_op}: required blob {root_hex} payload corrupted"
            );
        }

        // Invariant 4: Pin table is always valid and preserves all active holds.
        let pins = Self::load_pins(fs)
            .unwrap_or_else(|err| panic!("crash op #{crash_op}: pins.json invalid: {err}"));
        if let Some((now_epoch_secs, held_roots)) = must_retain_holds_at {
            for root_hex in held_roots {
                let policy = pins.pins.get(root_hex).unwrap_or_else(|| {
                    panic!("crash op #{crash_op}: compliance-held root {root_hex} missing from pins.json")
                });
                assert!(
                    policy.survives_gc_at(now_epoch_secs),
                    "crash op #{crash_op}: compliance-held root {root_hex} no longer survives GC at {now_epoch_secs}"
                );
            }
        }
    }

    fn save_pins<F: CrashFs>(fs: &mut F, table: &PinTable) -> Result<(), BaoFsError> {
        let bytes = serde_json::to_vec(table)
            .map_err(|err| BaoFsError::Io(format!("failed to encode pins.json: {err}")))?;
        fs.write_file_atomic("meta/pins.json", &bytes)?;
        fs.sync_dir("meta")
    }

    fn verify_existing_manifest_matches<F: CrashFs>(
        fs: &F,
        manifest_path: &str,
        expected_root: &str,
        expected_total_bytes: u64,
        expected_leaves: &[String],
    ) -> Result<(), BaoFsError> {
        let raw = fs.read_file(manifest_path)?;
        let existing: PoolManifest = serde_json::from_slice(&raw)
            .map_err(|err| BaoFsError::Io(format!("corrupt existing manifest: {err}")))?;
        if existing.root_hex != expected_root
            || existing.total_bytes != expected_total_bytes
            || existing.leaf_hexes != expected_leaves
        {
            return Err(BaoFsError::AlreadyExists(format!(
                "conflicting manifest already exists at {manifest_path}"
            )));
        }
        Ok(())
    }

    fn load_pack_lookup<F: CrashFs>(
        fs: &F,
    ) -> Result<BTreeMap<String, (String, PackIndexEntry)>, BaoFsError> {
        let mut lookup = BTreeMap::new();
        for rel in fs.list_files("packs") {
            let Some(file_name) = rel.strip_prefix("packs/") else {
                continue;
            };
            if file_name.starts_with('.') || !fs.exists(&rel) {
                continue;
            }
            let Some(pack_id) = file_name.strip_suffix(".idx.json") else {
                continue;
            };
            let raw = fs.read_file(&rel)?;
            let idx: PackIndex = serde_json::from_slice(&raw)
                .map_err(|err| BaoFsError::Io(format!("corrupt pack index {rel}: {err}")))?;
            let data_path = format!("packs/{pack_id}.baopack");
            for (leaf_hex, entry) in idx.entries {
                lookup.insert(leaf_hex, (data_path.clone(), entry));
            }
        }
        Ok(lookup)
    }

    fn read_chunk<F: CrashFs>(
        fs: &F,
        pack_lookup: &BTreeMap<String, (String, PackIndexEntry)>,
        leaf_hex: &str,
    ) -> Result<Vec<u8>, BaoFsError> {
        let loose_path = chunk_path(leaf_hex);
        if fs.exists(&loose_path) {
            return fs.read_file(&loose_path);
        }
        let Some((data_path, entry)) = pack_lookup.get(leaf_hex) else {
            return Err(BaoFsError::NotFound(format!(
                "chunk {leaf_hex} missing from both loose chunks and packs"
            )));
        };
        let pack_bytes = fs.read_file(data_path)?;
        let start = usize::try_from(entry.offset)
            .map_err(|_| BaoFsError::Io(String::from("pack entry offset out of range")))?;
        let len = usize::try_from(entry.len)
            .map_err(|_| BaoFsError::Io(String::from("pack entry len out of range")))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| BaoFsError::Io(String::from("pack entry slice overflow")))?;
        pack_bytes
            .get(start..end)
            .map(|slice| slice.to_vec())
            .ok_or_else(|| {
                BaoFsError::Io(format!("pack {data_path} truncated for chunk {leaf_hex}"))
            })
    }
}

fn manifest_path(root_hex: &str) -> String {
    format!("manifests/{root_hex}.json")
}

fn chunk_path(leaf_hex: &str) -> String {
    format!("chunks/{leaf_hex}.bin")
}

fn normalize_rel_path(path: &str) -> String {
    path.trim_matches('/').to_owned()
}

fn parent_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir.to_owned(),
        None => String::new(),
    }
}

fn temp_sibling_path(rel_path: &str, seq: usize) -> String {
    match rel_path.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/.tmp.{seq}.{file}"),
        None => format!(".tmp.{seq}.{rel_path}"),
    }
}
