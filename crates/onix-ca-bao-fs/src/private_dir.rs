//! Unix-hardened private `0700` directory, CSPRNG atomic staging, `0600` bounded reads,
//! and exclusive advisory lockfile guards with `#![forbid(unsafe_code)]`.

use std::fs::{self, File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{open, openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstat, mkdirat, Mode, SFlag};
use nix::unistd::{fsync, geteuid, linkat, unlinkat, UnlinkatFlags};

use crate::error::BaoFsError;
use crate::path::{check_ancestors_no_symlinks, validate_plain_filename};

const MAX_READ_PREALLOC_BYTES: usize = 64 * 1024;

/// Exclusive advisory lock guard backed by a private `0600` lockfile inside a [`PrivateCaDir`].
///
/// The lock is automatically released when the guard is dropped, or explicitly via [`Self::unlock`].
#[derive(Debug)]
pub struct PrivateLockGuard {
    file: File,
}

impl PrivateLockGuard {
    /// Explicitly release the exclusive advisory lock and surface any OS error.
    pub fn unlock(self) -> Result<(), BaoFsError> {
        self.file
            .unlock()
            .map_err(|err| BaoFsError::Io(format!("failed to unlock private lockfile: {err}")))
    }
}

/// Handle to a verified private `0700` directory owned by the current effective UID.
///
/// Holds an open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` directory file descriptor so all
/// child operations execute relative to the verified directory inode (`openat`/`fstat`/`fchmod`/
/// `renameat`/`linkat`/`unlinkat`/`fsync`) without path-swap TOCTOU windows.
#[derive(Debug)]
pub struct PrivateCaDir {
    root: PathBuf,
    dir_fd: OwnedFd,
}

impl PrivateCaDir {
    /// Ensure `path` exists as a private `0700` directory owned by the current effective UID,
    /// using a `setgid`-safe atomic sibling staging dance (`mkdirat` -> `fchmod(0o700)` ->
    /// `renameat2(..., RENAME_NOREPLACE)` on Linux GNU) so the target path never appears with
    /// inherited `setgid`, group, or world permission bits.
    pub fn ensure_root_dir(path: &Path) -> Result<Self, BaoFsError> {
        check_ancestors_no_symlinks(path, false)?;
        let parent = path.parent().ok_or_else(|| {
            BaoFsError::UnsafePath(String::from("private store root cannot be filesystem '/'"))
        })?;
        let leaf_os = path.file_name().ok_or_else(|| {
            BaoFsError::UnsafePath(String::from("private store root must have a leaf filename"))
        })?;
        let leaf_name = leaf_os.to_str().ok_or_else(|| {
            BaoFsError::UnsafePath(String::from("private store root must be valid UTF-8"))
        })?;
        validate_plain_filename(leaf_name)?;

        let parent_fd = ensure_existing_parent_dirfd(parent)?;
        let dir_fd = ensure_private_child_dir(&parent_fd, leaf_name)?;
        check_ancestors_no_symlinks(path, true)?;
        Ok(Self {
            root: path.to_path_buf(),
            dir_fd,
        })
    }

    /// Open an already-existing private `0700` directory owned by the current effective UID,
    /// failing closed if any ancestor is a symlink or if permissions/ownership do not match.
    pub fn open_existing(path: &Path) -> Result<Self, BaoFsError> {
        check_ancestors_no_symlinks(path, true)?;
        let dir_fd = open(
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| map_open_errno("directory", err))?;
        verify_private_dir_fd(&dir_fd)?;
        Ok(Self {
            root: path.to_path_buf(),
            dir_fd,
        })
    }

    /// Ensure a direct child subdirectory `name` exists with exact `0700` mode and current eUID,
    /// using the same `setgid`-safe atomic staging protocol inside `self`.
    pub fn ensure_subdir(&self, name: &str) -> Result<Self, BaoFsError> {
        validate_plain_filename(name)?;
        let child_fd = ensure_private_child_dir(&self.dir_fd, name)?;
        let child_root = self.root.join(name);
        check_ancestors_no_symlinks(&child_root, true)?;
        Ok(Self {
            root: child_root,
            dir_fd: child_fd,
        })
    }

    /// Return the canonical path of this verified private directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically replace or create `name` with `bytes` via a 128-bit CSPRNG `0600` temp file,
    /// `File::sync_all`, `renameat`, and `fsync` of the parent directory descriptor.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        validate_plain_filename(name)?;
        let tmp_name = self.stage_temp_file("atomic", bytes)?;
        if let Err(err) = renameat(&self.dir_fd, tmp_name.as_str(), &self.dir_fd, name) {
            let _ = unlinkat(&self.dir_fd, tmp_name.as_str(), UnlinkatFlags::NoRemoveDir);
            return Err(BaoFsError::Io(format!(
                "atomic rename into private directory failed: {err}"
            )));
        }
        fsync(&self.dir_fd).map_err(|err| {
            BaoFsError::Io(format!("directory fsync after atomic write failed: {err}"))
        })
    }

    /// Atomically create `name` ONLY if it does not already exist, via a 128-bit CSPRNG `0600`
    /// temp file, `linkat` (atomic `EEXIST` without overwriting an existing entry), unconditional
    /// temp cleanup, and `fsync` of the parent directory descriptor (unlinking `name` if directory
    /// sync fails).
    pub fn write_create_new(&self, name: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        validate_plain_filename(name)?;
        let tmp_name = self.stage_temp_file("new", bytes)?;
        let link_res = linkat(
            &self.dir_fd,
            tmp_name.as_str(),
            &self.dir_fd,
            name,
            AtFlags::empty(),
        );
        let _ = unlinkat(&self.dir_fd, tmp_name.as_str(), UnlinkatFlags::NoRemoveDir);
        match link_res {
            Ok(()) => {}
            Err(Errno::EEXIST) => {
                return Err(BaoFsError::AlreadyExists(format!(
                    "file {name:?} already exists in private directory"
                )));
            }
            Err(err) => {
                return Err(BaoFsError::Io(format!(
                    "atomic create-new link failed: {err}"
                )));
            }
        }
        if let Err(err) = fsync(&self.dir_fd) {
            let _ = unlinkat(&self.dir_fd, name, UnlinkatFlags::NoRemoveDir);
            return Err(BaoFsError::Io(format!(
                "directory fsync after create-new failed: {err}"
            )));
        }
        Ok(())
    }

    /// Open and read `name` with `O_NOFOLLOW | O_NONBLOCK`, verifying regular file type, exact
    /// `0600` mode, current eUID ownership, and enforcing `max_bytes` both before allocation
    /// (via `fstat`) and during streaming reads (via `Read::take`).
    pub fn read_bounded(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, BaoFsError> {
        validate_plain_filename(name)?;
        let fd = openat(
            &self.dir_fd,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| map_open_errno("file", err))?;

        let stat = verify_private_regular_file_fd(&fd)?;
        let declared_size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        let max_u64 = max_bytes as u64;
        if declared_size > max_u64 {
            return Err(BaoFsError::SizeExceeded {
                actual: declared_size,
                max: max_u64,
            });
        }

        let prealloc = usize::try_from(declared_size)
            .unwrap_or(MAX_READ_PREALLOC_BYTES)
            .min(max_bytes)
            .min(MAX_READ_PREALLOC_BYTES);
        let mut buf = Vec::with_capacity(prealloc);
        let file = File::from(fd);
        let limit = max_u64.saturating_add(1);
        file.take(limit)
            .read_to_end(&mut buf)
            .map_err(|err| BaoFsError::Io(format!("bounded read failed: {err}")))?;
        if buf.len() > max_bytes {
            return Err(BaoFsError::SizeExceeded {
                actual: buf.len() as u64,
                max: max_u64,
            });
        }
        Ok(buf)
    }

    /// Return `true` iff `name` exists as a verified regular `0600` file owned by the current
    /// effective UID inside this private directory (failing closed on symlinks or bad modes).
    pub fn file_exists(&self, name: &str) -> Result<bool, BaoFsError> {
        validate_plain_filename(name)?;
        match openat(
            &self.dir_fd,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let _ = verify_private_regular_file_fd(&fd)?;
                Ok(true)
            }
            Err(Errno::ENOENT) => Ok(false),
            Err(err) => Err(map_open_errno("file", err)),
        }
    }

    /// Open `name` with `O_NOFOLLOW | O_NONBLOCK`, verify `0600` regular file ownership, and read
    /// exactly `len` bytes starting at `offset` via `O(1)` seek + bounded read.
    pub fn read_slice_bounded(
        &self,
        name: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BaoFsError> {
        validate_plain_filename(name)?;
        let fd = openat(
            &self.dir_fd,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| map_open_errno("file", err))?;

        let stat = verify_private_regular_file_fd(&fd)?;
        let file_len = u64::try_from(stat.st_size).unwrap_or(0);
        let len_u64 = u64::try_from(len).map_err(|_| BaoFsError::SizeExceeded {
            actual: u64::MAX,
            max: file_len,
        })?;
        let end = offset
            .checked_add(len_u64)
            .ok_or(BaoFsError::SizeExceeded {
                actual: u64::MAX,
                max: file_len,
            })?;
        if end > file_len {
            return Err(BaoFsError::SizeExceeded {
                actual: end,
                max: file_len,
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let mut file = File::from(fd);
        file.seek(SeekFrom::Start(offset))
            .map_err(|err| BaoFsError::Io(format!("failed seeking file slice: {err}")))?;
        let mut buf = Vec::with_capacity(len.min(MAX_READ_PREALLOC_BYTES));
        let n = file
            .take(len_u64)
            .read_to_end(&mut buf)
            .map_err(|err| BaoFsError::Io(format!("bounded slice read failed: {err}")))?;
        if n != len {
            return Err(BaoFsError::Io(format!(
                "truncated bounded slice read: expected {len} bytes, got {n}"
            )));
        }
        Ok(buf)
    }

    /// List sorted UTF-8 entry names directly inside this verified `0700` directory, checking
    /// `(st_dev, st_ino)` identity before and after directory enumeration to reject directory swap.
    pub fn list_entries(&self) -> Result<Vec<String>, BaoFsError> {
        let dir_stat = fstat(&self.dir_fd).map_err(|err| {
            BaoFsError::Io(format!("failed to fstat directory descriptor: {err}"))
        })?;
        verify_private_dir_fd(&self.dir_fd)?;
        let before_meta = fs::symlink_metadata(&self.root).map_err(|err| {
            BaoFsError::Io(format!("failed to stat private directory path: {err}"))
        })?;
        if before_meta.file_type().is_symlink()
            || before_meta.dev() != dir_stat.st_dev
            || before_meta.ino() != dir_stat.st_ino
        {
            return Err(BaoFsError::UnsafePath(String::from(
                "private directory identity changed before listing (TOCTOU refused)",
            )));
        }

        let mut names = Vec::new();
        let read_dir = fs::read_dir(&self.root)
            .map_err(|err| BaoFsError::Io(format!("failed reading private directory: {err}")))?;
        for entry_res in read_dir {
            let entry = entry_res.map_err(|err| {
                BaoFsError::Io(format!("failed reading private directory entry: {err}"))
            })?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }

        let after_meta = fs::symlink_metadata(&self.root).map_err(|err| {
            BaoFsError::Io(format!("failed to re-stat private directory path: {err}"))
        })?;
        if after_meta.file_type().is_symlink()
            || after_meta.dev() != dir_stat.st_dev
            || after_meta.ino() != dir_stat.st_ino
        {
            return Err(BaoFsError::UnsafePath(String::from(
                "private directory identity changed during listing (TOCTOU refused)",
            )));
        }

        names.sort();
        Ok(names)
    }

    /// Remove a regular file `name` from this directory and `fsync` the directory descriptor.
    pub fn remove_file(&self, name: &str) -> Result<(), BaoFsError> {
        validate_plain_filename(name)?;
        match unlinkat(&self.dir_fd, name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) => {}
            Err(Errno::ENOENT) => {
                return Err(BaoFsError::NotFound(format!(
                    "file {name:?} not found in private directory"
                )));
            }
            Err(err) => {
                return Err(BaoFsError::Io(format!(
                    "failed to unlink file {name:?}: {err}"
                )));
            }
        }
        fsync(&self.dir_fd)
            .map_err(|err| BaoFsError::Io(format!("directory fsync after unlink failed: {err}")))
    }

    /// Explicitly `fsync` the directory file descriptor.
    pub fn sync(&self) -> Result<(), BaoFsError> {
        fsync(&self.dir_fd).map_err(|err| BaoFsError::Io(format!("directory fsync failed: {err}")))
    }

    /// Acquire a blocking exclusive advisory lock (`File::lock`) on a verified `0600` lockfile
    /// inside this directory.
    pub fn lock_exclusive(&self, lock_name: &str) -> Result<PrivateLockGuard, BaoFsError> {
        let file = self.open_private_lockfile(lock_name)?;
        file.lock()
            .map_err(|err| BaoFsError::Io(format!("failed to acquire exclusive lock: {err}")))?;
        Ok(PrivateLockGuard { file })
    }

    /// Try to acquire an exclusive advisory lock (`File::try_lock`) without blocking.
    /// Returns `Ok(None)` when another holder currently owns the lock.
    pub fn try_lock_exclusive(
        &self,
        lock_name: &str,
    ) -> Result<Option<PrivateLockGuard>, BaoFsError> {
        let file = self.open_private_lockfile(lock_name)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(PrivateLockGuard { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(err)) => Err(BaoFsError::Io(format!(
                "failed to try_lock private lockfile: {err}"
            ))),
        }
    }

    fn open_private_lockfile(&self, lock_name: &str) -> Result<File, BaoFsError> {
        validate_plain_filename(lock_name)?;
        let mode_0600 = Mode::S_IRUSR | Mode::S_IWUSR;
        let fd = match openat(
            &self.dir_fd,
            lock_name,
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_CLOEXEC,
            mode_0600,
        ) {
            Ok(fd) => {
                fchmod(&fd, mode_0600).map_err(|err| {
                    BaoFsError::Io(format!("failed to enforce 0600 on new lockfile: {err}"))
                })?;
                fsync(&self.dir_fd).map_err(|err| {
                    BaoFsError::Io(format!(
                        "failed to fsync directory after lockfile create: {err}"
                    ))
                })?;
                fd
            }
            Err(Errno::EEXIST) => openat(
                &self.dir_fd,
                lock_name,
                OFlag::O_RDWR | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| map_open_errno("lockfile", err))?,
            Err(err) => return Err(map_open_errno("lockfile", err)),
        };

        verify_private_regular_file_fd(&fd)?;
        Ok(File::from(fd))
    }

    fn stage_temp_file(&self, prefix: &str, bytes: &[u8]) -> Result<String, BaoFsError> {
        let tmp_name = generate_csprng_temp_name(prefix)?;
        let mode_0600 = Mode::S_IRUSR | Mode::S_IWUSR;
        let fd = openat(
            &self.dir_fd,
            tmp_name.as_str(),
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_CLOEXEC,
            mode_0600,
        )
        .map_err(|err| BaoFsError::Io(format!("failed to create staged temp file: {err}")))?;

        let write_result = (|| -> Result<(), BaoFsError> {
            fchmod(&fd, mode_0600).map_err(|err| {
                BaoFsError::Io(format!("failed to fchmod staged temp file to 0600: {err}"))
            })?;
            verify_private_regular_file_fd(&fd)?;
            let mut file = File::from(fd);
            file.write_all(bytes).map_err(|err| {
                BaoFsError::Io(format!("failed to write staged temp file: {err}"))
            })?;
            file.sync_all()
                .map_err(|err| BaoFsError::Io(format!("failed to sync staged temp file: {err}")))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = unlinkat(&self.dir_fd, tmp_name.as_str(), UnlinkatFlags::NoRemoveDir);
            return Err(err);
        }
        Ok(tmp_name)
    }
}

fn generate_csprng_temp_name(prefix: &str) -> Result<String, BaoFsError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|err| BaoFsError::CsprngUnavailable(err.to_string()))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(32);
    for byte in raw {
        hex.push(char::from(HEX[(byte >> 4) as usize]));
        hex.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    Ok(format!(".{prefix}.{hex}.tmp"))
}

fn verify_private_dir_fd(fd: &OwnedFd) -> Result<(), BaoFsError> {
    let stat = fstat(fd)
        .map_err(|err| BaoFsError::Io(format!("failed to fstat directory descriptor: {err}")))?;
    let file_type = SFlag::from_bits_truncate(stat.st_mode);
    if !file_type.contains(SFlag::S_IFDIR) {
        return Err(BaoFsError::UnsafePath(String::from(
            "expected directory file descriptor",
        )));
    }
    let perm_bits = stat.st_mode & 0o7777;
    if perm_bits != 0o700 {
        return Err(BaoFsError::PermissionDenied(format!(
            "directory permissions must be exactly 0700 (observed {perm_bits:04o})"
        )));
    }
    let expected_uid = geteuid().as_raw();
    if stat.st_uid != expected_uid {
        return Err(BaoFsError::PermissionDenied(format!(
            "directory owner UID {} does not match effective UID {expected_uid}",
            stat.st_uid
        )));
    }
    Ok(())
}

fn verify_private_regular_file_fd(fd: &OwnedFd) -> Result<nix::sys::stat::FileStat, BaoFsError> {
    let stat = fstat(fd)
        .map_err(|err| BaoFsError::Io(format!("failed to fstat file descriptor: {err}")))?;
    let file_type = SFlag::from_bits_truncate(stat.st_mode);
    if (file_type & SFlag::S_IFMT) != SFlag::S_IFREG {
        return Err(BaoFsError::UnsafePath(String::from(
            "refused non-regular file (FIFO, socket, device, or directory)",
        )));
    }
    let perm_bits = stat.st_mode & 0o7777;
    if perm_bits != 0o600 {
        return Err(BaoFsError::PermissionDenied(format!(
            "file permissions must be exactly 0600 (observed {perm_bits:04o})"
        )));
    }
    let expected_uid = geteuid().as_raw();
    if stat.st_uid != expected_uid {
        return Err(BaoFsError::PermissionDenied(format!(
            "file owner UID {} does not match effective UID {expected_uid}",
            stat.st_uid
        )));
    }
    Ok(stat)
}

fn ensure_existing_parent_dirfd(parent: &Path) -> Result<OwnedFd, BaoFsError> {
    check_ancestors_no_symlinks(parent, false)?;
    match open(
        parent,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::ENOENT) => {
            let grand_parent = parent.parent().ok_or_else(|| {
                BaoFsError::NotFound(String::from("parent directory does not exist"))
            })?;
            let leaf = parent.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                BaoFsError::UnsafePath(String::from("parent component must be valid UTF-8"))
            })?;
            validate_plain_filename(leaf)?;
            let grand_fd = ensure_existing_parent_dirfd(grand_parent)?;
            ensure_private_child_dir(&grand_fd, leaf)
        }
        Err(err) => Err(map_open_errno("parent directory", err)),
    }
}

fn ensure_private_child_dir(parent_fd: &OwnedFd, leaf_name: &str) -> Result<OwnedFd, BaoFsError> {
    match openat(
        parent_fd,
        leaf_name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(existing_fd) => {
            verify_private_dir_fd(&existing_fd)?;
            return Ok(existing_fd);
        }
        Err(Errno::ENOENT) => {}
        Err(err) => return Err(map_open_errno("directory", err)),
    }

    let stage_name = generate_csprng_temp_name("dir")?;
    mkdirat(parent_fd, stage_name.as_str(), Mode::S_IRWXU).map_err(|err| {
        BaoFsError::Io(format!("failed to create staged private directory: {err}"))
    })?;

    let stage_fd = match openat(
        parent_fd,
        stage_name.as_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = unlinkat(parent_fd, stage_name.as_str(), UnlinkatFlags::RemoveDir);
            return Err(BaoFsError::Io(format!(
                "failed to open staged private directory: {err}"
            )));
        }
    };

    // Explicitly strip any inherited setgid/sticky/group/other bits before publishing.
    if let Err(err) = fchmod(&stage_fd, Mode::S_IRWXU) {
        let _ = unlinkat(parent_fd, stage_name.as_str(), UnlinkatFlags::RemoveDir);
        return Err(BaoFsError::Io(format!(
            "failed to fchmod staged private directory to 0700: {err}"
        )));
    }
    if let Err(err) = verify_private_dir_fd(&stage_fd) {
        let _ = unlinkat(parent_fd, stage_name.as_str(), UnlinkatFlags::RemoveDir);
        return Err(err);
    }

    match rename_dir_noreplace(parent_fd, stage_name.as_str(), leaf_name) {
        Ok(()) => {
            fsync(parent_fd).map_err(|err| {
                BaoFsError::Io(format!(
                    "failed to fsync parent after directory publish: {err}"
                ))
            })?;
            Ok(stage_fd)
        }
        Err(Errno::EEXIST | Errno::ENOTEMPTY) => {
            let _ = unlinkat(parent_fd, stage_name.as_str(), UnlinkatFlags::RemoveDir);
            let existing_fd = openat(
                parent_fd,
                leaf_name,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| map_open_errno("directory", err))?;
            verify_private_dir_fd(&existing_fd)?;
            Ok(existing_fd)
        }
        Err(err) => {
            let _ = unlinkat(parent_fd, stage_name.as_str(), UnlinkatFlags::RemoveDir);
            Err(BaoFsError::Io(format!(
                "failed to atomically publish private directory: {err}"
            )))
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn rename_dir_noreplace(parent_fd: &OwnedFd, old_name: &str, new_name: &str) -> nix::Result<()> {
    use nix::fcntl::{renameat2, RenameFlags};
    renameat2(
        parent_fd,
        old_name,
        parent_fd,
        new_name,
        RenameFlags::RENAME_NOREPLACE,
    )
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn rename_dir_noreplace(parent_fd: &OwnedFd, old_name: &str, new_name: &str) -> nix::Result<()> {
    renameat(parent_fd, old_name, parent_fd, new_name)
}

fn map_open_errno(kind: &str, err: Errno) -> BaoFsError {
    match err {
        Errno::ENOENT => BaoFsError::NotFound(format!("{kind} not found")),
        Errno::ELOOP => BaoFsError::UnsafePath(format!("refused symlink while opening {kind}")),
        Errno::ENOTDIR => BaoFsError::UnsafePath(format!("{kind} path is not a directory")),
        Errno::EACCES | Errno::EPERM => {
            BaoFsError::PermissionDenied(format!("permission denied opening {kind}: {err}"))
        }
        other => BaoFsError::Io(format!("failed to open {kind}: {other}")),
    }
}
