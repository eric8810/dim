use super::{
    arrays,
    compact::{EventColumns, decode_hex32, encode_event_id},
    identities, members, reclaim,
    sqlite::{
        DERIVED_INDEXES, FORMAT, FORMAT_BEFORE_CONTENT_COMPRESSION, LEGACY_V61_FORMAT, SCHEMA,
        UpgradeStage, WAL_LIMIT_BYTES, error, functions, grew, known_format, markers,
        owned_database_error, schema, single_marker, startup_note_path, store_bytes,
        try_lock_database, upgrade_additive_format_in_place, upgrade_legacy_to_v61, upgrade_note,
        violations, wal_path, write_startup_progress,
    },
    text,
    timeline::{Row, insert_timeline_event_row, output_row, read_sequence, sql_sequence},
};
use dim_agent_runtime::{AgentError, ExternalProgress, Result};
use rusqlite::{
    Connection, InterruptHandle, OpenFlags, params, params_from_iter, types::Value as SqlValue,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(400);
const PROGRESS_REPORT_OPS: i32 = 10_000;
const LEASE_MINIMUM_BYTES_PER_SECOND: u64 = 4 * 1024 * 1024;
const LEASE_MINIMUM_BUDGET: Duration = Duration::from_secs(30);

fn lease_budget(bytes: u64) -> Duration {
    Duration::from_secs(bytes / LEASE_MINIMUM_BYTES_PER_SECOND).max(LEASE_MINIMUM_BUDGET)
}

#[derive(Clone, Default)]
pub(crate) struct MigrationCancel {
    cancelled: Arc<AtomicBool>,
    interrupts: Arc<Mutex<Vec<InterruptHandle>>>,
}

impl MigrationCancel {
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let handles = std::mem::take(&mut *self.interrupts.lock().unwrap());
        if !handles.is_empty() {
            let _ = std::thread::Builder::new()
                .name("dim-sqlite-interrupt".into())
                .spawn(move || {
                    for interrupt in handles.into_iter().rev() {
                        interrupt.interrupt();
                    }
                });
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn checkpoint(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(error("the migration was cancelled"));
        }
        Ok(())
    }

    fn register(&self, connection: &Connection) {
        let handle = connection.get_interrupt_handle();
        let mut interrupts = self.interrupts.lock().unwrap();
        if self.is_cancelled() {
            drop(interrupts);
            handle.interrupt();
            return;
        }
        interrupts.push(handle);
    }
}

#[derive(Clone)]
pub(crate) struct MigrationProgress {
    external: Option<ExternalProgress>,
    cancel: MigrationCancel,
    cutover_pending: Arc<AtomicBool>,
}

pub(crate) struct LeaseGuard<'a> {
    progress: &'a MigrationProgress,
}

impl MigrationProgress {
    pub(crate) fn new(progress: Option<ExternalProgress>) -> Self {
        Self::with_cancel(progress, MigrationCancel::default())
    }

    pub(crate) fn with_cancel(progress: Option<ExternalProgress>, cancel: MigrationCancel) -> Self {
        Self {
            external: progress,
            cancel,
            cutover_pending: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn cancel(&self) -> &MigrationCancel {
        &self.cancel
    }

    pub(crate) fn is_cutover_pending(&self) -> bool {
        self.cutover_pending.load(Ordering::SeqCst)
    }

    fn set_cutover_pending(&self, pending: bool) {
        self.cutover_pending.store(pending, Ordering::SeqCst);
    }

    pub(crate) fn report(&self) {
        if let Some(external) = &self.external {
            external.report();
            #[cfg(feature = "testing")]
            if let Some(clock) = external.testing_clock() {
                clock.record_report();
            }
        }
    }

    pub(crate) fn report_copy(&self) {
        if let Some(external) = &self.external {
            external.report();
            #[cfg(feature = "testing")]
            if let Some(clock) = external.testing_clock() {
                clock.record_copy_progress();
            }
        }
    }

    pub(crate) fn watch(&self, connection: &mut Connection) -> Result<()> {
        self.cancel.checkpoint()?;
        self.cancel.register(connection);
        let external = self.external.clone();
        let cancel = self.cancel.clone();
        connection
            .progress_handler(
                PROGRESS_REPORT_OPS,
                Some(move || {
                    if cancel.is_cancelled() {
                        return true;
                    }
                    if let Some(external) = &external {
                        external.report();
                    }
                    false
                }),
            )
            .map_err(error)?;
        self.cancel.checkpoint()?;
        Ok(())
    }

    pub(crate) fn unwatch(&self, connection: &mut Connection) -> Result<()> {
        connection
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(error)?;
        Ok(())
    }

    pub(crate) fn lease(&self, bytes: u64) -> LeaseGuard<'_> {
        if let Some(external) = &self.external {
            let budget = lease_budget(bytes);
            external.lease(budget);
            #[cfg(feature = "testing")]
            if let Some(clock) = external.testing_clock() {
                clock.record_lease(budget);
            }
        }
        LeaseGuard { progress: self }
    }

    pub(crate) fn interrupted(&self, failure: AgentError) -> AgentError {
        if self.cancel.is_cancelled() {
            error("the migration was cancelled")
        } else {
            failure
        }
    }
}

const COPY_REPORT_ROWS: u64 = 64;
const COPY_REPORT_BYTES: usize = 1024 * 1024;

pub(crate) struct CopyHeartbeat<'a> {
    progress: &'a MigrationProgress,
    rows: u64,
    bytes: usize,
}

impl<'a> CopyHeartbeat<'a> {
    pub(crate) fn new(progress: &'a MigrationProgress) -> Self {
        Self {
            progress,
            rows: 0,
            bytes: 0,
        }
    }

    fn flush(&mut self) -> Result<()> {
        if self.rows == 0 {
            return Ok(());
        }
        self.progress.cancel().checkpoint()?;
        self.progress.report_copy();
        self.rows = 0;
        self.bytes = 0;
        Ok(())
    }

    pub(crate) fn row(&mut self, bytes: usize) -> Result<()> {
        self.rows += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        if self.rows >= COPY_REPORT_ROWS || self.bytes >= COPY_REPORT_BYTES {
            self.flush()?;
        }
        Ok(())
    }
}

impl Drop for CopyHeartbeat<'_> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl Drop for LeaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(external) = &self.progress.external {
            external.release();
            #[cfg(feature = "testing")]
            if let Some(clock) = external.testing_clock() {
                clock.record_release();
            }
        }
    }
}

pub(super) struct MigrationHeartbeat {
    state: Arc<(Mutex<(bool, UpgradeStage)>, std::sync::Condvar)>,
    startup_note: PathBuf,
    thread: Option<JoinHandle<()>>,
}

impl MigrationHeartbeat {
    fn start(path: &Path, from: u32) -> Self {
        Self::start_at(path, from, UpgradeStage::Images)
    }

    fn start_at(path: &Path, from: u32, initial_stage: UpgradeStage) -> Self {
        let state = Arc::new((
            Mutex::new((false, initial_stage)),
            std::sync::Condvar::new(),
        ));
        let startup_note = startup_note_path(path);
        write_startup_progress(path, from, FORMAT, 1, initial_stage);
        let path = path.to_path_buf();
        let thread = {
            let state = state.clone();
            std::thread::spawn(move || {
                let mut counter = 1u64;
                let (lock, wakeup) = &*state;
                let mut guard = lock.lock().unwrap_or_else(|error| error.into_inner());
                while !guard.0 {
                    let (next, _) = wakeup
                        .wait_timeout(guard, HEARTBEAT_INTERVAL)
                        .unwrap_or_else(|error| error.into_inner());
                    guard = next;
                    if guard.0 {
                        break;
                    }
                    let current = guard.1;
                    drop(guard);
                    counter += 1;
                    write_startup_progress(&path, from, FORMAT, counter, current);
                    guard = lock.lock().unwrap_or_else(|error| error.into_inner());
                }
            })
        };
        Self {
            state,
            startup_note,
            thread: Some(thread),
        }
    }

    fn enter(&self, stage: UpgradeStage) {
        let (lock, _) = &*self.state;
        lock.lock().unwrap_or_else(|error| error.into_inner()).1 = stage;
    }
}

impl Drop for MigrationHeartbeat {
    fn drop(&mut self) {
        let (lock, wakeup) = &*self.state;
        lock.lock().unwrap_or_else(|error| error.into_inner()).0 = true;
        wakeup.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.startup_note);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratedStore {
    pub from: u32,
    pub to: u32,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub backup: Option<PathBuf>,
}

#[derive(Debug, Default, Clone, Copy)]
pub enum OfflineMigration {
    #[default]
    Allow,
    RequireConfirmation,
    ConfirmedFrom(u32),
}

const TRANSFORMED_TABLES: &[&str] = &[
    "agent_store_format",
    "timeline_events",
    "timeline_snapshots",
    "timeline_content",
    "timeline_array_elements",
    "timeline_output_ids",
    "timeline_text",
    "timeline_text_fts",
    "timeline_text_tails",
    "timeline_text_watermarks",
];

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn shm_path(path: &Path) -> PathBuf {
    sibling_with_suffix(path, "-shm")
}

pub(super) fn commit_path(path: &Path) -> PathBuf {
    sibling_with_suffix(path, ".migrate-commit")
}

pub(super) fn has_pending_cutover(path: &Path) -> bool {
    commit_path(path).is_file()
}

#[cfg(windows)]
fn get_file_info_windows(
    file: &File,
) -> std::io::Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `file` is a valid open handle and `info` points to writable `BY_HANDLE_FILE_INFORMATION` storage.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) != 0 };
    if !ok {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
    Ok(unsafe { info.assume_init() })
}

#[cfg(windows)]
fn set_file_attributes_windows(file: &File, attributes: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FileBasicInfo, SetFileInformationByHandle,
    };

    let basic = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: if attributes == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            attributes
        },
    };
    // SAFETY: `file` is an open handle with `FILE_WRITE_ATTRIBUTES` access and `basic` matches `FileBasicInfo`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw const basic).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        ) != 0
    };
    if !ok {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn open_exclusive_regular_attributes_windows(path: &Path) -> Result<(File, u32)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(error)?;
    let info = get_file_info_windows(&file).map_err(error)?;
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(error(format!(
            "refusing to change attributes on non-exclusive or non-regular path {}",
            path.display()
        )));
    }
    Ok((file, info.dwFileAttributes))
}

#[cfg(windows)]
fn clear_readonly_on_regular_file(path: &Path) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;

    let (file, attributes) = open_exclusive_regular_attributes_windows(path)?;
    if (attributes & FILE_ATTRIBUTE_READONLY) != 0 {
        set_file_attributes_windows(&file, attributes & !FILE_ATTRIBUTE_READONLY).map_err(error)?;
    }
    Ok(())
}

#[cfg(windows)]
fn remove_readonly_temp_file_windows(path: &Path) {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileDispositionInfoEx, SetFileInformationByHandle,
    };

    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return;
    };
    let Ok(info) = get_file_info_windows(&file) else {
        return;
    };
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return;
    }
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `file` is an open handle with `DELETE` access and `disposition` matches `FileDispositionInfoEx`.
    let unlinked = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        ) != 0
    };
    if unlinked {
        drop(file);
        return;
    }
    let exclusive_regular =
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && info.nNumberOfLinks == 1;
    drop(file);
    if exclusive_regular && clear_readonly_on_regular_file(path).is_ok() {
        let _ = std::fs::remove_file(path);
    }
}

fn remove_owned_temp_file(path: &Path) {
    #[cfg(windows)]
    if let Err(failure) = std::fs::remove_file(path)
        && failure.kind() != std::io::ErrorKind::NotFound
    {
        remove_readonly_temp_file_windows(path);
    }
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(path);
}

fn remove_sqlite_files(path: &Path) {
    remove_owned_temp_file(path);
    remove_owned_temp_file(&wal_path(path));
    remove_owned_temp_file(&shm_path(path));
}

fn remove_sidecars(path: &Path, progress: &MigrationProgress) -> Result<()> {
    for sidecar in [wal_path(path), shm_path(path)] {
        if let Err(failure) = std::fs::remove_file(&sidecar)
            && failure.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error(failure));
        }
    }
    sync_parent_dir(path, progress)
}

fn file_sha256(path: &Path, progress: &MigrationProgress) -> Result<String> {
    let mut file = File::open(path).map_err(error)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        progress.cancel().checkpoint()?;
        let count = file.read(&mut buffer).map_err(error)?;
        if count == 0 {
            break;
        }
        progress.report();
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingCutover {
    from: u32,
    to: u32,
    before_bytes: u64,
    backup: PathBuf,
    staging_sha256: String,
}

fn write_pending_cutover(
    path: &Path,
    cutover: &PendingCutover,
    progress: &MigrationProgress,
    active_cutover: &mut Option<PendingCutover>,
) -> Result<()> {
    progress.cancel().checkpoint()?;
    let target = commit_path(path);
    let temp = sibling_with_suffix(path, ".migrate-commit.tmp");
    let encoded = serde_json::to_vec(cutover).map_err(error)?;
    let write_outcome = (|| -> Result<()> {
        let mut file = File::create(&temp).map_err(error)?;
        file.write_all(&encoded).map_err(error)?;
        {
            let _lease = progress.lease(0);
            file.sync_all().map_err(error)?;
        }
        Ok(())
    })();
    if let Err(failure) = write_outcome {
        let _ = std::fs::remove_file(&temp);
        return Err(failure);
    }
    if let Err(failure) = progress.cancel().checkpoint() {
        let _ = std::fs::remove_file(&temp);
        return Err(failure);
    }
    #[cfg(windows)]
    let _ = std::fs::remove_file(&target);
    if let Err(failure) = std::fs::rename(&temp, &target).map_err(error) {
        let _ = std::fs::remove_file(&temp);
        return Err(failure);
    }
    *active_cutover = Some(cutover.clone());
    progress.set_cutover_pending(true);
    sync_parent_dir(&target, progress)
}

fn read_pending_cutover(path: &Path) -> Result<Option<PendingCutover>> {
    let target = commit_path(path);
    if !target.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(&target).map_err(error)?;
    let parsed: PendingCutover = serde_json::from_slice(&bytes).map_err(|failure| {
        error(format!(
            "corrupted migration cutover journal at {}: {failure}",
            target.display()
        ))
    })?;
    Ok(Some(parsed))
}

fn resolve_database_path(path: PathBuf) -> Result<PathBuf> {
    if path.exists() {
        return path.canonicalize().map_err(error);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(error(format!("No dimcode database at {}", path.display())));
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| error(format!("No dimcode database at {}", path.display())))?;
    Ok(parent.canonicalize().map_err(error)?.join(file_name))
}

fn verify_installed_database(
    path: &Path,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<()> {
    let mut check = super::encryption::open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    progress.watch(&mut check)?;
    check.busy_timeout(Duration::from_secs(5)).map_err(error)?;
    functions(&check)?;
    let bytes = store_bytes(path);
    let schema_ok;
    let quick: String;
    {
        let _lease = progress.lease(bytes);
        check.execute_batch("BEGIN").map_err(error)?;
        schema_ok = known_format(&schema(&check)?, Some(i64::from(FORMAT))) == Some(FORMAT)
            && markers(&check)? == [i64::from(FORMAT)];
        migration_fault_point(fault, "before_quick_check")?;
        quick = check
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(error)?;
        let _ = check.execute_batch("COMMIT");
        check.close().map_err(|(_, failure)| error(failure))?;
    }
    if !schema_ok || quick != "ok" {
        return Err(error(format!(
            "installed v{FORMAT} database at {} failed verification ({quick})",
            path.display()
        )));
    }
    Ok(())
}

fn replace_in_two_steps(
    staging: &Path,
    path: &Path,
    old_path: &Path,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<()> {
    if path.is_file() {
        remove_owned_temp_file(old_path);
        std::fs::rename(path, old_path).map_err(error)?;
        sync_parent_dir(path, progress)?;
    }
    migration_fault_point(fault, "between_renames")?;
    progress.cancel().checkpoint()?;
    std::fs::rename(staging, path).map_err(error)?;
    sync_parent_dir(path, progress)?;
    remove_owned_temp_file(old_path);
    sync_parent_dir(path, progress)?;
    Ok(())
}

fn finish_cutover(
    path: &Path,
    cutover: &PendingCutover,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<MigratedStore> {
    finish_cutover_with_replace_mode(path, cutover, fault, progress, cfg!(windows))
}

fn finish_cutover_with_replace_mode(
    path: &Path,
    cutover: &PendingCutover,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
    two_step_replace: bool,
) -> Result<MigratedStore> {
    let staging_v61 = sibling_with_suffix(path, ".migrate-v61");
    let staging_v62 = sibling_with_suffix(path, ".migrate-staging");
    let old_path = sibling_with_suffix(path, ".migrate-old");
    let commit_file = commit_path(path);

    remove_sidecars(path, progress)?;
    migration_fault_point(fault, "after_remove_wal")?;

    if staging_v62.is_file() {
        let staging_digest = file_sha256(&staging_v62, progress)?;
        if staging_digest != cutover.staging_sha256 {
            return Err(error(format!(
                "staged v{} database at {} does not match cutover journal; source backup is preserved at {}",
                cutover.to,
                staging_v62.display(),
                cutover.backup.display()
            )));
        }
        progress.cancel().checkpoint()?;
        if two_step_replace {
            replace_in_two_steps(&staging_v62, path, &old_path, fault, progress)?;
        } else {
            std::fs::rename(&staging_v62, path).map_err(error)?;
            sync_parent_dir(path, progress)?;
            remove_owned_temp_file(&old_path);
        }
    } else if path.is_file() {
        let installed_digest = file_sha256(path, progress)?;
        if installed_digest != cutover.staging_sha256 {
            return Err(error(format!(
                "interrupted migration at {} cannot verify installed database; source backup is preserved at {}",
                path.display(),
                cutover.backup.display()
            )));
        }
        remove_owned_temp_file(&old_path);
    } else {
        return Err(error(format!(
            "interrupted migration at {} is missing both staged and canonical files; source backup is preserved at {}",
            path.display(),
            cutover.backup.display()
        )));
    }

    migration_fault_point(fault, "after_rename")?;

    remove_sidecars(path, progress)?;
    verify_installed_database(path, fault, progress)?;
    remove_sqlite_files(&staging_v61);
    remove_owned_temp_file(&old_path);
    if let Err(failure) = std::fs::remove_file(&commit_file)
        && failure.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error(failure));
    }
    progress.set_cutover_pending(false);
    sync_parent_dir(path, progress)?;
    progress.report();

    Ok(MigratedStore {
        from: cutover.from,
        to: cutover.to,
        before_bytes: cutover.before_bytes,
        after_bytes: store_bytes(path),
        backup: Some(cutover.backup.clone()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupCopyOutcome {
    Created,
    AlreadyExists,
}

#[cfg(windows)]
fn sync_file(path: &Path, progress: &MigrationProgress) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_READONLY, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let (attr_file, original_attributes) = open_exclusive_regular_attributes_windows(path)?;
    let was_readonly = (original_attributes & FILE_ATTRIBUTE_READONLY) != 0;
    if was_readonly {
        set_file_attributes_windows(&attr_file, original_attributes & !FILE_ATTRIBUTE_READONLY)
            .map_err(error)?;
    }
    let sync_outcome = (|| -> Result<()> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(error)?;
        let bytes = file.metadata().map_err(error)?.len();
        let _lease = progress.lease(bytes);
        file.sync_all().map_err(error)
    })();
    let restore_outcome = if was_readonly {
        set_file_attributes_windows(&attr_file, original_attributes).map_err(error)
    } else {
        Ok(())
    };
    sync_outcome?;
    restore_outcome?;
    Ok(())
}

#[cfg(not(windows))]
fn sync_file(path: &Path, progress: &MigrationProgress) -> Result<()> {
    let file = File::open(path).map_err(error)?;
    let bytes = file.metadata().map_err(error)?.len();
    let _lease = progress.lease(bytes);
    file.sync_all().map_err(error)
}

fn path_is_absent(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(failure) => Err(error(failure)),
    }
}

fn backup_slot_is_free(candidate: &Path) -> Result<bool> {
    Ok(path_is_absent(candidate)?
        && path_is_absent(&wal_path(candidate))?
        && path_is_absent(&shm_path(candidate))?)
}

#[cfg(windows)]
fn copy_new_file(
    source: &Path,
    destination: &Path,
    preserve_readonly: bool,
    progress: &MigrationProgress,
) -> Result<BackupCopyOutcome> {
    use std::os::windows::ffi::OsStrExt;

    progress.cancel().checkpoint()?;
    let bytes = std::fs::metadata(source).map_err(error)?.len();
    let source_wide: Vec<u16> = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let destination_wide: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    {
        let _lease = progress.lease(bytes);
        // SAFETY: both pointers reference NUL-terminated UTF-16 buffers that stay valid for the duration of the call.
        let copied = unsafe {
            windows_sys::Win32::Storage::FileSystem::CopyFileW(
                source_wide.as_ptr(),
                destination_wide.as_ptr(),
                1,
            )
        };
        if copied == 0 {
            let failure = std::io::Error::last_os_error();
            if failure.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(BackupCopyOutcome::AlreadyExists);
            }
            return Err(error(failure));
        }
    }
    let finish = (|| -> Result<()> {
        if !preserve_readonly {
            clear_readonly_on_regular_file(destination)?;
        }
        sync_file(destination, progress)
    })();
    if let Err(failure) = finish {
        remove_owned_temp_file(destination);
        return Err(failure);
    }
    Ok(BackupCopyOutcome::Created)
}

#[cfg(not(windows))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyPhase {
    DuringCopy,
    BeforeSync,
}

#[cfg(not(windows))]
type CopyPhaseHook<'a> = &'a mut dyn FnMut(CopyPhase, &Path) -> Result<()>;

#[cfg(not(windows))]
fn copy_new_file(
    source: &Path,
    destination: &Path,
    preserve_readonly: bool,
    progress: &MigrationProgress,
) -> Result<BackupCopyOutcome> {
    copy_new_file_with_hook(source, destination, preserve_readonly, progress, None)
}

#[cfg(not(windows))]
fn copy_new_file_with_hook(
    source: &Path,
    destination: &Path,
    preserve_readonly: bool,
    progress: &MigrationProgress,
    mut on_phase: Option<CopyPhaseHook<'_>>,
) -> Result<BackupCopyOutcome> {
    progress.cancel().checkpoint()?;
    let mut input = File::open(source).map_err(error)?;
    let source_meta = input.metadata().map_err(error)?;
    let bytes = source_meta.len();
    #[cfg(unix)]
    let final_permissions = {
        use std::os::unix::fs::PermissionsExt;
        let source_mode = source_meta.permissions().mode() & 0o777;
        let mode = if preserve_readonly {
            source_mode & 0o600
        } else {
            0o600
        };
        std::fs::Permissions::from_mode(mode)
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = match options.open(destination) {
        Ok(file) => file,
        Err(failure) if failure.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(BackupCopyOutcome::AlreadyExists);
        }
        Err(failure) => return Err(error(failure)),
    };
    let finish = (|| -> Result<()> {
        let _lease = progress.lease(bytes);
        let mut buffer = [0u8; 64 * 1024];
        let mut notified_copy = false;
        loop {
            progress.cancel().checkpoint()?;
            let count = input.read(&mut buffer).map_err(error)?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count]).map_err(error)?;
            if !notified_copy {
                notified_copy = true;
                if let Some(hook) = on_phase.as_deref_mut() {
                    hook(CopyPhase::DuringCopy, destination)?;
                }
            }
            progress.report();
        }
        if !notified_copy && let Some(hook) = on_phase.as_deref_mut() {
            hook(CopyPhase::DuringCopy, destination)?;
        }
        #[cfg(unix)]
        output.set_permissions(final_permissions).map_err(error)?;
        #[cfg(not(unix))]
        {
            let mut permissions = source_meta.permissions();
            if !preserve_readonly && permissions.readonly() {
                #[allow(
                    clippy::permissions_set_readonly_false,
                    reason = "non-Unix fallback clears readonly on a staging copy"
                )]
                permissions.set_readonly(false);
            }
            output.set_permissions(permissions).map_err(error)?;
        }
        if let Some(hook) = on_phase {
            hook(CopyPhase::BeforeSync, destination)?;
        }
        output.sync_all().map_err(error)?;
        Ok(())
    })();
    if let Err(failure) = finish {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(failure);
    }
    Ok(BackupCopyOutcome::Created)
}

fn copy_staging_and_sync(
    source: &Path,
    destination: &Path,
    progress: &MigrationProgress,
) -> Result<()> {
    match copy_new_file(source, destination, false, progress)? {
        BackupCopyOutcome::Created => Ok(()),
        BackupCopyOutcome::AlreadyExists => Err(error(format!(
            "refusing to overwrite occupied staging file at {}",
            destination.display()
        ))),
    }
}

fn create_backup_for_migration(
    path: &Path,
    from: u32,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<PathBuf> {
    create_backup_for_migration_with_timestamp(path, from, None, fault, progress)
}

fn create_backup_for_migration_with_timestamp(
    path: &Path,
    from: u32,
    fixed_timestamp_ms: Option<u64>,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<PathBuf> {
    const BACKUP_SLOT_ATTEMPTS: usize = 16;
    for _ in 0..BACKUP_SLOT_ATTEMPTS {
        let backup_path = match fixed_timestamp_ms {
            Some(timestamp_ms) => choose_backup_path_with_timestamp(path, from, timestamp_ms)?,
            None => choose_backup_path(path, from)?,
        };
        migration_fault_point(fault, "after_choose_backup")?;
        match copy_new_file(path, &backup_path, true, progress)? {
            BackupCopyOutcome::AlreadyExists => continue,
            BackupCopyOutcome::Created => {}
        }
        migration_fault_point(fault, "after_backup_db_copy")?;
        let source_wal = wal_path(path);
        let backup_wal = wal_path(&backup_path);
        let backup_shm = shm_path(&backup_path);
        let copied_wal = if source_wal.is_file() {
            match copy_new_file(&source_wal, &backup_wal, true, progress) {
                Ok(BackupCopyOutcome::Created) => true,
                Ok(BackupCopyOutcome::AlreadyExists) => {
                    remove_owned_temp_file(&backup_path);
                    continue;
                }
                Err(failure) => {
                    remove_owned_temp_file(&backup_path);
                    return Err(failure);
                }
            }
        } else {
            false
        };
        migration_fault_point(fault, "after_backup_copy")?;
        let sidecars_clean = if copied_wal {
            path_is_absent(&backup_shm)?
        } else {
            path_is_absent(&backup_wal)? && path_is_absent(&backup_shm)?
        };
        if !sidecars_clean {
            remove_owned_temp_file(&backup_path);
            if copied_wal {
                remove_owned_temp_file(&backup_wal);
            }
            continue;
        }
        sync_parent_dir(&backup_path, progress)?;
        return Ok(backup_path);
    }
    Err(error(format!(
        "could not allocate an uncontested backup slot for {}",
        path.display()
    )))
}

fn choose_backup_path(path: &Path, from: u32) -> Result<PathBuf> {
    choose_backup_path_with_timestamp(path, from, dim_agent_runtime::core::unix_millis())
}

fn choose_backup_path_with_timestamp(path: &Path, from: u32, timestamp_ms: u64) -> Result<PathBuf> {
    let default = sibling_with_suffix(path, &format!(".v{from}.bak"));
    if backup_slot_is_free(&default)? {
        return Ok(default);
    }
    let stamped = sibling_with_suffix(path, &format!(".v{from}.{timestamp_ms}.bak"));
    if backup_slot_is_free(&stamped)? {
        return Ok(stamped);
    }
    for sequence in 1u64..=u64::MAX {
        let candidate =
            sibling_with_suffix(path, &format!(".v{from}.{timestamp_ms}.{sequence}.bak"));
        if backup_slot_is_free(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(error(format!(
        "could not allocate a free backup slot for {}",
        path.display()
    )))
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path, progress: &MigrationProgress) -> Result<()> {
    if let Some(parent) = path.parent() {
        let _lease = progress.lease(0);
        File::open(parent)
            .map_err(error)?
            .sync_all()
            .map_err(error)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path, _progress: &MigrationProgress) -> Result<()> {
    Ok(())
}

struct StagingCleanup {
    staging_v61: PathBuf,
    staging_v62: PathBuf,
    commit_file: PathBuf,
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        remove_sqlite_files(&self.staging_v61);
        if !self.commit_file.exists() {
            remove_sqlite_files(&self.staging_v62);
        }
    }
}

fn copy_table_verbatim(
    src: &Connection,
    dest: &Connection,
    table: &str,
    progress: &MigrationProgress,
) -> Result<u64> {
    let mut select = src
        .prepare(&format!("SELECT * FROM \"{table}\""))
        .map_err(error)?;
    let columns = select.column_count();
    let placeholders = vec!["?"; columns].join(",");
    let mut insert = dest
        .prepare(&format!("INSERT INTO \"{table}\" VALUES ({placeholders})"))
        .map_err(error)?;
    let mut rows = select.query([]).map_err(error)?;
    let mut copied = 0u64;
    let mut heartbeat = CopyHeartbeat::new(progress);
    while let Some(row) = rows.next().map_err(error)? {
        let mut values = Vec::with_capacity(columns);
        let mut row_bytes = 0usize;
        for index in 0..columns {
            let value: SqlValue = row.get(index).map_err(error)?;
            row_bytes += match &value {
                SqlValue::Text(text) => text.len(),
                SqlValue::Blob(blob) => blob.len(),
                _ => 8,
            };
            values.push(value);
        }
        insert.execute(params_from_iter(&values)).map_err(error)?;
        heartbeat.row(row_bytes)?;
        copied += 1;
    }
    Ok(copied)
}

fn copy_content(src: &Connection, dest: &Connection, progress: &MigrationProgress) -> Result<u64> {
    let mut select = src
        .prepare("SELECT session_id, hash, kind, body FROM timeline_content")
        .map_err(error)?;
    let mut insert = dest
        .prepare(
            "INSERT INTO timeline_content(session_id, hash, kind, body) VALUES (?1, ?2, ?3, ?4)",
        )
        .map_err(error)?;
    let mut rows = select.query([]).map_err(error)?;
    let mut copied = 0u64;
    let mut heartbeat = CopyHeartbeat::new(progress);
    while let Some(row) = rows.next().map_err(error)? {
        let session: String = row.get(0).map_err(error)?;
        let hash_hex: String = row.get(1).map_err(error)?;
        let kind: String = row.get(2).map_err(error)?;
        let body: String = row.get(3).map_err(error)?;
        let hash = decode_hex32(&hash_hex)?;
        let body_bytes = body.len();
        insert
            .execute(params![session, &hash[..], kind, body])
            .map_err(error)?;
        heartbeat.row(body_bytes)?;
        copied += 1;
    }
    Ok(copied)
}

fn copy_arrays(src: &Connection, dest: &Connection, progress: &MigrationProgress) -> Result<u64> {
    let mut select = src
        .prepare(
            "SELECT session_id, array_id, element_index, content_ref, array_length \
             FROM timeline_array_elements",
        )
        .map_err(error)?;
    let mut insert = dest
        .prepare(
            "INSERT INTO timeline_array_elements(session_id, array_id, element_index, content_ref, array_length) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .map_err(error)?;
    let mut rows = select.query([]).map_err(error)?;
    let mut copied = 0u64;
    let mut heartbeat = CopyHeartbeat::new(progress);
    while let Some(row) = rows.next().map_err(error)? {
        let session: String = row.get(0).map_err(error)?;
        let array_hex: String = row.get(1).map_err(error)?;
        let element_index: i64 = row.get(2).map_err(error)?;
        let content_hex: String = row.get(3).map_err(error)?;
        let array_length: Option<i64> = row.get(4).map_err(error)?;
        let array_id = decode_hex32(&array_hex)?;
        let content_ref = decode_hex32(&content_hex)?;
        insert
            .execute(params![
                session,
                &array_id[..],
                element_index,
                &content_ref[..],
                array_length
            ])
            .map_err(error)?;
        heartbeat.row(128)?;
        copied += 1;
    }
    Ok(copied)
}

fn copy_events(src: &Connection, dest: &Connection, progress: &MigrationProgress) -> Result<u64> {
    let mut select = src
        .prepare(
            "SELECT session_id, branch_id, sequence, last_sequence, kind, body, event_id, context_render, context_state \
             FROM timeline_events ORDER BY session_id, branch_id, sequence",
        )
        .map_err(error)?;
    let mut rows = select.query([]).map_err(error)?;
    let mut copied = 0u64;
    let mut heartbeat = CopyHeartbeat::new(progress);
    while let Some(row) = rows.next().map_err(error)? {
        let session: String = row.get(0).map_err(error)?;
        let branch: String = row.get(1).map_err(error)?;
        let sequence = read_sequence(row, 2).map_err(error)?;
        let last_sequence = read_sequence(row, 3).map_err(error)?;
        let kind: String = row.get(4).map_err(error)?;
        let body: String = row.get(5).map_err(error)?;
        let legacy_id: Option<String> = row.get(6).map_err(error)?;
        let render: i64 = row.get(7).map_err(error)?;
        let state: i64 = row.get(8).map_err(error)?;
        let parsed: Row = serde_json::from_str(&body).map_err(error)?;
        let mut cols = EventColumns::from_row(&kind, &parsed)?;
        if cols.event_id.is_none()
            && let Some(id) = legacy_id
        {
            let (uuid_id, bytes) = encode_event_id(&id);
            cols.uuid_id = uuid_id;
            cols.event_id = Some(bytes);
        }
        let batch_end = cols.batch_end.max(last_sequence);
        insert_timeline_event_row(
            dest,
            &session,
            &branch,
            sequence,
            last_sequence,
            batch_end,
            &kind,
            &body,
            (render != 0, state != 0),
            &cols,
        )?;
        heartbeat.row(body.len())?;
        copied += 1;
    }
    Ok(copied)
}

fn copy_snapshots(
    src: &Connection,
    dest: &Connection,
    progress: &MigrationProgress,
) -> Result<u64> {
    let mut select = src
        .prepare(
            "SELECT session_id, branch_id, sequence, interpreter, event_id, state \
             FROM timeline_snapshots",
        )
        .map_err(error)?;
    let mut insert = dest
        .prepare(
            "INSERT INTO timeline_snapshots(session_id, branch_id, sequence, interpreter, uuid_id, event_id, state) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(error)?;
    let mut rows = select.query([]).map_err(error)?;
    let mut copied = 0u64;
    let mut heartbeat = CopyHeartbeat::new(progress);
    while let Some(row) = rows.next().map_err(error)? {
        let session: String = row.get(0).map_err(error)?;
        let branch: String = row.get(1).map_err(error)?;
        let sequence = read_sequence(row, 2).map_err(error)?;
        let interpreter: String = row.get(3).map_err(error)?;
        let event_id: String = row.get(4).map_err(error)?;
        let state: String = row.get(5).map_err(error)?;
        let (uuid_id, bytes) = encode_event_id(&event_id);
        let state_bytes = state.len();
        insert
            .execute(params![
                session,
                branch,
                sql_sequence(sequence)?,
                interpreter,
                uuid_id,
                bytes,
                state
            ])
            .map_err(error)?;
        heartbeat.row(state_bytes)?;
        copied += 1;
    }
    Ok(copied)
}

fn copy_or_rebuild_output_ids(
    src: &Connection,
    dest: &Connection,
    from: u32,
    progress: &MigrationProgress,
) -> Result<()> {
    if from >= 40 {
        let mut select = src
            .prepare(
                "SELECT session_id, event_id, branch_id, physical_sequence, logical_sequence \
                 FROM timeline_output_ids",
            )
            .map_err(error)?;
        let mut insert = dest
            .prepare(
                "INSERT INTO timeline_output_ids(session_id, uuid_id, event_id, branch_id, physical_sequence, logical_sequence) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(error)?;
        let mut rows = select.query([]).map_err(error)?;
        let mut heartbeat = CopyHeartbeat::new(progress);
        while let Some(row) = rows.next().map_err(error)? {
            let session: String = row.get(0).map_err(error)?;
            let event_id: String = row.get(1).map_err(error)?;
            let branch: String = row.get(2).map_err(error)?;
            let physical = read_sequence(row, 3).map_err(error)?;
            let logical = read_sequence(row, 4).map_err(error)?;
            let (uuid_id, bytes) = encode_event_id(&event_id);
            insert
                .execute(params![
                    session,
                    uuid_id,
                    bytes,
                    branch,
                    sql_sequence(physical)?,
                    sql_sequence(logical)?
                ])
                .map_err(error)?;
            heartbeat.row(64)?;
        }
    } else {
        let mut select = dest
            .prepare(
                "SELECT session_id, branch_id, sequence, kind, body \
                 FROM timeline_events WHERE kind IN ('step/text', 'step/thinking') \
                 ORDER BY session_id, branch_id, sequence",
            )
            .map_err(error)?;
        let mut rows = select.query([]).map_err(error)?;
        let mut heartbeat = CopyHeartbeat::new(progress);
        while let Some(row) = rows.next().map_err(error)? {
            let session: String = row.get(0).map_err(error)?;
            let branch: String = row.get(1).map_err(error)?;
            let physical = read_sequence(row, 2).map_err(error)?;
            let kind: String = row.get(3).map_err(error)?;
            let body: String = row.get(4).map_err(error)?;
            if output_row(&kind) {
                identities::row(dest, &session, &branch, physical, &body, u64::MAX)?;
            }
            heartbeat.row(body.len())?;
        }
    }
    Ok(())
}

fn table_count(connection: &Connection, table: &str) -> Result<u64> {
    let count: i64 = connection
        .query_row(&format!("SELECT count(*) FROM \"{table}\""), [], |row| {
            row.get(0)
        })
        .map_err(error)?;
    u64::try_from(count).map_err(error)
}

pub fn migrate_store(path: PathBuf) -> Result<MigratedStore> {
    migrate_store_locked(path, None)
}

#[cfg(feature = "testing")]
pub fn migrate_store_prepare_with_fault(
    path: PathBuf,
    fault: Option<fn(&str) -> Result<()>>,
    progress: Option<ExternalProgress>,
) -> Result<()> {
    let path = resolve_database_path(path)?;
    let _lease = match try_lock_database(&path)? {
        Ok(lease) => lease,
        Err(()) => {
            return Err(owned_database_error(&path, upgrade_note(&path)));
        }
    };
    let progress = MigrationProgress::new(progress);
    let prepared = prepare_store_with_progress(&path, OfflineMigration::Allow, fault, &progress)?;
    drop(prepared.heartbeat);
    Ok(())
}

fn migrate_store_locked(
    path: PathBuf,
    fault: Option<fn(&str) -> Result<()>>,
) -> Result<MigratedStore> {
    let path = resolve_database_path(path)?;
    let _lease = match try_lock_database(&path)? {
        Ok(lease) => lease,
        Err(()) => {
            return Err(owned_database_error(&path, upgrade_note(&path)));
        }
    };
    let progress = MigrationProgress::new(None);
    let mut active_cutover = None;
    let (migrated, heartbeat) =
        migrate_store_inner(&path, None, fault, &progress, &mut active_cutover)?;
    drop(heartbeat);
    Ok(migrated)
}

#[cfg(unix)]
fn free_bytes_at(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut encoded = directory.as_os_str().as_bytes().to_vec();
    encoded.push(0);
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(encoded.as_ptr().cast(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    let fragment = if stats.f_frsize == 0 {
        stats.f_bsize
    } else {
        stats.f_frsize
    };
    let block_bytes = u128::from(fragment);
    Some(u64::try_from(u128::from(stats.f_bavail) * block_bytes).unwrap_or(u64::MAX))
}

#[cfg(not(unix))]
fn free_bytes_at(_path: &Path) -> Option<u64> {
    None
}

fn required_migration_bytes(from: u32, before_bytes: u64) -> u64 {
    let staged_copies = if from < LEGACY_V61_FORMAT { 2 } else { 1 };
    before_bytes.saturating_mul(staged_copies + 1)
}

fn require_migration_space(path: &Path, from: u32, before_bytes: u64) -> Result<()> {
    let Some(free) = free_bytes_at(path) else {
        return Ok(());
    };
    let needed = required_migration_bytes(from, before_bytes);
    if free >= needed {
        return Ok(());
    }
    Err(error(format!(
        "migrating the store at {} needs about {} of free disk space for the staged copy and the backup, but only {} is available; free space and run `dimcode daemon migrate`, or move the store to a larger volume",
        path.display(),
        display_bytes(needed),
        display_bytes(free)
    )))
}

fn display_bytes(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes.div_ceil(MIB))
    }
}

fn format_needing_offline_migration(path: &Path) -> Result<Option<u32>> {
    if !path.is_file() {
        return Ok(None);
    }
    let probe = super::encryption::open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    probe.busy_timeout(Duration::from_secs(5)).map_err(error)?;
    functions(&probe)?;
    probe.execute_batch("BEGIN").map_err(error)?;
    let actual = schema(&probe)?;
    if actual.is_empty() {
        let _ = probe.execute_batch("COMMIT");
        probe.close().map_err(|(_, failure)| error(failure))?;
        return Ok(None);
    }
    let stored_markers = markers(&probe).unwrap_or_default();
    let version = known_format(&actual, single_marker(&stored_markers));
    let _ = probe.execute_batch("COMMIT");
    probe.close().map_err(|(_, failure)| error(failure))?;
    let Some(version) = version else {
        return Ok(None);
    };
    if version == FORMAT
        || version >= FORMAT_BEFORE_CONTENT_COMPRESSION
        || stored_markers != [i64::from(version)]
    {
        return Ok(None);
    }
    Ok(Some(version))
}

fn migration_fault_point(fault: Option<fn(&str) -> Result<()>>, stage: &'static str) -> Result<()> {
    #[cfg(debug_assertions)]
    if std::env::var("DIM_TEST_MIGRATION_STALL_AT").ok().as_deref() == Some(stage) {
        eprintln!("dim-test-migration-stall: reached {stage}");
        std::thread::park();
    }
    if let Some(fault) = fault {
        fault(stage)?;
    }
    Ok(())
}

pub(super) struct PreparedStore {
    pub(super) migrated: bool,
    pub(super) heartbeat: Option<MigrationHeartbeat>,
}

pub(super) fn prepare_store_with_progress(
    path: &Path,
    offline_migration: OfflineMigration,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
) -> Result<PreparedStore> {
    let pending = has_pending_cutover(path);
    let from = if pending {
        None
    } else {
        format_needing_offline_migration(path)?
    };
    if !pending && from.is_none() {
        return Ok(PreparedStore {
            migrated: false,
            heartbeat: None,
        });
    }
    if let Some(from) = from
        && !matches!(offline_migration, OfflineMigration::Allow)
        && !matches!(offline_migration, OfflineMigration::ConfirmedFrom(confirmed) if from == confirmed)
    {
        let bytes = store_bytes(path);
        super::sqlite::write_startup_failure(
            path,
            super::sqlite::StartupFailure::MigrationRequired {
                from,
                bytes,
                free_bytes_needed: required_migration_bytes(from, bytes),
            },
        );
        return Err(error("offline migration requires confirmation"));
    }
    let mut active_cutover = None;
    match migrate_store_inner(path, None, fault, progress, &mut active_cutover) {
        Ok((_, heartbeat)) => Ok(PreparedStore {
            migrated: true,
            heartbeat,
        }),
        Err(failure) => {
            let (from, backup) = match active_cutover {
                Some(cutover) => {
                    let backup = cutover.backup.is_file().then_some(cutover.backup);
                    (backup.is_some().then_some(cutover.from), backup)
                }
                None => (from, None),
            };
            super::sqlite::write_startup_failure(
                path,
                super::sqlite::StartupFailure::MigrationFailed {
                    detail: failure.to_string(),
                    from,
                    backup,
                },
            );
            Err(failure)
        }
    }
}

fn migrate_store_inner(
    path: &Path,
    session_store_id: Option<&str>,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
    active_cutover: &mut Option<PendingCutover>,
) -> Result<(MigratedStore, Option<MigrationHeartbeat>)> {
    super::binding::needs_binding(path, session_store_id)?;
    migrate_store_run(path, fault, progress, active_cutover)
        .map_err(|failure| progress.interrupted(failure))
}

fn migrate_store_run(
    path: &Path,
    fault: Option<fn(&str) -> Result<()>>,
    progress: &MigrationProgress,
    active_cutover: &mut Option<PendingCutover>,
) -> Result<(MigratedStore, Option<MigrationHeartbeat>)> {
    progress.cancel().checkpoint()?;

    if let Some(pending) = read_pending_cutover(path)? {
        *active_cutover = Some(pending.clone());
        progress.set_cutover_pending(true);
        let heartbeat = MigrationHeartbeat::start_at(path, pending.from, UpgradeStage::Verify);
        let migrated = finish_cutover(path, &pending, fault, progress)?;
        return Ok((migrated, Some(heartbeat)));
    }
    if !path.is_file() {
        return Err(error(format!("No dimcode database at {}", path.display())));
    }

    let before_bytes = store_bytes(path);
    let (from, source_fk_violations) = {
        let mut source = super::encryption::open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        progress.watch(&mut source)?;
        source.busy_timeout(Duration::from_secs(5)).map_err(error)?;
        functions(&source)?;
        source.execute_batch("BEGIN").map_err(error)?;
        let actual = schema(&source)?;
        let stored_markers = markers(&source).unwrap_or_default();
        let unsupported = || {
            error(format!(
                "unsupported Timeline storage format at {}; the database was not changed",
                path.display()
            ))
        };
        let from = known_format(&actual, single_marker(&stored_markers)).ok_or_else(unsupported)?;
        if stored_markers != [i64::from(from)] {
            return Err(unsupported());
        }
        if from == FORMAT {
            let _ = source.execute_batch("COMMIT");
            source.close().map_err(|(_, failure)| error(failure))?;
            return Ok((
                MigratedStore {
                    from: FORMAT,
                    to: FORMAT,
                    before_bytes,
                    after_bytes: before_bytes,
                    backup: None,
                },
                None,
            ));
        }
        let fk = {
            let _lease = progress.lease(store_bytes(path));
            violations(&source)?
        };
        let _ = source.execute_batch("COMMIT");
        source.close().map_err(|(_, failure)| error(failure))?;
        (from, fk)
    };

    if from >= FORMAT_BEFORE_CONTENT_COMPRESSION {
        let mut upgraded = super::encryption::open_default(path)?;
        progress.watch(&mut upgraded)?;
        functions(&upgraded)?;
        upgraded
            .busy_timeout(Duration::from_secs(5))
            .map_err(error)?;
        upgraded.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
        upgrade_additive_format_in_place(&upgraded, from)?;
        {
            let _lease = progress.lease(store_bytes(path));
            upgraded.execute_batch("COMMIT").map_err(error)?;
        }
        if known_format(&schema(&upgraded)?, Some(i64::from(FORMAT))) != Some(FORMAT) {
            return Err(error(
                "in-place migrated native store has an unexpected schema",
            ));
        }
        {
            let _lease = progress.lease(store_bytes(path));
            let _ = upgraded.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
        }
        upgraded.close().map_err(|(_, failure)| error(failure))?;
        return Ok((
            MigratedStore {
                from,
                to: FORMAT,
                before_bytes,
                after_bytes: store_bytes(path),
                backup: None,
            },
            None,
        ));
    }

    let staging_v61 = sibling_with_suffix(path, ".migrate-v61");
    let staging_v62 = sibling_with_suffix(path, ".migrate-staging");
    let commit_file = commit_path(path);
    remove_sqlite_files(&staging_v61);
    remove_sqlite_files(&staging_v62);
    let _cleanup = StagingCleanup {
        staging_v61: staging_v61.clone(),
        staging_v62: staging_v62.clone(),
        commit_file,
    };

    require_migration_space(path, from, before_bytes)?;
    let heartbeat = MigrationHeartbeat::start(path, from);

    let v61_source_path = if from < LEGACY_V61_FORMAT {
        copy_staging_and_sync(path, &staging_v61, progress)?;
        let source_wal = wal_path(path);
        if source_wal.is_file() {
            copy_staging_and_sync(&source_wal, &wal_path(&staging_v61), progress)?;
        }
        let mut staged = super::encryption::open_default(&staging_v61)?;
        progress.watch(&mut staged)?;
        functions(&staged)?;
        staged.busy_timeout(Duration::from_secs(5)).map_err(error)?;
        staged
            .pragma_update(None, "foreign_keys", false)
            .map_err(error)?;
        staged.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
        let actual = schema(&staged)?;
        {
            let _lease = progress.lease(store_bytes(&staging_v61));
            upgrade_legacy_to_v61(&staged, &actual, from, path)?;
        }
        {
            let _lease = progress.lease(store_bytes(&staging_v61));
            staged.execute_batch("COMMIT").map_err(error)?;
        }
        {
            let _lease = progress.lease(store_bytes(&staging_v61));
            let _ = staged.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
        }
        staged.close().map_err(|(_, failure)| error(failure))?;
        staging_v61.as_path()
    } else {
        path
    };

    let mut dest = super::encryption::open_default(&staging_v62)?;
    progress.watch(&mut dest)?;
    functions(&dest)?;
    dest.busy_timeout(Duration::from_secs(5)).map_err(error)?;
    dest.pragma_update(None, "journal_mode", "OFF")
        .map_err(error)?;
    dest.pragma_update(None, "synchronous", "OFF")
        .map_err(error)?;
    dest.pragma_update(None, "foreign_keys", false)
        .map_err(error)?;
    dest.pragma_update(None, "cache_size", -16384)
        .map_err(error)?;
    dest.pragma_update(None, "temp_store", "MEMORY")
        .map_err(error)?;

    let all_schema: Vec<(&str, &str)> = SCHEMA
        .iter()
        .chain(text::SCHEMA)
        .chain(members::SCHEMA)
        .chain(members::INDEXES)
        .chain(arrays::SCHEMA)
        .chain(identities::SCHEMA)
        .copied()
        .collect();

    for (_, sql) in all_schema
        .iter()
        .filter(|(_, sql)| sql.starts_with("CREATE TABLE "))
    {
        dest.execute_batch(sql).map_err(error)?;
    }
    dest.execute("INSERT INTO agent_store_format VALUES (?1)", [FORMAT])
        .map_err(error)?;

    let (events_copied, content_copied, arrays_copied, snapshots_copied) = {
        let mut src = super::encryption::open_connection(v61_source_path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        progress.watch(&mut src)?;
        src.busy_timeout(Duration::from_secs(5)).map_err(error)?;
        functions(&src)?;
        src.execute_batch("BEGIN").map_err(error)?;

        dest.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
        for (name, sql) in &all_schema {
            if sql.starts_with("CREATE TABLE ") && !TRANSFORMED_TABLES.contains(name) {
                copy_table_verbatim(&src, &dest, name, progress)?;
            }
        }
        let content_copied = copy_content(&src, &dest, progress)?;
        let arrays_copied = copy_arrays(&src, &dest, progress)?;
        let events_copied = copy_events(&src, &dest, progress)?;
        let snapshots_copied = copy_snapshots(&src, &dest, progress)?;
        copy_or_rebuild_output_ids(&src, &dest, from, progress)?;
        {
            let _lease = progress.lease(store_bytes(&staging_v62));
            dest.execute_batch("COMMIT").map_err(error)?;
        }

        let _ = src.execute_batch("COMMIT");
        src.close().map_err(|(_, failure)| error(failure))?;
        (
            events_copied,
            content_copied,
            arrays_copied,
            snapshots_copied,
        )
    };

    migration_fault_point(fault, "after_copy")?;
    progress.cancel().checkpoint()?;

    dest.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
    {
        let _lease = progress.lease(store_bytes(&staging_v62));
        for (_, sql) in all_schema
            .iter()
            .filter(|(_, sql)| !sql.starts_with("CREATE TABLE "))
        {
            dest.execute_batch(sql).map_err(error)?;
        }
        for (_, sql) in DERIVED_INDEXES {
            dest.execute_batch(sql).map_err(error)?;
        }
    }
    {
        let _lease = progress.lease(store_bytes(&staging_v62));
        dest.execute_batch("COMMIT").map_err(error)?;
    }

    heartbeat.enter(UpgradeStage::Index);
    dest.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
    text::backfill(&dest, Some(progress))?;
    {
        let _lease = progress.lease(store_bytes(&staging_v62));
        dest.execute_batch("COMMIT").map_err(error)?;
    }

    heartbeat.enter(UpgradeStage::Verify);

    if known_format(&schema(&dest)?, Some(i64::from(FORMAT))) != Some(FORMAT)
        || markers(&dest)? != [i64::from(FORMAT)]
    {
        return Err(error("migrated native store has an unexpected schema"));
    }
    let verify_bytes = store_bytes(&staging_v62);
    let counted = |table: &str| -> Result<u64> {
        let _lease = progress.lease(verify_bytes);
        table_count(&dest, table)
    };
    if counted("timeline_events")? != events_copied
        || counted("timeline_content")? != content_copied
        || counted("timeline_array_elements")? != arrays_copied
        || counted("timeline_snapshots")? != snapshots_copied
    {
        return Err(error(
            "migrated native store row counts disagree with source",
        ));
    }
    let integrity: Vec<String> = {
        let _lease = progress.lease(verify_bytes);
        dest.prepare("PRAGMA integrity_check")
            .map_err(error)
            .and_then(|mut check| {
                check
                    .query_map([], |row| row.get(0))
                    .map_err(error)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(error)
            })?
    };
    if integrity != ["ok"] {
        return Err(error(format!(
            "migrated native store failed integrity_check: {}",
            integrity.join("; ")
        )));
    }
    let dest_violations = {
        let _lease = progress.lease(verify_bytes);
        violations(&dest)?
    };
    if let Some((table, parent, before, after)) = grew(dest_violations, &source_fk_violations) {
        return Err(error(format!(
            "the migrated store for {} holds {after} rows of {table} that name no {parent}, against {before} before migration; the database was preserved",
            path.display()
        )));
    }
    {
        let _lease = progress.lease(verify_bytes);
        reclaim::verify_all_sessions(&dest)?;
    }
    for (table, where_clause) in [
        ("timeline_events", "WHERE event_id IS NOT NULL"),
        ("timeline_snapshots", ""),
        ("timeline_output_ids", ""),
    ] {
        let bad: i64 = {
            let _lease = progress.lease(verify_bytes);
            dest.query_row(
                &format!(
                    "SELECT count(*) FROM {table} {where_clause} {}",
                    if where_clause.is_empty() {
                        "WHERE compact_decode_id(uuid_id, event_id) IS NULL"
                    } else {
                        "AND compact_decode_id(uuid_id, event_id) IS NULL"
                    }
                ),
                [],
                |row| row.get(0),
            )
            .map_err(error)?
        };
        if bad != 0 {
            return Err(error(format!(
                "migrated {table} contains {bad} undecodable binary event_id rows"
            )));
        }
    }

    dest.flush_prepared_statement_cache();
    {
        let _lease = progress.lease(verify_bytes);
        dest.pragma_update(None, "journal_mode", "WAL")
            .map_err(error)?;
        dest.pragma_update(None, "synchronous", "FULL")
            .map_err(error)?;
        dest.pragma_update(None, "wal_autocheckpoint", 0)
            .map_err(error)?;
        dest.pragma_update(None, "journal_size_limit", WAL_LIMIT_BYTES)
            .map_err(error)?;
        dest.pragma_update(None, "foreign_keys", true)
            .map_err(error)?;
        #[cfg(target_os = "macos")]
        dest.pragma_update(None, "fullfsync", true).map_err(error)?;
        dest.close().map_err(|(_, failure)| error(failure))?;
    }

    sync_file(&staging_v62, progress)?;
    let _ = std::fs::remove_file(wal_path(&staging_v62));
    let _ = std::fs::remove_file(shm_path(&staging_v62));

    let staging_sha256 = file_sha256(&staging_v62, progress)?;

    migration_fault_point(fault, "before_swap")?;
    progress.cancel().checkpoint()?;

    let backup_path = create_backup_for_migration(path, from, fault, progress)?;

    let pending = PendingCutover {
        from,
        to: FORMAT,
        before_bytes,
        backup: backup_path,
        staging_sha256,
    };
    write_pending_cutover(path, &pending, progress, active_cutover)?;
    migration_fault_point(fault, "after_commit_marker")?;

    let migrated = finish_cutover(path, &pending, fault, progress)?;
    Ok((migrated, Some(heartbeat)))
}

#[cfg(test)]
#[test]
fn the_migration_heartbeat_reports_progress_until_the_migration_finishes() {
    use std::time::Instant;

    let directory = std::env::temp_dir().join(format!("dim-heartbeat-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("dimcode.sqlite");
    let note = startup_note_path(&path);
    let prefix = format!("store-upgrade from=61 to={FORMAT} progress=");
    let counter = || {
        std::fs::read_to_string(&note).ok().and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix.as_str()))
                .and_then(|rest| rest.split_once(' '))
                .and_then(|(counter, _)| counter.parse::<u64>().ok())
        })
    };

    let heartbeat = MigrationHeartbeat::start(&path, 61);
    std::thread::sleep(HEARTBEAT_INTERVAL);
    heartbeat.enter(UpgradeStage::Index);

    let mut first = None;
    let mut advanced = false;
    let deadline = Instant::now() + HEARTBEAT_INTERVAL * 4;
    let mut stages = Vec::new();
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&note)
            && let Some(line) = text.lines().find(|line| line.starts_with("store-upgrade "))
        {
            stages.push(line.to_owned());
        }
        if let Some(current) = counter() {
            let start = *first.get_or_insert(current);
            advanced |= current > start;
        }
        std::thread::sleep(HEARTBEAT_INTERVAL / 4);
    }
    assert!(advanced, "the heartbeat must keep advancing the counter");
    assert!(
        stages.iter().any(|line| line.ends_with("stage=index")),
        "the heartbeat must report the stage the migration entered: {stages:?}"
    );

    drop(heartbeat);
    assert!(
        !note.exists(),
        "dropping MigrationHeartbeat must retire the shared startup progress note"
    );
    std::thread::sleep(HEARTBEAT_INTERVAL * 2);
    assert!(
        !note.exists(),
        "a retired migration heartbeat must not write any further progress notes"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

#[cfg(test)]
#[test]
fn a_watched_connection_reports_progress_while_sqlite_works() {
    let external = ExternalProgress::testing();
    let progress = MigrationProgress::new(Some(external.clone()));
    let mut connection = Connection::open_in_memory().unwrap();
    progress.watch(&mut connection).unwrap();
    assert_eq!(
        external.last(),
        None,
        "a connection that has not run anything must not report progress"
    );

    let heavy_query = "WITH RECURSIVE count(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM count WHERE x < 200000) SELECT count(*) FROM count;";
    connection.execute_batch(heavy_query).unwrap();
    assert!(
        external.last().is_some(),
        "a long running statement must renew the watchdog through the progress handler"
    );

    progress.unwatch(&mut connection).unwrap();
    let settled = external.last();
    connection.execute_batch(heavy_query).unwrap();
    assert_eq!(
        external.last(),
        settled,
        "an unwatched connection must stop reporting progress"
    );
}

#[cfg(test)]
#[test]
fn copy_and_sync_reports_progress_and_preserves_the_copy() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    let contents: Vec<u8> = (0..256 * 1024u32)
        .map(|index| (index % 251) as u8)
        .collect();
    std::fs::write(&source, &contents).unwrap();
    let external = ExternalProgress::testing();
    let progress = MigrationProgress::new(Some(external.clone()));

    let destination = directory.path().join("destination.bin");
    assert!(matches!(
        copy_new_file(&source, &destination, true, &progress).unwrap(),
        BackupCopyOutcome::Created
    ));

    assert!(
        external.last().is_some(),
        "copying a file must renew the watchdog through its lease"
    );
    assert_eq!(
        std::fs::read(&destination).unwrap(),
        contents,
        "the copy must be byte identical"
    );
}

#[cfg(test)]
#[test]
fn choose_backup_path_skips_occupied_sidecars_and_timestamp_collisions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let timestamp_ms = 1_700_000_000_000u64;

    assert_eq!(
        choose_backup_path_with_timestamp(&path, 61, timestamp_ms).unwrap(),
        sibling_with_suffix(&path, ".v61.bak")
    );

    let default_wal = sibling_with_suffix(&path, ".v61.bak-wal");
    std::fs::write(&default_wal, b"existing-wal").unwrap();
    assert_eq!(
        choose_backup_path_with_timestamp(&path, 61, timestamp_ms).unwrap(),
        sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.bak"))
    );

    std::fs::remove_file(&default_wal).unwrap();
    let default_shm = sibling_with_suffix(&path, ".v61.bak-shm");
    std::fs::write(&default_shm, b"existing-shm").unwrap();
    assert_eq!(
        choose_backup_path_with_timestamp(&path, 61, timestamp_ms).unwrap(),
        sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.bak"))
    );

    let stamped_wal = sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.bak-wal"));
    let first_seq_shm = sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.1.bak-shm"));
    std::fs::write(&stamped_wal, b"stamped-wal").unwrap();
    std::fs::write(&first_seq_shm, b"seq1-shm").unwrap();
    assert_eq!(
        choose_backup_path_with_timestamp(&path, 61, timestamp_ms).unwrap(),
        sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.2.bak"))
    );

    #[cfg(unix)]
    {
        std::fs::remove_file(&default_shm).unwrap();
        let dangling = directory.path().join("missing-target");
        std::os::unix::fs::symlink(&dangling, &default_wal).unwrap();
        assert_eq!(
            choose_backup_path_with_timestamp(&path, 61, timestamp_ms).unwrap(),
            sibling_with_suffix(&path, &format!(".v61.{timestamp_ms}.2.bak"))
        );
        assert!(
            std::fs::symlink_metadata(&default_wal).is_ok(),
            "slot selection must not delete a pre-existing dangling symlink"
        );
    }
}

#[cfg(test)]
#[test]
fn copy_and_sync_backup_preserves_readonly_and_refuses_to_overwrite() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    std::fs::write(&source, b"readonly-source-bytes").unwrap();
    let mut readonly = std::fs::metadata(&source).unwrap().permissions();
    readonly.set_readonly(true);
    std::fs::set_permissions(&source, readonly).unwrap();

    let progress = MigrationProgress::new(None);
    let backup = directory.path().join("backup.bin");
    assert!(matches!(
        copy_new_file(&source, &backup, true, &progress).unwrap(),
        BackupCopyOutcome::Created
    ));
    assert_eq!(std::fs::read(&backup).unwrap(), b"readonly-source-bytes");
    assert!(
        std::fs::metadata(&source).unwrap().permissions().readonly(),
        "copying must not alter source read-only attributes"
    );
    assert!(
        std::fs::metadata(&backup).unwrap().permissions().readonly(),
        "backup copy must preserve read-only attributes"
    );

    let staging = directory.path().join("staging.bin");
    copy_staging_and_sync(&source, &staging, &progress).unwrap();
    assert!(
        !std::fs::metadata(&staging)
            .unwrap()
            .permissions()
            .readonly(),
        "staging copy must be writable for subsequent SQLite upgrade"
    );

    let occupied = directory.path().join("occupied.bin");
    std::fs::write(&occupied, b"pre-existing-bytes").unwrap();
    assert!(
        matches!(
            copy_new_file(&source, &occupied, true, &progress).unwrap(),
            BackupCopyOutcome::AlreadyExists
        ),
        "backup copy must atomically refuse to overwrite an existing file"
    );
    assert_eq!(
        std::fs::read(&occupied).unwrap(),
        b"pre-existing-bytes",
        "pre-existing file contents must stay intact"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    {
        clear_readonly_on_regular_file(&source).unwrap();
        clear_readonly_on_regular_file(&backup).unwrap();
    }
}

#[cfg(test)]
#[test]
fn remove_owned_temp_file_unlinks_symlink_without_changing_readonly_target() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("readonly-target.sqlite");
        std::fs::write(&target, b"preserve-readonly-target").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444)).unwrap();

        let staging_link = directory.path().join("dimcode.sqlite.migrate-v61");
        let old_link = directory.path().join("dimcode.sqlite.migrate-old");
        std::os::unix::fs::symlink(&target, &staging_link).unwrap();
        std::os::unix::fs::symlink(&target, &old_link).unwrap();

        remove_sqlite_files(&staging_link);
        remove_owned_temp_file(&old_link);

        assert!(
            std::fs::symlink_metadata(&staging_link).is_err(),
            "stale staging symlink must be unlinked"
        );
        assert!(
            std::fs::symlink_metadata(&old_link).is_err(),
            "stale .migrate-old symlink must be unlinked"
        );
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"preserve-readonly-target",
            "unlinking a stale symlink must not alter the target file's bytes"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o444,
            "unlinking a stale symlink must not make a read-only target writable"
        );
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(test)]
#[test]
fn remove_owned_temp_file_unlinks_hard_link_without_changing_readonly_target() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("readonly-hardlink-target.sqlite");
    std::fs::write(&target, b"preserve-readonly-hardlink-target").unwrap();
    let mut readonly = std::fs::metadata(&target).unwrap().permissions();
    readonly.set_readonly(true);
    std::fs::set_permissions(&target, readonly).unwrap();

    let staging_link = directory.path().join("dimcode.sqlite.migrate-v61");
    let staging_wal_link = wal_path(&staging_link);
    let old_link = directory.path().join("dimcode.sqlite.migrate-old");
    std::fs::hard_link(&target, &staging_link).unwrap();
    std::fs::hard_link(&target, &staging_wal_link).unwrap();
    std::fs::hard_link(&target, &old_link).unwrap();

    remove_sqlite_files(&staging_link);
    remove_owned_temp_file(&old_link);

    assert!(
        std::fs::symlink_metadata(&staging_link).is_err(),
        "stale staging hard link must be unlinked"
    );
    assert!(
        std::fs::symlink_metadata(&staging_wal_link).is_err(),
        "stale staging WAL hard link must be unlinked"
    );
    assert!(
        std::fs::symlink_metadata(&old_link).is_err(),
        "stale .migrate-old hard link must be unlinked"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"preserve-readonly-hardlink-target",
        "unlinking hard links must leave the surviving file's bytes intact"
    );
    assert!(
        std::fs::metadata(&target).unwrap().permissions().readonly(),
        "unlinking hard links must keep the surviving file's read-only metadata"
    );
    let root_user = {
        #[cfg(unix)]
        {
            // SAFETY: geteuid reads process credentials with no preconditions.
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    if !root_user {
        let open_write = std::fs::OpenOptions::new().write(true).open(&target);
        assert!(
            matches!(
                open_write,
                Err(ref failure) if failure.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "surviving linked file must stay effectively read-only: {open_write:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    clear_readonly_on_regular_file(&target).unwrap();
}

#[cfg(all(test, unix))]
#[test]
fn copy_new_file_keeps_private_permissions_during_copy_after_interruption_and_on_completion() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let payload = vec![0x5au8; 128 * 1024];
    let private_source = directory.path().join("private.sqlite");
    std::fs::write(&private_source, &payload).unwrap();
    std::fs::set_permissions(&private_source, std::fs::Permissions::from_mode(0o600)).unwrap();

    let readonly_source = directory.path().join("readonly.sqlite");
    std::fs::write(&readonly_source, &payload).unwrap();
    std::fs::set_permissions(&readonly_source, std::fs::Permissions::from_mode(0o400)).unwrap();

    let wide_source = directory.path().join("wide.sqlite");
    std::fs::write(&wide_source, &payload).unwrap();
    std::fs::set_permissions(&wide_source, std::fs::Permissions::from_mode(0o644)).unwrap();

    let progress = MigrationProgress::new(None);
    for (label, source, preserve_readonly, expected_final) in [
        ("staging-private", &private_source, false, 0o600),
        ("staging-readonly", &readonly_source, false, 0o600),
        ("staging-wide", &wide_source, false, 0o600),
        ("backup-private", &private_source, true, 0o600),
        ("backup-readonly", &readonly_source, true, 0o400),
        ("backup-wide", &wide_source, true, 0o600),
    ] {
        let destination = directory.path().join(format!("{label}.out"));
        let mut saw_during = false;
        let mut saw_before_sync = false;
        let mut inspect = |phase: CopyPhase, path: &Path| -> Result<()> {
            let meta = std::fs::symlink_metadata(path).map_err(error)?;
            let mode = meta.permissions().mode() & 0o777;
            match phase {
                CopyPhase::DuringCopy => {
                    saw_during = true;
                    assert!(meta.len() > 0, "{label}: bytes must be written during copy");
                    assert_eq!(
                        mode, 0o600,
                        "{label}: destination must be strictly 0600 while copying bytes"
                    );
                }
                CopyPhase::BeforeSync => {
                    saw_before_sync = true;
                    assert_eq!(
                        mode, expected_final,
                        "{label}: final mode must be applied before sync_all"
                    );
                }
            }
            Ok(())
        };
        assert_eq!(
            copy_new_file_with_hook(
                source,
                &destination,
                preserve_readonly,
                &progress,
                Some(&mut inspect),
            )
            .unwrap(),
            BackupCopyOutcome::Created
        );
        assert!(saw_during, "{label}: must observe permissions during copy");
        assert!(
            saw_before_sync,
            "{label}: must observe final permissions before sync_all"
        );
        assert_eq!(
            std::fs::symlink_metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            expected_final,
            "{label}: completed copy must hold expected final permissions"
        );
        assert_eq!(std::fs::read(&destination).unwrap(), payload);

        let interrupted = directory.path().join(format!("{label}.interrupted"));
        let mut observed_interrupted_mode = None;
        let mut interrupt = |phase: CopyPhase, path: &Path| -> Result<()> {
            if phase == CopyPhase::DuringCopy {
                let mode = std::fs::symlink_metadata(path)
                    .map_err(error)?
                    .permissions()
                    .mode()
                    & 0o777;
                observed_interrupted_mode = Some(mode);
                return Err(error("injected mid-copy interruption"));
            }
            Ok(())
        };
        assert!(
            copy_new_file_with_hook(
                source,
                &interrupted,
                preserve_readonly,
                &progress,
                Some(&mut interrupt),
            )
            .is_err(),
            "{label}: mid-copy interruption must surface an error"
        );
        assert_eq!(
            observed_interrupted_mode,
            Some(0o600),
            "{label}: partial file on disk at interruption must be strictly 0600"
        );
        assert!(
            std::fs::symlink_metadata(&interrupted).is_err(),
            "{label}: interrupted partial copy must be cleaned up"
        );
    }

    std::fs::set_permissions(&readonly_source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let readonly_backup = directory.path().join("backup-readonly.out");
    std::fs::set_permissions(&readonly_backup, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(test)]
#[test]
fn create_backup_for_migration_retries_after_post_selection_db_wal_and_shm_collisions() {
    static HOOK_TARGET: Mutex<Option<(PathBuf, &'static str, &'static [u8])>> = Mutex::new(None);
    static HOOK_FIRED: AtomicBool = AtomicBool::new(false);

    struct ResetHook;
    impl Drop for ResetHook {
        fn drop(&mut self) {
            *HOOK_TARGET.lock().unwrap() = None;
            HOOK_FIRED.store(false, Ordering::SeqCst);
        }
    }

    fn collide_once(stage: &str) -> Result<()> {
        let guard = HOOK_TARGET.lock().unwrap();
        if let Some((path, expected_stage, contents)) = guard.as_ref()
            && stage == *expected_stage
            && !HOOK_FIRED.swap(true, Ordering::SeqCst)
        {
            std::fs::write(path, contents).map_err(error)?;
        }
        Ok(())
    }

    let _reset = ResetHook;
    let progress = MigrationProgress::new(None);

    let db_race_dir = tempfile::tempdir().unwrap();
    let db = db_race_dir.path().join("dimcode.sqlite");
    std::fs::write(&db, b"source-db-bytes").unwrap();
    let default_backup = sibling_with_suffix(&db, ".v61.bak");
    *HOOK_TARGET.lock().unwrap() = Some((
        default_backup.clone(),
        "after_choose_backup",
        b"racing-db-bytes",
    ));
    HOOK_FIRED.store(false, Ordering::SeqCst);
    let chosen = create_backup_for_migration(&db, 61, Some(collide_once), &progress).unwrap();
    assert_ne!(chosen, default_backup);
    assert_eq!(
        std::fs::read(&default_backup).unwrap(),
        b"racing-db-bytes",
        "post-selection DB collision must leave the pre-existing file untouched"
    );
    assert_eq!(std::fs::read(&chosen).unwrap(), b"source-db-bytes");

    let wal_race_dir = tempfile::tempdir().unwrap();
    let db = wal_race_dir.path().join("dimcode.sqlite");
    std::fs::write(&db, b"source-db-with-wal").unwrap();
    std::fs::write(wal_path(&db), b"source-wal-bytes").unwrap();
    let default_backup = sibling_with_suffix(&db, ".v61.bak");
    let default_wal = wal_path(&default_backup);
    *HOOK_TARGET.lock().unwrap() = Some((
        default_wal.clone(),
        "after_backup_db_copy",
        b"racing-wal-bytes",
    ));
    HOOK_FIRED.store(false, Ordering::SeqCst);
    let chosen = create_backup_for_migration(&db, 61, Some(collide_once), &progress).unwrap();
    assert_ne!(chosen, default_backup);
    assert!(
        !default_backup.exists(),
        "abandoned backup DB from a WAL collision must be cleaned up"
    );
    assert_eq!(
        std::fs::read(&default_wal).unwrap(),
        b"racing-wal-bytes",
        "post-selection WAL collision must leave the racing WAL file untouched"
    );
    assert_eq!(std::fs::read(&chosen).unwrap(), b"source-db-with-wal");
    assert_eq!(
        std::fs::read(wal_path(&chosen)).unwrap(),
        b"source-wal-bytes"
    );

    let shm_race_dir = tempfile::tempdir().unwrap();
    let db = shm_race_dir.path().join("dimcode.sqlite");
    std::fs::write(&db, b"source-db-shm-case").unwrap();
    let default_backup = sibling_with_suffix(&db, ".v61.bak");
    let default_shm = shm_path(&default_backup);
    *HOOK_TARGET.lock().unwrap() = Some((
        default_shm.clone(),
        "after_backup_copy",
        b"racing-shm-bytes",
    ));
    HOOK_FIRED.store(false, Ordering::SeqCst);
    let chosen = create_backup_for_migration(&db, 61, Some(collide_once), &progress).unwrap();
    assert_ne!(chosen, default_backup);
    assert!(
        !default_backup.exists(),
        "abandoned backup DB from a late SHM appearance must be cleaned up"
    );
    assert_eq!(
        std::fs::read(&default_shm).unwrap(),
        b"racing-shm-bytes",
        "late SHM file must remain untouched"
    );
    assert_eq!(std::fs::read(&chosen).unwrap(), b"source-db-shm-case");
    assert!(!shm_path(&chosen).exists());

    let exhausted_dir = tempfile::tempdir().unwrap();
    let db = exhausted_dir.path().join("dimcode.sqlite");
    std::fs::write(&db, b"source-db-exhausted").unwrap();
    const FIXED_TS: u64 = 1_700_000_000_000;
    static EXHAUST_DB: Mutex<Option<PathBuf>> = Mutex::new(None);
    fn collide_every_slot(stage: &str) -> Result<()> {
        if stage == "after_choose_backup"
            && let Some(db) = EXHAUST_DB.lock().unwrap().as_ref()
        {
            let next = choose_backup_path_with_timestamp(db, 61, FIXED_TS)?;
            std::fs::write(&next, b"occupied-every-attempt").map_err(error)?;
        }
        Ok(())
    }
    *EXHAUST_DB.lock().unwrap() = Some(db.clone());
    let exhausted = create_backup_for_migration_with_timestamp(
        &db,
        61,
        Some(FIXED_TS),
        Some(collide_every_slot),
        &progress,
    );
    *EXHAUST_DB.lock().unwrap() = None;
    assert!(
        exhausted
            .expect_err("persistent collisions must abort before cutover")
            .to_string()
            .contains("uncontested backup slot")
    );
    assert!(
        !commit_path(&db).exists(),
        "exhausted backup allocation must stop before publishing cutover"
    );
    assert_eq!(
        std::fs::read(sibling_with_suffix(&db, ".v61.bak")).unwrap(),
        b"occupied-every-attempt",
        "colliding backup slot contents must stay intact"
    );
}

#[cfg(test)]
#[test]
fn a_cancelled_migration_aborts_watched_statements_at_once() {
    let progress = MigrationProgress::with_cancel(
        Some(ExternalProgress::testing()),
        MigrationCancel::default(),
    );
    let mut connection = Connection::open_in_memory().unwrap();
    progress.watch(&mut connection).unwrap();

    progress.cancel().cancel();
    let outcome = connection.execute_batch(
        "WITH RECURSIVE count(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM count WHERE x < 100000000) SELECT count(*) FROM count;",
    );
    let failure = outcome.expect_err("a cancelled migration must abort its statements");
    assert!(
        matches!(failure, rusqlite::Error::SqliteFailure(_, _)),
        "the abort must come from sqlite interrupting the statement: {failure:?}"
    );
    assert!(
        progress.cancel().checkpoint().is_err(),
        "a latched cancellation must keep failing later checkpoints"
    );
}

#[cfg(test)]
#[test]
fn copy_and_sync_refuses_to_start_when_already_cancelled() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    let destination = directory.path().join("destination.bin");
    std::fs::write(&source, b"source-bytes").unwrap();

    let cancel = MigrationCancel::default();
    cancel.cancel();
    let progress = MigrationProgress::with_cancel(None, cancel);
    let failure = copy_new_file(&source, &destination, true, &progress)
        .expect_err("a pre-cancelled copy must fail before starting");
    assert!(
        failure.to_string().contains("cancelled"),
        "the failure must report cancellation: {failure}"
    );
    assert!(
        !destination.exists(),
        "a pre-cancelled copy must not create the destination file"
    );
}

#[cfg(test)]
#[test]
fn cancel_does_not_block_on_a_closing_connection_interrupt_lock() {
    let cancel = MigrationCancel::default();
    let progress = MigrationProgress::with_cancel(None, cancel.clone());
    let mut connection = Connection::open_in_memory().unwrap();
    progress.watch(&mut connection).unwrap();

    let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
    struct HoldOnDrop(Arc<(Mutex<(bool, bool)>, std::sync::Condvar)>);
    impl HoldOnDrop {
        fn keep(&self) -> i64 {
            1
        }
    }
    impl Drop for HoldOnDrop {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cv.notify_all();
            while !state.1 {
                state = cv.wait(state).unwrap();
            }
        }
    }
    struct ReleaseOnDrop(Arc<(Mutex<(bool, bool)>, std::sync::Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cv.notify_all();
        }
    }
    let release = ReleaseOnDrop(gate.clone());
    let hold = HoldOnDrop(gate.clone());
    connection
        .create_scalar_function(
            "dim_test_hold_close",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
            move |_| Ok(hold.keep()),
        )
        .unwrap();

    let closer = std::thread::spawn(move || {
        connection.close().unwrap();
    });
    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        while !state.0 {
            state = cv.wait(state).unwrap();
        }
    }

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let cancelling = cancel.clone();
    let caller = std::thread::spawn(move || {
        cancelling.cancel();
        let _ = done_tx.send(());
    });
    let returned = done_rx.recv_timeout(Duration::from_millis(300));
    let latched = cancel.is_cancelled();
    drop(release);
    closer.join().unwrap();
    caller.join().unwrap();

    assert!(
        returned.is_ok(),
        "cancel() must return without waiting on a closing connection's interrupt lock"
    );
    assert!(
        latched,
        "cancel() must latch the cancelled flag immediately"
    );
}

#[cfg(test)]
#[tokio::test]
async fn two_step_replace_cancels_between_renames_and_recovers_on_restart() {
    static BETWEEN_RENAMES_CANCEL: Mutex<Option<MigrationCancel>> = Mutex::new(None);
    static REACHED_BETWEEN_RENAMES: AtomicBool = AtomicBool::new(false);

    struct ResetSlot;
    impl Drop for ResetSlot {
        fn drop(&mut self) {
            *BETWEEN_RENAMES_CANCEL.lock().unwrap() = None;
            REACHED_BETWEEN_RENAMES.store(false, Ordering::SeqCst);
        }
    }

    fn cancel_between_renames(stage: &str) -> Result<()> {
        if stage == "between_renames" {
            REACHED_BETWEEN_RENAMES.store(true, Ordering::SeqCst);
            if let Some(cancel) = BETWEEN_RENAMES_CANCEL.lock().unwrap().as_ref() {
                cancel.cancel();
            }
        }
        Ok(())
    }

    let directory = tempfile::tempdir().unwrap();
    let built = directory.path().join("built.sqlite");
    let seed = super::sqlite::SqliteStorage::open(built.clone()).unwrap();
    seed.close().await.unwrap();

    let path = directory.path().join("dimcode.sqlite");
    let staging = sibling_with_suffix(&path, ".migrate-staging");
    let old_path = sibling_with_suffix(&path, ".migrate-old");
    let backup = sibling_with_suffix(&path, ".v61.bak");
    std::fs::copy(&built, &staging).unwrap();
    let canonical_sentinel = b"pre-cutover-canonical-store";
    std::fs::write(&path, canonical_sentinel).unwrap();
    std::fs::write(&backup, canonical_sentinel).unwrap();

    let staging_sha256 = file_sha256(&staging, &MigrationProgress::new(None)).unwrap();
    let pending = PendingCutover {
        from: LEGACY_V61_FORMAT,
        to: FORMAT,
        before_bytes: canonical_sentinel.len() as u64,
        backup: backup.clone(),
        staging_sha256,
    };
    let mut active_cutover = None;
    write_pending_cutover(
        &path,
        &pending,
        &MigrationProgress::new(None),
        &mut active_cutover,
    )
    .unwrap();
    assert!(active_cutover.is_some());

    let cancel = MigrationCancel::default();
    let _reset = ResetSlot;
    *BETWEEN_RENAMES_CANCEL.lock().unwrap() = Some(cancel.clone());
    REACHED_BETWEEN_RENAMES.store(false, Ordering::SeqCst);

    let progress = MigrationProgress::with_cancel(None, cancel.clone());
    let outcome = finish_cutover_with_replace_mode(
        &path,
        &pending,
        Some(cancel_between_renames),
        &progress,
        true,
    );
    let failure = outcome.expect_err("cancellation between the two renames must abort cutover");
    assert!(
        REACHED_BETWEEN_RENAMES.load(Ordering::SeqCst),
        "two-step replacement must invoke the between_renames point"
    );
    assert!(
        cancel.is_cancelled(),
        "the between_renames hook must latch cancellation"
    );
    assert!(
        failure.to_string().contains("cancelled"),
        "the abort must come from the cancellation checkpoint: {failure}"
    );
    assert!(
        !path.exists(),
        "cancellation between renames must not install the staged database at the canonical path"
    );
    assert_eq!(
        std::fs::read(&old_path).unwrap(),
        canonical_sentinel,
        "the first rename must have moved the original canonical file to .migrate-old"
    );
    assert!(
        staging.is_file(),
        "cancellation between renames must leave the staged database in place for recovery"
    );
    assert!(
        commit_path(&path).is_file(),
        "the cutover journal must remain on disk until recovery finishes"
    );
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        canonical_sentinel,
        "the pre-migration backup must stay intact"
    );

    let persisted = read_pending_cutover(&path)
        .unwrap()
        .expect("cutover journal must remain readable after between-renames cancellation");
    let recovered = finish_cutover_with_replace_mode(
        &path,
        &persisted,
        None,
        &MigrationProgress::new(None),
        true,
    )
    .expect("restarting two-step cutover from the mid-rename state must recover");
    assert_eq!(recovered.from, LEGACY_V61_FORMAT);
    assert_eq!(recovered.to, FORMAT);
    assert_eq!(recovered.backup, Some(backup.clone()));
    assert!(
        path.is_file(),
        "recovery must install the staged database at the canonical path"
    );
    assert!(
        !staging.exists(),
        "recovery must consume the staged database"
    );
    assert!(
        !old_path.exists(),
        "recovery must clean up .migrate-old after installing the new database"
    );
    assert!(
        !commit_path(&path).exists(),
        "recovery must remove the cutover journal once installation succeeds"
    );
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        canonical_sentinel,
        "recovery must preserve the pre-migration backup"
    );

    let reopened = super::sqlite::SqliteStorage::open(path.clone())
        .expect("the recovered canonical store must open cleanly");
    reopened.close().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn prepare_store_keeps_heartbeat_active_through_cutover_recovery_until_dropped() {
    let directory = tempfile::tempdir().unwrap();
    let built = directory.path().join("built.sqlite");
    let seed = super::sqlite::SqliteStorage::open(built.clone()).unwrap();
    seed.close().await.unwrap();

    let path = directory.path().join("dimcode.sqlite");
    let staging = sibling_with_suffix(&path, ".migrate-staging");
    let backup = sibling_with_suffix(&path, ".v61.bak");
    std::fs::copy(&built, &staging).unwrap();
    std::fs::write(&path, b"pre-cutover-store").unwrap();
    std::fs::write(&backup, b"pre-cutover-store").unwrap();

    let staging_sha256 = file_sha256(&staging, &MigrationProgress::new(None)).unwrap();
    let pending = PendingCutover {
        from: LEGACY_V61_FORMAT,
        to: FORMAT,
        before_bytes: 17,
        backup,
        staging_sha256,
    };
    let mut active_cutover = None;
    write_pending_cutover(
        &path,
        &pending,
        &MigrationProgress::new(None),
        &mut active_cutover,
    )
    .unwrap();

    let note = startup_note_path(&path);
    let prefix = format!("store-upgrade from={LEGACY_V61_FORMAT} to={FORMAT} progress=");
    let counter = || {
        std::fs::read_to_string(&note).ok().and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix.as_str()))
                .and_then(|rest| rest.split_once(' '))
                .and_then(|(counter, stage)| {
                    (stage == "stage=verify")
                        .then(|| counter.parse::<u64>().ok())
                        .flatten()
                })
        })
    };

    let prepared = prepare_store_with_progress(
        &path,
        OfflineMigration::Allow,
        None,
        &MigrationProgress::new(None),
    )
    .unwrap();
    assert!(prepared.migrated);
    let heartbeat = prepared
        .heartbeat
        .expect("cutover recovery must return an active heartbeat for post-cutover opening");
    let deadline = std::time::Instant::now() + HEARTBEAT_INTERVAL * 4;
    let mut first = None;
    let mut advanced = false;
    while std::time::Instant::now() < deadline {
        if let Some(current) = counter() {
            let start = *first.get_or_insert(current);
            if current > start {
                advanced = true;
                break;
            }
        }
        std::thread::sleep(HEARTBEAT_INTERVAL / 4);
    }
    assert!(
        advanced,
        "heartbeat must stay active on verify stage after finish_cutover until dropped"
    );

    drop(heartbeat);
    let _ = std::fs::remove_file(&note);
    std::thread::sleep(HEARTBEAT_INTERVAL * 2);
    assert!(
        !note.exists(),
        "dropping the heartbeat before removing the note must prevent late rewrites"
    );
}
