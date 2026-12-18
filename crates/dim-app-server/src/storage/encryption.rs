//! Optional SQLCipher-backed database encryption for the native SQLite store.
//!
//! Enable the "sqlcipher" Cargo feature to compile the bundled SQLCipher
//! library (vendored OpenSSL on platforms without a system crypto library).
//! Callers install a process-wide 256-bit key before opening a store; every
//! SQLite connection opened through this module applies the key before doing
//! any work. Process-wide configuration matches the daemon/sidecar model
//! (one encrypted database per process), while tests and default builds keep
//! using plain SQLite when no key is configured.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use dim_agent_runtime::{AgentError, Result};
use rusqlite::{Connection, OpenFlags};

use super::sqlite::storage;

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";
const KEY_LEN: usize = 32;

/// A 256-bit raw database encryption key. Debug output never prints key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DatabaseEncryptionKey {
    bytes: [u8; KEY_LEN],
}

impl std::fmt::Debug for DatabaseEncryptionKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DatabaseEncryptionKey([REDACTED])")
    }
}

impl DatabaseEncryptionKey {
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn from_hex(hex: &str) -> Result<Self> {
        if hex.len() != KEY_LEN * 2 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AgentError::Storage(
                "database encryption key must be 64 hexadecimal characters".to_string(),
            ));
        }
        let mut bytes = [0u8; KEY_LEN];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = &hex[index * 2..index * 2 + 2];
            *byte = u8::from_str_radix(pair, 16)
                .map_err(|_| AgentError::Storage("invalid database encryption key".to_string()))?;
        }
        Ok(Self { bytes })
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(KEY_LEN * 2);
        for byte in self.bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

impl Drop for DatabaseEncryptionKey {
    fn drop(&mut self) {
        for byte in &mut self.bytes {
            *byte = 0;
        }
    }
}

static DATABASE_KEY: OnceLock<Mutex<Option<DatabaseEncryptionKey>>> = OnceLock::new();

fn key_slot() -> &'static Mutex<Option<DatabaseEncryptionKey>> {
    DATABASE_KEY.get_or_init(|| Mutex::new(None))
}

/// Configure the process-wide database encryption key.
///
/// When set, every connection opened through the storage helpers applies
/// SQLCipher's PRAGMA key before running any statement. Clearing the key
/// restores plain SQLite access in the same process.
pub fn set_database_encryption_key(key: Option<DatabaseEncryptionKey>) {
    let mut slot = key_slot()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *slot = key;
}

pub fn database_encryption_key() -> Option<DatabaseEncryptionKey> {
    key_slot()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn apply_key(connection: &Connection, key: &DatabaseEncryptionKey) -> Result<()> {
    #[cfg(feature = "sqlcipher")]
    {
        connection
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", key.to_hex()))
            .map_err(storage)
    }
    #[cfg(not(feature = "sqlcipher"))]
    {
        let _ = (connection, key);
        Err(AgentError::Storage(
            "database encryption requires building dim-app-server with the sqlcipher feature"
                .to_string(),
        ))
    }
}

/// Open a connection and apply the configured key (if any).
pub(crate) fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, flags).map_err(storage)?;
    if let Some(key) = database_encryption_key() {
        apply_key(&connection, &key)?;
    }
    Ok(connection)
}

/// Open a read/write/create connection with the same flags as Connection::open.
pub(crate) fn open_default(path: &Path) -> Result<Connection> {
    open_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

fn unique_side_path(path: &Path, suffix: &str) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("store.sqlite");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".{name}.{}.{}.{}",
        std::process::id(),
        nanos,
        suffix
    ))
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

/// Encrypt an existing plaintext SQLite database in place using SQLCipher's
/// export function. Returns Ok(true) when the file was converted, Ok(false)
/// when it was absent, empty, or already encrypted. The process-wide key must
/// not be configured yet, because the plaintext source is opened unkeyed.
#[cfg(feature = "sqlcipher")]
pub fn encrypt_plaintext_database(path: &Path, key: &DatabaseEncryptionKey) -> Result<bool> {
    if database_encryption_key().is_some() {
        return Err(AgentError::Storage(
            "encrypt_plaintext_database must run before setting the database encryption key"
                .to_string(),
        ));
    }
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(storage(error)),
    };
    if metadata.len() == 0 {
        return Ok(false);
    }
    let mut prefix = [0u8; 16];
    {
        use std::io::Read;
        let mut file = fs::File::open(path).map_err(storage)?;
        if file.read(&mut prefix).map_err(storage)? != 16 || &prefix != SQLITE_HEADER {
            // Already encrypted or not a SQLite file; normal open validates it.
            return Ok(false);
        }
    }

    let temporary = unique_side_path(path, "sqlcipher.tmp");
    let backup = unique_side_path(path, "plaintext.tmp");
    let result: Result<bool> = (|| {
        for suffix in ["", "-wal", "-shm"] {
            let candidate = if suffix.is_empty() {
                temporary.clone()
            } else {
                sidecar_path(&temporary, suffix)
            };
            let _ = fs::remove_file(candidate);
        }
        // SQLCipher's ATTACH ... KEY opens an existing file and does not create it.
        {
            use std::io::Write as _;
            let mut empty = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&temporary)
                .map_err(storage)?;
            empty.flush().map_err(storage)?;
        }
        let source = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage)?;
        source.busy_timeout(std::time::Duration::from_secs(5)).map_err(storage)?;
        let _ = source.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let escaped_path = temporary
            .to_string_lossy()
            .replace('\'', "''");
        source
            .execute_batch(&format!(
                "ATTACH DATABASE '{escaped_path}' AS encrypted KEY \"x'{}'\";",
                key.to_hex()
            ))
            .map_err(storage)?;
        source
            .execute_batch("SELECT sqlcipher_export('encrypted');")
            .map_err(storage)?;
        source
            .execute_batch("DETACH DATABASE encrypted;")
            .map_err(storage)?;
        source
            .close()
            .map_err(|(_, error)| storage(error))?;

        // Verify the exported file opens with the key before replacing the source.
        let verify = Connection::open_with_flags(
            &temporary,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage)?;
        apply_key(&verify, key)?;
        verify
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(storage)?;
        verify.close().map_err(|(_, error)| storage(error))?;

        fs::rename(path, &backup).map_err(storage)?;
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::rename(&backup, path);
            let _ = fs::remove_file(&temporary);
            return Err(storage(error));
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(sidecar_path(path, suffix));
        }
        let _ = fs::remove_file(&backup);
        Ok(true)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(not(feature = "sqlcipher"))]
pub fn encrypt_plaintext_database(_path: &Path, _key: &DatabaseEncryptionKey) -> Result<bool> {
    Err(AgentError::Storage(
        "database encryption requires building dim-app-server with the sqlcipher feature"
            .to_string(),
    ))
}

pub(crate) fn open_read_only(path: &Path) -> Result<Connection> {
    open_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

#[cfg(all(test, feature = "sqlcipher"))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir() -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "dim-sqlcipher-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sqlcipher_keyed_store_roundtrips_rejects_wrong_key_and_migrates_plaintext() {
        let dir = temp_dir();
        let path = dir.join("store.sqlite");
        let key = DatabaseEncryptionKey::from_hex(&"ab".repeat(32)).unwrap();
        let wrong = DatabaseEncryptionKey::from_hex(&"cd".repeat(32)).unwrap();

        set_database_encryption_key(Some(key.clone()));
        {
            let connection = open_default(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE secret_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);\
                     INSERT INTO secret_items VALUES (1, 'sqlcipher-secret-value');",
                )
                .unwrap();
        }
        let raw = fs::read(&path).unwrap();
        assert!(!raw.starts_with(SQLITE_HEADER));
        assert!(!raw.windows(16).any(|window| window == SQLITE_HEADER));
        assert!(!raw.windows(b"sqlcipher-secret-value".len()).any(|window| window == b"sqlcipher-secret-value"));

        {
            let connection = open_default(&path).unwrap();
            let value: String = connection
                .query_row("SELECT value FROM secret_items WHERE id = 1", [], |row| row.get(0))
                .unwrap();
            assert_eq!(value, "sqlcipher-secret-value");
        }

        set_database_encryption_key(Some(wrong));
        let wrong_error = open_default(&path)
            .and_then(|connection| {
                connection
                    .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get::<_, i64>(0))
                    .map_err(storage)
            })
            .expect_err("wrong key must not read the encrypted store");
        assert!(!wrong_error.to_string().contains(&"cd".repeat(32)));

        set_database_encryption_key(None);
        let plain = dir.join("plain.sqlite");
        {
            let connection = Connection::open(&plain).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);\
                     INSERT INTO items VALUES (1, 'plain-value');",
                )
                .unwrap();
        }
        assert!(encrypt_plaintext_database(&plain, &key).unwrap());
        let migrated = fs::read(&plain).unwrap();
        assert!(!migrated.starts_with(SQLITE_HEADER));
        assert!(!migrated.windows(10).any(|window| window == b"plain-value"));

        set_database_encryption_key(Some(key));
        {
            let connection = open_default(&plain).unwrap();
            let value: String = connection
                .query_row("SELECT value FROM items WHERE id = 1", [], |row| row.get(0))
                .unwrap();
            assert_eq!(value, "plain-value");
        }
        set_database_encryption_key(None);
        let _ = fs::remove_dir_all(&dir);
    }
}
