mod arrays;
mod backup;
mod binding;
mod catalog;
mod codec;
mod compact;
mod encryption;
mod export;
mod face;
mod files;
pub(crate) use files::MAX_BYTES as MAX_SESSION_FILE_BYTES;
mod identities;
mod image_upgrade;
mod members;
mod metadata;
mod migrate;
pub mod postgres;
pub use postgres::{PostgresStorage, PostgresTimelineStore};
mod prompt_migration;
mod query;
mod reclaim;
mod sqlite;
mod text;
mod timeline;

pub use backup::{backup_store, restore_store};
pub use encryption::{DatabaseEncryptionKey, database_encryption_key, encrypt_plaintext_database, open_connection, set_database_encryption_key};
#[cfg(not(feature = "testing"))]
pub(crate) use catalog::ThreadReferenceTarget;
pub use catalog::initialize_session_catalog;
pub(crate) use catalog::{
    ACTIVITY_KINDS, activity_time, thread_reference_targets, truncate_preview,
};
#[cfg(feature = "testing")]
pub use catalog::{ThreadLookupReadTrace, ThreadReferenceTarget};
#[cfg(feature = "testing")]
pub use codec::NodeLoads;
pub use dim_agent_capabilities::file_access::WorktreeDirectory;
pub use export::export_timeline;
pub use identities::initialize_session_output_id_index;
pub use members::initialize_session_member_index;
#[cfg(feature = "testing")]
pub use metadata::testing;
pub use metadata::{MetadataError, SessionMetadata, Title, TitleFields, TitleSource};
#[cfg(feature = "testing")]
pub use migrate::migrate_store_prepare_with_fault;
pub use migrate::{MigratedStore, OfflineMigration, migrate_store};
#[cfg(feature = "testing")]
pub use postgres::THREAD_TARGET_DEFAULT_SQL;
pub use prompt_migration::{Migrated, migrate_prompt_references};
#[cfg(feature = "testing")]
pub use query::{QueryStatementStats, sqlite_memory};
pub use reclaim::Reclaimed;
pub(crate) use sqlite::AssemblyProgress;
#[cfg(feature = "testing")]
pub use sqlite::assembly_report_interval;
pub use sqlite::{
    DatabaseLease, FORMAT as STORE_FORMAT, FORMAT_BEFORE_CONTENT_COMPRESSION, SqliteStorage,
    SqliteStoragePlugin, StorageReport, Vacuumed, vacuum_store,
};
pub(crate) enum LaunchKeyLookup {
    Launch(String),
    PublishedSession(String),
}

pub(crate) use sqlite::{
    ImportUser, LaunchKeyInput, LaunchKeyRecord, ReplaceUser, UserDecision, UserDocument,
    UserWriteError,
};
pub use text::initialize_session_text_index;
#[cfg(feature = "testing")]
pub use timeline::testing as timeline_testing;
#[cfg(feature = "testing")]
pub fn rebuild_text_index(connection: &rusqlite::Connection) -> dim_agent_runtime::Result<()> {
    text::backfill(connection, None)
}
pub(crate) use timeline::RemovalError;
pub use timeline::{
    PreparedWorktree, SessionStore, SessionStorePlugin, SqliteTimelineStore, TurnWindow,
    WorktreeDirectoryRecord, WorktreeOrigin, WorktreeUsage, insert_imported_event,
};

pub const COMMAND_OUTPUT_DIRECTORY: &str = "command-output";
