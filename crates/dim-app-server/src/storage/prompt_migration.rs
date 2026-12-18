use super::{SqliteStorage, SqliteTimelineStore, sqlite};
use dim_agent_runtime::{AgentError, Result, Timeline, TimelineKey, TimelineStore};
use rutis::host::CtxHost;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

pub struct Migrated {
    pub written: bool,
}

pub async fn migrate_prompt_references(
    path: PathBuf,
    session: String,
    branch: String,
) -> Result<Migrated> {
    if !path.is_file() {
        return Err(AgentError::Storage(format!(
            "No dimcode database at {}",
            path.display()
        )));
    }
    let path = path.canonicalize().map_err(storage)?;
    require_current_format(&path)?;
    require_unowned(&path)?;
    let db = SqliteStorage::open(path).map_err(storage)?;
    let store = SqliteTimelineStore::new(db.clone());
    let migrated = migrate(&store, &session, &branch).await;
    let closed = store.close().await;
    let database_closed = db.close().await;
    let written = migrated?;
    closed.map_err(storage)?;
    database_closed.map_err(storage)?;
    Ok(Migrated { written })
}

fn storage(error: impl std::fmt::Display) -> AgentError {
    AgentError::Storage(error.to_string())
}

fn require_unowned(path: &Path) -> Result<()> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let admission = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(storage)?;
    match admission.try_lock() {
        Ok(()) => admission.unlock().map_err(storage),
        Err(std::fs::TryLockError::WouldBlock) => Err(storage(format!(
            "another process owns the SQLite database {}; stop the daemon that serves it, then run this again",
            path.display()
        ))),
        Err(std::fs::TryLockError::Error(error)) => Err(storage(error)),
    }
}

fn require_current_format(path: &Path) -> Result<()> {
    let connection = super::encryption::open_read_only(path)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(storage)?;
    let current = sqlite::is_current_format(&connection).map_err(storage)?;
    connection
        .close()
        .map_err(|(_, failure)| storage(failure))?;
    if current {
        return Ok(());
    }
    Err(storage(format!(
        "unsupported Timeline storage format at {}; the database was not changed",
        path.display()
    )))
}

async fn migrate(store: &Arc<SqliteTimelineStore>, session: &str, branch: &str) -> Result<bool> {
    let directory = store
        .branches(session)
        .await?
        .into_iter()
        .map(|stored| (stored.info.id.clone(), stored.info))
        .collect::<BTreeMap<_, _>>();
    let mut current = directory
        .get(branch)
        .ok_or_else(|| AgentError::UnknownBranch(format!("{session}/{branch}")))?;
    let mut ancestors = Vec::new();
    while let Some(parent) = &current.parent {
        if ancestors.len() >= directory.len() {
            return Err(storage("branch directory cycle"));
        }
        let cut = current
            .branch_point
            .ok_or_else(|| storage(format!("branch {branch} names no branch point")))?;
        ancestors.push((parent.clone(), cut));
        current = directory
            .get(parent)
            .ok_or_else(|| storage(format!("branch {branch} names a missing parent {parent}")))?;
    }
    ancestors.reverse();
    let root = rutis::Ctx::root()?;
    let result = async {
        let timeline = Arc::new(
            Timeline::restore(
                root.clone(),
                TimelineKey {
                    session_id: session.to_owned(),
                    branch_id: branch.to_owned(),
                },
                ancestors,
                store.clone(),
            )
            .await?,
        );
        let written =
            dim_agent_capabilities::prompt::migrate_prompt_references(timeline.clone()).await;
        dim_agent_runtime::core::close_timeline(&timeline).await?;
        written
    }
    .await;
    let shutdown = root.shutdown().await;
    let written = result?;
    shutdown?;
    Ok(written)
}
