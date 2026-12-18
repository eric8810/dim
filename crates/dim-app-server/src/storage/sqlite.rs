use super::reclaim::Reclaimed;
use dim_agent_runtime::{AgentError, ExternalProgress, Result, panic_message};
use rusqlite::{Connection, OptionalExtension};
use rutis::host::{CtxHost, ErrorKind, FiberState};
use rutis::{Ctx, Plugin};
use rutis_bridge::session::{
    Error as BridgeError, HostDispatch, Reply, Value as BridgeValue, host_key,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::Write,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub const FORMAT: u32 = 65;
pub const FORMAT_BEFORE_CONTENT_COMPRESSION: u32 = 62;
const FORMAT_MEMBER_INDEX: u32 = 64;
pub(super) const LEGACY_V61_FORMAT: u32 = 61;
const MIN_FORMAT: u32 = UPGRADES[0].0;
const CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const WAL_LIMIT_BYTES: i64 = 64 * 1024 * 1024;
const WRITER_CACHE_KIB: i64 = 512;
const READER_CACHE_KIB: i64 = 256;
const LEGACY_INDEXES: &[(&str, &str, u32, u32)] = &[
    (
        "timeline_events_by_end",
        "CREATE INDEX timeline_events_by_end ON timeline_events(session_id, branch_id, last_sequence, sequence)",
        13,
        24,
    ),
    (
        "timeline_events_render",
        "CREATE INDEX timeline_events_render ON timeline_events(session_id, branch_id, sequence) WHERE context_render = 1",
        31,
        31,
    ),
    (
        "timeline_events_state",
        "CREATE INDEX timeline_events_state ON timeline_events(session_id, branch_id, sequence) WHERE context_state = 1",
        31,
        31,
    ),
    (
        "timeline_events_positions",
        "CREATE INDEX timeline_events_positions ON timeline_events(session_id, branch_id, kind, sequence) WHERE kind IN ('turn/start', 'context/compaction-start', 'context/compaction')",
        31,
        60,
    ),
    (
        "timeline_tool_use_starts",
        "CREATE INDEX timeline_tool_use_starts ON timeline_events(session_id, json_extract(body, '$.record.event.data.request_id'), json_extract(body, '$.record.event.data.call_id')) WHERE branch_id = 'main' AND kind = 'step/tool-use-start'",
        13,
        60,
    ),
];
const PROVIDER_V51: &[(&str, &str)] = &[
    (
        "provider_bundle",
        "CREATE TABLE provider_bundle (provider_id TEXT PRIMARY KEY, fingerprint TEXT, definition_fingerprint TEXT, pending INTEGER NOT NULL CHECK(pending IN (0,1)))",
    ),
    (
        "provider_catalog_revision",
        "CREATE TABLE provider_catalog_revision (id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL)",
    ),
    (
        "provider_query_records",
        "CREATE TABLE provider_query_records (provider_id TEXT PRIMARY KEY REFERENCES providers(provider_id) ON DELETE CASCADE, enabled INTEGER NOT NULL, kind TEXT, credential_configured INTEGER NOT NULL, record TEXT NOT NULL)",
    ),
    (
        "provider_query_records_by_state",
        "CREATE INDEX provider_query_records_by_state ON provider_query_records(enabled,credential_configured,provider_id)",
    ),
    (
        "provider_query_records_by_kind",
        "CREATE INDEX provider_query_records_by_kind ON provider_query_records(kind,provider_id)",
    ),
    (
        "provider_models",
        "CREATE TABLE provider_models (provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE, model_id TEXT NOT NULL, source TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY(provider_id,model_id,source))",
    ),
    (
        "provider_models_by_model",
        "CREATE INDEX provider_models_by_model ON provider_models(model_id,provider_id)",
    ),
    (
        "provider_models_insert",
        "CREATE TRIGGER provider_models_insert AFTER INSERT ON providers BEGIN DELETE FROM provider_query_records WHERE provider_id=NEW.provider_id; INSERT INTO provider_query_records SELECT NEW.provider_id,coalesce(json_extract(record,'$.enabled'),0),json_extract(record,'$.kind'),coalesce(json_extract(record,'$.credential') IS NOT NULL OR json_extract(record,'$.auth.type')='anonymous' OR coalesce(json_extract(record,'$.credentialAuthority'),'static')!='static',0),json_remove(record,'$.models','$.userModels','$.modelConfigOverrides') FROM (SELECT CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END AS record); DELETE FROM provider_models WHERE provider_id=NEW.provider_id; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,coalesce(json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.entry.modelId')),'default',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.models') WHERE coalesce(json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.entry.modelId')) IS NOT NULL; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),'user',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.userModels') WHERE json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId') IS NOT NULL; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),'override',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.modelConfigOverrides') WHERE json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId') IS NOT NULL; END",
    ),
    (
        "provider_models_update",
        "CREATE TRIGGER provider_models_update AFTER UPDATE ON providers BEGIN DELETE FROM provider_query_records WHERE provider_id=NEW.provider_id; INSERT INTO provider_query_records SELECT NEW.provider_id,coalesce(json_extract(record,'$.enabled'),0),json_extract(record,'$.kind'),coalesce(json_extract(record,'$.credential') IS NOT NULL OR json_extract(record,'$.auth.type')='anonymous' OR coalesce(json_extract(record,'$.credentialAuthority'),'static')!='static',0),json_remove(record,'$.models','$.userModels','$.modelConfigOverrides') FROM (SELECT CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END AS record); DELETE FROM provider_models WHERE provider_id=NEW.provider_id; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,coalesce(json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.entry.modelId')),'default',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.models') WHERE coalesce(json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.entry.modelId')) IS NOT NULL; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),'user',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.userModels') WHERE json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId') IS NOT NULL; INSERT OR IGNORE INTO provider_models SELECT NEW.provider_id,json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId'),'override',value FROM json_each(CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END,'$.modelConfigOverrides') WHERE json_extract(CASE WHEN type='object' THEN value ELSE '{}' END,'$.modelId') IS NOT NULL; END",
    ),
];
pub(super) const SCHEMA: &[(&str, &str)] = &[
    (
        "agent_store_format",
        "CREATE TABLE agent_store_format (version INTEGER NOT NULL PRIMARY KEY CHECK (version = 65))",
    ),
    (
        "settings_documents",
        "CREATE TABLE settings_documents (source TEXT NOT NULL PRIMARY KEY, version INTEGER NOT NULL CHECK(version > 0), document TEXT NOT NULL, imported_revision TEXT NOT NULL)",
    ),
    (
        "provider_imports",
        "CREATE TABLE provider_imports (kind TEXT NOT NULL, id TEXT NOT NULL, source_schema TEXT NOT NULL, source_version INTEGER NOT NULL, source_digest TEXT NOT NULL, PRIMARY KEY (kind, id))",
    ),
    (
        "providers",
        "CREATE TABLE providers (provider_id TEXT NOT NULL PRIMARY KEY, version INTEGER NOT NULL CHECK(version > 0), record TEXT NOT NULL)",
    ),
    (
        "provider_bundle",
        "CREATE TABLE provider_bundle (provider_id TEXT PRIMARY KEY, fingerprint TEXT, definition_fingerprint TEXT, pending INTEGER NOT NULL CHECK(pending IN (0,1)), attempted INTEGER NOT NULL, naming_revision TEXT NOT NULL)",
    ),
    (
        "provider_catalog_revision",
        "CREATE TABLE provider_catalog_revision (id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL, activation INTEGER NOT NULL)",
    ),
    (
        "provider_sources",
        "CREATE TABLE provider_sources (revision TEXT NOT NULL UNIQUE, image BLOB NOT NULL)",
    ),
    (
        "provider_bases",
        "CREATE TABLE provider_bases (provider_id TEXT PRIMARY KEY REFERENCES providers(provider_id) ON DELETE CASCADE, revision TEXT NOT NULL REFERENCES provider_sources(revision))",
    ),
    (
        "provider_models",
        "CREATE TABLE provider_models (provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE, model_id TEXT NOT NULL, source TEXT NOT NULL, position INTEGER NOT NULL, entry TEXT NOT NULL, PRIMARY KEY(provider_id,model_id,source))",
    ),
    (
        "provider_models_by_model",
        "CREATE INDEX provider_models_by_model ON provider_models(model_id,provider_id)",
    ),
    (
        "provider_models_by_position",
        "CREATE INDEX provider_models_by_position ON provider_models(provider_id,source,position)",
    ),
    (
        "provider_names",
        "CREATE TABLE provider_names (provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE, model_id TEXT NOT NULL, display_name TEXT NOT NULL, label TEXT, zdr INTEGER NOT NULL, PRIMARY KEY(provider_id,model_id))",
    ),
    (
        "provider_model_state",
        "CREATE TABLE provider_model_state (provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE, model_id TEXT NOT NULL, field TEXT NOT NULL, position INTEGER NOT NULL, value TEXT NOT NULL, PRIMARY KEY(provider_id,model_id,field))",
    ),
    (
        "provider_name_keys",
        "CREATE TABLE provider_name_keys (provider_id TEXT NOT NULL, key TEXT NOT NULL, model_id TEXT NOT NULL, PRIMARY KEY(provider_id,key,model_id), FOREIGN KEY(provider_id,model_id) REFERENCES provider_names(provider_id,model_id) ON DELETE CASCADE)",
    ),
    (
        "provider_selections",
        "CREATE TABLE provider_selections (scope TEXT NOT NULL PRIMARY KEY, version INTEGER NOT NULL CHECK(version > 0), provider_id TEXT NOT NULL, model_id TEXT NOT NULL)",
    ),
    (
        "agent_sessions",
        "CREATE TABLE agent_sessions (session_id TEXT NOT NULL PRIMARY KEY, config TEXT NOT NULL, created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), leader_session_id TEXT REFERENCES agent_sessions(session_id), origin TEXT NOT NULL DEFAULT 'unknown' CHECK (origin IN ('client', 'acp', 'internal', 'unknown', 'automation')))",
    ),
    (
        "agent_sessions_by_leader",
        "CREATE INDEX agent_sessions_by_leader ON agent_sessions(leader_session_id)",
    ),
    (
        "agents",
        "CREATE TABLE agents(agent_id TEXT PRIMARY KEY, profile TEXT NOT NULL, is_default INTEGER NOT NULL CHECK(is_default IN (0, 1)), owner_session_id TEXT REFERENCES agent_sessions(session_id))",
    ),
    (
        "agents_default_unique",
        "CREATE UNIQUE INDEX agents_default_unique ON agents(is_default) WHERE is_default = 1",
    ),
    (
        "agents_by_owner",
        "CREATE INDEX agents_by_owner ON agents(owner_session_id)",
    ),
    (
        "session_owners",
        "CREATE TABLE session_owners(session_id TEXT PRIMARY KEY REFERENCES agent_sessions(session_id), agent_id TEXT NOT NULL REFERENCES agents(agent_id), protocol_version INTEGER NOT NULL CHECK(protocol_version IN (1, 2, 3, 4)))",
    ),
    (
        "session_launch_keys",
        "CREATE TABLE session_launch_keys (launch_id TEXT NOT NULL PRIMARY KEY, fingerprint TEXT NOT NULL, session_id TEXT, policy TEXT, worktree TEXT, published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0, 1)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0))",
    ),
    (
        "timeline_branches",
        "CREATE TABLE timeline_branches (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, info TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence >= 0), PRIMARY KEY (session_id, branch_id), FOREIGN KEY (session_id) REFERENCES agent_sessions(session_id))",
    ),
    (
        "timeline_content",
        "CREATE TABLE timeline_content (session_id TEXT NOT NULL, hash BLOB NOT NULL CHECK (length(hash) = 32), kind TEXT NOT NULL, body TEXT NOT NULL, refs TEXT, encoding INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (session_id, hash), FOREIGN KEY (session_id) REFERENCES agent_sessions(session_id))",
    ),
    (
        "timeline_events",
        "CREATE TABLE timeline_events (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence > 0), last_sequence INTEGER NOT NULL CHECK (last_sequence >= sequence), batch_end INTEGER NOT NULL CHECK (batch_end >= last_sequence), kind TEXT NOT NULL, body TEXT NOT NULL, uuid_id INTEGER NOT NULL CHECK (uuid_id IN (0, 1)), event_id BLOB, context_render INTEGER NOT NULL DEFAULT 0, context_state INTEGER NOT NULL DEFAULT 0, request_id BLOB, turn_id BLOB, input_id BLOB, submission_id BLOB, scope_kind TEXT, scope_timeline TEXT, scope_id TEXT, scope_status TEXT, epoch TEXT, source_branch INTEGER, source_sequence INTEGER, branch_interrupt INTEGER NOT NULL DEFAULT 0 CHECK (branch_interrupt IN (0, 1)), has_user INTEGER NOT NULL DEFAULT 0 CHECK (has_user IN (0, 1)), CHECK (uuid_id = 0 OR (event_id IS NOT NULL AND length(event_id) = 16)), PRIMARY KEY (session_id, branch_id, sequence), FOREIGN KEY (session_id, branch_id) REFERENCES timeline_branches(session_id, branch_id))",
    ),
    (
        "timeline_snapshots",
        "CREATE TABLE timeline_snapshots (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence > 0), interpreter TEXT NOT NULL, uuid_id INTEGER NOT NULL CHECK (uuid_id IN (0, 1)), event_id BLOB NOT NULL CHECK (uuid_id = 0 OR length(event_id) = 16), state TEXT NOT NULL, PRIMARY KEY (session_id, branch_id, interpreter, sequence), FOREIGN KEY (session_id, branch_id, sequence) REFERENCES timeline_events(session_id, branch_id, sequence))",
    ),
    (
        "session_owners_by_agent",
        "CREATE INDEX session_owners_by_agent ON session_owners(agent_id, protocol_version, session_id)",
    ),
    (
        "timeline_events_by_id",
        "CREATE INDEX timeline_events_by_id ON timeline_events(session_id, uuid_id, event_id) WHERE event_id IS NOT NULL",
    ),
    (
        "timeline_events_branch_interrupts",
        "CREATE INDEX timeline_events_branch_interrupts ON timeline_events(session_id, branch_id, sequence) WHERE branch_interrupt = 1",
    ),
    (
        "timeline_events_requests",
        "CREATE INDEX timeline_events_requests ON timeline_events(session_id, branch_id, kind, request_id, sequence) WHERE request_id IS NOT NULL",
    ),
    (
        "timeline_events_inputs",
        "CREATE INDEX timeline_events_inputs ON timeline_events(session_id, branch_id, kind, input_id, sequence) WHERE input_id IS NOT NULL",
    ),
    (
        "timeline_events_users",
        "CREATE INDEX timeline_events_users ON timeline_events(session_id, branch_id, kind, sequence) WHERE has_user = 1",
    ),
    (
        "timeline_input_submissions",
        "CREATE INDEX timeline_input_submissions ON timeline_events(session_id, branch_id, submission_id, sequence) WHERE kind = 'input/message' AND submission_id IS NOT NULL",
    ),
    (
        "timeline_events_turns",
        "CREATE INDEX timeline_events_turns ON timeline_events(session_id, branch_id, kind, turn_id, sequence) WHERE turn_id IS NOT NULL",
    ),
    (
        "timeline_events_scopes",
        "CREATE INDEX timeline_events_scopes ON timeline_events(session_id, branch_id, kind, scope_kind, scope_timeline, scope_id, scope_status, sequence) WHERE kind = 'context/scope'",
    ),
    (
        "timeline_events_source_positions",
        "CREATE INDEX timeline_events_source_positions ON timeline_events(session_id, branch_id, kind, epoch, source_branch, source_sequence, sequence) WHERE kind = 'context-usage/recovered'",
    ),
    (
        "timeline_events_context",
        "CREATE INDEX timeline_events_context ON timeline_events(session_id, branch_id, sequence) WHERE context_render = 1 OR context_state = 1",
    ),
    (
        "session_files",
        "CREATE TABLE session_files (file_id TEXT NOT NULL PRIMARY KEY, node TEXT, writer TEXT)",
    ),
    (
        "session_file_owners",
        "CREATE TABLE session_file_owners (session_id TEXT NOT NULL REFERENCES agent_sessions(session_id), file_id TEXT NOT NULL REFERENCES session_files(file_id), PRIMARY KEY (session_id, file_id))",
    ),
    (
        "session_file_owners_by_file",
        "CREATE INDEX session_file_owners_by_file ON session_file_owners(file_id)",
    ),
    (
        "session_grants",
        "CREATE TABLE session_grants (session_id TEXT NOT NULL REFERENCES agent_sessions(session_id), path TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('file', 'dir')), mode TEXT NOT NULL CHECK (mode IN ('read', 'write')), PRIMARY KEY (session_id, path))",
    ),
    (
        "session_output_owners",
        "CREATE TABLE session_output_owners (session_id TEXT NOT NULL REFERENCES agent_sessions(session_id), path TEXT NOT NULL, PRIMARY KEY (session_id, path))",
    ),
    (
        "session_output_owners_by_path",
        "CREATE INDEX session_output_owners_by_path ON session_output_owners(path)",
    ),
    (
        "worktree_directories",
        "CREATE TABLE worktree_directories (repository TEXT NOT NULL, root TEXT NOT NULL, last_used_at_ms INTEGER, PRIMARY KEY (repository, root))",
    ),
    (
        "session_worktrees",
        "CREATE TABLE session_worktrees (session_id TEXT NOT NULL REFERENCES agent_sessions(session_id), repository TEXT NOT NULL, root TEXT NOT NULL, subtree TEXT NOT NULL, source_cwd TEXT, PRIMARY KEY (session_id, repository, root), FOREIGN KEY (repository, root) REFERENCES worktree_directories(repository, root))",
    ),
    (
        "session_worktrees_by_directory",
        "CREATE INDEX session_worktrees_by_directory ON session_worktrees(repository, root, session_id)",
    ),
    (
        "session_worktrees_origins",
        "CREATE INDEX session_worktrees_origins ON session_worktrees(session_id, repository, root) WHERE source_cwd IS NOT NULL",
    ),
    (
        "session_metadata",
        "CREATE TABLE session_metadata (session_id TEXT NOT NULL PRIMARY KEY REFERENCES agent_sessions(session_id), revision INTEGER NOT NULL CHECK (revision > 0), title TEXT, title_source TEXT CHECK (title_source IN ('auto', 'manual')), CHECK ((title IS NULL) = (title_source IS NULL)))",
    ),
    (
        "session_catalog",
        "CREATE TABLE session_catalog (session_id TEXT NOT NULL PRIMARY KEY REFERENCES agent_sessions(session_id), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), preview TEXT, cwd TEXT NOT NULL)",
    ),
    (
        "session_catalog_by_activity",
        "CREATE INDEX session_catalog_by_activity ON session_catalog(updated_at_ms DESC, session_id)",
    ),
    (
        "session_catalog_with_preview",
        "CREATE INDEX session_catalog_with_preview ON session_catalog(updated_at_ms DESC, session_id) WHERE preview IS NOT NULL",
    ),
    (
        "session_catalog_by_workspace",
        "CREATE INDEX session_catalog_by_workspace ON session_catalog(cwd, updated_at_ms DESC, session_id)",
    ),
];

const LEGACY_V61_OVERRIDES: &[(&str, &str)] = &[
    (
        "timeline_content",
        "CREATE TABLE timeline_content (session_id TEXT NOT NULL, hash TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (session_id, hash), FOREIGN KEY (session_id) REFERENCES agent_sessions(session_id))",
    ),
    (
        "timeline_events",
        "CREATE TABLE timeline_events (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence > 0), last_sequence INTEGER NOT NULL CHECK (last_sequence >= sequence), kind TEXT NOT NULL, body TEXT NOT NULL, event_id TEXT, context_render INTEGER NOT NULL DEFAULT 0, context_state INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (session_id, branch_id, sequence), FOREIGN KEY (session_id, branch_id) REFERENCES timeline_branches(session_id, branch_id))",
    ),
    (
        "timeline_snapshots",
        "CREATE TABLE timeline_snapshots (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence > 0), interpreter TEXT NOT NULL, event_id TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY (session_id, branch_id, interpreter, sequence), FOREIGN KEY (session_id, branch_id, sequence) REFERENCES timeline_events(session_id, branch_id, sequence))",
    ),
    (
        "timeline_events_by_id",
        "CREATE INDEX timeline_events_by_id ON timeline_events(session_id, event_id) WHERE event_id IS NOT NULL",
    ),
    (
        "timeline_events_branch_interrupts",
        "CREATE INDEX timeline_events_branch_interrupts ON timeline_events(session_id, branch_id, sequence) WHERE kind = 'stop/interrupt' AND json_extract(body, '$.record.event.data.scope') = 'branch'",
    ),
    (
        "timeline_events_requests",
        "CREATE INDEX timeline_events_requests ON timeline_events(session_id, branch_id, kind, coalesce(json_extract(body,'$.record.event.data.request_id'),json_extract(body,'$.request_id')), sequence) WHERE coalesce(json_extract(body,'$.record.event.data.request_id'),json_extract(body,'$.request_id')) IS NOT NULL",
    ),
    (
        "timeline_events_inputs",
        "CREATE INDEX timeline_events_inputs ON timeline_events(session_id, branch_id, kind, json_extract(body,'$.record.event.data.input_id'), sequence) WHERE json_extract(body,'$.record.event.data.input_id') IS NOT NULL",
    ),
    (
        "timeline_events_users",
        "CREATE INDEX timeline_events_users ON timeline_events(session_id, branch_id, kind, json_type(body,'$.record.event.data.user'), sequence) WHERE json_type(body,'$.record.event.data.user') IS NOT NULL",
    ),
    (
        "timeline_input_submissions",
        "CREATE INDEX timeline_input_submissions ON timeline_events(session_id, branch_id, json_extract(body, '$.record.event.data.submission_id'), sequence) WHERE kind = 'input/message'",
    ),
    (
        "timeline_events_turns",
        "CREATE INDEX timeline_events_turns ON timeline_events(session_id,branch_id,kind,coalesce(json_extract(body,'$.record.event.data.turn_id'),json_extract(body,'$.turn_id')),sequence) WHERE coalesce(json_extract(body,'$.record.event.data.turn_id'),json_extract(body,'$.turn_id')) IS NOT NULL",
    ),
    (
        "timeline_events_scopes",
        "CREATE INDEX timeline_events_scopes ON timeline_events(session_id,branch_id,kind,json_extract(body,'$.record.event.data.scope.kind'),json_extract(body,'$.record.event.data.scope.timeline'),json_extract(body,'$.record.event.data.scope.id'),json_extract(body,'$.record.event.data.status'),sequence) WHERE kind='context/scope'",
    ),
    (
        "timeline_events_source_positions",
        "CREATE INDEX timeline_events_source_positions ON timeline_events(session_id,branch_id,kind,json_extract(body,'$.record.event.data.epoch'),json_extract(body,'$.record.event.data.current.at.branch'),json_extract(body,'$.record.event.data.current.at.sequence'),sequence) WHERE kind='context-usage/recovered'",
    ),
];
const AGENT_SESSIONS_BEFORE_V27: &str = "CREATE TABLE agent_sessions (session_id TEXT NOT NULL PRIMARY KEY, config TEXT NOT NULL, created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0))";
const AGENTS_BEFORE_V27: &str = "CREATE TABLE agents(agent_id TEXT PRIMARY KEY, profile TEXT NOT NULL, is_default INTEGER NOT NULL CHECK(is_default IN (0, 1)))";
const SESSION_OWNERS_BEFORE_V38: &str = "CREATE TABLE session_owners(session_id TEXT PRIMARY KEY REFERENCES agent_sessions(session_id), agent_id TEXT NOT NULL REFERENCES agents(agent_id), protocol_version INTEGER NOT NULL CHECK(protocol_version IN (1, 2, 3)))";
const V38_SESSION_OWNERS: &str = "DROP INDEX session_owners_by_agent;\nALTER TABLE session_owners RENAME TO session_owners_v37;\nCREATE TABLE session_owners(session_id TEXT PRIMARY KEY REFERENCES agent_sessions(session_id), agent_id TEXT NOT NULL REFERENCES agents(agent_id), protocol_version INTEGER NOT NULL CHECK(protocol_version IN (1, 2, 3, 4)));\nINSERT INTO session_owners SELECT session_id, agent_id, protocol_version FROM session_owners_v37;\nDROP TABLE session_owners_v37;\nCREATE INDEX session_owners_by_agent ON session_owners(agent_id, protocol_version, session_id);";
const AGENT_SESSIONS_BEFORE_V30: &str = "CREATE TABLE agent_sessions (session_id TEXT NOT NULL PRIMARY KEY, config TEXT NOT NULL, created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), leader_session_id TEXT REFERENCES agent_sessions(session_id))";
const AGENT_SESSIONS_BEFORE_V42: &str = "CREATE TABLE agent_sessions (session_id TEXT NOT NULL PRIMARY KEY, config TEXT NOT NULL, created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), leader_session_id TEXT REFERENCES agent_sessions(session_id), origin TEXT NOT NULL DEFAULT 'unknown' CHECK (origin IN ('client', 'acp', 'internal', 'unknown')))";
const V42_AGENT_SESSIONS: &str = "DROP INDEX agent_sessions_by_leader;
PRAGMA legacy_alter_table=ON;
ALTER TABLE agent_sessions RENAME TO agent_sessions_v41;
CREATE TABLE agent_sessions (session_id TEXT NOT NULL PRIMARY KEY, config TEXT NOT NULL, created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), leader_session_id TEXT REFERENCES agent_sessions(session_id), origin TEXT NOT NULL DEFAULT 'unknown' CHECK (origin IN ('client', 'acp', 'internal', 'unknown', 'automation')));
INSERT INTO agent_sessions SELECT session_id, config, created_at_ms, leader_session_id, origin FROM agent_sessions_v41;
DROP TABLE agent_sessions_v41;
CREATE INDEX agent_sessions_by_leader ON agent_sessions(leader_session_id);
PRAGMA legacy_alter_table=OFF;";
const TIMELINE_EVENTS_BEFORE_V31: &str = "CREATE TABLE timeline_events (session_id TEXT NOT NULL, branch_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence > 0), last_sequence INTEGER NOT NULL CHECK (last_sequence >= sequence), kind TEXT NOT NULL, body TEXT NOT NULL, event_id TEXT, PRIMARY KEY (session_id, branch_id, sequence), FOREIGN KEY (session_id, branch_id) REFERENCES timeline_branches(session_id, branch_id))";
const V27_COLUMNS: &str = "ALTER TABLE agent_sessions ADD COLUMN leader_session_id TEXT REFERENCES agent_sessions(session_id);
ALTER TABLE agents ADD COLUMN owner_session_id TEXT REFERENCES agent_sessions(session_id);";
const V30_COLUMNS: &str = "ALTER TABLE agent_sessions ADD COLUMN origin TEXT NOT NULL DEFAULT 'unknown' CHECK (origin IN ('client', 'acp', 'internal', 'unknown'));
UPDATE agent_sessions SET origin='internal' WHERE leader_session_id IS NOT NULL;";
const V31_COLUMNS: &str =
    "ALTER TABLE timeline_events ADD COLUMN context_render INTEGER NOT NULL DEFAULT 0;
ALTER TABLE timeline_events ADD COLUMN context_state INTEGER NOT NULL DEFAULT 0;";
const WORKTREE_DIRECTORIES_BEFORE_V45: &str = "CREATE TABLE worktree_directories (repository TEXT NOT NULL, root TEXT NOT NULL, PRIMARY KEY (repository, root))";
const V45_COLUMNS: &str = "ALTER TABLE worktree_directories ADD COLUMN last_used_at_ms INTEGER";
const SESSION_WORKTREES_BEFORE_V55: &str = "CREATE TABLE session_worktrees (session_id TEXT NOT NULL REFERENCES agent_sessions(session_id), repository TEXT NOT NULL, root TEXT NOT NULL, subtree TEXT NOT NULL, PRIMARY KEY (session_id, repository, root), FOREIGN KEY (repository, root) REFERENCES worktree_directories(repository, root))";
const V55_COLUMNS: &str = "ALTER TABLE session_worktrees ADD COLUMN source_cwd TEXT";
const UPGRADES: [(u32, &[&str]); 47] = [
    (
        13,
        &[
            "session_files",
            "session_file_owners",
            "session_file_owners_by_file",
        ],
    ),
    (15, &["session_metadata"]),
    (16, &[]),
    (17, &[]),
    (18, &[]),
    (19, &[]),
    (20, &[]),
    (21, &[]),
    (
        22,
        &[
            "session_catalog",
            "session_catalog_by_activity",
            "session_catalog_with_preview",
        ],
    ),
    (23, &[]),
    (24, &[]),
    (25, &[]),
    (26, &["agents_by_owner", "agent_sessions_by_leader"]),
    (27, &["session_grants"]),
    (
        28,
        &["session_output_owners", "session_output_owners_by_path"],
    ),
    (29, &[]),
    (30, &["timeline_events_positions"]),
    (31, &["timeline_events_context"]),
    (
        32,
        &[
            "worktree_directories",
            "session_worktrees",
            "session_worktrees_by_directory",
        ],
    ),
    (33, &[]),
    (34, &["timeline_input_submissions"]),
    (
        35,
        &[
            "timeline_events_requests",
            "timeline_events_inputs",
            "timeline_events_users",
            "timeline_text",
            "timeline_text_partition",
            "timeline_text_fts",
            "timeline_text_delete",
            "timeline_text_tails",
        ],
    ),
    (
        36,
        &[
            "timeline_member_nodes",
            "timeline_member_roots",
            "timeline_member_origins",
            "timeline_member_terminals",
        ],
    ),
    (37, &[]),
    (38, &["timeline_array_elements"]),
    (
        39,
        &[
            "timeline_output_ids",
            "timeline_output_ids_by_position",
            "timeline_events_turns",
            "timeline_events_scopes",
            "timeline_events_source_positions",
        ],
    ),
    (40, &[]),
    (41, &[]),
    (42, &[]),
    (43, &[]),
    (44, &[]),
    (45, &[]),
    (46, &["timeline_events_branch_interrupts"]),
    (47, &[]),
    (48, &[]),
    (49, &[]),
    (
        50,
        &[
            "provider_query_records",
            "provider_query_records_by_state",
            "provider_query_records_by_kind",
            "provider_bundle",
            "provider_catalog_revision",
            "provider_models",
            "provider_models_by_model",
        ],
    ),
    (
        51,
        &[
            "provider_model_state",
            "provider_sources",
            "provider_bases",
            "provider_names",
            "provider_name_keys",
            "provider_models_by_position",
        ],
    ),
    (52, &[]),
    (53, &[]),
    (54, &["session_worktrees_origins"]),
    (55, &["session_catalog_by_workspace"]),
    (56, &["session_launch_keys"]),
    (57, &[]),
    (58, &[]),
    (59, &[]),
    (60, &[]),
];

pub(super) fn upgrade_additive_format_in_place(connection: &Connection, from: u32) -> Result<()> {
    debug_assert!((FORMAT_BEFORE_CONTENT_COMPRESSION..FORMAT).contains(&from));
    let actual = schema(connection)?;
    if actual
        .iter()
        .any(|(name, sql)| name == "timeline_content" && sql == TIMELINE_CONTENT_BEFORE_V63)
    {
        connection.execute_batch(V63_COLUMNS).map_err(storage)?;
    }
    for (name, sql) in super::members::INDEXES {
        if !actual.iter().any(|(existing, _)| existing == name) {
            connection.execute_batch(sql).map_err(storage)?;
        }
    }
    connection
        .execute_batch("DROP TABLE agent_store_format")
        .map_err(storage)?;
    connection
        .execute_batch(&format_table(FORMAT))
        .map_err(storage)?;
    connection
        .execute("INSERT INTO agent_store_format VALUES (?1)", [FORMAT])
        .map_err(storage)?;
    Ok(())
}

pub(super) const TIMELINE_CONTENT_BEFORE_V63: &str = "CREATE TABLE timeline_content (session_id TEXT NOT NULL, hash BLOB NOT NULL CHECK (length(hash) = 32), kind TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (session_id, hash), FOREIGN KEY (session_id) REFERENCES agent_sessions(session_id))";
const V63_COLUMNS: &str = "ALTER TABLE timeline_content ADD COLUMN refs TEXT;
ALTER TABLE timeline_content ADD COLUMN encoding INTEGER NOT NULL DEFAULT 0;";

pub(super) fn format_table(version: u32) -> String {
    format!(
        "CREATE TABLE agent_store_format (version INTEGER NOT NULL PRIMARY KEY CHECK (version = {version}))"
    )
}
fn legacy_v61_sql(name: &str, current: &'static str) -> &'static str {
    LEGACY_V61_OVERRIDES
        .iter()
        .find(|(override_name, _)| *override_name == name)
        .map_or(current, |(_, sql)| *sql)
}
fn schema_of(version: u32) -> Vec<(&'static str, String)> {
    if (FORMAT_BEFORE_CONTENT_COMPRESSION..=FORMAT).contains(&version) {
        return SCHEMA
            .iter()
            .chain(super::text::SCHEMA)
            .chain(super::members::SCHEMA)
            .chain(
                super::members::INDEXES
                    .iter()
                    .filter(|_| version >= FORMAT_MEMBER_INDEX),
            )
            .chain(super::arrays::SCHEMA)
            .chain(super::identities::SCHEMA)
            .map(|(name, sql)| {
                let sql = match *name {
                    "agent_store_format" => format_table(version),
                    "timeline_content" if version == FORMAT_BEFORE_CONTENT_COMPRESSION => {
                        TIMELINE_CONTENT_BEFORE_V63.to_owned()
                    }
                    _ => (*sql).to_owned(),
                };
                (*name, sql)
            })
            .collect();
    }
    SCHEMA
        .iter()
        .map(|&(name, sql)| (name, legacy_v61_sql(name, sql)))
        .chain(PROVIDER_V51.iter().copied().filter(|(name, _)| {
            version == 51 && !SCHEMA.iter().any(|(current, _)| current == name)
        }))
        .chain(super::text::LEGACY_SCHEMA_V61.iter().copied())
        .chain(super::members::SCHEMA.iter().copied())
        .chain(super::arrays::LEGACY_SCHEMA_V61.iter().copied())
        .chain(super::identities::LEGACY_SCHEMA_V61.iter().copied())
        .chain(
            LEGACY_INDEXES
                .iter()
                .filter(|(_, _, from, through)| *from <= version && version <= *through)
                .map(|&(name, sql, _, _)| (name, sql)),
        )
        .filter(|(name, _)| {
            !UPGRADES
                .iter()
                .any(|(from, added)| *from >= version && added.contains(name))
        })
        .map(|(name, sql)| {
            let sql = match name {
                "agent_store_format" => format_table(version),
                "agent_sessions" if version < 27 => AGENT_SESSIONS_BEFORE_V27.to_owned(),
                "agent_sessions" if version < 30 => AGENT_SESSIONS_BEFORE_V30.to_owned(),
                "agent_sessions" if version < 42 => AGENT_SESSIONS_BEFORE_V42.to_owned(),
                "worktree_directories" if version < 45 => {
                    WORKTREE_DIRECTORIES_BEFORE_V45.to_owned()
                }
                "session_worktrees" if version < 55 => SESSION_WORKTREES_BEFORE_V55.to_owned(),
                "session_owners" if version < 41 => SESSION_OWNERS_BEFORE_V38.to_owned(),
                "agents" if version < 27 => AGENTS_BEFORE_V27.to_owned(),
                "timeline_events" if version < 31 => TIMELINE_EVENTS_BEFORE_V31.to_owned(),
                "timeline_events_requests" | "timeline_events_inputs" | "timeline_events_users"
                    if version < 38 =>
                {
                    sql.split(" WHERE ")
                        .next()
                        .expect("index definition")
                        .to_owned()
                }
                _ if version == 51 && name.starts_with("provider_") => PROVIDER_V51
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map_or(sql, |(_, sql)| *sql)
                    .to_owned(),
                _ => sql.to_owned(),
            };
            (name, sql)
        })
        .collect()
}

fn main_schema(version: u32) -> Vec<(&'static str, String)> {
    schema_of(36)
        .into_iter()
        .map(|(name, sql)| {
            let sql = match name {
                "agent_store_format" => format_table(version),
                "session_owners" if version == 38 => SCHEMA
                    .iter()
                    .find(|(name, _)| *name == "session_owners")
                    .expect("owner schema")
                    .1
                    .to_owned(),
                _ => sql,
            };
            (name, sql)
        })
        .collect()
}

fn resume_schema(version: u32) -> Vec<(&'static str, String)> {
    schema_of(44)
        .into_iter()
        .chain(
            LEGACY_V61_OVERRIDES
                .iter()
                .filter(|(name, _)| *name == "timeline_events_branch_interrupts")
                .map(|(name, sql)| (*name, (*sql).to_owned())),
        )
        .map(|(name, sql)| {
            let sql = match name {
                "agent_store_format" => format_table(version),
                "agent_sessions" if version == 42 => AGENT_SESSIONS_BEFORE_V42.to_owned(),
                _ => sql,
            };
            (name, sql)
        })
        .collect()
}

fn same_schema(actual: &[(String, String)], mut expected: Vec<(&str, String)>) -> bool {
    debug_assert!(
        actual.is_sorted_by(|a, b| a.0 <= b.0),
        "actual schema must be sorted by name"
    );
    expected.sort_unstable();
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected)
            .all(|((name, sql), (expected_name, expected_sql))| {
                name == expected_name && *sql == expected_sql
            })
}
pub(super) const DERIVED_INDEXES: &[(&str, &str)] = &[
    (
        "timeline_events_by_kind",
        "CREATE INDEX IF NOT EXISTS timeline_events_by_kind ON timeline_events(session_id, branch_id, kind, sequence, uuid_id, event_id)",
    ),
    (
        "agent_sessions_session_id_nocase",
        "CREATE INDEX IF NOT EXISTS agent_sessions_session_id_nocase ON agent_sessions(session_id COLLATE NOCASE)",
    ),
    (
        "agent_sessions_session_id_non_ascii_word",
        "CREATE INDEX IF NOT EXISTS agent_sessions_session_id_non_ascii_word ON agent_sessions(session_id) WHERE session_id GLOB '*[^0-9A-Za-z_-]*'",
    ),
];
const LEGACY_DERIVED_INDEXES: &[(&str, &str)] = &[
    (
        "timeline_events_by_kind",
        "CREATE INDEX IF NOT EXISTS timeline_events_by_kind ON timeline_events(session_id, branch_id, kind, sequence, event_id)",
    ),
    (
        "agent_sessions_session_id_nocase",
        "CREATE INDEX IF NOT EXISTS agent_sessions_session_id_nocase ON agent_sessions(session_id COLLATE NOCASE)",
    ),
    (
        "agent_sessions_session_id_non_ascii_word",
        "CREATE INDEX IF NOT EXISTS agent_sessions_session_id_non_ascii_word ON agent_sessions(session_id) WHERE session_id GLOB '*[^0-9A-Za-z_-]*'",
    ),
];
const RETIRED_DERIVED_INDEXES: &[&str] = &["timeline_history_anchors", "timeline_policy_turns"];
pub(super) fn schema(connection: &Connection) -> Result<Vec<(String, String)>> {
    let derived = DERIVED_INDEXES
        .iter()
        .map(|(name, _)| *name)
        .chain(RETIRED_DERIVED_INDEXES.iter().copied())
        .collect::<Vec<_>>();
    let placeholders = vec!["?"; derived.len()].join(",");
    let mut query = connection
        .prepare(&format!(
            "SELECT name, sql FROM sqlite_master \
             WHERE name NOT LIKE 'sqlite_%' AND name NOT IN ({placeholders})
               AND name NOT IN (SELECT name FROM pragma_table_list WHERE type='shadow' AND name LIKE 'timeline_text_fts_%') ORDER BY name"
        ))
        .map_err(storage)?;
    let objects = query
        .query_map(rusqlite::params_from_iter(derived), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)?;
    Ok(objects)
}
pub(super) fn known_format(actual: &[(String, String)], marker: Option<i64>) -> Option<u32> {
    let matches = |version: u32| same_schema(actual, schema_of(version));
    if let Some(marker) = marker
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= FORMAT)
        && matches(marker)
    {
        return Some(marker);
    }
    (FORMAT_BEFORE_CONTENT_COMPRESSION..=FORMAT)
        .chain([LEGACY_V61_FORMAT])
        .chain(UPGRADES.iter().map(|(from, _)| *from))
        .find(|version| matches(*version))
        .or_else(|| {
            [42, 43, 44]
                .into_iter()
                .find(|version| same_schema(actual, resume_schema(*version)))
        })
        .or_else(|| {
            [37, 38]
                .into_iter()
                .find(|version| same_schema(actual, main_schema(*version)))
        })
}
pub(super) fn markers(connection: &Connection) -> Result<Vec<i64>> {
    connection
        .prepare("SELECT version FROM agent_store_format")
        .map_err(storage)?
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)
}

pub(super) fn storage(error: impl std::fmt::Display + 'static) -> AgentError {
    let sqlite = (&error as &dyn std::any::Any).downcast_ref::<rusqlite::Error>();
    match sqlite.and_then(rusqlite::Error::sqlite_error_code) {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            AgentError::StorageBusy(error.to_string())
        }
        _ => AgentError::Storage(error.to_string()),
    }
}

pub(super) fn violations(connection: &Connection) -> Result<BTreeMap<(String, String), i64>> {
    let mut counts = BTreeMap::new();
    let mut check = connection
        .prepare("SELECT * FROM pragma_foreign_key_check")
        .map_err(storage)?;
    let mut rows = check.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let table: String = row.get(0).map_err(storage)?;
        let parent: String = row.get(2).map_err(storage)?;
        *counts.entry((table, parent)).or_insert(0) += 1;
    }
    Ok(counts)
}

pub(super) fn grew(
    after: BTreeMap<(String, String), i64>,
    before: &BTreeMap<(String, String), i64>,
) -> Option<(String, String, i64, i64)> {
    after.into_iter().find_map(|(pair, count)| {
        let found = before.get(&pair).copied().unwrap_or(0);
        (count > found).then_some((pair.0, pair.1, found, count))
    })
}

#[derive(Clone, Copy)]
pub(super) struct UpgradeNote {
    pid: u32,
    from: u32,
    to: u32,
}

pub(super) enum StartupFailure {
    Newer {
        marker: i64,
    },
    MigrationRequired {
        from: u32,
        bytes: u64,
        free_bytes_needed: u64,
    },
    MigrationFailed {
        detail: String,
        from: Option<u32>,
        backup: Option<std::path::PathBuf>,
    },
    Mismatched {
        schema: u32,
        marker: Option<i64>,
    },
    Unrecognized {
        marker: Option<i64>,
    },
    TooOld {
        marker: i64,
    },
    Owned {
        upgrade: Option<UpgradeNote>,
    },
}
impl StartupFailure {
    fn note(&self, path: &std::path::Path) -> String {
        let path = path.display();
        let body = match self {
            Self::Newer { marker } => format!(
                "Cannot open native store {path}.\n  Store format: v{marker}\n  Daemon format: v{FORMAT}\n  This daemon cannot read the store. Existing data was preserved.\n  Run a build supporting v{marker}, or use --home PATH for a separate environment."
            ),
            Self::MigrationRequired {
                from,
                bytes,
                free_bytes_needed,
            } => format!(
                "The native store needs an offline upgrade from v{from} to v{FORMAT}.\n  Store: {path}\n  Store size: {bytes} bytes (database and WAL).\n  Free space needed: about {free_bytes_needed} bytes for the rewrite and backup.\n  Large stores can take several minutes or longer, depending on disk speed."
            ),
            Self::MigrationFailed {
                detail,
                from,
                backup,
            } => {
                let preserved = match (from, backup) {
                    (_, Some(backup)) => {
                        format!("The pre-migration copy is kept at {}.", backup.display())
                    }
                    (Some(_), None) => {
                        format!("The store at {path} was left exactly as it was.")
                    }
                    (None, None) => "Existing data is still beside the store.".to_owned(),
                };
                format!(
                    "Cannot open native store {path}.\n  Daemon format: v{FORMAT}\n  The automatic format migration did not finish, so the daemon did not start.\n  Migration error: {detail}\n  {preserved}\n  Fix the cause and start again, or use --home PATH for a separate environment."
                )
            }
            Self::Mismatched { schema, marker } => {
                let store = match marker {
                    Some(marker) => format!("v{marker} (schema is v{schema})"),
                    None => format!("v{schema} (format marker is missing or ambiguous)"),
                };
                format!(
                    "Cannot open native store {path}.\n  Store format: {store}\n  Daemon format: v{FORMAT}\n  The store's format marker and schema disagree. Existing data was preserved.\n  Use the build that wrote this store, or use --home PATH for a separate environment."
                )
            }
            Self::Unrecognized { marker } => {
                let store = match marker {
                    Some(marker) => format!("v{marker} (unrecognized schema)"),
                    None => "unrecognized".to_owned(),
                };
                format!(
                    "Cannot open native store {path}.\n  Store format: {store}\n  Daemon format: v{FORMAT}\n  The store is not a format this daemon recognizes. Existing data was preserved.\n  Use the build that wrote this store, or use --home PATH for a separate environment."
                )
            }
            Self::TooOld { marker } => format!(
                "Cannot open native store {path}.\n  Store format: v{marker} (no longer read by this daemon)\n  Daemon format: v{FORMAT}\n  This daemon cannot read the store. Existing data was preserved.\n  Use a build that reads v{marker}, or use --home PATH for a separate environment."
            ),
            Self::Owned {
                upgrade: Some(upgrade),
            } => format!(
                "Cannot open native store {path}.\n  Another dimcode-server (pid {}) is upgrading it from format v{} to v{}.\n  The store stays with that process until the upgrade finishes; wait for it, then run the command again.",
                upgrade.pid, upgrade.from, upgrade.to
            ),
            Self::Owned { upgrade: None } => format!(
                "Cannot open native store {path}.\n  Another dimcode-server is using the store.\n  Wait for it to finish, then run the command again."
            ),
        };
        let mut note = format!(
            "dimcode-startup-failure v1 pid={}\n{body}",
            std::process::id()
        );
        use std::fmt::Write as _;
        match self {
            Self::Newer { marker } => {
                let _ = write!(note, "\nstore-newer found={marker} supported={FORMAT}");
            }
            Self::MigrationRequired { from, .. } => {
                let _ = write!(note, "\nstore-migration-required from={from}");
            }
            _ => {}
        }
        note
    }
}

pub(super) fn startup_note_path(path: &std::path::Path) -> PathBuf {
    let mut note = path.as_os_str().to_os_string();
    note.push(".startup");
    PathBuf::from(note)
}

pub(super) fn startup_failure_note_path(path: &std::path::Path, pid: u32) -> PathBuf {
    let mut note = startup_note_path(path).into_os_string();
    note.push(format!(".failure.{pid}"));
    PathBuf::from(note)
}

pub(super) fn single_marker(markers: &[i64]) -> Option<i64> {
    (markers.len() == 1).then(|| markers[0])
}

fn write_note(target: &Path, note: &str) {
    let temp = target.with_file_name(format!(
        "{}.{}.tmp",
        target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("dimcode.sqlite.startup"),
        uuid::Uuid::new_v4()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(note.as_bytes())?;
        drop(file);
        #[cfg(windows)]
        let _ = std::fs::remove_file(target);
        std::fs::rename(&temp, target)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

pub(super) fn write_startup_failure(path: &std::path::Path, failure: StartupFailure) {
    write_note(
        &startup_failure_note_path(path, std::process::id()),
        &failure.note(path),
    );
}

pub(super) fn owned_database_error(
    path: &std::path::Path,
    upgrade: Option<UpgradeNote>,
) -> AgentError {
    match upgrade {
        Some(upgrade) => storage(format!(
            "another process owns the SQLite database: {} (dimcode-server pid {} is upgrading it from format v{} to v{})",
            path.display(),
            upgrade.pid,
            upgrade.from,
            upgrade.to
        )),
        None => storage(format!(
            "another process owns the SQLite database: {}",
            path.display()
        )),
    }
}

const STALE_FAILURE_NOTE_AGE: Duration = Duration::from_secs(60);

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: kill with signal 0 only checks process existence and does not send a signal.
        let result = unsafe { libc::kill(pid, 0) };
        result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess queries an existing process handle without mutating process state.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return std::io::Error::last_os_error().raw_os_error()
                == Some(ERROR_ACCESS_DENIED as i32);
        }
        // SAFETY: handle is a non-null process handle returned by OpenProcess above.
        unsafe { CloseHandle(handle) };
        true
    }
}

fn parse_failure_note_pid(file_name: &str, prefix: &str) -> Option<u32> {
    let suffix = file_name.strip_prefix(prefix)?;
    if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let pid: u32 = suffix.parse().ok()?;
    (pid != 0 && pid.to_string() == suffix).then_some(pid)
}

fn is_genuine_failure_note(path: &std::path::Path, pid: u32) -> bool {
    let Some(text) = read_note(path) else {
        return false;
    };
    let Some((header, _)) = text.split_once('\n') else {
        return false;
    };
    header == format!("dimcode-startup-failure v1 pid={pid}")
}

fn sweep_stale_failure_notes(path: &std::path::Path) {
    let self_pid = std::process::id();
    let self_note = startup_failure_note_path(path, self_pid);
    if is_genuine_failure_note(&self_note, self_pid) {
        let _ = std::fs::remove_file(&self_note);
    }
    let Some(parent) = path.parent() else {
        return;
    };
    let Some(prefix) = startup_note_path(path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| format!("{name}.failure."))
    else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|name| parse_failure_note_pid(name, &prefix))
        else {
            continue;
        };
        if pid == self_pid || pid_alive(pid) {
            continue;
        }
        let entry_path = entry.path();
        let aged = std::fs::symlink_metadata(&entry_path)
            .ok()
            .filter(|meta| meta.is_file())
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= STALE_FAILURE_NOTE_AGE);
        if aged && is_genuine_failure_note(&entry_path, pid) {
            let _ = std::fs::remove_file(&entry_path);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum UpgradeStage {
    Images,
    Index,
    Verify,
}
impl UpgradeStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Images => "images",
            Self::Index => "index",
            Self::Verify => "verify",
        }
    }
}

pub(super) fn write_startup_progress(
    path: &std::path::Path,
    from: u32,
    to: u32,
    counter: u64,
    stage: UpgradeStage,
) {
    write_note(
        &startup_note_path(path),
        &format!(
            "dimcode-startup-progress v1 pid={}\nstore-upgrade from={from} to={to} progress={counter} stage={}\n",
            std::process::id(),
            stage.as_str()
        ),
    );
}

pub(crate) struct AssemblyProgress {
    note: PathBuf,
    handle: tokio::runtime::Handle,
    state: Mutex<AssemblyNote>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssemblyPhase {
    Pending,
    Active,
    Stopped,
}

struct AssemblyNote {
    phase: AssemblyPhase,
    counter: u64,
    written: u64,
    last_write: Option<Instant>,
    trailing: bool,
}

const ASSEMBLY_REPORT_INTERVAL: Duration = Duration::from_millis(500);

#[cfg(feature = "testing")]
pub fn assembly_report_interval() -> Duration {
    ASSEMBLY_REPORT_INTERVAL
}

impl AssemblyProgress {
    pub(crate) fn new(database: &Path, handle: tokio::runtime::Handle) -> Self {
        let resolved = database.canonicalize();
        let database = resolved.as_deref().unwrap_or(database);
        Self {
            note: startup_note_path(database),
            handle,
            state: Mutex::new(AssemblyNote {
                phase: AssemblyPhase::Pending,
                counter: 0,
                written: 0,
                last_write: None,
                trailing: false,
            }),
        }
    }

    pub(crate) fn store_opened(&self, migrated: bool) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.phase == AssemblyPhase::Pending {
            state.phase = AssemblyPhase::Active;
            if migrated {
                state.counter += 1;
                state.written = state.counter;
                state.last_write = Some(Instant::now());
                write_assembly_note(&self.note, state.written);
            }
        }
    }

    pub(crate) fn progress(self: &Arc<Self>) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.phase != AssemblyPhase::Active {
            return;
        }
        state.counter += 1;
        let due = state
            .last_write
            .is_none_or(|last| now.duration_since(last) >= ASSEMBLY_REPORT_INTERVAL);
        if due {
            state.written = state.counter;
            state.last_write = Some(now);
            write_assembly_note(&self.note, state.written);
        } else if !state.trailing {
            state.trailing = true;
            let wake =
                state.last_write.expect("not due only after a write") + ASSEMBLY_REPORT_INTERVAL;
            let this = self.clone();
            self.handle
                .spawn(async move { this.trailing_write(wake).await });
        }
    }

    async fn trailing_write(self: Arc<Self>, mut wake: Instant) {
        loop {
            tokio::time::sleep_until(wake.into()).await;
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.phase != AssemblyPhase::Active {
                state.trailing = false;
                return;
            }
            let Some(last) = state.last_write else {
                state.trailing = false;
                return;
            };
            let due = last + ASSEMBLY_REPORT_INTERVAL;
            if Instant::now() < due {
                wake = due;
                drop(state);
                continue;
            }
            if state.counter > state.written {
                state.written = state.counter;
                state.last_write = Some(Instant::now());
                write_assembly_note(&self.note, state.written);
            }
            state.trailing = false;
            return;
        }
    }

    pub(crate) fn finish(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.phase = AssemblyPhase::Stopped;
        let _ = std::fs::remove_file(&self.note);
    }

    pub(crate) fn stop(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .phase = AssemblyPhase::Stopped;
    }
}

fn write_assembly_note(path: &Path, counter: u64) {
    write_note(
        path,
        &format!(
            "dimcode-startup-progress v1 pid={}\nassembly progress={counter}\n",
            std::process::id()
        ),
    );
}

fn read_note(path: &std::path::Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 16 * 1024 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return None;
        }
    }
    String::from_utf8(std::fs::read(path).ok()?).ok()
}

pub(super) fn upgrade_note(path: &std::path::Path) -> Option<UpgradeNote> {
    let text = read_note(&startup_note_path(path))?;
    let (header, body) = text.split_once('\n')?;
    let pid = header
        .strip_prefix("dimcode-startup-progress v1 pid=")?
        .parse()
        .ok()?;
    let mut fields = body.lines().next()?.split_whitespace();
    if fields.next()? != "store-upgrade" {
        return None;
    }
    let (mut from, mut to) = (None, None);
    for field in fields {
        let (name, value) = field.split_once('=')?;
        match name {
            "from" => from = Some(value.parse().ok()?),
            "to" => to = Some(value.parse().ok()?),
            _ => {}
        }
    }
    Some(UpgradeNote {
        pid,
        from: from?,
        to: to?,
    })
}

#[derive(Clone)]
pub(crate) struct LaunchKeyInput {
    pub launch_id: String,
    pub fingerprint: String,
    pub policy: String,
    pub worktree: Option<String>,
    pub reserved_at_ms: i64,
}

pub(crate) struct LaunchKeyRecord {
    pub launch_id: String,
    pub fingerprint: String,
    pub session_id: Option<String>,
    pub policy: Option<String>,
    pub worktree: Option<String>,
    pub published: bool,
    pub created_at_ms: i64,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the record carries the creation transaction fields"
)]
pub(super) fn record_launch_key(
    connection: &Connection,
    launch_id: &str,
    fingerprint: &str,
    session_id: &str,
    policy: &str,
    worktree: Option<&str>,
    reserved_at_ms: i64,
    now_ms: i64,
) -> Result<()> {
    let changed = connection
        .execute(
            "INSERT INTO session_launch_keys \
             (launch_id, fingerprint, session_id, policy, worktree, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(launch_id) DO UPDATE SET session_id=excluded.session_id, \
             fingerprint=excluded.fingerprint, policy=excluded.policy, worktree=excluded.worktree \
             WHERE session_launch_keys.session_id IS NULL \
             AND session_launch_keys.created_at_ms=?7",
            rusqlite::params![
                launch_id,
                fingerprint,
                session_id,
                policy,
                worktree,
                now_ms,
                reserved_at_ms
            ],
        )
        .map_err(error)?;
    if changed != 1 {
        return Err(AgentError::Reloading("launch creation".into()));
    }
    Ok(())
}

pub struct SqliteStorage {
    pub(super) defaults: Mutex<std::collections::BTreeMap<String, String>>,
    pub(super) timeline_memo: Mutex<super::timeline::Memo>,
    pub(super) connection: Mutex<Option<Connection>>,
    pub(super) readers: Readers,
    admission: Mutex<Admission>,
    idle: tokio::sync::Notify,
    pub(super) path: PathBuf,
    pub(super) launch_flights: Arc<Mutex<HashMap<String, u64>>>,
    pub(super) output_root: PathBuf,
    pub(super) format: u32,
}
const READ_CONNECTIONS: usize = 4;
pub(super) struct Readers {
    state: Mutex<ReaderState>,
    available: Condvar,
    demand: bool,
}
struct ReaderState {
    idle: Vec<Connection>,
    open: usize,
    running: usize,
}
struct ReaderLease<'a> {
    readers: &'a Readers,
    connection: Option<Connection>,
}
impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        let mut state = self
            .readers
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.running -= 1;
        if let Some(connection) = self.connection.take() {
            state.idle.push(connection);
        }
        if state.running == 0 {
            while state.idle.len() > 1 {
                close_reader(state.idle.pop().unwrap());
                state.open -= 1;
            }
        }
        self.readers.available.notify_one();
    }
}
impl Readers {
    fn demand() -> Self {
        Self {
            state: Mutex::new(ReaderState {
                idle: Vec::new(),
                open: 0,
                running: 0,
            }),
            available: Condvar::new(),
            demand: true,
        }
    }
    fn none() -> Self {
        Self {
            state: Mutex::new(ReaderState {
                idle: Vec::new(),
                open: 0,
                running: 0,
            }),
            available: Condvar::new(),
            demand: false,
        }
    }
    fn run<T>(
        &self,
        path: &Path,
        operation: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        let mut lease = ReaderLease {
            readers: self,
            connection: None,
        };
        lease.connection = Some(self.acquire(path)?);
        operation(
            lease
                .connection
                .as_mut()
                .expect("a reader was acquired above"),
        )
    }
    fn acquire(&self, path: &Path) -> Result<Connection> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.running += 1;
        loop {
            if let Some(connection) = state.idle.pop() {
                return Ok(connection);
            }
            if state.open < READ_CONNECTIONS {
                state.open += 1;
                drop(state);
                return match reader_connection(path) {
                    Ok(connection) => Ok(connection),
                    Err(error) => {
                        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        state.open -= 1;
                        Err(error)
                    }
                };
            }
            state = self
                .available
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
    #[cfg(feature = "testing")]
    fn live(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.open
    }
}
fn reader_connection(path: &Path) -> Result<Connection> {
    let connection = super::encryption::open_read_only(path)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(storage)?;
    connection
        .pragma_update(None, "cache_size", -READER_CACHE_KIB)
        .map_err(storage)?;
    functions(&connection)?;
    Ok(connection)
}
fn close_reader(connection: Connection) {
    if let Err((_, failure)) = connection.close() {
        tracing::error!(phase = "reader", %failure, "storage.transaction");
    }
}
fn busy(retries: i32) -> bool {
    if retries >= 5000 {
        return false;
    }
    std::thread::sleep(Duration::from_millis(1));
    true
}
pub(super) fn functions(connection: &Connection) -> Result<()> {
    connection
        .create_scalar_function(
            "catalog_fold",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC
                | rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |ctx| {
                Ok(ctx
                    .get::<Option<String>>(0)?
                    .map(|text| text.to_lowercase()))
            },
        )
        .map_err(storage)?;
    super::compact::register_functions(connection)?;
    super::query::register(connection)
}
struct Admission {
    closed: bool,
    running: usize,
    lease: Option<DatabaseLease>,
}
fn interrupted_cutover(path: &Path) -> AgentError {
    storage(format!(
        "native store at {} has an interrupted offline migration cutover; run `dimcode daemon migrate` to complete recovery",
        path.display()
    ))
}

pub struct DatabaseLease(File);

impl DatabaseLease {
    pub fn try_acquire_existing(path: &Path) -> Result<Option<(PathBuf, Self)>> {
        let target = path.canonicalize().map_err(storage)?;
        let Ok(lease) = try_lock_database(&target)? else {
            return Ok(None);
        };
        if path != target && super::migrate::has_pending_cutover(path) {
            return Err(interrupted_cutover(path));
        }
        Ok(Some((target, lease)))
    }
}

impl Drop for DatabaseLease {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
pub(super) fn try_lock_database(path: &Path) -> Result<std::result::Result<DatabaseLease, ()>> {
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
        Ok(()) => Ok(Ok(DatabaseLease(admission))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Err(())),
        Err(std::fs::TryLockError::Error(error)) => Err(storage(error)),
    }
}
struct Operation(Arc<SqliteStorage>);
impl Drop for Operation {
    fn drop(&mut self) {
        let mut admission = self.0.admission.lock().unwrap();
        admission.running -= 1;
        if admission.running == 0 {
            self.0.idle.notify_waiters();
        }
    }
}
pub(super) fn upgrade_legacy_to_v61(
    connection: &Connection,
    actual: &[(String, String)],
    version: u32,
    real_db_path: &Path,
) -> Result<()> {
    let legacy_entries: Vec<(&str, &str)> = SCHEMA
        .iter()
        .map(|(name, sql)| {
            let sql = LEGACY_V61_OVERRIDES
                .iter()
                .find(|(override_name, _)| override_name == name)
                .map_or(*sql, |(_, override_sql)| *override_sql);
            (*name, sql)
        })
        .chain(super::text::LEGACY_SCHEMA_V61.iter().copied())
        .chain(super::members::SCHEMA.iter().copied())
        .chain(super::arrays::LEGACY_SCHEMA_V61.iter().copied())
        .chain(super::identities::LEGACY_SCHEMA_V61.iter().copied())
        .chain(LEGACY_INDEXES.iter().map(|&(name, sql, _, _)| (name, sql)))
        .collect();
    connection
        .execute_batch("DROP TABLE agent_store_format")
        .map_err(storage)?;
    connection
        .execute_batch(&format_table(LEGACY_V61_FORMAT))
        .map_err(storage)?;
    let resume = matches!(version, 42..=44) && same_schema(actual, resume_schema(version));
    let upgrade_from = if version >= 37
        && !actual
            .iter()
            .any(|(name, _)| name == "timeline_member_nodes")
    {
        36
    } else {
        version
    };
    let violations_before = violations(connection).map_err(storage)?;
    for (from, added) in UPGRADES.iter().filter(|(from, _)| *from >= upgrade_from) {
        if *from == 49 {
            super::image_upgrade::upgrade(connection, real_db_path)?;
        }
        if *from == 26 {
            connection.execute_batch(V27_COLUMNS).map_err(storage)?;
        }
        if *from == 29 {
            connection.execute_batch(V30_COLUMNS).map_err(storage)?;
        }
        if *from == 44
            && actual.iter().any(|(name, sql)| {
                name == "worktree_directories" && sql == WORKTREE_DIRECTORIES_BEFORE_V45
            })
        {
            connection.execute_batch(V45_COLUMNS).map_err(storage)?;
        }
        if *from == 54
            && actual.iter().any(|(name, sql)| {
                name == "session_worktrees" && sql == SESSION_WORKTREES_BEFORE_V55
            })
        {
            connection.execute_batch(V55_COLUMNS).map_err(storage)?;
        }
        if *from == 30 {
            connection.execute_batch(V31_COLUMNS).map_err(storage)?;
            let keys = |list: &[&str]| {
                list.iter()
                    .map(|key| format!("'{key}'"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            connection
                .execute_batch(&format!(
                    "UPDATE timeline_events SET context_render=1 WHERE kind IN ({});",
                    keys(dim_agent_types::CONTEXT_RENDER_KEYS)
                ))
                .map_err(storage)?;
            connection
                .execute_batch(&format!(
                    "UPDATE timeline_events SET context_state=1 WHERE kind IN ({});",
                    keys(dim_agent_types::CONTEXT_STATE_KEYS)
                ))
                .map_err(storage)?;
        }
        if *from == 31 && version == 31 {
            connection
                .execute_batch(
                    "DROP INDEX timeline_events_render; DROP INDEX timeline_events_state",
                )
                .map_err(storage)?;
        }
        for (_, sql) in legacy_entries
            .iter()
            .filter(|(name, _)| added.contains(name))
            .filter(|(name, _)| !(*from == 51 && *name == "provider_models_by_position"))
            .filter(|(name, _)| !(resume && *name == "timeline_events_branch_interrupts"))
        {
            connection.execute_batch(sql).map_err(storage)?;
        }
        if *from == 22 {
            super::catalog::backfill(connection)?;
        }
        if *from == 40
            && actual
                .iter()
                .any(|(name, sql)| name == "session_owners" && sql == SESSION_OWNERS_BEFORE_V38)
        {
            connection
                .execute_batch(V38_SESSION_OWNERS)
                .map_err(storage)?;
        }
        if *from == 36 {
            super::members::backfill(connection)?;
        }
        if *from == 37 && upgrade_from >= 36 {
            for (name, sql) in LEGACY_V61_OVERRIDES.iter().filter(|(name, _)| {
                matches!(
                    *name,
                    "timeline_events_requests" | "timeline_events_inputs" | "timeline_events_users"
                )
            }) {
                connection
                    .execute_batch(&format!("DROP INDEX {name}; {sql}"))
                    .map_err(storage)?;
            }
        }
        if *from == 39 && upgrade_from >= 37 {
            super::members::backfill_v40(connection)?;
        }
        if *from == 46 && !resume {
            for (_, sql) in LEGACY_DERIVED_INDEXES {
                connection.execute_batch(sql).map_err(storage)?;
            }
            super::members::backfill_v42(connection)?;
        }
        if *from == 51 {
            if upgrade_from == 51 {
                connection.execute_batch("DROP TRIGGER provider_models_insert; DROP TRIGGER provider_models_update; DROP TABLE provider_query_records; DROP TABLE provider_models; ALTER TABLE provider_bundle ADD COLUMN attempted INTEGER NOT NULL DEFAULT 0; ALTER TABLE provider_bundle ADD COLUMN naming_revision TEXT NOT NULL DEFAULT '';  ALTER TABLE provider_catalog_revision ADD COLUMN activation INTEGER NOT NULL DEFAULT 0;").map_err(storage)?;
                for (_, sql) in SCHEMA.iter().filter(|(name, _)| {
                    matches!(*name, "provider_models" | "provider_models_by_model")
                }) {
                    connection.execute_batch(sql).map_err(storage)?;
                }
                for table in ["provider_bundle", "provider_catalog_revision"] {
                    connection
                        .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_old"))
                        .map_err(storage)?;
                    connection
                        .execute_batch(SCHEMA.iter().find(|(name, _)| *name == table).unwrap().1)
                        .map_err(storage)?;
                    connection
                        .execute_batch(&format!(
                            "INSERT INTO {table} SELECT * FROM {table}_old; DROP TABLE {table}_old"
                        ))
                        .map_err(storage)?;
                }
            }
            connection
                .execute_batch(
                    SCHEMA
                        .iter()
                        .find(|(name, _)| *name == "provider_models_by_position")
                        .unwrap()
                        .1,
                )
                .map_err(storage)?;
            crate::provider::persistence::migrate(connection)?;
        }
        if *from == 38 {
            super::arrays::backfill_legacy(connection)?;
        }
        if *from == 41 || *from == 42 && version == 42 && resume {
            connection
                .execute_batch(V42_AGENT_SESSIONS)
                .map_err(storage)?;
        }
        if *from == 24 {
            connection
                .execute_batch("DROP INDEX timeline_events_by_end")
                .map_err(storage)?;
        }
        if *from == 60 {
            connection
                .execute_batch(
                    "DROP INDEX timeline_events_positions;
DROP INDEX timeline_tool_use_starts;
DROP INDEX IF EXISTS timeline_history_anchors;
DROP INDEX IF EXISTS timeline_policy_turns;",
                )
                .map_err(storage)?;
        }
        if *from == 25 {
            crate::provider::rewrite_stored_limits(connection)?;
        }
        if *from == 33 {
            super::catalog::backfill(connection)?;
        }
    }
    connection
        .execute(
            "INSERT INTO agent_store_format VALUES (?1)",
            [LEGACY_V61_FORMAT],
        )
        .map_err(storage)?;
    if known_format(&schema(connection)?, Some(i64::from(LEGACY_V61_FORMAT)))
        != Some(LEGACY_V61_FORMAT)
    {
        return Err(storage(
            "staged legacy native store has an unexpected v61 schema",
        ));
    }
    if let Some((table, parent, before, after)) =
        grew(violations(connection).map_err(storage)?, &violations_before)
    {
        return Err(storage(format!(
            "the staged store for {} holds {after} rows of {table} that name no {parent}, against {before} before legacy staging; the database was preserved",
            real_db_path.display()
        )));
    }
    Ok(())
}
impl SqliteStorage {
    pub fn open(path: PathBuf) -> Result<Arc<Self>> {
        Self::open_reporting(path, None, None, None)
    }
    pub fn open_with_output_root(path: PathBuf, output_root: PathBuf) -> Result<Arc<Self>> {
        Self::open_reporting(path, None, Some(output_root), None)
    }

    pub(crate) fn launch_flights(&self) -> Arc<Mutex<HashMap<String, u64>>> {
        self.launch_flights.clone()
    }
    pub(crate) fn open_reporting(
        path: PathBuf,
        _ctx: Option<&Ctx>,
        output_root: Option<PathBuf>,
        session_postgres_store: Option<&str>,
    ) -> Result<Arc<Self>> {
        Self::open_admitting(
            path,
            output_root,
            session_postgres_store,
            super::OfflineMigration::Allow,
            || Ok(()),
            None,
            super::migrate::MigrationProgress::new(None),
        )
        .map(|(db, _)| db)
    }

    fn open_admitting(
        path: PathBuf,
        output_root: Option<PathBuf>,
        session_postgres_store: Option<&str>,
        offline_migration: super::OfflineMigration,
        admit_target: impl FnOnce() -> Result<()>,
        migration_fault: Option<fn(&str) -> Result<()>>,
        migration_progress: super::migrate::MigrationProgress,
    ) -> Result<(Arc<Self>, bool)> {
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent).map_err(storage)?;
        let path = if path.exists() {
            path.canonicalize().map_err(storage)?
        } else {
            parent.canonicalize().map_err(storage)?.join(
                path.file_name()
                    .ok_or_else(|| storage("database path has no file name"))?,
            )
        };
        let admission = match try_lock_database(&path)? {
            Ok(lease) => lease,
            Err(()) => {
                let upgrade = upgrade_note(&path);
                write_startup_failure(&path, StartupFailure::Owned { upgrade });
                return Err(owned_database_error(&path, upgrade));
            }
        };
        let needs_binding = super::binding::needs_binding(&path, session_postgres_store)?;
        migration_progress.cancel().checkpoint()?;
        let prepared = match super::migrate::prepare_store_with_progress(
            &path,
            offline_migration,
            migration_fault,
            &migration_progress,
        ) {
            Ok(prepared) => prepared,
            Err(failure) => {
                return Err(storage(format!(
                    "native store at {} could not be migrated to v{FORMAT}: {failure}",
                    path.display()
                )));
            }
        };
        let migration_heartbeat = prepared.heartbeat;
        let mut migrated = prepared.migrated;
        migration_progress.cancel().checkpoint()?;
        let mut connection = super::encryption::open_default(&path)?;
        let opening_progress = &migration_progress;
        opening_progress.watch(&mut connection)?;
        functions(&connection)?;
        connection.busy_handler(Some(busy)).map_err(storage)?;
        connection
            .pragma_update(None, "foreign_keys", false)
            .map_err(storage)?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(storage)?;
        let actual = schema(&connection)?;
        let unsupported_version = || {
            storage(format!(
                "unsupported Timeline storage format version at {}; the database was preserved. Use a compatible daemon to access it, or choose a new database path for a fresh start.",
                path.display()
            ))
        };
        if actual.is_empty() {
            for (_, sql) in SCHEMA
                .iter()
                .chain(super::text::SCHEMA)
                .chain(super::members::SCHEMA)
                .chain(super::members::INDEXES)
                .chain(super::arrays::SCHEMA)
                .chain(super::identities::SCHEMA)
            {
                connection.execute_batch(sql).map_err(storage)?;
            }
            connection
                .execute("INSERT INTO agent_store_format VALUES (?1)", [FORMAT])
                .map_err(storage)?;
        } else if let Some(version) = {
            let markers = markers(&connection).unwrap_or_default();
            known_format(&actual, single_marker(&markers))
        } {
            let markers = markers(&connection).unwrap_or_default();
            if markers != [i64::from(version)] {
                write_startup_failure(
                    &path,
                    StartupFailure::Mismatched {
                        schema: version,
                        marker: single_marker(&markers),
                    },
                );
                return Err(unsupported_version());
            }
            if version < FORMAT {
                migrated = true;
                upgrade_additive_format_in_place(&connection, version)?;
                if known_format(&schema(&connection)?, Some(i64::from(FORMAT))) != Some(FORMAT) {
                    return Err(storage("upgraded native store has an unexpected schema"));
                }
            }
        } else {
            let marker = markers(&connection)
                .ok()
                .and_then(|markers| single_marker(&markers));
            let failure = match marker {
                Some(marker) if marker > i64::from(FORMAT) => StartupFailure::Newer { marker },
                Some(marker) if marker == 14 || marker < i64::from(MIN_FORMAT) => {
                    StartupFailure::TooOld { marker }
                }
                Some(marker) => StartupFailure::Unrecognized {
                    marker: Some(marker),
                },
                None => StartupFailure::Unrecognized { marker: None },
            };
            write_startup_failure(&path, failure);
            return Err(storage(format!(
                "unsupported SQLite schema at {}; the database was preserved. Use a compatible daemon to access it, or choose a new database path for a fresh start.",
                path.display()
            )));
        }
        {
            let _lease = migrated.then(|| migration_progress.lease(store_bytes(&path)));
            for (_, sql) in DERIVED_INDEXES {
                connection.execute_batch(sql).map_err(storage)?;
            }
        }
        if needs_binding {
            super::binding::require_empty_sessions(&connection)?;
        }
        migration_progress.cancel().checkpoint()?;
        admit_target()?;
        migration_progress.cancel().checkpoint()?;
        {
            let _lease = migrated.then(|| migration_progress.lease(store_bytes(&path)));
            connection.execute_batch("COMMIT").map_err(storage)?;
        }
        if let Some(id) = session_postgres_store.filter(|_| needs_binding) {
            super::binding::claim(&path, id)?;
        }
        {
            let _lease = migrated.then(|| migration_progress.lease(store_bytes(&path)));
            connection
                .pragma_update(None, "journal_mode", "WAL")
                .map_err(storage)?;
        }
        migration_progress.cancel().checkpoint()?;
        {
            let _lease = migrated.then(|| migration_progress.lease(store_bytes(&path)));
            connection
                .pragma_update(None, "synchronous", "FULL")
                .map_err(storage)?;
            connection
                .pragma_update(None, "wal_autocheckpoint", 0)
                .map_err(storage)?;
            connection
                .pragma_update(None, "journal_size_limit", WAL_LIMIT_BYTES)
                .map_err(storage)?;
            connection
                .pragma_update(None, "cache_size", -WRITER_CACHE_KIB)
                .map_err(storage)?;
            connection
                .pragma_update(None, "foreign_keys", true)
                .map_err(storage)?;
            #[cfg(target_os = "macos")]
            connection
                .pragma_update(None, "fullfsync", true)
                .map_err(storage)?;
        }
        drop(migration_heartbeat);
        let _ = std::fs::remove_file(startup_note_path(&path));
        sweep_stale_failure_notes(&path);
        opening_progress.unwatch(&mut connection)?;
        let readers = Readers::demand();
        Ok((
            Arc::new(Self {
                defaults: Mutex::default(),
                timeline_memo: Mutex::default(),
                connection: Mutex::new(Some(connection)),
                readers,
                admission: Mutex::new(Admission {
                    closed: false,
                    running: 0,
                    lease: Some(admission),
                }),
                idle: tokio::sync::Notify::new(),
                output_root: output_root.unwrap_or_else(|| {
                    path.parent()
                        .map(|directory| directory.join(super::COMMAND_OUTPUT_DIRECTORY))
                        .unwrap_or_else(|| PathBuf::from(super::COMMAND_OUTPUT_DIRECTORY))
                }),
                path,
                launch_flights: Arc::new(Mutex::new(HashMap::new())),
                format: FORMAT,
            }),
            migrated,
        ))
    }
    pub fn stored_format(path: &Path) -> Result<Option<u32>> {
        if !path.try_exists().map_err(storage)? {
            return Ok(None);
        }
        let connection = super::encryption::open_read_only(path)?;
        connection.execute_batch("BEGIN").map_err(storage)?;
        if schema(&connection)?.is_empty() {
            return Ok(None);
        }
        let format = single_marker(&markers(&connection)?)
            .and_then(|marker| u32::try_from(marker).ok())
            .filter(|format| *format > 0)
            .ok_or_else(|| storage(format!("Invalid native store format at {}", path.display())))?;
        Ok(Some(format))
    }

    pub fn open_read_only(path: PathBuf) -> Result<(Arc<Self>, u32)> {
        if super::migrate::has_pending_cutover(&path)
            || path
                .canonicalize()
                .ok()
                .as_deref()
                .is_some_and(super::migrate::has_pending_cutover)
        {
            return Err(interrupted_cutover(&path));
        }
        if !path.is_file() {
            return Err(storage(format!(
                "No dimcode database at {}",
                path.display()
            )));
        }
        let connection = super::encryption::open_read_only(&path)?;
        functions(&connection)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(storage)?;
        connection.execute_batch("BEGIN").map_err(storage)?;
        let unsupported = || {
            storage(format!(
                "unsupported Timeline storage format at {}; the database was not changed",
                path.display()
            ))
        };
        let stored_markers = markers(&connection).unwrap_or_default();
        let format = known_format(&schema(&connection)?, single_marker(&stored_markers))
            .ok_or_else(unsupported)?;
        if stored_markers != [i64::from(format)] {
            return Err(unsupported());
        }
        Ok((
            Arc::new(Self {
                defaults: Mutex::default(),
                timeline_memo: Mutex::default(),
                connection: Mutex::new(Some(connection)),
                readers: Readers::none(),
                admission: Mutex::new(Admission {
                    closed: false,
                    running: 0,
                    lease: None,
                }),
                idle: tokio::sync::Notify::new(),
                output_root: path
                    .parent()
                    .map(|directory| directory.join(super::COMMAND_OUTPUT_DIRECTORY))
                    .unwrap_or_else(|| PathBuf::from(super::COMMAND_OUTPUT_DIRECTORY)),
                path,
                launch_flights: Arc::new(Mutex::new(HashMap::new())),
                format,
            }),
            format,
        ))
    }
    pub(crate) async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run_connection(false, operation).await
    }
    pub(crate) async fn run_read<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run_connection(true, operation).await
    }
    async fn run_connection<T: Send + 'static>(
        self: &Arc<Self>,
        read_only: bool,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let admitted = self.admit()?;
        let queued =
            tracing::enabled!(target: "dim_app_server::startup_timing", tracing::Level::TRACE)
                .then(Instant::now);
        tokio::task::spawn_blocking(move || {
            let started = queued.map(|_| Instant::now());
            let mut acquired = None;
            let mut held_us = None;
            let run = |connection: &mut Connection| {
                acquired = started.map(|_| Instant::now());
                let result = guarded(connection, operation);
                if let Some(acquired) = acquired {
                    held_us = Some(acquired.elapsed().as_micros());
                }
                result
            };
            let (access, result) = if read_only && admitted.0.readers.demand {
                ("read", admitted.0.readers.run(&admitted.0.path, run))
            } else {
                let mut guard = admitted
                    .0
                    .connection
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let connection = guard
                    .as_mut()
                    .ok_or_else(|| storage("SQLite storage is closed"))?;
                (
                    if read_only { "read_export" } else { "write" },
                    run(connection),
                )
            };
            if let (Some(queued), Some(started), Some(acquired)) = (queued, started, acquired) {
                tracing::trace!(target: "dim_app_server::startup_timing", parent: None,
                    access, queue_us = (started - queued).as_micros(),
                    acquire_us = (acquired - started).as_micros(),
                    hold_us = held_us.unwrap_or_else(|| acquired.elapsed().as_micros()),
                    "sqlite.connection"
                );
            }
            result
        })
        .await
        .map_err(storage)?
    }
    #[cfg(feature = "testing")]
    pub fn reader_connections(&self) -> usize {
        self.readers.live()
    }
    fn admit(self: &Arc<Self>) -> Result<Operation> {
        let mut admission = self.admission.lock().unwrap();
        if admission.closed {
            return Err(storage("SQLite storage is closed"));
        }
        admission.running += 1;
        Ok(Operation(self.clone()))
    }
    pub(crate) async fn launch_key(
        self: &Arc<Self>,
        lookup: super::LaunchKeyLookup,
    ) -> Result<Option<LaunchKeyRecord>> {
        self.run_read(move |connection| {
            let (query, id) = match lookup {
                super::LaunchKeyLookup::Launch(id) => (
                    "SELECT launch_id, fingerprint, session_id, policy, worktree, published, created_at_ms \
                     FROM session_launch_keys WHERE launch_id=?1",
                    id,
                ),
                super::LaunchKeyLookup::PublishedSession(id) => (
                    "SELECT launch_id, fingerprint, session_id, policy, worktree, published, created_at_ms \
                     FROM session_launch_keys WHERE session_id=?1 AND published=1",
                    id,
                ),
            };
            connection
                .query_row(
                    query,
                    [id],
                    |row| {
                        Ok(LaunchKeyRecord {
                            launch_id: row.get(0)?,
                            fingerprint: row.get(1)?,
                            session_id: row.get(2)?,
                            policy: row.get(3)?,
                            worktree: row.get(4)?,
                            published: row.get(5)?,
                            created_at_ms: row.get(6)?,
                        })
                    },
                )
                .optional()
                .map_err(storage)
        })
        .await
    }

    pub(crate) async fn reserve_launch_key(
        self: &Arc<Self>,
        launch_id: String,
        fingerprint: String,
        now_ms: i64,
    ) -> Result<Option<LaunchKeyRecord>> {
        self.run(move |connection| {
            let tx = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(storage)?;
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO session_launch_keys \
                     (launch_id, fingerprint, session_id, policy, worktree, created_at_ms) \
                     VALUES (?1, ?2, NULL, NULL, NULL, ?3)",
                    rusqlite::params![launch_id, fingerprint, now_ms],
                )
                .map_err(storage)?;
            let row = if inserted == 0 {
                tx.query_row(
                    "SELECT launch_id, fingerprint, session_id, policy, worktree, published, created_at_ms \
                     FROM session_launch_keys WHERE launch_id=?1",
                    [&launch_id],
                    |row| {
                        Ok(LaunchKeyRecord {
                            launch_id: row.get(0)?,
                            fingerprint: row.get(1)?,
                            session_id: row.get(2)?,
                            policy: row.get(3)?,
                            worktree: row.get(4)?,
                            published: row.get(5)?,
                            created_at_ms: row.get(6)?,
                        })
                    },
                )
                .optional()
                .map_err(storage)?
            } else {
                None
            };
            tx.commit().map_err(storage)?;
            Ok(row)
        })
        .await
    }

    pub(crate) async fn reclaim_launch_key(
        self: &Arc<Self>,
        launch_id: String,
        fingerprint: String,
        expected_created_at_ms: i64,
        now_ms: i64,
        lease_ms: i64,
    ) -> Result<Option<LaunchKeyRecord>> {
        self.run(move |connection| {
            let tx = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(storage)?;
            tx.execute(
                "DELETE FROM session_launch_keys WHERE launch_id=?1 AND session_id IS NULL \
                 AND fingerprint=?2 AND created_at_ms=?3 AND created_at_ms<?4",
                rusqlite::params![
                    launch_id,
                    fingerprint,
                    expected_created_at_ms,
                    now_ms.saturating_sub(lease_ms)
                ],
            )
            .map_err(storage)?;
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO session_launch_keys \
                     (launch_id, fingerprint, session_id, policy, worktree, created_at_ms) \
                     VALUES (?1, ?2, NULL, NULL, NULL, ?3)",
                    rusqlite::params![launch_id, fingerprint, now_ms],
                )
                .map_err(storage)?;
            let row = if inserted == 0 {
                tx.query_row(
                    "SELECT launch_id, fingerprint, session_id, policy, worktree, published, created_at_ms \
                     FROM session_launch_keys WHERE launch_id=?1",
                    [&launch_id],
                    |row| {
                        Ok(LaunchKeyRecord {
                            launch_id: row.get(0)?,
                            fingerprint: row.get(1)?,
                            session_id: row.get(2)?,
                            policy: row.get(3)?,
                            worktree: row.get(4)?,
                            published: row.get(5)?,
                            created_at_ms: row.get(6)?,
                        })
                    },
                )
                .optional()
                .map_err(storage)?
            } else {
                None
            };
            tx.commit().map_err(storage)?;
            Ok(row)
        })
        .await
    }

    pub(crate) async fn delete_launch_key(
        self: &Arc<Self>,
        launch_id: String,
        session_id: String,
        created_at_ms: i64,
    ) -> Result<()> {
        self.run(move |connection| {
            connection
                .execute(
                    "DELETE FROM session_launch_keys WHERE launch_id=?1 AND session_id=?2 \
                     AND created_at_ms=?3 AND published=0",
                    rusqlite::params![launch_id, session_id, created_at_ms],
                )
                .map_err(storage)?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn set_launch_published(
        self: &Arc<Self>,
        launch_id: String,
        session_id: String,
    ) -> Result<()> {
        self.run(move |connection| {
            let changed = connection
                .execute(
                    "UPDATE session_launch_keys SET published=1 WHERE launch_id=?1 AND session_id=?2",
                    rusqlite::params![launch_id, session_id],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Err(AgentError::PublicationUnknown(
                    "the launch mapping was discarded before publication".into(),
                ));
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn release_launch_key(
        self: &Arc<Self>,
        launch_id: String,
        reserved_at_ms: i64,
    ) -> Result<()> {
        self.run(move |connection| {
            connection
                .execute(
                    "DELETE FROM session_launch_keys WHERE launch_id=?1 AND session_id IS NULL \
                     AND created_at_ms=?2",
                    rusqlite::params![launch_id, reserved_at_ms],
                )
                .map_err(storage)?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn run_copy<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let admitted = self.admit()?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _admitted = admitted;
            let mut connection = super::encryption::open_default(&path)?;
            connection.busy_handler(Some(busy)).map_err(storage)?;
            connection
                .pragma_update(None, "wal_autocheckpoint", 0)
                .map_err(storage)?;
            connection
                .pragma_update(None, "journal_size_limit", WAL_LIMIT_BYTES)
                .map_err(storage)?;
            connection
                .pragma_update(None, "cache_size", -WRITER_CACHE_KIB)
                .map_err(storage)?;
            connection
                .pragma_update(None, "foreign_keys", false)
                .map_err(storage)?;
            #[cfg(target_os = "macos")]
            connection
                .pragma_update(None, "fullfsync", true)
                .map_err(storage)?;
            let result = catch_unwind(AssertUnwindSafe(|| operation(&mut connection)));
            outcome(&connection, result)
        })
        .await
        .map_err(storage)?
    }
    pub(crate) async fn run_read_cancellable<T: Send + 'static>(
        self: &Arc<Self>,
        cancel: tokio_util::sync::CancellationToken,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run_read(move |connection| {
            if cancel.is_cancelled() {
                return Err(AgentError::Cancelled("storage read".into()));
            }
            let interrupt = cancel.clone();
            connection
                .progress_handler(1000, Some(move || interrupt.is_cancelled()))
                .map_err(storage)?;
            let result = catch_unwind(AssertUnwindSafe(|| operation(connection)));
            connection
                .progress_handler(0, None::<fn() -> bool>)
                .map_err(storage)?;
            match result {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(_) if cancel.is_cancelled() => Err(AgentError::Cancelled("storage read".into())),
                Ok(result) => result,
            }
        })
        .await
    }

    pub(super) fn checkpoint(&self) {
        if self.wal_bytes() < CHECKPOINT_BYTES {
            return;
        }
        let mut guard = self
            .connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(connection) = guard.as_mut() else {
            return;
        };
        if let Err(error) = connection.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(())) {
            tracing::error!(db_path = %self.path.display(), phase = "checkpoint", pid = std::process::id(), %error, "storage.transaction");
        }
    }
    fn wal_bytes(&self) -> u64 {
        file_bytes(&wal_path(&self.path))
    }

    pub async fn storage_report(self: &Arc<Self>) -> Result<StorageReport> {
        let (page_size, free_pages) = self
            .run_read(|connection| {
                let page_size: i64 = connection
                    .query_row("PRAGMA page_size", [], |row| row.get(0))
                    .map_err(storage)?;
                let free_pages: i64 = connection
                    .query_row("PRAGMA freelist_count", [], |row| row.get(0))
                    .map_err(storage)?;
                Ok((page_size, free_pages))
            })
            .await?;
        Ok(StorageReport {
            database_bytes: file_bytes(&self.path),
            wal_bytes: self.wal_bytes(),
            reclaimable_bytes: u64::try_from(page_size)
                .unwrap_or(0)
                .saturating_mul(u64::try_from(free_pages).unwrap_or(0)),
        })
    }

    fn close_blocking(&self) -> Result<()> {
        self.admission.lock().unwrap().closed = true;
        let mut readers = self
            .readers
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(connection) = readers.idle.pop() {
            if let Err((connection, failure)) = connection.close() {
                readers.idle.push(connection);
                return Err(storage(failure));
            }
            readers.open -= 1;
        }
        drop(readers);
        let mut guard = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(connection) = guard.take() {
            if let Ok(false) = connection.is_readonly("main")
                && let Err(error) =
                    connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            {
                tracing::error!(db_path = %self.path.display(), phase = "close", pid = std::process::id(), %error, "storage.transaction");
            }
            if let Err((connection, failure)) = connection.close() {
                *guard = Some(connection);
                return Err(storage(failure));
            }
        }
        let mut admission = self.admission.lock().unwrap();
        if let Some(lease) = &admission.lease {
            lease.0.unlock().map_err(storage)?;
        }
        admission.lease.take();
        Ok(())
    }

    pub async fn close(self: &Arc<Self>) -> Result<()> {
        self.admission.lock().unwrap().closed = true;
        let db = self.clone();
        tokio::spawn(async move {
            loop {
                let idle = db.idle.notified();
                tokio::pin!(idle);
                idle.as_mut().enable();
                if db.admission.lock().unwrap().running == 0 {
                    break;
                }
                idle.await;
            }
            tokio::task::spawn_blocking(move || db.close_blocking())
                .await
                .map_err(storage)?
        })
        .await
        .map_err(storage)?
    }
}

fn guarded<T>(
    connection: &mut Connection,
    operation: impl FnOnce(&mut Connection) -> Result<T>,
) -> Result<T> {
    let result = catch_unwind(AssertUnwindSafe(|| operation(connection)));
    outcome(connection, result)
}
fn outcome<T>(connection: &Connection, result: std::thread::Result<Result<T>>) -> Result<T> {
    match result {
        Ok(result) => result,
        Err(panic) => {
            let failure = storage(format!(
                "SQLite operation panicked: {}",
                panic_message(panic)
            ));
            if !connection.is_autocommit()
                && let Err(cleanup) = connection.execute_batch("ROLLBACK")
            {
                return Err(failure.with_cleanup(storage(cleanup)));
            }
            Err(failure)
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn saturated_reads_drain_errors_panics_and_cancellation_before_close() {
    use std::{future::Future, task::Poll};

    let directory = std::env::temp_dir().join(format!("dim-reader-close-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let db = SqliteStorage::open(directory.join("dimcode.sqlite")).unwrap();
    db.run(|connection| {
        connection
            .execute(
                "INSERT INTO settings_documents (source, version, document, imported_revision) \
                 VALUES ('user/test', 1, 'committed', 'revision')",
                [],
            )
            .map_err(storage)?;
        Ok(())
    })
    .await
    .unwrap();

    let (entered, mut ready) = tokio::sync::mpsc::unbounded_channel();
    let mut releases = Vec::new();
    let mut holders = Vec::new();
    for index in 0..READ_CONNECTIONS {
        let db = db.clone();
        let entered = entered.clone();
        let (release, blocked) = std::sync::mpsc::channel();
        releases.push(release);
        holders.push(tokio::spawn(async move {
            db.run_read(move |connection| {
                entered.send(()).unwrap();
                blocked.recv_timeout(Duration::from_secs(10)).unwrap();
                match index {
                    0 => {
                        connection.execute_batch("BEGIN").map_err(storage)?;
                        panic!("reader flow panic")
                    }
                    1 => Err(storage("reader flow error")),
                    _ => Ok(()),
                }
            })
            .await
        }));
    }
    for _ in 0..READ_CONNECTIONS {
        ready.recv().await.unwrap();
    }
    let mut reads = Vec::new();
    for _ in 0..24 {
        let db = db.clone();
        reads.push(tokio::spawn(async move {
            db.run_read(|connection| {
                assert!(
                    connection.is_autocommit(),
                    "a panic must roll back its read transaction"
                );
                connection
                    .query_row(
                        "SELECT document FROM settings_documents WHERE source='user/test'",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                    .map_err(storage)
            })
            .await
        }));
    }
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancelled = {
        let db = db.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            db.run_read_cancellable(cancel, |_| -> Result<()> {
                panic!("cancelled queued reads must not start SQL")
            })
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if db.readers.state.lock().unwrap().running == READ_CONNECTIONS + 25 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the reader pool must saturate before shutdown");
    assert_eq!(db.reader_connections(), READ_CONNECTIONS);
    cancel.cancel();
    let mut close = Box::pin(db.close());
    assert!(std::future::poll_fn(|cx| Poll::Ready(close.as_mut().poll(cx).is_pending())).await);
    assert!(db.run_read(|_| Ok(())).await.is_err());
    for release in releases {
        release.send(()).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        for (index, holder) in holders.into_iter().enumerate() {
            assert_eq!(holder.await.unwrap().is_err(), index < 2);
        }
        for read in reads {
            assert_eq!(read.await.unwrap().unwrap(), "committed");
        }
        assert!(matches!(
            cancelled.await.unwrap(),
            Err(AgentError::Cancelled(_))
        ));
        close.await.unwrap();
    })
    .await
    .expect("every accepted read and shutdown must finish after the pool is released");
    assert_eq!(db.reader_connections(), 0);
    let reopened = SqliteStorage::open(directory.join("dimcode.sqlite")).unwrap();
    reopened.close().await.unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[derive(Debug)]
pub struct Vacuumed {
    pub before: u64,
    pub after: u64,
    pub reclaimed: Reclaimed,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub database_bytes: u64,
    pub wal_bytes: u64,
    pub reclaimable_bytes: u64,
}

pub(super) fn validate_backup_schema(connection: &Connection) -> Result<()> {
    if known_format(&schema(connection)?, Some(i64::from(FORMAT))) != Some(FORMAT)
        || markers(connection)? != [i64::from(FORMAT)]
    {
        return Err(storage("Backup requires the current native storage schema"));
    }
    Ok(())
}

pub(super) fn is_current_format(connection: &Connection) -> Result<bool> {
    Ok(
        known_format(&schema(connection)?, Some(i64::from(FORMAT))) == Some(FORMAT)
            && markers(connection)? == [i64::from(FORMAT)],
    )
}

pub fn vacuum_store(path: PathBuf) -> Result<Vacuumed> {
    if !path.is_file() {
        return Err(storage(format!(
            "No dimcode database at {}",
            path.display()
        )));
    }
    let path = path.canonicalize().map_err(storage)?;
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let admission = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(storage)?;
    admission.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => owned_database_error(&path, upgrade_note(&path)),
        std::fs::TryLockError::Error(error) => storage(error),
    })?;
    let _lease = DatabaseLease(admission);
    if super::migrate::has_pending_cutover(&path) {
        return Err(storage(format!(
            "native store at {} has an interrupted offline migration cutover; run `dimcode daemon migrate` to complete recovery",
            path.display()
        )));
    }
    super::binding::needs_binding(&path, None)?;
    let mut connection = super::encryption::open_default(&path)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(storage)?;
    let unsupported = || {
        storage(format!(
            "unsupported Timeline storage format at {}; the database was not changed",
            path.display()
        ))
    };
    if known_format(&schema(&connection)?, Some(i64::from(FORMAT))) != Some(FORMAT)
        || markers(&connection)? != [i64::from(FORMAT)]
    {
        return Err(unsupported());
    }
    let before = store_bytes(&path);
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .map_err(storage)?;
    let reclaimed = super::reclaim::obsolete_content(&mut connection)?;
    connection.execute_batch("VACUUM").map_err(storage)?;
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .map_err(storage)?;
    connection
        .close()
        .map_err(|(_, failure)| storage(failure))?;
    Ok(Vacuumed {
        before,
        after: store_bytes(&path),
        reclaimed,
    })
}

pub(super) fn wal_path(path: &Path) -> PathBuf {
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    PathBuf::from(wal)
}

fn file_bytes(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |meta| meta.len())
}

pub(super) fn store_bytes(path: &Path) -> u64 {
    file_bytes(path) + file_bytes(&wal_path(path))
}

#[derive(Serialize)]
pub(crate) struct UserDocument {
    pub(crate) version: i64,
    pub(crate) document: String,
}

impl UserDocument {
    fn read(connection: &Connection, source: &str) -> Result<Option<Self>> {
        connection
            .query_row(
                "SELECT version, document FROM settings_documents WHERE source = ?1",
                [format!("user/{source}")],
                |row| {
                    Ok(Self {
                        version: row.get(0)?,
                        document: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(storage)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ImportUser {
    pub(crate) source: String,
    pub(crate) document: String,
    pub(crate) imported_revision: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReplaceUser {
    pub(crate) source: String,
    pub(crate) expected_version: i64,
    pub(crate) decision: UserDecision,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum UserDecision {
    Write { document: String },
    Reject { field: String },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum UserWriteError {
    #[error("persisted settings source is missing")]
    Missing,
    #[error("settings revision conflict")]
    Conflict,
    #[error("settings revision overflow")]
    Overflow,
    #[error("settings field {0} is changed only by the user")]
    Rejected(String),
}

fn check_user_write(cancel: &CancellationToken, closing: &CancellationToken) -> Result<()> {
    if closing.is_cancelled() {
        return Err(AgentError::Closed("settings caller".into()));
    }
    if cancel.is_cancelled() {
        return Err(AgentError::Cancelled("settings write".into()));
    }
    Ok(())
}

impl SqliteStorage {
    pub(crate) async fn read_user(
        self: &Arc<Self>,
        source: String,
    ) -> Result<Option<UserDocument>> {
        self.run_read(move |connection| UserDocument::read(connection, &source))
            .await
    }

    pub(crate) async fn import_user_if_absent(
        self: &Arc<Self>,
        request: ImportUser,
        cancel: CancellationToken,
        closing: CancellationToken,
    ) -> Result<UserDocument> {
        self.run(move |connection| {
            check_user_write(&cancel, &closing)?;
            let tx = connection.transaction().map_err(storage)?;
            tx.execute(
                "INSERT INTO settings_documents(source, version, document, imported_revision) VALUES (?1, 1, ?2, ?3) ON CONFLICT(source) DO NOTHING",
                rusqlite::params![format!("user/{}", request.source), request.document, request.imported_revision],
            ).map_err(storage)?;
            let row = UserDocument::read(&tx, &request.source)?.ok_or_else(|| storage("missing imported settings row"))?;
            tx.commit().map_err(storage)?;
            Ok(row)
        }).await
    }

    pub(crate) async fn replace_user(
        self: &Arc<Self>,
        request: ReplaceUser,
        cancel: CancellationToken,
        closing: CancellationToken,
    ) -> Result<std::result::Result<i64, UserWriteError>> {
        self.run(move |connection| {
            check_user_write(&cancel, &closing)?;
            let tx = connection.transaction().map_err(storage)?;
            let key = format!("user/{}", request.source);
            let version: Option<i64> = tx
                .query_row(
                    "SELECT version FROM settings_documents WHERE source = ?1",
                    [&key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage)?;
            let Some(version) = version else {
                return Ok(Err(UserWriteError::Missing));
            };
            if version != request.expected_version {
                return Ok(Err(UserWriteError::Conflict));
            }
            let document = match request.decision {
                UserDecision::Write { document } => document,
                UserDecision::Reject { field } => return Ok(Err(UserWriteError::Rejected(field))),
            };
            let Some(version) = version.checked_add(1) else {
                return Ok(Err(UserWriteError::Overflow));
            };
            tx.execute(
                "UPDATE settings_documents SET version = ?1, document = ?2 WHERE source = ?3",
                rusqlite::params![version, document, key],
            )
            .map_err(storage)?;
            tx.commit().map_err(storage)?;
            Ok(Ok(version))
        })
        .await
    }
}

struct SqliteFace(Arc<SqliteStorage>);

impl HostDispatch for SqliteFace {
    fn methods(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({"storageReport":"async"}))
    }
    fn invoke(&self, method: &str, args: BridgeValue) -> Reply {
        if method != "storageReport" {
            return Err(BridgeError::value(format!(
                "unknown sqliteStorage method {method}"
            )));
        }
        let [request]: [serde_json::Value; 1] = serde_json::from_value(args.json()?)
            .map_err(|error| BridgeError::value(error.to_string()))?;
        if !request.as_object().is_some_and(|object| object.is_empty()) {
            return Err(BridgeError::value(
                "sqliteStorage request must be an empty object",
            ));
        }
        let db = self.0.clone();
        Ok(BridgeValue::cancellable_future(async move {
            let report = db.storage_report().await.map_err(storage_failure)?;
            Ok(serde_json::json!(report).into())
        }))
    }
}

fn storage_failure(error: AgentError) -> BridgeError {
    let code = match error {
        AgentError::Cancelled(_) | AgentError::Closed(_) => "cancelled",
        _ => "storage_unavailable",
    };
    rutis_bridge::exports::failure("StorageError", code, error.to_string(), None)
}

const SHUTDOWN_OBSERVE_INTERVAL: Duration = Duration::from_millis(50);
const OPEN_CANCEL_JOIN_BUDGET: Duration = Duration::from_secs(10);

async fn shutdown_observed(ctx: &Ctx) {
    let cancelled = ctx.cancelled();
    tokio::pin!(cancelled);
    loop {
        if ctx.is_shutting_down() {
            return;
        }
        tokio::select! {
            () = &mut cancelled => return,
            () = tokio::time::sleep(SHUTDOWN_OBSERVE_INTERVAL) => {}
        }
    }
}

fn open_failed(error: impl std::fmt::Display) -> rutis::Error {
    rutis::Error::from(ErrorKind::PluginFailed(error.to_string().into()))
}

async fn close_storage_within_budget(
    db_path: &Path,
    db: Arc<SqliteStorage>,
    budget: Duration,
) -> std::result::Result<(), rutis::Error> {
    let (closed, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let result = db.close_blocking();
        let _ = closed.send(result);
    });
    match tokio::time::timeout(budget, rx).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(open_failed(error)),
        Ok(Err(_)) => Err(open_failed(
            "the store close ended without reporting a result",
        )),
        Err(_) => {
            let message = format!(
                "the store close kept the database locked past the {budget:?} cancellation budget",
            );
            tracing::error!(db_path = %db_path.display(), "{message}");
            Err(open_failed(message))
        }
    }
}

pub struct SqliteStoragePlugin {
    path: PathBuf,
    session_postgres_store: Option<Arc<super::PostgresStorage>>,
    output_root: Option<PathBuf>,
    offline_migration: super::OfflineMigration,
    assembly: Option<Arc<AssemblyProgress>>,
    startup_progress: Option<ExternalProgress>,
    migration_fault: Option<fn(&str) -> Result<()>>,
}
impl SqliteStoragePlugin {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            session_postgres_store: None,
            output_root: None,
            offline_migration: super::OfflineMigration::Allow,
            assembly: None,
            startup_progress: None,
            migration_fault: None,
        }
    }
    #[cfg(feature = "testing")]
    pub(crate) fn with_testing_migration_fault(
        mut self,
        migration_fault: Option<fn(&str) -> Result<()>>,
    ) -> Self {
        self.migration_fault = migration_fault;
        self
    }
    pub(crate) fn with_offline_migration(
        mut self,
        offline_migration: super::OfflineMigration,
    ) -> Self {
        self.offline_migration = offline_migration;
        self
    }
    pub(crate) fn with_session_postgres_store(
        mut self,
        store: Arc<super::PostgresStorage>,
    ) -> Self {
        self.session_postgres_store = Some(store);
        self
    }
    pub fn with_output_root(mut self, output_root: PathBuf) -> Self {
        self.output_root = Some(output_root);
        self
    }
    pub(crate) fn with_assembly_progress(mut self, assembly: Arc<AssemblyProgress>) -> Self {
        self.assembly = Some(assembly);
        self
    }
    pub(crate) fn with_startup_progress(mut self, startup_progress: ExternalProgress) -> Self {
        self.startup_progress = Some(startup_progress);
        self
    }

    async fn apply_with_close_budget(
        &self,
        ctx: &Ctx,
        close_budget: Duration,
        #[cfg(test)] before_admit: Option<BeforeAdmitHook>,
        #[cfg(test)] before_provide: Option<BeforeProvideHook>,
    ) -> rutis::Result {
        let path = self.path.clone();
        let output_root = self.output_root.clone();
        let session_postgres_store = self.session_postgres_store.clone();
        let offline_migration = self.offline_migration;
        let startup_progress = self.startup_progress.clone();
        let migration_fault = self.migration_fault;
        let runtime = tokio::runtime::Handle::current();
        let migration_progress = super::migrate::MigrationProgress::new(startup_progress);
        let thread_progress = migration_progress.clone();
        let (opened, mut rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let pg = session_postgres_store.as_deref();
            let result = SqliteStorage::open_admitting(
                path,
                output_root,
                pg.map(super::PostgresStorage::store_id),
                offline_migration,
                || {
                    #[cfg(test)]
                    if let Some(before_admit) = before_admit {
                        before_admit();
                    }
                    match pg {
                        Some(pg) => runtime.block_on(pg.admit()),
                        None => Ok(()),
                    }
                },
                migration_fault,
                thread_progress.clone(),
            );
            let result = match result {
                Ok((db, _)) if thread_progress.cancel().is_cancelled() => {
                    let _ = db.close_blocking();
                    Err(storage("the store open was cancelled during shutdown"))
                }
                other => other,
            };
            if let Err(Ok((db, _))) = opened.send(result) {
                let _ = db.close_blocking();
            }
        });
        struct CancelOnDrop {
            cancel: super::migrate::MigrationCancel,
            armed: bool,
        }
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                if self.armed {
                    self.cancel.cancel();
                }
            }
        }
        let mut cancel_guard = CancelOnDrop {
            cancel: migration_progress.cancel().clone(),
            armed: true,
        };
        let (db, migrated) = tokio::select! {
            biased;
            () = shutdown_observed(ctx) => {
                cancel_guard.armed = false;
                migration_progress.cancel().cancel();
                let cancel_deadline = tokio::time::Instant::now() + close_budget;
                match tokio::time::timeout_at(cancel_deadline, &mut rx).await {
                    Ok(Ok(Ok((db, _)))) => {
                        let remaining =
                            cancel_deadline.saturating_duration_since(tokio::time::Instant::now());
                        close_storage_within_budget(&self.path, db, remaining).await?;
                        return Err(open_failed(
                            "the store open was cancelled during shutdown",
                        ));
                    }
                    Ok(Ok(Err(error))) => {
                        return Err(open_failed(error));
                    }
                    Ok(Err(_)) => {
                        return Err(open_failed(
                            "the store open ended without reporting a result",
                        ));
                    }
                    Err(_) => {
                        let cutover_note = if migration_progress.is_cutover_pending() {
                            "; the next startup recovers through the cutover journal"
                        } else {
                            ""
                        };
                        let message = format!(
                            "the store open kept the database locked past the {close_budget:?} cancellation budget{cutover_note}",
                        );
                        tracing::error!(db_path = %self.path.display(), "{message}");
                        return Err(open_failed(message));
                    }
                }
            }
            opened = &mut rx => {
                cancel_guard.armed = false;
                opened
                    .map_err(|_| open_failed("the store open ended without reporting a result"))?
                    .map_err(open_failed)?
            }
        };
        let instance = ctx.instance();
        let loading_view = ctx
            .diagnostics()
            .plugins
            .into_iter()
            .find(|plugin| plugin.instance == instance)
            .and_then(|plugin| ctx.view(plugin.id))
            .and_then(|view| {
                let (seq, snapshot) = view.sequenced_state();
                (snapshot.state == FiberState::Loading).then_some((view, snapshot.generation, seq))
            });
        let close_path = self.path.clone();
        let owned = db.clone();
        if let Err(error) = ctx.effect(move || async move {
            let activated = loading_view.is_some_and(|(view, generation, loading_seq)| {
                let (seq, snapshot) = view.sequenced_state();
                snapshot.generation == generation && seq >= loading_seq.saturating_add(2)
            });
            if activated {
                owned.close().await.map_err(Into::into)
            } else {
                close_storage_within_budget(&close_path, owned, close_budget).await
            }
        }) {
            close_storage_within_budget(&self.path, db, close_budget).await?;
            return Err(error);
        }
        #[cfg(test)]
        if let Some(before_provide) = before_provide {
            before_provide(&db);
        }
        ctx.provide_at(
            host_key("sqliteStorage"),
            Arc::new(SqliteFace(db.clone())) as Arc<dyn HostDispatch>,
        )?;
        ctx.provide_as::<SqliteStorage>(db)?;
        if ctx.is_shutting_down() {
            return Err(open_failed("the store open was cancelled during shutdown"));
        }
        if let Some(assembly) = &self.assembly {
            assembly.store_opened(migrated);
        }
        Ok(())
    }
}
impl Plugin for SqliteStoragePlugin {
    type Deps = ();
    fn name(&self) -> &str {
        "SqliteStorage"
    }
    async fn apply(&self, ctx: &Ctx, (): Self::Deps) -> rutis::Result {
        self.apply_with_close_budget(
            ctx,
            OPEN_CANCEL_JOIN_BUDGET,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
        )
        .await
    }
}

pub(super) use storage as error;

#[cfg(test)]
#[tokio::test]
async fn an_ordinary_v64_open_does_not_arm_a_migration_lease() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let existing = SqliteStorage::open(path.clone()).unwrap();
    existing.close().await.unwrap();

    let external = ExternalProgress::testing();
    let (reopened, migrated) = SqliteStorage::open_admitting(
        path,
        None,
        None,
        super::OfflineMigration::Allow,
        || Ok(()),
        None,
        super::migrate::MigrationProgress::new(Some(external.clone())),
    )
    .unwrap();
    assert!(!migrated);
    assert_eq!(
        external.last(),
        None,
        "opening an existing v64 store must not arm or release a migration lease"
    );
    reopened.close().await.unwrap();
}

#[cfg(test)]
type BeforeAdmitHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
type BeforeProvideHook = Box<dyn FnOnce(&SqliteStorage) + Send>;

#[cfg(test)]
type AfterApplyHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
type CloseBlockerGate = Arc<(Mutex<(bool, bool)>, Condvar)>;

#[cfg(test)]
fn block_on_gate(gate: &CloseBlockerGate) {
    let (lock, cv) = gate.as_ref();
    let mut state = lock.lock().unwrap();
    state.0 = true;
    cv.notify_all();
    while !state.1 {
        state = cv.wait(state).unwrap();
    }
}

#[cfg(test)]
fn wait_for_gate_entry(gate: &CloseBlockerGate, timeout: Duration) -> bool {
    let (lock, cv) = gate.as_ref();
    let (state, _) = cv
        .wait_timeout_while(lock.lock().unwrap(), timeout, |state| !state.0)
        .unwrap();
    state.0
}

#[cfg(test)]
struct HoldOnDrop(CloseBlockerGate);

#[cfg(test)]
impl HoldOnDrop {
    fn keep(&self) -> i64 {
        1
    }
}

#[cfg(test)]
impl Drop for HoldOnDrop {
    fn drop(&mut self) {
        block_on_gate(&self.0);
    }
}

#[cfg(test)]
struct ReleaseOnDrop(CloseBlockerGate);

#[cfg(test)]
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cv.notify_all();
    }
}

#[cfg(test)]
fn close_blocker_gate() -> (CloseBlockerGate, ReleaseOnDrop) {
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let release = ReleaseOnDrop(gate.clone());
    (gate, release)
}

#[cfg(test)]
fn install_close_blocker(db: &SqliteStorage, gate: CloseBlockerGate) {
    let hold = HoldOnDrop(gate);
    let guard = db.connection.lock().unwrap();
    let connection = guard.as_ref().unwrap();
    connection
        .create_scalar_function(
            "dim_test_hold_close",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
            move |_| Ok(hold.keep()),
        )
        .unwrap();
}

#[cfg(test)]
fn wait_for_close_blocker_entry(gate: &CloseBlockerGate) {
    let (lock, cv) = gate.as_ref();
    let mut state = lock.lock().unwrap();
    while !state.0 {
        state = cv.wait(state).unwrap();
    }
}

#[cfg(test)]
async fn wait_for_database_unlock(canonical: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Ok(lease)) = try_lock_database(canonical) {
            drop(lease);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "once the blocked close unblocks, the thread must finish closing and release the lease"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
struct HookedSqliteStoragePlugin {
    inner: SqliteStoragePlugin,
    close_budget: Duration,
    before_admit: Mutex<Option<BeforeAdmitHook>>,
    before_provide: Mutex<Option<BeforeProvideHook>>,
    after_apply: Mutex<Option<AfterApplyHook>>,
    apply_error: Arc<Mutex<Option<String>>>,
}

#[cfg(test)]
impl Plugin for HookedSqliteStoragePlugin {
    type Deps = ();
    fn name(&self) -> &str {
        "SqliteStorage"
    }
    async fn apply(&self, ctx: &Ctx, (): Self::Deps) -> rutis::Result {
        let before_admit = self.before_admit.lock().unwrap().take();
        let before_provide = self.before_provide.lock().unwrap().take();
        let outcome = self
            .inner
            .apply_with_close_budget(ctx, self.close_budget, before_admit, before_provide)
            .await;
        match &outcome {
            Ok(()) => {
                if let Some(after_apply) = self.after_apply.lock().unwrap().take() {
                    after_apply();
                }
            }
            Err(error) => {
                *self.apply_error.lock().unwrap() = Some(error.to_string());
            }
        }
        outcome
    }
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_storage_within_budget_times_out_while_keeping_the_lease_locked() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let db = SqliteStorage::open(path.clone()).unwrap();
    let canonical = db.path.clone();

    let (gate, release) = close_blocker_gate();
    install_close_blocker(&db, gate.clone());

    let started = Instant::now();
    let failure = close_storage_within_budget(&canonical, db, Duration::from_millis(200))
        .await
        .expect_err("a blocked close must fail once the cancellation budget expires");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "bounded close must return near its budget: {:?}",
        started.elapsed()
    );
    assert!(
        failure.to_string().contains("cancellation budget"),
        "bounded close timeout must report the cancellation budget: {failure}"
    );
    assert!(
        !failure
            .to_string()
            .contains("the next startup recovers through the cutover journal"),
        "bounded close timeout after store open must not claim cutover journal recovery: {failure}"
    );
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || wait_for_close_blocker_entry(&gate)
    })
    .await
    .unwrap();
    assert!(
        matches!(try_lock_database(&canonical).unwrap(), Err(())),
        "the hung close thread must keep the database lease locked until close completes"
    );
    drop(release);
    wait_for_database_unlock(&canonical).await;
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_before_provide_bounds_the_registered_close_effect() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let seed = SqliteStorage::open(path.clone()).unwrap();
    let canonical = seed.path.clone();
    seed.close().await.unwrap();

    let captured_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_errors = captured_errors.clone();
    let root = Ctx::root_with_sink(
        tokio::runtime::Handle::current(),
        Arc::new(move |error| {
            sink_errors.lock().unwrap().push(error.to_string());
        }),
    );
    let (gate, release) = close_blocker_gate();
    let blocker_gate = gate.clone();
    let (hook_tx, hook_rx) = tokio::sync::oneshot::channel();
    let shutdown_root = root.clone();
    let _plugin = root.plugin(HookedSqliteStoragePlugin {
        inner: SqliteStoragePlugin::new(path),
        close_budget: Duration::from_millis(200),
        before_admit: Mutex::new(None),
        before_provide: Mutex::new(Some(Box::new(move |db| {
            install_close_blocker(db, blocker_gate);
            let _ = hook_tx.send(shutdown_root.shutdown());
        }))),
        after_apply: Mutex::new(None),
        apply_error: Arc::new(Mutex::new(None)),
    });

    let shutdown = tokio::time::timeout(Duration::from_secs(5), hook_rx)
        .await
        .expect("the storage plugin must reach the post-effect pre-provide point")
        .expect("the pre-provide hook must run");

    let started = Instant::now();
    let shutdown_result = match tokio::time::timeout(Duration::from_secs(2), shutdown).await {
        Ok(result) => result,
        Err(_) => {
            drop(release);
            let _ = root.shutdown().await;
            panic!(
                "root shutdown after a failed provide must stay within the cancellation budget instead of waiting unboundedly on close"
            );
        }
    };
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "root shutdown must finish near the cancellation budget: {:?}",
        started.elapsed()
    );
    let mut reported = captured_errors.lock().unwrap().clone();
    if let Err(error) = shutdown_result {
        reported.push(error.to_string());
    }
    assert!(
        reported
            .iter()
            .any(|message| message.contains("cancellation budget")),
        "a blocked close after a failed provide must report the cancellation budget: {reported:?}"
    );
    assert!(
        !reported.iter().any(
            |message| message.contains("the next startup recovers through the cutover journal")
        ),
        "a blocked close after a failed provide must not claim cutover journal recovery: {reported:?}"
    );
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || wait_for_close_blocker_entry(&gate)
    })
    .await
    .unwrap();
    assert!(
        matches!(try_lock_database(&canonical).unwrap(), Err(())),
        "the hung close thread must keep the database lease locked until close completes"
    );
    drop(release);
    wait_for_database_unlock(&canonical).await;
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_published_store_still_uses_unbounded_close_on_normal_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let seed = SqliteStorage::open(path.clone()).unwrap();
    let canonical = seed.path.clone();
    seed.close().await.unwrap();

    let root = Ctx::root().unwrap();
    let (gate, release) = close_blocker_gate();
    let blocker_gate = gate.clone();
    let plugin = root.plugin(HookedSqliteStoragePlugin {
        inner: SqliteStoragePlugin::new(path),
        close_budget: Duration::from_millis(200),
        before_admit: Mutex::new(None),
        before_provide: Mutex::new(Some(Box::new(move |db| {
            install_close_blocker(db, blocker_gate);
        }))),
        after_apply: Mutex::new(None),
        apply_error: Arc::new(Mutex::new(None)),
    });
    (&plugin)
        .await
        .expect("the storage plugin must publish normally when shutdown is not running");
    assert!(
        root.get::<SqliteStorage>().is_some(),
        "a published storage plugin must expose SqliteStorage"
    );

    let shutdown = tokio::spawn(root.shutdown());
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || wait_for_close_blocker_entry(&gate)
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(
        !shutdown.is_finished(),
        "normal shutdown of a published store must not abort at the startup cancellation budget"
    );
    drop(release);
    tokio::time::timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("normal shutdown must finish once the close unblocks")
        .unwrap()
        .expect("normal shutdown must succeed cleanly after close finishes");
    wait_for_database_unlock(&canonical).await;
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_after_apply_before_activation_bounds_the_registered_close_effect() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let seed = SqliteStorage::open(path.clone()).unwrap();
    let canonical = seed.path.clone();
    seed.close().await.unwrap();

    let captured_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_errors = captured_errors.clone();
    let root = Ctx::root_with_sink(
        tokio::runtime::Handle::current(),
        Arc::new(move |error| {
            sink_errors.lock().unwrap().push(error.to_string());
        }),
    );
    let (gate, release) = close_blocker_gate();
    let blocker_gate = gate.clone();
    let (hook_tx, hook_rx) = tokio::sync::oneshot::channel();
    let shutdown_root = root.clone();
    let plugin = root.plugin(HookedSqliteStoragePlugin {
        inner: SqliteStoragePlugin::new(path),
        close_budget: Duration::from_millis(200),
        before_admit: Mutex::new(None),
        before_provide: Mutex::new(Some(Box::new(move |db| {
            install_close_blocker(db, blocker_gate);
        }))),
        after_apply: Mutex::new(Some(Box::new(move || {
            let _ = hook_tx.send(shutdown_root.shutdown());
        }))),
        apply_error: Arc::new(Mutex::new(None)),
    });

    let shutdown = tokio::time::timeout(Duration::from_secs(5), hook_rx)
        .await
        .expect("the storage plugin must reach the post-apply pre-activation point")
        .expect("the post-apply hook must run");

    let started = Instant::now();
    let shutdown_result = match tokio::time::timeout(Duration::from_secs(2), shutdown).await {
        Ok(result) => result,
        Err(_) => {
            drop(release);
            let _ = root.shutdown().await;
            panic!(
                "root shutdown after apply returned Ok before activation must stay within the cancellation budget instead of waiting unboundedly on close"
            );
        }
    };
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "root shutdown must finish near the cancellation budget: {:?}",
        started.elapsed()
    );
    assert_eq!(
        plugin.state().state,
        FiberState::Disposed,
        "a plugin closed before activation must unload to Disposed"
    );
    assert!(
        root.get::<SqliteStorage>().is_none(),
        "a plugin closed before activation must not leave SqliteStorage available"
    );
    let mut reported = captured_errors.lock().unwrap().clone();
    if let Err(error) = shutdown_result {
        reported.push(error.to_string());
    }
    assert!(
        reported
            .iter()
            .any(|message| message.contains("cancellation budget")),
        "a blocked close after post-apply pre-activation shutdown must report the cancellation budget: {reported:?}"
    );
    assert!(
        !reported.iter().any(
            |message| message.contains("the next startup recovers through the cutover journal")
        ),
        "a blocked close after post-apply pre-activation shutdown must not claim cutover journal recovery: {reported:?}"
    );
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || wait_for_close_blocker_entry(&gate)
    })
    .await
    .unwrap();
    assert!(
        matches!(try_lock_database(&canonical).unwrap(), Err(())),
        "the hung close thread must keep the database lease locked until close completes"
    );
    drop(release);
    wait_for_database_unlock(&canonical).await;
}

#[cfg(test)]
fn create_empty_v61_store(path: &Path) {
    let connection = Connection::open(path).unwrap();
    functions(&connection).unwrap();
    let entries = schema_of(LEGACY_V61_FORMAT);
    for (_, sql) in entries
        .iter()
        .filter(|(_, sql)| sql.starts_with("CREATE TABLE "))
    {
        connection.execute_batch(sql).unwrap();
    }
    for (_, sql) in entries
        .iter()
        .filter(|(_, sql)| !sql.starts_with("CREATE TABLE "))
    {
        connection.execute_batch(sql).unwrap();
    }
    connection
        .execute(
            "INSERT INTO agent_store_format VALUES (?1)",
            [LEGACY_V61_FORMAT],
        )
        .unwrap();
    connection.close().unwrap();
}

#[cfg(test)]
async fn run_open_timeout_case(
    path: PathBuf,
    canonical: &Path,
    migration_fault: Option<fn(&str) -> Result<()>>,
    before_admit: Option<BeforeAdmitHook>,
    gate: CloseBlockerGate,
    release: ReleaseOnDrop,
) -> String {
    let apply_error = Arc::new(Mutex::new(None));
    let root = Ctx::root_with_sink(tokio::runtime::Handle::current(), Arc::new(|_| {}));
    let mut inner = SqliteStoragePlugin::new(path);
    inner.migration_fault = migration_fault;
    let _plugin = root.plugin(HookedSqliteStoragePlugin {
        inner,
        close_budget: Duration::from_millis(200),
        before_admit: Mutex::new(before_admit),
        before_provide: Mutex::new(None),
        after_apply: Mutex::new(None),
        apply_error: apply_error.clone(),
    });

    let entered = tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || wait_for_gate_entry(&gate, Duration::from_secs(5))
    })
    .await
    .unwrap();
    if !entered {
        drop(release);
        let _ = root.shutdown().await;
        let error = apply_error.lock().unwrap().clone();
        panic!("the store open thread never reached the stall point: {error:?}");
    }

    let started = Instant::now();
    if tokio::time::timeout(Duration::from_secs(2), root.shutdown())
        .await
        .is_err()
    {
        drop(release);
        let _ = root.shutdown().await;
        panic!("root shutdown during a blocked open must stay within the cancellation budget");
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "root shutdown must finish near the cancellation budget: {:?}",
        started.elapsed()
    );
    let failure = apply_error
        .lock()
        .unwrap()
        .clone()
        .expect("a blocked store open must return an error from apply");
    assert!(
        matches!(try_lock_database(canonical).unwrap(), Err(())),
        "the stalled open thread must keep the database lease locked until it exits"
    );
    drop(release);
    wait_for_database_unlock(canonical).await;
    failure
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_migrating_open_timeout_omits_the_cutover_journal_note() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    let seed = SqliteStorage::open(path.clone()).unwrap();
    let canonical = seed.path.clone();
    seed.close().await.unwrap();

    let (gate, release) = close_blocker_gate();
    let blocker_gate = gate.clone();
    let failure = run_open_timeout_case(
        path,
        &canonical,
        None,
        Some(Box::new(move || block_on_gate(&blocker_gate))),
        gate,
        release,
    )
    .await;
    assert!(
        failure.contains("the store open kept the database locked")
            && failure.contains("cancellation budget"),
        "a blocked non-migrating open must report the cancellation budget: {failure}"
    );
    assert!(
        !failure.contains("the next startup recovers through the cutover journal"),
        "a blocked non-migrating open must not claim cutover journal recovery: {failure}"
    );
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_open_timeout_reports_journal_recovery_only_while_cutover_is_pending() {
    static CUTOVER_OPEN_STALL: Mutex<Option<(&'static str, CloseBlockerGate)>> = Mutex::new(None);

    struct ResetCutoverOpenStall;
    impl Drop for ResetCutoverOpenStall {
        fn drop(&mut self) {
            *CUTOVER_OPEN_STALL.lock().unwrap() = None;
        }
    }

    fn stall_at_cutover_stage(stage: &str) -> Result<()> {
        let gate = {
            let slot = CUTOVER_OPEN_STALL.lock().unwrap();
            slot.as_ref()
                .filter(|(target, _)| *target == stage)
                .map(|(_, gate)| gate.clone())
        };
        if let Some(gate) = gate {
            block_on_gate(&gate);
        }
        Ok(())
    }

    let _reset = ResetCutoverOpenStall;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dimcode.sqlite");
    create_empty_v61_store(&path);
    let canonical = path.canonicalize().unwrap();

    let (gate, release) = close_blocker_gate();
    *CUTOVER_OPEN_STALL.lock().unwrap() = Some(("after_commit_marker", gate.clone()));
    let after_commit_failure = run_open_timeout_case(
        path.clone(),
        &canonical,
        Some(stall_at_cutover_stage),
        None,
        gate,
        release,
    )
    .await;
    *CUTOVER_OPEN_STALL.lock().unwrap() = None;
    assert!(
        after_commit_failure.contains("the store open kept the database locked")
            && after_commit_failure.contains("cancellation budget"),
        "a timeout after writing the cutover journal must report the cancellation budget: {after_commit_failure}"
    );
    assert!(
        after_commit_failure.contains("the next startup recovers through the cutover journal"),
        "a timeout after writing the cutover journal must report cutover journal recovery: {after_commit_failure}"
    );
    assert!(
        super::migrate::commit_path(&canonical).is_file(),
        "the cutover journal must remain on disk for the next startup"
    );

    let (gate, release) = close_blocker_gate();
    *CUTOVER_OPEN_STALL.lock().unwrap() = Some(("after_remove_wal", gate.clone()));
    let recovery_failure = run_open_timeout_case(
        path.clone(),
        &canonical,
        Some(stall_at_cutover_stage),
        None,
        gate,
        release,
    )
    .await;
    *CUTOVER_OPEN_STALL.lock().unwrap() = None;
    assert!(
        recovery_failure.contains("the store open kept the database locked")
            && recovery_failure.contains("cancellation budget"),
        "a timeout while recovering a pending cutover journal must report the cancellation budget: {recovery_failure}"
    );
    assert!(
        recovery_failure.contains("the next startup recovers through the cutover journal"),
        "a timeout while recovering a pending cutover journal must report cutover journal recovery: {recovery_failure}"
    );
    assert!(
        super::migrate::commit_path(&canonical).is_file(),
        "the cutover journal must still remain on disk after an interrupted recovery"
    );

    let (gate, release) = close_blocker_gate();
    let blocker_gate = gate.clone();
    let post_cutover_failure = run_open_timeout_case(
        path.clone(),
        &canonical,
        None,
        Some(Box::new(move || block_on_gate(&blocker_gate))),
        gate,
        release,
    )
    .await;
    assert!(
        !super::migrate::commit_path(&canonical).exists(),
        "finishing cutover must remove the cutover journal before opening the upgraded store"
    );
    assert!(
        post_cutover_failure.contains("the store open kept the database locked")
            && post_cutover_failure.contains("cancellation budget"),
        "a post-cutover open timeout must still report the cancellation budget: {post_cutover_failure}"
    );
    assert!(
        !post_cutover_failure.contains("the next startup recovers through the cutover journal"),
        "a timeout after the cutover journal is removed must not claim cutover journal recovery: {post_cutover_failure}"
    );

    let reopened = SqliteStorage::open(path).expect("the migrated store must open cleanly");
    reopened.close().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn sweep_stale_failure_notes_removes_only_aged_genuine_dead_pid_notes() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("history.sqlite");
    let seed = SqliteStorage::open(db.clone()).unwrap();
    seed.close().await.unwrap();

    let backdate = |file: &Path| {
        let opened = std::fs::OpenOptions::new().write(true).open(file).unwrap();
        opened
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
            .unwrap();
    };
    let make_private = |file: &Path| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = file;
    };

    let unrelated_suffix = directory
        .path()
        .join("history.sqlite.startup.failure.backup");
    std::fs::write(&unrelated_suffix, b"precious backup").unwrap();
    make_private(&unrelated_suffix);
    backdate(&unrelated_suffix);

    let dead_pid = |fallback: u32| -> u32 {
        #[cfg(unix)]
        {
            let _ = fallback;
            let mut gone = std::process::Command::new("true").spawn().unwrap();
            let pid = gone.id();
            gone.wait().unwrap();
            pid
        }
        #[cfg(not(unix))]
        {
            fallback
        }
    };
    let dead_pid_aged = dead_pid(u32::MAX - 1);
    let dead_pid_other = dead_pid(u32::MAX - 2);
    let dead_pid_fresh = dead_pid(u32::MAX - 3);

    let unrelated_numeric = startup_failure_note_path(&db, dead_pid_other);
    std::fs::write(
        &unrelated_numeric,
        b"not a startup failure header\nkeep me\n",
    )
    .unwrap();
    make_private(&unrelated_numeric);
    backdate(&unrelated_numeric);

    let fresh_genuine = startup_failure_note_path(&db, dead_pid_fresh);
    std::fs::write(
        &fresh_genuine,
        format!("dimcode-startup-failure v1 pid={dead_pid_fresh}\nCannot open native store.\n"),
    )
    .unwrap();
    make_private(&fresh_genuine);

    let aged_genuine = startup_failure_note_path(&db, dead_pid_aged);
    std::fs::write(
        &aged_genuine,
        format!("dimcode-startup-failure v1 pid={dead_pid_aged}\nCannot open native store.\n"),
    )
    .unwrap();
    make_private(&aged_genuine);
    backdate(&aged_genuine);

    let reopened = SqliteStorage::open(db.clone()).unwrap();
    reopened.close().await.unwrap();

    assert_eq!(
        std::fs::read(&unrelated_suffix).unwrap(),
        b"precious backup",
        "non-numeric sibling sharing the failure prefix must survive normal store open"
    );
    assert_eq!(
        std::fs::read(&unrelated_numeric).unwrap(),
        b"not a startup failure header\nkeep me\n",
        "aged numeric sibling without the failure header must survive normal store open"
    );
    assert!(
        fresh_genuine.is_file(),
        "fresh genuine failure note must survive so a parent CLI can consume its child diagnostic"
    );
    assert!(
        !aged_genuine.exists(),
        "aged genuine failure note from an exited process must be cleaned up on store open"
    );
}

#[cfg(test)]
#[tokio::test]
async fn failed_fresh_and_resumed_cutover_retire_shared_progress_before_releasing_lease() {
    static ACTIVE_FAULT: Mutex<Option<(&'static str, PathBuf, &'static str, bool)>> =
        Mutex::new(None);

    fn fail_after_visible_heartbeat(stage: &str) -> Result<()> {
        let mut guard = ACTIVE_FAULT.lock().unwrap();
        let Some((expected_stage, canonical, detail, saw_visible)) = guard.as_mut() else {
            return Ok(());
        };
        if stage != *expected_stage {
            return Ok(());
        }
        let note = startup_note_path(canonical);
        let expected_pid = format!("dimcode-startup-progress v1 pid={}", std::process::id());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(text) = read_note(&note)
                && text.starts_with(&expected_pid)
            {
                *saw_visible = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            *saw_visible,
            "shared progress note must be visible before {expected_stage} fails"
        );
        assert!(
            matches!(try_lock_database(canonical).unwrap(), Err(())),
            "database lease must stay held while shared progress is visible at {expected_stage}"
        );
        Err(storage(*detail))
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.sqlite");
    create_empty_v61_store(&path);
    let canonical = path.canonicalize().unwrap();
    let shared_note = startup_note_path(&canonical);
    let failure_note = startup_failure_note_path(&canonical, std::process::id());
    let commit_file = super::migrate::commit_path(&canonical);

    *ACTIVE_FAULT.lock().unwrap() = Some((
        "after_commit_marker",
        canonical.clone(),
        "injected fresh cutover failure",
        false,
    ));
    let fresh = SqliteStorage::open_admitting(
        path.clone(),
        None,
        None,
        super::OfflineMigration::Allow,
        || Ok(()),
        Some(fail_after_visible_heartbeat),
        super::migrate::MigrationProgress::new(None),
    );
    let saw_fresh = ACTIVE_FAULT
        .lock()
        .unwrap()
        .take()
        .map(|(_, _, _, saw)| saw)
        .unwrap_or(false);
    assert!(fresh.is_err(), "fresh cutover fault must return an error");
    assert!(
        saw_fresh,
        "fresh cutover test must observe a visible heartbeat before failing"
    );
    assert!(
        !shared_note.exists(),
        "failed fresh cutover must retire shared progress before releasing the lease"
    );
    assert!(
        commit_file.is_file(),
        "failed fresh cutover must keep the recovery journal intact"
    );
    let fresh_diag = read_note(&failure_note).expect("per-pid diagnostic must stay readable");
    assert!(
        fresh_diag.contains("injected fresh cutover failure"),
        "per-pid diagnostic must preserve fresh cutover failure detail: {fresh_diag}"
    );
    let lease = try_lock_database(&canonical)
        .unwrap()
        .expect("lease must be released after retiring shared progress");
    drop(lease);

    *ACTIVE_FAULT.lock().unwrap() = Some((
        "after_remove_wal",
        canonical.clone(),
        "injected resumed cutover failure",
        false,
    ));
    let resumed = SqliteStorage::open_admitting(
        path.clone(),
        None,
        None,
        super::OfflineMigration::Allow,
        || Ok(()),
        Some(fail_after_visible_heartbeat),
        super::migrate::MigrationProgress::new(None),
    );
    let saw_resumed = ACTIVE_FAULT
        .lock()
        .unwrap()
        .take()
        .map(|(_, _, _, saw)| saw)
        .unwrap_or(false);
    assert!(
        resumed.is_err(),
        "resumed cutover fault must return an error"
    );
    assert!(
        saw_resumed,
        "resumed cutover test must observe a visible heartbeat before failing"
    );
    assert!(
        !shared_note.exists(),
        "failed resumed cutover must retire shared progress before releasing the lease"
    );
    assert!(
        commit_file.is_file(),
        "failed resumed cutover must keep the recovery journal intact"
    );
    let resumed_diag = read_note(&failure_note)
        .expect("per-pid diagnostic must stay readable after resumed error");
    assert!(
        resumed_diag.contains("injected resumed cutover failure"),
        "per-pid diagnostic must preserve resumed cutover failure detail: {resumed_diag}"
    );
    let lease = try_lock_database(&canonical)
        .unwrap()
        .expect("lease must be released after resumed failure retires shared progress");
    drop(lease);

    let recovered =
        SqliteStorage::open(path).expect("subsequent open must recover while prior opener lives");
    assert!(
        !commit_file.exists(),
        "successful recovery must retire the recovery journal"
    );
    assert!(!shared_note.exists());
    recovered.close().await.unwrap();
}
