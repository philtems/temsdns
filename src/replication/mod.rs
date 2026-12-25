//! Réplication propriétaire des zones statiques.
//!
//! Cette première étape fournit le snapshot canonique des zones statiques,
//! son encodage binaire `TMZS`, son digest SHA-256 et la logique de publication
//! de version. Le transport et le protocole réseau sont ajoutés ultérieurement.

pub mod auth;
pub mod config;
pub mod frame;
pub mod handler;
pub mod keygen;
pub mod master;
pub mod master_client;
pub mod master_state;
pub mod protocol;
pub mod publication;
pub mod slave;
pub mod snapshot;
pub mod storage;
pub mod wire;

pub use auth::{
    client_proof, constant_time_eq, hmac_sha256, random_nonce, random_session_id,
    random_transfer_id, server_proof, Direction, MasterHandshake, SessionKeys, SessionSecurity,
    SlaveHandshake,
};
pub use config::{ReplicationConfig, DEFAULT_MASTER_STATE_FILE, DEFAULT_SLAVE_STORAGE_DIR};
pub use frame::{
    Frame, FrameError, AEAD_TAG_LEN, FLAG_AUTHENTICATED, FLAG_ENCRYPTED, FRAME_HEADER_LEN,
    FRAME_MAGIC, HMAC_TAG_LEN, MAX_FRAME_BYTES,
};
pub use handler::{ReplicationAction, ReplicationEndpoint, ReplicationSession};
pub use keygen::{
    generate_key, inspect_key_file, key_fingerprint, trim_key_bytes, verify_key_files,
    write_new_key_file, KeyFileInspection, KeyVerification, DEFAULT_KEY_BYTES,
    MIN_RECOMMENDED_KEY_BYTES,
};
pub use master::{MasterConfig, MasterPeer, MasterReplicator};
pub use master_client::{sync_with_peer, MasterSyncOutcome, MASTER_CHUNK_SIZE};
pub use master_state::{load_master_state, save_master_state, MasterPersistedState};
pub use protocol::{
    Auth, BeginOk, Challenge, Chunk, ChunkAck, Commit, CommitOk, Error as ReplicationError,
    ErrorCode, Hello, MessageType, ProtocolError, ReplicationMessage, SecurityMode,
    SecuritySettings, SnapshotBegin, StateReply, StateStatus, SyncState, MAX_CHUNK_SIZE,
    PROTOCOL_VERSION,
};
pub use publication::{PublishedSnapshot, SnapshotPublication};
pub use slave::{
    parse_allowed_master, SlaveConfig, SlaveFailureStats, SlaveReplicationService,
    AUTH_FAILURE_LOG_INTERVAL, DEFAULT_MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_BYTES_LIMIT,
};
pub use snapshot::{
    digest_hex, digest_of_payload, RecordSnapshot, SnapshotDigest, SnapshotNetwork, SnapshotRData,
    StaticSnapshot, ViewSnapshot, ZoneSnapshot, SNAPSHOT_DIGEST_DOMAIN, SNAPSHOT_MAGIC,
    SNAPSHOT_SCHEMA_VERSION,
};
pub use storage::{
    write_file_atomic, ReplicaStore, StoredSnapshot, DEFAULT_STORAGE_DIR, SNAPSHOT_FILE_NAME,
    STORAGE_FORMAT_VERSION, STORAGE_MAGIC,
};
pub use wire::{
    build_replication_dns_error, build_replication_query, build_replication_response,
    extract_replication_frame, extract_replication_frame_from_wire, is_replication_query,
    REPLICATION_EDNS_OPTION_CODE, REPLICATION_QNAME, REPLICATION_QTYPE,
};
