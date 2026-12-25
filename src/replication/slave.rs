//! Côté esclave : service de réception, handshake, staging des chunks,
//! vérification du snapshot et application via `ReplicaStore`
//! (`SPEC_REPLICATION.md` §7).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnetwork::IpNetwork;
use log::{debug, info, warn};

use super::auth::{random_nonce, Direction, SessionSecurity, SlaveHandshake};
use super::frame::{Frame, FrameError};
use super::handler::{ReplicationAction, ReplicationEndpoint, ReplicationSession};
use super::protocol::{
    BeginOk, ChunkAck, CommitOk, Error as ProtocolErrorMessage, ErrorCode, MessageType,
    ProtocolError, ReplicationMessage, SecuritySettings, StateReply, StateStatus, SyncState,
    MAX_CHUNK_SIZE, ZERO_DIGEST,
};
use super::snapshot::{
    digest_hex, digest_of_payload, SnapshotDigest, StaticSnapshot, SNAPSHOT_SCHEMA_VERSION,
};
use super::storage::ReplicaStore;

pub const DEFAULT_MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SNAPSHOT_BYTES_LIMIT: usize = 64 * 1024 * 1024;
pub const AUTH_FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlaveFailureStats {
    pub total: u64,
    pub auth_failed: u64,
    pub forbidden_peer: u64,
    pub security_mismatch: u64,
    pub protocol_errors: u64,
}

#[derive(Debug, Default)]
struct FailureTracker {
    last_log: Mutex<HashMap<IpAddr, Instant>>,
    total: AtomicU64,
    auth_failed: AtomicU64,
    forbidden_peer: AtomicU64,
    security_mismatch: AtomicU64,
    protocol_errors: AtomicU64,
}

impl FailureTracker {
    fn new() -> Self {
        Self::default()
    }

    /// Enregistre un échec et indique si le log détaillé doit être émis
    /// (au plus un toutes les `AUTH_FAILURE_LOG_INTERVAL` par IP source).
    fn record(&self, ip: IpAddr, code: ErrorCode, now: Instant) -> bool {
        self.total.fetch_add(1, Ordering::Relaxed);
        match code {
            ErrorCode::AuthFailed => {
                self.auth_failed.fetch_add(1, Ordering::Relaxed);
            }
            ErrorCode::ForbiddenPeer => {
                self.forbidden_peer.fetch_add(1, Ordering::Relaxed);
            }
            ErrorCode::SecurityMismatch => {
                self.security_mismatch.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.protocol_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut map = self.last_log.lock().unwrap();
        if map.len() > 4096 {
            map.retain(|_, last| now.saturating_duration_since(*last) < AUTH_FAILURE_LOG_INTERVAL);
        }
        match map.get(&ip) {
            Some(last) if now.saturating_duration_since(*last) < AUTH_FAILURE_LOG_INTERVAL => false,
            _ => {
                map.insert(ip, now);
                true
            }
        }
    }

    fn snapshot(&self) -> SlaveFailureStats {
        SlaveFailureStats {
            total: self.total.load(Ordering::Relaxed),
            auth_failed: self.auth_failed.load(Ordering::Relaxed),
            forbidden_peer: self.forbidden_peer.load(Ordering::Relaxed),
            security_mismatch: self.security_mismatch.load(Ordering::Relaxed),
            protocol_errors: self.protocol_errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone)]
pub struct SlaveConfig {
    pub slave_id: String,
    pub security: SecuritySettings,
    pub key_id: String,
    pub key: Option<Vec<u8>>,
    pub allowed_masters: Vec<IpNetwork>,
    pub max_snapshot_bytes: usize,
}

impl fmt::Debug for SlaveConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SlaveConfig")
            .field("slave_id", &self.slave_id)
            .field("security", &self.security)
            .field("key_id", &self.key_id)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("allowed_masters", &self.allowed_masters)
            .field("max_snapshot_bytes", &self.max_snapshot_bytes)
            .finish()
    }
}

impl SlaveConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.slave_id.is_empty() || self.slave_id.len() > 64 {
            return Err("slave_id must be 1..=64 bytes".to_string());
        }
        self.security.validate()?;
        if self.key_id.len() > 64 {
            return Err("key_id exceeds 64 bytes".to_string());
        }
        if self.security.uses_key() {
            let has_key = self
                .key
                .as_ref()
                .map(|key| !key.is_empty())
                .unwrap_or(false);
            if !has_key {
                return Err(format!(
                    "A non-empty shared key is required for security={:?}",
                    self.security.security
                ));
            }
        } else {
            if self
                .key
                .as_ref()
                .map(|key| !key.is_empty())
                .unwrap_or(false)
            {
                return Err("Shared key must not be set with security=ip".to_string());
            }
            if !self.key_id.is_empty() {
                return Err("key_id must be empty with security=ip".to_string());
            }
        }
        if self.security.requires_ip_allowlist() {
            if self.allowed_masters.is_empty() {
                return Err("allowed_masters must not be empty for security=ip/both".to_string());
            }
        } else if !self.allowed_masters.is_empty() {
            return Err("allowed_masters must be empty for security=key".to_string());
        }
        if self.max_snapshot_bytes == 0 || self.max_snapshot_bytes > MAX_SNAPSHOT_BYTES_LIMIT {
            return Err(format!(
                "max_snapshot_bytes must be in 1..={} (got {})",
                MAX_SNAPSHOT_BYTES_LIMIT, self.max_snapshot_bytes
            ));
        }
        Ok(())
    }
}

struct ActiveSessionSlot {
    active: Arc<AtomicBool>,
}

impl Drop for ActiveSessionSlot {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
    }
}

struct SyncExpectation {
    version: u64,
    generated_at: u64,
    digest: SnapshotDigest,
    payload_len: u64,
}

struct SlaveTransfer {
    transfer_id: u64,
    version: u64,
    generated_at: u64,
    digest: SnapshotDigest,
    total_len: u64,
    chunk_size: u32,
    payload: Vec<u8>,
    next_index: u32,
    received_len: u64,
}

enum SlavePhase {
    Busy,
    WaitingHello,
    WaitingAuth {
        handshake: SlaveHandshake,
        session_id: u64,
    },
    Established {
        security: SessionSecurity,
        session_id: u64,
        expected_seq: u32,
        expectation: Option<SyncExpectation>,
        transfer: Option<SlaveTransfer>,
    },
    Closed,
}

/// Service de réplication entrant côté esclave, à brancher sur
/// `DNSBLServer::with_replication_endpoint`.
pub struct SlaveReplicationService {
    config: SlaveConfig,
    store: Arc<ReplicaStore>,
    active_session: Arc<AtomicBool>,
    failures: Arc<FailureTracker>,
}

impl fmt::Debug for SlaveReplicationService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SlaveReplicationService")
            .field("config", &self.config)
            .field(
                "active_session",
                &self.active_session.load(Ordering::SeqCst),
            )
            .finish()
    }
}

impl SlaveReplicationService {
    pub fn new(config: SlaveConfig, store: Arc<ReplicaStore>) -> Result<Self, String> {
        config.validate()?;
        if config.security.uses_key() {
            if let Some(key) = &config.key {
                if key.len() < 16 {
                    warn!("Replication slave uses a shared key shorter than 16 bytes");
                }
            }
        }
        Ok(SlaveReplicationService {
            config,
            store,
            active_session: Arc::new(AtomicBool::new(false)),
            failures: Arc::new(FailureTracker::new()),
        })
    }

    pub fn failure_stats(&self) -> SlaveFailureStats {
        self.failures.snapshot()
    }

    pub fn config(&self) -> &SlaveConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<ReplicaStore> {
        &self.store
    }

    pub fn active_session(&self) -> bool {
        self.active_session.load(Ordering::SeqCst)
    }
}

impl ReplicationEndpoint for SlaveReplicationService {
    fn open_session(&self, peer: SocketAddr) -> Box<dyn ReplicationSession> {
        let active_slot = if self
            .active_session
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Some(ActiveSessionSlot {
                active: Arc::clone(&self.active_session),
            })
        } else {
            None
        };
        let phase = if active_slot.is_some() {
            SlavePhase::WaitingHello
        } else {
            SlavePhase::Busy
        };
        Box::new(SlaveReplicationSession {
            config: self.config.clone(),
            store: Arc::clone(&self.store),
            failures: Arc::clone(&self.failures),
            peer,
            _active_slot: active_slot,
            phase,
        })
    }
}

struct SlaveReplicationSession {
    config: SlaveConfig,
    store: Arc<ReplicaStore>,
    failures: Arc<FailureTracker>,
    peer: SocketAddr,
    _active_slot: Option<ActiveSessionSlot>,
    phase: SlavePhase,
}

impl SlaveReplicationSession {
    fn report_failure(&self, error: &ProtocolError) {
        let should_log = self
            .failures
            .record(self.peer.ip(), error.code, Instant::now());
        if should_log {
            warn!("Replication session from {} failed: {}", self.peer, error);
        } else {
            debug!(
                "Replication session from {} failed: {} (details throttled)",
                self.peer,
                error.code.name()
            );
        }
    }

    fn fail_plain(&self, session_id: u64, error: ProtocolError) -> ReplicationAction {
        self.report_failure(&error);
        emit_plain_failure(session_id, error)
    }

    fn fail_sealed(
        &self,
        security: &SessionSecurity,
        session_id: u64,
        seq: u32,
        error: ProtocolError,
    ) -> ReplicationAction {
        self.report_failure(&error);
        emit_sealed_failure(security, session_id, seq, error)
    }

    fn ip_allowed(&self) -> bool {
        if !self.config.security.requires_ip_allowlist() {
            return true;
        }
        let peer_ip = self.peer.ip();
        self.config
            .allowed_masters
            .iter()
            .any(|network| network.contains(peer_ip))
    }

    fn handle_hello(&mut self, frame: Frame) -> ReplicationAction {
        if frame.flags != 0 || frame.seq != 0 {
            return self.fail_plain(
                frame.session_id,
                ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Handshake frame must have flags=0 and seq=0",
                ),
            );
        }
        if frame.msg_type != MessageType::Hello.as_u8() {
            let decoded = ReplicationMessage::decode_raw(frame.msg_type, &frame.body);
            if matches!(decoded, Ok(ReplicationMessage::Error(_))) {
                return ReplicationAction::Close;
            }
            return self.fail_plain(
                frame.session_id,
                ProtocolError::new(
                    ErrorCode::UnexpectedMessage,
                    "Expected HELLO as first handshake message",
                ),
            );
        }
        let hello = match ReplicationMessage::decode_raw(frame.msg_type, &frame.body) {
            Ok(ReplicationMessage::Hello(hello)) => hello,
            Ok(other) => {
                return self.fail_plain(
                    frame.session_id,
                    ProtocolError::new(
                        ErrorCode::UnexpectedMessage,
                        format!(
                            "Expected HELLO as first handshake message, got {:?}",
                            other.message_type()
                        ),
                    ),
                );
            }
            Err(error) => return self.fail_plain(frame.session_id, error),
        };

        // L'allowlist IP est vérifiée avant de générer le nonce et de calculer
        // des preuves.
        if !self.ip_allowed() {
            let error = ProtocolError::new(
                ErrorCode::ForbiddenPeer,
                "Source IP is not in allowed_masters",
            );
            return self.fail_plain(frame.session_id, error);
        }

        let slave_nonce = match random_nonce() {
            Ok(nonce) => nonce,
            Err(error) => {
                return self.fail_plain(
                    frame.session_id,
                    ProtocolError::new(ErrorCode::InternalError, error),
                );
            }
        };

        match SlaveHandshake::respond(
            &hello,
            frame.session_id,
            self.config.slave_id.clone(),
            self.config.security,
            &self.config.key_id,
            self.config.key.as_deref(),
            true,
            slave_nonce,
        ) {
            Ok((handshake, challenge)) => {
                self.phase = SlavePhase::WaitingAuth {
                    handshake,
                    session_id: frame.session_id,
                };
                plain_reply(frame.session_id, ReplicationMessage::Challenge(challenge))
            }
            Err(error) => self.fail_plain(frame.session_id, error),
        }
    }

    fn handle_auth(
        &mut self,
        frame: Frame,
        handshake: SlaveHandshake,
        session_id: u64,
    ) -> ReplicationAction {
        if frame.session_id != session_id {
            return self.fail_plain(
                frame.session_id,
                ProtocolError::new(ErrorCode::UnexpectedMessage, "AUTH session_id mismatch"),
            );
        }
        if frame.flags != 0 || frame.seq != 0 {
            return self.fail_plain(
                session_id,
                ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Handshake frame must have flags=0 and seq=0",
                ),
            );
        }
        if frame.msg_type != MessageType::Auth.as_u8() {
            return self.fail_plain(
                session_id,
                ProtocolError::new(
                    ErrorCode::UnexpectedMessage,
                    "Expected AUTH after CHALLENGE",
                ),
            );
        }
        let auth = match ReplicationMessage::decode_raw(frame.msg_type, &frame.body) {
            Ok(ReplicationMessage::Auth(auth)) => auth,
            Ok(ReplicationMessage::Error(_)) => return ReplicationAction::Close,
            Ok(other) => {
                return self.fail_plain(
                    session_id,
                    ProtocolError::new(
                        ErrorCode::UnexpectedMessage,
                        format!("Expected AUTH, got {:?}", other.message_type()),
                    ),
                );
            }
            Err(error) => return self.fail_plain(session_id, error),
        };
        match handshake.verify_auth(&auth) {
            Ok(security) => {
                self.phase = SlavePhase::Established {
                    security,
                    session_id,
                    expected_seq: 1,
                    expectation: None,
                    transfer: None,
                };
                plain_reply(session_id, ReplicationMessage::AuthOk)
            }
            Err(error) => self.fail_plain(session_id, error),
        }
    }

    fn handle_established(
        &mut self,
        frame: Frame,
        security: SessionSecurity,
        session_id: u64,
        mut expected_seq: u32,
        mut expectation: Option<SyncExpectation>,
        mut transfer: Option<SlaveTransfer>,
    ) -> ReplicationAction {
        if frame.session_id != session_id {
            debug!(
                "Replication frame from {} has wrong session_id; closing",
                self.peer
            );
            return ReplicationAction::Close;
        }
        if frame.seq != expected_seq {
            return self.fail_sealed(
                &security,
                session_id,
                frame.seq,
                ProtocolError::new(
                    ErrorCode::UnexpectedMessage,
                    format!(
                        "Unexpected sequence number {} (expected {})",
                        frame.seq, expected_seq
                    ),
                ),
            );
        }
        let message = match security.open_message(Direction::MasterToSlave, &frame) {
            Ok(message) => message,
            Err(error) => return self.fail_sealed(&security, session_id, frame.seq, error),
        };
        expected_seq = match expected_seq.checked_add(1) {
            Some(next) => next,
            None => {
                return self.fail_sealed(
                    &security,
                    session_id,
                    frame.seq,
                    ProtocolError::new(ErrorCode::InternalError, "Replication sequence overflow"),
                );
            }
        };

        let seq = frame.seq;
        let mut keep_open = true;
        let action = match message {
            ReplicationMessage::Error(error) => {
                debug!(
                    "Replication master {} sent ERROR {}: {}; closing",
                    self.peer,
                    error.code.name(),
                    error.message
                );
                keep_open = false;
                ReplicationAction::Close
            }
            ReplicationMessage::SyncState(sync) => self.handle_sync_state(
                &security,
                session_id,
                seq,
                sync,
                &mut expectation,
                &mut transfer,
            ),
            ReplicationMessage::SnapshotBegin(begin) => {
                match self.handle_snapshot_begin(
                    &security,
                    session_id,
                    seq,
                    begin,
                    &mut expectation,
                    &mut transfer,
                ) {
                    Ok(action) => action,
                    Err(action) => {
                        keep_open = false;
                        action
                    }
                }
            }
            ReplicationMessage::Chunk(chunk) => {
                match self.handle_chunk(&security, session_id, seq, chunk, &mut transfer) {
                    Ok(action) => action,
                    Err(action) => {
                        keep_open = false;
                        action
                    }
                }
            }
            ReplicationMessage::Commit(commit) => {
                keep_open = false;
                self.handle_commit(&security, session_id, seq, commit, transfer.take())
            }
            ReplicationMessage::AuthOk
            | ReplicationMessage::Hello(_)
            | ReplicationMessage::Challenge(_)
            | ReplicationMessage::Auth(_)
            | ReplicationMessage::StateReply(_)
            | ReplicationMessage::BeginOk(_)
            | ReplicationMessage::ChunkAck(_)
            | ReplicationMessage::CommitOk(_) => self.fail_sealed(
                &security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::UnexpectedMessage,
                    "Unexpected message type from master",
                ),
            ),
        };

        if keep_open && matches!(action, ReplicationAction::Reply(_)) {
            self.phase = SlavePhase::Established {
                security,
                session_id,
                expected_seq,
                expectation,
                transfer,
            };
        }
        action
    }

    fn handle_sync_state(
        &self,
        security: &SessionSecurity,
        session_id: u64,
        seq: u32,
        sync: SyncState,
        expectation: &mut Option<SyncExpectation>,
        transfer: &mut Option<SlaveTransfer>,
    ) -> ReplicationAction {
        if sync.version == 0 {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(ErrorCode::MalformedFrame, "SYNC_STATE version must be >= 1"),
            );
        }
        *transfer = None;
        let current = self.store.current();
        let (status, stored_version, stored_digest) = match &current {
            Some(current) if current.digest == sync.digest => {
                let mut stored_version = current.version;
                if current.version != sync.version || current.generated_at != sync.generated_at {
                    match self.store.update_metadata(
                        sync.version,
                        sync.generated_at,
                        current.applied_at,
                    ) {
                        Ok(Some(updated)) => {
                            stored_version = updated.version;
                            debug!(
                                "Replication from {}: adopted master metadata v{} (digest unchanged)",
                                self.peer, updated.version
                            );
                        }
                        Ok(None) => {}
                        Err(error) => {
                            warn!(
                                "Replication from {}: failed to persist adopted metadata: {}",
                                self.peer, error
                            );
                        }
                    }
                }
                *expectation = None;
                (StateStatus::UpToDate, stored_version, current.digest)
            }
            Some(current) => {
                *expectation = Some(SyncExpectation {
                    version: sync.version,
                    generated_at: sync.generated_at,
                    digest: sync.digest,
                    payload_len: sync.payload_len,
                });
                (StateStatus::NeedSnapshot, current.version, current.digest)
            }
            None => {
                *expectation = Some(SyncExpectation {
                    version: sync.version,
                    generated_at: sync.generated_at,
                    digest: sync.digest,
                    payload_len: sync.payload_len,
                });
                (StateStatus::NeedSnapshot, 0, ZERO_DIGEST)
            }
        };
        sealed_reply(
            security,
            session_id,
            seq,
            ReplicationMessage::StateReply(StateReply {
                status,
                stored_version,
                stored_digest,
            }),
        )
    }

    fn handle_snapshot_begin(
        &self,
        security: &SessionSecurity,
        session_id: u64,
        seq: u32,
        begin: super::protocol::SnapshotBegin,
        expectation: &mut Option<SyncExpectation>,
        transfer: &mut Option<SlaveTransfer>,
    ) -> Result<ReplicationAction, ReplicationAction> {
        let expected = match expectation.take() {
            Some(expected) => expected,
            None => {
                return Err(self.fail_sealed(
                    security,
                    session_id,
                    seq,
                    ProtocolError::new(
                        ErrorCode::UnexpectedMessage,
                        "SNAPSHOT_BEGIN without prior SYNC_STATE(NeedSnapshot)",
                    ),
                ));
            }
        };
        if begin.version != expected.version
            || begin.generated_at != expected.generated_at
            || begin.digest != expected.digest
            || begin.total_len != expected.payload_len
        {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::UnexpectedMessage,
                    "SNAPSHOT_BEGIN metadata does not match SYNC_STATE",
                ),
            ));
        }
        if begin.snapshot_schema != SNAPSHOT_SCHEMA_VERSION {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::SnapshotInvalid,
                    "Unsupported snapshot schema in SNAPSHOT_BEGIN",
                ),
            ));
        }
        if begin.total_len > self.config.max_snapshot_bytes as u64 {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::SnapshotTooLarge,
                    format!(
                        "Snapshot total_len {} exceeds max_snapshot_bytes {}",
                        begin.total_len, self.config.max_snapshot_bytes
                    ),
                ),
            ));
        }
        let total_len = match usize::try_from(begin.total_len) {
            Ok(length) => length,
            Err(_) => {
                return Err(self.fail_sealed(
                    security,
                    session_id,
                    seq,
                    ProtocolError::new(
                        ErrorCode::SnapshotTooLarge,
                        "Snapshot total_len does not fit in memory",
                    ),
                ));
            }
        };
        if begin.chunk_size == 0 || begin.chunk_size > MAX_CHUNK_SIZE {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid chunk_size in SNAPSHOT_BEGIN",
                ),
            ));
        }
        *transfer = Some(SlaveTransfer {
            transfer_id: begin.transfer_id,
            version: begin.version,
            generated_at: begin.generated_at,
            digest: begin.digest,
            total_len: begin.total_len,
            chunk_size: begin.chunk_size,
            payload: Vec::with_capacity(total_len),
            next_index: 0,
            received_len: 0,
        });
        Ok(sealed_reply(
            security,
            session_id,
            seq,
            ReplicationMessage::BeginOk(BeginOk {
                transfer_id: begin.transfer_id,
                chunk_size: begin.chunk_size,
            }),
        ))
    }

    fn handle_chunk(
        &self,
        security: &SessionSecurity,
        session_id: u64,
        seq: u32,
        chunk: super::protocol::Chunk,
        transfer: &mut Option<SlaveTransfer>,
    ) -> Result<ReplicationAction, ReplicationAction> {
        let transfer = match transfer.as_mut() {
            Some(transfer) => transfer,
            None => {
                return Err(self.fail_sealed(
                    security,
                    session_id,
                    seq,
                    ProtocolError::new(
                        ErrorCode::UnexpectedMessage,
                        "CHUNK without SNAPSHOT_BEGIN",
                    ),
                ));
            }
        };
        if chunk.transfer_id != transfer.transfer_id {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(ErrorCode::UnexpectedMessage, "CHUNK transfer_id mismatch"),
            ));
        }
        let next_end = transfer.received_len.checked_add(chunk.data.len() as u64);
        let next_index = chunk.index.checked_add(1);
        if chunk.index != transfer.next_index
            || chunk.offset != transfer.received_len
            || chunk.data.len() > transfer.chunk_size as usize
            || chunk.data.len() > MAX_CHUNK_SIZE as usize
            || next_end.map(|end| end > transfer.total_len).unwrap_or(true)
            || next_index.is_none()
        {
            return Err(self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::ChunkOutOfOrder,
                    "Unexpected chunk index/offset/size",
                ),
            ));
        }
        transfer.payload.extend_from_slice(&chunk.data);
        transfer.received_len = next_end.unwrap();
        transfer.next_index = next_index.unwrap();
        Ok(sealed_reply(
            security,
            session_id,
            seq,
            ReplicationMessage::ChunkAck(ChunkAck {
                transfer_id: transfer.transfer_id,
                index: chunk.index,
                next_index: transfer.next_index,
                received_len: transfer.received_len,
            }),
        ))
    }

    fn handle_commit(
        &self,
        security: &SessionSecurity,
        session_id: u64,
        seq: u32,
        commit: super::protocol::Commit,
        transfer: Option<SlaveTransfer>,
    ) -> ReplicationAction {
        let transfer = match transfer {
            Some(transfer) => transfer,
            None => {
                return self.fail_sealed(
                    security,
                    session_id,
                    seq,
                    ProtocolError::new(
                        ErrorCode::UnexpectedMessage,
                        "COMMIT without SNAPSHOT_BEGIN",
                    ),
                );
            }
        };
        if commit.transfer_id != transfer.transfer_id {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(ErrorCode::UnexpectedMessage, "COMMIT transfer_id mismatch"),
            );
        }
        if commit.digest != transfer.digest {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::DigestMismatch,
                    "COMMIT digest does not match SNAPSHOT_BEGIN",
                ),
            );
        }
        if transfer.received_len != transfer.total_len
            || transfer.payload.len() as u64 != transfer.total_len
        {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(ErrorCode::DigestMismatch, "Incomplete snapshot payload"),
            );
        }
        let actual_digest = digest_of_payload(&transfer.payload);
        if actual_digest != transfer.digest {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::DigestMismatch,
                    "Snapshot SHA-256 does not match announced digest",
                ),
            );
        }
        if let Err(error) = StaticSnapshot::decode(&transfer.payload) {
            return self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::SnapshotInvalid,
                    format!("Invalid snapshot payload: {}", error),
                ),
            );
        }

        let applied_at = unix_now();
        match self.store.apply_payload(
            transfer.payload,
            transfer.version,
            transfer.generated_at,
            applied_at,
        ) {
            Ok(stored) => {
                info!(
                    "Replication from {}: applied snapshot v{} (digest {}, {} zone(s))",
                    self.peer,
                    stored.version,
                    digest_hex(&stored.digest),
                    stored.snapshot.zone_count()
                );
                let zone_count = u32::try_from(stored.snapshot.zone_count()).unwrap_or(u32::MAX);
                sealed_reply_close(
                    security,
                    session_id,
                    seq,
                    ReplicationMessage::CommitOk(CommitOk {
                        transfer_id: transfer.transfer_id,
                        version: stored.version,
                        digest: stored.digest,
                        applied_at: stored.applied_at,
                        zone_count,
                    }),
                )
            }
            Err(error) => self.fail_sealed(
                security,
                session_id,
                seq,
                ProtocolError::new(
                    ErrorCode::IoError,
                    format!("Failed to apply snapshot: {}", error),
                ),
            ),
        }
    }
}

impl ReplicationSession for SlaveReplicationSession {
    fn handle_frame(&mut self, frame_bytes: Vec<u8>) -> ReplicationAction {
        let frame = match Frame::parse(&frame_bytes) {
            Ok(frame) => frame,
            Err(error) => {
                let session_id = raw_session_id(&frame_bytes);
                return match session_id {
                    Some(session_id) => {
                        let code = match error {
                            FrameError::InvalidVersion(_) => ErrorCode::InvalidVersion,
                            FrameError::Malformed(_) => ErrorCode::MalformedFrame,
                        };
                        self.fail_plain(session_id, ProtocolError::new(code, error.to_string()))
                    }
                    None => ReplicationAction::Close,
                };
            }
        };

        let phase = std::mem::replace(&mut self.phase, SlavePhase::Closed);
        let action = match phase {
            SlavePhase::Busy => {
                self.phase = SlavePhase::Busy;
                debug!("Replication session from {} rejected: BUSY", self.peer);
                self.fail_plain(
                    frame.session_id,
                    ProtocolError::new(
                        ErrorCode::Busy,
                        "Another replication session is already active",
                    ),
                )
            }
            SlavePhase::WaitingHello => self.handle_hello(frame),
            SlavePhase::WaitingAuth {
                handshake,
                session_id,
            } => self.handle_auth(frame, handshake, session_id),
            SlavePhase::Established {
                security,
                session_id,
                expected_seq,
                expectation,
                transfer,
            } => self.handle_established(
                frame,
                security,
                session_id,
                expected_seq,
                expectation,
                transfer,
            ),
            SlavePhase::Closed => ReplicationAction::Close,
        };
        if !matches!(action, ReplicationAction::Reply(_)) {
            // Libère immédiatement le créneau de session unique : la
            // connexion va être fermée par le transport.
            self._active_slot = None;
        }
        action
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn raw_session_id(raw: &[u8]) -> Option<u64> {
    if raw.len() < 16 {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&raw[8..16]);
    Some(u64::from_be_bytes(bytes))
}

fn plain_frame_bytes(session_id: u64, message: &ReplicationMessage) -> Result<Vec<u8>, String> {
    let body = message.encode_body()?;
    let frame = Frame::new(message.message_type(), 0, session_id, 0, body, Vec::new())
        .map_err(|error| error.to_string())?;
    frame.encode().map_err(|error| error.to_string())
}

fn plain_reply(session_id: u64, message: ReplicationMessage) -> ReplicationAction {
    match plain_frame_bytes(session_id, &message) {
        Ok(bytes) => ReplicationAction::Reply(bytes),
        Err(error) => {
            debug!("Failed to encode plain replication reply: {}", error);
            ReplicationAction::Close
        }
    }
}

fn emit_plain_failure(session_id: u64, error: ProtocolError) -> ReplicationAction {
    let message = ReplicationMessage::Error(ProtocolErrorMessage::from_protocol_error(&error));
    match plain_frame_bytes(session_id, &message) {
        Ok(bytes) => ReplicationAction::ReplyAndClose(bytes),
        Err(encode_error) => {
            debug!("Failed to encode plain replication error: {}", encode_error);
            ReplicationAction::Close
        }
    }
}

fn sealed_frame_bytes(
    security: &SessionSecurity,
    session_id: u64,
    seq: u32,
    message: &ReplicationMessage,
) -> Result<Vec<u8>, ProtocolError> {
    let frame = security.seal_message(Direction::SlaveToMaster, session_id, seq, message)?;
    frame.encode().map_err(|error| {
        ProtocolError::new(
            ErrorCode::InternalError,
            format!("Failed to encode sealed replication frame: {}", error),
        )
    })
}

fn sealed_reply(
    security: &SessionSecurity,
    session_id: u64,
    seq: u32,
    message: ReplicationMessage,
) -> ReplicationAction {
    match sealed_frame_bytes(security, session_id, seq, &message) {
        Ok(bytes) => ReplicationAction::Reply(bytes),
        Err(error) => {
            debug!("Failed to seal replication reply: {}", error);
            ReplicationAction::Close
        }
    }
}

fn sealed_reply_close(
    security: &SessionSecurity,
    session_id: u64,
    seq: u32,
    message: ReplicationMessage,
) -> ReplicationAction {
    match sealed_frame_bytes(security, session_id, seq, &message) {
        Ok(bytes) => ReplicationAction::ReplyAndClose(bytes),
        Err(error) => {
            debug!("Failed to seal final replication reply: {}", error);
            ReplicationAction::Close
        }
    }
}

fn emit_sealed_failure(
    security: &SessionSecurity,
    session_id: u64,
    seq: u32,
    error: ProtocolError,
) -> ReplicationAction {
    let message = ReplicationMessage::Error(ProtocolErrorMessage::from_protocol_error(&error));
    sealed_reply_close(security, session_id, seq, message)
}

/// Convertit une adresse IP ou un CIDR texte en `IpNetwork` pour la
/// configuration.
pub fn parse_allowed_master(value: &str) -> Result<IpNetwork, String> {
    value
        .trim()
        .parse::<IpNetwork>()
        .map_err(|error| format!("Invalid allowed_masters entry '{}': {}", value, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::server::DNSBLServer;
    use crate::dns::transport::{run_tcp, run_udp};
    use crate::logging::QueryLogger;
    use crate::replication::auth::{MasterHandshake, SessionSecurity};
    use crate::replication::master::MasterPeer;
    use crate::replication::master_client::{sync_with_peer, MasterSyncOutcome};
    use crate::replication::protocol::Hello;
    use crate::replication::snapshot::{
        RecordSnapshot, SnapshotRData, StaticSnapshot, ViewSnapshot, ZoneSnapshot,
    };
    use crate::replication::wire::{
        build_replication_query, extract_replication_frame, is_replication_query,
    };
    use crate::replication::SecurityMode;
    use crate::security::access_control::AccessControl;
    use crate::security::whitelist::Whitelist;
    use hickory_proto::op::{Message, MessageType as DnsMessageType, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
    const KEY_ID: &str = "2026-01";

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-slave-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample_snapshot(ip: Ipv4Addr, extra_zone: bool) -> StaticSnapshot {
        let mut zones = vec![ZoneSnapshot {
            domain: "replicated.example".to_string(),
            views: vec![ViewSnapshot {
                is_default: true,
                label: None,
                default_ttl: 300,
                allow_any: false,
                networks: Vec::new(),
                records: vec![RecordSnapshot {
                    owner: "replicated.example".to_string(),
                    ttl: 300,
                    rdata: SnapshotRData::A(ip),
                }],
            }],
        }];
        if extra_zone {
            zones.push(ZoneSnapshot {
                domain: "other.example".to_string(),
                views: vec![ViewSnapshot {
                    is_default: true,
                    label: Some("v".to_string()),
                    default_ttl: 60,
                    allow_any: true,
                    networks: Vec::new(),
                    records: vec![RecordSnapshot {
                        owner: "other.example".to_string(),
                        ttl: 60,
                        rdata: SnapshotRData::Txt(vec![b"hello".to_vec()]),
                    }],
                }],
            });
        }
        StaticSnapshot::new(zones)
    }

    fn key_settings(encrypt: bool) -> SecuritySettings {
        SecuritySettings {
            security: SecurityMode::Key,
            encrypt,
        }
    }

    fn slave_config(
        settings: SecuritySettings,
        key: Option<Vec<u8>>,
        allowed_masters: Vec<IpNetwork>,
        max_snapshot_bytes: usize,
    ) -> SlaveConfig {
        SlaveConfig {
            slave_id: "slave-1".to_string(),
            security: settings,
            key_id: if settings.uses_key() {
                KEY_ID.to_string()
            } else {
                String::new()
            },
            key,
            allowed_masters,
            max_snapshot_bytes,
        }
    }

    fn key_slave_config(settings: SecuritySettings, max_snapshot_bytes: usize) -> SlaveConfig {
        slave_config(settings, Some(KEY.to_vec()), Vec::new(), max_snapshot_bytes)
    }

    fn master_peer(address: SocketAddr, settings: SecuritySettings) -> MasterPeer {
        MasterPeer {
            name: "test-slave".to_string(),
            address,
            security: settings,
            key_id: if settings.uses_key() {
                KEY_ID.to_string()
            } else {
                String::new()
            },
            key: if settings.uses_key() {
                Some(KEY.to_vec())
            } else {
                None
            },
            expected_slave_id: Some("slave-1".to_string()),
        }
    }

    fn drive_master_frame(
        session: &SessionSecurity,
        session_id: u64,
        seq: u32,
        message: &ReplicationMessage,
    ) -> Vec<u8> {
        session
            .seal_message(Direction::MasterToSlave, session_id, seq, message)
            .unwrap()
            .encode()
            .unwrap()
    }

    fn parse_reply(action: ReplicationAction) -> (Frame, bool) {
        match action {
            ReplicationAction::Reply(bytes) => (Frame::parse(&bytes).unwrap(), false),
            ReplicationAction::ReplyAndClose(bytes) => (Frame::parse(&bytes).unwrap(), true),
            ReplicationAction::Close => panic!("expected reply, got Close"),
        }
    }

    fn open_master_handshake(
        service: &SlaveReplicationService,
        peer: SocketAddr,
        key: &[u8],
    ) -> (Box<dyn ReplicationSession>, Frame, SessionSecurity) {
        let settings = service.config.security;
        let master = MasterHandshake::with_values(
            settings,
            "master.example",
            service.config.key_id.clone(),
            0x0102030405060708,
            [0x11u8; 32],
        )
        .unwrap();
        let hello_body = ReplicationMessage::Hello(master.hello())
            .encode_body()
            .unwrap();
        let hello_frame = Frame::new(
            MessageType::Hello,
            0,
            master.session_id(),
            0,
            hello_body,
            Vec::new(),
        )
        .unwrap();
        let mut session = service.open_session(peer);
        let (challenge_frame, close) =
            parse_reply(session.handle_frame(hello_frame.encode().unwrap()));
        assert!(!close);
        assert_eq!(challenge_frame.session_id, master.session_id());
        let challenge =
            match ReplicationMessage::decode_raw(challenge_frame.msg_type, &challenge_frame.body)
                .unwrap()
            {
                ReplicationMessage::Challenge(challenge) => challenge,
                other => panic!("expected challenge, got {:?}", other.message_type()),
            };
        let (auth, security) = master
            .process_challenge(&challenge, Some(key), Some("slave-1"))
            .unwrap();
        let auth_body = ReplicationMessage::Auth(auth).encode_body().unwrap();
        let auth_frame = Frame::new(
            MessageType::Auth,
            0,
            master.session_id(),
            0,
            auth_body,
            Vec::new(),
        )
        .unwrap();
        let (auth_ok, close) = parse_reply(session.handle_frame(auth_frame.encode().unwrap()));
        assert!(!close);
        assert_eq!(auth_ok.msg_type, MessageType::AuthOk.as_u8());
        assert_eq!(auth_ok.session_id, master.session_id());
        (session, challenge_frame, security)
    }

    fn sync_state(
        snapshot: &StaticSnapshot,
        version: u64,
        generated_at: u64,
    ) -> (ReplicationMessage, Vec<u8>) {
        let payload = snapshot.encode().unwrap();
        let digest = digest_of_payload(&payload);
        (
            ReplicationMessage::SyncState(SyncState {
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version,
                generated_at,
                digest,
                payload_len: payload.len() as u64,
                reserved: 0,
            }),
            payload,
        )
    }

    #[test]
    fn config_validation_checks_modes_keys_ip_and_limits() {
        let key_settings = key_settings(true);
        let config = key_slave_config(key_settings, 1024);
        assert!(config.validate().is_ok());

        let mut bad = config.clone();
        bad.key = None;
        assert!(bad.validate().is_err());
        bad.key = Some(Vec::new());
        assert!(bad.validate().is_err());
        bad.key = Some(KEY.to_vec());
        bad.allowed_masters = vec![parse_allowed_master("127.0.0.1").unwrap()];
        assert!(bad.validate().is_err());
        bad.allowed_masters.clear();
        bad.max_snapshot_bytes = 0;
        assert!(bad.validate().is_err());
        bad.max_snapshot_bytes = MAX_SNAPSHOT_BYTES_LIMIT + 1;
        assert!(bad.validate().is_err());

        let ip_settings = SecuritySettings {
            security: SecurityMode::Ip,
            encrypt: false,
        };
        let mut ip_cfg = slave_config(ip_settings, None, Vec::new(), 1024);
        assert!(ip_cfg.validate().is_err());
        ip_cfg.allowed_masters = vec![parse_allowed_master("127.0.0.1").unwrap()];
        assert!(ip_cfg.validate().is_ok());
        ip_cfg.security.encrypt = true;
        assert!(ip_cfg.validate().is_err());
        ip_cfg.security.encrypt = false;
        ip_cfg.key = Some(KEY.to_vec());
        assert!(ip_cfg.validate().is_err());
    }

    #[test]
    fn failure_tracker_counts_and_throttles_logs_per_ip() {
        let tracker = FailureTracker::new();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let other: IpAddr = "192.0.2.11".parse().unwrap();
        let t0 = Instant::now();
        assert!(tracker.record(ip, ErrorCode::AuthFailed, t0));
        assert!(!tracker.record(ip, ErrorCode::AuthFailed, t0 + Duration::from_secs(29)));
        assert!(tracker.record(other, ErrorCode::ForbiddenPeer, t0 + Duration::from_secs(5)));
        assert!(tracker.record(
            ip,
            ErrorCode::SecurityMismatch,
            t0 + Duration::from_secs(30)
        ));
        let stats = tracker.snapshot();
        assert_eq!(stats.total, 4);
        assert_eq!(stats.auth_failed, 2);
        assert_eq!(stats.forbidden_peer, 1);
        assert_eq!(stats.security_mismatch, 1);
        assert_eq!(stats.protocol_errors, 0);
    }

    #[test]
    fn debug_output_redacts_shared_keys() {
        let slave_cfg = key_slave_config(key_settings(true), 4096);
        let debug = format!("{:?}", slave_cfg);
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("0123456789"));
    }

    #[test]
    fn handshake_rejects_ip_and_bad_key_with_plaintext_errors() {
        let settings = SecuritySettings {
            security: SecurityMode::Both,
            encrypt: true,
        };
        let store = Arc::new(ReplicaStore::open(temp_dir("hs-reject")).unwrap());
        let allowed = vec![parse_allowed_master("127.0.0.1").unwrap()];
        let service = SlaveReplicationService::new(
            slave_config(settings, Some(KEY.to_vec()), allowed, 1024),
            store,
        )
        .unwrap();
        let peer_bad: SocketAddr = "192.0.2.99:50000".parse().unwrap();
        let mut session = service.open_session(peer_bad);
        let hello = Hello {
            security: settings.security,
            encrypt: settings.encrypt,
            master_id: "master".to_string(),
            nonce_master: [1u8; 32],
            key_id: KEY_ID.to_string(),
        };
        let frame = Frame::new(
            MessageType::Hello,
            0,
            7,
            0,
            ReplicationMessage::Hello(hello.clone())
                .encode_body()
                .unwrap(),
            Vec::new(),
        )
        .unwrap();
        let (reply, close) = parse_reply(session.handle_frame(frame.encode().unwrap()));
        assert!(close);
        match ReplicationMessage::decode_raw(reply.msg_type, &reply.body).unwrap() {
            ReplicationMessage::Error(error) => {
                assert_eq!(error.code, ErrorCode::ForbiddenPeer);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }
        drop(session);

        let peer_ok: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut session = service.open_session(peer_ok);
        let wrong = Hello {
            key_id: "wrong-key-id".to_string(),
            ..hello
        };
        let frame = Frame::new(
            MessageType::Hello,
            0,
            8,
            0,
            ReplicationMessage::Hello(wrong).encode_body().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let (reply, close) = parse_reply(session.handle_frame(frame.encode().unwrap()));
        assert!(close);
        match ReplicationMessage::decode_raw(reply.msg_type, &reply.body).unwrap() {
            ReplicationMessage::Error(error) => {
                assert_eq!(error.code, ErrorCode::SecurityMismatch);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }
        let stats = service.failure_stats();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.forbidden_peer, 1);
        assert_eq!(stats.security_mismatch, 1);
    }

    #[test]
    fn busy_session_is_rejected_until_first_session_drops() {
        let store = Arc::new(ReplicaStore::open(temp_dir("busy")).unwrap());
        let service = Arc::new(
            SlaveReplicationService::new(key_slave_config(key_settings(true), 4096), store)
                .unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let _first = service.open_session(peer);
        assert!(service.active_session());

        let mut busy = service.open_session(peer);
        let hello = Hello {
            security: SecurityMode::Key,
            encrypt: true,
            master_id: "master".to_string(),
            nonce_master: [1u8; 32],
            key_id: KEY_ID.to_string(),
        };
        let frame = Frame::new(
            MessageType::Hello,
            0,
            9,
            0,
            ReplicationMessage::Hello(hello).encode_body().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let (reply, close) = parse_reply(busy.handle_frame(frame.encode().unwrap()));
        assert!(close);
        match ReplicationMessage::decode_raw(reply.msg_type, &reply.body).unwrap() {
            ReplicationMessage::Error(error) => assert_eq!(error.code, ErrorCode::Busy),
            other => panic!("unexpected {:?}", other.message_type()),
        }
        assert!(service.active_session());
        drop(_first);
        assert!(!service.active_session());
    }

    #[test]
    fn full_handshake_and_snapshot_commit_applies_snapshot() {
        let dir = temp_dir("full-apply");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let settings = key_settings(true);
        let service = Arc::new(
            SlaveReplicationService::new(key_slave_config(settings, 1024 * 1024), store.clone())
                .unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let session_id = 0x0102030405060708;

        let snapshot = sample_snapshot(Ipv4Addr::new(192, 0, 2, 10), true);
        let (sync_msg, payload) = sync_state(&snapshot, 3, 1000);
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        assert!(!close);
        assert_eq!(reply.session_id, session_id);
        assert_eq!(reply.seq, 1);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::StateReply(state) => {
                assert_eq!(state.status, StateStatus::NeedSnapshot);
                assert_eq!(state.stored_version, 0);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }

        let digest = digest_of_payload(&payload);
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 55,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 3,
                generated_at: 1000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 8,
                compression: 0,
                reserved: 0,
            });
        let (reply, _) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 2, &begin)));
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::BeginOk(ok) => {
                assert_eq!(ok.transfer_id, 55);
                assert_eq!(ok.chunk_size, 8);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }

        let mut seq = 3u32;
        for (index, chunk) in payload.chunks(8).enumerate() {
            let msg = ReplicationMessage::Chunk(crate::replication::protocol::Chunk {
                transfer_id: 55,
                index: index as u32,
                offset: (index * 8) as u64,
                data: chunk.to_vec(),
            });
            let (reply, close) = parse_reply(
                session.handle_frame(drive_master_frame(&security, session_id, seq, &msg)),
            );
            assert!(!close);
            match security
                .open_message(Direction::SlaveToMaster, &reply)
                .unwrap()
            {
                ReplicationMessage::ChunkAck(ack) => {
                    assert_eq!(ack.index, index as u32);
                    assert_eq!(ack.next_index, index as u32 + 1);
                    assert_eq!(
                        ack.received_len,
                        ((index + 1) * 8).min(payload.len()) as u64
                    );
                }
                other => panic!("unexpected {:?}", other.message_type()),
            }
            seq += 1;
        }
        let commit = ReplicationMessage::Commit(crate::replication::protocol::Commit {
            transfer_id: 55,
            digest,
        });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, seq, &commit)),
        );
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::CommitOk(ok) => {
                assert_eq!(ok.transfer_id, 55);
                assert_eq!(ok.version, 3);
                assert_eq!(ok.digest, digest);
                assert_eq!(ok.zone_count, 2);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }
        let current = store.current().unwrap();
        assert_eq!(current.version, 3);
        assert_eq!(current.generated_at, 1000);
        assert_eq!(current.digest, digest);
        assert_eq!(
            store.static_zones().snapshot().unwrap(),
            snapshot.canonicalized().unwrap()
        );

        // Un nouveau snapshot remplace l'ancien et supprime les zones absentes.
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let smaller = sample_snapshot(Ipv4Addr::new(192, 0, 2, 11), false);
        let (sync_msg, payload) = sync_state(&smaller, 4, 2000);
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let digest = digest_of_payload(&payload);
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 56,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 4,
                generated_at: 2000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 32768,
                compression: 0,
                reserved: 0,
            });
        let _ =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 2, &begin)));
        let chunk = ReplicationMessage::Chunk(crate::replication::protocol::Chunk {
            transfer_id: 56,
            index: 0,
            offset: 0,
            data: payload.clone(),
        });
        let _ =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 3, &chunk)));
        let commit = ReplicationMessage::Commit(crate::replication::protocol::Commit {
            transfer_id: 56,
            digest,
        });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 4, &commit)),
        );
        assert!(close);
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        assert_eq!(store.current().unwrap().version, 4);
        assert_eq!(store.static_zones().snapshot().unwrap(), smaller);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn up_to_date_updates_metadata_and_empty_snapshot_clears_zones() {
        let dir = temp_dir("up-to-date-empty");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let snapshot = sample_snapshot(Ipv4Addr::new(192, 0, 2, 1), false);
        let payload = snapshot.encode().unwrap();
        let digest = digest_of_payload(&payload);
        store.apply_payload(payload.clone(), 5, 1000, 1100).unwrap();
        let service = Arc::new(
            SlaveReplicationService::new(
                key_slave_config(key_settings(false), 1024 * 1024),
                store.clone(),
            )
            .unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let session_id = 0x0102030405060708;

        // Même digest, version/horodatage maître différents : UP_TO_DATE et
        // adoption des métadonnées.
        let sync_msg = ReplicationMessage::SyncState(SyncState {
            snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
            version: 9,
            generated_at: 5000,
            digest,
            payload_len: payload.len() as u64,
            reserved: 0,
        });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        assert!(!close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::StateReply(state) => {
                assert_eq!(state.status, StateStatus::UpToDate);
                assert_eq!(state.stored_version, 9);
                assert_eq!(state.stored_digest, digest);
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }
        let current = store.current().unwrap();
        assert_eq!(current.version, 9);
        assert_eq!(current.generated_at, 5000);
        assert_eq!(current.applied_at, 1100);
        assert_eq!(current.digest, digest);

        // Snapshot vide : supprime toutes les zones répliquées.
        let empty = StaticSnapshot::empty();
        let (sync_msg, payload) = sync_state(&empty, 10, 6000);
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 2, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let digest = digest_of_payload(&payload);
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 77,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 10,
                generated_at: 6000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 1024,
                compression: 0,
                reserved: 0,
            });
        let _ =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 3, &begin)));
        let chunk = ReplicationMessage::Chunk(crate::replication::protocol::Chunk {
            transfer_id: 77,
            index: 0,
            offset: 0,
            data: payload.clone(),
        });
        let (chunk_reply, close) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 4, &chunk)));
        assert!(!close);
        let _ = security
            .open_message(Direction::SlaveToMaster, &chunk_reply)
            .unwrap();
        let commit = ReplicationMessage::Commit(crate::replication::protocol::Commit {
            transfer_id: 77,
            digest,
        });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 5, &commit)),
        );
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::CommitOk(ok) => assert_eq!(ok.zone_count, 0),
            other => panic!("unexpected {:?}", other.message_type()),
        }
        assert!(store.static_zones().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replayed_frame_and_unexpected_sequence_are_rejected() {
        let dir = temp_dir("replay");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let initial = sample_snapshot(Ipv4Addr::new(192, 0, 2, 1), false);
        let initial_payload = initial.encode().unwrap();
        store.apply_payload(initial_payload, 1, 1000, 1100).unwrap();
        let service = Arc::new(
            SlaveReplicationService::new(
                key_slave_config(key_settings(true), 1024 * 1024),
                store.clone(),
            )
            .unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let session_id = 0x0102030405060708;
        let changed = sample_snapshot(Ipv4Addr::new(192, 0, 2, 2), false);
        let (sync_msg, _payload) = sync_state(&changed, 2, 2000);
        let frame_bytes = drive_master_frame(&security, session_id, 1, &sync_msg);
        let (reply, close) = parse_reply(session.handle_frame(frame_bytes.clone()));
        assert!(!close);
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();

        // Rejeu de la même trame scellée (seq 1 alors que seq 2 est attendu).
        let (reply, close) = parse_reply(session.handle_frame(frame_bytes));
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::Error(error) => {
                assert_eq!(error.code, ErrorCode::UnexpectedMessage)
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }
        assert_eq!(store.current().unwrap().version, 1);
        assert_eq!(store.static_zones().snapshot().unwrap(), initial);
        assert!(service.failure_stats().protocol_errors >= 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_errors_reject_without_touching_previous_snapshot() {
        let dir = temp_dir("errors");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let initial = sample_snapshot(Ipv4Addr::new(192, 0, 2, 1), false);
        let initial_payload = initial.encode().unwrap();
        store
            .apply_payload(initial_payload.clone(), 1, 1000, 1100)
            .unwrap();
        let service = Arc::new(
            SlaveReplicationService::new(key_slave_config(key_settings(true), 1024), store.clone())
                .unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let session_id = 0x0102030405060708;

        // Begin trop grand (max 1024) : SYNC_STATE et SNAPSHOT_BEGIN sont
        // cohérents entre eux, mais total_len dépasse la limite de l'esclave.
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let sync_msg = ReplicationMessage::SyncState(SyncState {
            snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
            version: 2,
            generated_at: 2000,
            digest: [0xAA; 32],
            payload_len: 2048,
            reserved: 0,
        });
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 1,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 2,
                generated_at: 2000,
                digest: [0xAA; 32],
                total_len: 2048,
                chunk_size: 512,
                compression: 0,
                reserved: 0,
            });
        let (reply, close) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 2, &begin)));
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::Error(error) => assert_eq!(error.code, ErrorCode::SnapshotTooLarge),
            other => panic!("unexpected {:?}", other.message_type()),
        }

        // Begin avec métadonnées différentes de SYNC_STATE.
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let small = sample_snapshot(Ipv4Addr::new(192, 0, 2, 3), false);
        let (sync_msg, payload) = sync_state(&small, 2, 2000);
        let digest = digest_of_payload(&payload);
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let bad_begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 2,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 3, // ne correspond pas à SYNC_STATE (2)
                generated_at: 2000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 512,
                compression: 0,
                reserved: 0,
            });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 2, &bad_begin)),
        );
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::Error(error) => {
                assert_eq!(error.code, ErrorCode::UnexpectedMessage)
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }

        // Chunk hors séquence puis COMMIT avec mauvais digest.
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let (sync_msg, payload) = sync_state(&small, 2, 2000);
        let digest = digest_of_payload(&payload);
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 3,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 2,
                generated_at: 2000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 512,
                compression: 0,
                reserved: 0,
            });
        let (reply, _) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 2, &begin)));
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let bad_chunk = ReplicationMessage::Chunk(crate::replication::protocol::Chunk {
            transfer_id: 3,
            index: 1, // attendu 0
            offset: 0,
            data: vec![1, 2, 3],
        });
        let (reply, close) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 3, &bad_chunk)),
        );
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::Error(error) => {
                assert_eq!(error.code, ErrorCode::ChunkOutOfOrder)
            }
            other => panic!("unexpected {:?}", other.message_type()),
        }

        // Mauvais digest au COMMIT.
        let (mut session, _, security) = open_master_handshake(&service, peer, KEY);
        let (sync_msg, payload) = sync_state(&small, 2, 2000);
        let digest = digest_of_payload(&payload);
        let (reply, _) = parse_reply(
            session.handle_frame(drive_master_frame(&security, session_id, 1, &sync_msg)),
        );
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let begin =
            ReplicationMessage::SnapshotBegin(crate::replication::protocol::SnapshotBegin {
                transfer_id: 4,
                snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
                version: 2,
                generated_at: 2000,
                digest,
                total_len: payload.len() as u64,
                chunk_size: 4096,
                compression: 0,
                reserved: 0,
            });
        let (reply, _) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 2, &begin)));
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let chunk = ReplicationMessage::Chunk(crate::replication::protocol::Chunk {
            transfer_id: 4,
            index: 0,
            offset: 0,
            data: payload,
        });
        let (reply, _) =
            parse_reply(session.handle_frame(drive_master_frame(&security, session_id, 3, &chunk)));
        let _ = security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap();
        let bad_commit = ReplicationMessage::Commit(crate::replication::protocol::Commit {
            transfer_id: 4,
            digest: [0xBB; 32],
        });
        let (reply, close) = parse_reply(session.handle_frame(drive_master_frame(
            &security,
            session_id,
            4,
            &bad_commit,
        )));
        assert!(close);
        match security
            .open_message(Direction::SlaveToMaster, &reply)
            .unwrap()
        {
            ReplicationMessage::Error(error) => assert_eq!(error.code, ErrorCode::DigestMismatch),
            other => panic!("unexpected {:?}", other.message_type()),
        }

        let current = store.current().unwrap();
        assert_eq!(current.version, 1);
        assert_eq!(current.digest, digest_of_payload(&initial_payload));
        assert_eq!(store.static_zones().snapshot().unwrap(), initial);
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn write_tcp_dns(stream: &mut TcpStream, message: &Message) -> std::io::Result<()> {
        let bytes = message.to_vec().unwrap();
        let mut framed = Vec::with_capacity(2 + bytes.len());
        framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await
    }

    async fn read_tcp_dns(stream: &mut TcpStream) -> std::io::Result<Message> {
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
            .await
            .unwrap()?;
        let length = u16::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; length];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
            .await
            .unwrap()?;
        Ok(Message::from_vec(&body).unwrap())
    }

    async fn start_dns_server(
        service: Arc<SlaveReplicationService>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let server = Arc::new(
            DNSBLServer::with_zones_and_access_control(
                HashMap::new(),
                AccessControl::new(0, Vec::new(), Vec::new()),
                QueryLogger::new(None).unwrap(),
                Whitelist::default(),
            )
            .with_replication_endpoint(service),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_clone = server.clone();
        let task = tokio::spawn(async move {
            let _ = run_tcp(server_clone, listener, false).await;
        });
        (address, task)
    }

    #[tokio::test]
    async fn end_to_end_master_client_to_tcp_server_applies_and_checks_up_to_date() {
        let dir = temp_dir("e2e");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let settings = SecuritySettings {
            security: SecurityMode::Both,
            encrypt: true,
        };
        let allowed = vec![parse_allowed_master("127.0.0.1").unwrap()];
        let service = Arc::new(
            SlaveReplicationService::new(
                slave_config(settings, Some(KEY.to_vec()), allowed, 1024 * 1024),
                store.clone(),
            )
            .unwrap(),
        );
        let (address, server_task) = start_dns_server(service.clone()).await;
        let peer = master_peer(address, settings);
        let snapshot = sample_snapshot(Ipv4Addr::new(192, 0, 2, 44), true);
        let payload = snapshot.encode().unwrap();
        let digest = digest_of_payload(&payload);
        let published = crate::replication::publication::PublishedSnapshot::from_payload(
            payload.clone(),
            5,
            1234,
        )
        .unwrap();
        assert_eq!(published.digest, digest);

        let outcome = sync_with_peer(&peer, "master.example", &published)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            MasterSyncOutcome::Updated {
                slave_version: 5,
                zone_count: 2,
            }
        );
        assert_eq!(
            store.static_zones().snapshot().unwrap(),
            snapshot.canonicalized().unwrap()
        );
        assert_eq!(store.current().unwrap().version, 5);

        let up_to_date = sync_with_peer(&peer, "master.example", &published)
            .await
            .unwrap();
        assert_eq!(
            up_to_date,
            MasterSyncOutcome::UpToDate {
                slave_version: 5,
                slave_digest: digest,
            }
        );

        // Un maître relancé avec une configuration plus ancienne (version
        // inférieure) reste autoritaire : l'esclave revient à cet état.
        let older_snapshot = sample_snapshot(Ipv4Addr::new(192, 0, 2, 55), false);
        let older_payload = older_snapshot.encode().unwrap();
        let older_published =
            crate::replication::publication::PublishedSnapshot::from_payload(older_payload, 2, 999)
                .unwrap();
        let outcome = sync_with_peer(&peer, "master.example", &older_published)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            MasterSyncOutcome::Updated {
                slave_version: 2,
                zone_count: 1,
            }
        );
        assert_eq!(store.current().unwrap().version, 2);
        assert_eq!(store.current().unwrap().generated_at, 999);
        assert_eq!(
            store.static_zones().snapshot().unwrap(),
            older_snapshot.canonicalized().unwrap()
        );

        // Le DNS normal (TCP + UDP) continue de fonctionner pendant/après.
        let mut dns_stream = TcpStream::connect(address).await.unwrap();
        let mut query = Message::new();
        query
            .set_id(0x7777)
            .set_message_type(DnsMessageType::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("external.test.").unwrap(),
                RecordType::A,
            ));
        write_tcp_dns(&mut dns_stream, &query).await.unwrap();
        let response = read_tcp_dns(&mut dns_stream).await.unwrap();
        assert_eq!(response.id(), 0x7777);
        assert_eq!(response.response_code(), ResponseCode::Refused);

        // UDP ignore toujours les requêtes de réplication.
        let udp_server = Arc::new(
            DNSBLServer::with_zones_and_access_control(
                HashMap::new(),
                AccessControl::new(0, Vec::new(), Vec::new()),
                QueryLogger::new(None).unwrap(),
                Whitelist::default(),
            )
            .with_replication_endpoint(service),
        );
        let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_socket.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let _ = run_udp(udp_server, udp_socket, false).await;
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let repl = build_replication_query(0x8888, b"frame").unwrap();
        client
            .send_to(&repl.to_vec().unwrap(), udp_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let result =
            tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf)).await;
        assert!(result.is_err());
        udp_task.abort();
        server_task.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tcp_replication_query_end_to_end_returns_frames_and_rejects_normal_mix() {
        let dir = temp_dir("tcp-wire");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let settings = SecuritySettings {
            security: SecurityMode::Both,
            encrypt: true,
        };
        let allowed = vec![parse_allowed_master("127.0.0.1").unwrap()];
        let service = Arc::new(
            SlaveReplicationService::new(
                slave_config(settings, Some(KEY.to_vec()), allowed, 1024 * 1024),
                store,
            )
            .unwrap(),
        );
        let (address, server_task) = start_dns_server(service).await;
        let mut stream = TcpStream::connect(address).await.unwrap();

        // Sans handshake, une trame valide reçoit une ERROR scellée ou ferme ;
        // on teste surtout l'enveloppe DNS de bout en bout avec un vrai HELLO.
        let master = MasterHandshake::with_values(
            settings,
            "master.example",
            KEY_ID.to_string(),
            77,
            [0x22u8; 32],
        )
        .unwrap();
        let hello_body = ReplicationMessage::Hello(master.hello())
            .encode_body()
            .unwrap();
        let hello_frame = Frame::new(
            MessageType::Hello,
            0,
            master.session_id(),
            0,
            hello_body,
            Vec::new(),
        )
        .unwrap();
        let query = build_replication_query(0x9999, &hello_frame.encode().unwrap()).unwrap();
        assert!(is_replication_query(&query));
        write_tcp_dns(&mut stream, &query).await.unwrap();
        let response = read_tcp_dns(&mut stream).await.unwrap();
        assert_eq!(response.id(), 0x9999);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        let frame_bytes = extract_replication_frame(&response).unwrap();
        let challenge_frame = Frame::parse(&frame_bytes).unwrap();
        assert_eq!(challenge_frame.msg_type, MessageType::Challenge.as_u8());
        assert_eq!(challenge_frame.session_id, master.session_id());
        let challenge =
            match ReplicationMessage::decode_raw(challenge_frame.msg_type, &challenge_frame.body)
                .unwrap()
            {
                ReplicationMessage::Challenge(challenge) => challenge,
                other => panic!("unexpected {:?}", other.message_type()),
            };
        let (auth, _security) = master
            .process_challenge(&challenge, Some(KEY), Some("slave-1"))
            .unwrap();
        let auth_frame = Frame::new(
            MessageType::Auth,
            0,
            master.session_id(),
            0,
            ReplicationMessage::Auth(auth).encode_body().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let query = build_replication_query(0xAAAA, &auth_frame.encode().unwrap()).unwrap();
        write_tcp_dns(&mut stream, &query).await.unwrap();
        let response = read_tcp_dns(&mut stream).await.unwrap();
        let reply = Frame::parse(&extract_replication_frame(&response).unwrap()).unwrap();
        assert_eq!(reply.msg_type, MessageType::AuthOk.as_u8());

        // Requête DNS normale sur la même connexion : fermeture propre.
        let mut normal = Message::new();
        normal
            .set_id(0xBBBB)
            .set_message_type(DnsMessageType::Query)
            .add_query(Query::query(
                Name::from_ascii("external.test.").unwrap(),
                RecordType::A,
            ));
        write_tcp_dns(&mut stream, &normal).await.unwrap();
        let mut one = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        server_task.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parse_allowed_master_accepts_ips_and_cidrs() {
        let ip = parse_allowed_master("203.0.113.10").unwrap();
        assert!(ip.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))));
        let net = parse_allowed_master("2001:db8::/32").unwrap();
        assert!(net.contains("2001:db8::1".parse::<IpAddr>().unwrap()));
        assert!(parse_allowed_master("not-an-ip").is_err());
    }
}
