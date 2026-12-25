//! Types de messages, corps binaires et codes d'erreur du protocole de
//! réplication (`SPEC_REPLICATION.md` §4.4).

use std::fmt;

use super::snapshot::{SnapshotDigest, SNAPSHOT_SCHEMA_VERSION};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_STR16_LEN: usize = 255;
pub const MAX_PEER_ID_LEN: usize = 64;
pub const MAX_KEY_ID_LEN: usize = 64;
pub const MAX_CHUNK_SIZE: u32 = 32_768;
pub const ZERO_DIGEST: SnapshotDigest = [0u8; 32];
pub const ZERO_PROOF: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
    Hello = 1,
    Challenge = 2,
    Auth = 3,
    AuthOk = 4,
    SyncState = 5,
    StateReply = 6,
    SnapshotBegin = 7,
    BeginOk = 8,
    Chunk = 9,
    ChunkAck = 10,
    Commit = 11,
    CommitOk = 12,
    Error = 13,
}

impl MessageType {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(MessageType::Hello),
            2 => Some(MessageType::Challenge),
            3 => Some(MessageType::Auth),
            4 => Some(MessageType::AuthOk),
            5 => Some(MessageType::SyncState),
            6 => Some(MessageType::StateReply),
            7 => Some(MessageType::SnapshotBegin),
            8 => Some(MessageType::BeginOk),
            9 => Some(MessageType::Chunk),
            10 => Some(MessageType::ChunkAck),
            11 => Some(MessageType::Commit),
            12 => Some(MessageType::CommitOk),
            13 => Some(MessageType::Error),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn is_handshake(self) -> bool {
        matches!(
            self,
            MessageType::Hello | MessageType::Challenge | MessageType::Auth | MessageType::AuthOk
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecurityMode {
    Ip = 1,
    Key = 2,
    Both = 3,
}

impl SecurityMode {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(SecurityMode::Ip),
            2 => Some(SecurityMode::Key),
            3 => Some(SecurityMode::Both),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn uses_key(self) -> bool {
        matches!(self, SecurityMode::Key | SecurityMode::Both)
    }

    pub fn requires_ip_allowlist(self) -> bool {
        matches!(self, SecurityMode::Ip | SecurityMode::Both)
    }
}

/// Mode d'authentification et politique de chiffrement négociés.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecuritySettings {
    pub security: SecurityMode,
    pub encrypt: bool,
}

impl SecuritySettings {
    pub fn validate(&self) -> Result<(), String> {
        if self.security == SecurityMode::Ip && self.encrypt {
            return Err("encryption is not allowed with security=ip".to_string());
        }
        Ok(())
    }

    pub fn uses_key(&self) -> bool {
        self.security.uses_key()
    }

    pub fn requires_ip_allowlist(&self) -> bool {
        self.security.requires_ip_allowlist()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    InvalidVersion = 0x0001,
    MalformedFrame = 0x0002,
    AuthFailed = 0x0003,
    ForbiddenPeer = 0x0004,
    SecurityMismatch = 0x0005,
    UnexpectedMessage = 0x0006,
    Busy = 0x0007,
    SnapshotTooLarge = 0x0008,
    ChunkOutOfOrder = 0x0009,
    DigestMismatch = 0x000A,
    SnapshotInvalid = 0x000B,
    IoError = 0x000C,
    InternalError = 0x000D,
    Unknown(u16),
}

impl ErrorCode {
    pub fn from_u16(value: u16) -> Self {
        match value {
            0x0001 => ErrorCode::InvalidVersion,
            0x0002 => ErrorCode::MalformedFrame,
            0x0003 => ErrorCode::AuthFailed,
            0x0004 => ErrorCode::ForbiddenPeer,
            0x0005 => ErrorCode::SecurityMismatch,
            0x0006 => ErrorCode::UnexpectedMessage,
            0x0007 => ErrorCode::Busy,
            0x0008 => ErrorCode::SnapshotTooLarge,
            0x0009 => ErrorCode::ChunkOutOfOrder,
            0x000A => ErrorCode::DigestMismatch,
            0x000B => ErrorCode::SnapshotInvalid,
            0x000C => ErrorCode::IoError,
            0x000D => ErrorCode::InternalError,
            other => ErrorCode::Unknown(other),
        }
    }

    pub fn as_u16(self) -> u16 {
        match self {
            ErrorCode::InvalidVersion => 0x0001,
            ErrorCode::MalformedFrame => 0x0002,
            ErrorCode::AuthFailed => 0x0003,
            ErrorCode::ForbiddenPeer => 0x0004,
            ErrorCode::SecurityMismatch => 0x0005,
            ErrorCode::UnexpectedMessage => 0x0006,
            ErrorCode::Busy => 0x0007,
            ErrorCode::SnapshotTooLarge => 0x0008,
            ErrorCode::ChunkOutOfOrder => 0x0009,
            ErrorCode::DigestMismatch => 0x000A,
            ErrorCode::SnapshotInvalid => 0x000B,
            ErrorCode::IoError => 0x000C,
            ErrorCode::InternalError => 0x000D,
            ErrorCode::Unknown(value) => value,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::InvalidVersion => "INVALID_VERSION",
            ErrorCode::MalformedFrame => "MALFORMED_FRAME",
            ErrorCode::AuthFailed => "AUTH_FAILED",
            ErrorCode::ForbiddenPeer => "FORBIDDEN_PEER",
            ErrorCode::SecurityMismatch => "SECURITY_MISMATCH",
            ErrorCode::UnexpectedMessage => "UNEXPECTED_MESSAGE",
            ErrorCode::Busy => "BUSY",
            ErrorCode::SnapshotTooLarge => "SNAPSHOT_TOO_LARGE",
            ErrorCode::ChunkOutOfOrder => "CHUNK_OUT_OF_ORDER",
            ErrorCode::DigestMismatch => "DIGEST_MISMATCH",
            ErrorCode::SnapshotInvalid => "SNAPSHOT_INVALID",
            ErrorCode::IoError => "IO_ERROR",
            ErrorCode::InternalError => "INTERNAL_ERROR",
            ErrorCode::Unknown(_) => "UNKNOWN_ERROR",
        }
    }
}

/// Erreur applicative du protocole, destinée à être envoyée dans `ERROR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}

impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ProtocolError {
            code,
            message: truncate_utf8(&message.into(), MAX_STR16_LEN),
        }
    }

    pub fn as_message(&self) -> Error {
        Error {
            code: self.code,
            message: self.message.clone(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.name(), self.message)
    }
}

impl std::error::Error for ProtocolError {}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn validate_peer_id(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{} must not be empty", field));
    }
    if value.len() > MAX_PEER_ID_LEN {
        return Err(format!("{} exceeds {} bytes", field, MAX_PEER_ID_LEN));
    }
    Ok(())
}

fn validate_key_id(value: &str) -> Result<(), String> {
    if value.len() > MAX_KEY_ID_LEN {
        return Err(format!("key_id exceeds {} bytes", MAX_KEY_ID_LEN));
    }
    Ok(())
}

fn validate_mode_and_key_id(mode: SecurityMode, encrypt: bool, key_id: &str) -> Result<(), String> {
    if mode == SecurityMode::Ip {
        if encrypt {
            return Err("encryption is not allowed with security=ip".to_string());
        }
        if !key_id.is_empty() {
            return Err("key_id must be empty with security=ip".to_string());
        }
    }
    Ok(())
}

fn validate_schema_and_reserved(schema: u16, reserved: u16) -> Result<(), String> {
    if schema != SNAPSHOT_SCHEMA_VERSION {
        return Err(format!("Unsupported snapshot schema version: {}", schema));
    }
    if reserved != 0 {
        return Err(format!("Reserved field must be 0 (got {})", reserved));
    }
    Ok(())
}

fn validate_transfer_id(transfer_id: u64) -> Result<(), String> {
    if transfer_id == 0 {
        return Err("transfer_id must not be zero".to_string());
    }
    Ok(())
}

fn validate_chunk_size(chunk_size: u32) -> Result<(), String> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(format!(
            "chunk_size must be in 1..={} (got {})",
            MAX_CHUNK_SIZE, chunk_size
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub security: SecurityMode,
    pub encrypt: bool,
    pub master_id: String,
    pub nonce_master: [u8; 32],
    pub key_id: String,
}

impl Hello {
    pub fn validate(&self) -> Result<(), String> {
        validate_mode_and_key_id(self.security, self.encrypt, &self.key_id)?;
        validate_peer_id("master_id", &self.master_id)?;
        validate_key_id(&self.key_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub security: SecurityMode,
    pub encrypt: bool,
    pub slave_id: String,
    pub nonce_slave: [u8; 32],
    pub server_proof: [u8; 32],
}

impl Challenge {
    pub fn validate(&self) -> Result<(), String> {
        validate_mode_and_key_id(self.security, self.encrypt, "")?;
        validate_peer_id("slave_id", &self.slave_id)?;
        if self.security == SecurityMode::Ip && self.server_proof != ZERO_PROOF {
            return Err("server_proof must be all zeroes with security=ip".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub client_proof: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    pub snapshot_schema: u16,
    pub version: u64,
    pub generated_at: u64,
    pub digest: SnapshotDigest,
    pub payload_len: u64,
    pub reserved: u16,
}

impl SyncState {
    pub fn validate(&self) -> Result<(), String> {
        validate_schema_and_reserved(self.snapshot_schema, self.reserved)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StateStatus {
    UpToDate = 0,
    NeedSnapshot = 1,
}

impl StateStatus {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(StateStatus::UpToDate),
            1 => Some(StateStatus::NeedSnapshot),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateReply {
    pub status: StateStatus,
    pub stored_version: u64,
    pub stored_digest: SnapshotDigest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBegin {
    pub transfer_id: u64,
    pub snapshot_schema: u16,
    pub version: u64,
    pub generated_at: u64,
    pub digest: SnapshotDigest,
    pub total_len: u64,
    pub chunk_size: u32,
    pub compression: u8,
    pub reserved: u16,
}

impl SnapshotBegin {
    pub fn validate(&self) -> Result<(), String> {
        validate_transfer_id(self.transfer_id)?;
        validate_schema_and_reserved(self.snapshot_schema, self.reserved)?;
        validate_chunk_size(self.chunk_size)?;
        if self.compression != 0 {
            return Err(format!(
                "Unsupported snapshot compression: {}",
                self.compression
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginOk {
    pub transfer_id: u64,
    pub chunk_size: u32,
}

impl BeginOk {
    pub fn validate(&self) -> Result<(), String> {
        validate_transfer_id(self.transfer_id)?;
        validate_chunk_size(self.chunk_size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub transfer_id: u64,
    pub index: u32,
    pub offset: u64,
    pub data: Vec<u8>,
}

impl Chunk {
    pub fn validate(&self) -> Result<(), String> {
        if self.data.len() > MAX_CHUNK_SIZE as usize {
            return Err(format!("Chunk data exceeds {} bytes", MAX_CHUNK_SIZE));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkAck {
    pub transfer_id: u64,
    pub index: u32,
    pub next_index: u32,
    pub received_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub transfer_id: u64,
    pub digest: SnapshotDigest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOk {
    pub transfer_id: u64,
    pub version: u64,
    pub digest: SnapshotDigest,
    pub applied_at: u64,
    pub zone_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Error {
            code,
            message: truncate_utf8(&message.into(), MAX_STR16_LEN),
        }
    }

    pub fn from_protocol_error(error: &ProtocolError) -> Self {
        Self::new(error.code, error.message.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicationMessage {
    Hello(Hello),
    Challenge(Challenge),
    Auth(Auth),
    AuthOk,
    SyncState(SyncState),
    StateReply(StateReply),
    SnapshotBegin(SnapshotBegin),
    BeginOk(BeginOk),
    Chunk(Chunk),
    ChunkAck(ChunkAck),
    Commit(Commit),
    CommitOk(CommitOk),
    Error(Error),
}

impl ReplicationMessage {
    pub fn message_type(&self) -> MessageType {
        match self {
            ReplicationMessage::Hello(_) => MessageType::Hello,
            ReplicationMessage::Challenge(_) => MessageType::Challenge,
            ReplicationMessage::Auth(_) => MessageType::Auth,
            ReplicationMessage::AuthOk => MessageType::AuthOk,
            ReplicationMessage::SyncState(_) => MessageType::SyncState,
            ReplicationMessage::StateReply(_) => MessageType::StateReply,
            ReplicationMessage::SnapshotBegin(_) => MessageType::SnapshotBegin,
            ReplicationMessage::BeginOk(_) => MessageType::BeginOk,
            ReplicationMessage::Chunk(_) => MessageType::Chunk,
            ReplicationMessage::ChunkAck(_) => MessageType::ChunkAck,
            ReplicationMessage::Commit(_) => MessageType::Commit,
            ReplicationMessage::CommitOk(_) => MessageType::CommitOk,
            ReplicationMessage::Error(_) => MessageType::Error,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            ReplicationMessage::Hello(message) => message.validate(),
            ReplicationMessage::Challenge(message) => message.validate(),
            ReplicationMessage::Auth(_) => Ok(()),
            ReplicationMessage::AuthOk => Ok(()),
            ReplicationMessage::SyncState(message) => message.validate(),
            ReplicationMessage::StateReply(_) => Ok(()),
            ReplicationMessage::SnapshotBegin(message) => message.validate(),
            ReplicationMessage::BeginOk(message) => message.validate(),
            ReplicationMessage::Chunk(message) => message.validate(),
            ReplicationMessage::ChunkAck(_) => Ok(()),
            ReplicationMessage::Commit(_) => Ok(()),
            ReplicationMessage::CommitOk(_) => Ok(()),
            ReplicationMessage::Error(message) => {
                if message.message.len() > MAX_STR16_LEN {
                    Err(format!("Error message exceeds {} bytes", MAX_STR16_LEN))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub fn encode_body(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut buffer = Vec::new();
        match self {
            ReplicationMessage::Hello(message) => {
                buffer.push(message.security.as_u8());
                buffer.push(u8::from(message.encrypt));
                write_str16(&mut buffer, &message.master_id)?;
                buffer.extend_from_slice(&message.nonce_master);
                write_str16(&mut buffer, &message.key_id)?;
            }
            ReplicationMessage::Challenge(message) => {
                buffer.push(message.security.as_u8());
                buffer.push(u8::from(message.encrypt));
                write_str16(&mut buffer, &message.slave_id)?;
                buffer.extend_from_slice(&message.nonce_slave);
                buffer.extend_from_slice(&message.server_proof);
            }
            ReplicationMessage::Auth(message) => {
                buffer.extend_from_slice(&message.client_proof);
            }
            ReplicationMessage::AuthOk => {}
            ReplicationMessage::SyncState(message) => {
                write_u16(&mut buffer, message.snapshot_schema);
                write_u64(&mut buffer, message.version);
                write_u64(&mut buffer, message.generated_at);
                buffer.extend_from_slice(&message.digest);
                write_u64(&mut buffer, message.payload_len);
                write_u16(&mut buffer, message.reserved);
            }
            ReplicationMessage::StateReply(message) => {
                buffer.push(message.status.as_u8());
                write_u64(&mut buffer, message.stored_version);
                buffer.extend_from_slice(&message.stored_digest);
            }
            ReplicationMessage::SnapshotBegin(message) => {
                write_u64(&mut buffer, message.transfer_id);
                write_u16(&mut buffer, message.snapshot_schema);
                write_u64(&mut buffer, message.version);
                write_u64(&mut buffer, message.generated_at);
                buffer.extend_from_slice(&message.digest);
                write_u64(&mut buffer, message.total_len);
                write_u32(&mut buffer, message.chunk_size);
                buffer.push(message.compression);
                write_u16(&mut buffer, message.reserved);
            }
            ReplicationMessage::BeginOk(message) => {
                write_u64(&mut buffer, message.transfer_id);
                write_u32(&mut buffer, message.chunk_size);
            }
            ReplicationMessage::Chunk(message) => {
                write_u64(&mut buffer, message.transfer_id);
                write_u32(&mut buffer, message.index);
                write_u64(&mut buffer, message.offset);
                write_u32(&mut buffer, message.data.len() as u32);
                buffer.extend_from_slice(&message.data);
            }
            ReplicationMessage::ChunkAck(message) => {
                write_u64(&mut buffer, message.transfer_id);
                write_u32(&mut buffer, message.index);
                write_u32(&mut buffer, message.next_index);
                write_u64(&mut buffer, message.received_len);
            }
            ReplicationMessage::Commit(message) => {
                write_u64(&mut buffer, message.transfer_id);
                buffer.extend_from_slice(&message.digest);
            }
            ReplicationMessage::CommitOk(message) => {
                write_u64(&mut buffer, message.transfer_id);
                write_u64(&mut buffer, message.version);
                buffer.extend_from_slice(&message.digest);
                write_u64(&mut buffer, message.applied_at);
                write_u32(&mut buffer, message.zone_count);
            }
            ReplicationMessage::Error(message) => {
                write_u16(&mut buffer, message.code.as_u16());
                write_str16(&mut buffer, &message.message)?;
            }
        }
        Ok(buffer)
    }

    pub fn decode_body(message_type: MessageType, body: &[u8]) -> Result<Self, String> {
        let mut reader = BodyReader::new(body);
        let message = match message_type {
            MessageType::Hello => {
                let security = SecurityMode::from_u8(reader.read_u8()?)
                    .ok_or_else(|| "Invalid security mode in HELLO".to_string())?;
                let encrypt = reader.read_bool("encrypt")?;
                let master_id = reader.read_str16()?;
                let nonce_master = reader.read_bytes32()?;
                let key_id = reader.read_str16()?;
                ReplicationMessage::Hello(Hello {
                    security,
                    encrypt,
                    master_id,
                    nonce_master,
                    key_id,
                })
            }
            MessageType::Challenge => {
                let security = SecurityMode::from_u8(reader.read_u8()?)
                    .ok_or_else(|| "Invalid security mode in CHALLENGE".to_string())?;
                let encrypt = reader.read_bool("encrypt")?;
                let slave_id = reader.read_str16()?;
                let nonce_slave = reader.read_bytes32()?;
                let server_proof = reader.read_bytes32()?;
                ReplicationMessage::Challenge(Challenge {
                    security,
                    encrypt,
                    slave_id,
                    nonce_slave,
                    server_proof,
                })
            }
            MessageType::Auth => {
                let client_proof = reader.read_bytes32()?;
                ReplicationMessage::Auth(Auth { client_proof })
            }
            MessageType::AuthOk => ReplicationMessage::AuthOk,
            MessageType::SyncState => {
                let snapshot_schema = reader.read_u16()?;
                let version = reader.read_u64()?;
                let generated_at = reader.read_u64()?;
                let digest = reader.read_bytes32()?;
                let payload_len = reader.read_u64()?;
                let reserved = reader.read_u16()?;
                ReplicationMessage::SyncState(SyncState {
                    snapshot_schema,
                    version,
                    generated_at,
                    digest,
                    payload_len,
                    reserved,
                })
            }
            MessageType::StateReply => {
                let status = StateStatus::from_u8(reader.read_u8()?)
                    .ok_or_else(|| "Invalid status in STATE_REPLY".to_string())?;
                let stored_version = reader.read_u64()?;
                let stored_digest = reader.read_bytes32()?;
                ReplicationMessage::StateReply(StateReply {
                    status,
                    stored_version,
                    stored_digest,
                })
            }
            MessageType::SnapshotBegin => {
                let transfer_id = reader.read_u64()?;
                let snapshot_schema = reader.read_u16()?;
                let version = reader.read_u64()?;
                let generated_at = reader.read_u64()?;
                let digest = reader.read_bytes32()?;
                let total_len = reader.read_u64()?;
                let chunk_size = reader.read_u32()?;
                let compression = reader.read_u8()?;
                let reserved = reader.read_u16()?;
                ReplicationMessage::SnapshotBegin(SnapshotBegin {
                    transfer_id,
                    snapshot_schema,
                    version,
                    generated_at,
                    digest,
                    total_len,
                    chunk_size,
                    compression,
                    reserved,
                })
            }
            MessageType::BeginOk => {
                let transfer_id = reader.read_u64()?;
                let chunk_size = reader.read_u32()?;
                ReplicationMessage::BeginOk(BeginOk {
                    transfer_id,
                    chunk_size,
                })
            }
            MessageType::Chunk => {
                let transfer_id = reader.read_u64()?;
                let index = reader.read_u32()?;
                let offset = reader.read_u64()?;
                let data_len = reader.read_u32()? as usize;
                let data = reader.read_exact(data_len)?.to_vec();
                ReplicationMessage::Chunk(Chunk {
                    transfer_id,
                    index,
                    offset,
                    data,
                })
            }
            MessageType::ChunkAck => {
                let transfer_id = reader.read_u64()?;
                let index = reader.read_u32()?;
                let next_index = reader.read_u32()?;
                let received_len = reader.read_u64()?;
                ReplicationMessage::ChunkAck(ChunkAck {
                    transfer_id,
                    index,
                    next_index,
                    received_len,
                })
            }
            MessageType::Commit => {
                let transfer_id = reader.read_u64()?;
                let digest = reader.read_bytes32()?;
                ReplicationMessage::Commit(Commit {
                    transfer_id,
                    digest,
                })
            }
            MessageType::CommitOk => {
                let transfer_id = reader.read_u64()?;
                let version = reader.read_u64()?;
                let digest = reader.read_bytes32()?;
                let applied_at = reader.read_u64()?;
                let zone_count = reader.read_u32()?;
                ReplicationMessage::CommitOk(CommitOk {
                    transfer_id,
                    version,
                    digest,
                    applied_at,
                    zone_count,
                })
            }
            MessageType::Error => {
                let code = ErrorCode::from_u16(reader.read_u16()?);
                let message = reader.read_str16()?;
                ReplicationMessage::Error(Error { code, message })
            }
        };
        if reader.remaining() != 0 {
            return Err(format!(
                "Trailing bytes in {} body: {}",
                message_type_name(message_type),
                reader.remaining()
            ));
        }
        message.validate()?;
        Ok(message)
    }

    pub fn decode_raw(message_type: u8, body: &[u8]) -> Result<Self, ProtocolError> {
        let message_type = MessageType::from_u8(message_type).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::MalformedFrame,
                format!("Unknown message type: {}", message_type),
            )
        })?;
        Self::decode_body(message_type, body)
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))
    }

    pub fn encode_raw(&self) -> Result<(u8, Vec<u8>), ProtocolError> {
        let body = self
            .encode_body()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;
        Ok((self.message_type().as_u8(), body))
    }
}

fn message_type_name(message_type: MessageType) -> &'static str {
    match message_type {
        MessageType::Hello => "HELLO",
        MessageType::Challenge => "CHALLENGE",
        MessageType::Auth => "AUTH",
        MessageType::AuthOk => "AUTH_OK",
        MessageType::SyncState => "SYNC_STATE",
        MessageType::StateReply => "STATE_REPLY",
        MessageType::SnapshotBegin => "SNAPSHOT_BEGIN",
        MessageType::BeginOk => "BEGIN_OK",
        MessageType::Chunk => "CHUNK",
        MessageType::ChunkAck => "CHUNK_ACK",
        MessageType::Commit => "COMMIT",
        MessageType::CommitOk => "COMMIT_OK",
        MessageType::Error => "ERROR",
    }
}

fn write_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_str16(buffer: &mut Vec<u8>, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() > MAX_STR16_LEN {
        return Err(format!("STR16 value exceeds {} bytes", MAX_STR16_LEN));
    }
    write_u16(buffer, bytes.len() as u16);
    buffer.extend_from_slice(bytes);
    Ok(())
}

struct BodyReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> BodyReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BodyReader { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], String> {
        if length > self.remaining() {
            return Err(format!(
                "Unexpected end of message body (need {} bytes, have {})",
                length,
                self.remaining()
            ));
        }
        let start = self.position;
        self.position += length;
        Ok(&self.data[start..self.position])
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_bool(&mut self, field: &str) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("Invalid boolean value for {}: {}", field, other)),
        }
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let bytes = self.read_exact(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn read_bytes32(&mut self) -> Result<[u8; 32], String> {
        let bytes = self.read_exact(32)?;
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    fn read_str16(&mut self) -> Result<String, String> {
        let length = self.read_u16()? as usize;
        if length > MAX_STR16_LEN {
            return Err(format!("STR16 length exceeds {} bytes", MAX_STR16_LEN));
        }
        let bytes = self.read_exact(length)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| "Invalid UTF-8 in STR16 field".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_messages() -> Vec<ReplicationMessage> {
        vec![
            ReplicationMessage::Hello(Hello {
                security: SecurityMode::Key,
                encrypt: true,
                master_id: "master.example".to_string(),
                nonce_master: [1u8; 32],
                key_id: "key-2026".to_string(),
            }),
            ReplicationMessage::Challenge(Challenge {
                security: SecurityMode::Both,
                encrypt: false,
                slave_id: "slave-1".to_string(),
                nonce_slave: [2u8; 32],
                server_proof: [3u8; 32],
            }),
            ReplicationMessage::Auth(Auth {
                client_proof: [4u8; 32],
            }),
            ReplicationMessage::AuthOk,
            ReplicationMessage::SyncState(SyncState {
                snapshot_schema: 1,
                version: 12,
                generated_at: 1_700_000_000,
                digest: [5u8; 32],
                payload_len: 4096,
                reserved: 0,
            }),
            ReplicationMessage::StateReply(StateReply {
                status: StateStatus::NeedSnapshot,
                stored_version: 11,
                stored_digest: [6u8; 32],
            }),
            ReplicationMessage::SnapshotBegin(SnapshotBegin {
                transfer_id: 99,
                snapshot_schema: 1,
                version: 12,
                generated_at: 1_700_000_000,
                digest: [7u8; 32],
                total_len: 4096,
                chunk_size: 32768,
                compression: 0,
                reserved: 0,
            }),
            ReplicationMessage::BeginOk(BeginOk {
                transfer_id: 99,
                chunk_size: 16384,
            }),
            ReplicationMessage::Chunk(Chunk {
                transfer_id: 99,
                index: 0,
                offset: 0,
                data: b"hello".to_vec(),
            }),
            ReplicationMessage::ChunkAck(ChunkAck {
                transfer_id: 99,
                index: 0,
                next_index: 1,
                received_len: 5,
            }),
            ReplicationMessage::Commit(Commit {
                transfer_id: 99,
                digest: [8u8; 32],
            }),
            ReplicationMessage::CommitOk(CommitOk {
                transfer_id: 99,
                version: 12,
                digest: [8u8; 32],
                applied_at: 1_700_000_100,
                zone_count: 3,
            }),
            ReplicationMessage::Error(Error::new(ErrorCode::AuthFailed, "bad proof")),
            ReplicationMessage::Error(Error::new(ErrorCode::Unknown(0x1234), "future")),
        ]
    }

    #[test]
    fn all_messages_roundtrip_through_body_codec() {
        for message in valid_messages() {
            let (raw_type, body) = message.encode_raw().unwrap();
            let decoded = ReplicationMessage::decode_raw(raw_type, &body).unwrap();
            assert_eq!(decoded, message);
            assert_eq!(decoded.message_type().as_u8(), raw_type);
        }
    }

    #[test]
    fn message_type_and_error_code_values_match_spec() {
        assert_eq!(MessageType::Hello.as_u8(), 1);
        assert_eq!(MessageType::Error.as_u8(), 13);
        assert_eq!(MessageType::from_u8(0), None);
        assert_eq!(MessageType::from_u8(14), None);
        assert_eq!(MessageType::from_u8(13), Some(MessageType::Error));
        assert!(MessageType::Hello.is_handshake());
        assert!(!MessageType::SyncState.is_handshake());

        assert_eq!(ErrorCode::InvalidVersion.as_u16(), 0x0001);
        assert_eq!(ErrorCode::MalformedFrame.as_u16(), 0x0002);
        assert_eq!(ErrorCode::AuthFailed.as_u16(), 0x0003);
        assert_eq!(ErrorCode::ForbiddenPeer.as_u16(), 0x0004);
        assert_eq!(ErrorCode::SecurityMismatch.as_u16(), 0x0005);
        assert_eq!(ErrorCode::UnexpectedMessage.as_u16(), 0x0006);
        assert_eq!(ErrorCode::Busy.as_u16(), 0x0007);
        assert_eq!(ErrorCode::SnapshotTooLarge.as_u16(), 0x0008);
        assert_eq!(ErrorCode::ChunkOutOfOrder.as_u16(), 0x0009);
        assert_eq!(ErrorCode::DigestMismatch.as_u16(), 0x000A);
        assert_eq!(ErrorCode::SnapshotInvalid.as_u16(), 0x000B);
        assert_eq!(ErrorCode::IoError.as_u16(), 0x000C);
        assert_eq!(ErrorCode::InternalError.as_u16(), 0x000D);
        assert_eq!(ErrorCode::from_u16(0x000B), ErrorCode::SnapshotInvalid);
        assert_eq!(ErrorCode::from_u16(0x9999), ErrorCode::Unknown(0x9999));
        assert_eq!(SecurityMode::Ip.as_u8(), 1);
        assert_eq!(SecurityMode::Key.uses_key(), true);
        assert_eq!(SecurityMode::Both.requires_ip_allowlist(), true);
    }

    #[test]
    fn handshake_validation_rejects_inconsistent_modes_and_ids() {
        assert!(SecuritySettings {
            security: SecurityMode::Ip,
            encrypt: true
        }
        .validate()
        .is_err());
        assert!(SecuritySettings {
            security: SecurityMode::Key,
            encrypt: true
        }
        .validate()
        .is_ok());

        let mut hello = Hello {
            security: SecurityMode::Ip,
            encrypt: false,
            master_id: "master".to_string(),
            nonce_master: [0u8; 32],
            key_id: String::new(),
        };
        assert!(hello.validate().is_ok());
        hello.key_id = "not-allowed".to_string();
        assert!(hello.validate().is_err());
        hello.key_id.clear();
        hello.master_id.clear();
        assert!(hello.validate().is_err());
        hello.master_id = "x".repeat(65);
        assert!(hello.validate().is_err());

        let mut challenge = Challenge {
            security: SecurityMode::Ip,
            encrypt: false,
            slave_id: "slave".to_string(),
            nonce_slave: [0u8; 32],
            server_proof: ZERO_PROOF,
        };
        assert!(challenge.validate().is_ok());
        challenge.server_proof = [1u8; 32];
        assert!(challenge.validate().is_err());

        assert!(Hello {
            security: SecurityMode::Key,
            encrypt: false,
            master_id: "m".to_string(),
            nonce_master: [0u8; 32],
            key_id: "k".repeat(65),
        }
        .validate()
        .is_err());
    }

    #[test]
    fn snapshot_messages_validate_schema_compression_and_chunk_size() {
        let sync = SyncState {
            snapshot_schema: 2,
            version: 1,
            generated_at: 1,
            digest: [0u8; 32],
            payload_len: 0,
            reserved: 0,
        };
        assert!(sync.validate().is_err());

        let mut begin = SnapshotBegin {
            transfer_id: 1,
            snapshot_schema: 1,
            version: 1,
            generated_at: 1,
            digest: [0u8; 32],
            total_len: 100,
            chunk_size: 32768,
            compression: 0,
            reserved: 0,
        };
        assert!(begin.validate().is_ok());
        begin.compression = 1;
        assert!(begin.validate().is_err());
        begin.compression = 0;
        begin.chunk_size = 0;
        assert!(begin.validate().is_err());
        begin.chunk_size = 32769;
        assert!(begin.validate().is_err());
        begin.chunk_size = 100;
        begin.transfer_id = 0;
        assert!(begin.validate().is_err());

        let mut chunk = Chunk {
            transfer_id: 1,
            index: 0,
            offset: 0,
            data: vec![0u8; MAX_CHUNK_SIZE as usize],
        };
        assert!(chunk.validate().is_ok());
        chunk.data.push(1);
        assert!(chunk.validate().is_err());
    }

    #[test]
    fn decode_rejects_truncated_trailing_invalid_utf8_and_unknown_type() {
        let hello = ReplicationMessage::Hello(Hello {
            security: SecurityMode::Key,
            encrypt: true,
            master_id: "master".to_string(),
            nonce_master: [1u8; 32],
            key_id: "key".to_string(),
        });
        let body = hello.encode_body().unwrap();
        for length in [0usize, 1, 2, 5, body.len() - 1] {
            assert!(ReplicationMessage::decode_body(MessageType::Hello, &body[..length]).is_err());
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(ReplicationMessage::decode_body(MessageType::Hello, &trailing).is_err());

        let mut bad_utf8 = body;
        // security (1 octet) + encrypt (1) + longueur STR16 (2) : master_id
        // commence à l'octet 4. On remplace son premier octet par 0xFF.
        bad_utf8[4] = 0xff;
        assert!(ReplicationMessage::decode_body(MessageType::Hello, &bad_utf8).is_err());

        assert!(ReplicationMessage::decode_body(MessageType::AuthOk, &[0]).is_err());
        assert_eq!(
            ReplicationMessage::decode_raw(0, &[]).unwrap_err().code,
            ErrorCode::MalformedFrame
        );
        assert_eq!(
            ReplicationMessage::decode_raw(99, &[]).unwrap_err().code,
            ErrorCode::MalformedFrame
        );
    }

    #[test]
    fn decode_rejects_invalid_bools_enums_and_overlong_strings() {
        let body = vec![1u8, 2u8]; // encrypt = 2 (invalide)
        let mut hello = Vec::new();
        hello.push(SecurityMode::Key.as_u8());
        hello.extend_from_slice(&body);
        assert!(ReplicationMessage::decode_body(MessageType::Hello, &hello).is_err());

        let mut unknown_mode = vec![9u8, 0];
        assert!(ReplicationMessage::decode_body(MessageType::Hello, &unknown_mode).is_err());
        unknown_mode.clear();

        // STR16 de 256 octets : refusé.
        let mut long_str = Vec::new();
        long_str.push(SecurityMode::Key.as_u8());
        long_str.push(0);
        write_u16(&mut long_str, 256);
        long_str.extend(std::iter::repeat(b'a').take(256));
        assert!(ReplicationMessage::decode_body(MessageType::Hello, &long_str).is_err());

        // StateReply avec status invalide.
        let mut reply = vec![2u8];
        reply.extend_from_slice(&[0u8; 40]);
        assert!(ReplicationMessage::decode_body(MessageType::StateReply, &reply).is_err());
    }

    #[test]
    fn error_message_is_truncated_to_255_bytes_on_char_boundary() {
        let long = "é".repeat(200);
        let error = Error::new(ErrorCode::InternalError, long);
        assert!(error.message.len() <= MAX_STR16_LEN);
        assert!(std::str::from_utf8(error.message.as_bytes()).is_ok());
        let message = ReplicationMessage::Error(error.clone());
        let body = message.encode_body().unwrap();
        let decoded = ReplicationMessage::decode_body(MessageType::Error, &body).unwrap();
        assert_eq!(decoded, message);

        let too_long = ReplicationMessage::Error(Error {
            code: ErrorCode::Busy,
            message: "x".repeat(256),
        });
        assert!(too_long.encode_body().is_err());
    }

    #[test]
    fn protocol_error_conversion_preserves_code_and_truncates() {
        let error = ProtocolError::new(ErrorCode::AuthFailed, "é".repeat(200));
        assert!(error.message.len() <= MAX_STR16_LEN);
        let message = error.as_message();
        assert_eq!(message.code, ErrorCode::AuthFailed);
        let roundtrip = ReplicationMessage::Error(Error::from_protocol_error(&error));
        assert_eq!(roundtrip.message_type(), MessageType::Error);
    }
}
