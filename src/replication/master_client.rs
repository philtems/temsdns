//! Client TCP de synchronisation côté maître : handshake, comparaison de
//! digest et transfert du snapshot complet vers un esclave.

use std::time::Duration;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::auth::{random_transfer_id, Direction, MasterHandshake, SessionSecurity};
use super::frame::Frame;
use super::master::MasterPeer;
use super::protocol::{
    BeginOk, Chunk, ChunkAck, Commit, CommitOk, Error as ProtocolErrorMessage,
    MessageType as ReplMessageType, ReplicationMessage, SnapshotBegin, StateStatus, SyncState,
    MAX_CHUNK_SIZE, PROTOCOL_VERSION,
};
use super::publication::PublishedSnapshot;
use super::snapshot::{SnapshotDigest, SNAPSHOT_SCHEMA_VERSION};
use super::wire::{build_replication_query, extract_replication_frame_from_wire};

const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_SESSION_TIMEOUT: Duration = Duration::from_secs(300);

/// Taille de chunk demandée par le maître. Laisse la place à l'en-tête de
/// trame et au tag AEAD/HMAC sous la limite de 32 768 octets.
pub const MASTER_CHUNK_SIZE: u32 = 30_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasterSyncOutcome {
    UpToDate {
        slave_version: u64,
        slave_digest: SnapshotDigest,
    },
    Updated {
        slave_version: u64,
        zone_count: u32,
    },
}

/// Effectue une session complète de vérification/synchronisation vers un
/// esclave. Ne modifie jamais l'état local du maître.
pub async fn sync_with_peer(
    peer: &MasterPeer,
    master_id: &str,
    snapshot: &PublishedSnapshot,
) -> Result<MasterSyncOutcome, String> {
    tokio::time::timeout(
        PEER_SESSION_TIMEOUT,
        sync_with_peer_inner(peer, master_id, snapshot),
    )
    .await
    .map_err(|_| format!("Replication session with {} timed out", peer.name))?
}

async fn sync_with_peer_inner(
    peer: &MasterPeer,
    master_id: &str,
    snapshot: &PublishedSnapshot,
) -> Result<MasterSyncOutcome, String> {
    peer.validate()?;

    let mut stream =
        match tokio::time::timeout(PEER_CONNECT_TIMEOUT, TcpStream::connect(peer.address)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                return Err(format!(
                    "TCP connect to {} ({}) failed: {}",
                    peer.name, peer.address, error
                ));
            }
            Err(_) => {
                return Err(format!(
                    "TCP connect to {} ({}) timed out",
                    peer.name, peer.address
                ));
            }
        };
    let _ = stream.set_nodelay(true);

    let handshake = MasterHandshake::new(peer.security, master_id, peer.key_id.clone())
        .map_err(|error| format!("Handshake initialization failed: {}", error))?;
    let session_id = handshake.session_id();

    // HELLO -> CHALLENGE.
    let hello_body = ReplicationMessage::Hello(handshake.hello())
        .encode_body()
        .map_err(|error| format!("HELLO encoding failed: {}", error))?;
    let hello_frame = Frame::new(
        ReplMessageType::Hello,
        0,
        session_id,
        0,
        hello_body,
        Vec::new(),
    )
    .map_err(|error| format!("HELLO frame error: {}", error))?;
    let reply_frame = exchange_frame(&mut stream, &hello_frame).await?;
    check_handshake_reply_header(&reply_frame, session_id)?;
    let reply_message = decode_plain_frame(&reply_frame)?;
    let challenge = match reply_message {
        ReplicationMessage::Challenge(challenge) => challenge,
        ReplicationMessage::Error(error) => return Err(format_peer_error(&error, "HELLO")),
        other => {
            return Err(format!(
                "Unexpected {:?} message during HELLO",
                other.message_type()
            ));
        }
    };

    let (auth, session) = handshake
        .process_challenge(
            &challenge,
            peer.key.as_deref(),
            peer.expected_slave_id.as_deref(),
        )
        .map_err(|error| error.to_string())?;

    // AUTH -> AUTH_OK.
    let auth_body = ReplicationMessage::Auth(auth)
        .encode_body()
        .map_err(|error| format!("AUTH encoding failed: {}", error))?;
    let auth_frame = Frame::new(
        ReplMessageType::Auth,
        0,
        session_id,
        0,
        auth_body,
        Vec::new(),
    )
    .map_err(|error| format!("AUTH frame error: {}", error))?;
    let reply_frame = exchange_frame(&mut stream, &auth_frame).await?;
    check_handshake_reply_header(&reply_frame, session_id)?;
    match decode_plain_frame(&reply_frame)? {
        ReplicationMessage::AuthOk => {}
        ReplicationMessage::Error(error) => return Err(format_peer_error(&error, "AUTH")),
        other => {
            return Err(format!(
                "Unexpected {:?} message during AUTH",
                other.message_type()
            ));
        }
    }

    let mut client = SessionClient {
        stream,
        security: session,
        session_id,
        next_seq: 1,
    };

    // SYNC_STATE -> STATE_REPLY.
    let sync_state = ReplicationMessage::SyncState(SyncState {
        snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
        version: snapshot.version,
        generated_at: snapshot.generated_at,
        digest: snapshot.digest,
        payload_len: snapshot.payload.len() as u64,
        reserved: 0,
    });
    let reply = expect_peer_message(client.exchange(&sync_state).await?, "SYNC_STATE")?;
    let state_reply = match reply {
        ReplicationMessage::StateReply(reply) => reply,
        other => {
            return Err(format!(
                "Unexpected {:?} message after SYNC_STATE (expected STATE_REPLY)",
                other.message_type()
            ));
        }
    };

    match state_reply.status {
        StateStatus::UpToDate => {
            if state_reply.stored_digest != snapshot.digest {
                return Err(format!(
                    "Slave {} reported UP_TO_DATE with mismatched digest",
                    peer.name
                ));
            }
            return Ok(MasterSyncOutcome::UpToDate {
                slave_version: state_reply.stored_version,
                slave_digest: state_reply.stored_digest,
            });
        }
        StateStatus::NeedSnapshot => {}
    }

    // Transfert complet.
    let transfer_id = random_transfer_id()
        .map_err(|error| format!("Failed to generate transfer_id: {}", error))?;
    let requested_chunk_size = MASTER_CHUNK_SIZE.min(MAX_CHUNK_SIZE);
    let begin = ReplicationMessage::SnapshotBegin(SnapshotBegin {
        transfer_id,
        snapshot_schema: SNAPSHOT_SCHEMA_VERSION,
        version: snapshot.version,
        generated_at: snapshot.generated_at,
        digest: snapshot.digest,
        total_len: snapshot.payload.len() as u64,
        chunk_size: requested_chunk_size,
        compression: 0,
        reserved: 0,
    });
    let reply = expect_peer_message(client.exchange(&begin).await?, "SNAPSHOT_BEGIN")?;
    let begin_ok: BeginOk = match reply {
        ReplicationMessage::BeginOk(begin_ok) => begin_ok,
        other => {
            return Err(format!(
                "Unexpected {:?} message after SNAPSHOT_BEGIN (expected BEGIN_OK)",
                other.message_type()
            ));
        }
    };
    if begin_ok.transfer_id != transfer_id {
        return Err("BEGIN_OK transfer_id mismatch".to_string());
    }
    if begin_ok.chunk_size == 0
        || begin_ok.chunk_size > requested_chunk_size
        || begin_ok.chunk_size > MAX_CHUNK_SIZE
    {
        return Err(format!(
            "Invalid negotiated chunk_size {} (requested {})",
            begin_ok.chunk_size, requested_chunk_size
        ));
    }
    let chunk_size = begin_ok.chunk_size as usize;

    let mut index = 0u32;
    let mut offset = 0u64;
    for data in snapshot.payload.chunks(chunk_size) {
        let chunk_len = data.len() as u64;
        let chunk = ReplicationMessage::Chunk(Chunk {
            transfer_id,
            index,
            offset,
            data: data.to_vec(),
        });
        let reply = expect_peer_message(client.exchange(&chunk).await?, "CHUNK")?;
        let ack: ChunkAck = match reply {
            ReplicationMessage::ChunkAck(ack) => ack,
            other => {
                return Err(format!(
                    "Unexpected {:?} message after CHUNK (expected CHUNK_ACK)",
                    other.message_type()
                ));
            }
        };
        let next_index = index
            .checked_add(1)
            .ok_or_else(|| "Chunk index overflow".to_string())?;
        let expected_received = offset
            .checked_add(chunk_len)
            .ok_or_else(|| "Chunk offset overflow".to_string())?;
        if ack.transfer_id != transfer_id
            || ack.index != index
            || ack.next_index != next_index
            || ack.received_len != expected_received
        {
            return Err(format!(
                "Invalid CHUNK_ACK for index {} (transfer {}, index {}, next {}, received {})",
                index, ack.transfer_id, ack.index, ack.next_index, ack.received_len
            ));
        }
        offset = expected_received;
        index = next_index;
    }
    if offset != snapshot.payload.len() as u64 {
        return Err("Transferred payload length mismatch".to_string());
    }

    let commit = ReplicationMessage::Commit(Commit {
        transfer_id,
        digest: snapshot.digest,
    });
    let reply = expect_peer_message(client.exchange(&commit).await?, "COMMIT")?;
    let commit_ok: CommitOk = match reply {
        ReplicationMessage::CommitOk(commit_ok) => commit_ok,
        other => {
            return Err(format!(
                "Unexpected {:?} message after COMMIT (expected COMMIT_OK)",
                other.message_type()
            ));
        }
    };
    if commit_ok.transfer_id != transfer_id {
        return Err("COMMIT_OK transfer_id mismatch".to_string());
    }
    if commit_ok.version != snapshot.version {
        return Err(format!(
            "COMMIT_OK version mismatch: sent {}, received {}",
            snapshot.version, commit_ok.version
        ));
    }
    if commit_ok.digest != snapshot.digest {
        return Err("COMMIT_OK digest mismatch".to_string());
    }

    Ok(MasterSyncOutcome::Updated {
        slave_version: commit_ok.version,
        zone_count: commit_ok.zone_count,
    })
}

struct SessionClient {
    stream: TcpStream,
    security: SessionSecurity,
    session_id: u64,
    next_seq: u32,
}

impl SessionClient {
    async fn exchange(
        &mut self,
        message: &ReplicationMessage,
    ) -> Result<ReplicationMessage, String> {
        let seq = self.next_seq;
        self.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| "Replication sequence number overflow".to_string())?;
        let frame = self
            .security
            .seal_message(Direction::MasterToSlave, self.session_id, seq, message)
            .map_err(|error| error.to_string())?;
        let reply_frame = exchange_frame(&mut self.stream, &frame).await?;
        if reply_frame.session_id != self.session_id {
            return Err(format!(
                "Replication response session_id mismatch (sent {}, received {})",
                self.session_id, reply_frame.session_id
            ));
        }
        if reply_frame.seq != seq {
            return Err(format!(
                "Replication response seq mismatch (sent {}, received {})",
                seq, reply_frame.seq
            ));
        }
        self.security
            .open_message(Direction::SlaveToMaster, &reply_frame)
            .map_err(|error| error.to_string())
    }
}

fn check_handshake_reply_header(frame: &Frame, session_id: u64) -> Result<(), String> {
    if frame.session_id != session_id {
        return Err(format!(
            "Handshake response session_id mismatch (expected {}, got {})",
            session_id, frame.session_id
        ));
    }
    if frame.seq != 0 {
        return Err(format!(
            "Handshake response seq must be 0 (got {})",
            frame.seq
        ));
    }
    if frame.flags != 0 {
        return Err(format!(
            "Handshake response flags must be 0 (got 0x{:02x})",
            frame.flags
        ));
    }
    Ok(())
}

fn decode_plain_frame(frame: &Frame) -> Result<ReplicationMessage, String> {
    ReplicationMessage::decode_raw(frame.msg_type, &frame.body).map_err(|error| error.to_string())
}

fn format_peer_error(error: &ProtocolErrorMessage, context: &str) -> String {
    format!(
        "Peer returned {} during {}: {}",
        error.code.name(),
        context,
        error.message
    )
}

fn expect_peer_message(
    message: ReplicationMessage,
    context: &str,
) -> Result<ReplicationMessage, String> {
    match message {
        ReplicationMessage::Error(error) => Err(format_peer_error(&error, context)),
        other => Ok(other),
    }
}

async fn exchange_frame(stream: &mut TcpStream, request_frame: &Frame) -> Result<Frame, String> {
    let frame_bytes = request_frame
        .encode()
        .map_err(|error| format!("Failed to encode T{PROTOCOL_VERSION} frame: {}", error))?;
    let dns_id = rand::random::<u16>();
    let query = build_replication_query(dns_id, &frame_bytes)?;
    let query_bytes = query
        .to_vec()
        .map_err(|error| format!("Failed to encode DNS replication query: {}", error))?;
    write_dns_tcp(stream, &query_bytes).await?;
    let (response_bytes, response) = read_dns_tcp(stream).await?;
    if response.id() != dns_id {
        return Err(format!(
            "DNS response id mismatch (sent {}, received {})",
            dns_id,
            response.id()
        ));
    }
    if response.message_type() != MessageType::Response {
        return Err("DNS replication reply is not a response".to_string());
    }
    if response.response_code() != ResponseCode::NoError {
        return Err(format!(
            "DNS replication reply returned {:?}",
            response.response_code()
        ));
    }
    let reply_frame_bytes = extract_replication_frame_from_wire(&response_bytes, &response)
        .map_err(|error| format!("Invalid replication DNS response: {}", error))?;
    Frame::parse(&reply_frame_bytes)
        .map_err(|error| format!("Invalid replication frame: {}", error))
}

async fn write_dns_tcp(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > u16::MAX as usize {
        return Err("DNS message exceeds 65535 bytes".to_string());
    }
    let mut framed = Vec::with_capacity(2 + bytes.len());
    framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(bytes);
    match tokio::time::timeout(PEER_IO_TIMEOUT, stream.write_all(&framed)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("TCP write failed: {}", error)),
        Err(_) => Err("TCP write timed out".to_string()),
    }
}

async fn read_dns_tcp(stream: &mut TcpStream) -> Result<(Vec<u8>, Message), String> {
    let mut length_buf = [0u8; 2];
    match tokio::time::timeout(PEER_IO_TIMEOUT, stream.read_exact(&mut length_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => return Err(format!("TCP read failed while reading length: {}", error)),
        Err(_) => return Err("TCP read timed out while reading length".to_string()),
    }
    let length = u16::from_be_bytes(length_buf) as usize;
    if length == 0 {
        return Err("Peer sent zero-length DNS message".to_string());
    }
    let mut body = vec![0u8; length];
    match tokio::time::timeout(PEER_IO_TIMEOUT, stream.read_exact(&mut body)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => return Err(format!("TCP read failed while reading message: {}", error)),
        Err(_) => return Err("TCP read timed out while reading message".to_string()),
    }
    let message = Message::from_vec(&body)
        .map_err(|error| format!("Failed to parse DNS response: {}", error))?;
    Ok((body, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::auth::{random_nonce, SlaveHandshake};
    use crate::replication::protocol::{
        ErrorCode, MessageType as ReplType, StateReply, StateStatus,
    };
    use crate::replication::snapshot::{
        RecordSnapshot, SnapshotNetwork, SnapshotRData, StaticSnapshot, ViewSnapshot, ZoneSnapshot,
    };
    use crate::replication::storage::ReplicaStore;
    use crate::replication::wire::{
        build_replication_response, extract_replication_frame_from_wire, is_replication_query,
    };
    use crate::replication::{Frame, SecurityMode, SecuritySettings};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::net::TcpListener;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
    const KEY_ID: &str = "2026-01";

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-master-client-{}-{}-{}",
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

    fn sample_snapshot(tag: &str, ip: Ipv4Addr, extra_zone: bool) -> StaticSnapshot {
        let mut zones = vec![ZoneSnapshot {
            domain: "replicated.example".to_string(),
            views: vec![
                ViewSnapshot {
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
                },
                ViewSnapshot {
                    is_default: false,
                    label: Some("internal".to_string()),
                    default_ttl: 120,
                    allow_any: true,
                    networks: vec![SnapshotNetwork::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()],
                    records: vec![RecordSnapshot {
                        owner: "replicated.example".to_string(),
                        ttl: 120,
                        rdata: SnapshotRData::A(Ipv4Addr::new(10, 0, 0, 1)),
                    }],
                },
            ],
        }];
        if extra_zone {
            zones.push(ZoneSnapshot {
                domain: "other.example".to_string(),
                views: vec![ViewSnapshot {
                    is_default: true,
                    label: None,
                    default_ttl: 60,
                    allow_any: true,
                    networks: Vec::new(),
                    records: vec![RecordSnapshot {
                        owner: "other.example".to_string(),
                        ttl: 60,
                        rdata: SnapshotRData::Txt(vec![format!("tag={}", tag).into_bytes()]),
                    }],
                }],
            });
        }
        StaticSnapshot::new(zones)
    }

    fn peer_config(
        address: SocketAddr,
        security: SecuritySettings,
        key: Option<Vec<u8>>,
        key_id: &str,
    ) -> MasterPeer {
        MasterPeer {
            name: "test-slave".to_string(),
            address,
            security,
            key_id: key_id.to_string(),
            key,
            expected_slave_id: Some("test-slave-id".to_string()),
        }
    }

    async fn read_client_query(
        stream: &mut TcpStream,
    ) -> Result<(Message, Vec<u8>, Frame), String> {
        let (raw, message) = read_dns_tcp(stream).await?;
        if !is_replication_query(&message) {
            return Err("not a replication query".to_string());
        }
        let frame_bytes = extract_replication_frame_from_wire(&raw, &message)?;
        let frame = Frame::parse(&frame_bytes).map_err(|error| error.to_string())?;
        Ok((message, raw, frame))
    }

    async fn send_server_reply(
        stream: &mut TcpStream,
        query: &Message,
        frame: &Frame,
    ) -> Result<(), String> {
        let frame_bytes = frame.encode().map_err(|error| error.to_string())?;
        let response = build_replication_response(query, &frame_bytes)?;
        let wire = response
            .to_vec()
            .map_err(|error| format!("encode response: {}", error))?;
        write_dns_tcp(stream, &wire).await
    }

    struct FakeSlaveState {
        store: Arc<ReplicaStore>,
        settings: SecuritySettings,
        key_id: String,
        key: Option<Vec<u8>>,
        ip_allowed: bool,
        slave_id: String,
        sessions: usize,
        cut_on_first_chunk: bool,
        chunks_seen: u32,
    }

    async fn handle_fake_slave_connection(mut stream: TcpStream, state: &mut FakeSlaveState) {
        let result = handle_fake_slave_connection_inner(&mut stream, state).await;
        if let Err(error) = result {
            eprintln!("fake slave connection error: {}", error);
        }
    }

    async fn handle_fake_slave_connection_inner(
        stream: &mut TcpStream,
        state: &mut FakeSlaveState,
    ) -> Result<(), String> {
        // HELLO -> CHALLENGE.
        let (query, _raw, hello_frame) = read_client_query(stream).await?;
        if hello_frame.flags != 0 || hello_frame.seq != 0 {
            return Err("bad HELLO frame header".to_string());
        }
        let session_id = hello_frame.session_id;
        let hello = match ReplicationMessage::decode_raw(hello_frame.msg_type, &hello_frame.body)
            .map_err(|error| error.to_string())?
        {
            ReplicationMessage::Hello(hello) => hello,
            other => return Err(format!("expected HELLO, got {:?}", other.message_type())),
        };

        let (slave_state, challenge) = match SlaveHandshake::respond(
            &hello,
            session_id,
            state.slave_id.clone(),
            state.settings,
            &state.key_id,
            state.key.as_deref(),
            state.ip_allowed,
            random_nonce().unwrap(),
        ) {
            Ok(result) => result,
            Err(error) => {
                let error_message =
                    ReplicationMessage::Error(ProtocolErrorMessage::new(error.code, error.message));
                let body = error_message.encode_body().map_err(|e| e.to_string())?;
                let frame = Frame::new(ReplType::Error, 0, session_id, 0, body, Vec::new())
                    .map_err(|e| e.to_string())?;
                send_server_reply(stream, &query, &frame).await?;
                return Err("handshake rejected".to_string());
            }
        };
        let challenge_body = ReplicationMessage::Challenge(challenge)
            .encode_body()
            .map_err(|e| e.to_string())?;
        let challenge_frame = Frame::new(
            ReplType::Challenge,
            0,
            session_id,
            0,
            challenge_body,
            Vec::new(),
        )
        .map_err(|e| e.to_string())?;
        send_server_reply(stream, &query, &challenge_frame).await?;

        // AUTH -> AUTH_OK.
        let (auth_query, _raw, auth_frame) = read_client_query(stream).await?;
        if auth_frame.session_id != session_id || auth_frame.seq != 0 || auth_frame.flags != 0 {
            return Err("bad AUTH frame header".to_string());
        }
        let auth = match ReplicationMessage::decode_raw(auth_frame.msg_type, &auth_frame.body)
            .map_err(|e| e.to_string())?
        {
            ReplicationMessage::Auth(auth) => auth,
            other => return Err(format!("expected AUTH, got {:?}", other.message_type())),
        };
        let session = match slave_state.verify_auth(&auth) {
            Ok(session) => session,
            Err(error) => {
                let error_message =
                    ReplicationMessage::Error(ProtocolErrorMessage::new(error.code, error.message));
                let body = error_message.encode_body().map_err(|e| e.to_string())?;
                let frame = Frame::new(ReplType::Error, 0, session_id, 0, body, Vec::new())
                    .map_err(|e| e.to_string())?;
                send_server_reply(stream, &auth_query, &frame).await?;
                return Err("auth rejected".to_string());
            }
        };
        let auth_ok_body = ReplicationMessage::AuthOk
            .encode_body()
            .map_err(|e| e.to_string())?;
        let auth_ok_frame =
            Frame::new(ReplType::AuthOk, 0, session_id, 0, auth_ok_body, Vec::new())
                .map_err(|e| e.to_string())?;
        send_server_reply(stream, &auth_query, &auth_ok_frame).await?;

        struct Staging {
            transfer_id: u64,
            version: u64,
            generated_at: u64,
            digest: SnapshotDigest,
            total_len: u64,
            data: Vec<u8>,
        }
        let mut staging: Option<Staging> = None;

        loop {
            let (query, _raw, frame) = match read_client_query(stream).await {
                Ok(value) => value,
                Err(_) => return Ok(()),
            };
            if frame.session_id != session_id {
                return Err("session_id mismatch".to_string());
            }
            let message = session
                .open_message(Direction::MasterToSlave, &frame)
                .map_err(|error| error.to_string())?;
            if let ReplicationMessage::Chunk(_) = &message {
                if state.cut_on_first_chunk && state.chunks_seen == 0 {
                    // Simule une coupure réseau avant l'accusé du premier chunk.
                    return Ok(());
                }
                state.chunks_seen += 1;
            }
            let response = match message {
                ReplicationMessage::SyncState(sync) => {
                    if let Some(current) = state.store.current() {
                        if current.digest == sync.digest {
                            ReplicationMessage::StateReply(StateReply {
                                status: StateStatus::UpToDate,
                                stored_version: current.version,
                                stored_digest: current.digest,
                            })
                        } else {
                            ReplicationMessage::StateReply(StateReply {
                                status: StateStatus::NeedSnapshot,
                                stored_version: current.version,
                                stored_digest: current.digest,
                            })
                        }
                    } else {
                        ReplicationMessage::StateReply(StateReply {
                            status: StateStatus::NeedSnapshot,
                            stored_version: 0,
                            stored_digest: [0u8; 32],
                        })
                    }
                }
                ReplicationMessage::SnapshotBegin(begin) => {
                    if begin.digest != [0u8; 32] && begin.total_len <= 16 * 1024 * 1024 {
                        staging = Some(Staging {
                            transfer_id: begin.transfer_id,
                            version: begin.version,
                            generated_at: begin.generated_at,
                            digest: begin.digest,
                            total_len: begin.total_len,
                            data: Vec::new(),
                        });
                        ReplicationMessage::BeginOk(BeginOk {
                            transfer_id: begin.transfer_id,
                            chunk_size: begin.chunk_size,
                        })
                    } else {
                        ReplicationMessage::Error(ProtocolErrorMessage::new(
                            ErrorCode::MalformedFrame,
                            "invalid SNAPSHOT_BEGIN",
                        ))
                    }
                }
                ReplicationMessage::Chunk(chunk) => match staging.as_mut() {
                    Some(stage) if stage.transfer_id == chunk.transfer_id => {
                        if chunk.offset != stage.data.len() as u64
                            || stage.data.len() + chunk.data.len() > stage.total_len as usize
                        {
                            ReplicationMessage::Error(ProtocolErrorMessage::new(
                                ErrorCode::ChunkOutOfOrder,
                                "chunk out of order",
                            ))
                        } else {
                            stage.data.extend_from_slice(&chunk.data);
                            ReplicationMessage::ChunkAck(ChunkAck {
                                transfer_id: chunk.transfer_id,
                                index: chunk.index,
                                next_index: chunk.index + 1,
                                received_len: stage.data.len() as u64,
                            })
                        }
                    }
                    _ => ReplicationMessage::Error(ProtocolErrorMessage::new(
                        ErrorCode::UnexpectedMessage,
                        "CHUNK without staging",
                    )),
                },
                ReplicationMessage::Commit(commit) => match staging.take() {
                    Some(stage)
                        if stage.transfer_id == commit.transfer_id
                            && stage.digest == commit.digest
                            && stage.data.len() as u64 == stage.total_len
                            && super::super::snapshot::digest_of_payload(&stage.data)
                                == commit.digest =>
                    {
                        let applied_at = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        match state.store.apply_payload(
                            stage.data,
                            stage.version,
                            stage.generated_at,
                            applied_at,
                        ) {
                            Ok(stored) => ReplicationMessage::CommitOk(CommitOk {
                                transfer_id: commit.transfer_id,
                                version: stored.version,
                                digest: stored.digest,
                                applied_at: stored.applied_at,
                                zone_count: stored.snapshot.zone_count() as u32,
                            }),
                            Err(error) => ReplicationMessage::Error(ProtocolErrorMessage::new(
                                ErrorCode::IoError,
                                error,
                            )),
                        }
                    }
                    _ => ReplicationMessage::Error(ProtocolErrorMessage::new(
                        ErrorCode::DigestMismatch,
                        "commit failed",
                    )),
                },
                other => ReplicationMessage::Error(ProtocolErrorMessage::new(
                    ErrorCode::UnexpectedMessage,
                    format!("unexpected {:?}", other.message_type()),
                )),
            };
            let response_frame = session
                .seal_message(Direction::SlaveToMaster, session_id, frame.seq, &response)
                .map_err(|error| error.to_string())?;
            send_server_reply(stream, &query, &response_frame).await?;
        }
    }

    async fn spawn_fake_slave(
        store: Arc<ReplicaStore>,
        settings: SecuritySettings,
        key: Option<Vec<u8>>,
        ip_allowed: bool,
    ) -> SocketAddr {
        spawn_fake_slave_with_options(store, settings, key, ip_allowed, false).await
    }

    async fn spawn_fake_slave_cutting_on_chunk(
        store: Arc<ReplicaStore>,
        settings: SecuritySettings,
        key: Option<Vec<u8>>,
        ip_allowed: bool,
    ) -> SocketAddr {
        spawn_fake_slave_with_options(store, settings, key, ip_allowed, true).await
    }

    async fn spawn_fake_slave_with_options(
        store: Arc<ReplicaStore>,
        settings: SecuritySettings,
        key: Option<Vec<u8>>,
        ip_allowed: bool,
        cut_on_first_chunk: bool,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key_id = if settings.uses_key() {
            KEY_ID.to_string()
        } else {
            String::new()
        };
        let mut state = FakeSlaveState {
            store,
            settings,
            key_id,
            key,
            ip_allowed,
            slave_id: "test-slave-id".to_string(),
            sessions: 0,
            cut_on_first_chunk,
            chunks_seen: 0,
        };
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        state.sessions += 1;
                        handle_fake_slave_connection(stream, &mut state).await;
                    }
                    Err(_) => break,
                }
            }
        });
        address
    }

    fn published(tag: &str, ip: Ipv4Addr, version: u64, extra_zone: bool) -> PublishedSnapshot {
        let snapshot = sample_snapshot(tag, ip, extra_zone);
        PublishedSnapshot::from_static_snapshot(&snapshot, version, 1_700_000_000 + version)
            .unwrap()
    }

    #[tokio::test]
    async fn sync_detects_up_to_date_without_transfer() {
        let dir = temp_dir("up-to-date");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let snapshot = published("a", Ipv4Addr::new(192, 0, 2, 10), 5, true);
        store
            .apply_payload(
                snapshot.payload.clone(),
                snapshot.version,
                snapshot.generated_at,
                1234,
            )
            .unwrap();
        let settings = SecuritySettings {
            security: SecurityMode::Key,
            encrypt: true,
        };
        let address = spawn_fake_slave(store.clone(), settings, Some(KEY.to_vec()), true).await;
        let peer = peer_config(address, settings, Some(KEY.to_vec()), KEY_ID);
        let outcome = sync_with_peer(&peer, "master-1", &snapshot).await.unwrap();
        assert_eq!(
            outcome,
            MasterSyncOutcome::UpToDate {
                slave_version: 5,
                slave_digest: snapshot.digest,
            }
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sync_transfers_full_snapshot_and_empty_snapshot() {
        for (encrypt, extra_zone, tag, version) in [
            (true, true, "encrypted", 1u64),
            (false, false, "plain", 2u64),
        ] {
            let dir = temp_dir("transfer");
            let store = Arc::new(ReplicaStore::open(&dir).unwrap());
            let settings = SecuritySettings {
                security: if encrypt {
                    SecurityMode::Both
                } else {
                    SecurityMode::Key
                },
                encrypt,
            };
            let address = spawn_fake_slave(store.clone(), settings, Some(KEY.to_vec()), true).await;
            let peer = peer_config(address, settings, Some(KEY.to_vec()), KEY_ID);
            let snapshot = published(tag, Ipv4Addr::new(192, 0, 2, 42), version, extra_zone);
            let outcome = sync_with_peer(&peer, "master-1", &snapshot).await.unwrap();
            assert_eq!(
                outcome,
                MasterSyncOutcome::Updated {
                    slave_version: version,
                    zone_count: snapshot.zone_count,
                }
            );
            let current = store.current().unwrap();
            assert_eq!(current.version, version);
            assert_eq!(current.generated_at, snapshot.generated_at);
            assert_eq!(current.digest, snapshot.digest);
            assert_eq!(current.payload, snapshot.payload);
            assert_eq!(
                store.static_zones().snapshot().unwrap().encode().unwrap(),
                snapshot.payload
            );

            // Une deuxième session voit le digest identique => UP_TO_DATE.
            let outcome2 = sync_with_peer(&peer, "master-1", &snapshot).await.unwrap();
            assert!(matches!(outcome2, MasterSyncOutcome::UpToDate { .. }));

            // Un snapshot vide remplace toutes les zones répliquées.
            let empty = PublishedSnapshot::from_static_snapshot(
                &StaticSnapshot::empty(),
                version + 1,
                snapshot.generated_at + 1,
            )
            .unwrap();
            let outcome3 = sync_with_peer(&peer, "master-1", &empty).await.unwrap();
            assert_eq!(
                outcome3,
                MasterSyncOutcome::Updated {
                    slave_version: version + 1,
                    zone_count: 0,
                }
            );
            assert!(store.static_zones().is_empty());
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn sync_fails_cleanly_with_wrong_key_or_rejected_peer() {
        let dir = temp_dir("errors");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let settings = SecuritySettings {
            security: SecurityMode::Key,
            encrypt: true,
        };
        let address = spawn_fake_slave(store.clone(), settings, Some(KEY.to_vec()), true).await;
        let snapshot = published("x", Ipv4Addr::new(192, 0, 2, 1), 1, false);

        // Mauvaise clé côté maître : la preuve serveur est invalide.
        let wrong_key = peer_config(
            address,
            settings,
            Some(b"wrong-key-000000000000000000000".to_vec()),
            KEY_ID,
        );
        let error = sync_with_peer(&wrong_key, "master-1", &snapshot)
            .await
            .unwrap_err();
        assert!(error.contains("AUTH_FAILED"), "unexpected error: {}", error);
        assert!(store.current().is_none());

        // Mode IP + both avec IP refusée par l'esclave : ERROR FORBIDDEN_PEER.
        let both = SecuritySettings {
            security: SecurityMode::Both,
            encrypt: false,
        };
        let address_ip = spawn_fake_slave(store.clone(), both, Some(KEY.to_vec()), false).await;
        let peer = peer_config(address_ip, both, Some(KEY.to_vec()), KEY_ID);
        let error = sync_with_peer(&peer, "master-1", &snapshot)
            .await
            .unwrap_err();
        assert!(
            error.contains("FORBIDDEN_PEER"),
            "unexpected error: {}",
            error
        );
        assert!(store.current().is_none());

        // Un pair IP seul fonctionne sans clé.
        let ip_settings = SecuritySettings {
            security: SecurityMode::Ip,
            encrypt: false,
        };
        let address_ip_only = spawn_fake_slave(store.clone(), ip_settings, None, true).await;
        let peer_ip = peer_config(address_ip_only, ip_settings, None, "");
        let outcome = sync_with_peer(&peer_ip, "master-1", &snapshot)
            .await
            .unwrap();
        assert!(matches!(outcome, MasterSyncOutcome::Updated { .. }));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sync_fails_when_peer_is_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let settings = SecuritySettings {
            security: SecurityMode::Ip,
            encrypt: false,
        };
        let peer = peer_config(address, settings, None, "");
        let snapshot = published("down", Ipv4Addr::new(192, 0, 2, 1), 1, false);
        let error = sync_with_peer(&peer, "master-1", &snapshot)
            .await
            .unwrap_err();
        assert!(
            error.contains("connect") || error.contains("refused") || error.contains("timed out"),
            "unexpected error: {}",
            error
        );
    }

    #[tokio::test]
    async fn interrupted_transfer_returns_error_and_leaves_slave_snapshot_unchanged() {
        let dir = temp_dir("cut-transfer");
        let store = Arc::new(ReplicaStore::open(&dir).unwrap());
        let initial = published("old", Ipv4Addr::new(192, 0, 2, 1), 1, false);
        store
            .apply_payload(
                initial.payload.clone(),
                initial.version,
                initial.generated_at,
                1000,
            )
            .unwrap();
        let settings = SecuritySettings {
            security: SecurityMode::Key,
            encrypt: true,
        };
        let address =
            spawn_fake_slave_cutting_on_chunk(store.clone(), settings, Some(KEY.to_vec()), true)
                .await;
        let peer = peer_config(address, settings, Some(KEY.to_vec()), KEY_ID);
        let changed = published("new", Ipv4Addr::new(192, 0, 2, 2), 2, false);
        let error = sync_with_peer(&peer, "master-1", &changed)
            .await
            .unwrap_err();
        assert!(
            error.contains("TCP read") || error.contains("EOF"),
            "unexpected error: {}",
            error
        );
        let current = store.current().unwrap();
        assert_eq!(current.version, 1);
        assert_eq!(current.digest, initial.digest);
        assert_eq!(current.payload, initial.payload);
        let _ = std::fs::remove_dir_all(dir);
    }
}
