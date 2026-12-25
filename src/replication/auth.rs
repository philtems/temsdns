//! Authentification, dérivation de clés de session et protection des trames
//! (`SPEC_REPLICATION.md` §5).

use std::fmt;

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::sign::Signer;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};

use super::frame::{Frame, AEAD_TAG_LEN, FLAG_AUTHENTICATED, FLAG_ENCRYPTED, HMAC_TAG_LEN};
use super::protocol::{
    Auth, Challenge, ErrorCode, Hello, MessageType, ProtocolError, ReplicationMessage,
    SecuritySettings, ZERO_PROOF,
};

const SERVER_PROOF_LABEL: &[u8] = b"temsdns-repl-v1/server-proof";
const CLIENT_PROOF_LABEL: &[u8] = b"temsdns-repl-v1/client-proof";
const SESSION_M2S_LABEL: &[u8] = b"temsdns-repl-v1/session-m2s";
const SESSION_S2M_LABEL: &[u8] = b"temsdns-repl-v1/session-s2m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    MasterToSlave,
    SlaveToMaster,
}

/// Clés de session dérivées pour les deux directions.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    m2s: [u8; 32],
    s2m: [u8; 32],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionKeys(<redacted>)")
    }
}

impl SessionKeys {
    pub fn derive(
        key: &[u8],
        session_id: u64,
        nonce_master: &[u8; 32],
        nonce_slave: &[u8; 32],
    ) -> Result<Self, String> {
        Ok(SessionKeys {
            m2s: derive_session_key(
                key,
                SESSION_M2S_LABEL,
                session_id,
                nonce_master,
                nonce_slave,
            )?,
            s2m: derive_session_key(
                key,
                SESSION_S2M_LABEL,
                session_id,
                nonce_master,
                nonce_slave,
            )?,
        })
    }

    pub fn master_to_slave(&self) -> &[u8; 32] {
        &self.m2s
    }

    pub fn slave_to_master(&self) -> &[u8; 32] {
        &self.s2m
    }
}

/// Génère 32 octets aléatoires avec le CSPRNG du système.
pub fn random_nonce() -> Result<[u8; 32], String> {
    let mut nonce = [0u8; 32];
    rand_bytes(&mut nonce).map_err(|error| format!("CSPRNG error: {}", error))?;
    Ok(nonce)
}

/// Génère un identifiant de session non nul.
pub fn random_session_id() -> Result<u64, String> {
    loop {
        let mut bytes = [0u8; 8];
        rand_bytes(&mut bytes).map_err(|error| format!("CSPRNG error: {}", error))?;
        let value = u64::from_be_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
}

/// Génère un identifiant de transfert non nul.
pub fn random_transfer_id() -> Result<u64, String> {
    random_session_id()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let pkey = PKey::hmac(key).map_err(|error| format!("HMAC key error: {}", error))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|error| format!("HMAC init error: {}", error))?;
    signer
        .update(data)
        .map_err(|error| format!("HMAC update error: {}", error))?;
    let signature = signer
        .sign_to_vec()
        .map_err(|error| format!("HMAC finalize error: {}", error))?;
    if signature.len() != 32 {
        return Err("Unexpected HMAC-SHA256 output length".to_string());
    }
    let mut output = [0u8; 32];
    output.copy_from_slice(&signature);
    Ok(output)
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    openssl::memcmp::eq(left, right)
}

fn write_str16(buffer: &mut Vec<u8>, value: &str) -> Result<(), String> {
    if value.len() > u16::MAX as usize {
        return Err("String too long for STR16".to_string());
    }
    buffer.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buffer.extend_from_slice(value.as_bytes());
    Ok(())
}

fn proof_input(
    label: &[u8],
    session_id: u64,
    nonce_master: &[u8; 32],
    nonce_slave: &[u8; 32],
    master_id: &str,
    slave_id: &str,
    key_id: &str,
) -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    input.extend_from_slice(label);
    input.push(0);
    input.extend_from_slice(&session_id.to_be_bytes());
    input.extend_from_slice(nonce_master);
    input.extend_from_slice(nonce_slave);
    write_str16(&mut input, master_id)?;
    write_str16(&mut input, slave_id)?;
    write_str16(&mut input, key_id)?;
    Ok(input)
}

pub fn server_proof(
    key: &[u8],
    session_id: u64,
    nonce_master: &[u8; 32],
    nonce_slave: &[u8; 32],
    master_id: &str,
    slave_id: &str,
    key_id: &str,
) -> Result<[u8; 32], String> {
    let input = proof_input(
        SERVER_PROOF_LABEL,
        session_id,
        nonce_master,
        nonce_slave,
        master_id,
        slave_id,
        key_id,
    )?;
    hmac_sha256(key, &input)
}

pub fn client_proof(
    key: &[u8],
    session_id: u64,
    nonce_master: &[u8; 32],
    nonce_slave: &[u8; 32],
    master_id: &str,
    slave_id: &str,
    key_id: &str,
) -> Result<[u8; 32], String> {
    let input = proof_input(
        CLIENT_PROOF_LABEL,
        session_id,
        nonce_master,
        nonce_slave,
        master_id,
        slave_id,
        key_id,
    )?;
    hmac_sha256(key, &input)
}

fn derive_session_key(
    key: &[u8],
    label: &[u8],
    session_id: u64,
    nonce_master: &[u8; 32],
    nonce_slave: &[u8; 32],
) -> Result<[u8; 32], String> {
    let mut input = Vec::new();
    input.extend_from_slice(label);
    input.push(0);
    input.extend_from_slice(&session_id.to_be_bytes());
    input.extend_from_slice(nonce_master);
    input.extend_from_slice(nonce_slave);
    hmac_sha256(key, &input)
}

fn nonce_for_seq(seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[8..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Contexte de sécurité d'une session authentifiée.
#[derive(Clone)]
pub struct SessionSecurity {
    settings: SecuritySettings,
    keys: Option<SessionKeys>,
}

impl fmt::Debug for SessionSecurity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionSecurity")
            .field("settings", &self.settings)
            .field("keys", &self.keys.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl SessionSecurity {
    pub fn derive(
        settings: SecuritySettings,
        key: Option<&[u8]>,
        session_id: u64,
        nonce_master: &[u8; 32],
        nonce_slave: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        settings
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::SecurityMismatch, error))?;
        let keys = if settings.uses_key() {
            let key = key.filter(|value| !value.is_empty()).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::SecurityMismatch,
                    "Shared key is required for this security mode",
                )
            })?;
            Some(
                SessionKeys::derive(key, session_id, nonce_master, nonce_slave)
                    .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?,
            )
        } else {
            None
        };
        Ok(SessionSecurity { settings, keys })
    }

    pub fn settings(&self) -> SecuritySettings {
        self.settings
    }

    fn direction_key(&self, direction: Direction) -> Result<&[u8; 32], ProtocolError> {
        let keys = self.keys.as_ref().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InternalError,
                "Session has no key material for this security mode",
            )
        })?;
        Ok(match direction {
            Direction::MasterToSlave => keys.master_to_slave(),
            Direction::SlaveToMaster => keys.slave_to_master(),
        })
    }

    /// Protège un corps de message et construit la trame correspondante.
    pub fn seal(
        &self,
        direction: Direction,
        message_type: MessageType,
        session_id: u64,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<Frame, ProtocolError> {
        if !self.settings.uses_key() {
            return Frame::new(
                message_type,
                0,
                session_id,
                seq,
                plaintext.to_vec(),
                Vec::new(),
            )
            .map_err(ProtocolError::from);
        }

        let key = self.direction_key(direction)?;
        if self.settings.encrypt {
            let flags = FLAG_ENCRYPTED | FLAG_AUTHENTICATED;
            let header =
                Frame::header_bytes_for(message_type, flags, session_id, seq, plaintext.len())
                    .map_err(ProtocolError::from)?;
            let nonce = nonce_for_seq(seq);
            let mut tag = [0u8; AEAD_TAG_LEN];
            let ciphertext = encrypt_aead(
                Cipher::aes_256_gcm(),
                key,
                Some(&nonce),
                &header,
                plaintext,
                &mut tag,
            )
            .map_err(|error| {
                ProtocolError::new(
                    ErrorCode::InternalError,
                    format!("Frame encryption error: {}", error),
                )
            })?;
            Frame::new(
                message_type,
                flags,
                session_id,
                seq,
                ciphertext,
                tag.to_vec(),
            )
            .map_err(ProtocolError::from)
        } else {
            let flags = FLAG_AUTHENTICATED;
            let header =
                Frame::header_bytes_for(message_type, flags, session_id, seq, plaintext.len())
                    .map_err(ProtocolError::from)?;
            let mut authenticated = Vec::with_capacity(header.len() + plaintext.len());
            authenticated.extend_from_slice(&header);
            authenticated.extend_from_slice(plaintext);
            let tag = hmac_sha256(key, &authenticated).map_err(|error| {
                ProtocolError::new(
                    ErrorCode::InternalError,
                    format!("Frame authentication error: {}", error),
                )
            })?;
            Frame::new(
                message_type,
                flags,
                session_id,
                seq,
                plaintext.to_vec(),
                tag.to_vec(),
            )
            .map_err(ProtocolError::from)
        }
    }

    /// Vérifie/déchiffre une trame reçue et retourne le corps en clair.
    pub fn open(
        &self,
        expected_direction: Direction,
        frame: &Frame,
    ) -> Result<Vec<u8>, ProtocolError> {
        let expected_flags = if !self.settings.uses_key() {
            0u8
        } else if self.settings.encrypt {
            FLAG_ENCRYPTED | FLAG_AUTHENTICATED
        } else {
            FLAG_AUTHENTICATED
        };
        if frame.flags != expected_flags {
            return Err(ProtocolError::new(
                ErrorCode::MalformedFrame,
                format!(
                    "Unexpected frame flags 0x{:02x} for negotiated mode (expected 0x{:02x})",
                    frame.flags, expected_flags
                ),
            ));
        }

        let header = frame.header_bytes().map_err(ProtocolError::from)?;

        if !self.settings.uses_key() {
            if !frame.tag.is_empty() {
                return Err(ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Unexpected authentication tag in unauthenticated mode",
                ));
            }
            return Ok(frame.body.clone());
        }

        let key = self.direction_key(expected_direction)?;
        if self.settings.encrypt {
            if frame.tag.len() != AEAD_TAG_LEN {
                return Err(ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid AEAD tag length",
                ));
            }
            let nonce = nonce_for_seq(frame.seq);
            let plaintext = decrypt_aead(
                Cipher::aes_256_gcm(),
                key,
                Some(&nonce),
                &header,
                &frame.body,
                &frame.tag,
            )
            .map_err(|_| ProtocolError::new(ErrorCode::AuthFailed, "Frame decryption failed"))?;
            Ok(plaintext)
        } else {
            if frame.tag.len() != HMAC_TAG_LEN {
                return Err(ProtocolError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid HMAC tag length",
                ));
            }
            let mut authenticated = Vec::with_capacity(header.len() + frame.body.len());
            authenticated.extend_from_slice(&header);
            authenticated.extend_from_slice(&frame.body);
            let expected = hmac_sha256(key, &authenticated).map_err(|error| {
                ProtocolError::new(
                    ErrorCode::InternalError,
                    format!("Frame authentication error: {}", error),
                )
            })?;
            if !constant_time_eq(&expected, &frame.tag) {
                return Err(ProtocolError::new(
                    ErrorCode::AuthFailed,
                    "Frame authentication failed",
                ));
            }
            Ok(frame.body.clone())
        }
    }

    /// Encode un message applicatif puis le scelle dans une trame.
    pub fn seal_message(
        &self,
        direction: Direction,
        session_id: u64,
        seq: u32,
        message: &ReplicationMessage,
    ) -> Result<Frame, ProtocolError> {
        let body = message
            .encode_body()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;
        self.seal(direction, message.message_type(), session_id, seq, &body)
    }

    /// Ouvre une trame et décode son corps en message applicatif.
    pub fn open_message(
        &self,
        expected_direction: Direction,
        frame: &Frame,
    ) -> Result<ReplicationMessage, ProtocolError> {
        let body = self.open(expected_direction, frame)?;
        ReplicationMessage::decode_raw(frame.msg_type, &body)
    }
}

/// État du handshake côté maître.
#[derive(Debug, Clone)]
pub struct MasterHandshake {
    settings: SecuritySettings,
    master_id: String,
    key_id: String,
    session_id: u64,
    nonce_master: [u8; 32],
}

impl MasterHandshake {
    pub fn new(
        settings: SecuritySettings,
        master_id: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        let session_id = random_session_id()
            .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
        let nonce_master =
            random_nonce().map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
        Self::with_values(settings, master_id, key_id, session_id, nonce_master)
    }

    pub fn with_values(
        settings: SecuritySettings,
        master_id: impl Into<String>,
        key_id: impl Into<String>,
        session_id: u64,
        nonce_master: [u8; 32],
    ) -> Result<Self, ProtocolError> {
        if session_id == 0 {
            return Err(ProtocolError::new(
                ErrorCode::MalformedFrame,
                "session_id must not be zero",
            ));
        }
        let settings = settings;
        settings
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::SecurityMismatch, error))?;
        let handshake = MasterHandshake {
            settings,
            master_id: master_id.into(),
            key_id: key_id.into(),
            session_id,
            nonce_master,
        };
        handshake
            .hello()
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;
        Ok(handshake)
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn nonce_master(&self) -> &[u8; 32] {
        &self.nonce_master
    }

    pub fn hello(&self) -> Hello {
        Hello {
            security: self.settings.security,
            encrypt: self.settings.encrypt,
            master_id: self.master_id.clone(),
            nonce_master: self.nonce_master,
            key_id: self.key_id.clone(),
        }
    }

    pub fn hello_message(&self) -> ReplicationMessage {
        ReplicationMessage::Hello(self.hello())
    }

    /// Vérifie `CHALLENGE`, calcule `AUTH` et dérive le contexte de session.
    pub fn process_challenge(
        &self,
        challenge: &Challenge,
        key: Option<&[u8]>,
        expected_slave_id: Option<&str>,
    ) -> Result<(Auth, SessionSecurity), ProtocolError> {
        challenge
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;
        if challenge.security != self.settings.security
            || challenge.encrypt != self.settings.encrypt
        {
            return Err(ProtocolError::new(
                ErrorCode::SecurityMismatch,
                "CHALLENGE security mode does not match HELLO",
            ));
        }
        if let Some(expected) = expected_slave_id {
            if challenge.slave_id != expected {
                return Err(ProtocolError::new(
                    ErrorCode::AuthFailed,
                    "Unexpected slave_id in CHALLENGE",
                ));
            }
        }

        let auth = if self.settings.uses_key() {
            let key = key.filter(|value| !value.is_empty()).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::SecurityMismatch,
                    "Shared key is required for this security mode",
                )
            })?;
            let expected_server_proof = server_proof(
                key,
                self.session_id,
                &self.nonce_master,
                &challenge.nonce_slave,
                &self.master_id,
                &challenge.slave_id,
                &self.key_id,
            )
            .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
            if !constant_time_eq(&expected_server_proof, &challenge.server_proof) {
                return Err(ProtocolError::new(
                    ErrorCode::AuthFailed,
                    "Invalid server proof",
                ));
            }
            let proof = client_proof(
                key,
                self.session_id,
                &self.nonce_master,
                &challenge.nonce_slave,
                &self.master_id,
                &challenge.slave_id,
                &self.key_id,
            )
            .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
            Auth {
                client_proof: proof,
            }
        } else {
            if challenge.server_proof != ZERO_PROOF {
                return Err(ProtocolError::new(
                    ErrorCode::AuthFailed,
                    "Non-zero server proof with security=ip",
                ));
            }
            Auth {
                client_proof: ZERO_PROOF,
            }
        };

        let session = SessionSecurity::derive(
            self.settings,
            key,
            self.session_id,
            &self.nonce_master,
            &challenge.nonce_slave,
        )?;
        Ok((auth, session))
    }
}

/// État du handshake côté esclave, après émission de `CHALLENGE`.
#[derive(Clone)]
pub struct SlaveHandshake {
    expected_client_proof: [u8; 32],
    session: SessionSecurity,
    session_id: u64,
}

impl fmt::Debug for SlaveHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SlaveHandshake")
            .field("session_id", &self.session_id)
            .field("session", &self.session)
            .finish()
    }
}

impl SlaveHandshake {
    /// Vérifie `HELLO`, construit `CHALLENGE` et mémorise la preuve client
    /// attendue. `nonce_slave` doit provenir d'un CSPRNG (voir
    /// `random_nonce`).
    pub fn respond(
        hello: &Hello,
        session_id: u64,
        slave_id: impl Into<String>,
        settings: SecuritySettings,
        expected_key_id: &str,
        key: Option<&[u8]>,
        ip_allowed: bool,
        nonce_slave: [u8; 32],
    ) -> Result<(Self, Challenge), ProtocolError> {
        if session_id == 0 {
            return Err(ProtocolError::new(
                ErrorCode::MalformedFrame,
                "session_id must not be zero",
            ));
        }
        settings
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::SecurityMismatch, error))?;
        if settings.requires_ip_allowlist() && !ip_allowed {
            return Err(ProtocolError::new(
                ErrorCode::ForbiddenPeer,
                "Source IP is not in allowed-masters",
            ));
        }
        hello
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;
        if hello.security != settings.security || hello.encrypt != settings.encrypt {
            return Err(ProtocolError::new(
                ErrorCode::SecurityMismatch,
                "HELLO security mode does not match slave configuration",
            ));
        }
        if hello.key_id != expected_key_id {
            return Err(ProtocolError::new(
                ErrorCode::SecurityMismatch,
                "HELLO key_id does not match slave configuration",
            ));
        }

        let slave_id = slave_id.into();
        let (server_proof_value, expected_client_proof, key_for_session) = if settings.uses_key() {
            let valid_key = key.filter(|value| !value.is_empty()).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::SecurityMismatch,
                    "Shared key is required for this security mode",
                )
            })?;
            let server = server_proof(
                valid_key,
                session_id,
                &hello.nonce_master,
                &nonce_slave,
                &hello.master_id,
                &slave_id,
                &hello.key_id,
            )
            .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
            let client = client_proof(
                valid_key,
                session_id,
                &hello.nonce_master,
                &nonce_slave,
                &hello.master_id,
                &slave_id,
                &hello.key_id,
            )
            .map_err(|error| ProtocolError::new(ErrorCode::InternalError, error))?;
            (server, client, Some(valid_key))
        } else {
            (ZERO_PROOF, ZERO_PROOF, None)
        };

        let challenge = Challenge {
            security: settings.security,
            encrypt: settings.encrypt,
            slave_id,
            nonce_slave,
            server_proof: server_proof_value,
        };
        challenge
            .validate()
            .map_err(|error| ProtocolError::new(ErrorCode::MalformedFrame, error))?;

        let session = SessionSecurity::derive(
            settings,
            key_for_session,
            session_id,
            &hello.nonce_master,
            &nonce_slave,
        )?;
        Ok((
            SlaveHandshake {
                expected_client_proof,
                session,
                session_id,
            },
            challenge,
        ))
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Vérifie `AUTH` et retourne le contexte de session si la preuve est
    /// valide.
    pub fn verify_auth(&self, auth: &Auth) -> Result<SessionSecurity, ProtocolError> {
        if !constant_time_eq(&auth.client_proof, &self.expected_client_proof) {
            return Err(ProtocolError::new(
                ErrorCode::AuthFailed,
                "Invalid client proof",
            ));
        }
        Ok(self.session.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::frame::{Frame, FRAME_HEADER_LEN};
    use crate::replication::protocol::{
        Chunk, Commit, Error as ProtocolErrorMessage, SecurityMode, SyncState,
    };

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
    }

    fn settings(security: SecurityMode, encrypt: bool) -> SecuritySettings {
        SecuritySettings { security, encrypt }
    }

    #[test]
    fn known_proof_and_session_key_vectors_match_spec() {
        let session_id = 0x0102030405060708u64;
        let mut nm = [0u8; 32];
        let mut ns = [0u8; 32];
        for index in 0..32 {
            nm[index] = index as u8;
            ns[index] = (index + 32) as u8;
        }
        let server = server_proof(
            KEY,
            session_id,
            &nm,
            &ns,
            "master.example",
            "secondary-1",
            "2026-01",
        )
        .unwrap();
        let client = client_proof(
            KEY,
            session_id,
            &nm,
            &ns,
            "master.example",
            "secondary-1",
            "2026-01",
        )
        .unwrap();
        assert_eq!(
            hex(&server),
            "b98f912ac47b32ac1b2c2d5331fd526410a8246cc20558589de0307753daf6de"
        );
        assert_eq!(
            hex(&client),
            "f2a13f1c5d32e83aa5bed72b770d25446bdea0cdc4620805f5b9728214516cf1"
        );
        let keys = SessionKeys::derive(KEY, session_id, &nm, &ns).unwrap();
        assert_eq!(
            hex(keys.master_to_slave()),
            "441e4c0755aede21719981bb2cd8ab2c1f66922998e7d3777e485294ec303937"
        );
        assert_eq!(
            hex(keys.slave_to_master()),
            "057404ad1eb4c3d7dbe4a5242b30f9ef8e839b0bacf9866648d69679ff725ed3"
        );
        assert_ne!(server, client);
    }

    #[test]
    fn proof_depends_on_all_fields_and_constant_time_compare_checks_length() {
        let nm = [1u8; 32];
        let ns = [2u8; 32];
        let base = server_proof(KEY, 1, &nm, &ns, "m", "s", "k").unwrap();
        assert_ne!(base, server_proof(KEY, 2, &nm, &ns, "m", "s", "k").unwrap());
        assert_ne!(
            base,
            server_proof(KEY, 1, &[9u8; 32], &ns, "m", "s", "k").unwrap()
        );
        assert_ne!(
            base,
            server_proof(KEY, 1, &nm, &ns, "m2", "s", "k").unwrap()
        );
        assert_ne!(
            base,
            server_proof(KEY, 1, &nm, &ns, "m", "s2", "k").unwrap()
        );
        assert_ne!(
            base,
            server_proof(KEY, 1, &nm, &ns, "m", "s", "k2").unwrap()
        );
        assert_ne!(
            base,
            server_proof(b"another-key", 1, &nm, &ns, "m", "s", "k").unwrap()
        );
        assert!(constant_time_eq(&base, &base));
        assert!(!constant_time_eq(&base, &[0u8; 31]));
        assert!(!constant_time_eq(&base, &[0u8; 32]));
    }

    #[test]
    fn random_helpers_return_nonzero_values() {
        let nonce = random_nonce().unwrap();
        assert_ne!(nonce, [0u8; 32]);
        assert_ne!(random_session_id().unwrap(), 0);
        assert_ne!(random_transfer_id().unwrap(), 0);
        assert_ne!(random_nonce().unwrap(), random_nonce().unwrap());
    }

    fn complete_handshake(
        security: SecurityMode,
        encrypt: bool,
        key: &[u8],
        expected_key_id: &str,
        ip_allowed: bool,
    ) -> (SessionSecurity, SessionSecurity) {
        let settings = settings(security, encrypt);
        let master = MasterHandshake::with_values(
            settings,
            "master.example",
            expected_key_id,
            0x1122334455667788,
            [0x11u8; 32],
        )
        .unwrap();
        let (slave_state, challenge) = SlaveHandshake::respond(
            &master.hello(),
            master.session_id(),
            "secondary-1",
            settings,
            expected_key_id,
            Some(key),
            ip_allowed,
            [0x22u8; 32],
        )
        .unwrap();
        let (auth, master_session) = master
            .process_challenge(&challenge, Some(key), Some("secondary-1"))
            .unwrap();
        let slave_session = slave_state.verify_auth(&auth).unwrap();
        (master_session, slave_session)
    }

    #[test]
    fn full_handshake_succeeds_for_all_modes_and_session_both_directions() {
        for (security, encrypt) in [
            (SecurityMode::Ip, false),
            (SecurityMode::Key, false),
            (SecurityMode::Key, true),
            (SecurityMode::Both, false),
            (SecurityMode::Both, true),
        ] {
            let key_id = if security == SecurityMode::Ip {
                ""
            } else {
                "2026-01"
            };
            let (master_session, slave_session) =
                complete_handshake(security, encrypt, KEY, key_id, true);
            let message = ReplicationMessage::SyncState(SyncState {
                snapshot_schema: 1,
                version: 7,
                generated_at: 1_700_000_000,
                digest: [0x33u8; 32],
                payload_len: 123,
                reserved: 0,
            });
            let frame = master_session
                .seal_message(Direction::MasterToSlave, 99, 1, &message)
                .unwrap();
            let decoded = slave_session
                .open_message(Direction::MasterToSlave, &frame)
                .unwrap();
            assert_eq!(decoded, message);

            let reply = ReplicationMessage::Chunk(Chunk {
                transfer_id: 55,
                index: 0,
                offset: 0,
                data: b"payload".to_vec(),
            });
            let frame = slave_session
                .seal_message(Direction::SlaveToMaster, 99, 1, &reply)
                .unwrap();
            let decoded = master_session
                .open_message(Direction::SlaveToMaster, &frame)
                .unwrap();
            assert_eq!(decoded, reply);
            assert_eq!(master_session.settings(), settings(security, encrypt));
        }
    }

    #[test]
    fn handshake_rejects_bad_key_bad_key_id_mode_mismatch_and_ip() {
        let key_settings = settings(SecurityMode::Key, true);
        let master =
            MasterHandshake::with_values(key_settings, "master", "kid", 5, [1u8; 32]).unwrap();
        let (_, challenge) = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            key_settings,
            "kid",
            Some(KEY),
            true,
            [2u8; 32],
        )
        .unwrap();
        let error = master
            .process_challenge(&challenge, Some(b"wrong-key-0000000000000000"), None)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthFailed);

        // Mauvais key_id configuré sur l'esclave.
        let error = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            key_settings,
            "other-kid",
            Some(KEY),
            true,
            [2u8; 32],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecurityMismatch);

        // Mode différent.
        let other_mode = settings(SecurityMode::Key, false);
        let error = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            other_mode,
            "kid",
            Some(KEY),
            true,
            [2u8; 32],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecurityMismatch);

        // IP refusée.
        let ip_settings = settings(SecurityMode::Both, true);
        let ip_master =
            MasterHandshake::with_values(ip_settings, "master", "kid", 5, [1u8; 32]).unwrap();
        let error = SlaveHandshake::respond(
            &ip_master.hello(),
            5,
            "slave",
            ip_settings,
            "kid",
            Some(KEY),
            false,
            [2u8; 32],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ForbiddenPeer);

        // Preuve client invalide.
        let (state, _) = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            key_settings,
            "kid",
            Some(KEY),
            true,
            [2u8; 32],
        )
        .unwrap();
        let error = state
            .verify_auth(&Auth {
                client_proof: [9u8; 32],
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthFailed);
    }

    #[test]
    fn handshake_validates_ip_mode_proofs_and_expected_slave_id() {
        let ip_settings = settings(SecurityMode::Ip, false);
        let master = MasterHandshake::with_values(ip_settings, "master", "", 5, [1u8; 32]).unwrap();
        let (state, mut challenge) = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            ip_settings,
            "",
            None,
            true,
            [2u8; 32],
        )
        .unwrap();
        assert_eq!(challenge.server_proof, ZERO_PROOF);
        let (auth, _) = master.process_challenge(&challenge, None, None).unwrap();
        assert_eq!(auth.client_proof, ZERO_PROOF);
        assert!(state.verify_auth(&auth).is_ok());

        // slave_id inattendu côté maître.
        challenge.server_proof = ZERO_PROOF;
        assert!(master
            .process_challenge(&challenge, None, Some("other"))
            .is_err());

        // IP obligatoire en mode Ip.
        let error = SlaveHandshake::respond(
            &master.hello(),
            5,
            "slave",
            ip_settings,
            "",
            None,
            false,
            [2u8; 32],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ForbiddenPeer);
    }

    #[test]
    fn hmac_session_detects_tampering_and_wrong_direction() {
        let (master_session, slave_session) =
            complete_handshake(SecurityMode::Key, false, KEY, "", true);
        let message = ReplicationMessage::Commit(Commit {
            transfer_id: 42,
            digest: [0x44u8; 32],
        });
        let frame = master_session
            .seal_message(Direction::MasterToSlave, 1, 1, &message)
            .unwrap();
        assert_eq!(frame.flags, FLAG_AUTHENTICATED);
        assert_eq!(frame.tag.len(), 32);

        let mut tampered_body = frame.clone();
        tampered_body.body[0] ^= 0xff;
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &tampered_body)
                .unwrap_err()
                .code,
            ErrorCode::AuthFailed
        );
        let mut tampered_tag = frame.clone();
        tampered_tag.tag[0] ^= 0xff;
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &tampered_tag)
                .unwrap_err()
                .code,
            ErrorCode::AuthFailed
        );
        let mut tampered_header = frame.clone();
        tampered_header.seq = 2;
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &tampered_header)
                .unwrap_err()
                .code,
            ErrorCode::AuthFailed
        );
        // Mauvaise direction : la clé s2m est différente de m2s.
        assert_eq!(
            slave_session
                .open(Direction::SlaveToMaster, &frame)
                .unwrap_err()
                .code,
            ErrorCode::AuthFailed
        );
    }

    #[test]
    fn aead_session_encrypts_and_detects_tampering() {
        let (master_session, slave_session) =
            complete_handshake(SecurityMode::Both, true, KEY, "", true);
        let message = ReplicationMessage::Commit(Commit {
            transfer_id: 42,
            digest: [0x44u8; 32],
        });
        let frame = master_session
            .seal_message(Direction::MasterToSlave, 7, 1, &message)
            .unwrap();
        assert_eq!(frame.flags, FLAG_ENCRYPTED | FLAG_AUTHENTICATED);
        assert_eq!(frame.tag.len(), 16);
        assert_ne!(frame.body, message.encode_body().unwrap());
        let decoded = slave_session
            .open_message(Direction::MasterToSlave, &frame)
            .unwrap();
        assert_eq!(decoded, message);

        // Deux chiffrements du même contenu avec des seq différentes.
        let frame2 = master_session
            .seal_message(Direction::MasterToSlave, 7, 2, &message)
            .unwrap();
        assert_ne!(frame.body, frame2.body);

        for mutate in [0usize, 1] {
            let mut bad = frame.clone();
            if mutate == 0 {
                bad.body[0] ^= 0xff;
            } else {
                bad.tag[0] ^= 0xff;
            }
            assert_eq!(
                slave_session
                    .open(Direction::MasterToSlave, &bad)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthFailed
            );
        }
        let mut bad_seq = frame.clone();
        bad_seq.seq = 3;
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &bad_seq)
                .unwrap_err()
                .code,
            ErrorCode::AuthFailed
        );
        let mut bad_flags = frame.clone();
        bad_flags.flags = FLAG_AUTHENTICATED;
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &bad_flags)
                .unwrap_err()
                .code,
            ErrorCode::MalformedFrame
        );
    }

    #[test]
    fn ip_mode_is_plaintext_and_rejects_unexpected_flags() {
        let (master_session, slave_session) =
            complete_handshake(SecurityMode::Ip, false, KEY, "", true);
        let message = ReplicationMessage::Error(ProtocolErrorMessage::new(ErrorCode::Busy, "busy"));
        let frame = master_session
            .seal_message(Direction::MasterToSlave, 3, 1, &message)
            .unwrap();
        assert_eq!(frame.flags, 0);
        assert!(frame.tag.is_empty());
        assert_eq!(
            slave_session
                .open_message(Direction::MasterToSlave, &frame)
                .unwrap(),
            message
        );

        let mut bad = frame.clone();
        bad.flags = FLAG_AUTHENTICATED;
        bad.tag = vec![0u8; 32];
        assert_eq!(
            slave_session
                .open(Direction::MasterToSlave, &bad)
                .unwrap_err()
                .code,
            ErrorCode::MalformedFrame
        );
    }

    #[test]
    fn sealed_frame_roundtrips_through_wire_codec() {
        let (master_session, slave_session) =
            complete_handshake(SecurityMode::Key, true, KEY, "k1", true);
        let message = ReplicationMessage::AuthOk;
        let frame = master_session
            .seal_message(Direction::MasterToSlave, 123, 9, &message)
            .unwrap();
        let wire = frame.encode().unwrap();
        assert_eq!(
            wire.len(),
            FRAME_HEADER_LEN + frame.body.len() + frame.tag.len()
        );
        let parsed = Frame::parse(&wire).unwrap();
        let decoded = slave_session
            .open_message(Direction::MasterToSlave, &parsed)
            .unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn debug_output_does_not_leak_secret_key_material() {
        let (session, _) = complete_handshake(SecurityMode::Key, true, KEY, "", true);
        let debug = format!("{:?}", session);
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("0123456789"));
        let keys = SessionKeys::derive(KEY, 1, &[0u8; 32], &[0u8; 32]).unwrap();
        let debug = format!("{:?}", keys);
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("0123456789"));
    }
}
