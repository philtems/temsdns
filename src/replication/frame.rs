//! Trame binaire `TMR1` : enveloppe commune à tous les messages de
//! réplication (`SPEC_REPLICATION.md` §4.3).

use std::fmt;

use super::protocol::{ErrorCode, MessageType, ProtocolError, PROTOCOL_VERSION};

pub const FRAME_MAGIC: [u8; 4] = *b"TMR1";
pub const FRAME_HEADER_LEN: usize = 24;
pub const MAX_FRAME_BYTES: usize = 32_768;
pub const FLAG_ENCRYPTED: u8 = 0x01;
pub const FLAG_AUTHENTICATED: u8 = 0x02;
const FLAG_RESERVED_MASK: u8 = !(FLAG_ENCRYPTED | FLAG_AUTHENTICATED);
pub const HMAC_TAG_LEN: usize = 32;
pub const AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    InvalidVersion(u16),
    Malformed(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::InvalidVersion(version) => {
                write!(formatter, "Unsupported TMR1 frame version: {}", version)
            }
            FrameError::Malformed(message) => {
                write!(formatter, "Malformed TMR1 frame: {}", message)
            }
        }
    }
}

impl std::error::Error for FrameError {}

impl From<FrameError> for ProtocolError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::InvalidVersion(_) => {
                ProtocolError::new(ErrorCode::InvalidVersion, error.to_string())
            }
            FrameError::Malformed(_) => {
                ProtocolError::new(ErrorCode::MalformedFrame, error.to_string())
            }
        }
    }
}

/// Trame `TMR1` décodée ou à encoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub msg_type: u8,
    pub flags: u8,
    pub session_id: u64,
    pub seq: u32,
    pub body: Vec<u8>,
    pub tag: Vec<u8>,
}

impl Frame {
    pub fn new(
        msg_type: MessageType,
        flags: u8,
        session_id: u64,
        seq: u32,
        body: Vec<u8>,
        tag: Vec<u8>,
    ) -> Result<Self, FrameError> {
        let frame = Frame {
            msg_type: msg_type.as_u8(),
            flags,
            session_id,
            seq,
            body,
            tag,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Construit l'en-tête de 24 octets utilisé pour le MAC/AAD et l'encodage.
    pub fn header_bytes(&self) -> Result<[u8; FRAME_HEADER_LEN], FrameError> {
        build_header(
            self.msg_type,
            self.flags,
            self.session_id,
            self.seq,
            self.body.len(),
        )
    }

    /// Construit un en-tête de 24 octets à partir de ses champs, sans
    /// construire la trame complète (utilisé pour le MAC/AAD).
    pub fn header_bytes_for(
        msg_type: MessageType,
        flags: u8,
        session_id: u64,
        seq: u32,
        body_len: usize,
    ) -> Result<[u8; FRAME_HEADER_LEN], FrameError> {
        if flags & FLAG_RESERVED_MASK != 0 {
            return Err(FrameError::Malformed(format!(
                "Reserved flag bits set: 0x{:02x}",
                flags
            )));
        }
        expected_tag_len(flags)?;
        build_header(msg_type.as_u8(), flags, session_id, seq, body_len)
    }

    fn validate(&self) -> Result<(), FrameError> {
        if self.flags & FLAG_RESERVED_MASK != 0 {
            return Err(FrameError::Malformed(format!(
                "Reserved flag bits set: 0x{:02x}",
                self.flags
            )));
        }
        let expected_tag_len = expected_tag_len(self.flags)?;
        if self.tag.len() != expected_tag_len {
            return Err(FrameError::Malformed(format!(
                "Invalid tag length {} for flags 0x{:02x} (expected {})",
                self.tag.len(),
                self.flags,
                expected_tag_len
            )));
        }
        if self.body.len() > u32::MAX as usize {
            return Err(FrameError::Malformed("Frame body too large".to_string()));
        }
        let total = FRAME_HEADER_LEN
            .checked_add(self.body.len())
            .and_then(|value| value.checked_add(self.tag.len()))
            .ok_or_else(|| FrameError::Malformed("Frame size overflow".to_string()))?;
        if total > MAX_FRAME_BYTES {
            return Err(FrameError::Malformed(format!(
                "Frame size {} exceeds maximum {} bytes",
                total, MAX_FRAME_BYTES
            )));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        self.validate()?;
        let header = self.header_bytes()?;
        let mut buffer = Vec::with_capacity(FRAME_HEADER_LEN + self.body.len() + self.tag.len());
        buffer.extend_from_slice(&header);
        buffer.extend_from_slice(&self.body);
        buffer.extend_from_slice(&self.tag);
        Ok(buffer)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(FrameError::Malformed(format!(
                "Truncated header ({} bytes, need {})",
                bytes.len(),
                FRAME_HEADER_LEN
            )));
        }
        if bytes[0..4] != FRAME_MAGIC {
            return Err(FrameError::Malformed("Invalid TMR1 magic".to_string()));
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != PROTOCOL_VERSION {
            return Err(FrameError::InvalidVersion(version));
        }
        let msg_type = bytes[6];
        let flags = bytes[7];
        if flags & FLAG_RESERVED_MASK != 0 {
            return Err(FrameError::Malformed(format!(
                "Reserved flag bits set: 0x{:02x}",
                flags
            )));
        }
        let tag_len = expected_tag_len(flags)?;
        let mut session_array = [0u8; 8];
        session_array.copy_from_slice(&bytes[8..16]);
        let session_id = u64::from_be_bytes(session_array);
        let mut seq_array = [0u8; 4];
        seq_array.copy_from_slice(&bytes[16..20]);
        let seq = u32::from_be_bytes(seq_array);
        let mut len_array = [0u8; 4];
        len_array.copy_from_slice(&bytes[20..24]);
        let body_len_u32 = u32::from_be_bytes(len_array);
        let body_len = usize::try_from(body_len_u32)
            .map_err(|_| FrameError::Malformed("Body length does not fit usize".to_string()))?;
        let total = FRAME_HEADER_LEN
            .checked_add(body_len)
            .and_then(|value| value.checked_add(tag_len))
            .ok_or_else(|| FrameError::Malformed("Frame length overflow".to_string()))?;
        if total > MAX_FRAME_BYTES {
            return Err(FrameError::Malformed(format!(
                "Frame size {} exceeds maximum {} bytes",
                total, MAX_FRAME_BYTES
            )));
        }
        if bytes.len() < total {
            return Err(FrameError::Malformed(format!(
                "Truncated frame (have {} bytes, need {})",
                bytes.len(),
                total
            )));
        }
        if bytes.len() > total {
            return Err(FrameError::Malformed(format!(
                "Trailing bytes after frame: {}",
                bytes.len() - total
            )));
        }
        let body_start = FRAME_HEADER_LEN;
        let body_end = body_start + body_len;
        let body = bytes[body_start..body_end].to_vec();
        let tag = bytes[body_end..total].to_vec();
        Ok(Frame {
            msg_type,
            flags,
            session_id,
            seq,
            body,
            tag,
        })
    }
}

fn expected_tag_len(flags: u8) -> Result<usize, FrameError> {
    let encrypted = flags & FLAG_ENCRYPTED != 0;
    let authenticated = flags & FLAG_AUTHENTICATED != 0;
    match (encrypted, authenticated) {
        (false, false) => Ok(0),
        (false, true) => Ok(HMAC_TAG_LEN),
        (true, true) => Ok(AEAD_TAG_LEN),
        (true, false) => Err(FrameError::Malformed(
            "ENCRYPTED flag requires AUTHENTICATED flag".to_string(),
        )),
    }
}

fn build_header(
    msg_type: u8,
    flags: u8,
    session_id: u64,
    seq: u32,
    body_len: usize,
) -> Result<[u8; FRAME_HEADER_LEN], FrameError> {
    let body_len = u32::try_from(body_len)
        .map_err(|_| FrameError::Malformed("Body length exceeds u32".to_string()))?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&FRAME_MAGIC);
    header[4..6].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    header[6] = msg_type;
    header[7] = flags;
    header[8..16].copy_from_slice(&session_id.to_be_bytes());
    header[16..20].copy_from_slice(&seq.to_be_bytes());
    header[20..24].copy_from_slice(&body_len.to_be_bytes());
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::protocol::MessageType;

    #[test]
    fn frame_roundtrip_without_and_with_tags() {
        let cases = [
            (0u8, Vec::new()),
            (FLAG_AUTHENTICATED, vec![0xAAu8; HMAC_TAG_LEN]),
            (
                FLAG_ENCRYPTED | FLAG_AUTHENTICATED,
                vec![0xBBu8; AEAD_TAG_LEN],
            ),
        ];
        for (flags, tag) in cases {
            let frame = Frame::new(
                MessageType::Chunk,
                flags,
                0x1122334455667788,
                42,
                b"body".to_vec(),
                tag,
            )
            .unwrap();
            let encoded = frame.encode().unwrap();
            assert_eq!(&encoded[0..4], &FRAME_MAGIC);
            assert_eq!(u16::from_be_bytes([encoded[4], encoded[5]]), 1);
            assert_eq!(encoded[6], MessageType::Chunk.as_u8());
            assert_eq!(encoded[7], flags);
            assert_eq!(
                u32::from_be_bytes([encoded[20], encoded[21], encoded[22], encoded[23]]),
                4
            );
            assert_eq!(Frame::parse(&encoded).unwrap(), frame);
            assert_eq!(&frame.header_bytes().unwrap()[..], &encoded[..24]);
        }
    }

    #[test]
    fn parse_rejects_bad_version_magic_flags_lengths_and_trailing() {
        let frame = Frame::new(MessageType::Hello, 0, 1, 0, b"abc".to_vec(), Vec::new()).unwrap();
        let encoded = frame.encode().unwrap();

        assert!(matches!(
            Frame::parse(&encoded[..FRAME_HEADER_LEN - 1]),
            Err(FrameError::Malformed(_))
        ));

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            Frame::parse(&bad_magic),
            Err(FrameError::Malformed(_))
        ));

        let mut bad_version = encoded.clone();
        bad_version[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            Frame::parse(&bad_version).unwrap_err(),
            FrameError::InvalidVersion(2)
        );

        let mut reserved_flags = encoded.clone();
        reserved_flags[7] = 0x04;
        assert!(matches!(
            Frame::parse(&reserved_flags),
            Err(FrameError::Malformed(_))
        ));

        let mut encrypted_without_auth = encoded.clone();
        encrypted_without_auth[7] = FLAG_ENCRYPTED;
        assert!(matches!(
            Frame::parse(&encrypted_without_auth),
            Err(FrameError::Malformed(_))
        ));

        let mut truncated = encoded.clone();
        truncated.pop();
        assert!(matches!(
            Frame::parse(&truncated),
            Err(FrameError::Malformed(_))
        ));

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            Frame::parse(&trailing),
            Err(FrameError::Malformed(_))
        ));

        let mut bad_len = encoded;
        bad_len[20..24].copy_from_slice(&100u32.to_be_bytes());
        assert!(matches!(
            Frame::parse(&bad_len),
            Err(FrameError::Malformed(_))
        ));
    }

    #[test]
    fn parse_short_header_is_malformed() {
        for len in 0..FRAME_HEADER_LEN {
            assert!(matches!(
                Frame::parse(&vec![0u8; len]),
                Err(FrameError::Malformed(_))
            ));
        }
    }

    #[test]
    fn encode_checks_tag_length_and_max_frame_size() {
        let wrong_tag = Frame {
            msg_type: 1,
            flags: FLAG_AUTHENTICATED,
            session_id: 1,
            seq: 0,
            body: Vec::new(),
            tag: vec![0u8; 16],
        };
        assert!(wrong_tag.encode().is_err());

        let body_max = MAX_FRAME_BYTES - FRAME_HEADER_LEN;
        let frame =
            Frame::new(MessageType::Chunk, 0, 1, 1, vec![0u8; body_max], Vec::new()).unwrap();
        assert_eq!(frame.encode().unwrap().len(), MAX_FRAME_BYTES);

        let too_big = Frame::new(
            MessageType::Chunk,
            0,
            1,
            1,
            vec![0u8; body_max + 1],
            Vec::new(),
        );
        assert!(too_big.is_err());
    }

    #[test]
    fn frame_error_maps_to_protocol_error_codes() {
        let error = ProtocolError::from(FrameError::InvalidVersion(9));
        assert_eq!(error.code, ErrorCode::InvalidVersion);
        let error = ProtocolError::from(FrameError::Malformed("x".to_string()));
        assert_eq!(error.code, ErrorCode::MalformedFrame);
        assert_eq!(
            Frame::new(MessageType::Hello, 0, 1, 0, vec![], vec![])
                .unwrap()
                .encode()
                .unwrap()[6],
            1
        );
    }
}
