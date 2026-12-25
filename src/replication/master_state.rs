//! Fichier d'état persistant du maître (`state-file`, `SPEC_REPLICATION.md`
//! §8.1) : version, digest et horodatage du dernier snapshot publié.

use std::fs;
use std::io;
use std::path::Path;

use super::snapshot::{digest_hex, SnapshotDigest};
use super::storage::write_file_atomic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterPersistedState {
    pub version: u64,
    pub digest: SnapshotDigest,
    pub generated_at: u64,
}

impl MasterPersistedState {
    pub fn encode(&self) -> String {
        format!(
            "version={}\ndigest={}\ngenerated_at={}\n",
            self.version,
            digest_hex(&self.digest),
            self.generated_at
        )
    }

    pub fn decode(content: &str) -> Result<Self, String> {
        if content.len() > 1024 * 1024 {
            return Err("Master state file is unexpectedly large".to_string());
        }
        let mut version = None;
        let mut digest = None;
        let mut generated_at = None;
        for (index, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| {
                format!(
                    "Invalid master state line {} (missing '='): {}",
                    index + 1,
                    line
                )
            })?;
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "version" => {
                    if version.is_some() {
                        return Err("Duplicate 'version' in master state file".to_string());
                    }
                    let parsed = value
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid version in master state: {}", value))?;
                    if parsed == 0 {
                        return Err("Master state version must be >= 1".to_string());
                    }
                    version = Some(parsed);
                }
                "digest" => {
                    if digest.is_some() {
                        return Err("Duplicate 'digest' in master state file".to_string());
                    }
                    digest = Some(parse_digest_hex(value)?);
                }
                "generated_at" => {
                    if generated_at.is_some() {
                        return Err("Duplicate 'generated_at' in master state file".to_string());
                    }
                    let parsed = value
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid generated_at in master state: {}", value))?;
                    generated_at = Some(parsed);
                }
                other => {
                    return Err(format!(
                        "Unknown key '{}' in master state file at line {}",
                        other,
                        index + 1
                    ));
                }
            }
        }
        let version =
            version.ok_or_else(|| "Missing 'version' in master state file".to_string())?;
        let digest = digest.ok_or_else(|| "Missing 'digest' in master state file".to_string())?;
        let generated_at = generated_at
            .ok_or_else(|| "Missing 'generated_at' in master state file".to_string())?;
        Ok(MasterPersistedState {
            version,
            digest,
            generated_at,
        })
    }
}

fn parse_digest_hex(value: &str) -> Result<SnapshotDigest, String> {
    if value.len() != 64 {
        return Err(format!(
            "Invalid digest length {} in master state (expected 64 hex chars)",
            value.len()
        ));
    }
    let bytes = value.as_bytes();
    let mut digest = [0u8; 32];
    for (index, chunk) in bytes.chunks_exact(2).enumerate() {
        if !chunk[0].is_ascii_hexdigit() || !chunk[1].is_ascii_hexdigit() {
            return Err("Invalid hex digit in master state digest".to_string());
        }
        let high = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit in master state digest".to_string())?
            as u8;
        let low = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit in master state digest".to_string())?
            as u8;
        digest[index] = (high << 4) | low;
    }
    Ok(digest)
}

/// Lit le fichier d'état du maître. Retourne `Ok(None)` si le fichier est
/// absent ; une erreur s'il est illisible ou invalide.
pub fn load_master_state(path: &Path) -> Result<Option<MasterPersistedState>, String> {
    match fs::read_to_string(path) {
        Ok(content) => MasterPersistedState::decode(&content).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "Failed to read master state file {}: {}",
            path.display(),
            error
        )),
    }
}

/// Persiste atomiquement le fichier d'état du maître.
pub fn save_master_state(path: &Path, state: &MasterPersistedState) -> Result<(), String> {
    if state.version == 0 {
        return Err("Master state version must be >= 1".to_string());
    }
    write_file_atomic(path, state.encode().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-master-state-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample_state() -> MasterPersistedState {
        let mut digest = [0u8; 32];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = index as u8;
        }
        MasterPersistedState {
            version: 42,
            digest,
            generated_at: 1_700_000_000,
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let state = sample_state();
        let encoded = state.encode();
        assert!(encoded.contains("version=42\n"));
        assert!(encoded.contains("generated_at=1700000000\n"));
        assert!(encoded.contains(&format!("digest={}\n", digest_hex(&state.digest))));
        let decoded = MasterPersistedState::decode(&encoded).unwrap();
        assert_eq!(decoded, state);
    }

    #[test]
    fn decode_accepts_comments_blank_lines_and_uppercase_hex() {
        let state = sample_state();
        let content = format!(
            "# comment\n\n; other comment\n version = 42 \nDigest = {}\nGenerated_At=1700000000\n",
            digest_hex(&state.digest).to_uppercase()
        );
        assert_eq!(MasterPersistedState::decode(&content).unwrap(), state);
    }

    #[test]
    fn decode_rejects_invalid_content() {
        let base = sample_state().encode();
        assert!(MasterPersistedState::decode("").is_err());
        assert!(MasterPersistedState::decode("version=42\n").is_err());
        assert!(MasterPersistedState::decode("version=0\n").is_err());
        assert!(MasterPersistedState::decode("version=abc\n").is_err());
        assert!(MasterPersistedState::decode("unknown=1\n").is_err());
        assert!(MasterPersistedState::decode(&format!("{}\n{}", base, base)).is_err());

        let short_digest = "version=1\ndigest=abcd\ngenerated_at=1\n";
        assert!(MasterPersistedState::decode(short_digest).is_err());
        let bad_hex = format!("version=1\ndigest={}\ngenerated_at=1\n", "z".repeat(64));
        assert!(MasterPersistedState::decode(&bad_hex).is_err());
        let bad_line = "not a key value line\nversion=1\ndigest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\ngenerated_at=1\n";
        assert!(MasterPersistedState::decode(bad_line).is_err());
    }

    #[test]
    fn load_and_save_roundtrip_and_missing_file() {
        let dir = temp_dir("load-save");
        let path = dir.join("replication-master.state");
        assert_eq!(load_master_state(&path).unwrap(), None);

        let state = sample_state();
        save_master_state(&path, &state).unwrap();
        assert_eq!(load_master_state(&path).unwrap(), Some(state.clone()));

        fs::write(&path, "corrupted").unwrap();
        assert!(load_master_state(&path).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_rejects_zero_version() {
        let dir = temp_dir("zero-version");
        let path = dir.join("state");
        let mut state = sample_state();
        state.version = 0;
        assert!(save_master_state(&path, &state).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
