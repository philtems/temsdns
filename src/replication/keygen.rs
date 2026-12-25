//! Génération et vérification des clés partagées de réplication.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::auth::constant_time_eq;
use super::snapshot::digest_hex;
use super::storage::write_file_atomic;

pub const DEFAULT_KEY_BYTES: usize = 32;
pub const MIN_RECOMMENDED_KEY_BYTES: usize = 32;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileInspection {
    pub path: PathBuf,
    pub file_bytes: usize,
    pub key_bytes: usize,
    pub fingerprint: [u8; 32],
    pub mode: Option<u32>,
}

impl KeyFileInspection {
    pub fn fingerprint_hex(&self) -> String {
        digest_hex(&self.fingerprint)
    }

    pub fn is_permissive(&self) -> bool {
        self.mode.map(|mode| mode & 0o077 != 0).unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVerification {
    pub files: Vec<KeyFileInspection>,
    pub all_equal: bool,
    pub warnings: Vec<String>,
}

/// Génère 32 octets aléatoires avec le CSPRNG d'OpenSSL.
pub fn generate_key() -> Result<[u8; DEFAULT_KEY_BYTES], String> {
    let mut key = [0u8; DEFAULT_KEY_BYTES];
    openssl::rand::rand_bytes(&mut key).map_err(|error| format!("CSPRNG error: {}", error))?;
    Ok(key)
}

/// Empreinte SHA-256 d'une clé (sans révéler la clé).
pub fn key_fingerprint(key: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(key)
}

/// Même nettoyage que le chargeur de configuration : supprime les espaces et
/// retours de ligne ASCII de début/fin.
pub fn trim_key_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Écrit une clé dans un nouveau fichier en mode `0600` (atomique avec
/// `--force`). Refuse d'écraser un fichier existant sans `force`.
pub fn write_new_key_file(path: &Path, key: &[u8], force: bool) -> Result<(), String> {
    if key.is_empty() {
        return Err("Key must not be empty".to_string());
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            format!(
                "Failed to create key directory {}: {}",
                parent.display(),
                error
            )
        })?;
    }

    if force {
        write_file_atomic(path, key)?;
        set_key_permissions(path)?;
        return Ok(());
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "File already exists: {} (use --force to overwrite)",
                path.display()
            )
        } else {
            format!("Failed to create key file {}: {}", path.display(), error)
        }
    })?;

    let write_result = (|| -> Result<(), String> {
        file.write_all(key)
            .map_err(|error| format!("Failed to write key file {}: {}", path.display(), error))?;
        file.sync_all()
            .map_err(|error| format!("Failed to sync key file {}: {}", path.display(), error))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    set_key_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_key_permissions(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        format!(
            "Failed to set permissions 0600 on key file {}: {}",
            path.display(),
            error
        )
    })
}

#[cfg(not(unix))]
fn set_key_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Inspecte un fichier de clé sans exposer son contenu.
pub fn inspect_key_file(path: &Path) -> Result<KeyFileInspection, String> {
    let raw = fs::read(path)
        .map_err(|error| format!("Failed to read key file {}: {}", path.display(), error))?;
    let effective = trim_key_bytes(&raw);
    if effective.is_empty() {
        return Err(format!("Key file {} is empty", path.display()));
    }
    let mode = file_mode(path);
    Ok(KeyFileInspection {
        path: path.to_path_buf(),
        file_bytes: raw.len(),
        key_bytes: effective.len(),
        fingerprint: key_fingerprint(effective),
        mode,
    })
}

fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|metadata| metadata.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Vérifie que plusieurs fichiers de clé contiennent la même clé effective,
/// et signale les tailles courtes ou permissions trop larges.
pub fn verify_key_files(paths: &[PathBuf]) -> Result<KeyVerification, String> {
    if paths.len() < 2 {
        return Err("At least two key files are required".to_string());
    }
    let mut effective_keys: Vec<Vec<u8>> = Vec::with_capacity(paths.len());
    let mut inspections = Vec::with_capacity(paths.len());
    let mut warnings = Vec::new();

    for path in paths {
        let raw = fs::read(path)
            .map_err(|error| format!("Failed to read key file {}: {}", path.display(), error))?;
        let effective = trim_key_bytes(&raw).to_vec();
        if effective.is_empty() {
            return Err(format!("Key file {} is empty", path.display()));
        }
        if effective.len() < 16 {
            warnings.push(format!(
                "{}: clé courte ({} octets utiles, 32 octets aléatoires recommandés)",
                path.display(),
                effective.len()
            ));
        }
        let mode = file_mode(path);
        let inspection = KeyFileInspection {
            path: path.clone(),
            file_bytes: raw.len(),
            key_bytes: effective.len(),
            fingerprint: key_fingerprint(&effective),
            mode,
        };
        if inspection.is_permissive() {
            warnings.push(format!(
                "{}: permissions trop larges (mode {:04o}, 0600 recommandé)",
                path.display(),
                mode.unwrap_or(0)
            ));
        }
        inspections.push(inspection);
        effective_keys.push(effective);
    }

    let first = &effective_keys[0];
    let all_equal = effective_keys
        .iter()
        .all(|key| constant_time_eq(key, first));
    Ok(KeyVerification {
        files: inspections,
        all_equal,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-keygen-{}-{}-{}",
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

    #[test]
    fn generated_keys_are_random_and_fingerprinted() {
        let key_a = generate_key().unwrap();
        let key_b = generate_key().unwrap();
        assert_eq!(key_a.len(), 32);
        assert_ne!(key_a, [0u8; 32]);
        assert_ne!(key_a, key_b);
        assert_eq!(key_fingerprint(&key_a), key_fingerprint(&key_a));
        assert_ne!(key_fingerprint(&key_a), key_fingerprint(&key_b));
        let hex = digest_hex(&key_fingerprint(&key_a));
        assert_eq!(hex.len(), 64);
    }

    #[test]
    fn trim_key_bytes_matches_config_loader_behavior() {
        assert_eq!(
            trim_key_bytes(b" \t\r\nsecret-key-content\n\r\t "),
            b"secret-key-content"
        );
        assert_eq!(trim_key_bytes(b"secret"), b"secret");
        assert_eq!(trim_key_bytes(b" \r\n\t"), b"");
    }

    #[test]
    fn write_key_file_creates_0600_file_and_refuses_overwrite_without_force() {
        let dir = temp_dir("write");
        let path = dir.join("replication.key");
        let key = [0x5Au8; 32];
        write_new_key_file(&path, &key, false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), key);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(write_new_key_file(&path, &[0x11u8; 32], false).is_err());
        assert_eq!(fs::read(&path).unwrap(), key);

        write_new_key_file(&path, &[0x11u8; 32], true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), vec![0x11u8; 32]);
        assert!(write_new_key_file(&path, &[], true).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn inspect_and_verify_detect_matching_mismatched_and_permissive_files() {
        let dir = temp_dir("verify");
        let key = [0x42u8; 32];
        let path_a = dir.join("a.key");
        let path_b = dir.join("b.key");
        let path_c = dir.join("c.key");
        write_new_key_file(&path_a, &key, false).unwrap();
        // Même clé avec des espaces/retours de ligne autour.
        let mut decorated = b" \n\t".to_vec();
        decorated.extend_from_slice(&key);
        decorated.extend_from_slice(b"\r\n");
        fs::write(&path_b, decorated).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path_b, fs::Permissions::from_mode(0o600)).unwrap();
        write_new_key_file(&path_c, &[0x43u8; 32], false).unwrap();

        let inspection = inspect_key_file(&path_a).unwrap();
        assert_eq!(inspection.path, path_a);
        assert_eq!(inspection.file_bytes, 32);
        assert_eq!(inspection.key_bytes, 32);
        assert_eq!(inspection.fingerprint, key_fingerprint(&key));
        assert_eq!(inspection.fingerprint_hex().len(), 64);
        assert!(!inspection.is_permissive());

        let same = verify_key_files(&[path_a.clone(), path_b.clone()]).unwrap();
        assert!(same.all_equal);
        assert_eq!(same.files.len(), 2);
        assert!(same.warnings.is_empty());
        assert_eq!(same.files[0].fingerprint, same.files[1].fingerprint);

        let different = verify_key_files(&[path_a.clone(), path_c]).unwrap();
        assert!(!different.all_equal);

        #[cfg(unix)]
        {
            fs::set_permissions(&path_b, fs::Permissions::from_mode(0o644)).unwrap();
            let permissive = verify_key_files(&[path_a, path_b]).unwrap();
            assert!(permissive.all_equal);
            assert!(permissive
                .warnings
                .iter()
                .any(|warning| warning.contains("permissions")));
        }

        assert!(verify_key_files(&[dir.join("missing.key")]).is_err());
        assert!(verify_key_files(&[]).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
