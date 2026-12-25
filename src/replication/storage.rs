//! Persistance locale des snapshots répliqués sur un esclave.
//!
//! Format de fichier `TMST` (voir `SPEC_REPLICATION.md` §8.1) et écriture
//! atomique `fichier temporaire -> fsync -> rename -> fsync répertoire`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use log::{debug, info, warn};

use super::snapshot::{digest_hex, digest_of_payload, SnapshotDigest, StaticSnapshot};
use crate::zones::static_zone::StaticZones;

pub const STORAGE_MAGIC: [u8; 4] = *b"TMST";
pub const STORAGE_FORMAT_VERSION: u16 = 1;
pub const SNAPSHOT_FILE_NAME: &str = "static-snapshot.tmr";
pub const DEFAULT_STORAGE_DIR: &str = "/var/lib/temsdns/replication-slave";

const STORAGE_HEADER_LEN: usize = 4 + 2 + 2 + 8 + 8 + 8 + 32 + 8;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Snapshot persistant complet : métadonnées + payload canonique + vue parsée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSnapshot {
    pub version: u64,
    pub generated_at: u64,
    pub applied_at: u64,
    pub digest: SnapshotDigest,
    pub payload: Vec<u8>,
    pub snapshot: StaticSnapshot,
}

impl StoredSnapshot {
    /// Construit un snapshot stockable à partir d'un snapshot en mémoire.
    pub fn new(
        snapshot: StaticSnapshot,
        version: u64,
        generated_at: u64,
        applied_at: u64,
    ) -> Result<Self, String> {
        if version == 0 {
            return Err("Stored snapshot version must be >= 1".to_string());
        }
        let canonical = snapshot.canonicalized()?;
        let payload = canonical.encode()?;
        let digest = digest_of_payload(&payload);
        Ok(StoredSnapshot {
            version,
            generated_at,
            applied_at,
            digest,
            payload,
            snapshot: canonical,
        })
    }

    /// Construit un snapshot stockable à partir d'un payload `TMZS` déjà
    /// encodé (celui reçu par le protocole de réplication).
    pub fn from_payload(
        payload: Vec<u8>,
        version: u64,
        generated_at: u64,
        applied_at: u64,
    ) -> Result<Self, String> {
        if version == 0 {
            return Err("Stored snapshot version must be >= 1".to_string());
        }
        let snapshot = StaticSnapshot::decode(&payload)?;
        let digest = digest_of_payload(&payload);
        Ok(StoredSnapshot {
            version,
            generated_at,
            applied_at,
            digest,
            payload,
            snapshot,
        })
    }

    /// Sérialise le fichier `TMST` complet.
    pub fn encode_file(&self) -> Result<Vec<u8>, String> {
        if self.version == 0 {
            return Err("Stored snapshot version must be >= 1".to_string());
        }
        if self.payload.len() > u32::MAX as usize {
            return Err("Snapshot payload too large for in-memory storage".to_string());
        }
        let recomputed = digest_of_payload(&self.payload);
        if recomputed != self.digest {
            return Err("Stored snapshot digest does not match its payload".to_string());
        }
        let mut buffer = Vec::with_capacity(STORAGE_HEADER_LEN + self.payload.len());
        buffer.extend_from_slice(&STORAGE_MAGIC);
        write_u16(&mut buffer, STORAGE_FORMAT_VERSION);
        write_u16(&mut buffer, 0);
        write_u64(&mut buffer, self.version);
        write_u64(&mut buffer, self.generated_at);
        write_u64(&mut buffer, self.applied_at);
        buffer.extend_from_slice(&self.digest);
        write_u64(&mut buffer, self.payload.len() as u64);
        buffer.extend_from_slice(&self.payload);
        Ok(buffer)
    }

    /// Décode et valide un fichier `TMST`.
    pub fn decode_file(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < STORAGE_HEADER_LEN {
            return Err(format!(
                "Truncated TMST header ({} bytes, need at least {})",
                bytes.len(),
                STORAGE_HEADER_LEN
            ));
        }
        if bytes[0..4] != STORAGE_MAGIC {
            return Err("Invalid TMST magic".to_string());
        }
        let format_version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if format_version != STORAGE_FORMAT_VERSION {
            return Err(format!(
                "Unsupported TMST format version: {}",
                format_version
            ));
        }
        let reserved = u16::from_be_bytes([bytes[6], bytes[7]]);
        if reserved != 0 {
            return Err(format!("TMST reserved field must be 0 (got {})", reserved));
        }
        let version = read_u64(&bytes[8..16]);
        if version == 0 {
            return Err("Stored snapshot version must be >= 1".to_string());
        }
        let generated_at = read_u64(&bytes[16..24]);
        let applied_at = read_u64(&bytes[24..32]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[32..64]);
        let payload_len_u64 = read_u64(&bytes[64..72]);
        let payload_len = usize::try_from(payload_len_u64)
            .map_err(|_| "TMST payload length does not fit usize".to_string())?;
        let expected_len = STORAGE_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| "TMST payload length overflow".to_string())?;
        if bytes.len() < expected_len {
            return Err(format!(
                "Truncated TMST payload (have {} bytes, need {})",
                bytes.len() - STORAGE_HEADER_LEN,
                payload_len
            ));
        }
        if bytes.len() > expected_len {
            return Err(format!(
                "Trailing bytes after TMST payload: {}",
                bytes.len() - expected_len
            ));
        }
        let payload = &bytes[STORAGE_HEADER_LEN..];
        let recomputed = digest_of_payload(payload);
        if recomputed != digest {
            return Err("TMST digest does not match payload".to_string());
        }
        let snapshot = StaticSnapshot::decode(payload)?;
        Ok(StoredSnapshot {
            version,
            generated_at,
            applied_at,
            digest,
            payload: payload.to_vec(),
            snapshot,
        })
    }

    pub fn metadata_version(&self) -> u64 {
        self.version
    }

    pub fn digest_hex(&self) -> String {
        digest_hex(&self.digest)
    }
}

/// Écrit `data` dans `path` de manière atomique : fichier temporaire dans le
/// même répertoire, `sync_all`, `rename`, puis fsync du répertoire.
pub fn write_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| format!("Invalid storage path without parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Failed to create directory {}: {}", parent.display(), error))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("Invalid storage file name: {}", path.display()))?;

    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let random = rand::random::<u64>();
    let temp_name = format!(
        ".{}.tmp.{}.{}.{}",
        file_name,
        std::process::id(),
        counter,
        random
    );
    let temp_path = parent.join(temp_name);

    let result = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temp_path).map_err(|error| {
            format!(
                "Failed to create temporary file {}: {}",
                temp_path.display(),
                error
            )
        })?;
        file.write_all(data).map_err(|error| {
            format!(
                "Failed to write temporary file {}: {}",
                temp_path.display(),
                error
            )
        })?;
        file.sync_all().map_err(|error| {
            format!(
                "Failed to fsync temporary file {}: {}",
                temp_path.display(),
                error
            )
        })?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|error| {
            format!(
                "Failed to rename {} to {}: {}",
                temp_path.display(),
                path.display(),
                error
            )
        })?;
        Ok(())
    })();

    if let Err(error) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    // fsync du répertoire : best-effort, certains systèmes de fichiers ne le
    // supportent pas.
    match File::open(parent) {
        Ok(directory) => {
            if let Err(error) = directory.sync_all() {
                warn!("Failed to fsync directory {}: {}", parent.display(), error);
            }
        }
        Err(error) => {
            warn!(
                "Failed to open directory {} for fsync: {}",
                parent.display(),
                error
            );
        }
    }
    Ok(())
}

/// Magasin des zones statiques répliquées d'un esclave.
///
/// Il associe un fichier persistant `TMST` à l'ensemble `StaticZones` servi
/// par le serveur. L'application d'un snapshot valide persiste d'abord le
/// nouveau fichier, puis remplace atomiquement les zones en mémoire.
pub struct ReplicaStore {
    storage_dir: PathBuf,
    static_zones: StaticZones,
    current: RwLock<Option<Arc<StoredSnapshot>>>,
    apply_lock: Mutex<()>,
}

impl ReplicaStore {
    /// Ouvre le magasin et charge le dernier snapshot valide s'il existe.
    ///
    /// Un fichier absent ou corrompu n'empêche pas le démarrage : un
    /// avertissement est loggué et l'esclave démarre sans zones statiques
    /// répliquées. Les fichiers temporaires résiduels sont ignorés.
    pub fn open(storage_dir: impl Into<PathBuf>) -> Result<Self, String> {
        let storage_dir = storage_dir.into();
        fs::create_dir_all(&storage_dir).map_err(|error| {
            format!(
                "Failed to create replication storage directory {}: {}",
                storage_dir.display(),
                error
            )
        })?;

        let mut static_zones = StaticZones::default();
        let mut current = None;
        let path = storage_dir.join(SNAPSHOT_FILE_NAME);
        match fs::read(&path) {
            Ok(bytes) => match StoredSnapshot::decode_file(&bytes) {
                Ok(stored) => match StaticZones::from_snapshot(&stored.snapshot) {
                    Ok(zones) => {
                        info!(
                            "Loaded replicated static snapshot v{} (digest {}, {} zone(s), generated_at={}, applied_at={})",
                            stored.version,
                            stored.digest_hex(),
                            stored.snapshot.zone_count(),
                            stored.generated_at,
                            stored.applied_at
                        );
                        static_zones = zones;
                        current = Some(Arc::new(stored));
                    }
                    Err(error) => {
                        warn!(
                            "Ignoring replicated snapshot {}: failed to load static zones: {}",
                            path.display(),
                            error
                        );
                    }
                },
                Err(error) => {
                    warn!(
                        "Ignoring invalid replicated snapshot {}: {}",
                        path.display(),
                        error
                    );
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                debug!(
                    "No replicated static snapshot at {}; starting with no replicated static zones",
                    path.display()
                );
            }
            Err(error) => {
                warn!(
                    "Failed to read replicated snapshot {}: {}; starting with no replicated static zones",
                    path.display(),
                    error
                );
            }
        }

        Ok(ReplicaStore {
            storage_dir,
            static_zones,
            current: RwLock::new(current),
            apply_lock: Mutex::new(()),
        })
    }

    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    pub fn snapshot_file_path(&self) -> PathBuf {
        self.storage_dir.join(SNAPSHOT_FILE_NAME)
    }

    /// Clone de l'ensemble des zones statiques à brancher sur le serveur DNS.
    pub fn static_zones(&self) -> StaticZones {
        self.static_zones.clone()
    }

    /// Snapshot courant chargé ou appliqué (métadonnées + payload + vue).
    pub fn current(&self) -> Option<Arc<StoredSnapshot>> {
        self.current.read().unwrap().clone()
    }

    /// Applique un snapshot en mémoire : validation, écriture atomique sur
    /// disque, remplacement atomique des zones servies, mise à jour de l'état
    /// courant. En cas d'échec, l'ancien snapshot reste servi et stocké.
    pub fn apply(
        &self,
        snapshot: &StaticSnapshot,
        version: u64,
        generated_at: u64,
        applied_at: u64,
    ) -> Result<Arc<StoredSnapshot>, String> {
        let stored = StoredSnapshot::new(snapshot.clone(), version, generated_at, applied_at)?;
        self.install(stored)
    }

    /// Variante recevant directement le payload `TMZS` canonique (chemin
    /// utilisé par le protocole de réplication).
    pub fn apply_payload(
        &self,
        payload: Vec<u8>,
        version: u64,
        generated_at: u64,
        applied_at: u64,
    ) -> Result<Arc<StoredSnapshot>, String> {
        let stored = StoredSnapshot::from_payload(payload, version, generated_at, applied_at)?;
        self.install(stored)
    }

    /// Met à jour les seules métadonnées de publication du snapshot courant
    /// (cas où le maître annonce le même digest avec une version/horodatage
    /// différents). Le payload, le digest et les zones ne changent pas.
    pub fn update_metadata(
        &self,
        version: u64,
        generated_at: u64,
        applied_at: u64,
    ) -> Result<Option<Arc<StoredSnapshot>>, String> {
        if version == 0 {
            return Err("Stored snapshot version must be >= 1".to_string());
        }
        let _guard = self.apply_lock.lock().unwrap();
        let current = match self.current.read().unwrap().clone() {
            Some(current) => current,
            None => return Ok(None),
        };
        let mut updated = (*current).clone();
        updated.version = version;
        updated.generated_at = generated_at;
        updated.applied_at = applied_at;
        let file_bytes = updated.encode_file()?;
        write_file_atomic(&self.snapshot_file_path(), &file_bytes)?;
        let updated = Arc::new(updated);
        *self.current.write().unwrap() = Some(updated.clone());
        Ok(Some(updated))
    }

    fn install(&self, stored: StoredSnapshot) -> Result<Arc<StoredSnapshot>, String> {
        let _guard = self.apply_lock.lock().unwrap();
        if self.static_zones.has_files() {
            return Err(
                "Cannot apply replicated snapshot on a server with local static zone definitions"
                    .to_string(),
            );
        }

        // Valide l'import en mémoire avant toute écriture disque : ainsi, une
        // erreur de conversion ne laisse jamais le disque en avance sur la
        // mémoire.
        StaticZones::from_snapshot(&stored.snapshot)?;
        let file_bytes = stored.encode_file()?;
        write_file_atomic(&self.snapshot_file_path(), &file_bytes)?;

        // Remplacement atomique des zones servies. Cette opération ne peut
        // plus échouer : le snapshot a déjà été validé ci-dessus et aucune
        // définition locale n'existe.
        if let Err(error) = self.static_zones.replace_snapshot(&stored.snapshot) {
            return Err(format!(
                "Snapshot persisted but failed to install in memory: {}",
                error
            ));
        }
        let stored = Arc::new(stored);
        *self.current.write().unwrap() = Some(stored.clone());
        info!(
            "Applied replicated static snapshot v{} (digest {}, {} zone(s), applied_at={})",
            stored.version,
            stored.digest_hex(),
            stored.snapshot.zone_count(),
            stored.applied_at
        );
        Ok(stored)
    }
}

fn write_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn read_u64(bytes: &[u8]) -> u64 {
    let mut array = [0u8; 8];
    array.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(array)
}

#[cfg(test)]
mod tests {
    use super::super::snapshot::{RecordSnapshot, SnapshotRData, ViewSnapshot, ZoneSnapshot};
    use super::*;
    use crate::zones::static_zone::StaticZones;
    use hickory_proto::op::{Message, MessageType, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::net::Ipv4Addr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-replication-{}-{}-{}",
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

    fn sample_snapshot(zone_domain: &str, ip: Ipv4Addr) -> StaticSnapshot {
        StaticSnapshot::new(vec![ZoneSnapshot {
            domain: zone_domain.to_string(),
            views: vec![ViewSnapshot {
                is_default: true,
                label: None,
                default_ttl: 300,
                allow_any: false,
                networks: Vec::new(),
                records: vec![RecordSnapshot {
                    owner: zone_domain.to_string(),
                    ttl: 300,
                    rdata: SnapshotRData::A(ip),
                }],
            }],
        }])
    }

    fn resolve_a(zones: &StaticZones, domain: &str) -> Option<Ipv4Addr> {
        let qname = Name::from_ascii(format!("{}.", domain)).unwrap();
        let mut message = Message::new();
        message
            .set_id(0x1234)
            .set_message_type(MessageType::Query)
            .add_query(Query::query(qname.clone(), RecordType::A));
        let answer = zones.resolve(
            &message,
            &qname,
            domain,
            RecordType::A,
            "198.51.100.10".parse().unwrap(),
        )?;
        answer
            .response
            .answers()
            .iter()
            .find_map(|record| match record.data() {
                Some(RData::A(a)) => Some(a.0),
                _ => None,
            })
    }

    #[test]
    fn stored_snapshot_file_roundtrip() {
        let snapshot = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        let stored = StoredSnapshot::new(snapshot, 7, 1000, 2000).unwrap();
        let bytes = stored.encode_file().unwrap();
        assert_eq!(&bytes[..4], &STORAGE_MAGIC);
        let decoded = StoredSnapshot::decode_file(&bytes).unwrap();
        assert_eq!(decoded, stored);
        assert_eq!(decoded.version, 7);
        assert_eq!(decoded.generated_at, 1000);
        assert_eq!(decoded.applied_at, 2000);
        assert_eq!(decoded.digest, digest_of_payload(&decoded.payload));
        assert_eq!(decoded.digest_hex().len(), 64);
    }

    #[test]
    fn stored_snapshot_rejects_corruption() {
        let snapshot = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        let stored = StoredSnapshot::new(snapshot, 1, 1000, 2000).unwrap();
        let payload = stored.encode_file().unwrap();

        for prefix_len in [0usize, 3, 4, 8, 12, 32, 64, 71, payload.len() - 1] {
            assert!(
                StoredSnapshot::decode_file(&payload[..prefix_len]).is_err(),
                "prefix len {} should fail",
                prefix_len
            );
        }

        let mut bad_magic = payload.clone();
        bad_magic[0] = b'X';
        assert!(StoredSnapshot::decode_file(&bad_magic).is_err());

        let mut bad_format = payload.clone();
        bad_format[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(StoredSnapshot::decode_file(&bad_format).is_err());

        let mut bad_reserved = payload.clone();
        bad_reserved[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(StoredSnapshot::decode_file(&bad_reserved).is_err());

        let mut version_zero = payload.clone();
        version_zero[8..16].copy_from_slice(&0u64.to_be_bytes());
        assert!(StoredSnapshot::decode_file(&version_zero).is_err());

        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(StoredSnapshot::decode_file(&trailing).is_err());

        let mut bad_digest = payload.clone();
        bad_digest[32] ^= 0xff;
        assert!(StoredSnapshot::decode_file(&bad_digest).is_err());

        let mut bad_payload = payload.clone();
        *bad_payload.last_mut().unwrap() ^= 0xff;
        assert!(StoredSnapshot::decode_file(&bad_payload).is_err());

        let mut bad_payload_len = payload.clone();
        bad_payload_len[64..72].copy_from_slice(&(stored.payload.len() as u64 + 1).to_be_bytes());
        assert!(StoredSnapshot::decode_file(&bad_payload_len).is_err());
    }

    #[test]
    fn new_rejects_invalid_snapshot_and_zero_version() {
        let valid = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        assert!(StoredSnapshot::new(valid.clone(), 0, 1, 2).is_err());

        let mut invalid = valid.clone();
        invalid.zones[0].views[0].networks.push(
            super::super::snapshot::SnapshotNetwork::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
        );
        assert!(StoredSnapshot::new(invalid, 1, 1, 2).is_err());
    }

    #[test]
    fn write_file_atomic_writes_and_cleans_temp_file() {
        let dir = temp_dir("atomic-write");
        let path = dir.join("state.txt");
        write_file_atomic(&path, b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        write_file_atomic(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.txt".to_string()]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn write_file_atomic_failure_keeps_existing_target() {
        let dir = temp_dir("atomic-fail");
        let path = dir.join("state.txt");
        write_file_atomic(&path, b"old").unwrap();

        // Le chemin cible devient un répertoire : le rename échoue, l'ancien
        // contenu du répertoire n'est pas modifié et le temporaire est nettoyé.
        let blocker = dir.join("blocker");
        fs::create_dir_all(blocker.join("child")).unwrap();
        fs::write(blocker.join("child").join("marker"), b"keep").unwrap();
        let bad_target = blocker.join("child");
        assert!(write_file_atomic(&bad_target, b"new").is_err());
        assert_eq!(
            fs::read(blocker.join("child").join("marker")).unwrap(),
            b"keep"
        );
        assert_eq!(fs::read(&path).unwrap(), b"old");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn store_starts_empty_and_creates_directory() {
        let dir = temp_dir("store-empty");
        let store = ReplicaStore::open(&dir).unwrap();
        assert!(store.current().is_none());
        assert!(store.static_zones().is_empty());
        assert_eq!(store.snapshot_file_path(), dir.join(SNAPSHOT_FILE_NAME));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_persists_and_reloads_snapshot_on_restart() {
        let dir = temp_dir("store-reload");
        let snapshot = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        {
            let store = ReplicaStore::open(&dir).unwrap();
            let current = store.apply(&snapshot, 7, 1000, 2000).unwrap();
            assert_eq!(current.version, 7);
            assert_eq!(current.generated_at, 1000);
            assert_eq!(current.applied_at, 2000);
            assert_eq!(current.digest, snapshot.digest().unwrap());
            assert_eq!(current.payload, snapshot.encode().unwrap());
            assert!(dir.join(SNAPSHOT_FILE_NAME).is_file());
            assert_eq!(
                resolve_a(&store.static_zones(), "example.test"),
                Some(Ipv4Addr::new(192, 0, 2, 10))
            );
            assert_eq!(store.static_zones().snapshot().unwrap(), snapshot);
        }

        let reopened = ReplicaStore::open(&dir).unwrap();
        let current = reopened.current().unwrap();
        assert_eq!(current.version, 7);
        assert_eq!(current.generated_at, 1000);
        assert_eq!(current.applied_at, 2000);
        assert_eq!(
            resolve_a(&reopened.static_zones(), "example.test"),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        assert_eq!(reopened.static_zones().snapshot().unwrap(), snapshot);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn applying_new_snapshot_removes_absent_zones_and_empty_snapshot_clears_all() {
        let dir = temp_dir("store-remove");
        let store = ReplicaStore::open(&dir).unwrap();
        let first = StaticSnapshot::new(vec![
            ZoneSnapshot {
                domain: "a.test".to_string(),
                views: vec![ViewSnapshot {
                    is_default: true,
                    label: None,
                    default_ttl: 300,
                    allow_any: false,
                    networks: Vec::new(),
                    records: vec![RecordSnapshot {
                        owner: "a.test".to_string(),
                        ttl: 300,
                        rdata: SnapshotRData::A(Ipv4Addr::new(192, 0, 2, 1)),
                    }],
                }],
            },
            ZoneSnapshot {
                domain: "b.test".to_string(),
                views: vec![ViewSnapshot {
                    is_default: true,
                    label: None,
                    default_ttl: 300,
                    allow_any: false,
                    networks: Vec::new(),
                    records: vec![RecordSnapshot {
                        owner: "b.test".to_string(),
                        ttl: 300,
                        rdata: SnapshotRData::A(Ipv4Addr::new(192, 0, 2, 2)),
                    }],
                }],
            },
        ]);
        store.apply(&first, 1, 1000, 1000).unwrap();
        assert_eq!(store.static_zones().len(), 2);
        assert!(resolve_a(&store.static_zones(), "a.test").is_some());
        assert!(resolve_a(&store.static_zones(), "b.test").is_some());

        let second = sample_snapshot("b.test", Ipv4Addr::new(192, 0, 2, 3));
        store.apply(&second, 2, 2000, 2000).unwrap();
        assert_eq!(store.static_zones().len(), 1);
        assert!(resolve_a(&store.static_zones(), "a.test").is_none());
        assert_eq!(
            resolve_a(&store.static_zones(), "b.test"),
            Some(Ipv4Addr::new(192, 0, 2, 3))
        );

        store
            .apply(&StaticSnapshot::empty(), 3, 3000, 3000)
            .unwrap();
        assert!(store.static_zones().is_empty());
        assert!(resolve_a(&store.static_zones(), "b.test").is_none());
        let decoded =
            StoredSnapshot::decode_file(&fs::read(dir.join(SNAPSHOT_FILE_NAME)).unwrap()).unwrap();
        assert_eq!(decoded.version, 3);
        assert_eq!(decoded.snapshot, StaticSnapshot::empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_apply_preserves_previous_snapshot() {
        let dir = temp_dir("store-failure");
        let store = ReplicaStore::open(&dir).unwrap();
        let valid = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        store.apply(&valid, 5, 1000, 2000).unwrap();
        let before = store.current().unwrap();

        let mut invalid = valid.clone();
        invalid.zones[0].views[0].networks.push(
            super::super::snapshot::SnapshotNetwork::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
        );
        assert!(store.apply(&invalid, 6, 3000, 4000).is_err());
        assert!(store.apply_payload(vec![1, 2, 3], 6, 3000, 4000).is_err());

        let after = store.current().unwrap();
        assert_eq!(after.version, 5);
        assert_eq!(after.digest, before.digest);
        assert_eq!(
            resolve_a(&store.static_zones(), "example.test"),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        let on_disk =
            StoredSnapshot::decode_file(&fs::read(store.snapshot_file_path()).unwrap()).unwrap();
        assert_eq!(on_disk.version, 5);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupted_snapshot_is_ignored_at_startup_and_stale_temp_is_ignored() {
        let dir = temp_dir("store-corrupt");
        let snapshot = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        {
            let store = ReplicaStore::open(&dir).unwrap();
            store.apply(&snapshot, 2, 1000, 2000).unwrap();
        }

        // Un fichier temporaire résiduel d'un crash simulé est ignoré.
        fs::write(dir.join(".static-snapshot.tmr.tmp.123.4.5"), b"partial").unwrap();
        {
            let store = ReplicaStore::open(&dir).unwrap();
            assert_eq!(store.current().unwrap().version, 2);
            assert_eq!(
                resolve_a(&store.static_zones(), "example.test"),
                Some(Ipv4Addr::new(192, 0, 2, 10))
            );
        }

        // Le fichier principal corrompu est ignoré : démarrage vide.
        fs::write(dir.join(SNAPSHOT_FILE_NAME), b"not a tmst file").unwrap();
        let store = ReplicaStore::open(&dir).unwrap();
        assert!(store.current().is_none());
        assert!(store.static_zones().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_payload_and_update_metadata_work() {
        let dir = temp_dir("store-payload");
        let snapshot = sample_snapshot("example.test", Ipv4Addr::new(192, 0, 2, 10));
        let payload = snapshot.encode().unwrap();
        {
            let store = ReplicaStore::open(&dir).unwrap();
            let applied = store.apply_payload(payload.clone(), 3, 1000, 1100).unwrap();
            assert_eq!(applied.version, 3);
            assert_eq!(applied.payload, payload);

            let updated = store.update_metadata(9, 5000, 6000).unwrap().unwrap();
            assert_eq!(updated.version, 9);
            assert_eq!(updated.generated_at, 5000);
            assert_eq!(updated.applied_at, 6000);
            assert_eq!(updated.digest, applied.digest);
            assert_eq!(updated.payload, payload);
            assert_eq!(store.static_zones().snapshot().unwrap(), snapshot);
        }

        let reopened = ReplicaStore::open(&dir).unwrap();
        let current = reopened.current().unwrap();
        assert_eq!(current.version, 9);
        assert_eq!(current.generated_at, 5000);
        assert_eq!(current.applied_at, 6000);
        assert_eq!(current.digest, snapshot.digest().unwrap());
        assert_eq!(
            resolve_a(&reopened.static_zones(), "example.test"),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn update_metadata_without_snapshot_returns_none() {
        let dir = temp_dir("store-no-meta");
        let store = ReplicaStore::open(&dir).unwrap();
        assert!(store.update_metadata(2, 1000, 2000).unwrap().is_none());
        assert!(store.current().is_none());
        let _ = fs::remove_dir_all(dir);
    }
}
