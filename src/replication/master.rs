//! Côté maître : détection des changements, publication de version, état
//! persistant, planification et orchestration des synchronisations.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use log::{error, info, warn};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::master_client::{sync_with_peer, MasterSyncOutcome};
use super::master_state::{load_master_state, save_master_state, MasterPersistedState};
use super::protocol::SecuritySettings;
use super::publication::{PublishedSnapshot, SnapshotPublication};
use super::snapshot::digest_of_payload;
use crate::zones::static_zone::StaticZones;

#[derive(Clone)]
pub struct MasterPeer {
    pub name: String,
    pub address: SocketAddr,
    pub security: SecuritySettings,
    pub key_id: String,
    pub key: Option<Vec<u8>>,
    pub expected_slave_id: Option<String>,
}

impl fmt::Debug for MasterPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MasterPeer")
            .field("name", &self.name)
            .field("address", &self.address)
            .field("security", &self.security)
            .field("key_id", &self.key_id)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("expected_slave_id", &self.expected_slave_id)
            .finish()
    }
}

impl MasterPeer {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Replication peer name must not be empty".to_string());
        }
        self.security.validate()?;
        if self.key_id.len() > 64 {
            return Err(format!(
                "Replication peer {} key_id exceeds 64 bytes",
                self.name
            ));
        }
        if let Some(expected) = &self.expected_slave_id {
            if expected.is_empty() || expected.len() > 64 {
                return Err(format!(
                    "Replication peer {} expected_slave_id must be 1..=64 bytes",
                    self.name
                ));
            }
        }
        if self.security.uses_key() {
            let has_key = self
                .key
                .as_ref()
                .map(|key| !key.is_empty())
                .unwrap_or(false);
            if !has_key {
                return Err(format!(
                    "Replication peer {} requires a non-empty shared key for security={:?}",
                    self.name, self.security.security
                ));
            }
        } else {
            if self
                .key
                .as_ref()
                .map(|key| !key.is_empty())
                .unwrap_or(false)
            {
                return Err(format!(
                    "Replication peer {} must not define a key with security=ip",
                    self.name
                ));
            }
            if !self.key_id.is_empty() {
                return Err(format!(
                    "Replication peer {} must have an empty key_id with security=ip",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MasterConfig {
    pub verify_minutes: u64,
    pub propagate_delay_minutes: u64,
    pub state_file: PathBuf,
    pub master_id: String,
    pub peers: Vec<MasterPeer>,
}

impl MasterConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.master_id.is_empty() || self.master_id.len() > 64 {
            return Err("master_id must be 1..=64 bytes".to_string());
        }
        if self.state_file.as_os_str().is_empty() {
            return Err("Master replication state_file must not be empty".to_string());
        }
        let mut names = HashSet::new();
        for peer in &self.peers {
            peer.validate()?;
            if !names.insert(peer.name.as_str()) {
                return Err(format!("Duplicate replication peer name: {}", peer.name));
            }
        }
        Ok(())
    }
}

struct MasterRuntimeState {
    published: PublishedSnapshot,
    pending_deadline: Option<Instant>,
}

/// Service maître de réplication.
pub struct MasterReplicator {
    config: MasterConfig,
    static_zones: StaticZones,
    state: Mutex<MasterRuntimeState>,
    notify: Notify,
}

impl fmt::Debug for MasterReplicator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap();
        formatter
            .debug_struct("MasterReplicator")
            .field("config", &self.config)
            .field("published_version", &state.published.version)
            .field(
                "published_digest",
                &super::snapshot::digest_hex(&state.published.digest),
            )
            .field("pending_deadline", &state.pending_deadline)
            .finish()
    }
}

impl MasterReplicator {
    /// Charge l'état persistant et publie le snapshot courant si nécessaire.
    pub fn new(config: MasterConfig, static_zones: StaticZones) -> Result<Self, String> {
        config.validate()?;
        for peer in &config.peers {
            if peer.security.uses_key() {
                if let Some(key) = &peer.key {
                    if key.len() < 16 {
                        warn!(
                            "Replication peer {} uses a shared key shorter than 16 bytes",
                            peer.name
                        );
                    }
                }
            }
        }

        let snapshot = static_zones.snapshot()?;
        let payload = snapshot.encode()?;
        let digest = digest_of_payload(&payload);
        let zone_count = u32::try_from(snapshot.zone_count())
            .map_err(|_| "Too many static zones in master snapshot".to_string())?;

        let persisted = match load_master_state(&config.state_file) {
            Ok(state) => state,
            Err(error) => {
                warn!(
                    "Invalid replication master state file {}: {}; starting from fresh state",
                    config.state_file.display(),
                    error
                );
                None
            }
        };

        let now = unix_now();
        let (version, generated_at, needs_save) = match persisted {
            Some(state) if state.digest == digest => {
                info!(
                    "Loaded replication master state v{} (digest {})",
                    state.version,
                    super::snapshot::digest_hex(&state.digest)
                );
                (state.version, state.generated_at, false)
            }
            Some(state) => {
                let publication = SnapshotPublication::publish(
                    Some(&SnapshotPublication {
                        version: state.version,
                        digest: state.digest,
                        generated_at: state.generated_at,
                    }),
                    digest,
                    now,
                )?
                .ok_or_else(|| "Digest changed but no new version was produced".to_string())?;
                info!(
                    "Static zones differ from persisted master snapshot; publishing v{} (digest {})",
                    publication.version,
                    super::snapshot::digest_hex(&publication.digest)
                );
                (publication.version, publication.generated_at, true)
            }
            None => {
                let publication = SnapshotPublication::publish(None, digest, now)?
                    .ok_or_else(|| "Initial publication did not produce a version".to_string())?;
                info!(
                    "Initial replication master snapshot published as v{} (digest {})",
                    publication.version,
                    super::snapshot::digest_hex(&publication.digest)
                );
                (publication.version, publication.generated_at, true)
            }
        };

        let published = PublishedSnapshot {
            version,
            generated_at,
            digest,
            zone_count,
            payload,
        };
        if needs_save {
            let state = MasterPersistedState {
                version: published.version,
                digest: published.digest,
                generated_at: published.generated_at,
            };
            if let Err(error) = save_master_state(&config.state_file, &state) {
                error!(
                    "Failed to persist master replication state {}: {}",
                    config.state_file.display(),
                    error
                );
            }
        }

        Ok(MasterReplicator {
            config,
            static_zones,
            state: Mutex::new(MasterRuntimeState {
                published,
                pending_deadline: None,
            }),
            notify: Notify::new(),
        })
    }

    /// Installe le hook de changement sur `StaticZones`.
    pub fn install_change_hook(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.static_zones.set_change_hook(Some(Arc::new(move || {
            if let Some(replicator) = weak.upgrade() {
                replicator.notify_change();
            }
        })));
    }

    /// Démarre la boucle de planification en tâche Tokio et installe le hook.
    pub fn start(self: &Arc<Self>) -> JoinHandle<()> {
        self.install_change_hook();
        let replicator = Arc::clone(self);
        tokio::spawn(async move {
            replicator.run().await;
        })
    }

    /// Réveille le planificateur pour vérifier les changements.
    pub fn notify_change(&self) {
        self.notify.notify_one();
    }

    pub fn current_publication(&self) -> PublishedSnapshot {
        self.state.lock().unwrap().published.clone()
    }

    pub fn pending_deadline(&self) -> Option<Instant> {
        self.state.lock().unwrap().pending_deadline
    }

    /// Compare le contenu courant de `StaticZones` au snapshot publié.
    ///
    /// Si le digest diffère et qu'aucune propagation n'est déjà programmée,
    /// arme un délai de `propagate_delay_minutes`. Si le contenu revient au
    /// digest publié, annule une propagation en attente.
    pub fn detect_changes(&self, now: Instant) -> Result<bool, String> {
        let snapshot = self.static_zones.snapshot()?;
        let payload = snapshot.encode()?;
        let digest = digest_of_payload(&payload);
        let mut state = self.state.lock().unwrap();
        if digest == state.published.digest {
            if state.pending_deadline.take().is_some() {
                info!("Static zone changes reverted to published snapshot; pending propagation canceled");
            }
            return Ok(false);
        }
        if state.pending_deadline.is_none() {
            let delay = Duration::from_secs(self.config.propagate_delay_minutes.saturating_mul(60));
            state.pending_deadline = Some(now + delay);
            info!(
                "Static zones changed; replication publication scheduled in {} minute(s)",
                self.config.propagate_delay_minutes
            );
        }
        Ok(true)
    }

    /// Publie le snapshot courant si le délai de propagation est échu et si
    /// son digest diffère du snapshot publié.
    pub fn publish_due(&self, now: Instant) -> Result<Option<PublishedSnapshot>, String> {
        let deadline = match self.state.lock().unwrap().pending_deadline {
            Some(deadline) => deadline,
            None => return Ok(None),
        };
        if deadline > now {
            return Ok(None);
        }

        let snapshot_result = (|| -> Result<(u32, Vec<u8>, [u8; 32]), String> {
            let snapshot = self.static_zones.snapshot()?;
            let payload = snapshot.encode()?;
            let digest = digest_of_payload(&payload);
            let zone_count = u32::try_from(snapshot.zone_count())
                .map_err(|_| "Too many static zones in master snapshot".to_string())?;
            Ok((zone_count, payload, digest))
        })();
        let (zone_count, payload, digest) = match snapshot_result {
            Ok(values) => values,
            Err(error) => {
                self.state.lock().unwrap().pending_deadline = None;
                return Err(error);
            }
        };

        let mut state = self.state.lock().unwrap();
        if state.pending_deadline != Some(deadline) {
            return Ok(None);
        }
        if digest == state.published.digest {
            state.pending_deadline = None;
            info!("Pending static zone change no longer differs from published snapshot");
            return Ok(None);
        }
        let previous = SnapshotPublication {
            version: state.published.version,
            digest: state.published.digest,
            generated_at: state.published.generated_at,
        };
        let publication = SnapshotPublication::publish(Some(&previous), digest, unix_now())?
            .ok_or_else(|| "Digest changed but no new version was produced".to_string())?;
        let published = PublishedSnapshot {
            version: publication.version,
            generated_at: publication.generated_at,
            digest: publication.digest,
            zone_count,
            payload,
        };
        state.published = published.clone();
        state.pending_deadline = None;
        drop(state);

        let persisted = MasterPersistedState {
            version: published.version,
            digest: published.digest,
            generated_at: published.generated_at,
        };
        if let Err(error) = save_master_state(&self.config.state_file, &persisted) {
            error!(
                "Failed to persist master replication state {}: {}",
                self.config.state_file.display(),
                error
            );
        }
        info!(
            "Published static snapshot v{} (digest {}, {} zone(s))",
            published.version,
            super::snapshot::digest_hex(&published.digest),
            published.zone_count
        );
        Ok(Some(published))
    }

    /// Synchronise le snapshot publié courant vers tous les pairs, en
    /// séquentiel, sans interrompre les autres pairs en cas d'échec.
    pub async fn sync_all_peers(&self) {
        let snapshot = self.current_publication();
        for peer in &self.config.peers {
            match sync_with_peer(peer, &self.config.master_id, &snapshot).await {
                Ok(MasterSyncOutcome::UpToDate { slave_version, .. }) => {
                    info!(
                        "Replication to {} ({}): up to date (slave v{})",
                        peer.name, peer.address, slave_version
                    );
                }
                Ok(MasterSyncOutcome::Updated {
                    slave_version,
                    zone_count,
                }) => {
                    info!(
                        "Replication to {} ({}): snapshot v{} applied ({} zone(s))",
                        peer.name, peer.address, slave_version, zone_count
                    );
                }
                Err(error) => {
                    warn!(
                        "Replication to {} ({}) failed: {}",
                        peer.name, peer.address, error
                    );
                }
            }
        }
    }

    async fn run(&self) {
        info!(
            "Replication master scheduler started (verify={} min, propagation delay={} min, {} peer(s))",
            self.config.verify_minutes,
            self.config.propagate_delay_minutes,
            self.config.peers.len()
        );

        // Vérification/synchronisation initiale immédiate.
        self.sync_all_peers().await;

        let verify_period = if self.config.verify_minutes > 0 {
            Some(Duration::from_secs(
                self.config.verify_minutes.saturating_mul(60),
            ))
        } else {
            None
        };
        let mut next_verify = verify_period.map(|period| Instant::now() + period);

        loop {
            let now = Instant::now();

            if let Some(deadline) = self.pending_deadline() {
                if deadline <= now {
                    match self.publish_due(now) {
                        Ok(Some(_)) => {
                            self.sync_all_peers().await;
                        }
                        Ok(None) => {}
                        Err(error) => {
                            error!("Failed to publish static snapshot: {}", error);
                        }
                    }
                    continue;
                }
            }

            if let Some(verify_at) = next_verify {
                if now >= verify_at {
                    next_verify = verify_period.map(|period| Instant::now() + period);
                    if let Err(error) = self.detect_changes(now) {
                        error!("Failed to detect static zone changes: {}", error);
                    }
                    if let Some(deadline) = self.pending_deadline() {
                        if deadline <= Instant::now() {
                            continue;
                        }
                    }
                    self.sync_all_peers().await;
                    continue;
                }
            }

            let pending = self.pending_deadline();
            let wake_at = match (pending, next_verify) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            match wake_at {
                Some(instant) => {
                    let deadline = tokio::time::Instant::from_std(instant);
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => {}
                        _ = self.notify.notified() => {
                            if let Err(error) = self.detect_changes(Instant::now()) {
                                error!("Failed to detect static zone changes: {}", error);
                            }
                        }
                    }
                }
                None => {
                    self.notify.notified().await;
                    if let Err(error) = self.detect_changes(Instant::now()) {
                        error!("Failed to detect static zone changes: {}", error);
                    }
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::server::DNSBLServer;
    use crate::dns::transport::run_tcp;
    use crate::logging::QueryLogger;
    use crate::replication::master_state::load_master_state;
    use crate::replication::protocol::SecurityMode;
    use crate::replication::slave::{parse_allowed_master, SlaveConfig, SlaveReplicationService};
    use crate::replication::storage::ReplicaStore;
    use crate::security::access_control::AccessControl;
    use crate::security::whitelist::Whitelist;
    use crate::zones::static_zone::StaticZoneConfig;
    use std::collections::HashMap;
    use std::fs;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-master-{}-{}-{}",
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

    fn config(state_file: PathBuf, verify: u64, delay: u64) -> MasterConfig {
        MasterConfig {
            verify_minutes: verify,
            propagate_delay_minutes: delay,
            state_file,
            master_id: "master.example".to_string(),
            peers: Vec::new(),
        }
    }

    fn load_zones(file: &str) -> StaticZones {
        StaticZones::load(vec![StaticZoneConfig {
            domain: "static.example".to_string(),
            file: file.to_string(),
            ttl: 300,
            clients: Vec::new(),
            client_files: Vec::new(),
            allow_any: false,
            view: None,
        }])
        .unwrap()
    }

    fn ipv4_settings() -> SecuritySettings {
        SecuritySettings {
            security: SecurityMode::Ip,
            encrypt: false,
        }
    }

    #[test]
    fn initial_publication_persists_state_and_reuses_it() {
        let dir = temp_dir("initial");
        let zone_file = dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());
        let state_file = dir.join("master.state");
        let cfg = config(state_file.clone(), 5, 1);

        let master = MasterReplicator::new(cfg.clone(), zones.clone()).unwrap();
        let published = master.current_publication();
        assert_eq!(published.version, 1);
        assert_eq!(published.zone_count, 1);
        assert_eq!(published.digest, zones.snapshot_digest().unwrap());
        assert_eq!(
            published.payload,
            zones.snapshot().unwrap().encode().unwrap()
        );
        assert!(published.generated_at > 0);
        let saved = load_master_state(&state_file).unwrap().unwrap();
        assert_eq!(saved.version, 1);
        assert_eq!(saved.digest, published.digest);
        assert_eq!(saved.generated_at, published.generated_at);

        // Un redémarrage avec le même contenu réutilise version et horodatage.
        let reopened = MasterReplicator::new(cfg, zones).unwrap();
        let reopened_pub = reopened.current_publication();
        assert_eq!(reopened_pub.version, 1);
        assert_eq!(reopened_pub.generated_at, published.generated_at);
        assert_eq!(reopened_pub.digest, published.digest);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn startup_with_different_or_invalid_state_publishes_next_version() {
        let dir = temp_dir("startup-state");
        let zone_file = dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());
        let state_file = dir.join("master.state");

        // Fichier invalide : ignoré et remplacé par une version 1 valide.
        fs::write(&state_file, "garbage").unwrap();
        let master =
            MasterReplicator::new(config(state_file.clone(), 5, 1), zones.clone()).unwrap();
        assert_eq!(master.current_publication().version, 1);
        assert_eq!(load_master_state(&state_file).unwrap().unwrap().version, 1);

        // État valide mais digest différent : version suivante.
        let other_digest = [0xAAu8; 32];
        save_master_state(
            &state_file,
            &MasterPersistedState {
                version: 10,
                digest: other_digest,
                generated_at: 111,
            },
        )
        .unwrap();
        // Rendre le fichier de zone différent pour garantir un digest != 0xAA.
        fs::write(&zone_file, "@ A 192.0.2.2\n").unwrap();
        let master2 = MasterReplicator::new(
            config(state_file.clone(), 5, 1),
            load_zones(zone_file.to_str().unwrap()),
        )
        .unwrap();
        assert_eq!(master2.current_publication().version, 11);
        assert_eq!(load_master_state(&state_file).unwrap().unwrap().version, 11);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn changes_are_grouped_and_versioned_only_when_digest_differs() {
        let dir = temp_dir("changes");
        let zone_file = dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());
        let state_file = dir.join("master.state");
        let master =
            MasterReplicator::new(config(state_file.clone(), 5, 2), zones.clone()).unwrap();
        assert_eq!(master.current_publication().version, 1);

        let t0 = Instant::now();
        assert!(!master.detect_changes(t0).unwrap());
        assert!(master.pending_deadline().is_none());

        // Premier changement : deadline = t0 + 2 min.
        fs::write(&zone_file, "@ A 192.0.2.2\n").unwrap();
        zones.reload().unwrap();
        assert!(master.detect_changes(t0).unwrap());
        let deadline = master.pending_deadline().unwrap();
        assert_eq!(deadline, t0 + Duration::from_secs(120));
        assert!(master
            .publish_due(t0 + Duration::from_secs(60))
            .unwrap()
            .is_none());

        // Deuxième changement dans la fenêtre : pas de nouvel armement du délai.
        fs::write(&zone_file, "@ A 192.0.2.3\n").unwrap();
        zones.reload().unwrap();
        let t1 = t0 + Duration::from_secs(30);
        assert!(master.detect_changes(t1).unwrap());
        assert_eq!(master.pending_deadline().unwrap(), deadline);

        let published = master
            .publish_due(t0 + Duration::from_secs(120))
            .unwrap()
            .unwrap();
        assert_eq!(published.version, 2);
        assert_eq!(published.zone_count, 1);
        assert_eq!(published.digest, zones.snapshot_digest().unwrap());
        assert_eq!(master.pending_deadline(), None);
        let saved = load_master_state(&state_file).unwrap().unwrap();
        assert_eq!(saved.version, 2);
        assert_eq!(saved.digest, published.digest);

        // Changement détecté puis annulé avant l'échéance : pas de version ni
        // de publication.
        fs::write(&zone_file, "@ A 192.0.2.4\n").unwrap();
        zones.reload().unwrap();
        let t2 = t0 + Duration::from_secs(200);
        assert!(master.detect_changes(t2).unwrap());
        assert!(master.pending_deadline().is_some());
        fs::write(&zone_file, "@ A 192.0.2.3\n").unwrap();
        zones.reload().unwrap();
        assert!(!master.detect_changes(t2 + Duration::from_secs(10)).unwrap());
        assert!(master.pending_deadline().is_none());
        assert!(master
            .publish_due(t2 + Duration::from_secs(120))
            .unwrap()
            .is_none());
        assert_eq!(master.current_publication().version, 2);

        // Délai nul : publication immédiate.
        let state_file2 = dir.join("master2.state");
        let master_delay0 =
            MasterReplicator::new(config(state_file2.clone(), 0, 0), zones.clone()).unwrap();
        let now = Instant::now();
        fs::write(&zone_file, "@ A 192.0.2.5\n").unwrap();
        zones.reload().unwrap();
        assert!(master_delay0.detect_changes(now).unwrap());
        assert_eq!(master_delay0.pending_deadline(), Some(now));
        let published_delay0 = master_delay0.publish_due(now).unwrap().unwrap();
        assert_eq!(published_delay0.version, 2);
        assert_eq!(load_master_state(&state_file2).unwrap().unwrap().version, 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn change_hook_reloads_and_notifies_without_cycle_leak() {
        let dir = temp_dir("hook");
        let zone_file = dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());
        let state_file = dir.join("master.state");
        let master =
            Arc::new(MasterReplicator::new(config(state_file, 5, 1), zones.clone()).unwrap());
        master.install_change_hook();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            fs::write(&zone_file, "@ A 192.0.2.6\n").unwrap();
            zones.reload().unwrap();
            tokio::time::timeout(Duration::from_millis(200), master.notify.notified())
                .await
                .expect("change hook must wake the scheduler");
        });
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn peer_and_config_validation_checks_keys_ids_and_duplicates() {
        let key_settings = SecuritySettings {
            security: SecurityMode::Key,
            encrypt: true,
        };
        let mut peer = MasterPeer {
            name: "p1".to_string(),
            address: "127.0.0.1:53".parse::<SocketAddr>().unwrap(),
            security: key_settings,
            key_id: "k".to_string(),
            key: Some(b"0123456789abcdef".to_vec()),
            expected_slave_id: None,
        };
        assert!(peer.validate().is_ok());
        let debug = format!("{:?}", peer);
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("0123456789"));
        peer.key = None;
        assert!(peer.validate().is_err());
        peer.key = Some(Vec::new());
        assert!(peer.validate().is_err());
        peer.key = Some(b"0123456789abcdef".to_vec());
        peer.key_id = "x".repeat(65);
        assert!(peer.validate().is_err());
        peer.key_id = "k".to_string();
        peer.expected_slave_id = Some(String::new());
        assert!(peer.validate().is_err());
        peer.expected_slave_id = None;

        let ip_peer = MasterPeer {
            name: "p1".to_string(),
            address: "127.0.0.1:53".parse().unwrap(),
            security: ipv4_settings(),
            key_id: "should-be-empty".to_string(),
            key: None,
            expected_slave_id: None,
        };
        assert!(ip_peer.validate().is_err());

        let mut cfg = config(PathBuf::from("/tmp/state"), 5, 1);
        cfg.master_id.clear();
        assert!(cfg.validate().is_err());
        cfg.master_id = "master".to_string();
        let good_peer = MasterPeer {
            name: "p1".to_string(),
            address: "127.0.0.1:53".parse().unwrap(),
            security: ipv4_settings(),
            key_id: String::new(),
            key: None,
            expected_slave_id: None,
        };
        cfg.peers = vec![good_peer.clone(), good_peer];
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn scheduler_syncs_on_startup_and_on_reload_change() {
        let dir = temp_dir("scheduler");
        let zone_file = dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());
        let state_file = dir.join("master.state");

        // Pair TCP minimal : accepte les connexions et les ferme aussitôt pour
        // que le client échoue vite, tout en permettant de compter les cycles.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = accepted.clone();
        let listener_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        accepted_clone.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(_) => break,
                }
            }
        });

        let peer = MasterPeer {
            name: "dummy".to_string(),
            address: peer_addr,
            security: ipv4_settings(),
            key_id: String::new(),
            key: None,
            expected_slave_id: None,
        };
        let mut cfg = config(state_file.clone(), 0, 0);
        cfg.peers.push(peer);
        let master = Arc::new(MasterReplicator::new(cfg, zones.clone()).unwrap());
        let task = master.start();

        // Synchronisation initiale au démarrage.
        let wait_accept = |count: usize, accepted: Arc<AtomicUsize>| async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while accepted.load(Ordering::SeqCst) < count {
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "expected {} accepted connection(s), got {}",
                        count,
                        accepted.load(Ordering::SeqCst)
                    );
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        wait_accept(1, accepted.clone()).await;

        // Changement de contenu + hook installé sur StaticZones par start().
        fs::write(&zone_file, "@ A 192.0.2.7\n").unwrap();
        zones.reload().unwrap();
        wait_accept(2, accepted.clone()).await;
        assert_eq!(master.current_publication().version, 2);
        assert_eq!(load_master_state(&state_file).unwrap().unwrap().version, 2);

        task.abort();
        listener_task.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn scheduler_propagates_changes_to_real_slave_end_to_end() {
        let dir = temp_dir("e2e-real");
        let master_dir = dir.join("master");
        let slave_dir = dir.join("slave");
        fs::create_dir_all(&master_dir).unwrap();
        fs::create_dir_all(&slave_dir).unwrap();
        let zone_file = master_dir.join("static.zone");
        fs::write(&zone_file, "@ A 192.0.2.1\n").unwrap();
        let zones = load_zones(zone_file.to_str().unwrap());

        let slave_store = Arc::new(ReplicaStore::open(&slave_dir).unwrap());
        let security = ipv4_settings();
        let slave_config = SlaveConfig {
            slave_id: "slave-e2e".to_string(),
            security,
            key_id: String::new(),
            key: None,
            allowed_masters: vec![parse_allowed_master("127.0.0.1").unwrap()],
            max_snapshot_bytes: 1024 * 1024,
        };
        let service =
            Arc::new(SlaveReplicationService::new(slave_config, slave_store.clone()).unwrap());
        let dns_server = Arc::new(
            DNSBLServer::with_zones_and_access_control(
                HashMap::new(),
                AccessControl::new(0, Vec::new(), Vec::new()),
                QueryLogger::new(None).unwrap(),
                Whitelist::default(),
            )
            .with_replication_endpoint(service),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slave_addr = listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            let _ = run_tcp(dns_server, listener, false).await;
        });

        let peer = MasterPeer {
            name: "real-slave".to_string(),
            address: slave_addr,
            security,
            key_id: String::new(),
            key: None,
            expected_slave_id: Some("slave-e2e".to_string()),
        };
        let mut cfg = config(master_dir.join("master.state"), 0, 0);
        cfg.master_id = "master-e2e".to_string();
        cfg.peers.push(peer);
        let master = Arc::new(MasterReplicator::new(cfg, zones.clone()).unwrap());
        let master_task = master.start();

        // Attente de la synchro initiale (v1, 192.0.2.1).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(current) = slave_store.current() {
                if current.version == 1
                    && current.snapshot == zones.snapshot().unwrap().canonicalized().unwrap()
                {
                    break;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("initial replication did not complete in time");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Modification locale + reload : le hook réveille le planificateur,
        // publication v2 et transfert vers l'esclave réel.
        fs::write(&zone_file, "@ A 192.0.2.2\n").unwrap();
        zones.reload().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(current) = slave_store.current() {
                if current.version == 2
                    && current.snapshot == zones.snapshot().unwrap().canonicalized().unwrap()
                {
                    assert_eq!(
                        current.generated_at,
                        master.current_publication().generated_at
                    );
                    break;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("change was not propagated to slave in time");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        master_task.abort();
        tcp_task.abort();
        let _ = fs::remove_dir_all(dir);
    }
}
