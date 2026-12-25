// Déclaration des modules
pub mod config;
pub mod dns;
pub mod logging;
pub mod replication;
pub mod security;
pub mod service;
pub mod utils;
pub mod zones;

// Ré-exportation des types principaux pour faciliter l'utilisation
pub use config::{GlobalConfig, ZoneConfig};
pub use dns::server::DNSBLServer;
pub use logging::dbl_saver::DblSaver;
pub use logging::query_logger::QueryLogger;
pub use logging::rotation::{LogManager, LogRotationConfig, RotatingLogWriter};
pub use replication::{
    build_replication_query, build_replication_response, extract_replication_frame,
    is_replication_query, sync_with_peer, Frame, MasterConfig, MasterHandshake, MasterPeer,
    MasterReplicator, MasterSyncOutcome, ReplicaStore, ReplicationAction, ReplicationEndpoint,
    ReplicationMessage, ReplicationSession, SecurityMode, SecuritySettings, SessionSecurity,
    SlaveConfig, SlaveHandshake, SlaveReplicationService, SnapshotPublication, StaticSnapshot,
    StoredSnapshot,
};
pub use security::access_control::AccessControl;
pub use security::blocked_domains::BlockedDomains;
pub use security::forward_acl::ForwardAcl;
pub use security::rate_limit::{
    QueryDecision, RateLimiter, RateLimiterConfig, RatePolicy, RateRule,
};
pub use security::whitelist::Whitelist;
pub use zones::source::SourceType;
pub use zones::static_zone::{StaticZoneConfig, StaticZones};
pub use zones::zone::Zone;
