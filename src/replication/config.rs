//! Configuration de haut niveau de la réplication, produite par le parseur
//! INI et consommée par `src/server.rs`.

use std::path::PathBuf;

use super::master::MasterConfig;
use super::slave::SlaveConfig;

pub const DEFAULT_MASTER_STATE_FILE: &str = "/var/lib/temsdns/replication-master.state";
pub const DEFAULT_SLAVE_STORAGE_DIR: &str = "/var/lib/temsdns/replication-slave";

#[derive(Debug, Clone)]
pub enum ReplicationConfig {
    Master(MasterConfig),
    Slave {
        slave: SlaveConfig,
        storage_dir: PathBuf,
    },
}

impl ReplicationConfig {
    pub fn is_master(&self) -> bool {
        matches!(self, ReplicationConfig::Master(_))
    }

    pub fn is_slave(&self) -> bool {
        matches!(self, ReplicationConfig::Slave { .. })
    }
}
