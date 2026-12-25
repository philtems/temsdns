//! Windows service integration helpers and default Windows paths.
//!
//! The Windows implementation lives in [`windows`] and is only compiled on
//! Windows targets. The path helpers are available on every platform so they
//! can be shared by configuration parsing and tests.

use std::path::PathBuf;

#[cfg(windows)]
pub mod windows;

/// Nom du service Windows (utilisé par le SCM et les commandes `service`).
pub const SERVICE_NAME: &str = "temsdns";
/// Nom d'affichage du service Windows.
pub const SERVICE_DISPLAY_NAME: &str = "temsdns DNS Server";
/// Description du service Windows.
pub const SERVICE_DESCRIPTION: &str =
    "temsdns - DNS server with DNSBL zones, forwarding, local cache and per-client rate limiting";
/// Code de contrôle personnalisé SCM (128..=255) utilisé pour recharger la configuration.
pub const SERVICE_RELOAD_CONTROL_CODE: u32 = 128;

/// Dossier de données applicatives sous Windows (`%ProgramData%\temsdns`).
///
/// Hors Windows, retourne `/etc/temsdns` par commodité pour les tests et les
/// chemins par défaut d'exemple.
pub fn program_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("ProgramData") {
            return PathBuf::from(base).join("temsdns");
        }
        PathBuf::from(r"C:\ProgramData").join("temsdns")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/temsdns")
    }
}

/// Chemin de configuration par défaut sous Windows.
pub fn default_config_path() -> PathBuf {
    program_data_dir().join("temsdns.conf")
}

/// Dossier des journaux par défaut sous Windows.
pub fn default_logs_dir() -> PathBuf {
    program_data_dir().join("logs")
}

/// Dossier des données/état/clés/zones par défaut sous Windows.
pub fn default_data_dir() -> PathBuf {
    program_data_dir().join("data")
}

/// Chemin du journal principal par défaut sous Windows.
pub fn default_log_path() -> PathBuf {
    default_logs_dir().join("temsdns.log")
}

/// Retourne le chemin de configuration Windows par défaut s'il existe.
pub fn default_config_if_exists() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let path = default_config_path();
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Points d'accroche fournis par l'hôte (service Windows) au serveur.
///
/// En mode console/service Unix, aucun hook n'est fourni et le comportement
/// existant (signaux, daemon) est conservé.
pub struct ServiceHooks {
    /// Commandes de contrôle injectées par le gestionnaire de service
    /// (rechargement, arrêt).
    pub control_rx: Option<tokio::sync::mpsc::UnboundedReceiver<crate::dns::server::ServerCommand>>,
    /// Callback appelé lorsque le serveur est prêt à traiter les requêtes.
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
    /// Active la duplication des journaux vers l'Event Log Windows.
    pub event_log: bool,
}
