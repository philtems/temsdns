//! Interface entre le transport DNS TCP et la couche réplication.
//!
//! Le transport ouvre une session de réplication par connexion TCP dès la
//! première requête de réplication reconnue, puis transmet chaque trame au
//! handler applicatif (implémenté aux étapes suivantes).

use std::net::SocketAddr;

/// Action demandée par une session de réplication après traitement d'une trame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicationAction {
    /// Envoyer cette trame de réponse et garder la connexion ouverte.
    Reply(Vec<u8>),
    /// Envoyer cette trame de réponse puis fermer la connexion.
    ReplyAndClose(Vec<u8>),
    /// Fermer la connexion sans réponse.
    Close,
}

/// Session de réplication attachée à une connexion TCP.
pub trait ReplicationSession: Send {
    fn handle_frame(&mut self, frame: Vec<u8>) -> ReplicationAction;
}

/// Point d'entrée configuré sur le serveur DNS pour la réplication entrante
/// (rôle esclave).
pub trait ReplicationEndpoint: Send + Sync {
    fn open_session(&self, peer: SocketAddr) -> Box<dyn ReplicationSession>;
}
