//! Gestion de la version séquentielle et de l'horodatage des snapshots publiés.

use super::snapshot::{digest_of_payload, SnapshotDigest, StaticSnapshot};

/// Snapshot publié par le maître : métadonnées + payload canonique prêt à
/// être transféré.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSnapshot {
    pub version: u64,
    pub generated_at: u64,
    pub digest: SnapshotDigest,
    pub zone_count: u32,
    pub payload: Vec<u8>,
}

impl PublishedSnapshot {
    pub fn from_static_snapshot(
        snapshot: &StaticSnapshot,
        version: u64,
        generated_at: u64,
    ) -> Result<Self, String> {
        if version == 0 {
            return Err("Published snapshot version must be >= 1".to_string());
        }
        let canonical = snapshot.canonicalized()?;
        let payload = canonical.encode()?;
        let digest = digest_of_payload(&payload);
        let zone_count = u32::try_from(canonical.zone_count())
            .map_err(|_| "Too many static zones in published snapshot".to_string())?;
        Ok(PublishedSnapshot {
            version,
            generated_at,
            digest,
            zone_count,
            payload,
        })
    }

    pub fn from_payload(payload: Vec<u8>, version: u64, generated_at: u64) -> Result<Self, String> {
        if version == 0 {
            return Err("Published snapshot version must be >= 1".to_string());
        }
        let snapshot = StaticSnapshot::decode(&payload)?;
        let digest = digest_of_payload(&payload);
        let zone_count = u32::try_from(snapshot.zone_count())
            .map_err(|_| "Too many static zones in published snapshot".to_string())?;
        Ok(PublishedSnapshot {
            version,
            generated_at,
            digest,
            zone_count,
            payload,
        })
    }

    pub fn payload_len(&self) -> u64 {
        self.payload.len() as u64
    }
}

/// Métadonnées d'un snapshot publié par le maître.
///
/// La version et l'horodatage sont purement informatifs : ils n'entrent jamais
/// dans le digest et ne servent pas à accepter ou refuser un snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPublication {
    pub version: u64,
    pub digest: SnapshotDigest,
    pub generated_at: u64,
}

impl SnapshotPublication {
    /// Publie un nouveau snapshot si son digest diffère de celui du snapshot
    /// publié précédemment.
    ///
    /// - aucun snapshot précédent : version 1 ;
    /// - digest identique : `Ok(None)`, la publication existante reste valable ;
    /// - digest différent : version précédente + 1 et nouvel horodatage.
    pub fn publish(
        previous: Option<&SnapshotPublication>,
        digest: SnapshotDigest,
        generated_at: u64,
    ) -> Result<Option<SnapshotPublication>, String> {
        match previous {
            Some(previous) if previous.digest == digest => Ok(None),
            Some(previous) => {
                let version = previous
                    .version
                    .checked_add(1)
                    .ok_or_else(|| "Snapshot version overflow".to_string())?;
                Ok(Some(SnapshotPublication {
                    version,
                    digest,
                    generated_at,
                }))
            }
            None => Ok(Some(SnapshotPublication {
                version: 1,
                digest,
                generated_at,
            })),
        }
    }

    /// Raccourci pratique : calcule le digest du snapshot puis applique la
    /// règle de publication. Retourne le snapshot publié et ses métadonnées.
    pub fn publish_snapshot(
        previous: Option<&SnapshotPublication>,
        snapshot: &StaticSnapshot,
        generated_at: u64,
    ) -> Result<Option<(SnapshotPublication, Vec<u8>)>, String> {
        let payload = snapshot.encode()?;
        let digest = super::snapshot::digest_of_payload(&payload);
        match Self::publish(previous, digest, generated_at)? {
            Some(publication) => Ok(Some((publication, payload))),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::snapshot::StaticSnapshot;

    fn digest(byte: u8) -> SnapshotDigest {
        [byte; 32]
    }

    #[test]
    fn first_publication_starts_at_version_one() {
        let publication = SnapshotPublication::publish(None, digest(1), 1000)
            .unwrap()
            .unwrap();
        assert_eq!(publication.version, 1);
        assert_eq!(publication.digest, digest(1));
        assert_eq!(publication.generated_at, 1000);
    }

    #[test]
    fn identical_digest_does_not_create_new_version() {
        let previous = SnapshotPublication {
            version: 7,
            digest: digest(1),
            generated_at: 1000,
        };
        let result = SnapshotPublication::publish(Some(&previous), digest(1), 2000).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn changed_digest_increments_version_and_updates_time() {
        let previous = SnapshotPublication {
            version: 7,
            digest: digest(1),
            generated_at: 1000,
        };
        let publication = SnapshotPublication::publish(Some(&previous), digest(2), 2000)
            .unwrap()
            .unwrap();
        assert_eq!(publication.version, 8);
        assert_eq!(publication.digest, digest(2));
        assert_eq!(publication.generated_at, 2000);
    }

    #[test]
    fn version_overflow_is_reported() {
        let previous = SnapshotPublication {
            version: u64::MAX,
            digest: digest(1),
            generated_at: 1000,
        };
        assert!(SnapshotPublication::publish(Some(&previous), digest(2), 2000).is_err());
    }

    #[test]
    fn publish_snapshot_serializes_only_when_digest_changes() {
        let empty = StaticSnapshot::empty();
        let (publication, payload) = SnapshotPublication::publish_snapshot(None, &empty, 1234)
            .unwrap()
            .unwrap();
        assert_eq!(publication.version, 1);
        assert_eq!(publication.generated_at, 1234);
        assert_eq!(payload, empty.encode().unwrap());

        let same = SnapshotPublication::publish_snapshot(Some(&publication), &empty, 5678).unwrap();
        assert!(same.is_none());
    }
}
