use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub negative_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            enabled: true,
            max_entries: 10_000,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_ttl: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

impl CacheKey {
    pub fn from_query(query: &Message) -> Option<Self> {
        let q = query.queries().first()?;
        Some(CacheKey {
            name: normalize_name(&q.name().to_ascii()),
            qtype: q.query_type().into(),
            qclass: q.query_class().into(),
            dnssec_ok: query
                .extensions()
                .as_ref()
                .map(|e| e.dnssec_ok())
                .unwrap_or(false),
            checking_disabled: query.checking_disabled(),
        })
    }
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

struct CacheEntry {
    /// Réponse normalisée (sans ID ni question propre).
    response: Message,
    inserted: Instant,
    ttl: u32,
    last_access: Instant,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub evictions: u64,
    pub expired: u64,
}

pub struct DnsCache {
    config: CacheConfig,
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
    expired: AtomicU64,
}

impl DnsCache {
    pub fn new(config: CacheConfig) -> Self {
        DnsCache {
            config,
            entries: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            expired: AtomicU64::new(0),
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
        }
    }

    pub fn get(&self, query: &Message, now: Instant) -> Option<Message> {
        if !self.config.enabled {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let key = CacheKey::from_query(query)?;
        self.get_by_key(&key, now)
    }

    pub fn get_by_key(&self, key: &CacheKey, now: Instant) -> Option<Message> {
        if !self.config.enabled {
            return None;
        }
        let mut entries = self.entries.lock().unwrap();
        let expired = match entries.get(key) {
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(entry) => {
                now.saturating_duration_since(entry.inserted).as_secs() >= entry.ttl as u64
            }
        };

        if expired {
            entries.remove(key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            self.expired.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let entries = &mut *entries;
        let entry = entries.get_mut(key).unwrap();
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs() as u32;
        let mut response = entry.response.clone();
        entry.last_access = now;
        self.hits.fetch_add(1, Ordering::Relaxed);

        for record in response.answers_mut().iter_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        for record in response.name_servers_mut().iter_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        for record in response.additionals_mut().iter_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        Some(response)
    }

    /// Insère une réponse amont dans le cache.
    pub fn insert(&self, query: &Message, response: &Message, now: Instant) {
        if !self.config.enabled {
            return;
        }
        let Some(key) = CacheKey::from_query(query) else {
            return;
        };

        if response.truncated() {
            return;
        }
        match response.response_code() {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            _ => return,
        }

        let ttl = match response_ttl(response, self.config.negative_ttl) {
            Some(ttl) => clamp_ttl(ttl, &self.config),
            None => return,
        };
        if ttl == 0 {
            return;
        }

        let mut normalized = response.clone();
        normalized.set_id(0);
        normalized.queries_mut().clear();
        normalized.set_recursion_desired(false);

        let mut entries = self.entries.lock().unwrap();
        if !entries.contains_key(&key) && entries.len() >= self.config.max_entries {
            entries.retain(|_, entry| {
                now.saturating_duration_since(entry.inserted).as_secs() < entry.ttl as u64
            });
            if entries.len() >= self.config.max_entries {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(k, _)| k.clone())
                {
                    entries.remove(&oldest);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        entries.insert(
            key,
            CacheEntry {
                response: normalized,
                inserted: now,
                ttl,
                last_access: now,
            },
        );
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }

    /// Supprime les entrées expirées (utilisable par une tâche de purge).
    pub fn purge_expired(&self, now: Instant) -> usize {
        let mut entries = self.entries.lock().unwrap();
        let before = entries.len();
        entries.retain(|_, entry| {
            now.saturating_duration_since(entry.inserted).as_secs() < entry.ttl as u64
        });
        let removed = before - entries.len();
        if removed > 0 {
            self.expired.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }
}

fn clamp_ttl(ttl: u32, config: &CacheConfig) -> u32 {
    let mut value = ttl;
    if config.min_ttl > 0 {
        value = value.max(config.min_ttl);
    }
    if config.max_ttl > 0 {
        value = value.min(config.max_ttl);
    }
    value
}

fn response_ttl(response: &Message, default_negative_ttl: u32) -> Option<u32> {
    if !response.answers().is_empty() {
        let min = response
            .answers()
            .iter()
            .map(|record| record.ttl())
            .min()
            .unwrap_or(0);
        return Some(min);
    }

    // Réponse négative (NXDOMAIN ou NODATA) : TTL dérivé du SOA (RFC 2308).
    let soa_ttl = response.name_servers().iter().find_map(|record| {
        if let Some(RData::SOA(soa)) = record.data() {
            Some(record.ttl().min(soa.minimum()))
        } else {
            None
        }
    });

    Some(soa_ttl.unwrap_or(default_negative_ttl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn query(name: &str) -> Message {
        let mut msg = Message::new();
        msg.set_id(1234);
        msg.set_message_type(MessageType::Query);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg
    }

    fn answer(ip: Ipv4Addr, ttl: u32) -> Message {
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        msg.add_answer(Record::from_rdata(
            Name::from_ascii("example.test.").unwrap(),
            ttl,
            RData::A(A(ip)),
        ));
        msg
    }

    #[test]
    fn caches_positive_response_and_decrements_ttl() {
        let cache = DnsCache::new(CacheConfig::default());
        let q = query("example.test.");
        let start = Instant::now();
        cache.insert(&q, &answer(Ipv4Addr::new(192, 0, 2, 1), 120), start);

        let hit = cache
            .get(&q, start + Duration::from_secs(30))
            .expect("cache hit");
        assert_eq!(hit.answers().len(), 1);
        assert_eq!(hit.answers()[0].ttl(), 90);

        assert!(cache.get(&q, start + Duration::from_secs(121)).is_none());
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn key_is_case_insensitive_and_type_sensitive() {
        let cache = DnsCache::new(CacheConfig::default());
        let q = query("Example.Test.");
        let start = Instant::now();
        cache.insert(&q, &answer(Ipv4Addr::new(192, 0, 2, 1), 60), start);

        let lower = query("example.test.");
        assert!(cache.get(&lower, start + Duration::from_secs(1)).is_some());

        let mut aaaa = lower.clone();
        aaaa.queries_mut()[0].set_query_type(RecordType::AAAA);
        assert!(cache.get(&aaaa, start + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn does_not_cache_truncated_or_servfail_answers() {
        let cache = DnsCache::new(CacheConfig::default());
        let q = query("example.test.");
        let start = Instant::now();

        let mut truncated = answer(Ipv4Addr::new(192, 0, 2, 1), 60);
        truncated.set_truncated(true);
        cache.insert(&q, &truncated, start);
        assert!(cache.get(&q, start).is_none());

        let mut servfail = answer(Ipv4Addr::new(192, 0, 2, 1), 60);
        servfail.set_response_code(ResponseCode::ServFail);
        cache.insert(&q, &servfail, start);
        assert!(cache.get(&q, start).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn caches_negative_response_using_soa_minimum() {
        let cache = DnsCache::new(CacheConfig::default());
        let q = query("missing.test.");
        let start = Instant::now();

        let mut nx = Message::new();
        nx.set_message_type(MessageType::Response);
        nx.set_response_code(ResponseCode::NXDomain);
        let soa = hickory_proto::rr::rdata::SOA::new(
            Name::from_ascii("test.").unwrap(),
            Name::from_ascii("hostmaster.test.").unwrap(),
            1,
            3600,
            600,
            86400,
            300,
        );
        nx.add_name_server(Record::from_rdata(
            Name::from_ascii("test.").unwrap(),
            600,
            RData::SOA(soa),
        ));
        cache.insert(&q, &nx, start);

        let hit = cache
            .get(&q, start + Duration::from_secs(100))
            .expect("negative cache hit");
        assert_eq!(hit.response_code(), ResponseCode::NXDomain);
        assert!(cache.get(&q, start + Duration::from_secs(301)).is_none());
    }

    #[test]
    fn enforces_max_entries() {
        let cache = DnsCache::new(CacheConfig {
            max_entries: 2,
            ..CacheConfig::default()
        });
        let start = Instant::now();
        for i in 0..4 {
            let q = query(&format!("host{}.example.test.", i));
            cache.insert(
                &q,
                &answer(Ipv4Addr::new(192, 0, 2, i as u8 + 1), 300),
                start,
            );
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.stats().evictions >= 2);
    }
}
