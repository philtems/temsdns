use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, MX, NS, SOA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use log::{debug, error, info, warn};
use tokio::sync::Mutex as AsyncMutex;

use crate::dns::cache::{CacheKey, DnsCache};
use crate::dns::forwarder::Forwarder;
use crate::dns::message::{
    error_response, finalize_forwarded_response, qtype_name, response_code_u8, response_template,
};
use crate::dns::recursor::Recursor;
use crate::dns::stats::ServerStats;
use crate::dns::types::{
    A_RECORD_TTL, BLOCKED_DOMAIN_RESPONSE_IP, MX_RECORD_TTL, NS_RECORD_TTL, TEST_IP_OCTETS,
    TEST_IP_PREFIX, TXT_RECORD_TTL,
};
use crate::logging::query_logger::QueryLogger;
use crate::replication::{MasterReplicator, ReplicationEndpoint, ReplicationSession};
use crate::security::access_control::AccessControl;
use crate::security::blocked_domains::BlockedDomains;
use crate::security::forward_acl::ForwardAcl;
use crate::security::rate_limit::{QueryDecision, RateLimiter};
use crate::security::whitelist::Whitelist;
use crate::zones::static_zone::StaticZones;
use crate::zones::zone::Zone;

/// Commande de contrôle externe du serveur (signaux Unix ou contrôleur de
/// service Windows).
#[derive(Debug, Clone, Copy)]
pub enum ServerCommand {
    Reload,
    Shutdown,
}

#[derive(Clone)]
pub struct DNSBLServer {
    pub zones: Arc<HashMap<String, Zone>>,
    zones_by_lowercase: Arc<HashMap<String, String>>,
    access_control: Arc<AccessControl>,
    query_logger: Arc<QueryLogger>,
    whitelist: Whitelist,
    whitelist_sources: Arc<Vec<String>>,
    blocked_domains: BlockedDomains,
    static_zones: StaticZones,
    forward_acl: Arc<ForwardAcl>,
    rate_limiter: Arc<RateLimiter>,
    cache: Arc<DnsCache>,
    forwarder: Arc<Forwarder>,
    recursor: Arc<Recursor>,
    replication_endpoint: Option<Arc<dyn ReplicationEndpoint>>,
    replication_master: Option<Arc<MasterReplicator>>,
    recursion_enabled: bool,
    recursive_fallback: bool,
    allow_any_queries: bool,
    in_flight: Arc<AsyncMutex<HashMap<CacheKey, Weak<AsyncMutex<()>>>>>,
    stats: Arc<ServerStats>,
}

#[derive(Debug, Clone)]
struct ListingEvaluation {
    blocked: bool,
    source: Option<String>,
    txt: Option<String>,
    response_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalZoneMatch {
    SelfDomain,
    Listing,
}

impl DNSBLServer {
    pub fn with_zones_and_access_control(
        zones: HashMap<String, Zone>,
        access_control: AccessControl,
        query_logger: QueryLogger,
        whitelist: Whitelist,
    ) -> Self {
        Self::with_services(
            zones,
            access_control,
            query_logger,
            whitelist,
            ForwardAcl::default(),
            RateLimiter::new(Default::default()),
            DnsCache::new(Default::default()),
            Forwarder::new(Default::default()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_services(
        zones: HashMap<String, Zone>,
        access_control: AccessControl,
        query_logger: QueryLogger,
        whitelist: Whitelist,
        forward_acl: ForwardAcl,
        rate_limiter: RateLimiter,
        cache: DnsCache,
        forwarder: Forwarder,
    ) -> Self {
        let mut zones_by_lowercase = HashMap::new();
        for (domain, zone) in &zones {
            zones_by_lowercase.insert(zone.domain_lowercase.clone(), domain.clone());
        }

        DNSBLServer {
            zones: Arc::new(zones),
            zones_by_lowercase: Arc::new(zones_by_lowercase),
            access_control: Arc::new(access_control),
            query_logger: Arc::new(query_logger),
            whitelist,
            whitelist_sources: Arc::new(Vec::new()),
            blocked_domains: BlockedDomains::default(),
            static_zones: StaticZones::default(),
            forward_acl: Arc::new(forward_acl),
            rate_limiter: Arc::new(rate_limiter),
            cache: Arc::new(cache),
            forwarder: Arc::new(forwarder),
            recursor: Arc::new(Recursor::new(Default::default())),
            replication_endpoint: None,
            replication_master: None,
            recursion_enabled: false,
            recursive_fallback: false,
            allow_any_queries: false,
            in_flight: Arc::new(AsyncMutex::new(HashMap::new())),
            stats: Arc::new(ServerStats::default()),
        }
    }

    pub fn with_whitelist_sources(mut self, sources: Vec<String>) -> Self {
        self.whitelist_sources = Arc::new(sources);
        self
    }

    pub fn with_blocked_domains(mut self, blocked_domains: BlockedDomains) -> Self {
        self.blocked_domains = blocked_domains;
        self
    }

    pub fn with_static_zones(mut self, static_zones: StaticZones) -> Self {
        self.static_zones = static_zones;
        self
    }

    pub fn with_allow_any_queries(mut self, allow_any_queries: bool) -> Self {
        self.allow_any_queries = allow_any_queries;
        self
    }

    pub fn with_replication_endpoint(mut self, endpoint: Arc<dyn ReplicationEndpoint>) -> Self {
        self.replication_endpoint = Some(endpoint);
        self
    }

    pub fn with_master_replicator(mut self, master: Arc<MasterReplicator>) -> Self {
        self.replication_master = Some(master);
        self
    }

    pub fn replication_endpoint(&self) -> Option<Arc<dyn ReplicationEndpoint>> {
        self.replication_endpoint.clone()
    }

    pub fn open_replication_session(
        &self,
        peer: SocketAddr,
    ) -> Option<Box<dyn ReplicationSession>> {
        self.replication_endpoint
            .as_ref()
            .map(|endpoint| endpoint.open_session(peer))
    }

    pub fn with_recursion(
        mut self,
        recursor: Recursor,
        enabled: bool,
        fallback_after_forwarder_failure: bool,
    ) -> Self {
        self.recursor = Arc::new(recursor);
        self.recursion_enabled = enabled;
        self.recursive_fallback = fallback_after_forwarder_failure;
        self
    }

    /// Retourne la zone locale dont `domain` fait partie.
    /// La correspondance se fait par frontière de label et le suffixe le plus
    /// long gagne.
    pub fn find_zone(&self, domain: &str) -> Option<&Zone> {
        let domain_lower = domain.trim_end_matches('.').to_ascii_lowercase();

        if let Some(original_domain) = self.zones_by_lowercase.get(&domain_lower) {
            return self.zones.get(original_domain);
        }

        let mut best: Option<(&String, &String)> = None;
        for (zone_domain_lower, original_domain) in self.zones_by_lowercase.iter() {
            let suffix = format!(".{}", zone_domain_lower);
            if domain_lower.ends_with(&suffix) {
                let better = match best {
                    None => true,
                    Some((current, _)) => zone_domain_lower.len() > current.len(),
                };
                if better {
                    best = Some((zone_domain_lower, original_domain));
                }
            }
        }
        best.and_then(|(_, original_domain)| self.zones.get(original_domain))
    }

    fn match_local_zone(&self, domain: &str) -> Option<(Zone, LocalZoneMatch)> {
        let zone = self.find_zone(domain)?;
        let lower = domain.trim_end_matches('.').to_ascii_lowercase();
        let kind = if lower == zone.domain_lowercase {
            LocalZoneMatch::SelfDomain
        } else {
            LocalZoneMatch::Listing
        };
        Some((zone.clone(), kind))
    }

    fn log_query(
        &self,
        src_addr: SocketAddr,
        domain: &str,
        qtype: RecordType,
        response_code: ResponseCode,
        response_ip: Option<Ipv4Addr>,
        response_txt: Option<&str>,
        source: Option<&str>,
        action: Option<&str>,
    ) {
        if !self.query_logger.is_enabled() {
            return;
        }
        let qtype_u16: u16 = qtype.into();
        self.query_logger.log_query(
            src_addr,
            domain,
            qtype_u16,
            response_code_u8(response_code),
            response_ip,
            response_txt,
            source,
            action,
        );
    }

    pub(crate) fn record_malformed(&self) {
        self.stats.inc_malformed();
    }

    pub fn stats_snapshot(&self) -> crate::dns::stats::ServerStatsSnapshot {
        self.stats.snapshot()
    }

    fn log_stats(&self) {
        let stats = self.stats.snapshot();
        let cache = self.cache.stats();
        info!(
            "Stats: queries={} local={} forwarded={} recursive={} cache_hits={} cache_misses={} cache_entries={} cache_evictions={} refused={} rate_limited={} forward_denied={} denied={} delayed={} servfail={} form_err={} malformed={} rate_buckets={} domain_blocked={}",
            stats.queries_total,
            stats.local_queries,
            stats.forwarded_queries,
            stats.recursive_queries,
            stats.cache_hits,
            stats.cache_misses,
            self.cache.len(),
            cache.evictions,
            stats.refusals,
            stats.rate_limited,
            stats.forward_denied,
            stats.denied,
            stats.delayed,
            stats.servfail,
            stats.form_err,
            stats.malformed,
            self.rate_limiter.bucket_count(),
            stats.domain_blocked,
        );
    }

    /// Point d'entrée unique : ACL, limiteur, routage local/externe, cache et
    /// forwarder. Retourne `None` si la requête doit être ignorée.
    pub async fn handle_query_message(
        &self,
        query: &Message,
        src_addr: SocketAddr,
    ) -> Option<Message> {
        if query.message_type() != MessageType::Query {
            return None;
        }
        self.stats.inc_queries();

        let client_ip = src_addr.ip();

        if self.access_control.is_denied(client_ip) {
            self.stats.inc_denied();
            if let Some(q) = query.queries().first() {
                let domain = normalize_domain(&q.name().to_ascii());
                let qtype = q.query_type();
                self.log_query(
                    src_addr,
                    &domain,
                    qtype,
                    ResponseCode::Refused,
                    None,
                    None,
                    None,
                    Some("DENIED"),
                );
            }
            warn!("Access denied for IP {}", client_ip);
            return None;
        }

        if query.op_code() != OpCode::Query {
            return Some(error_response(query, ResponseCode::NotImp));
        }

        let question = match query.queries() {
            [single] => single,
            _ => {
                self.stats.inc_form_err();
                return Some(error_response(query, ResponseCode::FormErr));
            }
        };

        let qname = question.name().clone();
        let domain = normalize_domain(&qname.to_ascii());
        let qtype = question.query_type();
        let qclass = question.query_class();
        let qtype_label = qtype_name(qtype);
        debug!(
            "Query received for domain: {} (type: {}) from {}",
            domain, qtype_label, src_addr
        );

        if qclass != DNSClass::IN {
            self.stats.inc_refusal();
            self.log_query(
                src_addr,
                &domain,
                qtype,
                ResponseCode::Refused,
                None,
                None,
                None,
                Some("BAD_CLASS"),
            );
            return Some(error_response(query, ResponseCode::Refused));
        }

        // Limiteur de débit par IP cliente (sauf exempt).
        let mut rate_action: Option<&'static str> = None;
        if !self.access_control.is_exempt(client_ip) {
            match self.rate_limiter.check(client_ip) {
                QueryDecision::Allow => {}
                QueryDecision::Delay(delay) => {
                    self.stats.inc_delayed();
                    debug!(
                        "Rate limiter delaying {} by {} ms",
                        client_ip,
                        delay.as_millis()
                    );
                    tokio::time::sleep(delay).await;
                    rate_action = Some("DELAYED");
                }
                QueryDecision::Refuse => {
                    self.stats.inc_rate_limited();
                    self.stats.inc_refusal();
                    self.log_query(
                        src_addr,
                        &domain,
                        qtype,
                        ResponseCode::Refused,
                        None,
                        None,
                        None,
                        Some("RATE_LIMITED"),
                    );
                    return Some(error_response(query, ResponseCode::Refused));
                }
            }
        } else {
            rate_action = Some("EXEMPT");
        }

        // 1. Blocage de domaines (global ou ciblé clients, avec exceptions).
        //    Prioritaire sur les zones locales et le forwarding.
        if self.blocked_domains.is_blocked(&domain, client_ip) {
            self.stats.inc_domain_blocked();
            let response = build_blocked_domain_response(query, &qname, qtype);
            let response_code = response.response_code();
            if response_code == ResponseCode::Refused {
                self.stats.inc_refusal();
            }
            let answer_ip = if qtype == RecordType::A {
                Some(BLOCKED_DOMAIN_RESPONSE_IP)
            } else {
                None
            };
            self.log_query(
                src_addr,
                &domain,
                qtype,
                response_code,
                answer_ip,
                None,
                Some("blocked-domain"),
                rate_action,
            );
            return Some(response);
        }

        // 2. Zones statiques : la zone locale la plus spécifique entre une
        //    zone statique et une zone DNSBL l'emporte.
        if let Some(static_domain) = self.static_zones.find_zone_domain(&domain) {
            let dnsbl_len = self
                .find_zone(&domain)
                .map(|zone| zone.domain_lowercase.len());
            if dnsbl_len.map_or(true, |length| static_domain.len() > length) {
                if let Some(answer) = self
                    .static_zones
                    .resolve(query, &qname, &domain, qtype, client_ip)
                {
                    self.stats.inc_local();
                    let response_code = answer.response.response_code();
                    if response_code == ResponseCode::Refused {
                        self.stats.inc_refusal();
                    }
                    let (answer_ip, answer_txt) = extract_answer_log(&answer.response);
                    self.log_query(
                        src_addr,
                        &domain,
                        qtype,
                        response_code,
                        answer_ip,
                        answer_txt.as_deref(),
                        Some(&answer.source),
                        rate_action,
                    );
                    return Some(answer.response);
                }
            }
        }

        // 3. Zones DNSBL locales : toujours autoritaires, jamais forwardées.
        if let Some((zone, kind)) = self.match_local_zone(&domain) {
            self.stats.inc_local();
            return Some(
                self.handle_local_query(
                    query,
                    src_addr,
                    &qname,
                    &domain,
                    qtype,
                    zone,
                    kind,
                    rate_action,
                )
                .await,
            );
        }

        // 4. Domaine externe : forwarding réservé aux clients autorisés.
        if !self.forward_acl.contains(client_ip) {
            self.stats.inc_forward_denied();
            self.stats.inc_refusal();
            self.log_query(
                src_addr,
                &domain,
                qtype,
                ResponseCode::Refused,
                None,
                None,
                None,
                Some("FORWARD_DENIED"),
            );
            return Some(error_response(query, ResponseCode::Refused));
        }

        Some(
            self.handle_external_query(query, src_addr, &domain, qtype, rate_action)
                .await,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_local_query(
        &self,
        query: &Message,
        src_addr: SocketAddr,
        qname: &Name,
        domain: &str,
        qtype: RecordType,
        zone: Zone,
        kind: LocalZoneMatch,
        rate_action: Option<&str>,
    ) -> Message {
        match kind {
            LocalZoneMatch::SelfDomain => {
                let response = build_self_domain_response(query, qname, &zone, qtype);
                let rcode = response.response_code();
                let answer_ip = response.answers().iter().find_map(|record| {
                    if let Some(RData::A(a)) = record.data() {
                        Some(a.0)
                    } else {
                        None
                    }
                });
                let txt_answer = response.answers().iter().find_map(|record| {
                    if let Some(RData::TXT(txt)) = record.data() {
                        txt.iter()
                            .next()
                            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    } else {
                        None
                    }
                });
                self.log_query(
                    src_addr,
                    domain,
                    qtype,
                    rcode,
                    answer_ip,
                    txt_answer.as_deref(),
                    None,
                    rate_action,
                );
                response
            }
            LocalZoneMatch::Listing => {
                // Vérification DNSBL distante entièrement asynchrone.
                let evaluation = self.evaluate_listing_async(domain, qtype).await;

                match evaluation {
                    None => {
                        self.stats.inc_servfail();
                        let response = error_response(query, ResponseCode::ServFail);
                        self.log_query(
                            src_addr,
                            domain,
                            qtype,
                            ResponseCode::ServFail,
                            None,
                            None,
                            None,
                            rate_action,
                        );
                        response
                    }
                    Some(eval) => {
                        let response = build_listing_response(
                            query,
                            qname,
                            &zone,
                            qtype,
                            eval.blocked,
                            eval.txt.as_deref(),
                            eval.response_ip,
                        );
                        let rcode = response.response_code();
                        let answer_ip = if qtype == RecordType::A && eval.blocked {
                            Some(eval.response_ip)
                        } else {
                            None
                        };
                        self.log_query(
                            src_addr,
                            domain,
                            qtype,
                            rcode,
                            answer_ip,
                            eval.txt.as_deref(),
                            eval.source.as_deref(),
                            rate_action,
                        );
                        response
                    }
                }
            }
        }
    }

    async fn handle_external_query(
        &self,
        query: &Message,
        src_addr: SocketAddr,
        domain: &str,
        qtype: RecordType,
        rate_action: Option<&str>,
    ) -> Message {
        if qtype == RecordType::ANY && !self.allow_any_queries {
            self.stats.inc_refusal();
            self.log_query(
                src_addr,
                domain,
                qtype,
                ResponseCode::Refused,
                None,
                None,
                None,
                Some("ANY_DISABLED"),
            );
            return error_response(query, ResponseCode::Refused);
        }

        let now = Instant::now();
        let recursion_desired = query.recursion_desired();

        if self.cache.enabled() {
            if let Some(cached) = self.cache.get(query, now) {
                self.stats.inc_cache_hit();
                let response = finalize_forwarded_response(query, &cached);
                let (answer_ip, answer_txt) = extract_answer_log(&response);
                self.log_query(
                    src_addr,
                    domain,
                    qtype,
                    response.response_code(),
                    answer_ip,
                    answer_txt.as_deref(),
                    Some("cache"),
                    rate_action,
                );
                return response;
            }
            self.stats.inc_cache_miss();
        }

        if !recursion_desired {
            self.stats.inc_refusal();
            self.log_query(
                src_addr,
                domain,
                qtype,
                ResponseCode::Refused,
                None,
                None,
                None,
                Some("RD0_REFUSED"),
            );
            return error_response(query, ResponseCode::Refused);
        }

        let has_forwarders = self.forwarder.has_servers();
        if !has_forwarders && !self.recursion_enabled {
            self.stats.inc_servfail();
            self.log_query(
                src_addr,
                domain,
                qtype,
                ResponseCode::ServFail,
                None,
                None,
                Some("no-forwarder"),
                rate_action,
            );
            return error_response(query, ResponseCode::ServFail);
        }

        // Single-flight : une seule requête amont par clé simultanément.
        let lock = match CacheKey::from_query(query) {
            Some(key) => Some(self.in_flight_lock(key).await),
            None => None,
        };
        let _guard = match &lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };

        if self.cache.enabled() {
            if let Some(cached) = self.cache.get(query, Instant::now()) {
                self.stats.inc_cache_hit();
                let response = finalize_forwarded_response(query, &cached);
                let (answer_ip, answer_txt) = extract_answer_log(&response);
                self.log_query(
                    src_addr,
                    domain,
                    qtype,
                    response.response_code(),
                    answer_ip,
                    answer_txt.as_deref(),
                    Some("cache"),
                    rate_action,
                );
                return response;
            }
        }

        let (upstream_response, source) = if has_forwarders {
            self.stats.inc_forwarded();
            let forwarded = self.forwarder.forward(query).await;
            if forwarded.response_code() == ResponseCode::ServFail
                && self.recursive_fallback
                && self.recursion_enabled
            {
                self.stats.inc_recursive();
                (self.recursor.resolve(query).await, "recursive")
            } else {
                (forwarded, "forward")
            }
        } else {
            self.stats.inc_recursive();
            (self.recursor.resolve(query).await, "recursive")
        };

        if upstream_response.response_code() == ResponseCode::ServFail {
            self.stats.inc_servfail();
        }
        if self.cache.enabled() {
            self.cache.insert(query, &upstream_response, Instant::now());
        }
        let response = finalize_forwarded_response(query, &upstream_response);
        let (answer_ip, answer_txt) = extract_answer_log(&response);
        self.log_query(
            src_addr,
            domain,
            qtype,
            response.response_code(),
            answer_ip,
            answer_txt.as_deref(),
            Some(source),
            rate_action,
        );
        response
    }

    async fn in_flight_lock(&self, key: CacheKey) -> Arc<AsyncMutex<()>> {
        let mut map = self.in_flight.lock().await;
        if map.len() > 1024 {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(AsyncMutex::new(()));
        map.insert(key, Arc::downgrade(&lock));
        lock
    }

    async fn evaluate_listing_async(
        &self,
        domain: &str,
        qtype: RecordType,
    ) -> Option<ListingEvaluation> {
        let zone = self.find_zone(domain)?.clone();
        match qtype {
            RecordType::A | RecordType::TXT => {
                let Some(ip) = zone.extract_ip_from_domain(domain) else {
                    return Some(ListingEvaluation {
                        blocked: false,
                        source: None,
                        txt: None,
                        response_ip: zone.response_ip,
                    });
                };
                if self.whitelist.contains(ip) {
                    return Some(ListingEvaluation {
                        blocked: false,
                        source: None,
                        txt: None,
                        response_ip: zone.response_ip,
                    });
                }

                let (blocked, source) = zone.is_blocked_async(ip).await;
                let txt = if blocked && qtype == RecordType::TXT {
                    zone.get_txt_for_ip(ip)
                } else {
                    None
                };
                Some(ListingEvaluation {
                    blocked,
                    source,
                    txt,
                    response_ip: zone.response_ip,
                })
            }
            _ => Some(ListingEvaluation {
                blocked: false,
                source: None,
                txt: None,
                response_ip: zone.response_ip,
            }),
        }
    }

    #[allow(dead_code)]
    fn find_zone_and_check_a(
        &self,
        domain: &str,
    ) -> (Option<&Zone>, Option<String>, Option<Ipv4Addr>) {
        let zone = match self.find_zone(domain) {
            Some(z) => z,
            None => return (None, None, None),
        };

        let domain_lower = domain.to_lowercase();
        let zone_domain_lower = zone.domain_lowercase.to_lowercase();

        if !domain_lower.ends_with(&format!(".{}", zone_domain_lower)) {
            return (None, None, None);
        }

        let ip_part = &domain_lower[..domain_lower.len() - zone_domain_lower.len() - 1];
        let parts: Vec<&str> = ip_part.split('.').collect();

        if parts.len() < 4 {
            return (None, None, None);
        }

        let last_four = &parts[parts.len() - 4..];

        let domain_octets: Result<Vec<u8>, _> = last_four.iter().map(|s| s.parse::<u8>()).collect();

        let domain_octets = match domain_octets {
            Ok(o) if o.len() == 4 => o,
            _ => return (None, None, None),
        };

        let ip = Ipv4Addr::new(
            domain_octets[3],
            domain_octets[2],
            domain_octets[1],
            domain_octets[0],
        );

        if self.whitelist.contains(ip) {
            return (None, None, None);
        }

        if domain_octets == TEST_IP_OCTETS {
            debug!(
                "[{}] Test query detected for domain {}, returning positive",
                zone.domain, domain
            );
            return (Some(zone), Some("test".to_string()), Some(zone.response_ip));
        }

        let (blocked, source) = zone.is_blocked(ip);
        if blocked {
            (Some(zone), source, Some(ip))
        } else {
            (None, None, None)
        }
    }

    #[allow(dead_code)]
    fn find_zone_and_check_txt(
        &self,
        domain: &str,
    ) -> (
        Option<&Zone>,
        Option<String>,
        Option<Ipv4Addr>,
        Option<String>,
    ) {
        let zone = match self.find_zone(domain) {
            Some(z) => z,
            None => return (None, None, None, None),
        };

        let ip = match zone.extract_ip_from_domain(domain) {
            Some(ip) => ip,
            None => return (None, None, None, None),
        };

        if self.whitelist.contains(ip) {
            return (None, None, None, None);
        }

        let (blocked, source) = zone.is_blocked(ip);
        if blocked {
            let txt = zone.get_txt_for_ip(ip);
            (Some(zone), source, Some(ip), txt)
        } else {
            (None, None, None, None)
        }
    }

    pub fn start(
        &self,
        interface: &str,
        verbose: bool,
        _no_daemon: bool,
        stats_interval: Option<u64>,
    ) -> io::Result<()> {
        self.start_with_control(interface, verbose, _no_daemon, stats_interval, None, None)
    }

    /// Démarre le serveur avec des points de contrôle externes optionnels
    /// (utilisés par le service Windows pour l'arrêt et le rechargement).
    pub fn start_with_control(
        &self,
        interface: &str,
        verbose: bool,
        _no_daemon: bool,
        stats_interval: Option<u64>,
        control_rx: Option<tokio::sync::mpsc::UnboundedReceiver<ServerCommand>>,
        on_ready: Option<Box<dyn FnOnce() + Send>>,
    ) -> io::Result<()> {
        let address = parse_listen_address(interface)?;
        let server = Arc::new(self.clone());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(server.run(address, verbose, stats_interval, control_rx, on_ready))
    }

    async fn run(
        self: Arc<Self>,
        address: SocketAddr,
        verbose: bool,
        stats_interval: Option<u64>,
        mut control_rx: Option<tokio::sync::mpsc::UnboundedReceiver<ServerCommand>>,
        on_ready: Option<Box<dyn FnOnce() + Send>>,
    ) -> io::Result<()> {
        let udp_socket = tokio::net::UdpSocket::bind(address).await?;
        let tcp_listener = tokio::net::TcpListener::bind(address).await?;

        info!("temsdns v2.0.0 started on {} (UDP + TCP)", address);
        info!("Self-domain A/NS/SOA/MX/TXT record support enabled (case-insensitive)");
        info!("TXT record IP substitution enabled (@, @dotted, @reversed)");
        info!("Real-time DNSBL forwarding support enabled with recursive NS discovery");
        info!(
            "Test query support enabled (2.0.0.127.* -> {})",
            Ipv4Addr::from(TEST_IP_PREFIX)
        );

        if self.query_logger.is_enabled() {
            info!("Query logging enabled");
        }
        if self.cache.enabled() {
            info!("Forwarding cache enabled");
        }
        if self.forwarder.has_servers() {
            info!(
                "Forwarders: {} server(s), timeout {} ms, attempts {}",
                self.forwarder.servers().len(),
                self.forwarder.timeout().as_millis(),
                self.forwarder.attempts()
            );
        } else if self.recursion_enabled {
            info!(
                "No forwarders configured: direct recursive resolution from {} root server(s)",
                self.recursor.root_count()
            );
        } else {
            info!("Forwarding and recursive resolution disabled (no forwarder configured)");
        }
        if self.recursion_enabled {
            info!(
                "Recursive root resolution enabled (fallback after forwarder failure: {})",
                self.recursive_fallback
            );
        }
        if self.forward_acl.is_empty() {
            info!("allow-forward list is empty: external queries will be refused");
        } else {
            info!("allow-forward entries: {}", self.forward_acl.len());
        }
        info!(
            "Rate limiter: {}",
            if self.rate_limiter.enabled() {
                "enabled"
            } else {
                "disabled"
            }
        );

        for zone in self.zones.values() {
            let dnsbl_count = zone
                .sources
                .iter()
                .filter(|s| matches!(s, crate::zones::source::SourceType::Dnsbl(_)))
                .count();
            info!(
                "Zone: {} -> {} (self: {}, TXT: {}, MX: {}, {} sources, {} DNSBL forwarders)",
                zone.domain,
                zone.response_ip,
                zone.self_ip,
                zone.txt_records.len(),
                zone.mx_records.len(),
                zone.sources.len(),
                dnsbl_count
            );
        }

        if let Some(interval) = stats_interval {
            let server_for_stats = (*self).clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval.max(1)));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    server_for_stats.log_stats();
                }
            });
        }

        {
            let cache = self.cache.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    cache.purge_expired(Instant::now());
                }
            });
        }

        if let Some(master) = &self.replication_master {
            let master = Arc::clone(master);
            let _ = master.start();
            info!("Replication master scheduler started");
        }

        let udp_server = self.clone();
        let tcp_server = self.clone();
        let mut udp = tokio::spawn(async move {
            crate::dns::transport::run_udp(udp_server, udp_socket, verbose).await
        });
        let mut tcp = tokio::spawn(async move {
            crate::dns::transport::run_tcp(tcp_server, tcp_listener, verbose).await
        });

        let (signal_tx, mut signal_rx) = tokio::sync::mpsc::channel::<ServerCommand>(8);
        let _signal_tx_keep = signal_tx.clone();
        let signal_task = tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};

                let mut sighup = match signal(SignalKind::hangup()) {
                    Ok(signal) => signal,
                    Err(error) => {
                        error!("Failed to install SIGHUP handler: {}", error);
                        return;
                    }
                };
                let mut sigterm = match signal(SignalKind::terminate()) {
                    Ok(signal) => signal,
                    Err(error) => {
                        error!("Failed to install SIGTERM handler: {}", error);
                        return;
                    }
                };

                loop {
                    tokio::select! {
                        _ = sighup.recv() => {
                            if signal_tx.send(ServerCommand::Reload).await.is_err() {
                                break;
                            }
                        }
                        _ = sigterm.recv() => {
                            let _ = signal_tx.send(ServerCommand::Shutdown).await;
                            break;
                        }
                        _ = tokio::signal::ctrl_c() => {
                            let _ = signal_tx.send(ServerCommand::Shutdown).await;
                            break;
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                let _ = signal_tx.send(ServerCommand::Shutdown).await;
            }
        });

        if let Some(on_ready) = on_ready {
            on_ready();
        }

        loop {
            tokio::select! {
                result = &mut udp => {
                    tcp.abort();
                    signal_task.abort();
                    return match result {
                        Ok(result) => result,
                        Err(error) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
                    };
                }
                result = &mut tcp => {
                    udp.abort();
                    signal_task.abort();
                    return match result {
                        Ok(result) => result,
                        Err(error) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
                    };
                }
                event = signal_rx.recv() => {
                    match event {
                        Some(ServerCommand::Reload) => {
                            self.reload_all().await;
                        }
                        Some(ServerCommand::Shutdown) => {
                            info!("Shutdown signal received");
                            self.log_stats();
                            udp.abort();
                            tcp.abort();
                            signal_task.abort();
                            return Ok(());
                        }
                        None => {}
                    }
                }
                command = async {
                    match control_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match command {
                        Some(ServerCommand::Reload) => {
                            info!("Configuration reload requested by service control");
                            self.reload_all().await;
                        }
                        Some(ServerCommand::Shutdown) => {
                            info!("Shutdown requested by service control");
                            self.log_stats();
                            udp.abort();
                            tcp.abort();
                            signal_task.abort();
                            return Ok(());
                        }
                        None => {
                            // Le contrôleur externe s'est déconnecté : ne pas boucler.
                            control_rx = None;
                        }
                    }
                }
            }
        }
    }

    async fn reload_all(&self) {
        info!("Configuration reload triggered");
        let this = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            if !this.whitelist_sources.is_empty() {
                match this.whitelist.reload_from_sources(&this.whitelist_sources) {
                    Ok(()) => info!(
                        "Global whitelist reload complete ({} entries)",
                        this.whitelist.len()
                    ),
                    Err(error) => error!("Global whitelist reload failed: {}", error),
                }
            }

            if !this.forward_acl.files().is_empty() {
                match this.forward_acl.reload() {
                    Ok(()) => info!(
                        "allow-forward reload complete ({} entries)",
                        this.forward_acl.len()
                    ),
                    Err(error) => error!("allow-forward reload failed: {}", error),
                }
            }

            if this.blocked_domains.has_files() {
                match this.blocked_domains.reload() {
                    Ok(()) => info!(
                        "Blocked domains reload complete ({} patterns, {} client rules, {} exceptions)",
                        this.blocked_domains.len(),
                        this.blocked_domains.client_count(),
                        this.blocked_domains.exception_count()
                    ),
                    Err(error) => error!("Blocked domains reload failed: {}", error),
                }
            }

            if this.static_zones.has_files() {
                match this.static_zones.reload() {
                    Ok(()) => info!(
                        "Static zones reload complete ({} zone(s))",
                        this.static_zones.len()
                    ),
                    Err(error) => error!("Static zones reload failed: {}", error),
                }
            }

            for zone in this.zones.values() {
                info!("[{}] Reloading...", zone.domain);
                match zone.load_from_sources() {
                    Ok(new_data) => {
                        zone.update_data(new_data);
                        info!("[{}] Reload complete", zone.domain);
                    }
                    Err(e) => error!("[{}] Reload failed: {}", zone.domain, e),
                }
            }
        })
        .await;
        if let Err(error) = result {
            error!("Reload task failed: {}", error);
        }
        info!("Configuration reload finished");
    }
}

fn normalize_domain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn build_blocked_domain_response(query: &Message, qname: &Name, qtype: RecordType) -> Message {
    let mut response = response_template(query);
    response.set_recursion_available(true);
    if qtype == RecordType::A {
        response.set_response_code(ResponseCode::NoError);
        response.add_answer(Record::from_rdata(
            qname.clone(),
            A_RECORD_TTL,
            RData::A(A(BLOCKED_DOMAIN_RESPONSE_IP)),
        ));
    } else {
        response.set_response_code(ResponseCode::Refused);
    }
    response
}

fn extract_answer_log(response: &Message) -> (Option<Ipv4Addr>, Option<String>) {
    let mut ip = None;
    let mut txt = None;
    for record in response.answers() {
        match record.data() {
            Some(RData::A(a)) if ip.is_none() => ip = Some(a.0),
            Some(RData::TXT(data)) if txt.is_none() => {
                txt = data
                    .iter()
                    .next()
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
            }
            _ => {}
        }
    }
    (ip, txt)
}

pub fn parse_listen_address(interface: &str) -> io::Result<SocketAddr> {
    if let Ok(addr) = SocketAddr::from_str(interface) {
        return Ok(addr);
    }
    if let Ok(ip) = IpAddr::from_str(interface) {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("Invalid listening interface: {}", interface),
    ))
}

fn build_soa_record(owner: &Name, zone_domain: &str) -> Option<Record> {
    let mname = Name::from_ascii(format!("{}.", zone_domain)).ok()?;
    let rname = Name::from_ascii(format!("hostmaster.{}.", zone_domain)).ok()?;
    let soa = SOA::new(mname, rname, 1, 7200, 3600, 86400, 300);
    Some(Record::from_rdata(
        owner.clone(),
        NS_RECORD_TTL,
        RData::SOA(soa),
    ))
}

fn build_self_domain_response(
    query: &Message,
    qname: &Name,
    zone: &Zone,
    qtype: RecordType,
) -> Message {
    let mut response = response_template(query);
    response.set_authoritative(true);
    response.set_recursion_available(true);
    response.set_response_code(ResponseCode::NoError);

    match qtype {
        RecordType::A => {
            response.add_answer(Record::from_rdata(
                qname.clone(),
                A_RECORD_TTL,
                RData::A(A(zone.self_ip)),
            ));
        }
        RecordType::NS => {
            if let Ok(ns_name) = Name::from_ascii(format!("{}.", zone.domain)) {
                response.add_answer(Record::from_rdata(
                    qname.clone(),
                    NS_RECORD_TTL,
                    RData::NS(NS(ns_name)),
                ));
                response.add_additional(Record::from_rdata(
                    qname.clone(),
                    A_RECORD_TTL,
                    RData::A(A(zone.self_ip)),
                ));
            }
        }
        RecordType::SOA => {
            if let Some(record) = build_soa_record(qname, &zone.domain) {
                response.add_answer(record);
            }
        }
        RecordType::MX => {
            for mx in &zone.mx_records {
                let Ok(exchange) = Name::from_ascii(ensure_trailing_dot(&mx.server)) else {
                    continue;
                };
                response.add_answer(Record::from_rdata(
                    qname.clone(),
                    MX_RECORD_TTL,
                    RData::MX(MX::new(mx.priority, exchange)),
                ));
            }
        }
        RecordType::TXT => {
            for txt in &zone.txt_records {
                response.add_answer(Record::from_rdata(
                    qname.clone(),
                    TXT_RECORD_TTL,
                    RData::TXT(TXT::new(vec![txt.text.clone()])),
                ));
            }
        }
        _ => {}
    }

    if response.answers().is_empty() {
        // NODATA avec SOA pour le cache négatif.
        if let Some(soa) = build_soa_record(qname, &zone.domain) {
            response.add_name_server(soa);
        }
    }

    response
}

fn build_listing_response(
    query: &Message,
    qname: &Name,
    zone: &Zone,
    qtype: RecordType,
    blocked: bool,
    txt: Option<&str>,
    response_ip: Ipv4Addr,
) -> Message {
    let mut response = response_template(query);
    response.set_authoritative(true);
    response.set_recursion_available(true);

    if qtype == RecordType::A {
        if blocked {
            response.set_response_code(ResponseCode::NoError);
            response.add_answer(Record::from_rdata(
                qname.clone(),
                A_RECORD_TTL,
                RData::A(A(response_ip)),
            ));
        } else {
            response.set_response_code(ResponseCode::NXDomain);
            if let Some(soa) = build_soa_record(qname, &zone.domain) {
                response.add_name_server(soa);
            }
        }
        return response;
    }

    if qtype == RecordType::TXT {
        if blocked {
            if let Some(text) = txt {
                response.set_response_code(ResponseCode::NoError);
                response.add_answer(Record::from_rdata(
                    qname.clone(),
                    TXT_RECORD_TTL,
                    RData::TXT(TXT::new(vec![text.to_string()])),
                ));
            } else {
                response.set_response_code(ResponseCode::NXDomain);
                if let Some(soa) = build_soa_record(qname, &zone.domain) {
                    response.add_name_server(soa);
                }
            }
        } else {
            response.set_response_code(ResponseCode::NXDomain);
            if let Some(soa) = build_soa_record(qname, &zone.domain) {
                response.add_name_server(soa);
            }
        }
        return response;
    }

    // Type non supporté sur une zone DNSBL.
    response.set_response_code(ResponseCode::NotImp);
    response
}

fn ensure_trailing_dot(value: &str) -> String {
    if value.ends_with('.') {
        value.to_string()
    } else {
        format!("{}.", value)
    }
}

pub fn start_reloader(
    zones: Arc<HashMap<String, Zone>>,
    interval_minutes: u64,
    whitelist: Whitelist,
    whitelist_sources: Vec<String>,
    forward_acl: ForwardAcl,
    blocked_domains: BlockedDomains,
    static_zones: StaticZones,
) {
    if interval_minutes == 0 {
        return;
    }

    let interval = Duration::from_secs(interval_minutes * 60);
    info!(
        "Starting auto-reloader thread (interval: {} minutes)",
        interval_minutes
    );

    std::thread::spawn(move || loop {
        std::thread::sleep(interval);
        info!("Auto-reload triggered");

        if !whitelist_sources.is_empty() {
            match whitelist.reload_from_sources(&whitelist_sources) {
                Ok(()) => info!(
                    "Global whitelist reload complete ({} entries)",
                    whitelist.len()
                ),
                Err(error) => error!("Global whitelist reload failed: {}", error),
            }
        }

        if !forward_acl.files().is_empty() {
            match forward_acl.reload() {
                Ok(()) => info!(
                    "allow-forward reload complete ({} entries)",
                    forward_acl.len()
                ),
                Err(error) => error!("allow-forward reload failed: {}", error),
            }
        }

        if blocked_domains.has_files() {
            match blocked_domains.reload() {
                Ok(()) => info!(
                    "Blocked domains reload complete ({} patterns, {} client rules, {} exceptions)",
                    blocked_domains.len(),
                    blocked_domains.client_count(),
                    blocked_domains.exception_count()
                ),
                Err(error) => error!("Blocked domains reload failed: {}", error),
            }
        }

        if static_zones.has_files() {
            match static_zones.reload() {
                Ok(()) => info!(
                    "Static zones reload complete ({} zone(s))",
                    static_zones.len()
                ),
                Err(error) => error!("Static zones reload failed: {}", error),
            }
        }

        for zone in zones.values() {
            info!("[{}] Reloading...", zone.domain);
            match zone.load_from_sources() {
                Ok(new_data) => {
                    zone.update_data(new_data);
                    info!("[{}] Reload complete", zone.domain);
                }
                Err(e) => error!("[{}] Reload failed: {}", zone.domain, e),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::types::{MxRecord, TxtRecord};
    use crate::logging::dbl_saver::DblSaver;
    use crate::zones::source::SourceType;
    use crate::zones::zone::{Zone, ZoneData};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn whitelist_overrides_local_blocking_for_a_and_txt_queries() {
        let path = std::env::temp_dir().join(format!(
            "temsdns-whitelist-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "192.0.2.1\n").unwrap();
        let whitelist =
            Whitelist::load_from_sources(&[path.to_string_lossy().into_owned()]).unwrap();
        std::fs::remove_file(path).unwrap();

        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let zone = Zone::new(
            "example.test",
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 2),
            vec![TxtRecord {
                text: "listed".to_string(),
            }],
            Vec::<MxRecord>::new(),
            Vec::<SourceType>::new(),
            Arc::new(DblSaver::new(None).unwrap()),
        );
        let mut data = ZoneData::new();
        data.blocked_ips.insert(ip);
        zone.update_data(data);

        let mut zones = HashMap::new();
        zones.insert(zone.domain.clone(), zone);
        let server = DNSBLServer::with_zones_and_access_control(
            zones,
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            whitelist,
        );

        let query_domain = "1.2.0.192.example.test";
        assert!(server.find_zone_and_check_a(query_domain).0.is_none());
        assert!(server.find_zone_and_check_txt(query_domain).0.is_none());
    }

    fn make_query(name: &str, qtype: RecordType, rd: bool) -> Message {
        use hickory_proto::op::Query;
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(rd);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        msg
    }

    fn local_zone_server(
        allow_forward: bool,
        upstream: Option<SocketAddr>,
        rate_limiter: RateLimiter,
    ) -> DNSBLServer {
        use crate::dns::cache::CacheConfig;
        use crate::dns::forwarder::ForwarderConfig;
        use crate::security::rate_limit::RateLimiterConfig;
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let zone = Zone::new(
            "example.test",
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            vec![TxtRecord {
                text: "blocked @dotted".to_string(),
            }],
            Vec::<MxRecord>::new(),
            Vec::<SourceType>::new(),
            Arc::new(DblSaver::new(None).unwrap()),
        );
        let mut data = ZoneData::new();
        data.blocked_ips.insert(ip);
        zone.update_data(data);
        let mut zones = HashMap::new();
        zones.insert(zone.domain.clone(), zone);

        let acl_networks = if allow_forward {
            vec!["127.0.0.0/8".parse().unwrap()]
        } else {
            Vec::new()
        };
        let forwarder = ForwarderConfig {
            servers: upstream.into_iter().collect(),
            timeout: Duration::from_millis(1000),
            attempts: 1,
            max_concurrent: 16,
        };
        let _ = RateLimiterConfig::default();
        DNSBLServer::with_services(
            zones,
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
            ForwardAcl::new(acl_networks, Vec::new()).unwrap(),
            rate_limiter,
            DnsCache::new(CacheConfig::default()),
            Forwarder::new(forwarder),
        )
    }

    async fn spawn_counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use hickory_proto::rr::rdata::A;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Ok(request) = Message::from_vec(&buf[..size]) else {
                    continue;
                };
                let mut response = Message::new();
                response
                    .set_id(request.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NoError);
                *response.queries_mut() = request.queries().to_vec();
                response.add_answer(Record::from_rdata(
                    request.queries()[0].name().clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 7))),
                ));
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn local_zones_answer_authoritatively_and_never_forward() {
        let (upstream, upstream_count) = spawn_counting_upstream().await;
        let server = local_zone_server(true, Some(upstream), RateLimiter::new(Default::default()));
        let src: SocketAddr = "198.51.100.10:53000".parse().unwrap();

        // IP bloquée dans la zone locale.
        let response = server
            .handle_query_message(
                &make_query("1.2.0.192.example.test.", RecordType::A, true),
                src,
            )
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.authoritative());
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(127, 0, 0, 2))))
        );

        // Auto-domaine : A = self_ip.
        let response = server
            .handle_query_message(&make_query("example.test.", RecordType::A, true), src)
            .await
            .unwrap();
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(127, 0, 0, 1))))
        );

        // Sous-domaine inconnu de la zone locale : NXDOMAIN local, pas de forward.
        let response = server
            .handle_query_message(
                &make_query("unknown.example.test.", RecordType::A, true),
                src,
            )
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(response.authoritative());

        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn external_queries_require_allow_forward_and_use_cache() {
        let (upstream, upstream_count) = spawn_counting_upstream().await;
        let server = local_zone_server(true, Some(upstream), RateLimiter::new(Default::default()));
        let allowed: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let denied: SocketAddr = "198.51.100.10:53000".parse().unwrap();
        let query = make_query("www.remote.test.", RecordType::A, true);

        let refused = server.handle_query_message(&query, denied).await.unwrap();
        assert_eq!(refused.response_code(), ResponseCode::Refused);
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 0);

        let first = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(first.id(), 0x1234);
        assert_eq!(first.response_code(), ResponseCode::NoError);
        assert_eq!(
            first.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(203, 0, 113, 7))))
        );
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Deuxième requête : servie depuis le cache.
        let second = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(second.response_code(), ResponseCode::NoError);
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // RD=0 après mise en cache : le cache répond.
        let cached_non_recursive = make_query("www.remote.test.", RecordType::A, false);
        let response = server
            .handle_query_message(&cached_non_recursive, allowed)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);

        // RD=0 sans cache : REFUSED.
        let uncached_non_recursive = make_query("other.remote.test.", RecordType::A, false);
        let response = server
            .handle_query_message(&uncached_non_recursive, allowed)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    async fn spawn_delayed_counting_upstream(
        delay: Duration,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use hickory_proto::rr::rdata::A;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Ok(request) = Message::from_vec(&buf[..size]) else {
                    continue;
                };
                tokio::time::sleep(delay).await;
                let mut response = Message::new();
                response
                    .set_id(request.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NoError);
                *response.queries_mut() = request.queries().to_vec();
                response.add_answer(Record::from_rdata(
                    request.queries()[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 8))),
                ));
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn external_any_queries_are_refused_by_default_and_can_be_enabled() {
        let (upstream, upstream_count) = spawn_counting_upstream().await;
        let allowed: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let query = make_query("any.remote.test.", RecordType::ANY, true);

        let server = local_zone_server(true, Some(upstream), RateLimiter::new(Default::default()));
        let refused = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(refused.response_code(), ResponseCode::Refused);
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(server.stats_snapshot().refusals, 1);

        let server = local_zone_server(true, Some(upstream), RateLimiter::new(Default::default()))
            .with_allow_any_queries(true);
        let answer = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(answer.response_code(), ResponseCode::NoError);
        assert!(!answer.answers().is_empty());
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn external_queries_resolve_recursively_without_forwarder() {
        use crate::dns::recursor::{Recursor, RecursorConfig};
        let (root, root_count) = spawn_counting_upstream().await;
        let server = local_zone_server(true, None, RateLimiter::new(Default::default()))
            .with_recursion(
                Recursor::new(RecursorConfig {
                    root_servers: vec![root],
                    timeout: Duration::from_millis(500),
                    ..RecursorConfig::default()
                }),
                true,
                false,
            );
        let allowed: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let query = make_query("recursive.remote.test.", RecordType::A, true);

        let first = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(first.response_code(), ResponseCode::NoError);
        assert_eq!(
            first.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(203, 0, 113, 7))))
        );
        assert_eq!(root_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        let second = server.handle_query_message(&query, allowed).await.unwrap();
        assert_eq!(second.response_code(), ResponseCode::NoError);
        assert_eq!(root_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(server.stats_snapshot().recursive_queries, 1);
    }

    #[tokio::test]
    async fn concurrent_identical_queries_share_single_upstream_request() {
        let (upstream, upstream_count) =
            spawn_delayed_counting_upstream(Duration::from_millis(120)).await;
        let server = Arc::new(local_zone_server(
            true,
            Some(upstream),
            RateLimiter::new(Default::default()),
        ));
        let allowed: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let query = make_query("singleflight.remote.test.", RecordType::A, true);

        let first = {
            let server = server.clone();
            let query = query.clone();
            tokio::spawn(async move { server.handle_query_message(&query, allowed).await })
        };
        let second = {
            let server = server.clone();
            let query = query.clone();
            tokio::spawn(async move { server.handle_query_message(&query, allowed).await })
        };

        let (first, second) = tokio::join!(first, second);
        let first = first.unwrap().unwrap();
        let second = second.unwrap().unwrap();
        assert_eq!(first.response_code(), ResponseCode::NoError);
        assert_eq!(second.response_code(), ResponseCode::NoError);
        assert_eq!(upstream_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        let stats = server.stats_snapshot();
        assert_eq!(stats.queries_total, 2);
        assert_eq!(stats.forwarded_queries, 1);
    }

    #[tokio::test]
    async fn rate_limiter_refuses_excess_and_isolates_clients() {
        use crate::security::rate_limit::{RateLimiterConfig, RatePolicy};
        let limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: RatePolicy::Limited {
                rate_per_second: 1.0,
                burst: 1,
                max_delay: Duration::from_secs(0),
                cooldown: Duration::from_secs(0),
            },
            rules: Vec::new(),
            ipv6_prefix: 64,
            max_buckets: 100,
        });
        let server = local_zone_server(false, None, limiter);
        let client_a: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let client_b: SocketAddr = "127.0.0.2:53000".parse().unwrap();
        let local_query = make_query("example.test.", RecordType::A, true);

        let first = server
            .handle_query_message(&local_query, client_a)
            .await
            .unwrap();
        assert_eq!(first.response_code(), ResponseCode::NoError);
        let second = server
            .handle_query_message(&local_query, client_a)
            .await
            .unwrap();
        assert_eq!(second.response_code(), ResponseCode::Refused);
        let other = server
            .handle_query_message(&local_query, client_b)
            .await
            .unwrap();
        assert_eq!(other.response_code(), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn blocked_domains_apply_globally_or_per_client_with_exceptions() {
        use crate::security::blocked_domains::BlockedDomains;
        let path = std::env::temp_dir().join(format!(
            "temsdns-blocked-server-{}-{}.txt",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "blocked.test\n*.wild.test\n").unwrap();
        let domains_file = Some(path.to_string_lossy().into_owned());

        let global = BlockedDomains::new(
            domains_file.clone(),
            vec![],
            vec![],
            vec!["127.0.0.2".parse().unwrap()],
            vec![],
        )
        .unwrap();
        let server = DNSBLServer::with_zones_and_access_control(
            HashMap::new(),
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
        )
        .with_blocked_domains(global);

        let client_a: SocketAddr = "127.0.0.1:53000".parse().unwrap();
        let client_exception: SocketAddr = "127.0.0.2:53000".parse().unwrap();
        let blocked_a = make_query("blocked.test.", RecordType::A, true);
        let response = server
            .handle_query_message(&blocked_a, client_a)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(BLOCKED_DOMAIN_RESPONSE_IP)))
        );

        let wildcard_a = make_query("sub.wild.test.", RecordType::A, true);
        let response = server
            .handle_query_message(&wildcard_a, client_a)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(127, 0, 0, 66))))
        );

        let blocked_txt = make_query("blocked.test.", RecordType::TXT, true);
        let response = server
            .handle_query_message(&blocked_txt, client_a)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);

        let exception_a = make_query("blocked.test.", RecordType::A, true);
        let response = server
            .handle_query_message(&exception_a, client_exception)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(server.stats_snapshot().domain_blocked, 3);

        let scoped = BlockedDomains::new(
            domains_file,
            vec!["127.0.0.1".parse().unwrap()],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let scoped_server = DNSBLServer::with_zones_and_access_control(
            HashMap::new(),
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
        )
        .with_blocked_domains(scoped);
        let response = scoped_server
            .handle_query_message(&blocked_a, client_a)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        let response = scoped_server
            .handle_query_message(&blocked_a, client_exception)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);

        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn static_zones_answer_and_blocked_domains_take_priority() {
        use crate::security::blocked_domains::BlockedDomains;
        use crate::zones::static_zone::{StaticZoneConfig, StaticZones, DEFAULT_STATIC_ZONE_TTL};
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let zone_path = std::env::temp_dir().join(format!("temsdns-static-{}.zone", suffix));
        let blocked_path = std::env::temp_dir().join(format!("temsdns-blocked-{}.txt", suffix));
        std::fs::write(
            &zone_path,
            "@\t300\tA\t192.0.2.55\nwww   300   A   192.0.2.56\n",
        )
        .unwrap();
        std::fs::write(&blocked_path, "www.static.test\n").unwrap();

        let static_zones = StaticZones::load(vec![StaticZoneConfig {
            domain: "static.test".to_string(),
            file: zone_path.to_string_lossy().into_owned(),
            ttl: DEFAULT_STATIC_ZONE_TTL,
            clients: Vec::new(),
            client_files: Vec::new(),
            allow_any: false,
            view: None,
        }])
        .unwrap();
        let blocked_domains = BlockedDomains::new(
            Some(blocked_path.to_string_lossy().into_owned()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let server = DNSBLServer::with_zones_and_access_control(
            HashMap::new(),
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
        )
        .with_blocked_domains(blocked_domains)
        .with_static_zones(static_zones);
        let client: SocketAddr = "127.0.0.1:53000".parse().unwrap();

        let response = server
            .handle_query_message(&make_query("static.test.", RecordType::A, true), client)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.authoritative());
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(192, 0, 2, 55))))
        );

        let response = server
            .handle_query_message(&make_query("www.static.test.", RecordType::A, true), client)
            .await
            .unwrap();
        assert_eq!(
            response.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(127, 0, 0, 66))))
        );

        let response = server
            .handle_query_message(&make_query("static.test.", RecordType::ANY, true), client)
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);

        let response = server
            .handle_query_message(
                &make_query("missing.static.test.", RecordType::A, true),
                client,
            )
            .await
            .unwrap();
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(matches!(
            response.name_servers()[0].data(),
            Some(RData::SOA(_))
        ));

        std::fs::remove_file(zone_path).unwrap();
        std::fs::remove_file(blocked_path).unwrap();
    }

    #[test]
    fn zone_matching_respects_label_boundary_and_longest_suffix() {
        let make_zone = |domain: &str| {
            Zone::new(
                domain,
                Ipv4Addr::new(127, 0, 0, 2),
                Ipv4Addr::new(127, 0, 0, 2),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Arc::new(DblSaver::new(None).unwrap()),
            )
        };
        let mut zones = HashMap::new();
        zones.insert("example.test".to_string(), make_zone("example.test"));
        zones.insert(
            "sub.example.test".to_string(),
            make_zone("sub.example.test"),
        );
        let server = DNSBLServer::with_zones_and_access_control(
            zones,
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
        );

        assert!(server.find_zone("notexample.test").is_none());
        assert_eq!(
            server.find_zone("a.example.test").unwrap().domain,
            "example.test"
        );
        assert_eq!(
            server.find_zone("a.sub.example.test").unwrap().domain,
            "sub.example.test"
        );
        assert!(server.find_zone("example.test").is_some());
    }
}
