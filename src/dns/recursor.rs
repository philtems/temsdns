use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use log::debug;
use tokio::sync::Semaphore;

use crate::dns::forwarder::exchange_dns;
use crate::dns::message::{error_response, response_template, SERVER_MAX_UDP_PAYLOAD};

#[derive(Debug, Clone)]
pub struct RecursorConfig {
    /// Serveurs racine à interroger en premier. Si vide, les hints intégrés sont utilisés.
    pub root_servers: Vec<SocketAddr>,
    /// Timeout d'un échange avec un serveur faisant autorité.
    pub timeout: Duration,
    /// Nombre maximal de requêtes récursives simultanées.
    pub max_concurrent: usize,
    /// Port utilisé pour les serveurs délégués (glue). 53 en production.
    pub default_port: u16,
    /// Profondeur maximale (CNAME et résolution d'adresses de NS).
    pub max_depth: usize,
    /// Active le cache interne des délégations et des adresses de NS.
    pub cache_enabled: bool,
    /// Durée maximale de conservation d'une entrée du cache (plafonne les TTL).
    pub cache_ttl: Duration,
    /// Nombre maximal d'entrées par cache (délégations et adresses de NS).
    pub cache_max_entries: usize,
}

impl Default for RecursorConfig {
    fn default() -> Self {
        RecursorConfig {
            root_servers: builtin_root_servers(),
            timeout: Duration::from_secs(2),
            max_concurrent: 256,
            default_port: 53,
            max_depth: 16,
            cache_enabled: true,
            cache_ttl: Duration::from_secs(3600),
            cache_max_entries: 10_000,
        }
    }
}

/// Hints IPv4 des 13 serveurs racine.
pub fn builtin_root_servers() -> Vec<SocketAddr> {
    const ROOT_IPS: [Ipv4Addr; 13] = [
        Ipv4Addr::new(198, 41, 0, 4),
        Ipv4Addr::new(170, 247, 170, 2),
        Ipv4Addr::new(192, 33, 4, 12),
        Ipv4Addr::new(199, 7, 91, 13),
        Ipv4Addr::new(192, 203, 230, 10),
        Ipv4Addr::new(192, 5, 5, 241),
        Ipv4Addr::new(192, 112, 36, 4),
        Ipv4Addr::new(198, 97, 190, 53),
        Ipv4Addr::new(192, 36, 148, 17),
        Ipv4Addr::new(192, 58, 128, 30),
        Ipv4Addr::new(193, 0, 14, 129),
        Ipv4Addr::new(199, 7, 83, 42),
        Ipv4Addr::new(202, 12, 27, 33),
    ];
    ROOT_IPS
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), 53))
        .collect()
}

#[derive(Debug, Clone)]
struct ResolveResult {
    response_code: ResponseCode,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additionals: Vec<Record>,
}

#[derive(Debug, Clone)]
struct CachedDelegation {
    servers: Vec<SocketAddr>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedAddresses {
    addresses: Vec<SocketAddr>,
    expires_at: Instant,
}

pub struct Recursor {
    config: RecursorConfig,
    root_servers: Vec<SocketAddr>,
    semaphore: Arc<Semaphore>,
    delegations: RwLock<HashMap<String, CachedDelegation>>,
    ns_addresses: RwLock<HashMap<String, CachedAddresses>>,
}

impl Recursor {
    pub fn new(mut config: RecursorConfig) -> Self {
        if config.root_servers.is_empty() {
            config.root_servers = builtin_root_servers();
        }
        let max_concurrent = config.max_concurrent.max(1);
        let root_servers = config.root_servers.clone();
        Recursor {
            config,
            root_servers,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            delegations: RwLock::new(HashMap::new()),
            ns_addresses: RwLock::new(HashMap::new()),
        }
    }

    pub fn root_count(&self) -> usize {
        self.root_servers.len()
    }

    /// Nombre d'entrées actuellement en cache (délégations + adresses de NS).
    pub fn cache_len(&self) -> usize {
        self.delegations.read().unwrap().len() + self.ns_addresses.read().unwrap().len()
    }

    fn lookup_delegation(&self, qname: &Name) -> Option<(String, CachedDelegation)> {
        if !self.config.cache_enabled || self.config.cache_ttl.is_zero() {
            return None;
        }
        let target = name_key(qname);
        let now = Instant::now();
        let mut cache = self.delegations.write().unwrap();
        cache.retain(|_, entry| entry.expires_at > now);

        let mut best: Option<(String, CachedDelegation)> = None;
        for (zone, entry) in cache.iter() {
            if !is_domain_or_subdomain(&target, zone) {
                continue;
            }
            let better = best
                .as_ref()
                .map(|(current, _)| zone.len() > current.len())
                .unwrap_or(true);
            if better {
                best = Some((zone.clone(), entry.clone()));
            }
        }
        best
    }

    fn store_delegation(&self, zone: &Name, servers: &[SocketAddr], record_ttl: u32) {
        if !self.config.cache_enabled || servers.is_empty() {
            return;
        }
        let key = name_key(zone);
        if key.is_empty() {
            return;
        }
        let ttl = self.effective_ttl(record_ttl);
        if ttl == 0 {
            return;
        }
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl as u64);
        let max_entries = self.config.cache_max_entries.max(1);
        let mut cache = self.delegations.write().unwrap();
        if !cache.contains_key(&key) && cache.len() >= max_entries {
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= max_entries {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(
            key,
            CachedDelegation {
                servers: servers.to_vec(),
                expires_at,
            },
        );
    }

    fn remove_delegation(&self, zone_key: &str) {
        self.delegations.write().unwrap().remove(zone_key);
    }

    fn lookup_ns_addresses(&self, ns_name: &Name) -> Option<Vec<SocketAddr>> {
        if !self.config.cache_enabled || self.config.cache_ttl.is_zero() {
            return None;
        }
        let key = name_key(ns_name);
        let now = Instant::now();
        let mut cache = self.ns_addresses.write().unwrap();
        match cache.get(&key) {
            Some(entry) if entry.expires_at > now => Some(entry.addresses.clone()),
            Some(_) => {
                cache.remove(&key);
                None
            }
            None => None,
        }
    }

    fn store_ns_addresses(&self, ns_name: &Name, addresses: &[SocketAddr], record_ttl: u32) {
        if !self.config.cache_enabled || addresses.is_empty() {
            return;
        }
        let key = name_key(ns_name);
        if key.is_empty() {
            return;
        }
        let ttl = self.effective_ttl(record_ttl);
        if ttl == 0 {
            return;
        }
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl as u64);
        let max_entries = self.config.cache_max_entries.max(1);
        let mut cache = self.ns_addresses.write().unwrap();
        if !cache.contains_key(&key) && cache.len() >= max_entries {
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= max_entries {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(
            key,
            CachedAddresses {
                addresses: addresses.to_vec(),
                expires_at,
            },
        );
    }

    fn effective_ttl(&self, record_ttl: u32) -> u32 {
        if !self.config.cache_enabled {
            return 0;
        }
        let cap = self.config.cache_ttl.as_secs().min(u32::MAX as u64) as u32;
        if cap == 0 {
            return 0;
        }
        record_ttl.min(cap)
    }

    /// Résout une requête par récursion itérative en partant des serveurs
    /// racine. Retourne une réponse complète ou `SERVFAIL`.
    pub async fn resolve(&self, query: &Message) -> Message {
        let Some(question) = query.queries().first() else {
            return error_response(query, ResponseCode::FormErr);
        };

        let _permit = match self.semaphore.acquire().await {
            Ok(permit) => permit,
            Err(_) => return error_response(query, ResponseCode::ServFail),
        };

        let timeout = self.config.timeout.max(Duration::from_millis(1));
        let overall_timeout = timeout
            .checked_mul(4)
            .unwrap_or_else(|| Duration::from_secs(30));
        let deadline = Instant::now() + overall_timeout;
        let dnssec_ok = query
            .extensions()
            .as_ref()
            .map(|edns| edns.dnssec_ok())
            .unwrap_or(false);

        let qname = question.name().clone();
        let mut visited = Vec::new();
        let result = self
            .resolve_question(
                qname.clone(),
                question.query_type(),
                question.query_class(),
                0,
                &mut visited,
                deadline,
                query.checking_disabled(),
                dnssec_ok,
            )
            .await;

        match result {
            Ok(resolved) => {
                let mut response = response_template(query);
                response.set_recursion_available(true);
                response.set_response_code(resolved.response_code);
                response.add_answers(resolved.answers);
                response.add_name_servers(resolved.authority);
                response.add_additionals(resolved.additionals);
                response
            }
            Err(error) => {
                debug!("Recursive resolution failed for {}: {}", qname, error);
                error_response(query, ResponseCode::ServFail)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_question<'a>(
        &'a self,
        qname: Name,
        qtype: RecordType,
        qclass: DNSClass,
        depth: usize,
        visited: &'a mut Vec<Name>,
        deadline: Instant,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Pin<Box<dyn Future<Output = Result<ResolveResult, String>> + Send + 'a>> {
        Box::pin(async move {
            if depth > self.config.max_depth {
                return Err("maximum recursion depth exceeded".to_string());
            }
            if visited.iter().any(|seen| same_name(seen, &qname)) {
                return Err("CNAME loop detected".to_string());
            }
            if Instant::now() >= deadline {
                return Err("recursion deadline exceeded".to_string());
            }

            visited.push(qname.clone());
            let outcome = self
                .resolve_question_inner(
                    &qname,
                    qtype,
                    qclass,
                    depth,
                    visited,
                    deadline,
                    checking_disabled,
                    dnssec_ok,
                )
                .await;
            visited.pop();
            outcome
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_question_inner(
        &self,
        qname: &Name,
        qtype: RecordType,
        qclass: DNSClass,
        depth: usize,
        visited: &mut Vec<Name>,
        deadline: Instant,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Result<ResolveResult, String> {
        if let Some((zone_key, delegation)) = self.lookup_delegation(qname) {
            match self
                .resolve_question_from_servers(
                    qname,
                    qtype,
                    qclass,
                    depth,
                    visited,
                    deadline,
                    checking_disabled,
                    dnssec_ok,
                    delegation.servers,
                )
                .await
            {
                Ok(result) => return Ok(result),
                Err(error) => {
                    debug!(
                        "Cached delegation for {} failed ({}), retrying from root servers",
                        zone_key, error
                    );
                    self.remove_delegation(&zone_key);
                }
            }
        }

        self.resolve_question_from_servers(
            qname,
            qtype,
            qclass,
            depth,
            visited,
            deadline,
            checking_disabled,
            dnssec_ok,
            self.root_servers.clone(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_question_from_servers(
        &self,
        qname: &Name,
        qtype: RecordType,
        qclass: DNSClass,
        depth: usize,
        visited: &mut Vec<Name>,
        deadline: Instant,
        checking_disabled: bool,
        dnssec_ok: bool,
        mut servers: Vec<SocketAddr>,
    ) -> Result<ResolveResult, String> {
        let delegation_limit = self.config.max_depth.max(1);

        for _ in 0..delegation_limit {
            let response = self
                .query_servers(
                    &servers,
                    qname,
                    qtype,
                    qclass,
                    deadline,
                    checking_disabled,
                    dnssec_ok,
                )
                .await?;

            match response.response_code() {
                ResponseCode::NXDomain => {
                    return Ok(ResolveResult {
                        response_code: ResponseCode::NXDomain,
                        answers: Vec::new(),
                        authority: response.name_servers().to_vec(),
                        additionals: response.additionals().to_vec(),
                    });
                }
                ResponseCode::NoError => {}
                other => return Err(format!("authoritative server returned {:?}", other)),
            }

            let answers = response.answers();
            if !answers.is_empty() {
                if qtype != RecordType::CNAME && qtype != RecordType::ANY {
                    let has_requested_type =
                        answers.iter().any(|record| record.record_type() == qtype);
                    if !has_requested_type {
                        if let Some(cname_record) = answers.iter().find(|record| {
                            record.record_type() == RecordType::CNAME
                                && same_name(record.name(), qname)
                        }) {
                            if let Some(RData::CNAME(target)) = cname_record.data() {
                                let target = target.0.clone();
                                let mut combined = vec![cname_record.clone()];
                                let target_result = self
                                    .resolve_question(
                                        target,
                                        qtype,
                                        qclass,
                                        depth + 1,
                                        visited,
                                        deadline,
                                        checking_disabled,
                                        dnssec_ok,
                                    )
                                    .await?;
                                combined.extend(target_result.answers);
                                return Ok(ResolveResult {
                                    response_code: target_result.response_code,
                                    answers: combined,
                                    authority: target_result.authority,
                                    additionals: target_result.additionals,
                                });
                            }
                        }
                    }
                }

                return Ok(ResolveResult {
                    response_code: ResponseCode::NoError,
                    answers: answers.to_vec(),
                    authority: response.name_servers().to_vec(),
                    additionals: response.additionals().to_vec(),
                });
            }

            let authority = response.name_servers();
            let has_soa = authority
                .iter()
                .any(|record| record.record_type() == RecordType::SOA);
            let mut ns_entries: Vec<(Name, Name, u32)> = Vec::new();
            for record in authority {
                if let Some(RData::NS(ns)) = record.data() {
                    ns_entries.push((record.name().clone(), ns.0.clone(), record.ttl()));
                }
            }

            if !ns_entries.is_empty() && !has_soa {
                let target_key = name_key(qname);
                let delegation_zone = ns_entries
                    .iter()
                    .filter(|(owner, _, _)| is_domain_or_subdomain(&target_key, &name_key(owner)))
                    .max_by_key(|(owner, _, _)| name_key(owner).len())
                    .map(|(owner, _, _)| owner.clone())
                    .or_else(|| ns_entries.first().map(|(owner, _, _)| owner.clone()));
                let ns_ttl = delegation_zone.as_ref().and_then(|zone| {
                    ns_entries
                        .iter()
                        .filter(|(owner, _, _)| same_name(owner, zone))
                        .map(|(_, _, ttl)| *ttl)
                        .min()
                });
                let ns_names: Vec<Name> = ns_entries
                    .iter()
                    .filter(|(owner, _, _)| {
                        delegation_zone
                            .as_ref()
                            .map(|zone| same_name(owner, zone))
                            .unwrap_or(true)
                    })
                    .map(|(_, ns, _)| ns.clone())
                    .collect();

                let mut next_servers: Vec<SocketAddr> = Vec::new();
                let mut referral_ttl = ns_ttl;
                for ns_name in ns_names {
                    let mut found_glue = false;
                    for additional in response.additionals() {
                        if !same_name(additional.name(), &ns_name) {
                            continue;
                        }
                        match additional.data() {
                            Some(RData::A(a)) => {
                                next_servers.push(SocketAddr::new(
                                    IpAddr::V4(a.0),
                                    self.config.default_port,
                                ));
                                found_glue = true;
                                referral_ttl = Some(
                                    referral_ttl
                                        .map_or(additional.ttl(), |ttl| ttl.min(additional.ttl())),
                                );
                            }
                            Some(RData::AAAA(aaaa)) => {
                                next_servers.push(SocketAddr::new(
                                    IpAddr::V6(aaaa.0),
                                    self.config.default_port,
                                ));
                                found_glue = true;
                                referral_ttl = Some(
                                    referral_ttl
                                        .map_or(additional.ttl(), |ttl| ttl.min(additional.ttl())),
                                );
                            }
                            _ => {}
                        }
                    }

                    if !found_glue {
                        if let Ok(addresses) = self
                            .resolve_ns_addresses(
                                &ns_name,
                                depth + 1,
                                visited,
                                deadline,
                                checking_disabled,
                                dnssec_ok,
                            )
                            .await
                        {
                            next_servers.extend(addresses);
                        }
                    }
                }

                dedup_servers(&mut next_servers);
                if next_servers.is_empty() {
                    return Err("delegation without usable name server address".to_string());
                }
                if let (Some(zone), Some(ttl)) = (delegation_zone, referral_ttl) {
                    self.store_delegation(&zone, &next_servers, ttl);
                }
                servers = next_servers;
                continue;
            }

            // Pas de réponse et pas de délégation : NODATA.
            return Ok(ResolveResult {
                response_code: ResponseCode::NoError,
                answers: Vec::new(),
                authority: authority.to_vec(),
                additionals: response.additionals().to_vec(),
            });
        }

        Err("maximum delegation depth exceeded".to_string())
    }

    async fn resolve_ns_addresses(
        &self,
        ns_name: &Name,
        depth: usize,
        visited: &mut Vec<Name>,
        deadline: Instant,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Result<Vec<SocketAddr>, String> {
        if let Some(addresses) = self.lookup_ns_addresses(ns_name) {
            return Ok(addresses);
        }
        let mut addresses = Vec::new();
        let mut min_ttl: Option<u32> = None;
        for qtype in [RecordType::A, RecordType::AAAA] {
            let result = self
                .resolve_question(
                    ns_name.clone(),
                    qtype,
                    DNSClass::IN,
                    depth,
                    visited,
                    deadline,
                    checking_disabled,
                    dnssec_ok,
                )
                .await?;
            for record in result.answers {
                let ttl = record.ttl();
                match record.data() {
                    Some(RData::A(a)) => {
                        addresses.push(SocketAddr::new(IpAddr::V4(a.0), self.config.default_port));
                        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
                    }
                    Some(RData::AAAA(aaaa)) => {
                        addresses.push(SocketAddr::new(
                            IpAddr::V6(aaaa.0),
                            self.config.default_port,
                        ));
                        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
                    }
                    _ => {}
                }
            }
            if !addresses.is_empty() {
                break;
            }
        }
        dedup_servers(&mut addresses);
        if addresses.is_empty() {
            Err(format!("no address found for NS {}", ns_name))
        } else {
            if let Some(ttl) = min_ttl {
                self.store_ns_addresses(ns_name, &addresses, ttl);
            }
            Ok(addresses)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_servers(
        &self,
        servers: &[SocketAddr],
        qname: &Name,
        qtype: RecordType,
        qclass: DNSClass,
        deadline: Instant,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Result<Message, String> {
        let mut last_error = "no server available".to_string();

        for server in servers {
            let now = Instant::now();
            if now >= deadline {
                last_error = "recursion deadline exceeded".to_string();
                break;
            }
            let remaining = deadline
                .saturating_duration_since(now)
                .min(self.config.timeout);
            if remaining.is_zero() {
                last_error = "recursion deadline exceeded".to_string();
                break;
            }

            let mut internal_query = Message::new();
            let mut query = Query::query(qname.clone(), qtype);
            query.set_query_class(qclass);
            internal_query
                .set_id(rand::random::<u16>())
                .set_message_type(MessageType::Query)
                .set_recursion_desired(false)
                .set_checking_disabled(checking_disabled)
                .add_query(query);
            let mut edns = Edns::new();
            edns.set_version(0)
                .set_max_payload(SERVER_MAX_UDP_PAYLOAD)
                .set_dnssec_ok(dnssec_ok);
            internal_query.set_edns(edns);

            match exchange_dns(*server, &internal_query, remaining).await {
                Ok(response) => match response.response_code() {
                    ResponseCode::NoError | ResponseCode::NXDomain => return Ok(response),
                    other => {
                        debug!("Recursive query to {} returned {:?}", server, other);
                        last_error = format!("{} returned {:?}", server, other);
                    }
                },
                Err(error) => {
                    debug!("Recursive query to {} failed: {}", server, error);
                    last_error = format!("{}: {}", server, error);
                }
            }
        }

        Err(last_error)
    }
}

fn name_key(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

fn is_domain_or_subdomain(name: &str, zone: &str) -> bool {
    if zone.is_empty() {
        return true;
    }
    name == zone || name.ends_with(&format!(".{}", zone))
}

fn same_name(a: &Name, b: &Name) -> bool {
    let a = a.to_ascii();
    let b = b.to_ascii();
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn dedup_servers(servers: &mut Vec<SocketAddr>) {
    let mut seen = Vec::new();
    servers.retain(|server| {
        if seen.contains(server) {
            false
        } else {
            seen.push(*server);
            true
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, CNAME, SOA};
    use hickory_proto::rr::{RData as TestRData, Record as TestRecord};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    fn query(name: &str, qtype: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(0x1234)
            .set_message_type(MessageType::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        msg
    }

    async fn spawn_udp_server<F>(responder: F) -> (SocketAddr, Arc<AtomicUsize>)
    where
        F: Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        let responder = Arc::new(responder);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                count_clone.fetch_add(1, Ordering::SeqCst);
                let Ok(request) = Message::from_vec(&buf[..size]) else {
                    continue;
                };
                if let Some(mut response) = responder(&request) {
                    response.set_id(request.id());
                    response.set_message_type(MessageType::Response);
                    *response.queries_mut() = request.queries().to_vec();
                    let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
                }
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn resolves_directly_from_authoritative_root() {
        let (root, _) = spawn_udp_server(|request| {
            let q = &request.queries()[0];
            if q.query_type() == RecordType::A {
                let mut response = Message::new();
                response.set_response_code(ResponseCode::NoError);
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    60,
                    TestRData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
                ));
                Some(response)
            } else {
                None
            }
        })
        .await;

        let recursor = Recursor::new(RecursorConfig {
            root_servers: vec![root],
            timeout: Duration::from_millis(500),
            default_port: 53,
            ..RecursorConfig::default()
        });
        let response = recursor
            .resolve(&query("example.test.", RecordType::A))
            .await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(
            response.answers()[0].data(),
            Some(&TestRData::A(A(Ipv4Addr::new(203, 0, 113, 9))))
        );
    }

    #[tokio::test]
    async fn follows_referral_using_glue_and_default_port() {
        // Serveur enfant sur un port éphémère : le root renvoie un glue 127.0.0.1
        // et le recursor utilise default_port pour joindre l'enfant.
        let (child, child_count) = spawn_udp_server(|request| {
            let q = &request.queries()[0];
            let mut response = Message::new();
            response.set_response_code(ResponseCode::NoError);
            if q.query_type() == RecordType::A {
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    120,
                    TestRData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
            }
            Some(response)
        })
        .await;

        let (root, _) = spawn_udp_server(move |request| {
            let q = &request.queries()[0];
            if q.name().to_ascii().contains("example.test") {
                let mut response = Message::new();
                response.set_response_code(ResponseCode::NoError);
                response.add_name_server(TestRecord::from_rdata(
                    Name::from_ascii("test.").unwrap(),
                    3600,
                    TestRData::NS(hickory_proto::rr::rdata::NS(
                        Name::from_ascii("ns.test.").unwrap(),
                    )),
                ));
                response.add_additional(TestRecord::from_rdata(
                    Name::from_ascii("ns.test.").unwrap(),
                    3600,
                    TestRData::A(A(Ipv4Addr::new(127, 0, 0, 1))),
                ));
                Some(response)
            } else {
                None
            }
        })
        .await;

        let recursor = Recursor::new(RecursorConfig {
            root_servers: vec![root],
            timeout: Duration::from_millis(500),
            default_port: child.port(),
            ..RecursorConfig::default()
        });
        let response = recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(
            response.answers()[0].data(),
            Some(&TestRData::A(A(Ipv4Addr::new(192, 0, 2, 77))))
        );
        assert!(child_count.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn follows_cname_and_returns_nxdomain_soa() {
        let (root, _) = spawn_udp_server(|request| {
            let q = &request.queries()[0];
            let name = q.name().to_ascii();
            let mut response = Message::new();
            response.set_response_code(ResponseCode::NoError);
            if name.starts_with("alias.") {
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    60,
                    TestRData::CNAME(CNAME(Name::from_ascii("www.example.test.").unwrap())),
                ));
            } else if name.starts_with("www.") {
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    60,
                    TestRData::A(A(Ipv4Addr::new(198, 51, 100, 4))),
                ));
            } else if name.starts_with("missing.") {
                response.set_response_code(ResponseCode::NXDomain);
                response.add_name_server(TestRecord::from_rdata(
                    Name::from_ascii("test.").unwrap(),
                    300,
                    TestRData::SOA(SOA::new(
                        Name::from_ascii("ns.test.").unwrap(),
                        Name::from_ascii("hostmaster.test.").unwrap(),
                        1,
                        3600,
                        600,
                        86400,
                        120,
                    )),
                ));
            }
            Some(response)
        })
        .await;

        let recursor = Recursor::new(RecursorConfig {
            root_servers: vec![root],
            timeout: Duration::from_millis(500),
            ..RecursorConfig::default()
        });

        let response = recursor
            .resolve(&query("alias.example.test.", RecordType::A))
            .await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), 2);
        assert!(response
            .answers()
            .iter()
            .any(|record| matches!(record.data(), Some(TestRData::CNAME(_)))));
        assert!(response.answers().iter().any(|record| matches!(
            record.data(),
            Some(TestRData::A(a)) if a.0 == Ipv4Addr::new(198, 51, 100, 4)
        )));

        let response = recursor
            .resolve(&query("missing.example.test.", RecordType::A))
            .await;
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(response
            .name_servers()
            .iter()
            .any(|record| matches!(record.data(), Some(TestRData::SOA(_)))));
    }

    #[tokio::test]
    async fn caches_delegations_between_queries() {
        let (child, child_count) = spawn_udp_server(|request| {
            let q = &request.queries()[0];
            let mut response = Message::new();
            response.set_response_code(ResponseCode::NoError);
            if q.query_type() == RecordType::A {
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    120,
                    TestRData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
            }
            Some(response)
        })
        .await;

        let (root, root_count) = spawn_udp_server(move |request| {
            let q = &request.queries()[0];
            if q.name().to_ascii().ends_with("test.") {
                let mut response = Message::new();
                response.set_response_code(ResponseCode::NoError);
                response.add_name_server(TestRecord::from_rdata(
                    Name::from_ascii("test.").unwrap(),
                    60,
                    TestRData::NS(hickory_proto::rr::rdata::NS(
                        Name::from_ascii("ns.test.").unwrap(),
                    )),
                ));
                response.add_additional(TestRecord::from_rdata(
                    Name::from_ascii("ns.test.").unwrap(),
                    60,
                    TestRData::A(A(Ipv4Addr::new(127, 0, 0, 1))),
                ));
                Some(response)
            } else {
                None
            }
        })
        .await;

        let recursor = Recursor::new(RecursorConfig {
            root_servers: vec![root],
            timeout: Duration::from_millis(500),
            default_port: child.port(),
            cache_enabled: true,
            cache_ttl: Duration::from_secs(300),
            ..RecursorConfig::default()
        });

        let first = recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await;
        assert_eq!(first.response_code(), ResponseCode::NoError);
        assert_eq!(root_count.load(Ordering::SeqCst), 1);
        assert_eq!(child_count.load(Ordering::SeqCst), 1);
        assert!(recursor.cache_len() >= 1);

        let second = recursor
            .resolve(&query("other.example.test.", RecordType::A))
            .await;
        assert_eq!(second.response_code(), ResponseCode::NoError);
        assert_eq!(root_count.load(Ordering::SeqCst), 1);
        assert_eq!(child_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn recursor_cache_can_be_disabled() {
        let (child, _child_count) = spawn_udp_server(|request| {
            let q = &request.queries()[0];
            let mut response = Message::new();
            response.set_response_code(ResponseCode::NoError);
            if q.query_type() == RecordType::A {
                response.add_answer(TestRecord::from_rdata(
                    q.name().clone(),
                    120,
                    TestRData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
            }
            Some(response)
        })
        .await;

        let (root, root_count) = spawn_udp_server(move |request| {
            let q = &request.queries()[0];
            if q.name().to_ascii().ends_with("test.") {
                let mut response = Message::new();
                response.set_response_code(ResponseCode::NoError);
                response.add_name_server(TestRecord::from_rdata(
                    Name::from_ascii("test.").unwrap(),
                    60,
                    TestRData::NS(hickory_proto::rr::rdata::NS(
                        Name::from_ascii("ns.test.").unwrap(),
                    )),
                ));
                response.add_additional(TestRecord::from_rdata(
                    Name::from_ascii("ns.test.").unwrap(),
                    60,
                    TestRData::A(A(Ipv4Addr::new(127, 0, 0, 1))),
                ));
                Some(response)
            } else {
                None
            }
        })
        .await;

        let recursor = Recursor::new(RecursorConfig {
            root_servers: vec![root],
            timeout: Duration::from_millis(500),
            default_port: child.port(),
            cache_enabled: false,
            ..RecursorConfig::default()
        });

        let first = recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await;
        assert_eq!(first.response_code(), ResponseCode::NoError);
        let second = recursor
            .resolve(&query("other.example.test.", RecordType::A))
            .await;
        assert_eq!(second.response_code(), ResponseCode::NoError);
        assert_eq!(root_count.load(Ordering::SeqCst), 2);
        assert_eq!(recursor.cache_len(), 0);
    }
}
