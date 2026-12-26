use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnetwork::IpNetwork;

use crate::dns::message::{error_response, response_template};
use crate::replication::{
    RecordSnapshot, SnapshotNetwork, SnapshotRData, StaticSnapshot, ViewSnapshot, ZoneSnapshot,
};
use crate::utils;

pub const DEFAULT_STATIC_ZONE_TTL: u32 = 300;
const MAX_LOCAL_CNAME_CHAIN: usize = 16;

/// Une déclaration `[zone "exemple.com"]` du fichier de configuration.
/// Plusieurs déclarations pour le même domaine définissent plusieurs vues.
#[derive(Debug, Clone)]
pub struct StaticZoneConfig {
    pub domain: String,
    pub file: String,
    pub ttl: u32,
    pub clients: Vec<IpNetwork>,
    pub client_files: Vec<String>,
    pub allow_any: bool,
    pub view: Option<String>,
}

#[derive(Debug, Clone)]
struct StaticViewDefinition {
    file: String,
    ttl: u32,
    clients_inline: Vec<IpNetwork>,
    client_files: Vec<String>,
    allow_any: bool,
    view_label: Option<String>,
}

#[derive(Debug, Clone)]
struct StaticZoneDefinition {
    domain: String,
    views: Vec<StaticViewDefinition>,
}

#[derive(Debug, Clone)]
struct StaticRecord {
    ttl: u32,
    rdata: RData,
}

#[derive(Debug, Clone)]
struct StaticView {
    origin: String,
    default_ttl: u32,
    allow_any: bool,
    label: Option<String>,
    records: HashMap<String, Vec<StaticRecord>>,
}

#[derive(Debug, Clone)]
struct ClientStaticView {
    networks: Vec<IpNetwork>,
    view: Arc<StaticView>,
}

#[derive(Debug, Clone)]
struct StaticZone {
    domain: String,
    default_view: Arc<StaticView>,
    client_views: Vec<ClientStaticView>,
}

impl StaticZone {
    fn select_view(&self, client: IpAddr) -> &Arc<StaticView> {
        let mut best: Option<(u8, &Arc<StaticView>)> = None;
        for client_view in &self.client_views {
            for network in &client_view.networks {
                if network.contains(client) {
                    let prefix = network.prefix();
                    if best.map_or(true, |(current, _)| prefix > current) {
                        best = Some((prefix, &client_view.view));
                    }
                }
            }
        }
        best.map(|(_, view)| view).unwrap_or(&self.default_view)
    }
}

/// Réponse produite par une zone statique.
#[derive(Debug, Clone)]
pub struct StaticAnswer {
    pub response: Message,
    pub source: String,
}

/// Ensemble des zones autoritaires statiques configurables.
#[derive(Clone, Default)]
pub struct StaticZones {
    definitions: Arc<Vec<StaticZoneDefinition>>,
    zones: Arc<RwLock<HashMap<String, Arc<StaticZone>>>>,
    change_hook: Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

impl std::fmt::Debug for StaticZones {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StaticZones")
            .field("definitions", &self.definitions.len())
            .field(
                "zones",
                &self.zones.read().map(|zones| zones.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl StaticZones {
    /// Installe un callback appelé après chaque mise à jour de l'ensemble des
    /// zones (reload ou remplacement par snapshot).
    pub fn set_change_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.change_hook.write().unwrap() = hook;
    }

    fn notify_change(&self) {
        let hook = self.change_hook.read().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl StaticZones {
    pub fn load(configs: Vec<StaticZoneConfig>) -> Result<Self, String> {
        let definitions = group_definitions(configs)?;
        let mut zones = HashMap::new();
        for definition in &definitions {
            let zone = load_zone_definition(definition)?;
            zones.insert(definition.domain.clone(), Arc::new(zone));
        }
        Ok(StaticZones {
            definitions: Arc::new(definitions),
            zones: Arc::new(RwLock::new(zones)),
            change_hook: Arc::new(RwLock::new(None)),
        })
    }

    pub fn reload(&self) -> Result<(), String> {
        if self.definitions.is_empty() {
            return Ok(());
        }
        let previous = self.zones.read().unwrap().clone();
        let mut updated = HashMap::new();
        let mut errors = Vec::new();
        for definition in self.definitions.iter() {
            match load_zone_definition(definition) {
                Ok(zone) => {
                    updated.insert(definition.domain.clone(), Arc::new(zone));
                }
                Err(error) => {
                    errors.push(error);
                    if let Some(old_zone) = previous.get(&definition.domain) {
                        updated.insert(definition.domain.clone(), old_zone.clone());
                    }
                }
            }
        }
        *self.zones.write().unwrap() = updated;
        self.notify_change();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Construit l'ensemble des zones statiques à partir d'un snapshot
    /// (utilisé pour les zones répliquées sur un esclave).
    pub fn from_snapshot(snapshot: &StaticSnapshot) -> Result<Self, String> {
        let canonical = snapshot.canonicalized()?;
        let mut zones = HashMap::new();
        for zone in &canonical.zones {
            let imported = import_static_zone(zone)?;
            zones.insert(imported.domain.clone(), Arc::new(imported));
        }
        Ok(StaticZones {
            definitions: Arc::new(Vec::new()),
            zones: Arc::new(RwLock::new(zones)),
            change_hook: Arc::new(RwLock::new(None)),
        })
    }

    /// Remplace atomiquement l'ensemble des zones statiques servies par le
    /// contenu d'un snapshot. Refusé si des définitions locales existent.
    pub fn replace_snapshot(&self, snapshot: &StaticSnapshot) -> Result<(), String> {
        if !self.definitions.is_empty() {
            return Err(
                "Cannot replace local static zone definitions with a replicated snapshot"
                    .to_string(),
            );
        }
        let imported = Self::from_snapshot(snapshot)?;
        let new_zones = imported.zones.read().unwrap().clone();
        *self.zones.write().unwrap() = new_zones;
        self.notify_change();
        Ok(())
    }

    /// Exporte l'état résolu courant des zones statiques sous forme de
    /// snapshot canonique.
    pub fn snapshot(&self) -> Result<StaticSnapshot, String> {
        let zones = self.zones.read().unwrap();
        let mut exported = Vec::with_capacity(zones.len());
        for zone in zones.values() {
            exported.push(export_static_zone(zone)?);
        }
        StaticSnapshot::new(exported).canonicalized()
    }

    /// Digest SHA-256 du snapshot canonique courant.
    pub fn snapshot_digest(&self) -> Result<[u8; 32], String> {
        self.snapshot()?.digest()
    }

    pub fn len(&self) -> usize {
        self.zones.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.zones.read().unwrap().is_empty()
    }

    pub fn has_files(&self) -> bool {
        !self.definitions.is_empty()
    }

    pub fn domains(&self) -> Vec<String> {
        let zones = self.zones.read().unwrap();
        let mut domains: Vec<String> = zones.keys().cloned().collect();
        domains.sort();
        domains
    }

    pub fn find_zone_domain(&self, domain: &str) -> Option<String> {
        let normalized = normalize_domain(domain);
        let zones = self.zones.read().unwrap();
        find_zone_in_map(&zones, &normalized).map(|zone| zone.domain.clone())
    }

    pub fn resolve(
        &self,
        query: &Message,
        qname: &Name,
        domain: &str,
        qtype: RecordType,
        client: IpAddr,
    ) -> Option<StaticAnswer> {
        let normalized = normalize_domain(domain);
        let zones = self.zones.read().unwrap();
        let zone = find_zone_in_map(&zones, &normalized)?;
        let view = zone.select_view(client).clone();
        let source = match &view.label {
            Some(label) => format!("static:{}", label),
            None => "static".to_string(),
        };
        let response = build_response(&zones, query, qname, &normalized, qtype, client, &view);
        Some(StaticAnswer { response, source })
    }
}

fn network_to_snapshot(network: &IpNetwork) -> Result<SnapshotNetwork, String> {
    match network {
        IpNetwork::V4(net) => SnapshotNetwork::v4(net.network(), net.prefix()),
        IpNetwork::V6(net) => SnapshotNetwork::v6(net.network(), net.prefix()),
    }
}

fn snapshot_network_to_ipnetwork(network: &SnapshotNetwork) -> Result<IpNetwork, String> {
    match network {
        SnapshotNetwork::V4 {
            prefix_len,
            address,
        } => IpNetwork::new(IpAddr::V4(*address), *prefix_len)
            .map_err(|error| format!("Invalid IPv4 network: {}", error)),
        SnapshotNetwork::V6 {
            prefix_len,
            address,
        } => IpNetwork::new(IpAddr::V6(*address), *prefix_len)
            .map_err(|error| format!("Invalid IPv6 network: {}", error)),
    }
}

fn rdata_to_snapshot(rdata: &RData) -> Result<SnapshotRData, String> {
    match rdata {
        RData::A(A(address)) => Ok(SnapshotRData::A(*address)),
        RData::AAAA(AAAA(address)) => Ok(SnapshotRData::Aaaa(*address)),
        RData::CNAME(CNAME(name)) => Ok(SnapshotRData::Cname(normalize_domain(&name.to_ascii()))),
        RData::PTR(PTR(name)) => Ok(SnapshotRData::Ptr(normalize_domain(&name.to_ascii()))),
        RData::MX(mx) => Ok(SnapshotRData::Mx {
            preference: mx.preference(),
            exchange: normalize_domain(&mx.exchange().to_ascii()),
        }),
        RData::SRV(srv) => Ok(SnapshotRData::Srv {
            priority: srv.priority(),
            weight: srv.weight(),
            port: srv.port(),
            target: snapshot_name(srv.target()),
        }),
        RData::TXT(txt) => {
            let strings: Vec<Vec<u8>> = txt.txt_data().iter().map(|item| item.to_vec()).collect();
            if strings.is_empty() {
                return Err("TXT record without character-string".to_string());
            }
            Ok(SnapshotRData::Txt(strings))
        }
        other => Err(format!(
            "Unsupported record type in static zone snapshot: {:?}",
            other.record_type()
        )),
    }
}

fn snapshot_rdata_to_rdata(rdata: &SnapshotRData) -> Result<RData, String> {
    match rdata {
        SnapshotRData::A(address) => Ok(RData::A(A(*address))),
        SnapshotRData::Aaaa(address) => Ok(RData::AAAA(AAAA(*address))),
        SnapshotRData::Cname(target) => {
            let name = make_dns_name(target)
                .ok_or_else(|| format!("Invalid CNAME target in snapshot: {}", target))?;
            Ok(RData::CNAME(CNAME(name)))
        }
        SnapshotRData::Ptr(target) => {
            let name = make_dns_name(target)
                .ok_or_else(|| format!("Invalid PTR target in snapshot: {}", target))?;
            Ok(RData::PTR(PTR(name)))
        }
        SnapshotRData::Mx {
            preference,
            exchange,
        } => {
            let name = make_dns_name(exchange)
                .ok_or_else(|| format!("Invalid MX exchange in snapshot: {}", exchange))?;
            Ok(RData::MX(MX::new(*preference, name)))
        }
        SnapshotRData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            let name = make_dns_name(target)
                .ok_or_else(|| format!("Invalid SRV target in snapshot: {}", target))?;
            Ok(RData::SRV(SRV::new(*priority, *weight, *port, name)))
        }
        SnapshotRData::Txt(strings) => Ok(RData::TXT(TXT::from_bytes(
            strings.iter().map(|string| string.as_slice()).collect(),
        ))),
    }
}

fn export_view(
    view: &StaticView,
    is_default: bool,
    networks: Vec<SnapshotNetwork>,
) -> Result<ViewSnapshot, String> {
    let mut records = Vec::new();
    for (owner, owner_records) in &view.records {
        for record in owner_records {
            records.push(RecordSnapshot {
                owner: normalize_domain(owner),
                ttl: record.ttl,
                rdata: rdata_to_snapshot(&record.rdata)?,
            });
        }
    }
    Ok(ViewSnapshot {
        is_default,
        label: view.label.clone(),
        default_ttl: view.default_ttl,
        allow_any: view.allow_any,
        networks,
        records,
    })
}

fn export_static_zone(zone: &StaticZone) -> Result<ZoneSnapshot, String> {
    let mut views = Vec::with_capacity(1 + zone.client_views.len());
    views.push(export_view(&zone.default_view, true, Vec::new())?);
    for client_view in &zone.client_views {
        let networks = client_view
            .networks
            .iter()
            .map(network_to_snapshot)
            .collect::<Result<Vec<_>, _>>()?;
        views.push(export_view(&client_view.view, false, networks)?);
    }
    Ok(ZoneSnapshot {
        domain: normalize_domain(&zone.domain),
        views,
    })
}

fn import_records(
    records: &[RecordSnapshot],
) -> Result<HashMap<String, Vec<StaticRecord>>, String> {
    let mut result: HashMap<String, Vec<StaticRecord>> = HashMap::new();
    for record in records {
        let rdata = snapshot_rdata_to_rdata(&record.rdata)?;
        result
            .entry(record.owner.clone())
            .or_default()
            .push(StaticRecord {
                ttl: record.ttl,
                rdata,
            });
    }
    Ok(result)
}

fn import_static_zone(zone: &ZoneSnapshot) -> Result<StaticZone, String> {
    let mut default_view: Option<Arc<StaticView>> = None;
    let mut client_views = Vec::new();
    for view in &zone.views {
        let static_view = Arc::new(StaticView {
            origin: zone.domain.clone(),
            default_ttl: view.default_ttl,
            allow_any: view.allow_any,
            label: view.label.clone(),
            records: import_records(&view.records)?,
        });
        if view.is_default {
            if default_view.is_some() {
                return Err(format!(
                    "Static zone {} has multiple default views in snapshot",
                    zone.domain
                ));
            }
            default_view = Some(static_view);
        } else {
            let networks = view
                .networks
                .iter()
                .map(snapshot_network_to_ipnetwork)
                .collect::<Result<Vec<_>, _>>()?;
            client_views.push(ClientStaticView {
                networks,
                view: static_view,
            });
        }
    }
    let default_view = default_view.ok_or_else(|| {
        format!(
            "Static zone {} has no default view in snapshot",
            zone.domain
        )
    })?;
    Ok(StaticZone {
        domain: zone.domain.clone(),
        default_view,
        client_views,
    })
}

fn group_definitions(configs: Vec<StaticZoneConfig>) -> Result<Vec<StaticZoneDefinition>, String> {
    let mut definitions: Vec<StaticZoneDefinition> = Vec::new();
    let mut indices: HashMap<String, usize> = HashMap::new();
    for config in configs {
        let domain = normalize_domain(&config.domain);
        if domain.is_empty() {
            return Err("Static zone with empty domain".to_string());
        }
        validate_dns_name(&domain).map_err(|error| {
            format!("Invalid static zone domain '{}': {}", config.domain, error)
        })?;
        let view = StaticViewDefinition {
            file: config.file,
            ttl: config.ttl,
            clients_inline: config.clients,
            client_files: config.client_files,
            allow_any: config.allow_any,
            view_label: config.view,
        };
        if let Some(&index) = indices.get(&domain) {
            definitions[index].views.push(view);
        } else {
            let index = definitions.len();
            indices.insert(domain.clone(), index);
            definitions.push(StaticZoneDefinition {
                domain,
                views: vec![view],
            });
        }
    }
    Ok(definitions)
}

fn load_zone_definition(definition: &StaticZoneDefinition) -> Result<StaticZone, String> {
    let mut default_view: Option<Arc<StaticView>> = None;
    let mut client_views = Vec::new();
    let mut seen_networks: Vec<IpNetwork> = Vec::new();

    for view_def in &definition.views {
        let mut networks = view_def.clients_inline.clone();
        for file in &view_def.client_files {
            let mut loaded = load_network_file(file)?;
            networks.append(&mut loaded);
        }
        let is_default = networks.is_empty() && view_def.client_files.is_empty();
        if !is_default && networks.is_empty() {
            return Err(format!(
                "Static zone {} view has an empty clients list",
                definition.domain
            ));
        }
        if !is_default {
            for network in &networks {
                if seen_networks.contains(network) {
                    return Err(format!(
                        "Duplicate client network {} in static zone {}",
                        network, definition.domain
                    ));
                }
                seen_networks.push(*network);
            }
        }

        let view = Arc::new(parse_zone_file(
            &view_def.file,
            &definition.domain,
            view_def.ttl,
            view_def.allow_any,
            view_def.view_label.clone(),
        )?);

        if is_default {
            if default_view.is_some() {
                return Err(format!(
                    "Static zone {} has multiple default views",
                    definition.domain
                ));
            }
            default_view = Some(view);
        } else {
            client_views.push(ClientStaticView { networks, view });
        }
    }

    let default_view = default_view.ok_or_else(|| {
        format!(
            "Static zone {} has no default view (declaration without clients)",
            definition.domain
        )
    })?;

    Ok(StaticZone {
        domain: definition.domain.clone(),
        default_view,
        client_views,
    })
}

fn load_network_file(filename: &str) -> Result<Vec<IpNetwork>, String> {
    let file = File::open(filename).map_err(|error| {
        format!(
            "Failed to open static zone clients file {}: {}",
            filename, error
        )
    })?;
    let reader = BufReader::new(file);
    let mut networks = Vec::new();
    for (line_number, line) in reader.lines().enumerate() {
        let line = line
            .map_err(|error| {
                format!(
                    "Failed to read static zone clients file {}: {}",
                    filename, error
                )
            })?
            .trim()
            .to_string();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let network = utils::parse_ip_or_cidr(&line).map_err(|error| {
            format!(
                "Invalid IP/CIDR in {} at line {}: {} ({})",
                filename,
                line_number + 1,
                line,
                error
            )
        })?;
        networks.push(network);
    }
    Ok(networks)
}

fn parse_zone_file(
    filename: &str,
    origin: &str,
    default_ttl: u32,
    allow_any: bool,
    label: Option<String>,
) -> Result<StaticView, String> {
    let file = File::open(filename)
        .map_err(|error| format!("Failed to open static zone file {}: {}", filename, error))?;
    let reader = BufReader::new(file);
    let mut records: HashMap<String, Vec<StaticRecord>> = HashMap::new();

    for (line_number, line) in reader.lines().enumerate() {
        let line = line
            .map_err(|error| format!("Failed to read static zone file {}: {}", filename, error))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let record = parse_zone_line(filename, line_number + 1, line, origin, default_ttl)?;
        records.entry(record.0).or_default().push(record.1);
    }

    validate_zone_records(filename, origin, &records)?;

    Ok(StaticView {
        origin: origin.to_string(),
        default_ttl,
        allow_any,
        label,
        records,
    })
}

fn parse_zone_line(
    filename: &str,
    line_number: usize,
    line: &str,
    origin: &str,
    default_ttl: u32,
) -> Result<(String, StaticRecord), String> {
    let line_context = || format!("{}:{}", filename, line_number);
    let (owner_token, rest) =
        take_token(line).ok_or_else(|| format!("{}: missing owner", line_context()))?;
    let (token, rest_after) =
        take_token(rest).ok_or_else(|| format!("{}: missing record type", line_context()))?;

    let (ttl, type_token, rdata_text) = if token.bytes().all(|byte| byte.is_ascii_digit()) {
        let ttl = token
            .parse::<u32>()
            .map_err(|error| format!("{}: invalid TTL '{}' ({})", line_context(), token, error))?;
        let (type_token, rdata) = take_token(rest_after)
            .ok_or_else(|| format!("{}: missing record type", line_context()))?;
        (ttl, type_token, rdata)
    } else {
        (default_ttl, token, rest_after)
    };

    let owner = resolve_owner_name(owner_token, origin, filename, line_number)?;
    let record_type = type_token.to_ascii_uppercase();
    let rdata = match record_type.as_str() {
        "A" => {
            let value = single_rdata_token(rdata_text, &line_context(), "A")?;
            let address = Ipv4Addr::from_str(value).map_err(|error| {
                format!(
                    "{}: invalid A address '{}' ({})",
                    line_context(),
                    value,
                    error
                )
            })?;
            RData::A(A(address))
        }
        "AAAA" => {
            let value = single_rdata_token(rdata_text, &line_context(), "AAAA")?;
            let address = Ipv6Addr::from_str(value).map_err(|error| {
                format!(
                    "{}: invalid AAAA address '{}' ({})",
                    line_context(),
                    value,
                    error
                )
            })?;
            RData::AAAA(AAAA(address))
        }
        "CNAME" => {
            let value = single_rdata_token(rdata_text, &line_context(), "CNAME")?;
            let target = resolve_target_name(value, origin, filename, line_number)?;
            let name = make_dns_name(&target)
                .ok_or_else(|| format!("{}: invalid CNAME target '{}'", line_context(), value))?;
            RData::CNAME(CNAME(name))
        }
        "PTR" => {
            let value = single_rdata_token(rdata_text, &line_context(), "PTR")?;
            let target = resolve_target_name(value, origin, filename, line_number)?;
            let name = make_dns_name(&target)
                .ok_or_else(|| format!("{}: invalid PTR target '{}'", line_context(), value))?;
            RData::PTR(PTR(name))
        }
        "SRV" => {
            let fields: Vec<&str> = rdata_text.split_whitespace().collect();
            if fields.len() != 4 {
                return Err(format!(
                    "{}: SRV requires priority, weight, port and target",
                    line_context()
                ));
            }
            let priority = parse_u16_field(fields[0], "SRV priority", &line_context())?;
            let weight = parse_u16_field(fields[1], "SRV weight", &line_context())?;
            let port = parse_u16_field(fields[2], "SRV port", &line_context())?;
            let target = resolve_srv_target_name(fields[3], origin, filename, line_number)?;
            let name = make_dns_name(&target)
                .ok_or_else(|| format!("{}: invalid SRV target '{}'", line_context(), fields[3]))?;
            RData::SRV(SRV::new(priority, weight, port, name))
        }
        "MX" => {
            let mut parts = rdata_text.split_whitespace();
            let priority_text = parts
                .next()
                .ok_or_else(|| format!("{}: MX missing priority", line_context()))?;
            let target_text = parts
                .next()
                .ok_or_else(|| format!("{}: MX missing target", line_context()))?;
            if parts.next().is_some() {
                return Err(format!(
                    "{}: unexpected data after MX target",
                    line_context()
                ));
            }
            let priority = priority_text.parse::<u16>().map_err(|error| {
                format!(
                    "{}: invalid MX priority '{}' ({})",
                    line_context(),
                    priority_text,
                    error
                )
            })?;
            let target = resolve_target_name(target_text, origin, filename, line_number)?;
            let exchange = make_dns_name(&target).ok_or_else(|| {
                format!("{}: invalid MX target '{}'", line_context(), target_text)
            })?;
            RData::MX(MX::new(priority, exchange))
        }
        "TXT" => {
            let text = parse_txt_data(rdata_text, &line_context())?;
            RData::TXT(TXT::new(vec![text]))
        }
        other => {
            return Err(format!(
                "{}: unsupported record type '{}' (supported: A, AAAA, MX, TXT, CNAME, PTR, SRV)",
                line_context(),
                other
            ));
        }
    };

    Ok((owner, StaticRecord { ttl, rdata }))
}

fn parse_u16_field(value: &str, name: &str, context: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|error| format!("{}: invalid {} '{}' ({})", context, name, value, error))
}

fn take_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(index) => Some((&trimmed[..index], trimmed[index..].trim_start())),
        None => Some((trimmed, "")),
    }
}

fn single_rdata_token<'a>(
    text: &'a str,
    context: &str,
    record_type: &str,
) -> Result<&'a str, String> {
    let mut parts = text.split_whitespace();
    let value = parts
        .next()
        .ok_or_else(|| format!("{}: {} missing value", context, record_type))?;
    if parts.next().is_some() {
        return Err(format!(
            "{}: unexpected extra data for {} record",
            context, record_type
        ));
    }
    Ok(value)
}

fn parse_txt_data(text: &str, context: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{}: TXT missing text", context));
    }
    let quote = text.chars().next().unwrap();
    if quote == '"' || quote == '\'' {
        if text.len() < 2 || !text.ends_with(quote) {
            return Err(format!("{}: unterminated TXT string", context));
        }
        let inner = &text[quote.len_utf8()..text.len() - quote.len_utf8()];
        let mut output = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => output.push('"'),
                    Some('\\') => output.push('\\'),
                    Some(other) => {
                        output.push('\\');
                        output.push(other);
                    }
                    None => return Err(format!("{}: dangling escape in TXT", context)),
                }
            } else {
                output.push(ch);
            }
        }
        Ok(output)
    } else {
        Ok(text.to_string())
    }
}

fn resolve_owner_name(
    token: &str,
    origin: &str,
    filename: &str,
    line_number: usize,
) -> Result<String, String> {
    let owner = if token == "@" {
        origin.to_string()
    } else if token.ends_with('.') {
        normalize_domain(token)
    } else {
        format!("{}.{}", token.to_ascii_lowercase(), origin)
    };
    validate_owner_name(&owner).map_err(|error| {
        format!(
            "{}:{}: invalid owner '{}': {}",
            filename, line_number, token, error
        )
    })?;
    if owner != origin && !owner.ends_with(&format!(".{}", origin)) {
        return Err(format!(
            "{}:{}: owner '{}' is outside zone {}",
            filename, line_number, token, origin
        ));
    }
    Ok(owner)
}

fn resolve_target_name(
    token: &str,
    origin: &str,
    filename: &str,
    line_number: usize,
) -> Result<String, String> {
    let target = if token == "@" {
        origin.to_string()
    } else if token.ends_with('.') {
        normalize_domain(token)
    } else {
        format!("{}.{}", token.to_ascii_lowercase(), origin)
    };
    validate_dns_name(&target).map_err(|error| {
        format!(
            "{}:{}: invalid target '{}': {}",
            filename, line_number, token, error
        )
    })?;
    Ok(target)
}

fn resolve_srv_target_name(
    token: &str,
    origin: &str,
    filename: &str,
    line_number: usize,
) -> Result<String, String> {
    if token == "." {
        return Ok(String::new());
    }
    resolve_target_name(token, origin, filename, line_number)
}

fn validate_dns_name(name: &str) -> Result<(), String> {
    validate_dns_name_inner(name, false)
}

fn validate_owner_name(name: &str) -> Result<(), String> {
    validate_dns_name_inner(name, true)
}

fn validate_dns_name_inner(name: &str, allow_wildcard: bool) -> Result<(), String> {
    if name.is_empty() {
        return Err("empty name".to_string());
    }
    if name.len() > 253 {
        return Err("name too long".to_string());
    }
    let mut labels = name.split('.').peekable();
    if allow_wildcard && labels.peek().is_some_and(|label| *label == "*") {
        labels.next();
        if labels.peek().is_none() {
            return Err("wildcard must have a parent domain".to_string());
        }
    }
    for label in labels {
        if label == "*" {
            return Err("wildcard is only allowed as the leftmost label".to_string());
        }
        if label.is_empty() || label.len() > 63 {
            return Err("invalid domain label length".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("invalid hyphen at domain label boundary".to_string());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("invalid character in domain".to_string());
        }
    }
    Ok(())
}

fn validate_zone_records(
    filename: &str,
    origin: &str,
    records: &HashMap<String, Vec<StaticRecord>>,
) -> Result<(), String> {
    for (owner, owner_records) in records {
        let cname_count = owner_records
            .iter()
            .filter(|record| matches!(record.rdata, RData::CNAME(_)))
            .count();
        if cname_count > 0 {
            if owner == origin {
                return Err(format!(
                    "{}: CNAME is not allowed at zone apex {}",
                    filename, origin
                ));
            }
            if cname_count > 1 {
                return Err(format!(
                    "{}: multiple CNAME records for {}",
                    filename, owner
                ));
            }
            if owner_records.len() != 1 {
                return Err(format!(
                    "{}: CNAME for {} cannot coexist with other record types",
                    filename, owner
                ));
            }
        }

        let mut current = owner.clone();
        let mut seen = HashSet::new();
        while let Some(current_records) = records.get(&current) {
            let Some(cname) = current_records
                .iter()
                .find(|record| matches!(record.rdata, RData::CNAME(_)))
            else {
                break;
            };
            if !seen.insert(current.clone()) {
                return Err(format!(
                    "{}: CNAME loop detected involving {}",
                    filename, current
                ));
            }
            let Some(next) = cname_target_name(&cname.rdata) else {
                break;
            };
            current = next;
        }
    }
    Ok(())
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn snapshot_name(name: &Name) -> String {
    if name.is_root() {
        String::new()
    } else {
        normalize_domain(&name.to_ascii())
    }
}

fn make_dns_name(canonical: &str) -> Option<Name> {
    if canonical.is_empty() {
        Some(Name::root())
    } else {
        Name::from_ascii(format!("{}.", canonical)).ok()
    }
}

fn cname_target_name(rdata: &RData) -> Option<String> {
    if let RData::CNAME(CNAME(name)) = rdata {
        Some(normalize_domain(&name.to_ascii()))
    } else {
        None
    }
}

fn find_zone_in_map<'a>(
    zones: &'a HashMap<String, Arc<StaticZone>>,
    domain: &str,
) -> Option<&'a Arc<StaticZone>> {
    let mut best: Option<(&String, &Arc<StaticZone>)> = None;
    for (apex, zone) in zones {
        let matches = domain == apex
            || (domain.len() > apex.len()
                && domain.ends_with(apex)
                && domain.as_bytes()[domain.len() - apex.len() - 1] == b'.');
        if matches && best.map_or(true, |(current, _)| apex.len() > current.len()) {
            best = Some((apex, zone));
        }
    }
    best.map(|(_, zone)| zone)
}

fn rdata_matches_qtype(rdata: &RData, qtype: RecordType) -> bool {
    matches!(
        (rdata, qtype),
        (RData::A(_), RecordType::A)
            | (RData::AAAA(_), RecordType::AAAA)
            | (RData::MX(_), RecordType::MX)
            | (RData::TXT(_), RecordType::TXT)
            | (RData::CNAME(_), RecordType::CNAME)
            | (RData::PTR(_), RecordType::PTR)
            | (RData::SRV(_), RecordType::SRV)
    )
}

fn build_soa_record(view: &StaticView, owner: Name) -> Option<Record> {
    let mname = make_dns_name(&view.origin)?;
    let rname = Name::from_ascii(format!("hostmaster.{}.", view.origin)).ok()?;
    let soa = SOA::new(mname, rname, 1, 7200, 3600, 86400, view.default_ttl);
    Some(Record::from_rdata(owner, view.default_ttl, RData::SOA(soa)))
}

fn add_soa_authority(response: &mut Message, view: &StaticView) {
    if let Some(apex) = make_dns_name(&view.origin) {
        if let Some(soa) = build_soa_record(view, apex) {
            response.add_name_server(soa);
        }
    }
}

fn add_apex_ns_answer(response: &mut Message, qname: &Name, view: &StaticView) {
    let Some(apex) = make_dns_name(&view.origin) else {
        return;
    };
    response.add_answer(Record::from_rdata(
        qname.clone(),
        view.default_ttl,
        RData::NS(NS(apex.clone())),
    ));
    if let Some(records) = view.records.get(&view.origin) {
        for record in records {
            if matches!(record.rdata, RData::A(_) | RData::AAAA(_)) {
                response.add_additional(Record::from_rdata(
                    apex.clone(),
                    record.ttl,
                    record.rdata.clone(),
                ));
            }
        }
    }
}

fn find_wildcard_records<'a>(view: &'a StaticView, domain: &str) -> Option<&'a Vec<StaticRecord>> {
    let mut candidate = domain;
    while let Some(dot) = candidate.find('.') {
        candidate = &candidate[dot + 1..];
        let wildcard = format!("*.{}", candidate);
        if let Some(records) = view.records.get(&wildcard) {
            if !records.is_empty() {
                return Some(records);
            }
        }
        if candidate == view.origin {
            break;
        }
        if !candidate.ends_with(&format!(".{}", view.origin)) {
            break;
        }
    }
    None
}

fn build_response(
    zones: &HashMap<String, Arc<StaticZone>>,
    query: &Message,
    qname: &Name,
    domain: &str,
    qtype: RecordType,
    client: IpAddr,
    view: &StaticView,
) -> Message {
    if qtype == RecordType::ANY && !view.allow_any {
        return error_response(query, ResponseCode::Refused);
    }

    let mut response = response_template(query);
    response.set_authoritative(true);
    response.set_recursion_available(true);
    response.set_response_code(ResponseCode::NoError);

    let is_apex = domain == view.origin;
    let empty = Vec::new();
    let exact_records = view.records.get(domain);
    let records = match exact_records {
        Some(records) if !records.is_empty() => records,
        _ if !is_apex => find_wildcard_records(view, domain).unwrap_or(&empty),
        _ => &empty,
    };
    if !is_apex && records.is_empty() {
        response.set_response_code(ResponseCode::NXDomain);
        add_soa_authority(&mut response, view);
        return response;
    }

    if let Some(cname) = records
        .iter()
        .find(|record| matches!(record.rdata, RData::CNAME(_)))
    {
        response.add_answer(Record::from_rdata(
            qname.clone(),
            cname.ttl,
            cname.rdata.clone(),
        ));
        if qtype != RecordType::CNAME && qtype != RecordType::ANY {
            append_local_cname_chain(zones, &mut response, domain, cname, qtype, client);
        }
        return response;
    }

    match qtype {
        RecordType::ANY => {
            for record in records {
                response.add_answer(Record::from_rdata(
                    qname.clone(),
                    record.ttl,
                    record.rdata.clone(),
                ));
            }
            if is_apex {
                if let Some(soa) = build_soa_record(view, qname.clone()) {
                    response.add_answer(soa);
                }
                add_apex_ns_answer(&mut response, qname, view);
            }
        }
        RecordType::A
        | RecordType::AAAA
        | RecordType::MX
        | RecordType::TXT
        | RecordType::PTR
        | RecordType::SRV => {
            let mut matched = false;
            for record in records {
                if rdata_matches_qtype(&record.rdata, qtype) {
                    response.add_answer(Record::from_rdata(
                        qname.clone(),
                        record.ttl,
                        record.rdata.clone(),
                    ));
                    matched = true;
                }
            }
            if !matched {
                add_soa_authority(&mut response, view);
            }
        }
        RecordType::NS if is_apex => add_apex_ns_answer(&mut response, qname, view),
        RecordType::SOA if is_apex => {
            if let Some(soa) = build_soa_record(view, qname.clone()) {
                response.add_answer(soa);
            }
        }
        _ => add_soa_authority(&mut response, view),
    }

    response
}

fn append_local_cname_chain(
    zones: &HashMap<String, Arc<StaticZone>>,
    response: &mut Message,
    initial_owner: &str,
    first_cname: &StaticRecord,
    qtype: RecordType,
    client: IpAddr,
) {
    let Some(mut target) = cname_target_name(&first_cname.rdata) else {
        return;
    };
    let mut visited = HashSet::new();
    visited.insert(initial_owner.to_string());

    for _ in 0..MAX_LOCAL_CNAME_CHAIN {
        if !visited.insert(target.clone()) {
            response.set_response_code(ResponseCode::ServFail);
            return;
        }
        let Some(zone) = find_zone_in_map(zones, &target) else {
            // Cible externe : on renvoie uniquement le CNAME, sans résolution externe.
            return;
        };
        let view = zone.select_view(client);
        let Some(records) = view.records.get(&target) else {
            return;
        };

        if let Some(cname) = records
            .iter()
            .find(|record| matches!(record.rdata, RData::CNAME(_)))
        {
            if let Some(owner_name) = make_dns_name(&target) {
                response.add_answer(Record::from_rdata(
                    owner_name,
                    cname.ttl,
                    cname.rdata.clone(),
                ));
            }
            let Some(next) = cname_target_name(&cname.rdata) else {
                return;
            };
            target = next;
            continue;
        }

        if let Some(owner_name) = make_dns_name(&target) {
            for record in records {
                if rdata_matches_qtype(&record.rdata, qtype) {
                    response.add_answer(Record::from_rdata(
                        owner_name.clone(),
                        record.ttl,
                        record.rdata.clone(),
                    ));
                }
            }
        }
        return;
    }

    response.set_response_code(ResponseCode::ServFail);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(label: &str, content: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "temsdns-static-{}-{}-{}.zone",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn config(
        domain: &str,
        file: String,
        clients: Vec<IpNetwork>,
        allow_any: bool,
        view: Option<&str>,
    ) -> StaticZoneConfig {
        StaticZoneConfig {
            domain: domain.to_string(),
            file,
            ttl: DEFAULT_STATIC_ZONE_TTL,
            clients,
            client_files: Vec::new(),
            allow_any,
            view: view.map(String::from),
        }
    }

    fn query(name: &str, qtype: RecordType) -> (Message, Name) {
        use hickory_proto::op::Query;
        let qname = Name::from_ascii(name).unwrap();
        let mut message = Message::new();
        message.set_id(0x1234);
        message.set_message_type(hickory_proto::op::MessageType::Query);
        message.set_recursion_desired(true);
        message.add_query(Query::query(qname.clone(), qtype));
        (message, qname)
    }

    fn resolve_name(
        zones: &StaticZones,
        domain: &str,
        qtype: RecordType,
        client: &str,
    ) -> StaticAnswer {
        let (message, qname) = query(&format!("{}.", domain), qtype);
        zones
            .resolve(&message, &qname, domain, qtype, client.parse().unwrap())
            .unwrap()
    }

    #[test]
    fn accepts_spaces_tabs_and_all_supported_record_types() {
        let file = temp_file(
            "records",
            "# commentaire\n\
             @\t300\tA\t192.0.2.10\n\
             www   600  A  192.0.2.20\n\
             www\t\tAAAA\t2001:db8::20\n\
             @\tMX\t10 mail.example.test.\n\
             @   TXT   \"v=spf1 mx -all\"\n\
             alias\tCNAME\twww\n\
             ext\tCNAME\texternal.example.org.\n\
             reverse\tPTR\twww.example.test.\n\
             _http._tcp\t300\tSRV\t10 5 80 www\n",
        );
        let zones = StaticZones::load(vec![config(
            "example.test",
            file.clone(),
            vec![],
            false,
            None,
        )])
        .unwrap();
        let client = "198.51.100.10";

        let answer = resolve_name(&zones, "example.test", RecordType::A, client);
        assert_eq!(answer.response.response_code(), ResponseCode::NoError);
        assert!(answer.response.authoritative());
        assert_eq!(answer.source, "static");
        assert!(answer.response.answers().iter().any(|record| {
            matches!(
                record.data(),
                Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 10)
            )
        }));

        let answer = resolve_name(&zones, "www.example.test", RecordType::AAAA, client);
        assert!(answer.response.answers().iter().any(|record| {
            matches!(
                record.data(),
                Some(RData::AAAA(AAAA(ip))) if *ip == "2001:db8::20".parse::<Ipv6Addr>().unwrap()
            )
        }));

        let answer = resolve_name(&zones, "example.test", RecordType::MX, client);
        assert!(answer
            .response
            .answers()
            .iter()
            .any(|record| matches!(record.data(), Some(RData::MX(_)))));
        let answer = resolve_name(&zones, "example.test", RecordType::TXT, client);
        assert_eq!(answer.response.answers().len(), 1);

        // CNAME local : CNAME + A de la cible dans la même vue.
        let answer = resolve_name(&zones, "alias.example.test", RecordType::A, client);
        assert_eq!(answer.response.response_code(), ResponseCode::NoError);
        assert_eq!(answer.response.answers().len(), 2);
        assert!(matches!(
            answer.response.answers()[0].data(),
            Some(RData::CNAME(_))
        ));
        assert!(matches!(
            answer.response.answers()[1].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 20)
        ));

        // CNAME externe : on renvoie uniquement le CNAME.
        let answer = resolve_name(&zones, "ext.example.test", RecordType::A, client);
        assert_eq!(answer.response.response_code(), ResponseCode::NoError);
        assert_eq!(answer.response.answers().len(), 1);
        assert!(matches!(
            answer.response.answers()[0].data(),
            Some(RData::CNAME(_))
        ));

        let _ = fs::remove_file(file);
    }

    #[test]
    fn supports_ptr_and_srv_records() {
        let forward_file = temp_file(
            "ptr-srv-forward",
            "@ 300 A 192.0.2.10\n\
             _ldap._tcp 300 SRV 10 5 389 ldap.example.test.\n\
             _ldap._tcp 600 SRV 20 0 389 ldap\n\
             _down._tcp SRV 0 0 0 .\n",
        );
        let reverse_file = temp_file(
            "ptr-srv-reverse",
            "10 300 PTR host.example.test.\n\
             11 PTR other.example.test.\n",
        );
        let zones = StaticZones::load(vec![
            config("example.test", forward_file.clone(), vec![], true, None),
            config(
                "2.0.192.in-addr.arpa",
                reverse_file.clone(),
                vec![],
                true,
                None,
            ),
        ])
        .unwrap();
        let client = "198.51.100.10";

        let srv = resolve_name(&zones, "_ldap._tcp.example.test", RecordType::SRV, client);
        assert_eq!(srv.response.response_code(), ResponseCode::NoError);
        assert!(srv.response.authoritative());
        let srv_records: Vec<&hickory_proto::rr::rdata::SRV> = srv
            .response
            .answers()
            .iter()
            .filter_map(|record| match record.data() {
                Some(RData::SRV(srv)) => Some(srv),
                _ => None,
            })
            .collect();
        assert_eq!(srv_records.len(), 2);
        assert!(srv_records.iter().any(|srv| {
            srv.priority() == 10
                && srv.weight() == 5
                && srv.port() == 389
                && srv
                    .target()
                    .to_ascii()
                    .eq_ignore_ascii_case("ldap.example.test.")
        }));
        assert!(srv_records.iter().any(|srv| {
            srv.priority() == 20
                && srv.weight() == 0
                && srv.port() == 389
                && srv
                    .target()
                    .to_ascii()
                    .eq_ignore_ascii_case("ldap.example.test.")
        }));

        let down = resolve_name(&zones, "_down._tcp.example.test", RecordType::SRV, client);
        assert_eq!(down.response.answers().len(), 1);
        assert!(matches!(
            down.response.answers()[0].data(),
            Some(RData::SRV(srv)) if srv.target().is_root()
        ));

        let ptr = resolve_name(&zones, "10.2.0.192.in-addr.arpa", RecordType::PTR, client);
        assert_eq!(ptr.response.response_code(), ResponseCode::NoError);
        assert!(ptr
            .response
            .answers()
            .iter()
            .any(|record| matches!(record.data(), Some(RData::PTR(ptr)) if ptr.0.to_ascii().eq_ignore_ascii_case("host.example.test."))));

        // ANY renvoie bien PTR/SRV.
        let any = resolve_name(&zones, "_ldap._tcp.example.test", RecordType::ANY, client);
        assert_eq!(any.response.answers().len(), 2);
        assert!(any
            .response
            .answers()
            .iter()
            .all(|record| matches!(record.data(), Some(RData::SRV(_)))));

        let _ = fs::remove_file(forward_file);
        let _ = fs::remove_file(reverse_file);
    }

    #[test]
    fn supports_simple_wildcard_records() {
        let file = temp_file(
            "wildcard",
            "@ 300 A 192.0.2.10\n\
             www 300 A 192.0.2.20\n\
             * 600 A 192.0.2.99\n\
             * 300 TXT \"wild\"\n\
             *.sub 300 A 192.0.2.50\n\
             *.alias CNAME www\n",
        );
        let zones = StaticZones::load(vec![config(
            "example.test",
            file.clone(),
            vec![],
            true,
            None,
        )])
        .unwrap();
        let client = "198.51.100.10";

        let explicit = resolve_name(&zones, "www.example.test", RecordType::A, client);
        assert!(matches!(
            explicit.response.answers()[0].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 20)
        ));

        for domain in ["foo.example.test", "a.b.example.test"] {
            let answer = resolve_name(&zones, domain, RecordType::A, client);
            assert_eq!(answer.response.response_code(), ResponseCode::NoError);
            assert_eq!(answer.response.answers().len(), 1);
            let record = &answer.response.answers()[0];
            assert_eq!(record.name().to_ascii().trim_end_matches('.'), domain);
            assert_eq!(record.ttl(), 600);
            assert!(matches!(
                record.data(),
                Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 99)
            ));
        }

        // Un wildcard plus spécifique l'emporte.
        let sub = resolve_name(&zones, "x.sub.example.test", RecordType::A, client);
        assert!(matches!(
            sub.response.answers()[0].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 50)
        ));

        // Un nom explicitement déclaré ne retombe pas sur le wildcard pour un
        // type absent : il renvoie NODATA.
        let nodata = resolve_name(&zones, "www.example.test", RecordType::AAAA, client);
        assert_eq!(nodata.response.response_code(), ResponseCode::NoError);
        assert!(nodata.response.answers().is_empty());
        assert!(matches!(
            nodata.response.name_servers()[0].data(),
            Some(RData::SOA(_))
        ));

        let txt = resolve_name(&zones, "foo.example.test", RecordType::TXT, client);
        assert!(txt.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::TXT(txt)) if txt.txt_data()[0].as_ref() == b"wild")
        }));

        let cname = resolve_name(&zones, "hello.alias.example.test", RecordType::A, client);
        assert_eq!(cname.response.answers().len(), 2);
        assert!(matches!(
            cname.response.answers()[0].data(),
            Some(RData::CNAME(cname)) if cname.0.to_ascii().eq_ignore_ascii_case("www.example.test.")
        ));
        assert!(matches!(
            cname.response.answers()[1].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 20)
        ));

        let any = resolve_name(&zones, "foo.example.test", RecordType::ANY, client);
        assert_eq!(any.response.answers().len(), 2);
        assert!(any.response.answers().iter().all(|record| record
            .name()
            .to_ascii()
            .eq_ignore_ascii_case("foo.example.test.")));

        let _ = fs::remove_file(file);
    }

    #[test]
    fn rejects_invalid_wildcard_records() {
        for content in [
            "foo* A 192.0.2.1\n",
            "*foo A 192.0.2.1\n",
            "*.* A 192.0.2.1\n",
            "www.* A 192.0.2.1\n",
            "foo CNAME *\n",
        ] {
            let file = temp_file("invalid-wildcard", content);
            let result = StaticZones::load(vec![config(
                "example.test",
                file.clone(),
                vec![],
                false,
                None,
            )]);
            assert!(result.is_err(), "content should be rejected: {}", content);
            let _ = fs::remove_file(file);
        }
    }

    #[test]
    fn rejects_invalid_ptr_and_srv_records() {
        for content in [
            "ptr PTR\n",
            "_svc._tcp SRV 10 5 80\n",
            "_svc._tcp SRV 10 5 70000 target\n",
            "_svc._tcp SRV 10 5 -1 target\n",
            "_svc._tcp SRV 10 5 80 target extra\n",
        ] {
            let file = temp_file("invalid-ptr-srv", content);
            let result = StaticZones::load(vec![config(
                "example.test",
                file.clone(),
                vec![],
                false,
                None,
            )]);
            assert!(result.is_err(), "content should be rejected: {}", content);
            let _ = fs::remove_file(file);
        }
    }

    #[test]
    fn handles_nxdomain_nodata_and_soa() {
        let file = temp_file("negative", "@ 300 A 192.0.2.10\n@ 300 TXT \"hello\"\n");
        let zones = StaticZones::load(vec![config(
            "example.test",
            file.clone(),
            vec![],
            false,
            None,
        )])
        .unwrap();
        let client = "198.51.100.10";

        let answer = resolve_name(&zones, "missing.example.test", RecordType::A, client);
        assert_eq!(answer.response.response_code(), ResponseCode::NXDomain);
        assert!(matches!(
            answer.response.name_servers()[0].data(),
            Some(RData::SOA(_))
        ));

        let answer = resolve_name(&zones, "example.test", RecordType::AAAA, client);
        assert_eq!(answer.response.response_code(), ResponseCode::NoError);
        assert!(answer.response.answers().is_empty());
        assert!(matches!(
            answer.response.name_servers()[0].data(),
            Some(RData::SOA(_))
        ));

        let answer = resolve_name(&zones, "example.test", RecordType::SOA, client);
        assert!(matches!(
            answer.response.answers()[0].data(),
            Some(RData::SOA(_))
        ));
        let answer = resolve_name(&zones, "example.test", RecordType::NS, client);
        assert!(matches!(
            answer.response.answers()[0].data(),
            Some(RData::NS(_))
        ));

        let _ = fs::remove_file(file);
    }

    #[test]
    fn any_is_refused_by_default_and_allowed_per_view() {
        let public_file = temp_file("public", "@ 300 A 192.0.2.10\n@ 300 TXT \"public\"\n");
        let internal_file = temp_file("internal", "@ 300 A 10.0.0.1\n@ 300 TXT \"internal\"\n");
        let zones = StaticZones::load(vec![
            config(
                "example.test",
                public_file.clone(),
                vec![],
                false,
                Some("public"),
            ),
            config(
                "example.test",
                internal_file.clone(),
                vec!["10.0.0.0/8".parse().unwrap()],
                true,
                Some("interne"),
            ),
        ])
        .unwrap();

        let refused = resolve_name(&zones, "example.test", RecordType::ANY, "198.51.100.10");
        assert_eq!(refused.response.response_code(), ResponseCode::Refused);
        assert_eq!(refused.source, "static:public");

        let allowed = resolve_name(&zones, "example.test", RecordType::ANY, "10.1.2.3");
        assert_eq!(allowed.response.response_code(), ResponseCode::NoError);
        assert_eq!(allowed.source, "static:interne");
        assert!(allowed.response.answers().iter().any(|record| {
            matches!(
                record.data(),
                Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(10, 0, 0, 1)
            )
        }));

        let _ = fs::remove_file(public_file);
        let _ = fs::remove_file(internal_file);
    }

    #[test]
    fn selects_most_specific_client_network_and_default_fallback() {
        let default_file = temp_file("view-default", "@ A 192.0.2.1\n");
        let wide_file = temp_file("view-wide", "@ A 10.0.0.1\n");
        let specific_file = temp_file("view-specific", "@ A 10.1.2.3\n");

        let zones = StaticZones::load(vec![
            config(
                "example.test",
                default_file.clone(),
                vec![],
                false,
                Some("default"),
            ),
            config(
                "example.test",
                wide_file.clone(),
                vec!["10.1.0.0/16".parse().unwrap()],
                false,
                Some("wide"),
            ),
            config(
                "example.test",
                specific_file.clone(),
                vec!["10.1.2.0/27".parse().unwrap()],
                false,
                Some("specific"),
            ),
        ])
        .unwrap();

        let specific = resolve_name(&zones, "example.test", RecordType::A, "10.1.2.5");
        assert!(matches!(
            specific.response.answers()[0].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(10, 1, 2, 3)
        ));
        assert_eq!(specific.source, "static:specific");

        let wide = resolve_name(&zones, "example.test", RecordType::A, "10.1.3.5");
        assert!(matches!(
            wide.response.answers()[0].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(10, 0, 0, 1)
        ));

        let default = resolve_name(&zones, "example.test", RecordType::A, "198.51.100.1");
        assert!(matches!(
            default.response.answers()[0].data(),
            Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 1)
        ));
        assert_eq!(default.source, "static:default");

        let _ = fs::remove_file(default_file);
        let _ = fs::remove_file(wide_file);
        let _ = fs::remove_file(specific_file);
    }

    #[test]
    fn rejects_invalid_zone_configurations() {
        let file = temp_file("invalid", "@ A 192.0.2.1\n");
        // Pas de vue par défaut.
        let result = StaticZones::load(vec![config(
            "example.test",
            file.clone(),
            vec!["10.0.0.0/8".parse().unwrap()],
            false,
            None,
        )]);
        assert!(result.is_err());

        // Doublon de réseau.
        let result = StaticZones::load(vec![
            config("example.test", file.clone(), vec![], false, None),
            config(
                "example.test",
                file.clone(),
                vec!["10.0.0.0/8".parse().unwrap()],
                false,
                None,
            ),
            config(
                "example.test",
                file.clone(),
                vec!["10.0.0.0/8".parse().unwrap()],
                false,
                None,
            ),
        ]);
        assert!(result.is_err());

        let bad_file = temp_file("bad", "@ CNAME www\nwww A 192.0.2.1\n");
        let result = StaticZones::load(vec![config(
            "example.test",
            bad_file.clone(),
            vec![],
            false,
            None,
        )]);
        assert!(result.is_err());

        let loop_file = temp_file("loop", "a CNAME b\nb CNAME a\n");
        let result = StaticZones::load(vec![config(
            "example.test",
            loop_file.clone(),
            vec![],
            false,
            None,
        )]);
        assert!(result.is_err());

        let _ = fs::remove_file(file);
        let _ = fs::remove_file(bad_file);
        let _ = fs::remove_file(loop_file);
    }

    #[test]
    fn snapshot_roundtrip_preserves_zones_views_and_resolution() {
        let default_file = temp_file(
            "snapshot-default",
            "@ 300 A 192.0.2.1\n\
             @ MX 10 mail.example.test.\n\
             @ TXT \"v=spf1 mx -all\"\n\
             www 600 A 192.0.2.10\n\
             www AAAA 2001:db8::10\n\
             alias CNAME www\n\
             _http._tcp 300 SRV 10 5 80 www\n\
             reverse PTR www.example.test.\n\
             * 300 A 192.0.2.99\n",
        );
        let internal_file = temp_file("snapshot-internal", "@ 120 A 10.0.0.1\n");
        let mut internal_clients: Vec<IpNetwork> = Vec::new();
        internal_clients.push("10.0.0.0/8".parse().unwrap());
        internal_clients.push("2001:db8::/32".parse().unwrap());

        let zones = StaticZones::load(vec![
            config(
                "example.test",
                default_file.clone(),
                vec![],
                false,
                Some("default-public"),
            ),
            config(
                "example.test",
                internal_file.clone(),
                internal_clients,
                true,
                Some("internal"),
            ),
        ])
        .unwrap();

        let snapshot = zones.snapshot().unwrap();
        let payload = snapshot.encode().unwrap();
        let decoded = StaticSnapshot::decode(&payload).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.digest().unwrap(), zones.snapshot_digest().unwrap());

        let imported = StaticZones::from_snapshot(&decoded).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported.snapshot().unwrap(), snapshot);
        assert!(imported.domains().contains(&"example.test".to_string()));

        for (domain, qtype, client, expected_ip) in [
            (
                "example.test",
                RecordType::A,
                "198.51.100.10",
                Some(Ipv4Addr::new(192, 0, 2, 1)),
            ),
            (
                "www.example.test",
                RecordType::A,
                "198.51.100.10",
                Some(Ipv4Addr::new(192, 0, 2, 10)),
            ),
            (
                "example.test",
                RecordType::A,
                "10.1.2.3",
                Some(Ipv4Addr::new(10, 0, 0, 1)),
            ),
            (
                "example.test",
                RecordType::A,
                "2001:db8::1",
                Some(Ipv4Addr::new(10, 0, 0, 1)),
            ),
        ] {
            let answer = resolve_name(&imported, domain, qtype, client);
            if let Some(expected) = expected_ip {
                assert!(answer.response.answers().iter().any(|record| {
                    matches!(record.data(), Some(RData::A(A(ip))) if *ip == expected)
                }));
            }
        }

        let mx = resolve_name(&imported, "example.test", RecordType::MX, "198.51.100.10");
        assert!(mx.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::MX(mx)) if mx.preference() == 10)
        }));
        let txt = resolve_name(&imported, "example.test", RecordType::TXT, "198.51.100.10");
        assert!(txt.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::TXT(txt)) if txt.txt_data()[0].as_ref() == b"v=spf1 mx -all")
        }));
        let cname = resolve_name(
            &imported,
            "alias.example.test",
            RecordType::CNAME,
            "198.51.100.10",
        );
        assert!(cname.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::CNAME(cname)) if cname.0.to_ascii().eq_ignore_ascii_case("www.example.test."))
        }));
        let srv = resolve_name(
            &imported,
            "_http._tcp.example.test",
            RecordType::SRV,
            "198.51.100.10",
        );
        assert!(srv.response.answers().iter().any(|record| {
            matches!(
                record.data(),
                Some(RData::SRV(srv)) if srv.priority() == 10
                    && srv.weight() == 5
                    && srv.port() == 80
                    && srv.target().to_ascii().eq_ignore_ascii_case("www.example.test.")
            )
        }));
        let ptr = resolve_name(
            &imported,
            "reverse.example.test",
            RecordType::PTR,
            "198.51.100.10",
        );
        assert!(ptr.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::PTR(ptr)) if ptr.0.to_ascii().eq_ignore_ascii_case("www.example.test."))
        }));
        let wildcard = resolve_name(
            &imported,
            "unknown.example.test",
            RecordType::A,
            "198.51.100.10",
        );
        assert!(wildcard.response.answers().iter().any(|record| {
            matches!(record.data(), Some(RData::A(A(ip))) if *ip == Ipv4Addr::new(192, 0, 2, 99))
        }));

        // Remplacement atomique d'un ensemble vide par le snapshot importé.
        let replicated = StaticZones::from_snapshot(&StaticSnapshot::empty()).unwrap();
        assert!(replicated.is_empty());
        replicated.replace_snapshot(&decoded).unwrap();
        assert_eq!(replicated.snapshot().unwrap(), snapshot);
        replicated
            .replace_snapshot(&StaticSnapshot::empty())
            .unwrap();
        assert!(replicated.is_empty());
        let (empty_query, empty_qname) = query("example.test.", RecordType::A);
        assert!(replicated
            .resolve(
                &empty_query,
                &empty_qname,
                "example.test",
                RecordType::A,
                "198.51.100.10".parse().unwrap(),
            )
            .is_none());

        // Un ensemble avec définitions locales refuse le remplacement.
        assert!(zones.replace_snapshot(&decoded).is_err());

        let _ = fs::remove_file(default_file);
        let _ = fs::remove_file(internal_file);
    }

    #[test]
    fn snapshot_digest_tracks_reload_changes() {
        let file = temp_file("snapshot-reload", "@ A 192.0.2.1\n");
        let zones = StaticZones::load(vec![config(
            "reload.test",
            file.clone(),
            vec![],
            false,
            None,
        )])
        .unwrap();
        let initial = zones.snapshot_digest().unwrap();
        assert_eq!(initial, zones.snapshot().unwrap().digest().unwrap());

        zones.reload().unwrap();
        assert_eq!(zones.snapshot_digest().unwrap(), initial);

        fs::write(&file, "@ A 192.0.2.2\n").unwrap();
        zones.reload().unwrap();
        let changed = zones.snapshot_digest().unwrap();
        assert_ne!(changed, initial);
        assert_eq!(changed, zones.snapshot().unwrap().digest().unwrap());

        let _ = fs::remove_file(file);
    }

    #[test]
    fn snapshot_digest_is_independent_of_declaration_order() {
        let file_a = temp_file("snapshot-order-a", "@ A 192.0.2.1\n");
        let file_b = temp_file("snapshot-order-b", "@ A 192.0.2.2\n");
        let zones_ab = StaticZones::load(vec![
            config("a.test", file_a.clone(), vec![], false, None),
            config("b.test", file_b.clone(), vec![], false, None),
        ])
        .unwrap();
        let zones_ba = StaticZones::load(vec![
            config("b.test", file_b.clone(), vec![], false, None),
            config("a.test", file_a.clone(), vec![], false, None),
        ])
        .unwrap();
        assert_eq!(zones_ab.snapshot().unwrap(), zones_ba.snapshot().unwrap());
        assert_eq!(
            zones_ab.snapshot_digest().unwrap(),
            zones_ba.snapshot_digest().unwrap()
        );
        let _ = fs::remove_file(file_a);
        let _ = fs::remove_file(file_b);
    }
}
