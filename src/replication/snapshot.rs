//! Snapshot canonique des zones statiques : types, encodage binaire `TMZS`,
//! validation et digest SHA-256.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SNAPSHOT_MAGIC: [u8; 4] = *b"TMZS";
pub const SNAPSHOT_SCHEMA_VERSION: u16 = 1;
pub const SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"temsdns-static-snapshot-v1\0";

pub type SnapshotDigest = [u8; 32];

/// Réseau client d'une vue, sous forme canonique (adresse réseau + préfixe).
///
/// L'ordre dérivé correspond à `(family, prefix_len, octets)` : `V4` avant
/// `V6`, puis préfixe, puis adresse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SnapshotNetwork {
    V4 { prefix_len: u8, address: Ipv4Addr },
    V6 { prefix_len: u8, address: Ipv6Addr },
}

impl SnapshotNetwork {
    pub fn v4(address: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 32 {
            return Err(format!("Invalid IPv4 prefix length: {}", prefix_len));
        }
        if !ipv4_is_network(address, prefix_len) {
            return Err(format!(
                "IPv4 network address {} has host bits set for /{}",
                address, prefix_len
            ));
        }
        Ok(SnapshotNetwork::V4 {
            prefix_len,
            address,
        })
    }

    pub fn v6(address: Ipv6Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 128 {
            return Err(format!("Invalid IPv6 prefix length: {}", prefix_len));
        }
        if !ipv6_is_network(address, prefix_len) {
            return Err(format!(
                "IPv6 network address {} has host bits set for /{}",
                address, prefix_len
            ));
        }
        Ok(SnapshotNetwork::V6 {
            prefix_len,
            address,
        })
    }

    pub fn family(&self) -> u8 {
        match self {
            SnapshotNetwork::V4 { .. } => 4,
            SnapshotNetwork::V6 { .. } => 6,
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            SnapshotNetwork::V4 { prefix_len, .. } | SnapshotNetwork::V6 { prefix_len, .. } => {
                *prefix_len
            }
        }
    }
}

fn ipv4_is_network(address: Ipv4Addr, prefix_len: u8) -> bool {
    let value = u32::from(address);
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    value & !mask == 0
}

fn ipv6_is_network(address: Ipv6Addr, prefix_len: u8) -> bool {
    let value = u128::from(address);
    let mask = if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    };
    value & !mask == 0
}

/// RDATA d'un enregistrement de zone statique, dans les types supportés en v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ptr(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(Vec<Vec<u8>>),
}

impl SnapshotRData {
    pub fn record_type(&self) -> u16 {
        match self {
            SnapshotRData::A(_) => 1,
            SnapshotRData::Cname(_) => 5,
            SnapshotRData::Ptr(_) => 12,
            SnapshotRData::Mx { .. } => 15,
            SnapshotRData::Txt(_) => 16,
            SnapshotRData::Aaaa(_) => 28,
            SnapshotRData::Srv { .. } => 33,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSnapshot {
    pub owner: String,
    pub ttl: u32,
    pub rdata: SnapshotRData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewSnapshot {
    pub is_default: bool,
    pub label: Option<String>,
    pub default_ttl: u32,
    pub allow_any: bool,
    pub networks: Vec<SnapshotNetwork>,
    pub records: Vec<RecordSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSnapshot {
    pub domain: String,
    pub views: Vec<ViewSnapshot>,
}

/// Ensemble complet et canonique des zones statiques répliquées.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StaticSnapshot {
    pub zones: Vec<ZoneSnapshot>,
}

impl StaticSnapshot {
    pub fn new(zones: Vec<ZoneSnapshot>) -> Self {
        StaticSnapshot { zones }
    }

    pub fn empty() -> Self {
        StaticSnapshot { zones: Vec::new() }
    }

    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    /// Valide les noms, types, réseaux et règles structurelles du snapshot.
    pub fn validate(&self) -> Result<(), String> {
        let mut seen_domains: HashSet<&str> = HashSet::new();
        for zone in &self.zones {
            validate_canonical_name(&zone.domain)?;
            if !seen_domains.insert(zone.domain.as_str()) {
                return Err(format!("Duplicate static zone domain: {}", zone.domain));
            }
            if zone.views.is_empty() {
                return Err(format!("Static zone {} has no views", zone.domain));
            }
            let mut default_views = 0usize;
            for view in &zone.views {
                if let Some(label) = &view.label {
                    if label.is_empty() {
                        return Err(format!(
                            "Static zone {} has an empty view label",
                            zone.domain
                        ));
                    }
                    if label.len() > 255 {
                        return Err(format!(
                            "Static zone {} has a view label longer than 255 bytes",
                            zone.domain
                        ));
                    }
                }
                if view.is_default {
                    default_views += 1;
                    if !view.networks.is_empty() {
                        return Err(format!(
                            "Default view of static zone {} must not have client networks",
                            zone.domain
                        ));
                    }
                } else if view.networks.is_empty() {
                    return Err(format!(
                        "Client view of static zone {} has no client networks",
                        zone.domain
                    ));
                }

                let mut seen_networks = HashSet::new();
                for network in &view.networks {
                    validate_snapshot_network(*network)?;
                    if !seen_networks.insert(*network) {
                        return Err(format!(
                            "Duplicate client network in static zone {}",
                            zone.domain
                        ));
                    }
                }

                for record in &view.records {
                    validate_canonical_owner(&record.owner)?;
                    if record.owner != zone.domain
                        && !record.owner.ends_with(&format!(".{}", zone.domain))
                    {
                        return Err(format!(
                            "Record owner {} is outside static zone {}",
                            record.owner, zone.domain
                        ));
                    }
                    validate_rdata(&record.rdata)?;
                }
            }
            if default_views != 1 {
                return Err(format!(
                    "Static zone {} must have exactly one default view (found {})",
                    zone.domain, default_views
                ));
            }
        }
        Ok(())
    }

    /// Retourne une copie validée et triée selon l'ordre canonique.
    pub fn canonicalized(&self) -> Result<Self, String> {
        self.validate()?;

        let mut zones = self.zones.clone();
        zones.sort_by(|a, b| a.domain.as_bytes().cmp(b.domain.as_bytes()));

        for zone in &mut zones {
            zone.views.sort_by_cached_key(view_sort_key);
            for view in &mut zone.views {
                view.networks.sort();
                let mut keyed = Vec::with_capacity(view.records.len());
                for record in view.records.drain(..) {
                    let key = record_sort_key(&record)?;
                    keyed.push((key, record));
                }
                keyed.sort_by(|a, b| a.0.cmp(&b.0));
                view.records = keyed.into_iter().map(|(_, record)| record).collect();
            }
        }

        Ok(StaticSnapshot { zones })
    }

    /// Encode le snapshot sous sa forme canonique `TMZS`.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let canonical = self.canonicalized()?;
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&SNAPSHOT_MAGIC);
        write_u16(&mut buffer, SNAPSHOT_SCHEMA_VERSION);
        write_u16(&mut buffer, 0);
        let zone_count =
            u32::try_from(canonical.zones.len()).map_err(|_| "Too many zones".to_string())?;
        write_u32(&mut buffer, zone_count);
        for zone in &canonical.zones {
            encode_zone(&mut buffer, zone)?;
        }
        Ok(buffer)
    }

    /// Décode et valide un payload `TMZS`. Rejette tout payload non canonique.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(payload);
        let magic = reader.read_exact(4)?;
        if magic != SNAPSHOT_MAGIC {
            return Err("Invalid snapshot magic".to_string());
        }
        let schema_version = reader.read_u16()?;
        if schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported snapshot schema version: {}",
                schema_version
            ));
        }
        let reserved = reader.read_u16()?;
        if reserved != 0 {
            return Err(format!(
                "Snapshot reserved field must be 0 (got {})",
                reserved
            ));
        }
        let zone_count = reader.read_u32()?;
        let mut zones = Vec::new();
        for _ in 0..zone_count {
            zones.push(decode_zone(&mut reader)?);
        }
        if reader.remaining() != 0 {
            return Err(format!(
                "Trailing bytes after snapshot payload: {}",
                reader.remaining()
            ));
        }

        let snapshot = StaticSnapshot { zones };
        let reencoded = snapshot.encode()?;
        if reencoded != payload {
            return Err("Non-canonical snapshot payload".to_string());
        }
        Ok(snapshot)
    }

    /// Calcule le SHA-256 du payload canonique avec séparation de domaine.
    pub fn digest(&self) -> Result<SnapshotDigest, String> {
        let payload = self.encode()?;
        Ok(digest_of_payload(&payload))
    }
}

/// Digest SHA-256 d'un payload `TMZS` déjà encodé.
pub fn digest_of_payload(payload: &[u8]) -> SnapshotDigest {
    let mut input = Vec::with_capacity(SNAPSHOT_DIGEST_DOMAIN.len() + payload.len());
    input.extend_from_slice(SNAPSHOT_DIGEST_DOMAIN);
    input.extend_from_slice(payload);
    openssl::sha::sha256(&input)
}

/// Représentation hexadécimale minuscule d'un digest.
pub fn digest_hex(digest: &SnapshotDigest) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut output, "{:02x}", byte);
    }
    output
}

fn validate_snapshot_network(network: SnapshotNetwork) -> Result<(), String> {
    match network {
        SnapshotNetwork::V4 {
            prefix_len,
            address,
        } => {
            SnapshotNetwork::v4(address, prefix_len)?;
        }
        SnapshotNetwork::V6 {
            prefix_len,
            address,
        } => {
            SnapshotNetwork::v6(address, prefix_len)?;
        }
    }
    Ok(())
}

fn validate_canonical_label(label: &str) -> Result<(), String> {
    if label.is_empty() {
        return Err("Empty domain label".to_string());
    }
    if label.len() > 63 {
        return Err(format!("Domain label too long: {}", label));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(format!("Invalid hyphen in domain label: {}", label));
    }
    if !label.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
    }) {
        return Err(format!(
            "Invalid character in canonical domain label: {}",
            label
        ));
    }
    Ok(())
}

fn validate_canonical_name(name: &str) -> Result<(), String> {
    validate_canonical_name_inner(name, false)
}

fn validate_canonical_owner(name: &str) -> Result<(), String> {
    validate_canonical_name_inner(name, true)
}

fn validate_canonical_name_inner(name: &str, allow_wildcard: bool) -> Result<(), String> {
    if name.is_empty() {
        return Err("Empty canonical domain name".to_string());
    }
    if name.len() > 253 {
        return Err(format!("Canonical domain name too long: {}", name));
    }
    if name.ends_with('.') {
        return Err(format!(
            "Canonical domain name must not end with a dot: {}",
            name
        ));
    }
    let mut labels = name.split('.').peekable();
    if allow_wildcard && labels.peek().is_some_and(|label| *label == "*") {
        labels.next();
        if labels.peek().is_none() {
            return Err("Wildcard owner must have a parent domain".to_string());
        }
    }
    let mut wire_len = 1usize; // root terminator
    for label in labels {
        if label == "*" {
            return Err("Wildcard is only allowed as the leftmost label".to_string());
        }
        validate_canonical_label(label)?;
        wire_len += 1 + label.len();
    }
    if wire_len > 255 {
        return Err(format!("Wire-encoded domain name too long: {}", name));
    }
    Ok(())
}

fn validate_canonical_name_or_root(name: &str) -> Result<(), String> {
    if name.is_empty() {
        Ok(())
    } else {
        validate_canonical_name(name)
    }
}

fn validate_rdata(rdata: &SnapshotRData) -> Result<(), String> {
    match rdata {
        SnapshotRData::A(_) | SnapshotRData::Aaaa(_) => Ok(()),
        SnapshotRData::Cname(target) => validate_canonical_name(target),
        SnapshotRData::Ptr(target) => validate_canonical_name(target),
        SnapshotRData::Mx { exchange, .. } => validate_canonical_name(exchange),
        SnapshotRData::Srv { target, .. } => validate_canonical_name_or_root(target),
        SnapshotRData::Txt(strings) => {
            if strings.is_empty() {
                return Err("TXT record must contain at least one character-string".to_string());
            }
            let mut total_len = 0usize;
            for string in strings {
                if string.len() > 255 {
                    return Err("TXT character-string longer than 255 bytes".to_string());
                }
                total_len += 1 + string.len();
            }
            if total_len > u16::MAX as usize {
                return Err("TXT RDATA longer than 65535 bytes".to_string());
            }
            Ok(())
        }
    }
}

fn view_sort_key(view: &ViewSnapshot) -> (u8, u8, Vec<u8>, Vec<SnapshotNetwork>) {
    let default_rank = if view.is_default { 0 } else { 1 };
    let (label_present, label_bytes) = match &view.label {
        Some(label) => (1u8, label.as_bytes().to_vec()),
        None => (0u8, Vec::new()),
    };
    (
        default_rank,
        label_present,
        label_bytes,
        view.networks.clone(),
    )
}

fn record_sort_key(record: &RecordSnapshot) -> Result<(Vec<u8>, u16, u32, Vec<u8>), String> {
    let mut owner_bytes = Vec::new();
    write_canonical_owner(&mut owner_bytes, &record.owner)?;
    let mut rdata_bytes = Vec::new();
    encode_rdata(&mut rdata_bytes, &record.rdata)?;
    Ok((
        owner_bytes,
        record.rdata.record_type(),
        record.ttl,
        rdata_bytes,
    ))
}

fn encode_zone(buffer: &mut Vec<u8>, zone: &ZoneSnapshot) -> Result<(), String> {
    write_canonical_name(buffer, &zone.domain)?;
    let view_count =
        u16::try_from(zone.views.len()).map_err(|_| "Too many views in a zone".to_string())?;
    write_u16(buffer, view_count);
    for view in &zone.views {
        buffer.push(u8::from(view.is_default));
        match &view.label {
            Some(label) => {
                buffer.push(1);
                write_str16(buffer, label)?;
            }
            None => {
                buffer.push(0);
                write_str16(buffer, "")?;
            }
        }
        write_u32(buffer, view.default_ttl);
        buffer.push(u8::from(view.allow_any));
        let network_count =
            u32::try_from(view.networks.len()).map_err(|_| "Too many networks".to_string())?;
        write_u32(buffer, network_count);
        for network in &view.networks {
            match network {
                SnapshotNetwork::V4 {
                    prefix_len,
                    address,
                } => {
                    buffer.push(4);
                    buffer.push(*prefix_len);
                    buffer.extend_from_slice(&address.octets());
                }
                SnapshotNetwork::V6 {
                    prefix_len,
                    address,
                } => {
                    buffer.push(6);
                    buffer.push(*prefix_len);
                    buffer.extend_from_slice(&address.octets());
                }
            }
        }
        let record_count =
            u32::try_from(view.records.len()).map_err(|_| "Too many records".to_string())?;
        write_u32(buffer, record_count);
        for record in &view.records {
            write_canonical_owner(buffer, &record.owner)?;
            write_u16(buffer, record.rdata.record_type());
            write_u32(buffer, record.ttl);
            let mut rdata_bytes = Vec::new();
            encode_rdata(&mut rdata_bytes, &record.rdata)?;
            let rdata_len =
                u32::try_from(rdata_bytes.len()).map_err(|_| "RDATA too long".to_string())?;
            write_u32(buffer, rdata_len);
            buffer.extend_from_slice(&rdata_bytes);
        }
    }
    Ok(())
}

fn write_canonical_name(buffer: &mut Vec<u8>, name: &str) -> Result<(), String> {
    validate_canonical_name(name)?;
    write_canonical_name_labels(buffer, name);
    Ok(())
}

fn write_canonical_owner(buffer: &mut Vec<u8>, name: &str) -> Result<(), String> {
    validate_canonical_owner(name)?;
    write_canonical_name_labels(buffer, name);
    Ok(())
}

fn write_canonical_name_labels(buffer: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        buffer.push(label.len() as u8);
        buffer.extend_from_slice(label.as_bytes());
    }
    buffer.push(0);
}

fn write_str16(buffer: &mut Vec<u8>, value: &str) -> Result<(), String> {
    if value.len() > u16::MAX as usize {
        return Err("String too long for STR16".to_string());
    }
    write_u16(buffer, value.len() as u16);
    buffer.extend_from_slice(value.as_bytes());
    Ok(())
}

fn encode_rdata(buffer: &mut Vec<u8>, rdata: &SnapshotRData) -> Result<(), String> {
    let start = buffer.len();
    match rdata {
        SnapshotRData::A(address) => buffer.extend_from_slice(&address.octets()),
        SnapshotRData::Aaaa(address) => buffer.extend_from_slice(&address.octets()),
        SnapshotRData::Cname(target) => write_canonical_name(buffer, target)?,
        SnapshotRData::Ptr(target) => write_canonical_name(buffer, target)?,
        SnapshotRData::Mx {
            preference,
            exchange,
        } => {
            write_u16(buffer, *preference);
            write_canonical_name(buffer, exchange)?;
        }
        SnapshotRData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            write_u16(buffer, *priority);
            write_u16(buffer, *weight);
            write_u16(buffer, *port);
            if target.is_empty() {
                buffer.push(0);
            } else {
                write_canonical_name(buffer, target)?;
            }
        }
        SnapshotRData::Txt(strings) => {
            if strings.is_empty() {
                return Err("TXT record must contain at least one character-string".to_string());
            }
            for string in strings {
                if string.len() > 255 {
                    return Err("TXT character-string longer than 255 bytes".to_string());
                }
                buffer.push(string.len() as u8);
                buffer.extend_from_slice(string);
            }
        }
    }
    if buffer.len() - start > u16::MAX as usize {
        return Err("RDATA longer than 65535 bytes".to_string());
    }
    Ok(())
}

fn write_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn decode_zone(reader: &mut Reader<'_>) -> Result<ZoneSnapshot, String> {
    let domain = reader.read_canonical_name()?;
    let view_count = reader.read_u16()?;
    let mut views = Vec::new();
    for _ in 0..view_count {
        views.push(decode_view(reader)?);
    }
    Ok(ZoneSnapshot { domain, views })
}

fn decode_view(reader: &mut Reader<'_>) -> Result<ViewSnapshot, String> {
    let is_default = reader.read_bool("is_default")?;
    let label_present = reader.read_bool("label_present")?;
    let label_text = reader.read_str16()?;
    let label = if label_present {
        if label_text.is_empty() {
            return Err("Empty view label while label_present=1".to_string());
        }
        Some(label_text)
    } else {
        if !label_text.is_empty() {
            return Err("Non-empty view label while label_present=0".to_string());
        }
        None
    };
    let default_ttl = reader.read_u32()?;
    let allow_any = reader.read_bool("allow_any")?;
    let network_count = reader.read_u32()?;
    let mut networks = Vec::new();
    for _ in 0..network_count {
        let family = reader.read_u8()?;
        let prefix_len = reader.read_u8()?;
        let network = match family {
            4 => {
                let bytes = reader.read_exact(4)?;
                SnapshotNetwork::v4(
                    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
                    prefix_len,
                )?
            }
            6 => {
                let bytes = reader.read_exact(16)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                SnapshotNetwork::v6(Ipv6Addr::from(octets), prefix_len)?
            }
            other => return Err(format!("Invalid network family: {}", other)),
        };
        networks.push(network);
    }
    let record_count = reader.read_u32()?;
    let mut records = Vec::new();
    for _ in 0..record_count {
        let owner = reader.read_canonical_owner()?;
        let rtype = reader.read_u16()?;
        let ttl = reader.read_u32()?;
        let rdata_len = reader.read_u32()? as usize;
        let rdata_bytes = reader.read_exact(rdata_len)?;
        let rdata = decode_rdata(rtype, rdata_bytes)?;
        records.push(RecordSnapshot { owner, ttl, rdata });
    }
    Ok(ViewSnapshot {
        is_default,
        label,
        default_ttl,
        allow_any,
        networks,
        records,
    })
}

fn decode_rdata(rtype: u16, bytes: &[u8]) -> Result<SnapshotRData, String> {
    let mut reader = Reader::new(bytes);
    let rdata = match rtype {
        1 => {
            if bytes.len() != 4 {
                return Err(format!("Invalid A RDATA length: {}", bytes.len()));
            }
            let octets = reader.read_exact(4)?;
            SnapshotRData::A(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
        }
        28 => {
            if bytes.len() != 16 {
                return Err(format!("Invalid AAAA RDATA length: {}", bytes.len()));
            }
            let octets = reader.read_exact(16)?;
            let mut address = [0u8; 16];
            address.copy_from_slice(octets);
            SnapshotRData::Aaaa(Ipv6Addr::from(address))
        }
        5 => SnapshotRData::Cname(reader.read_canonical_name()?),
        12 => SnapshotRData::Ptr(reader.read_canonical_name()?),
        15 => {
            let preference = reader.read_u16()?;
            let exchange = reader.read_canonical_name()?;
            SnapshotRData::Mx {
                preference,
                exchange,
            }
        }
        33 => {
            let priority = reader.read_u16()?;
            let weight = reader.read_u16()?;
            let port = reader.read_u16()?;
            let target = reader.read_canonical_name_or_root()?;
            SnapshotRData::Srv {
                priority,
                weight,
                port,
                target,
            }
        }
        16 => {
            let mut strings = Vec::new();
            while reader.remaining() > 0 {
                let length = reader.read_u8()? as usize;
                let content = reader.read_exact(length)?;
                strings.push(content.to_vec());
            }
            if strings.is_empty() {
                return Err("TXT RDATA has no character-string".to_string());
            }
            SnapshotRData::Txt(strings)
        }
        other => return Err(format!("Unsupported record type in snapshot: {}", other)),
    };
    if reader.remaining() != 0 {
        return Err(format!(
            "Trailing bytes in RDATA for type {}: {}",
            rtype,
            reader.remaining()
        ));
    }
    Ok(rdata)
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], String> {
        if length > self.remaining() {
            return Err(format!(
                "Unexpected end of snapshot data (need {} bytes, have {})",
                length,
                self.remaining()
            ));
        }
        let start = self.position;
        self.position += length;
        Ok(&self.data[start..self.position])
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bool(&mut self, field: &str) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("Invalid boolean value for {}: {}", field, other)),
        }
    }

    fn read_str16(&mut self) -> Result<String, String> {
        let length = self.read_u16()? as usize;
        let bytes = self.read_exact(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| "Invalid UTF-8 in snapshot string".to_string())
    }

    fn read_canonical_name(&mut self) -> Result<String, String> {
        self.read_canonical_name_inner(false, false)
    }

    fn read_canonical_name_or_root(&mut self) -> Result<String, String> {
        self.read_canonical_name_inner(true, false)
    }

    fn read_canonical_owner(&mut self) -> Result<String, String> {
        self.read_canonical_name_inner(false, true)
    }

    fn read_canonical_name_inner(
        &mut self,
        allow_root: bool,
        allow_owner_wildcard: bool,
    ) -> Result<String, String> {
        let start = self.position;
        let mut labels = Vec::new();
        loop {
            let length = self.read_u8()?;
            if length == 0 {
                break;
            }
            if length & 0xC0 != 0 {
                return Err("Compressed domain names are not allowed in snapshots".to_string());
            }
            let length = length as usize;
            if length > 63 {
                return Err(format!("Invalid domain label length: {}", length));
            }
            let bytes = self.read_exact(length)?;
            let label = std::str::from_utf8(bytes)
                .map_err(|_| "Non-UTF-8 domain label in snapshot".to_string())?;
            let is_wildcard = label == "*";
            if is_wildcard {
                if !allow_owner_wildcard || !labels.is_empty() {
                    return Err("Wildcard is only allowed as leftmost owner label".to_string());
                }
            } else {
                validate_canonical_label(label)?;
            }
            labels.push(label.to_string());
            if self.position - start > 255 {
                return Err("Wire-encoded domain name longer than 255 bytes".to_string());
            }
        }
        let name = labels.join(".");
        if name.is_empty() {
            if allow_root {
                return Ok(name);
            }
            return Err("Empty canonical domain name".to_string());
        }
        if allow_owner_wildcard {
            validate_canonical_owner(&name)?;
        } else {
            validate_canonical_name(&name)?;
        }
        Ok(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network_v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> SnapshotNetwork {
        SnapshotNetwork::v4(Ipv4Addr::new(a, b, c, d), prefix).unwrap()
    }

    fn sample_snapshot() -> StaticSnapshot {
        StaticSnapshot::new(vec![
            ZoneSnapshot {
                domain: "alpha.test".to_string(),
                views: vec![
                    ViewSnapshot {
                        is_default: true,
                        label: None,
                        default_ttl: 300,
                        allow_any: false,
                        networks: Vec::new(),
                        records: vec![
                            RecordSnapshot {
                                owner: "www.alpha.test".to_string(),
                                ttl: 600,
                                rdata: SnapshotRData::A(Ipv4Addr::new(192, 0, 2, 20)),
                            },
                            RecordSnapshot {
                                owner: "alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Mx {
                                    preference: 10,
                                    exchange: "mail.alpha.test".to_string(),
                                },
                            },
                            RecordSnapshot {
                                owner: "alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Txt(vec![b"v=spf1 mx -all".to_vec()]),
                            },
                            RecordSnapshot {
                                owner: "alias.alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Cname("www.alpha.test".to_string()),
                            },
                            RecordSnapshot {
                                owner: "_http._tcp.alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Srv {
                                    priority: 10,
                                    weight: 5,
                                    port: 80,
                                    target: "www.alpha.test".to_string(),
                                },
                            },
                            RecordSnapshot {
                                owner: "_down._tcp.alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Srv {
                                    priority: 0,
                                    weight: 0,
                                    port: 0,
                                    target: String::new(),
                                },
                            },
                            RecordSnapshot {
                                owner: "reverse.alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::Ptr("www.alpha.test".to_string()),
                            },
                            RecordSnapshot {
                                owner: "*.alpha.test".to_string(),
                                ttl: 300,
                                rdata: SnapshotRData::A(Ipv4Addr::new(192, 0, 2, 99)),
                            },
                        ],
                    },
                    ViewSnapshot {
                        is_default: false,
                        label: Some("internal".to_string()),
                        default_ttl: 120,
                        allow_any: true,
                        networks: vec![network_v4(10, 0, 0, 0, 8)],
                        records: vec![RecordSnapshot {
                            owner: "alpha.test".to_string(),
                            ttl: 120,
                            rdata: SnapshotRData::A(Ipv4Addr::new(10, 0, 0, 1)),
                        }],
                    },
                ],
            },
            ZoneSnapshot {
                domain: "beta.test".to_string(),
                views: vec![ViewSnapshot {
                    is_default: true,
                    label: None,
                    default_ttl: 60,
                    allow_any: false,
                    networks: Vec::new(),
                    records: vec![RecordSnapshot {
                        owner: "beta.test".to_string(),
                        ttl: 60,
                        rdata: SnapshotRData::Aaaa("2001:db8::1".parse().unwrap()),
                    }],
                }],
            },
        ])
    }

    #[test]
    fn encode_decode_roundtrip_is_stable() {
        let snapshot = sample_snapshot();
        let payload = snapshot.encode().unwrap();
        assert_eq!(&payload[..4], &SNAPSHOT_MAGIC);
        let decoded = StaticSnapshot::decode(&payload).unwrap();
        assert_eq!(decoded, snapshot.canonicalized().unwrap());
        assert_eq!(decoded.encode().unwrap(), payload);
        assert_eq!(decoded.digest().unwrap(), snapshot.digest().unwrap());
    }

    #[test]
    fn empty_snapshot_is_valid_and_has_stable_digest() {
        let snapshot = StaticSnapshot::empty();
        let payload = snapshot.encode().unwrap();
        assert_eq!(&payload[..4], &SNAPSHOT_MAGIC);
        let decoded = StaticSnapshot::decode(&payload).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(snapshot.digest().unwrap(), digest_of_payload(&payload));
        assert_eq!(digest_hex(&snapshot.digest().unwrap()).len(), 64);
    }

    #[test]
    fn canonical_order_is_independent_of_input_order() {
        let mut unsorted = sample_snapshot();
        unsorted.zones.reverse();
        for zone in &mut unsorted.zones {
            zone.views.reverse();
            for view in &mut zone.views {
                view.records.reverse();
                view.networks.reverse();
            }
        }
        let sorted = sample_snapshot();
        assert_eq!(unsorted.encode().unwrap(), sorted.encode().unwrap());
        assert_eq!(unsorted.digest().unwrap(), sorted.digest().unwrap());
    }

    #[test]
    fn changing_any_field_changes_digest() {
        let base = sample_snapshot();
        let base_digest = base.digest().unwrap();

        let mut changed_ttl = base.clone();
        changed_ttl.zones[0].views[0].records[0].ttl += 1;
        assert_ne!(changed_ttl.digest().unwrap(), base_digest);

        let mut changed_network = base.clone();
        changed_network.zones[0].views[1].networks[0] = network_v4(10, 0, 0, 0, 16);
        assert_ne!(changed_network.digest().unwrap(), base_digest);

        let mut changed_label = base.clone();
        changed_label.zones[0].views[1].label = Some("other".to_string());
        assert_ne!(changed_label.digest().unwrap(), base_digest);

        let mut changed_rdata = base.clone();
        changed_rdata.zones[1].views[0].records[0].rdata =
            SnapshotRData::Aaaa("2001:db8::2".parse().unwrap());
        assert_ne!(changed_rdata.digest().unwrap(), base_digest);

        let removed_zone = StaticSnapshot::new(vec![base.zones[0].clone()]);
        assert_ne!(removed_zone.digest().unwrap(), base_digest);
    }

    #[test]
    fn txt_binary_bytes_are_preserved() {
        let snapshot = StaticSnapshot::new(vec![ZoneSnapshot {
            domain: "txt.test".to_string(),
            views: vec![ViewSnapshot {
                is_default: true,
                label: None,
                default_ttl: 300,
                allow_any: true,
                networks: Vec::new(),
                records: vec![RecordSnapshot {
                    owner: "txt.test".to_string(),
                    ttl: 300,
                    rdata: SnapshotRData::Txt(vec![vec![0x00, 0xff, 0x80], b"hello".to_vec()]),
                }],
            }],
        }]);
        let payload = snapshot.encode().unwrap();
        let decoded = StaticSnapshot::decode(&payload).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn network_validation_rejects_host_bits_and_bad_prefix() {
        assert!(SnapshotNetwork::v4(Ipv4Addr::new(10, 0, 0, 1), 8).is_err());
        assert!(SnapshotNetwork::v4(Ipv4Addr::new(10, 0, 0, 0), 33).is_err());
        assert!(SnapshotNetwork::v6("2001:db8::1".parse().unwrap(), 32).is_err());
        assert!(SnapshotNetwork::v6("2001:db8::".parse().unwrap(), 129).is_err());
        assert_eq!(network_v4(0, 0, 0, 0, 0).prefix_len(), 0);
    }

    #[test]
    fn decode_rejects_bad_magic_and_truncated_payloads() {
        let payload = sample_snapshot().encode().unwrap();

        let mut bad_magic = payload.clone();
        bad_magic[0] = b'X';
        assert!(StaticSnapshot::decode(&bad_magic).is_err());

        for length in [0usize, 1, 4, 8, 20, payload.len() - 1] {
            assert!(StaticSnapshot::decode(&payload[..length]).is_err());
        }

        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(StaticSnapshot::decode(&trailing).is_err());

        let mut bad_schema = payload.clone();
        bad_schema[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(StaticSnapshot::decode(&bad_schema).is_err());

        let mut bad_reserved = payload.clone();
        bad_reserved[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(StaticSnapshot::decode(&bad_reserved).is_err());
    }

    #[test]
    fn decode_rejects_non_canonical_zone_order() {
        let snapshot = sample_snapshot().canonicalized().unwrap();
        let payload = snapshot.encode().unwrap();
        // Reconstruit le payload avec les deux zones dans l'ordre inverse.
        let mut non_canonical = Vec::new();
        non_canonical.extend_from_slice(&SNAPSHOT_MAGIC);
        write_u16(&mut non_canonical, SNAPSHOT_SCHEMA_VERSION);
        write_u16(&mut non_canonical, 0);
        write_u32(&mut non_canonical, 2);
        encode_zone(&mut non_canonical, &snapshot.zones[1]).unwrap();
        encode_zone(&mut non_canonical, &snapshot.zones[0]).unwrap();
        assert_ne!(non_canonical, payload);
        let error = StaticSnapshot::decode(&non_canonical).unwrap_err();
        assert!(
            error.contains("Non-canonical"),
            "unexpected error: {}",
            error
        );
    }

    #[test]
    fn validation_rejects_invalid_structures() {
        let base = sample_snapshot();

        let mut no_default = base.clone();
        no_default.zones[0].views[0].is_default = false;
        assert!(no_default.validate().is_err());

        let mut two_defaults = base.clone();
        two_defaults.zones[0].views[1].is_default = true;
        assert!(two_defaults.validate().is_err());

        let mut default_with_network = base.clone();
        default_with_network.zones[0].views[0]
            .networks
            .push(network_v4(10, 0, 0, 0, 8));
        assert!(default_with_network.validate().is_err());

        let mut client_without_network = base.clone();
        client_without_network.zones[0].views[1].networks.clear();
        assert!(client_without_network.validate().is_err());

        let mut uppercase_owner = base.clone();
        uppercase_owner.zones[0].views[0].records[0].owner = "WWW.alpha.test".to_string();
        assert!(uppercase_owner.validate().is_err());

        let mut outside_zone = base.clone();
        outside_zone.zones[0].views[0].records[0].owner = "www.other.test".to_string();
        assert!(outside_zone.validate().is_err());

        let mut empty_ptr = base.clone();
        empty_ptr.zones[0].views[0].records[6].rdata = SnapshotRData::Ptr(String::new());
        assert!(empty_ptr.validate().is_err());

        let mut bad_wildcard_owner = base.clone();
        bad_wildcard_owner.zones[0].views[0].records[0].owner = "www.*.alpha.test".to_string();
        assert!(bad_wildcard_owner.validate().is_err());

        let mut duplicate_domain = base.clone();
        duplicate_domain.zones.push(base.zones[0].clone());
        assert!(duplicate_domain.validate().is_err());

        let mut duplicate_network = base.clone();
        duplicate_network.zones[0].views[1]
            .networks
            .push(network_v4(10, 0, 0, 0, 8));
        assert!(duplicate_network.validate().is_err());
    }

    #[test]
    fn decode_rejects_unsupported_record_type() {
        // Header + une zone alpha.test avec une vue par défaut et un
        // enregistrement dont le type (99) n'est pas supporté.
        let mut payload = Vec::new();
        payload.extend_from_slice(&SNAPSHOT_MAGIC);
        write_u16(&mut payload, SNAPSHOT_SCHEMA_VERSION);
        write_u16(&mut payload, 0);
        write_u32(&mut payload, 1);
        write_canonical_name(&mut payload, "alpha.test").unwrap();
        write_u16(&mut payload, 1);
        payload.push(1); // is_default
        payload.push(0); // label_present
        write_u16(&mut payload, 0);
        write_u32(&mut payload, 300);
        payload.push(0); // allow_any
        write_u32(&mut payload, 0); // networks
        write_u32(&mut payload, 1); // records
        write_canonical_name(&mut payload, "alpha.test").unwrap();
        write_u16(&mut payload, 99);
        write_u32(&mut payload, 300);
        write_u32(&mut payload, 1);
        payload.push(0);
        let error = StaticSnapshot::decode(&payload).unwrap_err();
        assert!(
            error.contains("Unsupported record type"),
            "unexpected error: {}",
            error
        );
    }
}
