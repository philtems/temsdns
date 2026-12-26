use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use clap::{App, Arg};
use ipnetwork::IpNetwork;
use log::{info, warn};

use crate::dns::cache::CacheConfig;
use crate::dns::forwarder::ForwarderConfig;
use crate::dns::recursor::RecursorConfig;
use crate::dns::types::{MxRecord, TxtRecord};
use crate::logging::rotation::{LogManager, LogRotationConfig};
use crate::replication::{
    parse_allowed_master, MasterConfig, MasterPeer, ReplicationConfig, SecurityMode,
    SecuritySettings, SlaveConfig, DEFAULT_MASTER_STATE_FILE, DEFAULT_MAX_SNAPSHOT_BYTES,
    DEFAULT_SLAVE_STORAGE_DIR,
};
use crate::security::access_control::AccessControl;
use crate::security::rate_limit::{RateLimiterConfig, RatePolicy, RateRule};
use crate::utils;
use crate::zones::static_zone::{StaticZoneConfig, DEFAULT_STATIC_ZONE_TTL};

#[derive(Debug, Clone)]
pub struct ZoneConfig {
    pub domain: String,
    pub response_ip: Ipv4Addr,
    pub self_ip: Ipv4Addr,
    pub txt_records: Vec<TxtRecord>,
    pub mx_records: Vec<MxRecord>,
    pub sources: Vec<String>,
    pub source_files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GlobalConfig {
    pub interface: Option<String>,
    pub max_requests: Option<usize>,
    pub no_request_limit: Option<String>,
    pub no_request_limit_file: Option<String>,
    pub deny_file: Option<String>,
    pub whitelist_sources: Vec<String>,
    pub stats_interval: Option<u64>,
    pub query_log: Option<String>,
    pub dbl_save: Option<String>,
    pub reload: Option<u64>,
    pub daemon: Option<bool>,
    pub verbose: Option<bool>,
    pub event_log: Option<bool>,
    pub log: Option<String>,
    pub log_rotate_lines: Option<u64>,
    pub log_rotate_days: Option<u64>,
    pub log_rotate_keep: Option<usize>,
    pub log_rotate_archive_dir: Option<String>,
    // Forwarding / cache / rate limiting
    pub allow_forward: Vec<String>,
    pub allow_forward_files: Vec<String>,
    pub blocked_domains_file: Option<String>,
    pub blocked_domains_clients: Vec<String>,
    pub blocked_domains_clients_files: Vec<String>,
    pub blocked_domains_exceptions: Vec<String>,
    pub blocked_domains_exceptions_files: Vec<String>,
    pub forwarders: Vec<String>,
    pub forward_timeout_ms: Option<u64>,
    pub forward_attempts: Option<usize>,
    pub forward_max_concurrent: Option<usize>,
    pub recursion: Option<bool>,
    pub recursive_fallback: Option<bool>,
    pub allow_any_queries: Option<bool>,
    pub recursor_cache_enabled: Option<bool>,
    pub recursor_cache_ttl: Option<u64>,
    pub recursor_cache_max_entries: Option<usize>,
    pub root_servers: Vec<String>,
    pub cache_enabled: Option<bool>,
    pub cache_max_entries: Option<usize>,
    pub cache_min_ttl: Option<u32>,
    pub cache_max_ttl: Option<u32>,
    pub cache_negative_ttl: Option<u32>,
    pub rate_limit_enabled: Option<bool>,
    pub rate_limit_rate: Option<f64>,
    pub rate_limit_burst: Option<u32>,
    pub rate_limit_max_delay_ms: Option<u64>,
    pub rate_limit_cooldown: Option<u64>,
    pub rate_limit_ipv6_prefix: Option<u8>,
    pub rate_limit_max_buckets: Option<usize>,
    pub rate_rules: Vec<String>,
    pub replication: Option<ReplicationConfig>,
}

#[derive(Debug, Clone)]
pub struct ServerSettings {
    pub interface: String,
    pub verbose: bool,
    pub daemon: bool,
    pub event_log: bool,
    pub log_file: Option<String>,
    pub reload_minutes: u64,
    pub access_control: AccessControl,
    pub query_log: Option<String>,
    pub dbl_save: Option<String>,
    pub log_rotation: LogRotationConfig,
    pub whitelist_sources: Vec<String>,
    pub stats_interval: Option<u64>,
    pub allow_forward: Vec<IpNetwork>,
    pub allow_forward_files: Vec<String>,
    pub blocked_domains_file: Option<String>,
    pub blocked_domains_clients: Vec<IpNetwork>,
    pub blocked_domains_clients_files: Vec<String>,
    pub blocked_domains_exceptions: Vec<IpNetwork>,
    pub blocked_domains_exceptions_files: Vec<String>,
    pub static_zones: Vec<StaticZoneConfig>,
    pub forwarder: ForwarderConfig,
    pub recursor: RecursorConfig,
    pub recursion_enabled: bool,
    pub recursive_fallback: bool,
    pub allow_any_queries: bool,
    pub cache: CacheConfig,
    pub rate_limiter: RateLimiterConfig,
    pub replication: Option<ReplicationConfig>,
}

pub fn setup_logging(log_file: Option<&str>, verbose: bool) -> Result<(), fern::InitError> {
    setup_logging_with_rotation(log_file, verbose, None)
}

pub fn setup_logging_with_rotation(
    log_file: Option<&str>,
    verbose: bool,
    log_manager: Option<&Arc<LogManager>>,
) -> Result<(), fern::InitError> {
    setup_logging_with_options(log_file, verbose, log_manager, false)
}

pub fn setup_logging_with_options(
    log_file: Option<&str>,
    verbose: bool,
    log_manager: Option<&Arc<LogManager>>,
    event_log: bool,
) -> Result<(), fern::InitError> {
    let mut dispatch = fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "[{}][{}] {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                record.level(),
                message
            ))
        })
        .level(if verbose {
            log::LevelFilter::Debug
        } else {
            log::LevelFilter::Info
        });

    if let Some(log_file) = log_file {
        if let Some(parent) = Path::new(log_file).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Some(manager) = log_manager {
            let writer = manager.open_log_writer(log_file, true)?;
            dispatch = dispatch.chain(fern::Output::writer(Box::new(writer), "\n"));
        } else {
            dispatch = dispatch.chain(fern::log_file(log_file)?);
        }
    }

    #[cfg(windows)]
    if event_log {
        match crate::service::windows::event_log_logger() {
            Ok(logger) => {
                dispatch = dispatch.chain(Box::new(logger) as Box<dyn log::Log>);
            }
            Err(error) => {
                eprintln!("Warning: unable to open Windows Event Log: {}", error);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = event_log;

    dispatch = dispatch.chain(std::io::stdout());
    dispatch.apply()?;
    Ok(())
}

pub fn read_source_file(filename: &str) -> io::Result<Vec<String>> {
    let file = File::open(filename)?;
    let reader = BufReader::new(file);
    let mut sources = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line?.trim().to_string();
        if !line.is_empty() && !line.starts_with('#') {
            if line.starts_with("http://")
                || line.starts_with("https://")
                || line.starts_with("dnsbl://")
                || Path::new(&line).exists()
            {
                sources.push(line);
            } else {
                warn!(
                    "Invalid source at line {}: {} (ignored)",
                    line_num + 1,
                    line
                );
            }
        }
    }

    Ok(sources)
}

pub fn read_ip_list_file(filename: &str) -> io::Result<Vec<IpNetwork>> {
    let file = File::open(filename)?;
    let reader = BufReader::new(file);
    let mut ips = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line?.trim().to_string();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        match utils::parse_ip_or_cidr(&line) {
            Ok(network) => ips.push(network),
            Err(e) => {
                warn!(
                    "Invalid IP or CIDR range at line {}: {} ({})",
                    line_num + 1,
                    line,
                    e
                );
            }
        }
    }

    Ok(ips)
}

/// Parseur INI conservant l'ordre et les clés répétées.
/// Retourne une liste de (section, liste ordonnée de (clé, valeur)).
pub fn parse_ini_sections(filename: &str) -> Result<Vec<(String, Vec<(String, String)>)>, String> {
    let mut content = String::new();
    File::open(filename)
        .map_err(|e| format!("Failed to open config file: {}", e))?
        .read_to_string(&mut content)
        .map_err(|e| format!("Failed to read config file: {}", e))?;

    let mut result: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut current: Option<usize> = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim().to_string();
            result.push((section, Vec::new()));
            current = Some(result.len() - 1);
        } else if let Some(index) = current {
            if let Some(equal_pos) = line.find('=') {
                let key = line[..equal_pos].trim().to_string();
                let value = line[equal_pos + 1..].trim().to_string();
                result[index].1.push((key, value));
            }
        }
    }

    Ok(result)
}

/// Ancien parseur (dernière valeur gagnante) conservé pour compatibilité API.
pub fn parse_ini_file(filename: &str) -> Result<HashMap<String, HashMap<String, String>>, String> {
    let sections = parse_ini_sections(filename)?;
    let mut result = HashMap::new();
    for (name, entries) in sections {
        let map = result.entry(name).or_insert_with(HashMap::new);
        for (key, value) in entries {
            map.insert(key, value);
        }
    }
    Ok(result)
}

fn parse_bool(value: &str, key: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Ok(true),
        "false" | "no" | "0" | "off" => Ok(false),
        _ => Err(format!("Invalid boolean for {}: {}", key, value)),
    }
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        if (bytes[0] == b'"' && bytes[trimmed.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[trimmed.len() - 1] == b'\'')
        {
            return trimmed[1..trimmed.len() - 1].to_string();
        }
    }
    trimmed.to_string()
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(String::from)
        .collect()
}

fn apply_global_option(global: &mut GlobalConfig, key: &str, value: &str) -> Result<(), String> {
    match key {
        "interface" => global.interface = Some(value.to_string()),
        "max-requests" => {
            global.max_requests = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid max-requests value: {}", value))?,
            );
        }
        "no-request-limit" => global.no_request_limit = Some(value.to_string()),
        "no-request-limit-file" => global.no_request_limit_file = Some(value.to_string()),
        "deny-file" => global.deny_file = Some(value.to_string()),
        "whitelist" | "whitelist-source" => {
            global.whitelist_sources.extend(split_list(value));
        }
        "stats-interval" => {
            global.stats_interval = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid stats-interval value: {}", value))?,
            );
        }
        "query-log" => global.query_log = Some(value.to_string()),
        "dbl-save" => global.dbl_save = Some(value.to_string()),
        "reload" => {
            global.reload = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid reload value: {}", value))?,
            );
        }
        "daemon" => global.daemon = Some(parse_bool(value, key)?),
        "verbose" => global.verbose = Some(parse_bool(value, key)?),
        "event-log" | "eventlog" => global.event_log = Some(parse_bool(value, key)?),
        "log" => global.log = Some(value.to_string()),
        "log-rotate-lines" => {
            global.log_rotate_lines = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid log-rotate-lines value: {}", value))?,
            );
        }
        "log-rotate-days" => {
            global.log_rotate_days = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid log-rotate-days value: {}", value))?,
            );
        }
        "log-rotate-keep" => {
            let normalized = value.trim().to_ascii_lowercase();
            global.log_rotate_keep = Some(if normalized == "unlimited" {
                0
            } else {
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid log-rotate-keep value: {}", value))?
            });
        }
        "log-rotate-archive-dir" | "log-rotate-dir" | "log-archive-dir" => {
            let directory = unquote(value);
            global.log_rotate_archive_dir = if directory.is_empty() {
                None
            } else {
                Some(directory)
            };
        }
        "allow-forward" => global.allow_forward.extend(split_list(value)),
        "allow-forward-file" => global.allow_forward_files.extend(split_list(value)),
        "blocked-domains-file" => global.blocked_domains_file = Some(value.to_string()),
        "blocked-domains-clients" => global.blocked_domains_clients.extend(split_list(value)),
        "blocked-domains-clients-file" => global
            .blocked_domains_clients_files
            .extend(split_list(value)),
        "blocked-domains-exceptions" => global.blocked_domains_exceptions.extend(split_list(value)),
        "blocked-domains-exceptions-file" => global
            .blocked_domains_exceptions_files
            .extend(split_list(value)),
        "forwarder" | "forwarders" => global.forwarders.extend(split_list(value)),
        "forward-timeout-ms" => {
            global.forward_timeout_ms = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid forward-timeout-ms value: {}", value))?,
            );
        }
        "forward-attempts" => {
            global.forward_attempts = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid forward-attempts value: {}", value))?,
            );
        }
        "forward-max-concurrent" => {
            global.forward_max_concurrent = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid forward-max-concurrent value: {}", value))?,
            );
        }
        "recursion" => global.recursion = Some(parse_bool(value, key)?),
        "recursive-fallback" => global.recursive_fallback = Some(parse_bool(value, key)?),
        "allow-any" | "allow-any-queries" => {
            global.allow_any_queries = Some(parse_bool(value, key)?)
        }
        "recursor-cache" | "recursor-cache-enabled" => {
            global.recursor_cache_enabled = Some(parse_bool(value, key)?)
        }
        "recursor-cache-ttl" | "recursor-cache-max-ttl" => {
            global.recursor_cache_ttl = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid recursor-cache-ttl value: {}", value))?,
            );
        }
        "recursor-cache-max-entries" => {
            global.recursor_cache_max_entries = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid recursor-cache-max-entries value: {}", value))?,
            );
        }
        "root-servers" | "root-hints" => global.root_servers.extend(split_list(value)),
        "cache" | "cache-enabled" => global.cache_enabled = Some(parse_bool(value, key)?),
        "cache-max-entries" => {
            global.cache_max_entries = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid cache-max-entries value: {}", value))?,
            );
        }
        "cache-min-ttl" => {
            global.cache_min_ttl = Some(
                value
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid cache-min-ttl value: {}", value))?,
            );
        }
        "cache-max-ttl" => {
            global.cache_max_ttl = Some(
                value
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid cache-max-ttl value: {}", value))?,
            );
        }
        "cache-negative-ttl" => {
            global.cache_negative_ttl = Some(
                value
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid cache-negative-ttl value: {}", value))?,
            );
        }
        "rate-limit" | "enabled" => global.rate_limit_enabled = Some(parse_bool(value, key)?),
        "rate-limit-rate" | "rate" => {
            global.rate_limit_rate = Some(
                value
                    .parse::<f64>()
                    .map_err(|_| format!("Invalid rate-limit-rate value: {}", value))?,
            );
        }
        "rate-limit-burst" | "burst" => {
            global.rate_limit_burst = Some(
                value
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid rate-limit-burst value: {}", value))?,
            );
        }
        "rate-limit-max-delay-ms" | "max-delay-ms" => {
            global.rate_limit_max_delay_ms = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid rate-limit-max-delay-ms value: {}", value))?,
            );
        }
        "rate-limit-cooldown" | "cooldown" => {
            global.rate_limit_cooldown = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid rate-limit-cooldown value: {}", value))?,
            );
        }
        "rate-limit-ipv6-prefix" | "ipv6-prefix" => {
            global.rate_limit_ipv6_prefix = Some(
                value
                    .parse::<u8>()
                    .map_err(|_| format!("Invalid rate-limit-ipv6-prefix value: {}", value))?,
            );
        }
        "rate-limit-max-buckets" | "max-buckets" => {
            global.rate_limit_max_buckets = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid rate-limit-max-buckets value: {}", value))?,
            );
        }
        "rule" | "rate-rule" => global.rate_rules.push(value.to_string()),
        _ => warn!("Unknown global option: {}", key),
    }
    Ok(())
}

/// Parse une règle de la forme :
/// `192.168.1.0/24, rate=20, burst=40, max-delay-ms=200, cooldown=10, unlimited`
pub fn parse_rate_rule(value: &str) -> Result<RateRule, String> {
    let parts: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("Empty rate rule".to_string());
    }
    let network = utils::parse_ip_or_cidr(parts[0])
        .map_err(|e| format!("Invalid rate rule network '{}': {}", parts[0], e))?;

    let mut unlimited = false;
    let mut rate = 10.0f64;
    let mut burst = 20u32;
    let mut max_delay_ms = 300u64;
    let mut cooldown = 10u64;

    for part in parts.iter().skip(1) {
        if part.eq_ignore_ascii_case("unlimited") {
            unlimited = true;
            continue;
        }
        let Some((key, raw)) = part.split_once('=') else {
            return Err(format!("Invalid rate rule parameter: {}", part));
        };
        let key = key.trim().to_ascii_lowercase();
        let raw = raw.trim();
        match key.as_str() {
            "rate" => {
                rate = raw
                    .parse::<f64>()
                    .map_err(|_| format!("Invalid rule rate: {}", raw))?;
            }
            "burst" => {
                burst = raw
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid rule burst: {}", raw))?;
            }
            "max-delay-ms" => {
                max_delay_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid rule max-delay-ms: {}", raw))?;
            }
            "cooldown" => {
                cooldown = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid rule cooldown: {}", raw))?;
            }
            "unlimited" => {
                unlimited = parse_bool(raw, "unlimited")?;
            }
            _ => return Err(format!("Unknown rate rule parameter: {}", key)),
        }
    }

    let policy = if unlimited {
        RatePolicy::Unlimited
    } else {
        RatePolicy::Limited {
            rate_per_second: rate.max(0.0),
            burst,
            max_delay: Duration::from_millis(max_delay_ms),
            cooldown: Duration::from_secs(cooldown),
        }
    };

    Ok(RateRule { network, policy })
}

pub fn parse_socket_addr(value: &str, key: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = SocketAddr::from_str(value) {
        return Ok(addr);
    }
    if let Ok(ip) = IpAddr::from_str(value) {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(format!("Invalid socket address for {}: {}", key, value))
}

pub fn parse_config_file(filename: &str) -> Result<(GlobalConfig, Vec<ZoneConfig>), String> {
    let (global, zones, _) = parse_config_file_with_static(filename)?;
    Ok((global, zones))
}

pub fn parse_config_file_with_static(
    filename: &str,
) -> Result<(GlobalConfig, Vec<ZoneConfig>, Vec<StaticZoneConfig>), String> {
    let sections = parse_ini_sections(filename)?;

    let mut global = GlobalConfig::default();
    let mut zones = Vec::new();
    let mut static_zones = Vec::new();
    let mut replication_raw: Option<RawReplication> = None;
    let mut replication_slaves: Vec<RawReplicationSlave> = Vec::new();

    for (section_name, entries) in &sections {
        let normalized = section_name.trim().to_ascii_lowercase();
        if normalized == "global" || normalized == "rate-limit" {
            for (key, value) in entries {
                let key_lower = key.trim().to_ascii_lowercase();
                // Dans une section [rate-limit], les clés courtes (rate, burst, ...)
                // sont acceptées par apply_global_option.
                apply_global_option(&mut global, &key_lower, value)?;
            }
            continue;
        }

        if normalized == "replication" {
            if replication_raw.is_some() {
                return Err("Duplicate [replication] section".to_string());
            }
            replication_raw = Some(parse_raw_replication(entries)?);
            continue;
        }

        if normalized.starts_with("replication-slave ") {
            let trimmed_section = section_name.trim();
            let name = trimmed_section[18..]
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if name.is_empty() {
                return Err(format!(
                    "Empty replication-slave name in section [{}]",
                    section_name
                ));
            }
            replication_slaves.push(parse_raw_replication_slave(&name, entries)?);
            continue;
        }

        if normalized.starts_with("zone ") {
            let domain = section_name.trim()[4..].trim();
            let domain = domain.trim_matches('"').trim_matches('\'').trim();
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return Err(format!("Empty domain name in section [{}]", section_name));
            }

            let mut file: Option<String> = None;
            let mut ttl = DEFAULT_STATIC_ZONE_TTL;
            let mut clients = Vec::new();
            let mut client_files = Vec::new();
            let mut allow_any = false;
            let mut view = None;

            for (key, value) in entries {
                match key.trim().to_ascii_lowercase().as_str() {
                    "file" => file = Some(unquote(value)),
                    "ttl" => {
                        ttl = value.trim().parse::<u32>().map_err(|_| {
                            format!("Invalid ttl value for static zone {}: {}", domain, value)
                        })?;
                    }
                    "clients" => {
                        for item in split_list(value) {
                            let network = utils::parse_ip_or_cidr(&item).map_err(|error| {
                                format!(
                                    "Invalid clients entry '{}' in static zone {}: {}",
                                    item, domain, error
                                )
                            })?;
                            clients.push(network);
                        }
                    }
                    "clients-file" => client_files.extend(split_list(value)),
                    "allow-any" => allow_any = parse_bool(value, "allow-any")?,
                    "view" => {
                        let label = unquote(value);
                        if label.trim().is_empty() {
                            return Err(format!("Empty view label in static zone {}", domain));
                        }
                        view = Some(label);
                    }
                    other => warn!("Unknown option '{}' in section [{}]", other, section_name),
                }
            }

            let file = file.filter(|path| !path.trim().is_empty()).ok_or_else(|| {
                format!("Static zone {} is missing required 'file' option", domain)
            })?;
            static_zones.push(StaticZoneConfig {
                domain,
                file,
                ttl,
                clients,
                client_files,
                allow_any,
                view,
            });
            continue;
        }

        if section_name.starts_with("domain ") {
            let domain = section_name.trim_start_matches("domain ").trim();
            let domain = domain.trim_matches('"').to_string();

            if domain.is_empty() {
                return Err(format!("Empty domain name in section [{}]", section_name));
            }

            let mut zone = ZoneConfig {
                domain,
                response_ip: Ipv4Addr::new(127, 0, 0, 2),
                self_ip: Ipv4Addr::new(127, 0, 0, 2),
                txt_records: Vec::new(),
                mx_records: Vec::new(),
                sources: Vec::new(),
                source_files: Vec::new(),
            };

            for (key, value) in entries {
                match key.trim().to_ascii_lowercase().as_str() {
                    "response" => {
                        zone.response_ip = Ipv4Addr::from_str(value).map_err(|_| {
                            format!("Invalid response IP for {}: {}", zone.domain, value)
                        })?;
                    }
                    "self" => {
                        zone.self_ip = Ipv4Addr::from_str(value).map_err(|_| {
                            format!("Invalid self IP for {}: {}", zone.domain, value)
                        })?;
                    }
                    "txt" => {
                        zone.txt_records.push(TxtRecord {
                            text: unquote(value),
                        });
                    }
                    "mx" => {
                        let parts: Vec<&str> = value.split(',').collect();
                        if parts.len() == 2 {
                            if let Ok(priority) = parts[1].trim().parse::<u16>() {
                                zone.mx_records.push(MxRecord {
                                    server: unquote(parts[0]),
                                    priority,
                                });
                            } else {
                                warn!("Invalid MX priority for {}: {}", zone.domain, value);
                            }
                        } else {
                            warn!(
                                "Invalid MX format for {}: {} (expected server,priority)",
                                zone.domain, value
                            );
                        }
                    }
                    "source" => zone.sources.push(value.clone()),
                    "source-file" => zone.source_files.push(value.clone()),
                    other => warn!("Unknown option '{}' in section [{}]", other, section_name),
                }
            }

            zones.push(zone);
        } else {
            warn!("Unknown configuration section: [{}]", section_name);
        }
    }

    let replication = build_replication_config(replication_raw, replication_slaves)?;
    if matches!(replication, Some(ReplicationConfig::Slave { .. })) && !static_zones.is_empty() {
        return Err(
            "Static [zone \"...\"] declarations are not allowed on a replication slave".to_string(),
        );
    }
    global.replication = replication;

    Ok((global, zones, static_zones))
}

#[derive(Debug, Default, Clone)]
struct RawReplication {
    enabled: Option<bool>,
    role: Option<String>,
    verify_minutes: Option<u64>,
    propagate_delay_minutes: Option<u64>,
    state_file: Option<String>,
    master_id: Option<String>,
    slave_id: Option<String>,
    security: Option<SecurityMode>,
    encrypt: Option<bool>,
    key_id: Option<String>,
    key: Option<String>,
    key_file: Option<String>,
    allowed_masters: Vec<IpNetwork>,
    storage_dir: Option<String>,
    max_snapshot_bytes: Option<usize>,
}

#[derive(Debug, Clone)]
struct RawReplicationSlave {
    name: String,
    address: Option<String>,
    port: Option<u16>,
    security: Option<SecurityMode>,
    encrypt: Option<bool>,
    key_id: Option<String>,
    key: Option<String>,
    key_file: Option<String>,
}

fn parse_security_mode(value: &str, context: &str) -> Result<SecurityMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "ip" => Ok(SecurityMode::Ip),
        "key" => Ok(SecurityMode::Key),
        "both" => Ok(SecurityMode::Both),
        other => Err(format!(
            "Invalid security mode '{}' in {} (expected ip, key or both)",
            other, context
        )),
    }
}

fn parse_raw_replication(entries: &[(String, String)]) -> Result<RawReplication, String> {
    let mut raw = RawReplication::default();
    for (key, value) in entries {
        let key_lower = key.trim().to_ascii_lowercase();
        match key_lower.as_str() {
            "enabled" => raw.enabled = Some(parse_bool(value, "enabled")?),
            "role" => raw.role = Some(unquote(value).trim().to_ascii_lowercase()),
            "verify-minutes" => {
                raw.verify_minutes = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid verify-minutes value: {}", value))?,
                );
            }
            "propagate-delay-minutes" => {
                raw.propagate_delay_minutes =
                    Some(value.trim().parse::<u64>().map_err(|_| {
                        format!("Invalid propagate-delay-minutes value: {}", value)
                    })?);
            }
            "state-file" => raw.state_file = Some(unquote(value)),
            "master-id" => raw.master_id = Some(unquote(value)),
            "slave-id" => raw.slave_id = Some(unquote(value)),
            "security" => raw.security = Some(parse_security_mode(value, "[replication]")?),
            "encrypt" => raw.encrypt = Some(parse_bool(value, "encrypt")?),
            "key-id" => raw.key_id = Some(unquote(value)),
            "key" => raw.key = Some(value.clone()),
            "key-file" => raw.key_file = Some(unquote(value)),
            "allowed-masters" => {
                for item in split_list(value) {
                    raw.allowed_masters.push(parse_allowed_master(&item)?);
                }
            }
            "storage-dir" => raw.storage_dir = Some(unquote(value)),
            "max-snapshot-bytes" => {
                raw.max_snapshot_bytes = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| format!("Invalid max-snapshot-bytes value: {}", value))?,
                );
            }
            other => {
                return Err(format!(
                    "Unknown option '{}' in section [replication]",
                    other
                ));
            }
        }
    }
    Ok(raw)
}

fn parse_raw_replication_slave(
    name: &str,
    entries: &[(String, String)],
) -> Result<RawReplicationSlave, String> {
    let mut raw = RawReplicationSlave {
        name: name.to_string(),
        address: None,
        port: None,
        security: None,
        encrypt: None,
        key_id: None,
        key: None,
        key_file: None,
    };
    for (key, value) in entries {
        let key_lower = key.trim().to_ascii_lowercase();
        match key_lower.as_str() {
            "address" => raw.address = Some(unquote(value)),
            "port" => {
                raw.port = Some(value.trim().parse::<u16>().map_err(|_| {
                    format!("Invalid port for replication-slave {}: {}", name, value)
                })?);
            }
            "security" => {
                raw.security = Some(parse_security_mode(
                    value,
                    &format!("[replication-slave \"{}\"]", name),
                )?)
            }
            "encrypt" => raw.encrypt = Some(parse_bool(value, "encrypt")?),
            "key-id" => raw.key_id = Some(unquote(value)),
            "key" => raw.key = Some(value.clone()),
            "key-file" => raw.key_file = Some(unquote(value)),
            other => {
                return Err(format!(
                    "Unknown option '{}' in section [replication-slave \"{}\"]",
                    other, name
                ));
            }
        }
    }
    Ok(raw)
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn warn_if_key_file_permissive(path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                warn!(
                    "Replication key file {} has permissive permissions ({:o}); 0600 is recommended",
                    path, mode
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn load_shared_key(
    key: Option<&str>,
    key_file: Option<&str>,
    context: &str,
) -> Result<Option<Vec<u8>>, String> {
    match (key, key_file) {
        (Some(_), Some(_)) => Err(format!(
            "{}: 'key' and 'key-file' cannot both be configured",
            context
        )),
        (Some(value), None) => {
            let cleaned = unquote(value).trim().to_string();
            Ok(Some(cleaned.into_bytes()))
        }
        (None, Some(path)) => {
            let path = unquote(path);
            let bytes = fs::read(&path).map_err(|error| {
                format!("{}: failed to read key-file {}: {}", context, path, error)
            })?;
            warn_if_key_file_permissive(&path);
            let trimmed = trim_ascii_whitespace(&bytes);
            if trimmed.is_empty() {
                return Err(format!("{}: key-file {} is empty", context, path));
            }
            Ok(Some(trimmed.to_vec()))
        }
        (None, None) => Ok(None),
    }
}

fn build_master_peer(raw: &RawReplicationSlave) -> Result<MasterPeer, String> {
    let context = format!("replication-slave \"{}\"", raw.name);
    let address = raw
        .address
        .as_deref()
        .ok_or_else(|| format!("{} is missing required 'address' option", context))?;
    let address = address.trim().trim_start_matches('[').trim_end_matches(']');
    let ip = IpAddr::from_str(address)
        .map_err(|_| format!("{}: invalid IP address '{}'", context, address))?;
    let port = raw.port.unwrap_or(53);
    if port == 0 {
        return Err(format!("{}: port must be >= 1", context));
    }
    let security = raw
        .security
        .ok_or_else(|| format!("{} is missing required 'security' option", context))?;
    let encrypt = raw.encrypt.unwrap_or(security.uses_key());
    let key_id = raw.key_id.clone().unwrap_or_default();
    let key = load_shared_key(raw.key.as_deref(), raw.key_file.as_deref(), &context)?;
    let peer = MasterPeer {
        name: raw.name.clone(),
        address: SocketAddr::new(ip, port),
        security: SecuritySettings { security, encrypt },
        key_id,
        key,
        expected_slave_id: None,
    };
    peer.validate()?;
    Ok(peer)
}

fn build_replication_config(
    raw: Option<RawReplication>,
    slaves: Vec<RawReplicationSlave>,
) -> Result<Option<ReplicationConfig>, String> {
    let raw = match raw {
        Some(raw) => raw,
        None => {
            if !slaves.is_empty() {
                return Err(
                    "[replication-slave] sections require a [replication] section".to_string(),
                );
            }
            return Ok(None);
        }
    };
    if !raw.enabled.unwrap_or(false) {
        if !slaves.is_empty() {
            warn!("[replication-slave] sections are ignored because replication is disabled");
        }
        return Ok(None);
    }
    let role = raw
        .role
        .as_deref()
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .ok_or_else(|| "[replication] role is required when enabled=true".to_string())?;

    match role {
        "master" => {
            if raw.slave_id.is_some()
                || raw.security.is_some()
                || raw.encrypt.is_some()
                || raw.key_id.is_some()
                || raw.key.is_some()
                || raw.key_file.is_some()
                || !raw.allowed_masters.is_empty()
                || raw.storage_dir.is_some()
                || raw.max_snapshot_bytes.is_some()
            {
                return Err(
                    "Slave-only replication options are not allowed with role=master".to_string(),
                );
            }
            let mut names = HashSet::new();
            let mut peers = Vec::with_capacity(slaves.len());
            for slave in &slaves {
                if !names.insert(slave.name.clone()) {
                    return Err(format!(
                        "Duplicate [replication-slave \"{}\"] section",
                        slave.name
                    ));
                }
                peers.push(build_master_peer(slave)?);
            }
            if peers.is_empty() {
                warn!("Replication master has no [replication-slave] peers configured");
            }
            let verify_minutes = raw.verify_minutes.unwrap_or(5);
            let propagate_delay_minutes = raw.propagate_delay_minutes.unwrap_or(1);
            let state_file = raw
                .state_file
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .unwrap_or(DEFAULT_MASTER_STATE_FILE)
                .to_string();
            let master_id = raw
                .master_id
                .unwrap_or_else(|| "temsdns-master".to_string());
            let config = MasterConfig {
                verify_minutes,
                propagate_delay_minutes,
                state_file: PathBuf::from(state_file),
                master_id,
                peers,
            };
            config.validate()?;
            Ok(Some(ReplicationConfig::Master(config)))
        }
        "slave" => {
            if !slaves.is_empty() {
                return Err(
                    "[replication-slave] sections are not allowed with role=slave".to_string(),
                );
            }
            if raw.verify_minutes.is_some()
                || raw.propagate_delay_minutes.is_some()
                || raw.state_file.is_some()
                || raw.master_id.is_some()
            {
                return Err(
                    "Master-only replication options are not allowed with role=slave".to_string(),
                );
            }
            let security = raw
                .security
                .ok_or_else(|| "[replication] security is required with role=slave".to_string())?;
            let encrypt = raw.encrypt.unwrap_or(security.uses_key());
            let key =
                load_shared_key(raw.key.as_deref(), raw.key_file.as_deref(), "[replication]")?;
            let key_id = raw.key_id.unwrap_or_default();
            let slave_id = raw.slave_id.unwrap_or_else(|| "temsdns-slave".to_string());
            let storage_dir = raw
                .storage_dir
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .unwrap_or(DEFAULT_SLAVE_STORAGE_DIR)
                .to_string();
            let max_snapshot_bytes = raw.max_snapshot_bytes.unwrap_or(DEFAULT_MAX_SNAPSHOT_BYTES);
            let slave = SlaveConfig {
                slave_id,
                security: SecuritySettings { security, encrypt },
                key_id,
                key,
                allowed_masters: raw.allowed_masters,
                max_snapshot_bytes,
            };
            slave.validate()?;
            Ok(Some(ReplicationConfig::Slave {
                slave,
                storage_dir: PathBuf::from(storage_dir),
            }))
        }
        other => Err(format!(
            "Invalid [replication] role '{}' (expected master or slave)",
            other
        )),
    }
}

fn build_forwarder_config(
    cli_matches: &clap::ArgMatches,
    global: &GlobalConfig,
) -> Result<ForwarderConfig, String> {
    let mut raw_servers = global.forwarders.clone();
    if let Some(values) = cli_matches.values_of_lossy("forwarder") {
        for value in values {
            raw_servers.extend(split_list(&value));
        }
    }

    let mut servers = Vec::new();
    for raw in raw_servers {
        servers.push(parse_socket_addr(&raw, "forwarder")?);
    }

    Ok(ForwarderConfig {
        servers,
        timeout: Duration::from_millis(global.forward_timeout_ms.unwrap_or(2000).max(1)),
        attempts: global.forward_attempts.unwrap_or(2).max(1),
        max_concurrent: global.forward_max_concurrent.unwrap_or(256).max(1),
    })
}

fn build_cache_config(global: &GlobalConfig) -> CacheConfig {
    let defaults = CacheConfig::default();
    CacheConfig {
        enabled: global.cache_enabled.unwrap_or(defaults.enabled),
        max_entries: global.cache_max_entries.unwrap_or(defaults.max_entries),
        min_ttl: global.cache_min_ttl.unwrap_or(defaults.min_ttl),
        max_ttl: global.cache_max_ttl.unwrap_or(defaults.max_ttl),
        negative_ttl: global.cache_negative_ttl.unwrap_or(defaults.negative_ttl),
    }
}

fn build_recursor_config(global: &GlobalConfig) -> Result<RecursorConfig, String> {
    let mut root_servers = Vec::new();
    for raw in &global.root_servers {
        root_servers.push(parse_socket_addr(raw, "root-servers")?);
    }
    let timeout = Duration::from_millis(global.forward_timeout_ms.unwrap_or(2000).max(1));
    let max_concurrent = global.forward_max_concurrent.unwrap_or(256).max(1);
    let cache_ttl_secs = global.recursor_cache_ttl.unwrap_or(3600);
    let cache_enabled =
        global.recursor_cache_enabled.unwrap_or(cache_ttl_secs > 0) && cache_ttl_secs > 0;

    Ok(RecursorConfig {
        root_servers,
        timeout,
        max_concurrent,
        default_port: 53,
        max_depth: 16,
        cache_enabled,
        cache_ttl: Duration::from_secs(cache_ttl_secs),
        cache_max_entries: global.recursor_cache_max_entries.unwrap_or(10_000).max(1),
    })
}

fn build_rate_limiter_config(
    global: &GlobalConfig,
    max_requests: usize,
) -> Result<RateLimiterConfig, String> {
    let explicit_rate_config = global.rate_limit_rate.is_some()
        || global.rate_limit_burst.is_some()
        || global.rate_limit_max_delay_ms.is_some()
        || global.rate_limit_cooldown.is_some()
        || !global.rate_rules.is_empty();

    let enabled = global
        .rate_limit_enabled
        .unwrap_or(max_requests > 0 || explicit_rate_config);

    if !enabled {
        return Ok(RateLimiterConfig {
            enabled: false,
            default_policy: RatePolicy::Unlimited,
            rules: Vec::new(),
            ipv6_prefix: global.rate_limit_ipv6_prefix.unwrap_or(64),
            max_buckets: global.rate_limit_max_buckets.unwrap_or(100_000).max(1),
        });
    }

    // Compatibilité : max-requests sans configuration explicite du limiteur
    // conserve un plafond par minute avec refus immédiat.
    let default_policy = if !explicit_rate_config && max_requests > 0 {
        RatePolicy::Limited {
            rate_per_second: max_requests as f64 / 60.0,
            burst: max_requests.min(u32::MAX as usize) as u32,
            max_delay: Duration::from_secs(0),
            cooldown: Duration::from_secs(60),
        }
    } else {
        let rate = global.rate_limit_rate.unwrap_or(10.0).max(0.0);
        RatePolicy::Limited {
            rate_per_second: rate,
            burst: global.rate_limit_burst.unwrap_or(20),
            max_delay: Duration::from_millis(global.rate_limit_max_delay_ms.unwrap_or(300)),
            cooldown: Duration::from_secs(global.rate_limit_cooldown.unwrap_or(10)),
        }
    };

    let mut rules = Vec::new();
    for raw in &global.rate_rules {
        rules.push(parse_rate_rule(raw)?);
    }

    Ok(RateLimiterConfig {
        enabled: true,
        default_policy,
        rules,
        ipv6_prefix: global.rate_limit_ipv6_prefix.unwrap_or(64),
        max_buckets: global.rate_limit_max_buckets.unwrap_or(100_000).max(1),
    })
}

fn parse_allow_forward_networks(
    cli_matches: &clap::ArgMatches,
    global: &GlobalConfig,
) -> Result<Vec<IpNetwork>, String> {
    let mut raw = global.allow_forward.clone();
    if let Some(values) = cli_matches.values_of_lossy("allow-forward") {
        for value in values {
            raw.extend(split_list(&value));
        }
    }
    let mut networks = Vec::new();
    for item in raw {
        let network = utils::parse_ip_or_cidr(&item)
            .map_err(|e| format!("Invalid allow-forward entry '{}': {}", item, e))?;
        networks.push(network);
    }
    Ok(networks)
}

fn parse_network_values(values: &[String], key: &str) -> Result<Vec<IpNetwork>, String> {
    let mut networks = Vec::new();
    for raw in values {
        for item in split_list(raw) {
            let network = utils::parse_ip_or_cidr(&item)
                .map_err(|error| format!("Invalid {} entry '{}': {}", key, item, error))?;
            networks.push(network);
        }
    }
    Ok(networks)
}

fn merge_configs(
    cli_matches: &clap::ArgMatches,
    file_config: GlobalConfig,
) -> Result<ServerSettings, String> {
    let interface = cli_matches
        .value_of("interface")
        .map(String::from)
        .or_else(|| file_config.interface.clone())
        .unwrap_or_else(|| "0.0.0.0:53".to_string());

    let verbose = if cli_matches.is_present("verbose") {
        true
    } else {
        file_config.verbose.unwrap_or(false)
    };

    let event_log = if cli_matches.is_present("event-log") {
        true
    } else if cli_matches.is_present("no-event-log") {
        false
    } else {
        file_config.event_log.unwrap_or(false)
    };

    let no_daemon = cli_matches.is_present("no-daemon");
    let daemon = if no_daemon {
        false
    } else if cli_matches.is_present("daemon") {
        true
    } else {
        file_config.daemon.unwrap_or(false)
    };

    let log_file = cli_matches
        .value_of("log")
        .map(String::from)
        .or_else(|| file_config.log.clone());

    let reload = cli_matches
        .value_of("reload")
        .and_then(|v| v.parse::<u64>().ok())
        .or(file_config.reload)
        .unwrap_or(0);

    let max_requests = cli_matches
        .value_of("max-requests")
        .and_then(|v| v.parse::<usize>().ok())
        .or(file_config.max_requests)
        .unwrap_or(0);

    let stats_interval = cli_matches
        .value_of("stats-interval")
        .and_then(|v| v.parse::<u64>().ok())
        .or(file_config.stats_interval)
        .filter(|v| *v > 0);

    let query_log = cli_matches
        .value_of("query-log")
        .map(String::from)
        .or_else(|| file_config.query_log.clone());

    let dbl_save = cli_matches
        .value_of("dbl-save")
        .map(String::from)
        .or_else(|| file_config.dbl_save.clone());

    let whitelist_sources = cli_matches
        .values_of_lossy("whitelist")
        .filter(|sources| !sources.is_empty())
        .unwrap_or_else(|| file_config.whitelist_sources.clone());

    let mut exempt_ips = Vec::new();
    if let Some(no_limit_input) = cli_matches
        .value_of("no-request-limit")
        .or(file_config.no_request_limit.as_deref())
    {
        for item in no_limit_input.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            match utils::parse_ip_or_cidr(item) {
                Ok(network) => exempt_ips.push(network),
                Err(e) => warn!("Invalid IP or CIDR in --no-request-limit: {} ({})", item, e),
            }
        }
    }

    let no_limit_file = cli_matches
        .value_of("no-request-limit-file")
        .map(String::from)
        .or_else(|| file_config.no_request_limit_file.clone());
    if let Some(no_limit_file) = no_limit_file {
        if let Ok(ips) = read_ip_list_file(&no_limit_file) {
            exempt_ips.extend(ips);
        } else {
            warn!("Failed to read no-request-limit-file: {}", no_limit_file);
        }
    }

    let mut deny_ips = Vec::new();
    let deny_file = cli_matches
        .value_of("deny-file")
        .map(String::from)
        .or_else(|| file_config.deny_file.clone());
    if let Some(deny_file) = deny_file {
        if let Ok(ips) = read_ip_list_file(&deny_file) {
            deny_ips = ips;
        } else {
            warn!("Failed to read deny-file: {}", deny_file);
        }
    }

    let access_control = AccessControl::new(max_requests, exempt_ips, deny_ips);

    let mut allow_forward_files = file_config.allow_forward_files.clone();
    if let Some(values) = cli_matches.values_of_lossy("allow-forward-file") {
        for value in values {
            allow_forward_files.extend(split_list(&value));
        }
    }

    let allow_forward = parse_allow_forward_networks(cli_matches, &file_config)?;
    let blocked_domains_clients = parse_network_values(
        &file_config.blocked_domains_clients,
        "blocked-domains-clients",
    )?;
    let blocked_domains_exceptions = parse_network_values(
        &file_config.blocked_domains_exceptions,
        "blocked-domains-exceptions",
    )?;
    let blocked_domains_file = file_config.blocked_domains_file.clone();
    let blocked_domains_clients_files = file_config.blocked_domains_clients_files.clone();
    let blocked_domains_exceptions_files = file_config.blocked_domains_exceptions_files.clone();
    let forwarder = build_forwarder_config(cli_matches, &file_config)?;
    let recursor = build_recursor_config(&file_config)?;
    let recursion_enabled = file_config.recursion.unwrap_or(true);
    let recursive_fallback = file_config.recursive_fallback.unwrap_or(false);
    let allow_any_queries = if cli_matches.is_present("allow-any") {
        true
    } else {
        file_config.allow_any_queries.unwrap_or(false)
    };
    let cache = build_cache_config(&file_config);
    let rate_limiter = build_rate_limiter_config(&file_config, max_requests)?;
    let log_rotate_archive_dir = cli_matches
        .value_of("log-rotate-archive-dir")
        .map(String::from)
        .or_else(|| file_config.log_rotate_archive_dir.clone())
        .map(|directory| directory.trim().to_string())
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from);
    let log_rotation = LogRotationConfig {
        max_lines: file_config.log_rotate_lines.unwrap_or(0),
        max_age_days: file_config.log_rotate_days.unwrap_or(0),
        keep: file_config.log_rotate_keep.unwrap_or(0),
        archive_dir: log_rotate_archive_dir,
    };

    Ok(ServerSettings {
        interface,
        verbose,
        daemon,
        event_log,
        log_file,
        reload_minutes: reload,
        access_control,
        query_log,
        dbl_save,
        log_rotation,
        whitelist_sources,
        stats_interval,
        allow_forward,
        allow_forward_files,
        blocked_domains_file,
        blocked_domains_clients,
        blocked_domains_clients_files,
        blocked_domains_exceptions,
        blocked_domains_exceptions_files,
        static_zones: Vec::new(),
        forwarder,
        recursor,
        recursion_enabled,
        recursive_fallback,
        allow_any_queries,
        cache,
        rate_limiter,
        replication: file_config.replication.clone(),
    })
}

pub fn parse_args() -> Result<(Vec<ZoneConfig>, ServerSettings), String> {
    let matches = App::new("temsdns")
        .version("2.0.0")
        .author("Philippe TEMESI")
        .about("Complete DNS server with DNSBL zones, NS/SOA/MX/TXT records, forwarding, local cache and rate limiting")
        .arg(Arg::with_name("config").long("config").value_name("FILE").help("Configuration file (INI format)").takes_value(true))
        .arg(Arg::with_name("reload").short("R").long("reload").value_name("MINUTES").help("Auto-reload interval in minutes").takes_value(true))
        .arg(Arg::with_name("max-requests").long("max-requests").value_name("COUNT").help("Maximum requests per minute per IP (0 = unlimited)").takes_value(true))
        .arg(Arg::with_name("no-request-limit").long("no-request-limit").value_name("IP,RANGE,...").help("Comma-separated IPs/CIDRs exempt from rate limiting").takes_value(true))
        .arg(Arg::with_name("no-request-limit-file").long("no-request-limit-file").value_name("FILE").help("File with IPs/CIDRs exempt from rate limiting").takes_value(true))
        .arg(Arg::with_name("deny-file").long("deny-file").value_name("FILE").help("File with denied IPs/CIDRs").takes_value(true))
        .arg(Arg::with_name("whitelist").long("whitelist").value_name("SOURCE").help("Global whitelist source; may be repeated").takes_value(true).multiple(true))
        .arg(Arg::with_name("stats-interval").long("stats-interval").value_name("SECONDS").help("Interval for stats logging (0 = disabled)").takes_value(true))
        .arg(Arg::with_name("query-log").long("query-log").value_name("FILE").help("Log all DNS queries to this file").takes_value(true))
        .arg(Arg::with_name("dbl-save").long("dbl-save").value_name("FILE").help("Save IPs found in remote DNSBLs to this file").takes_value(true))
        .arg(Arg::with_name("daemon").short("d").long("daemon").help("Run in daemon mode"))
        .arg(Arg::with_name("no-daemon").long("no-daemon").help("Do not run in daemon mode"))
        .arg(Arg::with_name("event-log").long("event-log").help("Also write logs to the Windows Event Log"))
        .arg(Arg::with_name("no-event-log").long("no-event-log").help("Disable Windows Event Log output"))
        .arg(Arg::with_name("service").long("service").hidden(true).help("Internal Windows service mode"))
        .arg(Arg::with_name("interface").short("i").long("interface").value_name("INTERFACE").help("Listening interface (address:port)").takes_value(true))
        .arg(Arg::with_name("verbose").short("v").long("verbose").help("Verbose mode"))
        .arg(Arg::with_name("log").short("l").long("log").value_name("LOG_FILE").help("Log file").takes_value(true))
        .arg(Arg::with_name("log-rotate-archive-dir").long("log-rotate-archive-dir").alias("log-rotate-dir").value_name("DIR").help("Directory for rotated log archives (default: same directory as each log)").takes_value(true))
        .arg(Arg::with_name("allow-forward").long("allow-forward").value_name("IP,CIDR,...").help("Clients allowed to query external domains (repeatable)").takes_value(true).multiple(true))
        .arg(Arg::with_name("allow-forward-file").long("allow-forward-file").value_name("FILE").help("File with clients allowed to forward (repeatable)").takes_value(true).multiple(true))
        .arg(Arg::with_name("allow-any").long("allow-any").help("Allow ANY queries for external domains (default: refused)"))
        .arg(Arg::with_name("forwarder").long("forwarder").value_name("IP:PORT").help("Upstream DNS server (repeatable)").takes_value(true).multiple(true))
        .arg(Arg::with_name("domain").short("D").long("domain").value_name("DOMAIN").help("DNSBL domain (cannot be used with --config)").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("response").short("r").long("response").value_name("IP").help("Response IP for blocked queries").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("self-ip").short("s").long("self-ip").value_name("IP").help("IP for self-domain queries").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("txt").long("txt").value_name("TEXT").help("TXT record for the domain").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("mx").long("mx").value_name("SERVER,PRIORITY").help("MX record").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("file").short("f").long("file").value_name("SOURCE").help("Blocklist source").takes_value(true).multiple(true).conflicts_with("config"))
        .arg(Arg::with_name("file-list").short("F").long("file-list").value_name("FILE").help("File containing one source per line").takes_value(true).multiple(true).conflicts_with("config"))
        .get_matches();

    let explicit_config_file = matches.value_of("config").map(String::from);
    let automatic_config_file = if explicit_config_file.is_none() {
        crate::service::default_config_if_exists().map(|path| path.to_string_lossy().into_owned())
    } else {
        None
    };
    if explicit_config_file.is_none() {
        if let Some(automatic) = automatic_config_file.as_deref() {
            let zone_option_used = [
                "domain",
                "response",
                "self-ip",
                "txt",
                "mx",
                "file",
                "file-list",
            ]
            .iter()
            .any(|name| matches.is_present(name));
            if zone_option_used {
                return Err(format!(
                    "Zone command-line options cannot be used when the automatic Windows configuration file {} exists; use --config or remove the file",
                    automatic
                ));
            }
            info!(
                "Loading configuration from default Windows path: {}",
                automatic
            );
        }
    }
    let selected_config_file = explicit_config_file.or(automatic_config_file);

    if let Some(config_file) = selected_config_file.as_deref() {
        if matches.is_present("config") {
            info!("Loading configuration from: {}", config_file);
        }
        let (file_global, mut file_zones, static_zones) =
            parse_config_file_with_static(config_file)?;

        let replication_slave = matches!(
            &file_global.replication,
            Some(ReplicationConfig::Slave { .. })
        );
        if file_zones.is_empty() && static_zones.is_empty() && !replication_slave {
            return Err("No zones defined in configuration file".to_string());
        }

        for zone in &mut file_zones {
            for source_file in &zone.source_files {
                match read_source_file(source_file) {
                    Ok(sources) => {
                        info!(
                            "Loaded {} sources from file: {} for zone {}",
                            sources.len(),
                            source_file,
                            zone.domain
                        );
                        zone.sources.extend(sources);
                    }
                    Err(e) => {
                        warn!(
                            "Failed to read source-file {} for zone {}: {}",
                            source_file, zone.domain, e
                        );
                    }
                }
            }
        }

        let mut settings = merge_configs(&matches, file_global)?;
        settings.static_zones = static_zones;
        Ok((file_zones, settings))
    } else {
        info!("Using command-line configuration (legacy mode)");

        let global = GlobalConfig {
            interface: matches.value_of("interface").map(String::from),
            max_requests: matches
                .value_of("max-requests")
                .and_then(|v| v.parse().ok()),
            no_request_limit: matches.value_of("no-request-limit").map(String::from),
            no_request_limit_file: matches.value_of("no-request-limit-file").map(String::from),
            deny_file: matches.value_of("deny-file").map(String::from),
            whitelist_sources: matches.values_of_lossy("whitelist").unwrap_or_default(),
            stats_interval: matches
                .value_of("stats-interval")
                .and_then(|v| v.parse().ok()),
            query_log: matches.value_of("query-log").map(String::from),
            dbl_save: matches.value_of("dbl-save").map(String::from),
            reload: matches.value_of("reload").and_then(|v| v.parse().ok()),
            daemon: None,
            verbose: None,
            log: None,
            ..GlobalConfig::default()
        };
        let mut settings = merge_configs(&matches, global)?;
        settings.daemon = matches.is_present("daemon") && !matches.is_present("no-daemon");
        settings.verbose = matches.is_present("verbose");
        settings.log_file = matches.value_of("log").map(String::from);

        let domains = matches
            .values_of_lossy("domain")
            .unwrap_or_else(|| vec!["dnsbl.tems.be".to_string()]);
        let responses = matches
            .values_of_lossy("response")
            .unwrap_or_else(|| vec!["127.0.0.2".to_string()]);
        let self_ips = matches
            .values_of_lossy("self-ip")
            .unwrap_or_else(|| vec!["127.0.0.2".to_string()]);
        let txt_records_all = matches.values_of_lossy("txt").unwrap_or_default();
        let mx_records_all = matches.values_of_lossy("mx").unwrap_or_default();

        if domains.len() != responses.len() {
            return Err(format!(
                "Number of domains ({}) must match number of response IPs ({})",
                domains.len(),
                responses.len()
            ));
        }
        if domains.len() != self_ips.len() {
            return Err(format!(
                "Number of domains ({}) must match number of self IPs ({})",
                domains.len(),
                self_ips.len()
            ));
        }

        let mut all_sources = matches.values_of_lossy("file").unwrap_or_default();
        if let Some(file_lists) = matches.values_of_lossy("file-list") {
            for list_file in file_lists {
                match read_source_file(&list_file) {
                    Ok(sources) => {
                        info!("Loaded {} sources from file: {}", sources.len(), list_file);
                        all_sources.extend(sources);
                    }
                    Err(e) => return Err(format!("Error reading file list {}: {}", list_file, e)),
                }
            }
        }

        let mut zone_configs = Vec::new();
        let mut source_index = 0;
        for i in 0..domains.len() {
            let response_ip = Ipv4Addr::from_str(&responses[i])
                .map_err(|_| format!("Invalid response IP: {}", responses[i]))?;
            let self_ip = Ipv4Addr::from_str(&self_ips[i])
                .map_err(|_| format!("Invalid self IP: {}", self_ips[i]))?;

            let mut zone_sources = Vec::new();
            if i < domains.len() - 1 {
                let sources_per_zone = if !all_sources.is_empty() {
                    all_sources.len() / domains.len()
                } else {
                    0
                };
                let start = i * sources_per_zone;
                let end = start + sources_per_zone;
                for source in all_sources
                    .iter()
                    .take(end.min(all_sources.len()))
                    .skip(start)
                {
                    zone_sources.push(source.clone());
                }
            } else {
                while source_index < all_sources.len() {
                    zone_sources.push(all_sources[source_index].clone());
                    source_index += 1;
                }
            }

            let mut zone_txt = Vec::new();
            let mut zone_mx = Vec::new();
            if let Some(txt) = txt_records_all.get(i) {
                zone_txt.push(TxtRecord { text: txt.clone() });
            }
            if let Some(mx) = mx_records_all.get(i) {
                let parts: Vec<&str> = mx.split(',').collect();
                if parts.len() == 2 {
                    if let Ok(priority) = parts[1].trim().parse::<u16>() {
                        zone_mx.push(MxRecord {
                            server: parts[0].trim().to_string(),
                            priority,
                        });
                    } else {
                        warn!("Invalid MX priority for {}: {}", domains[i], mx);
                    }
                } else {
                    warn!(
                        "Invalid MX format for {}: {} (expected server,priority)",
                        domains[i], mx
                    );
                }
            }

            zone_configs.push(ZoneConfig {
                domain: domains[i].clone(),
                response_ip,
                self_ip,
                txt_records: zone_txt,
                mx_records: zone_mx,
                sources: zone_sources,
                source_files: Vec::new(),
            });
        }

        Ok((zone_configs, settings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(label: &str) -> String {
        std::env::temp_dir()
            .join(format!(
                "temsdns-config-{}-{}-{}.ini",
                label,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn parses_multiple_global_whitelist_sources() {
        let path = temp_path("whitelist");
        std::fs::write(
            &path,
            "[global]\nwhitelist = /etc/temsdns/allow.txt, https://example.org/allow.txt\n\n[domain example.test]\n",
        )
        .unwrap();

        let (global, _) = parse_config_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            global.whitelist_sources,
            vec![
                "/etc/temsdns/allow.txt".to_string(),
                "https://example.org/allow.txt".to_string()
            ]
        );
    }

    #[test]
    fn preserves_repeated_zone_keys_and_forwarding_options() {
        let path = temp_path("repeated");
        std::fs::write(
            &path,
            r#"
[global]
allow-forward = 127.0.0.1, 192.168.1.0/24
allow-forward-file = /etc/temsdns/allow-forward.txt
forwarders = 1.1.1.1, 9.9.9.9:5353
cache = true
cache-max-entries = 500
rate-limit-rate = 25
rate-limit-burst = 50
rule = 192.168.1.0/24, rate=20, burst=40, max-delay-ms=200
rule = 192.168.1.50, unlimited
stats-interval = 60

[rate-limit]
max-delay-ms = 250
cooldown = 5

[domain "example.test"]
response = 127.0.0.3
txt = "first quoted"
txt = second
mx = mx1.example.test,10
mx = mx2.example.test,20
source = /tmp/a.txt
source = /tmp/b.txt
"#,
        )
        .unwrap();

        let (global, zones) = parse_config_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(global.allow_forward, vec!["127.0.0.1", "192.168.1.0/24"]);
        assert_eq!(
            global.allow_forward_files,
            vec!["/etc/temsdns/allow-forward.txt"]
        );
        assert_eq!(global.forwarders, vec!["1.1.1.1", "9.9.9.9:5353"]);
        assert_eq!(global.cache_max_entries, Some(500));
        assert_eq!(global.rate_limit_rate, Some(25.0));
        assert_eq!(global.rate_limit_max_delay_ms, Some(250));
        assert_eq!(global.rate_limit_cooldown, Some(5));
        assert_eq!(global.rate_rules.len(), 2);
        assert_eq!(zones.len(), 1);
        assert_eq!(zones[0].txt_records.len(), 2);
        assert_eq!(zones[0].txt_records[0].text, "first quoted");
        assert_eq!(zones[0].txt_records[1].text, "second");
        assert_eq!(zones[0].mx_records.len(), 2);
        assert_eq!(zones[0].sources, vec!["/tmp/a.txt", "/tmp/b.txt"]);
    }

    #[test]
    fn parses_allow_any_option() {
        let path = temp_path("allow-any");
        std::fs::write(
            &path,
            "[global]\nallow-any = yes\n\n[domain \"example.test\"]\n",
        )
        .unwrap();
        let (global, _) = parse_config_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(global.allow_any_queries, Some(true));

        let default_global = GlobalConfig::default();
        assert!(!default_global.allow_any_queries.unwrap_or(false));
    }

    #[test]
    fn parses_rate_rule_with_unlimited_literal_and_defaults() {
        let rule = parse_rate_rule("10.0.0.0/8, unlimited").unwrap();
        assert!(matches!(rule.policy, RatePolicy::Unlimited));

        let rule = parse_rate_rule("192.0.2.0/24, rate=20, burst=40, max-delay-ms=200, cooldown=3")
            .unwrap();
        match rule.policy {
            RatePolicy::Limited {
                rate_per_second,
                burst,
                max_delay,
                cooldown,
            } => {
                assert_eq!(rate_per_second, 20.0);
                assert_eq!(burst, 40);
                assert_eq!(max_delay, Duration::from_millis(200));
                assert_eq!(cooldown, Duration::from_secs(3));
            }
            _ => panic!("expected limited policy"),
        }
    }

    #[test]
    fn parses_log_rotation_options_and_unlimited_keep() {
        let path = temp_path("log-rotation");
        std::fs::write(
            &path,
            "[global]\nlog-rotate-lines = 500\nlog-rotate-days = 3\nlog-rotate-keep = unlimited\nlog-rotate-archive-dir = /var/log/temsdns/archives\n\n[domain example.test]\n",
        )
        .unwrap();

        let (global, _) = parse_config_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(global.log_rotate_lines, Some(500));
        assert_eq!(global.log_rotate_days, Some(3));
        assert_eq!(global.log_rotate_keep, Some(0));
        assert_eq!(
            global.log_rotate_archive_dir.as_deref(),
            Some("/var/log/temsdns/archives")
        );
    }

    #[test]
    fn parses_blocked_domains_scope_and_exception_options() {
        let path = temp_path("blocked-domains");
        std::fs::write(
            &path,
            r#"
[global]
blocked-domains-file = /etc/temsdns/domains.txt
blocked-domains-clients = 192.168.1.0/24, 203.0.113.10
blocked-domains-clients-file = /etc/temsdns/blocked-clients.txt
blocked-domains-exceptions = 127.0.0.1
blocked-domains-exceptions = 10.0.0.0/8
blocked-domains-exceptions-file = /etc/temsdns/blocked-exceptions.txt

[domain "example.test"]
"#,
        )
        .unwrap();

        let (global, _) = parse_config_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            global.blocked_domains_file.as_deref(),
            Some("/etc/temsdns/domains.txt")
        );
        assert_eq!(
            global.blocked_domains_clients,
            vec!["192.168.1.0/24", "203.0.113.10"]
        );
        assert_eq!(
            global.blocked_domains_clients_files,
            vec!["/etc/temsdns/blocked-clients.txt"]
        );
        assert_eq!(
            global.blocked_domains_exceptions,
            vec!["127.0.0.1", "10.0.0.0/8"]
        );
        assert_eq!(
            global.blocked_domains_exceptions_files,
            vec!["/etc/temsdns/blocked-exceptions.txt"]
        );
    }

    #[test]
    fn parses_static_zones_views_and_options() {
        let path = temp_path("static-zones");
        std::fs::write(
            &path,
            r#"
[zone "Static.Example.ORG."]
file = /etc/temsdns/zones/default.zone
ttl = 300
allow-any = false

[zone "static.example.org"]
view = "interne"
clients = 10.0.0.0/8, 192.168.1.0/24
clients-file = /etc/temsdns/zones/clients.txt
file = /etc/temsdns/zones/interne.zone
ttl = 600
allow-any = true
"#,
        )
        .unwrap();

        let (_, dnsbl_zones, static_zones) = parse_config_file_with_static(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(dnsbl_zones.is_empty());
        assert_eq!(static_zones.len(), 2);

        let default_view = &static_zones[0];
        assert_eq!(default_view.domain, "static.example.org");
        assert_eq!(default_view.file, "/etc/temsdns/zones/default.zone");
        assert_eq!(default_view.ttl, 300);
        assert!(default_view.clients.is_empty());
        assert!(default_view.client_files.is_empty());
        assert!(!default_view.allow_any);
        assert!(default_view.view.is_none());

        let internal_view = &static_zones[1];
        assert_eq!(internal_view.domain, "static.example.org");
        assert_eq!(internal_view.file, "/etc/temsdns/zones/interne.zone");
        assert_eq!(internal_view.ttl, 600);
        assert_eq!(internal_view.clients.len(), 2);
        assert_eq!(
            internal_view.client_files,
            vec!["/etc/temsdns/zones/clients.txt"]
        );
        assert!(internal_view.allow_any);
        assert_eq!(internal_view.view.as_deref(), Some("interne"));
    }

    #[test]
    fn parses_socket_addresses_with_default_port() {
        assert_eq!(parse_socket_addr("1.1.1.1", "x").unwrap().port(), 53);
        assert_eq!(parse_socket_addr("9.9.9.9:5353", "x").unwrap().port(), 5353);
        assert_eq!(
            parse_socket_addr("2001:4860:4860::8888", "x")
                .unwrap()
                .port(),
            53
        );
    }

    #[test]
    fn complete_example_config_parses_and_covers_all_options() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/temsdns.conf.example");
        let (global, zones, static_zones) = parse_config_file_with_static(path).unwrap();

        assert_eq!(global.interface.as_deref(), Some("0.0.0.0:53"));
        assert_eq!(global.daemon, Some(true));
        assert_eq!(global.verbose, Some(false));
        assert_eq!(global.event_log, Some(true));
        assert!(global.log.is_some());
        assert_eq!(global.stats_interval, Some(60));
        assert_eq!(global.reload, Some(60));
        assert_eq!(global.max_requests, Some(0));
        assert!(global.no_request_limit.is_some());
        assert!(global.no_request_limit_file.is_some());
        assert!(global.deny_file.is_some());
        assert!(!global.whitelist_sources.is_empty());
        assert!(!global.allow_forward.is_empty());
        assert!(!global.allow_forward_files.is_empty());
        assert_eq!(
            global.blocked_domains_file.as_deref(),
            Some("/etc/temsdns/blocked-domains.txt")
        );
        assert_eq!(global.forwarders.len(), 3);
        assert_eq!(global.forward_timeout_ms, Some(2000));
        assert_eq!(global.forward_attempts, Some(2));
        assert_eq!(global.forward_max_concurrent, Some(256));
        assert_eq!(global.recursion, Some(true));
        assert_eq!(global.recursive_fallback, Some(false));
        assert_eq!(global.recursor_cache_enabled, Some(true));
        assert_eq!(global.recursor_cache_ttl, Some(3600));
        assert_eq!(global.recursor_cache_max_entries, Some(10000));
        assert_eq!(global.root_servers.len(), 13);
        for server in &global.root_servers {
            assert!(parse_socket_addr(server, "root-servers").is_ok());
        }
        assert_eq!(global.cache_enabled, Some(true));
        assert_eq!(global.cache_max_entries, Some(10000));
        assert_eq!(global.cache_min_ttl, Some(0));
        assert_eq!(global.cache_max_ttl, Some(86400));
        assert_eq!(global.cache_negative_ttl, Some(60));
        assert!(global.query_log.is_some());
        assert!(global.dbl_save.is_some());
        assert_eq!(global.log_rotate_lines, Some(100000));
        assert_eq!(global.log_rotate_days, Some(7));
        assert_eq!(global.log_rotate_keep, Some(12));
        assert_eq!(
            global.log_rotate_archive_dir.as_deref(),
            Some("/var/log/temsdns/archives")
        );
        assert_eq!(global.rate_limit_enabled, Some(true));
        assert_eq!(global.rate_limit_rate, Some(10.0));
        assert_eq!(global.rate_limit_burst, Some(20));
        assert_eq!(global.rate_limit_max_delay_ms, Some(300));
        assert_eq!(global.rate_limit_cooldown, Some(10));
        assert_eq!(global.rate_limit_ipv6_prefix, Some(64));
        assert_eq!(global.rate_limit_max_buckets, Some(100000));
        assert_eq!(global.rate_rules.len(), 3);
        for rule in &global.rate_rules {
            assert!(parse_rate_rule(rule).is_ok(), "invalid rule: {}", rule);
        }

        assert_eq!(zones.len(), 2);
        let first = &zones[0];
        assert_eq!(first.domain, "dnsbl1.example.com");
        assert_eq!(first.response_ip, Ipv4Addr::new(127, 0, 0, 2));
        assert_eq!(first.self_ip, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(first.txt_records.len(), 2);
        assert_eq!(first.mx_records.len(), 2);
        assert!(first.sources.iter().any(|s| s.starts_with("dnsbl://")));
        assert!(first.sources.iter().any(|s| s.starts_with("https://")));
        assert_eq!(first.source_files.len(), 1);
        assert_eq!(zones[1].domain, "dnsbl2.example.net");

        assert_eq!(static_zones.len(), 2);
        assert_eq!(static_zones[0].domain, "static.example.org");
        assert_eq!(static_zones[0].ttl, 300);
        assert!(static_zones[0].clients.is_empty());
        assert!(!static_zones[0].allow_any);
        assert_eq!(static_zones[1].domain, "static.example.org");
        assert_eq!(static_zones[1].view.as_deref(), Some("interne"));
        assert_eq!(static_zones[1].clients.len(), 2);
        assert_eq!(static_zones[1].ttl, 600);
        assert!(static_zones[1].allow_any);
    }

    fn parse_replication_config(
        content: &str,
        label: &str,
    ) -> Result<Option<ReplicationConfig>, String> {
        let path = temp_path(label);
        std::fs::write(&path, content).unwrap();
        let result = parse_config_file_with_static(&path);
        let _ = std::fs::remove_file(&path);
        result.map(|(global, _, _)| global.replication)
    }

    #[test]
    fn parses_replication_master_configuration_and_peers() {
        let key_path = temp_path("replication-master-key");
        std::fs::write(&key_path, "  file-secret-key-0123456789abcdef \r\n").unwrap();
        let content = format!(
            r#"
[global]
interface = 127.0.0.1:53

[replication]
enabled = true
role = master
verify-minutes = 7
propagate-delay-minutes = 3
state-file = /var/tmp/temsdns-master.state
master-id = "master-1"

[replication-slave "secondary-1"]
address = 203.0.113.20
security = key
key-file = {}
key-id = "2026-01"

[replication-slave "secondary-2"]
address = 2001:db8::21
port = 5353
security = ip
encrypt = false

[replication-slave "secondary-3"]
address = 203.0.113.22
security = both
encrypt = false
key = "  inline-secret-key-0123456789abcdef  "
key-id = "k3"
"#,
            key_path
        );
        let config = parse_replication_config(&content, "master")
            .unwrap()
            .unwrap();
        let master = match config {
            ReplicationConfig::Master(master) => master,
            _ => panic!("expected master replication config"),
        };
        assert_eq!(master.verify_minutes, 7);
        assert_eq!(master.propagate_delay_minutes, 3);
        assert_eq!(
            master.state_file,
            PathBuf::from("/var/tmp/temsdns-master.state")
        );
        assert_eq!(master.master_id, "master-1");
        assert_eq!(master.peers.len(), 3);

        let p1 = &master.peers[0];
        assert_eq!(p1.name, "secondary-1");
        assert_eq!(p1.address, "203.0.113.20:53".parse::<SocketAddr>().unwrap());
        assert_eq!(
            p1.security,
            SecuritySettings {
                security: SecurityMode::Key,
                encrypt: true
            }
        );
        assert_eq!(p1.key_id, "2026-01");
        assert_eq!(
            p1.key.as_deref(),
            Some(b"file-secret-key-0123456789abcdef".as_slice())
        );
        assert!(p1.expected_slave_id.is_none());

        let p2 = &master.peers[1];
        assert_eq!(
            p2.address,
            "[2001:db8::21]:5353".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            p2.security,
            SecuritySettings {
                security: SecurityMode::Ip,
                encrypt: false
            }
        );
        assert!(p2.key.is_none());
        assert!(p2.key_id.is_empty());

        let p3 = &master.peers[2];
        assert_eq!(
            p3.security,
            SecuritySettings {
                security: SecurityMode::Both,
                encrypt: false
            }
        );
        assert_eq!(
            p3.key.as_deref(),
            Some(b"inline-secret-key-0123456789abcdef".as_slice())
        );
        assert_eq!(p3.key_id, "k3");
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn parses_replication_slave_configuration_defaults_and_options() {
        let key_path = temp_path("replication-slave-key");
        std::fs::write(&key_path, "slave-secret-key-0123456789abcdef\n").unwrap();
        let content = format!(
            r#"
[global]
interface = 127.0.0.1:53

[replication]
enabled = true
role = slave
security = both
encrypt = true
key-file = {}
allowed-masters = 198.51.100.10, 2001:db8::/32
allowed-masters = 203.0.113.0/24
storage-dir = /var/tmp/temsdns-slave-store
max-snapshot-bytes = 1048576
"#,
            key_path
        );
        let config = parse_replication_config(&content, "slave")
            .unwrap()
            .unwrap();
        let (slave, storage_dir) = match config {
            ReplicationConfig::Slave { slave, storage_dir } => (slave, storage_dir),
            _ => panic!("expected slave replication config"),
        };
        assert_eq!(slave.slave_id, "temsdns-slave");
        assert_eq!(
            slave.security,
            SecuritySettings {
                security: SecurityMode::Both,
                encrypt: true
            }
        );
        assert!(slave.key_id.is_empty());
        assert_eq!(
            slave.key.as_deref(),
            Some(b"slave-secret-key-0123456789abcdef".as_slice())
        );
        assert_eq!(slave.allowed_masters.len(), 3);
        assert!(slave
            .allowed_masters
            .iter()
            .any(|network| network.contains("198.51.100.10".parse::<IpAddr>().unwrap())));
        assert!(slave
            .allowed_masters
            .iter()
            .any(|network| network.contains("2001:db8::1".parse::<IpAddr>().unwrap())));
        assert_eq!(slave.max_snapshot_bytes, 1_048_576);
        assert_eq!(storage_dir, PathBuf::from("/var/tmp/temsdns-slave-store"));

        // Valeurs par défaut d'un esclave minimal en mode key.
        let minimal = r#"
[replication]
enabled = true
role = slave
security = key
key = "minimal-slave-key-0123456789abcdef"
"#;
        let config = parse_replication_config(minimal, "slave-defaults")
            .unwrap()
            .unwrap();
        let (slave, storage_dir) = match config {
            ReplicationConfig::Slave { slave, storage_dir } => (slave, storage_dir),
            _ => panic!("expected slave replication config"),
        };
        assert_eq!(slave.slave_id, "temsdns-slave");
        assert_eq!(
            slave.security,
            SecuritySettings {
                security: SecurityMode::Key,
                encrypt: true
            }
        );
        assert!(slave.allowed_masters.is_empty());
        assert_eq!(slave.max_snapshot_bytes, DEFAULT_MAX_SNAPSHOT_BYTES);
        assert_eq!(storage_dir, PathBuf::from(DEFAULT_SLAVE_STORAGE_DIR));
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn replication_master_defaults_and_disabled_section() {
        let content = r#"
[replication]
enabled = true
role = master
"#;
        let config = parse_replication_config(content, "master-defaults")
            .unwrap()
            .unwrap();
        match config {
            ReplicationConfig::Master(master) => {
                assert_eq!(master.verify_minutes, 5);
                assert_eq!(master.propagate_delay_minutes, 1);
                assert_eq!(master.state_file, PathBuf::from(DEFAULT_MASTER_STATE_FILE));
                assert_eq!(master.master_id, "temsdns-master");
                assert!(master.peers.is_empty());
            }
            _ => panic!("expected master config"),
        }

        let disabled = r#"
[replication]
enabled = false
role = slave
security = ip

[replication-slave "ignored"]
address = 203.0.113.20
security = key
"#;
        assert!(parse_replication_config(disabled, "disabled")
            .unwrap()
            .is_none());
    }

    #[test]
    fn replication_configuration_rejects_invalid_combinations() {
        let cases: Vec<(&str, &str)> = vec![
            (
                "slave-static-zone",
                r#"
[replication]
enabled = true
role = slave
security = ip
allowed-masters = 127.0.0.1

[zone "static.example.org"]
file = /etc/temsdns/static.zone
"#,
            ),
            (
                "slave-with-peer-sections",
                r#"
[replication]
enabled = true
role = slave
security = ip
allowed-masters = 127.0.0.1

[replication-slave "p"]
address = 203.0.113.20
security = ip
"#,
            ),
            (
                "master-slave-only-option",
                r#"
[replication]
enabled = true
role = master
storage-dir = /tmp/x
"#,
            ),
            (
                "slave-master-only-option",
                r#"
[replication]
enabled = true
role = slave
security = ip
allowed-masters = 127.0.0.1
verify-minutes = 5
"#,
            ),
            (
                "unknown-option",
                r#"
[replication]
enabled = true
role = master
unknown = 1
"#,
            ),
            (
                "missing-role",
                r#"
[replication]
enabled = true
"#,
            ),
            (
                "invalid-role",
                r#"
[replication]
enabled = true
role = peer
"#,
            ),
            (
                "peer-missing-address",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
security = ip
"#,
            ),
            (
                "peer-missing-security",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
"#,
            ),
            (
                "peer-invalid-address",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = not-an-ip
security = ip
"#,
            ),
            (
                "peer-port-zero",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
port = 0
security = ip
"#,
            ),
            (
                "peer-key-and-key-file",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
security = key
key = "0123456789abcdef"
key-file = /tmp/key
"#,
            ),
            (
                "peer-missing-key",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
security = key
"#,
            ),
            (
                "peer-key-with-ip",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
security = ip
key = "0123456789abcdef"
"#,
            ),
            (
                "duplicate-peer-name",
                r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
security = ip

[replication-slave "p"]
address = 203.0.113.21
security = ip
"#,
            ),
            (
                "duplicate-replication-section",
                r#"
[replication]
enabled = true
role = master

[replication]
enabled = true
role = master
"#,
            ),
            (
                "slave-ip-without-allowed-masters",
                r#"
[replication]
enabled = true
role = slave
security = ip
"#,
            ),
            (
                "slave-key-with-allowed-masters",
                r#"
[replication]
enabled = true
role = slave
security = key
key = "0123456789abcdef"
allowed-masters = 127.0.0.1
"#,
            ),
            (
                "slave-encrypt-with-ip",
                r#"
[replication]
enabled = true
role = slave
security = ip
encrypt = true
allowed-masters = 127.0.0.1
"#,
            ),
            (
                "slave-zero-max-snapshot",
                r#"
[replication]
enabled = true
role = slave
security = key
key = "0123456789abcdef"
max-snapshot-bytes = 0
"#,
            ),
            (
                "slave-without-replication-section",
                r#"
[replication-slave "p"]
address = 203.0.113.20
security = ip
"#,
            ),
            (
                "slave-empty-key-file",
                r#"
[replication]
enabled = true
role = slave
security = key
key-file = /nonexistent/path/key
"#,
            ),
        ];
        for (label, content) in cases {
            let result = parse_replication_config(content, label);
            assert!(
                result.is_err(),
                "case {} should fail, got {:?}",
                label,
                result
            );
        }

        let bad_peer_option = r#"
[replication]
enabled = true
role = master

[replication-slave "p"]
address = 203.0.113.20
security = ip
unknown = 1
"#;
        assert!(parse_replication_config(bad_peer_option, "bad-peer-option").is_err());
    }
}
