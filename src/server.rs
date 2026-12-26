use std::collections::HashMap;
use std::sync::Arc;

#[cfg(unix)]
use daemonize::Daemonize;
use log::{error, info};

use temsdns::config;
use temsdns::dns::cache::DnsCache;
use temsdns::dns::forwarder::Forwarder;
use temsdns::dns::recursor::Recursor;
use temsdns::dns::server::{start_reloader, DNSBLServer};
use temsdns::logging::{DblSaver, LogManager, QueryLogger};
use temsdns::replication::{
    MasterReplicator, ReplicaStore, ReplicationConfig, ReplicationEndpoint, SlaveReplicationService,
};
use temsdns::security::forward_acl::ForwardAcl;
use temsdns::security::rate_limit::RateLimiter;
use temsdns::security::whitelist::Whitelist;
use temsdns::security::BlockedDomains;
use temsdns::service::ServiceHooks;
use temsdns::zones::source::SourceType;
use temsdns::zones::static_zone::StaticZones;
use temsdns::zones::zone::Zone;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("service") {
        #[cfg(windows)]
        {
            std::process::exit(temsdns::service::windows::run_service_cli(&args[2..]));
        }
        #[cfg(not(windows))]
        {
            let _ = &args;
            eprintln!("Error: Windows service management is only available on Windows");
            std::process::exit(1);
        }
    }

    #[cfg(windows)]
    if args.iter().skip(1).any(|arg| arg == "--service") {
        // Lancé par le SCM : passer par le dispatcher du service Windows.
        match temsdns::service::windows::run_service_dispatcher(|hooks| run_server(Some(hooks))) {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                eprintln!("Windows service error: {}", error);
                std::process::exit(1);
            }
        }
    }

    if let Err(error) = run_server(None) {
        eprintln!("Error: {}", error);
        std::process::exit(1);
    }
}

fn run_server(hooks: Option<ServiceHooks>) -> Result<(), String> {
    let service_mode = hooks.is_some();
    let (zone_configs, mut settings) = config::parse_args()?;

    if service_mode && settings.daemon {
        info!("Daemon mode is ignored when running as a Windows service");
        settings.daemon = false;
    }

    if service_mode && settings.log_file.is_none() {
        settings.log_file = Some(
            temsdns::service::default_log_path()
                .to_string_lossy()
                .into_owned(),
        );
    }

    let event_log = hooks.as_ref().map(|h| h.event_log).unwrap_or(false) || settings.event_log;

    let log_manager = Arc::new(LogManager::new(settings.log_rotation));
    config::setup_logging_with_options(
        settings.log_file.as_deref(),
        settings.verbose,
        Some(&log_manager),
        event_log,
    )
    .map_err(|e| format!("Logging initialization error: {}", e))?;

    info!("temsdns v2.0.0 - 2026, Philippe TEMESI");
    info!("Self-domain A/NS/SOA/MX/TXT record support enabled (case-insensitive)");
    info!("TXT record IP substitution enabled (@, @dotted, @reversed)");
    info!("Real-time DNSBL forwarding support enabled with recursive NS discovery");
    info!("Test query support enabled (2.0.0.127.*)");

    if settings.daemon {
        #[cfg(unix)]
        {
            info!("Starting in daemon mode...");
            let daemonize = Daemonize::new()
                .pid_file("/tmp/temsdns.pid")
                .chown_pid_file(true)
                .working_directory(".");

            if let Err(e) = daemonize.start() {
                error!("Error starting daemon: {}", e);
                return Err(format!("Error starting daemon: {}", e));
            }
            info!("Daemon started successfully");
        }
        #[cfg(not(unix))]
        {
            info!(
                "Daemon mode is not supported on this platform; running in foreground \
                 (install as a Windows service with 'temsdns service install')"
            );
            settings.daemon = false;
        }
    }

    if let Err(e) = log_manager.start() {
        error!("Failed to start log rotation: {}", e);
    } else if log_manager.is_enabled() {
        let rotation = log_manager.config();
        let archive_dir = rotation
            .archive_dir
            .as_ref()
            .map(|dir| dir.display().to_string())
            .unwrap_or_else(|| "same directory as each log".to_string());
        info!(
            "Log rotation enabled: lines={}, days={}, keep={}, archive dir={}",
            rotation.max_lines,
            rotation.max_age_days,
            if rotation.keep == 0 {
                "unlimited".to_string()
            } else {
                rotation.keep.to_string()
            },
            archive_dir
        );
    }

    let query_logger =
        match QueryLogger::new_with_rotation(settings.query_log, Some(log_manager.clone())) {
            Ok(logger) => logger,
            Err(e) => {
                error!("Failed to create query logger: {}", e);
                return Err(format!("Failed to create query logger: {}", e));
            }
        };

    let dbl_saver = match DblSaver::new_with_rotation(settings.dbl_save, Some(log_manager)) {
        Ok(saver) => Arc::new(saver),
        Err(e) => {
            error!("Failed to create DBL saver: {}", e);
            return Err(format!("Failed to create DBL saver: {}", e));
        }
    };

    let whitelist = match Whitelist::load_from_sources(&settings.whitelist_sources) {
        Ok(whitelist) => {
            info!("Loaded {} global whitelist entries", whitelist.len());
            whitelist
        }
        Err(error) => {
            error!("Failed to load global whitelist: {}", error);
            return Err(format!("Failed to load global whitelist: {}", error));
        }
    };

    let forward_acl = match ForwardAcl::new(settings.allow_forward, settings.allow_forward_files) {
        Ok(acl) => {
            info!("Loaded {} allow-forward entries", acl.len());
            acl
        }
        Err(error) => {
            error!("Failed to load allow-forward list: {}", error);
            return Err(format!("Failed to load allow-forward list: {}", error));
        }
    };

    let blocked_domains = match BlockedDomains::new(
        settings.blocked_domains_file,
        settings.blocked_domains_clients,
        settings.blocked_domains_clients_files,
        settings.blocked_domains_exceptions,
        settings.blocked_domains_exceptions_files,
    ) {
        Ok(blocked) => {
            info!(
                "Loaded {} blocked domain pattern(s), {} client rule(s), {} exception(s)",
                blocked.len(),
                blocked.client_count(),
                blocked.exception_count()
            );
            blocked
        }
        Err(error) => {
            error!("Failed to load blocked domains: {}", error);
            return Err(format!("Failed to load blocked domains: {}", error));
        }
    };

    let replication = settings.replication.take();
    let (static_zones, replication_endpoint, replication_master) = match replication {
        Some(ReplicationConfig::Slave { slave, storage_dir }) => {
            if !settings.static_zones.is_empty() {
                error!("Static zone declarations are not allowed on a replication slave");
                return Err(
                    "Static zone declarations are not allowed on a replication slave".to_string(),
                );
            }
            let store = match ReplicaStore::open(&storage_dir) {
                Ok(store) => Arc::new(store),
                Err(error) => {
                    error!(
                        "Failed to open replication slave storage {}: {}",
                        storage_dir.display(),
                        error
                    );
                    return Err(format!(
                        "Failed to open replication slave storage {}: {}",
                        storage_dir.display(),
                        error
                    ));
                }
            };
            let service = match SlaveReplicationService::new(slave, store.clone()) {
                Ok(service) => Arc::new(service),
                Err(error) => {
                    error!("Invalid replication slave configuration: {}", error);
                    return Err(format!(
                        "Invalid replication slave configuration: {}",
                        error
                    ));
                }
            };
            info!(
                "Replication slave enabled (storage: {})",
                storage_dir.display()
            );
            let zones = store.static_zones();
            (zones, Some(service as Arc<dyn ReplicationEndpoint>), None)
        }
        Some(ReplicationConfig::Master(master_config)) => {
            let zones = match StaticZones::load(settings.static_zones) {
                Ok(zones) => {
                    if !zones.is_empty() {
                        info!("Loaded {} static zone(s)", zones.len());
                    }
                    zones
                }
                Err(error) => {
                    error!("Failed to load static zones: {}", error);
                    return Err(format!("Failed to load static zones: {}", error));
                }
            };
            let master = match MasterReplicator::new(master_config.clone(), zones.clone()) {
                Ok(master) => Arc::new(master),
                Err(error) => {
                    error!("Failed to initialize replication master: {}", error);
                    return Err(format!(
                        "Failed to initialize replication master: {}",
                        error
                    ));
                }
            };
            info!(
                "Replication master enabled ({} peer(s), verify every {} min, propagation delay {} min)",
                master_config.peers.len(),
                master_config.verify_minutes,
                master_config.propagate_delay_minutes
            );
            (zones, None, Some(master))
        }
        None => {
            let zones = match StaticZones::load(settings.static_zones) {
                Ok(zones) => {
                    if !zones.is_empty() {
                        info!("Loaded {} static zone(s)", zones.len());
                    }
                    zones
                }
                Err(error) => {
                    error!("Failed to load static zones: {}", error);
                    return Err(format!("Failed to load static zones: {}", error));
                }
            };
            (zones, None, None)
        }
    };

    let mut zones_map = HashMap::new();

    for config in zone_configs {
        let mut typed_sources = Vec::new();

        for source in config.sources {
            if source.starts_with("http://") || source.starts_with("https://") {
                typed_sources.push(SourceType::Http(source));
            } else if source.starts_with("dnsbl://") {
                let domain = source.trim_start_matches("dnsbl://").to_string();
                typed_sources.push(SourceType::Dnsbl(domain));
            } else {
                typed_sources.push(SourceType::File(source));
            }
        }

        info!(
            "Creating zone: {} -> {} (self: {}, TXT: {}, MX: {}, {} sources)",
            config.domain,
            config.response_ip,
            config.self_ip,
            config.txt_records.len(),
            config.mx_records.len(),
            typed_sources.len()
        );

        let zone = Zone::new(
            &config.domain,
            config.response_ip,
            config.self_ip,
            config.txt_records,
            config.mx_records,
            typed_sources,
            dbl_saver.clone(),
        );
        zones_map.insert(config.domain.clone(), zone);
    }

    for static_domain in static_zones.domains() {
        if zones_map
            .keys()
            .any(|dnsbl_domain| dnsbl_domain.eq_ignore_ascii_case(&static_domain))
        {
            error!(
                "Static zone {} conflicts with a DNSBL zone of the same name",
                static_domain
            );
            return Err(format!(
                "Static zone {} conflicts with a DNSBL zone of the same name",
                static_domain
            ));
        }
    }

    info!("Performing initial load...");
    for zone in zones_map.values() {
        match zone.load_from_sources() {
            Ok(data) => {
                zone.update_data(data);
                info!("[{}] Initial load complete", zone.domain);
            }
            Err(e) => {
                error!("[{}] Initial load failed: {}", zone.domain, e);
                return Err(format!("[{}] Initial load failed: {}", zone.domain, e));
            }
        }
    }

    let mut server = DNSBLServer::with_services(
        zones_map,
        settings.access_control,
        query_logger,
        whitelist.clone(),
        forward_acl.clone(),
        RateLimiter::new(settings.rate_limiter),
        DnsCache::new(settings.cache),
        Forwarder::new(settings.forwarder),
    )
    .with_whitelist_sources(settings.whitelist_sources.clone())
    .with_blocked_domains(blocked_domains.clone())
    .with_static_zones(static_zones.clone())
    .with_allow_any_queries(settings.allow_any_queries)
    .with_recursion(
        Recursor::new(settings.recursor),
        settings.recursion_enabled,
        settings.recursive_fallback,
    );

    if let Some(endpoint) = replication_endpoint {
        server = server.with_replication_endpoint(endpoint);
    }
    if let Some(master) = replication_master {
        server = server.with_master_replicator(master);
    }

    if settings.reload_minutes > 0 {
        start_reloader(
            server.zones.clone(),
            settings.reload_minutes,
            whitelist,
            settings.whitelist_sources,
            forward_acl,
            blocked_domains,
            static_zones,
        );
    }

    let (control_rx, on_ready) = match hooks {
        Some(hooks) => (hooks.control_rx, hooks.on_ready),
        None => (None, None),
    };

    server
        .start_with_control(
            &settings.interface,
            settings.verbose,
            !settings.daemon,
            settings.stats_interval,
            control_rx,
            on_ready,
        )
        .map_err(|e| {
            error!("Server error: {}", e);
            format!("Server error: {}", e)
        })
}
