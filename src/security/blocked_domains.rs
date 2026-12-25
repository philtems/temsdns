use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use ipnetwork::IpNetwork;
use log::warn;

use crate::utils;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainPattern {
    Exact(String),
    Wildcard(String),
}

impl DomainPattern {
    fn matches(&self, normalized_domain: &str) -> bool {
        match self {
            DomainPattern::Exact(domain) => normalized_domain == domain,
            DomainPattern::Wildcard(base) => {
                normalized_domain.len() > base.len()
                    && normalized_domain.ends_with(base)
                    && normalized_domain.as_bytes()[normalized_domain.len() - base.len() - 1]
                        == b'.'
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct BlockedDomainsState {
    patterns: Vec<DomainPattern>,
    clients: Vec<IpNetwork>,
    exceptions: Vec<IpNetwork>,
}

/// Filtrage de domaines configurable.
///
/// Le fichier de domaines peut être appliqué globalement (tous les clients)
/// ou seulement aux clients listés dans `clients`. Les `exceptions` sont
/// toujours prioritaires sur le blocage.
#[derive(Debug, Clone, Default)]
pub struct BlockedDomains {
    file: Option<String>,
    inline_clients: Vec<IpNetwork>,
    client_files: Vec<String>,
    inline_exceptions: Vec<IpNetwork>,
    exception_files: Vec<String>,
    state: Arc<RwLock<BlockedDomainsState>>,
}

impl BlockedDomains {
    pub fn new(
        file: Option<String>,
        inline_clients: Vec<IpNetwork>,
        client_files: Vec<String>,
        inline_exceptions: Vec<IpNetwork>,
        exception_files: Vec<String>,
    ) -> Result<Self, String> {
        let blocked = BlockedDomains {
            file,
            inline_clients,
            client_files,
            inline_exceptions,
            exception_files,
            state: Arc::new(RwLock::new(BlockedDomainsState::default())),
        };
        blocked.reload()?;
        Ok(blocked)
    }

    pub fn reload(&self) -> Result<(), String> {
        let patterns = match &self.file {
            Some(file) => load_domain_file(file)?,
            None => Vec::new(),
        };

        let mut clients = self.inline_clients.clone();
        for file in &self.client_files {
            let mut loaded = load_network_file(file, "blocked-domains-clients-file")?;
            clients.append(&mut loaded);
        }

        let mut exceptions = self.inline_exceptions.clone();
        for file in &self.exception_files {
            let mut loaded = load_network_file(file, "blocked-domains-exceptions-file")?;
            exceptions.append(&mut loaded);
        }

        let mut state = self.state.write().unwrap();
        *state = BlockedDomainsState {
            patterns,
            clients,
            exceptions,
        };
        Ok(())
    }

    pub fn is_blocked(&self, domain: &str, client: IpAddr) -> bool {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return false;
        }
        let state = self.state.read().unwrap();
        if !state
            .patterns
            .iter()
            .any(|pattern| pattern.matches(&normalized))
        {
            return false;
        }
        if state
            .exceptions
            .iter()
            .any(|network| network.contains(client))
        {
            return false;
        }
        // Liste de clients vide = blocage global.
        state.clients.is_empty() || state.clients.iter().any(|network| network.contains(client))
    }

    pub fn len(&self) -> usize {
        self.state.read().unwrap().patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn client_count(&self) -> usize {
        self.state.read().unwrap().clients.len()
    }

    pub fn exception_count(&self) -> usize {
        self.state.read().unwrap().exceptions.len()
    }

    pub fn has_files(&self) -> bool {
        self.file.is_some() || !self.client_files.is_empty() || !self.exception_files.is_empty()
    }
}

pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_domain_pattern(raw: &str) -> Result<DomainPattern, String> {
    let normalized = normalize_domain(raw);
    if normalized.is_empty() {
        return Err("empty domain".to_string());
    }

    let (wildcard, base) = if let Some(rest) = normalized.strip_prefix("*.") {
        (true, rest)
    } else {
        (false, normalized.as_str())
    };

    if base.is_empty() || base.contains('*') {
        return Err("invalid wildcard domain".to_string());
    }
    if base.starts_with('.') || base.ends_with('.') || base.contains("..") {
        return Err("empty domain label".to_string());
    }
    for label in base.split('.') {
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

    if wildcard {
        Ok(DomainPattern::Wildcard(base.to_string()))
    } else {
        Ok(DomainPattern::Exact(base.to_string()))
    }
}

fn load_domain_file(filename: &str) -> Result<Vec<DomainPattern>, String> {
    let file = File::open(filename).map_err(|error| {
        format!(
            "Failed to open blocked domains file {}: {}",
            filename, error
        )
    })?;
    let reader = BufReader::new(file);
    let mut patterns = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line.map_err(|error| {
            format!(
                "Failed to read blocked domains file {}: {}",
                filename, error
            )
        })?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        match parse_domain_pattern(line) {
            Ok(pattern) => patterns.push(pattern),
            Err(error) => warn!(
                "Invalid blocked domain at {}:{}: {} ({})",
                filename,
                line_num + 1,
                line,
                error
            ),
        }
    }
    Ok(patterns)
}

fn load_network_file(filename: &str, key: &str) -> Result<Vec<IpNetwork>, String> {
    let file = File::open(filename)
        .map_err(|error| format!("Failed to open {} {}: {}", key, filename, error))?;
    let reader = BufReader::new(file);
    let mut networks = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line
            .map_err(|error| format!("Failed to read {} {}: {}", key, filename, error))?
            .trim()
            .to_string();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        match utils::parse_ip_or_cidr(&line) {
            Ok(network) => networks.push(network),
            Err(error) => {
                return Err(format!(
                    "Invalid IP/CIDR in {} {} at line {}: {} ({})",
                    key,
                    filename,
                    line_num + 1,
                    line,
                    error
                ));
            }
        }
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::IpAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(label: &str) -> String {
        std::env::temp_dir()
            .join(format!(
                "temsdns-blocked-domains-{}-{}-{}",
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

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn matches_exact_wildcard_and_ignores_case_and_trailing_dot() {
        let domains = temp_path("domains");
        fs::write(
            &domains,
            "# commentaire\nDomain.TLD\nwww.domain.tld\n*.wild.test\n; autre commentaire\n",
        )
        .unwrap();
        let blocked =
            BlockedDomains::new(Some(domains.clone()), vec![], vec![], vec![], vec![]).unwrap();
        fs::remove_file(domains).unwrap();

        assert_eq!(blocked.len(), 3);
        assert!(blocked.is_blocked("domain.tld", ip("192.0.2.1")));
        assert!(blocked.is_blocked("DOMAIN.TLD.", ip("192.0.2.1")));
        assert!(blocked.is_blocked("www.domain.tld", ip("192.0.2.1")));
        assert!(blocked.is_blocked("sub.wild.test", ip("192.0.2.1")));
        assert!(blocked.is_blocked("a.b.wild.test.", ip("192.0.2.1")));
        assert!(!blocked.is_blocked("sub.domain.tld", ip("192.0.2.1")));
        assert!(!blocked.is_blocked("wild.test", ip("192.0.2.1")));
        assert!(!blocked.is_blocked("notwild.test", ip("192.0.2.1")));
    }

    #[test]
    fn supports_scoped_clients_and_global_exceptions() {
        let domains = temp_path("scope-domains");
        fs::write(&domains, "blocked.test\n").unwrap();

        let scoped = BlockedDomains::new(
            Some(domains.clone()),
            vec!["192.0.2.0/24".parse().unwrap()],
            vec![],
            vec!["192.0.2.5".parse().unwrap()],
            vec![],
        )
        .unwrap();
        assert!(scoped.is_blocked("blocked.test", ip("192.0.2.10")));
        assert!(!scoped.is_blocked("blocked.test", ip("192.0.2.5")));
        assert!(!scoped.is_blocked("blocked.test", ip("198.51.100.10")));

        let global = BlockedDomains::new(
            Some(domains.clone()),
            vec![],
            vec![],
            vec!["198.51.100.0/24".parse().unwrap()],
            vec![],
        )
        .unwrap();
        assert!(global.is_blocked("blocked.test", ip("192.0.2.10")));
        assert!(!global.is_blocked("blocked.test", ip("198.51.100.42")));

        fs::remove_file(domains).unwrap();
    }

    #[test]
    fn reloads_domain_and_client_files() {
        let domains = temp_path("reload-domains");
        let clients = temp_path("reload-clients");
        fs::write(&domains, "first.test\n").unwrap();
        fs::write(&clients, "192.0.2.0/24\n").unwrap();

        let blocked = BlockedDomains::new(
            Some(domains.clone()),
            vec![],
            vec![clients.clone()],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(blocked.is_blocked("first.test", ip("192.0.2.10")));
        assert!(!blocked.is_blocked("second.test", ip("192.0.2.10")));
        assert!(!blocked.is_blocked("first.test", ip("198.51.100.1")));

        fs::write(&domains, "second.test\n").unwrap();
        fs::write(&clients, "198.51.100.0/24\n").unwrap();
        blocked.reload().unwrap();
        assert!(!blocked.is_blocked("first.test", ip("192.0.2.10")));
        assert!(!blocked.is_blocked("second.test", ip("192.0.2.10")));
        assert!(blocked.is_blocked("second.test", ip("198.51.100.1")));

        fs::remove_file(domains).unwrap();
        fs::remove_file(clients).unwrap();
    }

    #[test]
    fn invalid_network_file_fails_and_preserves_previous_state_on_reload() {
        let domains = temp_path("invalid-domains");
        let clients = temp_path("invalid-clients");
        fs::write(&domains, "keep.test\n").unwrap();
        fs::write(&clients, "192.0.2.0/24\n").unwrap();

        let blocked = BlockedDomains::new(
            Some(domains.clone()),
            vec![],
            vec![clients.clone()],
            vec![],
            vec![],
        )
        .unwrap();
        fs::write(&clients, "not-an-ip\n").unwrap();
        assert!(blocked.reload().is_err());
        assert!(blocked.is_blocked("keep.test", ip("192.0.2.10")));

        fs::remove_file(domains).unwrap();
        fs::remove_file(clients).unwrap();
    }
}
