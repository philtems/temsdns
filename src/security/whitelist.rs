use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnetwork::IpNetwork;
use log::warn;

use crate::utils;

#[derive(Debug, Clone, Default)]
pub struct Whitelist {
    networks: Arc<RwLock<Vec<IpNetwork>>>,
}

impl Whitelist {
    pub fn load_from_sources(sources: &[String]) -> Result<Self, String> {
        let whitelist = Self::default();
        whitelist.reload_from_sources(sources)?;
        Ok(whitelist)
    }

    pub fn reload_from_sources(&self, sources: &[String]) -> Result<(), String> {
        if sources.is_empty() {
            return Ok(());
        }

        let mut networks = Vec::new();
        for source in sources {
            let mut source_networks =
                if source.starts_with("http://") || source.starts_with("https://") {
                    Self::load_from_url(source)?
                } else {
                    Self::load_from_file(source)?
                };
            networks.append(&mut source_networks);
        }

        *self.networks.write().unwrap() = networks;
        Ok(())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let ip = std::net::IpAddr::V4(ip);
        self.networks
            .read()
            .unwrap()
            .iter()
            .any(|network| network.contains(ip))
    }

    pub fn len(&self) -> usize {
        self.networks.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.networks.read().unwrap().is_empty()
    }

    fn load_from_file(filename: &str) -> Result<Vec<IpNetwork>, String> {
        let file = File::open(filename)
            .map_err(|error| format!("Failed to open whitelist file {}: {}", filename, error))?;
        Self::parse_lines(BufReader::new(file).lines(), filename)
    }

    fn load_from_url(url: &str) -> Result<Vec<IpNetwork>, String> {
        let parsed_url = url::Url::parse(url)
            .map_err(|error| format!("Invalid whitelist URL {}: {}", url, error))?;
        if parsed_url.scheme() != "http" && parsed_url.scheme() != "https" {
            return Err(format!(
                "Unsupported whitelist URL scheme: {}",
                parsed_url.scheme()
            ));
        }

        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| format!("Failed to create HTTP client: {}", error))?;
        let response = client
            .get(url)
            .send()
            .map_err(|error| format!("Failed to download whitelist {}: {}", url, error))?;
        if !response.status().is_success() {
            return Err(format!(
                "HTTP error {} when downloading whitelist {}",
                response.status(),
                url
            ));
        }
        let content = response.text().map_err(|error| {
            format!("Failed to read whitelist response from {}: {}", url, error)
        })?;
        Self::parse_lines(content.lines().map(|line| Ok(line.to_string())), url)
    }

    fn parse_lines<I>(lines: I, source: &str) -> Result<Vec<IpNetwork>, String>
    where
        I: Iterator<Item = std::io::Result<String>>,
    {
        let mut networks = Vec::new();
        for (line_number, line) in lines.enumerate() {
            let line = line.map_err(|error| {
                format!("Failed to read whitelist source {}: {}", source, error)
            })?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match utils::parse_ip_or_cidr(line) {
                Ok(network @ IpNetwork::V4(_)) => networks.push(network),
                Ok(IpNetwork::V6(_)) => {
                    let error = format!("IPv6 entries are not supported: {}", line);
                    warn!(
                        "Invalid whitelist entry at {}:{}: {}",
                        source,
                        line_number + 1,
                        error
                    );
                    return Err(format!(
                        "Invalid whitelist entry at {}:{}: {}",
                        source,
                        line_number + 1,
                        error
                    ));
                }
                Err(error) => {
                    warn!(
                        "Invalid whitelist entry at {}:{}: {}",
                        source,
                        line_number + 1,
                        error
                    );
                    return Err(format!(
                        "Invalid whitelist entry at {}:{}: {}",
                        source,
                        line_number + 1,
                        error
                    ));
                }
            }
        }
        Ok(networks)
    }
}

#[cfg(test)]
mod tests {
    use super::Whitelist;
    use std::net::Ipv4Addr;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn loads_multiple_sources_together() {
        let first = std::env::temp_dir().join(format!(
            "dnsbl-whitelist-first-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let second = first.with_extension("second");
        std::fs::write(&first, "192.0.2.1\n").unwrap();
        std::fs::write(&second, "198.51.100.0/24\n").unwrap();
        let sources = vec![
            first.to_string_lossy().into_owned(),
            second.to_string_lossy().into_owned(),
        ];

        let whitelist = Whitelist::load_from_sources(&sources).unwrap();

        std::fs::remove_file(first).unwrap();
        std::fs::remove_file(second).unwrap();
        assert!(whitelist.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(whitelist.contains(Ipv4Addr::new(198, 51, 100, 42)));
    }

    #[test]
    fn loads_ips_and_cidrs_and_preserves_previous_data_on_reload_error() {
        let path = std::env::temp_dir().join(format!(
            "dnsbl-whitelist-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "192.0.2.1\n198.51.100.0/24\n").unwrap();
        let whitelist =
            Whitelist::load_from_sources(&[path.to_string_lossy().into_owned()]).unwrap();
        std::fs::remove_file(path).unwrap();

        assert!(whitelist.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(whitelist.contains(Ipv4Addr::new(198, 51, 100, 42)));
        assert!(!whitelist.contains(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(whitelist
            .reload_from_sources(&["/missing/dnsbl-whitelist".to_string()])
            .is_err());
        assert!(whitelist.contains(Ipv4Addr::new(192, 0, 2, 1)));
    }
}
