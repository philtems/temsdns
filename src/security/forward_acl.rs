use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use ipnetwork::IpNetwork;

use crate::utils;

/// Liste des clients autorisés à utiliser le serveur pour les domaines externes
/// (forwarding). Les fichiers sont rechargés via `reload`.
#[derive(Debug, Clone, Default)]
pub struct ForwardAcl {
    inline_networks: Vec<IpNetwork>,
    files: Vec<String>,
    networks: Arc<RwLock<Vec<IpNetwork>>>,
}

impl ForwardAcl {
    pub fn new(inline_networks: Vec<IpNetwork>, files: Vec<String>) -> Result<Self, String> {
        let acl = ForwardAcl {
            inline_networks,
            files,
            networks: Arc::new(RwLock::new(Vec::new())),
        };
        acl.reload()?;
        Ok(acl)
    }

    pub fn reload(&self) -> Result<(), String> {
        let mut networks = self.inline_networks.clone();
        for file in &self.files {
            let mut loaded = load_network_file(file)?;
            networks.append(&mut loaded);
        }
        *self.networks.write().unwrap() = networks;
        Ok(())
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.networks
            .read()
            .unwrap()
            .iter()
            .any(|network| network.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.networks.read().unwrap().is_empty()
    }

    pub fn len(&self) -> usize {
        self.networks.read().unwrap().len()
    }

    pub fn files(&self) -> &[String] {
        &self.files
    }
}

fn load_network_file(filename: &str) -> Result<Vec<IpNetwork>, String> {
    let file = File::open(filename)
        .map_err(|error| format!("Failed to open allow-forward file {}: {}", filename, error))?;
    let reader = BufReader::new(file);
    let mut networks = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line
            .map_err(|error| format!("Failed to read {}: {}", filename, error))?
            .trim()
            .to_string();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match utils::parse_ip_or_cidr(&line) {
            Ok(network) => networks.push(network),
            Err(error) => {
                return Err(format!(
                    "Invalid IP/CIDR in {} at line {}: {} ({})",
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
    use super::ForwardAcl;
    use std::net::IpAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn matches_ipv4_and_ipv6_ranges_and_reloads() {
        let path = std::env::temp_dir().join(format!(
            "dnsbl-forward-acl-{}-{}.txt",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "192.0.2.0/24\n2001:db8::/32\n").unwrap();

        let acl = ForwardAcl::new(
            vec!["198.51.100.7".parse().unwrap()],
            vec![path.to_string_lossy().into_owned()],
        )
        .unwrap();

        let allowed_v4: IpAddr = "198.51.100.7".parse().unwrap();
        let allowed_range: IpAddr = "192.0.2.42".parse().unwrap();
        let allowed_v6: IpAddr = "2001:db8::1".parse().unwrap();
        let denied: IpAddr = "203.0.113.1".parse().unwrap();

        assert!(acl.contains(allowed_v4));
        assert!(acl.contains(allowed_range));
        assert!(acl.contains(allowed_v6));
        assert!(!acl.contains(denied));

        std::fs::write(&path, "203.0.113.0/24\n").unwrap();
        acl.reload().unwrap();
        assert!(!acl.contains(allowed_range));
        assert!(acl.contains(denied));

        std::fs::remove_file(path).unwrap();
    }
}
