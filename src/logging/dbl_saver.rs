use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use crate::logging::rotation::LogManager;

#[derive(Clone)]
pub struct DblSaver {
    enabled: bool,
    file: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
    saved_ips: Arc<RwLock<HashSet<Ipv4Addr>>>,
}

impl std::fmt::Debug for DblSaver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DblSaver")
            .field("enabled", &self.enabled)
            .field("has_file", &self.file.is_some())
            .finish()
    }
}

impl DblSaver {
    pub fn new(filename: Option<String>) -> io::Result<Self> {
        Self::new_with_rotation(filename, None)
    }

    pub fn new_with_rotation(
        filename: Option<String>,
        log_manager: Option<Arc<LogManager>>,
    ) -> io::Result<Self> {
        match filename {
            Some(path) => {
                let writer: Box<dyn Write + Send> = match log_manager {
                    Some(manager) => Box::new(manager.open_log_writer(&path, false)?),
                    None => {
                        if let Some(parent) = Path::new(&path).parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        Box::new(File::create(&path)?)
                    }
                };
                Ok(DblSaver {
                    enabled: true,
                    file: Some(Arc::new(Mutex::new(writer))),
                    saved_ips: Arc::new(RwLock::new(HashSet::new())),
                })
            }
            None => Ok(DblSaver {
                enabled: false,
                file: None,
                saved_ips: Arc::new(RwLock::new(HashSet::new())),
            }),
        }
    }

    pub fn save_ip(&self, ip: Ipv4Addr) {
        if !self.enabled {
            return;
        }

        let mut saved = self.saved_ips.write().unwrap();
        if saved.insert(ip) {
            if let Some(file_lock) = &self.file {
                let line = format!("{}\n", ip);
                if let Ok(mut writer) = file_lock.lock() {
                    let _ = writer.write_all(line.as_bytes());
                    let _ = writer.flush();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DblSaver;
    use crate::logging::rotation::{LogManager, LogRotationConfig};
    use bzip2::read::BzDecoder;
    use std::fs::File;
    use std::io::Read;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn dbl_saver_rotates_through_log_manager() {
        let dir = std::env::temp_dir().join(format!(
            "temsdns-dbl-saver-rotation-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dbls.txt");
        let manager = Arc::new(LogManager::new(LogRotationConfig {
            max_lines: 1,
            max_age_days: 0,
            keep: 0,
            archive_dir: None,
        }));
        manager.start_compression_worker().unwrap();
        let saver =
            DblSaver::new_with_rotation(Some(path.to_string_lossy().into_owned()), Some(manager))
                .unwrap();
        saver.save_ip(Ipv4Addr::new(192, 0, 2, 10));

        let mut archive = None;
        for _ in 0..250 {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                archive = entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .find(|entry| {
                        entry
                            .file_name()
                            .map(|name| name.to_string_lossy().ends_with(".bz2"))
                            .unwrap_or(false)
                    });
                if archive.is_some() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let archive = archive.expect("expected a compressed dbl-save archive");
        let mut decoder = BzDecoder::new(File::open(&archive).unwrap());
        let mut content = String::new();
        decoder.read_to_string(&mut content).unwrap();
        assert_eq!(content, "192.0.2.10\n");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
