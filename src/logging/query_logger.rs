use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::logging::rotation::LogManager;

const LOG_CHANNEL_CAPACITY: usize = 4096;
const MAX_DRAIN_PER_FLUSH: usize = 256;

#[derive(Clone)]
pub struct QueryLogger {
    enabled: bool,
    sender: Option<Arc<SyncSender<String>>>,
    dropped: Arc<AtomicU64>,
}

impl QueryLogger {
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
                let (sender, receiver) = sync_channel::<String>(LOG_CHANNEL_CAPACITY);

                thread::Builder::new()
                    .name("temsdns-query-logger".to_string())
                    .spawn(move || {
                        let mut writer = BufWriter::new(writer);
                        loop {
                            let line = match receiver.recv_timeout(Duration::from_millis(200)) {
                                Ok(line) => line,
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                    let _ = writer.flush();
                                    continue;
                                }
                                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                    let _ = writer.flush();
                                    break;
                                }
                            };

                            if writer.write_all(line.as_bytes()).is_err() {
                                break;
                            }

                            let mut drained = 0;
                            while drained < MAX_DRAIN_PER_FLUSH {
                                match receiver.try_recv() {
                                    Ok(more) => {
                                        if writer.write_all(more.as_bytes()).is_err() {
                                            return;
                                        }
                                        drained += 1;
                                    }
                                    Err(_) => break,
                                }
                            }
                            let _ = writer.flush();
                        }
                    })
                    .map_err(io::Error::other)?;

                Ok(QueryLogger {
                    enabled: true,
                    sender: Some(Arc::new(sender)),
                    dropped: Arc::new(AtomicU64::new(0)),
                })
            }
            None => Ok(QueryLogger {
                enabled: false,
                sender: None,
                dropped: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_query(
        &self,
        src: SocketAddr,
        domain: &str,
        qtype: u16,
        response_code: u8,
        response_ip: Option<Ipv4Addr>,
        response_txt: Option<&str>,
        source: Option<&str>,
        action: Option<&str>,
    ) {
        if !self.enabled {
            return;
        }
        let Some(sender) = &self.sender else {
            return;
        };

        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let qtype_str = match qtype {
            1 => "A".to_string(),
            2 => "NS".to_string(),
            3 => "MD".to_string(),
            4 => "MF".to_string(),
            5 => "CNAME".to_string(),
            6 => "SOA".to_string(),
            7 => "MB".to_string(),
            8 => "MG".to_string(),
            9 => "MR".to_string(),
            10 => "NULL".to_string(),
            11 => "WKS".to_string(),
            12 => "PTR".to_string(),
            13 => "HINFO".to_string(),
            14 => "MINFO".to_string(),
            15 => "MX".to_string(),
            16 => "TXT".to_string(),
            17 => "RP".to_string(),
            18 => "AFSDB".to_string(),
            19 => "X25".to_string(),
            20 => "ISDN".to_string(),
            21 => "RT".to_string(),
            22 => "NSAP".to_string(),
            23 => "NSAP-PTR".to_string(),
            24 => "SIG".to_string(),
            25 => "KEY".to_string(),
            26 => "PX".to_string(),
            27 => "GPOS".to_string(),
            28 => "AAAA".to_string(),
            29 => "LOC".to_string(),
            30 => "NXT".to_string(),
            31 => "EID".to_string(),
            32 => "NIMLOC".to_string(),
            33 => "SRV".to_string(),
            34 => "ATMA".to_string(),
            35 => "NAPTR".to_string(),
            36 => "KX".to_string(),
            37 => "CERT".to_string(),
            38 => "A6".to_string(),
            39 => "DNAME".to_string(),
            40 => "SINK".to_string(),
            41 => "OPT".to_string(),
            42 => "APL".to_string(),
            43 => "DS".to_string(),
            44 => "SSHFP".to_string(),
            45 => "IPSECKEY".to_string(),
            46 => "RRSIG".to_string(),
            47 => "NSEC".to_string(),
            48 => "DNSKEY".to_string(),
            49 => "DHCID".to_string(),
            50 => "NSEC3".to_string(),
            51 => "NSEC3PARAM".to_string(),
            52 => "TLSA".to_string(),
            53 => "SMIMEA".to_string(),
            55 => "HIP".to_string(),
            56 => "NINFO".to_string(),
            57 => "RKEY".to_string(),
            58 => "TALINK".to_string(),
            59 => "CDS".to_string(),
            60 => "CDNSKEY".to_string(),
            61 => "OPENPGPKEY".to_string(),
            62 => "CSYNC".to_string(),
            63 => "ZONEMD".to_string(),
            64 => "SVCB".to_string(),
            65 => "HTTPS".to_string(),
            66 => "DSYNC".to_string(),
            67 => "HHIT".to_string(),
            68 => "BRID".to_string(),
            99 => "SPF".to_string(),
            100 => "UINFO".to_string(),
            101 => "UID".to_string(),
            102 => "GID".to_string(),
            103 => "UNSPEC".to_string(),
            104 => "NID".to_string(),
            105 => "L32".to_string(),
            106 => "L64".to_string(),
            107 => "LP".to_string(),
            108 => "EUI48".to_string(),
            109 => "EUI64".to_string(),
            249 => "TKEY".to_string(),
            250 => "TSIG".to_string(),
            251 => "IXFR".to_string(),
            252 => "AXFR".to_string(),
            253 => "MAILB".to_string(),
            254 => "MAILA".to_string(),
            255 => "ANY".to_string(),
            256 => "URI".to_string(),
            257 => "CAA".to_string(),
            258 => "AVC".to_string(),
            259 => "DOA".to_string(),
            260 => "AMTRELAY".to_string(),
            261 => "RESINFO".to_string(),
            262 => "WALLET".to_string(),
            263 => "CLA".to_string(),
            264 => "IPN".to_string(),
            32768 => "TA".to_string(),
            32769 => "DLV".to_string(),
            other => format!("TYPE-{}", other),
        };

        let status = if let Some(action) = action {
            format!("ACTION:{}", action)
        } else if response_code == 0 {
            match qtype {
                1 => format!(
                    "A_RESPONSE {}",
                    response_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)
                ),
                2 => "NS_RESPONSE".to_string(),
                6 => "SOA_RESPONSE".to_string(),
                15 => format!(
                    "MX_RESPONSE {}",
                    response_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)
                ),
                16 => format!("TXT_RESPONSE \"{}\"", response_txt.unwrap_or("")),
                _ => "RESPONSE".to_string(),
            }
        } else {
            match response_code {
                3 => "NXDOMAIN".to_string(),
                4 => "NOTIMP".to_string(),
                5 => "REFUSED".to_string(),
                other => format!("ERROR_{}", other),
            }
        };

        let source_info = match source {
            Some(s) => format!(" [source:{}]", s),
            None => String::new(),
        };

        let log_line = format!(
            "[{}] {} {} {} {}{}\n",
            timestamp,
            src.ip(),
            domain,
            qtype_str,
            status,
            source_info
        );
        self.emit(sender, log_line);
    }

    fn emit(&self, sender: &SyncSender<String>, line: String) {
        match sender.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::QueryLogger;
    use crate::logging::rotation::{LogManager, LogRotationConfig};
    use bzip2::read::BzDecoder;
    use std::fs::File;
    use std::io::Read;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn writes_log_lines_asynchronously() {
        let path = std::env::temp_dir().join(format!(
            "temsdns-query-logger-{}-{}.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let logger = QueryLogger::new(Some(path.to_string_lossy().into_owned())).unwrap();
        let src = "127.0.0.1:5353".parse().unwrap();
        logger.log_query(
            src,
            "example.test",
            1,
            0,
            Some("192.0.2.1".parse().unwrap()),
            None,
            Some("local"),
            None,
        );
        drop(logger);

        let mut found = false;
        for _ in 0..50 {
            if let Ok(content) = std::fs::read_to_string(&path) {
                if content.contains("example.test A A_RESPONSE 192.0.2.1 [source:local]") {
                    found = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&path);
        assert!(found, "expected query log line to be flushed");
    }

    #[test]
    fn logs_svcb_and_https_query_type_names() {
        let path = std::env::temp_dir().join(format!(
            "temsdns-query-logger-types-{}-{}.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let logger = QueryLogger::new(Some(path.to_string_lossy().into_owned())).unwrap();
        let src = "127.0.0.1:5353".parse().unwrap();
        logger.log_query(src, "example.test", 64, 0, None, None, None, None);
        logger.log_query(src, "example.test", 65, 0, None, None, None, None);
        drop(logger);

        let mut content = String::new();
        for _ in 0..50 {
            if let Ok(read) = std::fs::read_to_string(&path) {
                content = read;
                if content.lines().count() >= 2 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&path);
        assert!(
            content.contains("example.test SVCB RESPONSE"),
            "expected SVCB log line, got: {content}"
        );
        assert!(
            content.contains("example.test HTTPS RESPONSE"),
            "expected HTTPS log line, got: {content}"
        );
    }

    #[test]
    fn logs_extended_query_type_names_and_unknown_fallback() {
        let path = std::env::temp_dir().join(format!(
            "temsdns-query-logger-extended-types-{}-{}.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let logger = QueryLogger::new(Some(path.to_string_lossy().into_owned())).unwrap();
        let src = "127.0.0.1:5353".parse().unwrap();
        for qtype in [33, 43, 46, 257, 999] {
            logger.log_query(src, "example.test", qtype, 0, None, None, None, None);
        }
        drop(logger);

        let mut content = String::new();
        for _ in 0..50 {
            if let Ok(read) = std::fs::read_to_string(&path) {
                content = read;
                if content.lines().count() >= 5 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&path);
        for label in ["SRV", "DS", "RRSIG", "CAA", "TYPE-999"] {
            assert!(
                content.contains(&format!("example.test {label} RESPONSE")),
                "expected {label} log line, got: {content}"
            );
        }
    }

    #[test]
    fn query_logger_rotates_through_log_manager() {
        let dir = std::env::temp_dir().join(format!(
            "temsdns-query-logger-rotation-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("queries.log");
        let manager = Arc::new(LogManager::new(LogRotationConfig {
            max_lines: 1,
            max_age_days: 0,
            keep: 0,
            archive_dir: None,
        }));
        manager.start_compression_worker().unwrap();
        let logger = QueryLogger::new_with_rotation(
            Some(path.to_string_lossy().into_owned()),
            Some(manager),
        )
        .unwrap();
        let src = "127.0.0.1:5353".parse().unwrap();
        logger.log_query(
            src,
            "example.test",
            1,
            0,
            Some("192.0.2.1".parse().unwrap()),
            None,
            Some("local"),
            None,
        );
        drop(logger);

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

        let archive = archive.expect("expected a compressed query log archive");
        let mut decoder = BzDecoder::new(File::open(&archive).unwrap());
        let mut content = String::new();
        decoder.read_to_string(&mut content).unwrap();
        assert!(content.contains("example.test A A_RESPONSE 192.0.2.1 [source:local]"));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
