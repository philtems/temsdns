use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, SystemTime};

use bzip2::write::BzEncoder;
use bzip2::Compression;
use log::{error, info};

const ROTATION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

thread_local! {
    /// Empêche qu'un message émis par le service de rotation lui-même
    /// déclenche immédiatement une nouvelle rotation de façon récursive.
    static INTERNAL_LOG_WRITE: Cell<bool> = const { Cell::new(false) };
}

fn internal_logging_active() -> bool {
    INTERNAL_LOG_WRITE.with(Cell::get)
}

struct InternalLogGuard {
    previous: bool,
}

impl InternalLogGuard {
    fn new() -> Self {
        let previous = INTERNAL_LOG_WRITE.with(|active| active.replace(true));
        Self { previous }
    }
}

impl Drop for InternalLogGuard {
    fn drop(&mut self) {
        INTERNAL_LOG_WRITE.with(|active| active.set(self.previous));
    }
}

/// Politique de rotation/nettoyage appliquée aux fichiers journaux.
///
/// `max_lines` et `max_age_days` à `0` désactivent le critère correspondant.
/// Si les deux critères sont renseignés, la rotation a lieu dès que l'un des
/// deux est atteint. `keep` à `0` signifie « conserver toutes les archives ».
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogRotationConfig {
    pub max_lines: u64,
    pub max_age_days: u64,
    pub keep: usize,
    /// Répertoire de destination des archives `.bz2`. `None` place chaque
    /// archive dans le même répertoire que le journal actif correspondant.
    pub archive_dir: Option<PathBuf>,
}

impl LogRotationConfig {
    pub fn enabled(&self) -> bool {
        self.max_lines > 0 || self.max_age_days > 0
    }
}

struct ArchiveJob {
    log_path: PathBuf,
    source: PathBuf,
    target: PathBuf,
    keep: usize,
}

struct ArchiveOutcome {
    source_size: u64,
    compressed_size: u64,
    removed: Vec<PathBuf>,
}

struct ManagerInner {
    config: LogRotationConfig,
    sender: Arc<Mutex<Sender<ArchiveJob>>>,
    receiver: Mutex<Option<Receiver<ArchiveJob>>>,
    files: Mutex<Vec<Weak<RotatingLogFile>>>,
    worker_started: AtomicBool,
    monitor_started: AtomicBool,
}

/// Gestionnaire partagé par tous les fichiers journaux de l'application.
#[derive(Clone)]
pub struct LogManager {
    inner: Arc<ManagerInner>,
}

impl LogManager {
    pub fn new(config: LogRotationConfig) -> Self {
        let (sender, receiver) = mpsc::channel();
        LogManager {
            inner: Arc::new(ManagerInner {
                config,
                sender: Arc::new(Mutex::new(sender)),
                receiver: Mutex::new(Some(receiver)),
                files: Mutex::new(Vec::new()),
                worker_started: AtomicBool::new(false),
                monitor_started: AtomicBool::new(false),
            }),
        }
    }

    pub fn config(&self) -> LogRotationConfig {
        self.inner.config.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.config.enabled()
    }

    /// Ouvre un fichier journal suivi par le gestionnaire et retourne un
    /// writer compatible avec `fern`, `QueryLogger` et `DblSaver`.
    ///
    /// `append = true` conserve le contenu existant (journal principal),
    /// `append = false` tronque/crée le fichier (query-log, dbl-save).
    pub fn open_log_writer<P: AsRef<Path>>(
        &self,
        path: P,
        append: bool,
    ) -> io::Result<RotatingLogWriter> {
        let path = path.as_ref().to_path_buf();
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("log path has no file name: {}", path.display()),
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if let Some(archive_dir) = self
            .inner
            .config
            .archive_dir
            .as_deref()
            .filter(|dir| !dir.as_os_str().is_empty())
        {
            fs::create_dir_all(archive_dir)?;
        }

        let (file, initial_lines, opened_at) = if append && path.exists() {
            let initial_lines = count_lines_in_file(&path)?;
            let opened_at = fs::metadata(&path)
                .and_then(|metadata| metadata.created().or_else(|_| metadata.modified()))
                .unwrap_or_else(|_| SystemTime::now());
            let file = OpenOptions::new().create(true).append(true).open(&path)?;
            (file, initial_lines, opened_at)
        } else {
            let file = File::create(&path)?;
            (file, 0, SystemTime::now())
        };

        let managed = Arc::new(RotatingLogFile {
            path,
            config: self.inner.config.clone(),
            state: Mutex::new(LogFileState {
                file: Some(file),
                lines: initial_lines,
                opened_at,
            }),
            sender: self.inner.sender.clone(),
        });
        self.inner
            .files
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(Arc::downgrade(&managed));
        Ok(RotatingLogWriter { inner: managed })
    }

    /// Démarre le compresseur bzip2 et la surveillance d'ancienneté.
    /// À appeler après un éventuel `daemonize` (fork), pas avant.
    pub fn start(&self) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        self.start_compression_worker()?;
        self.start_monitor()
    }

    pub(crate) fn start_compression_worker(&self) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        if self.inner.worker_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let receiver = self
            .inner
            .receiver
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        let Some(receiver) = receiver else {
            return Ok(());
        };
        let result = thread::Builder::new()
            .name("temsdns-log-compressor".to_string())
            .spawn(move || compression_loop(receiver));
        if let Err(error) = result {
            self.inner.worker_started.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    fn start_monitor(&self) -> io::Result<()> {
        if self.inner.monitor_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let weak_inner = Arc::downgrade(&self.inner);
        let result = thread::Builder::new()
            .name("temsdns-log-rotation".to_string())
            .spawn(move || loop {
                thread::sleep(ROTATION_CHECK_INTERVAL);
                let Some(inner) = weak_inner.upgrade() else {
                    break;
                };
                rotate_due_files(&inner, SystemTime::now());
            });
        if let Err(error) = result {
            self.inner.monitor_started.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    /// Vérifie immédiatement les critères de rotation de tous les fichiers.
    pub fn rotate_due(&self, now: SystemTime) {
        rotate_due_files(&self.inner, now);
    }
}

fn rotate_due_files(inner: &ManagerInner, now: SystemTime) {
    let files: Vec<Arc<RotatingLogFile>> = {
        let mut weak_files = inner
            .files
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        weak_files.retain(|weak| weak.strong_count() > 0);
        weak_files.iter().filter_map(Weak::upgrade).collect()
    };
    for file in files {
        if let Err(error) = file.rotate_if_due(now) {
            let _guard = InternalLogGuard::new();
            error!(
                "Log rotation check failed for {}: {}",
                file.path.display(),
                error
            );
        }
    }
}

/// Writer clonable et thread-safe à passer à `fern::Output::writer`,
/// `BufWriter` de `QueryLogger` ou `DblSaver`.
pub struct RotatingLogWriter {
    inner: Arc<RotatingLogFile>,
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_bytes(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct LogFileState {
    file: Option<File>,
    lines: u64,
    opened_at: SystemTime,
}

struct RotatingLogFile {
    path: PathBuf,
    config: LogRotationConfig,
    state: Mutex<LogFileState>,
    sender: Arc<Mutex<Sender<ArchiveJob>>>,
}

impl RotatingLogFile {
    fn write_bytes(&self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let now = SystemTime::now();
        if state.lines == 0 {
            // Un fichier vide n'a pas d'ancienneté utile : on démarre son
            // compteur au premier contenu écrit.
            state.opened_at = now;
        }
        let file = state
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file is closed during rotation"))?;
        file.write_all(buf)?;
        let added_lines = buf.iter().filter(|&&byte| byte == b'\n').count() as u64;
        state.lines = state.lines.saturating_add(added_lines);

        if !internal_logging_active() && self.is_due(&state, now) {
            if let Err(error) = self.rotate_locked(&mut state, now) {
                eprintln!(
                    "temsdns: failed to rotate log {}: {}",
                    self.path.display(),
                    error
                );
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(file) = state.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }

    fn is_due(&self, state: &LogFileState, now: SystemTime) -> bool {
        let lines_due = self.config.max_lines > 0 && state.lines >= self.config.max_lines;
        let max_age_seconds = self.config.max_age_days.saturating_mul(86_400);
        let age_due = max_age_seconds > 0
            && now
                .duration_since(state.opened_at)
                .map(|elapsed| elapsed.as_secs() >= max_age_seconds)
                .unwrap_or(false);
        lines_due || age_due
    }

    fn rotate_if_due(&self, now: SystemTime) -> io::Result<bool> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !self.is_due(&state, now) {
            return Ok(false);
        }
        if state.lines == 0 {
            state.opened_at = now;
            return Ok(false);
        }
        self.rotate_locked(&mut state, now)?;
        Ok(true)
    }

    fn rotate_locked(&self, state: &mut LogFileState, now: SystemTime) -> io::Result<()> {
        if let Some(file) = state.file.as_mut() {
            file.flush()?;
        }
        let (staging, target) =
            choose_archive_paths(&self.path, self.config.archive_dir.as_deref(), now)?;
        state.file = None;

        if let Err(error) = fs::rename(&self.path, &staging) {
            state.file = OpenOptions::new().append(true).open(&self.path).ok();
            return Err(error);
        }

        let new_file = match File::create(&self.path) {
            Ok(file) => file,
            Err(error) => {
                let _ = fs::rename(&staging, &self.path);
                state.file = OpenOptions::new().append(true).open(&self.path).ok();
                return Err(error);
            }
        };
        state.file = Some(new_file);
        state.lines = 0;
        state.opened_at = now;

        let job = ArchiveJob {
            log_path: self.path.clone(),
            source: staging,
            target,
            keep: self.config.keep,
        };
        let send_result = self
            .sender
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .send(job);
        if let Err(error) = send_result {
            // Filet de sécurité si le thread de compression n'est plus joignable.
            let job = error.0;
            if let Err(sync_error) = process_archive_job(&job) {
                eprintln!(
                    "temsdns: failed to archive rotated log {}: {}",
                    job.log_path.display(),
                    sync_error
                );
            }
        }
        Ok(())
    }
}

fn compression_loop(receiver: Receiver<ArchiveJob>) {
    while let Ok(job) = receiver.recv() {
        match process_archive_job(&job) {
            Ok(outcome) => {
                let _guard = InternalLogGuard::new();
                info!(
                    "Log rotated: {} -> {} ({} -> {} bytes)",
                    job.log_path.display(),
                    job.target.display(),
                    outcome.source_size,
                    outcome.compressed_size
                );
                if !outcome.removed.is_empty() {
                    info!(
                        "Removed {} old log archive(s) for {} (keep={})",
                        outcome.removed.len(),
                        job.log_path.display(),
                        job.keep
                    );
                }
            }
            Err(error) => {
                let _guard = InternalLogGuard::new();
                error!(
                    "Log rotation failed for {}: {}",
                    job.log_path.display(),
                    error
                );
            }
        }
    }
}

fn process_archive_job(job: &ArchiveJob) -> io::Result<ArchiveOutcome> {
    let (source_size, compressed_size) = compress_bzip2(&job.source, &job.target)?;
    let archive_dir = job
        .target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let removed = prune_archives(&job.log_path, archive_dir, job.keep)?;
    Ok(ArchiveOutcome {
        source_size,
        compressed_size,
        removed,
    })
}

fn compress_bzip2(source: &Path, target: &Path) -> io::Result<(u64, u64)> {
    if let Some(parent) = target.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let source_size = fs::metadata(source)?.len();
    let input = File::open(source)?;
    let mut reader = BufReader::new(input);

    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);

    let compression_result = (|| -> io::Result<()> {
        let output = File::create(&tmp_path)?;
        let mut encoder = BzEncoder::new(BufWriter::new(output), Compression::best());
        io::copy(&mut reader, &mut encoder)?;
        let mut buffered = encoder.finish()?;
        buffered.flush()?;
        Ok(())
    })();

    if let Err(error) = compression_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    fs::remove_file(source)?;
    let compressed_size = fs::metadata(target)?.len();
    Ok((source_size, compressed_size))
}

fn prune_archives(active_path: &Path, archive_dir: &Path, keep: usize) -> io::Result<Vec<PathBuf>> {
    if keep == 0 {
        return Ok(Vec::new());
    }
    let Some(file_name) = active_path.file_name() else {
        return Ok(Vec::new());
    };
    let prefix = format!("{}.", file_name.to_string_lossy());

    let mut archives = Vec::new();
    for entry in fs::read_dir(archive_dir)? {
        let entry = entry?;
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(&prefix) && name.ends_with(".bz2") {
            archives.push(entry.path());
        }
    }
    archives.sort();

    let mut removed = Vec::new();
    let excess = archives.len().saturating_sub(keep);
    for path in archives.into_iter().take(excess) {
        fs::remove_file(&path)?;
        removed.push(path);
    }
    Ok(removed)
}

fn choose_archive_paths(
    active: &Path,
    archive_dir: Option<&Path>,
    now: SystemTime,
) -> io::Result<(PathBuf, PathBuf)> {
    let file_name = active.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("log path has no file name: {}", active.display()),
        )
    })?;
    // Le fichier de transit reste toujours dans le répertoire du journal actif
    // afin que le renommage soit atomique, même si le dossier d'archivage est
    // sur un autre système de fichiers.
    let source_dir = active
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let target_dir = archive_dir
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(source_dir);
    if target_dir != source_dir {
        fs::create_dir_all(target_dir)?;
    }
    let datetime: chrono::DateTime<chrono::Local> = now.into();
    let stamp = datetime.format("%Y%m%d-%H%M%S").to_string();
    let file_name = file_name.to_string_lossy();

    for sequence in 0..100_000u64 {
        let base = format!("{}.{}-{:06}", file_name, stamp, sequence);
        let staging = source_dir.join(format!("{}.rotating", base));
        let target = target_dir.join(format!("{}.bz2", base));
        if !staging.exists() && !target.exists() {
            return Ok((staging, target));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique log archive name",
    ))
}

fn count_lines_in_file(path: &Path) -> io::Result<u64> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buffer = [0u8; 8192];
    let mut lines = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        lines += buffer[..read].iter().filter(|&&byte| byte == b'\n').count() as u64;
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bzip2::read::BzDecoder;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "temsdns-rotation-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn wait_until<F: Fn() -> bool>(condition: F) {
        for _ in 0..250 {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("condition not reached before timeout");
    }

    fn archive_files(dir: &Path, base_name: &str) -> Vec<PathBuf> {
        let prefix = format!("{}.", base_name);
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .file_name()
                        .map(|name| {
                            let name = name.to_string_lossy();
                            name.starts_with(&prefix) && name.ends_with(".bz2")
                        })
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        files
    }

    fn decompress(path: &Path) -> String {
        let file = File::open(path).unwrap();
        let mut decoder = BzDecoder::new(BufReader::new(file));
        let mut content = String::new();
        decoder.read_to_string(&mut content).unwrap();
        content
    }

    #[test]
    fn rotates_on_line_limit_with_bzip2_best_and_new_empty_file() {
        let dir = temp_dir("lines");
        let log_path = dir.join("server.log");
        let manager = LogManager::new(LogRotationConfig {
            max_lines: 3,
            max_age_days: 0,
            keep: 0,
            archive_dir: None,
        });
        manager.start_compression_worker().unwrap();
        let mut writer = manager.open_log_writer(&log_path, false).unwrap();

        for index in 0..3 {
            writer
                .write_all(format!("line {}\n", index).as_bytes())
                .unwrap();
        }
        writer.flush().unwrap();

        wait_until(|| archive_files(&dir, "server.log").len() == 1);
        let archives = archive_files(&dir, "server.log");
        let raw = fs::read(&archives[0]).unwrap();
        assert_eq!(&raw[..4], b"BZh9", "compression level must be max (9)");
        assert_eq!(decompress(&archives[0]), "line 0\nline 1\nline 2\n");
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);

        writer.write_all(b"new line\n").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "new line\n");

        drop(writer);
        drop(manager);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_on_age_even_when_line_threshold_is_not_reached() {
        let dir = temp_dir("age");
        let log_path = dir.join("query.log");
        let manager = LogManager::new(LogRotationConfig {
            max_lines: 100,
            max_age_days: 2,
            keep: 0,
            archive_dir: None,
        });
        manager.start_compression_worker().unwrap();
        let mut writer = manager.open_log_writer(&log_path, false).unwrap();
        writer.write_all(b"old entry\n").unwrap();
        writer.flush().unwrap();

        {
            let mut state = writer
                .inner
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.opened_at = SystemTime::now() - Duration::from_secs(3 * 86_400);
        }
        manager.rotate_due(SystemTime::now());

        wait_until(|| archive_files(&dir, "query.log").len() == 1);
        assert_eq!(
            decompress(&archive_files(&dir, "query.log")[0]),
            "old entry\n"
        );
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);

        drop(writer);
        drop(manager);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keeps_only_configured_number_of_bzip2_archives() {
        let dir = temp_dir("keep");
        let log_path = dir.join("app.log");
        let manager = LogManager::new(LogRotationConfig {
            max_lines: 1,
            max_age_days: 0,
            keep: 2,
            archive_dir: None,
        });
        manager.start_compression_worker().unwrap();
        let mut writer = manager.open_log_writer(&log_path, false).unwrap();

        for index in 1..=3 {
            writer
                .write_all(format!("entry {}\n", index).as_bytes())
                .unwrap();
            writer.flush().unwrap();
            if index == 1 {
                wait_until(|| archive_files(&dir, "app.log").len() == 1);
            } else if index == 2 {
                wait_until(|| archive_files(&dir, "app.log").len() == 2);
            } else {
                wait_until(|| {
                    let archives = archive_files(&dir, "app.log");
                    archives.len() == 2
                        && archives
                            .iter()
                            .any(|archive| decompress(archive) == "entry 3\n")
                });
            }
        }

        let archives = archive_files(&dir, "app.log");
        assert_eq!(archives.len(), 2);
        let contents: Vec<String> = archives.iter().map(|path| decompress(path)).collect();
        assert!(contents.iter().any(|content| content == "entry 2\n"));
        assert!(contents.iter().any(|content| content == "entry 3\n"));
        assert!(!contents.iter().any(|content| content == "entry 1\n"));

        drop(writer);
        drop(manager);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn places_archives_in_configured_directory_and_prunes_there() {
        let log_dir = temp_dir("archive-custom-logs");
        let archive_dir = temp_dir("archive-custom-target").join("nested");
        let log_path = log_dir.join("app.log");
        let manager = LogManager::new(LogRotationConfig {
            max_lines: 1,
            max_age_days: 0,
            keep: 2,
            archive_dir: Some(archive_dir.clone()),
        });
        manager.start_compression_worker().unwrap();
        let mut writer = manager.open_log_writer(&log_path, false).unwrap();

        for index in 1..=3 {
            writer
                .write_all(format!("entry {}\n", index).as_bytes())
                .unwrap();
            writer.flush().unwrap();
            if index == 1 {
                wait_until(|| archive_files(&archive_dir, "app.log").len() == 1);
            } else if index == 2 {
                wait_until(|| archive_files(&archive_dir, "app.log").len() == 2);
            } else {
                wait_until(|| {
                    let archives = archive_files(&archive_dir, "app.log");
                    archives.len() == 2
                        && archives
                            .iter()
                            .any(|archive| decompress(archive) == "entry 3\n")
                });
            }
        }

        assert!(archive_files(&log_dir, "app.log").is_empty());
        assert!(!log_dir.join("app.log.rotating").exists());
        let archives = archive_files(&archive_dir, "app.log");
        assert_eq!(archives.len(), 2);
        let contents: Vec<String> = archives.iter().map(|path| decompress(path)).collect();
        assert!(contents.iter().any(|content| content == "entry 2\n"));
        assert!(contents.iter().any(|content| content == "entry 3\n"));
        assert!(!contents.iter().any(|content| content == "entry 1\n"));

        drop(writer);
        drop(manager);
        let _ = fs::remove_dir_all(&log_dir);
        if let Some(parent) = archive_dir.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn keeps_unlimited_archives_when_keep_is_zero() {
        let dir = temp_dir("unlimited");
        let log_path = dir.join("unlimited.log");
        let manager = LogManager::new(LogRotationConfig {
            max_lines: 1,
            max_age_days: 0,
            keep: 0,
            archive_dir: None,
        });
        manager.start_compression_worker().unwrap();
        let mut writer = manager.open_log_writer(&log_path, false).unwrap();

        for index in 1..=3 {
            writer
                .write_all(format!("item {}\n", index).as_bytes())
                .unwrap();
            writer.flush().unwrap();
        }
        wait_until(|| archive_files(&dir, "unlimited.log").len() == 3);
        assert_eq!(archive_files(&dir, "unlimited.log").len(), 3);

        drop(writer);
        drop(manager);
        let _ = fs::remove_dir_all(&dir);
    }
}
