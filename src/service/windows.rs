//! Service Windows natif (SCM) pour temsdns.
//!
//! Ce module fournit :
//! - l'enregistrement auprès du Service Control Manager (`windows-service`) ;
//! - les commandes `temsdns service install|uninstall|start|stop|restart|status|reload` ;
//! - le contrôle du service (arrêt, rechargement via code personnalisé 128) ;
//! - la journalisation dans l'Event Log Windows (source `temsdns`).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use log::{Level, Log, Metadata, Record};
use windows_service::{
    define_windows_service,
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl,
        ServiceControlAccept, ServiceDependency, ServiceErrorControl, ServiceExitCode,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType,
        ServiceState, ServiceStatus, ServiceType, UserEventCode,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, HANDLE};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use tokio::sync::mpsc;

use crate::dns::server::ServerCommand;
use crate::service::{
    ServiceHooks, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME,
    SERVICE_RELOAD_CONTROL_CODE,
};

const RELOAD_EVENT_CODE: UserEventCode =
    unsafe { UserEventCode::from_unchecked(SERVICE_RELOAD_CONTROL_CODE) };
const SERVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn win_error(context: &str, error: impl std::fmt::Display) -> String {
    format!("{}: {}", context, error)
}

fn is_service_not_found(error: &windows_service::Error) -> bool {
    matches!(
        error,
        windows_service::Error::Winapi(io_error)
            if io_error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32)
    )
}

// ---------------------------------------------------------------------------
// Event Log Windows
// ---------------------------------------------------------------------------

fn report_event(handle: HANDLE, level: Level, message: &str) {
    if handle.is_null() {
        return;
    }
    let event_type = match level {
        Level::Error => EVENTLOG_ERROR_TYPE,
        Level::Warn => EVENTLOG_WARNING_TYPE,
        _ => EVENTLOG_INFORMATION_TYPE,
    };
    let wide_message = wide(OsStr::new(message));
    let strings = [wide_message.as_ptr()];
    unsafe {
        ReportEventW(
            handle,
            event_type,
            0,
            1,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        );
    }
}

fn report_event_unregistered(level: Level, message: &str) {
    let source = wide(OsStr::new(SERVICE_NAME));
    let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if !handle.is_null() {
        report_event(handle, level, message);
        unsafe {
            DeregisterEventSource(handle);
        }
    }
}

/// Logger `log` qui recopie les messages dans le journal d'événements Windows
/// (journal Application, source `temsdns`).
pub struct EventLogLogger {
    handle: HANDLE,
}

// Le handle d'Event Log est utilisé de manière protégée par le logger global.
unsafe impl Send for EventLogLogger {}
unsafe impl Sync for EventLogLogger {}

impl EventLogLogger {
    fn new(source: &str) -> Result<Self, String> {
        let source_w = wide(OsStr::new(source));
        let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source_w.as_ptr()) };
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            Err(format!("RegisterEventSourceW failed: {}", error))
        } else {
            Ok(Self { handle })
        }
    }
}

impl Drop for EventLogLogger {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                DeregisterEventSource(self.handle);
            }
        }
    }
}

impl Log for EventLogLogger {
    fn enabled(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = format!("[{}] {}", record.level(), record.args());
        report_event(self.handle, record.level(), &message);
    }

    fn flush(&self) {}
}

/// Ouvre le logger Event Log pour la source `temsdns`.
pub fn event_log_logger() -> Result<EventLogLogger, String> {
    EventLogLogger::new(SERVICE_NAME)
}

fn event_log_source_subkey() -> Vec<u16> {
    wide(OsStr::new(&format!(
        "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\{}",
        SERVICE_NAME
    )))
}

/// Enregistre la source d'événements `temsdns` dans le registre (HKLM).
fn register_event_source() -> Result<(), String> {
    let subkey = event_log_source_subkey();
    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(win_error(
            "RegCreateKeyExW(EventLog source)",
            std::io::Error::from_raw_os_error(status as i32),
        ));
    }

    let result = (|| -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|error| win_error("Unable to resolve current executable path", error))?;
        let exe_w = wide(exe.as_os_str());
        let value_name = wide(OsStr::new("EventMessageFile"));
        let status = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                exe_w.as_ptr() as *const u8,
                (exe_w.len() * std::mem::size_of::<u16>()) as u32,
            )
        };
        if status != 0 {
            return Err(win_error(
                "RegSetValueExW(EventMessageFile)",
                std::io::Error::from_raw_os_error(status as i32),
            ));
        }

        let types_name = wide(OsStr::new("TypesSupported"));
        let types_supported: u32 = 7; // error | warning | information
        let status = unsafe {
            RegSetValueExW(
                hkey,
                types_name.as_ptr(),
                0,
                REG_DWORD,
                &types_supported as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            )
        };
        if status != 0 {
            return Err(win_error(
                "RegSetValueExW(TypesSupported)",
                std::io::Error::from_raw_os_error(status as i32),
            ));
        }
        Ok(())
    })();

    unsafe {
        RegCloseKey(hkey);
    }
    result
}

fn unregister_event_source() -> Result<(), String> {
    let subkey = event_log_source_subkey();
    let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr()) };
    if status == 0 || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(win_error(
            "RegDeleteTreeW(EventLog source)",
            std::io::Error::from_raw_os_error(status as i32),
        ))
    }
}

// ---------------------------------------------------------------------------
// Dispatcher / cycle de vie du service
// ---------------------------------------------------------------------------

type ServiceRunFn = Box<dyn FnOnce(ServiceHooks) -> Result<(), String> + Send + 'static>;
type ServiceRunResult = Result<(), String>;

static SERVICE_RUN_FN: OnceLock<Mutex<Option<ServiceRunFn>>> = OnceLock::new();
static SERVICE_RUN_RESULT: OnceLock<Mutex<Option<ServiceRunResult>>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    let run_fn = SERVICE_RUN_FN
        .get()
        .and_then(|slot| slot.lock().ok().and_then(|mut guard| guard.take()));

    let result = match run_fn {
        Some(run_fn) => run_service(run_fn),
        None => Err("Service entry point called without a runner".to_string()),
    };

    if let Err(ref error) = result {
        report_event_unregistered(Level::Error, &format!("temsdns service error: {}", error));
    }

    if let Some(slot) = SERVICE_RUN_RESULT.get() {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(result);
        }
    }
}

/// Enregistre le binaire auprès du SCM et exécute le serveur via `run_server`.
///
/// La fonction bloque jusqu'à l'arrêt du service puis retourne `Ok(())` ou
/// l'erreur d'exécution du serveur.
pub fn run_service_dispatcher<F>(run_server: F) -> Result<(), String>
where
    F: FnOnce(ServiceHooks) -> Result<(), String> + Send + 'static,
{
    let run_slot = SERVICE_RUN_FN.get_or_init(|| Mutex::new(None));
    {
        let mut guard = run_slot
            .lock()
            .map_err(|_| "Service runner lock poisoned".to_string())?;
        *guard = Some(Box::new(run_server));
    }
    let result_slot = SERVICE_RUN_RESULT.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = result_slot.lock() {
        *guard = None;
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|error| win_error("Failed to start service dispatcher", error))?;

    let result = SERVICE_RUN_RESULT
        .get()
        .and_then(|slot| slot.lock().ok().and_then(|mut guard| guard.take()))
        .unwrap_or(Ok(()));
    result
}

fn run_service(run_fn: ServiceRunFn) -> Result<(), String> {
    let (control_tx, control_rx) = mpsc::unbounded_channel::<ServerCommand>();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                let _ = control_tx.send(ServerCommand::Shutdown);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::ParamChange => {
                let _ = control_tx.send(ServerCommand::Reload);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::UserEvent(code) if code == RELOAD_EVENT_CODE => {
                let _ = control_tx.send(ServerCommand::Reload);
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|error| win_error("Failed to register service control handler", error))?;

    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(30),
            process_id: None,
        })
        .map_err(|error| win_error("Failed to report StartPending status", error))?;

    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = ready.clone();
    let ready_status_handle = status_handle;
    let on_ready = Box::new(move || {
        ready_flag.store(true, Ordering::SeqCst);
        if let Err(error) = ready_status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::PARAM_CHANGE,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }) {
            log::error!("Failed to report Running status: {}", error);
        }
    });

    let hooks = ServiceHooks {
        control_rx: Some(control_rx),
        on_ready: Some(on_ready),
        event_log: true,
    };

    let result = run_fn(hooks);
    let was_running = ready.load(Ordering::SeqCst);

    if was_running {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: SERVICE_WAIT_TIMEOUT,
            process_id: None,
        });
    }

    let exit_code = match &result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(error) => {
            log::error!("Service terminated with error: {}", error);
            ServiceExitCode::ServiceSpecific(1)
        }
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    result
}

// ---------------------------------------------------------------------------
// Commandes CLI `temsdns service ...`
// ---------------------------------------------------------------------------

/// Exécute une sous-commande `temsdns service ...` et retourne le code de sortie.
pub fn run_service_cli(args: &[String]) -> i32 {
    match execute_service_cli(args) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Error: {}", error);
            1
        }
    }
}

fn print_service_usage() {
    println!(
        "temsdns Windows service management\n\
         \n\
         Usage:\n\
         \x20 temsdns service install [--config FILE] [--account ACCOUNT] [--password PASSWORD]\n\
         \x20                          [--start-type auto|demand|disabled] [--start]\n\
         \x20 temsdns service uninstall\n\
         \x20 temsdns service start\n\
         \x20 temsdns service stop\n\
         \x20 temsdns service restart\n\
         \x20 temsdns service status\n\
         \x20 temsdns service reload\n\
         \n\
         Default configuration: %ProgramData%\\temsdns\\temsdns.conf\n\
         Default account: LocalSystem\n\
         Reload sends SCM custom control 128 (or use 'sc control temsdns 128')."
    );
}

fn execute_service_cli(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first() else {
        print_service_usage();
        return Err("Missing service command".to_string());
    };

    match command.as_str() {
        "install" => service_install(&args[1..]),
        "uninstall" | "remove" => service_uninstall(),
        "start" => service_start(),
        "stop" => service_stop(),
        "restart" => service_restart(),
        "status" => service_status(),
        "reload" => service_reload(),
        "help" | "--help" | "-h" => {
            print_service_usage();
            Ok(())
        }
        other => {
            print_service_usage();
            Err(format!("Unknown service command: {}", other))
        }
    }
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|error| win_error("Failed to connect to Service Control Manager", error))
}

fn service_install(args: &[String]) -> Result<(), String> {
    let mut config: Option<PathBuf> = None;
    let mut account: Option<String> = None;
    let mut password: Option<String> = None;
    let mut start_type = ServiceStartType::AutoStart;
    let mut start_after_install = false;

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--config requires a file path".to_string())?;
                config = Some(PathBuf::from(value));
            }
            "--account" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--account requires an account name".to_string())?;
                account = Some(value.clone());
            }
            "--password" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--password requires a value".to_string())?;
                password = Some(value.clone());
            }
            "--start-type" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--start-type requires a value".to_string())?;
                start_type = match value.to_ascii_lowercase().as_str() {
                    "auto" | "automatic" => ServiceStartType::AutoStart,
                    "demand" | "manual" => ServiceStartType::OnDemand,
                    "disabled" => ServiceStartType::Disabled,
                    _ => {
                        return Err(format!(
                            "Invalid --start-type '{}': expected auto, demand or disabled",
                            value
                        ))
                    }
                };
            }
            "--start" => start_after_install = true,
            "--help" | "-h" => {
                print_service_usage();
                return Ok(());
            }
            other => return Err(format!("Unknown install option: {}", other)),
        }
        index += 1;
    }

    let config_path = match config {
        Some(path) if path.is_absolute() => path,
        Some(path) => std::env::current_dir()
            .map_err(|error| win_error("Unable to resolve current directory", error))?
            .join(path),
        None => crate::service::default_config_path(),
    };

    let program_data_dir = crate::service::program_data_dir();
    let logs_dir = crate::service::default_logs_dir();
    let data_dir = crate::service::default_data_dir();
    for directory in [&program_data_dir, &logs_dir, &data_dir] {
        fs::create_dir_all(directory).map_err(|error| {
            win_error(&format!("Failed to create {}", directory.display()), error)
        })?;
    }

    if !config_path.is_file() {
        return Err(format!(
            "Configuration file not found: {} (create it before installing the service, e.g. from the example config)",
            config_path.display()
        ));
    }

    let (account_name, account_password) = resolve_service_account(account.as_deref(), password)?;
    let executable_path = std::env::current_exe()
        .map_err(|error| win_error("Unable to resolve current executable path", error))?;

    let service_manager =
        manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;

    match service_manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(_) => {
            return Err(format!(
                "Service '{}' is already installed; uninstall it first",
                SERVICE_NAME
            ))
        }
        Err(error) if is_service_not_found(&error) => {}
        Err(error) => return Err(win_error("Failed to inspect existing service", error)),
    }

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec![
            OsString::from("--service"),
            OsString::from("--config"),
            OsString::from(config_path.as_os_str()),
        ],
        dependencies: vec![ServiceDependency::Service(OsString::from("Tcpip"))],
        account_name,
        account_password,
    };

    let service = service_manager
        .create_service(
            &service_info,
            ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::START
                | ServiceAccess::STOP
                | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|error| win_error("Failed to create Windows service", error))?;

    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|error| win_error("Failed to set service description", error))?;

    configure_failure_actions(&service)?;

    if let Err(error) = register_event_source() {
        eprintln!("Warning: {}", error);
    }

    println!(
        "Service '{}' installed successfully.\n  Configuration: {}\n  Data: {}\n  Logs: {}",
        SERVICE_NAME,
        config_path.display(),
        data_dir.display(),
        logs_dir.display()
    );

    if start_after_install {
        drop(service);
        service_start()?;
    }

    Ok(())
}

fn resolve_service_account(
    account: Option<&str>,
    password: Option<String>,
) -> Result<(Option<OsString>, Option<OsString>), String> {
    match account {
        None => Ok((None, None)),
        Some(name)
            if name.eq_ignore_ascii_case("LocalSystem") || name.eq_ignore_ascii_case("SYSTEM") =>
        {
            Ok((None, None))
        }
        Some(name) if name.eq_ignore_ascii_case("LocalService") => {
            Ok((Some(OsString::from(r"NT AUTHORITY\LocalService")), None))
        }
        Some(name) if name.eq_ignore_ascii_case("NetworkService") => {
            Ok((Some(OsString::from(r"NT AUTHORITY\NetworkService")), None))
        }
        Some(name) => {
            let password = password.ok_or_else(|| {
                format!(
                    "--password is required when installing with custom account '{}'",
                    name
                )
            })?;
            Ok((Some(OsString::from(name)), Some(OsString::from(password))))
        }
    }
}

fn configure_failure_actions(service: &Service) -> Result<(), String> {
    let actions = vec![
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(5),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(30),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(60),
        },
    ];
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(actions),
    };
    service
        .update_failure_actions(failure_actions)
        .map_err(|error| win_error("Failed to configure failure actions", error))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|error| {
            win_error(
                "Failed to enable failure actions on non-crash failures",
                error,
            )
        })?;
    Ok(())
}

fn open_service(access: ServiceAccess) -> Result<Service, String> {
    let service_manager = manager(ServiceManagerAccess::CONNECT)?;
    service_manager
        .open_service(SERVICE_NAME, access)
        .map_err(|error| {
            if is_service_not_found(&error) {
                format!(
                    "Service '{}' is not installed (run 'temsdns service install' first)",
                    SERVICE_NAME
                )
            } else {
                win_error("Failed to open service", error)
            }
        })
}

fn wait_for_state(
    service: &Service,
    expected: ServiceState,
    timeout: Duration,
) -> Result<ServiceStatus, String> {
    let start = Instant::now();
    loop {
        let status = service
            .query_status()
            .map_err(|error| win_error("Failed to query service status", error))?;
        if status.current_state == expected {
            return Ok(status);
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "Timeout waiting for service state {:?} (current state: {:?})",
                expected, status.current_state
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn service_uninstall() -> Result<(), String> {
    let service =
        open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)?;
    let status = service
        .query_status()
        .map_err(|error| win_error("Failed to query service status", error))?;
    if status.current_state != ServiceState::Stopped {
        println!("Stopping service '{}'...", SERVICE_NAME);
        service
            .stop()
            .map_err(|error| win_error("Failed to stop service", error))?;
        wait_for_state(&service, ServiceState::Stopped, SERVICE_WAIT_TIMEOUT)?;
    }

    service
        .delete()
        .map_err(|error| win_error("Failed to delete service", error))?;
    drop(service);

    let service_manager = manager(ServiceManagerAccess::CONNECT)?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        match service_manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Err(error) if is_service_not_found(&error) => break,
            Ok(_) => std::thread::sleep(Duration::from_millis(200)),
            Err(error) => return Err(win_error("Failed to confirm service deletion", error)),
        }
    }

    if let Err(error) = unregister_event_source() {
        eprintln!("Warning: {}", error);
    }

    println!(
        "Service '{}' uninstalled. Configuration, logs and data under {} were kept.",
        SERVICE_NAME,
        crate::service::program_data_dir().display()
    );
    Ok(())
}

fn service_start() -> Result<(), String> {
    let service = open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    let status = service
        .query_status()
        .map_err(|error| win_error("Failed to query service status", error))?;
    if status.current_state == ServiceState::Running {
        println!("Service '{}' is already running.", SERVICE_NAME);
        return Ok(());
    }
    if status.current_state != ServiceState::Stopped {
        let _ = wait_for_state(&service, ServiceState::Stopped, SERVICE_WAIT_TIMEOUT);
    }
    service
        .start::<&str>(&[])
        .map_err(|error| win_error("Failed to start service", error))?;
    let status = wait_for_state(&service, ServiceState::Running, SERVICE_WAIT_TIMEOUT)?;
    println!(
        "Service '{}' started (pid: {}).",
        SERVICE_NAME,
        status
            .process_id
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    );
    Ok(())
}

fn service_stop() -> Result<(), String> {
    let service = open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    let status = service
        .query_status()
        .map_err(|error| win_error("Failed to query service status", error))?;
    if status.current_state == ServiceState::Stopped {
        println!("Service '{}' is already stopped.", SERVICE_NAME);
        return Ok(());
    }
    if status.current_state == ServiceState::StopPending {
        let _ = wait_for_state(&service, ServiceState::Stopped, SERVICE_WAIT_TIMEOUT)?;
        println!("Service '{}' stopped.", SERVICE_NAME);
        return Ok(());
    }
    service
        .stop()
        .map_err(|error| win_error("Failed to stop service", error))?;
    wait_for_state(&service, ServiceState::Stopped, SERVICE_WAIT_TIMEOUT)?;
    println!("Service '{}' stopped.", SERVICE_NAME);
    Ok(())
}

fn service_restart() -> Result<(), String> {
    service_stop()?;
    service_start()
}

fn service_status() -> Result<(), String> {
    let service = open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG)?;
    let status = service
        .query_status()
        .map_err(|error| win_error("Failed to query service status", error))?;
    let config = service
        .query_config()
        .map_err(|error| win_error("Failed to query service configuration", error))?;

    println!("Service:      {}", SERVICE_NAME);
    println!("Display name: {}", config.display_name.to_string_lossy());
    println!("State:        {:?}", status.current_state);
    if let Some(pid) = status.process_id {
        println!("PID:          {}", pid);
    }
    println!("Start type:   {:?}", config.start_type);
    println!("Executable:   {}", config.executable_path.display());
    println!(
        "Account:      {}",
        config
            .account_name
            .as_ref()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "LocalSystem".to_string())
    );
    if !config.dependencies.is_empty() {
        let dependencies: Vec<String> = config
            .dependencies
            .iter()
            .map(|dependency| match dependency {
                ServiceDependency::Service(name) | ServiceDependency::Group(name) => {
                    name.to_string_lossy().into_owned()
                }
            })
            .collect();
        println!("Dependencies: {}", dependencies.join(", "));
    }
    println!(
        "Data dir:     {}",
        crate::service::default_data_dir().display()
    );
    println!(
        "Logs dir:     {}",
        crate::service::default_logs_dir().display()
    );
    Ok(())
}

fn service_reload() -> Result<(), String> {
    let service = open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::USER_DEFINED_CONTROL)?;
    let status = service
        .query_status()
        .map_err(|error| win_error("Failed to query service status", error))?;
    if status.current_state != ServiceState::Running {
        return Err(format!(
            "Service '{}' is not running (state: {:?})",
            SERVICE_NAME, status.current_state
        ));
    }
    service
        .notify(RELOAD_EVENT_CODE)
        .map_err(|error| win_error("Failed to send reload control", error))?;
    println!(
        "Reload control ({}) sent to service '{}'.",
        SERVICE_RELOAD_CONTROL_CODE, SERVICE_NAME
    );
    Ok(())
}
