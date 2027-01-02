use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{OnceLock, RwLock};

use crate::env::AppEnv;
use crate::platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "1" => Self::Error,
            "warn" | "warning" | "2" => Self::Warn,
            "info" | "3" => Self::Info,
            "debug" | "4" => Self::Debug,
            _ => Self::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    pub fn syslog_priority(self) -> &'static str {
        match self {
            Self::Error => "daemon.err",
            Self::Warn => "daemon.warn",
            Self::Info => "daemon.info",
            Self::Debug => "daemon.debug",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub level: LogLevel,
    pub stderr: bool,
    pub no_syslog: bool,
    pub bin_path: Option<PathBuf>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            stderr: true,
            no_syslog: false,
            bin_path: None,
        }
    }
}

impl From<&AppEnv> for LogConfig {
    fn from(env: &AppEnv) -> Self {
        Self {
            level: LogLevel::parse(&env.log_level),
            stderr: env.log_stderr,
            no_syslog: env.no_syslog,
            bin_path: env.bin_path.clone(),
        }
    }
}

static GLOBAL_LOG: OnceLock<RwLock<LogConfig>> = OnceLock::new();

fn global_lock() -> &'static RwLock<LogConfig> {
    GLOBAL_LOG.get_or_init(|| RwLock::new(LogConfig::from(&AppEnv::from_env())))
}

pub fn init_from_env(env: &AppEnv) {
    if let Ok(mut guard) = global_lock().write() {
        *guard = LogConfig::from(env);
    }
}

pub fn set_level(level: LogLevel) {
    if let Ok(mut guard) = global_lock().write() {
        guard.level = level;
    }
}

pub fn set_level_str(raw: &str) {
    set_level(LogLevel::parse(raw));
}

pub fn set_stderr(enabled: bool) {
    if let Ok(mut guard) = global_lock().write() {
        guard.stderr = enabled;
    }
}

pub fn set_no_syslog(disabled: bool) {
    if let Ok(mut guard) = global_lock().write() {
        guard.no_syslog = disabled;
    }
}

pub fn current_config() -> LogConfig {
    global_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn format_log_line(level: LogLevel, msg: &str) -> String {
    format!("[opensplit][{}] {msg}", level.as_str())
}

pub fn log_with_config(cfg: &LogConfig, level: LogLevel, msg: &str, stderr_sink: Option<&mut dyn Write>) {
    if level > cfg.level {
        return;
    }

    if !cfg.no_syslog {
        let mut temp_env = AppEnv::from_lookup(|_| None);
        temp_env.bin_path = cfg.bin_path.clone();
        if platform::command_exists(&temp_env, "logger")
            && let Ok(mut cmd) = platform::build_command(
                &temp_env,
                "logger",
                &["-t", "opensplit", "-p", level.syslog_priority(), "--", msg],
            )
        {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    if cfg.stderr {
        let line = format_log_line(level, msg);
        if let Some(sink) = stderr_sink {
            let _ = writeln!(sink, "{line}");
        } else {
            let stderr = std::io::stderr();
            let mut locked = stderr.lock();
            let _ = writeln!(locked, "{line}");
        }
    }
}

pub fn log(level: LogLevel, msg: &str) {
    let cfg = current_config();
    log_with_config(&cfg, level, msg, None);
}

pub fn error(msg: &str) {
    log(LogLevel::Error, msg);
}

pub fn warn(msg: &str) {
    log(LogLevel::Warn, msg);
}

pub fn info(msg: &str) {
    log(LogLevel::Info, msg);
}

pub fn debug(msg: &str) {
    log(LogLevel::Debug, msg);
}
