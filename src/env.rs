use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{OpenSplitError, Result};
use crate::platform;

pub const DEFAULT_STATE_DIR: &str = "/var/run/opensplit";
pub const DEFAULT_GEO_DIR: &str = "/etc/opensplit/geo";
pub const DEFAULT_UCI_CONF_DIR: &str = "/etc/config";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct AppEnv {
    pub state_dir: PathBuf,
    pub geo_dir: PathBuf,
    pub geo_dir_from_env: bool,
    pub sys_root: Option<PathBuf>,
    pub uci_conf_dir: PathBuf,
    pub dnsmasq_dir: Option<PathBuf>,
    pub dnsmasq_reload_cmd: Option<String>,
    pub bin_path: Option<PathBuf>,
    pub dry_run: bool,
    pub log_level: String,
    pub log_stderr: bool,
    pub no_syslog: bool,
    pub geo_timeout: u64,
    pub geo_retries: u32,
    pub geo_retry_delay: u64,
    pub acct_poll_interval: u64,
    pub cfg_refresh_interval: u64,
    pub nss_refresh_interval: u64,
    pub auto_v6_probe: bool,
}

impl AppEnv {
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_map(map: &BTreeMap<String, String>) -> Self {
        Self::from_lookup(|k| map.get(k).cloned())
    }

    pub fn from_lookup<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let get_non_empty = |k: &str| -> Option<String> {
            get(k).and_then(|v| {
                let t = v.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            })
        };

        let state_dir = PathBuf::from(platform::normalize_path_str(
            &get_non_empty("OPENSPLIT_STATE_DIR").unwrap_or_else(|| DEFAULT_STATE_DIR.to_string()),
        ));

        let (geo_dir, geo_dir_from_env) = match get_non_empty("OPENSPLIT_GEO_DIR") {
            Some(v) => (PathBuf::from(platform::normalize_path_str(&v)), true),
            None => (PathBuf::from(DEFAULT_GEO_DIR), false),
        };

        let sys_root = match get_non_empty("OPENSPLIT_SYS_ROOT") {
            None => None,
            Some(raw) => {
                if raw == "/" {
                    None
                } else {
                    let norm = platform::normalize_path_str(&raw);
                    let trimmed = norm.trim_end_matches(['/', '\\']);
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(trimmed))
                    }
                }
            }
        };

        let uci_conf_dir = PathBuf::from(platform::normalize_path_str(
            &get_non_empty("OPENSPLIT_UCI_CONF_DIR")
                .or_else(|| get_non_empty("UCI_CONFIG_DIR"))
                .unwrap_or_else(|| DEFAULT_UCI_CONF_DIR.to_string()),
        ));

        let dnsmasq_dir =
            get_non_empty("OPENSPLIT_DNSMASQ_DIR").map(|v| PathBuf::from(platform::normalize_path_str(&v)));

        let dnsmasq_reload_cmd = get_non_empty("OPENSPLIT_DNSMASQ_RELOAD_CMD");

        let bin_path =
            get_non_empty("OPENSPLIT_BIN_PATH").map(|v| PathBuf::from(platform::normalize_path_str(&v)));

        let dry_run = parse_env_bool(get_non_empty("OPENSPLIT_DRY_RUN").as_deref(), false);

        let log_level = get_non_empty("OPENSPLIT_LOG_LEVEL")
            .unwrap_or_else(|| "info".to_string())
            .to_ascii_lowercase();

        let log_stderr = match get_non_empty("OPENSPLIT_LOG_STDERR").as_deref() {
            Some("0") | Some("false") | Some("FALSE") | Some("no") | Some("off") => false,
            _ => true,
        };

        let no_syslog = parse_env_bool(get_non_empty("OPENSPLIT_NO_SYSLOG").as_deref(), false);

        let geo_timeout = parse_env_u64(get_non_empty("OPENSPLIT_GEO_TIMEOUT").as_deref(), 30).max(1);
        let geo_retries = parse_env_u32(get_non_empty("OPENSPLIT_GEO_RETRIES").as_deref(), 3).max(1);
        let geo_retry_delay = parse_env_u64(get_non_empty("OPENSPLIT_GEO_RETRY_DELAY").as_deref(), 1);
        let acct_poll_interval =
            parse_env_u64(get_non_empty("OPENSPLIT_ACCT_POLL_INTERVAL").as_deref(), 30).max(1);
        let cfg_refresh_interval =
            parse_env_u64(get_non_empty("OPENSPLIT_CFG_REFRESH_INTERVAL").as_deref(), 60).max(1);
        let nss_refresh_interval =
            parse_env_u64(get_non_empty("OPENSPLIT_NSS_REFRESH_INTERVAL").as_deref(), 60).max(1);
        let auto_v6_probe = parse_env_bool(get_non_empty("OPENSPLIT_AUTO_V6_PROBE").as_deref(), false);

        Self {
            state_dir,
            geo_dir,
            geo_dir_from_env,
            sys_root,
            uci_conf_dir,
            dnsmasq_dir,
            dnsmasq_reload_cmd,
            bin_path,
            dry_run,
            log_level,
            log_stderr,
            no_syslog,
            geo_timeout,
            geo_retries,
            geo_retry_delay,
            acct_poll_interval,
            cfg_refresh_interval,
            nss_refresh_interval,
            auto_v6_probe,
        }
    }

    /// Resolve effective geo_dir respecting precedence:
    /// explicit non-empty `OPENSPLIT_GEO_DIR` > valid UCI `opensplit.main.geo_dir` > `/etc/opensplit/geo`.
    pub fn resolve_geo_dir(&self, uci_geo_dir: Option<&str>) -> PathBuf {
        if self.geo_dir_from_env {
            return self.geo_dir.clone();
        }
        if let Some(cfg) = uci_geo_dir {
            let trimmed = cfg.trim();
            if !trimmed.is_empty() && is_valid_geo_dir(trimmed) {
                let stripped = trimmed.trim_end_matches('/');
                return PathBuf::from(platform::normalize_path_str(stripped));
            }
        }
        PathBuf::from(DEFAULT_GEO_DIR)
    }

    /// Mutate `geo_dir` from UCI when `OPENSPLIT_GEO_DIR` was not explicitly set in env.
    pub fn apply_uci_geo_dir(&mut self, uci_geo_dir: Option<&str>) -> bool {
        if self.geo_dir_from_env {
            return true;
        }
        if let Some(cfg) = uci_geo_dir {
            let trimmed = cfg.trim();
            if !trimmed.is_empty() {
                if is_valid_geo_dir(trimmed) {
                    let stripped = trimmed.trim_end_matches('/');
                    self.geo_dir = PathBuf::from(platform::normalize_path_str(stripped));
                    return true;
                }
                self.geo_dir = PathBuf::from(DEFAULT_GEO_DIR);
                return false;
            }
        }
        self.geo_dir = PathBuf::from(DEFAULT_GEO_DIR);
        true
    }

    pub fn has_sys_root(&self) -> bool {
        self.sys_root.is_some()
    }

    pub fn sys_path(&self, abs_or_rel: &str) -> PathBuf {
        let rel = abs_or_rel.trim_start_matches(['/', '\\']);
        match &self.sys_root {
            Some(root) => {
                if rel.is_empty() {
                    root.clone()
                } else {
                    root.join(rel)
                }
            }
            None => PathBuf::from("/").join(rel),
        }
    }

    pub fn state_path(&self, rel: &str) -> PathBuf {
        self.state_dir.join(rel.trim_start_matches(['/', '\\']))
    }

    pub fn geo_path(&self, rel: &str) -> PathBuf {
        self.geo_dir.join(rel.trim_start_matches(['/', '\\']))
    }

    pub fn uci_path(&self, pkg: &str) -> PathBuf {
        self.uci_conf_dir.join(pkg)
    }
}

pub fn ensure_dir(path: &Path) -> Result<()> {
    if !path.as_os_str().is_empty() && !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

pub fn atomic_write(dest: &Path, content: &[u8]) -> Result<()> {
    atomic_write_internal(dest, content, None)
}

pub fn atomic_write_mode(dest: &Path, content: &[u8], mode: u32) -> Result<()> {
    atomic_write_internal(dest, content, Some(mode))
}

fn atomic_write_internal(dest: &Path, content: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        OpenSplitError::Validation(format!("Invalid destination path '{}'", dest.display()))
    })?;
    if !parent.as_os_str().is_empty() {
        ensure_dir(parent)?;
    }

    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("opensplit");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.tmp.{pid}.{seq}"));

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(content)?;
        file.flush()?;
        if let Some(m) = mode {
            platform::set_file_mode(&tmp_path, m)?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OpenSplitError::Io(err));
    }

    Ok(())
}

/// Validate absolute directory path for persistent GeoIP/GeoSite storage.
pub fn is_valid_geo_dir(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 || !raw.starts_with('/') {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
    {
        return false;
    }
    if raw.split('/').any(|seg| seg == "..") {
        return false;
    }
    let stripped = raw.trim_end_matches('/');
    !stripped.is_empty()
}

fn parse_env_bool(val: Option<&str>, default: bool) -> bool {
    match val {
        Some(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        None => default,
    }
}

fn parse_env_u64(val: Option<&str>, default: u64) -> u64 {
    val.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_env_u32(val: Option<&str>, default: u32) -> u32 {
    val.and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
}
