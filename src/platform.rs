use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::env::AppEnv;
use crate::error::{OpenSplitError, Result};

/// Normalize MSYS/Git Bash paths (`/c/Users/...`) to native Windows paths (`C:\Users\...`)
/// on Windows. On Unix, returns the input unchanged.
pub fn normalize_path_str(raw: &str) -> String {
    #[cfg(windows)]
    {
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() {
            if bytes.len() == 2 {
                let drive = bytes[1].to_ascii_uppercase() as char;
                return format!("{drive}:\\");
            }
            if bytes[2] == b'/' {
                let drive = bytes[1].to_ascii_uppercase() as char;
                let rest = raw[3..].replace('/', "\\");
                return format!("{drive}:\\{rest}");
            }
        }
        raw.to_string()
    }
    #[cfg(not(windows))]
    {
        raw.to_string()
    }
}

pub fn normalize_path(raw: &str) -> PathBuf {
    PathBuf::from(normalize_path_str(raw))
}

#[cfg(windows)]
fn to_posix_path_str(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
    {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = &s[2..];
        return format!("/{drive}{rest}");
    }
    s
}

pub fn build_path_env(bin_path: Option<&Path>) -> OsString {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut entries: Vec<PathBuf> = Vec::new();
    if let Some(bp) = bin_path
        && !bp.as_os_str().is_empty()
    {
        entries.push(bp.to_path_buf());
    }
    for p in std::env::split_paths(&existing) {
        if let Some(bp) = bin_path
            && p == bp
        {
            continue;
        }
        entries.push(p);
    }
    std::env::join_paths(entries).unwrap_or(existing)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(windows)]
fn is_shebang_script(path: &Path) -> bool {
    use std::io::Read;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "exe" | "cmd" | "bat" | "com") {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 2];
    match f.read(&mut buf) {
        Ok(2) => buf == *b"#!",
        _ => false,
    }
}

#[cfg(windows)]
fn find_posix_shell() -> Option<PathBuf> {
    if let Ok(sh_env) = std::env::var("OPENSPLIT_TEST_SH") {
        let p = normalize_path(sh_env.trim());
        if !p.as_os_str().is_empty() && is_executable_file(&p) {
            return Some(p);
        }
    }
    let candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\usr\bin\sh.exe",
    ];
    for c in candidates {
        let p = Path::new(c);
        if is_executable_file(p) {
            return Some(p.to_path_buf());
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in ["sh.exe", "bash.exe"] {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

pub fn find_executable(env: &AppEnv, prog: &str) -> Option<PathBuf> {
    if prog.is_empty() {
        return None;
    }
    let direct = Path::new(prog);
    if prog.contains('/') || prog.contains('\\') {
        #[cfg(windows)]
        {
            if is_executable_file(direct) {
                return Some(direct.to_path_buf());
            }
            for ext in ["exe", "cmd", "bat"] {
                let cand = PathBuf::from(format!("{prog}.{ext}"));
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
            return None;
        }
        #[cfg(not(windows))]
        {
            return is_executable_file(direct).then(|| direct.to_path_buf());
        }
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(bp) = &env.bin_path
        && !bp.as_os_str().is_empty()
    {
        search_dirs.push(bp.clone());
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        search_dirs.extend(std::env::split_paths(&path_var));
    }

    for dir in search_dirs {
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let cand = dir.join(format!("{prog}.{ext}"));
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
            let cand = dir.join(prog);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
        #[cfg(not(windows))]
        {
            let cand = dir.join(prog);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }

    None
}

pub fn command_exists(env: &AppEnv, prog: &str) -> bool {
    find_executable(env, prog).is_some()
}

pub fn build_command(env: &AppEnv, prog: &str, args: &[&str]) -> Result<Command> {
    let path_env = build_path_env(env.bin_path.as_deref());

    #[cfg(windows)]
    {
        if let Some(resolved) = find_executable(env, prog) {
            if is_shebang_script(&resolved) {
                let shell = find_posix_shell().ok_or_else(|| {
                    OpenSplitError::Command {
                        cmd: prog.to_string(),
                        code: None,
                        stderr: "POSIX shell (bash.exe/sh.exe) not found for shebang script"
                            .to_string(),
                    }
                })?;
                let mut cmd = Command::new(shell);
                cmd.arg(to_posix_path_str(&resolved));
                cmd.args(args);
                cmd.env("PATH", &path_env);
                return Ok(cmd);
            }
            let mut cmd = Command::new(resolved);
            cmd.args(args);
            cmd.env("PATH", &path_env);
            return Ok(cmd);
        }
        let mut cmd = Command::new(prog);
        cmd.args(args);
        cmd.env("PATH", &path_env);
        Ok(cmd)
    }

    #[cfg(not(windows))]
    {
        let target = find_executable(env, prog).unwrap_or_else(|| PathBuf::from(prog));
        let mut cmd = Command::new(target);
        cmd.args(args);
        cmd.env("PATH", &path_env);
        Ok(cmd)
    }
}

pub fn run_command_output(env: &AppEnv, prog: &str, args: &[&str]) -> Result<Output> {
    let mut cmd = build_command(env, prog, args)?;
    Ok(cmd.output()?)
}

pub fn run_command_status(env: &AppEnv, prog: &str, args: &[&str]) -> Result<ExitStatus> {
    let mut cmd = build_command(env, prog, args)?;
    Ok(cmd.status()?)
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    #[cfg(unix)]
    {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: `kill(pid, 0)` only probes process existence and delivers no signal.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let Ok(out) = Command::new("tasklist")
            .args(["/FI", &filter, "/FO", "CSV", "/NH"])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let needle = format!(",\"{pid}\",");
        stdout.contains(&needle)
    }
}

pub fn send_signal(pid: u32, sig: i32) -> Result<()> {
    if pid == 0 {
        return Err(OpenSplitError::Validation("PID must be non-zero".to_string()));
    }

    #[cfg(unix)]
    {
        let raw_pid = libc::pid_t::try_from(pid)
            .map_err(|_| OpenSplitError::Validation(format!("PID out of range: {pid}")))?;
        // SAFETY: Caller specifies a validated target PID and POSIX signal number.
        let rc = unsafe { libc::kill(raw_pid, sig as libc::c_int) };
        if rc == 0 {
            Ok(())
        } else {
            Err(OpenSplitError::Io(io::Error::last_os_error()))
        }
    }

    #[cfg(not(unix))]
    {
        if sig == 0 {
            if is_pid_alive(pid) {
                return Ok(());
            }
            return Err(OpenSplitError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Process {pid} not found"),
            )));
        }
        Err(OpenSplitError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "POSIX signals are not supported on this platform",
        )))
    }
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn uptime_secs(env: &AppEnv) -> Option<u64> {
    let path = env.sys_path("/proc/uptime");
    let contents = fs::read_to_string(path).ok()?;
    let first = contents.split_whitespace().next()?;
    let secs = first.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs as u64)
    } else {
        None
    }
}

pub fn set_file_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}
