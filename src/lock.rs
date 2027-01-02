use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::env::{AppEnv, ensure_dir};
use crate::error::{OpenSplitError, Result};
use crate::platform;

#[derive(Debug)]
pub struct LockGuard {
    lock_dir: PathBuf,
    owner_pid: u32,
    released: bool,
}

impl LockGuard {
    pub fn lock_dir(&self) -> &Path {
        &self.lock_dir
    }

    pub fn release(mut self) -> Result<()> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> Result<()> {
        if self.released {
            return Ok(());
        }
        self.released = true;
        if !self.lock_dir.exists() {
            return Ok(());
        }
        let should_remove = match read_pid_file(&self.lock_dir.join("pid")) {
            Some(pid) => pid == self.owner_pid,
            None => true,
        };
        if should_remove {
            match fs::remove_dir_all(&self.lock_dir) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                Err(err) => Err(OpenSplitError::Io(err)),
            }
        } else {
            Ok(())
        }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

pub fn lock_dir_path(env: &AppEnv, name: &str) -> PathBuf {
    env.state_path(&format!("{name}.lock"))
}

/// Acquire an advisory directory-based lock (`<state_dir>/<name>.lock` + `pid` file).
/// Automatically cleans up stale locks whose owner PID is no longer alive.
pub fn acquire_lock(env: &AppEnv, name: &str, timeout_secs: u64) -> Result<LockGuard> {
    ensure_dir(&env.state_dir)?;
    let lock_dir = lock_dir_path(env, name);
    let my_pid = std::process::id();
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        match fs::create_dir(&lock_dir) {
            Ok(()) => {
                let pid_file = lock_dir.join("pid");
                let _ = fs::write(&pid_file, format!("{my_pid}\n"));
                return Ok(LockGuard {
                    lock_dir,
                    owner_pid: my_pid,
                    released: false,
                });
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                if try_clear_stale_lock(&lock_dir) {
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err(OpenSplitError::Lock(format!(
                        "Timed out after {timeout_secs}s waiting for lock '{name}'"
                    )));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                let step = remaining.min(Duration::from_millis(200));
                if !step.is_zero() {
                    thread::sleep(step);
                }
            }
            Err(err) => return Err(OpenSplitError::Io(err)),
        }
    }
}

/// Check whether an advisory lock `<name>` is currently held by a live process.
pub fn is_lock_held(env: &AppEnv, name: &str) -> bool {
    let lock_path = lock_dir_path(env, name);
    if lock_path.is_dir() {
        let pid_path = lock_path.join("pid");
        if pid_path.exists() {
            return match read_pid_file(&pid_path) {
                Some(pid) => platform::is_pid_alive(pid),
                None => false,
            };
        }
        return true;
    }

    if lock_path.is_file() {
        return match read_pid_file(&lock_path) {
            Some(pid) => platform::is_pid_alive(pid),
            None => true,
        };
    }

    false
}

fn try_clear_stale_lock(lock_path: &Path) -> bool {
    if lock_path.is_dir() {
        let pid_path = lock_path.join("pid");
        if let Some(pid) = read_pid_file(&pid_path)
            && !platform::is_pid_alive(pid)
        {
            let _ = fs::remove_dir_all(lock_path);
            return !lock_path.exists();
        }
        return false;
    }

    if lock_path.is_file()
        && let Some(pid) = read_pid_file(lock_path)
        && !platform::is_pid_alive(pid)
    {
        let _ = fs::remove_file(lock_path);
        return !lock_path.exists();
    }

    false
}

fn read_pid_file(path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn make_temp_env(label: &str) -> AppEnv {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_lock_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut env = AppEnv::from_lookup(|_| None);
        env.state_dir = dir;
        env
    }

    #[test]
    fn acquires_and_releases_on_drop() {
        let env = make_temp_env("raii");
        assert!(!is_lock_held(&env, "core"));

        {
            let guard = acquire_lock(&env, "core", 1).expect("acquire lock");
            assert!(guard.lock_dir().is_dir());
            assert!(is_lock_held(&env, "core"));
            assert_eq!(
                read_pid_file(&guard.lock_dir().join("pid")),
                Some(std::process::id())
            );
            // Contention from live process times out cleanly
            let err = acquire_lock(&env, "core", 0).unwrap_err();
            assert!(matches!(err, OpenSplitError::Lock(_)));
        }

        assert!(!is_lock_held(&env, "core"));
        assert!(!lock_dir_path(&env, "core").exists());

        let _ = fs::remove_dir_all(&env.state_dir);
    }

    #[test]
    fn clears_stale_dead_pid_lock() {
        let env = make_temp_env("stale");
        let ldir = lock_dir_path(&env, "geo_update");
        fs::create_dir_all(&ldir).unwrap();
        // PID 99999999 is virtually guaranteed not to exist
        fs::write(ldir.join("pid"), "99999999\n").unwrap();

        assert!(!is_lock_held(&env, "geo_update"));

        let guard = acquire_lock(&env, "geo_update", 0).expect("reclaim stale lock");
        assert!(is_lock_held(&env, "geo_update"));
        guard.release().expect("explicit release");
        assert!(!is_lock_held(&env, "geo_update"));

        let _ = fs::remove_dir_all(&env.state_dir);
    }

    #[test]
    fn supports_legacy_file_lock_check() {
        let env = make_temp_env("legacy");
        let lfile = lock_dir_path(&env, "failover");
        fs::write(&lfile, format!("{}\n", std::process::id())).unwrap();
        assert!(is_lock_held(&env, "failover"));

        fs::write(&lfile, "99999999\n").unwrap();
        assert!(!is_lock_held(&env, "failover"));

        let _ = fs::remove_dir_all(&env.state_dir);
    }
}
