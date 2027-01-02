use std::fmt;
use std::io;

#[derive(Debug)]
pub enum OpenSplitError {
    Io(io::Error),
    Uci(String),
    Validation(String),
    Network(String),
    Command {
        cmd: String,
        code: Option<i32>,
        stderr: String,
    },
    Lock(String),
    Json(serde_json::Error),
    Exit {
        code: i32,
        message: String,
    },
}

pub type Result<T> = std::result::Result<T, OpenSplitError>;

impl OpenSplitError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exit { code, .. } => *code,
            Self::Command { code: Some(c), .. } if *c != 0 => *c,
            _ => 1,
        }
    }
}

impl fmt::Display for OpenSplitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Uci(msg) => write!(f, "UCI error: {msg}"),
            Self::Validation(msg) => write!(f, "Validation error: {msg}"),
            Self::Network(msg) => write!(f, "Network error: {msg}"),
            Self::Command { cmd, code, stderr } => {
                let code_str = code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string());
                if stderr.trim().is_empty() {
                    write!(f, "Command '{cmd}' failed with exit {code_str}")
                } else {
                    write!(f, "Command '{cmd}' failed ({code_str}): {}", stderr.trim())
                }
            }
            Self::Lock(msg) => write!(f, "Lock error: {msg}"),
            Self::Json(err) => write!(f, "JSON error: {err}"),
            Self::Exit { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for OpenSplitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for OpenSplitError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for OpenSplitError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
