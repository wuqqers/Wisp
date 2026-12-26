use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::logging::Logger;

/// Çalışan sunucu portunu kalıcı olarak saklar (gizli içermez).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub last_server_port: Option<u16>,
}

impl State {
    pub fn load(path: &Path, logger: &Logger) -> Self {
        match fs::read_to_string(path) {
            Ok(content) => parse(&content),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => {
                logger.warn(format!(
                    "Durum dosyası okunamadı, varsayılan kullanılacak: {error}"
                ));
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut content = String::new();
        if let Some(port) = self.last_server_port {
            content.push_str(&format!("last_server_port={port}\n"));
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content)?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(tmp, path)
    }
}

fn parse(content: &str) -> State {
    let mut state = State::default();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(value) = line.strip_prefix("last_server_port=")
            && let Ok(port) = value.trim().parse::<u16>()
            && port != 0
        {
            state.last_server_port = Some(port);
        }
    }
    state
}

pub fn default_state_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("wisp-state.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip() {
        let state = parse("last_server_port=1224\n");
        assert_eq!(state.last_server_port, Some(1224));
    }

    #[test]
    fn parse_ignores_garbage() {
        let state = parse("#x\nlast_server_port=abc\nlast_server_port=0\n");
        assert_eq!(state.last_server_port, None);
    }
}
