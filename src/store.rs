//! What the command line keeps on this computer, in its own directory:
//! the sign-in (`credentials.json`, readable only by you), this computer's
//! device ID, and each mount's state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `~/.config/toolrelay` (Linux), `~/Library/Application Support/toolrelay`
/// (macOS), `%APPDATA%\toolrelay` (Windows); `TOOLRELAY_HOME` overrides it.
pub fn home() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TOOLRELAY_HOME") {
        return Ok(PathBuf::from(dir));
    }
    Ok(dirs::config_dir()
        .context("no configuration directory on this system")?
        .join("toolrelay"))
}

/// A signed-in session with one environment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credentials {
    pub env: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds.
    pub expires_at: u64,
}

/// Writes `bytes` to `path` readable only by its owner, replacing it whole.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("a file needs a directory")?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub fn load_credentials() -> Result<Option<Credentials>> {
    let path = home()?.join("credentials.json");
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("credentials.json")?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

pub fn save_credentials(credentials: &Credentials) -> Result<()> {
    write_private(
        &home()?.join("credentials.json"),
        &serde_json::to_vec_pretty(credentials)?,
    )
}

pub fn forget_credentials() -> Result<()> {
    match std::fs::remove_file(home()?.join("credentials.json")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// This computer's device ID, made once. Changes from here show in a
/// workspace's change log as made `via device:<id>`.
pub fn device_id() -> Result<Uuid> {
    let path = home()?.join("device");
    if let Ok(text) = std::fs::read_to_string(&path)
        && let Ok(id) = text.trim().parse()
    {
        return Ok(id);
    }
    let id = Uuid::new_v4();
    write_private(&path, id.to_string().as_bytes())?;
    Ok(id)
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
