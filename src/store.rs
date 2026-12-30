//! What the command line keeps on this computer, in its own directory:
//! the sign-in (`credentials.json`, readable only by you), this computer's
//! device in each workspace (`devices/`), its leave to send events there
//! (`events/`), and each mount's state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// `~/.config/toolrelay` (Linux), `~/Library/Application Support/toolrelay`
/// (macOS), `%APPDATA%\toolrelay` (Windows); `TOOLRELAY_HOME` overrides it.
pub fn home() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TOOLRELAY_HOME") {
        return Ok(PathBuf::from(dir));
    }
    Ok(dirs::config_dir()
        .context("no configuration directory on this system; set TOOLRELAY_HOME to a folder")?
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
            .with_context(|| format!("could not write {}", tmp.display()))?;
        // `mode` counts only for a new file, not for one a broken-off write left.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("could not write {}", path.display()))?;
    Ok(())
}

/// Waits for the file `name` of the program's directory and takes it from every
/// other process and task that asks for it. Free when it is dropped.
pub async fn lock(name: &str) -> Result<std::fs::File> {
    let path = home()?.join(name);
    let shown = path.display().to_string();
    let taken = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(path.parent().unwrap_or(&path))?;
        let file = std::fs::File::create(&path)?;
        file.lock().map(|()| file)
    });
    taken
        .await?
        .with_context(|| format!("could not lock {shown}"))
}

/// Held from reading the sign-in to writing or forgetting it: a renewal that
/// waits for its answer would else undo a sign-in or a sign-out meanwhile.
pub async fn lock_credentials() -> Result<std::fs::File> {
    lock("credentials.lock").await
}

pub fn load_credentials() -> Result<Option<Credentials>> {
    let path = home()?.join("credentials.json");
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "{} is damaged; run `toolrelay login --env <environment>` to replace it",
                path.display()
            )
        })?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
    }
}

/// When the saved sign-in was last written; `None` without one.
pub fn signed_in_at() -> Option<std::time::SystemTime> {
    let saved = home().ok()?.join("credentials.json");
    saved.metadata().and_then(|m| m.modified()).ok()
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

/// Unix seconds now.
pub fn now() -> u64 {
    now_ms() / 1_000
}

/// Unix milliseconds now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_leftover_temporary_file_does_not_open_a_private_one_to_others() {
        let dir = std::env::temp_dir().join(format!("toolrelay-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let leftover = dir.join("credentials.tmp");
        std::fs::write(&leftover, "old").unwrap();
        std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = dir.join("credentials.json");
        write_private(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
