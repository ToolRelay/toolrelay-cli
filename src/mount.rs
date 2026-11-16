//! Mounting a workspace's drive: the command line writes `palimp-drived`'s
//! configuration in service mode (no storage credentials on this computer),
//! keeps a fresh 10-minute token in the mount's token file, and runs the
//! mount in the foreground until Ctrl-C.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::api::{self, MountToken};
use crate::auth;
use crate::env::Environment;
use crate::store;

/// A new token is fetched this long before the current one expires.
const RENEW_BEFORE: u64 = 240;
/// After a failed renewal, try again after this long.
const RETRY: Duration = Duration::from_secs(20);

/// Where `palimp-drived` is: next to this program (as the installer puts
/// it), else on `PATH`.
fn drived() -> Result<PathBuf> {
    let name = if cfg!(windows) {
        "palimp-drived.exe"
    } else {
        "palimp-drived"
    };
    if let Ok(me) = std::env::current_exe()
        && let Some(dir) = me.parent()
        && dir.join(name).is_file()
    {
        return Ok(dir.join(name));
    }
    Ok(PathBuf::from(name))
}

/// The owner and group every file of the mount shows: yours.
fn owner() -> (u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(home) = dirs::home_dir()
            && let Ok(meta) = std::fs::metadata(home)
        {
            return (meta.uid(), meta.gid());
        }
    }
    (0, 0)
}

/// `host:port` of an `https://` endpoint, as the daemon's configuration takes it.
fn endpoint(token: &MountToken) -> Result<String> {
    let url = url::Url::parse(&token.endpoint).context("the drive endpoint")?;
    let host = url.host_str().context("the drive endpoint has no host")?;
    Ok(format!(
        "https://{host}:{}",
        url.port_or_known_default().unwrap_or(443)
    ))
}

/// A TOML string, quoted.
fn quoted(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn config(state: &Path, name: &str, token: &MountToken, token_file: &Path) -> Result<String> {
    let (uid, gid) = owner();
    Ok(format!(
        "# Written by toolrelay drive mount; rewritten on every mount.
[daemon]
state_dir = {state}
endpoint = {endpoint}
committers = []
chunk_cache_gib = 2

[stores.data]
url = \"service://\"

[[mount]]
name = {name}
drive = \"{drive}\"
token_file = {token_file}
uid = {uid}
gid = {gid}
spool_gib = 5
",
        state = quoted(&state.join("drived").display().to_string()),
        endpoint = quoted(&endpoint(token)?),
        name = quoted(name),
        drive = token.drive,
        token_file = quoted(&token_file.display().to_string()),
    ))
}

/// Mounts `workspace` at `dir` and keeps it mounted until Ctrl-C.
pub async fn mount(
    env: &Environment,
    client: &reqwest::Client,
    workspace: Uuid,
    dir: &Path,
    read_only: bool,
) -> Result<()> {
    let dir = std::path::absolute(dir)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    if std::fs::read_dir(&dir)?.next().is_some() {
        bail!("{} is not empty; mount into an empty folder", dir.display());
    }
    let device = store::device_id()?;
    let name = format!("w-{}", &workspace.simple().to_string()[..12]);
    let state = store::home()?.join("mounts").join(&name);
    let token_file = state.join("token");
    let access = auth::access_token(env, client).await?;
    let token = api::mount_token(env, client, &access, workspace, device, !read_only).await?;
    store::write_private(&token_file, token.token.as_bytes())?;
    let config_file = state.join("drived.toml");
    store::write_private(
        &config_file,
        config(&state, &name, &token, &token_file)?.as_bytes(),
    )?;
    let transport = if cfg!(target_os = "linux") {
        "mount"
    } else {
        "nfs"
    };
    eprintln!(
        "Mounting workspace {workspace} at {} ({}). Press Ctrl-C to unmount.",
        dir.display(),
        if token.write {
            "read and write"
        } else {
            "read only"
        }
    );
    let mut child = tokio::process::Command::new(drived()?)
        .arg(transport)
        .arg("--config")
        .arg(&config_file)
        .arg("--name")
        .arg(&name)
        .arg("--mountpoint")
        .arg(&dir)
        .kill_on_drop(false)
        .spawn()
        .context("starting palimp-drived; reinstall the command line if it is missing")?;
    let mut expires_at = token.expires_at;
    loop {
        let wait = expires_at.saturating_sub(store::now() + RENEW_BEFORE);
        tokio::select! {
            status = child.wait() => {
                let status = status?;
                if status.success() { return Ok(()); }
                bail!("the mount ended: {status}");
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("Unmounting; unsent changes are sent first.");
                stop(&mut child).await;
                let status = child.wait().await?;
                if !status.success() {
                    eprintln!("palimp-drived ended with {status}");
                }
                return Ok(());
            }
            () = tokio::time::sleep(Duration::from_secs(wait)) => {
                match renew(env, client, workspace, device, !read_only).await {
                    Ok(next) => {
                        store::write_private(&token_file, next.token.as_bytes())?;
                        expires_at = next.expires_at;
                    }
                    Err(e) => {
                        // Offline or signed out: the mount keeps working from its
                        // journal and catches up when a token can be fetched again.
                        eprintln!("Could not renew the drive token: {e:#}. Trying again.");
                        expires_at = store::now() + RENEW_BEFORE + RETRY.as_secs();
                    }
                }
            }
        }
    }
}

async fn renew(
    env: &Environment,
    client: &reqwest::Client,
    workspace: Uuid,
    device: Uuid,
    write: bool,
) -> Result<MountToken> {
    let access = auth::access_token(env, client).await?;
    api::mount_token(env, client, &access, workspace, device, write).await
}

/// Asks the daemon to stop as SIGTERM does: it drains its journal (up to 30 s)
/// and unmounts.
async fn stop(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let _ = tokio::process::Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .await;
        return;
    }
    let _ = child.start_kill();
}

/// Unmounts `dir` with the system's own tool, for a mount whose command line
/// was closed.
pub fn unmount(dir: &Path) -> Result<()> {
    let status = if cfg!(target_os = "linux") {
        std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(dir)
            .status()
            .or_else(|_| {
                std::process::Command::new("fusermount")
                    .arg("-u")
                    .arg(dir)
                    .status()
            })?
    } else if cfg!(windows) {
        std::process::Command::new("umount")
            .arg("-f")
            .arg(dir)
            .status()?
    } else {
        std::process::Command::new("umount").arg(dir).status()?
    };
    if !status.success() {
        bail!("could not unmount {}", dir.display());
    }
    Ok(())
}
