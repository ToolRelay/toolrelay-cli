//! Mounting a workspace's drive: the command line asks for drive tokens as
//! this computer's device of the workspace, writes `palimp-drived`'s
//! configuration, keeps a fresh 10-minute token in the mount's token file and
//! one-hour S3 credentials for this drive alone in its credentials file, and
//! runs the mount in the foreground until Ctrl-C. Content goes straight to
//! and from storage; changes are committed through ToolRelay's drive endpoint.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::api::{self, MountToken, Storage};
use crate::device::Device;
use crate::env::Environment;
use crate::store;

/// A new token is fetched this long before the current one expires.
const RENEW_BEFORE: u64 = 240;
/// After a failed renewal, try again after this long.
const RETRY: Duration = Duration::from_secs(20);

/// How long to wait before renewing a token or credentials that expire at
/// `expires_at`, at `now` (Unix seconds).
fn renew_in(expires_at: u64, now: u64) -> Duration {
    Duration::from_secs(expires_at.saturating_sub(now + RENEW_BEFORE))
}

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

/// The credentials file `palimp-drived` re-reads when it changes.
fn credentials_json(storage: &Storage) -> Vec<u8> {
    serde_json::json!({
        "access_key_id": storage.access_key_id,
        "secret_access_key": storage.secret_access_key,
        "session_token": storage.session_token,
        "expires_at": storage.expires_at,
    })
    .to_string()
    .into_bytes()
}

/// When the earlier of the token and the credentials expires.
fn expiry(token: &MountToken) -> u64 {
    token
        .storage
        .as_ref()
        .map_or(token.expires_at, |s| s.expires_at.min(token.expires_at))
}

fn config(
    state: &Path,
    name: &str,
    token: &MountToken,
    token_file: &Path,
    credentials_file: &Path,
) -> Result<String> {
    let (uid, gid) = owner();
    let storage = token
        .storage
        .as_ref()
        .context("this ToolRelay environment does not offer desktop mounts yet")?;
    Ok(format!(
        "# Written by toolrelay drive mount; rewritten on every mount.
[daemon]
state_dir = {state}
endpoint = {endpoint}
committers = []
chunk_cache_gib = 2

[stores.data]
url = {url}
root = {root}
region = {region}
credentials_file = {credentials_file}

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
        url = quoted(&format!("s3://{}", storage.bucket)),
        root = quoted(&storage.root),
        region = quoted(&storage.region),
        credentials_file = quoted(&credentials_file.display().to_string()),
    ))
}

/// The first drive token: read and write when `write` and the person may
/// edit, else read only.
async fn first_token(
    env: &Environment,
    client: &reqwest::Client,
    device: &mut Device,
    write: bool,
) -> Result<MountToken> {
    if write {
        match device.mount_token(env, client, true).await {
            Err(e) if api::denied(&e) => {}
            other => return other,
        }
    }
    device.mount_token(env, client, false).await
}

/// Mounts `workspace` at `dir` and keeps it mounted until Ctrl-C; `name`
/// names this computer if the mount enrolls it as a device.
pub async fn mount(
    env: &Environment,
    client: &reqwest::Client,
    workspace: Uuid,
    dir: &Path,
    read_only: bool,
    name: &str,
) -> Result<()> {
    let dir = std::path::absolute(dir)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    if std::fs::read_dir(&dir)?.next().is_some() {
        bail!("{} is not empty; mount into an empty folder", dir.display());
    }
    let mut device = Device::open(env, client, workspace, name).await?;
    let name = format!("w-{}", &workspace.simple().to_string()[..12]);
    let state = store::home()?.join("mounts").join(&name);
    let token_file = state.join("token");
    let token = first_token(env, client, &mut device, !read_only).await?;
    let write = token.write;
    let credentials_file = state.join("storage.json");
    let config_file = state.join("drived.toml");
    let text = config(&state, &name, &token, &token_file, &credentials_file)?;
    store::write_private(&token_file, token.token.as_bytes())?;
    if let Some(storage) = &token.storage {
        store::write_private(&credentials_file, &credentials_json(storage))?;
    }
    store::write_private(&config_file, text.as_bytes())?;
    let transport = if cfg!(target_os = "linux") {
        "mount"
    } else {
        "nfs"
    };
    eprintln!(
        "Mounting workspace {workspace} at {} ({}). Press Ctrl-C to unmount.",
        dir.display(),
        if write { "read and write" } else { "read only" }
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
    let mut expires_at = expiry(&token);
    loop {
        let wait = renew_in(expires_at, store::now());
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
            () = tokio::time::sleep(wait) => {
                match device.mount_token(env, client, write).await {
                    Ok(next) => {
                        // Credentials first: a new token never runs ahead of them.
                        if let Some(storage) = &next.storage {
                            store::write_private(&credentials_file, &credentials_json(storage))?;
                        }
                        store::write_private(&token_file, next.token.as_bytes())?;
                        expires_at = expiry(&next);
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn token(storage: bool) -> MountToken {
        MountToken {
            token: "t".into(),
            expires_at: 2_000,
            drive: Uuid::from_u128(1),
            write: true,
            endpoint: "https://drive.preview.toolrelay.ai:7443".into(),
            storage: storage.then(|| Storage {
                bucket: "toolrelay-preview-1-palimp".into(),
                region: "eu-central-1".into(),
                root: "data".into(),
                access_key_id: "AKIA".into(),
                secret_access_key: "s".into(),
                session_token: "st".into(),
                expires_at: 1_500,
            }),
        }
    }

    #[test]
    fn the_daemon_reads_s3_with_the_renewed_credentials_file() {
        let state = Path::new("/state");
        let text = config(
            state,
            "w-1",
            &token(true),
            &state.join("token"),
            &state.join("storage.json"),
        )
        .unwrap();
        assert!(text.contains("url = \"s3://toolrelay-preview-1-palimp\""));
        assert!(text.contains("root = \"data\""));
        assert!(text.contains("region = \"eu-central-1\""));
        assert!(text.contains("credentials_file = \"/state/storage.json\""));
        assert!(text.contains("endpoint = \"https://drive.preview.toolrelay.ai:7443\""));
        assert!(text.contains("committers = []"));
        assert!(!text.contains("service://"));
        // Renewal follows the earlier expiry.
        assert_eq!(expiry(&token(true)), 1_500);
        assert_eq!(expiry(&token(false)), 2_000);
        // Without storage the environment offers no desktop mounts.
        assert!(
            config(
                state,
                "w-1",
                &token(false),
                &state.join("t"),
                &state.join("s")
            )
            .is_err()
        );
        let json: serde_json::Value =
            serde_json::from_slice(&credentials_json(token(true).storage.as_ref().unwrap()))
                .unwrap();
        assert_eq!(json["expires_at"], 1_500);
        assert_eq!(json["session_token"], "st");
    }

    #[test]
    fn tokens_are_renewed_four_minutes_before_they_expire() {
        assert_eq!(renew_in(1_000, 400), Duration::from_secs(360));
        assert_eq!(renew_in(1_000, 760), Duration::ZERO);
        // Already late, or past expiry: renew now.
        assert_eq!(renew_in(1_000, 900), Duration::ZERO);
        assert_eq!(renew_in(1_000, 2_000), Duration::ZERO);
    }
}
