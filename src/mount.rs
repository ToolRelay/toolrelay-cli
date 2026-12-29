//! Mounting a workspace's drive: the command line asks for drive tokens as
//! this computer's device of the workspace, writes `palimp-drived`'s
//! configuration, keeps a fresh 10-minute token in the mount's token file and
//! one-hour S3 credentials for this drive alone in its credentials file, and
//! runs the mount in the foreground until Ctrl-C. Content goes straight to
//! and from storage; changes are committed through ToolRelay's drive endpoint.

use std::collections::BTreeMap;
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{self, Later, MountToken, Storage};
use crate::auth;
use crate::device::Device;
use crate::env::Environment;
use crate::store;

/// A new token is fetched this long before the current one expires.
const RENEW_BEFORE: u64 = 240;
/// The wait after a first failed renewal, doubled after each further one up to
/// [`RETRY_MAX`].
const RETRY: u64 = 5;
const RETRY_MAX: u64 = 300;
/// The clock is looked at this often: a timer stands still while the computer
/// sleeps, but the token expires all the same.
const LOOK_EVERY: u64 = 5;
/// The computer slept when two looks are further apart than this.
const SLEPT: u64 = 15;
/// How long after its end a drive token still opens the files on this computer
/// (ToolRelay decision 0035).
const OFFLINE_GRACE: u64 = 86_400;

/// How long a sign-out waits for a drive to close: its program tries to unmount
/// for 30 s, then sends changes for 30 s.
const CLOSE_WAIT: Duration = Duration::from_secs(120);

/// In a mount's state: the lock held while it is mounted, its folder, and the
/// process ID of its `palimp-drived`.
const LOCK: &str = "mount.lock";
const FOLDER: &str = "mounted-at";
const PID: &str = "daemon.pid";

pub const NOT_MOUNTED: &str = "nothing was mounted";
const UNSENT: &str = "Changes that were not sent yet are kept on this computer; \
                      mount the workspace again to send them.";

/// When a running mount renews its token. Times are Unix seconds.
struct Schedule {
    at: u64,
    /// Whether the last renewal failed.
    failed: bool,
    /// The wait after the next failure.
    retry: u64,
    /// When the clock was last looked at.
    looked: u64,
    /// When the saved sign-in was last written.
    signed_in: Option<SystemTime>,
}

impl Schedule {
    /// Renews what expires at `expires_at`.
    fn new(expires_at: u64, now: u64) -> Schedule {
        Schedule {
            at: expires_at
                .saturating_sub(RENEW_BEFORE)
                .max(now + LOOK_EVERY),
            failed: false,
            retry: RETRY,
            looked: now,
            signed_in: store::signed_in_at(),
        }
    }

    /// Whether to renew at `now`: it is time, somebody signed out, or something
    /// has changed since a failure: the computer woke up, or somebody signed in.
    fn due(&mut self, now: u64, signed_in: Option<SystemTime>) -> bool {
        let slept = now.saturating_sub(self.looked) > SLEPT;
        let new_sign_in = self.signed_in != signed_in;
        (self.looked, self.signed_in) = (now, signed_in);
        if slept {
            self.retry = RETRY;
        }
        signed_in.is_none() || (self.failed && (new_sign_in || slept)) || now >= self.at
    }

    /// The renewal failed: tries again after `asked` seconds, when ToolRelay
    /// gave them, or after a wait that grows, `percent` of it.
    fn failed(&mut self, now: u64, asked: Option<u64>, percent: u64) {
        let wait = (self.retry * percent / 100).max(asked.unwrap_or_default());
        self.at = now + wait;
        self.retry = (self.retry * 2).min(RETRY_MAX);
        // The renewal itself may have written it.
        self.signed_in = store::signed_in_at();
        (self.failed, self.looked) = (true, now);
    }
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
        .context("this ToolRelay environment does not offer drive mounts yet")?;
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
offline_grace_secs = {OFFLINE_GRACE}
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

/// A drive token: read and write when `write` and the person may edit, else
/// read only. When changes may `wait` to be sent, a suspension is an error:
/// with a token to read they would be refused for good.
async fn drive_token(
    env: &Environment,
    client: &reqwest::Client,
    access: &str,
    device: &mut Device,
    write: bool,
    wait: bool,
) -> Result<MountToken> {
    if write {
        match device.mount_token(env, client, access, true).await {
            Err(e) if api::denied(&e) && !(wait && api::suspended(&e)) => {}
            other => return other,
        }
    }
    device.mount_token(env, client, access, false).await
}

/// Where a mount of `workspace` keeps its state: its unsent changes are only
/// ever sent by the person who made them, to the environment they were made in.
fn state_dir(home: &Path, env: &Environment, person: Uuid, name: &str) -> PathBuf {
    home.join("mounts")
        .join(env.name)
        .join(person.to_string())
        .join(name)
}

/// Takes the mount whose state is in `state` for the folder `dir`. It is
/// taken for as long as the returned file, or a copy of it in another
/// process, is open.
fn take(state: &Path, dir: &Path) -> Result<File> {
    std::fs::create_dir_all(state)?;
    let (path, folder) = (state.join(LOCK), state.join(FOLDER));
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("could not open {}", path.display()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            let at = std::fs::read_to_string(&folder).unwrap_or_default();
            bail!(
                "This workspace is already mounted at {at}. Press Ctrl-C there or run \
                 `toolrelay drive unmount {at}` first."
            );
        }
        Err(TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("could not lock {}", path.display()));
        }
    }
    store::write_private(&folder, dir.display().to_string().as_bytes())?;
    // The program of an earlier mount.
    match std::fs::remove_file(state.join(PID)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    Ok(lock)
}

/// The paths in the drive of the changes that ToolRelay has not taken.
#[derive(Default)]
struct Unsent {
    /// Sent by the next mount.
    waiting: Vec<String>,
    /// Refused by ToolRelay: they wait for a `retry` or `discard`.
    parked: Vec<String>,
}

const PARKED: &str = "ToolRelay refused these, and no mount sends them by itself. While the drive \
                      is mounted, write {\"op\": \"retry\", \"path\": \"<path>\"} to .kb/control in \
                      it to send one again, or \"discard\" in place of \"retry\" to drop it";

/// The changes in a mount's state that ToolRelay has not taken, read from `palimp-drived`'s journal. A line this program cannot
/// read counts as one.
fn unsent(state: &Path, name: &str) -> Result<Unsent> {
    #[derive(Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case")]
    enum Line {
        Put {
            seq: u64,
            state: String,
            path: String,
        },
        Gone {
            seq: u64,
        },
    }
    let log = state.join("drived").join(name).join("journal").join("log");
    let text = match std::fs::read(&log) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Unsent::default()),
        Err(e) => return Err(e).with_context(|| format!("could not read {}", log.display())),
    };
    let mut entries = BTreeMap::new();
    let mut found = Unsent::default();
    // A crash can cut off the last line; it was not finished then.
    for line in text.split_inclusive('\n').filter(|l| l.ends_with('\n')) {
        match serde_json::from_str(line) {
            Ok(Line::Put { seq, state, path }) if state != "answered" => {
                entries.insert(seq, (state == "parked", crate::printable(&path)));
            }
            Ok(Line::Put { seq, .. } | Line::Gone { seq }) => {
                entries.remove(&seq);
            }
            Err(_) => found
                .waiting
                .push("(a change this version cannot read)".to_owned()),
        }
    }
    for (parked, path) in entries.into_values() {
        if parked {
            found.parked.push(path);
        } else {
            found.waiting.push(path);
        }
    }
    Ok(found)
}

/// At most 20 of `paths`, one a line.
fn listed(paths: &[String]) -> String {
    let mut text: String = paths.iter().take(20).map(|p| format!("\n  {p}")).collect();
    if paths.len() > 20 {
        text += &format!("\n  and {} more", paths.len() - 20);
    }
    text
}

/// Refuses to mount while the state folder of older versions, which all
/// persons shared, holds unsent changes: nothing says whose they are.
fn refuse_shared_state(home: &Path, state: &Path, name: &str) -> Result<()> {
    let shared = home.join("mounts").join(name);
    let changes = unsent(&shared, name)?;
    if changes.waiting.is_empty() && changes.parked.is_empty() {
        let local = shared.join("drived").join(name).join("local");
        if std::fs::read_dir(&local).is_ok_and(|mut files| files.next().is_some()) {
            eprintln!(
                "Files that .kbignore kept on this computer in earlier mounts are not in this \
                 one; they are in {}.",
                local.display()
            );
        }
        return Ok(());
    }
    let mut text = "nothing was mounted: an earlier version of this program left changes to this \
                    drive unsent, and does not say who made them."
        .to_owned();
    if !changes.waiting.is_empty() {
        text += &format!("\nWaiting to be sent:{}", listed(&changes.waiting));
    }
    if !changes.parked.is_empty() {
        text += &format!("\n{PARKED}:{}", listed(&changes.parked));
    }
    let (shared, own) = (shared.display(), state.display());
    // A move into a folder that exists would hide the changes inside it.
    if state.try_exists()? {
        text += &format!(
            "\nThey are in {shared}. Move that folder aside to mount without them. If you made \
             them and want to send them: rename your own folder {own} to a name that is free, \
             move the old folder to exactly that place, mount, and unmount once they are sent. \
             Then put your own folder back the same way: it may hold changes too."
        );
    } else {
        if let Some(parent) = state.parent() {
            std::fs::create_dir_all(parent)?;
        }
        text += &format!(
            "\nIf you made them, this makes them yours, and the next mount goes on with them:\n  \
             mv '{shared}' '{own}'\n\
             If someone else did, they can do the same after signing in; to mount before that, \
             move the folder aside."
        );
    }
    bail!(text)
}

/// Another person signed in while a mount runs.
#[derive(Debug)]
struct OtherPerson;

impl std::fmt::Display for OtherPerson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another person has signed in on this computer")
    }
}

impl std::error::Error for OtherPerson {}

/// What renews a running mount's token and credentials.
struct Renewal<'a> {
    env: &'a Environment,
    client: &'a reqwest::Client,
    workspace: Uuid,
    /// Who mounted the drive: only their sign-in renews it.
    person: Uuid,
    /// This computer's name if a device is enrolled anew.
    name: &'a str,
    write: bool,
    device: Option<Device>,
    token_file: PathBuf,
    credentials_file: PathBuf,
}

impl Renewal<'_> {
    /// Fetches and keeps the next drive token. A device that is refused is
    /// opened again before that counts: a new sign-in revokes and forgets the
    /// one the mount holds. Another person's sign-in is [`OtherPerson`]; a
    /// suspension of the workspace's payer is [`Later`].
    async fn next(&mut self) -> Result<MountToken> {
        self.renewed().await.map_err(|e| {
            if api::suspended(&e) {
                Later::new("ToolRelay suspended the owner of this workspace").into()
            } else {
                e
            }
        })
    }

    async fn renewed(&mut self) -> Result<MountToken> {
        let access = auth::access_token(self.env, self.client).await?;
        if auth::person(&access)? != self.person {
            return Err(OtherPerson.into());
        }
        let (env, client) = (self.env, self.client);
        if let Some(mut device) = self.device.take() {
            match device.mount_token(env, client, &access, self.write).await {
                Ok(token) => {
                    self.keep(&token)?;
                    self.device = Some(device);
                    return Ok(token);
                }
                Err(e) if api::denied(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let mut device = Device::open(env, client, &access, self.workspace, self.name).await?;
        let token = drive_token(env, client, &access, &mut device, self.write, true).await?;
        self.keep(&token)?;
        self.device = Some(device);
        Ok(token)
    }

    /// Ends the mount's access: the daemon opens nothing without the file.
    fn forget(&self) -> Result<()> {
        match std::fs::remove_file(&self.token_file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("could not delete {}", self.token_file.display()))
            }
            _ => Ok(()),
        }
    }

    /// Writes the files the daemon reads.
    fn keep(&self, token: &MountToken) -> Result<()> {
        // Credentials first: a new token never runs ahead of them.
        if let Some(storage) = &token.storage {
            store::write_private(&self.credentials_file, &credentials_json(storage))?;
        }
        store::write_private(&self.token_file, token.token.as_bytes())
    }
}

/// Mounts `workspace`, called `label` in messages, at `dir` and keeps it
/// mounted until Ctrl-C, an unmount of `dir`, the end of the sign-in or another
/// person's; `name` names this computer if the mount enrolls it as a device.
pub async fn mount(
    env: &Environment,
    client: &reqwest::Client,
    workspace: Uuid,
    label: &str,
    dir: &Path,
    read_only: bool,
    name: &str,
) -> Result<()> {
    let dir = std::path::absolute(dir)?;
    let mut entries = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::read_dir(&dir))
        .with_context(|| {
            format!(
                "nothing was mounted: cannot use {0}; if an earlier mount is still there, \
                 run `toolrelay drive unmount {0}`",
                dir.display()
            )
        })?;
    if entries.next().is_some() {
        bail!(
            "nothing was mounted: {} is not empty; choose an empty folder",
            dir.display()
        );
    }
    let access = auth::access_token(env, client).await.context(NOT_MOUNTED)?;
    let person = auth::person(&access)?;
    let mount_name = format!("w-{}", &workspace.simple().to_string()[..12]);
    let home = store::home()?;
    let state = state_dir(&home, env, person, &mount_name);
    refuse_shared_state(&home, &state, &mount_name)?;
    // Before anything the running mount reads is written.
    let lock = take(&state, &dir)?;
    // A token to read would have them refused.
    let waiting = unsent(&state, &mount_name)?.waiting.len();
    if read_only && waiting > 0 {
        bail!(
            "nothing was mounted: changes to this drive wait on this computer to be sent: \
             {waiting}. Mount it without `--read-only` to send them first."
        );
    }
    let refused = |e: anyhow::Error| {
        if waiting > 0 && api::suspended(&e) {
            anyhow::anyhow!(
                "nothing was mounted: ToolRelay suspended the owner of this workspace, and changes \
                 to this drive wait on this computer: {waiting}. They are kept; mount it again when \
                 the suspension has ended to send them."
            )
        } else {
            e.context(NOT_MOUNTED)
        }
    };
    let mut device = Device::open(env, client, &access, workspace, name)
        .await
        .map_err(refused)?;
    let token = drive_token(env, client, &access, &mut device, !read_only, waiting > 0)
        .await
        .map_err(refused)?;
    let mut renewal = Renewal {
        env,
        client,
        workspace,
        person,
        name,
        write: token.write,
        device: Some(device),
        token_file: state.join("token"),
        credentials_file: state.join("storage.json"),
    };
    let config_file = state.join("drived.toml");
    let text = config(
        &state,
        &mount_name,
        &token,
        &renewal.token_file,
        &renewal.credentials_file,
    )
    .context(NOT_MOUNTED)?;
    renewal.keep(&token)?;
    store::write_private(&config_file, text.as_bytes())?;
    let transport = if cfg!(target_os = "linux") {
        "mount"
    } else {
        "nfs"
    };
    eprintln!(
        "Mounting {label} at {} ({}). Press Ctrl-C to unmount.",
        dir.display(),
        if token.write {
            "read and write"
        } else {
            "read only"
        }
    );
    let mut daemon = tokio::process::Command::new(drived()?);
    // Its own process group: a Ctrl-C reaches it once, from `end`. A second
    // signal ends its wait for the unmount.
    #[cfg(unix)]
    daemon.process_group(0);
    // From before the daemon starts: this command line never ends without it.
    let mut ended = Ended::new()?;
    let mut child = daemon
        .arg(transport)
        .arg("--config")
        .arg(&config_file)
        .arg("--name")
        .arg(&mount_name)
        .arg("--mountpoint")
        .arg(&dir)
        // The daemon reads no input: this keeps the lock while it runs, also
        // when this command line is closed before it.
        .stdin(lock)
        .kill_on_drop(false)
        .spawn()
        .context("nothing was mounted: could not start palimp-drived; if it is missing, install the command line again")?;
    if let Some(pid) = child.id() {
        store::write_private(&state.join(PID), pid.to_string().as_bytes())?;
    }
    // Until when the daemon opens files; the past once access has ended.
    let mut opens_until = token.expires_at + OFFLINE_GRACE;
    let mut writes = token.write;
    let mut schedule = Schedule::new(expiry(&token), store::now());
    loop {
        tokio::select! {
            status = child.wait() => {
                let status = status?;
                // Its folder was unmounted.
                if status.success() { return say_unsent(&state, &mount_name); }
                bail!(
                    "palimp-drived ended ({status}), so the drive does not work. If {0} still \
                     looks mounted, run `toolrelay drive unmount {0}`. {UNSENT}",
                    dir.display()
                );
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("Unmounting; unsent changes are sent first.");
                return end(&mut child, &state, &mount_name).await;
            }
            // Nobody reads what this prints any more. The daemon sends what
            // waits and unmounts by itself.
            () = ended.recv() => {
                stop(&mut child).await;
                return Ok(());
            }
            () = tokio::time::sleep(Duration::from_secs(LOOK_EVERY)) => {
                if !schedule.due(store::now(), store::signed_in_at()) {
                    continue;
                }
                let renewed = renewal.next().await;
                let now = store::now();
                match renewed {
                    Ok(next) => {
                        if schedule.failed {
                            let works = if now < opens_until { "" } else { " The drive works again." };
                            eprintln!("Renewed the drive token.{works}");
                        }
                        if writes && !next.write {
                            eprintln!("You may only read this workspace now; ToolRelay refuses changes you make in the drive.");
                        }
                        writes = next.write;
                        opens_until = next.expires_at + OFFLINE_GRACE;
                        schedule = Schedule::new(expiry(&next), now);
                    }
                    Err(e) if e.is::<OtherPerson>() => {
                        renewal.forget()?;
                        eprintln!(
                            "Another person has signed in on this computer. Unmounting your \
                             drive; unsent changes are sent first, as yours."
                        );
                        end(&mut child, &state, &mount_name).await?;
                        bail!("the drive was unmounted: {e}; run `{}` to mount it again as yourself", env.login());
                    }
                    Err(e) if e.is::<auth::SignInNeeded>() => {
                        eprintln!("Your sign-in has ended. Unmounting your drive; unsent changes are sent first.");
                        // The token goes last: what programs still hold is saved.
                        end(&mut child, &state, &mount_name).await?;
                        renewal.forget()?;
                        bail!("the drive was unmounted: {e}, then mount it again");
                    }
                    Err(e) => {
                        let asked = e.downcast_ref::<Later>().and_then(|l| l.1);
                        schedule.failed(now, asked, rand::random_range(80..=120));
                        if api::denied(&e) {
                            renewal.forget()?;
                            opens_until = 0;
                        }
                        eprintln!(
                            "Could not renew the drive token: {e:#}. The mount keeps trying by itself. {}",
                            lapse(opens_until, now)
                        );
                    }
                }
            }
        }
    }
}

/// What a failed renewal means while the daemon opens files until
/// `opens_until`.
fn lapse(opens_until: u64, now: u64) -> String {
    let hours = opens_until.saturating_sub(now).div_ceil(3_600);
    if hours > 0 {
        format!(
            "Until then, files already on this computer can be read and changed for {hours} more \
             hours; changes are kept and sent later."
        )
    } else {
        "Until then, programs cannot read or write the drive; changes already made are kept and \
         sent later."
            .to_owned()
    }
}

/// Stops the daemon, which sends what it can and unmounts, and says what it
/// could not send. Each further Ctrl-C tells the daemon again, which ends its
/// wait for an unmount that hangs.
async fn end(child: &mut tokio::process::Child, state: &Path, name: &str) -> Result<()> {
    // A sign-out that comes now only waits: a second signal would end the
    // daemon's own wait for the unmount.
    let _ = std::fs::remove_file(state.join(PID));
    let status = loop {
        stop(child).await;
        tokio::select! {
            status = child.wait() => break status?,
            _ = tokio::signal::ctrl_c() => {}
        }
    };
    if !status.success() {
        eprintln!("palimp-drived ended with {status}");
    }
    say_unsent(state, name)
}

/// Says which changes ToolRelay has not taken, now that the mount has ended.
fn say_unsent(state: &Path, name: &str) -> Result<()> {
    let left = unsent(state, name)?;
    if !left.waiting.is_empty() {
        eprintln!(
            "Changes that could not be sent: {}. They are kept on this computer and sent when \
             you, signed in as the same person, mount this workspace again.",
            left.waiting.len()
        );
    }
    if !left.parked.is_empty() {
        eprintln!("{PARKED}:{}", listed(&left.parked));
    }
    Ok(())
}

/// The signals that end this command line: its terminal was closed (SIGHUP), or
/// something stops it (SIGTERM).
#[cfg(unix)]
struct Ended(tokio::signal::unix::Signal, tokio::signal::unix::Signal);
#[cfg(unix)]
impl Ended {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self(
            signal(SignalKind::hangup())?,
            signal(SignalKind::terminate())?,
        ))
    }
    async fn recv(&mut self) {
        tokio::select! {
            _ = self.0.recv() => {}
            _ = self.1.recv() => {}
        }
    }
}
#[cfg(not(unix))]
struct Ended;
#[cfg(not(unix))]
impl Ended {
    fn new() -> std::io::Result<Self> {
        Ok(Self)
    }
    async fn recv(&mut self) {
        std::future::pending().await
    }
}

/// Asks the daemon to stop as SIGTERM does: it drains its journal (up to 30 s)
/// and unmounts.
async fn stop(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        terminate(&pid.to_string()).await;
        return;
    }
    let _ = child.start_kill();
}

#[cfg(unix)]
async fn terminate(pid: &str) {
    let _ = tokio::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid)
        .status()
        .await;
}

/// The folders in `dir`; none when it is not there.
fn folders(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.map(|e| e.path()).filter(|p| p.is_dir()).collect()
}

/// Whether the mount whose state is in `state` is mounted.
fn mounted(state: &Path) -> bool {
    File::open(state.join(LOCK))
        .is_ok_and(|lock| matches!(lock.try_lock(), Err(TryLockError::WouldBlock)))
}

/// Closes every drive this program has mounted, before a sign-out: says which,
/// then what each could not send. A mount whose command line runs sees its
/// program end and ends too.
pub async fn close_all() -> Result<()> {
    let states = folders(&store::home()?.join("mounts"))
        .into_iter()
        .flat_map(|env| folders(&env))
        .flat_map(|person| folders(&person))
        .filter(|state| mounted(state));
    let mut open = Vec::new();
    for state in states {
        let at = std::fs::read_to_string(state.join(FOLDER)).unwrap_or_default();
        eprintln!("Signing out closes the drive at {at}; unsent changes are sent first.");
        let told = tell(&state).await;
        open.push((state, at, told));
    }
    let until = tokio::time::Instant::now() + CLOSE_WAIT;
    for (state, at, mut told) in open {
        while mounted(&state) && tokio::time::Instant::now() < until {
            // A mount that was just starting has its daemon by now.
            told = told || tell(&state).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if mounted(&state) {
            eprintln!(
                "The drive at {at} is still closing. If it stays, close the programs that use it \
                 and run `toolrelay drive unmount {at}`."
            );
        }
        // Without it the drive's program opens nothing.
        let _ = std::fs::remove_file(state.join("token"));
        let name = state.file_name().unwrap_or_default().to_string_lossy();
        if let Err(e) = say_unsent(&state, &name) {
            eprintln!("Could not read which changes to the drive at {at} were not sent: {e:#}");
        }
    }
    Ok(())
}

/// Asks the daemon of the mount in `state` to stop; false while it has none.
async fn tell(state: &Path) -> bool {
    let Ok(pid) = std::fs::read_to_string(state.join(PID)) else {
        return false;
    };
    #[cfg(unix)]
    terminate(&pid).await;
    #[cfg(not(unix))]
    let _ = pid;
    true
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
            })
    } else if cfg!(windows) {
        std::process::Command::new("umount")
            .arg("-f")
            .arg(dir)
            .status()
    } else {
        std::process::Command::new("umount").arg(dir).status()
    }
    .context(
        "could not start the system's unmount tool; on Linux it comes with the fuse3 package",
    )?;
    if !status.success() {
        bail!(
            "could not unmount {}; if a drive is mounted there, close the programs that use it \
             and try again",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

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
        assert!(text.contains("offline_grace_secs = 86400"));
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
    fn a_token_is_renewed_before_it_expires_and_at_once_after_a_sleep() {
        let same = Some(SystemTime::now());
        let new = |expires_at| Schedule {
            signed_in: same,
            ..Schedule::new(expires_at, 1_000)
        };
        let mut schedule = new(1_600);
        assert!(!schedule.due(1_005, same));
        assert!(!schedule.due(1_359, same) && schedule.due(1_360, same));
        // Offline: 5, 10, 20 seconds, then up to 5 minutes, whatever happens
        // to be asked for on top.
        let mut now = 1_360;
        for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
            schedule.failed(now, None, 100);
            assert_eq!(schedule.at, now + wait);
            now += wait;
        }
        schedule.failed(now, Some(900), 100);
        assert_eq!(schedule.at, now + 900);
        // The clock jumps two hours: at once, and from 5 seconds again.
        let woken = now + 7_200;
        assert!(schedule.due(woken, same));
        schedule.failed(woken, None, 100);
        assert_eq!(schedule.at, woken + 5);
        // A token that has not failed waits for nothing but its time.
        assert!(new(1_600).due(8_200, same));
        assert!(!new(9_000).due(8_200, same));
        // A sign-out is seen at the next look.
        assert!(new(9_000).due(1_005, None));
    }

    /// A sign-in of `person`, as `toolrelay login` keeps it.
    fn sign_in(env: &Environment, person: u128) {
        let claims = serde_json::json!({"sub": Uuid::from_u128(person)}).to_string();
        store::save_credentials(&store::Credentials {
            env: env.name.into(),
            access_token: format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims)),
            refresh_token: None,
            expires_at: store::now() + 3_600,
        })
        .unwrap();
    }

    /// A server that gives drive tokens to the one device in the returned
    /// cell, the last one enrolled; each token is due for renewal in a second.
    /// While the other cell holds a code, one to write is refused with it.
    async fn server() -> (Environment, Arc<Mutex<String>>, Arc<Mutex<&'static str>>) {
        let active = Arc::new(Mutex::new(String::new()));
        let refusal = Arc::new(Mutex::new(""));
        let (held, refused) = (active.clone(), refusal.clone());
        let env = crate::fake::serve(move |head, body| {
            let mut active = held.lock().unwrap();
            let path = head.split(' ').nth(1).unwrap();
            if path.contains("/capabilities/identity/") {
                let expires_unix = store::now() + 30 * 86_400;
                let lease = serde_json::json!({
                    "version": 1, "expires_unix": expires_unix, "status": "active",
                });
                let value = serde_json::json!({"value": {"value": lease}});
                (200, value.to_string())
            } else if path.ends_with("/capabilities") {
                let body: serde_json::Value = serde_json::from_str(body).unwrap();
                if body["change"]["action"] == "enroll_device" {
                    *active = body["key"].as_str().unwrap().to_owned();
                }
                (200, r#"{"value":{"version":1}}"#.into())
            } else if path.ends_with("/capability-token") {
                if !active.is_empty() && body.contains(&*active) {
                    (200, r#"{"access_token":"c","expires_in":300}"#.into())
                } else {
                    (400, r#"{"error":"invalid_grant"}"#.into())
                }
            } else {
                assert!(path.ends_with("/drive/mount-token"), "{path}");
                let write = body == r#"{"write":true}"#;
                let code = *refused.lock().unwrap();
                if write && !code.is_empty() {
                    return (403, format!(r#"{{"code":"{code}"}}"#));
                }
                let expires_at = store::now() + RENEW_BEFORE + 1;
                let token = serde_json::json!({
                    "token": format!("of {active}"), "expires_at": expires_at,
                    "drive": Uuid::nil(), "write": write, "endpoint": "https://drive",
                    "storage": {
                        "bucket": "b", "region": "r", "root": "data", "access_key_id": "k",
                        "secret_access_key": "s", "session_token": "t", "expires_at": expires_at,
                    },
                });
                (200, token.to_string())
            }
        })
        .await;
        (env, active, refusal)
    }

    #[tokio::test]
    async fn a_suspension_gives_a_running_mount_no_token_that_parks_its_unsent_changes() {
        let test = "mount::tests::a_suspension_gives_a_running_mount_no_token_that_parks_its_unsent_changes";
        let Some(home) = crate::fake::own_home(test) else {
            return;
        };
        let (env, _, refusal) = server().await;
        let client = reqwest::Client::new();
        let mut renewal = Renewal {
            env: &env,
            client: &client,
            workspace: Uuid::from_u128(7),
            person: Uuid::from_u128(1),
            name: "me",
            write: true,
            device: None,
            token_file: home.join("token"),
            credentials_file: home.join("storage.json"),
        };
        sign_in(&env, 1);
        assert!(renewal.next().await.unwrap().write);
        let kept = || ["token", "storage.json"].map(|f| std::fs::read(home.join(f)).unwrap());
        let before = kept();
        *refusal.lock().unwrap() = "payer_suspended";
        // With the device it holds, and with the one it opens again.
        for _ in 0..2 {
            let error = renewal.next().await.unwrap_err();
            assert!(error.is::<Later>() && !api::denied(&error), "{error:#}");
            assert_eq!(kept(), before);
        }
        *refusal.lock().unwrap() = "";
        assert!(renewal.next().await.unwrap().write);
        // A role that was lowered is another matter.
        *refusal.lock().unwrap() = "authorization_denied";
        assert!(!renewal.next().await.unwrap().write);
    }

    #[tokio::test]
    async fn a_running_mount_goes_on_with_a_new_device_after_a_new_sign_in() {
        let test = "mount::tests::a_running_mount_goes_on_with_a_new_device_after_a_new_sign_in";
        let Some(home) = crate::fake::own_home(test) else {
            return;
        };
        let (env, active, _) = server().await;
        let client = reqwest::Client::new();
        let mut renewal = Renewal {
            env: &env,
            client: &client,
            workspace: Uuid::from_u128(7),
            person: Uuid::from_u128(1),
            name: "me",
            write: true,
            device: None,
            token_file: home.join("token"),
            credentials_file: home.join("storage.json"),
        };
        sign_in(&env, 1);
        assert!(renewal.next().await.is_ok());
        // What `toolrelay login` does to this computer's devices.
        active.lock().unwrap().clear();
        crate::device::forget_all(&env).unwrap();
        assert!(renewal.next().await.is_ok());
        assert!(renewal.next().await.is_ok());
    }

    /// Puts a shell script in the place of `palimp-drived`, which mounts
    /// nothing. It leaves `started` in `home`, then a line in `stopped` for each
    /// signal, and ends a second after the first.
    #[cfg(unix)]
    fn stand_in(home: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let daemon = home.join("bin").join("palimp-drived");
        let script = "#!/bin/sh
trap 'echo >> \"$TOOLRELAY_HOME/stopped\"; left=10' TERM
touch \"$TOOLRELAY_HOME/started\"
left=300
while [ $left -gt 0 ]; do sleep 0.1; left=$((left - 1)); done
[ -e \"$TOOLRELAY_HOME/stopped\" ]
";
        store::write_private(&daemon, script.as_bytes()).unwrap();
        std::fs::set_permissions(&daemon, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    async fn started(home: &Path) {
        while !home.join("started").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_end_of_the_sign_in_closes_the_drive() {
        let test = "mount::tests::the_end_of_the_sign_in_closes_the_drive";
        let Some(home) = crate::fake::own_home(test) else {
            return;
        };
        stand_in(&home);
        let (env, ..) = server().await;
        let client = reqwest::Client::new();
        let (dir, workspace) = (home.join("drive"), Uuid::from_u128(7));
        let token = state_dir(&home, &env, Uuid::from_u128(1), "w-000000000000").join("token");
        for signs_out in [true, false] {
            sign_in(&env, 1);
            let run = mount(&env, &client, workspace, "drive", &dir, false, "me");
            let wait = Duration::from_secs(20);
            let (ended, ()) = tokio::join!(tokio::time::timeout(wait, run), async {
                started(&home).await;
                assert!(token.exists());
                if signs_out {
                    // The mount's command line may still be starting.
                    while !token.with_file_name(PID).exists() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    close_all().await.unwrap();
                    assert!(!mounted(token.parent().unwrap()));
                    auth::logout(&client).await.unwrap();
                } else {
                    // As when the sign-in service says that it has ended.
                    store::forget_credentials().unwrap();
                }
            });
            match ended.unwrap() {
                Ok(()) => assert!(signs_out),
                Err(e) => assert!(
                    !signs_out && e.to_string().contains("not signed in"),
                    "{e:#}"
                ),
            }
            // One signal: a second one would end the wait for the unmount.
            assert_eq!(std::fs::read(home.join("stopped")).unwrap(), b"\n");
            assert!(!token.exists());
            for file in ["started", "stopped"] {
                std::fs::remove_file(home.join(file)).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn nothing_is_mounted_to_read_while_changes_wait() {
        let test = "mount::tests::nothing_is_mounted_to_read_while_changes_wait";
        let Some(home) = crate::fake::own_home(test) else {
            return;
        };
        let (env, _, refusal) = server().await;
        *refusal.lock().unwrap() = "payer_suspended";
        let client = reqwest::Client::new();
        sign_in(&env, 1);
        let name = "w-000000000000";
        let state = state_dir(&home, &env, Uuid::from_u128(1), name);
        let log = state.join("drived").join(name).join("journal/log");
        let waits = "{\"t\":\"put\",\"seq\":1,\"state\":\"unsent\",\"path\":\"/a.md\"}\n";
        store::write_private(&log, waits.as_bytes()).unwrap();
        let (dir, workspace) = (home.join("drive"), Uuid::from_u128(7));
        for (read_only, why) in [(false, "suspended"), (true, "--read-only")] {
            let error = mount(&env, &client, workspace, "drive", &dir, read_only, "me")
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(why) && error.contains(": 1."), "{error}");
            assert!(!state.join("token").exists());
        }
        // Without them a suspended workspace is mounted to read, as ever.
        let access = auth::access_token(&env, &client).await.unwrap();
        let mut device = Device::open(&env, &client, &access, workspace, "me")
            .await
            .unwrap();
        let token = drive_token(&env, &client, &access, &mut device, true, false).await;
        assert!(!token.unwrap().write);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn another_persons_sign_in_ends_the_mount_and_never_gives_it_a_token() {
        let test =
            "mount::tests::another_persons_sign_in_ends_the_mount_and_never_gives_it_a_token";
        let Some(home) = crate::fake::own_home(test) else {
            return;
        };
        stand_in(&home);
        let (env, active, _) = server().await;
        let client = reqwest::Client::new();
        sign_in(&env, 1);
        let (dir, workspace) = (home.join("drive"), Uuid::from_u128(7));
        let run = mount(&env, &client, workspace, "drive", &dir, false, "me");
        let mut first = String::new();
        let (ended, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(20), run), async {
            started(&home).await;
            first.clone_from(&active.lock().unwrap());
            sign_in(&env, 2);
            crate::device::forget_all(&env).unwrap();
        });
        let error = ended.unwrap().unwrap_err().to_string();
        assert!(error.contains("another person has signed in"), "{error}");
        assert!(home.join("stopped").exists());
        assert_eq!(
            *active.lock().unwrap(),
            first,
            "no device of the other person"
        );
        let state = state_dir(&home, &env, Uuid::from_u128(1), "w-000000000000");
        assert!(!state.join("token").exists(), "its access has ended");
    }

    #[cfg(unix)]
    #[test]
    fn a_second_mount_is_refused_while_the_daemon_of_the_first_runs() {
        // Alone in its process: what other tests start would hold the lock too.
        let test = "mount::tests::a_second_mount_is_refused_while_the_daemon_of_the_first_runs";
        let Some(state) = crate::fake::own_home(test) else {
            return;
        };
        let lock = take(&state, Path::new("/first")).unwrap();
        let mut daemon = std::process::Command::new("sleep")
            .arg("60")
            .stdin(lock)
            .spawn()
            .unwrap();
        // This process holds the lock no more; the daemon does.
        let refused = take(&state, Path::new("/second")).unwrap_err().to_string();
        assert!(
            refused.starts_with("This workspace is already mounted at /first."),
            "{refused}"
        );
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        take(&state, Path::new("/second")).unwrap();
    }

    #[test]
    fn unsent_changes_belong_to_one_person_in_one_environment() {
        let env = crate::env::by_name("preview").unwrap();
        let other = Environment {
            name: "production",
            ..env.clone()
        };
        let at = |env, person| state_dir(Path::new("/h"), env, Uuid::from_u128(person), "w-1");
        assert_eq!(at(&env, 1), at(&env, 1));
        assert_ne!(at(&env, 1), at(&env, 2));
        assert_ne!(at(&env, 1), at(&other, 1));
    }

    #[test]
    fn unsent_changes_of_an_older_version_are_named_and_not_taken_over() {
        let home = std::env::temp_dir().join(format!("toolrelay-test-{}", Uuid::new_v4()));
        let log = home.join("mounts/w-1/drived/w-1/journal/log");
        let state = home.join("mounts/preview/p/w-1");
        let sent = r#"{"t":"put","seq":1,"state":"unsent","path":"/sent.md","ops":[]}
{"t":"put","seq":2,"state":"answered","path":"/answered.md"}
{"t":"gone","seq":1}
"#;
        refuse_shared_state(&home, &state, "w-1").unwrap();
        store::write_private(&log, sent.as_bytes()).unwrap();
        refuse_shared_state(&home, &state, "w-1").unwrap();
        let more = r#"{"t":"put","seq":3,"state":"unsent","path":"/waits.md"}
{"t":"put","seq":4,"state":"parked","path":"/refused.md"}
{"t":"put","seq":5,"state":"uns"#;
        store::write_private(&log, format!("{sent}{more}").as_bytes()).unwrap();
        let error = refuse_shared_state(&home, &state, "w-1")
            .unwrap_err()
            .to_string();
        assert!(error.contains(":\n  /waits.md\n"), "{error}");
        assert!(error.contains(":\n  /refused.md\n"), "{error}");
        assert!(error.contains("\n  mv '"), "{error}");
        // Into a folder that exists, `mv` would nest the old one, unseen.
        std::fs::create_dir_all(&state).unwrap();
        let error = refuse_shared_state(&home, &state, "w-1")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("mv '"), "{error}");
        std::fs::remove_dir_all(&home).unwrap();
    }
}
