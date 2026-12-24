//! `toolrelay export`: asks for an export of the account, a workspace or a
//! drive, waits for it and downloads its archives. A download that broke off
//! goes on where it stopped, also after a new start of the command.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::env::Environment;
use crate::{api, auth};

/// How often a running export is read.
const EVERY: Duration = Duration::from_secs(10);
/// How long a download may stand still before it is begun again.
const STALL: Duration = Duration::from_secs(60);
/// Links used for one file here; ToolRelay gives 5 in all.
const TRIES: u32 = 4;

/// What to export (`startExport`).
pub struct Wanted {
    pub scope: &'static str,
    pub workspace: Option<Uuid>,
    pub computers: bool,
    pub credential_files: bool,
}

#[derive(Debug, Deserialize)]
struct Export {
    id: Uuid,
    scope: String,
    workspace_id: Option<Uuid>,
    /// Set for an export of one folder, which the Console starts.
    folder: Option<serde::de::IgnoredAny>,
    credential_files: bool,
    state: String,
    error: Option<String>,
    created_at: String,
    totals: Totals,
    files: Vec<Archive>,
    computers: Vec<Disk>,
}
#[derive(Debug, Deserialize)]
struct Totals {
    credential_files: u64,
    missing: u64,
}
#[derive(Debug, Deserialize)]
struct Archive {
    number: u32,
    bytes: u64,
    sha256: String,
}
#[derive(Debug, Deserialize)]
struct Disk {
    id: Uuid,
    state: String,
    bytes: Option<u64>,
}

impl Export {
    /// Whether this is what is wanted and can still be had.
    fn answers(&self, wanted: &Wanted) -> bool {
        self.scope == wanted.scope
            && self.workspace_id == wanted.workspace
            && self.folder.is_none()
            && self.credential_files == wanted.credential_files
            && (self.state == "running"
                || self.state == "ready" && self.files.iter().any(|f| f.number == 1))
            && !(wanted.computers && self.computers.is_empty())
    }
}

/// Exports `wanted` into `dir`. An export of the same that is there already
/// is gone on with, unless `again`.
pub async fn run(
    env: &Environment,
    client: &reqwest::Client,
    wanted: &Wanted,
    dir: &Path,
    again: bool,
) -> Result<()> {
    // Only the person reads it: an export may hold credential files.
    let mut folder = std::fs::DirBuilder::new();
    folder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
    folder
        .create(dir)
        .with_context(|| format!("make {}", dir.display()))?;
    let found = match again {
        true => None,
        false => list(env, client)
            .await?
            .into_iter()
            .find(|e| e.answers(wanted)),
    };
    let id = match found {
        Some(export) => {
            eprintln!(
                "Going on with the export of {}.",
                crate::printable(&export.created_at)
            );
            export.id
        }
        None => {
            let body = json!({"scope": wanted.scope, "workspace_id": wanted.workspace,
                "computers": wanted.computers, "credential_files": wanted.credential_files});
            let id = start(env, client, &body).await?;
            eprintln!("Export started. It is made in the background; Ctrl-C and run this again.");
            id
        }
    };
    let mut done = std::collections::HashSet::new();
    loop {
        let export = list(env, client).await?.into_iter().find(|e| e.id == id);
        let export = export.context("the export is gone")?;
        if matches!(export.state.as_str(), "failed" | "cancelled") {
            let why = crate::printable(export.error.as_deref().unwrap_or(&export.state));
            bail!("the export ended: {why}");
        }
        let short = &export.id.simple().to_string()[..8];
        for file in &export.files {
            let name = format!("toolrelay-{short}-{:04}.zip", file.number);
            if done.insert(name.clone()) {
                let path = format!("exports/{id}/files/{}", file.number);
                let is = (file.bytes, Some(file.sha256.as_str()));
                download(&dir.join(&name), is, || link(env, client, &path)).await?;
                println!("{name}");
            }
        }
        for disk in &export.computers {
            // A disk has no checksum: its name keeps the parts of two exports apart.
            let name = format!("toolrelay-{short}-computer-{}.img.zst", disk.id);
            if let ("ready", Some(bytes)) = (disk.state.as_str(), disk.bytes)
                && done.insert(name.clone())
            {
                let path = format!("exports/{id}/computers/{}", disk.id);
                download(&dir.join(&name), (bytes, None), || link(env, client, &path)).await?;
                println!("{name}");
            }
        }
        let waiting = export.computers.iter().any(|d| d.state == "running");
        if export.state == "ready" && !waiting {
            let lost = export.computers.iter().filter(|d| d.state == "failed");
            for disk in lost {
                eprintln!("The disk of computer {} could not be exported.", disk.id);
            }
            let left = export.totals.credential_files;
            if left > 0 {
                eprintln!("Left out: {left} contents of credential files (--credential-files).");
            }
            if export.totals.missing > 0 {
                eprintln!("Could not be given: {} contents.", export.totals.missing);
            }
            eprintln!("Done, in {}.", dir.display());
            return Ok(());
        }
        tokio::time::sleep(EVERY).await;
    }
}

async fn list(env: &Environment, client: &reqwest::Client) -> Result<Vec<Export>> {
    let token = auth::access_token(env, client).await?;
    let request = client.get(api::api(env, "exports")).bearer_auth(token);
    let reply = request.send().await?;
    if !reply.status().is_success() {
        return Err(api::problem(env, reply).await);
    }
    let value: Value = reply.json().await?;
    serde_json::from_value(value["items"].clone()).context("the list of exports")
}

async fn start(env: &Environment, client: &reqwest::Client, body: &Value) -> Result<Uuid> {
    let token = auth::access_token(env, client).await?;
    let reply = client
        .post(api::api(env, "exports"))
        .bearer_auth(token)
        .header("Idempotency-Key", Uuid::new_v4().to_string())
        .json(body)
        .send()
        .await?;
    if !reply.status().is_success() {
        return Err(api::problem(env, reply).await);
    }
    let value: Value = reply.json().await?;
    serde_json::from_value(value["id"].clone()).context("the export")
}

/// The storage link behind `path`: it works for minutes and needs no sign-in,
/// so it is asked for again for every try and never shown.
async fn link(env: &Environment, client: &reqwest::Client, path: &str) -> Result<String> {
    let token = auth::access_token(env, client).await?;
    let direct = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?;
    let request = direct.get(api::api(env, path)).bearer_auth(token);
    let reply = request.send().await?;
    if reply.status() != reqwest::StatusCode::SEE_OTHER {
        return Err(api::problem(env, reply).await);
    }
    let link = reply.headers().get(reqwest::header::LOCATION);
    let link = link.context("no download link")?;
    Ok(link.to_str().context("the download link")?.to_owned())
}

/// Downloads a file of `bytes` with, if known, `sha256` to `to`, by way of
/// `<to>.part`, which a broken download leaves for the next try.
async fn download<F: Future<Output = Result<String>>>(
    to: &Path,
    (bytes, sha256): (u64, Option<&str>),
    link: impl Fn() -> F,
) -> Result<()> {
    if to.metadata().is_ok_and(|m| m.len() == bytes) && right(to, sha256).await? {
        return Ok(());
    }
    let mut part = to.as_os_str().to_owned();
    part.push(".part");
    let part = Path::new(&part);
    for left in (0..TRIES).rev() {
        let have = part.metadata().map_or(0, |m| m.len());
        if have < bytes
            && let Err(error) = take(part, have, &link().await?).await
        {
            if left == 0 {
                return Err(error).with_context(|| format!("download {}", to.display()));
            }
            continue;
        }
        if part.metadata()?.len() == bytes && right(part, sha256).await? {
            return std::fs::rename(part, to).context("name the download");
        }
        if part.metadata()?.len() >= bytes {
            // Not the file: begun anew.
            std::fs::File::create(part)?;
        }
    }
    bail!(
        "the download of {} is not what was exported; run this again",
        to.display()
    )
}

/// Appends what the file at `link` has after `have` to `part`.
async fn take(part: &Path, have: u64, link: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(STALL)
        .build()?;
    let request = client
        .get(link)
        .header(reqwest::header::RANGE, format!("bytes={have}-"));
    // The link is a credential: no error may carry it.
    let mut reply = request.send().await.map_err(reqwest::Error::without_url)?;
    let more = reply.status() == reqwest::StatusCode::PARTIAL_CONTENT;
    ensure!(
        more || reply.status() == reqwest::StatusCode::OK,
        "the storage answered {}",
        reply.status()
    );
    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    // Without a range the whole file comes again.
    let mut file = match more {
        true => options.append(true).open(part).await?,
        false => options.truncate(true).open(part).await?,
    };
    let copied = loop {
        match reply.chunk().await {
            Ok(Some(chunk)) => file.write_all(&chunk).await?,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error.without_url()),
        }
    };
    file.sync_all().await?;
    Ok(copied?)
}

/// Whether the file at `path` has this SHA-256; without one to compare, yes.
async fn right(path: &Path, sha256: Option<&str>) -> Result<bool> {
    let Some(sha256) = sha256 else {
        return Ok(true);
    };
    let mut file = tokio::fs::File::open(path).await?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    let found: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(found == sha256)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A download that breaks off goes on where it stopped, and one that is
    /// not the exported file is not kept.
    #[tokio::test]
    async fn a_broken_download_goes_on() {
        let content: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let sha: String = Sha256::digest(&content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let link = format!("http://{}/file", listener.local_addr().unwrap());
        let served = content.clone();
        let server = tokio::spawn(async move {
            let mut starts = Vec::new();
            // The first answer ends after 40,000 bytes, the second is whole.
            for end in [40_000, served.len()] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut asked = vec![0; 4096];
                let read = stream.read(&mut asked).await.unwrap();
                let asked = String::from_utf8_lossy(&asked[..read]).to_lowercase();
                let from = asked.split("range: bytes=").nth(1).unwrap();
                let from: usize = from.split('-').next().unwrap().parse().unwrap();
                starts.push(from);
                let length = served.len() - from;
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&served[from..end]).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            starts
        });
        let dir = std::env::temp_dir().join(format!("toolrelay-export-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let to = dir.join("a.zip");
        let size = content.len() as u64;
        download(&to, (size, Some(&sha)), || async { Ok(link.clone()) })
            .await
            .unwrap();
        assert_eq!(server.await.unwrap(), [0, 40_000]);
        assert!(std::fs::read(&to).unwrap() == content);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = to.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Whole already: no link is asked for. Changed: it is not the export.
        let never = || async { bail!("asked for a link") };
        download(&to, (size, Some(&sha)), never).await.unwrap();
        std::fs::write(&to, vec![0; content.len()]).unwrap();
        assert!(download(&to, (size, Some(&sha)), never).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
