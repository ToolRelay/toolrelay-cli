//! This computer as a device of a workspace (ToolRelay decision 0035).
//!
//! On the first mount of a workspace, or the first event sent to it, the
//! command line makes an Ed25519 key, enrolls its public half as a device of
//! the signed-in person and grants it the knowledge scope of the mount (read,
//! or read and write) or the scope that sends events. The key and the
//! device's records stay in `devices/<environment>/<workspace>.json`, readable
//! only by you.
//! A drive token is then asked for with a short-lived capability token of the
//! device and a DPoP proof of the key, never with the person's own sign-in.
//!
//! The workspace bounds a device and its grants to a day; the command line
//! renews both in place while it mounts, a lapsed device too. A grant the
//! workspace refuses to renew is made anew. The workspace removes a device a
//! week after its lease ends; the next mount then enrolls a new one. A device
//! the person revoked stays revoked until they sign in again (`toolrelay
//! login`), which revokes this computer's devices and forgets them.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::{self, Later, MountToken};
use crate::auth;
use crate::env::Environment;
use crate::store;

/// The longest the workspace leases a device or a grant.
const LEASE: u64 = 86_400;
/// Room for this computer's clock running ahead of ToolRelay's.
const CLOCK_SLACK: u64 = 600;
/// A device or grant is renewed once it has less than this left.
const RENEW_BELOW: u64 = LEASE / 2;

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// A grant of the device: its key and when it lapses (Unix seconds).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Grant {
    key: Uuid,
    expires_unix: u64,
}

/// What a device has to send events with: a grant for that alone and the last
/// token of it.
#[derive(Default, Serialize, Deserialize)]
pub struct Emitting {
    identity: Uuid,
    grant: Option<Grant>,
    token: Option<String>,
    expires_unix: u64,
}

impl Emitting {
    pub fn token(&self) -> &str {
        self.token.as_deref().unwrap_or_default()
    }
    /// Drops a refused token; the grant is looked at before the next one.
    pub fn refused(&mut self) {
        self.token = None;
        if let Some(grant) = &mut self.grant {
            grant.expires_unix = 0;
        }
    }
    /// Whether `device` can use the token for the time a call takes.
    pub fn usable(&self, device: &Device) -> bool {
        self.token.is_some()
            && self.identity == device.record.identity
            && self.expires_unix > store::now() + 45
    }
}

/// What a device's file holds.
#[derive(Debug, Serialize, Deserialize)]
struct Record {
    /// The Ed25519 private key's 32-byte seed, base64url.
    key: String,
    /// The device's capability identity.
    identity: Uuid,
    version: u64,
    expires_unix: u64,
    read: Option<Grant>,
    write: Option<Grant>,
}

/// ToolRelay's answer with a device's token; `expires_in` is in seconds.
#[derive(Deserialize)]
struct CapabilityToken {
    access_token: String,
    expires_in: u64,
}

/// This computer's device in one workspace.
pub struct Device {
    workspace: Uuid,
    path: PathBuf,
    key: SigningKey,
    record: Record,
}

/// What a mount does with a device or grant, given how the workspace holds it.
#[derive(Debug, PartialEq)]
enum Step {
    /// More than half its lease is left.
    Keep,
    /// Active, with less than half its lease left or lapsed: renew in place.
    Renew,
    /// The workspace no longer has it: make a new one.
    Make,
    /// Revoked or deleted.
    Ended,
}

fn step(found: Option<&api::Lease>, now: u64) -> Step {
    match found {
        None => Step::Make,
        Some(lease) if lease.status != "active" => Step::Ended,
        Some(lease) if lease.expires_unix >= now + RENEW_BELOW => Step::Keep,
        Some(_) => Step::Renew,
    }
}

/// Where `env`'s devices are kept in the command line's directory `home`.
fn dir(home: &Path, env: &Environment) -> PathBuf {
    home.join("devices").join(env.name)
}

/// The files of this computer's devices in `env`, by workspace. Releases
/// before `--env production` kept preview's directly in `devices/`.
fn records(home: &Path, env: &Environment) -> Result<Vec<(Uuid, PathBuf)>> {
    let mut dirs = vec![dir(home, env)];
    if env.name == "preview" {
        dirs.push(home.join("devices"));
    }
    let mut found = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let path = entry?.path();
            let workspace = path.file_stem().and_then(|s| s.to_str());
            if let Some(workspace) = workspace.and_then(|s| s.parse().ok()) {
                found.push((workspace, path));
            }
        }
    }
    Ok(found)
}

/// Revokes every device of this computer in `env` that the signed-in person
/// can revoke, as signing in again does. A device another person enrolled, or
/// one the workspace removed, is left as it is.
pub async fn revoke_all(env: &Environment, client: &reqwest::Client) -> Result<()> {
    let records = records(&store::home()?, env)?;
    if records.is_empty() {
        return Ok(());
    }
    let access = auth::access_token(env, client).await?;
    for (workspace, path) in records {
        let Ok(Some((_, record))) = load(&path) else {
            continue;
        };
        let revoked = async {
            let found =
                api::capability(env, client, &access, workspace, "identity", record.identity)
                    .await?;
            match found {
                Some(lease) if lease.status == "active" => api::change_capability(
                    env,
                    client,
                    &access,
                    workspace,
                    record.identity,
                    lease.version,
                    json!({"action": "revoke_identity"}),
                )
                .await
                .map(drop),
                _ => Ok(()),
            }
        };
        if let Err(e) = revoked.await {
            eprintln!(
                "Could not revoke this computer's earlier device in workspace {workspace}: {e:#}. \
                 It lapses within a day; to end it now, revoke it on the Console's Devices page."
            );
        }
    }
    Ok(())
}

/// Forgets every device of this computer in `env`: the next mount of each
/// workspace enrolls a new one.
pub fn forget_all(env: &Environment) -> Result<()> {
    for (_, path) in records(&store::home()?, env)? {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// A new Ed25519 key.
fn new_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn public_key(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
}

/// Taken by a process that reads, renews or enrolls this computer's devices,
/// so two that start at once enroll one device. Free when it is dropped.
fn lock(home: &Path) -> Result<std::fs::File> {
    let path = home.join("devices.lock");
    let taken = std::fs::create_dir_all(home)
        .and_then(|()| std::fs::File::create(&path))
        .and_then(|file| file.lock().map(|()| file));
    taken.with_context(|| format!("could not lock {}", path.display()))
}

fn unreadable(path: &Path) -> String {
    format!(
        "{} is damaged; run `toolrelay login --env <environment>` to replace this computer's device",
        path.display()
    )
}

fn load(path: &Path) -> Result<Option<(SigningKey, Record)>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
    };
    let record: Record = serde_json::from_slice(&bytes).with_context(|| unreadable(path))?;
    let seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&record.key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| unreadable(path))?;
    Ok(Some((SigningKey::from_bytes(&seed), record)))
}

fn save(path: &Path, record: &Record) -> Result<()> {
    store::write_private(path, &serde_json::to_vec_pretty(record)?)
}

/// This computer's name as the Devices page shows it: the host name, 1 to 100
/// characters without control characters.
pub fn host_name() -> String {
    machine_name(&gethostname::gethostname().to_string_lossy())
}

pub fn machine_name(given: &str) -> String {
    let name: String = given
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect::<String>()
        .trim()
        .to_owned();
    if name.is_empty() {
        "computer".to_owned()
    } else {
        name
    }
}

/// base64url(SHA-256(`value`)).
fn hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

/// A compact JWS of `header` and `claims`, signed with `key` (EdDSA).
fn jws(key: &SigningKey, header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let data = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key.sign(data.as_bytes());
    format!("{data}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

impl Device {
    pub fn workspace(&self) -> Uuid {
        self.workspace
    }

    /// The device of `workspace` as this computer has it, whatever has come of
    /// it since.
    pub fn held(env: &Environment, workspace: Uuid) -> Result<Option<Device>> {
        let path = dir(&store::home()?, env).join(format!("{workspace}.json"));
        Ok(load(&path)?.map(|(key, record)| Device {
            workspace,
            path,
            key,
            record,
        }))
    }

    /// The device of `workspace` on this computer, renewed when less than
    /// half its lease is left, or enrolled (as `name`) when the workspace has
    /// none of this computer's. `access` is the person's sign-in.
    pub async fn open(
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        workspace: Uuid,
        name: &str,
    ) -> Result<Device> {
        let home = store::home()?;
        let path = dir(&home, env).join(format!("{workspace}.json"));
        let _lock = tokio::task::spawn_blocking(move || lock(&home)).await??;
        if let Some(mut device) = Device::held(env, workspace)?
            && device.renew(env, client, access).await?
        {
            return Ok(device);
        }
        let key = new_key();
        let identity = Uuid::new_v4();
        let expires_unix = store::now() + LEASE - CLOCK_SLACK;
        let version = api::change_capability(
            env,
            client,
            access,
            workspace,
            identity,
            0,
            json!({
                "action": "enroll_device",
                "name": name,
                "public_key": public_key(&key),
                "expires_unix": expires_unix,
            }),
        )
        .await
        .context("could not enroll this computer as a device of the workspace")?;
        let record = Record {
            key: URL_SAFE_NO_PAD.encode(key.to_bytes()),
            identity,
            version,
            expires_unix,
            read: None,
            write: None,
        };
        save(&path, &record)?;
        eprintln!("Enrolled this computer as {name:?}, a device of the workspace.");
        Ok(Device {
            workspace,
            path,
            key,
            record,
        })
    }

    /// Extends the device's lease in place when less than half of it is
    /// left, a lapsed one too. `false` when the workspace no longer has the
    /// device; a revoked device is an error.
    async fn renew(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
    ) -> Result<bool> {
        // The workspace's version, not ours: a renewal whose reply was lost
        // has already moved it.
        let found = api::capability(
            env,
            client,
            access,
            self.workspace,
            "identity",
            self.record.identity,
        )
        .await?;
        let Some(current) = found else {
            return Ok(false);
        };
        self.record.version = current.version;
        self.record.expires_unix = current.expires_unix;
        match step(Some(&current), store::now()) {
            Step::Make | Step::Keep => {}
            Step::Ended => bail!(
                "this computer's device was revoked in this workspace; \
                 run `{}` to enroll it again",
                env.login()
            ),
            Step::Renew => {
                let expires_unix = store::now() + LEASE - CLOCK_SLACK;
                self.record.version = api::change_capability(
                    env,
                    client,
                    access,
                    self.workspace,
                    self.record.identity,
                    current.version,
                    json!({"action": "renew_identity", "expires_unix": expires_unix}),
                )
                .await
                .context("could not renew this computer's device")?;
                self.record.expires_unix = expires_unix;
            }
        }
        save(&self.path, &self.record)?;
        Ok(true)
    }

    /// The grant of `scope` for the device: the one `held`, renewed in place to
    /// the device's deadline when less than half a day is left, or a new one
    /// when there is none or the workspace refuses that. A person without that
    /// access is denied.
    async fn grant(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        held: Option<Grant>,
        scope: serde_json::Value,
    ) -> Result<Grant> {
        if self.record.expires_unix < store::now() + RENEW_BELOW
            && !self.renew(env, client, access).await?
        {
            bail!(
                "the workspace no longer has this computer's device; the next try enrolls it again"
            );
        }
        if let Some(grant) = &held
            && grant.expires_unix >= store::now() + RENEW_BELOW
        {
            return Ok(grant.clone());
        }
        let expires_unix = self.record.expires_unix;
        let found = match &held {
            Some(grant) => {
                api::capability(env, client, access, self.workspace, "grant", grant.key).await?
            }
            None => None,
        };
        let kept = match (held, found) {
            (Some(grant), Some(lease)) => match step(Some(&lease), store::now()) {
                Step::Keep => Some(Grant {
                    key: grant.key,
                    expires_unix: lease.expires_unix,
                }),
                Step::Renew => {
                    let renewed = api::change_capability(
                        env,
                        client,
                        access,
                        self.workspace,
                        grant.key,
                        lease.version,
                        json!({"action": "renew_grant", "expires_unix": expires_unix}),
                    )
                    .await;
                    match renewed {
                        Ok(_) => Some(Grant {
                            key: grant.key,
                            expires_unix,
                        }),
                        Err(e) if api::denied(&e) => None,
                        Err(e) => return Err(e),
                    }
                }
                Step::Make | Step::Ended => None,
            },
            _ => None,
        };
        match kept {
            Some(grant) => Ok(grant),
            None => {
                let key = Uuid::new_v4();
                api::change_capability(
                    env,
                    client,
                    access,
                    self.workspace,
                    key,
                    0,
                    json!({
                        "action": "grant",
                        "identity": self.record.identity,
                        "scope": scope,
                        "expires_unix": expires_unix,
                    }),
                )
                .await?;
                Ok(Grant { key, expires_unix })
            }
        }
    }

    /// A DPoP proof of the key for `method` `uri`, bound to `token` when one
    /// is presented, and to the server's `nonce` once it has given one.
    fn proof(&self, method: &str, uri: &str, token: Option<&str>, nonce: Option<&str>) -> String {
        let header = json!({
            "alg": "EdDSA",
            "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": public_key(&self.key)},
        });
        let mut claims = json!({
            "jti": Uuid::new_v4().to_string(),
            "htm": method,
            "htu": uri,
            "iat": store::now(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        if let Some(token) = token {
            claims["ath"] = json!(hash(token));
        }
        jws(&self.key, &header, &claims)
    }

    /// Sends a request `make` builds with a fresh proof, once more with the
    /// server's nonce when it asks for one (`DPoP-Nonce`).
    pub async fn send(
        &self,
        uri: &str,
        token: Option<&str>,
        make: impl Fn(String) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        let reply = api::send(make(self.proof("POST", uri, token, None))).await?;
        let nonce = reply
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match nonce {
            Some(nonce) if reply.status().is_client_error() => {
                api::send(make(self.proof("POST", uri, token, Some(&nonce)))).await
            }
            _ => Ok(reply),
        }
    }

    /// A capability token of the device for `grant`: the person's sign-in
    /// exchanged with a proof of the device's key. It lasts five minutes.
    async fn capability_token(
        &self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        grant: Uuid,
    ) -> Result<CapabilityToken> {
        let resource = api::api(env, &format!("workspaces/{}", self.workspace));
        let uri = format!("{resource}/capability-token");
        let form = [
            ("grant_type", TOKEN_EXCHANGE.to_owned()),
            ("client_id", self.record.identity.to_string()),
            ("scope", grant.to_string()),
            ("resource", resource.clone()),
            ("subject_token", access.to_owned()),
            ("subject_token_type", ACCESS_TOKEN.to_owned()),
        ];
        let reply = self
            .send(&uri, None, |proof| {
                client.post(&uri).header("DPoP", proof).form(&form)
            })
            .await?;
        let status = reply.status();
        let value: serde_json::Value = reply.json().await.unwrap_or_default();
        if !status.is_success() {
            let error = value["error"].as_str().unwrap_or_default();
            if error == "invalid_grant" {
                return Err(api::Denied(format!(
                    "ToolRelay no longer accepts this computer's device or its access to the \
                     workspace; if that stays so, run `{}`, which enrolls it again",
                    env.login()
                ))
                .into());
            }
            return Err(Later(format!(
                "ToolRelay gave this computer's device no token ({}); try again in a minute",
                api::status_line(status, error)
            ))
            .into());
        }
        serde_json::from_value(value).context("could not read the token of this computer's device")
    }

    /// Makes `kept` hold a token to send events with, and the grant it is of.
    pub async fn event_token(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        kept: &mut Emitting,
    ) -> Result<()> {
        let identity = self.record.identity;
        let held = kept.grant.take().filter(|_| kept.identity == identity);
        let scope = json!({"resource": "events", "mode": "emit"});
        let grant = self.grant(env, client, access, held, scope).await?;
        let token = self
            .capability_token(env, client, access, grant.key)
            .await?;
        *kept = Emitting {
            identity,
            grant: Some(grant),
            token: Some(token.access_token),
            expires_unix: store::now() + token.expires_in,
        };
        Ok(())
    }

    /// A drive token for this computer (`createDriveMountToken`), read and
    /// write when `write`, through the device.
    pub async fn mount_token(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        write: bool,
    ) -> Result<MountToken> {
        let (held, mode) = if write {
            (self.record.write.clone(), "write")
        } else {
            (self.record.read.clone(), "read")
        };
        let scope = json!({"resource": "knowledge", "mode": mode});
        let grant = self.grant(env, client, access, held.clone(), scope).await?;
        let key = grant.key;
        // Only a change is written: a new sign-in may have forgotten this
        // device since, and its file must not come back.
        if held.as_ref() != Some(&grant) {
            if write {
                self.record.write = Some(grant);
            } else {
                self.record.read = Some(grant);
            }
            save(&self.path, &self.record)?;
        }
        let token = self.capability_token(env, client, access, key).await?;
        let token = token.access_token;
        let uri = api::api(
            env,
            &format!("workspaces/{}/drive/mount-token", self.workspace),
        );
        let reply = self
            .send(&uri, Some(&token), |proof| {
                client
                    .post(&uri)
                    .header("Authorization", format!("DPoP {token}"))
                    .header("DPoP", proof)
                    .json(&json!({"write": write}))
            })
            .await?;
        if reply.status() == reqwest::StatusCode::NOT_FOUND {
            bail!("ToolRelay {} does not offer drive mounts yet", env.name);
        }
        if !reply.status().is_success() {
            return Err(api::problem(env, reply).await);
        }
        Ok(reply.json().await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_device_key_is_readable_only_by_its_owner() {
        let dir = std::env::temp_dir().join(format!("toolrelay-test-{}", Uuid::new_v4()));
        let path = dir.join("devices").join("w.json");
        let key = new_key();
        let record = Record {
            key: URL_SAFE_NO_PAD.encode(key.to_bytes()),
            identity: Uuid::from_u128(1),
            version: 1,
            expires_unix: 1,
            read: None,
            write: None,
        };
        save(&path, &record).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (loaded, _) = load(&path).unwrap().unwrap();
        assert_eq!(public_key(&loaded), public_key(&key));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preview_finds_the_keys_older_releases_left_in_devices() {
        let home = std::env::temp_dir().join(format!("toolrelay-test-{}", Uuid::new_v4()));
        let preview = crate::env::by_name("preview").unwrap();
        let production = Environment {
            name: "production",
            ..preview.clone()
        };
        let [old, new, other] = [1, 2, 3].map(Uuid::from_u128);
        for (dir, workspace) in [
            (home.join("devices"), old),
            (dir(&home, &preview), new),
            (dir(&home, &production), other),
        ] {
            store::write_private(&dir.join(format!("{workspace}.json")), b"{}").unwrap();
        }
        let workspaces = |env| {
            let mut found: Vec<_> = records(&home, env)
                .unwrap()
                .into_iter()
                .map(|r| r.0)
                .collect();
            found.sort();
            found
        };
        assert_eq!(workspaces(&preview), [old, new]);
        assert_eq!(workspaces(&production), [other]);
        std::fs::remove_dir_all(&home).unwrap();
    }

    fn lease(status: &str, expires_unix: u64) -> api::Lease {
        api::Lease {
            version: 3,
            expires_unix,
            status: status.into(),
        }
    }

    #[test]
    fn a_lapsed_device_or_grant_renews_and_a_removed_one_is_made_anew() {
        let now = 1_000_000;
        assert_eq!(step(None, now), Step::Make);
        assert_eq!(
            step(Some(&lease("active", now - 8 * LEASE)), now),
            Step::Renew
        );
        assert_eq!(step(Some(&lease("active", now + 60)), now), Step::Renew);
        assert_eq!(
            step(Some(&lease("active", now + RENEW_BELOW)), now),
            Step::Keep
        );
        assert_eq!(step(Some(&lease("revoked", now + LEASE)), now), Step::Ended);
    }
}
