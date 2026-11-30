//! This computer as a device of a workspace (ToolRelay decision 0035).
//!
//! On the first mount of a workspace the command line makes an Ed25519 key,
//! enrolls its public half as a device of the signed-in person and grants it
//! the knowledge scope of the mount (read, or read and write). The key and the
//! device's records stay in `devices/<workspace>.json`, readable only by you.
//! A drive token is then asked for with a short-lived capability token of the
//! device and a DPoP proof of the key, never with the person's own sign-in.
//!
//! The workspace bounds a device and its grants to a day; the command line
//! renews the device and makes a fresh grant while it mounts. A device the
//! person revoked stays revoked until they sign in again (`toolrelay login`).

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

use crate::api::{self, MountToken};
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
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Grant {
    key: Uuid,
    expires_unix: u64,
}

/// What `devices/<workspace>.json` holds.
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

/// This computer's device in one workspace.
pub struct Device {
    workspace: Uuid,
    path: PathBuf,
    key: SigningKey,
    record: Record,
}

/// `devices/` in the command line's directory.
fn dir() -> Result<PathBuf> {
    Ok(store::home()?.join("devices"))
}

/// Forgets every device of this computer, as signing in again does: the
/// next mount of each workspace enrolls a new one.
pub fn forget_all() -> Result<()> {
    match std::fs::remove_dir_all(dir()?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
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

fn load(path: &Path) -> Result<Option<(SigningKey, Record)>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let record: Record =
        serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))?;
    let seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&record.key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("the device key in {}", path.display()))?;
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
    /// The device of `workspace` on this computer, enrolled (as `name`) on
    /// its first mount and renewed when it has less than half a day left.
    pub async fn open(
        env: &Environment,
        client: &reqwest::Client,
        workspace: Uuid,
        name: &str,
    ) -> Result<Device> {
        let path = dir()?.join(format!("{workspace}.json"));
        let access = auth::access_token(env, client).await?;
        if let Some((key, mut record)) = load(&path)? {
            let found = api::identity(env, client, &access, workspace, record.identity).await;
            let identity = match found {
                Ok(Some(identity)) if identity.status == "active" => identity,
                Ok(_) => bail!(
                    "this computer's device was revoked in this workspace; \
                     run `toolrelay login` to enroll it again"
                ),
                Err(e) if api::denied(&e) => bail!(
                    "this computer's device is no longer yours in this workspace; \
                     run `toolrelay login` to enroll it again"
                ),
                Err(e) => return Err(e),
            };
            if identity.expires_unix > store::now() + 60 {
                record.version = identity.version;
                record.expires_unix = identity.expires_unix;
                let mut device = Device {
                    workspace,
                    path,
                    key,
                    record,
                };
                device.renew(env, client, &access).await?;
                return Ok(device);
            }
            // Lapsed: it can no longer be renewed. Remove it and enroll anew.
            let _ = api::change_capability(
                env,
                client,
                &access,
                workspace,
                record.identity,
                identity.version,
                json!({"action": "delete_identity"}),
            )
            .await;
        }
        let key = new_key();
        let identity = Uuid::new_v4();
        let expires_unix = store::now() + LEASE - CLOCK_SLACK;
        let version = api::change_capability(
            env,
            client,
            &access,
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
        .context("enrolling this computer as a device of the workspace")?;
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

    /// Extends the device's lease when less than half of it is left. A
    /// revoked device stays revoked: this never enrolls a new one.
    async fn renew(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
    ) -> Result<()> {
        if self.record.expires_unix >= store::now() + RENEW_BELOW {
            return Ok(());
        }
        // The workspace's version, not ours: a renewal whose reply was lost
        // has already moved it.
        let current = api::identity(env, client, access, self.workspace, self.record.identity)
            .await?
            .context("this computer's device is gone from the workspace")?;
        self.record.version = current.version;
        self.record.expires_unix = current.expires_unix;
        if current.expires_unix >= store::now() + RENEW_BELOW {
            return save(&self.path, &self.record);
        }
        let expires_unix = store::now() + LEASE - CLOCK_SLACK;
        self.record.version = api::change_capability(
            env,
            client,
            access,
            self.workspace,
            self.record.identity,
            self.record.version,
            json!({"action": "renew_identity", "expires_unix": expires_unix}),
        )
        .await
        .context("renewing this computer's device")?;
        self.record.expires_unix = expires_unix;
        save(&self.path, &self.record)
    }

    /// A grant of the knowledge scope `write` (or read) for the device,
    /// made anew when the current one has less than half a day left; it lapses
    /// with the device. A person without that access is denied.
    async fn grant(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        access: &str,
        write: bool,
    ) -> Result<Uuid> {
        self.renew(env, client, access).await?;
        let current = if write {
            &self.record.write
        } else {
            &self.record.read
        };
        if let Some(grant) = current
            && grant.expires_unix >= store::now() + RENEW_BELOW
        {
            return Ok(grant.key);
        }
        let key = Uuid::new_v4();
        let expires_unix = self.record.expires_unix;
        let mode = if write { "write" } else { "read" };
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
                "scope": {"resource": "knowledge", "mode": mode},
                "expires_unix": expires_unix,
            }),
        )
        .await?;
        let grant = Some(Grant { key, expires_unix });
        if write {
            self.record.write = grant;
        } else {
            self.record.read = grant;
        }
        save(&self.path, &self.record)?;
        Ok(key)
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
    async fn send(
        &self,
        uri: &str,
        token: Option<&str>,
        make: impl Fn(String) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        let reply = make(self.proof("POST", uri, token, None)).send().await?;
        let nonce = reply
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match nonce {
            Some(nonce) if reply.status().is_client_error() => {
                Ok(make(self.proof("POST", uri, token, Some(&nonce)))
                    .send()
                    .await?)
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
    ) -> Result<String> {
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
                return Err(api::Denied("device_revoked".into()).into());
            }
            bail!("ToolRelay refused this computer's device a token ({status} {error})");
        }
        value["access_token"]
            .as_str()
            .map(str::to_owned)
            .context("the device's capability token")
    }

    /// A drive token for this computer (`createDriveMountToken`), read and
    /// write when `write`, through the device.
    pub async fn mount_token(
        &mut self,
        env: &Environment,
        client: &reqwest::Client,
        write: bool,
    ) -> Result<MountToken> {
        let access = auth::access_token(env, client).await?;
        let grant = self.grant(env, client, &access, write).await?;
        let token = self.capability_token(env, client, &access, grant).await?;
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
            bail!("{} does not offer drive mounts yet", env.name);
        }
        if !reply.status().is_success() {
            return Err(api::problem(reply).await);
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
}
