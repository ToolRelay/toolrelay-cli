//! The ToolRelay API calls the command line makes, with the signed-in
//! person's native bearer token.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use uuid::Uuid;

use crate::env::Environment;

/// A workspace the person can open.
#[derive(Debug, Deserialize)]
pub struct Workspace {
    pub id: Uuid,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl Workspace {
    pub fn label(&self) -> &str {
        self.display_name
            .as_deref()
            .or(self.name.as_deref())
            .unwrap_or("")
    }
}

/// A Palimp token for this computer (`createDriveMountToken`).
#[derive(Debug, Deserialize)]
pub struct MountToken {
    pub token: String,
    pub expires_at: u64,
    pub drive: Uuid,
    pub write: bool,
    pub endpoint: String,
    /// One-hour S3 credentials for this drive's data; absent where the
    /// environment does not offer desktop mounts.
    pub storage: Option<Storage>,
}

/// Short-lived S3 credentials limited to one drive (`DriveMountStorage`).
#[derive(Debug, Deserialize)]
pub struct Storage {
    pub bucket: String,
    pub region: String,
    pub root: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expires_at: u64,
}

pub fn api(env: &Environment, path: &str) -> String {
    format!("{}/api/v1/{path}", env.origin)
}

/// ToolRelay refused the caller access (403), in words for the person: a grant
/// they lack, or a device that is revoked or no longer theirs.
#[derive(Debug)]
pub struct Denied {
    pub text: String,
    /// ToolRelay's `code` for it, empty when it gave none.
    pub code: String,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Denied {}

/// Whether `error` is ToolRelay refusing access.
pub fn denied(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Denied>().is_some()
}

/// Whether ToolRelay refused because it suspended who pays for the workspace.
/// It takes nobody's access away, and it can pass.
pub fn suspended(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Denied>()
        .is_some_and(|denied| denied.code == "payer_suspended")
}

/// ToolRelay could not be reached or is busy: the same may work later, but not
/// before the seconds of its `Retry-After`, when it gave one.
#[derive(Debug)]
pub struct Later(pub String, pub Option<u64>);

impl Later {
    pub fn new(text: impl Into<String>) -> Later {
        Later(text.into(), None)
    }
}

impl std::fmt::Display for Later {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Later {}

/// Sends `request`; an error says that ToolRelay could not be reached.
pub async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    request.send().await.context(Later::new(
        "could not reach ToolRelay; check your connection",
    ))
}

/// The seconds of `reply`'s `Retry-After`.
pub fn retry_after(reply: &reqwest::Response) -> Option<u64> {
    let value = reply.headers().get(reqwest::header::RETRY_AFTER)?;
    value.to_str().ok()?.trim().parse().ok()
}

/// `status` and the server's `code`, when it gave one.
pub fn status_line(status: reqwest::StatusCode, code: &str) -> String {
    format!("{status} {}", crate::printable(code))
        .trim_end()
        .to_owned()
}

pub async fn problem(env: &Environment, reply: reqwest::Response) -> anyhow::Error {
    let (status, after) = (reply.status(), retry_after(&reply));
    let body = reply.text().await.unwrap_or_default();
    let code = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let line = status_line(status, &code);
    match status.as_u16() {
        401 => anyhow::anyhow!(
            "ToolRelay does not accept your sign-in; run `{}`",
            env.login()
        ),
        403 => Denied {
            text: if code == "policies_not_acknowledged" {
                format!("accept ToolRelay's terms first: sign in at {}", env.origin)
            } else {
                format!(
                    "you don't have access to that ({line}); ask an owner of the workspace for it"
                )
            },
            code,
        }
        .into(),
        404 => anyhow::anyhow!(
            "ToolRelay did not find it ({line}); `{}` lists what you can mount",
            env.command("workspaces")
        ),
        429 | 500.. => Later(
            format!("ToolRelay is busy or down ({line}); try again in a minute"),
            after,
        )
        .into(),
        _ => anyhow::anyhow!(
            "ToolRelay refused the request ({line}); if it does so again, install the newest version"
        ),
    }
}

#[derive(Deserialize)]
struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

/// Every item of the paged list at `path`, narrowed by `query`.
async fn pages<T: DeserializeOwned>(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
    path: &str,
    query: &[(&str, &str)],
) -> Result<Vec<T>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let request = client
            .get(api(env, path))
            .query(query)
            .query(&cursor.map(|c| [("cursor", c)]))
            .bearer_auth(token);
        let reply = send(request).await?;
        if !reply.status().is_success() {
            return Err(problem(env, reply).await);
        }
        let page: Page<T> = reply
            .json()
            .await
            .with_context(|| format!("could not read ToolRelay's list of {path}"))?;
        items.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(items);
        }
    }
}

#[derive(Deserialize)]
struct Organization {
    id: Uuid,
}

/// The person's own workspaces and those of each of their organizations: the
/// API lists one owner at a time (`listOwnerWorkspaces`).
pub async fn workspaces(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
) -> Result<Vec<Workspace>> {
    let personal = [("kind", "personal")];
    let mut all = pages(env, client, token, "workspaces", &personal).await?;
    let organizations: Vec<Organization> = pages(env, client, token, "organizations", &[]).await?;
    for organization in organizations {
        let id = organization.id.to_string();
        let owned = [("kind", "organization"), ("owner_id", &id)];
        all.extend(pages(env, client, token, "workspaces", &owned).await?);
    }
    Ok(all)
}

/// One of the person's devices (`listMyDevices`).
#[derive(Debug, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub workspace: DeviceWorkspace,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceWorkspace {
    pub id: Uuid,
    pub name: Option<String>,
}

/// The person's active devices, lapsed ones too, in every workspace, newest
/// first.
pub async fn devices(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
) -> Result<Vec<Device>> {
    let reply = send(client.get(api(env, "devices")).bearer_auth(token)).await?;
    if !reply.status().is_success() {
        return Err(problem(env, reply).await);
    }
    let value: serde_json::Value = reply.json().await?;
    serde_json::from_value(value["items"].clone())
        .context("could not read ToolRelay's list of devices")
}

/// A device identity or grant as the workspace holds it.
#[derive(Debug, Deserialize)]
pub struct Lease {
    pub version: u64,
    pub expires_unix: u64,
    /// `active`, `revoked` or `deleted`.
    pub status: String,
}

/// The capability record `key` of `workspace` in `table` (`identity` or
/// `grant`; `readWorkspaceCapability`). `None` when the caller cannot see it:
/// the workspace removed it, or it was never theirs (a member reads 403, an
/// owner nothing).
pub async fn capability(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
    workspace: Uuid,
    table: &str,
    key: Uuid,
) -> Result<Option<Lease>> {
    let reply = send(
        client
            .get(api(
                env,
                &format!("workspaces/{workspace}/capabilities/{table}/{key}"),
            ))
            .bearer_auth(token),
    )
    .await?;
    if reply.status() == reqwest::StatusCode::FORBIDDEN {
        return Ok(None);
    }
    if !reply.status().is_success() {
        return Err(problem(env, reply).await);
    }
    let value: serde_json::Value = reply.json().await?;
    let record = &value["value"]["value"];
    if record.is_null() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_value(record.clone()).context(
        "could not read what ToolRelay holds of this computer's device",
    )?))
}

/// Applies `change` to the capability record `key` at `expected_version`
/// (0 creates it; `changeWorkspaceCapability`) and returns its new version.
pub async fn change_capability(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
    workspace: Uuid,
    key: Uuid,
    expected_version: u64,
    change: serde_json::Value,
) -> Result<u64> {
    let operation = Uuid::new_v4();
    let reply = send(
        client
            .post(api(env, &format!("workspaces/{workspace}/capabilities")))
            .bearer_auth(token)
            .header("Idempotency-Key", operation.to_string())
            .header("If-Match", format!("\"{expected_version}\""))
            .json(&json!({
                "operation": operation,
                "key": key,
                "expected_version": expected_version,
                "change": change,
            })),
    )
    .await?;
    if !reply.status().is_success() {
        return Err(problem(env, reply).await);
    }
    let value: serde_json::Value = reply.json().await?;
    value["value"]["version"]
        .as_u64()
        .context("ToolRelay did not confirm the change to this computer's device; try again")
}
