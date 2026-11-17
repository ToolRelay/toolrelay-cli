//! The ToolRelay API calls the command line makes, with the signed-in
//! person's native bearer token.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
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

fn api(env: &Environment, path: &str) -> String {
    format!("{}/api/v1/{path}", env.origin)
}

async fn problem(reply: reqwest::Response) -> anyhow::Error {
    let status = reply.status();
    let body = reply.text().await.unwrap_or_default();
    let code = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_owned))
        .unwrap_or_default();
    match status.as_u16() {
        401 => anyhow::anyhow!("your sign-in is not accepted; run `toolrelay login`"),
        403 => anyhow::anyhow!("you don't have access to that ({code})"),
        404 => anyhow::anyhow!("not found ({code})"),
        _ => anyhow::anyhow!("ToolRelay answered {status} {code}"),
    }
}

/// The workspaces the person can open.
pub async fn workspaces(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
) -> Result<Vec<Workspace>> {
    let reply = client
        .get(api(env, "workspaces"))
        .bearer_auth(token)
        .send()
        .await?;
    if !reply.status().is_success() {
        return Err(problem(reply).await);
    }
    let value: serde_json::Value = reply.json().await?;
    let items = value.get("items").cloned().unwrap_or(value);
    serde_json::from_value(items).context("the workspace list")
}

/// A mount token for `workspace`; with `write`, asks for the write grant and
/// falls back to read-only when the person has only read access.
pub async fn mount_token(
    env: &Environment,
    client: &reqwest::Client,
    token: &str,
    workspace: Uuid,
    device: Uuid,
    write: bool,
) -> Result<MountToken> {
    let url = api(env, &format!("workspaces/{workspace}/drive/mount-token"));
    let ask = |write: bool| {
        client
            .post(&url)
            .bearer_auth(token)
            .json(&json!({"device": device, "write": write}))
            .send()
    };
    let mut reply = ask(write).await?;
    if write && reply.status() == reqwest::StatusCode::FORBIDDEN {
        reply = ask(false).await?;
    }
    if reply.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("{} does not offer drive mounts yet", env.name);
    }
    if !reply.status().is_success() {
        return Err(problem(reply).await);
    }
    Ok(reply.json().await?)
}
