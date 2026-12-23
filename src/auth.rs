//! Signing in: the OAuth 2.0 authorization code flow with PKCE (S256) and a
//! loopback redirect, for a public client. The browser does the sign-in; the
//! command line only ever sees the code, then exchanges it for tokens.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::env::{self, CALLBACK_PATH, CALLBACK_PORT, Environment};
use crate::store::{self, Credentials};

/// The longest the command line waits for the browser to come back.
const SIGN_IN_WAIT: Duration = Duration::from_secs(300);

fn random() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn redirect_uri() -> String {
    format!("http://127.0.0.1:{CALLBACK_PORT}{CALLBACK_PATH}")
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    expires_in: u64,
}

/// Signs in with the browser and keeps the session on this computer.
pub async fn login(env: &Environment, client: &reqwest::Client) -> Result<Credentials> {
    let listener = TcpListener::bind(("127.0.0.1", CALLBACK_PORT))
        .await
        .with_context(|| {
            format!(
                "port {CALLBACK_PORT} on 127.0.0.1 is in use; close what holds it and try again"
            )
        })?;
    let verifier = random();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random();
    let mut authorize = Url::parse(&format!("{}/oauth2/authorize", env.auth))?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", env.client_id)
        .append_pair("redirect_uri", &redirect_uri())
        .append_pair("scope", &env.scope())
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    eprintln!(
        "Opening your browser to sign in to ToolRelay ({}).",
        env.name
    );
    eprintln!("If it does not open, go to:\n\n  {authorize}\n");
    let _ = open::that_detached(authorize.as_str());
    let code = tokio::time::timeout(SIGN_IN_WAIT, wait_for_code(&listener, &state))
        .await
        .context("no sign-in within 5 minutes")??;
    let reply: TokenReply = client
        .post(format!("{}/oauth2/token", env.auth))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", env.client_id),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri().as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await?
        .error_for_status()
        .context("the sign-in service refused the code")?
        .json()
        .await?;
    let credentials = Credentials {
        env: env.name.to_owned(),
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        expires_at: store::now() + reply.expires_in,
    };
    store::save_credentials(&credentials)?;
    Ok(credentials)
}

/// Answers the browser's one request to the callback and returns its code.
async fn wait_for_code(listener: &TcpListener, state: &str) -> Result<String> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let mut buffer = vec![0u8; 8192];
        let n = socket.read(&mut buffer).await?;
        let request = String::from_utf8_lossy(&buffer[..n]);
        let Some(target) = request
            .lines()
            .next()
            .and_then(|line| line.split(' ').nth(1))
        else {
            continue;
        };
        let url = Url::parse(&format!("http://127.0.0.1{target}"))?;
        if url.path() != CALLBACK_PATH {
            let _ = socket
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            continue;
        }
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let (status, body, result) = match (get("code"), get("state"), get("error")) {
            (Some(code), Some(s), None) if s == state => (
                "200 OK",
                "Signed in. You can close this tab and return to the terminal.",
                Ok(code),
            ),
            (_, _, Some(error)) => (
                "400 Bad Request",
                "Sign-in was not completed. Return to the terminal.",
                Err(anyhow::anyhow!("sign-in failed: {error}")),
            ),
            _ => (
                "400 Bad Request",
                "This sign-in does not match the one the terminal started.",
                Err(anyhow::anyhow!(
                    "the sign-in answer did not match; try again"
                )),
            ),
        };
        let page = format!(
            "<!doctype html><meta charset=utf-8><title>ToolRelay</title><p style=\"font:16px system-ui;margin:3rem\">{body}</p>"
        );
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
        return result;
    }
}

/// A current access token for `env`: the saved one, refreshed when it has
/// less than a minute left.
pub async fn access_token(env: &Environment, client: &reqwest::Client) -> Result<String> {
    let Some(mut credentials) = store::load_credentials()? else {
        bail!("not signed in; run `{}`", env.login());
    };
    if credentials.env != env.name {
        bail!(
            "signed in to {}, not {}; run `{}`, or add `--env {}`",
            credentials.env,
            env.name,
            env.login(),
            credentials.env
        );
    }
    if credentials.expires_at > store::now() + 60 {
        return Ok(credentials.access_token);
    }
    let Some(refresh) = credentials.refresh_token.clone() else {
        bail!("your sign-in has expired; run `{}`", env.login());
    };
    let reply = client
        .post(format!("{}/oauth2/token", env.auth))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", env.client_id),
            ("refresh_token", refresh.as_str()),
        ])
        .send()
        .await?;
    if !reply.status().is_success() {
        bail!("your sign-in has expired; run `{}`", env.login());
    }
    let reply: TokenReply = reply.json().await?;
    credentials.access_token = reply.access_token;
    credentials.expires_at = store::now() + reply.expires_in;
    if reply.refresh_token.is_some() {
        credentials.refresh_token = reply.refresh_token;
    }
    store::save_credentials(&credentials)?;
    Ok(credentials.access_token)
}

/// Signs out: revokes the refresh token at the environment that issued it,
/// whatever `--env` says, and forgets the session here.
pub async fn logout(client: &reqwest::Client) -> Result<()> {
    if let Some(credentials) = store::load_credentials()?
        && let Some(refresh) = credentials.refresh_token
        && let Ok(env) = env::by_name(&credentials.env)
    {
        let _ = client
            .post(format!("{}/oauth2/revoke", env.auth))
            .form(&[("token", refresh.as_str()), ("client_id", env.client_id)])
            .send()
            .await;
    }
    store::forget_credentials()
}
