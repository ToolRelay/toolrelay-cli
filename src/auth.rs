//! Signing in: the OAuth 2.0 authorization code flow with PKCE (S256) and a
//! loopback redirect, for a public client. The browser does the sign-in; the
//! command line only ever sees the code, then exchanges it for tokens.

use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use url::Url;
use uuid::Uuid;

use crate::api;
use crate::env::{self, CALLBACK_PATH, CALLBACK_PORT, Environment};
use crate::store::{self, Credentials};

/// The longest the command line waits for the browser to come back.
const SIGN_IN_WAIT: Duration = Duration::from_secs(300);
/// The longest one connection to the callback may take to send its request.
const REQUEST_WAIT: Duration = Duration::from_secs(10);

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

/// The browser's part of a sign-in and the tokens it ends in. Keeps nothing.
async fn browser_sign_in(env: &Environment, client: &reqwest::Client) -> Result<TokenReply> {
    let listener = TcpListener::bind(("127.0.0.1", CALLBACK_PORT))
        .await
        .with_context(|| {
            format!(
                "could not listen on port {CALLBACK_PORT} of 127.0.0.1, where the browser returns; \
                 end the other program that uses it, perhaps another `toolrelay login`"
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
    client
        .post(format!("{}/oauth2/token", env.auth))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", env.client_id),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri().as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .context("could not reach the sign-in service; check your connection")?
        .error_for_status()
        .context("the sign-in service refused the code")?
        .json()
        .await
        .context("could not read the sign-in service's answer")
}

/// Signs in with the browser, keeps the session on this computer and ends the
/// one it replaces.
pub async fn login(env: &Environment, client: &reqwest::Client) -> Result<Credentials> {
    let reply = browser_sign_in(env, client).await.with_context(|| {
        format!(
            "the sign-in did not finish, and nothing was changed; run `{}` to try again",
            env.login()
        )
    })?;
    let lock = store::lock_credentials().await?;
    // Read before it is replaced; an unreadable one cannot be revoked.
    let replaced = store::load_credentials().ok().flatten();
    let credentials = Credentials {
        env: env.name.to_owned(),
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        expires_at: store::now() + reply.expires_in,
    };
    store::save_credentials(&credentials)?;
    drop(lock);
    if let Some(replaced) = replaced
        && let Err(e) = revoke(client, &replaced).await
    {
        eprintln!(
            "Could not end your earlier sign-in to {}: {e:#}. It ends by itself within 30 days.",
            crate::printable(&replaced.env)
        );
    }
    Ok(credentials)
}

/// Answers the browser at the callback and returns its code. Any page can call
/// the callback, so only an answer with this sign-in's `state` ends the wait.
/// Connections are answered side by side: a browser may open one and send
/// nothing on it.
async fn wait_for_code(listener: &TcpListener, state: &str) -> Result<String> {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, _) = accepted?;
                let state = state.to_owned();
                open.spawn(async move { answer(socket, &state).await });
            }
            Some(answered) = open.join_next() => {
                if let Ok(Some(result)) = answered {
                    return result;
                }
            }
        }
    }
}

/// Answers one connection to the callback: `Some` when it ends the sign-in.
async fn answer(mut socket: TcpStream, state: &str) -> Option<Result<String>> {
    let mut buffer = vec![0u8; 8192];
    let n = tokio::time::timeout(REQUEST_WAIT, socket.read(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let request = String::from_utf8_lossy(&buffer[..n]);
    let target = request.lines().next()?.split(' ').nth(1)?;
    let url = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    if url.path() != CALLBACK_PATH {
        let _ = socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return None;
    }
    let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    let ours = get("state").as_deref() == Some(state);
    let (status, body, result) = match (get("code"), get("error")) {
        (Some(code), None) if ours => (
            "200 OK",
            "Signed in. You can close this tab and return to the terminal.",
            Some(Ok(code)),
        ),
        (_, Some(error)) if ours => (
            "400 Bad Request",
            "Sign-in was not completed. Return to the terminal.",
            Some(Err(anyhow::anyhow!(
                "sign-in failed: {}",
                crate::printable(&error)
            ))),
        ),
        _ => (
            "400 Bad Request",
            "This sign-in does not match the one the terminal started.",
            None,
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
    result
}

/// Whose sign-in `access` is: the `sub` of its claims. ToolRelay checks the
/// token; here it only tells one person from another.
pub fn person(access: &str) -> Result<Uuid> {
    #[derive(Deserialize)]
    struct Claims {
        sub: Uuid,
    }
    access
        .split('.')
        .nth(1)
        .and_then(|claims| URL_SAFE_NO_PAD.decode(claims).ok())
        .and_then(|claims| serde_json::from_slice::<Claims>(&claims).ok())
        .map(|claims| claims.sub)
        .context("your saved sign-in does not say whose it is; run `toolrelay login --env <environment>`")
}

/// Nothing but a new sign-in on this computer helps.
#[derive(Debug)]
pub struct SignInNeeded(String);

impl std::fmt::Display for SignInNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignInNeeded {}

/// The sign-in to `env` has ended.
fn expired(env: &Environment) -> anyhow::Error {
    SignInNeeded(format!("your sign-in has expired; run `{}`", env.login())).into()
}

/// A current access token for `env`: the saved one, refreshed when it has
/// less than a minute left.
pub async fn access_token(env: &Environment, client: &reqwest::Client) -> Result<String> {
    let _lock = store::lock_credentials().await?;
    let Some(mut credentials) = store::load_credentials()? else {
        return Err(SignInNeeded(format!("not signed in; run `{}`", env.login())).into());
    };
    if credentials.env != env.name {
        return Err(SignInNeeded(format!(
            "you are signed in to {}, not {}; run `{}`, or add `--env {}` to the command",
            credentials.env,
            env.name,
            env.login(),
            credentials.env
        ))
        .into());
    }
    if credentials.expires_at > store::now() + 60 {
        return Ok(credentials.access_token);
    }
    let Some(refresh) = credentials.refresh_token.clone() else {
        return Err(expired(env));
    };
    let reply = renew(env, client, &refresh).await?;
    credentials.access_token = reply.access_token;
    credentials.expires_at = store::now() + reply.expires_in;
    if reply.refresh_token.is_some() {
        credentials.refresh_token = reply.refresh_token;
    }
    store::save_credentials(&credentials)?;
    Ok(credentials.access_token)
}

/// New tokens for the refresh token `refresh`. Only the sign-in service's
/// `invalid_grant` means that the sign-in has ended.
async fn renew(env: &Environment, client: &reqwest::Client, refresh: &str) -> Result<TokenReply> {
    let reply = client
        .post(format!("{}/oauth2/token", env.auth))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", env.client_id),
            ("refresh_token", refresh),
        ])
        .send()
        .await
        .context("could not reach the sign-in service; check your connection")?;
    let (status, after) = (reply.status(), api::retry_after(&reply));
    if status.is_success() {
        return Ok(reply.json().await?);
    }
    let value: serde_json::Value = reply.json().await.unwrap_or_default();
    let error = value["error"].as_str().unwrap_or_default();
    if error == "invalid_grant" {
        return Err(expired(env));
    }
    let text = format!(
        "the sign-in service could not renew your sign-in ({}); you are still signed in, try again in a minute",
        api::status_line(status, error)
    );
    Err(api::Later(text, after).into())
}

/// Signs out: forgets the session here and revokes it. A session that could
/// not be revoked is forgotten too, and the error says that it still runs.
pub async fn logout(client: &reqwest::Client) -> Result<()> {
    let _lock = store::lock_credentials().await?;
    let revoked = match store::load_credentials() {
        Ok(Some(credentials)) => revoke(client, &credentials).await,
        Ok(None) => Ok(()),
        Err(_) => Err(anyhow::anyhow!("the saved sign-in could not be read")),
    };
    store::forget_credentials()?;
    revoked.context(
        "signed out on this computer, but ToolRelay could not end the session, \
         which ends by itself within 30 days",
    )
}

/// Revokes a session's refresh token at the environment that issued it,
/// whatever `--env` says.
async fn revoke(client: &reqwest::Client, credentials: &Credentials) -> Result<()> {
    let Some(refresh) = &credentials.refresh_token else {
        return Ok(());
    };
    let env = env::by_name(&credentials.env)?;
    client
        .post(format!("{}/oauth2/revoke", env.auth))
        .form(&[("token", refresh.as_str()), ("client_id", env.client_id)])
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Any web page can call the callback while `login` waits.
    #[tokio::test]
    async fn only_an_answer_with_the_right_state_ends_the_wait() {
        async fn call(at: std::net::SocketAddr, query: &str) {
            let mut socket = TcpStream::connect(at).await.unwrap();
            let request = format!("GET {CALLBACK_PATH}?{query} HTTP/1.1\r\n\r\n");
            socket.write_all(request.as_bytes()).await.unwrap();
            socket.read_to_end(&mut Vec::new()).await.unwrap();
        }
        for (answer, expected) in [
            ("code=c&state=ours", Ok("c")),
            (
                "error=%1b]0;x%07denied&state=ours",
                Err("sign-in failed: ]0;xdenied"),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = listener.local_addr().unwrap();
            let answered = async {
                tokio::join!(wait_for_code(&listener, "ours"), async {
                    // A browser's preconnect: open, and silent.
                    let _silent = TcpStream::connect(at).await.unwrap();
                    call(at, "error=access_denied").await;
                    call(at, "code=stolen&state=theirs").await;
                    call(at, answer).await;
                })
            };
            let (got, ()) = tokio::time::timeout(REQUEST_WAIT / 2, answered)
                .await
                .unwrap();
            let got = got.map_err(|e| e.to_string());
            assert_eq!(got.as_deref().map_err(String::as_str), expected);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renewal_under_way_does_not_undo_a_sign_out() {
        let test = "auth::tests::a_renewal_under_way_does_not_undo_a_sign_out";
        if crate::fake::own_home(test).is_none() {
            return;
        }
        let (tell, mut signed_out) = tokio::sync::mpsc::unbounded_channel();
        let mut env = crate::fake::serve(move |_, _| {
            // The sign-out begins while the renewal waits for this answer.
            tell.send(tokio::spawn(async {
                logout(&reqwest::Client::new()).await
            }))
            .unwrap();
            tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(300)));
            (200, r#"{"access_token":"new","expires_in":600}"#.into())
        })
        .await;
        // No environment has this name, so the sign-out reaches no server.
        env.name = "test";
        store::save_credentials(&Credentials {
            env: env.name.into(),
            access_token: "old".into(),
            refresh_token: Some("r".into()),
            expires_at: 0,
        })
        .unwrap();
        let access = access_token(&env, &reqwest::Client::new()).await.unwrap();
        assert_eq!(access, "new");
        let ended = signed_out.recv().await.unwrap().await.unwrap();
        assert!(ended.is_err(), "nothing to revoke it at");
        assert!(store::load_credentials().unwrap().is_none());
    }

    #[tokio::test]
    async fn only_invalid_grant_is_an_expired_sign_in() {
        let mut answers = [
            (400, r#"{"error":"invalid_grant"}"#),
            (429, r#"{"error":"too_many_requests"}"#),
            (503, "down"),
        ]
        .into_iter();
        let env = crate::fake::serve(move |_, _| {
            let (status, body) = answers.next().unwrap();
            (status, body.to_owned())
        })
        .await;
        let client = reqwest::Client::new();
        for expected in [
            "your sign-in has expired; run `toolrelay login --env preview`",
            "the sign-in service could not renew your sign-in (429 Too Many Requests too_many_requests); you are still signed in, try again in a minute",
            "the sign-in service could not renew your sign-in (503 Service Unavailable); you are still signed in, try again in a minute",
        ] {
            let error = renew(&env, &client, "r").await.err().unwrap();
            assert_eq!(error.to_string(), expected);
        }
    }
}
