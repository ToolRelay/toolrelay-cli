//! `toolrelay event emit`: an event of this computer in a workspace, sent as
//! this computer's device with a grant that allows nothing else.
//!
//! The device's five-minute token is kept in `events/<environment>/
//! <workspace>.json` for the next events: a script may run this command once
//! a second, and ToolRelay gives a device fewer tokens than that.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use serde_json::json;
use serde_json::value::RawValue;
use uuid::Uuid;

use crate::api::{self, Later};
use crate::auth;
use crate::device::{Device, Emitting};
use crate::env::Environment;
use crate::store;

const MAX_DATA_BYTES: usize = 64 * 1024;
/// Waits before an event without an answer is sent again.
const AGAIN: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3)];

/// The event as it is sent, the same each time.
pub struct Event {
    topic: String,
    data: Box<RawValue>,
    id: String,
    occurred_ms: u64,
    shared: bool,
}

/// What does not change when the same command runs again.
#[derive(Debug)]
pub struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The exit code of a command that ended with `error`: 75 when the same one
/// may work later, 65 when the event is not one ToolRelay takes, else 1
/// (`sysexits.h`).
pub fn exit_code(error: &anyhow::Error) -> u8 {
    if error.downcast_ref::<Later>().is_some() {
        75
    } else if error.downcast_ref::<Refused>().is_some() {
        65
    } else {
        1
    }
}

/// The JSON given as `text`, or in `file` (`-` is the standard input), or `{}`.
pub fn data(text: Option<String>, file: Option<&Path>) -> Result<String> {
    let mut bytes = Vec::new();
    let limit = MAX_DATA_BYTES as u64 + 1;
    match (text, file) {
        (Some(text), _) => return Ok(text),
        (None, None) => return Ok("{}".into()),
        (None, Some(file)) if file == Path::new("-") => {
            let input = std::io::stdin().lock();
            input
                .take(limit)
                .read_to_end(&mut bytes)
                .context("could not read the standard input")?;
        }
        (None, Some(file)) => {
            std::fs::File::open(file)
                .and_then(|f| f.take(limit).read_to_end(&mut bytes))
                .with_context(|| format!("could not read {}", file.display()))?;
        }
    }
    if bytes.len() > MAX_DATA_BYTES {
        return Err(too_large());
    }
    String::from_utf8(bytes)
        .map_err(|_| Refused("the event's data is not UTF-8 text".into()).into())
}

fn too_large() -> anyhow::Error {
    Refused("the event's data is over 64 KiB; put it in the drive and send its path".into()).into()
}

impl Event {
    pub fn new(topic: String, data: String, id: Option<String>, shared: bool) -> Result<Self> {
        let known = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b);
        if !(1..=64).contains(&topic.len())
            || !topic.bytes().all(known)
            || !topic.as_bytes()[0].is_ascii_alphanumeric()
            || topic.matches('.').count() > 4
        {
            return Err(Refused(format!(
                "{topic:?} is not a topic: use 1 to 64 lowercase letters, digits, `_`, `-` and at \
                 most 4 dots, first a letter or digit, for example `build.done`"
            ))
            .into());
        }
        if data.len() > MAX_DATA_BYTES {
            return Err(too_large());
        }
        let data = serde_json::from_str::<Box<RawValue>>(&data)
            .ok()
            .filter(|json| json.get().starts_with('{'))
            .ok_or_else(|| {
                Refused(r#"the event's data is not a JSON object, for example {"ok": true}"#.into())
            })?;
        let id = id.unwrap_or_else(|| Uuid::new_v4().to_string());
        if !(1..=256).contains(&id.chars().count()) || id.chars().any(char::is_control) {
            return Err(Refused("an event's ID has 1 to 256 characters".into()).into());
        }
        Ok(Self {
            topic,
            data,
            id,
            occurred_ms: store::now_ms(),
            shared,
        })
    }

    /// Writes the event into `workspace`'s log as this computer's device,
    /// enrolled as `name` when it is none yet. Returns the log's ID of it.
    pub async fn emit(
        &self,
        env: &Environment,
        client: &reqwest::Client,
        workspace: Uuid,
        name: &str,
    ) -> Result<String> {
        let mut waits = AGAIN.iter();
        loop {
            match self.sent(env, client, workspace, name).await {
                Err(e) if e.downcast_ref::<Unanswered>().is_some() => match waits.next() {
                    Some(wait) => tokio::time::sleep(*wait).await,
                    None => {
                        return Err(e.context(Later::new(format!(
                            "ToolRelay did not confirm the event; it may be written. Run the \
                             command again with `--id {}` and it is written once",
                            self.id
                        ))));
                    }
                },
                other => return other,
            }
        }
    }

    async fn sent(
        &self,
        env: &Environment,
        client: &reqwest::Client,
        workspace: Uuid,
        name: &str,
    ) -> Result<String> {
        // Also with a token at hand: signed out, this computer sends nothing.
        let access = auth::access_token(env, client).await?;
        let path = path(env, workspace)?;
        let mut kept: Emitting = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let held = Device::held(env, workspace)?.filter(|device| kept.usable(device));
        if let Some(device) = held {
            match self.post(env, client, &device, kept.token()).await {
                Err(e) if api::denied(&e) => kept.refused(),
                other => return other,
            }
        }
        let mut device = Device::open(env, client, &access, workspace, name).await?;
        device
            .event_token(env, client, &access, &mut kept)
            .await
            .context("could not get leave to send events from this computer")?;
        store::write_private(&path, &serde_json::to_vec(&kept)?)?;
        self.post(env, client, &device, kept.token()).await
    }

    async fn post(
        &self,
        env: &Environment,
        client: &reqwest::Client,
        device: &Device,
        token: &str,
    ) -> Result<String> {
        let body = json!({
            "topic": self.topic,
            "id": self.id,
            "occurred_ms": self.occurred_ms,
            "shared": self.shared,
        })
        .to_string();
        // Beside the others as it is written: a value would lose long numbers.
        let body = format!("{},\"data\":{}}}", &body[..body.len() - 1], self.data.get());
        let uri = api::api(env, &format!("workspaces/{}/events", device.workspace()));
        let reply = device
            .send(&uri, Some(token), |proof| {
                client
                    .post(&uri)
                    .header("Authorization", format!("DPoP {token}"))
                    .header("DPoP", proof)
                    .header("Content-Type", "application/json")
                    .body(body.clone())
            })
            .await
            .context(Unanswered)?;
        let status = reply.status();
        let value: serde_json::Value = match reply.json().await {
            Ok(value) => value,
            Err(e) if status.is_success() => return Err(anyhow::Error::from(e).context(Unanswered)),
            Err(_) => serde_json::Value::Null,
        };
        let code = value["code"].as_str().unwrap_or_default();
        let line = api::status_line(status, code);
        match status {
            status if status.is_success() => value["id"]
                .as_str()
                .map(crate::printable)
                .context(Unanswered),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(api::Denied {
                text: format!(
                    "ToolRelay does not take events from this computer ({line}); check that you \
                     are still a member of the workspace"
                ),
                code: code.to_owned(),
            }
            .into()),
            StatusCode::NOT_FOUND => bail!(
                "ToolRelay {} has no such workspace or takes no events from computers yet ({line})",
                env.name
            ),
            StatusCode::CONFLICT if code == "topic_limit" => Err(Refused(
                "this computer or the workspace has as many topics as it may; send to one that \
                 exists. A topic without events goes after nine days"
                    .into(),
            )
            .into()),
            StatusCode::TOO_MANY_REQUESTS if code == "event_quota" => Err(Later::new(
                "the event was not written: the plan's events of today are used up, or this \
                 computer sent half of them. They start again at midnight UTC",
            )
            .into()),
            StatusCode::TOO_MANY_REQUESTS => Err(Later::new(format!(
                "the event was not written: your computers send more than one event a second \
                 ({line}); try again in a minute"
            ))
            .into()),
            status if status.is_server_error() => {
                Err(anyhow::anyhow!("ToolRelay answered {line}").context(Unanswered))
            }
            _ => Err(Refused(format!(
                "ToolRelay refused the event ({line}); if it does so again, install the newest \
                 version"
            ))
            .into()),
        }
    }
}

/// No answer that says whether the event is written.
#[derive(Debug)]
struct Unanswered;

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no answer to the event")
    }
}

fn path(env: &Environment, workspace: Uuid) -> Result<PathBuf> {
    let dir = store::home()?.join("events").join(env.name);
    Ok(dir.join(format!("{workspace}.json")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::fake;
    use std::sync::{Arc, Mutex};

    #[test]
    fn data_is_an_object_sent_as_written_and_topics_are_checked() {
        let event = |topic: &str, data: &str| Event::new(topic.into(), data.into(), None, false);
        let long = r#" {"n": 123456789012345678901234567890} "#;
        assert_eq!(event("a.b", long).unwrap().data.get(), long.trim());
        let big = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_DATA_BYTES));
        for (topic, data) in [
            ("A", "{}"),
            (".a", "{}"),
            ("a.b.c.d.e.f", "{}"),
            ("a", "[]"),
            ("a", "{"),
            ("a", &big),
        ] {
            assert_eq!(exit_code(&event(topic, data).err().unwrap()), 65);
        }
    }

    /// The first event enrolls this computer with a grant for events alone;
    /// the next ones use the token it got, until ToolRelay refuses it; one
    /// without an answer is sent again under the same ID.
    #[tokio::test]
    async fn events_share_a_token_and_keep_their_id() {
        let Some(_) = fake::own_home("event::tests::events_share_a_token_and_keep_their_id") else {
            return;
        };
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sent = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let (calls, bodies) = (seen.clone(), sent.clone());
        let mut answers = [(200, ""), (502, "{}"), (200, ""), (403, "{}"), (200, "")].iter();
        let env = fake::serve(move |head, body| {
            let target = head.split(' ').nth(1).unwrap();
            let name = target.rsplit('/').next().unwrap();
            let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let note = |what: &str| calls.lock().unwrap().push(what.into());
            match name {
                "capabilities" => {
                    let change = &json["change"];
                    note(change["action"].as_str().unwrap());
                    if change["action"] == "grant" {
                        let scope = json!({"resource": "events", "mode": "emit"});
                        assert_eq!(change["scope"], scope);
                    }
                    (200, r#"{"value":{"version":1}}"#.into())
                }
                "capability-token" => {
                    note("token");
                    (200, r#"{"access_token":"t","expires_in":300}"#.into())
                }
                "events" => {
                    assert!(head.to_ascii_lowercase().contains("authorization: dpop t"));
                    bodies.lock().unwrap().push(json);
                    match answers.next().unwrap() {
                        (200, _) => (200, r#"{"id":"evt_1","duplicate":false}"#.into()),
                        (status, body) => (*status, (*body).into()),
                    }
                }
                _ => {
                    let lease = json!({"version": 1, "status": "active",
                        "expires_unix": store::now() + 80_000});
                    (200, json!({"value": {"value": lease}}).to_string())
                }
            }
        })
        .await;
        store::save_credentials(&store::Credentials {
            env: "preview".into(),
            access_token: "a".into(),
            refresh_token: None,
            expires_at: store::now() + 3_600,
        })
        .unwrap();
        let client = reqwest::Client::new();
        let workspace = Uuid::from_u128(1);
        for _ in 0..3 {
            let event = Event::new("a".into(), "{\"n\":1}".into(), None, false).unwrap();
            let id = event.emit(&env, &client, workspace, "laptop").await;
            assert_eq!(id.unwrap(), "evt_1");
        }
        let bodies = sent.lock().unwrap();
        let ids: Vec<_> = bodies.iter().map(|b| b["id"].as_str().unwrap()).collect();
        assert_eq!(bodies[0]["data"], json!({"n": 1}));
        assert!(ids[0] != ids[1] && ids[1] == ids[2] && ids[2] != ids[3] && ids[3] == ids[4]);
        // The refused token cost another one of the same grant.
        let calls = seen.lock().unwrap();
        assert_eq!(*calls, ["enroll_device", "grant", "token", "token"]);
    }
}
