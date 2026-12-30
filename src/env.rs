//! The ToolRelay environments the command line can sign in to.

use anyhow::{Context, Result, bail};

/// One environment: where its API is, where people sign in, and the public
/// sign-in client the command line uses there.
#[derive(Clone, Debug)]
pub struct Environment {
    /// Its name, as `--env` takes it.
    pub name: &'static str,
    /// The browser and API origin; the API is under `/api/v1`.
    pub origin: &'static str,
    /// The sign-in service (OAuth 2.0 authorization code with PKCE).
    pub auth: &'static str,
    /// The public native client registered for the command line.
    pub client_id: &'static str,
}

impl Environment {
    /// The scopes the command line asks for: the person's identity and the
    /// environment's API.
    pub fn scope(&self) -> String {
        format!("openid email profile {}/native/access", self.origin)
    }

    /// How to type `toolrelay <command>` for this environment, for messages.
    pub fn command(&self, command: &str) -> String {
        if self.name == DEFAULT {
            format!("toolrelay {command}")
        } else {
            format!("toolrelay {command} --env {}", self.name)
        }
    }

    /// The command that signs in to this environment.
    pub fn login(&self) -> String {
        self.command("login")
    }
}

/// The loopback address the sign-in service sends the browser back to; the
/// native client allows exactly this one.
pub const CALLBACK_PORT: u16 = 43821;
pub const CALLBACK_PATH: &str = "/auth/callback";

/// The environment used without `--env`.
pub const DEFAULT: &str = "production";

/// The client id of production's native sign-in client (Cognito), a public
/// value. `None` until production has one: every command that needs
/// production then says so and does nothing.
const PRODUCTION_CLIENT_ID: Option<&str> = None;

const PREVIEW: Environment = Environment {
    name: "preview",
    origin: "https://preview.toolrelay.ai",
    auth: "https://auth.preview.toolrelay.ai",
    client_id: "6gfr6gjldki44le4h027bqd46d",
};

/// The environment named `name`.
pub fn by_name(name: &str) -> Result<Environment> {
    match name {
        "production" => production(PRODUCTION_CLIENT_ID),
        "preview" => Ok(PREVIEW),
        other => {
            bail!(
                "unknown environment {other:?}: the command line knows `production` and `preview`"
            )
        }
    }
}

fn production(client_id: Option<&'static str>) -> Result<Environment> {
    Ok(Environment {
        name: "production",
        origin: "https://toolrelay.ai",
        auth: "https://auth.toolrelay.ai",
        client_id: client_id.context(
            "ToolRelay production does not accept sign-in from the command line yet, \
             so nothing was done. Use the preview instead: run the same command with \
             `--env preview`, first `toolrelay login --env preview`. \
             A newer version of the command line may know production",
        )?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn production_needs_its_client_id_and_preview_does_not() {
        let unset = production(None).unwrap_err().to_string();
        assert!(unset.contains("--env preview"), "{unset}");
        assert_eq!(production(Some("id")).unwrap().login(), "toolrelay login");
        let preview = by_name("preview").unwrap();
        assert_eq!(preview.login(), "toolrelay login --env preview");
    }
}
