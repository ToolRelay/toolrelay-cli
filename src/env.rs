//! The ToolRelay environments the command line can sign in to.

use anyhow::{Result, bail};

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
}

/// The loopback address the sign-in service sends the browser back to; the
/// native client allows exactly this one.
pub const CALLBACK_PORT: u16 = 43821;
pub const CALLBACK_PATH: &str = "/auth/callback";

const PREVIEW: Environment = Environment {
    name: "preview",
    origin: "https://preview.toolrelay.ai",
    auth: "https://auth.preview.toolrelay.ai",
    client_id: "6gfr6gjldki44le4h027bqd46d",
};

/// The environment named `name`.
pub fn by_name(name: &str) -> Result<Environment> {
    match name {
        "preview" => Ok(PREVIEW),
        other => bail!("unknown environment {other:?}: the command line knows `preview`"),
    }
}
