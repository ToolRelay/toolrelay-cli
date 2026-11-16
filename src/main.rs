//! `toolrelay`: sign in to ToolRelay and mount workspace drives on your own
//! computer (ToolRelay decision 0035).

mod api;
mod auth;
mod env;
mod mount;
mod store;

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "toolrelay",
    version,
    about = "Sign in to ToolRelay and mount workspace drives on this computer."
)]
struct Cli {
    /// The ToolRelay environment.
    #[arg(long, global = true, default_value = "preview")]
    env: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in with your browser.
    Login,
    /// Sign out on this computer.
    Logout,
    /// List the workspaces you can mount.
    Workspaces,
    /// Workspace drives on this computer.
    #[command(subcommand)]
    Drive(Drive),
}

#[derive(Subcommand)]
enum Drive {
    /// Mount a workspace's drive (its knowledge and files) at a folder, until Ctrl-C.
    Mount {
        /// The workspace: its ID, or its name as `toolrelay workspaces` lists it.
        workspace: String,
        /// An empty folder to mount it at.
        dir: PathBuf,
        /// Mount read-only even when you may edit.
        #[arg(long)]
        read_only: bool,
    },
    /// Unmount a drive whose `toolrelay drive mount` was closed.
    Unmount { dir: PathBuf },
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("toolrelay-cli/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .build()?)
}

async fn workspace_id(
    env: &env::Environment,
    client: &reqwest::Client,
    given: &str,
) -> Result<Uuid> {
    if let Ok(id) = given.parse() {
        return Ok(id);
    }
    let token = auth::access_token(env, client).await?;
    let all = api::workspaces(env, client, &token).await?;
    let found: Vec<_> = all
        .iter()
        .filter(|w| w.label().eq_ignore_ascii_case(given))
        .collect();
    match found.as_slice() {
        [one] => Ok(one.id),
        [] => bail!("no workspace named {given:?}; `toolrelay workspaces` lists them"),
        _ => bail!("several workspaces are named {given:?}; use its ID"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env = env::by_name(&cli.env)?;
    let client = client()?;
    match cli.command {
        Command::Login => {
            auth::login(&env, &client).await?;
            eprintln!("Signed in to {}.", env.name);
        }
        Command::Logout => {
            auth::logout(&env, &client).await?;
            eprintln!("Signed out on this computer.");
        }
        Command::Workspaces => {
            let token = auth::access_token(&env, &client).await?;
            for w in api::workspaces(&env, &client, &token).await? {
                println!("{}  {}", w.id, w.label());
            }
        }
        Command::Drive(Drive::Mount {
            workspace,
            dir,
            read_only,
        }) => {
            let id = workspace_id(&env, &client, &workspace).await?;
            mount::mount(&env, &client, id, &dir, read_only).await?;
        }
        Command::Drive(Drive::Unmount { dir }) => mount::unmount(&dir)?,
    }
    Ok(())
}
