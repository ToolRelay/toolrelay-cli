//! `toolrelay`: sign in to ToolRelay and mount workspace drives on your own
//! computer (ToolRelay decision 0035).

mod api;
mod auth;
mod device;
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
    /// The ToolRelay environment: production or preview.
    #[arg(long, global = true, default_value = env::DEFAULT)]
    env: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in with your browser.
    Login,
    /// Sign out on this computer, of the environment you signed in to.
    Logout,
    /// List the workspaces you can mount.
    Workspaces,
    /// List your devices: the computers that mount your workspaces' drives.
    Devices,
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
        /// This computer's name if the mount enrolls it as a device of the
        /// workspace; its host name by default.
        #[arg(long)]
        name: Option<String>,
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

/// `text` from outside this program, without what could steer the terminal or
/// disguise a name: control, bidirectional and zero-width characters.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .collect()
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
        [] => bail!(
            "no workspace named {given:?}; `{}` lists them",
            env.command("workspaces")
        ),
        _ => bail!("several workspaces are named {given:?}; use its ID"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env = || env::by_name(&cli.env);
    let client = client()?;
    match cli.command {
        Command::Login => {
            let env = env()?;
            auth::login(&env, &client).await?;
            device::revoke_all(&env, &client).await?;
            device::forget_all(&env)?;
            eprintln!("Signed in to {}.", env.name);
        }
        Command::Logout => {
            auth::logout(&client).await?;
            eprintln!("Signed out on this computer.");
        }
        Command::Workspaces => {
            let env = env()?;
            let token = auth::access_token(&env, &client).await?;
            for w in api::workspaces(&env, &client, &token).await? {
                println!("{}  {}", w.id, printable(w.label()));
            }
        }
        Command::Devices => {
            let env = env()?;
            let token = auth::access_token(&env, &client).await?;
            for d in api::devices(&env, &client, &token).await? {
                let workspace = d.workspace.name.unwrap_or(d.workspace.id.to_string());
                let workspace = printable(&workspace);
                let used = printable(d.last_used_at.as_deref().unwrap_or("never"));
                println!(
                    "{}  {}  in {workspace}  enrolled {}  last used {used}",
                    d.id,
                    printable(&d.name),
                    printable(&d.created_at)
                );
            }
        }
        Command::Drive(Drive::Mount {
            workspace,
            dir,
            read_only,
            name,
        }) => {
            let env = env()?;
            let id = workspace_id(&env, &client, &workspace).await?;
            let name = name.map_or_else(device::host_name, |n| device::machine_name(&n));
            mount::mount(&env, &client, id, &dir, read_only, &name).await?;
        }
        Command::Drive(Drive::Unmount { dir }) => mount::unmount(&dir)?,
    }
    Ok(())
}
