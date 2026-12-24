//! `toolrelay`: sign in to ToolRelay, mount workspace drives on your own
//! computer (ToolRelay decision 0035) and export what is yours.

mod api;
mod auth;
mod device;
mod env;
mod export;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod fake;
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
    /// Take your data along: ZIP archives with your files as they are and
    /// everything else as JSON Lines, downloaded to a folder. Run the same
    /// command again to go on after a break.
    Export {
        #[command(subcommand)]
        what: What,
        /// Include files at well-known places for credentials, such as
        /// .aws/credentials or .ssh/id_*, with the sign-ins in them.
        #[arg(long, global = true)]
        credential_files: bool,
        /// Include the disks of computers you may export.
        #[arg(long, global = true)]
        computers: bool,
        /// Start a new export although one of the same is there.
        #[arg(long, global = true)]
        again: bool,
    },
}

#[derive(Subcommand)]
enum What {
    /// Your profile, your personal workspaces, and what is yours in others.
    Account { dir: PathBuf },
    /// A workspace you own: its drive, settings and activity.
    Workspace { workspace: String, dir: PathBuf },
    /// A workspace's drive: files, links, past versions and history.
    Drive { workspace: String, dir: PathBuf },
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
    named(env, &api::workspaces(env, client, &token).await?, given)
}

/// The one workspace of `all` with the name `given`.
fn named(env: &env::Environment, all: &[api::Workspace], given: &str) -> Result<Uuid> {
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
        several => {
            let list: String = several.iter().map(|w| format!("\n{}", line(w))).collect();
            bail!("several workspaces are named {given:?}; use the ID of one:{list}")
        }
    }
}

/// A workspace as `toolrelay workspaces` lists it.
fn line(workspace: &api::Workspace) -> String {
    format!("{}  {}", workspace.id, printable(workspace.label()))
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
                println!("{}", line(&w));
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
        Command::Export {
            what,
            credential_files,
            computers,
            again,
        } => {
            let env = env()?;
            let (scope, workspace, dir) = match what {
                What::Account { dir } => ("account", None, dir),
                What::Workspace { workspace, dir } => ("workspace", Some(workspace), dir),
                What::Drive { workspace, dir } => ("drive", Some(workspace), dir),
            };
            if scope == "drive" && computers {
                bail!("a drive has no computers; export the workspace");
            }
            let workspace = match workspace {
                Some(given) => Some(workspace_id(&env, &client, &given).await?),
                None => None,
            };
            let wanted = export::Wanted {
                scope,
                workspace,
                computers,
                credential_files,
            };
            export::run(&env, &client, &wanted, &dir, again).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The server refuses a workspace list that names no owner, and pages.
    #[tokio::test]
    async fn workspaces_of_every_owner_are_listed_and_a_shared_name_is_refused() {
        let [org1, org2, a, b, c, d] = [1, 2, 3, 4, 5, 6].map(Uuid::from_u128);
        let env = fake::serve(move |head, _| {
            let page = |items: &[(Uuid, &str)], next: Option<&str>| {
                let items: Vec<_> = items
                    .iter()
                    .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
                    .collect();
                let page = serde_json::json!({"items": items, "next_cursor": next});
                (200, page.to_string())
            };
            let target = head.split(' ').nth(1).unwrap();
            let url = url::Url::parse(&format!("http://fake{target}")).unwrap();
            let query: Vec<_> = url.query_pairs().collect();
            let query: Vec<_> = query.iter().map(|(k, v)| (&**k, &**v)).collect();
            let (org1, org2) = (org1.to_string(), org2.to_string());
            match (url.path(), query.as_slice()) {
                ("/api/v1/workspaces", [("kind", "personal")]) => page(&[(a, "Mine")], Some("+/=")),
                ("/api/v1/workspaces", [("kind", "personal"), ("cursor", "+/=")]) => {
                    page(&[(b, "Notes")], None)
                }
                ("/api/v1/organizations", []) => page(&[(org1.parse().unwrap(), "One")], Some("o")),
                ("/api/v1/organizations", [("cursor", "o")]) => {
                    page(&[(org2.parse().unwrap(), "Two")], None)
                }
                ("/api/v1/workspaces", [("kind", "organization"), ("owner_id", id)]) => {
                    if *id == org1 {
                        page(&[(c, "notes")], None)
                    } else {
                        assert_eq!(*id, org2);
                        page(&[(d, "Team")], None)
                    }
                }
                _ => (422, r#"{"code":"invalid_request"}"#.into()),
            }
        })
        .await;
        let all = api::workspaces(&env, &client().unwrap(), "t")
            .await
            .unwrap();
        assert_eq!(all.iter().map(|w| w.id).collect::<Vec<_>>(), [a, b, c, d]);
        assert_eq!(named(&env, &all, "team").unwrap(), d);
        let several = named(&env, &all, "Notes").unwrap_err().to_string();
        assert!(
            several.contains(&format!("\n{b}  Notes\n{c}  notes")),
            "{several}"
        );
    }
}
