//! `toolrelay`: sign in to ToolRelay, mount workspace drives on your own
//! computer, send events from it (ToolRelay decision 0035) and export what is
//! yours.

mod api;
mod auth;
mod device;
mod env;
mod event;
mod export;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod fake;
mod mount;
mod store;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "toolrelay",
    version,
    about = "Sign in to ToolRelay, mount workspace drives on this computer and send events from it."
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
    /// Sign out on this computer, of the environment you signed in to. Closes
    /// the drives mounted here.
    Logout,
    /// List the workspaces you can mount.
    Workspaces,
    /// List your devices: the computers that mount your workspaces' drives.
    Devices,
    /// Workspace drives on this computer.
    #[command(subcommand)]
    Drive(Drive),
    /// Events of this computer in a workspace.
    #[command(subcommand)]
    Event(EventCommand),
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
enum EventCommand {
    /// Send an event; agents and apps that watch its topic get it. Prints the
    /// event's ID. Exit code 75: the same command may work later; 65: the
    /// event is not one ToolRelay takes.
    Emit {
        /// The workspace: its ID (one request less), or its name as `toolrelay
        /// workspaces` lists it.
        workspace: String,
        /// What it is about, for example `build.done`; its type in the
        /// workspace is `device.<topic>`.
        topic: String,
        /// Its data, a JSON object of at most 64 KiB; `{}` by default.
        #[arg(long, conflicts_with = "data_file")]
        data: Option<String>,
        /// A file with its data; `-` reads the standard input.
        #[arg(long)]
        data_file: Option<PathBuf>,
        /// Your own ID of the event: the same one again in the topic is the
        /// same event and is written once. A new one by default.
        #[arg(long)]
        id: Option<String>,
        /// Let every member of the workspace read it, not only you.
        #[arg(long)]
        shared: bool,
        /// This computer's name if the event enrolls it as a device of the
        /// workspace; its host name by default.
        #[arg(long)]
        name: Option<String>,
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
/// disguise a name: control, bidirectional and invisible characters. One joiner
/// stays after a character that is not ASCII: Persian and emoji need it.
fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        let kept = match c {
            '\u{200c}' | '\u{200d}' => shown.ends_with(|before: char| {
                !before.is_ascii() && !matches!(before, '\u{200c}' | '\u{200d}')
            }),
            '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}' => false,
            c => !c.is_control(),
        };
        if kept {
            shown.push(c);
        }
    }
    shown
}

/// The workspace `given` by ID or name, and what to call it to the person.
async fn workspace(
    env: &env::Environment,
    client: &reqwest::Client,
    given: &str,
) -> Result<(Uuid, String)> {
    if let Ok(id) = given.parse() {
        return Ok((id, format!("workspace {id}")));
    }
    let token = auth::access_token(env, client).await?;
    let all = api::workspaces(env, client, &token).await?;
    let found = named(env, &all, given)?;
    Ok((found.id, format!("\"{}\"", printable(found.label()))))
}

/// The one workspace of `all` with the name `given`.
fn named<'a>(
    env: &env::Environment,
    all: &'a [api::Workspace],
    given: &str,
) -> Result<&'a api::Workspace> {
    let found: Vec<_> = all
        .iter()
        .filter(|w| w.label().eq_ignore_ascii_case(given))
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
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
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            event::exit_code(&e).into()
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let env = || env::by_name(&cli.env);
    let client = client()?;
    match cli.command {
        Command::Login => {
            let env = env()?;
            auth::login(&env, &client).await?;
            eprintln!("Signed in to {}.", env.name);
            let ended = device::revoke_all(&env, &client).await;
            ended
                .and_then(|()| device::forget_all(&env))
                .with_context(|| {
                    format!(
                        "you are signed in, but this computer's earlier devices were not all \
                     replaced; run `{}` again before you mount",
                        env.login()
                    )
                })?;
        }
        Command::Logout => {
            mount::close_all().await?;
            auth::logout(&client).await?;
            eprintln!("Signed out on this computer.");
        }
        Command::Workspaces => {
            let env = env()?;
            let token = auth::access_token(&env, &client).await?;
            let all = api::workspaces(&env, &client, &token).await?;
            if all.is_empty() {
                eprintln!(
                    "You have no workspaces yet. Create one at {}, then run this again.",
                    env.origin
                );
            }
            for w in all {
                println!("{}", line(&w));
            }
        }
        Command::Devices => {
            let env = env()?;
            let token = auth::access_token(&env, &client).await?;
            let all = api::devices(&env, &client, &token).await?;
            if all.is_empty() {
                eprintln!(
                    "You have no devices yet. `{}` makes this computer one.",
                    env.command("drive mount <workspace> <empty folder>")
                );
            }
            for d in all {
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
            let (id, label) = self::workspace(&env, &client, &workspace)
                .await
                .context(mount::NOT_MOUNTED)?;
            let name = name.map_or_else(device::host_name, |n| device::machine_name(&n));
            mount::mount(&env, &client, id, &label, &dir, read_only, &name).await?;
        }
        Command::Drive(Drive::Unmount { dir }) => mount::unmount(&dir)?,
        Command::Event(EventCommand::Emit {
            workspace,
            topic,
            data,
            data_file,
            id,
            shared,
            name,
        }) => {
            let env = env()?;
            let data = event::data(data, data_file.as_deref())?;
            let event = event::Event::new(topic, data, id, shared)?;
            let (workspace, _) = self::workspace(&env, &client, &workspace).await?;
            let name = name.map_or_else(device::host_name, |n| device::machine_name(&n));
            println!("{}", event.emit(&env, &client, workspace, &name).await?);
        }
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
                Some(given) => Some(self::workspace(&env, &client, &given).await?.0),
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

    #[test]
    fn printable_keeps_what_names_need_and_drops_what_hides_or_steers() {
        for (text, shown) in [
            (
                "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
                "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            ),
            (
                "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
                "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            ),
            ("Ap\u{200d}p", "App"),
            (
                "Caf\u{e9}\u{200c}\u{200d}\u{200c}\u{200d}",
                "Caf\u{e9}\u{200c}",
            ),
            ("a\u{e0049}\u{61c}b\u{1b}[2J", "ab[2J"),
        ] {
            assert_eq!(printable(text), shown);
        }
    }

    /// The server refuses a workspace list that names no owner, and pages.
    #[tokio::test]
    async fn workspaces_of_every_owner_are_listed_and_a_shared_name_is_refused() {
        // The operation as `toolrelay-platform/contracts/resource/v1` has it.
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../contract/list-owner-workspaces.json")).unwrap();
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
            if url.path() == "/api/v1/workspaces" {
                let known = contract["parameters"].as_array().unwrap();
                for (name, value) in &query {
                    let parameter = known.iter().find(|p| p["name"] == *name);
                    let schema = &parameter.expect(name)["schema"];
                    if let Some(values) = schema["enum"].as_array() {
                        assert!(values.iter().any(|v| v == value), "{name}={value}");
                    }
                }
                for parameter in known.iter().filter(|p| p["required"] == true) {
                    let sent = query.iter().any(|(name, _)| parameter["name"] == *name);
                    assert!(sent, "{parameter}");
                }
            }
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
        assert_eq!(named(&env, &all, "team").unwrap().id, d);
        let several = named(&env, &all, "Notes").unwrap_err().to_string();
        assert!(
            several.contains(&format!("\n{b}  Notes\n{c}  notes")),
            "{several}"
        );
    }
}
