# toolrelay

The ToolRelay command line. Sign in with your ToolRelay account, mount a
workspace's drive (its knowledge and files), or your personal workspace's
drive, as a folder on your own computer, and send events from it.

## Install

macOS (Apple silicon) and Linux (x86_64, arm64):

```sh
curl -fsSL https://github.com/ToolRelay/toolrelay-cli/releases/latest/download/install.sh | sh
```

The script downloads the release for your system, checks its SHA-256 against
the release's checksum file, and installs `toolrelay` and `palimp-drived` into
`~/.local/bin`. On Linux, mounting needs FUSE (`fuse3`). Windows comes later.

## Use

```sh
toolrelay login                              # sign in with your browser
toolrelay workspaces                         # the workspaces you can mount
toolrelay drive mount "My workspace" ~/tr    # mount at an empty folder; Ctrl-C unmounts
toolrelay drive mount <workspace-id> ~/tr --read-only
toolrelay devices                            # the computers that mount your workspaces
toolrelay drive unmount ~/tr                 # from another terminal; closing the mount's own does it too
toolrelay event emit <workspace-id> build.done --data '{"ok": true}'
toolrelay export drive "My workspace" ~/export     # its files, links, versions and history
toolrelay export workspace "My workspace" ~/export # with its settings and activity
toolrelay export account ~/export                  # everything that is yours
toolrelay logout
```

Commands use ToolRelay production (`toolrelay.ai`). Add `--env preview` to a
command to use the preview (`preview.toolrelay.ai`) instead; you are signed in
to one of them at a time. Production does not accept command-line sign-in yet:
until it does, its commands say so and only `--env preview` works.

## How it works

- **Sign-in** is the browser's OAuth 2.0 authorization code flow with PKCE
  and a redirect to `http://127.0.0.1:43821`. The session is kept in
  `credentials.json` in the command line's directory, readable only by you
  (`~/.config/toolrelay` on Linux, `~/Library/Application Support/toolrelay`
  on macOS). It lasts 30 days; then run `toolrelay login` again. Signing in
  again ends the session it replaces, and `toolrelay logout` says so when
  ToolRelay could not end the session.
- **Devices:** the first mount of a workspace enrolls this computer as one of
  your devices there, named after its host name (`--name` picks another). It
  makes an Ed25519 key, kept in `devices/<environment>/<workspace>.json` in the
  command line's directory and readable only by you, and grants the device the
  workspace's knowledge (read, or read and write, as your access allows). A
  device and its grant last a day; each mount renews them, a lapsed device
  too. ToolRelay removes a device a week after it lapsed; the next mount then
  enrolls a new one. The Console's Devices page lists and revokes your
  devices; `toolrelay devices` lists them. A revoked device stays revoked
  until you run `toolrelay login` again, which revokes this computer's
  devices; running mounts and the next ones enroll new devices.
- **Events:** `toolrelay event emit <workspace> <topic>` writes one event of
  the type `device.<topic>` to the workspace and prints its ID; agents and
  apps that watch the topic get it. The data is a JSON object of at most
  64 KiB (`--data`, or `--data-file`, `-` for the standard input). Only you
  can read the event unless you add `--shared`. The first event enrolls this
  computer as a device, as a mount does, with a grant that allows nothing but
  sending events. Its five-minute token is kept in `events/` in the command
  line's directory, readable only by you. Your computers together may send
  one event a second to a workspace, 60 at once. With `--id` you name the
  event yourself: sent again, it is written once. The command ends with 0 once
  the event is written, 75 when the same command may work later (no
  connection, too many events), 65 when ToolRelay does not take such an event
  and 1 for anything else, such as an expired sign-in.
- **Mounting** asks ToolRelay for a drive token and storage credentials as
  this computer's device: the request carries a five-minute token of the
  device, which your sign-in and a proof of the device's key obtain, and a
  proof of the key (DPoP) bound to that token. The drive token lasts 10 minutes, carries your access to the
  workspace's knowledge (read, or read and write), and shows your changes as
  made by you from this device. The storage credentials last an hour and
  reach only this workspace's drive in ToolRelay's storage (Amazon S3,
  Frankfurt): reading it, and adding new content when you may write. The
  command line renews both while the mount runs, so removing your access
  takes effect when it next asks, within minutes, or within a day on a computer
  that cannot reach ToolRelay.
- **One person:** a mount belongs to the person who started it. When another
  person signs in on this computer, the mount sends its changes and unmounts.
  Its state is kept per environment and person in `mounts/`, so changes that
  could not be sent are only ever sent by the person who made them, when they
  mount the workspace again.
- **Offline:** without a connection the files already on this computer can be
  read and changed for a day; changes wait there and are sent once ToolRelay is
  reached again. When ToolRelay refuses this computer, the drive closes at once.
  After a sleep the mount renews its access by itself.
- **Signing out** closes the drives mounted on this computer, and so does a
  sign-in that has ended, once the mount learns of it. Unsent changes are sent
  first; what cannot be sent stays on this computer, is counted, and goes on
  when you have signed in and mounted the workspace again.
- **Waiting changes:** while changes wait, a workspace is not mounted with
  `--read-only` or while ToolRelay has suspended its owner: they would be
  refused.
- **One mount:** a workspace is mounted in one folder at a time on a computer.
  The mount ends when its folder is unmounted; what could not be sent is kept
  and sent by the next mount.
- The mount is served by `palimp-drived`. It reads and writes file content
  straight to storage and sends every change to ToolRelay's drive endpoint
  over TLS, which records it. It never reads AWS credentials of your own.
  Kept on this computer: the token and credentials files (readable only by
  you), a chunk cache of up to 2 GiB, and a journal where saves made offline
  wait until the computer is back online.

- **Exports** are made by ToolRelay in the background as ZIP archives, each of
  which opens alone; the command waits, downloads them, checks their SHA-256
  and goes on where it stopped when you run it again. Files at well-known
  places for credentials (`.aws/credentials`, `.ssh/id_*` and the like) are
  left out and listed unless you add `--credential-files`; a credential in any
  other file is exported like every file. `--computers` adds the disks of
  computers you may export. ToolRelay keeps an export for 7 days.

## Build

```sh
cargo build --release
```

Releases bundle the `palimp-drived` build of the version in `PALIMP_VERSION`,
and stop if it is not the file that `PALIMP_SHA256` names for that version
and system.
Change both files together. Take the hashes from the archives of Palimp's
GitHub release, which hold the same builds, not from the artifacts bucket:

```sh
version=$(cat PALIMP_VERSION); cd "$(mktemp -d)"
gh release download "v$version" --repo ToolRelay/palimp --pattern '*.tar.gz'
for archive in *.tar.gz; do tar -xzf "$archive"; done
sha256sum palimp-*/palimp-drived
```
