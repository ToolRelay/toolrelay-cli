# toolrelay

The ToolRelay command line. Sign in with your ToolRelay account and mount a
workspace's drive (its knowledge and files), or your personal workspace's
drive, as a folder on your own computer.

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
toolrelay drive unmount ~/tr                 # after closing the terminal of a mount
toolrelay logout
```

`--env` picks the ToolRelay environment; today that is `preview`.

## How it works

- **Sign-in** is the browser's OAuth 2.0 authorization code flow with PKCE
  and a redirect to `http://127.0.0.1:43821`. The session is kept in
  `credentials.json` in the command line's directory, readable only by you
  (`~/.config/toolrelay` on Linux, `~/Library/Application Support/toolrelay`
  on macOS). It lasts a day; then run `toolrelay login` again.
- **Mounting** asks ToolRelay for a drive token for this computer. It lasts
  10 minutes, carries your access to the workspace's knowledge (read, or read
  and write), and shows your changes as made by you from this device. The
  command line renews it while the mount runs, so removing your access takes
  effect within 10 minutes.
- The mount is served by `palimp-drived`, which talks only to ToolRelay's
  drive endpoint over TLS with that token. It holds no storage credentials:
  content is read and written through the service. Saves made offline wait in
  a local journal and are sent when the computer is back online.

## Build

```sh
cargo build --release
```

Releases bundle the `palimp-drived` build of the version in `PALIMP_VERSION`.
