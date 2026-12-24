#!/bin/sh
# Installs the ToolRelay command line (`toolrelay`, with `palimp-drived`) into
# ~/.local/bin, from the latest release of ToolRelay/toolrelay-cli, after
# checking the archive's SHA-256 against the release's checksum file.
#
#   curl -fsSL https://github.com/ToolRelay/toolrelay-cli/releases/latest/download/install.sh | sh
#
# TOOLRELAY_VERSION=1.2.3 picks a version; TOOLRELAY_BIN another directory.
set -eu

repo="ToolRelay/toolrelay-cli"
bin="${TOOLRELAY_BIN:-$HOME/.local/bin}"

# Everything that can fail through here comes before the first installed file.
fail() { echo "toolrelay install: $*. Nothing was installed." >&2; exit 1; }

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target="x86_64-unknown-linux-gnu" ;;
  Linux-aarch64 | Linux-arm64) target="aarch64-unknown-linux-gnu" ;;
  Darwin-arm64) target="aarch64-apple-darwin" ;;
  *) fail "no build for $(uname -s) $(uname -m) yet" ;;
esac

command -v curl > /dev/null || fail "curl is required"
command -v tar > /dev/null || fail "tar is required"
if command -v sha256sum > /dev/null; then sum="sha256sum"
elif command -v shasum > /dev/null; then sum="shasum -a 256"
else fail "sha256sum or shasum is required"; fi

if [ -n "${TOOLRELAY_VERSION:-}" ]; then
  version="${TOOLRELAY_VERSION#v}"
else
  # The latest release's tag, from the redirect of /releases/latest.
  latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") ||
    fail "could not reach GitHub; check your connection and try again"
  version="${latest##*/v}"
  [ -n "$version" ] && [ "$version" != "$latest" ] || fail "could not find the latest release"
fi

name="toolrelay-$version-$target"
base="https://github.com/$repo/releases/download/v$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading toolrelay $version for $target"
curl -fsSL -o "$tmp/$name.tar.gz" "$base/$name.tar.gz" || fail "could not download toolrelay $version for $target; check the version and your connection"
curl -fsSL -o "$tmp/$name.tar.gz.sha256" "$base/$name.tar.gz.sha256" || fail "could not download the checksum; try again"
expected=$(cut -d' ' -f1 "$tmp/$name.tar.gz.sha256")
actual=$(cd "$tmp" && $sum "$name.tar.gz" | cut -d' ' -f1)
[ "$expected" = "$actual" ] || fail "checksum mismatch: the download is not the released archive; try again"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$bin"
for file in toolrelay palimp-drived; do
  install -m 0755 "$tmp/$name/$file" "$bin/$file"
done

echo "Installed toolrelay and palimp-drived in $bin"
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "Add $bin to your PATH to run toolrelay." ;;
esac
if [ "$(uname -s)" = "Linux" ] && ! command -v fusermount3 > /dev/null && ! command -v fusermount > /dev/null; then
  echo "Mounting needs FUSE: install the fuse3 package (for example: sudo apt install fuse3)."
fi
echo "Production does not accept command-line sign-in yet, so use the preview."
echo "Next: toolrelay login --env preview"
echo "Then: toolrelay drive mount <workspace> <empty folder> --env preview"
