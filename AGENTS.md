# toolrelay-cli

The `toolrelay` command line: sign-in, device enrollment and drive mounts
served by `palimp-drived`. Org rules:
[`../.github/AGENTS.md`](https://github.com/ToolRelay/.github/blob/main/AGENTS.md).

- One crate in `src/`. Check with `cargo fmt --check`,
  `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`
  and `sh -n install.sh`.
- Every push to `main` runs semantic-release: a `feat`, `fix`, `perf`,
  `revert` or breaking commit cuts a patch release.
  Releases bundle the `palimp-drived` of the version in `PALIMP_VERSION`,
  checked against `PALIMP_SHA256`; change both together.
