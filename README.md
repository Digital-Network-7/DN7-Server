<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Server</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

DN7 Server is the DN7 control plane. You can register locally, sign in, and manage SSH hosts, identity metadata and [personal snippets](docs/api.md#personal-snippets) from the same-origin [Web App](https://github.com/Digital-Network-7/DN7-WebApp). Accounts, unexpired browser sessions and saved records survive restarts. [Account security](docs/api.md#browser-logins-and-password-changes) lets the owner check active logins, end other browser sessions and change their account password.

**Local integration stage.** Sign-up treats an email address as an account name. Email ownership verification is pending, so use test accounts. Identities contain a label, username and authentication type. Identity records reject SSH passwords and keys. Keep all secrets out of snippets. An operator can enable [Core V1 terminal grants](docs/terminals.md) for explicitly approved devices on one local Relay. For protected assignments, the [owner reviews the SSH host key](docs/host-keys.md) before either a terminal or a file ticket can be issued. A separate [Agent control listener](docs/agents.md) supports pairing, replacement, liveness and revocation for explicitly provisioned local installations. The [standby listener](docs/routes.md) verifies that an Agent reached its assigned Relay. The optional [file listener](docs/transfers.md) authorizes individual list, download and upload tasks on an independently approved local Relay. The optional [metering authority](docs/metering.md) shares one account budget across authenticated terminal and file processes. An optional [physical node budget](docs/node-budget.md) uses provider observations to admit, drain or stop forwarding on one approved Relay. The Server only handles control messages.

## Run

Install [rustup](https://rustup.rs/) and a C toolchain on macOS or Linux. The build compiles bundled SQLite and requires Git with SHA-256 repository support. [rust-toolchain.toml](rust-toolchain.toml) selects Rust 1.100.1. The minimum supported version is 1.96.0.

```sh
sh scripts/core.sh prepare
cargo fetch --locked
cargo run --frozen -- --data-dir .local --origin http://localhost:5173
```

- Run from the repository root. The [Core lock](core.lock) pins the protocol checkout under `.deps/`. Setup verifies the annotated terminal baseline and the pinned Agent, Transfer, file enrollment, Route, Metering and host key review revisions. It checks that terminal contracts, Agent contracts and shared types match their baselines. Subsequent builds verify the checkout offline. The server creates `.local` with mode `0700` and `control.sqlite3` with mode `0600`. Keep the parent directory under the service account's control. Permissive directories, symlinked databases and unrecognized migration histories fail startup.
- The listener accepts loopback addresses only. It defaults to `127.0.0.1:18700` and supports `--listen`. Forward `/api/` through the Web App's same-origin proxy and preserve the browser's `Origin`. Use `localhost` for the browser and `127.0.0.1` for the lab Relay to keep the hosts separate.
- Set `--origin` to the exact browser origin without a path or trailing slash. HTTP is limited to `localhost`. If the browser restricts local Secure cookies, use trusted local HTTPS and update `--origin`. Keep this service off the public network.
- Stop with Ctrl+C or SIGTERM. SQLite uses WAL. Take backups of the entire private directory, including journal files, after a complete shutdown. Rehearse upgrades on a separate copy.

[Browser API and errors](docs/api.md) · [Terminal control](docs/terminals.md) · [File authorization](docs/transfers.md) · [Agent pairing](docs/agents.md) · [Agent standby](docs/routes.md) · [Operator access](docs/admin.md) · [Personal membership](docs/membership.md) · [Relay metering](docs/metering.md) · [Physical node budget](docs/node-budget.md) · [Database migrations](migrations/) · [Process tests](tests/process.rs)

The [Admin console](https://github.com/Digital-Network-7/DN7-Admin) uses a separately provisioned operator identity, a dedicated HTTPS origin and a separate listener. It is disabled unless `--admin-dir` is set. The public browser router has no operator actions.

## Verify

```sh
sh scripts/core.sh check
sh scripts/test-core.sh
cargo fmt --all -- --check
cargo clippy --all-targets --frozen -- -D warnings
cargo test --frozen
cargo build --release --frozen
```

[CI](.github/workflows/ci.yml) runs both toolchains on macOS and Ubuntu. Process tests require random loopback ports and use disposable credentials and data. Tests exercise persistence, logout, concurrent editors, ownership, malformed requests and migration checks.

## Planned work

- Add authenticated live host key observations, temporary credential delivery and multi-Relay scheduling.
- Add device access controls, email verification, multi-factor authentication and credential management.
- Implement authorized Agent data transport, payment processing, audited reconciliation and dynamic cross-node budgets. The current SQLite design targets a single local control plane.

## Related projects

[DN7 Agent](https://github.com/Digital-Network-7/DN7-Agent) · [DN7 Relay](https://github.com/Digital-Network-7/DN7-Relay) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Server/issues)
