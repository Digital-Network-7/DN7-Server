<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Server</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

DN7 Server is the DN7 control plane. You can register locally, sign in, and manage SSH hosts, identity metadata and [personal snippets](docs/api.md#personal-snippets) from the same-origin [Web App](https://github.com/Digital-Network-7/DN7-WebApp). Accounts, unexpired browser sessions and saved records survive restarts. [Account security](docs/api.md#browser-logins-and-password-changes) lets the owner check active logins, end other browser sessions and change their account password.

Server also owns [personal inboxes](docs/mail.md), including delivery, storage, search, and mailbox permissions. Public email delivery is closed.

[Private network configuration](docs/networks.md) supports fixed regions, plan limits, retention order and expiry previews. Packet forwarding remains disabled.

**Local integration stage.** The default test mode uses an external email as a login label. For [verified DN7 names](docs/enrollment.md), use a private verification adapter on loopback. Public registration stays closed. Identities contain a label, username and authentication type. Identity records reject SSH passwords and keys. Keep all secrets out of snippets. An operator can enable [Core V1 terminal grants](docs/terminals.md) for explicitly approved devices on one local Relay. For protected assignments, the [owner reviews the SSH host key](docs/host-keys.md) before either a terminal or a file ticket can be issued. A separate [Agent control listener](docs/agents.md) supports pairing, replacement, liveness and revocation for explicitly provisioned local installations. The [standby listener](docs/routes.md) verifies that an Agent reached its assigned Relay. The optional [file listener](docs/transfers.md) authorizes individual list, download and upload tasks on an independently approved local Relay. The optional [metering authority](docs/metering.md) shares one account budget across authenticated terminal and file processes. An optional [physical node budget](docs/node-budget.md) uses provider observations to admit, drain or stop forwarding on one approved Relay. The Server only handles control messages.

## Identity checks

The verifier accepts the Argon2id v19 parameters and output sizes issued by DN7 (19 MiB, two iterations, one lane, 16-byte salt and 32-byte digest). Unsupported PHC profiles are rejected before expensive verification. Existing password bytes are unchanged. No public sign-up or email delivery is enabled by these changes.

### Credential service

Build both binaries with `cargo build --bins --frozen`. Start `dn7-credentiald SOCKET SERVER_UID [SHARED_GID]` as a dedicated user. Use an absolute socket path under a daemon-owned directory. Use mode 0700 for a single user, or 0710 with an explicit dedicated group shared with Server. The corresponding socket mode is 0600 or 0660. Use trusted parent directories. An existing socket blocks startup. Have the supervisor clean its runtime directory only after the old process has exited.

Run `dn7-server credential-status SOCKET DAEMON_UID` as the configured Server user. Both processes check kernel peer credentials. Success reports only `LOCKED`. A wrong UID, invalid frame, timeout or missing endpoint fails the check. Keep dependent operations disabled in all these states. The daemon accepts no secrets and has no unlock, signing, storage or decryption interface.

### Relay identity preflight

Run [the two-binary regression](scripts/test-preflight.py) as a non-root user with Python 3.9+ and OpenSSL 3. Set `OPENSSL` to a full executable path if necessary. The script creates a disposable CA and keys and verifies both exit codes. Two rejected connections are expected during certificate substitution tests.

```sh
python3 -B scripts/test-preflight.py target/debug/dn7-server ../DN7-Relay/target/debug/dn7-relay
```

For controlled tests between machines, connect the two loopback endpoints over a private transport. Use `dn7-server verify-relay DIR` first and then `dn7-relay --verify-server DIR`. Each dedicated 0700 directory contains a 0600 `proof.json` object with only `relay_id` (the same UUIDv4) and `control` (the local loopback address and port). Install `proof-ca.der`, `proof-server.der`, `proof-relay.der` and only that endpoint's own PKCS#8 DER key named `proof-server.key` or `proof-relay.key`. Use 0600 files. Keep the dedicated test root key offline and separate from all business roles.

The TLS 1.3 check uses pinned leaf certificates, a server-only certificate for `api.dn7.cn`, a client-only certificate labeled `dn7-preflight-<relay_id>` and an exact WSS path `/relay/v1/preflight`. Only one connection is accepted per run. Both sides must succeed. The check never creates a database record, activates a Relay, renews certificates or grants access to a target. Dispose of test material after verification.

## Run

Install [rustup](https://rustup.rs/) and a C toolchain on macOS or Linux. The build compiles bundled SQLite and requires Git with SHA-256 repository support. [rust-toolchain.toml](rust-toolchain.toml) selects Rust 1.100.1. The minimum supported version is 1.96.0.

```sh
sh scripts/core.sh prepare
cargo fetch --locked
cargo run --frozen -- --data-dir .local --origin http://localhost:5173
```

- Run from the repository root. The [Core lock](core.lock) pins the protocol checkout under `.deps/`. Setup verifies the annotated terminal baseline and the pinned Agent, Transfer, file enrollment, Route, Metering, host key review and policy revisions. It checks that terminal contracts, Agent contracts and shared types match their baselines. Subsequent builds verify the checkout offline. The server creates `.local` with mode `0700` and `control.sqlite3` with mode `0600`. Keep the parent directory under the service account's control. Permissive directories, symlinked databases and unrecognized migration histories fail startup.
- The listener accepts loopback addresses only. It defaults to `127.0.0.1:18700` and supports `--listen`. Forward `/api/` through the Web App's same-origin proxy and preserve the browser's `Origin`. Use `localhost` for the browser and `127.0.0.1` for the lab Relay to keep the hosts separate.
- Set `--origin` to the exact browser origin without a path or trailing slash. HTTP is limited to `localhost`. If the browser restricts local Secure cookies, use trusted local HTTPS and update `--origin`. Keep this service off the public network.
- Stop with Ctrl+C or SIGTERM. SQLite uses WAL. Take backups of the entire private directory, including journal files, after a complete shutdown. Rehearse upgrades on a separate copy.

Each bound TCP control listener handles transient `accept` failures independently. Only new accepts pause. Existing connections, authorization deadlines and shutdown stay active. Check descriptor and memory usage when `listener retry scheduled` recurs. Each listener reports at most once every 15 seconds and logs `listener recovered` after its next successful accept. Delays start at 10 ms for connection errors or 100 ms for resource pressure, doubling up to one second. A hard error or another failure after 40 waits or 30 seconds of consecutive failures still stops the service. HTTP and one-shot Relay verification use their own error handling.

The private mailbox and `dn7-credentiald` Unix sockets use the same limits for local accept errors. They retain peer UID checks, request deadlines and client limits. A bind failure, stale socket or failed credential query still requires attention.

[Browser API and errors](docs/api.md) · [Terminal control](docs/terminals.md) · [File authorization](docs/transfers.md) · [Agent pairing](docs/agents.md) · [Agent standby](docs/routes.md) · [Operator access](docs/admin.md) · [Personal membership](docs/membership.md) · [Relay metering](docs/metering.md) · [Physical node budget](docs/node-budget.md) · [Database migrations](migrations/) · [Process tests](tests/process.rs)

The [Admin console](https://github.com/Digital-Network-7/DN7-Admin) uses a separately provisioned operator identity, a dedicated HTTPS origin and a separate listener. It is disabled unless `--admin-dir` is set. The public browser router has no operator actions.

### Dedicated Web App origin

For existing accounts, run `dn7-server --data-dir DIR --webapp-api --listen 127.0.0.1:18700`. This mode disables registration and cannot be combined with `--origin`. Keep the listener private. Terminate TLS on a trusted proxy for `api.dn7.cn`, reject other hosts, and forward only `/api/v1/` over HTTP/1.1, including OPTIONS. Preserve the Host, Origin and Sec-Fetch-Site headers. Leave CORS to the upstream. Keep Admin on its separate private listener and hostname.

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

## Encrypted online backups

Use the [optional backup worker and restoration exercise](docs/backup.md) to capture consistent live WAL snapshots and sealed metering evidence in a separate process. Server stays independent of S3. The feature is opt-in and automatic deletion remains disabled.

## Rehearse a stopped backup

[The upgrade check](scripts/test-upgrade.py) uses a [reviewed schema-13 build](https://github.com/Digital-Network-7/DN7-Server/commit/8c42d28360550d08948603475c96fc9c438df26e9bc11a479765be1904269a38) and this checkout's candidate. Use two trusted builds in separate directories, Python 3.9+ with SQLite 3.37+ and a non-privileged test account. The script creates its own private data, launches only on random loopback ports and takes no input database.

```sh
python3 -B scripts/test-upgrade.py --previous /path/to/schema-13/dn7-server --candidate target/release/dn7-server
```

The check stops the older service cleanly, copies the complete directory and upgrades one copy. It checks two accounts, three browser sessions, identity links, saved devices, snippets, Free membership and SQLite integrity. One login is retired, then the new build restarts. A downgrade attempt must fail on an isolated copy. The old binary reopens a separate copy of the original snapshot. The test compares the source and backup again at the end.

**A snapshot preserves access as of the backup.** Restoring it can undo later password changes, revocations and accounting decisions. Keep restores isolated from clients and Relay traffic until you have reconciled newer changes and invalidated stale access. An automated production restore procedure remains out of scope. Never point an older executable at your active directory.

## Planned work

- Add authenticated live host key observations, temporary credential delivery and multi-Relay scheduling.
- Extend device access controls and credential management. Test delivery providers, recovery and second-factor enforcement before opening public registration.
- Implement authorized Agent data transport, payment processing, audited reconciliation and dynamic cross-node budgets. The current SQLite design targets a single local control plane.

## Related projects

[DN7 Agent](https://github.com/Digital-Network-7/DN7-Agent) · [DN7 Relay](https://github.com/Digital-Network-7/DN7-Relay) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Server/issues)
