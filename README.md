<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Server</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

The control plane for DN7. It will store account and host data, authorize connection requests, and coordinate the relay nodes that carry live sessions.

> We are planning the first release. No runnable build is available yet.

## Planned features

- Manage accounts, sign-in sessions, device access, and multi-factor authentication.
- Sync saved hosts, credential references, and command snippets across clients.
- Track subscriptions and usage, apply account limits, and select relays using node health and capacity.

## Opening a connection

A client requests access to a saved host. DN7 Server checks the account, selects a relay, and returns a session grant. The client sends terminal and file data directly through that relay. Usage reports return to DN7 Server for accounting.

## Related projects

[DN7 Relay](https://github.com/Digital-Network-7/DN7-Relay) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Server/issues)
