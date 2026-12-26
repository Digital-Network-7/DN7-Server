# Personal inboxes

**English** · [简体中文](mail.zh-CN.md) · [Server](../README.md)

DN7 Server owns the entire mailbox lifecycle. The Web App displays the inbox through Server's authenticated API. A separate mailbox account or public mail service is not required for DN7 sign-up. External inbound mail, outbound mail and attachment downloads remain closed.

## First milestone

A user receives mail at the current `name@dn7.cn` address. An alert from a hosting provider can arrive while all browsers are signed out. The inbox shows delivery status, unread count and storage usage. Users can search by sender, subject or date, read plain text, mark read or unread, star, archive, mark spam, move to trash and restore. Incoming attachment content stays quarantined. The UI can show its name, size and safety status.

- Bind every mailbox to the permanent account ID. Revalidate the current browser session for each request. Activation requires a verified external recovery address, an independent authenticator and confirmed recovery codes. Never use the personal inbox to recover its own DN7 account.
- Resolve the destination address and ownership revision before accepting a delivery. Retain this identity through retries. Name changes, expiry of a protected name and reassignment must never retarget pending mail or expose a previous owner's history.
- Keep delivery idempotent and enforce storage limits transactionally. Evaluate 10 MB per message and quotas of 100 MB, 1 GB and 10 GB as planning figures. Over-quota delivery must leave stored mail intact.
- Coordinate permanent removal with version and authorization checks. On an ambiguous result reconcile the original operation. Do not issue a second independent deletion.

## Deployment and later work

Inbound processing can run in an isolated worker built from this repository. Keep public listeners and DNS changes off until ownership, independent replication, rejection policy, abuse controls and recovery are verified. Registration codes and account recovery still go to a separate external email address.

Later work includes compose, reply, forward, attachment upload and download, custom folders, rules, aliases, IMAP access and authenticated SMTP submission. [Web App](https://github.com/Digital-Network-7/DN7-WebApp) and [Core](https://github.com/Digital-Network-7/DN7-Core) share the service contract. Use the [Server issue tracker](https://github.com/Digital-Network-7/DN7-Server/issues) for mailbox issues.
