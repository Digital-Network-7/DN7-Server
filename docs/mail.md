# Personal inboxes

**English** · [简体中文](mail.zh-CN.md) · [Server](../README.md)

The Server repository owns provisioning, storage, delivery, search and permissions. The Web App uses the authenticated browser API. This milestone accepts normalized messages on a **private local socket**. It does not change DNS or accept public email. Sending, public registration and attachment downloads stay disabled.

## Private integration

Use the [verified enrollment adapter](enrollment.md) and supply `--mail-dir /absolute/private/path` alongside `--signup-socket`. This option is unavailable with the hosted API. Use a separate canonical directory owned by the service user, mode `0700`, outside the database tree. Place 96 independently random binary bytes in a new `mail.key` with mode `0600`. The service checks a durable verifier and refuses a mismatched key. Back up the key securely and separately. Never overwrite an existing key to fix a startup error.

Each installation creates `inbound.sock` with mode `0600` and checks the peer UID. It refuses an existing socket. Verify that no authority is running before investigating a stale file. The service user is trusted for receipt and storage. Server can read the mailbox. Sender, subject, addressing, attachment metadata and search data remain readable in the private database. Separate keys protect authenticator seeds and the contents of text and quarantined attachments. No SSH credential is involved.

## Activation

All paths use `/api/v1`, [session and CSRF checks](api.md), JSON objects and integer UTC seconds. A permanent account ID survives changes to the email address.

| Request | Body | Result |
| --- | --- | --- |
| GET `/account/protection` | Empty | Authentication, recovery, remaining code count, observation time and session unlock deadline |
| POST `/account/protection/setup` | `{current_password}` | Single enrollment challenge and Base32 secret |
| POST `/account/protection/enroll` | `{challenge_id,code}` | Bind the authenticator and return a recovery pack once |
| POST `/account/recovery/confirm` | `{batch_id,confirmation}` | Confirm saved pack, enqueue provisioning and unlock this login |
| POST `/account/recovery/replace` | `{current_password,code}` | Revoke the old pack and all inbox unlocks, issue another pack |
| POST `/account/protection/unlock` | `{code}` | Unlock this session only |
| POST `/account/protection/lock` | Empty | End the current unlock and cancel its pending removals |

Use a [TOTP authenticator](https://www.rfc-editor.org/rfc/rfc6238.html) with six digits, SHA-1 and 30-second periods. The endpoint accepts one adjacent period in either direction. A matched step is consumed once per account. An enrollment or recovery pack expires in ten minutes after five incorrect attempts at most. A pack contains ten recovery codes, its own confirmation string, a batch ID and a deadline. Store them offline. The service retains keyed tags only. A lost delivery requires a new pack and fresh authentication. The verification email goes to an independent external address. A DN7 inbox cannot recover its owner.

An unlock is evidence of an additional check for up to ten minutes, capped by the browser login. It never grants independent access. Each request checks the live session and confirmed batch again. No mailbox operation receives a lease over 60 seconds. A second browser must unlock separately. Unconfirmed recovery, expired unlocks and revoked sessions block access.

## Receiving and reading

An authorized local worker may resolve a recipient while the browser is signed out. Use one UTF-8 JSON object per Unix connection, half-close the write side, then read one response to EOF. Keep a fresh UUIDv4 delivery ID and the same payload across retries.

1. Submit `{operation:"resolve",delivery_id,recipient}` for the current address. The response `{status:"ready",lease,expires_at}` fixes the destination ID and ownership revision. Use the earliest deadline, counting from before the request. Re-resolving the same delivery ID can refresh the lease only for the original owner and revision.
2. Submit `{operation:"deliver",delivery_id,lease,message:{sender,subject,text,attachments}}`. Each attachment has `{filename,base64}`. A stored receipt deduplicates the payload. A changed destination, conflicting payload or unknown address must never be redirected automatically. An expired lease or lost reply requires a new check of the **same** delivery ID. Do not log the body or lease.

The integration budget is 10 MB per message, including decoded attachments and labels. Free, Pro and Ultra use test quotas of 100 MB, 1 GB and 10 GB respectively. Over-quota delivery retains existing mail. Changes to a plan never erase data. Malformed payloads, paths in filenames and more than 32 attachments are rejected. Attachment names are metadata only. Text is returned as untrusted plain text. Never render it as HTML or load remote objects.

| Request | Purpose |
| --- | --- |
| GET `/mail` | Provisioning status, address version, unread inbox count and bytes |
| POST `/mail/search` | `{folder,query?,since?,until?,after?}` searches sender or subject using lowercase literal text with equivalent Greek sigma forms, inclusive start and exclusive end, 25 messages per page |
| GET `/mail/messages/{id}` | Summary, attachment metadata and the first UTF-8 block |
| POST `/mail/messages/{id}/text` | `{revision,part}` reads subsequent blocks, up to 64 KiB each |
| PUT `/mail/messages/{id}` | Quoted `If-Match`. Actions `read` and `star` take boolean `value`. Other actions are `inbox`, `archive`, `spam`, `trash`, `restore` |

Search supports the four folders, plus `all`, `unread` and `starred` for inbox and archive. A restore returns to the previous folder. The global address may later be reused, while old messages and pending receipts remain tied to the original account.

## Removal and release limits

For an item already in trash, POST `/mail/messages/{id}/removal` with a new `operation_id`, current password and fresh TOTP `code`. Review the decision. POST `/mail/removals/{operation_id}` with `{message_id}` to commit. Both require the exact message revision in `If-Match`. A change or revocation before commit blocks the action. If the result is unclear, GET the same operation and reconcile it. Never start a second deletion as a retry. Committed messages are inaccessible and remain charged to storage until separate retention and destruction policies are approved.

Run `cargo test --frozen --test api enrollment::` in an isolated environment. Public SMTP, MX changes, independent ownership replicas, a real provider, abuse handling, backup restore and final quotas still need separate review. Later work includes composing, replying, forwarding, attachment upload and download, custom folders, rules, aliases, IMAP and SMTP submission.

## Background recovery

Inbox reconciliation and authorization maintenance each wait for one slot on the bounded writer queue. During their five-second deadlines they retry a busy SQLite writer only before the first transaction starts. Request admission remains bounded and nonblocking. Contention still fences volatile grants. A lost writer, a failed operation or commit, a broken schema or a missed deadline stops the service. The next start reads the durable mailbox queue and checks current ownership again.
