# Browser API

**English** · [简体中文](api.zh-CN.md) · [Run the server](../README.md#run)

All paths below are relative to `/api/v1`. By default use same-origin fetch. Send a JSON object with named fields for each nonempty request. Unknown fields, duplicate keys and positional alternatives to objects are rejected. The default request body limit is 16 KiB. [Host key reviews](host-keys.md) accept at most 4096 bytes. Responses include `Cache-Control: no-store`. Keep tokens out of URLs, persistent browser state, proxy logs and analytics.

With `--webapp-api`, only `https://app.dn7.cn` can use credentialed fetch against `https://api.dn7.cn/api/v1/`. Set `credentials: "include"` on every request, including login. The proxy must preserve `Host: api.dn7.cn`, `Origin: https://app.dn7.cn` and `Sec-Fetch-Site: same-site` even on reads and preflights. Registration is unavailable. The cookie and CSRF checks below still apply.

OPTIONS accepts the route's GET, POST, PUT or DELETE method and the headers `Accept`, `Content-Type`, `If-Match`, `X-CSRF-Token`, `Idempotency-Key` and `X-Ticket-Generation`. The browser can read `ETag` and `Retry-After` on responses.

## Account

The registration row below is for local fixtures with an external address. See [verified enrollment and username changes](enrollment.md) for the isolated DN7 flow.

| Request | Body | Successful response |
| --- | --- | --- |
| `POST /auth/register` | `{email,password}` | 201 with sign-in |
| `POST /auth/login` | `{email,password}` | 200 with a fresh session |
| `GET /auth/me` | Empty | 200 with the current session |
| `POST /auth/logout` | Empty | 204 and cookie expiry |

Registration, login and the current session return `{user:{id,email,plan},csrf_token}`. Account names are trimmed ASCII email addresses normalized to lowercase. Passwords are 12–128 UTF-8 bytes without normalization. Password verification uses [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) with a fresh salt, 19 MiB, two passes and one lane. Two hashes may run at once. The server limits attempts per 60-second window to 10 per normalized email and 240 in total. Registration and login share the counters. This local limit needs edge controls before opening sign-up to the internet.

The [host-only cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) `__Host-dn7_session` uses `Path=/`, `Secure`, `HttpOnly` and `SameSite=Strict`. Sessions expire after 24 hours. Registration and login replace the browser's prior session. Separate browsers remain signed in. Logout invalidates the current session in storage before clearing the cookie.

Send the exact configured `Origin` on writes. Except at login and registration, also send `X-CSRF-Token` with the current `csrf_token`. Keep that value in memory and restore it with `GET /auth/me` after a reload. It remains stable until the session changes. Never automatically retry a write under another account. See [OWASP's CSRF reference](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).

### Browser logins and password changes

Use the same session, origin and CSRF requirements as above. These controls manage the DN7 account. SSH credentials, paired Agents, active membership, inventory and saved host key decisions are independent.

| Request | Body | Result |
| --- | --- | --- |
| `GET /account/logins` | Empty | 200 with `{current,others,next_cursor}` |
| `DELETE /account/logins/{id}` | Empty | 204 for one other active login owned by this user |
| `POST /account/logins/revoke-others` | `{current_password}` | 204, preserves this browser login |
| `PUT /account/password` | `{current_password,new_password}` | 204, expires the cookie and signs out every browser, including this one |

**Read.** The current login and each of up to 25 other logins have exactly `{id,browser,platform,issued_at,expires_at}`. The ID is an independent UUIDv4, never a credential. Times are integer UTC seconds, 86400 seconds apart. Browser hints are `edge`, `firefox`, `chrome`, `safari` or `other`. Platform hints are `ios`, `android`, `windows`, `macos`, `linux` or `other`. Hints are unverified and may be wrong. The Server stores neither raw User-Agent strings nor network addresses with these logins. Older logins display `other` after [migration 14](../migrations/0014_browser_logins.sql).

Other logins are ordered by newest issue time, then ascending ID. Append `?after=<next_cursor>` when the cursor is non-null. It names the last other item on a full page. If a cursor expires or becomes invalid, the server returns 412. Refresh the list from the beginning before continuing. New activity can change the list between requests.

**End access.** This browser cannot revoke itself through the individual route (409). Use logout. An expired, absent or foreign login returns 404. Ending a login retires its pending and active SSH and file access in the same database transaction. Already committed uploads cannot be rolled back. Inspect uncertain outcomes before retrying.

**Verify.** Bulk retirement and password change require the current password. A mismatch returns 403 `current_password_invalid` and leaves the login intact. The new password must differ, with the same UTF-8 byte bounds as registration. Rechecks share a separate 60-second window of five per account and 60 per instance. All password work remains subject to the same two-worker limit. A 429 response includes `Retry-After`. The final transaction revalidates the browser, owner, password verifier and login generation. A concurrent operation can return 401 or 412. A verification started under a retired generation cannot authorize a fresh login.

The [browser clock](../src/account/time.rs) records observed expiry independently of the membership period. An expired login is removed before a rejected request can roll back its retirement. During clock regression, credentials issued in the future cannot be used, and new registrations and logins return 503 until the clock catches up. Correct the system clock before retrying. Do not reset clock rows or restore old authorization data.

Never replay a change after losing the response. Refresh the login list or explicitly sign in again. See the [account tests](../tests/security/mod.rs), [terminal revocation](../tests/terminal/mod.rs) and [file revocation](../tests/transfer/authorization.rs).

## Inventory

Both `/identities` and `/devices` require sign-in. Use these request shapes for creation and full replacement.

```json
{
  "name": "Operations",
  "username": "operator",
  "kind": "private_key"
}
```

```json
{
  "name": "Gateway",
  "host": "gateway.example.invalid",
  "port": 22,
  "group": "Operations",
  "tags": ["linux", "edge"],
  "identity_id": null
}
```

- Names contain 1–80 characters. The SSH username contains 1–64 characters without whitespace. An identity's kind is `password` or `private_key`. Both describe a login method only. There is no credential field.
- Use an ASCII DNS name, an IPv4 address or a bare IPv6 literal with an integer port from 1 to 65535. Saving an address does not authorize a network connection.
- Set `group` to a string up to 64 characters, or `""` for ungrouped. Use up to 16 tags of 1–32 characters each. The server trims them and keeps the first occurrence.
- An identity reference must belong to the same account. Pass `null` to detach a device. Detach all linked devices before deleting an identity.

| Method and path | Result |
| --- | --- |
| `GET /devices` | 200 with `{items,next_cursor}`. Up to 100 records by UUID, ascending. When the cursor is non-null, append `?after=<cursor>` to the next request. |
| `POST /devices` | 201 with the saved record and a strong ETag. |
| `GET /devices/{id}` | 200 with the record and ETag. Other accounts' records return 404. |
| `PUT /devices/{id}` | 200 with the replacement and its next ETag. |
| `DELETE /devices/{id}` | 204. |

Replace `devices` with `identities` for the same operations. The server adds `id` and a numeric `version`, starting at 1. Omit them from input. PUT and DELETE require the exact current tag, such as `If-Match: "1"`. On 412, reload and resolve the conflict before resubmitting. Cursors do not establish a snapshot across requests.

## Personal snippets

Use `/snippets` with the same five inventory operations, account isolation, pagination and ETags. The server supports up to 500 snippets per account. Only new records can return HTTP 409 with `snippet_limit`. Existing entries can still be edited or removed at capacity.

```json
{
  "name": "Working directory",
  "command": "pwd"
}
```

A trimmed name contains 1–80 Unicode characters. The command is a single line of up to 2,048 UTF-8 bytes with at least one non-whitespace character. Its original spacing and spelling are preserved. Both fields reject Unicode control and format characters, line and paragraph separators, and default ignorable code points.

Server stores the text as readable account data. Keep passwords, keys and tokens out of snippets, logs and analytics. Saving or retrieving never runs or expands the text. There is no execution endpoint. A client must let the user review the exact text and destination before sending anything to a terminal.

## Errors

The application returns `{"error":{"code":"invalid_input"}}` for validation failures. A timeout or proxy error may have no JSON body. Reconcile state before repeating a write with an unknown outcome.

| HTTP status | Code |
| --- | --- |
| 400 | `invalid_input` |
| 401 | `unauthorized`, `invalid_credentials` |
| 403 | `origin_denied`, `csrf_invalid` |
| 404, 405 | `not_found`, `method_not_allowed` |
| 409 | `email_taken`, `invalid_identity`, `identity_in_use`, `snippet_limit` |
| 412, 428 | `version_conflict`, `precondition_required` |
| 413, 415 | `payload_too_large`, `unsupported_media_type` |
| 429, 503 | `rate_limited`, `unavailable` |

The API tests cover [account isolation and concurrent edits](../tests/api.rs). The [restart test](../tests/process.rs) uses a standalone process with temporary state.

Terminal authorization uses the same account cookie and CSRF checks. See the [terminal API](terminals.md) for the additional operation key and version checks.

[Agent pairing and status](agents.md) use the same browser login. Approval is bound to the particular login that viewed the preview.

`GET /api/v1/account/membership` returns the current [personal entitlement, catalog and UTC period](membership.md). Registration, login and session reads return the effective tier in `user.plan`.

`GET /api/v1/account/usage` accepts an optional `limit` from 1 to 12 for [monthly usage history](membership.md#usage-history). Its default is six UTC calendar months. It reads only the authenticated owner.
