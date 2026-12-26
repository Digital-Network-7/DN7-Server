# DN7 usernames and verified enrollment

**English** · [简体中文](enrollment.zh-CN.md) · [Browser API](api.md)

## Availability

Public registration stays closed. The hosted Web App API excludes registration, platform sign-in and name changes. For isolated integrations use a loopback origin and a private verification adapter. An existing database gains empty address tables. No legacy email, test registration, or display name grants address ownership.

| Same-origin mode | GET /auth/registration | Available actions |
| --- | --- | --- |
| Default local test mode | `{"mode":"local"}` | Legacy test accounts using an external email. No DN7 names. |
| `--signup-socket /absolute/private/path` | `{"mode":"verified"}` | Verified flows below. Legacy registration is removed. |

Only enable the second mode on a private test installation. These transactions are local. Independent ownership confirmation, production abuse controls, and a real provider integration remain gates for public access. Never infer a registration mode after a network or decoding error.

## API

Use the origin, session and error controls in the [browser API](api.md). Paths are relative to `/api/v1`. An account has a permanent ID and one current login address. A MiniApp subject and a normalized auxiliary address can each belong to only one verified account.

1. `POST /auth/signup/start` with `{source:"web",name,auxiliary_email}` or `{source:"mini",platform_code,auxiliary_email}`. A valid request returns 202 and `{challenge_id,email,expires_at}`. No name is reserved yet. The MiniApp gets `wx` and eight random lowercase letters or digits. Each unused platform code is verified by the adapter. Auxiliary addresses must be outside dn7.cn and its subdomains. The limit per minute is three starts per address and 60 overall.
2. `POST /auth/signup/verify` with `{challenge_id,code}`. Send all six digits, including initial zeros. A successful response is 200 with a one-time `{grant}`. Five incorrect codes end the attempt. A challenge, its code and its grant all expire ten minutes after issuance or on restart. A grant cannot authorize a session, a different challenge or any asset request.
3. `POST /auth/signup/finish` with `{challenge_id,grant,password}`. A valid grant, password and available name create the account in one transaction. The 201 response contains only `{email}`. Sign in separately with the complete address and password. Never persist a code, grant or password in a client store.
4. `POST /auth/mini/login` with a fresh `{platform_code}`. A verified bound identity receives a normal session for its existing ID, including after rename. An unknown binding yields 404. Registering over a binding yields 409. Neither action changes existing credentials. All browser and MiniApp sessions use the same revocation checks.

Server records a login generation before asking the private adapter to verify a platform identity. If that identity was bound, suspended, restored or signed out everywhere during verification, the in-flight login is rejected. Obtain a new one-time assertion. Another account's changes do not block this login.

## Link an existing account

Use this only with verified enrollment. No public route, automatic account merge or silent sign-in is available. Each side must review the full address. Use the codes only on your own devices. Keep them in memory, out of URLs, logs, screenshots and shared storage.

1. The signed-in browser reads `GET /account/mini` for `{account,linked,method}`. The method is `authenticator` for an enrolled account, otherwise `email` to the already verified auxiliary address. Browser writes require the originating session and its CSRF token. Call `POST /account/mini/start` with `{current_password,confirm:true}`. A 201 returns those fields plus `challenge_id,link_code,observed_at,expires_at`. A new request replaces the old one after password verification. Each owner has three starts per minute, the service has 60.
2. In the signed-out MiniApp, enter the eight-character code and send `POST /auth/mini/link/preview` with `{link_code,platform_code}`. A 200 returns `{account,proof,observed_at,expires_at}`. Display that account for explicit review. The proof cannot be used for registration, sign-in or access to assets.
3. After approval, send `POST /auth/mini/link/approve` with `{proof,account,platform_code,confirm:true}`. A **new** platform assertion must verify the same identity. A 200 returns `{approval_code,observed_at,expires_at}` exactly once. Preview and approval share 120 identity checks per minute. Neither response creates a session.
4. Enter that second eight-character code and the six-digit factor in the original browser. Confirm the sign-out warning and send `POST /account/mini/confirm` with `{challenge_id,approval_code,factor_code,confirm:true}`. A 204 binds the same UID, invalidates conflicting signup proofs and revokes all user sessions in one transaction. Sign in separately. A 409 never combines accounts. If the response is lost, check the current session and binding before starting another attempt.
5. Before completion either side can cancel. Use `POST /account/mini/cancel` with `{challenge_id}` in the browser or `POST /auth/mini/link/cancel` with `{proof}` in the MiniApp. A 204 confirms the pending attempt is no longer usable. This cannot undo a completed link.

Both entry codes use A–Z and 2–7. Times are Unix seconds. Neither side may extend the original deadline of at most 120 seconds or the browser session, whichever ends first. Five failed final checks invalidate the attempt. Restart, sign-out, rename or factor replacement also invalidate it. A missing authenticator key never permits email fallback. Never replay a mutation after an ambiguous response.

## Names

Use 3–32 ASCII letters, digits, dots, underscores or hyphens. Start and end with a letter or digit. Consecutive dots and reserved names are rejected. The service normalizes ASCII case and supplies the fixed `@dn7.cn` suffix.

- `GET /account/name` returns `{name,revision,year,remaining,next_reset_at,observed_at,suggest_name,protected}`. Times use UTC seconds. A protected name is null or `{name,expires_at,can_restore}`.
- For an automatically assigned name, the Web App may offer a change on first entry. To skip, send an empty JSON object to `POST /account/name/dismiss` with the CSRF token and quoted revision. This records the choice without spending the allowance or changing address ownership.
- `PUT /account/name` needs the session CSRF token, a quoted revision in `If-Match`, and `{current_password,change,expected_year}`. The clients include the exact Beijing year shown at review for both a rename and a return. If that year changes before the transaction commits, HTTP 412 `name_year_changed` leaves the allowance, revision and addresses unchanged. Read the profile again and ask for confirmation. Older clients omitting the optional year keep the original commit-year behavior. For a rename use `{action:"rename",name}`. To release an earlier protected name, ask for confirmation and include its exact value in `change.release`. To return to it use `{action:"restore",name}`.
- One rename is available per calendar year starting January 1 at 00:00 in Beijing. Unused changes do not accumulate. The previous name is protected for exactly 30 days, with a single return. A return consumes the current year's allowance, including after New Year. No repeated swap is allowed.
- Before changes, warn about external systems still using an old address. Only the current address can sign in. No personal mail is forwarded during the protection period. Old mail and assets follow the permanent ID. On a stale revision (412), expired proof (400), conflict (409), or uncertain response, read the profile again before acting. Never silently confirm release of a different name.

## Replace a lost auxiliary address

This private flow requires both verified enrollment and the mailbox key store. All paths below require a live user session. All writes require its CSRF token. Never send the current DN7 address, the original external address, an owner ID or the authenticator seed as a proof. The Server resolves the owner and the previously verified address itself.

| Action under `/api/v1/account/auxiliary` | Body | Result |
| --- | --- | --- |
| GET | None | 200 with `account,observed_at,eligible,pending` |
| POST `/start` | `current_password,authenticator_code,new_email,confirm:true` | 201 with `challenge_id,observed_at,expires_at` |
| POST `/request` | `challenge_id,email_code,recovery_code,confirm:true` | 202 with status and a pending request |
| POST `/review` | Same fields as start plus the exact `request_id` | 201 with a fresh challenge for the same new address |
| POST `/confirm` | `request_id,challenge_id,email_code,confirm:true` | 204, external address changed, all ordinary sessions revoked |
| POST `/cancel` | `request_id,confirm:true` | 204, that request and its review revoked |

The server reports eligibility to start a request when a confirmed pack has an unused recovery code. A pending request also prevents starting another one. A short challenge lasts at most five minutes and ends on logout, expiry, restart or five failed checks. Codes never appear in a response. Submitting a valid request consumes one saved code once. Cancellation does not return it. The external address must be unique, outside dn7.cn and its subdomains.

`pending` is null or `{request_id,created_at,stage,review_at,expires_at}` in Unix seconds. Neither external address appears in this status.

- `notifying` waits for a durable acknowledgement of a warning addressed to the original mailbox. The old mailbox does not have to respond. The review date is null. If delivery is still unconfirmed after 24 hours the request expires.
- `waiting` lasts 72 hours from that acknowledgement. Normal logout preserves the wait. A change to the password, login generation, account suspension, username, MiniApp link, original factor or recovery batch invalidates it.
- `review` is open for 24 hours, with an exclusive end. Sign in again, re-enter the exact new email, current password and fresh authenticator code. Then explicitly confirm with a fresh email code. The short challenge cannot extend the review. Expiry never changes an address. A successful commit keeps the UID, name, device trust and inbox, ends every ordinary session, and queues separate warnings to the old and new addresses.

Refresh status after an interrupted write. Never resubmit a request automatically, including after a relogin. Resolve a stale request or concurrent address claim by reading current state. Recovery uses the persisted browser clock and an additional monotonic guard during each process lifetime. After restart the long wait depends on the server clock. A reliable time source remains a deployment requirement.

## Private verification adapter

The local socket must be in a canonical, private directory belonging to its owner, with no group or other permissions on either path. Server checks the peer UID on every connection. The adapter must also restrict its caller. One JSON object is followed by a write half-close. Reply within three seconds and close. The response limit is 256 bytes.

| Operation | Additional request fields | Reply |
| --- | --- | --- |
| `send_code` | `to, code, challenge_id, account, expires_at` | Exact bytes `OK` only after accepting delivery |
| `send_link_code` | `to, code, challenge_id, account, expires_at` | Exact bytes `OK` after accepting a separate binding notification with a sign-out warning |
| `send_auxiliary_code` | `to, code, challenge_id, account, purpose, expires_at` | Exact bytes `OK` for the new address. The purpose is `request` or `review`. |
| `security_notice` | `delivery_id, to, account, event, occurred_at` | Return `OK` only after durable acceptance. Deduplicate by delivery ID across reconnects and restarts. Events are `auxiliary_requested`, `auxiliary_cancelled`, `auxiliary_changed`. |
| `verify_mini` | `platform_code` | `{"subject":"opaque-app-scoped-id"}` only after checking issuer, application, expiry and single use |

Keep the channel private, discard raw codes after use and never log bodies. For offline tests use `cargo test --frozen --test api enrollment::`. It uses a temporary database and in-memory test adapter. It sends no email and contacts no platform.
