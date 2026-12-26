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

## Names

Use 3–32 ASCII letters, digits, dots, underscores or hyphens. Start and end with a letter or digit. Consecutive dots and reserved names are rejected. The service normalizes ASCII case and supplies the fixed `@dn7.cn` suffix.

- `GET /account/name` returns `{name,revision,year,remaining,next_reset_at,observed_at,suggest_name,protected}`. Times use UTC seconds. A protected name is null or `{name,expires_at,can_restore}`.
- For an automatically assigned name, the Web App may offer a change on first entry. To skip, send an empty JSON object to `POST /account/name/dismiss` with the CSRF token and quoted revision. This records the choice without spending the allowance or changing address ownership.
- `PUT /account/name` needs the session CSRF token, a quoted revision in `If-Match`, and `{current_password,change}`. For a rename use `{action:"rename",name}`. To release an earlier protected name, ask for confirmation and include its exact value in `change.release`. To return to it use `{action:"restore",name}`.
- One rename is available per calendar year starting January 1 at 00:00 in Beijing. Unused changes do not accumulate. The previous name is protected for exactly 30 days, with a single return. A return consumes the current year's allowance, including after New Year. No repeated swap is allowed.
- Before changes, warn about external systems still using an old address. Only the current address can sign in. No personal mail is forwarded during the protection period. Old mail and assets follow the permanent ID. On a stale revision (412), expired proof (400), conflict (409), or uncertain response, read the profile again before acting. Never silently confirm release of a different name.

## Private verification adapter

The local socket must be in a canonical, private directory belonging to its owner, with no group or other permissions on either path. Server checks the peer UID on every connection. The adapter must also restrict its caller. One JSON object is followed by a write half-close. Reply within three seconds and close. The response limit is 256 bytes.

| Operation | Additional request fields | Reply |
| --- | --- | --- |
| `send_code` | `to, code, challenge_id, account, expires_at` | Exact bytes `OK` only after accepting delivery |
| `verify_mini` | `platform_code` | `{"subject":"opaque-app-scoped-id"}` only after checking issuer, application, expiry and single use |

Keep the channel private, discard raw codes after use and never log bodies. For offline tests use `cargo test --frozen --test api enrollment::`. It uses a temporary database and in-memory test adapter. It sends no email and contacts no platform.
