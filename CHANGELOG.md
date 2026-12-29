# Changelog

## 1.10.0

- Added customer password recovery by verified email, including a separate method for accounts with an authenticator.

## 1.9.1

- A reply was read whole before its signature was checked, with no limit, so a reply forged on the way (it takes TLS
  interception) could fill the memory first. Now a reply over 4 MB is refused with `PwfSecurityError` (24 MB for
  `get_resource()`, whose file travels inside the reply), from its Content-Length before a byte is read or as soon as
  more comes in, and the connection is closed. The same limits as the C++ client
- Only a success keeps the heartbeat going. An encrypted failure with a code this client does not know (a code added
  later, a server error) started every count over, so a server that never confirmed the session again left the app
  running. It is now a beat without an answer: `max_heartbeat_failures` in a row end the session with
  `NETWORK_LOST`, as in the clients the SDK generator makes. An encrypted `RATE_LIMITED` uses the
  `max_rate_limited_beats` budget
- Same signing key and API as 1.9.0: `pip install -U pwfauth`

## 1.9.0

- **Signed replies, version 2 (PWF-REPLY-V2).** Every request sends `X-PWF-Reply-Version: 2`, and a reply only counts
  when its signature also covers the query string, the `Authorization` header and the app secret that request carried.
  A proxy that put another license key in `Authorization`, sent a plain call such as `account_login()` to another app
  with that app's secret, or added a query string got a reply that 1.8.0 accepted: 1.9.0 refuses it with
  `PwfSecurityError`. A reply signed the old way (PWF-REPLY-V1) is refused too, so taking the version header away on
  the way gets nothing past it
- `verify_reply()` checks V2 unless you pass `version=1`; `reply_material()` builds the signed text of either version
- Same signing key, same API otherwise: `pip install -U pwfauth`. pwfauth.com signs both versions, so 1.8.0 and older
  keep working

## 1.8.0

- **One machine id on every Windows PC.** The id is the MachineGuid read from the registry itself (`winreg`, its
  64-bit view), so a 32-bit Python on 64-bit Windows now sends the same id as a 64-bit one and as the .NET and Node
  clients. Before, the client ran `reg` from the PATH: in a 32-bit process that reads the 32-bit view, where
  MachineGuid is missing, so it sent the host name, and a `reg.exe` planted in the program's folder or on the PATH
  could answer in its place
- **No stand-in.** When Windows gives no MachineGuid, `login()`, `account_login()` and `create_trial()` raise
  `PwfHardwareIdError` (a `PwfError`) instead of sending the host name, or `"unknown-host"` when even that failed,
  which other PCs share. The constructor no longer reads the id: `hardware_id` is read on first use. Linux sends
  `/etc/machine-id`, macOS its platform UUID (`/usr/sbin/ioreg` by its full path), and a Linux system without a
  machine id (some containers) its host name
- **Customers keep their seat.** When this PC sent another id under 1.7.0 or older, `login()`, `account_login()` and
  `create_trial()` send it along as `hwid_prev`, and the server moves a key, an account or a used trial still bound
  to it to the new id, once. `get_previous_hardware_id()` returns that old id (None when there is none). Nothing is
  sent when you pass `hardware_id=` yourself
- Same signing key, same API otherwise: `pip install -U pwfauth`

## 1.7.0

- **Support ID.** `support_id` is the 8-digit number of the signed-in key or customer account (for example
  `"48271935"`), read from the sign-in reply (`user.support_id`) by `login()` and `account_login()`, and None again after
  `logout()` or an ended session; `res.license.support_id` has it too. Show it in your program so customers give your
  support that number instead of their key; type it in the panel's search (Licenses or Users) to find the key or the
  account. It can't sign in or redeem anything. Docs: https://pwfauth.com/docs?p=licences#support-id
- Same signing key, same API: `pip install -U pwfauth`. On a server that does not send it, `support_id` stays None.

## 1.6.0

- **Add-ons.** Extra content the signed-in customer unlocks with an add-on key, on the same session (a map pack, a
  skin set, a Pro mode), made in the panel under App settings -> Add-ons. `redeem_addon(key)` adds a key and returns
  the `Addon` it unlocked; `addons` is the tuple the customer has (from the sign-in reply, every heartbeat and the
  add-on calls), `has_addon("night_city")` checks one by its code, and `on_addons_changed` is called when a heartbeat
  brings a different list (the developer gave or took one in the panel, or one ran out). `get_addons()` asks for the
  list on its own. Refusals: `PwfErrorCodes.ADDON_KEY_NOT_FOUND`, `ADDON_KEY_USED`, `ADDON_UNAVAILABLE`.
  Docs: https://pwfauth.com/docs?p=applications#addons
- **Protected files.** `get_resource(name)` fetches a file your program needs that is kept on the server and given
  only to a signed-in program (App settings -> Files). Each customer's copy carries their own mark; the SHA-256 the
  server sends is checked. A file locked to an add-on goes only to customers who have it.
- Same signing key, same checks, same API: `pip install -U pwfauth`.

## 1.5.0

- **User variables.** Small values your program keeps on the PWF Auth server for the signed-in
  customer (a key or an account), that follow them to a new PC and that you can see and edit in
  the panel: `set_variable(name, value)`, `get_variable(name)` (None when never set),
  `get_variables()` and `delete_variable(name)`. Docs: https://pwfauth.com/docs?p=variables
- `PwfRefusedError`: what those typed calls raise when the server refuses (`error_code`,
  the message, `response`). The calls that return a `PwfResponse` are unchanged.
- Same signing key, same checks, same API: `pip install -U pwfauth`.

## 1.4.0

- Some networks block the name `pwfauth.com` (Etisalat in the UAE answers "no such domain"),
  so the app could not reach the license server without a VPN. When a request gets no reply
  at all, it now goes to the same server under its second name, `https://pwfauth.net`.
- Only when the request certainly never reached a server (the name does not resolve, no
  connection, a certificate that is not ours), or timed out before this client ever got a
  reply. A reply, even an error reply, is never sent to the other name.
- Once `pwfauth.net` answers, the client stays on it. Both names are fixed in the library;
  `base_url` still accepts only `https://pwfauth.com`. Same signing key, same checks, same API:
  update with `pip install -U pwfauth`.

## 1.3.1

- A request that got no reply at all, usually a connection closed on the way (Windows error
  10054, "An existing connection was forcibly closed by the remote host"), is now sent once
  more on a new connection, 0.3 s later. Before, such a call raised `PwfHttpError`
  "Could not reach the license server".
- Only that case is retried: a reply (even an error reply), a reply that drops while it is
  read, a timeout and a certificate that fails are never sent twice.
- Same signing key, same API: update with `pip install -U pwfauth`.

## 1.3.0

- New server signing key: replies are verified against the new pinned public key (RSA-3072,
  PWF-REPLY-V1 unchanged). 1.2.0 pins the previous key and cannot talk to the current server:
  update with `pip install -U pwfauth`.

## 1.2.0

- Pin the production HTTPS origin and independently verify every server response.
- Reject missing, forged, tampered and replayed responses before parsing.
- Disable redirects in the default transport. Custom transports are trusted application code and must retain TLS validation and disable redirects.


All notable changes to the [`pwfauth`](https://pypi.org/project/pwfauth/) package.
Versions follow [semantic versioning](https://semver.org).

## 1.1.0 — 2026-10-05

Brings the Python client level with the .NET client (`PWFAuth` 1.3.0).

### Security

- **The kill switch cannot be dodged by moving the clock.** The server refuses a request
  whose timestamp is more than five minutes off with a plain `CRYPTO_ERROR`. In 1.0.x the
  heartbeat treated that as transient and kept the session alive forever, deaf to bans.
  - Now only an encrypted reply counts as an answer.
  - `max_heartbeat_failures` beats in a row without one end the session. The causes can
    be no reply, a plain refusal, or a reply that fails verification.
  - The session ends with `CLOCK_SKEW` when every refusal blamed the clock, and with
    `NETWORK_LOST` otherwise.
  - HTTP 429 has its own budget, `max_rate_limited_beats` (10).
- **A fake plain "success" is refused.** The encrypted endpoints (login, heartbeat,
  check_key, app content) seal every reply once the server has accepted the app secret. A
  plain `{"success": true}` therefore came from a proxy, a hosts-file redirect or a fake
  server.
  - It now raises the new `PwfSecurityError`. In 1.0.x it signed the user in.
  - In the heartbeat it counts as an unanswered beat.
- **The server's kill codes end the session.** `ends_session()` now knows `BANNED`,
  `PAUSED`, `EXPIRED`, `HWID_RESET`, `MAINTENANCE`, `SESSION_REVOKED`, `SESSION_EXPIRED`
  and `SESSION_MISMATCH`. 1.0.x only knew `KEY_BANNED` and similar names, which the server
  never sends. A ban therefore ended the session one beat late, with "Session not found or
  already expired" instead of the ban message.

### Added

- A wrong system clock repairs itself. The server's clock refusal carries
  `"reason": "CLOCK_SKEW"` and `server_time`. The client shifts its timestamps by the
  difference (`clock_offset_seconds`) and sends the request once more. Only one retry per
  call, and only for a plain reply. Opt out with `auto_correct_clock=False`.
- `reset_hardware_id(license_key, reason=None)`: an instant self-service move to a new PC
  (`POST /api/customer/reset-hwid.php`).
  - It unbinds every device of the key and ends its sessions.
  - It is subject to the app's switch and cooldown (12 hours by default).
  - The reason defaults to "Reset from app", up to 255 characters.
- `register_account_with_key(username, password, license_key, email=None)`. The account
  gets the key's time and device limit, and the key is used up.
  `register_account(username, password, license_key=None, *, email=None)` now makes the
  key optional and accepts an e-mail.
- `redeem_key(license_key, username=None, password=None)` adds a key's time to an account
  (`POST /api/auth/account-redeem.php`). It works with the username and password, or
  through the session opened by `account_login()`.
- `run_heartbeat()`: the heartbeat loop, blocking, for console apps and services.
- `PwfClient` options: `max_rate_limited_beats`, `auto_correct_clock` and
  `max_clock_drift_seconds`.
- `PwfClient` properties: `license_key`, `heartbeat_interval` and `clock_offset_seconds`.
- `PwfResponse` fields: `is_enveloped` and `status_code`.
- `PwfErrorCodes` covers everything the server sends:
  - kill codes: `BANNED`, `PAUSED`, `EXPIRED`, `SESSION_REVOKED`, `SESSION_MISMATCH`;
  - sign-in: `INVALID_KEY`, `INVALID_CREDENTIALS`, `DEVICE_LIMIT`, `OPEN_ACCESS_LIMIT`,
    `KEY_REDEEMED`;
  - trials: `TRIAL_DISABLED`, `TRIAL_USED`, `TRIAL_LIMIT`;
  - moves: `KEY_NOT_ACTIVE`, `NO_HWID`, `SELF_RESET_DISABLED`;
  - accounts on keys: `KEY_REQUIRED`, `KEY_ALREADY_USED`, `KEY_IN_USE`, `ALREADY_LIFETIME`,
    `USERNAME_EXISTS`;
  - others: `CRYPTO_ERROR`, `CLOCK_SKEW`.

### Fixed

- `check_update()` sent `version`; the server reads `v`. Every call was refused with
  "current_version is required". It now also sends `channel` (new argument, default
  "stable"), the hardware ID and the signed-in key.
- `change_account_password()` sent `old_password`; the server reads `current_password`, so
  every call was refused. The 1.0.x keyword `old_password=` is still accepted.
- `track_social_click()` sent a platform name; the server counts by `link_id`. It now
  takes the link's numeric id from `get_app_info()`.
- `get_slides()` now sends `{"action": "get_slides"}`, as the endpoint documents.
- The heartbeat uses the interval the server sends at login (at least 5 seconds) instead
  of a fixed 60 seconds. `heartbeat_seconds` still overrides it.
- The README example called `sys.exit()` inside `on_session_ended`. That callback runs on
  the heartbeat thread, where `sys.exit()` ends only that thread and the app kept running.
  The example now uses `os._exit()`, and the README shows the Tkinter way.

### Changed

- `logout()` returns `None` instead of raising when there is no session, and when the
  server cannot be reached. The local session is cleared either way, and the server ends
  its session on its own timeout. Its docstring no longer claims it frees the device seat:
  the key stays bound to this machine.
- `stop_heartbeat()` returns at once. A beat already in flight finishes quietly, and
  `on_session_ended` never fires after a logout.
- A failing HTTP status without the API's JSON shape raises `PwfHttpError` with that
  status, for example 401 for a wrong app secret.
- `request_hardware_reset()` is deprecated, with a `DeprecationWarning`: the dashboard does
  not show those requests. Use `reset_hardware_id()`.
- `User-Agent: pwfauth-python/1.1.0 (+https://pwfauth.com)`.
- Project links point to the documentation (`/docs`) and to the public source repository.

## 1.0.1 — 2026-08-04

- Send a `User-Agent`: urllib's default is blocked by Cloudflare in front of pwfauth.com.

## 1.0.0 — 2026-08-04

- First release.
