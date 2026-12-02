# GoVault Browser Bridge v1

The extension uses `runtime.connectNative('dev.txchen.govault')` (development: `dev.txchen.govault.dev`). Each port is a new unauthenticated session. Production Firefox ID: `browser@govault.txchen.dev`; development: `browser-dev@govault.txchen.dev`. No production Chromium store IDs are assigned yet. Development builds alone accept `GOVAULT_DEV_CHROMIUM_EXTENSION_ID` (comma-separated IDs matching `[a-p]{32}`; one malformed ID disables the entire list).

Chromium launches `gv chrome-extension://<id>/`, optionally followed **on Windows only** by `--parent-window=<decimal HWND>`. Firefox launches `gv <absolute path to dev.txchen.govault.json> browser@govault.txchen.dev` (use the dev host filename and add-on ID together for a dev build). No CLI flag selects host mode. Stdout is binary protocol only.

Each message in either direction is a 4-byte little-endian unsigned byte count followed by exactly that many bytes of one UTF-8 JSON object. The count must be 1–262144 inclusive. EOF, malformed framing, or a non-object ends the connection. The native host connects only to the local Desktop endpoint; its first private-hop frame is `{"identity":"browser@govault.txchen.dev"}`, never supplied by the extension. This identifies the browser launch; it is **not** proof of authentication to Desktop. Pairing requires explicit Desktop consent; an already paired client must prove possession of its bearer on every new port.

Send one request at a time. Every request has `v:1`, a nonempty string `id` chosen by the extension, an `op` and an `args` object. Replies echo `v` and `id`, with exactly one of `result` and `error`:

```json
{"v":1,"id":"1","op":"status","args":{}}
{"v":1,"id":"1","result":{"state":"locked","label":"Work","unlockMethods":["master_password"]}}
{"v":1,"id":"1","error":{"code":"unauthorized"}}
```

## Operations

| op | args example | result example |
|---|---|---|
| `pair` | `{"label":"Firefox on laptop","code":"023951"}` | `{"clientId":"…","token":"…"}` |
| `auth` (begin) | `{"clientId":"…","clientNonce":"…"}` | `{"serverNonce":"…","serverProof":"…"}` |
| `auth` (finish, same port) | `{"clientId":"…","clientProof":"…"}` | `{}` |
| `status` | `{}` | as above |
| `unlock` | `{}` | `{}` (Desktop brought forward; check status after user unlocks) |
| `list_matches` | `{"url":"https://example.org/sign-in"}` | `{"matches":[{"id":"abc","revision":"2026-01-02T03:04:05Z","name":"Example","username":"alice","hasTotp":true,"reprompt":false}]}` |
| `get_secret` | `{"url":"https://example.org/sign-in","id":"abc","revision":"2026-01-02T03:04:05Z"}` | `{"username":"alice","password":"example only"}` |
| `get_totp` | same as `get_secret` | `{"code":"042385","expiresAt":1767323100}` (exclusive Unix seconds) |

Pair only while unlocked: in Desktop Settings enable Browser Integration and open **Pair browser**. Generate a random six-digit comparison code and display it in extension UI before sending `pair`. Desktop shows the same code, extension identity and destination account. Compare both displays before approving. One request per window; denial, timeout, disconnect or session change invalidates approval. On approval Desktop generates a random 32-byte bearer (unpadded base64url). Store it only in extension-private storage; do not sync it, log it or expose it to content scripts. Authenticate before using any other operation. The grant binds the extension, server origin and account ID; disconnect and forget credentials on revoke.

### Mutual authentication on reconnect

Never send the bearer or its digest in `auth`. Generate a fresh random 32-byte client nonce for every attempt. Nonces, bearer and proofs use unpadded base64url. The Desktop returns a fresh random 32-byte server nonce. Set `key = SHA-256(base64url_decode(token))` (raw 32-byte key). For each role (`server` or `client`), compute HMAC-SHA256 with that key over the UTF-8 string `govault-bridge-v1-<role>|<clientId>|<clientNonce>|<serverNonce>`, using the encoded nonce strings exactly as transmitted. Compare the server proof in constant time **before** sending the client proof. On mismatch, disconnect without producing a client proof. The Desktop consumes the challenge on the next `auth` attempt, rechecks the grant, and authenticates only the connection receiving the correct client proof. Disconnect discards the challenge. Do not retry using a previous nonce or proof.

This prevents captured proofs from being reused on a later connection. It does not encrypt subsequent frames or prevent an active intermediary forwarding a live session. Desktop stores the 32-byte MAC key only in the OS credential store, under a host-specific service and client ID, bound to the original grant. The pairings JSON contains only public grant metadata (client ID, identity, account, origin, display labels and pairing time). A missing, unavailable or mismatched credential fails authentication; Desktop never recovers a key from the JSON. Revocation deletes the client's protected credential; disabling integration disconnects all clients and deletes all their credentials. Enabling it again requires fresh pairing. Ordinary Desktop shutdown retains pairings.

`status` reports `locked`, `unlocked`, `signed_out`, or `account_changed` for the paired account only. Never switch accounts on a browser's behalf. `unlockMethods` names available Desktop methods (`master_password`, `app_password`, `touch_id`, `windows_hello`), and is empty when the paired account isn't active. Only request unlock following a user gesture. All credentials and verification prompts stay in Desktop. An app password cannot satisfy a protected item's reprompt.

Use the browser-provided current document URL, not a page-provided string. Recheck the tab/document origin before filling. Repeat the selected ID, revision and actual URL on every fill; a prior match is not a capability. Hidden, trashed, archived, restricted or changed items do not yield secrets. Never send a whole cipher, user key, refresh token, master password, TOTP seed, notes, or arbitrary fields. The only secrets returned are the approved pairing bearer, selected login password, or current TOTP code. A malicious process with full access to either user's application memory or extension storage is outside this boundary.

Stable error codes: `bad_request` (invalid envelope or args), `unsupported_version`, `unknown_op`, `unauthorized` (bad/missing grant), `unavailable` (item, session, or method unavailable), `pairing_closed`, `busy`, `denied`, `timeout`, `internal`. Do not include raw vault data or platform errors. Transport failure has no required JSON reply; reconnect and authenticate again. Never automatically retry a pairing or unlock prompt.
