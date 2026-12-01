# 0003 — ADR-0007 assumptions A1–A6 (Q-029)

## Question
Verify from primary sources the [ASSUMED] facts A1–A6 in `instruction/adr/0007-network-management-api.md` (line 41). All pages accessed 2026-12-01 (T1 lookup, research-analyst). ADR not edited.

## Answers

### A1 — Browsers create non-extractable ES256 WebCrypto keys everywhere; Ed25519 in current releases. Verdict: CONFIRMED (Ed25519 with a version floor)
- ECDSA P-256 with `extractable=false`: MDN states for asymmetric pairs the `extractable` flag governs the private key only; generateKey is "Widely available" since Jan 2020. https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/generateKey
- Ed25519: Chrome/Chromium 137 ships it by default (Intent to Ship, chromestatus feature 4913922408710144; caniuse: Chrome 137+ supported). https://groups.google.com/a/chromium.org/g/blink-dev/c/T2kriFdjXsg ; https://caniuse.com/mdn-api_subtlecrypto_generatekey_ed25519 . Firefox and Safari: only reported by secondary sources in my results; exact versions not read from a vendor page.
- Gap: MDN page text I got has no explicit example of non-extractable Ed25519; the generic rule applies but I did not see it stated for Ed25519 specifically.
- ADR change: state Ed25519 floor as "Chrome >= 137; Firefox/Safari: verify against MDN compat table at implementation time", and keep ES256 as the baseline algorithm with Ed25519 optional/feature-detected.

### A2 — Windows native WebAuthn API lets the caller supply client data, so a native client picks `origin`. Verdict: PARTLY (structure confirmed; "origin is unchecked" not stated)
- `WEBAUTHN_CLIENT_DATA.pbClientDataJSON` is a caller-provided "UTF-8 encoded JSON serialization of the client data", hashed with caller-named `pwszHashAlgId`. https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_client_data (page updated_at 2026-06-18).
- The page does not say whether Windows validates origin/RP ID against the caller; no primary source found for that. The ADR's server MUST NOT rely on origin being honest anyway (it is client-asserted); the server's origin allow-list is the control.
- ADR change: reword to "the Windows API accepts caller-built client data JSON; the server treats `origin` as caller-asserted"; do not claim Windows enforces or ignores it.

### A3 — libfido2 has no hybrid (phone) transport. Verdict: CONFIRMED for the library's own transports; UNKNOWN for the Windows webauthn.dll pass-through
- libfido2 docs list USB HID, NFC, and Windows Hello abstraction (`USE_WINHELLO`, `windows://hello`); no BLE/hybrid mentioned. https://developers.yubico.com/libfido2/
- Repo tree and `src/fido.h`/`src/winhello.c` contain no hybrid/caBLE code; 1.17.0 NEWS (2026-04-15) lists no hybrid. https://github.com/Yubico/libfido2 (NEWS, accessed via raw.githubusercontent.com).
- Windows 11 itself implements hybrid in the OS (Mozilla bug 1543674 comments, secondary). Whether a libfido2 `windows://hello` call can surface the phone option is not documented -> UNKNOWN.
- ADR change: say "libfido2 over USB/NFC has no hybrid; on Windows the OS dialog may offer it via webauthn.dll (unverified)". CLI client support claim stays valid.

### A4 — Synced passkeys report signCount 0. Verdict: CONFIRMED in spec terms; vendor-specific behaviour only from secondary sources
- WebAuthn L3 §6.1.1: "Authenticators that do not implement a signature counter leave the signCount in the authenticator data constant at zero"; RP rule: counter check only meaningful when values are non-zero; a non-increasing counter is "a signal, but not proof" of cloning. https://www.w3.org/TR/webauthn-3/#sctn-sign-counter
- Apple/Google reporting 0: Apple Developer Forums answer ("signCount ... always 0" for passkeys) https://developer.apple.com/forums/thread/712079 (forum, Apple staff reply as reported by search; not a formal doc). Google: only blogs.
- ADR change: define the clone check as "fire only if stored counter > 0 AND new counter <= stored" (and BE=0 preferred); treat 0/0 as no signal. Matches ADR intent; just make the rule explicit.

### A5 — Prometheus cannot scrape a Unix socket without a proxy. Verdict: REFUTED (as of Prometheus 3.15.0, 2026-09-24)
- Prometheus CHANGELOG 3.15.0 / 2026-09-24: "[FEATURE] Scraping: Add support for scraping targets via Unix Domain Sockets. #12024. #18091". https://github.com/prometheus/prometheus/blob/main/CHANGELOG.md
- Config docs: the `__unix_socket__` target label "causes the scrape client to connect via the specified Unix domain socket path"; `__scheme__` http/https applies over the socket. https://github.com/prometheus/prometheus/blob/main/docs/configuration/configuration.md
- Older versions (<3.15) still need a proxy/socat. Current is 3.16.0 (2026-11-04).
- ADR change (§ line ~386): "Prometheus >= 3.15 can scrape a UDS natively via `__unix_socket__` relabeling; older versions need a local proxy". Offer UDS as the preferred local metrics binding with a minimum-version note.

### A6 — Browsers accept `localhost` as an RP ID for the dev profile. Verdict: CONFIRMED (spec); per-browser behaviour not individually checked
- WebAuthn L3: RP ID must equal the origin's effective domain or a registrable domain suffix; the origin must be `https`, or host `localhost` over `http` (example `http://localhost:8000` valid); API exposed only in secure contexts. https://www.w3.org/TR/webauthn-3/ (§5.1.3 step 8, RP ID definition; text read via 100k-200k chunk).
- Caveat: `127.0.0.1` / `[::1]` are IP addresses, not valid RP IDs; dev profile must use the name `localhost`, and ports are not part of the RP ID. Per-browser quirks not verified.
- ADR change: add "use hostname `localhost`, not an IP literal".

## Confidence
A1 high (Ed25519 Firefox/Safari medium); A2 medium (structure only); A3 medium-high; A4 high on spec, medium on vendors; A5 high (changelog + docs, primary); A6 high on spec.

## Sources
W3C WebAuthn L3; MDN SubtleCrypto.generateKey; Chromium blink-dev Intent to Ship Ed25519; caniuse Ed25519; Microsoft Learn WEBAUTHN_CLIENT_DATA; Yubico libfido2 docs/repo/NEWS; Prometheus CHANGELOG and configuration docs (GitHub main); Apple Developer Forums thread 712079. URLs inline above; all accessed 2026-12-01.

NEEDS: none
