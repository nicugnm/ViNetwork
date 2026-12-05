# ADR-0007: Network management API

- Status: **Proposed** (revision 1.1, 2026-12-02). **Reviews complete (2026-12-05):** security T4 done and applied
  (rev 1.1), runtime-architect's deltas 16-17 ruled (`../handoff/wave5/RA-rulings.md`), and network-architect review
  (§D1 exposure, §D11-§D13, slice D bus types, contract deltas 14-15) **cleared** (`../handoff/wave8/N4-tla-review.md`);
  ready for chief-architect acceptance and contract deltas 1-11. Date: 2026-12-01. Author: chief-architect. Reviewers: security-engineer (T4 on
  §D1-§D8, §D11-§D14 against `spec/threat-model.md`), network-architect (§D1 exposure, §D11-§D13 relay and gateway
  coupling, bus types), runtime-architect (§D9 IDL, §D5 capability boundary), server-engineer (§D15-§D17 fit with
  `vn-mgmt`), tooling-engineer (§D12 `vn-list`, CLI), qa-engineer (§D16).
- Binding inputs: `spec/contracts.md` rev 3 (§1 F1-F6, §3.1 TD1-TD5, §3.6 S2/S6, §5.7 T1-T12, §5.8, §5.14 Q1-Q6,
  §5.18, §5.20 J1-J5, §6 M3/M5, §9 RES-10, RES-15, TMR-5, TMR-7, F-7), `spec/threat-model.md` v0 (AC1-AC8, §9 event
  schema, T-42), ADR-0001 rev 4 §4 I3/I5, ADR-0002 §D2.4/§D2.6/§D3 follow-ups, ADR-0004 §d/§g, ADR-0008 §D3/§D6/§D9.
  Contract changes this ADR needs are listed under "Contract deltas"; until they land, contracts wins.
- **Gate (contracts §5.18, §6 M3):** this ADR MUST be accepted, and slices A and B (§D17) MUST pass their tests, before
  any public M3 world. The network listener itself ships at M5 (slice D); until then RES-15's bound ("zero network
  exposure") stands.
- **Scope (D11).** The framework ships the mechanism: accounts, RBAC, step-up, audit, the API, the CLI and metrics.
  Admin panels are owner or community software built on this API. The framework serves no web UI; the only clients it
  ships are `vn admin` and a non-normative example panel in `sdk/examples`. No game fact is involved; reputation
  signals are adapter-agnostic (GTA VI specifics are [UNKNOWN], Q-030).

## Context

### Sources (fetched 2026-12-01)

| Id | Fact | Source |
|---|---|---|
| M1 | WebAuthn Level 3 is a W3C Candidate Recommendation Snapshot of 26 May 2026. `getPublicKey()` must be non-null and returns a SubjectPublicKeyInfo for COSE algorithms -7 (ES256, P-256), -257 (RS256) and -8 (EdDSA, Ed25519) | [CONFIRMED](https://www.w3.org/TR/webauthn-3/, 2026-12-01) |
| M2 | "An RP ID is based on a host's domain name"; it must be a registrable domain suffix of, or equal to, the origin's effective domain, and the origin's scheme is https | [CONFIRMED](https://www.w3.org/TR/webauthn-3/, 2026-12-01) |
| M3 | Authenticators SHOULD implement a signature counter, incremented on each assertion and returned in the authenticator data | [CONFIRMED](https://www.w3.org/TR/webauthn-3/, 2026-12-01) |
| M4 | L3 defines `topOrigin` in clientDataJSON, Backup Eligibility/State flags and Related Origin Requests. Its text has no transaction-authorization extension (0 matches for "txAuth" or "transaction authorization"), so the authenticator never shows the user what a challenge commits to | [CONFIRMED](https://www.w3.org/TR/webauthn-3/, 2026-12-01) |
| M5 | RFC 9457 problem details: `application/problem+json`, with extension members | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9457.txt, 2026-12-01) |
| M6 | RFC 9449 DPoP: a per-request proof JWT (`htm`, `htu`, `jti`) bound to an access token | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9449.txt, 2026-12-01) |
| M7 | RFC 9421 HTTP Message Signatures (February 2024) | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9421.txt, 2026-12-01) |
| M8 | RFC 8628 OAuth 2.0 Device Authorization Grant (`verification_uri`, polling with `authorization_pending`) | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc8628.txt, 2026-12-01) |
| M9 | RFC 6962: "Merkle consistency proofs prove the append-only property of the tree" | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc6962.txt, 2026-12-01) |
| M10 | RFC 8785 JSON Canonicalization Scheme (JCS) | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc8785.txt, 2026-12-01) |
| M11 | WHATWG server-sent events: reconnection with the `Last-Event-ID` header | [CONFIRMED](https://html.spec.whatwg.org/multipage/server-sent-events.html, 2026-12-01) |
| M12 | Prometheus scrape configs support `authorization` with `credentials_file` and `tls_config` with `cert_file`/`key_file` | [CONFIRMED](https://prometheus.io/docs/prometheus/latest/configuration/configuration/, 2026-12-01) |
| M13 | libfido2 is BSD-2-Clause (on the D10 allow-list) | [CONFIRMED](https://raw.githubusercontent.com/Yubico/libfido2/main/LICENSE, 2026-12-01) |
| M14 | Windows offers WebAuthn to native callers through `webauthn.h` | [CONFIRMED](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/, 2026-12-01) |
| M15 | `Idempotency-Key` is an IETF draft (draft-ietf-httpapi-idempotency-key-header-09, expires 2027-05-25), not an RFC | [CONFIRMED](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/, 2026-12-01) |

**Client-support facts (Q-029, checked 2026-12-01 in `../questions/0003-adr0007-assumptions.md`):** A1 browsers create
non-extractable ES256 WebCrypto keys [CONFIRMED]; Ed25519 from Chrome 137 [CONFIRMED], other engines unverified, so ES256
is the baseline and Ed25519 is feature-detected. A2 the Windows native API accepts caller-built client data
[CONFIRMED]; whether Windows checks `origin` is undocumented, so the server treats `origin` from a native client as
caller-asserted [ASSUMED]. A3 libfido2 over USB/NFC has no hybrid (phone) transport [CONFIRMED]; whether the Windows
dialog offers one through it is unverified. A4 authenticators without a counter report signCount 0 (WebAuthn L3
§6.1.1) [CONFIRMED]; that synced passkeys do so is vendor-forum/blog level [ASSUMED]. A5 Prometheus 3.15+ scrapes a Unix
socket natively via `__unix_socket__` [CONFIRMED]; older versions need a local proxy. A6 WebAuthn allows the host
`localhost` (not an IP literal) for the dev profile [CONFIRMED]. The design does not depend on any of them for security;
A1-A3 shape client support only.

### What exists today (the ADR evolves this code)

- `server/vn-mgmt`: JSON Lines `{v:1, id, cmd, args}` over a 0600 Unix socket in a 0700 directory; peer credentials
  checked before a byte is read (`peer.rs`: world uid, root, configured operator uids, never a world child); bounded
  lines (64 KiB), depth ≤64, unknown fields refused, per-connection rate and idle limits (`proto.rs`, `server.rs`).
  Commands: `status`, `top`, `sessions`, `kick`, `leases`, `partitions`, `reload`. `kick` and `reload` are audited
  **before** they run and refused if the audit sink fails (`audit.rs`: SHA-256 chain over the serde JSON body, in
  memory plus an `AuditSink`). `MgmtBackend` is the integrator's trait. Windows pipe, metrics UDS: TODO(M2).
- `tools/vn-cli/src/admin.rs` (`vn admin`): uses `vn_mgmt::MgmtClient` for the served commands and already sends
  [INVENTED] shapes for `logs`, `stop` and `backup` that the server does not serve yet.

### Forces

1. **TD1:** core never parses internet framing; `front` terminates TLS and forwards parsed requests (precedent: `auth`
   parses identity proofs forwarded by `front`, FZ-16). **T5/F-2 lesson:** a compromised TLS terminator must not gain
   anything reusable after cleanup; no secret transits it.
2. **§5.18:** passkeys and recovery codes, OIDC optional, RBAC, step-up for placement powers and mass actions,
   tamper-evident audit. **D3:** no mode needs an external service (OIDC stays optional). **D11:** no built-in panel,
   no ban list (J5); deny lists are DoS tools only (T10).
3. **Deferred to this ADR:** central identity assertions (T2), reputation from validated play (T6, ADR-0002 §D2.4),
   the probation fault budget (Q6, F-7, TMR-7), the operator-signed world descriptor and `front` SPKI pin (ADR-0002
   §D2.6), issuance numbers (ADR-0002 §D3, already [INVENTED] there and adopted unchanged), `vn-list` listing and
   delisting (§5.19), management RBAC for ADR-0004's `mgmt.*` row, network access to ADR-0008's M5 operations.
4. **Operators need management most during an attack:** admin access must not share fate with player-facing `front`.

## Options

| Area | Chosen | Rejected (reason) |
|---|---|---|
| Listener placement | a dedicated edge role `mgmt-front` (same `vn-front` crate, own child `front-mgmt`) forwarding typed requests to core `mgmt` | `mgmt` binds HTTPS itself (TD1: an RCE in TLS/HTTP code lands in the child holding accounts and the audit key); reuse the player `front` child (player-reachable bugs and floods reach admin traffic; admin access fails during attacks; secret mixing) |
| Session credential | proof of possession: every request signed by a non-extractable client session key | bearer tokens or cookies (reusable after a `front-mgmt` compromise, like the pre-T5 resume secret; cookies add CSRF); DPoP M6 (JWT parsing in core, still an access token); RFC 9421 M7 (generic component canonicalization is more parser surface than one fixed string; revisit if panel authors ask for a standard library) |
| Human authentication | passkeys (WebAuthn, UV required) + recovery codes; OIDC optional | passwords + TOTP (phishable, stuffable, §5.18 already chose passkeys); mTLS client certificates as primary (browser UX, certificate lifecycle; kept for metrics and as an optional network gate); OIDC-only (D3) |
| Recovery codes | client-generated codes; the server stores only Ed25519 verifier keys derived from them | Argon2id hashes as in ADR-0008 §D3 (the code would transit `front-mgmt`; Argon2 on unauthenticated input is a CPU DoS on a core child) |
| CLI login | native authenticator APIs (Windows `webauthn.h` M14, libfido2 M13 elsewhere) or approval from an owner panel | a login/approval web page served by `front-mgmt` (a compromised `front-mgmt` rewrites the page's script and approves its own key; D11: no built-in UI); RFC 8628 device grant M8 as the only path (needs exactly such a page) |
| API style | one operation catalogue: `POST /mgmt/v1/op/<op>` plus operation, stream and catalogue endpoints, identical op ids on the local socket | a REST resource tree (two shapes to keep in sync with the local socket; signing over varied verbs and paths); GraphQL (query-cost DoS, a large parser in core) |
| Streaming | server-sent events M11 | WebSocket (cross-site WebSocket hijacking class, a framing parser, bidirectional traffic not needed) |
| Audit structure | one linear SHA-256 chain per world, computed at store apply, with signed checkpoints pushed to witnesses | Merkle tree M9 (inclusion proofs not needed yet; revisit for third-party auditors); the per-process chain of today (several writers, no single order, truncation undetectable) |
| Resource access | none: management operations are never callable from resources | an `mgmt.*` capability (an escaped VM, AC3, would administer the world; in-game moderation already has audited resource capabilities) |
| `vn-list` world authentication | signed world descriptor + a well-known fetch over WebPKI TLS, trust on first use per WorldId | list accounts or API keys (the list becomes an account store and its entries cannot be verified by launchers) |
| Central identity | an assertion format any issuer can implement, pinned per world | a project-run identity service (§5.16: no world depends on a project-run service) |
| Reputation | validated play with daily caps, demotion on attributed faults | session time (T6 forbids it); owner-only flags (no protection before the owner acts) |

## Decision

### §D1 Placement, listeners, transport and certificates

- **Roles.** `mgmt` stays a core role (accounts, sessions, RBAC, step-up checks, audit, operation dispatch to `cm`,
  `auth`, `store` and the supervisor). New edge role **`mgmt-front`**, served by the `vn-front` crate in its own child
  **`front-mgmt`**: own certificate (role `mgmt-front`, domain `edge`), own `secrets/front-mgmt/`, own sandbox identity
  (TD4 per-child separation), never co-hosted with the player `front` in production. It terminates TLS 1.3, parses
  HTTP/1.1 framing with caps (header ≤16 KiB, body ≤64 KiB, ≤8 connections per source IP, 30 s idle [INVENTED]),
  answers CORS preflights from config, strips `Cookie` and `Authorization` (except on `/metrics`, §D10), and forwards
  `MgmtHttpRequest{conn, method, raw target, Vn-Mgmt-* headers, Idempotency-Key, Last-Event-ID, body, src}` over the
  bus. It holds no account, session or key besides its HTTPS key. `mgmt` accepts these messages only from
  certificates with role `mgmt-front` (B4). `mgmt` parses the bounded JSON body, clientDataJSON (≤1 KiB), the
  fixed-layout authenticator data, SPKI keys and ID tokens itself, as `auth` does with identity proofs; it never parses
  TLS, HTTP framing or CBOR (M1 lets clients send SPKI, so no COSE decoder is needed in core).
- **Exposure** (`mgmt.network.bind`): `off` (default), `loopback:<port>` (SSH tunnels, a panel on the same host),
  `<addr>:<port>`, or `relay:web` (SNI-routed passthrough on web relays to a `front-mgmt` link stream, under a hostname
  distinct from the join hostname). Any non-loopback mode makes the world public (TD4) and needs every self-test
  passed, `mgmt.webauthn.rp_id` set to a DNS name (M2), a certificate by ACME DNS-01 or operator PKI with CAA as T11,
  and at least one active owner account with a passkey; `vn doctor --exposure` lists it. Optional gates:
  `mgmt.network.allow_prefixes` (enforced by `front-mgmt`; in attack mode these prefixes are added to the relay
  allow-map, tagged `mgmt`, so operators keep access) and `mgmt.network.client_auth = "mtls"` with pinned client SPKIs.
- **Cluster.** One active `mgmt` per world, restarted or moved like `auth` (§3.2 planned failover); any number of
  `front-mgmt` children on edge nodes. Sessions, nonces, idempotency records and operations live in the store, so a
  `mgmt` restart (≤2 s, ADR-0001 death table) logs nobody out.
- **Local socket.** Unchanged transport (0600 UDS; Windows pipe admitting the world account and Administrators, no
  child identity, M2), peer credentials before parsing, always on. It is the break-glass path and the only path for
  local-only operations (§D5). The I5 self-test keeps proving that no child can connect to it.
- **Dev profile.** The network binding MAY run in-process, loopback only, `rp_id = "localhost"` (A6); service keys and
  local principals suffice.

### §D2 Principals and accounts

| Principal | Authenticated by | Can | Cannot |
|---|---|---|---|
| `local:<uid or SID>` | OS peer credentials on the local socket | the roles `mgmt.local` maps to it (default: the world user and root or Administrators are `owner`, as today); local-only ops; no step-up needed (the OS login is the factor) | — |
| `account:<MgmtAccountId>` (human) | a passkey; OIDC optional for login only | its grants (§D4); step-up with a passkey | step-up without a passkey |
| `service:<id>` (automation) | one registered Ed25519 or ES256 public key | grants without step-up classes; expires ≤90 days [INVENTED]; optional source prefixes | any S1/S2/Q op, the `owner` role, R3 permissions |

- **Accounts** are management identities only: never linked by the framework to a player AccountId or PlayerId.
  States: `pending`, `active`, `disabled`, `restore_disabled` (ADR-0008 §D6). Record: id (u64 random < 2^53), display
  name (≤64 B), WebAuthn user handle (16 random bytes), grants, revision.
- **Passkeys.** Attestation `none`; discoverable credentials, so login needs no user name (no enumeration); UP and UV
  required; algorithms ES256, EdDSA, RS256 (M1); the client sends the credential id and `getPublicKey()` SPKI. A
  signature counter check follows WebAuthn L3 §6.1.1: when the stored or the new counter is non-zero and the new one
  is not greater than the stored one, the login is refused, emits `mgmt.credential_clone_suspected` and needs owner
  review; 0 with 0 is no signal (counter-less and synced passkeys report 0, A4). A non-increasing counter is a clone
  signal, not proof. BE/BS flags are recorded;
  `require_device_bound` (BE = 0) MAY be set per role, default off [INVENTED].
- **Codes.** Enrollment and recovery codes are 128 random bits shown as `VNE-…`/`VNR-…` (Crockford base32)
  [INVENTED]. Each code derives an Ed25519 key pair: seed = HKDF-SHA-256(code, salt = WorldId ‖ user handle, info =
  "vn-mgmt/" ‖ purpose). The server stores only the public key and an 8-byte selector (a SHA-256 prefix of it); the
  client signs. Codes are generated by the client that will hand them out (the creating admin's client for new
  accounts, the user's client for recovery codes), except the bootstrap code, which `mgmt` generates and prints on the
  local socket only. No code ever transits `front-mgmt`. An enrollment code is always handed out together with the
  response-key fingerprint its issuer has pinned (an invite; rev 1.1), which the new client pins before first contact.
- **Bootstrap.** `vn admin accounts bootstrap --name <n>` (local principal) creates a `pending` account with
  `owner@world` and prints a single-use enrollment code (15 min [INVENTED]) and the fingerprint of the world's
  management response key (§D3). While no active owner with a passkey exists, the network binding answers only
  `auth.challenge` and `auth.enroll`. Enrollment: the client creates a passkey with challenge
  c = SHA-256(F("vn-mgmt-enrol/1", WorldId, nonce, SHA-256(SPKI), SHA-256(credential id), SHA-256(session key), K_r))
  (F and K_r: §D3, rev 1.1),
  signs c with the code key and sends `{selector, nonce, credential, session key, code signature}`; it completes when
  the first login with the new credential succeeds within 5 min, which consumes the code. The client also generates 10
  recovery codes [INVENTED] and uploads their verifier keys in that session.
- **Recovery.** `auth.recover {selector, nonce, session key, code signature}`, the code key's signature over
  c = SHA-256(F("vn-mgmt-recover/1", WorldId, nonce, SHA-256(session key), K_r)) (rev 1.1), opens a **recovery session** that can
  only add a passkey, remove credentials and rotate recovery codes. It revokes the account's other sessions, emits
  `mgmt.recovery_used` and calls the owner notification hook (§D8); R3 and owner-tier ops of that account are held for
  `mgmt.recovery.hold` = 24 h [INVENTED] (the local socket bypasses the hold).
- **OIDC (optional).** `[[mgmt.oidc]] issuer, client_id`; JWKS fetched through `egress`; owners link (iss, sub) to an
  existing account (R3); no auto-provisioning unless `auto_provision_role` names a role without R3 or owner-tier
  permissions. The ID token `nonce` = b64url(SHA-256(F("vn-mgmt-oidc/1", WorldId, nonce, SHA-256(session key), K_r))), the
  J1 pattern. OIDC sessions step up only with a passkey of the same account. `role_claims` mapping MAY assign roles
  without R3 permissions only. The ID-token validator moves from `vn-auth` to a core crate shared with `mgmt` (B2).
- **Last owner.** An operation that would leave no active owner with a passkey is refused (`conflict`), except on the
  local socket with `--force`.

### §D3 Proof-of-possession sessions (rule N1: no reusable management secret transits `front-mgmt`)

- **Encoding (rev 1.1).** `F(tag, f1, …, fn)` = the ASCII tag ‖ for each field: u32 big-endian byte length ‖ the
  field's bytes (integers as 8-byte big-endian, digests and keys as raw bytes, text as UTF-8). Every hash or signature
  input this ADR writes with "‖" is `F` of the listed parts, so no field boundary can move. The LF-joined request and
  response signature lines below stay as written: no field's grammar admits CR or LF, and `mgmt` refuses a request whose
  target or `Vn-Mgmt-*`, `Idempotency-Key` or `Last-Event-ID` value contains either. **K_r** = SHA-256(the management
  response public key as the client holds it).
- **Login** (`auth.challenge` → `auth.login`): the client generates a non-extractable session key (WebCrypto ES256 or
  Ed25519 in browsers, A1; Ed25519 in the CLI), obtains a single-use nonce (2 min [INVENTED]) and the response key, and
  proves itself with a passkey assertion over c = SHA-256(F("vn-mgmt-login/1", WorldId, nonce, SHA-256(session key),
  K_r)), an OIDC ID token (§D2), or a service-key signature over c. `mgmt` computes c with its own current response key
  (and the announced next one during a rotation), so a login whose client was shown a substituted key fails like any
  wrong assertion (`mgmt.login` outcome `failed`, rule `D3.key_binding`). `mgmt` checks clientDataJSON `type`, `challenge` = c, `origin` in
  `mgmt.webauthn.origins` (exact strings, no wildcards; a native CLI origin `vn-cli:<WorldId>` only with
  `allow_native_cli`, default true), `crossOrigin` false, the RP ID hash, UP and UV, the signature and the user handle,
  then binds the session to the session key. Session id: 16 random bytes. Lifetimes: idle 30 min, absolute 12 h,
  service sessions 1 h [INVENTED].
- **Every request** carries `Vn-Mgmt-Auth: v=1, sid=…, seq=…, ts=…, sig=…`, a signature by the session key over

  ```
  "vn-mgmt-req/1" LF WorldId LF sid LF seq LF ts LF METHOD LF raw request-target LF hex(SHA-256(body)) LF
  Idempotency-Key-or-empty LF Last-Event-ID-or-empty
  ```

  `mgmt` accepts it if the session is live, |ts − now| ≤ 60 s and ts ≥ this `mgmt` start (no replay across a restart),
  and seq is above the high-water mark or unseen within a 64-wide window [INVENTED]; then it authorises (§D4).
- **Every response** carries `Vn-Mgmt-Resp-Sig: kid=…, sig=…` by the world's management response key (Ed25519,
  `secrets/mgmt/`) over `"vn-mgmt-resp/1" LF WorldId LF sid LF seq LF status LF hex(SHA-256(body))`; stream events
  carry a signature over F("vn-mgmt-event/1", sid, event id, topic, data digest). **No trust on first use (rev 1.1).**
  A client trusts a response key only from an out-of-band pin (the bootstrap print, `vn admin mgmt fingerprint` on the
  local socket, an invite, §D2) or after its own login, enrollment or recovery succeeded with that key in c (K_r);
  before that it acts on no response except the challenge itself. A response-key rotation (`keys.rotate`) is announced
  in `auth.challenge` answers as a statement signed by the old key naming the new key and its start; pinned clients
  follow only such a statement or a fresh key-bound login. Clients SHOULD verify every response; the SDK client and
  `vn admin` MUST. First contact is therefore protected by the credential that signs c: a `front-mgmt` compromised at
  that moment can substitute the key only by making the login fail.
- **N1:** no bearer token, cookie or password exists; passkey private keys, session keys and codes stay on the client;
  only public keys and signatures cross `front-mgmt`. Metrics bearer tokens are the one documented exception (§D10).
- **Bound (RES-21):** a compromised `front-mgmt` reads the management traffic passing through it and can drop or delay
  it during the compromise. It cannot forge or alter a request, a response, a step-up (§D6), an enrollment or a
  recovery, and after cleanup it holds nothing reusable.

### §D4 RBAC

- **Permission** = an op id (`sessions.kick`) or a family wildcard (`placement.*`). **Role** = a named set of
  permissions. **Grant** = (principal, role, scope set). Deny by default; no negative permissions; roles are evaluated
  on every request, so a revocation takes effect on the next request and closes streams ≤5 s [INVENTED].
- **Scopes:** `world`; `group:<LayerGroupId>` (its Regions and its shared interiors); `region:<RegionId>` (all its
  layers and its per-layer interiors); `instances` (all Instances); `resource:<name>` or `resource:<prefix>*`. Every op
  declares the scope kind of its targets (§D5). For targets that move (players, entities), the **executing role**
  (`cm` or `auth`) checks the target's current location against the grant's scope set at its linearization point and
  refuses with `forbidden` otherwise, so a target leaving a moderator's Region between check and act is safe. Lists are
  filtered to the caller's scopes.
- **Built-in roles** (immutable; owners add custom roles from the same permissions, never including local-only ops):

| Role | Gets |
|---|---|
| `viewer` | R0 reads that carry no sensitive data: status, top, sessions (pseudonymous), cluster, layers, resources, own operations |
| `moderator` | viewer + `sessions.kick`, `placement.*` (S1), `deny.add`/`remove` for session and account keys, `quarantine.list`, `reputation.get`, own audit records (`audit.read.self`) |
| `operator` | moderator + resources, config, layers and nodes, backups (create, list), deny lists and attack mode, KV reads, store, logs, security events (no addresses), quarantine, safe mode, fault budget, reputation override, listing, `world.stop`, `audit.read` |
| `owner` | everything that is not local-only, including R3 |
| `automation` | template for service accounts: R0 reads, `resources.reload`/`start` (resource scope), `config.validate`/`diff`, `backup.create`, `metrics.read` |

- **Risk classes:** R0 read; R0s sensitive read (audited); R1 routine mutation; R2 power or mass action; R3 owner
  powers (who can manage, keys, approvals, personal data). **Mass action** = an op whose targets are more than one
  session or entity, or a whole resource, layer, Instance, node or the world.

### §D5 Operation catalogue

Step-up: S1 elevation, S2 per-op, Q quorum (§D6); L = local socket only. † = long-running (§D9). Roles: V viewer,
Mo moderator, Op operator, Ow owner, Au automation. "Today" maps the served v1 commands; `logs`, `stop` and `backup`
are the shapes `vn admin` already sends. Milestones are the contracts' M-gates; A-G are §D17 slices.

| Op | Today | M | Class | Step-up | Scope | Roles |
|---|---|---|---|---|---|---|
| `world.status`, `world.top` | `status`, `top` | M1 | R0 | — | world | V Mo Op Ow Au |
| `cluster.leases`, `cluster.partitions`, `cluster.nodes` | `leases`, `partitions` | M1; nodes M3 | R0 | — | world | V Op Ow |
| `logs.read` | `logs` | M2 | R0s | — | world | Op Ow |
| `events.read` (`.addr` returns raw addresses) | — | M2 | R0s (`.addr` R3) | — | world | Op Ow (`.addr` Ow) |
| `store.health`, `store.check`† | — | M2 | R0, R1 | — | world | Op Ow |
| `operations.get`, `.list`, `.cancel` | — | A | R0, R1 | — | own (Ow: all) | all |
| `sessions.list`, `sessions.get` | `sessions` | M1 | R0 | — | region-filtered | V Mo Op Ow |
| `sessions.kick` | `kick` | M1 | R1 | — | target region | Mo Op Ow |
| `sessions.kick_many` (≤1,000 targets) | — | M2 | R2 mass | S2 | target regions | Op Ow |
| `sessions.revoke_resume` (one / all) | — | M2 | R1 / R2 | — / S2 | world | Op Ow |
| `deny.list`, `deny.add`, `deny.remove` (T10 keys, TTL ≤24 h) | — | M2 | R0, R1 | — | world | Mo (session, account keys) Op Ow |
| `deny.add_prefix`, `attack_mode.set` | — | M3 | R2 mass | S2 | world | Op Ow |
| `quarantine.list`; `.confirm` (Q3), `.release`; `safe_mode.release`; `faultbudget.status`, `.reset` | — | M1-M3, B | R0; R2 | —; S2 | world | Mo (list) Op Ow |
| `reputation.get`; `reputation.override` | — | B | R0; R2 | —; S2 | world | Mo Op Ow; Op Ow |
| `placement.force_move` (`.locked` for L11 locks) | — | M4 | R2 power | S1 | target region | Mo Op Ow |
| `placement.freeze`, `.unfreeze`, `.spectate` | — | M4 | R2 power | S1 | target region | Mo Op Ow |
| `layers.list`, `layers.pressure`, `placement.movelog` | — | M4 | R0 | — | group | V Mo Op Ow |
| `layers.drain`, `layers.policy.set` | — | M4 | R2 mass | S2 | group | Op Ow |
| `instances.list`; `instances.close` | — | M4 | R0; R2 mass | —; S2 | instances | Op Ow |
| `nodes.drain`†, `nodes.undrain` | — | M3 | R2 mass | S2 | world | Op Ow |
| `resources.list` | — | M2 | R0 | — | resource | V Op Ow Au |
| `resources.reload`†, `resources.start` | `reload` | M2 | R1 | — | resource | Op Ow Au |
| `resources.stop` | — | M2 | R2 mass | S2 | resource | Op Ow |
| `config.get`, `.validate`, `.diff` | — | M2 | R0 | — | world | Op Ow Au |
| `config.reload` | — | M2 | R2 | S2 if the diff touches `mgmt.*`, `validation.*`, exposure or retention keys, else — | world | Op Ow |
| `kv.get`, `kv.list`; `kv.set`, `kv.delete` | — | M2 | R0s; R2 | —; S2 | resource | Op Ow; Ow |
| `world.stop` | `stop` | M2 | R2 mass | S2 | world | Op Ow |
| `backup.create`†, `backup.list` | `backup` | M2 | R1, R0 | — | world | Op Ow Au |
| `backup.download` (encrypted archives only), `backup.delete` | — | M5 | R3 | S2 | world | Ow |
| `privacy.export`†, `privacy.erase`† | `vn admin privacy` | M2 | R3 | S2 | world | Ow |
| `audit.read` (`.self`), `audit.verify`; `audit.export`† | — | A | R0s; R3 | —; S2 | world | Op Ow (Mo `.self`); Ow |
| `keys.rotate` (token, resume, route, receipt, `k_epoch`, listing, response, audit, cursor), `certs.revoke` | — | M3 | R3 | S2 | world | Ow |
| `plugins.list`; `plugins.approve`, `.revoke` | — | M3 | R0; R3 | —; S2 | world | Op Ow; Ow |
| `capabilities.pending`; `capabilities.approve`, `.revoke` | — | M3 | R0; R3 | —; S2 | resource | Op Ow; Ow |
| `listing.status`; `listing.publish`, `.withdraw` | — | M5 | R0; R2 | —; S2 | world | Op Ow |
| `accounts.list`, `.get`, `roles.list` | — | C | R0 | — | world | Op Ow |
| `accounts.create`, `.grants.set`, `.disable`, `.enable`, `.delete`; `roles.define`, `.delete`; `service_accounts.*` | — | C | R3 (granting or revoking `owner`: L or Q) | S2 | world | Ow |
| `credentials.add`, `.remove`, `recovery.rotate` (self) | — | C | self | S2 | self | any human |
| `mgmt_sessions.list`, `.revoke` | — | C | self R1; others R3 | —; S2 | world | all; Ow |
| `accounts.bootstrap`, `accounts.reenable_after_restore`, `mgmt.policy.set`, `cluster.enroll`, `cluster.voters.*`, `store.salvage`, `backup.create --secrets`, restore | `vn world init`, `vn cluster`, `vn restore` | M1-M3 | L | — | — | local |

- **Local-only rule:** an op is L if its result contains a secret (enrollment tokens, secrets backups), if it changes
  the root of trust (who may grant `owner`, `mgmt.*` policy), or if the world must be stopped (restore, salvage).
- **No bans.** The catalogue has no ban, whitelist or priority list (J5); `deny.*` is the T10 DoS mechanism only.
- **Approvals** (`plugins.approve`, `capabilities.approve`) write an approval record `{subject: plugin id@digest or
  resource@version#bundle digest, grants, approver, step-up ref, time}` to the store. In production, plugin manifests
  and the §5.12 escalation grants (`http` destinations, `plugin:*`, `script.eval.grants`, `identity.ip`,
  `identity.claims`, `net.direct`, `instances.move.locked`, consent-tier client capabilities) take effect only when
  world config requests them **and** a matching approval record exists; `vn admin approve` writes the same record over
  the local socket, and `vn admin approve --from-config` imports today's grants once. Dev auto-approves.
- **Resources never call management operations.** ADR-0004's `mgmt.*` row becomes "never generated"; in-game
  moderation uses the existing audited resource capabilities (`sessions.kick`, `instances.move`, `world.teleport`).

### §D6 Step-up and quorum

- **S2 (per op):** a mutating request without step-up gets `403 step_up_required` with `{nonce, op_digest}`, where
  op_digest = SHA-256(F("vn-mgmt-op/1", METHOD, raw target, SHA-256(body), Idempotency-Key-or-empty)) (rev 1.1:
  length-framed per §D3, so bytes cannot move between method, target and key). The client recomputes op_digest from
  its own request and refuses to continue on a mismatch (a substituting `front-mgmt` is caught here, M4 explains why
  the authenticator cannot), gets a passkey assertion over c = SHA-256(F("vn-mgmt-stepup/1", WorldId, sid, nonce,
  op_digest)) and resends the identical request with `Vn-Mgmt-Step-Up: nonce=…, cred=…, ad=…, cd=…, sig=…`. Rules: UV
  required; the credential belongs to the session's account; the nonce is single use and ≤2 min old [INVENTED].
- **S1 (elevation, placement powers only):** one assertion over c = SHA-256(F("vn-mgmt-elevate/1", WorldId, sid,
  nonce, JCS({family: "placement", scopes, max_ops, until}))) unlocks ≤20 ops in ≤5 min [INVENTED] in that family and
  scope set; each op is still audited with the elevation reference.
- **Q (quorum, optional):** `mgmt.network.owner_ops = "quorum"` allows owner-tier ops over the network when two
  distinct owner accounts each S2-approve the same op_digest within 15 min [INVENTED]; default `"local"`.
- Service accounts and recovery sessions can satisfy none of S1, S2 or Q. Local principals need none.
- **Notifications:** every R3 op, credential change, recovery use and owner-tier op calls the owner notification hook
  (`mgmt.notify`: a resource or plugin handler with the `mgmt.notify` capability, or an HTTPS webhook via `egress`)
  with the audit record minus detail. Detection, not prevention: residual RES-22.

### §D7 Rate limits and lockout ([INVENTED] config defaults)

| What | Limit |
|---|---|
| `auth.challenge` | 10/s, burst 30 per source /24 or /48; 200/s per world; ≤4,096 outstanding nonces, 2 min TTL, single use |
| Failed authentications (any kind) | 20 per source prefix per 10 min → that prefix's `auth.*` refused for 15 min; established sessions unaffected |
| Code signatures (enrollment, recovery) | 5 failures per selector per hour → selector locked 1 h, doubling to 24 h; unknown selectors answer like wrong ones |
| Sessions | ≤8 per account, ≤256 per world; requests 600/min per session (today's local default) |
| Per account | kicks 60/min, placement powers 30/min, mass actions 10/h, R3 20/h |
| Streams | 4 per session, 32 per world |

There is no per-account lockout for failed passkey or OIDC logins: an attacker cannot fail as someone else in a way
that harms them, so throttling is per source only and cannot lock an admin out.

### §D8 Tamper-evident audit

- **One chain per world, in the store.** `mgmt`, `auth`, `cm` and supervisors append with a deterministic store
  command `AuditAppend{family, body}`; partition 0's apply assigns `seq`, leader-stamps `at` and computes
  chain = SHA-256(prev ‖ JCS(body with seq and at)) (M10), so every replica agrees. Families: `mgmt`, `supply`,
  `sbx.selftest`, `node` (threat model §9). `vn-mgmt`'s in-process `AuditLog` remains the per-child log mirror (its
  v1 records keep verifying under `verify_chain`).
- **Audit ahead (today's rule, kept):** every R1+ op appends `intent` before it executes and `outcome` after; if the
  intent cannot commit, the op is refused (`audit_unavailable`, 503). At restart `mgmt` closes intents without
  outcomes with `outcome{status: "unknown"}`; the op's idempotency record decides any retry.
- **Record v2 body:** `{v: 2, family, type, action, principal {kind, id, session?, uid?, pid?, src_prefix?}, op {op_id,
  operation_id?, idem_digest?, op_digest, scopes, targets[]}?, step_up {kind: S1|S2|Q, credential_hash, ref}?,
  outcome {status, code}?, detail}`. Players appear only as ADR-0008 §D9 audit tokens; `detail` ≤256 B, control
  characters refused (today's rule).
- **Checkpoints:** every 60 s or 1,000 records [INVENTED], `mgmt` signs `{WorldId, seq, chain, at}` with the audit key
  (Ed25519, `secrets/mgmt/audit/`), appends it as `mgmt.audit_checkpoint` and pushes it to every witness: the
  per-child security log (always), the operator's syslog or OTLP sink, `mgmt.audit.witness_urls` (HTTPS POST via
  `egress`), and every backup manifest. `vn audit verify <export> --key <pub> [--witness <file>]` recomputes the chain
  and compares checkpoints.
- **Bound (RES-23):** a store-only attacker cannot produce a checkpoint signature, so edits and truncation before the
  newest witnessed checkpoint are detected; a full core compromise (`mgmt` and `store`) can rewrite at most the records
  after the last witnessed checkpoint (≤60 s by default) and forge later ones.
- **Retention:** 1 year by default, operator-extendable (ADR-0008 §D3, §5.8). Pruning removes whole segments ending at
  a checkpoint and keeps that boundary checkpoint, so the rest still verifies. `audit.export` writes JSON Lines plus
  checkpoints. Erasure unlinks player tokens as ADR-0008 §D9 states; the chain still verifies.
- **Never logged** (normative; enforced by a canary test, §D16): credential or session private material (never on the
  server), enrollment or recovery codes and seeds, request and step-up signatures (digests only), OIDC ID tokens (issuer
  and SHA-256 of the subject only), metrics bearer tokens, anything from `secrets/`, KV values, privacy-export or backup
  contents (digest and size only), plugin secrets, config values marked secret, player IPs, AccountIds. Management
  client addresses go into the chain as /24 or /48 prefixes; full addresses only into `front-mgmt`'s security log
  (§5.8 retention).
- New `mgmt` event types for threat model §9: `reload` (already written by today's code), `account_change`,
  `credential_change`, `credential_clone_suspected`, `recovery_used`, `session_revoke`, `approval`, `key_rotate`,
  `audit_checkpoint`, `audit_export`, `listing`, `reputation_override`, `privacy`, `kv_write`, `stop`, `step_up_fail`.

### §D9 API shape

- **HTTP binding** (base `/mgmt/v1`): `POST auth/{challenge,login,enroll,recover,logout}`; `POST op/<op-id>` (body =
  the op's argument object); `GET operations/<id>`; `GET stream?topics=…`; `GET catalogue` (op ids, JSON schemas,
  classes, `since`). `front-mgmt` answers `GET /healthz` (204) without the bus. JSON only, UTF-8; requests reuse
  today's strict validators (unknown fields refused, depth ≤64, ≤64 KiB). Success `200 {"result": …}` or
  `202 {"operation": …}`; errors are RFC 9457 problem details (M5) with `type = "urn:vn:mgmt:problem:<code>"`
  [INVENTED], extension member `code` = today's `ErrorCode` plus `forbidden`, `step_up_required`, `conflict`,
  `idempotency_mismatch`, `precondition_failed`, `rate_limited` (with `Retry-After`), `locked`, `gone`,
  `audit_unavailable`. Responses send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, never HTML.
- **Local binding:** JSON Lines `{v: 2, id, cmd: "<op-id>", args, idem?}` with the same validators and dispatch; v1
  command names (`kick`, `reload`, …) stay accepted as aliases (B1: N and N−1). `vn admin` always sets `idem`.
- **Idempotency:** `Idempotency-Key` (16-64 chars of `[A-Za-z0-9_-]`, the header name of P3 and M15) is required on
  every R1+ op. Records per principal live 24 h in the store (P3): the same key and op_digest return the stored
  response (including a 202 operation); the same key with a different digest is `409 idempotency_mismatch`.
- **Pagination:** `limit` (default 100; max 1,000 on the network, 10,000 locally as today) and an opaque `cursor`,
  MAC'd with the cursor key and bound to principal and op, valid 10 min [INVENTED]; responses carry `next` or null.
- **Concurrency:** accounts, roles, approvals and layer policies carry `revision`; mutations accept `if_revision` and
  fail `412 precondition_failed`.
- **Long-running operations** (†): `202` with `{id: UUIDv7, op, state: queued|running|succeeded|failed|cancelled|
  unknown, progress {done, total}?, result?, error?, created_ms, updated_ms}`, persisted in the store, kept 7 days
  [INVENTED]. After a `mgmt` or executing-role restart an operation resumes only where its role declares resumption,
  else it ends `unknown`; it is never silently re-run. `operations.cancel` works where the op declares it.
- **Streams for dashboards:** SSE (M11). Topics `status` (1 Hz), `top` (0.2 Hz), `sessions` (counts, pseudonymous
  joins and leaves), `security` (R0s), `audit` (R0s), `layers` (M4), `operations`. Event ids are topic cursors;
  `Last-Event-ID` resumes within retention (the audit topic by seq); bounded queue of 1,024 events per stream with
  `event: gap` on overflow; heartbeat comment every 15 s; permissions re-checked per batch [INVENTED].
- **CORS and browsers:** `mgmt.network.cors_origins` is an exact list that must be a subset of
  `mgmt.webauthn.origins`; preflight allows GET and POST and the headers above; `Access-Control-Allow-Credentials` is
  never sent; no cookie is ever read or set, so CSRF has nothing to ride on.
- **Versioning and IDL:** the catalogue is a WIT package `vn:mgmt` in `sdk/api` with ADR-0006 annotations
  (`@vn mgmt op=<id> class=<R> step-up=<S> scope=<kind> lro`), generating the Rust dispatch trait, validators, an
  OpenAPI 3.1 document and a TS client `@vinetwork/mgmt` for panel authors. Additive changes within `v1` (clients
  ignore unknown response fields); removals only at `v2`, ≥12 months after deprecation (ADR-0006 policy). Until
  codegen lands, slice A keeps a hand-written table that CI later diffs against the IDL.

### §D10 Metrics endpoint policy

- **Content:** aggregate metrics only; never PlayerIds, SessionIds, AccountIds, management account ids or IPs as label
  values; ≤1,000 series per metric family [INVENTED]; resource names allowed. `mgmt` collects children's metrics over
  the bus and serves them.
- **Local (default, §5.18):** a 0600 UDS, or loopback HTTP with a bearer token read from a file (Prometheus
  `credentials_file`, M12), a Host-header allow-list and no CORS (DNS-rebinding defence); A5: Prometheus 3.15+
  scrapes the UDS natively (`__unix_socket__`), older versions need a local proxy.
- **Network:** only via `front-mgmt` at `GET /metrics`, with mTLS against pinned client SPKIs (Prometheus `tls_config`,
  M12; recommended) or a bearer credential whose only permission is `metrics.read` (rotatable, hashed in the store).
  These credentials are refused on `/mgmt/v1`. A leaked scrape credential discloses aggregates only. Push via OTLP
  through `egress` needs no listener.

### §D11 Central identity assertions (T2, J1)

- `vn-auth` gains a built-in identity provider **`assertion`** that verifies `vn-id-assertion/1`: a DSSE envelope over
  JCS JSON `{v, iss, kid, sub, aud = WorldId, nonce = the auth nonce, rk = SHA-256(resume public key), iat, exp ≤ iat +
  300 s, claims {standing?, since_days?, validated_hours?, flags? (≤8)}}`, Ed25519-signed. The nonce, audience and
  resume-key binding is J1's, so a proof seen at `front` can be neither replayed nor re-bound (T5).
- World config pins issuers: `[[identity.assertion.issuers]] id, root_pub, keyset_url, accept_claims,
  max_new_subjects_per_day` [INVENTED cap]. The key set is fetched via `egress`, signed by the pinned root, re-fetched
  ≤1 h; unknown `kid` is refused.
- `sub` is **pairwise per world** by default (issuers derive it from their user and the WorldId), keeping PlayerIds
  unlinkable (T-20). A world MAY opt into `sub_scope = "group:<id>"` for shared ban groups across worlds that agree;
  the privacy trade-off is TMR-5's "cross-world linking only via shared subjects".
- Issuers hold no world keys and issue no connect tokens (T1, T2). Anyone may run one; the framework ships none by
  default (Q-028). Bound: a pinned issuer can mint identities and claims only for worlds that trust it, within
  `accept_claims` and its per-day cap, and local evidence overrides its claims (RES-24).

### §D12 `vn-list`: world descriptor, listing, delisting

- **World key:** Ed25519, created by `vn world init`; private half in `secrets/mgmt/world/` (default, so descriptors
  renew automatically) or offline (`--offline-world-key`; the operator signs with `vn world descriptor sign`).
- **World descriptor** `vn-world-descriptor/1` (DSSE over JCS, signed by the world key, ≤90 days): `{WorldId, name ≤64,
  description ≤512 plain text, locales, tags ≤16, join URLs (≤4 `front` HTTPS bases), front_spki [current, next],
  attestation_root fingerprint (P6), listing_key, contact?, issued_at, expires_at}`. `front` serves it at
  `/.well-known/vn-world`; launchers pin the `front` SPKI set from it (ADR-0002 §D2.6) and trust the world key per
  WorldId on first use.
- **Heartbeat** `vn-list-heartbeat/1`, every 60 s, signed by the online listing key (`secrets/mgmt/listing/`), sent by
  `mgmt` through `egress` to the configured list URLs: `{WorldId, seq, at, build, profile, status: open|full|
  maintenance, players rounded to 10, capacity, descriptor digest}`. No player data and no PlayerIds.
- **`vn-list` (separate binary and trust domain, no world keys, no tokens):** `POST /v1/announce` takes a descriptor
  and a heartbeat; it verifies signatures, binds WorldId to the world key on first use (a new key needs a rotation
  statement signed by the old key), and lists the world only after fetching `https://<join host>/.well-known/vn-world`
  over WebPKI TLS and finding the same descriptor digest (re-checked every 24 h and on change). Fetches obey `egress`'s
  address-class rules (no private, loopback, link-local or mapped forms), ≤64 KiB, 10 s; announces are rate-limited per
  source and capped at 10 worlds per /24 or /48 [INVENTED]. Stale after 3 missed heartbeats.
- **Delisting:** TUF-verified `server-floor.json`; a world below the floor, in `dev`, with an expired descriptor or a
  failed well-known check is delisted with a public reason (`below_floor`, `dev_profile`, `descriptor_expired`,
  `unverified`, `list_policy`). Worlds keep running (no project service, §5.16).
- **Read API:** `GET /v1/worlds?cursor&limit≤200&locale&tag` and `GET /v1/worlds/<id>` return the signed envelopes, so
  launchers verify end to end; `vn-list` can omit or reorder entries but not forge them (RES-25). Player counts are
  self-reported and labelled so. `Welcome` carries the server build so the launcher warns below the floor (ADR-0002
  delta).

### §D13 Reputation and probation (T6, L2, Q6, F-7, TMR-7)

- **Holder:** `auth` keeps `{PlayerId, standing: probation|established, validated_minutes, active_days, since,
  demotions, override?, issuer_claim?}` in the store; gateways learn a session's standing from the SessionBind answer
  (never from token user data, T4); J3 hooks receive `standing` (owner policy may use it).
- **Validated play minute** [INVENTED, adapter-agnostic; tuned per Q-030]: a wall-clock minute in which the session
  was BOUND and not quarantined, had ≥30 accepted owner updates and no `val.*` kick, and either moved its ped ≥5 m by
  server-derived kinematics (V8) or sent ≥1 accepted client event. Counted ≤120 minutes per account per UTC day and
  ≤960 per source /24 or /48 per day across accounts. Session time never counts on its own.
- **Established** [INVENTED]: ≥600 validated minutes over ≥3 distinct days and account age ≥72 h; or an owner override
  (`reputation.override`, S2); or an `accept_claims` standing claim from a pinned issuer. **Demotion:** an attributed
  fault (Q1/Q2) → probation and minutes reset to 0; two `val.*` kicks within 24 h → probation and minutes halved.
  Owner overrides win over both; local evidence wins over issuer claims.
- **Effects** (framework only): probation relay pool (T6); excluded from layer pressure (L2); no share of the T8
  reserve for accounts with history; the fault budget below.
- **Fault budget (closes F-7):** (1) when Q1/Q2 attribute a fault to an input, gateways drop inputs with the same
  normalised digest from **every** session for 30 min (≤1,024 digests); (2) world-wide, 3 attributed faults within
  10 min from probation sessions refuse the input kinds named in those faults' attribution records (IDL event types
  or VNP message kinds) for **all probation sessions** for 30 min, emitting `val.idl_reject{rule: F7.budget}`
  aggregated; established sessions are unaffected; `faultbudget.reset` (S2) ends it early [all INVENTED].
- **Bound (TMR-7):** each distinct crash-inducing input kind costs at most 3 Cell rollbacks (≤5 s each) per 40 min
  from probation identities, and any one digest crashes at most once per 30 min from anyone. RES-26: patient sybils
  that reach `established` (≥3 days, ≥10 h of validated play each) are outside the budget; reserves and attribution
  (RES-10) remain the answer.

### §D14 Threat analysis

| Id | Attacker | Abuse case | Mitigation | Bound / test |
|---|---|---|---|---|
| MT-1 | AC1, AC7 | challenge or login floods; Argon2-style CPU exhaustion | separate `front-mgmt` child; §D7 limits; no password or KDF on unauthenticated input; local socket unaffected | established sessions and `/join` p99 unaffected under flood (§D16) |
| MT-2 | AC1 | guessing recovery or enrollment codes; enumerating accounts | 128-bit codes, selector lockout; discoverable credentials; uniform errors and timing | infeasible; timing test |
| MT-3 | AC5 | compromised `front-mgmt` hijacks, substitutes or replays, also at a client's first contact | N1, signed requests and responses, response key bound into every login, enrollment and recovery challenge (no TOFU, rev 1.1), length-framed digest-bound step-up recomputed by the client, code-signed enrollment and recovery | RES-21: read, drop, delay only; compromised-front harness |
| MT-4 | AC3, AC4 | escaped script child reaches the local socket or sends management bus messages | peer credentials and child refusal; TD4 canary; B4: only `mgmt-front` certificates; no resource capability | I5 self-test; forged-role bus test |
| MT-5 | AC5 | compromised edge child (gateway, player `front`) poses as `mgmt-front` | role in the certificate; B11 per-spawn certificates | refused; at worst equals MT-3 |
| MT-6 | insider | moderator abuses kicks or placement powers | scopes checked at the executing role; per-account limits; S1; audit; notifications | within scope and limits until revoked |
| MT-7 | AC1 | stolen unlocked device or synced-passkey cloud account | UV; idle 30 min; revocation; `require_device_bound` option; credential-change notifications; recovery hold | the session's grants until noticed |
| MT-8 | AC8 (owner panel) | XSS or poisoned dependency in the owner's panel uses the open session and asks for blind step-ups (M4) | non-extractable keys (no exfiltration); owner-tier ops local or quorum; notifications; exact origins | RES-22 |
| MT-9 | AC1 | phishing an admin | origin-bound passkeys, exact origin list, Related Origin Requests off by default | phishing needs an allowed origin |
| MT-10 | AC1, AC5 | replaying captured requests | seq window, ±60 s, restart rule, idempotency records | replay test |
| MT-11 | AC6, web | CSRF, DNS rebinding of local endpoints | no cookies; Host allow-list; exact CORS | rebinding test |
| MT-12 | insider, AC5 | rewriting or truncating the audit log | store-apply chain, signed checkpoints, external witnesses | RES-23 |
| MT-13 | insider | an old restore resurrects revoked accounts or keys | ADR-0008 §D6: network and service accounts `restore_disabled`, sessions void until re-enabled locally | restore test |
| MT-14 | AC8 (CI) | leaked service-account key | no step-up classes, scopes, ≤90 days, source prefixes, rotation | its grants only |
| MT-15 | issuer | malicious or compromised central issuer mints standing for sybils | pinned roots, `accept_claims`, per-day cap, local evidence overrides | RES-24 |
| MT-16 | AC2 | cross-world tracking through issuer subjects | pairwise `sub` by default | TMR-5 |
| MT-17 | web | `vn-list` listing spoof, hostname hijack, use as a reflector | signed descriptor, well-known fetch over WebPKI, TOFU key binding, address classes, rate limits | RES-25 (omission only) |
| MT-18 | AC1 | reputation farming; probation fault loops | validated-play caps, demotion, digest drops, world budget | RES-26; TMR-7 bound (§D13) |
| MT-19 | AC6, web | leaked scrape credential | `metrics.read` only, aggregates only | disclosure of aggregates |

Residuals for the contracts register: **RES-21** compromised `front-mgmt` reads management traffic during the
compromise (confidentiality, availability only); **RES-22** a compromised owner panel acts within a live session and
can obtain blind step-ups (WebAuthn has no what-you-see-is-what-you-sign, M4); **RES-23** a full core compromise
rewrites the unwitnessed audit tail (≤60 s); **RES-24** a pinned issuer mints standing within its caps; **RES-25**
`vn-list` can omit worlds, counts are self-reported; **RES-26** patient sybils reach `established`. **RES-15** closes
when slice D passes its T4 review; **TMR-7** is bounded by §D13 once slice B lands. (Revision 1 numbered these six
RES-19..RES-24, which the contracts register already uses; revision 1.1 renumbered them in order, and the register
reserves RES-21..RES-26 until acceptance.)

### §D15 Migration from the local socket (evolution of `vn-mgmt`, not a rewrite)

1. **Stage 1, slice A (before any public M3 world).** `proto.rs` adds the v2 envelope with op ids and keeps v1 names
   as aliases; `Command` grows variants named by op id and `is_mutating()` is replaced by the catalogue's class; the
   `dispatch` in `server.rs` moves into a transport-independent `ops::execute(principal, op, ctx)`; `peer.rs` is
   unchanged and maps peers to `local:` principals through `mgmt.local` (default `owner`, so behaviour is unchanged);
   `MgmtBackend` keeps its methods and gains new ones per slice, each taking `OpContext{principal, scopes, op_id,
   idem}`; `audit.rs` gains the store-backed chain (`AuditAppend`), intents and outcomes, checkpoints and v2 records,
   and keeps verifying v1. `vn admin` sends v2 when the server's `world.status` reports it, otherwise v1, and gains
   `vn audit verify`.
2. **Stage 2, slice B (same gate):** reputation and the fault budget in `auth` and gateways; `reputation.*`,
   `faultbudget.*` and `quarantine.*` ops.
3. **Stage 3, slice C (M4, network still off):** accounts, credentials, code verifiers, OIDC links, service accounts and
   approval records in the store; `vn admin accounts bootstrap`.
4. **Stage 4, slice D (M5):** the `mgmt-front` role and `front-mgmt` child, the HTTP binding, sessions, idempotency,
   operations, streams, response signatures, metrics via `front-mgmt`; `vn admin --remote <url>` and `vn admin login`
   (native authenticators); the TS client and the example panel. `mgmt.network.bind` other than `off` is refused by a
   build whose slice-D conformance suite has not passed (`vn doctor` reports it).
5. **Stage 5, slices E and F (M5):** `vn-list`, descriptors and heartbeats; the `assertion` provider.

The local socket stays forever (break-glass and local-only ops); v1 names remain until the next local-protocol major.

### §D16 Test plan (implementers MUST write these; qa-engineer owns the suites, security-engineer the fuzzing)

- **Conformance:** WebAuthn verification with published vectors and our own for ES256, EdDSA and RS256 (UP/UV, RP ID
  hash, `type`, `origin`, `crossOrigin`, challenge, counter, BE/BS); the RBAC matrix generated from the catalogue
  (every op × built-in role × scope in and out, allow and deny); scope re-check at the executing role (a target that
  leaves the Region between check and act is refused); idempotency under chaos (kill `mgmt` between intent and
  outcome: exactly one execution, outcome reconciled); LRO resume or `unknown`, never a silent re-run; audit chain over
  store replicas (identical on 3 voters), checkpoint verification, pruning boundary, erasure unlinking; SSE resume with
  `Last-Event-ID` and gap events; local v1 aliases.
- **Negative:** every op without a session, with a wrong signature, stale `ts`, replayed `seq`, a pre-restart `ts`,
  tampered method, target, body or idempotency key, another world's id; step-up for op A spent on op B, reused,
  expired, without UV, by another account, by a service or recovery session; owner grants over the network without
  quorum; last-owner removal; enrollment and recovery with substituted credential or session keys (the
  **compromised-front harness**: a `mgmt-front` stub that rewrites bodies, keys, challenges and responses: every
  substitution refused or detected by the client, including a response key substituted at a client's first contact,
  where login, enrollment and recovery fail on K_r; rev 1.1); op_digest and every `F` input against fixed vectors,
  including pairs that a plain concatenation would collide (`"POST" ‖ "/x"` vs `"POS" ‖ "T/x"`); CR or LF in a target or
  header value refused; codes reused or expired; selector lockout; network binding refused
  without an owner passkey or with a failed self-test; restore leaves accounts `restore_disabled`; scrape credentials
  refused on `/mgmt/v1`; `Cookie` ignored; DNS rebinding against loopback endpoints; **never-logged canaries**: plant
  marker values in codes, ID tokens, signatures, KV values and secrets, run every op, and find 0 markers in the audit
  chain, security logs, traces and metrics.
- **Reputation and budget:** the F-7 digest drop across sessions; 3 probation faults in 10 min close the named input
  kinds for probation sessions only; validated-minute caps per account and per prefix; demotion on an attributed
  fault; override and issuer-claim precedence; a `vn-bot` sybil farm reaches `established` no faster than §D13 allows.
- **`vn-list` and issuers:** forged, expired or mismatched descriptors and heartbeats; a well-known mismatch blocks
  listing; a new key for a known WorldId without a rotation statement is refused; fetches to private and mapped
  addresses refused; delisting reasons; launcher-side envelope verification; assertions with wrong `aud`, `nonce`, `rk`,
  expiry, unknown `kid` or unaccepted claims refused; pairwise subjects differ across worlds.
- **Load and isolation:** a login flood on `front-mgmt` at 10× the §D7 limits leaves `/join`, the tick p99 and
  established management sessions within budget; a `front-mgmt` kill recovers ≤2 s.
- **Fuzz:** FZ-26 extended to the v2 envelope and `MgmtHttpRequest`; new FZ-28 (clientDataJSON, authenticator data,
  SPKI, assertion and step-up verification, cursors; `vn-mgmt`, `core/vn-webauthn`); new FZ-29 (world descriptors,
  heartbeats, identity assertions, issuer key sets; `vn-list`, `vn-auth`); new FZ-30 (`mgmt-front` HTTP binding and SSE
  writer; `vn-front`). ID tokens stay in FZ-16 after the move to the shared crate.

### §D17 Implementation slices

| Slice | Content | Crates | Owner (review) | Gate |
|---|---|---|---|---|
| A | catalogue table, `ops::execute`, RBAC engine for local principals, local v2, store-chained audit with intents, outcomes, checkpoints, witnesses; `vn audit verify` | `vn-mgmt`, `vn-store` (`AuditAppend`), `vn-server` wiring, `vn-cli` | server-engineer; tooling-engineer (CLI); security-engineer | before any public M3 world |
| B | reputation, validated play, F-7 digest drops and world budget; `reputation.*`, `faultbudget.*` | `vn-auth`, `vn-gateway`, `vn-cell-manager` (attribution feed), `vn-mgmt` | server-engineer; network-architect (T6, L2 coupling) | before any public M3 world (TMR-7) |
| C | accounts, passkeys, codes, OIDC links, service accounts, approval records, bootstrap | new `core/vn-webauthn`; `core/vn-oidc` (moved from `vn-auth`); `vn-mgmt`, `vn-store`, `vn-cli` | server-engineer; security-engineer | M4 (network off) |
| D | `mgmt-front` role and child, bus types, HTTP binding, PoP sessions, step-up, idempotency, operations, SSE, response signatures, metrics; `vn admin --remote`, native authenticators; TS client, example panel | `vn-front`, `vn-proto`/`vn-bus`, `vn-mgmt`, `vn-server`, `vn-cli`, `sdk/` | server-engineer, tooling-engineer, scripting-engineer; network-architect (bus ids); **T4 security review** | M5; network enable gated on the suite |
| E | world key and descriptor, well-known, heartbeats, `vn-list` service, delisting, launcher verification | `server/vn-list`, `vn-mgmt`, `vn-front`, `vn-launcher` | tooling-engineer (§5.19), server-engineer | M5 |
| F | `assertion` identity provider, SDK vectors | `vn-auth`, `sdk/` | server-engineer | M5 |
| G | conformance, negative, load suites; FZ-26/28/29/30 | `tests/`, `fuzz/` | qa-engineer, security-engineer | with each slice |

Effort [ASSUMED]: A ≈3, B ≈2, C ≈3, D ≈6, E ≈3, F ≈1 engineer-weeks, plus review and fuzzing time.

## Contract deltas (chief-architect applies after acceptance; `contracts.md` is not edited by this ADR)

1. **§3.1 roles:** add edge role `mgmt-front` (crate `vn-front`, child `front-mgmt`, holds its HTTPS key, exposure per
   §D1); `mgmt` row exposure → "local socket; network via `mgmt-front` (ADR-0007)"; note that `mgmt` parses forwarded
   bounded bodies and WebAuthn fields like `auth` parses identity proofs (TD1 unchanged). `vn-list` paragraph: world
   authentication per §D12.
2. **§2.5 ids:** MgmtAccountId (u64 random < 2^53, `mgmt`), management session id (16 random bytes), OperationId
   (UUIDv7), audit `seq` (u64 per world).
3. **§3.6 S2:** the store also holds management sessions, nonces, idempotency records, operations, approval records,
   code verifiers, reputation records and audit checkpoints.
4. **§5.7:** T2 → "central identity assertions per ADR-0007 §D11"; key table: replace "Management accounts (passkeys,
   recovery codes hashed in the store)" with "passkey public keys and code verifier keys (store)"; add the management
   response key, audit checkpoint key, cursor MAC key, world key and listing key (`mgmt`), `front-mgmt` HTTPS key,
   metrics scrape credentials (store, hashed) and service-account public keys.
5. **§5.12:** escalation grants and plugin manifests take effect only with an approval record (§D5); dev auto-approves.
6. **§5.14 Q6:** "probation accounts have a fault budget (ADR-0007 §D13)".
7. **§5.18:** replace the "After ADR-0007" paragraph with §D1-§D10 in one paragraph (N1, PoP, no cookies, exact CORS,
   local-only class, metrics via `front-mgmt` with mTLS or a metrics-only credential).
8. **§5.20 J3:** hooks receive `standing`; J1: built-in providers `device-key`, `oidc`, `assertion`.
9. **§4.1:** `core/vn-webauthn` (new, M4), `core/vn-oidc` (moved from `vn-auth`, M4); `vn-mgmt` M1 local, M5 network;
   `vn` subcommands gain `admin accounts`, `admin login`, `admin approve`, `audit verify`, `world descriptor sign`.
10. **§6:** M3 exit adds "ADR-0007 slices A and B pass"; M5 scope lists slices D-F.
11. **§9 register:** add RES-21..RES-26; RES-15's mitigation "slice D T4 review, then network binding allowed"; TMR-7
    bound per §D13; F-7 closed by §D13.
12. **Threat model (security-engineer):** entry-point row for `front-mgmt`; threats keep their MT-1..MT-19 ids under the
    pointer row the threat model added on 2026-12-02 (T-46..T-53 went to ADR-0011; rev 1.1 drops "as T-46..T-64"); §9 `mgmt`
    types per §D8 (including `reload`, which today's code already writes); FZ-28..FZ-30; §7 admin-panel guidance points
    to §D3/§D6; the `security.read` NEEDS answered: panels read events through `events.read`, resources keep the
    proposed audited `security.read` grant (runtime-architect's call).
13. **ADR-0001 I5 (server-engineer):** process-table row `front-mgmt` (edge, `secrets/front-mgmt/`, management
    listener or web-relay link stream); start gate `… mgmt → egress → front, front-mgmt, edge …`.
14. **ADR-0002 (network-architect):** `Welcome` carries the server build; the attack-mode allow-map includes
    `mgmt.network.allow_prefixes` tagged `mgmt`; `relay:web` SNI routing to `front-mgmt`; the world descriptor and
    SPKI pin are §D12; reputation per §D13.
15. **ADR-0003 (network-architect):** `placement.spectate` needs an observer session kind (invisible, no V5
    interactions, excluded from pressure, audited), issued by `auth` and bound to a client-supplied key like T5.
16. **ADR-0004 (runtime-architect):** the `mgmt.*` capability row → "never generated"; add the `mgmt.notify` capability
    (§D6); `commands.register` permissions are owner policy, not management RBAC.
17. **ADR-0006 (runtime-architect):** the `vn:mgmt` WIT package and its `@vn mgmt …` annotations (§D9).
18. **ADR-0008 (server-engineer):** §D3 rows for the records in delta 3 (recovery "Argon2id hashes" → verifier
    keys); §D6 restore also voids management sessions and service accounts until re-enabled locally.

## Consequences

- **Positive:** remote management without a reusable secret on the wire, so the TLS terminator stays an availability
  and confidentiality risk only, as `front` is after T5; one catalogue, one dispatch and one audit chain for the local
  socket and the network; admin access survives player-side floods and has its own attack-mode allow-list; panels get
  a generated client, problem details, idempotency, pagination, operations and streams; F-7/TMR-7 get a concrete
  budget; `vn-list` entries are verifiable by launchers; owners keep full freedom over panels and player policy (D11).
- **Negative:** a new edge child and role (process count +1); browsers must manage a session key and recompute digests,
  so plain `fetch` calls do not work without the SDK; native CLI authenticator support differs per OS (A2, A3);
  approval records add a production step for capability escalations; reputation thresholds are guesses until
  measured (Q-030); passkeys need a DNS name for `rp_id` (M2), so IP-only hosts manage locally or over a tunnel.
- **Revisit if:** panel authors need a standard signature scheme (M7); third parties need inclusion proofs of single
  audit records (M9); WebAuthn gains a transaction-display extension (would shrink RES-22); attack drills show
  `front-mgmt` must move off-site; Q-028 changes the project's role in listing or identity.

## Revision history

- Revision 1 (2026-12-01): first issue, against contracts rev 3 / r4.1 and threat model v0 r4.1.
- Revision 1.1 (2026-12-02, chief-architect; R2 security review W6secu-16, `handoff/wave6/R2-security-review.md`):
  (1) residuals renumbered RES-19..RES-24 → RES-21..RES-26 in order (MT table, bounds, delta 11, Consequences); the
  contracts register reserves the new ids. (2) §D3 encoding rule `F`: every "‖" input is length-framed; op_digest
  (§D6), the login, enrollment, recovery, OIDC, step-up, elevation and stream-event inputs use it; CR/LF refused in the
  LF-joined lines' fields. (3) No trust on first use of the response key: K_r is bound into the login, enrollment,
  recovery and OIDC challenges, invites carry the fingerprint, rotations are old-key-signed statements; MT-3 and the
  §D16 harness gain the first-contact case. No implementation of the rev 1 encodings exists (slice D is M5).
- Network-architect review (2026-12-05, `handoff/wave8/N4-tla-review.md`): **cleared** with three non-blocking
  implementation clarifications (no text change required to §D1–§D17): (1) `mgmt.network.allow_prefixes` tagged `mgmt`
  is enforced at the `web` relay's TCP/SNI admission gate with its own reserved stream budget (separate from ADR-0002
  §D10's `auth`-signed UDP game-relay allow-map) so player floods cannot starve operator access; (2) slice B adds
  `standing` to `SessionBindResult` (`0x1102`) and one control-plane broadcast (`FaultBudgetUpdate`) to gateways in
  `spec/net.md`; (3) slice D bus type IDs and caps for `MgmtHttpRequest`/response/SSE will be assigned in `spec/net.md`
  ahead of slice D. Deltas 14 (`Welcome` build, `relay:web` SNI, world descriptor, reputation) and 15 (`placement.spectate`
  observer sessions) are cleared. Ready for chief-architect acceptance and contract deltas 1-11.
