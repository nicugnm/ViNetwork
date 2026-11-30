<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Key rotation

Which keys a world has today (2026-11-30), where they live, and how each one is replaced. The normative key table is
contracts §5.7. Where the implementation differs from it, this runbook says so. Secrets live only in `W/secrets/`
(0700 directories, 0600 files, owned by `U`), never in config, environment or argv. `vn doctor` checks that.

## Keys and how they rotate today

| Key | Where | Rotates today | Contracts §5.7 target |
|---|---|---|---|
| Connect-token key | `auth` (child layout: `secrets/auth/connect-token-<boot>.key`, this boot only) | **every world start**; never within a boot (vn-net cannot change keys at run time) | daily, with overlap |
| Resume-ticket key | `auth`, memory | every world start: outstanding resume tickets become void | daily, and when `front` is suspect |
| Route-ticket key, `k_epoch`, `k_gw`, `k_sel` | memory | every world start | daily / per relay epoch |
| `k_pid` (PlayerId derivation) | `secrets/auth/k_pid` | **never**: a new `k_pid` gives every account a new PlayerId, and owners key their data on PlayerId | not rotated |
| Child and node certificates | issued per spawn by `ca`, ≤24 h | every child start | per spawn, ≤24 h |
| Intermediate CA | `secrets/ca/intermediate.key.pem` and `.crt.pem` | **no tool**: 90-day lifetime from `vn world init` (see below) | renewed from the offline root |
| Root CA | offline (`vn world init --root-key-out`), certificate `W/root-ca.crt.pem` | never (10-year lifetime) | operator, offline |
| Front HTTPS certificate | `secrets/front/chain.pem`, `key.pem` | by the operator (below) | operator; ACME DNS-01 or operator PKI |
| Operator build key | the operator's machine; its public half in `world.toml` `[resources] operator_key` | by the operator (below) | operator |
| Store and cell-manager tag keys, assets manifest key | `secrets/store/`, `secrets/cm/`, `secrets/assets/` | [UNKNOWN]: no procedure; do not replace by hand | — |

`vn doctor` reports the intermediate's and the root's remaining validity (`ca.expiry`): a warning 30 days (root: 180
days) ahead, a failure once expired.

## Per-boot keys (works today)

Restarting the world rotates the connect-token, resume-ticket and route keys, and every child certificate. Use it when
a token or ticket key may have leaked, for example after a `front` or `auth` compromise (TMR-6, F-2):

1. `systemctl restart vn-world@<world>` (or `docker compose restart world`).
2. Every connected client is disconnected and must `/join` again. Resume tickets from before the restart are refused.

## Front certificate (works today; needs a restart)

1. Obtain the new certificate from your PKI or by ACME **DNS-01** (contracts T11). Never HTTP-01: the world never
   serves port 80, and CAA should allow only `dns-01` (`vn doctor --exposure` checks the zone export).
2. Write the files next to the old ones as `U`, mode 0600, then rename them into place:
   `install -m 0600 -o U -g U new-chain.pem W/secrets/front/chain.pem.new && mv W/secrets/front/chain.pem.new W/secrets/front/chain.pem`
   (the same for `key.pem`).
3. Restart the world. `front` reads the certificate at start; there is no live reload yet (**gap**).
4. If the old key may have leaked, revoke the old certificate at the issuing CA.

## Operator build key (works today)

The operator key signs every bundle. In production, vn-server loads only bundles whose `bundle.dsse.json` verifies
under `[resources] operator_key`.

1. Generate a new Ed25519 key on the build machine (PKCS#8 PEM). It never goes onto the world's host.
2. Rebuild and re-sign every resource: `vn build --key new.pem <resource>`, then `vn verify` for prebuilt
   third-party TypeScript bundles.
3. Put the new public key (hex) in `[resources] operator_key`, copy the new bundles, and restart the world.
   Production refuses hot reload (contracts §5.6), so the switch is a restart.
4. Destroy the old private key. A world can trust one operator key at a time, so old bundles are refused from now on.

## Intermediate CA renewal (gap)

`vn world init` issues the intermediate for 90 days [INVENTED default]. When it expires, `ca` issues no more
certificates ("intermediate expired; renew it from the offline root"), so restarted children cannot enrol and the
world cannot start. **There is no `vn` command that renews the intermediate from the offline root yet** (vn-ca has
`RootCa::issue_intermediate`, but nothing exposes it to operators).

Until that tool exists:
- watch `vn doctor`'s `ca.expiry` from the day the world is created; it warns 30 days ahead;
- plan a world re-creation (`vn world init` into a new directory, then move resources and configuration over)
  before day 90 if renewal tooling has not landed. A new world has a new WorldId and new PlayerIds unless `k_pid` is
  carried over. Whether carrying `k_pid` is safe is [UNKNOWN]: ask security-engineer first.

## Gaps

- **Gap:** an intermediate renewal command (`vn world ca renew --root-key <offline file>` or similar) with a test that
  a world keeps running across the switch. Owner: tooling-engineer with server-engineer (vn-ca), NEEDS.
- **Gap:** daily rotation with overlap of connect-token, resume and route keys within a boot (contracts T3): today
  they rotate only at world start.
- **Gap:** live reload of the front certificate.
- **Gap:** procedures for the store, cell-manager and assets keys.
