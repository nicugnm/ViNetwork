<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Example: one host, public, behind relays

```
 players ──UDP──► game-1 (198.51.100.7, off-site, pool main) ──relay link──┐
 browsers/launcher ──TCP 443──► web-1 (198.51.100.20, pool web) ─────────────┤
                                                                            ▼
                                     site 203.0.113.10: vn-server run (supervisor + sandboxed children)
```

- `deploy.toml` describes the relays, the site address, the front's name and certificate mode, and the zone export
  to check. `vn doctor --exposure` reads it; vn-server does not.
- `example.org.zone` has only the web relay in DNS, and CAA that pins the ACME account and `dns-01`.
- With this world's `world.toml` (`[edge] bind = "0.0.0.0:47000"`, `public = true`, a `[front]` and an `http`
  grant), `vn doctor --exposure` reports: relays OK, DNS OK, CAA OK, and one warning that HTTP egress still leaves
  from the site address (RES-9). The vn-cli test `deploy_examples_pass_the_exposure_checks` keeps that true.

**M3 status.** Off-site, outbound-dialled relays and the web pool are M3 work in `vn-relay` and are not implemented
yet. This file describes the target topology so the checks exist before the relays do. Until then a public cluster of
one publishes its own address (RES-11: not DDoS-resilient), and `vn doctor` says so.
