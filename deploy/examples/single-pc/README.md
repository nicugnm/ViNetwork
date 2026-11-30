<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Example: one PC, nothing public

The development shape: one world on loopback, no relays, no DNS, no deploy.toml.

```sh
vn world init dev-a --dir ./vn-data --profile dev      # dev worlds may keep the root key in ./vn-data/offline/
vn --data-dir ./vn-data doctor                         # root-key is a warning in dev, a failure in production
vn dev                                                 # vn-server run --profile dev, loopback only
```

`vn doctor --exposure` on this world reports no front, nothing listening beyond loopback, "relays not needed" and
skips DNS and CAA. `--lan` binds a LAN address in the dev profile. That world is unsandboxed when it runs as one
process (W3secu-8), so use it only on a network you trust.
