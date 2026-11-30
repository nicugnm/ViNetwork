<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Security policy

ViNetwork is a multiplayer framework: a dedicated server, a client core that runs inside the game process, a
scripting runtime and the tools around them. A flaw in it can reach every player who joins a world, so we treat
security reports as our first priority. This policy follows the project's threat model
(`instruction/spec/threat-model.md`, section 11).

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub's private vulnerability reporting:

1. Go to <https://github.com/nicugnm/ViNetwork/security/advisories/new>
   (repository **Security** tab, then **Report a vulnerability**).
2. Describe the issue, the affected component and version or commit, and how to reproduce it. A proof of concept
   against a world you run yourself (`vn dev`, or `vn-server run --profile dev`) helps most.
3. Tell us how you would like to be credited, or that you prefer not to be.

The report stays private between you and the maintainers until an advisory is published. A security mailbox and
an encryption key are not available yet. Until they are, GitHub private vulnerability reporting is the only
channel, and this file will name the mailbox once it exists. If you cannot use GitHub, open a public issue that
asks for a private contact **without any detail of the vulnerability**.

## What happens next

These are the project's target timelines. They are commitments we aim for, not legal guarantees.

| Step | Target |
|---|---|
| Acknowledgement of your report | within 3 working days |
| Triage: confirmed or not, severity, affected versions | within 7 days |
| Fix released, **critical** | within 14 days of triage |
| Fix released, **high** | within 30 days |
| Fix released, **medium** | within 90 days |
| Public disclosure | when the fix is released, or 90 days after the report, whichever comes first; extendable once by up to 30 days when a fix needs it and you agree |

- **Severity** is the CVSS base score adjusted for blast radius. Player PCs come first (code execution in the game
  process or on the launcher). Next are framework keys and the integrity of world state (session forgery, rogue
  nodes, signed backdoors, authority hijacks). Availability of a world comes after those.
- **CVE.** We publish a GitHub security advisory for each confirmed vulnerability and request the CVE through it.
  Published Rust crates also get a RustSec advisory. OSV picks up both.
- **Operators first.** World operators who registered for advisories get critical and high advisories up to 7 days
  before public disclosure, so they can patch. Until a registration process exists, watch the repository with
  "Security alerts" enabled.
- **Credit.** We credit reporters in the advisory and the release notes unless they ask us not to.

### Script engine patches

The scripting engines we embed (Luau and mlua, our `vn-tsc` TypeScript-to-Luau fork, its lualib and TypeScript
6.0.2) have a tighter patch target: **critical within 72 hours, high within 7 days**, for server and client
builds. We also watch openraft. The owners of this commitment are still to be named (open question Q-025). Until
then, the scripting engineer ships engine bumps and the security engineer runs the daily advisory watch.

## Supported versions

ViNetwork has no release yet. Until the first release, only the `main` branch is supported, and fixes land there.

After the first release:

| Version | Supported |
|---|---|
| The latest minor release of each supported major version | yes |
| Older minor releases | no: upgrade to the latest minor |
| `dev` builds and the `dev` profile (`vn dev`, `--profile dev`) | no: development only, never for public worlds |

Planned with the signed updater (milestone M5): a critical fix that a client can reach raises a signed client
floor, and clients below it are refused at `/join` and at `Hello` and told to update. The protocol already
carries the "update required" refusal; the signed floor files and the server floor used by the world list do not
exist yet.

## Scope

**In scope:**

- this repository: the server (`vn-server` and every role), the shared core, the client core, the scripting
  runtime, the CLI and tools;
- the SDK, the resource templates and the examples;
- the launcher, the updater and the release and signing infrastructure, once they exist.

**Out of scope (report these to their owners; we help coordinate when the framework is involved):**

- gamemodes, databases, admin panels and other code that world owners build on our APIs;
- third-party resources and native plugins;
- Rockstar Games and Take-Two Interactive services, and the official game's anti-cheat. Never test or attack them.
  ViNetwork is a standalone-session framework and nothing in it is meant to touch the official online mode.

## Safe harbour

We will not pursue or support legal action against good-faith research that follows these rules:

- test against worlds you run yourself; test someone else's world only with its operator's written consent;
- no denial of service against third parties, no spam, no social engineering, no physical attacks;
- access, keep or change no more data than you need to show the issue, and delete it afterwards;
- give us a reasonable time to fix the issue before you disclose it (see the timelines above).

If in doubt, ask us first through a private report.

## Hardening a world

- Run `vn doctor` on the world directory. It checks directory ownership and permissions, keys lying outside
  `secrets/` (including the offline root CA key), key material in the environment, the bind address against the
  `public` setting, and the sandbox.
- Run `vn-server self-test` on the host that will serve the world. A world becomes reachable from the internet
  only if every edge and script child passes the sandbox self-test. On Linux the self-test needs Landlock ABI 3
  or newer (Linux 6.2 or later) and seccomp. Otherwise the world stays on loopback.
- Keep the offline root CA key off the server (`vn world init` writes it to `offline/`; move it to offline
  storage).
