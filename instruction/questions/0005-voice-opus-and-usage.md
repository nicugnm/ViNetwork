# Q-0005: voice-opus-and-usage (answers Q-032 and Q-033)

- Asked by: network-architect (ADR-0011)   Routed to: research-analyst   Date: 2026-12-01
- Access date for every URL below: 2026-12-01. Crate and repo facts were read from crates.io API, GitHub API and shallow clones (read only, nothing built or run). Crate self-descriptions are claims, not verified results.

## Question
**Q-032.** Are pure-Rust Opus decoders (2026) mature enough to replace libopus for decoding untrusted peers' frames inside a game process (ADR-0011 TMR-10)? Survey maintenance, licence (must fit MIT OR Apache-2.0 per D10, no GPL), RFC 6716/8251 conformance, fuzzing, unsafe, RustSec; compare with libopus; recommend.
**Q-033.** Public data on voice usage on roleplay/freeroam servers: fraction talking at once, audible speakers per listener, talk duration. If none, how should the `vn-bot` load harness parametrise it?

## Answer

### Q-032 summary
No candidate is mature enough to replace libopus **for the M5 default**. One candidate (`opus-rs`) is good enough to be a **qualification candidate**: ship libopus at M5, run the pure-Rust decoder in shadow and differential mode, and switch the receive path behind a trait once a written gate is met (below). Rationale: all candidates are 3 to 10 months old, single-vendor, with self-reported conformance that we have not reproduced; libopus has a clean public record and continuous OSS-Fuzz coverage. But memory safety on the receive path is a real gain, and our ingress filter (20 ms, mono, code 0, ≤160 B, ADR-0011 §D4) shrinks the decoder surface a candidate must get right.

**Candidate table** (crates.io API and GitHub API, 2026-12-01)

| Crate (repo) | Version, first published, last release | Licence (crates.io) | Unsafe in `src/` (clone HEAD) | Fuzzing | Conformance claim | Notes |
|---|---|---|---|---|---|---|
| `opus-rs` (restsend/opus-rs, 59 stars) | 0.1.42; 2026-02-28; 2026-11-10; 40+ releases; pushed 2026-11-19 | BSD-3-Clause | `#![forbid(unsafe_code)]` at `src/lib.rs`; 1 hit for the word "unsafe", in a comment | 22 targets in `fuzz/` incl. 8 `diff_*` differential targets vs libopus; release notes: panics found by fuzzing fixed (0.1.36) | README: tracks libopus main after 1.6.1, tested bit for bit against it; says RFC 8251 vectors pass | has decoder FEC (`decode_fec`, 0.1.40) and PLC; SILK PLC bit-exact, CELT PLC not; packets capped at 1276 B; release notes list known divergences and past UB fixes (`compute_theta`, an AVX2 out-of-bounds write, fixed). Labels itself "production-ready" |
| `opus-decoder` (TadeuszWolfGang/Rusopus, 11 stars) | 0.1.1; 2026-03-12; 2026-03-12 (2 releases); last push 2026-07-11 | MIT OR Apache-2.0 (ports BSD-3 libopus algorithms; attribution needed) | `#![forbid(unsafe_code)]` in the decoder crate; the 4 `unsafe` hits are in a `bench-compare` FFI helper, not the decoder | **none** (README: planned) | PROJECT_STATUS.md: 12/12 RFC 8251 vectors pass `opus_compare` | decoder only, `no_std`-style simple design, float path, no SIMD; hybrid PLC is SILK-only. Stale for 4.5 months, single maintainer. Only candidate whose licence matches our own |
| `rusty-opus` (Remade-With-Rust/rusty-opus, 9 stars) | 1.2.1; 2026-07-29; 2026-11-23; v1.0.0 2026-10-05 | BSD-3-Clause | 192 `unsafe` in `src/` (documented SIMD kernels, listed in UNSAFE.md; packet parser and range decoder claimed safe) | 15 fuzz targets; Miri, cargo-deny/audit/vet claimed | claims bit-exact on all 12 RFC 6716/8251 vectors; 3,240-config libopus interop matrix | "Derived from `opus-rs`" per its docs; part of a larger "remade ffmpeg" project; has SECURITY.md and deny.toml. Reports quality gaps vs libopus in one class (low-rate VoIP mixed content) |
| `opus-pure` (stephenberry/opus-pure, 7 stars) | 0.2.6; 2026-08-27; 2026-11-30; 8 releases | BSD-3-Clause | 134 `unsafe` in `src/` (CELT pitch, PVQ, FFT, SILK sigproc) | 4 targets (decoder stream, Ogg, CAF, packet shape); a first-run panic found and fixed | "all 12 now" RFC 6716 vectors; bit-exact SILK decode vs libopus 1.6.1; CELT PLC not bit-exact | fork of an upstream crate (opus-rs lineage per ATTRIBUTION.md; [ASSUMED]); sole crates.io owner |
| `ruopus` (jmg049/ruopus, 3 stars) | 0.1.2; 2026-06-29; 2026-07-01 | MIT | a few `std::arch` SIMD loops, `// SAFETY` notes, Miri on SSE2/AVX2 | not mentioned | 12 vectors score 99.2 to 100% on `opus_compare` | 21k downloads; last push 2026-07-07; CELT 0.89x realtime |
| `unopus` (twlite/unopus) | 0.0.1; 2024 | n/a | c2rust transpile (all unsafe) | none | none | not a candidate |

All 2026 crates are young; no candidate has a tagged security policy tested by a real report, and GitHub star counts (3 to 59) show little independent review. Download counts (150k to 350k, mostly "recent") are unexplained by any known large consumer [UNKNOWN: may be CI or dependency-chain traffic].

**Licence check (D10).** BSD-3-Clause (opus-rs, rusty-opus, opus-pure) and MIT (ruopus) are permissive and already on our `deny.toml` allow-list (ADR-0011 VF10); none is GPL. `opus-decoder` is the only MIT OR Apache-2.0 crate, but its code is a port of BSD-3 libopus, so the BSD notice must be kept in THIRD-PARTY notices anyway.

**RustSec.** `RustSec/advisory-db` (HEAD 2026-11-30) has no `crates/<name>` entry for opus-rs, opus-decoder, opus-pure, rusty-opus, ruopus, opus, audiopus, opusic-sys, magnum-opus or unopus. The only Opus-related entry is RUSTSEC-2026-0150 (`audiopus_sys`, **unmaintained**, last commit about 5 years old, no patched version). Our dependency `opusic-sys` is not that crate. Absence of advisories on 3-to-10-month-old crates is weak evidence.

**libopus record.**
- Licence BSD-3-Clause; OSS-Fuzz project `opus` with libFuzzer, AFL, honggfuzz and ASan/UBSan/MSan (`projects/opus/project.yaml`).
- NVD: CVE-2013-0899 (integer overflow in padding handling of `opus_packet_parse_impl`, Opus before 1.0.2, CVSS 5.0); CVE-2017-0381 (information disclosure in `silk/NLSF_stabilize.c` as shipped in Android Mediaserver, CVSS 7.8). CVE-2026-63633 is a FreeRDP bug (wrong output buffer size), not libopus. CVE-2022-47021 is in `opusfile`, not libopus.
- GitHub reports no published security advisories for `xiph/opus`.
- So: two NVD entries in about 13 years for the decoder core. Caveat [ASSUMED]: OSS-Fuzz finds are normally fixed without CVEs, so NVD undercounts. The project is active (push 2026-11-30, 204 open issues).

**Why not switch now.** (1) We have not run the vectors ourselves; every conformance statement above is the author's. (2) Rust removes memory corruption but not logic bugs: a decoder panic or hang in the game process is still a remote crash, and a mismatch with the encoder's libopus quality (PLC/FEC differences are documented by two crates) is a user-visible regression. (3) The fuzz history is months, not years. (4) libopus already runs under OSS-Fuzz and our own FZ-30 plus the ingress filter.

**Recommended qualification gate** (numbers are [INVENTED] defaults for network-architect and security-engineer to adjust):
1. Our CI downloads the RFC 8251 vectors and runs `opus_compare` on the candidate: 12/12 pass (we do not trust README tables).
2. Differential test vs libopus on every packet shape ingress admits (TOC configs 1, 5, 9, 13, 15, 19, 23, 27, 31; len 1-160; mono; code 0), plus loss patterns, with decoded-sample agreement within `opus_compare` and identical packet-rejection decisions.
3. FZ-30 (client receive path) runs the candidate for ≥72 CPU-hours with zero panics, hangs or non-finite output, corpus seeded from libopus's OSS-Fuzz corpus.
4. FEC/PLC: ViSQOL delta vs libopus ≤0.1 MOS-LQO at 1/5/10% loss (VL2).
5. CPU ≤1.5x libopus at N = 4 streams (ADR budget ≤1 ms/frame).
6. Decode runs inside `catch_unwind` on the audio thread and a panic drops the source, not the process (`panic = "abort"` would defeat this) [ASSUMED about the client's panic profile; client-engineer to confirm].
7. Pinned, vendored and `cargo vet`-audited by us; upstream either has ≥2 maintainers or we own a fork.
8. Candidate has survived ≥6 months of public history after the vector run (so earliest realistic switch is mid-2027).

**Preferred candidate when the gate opens: `opus-rs`**, because it is the only one that combines `forbid(unsafe_code)` over the whole crate, a large fuzz and differential suite that targets exactly this decoder, the most releases, and active maintenance. Fallback: `opus-decoder` (forbid unsafe, license-matching) but it needs a fuzz harness written by us. `rusty-opus` and `opus-pure` contain 134-192 unsafe SIMD blocks, which removes most of the benefit for an untrusted-input path (they can still be used with SIMD features off if they offer that [UNKNOWN]).

### Q-033 summary
**No hard public data exists** for voice on FiveM, RageMP or alt:V servers, or for audible-speaker counts in proximity chat. I found no published measurement of pma-voice, SaltyChat or Mumble-based servers, and no Discord disclosure of simultaneous speakers. What exists:

| Data point | Value | Tag |
|---|---|---|
| Papp and GauthierDickey, SIGMETRICS 2008: 3 months on a public TeamSpeak server used by game players, 7,749 sessions, 721 users, 86.1 logins/day, >85% US | Talk-spurts and silences both fit exponentials; **90% of talk-spurts <5.4 s; 90% of silences <70.11 s**; most active groups have **5 people**; largest group 24; session length: 20% <30 min, 20% >5 h | [CONFIRMED](https://www.cs.du.edu/~chrisg/publications/papp-sigmetrics08.pdf) (2-page poster; Speex 12.3/16.3 kbps; peak 6-9 pm) |
| Derived from the above, assuming an exponential fit (mean = p90 / ln 10) | mean talk-spurt ≈2.3 s; mean silence ≈30 s; **duty cycle ≈7% per logged-in user** | [ASSUMED] derivation, mine |
| Conversational-speech model quoted by Jiang et al. (from ITU-T P.59 as cited there): within an active conversation a person talks about 40% of the time (talk-spurt 38.53%, pause 61.47%); while one person talks, others' talking falls to about 6% (double talk) | per-participant duty **inside a conversation**, not a world-wide fraction | [CONFIRMED secondary](https://staff.csie.ncu.edu.tw/jrjiang/publication/Camera-readay.pdf) (their simulation assumes 40%) |
| Multi-party face-to-face data: in groups of 4, about 2 simultaneous speakers when counted over a 1 s window, falling toward 1 for windows of several seconds | window-dependent overlap; face-to-face, not games | [CONFIRMED secondary](https://arxiv.org/html/2610.18627) (not read in full) |
| Talk-spurt segmentation convention: pauses of 300 or 500 ms | definition only | [CONFIRMED secondary](https://www.researchgate.net/publication/2484498_Observations_on_Overlap_Findings_and_Implications_for_Automatic_Processing_of_Multi-Party_Conversation) (abstract-level) |
| Vendor guides (fivemx.com, space-node.net): ~30-50 kbps per speaking player; pma-voice CPU 0.02-0.03 ms in a 24-player scene | marketing, no method | [ASSUMED] (low trust) |
| IONOS Mumble sizing: "63 kbit/s x users x speakers", speaker factor 2 | planning rule, not measurement | [CONFIRMED](https://www.ionos.com/digitalguide/server/know-how/mumble-server-setup) as a rule only |
| Discord: no source for simultaneous speakers. Aggregator blogs give concurrent voice users (2.6 M in 2018) only | | [UNKNOWN] |

**Reading against ADR-0011 set A [ASSUMED]:** τ = 15% talking at any instant sits between the TeamSpeak-measured ≈7% (all logged-in users, mostly idle listeners, PTT era, mixed games) and the in-conversation 40%. It is a reasonable conservative planning value for proximity voice, but it has no direct support for RP servers. RP servers plausibly sit above TeamSpeak (everyone in a shared scene, voice is the main interaction) and radio nets add listeners [ASSUMED]. The 0.8 audible sources per listener, 45% hearing someone and 30% in radio channels remain [UNKNOWN]; they are products of density and τ, not independently measurable from public data.

**How `vn-bot` should parametrise it (marker mode; proposal [INVENTED], gameplay-designer to adjust):**
1. **Per-bot ON/OFF Markov source**, exponential durations: talk mean 2.3 s (cap 60 s by `max_spurt_s`), silence mean chosen from τ: mean_off = mean_on x (1 - τ)/τ. Profiles: `idle` τ=7% (silence ≈30 s), **`planning` τ=15% (default, silence ≈13 s)**, `busy` τ=30%, `conversation` τ=40% with group coupling (below), `stress` τ=100% for caps (VA13 always-talking, VN4).
2. **Conversation coupling:** bots form talk groups of size drawn from {2:20%, 3:25%, 5:35%, 8:15%, 24:5%} [INVENTED, shaped on the Papp group-size finding that 5 is modal and 24 the maximum]; inside a group, a bot starts talking with reduced probability while another speaks (target double talk ≈6%). Groups are spatially clustered (proximity) for a fraction of bots and mapped to a radio channel for the rest (30%, matching set A).
3. **Plus the ADR's 200 ms half-life overhang** on every spurt end (affects measured audible-source counts upward).
4. **Sweep, not point:** run VN1/VN2 at τ ∈ {7, 15, 30, 40}% x density {ADR crowd rows} and report per-listener audible sources (mean, p99, share capped at N = 4), listener bytes, and gateway CPU. The ADR budget table is then a function of τ rather than one number.
5. **Early-world telemetry (the real answer to Q-033):** opt-in, aggregate-only counters per gateway, no player labels (consistent with ADR-0011 §D7): histogram of talking players / online players per minute, histogram of audible-source count per listener (0..N), spurt duration histogram, share of time on channels. This is not personal data if aggregated per world per minute with a minimum-population threshold [ASSUMED; security-engineer and DPA owner to confirm]. Replace set A once ≥3 worlds report.
6. Record that bot talk traffic is synthetic; do not claim it as measured behaviour in docs.

## Confidence
- Q-032 candidate facts (versions, dates, licences, unsafe counts, fuzz target lists): **high** (read from registry and repo HEAD; clones were single-commit shallow, so history depth is unseen).
- Q-032 conformance and quality claims: **low** until we run the vectors ourselves (every statement is the crate author's).
- Q-032 libopus CVE record: **medium-high** (NVD keyword and CPE queries returned 2 libopus-relevant entries; keyword search can miss entries, and OSS-Fuzz-fixed bugs may lack CVEs).
- Q-033: **high** that no hard RP-server data is public (several searches over FiveM, Mumble and Discord); **medium** on the Papp numbers (a 2-page 2008 poster, one TeamSpeak server, North America, Speex, a different usage pattern than RP); **low** on the derived 7% and on the proposed harness values.

## Alternatives
1. Replace libopus at M5 with `opus-rs`: rejected for now (unverified vectors, 9 months of history). Becomes the default when the gate passes.
2. Stay on libopus indefinitely and rely on ingress filtering plus FZ-30: acceptable fallback, keeps TMR-10 as a documented residual.
3. Sandbox libopus in a separate process or WASM (e.g. a wasm build of libopus in `wasmtime`): isolates memory corruption from the game process without trusting a young decoder. Costs latency and a new dependency; not evaluated here [UNKNOWN]. Worth a spike if the gate slips.
4. `opus-decoder` as the first Rust choice because its licence matches ours: weaker on fuzzing and maintenance, so second choice.
5. For Q-033, shipping fixed τ = 15% with no sweep: rejected; a sweep costs nothing in marker mode.

## Implied ADR-0011 changes (for the owner; not applied here)
1. §D3 Library bullet: introduce a `VoiceDecoder` trait with `libopus` (default, M5) and `pure-rust` backends; name `opus-rs` as qualification candidate; list the 8-point gate as the condition to flip the default; keep the "no codec in server binaries" CI check covering the pure-Rust crates too.
2. VF10: add per-candidate unsafe/fuzz/maintenance facts (above) and mark `rusty-opus`/`opus-pure` as unsafe-SIMD; note RUSTSEC-2026-0150 concerns `audiopus_sys`, not our `opusic-sys`.
3. VF9: add CVE-2013-0899; state that CVE-2026-63633 is FreeRDP; state "no GitHub advisories".
4. §D7 decoder exposure and FZ-30: add a differential oracle (candidate vs libopus on admitted frames) and a shadow-decode mode; require panic containment around decode.
5. §D6 set A: keep τ=15% but tag it "between measured 7% (TeamSpeak, Papp 2008) and in-conversation 40%"; add the τ sweep to VN1/VN2; add §D12 telemetry counters (item 5 above) as the replacement path for set A.
6. `04-open-questions.md`: Q-032 becomes "answered: qualify `opus-rs`, gate in Q-0004, decision date no earlier than 2027-06"; Q-033 stays open (no public data) with the bot parameter profiles above; add a new item for the WASM/sandbox spike (optional).

## Sources
- crates.io API: https://crates.io/api/v1/crates/opus-rs , /opus-decoder , /opus-pure , /rusty-opus , /ruopus , /unopus (2026-12-01)
- https://github.com/restsend/opus-rs ; https://github.com/TadeuszWolfGang/Rusopus (PROJECT_STATUS.md, README) ; https://github.com/Remade-With-Rust/rusty-opus ; https://github.com/stephenberry/opus-pure ; https://github.com/jmg049/ruopus (HEAD clones, 2026-12-01)
- https://docs.rs/crate/opus-rs/latest ; https://docs.rs/crate/opus-decoder/0.1.1/source/README.md ; https://docs.rs/crate/rusty-opus/latest ; https://docs.rs/crate/opus-pure/latest ; https://docs.rs/crate/ruopus/latest
- RustSec: https://github.com/RustSec/advisory-db (per-crate directory listing; HEAD 2026-11-30) ; https://rustsec.org/advisories/RUSTSEC-2026-0150
- libopus: https://github.com/google/oss-fuzz/blob/master/projects/opus/project.yaml ; https://github.com/xiph/opus/security/advisories ; NVD API https://services.nvd.nist.gov/rest/json/cves/2.0 (keywordSearch=libopus; virtualMatchString=cpe:2.3:a:opus-codec:opus) → CVE-2017-0381, CVE-2013-0899, CVE-2026-63633 (FreeRDP)
- RFC 6716 and RFC 8251 conformance vectors and `opus_compare` (https://www.rfc-editor.org/rfc/rfc8251) : the vectors themselves were not downloaded in this task
- Papp and GauthierDickey, "Characterizing Multiparty Voice Communication for Multiplayer Games", SIGMETRICS 2008: https://www.cs.du.edu/~chrisg/publications/papp-sigmetrics08.pdf
- Jiang, Chen, Hung, "Peer-to-Peer AOI Voice Chatting for MMOGs": https://staff.csie.ncu.edu.tw/jrjiang/publication/Camera-readay.pdf
- https://arxiv.org/html/2610.18627 (floor and overlap); https://www.ionos.com/digitalguide/server/know-how/mumble-server-setup ; https://fivemx.com/fivem-voice-mumble-saltychat-pma-voice-guide/ ; https://space-node.net/blog/fivem-voice-chat-mumble-voip-setup-guide (vendor guides, low trust)
- Clean-room (D9): no FiveM/RageMP/alt:V code or docs were copied; only the usage figures above are cited as data points.
