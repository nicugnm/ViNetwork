// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-21 (threat model §10; the client's manifest half) with the transport parsers of FZ-22's signed resource list:
//! everything `vn-client-core::assets` reads from a world's assets origin before any byte is used.
//!
//! Modes:
//! 1. **Signed manifests.** The harness builds an RFC 8785 payload from fuzzer-chosen files, resource, version and
//!    format, signs it with the trusted key (DSSE) and verifies it. Oracles on acceptance: every path passes the
//!    path grammar; paths are strictly sorted; no two collide under ASCII case folding and none is a directory
//!    prefix of another (T4secu-11); file count, file and total sizes within the caps; the digest is the payload's;
//!    each file accepts exactly its own bytes. Then the signature binding: the same envelope with one payload byte
//!    changed (and the expected digest following it), or signed by an untrusted key, is refused.
//! 2. **Raw envelopes.** Arbitrary bytes are never a verified manifest (the fuzzer cannot sign).
//! 3. **Response heads** (`https::parse_head`): accepted only for a `200` with exactly one decimal
//!    `Content-Length` ≤ the cap, no transfer coding and no content coding other than identity, ≤ `MAX_HEADERS`.
//! 4. **Origins** (`https::Origin::parse`): accepted origins have a host, a port ≠ 0 and none of `/?#@ \`, and
//!    print back to an origin that parses to the same value.
//! 5. **Address classes** (`https::is_public`, `is_local_network`, `private_origin_allowed`; W3secu-2): loopback,
//!    private, link-local, shared, documentation, benchmark, multicast, reserved, unspecified and IPv4-mapped forms
//!    are never public; `is_local_network` matches a first-principles model (IPv4-mapped judged as IPv4); a
//!    production world never gets a private origin; a dev world without the host's flag gets one only from a game
//!    server on the player's own network, never from a public address in any spelling.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::{Arbitrary, Unstructured};
use ed25519_dalek::{Signer as _, SigningKey};
use libfuzzer_sys::fuzz_target;
use vn_client_core::assets::https::{self, MAX_HEADERS, Origin};
use vn_client_core::assets::verify::{
    self, PAYLOAD_TYPE, TrustedKeys, VerifiedManifest, VerifyLimits, check_path, verify_envelope,
};
use vn_client_core::assets::{is_local_network, private_origin_allowed};

const TRUSTED_SEED: [u8; 32] = [7; 32];
const UNTRUSTED_SEED: [u8; 32] = [8; 32];

/// RFC 8785 string serialization (what the verifier's canonical check expects).
fn jcs_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Arbitrary, Debug)]
struct File {
    path: String,
    /// Index into a few fixed bodies (the digest names one of them) or a raw digest string.
    body: u8,
    raw_digest: Option<String>,
    size_delta: i8,
}

#[derive(Arbitrary, Debug)]
struct Manifest {
    files: Vec<File>,
    resource: String,
    version: String,
    format: u8,
    /// Sort the files by path bytes (canonical) or keep the fuzzer's order.
    sort: bool,
    tamper_at: u16,
    tamper_xor: u8,
}

const BODIES: [&[u8]; 4] = [b"", b"print(1)", b"<p>hi</p>", b"\x00\xff binary"];

fn payload(m: &Manifest) -> String {
    let mut files: Vec<&File> = m.files.iter().take(32).collect();
    if m.sort {
        files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    }
    let mut p = String::from("{\"files\":[");
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            p.push(',');
        }
        let body = BODIES[usize::from(f.body) % BODIES.len()];
        p.push_str("{\"digest\":");
        match &f.raw_digest {
            Some(d) => jcs_string(&mut p, d),
            None => jcs_string(
                &mut p,
                &format!("sha256:{}", verify::hex(&verify::sha256(body))),
            ),
        }
        p.push_str(",\"path\":");
        jcs_string(&mut p, &f.path);
        let size = (body.len() as i64)
            .saturating_add(i64::from(f.size_delta))
            .max(0);
        p.push_str(&format!(",\"size\":{size}}}"));
    }
    p.push_str(&format!("],\"format\":{},\"resource\":", m.format % 3));
    jcs_string(&mut p, &m.resource);
    p.push_str(",\"version\":");
    jcs_string(&mut p, &m.version);
    p.push('}');
    p
}

fn envelope(payload: &[u8], key: &SigningKey) -> Vec<u8> {
    let sig = key.sign(&verify::pae(PAYLOAD_TYPE, payload));
    let id = verify::hex(&verify::sha256(key.verifying_key().as_bytes()));
    format!(
        "{{\"payload\":\"{}\",\"payloadType\":\"{PAYLOAD_TYPE}\",\"signatures\":[{{\"keyid\":\"{id}\",\"sig\":\"{}\"}}]}}",
        verify::base64_encode(payload),
        verify::base64_encode(&sig.to_bytes())
    )
    .into_bytes()
}

fn trusted() -> TrustedKeys {
    let (t, bad) = TrustedKeys::from_raw(&[SigningKey::from_bytes(&TRUSTED_SEED)
        .verifying_key()
        .to_bytes()]);
    if bad != 0 || t.is_empty() {
        panic!("harness: trusted key refused");
    }
    t
}

fn limits() -> VerifyLimits {
    // Small caps so the fuzzer reaches them.
    VerifyLimits {
        max_envelope: 64 * 1024,
        max_signatures: 4,
        max_files: 16,
        max_file: 64,
        max_total: 128,
    }
}

fn check_accepted(m: &VerifiedManifest, payload: &[u8], lim: &VerifyLimits) {
    if m.digest != verify::sha256(payload) {
        panic!("accepted manifest digest is not the payload's");
    }
    if m.files.len() > lim.max_files {
        panic!(
            "accepted {} files over the cap {}",
            m.files.len(),
            lim.max_files
        );
    }
    let mut total = 0u64;
    for f in &m.files {
        if let Err(e) = check_path(&f.path) {
            panic!("accepted path {:?} the grammar refuses: {e:?}", f.path);
        }
        if f.size > lim.max_file {
            panic!("accepted a {} B file over the cap", f.size);
        }
        total = total.saturating_add(f.size);
    }
    if total > lim.max_total {
        panic!("accepted {total} B in all over the cap");
    }
    for w in m.files.windows(2) {
        if w[0].path.as_bytes() >= w[1].path.as_bytes() {
            panic!(
                "accepted unsorted or duplicate paths {:?} {:?}",
                w[0].path, w[1].path
            );
        }
    }
    let folded: Vec<String> = m
        .files
        .iter()
        .map(|f| f.path.to_ascii_lowercase())
        .collect();
    for (i, a) in folded.iter().enumerate() {
        for (j, b) in folded.iter().enumerate() {
            if i != j && (a == b || b.starts_with(&format!("{a}/"))) {
                panic!(
                    "accepted colliding paths {a:?} and {b:?} (case folding or file-is-directory)"
                );
            }
        }
    }
    for f in &m.files {
        let own = BODIES
            .iter()
            .find(|b| verify::sha256(b) == f.digest && b.len() as u64 == f.size);
        if let Some(b) = own
            && m.check_file(f, b).is_err()
        {
            panic!("file {:?} refuses its own bytes", f.path);
        }
        let mut other = own.map_or_else(|| b"x".to_vec(), |b| b.to_vec());
        other.push(0);
        if m.check_file(f, &other).is_ok() {
            panic!("file {:?} accepts other bytes", f.path);
        }
    }
}

fn signed(m: &Manifest) {
    let p = payload(m);
    let pb = p.as_bytes();
    let lim = limits();
    let keys = trusted();
    let env = envelope(pb, &SigningKey::from_bytes(&TRUSTED_SEED));
    let digest = verify::sha256(pb);
    let first = verify_envelope(&env, &keys, &lim, &digest);
    if let Ok(v) = &first {
        check_accepted(v, pb, &lim);
    }
    // Deterministic.
    if verify_envelope(&env, &keys, &lim, &digest) != first {
        panic!("verification is not deterministic");
    }
    // The digest the server named must match.
    let mut wrong = digest;
    wrong[0] ^= 1;
    if verify_envelope(&env, &keys, &lim, &wrong).is_ok() {
        panic!("accepted a manifest under another digest");
    }
    // An untrusted key's signature.
    let untrusted = envelope(pb, &SigningKey::from_bytes(&UNTRUSTED_SEED));
    if verify_envelope(&untrusted, &keys, &lim, &digest).is_ok() {
        panic!("accepted a manifest signed by an untrusted key");
    }
    // One payload byte changed after signing, with the expected digest following the change: the signature no
    // longer covers it.
    if !pb.is_empty() {
        let mut t = pb.to_vec();
        let i = usize::from(m.tamper_at) % t.len();
        t[i] ^= m.tamper_xor | 1;
        let signed_env = String::from_utf8_lossy(&env).into_owned();
        let swapped =
            signed_env.replacen(&verify::base64_encode(pb), &verify::base64_encode(&t), 1);
        if verify_envelope(swapped.as_bytes(), &keys, &lim, &verify::sha256(&t)).is_ok() {
            panic!("accepted a payload changed after signing");
        }
    }
}

fn head(bytes: &[u8], max: u64) {
    let Ok(n) = https::parse_head(bytes, max) else {
        return;
    };
    if n > max {
        panic!("Content-Length {n} over the cap {max}");
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        panic!("accepted a non-UTF-8 head");
    };
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !(status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200"))
        || status.split(' ').nth(1) != Some("200")
    {
        panic!("accepted status line {status:?}");
    }
    let mut lengths = 0;
    let mut count = 0usize;
    for line in lines {
        count += 1;
        let Some((k, v)) = line.split_once(':') else {
            panic!("accepted a malformed header {line:?}");
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            lengths += 1;
            if v.parse::<u64>().ok() != Some(n) || !v.bytes().all(|b| b.is_ascii_digit()) {
                panic!("Content-Length {v:?} is not the {n} returned");
            }
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            panic!("accepted a transfer coding");
        }
        if k.eq_ignore_ascii_case("content-encoding") && !v.eq_ignore_ascii_case("identity") {
            panic!("accepted content coding {v:?}");
        }
    }
    if lengths != 1 {
        panic!("accepted {lengths} Content-Length headers");
    }
    if count > MAX_HEADERS {
        panic!("accepted {count} headers over the cap");
    }
}

fn origin(s: &str) {
    let Ok(o) = Origin::parse(s) else {
        return;
    };
    if o.host.is_empty() || o.port == 0 {
        panic!("accepted an origin without host or port: {o:?}");
    }
    if o.host.contains(['/', '?', '#', '@', ' ', '\\']) || !o.host.is_ascii() {
        panic!("accepted host {:?}", o.host);
    }
    let printed = if o.host.contains(':') {
        format!("https://[{}]:{}", o.host, o.port)
    } else {
        format!("https://{}:{}", o.host, o.port)
    };
    match Origin::parse(&printed) {
        Ok(back) if back == o => {}
        other => panic!("origin {o:?} printed as {printed:?} parses to {other:?}"),
    }
}

fn never_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] == 0x2001 && s[1] == 0x0DB8)
                || (s[0] == 0x64 && s[1] == 0xFF9B)
                || s[0] == 0x2002
        }
    }
}

/// The player's own machine or network, from first principles (the oracle of `is_local_network`).
fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127
                || o[0] == 10
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => local(IpAddr::V4(v4)),
            None => {
                let s = v6.segments();
                v6 == Ipv6Addr::LOCALHOST || (s[0] & 0xFE00) == 0xFC00 || (s[0] & 0xFFC0) == 0xFE80
            }
        },
    }
}

fn address(ip: IpAddr, world_dev: bool, host_dev: bool) {
    if never_public(ip) && https::is_public(ip) {
        panic!("{ip} is classified public");
    }
    if is_local_network(ip) != local(ip) {
        panic!("is_local_network({ip}) = {}", is_local_network(ip));
    }
    if is_local_network(ip) && https::is_public(ip.to_canonical()) {
        panic!("{ip} is both local and public");
    }
    let allowed = private_origin_allowed(world_dev, host_dev, Some(ip));
    if allowed && !world_dev {
        panic!("a production world got a private origin (server {ip})");
    }
    // W3secu-2: without the host's flag only a game server on the player's own network unlocks private origins;
    // never a public address in any spelling (IPv4-mapped included), nor shared, documentation or reserved space.
    if allowed && !host_dev && !local(ip) {
        panic!("a dev claim from server {ip} allowed a private origin without the host's flag");
    }
    if allowed && !host_dev && https::is_public(ip.to_canonical()) {
        panic!(
            "a dev claim from public server {ip} allowed a private origin without the host's flag"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut u = Unstructured::new(rest);
    match mode % 5 {
        0 => {
            if let Ok(m) = Manifest::arbitrary(&mut u) {
                signed(&m);
            }
        }
        1 => {
            let digest = verify::sha256(rest);
            if verify_envelope(rest, &trusted(), &limits(), &digest).is_ok() {
                panic!("raw bytes verified as a signed manifest");
            }
        }
        2 => {
            let max: u64 = u.arbitrary().unwrap_or(0);
            head(u.take_rest(), max % (1 << 21));
        }
        3 => origin(&String::from_utf8_lossy(rest)),
        _ => {
            let form: u8 = u.arbitrary().unwrap_or(0);
            let ip = match form % 3 {
                0 => IpAddr::V4(Ipv4Addr::from(u.arbitrary::<u32>().unwrap_or(0))),
                1 => IpAddr::V6(Ipv6Addr::from(u.arbitrary::<u128>().unwrap_or(0))),
                // IPv4-mapped (a dual-stack socket's view of an IPv4 peer): rare in a random u128.
                _ => IpAddr::V6(Ipv4Addr::from(u.arbitrary::<u32>().unwrap_or(0)).to_ipv6_mapped()),
            };
            let world_dev: bool = u.arbitrary().unwrap_or(false);
            let host_dev: bool = u.arbitrary().unwrap_or(false);
            address(ip, world_dev, host_dev);
        }
    }
});
