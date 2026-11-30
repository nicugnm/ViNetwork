// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ca.expiry`: how long the world's CA certificates stay valid. The intermediate in `secrets/ca/` lives 90 days by
//! default (vn-ca `DEFAULT_INTERMEDIATE_LIFETIME` [INVENTED]); renewing it needs the offline root key, and once it
//! has expired `ca` issues no certificate, so no child can start. `vn doctor` warns 30 days ahead.
//!
//! Only the public certificates are read (never a key): `secrets/ca/intermediate.crt.pem` and `root-ca.crt.pem`. The
//! reader is a minimal, bounded PEM and DER walk to the `notAfter` of the first certificate (RFC 5280 §4.1); it
//! never panics on malformed input.

use std::path::Path;

use super::{Check, Status, check};

/// Warn this many days before the intermediate expires.
pub const INTERMEDIATE_WARN_DAYS: i64 = 30;
/// Warn this many days before the root expires.
pub const ROOT_WARN_DAYS: i64 = 180;
/// Largest certificate file read.
const MAX_PEM: u64 = 64 * 1024;

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 with padding; whitespace ignored.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut pad = 0usize;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None;
        }
        acc = (acc << 6) | u32::from(b64_value(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (pad <= 2).then_some(out)
}

/// The DER of the first `CERTIFICATE` block.
fn first_certificate(pem: &str) -> Option<Vec<u8>> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = pem.find(begin)? + begin.len();
    let stop = start + pem.get(start..)?.find(end)?;
    b64_decode(pem.get(start..stop)?)
}

/// One DER TLV at `pos`: (tag, content range end, content start).
fn tlv(d: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *d.get(pos)?;
    let first = *d.get(pos + 1)?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = l
                .checked_mul(256)?
                .checked_add(usize::from(*d.get(pos + 2 + i)?))?;
        }
        (l, 2 + n)
    };
    let start = pos.checked_add(hdr)?;
    let end = start.checked_add(len)?;
    (end <= d.len()).then_some((tag, end, start))
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as Unix seconds.
fn der_time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?;
    let s = s.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |a: usize, b: usize| s.get(a..b).and_then(|x| x.parse::<i64>().ok());
    let (y, rest) = match (tag, s.len()) {
        (0x17, 12) => {
            let yy = num(0, 2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        (0x18, 14) => (num(0, 4)?, 4),
        _ => return None,
    };
    let (mo, d, h, mi, se) = (
        num(rest, rest + 2)?,
        num(rest + 2, rest + 4)?,
        num(rest + 4, rest + 6)?,
        num(rest + 6, rest + 8)?,
        num(rest + 8, rest + 10)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// `notAfter` (Unix seconds) of a DER certificate.
#[must_use]
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (t, _, cert) = tlv(der, 0)?;
    if t != 0x30 {
        return None;
    }
    let (t, _, mut p) = tlv(der, cert)?;
    if t != 0x30 {
        return None;
    }
    // [0] EXPLICIT version, optional.
    let (t, end, _) = tlv(der, p)?;
    if t == 0xa0 {
        p = end;
    }
    // serialNumber, signature, issuer.
    for want in [0x02, 0x30, 0x30] {
        let (t, end, _) = tlv(der, p)?;
        if t != want {
            return None;
        }
        p = end;
    }
    let (t, _, validity) = tlv(der, p)?;
    if t != 0x30 {
        return None;
    }
    let (_, nb_end, _) = tlv(der, validity)?;
    let (tag, na_end, na) = tlv(der, nb_end)?;
    der_time(tag, der.get(na..na_end)?)
}

fn read_not_after(p: &Path) -> Result<Option<i64>, String> {
    use std::io::Read as _;
    let f = match std::fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let mut buf = Vec::new();
    f.take(MAX_PEM + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if buf.len() as u64 > MAX_PEM {
        return Err(format!("{}: larger than {MAX_PEM} bytes", p.display()));
    }
    let text = String::from_utf8(buf).map_err(|_| format!("{}: not PEM text", p.display()))?;
    first_certificate(&text)
        .and_then(|der| not_after(&der))
        .map(Some)
        .ok_or_else(|| format!("{}: no readable certificate", p.display()))
}

/// The `ca.expiry` check at `now` (Unix seconds).
pub fn expiry_check(world: &Path, now: i64) -> Check {
    let inter = world
        .join("secrets")
        .join("ca")
        .join("intermediate.crt.pem");
    let root = world.join(crate::world::ROOT_CERT_FILE);
    let days = |t: i64| (t - now).div_euclid(86_400);
    let mut fails = Vec::new();
    let mut warns = Vec::new();
    let mut oks = Vec::new();
    for (p, label, warn_days) in [
        (&inter, "intermediate", INTERMEDIATE_WARN_DAYS),
        (&root, "root", ROOT_WARN_DAYS),
    ] {
        match read_not_after(p) {
            Ok(None) => {}
            Err(e) => warns.push(e),
            Ok(Some(t)) if t <= now => fails.push(format!(
                "the {label} CA certificate expired {} day(s) ago: the world's ca issues no certificate, so no child \
                 can start; renew it from the offline root (docs/runbooks/key-rotation.md)",
                -days(t)
            )),
            Ok(Some(t)) if days(t) < warn_days => warns.push(format!(
                "the {label} CA certificate expires in {} day(s): renew it from the offline root before then \
                 (docs/runbooks/key-rotation.md)",
                days(t)
            )),
            Ok(Some(t)) => oks.push(format!("{label} valid for {} more days", days(t))),
        }
    }
    if !fails.is_empty() {
        check("ca.expiry", Status::Fail, fails.join("; "))
    } else if !warns.is_empty() {
        check("ca.expiry", Status::Warn, warns.join("; "))
    } else if oks.is_empty() {
        check(
            "ca.expiry",
            Status::Skip,
            "no CA certificate in the world directory (vn-server creates one for a dev world without `vn world init`)",
        )
    } else {
        check("ca.expiry", Status::Ok, oks.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_time_edge_cases() {
        assert_eq!(b64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(b64_decode("aG\nk=").unwrap(), b"hi");
        assert!(b64_decode("a=b").is_none() && b64_decode("a*").is_none());
        assert_eq!(der_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(der_time(0x18, b"20500101000000Z"), Some(2_524_608_000));
        assert_eq!(der_time(0x17, b"491231235959Z"), Some(2_524_607_999));
        for bad in [
            &b"7001010000Z"[..],
            b"701301000000Z",
            b"70010100000Z0",
            b"\xff",
        ] {
            assert!(der_time(0x17, bad).is_none(), "{bad:?}");
        }
        assert_eq!(days_from_civil(2026, 11, 30), 20_787);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn malformed_der_is_none_not_a_panic() {
        for d in [
            &[][..],
            &[0x30],
            &[0x30, 0x85, 1, 1, 1, 1, 1],
            &[0x30, 0x82, 0xff, 0xff],
            &[0x30, 0x02, 0x30, 0x00],
        ] {
            assert!(not_after(d).is_none(), "{d:?}");
        }
        assert!(
            first_certificate("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----")
                .is_none()
        );
        assert!(first_certificate("no pem").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_new_world_has_90_days_and_the_check_warns_then_fails() {
        let t = tempfile::tempdir().unwrap();
        let w = t.path().join("w");
        let created = 1_900_000_000_000u64;
        crate::world::init(&crate::world::InitOptions {
            world_dir: w.clone(),
            name: "ca".into(),
            partitions: crate::world::DEFAULT_PARTITIONS,
            profile: crate::world::Profile::Dev,
            root_key: crate::world::RootKeyOut::Default,
            world_id: Some(vn_types::WorldId::new(3)),
            now: vn_types::UnixMillis::new(created),
        })
        .unwrap();
        let now = i64::try_from(created / 1000).unwrap();
        let pem = std::fs::read_to_string(w.join("secrets/ca/intermediate.crt.pem")).unwrap();
        let na = not_after(&first_certificate(&pem).unwrap()).unwrap();
        // vn-ca's default intermediate lifetime is 90 days (minus at most a day of truncation and back-dating).
        assert!(
            (89 * 86_400..=90 * 86_400).contains(&(na - now)),
            "{}",
            na - now
        );
        let c = expiry_check(&w, now);
        assert_eq!(c.status, Status::Ok, "{c:?}");
        assert!(
            c.detail.contains("intermediate valid for 89")
                || c.detail.contains("intermediate valid for 90"),
            "{c:?}"
        );
        let c = expiry_check(&w, na - 10 * 86_400);
        assert_eq!(c.status, Status::Warn, "{c:?}");
        assert!(c.detail.contains("expires in 10 day"), "{c:?}");
        let c = expiry_check(&w, na + 86_400);
        assert_eq!(c.status, Status::Fail, "{c:?}");
        // A garbled certificate is a warning naming the file; no certificates at all is a skip.
        std::fs::write(w.join("secrets/ca/intermediate.crt.pem"), "garbage").unwrap();
        assert!(
            expiry_check(&w, now)
                .detail
                .contains("intermediate.crt.pem")
        );
        assert_eq!(expiry_check(t.path(), now).status, Status::Skip);
    }
}
