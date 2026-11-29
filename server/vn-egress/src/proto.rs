// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wire schemas between script hosts and `egress` (contracts §3.3 B1; P7; fuzz target FZ-20).
//!
//! Script children have no sockets (TD3); their runtime sends an [`EgressFetch`] over the bus and gets an
//! [`EgressFetchResult`] back. Both are bounded, canonical `vn-types` codecs that never panic on hostile bytes.
//! The type ids `0x1601`/`0x1602` are `[INVENTED]` and provisional until the bus catalogue (`vn-bus`, `0x16xx`
//! "egress" family) adopts them; the caller identity is **not** in the body: the receiving bus binds the principal
//! from the sender's assignment (TD5, B4) and passes it to [`crate::broker::EgressBroker::fetch`].

use std::time::Duration;

use bytes::Bytes;
use http::Method;
use vn_bus::msg::CallId;
use vn_types::{
    Decode, DecodeError, Encode, EncodeError, FencedLease, MessageType, Reader, SchemaVersion,
    Versioned, Writer,
};

use crate::broker::{EgressError, HttpRequest, HttpResponse};
use crate::policy::{MAX_REQUEST_BODY, MAX_RESPONSE_BYTES, MAX_TIMEOUT};
use crate::url::MAX_URL_LEN;

/// Most headers in either direction.
pub const MAX_HEADERS: usize = 100;
/// Longest header name.
pub const MAX_HEADER_NAME: usize = 128;
/// Longest header value.
pub const MAX_HEADER_VALUE: usize = 8 * 1024;
/// Total header bytes in a result (keeps a result inside one bus frame).
pub const MAX_RESULT_HEADER_BYTES: usize = 48 * 1024;
/// Longest idempotency key.
pub const MAX_IDEM_KEY: usize = 255;
/// Largest forwarded receipt.
pub const MAX_RECEIPT: usize = 2048;

const METHODS: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

fn method_code(m: &Method) -> Option<u8> {
    METHODS
        .iter()
        .position(|x| x == m)
        .and_then(|i| u8::try_from(i).ok())
}

fn encode_headers(
    w: &mut Writer,
    headers: &[(String, Vec<u8>)],
    total_cap: usize,
) -> Result<(), EncodeError> {
    w.write_seq_len(headers.len(), MAX_HEADERS)?;
    let mut total = 0usize;
    for (n, v) in headers {
        total = total.saturating_add(n.len()).saturating_add(v.len());
        if total > total_cap {
            return Err(EncodeError::from(vn_types::LengthError {
                len: total,
                max: total_cap,
            }));
        }
        w.write_str(n, MAX_HEADER_NAME)?;
        w.write_bytes(v, MAX_HEADER_VALUE)?;
    }
    Ok(())
}

fn decode_headers(
    r: &mut Reader<'_>,
    total_cap: usize,
) -> Result<Vec<(String, Vec<u8>)>, DecodeError> {
    let n = r.read_seq_len(MAX_HEADERS)?;
    let mut out = Vec::with_capacity(n.min(r.remaining()));
    let mut total = 0usize;
    for _ in 0..n {
        let name = r.read_str(MAX_HEADER_NAME)?;
        let value = r.read_bytes(MAX_HEADER_VALUE)?;
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > total_cap {
            return Err(DecodeError::LengthExceeded {
                len: u64::try_from(total).unwrap_or(u64::MAX),
                max: total_cap,
            });
        }
        out.push((name.to_owned(), value.to_vec()));
    }
    Ok(out)
}

/// A script host asks `egress` to perform one HTTP call.
#[derive(Debug, Clone, PartialEq)]
pub struct EgressFetch {
    /// The call id (P3); also the default `Idempotency-Key` of idempotent calls.
    pub call_id: CallId,
    /// Method code (index into GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS).
    pub method: u8,
    /// Absolute URL.
    pub url: String,
    /// Caller headers.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Body.
    pub body: Vec<u8>,
    /// Deadline in milliseconds (0 = the destination default).
    pub timeout_ms: u32,
    /// IDL `idempotent`.
    pub idempotent: bool,
    /// Explicit idempotency key (P3 `idem`).
    pub idem_key: Option<String>,
    /// `fence: lease` (P4).
    pub fence: Option<FencedLease>,
    /// Gateway receipt to forward (P6).
    pub receipt: Option<Vec<u8>>,
}

impl EgressFetch {
    /// Converts to a broker request. An idempotent call without an explicit key uses its CallId (P3).
    pub fn to_request(&self) -> Result<HttpRequest, DecodeError> {
        let method = METHODS
            .get(usize::from(self.method))
            .cloned()
            .ok_or(DecodeError::InvalidValue { what: "method" })?;
        let idempotency_key = match (&self.idem_key, self.idempotent) {
            (Some(k), _) => Some(k.clone()),
            (None, true) => Some(hex(self.call_id.as_bytes())),
            (None, false) => None,
        };
        Ok(HttpRequest {
            method,
            url: self.url.clone(),
            headers: self.headers.clone(),
            body: Bytes::from(self.body.clone()),
            timeout: (self.timeout_ms > 0)
                .then(|| Duration::from_millis(u64::from(self.timeout_ms)).min(MAX_TIMEOUT)),
            idempotent: self.idempotent,
            idempotency_key,
            fence: self.fence.clone(),
            receipt: self.receipt.clone().map(Bytes::from),
        })
    }

    /// Builds a fetch from a broker request (script-host side).
    pub fn from_request(call_id: CallId, req: &HttpRequest) -> Option<Self> {
        Some(Self {
            call_id,
            method: method_code(&req.method)?,
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.to_vec(),
            timeout_ms: req
                .timeout
                .map_or(0, |t| u32::try_from(t.as_millis()).unwrap_or(u32::MAX)),
            idempotent: req.idempotent,
            idem_key: req.idempotency_key.clone(),
            fence: req.fence.clone(),
            receipt: req.receipt.as_ref().map(|r| r.to_vec()),
        })
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl Encode for EgressFetch {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.call_id.encode(w)?;
        w.write_u8(self.method)?;
        w.write_str(&self.url, MAX_URL_LEN)?;
        encode_headers(w, &self.headers, usize::MAX)?;
        w.write_bytes(&self.body, MAX_REQUEST_BODY)?;
        w.write_u32(self.timeout_ms)?;
        w.write_bool(self.idempotent)?;
        match &self.idem_key {
            None => w.write_u8(0)?,
            Some(k) => {
                w.write_u8(1)?;
                w.write_str(k, MAX_IDEM_KEY)?;
            }
        }
        self.fence.encode(w)?;
        match &self.receipt {
            None => w.write_u8(0),
            Some(r) => {
                w.write_u8(1)?;
                w.write_bytes(r, MAX_RECEIPT)
            }
        }
    }
}

impl<'de> Decode<'de> for EgressFetch {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let call_id = CallId::decode(r)?;
        let method = r.read_u8()?;
        if usize::from(method) >= METHODS.len() {
            return Err(DecodeError::InvalidValue { what: "method" });
        }
        let url = r.read_str(MAX_URL_LEN)?.to_owned();
        let headers = decode_headers(r, usize::MAX)?;
        let body = r.read_bytes(MAX_REQUEST_BODY)?.to_vec();
        let timeout_ms = r.read_u32()?;
        let idempotent = r.read_bool()?;
        let idem_key = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_str(MAX_IDEM_KEY)?.to_owned()),
            t => return Err(DecodeError::InvalidOptionTag(t)),
        };
        let fence = Option::<FencedLease>::decode(r)?;
        let receipt = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_bytes(MAX_RECEIPT)?.to_vec()),
            t => return Err(DecodeError::InvalidOptionTag(t)),
        };
        Ok(Self {
            call_id,
            method,
            url,
            headers,
            body,
            timeout_ms,
            idempotent,
            idem_key,
            fence,
            receipt,
        })
    }
}

impl Versioned for EgressFetch {
    const TYPE: MessageType = MessageType::new(0x1601);
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = MAX_REQUEST_BODY + 1024 * 1024;
    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode(r)
    }
}

/// Error codes on the wire (stable; `[INVENTED]` numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// No `http` capability.
    NoCapability = 1,
    /// Origin not allow-listed.
    NotAllowed = 2,
    /// URL refused by the strict parser.
    BadUrl = 3,
    /// Plain HTTP refused.
    PlainHttp = 4,
    /// Address class refused.
    DeniedAddress = 5,
    /// DNS failure.
    Dns = 6,
    /// Connect failure.
    Connect = 7,
    /// TLS failure.
    Tls = 8,
    /// Deadline.
    Timeout = 9,
    /// Request too large.
    RequestTooLarge = 10,
    /// Response too large.
    ResponseTooLarge = 11,
    /// Bad or reserved header, bad method.
    BadRequest = 12,
    /// Redirect refused or too many.
    Redirect = 13,
    /// Rate limited.
    RateLimited = 14,
    /// Busy.
    Busy = 15,
    /// Stale lease (P4).
    StaleLease = 16,
    /// Peer protocol error.
    Protocol = 17,
}

impl ErrorCode {
    const ALL: [ErrorCode; 17] = [
        Self::NoCapability,
        Self::NotAllowed,
        Self::BadUrl,
        Self::PlainHttp,
        Self::DeniedAddress,
        Self::Dns,
        Self::Connect,
        Self::Tls,
        Self::Timeout,
        Self::RequestTooLarge,
        Self::ResponseTooLarge,
        Self::BadRequest,
        Self::Redirect,
        Self::RateLimited,
        Self::Busy,
        Self::StaleLease,
        Self::Protocol,
    ];
    fn from_u8(b: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| *c as u8 == b)
    }

    /// The wire code of a broker error (scripts learn the class, never resolved addresses).
    pub fn of(e: &EgressError) -> Self {
        match e {
            EgressError::NoCapability => Self::NoCapability,
            EgressError::NotAllowed { .. } => Self::NotAllowed,
            EgressError::Url(_) => Self::BadUrl,
            EgressError::PlainHttp => Self::PlainHttp,
            EgressError::DeniedAddress { .. } => Self::DeniedAddress,
            EgressError::Dns(_) => Self::Dns,
            EgressError::Connect(_) => Self::Connect,
            EgressError::Tls(_) => Self::Tls,
            EgressError::Timeout => Self::Timeout,
            EgressError::RequestTooLarge => Self::RequestTooLarge,
            EgressError::ResponseTooLarge => Self::ResponseTooLarge,
            EgressError::BadHeader(_)
            | EgressError::ReservedHeader(_)
            | EgressError::BadMethod
            | EgressError::NotPermitted => Self::BadRequest,
            EgressError::TooManyRedirects | EgressError::BadRedirect(_) => Self::Redirect,
            EgressError::RateLimited { .. } => Self::RateLimited,
            EgressError::Busy => Self::Busy,
            EgressError::StaleLease => Self::StaleLease,
            EgressError::Protocol(_) => Self::Protocol,
        }
    }
}

/// The outcome of an [`EgressFetch`].
#[derive(Debug, Clone, PartialEq)]
pub enum FetchOutcome {
    /// A response.
    Response {
        /// Status.
        status: u16,
        /// Headers.
        headers: Vec<(String, Vec<u8>)>,
        /// Body.
        body: Vec<u8>,
        /// Redirect hops followed.
        redirects: u8,
    },
    /// A refusal or failure.
    Error {
        /// Code.
        code: ErrorCode,
        /// Retry hint for `RateLimited`, else 0.
        retry_after_ms: u64,
    },
}

/// `egress`'s answer.
#[derive(Debug, Clone, PartialEq)]
pub struct EgressFetchResult {
    /// The call id of the request.
    pub call_id: CallId,
    /// Outcome.
    pub outcome: FetchOutcome,
}

impl EgressFetchResult {
    /// Builds the result of a broker call. Response headers above the wire cap fail the call as too large.
    pub fn from_broker(call_id: CallId, r: Result<HttpResponse, EgressError>) -> Self {
        let outcome = match r {
            Ok(resp) => {
                let hb = resp.headers.iter().fold(0usize, |a, (n, v)| {
                    a.saturating_add(n.len()).saturating_add(v.len())
                });
                if hb > MAX_RESULT_HEADER_BYTES
                    || resp.headers.len() > MAX_HEADERS
                    || resp.body.len() > MAX_RESPONSE_BYTES
                    || resp
                        .headers
                        .iter()
                        .any(|(n, v)| n.len() > MAX_HEADER_NAME || v.len() > MAX_HEADER_VALUE)
                {
                    FetchOutcome::Error {
                        code: ErrorCode::ResponseTooLarge,
                        retry_after_ms: 0,
                    }
                } else {
                    FetchOutcome::Response {
                        status: resp.status,
                        headers: resp.headers,
                        body: resp.body.to_vec(),
                        redirects: resp.redirects,
                    }
                }
            }
            Err(e) => FetchOutcome::Error {
                code: ErrorCode::of(&e),
                retry_after_ms: match e {
                    EgressError::RateLimited { retry_after_ms } => retry_after_ms,
                    _ => 0,
                },
            },
        };
        Self { call_id, outcome }
    }
}

impl Encode for EgressFetchResult {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.call_id.encode(w)?;
        match &self.outcome {
            FetchOutcome::Response {
                status,
                headers,
                body,
                redirects,
            } => {
                w.write_u8(0)?;
                w.write_u16(*status)?;
                encode_headers(w, headers, MAX_RESULT_HEADER_BYTES)?;
                w.write_bytes(body, MAX_RESPONSE_BYTES)?;
                w.write_u8(*redirects)
            }
            FetchOutcome::Error {
                code,
                retry_after_ms,
            } => {
                w.write_u8(1)?;
                w.write_u8(*code as u8)?;
                w.write_u64(*retry_after_ms)
            }
        }
    }
}

impl<'de> Decode<'de> for EgressFetchResult {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let call_id = CallId::decode(r)?;
        let outcome = match r.read_u8()? {
            0 => {
                let status = r.read_u16()?;
                if !(100..=999).contains(&status) {
                    return Err(DecodeError::InvalidValue { what: "status" });
                }
                FetchOutcome::Response {
                    status,
                    headers: decode_headers(r, MAX_RESULT_HEADER_BYTES)?,
                    body: r.read_bytes(MAX_RESPONSE_BYTES)?.to_vec(),
                    redirects: r.read_u8()?,
                }
            }
            1 => FetchOutcome::Error {
                code: ErrorCode::from_u8(r.read_u8()?)
                    .ok_or(DecodeError::InvalidValue { what: "error code" })?,
                retry_after_ms: r.read_u64()?,
            },
            _ => return Err(DecodeError::InvalidValue { what: "outcome" }),
        };
        Ok(Self { call_id, outcome })
    }
}

impl Versioned for EgressFetchResult {
    const TYPE: MessageType = MessageType::new(0x1602);
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = MAX_RESPONSE_BYTES + MAX_RESULT_HEADER_BYTES + 4096;
    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::codec::{decode_versioned, encode_versioned};

    fn cid() -> CallId {
        CallId::from_parts(1_764_000_000_000, [7; 10])
    }

    fn sample() -> EgressFetch {
        EgressFetch {
            call_id: cid(),
            method: 2,
            url: "https://api.example.com/v1?x=1".into(),
            headers: vec![("content-type".into(), b"application/json".to_vec())],
            body: b"{}".to_vec(),
            timeout_ms: 1500,
            idempotent: true,
            idem_key: None,
            fence: None,
            receipt: Some(vec![1, 2, 3]),
        }
    }

    #[test]
    fn round_trips() {
        let f = sample();
        let bytes = encode_versioned(&f).unwrap();
        assert_eq!(
            decode_versioned::<EgressFetch>(SchemaVersion::new(1), &bytes).unwrap(),
            f
        );
        let req = f.to_request().unwrap();
        assert_eq!(req.method, Method::POST);
        assert_eq!(
            req.idempotency_key.as_deref(),
            Some(hex(cid().as_bytes()).as_str())
        );
        let res = EgressFetchResult::from_broker(
            cid(),
            Err(EgressError::RateLimited { retry_after_ms: 50 }),
        );
        let bytes = encode_versioned(&res).unwrap();
        assert_eq!(
            decode_versioned::<EgressFetchResult>(SchemaVersion::new(1), &bytes).unwrap(),
            res
        );
    }

    #[test]
    fn refuses_bad_codes_and_lengths() {
        let mut bytes = encode_versioned(&sample()).unwrap();
        bytes[16] = 9; // method code after the 16-byte CallId
        assert!(decode_versioned::<EgressFetch>(SchemaVersion::new(1), &bytes).is_err());
        let huge = vec![0u8; EgressFetch::MAX_ENCODED_LEN + 1];
        assert!(decode_versioned::<EgressFetch>(SchemaVersion::new(1), &huge).is_err());
    }

    proptest! {
        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_versioned::<EgressFetch>(SchemaVersion::new(1), &bytes);
            let _ = decode_versioned::<EgressFetchResult>(SchemaVersion::new(1), &bytes);
        }

        #[test]
        fn truncations_of_valid_messages_fail_cleanly(cut in 0usize..200) {
            let bytes = encode_versioned(&sample()).unwrap();
            let cut = cut.min(bytes.len().saturating_sub(1));
            prop_assert!(decode_versioned::<EgressFetch>(SchemaVersion::new(1), &bytes[..cut]).is_err());
        }
    }
}
