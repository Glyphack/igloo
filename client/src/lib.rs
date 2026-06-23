use std::error::Error;
use std::fmt;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use hickory_proto::rr::RecordType;

use shared::{
    MAX_UDP_MSG,
    req_res::{ErrorCode, Request},
};

use crate::dns_parse::{DnsError, ParseResponseError};

pub mod compression;
pub mod describe;
pub mod dns_parse;
pub mod interactive;
pub mod model;
pub mod ops;
pub mod session;
pub mod system_dns;
pub mod transport;
pub mod upload;

pub use describe::{describe_body, describe_handshake};
pub use session::probe_handshake;

pub(crate) const DEFAULT_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DEFAULT_MAX_ATTEMPTS: usize = 4;
pub const DEFAULT_MAX_LABELS: usize = 2;

/// Outcome of a single network round-trip from the client's perspective. UI
/// layers should branch on the top-level variant: `Timeout` / `Dns` are network
/// failures (show a toast), `Application` is a typed server reply (render the
/// per-code message), `Handshake` / `Codec` are protocol-level failures, and
/// `Cancelled` is a user-initiated abort during a chunked transfer.
#[derive(Debug)]
pub enum ClientError {
    /// Request sent, no response within the retry/timeout budget.
    Timeout,
    /// DNS / transport-layer failure: the request never produced a usable
    /// reply (UDP I/O, missing TXT, truncation, non-zero RCODE, base36 decode).
    Dns(DnsFailure),
    /// Server replied with a typed application error.
    Application(ErrorCode),
    /// Noise handshake could not be completed.
    Handshake(String),
    /// Bincode encode/decode, Noise decryption, or on-send DNS request
    /// encoding failed.
    Codec(String),
    /// The encoded request didn't fit in the configured DNS label budget.
    /// Distinguished from `Codec` because the user can fix it via the Max
    /// DNS labels setting.
    PayloadTooLarge(DnsError),
    /// Caller's `ProgressSink::cancelled()` returned true mid-transfer.
    Cancelled,
}

/// Specific failure modes for the DNS / transport layer. All carry the same
/// user-facing meaning ("couldn't reach a working server"); the inner variant
/// is for logging and diagnostics.
#[derive(Debug)]
pub enum DnsFailure {
    Io(std::io::Error),
    NoAnswer,
    Truncated,
    ServerRcode(u8),
    Base36(String),
    Malformed(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Timeout => write!(f, "timeout"),
            ClientError::Dns(inner) => write!(f, "dns: {inner}"),
            ClientError::Application(code) => write!(f, "application: {code:?}"),
            ClientError::Handshake(msg) => write!(f, "handshake: {msg}"),
            ClientError::Codec(msg) => write!(f, "codec: {msg}"),
            ClientError::PayloadTooLarge(inner) => write!(f, "payload too large: {inner}"),
            ClientError::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl fmt::Display for DnsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsFailure::Io(e) => write!(f, "io: {e}"),
            DnsFailure::NoAnswer => write!(f, "no-answer"),
            DnsFailure::Truncated => write!(f, "truncated"),
            DnsFailure::ServerRcode(rcode) => write!(f, "rcode {rcode}"),
            DnsFailure::Base36(msg) => write!(f, "base36: {msg}"),
            DnsFailure::Malformed(msg) => write!(f, "malformed: {msg}"),
        }
    }
}

impl ClientError {
    /// User-facing message for fallback rendering (inline form errors, transfer
    /// UI, message-bubble status). UI layers that want toast UX should match on
    /// the variant directly so they can choose their own copy and dedup key.
    pub fn to_user_display(&self) -> std::borrow::Cow<'static, str> {
        match self {
            ClientError::Timeout => "Request timed out. Please try again.".into(),
            ClientError::Dns(_) => {
                "Failed to connect to the server. Try again, or update settings and try again."
                    .into()
            }
            ClientError::Application(code) => code.to_user_display().into(),
            ClientError::Handshake(_) | ClientError::Codec(_) => {
                "Something went wrong. Please try again.".into()
            }
            ClientError::PayloadTooLarge(inner) => {
                format!("{inner}. Increase Max DNS labels in Settings.").into()
            }
            ClientError::Cancelled => "Cancelled.".into(),
        }
    }
}

impl Error for ClientError {}

impl From<std::io::Error> for ClientError {
    fn from(value: std::io::Error) -> Self {
        ClientError::Dns(DnsFailure::Io(value))
    }
}

impl From<DnsError> for ClientError {
    fn from(value: DnsError) -> Self {
        // `DnsError` only fires when the client tried to encode an oversized
        // request — it's a serialization failure, not a network condition.
        // Surface it as a distinct variant so the UI can guide the user back
        // to the Max DNS labels setting.
        ClientError::PayloadTooLarge(value)
    }
}

pub use dns_parse::{build_query, parse_response, qname_for_request};

/// Static (no live session) estimate of label chars left for `body`.
///
/// Plaintext is wrapped in `Request { session_id: 0, payload }` and sized as
/// plaintext + 16-byte AEAD tag — same shape the wire will carry once the
/// session exists. Use [`session::Session::remaining_chars`] when a real
/// session id is on hand for a slightly tighter number.
pub fn remaining_label_chars(body: &shared::req_res::RequestBody, max_labels: usize) -> i64 {
    session::remaining_chars_for(body, 0, max_labels)
}

pub fn dig_command(resolver: &str, qname: &str, qtype: transport::DnsQueryType) -> String {
    let (host, port) = match resolver.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => (resolver, "53"),
    };
    format!("dig @{host} -p {port} {} {qname} +short", qtype.as_str())
}

pub fn nslookup_command(resolver: &str, qname: &str, qtype: transport::DnsQueryType) -> String {
    let (host, port) = match resolver.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => (resolver, "53"),
    };
    let qtype_str = qtype.as_str();
    if port == "53" {
        format!("nslookup -type={qtype_str} -timeout=4 -retry=4 {qname} {host}")
    } else {
        format!("nslookup -type={qtype_str} -port={port} -timeout=4 -retry=4 {qname} {host}")
    }
}

/// Run one DNS exchange and return the post-base36 TXT bytes plus the qname
/// that actually went on the wire (live nonce + real ciphertext folded in).
///
/// Bytes are still wire-encoded — for transport messages they're Noise
/// ciphertext that the session layer must decrypt before bincode-decoding into
/// a `Response`. This function deliberately stops at `dns::parse_response`.
pub async fn send_query(
    domain: &str,
    resolver: &str,
    request: &Request,
    max_attempts: usize,
    per_attempt_timeout: Duration,
    max_labels: usize,
    qtype: RecordType,
    on_attempt: Option<&transport::OnAttempt>,
) -> Result<(Vec<u8>, String), ClientError> {
    let qname = qname_for_request(request, domain, max_labels)?;
    let query = build_query(request, domain, max_labels, qtype)?;

    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let mut buf = [0u8; MAX_UDP_MSG];

    // Resend the same UDP bytes on each attempt: identical qname + DNS txn id
    // means the recursive resolver's cache (populated by an earlier successful
    // exchange) will absorb the retry without re-querying our authoritative
    // server. Re-encrypting via Session::send_body would burn a Noise nonce
    // and produce different bytes, defeating the cache.
    let mut len_opt: Option<usize> = None;
    for attempt in 0..max_attempts {
        socket.send_to(&query, resolver).await?;
        match timeout(per_attempt_timeout, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                len_opt = Some(len);
                break;
            }
            Ok(Err(e)) => return Err(ClientError::Dns(DnsFailure::Io(e))),
            Err(_) => {
                // Notify the caller we dropped this attempt and another one
                // is coming. Skip on the final attempt — that path returns
                // Timeout, which is the caller's "failed" signal.
                if attempt + 1 < max_attempts
                    && let Some(cb) = on_attempt
                {
                    cb(attempt + 2, max_attempts);
                }
                continue;
            }
        }
    }
    let len = len_opt.ok_or(ClientError::Timeout)?;

    let bytes = parse_response(&buf[..len]).map_err(|e| match e {
        ParseResponseError::NoAnswer => ClientError::Dns(DnsFailure::NoAnswer),
        ParseResponseError::Truncated => ClientError::Dns(DnsFailure::Truncated),
        ParseResponseError::ServerError(rcode) => ClientError::Dns(DnsFailure::ServerRcode(rcode)),
        ParseResponseError::Base36(msg) => ClientError::Dns(DnsFailure::Base36(msg)),
        ParseResponseError::Malformed(err) => {
            ClientError::Dns(DnsFailure::Malformed(err.to_string()))
        }
    })?;
    Ok((bytes, qname))
}
