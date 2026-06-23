use shared::req_res::ErrorCode;

pub const KIND_HANDSHAKE: &str = "Handshake";
pub const KIND_SYNTHETIC: &str = "Synthetic";

/// Short variant name of the decoded `RequestBody` (e.g. `SignIn`, `SendTextMessage`),
/// or one of [`KIND_HANDSHAKE`] / [`KIND_SYNTHETIC`] / [`KIND_UNKNOWN`] when the body
/// is not a normal app request or could not be decoded.
pub const FIELD_REQUEST_KIND: &str = "request_kind";
/// Server-allocated session id the request belongs to. Empty until the request
/// has been associated with a known session.
pub const FIELD_SESSION_ID: &str = "session_id";
/// String form of the [`ErrorCode`] returned to the client, recorded via
/// [`record_error`]. Only present on failed requests.
pub const FIELD_ERROR_CODE: &str = "error_code";
/// Size in bytes of the inbound DNS message read off the socket.
pub const FIELD_BYTES_IN: &str = "bytes_in";
/// Size in bytes of the outbound DNS response written back to the client.
pub const FIELD_BYTES_OUT: &str = "bytes_out";
/// Wall-clock time spent serving the request, in milliseconds.
pub const FIELD_DURATION_MS: &str = "duration_ms";
/// DNS RCODE returned to the client (e.g. `NOERROR`, `REFUSED`).
pub const FIELD_RCODE: &str = "rcode";
/// `true` when the response was served from the per-session response cache
/// (replay of a request whose original response is still within TTL).
pub const FIELD_CACHED: &str = "cached";

/// Stamp the failing request's `error_code` field on the current span so the
/// JSON logs carry the failure reason for downstream aggregation.
pub fn record_error(code: &ErrorCode) {
    tracing::Span::current().record(FIELD_ERROR_CODE, code.as_str());
}
