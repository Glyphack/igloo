use bincode::config;
use snow::HandshakeState;
use snow::TransportState;
use snow::params::NoiseParams;

use shared::MAX_LABEL_LEN;
use shared::base36::base36_encode;
use shared::req_res::{
    EncryptedResponse, ErrorCode, HandshakeResponse, Request, RequestBody, Response, SessionId,
    handshake_session_id,
};
use shared::{NOISE_MAX_MSG_LEN, NOISE_PATTERN, NOISE_PROLOGUE, server_pubkeys};

use crate::transport::RequestSender;
use crate::{ClientError, DnsFailure};

/// Live session: the handshake-derived `TransportState` plus the server-issued
/// `SessionId`. Owned by the caller; every wire op flows through `send_body`.
pub struct Session {
    pub id: SessionId,
    transport: TransportState,
    /// The qname that actually went on the wire for the most recent request.
    /// Set after every successful `sender.send` so the debug panel can show
    /// the real query (live nonce + real ciphertext) instead of a synthetic
    /// preview built from placeholder bytes.
    last_qname: Option<String>,
}

impl Session {
    /// NK handshake: `-> e, es` then `<- e, ee`. Returns the established
    /// transport state and the server-assigned `SessionId`.
    pub async fn handshake<S: RequestSender>(sender: &S) -> Result<Self, ClientError> {
        let (session_id, hs, qname) = perform_handshake(sender).await?;
        let transport = hs
            .into_transport_mode()
            .map_err(|e| ClientError::Handshake(format!("transport mode: {e}")))?;

        Ok(Session {
            id: session_id,
            transport,
            last_qname: Some(qname),
        })
    }

    /// The qname that actually went on the wire for the most recent successful
    /// `send_body` (or, if none has run, the handshake). Used by the debug
    /// panel to display the real query instead of a synthetic preview.
    pub fn last_qname(&self) -> Option<&str> {
        self.last_qname.as_deref()
    }

    /// Encrypt → send → decrypt one `RequestBody`. Maps server-side `Error`
    /// variants and DNS-level FORMERR back to typed `ClientError`s.
    pub async fn send_body<S: RequestSender>(
        &mut self,
        sender: &S,
        body: RequestBody,
    ) -> Result<Response, ClientError> {
        let plaintext = bincode::encode_to_vec(&body, config::standard())
            .map_err(|e| ClientError::Codec(e.to_string()))?;
        let mut ciphertext = vec![0u8; plaintext.len() + 16];
        let send_nonce = self.transport.sending_nonce();
        let clen = self
            .transport
            .write_message(&plaintext, &mut ciphertext)
            .map_err(|e| ClientError::Handshake(format!("encrypt: {e}")))?;
        ciphertext.truncate(clen);

        let request = Request {
            session_id: self.id,
            nonce: send_nonce,
            payload: ciphertext,
        };

        let (bytes, qname) = match sender.send(&request).await {
            Ok(pair) => pair,
            // Defensive: any DNS-level FORMERR after handshake — treat as session lost.
            Err(ClientError::Dns(DnsFailure::ServerRcode(1))) => {
                return Err(ClientError::Application(ErrorCode::UnknownSession));
            }
            Err(e) => return Err(e),
        };
        self.last_qname = Some(qname);

        // Server replies with plaintext bincode-encoded `Response::Error(UnknownSession)`
        // when our session id is unknown — we have no transport state to decrypt with,
        // so detect it before trying Noise. Strict consumed-equals-len rules out a
        // chance match against ciphertext (which is always ≥ 17 bytes).
        if let Ok((Response::Error(ErrorCode::UnknownSession), n)) =
            bincode::decode_from_slice::<Response, _>(&bytes, config::standard())
            && n == bytes.len()
        {
            return Err(ClientError::Application(ErrorCode::UnknownSession));
        }

        let (envelope, _): (EncryptedResponse, usize) =
            bincode::decode_from_slice(&bytes, config::standard())
                .map_err(|e| ClientError::Codec(e.to_string()))?;
        self.transport.set_receiving_nonce(envelope.nonce);

        let mut plain = vec![0u8; NOISE_MAX_MSG_LEN];
        let plen = self
            .transport
            .read_message(&envelope.ciphertext, &mut plain)
            .map_err(|e| ClientError::Codec(format!("decrypt: {e}")))?;

        let (response, _): (Response, usize) =
            bincode::decode_from_slice(&plain[..plen], config::standard())
                .map_err(|e| ClientError::Codec(e.to_string()))?;

        match response {
            Response::Error(code) => Err(ClientError::Application(code)),
            other => Ok(other),
        }
    }

    /// Live label-budget for `body` using this session's id.
    pub fn remaining_chars(&self, body: &RequestBody, _zone: &str, max_labels: usize) -> i64 {
        remaining_chars_for(body, self.id, max_labels)
    }

    /// Build a `dig` command that mirrors the on-wire shape (real session id,
    /// placeholder ciphertext sized as plaintext + 16-byte AEAD tag). Useful
    /// for the debug panel; not reproducible because the real ciphertext
    /// depends on the live nonce counter.
    pub fn dig_for_body(
        &self,
        body: &RequestBody,
        zone: &str,
        resolver: &str,
        max_labels: usize,
        qtype: crate::transport::DnsQueryType,
    ) -> String {
        dig_for(self.id, body, zone, resolver, max_labels, qtype)
    }
}

/// Static remaining-chars helper (no live session needed).
///
/// We can't actually encrypt for measurement (would burn a nonce), so we fake
/// a ciphertext of `plaintext.len() + 16` zero bytes. That matches the AEAD
/// tag overhead and gives a tight, conservative estimate.
pub fn remaining_chars_for(body: &RequestBody, session_id: SessionId, max_labels: usize) -> i64 {
    let plaintext_len = bincode::encode_to_vec(body, config::standard())
        .map(|v| v.len())
        .unwrap_or(0);
    let request = Request {
        session_id,
        nonce: u64::MAX,
        payload: vec![0u8; plaintext_len + 16],
    };
    let encoded = base36_encode(&bincode::encode_to_vec(&request, config::standard()).unwrap());
    (MAX_LABEL_LEN * max_labels) as i64 - encoded.len() as i64
}

/// `dig` command for a body; mirrors session-bound `Session::dig_for_body`.
pub fn dig_for(
    session_id: SessionId,
    body: &RequestBody,
    zone: &str,
    resolver: &str,
    max_labels: usize,
    qtype: crate::transport::DnsQueryType,
) -> String {
    let plaintext_len = bincode::encode_to_vec(body, config::standard())
        .map(|v| v.len())
        .unwrap_or(0);
    let request = Request {
        session_id,
        nonce: u64::MAX,
        payload: vec![0u8; plaintext_len + 16],
    };
    match crate::dns_parse::qname_for_request(&request, zone, max_labels) {
        Ok(qname) => crate::dig_command(resolver, &qname, qtype),
        Err(e) => format!("(qname error: {e})"),
    }
}

/// Run the NK handshake exchange and return the validated `SessionId`, the
/// pre-transport `HandshakeState`, and the qname that went on the wire.
/// Shared between [`Session::handshake`] (transitions to transport mode and
/// keeps the session) and [`probe_handshake`] (drops everything).
async fn perform_handshake<S: RequestSender>(
    sender: &S,
) -> Result<(SessionId, HandshakeState, String), ClientError> {
    let params: NoiseParams = NOISE_PATTERN
        .parse()
        .map_err(|e| ClientError::Handshake(format!("invalid noise params: {e}")))?;

    let keys = server_pubkeys();
    let mut hs = snow::Builder::new(params)
        .remote_public_key(&keys[0])
        .map_err(|e| ClientError::Handshake(format!("server key: {e}")))?
        .prologue(NOISE_PROLOGUE)
        .map_err(|e| ClientError::Handshake(format!("prologue: {e}")))?
        .build_initiator()
        .map_err(|e| ClientError::Handshake(format!("build initiator: {e}")))?;

    let mut buf = vec![0u8; NOISE_MAX_MSG_LEN];
    let len = hs
        .write_message(&[], &mut buf)
        .map_err(|e| ClientError::Handshake(format!("write msg1: {e}")))?;

    let request = Request {
        session_id: handshake_session_id(),
        nonce: 0,
        payload: buf[..len].to_vec(),
    };

    let (bytes, qname) = sender.send(&request).await?;

    let mut plaintext = vec![0u8; NOISE_MAX_MSG_LEN];
    let plen = hs
        .read_message(&bytes, &mut plaintext)
        .map_err(|e| ClientError::Handshake(format!("read msg2: {e}")))?;

    let (response, _): (Response, usize) =
        bincode::decode_from_slice(&plaintext[..plen], config::standard())
            .map_err(|e| ClientError::Codec(e.to_string()))?;

    let session_id = match response {
        Response::Handshake(HandshakeResponse { session_id }) => session_id,
        other => {
            return Err(ClientError::Handshake(format!(
                "unexpected handshake response: {other:?}"
            )));
        }
    };

    Ok((session_id, hs, qname))
}

/// Reachability probe: runs the Noise NK handshake and validates the server
/// returned a well-formed `HandshakeResponse`. The session id and handshake
/// state are dropped immediately — no `Session` is created or stored on the
/// client side, so the server-side session expires via its normal TTL.
///
/// Stronger than a plain DNS ping: a success proves the resolver forwards our
/// zone *and* a real igloo server (holding the matching static key) is
/// answering on the other end.
pub async fn probe_handshake<S: RequestSender>(sender: &S) -> Result<(), ClientError> {
    perform_handshake(sender).await.map(|_| ())
}

/// `dig` command for the handshake. NK msg1 is `e` (32 bytes), no AEAD tag.
pub fn dig_for_handshake(
    zone: &str,
    resolver: &str,
    max_labels: usize,
    qtype: crate::transport::DnsQueryType,
) -> String {
    let request = Request {
        session_id: handshake_session_id(),
        nonce: 0,
        payload: vec![0u8; 32],
    };
    match crate::dns_parse::qname_for_request(&request, zone, max_labels) {
        Ok(qname) => crate::dig_command(resolver, &qname, qtype),
        Err(e) => format!("(qname error: {e})"),
    }
}
