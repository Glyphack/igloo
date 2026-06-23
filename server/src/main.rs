use app::RequestHandler;
use encryption::generate_static_keypair;
use std::{
    error::Error,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::Arc,
    time::Instant,
};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tracing::{Instrument, error, field::Empty, info, warn};

use hickory_proto::op::Message;
use hickory_proto::rr::Name;

use shared::{
    MAX_REQUEST_LEN,
    base36::{base36_decode, base36_encode},
    req_res::{ErrorCode, MAX_BUFFER_SIZE},
};

use crate::app::{App, BUFFERS_DIR, MEDIA_DIR};
use crate::cli::Cli;
use crate::disguise::{Classify, Disguise};
use crate::metrics::{
    FIELD_BYTES_IN, FIELD_BYTES_OUT, FIELD_DURATION_MS, FIELD_RCODE, FIELD_REQUEST_KIND,
    record_error,
};

mod app;
mod cli;
mod disguise;
mod encryption;
mod metrics;

const INCOMING_REQUEST_BUFFER_SIZE: usize = 4096;
pub(crate) const TXT_BYTES: usize = 255;
pub(crate) const MAX_USED_TXT: usize = 1;

pub(crate) const AAAA_BYTES: usize = 16;
// We need 1 byte for specifying the order of response.
pub(crate) const USABLE_AAAA_BYTES: usize = AAAA_BYTES - 1;
pub(crate) const AAAA_LENGTH_INDICATOR: usize = 2;
// Maximum records of AAAA to put in the answer.
pub(crate) const MAX_USED_AAAA: usize = 6;

const MAX_INFLIGHT_REQUESTS: usize = 1024;
const PRIVATE_KEY_FILE: &str = "keys";
const DNS_RESULTS_TTL: u32 = 300;

pub(crate) const DECODER_LIMIT: usize = INCOMING_REQUEST_BUFFER_SIZE * 4;

pub(crate) fn noise_body_decoder_config() -> impl bincode::config::Config {
    bincode::config::standard().with_limit::<{ MAX_REQUEST_LEN * 4 }>()
}

pub(crate) fn buffered_body_decoder_config() -> impl bincode::config::Config {
    bincode::config::standard().with_limit::<{ (MAX_BUFFER_SIZE as usize) * 2 }>()
}
struct Config {
    port: u16,
    zone: Name,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let config = match Cli::parse(&args)? {
        Cli::Keygen => {
            let keypairs: Vec<snow::Keypair> = (0..2)
                .map(|_| generate_static_keypair())
                .collect::<Result<_, _>>()?;

            write_key_file(
                PRIVATE_KEY_FILE,
                &keypairs
                    .iter()
                    .map(|k| base36_encode(&k.private))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )?;
            write_key_file(
                "keys.pub",
                &keypairs
                    .iter()
                    .map(|k| base36_encode(&k.public))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )?;
            info!("server keypair written");
            return Ok(());
        }
        Cli::Run(c) => c,
    };

    info!(zone = %config.zone, labels = config.zone.num_labels(), "zone configured");

    let keys_file = File::open(PRIVATE_KEY_FILE)?;
    let static_key_encoded: String = BufReader::new(keys_file)
        .lines()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty file"))??;
    let static_key = base36_decode(&static_key_encoded)?;

    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename("igloo.db")
        .create_if_missing(true);
    let pool = sqlx::SqlitePool::connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let disguise = Arc::new(Disguise::new(config.zone.clone()));
    let config = Arc::new(config);

    std::fs::create_dir_all(BUFFERS_DIR)?;
    std::fs::create_dir_all(MEDIA_DIR)?;
    purge_dir_contents(BUFFERS_DIR)?;
    purge_dir_contents(MEDIA_DIR)?;

    let app = Arc::new(App::new(pool, static_key));
    let cron = app.start_cron_job();
    let server_result = tokio::select! {
        res = serve(config, disguise, app) => res,
        _ = tokio::signal::ctrl_c() => {
            info!("shutdown signal received");
            Ok(())
        }
    };
    cron.abort();
    let _ = cron.await;
    server_result?;
    Ok(())
}

async fn serve(config: Arc<Config>, disguise: Arc<Disguise>, app: Arc<App>) -> std::io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(("0.0.0.0", config.port)).await?);
    info!(port = config.port, "udp socket bound");

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_REQUESTS));
    let mut buf = [0u8; INCOMING_REQUEST_BUFFER_SIZE];

    loop {
        let (len, addr) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                error!(error = %e, "recv_from failed");
                continue;
            }
        };

        let bytes = buf[..len].to_vec();
        let req = match Message::from_vec(&bytes) {
            Ok(m) => m,
            Err(e) => {
                warn!(%addr, error = %e, event = "drop_malformed", "drop malformed DNS request");
                continue;
            }
        };

        let permit = match inflight.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(%addr, event = "drop_inflight", "inflight cap reached, dropping");
                continue;
            }
        };

        let domain = extract_subdomain(&req, &config.zone);
        let span = tracing::info_span!(
            "req",
            request_kind = Empty,
            %addr,
            domain = %domain,
            session_id = Empty,
            bytes_in = Empty,
            bytes_out = Empty,
            duration_ms = Empty,
            error_code = Empty,
            rcode = Empty,
            cached = Empty,
        );
        let socket = Arc::clone(&socket);
        let app = app.clone();
        let disguise = Arc::clone(&disguise);

        tokio::spawn(
            async move {
                let _permit = permit;

                let started = Instant::now();
                tracing::Span::current().record(FIELD_BYTES_IN, len as u64);

                let resp = process_request(req, addr, disguise, app).await;
                tracing::Span::current().record(FIELD_RCODE, resp.metadata.response_code.to_str());

                let bytes_out = match resp.to_vec() {
                    Ok(b) => {
                        let n = b.len();
                        if let Err(e) = socket.send_to(&b, addr).await {
                            error!(error = %e, "send_to failed");
                        }
                        n
                    }
                    Err(_) => {
                        record_error(&ErrorCode::Internal);
                        0
                    }
                };

                let elapsed = started.elapsed();
                let span = tracing::Span::current();
                span.record(FIELD_BYTES_OUT, bytes_out as u64);
                span.record(FIELD_DURATION_MS, elapsed.as_millis() as u64);

                info!(event = "req", "request completed");
            }
            .instrument(span),
        );
    }
}

async fn process_request(
    dns_message: Message,
    addr: std::net::SocketAddr,
    disguise: Arc<Disguise>,
    app: Arc<App>,
) -> Message {
    match disguise.classify(&dns_message) {
        Classify::App(request) => {
            RequestHandler::new(app, request, dns_message, addr)
                .handle()
                .await
        }
        Classify::Synth(resp) => {
            tracing::Span::current().record(FIELD_REQUEST_KIND, crate::metrics::KIND_SYNTHETIC);
            resp
        }
    }
}

fn write_key_file(path: &str, content: &str) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(Path::new(path))?
        .write_all(content.as_bytes())
}

fn extract_subdomain(req: &Message, zone: &Name) -> String {
    let Some(q) = req.queries.first() else {
        return String::new();
    };
    let qn = q.name();
    let z_count = zone.num_labels() as usize;
    let q_count = qn.num_labels() as usize;
    if q_count <= z_count {
        return String::new();
    }
    let prefix_count = q_count - z_count;
    qn.iter()
        .take(prefix_count)
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

fn purge_dir_contents(dir: &str) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincode::config;
    use shared::req_res::{
        BufferId, BufferSize, CreateBufferRequest, CreateBufferResponse, DropBufferRequest,
        DropBufferResponse, DropMediaRequest, EncryptedResponse, Envelope, ErrorCode,
        GetChatRequest, GetContactsRequest, GetContactsResponse, HandshakeResponse, POW_BYTES,
        ReadBufferRequest, ReadMediaRequest, ReadMediaResponse, Request, RequestBody, Response,
        SendFileMessageRequest, SendTextMessageRequest, SendVoiceMessageRequest, SessionId,
        SignInRequest, SignupRequest, SubmitBufferRequest, SubmitBufferResponse,
        WriteBufferRequest, handshake_session_id,
    };
    use shared::{MediaId, NOISE_MAX_MSG_LEN, NOISE_PATTERN, NOISE_PROLOGUE};
    use snow::Builder;
    use snow::params::NoiseParams;

    const TEST_USERNAME: &str = "test";
    const TEST_PASSWORD: &str = "Testpw1";
    /// Password reused across signups in tests. Satisfies new signup rules:
    /// >5 chars, has uppercase + digit, ASCII alphanumeric.
    const VALID_PW: &str = "Pw12345";
    const READ_CHUNK: usize = 128;

    async fn send_request(app: &App, ip: std::net::IpAddr, request: Request) -> Vec<u8> {
        use hickory_proto::op::{MessageType, OpCode, Query};
        use hickory_proto::rr::RecordType;

        let mut dns_message = Message::new(0, MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii("a.test.").expect("test query name");
        dns_message.add_query(Query::query(qname, RecordType::TXT));

        let handler = RequestHandler::new(
            Arc::new(app.clone()),
            request,
            dns_message,
            std::net::SocketAddr::new(ip, 0),
        );
        let response = handler.handle().await;
        let wire = response.to_vec().expect("encode response to wire");
        client::parse_response(&wire).expect("decode server response via client")
    }

    async fn test_app() -> (App, snow::Keypair) {
        let server_kp = generate_static_keypair().expect("generate server keypair");

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .connect("sqlite::memory:")
            .await
            .expect("connect sqlite");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("run migrations");

        std::fs::create_dir_all(BUFFERS_DIR).expect("create buffers dir");
        std::fs::create_dir_all(MEDIA_DIR).expect("create media dir");

        let app = App::new(pool, server_kp.private.clone());
        signup_via_app(&app, &server_kp, TEST_USERNAME, TEST_PASSWORD).await;
        (app, server_kp)
    }

    async fn signup_via_app(app: &App, server_kp: &snow::Keypair, username: &str, password: &str) {
        let mut initiator = build_test_initiator(&server_kp.public);
        let h = exchange_handshake(app, &mut initiator).await;
        let mut transport = initiator
            .into_transport_mode()
            .expect("client transport mode");

        let mut signup_req = SignupRequest {
            username: username.to_string(),
            password: password.to_string(),
            pow_nonce: 0,
        };
        signup_req.apply_pow(POW_BYTES);

        let request = encrypt_request(
            &mut transport,
            h.session_id,
            &RequestBody::Signup(signup_req),
        );
        let bytes = send_request(app, test_addr(), request).await;
        let resp = client_decrypt(&mut transport, &bytes);
        assert!(
            matches!(resp, Response::SignedUp(_)),
            "signup {username}: {resp:?}"
        );
    }

    fn build_test_initiator(server_pubkey: &[u8]) -> snow::HandshakeState {
        let params: NoiseParams = NOISE_PATTERN.parse().expect("parse noise params");
        Builder::new(params)
            .remote_public_key(server_pubkey)
            .expect("set remote public key")
            .prologue(NOISE_PROLOGUE)
            .expect("set noise prologue")
            .build_initiator()
            .expect("build noise initiator")
    }

    fn decode_response(bytes: &[u8]) -> Response {
        let (response, _): (Response, _) =
            bincode::decode_from_slice(bytes, config::standard()).expect("decode Response");
        response
    }

    fn test_addr() -> std::net::IpAddr {
        std::net::IpAddr::from([127, 0, 0, 1])
    }

    fn unknown_session_plaintext() -> Vec<u8> {
        bincode::encode_to_vec(
            Response::Error(ErrorCode::UnknownSession),
            config::standard(),
        )
        .expect("encode UnknownSession")
    }

    async fn exchange_handshake(
        app: &App,
        initiator: &mut snow::HandshakeState,
    ) -> HandshakeResponse {
        let mut buf = [0u8; NOISE_MAX_MSG_LEN];
        let len = initiator
            .write_message(&[], &mut buf)
            .expect("write noise msg1");
        let request = Request {
            session_id: handshake_session_id(),
            nonce: 0,
            payload: buf[..len].to_vec(),
        };
        let reply = send_request(app, test_addr(), request).await;

        let mut plaintext = [0u8; NOISE_MAX_MSG_LEN];
        let len = initiator
            .read_message(&reply, &mut plaintext)
            .expect("client reads e_ee");

        match decode_response(&plaintext[..len]) {
            Response::Handshake(h) => h,
            other => panic!("expected Response::Handshake, got {other:?}"),
        }
    }

    fn encrypt_request(
        client: &mut snow::TransportState,
        session_id: SessionId,
        body: &RequestBody,
    ) -> Request {
        let plaintext = bincode::encode_to_vec(body, config::standard()).expect("encode body");
        let mut ct = vec![0u8; plaintext.len() + 16];
        let nonce = client.sending_nonce();
        let n = client
            .write_message(&plaintext, &mut ct)
            .expect("client encrypt");
        ct.truncate(n);
        Request {
            session_id,
            nonce,
            payload: ct,
        }
    }

    fn client_decrypt(client: &mut snow::TransportState, encrypted: &[u8]) -> Response {
        let (envelope, _): (EncryptedResponse, _) =
            bincode::decode_from_slice(encrypted, config::standard())
                .expect("decode EncryptedResponse");
        client.set_receiving_nonce(envelope.nonce);
        let mut buf = vec![0u8; NOISE_MAX_MSG_LEN];
        let len = client
            .read_message(&envelope.ciphertext, &mut buf)
            .expect("client decrypt");
        decode_response(&buf[..len])
    }

    fn signin_for(user: &str, pw: &str) -> RequestBody {
        RequestBody::SignIn(SignInRequest {
            username: user.to_string(),
            password: pw.to_string(),
        })
    }

    fn get_messages_from(peer: &str) -> RequestBody {
        RequestBody::GetMessages(GetChatRequest {
            from: peer.to_string(),
        })
    }

    fn send_voice(to: &str, audio: Vec<u8>, duration_ms: u32) -> RequestBody {
        RequestBody::SendVoiceMessage(SendVoiceMessageRequest {
            to: to.to_string(),
            audio,
            duration_ms,
        })
    }

    fn send_file(to: &str, filename: &str, data: Vec<u8>) -> RequestBody {
        RequestBody::SendFileMessage(SendFileMessageRequest {
            to: to.to_string(),
            filename: filename.to_string(),
            data,
        })
    }

    fn expect_create_buffer(resp: Response) -> BufferId {
        match resp {
            Response::CreateBuffer(CreateBufferResponse { buffer_id }) => buffer_id,
            other => panic!("expected Response::CreateBuffer, got {other:?}"),
        }
    }

    trait EnvelopeExt {
        fn expect_voice(self) -> (MediaId, BufferSize, u32);
        fn expect_file(self) -> (String, BufferSize);
    }

    impl EnvelopeExt for Envelope {
        fn expect_voice(self) -> (MediaId, BufferSize, u32) {
            match self {
                Envelope::Voice {
                    media_id,
                    size,
                    duration_ms,
                    ..
                } => (media_id, size, duration_ms),
                other => panic!("expected Envelope::Voice, got {other:?}"),
            }
        }
        fn expect_file(self) -> (String, BufferSize) {
            match self {
                Envelope::File { filename, size, .. } => (filename, size),
                other => panic!("expected Envelope::File, got {other:?}"),
            }
        }
    }

    struct TestClient {
        app: App,
        transport: snow::TransportState,
        session_id: SessionId,
    }

    impl TestClient {
        async fn signed_in(app: &App, server_kp: &snow::Keypair, user: &str, pw: &str) -> Self {
            let mut initiator = build_test_initiator(&server_kp.public);
            let h = exchange_handshake(app, &mut initiator).await;
            let transport = initiator
                .into_transport_mode()
                .expect("client transport mode");
            let mut client = Self {
                app: app.clone(),
                transport,
                session_id: h.session_id,
            };
            let resp = client.send(signin_for(user, pw)).await;
            assert!(
                matches!(resp, Response::SignIn(_)),
                "signin {user}: {resp:?}"
            );
            client
        }

        async fn signup_and_signin(
            app: &App,
            server_kp: &snow::Keypair,
            user: &str,
            pw: &str,
        ) -> Self {
            signup_via_app(app, server_kp, user, pw).await;
            Self::signed_in(app, server_kp, user, pw).await
        }

        async fn send(&mut self, body: RequestBody) -> Response {
            let encrypted = self.send_raw(body).await;
            client_decrypt(&mut self.transport, &encrypted)
        }

        async fn try_send(&mut self, body: RequestBody) -> Result<Response, ErrorCode> {
            let bytes = self.send_raw(body).await;
            if bytes == unknown_session_plaintext() {
                return Err(ErrorCode::UnknownSession);
            }
            match client_decrypt(&mut self.transport, &bytes) {
                Response::Error(code) => Err(code),
                other => Ok(other),
            }
        }

        async fn send_raw(&mut self, body: RequestBody) -> Vec<u8> {
            let request = encrypt_request(&mut self.transport, self.session_id, &body);
            send_request(&self.app, test_addr(), request).await
        }

        fn make_request(&mut self, body: RequestBody) -> Request {
            encrypt_request(&mut self.transport, self.session_id, &body)
        }

        async fn upload_inner(&mut self, body: RequestBody) -> Response {
            let payload = bincode::encode_to_vec(&body, config::standard())
                .expect("encode inner RequestBody");
            let buffer_id = expect_create_buffer(
                self.send(RequestBody::CreateBuffer(CreateBufferRequest {
                    size: payload.len() as u32,
                }))
                .await,
            );

            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + READ_CHUNK).min(payload.len());
                let resp = self
                    .send(RequestBody::WriteBuffer(WriteBufferRequest {
                        buffer_id,
                        offset: offset as u32,
                        data: payload[offset..end].to_vec(),
                    }))
                    .await;
                assert!(
                    matches!(resp, Response::WriteBuffer(_)),
                    "WriteBuffer: {resp:?}"
                );
                offset = end;
            }

            match self
                .send(RequestBody::SubmitBuffer(SubmitBufferRequest { buffer_id }))
                .await
            {
                Response::SubmitBuffer(SubmitBufferResponse { inner }) => *inner,
                other => panic!("expected SubmitBuffer, got {other:?}"),
            }
        }

        async fn read_media_all(&mut self, media_id: MediaId, size: usize) -> Vec<u8> {
            let mut got = Vec::with_capacity(size);
            while got.len() < size {
                let resp = self
                    .send(RequestBody::ReadMedia(ReadMediaRequest {
                        media_id,
                        offset: got.len(),
                        len: READ_CHUNK,
                    }))
                    .await;
                match resp {
                    Response::ReadMedia(ReadMediaResponse { data }) => {
                        assert!(!data.is_empty(), "empty ReadMedia at offset {}", got.len());
                        got.extend_from_slice(&data);
                    }
                    other => panic!("expected ReadMedia, got {other:?}"),
                }
            }
            got
        }

        async fn first_envelope(&mut self, peer: &str) -> Envelope {
            match self.send(get_messages_from(peer)).await {
                Response::GetChatMessages(r) => {
                    assert_eq!(r.peer_messages.len(), 1, "one envelope: {r:?}");
                    r.peer_messages.into_iter().next().unwrap()
                }
                other => panic!("expected GetChatMessages, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_handshake_request_returns_session_id() {
        let (app, server_kp) = test_app().await;
        let mut initiator = build_test_initiator(&server_kp.public);
        let response = exchange_handshake(&app, &mut initiator).await;

        assert_ne!(
            response.session_id,
            handshake_session_id(),
            "server should return a non-handshake session id"
        );
        let _transport = initiator
            .into_transport_mode()
            .expect("client transitions to transport mode");
    }

    #[tokio::test]
    async fn test_dropped_request_does_not_break_session() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let _dropped = alice.make_request(get_messages_from(TEST_USERNAME));
        let resp = alice.send(get_messages_from(TEST_USERNAME)).await;
        assert!(
            matches!(resp, Response::GetChatMessages(_)),
            "session should survive a dropped client→server packet, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn test_dropped_response_does_not_break_session() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let _dropped = alice.send_raw(get_messages_from(TEST_USERNAME)).await;

        let resp = alice.send(get_messages_from(TEST_USERNAME)).await;
        assert!(
            matches!(resp, Response::GetChatMessages(_)),
            "client should decrypt after a dropped server→client packet, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn test_replayed_request_returns_cached_response() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let request = alice.make_request(get_messages_from(TEST_USERNAME));
        let dup = request.clone();
        let first_bytes = send_request(&app, test_addr(), request).await;
        let first = client_decrypt(&mut alice.transport, &first_bytes);
        assert!(
            matches!(first, Response::GetChatMessages(_)),
            "first call ok: {first:?}"
        );
        let replay_bytes = send_request(&app, test_addr(), dup).await;
        assert_eq!(
            replay_bytes, first_bytes,
            "replay within TTL should return the cached response bytes"
        );
        let replayed = client_decrypt(&mut alice.transport, &replay_bytes);
        assert!(
            matches!(replayed, Response::GetChatMessages(_)),
            "replayed cached response decodes: {replayed:?}"
        );
    }

    #[tokio::test]
    async fn test_submit_buffer_voice_roundtrip() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;

        let audio: Vec<u8> = (0..32u8).collect();
        let inner = alice
            .upload_inner(send_voice("bob", audio.clone(), 1500))
            .await;
        assert!(
            matches!(inner, Response::SendVoiceMessage(_)),
            "inner: {inner:?}"
        );

        let (media_id, size, duration_ms) = bob.first_envelope(TEST_USERNAME).await.expect_voice();
        assert_eq!(duration_ms, 1500);
        assert_eq!(size as usize, audio.len());

        let bytes = bob.read_media_all(media_id, size as usize).await;
        assert_eq!(bytes, audio);

        let drop = bob
            .send(RequestBody::DropMedia(DropMediaRequest { media_id }))
            .await;
        assert!(
            matches!(drop, Response::DropMedia(_)),
            "DropMedia: {drop:?}"
        );

        let media_path = std::path::PathBuf::from(MEDIA_DIR).join(media_id.to_string());
        assert!(!media_path.exists(), "media file should be removed");

        let reread = bob
            .try_send(RequestBody::ReadMedia(ReadMediaRequest {
                media_id,
                offset: 0,
                len: 1,
            }))
            .await;
        assert!(
            matches!(reread, Err(ErrorCode::NotFound)),
            "reread: {reread:?}"
        );
    }

    #[tokio::test]
    async fn test_submit_buffer_file_roundtrip() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;

        let data: Vec<u8> = b"hello, world! this is a test file.".to_vec();
        let inner = alice
            .upload_inner(send_file("bob", "note.txt", data.clone()))
            .await;
        assert!(
            matches!(inner, Response::SendFileMessage(_)),
            "inner: {inner:?}"
        );

        let (filename, size) = bob.first_envelope(TEST_USERNAME).await.expect_file();
        assert_eq!(filename, "note.txt");
        assert_eq!(size as usize, data.len());
    }

    #[tokio::test]
    async fn test_submit_buffer_invalid_payload_drops_buffer() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let garbage = vec![0xFFu8; 64];
        let buffer_id = expect_create_buffer(
            alice
                .send(RequestBody::CreateBuffer(CreateBufferRequest {
                    size: garbage.len() as u32,
                }))
                .await,
        );
        let write = alice
            .send(RequestBody::WriteBuffer(WriteBufferRequest {
                buffer_id,
                offset: 0,
                data: garbage,
            }))
            .await;
        assert!(matches!(write, Response::WriteBuffer(_)));

        let submit = alice
            .try_send(RequestBody::SubmitBuffer(SubmitBufferRequest { buffer_id }))
            .await;
        assert!(
            matches!(submit, Err(ErrorCode::InvalidArgument)),
            "submit garbage: {submit:?}"
        );

        let read = alice
            .try_send(RequestBody::ReadBuffer(ReadBufferRequest {
                buffer_id,
                offset: 0,
                len: 1,
            }))
            .await;
        assert!(
            matches!(read, Err(ErrorCode::NotFound)),
            "buffer should be dropped: {read:?}"
        );
    }

    #[tokio::test]
    async fn test_open_media_hides_existence_from_non_recipient() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;
        let mut eve = TestClient::signup_and_signin(&app, &kp, "eve", VALID_PW).await;

        let audio = vec![1u8, 2, 3, 4];
        alice
            .upload_inner(send_voice("bob", audio.clone(), 100))
            .await;

        let (media_id, _, _) = bob.first_envelope(TEST_USERNAME).await.expect_voice();

        let read_one = |id| {
            RequestBody::ReadMedia(ReadMediaRequest {
                media_id: id,
                offset: 0,
                len: 1,
            })
        };

        let eve_read = eve.try_send(read_one(media_id)).await;
        assert!(
            matches!(eve_read, Err(ErrorCode::NotFound)),
            "eve read: {eve_read:?}"
        );
        let eve_drop = eve
            .try_send(RequestBody::DropMedia(DropMediaRequest { media_id }))
            .await;
        assert!(
            matches!(eve_drop, Err(ErrorCode::NotFound)),
            "eve drop: {eve_drop:?}"
        );
        let alice_read = alice.try_send(read_one(media_id)).await;
        assert!(
            matches!(alice_read, Err(ErrorCode::NotFound)),
            "sender read: {alice_read:?}"
        );

        let bob_bytes = bob.read_media_all(media_id, audio.len()).await;
        assert_eq!(bob_bytes, audio);
    }

    #[tokio::test]
    async fn test_submit_buffer_handles_large_payload() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;

        let audio: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let inner = alice
            .upload_inner(send_voice("bob", audio.clone(), 8_000))
            .await;
        assert!(
            matches!(inner, Response::SendVoiceMessage(_)),
            "inner: {inner:?}"
        );

        let (media_id, size, _) = bob.first_envelope(TEST_USERNAME).await.expect_voice();
        assert_eq!(size as usize, audio.len());

        let got = bob.read_media_all(media_id, size as usize).await;
        assert_eq!(got, audio, "round-tripped bytes must match the original");
    }

    #[tokio::test]
    async fn test_create_buffer_enforces_per_user_cap() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let buffer_id = expect_create_buffer(
            alice
                .send(RequestBody::CreateBuffer(CreateBufferRequest { size: 64 }))
                .await,
        );

        let second = alice
            .try_send(RequestBody::CreateBuffer(CreateBufferRequest { size: 64 }))
            .await;
        assert!(
            matches!(second, Err(ErrorCode::BufferLimitReached)),
            "second CreateBuffer must hit per-user cap: {second:?}"
        );

        let write = alice
            .send(RequestBody::WriteBuffer(WriteBufferRequest {
                buffer_id,
                offset: 0,
                data: vec![0xFFu8; 32],
            }))
            .await;
        assert!(matches!(write, Response::WriteBuffer(_)));
        let _ = alice
            .try_send(RequestBody::SubmitBuffer(SubmitBufferRequest { buffer_id }))
            .await;

        let third = alice
            .send(RequestBody::CreateBuffer(CreateBufferRequest { size: 64 }))
            .await;
        assert!(
            matches!(third, Response::CreateBuffer(_)),
            "after submit, slot is free: {third:?}"
        );
    }

    #[tokio::test]
    async fn test_drop_buffer_frees_slot_and_invalidates_id() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let buffer_id = expect_create_buffer(
            alice
                .send(RequestBody::CreateBuffer(CreateBufferRequest { size: 256 }))
                .await,
        );
        let write = alice
            .send(RequestBody::WriteBuffer(WriteBufferRequest {
                buffer_id,
                offset: 0,
                data: vec![0xAA; 32],
            }))
            .await;
        assert!(matches!(write, Response::WriteBuffer(_)));

        let dropped = alice
            .send(RequestBody::DropBuffer(DropBufferRequest { buffer_id }))
            .await;
        assert!(
            matches!(dropped, Response::DropBuffer(DropBufferResponse {})),
            "drop_buffer: {dropped:?}"
        );

        let next = alice
            .send(RequestBody::CreateBuffer(CreateBufferRequest { size: 32 }))
            .await;
        assert!(
            matches!(next, Response::CreateBuffer(_)),
            "after drop, slot is free: {next:?}"
        );

        let write_after = alice
            .try_send(RequestBody::WriteBuffer(WriteBufferRequest {
                buffer_id,
                offset: 0,
                data: vec![0xBB; 1],
            }))
            .await;
        assert!(
            matches!(write_after, Err(ErrorCode::NotFound)),
            "writes to dropped buffer must NotFound: {write_after:?}"
        );

        let drop_again = alice
            .try_send(RequestBody::DropBuffer(DropBufferRequest { buffer_id }))
            .await;
        assert!(
            matches!(drop_again, Err(ErrorCode::NotFound)),
            "double-drop must NotFound: {drop_again:?}"
        );
    }

    fn send_text(to: &str, content: &str) -> RequestBody {
        RequestBody::SendTextMessage(SendTextMessageRequest {
            to: to.to_string(),
            content: content.to_string(),
        })
    }

    fn get_contacts(after: Option<&str>) -> RequestBody {
        RequestBody::GetContacts(GetContactsRequest {
            after: after.map(String::from),
        })
    }

    fn expect_contacts(resp: Response) -> GetContactsResponse {
        match resp {
            Response::GetContacts(r) => r,
            other => panic!("expected GetContacts, got {other:?}"),
        }
    }

    /// Drain pages with the same cursor protocol the client uses, so we test the
    /// real pagination path rather than peeking at internals.
    async fn drain_contacts(client: &mut TestClient) -> Vec<String> {
        let mut all = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let resp = expect_contacts(client.send(get_contacts(after.as_deref())).await);
            all.extend(resp.contacts.into_iter());
            match resp.cursor {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        all
    }

    #[tokio::test]
    async fn test_get_contacts() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;
        let mut charlie = TestClient::signup_and_signin(&app, &kp, "charlie", VALID_PW).await;

        alice.send(send_text("bob", "hi bob")).await;
        charlie.send(send_text(TEST_USERNAME, "hi alice")).await;

        assert_eq!(
            drain_contacts(&mut alice).await,
            vec!["bob".to_string(), "charlie".to_string()]
        );
        assert_eq!(
            drain_contacts(&mut bob).await,
            vec![TEST_USERNAME.to_string()]
        );
        assert_eq!(
            drain_contacts(&mut charlie).await,
            vec![TEST_USERNAME.to_string()]
        );
    }

    #[tokio::test]
    async fn test_send_to_self_does_not_create_contact_row() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        alice.send(send_text(TEST_USERNAME, "note to self")).await;
        assert_eq!(drain_contacts(&mut alice).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn test_get_contacts_cursor_fits_into_one_response() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;
        let mut bob = TestClient::signup_and_signin(&app, &kp, "bob", VALID_PW).await;
        let _ = &mut bob;

        alice.send(send_text("bob", "hi")).await;

        let resp = expect_contacts(alice.send(get_contacts(None)).await);
        assert_eq!(resp.contacts, vec!["bob".to_string()]);
        assert!(
            resp.cursor.is_none(),
            "cursor must be None when the page exhausts the set: {:?}",
            resp.cursor
        );
    }

    #[tokio::test]
    async fn test_get_contacts_paginates_when_response_overflows() {
        let (app, kp) = test_app().await;
        let mut alice = TestClient::signed_in(&app, &kp, TEST_USERNAME, TEST_PASSWORD).await;

        let n: usize = 80;
        let mut peers: Vec<String> = (0..n).map(|i| format!("peer{i:03}")).collect();
        for peer in &peers {
            let _peer_client = TestClient::signup_and_signin(&app, &kp, peer, VALID_PW).await;
            alice.send(send_text(peer, "hi")).await;
        }

        let drained = drain_contacts(&mut alice).await;
        peers.sort();
        assert_eq!(
            drained, peers,
            "drained list must match all created peers in sorted order"
        );

        let single = expect_contacts(alice.send(get_contacts(None)).await);
        assert!(
            single.cursor.is_some(),
            "with {n} peers we must overflow one page; got cursor=None"
        );
        assert!(
            single.contacts.len() < n,
            "single page must be a strict subset; got {} of {n}",
            single.contacts.len()
        );
    }
}
