use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::net::IpAddr;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{SaltString, rand_core::OsRng};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use bincode::config;
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{RData, Record, rdata};
use shared::MAX_REQUEST_LEN;
use shared::base36::base36_encode;
use shared::{NOISE_PATTERN, NOISE_PROLOGUE};
use snow::params::NoiseParams;
use snow::{Builder, TransportState};
use sqlx::{Row, SqlitePool};
use tracing::{Span, error, info, warn};

use crate::metrics::{
    FIELD_CACHED, FIELD_REQUEST_KIND, FIELD_SESSION_ID, KIND_HANDSHAKE, record_error,
};

use shared::req_res::{
    BufferId, BufferSize, CreateBufferRequest, CreateBufferResponse, DropBufferRequest,
    DropBufferResponse, DropMediaRequest, DropMediaResponse, EncryptedResponse, ErrorCode,
    HandshakeResponse, MAX_BUFFER_SIZE, MIN_BUFFER_SIZE, POW_BYTES, ReadBufferRequest,
    ReadBufferResponse, ReadMediaRequest, ReadMediaResponse, Request, RequestBody, Response,
    SendFileMessageRequest, SendMessageResponse, SendTextMessageRequest, SendVoiceMessageRequest,
    SessionId, SubmitBufferRequest, SubmitBufferResponse, WriteBufferRequest, WriteBufferResponse,
    is_handshake,
};
use shared::{
    MediaId, UserId, UserName,
    last_seen::encode_last_seen,
    req_res::{
        Envelope, GetChatRequest, GetChatResponse, GetContactsResponse, GetContactsResponse2,
        SignInRequest, SignInResponse, SignupRequest, SignupResponse, Timestamp,
    },
};

use crate::{
    AAAA_BYTES, AAAA_LENGTH_INDICATOR, DNS_RESULTS_TTL, MAX_USED_AAAA, MAX_USED_TXT, TXT_BYTES,
    USABLE_AAAA_BYTES, buffered_body_decoder_config, noise_body_decoder_config,
};

/// Message from a user to another user. This will live inside the inbox of the recipient.
#[derive(Debug)]
struct ChatMessage {
    sender: UserId,
    ts: Timestamp,
    read: bool,
    body: MessageBody,
}

#[derive(Debug)]
enum MessageBody {
    Text(String),
    Voice {
        media_id: MediaId,
        duration_ms: u32,
        size: BufferSize,
    },
    File {
        media_id: MediaId,
        filename: String,
        size: BufferSize,
    },
}

#[derive(Debug)]
struct MediaEntry {
    recipient: UserId,
    size: BufferSize,
    /// Recipient received this message and can download it.
    delivered: bool,
    /// When the message is delivered this value is set to delete the item at some point.
    /// It delays each time user reads part of the message.
    expiry: Option<Instant>,
}

type AppResponse = Vec<u8>;

/// Short, stable variant name for the `request_kind` span field.
fn short_request(body: &RequestBody) -> &'static str {
    match body {
        RequestBody::SignIn(_) => "SignIn",
        RequestBody::Signup(_) => "Signup",
        RequestBody::SendTextMessage(_) => "SendTextMessage",
        RequestBody::SendVoiceMessage(_) => "SendVoiceMessage",
        RequestBody::SendFileMessage(_) => "SendFileMessage",
        RequestBody::GetMessages(_) => "GetMessages",
        RequestBody::CreateBuffer(_) => "CreateBuffer",
        RequestBody::WriteBuffer(_) => "WriteBuffer",
        RequestBody::ReadBuffer(_) => "ReadBuffer",
        RequestBody::SubmitBuffer(_) => "SubmitBuffer",
        RequestBody::DropBuffer(_) => "DropBuffer",
        RequestBody::ReadMedia(_) => "ReadMedia",
        RequestBody::DropMedia(_) => "DropMedia",
        RequestBody::GetContacts(_) => "GetContacts",
        RequestBody::GetContacts2(_) => "GetContacts2",
    }
}

const SESSION_TIMEOUT: Duration = Duration::from_secs(120);
const SESSION_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 10);
const AUTHENTICATED_SESSION_TTL: Duration = Duration::from_secs(60 * 60 * 24 * 2);
const BUFFER_IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 5);
/// Expiry of the media after it's delivered
const MEDIA_EXPIRY: Duration = Duration::from_secs(60 * 30);
const ID_ALLOC_MAX_ATTEMPTS: usize = 10;
/// Max cached responses per session for retry idempotence.
const RESPONSE_CACHE_SIZE: usize = 5;
/// TTL for cached responses.
const RESPONSE_CACHE_TTL: Duration = Duration::from_secs(30);
/// Maximum number of buffers in total that app can handle
const MAX_INFLIGHT_BUFFERS: usize = 100;
/// Maximum number of buffers a single user can have.
const MAX_INFLIGHT_BUFFERS_PER_USER: usize = 1;

pub const BUFFERS_DIR: &str = "buffers";
pub const MEDIA_DIR: &str = "media";

fn media_path(media_id: MediaId) -> PathBuf {
    PathBuf::from(MEDIA_DIR).join(media_id.to_string())
}

struct CachedResponse {
    nonce: u64,
    bytes: AppResponse,
    inserted: Instant,
}

/// When a user connects to server and sends handshake request we create a session.
/// When client authenticates the session is promoted to [AuthneticatedSession].
struct Session {
    transport: TransportState,
    created: Instant,
    /// Sliding window anti-replay.
    recv_high: u64,
    /// Bitmap of what nonces where used.
    recv_window: u64,
    /// Bounded cache of recent responses keyed by request nonce. Lets a client
    /// safely retry the same request without re-executing side effects.
    response_cache: VecDeque<CachedResponse>,
}

impl Session {
    fn new(transport: TransportState) -> Self {
        Session {
            transport,
            created: Instant::now(),
            recv_high: 0,
            recv_window: 0,
            response_cache: VecDeque::with_capacity(RESPONSE_CACHE_SIZE),
        }
    }

    fn get_cached_response(&self, nonce: u64) -> Option<AppResponse> {
        self.response_cache
            .iter()
            .find(|c| c.nonce == nonce && c.inserted.elapsed() < RESPONSE_CACHE_TTL)
            .map(|c| c.bytes.clone())
    }

    fn insert_cached_response(&mut self, nonce: u64, bytes: AppResponse) {
        let now = Instant::now();
        self.response_cache
            .retain(|c| now.duration_since(c.inserted) < RESPONSE_CACHE_TTL);
        while self.response_cache.len() >= RESPONSE_CACHE_SIZE {
            self.response_cache.pop_front();
        }
        self.response_cache.push_back(CachedResponse {
            nonce,
            bytes,
            inserted: now,
        });
    }

    fn verify_nonce(&self, n: u64) -> bool {
        if n > self.recv_high {
            return true;
        }
        let off = self.recv_high - n;
        if off >= 64 {
            return false;
        }
        self.recv_window & (1u64 << off) == 0
    }

    fn mark_nonce(&mut self, n: u64) {
        if n > self.recv_high {
            let shift = n - self.recv_high;
            self.recv_window = if shift >= 64 {
                0
            } else {
                self.recv_window << shift
            };
            self.recv_window |= 1;
            self.recv_high = n;
        } else {
            let off = self.recv_high - n;
            if off < 64 {
                self.recv_window |= 1u64 << off;
            }
        }
    }

    fn is_expired(&self) -> bool {
        self.created.elapsed() > SESSION_TIMEOUT
    }
}

/// A [Session] that was authenticated.
struct AuthneticatedSession {
    session: Session,
    user_id: UserId,
    buffers: HashMap<BufferId, BufferedRequest>,
    /// Deadline after which the session is considered expired and is swept.
    /// Pushed forward by [`Self::touch`] on every request from the client.
    expiry: Instant,
}

impl AuthneticatedSession {
    fn new(session: Session, user_id: UserId) -> Self {
        AuthneticatedSession {
            session,
            user_id,
            buffers: HashMap::default(),
            expiry: Instant::now() + AUTHENTICATED_SESSION_TTL,
        }
    }

    fn touch(&mut self) {
        self.expiry = Instant::now() + AUTHENTICATED_SESSION_TTL;
    }

    fn is_expired(&self) -> bool {
        Instant::now() >= self.expiry
    }
}

struct BufferedRequest {
    /// Path to buffer file.
    data_path: Option<PathBuf>,
    last_receive: Instant,
    size: BufferSize,
}

impl BufferedRequest {
    fn new(size: BufferSize) -> Self {
        BufferedRequest {
            data_path: None,
            last_receive: Instant::now(),
            size,
        }
    }
}

#[derive(Clone)]
pub struct App {
    /// Static private key of the server. Public key is distributed in the client.
    secret_key: Arc<Vec<u8>>,
    state: Arc<Mutex<AppState>>,
    db: SqlitePool,
    last_seen_tx: tokio::sync::mpsc::Sender<(UserId, Timestamp)>,
}

const LAST_SEEN_CHANNEL_CAP: usize = 1024;

struct AppState {
    /// Sessions that are not authenticated. They are expired after `SESSION_TIMEOUT` of not login.
    unauthenticated_sessions: HashMap<SessionId, Session>,
    /// Sessions that are logged in.
    authenticated_sessions: HashMap<SessionId, AuthneticatedSession>,
    /// Per-recipient inbox. Once a buffer is full it will move into here.
    inbox: HashMap<UserId, Vec<ChatMessage>>,
    /// Media is created by users when they send a message that has media.
    /// And it's dropped when the recipient calls `[Request::DropMedia]`.
    /// TODO: per-user storage quota.
    /// TODO: periodic sweep that deletes media entries older than some TTL.
    media: HashMap<MediaId, MediaEntry>,
}

/// Try up to `ID_ALLOC_MAX_ATTEMPTS` random non-zero u64s, returning the first one
/// for which `is_taken` returns false. Used for session, buffer, and media id allocation.
fn allocate_id<F: Fn(u64) -> bool>(is_taken: F) -> Option<u64> {
    for _ in 0..ID_ALLOC_MAX_ATTEMPTS {
        let id: u64 = rand::random();
        if id == 0 {
            continue;
        }
        if !is_taken(id) {
            return Some(id);
        }
    }
    None
}

/// Pack one bit per entry in `flags` bit `i` of byte
/// `i / 8` is set when `flags[i]` is true.
fn pack_new_message_bits(flags: &[bool]) -> Vec<u8> {
    if flags.is_empty() {
        return Vec::new();
    }
    let mut bits = vec![0u8; flags.len().div_ceil(8)];
    for (i, &flag) in flags.iter().enumerate() {
        if flag {
            bits[i / 8] |= 1 << (i % 8);
        }
    }
    bits
}

impl AppState {
    fn user_id_from_session_id(&self, session_id: SessionId) -> Option<UserId> {
        self.authenticated_sessions
            .get(&session_id)
            .map(|s| s.user_id)
    }

    fn authenticated_session_mut(
        &mut self,
        session_id: SessionId,
    ) -> Result<&mut AuthneticatedSession, ErrorCode> {
        self.authenticated_sessions
            .get_mut(&session_id)
            .ok_or_else(|| {
                warn!(session_id, "session does not exist");
                ErrorCode::UnknownSession
            })
    }

    fn allocate_session_id(&self) -> Option<SessionId> {
        allocate_id(|id| {
            self.unauthenticated_sessions.contains_key(&id)
                || self.authenticated_sessions.contains_key(&id)
        })
    }

    fn allocate_buffer_id(&self) -> Option<BufferId> {
        allocate_id(|id| {
            self.authenticated_sessions
                .values()
                .any(|s| s.buffers.contains_key(&id))
        })
    }

    fn allocate_media_id(&self) -> Option<MediaId> {
        allocate_id(|id| self.media.contains_key(&id))
    }

    fn total_inflight_buffers(&self) -> usize {
        self.authenticated_sessions
            .values()
            .map(|s| s.buffers.len())
            .sum()
    }

    fn inflight_buffers_for_user(&self, user_id: UserId) -> usize {
        self.authenticated_sessions
            .values()
            .filter(|s| s.user_id == user_id)
            .map(|s| s.buffers.len())
            .sum()
    }

    fn promote_session(&mut self, session_id: SessionId, user_id: UserId) {
        let Some(session) = self.unauthenticated_sessions.remove(&session_id) else {
            return;
        };
        self.authenticated_sessions
            .insert(session_id, AuthneticatedSession::new(session, user_id));
    }

    fn sweep_unauthenticated_sessions(&mut self) -> usize {
        let before = self.unauthenticated_sessions.len();
        self.unauthenticated_sessions.retain(|_, v| !v.is_expired());
        before - self.unauthenticated_sessions.len()
    }

    fn sweep_authenticated_sessions(&mut self) -> usize {
        let before = self.authenticated_sessions.len();
        self.authenticated_sessions.retain(|_, v| !v.is_expired());
        before - self.authenticated_sessions.len()
    }

    fn sweep_expired_media(&mut self) -> Vec<MediaId> {
        let now = Instant::now();
        let mut expired = Vec::new();
        self.media.retain(|&id, entry| {
            let drop = entry.expiry.is_some_and(|deadline| now >= deadline);
            if drop {
                expired.push(id);
            }
            !drop
        });
        expired
    }

    /// Drain buffers that haven't been touched within `BUFFER_IDLE_TIMEOUT`.
    /// Returns each evicted buffer id along with its on-disk path (if any) so the caller
    /// can remove the file outside the state lock.
    fn sweep_idle_buffers(&mut self) -> Vec<(BufferId, Option<PathBuf>)> {
        let mut drained = Vec::new();
        for session in self.authenticated_sessions.values_mut() {
            session.buffers.retain(|&id, buf| {
                if buf.last_receive.elapsed() > BUFFER_IDLE_TIMEOUT {
                    drained.push((id, buf.data_path.take()));
                    false
                } else {
                    true
                }
            });
        }
        drained
    }
}

fn now_millis() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX_EPOCH")
        .as_millis() as u64
}

fn spawn_last_seen_writer(
    db: SqlitePool,
    mut rx: tokio::sync::mpsc::Receiver<(UserId, Timestamp)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some((user_id, ts)) = rx.recv().await {
            if let Err(e) = sqlx::query("UPDATE users SET last_online = ? WHERE id = ?")
                .bind(ts as i64)
                .bind(user_id as i64)
                .execute(&db)
                .await
            {
                error!(user_id, error = %e, "last_online update failed");
            }
        }
    })
}

impl From<&ChatMessage> for Envelope {
    fn from(msg: &ChatMessage) -> Self {
        match &msg.body {
            MessageBody::Text(content) => Envelope::Text {
                content: content.clone(),
                ts: msg.ts,
            },
            MessageBody::Voice {
                media_id,
                duration_ms,
                size,
            } => Envelope::Voice {
                media_id: *media_id,
                duration_ms: *duration_ms,
                size: *size,
                ts: msg.ts,
            },
            MessageBody::File {
                media_id,
                filename,
                size,
            } => Envelope::File {
                media_id: *media_id,
                filename: filename.clone(),
                size: *size,
                ts: msg.ts,
            },
        }
    }
}

async fn hash_password(password: String) -> Result<String, ErrorCode> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
    })
    .await
    .map_err(|e| {
        error!(error = %e, "argon2 hash join failed");
        ErrorCode::Internal
    })?
    .map_err(|e| {
        error!(error = %e, "argon2 hash failed");
        ErrorCode::Internal
    })
}

async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

impl App {
    pub fn new(db: SqlitePool, key: Vec<u8>) -> Self {
        let (last_seen_tx, last_seen_rx) =
            tokio::sync::mpsc::channel::<(UserId, Timestamp)>(LAST_SEEN_CHANNEL_CAP);
        spawn_last_seen_writer(db.clone(), last_seen_rx);
        App {
            secret_key: Arc::new(key),
            state: Arc::new(Mutex::new(AppState {
                unauthenticated_sessions: Default::default(),
                authenticated_sessions: Default::default(),
                inbox: Default::default(),
                media: Default::default(),
            })),
            db,
            last_seen_tx,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, AppState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get_cached_response(&self, session_id: SessionId, nonce: u64) -> Option<AppResponse> {
        let state = self.lock_state();
        if let Some(s) = state.authenticated_sessions.get(&session_id) {
            return s.session.get_cached_response(nonce);
        }
        if let Some(s) = state.unauthenticated_sessions.get(&session_id) {
            return s.get_cached_response(nonce);
        }
        None
    }

    fn store_cached_response(&self, session_id: SessionId, nonce: u64, bytes: AppResponse) {
        let mut state = self.lock_state();
        if let Some(s) = state.authenticated_sessions.get_mut(&session_id) {
            s.session.insert_cached_response(nonce, bytes);
        } else if let Some(s) = state.unauthenticated_sessions.get_mut(&session_id) {
            s.insert_cached_response(nonce, bytes);
        }
    }

    fn emit_summary(&self) {
        let state = self.lock_state();
        let active_sessions =
            state.unauthenticated_sessions.len() + state.authenticated_sessions.len();
        let active_buffers = state.total_inflight_buffers();
        let cached_response_size: usize = state
            .unauthenticated_sessions
            .values()
            .map(|s| s.response_cache.len())
            .sum::<usize>()
            + state
                .authenticated_sessions
                .values()
                .map(|s| s.session.response_cache.len())
                .sum::<usize>();
        drop(state);
        info!(
            event = "summary",
            active_sessions, active_buffers, cached_response_size, "summary"
        );
    }

    pub fn start_cron_job(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SESSION_SWEEP_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (_unauth_removed, auth_removed, stale_buffers, expired_media) = {
                    let mut state = app.lock_state();
                    (
                        state.sweep_unauthenticated_sessions(),
                        state.sweep_authenticated_sessions(),
                        state.sweep_idle_buffers(),
                        state.sweep_expired_media(),
                    )
                };
                if auth_removed > 0 {
                    info!(auth_removed, "expired authenticated sessions evicted");
                }
                for (buffer_id, path_opt) in stale_buffers {
                    info!(buffer_id, "idle buffer evicted");
                    if let Some(path) = path_opt {
                        let join =
                            tokio::task::spawn_blocking(move || std::fs::remove_file(&path)).await;
                        match join {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Ok(Err(e)) => {
                                warn!(buffer_id, error = %e, "sweep buffer remove failed")
                            }
                            Err(e) => {
                                warn!(buffer_id, error = %e, "sweep buffer remove join failed")
                            }
                        }
                    }
                }
                for media_id in expired_media {
                    info!(media_id, "expired media evicted");
                    let path = media_path(media_id);
                    let join =
                        tokio::task::spawn_blocking(move || std::fs::remove_file(&path)).await;
                    match join {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(Err(e)) => {
                            warn!(media_id, error = %e, "sweep media remove failed")
                        }
                        Err(e) => {
                            warn!(media_id, error = %e, "sweep media remove join failed")
                        }
                    }
                }
                app.emit_summary();
            }
        })
    }

    fn encrypt_response(
        &self,
        session_id: SessionId,
        response: Response,
    ) -> Result<AppResponse, RequestHandlerError> {
        let mut state = self.lock_state();
        let transport = if let Some(s) = state.authenticated_sessions.get_mut(&session_id) {
            &mut s.session.transport
        } else if let Some(s) = state.unauthenticated_sessions.get_mut(&session_id) {
            &mut s.transport
        } else {
            return Err(RequestHandlerError::Internal(
                "session vanished before encrypt".into(),
            ));
        };

        let nonce = transport.sending_nonce();
        let plaintext = bincode::encode_to_vec(&response, config::standard())
            .map_err(|e| RequestHandlerError::Internal(Box::new(e)))?;
        let mut ciphertext = vec![0u8; plaintext.len() + 16];
        let len = transport.write_message(&plaintext, &mut ciphertext)?;
        ciphertext.truncate(len);
        bincode::encode_to_vec(&EncryptedResponse { nonce, ciphertext }, config::standard())
            .map_err(|e| RequestHandlerError::Internal(Box::new(e)))
    }
}

fn servfail_message(req: &Message) -> Message {
    let mut m = Message::response(req.metadata.id, req.metadata.op_code);
    m.metadata.authoritative = true;
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.recursion_available = false;
    m.metadata.response_code = ResponseCode::ServFail;
    if let Some(q) = req.queries.first() {
        m.add_query(q.clone());
    }
    m
}

#[derive(Debug)]
enum RequestHandlerError {
    /// Server-side error. Surfaced to the client as DNS SERVFAIL.
    Internal(Box<dyn Error + Send + Sync>),
    /// The client's noise handshake message could not be processed. The server
    /// returns a plaintext `UnknownSession` envelope so the client knows to
    /// retry the handshake from scratch.
    InvalidClientHandshake(snow::Error),
}

impl std::fmt::Display for RequestHandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestHandlerError::Internal(err) => write!(f, "internal error: {err}"),
            RequestHandlerError::InvalidClientHandshake(err) => {
                write!(f, "invalid client handshake: {err}")
            }
        }
    }
}

impl From<snow::Error> for RequestHandlerError {
    fn from(err: snow::Error) -> Self {
        RequestHandlerError::Internal(Box::new(err))
    }
}

pub struct RequestHandler {
    app: Arc<App>,
    request: Request,
    dns_message: Message,
    ip: std::net::SocketAddr,
}

impl RequestHandler {
    pub fn new(
        app: Arc<App>,
        request: Request,
        dns_message: Message,
        ip: std::net::SocketAddr,
    ) -> Self {
        Self {
            app,
            request,
            dns_message,
            ip,
        }
    }

    pub(crate) async fn handle(self) -> Message {
        if is_handshake(self.request.session_id) {
            return match self.handshake_initiate(&self.request.payload).await {
                Ok(noise_ee) => Self::create_message(&self.dns_message, noise_ee),
                Err(RequestHandlerError::InvalidClientHandshake(err)) => {
                    warn!(error = ?err, "handshake failed noise error");
                    return self.unknown_session();
                }
                Err(RequestHandlerError::Internal(err)) => {
                    error!(error = %err, "handshake failed internal error");
                    return self.unknown_session();
                }
            };
        }

        let session_id = self.request.session_id;
        let nonce = self.request.nonce;

        if let Some(cached) = self.app.get_cached_response(session_id, nonce) {
            Span::current().record(FIELD_CACHED, true);
            info!(session_id, nonce, "serving cached response");
            return Self::create_message(&self.dns_message, cached);
        }

        let response = match self.process_request_body().await {
            Ok(response) => response,
            Err(ErrorCode::UnknownSession) => {
                warn!("Unknown session");
                return self.unknown_session();
            }
            Err(code) => {
                record_error(&code);
                Response::Error(code)
            }
        };

        let encrypted = match self.app.encrypt_response(session_id, response) {
            Ok(encrypted) => encrypted,
            Err(e) => {
                error!(error = %e, "cannot encrypt response");
                return servfail_message(&self.dns_message);
            }
        };
        self.app
            .store_cached_response(session_id, nonce, encrypted.clone());

        Self::create_message(&self.dns_message, encrypted)
    }

    fn unknown_session(&self) -> Message {
        let resp = bincode::encode_to_vec(
            Response::Error(ErrorCode::UnknownSession),
            config::standard(),
        )
        .expect("encoding a unit-variant Response cannot fail");
        Self::create_message(&self.dns_message, resp)
    }

    fn create_message(dns_message: &Message, input_buffer: AppResponse) -> Message {
        let req = dns_message;
        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.metadata.authoritative = true;
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = false;
        resp.metadata.response_code = ResponseCode::NoError;
        let Some(q) = req.queries.first() else {
            return resp;
        };
        resp.add_query(q.clone());
        match q.query_type() {
            hickory_proto::rr::RecordType::AAAA => {
                let Ok(len) = u16::try_from(input_buffer.len()) else {
                    error!(
                        response_len = input_buffer.len(),
                        "AAAA response exceeds u16 length prefix"
                    );
                    return servfail_message(dns_message);
                };

                let required_aaaa_labels_count = Self::aaaa_records_required(&input_buffer);
                if required_aaaa_labels_count > MAX_USED_AAAA {
                    error!(
                        "response requires more than {MAX_USED_AAAA} to be encoded, requires {required_aaaa_labels_count}"
                    );
                    return servfail_message(dns_message);
                }
                let padded_required_size = required_aaaa_labels_count * 16;
                let mut output_buffer = vec![0u8; padded_required_size];
                let answer_count = required_aaaa_labels_count as u8;

                let mut output_buffer_cursor = 0;
                let mut input_buffer_cursor = 0;

                for answer_order in 0..answer_count {
                    let mut remaining_len = AAAA_BYTES;

                    output_buffer[output_buffer_cursor] = answer_order;
                    output_buffer_cursor += 1;
                    remaining_len -= 1;

                    if answer_order == 0 {
                        output_buffer[output_buffer_cursor..output_buffer_cursor + 2]
                            .copy_from_slice(&len.to_be_bytes());
                        output_buffer_cursor += 2;
                        remaining_len -= 2;
                    }

                    let take = remaining_len.min(input_buffer.len() - input_buffer_cursor);
                    output_buffer[output_buffer_cursor..output_buffer_cursor + take]
                        .copy_from_slice(
                            &input_buffer[input_buffer_cursor..input_buffer_cursor + take],
                        );
                    input_buffer_cursor += take;
                    output_buffer_cursor += take
                }

                for chunk in output_buffer.chunks_exact(16) {
                    let arr: [u8; 16] = chunk.try_into().expect("chunk is 16 bytes");
                    let ip = std::net::Ipv6Addr::from(arr);
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        DNS_RESULTS_TTL,
                        RData::AAAA(rdata::AAAA::from(ip)),
                    ));
                }
            }
            hickory_proto::rr::RecordType::TXT => {
                let txt = base36_encode(&input_buffer);
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    DNS_RESULTS_TTL,
                    RData::TXT(rdata::TXT::new(vec![txt])),
                ));
            }
            other => {
                error!(qtype = ?other, "unsupported query type for app response");
                resp.metadata.response_code = ResponseCode::ServFail;
            }
        }
        resp
    }

    /// How many AAAA Records needed to fit this data into answers section
    fn aaaa_records_required(input_buffer: &[u8]) -> usize {
        let required_size = input_buffer.len() + AAAA_LENGTH_INDICATOR;

        required_size.div_ceil(USABLE_AAAA_BYTES)
    }

    fn fits_in_response<E>(&self, response: E) -> Result<bool, bincode::error::EncodeError>
    where
        E: bincode::Encode,
    {
        let plaintext = bincode::encode_to_vec(response, config::standard())?;
        let envelope = EncryptedResponse {
            nonce: self.request.nonce,
            ciphertext: vec![0u8; plaintext.len() + 16],
        };
        let Some(q) = self.dns_message.queries.first() else {
            error!("Dns Request does not have any query.");
            return Ok(false);
        };
        let b = bincode::encode_to_vec(envelope, config::standard())?;
        Ok(Self::bytes_fit_in_answer(q, &b))
    }

    fn bytes_fit_in_answer(q: &Query, b: &Vec<u8>) -> bool {
        match q.query_type() {
            hickory_proto::rr::RecordType::TXT => {
                base36_encode(b).len() <= TXT_BYTES * MAX_USED_TXT
            }
            hickory_proto::rr::RecordType::AAAA => Self::aaaa_records_required(b) <= MAX_USED_AAAA,
            _ => false,
        }
    }

    async fn handshake_initiate(&self, noise_e: &[u8]) -> Result<AppResponse, RequestHandlerError> {
        Span::current().record(FIELD_REQUEST_KIND, KIND_HANDSHAKE);
        let params: NoiseParams = NOISE_PATTERN.parse()?;

        let mut responder = Builder::new(params)
            .local_private_key(&self.app.secret_key)
            .and_then(|b| b.prologue(NOISE_PROLOGUE))
            .and_then(|b| b.build_responder())?;

        // Output buffer for the unencrypted handshake payload. Noise_NK's first
        // message decodes to an empty payload, so 256 bytes is ample.
        let mut buf = [0u8; 256];
        responder
            .read_message(noise_e, &mut buf)
            .map_err(RequestHandlerError::InvalidClientHandshake)?;

        let session_id = {
            let state = self.app.lock_state();

            state.allocate_session_id().ok_or_else(|| {
                RequestHandlerError::Internal("session id allocation exhausted".into())
            })?
        };

        let body = Response::Handshake(HandshakeResponse { session_id });
        let encoded = bincode::encode_to_vec(body, config::standard())
            .map_err(|e| RequestHandlerError::Internal(Box::new(e)))?;
        let resp_len = responder.write_message(&encoded, &mut buf)?;
        let transport = responder.into_transport_mode()?;

        {
            let mut state = self.app.lock_state();
            state
                .unauthenticated_sessions
                .insert(session_id, Session::new(transport));
        }

        Ok(buf[..resp_len].to_vec())
    }

    async fn process_request_body(&self) -> Result<Response, ErrorCode> {
        let req = &self.request;
        let addr = self.ip.ip();
        let session_id = req.session_id;

        let (body, user_id_opt) = {
            let mut state = self.app.lock_state();
            let user_id_opt = state.user_id_from_session_id(session_id);

            let session = if let Some(s) = state.authenticated_sessions.get_mut(&session_id) {
                s.touch();
                &mut s.session
            } else if let Some(s) = state.unauthenticated_sessions.get_mut(&session_id) {
                s
            } else {
                return Err(ErrorCode::UnknownSession);
            };

            if !session.verify_nonce(req.nonce) {
                warn!(session_id, nonce = req.nonce, "replay or stale nonce");
                return Err(ErrorCode::UnknownSession);
            }
            session.transport.set_receiving_nonce(req.nonce);

            let mut payload = [0u8; MAX_REQUEST_LEN];
            let len = match session.transport.read_message(&req.payload, &mut payload) {
                Ok(len) => len,
                Err(e) => {
                    error!(session_id, error = ?e, "noise read failed");
                    return Err(ErrorCode::Unauthenticated);
                }
            };
            session.mark_nonce(req.nonce);
            let body = match bincode::decode_from_slice::<RequestBody, _>(
                &payload[..len],
                noise_body_decoder_config(),
            ) {
                Ok((body, _size)) => {
                    let span = Span::current();
                    span.record(FIELD_REQUEST_KIND, short_request(&body));
                    span.record(FIELD_SESSION_ID, session_id);
                    body
                }
                Err(e) => {
                    error!(session_id, error = ?e, "decode RequestBody failed");
                    return Err(ErrorCode::InvalidArgument);
                }
            };

            (body, user_id_opt)
        };

        if let Some(uid) = user_id_opt {
            let _ = self.app.last_seen_tx.try_send((uid, now_millis()));
        }

        match body {
            RequestBody::SignIn(req) => self
                .sign_in_session(addr, session_id, user_id_opt, req)
                .await
                .map(Response::SignIn),
            RequestBody::Signup(req) => self
                .signup_session(addr, session_id, user_id_opt, req)
                .await
                .map(Response::SignedUp),
            RequestBody::SendTextMessage(req) => self
                .send_text(user_id_opt, req)
                .await
                .map(Response::SendTextMessage),
            RequestBody::SendVoiceMessage(req) => self
                .send_voice(user_id_opt, req)
                .await
                .map(Response::SendVoiceMessage),
            RequestBody::SendFileMessage(req) => self
                .send_file(user_id_opt, req)
                .await
                .map(Response::SendFileMessage),
            // TODO: Messages have at least once delivery it might be dropped and we mark them as
            // read.
            RequestBody::GetMessages(req) => self
                .get_messages(user_id_opt, req)
                .await
                .map(Response::GetChatMessages),
            RequestBody::CreateBuffer(req) => self
                .create_buffer(session_id, user_id_opt, req)
                .map(Response::CreateBuffer),
            RequestBody::WriteBuffer(req) => self
                .write_buffer(session_id, user_id_opt, req)
                .await
                .map(Response::WriteBuffer),
            RequestBody::ReadBuffer(req) => self
                .read_buffer(session_id, user_id_opt, req)
                .await
                .map(Response::ReadBuffer),
            RequestBody::SubmitBuffer(req) => {
                user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
                self.submit_buffer(addr, session_id, user_id_opt, req)
                    .await
                    .map(Response::SubmitBuffer)
            }
            RequestBody::DropBuffer(req) => self
                .drop_buffer(session_id, user_id_opt, req)
                .await
                .map(Response::DropBuffer),
            RequestBody::ReadMedia(req) => self
                .read_media(user_id_opt, req)
                .await
                .map(Response::ReadMedia),
            RequestBody::DropMedia(req) => self
                .drop_media(user_id_opt, req)
                .await
                .map(Response::DropMedia),
            RequestBody::GetContacts(req) => {
                let me = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
                self.get_contacts(me, req.after)
                    .await
                    .map(Response::GetContacts)
            }
            RequestBody::GetContacts2(req) => {
                let me = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
                self.get_contacts2(me, req.after)
                    .await
                    .map(Response::GetContacts2)
            }
        }
    }

    async fn handle_buffered_request(
        &self,
        user_id_opt: Option<UserId>,
        body: RequestBody,
    ) -> Result<Response, ErrorCode> {
        match body {
            RequestBody::SendTextMessage(req) => self
                .send_text(user_id_opt, req)
                .await
                .map(Response::SendTextMessage),
            RequestBody::SendVoiceMessage(req) => self
                .send_voice(user_id_opt, req)
                .await
                .map(Response::SendVoiceMessage),
            RequestBody::SendFileMessage(req) => self
                .send_file(user_id_opt, req)
                .await
                .map(Response::SendFileMessage),
            RequestBody::GetMessages(req) => self
                .get_messages(user_id_opt, req)
                .await
                .map(Response::GetChatMessages),
            _ => {
                warn!("buffered request rejected: unsupported variant");
                Err(ErrorCode::InvalidArgument)
            }
        }
    }

    async fn sign_in_session(
        &self,
        addr: IpAddr,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        mut req: SignInRequest,
    ) -> Result<SignInResponse, ErrorCode> {
        if user_id_opt.is_some() {
            return Err(ErrorCode::Internal);
        }
        req.username = req.username.to_lowercase();
        info!(%addr, username = %req.username, "sign in attempt");
        let uid = self.sign_in(req).await?;
        self.app.lock_state().promote_session(session_id, uid);
        Ok(SignInResponse {})
    }

    async fn signup_session(
        &self,
        addr: IpAddr,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: SignupRequest,
    ) -> Result<SignupResponse, ErrorCode> {
        if user_id_opt.is_some() {
            return Err(ErrorCode::Internal);
        }
        info!(%addr, username = %req.username, "signup");
        let uid = self.signup(req).await?;
        self.app.lock_state().promote_session(session_id, uid);
        Ok(SignupResponse {})
    }

    async fn send_text(
        &self,
        user_id_opt: Option<UserId>,
        req: SendTextMessageRequest,
    ) -> Result<SendMessageResponse, ErrorCode> {
        let uid = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        self.send_text_message(uid, req).await?;
        Ok(SendMessageResponse {})
    }

    async fn send_voice(
        &self,
        user_id_opt: Option<UserId>,
        req: SendVoiceMessageRequest,
    ) -> Result<SendMessageResponse, ErrorCode> {
        let uid = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        self.send_voice_message(uid, req).await?;
        Ok(SendMessageResponse {})
    }

    async fn send_file(
        &self,
        user_id_opt: Option<UserId>,
        req: SendFileMessageRequest,
    ) -> Result<SendMessageResponse, ErrorCode> {
        let uid = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        self.send_file_message(uid, req).await?;
        Ok(SendMessageResponse {})
    }

    async fn get_messages(
        &self,
        user_id_opt: Option<UserId>,
        req: GetChatRequest,
    ) -> Result<GetChatResponse, ErrorCode> {
        let uid = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        self.get_chat_messages(uid, req).await
    }

    fn create_buffer(
        &self,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: CreateBufferRequest,
    ) -> Result<CreateBufferResponse, ErrorCode> {
        let uid = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        if req.size < MIN_BUFFER_SIZE || req.size > MAX_BUFFER_SIZE {
            warn!(
                size = req.size,
                min = MIN_BUFFER_SIZE,
                max = MAX_BUFFER_SIZE,
                "buffer size out of bounds"
            );
            return Err(ErrorCode::InvalidArgument);
        }
        let mut state = self.app.lock_state();
        let per_user = state.inflight_buffers_for_user(uid);
        if per_user >= MAX_INFLIGHT_BUFFERS_PER_USER {
            warn!(
                user_id = uid,
                inflight = per_user,
                max = MAX_INFLIGHT_BUFFERS_PER_USER,
                "per-user buffer cap reached"
            );
            return Err(ErrorCode::BufferLimitReached);
        }
        let inflight = state.total_inflight_buffers();
        if inflight >= MAX_INFLIGHT_BUFFERS {
            warn!(
                inflight,
                max = MAX_INFLIGHT_BUFFERS,
                "buffer inflight cap reached"
            );
            return Err(ErrorCode::BufferLimitReached);
        }
        let buffer_id = state.allocate_buffer_id().ok_or_else(|| {
            error!("buffer id allocation exhausted");
            ErrorCode::Internal
        })?;
        let session = state.authenticated_session_mut(session_id)?;
        session
            .buffers
            .insert(buffer_id, BufferedRequest::new(req.size));
        drop(state);
        info!(
            user_id = uid,
            session_id,
            buffer_id,
            size = req.size,
            "create_buffer"
        );
        Ok(CreateBufferResponse { buffer_id })
    }

    async fn write_buffer(
        &self,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: WriteBufferRequest,
    ) -> Result<WriteBufferResponse, ErrorCode> {
        user_id_opt.ok_or(ErrorCode::Unauthenticated)?;

        let buffer_id = req.buffer_id;
        let offset = req.offset as u64;
        let data_len = req.data.len();

        let (path, data) = {
            // One of the first writers is going to create the file
            let mut state = self.app.lock_state();
            let session = state.authenticated_session_mut(session_id)?;
            let buffer = session.buffers.get_mut(&buffer_id).ok_or_else(|| {
                warn!(buffer_id, "buffer not found");
                ErrorCode::NotFound
            })?;

            let in_bounds = offset
                .checked_add(data_len as u64)
                .is_some_and(|end| end <= buffer.size as u64);
            if !in_bounds {
                warn!(buffer_id, offset, len = data_len, "buffer write OOB");
                return Err(ErrorCode::BufferOutOfBounds);
            }

            let path = buffer
                .data_path
                .get_or_insert_with(|| PathBuf::from(BUFFERS_DIR).join(buffer_id.to_string()))
                .clone();
            (path, req.data)
        };

        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)?;
            file.write_all_at(&data, offset)
        })
        .await
        .map_err(|e| {
            error!(buffer_id, error = %e, "buffer write join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(buffer_id, error = %e, "buffer write failed");
            ErrorCode::Internal
        })?;

        let written_through = {
            let mut state = self.app.lock_state();
            let mut written_through = 0u32;
            if let Some(session) = state.authenticated_sessions.get_mut(&session_id)
                && let Some(buffer) = session.buffers.get_mut(&buffer_id)
            {
                buffer.last_receive = Instant::now();
                let end = (offset as u32).saturating_add(data_len as u32);
                written_through = end.min(buffer.size);
            }
            written_through
        };
        info!(
            session_id,
            buffer_id,
            offset,
            len = data_len,
            written_through,
            "write_buffer"
        );

        Ok(WriteBufferResponse {})
    }

    async fn read_buffer(
        &self,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: ReadBufferRequest,
    ) -> Result<ReadBufferResponse, ErrorCode> {
        user_id_opt.ok_or(ErrorCode::Unauthenticated)?;

        let buffer_id = req.buffer_id;
        let req_offset = req.offset;
        let req_len = req.len;

        let (path_opt, effective_len) = {
            let mut state = self.app.lock_state();
            let session = state.authenticated_session_mut(session_id)?;
            let buffer = session.buffers.get_mut(&buffer_id).ok_or_else(|| {
                warn!(buffer_id, "buffer not found");
                ErrorCode::NotFound
            })?;
            if req_offset > buffer.size {
                warn!(
                    buffer_id,
                    offset = req_offset,
                    len = req_len,
                    "buffer read OOB"
                );
                return Err(ErrorCode::BufferOutOfBounds);
            }
            buffer.last_receive = Instant::now();
            let effective_len = req_len.min(buffer.size - req_offset) as usize;
            (buffer.data_path.clone(), effective_len)
        };

        let path = path_opt.ok_or_else(|| {
            warn!(buffer_id, "buffer never written");
            ErrorCode::NotFound
        })?;
        let base = req_offset as u64;
        let data = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
            let file = std::fs::OpenOptions::new().read(true).open(&path)?;
            let mut data = vec![0u8; effective_len];
            let mut filled = 0;
            while filled < data.len() {
                let n = file.read_at(&mut data[filled..], base + filled as u64)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            Ok(data)
        })
        .await
        .map_err(|e| {
            error!(buffer_id, error = %e, "buffer read join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(buffer_id, error = %e, "buffer read failed");
            ErrorCode::Internal
        })?;
        Ok(ReadBufferResponse { data })
    }

    async fn submit_buffer(
        &self,
        _addr: IpAddr,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: SubmitBufferRequest,
    ) -> Result<SubmitBufferResponse, ErrorCode> {
        let buffer_id = req.buffer_id;

        let buffer = {
            let mut state = self.app.lock_state();
            let session = state.authenticated_session_mut(session_id)?;
            session.buffers.remove(&buffer_id).ok_or_else(|| {
                warn!(buffer_id, "buffer not found");
                ErrorCode::NotFound
            })?
        };

        let path = buffer.data_path.ok_or_else(|| {
            warn!(buffer_id, "buffer never written");
            ErrorCode::NotFound
        })?;
        let size = buffer.size as usize;
        info!(session_id, buffer_id, size, "submit_buffer: dispatching");

        let result = self
            .submit_buffer_inner(user_id_opt, path.clone(), size)
            .await;
        match &result {
            Ok(resp) => info!(session_id, buffer_id, "submit_buffer: ok ({resp})"),
            Err(e) => warn!(session_id, buffer_id, error = ?e, "submit_buffer: error"),
        }

        async move {
            let join = tokio::task::spawn_blocking(move || std::fs::remove_file(&path)).await;
            match join {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Err(e)) => warn!(buffer_id, error = %e, "remove buffer file failed"),
                Err(e) => warn!(buffer_id, error = %e, "remove buffer join failed"),
            }
        }
        .await;

        let inner = result?;
        Ok(SubmitBufferResponse {
            inner: Box::new(inner),
        })
    }

    async fn submit_buffer_inner(
        &self,
        user_id_opt: Option<UserId>,
        path: PathBuf,
        size: usize,
    ) -> Result<Response, ErrorCode> {
        let bytes = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
            let file = std::fs::OpenOptions::new().read(true).open(&path)?;
            let mut data = vec![0u8; size];
            let mut filled = 0;
            while filled < data.len() {
                let n = file.read_at(&mut data[filled..], filled as u64)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            data.truncate(filled);
            Ok(data)
        })
        .await
        .map_err(|e| {
            error!(error = %e, "submit_buffer read join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(error = %e, "submit_buffer read failed");
            ErrorCode::Internal
        })?;

        let (inner, _) =
            bincode::decode_from_slice::<RequestBody, _>(&bytes, buffered_body_decoder_config())
                .map_err(|e| {
                    warn!(error = ?e, "submit_buffer: decode RequestBody failed");
                    ErrorCode::InvalidArgument
                })?;

        Box::pin(self.handle_buffered_request(user_id_opt, inner)).await
    }

    async fn drop_buffer(
        &self,
        session_id: SessionId,
        user_id_opt: Option<UserId>,
        req: DropBufferRequest,
    ) -> Result<DropBufferResponse, ErrorCode> {
        user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        let buffer_id = req.buffer_id;

        let removed = {
            let mut state = self.app.lock_state();
            let session = state.authenticated_session_mut(session_id)?;
            session.buffers.remove(&buffer_id).ok_or_else(|| {
                warn!(buffer_id, "drop_buffer: not found");
                ErrorCode::NotFound
            })?
        };

        if let Some(path) = removed.data_path {
            let join = tokio::task::spawn_blocking(move || std::fs::remove_file(&path)).await;
            match join {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Err(e)) => warn!(buffer_id, error = %e, "drop_buffer remove failed"),
                Err(e) => warn!(buffer_id, error = %e, "drop_buffer remove join failed"),
            }
        }
        info!(session_id, buffer_id, "drop_buffer: ok");
        Ok(DropBufferResponse {})
    }

    async fn read_media(
        &self,
        user_id_opt: Option<UserId>,
        req: ReadMediaRequest,
    ) -> Result<ReadMediaResponse, ErrorCode> {
        let user_id = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        let media_id = req.media_id;
        let req_offset = req.offset;
        let req_len = req.len;

        let size = self.authorize_media(media_id, user_id)? as usize;
        if req_offset > size {
            warn!(
                media_id,
                offset = req_offset,
                len = req_len,
                "read_media OOB"
            );
            return Err(ErrorCode::BufferOutOfBounds);
        }
        let effective_len = req_len.min(size - req_offset);

        let path = media_path(media_id);
        let base = req_offset as u64;
        let data = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
            let file = std::fs::OpenOptions::new().read(true).open(&path)?;
            let mut data = vec![0u8; effective_len];
            let mut filled = 0;
            while filled < data.len() {
                let n = file.read_at(&mut data[filled..], base + filled as u64)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            Ok(data)
        })
        .await
        .map_err(|e| {
            error!(media_id, error = %e, "media read join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(media_id, error = %e, "media read failed");
            ErrorCode::Internal
        })?;
        Ok(ReadMediaResponse { data })
    }

    async fn drop_media(
        &self,
        user_id_opt: Option<UserId>,
        req: DropMediaRequest,
    ) -> Result<DropMediaResponse, ErrorCode> {
        let user_id = user_id_opt.ok_or(ErrorCode::Unauthenticated)?;
        let media_id = req.media_id;
        // Authorize, then atomically remove from the registry under the same lock.
        let removed = {
            let mut state = self.app.lock_state();
            let entry = state.media.get(&media_id).ok_or_else(|| {
                warn!(media_id, user_id, "drop_media: not found");
                ErrorCode::NotFound
            })?;
            if entry.recipient != user_id {
                warn!(
                    media_id,
                    user_id,
                    recipient = entry.recipient,
                    "non-recipient attempted to drop media; returning NotFound"
                );
                return Err(ErrorCode::NotFound);
            }
            state.media.remove(&media_id);
            true
        };
        debug_assert!(removed);

        let path = media_path(media_id);
        let join = tokio::task::spawn_blocking(move || std::fs::remove_file(&path)).await;
        match join {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(Err(e)) => warn!(media_id, error = %e, "remove media file failed"),
            Err(e) => warn!(media_id, error = %e, "remove media join failed"),
        }
        Ok(DropMediaResponse {})
    }

    async fn get_contacts(
        &self,
        me: UserId,
        after: Option<UserName>,
    ) -> Result<GetContactsResponse, ErrorCode> {
        let after_val: String = after.unwrap_or_default();
        let rows = sqlx::query(
            "SELECT u.username AS username
             FROM contacts c
             JOIN users u ON u.id = CASE
                 WHEN c.user_a_id = ? THEN c.user_b_id ELSE c.user_a_id
             END
             WHERE (c.user_a_id = ? OR c.user_b_id = ?) AND u.username > ?
             ORDER BY u.username ASC",
        )
        .bind(me as i64)
        .bind(me as i64)
        .bind(me as i64)
        .bind(&after_val)
        .fetch_all(&self.app.db)
        .await
        .map_err(|e| {
            error!(error = %e, "get_contacts query failed");
            ErrorCode::Internal
        })?;

        let mut contacts: Vec<UserName> = Vec::new();
        let mut cursor: Option<UserName> = None;
        for row in rows {
            let username: String = row.get("username");
            contacts.push(username);
            let probe = Response::GetContacts(GetContactsResponse {
                contacts: contacts.clone(),
                cursor: contacts.last().cloned(),
            });
            let fits = self.fits_in_response(&probe).map_err(|e| {
                error!(error = %e, "fits_in_response encode failed");
                ErrorCode::Internal
            })?;
            if !fits {
                let popped = contacts.pop();
                cursor = contacts.last().cloned().or(popped);
                break;
            }
        }
        Ok(GetContactsResponse { contacts, cursor })
    }

    /// Newer contacts endpoint that includes a packed bitmap flagging which
    /// contacts in the page have unread messages waiting. Bit `i` (LSB-first)
    /// of `new_message_bits[i / 8]` is set when `contacts[i]` has unread mail
    /// in the caller's inbox.
    async fn get_contacts2(
        &self,
        me: UserId,
        after: Option<UserName>,
    ) -> Result<GetContactsResponse2, ErrorCode> {
        let after_val: String = after.unwrap_or_default();
        let rows = sqlx::query(
            "SELECT u.id AS id, u.username AS username
             FROM contacts c
             JOIN users u ON u.id = CASE
                 WHEN c.user_a_id = ? THEN c.user_b_id ELSE c.user_a_id
             END
             WHERE (c.user_a_id = ? OR c.user_b_id = ?) AND u.username > ?
             ORDER BY u.username ASC",
        )
        .bind(me as i64)
        .bind(me as i64)
        .bind(me as i64)
        .bind(&after_val)
        .fetch_all(&self.app.db)
        .await
        .map_err(|e| {
            error!(error = %e, "get_contacts2 query failed");
            ErrorCode::Internal
        })?;

        let unread_senders: std::collections::HashSet<UserId> = {
            let state = self.app.lock_state();
            state
                .inbox
                .get(&me)
                .map(|inbox| inbox.iter().filter(|m| !m.read).map(|m| m.sender).collect())
                .unwrap_or_default()
        };

        let mut contacts: Vec<UserName> = Vec::new();
        let mut unread_flags: Vec<bool> = Vec::new();
        for row in rows {
            let id = row.get::<i64, _>("id") as UserId;
            let username: String = row.get("username");
            unread_flags.push(unread_senders.contains(&id));
            contacts.push(username);
        }

        let mut has_more = false;
        let mut response = GetContactsResponse2 {
            contacts,
            has_more,
            new_message_bits: pack_new_message_bits(&unread_flags),
        };
        while !response.contacts.is_empty() {
            let fits = self
                .fits_in_response(Response::GetContacts2(GetContactsResponse2 {
                    contacts: response.contacts.clone(),
                    has_more: response.has_more,
                    new_message_bits: response.new_message_bits.clone(),
                }))
                .map_err(|e| {
                    error!(error = %e, "fits_in_response encode failed");
                    ErrorCode::Internal
                })?;
            if fits {
                break;
            }
            response.contacts.pop();
            unread_flags.pop();
            response.new_message_bits = pack_new_message_bits(&unread_flags);
            has_more = true;
            response.has_more = has_more;
        }
        Ok(response)
    }

    fn authorize_media(&self, media_id: MediaId, user_id: UserId) -> Result<BufferSize, ErrorCode> {
        let mut state = self.app.lock_state();
        let entry = state.media.get_mut(&media_id).ok_or_else(|| {
            warn!(media_id, user_id, "media not found");
            ErrorCode::NotFound
        })?;
        if entry.recipient != user_id {
            warn!(
                media_id,
                user_id,
                recipient = entry.recipient,
                "non-recipient attempted to access media; returning NotFound \
                 to avoid leaking existence"
            );
            return Err(ErrorCode::NotFound);
        }
        if entry.delivered {
            entry.expiry = Some(Instant::now() + MEDIA_EXPIRY);
        }
        Ok(entry.size)
    }

    async fn signup(&self, mut req: SignupRequest) -> Result<UserId, ErrorCode> {
        if !req.check_pow(POW_BYTES) {
            warn!("signup rejected: proof-of-work not satisfied");
            return Err(ErrorCode::ChallengeFailed);
        }
        req.validate()?;
        req.username = req.username.to_lowercase();
        let hash = hash_password(req.password).await?;
        let now = now_millis() as i64;
        let result = sqlx::query(
            "INSERT INTO users (username, password_hash, created_at, last_online) VALUES (?, ?, ?, ?)",
        )
        .bind(&req.username)
        .bind(&hash)
        .bind(now)
        .bind(now)
        .execute(&self.app.db)
        .await;

        match result {
            Ok(r) => {
                let id = r.last_insert_rowid() as UserId;
                self.app.lock_state().inbox.entry(id).or_default();
                Ok(id)
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                Err(ErrorCode::UsernameTaken)
            }
            Err(e) => {
                error!(error = %e, "signup db insert failed");
                Err(ErrorCode::Internal)
            }
        }
    }

    async fn sign_in(&self, mut req: SignInRequest) -> Result<UserId, ErrorCode> {
        req.username = req.username.to_lowercase();
        let row = sqlx::query("SELECT id, password_hash FROM users WHERE username = ?")
            .bind(&req.username)
            .fetch_optional(&self.app.db)
            .await;

        let (id, password_hash) = match row {
            Ok(Some(row)) => {
                let id: i64 = row.get("id");
                let password_hash: String = row.get("password_hash");
                (Some(id), password_hash)
            }
            _ => (None, "".to_string()),
        };

        let password_ok = verify_password(req.password, password_hash).await;

        let id = id
            .filter(|_| password_ok)
            .ok_or(ErrorCode::BadCredentials)?;

        let _ = sqlx::query("UPDATE users SET last_online = ? WHERE id = ?")
            .bind(now_millis() as i64)
            .bind(id)
            .execute(&self.app.db)
            .await;
        Ok(id as UserId)
    }

    async fn get_user_id(&self, username: &str) -> Result<UserId, ErrorCode> {
        let row = sqlx::query("SELECT id FROM users WHERE username = ?")
            .bind(username.to_lowercase())
            .fetch_optional(&self.app.db)
            .await;

        match row {
            Ok(Some(row)) => Ok(row.get::<i64, _>("id") as UserId),
            Ok(None) => Err(ErrorCode::UserNotFound),
            Err(e) => {
                error!(error = %e, "user id lookup failed");
                Err(ErrorCode::Internal)
            }
        }
    }

    /// Record that two users have interacted. Best-effort: a failure here is
    /// logged but does not block the caller. Self-pairs are skipped.
    async fn record_contact(&self, a: UserId, b: UserId) {
        if a == b {
            return;
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        if let Err(e) =
            sqlx::query("INSERT OR IGNORE INTO contacts (user_a_id, user_b_id) VALUES (?, ?)")
                .bind(lo as i64)
                .bind(hi as i64)
                .execute(&self.app.db)
                .await
        {
            error!(error = %e, a, b, "record_contact failed (best-effort)");
        }
    }

    async fn send_text_message(
        &self,
        sender: UserId,
        req: SendTextMessageRequest,
    ) -> Result<(), ErrorCode> {
        let recipient = self.get_user_id(&req.to).await?;
        self.record_contact(sender, recipient).await;
        let ts = now_millis();
        self.app
            .lock_state()
            .inbox
            .entry(recipient)
            .or_default()
            .push(ChatMessage {
                sender,
                ts,
                read: false,
                body: MessageBody::Text(req.content),
            });
        Ok(())
    }

    async fn send_voice_message(
        &self,
        sender: UserId,
        req: SendVoiceMessageRequest,
    ) -> Result<(), ErrorCode> {
        let recipient = self.get_user_id(&req.to).await?;
        self.record_contact(sender, recipient).await;
        let size: BufferSize = req.audio.len().try_into().map_err(|_| {
            warn!(
                len = req.audio.len(),
                "voice payload too large for BufferSize"
            );
            ErrorCode::InvalidArgument
        })?;
        if size > MAX_BUFFER_SIZE {
            warn!(size, max = MAX_BUFFER_SIZE, "voice payload over cap");
            return Err(ErrorCode::InvalidArgument);
        }

        let media_id = self.app.lock_state().allocate_media_id().ok_or_else(|| {
            error!("media id allocation exhausted");
            ErrorCode::Internal
        })?;
        let path = media_path(media_id);
        let audio = req.audio;
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?;
            file.write_all_at(&audio, 0)
        })
        .await
        .map_err(|e| {
            error!(media_id, error = %e, "voice write join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(media_id, error = %e, "voice write failed");
            ErrorCode::Internal
        })?;

        let ts = now_millis();
        let mut state = self.app.lock_state();
        state.media.insert(
            media_id,
            MediaEntry {
                recipient,
                size,
                delivered: false,
                expiry: None,
            },
        );
        state.inbox.entry(recipient).or_default().push(ChatMessage {
            sender,
            ts,
            read: false,
            body: MessageBody::Voice {
                media_id,
                duration_ms: req.duration_ms,
                size,
            },
        });
        Ok(())
    }

    async fn send_file_message(
        &self,
        sender: UserId,
        req: SendFileMessageRequest,
    ) -> Result<(), ErrorCode> {
        let recipient = self.get_user_id(&req.to).await?;
        self.record_contact(sender, recipient).await;
        let size: BufferSize = req.data.len().try_into().map_err(|_| {
            warn!(
                len = req.data.len(),
                "file payload too large for BufferSize"
            );
            ErrorCode::InvalidArgument
        })?;
        if size > MAX_BUFFER_SIZE {
            warn!(size, max = MAX_BUFFER_SIZE, "file payload over cap");
            return Err(ErrorCode::InvalidArgument);
        }

        let media_id = self.app.lock_state().allocate_media_id().ok_or_else(|| {
            error!("media id allocation exhausted");
            ErrorCode::Internal
        })?;
        let path = media_path(media_id);
        let data = req.data;
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?;
            file.write_all_at(&data, 0)
        })
        .await
        .map_err(|e| {
            error!(media_id, error = %e, "file write join failed");
            ErrorCode::Internal
        })?
        .map_err(|e| {
            error!(media_id, error = %e, "file write failed");
            ErrorCode::Internal
        })?;

        let ts = now_millis();
        let mut state = self.app.lock_state();
        state.media.insert(
            media_id,
            MediaEntry {
                recipient,
                size,
                delivered: false,
                expiry: None,
            },
        );
        state.inbox.entry(recipient).or_default().push(ChatMessage {
            sender,
            ts,
            read: false,
            body: MessageBody::File {
                media_id,
                filename: req.filename,
                size,
            },
        });
        Ok(())
    }

    async fn get_chat_messages(
        &self,
        me: UserId,
        mut req: GetChatRequest,
    ) -> Result<GetChatResponse, ErrorCode> {
        req.from = req.from.to_lowercase();
        let row = sqlx::query("SELECT id, last_online FROM users WHERE username = ?")
            .bind(&req.from)
            .fetch_optional(&self.app.db)
            .await;

        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => return Err(ErrorCode::UserNotFound),
            Err(e) => {
                error!(error = %e, "get_chat db lookup failed");
                return Err(ErrorCode::Internal);
            }
        };

        let peer_id = row.get::<i64, _>("id") as UserId;
        let peer_last_online = row.get::<i64, _>("last_online") as Timestamp;
        let peer_last_seen = encode_last_seen(now_millis(), peer_last_online);

        let collect_and_mark = |inbox: &mut Vec<ChatMessage>,
                                sender: UserId|
         -> Result<(Vec<Envelope>, Vec<MediaId>), ErrorCode> {
            let mut collected = Vec::new();
            let mut delivered_media = Vec::new();
            for msg in inbox.iter_mut() {
                if msg.sender == sender && !msg.read {
                    collected.push(Envelope::from(&*msg));
                    // Pack as many as possible
                    let fits = self
                        .fits_in_response(Response::GetChatMessages(GetChatResponse {
                            peer_messages: collected.clone(),
                            has_more: false,
                            peer_last_seen,
                        }))
                        .map_err(|e| {
                            error!(error = %e, "fits_in_response encode failed");
                            ErrorCode::Internal
                        })?;
                    if fits {
                        msg.read = true;
                        match &msg.body {
                            MessageBody::Voice { media_id, .. }
                            | MessageBody::File { media_id, .. } => {
                                delivered_media.push(*media_id);
                            }
                            MessageBody::Text(_) => {}
                        }
                    } else {
                        collected.pop();
                        break;
                    }
                }
            }
            Ok((collected, delivered_media))
        };

        let mut state = self.app.lock_state();
        let (peer_messages, delivered_media) = if let Some(my_inbox) = state.inbox.get_mut(&me) {
            collect_and_mark(my_inbox, peer_id)?
        } else {
            (vec![], vec![])
        };

        if !delivered_media.is_empty() {
            let deadline = Instant::now() + MEDIA_EXPIRY;
            for media_id in &delivered_media {
                if let Some(entry) = state.media.get_mut(media_id) {
                    entry.delivered = true;
                    entry.expiry = Some(deadline);
                }
            }
        }

        let has_more = state
            .inbox
            .get(&me)
            .map(|inbox| inbox.iter().any(|m| m.sender == peer_id && !m.read))
            .unwrap_or(false);

        Ok(GetChatResponse {
            peer_messages,
            has_more,
            peer_last_seen,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};

    #[test]
    fn create_message_encodes_aaaa() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("single byte", vec![42]),
            ("7 bytes", (0u8..7).collect()),
            ("13 bytes", (0u8..13).collect()),
            ("14 bytes", (0u8..14).collect()),
            ("28 bytes", (0u8..28).collect()),
            ("30 bytes", (0u8..30).collect()),
            ("88 bytes", (0u8..88).collect()),
        ];

        for (name, payload) in &cases {
            let mut req = Message::new(0x1234, MessageType::Query, OpCode::Query);
            req.add_query(Query::query(
                Name::from_ascii("a.example.com.").expect("name"),
                RecordType::AAAA,
            ));

            let resp = RequestHandler::create_message(&req, payload.clone());
            assert_eq!(
                resp.metadata.response_code,
                ResponseCode::NoError,
                "case {name}: server returned non-NoError response",
            );

            let wire = resp.to_vec().expect("encode response to wire");
            let decoded = client::parse_response(&wire)
                .unwrap_or_else(|e| panic!("case {name}: client decode failed: {e:?}"));

            assert_eq!(
                &decoded, payload,
                "case {name}: round-trip payload mismatch"
            );
        }
    }
}
