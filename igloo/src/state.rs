use dioxus::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use client::{
    ClientError, describe_body, dig_command,
    model::ChatMessage,
    session::{Session as ClientSession, dig_for, dig_for_handshake},
    transport::{DnsQueryType, DnsSender},
    upload::PendingUpload,
};
use shared::{
    UserName,
    req_res::{ErrorCode, RequestBody, SessionId, Timestamp},
};

use crate::transfer::{TransferId, TransferState};

/// Key for the local-media-path index. Two media messages with the same
/// timestamp inside one conversation would collide, but `Timestamp` is
/// millisecond-resolution and the server stamps each message individually,
/// so this is good enough in practice.
pub type MediaKey = (UserName, Timestamp);

pub const POLL_INTERVAL_SECS: u64 = 5;
pub const CONTACTS_POLL_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_DOMAIN: &str = "limoo.lol";
/// Public DNS resolvers shown as one-click examples in the Settings screen.
/// First entry is the production default; keep alphabetical-by-vendor.
pub const RESOLVER_EXAMPLES: &[(&str, &str)] = &[
    ("Cloudflare", "1.1.1.1:53"),
    ("Google", "8.8.8.8:53"),
    ("OpenDNS", "208.67.222.222:53"),
    ("Quad9", "9.9.9.9:53"),
];
pub const IRANIAN_RESOLVER_EXAMPLES: &[(&str, &str)] = &[
    ("Iran DNS 1", "2.189.44.44:53"),
    ("Iran DNS 2", "178.22.122.10:53"),
];

/// Bundled list of Iranian resolver IPs, one per line.
const IRANIAN_RESOLVER_LIST: &str = include_str!("iranian_resolvers.txt");

/// Iranian resolvers offered in Settings: the curated [`IRANIAN_RESOLVER_EXAMPLES`]
/// first, then every unique address from the bundled list. Each entry is
/// (label, "addr:port"). Bare IPs in the list get the default DNS port.
pub static IRANIAN_RESOLVERS: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    let mut seen = HashSet::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for (label, addr) in IRANIAN_RESOLVER_EXAMPLES {
        if seen.insert(addr.to_string()) {
            out.push((label.to_string(), addr.to_string()));
        }
    }
    for line in IRANIAN_RESOLVER_LIST.lines() {
        let ip = line.trim();
        if ip.is_empty() {
            continue;
        }
        let addr = if ip.contains(':') {
            ip.to_string()
        } else {
            format!("{ip}:53")
        };
        if seen.insert(addr.clone()) {
            out.push((ip.to_string(), addr));
        }
    }
    out
});
pub const DEFAULT_RESOLVER_PROD: &str = RESOLVER_EXAMPLES[0].1;
pub const DEFAULT_RESOLVER_DEBUG: &str = "127.0.0.1:5354";
pub const LOG_CAP: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Auth,
    Chat,
    Settings,
    Logs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthTab {
    Signup,
    Login,
}

/// `id` is duplicated outside the mutex so render code can read it without
/// awaiting; the live transport state behind `sess` is locked only across
/// network ops.
#[derive(Clone)]
pub struct Session {
    pub name: UserName,
    pub id: SessionId,
    pub sess: Arc<Mutex<ClientSession>>,
}

impl Session {
    pub fn new(name: UserName, sess: ClientSession) -> Self {
        let id = sess.id;
        Self {
            name,
            id,
            sess: Arc::new(Mutex::new(sess)),
        }
    }
}

#[derive(Clone)]
pub struct Settings {
    pub domain: String,
    pub resolver: String,
    pub debug: bool,
    /// Total UDP attempts per DNS exchange before surfacing
    /// [`ClientError::Timeout`]. Defaults to [`DNS_MAX_ATTEMPTS`].
    pub dns_max_attempts: usize,
    /// Per-attempt timeout for a single UDP send/recv. Defaults to
    /// [`DNS_PER_ATTEMPT_TIMEOUT`].
    pub dns_per_attempt_timeout: Duration,
    /// Max number of leading payload labels packed above the zone in a
    /// qname. Higher fits longer requests in one query but produces a
    /// longer qname that some resolvers reject. Defaults to
    /// [`DEFAULT_MAX_LABELS`].
    pub max_labels: usize,
    /// Wire-level record type used for every DNS exchange. Defaults to
    /// [`DnsQueryType::Aaaa`]; switching to `Txt` returns the same payload as
    /// a single TXT record, which some resolvers strip or rewrite.
    pub qtype: DnsQueryType,
}

/// Startup resolver auto-configuration overlay state. `Running` blocks the UI
/// while the probe walks resolvers; the `cancel` flag lets the user abort. Goes
/// to `Done` on success, failure, or cancel — whichever comes first.
#[derive(Clone)]
pub enum AutoConfig {
    Running {
        resolver: String,
        attempt: usize,
        cancel: Arc<std::sync::atomic::AtomicBool>,
    },
    Done,
}

#[derive(Clone, Copy)]
pub struct DebugMode(pub bool);

#[derive(Clone)]
pub struct DebugEntry {
    pub id: u64,
    pub kind: String,
    pub dig: String,
    pub response: Option<String>,
    /// `(current_attempt, max_attempts)` while the underlying DNS exchange is
    /// retrying after a dropped packet. Cleared back to `None` is never
    /// necessary — the entry is replaced by `response` once the op finishes,
    /// and the debug panel only shows `attempt` in the pending state.
    pub attempt: Option<(usize, usize)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone)]
pub struct LogEntry {
    pub id: u64,
    pub ts: u64,
    pub level: LogLevel,
    pub message: String,
    pub count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Error,
}

/// Stable marker used to dedupe toasts. `Generic` is the no-marker default for
/// arbitrary strings; specific variants identify toasts we want to suppress
/// when one is already on screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToastCode {
    Generic,
    DnsTimeout,
    DnsConnection,
}

#[derive(Clone)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub code: ToastCode,
    pub message: String,
}

pub const TOAST_DURATION_MS: u64 = 10000;

/// User-facing toast text shown when a DNS exchange exceeds the client timeout
/// after the full retry budget. We surface the next-step options because
/// transient resolver/path failures and bad resolver configs are the two
/// causes the user can act on without leaving this screen.
pub const DNS_TIMEOUT_TOAST: &str =
    "Timed out. Try again, or update settings and try again.";

/// Shown when the DNS round-trip produced a response but it was malformed,
/// truncated, returned a non-zero RCODE, or the socket I/O failed. Same
/// next-step options as the timeout toast.
pub const DNS_CONNECTION_TOAST: &str =
    "Failed to connect to the server. Try again, or update settings and try again.";

/// Outer-loop retry policy used by every igloo DNS exchange. Igloo trades a
/// longer worst-case latency for a much better chance of riding out flaky
/// mobile networks before bothering the user with a timeout toast.
pub const DNS_MAX_ATTEMPTS: usize = 10;
pub const DNS_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default number of leading payload labels in the qname. The wire-format
/// ceiling is 3 (any more overflows `MAX_QNAME_OCTETS = 255`); we default to 2
/// for compatibility with resolvers that get cranky about long qnames.
pub const DEFAULT_MAX_LABELS: usize = 2;
/// Default DNS query type. AAAA chains slip past resolvers that strip or
/// rewrite TXT records, so we prefer it out of the box and let users fall
/// back to TXT in Settings if their network mishandles AAAA.
pub const DEFAULT_QTYPE: DnsQueryType = DnsQueryType::Aaaa;

/// Auth-only state — owned by the App scope and bundled into
/// [`AppState::authed`] only after a successful login. Components in the chat
/// path receive an `AuthedState` directly, so being inside chat structurally
/// implies a session exists.
///
/// All fields are `Signal<T>` handles created once at App mount, so the same
/// signals are reused across login → logout → login cycles. Logout clears the
/// underlying data via [`AppState::clear_user_state`].
#[derive(Clone, Copy, PartialEq)]
pub struct AuthedState {
    /// Always `Some` while `AppState::authed` is `Some`. Use [`Self::session_id`]
    /// to read the id without re-checking — the unwrap is concentrated there.
    pub session: Signal<Option<Session>>,
    pub conversations: Signal<HashMap<UserName, Vec<ChatMessage>>>,
    /// All peers the user has ever interacted with, polled from the server every
    /// `CONTACTS_POLL_INTERVAL_SECS`. The sidebar takes the union of this set and
    /// `conversations.keys()` so peers persist across server restarts even when
    /// the in-memory inbox is empty.
    pub contacts: Signal<Vec<UserName>>,
    /// Contacts the server has flagged as having unread messages. Drives the
    /// blue-dot indicator in the sidebar; cleared per-peer once the user opens
    /// that chat (server marks the inbox read on the next `GetMessages`).
    pub unread_contacts: Signal<HashSet<UserName>>,
    /// Incremented to trigger an immediate contacts refresh outside the normal
    /// poll cadence (e.g. when the user taps the sidebar refresh button).
    pub contacts_refresh: Signal<u64>,
    pub selected_peer: Signal<Option<UserName>>,
    pub peer_last_seen: Signal<HashMap<UserName, u8>>,
    pub cursors: Signal<HashMap<UserName, Option<Timestamp>>>,
    pub loading_chat: Signal<Option<UserName>>,
    pub session_lost: Signal<bool>,
    /// Active uploads + downloads keyed by transfer id. The chat UI looks up
    /// progress for a `ChatMessage` via `ChatMessage::transfer_id`.
    pub transfers: Signal<HashMap<TransferId, TransferState>>,
    /// In-flight upload payload + resume cursor, keyed by transfer id. Lives
    /// alongside the `transfers` entry while the upload is active and is
    /// retained while the row is in `TransferStage::Failed` so Resume can
    /// pick up at the prior offset. Removed on `Completed` or `Delete`.
    pub pending_uploads: Signal<HashMap<TransferId, Arc<Mutex<PendingUpload>>>>,
    /// In-memory bytes of media messages the user has downloaded this
    /// session. Server has already dropped its copy after the download, so
    /// these blobs are the only remaining source until the user explicitly
    /// saves to disk.
    pub media_blobs: Signal<HashMap<MediaKey, Vec<u8>>>,
    /// User-chosen save destinations. Populated only after the user picks a
    /// path via the Save button. Cleared on logout.
    pub media_paths: Signal<HashMap<MediaKey, PathBuf>>,
    /// The voice message currently playing (peer + ts), or `None` when
    /// nothing is playing. Drives the play↔pause icon swap on `VoiceBubble`
    /// and is kept in sync with `crate::audio::subscribe_playback`.
    pub voice_playing: Signal<Option<MediaKey>>,
}

impl AuthedState {
    pub fn session_id(&self) -> SessionId {
        self.session
            .read()
            .as_ref()
            .expect("AuthedState exists implies session is Some")
            .id
    }

    pub fn session_name(&self) -> UserName {
        self.session
            .read()
            .as_ref()
            .expect("AuthedState exists implies session is Some")
            .name
            .clone()
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct AppState {
    pub screen: Signal<Screen>,
    pub settings: Signal<Settings>,
    pub debug_log: Signal<Vec<DebugEntry>>,
    pub next_debug_id: Signal<u64>,
    pub logs: Signal<Vec<LogEntry>>,
    pub next_log_id: Signal<u64>,
    pub toasts: Signal<Vec<Toast>>,
    pub next_toast_id: Signal<u64>,
    /// Drives the startup resolver auto-configuration overlay.
    pub auto_config: Signal<AutoConfig>,
    /// `Some` while a user is logged in. Set in the auth flow once a session
    /// has been written; cleared by [`Self::clear_user_state`].
    pub authed: Signal<Option<AuthedState>>,
}

impl AppState {
    /// Dispatch a single-`RequestBody` op against the live session.
    ///
    /// Owns the full instrumentation dance: `DnsSender` construction, in-flight
    /// `log_op`, op execution under the session arc, post-op `update_dig` from
    /// `last_qname`, `finish_op`, DNS-timeout toast, and `session_lost`
    /// signaling on `SessionLost` / `Unauthenticated`.
    pub async fn send_body<F, Fut, T>(self, body: RequestBody, op: F) -> Result<T, ClientError>
    where
        F: FnOnce(Arc<Mutex<ClientSession>>, DnsSender) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let Some(authed) = *self.authed.read() else {
            return Err(ClientError::Application(ErrorCode::Unauthenticated));
        };
        let Some(igloo_sess) = authed.session.read().clone() else {
            return Err(ClientError::Application(ErrorCode::Unauthenticated));
        };
        let settings = self.settings.read().clone();
        let kind = describe_body(&body);
        let dig = dig_for(
            igloo_sess.id,
            &body,
            &settings.domain,
            &settings.resolver,
            settings.max_labels,
            settings.qtype,
        );
        self.run_session_op(igloo_sess, settings, kind, dig, authed.session_lost, op).await
    }

    /// Dispatch a chunked / streaming op (no single `RequestBody`).
    ///
    /// Caller supplies the kind label; the synthetic dig is left empty at
    /// `log_op` time and replaced after the final chunk via `last_qname`.
    /// Used for upload/download/voice ops where one logical operation spans
    /// many wire requests.
    pub async fn send_streaming<F, Fut, T>(self, kind: String, op: F) -> Result<T, ClientError>
    where
        F: FnOnce(Arc<Mutex<ClientSession>>, DnsSender) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let Some(authed) = *self.authed.read() else {
            return Err(ClientError::Application(ErrorCode::Unauthenticated));
        };
        let Some(igloo_sess) = authed.session.read().clone() else {
            return Err(ClientError::Application(ErrorCode::Unauthenticated));
        };
        let settings = self.settings.read().clone();
        self.run_session_op(igloo_sess, settings, kind, String::new(), authed.session_lost, op)
            .await
    }

    async fn run_session_op<F, Fut, T>(
        self,
        igloo_sess: Session,
        settings: Settings,
        kind: String,
        dig: String,
        _session_lost: Signal<bool>,
        op: F,
    ) -> Result<T, ClientError>
    where
        F: FnOnce(Arc<Mutex<ClientSession>>, DnsSender) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let kind_for_log = kind.clone();
        let log_id = log_op(self.debug_log, self.next_debug_id, kind, dig);
        let sender = DnsSender::new(settings.domain.clone(), settings.resolver.clone())
            .with_retry(settings.dns_max_attempts, settings.dns_per_attempt_timeout)
            .with_max_labels(settings.max_labels)
            .with_qtype(settings.qtype)
            .with_on_attempt(retry_callback(
                self.debug_log,
                self.logs,
                self.next_log_id,
                log_id,
                kind_for_log.clone(),
            ));

        let result = op(igloo_sess.sess.clone(), sender).await;

        let real_qname = {
            let guard = igloo_sess.sess.lock().await;
            guard.last_qname().map(String::from)
        };
        if let Some(qname) = real_qname {
            update_dig(
                self.debug_log,
                log_id,
                dig_command(&settings.resolver, &qname, settings.qtype),
            );
        }

        let response_text = match &result {
            Ok(_) => "Ok".to_string(),
            Err(e) => format!("error: {e}"),
        };
        finish_op(self.debug_log, log_id, response_text);

        if let Err(e) = &result {
            log_event(
                self.logs,
                self.next_log_id,
                LogLevel::Error,
                format!("{kind_for_log}: failed — {e}"),
            );
            notify_if_network_error(self.toasts, self.next_toast_id, e);
        }

        result
    }

    /// Handshake dispatch: no live session yet. The closure performs the
    /// handshake + first authenticated request and returns the new
    /// `ClientSession`. We read `last_qname` off the returned session for
    /// `update_dig` so the debug panel shows the real wire query.
    ///
    /// Caller still owns: `Session::new`, screen transition, and the
    /// credential-specific UI strings (`BadCredentials`, `UsernameTaken`,
    /// `ChallengeFailed`).
    pub async fn send_handshake<F, Fut>(
        self,
        kind: String,
        op: F,
    ) -> Result<ClientSession, ClientError>
    where
        F: FnOnce(DnsSender) -> Fut,
        Fut: std::future::Future<Output = Result<ClientSession, ClientError>>,
    {
        let settings = self.settings.read().clone();
        let dig = dig_for_handshake(
            &settings.domain,
            &settings.resolver,
            settings.max_labels,
            settings.qtype,
        );
        let kind_for_log = kind.clone();
        let log_id = log_op(self.debug_log, self.next_debug_id, kind, dig);
        let sender = DnsSender::new(settings.domain.clone(), settings.resolver.clone())
            .with_retry(settings.dns_max_attempts, settings.dns_per_attempt_timeout)
            .with_max_labels(settings.max_labels)
            .with_qtype(settings.qtype)
            .with_on_attempt(retry_callback(
                self.debug_log,
                self.logs,
                self.next_log_id,
                log_id,
                kind_for_log.clone(),
            ));

        let result = op(sender).await;

        if let Ok(client_sess) = &result
            && let Some(qname) = client_sess.last_qname()
        {
            update_dig(
                self.debug_log,
                log_id,
                dig_command(&settings.resolver, qname, settings.qtype),
            );
        }

        let response_text = match &result {
            Ok(_) => "Ok".to_string(),
            Err(e) => format!("error: {e}"),
        };
        finish_op(self.debug_log, log_id, response_text);

        if let Err(e) = &result {
            log_event(
                self.logs,
                self.next_log_id,
                LogLevel::Error,
                format!("{kind_for_log}: failed — {e}"),
            );
            notify_if_network_error(self.toasts, self.next_toast_id, e);
        }

        result
    }

    pub fn clear_user_state(&mut self) {
        if let Some(mut authed) = *self.authed.read() {
            // Cancel any in-flight transfers so the client-side loops drop
            // their buffers (uploads issue DropBuffer, downloads stop pulling).
            // The cancel flag is read by `ProgressSink::cancelled`, so the
            // active task observes the flip and exits the next chunk boundary.
            for t in authed.transfers.read().values() {
                t.request_cancel();
            }
            authed.session.write().take();
            authed.conversations.write().clear();
            authed.contacts.write().clear();
            authed.unread_contacts.write().clear();
            authed.contacts_refresh.set(0);
            authed.selected_peer.write().take();
            authed.peer_last_seen.write().clear();
            authed.cursors.write().clear();
            authed.loading_chat.write().take();
            authed.session_lost.set(false);
            authed.transfers.write().clear();
            authed.pending_uploads.write().clear();
            authed.media_blobs.write().clear();
            authed.media_paths.write().clear();
            authed.voice_playing.write().take();
        }
        self.authed.set(None);
        let _ = crate::audio::stop_voice();
        self.screen.set(Screen::Auth);
        log_event(
            self.logs,
            self.next_log_id,
            LogLevel::Info,
            "Logged out".to_string(),
        );
    }
}

/// Append an in-flight debug entry and return its id.
pub fn log_op(
    mut debug_log: Signal<Vec<DebugEntry>>,
    mut next_debug_id: Signal<u64>,
    kind: String,
    dig: String,
) -> u64 {
    let id = {
        let current = *next_debug_id.read();
        next_debug_id.set(current + 1);
        current
    };
    let mut buf = debug_log.write();
    buf.push(DebugEntry {
        id,
        kind,
        dig,
        response: None,
        attempt: None,
    });
    if buf.len() > LOG_CAP {
        let drop = buf.len() - LOG_CAP;
        buf.drain(0..drop);
    }
    id
}

pub fn finish_op(mut debug_log: Signal<Vec<DebugEntry>>, id: u64, response_text: String) {
    if let Some(entry) = debug_log.write().iter_mut().find(|e| e.id == id) {
        entry.response = Some(response_text);
    }
}

/// Replace the dig command on an in-flight entry. Called once we know the real
/// qname that went on the wire, so the panel stops showing the synthetic
/// preview built from placeholder bytes.
pub fn update_dig(mut debug_log: Signal<Vec<DebugEntry>>, id: u64, dig: String) {
    if let Some(entry) = debug_log.write().iter_mut().find(|e| e.id == id) {
        entry.dig = dig;
    }
}

/// Mark an in-flight entry as currently retrying — `current` is the
/// upcoming attempt number, `max` the configured retry budget.
pub fn update_attempt(
    mut debug_log: Signal<Vec<DebugEntry>>,
    id: u64,
    current: usize,
    max: usize,
) {
    if let Some(entry) = debug_log.write().iter_mut().find(|e| e.id == id) {
        entry.attempt = Some((current, max));
    }
}

/// Build the `OnAttempt` closure that the transport invokes when a packet
/// drops and another attempt is about to fly. Updates the debug entry with
/// the retry counter and emits a warn log so the Logs screen records every
/// drop.
fn retry_callback(
    debug_log: Signal<Vec<DebugEntry>>,
    logs: Signal<Vec<LogEntry>>,
    next_log_id: Signal<u64>,
    log_id: u64,
    kind: String,
) -> client::transport::OnAttempt {
    #[allow(clippy::arc_with_non_send_sync)]
    Arc::new(move |current, max| {
        update_attempt(debug_log, log_id, current, max);
        log_event(
            logs,
            next_log_id,
            LogLevel::Warn,
            format!("{kind}: dropped, retrying {current}/{max}"),
        );
    })
}

pub fn log_event(
    mut logs: Signal<Vec<LogEntry>>,
    mut next_log_id: Signal<u64>,
    level: LogLevel,
    message: String,
) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut buf = logs.write();
    if let Some(last) = buf.last_mut()
        && last.level == level
        && last.message == message
    {
        last.count += 1;
        last.ts = ts;
        return;
    }
    let id = {
        let n = *next_log_id.read();
        next_log_id.set(n + 1);
        n
    };
    buf.push(LogEntry {
        id,
        ts,
        level,
        message,
        count: 1,
    });
    if buf.len() > LOG_CAP {
        let drop = buf.len() - LOG_CAP;
        buf.drain(0..drop);
    }
}

/// Push a toast and schedule its removal after `TOAST_DURATION_MS`.
pub fn show_toast(
    toasts: Signal<Vec<Toast>>,
    next_toast_id: Signal<u64>,
    kind: ToastKind,
    message: String,
) {
    show_toast_with_code(toasts, next_toast_id, kind, ToastCode::Generic, message);
}

pub fn show_toast_with_code(
    mut toasts: Signal<Vec<Toast>>,
    mut next_toast_id: Signal<u64>,
    kind: ToastKind,
    code: ToastCode,
    message: String,
) {
    let id = {
        let n = *next_toast_id.read();
        next_toast_id.set(n + 1);
        n
    };
    toasts.write().push(Toast {
        id,
        kind,
        code,
        message,
    });
    dioxus::prelude::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(TOAST_DURATION_MS)).await;
        toasts.write().retain(|t| t.id != id);
    });
}

/// Surface a network-error toast when `err` is a `Timeout` or `Dns(_)`. The
/// two variants share this path because UX-wise both mean "couldn't reach the
/// server"; the only difference is the copy. Skipped when the same kind of
/// toast is already on screen so a polling loop on a broken network doesn't
/// stack identical toasts.
pub fn notify_if_network_error(
    toasts: Signal<Vec<Toast>>,
    next_toast_id: Signal<u64>,
    err: &ClientError,
) {
    let (code, message) = match err {
        ClientError::Timeout => (ToastCode::DnsTimeout, DNS_TIMEOUT_TOAST),
        ClientError::Dns(_) => (ToastCode::DnsConnection, DNS_CONNECTION_TOAST),
        _ => return,
    };
    if toasts.read().iter().any(|t| t.code == code) {
        return;
    }
    show_toast_with_code(
        toasts,
        next_toast_id,
        ToastKind::Error,
        code,
        message.to_string(),
    );
}

pub fn avatar_url(name: &str) -> String {
    format!("https://i.pravatar.cc/150?u={name}")
}

pub fn initials(name: &str) -> String {
    name.split_whitespace()
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect::<String>()
        .to_uppercase()
}
