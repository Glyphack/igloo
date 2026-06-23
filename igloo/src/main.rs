mod audio;
mod auth;
mod autoconfig;
mod chat;
mod components;
mod debug_panel;
mod logs;
mod save_dialog;
mod settings;
mod state;
mod transfer;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use client::model::ChatMessage;
use dioxus::prelude::*;
use shared::{UserName, req_res::Timestamp};

use crate::auth::AuthView;
use crate::autoconfig::{ProbeParams, SearchOutcome, candidate_resolvers, search};
use crate::chat::ChatScreen;
use crate::components::{Modal, Spinner, Toaster};
use crate::debug_panel::{DebugPanel, TransportConfig};
use crate::logs::LogsView;
use crate::settings::SettingsView;
use crate::state::{
    AppState, AutoConfig, AuthedState, DEFAULT_DOMAIN, DEFAULT_MAX_LABELS, DEFAULT_QTYPE,
    DEFAULT_RESOLVER_DEBUG, DEFAULT_RESOLVER_PROD, DNS_MAX_ATTEMPTS, DNS_PER_ATTEMPT_TIMEOUT,
    DebugEntry, DebugMode, LogEntry, LogLevel, Screen, Session, Settings, Toast, ToastKind,
    log_event, show_toast,
};

/// Initial DNS resolver picked at process start. Computed in `fn main` so the
/// detection runs exactly once — outside Dioxus' render lifecycle — and the
/// resulting string is moved into the `Settings` signal on first mount. The
/// user can still override it from the Settings screen.
#[derive(Clone)]
struct InitialResolver(String);

const FAVICON: Asset = asset!("/assets/favicon.ico");
const MAIN_CSS: Asset = asset!("/assets/main.css");
const TAILWIND_CSS: Asset = asset!("/assets/tailwind.css");

fn main() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let debug = std::env::args().any(|a| a == "--debug");
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let debug = false;

    if let Err(e) = audio::init_player() {
        eprintln!("igloo: voice playback disabled — {e}");
    }

    // In debug mode we always point at the local dev server. In production we
    // try to read the OS resolver so the very first launch works on networks
    // where the hardcoded public resolver is blocked or rate-limited; we only
    // fall back to the public default when detection is unsupported / fails.
    let initial_resolver = if debug {
        DEFAULT_RESOLVER_DEBUG.to_string()
    } else {
        match client::system_dns::detect_system_resolver() {
            Ok(Some(r)) => {
                eprintln!(
                    "igloo: using detected system DNS as initial resolver: {}",
                    r.address
                );
                r.address
            }
            Ok(None) => {
                eprintln!("igloo: no system DNS detected; falling back to {DEFAULT_RESOLVER_PROD}");
                DEFAULT_RESOLVER_PROD.to_string()
            }
            Err(e) => {
                eprintln!(
                    "igloo: system DNS detection failed ({e}); falling back to {DEFAULT_RESOLVER_PROD}"
                );
                DEFAULT_RESOLVER_PROD.to_string()
            }
        }
    };

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use dioxus::desktop::{Config, WindowBuilder, tao::dpi::LogicalSize};
        let window = WindowBuilder::new()
            .with_title("igloo")
            .with_inner_size(LogicalSize::new(1200.0, 800.0))
            .with_min_inner_size(LogicalSize::new(360.0, 560.0));
        dioxus::LaunchBuilder::new()
            .with_context(DebugMode(debug))
            .with_context(InitialResolver(initial_resolver))
            .with_cfg(Config::new().with_window(window))
            .launch(App);
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    dioxus::LaunchBuilder::new()
        .with_context(DebugMode(debug))
        .with_context(InitialResolver(initial_resolver))
        .launch(App);
}

#[component]
fn App() -> Element {
    let debug = use_context::<DebugMode>().0;
    let initial_resolver = use_context::<InitialResolver>().0;

    // Auth-only signals — created once at App mount and re-used across login
    // cycles. Logout clears their data via `AppState::clear_user_state`.
    let auth_handles = AuthedState {
        session: use_signal(|| None::<Session>),
        conversations: use_signal(HashMap::<UserName, Vec<ChatMessage>>::new),
        contacts: use_signal(Vec::<UserName>::new),
        unread_contacts: use_signal(HashSet::<UserName>::new),
        contacts_refresh: use_signal(|| 0u64),
        selected_peer: use_signal(|| None::<UserName>),
        peer_last_seen: use_signal(HashMap::<UserName, u8>::new),
        cursors: use_signal(HashMap::<UserName, Option<Timestamp>>::new),
        loading_chat: use_signal(|| None::<UserName>),
        session_lost: use_signal(|| false),
        transfers: use_signal(HashMap::new),
        pending_uploads: use_signal(HashMap::new),
        media_blobs: use_signal(HashMap::new),
        media_paths: use_signal(HashMap::new),
        voice_playing: use_signal(|| None),
    };
    // Expose the bundled handles to AuthView via context so the login flow can
    // flip `state.authed` to `Some(auth_handles)` without threading a long prop
    // chain.
    use_context_provider(|| auth_handles);

    // Auto-config probes resolvers on every production launch; in debug we keep
    // pointing at the local dev server and skip the overlay entirely. The cancel
    // flag is shared between the overlay button and the search loop.
    let run_autoconfig = !debug;
    let autoconfig_cancel = Arc::new(AtomicBool::new(false));

    let mut state = AppState {
        screen: use_signal(|| Screen::Auth),
        settings: use_signal({
            let initial_resolver = initial_resolver.clone();
            move || Settings {
                domain: DEFAULT_DOMAIN.to_string(),
                resolver: initial_resolver,
                debug,
                dns_max_attempts: DNS_MAX_ATTEMPTS,
                dns_per_attempt_timeout: DNS_PER_ATTEMPT_TIMEOUT,
                max_labels: DEFAULT_MAX_LABELS,
                qtype: DEFAULT_QTYPE,
            }
        }),
        debug_log: use_signal(Vec::<DebugEntry>::new),
        next_debug_id: use_signal(|| 0u64),
        logs: use_signal(Vec::<LogEntry>::new),
        next_log_id: use_signal(|| 0u64),
        toasts: use_signal(Vec::<Toast>::new),
        next_toast_id: use_signal(|| 0u64),
        auto_config: use_signal({
            let cancel = autoconfig_cancel.clone();
            move || {
                if run_autoconfig {
                    AutoConfig::Running {
                        resolver: initial_resolver,
                        attempt: 0,
                        cancel,
                    }
                } else {
                    AutoConfig::Done
                }
            }
        }),
        authed: use_signal(|| None::<AuthedState>),
    };

    // Drive `voice_playing` from the audio thread's playback state. When a
    // voice ends naturally (or a `stop_voice` is issued), the watch reports
    // `None` and we clear the UI marker so the bubble flips back to play.
    // Reads `state.authed` each tick so the writer no-ops cleanly post-logout.
    let authed_for_audio = state.authed;
    use_future(move || async move {
        let Some(mut rx) = audio::subscribe_playback() else {
            return;
        };
        loop {
            if rx.changed().await.is_err() {
                break;
            }
            let cur = *rx.borrow_and_update();
            if cur.is_none()
                && let Some(a) = *authed_for_audio.read()
            {
                let mut vp = a.voice_playing;
                vp.set(None);
            }
        }
    });

    // Walk the resolver candidates at startup and adopt the first reachable one.
    // Runs once at mount (production only); the overlay below blocks the UI until
    // it settles to `Done`.
    if run_autoconfig {
        let mut settings = state.settings;
        let mut auto_config = state.auto_config;
        let logs = state.logs;
        let next_log_id = state.next_log_id;
        let toasts = state.toasts;
        let next_toast_id = state.next_toast_id;
        let cancel = autoconfig_cancel.clone();
        use_future(move || {
            let cancel = cancel.clone();
            async move {
                let snap = settings.read().clone();
                let params = ProbeParams {
                    domain: snap.domain.clone(),
                    per_attempt_timeout: snap.dns_per_attempt_timeout,
                    max_labels: snap.max_labels,
                    qtype: snap.qtype,
                };
                let candidates = candidate_resolvers(&snap.resolver);
                let progress_cancel = cancel.clone();
                let outcome = search(params, candidates, cancel, move |resolver, attempt| {
                    auto_config.set(AutoConfig::Running {
                        resolver: resolver.to_string(),
                        attempt,
                        cancel: progress_cancel.clone(),
                    });
                })
                .await;
                match outcome {
                    SearchOutcome::Found {
                        resolver,
                        max_attempts,
                    } => {
                        {
                            let mut s = settings.write();
                            s.resolver = resolver.clone();
                            s.dns_max_attempts = max_attempts;
                        }
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Info,
                            format!(
                                "Auto-config: using {resolver} (reachable at {max_attempts} attempts)"
                            ),
                        );
                    }
                    SearchOutcome::NotFound => {
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Warn,
                            "Auto-config: no reachable resolver found; keeping current settings"
                                .to_string(),
                        );
                        show_toast(
                            toasts,
                            next_toast_id,
                            ToastKind::Info,
                            "Couldn't find a working DNS configuration — leaving your current settings unchanged."
                                .to_string(),
                        );
                    }
                    SearchOutcome::Cancelled => {
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Info,
                            "Auto-config: cancelled; keeping current settings".to_string(),
                        );
                    }
                }
                auto_config.set(AutoConfig::Done);
            }
        });
    }

    let current_screen = *state.screen.read();
    let authed_opt = *state.authed.read();
    let show_session_lost = authed_opt
        .map(|a| *a.session_lost.read())
        .unwrap_or(false);

    rsx! {
        document::Link { rel: "icon", href: FAVICON }
        document::Link { rel: "stylesheet", href: MAIN_CSS }
        document::Link { rel: "stylesheet", href: TAILWIND_CSS }
        document::Meta { name: "viewport", content: "width=device-width, initial-scale=1" }

        div { class: "flex h-screen w-screen flex-col bg-background text-foreground",
            if debug {
                TransportConfig { settings: state.settings }
            }
            div { class: "min-h-0 flex-1",
                {
                    // Chat / Settings(when logged in) require an AuthedState. If
                    // authed is None the router falls back to AuthView regardless
                    // of `screen` — that's the structural guarantee that replaces
                    // the old `unwrap_or(0)` session-id fallback.
                    match (current_screen, authed_opt) {
                        (Screen::Auth, _) => rsx! { AuthView { state } },
                        (Screen::Chat, Some(authed)) => rsx! { ChatScreen { state, authed } },
                        (Screen::Chat, None) => rsx! { AuthView { state } },
                        (Screen::Settings, _) => rsx! { SettingsView { state } },
                        (Screen::Logs, _) => rsx! { LogsView { state } },
                    }
                }
            }
            if state.settings.read().debug {
                DebugPanel { debug_log: state.debug_log }
            }
            if let Some(authed) = authed_opt
                && show_session_lost
            {
                Modal {
                    title: "Signed out",
                    body: "Your session ended on the server. Please sign in again to keep chatting.",
                    on_ok: move |_| {
                        let mut session_lost = authed.session_lost;
                        session_lost.set(false);
                        state.clear_user_state();
                    },
                }
            }
            if let AutoConfig::Running { resolver, attempt, cancel } = state.auto_config.read().clone() {
                {
                    let status = if attempt == 0 {
                        "Getting started…".to_string()
                    } else {
                        format!("Testing {resolver} · attempt {attempt}")
                    };
                    rsx! {
                        div { class: "fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm px-6 py-10",
                            div { class: "flex w-full max-w-md flex-col items-center gap-4 rounded-2xl border border-border bg-card p-8 shadow-2xl",
                                Spinner { size: 28 }
                                h2 { class: "text-lg font-semibold text-foreground text-center",
                                    "Finding a working DNS resolver"
                                }
                                p { class: "text-sm text-muted-foreground text-center", "{status}" }
                                button {
                                    r#type: "button",
                                    class: "mt-2 h-10 rounded-xl border border-border bg-background px-6 text-sm font-medium text-foreground transition hover:bg-secondary",
                                    onclick: move |_| { cancel.store(true, Ordering::Relaxed); },
                                    "Cancel"
                                }
                            }
                        }
                    }
                }
            }
            Toaster { toasts: state.toasts }
        }
    }
}
