use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use client::{
    ClientError,
    model::{ChatMessage, MessageBody, SendStatus},
    ops,
    session::remaining_chars_for,
    upload::{PendingUpload, UploadKind},
};
use tokio::sync::Mutex;
use dioxus::core::spawn_forever;
use dioxus::html::FileData;
use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::{
    LdArrowLeft, LdFile, LdLogOut, LdMessageSquare, LdMic, LdPlus, LdRefreshCw, LdSearch, LdSend,
    LdSettings,
};
use dioxus_free_icons::icons::ld_icons::{LdCheck, LdClock, LdDownload, LdPaperclip};
use dioxus_free_icons::icons::ld_icons::{LdPause, LdPlay, LdSquare, LdTrash};
use shared::UserName;
use shared::last_seen::{LastSeen, decode_last_seen};
use shared::req_res::{
    Envelope, ErrorCode, FILE_UPLOAD_CAP, GetChatRequest, RequestBody, SendTextMessageRequest,
    SessionId,
};

use crate::components::{ProgressBar, Spinner};
use crate::state::{
    AppState, AuthedState, CONTACTS_POLL_INTERVAL_SECS, LogLevel, POLL_INTERVAL_SECS, Screen,
    Session as IglooSession, Toast, avatar_url, initials, log_event, notify_if_network_error,
};
use crate::state::{ToastKind, show_toast};
use crate::transfer::{AtomicProgress, TransferId, TransferKind};
use crate::transfer::{TransferStage, TransferState};

const NOTIFICATION_SOUND: Asset = asset!("/assets/notification.mp3");

fn play_notification_sound() {
    let _ = dioxus::document::eval(&format!(
        "new Audio('{NOTIFICATION_SOUND}').play().catch(() => {{}});"
    ));
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn format_last_seen(code: u8) -> String {
    match decode_last_seen(code) {
        LastSeen::Online => "online".to_string(),
        LastSeen::Minutes(1) => "last seen 1 minute ago".to_string(),
        LastSeen::Minutes(m) => format!("last seen {m} minutes ago"),
        LastSeen::Hours(1) => "last seen 1 hour ago".to_string(),
        LastSeen::Hours(h) => format!("last seen {h} hours ago"),
        LastSeen::Days(1) => "last seen 1 day ago".to_string(),
        LastSeen::Days(d) => format!("last seen {d} days ago"),
        LastSeen::LongAgo => "last seen a long time ago".to_string(),
    }
}

fn merge_incoming(
    conversations: &mut Signal<std::collections::HashMap<UserName, Vec<ChatMessage>>>,
    peer: &UserName,
    peer_msgs: Vec<Envelope>,
) -> Vec<ChatMessage> {
    let mut incoming: Vec<ChatMessage> = peer_msgs
        .into_iter()
        .map(|env| match env {
            Envelope::Text { content, ts } => ChatMessage {
                body: MessageBody::Text { content },
                ts,
                is_me: false,
                transfer_id: None,
                send_status: None,
            },
            Envelope::Voice {
                media_id,
                duration_ms,
                size,
                ts,
            } => ChatMessage {
                body: MessageBody::Voice {
                    media_id,
                    duration_ms,
                    size,
                },
                ts,
                is_me: false,
                transfer_id: None,
                send_status: None,
            },
            Envelope::File {
                media_id,
                filename,
                size,
                ts,
            } => ChatMessage {
                body: MessageBody::File {
                    media_id,
                    filename,
                    size,
                },
                ts,
                is_me: false,
                transfer_id: None,
                send_status: None,
            },
        })
        .collect();
    incoming.sort_by_key(|m| m.ts);

    let mut added: Vec<ChatMessage> = Vec::new();
    if !incoming.is_empty() {
        let mut convos = conversations.write();
        let entry = convos.entry(peer.clone()).or_default();
        for msg in incoming {
            let already = entry.iter().any(|e| !e.is_me && e.ts == msg.ts);
            if !already {
                entry.push(msg.clone());
                added.push(msg);
            }
        }
        entry.sort_by_key(|m| m.ts);
    }
    added
}

/// Single source of truth for refreshing the sidebar's contact list. Drains
/// every page of `GetContacts2`, applies the LSB-first bit-packed
/// `new_message_bits` to the unread set, writes both signals, and chimes the
/// notification sound when a non-selected peer has unread messages. Used for
/// the initial load, the periodic poll, and the manual-refresh button so the
/// fetch + reconciliation logic lives in exactly one place.
///
/// `chime_on_existing = true` (manual refresh) chimes for any unread peer the
/// user isn't already viewing — explicit feedback for an explicit action.
/// `chime_on_existing = false` (background poll) only chimes for newly unread
/// peers, so the same backlog doesn't ring every interval.
///
/// Returns `false` if the session was lost (caller should stop the loop).
#[allow(clippy::too_many_arguments)]
async fn refresh_contacts(
    state: AppState,
    session: Signal<Option<IglooSession>>,
    captured_session_id: SessionId,
    mut contacts: Signal<Vec<UserName>>,
    mut unread_contacts: Signal<std::collections::HashSet<UserName>>,
    selected_peer: Signal<Option<UserName>>,
    mut session_lost: Signal<bool>,
    logs: Signal<Vec<crate::state::LogEntry>>,
    next_log_id: Signal<u64>,
    chime_on_existing: bool,
) -> bool {
    let mut all: Vec<UserName> = Vec::new();
    let mut unread: std::collections::HashSet<UserName> = std::collections::HashSet::new();
    let mut after: Option<UserName> = None;
    loop {
        let after_for_op = after.clone();
        let result = state
            .send_body(
                RequestBody::GetContacts2(shared::req_res::GetContactsRequest2 {
                    after: after.clone(),
                }),
                |arc, sender| async move {
                    let mut guard = arc.lock().await;
                    ops::get_contacts2(&mut guard, &sender, after_for_op).await
                },
            )
            .await;
        match result {
            Ok(resp) => {
                for (i, name) in resp.contacts.iter().enumerate() {
                    let bit = resp
                        .new_message_bits
                        .get(i / 8)
                        .map(|byte| byte & (1 << (i % 8)) != 0)
                        .unwrap_or(false);
                    if bit {
                        unread.insert(name.clone());
                    }
                }
                let last = resp.contacts.last().cloned();
                all.extend(resp.contacts.into_iter());
                if !resp.has_more {
                    break;
                }
                match last {
                    Some(next) => after = Some(next),
                    None => {
                        // Server said has_more but returned no rows — bail
                        // to avoid an infinite loop.
                        break;
                    }
                }
            }
            Err(
                e @ ClientError::Application(
                    ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                ),
            ) => {
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Warn,
                    format!("Session lost while fetching contacts: {e}"),
                );
                if current_session_id(session) == Some(captured_session_id) {
                    session_lost.set(true);
                }
                return false;
            }
            Err(e) => {
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Contacts fetch failed: {e}"),
                );
                return true;
            }
        }
    }

    let prev_unread = unread_contacts.read().clone();
    let selected = selected_peer.read().clone();
    let chimed = if chime_on_existing {
        unread.iter().any(|name| selected.as_ref() != Some(name))
    } else {
        unread
            .iter()
            .filter(|name| !prev_unread.contains(*name))
            .any(|name| selected.as_ref() != Some(name))
    };
    contacts.set(all);
    unread_contacts.set(unread);
    if chimed {
        play_notification_sound();
    }
    true
}

#[component]
pub fn ChatScreen(state: AppState, authed: AuthedState) -> Element {
    let AppState {
        logs,
        next_log_id,
        ..
    } = state;

    let me_name = authed.session_name();
    let initial_session_id = authed.session_id();

    let mut conversations = authed.conversations;
    let contacts = authed.contacts;
    let selected_peer = authed.selected_peer;
    let mut peer_last_seen = authed.peer_last_seen;
    let mut loading_chat = authed.loading_chat;
    let mut session_lost = authed.session_lost;
    let session = authed.session;

    let mut loading_messages: Signal<bool> = use_signal(|| false);
    let mut refreshing_chat: Signal<bool> = use_signal(|| false);
    let mut refresh_failed: Signal<bool> = use_signal(|| false);

    // Drive the per-peer initial-load whenever `selected_peer` changes.
    // Replaces an outer `loop { sleep(100ms) }` busy-poll. The inner
    // `has_more` pagination loop still cancels on peer-change so a slow load
    // doesn't keep firing requests after the user navigated away.
    let mut clear_unread_for_selected = authed.unread_contacts;
    use_effect(move || {
        let current_peer = selected_peer.read().clone();
        let Some(peer) = current_peer else {
            loading_messages.set(false);
            loading_chat.set(None);
            return;
        };
        // Opening a chat will mark its inbox read on the server via
        // `GetMessages`; mirror that locally so the blue dot disappears
        // immediately instead of waiting for the next contacts poll.
        clear_unread_for_selected.write().remove(&peer);
        loading_messages.set(true);
        loading_chat.set(Some(peer.clone()));
        refresh_failed.set(false);
        let captured_session_id = initial_session_id;
        spawn(async move {
            loop {
                if selected_peer.read().as_ref() != Some(&peer) {
                    break;
                }
                if session.read().is_none() {
                    break;
                }

                let body = RequestBody::GetMessages(GetChatRequest { from: peer.clone() });
                let peer_for_op = peer.clone();
                refreshing_chat.set(true);
                let result = state
                    .send_body(body, |arc, sender| async move {
                        let mut guard = arc.lock().await;
                        ops::get_chat(&mut guard, &sender, peer_for_op).await
                    })
                    .await;
                refreshing_chat.set(false);

                match result {
                    Ok(resp) => {
                        refresh_failed.set(false);
                        peer_last_seen
                            .write()
                            .insert(peer.clone(), resp.peer_last_seen);
                        let added = merge_incoming(&mut conversations, &peer, resp.peer_messages);
                        if !added.is_empty() {
                            log_event(
                                logs,
                                next_log_id,
                                LogLevel::Info,
                                format!("Received {} message(s)", added.len()),
                            );
                        }
                        if selected_peer.read().as_ref() != Some(&peer) {
                            break;
                        }
                        if !resp.has_more {
                            break;
                        }
                    }
                    Err(
                        e @ ClientError::Application(
                            ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                        ),
                    ) => {
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Warn,
                            format!("Session lost while loading chat: {e}"),
                        );
                        // Only surface the modal if the session that errored is
                        // the one still in use. Logout/relogin races would
                        // otherwise pop "Signed out" against a fresh session.
                        if current_session_id(session) == Some(captured_session_id) {
                            session_lost.set(true);
                        }
                        return;
                    }
                    Err(e) => {
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Error,
                            format!("Loading chat failed: {e}"),
                        );
                        refresh_failed.set(true);
                        // Retry after a delay so the spinner keeps spinning
                        // until a successful GetMessages confirms the real
                        // state. Breaking here would incorrectly show "No
                        // messages yet" before we have confirmation.
                        tokio::time::sleep(Duration::from_secs(POLL_INTERVAL_SECS)).await;
                        continue;
                    }
                }
            }
            // Only clear the loading flags if we're still the active peer
            // load. With use_effect, a quick A→B switch leaves both spawns
            // running; A's break-out must not flip B's loading-state off.
            if selected_peer.read().as_ref() == Some(&peer) {
                loading_messages.set(false);
                loading_chat.set(None);
            }
        });
    });

    use_future(move || async move {
        let captured_session_id = initial_session_id;
        loop {
            tokio::time::sleep(Duration::from_secs(POLL_INTERVAL_SECS)).await;
            if loading_messages() {
                continue;
            }
            let Some(peer) = selected_peer.read().clone() else {
                continue;
            };
            if session.read().is_none() {
                continue;
            }
            let body = RequestBody::GetMessages(GetChatRequest { from: peer.clone() });
            let peer_for_op = peer.clone();
            refreshing_chat.set(true);
            let result = state
                .send_body(body, |arc, sender| async move {
                    let mut guard = arc.lock().await;
                    ops::get_chat(&mut guard, &sender, peer_for_op).await
                })
                .await;
            refreshing_chat.set(false);
            match result {
                Ok(resp) => {
                    refresh_failed.set(false);
                    peer_last_seen
                        .write()
                        .insert(peer.clone(), resp.peer_last_seen);
                    let added = merge_incoming(&mut conversations, &peer, resp.peer_messages);
                    if !added.is_empty() {
                        play_notification_sound();
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Info,
                            format!("Received {} message(s)", added.len()),
                        );
                    }
                }
                Err(
                    e @ ClientError::Application(
                        ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                    ),
                ) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Warn,
                        format!("Session lost while polling chat: {e}"),
                    );
                    if current_session_id(session) == Some(captured_session_id) {
                        session_lost.set(true);
                    }
                    break;
                }
                Err(e) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Error,
                        format!("Poll failed: {e}"),
                    );
                    refresh_failed.set(true);
                }
            }
        }
    });

    let unread_contacts = authed.unread_contacts;
    let contacts_refresh = authed.contacts_refresh;

    // Contacts polling. Calls `refresh_contacts` immediately on mount so the
    // sidebar populates within seconds of sign-in, then again every
    // CONTACTS_POLL_INTERVAL_SECS. Also wakes early when the user taps the
    // sidebar refresh button (which bumps `contacts_refresh`).
    use_future(move || async move {
        let captured_session_id = initial_session_id;
        let mut last_refresh_seen: u64 = *contacts_refresh.peek();
        let mut triggered_by_refresh = false;
        loop {
            if session.read().is_some() {
                let alive = refresh_contacts(
                    state,
                    session,
                    captured_session_id,
                    contacts,
                    unread_contacts,
                    selected_peer,
                    session_lost,
                    logs,
                    next_log_id,
                    triggered_by_refresh,
                )
                .await;
                if !alive {
                    return;
                }
            }
            triggered_by_refresh = false;
            // Sleep in 1s slices so a refresh-button press wakes us up well
            // before the full CONTACTS_POLL_INTERVAL elapses.
            for _ in 0..CONTACTS_POLL_INTERVAL_SECS {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let current_refresh = *contacts_refresh.peek();
                if current_refresh != last_refresh_seen {
                    last_refresh_seen = current_refresh;
                    triggered_by_refresh = true;
                    break;
                }
            }
        }
    });

    let peer = selected_peer.read().clone();
    rsx! {
        div { class: "flex h-full w-full overflow-hidden bg-background",
            aside {
                class: if peer.is_some() {
                    "hidden md:flex h-full w-full md:w-96 shrink-0 flex-col border-r border-border bg-sidebar"
                } else {
                    "flex h-full w-full md:w-96 shrink-0 flex-col border-r border-border bg-sidebar"
                },
                ChatSidebar { state, authed, me_name: me_name.clone() }
            }
            main {
                class: if peer.is_some() {
                    "flex h-full min-w-0 flex-1 flex-col"
                } else {
                    "hidden md:flex h-full min-w-0 flex-1 flex-col"
                },
                match peer.clone() {
                    Some(peer_name) => rsx! {
                        ChatView {
                            state,
                            authed,
                            peer_name,
                            loading_messages,
                            refreshing_chat,
                            refresh_failed,
                        }
                    },
                    None => rsx! { EmptyState {} },
                }
            }
        }
    }
}

/// Read the live session id from a session signal, returning `None` if the
/// signal has been cleared (e.g. logout). Used by spawned tasks to gate
/// `session_lost` on the captured-vs-current session, so a task that started
/// before logout can't pop the modal against a fresh session.
fn current_session_id(session: Signal<Option<IglooSession>>) -> Option<SessionId> {
    session.read().as_ref().map(|s| s.id)
}

#[component]
fn ChatSidebar(state: AppState, authed: AuthedState, me_name: UserName) -> Element {
    let AppState {
        mut screen,
        toasts,
        next_toast_id,
        ..
    } = state;
    let conversations = authed.conversations;
    let contacts = authed.contacts;
    let unread_contacts = authed.unread_contacts;
    let mut contacts_refresh = authed.contacts_refresh;
    let mut selected_peer = authed.selected_peer;
    let session = authed.session;
    let mut state = state;

    let mut search = use_signal(String::new);
    let mut show_new_chat = use_signal(|| false);
    let mut new_peer_input = use_signal(String::new);
    let mut new_peer_error = use_signal(String::new);
    let mut checking_peer = use_signal(|| false);

    let mut conversations_sig = conversations;
    let logout_title = if me_name.is_empty() {
        "Log out".to_string()
    } else {
        format!("Log out {me_name}")
    };

    let rows: Vec<(UserName, String, i64)> = {
        let convos = conversations.read();
        let mut list: Vec<(UserName, String, i64)> = convos
            .iter()
            .map(|(peer, msgs)| {
                let (last, ts) = msgs
                    .last()
                    .map(|m| {
                        let prefix = if m.is_me { "You: " } else { "" };
                        (format!("{prefix}{}", m.content()), m.ts as i64)
                    })
                    .unwrap_or_else(|| ("No messages yet".to_string(), 0));
                (peer.clone(), last, ts)
            })
            .collect();
        for peer in contacts.read().iter() {
            if !convos.contains_key(peer) {
                list.push((peer.clone(), String::new(), 0));
            }
        }
        list.sort_by(|a, b| b.2.cmp(&a.2));
        list
    };

    let filter = search.read().to_lowercase();
    // Read `unread_contacts` once during render so Dioxus subscribes the
    // sidebar to it and re-renders when the polling loop updates the set.
    let unread_set: std::collections::HashSet<UserName> = unread_contacts.read().clone();
    let visible: Vec<(UserName, String, i64, bool)> = rows
        .into_iter()
        .filter(|(peer, _, _)| filter.is_empty() || peer.to_lowercase().contains(&filter))
        .map(|(peer, last, ts)| {
            let unread = unread_set.contains(&peer);
            (peer, last, ts, unread)
        })
        .collect();

    let current_selected = selected_peer.read().clone();
    let me_display = me_name.clone();

    rsx! {
        div { class: "flex items-center gap-3 border-b border-border px-3 py-3",
            Avatar { name: me_display.clone(), size: 40 }
            div { class: "flex min-w-0 flex-1 flex-col",
                span { class: "truncate font-medium text-foreground", "{me_display}" }
            }
            button {
                class: "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                title: "Settings",
                onclick: move |_| screen.set(Screen::Settings),
                Icon { icon: LdSettings, width: 18, height: 18 }
            }
            button {
                class: "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                title: "{logout_title}",
                onclick: move |_| state.clear_user_state(),
                Icon { icon: LdLogOut, width: 18, height: 18 }
            }
        }
        header { class: "flex items-center gap-3 px-3 py-3 border-b border-border",
            div { class: "relative flex-1",
                div { class: "pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground",
                    Icon { icon: LdSearch, width: 16, height: 16 }
                }
                input {
                    r#type: "text",
                    placeholder: "Search",
                    value: "{search}",
                    class: "h-10 w-full rounded-full border-0 bg-secondary pl-10 pr-3 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none",
                    oninput: move |e| search.set(e.value()),
                }
            }
            button {
                class: "flex h-10 w-10 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                title: "Refresh contacts and check for new messages",
                onclick: move |_| {
                    let current = *contacts_refresh.peek();
                    contacts_refresh.set(current.wrapping_add(1));
                    show_toast(
                        toasts,
                        next_toast_id,
                        ToastKind::Info,
                        "Refreshing contacts…".to_string(),
                    );
                },
                Icon { icon: LdRefreshCw, width: 18, height: 18 }
            }
            button {
                class: "flex h-10 w-10 items-center justify-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90",
                title: "Start a new chat",
                onclick: move |_| {
                    let was = *show_new_chat.read();
                    show_new_chat.set(!was);
                    new_peer_error.set(String::new());
                },
                Icon { icon: LdPlus, width: 18, height: 18 }
            }
        }

        if show_new_chat() {
            div { class: "flex flex-col gap-2 border-b border-border p-3 bg-card",
                label { class: "text-xs font-medium text-muted-foreground", "Start chat with username" }
                div { class: "flex gap-2",
                    input {
                        r#type: "text",
                        placeholder: "e.g. alice",
                        value: "{new_peer_input}",
                        autocapitalize: "none",
                        autocorrect: "off",
                        class: "h-9 flex-1 rounded-lg border border-border bg-secondary px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                        oninput: move |e| new_peer_input.set(e.value().to_lowercase()),
                    }
                    button {
                        class: "h-9 rounded-lg bg-primary px-3 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-60",
                        disabled: checking_peer(),
                        onclick: move |_| {
                            let name = new_peer_input.read().trim().to_string();
                            if name.is_empty() {
                                new_peer_error.set("Enter a username".into());
                                return;
                            }
                            if checking_peer() {
                                return;
                            }
                            if session.read().is_none() {
                                new_peer_error.set("Not connected".into());
                                return;
                            }
                            new_peer_error.set(String::new());
                            checking_peer.set(true);
                            spawn(async move {
                                let body = RequestBody::GetMessages(GetChatRequest {
                                    from: name.clone(),
                                });
                                let peer_for_op = name.clone();
                                let result = state
                                    .send_body(body, |arc, sender| async move {
                                        let mut guard = arc.lock().await;
                                        ops::get_chat(&mut guard, &sender, peer_for_op).await
                                    })
                                    .await;
                                match result {
                                    Ok(resp) => {
                                        // The validation call consumes any unread messages on
                                        // the server, so merge them here before the polling
                                        // loop takes over.
                                        merge_incoming(
                                            &mut conversations_sig,
                                            &name,
                                            resp.peer_messages,
                                        );
                                        conversations_sig
                                            .write()
                                            .entry(name.clone())
                                            .or_default();
                                        selected_peer.set(Some(name));
                                        new_peer_input.set(String::new());
                                        show_new_chat.set(false);
                                    }
                                    Err(ClientError::Application(ErrorCode::UserNotFound)) => {
                                        new_peer_error.set("User does not exist".into());
                                    }
                                    Err(e) => {
                                        new_peer_error.set(format!(
                                            "Could not start chat: {}",
                                            e.to_user_display()
                                        ));
                                    }
                                }
                                checking_peer.set(false);
                            });
                        },
                        if checking_peer() { "Checking…" } else { "Start" }
                    }
                }
                if !new_peer_error.read().is_empty() {
                    p { class: "text-xs text-destructive", "{new_peer_error}" }
                }
            }
        }

        div { class: "flex-1 overflow-y-auto",
            if visible.is_empty() {
                div { class: "px-4 py-8 text-center text-sm text-muted-foreground",
                    "No chats yet. Tap + to start one."
                }
            } else {
                for (peer, last, _, unread) in visible {
                    ChatRow {
                        key: "{peer}",
                        peer: peer.clone(),
                        last_message: last,
                        selected: current_selected.as_ref() == Some(&peer),
                        unread,
                        on_select: move |_| selected_peer.set(Some(peer.clone())),
                    }
                }
            }
        }
    }
}

#[component]
fn ChatRow(
    peer: UserName,
    last_message: String,
    selected: bool,
    unread: bool,
    on_select: EventHandler<()>,
) -> Element {
    let row_class = if selected {
        "flex w-full items-center gap-3 px-3 py-2 text-left bg-primary/20"
    } else {
        "flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-secondary/50"
    };
    rsx! {
        button {
            class: "{row_class}",
            onclick: move |_| on_select.call(()),
            Avatar { name: peer.clone(), size: 48 }
            div { class: "flex min-w-0 flex-1 flex-col",
                div { class: "flex items-center justify-between gap-2",
                    span { class: "truncate font-medium text-foreground", "{peer}" }
                    if unread {
                        span {
                            class: "h-3 w-3 shrink-0 rounded-full bg-blue-500",
                            title: "New messages",
                        }
                    }
                }
                p { class: "truncate text-sm text-muted-foreground", "{last_message}" }
            }
        }
    }
}

#[component]
fn Avatar(name: UserName, size: u32) -> Element {
    let url = avatar_url(&name);
    let inits = initials(&name);
    let text_size = if size >= 40 { "text-sm" } else { "text-xs" };
    rsx! {
        div {
            class: "relative flex items-center justify-center overflow-hidden rounded-full bg-primary text-primary-foreground {text_size}",
            style: "width: {size}px; height: {size}px; flex-shrink: 0;",
            img {
                src: "{url}",
                alt: "{name}",
                class: "absolute inset-0 h-full w-full object-cover",
                onerror: move |_| {},
            }
            span { class: "font-medium", "{inits}" }
        }
    }
}

#[component]
fn ChatView(
    state: AppState,
    authed: AuthedState,
    peer_name: UserName,
    loading_messages: Signal<bool>,
    refreshing_chat: Signal<bool>,
    refresh_failed: Signal<bool>,
) -> Element {
    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let session = authed.session;
    let mut conversations = authed.conversations;
    let mut selected_peer = authed.selected_peer;
    let peer_last_seen = authed.peer_last_seen;
    let transfers = authed.transfers;

    let session_id = authed.session_id();
    let max_labels = state.settings.read().max_labels;
    let peer_last_seen_label = peer_last_seen
        .read()
        .get(&peer_name)
        .copied()
        .map(format_last_seen);

    let mut message_input = use_signal(String::new);
    let mut status = use_signal(String::new);
    let mut sending = use_signal(|| false);
    let recording: Signal<Option<RecordingState>> = use_signal(|| None);
    let mut recording_elapsed_secs = use_signal(|| 0u32);

    // Lock the input affordances while any transfer is active. Server caps
    // per-user inflight buffers at 1 (`server/src/app.rs:70`), so we serialise
    // before we ever hit the wire.
    let upload_locked = transfers
        .read()
        .values()
        .any(|t| t.kind == TransferKind::Upload && !t.stage.is_terminal());

    let peer_for_send = peer_name.clone();
    let send = use_callback(move |_: ()| {
        let content = message_input.read().trim().to_string();
        if content.is_empty() || *sending.read() {
            return;
        }
        let limit_body = RequestBody::SendTextMessage(SendTextMessageRequest {
            to: peer_for_send.clone(),
            content: content.clone(),
        });
        if remaining_chars_for(&limit_body, session_id, max_labels) <= 0 {
            return;
        }
        if session.read().is_none() {
            return;
        }
        let peer = peer_for_send.clone();

        let now = now_millis();
        let mut optimistic = ChatMessage::text(content.clone(), now, true);
        optimistic.send_status = Some(SendStatus::Sending);
        conversations
            .write()
            .entry(peer.clone())
            .or_default()
            .push(optimistic);
        message_input.set(String::new());
        sending.set(true);
        status.set(String::new());

        spawn_send_text(state, authed, peer, content, now, Some(sending));
    });

    let remaining: i64 = {
        let body = RequestBody::SendTextMessage(SendTextMessageRequest {
            to: peer_name.clone(),
            content: message_input.read().clone(),
        });
        remaining_chars_for(&body, session_id, max_labels)
    };

    let messages: Vec<ChatMessage> = conversations
        .read()
        .get(&peer_name)
        .cloned()
        .unwrap_or_default();
    let messages_len = messages.len();
    let has_text = !message_input.read().trim().is_empty();
    let can_send = has_text && remaining > 0;

    // Keep the chat scrolled to the bottom when messages arrive, the peer
    // changes, or the container first mounts. The effect's reactive context
    // subscribes to `selected_peer`, `conversations`, and `messages_container`,
    // so it re-runs on any of those changes.
    let mut messages_container: Signal<Option<Rc<MountedData>>> = use_signal(|| None);
    use_effect(move || {
        let active_peer = selected_peer.read().clone();
        let _ = active_peer
            .as_ref()
            .and_then(|p| conversations.read().get(p).map(|v| v.len()))
            .unwrap_or(0);
        let Some(el) = messages_container.read().clone() else {
            return;
        };
        spawn(async move {
            let Ok(size) = el.get_scroll_size().await else {
                return;
            };
            let _ = el
                .scroll(
                    dioxus::html::geometry::PixelsVector2D::new(0.0, size.height),
                    ScrollBehavior::Instant,
                )
                .await;
        });
    });

    let bg_pattern = "url(\"data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%23334155' fill-opacity='0.1'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E\")";

    // Attach-file handler: an `<input type="file">` rendered into the rsx tree
    // surfaces a `FormEvent` whose `.files()` exposes the picked `FileData`.
    // The `attach_key` counter forces the input to remount after each pick so
    // selecting the same filename twice in a row still fires `oninput`.
    let mut attach_key = use_signal(|| 0u64);
    let peer_for_attach = peer_name.clone();
    let on_attach_input = move |evt: FormEvent| {
        if upload_locked {
            return;
        }
        let mut files = evt.files();
        if let Some(file) = files.drain(..).next() {
            spawn_send_file_from_data(state, authed, peer_for_attach.clone(), file);
            let next = *attach_key.read() + 1;
            attach_key.set(next);
        }
    };

    let mut recording_sig = recording;
    let peer_for_voice = peer_name.clone();
    let on_voice_press = move |_| {
        if upload_locked {
            return;
        }
        let already_recording = recording_sig.read().is_some();
        if already_recording {
            finalize_recording(state, authed, peer_for_voice.clone(), recording_sig, None);
        } else {
            // On Android, RECORD_AUDIO is a dangerous permission that must be
            // requested at runtime — manifest declaration alone is not enough.
            match crate::audio::ensure_audio_permission() {
                Err(e) => {
                    log_event(logs, next_log_id, LogLevel::Error, format!("Permission check: {e}"));
                    show_toast(state.toasts, state.next_toast_id, ToastKind::Error, "Microphone unavailable.".to_string());
                }
                Ok(false) => {
                    // Dialog was launched; user must grant and tap Record again.
                    show_toast(state.toasts, state.next_toast_id, ToastKind::Info, "Please grant microphone permission and try again.".to_string());
                }
                Ok(true) => {
                    match crate::audio::Recorder::start() {
                        Ok(rec) => {
                            let generation = REC_GEN.fetch_add(1, Ordering::Relaxed);
                            recording_sig.set(Some(RecordingState {
                                recorder: rec,
                                generation,
                            }));
                            recording_elapsed_secs.set(0);
                            spawn(async move {
                                loop {
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                    let elapsed_ms = match recording_sig.read().as_ref() {
                                        Some(s) if s.generation == generation => s.recorder.elapsed_ms(),
                                        _ => break,
                                    };
                                    recording_elapsed_secs.set(elapsed_ms / 1000);
                                }
                            });
                            let peer_for_timer = peer_for_voice.clone();
                            spawn(async move {
                                tokio::time::sleep(Duration::from_millis(
                                    crate::audio::MAX_VOICE_DURATION_MS as u64,
                                ))
                                .await;
                                finalize_recording(
                                    state,
                                    authed,
                                    peer_for_timer,
                                    recording_sig,
                                    Some(generation),
                                );
                            });
                        }
                        Err(e) => {
                            log_event(logs, next_log_id, LogLevel::Error, format!("Microphone unavailable: {e}"));
                            show_toast(state.toasts, state.next_toast_id, ToastKind::Error, format!("Microphone unavailable: {e}"));
                        }
                    }
                }
            }
        }
    };

    let on_voice_cancel = move |_| {
        let st = recording_sig.write().take();
        if let Some(s) = st {
            let _ = s.recorder.stop();
        }
    };

    let is_recording = recording.read().is_some();

    rsx! {
        header { class: "flex items-center justify-between border-b border-border bg-card px-4 py-2",
            div { class: "flex items-center gap-3",
                button {
                    class: "md:hidden flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                    title: "Back",
                    onclick: move |_| selected_peer.set(None),
                    Icon { icon: LdArrowLeft, width: 18, height: 18 }
                }
                Avatar { name: peer_name.clone(), size: 40 }
                div { class: "flex flex-col",
                    span { class: "font-medium text-foreground", "{peer_name}" }
                    div { class: "flex items-center gap-1.5 text-xs text-muted-foreground",
                        if let Some(label) = peer_last_seen_label.as_ref() {
                            span { "{label}" }
                        }
                        if refreshing_chat() {
                            span { class: "inline-flex h-3 w-3 items-center justify-center text-muted-foreground",
                                Spinner { size: 10 }
                            }
                            span { "(refreshing…)" }
                        } else if refresh_failed() {
                            span { class: "text-destructive", "refresh failed" }
                        }
                    }
                }
            }
        }

        div {
            class: "flex-1 overflow-y-auto px-4 py-4",
            style: "background-image: {bg_pattern};",
            onmounted: move |evt| messages_container.set(Some(evt.data())),
            div { class: "mx-auto flex max-w-3xl flex-col gap-1",
                if messages.is_empty() {
                    if loading_messages() {
                        div { class: "flex flex-col items-center justify-center gap-2 py-16",
                            Spinner { size: 24 }
                            span { class: "text-sm text-gray-400", "Loading messages…" }
                        }
                    } else {
                        div { class: "flex flex-1 items-center justify-center py-16 text-sm text-muted-foreground",
                            "No messages yet. Start the conversation!"
                        }
                    }
                } else {
                    if loading_messages() {
                        div { class: "flex flex-col items-center justify-center gap-2 py-4",
                            Spinner { size: 24 }
                            span { class: "text-sm text-gray-400", "Loading messages…" }
                        }
                    }
                    for (idx, msg) in messages.iter().enumerate() {
                        {
                            let next_is_me = messages.get(idx + 1).map(|m| m.is_me);
                            let show_tail = idx == messages_len - 1 || next_is_me != Some(msg.is_me);
                            let peer_for_dl = peer_name.clone();
                            rsx! {
                                MessageBubble {
                                    key: "{msg.ts}-{idx}",
                                    state,
                                    authed,
                                    peer: peer_for_dl,
                                    msg: msg.clone(),
                                    show_tail,
                                }
                            }
                        }
                    }
                }
            }
        }

        if is_recording {
            {
                let elapsed = recording_elapsed_secs().min(crate::audio::MAX_VOICE_DURATION_MS / 1000);
                let max_secs = crate::audio::MAX_VOICE_DURATION_MS / 1000;
                let remaining_secs = max_secs.saturating_sub(elapsed);
                rsx! {
                    div { class: "border-t border-border bg-destructive/10 px-4 py-2",
                        div { class: "mx-auto flex max-w-3xl items-center gap-3 text-sm text-destructive",
                            span {
                                class: "inline-block h-2 w-2 rounded-full bg-destructive",
                                style: "animation: pulse 1s infinite;",
                            }
                            span { class: "font-medium", "Recording… release to send" }
                            span { class: "tabular-nums",
                                "0:{elapsed:02} / 0:{max_secs:02} ({remaining_secs}s left)"
                            }
                        }
                    }
                }
            }
        }

        footer { class: "border-t border-border bg-card px-4 py-3",
            div { class: "mx-auto flex max-w-3xl items-end gap-2",
                {
                    {
                        if !is_recording {
                            let label_class = if upload_locked {
                                "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground opacity-40 cursor-not-allowed"
                            } else {
                                "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground cursor-pointer"
                            };
                            let label_title = if upload_locked { "An upload is already in progress" } else { "Attach file" };
                            rsx! {
                                label {
                                    class: label_class,
                                    title: label_title,
                                    Icon { icon: LdPaperclip, width: 18, height: 18 }
                                    input {
                                        r#type: "file",
                                        accept: "*/*",
                                        style: "display: none;",
                                        disabled: upload_locked,
                                        key: "{attach_key}",
                                        oninput: on_attach_input,
                                    }
                                }
                            }
                        } else {
                            rsx! { div {} }
                        }
                    }
                }
                div { class: "relative flex-1",
                    textarea {
                        placeholder: if is_recording { "Recording — tap mic again to send" } else { "Write a message…" },
                        rows: 1,
                        value: "{message_input}",
                        disabled: sending() || is_recording,
                        class: "max-h-32 min-h-10 w-full resize-none rounded-xl bg-secondary px-4 py-2.5 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none disabled:opacity-60",
                        oninput: move |e| message_input.set(e.value()),
                        onkeydown: move |e| {
                            if e.key() == Key::Enter && !e.modifiers().shift() {
                                e.prevent_default();
                                send.call(());
                            }
                        },
                    }
                }
                {
                    {
                        if is_recording {
                            rsx! {
                                button {
                                    class: "flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-secondary text-muted-foreground hover:text-foreground",
                                    title: "Discard recording",
                                    onclick: on_voice_cancel,
                                    Icon { icon: LdTrash, width: 18, height: 18 }
                                }
                                button {
                                    class: "flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-destructive text-destructive-foreground hover:opacity-90",
                                    title: "Stop and send",
                                    onclick: on_voice_press,
                                    Icon { icon: LdSquare, width: 16, height: 16 }
                                }
                            }
                        } else {
                            rsx! {
                                button {
                                    class: if upload_locked {
                                        "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground opacity-40"
                                    } else {
                                        "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground"
                                    },
                                    disabled: upload_locked,
                                    title: if upload_locked { "An upload is already in progress" } else { "Record voice" },
                                    onclick: on_voice_press,
                                    Icon { icon: LdMic, width: 18, height: 18 }
                                }
                            }
                        }
                    }
                }
                button {
                    class: "flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50",
                    disabled: sending() || !can_send || is_recording,
                    onclick: move |_| send.call(()),
                    if sending() {
                        Spinner { size: 18 }
                    } else {
                        Icon { icon: LdSend, width: 18, height: 18 }
                    }
                }
            }
            div { class: "mx-auto mt-1 max-w-3xl flex justify-end",
                span {
                    class: if remaining < 10 { "text-xs text-destructive tabular-nums" } else { "text-xs text-muted-foreground tabular-nums" },
                    "{remaining}"
                }
            }
            if !status.read().is_empty() {
                p { class: "mx-auto mt-1 max-w-3xl text-xs text-destructive", "{status}" }
            }
        }
    }
}

struct RecordingState {
    recorder: crate::audio::Recorder,
    /// Monotonic id from `REC_GEN`. The auto-stop timer captures the
    /// generation it spawned for and bails if it doesn't still match the
    /// active recording (user already stopped, cancelled, or restarted).
    generation: u64,
}

static REC_GEN: AtomicU64 = AtomicU64::new(0);

/// Run the same take/stop/send sequence used by both the manual stop button
/// and the 10-second auto-stop timer. `expected_generation` filters the
/// timer path: it only finalizes if the active recording still matches the
/// generation the timer was spawned for.
fn finalize_recording(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    mut recording_sig: Signal<Option<RecordingState>>,
    expected_generation: Option<u64>,
) {
    let should_take = match recording_sig.read().as_ref() {
        Some(s) => expected_generation.is_none_or(|g| s.generation == g),
        None => false,
    };
    if !should_take {
        return;
    }
    let st = recording_sig.write().take();
    if let Some(state_rec) = st {
        let elapsed = state_rec.recorder.elapsed_ms();
        match state_rec.recorder.stop() {
            Ok((bytes, _captured_ms)) => {
                let duration_ms = elapsed.max(1);
                spawn_send_voice(state, authed, peer, bytes, duration_ms);
            }
            Err(e) => {
                log_event(
                    state.logs,
                    state.next_log_id,
                    LogLevel::Error,
                    format!("Recording failed: {e}"),
                );
            }
        }
    }
}

#[component]
fn MessageBubble(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg: ChatMessage,
    show_tail: bool,
) -> Element {
    let wrap_class = if msg.is_me {
        "flex justify-end"
    } else {
        "flex justify-start"
    };
    let mut bubble_class = String::from("relative max-w-md px-3 py-2 rounded-xl text-foreground ");
    bubble_class.push_str(if msg.is_me {
        "bg-message-out"
    } else {
        "bg-message-in"
    });
    if show_tail && msg.is_me {
        bubble_class.push_str(" rounded-br-sm");
    } else if show_tail {
        bubble_class.push_str(" rounded-bl-sm");
    }

    let transfer = msg
        .transfer_id
        .and_then(|id| authed.transfers.read().get(&id).cloned());

    let is_text = matches!(&msg.body, MessageBody::Text { .. });
    let send_status = if is_text && msg.is_me {
        msg.send_status.clone()
    } else {
        None
    };

    let text_content = if let MessageBody::Text { content } = &msg.body {
        Some(content.clone())
    } else {
        None
    };

    rsx! {
        div { class: "{wrap_class}",
            div { class: "{bubble_class}",
                {
                    match &msg.body {
                        MessageBody::Text { content } => rsx! {
                            p { class: "whitespace-pre-wrap break-words text-sm leading-relaxed", "{content}" }
                        },
                        MessageBody::Voice { duration_ms, .. } => rsx! {
                            VoiceBubble {
                                state,
                                authed,
                                peer: peer.clone(),
                                msg: msg.clone(),
                                duration_ms: *duration_ms,
                                transfer: transfer.clone(),
                            }
                        },
                        MessageBody::File { filename, size, .. } => rsx! {
                            FileBubble {
                                state,
                                authed,
                                peer: peer.clone(),
                                msg: msg.clone(),
                                filename: filename.clone(),
                                size: *size,
                                transfer: transfer.clone(),
                            }
                        },
                    }
                }
                if let Some(status) = send_status.as_ref() {
                    SendStatusRow {
                        state,
                        authed,
                        peer: peer.clone(),
                        ts: msg.ts,
                        content: text_content.clone().unwrap_or_default(),
                        status: status.clone(),
                    }
                }
                if let Some(t) = transfer.as_ref() {
                    TransferRow {
                        state,
                        authed,
                        transfer: t.clone(),
                    }
                }
            }
        }
    }
}

/// Inline status row for outgoing text bubbles: clock while sending, check
/// once delivered, clickable "resend" text on failure (mirrors the
/// dismiss/cancel affordance `TransferRow` uses for file/voice errors).
#[component]
fn SendStatusRow(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    ts: u64,
    content: String,
    status: SendStatus,
) -> Element {
    let (color, tooltip) = match &status {
        SendStatus::Sending => ("text-muted-foreground", "Sending…".to_string()),
        SendStatus::Sent => ("text-muted-foreground", "Sent".to_string()),
        SendStatus::Failed(err) => ("text-destructive", format!("Send failed: {err}")),
    };
    let on_resend = move |_| {
        spawn_send_text(state, authed, peer.clone(), content.clone(), ts, None);
    };
    rsx! {
        div {
            class: "mt-1 flex items-center justify-end gap-2 text-xs {color}",
            title: "{tooltip}",
            match &status {
                SendStatus::Sending => rsx! { Icon { icon: LdClock, width: 12, height: 12 } },
                SendStatus::Sent => rsx! { Icon { icon: LdCheck, width: 12, height: 12 } },
                SendStatus::Failed(_) => rsx! {
                    button {
                        class: "rounded px-1 hover:underline",
                        onclick: on_resend,
                        "resend"
                    }
                },
            }
        }
    }
}

#[component]
fn TransferRow(state: AppState, authed: AuthedState, transfer: TransferState) -> Element {
    let percent = transfer.stage.percent().unwrap_or(0);
    let label = match &transfer.stage {
        TransferStage::Active { transferred, total } => {
            format!(
                "{} / {}",
                human_bytes(*transferred as u64),
                human_bytes(*total as u64)
            )
        }
        TransferStage::Submitting => "finalising…".to_string(),
        TransferStage::Finalizing => "saving…".to_string(),
        TransferStage::Completed => "done".to_string(),
        TransferStage::Cancelled => "cancelled".to_string(),
        TransferStage::Failed {
            reason,
            transferred,
            total,
        } => {
            format!(
                "failed at {} / {} — {reason}",
                human_bytes(*transferred as u64),
                human_bytes(*total as u64)
            )
        }
        TransferStage::Error(e) => format!("error: {e}"),
    };
    let transfer_id = transfer.id;
    let stage = transfer.stage.clone();
    let cancel_flag = transfer.cancel.clone();
    let transfers_sig = authed.transfers;
    let cancel_label = transfer.label.clone();
    let cancel_kind = transfer.kind;
    rsx! {
        div { class: "mt-2 flex flex-col gap-1",
            ProgressBar { percent }
            div { class: "flex items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums",
                span { "{label}" }
                div { class: "flex items-center gap-1",
                    match stage {
                        TransferStage::Active { .. } | TransferStage::Submitting | TransferStage::Finalizing => rsx! {
                            button {
                                class: "rounded px-1 hover:text-foreground",
                                onclick: move |_| {
                                    cancel_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                                    // Log the click immediately. The task observes
                                    // `cancel` at the next chunk boundary and emits
                                    // the "Cancelled upload/download" log from
                                    // finalize_upload — but if the driver task is
                                    // somehow not running (orphan row), at least
                                    // the click itself is recorded.
                                    log_event(
                                        state.logs,
                                        state.next_log_id,
                                        LogLevel::Info,
                                        format!(
                                            "Cancel requested for {cancel_kind:?} {cancel_label} (transfer_id={transfer_id})"
                                        ),
                                    );
                                },
                                "cancel"
                            }
                        },
                        TransferStage::Failed { .. } => rsx! {
                            button {
                                class: "rounded px-1 hover:text-foreground",
                                onclick: move |_| spawn_resume_upload(state, authed, transfer_id),
                                "resume"
                            }
                            button {
                                class: "rounded px-1 hover:text-foreground",
                                onclick: move |_| delete_upload(state, authed, transfer_id),
                                "delete"
                            }
                        },
                        TransferStage::Error(_) => rsx! {
                            button {
                                class: "rounded px-1 hover:text-foreground",
                                onclick: move |_| {
                                    let mut tr = transfers_sig;
                                    tr.write().remove(&transfer_id);
                                },
                                "dismiss"
                            }
                        },
                        _ => rsx! {},
                    }
                }
            }
        }
    }
}

#[component]
fn VoiceBubble(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg: ChatMessage,
    duration_ms: u32,
    transfer: Option<TransferState>,
) -> Element {
    let active = transfer
        .as_ref()
        .map(|t| !t.stage.is_terminal())
        .unwrap_or(false);
    let MessageBody::Voice { media_id, size, .. } = msg.body else {
        return rsx! { span {} };
    };
    let dur_label = format!("{:.1}s", duration_ms as f32 / 1000.0);
    let cached_blob: Option<Vec<u8>> = authed
        .media_blobs
        .read()
        .get(&(peer.clone(), msg.ts))
        .cloned();
    let downloaded = cached_blob.is_some();
    let saved_path: Option<PathBuf> = authed
        .media_paths
        .read()
        .get(&(peer.clone(), msg.ts))
        .cloned();

    let my_key = (peer.clone(), msg.ts);
    let is_playing = authed.voice_playing.read().as_ref() == Some(&my_key);

    let peer_for_play = peer.clone();
    let cached_for_play = cached_blob.clone();
    let on_play = move |_| {
        if is_playing {
            let _ = crate::audio::stop_voice();
            return;
        }
        // Block playback only while the transfer is *running*. We deliberately
        // ignore `msg.transfer_id` here — a Failed upload still has a
        // transfer_id set, but its WAV stays cached so the user can replay
        // before deciding to Resume or Delete.
        if active {
            return;
        }
        if let Some(bytes) = cached_for_play.clone() {
            spawn_play_cached_voice(state, authed, peer_for_play.clone(), msg.ts, bytes);
        } else if !msg.is_me {
            // Outgoing messages have media_id == 0 and no server copy to
            // download — the cache is the only source. If it's gone (e.g.
            // upload permanently failed and we evicted), do nothing.
            spawn_play_voice(state, authed, peer_for_play.clone(), msg.ts, media_id, size);
        }
    };

    let suggested = format!("voice-{}.wav", msg.ts);
    let show_save = downloaded && !msg.is_me;
    let peer_for_form = peer.clone();
    let play_title = if is_playing {
        format!("Pause voice ({dur_label})")
    } else {
        format!("Play voice ({dur_label})")
    };
    rsx! {
        div { class: "flex flex-col gap-2",
            div { class: "flex items-center gap-3",
                button {
                    class: "flex h-9 w-9 items-center justify-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50",
                    disabled: active,
                    title: play_title,
                    onclick: on_play,
                    if is_playing {
                        Icon { icon: LdPause, width: 16, height: 16 }
                    } else {
                        Icon { icon: LdPlay, width: 16, height: 16 }
                    }
                }
                div { class: "flex min-w-0 flex-1 flex-col",
                    span { class: "text-sm font-medium", "Voice message" }
                    span { class: "text-xs text-muted-foreground tabular-nums",
                        "{dur_label} · {human_bytes(size as u64)}"
                    }
                    if show_save {
                        DownloadedHint { saved_path: saved_path.clone() }
                    } else if !msg.is_me && !downloaded {
                        ServerStorageHint {}
                    }
                }
            }
            if show_save {
                SaveButton {
                    state,
                    authed,
                    peer: peer_for_form,
                    msg_ts: msg.ts,
                    suggested,
                }
            }
        }
    }
}

#[component]
fn FileBubble(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg: ChatMessage,
    filename: String,
    size: u32,
    transfer: Option<TransferState>,
) -> Element {
    let active = transfer
        .as_ref()
        .map(|t| !t.stage.is_terminal())
        .unwrap_or(false);
    let MessageBody::File { media_id, .. } = msg.body else {
        return rsx! { span {} };
    };
    let downloaded = authed
        .media_blobs
        .read()
        .contains_key(&(peer.clone(), msg.ts));
    let saved_path: Option<PathBuf> = authed
        .media_paths
        .read()
        .get(&(peer.clone(), msg.ts))
        .cloned();

    let filename_for_dl = filename.clone();
    let peer_for_dl = peer.clone();
    let on_download = move |_| {
        if !msg.is_me && !active && msg.transfer_id.is_none() && !downloaded {
            spawn_download_file(
                state,
                authed,
                peer_for_dl.clone(),
                msg.ts,
                media_id,
                filename_for_dl.clone(),
                size,
            );
        }
    };

    let suggested = filename.clone();
    let show_save = downloaded && !msg.is_me;
    let peer_for_form = peer.clone();
    rsx! {
        div { class: "flex flex-col gap-2",
            div { class: "flex items-center gap-3",
                div { class: "flex h-9 w-9 items-center justify-center rounded-lg bg-secondary text-muted-foreground",
                    Icon { icon: LdFile, width: 16, height: 16 }
                }
                div { class: "min-w-0 flex flex-1 flex-col",
                    span { class: "truncate text-sm font-medium", "{filename}" }
                    span { class: "text-xs text-muted-foreground tabular-nums", "{human_bytes(size as u64)}" }
                    if show_save {
                        DownloadedHint { saved_path: saved_path.clone() }
                    } else if !msg.is_me && !downloaded {
                        ServerStorageHint {}
                    }
                }
                if !msg.is_me && !downloaded {
                    button {
                        class: "flex h-9 w-9 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground disabled:opacity-50",
                        disabled: active,
                        title: "Download",
                        onclick: on_download,
                        Icon { icon: LdDownload, width: 16, height: 16 }
                    }
                }
            }
            if show_save {
                SaveButton {
                    state,
                    authed,
                    peer: peer_for_form,
                    msg_ts: msg.ts,
                    suggested,
                }
            }
        }
    }
}

/// "Save…" button rendered under a downloaded media bubble. Opens the native
/// save dialog, writes the cached bytes to the chosen path, and records it in
/// `media_paths` so the bubble shows the saved location.
#[component]
fn SaveButton(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg_ts: u64,
    suggested: String,
) -> Element {
    let peer_for_btn = peer.clone();
    rsx! {
        div { class: "flex items-center gap-2",
            button {
                class: "h-8 rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground hover:bg-primary/90",
                onclick: move |_| {
                    spawn_save_blob(
                        state,
                        authed,
                        peer_for_btn.clone(),
                        msg_ts,
                        suggested.clone(),
                    );
                },
                "Save…"
            }
        }
    }
}

/// Tiny helper under downloaded media. Shows the disclaimer that media is
/// one-shot on the server and, once the user has saved a copy to disk, the
/// chosen path.
#[component]
fn DownloadedHint(saved_path: Option<PathBuf>) -> Element {
    let path_display = saved_path.as_ref().map(|p| p.display().to_string());
    rsx! {
        if let Some(p) = path_display {
            span { class: "mt-1 truncate text-[11px] text-muted-foreground", title: "{p}",
                "Saved to {p}"
            }
        }
        span { class: "mt-1 text-[11px] italic text-muted-foreground",
            "Downloaded, the server no longer has this file."
        }
    }
}

/// Tiny disclaimer rendered under incoming voice/file bubbles before the
/// recipient has downloaded the media. The server keeps the blob only until
/// its expiry; once that fires the file is gone and `ReadMedia` returns
/// `NotFound`.
#[component]
fn ServerStorageHint() -> Element {
    rsx! {
        span { class: "mt-1 text-[11px] italic text-muted-foreground",
            "Files are temporarily stored on the server — download to keep them."
        }
    }
}

fn human_bytes(b: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    if b >= MB {
        format!("{:.1} MB", b as f64 / MB as f64)
    } else if b >= KB {
        format!("{:.1} KB", b as f64 / KB as f64)
    } else {
        format!("{b} B")
    }
}

#[component]
fn EmptyState() -> Element {
    rsx! {
        div { class: "flex h-full flex-col items-center justify-center bg-background",
            div { class: "flex h-24 w-24 items-center justify-center rounded-full bg-primary/10",
                Icon { icon: LdMessageSquare, width: 48, height: 48, fill: "rgb(122 162 247)" }
            }
            h2 { class: "mt-6 text-xl font-medium text-foreground", "Select a chat to start messaging" }
            p { class: "mt-2 text-sm text-muted-foreground",
                "Choose from your existing conversations or start a new one"
            }
        }
    }
}

// =====================================================================
// Upload + download spawners
// =====================================================================

/// Send a text message that already has an optimistic bubble at `(peer, ts)`
/// in `conversations`. Flips `send_status` Sending → Sent / Failed so the
/// bubble can render its status icon. `sending` is flipped back to false on
/// completion when provided (the initial-send path uses it; retry passes
/// `None`).
#[allow(clippy::too_many_arguments)]
fn spawn_send_text(
    state: AppState,
    mut authed: AuthedState,
    peer: UserName,
    content: String,
    ts: u64,
    sending: Option<Signal<bool>>,
) {
    // Reset the bubble's status so a previous Failed indicator doesn't linger
    // while the retry is in flight.
    if let Some(msgs) = authed.conversations.write().get_mut(&peer) {
        if let Some(m) = msgs.iter_mut().find(|m| m.is_me && m.ts == ts) {
            m.send_status = Some(SendStatus::Sending);
        }
    }

    let session = authed.session;
    let mut session_lost = authed.session_lost;
    let mut conversations = authed.conversations;

    let captured_session_id = match session.read().as_ref() {
        Some(s) => s.id,
        None => {
            if let Some(mut s) = sending {
                s.set(false);
            }
            return;
        }
    };
    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;

    spawn(async move {
        let body = RequestBody::SendTextMessage(SendTextMessageRequest {
            to: peer.clone(),
            content: content.clone(),
        });
        let peer_for_op = peer.clone();
        let content_for_op = content.clone();
        let result = state
            .send_body(body, |arc, sender| async move {
                let mut guard = arc.lock().await;
                ops::send_message(&mut guard, &sender, peer_for_op, content_for_op).await
            })
            .await;
        match result {
            Ok(()) => {
                let len = content.chars().count();
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Info,
                    format!("Sent message ({len} chars)"),
                );
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(m) = msgs.iter_mut().find(|m| m.is_me && m.ts == ts) {
                        m.send_status = Some(SendStatus::Sent);
                    }
                }
            }
            Err(
                e @ ClientError::Application(
                    ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                ),
            ) => {
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Warn,
                    format!("Session lost while sending: {e}"),
                );
                if current_session_id(session) == Some(captured_session_id) {
                    session_lost.set(true);
                }
            }
            Err(e) => {
                let err_msg = e.to_user_display().to_string();
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Send failed: {e}"),
                );
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(m) = msgs.iter_mut().find(|m| m.is_me && m.ts == ts) {
                        m.send_status = Some(SendStatus::Failed(err_msg));
                    }
                }
                notify_if_network_error(toasts, next_toast_id, &e);
            }
        }
        if let Some(mut s) = sending {
            s.set(false);
        }
    });
}

fn spawn_send_file_from_data(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    file: FileData,
) {
    spawn_forever(async move {
        let filename = file.name();
        let bytes = match file.read_bytes().await {
            Ok(b) => b.to_vec(),
            Err(e) => {
                log_event(
                    state.logs,
                    state.next_log_id,
                    LogLevel::Error,
                    format!("Could not read {filename}: {e}"),
                );
                return;
            }
        };
        if bytes.is_empty() {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Warn,
                format!("Skipping {filename}: empty file"),
            );
            return;
        }
        if bytes.len() > FILE_UPLOAD_CAP {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Error,
                format!(
                    "{filename} is too large ({}); max {}",
                    human_bytes(bytes.len() as u64),
                    human_bytes(FILE_UPLOAD_CAP as u64)
                ),
            );
            return;
        }
        spawn_send_file(state, authed, peer, filename, bytes);
    });
}

fn spawn_send_file(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    filename: String,
    data: Vec<u8>,
) {
    let raw_total = data.len() as u32;
    let compressed = client::compression::compress(&data);
    let total = compressed.len() as u32;
    let session_id = authed.session_id();
    let max_labels = state.settings.read().max_labels;
    let transfer_id = crate::transfer::next_transfer_id();
    let pending = match PendingUpload::new_file(
        transfer_id,
        peer.clone(),
        filename.clone(),
        compressed,
        session_id,
        max_labels,
    ) {
        Ok(p) => p,
        Err(e) => {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Error,
                format!("Could not prepare file upload: {e}"),
            );
            return;
        }
    };

    insert_optimistic_upload(
        authed,
        transfer_id,
        peer.clone(),
        filename.clone(),
        MessageBody::File {
            media_id: 0,
            filename: filename.clone(),
            size: raw_total,
        },
        raw_total,
        pending,
    );

    log_event(
        state.logs,
        state.next_log_id,
        LogLevel::Info,
        format!(
            "Uploading file ({} raw, {} on the wire after zstd)",
            human_bytes(raw_total as u64),
            human_bytes(total as u64),
        ),
    );
    let kind = format!(
        "SendFile(name={filename}, size={})",
        human_bytes(total as u64)
    );
    drive_upload_task(state, authed, transfer_id, peer, filename, kind, "file");
}

fn spawn_send_voice(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    audio: Vec<u8>,
    duration_ms: u32,
) {
    let total = audio.len() as u32;
    let session_id = authed.session_id();
    let max_labels = state.settings.read().max_labels;
    let transfer_id = crate::transfer::next_transfer_id();
    // Construct PendingUpload from a clone so the original bytes can be
    // cached for local replay. The pending struct consumes its copy when
    // bincode-encoding the inner RequestBody.
    let pending = match PendingUpload::new_voice(
        transfer_id,
        peer.clone(),
        audio.clone(),
        duration_ms,
        session_id,
        max_labels,
    ) {
        Ok(p) => p,
        Err(e) => {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Error,
                format!("Could not prepare voice upload: {e}"),
            );
            return;
        }
    };

    let ts = insert_optimistic_upload(
        authed,
        transfer_id,
        peer.clone(),
        "voice message".to_string(),
        MessageBody::Voice {
            media_id: 0,
            duration_ms,
            size: total,
        },
        total,
        pending,
    );
    // Stash the WAV so the sender can replay their own message. Unlike the
    // old retry-loop path, we do not evict on resumable failure — the user
    // can hit Resume and we want the bubble's Play button to keep working.
    // Cleared on Delete and on logout via `clear_user_state`.
    authed
        .media_blobs
        .clone()
        .write()
        .insert((peer.clone(), ts), audio);

    log_event(
        state.logs,
        state.next_log_id,
        LogLevel::Info,
        format!(
            "Uploading voice ({}, {duration_ms}ms)",
            human_bytes(total as u64)
        ),
    );
    let kind = format!("SendVoice(size={})", human_bytes(total as u64));
    drive_upload_task(state, authed, transfer_id, peer, "voice message".to_string(), kind, "voice");
}

/// Insert the `TransferState`, the `PendingUpload`, and the optimistic
/// `ChatMessage` for an upload. Returns the message timestamp so the voice
/// path can key its `media_blobs` cache.
fn insert_optimistic_upload(
    authed: AuthedState,
    transfer_id: TransferId,
    peer: UserName,
    label: String,
    body: MessageBody,
    total: u32,
    pending: PendingUpload,
) -> u64 {
    let transfer = TransferState {
        id: transfer_id,
        kind: TransferKind::Upload,
        label,
        size: total,
        stage: TransferStage::Active {
            transferred: 0,
            total,
        },
        media_id: None,
        cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let mut transfers = authed.transfers;
    transfers.write().insert(transfer_id, transfer);
    let mut pending_uploads = authed.pending_uploads;
    pending_uploads
        .write()
        .insert(transfer_id, Arc::new(Mutex::new(pending)));
    let ts = now_millis();
    let mut conversations = authed.conversations;
    conversations
        .write()
        .entry(peer)
        .or_default()
        .push(ChatMessage {
            body,
            ts,
            is_me: true,
            transfer_id: Some(transfer_id),
            send_status: None,
        });
    ts
}

/// Spawn the task that drives `run_upload` for `transfer_id`. Used by both
/// the initial-send path and `spawn_resume_upload`. The `PendingUpload` is
/// held by `Arc<Mutex<_>>` for the task's lifetime so concurrent Resume
/// clicks are serialised by the mutex.
///
/// `media_kind` is `"voice"` or `"file"` — used by `finalize_upload` to
/// decide whether the cached WAV needs eviction on Cancel.
fn drive_upload_task(
    state: AppState,
    authed: AuthedState,
    transfer_id: TransferId,
    peer: UserName,
    label: String,
    kind: String,
    media_kind: &'static str,
) {
    let Some(pending) = authed.pending_uploads.read().get(&transfer_id).cloned() else {
        log_event(
            state.logs,
            state.next_log_id,
            LogLevel::Warn,
            format!(
                "drive_upload_task: no pending upload for transfer_id={transfer_id} ({label})"
            ),
        );
        return;
    };
    let transfers = authed.transfers;
    let cancel_flag = match transfers.read().get(&transfer_id).map(|t| t.cancel.clone()) {
        Some(c) => c,
        None => {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Warn,
                format!(
                    "drive_upload_task: no transfer row for transfer_id={transfer_id} ({label})"
                ),
            );
            return;
        }
    };

    let session = authed.session;
    if session.read().is_none() {
        // No live session — clean up the optimistic state and bail. Mirrors
        // the pre-refactor guard.
        log_event(
            state.logs,
            state.next_log_id,
            LogLevel::Warn,
            format!("drive_upload_task: no session, dropping {label} (transfer_id={transfer_id})"),
        );
        let mut tr = authed.transfers;
        tr.write().remove(&transfer_id);
        let mut pu = authed.pending_uploads;
        pu.write().remove(&transfer_id);
        return;
    }
    let captured_session_id = authed.session_id();

    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;

    // Use `spawn_forever` so the upload survives ChatScreen unmounting when
    // the user navigates to Settings / Logs and back. Scope-bound `spawn`
    // would abort the task on unmount; the row would keep rendering from the
    // App-scope `transfers` signal but nothing would drive progress or
    // observe the cancel flag — i.e. exactly the "stalled, cancel does
    // nothing, no logs" failure mode.
    spawn_forever(async move {
        let sink = AtomicProgress {
            cancel: cancel_flag,
            on_progress: move |t, total| {
                let mut tt = transfers;
                if let Some(s) = tt.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Active {
                        transferred: t,
                        total,
                    };
                }
            },
        };
        let pending_for_op = pending.clone();
        let result = state
            .send_streaming(kind, |arc, sender| async move {
                // Pass the session arc through unlocked — `ops::run_upload`
                // locks it per round-trip so other session ops (GetChat,
                // send_text, contacts poll) can interleave between chunks.
                let mut up = pending_for_op.lock().await;
                ops::run_upload(arc, &sender, &mut up, &sink).await
            })
            .await;
        finalize_upload(
            result,
            transfer_id,
            peer,
            label,
            authed,
            session,
            captured_session_id,
            logs,
            next_log_id,
            toasts,
            next_toast_id,
            media_kind,
        );
    });
}

/// Resume an upload that ended in `TransferStage::Failed`. Flips the stage
/// back to `Active{ uploaded_bytes, total }` and respawns the driver task
/// — the driver picks up where the cursor left off (or, if the server's
/// buffer was evicted, restarts via `reset_to_scratch`).
pub fn spawn_resume_upload(state: AppState, authed: AuthedState, transfer_id: TransferId) {
    let Some(pending) = authed.pending_uploads.read().get(&transfer_id).cloned() else {
        log_event(
            state.logs,
            state.next_log_id,
            LogLevel::Warn,
            format!("Resume: no pending upload for transfer_id={transfer_id}"),
        );
        return;
    };
    let (peer, label, kind, media_kind, transferred, total) = {
        let p = match pending.try_lock() {
            Ok(g) => g,
            // A task is already running for this upload — nothing to do.
            Err(_) => {
                log_event(
                    state.logs,
                    state.next_log_id,
                    LogLevel::Info,
                    format!(
                        "Resume ignored: upload transfer_id={transfer_id} is already in flight"
                    ),
                );
                return;
            }
        };
        let (label, kind, media_kind) = match p.kind() {
            UploadKind::Voice { .. } => (
                "voice message".to_string(),
                format!("SendVoice(resume, size={})", human_bytes(p.total_bytes() as u64)),
                "voice",
            ),
            UploadKind::File { filename } => (
                filename.clone(),
                format!(
                    "SendFile(resume, name={filename}, size={})",
                    human_bytes(p.total_bytes() as u64)
                ),
                "file",
            ),
        };
        (
            p.to.clone(),
            label,
            kind,
            media_kind,
            p.uploaded_bytes(),
            p.total_bytes(),
        )
    };

    // Flip the transfer row's stage back to Active so the bar shows progress
    // again instead of the Failed label. The pending mutex is unlocked here,
    // so the spawned task is free to acquire it.
    let mut transfers = authed.transfers;
    if let Some(s) = transfers.write().get_mut(&transfer_id) {
        s.stage = TransferStage::Active { transferred, total };
    }

    log_event(
        state.logs,
        state.next_log_id,
        LogLevel::Info,
        format!(
            "Resuming upload {label} (transfer_id={transfer_id}) from {}/{}",
            human_bytes(transferred as u64),
            human_bytes(total as u64),
        ),
    );
    drive_upload_task(state, authed, transfer_id, peer, label, kind, media_kind);
}

/// Permanently delete a failed (or in-flight) upload. Best-effort
/// `DropBuffer` if the server still has the buffer, then remove the row,
/// the pending payload, the optimistic message, and (for voice) the cached
/// WAV.
pub fn delete_upload(state: AppState, authed: AuthedState, transfer_id: TransferId) {
    let Some(pending) = authed.pending_uploads.read().get(&transfer_id).cloned() else {
        // Nothing to delete — just remove the row if it lingers (Error path).
        log_event(
            state.logs,
            state.next_log_id,
            LogLevel::Info,
            format!("Delete: no pending upload for transfer_id={transfer_id}; removing row only"),
        );
        let mut tr = authed.transfers;
        tr.write().remove(&transfer_id);
        return;
    };
    // Mark cancelled so any racing driver task exits cleanly at the next
    // chunk boundary instead of fighting with our cleanup.
    if let Some(t) = authed.transfers.read().get(&transfer_id) {
        t.request_cancel();
    }

    // Snapshot fields we need without holding the mutex across awaits.
    let (peer, buffer_id, is_voice) = match pending.try_lock() {
        Ok(g) => (
            g.to.clone(),
            g.buffer_id(),
            matches!(g.kind(), UploadKind::Voice { .. }),
        ),
        // A task is mid-upload and holds the lock. The cancel flag above
        // will force the task to call DropBuffer itself on its next chunk;
        // we just need to scrub the local state.
        Err(_) => {
            log_event(
                state.logs,
                state.next_log_id,
                LogLevel::Info,
                format!(
                    "Delete: upload transfer_id={transfer_id} mid-flight; flagged cancel and scrubbed local state"
                ),
            );
            let mut tr = authed.transfers;
            tr.write().remove(&transfer_id);
            let mut pu = authed.pending_uploads;
            pu.write().remove(&transfer_id);
            let mut convos = authed.conversations;
            for msgs in convos.write().values_mut() {
                msgs.retain(|m| m.transfer_id != Some(transfer_id));
            }
            return;
        }
    };

    // Find and remove the optimistic message (and the cached blob for voice).
    let ts = {
        let mut convos = authed.conversations;
        let mut found_ts: Option<u64> = None;
        if let Some(msgs) = convos.write().get_mut(&peer) {
            if let Some(idx) = msgs.iter().position(|m| m.transfer_id == Some(transfer_id)) {
                found_ts = Some(msgs[idx].ts);
                msgs.remove(idx);
            }
        }
        found_ts
    };
    if is_voice {
        if let Some(ts) = ts {
            let mut blobs = authed.media_blobs;
            blobs.write().remove(&(peer.clone(), ts));
        }
    }

    // Remove row + pending entry. The optional DropBuffer is fire-and-forget.
    let mut transfers = authed.transfers;
    transfers.write().remove(&transfer_id);
    let mut pending_uploads = authed.pending_uploads;
    pending_uploads.write().remove(&transfer_id);

    log_event(
        state.logs,
        state.next_log_id,
        LogLevel::Info,
        format!(
            "Deleted upload transfer_id={transfer_id} (peer={peer}, drop_buffer={})",
            buffer_id.is_some()
        ),
    );

    if let Some(buffer_id) = buffer_id {
        let kind_label = format!("DropBuffer(buffer_id={buffer_id})");
        // `spawn_forever` so the cleanup round-trip survives the user
        // navigating away from chat right after clicking Delete.
        spawn_forever(async move {
            let result = state
                .send_streaming(kind_label, |arc, sender| async move {
                    let mut guard = arc.lock().await;
                    ops::drop_buffer(&mut guard, &sender, buffer_id).await
                })
                .await;
            if let Err(e) = result {
                log_event(
                    state.logs,
                    state.next_log_id,
                    LogLevel::Warn,
                    format!("DropBuffer after Delete failed: {e}"),
                );
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_upload(
    result: Result<(), ClientError>,
    transfer_id: TransferId,
    peer: UserName,
    label: String,
    authed: AuthedState,
    session: Signal<Option<IglooSession>>,
    captured_session_id: SessionId,
    logs: Signal<Vec<crate::state::LogEntry>>,
    next_log_id: Signal<u64>,
    toasts: Signal<Vec<Toast>>,
    next_toast_id: Signal<u64>,
    kind: &str,
) {
    let mut transfers = authed.transfers;
    let mut conversations = authed.conversations;
    let mut pending_uploads = authed.pending_uploads;
    let mut session_lost = authed.session_lost;

    match result {
        Ok(()) => {
            if let Some(s) = transfers.write().get_mut(&transfer_id) {
                s.stage = TransferStage::Completed;
            }
            // Drop transfer_id from the message so the bubble stops showing
            // progress affordances. Server-side message and recipient view are
            // unaffected.
            if let Some(msgs) = conversations.write().get_mut(&peer) {
                if let Some(msg) = msgs.iter_mut().find(|m| m.transfer_id == Some(transfer_id)) {
                    msg.transfer_id = None;
                }
            }
            transfers.write().remove(&transfer_id);
            pending_uploads.write().remove(&transfer_id);
            log_event(
                logs,
                next_log_id,
                LogLevel::Info,
                format!("Sent {kind}: {label}"),
            );
        }
        Err(ClientError::Cancelled) => {
            // Pull the optimistic message back out — server-side cleanup happened
            // via DropBuffer inside `ops::run_upload`. For voice, also drop the
            // cached WAV so the orphan bubble doesn't replay a message the
            // recipient never got.
            let removed_ts = {
                let mut found: Option<u64> = None;
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(idx) =
                        msgs.iter().position(|m| m.transfer_id == Some(transfer_id))
                    {
                        found = Some(msgs[idx].ts);
                        msgs.remove(idx);
                    }
                }
                found
            };
            if kind == "voice" {
                if let Some(ts) = removed_ts {
                    let mut blobs = authed.media_blobs;
                    blobs.write().remove(&(peer.clone(), ts));
                }
            }
            transfers.write().remove(&transfer_id);
            pending_uploads.write().remove(&transfer_id);
            log_event(
                logs,
                next_log_id,
                LogLevel::Info,
                format!("Cancelled upload: {label}"),
            );
        }
        Err(
            e @ ClientError::Application(
                ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
            ),
        ) => {
            log_event(
                logs,
                next_log_id,
                LogLevel::Warn,
                format!("Session lost while uploading {label}: {e}"),
            );
            // Suppress "Signed out" if the session has already rolled — the
            // user already logged out / re-logged in by the time this
            // finalize fired.
            if current_session_id(session) == Some(captured_session_id) {
                session_lost.set(true);
            }
            if let Some(s) = transfers.write().get_mut(&transfer_id) {
                s.stage = TransferStage::Error("session lost".into());
            }
            // Non-resumable: drop the payload so we don't pretend Resume could
            // recover this.
            pending_uploads.write().remove(&transfer_id);
        }
        Err(e) => {
            let msg = e.to_user_display().to_string();
            // Resumable failure: keep the pending payload + (for voice) the
            // cached WAV around so the user can Resume.
            let (transferred, total) = pending_uploads
                .read()
                .get(&transfer_id)
                .and_then(|p| {
                    p.try_lock()
                        .ok()
                        .map(|g| (g.uploaded_bytes(), g.total_bytes()))
                })
                .unwrap_or((0, 0));
            if let Some(s) = transfers.write().get_mut(&transfer_id) {
                s.stage = TransferStage::Failed {
                    reason: msg,
                    transferred,
                    total,
                };
            }
            log_event(
                logs,
                next_log_id,
                LogLevel::Error,
                format!("Upload {label} failed: {e}"),
            );
            notify_if_network_error(toasts, next_toast_id, &e);
        }
    }
}

fn spawn_download_file(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg_ts: u64,
    media_id: shared::MediaId,
    filename: String,
    size: u32,
) {
    let transfer = TransferState::new_download(filename.clone(), size, media_id);
    let transfer_id = transfer.id;
    let cancel = transfer.cancel.clone();

    let mut transfers = authed.transfers;
    let mut conversations = authed.conversations;
    let mut media_blobs = authed.media_blobs;
    let session = authed.session;
    let mut session_lost = authed.session_lost;
    let captured_session_id = authed.session_id();

    transfers.write().insert(transfer_id, transfer);
    if let Some(msgs) = conversations.write().get_mut(&peer) {
        if let Some(m) = msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts) {
            m.transfer_id = Some(transfer_id);
        }
    }

    if session.read().is_none() {
        return;
    }

    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;

    // `spawn_forever` so the download survives the user navigating to Settings
    // and back. Otherwise the row would stall and Cancel would silently no-op.
    spawn_forever(async move {
        let cancel_for_sink = cancel.clone();
        let sink = AtomicProgress {
            cancel: cancel_for_sink,
            on_progress: move |t, total| {
                let mut tt = transfers;
                if let Some(s) = tt.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Active {
                        transferred: t,
                        total,
                    };
                }
            },
        };
        let kind = format!(
            "DownloadMedia(media_id={media_id}, size={})",
            human_bytes(size as u64)
        );
        let result: Result<Vec<u8>, ClientError> = state
            .send_streaming(kind, |arc, sender| async move {
                let max_labels = sender.max_labels;
                ops::download_media(arc, &sender, media_id, size, max_labels, &sink).await
            })
            .await;
        match result {
            Ok(bytes) => {
                // Bytes live only in `media_blobs` until the user picks a path
                // via Save. Drop the server copy now per one-shot semantics —
                // the server copy is opaque to it whether decompression below
                // succeeds, so we release it either way.
                let drop_kind = format!("DropMedia(media_id={media_id})");
                let drop_result = state
                    .send_streaming(drop_kind, |arc, sender| async move {
                        let mut guard = arc.lock().await;
                        ops::drop_media(&mut guard, &sender, media_id).await
                    })
                    .await;
                if let Err(e) = drop_result {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Warn,
                        format!("DropMedia after download failed: {e}"),
                    );
                }
                match client::compression::decompress(&bytes) {
                    Ok(decoded) => {
                        let n = decoded.len();
                        if let Some(s) = transfers.write().get_mut(&transfer_id) {
                            s.stage = TransferStage::Completed;
                        }
                        if let Some(msgs) = conversations.write().get_mut(&peer) {
                            if let Some(m) =
                                msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts)
                            {
                                m.transfer_id = None;
                                if let MessageBody::File { size: msg_size, .. } = &mut m.body {
                                    *msg_size = n as u32;
                                }
                            }
                        }
                        transfers.write().remove(&transfer_id);
                        media_blobs.write().insert((peer.clone(), msg_ts), decoded);
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Info,
                            format!(
                                "Downloaded {filename} ({}) to memory",
                                human_bytes(n as u64)
                            ),
                        );
                    }
                    Err(e) => {
                        if let Some(s) = transfers.write().get_mut(&transfer_id) {
                            s.stage =
                                TransferStage::Error("could not decompress file".into());
                        }
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Error,
                            format!("Decompressing {filename} failed: {e}"),
                        );
                    }
                }
            }
            Err(ClientError::Cancelled) => {
                transfers.write().remove(&transfer_id);
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(m) = msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts) {
                        m.transfer_id = None;
                    }
                }
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Info,
                    format!("Cancelled download of {filename}"),
                );
            }
            Err(
                e @ ClientError::Application(
                    ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                ),
            ) => {
                if let Some(s) = transfers.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Error("session lost".into());
                }
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Warn,
                    format!("Session lost while downloading {filename}: {e}"),
                );
                if current_session_id(session) == Some(captured_session_id) {
                    session_lost.set(true);
                }
            }
            Err(e) => {
                if let Some(s) = transfers.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Error(e.to_user_display().to_string());
                }
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Download of {filename} failed: {e}"),
                );
                notify_if_network_error(toasts, next_toast_id, &e);
            }
        }
    });
}

fn spawn_play_voice(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg_ts: u64,
    media_id: shared::MediaId,
    size: u32,
) {
    let transfer = TransferState::new_download("voice", size, media_id);
    let transfer_id = transfer.id;
    let cancel = transfer.cancel.clone();

    let mut transfers = authed.transfers;
    let mut conversations = authed.conversations;
    let mut media_blobs = authed.media_blobs;
    let session = authed.session;
    let mut session_lost = authed.session_lost;
    let mut voice_playing = authed.voice_playing;
    let captured_session_id = authed.session_id();

    transfers.write().insert(transfer_id, transfer);
    if let Some(msgs) = conversations.write().get_mut(&peer) {
        if let Some(m) = msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts) {
            m.transfer_id = Some(transfer_id);
        }
    }

    if session.read().is_none() {
        return;
    }

    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;

    // `spawn_forever` so the voice download survives navigation away from chat.
    spawn_forever(async move {
        let cancel_for_sink = cancel.clone();
        let sink = AtomicProgress {
            cancel: cancel_for_sink,
            on_progress: move |t, total| {
                let mut tt = transfers;
                if let Some(s) = tt.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Active {
                        transferred: t,
                        total,
                    };
                }
            },
        };
        let kind = format!(
            "PlayVoice(media_id={media_id}, size={})",
            human_bytes(size as u64)
        );
        let result: Result<Vec<u8>, ClientError> = state
            .send_streaming(kind, |arc, sender| async move {
                let max_labels = sender.max_labels;
                ops::download_media(arc, &sender, media_id, size, max_labels, &sink).await
            })
            .await;
        match result {
            Ok(bytes) => {
                // Stash the WAV in memory first; playback below sees a fresh
                // copy and the cached bytes remain available for replay/Save.
                let drop_kind = format!("DropMedia(media_id={media_id})");
                let drop_result = state
                    .send_streaming(drop_kind, |arc, sender| async move {
                        let mut guard = arc.lock().await;
                        ops::drop_media(&mut guard, &sender, media_id).await
                    })
                    .await;
                if let Err(e) = drop_result {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Warn,
                        format!("DropMedia after play failed: {e}"),
                    );
                }
                if let Some(s) = transfers.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Completed;
                }
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(m) = msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts) {
                        m.transfer_id = None;
                    }
                }
                transfers.write().remove(&transfer_id);
                media_blobs
                    .write()
                    .insert((peer.clone(), msg_ts), bytes.clone());

                let token = crate::audio::next_token();
                voice_playing.set(Some((peer.clone(), msg_ts)));
                match crate::audio::play_voice(token, bytes) {
                    Ok(()) => {
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Info,
                            "Voice playback started".to_string(),
                        );
                    }
                    Err(e) => {
                        voice_playing.set(None);
                        log_event(
                            logs,
                            next_log_id,
                            LogLevel::Warn,
                            format!("Voice cached in memory but could not play: {e}"),
                        );
                        show_toast(
                            toasts,
                            next_toast_id,
                            ToastKind::Error,
                            format!("Could not play voice: {e}"),
                        );
                    }
                }
            }
            Err(ClientError::Cancelled) => {
                transfers.write().remove(&transfer_id);
                if let Some(msgs) = conversations.write().get_mut(&peer) {
                    if let Some(m) = msgs.iter_mut().find(|m| !m.is_me && m.ts == msg_ts) {
                        m.transfer_id = None;
                    }
                }
            }
            Err(
                e @ ClientError::Application(
                    ErrorCode::Unauthenticated | ErrorCode::UnknownSession,
                ),
            ) => {
                if let Some(s) = transfers.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Error("session lost".into());
                }
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Warn,
                    format!("Session lost while loading voice: {e}"),
                );
                if current_session_id(session) == Some(captured_session_id) {
                    session_lost.set(true);
                }
            }
            Err(e) => {
                if let Some(s) = transfers.write().get_mut(&transfer_id) {
                    s.stage = TransferStage::Error(e.to_user_display().to_string());
                }
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Voice download failed: {e}"),
                );
                notify_if_network_error(toasts, next_toast_id, &e);
            }
        }
    });
}

/// Replay a voice message whose bytes are already cached in `media_blobs`.
fn spawn_play_cached_voice(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg_ts: u64,
    bytes: Vec<u8>,
) {
    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;
    let mut voice_playing = authed.voice_playing;
    spawn(async move {
        let token = crate::audio::next_token();
        voice_playing.set(Some((peer, msg_ts)));
        if let Err(e) = crate::audio::play_voice(token, bytes) {
            voice_playing.set(None);
            log_event(
                logs,
                next_log_id,
                LogLevel::Error,
                format!("Could not play cached voice: {e}"),
            );
            show_toast(
                toasts,
                next_toast_id,
                ToastKind::Error,
                format!("Could not play voice: {e}"),
            );
        }
    });
}

/// Write the in-memory blob for `(peer, ts)` to the path typed in the
/// Open the platform "Save As" dialog seeded with `suggested_name`, then write
/// the cached blob to whatever path the user picks. On mobile (or anywhere
/// without a dialog backend) we fall back to `~/Downloads/<suggested_name>` so
/// the action still succeeds. The chosen path is recorded in `media_paths` so
/// the bubble can show "Saved to …".
fn spawn_save_blob(
    state: AppState,
    authed: AuthedState,
    peer: UserName,
    msg_ts: u64,
    suggested_name: String,
) {
    let trimmed = suggested_name.trim().to_string();
    if trimmed.is_empty() {
        return;
    }
    let blob = authed
        .media_blobs
        .read()
        .get(&(peer.clone(), msg_ts))
        .cloned();
    let Some(bytes) = blob else {
        return;
    };
    let logs = state.logs;
    let next_log_id = state.next_log_id;
    let toasts = state.toasts;
    let next_toast_id = state.next_toast_id;
    let mut media_paths = authed.media_paths;
    // `spawn_forever` so saving the blob to disk isn't aborted if the user
    // navigates away mid-write.
    spawn_forever(async move {
        let path = match crate::save_dialog::pick_save_path(trimmed.clone()).await {
            Ok(Some(p)) => p,
            Ok(None) => return, // user cancelled
            Err(crate::save_dialog::DialogError::Unsupported) => {
                let Some(fallback) = default_save_path(&trimmed) else {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Error,
                        "No save dialog available and no default location to fall back to."
                            .to_string(),
                    );
                    return;
                };
                fallback
            }
            Err(e) => {
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Save dialog failed: {e}"),
                );
                return;
            }
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Error,
                        format!("Could not create {}: {e}", parent.display()),
                    );
                    return;
                }
            }
        }
        match tokio::fs::write(&path, &bytes).await {
            Ok(()) => {
                media_paths.write().insert((peer, msg_ts), path.clone());
                let msg = format!(
                    "Saved {} ({})",
                    path.display(),
                    human_bytes(bytes.len() as u64)
                );
                log_event(logs, next_log_id, LogLevel::Info, msg.clone());
                show_toast(toasts, next_toast_id, ToastKind::Success, msg);
            }
            Err(e) => {
                log_event(
                    logs,
                    next_log_id,
                    LogLevel::Error,
                    format!("Could not write {}: {e}", path.display()),
                );
            }
        }
    });
}

/// Fallback target when no native dialog is available (mobile builds, headless
/// Linux with neither zenity nor kdialog). Prefers `Downloads`, then `Home`.
fn default_save_path(filename: &str) -> Option<PathBuf> {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .map(|d| d.join(filename))
}
