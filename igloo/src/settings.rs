use std::time::Duration;

use client::session::dig_for_handshake;
use client::transport::{DnsQueryType, DnsSender};
use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::LdArrowLeft;

use crate::components::Spinner;
use crate::state::{
    AppState, DEFAULT_DOMAIN, DEFAULT_MAX_LABELS, DEFAULT_QTYPE, DEFAULT_RESOLVER_PROD,
    DNS_MAX_ATTEMPTS, DNS_PER_ATTEMPT_TIMEOUT, IRANIAN_RESOLVERS, LogLevel, RESOLVER_EXAMPLES,
    Screen, Settings, finish_op, log_event, log_op,
};

const RETRY_HELP: &str = "If you are facing timeouts try increasing the retry count. In some networks the first request is not successful but retrying eventually succeeds.";
const MAX_ATTEMPTS_HELP: &str = "How many times the client resends a DNS query before giving up. Higher values ride out flaky networks at the cost of a longer worst-case wait when the resolver is truly unreachable.";
const PER_ATTEMPT_TIMEOUT_HELP: &str = "How long to wait for a response on each attempt before resending. Shorter values recover faster from a dropped packet; longer values avoid spurious retries on slow links.";
const MAX_LABELS_HELP: &str = "How many DNS labels above the zone carry the request payload. Higher fits longer messages in one query but may be rejected by some resolvers. The wire-format ceiling is 3. Default 2.";
const QTYPE_HELP: &str = "Which DNS record type carries the server's reply. If you get errors or connection timeouts, try changing the record type and try again. AAAA returns the payload across a chain of IPv6 addresses, which can sneak past resolvers that strip or rewrite TXT.";

/// Wire-format ceiling for payload labels above the zone. Anything higher
/// overflows `MAX_QNAME_OCTETS = 255` once the zone is appended.
const MAX_LABELS_CEILING: usize = 3;

/// Format a per-attempt timeout for display. Whole seconds render without a
/// decimal so the default "2" shows as "2", not "2.0".
fn format_timeout_secs(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if (secs.round() - secs).abs() < f64::EPSILON {
        format!("{}", secs as u64)
    } else {
        format!("{secs:.1}")
    }
}

/// Parse a max-attempts string from the input. Empty / unparseable / zero
/// inputs fall back to `previous` so the user can't accidentally disable
/// retries by clearing the field.
fn parse_max_attempts(raw: &str, previous: usize) -> usize {
    raw.trim()
        .parse::<usize>()
        .ok()
        .filter(|n| *n >= 1)
        .unwrap_or(previous)
}

/// Parse a per-attempt timeout in seconds. Non-positive or unparseable values
/// fall back to `previous` for the same reason as `parse_max_attempts`.
fn parse_timeout_secs(raw: &str, previous: Duration) -> Duration {
    match raw.trim().parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs > 0.0 => Duration::from_secs_f64(secs),
        _ => previous,
    }
}

/// Parse a max-labels string from the input. Empty / unparseable / out-of-range
/// values fall back to `previous` so the user can't break sending by clearing
/// the field. Range clamped to `1..=MAX_LABELS_CEILING`.
fn parse_max_labels(raw: &str, previous: usize) -> usize {
    raw.trim()
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_LABELS_CEILING).contains(n))
        .unwrap_or(previous)
}

pub const ABOUT_TEXT: &str = "igloo is a chat app over DNS. You can send messages to other people using their username (you must know it beforehand) and receive messages from them. Messages are received once only, if you close and reopen the app, received messages will be gone. You can receive messages while offline; they will arrive when you log in. To see messages in a chat, you must open that specific user's chat. Incoming messages are not shown unless you open the conversation.

Choose short unique name for your account give it to your friends and talk with each other. Don't send sensitive stuff!
";

const RESOLVER_INTRO_TEXT: &str = "The app uses a DNS resolver to communicate, and the resolver must be reachable for the app to work. Most of the time you should use your system DNS address. If the system DNS or the other addresses below are not working, switch to another network such as mobile data and try the system DNS address again.";

#[derive(Clone)]
enum TestStatus {
    Idle,
    Running,
    Ok,
    Err(String),
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    target_os = "android"
))]
const SYSTEM_DNS_SUPPORTED: bool = true;
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    target_os = "android"
)))]
const SYSTEM_DNS_SUPPORTED: bool = false;

#[component]
pub fn SettingsView(state: AppState) -> Element {
    let AppState {
        mut screen,
        mut settings,
        debug_log,
        next_debug_id,
        logs,
        next_log_id,
        authed,
        ..
    } = state;

    let return_screen = if authed.read().is_some() {
        Screen::Chat
    } else {
        Screen::Auth
    };
    let current = settings.read().clone();
    let mut domain_draft = use_signal(|| current.domain.clone());
    let mut resolver_draft = use_signal(|| current.resolver.clone());
    let mut debug_draft = use_signal(|| current.debug);
    let mut max_attempts_draft = use_signal(|| current.dns_max_attempts.to_string());
    let mut per_attempt_timeout_draft =
        use_signal(|| format_timeout_secs(current.dns_per_attempt_timeout));
    let mut max_labels_draft = use_signal(|| current.max_labels.to_string());
    let mut qtype_draft = use_signal(|| current.qtype);
    let mut test_status = use_signal(|| TestStatus::Idle);
    let mut detected_hint = use_signal(|| None::<String>);

    let toggle_track_class = use_memo(move || {
        if *debug_draft.read() {
            "relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus:outline-none focus:ring-2 focus:ring-primary bg-primary"
        } else {
            "relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus:outline-none focus:ring-2 focus:ring-primary bg-secondary"
        }
    });
    let toggle_thumb_class = use_memo(move || {
        if *debug_draft.read() {
            "pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition-transform translate-x-5"
        } else {
            "pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition-transform translate-x-0"
        }
    });

    rsx! {
        div { class: "flex h-full w-full flex-col items-center overflow-y-auto bg-background px-4 py-6",
            div { class: "w-full max-w-md",
                div { class: "mb-6 flex items-center gap-3",
                    button {
                        class: "flex h-9 w-9 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                        onclick: move |_| screen.set(return_screen),
                        Icon { icon: LdArrowLeft, width: 18, height: 18 }
                    }
                    h1 { class: "text-xl font-semibold text-foreground", "Settings" }
                }

                div { class: "space-y-6 rounded-2xl border border-border bg-card p-8 mb-6",
                    div { class: "space-y-2",
                        label { class: "block text-sm font-medium text-foreground", "Domain" }
                        input {
                            r#type: "text",
                            value: "{domain_draft}",
                            class: "h-12 w-full rounded-xl border border-border bg-background px-4 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                            oninput: move |e| domain_draft.set(e.value()),
                        }
                    }

                    div { class: "space-y-3",
                        div { class: "space-y-1",
                            label { class: "block text-sm font-medium text-foreground", "DNS Resolver" }
                            p { class: "text-xs leading-relaxed text-muted-foreground",
                                {RESOLVER_INTRO_TEXT}
                            }
                        }
                        input {
                            r#type: "text",
                            value: "{resolver_draft}",
                            class: "h-12 w-full rounded-xl border border-border bg-background px-4 font-mono text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                            oninput: move |e| resolver_draft.set(e.value()),
                        }

                        div { class: "flex flex-wrap items-center gap-2 pt-1",
                            if SYSTEM_DNS_SUPPORTED {
                                button {
                                    r#type: "button",
                                    class: "flex h-9 items-center gap-2 rounded-lg border border-border bg-background px-3 text-xs font-medium text-foreground hover:bg-secondary",
                                    onclick: move |_| {
                                        log_event(
                                            logs,
                                            next_log_id,
                                            LogLevel::Info,
                                            "Detect system DNS: starting".to_string(),
                                        );
                                        match client::system_dns::detect_system_resolver() {
                                            Ok(Some(r)) => {
                                                log_event(
                                                    logs,
                                                    next_log_id,
                                                    LogLevel::Info,
                                                    format!("Detect system DNS: found {}", r.address),
                                                );
                                                let hint = if r.is_loopback {
                                                    format!(
                                                        "Using your device's DNS ({}). This points to a local app on your device — often a VPN, ad-blocker, or DNS filter — which usually blocks this app. If messages don't go through, pick a public resolver below.",
                                                        r.address
                                                    )
                                                } else {
                                                    format!("Using your device's DNS ({}). If messages don't go through, pick a public resolver below.", r.address)
                                                };
                                                detected_hint.set(Some(hint));
                                                resolver_draft.set(r.address);
                                            }
                                            Ok(None) => {
                                                log_event(
                                                    logs,
                                                    next_log_id,
                                                    LogLevel::Warn,
                                                    "Detect system DNS: no nameserver configured".to_string(),
                                                );
                                                detected_hint.set(Some(
                                                    "Couldn't find your device's DNS settings. Pick a public resolver below instead.".into(),
                                                ));
                                            }
                                            Err(e) => {
                                                log_event(
                                                    logs,
                                                    next_log_id,
                                                    LogLevel::Error,
                                                    format!("Detect system DNS failed: {e}"),
                                                );
                                                detected_hint.set(Some(format!(
                                                    "Couldn't read your device's DNS ({e}). Pick a public resolver below instead."
                                                )));
                                            }
                                        }
                                    },
                                    "Use system DNS"
                                }
                            }
                            { let test_running = matches!(*test_status.read(), TestStatus::Running);
                              rsx! {
                                button {
                                    r#type: "button",
                                    class: "flex h-9 items-center gap-2 rounded-lg border border-border bg-background px-3 text-xs font-medium text-foreground hover:bg-secondary disabled:opacity-50 disabled:cursor-not-allowed",
                                    disabled: test_running,
                                    onclick: move |_| {
                                        if matches!(*test_status.read(), TestStatus::Running) {
                                            return;
                                        }
                                        let domain = domain_draft.read().clone();
                                        let resolver = resolver_draft.read().clone();
                                        let qtype = *qtype_draft.read();
                                        let saved = settings.read().clone();
                                        let max_attempts = parse_max_attempts(
                                            &max_attempts_draft.read(),
                                            saved.dns_max_attempts,
                                        );
                                        let per_attempt_timeout = parse_timeout_secs(
                                            &per_attempt_timeout_draft.read(),
                                            saved.dns_per_attempt_timeout,
                                        );
                                        let max_labels = parse_max_labels(
                                            &max_labels_draft.read(),
                                            saved.max_labels,
                                        );
                                        test_status.set(TestStatus::Running);
                                        spawn(async move {
                                            let dig = dig_for_handshake(
                                                &domain,
                                                &resolver,
                                                max_labels,
                                                qtype,
                                            );
                                            let log_id = log_op(
                                                debug_log,
                                                next_debug_id,
                                                "Reachability(handshake)".to_string(),
                                                dig,
                                            );
                                            let sender = DnsSender::new(domain, resolver)
                                                .with_retry(max_attempts, per_attempt_timeout)
                                                .with_max_labels(max_labels)
                                                .with_qtype(qtype);
                                            match client::probe_handshake(&sender).await {
                                                Ok(()) => {
                                                    finish_op(debug_log, log_id, "reachable".to_string());
                                                    test_status.set(TestStatus::Ok);
                                                }
                                                Err(e) => {
                                                    finish_op(debug_log, log_id, format!("error: {e}"));
                                                    test_status.set(TestStatus::Err(e.to_string()));
                                                }
                                            }
                                        });
                                    },
                                    if test_running {
                                        Spinner { size: 12 }
                                    }
                                    "Test reachability"
                                }
                              }
                            }
                        }

                        { match &*test_status.read() {
                            TestStatus::Idle => rsx! {},
                            TestStatus::Running => rsx! {
                                div { class: "flex items-center gap-2 text-xs text-muted-foreground",
                                    span { class: "h-1.5 w-1.5 animate-pulse rounded-full bg-muted-foreground" }
                                    "testing reachability"
                                }
                            },
                            TestStatus::Ok => rsx! {
                                div { class: "flex items-center gap-2 text-xs text-emerald-500",
                                    span { class: "h-1.5 w-1.5 rounded-full bg-emerald-500" }
                                    "reachable"
                                }
                            },
                            TestStatus::Err(msg) => rsx! {
                                div { class: "flex items-center gap-2 text-xs text-destructive",
                                    span { class: "h-1.5 w-1.5 rounded-full bg-destructive" }
                                    "failed: {msg}"
                                }
                            },
                        } }

                        if let Some(hint) = detected_hint.read().clone() {
                            p { class: "rounded-lg border border-border/60 bg-secondary/40 px-3 py-2 text-xs leading-relaxed text-muted-foreground",
                                "{hint}"
                            }
                        }

                        div { class: "space-y-2 pt-1",
                            p { class: "text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground",
                                "Try a public resolver"
                            }
                            div { class: "flex flex-wrap gap-1.5",
                                for (vendor, addr) in RESOLVER_EXAMPLES.iter() {
                                    button {
                                        key: "{vendor}",
                                        r#type: "button",
                                        class: "group inline-flex items-center gap-2 rounded-full border border-border bg-card px-3 py-1.5 text-xs text-foreground transition-colors hover:border-primary/40 hover:bg-primary/5",
                                        onclick: {
                                            let addr = addr.to_string();
                                            move |_| resolver_draft.set(addr.clone())
                                        },
                                        span { class: "font-medium", "{vendor}" }
                                        span { class: "font-mono text-[10px] text-muted-foreground", "{addr}" }
                                    }
                                }
                            }
                        }

                        div { class: "space-y-2 pt-1",
                            p { class: "text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground",
                                "Iranian DNS"
                            }
                            p { class: "text-xs leading-relaxed text-muted-foreground",
                                "If the public resolvers above are not reachable from your network, pick one of the Iranian resolvers below."
                            }
                            select {
                                class: "h-9 w-full rounded-lg border border-border bg-background px-3 font-mono text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                                onchange: move |e| {
                                    let addr = e.value();
                                    if !addr.is_empty() {
                                        resolver_draft.set(addr);
                                    }
                                },
                                option { value: "", "Select an Iranian resolver…" }
                                for (label, addr) in IRANIAN_RESOLVERS.iter() {
                                    option { key: "{addr}", value: "{addr}", "{label}" }
                                }
                            }
                        }
                    }

                    div { class: "space-y-2",
                        label { class: "block text-sm font-medium text-foreground", "Record type" }
                        { let current_qtype = *qtype_draft.read();
                          rsx! {
                            div { class: "inline-flex rounded-xl border border-border bg-background p-1",
                                for variant in [DnsQueryType::Txt, DnsQueryType::Aaaa] {
                                    button {
                                        key: "{variant.as_str()}",
                                        r#type: "button",
                                        class: if variant == current_qtype {
                                            "h-8 rounded-lg px-4 text-xs font-medium bg-primary text-primary-foreground"
                                        } else {
                                            "h-8 rounded-lg px-4 text-xs font-medium text-muted-foreground hover:text-foreground"
                                        },
                                        onclick: move |_| qtype_draft.set(variant),
                                        "{variant.as_str()}"
                                    }
                                }
                            }
                          }
                        }
                        p { class: "text-[11px] leading-relaxed text-muted-foreground",
                            {QTYPE_HELP}
                        }
                    }

                    div { class: "space-y-3",
                        label { class: "block text-sm font-medium text-foreground", "Retry Settings" }
                                p { class: "text-[11px] leading-relaxed text-muted-foreground",
                                    {RETRY_HELP}
                                }
                        div { class: "grid grid-cols-2 gap-3",
                            div { class: "space-y-1",
                                label { class: "block text-xs text-muted-foreground", "Max attempts" }
                                input {
                                    r#type: "number",
                                    min: "1",
                                    value: "{max_attempts_draft}",
                                    class: "h-10 w-full rounded-xl border border-border bg-background px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                                    oninput: move |e| max_attempts_draft.set(e.value()),
                                }
                                p { class: "text-[11px] leading-relaxed text-muted-foreground",
                                    {MAX_ATTEMPTS_HELP}
                                }
                            }
                            div { class: "space-y-1",
                                label { class: "block text-xs text-muted-foreground", "Per-attempt timeout (s)" }
                                input {
                                    r#type: "number",
                                    min: "0",
                                    step: "0.1",
                                    value: "{per_attempt_timeout_draft}",
                                    class: "h-10 w-full rounded-xl border border-border bg-background px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                                    oninput: move |e| per_attempt_timeout_draft.set(e.value()),
                                }
                                p { class: "text-[11px] leading-relaxed text-muted-foreground",
                                    {PER_ATTEMPT_TIMEOUT_HELP}
                                }
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "block text-xs text-muted-foreground", "Max DNS labels" }
                            select {
                                value: "{max_labels_draft}",
                                class: "h-10 w-full rounded-xl border border-border bg-background px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                                onchange: move |e| max_labels_draft.set(e.value()),
                                {
                                    let selected_n: String = max_labels_draft.read().clone();
                                    (1..=MAX_LABELS_CEILING)
                                        .map(|n| {
                                            let is_selected = n.to_string() == selected_n;
                                            rsx! {
                                                option {
                                                    key: "{n}",
                                                    value: "{n}",
                                                    selected: is_selected,
                                                    "{n}"
                                                }
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .into_iter()
                                }
                            }
                            p { class: "text-[11px] leading-relaxed text-muted-foreground",
                                {MAX_LABELS_HELP}
                            }
                        }
                    }

                    div { class: "flex items-center justify-between",
                        label { class: "text-sm font-medium text-foreground", "Debug panel" }
                        p { class: "text-[11px] leading-relaxed text-muted-foreground", "see outgoing requests" }
                        button {
                            class: "{toggle_track_class}",
                            onclick: move |_| {
                                let val = *debug_draft.read();
                                debug_draft.set(!val);
                            },
                            span { class: "{toggle_thumb_class}" }
                        }
                    }

                    div { class: "flex items-center justify-between gap-3 pt-2",
                        button {
                            class: "h-10 rounded-xl px-4 text-sm text-muted-foreground hover:bg-secondary hover:text-foreground",
                            onclick: move |_| {
                                domain_draft.set(DEFAULT_DOMAIN.to_string());
                                resolver_draft.set(DEFAULT_RESOLVER_PROD.to_string());
                                debug_draft.set(false);
                                max_attempts_draft.set(DNS_MAX_ATTEMPTS.to_string());
                                per_attempt_timeout_draft
                                    .set(format_timeout_secs(DNS_PER_ATTEMPT_TIMEOUT));
                                max_labels_draft.set(DEFAULT_MAX_LABELS.to_string());
                                qtype_draft.set(DEFAULT_QTYPE);
                            },
                            "Reset to defaults"
                        }
                        div { class: "flex gap-3",
                            button {
                                class: "h-10 rounded-xl border border-border px-6 text-sm font-medium text-muted-foreground hover:bg-secondary hover:text-foreground",
                                onclick: move |_| screen.set(return_screen),
                                "Cancel"
                            }
                            button {
                                class: "h-10 rounded-xl bg-primary px-6 text-sm font-medium text-primary-foreground hover:bg-primary/90",
                                onclick: move |_| {
                                    let prev = settings.read().clone();
                                    let max_attempts = parse_max_attempts(
                                        &max_attempts_draft.read(),
                                        prev.dns_max_attempts,
                                    );
                                    let per_attempt_timeout = parse_timeout_secs(
                                        &per_attempt_timeout_draft.read(),
                                        prev.dns_per_attempt_timeout,
                                    );
                                    let max_labels = parse_max_labels(
                                        &max_labels_draft.read(),
                                        prev.max_labels,
                                    );
                                    max_attempts_draft.set(max_attempts.to_string());
                                    per_attempt_timeout_draft
                                        .set(format_timeout_secs(per_attempt_timeout));
                                    max_labels_draft.set(max_labels.to_string());
                                    settings.set(Settings {
                                        domain: domain_draft.read().clone(),
                                        resolver: resolver_draft.read().clone(),
                                        debug: *debug_draft.read(),
                                        dns_max_attempts: max_attempts,
                                        dns_per_attempt_timeout: per_attempt_timeout,
                                        max_labels,
                                        qtype: *qtype_draft.read(),
                                    });
                                    screen.set(return_screen);
                                },
                                "Save"
                            }
                        }
                    }
                }
                button {
                    class: "mb-6 h-12 w-full rounded-xl border border-border bg-card text-sm font-medium text-foreground hover:bg-secondary",
                    onclick: move |_| screen.set(Screen::Logs),
                    "View logs"
                }

                div { class: "rounded-2xl border border-border bg-card p-6",
                    div { class: "mb-3 flex items-baseline justify-between gap-3",
                        h2 { class: "text-sm font-semibold text-foreground", "About igloo" }
                        span { class: "font-mono text-xs text-muted-foreground",
                            "v{env!(\"CARGO_PKG_VERSION\")}"
                        }
                    }
                    p { class: "text-sm leading-relaxed text-muted-foreground",
                        {ABOUT_TEXT}
                    }
                }
            }
        }
    }
}
