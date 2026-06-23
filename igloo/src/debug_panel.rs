use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::{LdChevronDown, LdChevronUp, LdTrash2};

use crate::state::{DebugEntry, Settings};

#[component]
pub fn TransportConfig(mut settings: Signal<Settings>) -> Element {
    let current = settings.read().clone();
    rsx! {
        div { class: "flex flex-wrap gap-x-3 gap-y-1 border-b border-border bg-card px-4 py-2 text-xs text-muted-foreground",
            label { class: "flex items-center gap-2",
                span { "domain" }
                input {
                    value: "{current.domain}",
                    class: "h-7 min-w-0 flex-1 md:flex-none md:w-48 rounded-md border border-border bg-secondary px-2 text-foreground focus:outline-none focus:ring-1 focus:ring-primary",
                    oninput: move |e| settings.write().domain = e.value(),
                }
            }
            label { class: "flex items-center gap-2",
                span { "resolver" }
                input {
                    value: "{current.resolver}",
                    class: "h-7 min-w-0 flex-1 md:flex-none md:w-48 rounded-md border border-border bg-secondary px-2 text-foreground focus:outline-none focus:ring-1 focus:ring-primary",
                    oninput: move |e| settings.write().resolver = e.value(),
                }
            }
        }
    }
}

#[component]
pub fn DebugPanel(mut debug_log: Signal<Vec<DebugEntry>>) -> Element {
    let mut collapsed = use_signal(|| true);
    let entries = debug_log.read().clone();
    let count = entries.len();
    let is_collapsed = *collapsed.read();

    rsx! {
        div { class: "flex max-h-[50dvh] flex-col border-t border-border bg-card text-xs font-mono text-foreground",
            div { class: "flex items-center gap-2 border-b border-border bg-card px-3 py-2",
                strong { class: "flex-1 text-sm font-semibold", "debug ({count})" }
                button {
                    class: "flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:bg-secondary hover:text-foreground",
                    title: if is_collapsed { "expand" } else { "collapse" },
                    onclick: move |_| {
                        let was = *collapsed.read();
                        collapsed.set(!was);
                    },
                    if is_collapsed {
                        Icon { icon: LdChevronUp, width: 16, height: 16 }
                    } else {
                        Icon { icon: LdChevronDown, width: 16, height: 16 }
                    }
                }
                button {
                    class: "flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:bg-secondary hover:text-destructive",
                    title: "clear log",
                    onclick: move |_| debug_log.write().clear(),
                    Icon { icon: LdTrash2, width: 16, height: 16 }
                }
            }
            if !is_collapsed {
                div { class: "flex-1 overflow-y-auto px-3 py-2",
                    if entries.is_empty() {
                        div { class: "py-2 text-muted-foreground", "no requests yet" }
                    } else {
                        for entry in entries.iter().rev() {
                            div {
                                key: "{entry.id}",
                                class: "border-b border-border/50 py-2 last:border-b-0",
                                div { class: "text-primary", "#{entry.id} {entry.kind}" }
                                pre { class: "mt-1 whitespace-pre-wrap break-all text-yellow-300/90",
                                    "{entry.dig}"
                                }
                                match &entry.response {
                                    Some(text) => {
                                        let color = if text.starts_with("error:") { "text-destructive" } else { "text-emerald-300/90" };
                                        rsx! {
                                            pre { class: "whitespace-pre-wrap break-all {color}",
                                                "↳ {text}"
                                            }
                                        }
                                    }
                                    None => match entry.attempt {
                                        Some((cur, max)) => rsx! {
                                            div { class: "text-yellow-300/90", "↳ retrying {cur}/{max}…" }
                                        },
                                        None => rsx! {
                                            div { class: "text-muted-foreground", "↳ (pending…)" }
                                        },
                                    },
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
