use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::LdX;

use crate::state::{Toast, ToastKind};

#[component]
pub fn ProgressBar(percent: u32) -> Element {
    let p = percent.min(100);
    rsx! {
        div { class: "h-1.5 w-full overflow-hidden rounded-full bg-secondary",
            div {
                class: "h-full bg-primary transition-all",
                style: "width: {p}%;",
            }
        }
    }
}

#[component]
pub fn Spinner(size: Option<u32>) -> Element {
    let size = size.unwrap_or(20);
    rsx! {
        div {
            class: "inline-block animate-spin rounded-full border-2 border-current border-t-transparent",
            style: "width: {size}px; height: {size}px;",
        }
    }
}

#[component]
pub fn Toaster(toasts: Signal<Vec<Toast>>) -> Element {
    let items = toasts.read().clone();
    if items.is_empty() {
        return rsx! { div {} };
    }
    rsx! {
        div { class: "pointer-events-none fixed inset-x-0 bottom-6 z-50 flex flex-col items-center gap-2 px-4",
            for toast in items.iter() {
                {
                    let kind_class = match toast.kind {
                        ToastKind::Success => "bg-primary text-primary-foreground",
                        ToastKind::Error => "bg-destructive text-destructive-foreground",
                        ToastKind::Info => "bg-card text-foreground border border-border",
                    };
                    let toast_id = toast.id;
                    let mut toasts = toasts;
                    rsx! {
                        div {
                            key: "{toast.id}",
                            class: "pointer-events-auto flex max-w-md items-start gap-3 rounded-xl px-4 py-3 text-sm shadow-lg {kind_class}",
                            span { class: "flex-1", "{toast.message}" }
                            button {
                                r#type: "button",
                                "aria-label": "Dismiss",
                                class: "-mr-1 flex h-6 w-6 shrink-0 items-center justify-center rounded-md opacity-70 hover:bg-black/10 hover:opacity-100",
                                onclick: move |_| {
                                    toasts.write().retain(|t| t.id != toast_id);
                                },
                                Icon { icon: LdX, width: 14, height: 14 }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn Modal(
    title: String,
    body: String,
    ok_label: Option<String>,
    on_ok: EventHandler<()>,
) -> Element {
    let ok_label = ok_label.unwrap_or_else(|| "OK".to_string());
    rsx! {
        div { class: "fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm px-6 py-10",
            div { class: "w-full max-w-md rounded-2xl border border-border bg-card p-8 shadow-2xl",
                h2 { class: "text-xl font-semibold text-foreground text-center", "{title}" }
                p { class: "mt-4 text-sm text-foreground/80 leading-relaxed text-center", "{body}" }
                div { class: "mt-8 flex justify-center",
                    button {
                        class: "h-11 rounded-xl bg-primary px-10 py-2 mx-2 my-2 text-sm font-medium text-primary-foreground shadow-sm transition hover:bg-primary/90",
                        onclick: move |_| on_ok.call(()),
                        "{ok_label}"
                    }
                }
            }
        }
    }
}
