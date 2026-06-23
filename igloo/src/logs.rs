use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::{LdArrowLeft, LdTrash2};

use crate::state::{AppState, LogLevel, Screen};

fn is_leap(y: u32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_day(secs: u64) -> (u32, u32) {
    let mut days = (secs / 86400) as u32;
    let mut year = 1970u32;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }
    let month_lens = [31u32, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mo = 0u32;
    for &len in &month_lens {
        if days < len {
            break;
        }
        days -= len;
        mo += 1;
    }
    (mo + 1, days + 1)
}

fn format_time(ts_millis: u64) -> String {
    let secs = ts_millis / 1000;
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    let (month, day) = month_day(secs);
    format!("{month:02}-{day:02} {h:02}:{m:02}:{s:02}")
}

fn level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "INFO ",
        LogLevel::Warn => "WARN ",
        LogLevel::Error => "ERROR",
    }
}

fn level_class(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "text-muted-foreground",
        LogLevel::Warn => "text-yellow-300/90",
        LogLevel::Error => "text-destructive",
    }
}

#[component]
pub fn LogsView(state: AppState) -> Element {
    let AppState {
        mut screen,
        mut logs,
        ..
    } = state;

    let entries = logs.read().clone();

    rsx! {
        div { class: "flex h-full w-full flex-col items-center bg-background px-4",
            div { class: "flex h-full w-full max-w-md flex-col py-4",
                div { class: "mb-4 flex items-center gap-3",
                    button {
                        class: "flex h-9 w-9 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                        onclick: move |_| screen.set(Screen::Settings),
                        Icon { icon: LdArrowLeft, width: 18, height: 18 }
                    }
                    h1 { class: "flex-1 text-xl font-semibold text-foreground", "Logs" }
                    button {
                        class: "flex h-9 items-center gap-1 rounded-md px-3 text-sm text-muted-foreground hover:bg-secondary hover:text-destructive",
                        title: "Clear logs",
                        onclick: move |_| logs.write().clear(),
                        Icon { icon: LdTrash2, width: 16, height: 16 }
                        span { "Clear" }
                    }
                }

                div { class: "flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card font-mono text-xs",
                    if entries.is_empty() {
                        div { class: "flex flex-1 items-center justify-center px-4 py-8 text-sm text-muted-foreground",
                            "No events yet."
                        }
                    } else {
                        div { class: "flex-1 overflow-y-auto px-3 py-2",
                            for entry in entries.iter().rev() {
                                div {
                                    key: "{entry.id}",
                                    class: "flex gap-2 border-b border-border/50 py-2 last:border-b-0",
                                    span { class: "shrink-0 text-muted-foreground",
                                        "{format_time(entry.ts)}"
                                    }
                                    span { class: "shrink-0 {level_class(entry.level)}",
                                        "{level_label(entry.level)}"
                                    }
                                    span { class: "min-w-0 break-words text-foreground",
                                        if entry.count > 1 {
                                            "{entry.message} (×{entry.count})"
                                        } else {
                                            "{entry.message}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
