use client::{ClientError, describe_handshake, ops};
use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::ld_icons::{LdEye, LdEyeOff, LdMessageCircle, LdSettings, LdX};
use shared::req_res::ErrorCode;

use crate::components::Spinner;
use crate::settings::ABOUT_TEXT;
use crate::state::{
    AppState, AuthTab, AuthedState, LogLevel, Screen, Session, log_event, notify_if_network_error,
};

#[component]
pub fn AuthView(state: AppState) -> Element {
    let AppState {
        mut screen,
        logs,
        next_log_id,
        toasts,
        next_toast_id,
        mut authed,
        ..
    } = state;
    // Pre-built signal handles for the auth-only bundle — created in App and
    // shared via context. Login wires them into `authed`.
    let auth_handles: AuthedState = use_context();

    let mut show_info = use_signal(|| true);
    let mut tab = use_signal(|| AuthTab::Login);
    let mut name_input = use_signal(String::new);
    let mut password_input = use_signal(String::new);
    let mut show_password = use_signal(|| false);
    let mut error = use_signal(String::new);
    let mut info = use_signal(String::new);
    let mut busy = use_signal(|| false);

    let mut submit = move || {
        if *busy.read() {
            return;
        }
        let name = name_input.read().trim().to_string();
        let password = password_input.read().clone();
        if name.is_empty() || password.is_empty() {
            error.set("Please enter both name and password".into());
            return;
        }
        let current_tab = tab();
        busy.set(true);
        error.set(String::new());
        info.set(String::new());

        spawn(async move {
            let kind = match current_tab {
                AuthTab::Signup => format!("Signup [+{}]", describe_handshake()),
                AuthTab::Login => format!("SignIn [+{}]", describe_handshake()),
            };
            let action = match current_tab {
                AuthTab::Signup => "signup",
                AuthTab::Login => "login",
            };
            log_event(
                logs,
                next_log_id,
                LogLevel::Info,
                format!("Performing handshake ({action})…"),
            );

            let name_for_op = name.clone();
            let password_for_op = password.clone();
            let result = state
                .send_handshake(kind, move |sender| async move {
                    match current_tab {
                        AuthTab::Signup => {
                            ops::signup(&sender, name_for_op, password_for_op).await
                        }
                        AuthTab::Login => {
                            ops::sign_in(&sender, name_for_op, password_for_op).await
                        }
                    }
                })
                .await;

            match result {
                Ok(client_session) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Info,
                        "Logged in".to_string(),
                    );
                    let mut session_sig = auth_handles.session;
                    session_sig.set(Some(Session::new(name.clone(), client_session)));
                    authed.set(Some(auth_handles));
                    password_input.set(String::new());
                    error.set(String::new());
                    screen.set(Screen::Chat);
                }
                Err(ClientError::Application(code)) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Warn,
                        format!("{action} failed: {code:?}"),
                    );
                    let msg: String = match (&code, current_tab) {
                        (ErrorCode::BadCredentials, AuthTab::Signup) => {
                            "Signup failed. Please try again.".into()
                        }
                        (ErrorCode::BadCredentials, AuthTab::Login) => {
                            "Login failed. Check your credentials.".into()
                        }
                        _ => code.to_user_display().into(),
                    };
                    error.set(msg);
                }
                Err(ref e @ (ClientError::Timeout | ClientError::Dns(_))) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Warn,
                        format!("{action} network error: {e}"),
                    );
                    notify_if_network_error(toasts, next_toast_id, e);
                }
                Err(e) => {
                    log_event(
                        logs,
                        next_log_id,
                        LogLevel::Error,
                        format!("{action} error: {e}"),
                    );
                    error.set(e.to_user_display().into());
                }
            }
            busy.set(false);
        });
    };

    let can_submit =
        !name_input.read().trim().is_empty() && !password_input.read().trim().is_empty();

    rsx! {
        div { class: "h-full w-full overflow-y-auto bg-background",
            div { class: "relative flex min-h-full w-full flex-col items-center justify-center px-4 py-8",
                button {
                    class: "absolute right-4 top-4 flex h-9 w-9 items-center justify-center rounded-full text-muted-foreground hover:bg-secondary hover:text-foreground",
                    title: "Settings",
                    onclick: move |_| screen.set(Screen::Settings),
                    Icon { icon: LdSettings, width: 18, height: 18 }
                }
                div { class: "w-full max-w-md space-y-8",
                div { class: "flex flex-col items-center gap-4",
                    div { class: "flex h-24 w-24 items-center justify-center rounded-full bg-primary",
                        Icon { icon: LdMessageCircle, width: 48, height: 48, fill: "white" }
                    }
                    div { class: "text-center",
                        h1 { class: "text-3xl font-bold text-foreground", "igloo" }
                        p { class: "mt-2 text-sm text-muted-foreground",
                            match tab() {
                                AuthTab::Login => "Please enter your name and password to log in",
                                AuthTab::Signup => "Create an account to get started",
                            }
                        }
                    }
                }

                if show_info() {
                    div { class: "relative rounded-xl border border-border bg-card p-4 text-sm text-foreground/80",
                        button {
                            class: "absolute right-3 top-3 text-muted-foreground hover:text-foreground",
                            onclick: move |_| show_info.set(false),
                            Icon { icon: LdX, width: 16, height: 16 }
                        }
                        p { class: "pr-6 leading-relaxed",
                            {ABOUT_TEXT}
                        }
                    }
                }

                div { class: "flex rounded-xl bg-secondary p-1 gap-1",
                    button {
                        class: if tab() == AuthTab::Login {
                            "flex-1 h-9 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                        } else {
                            "flex-1 h-9 rounded-lg text-muted-foreground text-sm font-medium hover:text-foreground"
                        },
                        onclick: move |_| {
                            tab.set(AuthTab::Login);
                            error.set(String::new());
                            info.set(String::new());
                        },
                        "Log in"
                    }
                    button {
                        class: if tab() == AuthTab::Signup {
                            "flex-1 h-9 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                        } else {
                            "flex-1 h-9 rounded-lg text-muted-foreground text-sm font-medium hover:text-foreground"
                        },
                        onclick: move |_| {
                            tab.set(AuthTab::Signup);
                            error.set(String::new());
                            info.set(String::new());
                        },
                        "Sign up"
                    }
                }

                form {
                    class: "space-y-4",
                    onsubmit: move |e| { e.prevent_default(); submit(); },
                    div {
                        if tab() == AuthTab::Signup {
                            p { class: "mb-1 text-xs text-muted-foreground",
                                "Username: < 8 chars, lowercase letters/digits/_/- only"
                            }
                        }
                        input {
                            r#type: "text",
                            placeholder: "Your name",
                            value: "{name_input}",
                            disabled: busy(),
                            autocapitalize: "none",
                            autocorrect: "off",
                            class: "h-12 w-full rounded-xl border border-border bg-secondary px-4 text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                            oninput: move |e| name_input.set(e.value().to_lowercase()),
                        }
                    }
                    div { class: "relative",
                        if tab() == AuthTab::Signup {
                            p { class: "mb-1 text-xs text-muted-foreground",
                                "Password: > 5 chars, include a capital letter and a number"
                            }
                        }
                        input {
                            r#type: if show_password() { "text" } else { "password" },
                            placeholder: "Password",
                            value: "{password_input}",
                            disabled: busy(),
                            class: "h-12 w-full rounded-xl border border-border bg-secondary px-4 pr-12 text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary",
                            oninput: move |e| password_input.set(e.value()),
                        }
                        button {
                            r#type: "button",
                            class: "absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground",
                            onclick: move |_| {
                                let was = *show_password.read();
                                show_password.set(!was);
                            },
                            if show_password() {
                                Icon { icon: LdEyeOff, width: 20, height: 20 }
                            } else {
                                Icon { icon: LdEye, width: 20, height: 20 }
                            }
                        }
                    }

                    if !error.read().is_empty() {
                        p { class: "text-center text-sm text-destructive", "{error}" }
                    }
                    if !info.read().is_empty() {
                        p { class: "text-center text-sm text-muted-foreground", "{info}" }
                    }

                    button {
                        r#type: "submit",
                        disabled: busy() || !can_submit,
                        class: "h-12 w-full rounded-xl bg-primary text-primary-foreground font-medium hover:bg-primary/90 disabled:opacity-50 disabled:cursor-not-allowed",
                        if busy() {
                            div { class: "flex items-center justify-center gap-2",
                                Spinner { size: 20 }
                                span {
                                    match tab() {
                                        AuthTab::Login => "Logging in…",
                                        AuthTab::Signup => "Signing up…",
                                    }
                                }
                            }
                        } else {
                            match tab() {
                                AuthTab::Login => "Log in",
                                AuthTab::Signup => "Sign up",
                            }
                        }
                    }
                }
                }
            }
        }
    }
}
