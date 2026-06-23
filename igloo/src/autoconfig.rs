use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use client::transport::{DnsQueryType, DnsSender};

use crate::state::{DNS_MAX_ATTEMPTS, IRANIAN_RESOLVER_EXAMPLES, RESOLVER_EXAMPLES};

/// Probe parameters that stay fixed across the whole search. Only the resolver
/// address and the per-pass attempt budget vary while hunting for a config.
#[derive(Clone)]
pub struct ProbeParams {
    pub domain: String,
    pub per_attempt_timeout: Duration,
    pub max_labels: usize,
    pub qtype: DnsQueryType,
}

pub enum SearchOutcome {
    Found { resolver: String, max_attempts: usize },
    NotFound,
    Cancelled,
}

/// Ordered, deduped resolver candidates: the detected/current resolver first,
/// then the public examples, then the Iranian examples.
pub fn candidate_resolvers(detected: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    push_unique(&mut out, detected);
    for (_, addr) in RESOLVER_EXAMPLES {
        push_unique(&mut out, addr);
    }
    for (_, addr) in IRANIAN_RESOLVER_EXAMPLES {
        push_unique(&mut out, addr);
    }
    out
}

fn push_unique(out: &mut Vec<String>, addr: &str) {
    if !out.iter().any(|a| a == addr) {
        out.push(addr.to_string());
    }
}

/// Walk the escalating retry schedule, probing each candidate one by one with
/// `probe_handshake`. Starts at one attempt per resolver and bumps the budget
/// by one each full pass up to [`DNS_MAX_ATTEMPTS`]. Returns the first
/// reachable `(resolver, attempts)`, `NotFound` once the schedule is exhausted,
/// or `Cancelled` if the flag flips between probes. `on_progress` reports the
/// resolver and attempt budget currently under test so the UI can show it.
pub async fn search<F>(
    params: ProbeParams,
    candidates: Vec<String>,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> SearchOutcome
where
    F: FnMut(&str, usize),
{
    for attempts in 1..=DNS_MAX_ATTEMPTS {
        for resolver in &candidates {
            if cancel.load(Ordering::Relaxed) {
                return SearchOutcome::Cancelled;
            }
            on_progress(resolver, attempts);
            let sender = DnsSender::new(params.domain.clone(), resolver.clone())
                .with_retry(attempts, params.per_attempt_timeout)
                .with_max_labels(params.max_labels)
                .with_qtype(params.qtype);
            if client::probe_handshake(&sender).await.is_ok() {
                return SearchOutcome::Found {
                    resolver: resolver.clone(),
                    max_attempts: attempts,
                };
            }
        }
    }
    SearchOutcome::NotFound
}
