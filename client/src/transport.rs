use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use shared::req_res::Request;

use crate::{
    ClientError, DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_LABELS, DEFAULT_PER_ATTEMPT_TIMEOUT, send_query,
};

/// Wire-level query type the client uses for a DNS exchange. Exposed at the
/// client crate boundary so UI layers can configure transport without taking a
/// direct dependency on `hickory-proto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsQueryType {
    Txt,
    Aaaa,
}

impl DnsQueryType {
    pub fn to_record_type(self) -> RecordType {
        match self {
            DnsQueryType::Txt => RecordType::TXT,
            DnsQueryType::Aaaa => RecordType::AAAA,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DnsQueryType::Txt => "TXT",
            DnsQueryType::Aaaa => "AAAA",
        }
    }
}

/// Callback fired by [`send_query`] right after a UDP attempt timed out and
/// another attempt will follow. Arguments are `(next_attempt, max_attempts)`
/// — so the first invocation is `(2, max)` because attempt 1 dropped.
///
/// Not `Send + Sync` because igloo's Dioxus signals use thread-local storage
/// and only ever run on the UI's local task pool.
pub type OnAttempt = Arc<dyn Fn(usize, usize)>;

pub trait RequestSender {
    /// Returns the post-base36 TXT bytes from the server and the qname that
    /// was actually sent on the wire.
    fn send(
        &self,
        request: &Request,
    ) -> impl std::future::Future<Output = Result<(Vec<u8>, String), ClientError>>;
}

#[derive(Clone)]
pub struct DnsSender {
    pub domain: String,
    pub resolver: String,
    pub max_attempts: usize,
    pub per_attempt_timeout: Duration,
    pub max_labels: usize,
    pub qtype: DnsQueryType,
    pub on_attempt: Option<OnAttempt>,
}

impl DnsSender {
    pub fn new(domain: impl Into<String>, resolver: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            resolver: resolver.into(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            per_attempt_timeout: DEFAULT_PER_ATTEMPT_TIMEOUT,
            max_labels: DEFAULT_MAX_LABELS,
            qtype: DnsQueryType::Txt,
            on_attempt: None,
        }
    }

    /// Override the wire-level query type. Defaults to `Txt`; switch to `Aaaa`
    /// to fetch the same payload via a chain of AAAA records instead.
    pub fn with_qtype(mut self, qtype: DnsQueryType) -> Self {
        self.qtype = qtype;
        self
    }

    /// Override the retry policy. `max_attempts` is the total number of UDP
    /// tries before the sender returns `ClientError::Timeout`; each attempt
    /// waits up to `per_attempt_timeout` for the response.
    pub fn with_retry(mut self, max_attempts: usize, per_attempt_timeout: Duration) -> Self {
        self.max_attempts = max_attempts;
        self.per_attempt_timeout = per_attempt_timeout;
        self
    }

    /// Override how many leading payload labels the qname may use. Bigger
    /// values fit longer requests in a single query at the cost of qname size
    /// (and some resolvers' tolerance for it).
    pub fn with_max_labels(mut self, max_labels: usize) -> Self {
        self.max_labels = max_labels;
        self
    }

    /// Attach an [`OnAttempt`] callback so the caller can observe each retry.
    /// Used by igloo to surface "retrying x/y" in the debug panel and emit a
    /// warn log entry per dropped packet.
    pub fn with_on_attempt(mut self, cb: OnAttempt) -> Self {
        self.on_attempt = Some(cb);
        self
    }
}

impl RequestSender for DnsSender {
    async fn send(&self, request: &Request) -> Result<(Vec<u8>, String), ClientError> {
        send_query(
            &self.domain,
            &self.resolver,
            request,
            self.max_attempts,
            self.per_attempt_timeout,
            self.max_labels,
            self.qtype.to_record_type(),
            self.on_attempt.as_ref(),
        )
        .await
    }
}
