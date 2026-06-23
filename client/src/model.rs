use shared::MediaId;
use shared::req_res::{BufferSize, Timestamp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageBody {
    Text {
        content: String,
    },
    Voice {
        media_id: MediaId,
        duration_ms: u32,
        size: BufferSize,
    },
    File {
        media_id: MediaId,
        filename: String,
        size: BufferSize,
    },
}

impl MessageBody {
    pub fn preview(&self) -> String {
        match self {
            MessageBody::Text { content } => content.clone(),
            MessageBody::Voice { duration_ms, .. } => {
                format!("🎤 voice ({:.1}s)", *duration_ms as f32 / 1000.0)
            }
            MessageBody::File { filename, .. } => format!("📎 {filename}"),
        }
    }
}

/// Outgoing-text send lifecycle. Set by the UI layer on `is_me` text messages
/// so the bubble can render a clock / check / ! status indicator. Not
/// transmitted over the wire and not meaningful for incoming messages or
/// for voice/file (those use `transfer_id` for richer progress).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendStatus {
    Sending,
    Sent,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub body: MessageBody,
    pub ts: Timestamp,
    pub is_me: bool,
    /// Pending transfer associated with this message (in-flight upload while
    /// sending, in-flight download while receiving). Set by the UI layer; not
    /// transmitted over the wire. `None` for completed transfers and plain text.
    pub transfer_id: Option<u64>,
    pub send_status: Option<SendStatus>,
}

impl ChatMessage {
    pub fn text(content: impl Into<String>, ts: Timestamp, is_me: bool) -> Self {
        Self {
            body: MessageBody::Text {
                content: content.into(),
            },
            ts,
            is_me,
            transfer_id: None,
            send_status: None,
        }
    }

    pub fn content(&self) -> String {
        self.body.preview()
    }
}
