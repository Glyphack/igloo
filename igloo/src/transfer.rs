#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use client::ops::ProgressSink;
use shared::MediaId;
use shared::req_res::BufferSize;

pub type TransferId = u64;

static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);

pub fn next_transfer_id() -> TransferId {
    NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransferKind {
    Upload,
    Download,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferStage {
    /// Bytes transferred so far.
    Active {
        transferred: u32,
        total: u32,
    },
    /// Upload-only: every chunk written, awaiting `SubmitBuffer` ack.
    Submitting,
    /// Download-only: bytes saved, source about to be dropped.
    Finalizing,
    Completed,
    Cancelled,
    /// Resumable terminal state. UI shows Resume + Delete; the
    /// `PendingUpload` entry survives in `pending_uploads` so Resume can pick
    /// up at the prior offset.
    Failed {
        reason: String,
        transferred: u32,
        total: u32,
    },
    /// Non-resumable terminal state (session lost, auth failure). UI shows a
    /// Dismiss button only.
    Error(String),
}

impl TransferStage {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TransferStage::Completed
                | TransferStage::Cancelled
                | TransferStage::Error(_)
                | TransferStage::Failed { .. }
        )
    }

    pub fn percent(&self) -> Option<u32> {
        match self {
            TransferStage::Active { transferred, total }
            | TransferStage::Failed {
                transferred, total, ..
            } if *total > 0 => Some(((*transferred as u64) * 100 / (*total as u64)) as u32),
            TransferStage::Submitting | TransferStage::Finalizing => Some(99),
            TransferStage::Completed => Some(100),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransferState {
    pub id: TransferId,
    pub kind: TransferKind,
    /// Short label for the UI (filename or "voice message").
    pub label: String,
    pub size: BufferSize,
    pub stage: TransferStage,
    /// Download-only: media id used for `ReadMedia` / `DropMedia`.
    pub media_id: Option<MediaId>,
    pub cancel: Arc<AtomicBool>,
}

// Component props need PartialEq; cancel-flag identity isn't useful for change
// detection so compare by id + stage instead.
impl PartialEq for TransferState {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.stage == other.stage
    }
}
impl Eq for TransferState {}

impl TransferState {
    pub fn new_upload(label: impl Into<String>, size: BufferSize) -> Self {
        Self {
            id: next_transfer_id(),
            kind: TransferKind::Upload,
            label: label.into(),
            size,
            stage: TransferStage::Active {
                transferred: 0,
                total: size,
            },
            media_id: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn new_download(label: impl Into<String>, size: BufferSize, media_id: MediaId) -> Self {
        Self {
            id: next_transfer_id(),
            kind: TransferKind::Download,
            label: label.into(),
            size,
            stage: TransferStage::Active {
                transferred: 0,
                total: size,
            },
            media_id: Some(media_id),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// `ProgressSink` impl that pokes a Dioxus `Signal` (or any callback) with new
/// progress and exposes a thread-shared cancel flag. The callback is invoked
/// for every chunk; the cancel flag is `Arc<AtomicBool>` so the UI can flip it
/// from outside the spawned upload task.
pub struct AtomicProgress<F>
where
    F: Fn(u32, u32),
{
    pub cancel: Arc<AtomicBool>,
    pub on_progress: F,
}

impl<F> ProgressSink for AtomicProgress<F>
where
    F: Fn(u32, u32),
{
    fn progress(&self, transferred: u32, total: u32) {
        (self.on_progress)(transferred, total);
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}
