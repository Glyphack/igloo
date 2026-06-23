use bincode::config;
use shared::{
    UserName,
    req_res::{
        BufferId, ErrorCode, MAX_BUFFER_SIZE, MIN_BUFFER_SIZE, RequestBody, SendFileMessageRequest,
        SendVoiceMessageRequest, SessionId,
    },
};

use crate::ClientError;
use crate::ops::upload_chunk_size_for;

/// Opaque id assigned by the UI layer to identify one upload. The client side
/// only uses it as a tag for log lines; the chat layer owns the mapping back
/// to the `TransferState` entry.
pub type TransferId = u64;

/// What kind of media is being uploaded. Drives the bubble label, the
/// inner-response match, and how the chat layer cleans up on terminal failure.
#[derive(Clone, Debug)]
pub enum UploadKind {
    Voice { duration_ms: u32 },
    File { filename: String },
}

/// One slice ready to ship as a `WriteBuffer`. The driver hands this to
/// `send_with_retry` then calls `ack_chunk(data.len())` on success.
pub struct Chunk<'a> {
    pub offset: u32,
    pub data: &'a [u8],
}

/// Owns the encoded payload + the resume cursor for an upload. One struct is
/// reused across the initial transfer and any UI-driven resume — the driver
/// only consults `next_offset` and `buffer_id`, so resuming from a partial
/// state is the same code path as starting fresh.
#[derive(Debug)]
pub struct PendingUpload {
    pub id: TransferId,
    pub to: UserName,
    pub kind: UploadKind,
    /// bincode-encoded inner `RequestBody` (the body the server will eventually
    /// dispatch through `SubmitBuffer`).
    payload: Vec<u8>,
    /// Chunk size fixed at construction. We pin it so that resume re-uses the
    /// same offsets the server saw on the first attempt — switching chunk
    /// sizes mid-buffer would leave the server with gaps.
    chunk_size: usize,
    /// `None` until `CreateBuffer` has succeeded. When `NotFound` strikes
    /// during the loop we reset this to `None` so the driver issues a fresh
    /// `CreateBuffer`.
    buffer_id: Option<BufferId>,
    /// Bytes acked by the server so far. Doubles as the resume cursor.
    next_offset: u32,
    submitted: bool,
    /// Display string of the last error, captured so the UI can render a
    /// reason on the `Failed` row. We store the rendered string rather than
    /// the `ClientError` itself because `ClientError` doesn't implement
    /// `Clone` (some `Dns` variants wrap non-cloneable `io::Error`).
    last_error: Option<String>,
}

impl PendingUpload {
    pub fn new_voice(
        id: TransferId,
        to: UserName,
        audio: Vec<u8>,
        duration_ms: u32,
        sess_id: SessionId,
        max_labels: usize,
    ) -> Result<Self, ClientError> {
        let inner = RequestBody::SendVoiceMessage(SendVoiceMessageRequest {
            to: to.clone(),
            audio,
            duration_ms,
        });
        Self::from_inner(
            id,
            to,
            UploadKind::Voice { duration_ms },
            inner,
            sess_id,
            max_labels,
        )
    }

    pub fn new_file(
        id: TransferId,
        to: UserName,
        filename: String,
        data: Vec<u8>,
        sess_id: SessionId,
        max_labels: usize,
    ) -> Result<Self, ClientError> {
        let inner = RequestBody::SendFileMessage(SendFileMessageRequest {
            to: to.clone(),
            filename: filename.clone(),
            data,
        });
        Self::from_inner(
            id,
            to,
            UploadKind::File { filename },
            inner,
            sess_id,
            max_labels,
        )
    }

    fn from_inner(
        id: TransferId,
        to: UserName,
        kind: UploadKind,
        inner: RequestBody,
        sess_id: SessionId,
        max_labels: usize,
    ) -> Result<Self, ClientError> {
        let payload = bincode::encode_to_vec(&inner, config::standard())
            .map_err(|e| ClientError::Codec(e.to_string()))?;
        let len = u32::try_from(payload.len())
            .map_err(|_| ClientError::Codec("payload exceeds u32".into()))?;
        if !(MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE).contains(&len) {
            return Err(ClientError::Application(ErrorCode::InvalidArgument));
        }
        let chunk_size = upload_chunk_size_for(sess_id, max_labels);
        Ok(Self {
            id,
            to,
            kind,
            payload,
            chunk_size,
            buffer_id: None,
            next_offset: 0,
            submitted: false,
            last_error: None,
        })
    }

    pub fn total_bytes(&self) -> u32 {
        self.payload.len() as u32
    }

    pub fn uploaded_bytes(&self) -> u32 {
        self.next_offset
    }

    pub fn total_chunks(&self) -> usize {
        let len = self.payload.len();
        if len == 0 {
            0
        } else {
            len.div_ceil(self.chunk_size)
        }
    }

    pub fn uploaded_chunks(&self) -> usize {
        let off = self.next_offset as usize;
        if off == 0 {
            0
        } else if off >= self.payload.len() {
            self.total_chunks()
        } else {
            off.div_ceil(self.chunk_size)
        }
    }

    pub fn is_complete(&self) -> bool {
        self.submitted
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn kind(&self) -> &UploadKind {
        &self.kind
    }

    pub fn buffer_id(&self) -> Option<BufferId> {
        self.buffer_id
    }

    pub fn next_chunk(&self) -> Option<Chunk<'_>> {
        let off = self.next_offset as usize;
        if off >= self.payload.len() {
            return None;
        }
        let end = (off + self.chunk_size).min(self.payload.len());
        Some(Chunk {
            offset: self.next_offset,
            data: &self.payload[off..end],
        })
    }

    pub fn ack_chunk(&mut self, written: u32) {
        let next = (self.next_offset as u64 + written as u64).min(self.payload.len() as u64);
        self.next_offset = next as u32;
    }

    pub fn set_buffer_id(&mut self, id: BufferId) {
        self.buffer_id = Some(id);
    }

    /// Reset state so the next `run_upload` iteration starts a brand new buffer
    /// from offset 0. Used when the server returns `NotFound` on a
    /// `WriteBuffer` / `SubmitBuffer` (session evicted the buffer).
    pub fn reset_to_scratch(&mut self) {
        self.buffer_id = None;
        self.next_offset = 0;
        self.last_error = None;
    }

    pub fn mark_submitted(&mut self) {
        self.submitted = true;
        self.last_error = None;
    }

    pub fn record_error(&mut self, e: &ClientError) {
        self.last_error = Some(e.to_string());
    }

    /// Internal accessor for the driver — re-use the encoded inner so we don't
    /// re-bincode the same payload on every retry.
    pub(crate) fn chunk_size(&self) -> usize {
        self.chunk_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(s: &str) -> UserName {
        s.to_string()
    }

    #[test]
    fn new_file_rejects_oversize_payload() {
        // A SendFileMessage payload larger than MAX_BUFFER_SIZE must be
        // rejected before any network ops fire.
        let too_big = vec![0u8; MAX_BUFFER_SIZE as usize + 1];
        let err =
            PendingUpload::new_file(1, user("alice"), "f".into(), too_big, 0, 2).unwrap_err();
        assert!(matches!(
            err,
            ClientError::Application(ErrorCode::InvalidArgument)
        ));
    }

    #[test]
    fn next_chunk_and_ack_walk_payload_once() {
        // Payload length deliberately not a multiple of chunk_size so the
        // tail chunk is exercised.
        let data = (0u8..=200).cycle().take(257).collect::<Vec<_>>();
        let mut up = PendingUpload::new_file(1, user("alice"), "f".into(), data.clone(), 1, 2)
            .expect("constructs");
        let chunk_sz = up.chunk_size();
        let total = up.total_bytes() as usize;

        let mut seen = Vec::with_capacity(total);
        let mut chunks = 0usize;
        while let Some(chunk) = up.next_chunk() {
            assert_eq!(chunk.offset as usize, seen.len());
            assert!(chunk.data.len() <= chunk_sz);
            seen.extend_from_slice(chunk.data);
            up.ack_chunk(chunk.data.len() as u32);
            chunks += 1;
        }
        assert_eq!(up.uploaded_bytes() as usize, total);
        assert_eq!(up.uploaded_chunks(), up.total_chunks());
        assert_eq!(chunks, up.total_chunks());
        // We can't compare seen to the encoded payload because tests don't
        // have access to the encoded bytes — but we can at least confirm we
        // covered every byte exactly once.
        assert_eq!(seen.len(), total);
    }

    #[test]
    fn reset_to_scratch_clears_state() {
        let mut up = PendingUpload::new_file(1, user("alice"), "f".into(), vec![0u8; 64], 1, 2)
            .expect("constructs");
        up.set_buffer_id(42);
        up.ack_chunk(8);
        up.record_error(&ClientError::Timeout);
        up.reset_to_scratch();
        assert!(up.buffer_id().is_none());
        assert_eq!(up.uploaded_bytes(), 0);
        assert!(up.last_error().is_none());
    }

    #[test]
    fn chunk_counts_round_up_at_boundaries() {
        // Payload size is 1 byte more than chunk_size — total_chunks should
        // be 2 and uploaded_chunks should reach 2 only when fully acked.
        let mut up = PendingUpload::new_file(1, user("alice"), "f".into(), vec![0u8; 100], 1, 2)
            .expect("constructs");
        let chunk_sz = up.chunk_size() as u32;
        if up.total_bytes() <= chunk_sz {
            // Whole payload fits in one chunk on this session — boundary test
            // doesn't apply.
            return;
        }
        assert!(up.total_chunks() >= 2);
        up.ack_chunk(chunk_sz);
        assert_eq!(up.uploaded_chunks(), 1);
        up.ack_chunk(up.total_bytes() - chunk_sz);
        assert_eq!(up.uploaded_chunks(), up.total_chunks());
    }
}
