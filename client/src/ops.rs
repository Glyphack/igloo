use std::sync::Arc;
use std::time::Duration;

use bincode::config;
use shared::{
    MediaId, UserName,
    req_res::{
        BufferId, BufferSize, CreateBufferRequest, CreateBufferResponse, DropBufferRequest,
        DropMediaRequest, ErrorCode, GetChatRequest, GetChatResponse, GetContactsRequest,
        GetContactsRequest2, GetContactsResponse, GetContactsResponse2, POW_BYTES, ReadMediaRequest,
        ReadMediaResponse, RequestBody, Response, SendTextMessageRequest, SessionId, SignInRequest,
        SignupRequest, SubmitBufferRequest, SubmitBufferResponse, WriteBufferRequest,
    },
};
use tokio::sync::Mutex;

use crate::session::remaining_chars_for;
use crate::upload::{PendingUpload, UploadKind};
use crate::{ClientError, session::Session, transport::RequestSender};

/// Floor for the dynamically computed `WriteBuffer` chunk size. Every reasonable
/// session has more headroom than this — if the live computation drops below it,
/// something is seriously wrong with the request envelope.
pub const UPLOAD_CHUNK_MIN: usize = 8;
/// Ceiling for the chunk size. We never exceed this even if the math says we
/// could, because larger chunks make per-chunk failures more painful and the
/// DNS qname budget caps the encoded request at ~`MAX_LABEL_LEN * max_labels`
/// chars anyway.
pub const UPLOAD_CHUNK_MAX: usize = 64;
/// Per-`ReadMedia` payload size; receiver uses the same dynamic budget.
pub const DOWNLOAD_CHUNK_MAX: usize = 64;
/// Maximum retry attempts for a single chunk on transient transport errors.
pub const WRITE_RETRY_MAX: u32 = 3;

/// Compute the largest `data: Vec<u8>` we can fit inside a single
/// `WriteBufferRequest` for this session, given the DNS budget. The encoded
/// request must satisfy `len(base36(Request)) <= MAX_LABEL_LEN * max_labels`.
/// Each extra raw byte of `data` costs about 1.6 base36 chars after Noise+bincode
/// framing, so we binary-search for the largest size whose probe still fits.
pub fn upload_chunk_size_for(session_id: SessionId, max_labels: usize) -> usize {
    let mut lo = 0usize;
    let mut hi = UPLOAD_CHUNK_MAX;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let probe = RequestBody::WriteBuffer(WriteBufferRequest {
            // Use worst-case (largest) ids so the chunk size we pick is robust
            // for *any* live session/buffer/offset combination.
            buffer_id: u64::MAX,
            offset: u32::MAX,
            data: vec![0u8; mid],
        });
        if remaining_chars_for(&probe, session_id, max_labels) >= 4 {
            // Keep 4 base36 chars of safety margin for varint variance.
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo.max(UPLOAD_CHUNK_MIN)
}

/// Same as `upload_chunk_size_for` but for `ReadMediaRequest`.
pub fn download_chunk_size_for(session_id: SessionId, max_labels: usize) -> usize {
    let mut lo = 0usize;
    let mut hi = DOWNLOAD_CHUNK_MAX;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let probe = RequestBody::ReadMedia(ReadMediaRequest {
            media_id: u64::MAX,
            offset: usize::MAX,
            len: mid,
        });
        if remaining_chars_for(&probe, session_id, max_labels) >= 4 {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo.max(UPLOAD_CHUNK_MIN)
}

fn unexpected(resp: Response) -> ClientError {
    ClientError::Codec(format!("unexpected response: {resp:?}"))
}

/// Coarse-grained progress + cancel callback for chunked transfers.
///
/// Implementors are called from the same task that drives the upload/download
/// future, so they don't need to be `Send` or `Sync` — UI sinks that capture
/// thread-local handles (e.g., Dioxus signals) work directly.
pub trait ProgressSink {
    fn progress(&self, transferred: u32, total: u32);
    fn cancelled(&self) -> bool {
        false
    }
}

/// No-op sink used by callers that don't care about progress.
pub struct NoProgress;
impl ProgressSink for NoProgress {
    fn progress(&self, _: u32, _: u32) {}
}

fn is_retryable(err: &ClientError) -> bool {
    matches!(err, ClientError::Timeout | ClientError::Dns(_))
}

pub async fn sign_in<S: RequestSender>(
    sender: &S,
    username: UserName,
    password: String,
) -> Result<Session, ClientError> {
    let mut session = Session::handshake(sender).await?;
    let resp = session
        .send_body(
            sender,
            RequestBody::SignIn(SignInRequest { username, password }),
        )
        .await?;
    match resp {
        Response::SignIn(_) => Ok(session),
        other => Err(unexpected(other)),
    }
}

pub async fn signup<S: RequestSender>(
    sender: &S,
    username: UserName,
    password: String,
) -> Result<Session, ClientError> {
    let mut signup_req = SignupRequest {
        username,
        password,
        pow_nonce: 0,
    };
    signup_req.apply_pow(POW_BYTES);
    let mut session = Session::handshake(sender).await?;
    let resp = session
        .send_body(sender, RequestBody::Signup(signup_req))
        .await?;
    match resp {
        Response::SignedUp(_) => Ok(session),
        other => Err(unexpected(other)),
    }
}

pub async fn send_message<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    to: UserName,
    content: String,
) -> Result<(), ClientError> {
    let resp = sess
        .send_body(
            sender,
            RequestBody::SendTextMessage(SendTextMessageRequest { to, content }),
        )
        .await?;
    match resp {
        Response::SendTextMessage(_) | Response::Ok => Ok(()),
        other => Err(unexpected(other)),
    }
}

pub async fn get_chat<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    from: UserName,
) -> Result<GetChatResponse, ClientError> {
    let resp = sess
        .send_body(sender, RequestBody::GetMessages(GetChatRequest { from }))
        .await?;
    match resp {
        Response::GetChatMessages(r) => Ok(r),
        other => Err(unexpected(other)),
    }
}

pub async fn get_contacts<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    after: Option<UserName>,
) -> Result<GetContactsResponse, ClientError> {
    let resp = sess
        .send_body(
            sender,
            RequestBody::GetContacts(GetContactsRequest { after }),
        )
        .await?;
    match resp {
        Response::GetContacts(r) => Ok(r),
        other => Err(unexpected(other)),
    }
}

pub async fn get_contacts2<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    after: Option<UserName>,
) -> Result<GetContactsResponse2, ClientError> {
    let resp = sess
        .send_body(
            sender,
            RequestBody::GetContacts2(GetContactsRequest2 { after }),
        )
        .await?;
    match resp {
        Response::GetContacts2(r) => Ok(r),
        other => Err(unexpected(other)),
    }
}

/// Upload a `SendVoiceMessage` via the buffered protocol. Thin wrapper around
/// [`run_upload`] that builds the `PendingUpload` for the caller.
pub async fn send_voice<S: RequestSender>(
    sess: Arc<Mutex<Session>>,
    sender: &S,
    to: UserName,
    audio: Vec<u8>,
    duration_ms: u32,
    max_labels: usize,
    sink: &dyn ProgressSink,
) -> Result<(), ClientError> {
    let session_id = sess.lock().await.id;
    let mut up = PendingUpload::new_voice(0, to, audio, duration_ms, session_id, max_labels)?;
    run_upload(sess, sender, &mut up, sink).await
}

/// Upload a `SendFileMessage` via the buffered protocol. Thin wrapper around
/// [`run_upload`].
pub async fn send_file<S: RequestSender>(
    sess: Arc<Mutex<Session>>,
    sender: &S,
    to: UserName,
    filename: String,
    data: Vec<u8>,
    max_labels: usize,
    sink: &dyn ProgressSink,
) -> Result<(), ClientError> {
    let session_id = sess.lock().await.id;
    let mut up = PendingUpload::new_file(0, to, filename, data, session_id, max_labels)?;
    run_upload(sess, sender, &mut up, sink).await
}

/// Drive a `PendingUpload` to completion (or terminal failure). Idempotent on
/// the upload's current fields — calling this again after a `Failed` outcome
/// resumes from `next_offset` if the server's buffer is still alive, or
/// restarts from scratch if it isn't.
///
/// Takes `Arc<Mutex<Session>>` rather than `&mut Session` so the session lock
/// is held only for one round-trip at a time. Other ops (GetChat, send_text,
/// downloads) can interleave between WriteBuffer chunks instead of waiting for
/// the whole upload to finish. The Noise transport still enforces sequential
/// wire ordering through the same mutex; we just stop hogging it.
pub async fn run_upload<S: RequestSender>(
    sess: Arc<Mutex<Session>>,
    sender: &S,
    up: &mut PendingUpload,
    sink: &dyn ProgressSink,
) -> Result<(), ClientError> {
    // Outer loop wraps the whole CreateBuffer→WriteBuffer*→SubmitBuffer flow
    // so a `NotFound` from any inner step can blank the buffer state and try
    // again. Bounded implicitly by the chunk-level retry budget — every
    // iteration either makes forward progress (CreateBuffer succeeds, more
    // chunks acked) or returns an error.
    loop {
        if up.is_complete() {
            return Ok(());
        }
        if sink.cancelled() {
            if let Some(buf) = up.buffer_id() {
                let mut g = sess.lock().await;
                let _ = drop_buffer(&mut g, sender, buf).await;
            }
            return Err(ClientError::Cancelled);
        }

        let kind_label = match up.kind() {
            UploadKind::Voice { .. } => "voice",
            UploadKind::File { .. } => "file",
        };

        if up.buffer_id().is_none() {
            let total = up.total_bytes();
            eprintln!(
                "[upload] starting {kind_label}: payload={} bytes, chunk={}, chunks={}",
                total,
                up.chunk_size(),
                up.total_chunks(),
            );
            let resp = {
                let mut g = sess.lock().await;
                g.send_body(
                    sender,
                    RequestBody::CreateBuffer(CreateBufferRequest { size: total }),
                )
                .await
            };
            match resp {
                Ok(Response::CreateBuffer(CreateBufferResponse { buffer_id })) => {
                    eprintln!("[upload] CreateBuffer ok (buffer_id={buffer_id})");
                    up.set_buffer_id(buffer_id);
                }
                Ok(other) => {
                    eprintln!("[upload] CreateBuffer unexpected response: {other:?}");
                    let e = unexpected(other);
                    up.record_error(&e);
                    return Err(e);
                }
                Err(e) => {
                    eprintln!("[upload] CreateBuffer failed: {e}");
                    up.record_error(&e);
                    return Err(e);
                }
            }
            sink.progress(up.uploaded_bytes(), total);
        }

        // Write loop. Each chunk goes through the per-chunk retry policy.
        let total = up.total_bytes();
        let buffer_id = up.buffer_id().expect("buffer_id set above");
        let mut restart = false;
        while let Some(chunk) = up.next_chunk() {
            if sink.cancelled() {
                let mut g = sess.lock().await;
                let _ = drop_buffer(&mut g, sender, buffer_id).await;
                return Err(ClientError::Cancelled);
            }
            let req = WriteBufferRequest {
                buffer_id,
                offset: chunk.offset,
                data: chunk.data.to_vec(),
            };
            let chunk_len = chunk.data.len() as u32;
            let result = send_with_retry(&sess, sender, RequestBody::WriteBuffer(req), |r| {
                matches!(r, Response::WriteBuffer(_))
            })
            .await;
            match result {
                Ok(_) => {
                    up.ack_chunk(chunk_len);
                    sink.progress(up.uploaded_bytes(), total);
                }
                Err(ClientError::Application(ErrorCode::NotFound)) => {
                    eprintln!(
                        "[upload] WriteBuffer offset={} returned NotFound; restarting buffer",
                        chunk.offset
                    );
                    up.reset_to_scratch();
                    sink.progress(0, total);
                    restart = true;
                    break;
                }
                Err(e) => {
                    eprintln!(
                        "[upload] WriteBuffer chunk offset={}, len={chunk_len} failed: {e}",
                        chunk.offset
                    );
                    up.record_error(&e);
                    return Err(e);
                }
            }
        }
        if restart {
            continue;
        }

        if sink.cancelled() {
            let mut g = sess.lock().await;
            let _ = drop_buffer(&mut g, sender, buffer_id).await;
            return Err(ClientError::Cancelled);
        }

        eprintln!("[upload] SubmitBuffer");
        let submit = {
            let mut g = sess.lock().await;
            g.send_body(
                sender,
                RequestBody::SubmitBuffer(SubmitBufferRequest { buffer_id }),
            )
            .await
        };
        match submit {
            Ok(Response::SubmitBuffer(SubmitBufferResponse { inner })) => {
                let accepted = match up.kind() {
                    UploadKind::Voice { .. } => {
                        matches!(*inner, Response::SendVoiceMessage(_) | Response::Ok)
                    }
                    UploadKind::File { .. } => {
                        matches!(*inner, Response::SendFileMessage(_) | Response::Ok)
                    }
                };
                if accepted {
                    eprintln!("[upload] submit succeeded");
                    up.mark_submitted();
                    return Ok(());
                } else {
                    eprintln!("[upload] submit returned unexpected inner: {inner:?}");
                    let e = unexpected(*inner);
                    up.record_error(&e);
                    return Err(e);
                }
            }
            Ok(other) => {
                let e = unexpected(other);
                up.record_error(&e);
                return Err(e);
            }
            Err(ClientError::Application(ErrorCode::NotFound)) => {
                eprintln!("[upload] SubmitBuffer returned NotFound; restarting buffer");
                up.reset_to_scratch();
                sink.progress(0, total);
                continue;
            }
            Err(e) => {
                eprintln!("[upload] SubmitBuffer failed: {e}");
                up.record_error(&e);
                return Err(e);
            }
        }
    }
}

/// Re-locks the session for each attempt so other ops can interleave between
/// retries — same rationale as [`run_upload`].
async fn send_with_retry<S, F>(
    sess: &Arc<Mutex<Session>>,
    sender: &S,
    body: RequestBody,
    accept: F,
) -> Result<Response, ClientError>
where
    S: RequestSender,
    F: Fn(&Response) -> bool,
{
    let mut delay = Duration::from_millis(200);
    let mut attempt = 0u32;
    loop {
        let body_for_call = clone_body(&body);
        let result = {
            let mut g = sess.lock().await;
            g.send_body(sender, body_for_call).await
        };
        match result {
            Ok(resp) if accept(&resp) => return Ok(resp),
            Ok(resp) => return Err(unexpected(resp)),
            Err(e) if is_retryable(&e) && attempt < WRITE_RETRY_MAX => {
                eprintln!("[upload] retryable error on attempt {attempt}: {e}; sleeping {delay:?}");
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2);
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

fn clone_body(body: &RequestBody) -> RequestBody {
    // bincode round-trip avoids requiring Clone on the wire types.
    let bytes = bincode::encode_to_vec(body, config::standard()).expect("encode RequestBody");
    let (clone, _): (RequestBody, _) =
        bincode::decode_from_slice(&bytes, config::standard()).expect("decode RequestBody");
    clone
}

/// Tell the server to discard a buffer (cancel the upload). Always best-effort:
/// callers should propagate the underlying upload error if this fails.
pub async fn drop_buffer<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    buffer_id: BufferId,
) -> Result<(), ClientError> {
    let resp = sess
        .send_body(
            sender,
            RequestBody::DropBuffer(DropBufferRequest { buffer_id }),
        )
        .await?;
    match resp {
        Response::DropBuffer(_) | Response::Ok => Ok(()),
        Response::Error(ErrorCode::NotFound) => Ok(()), // already gone
        other => Err(unexpected(other)),
    }
}

/// Stream a media blob from the server and return the full bytes.
///
/// Takes `Arc<Mutex<Session>>` for the same reason as [`run_upload`]: each
/// `ReadMedia` round-trip locks briefly so other ops can interleave between
/// chunks.
pub async fn download_media<S: RequestSender>(
    sess: Arc<Mutex<Session>>,
    sender: &S,
    media_id: MediaId,
    expected_size: BufferSize,
    max_labels: usize,
    sink: &dyn ProgressSink,
) -> Result<Vec<u8>, ClientError> {
    let total = expected_size as usize;
    let session_id = sess.lock().await.id;
    let chunk = download_chunk_size_for(session_id, max_labels);
    eprintln!("[download] starting: total={total} bytes, chunk={chunk}");
    let mut got: Vec<u8> = Vec::with_capacity(total);
    sink.progress(0, expected_size);
    while got.len() < total {
        if sink.cancelled() {
            return Err(ClientError::Cancelled);
        }
        let want = (total - got.len()).min(chunk);
        let resp = send_with_retry(
            &sess,
            sender,
            RequestBody::ReadMedia(ReadMediaRequest {
                media_id,
                offset: got.len(),
                len: want,
            }),
            |r| matches!(r, Response::ReadMedia(_)),
        )
        .await
        .inspect_err(|e| eprintln!("[download] ReadMedia at offset={} failed: {e}", got.len()))?;
        let ReadMediaResponse { data } = match resp {
            Response::ReadMedia(r) => r,
            other => return Err(unexpected(other)),
        };
        if data.is_empty() {
            return Err(ClientError::Codec(
                "ReadMedia returned empty before reaching expected_size".into(),
            ));
        }
        got.extend_from_slice(&data);
        sink.progress(got.len() as u32, expected_size);
    }
    eprintln!("[download] complete: {} bytes", got.len());
    Ok(got)
}

/// Tell the server to delete the media blob — call after a successful download.
pub async fn drop_media<S: RequestSender>(
    sess: &mut Session,
    sender: &S,
    media_id: MediaId,
) -> Result<(), ClientError> {
    let resp = sess
        .send_body(
            sender,
            RequestBody::DropMedia(DropMediaRequest { media_id }),
        )
        .await?;
    match resp {
        Response::DropMedia(_) | Response::Ok => Ok(()),
        Response::Error(ErrorCode::NotFound) => Ok(()),
        other => Err(unexpected(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_chunk_size_fits_in_dns_budget() {
        // Sample of session ids that vary in varint encoding length.
        for sid in [
            1u64,
            100,
            65535,
            1_000_000,
            1_675_857_849_699_991_500,
            u64::MAX,
        ] {
            let chunk = upload_chunk_size_for(sid, 2);
            assert!(
                chunk >= UPLOAD_CHUNK_MIN,
                "chunk for session {sid} = {chunk} below floor"
            );
            // The chunk + worst-case overhead must produce a request that base36-encodes
            // within the configured 2-label budget.
            let probe = RequestBody::WriteBuffer(WriteBufferRequest {
                buffer_id: u64::MAX,
                offset: u32::MAX,
                data: vec![0u8; chunk],
            });
            let remaining = remaining_chars_for(&probe, sid, 2);
            assert!(
                remaining >= 0,
                "chunk={chunk} for session {sid} overflows DNS budget by {}",
                -remaining
            );
        }
    }

    #[test]
    fn download_chunk_size_fits_in_dns_budget() {
        for sid in [1u64, 65535, 1_000_000, u64::MAX] {
            let chunk = download_chunk_size_for(sid, 2);
            let probe = RequestBody::ReadMedia(ReadMediaRequest {
                media_id: u64::MAX,
                offset: usize::MAX,
                len: chunk,
            });
            assert!(remaining_chars_for(&probe, sid, 2) >= 0);
        }
    }
}
