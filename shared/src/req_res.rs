use std::fmt;

use bincode::{Decode, Encode};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::{MediaId, UserName};

pub type Timestamp = u64;
pub type BufferId = u64;
pub type SessionId = u64;
pub type BufferSize = u32;

/// Per-buffer size cap.
pub const MAX_BUFFER_SIZE: BufferSize = 5 * 1024 * 1024;
/// Per-buffer size floor. Zero-byte buffers are rejected because they would never receive
/// any `WriteBuffer` and could not be `SubmitBuffer`'d.
pub const MIN_BUFFER_SIZE: BufferSize = 1;
/// Max payload bytes a client should attempt to upload. Minus some amount to account for decoding
/// overhead.
pub const FILE_UPLOAD_CAP: usize = MAX_BUFFER_SIZE as usize - 4096;

pub fn is_handshake(s: SessionId) -> bool {
    s == 0
}

pub fn handshake_session_id() -> SessionId {
    0
}

/// Client starts with sending session_id 0 to handshake with the server and after that sends the
/// session_id. The payload is one of the `RequestBody` variants.
#[derive(Serialize, Deserialize, Encode, Decode, Debug, Clone)]
pub struct Request {
    /// 0 = handshake (payload is the 32-byte Noise `e`).
    /// non-zero = transport message (payload is the AEAD ciphertext).
    pub session_id: SessionId,
    /// Server must use the nonce for decryption.
    pub nonce: u64,
    pub payload: Vec<u8>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub enum RequestBody {
    SignIn(SignInRequest),
    Signup(SignupRequest),
    SendTextMessage(SendTextMessageRequest),
    /// Use with `CreateBuffer`
    SendVoiceMessage(SendVoiceMessageRequest),
    /// Use with `CreateBuffer`.
    SendFileMessage(SendFileMessageRequest),
    GetMessages(GetChatRequest),
    /// Create a new buffered request to upload request into it.
    CreateBuffer(CreateBufferRequest),
    WriteBuffer(WriteBufferRequest),
    /// Is not used yet. Useful for sending responses in buffered way.
    ReadBuffer(ReadBufferRequest),
    /// Tell the server to decode the contents of an uploaded buffer as a
    /// `RequestBody` and dispatch it. The buffer is dropped after
    /// processing. This must be called when all chunks of the buffer are
    /// finished uploading. If called before finishing then the buffer is dropped and request
    /// parsing fails.
    ///
    /// Only the following request variants are accepted:
    /// - `SendTextMessage`
    /// - `SendVoiceMessage`
    /// - `SendFileMessage`
    /// - `GetMessages`
    ///   everything else is rejected with `InvalidArgument`
    SubmitBuffer(SubmitBufferRequest),
    /// Abort an in-progress buffered upload.
    DropBuffer(DropBufferRequest),
    /// Recipient-only chunked read of a stored media blob.
    ReadMedia(ReadMediaRequest),
    /// Recipient-only delete of a stored media blob. Called once the receiver has
    /// finished downloading.
    DropMedia(DropMediaRequest),
    /// List the calling user's contacts (peers they've ever sent to or received from).
    /// Paginated via `after` cursor; the response carries `cursor: Some(_)` when more
    /// pages remain.
    GetContacts(GetContactsRequest),
    /// Same as `GetContacts` but additionally returns a packed bitmap indicating
    /// which contacts in this page have unread messages waiting.
    GetContacts2(GetContactsRequest2),
}

/// On-wire envelope around an encrypted `Response`.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct EncryptedResponse {
    /// Client should use the nonce to before decryption.
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
}

/// Server sends response as encrypted text. Once decrypted is one of the following
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub enum Response {
    Ok,
    Handshake(HandshakeResponse),
    SignIn(SignInResponse),
    SignedUp(SignupResponse),
    SendTextMessage(SendMessageResponse),
    SendVoiceMessage(SendMessageResponse),
    SendFileMessage(SendMessageResponse),
    GetChatMessages(GetChatResponse),
    CreateBuffer(CreateBufferResponse),
    WriteBuffer(WriteBufferResponse),
    ReadBuffer(ReadBufferResponse),
    SubmitBuffer(SubmitBufferResponse),
    DropBuffer(DropBufferResponse),
    ReadMedia(ReadMediaResponse),
    DropMedia(DropMediaResponse),
    Error(ErrorCode),
    GetContacts(GetContactsResponse),
    GetContacts2(GetContactsResponse2),
}

impl fmt::Display for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Response::Ok => "Ok",
            Response::Handshake(_) => "Handshake",
            Response::SignIn(_) => "SignIn",
            Response::SignedUp(_) => "SignedUp",
            Response::SendTextMessage(_) => "SendTextMessage",
            Response::SendVoiceMessage(_) => "SendVoiceMessage",
            Response::SendFileMessage(_) => "SendFileMessage",
            Response::GetChatMessages(_) => "GetChatMessages",
            Response::CreateBuffer(_) => "CreateBuffer",
            Response::WriteBuffer(_) => "WriteBuffer",
            Response::ReadBuffer(_) => "ReadBuffer",
            Response::SubmitBuffer(_) => "SubmitBuffer",
            Response::DropBuffer(_) => "DropBuffer",
            Response::ReadMedia(_) => "ReadMedia",
            Response::DropMedia(_) => "DropMedia",
            Response::Error(_) => "Error",
            Response::GetContacts(_) => "GetContacts",
            Response::GetContacts2(_) => "GetContacts2",
        };
        f.write_str(name)
    }
}

/// Typed error returned inside an encrypted `Response::Error`.
#[derive(Serialize, Deserialize, Encode, Decode, Debug, Clone)]
pub enum ErrorCode {
    /// Client is not authenticated to do this action.
    Unauthenticated,
    /// Client does not have a valid handshake with the server. This error means client must retry
    /// handshake. This happens either when the handshake fails with server or server deletes the
    /// client session. Or There's really no handshake for the given session id.
    /// Encoded in plain text and returned to the client.
    UnknownSession,
    /// Client cannot sign up with this name.
    UsernameTaken,
    /// This user does not exist
    UserNotFound,
    // Buffers
    /// Buffer or media blob is unknown, already deleted, or the caller is not authorized to
    /// access it. We deliberately don't distinguish unauthorized access from missing resources
    /// so callers can't probe for ID existence; the server logs the unauthorized attempt
    /// internally.
    NotFound,
    BufferOutOfBounds,
    /// Server cannot accept another buffer right now client should retry later.
    BufferLimitReached,
    /// Request body could not be decoded, or decoded but failed validation
    InvalidArgument,
    /// Proof-of-work challenge attached to the request did not satisfy the server's difficulty.
    /// Client should re-mine with the agreed difficulty and retry.
    ChallengeFailed,
    /// Something in the server code went wrong that we cannot do anything about or client is doing
    /// something suspicious and it's not our client.
    Internal,
    BadCredentials,
    /// Signup username is 8 or more characters.
    UsernameTooLong,
    /// Signup username contains uppercase letters.
    UsernameHasUppercase,
    /// Signup username contains characters outside [a-z0-9_-].
    UsernameInvalidChars,
    /// Signup password is 5 or fewer characters.
    PasswordTooShort,
    /// Signup password has no uppercase ASCII letter.
    PasswordMissingUppercase,
    /// Signup password has no ASCII digit.
    PasswordMissingNumber,
    /// Signup password contains characters outside [A-Za-z0-9_-].
    PasswordInvalidChars,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Unauthenticated => "Unauthenticated",
            ErrorCode::UnknownSession => "UnknownSession",
            ErrorCode::UsernameTaken => "UsernameTaken",
            ErrorCode::UserNotFound => "UserNotFound",
            ErrorCode::NotFound => "NotFound",
            ErrorCode::BufferOutOfBounds => "BufferOutOfBounds",
            ErrorCode::BufferLimitReached => "BufferLimitReached",
            ErrorCode::InvalidArgument => "InvalidArgument",
            ErrorCode::ChallengeFailed => "ChallengeFailed",
            ErrorCode::Internal => "Internal",
            ErrorCode::BadCredentials => "BadCredentials",
            ErrorCode::UsernameTooLong => "UsernameTooLong",
            ErrorCode::UsernameHasUppercase => "UsernameHasUppercase",
            ErrorCode::UsernameInvalidChars => "UsernameInvalidChars",
            ErrorCode::PasswordTooShort => "PasswordTooShort",
            ErrorCode::PasswordMissingUppercase => "PasswordMissingUppercase",
            ErrorCode::PasswordMissingNumber => "PasswordMissingNumber",
            ErrorCode::PasswordInvalidChars => "PasswordInvalidChars",
        }
    }

    /// User-facing message for this error code. Call sites that surface a
    /// server-returned error to the UI should use this instead of writing
    /// per-call copy.
    pub fn to_user_display(&self) -> &'static str {
        match self {
            ErrorCode::Unauthenticated => "You are not signed in.",
            ErrorCode::UnknownSession => "Session expired. Please sign in again.",
            ErrorCode::UsernameTaken => "Username is already taken. Please choose another.",
            ErrorCode::UserNotFound => "User does not exist.",
            ErrorCode::NotFound => "Item not found or no longer available.",
            ErrorCode::BufferOutOfBounds => "Upload offset is out of range.",
            ErrorCode::BufferLimitReached => {
                "Server is busy with uploads. Please try again shortly."
            }
            ErrorCode::InvalidArgument => "Request was rejected as invalid.",
            ErrorCode::ChallengeFailed => {
                "Proof-of-work was rejected by the server. Please try again."
            }
            ErrorCode::Internal => "Server error. Please try again.",
            ErrorCode::BadCredentials => "Incorrect username or password.",
            ErrorCode::UsernameTooLong => "Username must be fewer than 8 characters.",
            ErrorCode::UsernameHasUppercase => "Username must not contain capital letters.",
            ErrorCode::UsernameInvalidChars => {
                "Username may only contain letters, numbers, underscore, or hyphen."
            }
            ErrorCode::PasswordTooShort => "Password must be more than 5 characters.",
            ErrorCode::PasswordMissingUppercase => {
                "Password must contain at least one capital letter."
            }
            ErrorCode::PasswordMissingNumber => "Password must contain at least one number.",
            ErrorCode::PasswordInvalidChars => {
                "Password may only contain letters, numbers, underscore, or hyphen."
            }
        }
    }
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct HandshakeResponse {
    pub session_id: SessionId,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SignInRequest {
    pub username: UserName,
    pub password: String,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SignupRequest {
    pub username: UserName,
    pub password: String,
    pub pow_nonce: u64,
}
pub const POW_BYTES: usize = 2;

impl SignupRequest {
    pub fn apply_pow(&mut self, num_zeros: usize) {
        let mut bts = self.username.as_bytes().to_vec();
        let pow_offset = bts.len();
        bts.extend_from_slice(&self.pow_nonce.to_be_bytes());
        while sha2::Sha256::digest(&bts)[0..num_zeros]
            .iter()
            .any(|f| *f != 0)
        {
            self.pow_nonce += 1;
            bts[pow_offset..].copy_from_slice(&self.pow_nonce.to_be_bytes());
        }
    }
    pub fn check_pow(&self, num_zeros: usize) -> bool {
        let mut bts = self.username.as_bytes().to_vec();
        bts.extend_from_slice(&self.pow_nonce.to_be_bytes());
        sha2::Sha256::digest(&bts)[0..num_zeros]
            .iter()
            .all(|f| *f == 0)
    }

    /// Validate username/password against signup rules. Returns the specific
    /// `ErrorCode` for the first failing rule. Must be called before any
    /// normalization (e.g. lowercasing) so case-sensitive checks are accurate.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.username.chars().count() >= 8 {
            return Err(ErrorCode::UsernameTooLong);
        }
        if self.username.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(ErrorCode::UsernameHasUppercase);
        }
        if !self.username.chars().all(is_valid_credential_char) {
            return Err(ErrorCode::UsernameInvalidChars);
        }
        if self.password.chars().count() <= 5 {
            return Err(ErrorCode::PasswordTooShort);
        }
        if !self.password.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(ErrorCode::PasswordMissingUppercase);
        }
        if !self.password.chars().any(|c| c.is_ascii_digit()) {
            return Err(ErrorCode::PasswordMissingNumber);
        }
        if !self.password.chars().all(is_valid_credential_char) {
            return Err(ErrorCode::PasswordInvalidChars);
        }
        Ok(())
    }
}

fn is_valid_credential_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SignInResponse {}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SignupResponse {}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SendTextMessageRequest {
    pub to: UserName,
    pub content: String,
}

/// Voice clip + duration. Encoded inside a `SubmitBuffer` payload because the
/// audio bytes won't fit in a single DNS query.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SendVoiceMessageRequest {
    pub to: UserName,
    pub audio: Vec<u8>,
    pub duration_ms: u32,
}

/// Arbitrary file with its filename. Encoded inside a `SubmitBuffer` payload.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SendFileMessageRequest {
    pub to: UserName,
    pub filename: String,
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SendMessageResponse {}

/// Server tracks what messages are read. Read means that client fetched that message.
/// When the client wants to get messages for a chat it sends this request and it would start
/// fetching the latest messages until there are no more messages to be fetched(indicated by the
/// response.
/// If the client starts again and sends this message the read messages are not sent back.
///
/// Client behavior: whenever the selected chat changes, the client enters an initial-load phase.
/// It calls this request in a loop until `GetChatResponse::has_more` is false, showing a loading
/// spinner during this phase. Once the initial load completes, the client switches to normal
/// polling (every few seconds). If the user switches to a different chat mid-load, the in-progress
/// loop is cancelled and a new initial load begins for the newly selected chat.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetChatRequest {
    pub from: UserName,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetChatResponse {
    pub peer_messages: Vec<Envelope>,
    /// If there are more unread messages client has to make the call again.
    pub has_more: bool,
    pub peer_last_seen: u8,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug, Clone)]
pub enum Envelope {
    Text {
        content: String,
        ts: Timestamp,
    },
    Voice {
        media_id: MediaId,
        duration_ms: u32,
        size: BufferSize,
        ts: Timestamp,
    },
    File {
        media_id: MediaId,
        filename: String,
        size: BufferSize,
        ts: Timestamp,
    },
}

impl Envelope {
    pub fn ts(&self) -> Timestamp {
        match self {
            Envelope::Text { ts, .. } | Envelope::Voice { ts, .. } | Envelope::File { ts, .. } => {
                *ts
            }
        }
    }
}

/// Buffer request is a large payload the client can send. It can contain any requests from the
/// list. The client initiates the send and we allocate the buffer for the client and return an id.
/// If the server cannot handle the upload (e.g. too many people are uploading) we return an error
/// and tell the client to try again.
/// Once client gets a buffer id it can start sending the request, the content of the file is
/// similar to any other request. It's the final payload. So client prepares the full request an
/// then chunks the request into some size. The size is configurable by the client so if the upload
/// with some chunk size fails the client can use another chunk size. Client must make
/// sure each send receives an empty response from the server If not received it can send back that
/// chunk to the server again.
///
/// After every minute if a buffer was inactive it would be deleted.
///
/// I think in 10 minutes dns can move around 2Mb of data.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct CreateBufferRequest {
    pub size: BufferSize,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct CreateBufferResponse {
    pub buffer_id: BufferId,
}

/// For each write buffer request client must send the data and what part of offset is this.
///
/// If client tries to write to a buffer that does not exist they would receive buffer does not
/// exist it gets `NotFound` response.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct WriteBufferRequest {
    pub buffer_id: BufferId,
    pub offset: BufferSize,
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct WriteBufferResponse {}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct ReadBufferRequest {
    pub buffer_id: BufferId,
    pub offset: BufferSize,
    pub len: BufferSize,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct ReadBufferResponse {
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SubmitBufferRequest {
    pub buffer_id: BufferId,
}

// TODO: We probably don't need this.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct SubmitBufferResponse {
    pub inner: Box<Response>,
}

/// Cancel an in-progress upload. See `RequestBody::DropBuffer` for semantics.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct DropBufferRequest {
    pub buffer_id: BufferId,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct DropBufferResponse {}

/// Recipient-only chunked read of a stored media blob. The receiver issues this
/// repeatedly until they've covered the size advertised by the `Envelope`, then
/// calls `DropMedia` to release the bytes on the server.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct ReadMediaRequest {
    pub media_id: MediaId,
    pub offset: usize,
    pub len: usize,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct ReadMediaResponse {
    pub data: Vec<u8>,
}

/// Recipient-only delete of a media blob. The server unlinks the file and removes
/// its registry entry; subsequent `ReadMedia`/`DropMedia` calls return `NotFound`.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct DropMediaRequest {
    pub media_id: MediaId,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct DropMediaResponse {}

/// List the calling user's contacts. Paginates via `after`: pass back the
/// previous response's `cursor`. `cursor == None` means the page exhausted the
/// remaining contacts.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetContactsRequest {
    pub after: Option<UserName>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetContactsResponse {
    pub contacts: Vec<UserName>,
    /// Last username included on this page when more remain; `None` when the
    /// caller has read everything.
    pub cursor: Option<UserName>,
}

/// Newer version
/// TODO: Delete the old version once everyone migrated.
#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetContactsRequest2 {
    pub after: Option<UserName>,
}

#[derive(Serialize, Deserialize, Encode, Decode, Debug)]
pub struct GetContactsResponse2 {
    pub contacts: Vec<UserName>,
    /// Caller must call with last received username as cursor
    pub has_more: bool,
    /// a bit flag that indicates if any of the contacts has a new message e.g. 010 means second
    /// contact has new messages.
    pub new_message_bits: Vec<u8>,
}
