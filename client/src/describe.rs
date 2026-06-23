use shared::req_res::RequestBody;

pub fn describe_body(body: &RequestBody) -> String {
    match body {
        RequestBody::CreateBuffer(r) => format!("CreateBuffer(size={})", r.size),
        RequestBody::WriteBuffer(r) => format!("WriteBuffer(buffer_id={})", r.buffer_id),
        RequestBody::ReadBuffer(r) => format!("ReadBuffer(buffer_id={})", r.buffer_id),
        RequestBody::SubmitBuffer(r) => format!("SubmitBuffer(buffer_id={})", r.buffer_id),
        RequestBody::DropBuffer(r) => format!("DropBuffer(buffer_id={})", r.buffer_id),
        RequestBody::ReadMedia(r) => format!(
            "ReadMedia(media_id={} offset={} len={})",
            r.media_id, r.offset, r.len
        ),
        RequestBody::DropMedia(r) => format!("DropMedia(media_id={})", r.media_id),
        RequestBody::SignIn(_) => "SignIn".to_string(),
        RequestBody::Signup(_) => "Signup".to_string(),
        RequestBody::SendTextMessage(r) => {
            format!("SendTextMessage(len={})", r.content.len())
        }
        RequestBody::SendVoiceMessage(r) => format!(
            "SendVoiceMessage(bytes={} duration_ms={})",
            r.audio.len(),
            r.duration_ms
        ),
        RequestBody::SendFileMessage(r) => format!("SendFileMessage(bytes={})", r.data.len()),
        RequestBody::GetMessages(_) => "GetChat".to_string(),
        RequestBody::GetContacts(r) => format!("GetContacts(after={:?})", r.after),
        RequestBody::GetContacts2(r) => format!("GetContacts2(after={:?})", r.after),
    }
}

pub fn describe_handshake() -> &'static str {
    "Handshake"
}
