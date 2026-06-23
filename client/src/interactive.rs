use std::error::Error;
use std::io::{self, Write};
use std::net::Ipv6Addr;

use shared::base36::base36_decode;
use shared::req_res::{
    GetChatRequest, GetContactsRequest, POW_BYTES, Request, RequestBody, Response,
    SendTextMessageRequest, SignInRequest, SignupRequest,
};

use crate::dns_parse::{decode_aaaa_records, qname_for_request};
use crate::session::Session;
use crate::transport::{DnsQueryType, RequestSender};
use crate::{
    ClientError, DEFAULT_MAX_LABELS, DnsFailure, describe_body, dig_command, nslookup_command,
};

pub struct ManualSender {
    pub domain: String,
    pub resolver: Option<String>,
    pub max_labels: usize,
    pub qtype: DnsQueryType,
}

impl ManualSender {
    pub fn new(
        domain: impl Into<String>,
        resolver: Option<String>,
        qtype: DnsQueryType,
    ) -> Self {
        Self {
            domain: domain.into(),
            resolver,
            max_labels: DEFAULT_MAX_LABELS,
            qtype,
        }
    }
}

impl RequestSender for ManualSender {
    async fn send(&self, request: &Request) -> Result<(Vec<u8>, String), ClientError> {
        let qname = qname_for_request(request, &self.domain, self.max_labels)?;
        let qtype_str = self.qtype.as_str();
        let (dig_cmd, nslookup_cmd) = match self.resolver.as_deref() {
            Some(r) => (
                dig_command(r, &qname, self.qtype),
                nslookup_command(r, &qname, self.qtype),
            ),
            None => (
                format!("dig {qtype_str} {qname} +short"),
                format!("nslookup -type={qtype_str} -timeout=4 -retry=4 {qname}"),
            ),
        };
        println!();
        println!(
            "Run one of these commands, then paste the {qtype_str} response below:"
        );
        println!();
        println!("  {dig_cmd}");
        println!();
        println!("  {nslookup_cmd}");
        println!();
        println!("Paste the response, then type END on its own line:");
        io::stdout().flush()?;

        let pasted = read_until_end()?;
        if pasted.trim().is_empty() {
            return Err(ClientError::Dns(DnsFailure::NoAnswer));
        }

        let bytes = match self.qtype {
            DnsQueryType::Txt => parse_pasted_txt(&pasted)?,
            DnsQueryType::Aaaa => parse_pasted_aaaa(&pasted)?,
        };
        Ok((bytes, qname))
    }
}

/// Read stdin lines until either EOF or a line consisting of `END` (after
/// trimming whitespace). The terminator itself is dropped from the result.
fn read_until_end() -> io::Result<String> {
    let mut buf = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = io::stdin().read_line(&mut line)?;
        if n == 0 || line.trim() == "END" {
            break;
        }
        buf.push_str(&line);
    }
    Ok(buf)
}

/// Pull a base36 TXT payload out of either bare `dig +short` output, a
/// quoted dig/nslookup answer, or full nslookup output. Prefers the content
/// inside the first pair of double quotes; falls back to alphanumeric chars
/// from the whole paste.
fn parse_pasted_txt(text: &str) -> Result<Vec<u8>, ClientError> {
    let candidate = text
        .find('"')
        .and_then(|start| {
            let rest = &text[start + 1..];
            rest.find('"').map(|end| &rest[..end])
        })
        .unwrap_or(text);
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if cleaned.is_empty() {
        return Err(ClientError::Dns(DnsFailure::NoAnswer));
    }
    base36_decode(&cleaned).map_err(|e| ClientError::Dns(DnsFailure::Base36(e.to_string())))
}

/// Pull AAAA octets out of pasted dig/nslookup output by parsing every
/// whitespace-separated token that looks like an IPv6 address.
fn parse_pasted_aaaa(text: &str) -> Result<Vec<u8>, ClientError> {
    let records: Vec<[u8; 16]> = text
        .split_whitespace()
        .filter_map(|t| t.parse::<Ipv6Addr>().ok())
        .map(|ip| ip.octets())
        .collect();
    if records.is_empty() {
        return Err(ClientError::Dns(DnsFailure::NoAnswer));
    }
    decode_aaaa_records(records).map_err(|e| match e {
        crate::dns_parse::ParseResponseError::NoAnswer => ClientError::Dns(DnsFailure::NoAnswer),
        crate::dns_parse::ParseResponseError::Malformed(err) => {
            ClientError::Dns(DnsFailure::Malformed(err.to_string()))
        }
        other => ClientError::Dns(DnsFailure::Malformed(other.to_string())),
    })
}

pub async fn run_interactive_loop(
    domain: &str,
    resolver: Option<&str>,
    qtype: DnsQueryType,
) -> Result<(), Box<dyn Error>> {
    let sender = ManualSender::new(domain, resolver.map(|s| s.to_string()), qtype);
    let mut session: Option<Session> = None;

    loop {
        println!();
        println!("================");
        match &session {
            None => println!("State: no session"),
            Some(s) => println!("State: session_id={}", s.id),
        }
        println!();
        if session.is_none() {
            println!("  [1] Handshake");
            println!("  [q] Quit");
        } else {
            println!("  [1] SignIn");
            println!("  [2] Signup");
            println!("  [3] SendTextMessage");
            println!("  [4] GetMessages");
            println!("  [5] GetContacts");
            println!("  [r] Reset (drop session)");
            println!("  [q] Quit");
        }
        print!("> ");
        io::stdout().flush()?;

        let mut choice = String::new();
        if io::stdin().read_line(&mut choice)? == 0 {
            return Ok(());
        }
        let choice = choice.trim();

        if choice == "q" || choice == "quit" {
            return Ok(());
        }

        if session.is_none() {
            match choice {
                "1" => match Session::handshake(&sender).await {
                    Ok(s) => {
                        println!("OK: session_id={}", s.id);
                        session = Some(s);
                    }
                    Err(e) => println!("error: {e}"),
                },
                _ => println!("unknown choice"),
            }
            continue;
        }

        if choice == "r" {
            println!("session dropped");
            session = None;
            continue;
        }

        let body = match choice {
            "1" => prompt_signin()?,
            "2" => prompt_signup()?,
            "3" => prompt_send_text()?,
            "4" => prompt_get_messages()?,
            "5" => prompt_get_contacts()?,
            _ => {
                println!("unknown choice");
                continue;
            }
        };

        println!("-> {}", describe_body(&body));
        let s = session.as_mut().expect("checked above");
        match s.send_body(&sender, body).await {
            Ok(resp) => println!("<- {}", describe_response(&resp)),
            Err(ClientError::Application(shared::req_res::ErrorCode::UnknownSession)) => {
                println!("error: session-lost (dropping session)");
                session = None;
            }
            Err(e) => println!("error: {e}"),
        }
    }
}

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}: ");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn prompt_signin() -> io::Result<RequestBody> {
    let username = prompt("username")?;
    let password = prompt("password")?;
    Ok(RequestBody::SignIn(SignInRequest { username, password }))
}

fn prompt_signup() -> io::Result<RequestBody> {
    let username = prompt("username")?;
    let password = prompt("password")?;
    let mut req = SignupRequest {
        username,
        password,
        pow_nonce: 0,
    };
    req.apply_pow(POW_BYTES);
    Ok(RequestBody::Signup(req))
}

fn prompt_send_text() -> io::Result<RequestBody> {
    let to = prompt("to")?;
    let content = prompt("content")?;
    Ok(RequestBody::SendTextMessage(SendTextMessageRequest {
        to,
        content,
    }))
}

fn prompt_get_messages() -> io::Result<RequestBody> {
    let from = prompt("from")?;
    Ok(RequestBody::GetMessages(GetChatRequest { from }))
}

fn prompt_get_contacts() -> io::Result<RequestBody> {
    let after = prompt("after (blank for none)")?;
    let after = if after.is_empty() { None } else { Some(after) };
    Ok(RequestBody::GetContacts(GetContactsRequest { after }))
}

fn describe_response(resp: &Response) -> String {
    match resp {
        Response::Ok => "Ok".to_string(),
        Response::Handshake(r) => format!("Handshake(session_id={})", r.session_id),
        Response::SignIn(_) => "SignIn".to_string(),
        Response::SignedUp(_) => "SignedUp".to_string(),
        Response::SendTextMessage(_) => "SendTextMessage".to_string(),
        Response::SendVoiceMessage(_) => "SendVoiceMessage".to_string(),
        Response::SendFileMessage(_) => "SendFileMessage".to_string(),
        Response::GetChatMessages(r) => format!(
            "GetChatMessages(messages={}, has_more={}, peer_last_seen={})",
            r.peer_messages.len(),
            r.has_more,
            r.peer_last_seen
        ),
        Response::CreateBuffer(r) => format!("CreateBuffer(buffer_id={})", r.buffer_id),
        Response::WriteBuffer(_) => "WriteBuffer".to_string(),
        Response::ReadBuffer(r) => format!("ReadBuffer(len={})", r.data.len()),
        Response::SubmitBuffer(_) => "SubmitBuffer".to_string(),
        Response::DropBuffer(_) => "DropBuffer".to_string(),
        Response::ReadMedia(r) => format!("ReadMedia(len={})", r.data.len()),
        Response::DropMedia(_) => "DropMedia".to_string(),
        Response::GetContacts(r) => format!(
            "GetContacts(contacts={}, cursor={:?})",
            r.contacts.len(),
            r.cursor
        ),
        Response::GetContacts2(r) => format!(
            "GetContacts2(contacts={}, has_more={}, new_message_bits={:?})",
            r.contacts.len(),
            r.has_more,
            r.new_message_bits
        ),
        Response::Error(code) => format!("Error({code:?})"),
    }
}
