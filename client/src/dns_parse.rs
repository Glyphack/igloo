use std::error::Error;
use std::fmt;

use bincode::config;
use hickory_proto::ProtoError;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

use shared::base36::{base36_decode, base36_encode};
use shared::req_res::Request;
use shared::{MAX_LABEL_LEN, MAX_QNAME_OCTETS, MAX_UDP_MSG};

#[derive(Debug)]
pub enum DnsError {
    /// Something we tried to put on the wire is bigger than the wire allows.
    TooLarge {
        what: &'static str,
        size: usize,
        max: usize,
    },
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::TooLarge { what, size, max } => {
                write!(f, "{what} too large: {size} bytes exceeds {max}-byte limit")
            }
        }
    }
}

impl Error for DnsError {}

/// Build the qname for a request: up to `max_labels` leading payload labels + the zone.
pub fn qname_for_request(
    request: &Request,
    zone: &str,
    max_labels: usize,
) -> Result<String, DnsError> {
    let encoded = base36_encode(&bincode::encode_to_vec(request, config::standard()).unwrap());
    let max_encoded = MAX_LABEL_LEN * max_labels;
    if encoded.len() > max_encoded {
        return Err(DnsError::TooLarge {
            what: "request payload",
            size: encoded.len(),
            max: max_encoded,
        });
    }
    for part in zone.split('.') {
        if part.len() > MAX_LABEL_LEN {
            return Err(DnsError::TooLarge {
                what: "zone label",
                size: part.len(),
                max: MAX_LABEL_LEN,
            });
        }
    }
    let mut parts: Vec<&str> = Vec::with_capacity(max_labels + 1);
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let take = rest.len().min(MAX_LABEL_LEN);
        let (head, tail) = rest.split_at(take);
        parts.push(head);
        rest = tail;
    }
    parts.push(zone);
    let qname = parts.join(".");
    // RFC 1035 caps the wire-encoded qname at 255 octets.
    // Wire size = sum of (1 + label.len()) for each label + 1 terminator.
    let wire_octets: usize = qname.split('.').map(|l| 1 + l.len()).sum::<usize>() + 1;
    if wire_octets > MAX_QNAME_OCTETS {
        return Err(DnsError::TooLarge {
            what: "qname",
            size: wire_octets,
            max: MAX_QNAME_OCTETS,
        });
    }
    Ok(qname)
}

#[derive(Debug)]
pub enum ParseResponseError {
    Malformed(ProtoError),
    Truncated,
    ServerError(u8),
    NoAnswer,
    Base36(String),
}

impl fmt::Display for ParseResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseResponseError::Malformed(e) => write!(f, "malformed DNS response: {e}"),
            ParseResponseError::Truncated => write!(f, "DNS response truncated (TC=1)"),
            ParseResponseError::ServerError(rcode) => {
                write!(f, "DNS server error rcode {rcode}")
            }
            ParseResponseError::NoAnswer => write!(f, "no answer in DNS response"),
            ParseResponseError::Base36(msg) => write!(f, "base36 decode: {msg}"),
        }
    }
}

impl Error for ParseResponseError {}

const AAAA_BYTES: usize = 16;
const AAAA_LENGTH_INDICATOR: usize = 2;

/// Decode a DNS response packet back into the encoded server payload.
///
/// Auto-detects whether the server replied with a TXT record (base36-encoded
/// wire bytes in one character-string) or a chain of AAAA records. Each AAAA
/// record holds 16 bytes laid out as: `[order, ..]`, where `order` is the
/// record's 0-based index. The order-0 record additionally carries a u16
/// big-endian length prefix at bytes 1..3; remaining bytes in every record
/// are raw payload. Records can arrive out of order — we sort by `order`.
pub fn parse_response(buf: &[u8]) -> Result<Vec<u8>, ParseResponseError> {
    let msg = Message::from_vec(buf).map_err(|e| ParseResponseError::Malformed(e.into()))?;
    if msg.metadata.truncation {
        return Err(ParseResponseError::Truncated);
    }
    let rcode: u16 = msg.metadata.response_code.into();
    if rcode != 0 {
        return Err(ParseResponseError::ServerError(rcode as u8));
    }

    for answer in &msg.answers {
        if let RData::TXT(txt) = &answer.data {
            let first = txt.txt_data.first().ok_or(ParseResponseError::NoAnswer)?;
            let s = std::str::from_utf8(first)
                .map_err(|e| ParseResponseError::Base36(e.to_string()))?;
            return base36_decode(s).map_err(|e| ParseResponseError::Base36(e.to_string()));
        }
    }

    let records: Vec<[u8; AAAA_BYTES]> = msg
        .answers
        .iter()
        .filter_map(|a| match &a.data {
            RData::AAAA(aaaa) => Some(aaaa.0.octets()),
            _ => None,
        })
        .collect();
    decode_aaaa_records(records)
}

/// Reassemble the encoded payload from a set of AAAA record octets. See
/// [`parse_response`] for the on-wire layout this expects.
pub fn decode_aaaa_records(
    mut records: Vec<[u8; AAAA_BYTES]>,
) -> Result<Vec<u8>, ParseResponseError> {
    if records.is_empty() {
        return Err(ParseResponseError::NoAnswer);
    }

    records.sort_by_key(|r| r[0]);
    for (i, r) in records.iter().enumerate() {
        if r[0] as usize != i {
            return Err(ParseResponseError::Malformed(ProtoError::from(
                "AAAA records have non-contiguous order bytes",
            )));
        }
    }

    let first = &records[0];
    let len = u16::from_be_bytes([first[1], first[2]]) as usize;

    let mut payload = Vec::with_capacity(len);
    payload.extend_from_slice(&first[1 + AAAA_LENGTH_INDICATOR..]);
    for r in &records[1..] {
        payload.extend_from_slice(&r[1..]);
    }

    if len > payload.len() {
        return Err(ParseResponseError::Malformed(ProtoError::from(
            "AAAA length prefix exceeds collected bytes",
        )));
    }
    payload.truncate(len);
    Ok(payload)
}

/// Build a DNS query packet for `request`, with the caller-chosen `qtype`.
pub fn build_query(
    request: &Request,
    zone: &str,
    max_labels: usize,
    qtype: RecordType,
) -> Result<Vec<u8>, DnsError> {
    let qname_str = qname_for_request(request, zone, max_labels)?;
    let fqdn = if qname_str.ends_with('.') {
        qname_str
    } else {
        format!("{qname_str}.")
    };
    let name = Name::from_ascii(&fqdn).expect("qname_for_request output parses as Name");

    let mut msg = Message::new(0x1234, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut q = Query::query(name, qtype);
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);

    let bytes = msg.to_vec().expect("hickory Message::to_vec");
    if bytes.len() > MAX_UDP_MSG {
        return Err(DnsError::TooLarge {
            what: "DNS query",
            size: bytes.len(),
            max: MAX_UDP_MSG,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};
    use shared::base36::base36_encode;
    use std::net::Ipv6Addr;

    const TTL: u32 = 300;

    fn fake_response() -> Message {
        let mut msg = Message::new(0x1234, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        let name = Name::from_ascii("a.example.com.").expect("name");
        msg.add_query(Query::query(name, RecordType::TXT));
        msg
    }

    fn make_txt_response(payload: &[u8]) -> Vec<u8> {
        let mut msg = fake_response();
        let name = msg.queries[0].name().clone();
        let encoded = base36_encode(payload);
        msg.add_answer(Record::from_rdata(
            name,
            TTL,
            RData::TXT(rdata::TXT::new(vec![encoded])),
        ));
        msg.to_vec().expect("encode TXT response")
    }

    fn make_aaaa_response(payload: &[u8]) -> Vec<u8> {
        let mut msg = fake_response();
        let name = msg.queries[0].name().clone();

        const USABLE_AAAA_BYTES: usize = AAAA_BYTES - 1;
        let len = u16::try_from(payload.len()).expect("fits in u16");
        let record_count = (payload.len() + AAAA_LENGTH_INDICATOR).div_ceil(USABLE_AAAA_BYTES);

        let mut input_cursor = 0;
        for order in 0..record_count {
            let mut record = [0u8; AAAA_BYTES];
            record[0] = order as u8;
            let mut pos = 1;
            if order == 0 {
                record[1..3].copy_from_slice(&len.to_be_bytes());
                pos = 3;
            }
            let take = (AAAA_BYTES - pos).min(payload.len() - input_cursor);
            record[pos..pos + take].copy_from_slice(&payload[input_cursor..input_cursor + take]);
            input_cursor += take;

            let ip = Ipv6Addr::from(record);
            msg.add_answer(Record::from_rdata(
                name.clone(),
                TTL,
                RData::AAAA(rdata::AAAA::from(ip)),
            ));
        }
        msg.to_vec().expect("encode AAAA response")
    }

    #[test]
    fn parse_txt_round_trip() {
        let payload = b"hello, world".to_vec();
        let wire = make_txt_response(&payload);
        let out = parse_response(&wire).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_aaaa_round_trip_aligned() {
        // 28 bytes: 13 in record 0 (after order + length) + 15 in record 1 = exactly 2 records.
        let payload: Vec<u8> = (0u8..28).collect();
        let wire = make_aaaa_response(&payload);
        let out = parse_response(&wire).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_aaaa_round_trip_unaligned() {
        // 7 bytes: fits inside a single AAAA record with trailing zero padding.
        let payload: Vec<u8> = vec![1, 2, 3, 4, 5, 6, 7];
        let wire = make_aaaa_response(&payload);
        let out = parse_response(&wire).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_aaaa_one_byte_payload() {
        let payload = vec![42u8];
        let wire = make_aaaa_response(&payload);
        let out = parse_response(&wire).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_aaaa_reorders_by_order_byte() {
        // 28-byte payload encodes to 2 records. Reverse them on the wire and
        // confirm parse_response still recovers the original payload.
        let payload: Vec<u8> = (0u8..28).collect();
        let wire = make_aaaa_response(&payload);
        let mut msg = Message::from_vec(&wire).expect("parse wire");
        msg.answers.reverse();
        let scrambled = msg.to_vec().expect("re-encode");
        let out = parse_response(&scrambled).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_aaaa_max_size_payload() {
        let payload: Vec<u8> = (0..150).map(|i| (i % 251) as u8).collect();
        let wire = make_aaaa_response(&payload);
        let out = parse_response(&wire).expect("parse");
        assert_eq!(out, payload);
    }

    #[test]
    fn parse_response_truncated_flag() {
        let mut msg = fake_response();
        msg.metadata.truncation = true;
        let wire = msg.to_vec().expect("encode");
        match parse_response(&wire) {
            Err(ParseResponseError::Truncated) => {}
            other => panic!("expected Truncated, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_non_zero_rcode() {
        let mut msg = fake_response();
        msg.metadata.response_code = ResponseCode::ServFail;
        let wire = msg.to_vec().expect("encode");
        match parse_response(&wire) {
            Err(ParseResponseError::ServerError(rc)) => {
                assert_eq!(rc, u16::from(ResponseCode::ServFail) as u8);
            }
            other => panic!("expected ServerError, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_no_answers() {
        let msg = fake_response();
        let wire = msg.to_vec().expect("encode");
        match parse_response(&wire) {
            Err(ParseResponseError::NoAnswer) => {}
            other => panic!("expected NoAnswer, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_malformed_bytes() {
        let garbage = vec![0xFFu8; 8];
        match parse_response(&garbage) {
            Err(ParseResponseError::Malformed(_)) => {}
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn build_query_round_trips_with_qtype() {
        let request = Request {
            session_id: 1,
            nonce: 0,
            payload: vec![0u8; 8],
        };
        for qtype in [RecordType::TXT, RecordType::AAAA] {
            let wire = build_query(&request, "example.com", 2, qtype).expect("build");
            let parsed = Message::from_vec(&wire).expect("parse");
            assert_eq!(parsed.queries.len(), 1);
            assert_eq!(parsed.queries[0].query_type(), qtype);
        }
    }

    /// Build a `Request` whose bincode encoding has a predictable size: the
    /// payload bytes dominate so we can target a specific base36 length.
    fn req_with_payload(len: usize) -> Request {
        Request {
            session_id: 1,
            nonce: 0,
            payload: vec![0u8; len],
        }
    }

    fn wire_octets(qname: &str) -> usize {
        qname.split('.').map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    #[test]
    fn qname_single_label_when_short_enough() {
        let req = req_with_payload(8);
        let qname = qname_for_request(&req, "example.com", 2).expect("encodes");
        // Splits on '.': one payload label + "example" + "com".
        assert_eq!(qname.split('.').count(), 3);
    }

    #[test]
    fn qname_two_labels_when_over_one_label_budget() {
        // Payload size chosen so base36 encoding exceeds 63 chars but fits in
        // 126. ~64 raw bytes encodes to ~100 base36 chars.
        let req = req_with_payload(64);
        let qname = qname_for_request(&req, "example.com", 2).expect("encodes");
        assert_eq!(qname.split('.').count(), 4);
        for label in qname.split('.') {
            assert!(label.len() <= MAX_LABEL_LEN, "label {label} too long");
        }
    }

    #[test]
    fn qname_rejects_when_exceeding_max_labels() {
        // ~120 raw bytes encodes to ~185 base36 chars — needs 3 labels.
        let req = req_with_payload(120);
        let err = qname_for_request(&req, "example.com", 2).expect_err("must fail");
        match err {
            DnsError::TooLarge { what, max, .. } => {
                assert_eq!(what, "request payload");
                assert_eq!(max, MAX_LABEL_LEN * 2);
            }
        }
    }

    #[test]
    fn qname_three_labels_fits_when_budget_allows() {
        let req = req_with_payload(120);
        let qname = qname_for_request(&req, "example.com", 3).expect("encodes with 3 labels");
        assert_eq!(qname.split('.').count(), 5);
        for label in qname.split('.') {
            assert!(label.len() <= MAX_LABEL_LEN);
        }
        assert!(
            wire_octets(&qname) <= MAX_QNAME_OCTETS,
            "qname wire size {} > {}",
            wire_octets(&qname),
            MAX_QNAME_OCTETS
        );
    }
}
