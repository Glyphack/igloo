//! Disguise layer: synthesize plausible authoritative-server responses for
//! probes against our zone so the chat-DNS protocol stays hidden behind
//! normal-looking DNS behavior.

use std::hash::Hasher;
use std::net::{Ipv4Addr, Ipv6Addr};

use rand::RngCore;

use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, MX, NS, SOA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use shared::base36::base36_decode;
use shared::req_res::Request;

use crate::DECODER_LIMIT;

const MIN_UDP_BUDGET: u16 = 512;

const SYNTH_TTL: u32 = 3600;

#[derive(Debug)]
pub enum Classify {
    App(Request),
    Synth(Message),
}

pub struct Disguise {
    zone: Name,
    salt: [u8; 16],
}

impl Disguise {
    pub fn new(zone: Name) -> Self {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        Self { zone, salt }
    }

    fn hash(&self, name: &Name) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        h.write(&self.salt);
        for label in name.iter() {
            for &b in label {
                h.write_u8(b.to_ascii_lowercase());
            }
            h.write_u8(0);
        }
        h.finish()
    }

    fn under(&self, prefix: &str) -> Name {
        Name::from_ascii(format!("{prefix}.{}", self.zone.to_ascii())).expect("valid synth name")
    }

    fn soa_record(&self) -> Record {
        // Serial: a YYYYMMDDNN-shaped 32-bit value derived from the per-process salt.
        let serial = 2_026_000_000u32.wrapping_add((self.hash(&self.zone) as u32) & 0x00FF_FFFF);
        let soa = SOA::new(
            self.under("ns1"),
            self.under("hostmaster"),
            serial,
            3600,
            600,
            604_800,
            300,
        );
        Record::from_rdata(self.zone.clone(), SYNTH_TTL, RData::SOA(soa))
    }

    pub fn classify(&self, req: &Message) -> Classify {
        if req.metadata.op_code != OpCode::Query {
            return Classify::Synth(self.synth(req, |resp| {
                resp.metadata.response_code = ResponseCode::NotImp;
            }));
        }
        let Some(q) = req.queries.first() else {
            return Classify::Synth(self.synth(req, |resp| {
                resp.metadata.response_code = ResponseCode::FormErr;
            }));
        };
        if q.query_class() != DNSClass::IN
            || matches!(q.query_type(), RecordType::AXFR | RecordType::IXFR)
            || !self.zone.zone_of(q.name())
        {
            return Classify::Synth(self.synth(req, |resp| {
                resp.metadata.response_code = ResponseCode::Refused;
            }));
        }

        let qname = q.name();
        let qtype = q.query_type();
        let zone_labels = self.zone.num_labels() as usize;
        let total = qname.num_labels() as usize;
        if total <= zone_labels {
            return Classify::Synth(self.synth(req, |resp| {
                resp.metadata.authoritative = true;
                resp.metadata.response_code = ResponseCode::NoError;
                self.populate_apex(resp, qname, qtype);
            }));
        }

        let prefix_count = total - zone_labels;

        if let Some(request) = decode_app_request(qname, prefix_count) {
            return Classify::App(request);
        }
        Classify::Synth(self.in_zone_no_match(req))
    }

    /// Build the boilerplate of a response (header echo, query mirror, EDNS),
    /// letting `fill` set the rcode and any answer/authority records.
    fn synth(&self, req: &Message, fill: impl FnOnce(&mut Message)) -> Message {
        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = false;
        if let Some(q) = req.queries.first() {
            resp.add_query(q.clone());
        }
        fill(&mut resp);
        apply_edns(req, &mut resp);
        resp
    }

    fn in_zone_no_match(&self, req: &Message) -> Message {
        self.synth(req, |resp| {
            resp.metadata.authoritative = true;
            resp.metadata.response_code = ResponseCode::NoError;
            let Some(q) = req.queries.first() else {
                resp.add_authority(self.soa_record());
                return;
            };
            match q.query_type() {
                RecordType::A => {
                    resp.add_answer(self.synth_a(q.name()));
                }
                RecordType::AAAA => {
                    resp.add_answer(self.synth_aaaa(q.name()));
                }
                RecordType::TXT => {
                    resp.add_answer(self.synth_txt(q.name()));
                }
                _ => {
                    // NODATA: name effectively exists (we're returning A for it),
                    // so other qtypes get NoError with SOA in authority.
                    resp.add_authority(self.soa_record());
                }
            }
        })
    }

    fn synth_a(&self, qname: &Name) -> Record {
        let h = self.hash(qname);
        let ip = Ipv4Addr::new(192, 0, 2, h as u8);
        Record::from_rdata(qname.clone(), SYNTH_TTL, RData::A(A::from(ip)))
    }

    fn synth_txt(&self, qname: &Name) -> Record {
        let txt = format!("{:016x}", self.hash(qname));
        Record::from_rdata(qname.clone(), SYNTH_TTL, RData::TXT(TXT::new(vec![txt])))
    }

    fn synth_aaaa(&self, qname: &Name) -> Record {
        let h = self.hash(qname);
        let segs = [
            0x2001u16,
            0x0db8,
            ((h >> 48) & 0xFFFF) as u16,
            ((h >> 32) & 0xFFFF) as u16,
            ((h >> 16) & 0xFFFF) as u16,
            (h & 0xFFFF) as u16,
            ((h.wrapping_mul(0x9E37_79B1) >> 32) & 0xFFFF) as u16,
            ((h.wrapping_mul(0x9E37_79B1)) & 0xFFFF) as u16,
        ];
        let ip = Ipv6Addr::new(
            segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7],
        );
        Record::from_rdata(qname.clone(), SYNTH_TTL, RData::AAAA(AAAA::from(ip)))
    }

    fn populate_apex(&self, resp: &mut Message, qname: &Name, qtype: RecordType) {
        match qtype {
            RecordType::SOA => {
                resp.add_answer(self.soa_record());
            }
            RecordType::NS => {
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::NS(NS(self.under("ns1"))),
                ));
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::NS(NS(self.under("ns2"))),
                ));
            }
            RecordType::A => {
                resp.add_answer(self.synth_a(qname));
            }
            RecordType::AAAA => {
                resp.add_answer(self.synth_aaaa(qname));
            }
            RecordType::MX => {
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::MX(MX::new(10, self.under("mail"))),
                ));
            }
            RecordType::TXT => {
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::TXT(TXT::new(vec!["v=spf1 -all".to_string()])),
                ));
            }
            RecordType::CNAME | RecordType::PTR => {
                // NODATA: empty answer + SOA in authority.
                resp.add_authority(self.soa_record());
            }
            RecordType::ANY => {
                // RFC 8482 minimal-ANY: SOA + NS only.
                resp.add_answer(self.soa_record());
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::NS(NS(self.under("ns1"))),
                ));
                resp.add_answer(Record::from_rdata(
                    self.zone.clone(),
                    SYNTH_TTL,
                    RData::NS(NS(self.under("ns2"))),
                ));
            }
            _ => {
                // NODATA for any other in-zone qtype.
                resp.add_authority(self.soa_record());
            }
        }
    }
}

/// Try to recover an app `Request` from the leading prefix labels above the
/// zone. Any failure (non-utf8 label, base36 reject, bincode reject) means the
/// query is in-zone but not on our protocol.
fn decode_app_request(qname: &Name, prefix_count: usize) -> Option<Request> {
    let mut encoded = String::with_capacity(prefix_count * 63);
    for label in qname.iter().take(prefix_count) {
        encoded.push_str(std::str::from_utf8(label).ok()?);
    }
    let decoded = base36_decode(&encoded).ok()?;
    let cfg = bincode::config::standard().with_limit::<DECODER_LIMIT>();
    let (request, _) = bincode::decode_from_slice::<Request, _>(&decoded, cfg).ok()?;
    Some(request)
}

/// Mirror EDNS handling: echo OPT if the request had one, BADVERS for unsupported
/// EDNS versions, no OPT in the response if the request didn't carry one.
fn apply_edns(req: &Message, resp: &mut Message) {
    let Some(req_edns) = req.edns.as_ref() else {
        resp.edns = None;
        return;
    };

    let mut edns = Edns::new();
    edns.set_version(0);
    let bufsize = req_edns.max_payload().max(MIN_UDP_BUDGET);
    edns.set_max_payload(bufsize);
    edns.set_dnssec_ok(false);

    if req_edns.version() > 0 {
        // EDNS version we don't speak → BADVERS. Per RFC 6891, lower 4 bits of
        // RCODE stay 0; the extended code lives in the OPT TTL.
        edns.set_rcode_high(((u16::from(ResponseCode::BADVERS)) >> 4) as u8);
        resp.metadata.response_code = ResponseCode::BADVERS;
        resp.answers.clear();
        resp.authorities.clear();
        resp.additionals.clear();
    }

    resp.set_edns(edns);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, Query};

    const ZONE: &str = "example.com";

    fn test_zone() -> Name {
        Name::from_ascii(format!("{ZONE}.")).expect("parse zone")
    }

    fn test_disguise() -> Disguise {
        Disguise::new(test_zone())
    }

    /// Mirror the recv-loop synth path: classify (which builds the synth
    /// response) → encode → re-decode for assertions.
    fn synth_roundtrip(req_bytes: &[u8]) -> Message {
        let disguise = test_disguise();
        let req = Message::from_vec(req_bytes).expect("parse request");
        let resp = match disguise.classify(&req) {
            Classify::Synth(r) => r,
            Classify::App(_) => panic!("test query unexpectedly classified as App"),
        };
        let bytes = resp.to_vec().expect("encode response");
        Message::from_vec(&bytes).expect("parse response")
    }

    fn build_query_bytes(name: &str, qtype: RecordType, qclass: DNSClass) -> Vec<u8> {
        let mut req = Message::new(0x1234, MessageType::Query, OpCode::Query);
        let mut q = Query::query(Name::from_ascii(name).expect("name"), qtype);
        q.set_query_class(qclass);
        req.add_query(q);
        req.metadata.recursion_desired = true;
        req.to_vec().expect("encode query")
    }

    fn build_query_with_opcode(name: &str, opcode: OpCode) -> Vec<u8> {
        let mut req = Message::new(0x1234, MessageType::Query, opcode);
        let q = Query::query(Name::from_ascii(name).expect("name"), RecordType::SOA);
        req.add_query(q);
        req.to_vec().expect("encode query")
    }

    fn build_query_with_edns(
        name: &str,
        qtype: RecordType,
        edns_version: u8,
        max_payload: u16,
    ) -> Vec<u8> {
        let mut req = Message::new(0x1234, MessageType::Query, OpCode::Query);
        let q = Query::query(Name::from_ascii(name).expect("name"), qtype);
        req.add_query(q);
        let mut e = Edns::new();
        e.set_version(edns_version);
        e.set_max_payload(max_payload);
        req.set_edns(e);
        req.to_vec().expect("encode query")
    }

    #[test]
    fn test_out_of_zone_returns_refused() {
        let bytes = build_query_bytes("notmine.com.", RecordType::SOA, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
        assert!(!resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 0);
    }

    #[test]
    fn test_in_zone_soa_returns_aa_soa() {
        let bytes = build_query_bytes("example.com.", RecordType::SOA, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 1);
        assert!(matches!(resp.answers[0].data, RData::SOA(_)));
    }

    #[test]
    fn test_in_zone_ns_returns_two_ns() {
        let bytes = build_query_bytes("example.com.", RecordType::NS, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 2);
        for a in &resp.answers {
            assert!(matches!(a.data, RData::NS(_)));
        }
    }

    #[test]
    fn test_in_zone_a_returns_test_net_address() {
        let bytes = build_query_bytes("example.com.", RecordType::A, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 1);
        let RData::A(a) = &resp.answers[0].data else {
            panic!("expected A rdata");
        };
        let octets = a.0.octets();
        assert_eq!(
            &octets[..3],
            &[192, 0, 2],
            "must be in TEST-NET-1: {octets:?}"
        );
    }

    #[test]
    fn test_in_zone_aaaa_returns_documentation_prefix() {
        let bytes = build_query_bytes("example.com.", RecordType::AAAA, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 1);
        let RData::AAAA(aaaa) = &resp.answers[0].data else {
            panic!("expected AAAA rdata");
        };
        let segs = aaaa.0.segments();
        assert_eq!(segs[0], 0x2001);
        assert_eq!(segs[1], 0x0db8);
    }

    #[test]
    fn test_in_zone_unknown_qtype_is_nodata() {
        let bytes = build_query_bytes("example.com.", RecordType::Unknown(99), DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 0);
        assert_eq!(resp.authorities.len(), 1);
        assert!(matches!(resp.authorities[0].data, RData::SOA(_)));
    }

    #[test]
    fn test_in_zone_any_returns_minimal_any() {
        let bytes = build_query_bytes("example.com.", RecordType::ANY, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.answers.len(), 3);
        assert!(matches!(resp.answers[0].data, RData::SOA(_)));
        assert!(matches!(resp.answers[1].data, RData::NS(_)));
        assert!(matches!(resp.answers[2].data, RData::NS(_)));
    }

    #[test]
    fn test_chaos_class_version_bind_returns_refused() {
        let bytes = build_query_bytes("version.bind.", RecordType::TXT, DNSClass::CH);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
        assert_eq!(resp.answers.len(), 0);
    }

    #[test]
    fn test_axfr_returns_refused() {
        let bytes = build_query_bytes("example.com.", RecordType::AXFR, DNSClass::IN);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
    }

    #[test]
    fn test_opcode_notify_returns_notimp() {
        let bytes = build_query_with_opcode("example.com.", OpCode::Notify);
        let resp = synth_roundtrip(&bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NotImp);
    }

    #[test]
    fn test_edns_present_is_echoed() {
        let bytes = build_query_with_edns("example.com.", RecordType::SOA, 0, 4096);
        let resp = synth_roundtrip(&bytes);
        let edns = resp.edns.as_ref().expect("response should have EDNS");
        assert_eq!(edns.version(), 0);
        assert!(edns.max_payload() >= MIN_UDP_BUDGET);
    }

    #[test]
    fn test_edns_bad_version_returns_badvers() {
        let bytes = build_query_with_edns("example.com.", RecordType::SOA, 1, 4096);
        let resp = synth_roundtrip(&bytes);
        // BADVERS and BADSIG share rcode 16 in hickory's enum; on the wire
        // they're indistinguishable. Compare the numeric value.
        assert_eq!(u16::from(resp.metadata.response_code), 16);
        assert_eq!(resp.answers.len(), 0);
    }

    #[test]
    fn decode_app_request_roundtrips_three_label_payload() {
        // ~95-byte payload + worst-case u64 varints lands between 127 and 189
        // base36 chars — needs 3 labels. Confirms the server already handles
        // N>2 labels without changes.
        let original = Request {
            session_id: 0xabcd_ef01_2345_6789,
            nonce: 42,
            payload: (0u8..95).collect(),
        };
        let qname_str =
            client::qname_for_request(&original, ZONE, 3).expect("encode with 3 labels");
        let qname = Name::from_ascii(&qname_str).expect("parse qname");
        let prefix_count = qname.num_labels() as usize - test_zone().num_labels() as usize;
        assert_eq!(prefix_count, 3, "expected exactly 3 payload labels");
        let decoded = decode_app_request(&qname, prefix_count).expect("decode");
        assert_eq!(decoded.session_id, original.session_id);
        assert_eq!(decoded.nonce, original.nonce);
        assert_eq!(decoded.payload, original.payload);
    }
}
