//! RFC 7830 — The EDNS(0) Padding Option, with RFC 8467 §4.1's policy for
//! responses: a query that carried the option gets a response padded to a
//! multiple of 468 bytes (T-312); without it, nothing changes. Applied on
//! `DoH` and `DoT` only, never on port 53.

use dnsqb_service::{encode_padded, encode_wire_message, RESPONSE_PADDING_BLOCK};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::str::FromStr;

fn query(padding: Option<usize>, edns: bool) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(
        Name::from_str("example.com.").expect("valid name"),
        RecordType::A,
    ));
    if edns {
        let mut opt = Edns::new();
        if let Some(len) = padding {
            opt.options_mut().insert(EdnsOption::Unknown(
                u16::from(EdnsCode::Padding),
                vec![0; len],
            ));
        }
        message.set_edns(opt);
    }
    message
}

fn response_to(query: &Message, answers: usize) -> Message {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.message_type = MessageType::Response;
    response.add_queries(query.queries.clone());
    for octet in 0..answers {
        response.add_answer(Record::from_rdata(
            Name::from_str("example.com.").expect("valid name"),
            60,
            RData::A(A::new(192, 0, 2, u8::try_from(octet % 250).expect("small"))),
        ));
    }
    if query.edns.is_some() {
        response.set_edns(Edns::new());
    }
    response
}

#[test]
fn a_padded_query_gets_a_response_in_whole_468_byte_blocks() {
    // §3: a responder MUST pad when the query carried the option.
    for answers in [0, 1, 20, 40] {
        let query = query(Some(32), true);
        let response = response_to(&query, answers);
        let bytes = encode_padded(&query, &response).expect("encodes");
        assert_eq!(bytes.len() % RESPONSE_PADDING_BLOCK, 0, "{answers} answers");
        let decoded = Message::from_vec(&bytes).expect("decodes");
        assert_eq!(decoded.answers.len(), answers);
        let padding = decoded
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Padding).cloned());
        assert!(
            matches!(padding, Some(EdnsOption::Unknown(12, zeros)) if zeros.iter().all(|b| *b == 0)),
            "padding is zeros (§4)"
        );
    }
}

#[test]
fn without_the_option_or_without_opt_nothing_is_added() {
    for query in [query(None, true), query(None, false)] {
        let response = response_to(&query, 1);
        assert_eq!(
            encode_padded(&query, &response).expect("encodes"),
            encode_wire_message(&response).expect("encodes")
        );
    }
}

#[test]
fn a_response_without_opt_is_never_padded() {
    let query = query(Some(0), true);
    let mut response = response_to(&query, 1);
    response.edns = None;
    assert_eq!(
        encode_padded(&query, &response).expect("encodes"),
        encode_wire_message(&response).expect("encodes")
    );
}
