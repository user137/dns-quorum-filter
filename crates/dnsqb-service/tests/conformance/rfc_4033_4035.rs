//! RFC 4033-4035 — DNSSEC (Introduction, Resource Records, Protocol): if the
//! AD bit is passed to the client at all, it must reflect the upstream's
//! actual validation result, never fabricated or blindly cleared locally
//! (SPEC.md §3.4).

use dnsqb_service::{forward_response, restrict_service_records, ServiceRecordPolicy};
use hickory_proto::op::{Message, OpCode};

#[test]
fn forward_response_preserves_ad_bit_when_upstream_validated() {
    let query = Message::query();
    let mut upstream_response = Message::response(query.metadata.id, OpCode::Query);
    upstream_response.metadata.authentic_data = true;

    let response = forward_response(&query, &upstream_response);
    assert!(response.metadata.authentic_data);
}

#[test]
fn forward_response_preserves_cleared_ad_bit_when_upstream_did_not_validate() {
    let query = Message::query();
    let mut upstream_response = Message::response(query.metadata.id, OpCode::Query);
    upstream_response.metadata.authentic_data = false;

    let response = forward_response(&query, &upstream_response);
    assert!(!response.metadata.authentic_data);
}

#[test]
fn data_changed_locally_is_never_ad_and_loses_its_signatures() {
    // T-299: once a hint is removed the RRset is no longer what was signed;
    // AD=1 or the old RRSIG would vouch for data the upstream never sent.
    use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey, SvcParamValue, SVCB};
    use hickory_proto::rr::rdata::{A, NULL};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let mut response = Message::response(0, OpCode::Query);
    response.add_query(hickory_proto::op::Query::query(
        Name::root(),
        RecordType::SVCB,
    ));
    response.metadata.authentic_data = true;
    let hint = (
        SvcParamKey::Ipv4Hint,
        SvcParamValue::Ipv4Hint(IpHint(vec![A(std::net::Ipv4Addr::new(203, 0, 113, 7))])),
    );
    response.answers.push(Record::from_rdata(
        Name::root(),
        300,
        RData::SVCB(SVCB::new(1, Name::root(), vec![hint])),
    ));
    response.answers.push(Record::from_rdata(
        Name::root(),
        300,
        RData::Unknown {
            code: RecordType::RRSIG,
            rdata: NULL::with(vec![0; 4]),
        },
    ));
    let none = ServiceRecordPolicy {
        v4_hints: false,
        v6_hints: false,
        other_targets: false,
    };
    assert!(restrict_service_records(&mut response, none));
    assert!(!response.metadata.authentic_data);
    assert!(response
        .answers
        .iter()
        .all(|record| record.record_type() != RecordType::RRSIG));
}
