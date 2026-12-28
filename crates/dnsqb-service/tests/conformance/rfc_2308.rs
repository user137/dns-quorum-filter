//! RFC 2308 — Negative Caching of DNS Queries (DNS NCACHE): negative-caching
//! TTL comes from the zone's SOA MINIMUM field, not an arbitrary constant
//! (SPEC.md §3.1, §4.1, TASKS.md T-35).

use dnsqb_service::{build_block_response, negative_cache_ttl, BLOCK_WIRE_TTL};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::Name;
use hickory_proto::rr::{RData, RecordType};
use std::str::FromStr;

fn soa(minimum: u32) -> SOA {
    let mname = Name::from_str("ns1.example.com.").expect("valid fixture name");
    let rname = Name::from_str("hostmaster.example.com.").expect("valid fixture name");
    SOA::new(mname, rname, 2026082501, 7200, 3600, 1_209_600, minimum)
}

#[test]
fn negative_ttl_comes_from_soa_minimum() {
    assert_eq!(negative_cache_ttl(&soa(300)), 300);
}

#[test]
fn negative_ttl_is_not_a_fixed_constant() {
    assert_ne!(negative_cache_ttl(&soa(60)), negative_cache_ttl(&soa(600)));
}

#[test]
fn a_blocked_names_nodata_carries_an_soa_whose_ttl_and_minimum_agree() {
    // T-299, §2.2: a NODATA without an SOA is not negatively cacheable; §5:
    // the negative TTL is min(SOA TTL, MINIMUM), so both say the same.
    let mut query = Message::query();
    let mut question = Query::new();
    question.set_name(Name::from_str("blocked.example.").expect("valid fixture name"));
    question.set_query_type(RecordType::MX);
    query.add_query(question);
    let response = build_block_response(&query, 86_400);
    assert!(response.answers.is_empty());
    let soa = response.authorities.first().expect("an SOA in authority");
    assert_eq!(soa.ttl, BLOCK_WIRE_TTL);
    assert!(matches!(&soa.data, RData::SOA(data) if data.minimum == BLOCK_WIRE_TTL));
}
