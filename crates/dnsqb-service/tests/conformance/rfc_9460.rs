//! RFC 9460 — Service Binding and Parameter Specification via the DNS (SVCB,
//! HTTPS RRs): these types bypass quorum entirely, proxied to a single
//! upstream, so ECH keys carried in the HTTPS RR aren't silently broken by
//! OR-logic across providers (SPEC.md §3, TASKS.md T-25). T-299: the
//! proxied answer keeps ECH and every other parameter; only `ipv4hint`/
//! `ipv6hint` go when no ALLOW verdict covers them, and a hint for a
//! TargetName other than the owner (§2.5) never survives.

use dnsqb_service::{requires_quorum, strip_address_hints};
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{EchConfigList, IpHint, SvcParamKey, SvcParamValue, SVCB};
use hickory_proto::rr::rdata::{A, HTTPS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::Ipv4Addr;
use std::str::FromStr;

fn https_with_hint(target: &str) -> Message {
    let mut message = Message::query();
    let svcb = SVCB::new(
        1,
        Name::from_str(target).expect("valid fixture name"),
        vec![
            (
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(203, 0, 113, 7))])),
            ),
            (
                SvcParamKey::EchConfigList,
                SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
            ),
        ],
    );
    message.answers.push(Record::from_rdata(
        Name::from_str("example.com.").expect("valid fixture name"),
        300,
        RData::HTTPS(HTTPS(svcb)),
    ));
    message
}

fn keys(message: &Message) -> Vec<SvcParamKey> {
    match &message.answers[0].data {
        RData::HTTPS(https) => https.0.svc_params.iter().map(|(key, _)| *key).collect(),
        other => panic!("HTTPS expected, got {other:?}"),
    }
}

#[test]
fn an_uncovered_hint_is_removed_and_ech_is_kept() {
    let mut message = https_with_hint(".");
    assert!(strip_address_hints(&mut message, false, false));
    assert_eq!(keys(&message), vec![SvcParamKey::EchConfigList]);
}

#[test]
fn a_hint_for_another_target_name_never_survives() {
    let mut message = https_with_hint("cdn.other.example.");
    assert!(strip_address_hints(&mut message, true, true));
    assert_eq!(keys(&message), vec![SvcParamKey::EchConfigList]);

    let mut own = https_with_hint(".");
    assert!(!strip_address_hints(&mut own, true, false));
    assert_eq!(
        keys(&own),
        vec![SvcParamKey::Ipv4Hint, SvcParamKey::EchConfigList]
    );
}

#[test]
fn https_records_bypass_quorum() {
    assert!(!requires_quorum(RecordType::HTTPS));
}

#[test]
fn svcb_records_bypass_quorum() {
    assert!(!requires_quorum(RecordType::SVCB));
}

#[test]
fn a_and_aaaa_records_require_quorum() {
    assert!(requires_quorum(RecordType::A));
    assert!(requires_quorum(RecordType::AAAA));
}
