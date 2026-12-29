//! RFC 9460 — Service Binding and Parameter Specification via the DNS (SVCB,
//! HTTPS RRs): these types bypass quorum entirely, proxied to a single
//! upstream, so ECH keys carried in the HTTPS RR aren't silently broken by
//! OR-logic across providers (SPEC.md §3, TASKS.md T-25). T-299: the
//! proxied answer keeps ECH and every other parameter; only `ipv4hint`/
//! `ipv6hint` go when no ALLOW verdict covers them, and a hint for a
//! TargetName other than the owner (§2.5) never survives.

use dnsqb_service::{requires_quorum, restrict_service_records, ServiceRecordPolicy};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::svcb::{EchConfigList, IpHint, SvcParamKey, SvcParamValue, SVCB};
use hickory_proto::rr::rdata::{A, HTTPS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::Ipv4Addr;
use std::str::FromStr;

fn https_with_hint(target: &str) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(
        Name::from_str("example.com.").expect("valid fixture name"),
        RecordType::HTTPS,
    ));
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

fn policy(v4_hints: bool, v6_hints: bool, other_targets: bool) -> ServiceRecordPolicy {
    ServiceRecordPolicy {
        v4_hints,
        v6_hints,
        other_targets,
    }
}

#[test]
fn an_uncovered_hint_is_removed_and_ech_is_kept() {
    let mut message = https_with_hint(".");
    assert!(restrict_service_records(
        &mut message,
        policy(false, false, false)
    ));
    assert_eq!(keys(&message), vec![SvcParamKey::EchConfigList]);
}

#[test]
fn a_hint_for_another_target_name_never_survives() {
    // §2.5: the hints describe TargetName, which no verdict here covered.
    let mut message = https_with_hint("cdn.other.example.");
    assert!(restrict_service_records(
        &mut message,
        policy(true, true, true)
    ));
    assert_eq!(keys(&message), vec![SvcParamKey::EchConfigList]);

    let mut own = https_with_hint(".");
    assert!(!restrict_service_records(
        &mut own,
        policy(true, false, true)
    ));
    assert_eq!(
        keys(&own),
        vec![SvcParamKey::Ipv4Hint, SvcParamKey::EchConfigList]
    );
}

#[test]
fn a_dot_target_behind_a_cname_is_another_name() {
    // §2.5.1: TargetName "." means the record's owner. Reached through a
    // CNAME, that owner is not the name the verdicts here are about.
    let mut message = https_with_hint(".");
    message.queries[0] = Query::query(
        Name::from_str("blocked.example.").expect("valid fixture name"),
        RecordType::HTTPS,
    );
    assert!(restrict_service_records(
        &mut message,
        policy(true, true, false)
    ));
    assert!(message.answers.is_empty());
}

#[test]
fn a_record_for_another_target_waits_for_the_owners_verdict() {
    // §2.4: following it, the client would connect past an owner not yet
    // judged; it stays once the owner has an ALLOW (the target is then
    // checked by its own queries).
    let mut cold = https_with_hint("cdn.other.example.");
    assert!(restrict_service_records(
        &mut cold,
        policy(false, false, false)
    ));
    assert!(cold.answers.is_empty());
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
