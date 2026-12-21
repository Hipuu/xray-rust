//! Magic V2Ray fork name-server purpose selection, mirroring the fork's
//! `TestSortClientsPurpose` expectations.

use std::sync::Arc;

use xray_routing::{DnsLookupPurpose, DnsServerPurposes};
use xray_transport::{
    select_name_server_indices_for_purpose, CompiledNameServerPolicies, NameServer,
    NameServerPolicy,
};

fn policy(
    host: u8,
    purposes: DnsServerPurposes,
    skips_fallback: bool,
    has_domains: bool,
    final_query: bool,
) -> NameServerPolicy {
    let mut policy = NameServerPolicy::new(NameServer::Socket(
        format!("192.0.2.{host}:53").parse().unwrap(),
    ));
    policy.purposes = purposes;
    policy.skip_fallback = skips_fallback;
    policy.has_domains = has_domains;
    policy.final_query = final_query;
    policy
}

fn fork_clients() -> Vec<NameServerPolicy> {
    vec![
        policy(1, DnsServerPurposes::OUTBOUND, true, false, false),
        policy(
            2,
            DnsServerPurposes::HIJACK | DnsServerPurposes::ROUTING,
            false,
            false,
            false,
        ),
        policy(3, DnsServerPurposes::NONE, false, false, false),
    ]
}

fn selection(
    policies: &[NameServerPolicy],
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    purpose: DnsLookupPurpose,
) -> Vec<usize> {
    let compiled = CompiledNameServerPolicies::new(policies.to_vec());
    compiled.select_indices_for(
        "example.com",
        disable_fallback,
        disable_fallback_if_match,
        purpose,
    )
}

#[test]
fn outbound_prefers_dedicated_and_falls_back_to_unscoped() {
    let clients = fork_clients();
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Outbound),
        vec![0, 2]
    );
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Hijack),
        vec![1, 2]
    );
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Routing),
        vec![1, 2]
    );
    // Unspecified lookups keep the old ordering: every server serves, nothing
    // is dedicated, and skipFallback removes the outbound-only server.
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Any),
        vec![1, 2]
    );
}

#[test]
fn disable_fallback_counts_dedicated_purpose_servers_as_a_match() {
    let clients = fork_clients();
    assert_eq!(
        selection(&clients, true, false, DnsLookupPurpose::Outbound),
        vec![0]
    );
    assert_eq!(
        selection(&clients, false, true, DnsLookupPurpose::Outbound),
        vec![0]
    );
}

#[test]
fn final_query_stops_the_chain_after_a_dedicated_server() {
    let mut clients = fork_clients();
    clients[0].final_query = true;
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Outbound),
        vec![0]
    );
}

#[test]
fn scoped_server_with_domains_is_not_dedicated_and_obeys_skip_fallback() {
    let mut clients = fork_clients();
    clients[0].has_domains = true;
    assert_eq!(
        selection(&clients, false, false, DnsLookupPurpose::Outbound),
        vec![2]
    );
}

#[test]
fn empty_plan_picks_first_server_that_serves_the_purpose() {
    let clients = vec![
        policy(1, DnsServerPurposes::ROUTING, false, false, false),
        policy(2, DnsServerPurposes::OUTBOUND, false, true, false),
    ];
    // Server 1 does not serve outbound and is not dedicated; server 2 serves
    // outbound but its domain rules do not match and fallback is disabled.
    assert_eq!(
        selection(&clients, true, false, DnsLookupPurpose::Outbound),
        vec![1]
    );
    // With no server serving the purpose at all, the fork falls back to the
    // first configured server.
    let clients = vec![
        policy(1, DnsServerPurposes::ROUTING, true, false, false),
        policy(2, DnsServerPurposes::HIJACK, true, false, false),
    ];
    assert_eq!(
        selection(&clients, true, false, DnsLookupPurpose::Outbound),
        vec![0]
    );
}

#[test]
fn free_function_matches_compiled_selection() {
    let clients = fork_clients();
    assert_eq!(
        select_name_server_indices_for_purpose(
            &clients,
            "example.com",
            false,
            false,
            DnsLookupPurpose::Outbound
        ),
        vec![0, 2]
    );
    // The legacy entry point is the unspecified-purpose selection.
    let legacy = Arc::new(select_name_server_indices_for_purpose(
        &clients,
        "example.com",
        false,
        false,
        DnsLookupPurpose::Any,
    ));
    assert_eq!(*legacy, vec![1, 2]);
}
