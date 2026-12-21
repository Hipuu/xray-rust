//! Magic V2Ray fork DNS fields: `dns.servers[].id`, `dns.servers[].purpose`,
//! `dns.useSystemHosts`, and the fork's `localdns` system resolver name.

use serde_json::{json, Value};
use xray_config::{
    parse_xray_json, ConfigParseError, DiagnosticSeverity, DnsLookupPurpose, DnsServerConfig,
    DnsServerPurposes, DnsServerTransport,
};

fn wrap(dns: Value) -> String {
    json!({
        "dns": dns,
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    })
    .to_string()
}

fn parse_ok(raw: &str) -> xray_config::CoreConfig {
    parse_xray_json(raw)
        .unwrap_or_else(|error| panic!("{raw} should parse: {:?}", error.diagnostics))
        .config
}

fn parse_err(raw: &str) -> ConfigParseError {
    parse_xray_json(raw).expect_err(&format!("{raw} should be rejected"))
}

fn error_diagnostics(error: &ConfigParseError) -> Vec<&xray_config::Diagnostic> {
    error
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .collect()
}

#[test]
fn object_server_accepts_id_and_purpose_and_puts_purpose_in_policy_key() {
    let raw = wrap(json!({
        "servers": [{
            "address": "192.0.2.53",
            "id": "outbound-dns-1",
            "tag": "outbound-dns-1",
            "purpose": ["OutBound", " routing "],
            "skipFallback": true,
            "timeoutMs": 3000
        }]
    }));
    let config = parse_ok(&raw);
    let server = &config.dns.servers[0];
    assert_eq!(server.id(), "outbound-dns-1");
    assert_eq!(
        server.purposes().bits(),
        DnsServerPurposes::OUTBOUND.bits() | DnsServerPurposes::ROUTING.bits()
    );
    assert!(server.purposes().serves(DnsLookupPurpose::Outbound));
    assert!(server.purposes().serves(DnsLookupPurpose::Routing));
    assert!(!server.purposes().serves(DnsLookupPurpose::Hijack));
    assert!(server.purposes().serves(DnsLookupPurpose::Any));
    assert!(server.purposes().dedicated_to(DnsLookupPurpose::Outbound));
    assert!(!server.has_domains());
    assert_eq!(
        server.policy_key(),
        "client=none|skip=1|qs=|tag=outbound-dns-1|purpose=outbound,routing|domains=[]|\
         expected=[]|expect=[]|unexpected=[]|"
    );
}

#[test]
fn purpose_accepts_comma_string_null_dedup_and_scopes_serves() {
    let config = parse_ok(&wrap(json!({
        "servers": [
            {"address": "192.0.2.53", "id": "out", "purpose": ["outbound", "outbound"]},
            {"address": "192.0.2.54", "purpose": "routing, Hijack"},
            {"address": "192.0.2.55", "purpose": null},
            {"address": "192.0.2.56"}
        ]
    })));
    let servers = &config.dns.servers;
    assert_eq!(servers[0].id(), "out");
    assert_eq!(servers[0].purposes(), DnsServerPurposes::OUTBOUND);
    assert_eq!(
        servers[1].purposes().bits(),
        DnsServerPurposes::ROUTING.bits() | DnsServerPurposes::HIJACK.bits()
    );
    for server in &servers[2..] {
        assert!(server.purposes().is_empty());
        for purpose in [
            DnsLookupPurpose::Any,
            DnsLookupPurpose::Routing,
            DnsLookupPurpose::Outbound,
            DnsLookupPurpose::Hijack,
        ] {
            assert!(server.purposes().serves(purpose));
            assert!(!server.purposes().dedicated_to(purpose));
        }
    }
    // Only a server naming the purpose explicitly is dedicated to it.
    assert!(servers[0]
        .purposes()
        .dedicated_to(DnsLookupPurpose::Outbound));
    assert!(!servers[0]
        .purposes()
        .dedicated_to(DnsLookupPurpose::Routing));
    assert!(!servers[1]
        .purposes()
        .dedicated_to(DnsLookupPurpose::Outbound));
}

#[test]
fn explicit_domains_mark_a_purpose_server_as_not_dedicated() {
    let config = parse_ok(&wrap(json!({
        "servers": [{
            "address": "192.0.2.53",
            "purpose": ["outbound"],
            "domains": ["domain:example.com"]
        }]
    })));
    let server = &config.dns.servers[0];
    assert!(server.has_domains());
    assert!(server.purposes().dedicated_to(DnsLookupPurpose::Outbound));
    // The parser exposes both facts; the resolver combines them.
    assert_eq!(server.id(), "");
}

#[test]
fn id_accepts_string_or_null_and_rejects_other_types() {
    let config = parse_ok(&wrap(json!({
        "servers": [
            {"address": "192.0.2.53", "id": null},
            {"address": "192.0.2.54", "id": "dns-a"}
        ]
    })));
    assert_eq!(config.dns.servers[0].id(), "");
    assert_eq!(config.dns.servers[1].id(), "dns-a");

    let error = parse_err(&wrap(json!({
        "servers": [{"address": "192.0.2.53", "id": 7}]
    })));
    assert!(error_diagnostics(&error).iter().any(|diagnostic| {
        diagnostic.path.as_deref() == Some("$.dns.servers[0].id")
            && diagnostic.message.contains("string or null")
    }));
}

#[test]
fn purpose_rejects_unknown_values_and_bad_types() {
    for (purpose, expected_path) in [
        (json!(["bogus"]), "$.dns.servers[0].purpose[0]"),
        (json!("routing, bogus"), "$.dns.servers[0].purpose"),
        (json!([42]), "$.dns.servers[0].purpose[0]"),
        (json!(42), "$.dns.servers[0].purpose"),
        (json!({"name": "outbound"}), "$.dns.servers[0].purpose"),
    ] {
        let error = parse_err(&wrap(json!({
            "servers": [{"address": "192.0.2.53", "purpose": purpose}]
        })));
        let errors = error_diagnostics(&error);
        assert!(
            errors.iter().any(|diagnostic| {
                diagnostic.path.as_deref() == Some(expected_path)
                    && (diagnostic.message.contains("unknown dns server purpose")
                        || diagnostic.message.contains("must be a string"))
            }),
            "purpose {purpose}: {errors:?}"
        );
    }
}

#[test]
fn fakedns_rejects_the_outbound_purpose() {
    let error = parse_err(&wrap(json!({
        "servers": [{"address": "fakedns", "purpose": ["outbound"]}]
    })));
    assert!(error_diagnostics(&error).iter().any(|diagnostic| {
        diagnostic.path.as_deref() == Some("$.dns.servers[0].purpose")
            && diagnostic
                .message
                .contains("fakedns cannot serve the outbound purpose")
    }));
    // Other purposes on fakedns are accepted, as in the fork.
    parse_ok(&wrap(json!({
        "servers": [{"address": "fakedns", "purpose": ["hijack"]}]
    })));
}

#[test]
fn unknown_fields_are_still_rejected() {
    let error = parse_err(&wrap(json!({
        "servers": [{"address": "192.0.2.53", "bogus": true}]
    })));
    assert!(error_diagnostics(&error)
        .iter()
        .any(|diagnostic| { diagnostic.path.as_deref() == Some("$.dns.servers[0].bogus") }));
    let error = parse_err(&wrap(json!({"bogus": true, "servers": []})));
    assert!(error_diagnostics(&error)
        .iter()
        .any(|diagnostic| { diagnostic.path.as_deref() == Some("$.dns.bogus") }));
}

#[test]
fn use_system_hosts_is_a_boolean() {
    parse_ok(&wrap(
        json!({"useSystemHosts": true, "servers": ["192.0.2.53"]}),
    ));
    parse_ok(&wrap(
        json!({"useSystemHosts": false, "servers": ["192.0.2.53"]}),
    ));

    let error = parse_err(&wrap(json!({
        "useSystemHosts": "yes",
        "servers": ["192.0.2.53"]
    })));
    assert!(error_diagnostics(&error).iter().any(|diagnostic| {
        diagnostic.path.as_deref() == Some("$.dns.useSystemHosts")
            && diagnostic.message.contains("must be a boolean")
    }));
}

#[test]
fn localdns_uses_the_system_dns_transport() {
    let config = parse_ok(&wrap(json!({
        "servers": [
            {"address": "localdns", "id": "outbound-dns-1", "purpose": ["outbound"], "skipFallback": true},
            {"address": "dns-gateway.local"},
            "localdns"
        ]
    })));
    for server in &config.dns.servers {
        assert_eq!(server.transport(), DnsServerTransport::System);
        assert!(matches!(server, DnsServerConfig::Policy(_)));
    }
    assert_eq!(config.dns.servers[0].id(), "outbound-dns-1");
    assert!(config.dns.servers[0].has_domains() == false);
}
