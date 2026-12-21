//! WebUI-generated Magic V2Ray configs parse and build the core, and the fork's
//! outbound-purpose server selection orders candidates as the fork does.

use xray_config::parse_xray_json;
use xray_core_rs::Core;
use xray_routing::{DnsLookupPurpose, DnsServerPurposes};
use xray_transport::{CompiledNameServerPolicies, NameServer, NameServerPolicy};

fn policy(
    host: u8,
    purposes: DnsServerPurposes,
    skips_fallback: bool,
    has_domains: bool,
) -> NameServerPolicy {
    let mut policy = NameServerPolicy::new(NameServer::Socket(
        format!("192.0.2.{host}:53").parse().unwrap(),
    ));
    policy.purposes = purposes;
    policy.skip_fallback = skips_fallback;
    policy.has_domains = has_domains;
    policy
}

#[test]
fn outbound_purpose_server_is_selected_first_and_excluded_from_app_lookups() {
    let clients = vec![
        policy(1, DnsServerPurposes::OUTBOUND, true, false),
        policy(2, DnsServerPurposes::NONE, false, false),
    ];
    let compiled = CompiledNameServerPolicies::new(clients);
    assert_eq!(
        compiled.select_indices_for("example.com", false, false, DnsLookupPurpose::Outbound),
        vec![0, 1]
    );
    assert_eq!(
        compiled.select_indices_for("example.com", false, false, DnsLookupPurpose::Hijack),
        vec![1]
    );
    assert_eq!(
        compiled.select_indices_for("example.com", false, false, DnsLookupPurpose::Routing),
        vec![1]
    );
}

#[test]
fn webui_shaped_config_parses_and_builds_core() {
    let raw = r#"{
      "log": {"loglevel": "none"},
      "dns": {
        "hosts": {"one.one.one.one": ["1.1.1.1", "1.0.0.1"]},
        "servers": [
          {
            "address": "localdns",
            "id": "outbound-dns-1",
            "purpose": ["outbound"],
            "skipFallback": true,
            "tag": "outbound-dns-1",
            "timeoutMs": 3000
          },
          "https://one.one.one.one/dns-query"
        ],
        "queryStrategy": "UseIPv4",
        "useSystemHosts": true,
        "tag": "dns_out"
      },
      "inbounds": [
        {
          "tag": "tun-in",
          "protocol": "tun",
          "settings": {"name": "xraytun0", "mtu": 1350},
          "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]}
        }
      ],
      "outbounds": [
        {"tag": "proxy", "protocol": "freedom"},
        {"tag": "direct", "protocol": "freedom"}
      ],
      "routing": {
        "domainStrategy": "AsIs",
        "rules": [
          {"type": "field", "inboundTag": ["outbound-dns-1"], "outboundTag": "direct"}
        ]
      }
    }"#;
    let parsed = parse_xray_json(raw).unwrap_or_else(|error| {
        panic!("WebUI-shaped config should parse: {:?}", error.diagnostics)
    });
    assert_eq!(parsed.config.dns.servers[0].id(), "outbound-dns-1");
    assert!(parsed.config.dns.servers[0]
        .purposes()
        .contains_purpose(DnsLookupPurpose::Outbound));
    let core = Core::new(parsed.config).expect("WebUI-shaped config should build the core");
    assert_eq!(core.state(), xray_core_rs::CoreState::Created);
}

#[test]
fn webui_fakedns_limit_builds_core() {
    let raw = r#"{
      "fakedns": [
        {"ipPool": "198.19.0.0/16", "poolSize": 65535},
        {"ipPool": "2001:2::/48", "poolSize": 65535}
      ],
      "dns": {
        "servers": [
          {"address": "fakedns", "domains": ["regexp:.+"]},
          {"address": "localdns", "id": "outbound-dns-1", "tag": "outbound-dns-1",
           "purpose": ["outbound"], "skipFallback": true, "timeoutMs": 3000},
          "https://one.one.one.one/dns-query"
        ],
        "hosts": {"one.one.one.one": ["1.1.1.1"]},
        "queryStrategy": "UseIPv4",
        "useSystemHosts": true
      },
      "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }"#;
    let parsed = parse_xray_json(raw).expect("WebUI-shaped FakeDNS config should parse");
    let core = Core::new(parsed.config).expect("WebUI-shaped FakeDNS config should build the core");
    assert_eq!(core.state(), xray_core_rs::CoreState::Created);
}
