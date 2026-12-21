//! Magic V2Ray fork config compatibility: WebUI-generated observatory, Hysteria,
//! routing `process`, sockopt.fragment and DNS-stale shapes.

use serde_json::{json, Value};
use xray_config::{
    parse_xray_json, DiagnosticSeverity, DnsLookupPurpose, HysteriaSettings, OutboundSettings,
    RouteContext, RoutingRule, StreamSecurity, StreamTransport,
};

fn parse(value: Value) -> xray_config::ParsedConfig {
    let raw = value.to_string();
    parse_xray_json(&raw)
        .unwrap_or_else(|error| panic!("{raw} should parse: {:?}", error.diagnostics))
}

#[test]
fn observatory_accepts_the_helpers_lowercase_probe_url_spelling() {
    for key in ["probeURL", "probeUrl"] {
        let parsed = parse(json!({
            "observatory": {
                key: "https://probe.example/generate_204",
                "subjectSelector": ["proxy-"]
            },
            "outbounds": [{"tag": "proxy-1", "protocol": "freedom"}]
        }));
        let observatory = parsed.config.observatory.expect("observatory");
        assert_eq!(observatory.probe_url, "https://probe.example/generate_204");
    }
    let raw = json!({
        "observatory": {"probeURL": "https://a.example/", "probeUrl": "https://b.example/"},
        "outbounds": [{"protocol": "freedom"}]
    })
    .to_string();
    let error = parse_xray_json(&raw).expect_err("both spellings conflict");
    assert!(error.diagnostics.iter().any(|d| {
        d.severity == DiagnosticSeverity::Error
            && d.path.as_deref() == Some("$.observatory.probeUrl")
    }));
}

#[test]
fn hysteria_settings_accept_and_bound_udp_idle_timeout() {
    let base = |extra: Value| {
        let mut settings = json!({"version": 2, "auth": "auth-secret"});
        for (key, value) in extra.as_object().unwrap() {
            settings[key] = value.clone();
        }
        json!({
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {"address": "hy.example", "port": 443, "version": 2},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["h3"], "serverName": "hy.example"},
                    "hysteriaSettings": settings
                }
            }]
        })
    };
    for (seconds, expected) in [
        (json!(600), 600),
        (json!(2), 2),
        (json!(0), 0),
        (Value::Null, 0),
    ] {
        let parsed = parse(base(json!({"udpIdleTimeout": seconds})));
        let StreamTransport::Hysteria(HysteriaSettings {
            udp_idle_timeout, ..
        }) = &parsed.config.outbounds[0].stream.transport
        else {
            panic!("hysteria transport");
        };
        assert_eq!(*udp_idle_timeout, expected);
    }
    for bad in [json!(1), json!(601), json!(-1), json!("60")] {
        let raw = base(json!({"udpIdleTimeout": bad})).to_string();
        assert!(
            parse_xray_json(&raw).is_err(),
            "accepted udpIdleTimeout={bad}"
        );
    }
}

#[test]
fn routing_process_rules_parse_and_match_only_with_a_process() {
    let parsed = parse(json!({
        "routing": {
            "rules": [
                {"type": "field", "process": ["10123", "1010345"], "outboundTag": "direct"},
                {"type": "field", "process": "10001,-1", "outboundTag": "direct"}
            ]
        },
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    let rules = &parsed.config.routing.rules;
    assert_eq!(rules[0].origin.process, ["10123", "1010345"]);
    assert_eq!(rules[1].origin.process, ["10001", "-1"]);

    let mut route = RouteContext::inbound(Some("tun-in"));
    assert!(!rules[0].matches_route(&route, Some("example.com"), None, None, Some(443)));
    route.process = Some("10123");
    assert!(rules[0].matches_route(&route, Some("example.com"), None, None, Some(443)));
    assert!(!rules[1].matches_route(&route, Some("example.com"), None, None, Some(443)));
    route.process = Some("10001");
    assert!(rules[1].matches_route(&route, Some("example.com"), None, None, Some(443)));
    // A rule without process ignores the field entirely.
    let plain: RoutingRule = parse(json!({
        "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "direct"}]},
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))
    .config
    .routing
    .rules[0]
        .clone();
    route.process = None;
    assert!(plain.matches_route(&route, Some("example.com"), None, None, Some(443)));
}

#[test]
fn sockopt_fragment_is_ignored_with_a_warning_like_the_fork() {
    let parsed = parse(json!({
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.com",
                "port": 443,
                "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]
            }]},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
                "sockopt": {"fragment": {"packets": "tlshello", "length": "50-100", "interval": "10-20"}}
            }
        }]
    }));
    assert!(parsed.config.outbounds[0].stream.socket_options.is_some());
    assert!(parsed.diagnostics.iter().any(|d| {
        d.severity == DiagnosticSeverity::Warning
            && d.path.as_deref() == Some("$.outbounds[0].streamSettings.sockopt.fragment")
    }));
}

#[test]
fn webui_fakedns_root_pool_accepts_the_fork_lru_limit() {
    let parsed = parse(json!({
        "fakedns": [
            {"ipPool": "198.19.0.0/16", "poolSize": 65535},
            {"ipPool": "2001:2::/48", "poolSize": 65535}
        ],
        "dns": {
            "servers": [
                {"address": "fakedns", "domains": ["regexp:.+"]},
                {"address": "localdns", "purpose": ["outbound"], "skipFallback": true},
                "https://one.one.one.one/dns-query"
            ],
            "queryStrategy": "UseIPv4"
        },
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    let fake_ip = parsed.config.dns.fake_ip.expect("fakedns enables fakeIp");
    assert_eq!(fake_ip.pool_size, 65535);
    assert!(parsed.diagnostics.iter().any(|d| {
        d.severity == DiagnosticSeverity::Warning && d.path.as_deref() == Some("$.fakedns[1]")
    }));
}

#[test]
fn outbound_dns_purpose_survives_parsing_with_id_and_localdns() {
    let parsed = parse(json!({
        "dns": {
            "servers": [{
                "address": "localdns",
                "id": "outbound-dns-1",
                "tag": "outbound-dns-1",
                "purpose": ["outbound"],
                "timeoutMs": 3000,
                "skipFallback": true
            }],
            "queryStrategy": "UseIPv4"
        },
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    let server = &parsed.config.dns.servers[0];
    assert!(matches!(server, xray_config::DnsServerConfig::Policy(_)));
    assert_eq!(server.id(), "outbound-dns-1");
    assert!(server.purposes().serves(DnsLookupPurpose::Outbound));
    assert!(!server.purposes().serves(DnsLookupPurpose::Hijack));
    assert!(matches!(
        &parsed.config.outbounds[0].settings,
        OutboundSettings::Freedom(_)
    ));
    assert_eq!(
        parsed.config.outbounds[0].stream.security,
        StreamSecurity::None
    );
}
