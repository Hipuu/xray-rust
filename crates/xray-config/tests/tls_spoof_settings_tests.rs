//! Magic V2Ray fork SNI spoofing fields in `tlsSettings`.

use serde_json::json;
use xray_config::{parse_xray_json, DiagnosticSeverity, OutboundSettings, StreamSecurity};

fn parse_tls(tls: serde_json::Value) -> xray_config::TlsSpoof {
    let raw = json!({"outbounds": [{
        "protocol": "freedom",
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    }]})
    .to_string();
    let parsed = parse_xray_json(&raw)
        .unwrap_or_else(|error| panic!("{raw} should parse: {:?}", error.diagnostics));
    let OutboundSettings::Freedom(_) = &parsed.config.outbounds[0].settings else {
        panic!("freedom parses to freedom");
    };
    let StreamSecurity::Tls(tls) = &parsed.config.outbounds[0].stream.security else {
        panic!("tls security");
    };
    tls.spoof.clone()
}

#[test]
fn spoof_fields_parse_into_the_model() {
    let spoof = parse_tls(json!({
        "serverName": "test.automationgame.fun",
        "spoof": "www.speedtest.net",
        "spoofMethod": "low-ttl",
        "spoofCount": 1,
        "spoofTTL": 5
    }));
    assert_eq!(spoof.spoof, "www.speedtest.net");
    assert_eq!(spoof.method, "low-ttl");
    assert_eq!(spoof.count, 1);
    assert_eq!(spoof.ttl, 5);

    // Absent and null fields leave the zero value.
    let empty = parse_tls(
        json!({"spoof": null, "spoofMethod": null, "spoofCount": null, "spoofTTL": null}),
    );
    assert_eq!(empty, xray_config::TlsSpoof::default());
    let empty = parse_tls(json!({}));
    assert_eq!(empty, xray_config::TlsSpoof::default());
}

#[test]
fn spoof_field_types_are_checked_like_go_json() {
    let raw_with = |tls: serde_json::Value| {
        json!({"outbounds": [{
            "protocol": "freedom",
            "streamSettings": {"security": "tls", "tlsSettings": tls}
        }]})
        .to_string()
    };
    for (tls, expected_path) in [
        (
            json!({"spoof": 5}),
            "$.outbounds[0].streamSettings.tlsSettings.spoof",
        ),
        (
            json!({"spoofMethod": ["low-ttl"]}),
            "$.outbounds[0].streamSettings.tlsSettings.spoofMethod",
        ),
        (
            json!({"spoofCount": "1"}),
            "$.outbounds[0].streamSettings.tlsSettings.spoofCount",
        ),
        (
            json!({"spoofCount": 1.5}),
            "$.outbounds[0].streamSettings.tlsSettings.spoofCount",
        ),
        (
            json!({"spoofTTL": 4294967296i64}),
            "$.outbounds[0].streamSettings.tlsSettings.spoofTTL",
        ),
    ] {
        let raw = raw_with(tls.clone());
        let error = parse_xray_json(&raw).expect_err("invalid type must be rejected");
        let diagnostic = error
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
            .expect("an error diagnostic");
        assert_eq!(diagnostic.path.as_deref(), Some(expected_path), "{tls}");
    }
}
