//! Drift detection through `GET /config/export` with a mocked export.
//!
//! Covers parsing, the fingerprint substitution that keeps an incomparable
//! secret from reading as drift, the baseline comparison between two exports,
//! cached-export staleness and the viewer credential.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use gitforgeops::config::env::EnvConfig;
use gitforgeops::config::GatewayConfig;
use gitforgeops::config_export::{
    enclosing_git_worktree, is_fingerprint, project_consumer_for_export,
    project_desired_for_export, ConfigExport, FingerprintBaseline, NamespaceSecretComparison,
    SecretChange, SecretChangeKind, SecretFingerprintSummary, BASELINE_FORMAT, VIEWER_ROLE,
};
use gitforgeops::diff::{compute_diff, DiffAction};
use gitforgeops::error::Error;
use gitforgeops::http_client::{
    check_viewer_secret, explain_config_export_refusal, AdminClient, ExportEndpoint,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};

const KEY_ID: &str = "0123456789abcdef";
const ROTATED_KEY_ID: &str = "fedcba9876543210";
const PLACEHOLDER: &str = "${gh-env-secret:alloc=require}";
const ADMIN_SECRET: &str = "config-export-test-admin-secret-32-chars";
const VIEWER_SECRET: &str = "config-export-test-viewer-secret-32-chars";

/// A syntactically valid fingerprint made of one repeated hex digit.
fn fp(digit: char) -> String {
    format!("hmac-sha256:{}", digit.to_string().repeat(64))
}

fn document(namespace: &str, key_id: &str, consumers: Value, plugins: Value) -> Value {
    let consumer_count = consumers.as_array().map_or(0, Vec::len);
    let plugin_count = plugins.as_array().map_or(0, Vec::len);
    json!({
        "version": "1",
        "ferrum_version": "0.9.10",
        "source": "database",
        "namespace": namespace,
        "redaction": {
            "fingerprint_algorithm": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
            "fingerprint_key_id": key_id,
        },
        "counts": {
            "proxies": 0,
            "consumers": consumer_count,
            "plugin_configs": plugin_count,
            "upstreams": 0,
        },
        "proxies": [],
        "consumers": consumers,
        "plugin_configs": plugins,
        "upstreams": [],
    })
}

fn live_consumer(keys: &[String], hidden: &str) -> Value {
    let entries: Vec<Value> = keys.iter().map(|key| json!({ "key": key })).collect();
    json!({
        "id": "app",
        "namespace": "ferrum",
        "username": "app",
        "credentials": { "keyauth": entries },
        "hidden_credentials_fingerprint": hidden,
    })
}

fn live_plugin(authorization: &str, protocol: &str) -> Value {
    json!({
        "id": "otel",
        "namespace": "ferrum",
        "plugin_name": "otel_tracing",
        "scope": "global",
        "config": { "authorization": authorization, "protocol": protocol },
    })
}

fn export_with(key: char, hidden: char, key_id: &str) -> ConfigExport {
    let consumers = json!([live_consumer(&[fp(key)], &fp(hidden))]);
    let plugins = json!([live_plugin(&fp('e'), "grpc")]);
    let body = document("ferrum", key_id, consumers, plugins).to_string();
    ConfigExport::from_response(&body, "ferrum", false).unwrap()
}

/// `(compared, not_in_baseline, changes)` of a comparison that had a usable
/// baseline entry.
fn compared_of(comparison: NamespaceSecretComparison) -> (usize, usize, Vec<SecretChange>) {
    match comparison {
        NamespaceSecretComparison::Compared {
            compared,
            not_in_baseline,
            changes,
        } => (compared, not_in_baseline, changes),
        other => panic!("expected a comparison, got {other:?}"),
    }
}

/// The repository: a brokered keyauth key and basicauth password, and a
/// plugin with a brokered bearer token.
fn desired() -> GatewayConfig {
    serde_json::from_value(json!({
        "consumers": [{
            "id": "app",
            "namespace": "ferrum",
            "username": "app",
            "credentials": {
                "keyauth": [{ "key": PLACEHOLDER }],
                "basicauth": [{ "username": "alice", "password_hash": PLACEHOLDER }],
            },
        }],
        "plugin_configs": [{
            "id": "otel",
            "namespace": "ferrum",
            "plugin_name": "otel_tracing",
            "scope": "global",
            "config": { "authorization": PLACEHOLDER, "protocol": "grpc" },
        }],
    }))
    .unwrap()
}

#[test]
fn fingerprints_are_recognized_only_in_the_documented_shape() {
    assert!(is_fingerprint(&fp('a')));
    assert!(!is_fingerprint("hmac-sha256:ABC"));
    assert!(!is_fingerprint(&fp('A')));
    assert!(!is_fingerprint(&format!("hmac_sha256:{}", "a".repeat(64))));
    assert!(!is_fingerprint("[REDACTED]"));
}

#[test]
fn a_cached_export_is_marked_stale_from_the_header_or_the_body() {
    let fresh = document("ferrum", KEY_ID, json!([]), json!([]));
    let parsed = ConfigExport::from_response(&fresh.to_string(), "ferrum", false).unwrap();
    assert!(!parsed.cached);
    assert_eq!(parsed.fingerprint_key_id, KEY_ID);
    assert!(parsed.count_seal_notice.is_none());

    let from_header = ConfigExport::from_response(&fresh.to_string(), "ferrum", true).unwrap();
    assert!(from_header.cached);

    let mut cached = fresh;
    cached["source"] = json!("cached");
    let from_body = ConfigExport::from_response(&cached.to_string(), "ferrum", false).unwrap();
    assert!(from_body.cached);
}

#[test]
fn an_export_for_another_namespace_or_with_a_foreign_row_is_refused() {
    let other = document("team-b", KEY_ID, json!([]), json!([]));
    let error = ConfigExport::from_response(&other.to_string(), "ferrum", false).unwrap_err();
    assert!(matches!(error, Error::BackupNamespace(_)), "{error}");

    let mut foreign = live_consumer(&[fp('a')], &fp('b'));
    foreign["namespace"] = json!("team-b");
    let body = document("ferrum", KEY_ID, json!([foreign]), json!([]));
    let error = ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap_err();
    assert!(matches!(error, Error::BackupNamespace(_)), "{error}");
}

#[test]
fn export_refusals_withhold_unadmitted_response_values() {
    const SECRET: &str = "Zq7-unadmitted-export-canary-41b8";
    for pointer in [
        "/namespace",
        "/redaction/fingerprint_algorithm",
        "/redaction/fingerprint_prefix",
        "/consumers/0/id",
    ] {
        let consumer = live_consumer(&[fp('a')], &fp('b'));
        let mut body = document("ferrum", KEY_ID, json!([consumer]), json!([]));
        *body.pointer_mut(pointer).unwrap() = json!(SECRET);
        if pointer == "/consumers/0/id" {
            body["consumers"][0]["namespace"] = json!("foreign");
        }
        let error = ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("withheld"), "{pointer}: {message}");
        assert!(!message.contains(SECRET), "{pointer}: {message}");
    }
}

#[test]
fn an_unknown_fingerprint_scheme_or_key_id_is_refused() {
    let mut algorithm = document("ferrum", KEY_ID, json!([]), json!([]));
    algorithm["redaction"]["fingerprint_algorithm"] = json!("hmac-sha512");
    let error = ConfigExport::from_response(&algorithm.to_string(), "ferrum", false).unwrap_err();
    assert!(
        error.to_string().contains("fingerprint algorithm"),
        "{error}"
    );
    assert!(error.to_string().contains("hmac-sha256"), "{error}");
    assert!(!error.to_string().contains("hmac-sha512"), "{error}");

    let key_id = document("ferrum", "not-hex", json!([]), json!([]));
    let error = ConfigExport::from_response(&key_id.to_string(), "ferrum", false).unwrap_err();
    assert!(error.to_string().contains("fingerprint_key_id"), "{error}");

    let mut missing = document("ferrum", KEY_ID, json!([]), json!([]));
    missing.as_object_mut().unwrap().remove("upstreams");
    let error = ConfigExport::from_response(&missing.to_string(), "ferrum", false).unwrap_err();
    assert!(error.to_string().contains("upstreams"), "{error}");
}

#[test]
fn a_count_seal_that_disagrees_is_advisory() {
    let mut body = document("ferrum", KEY_ID, json!([]), json!([]));
    body["counts"]["consumers"] = json!(3);
    let parsed = ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap();
    let notice = parsed.count_seal_notice.expect("seal mismatch is reported");
    assert!(notice.contains("consumers"), "{notice}");
}

#[test]
fn declared_secrets_are_not_reported_as_drift_and_are_listed_as_uncompared() {
    let desired = desired();
    let export = export_with('a', 'b', KEY_ID);
    let view = export.live_view_with(&desired, &desired).unwrap();

    let consumer = &view.actual.consumers[0];
    let keyauth = &consumer.credentials["keyauth"];
    assert_eq!(keyauth, &json!([{ "key": PLACEHOLDER }]));
    assert!(consumer.extra.is_empty());
    let plugin = &view.actual.plugin_configs[0];
    assert_eq!(plugin.config["authorization"], PLACEHOLDER);

    let pointers: Vec<(&str, &str)> = view
        .uncompared
        .iter()
        .map(|site| (site.kind.as_str(), site.pointer.as_str()))
        .collect();
    assert_eq!(
        pointers,
        vec![
            ("Consumer", "/credentials/keyauth/0/key"),
            ("Consumer", "/hidden_credentials_fingerprint"),
            ("PluginConfig", "/config/authorization"),
        ]
    );

    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");
}

#[test]
fn a_fingerprint_the_repository_does_not_declare_is_still_drift() {
    let desired = desired();
    let consumers = json!([live_consumer(&[fp('a'), fp('c')], &fp('b'))]);
    let plugins = json!([live_plugin(&fp('e'), "http")]);
    let body = document("ferrum", KEY_ID, consumers, plugins).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();

    let consumer = &view.actual.consumers[0];
    assert_eq!(consumer.credentials["keyauth"][1]["key"], json!(fp('c')));

    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert_eq!(diffs.len(), 2, "{diffs:?}");
    assert_eq!(diffs[0].kind, "Consumer");
    assert_eq!(diffs[0].action, DiffAction::Modify);
    assert_eq!(diffs[0].details[0].field, "credentials");
    assert_eq!(diffs[1].kind, "PluginConfig");
    assert_eq!(diffs[1].action, DiffAction::Modify);
    assert_eq!(diffs[1].details[0].field, "config");
}

#[test]
fn a_fingerprint_shaped_value_in_a_non_secret_field_is_compared() {
    // Edge publishes no list of the pointers it redacted, so a fingerprint
    // shape alone must not hide drift in an ordinary field.
    let desired = desired();
    let consumers = json!([live_consumer(&[fp('a')], &fp('b'))]);
    let plugins = json!([live_plugin(&fp('e'), &fp('9'))]);
    let body = document("ferrum", KEY_ID, consumers, plugins).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();

    let plugin = &view.actual.plugin_configs[0];
    assert_eq!(plugin.config["protocol"], json!(fp('9')));
    assert_eq!(plugin.config["authorization"], PLACEHOLDER);
    // The key, the hidden credentials and the bearer token; not the protocol.
    assert_eq!(view.uncompared.len(), 3);

    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_eq!(diffs[0].kind, "PluginConfig");
    assert_eq!(diffs[0].action, DiffAction::Modify);
}

#[test]
fn a_resolved_secret_at_a_modeled_path_is_still_uncompared() {
    // With a bundle loaded the repository value is the real secret, not a
    // placeholder; the Consumer key path alone marks it secret-bearing.
    let mut desired = desired();
    let consumer = &mut desired.consumers[0];
    let key = json!([{ "key": "resolved-key-value-0001" }]);
    consumer.credentials.insert("keyauth".to_string(), key);
    let view = export_with('a', 'b', KEY_ID)
        .live_view_with(&desired, &desired)
        .unwrap();
    let keyauth = &view.actual.consumers[0].credentials["keyauth"];
    assert_eq!(keyauth, &json!([{ "key": "resolved-key-value-0001" }]));
}

#[test]
fn every_declared_consumer_leaves_its_hidden_credentials_uncompared() {
    // A credential-less consumer can still gain a basicauth credential out of
    // band; only the hidden-credentials fingerprint would show it.
    let desired: GatewayConfig = serde_json::from_value(json!({
        "consumers": [{ "id": "app", "namespace": "ferrum", "username": "app" }],
    }))
    .unwrap();
    let mut consumer = live_consumer(&[], &fp('b'));
    consumer["credentials"] = json!({});
    let body = document("ferrum", KEY_ID, json!([consumer]), json!([])).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();

    assert_eq!(view.uncompared.len(), 1);
    let site = &view.uncompared[0];
    assert_eq!(site.pointer, "/hidden_credentials_fingerprint");
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");

    let exports = [export];
    let unverified = SecretFingerprintSummary::evaluate(&exports, 1, None, &desired);
    assert!(!unverified.verified());
    // No baseline was supplied, so nothing the operator set up was invalidated.
    assert!(!unverified.baseline_invalidated());

    let mut baseline = FingerprintBaseline::default();
    baseline.record(&exports[0]);
    let proven = SecretFingerprintSummary::evaluate(&exports, 1, Some(&baseline), &desired);
    assert!(proven.verified());
    assert!(!proven.baseline_invalidated());
}

#[test]
fn a_consumer_exported_without_its_hidden_fingerprint_is_never_verified() {
    // A non-conforming gateway that omits the field must not let a baseline
    // vouch for credentials nobody could see.
    let desired = desired();
    let mut consumer = live_consumer(&[fp('a')], &fp('b'));
    let object = consumer.as_object_mut().unwrap();
    object.remove("hidden_credentials_fingerprint");
    let plugins = json!([live_plugin(&fp('e'), "grpc")]);
    let body = document("ferrum", KEY_ID, json!([consumer]), plugins).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();
    // The key, the hidden credentials (recorded although absent) and the token.
    assert_eq!(view.uncompared.len(), 3);
    let site = &view.uncompared[1];
    assert_eq!(site.pointer, "/hidden_credentials_fingerprint");

    let uncompared = view.uncompared.len();
    let exports = [export];
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&exports[0]);
    let summary =
        SecretFingerprintSummary::evaluate(&exports, uncompared, Some(&baseline), &desired);
    assert!(!summary.verified());
    // The namespace is recorded in the baseline but came back incomplete, so
    // the operator's verification control failed rather than merely missing an
    // incremental entry.
    assert!(summary.baseline_invalidated());
    assert!(summary.notes[0].contains("hidden_credentials_fingerprint"));
}

#[test]
fn a_malformed_hidden_fingerprint_is_never_verified() {
    // Present-but-invalid is no better than absent: fingerprint collection
    // ignores malformed values, so presence alone must not let two empty
    // maps compare complete. A baseline recorded from the malformed export
    // and reread against it still refuses.
    for bad in [json!(null), json!(42), json!("not-a-fingerprint")] {
        let desired = desired();
        let mut consumer = live_consumer(&[fp('a')], &fp('b'));
        consumer["hidden_credentials_fingerprint"] = bad;
        let body = document(
            "ferrum",
            KEY_ID,
            json!([consumer]),
            json!([live_plugin(&fp('e'), "grpc")]),
        )
        .to_string();
        let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
        let exports = [export];
        let mut baseline = FingerprintBaseline::default();
        baseline.record(&exports[0]);
        let summary = SecretFingerprintSummary::evaluate(&exports, 1, Some(&baseline), &desired);
        assert!(!summary.verified());
        assert!(summary.baseline_invalidated());
    }
}

#[test]
fn a_placeholder_stays_secret_bearing_after_the_bundle_resolves_it() {
    // An unclassified plugin field is secret-bearing only because the
    // repository brokers it; resolution must not erase that.
    let unresolved: GatewayConfig = serde_json::from_value(json!({
        "plugin_configs": [{
            "id": "otel",
            "namespace": "ferrum",
            "plugin_name": "otel_tracing",
            "scope": "global",
            "config": { "service_label": PLACEHOLDER, "protocol": "grpc" },
        }],
    }))
    .unwrap();
    let mut resolved = unresolved.clone();
    resolved.plugin_configs[0].config["service_label"] = json!("resolved-label-0001");
    let mut plugin = live_plugin(&fp('e'), "grpc");
    plugin["config"] = json!({ "service_label": fp('e'), "protocol": "grpc" });
    let body = document("ferrum", KEY_ID, json!([]), json!([plugin])).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();

    let without_source = export.live_view_with(&resolved, &resolved).unwrap();
    assert!(without_source.uncompared.is_empty());

    let view = export.live_view_with(&resolved, &unresolved).unwrap();
    assert_eq!(view.uncompared.len(), 1);
    let label = &view.actual.plugin_configs[0].config["service_label"];
    assert_eq!(label, &json!("resolved-label-0001"));
    let diffs = compute_diff(&resolved, &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");
}

/// Ferrum Edge v0.9.19 added these paths to its plugin-config redaction
/// schema, so the export fingerprints even a literal repository value there.
/// Each one must put the declared value back and count as uncompared, not
/// read as a change on every viewer `diff`.
#[test]
fn edge_0_9_19_redacted_plugin_values_are_not_false_drift() {
    let cases = [
        (
            "request_transformer",
            json!({"rules": [{"operation": "add", "target": "header",
                "value": "literal-transform-value"}]}),
            vec!["/config/rules/0/value"],
        ),
        (
            "mesh_route_dispatch",
            json!({"rules": [{"request_transform": [{"operation": "set",
                "value": "literal-dispatch-value"}]}]}),
            vec!["/config/rules/0/request_transform/0/value"],
        ),
        (
            "ws_logging",
            json!({"custom_headers": {"x-collector": "literal-ws-header"}}),
            vec!["/config/custom_headers/x-collector"],
        ),
        (
            "waf",
            json!({"global_exemptions": {"header_present": {"x-hop": "literal-waf-exemption"}}}),
            vec!["/config/global_exemptions/header_present/x-hop"],
        ),
        (
            "fault_injection",
            json!({"match": {"headers": {"x-chaos": "literal-fault-match"}}}),
            vec!["/config/match/headers/x-chaos"],
        ),
        (
            "response_mock",
            json!({"rules": [{"match": {
                "headers": {"x-mock": "literal-mock-header"},
                "query_params": {"mock": "literal-mock-query"}
            }, "body": "{}"}]}),
            vec![
                "/config/rules/0/match/headers/x-mock",
                "/config/rules/0/match/query_params/mock",
            ],
        ),
        // A non-string endpoint is fingerprinted whole: the array, not each URL.
        (
            "ldap_auth",
            json!({"failover_ldap_urls": ["ldaps://ldap2.example:636"]}),
            vec!["/config/failover_ldap_urls"],
        ),
        // Short, non-string and container values: Edge fingerprints the whole
        // value at the rule site, so each must be matched there, never read
        // as drift or as a masked ancestor.
        (
            "request_transformer",
            json!({"rules": [
                {"operation": "add", "target": "header", "value": "1"},
                {"operation": "add", "target": "body", "value": true},
                {"operation": "add", "target": "body", "value": 42},
                {"operation": "add", "target": "body", "value": {"enabled": "yes"}},
                {"operation": "add", "target": "body", "value": ["a", "b"]}
            ]}),
            vec![
                "/config/rules/0/value",
                "/config/rules/1/value",
                "/config/rules/2/value",
                "/config/rules/3/value",
                "/config/rules/4/value",
            ],
        ),
        (
            "ws_logging",
            json!({"custom_headers": {"x-env": "prod"}}),
            vec!["/config/custom_headers/x-env"],
        ),
    ];
    for (plugin_name, config, pointers) in cases {
        let desired: GatewayConfig = serde_json::from_value(json!({
            "plugin_configs": [{
                "id": "edge-redacted",
                "namespace": "ferrum",
                "plugin_name": plugin_name,
                "scope": "global",
                "config": config,
            }],
        }))
        .unwrap();
        let mut live = serde_json::to_value(&desired.plugin_configs[0]).unwrap();
        for pointer in &pointers {
            *live.pointer_mut(pointer).unwrap() = json!(fp('e'));
        }
        let body = document("ferrum", KEY_ID, json!([]), json!([live])).to_string();
        let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
        let view = export.live_view_with(&desired, &desired).unwrap();

        let mut uncompared: Vec<&str> = view
            .uncompared
            .iter()
            .map(|site| site.pointer.as_str())
            .collect();
        uncompared.sort_unstable();
        assert_eq!(uncompared, pointers, "{plugin_name}");
        assert!(view.masked_ancestors.is_empty(), "{plugin_name}");
        let diffs = compute_diff(&desired, &view.actual).unwrap();
        assert!(diffs.is_empty(), "{plugin_name}: {diffs:?}");
    }
}

/// Issue #801: a transformer rule's `key` is a header name, not a secret, but
/// Edge's name heuristic (unchanged from v1.0.1 to v1.1.0) still fingerprints
/// every field spelled `key` in `/config/export` (`new_key` it sends
/// literally). Each `key` must stay
/// an uncompared site whose declared value is put back, so an unchanged rule
/// is neither drift nor a baseline change.
#[test]
fn transformer_rule_names_edge_fingerprints_are_not_false_drift() {
    let cases = [
        (
            "request_transformer",
            json!({"rules": [
                {"operation": "update", "target": "header", "key": "x-frame-options", "value": "1"},
                {"operation": "rename", "target": "header", "key": "x-old", "new_key": "x-new"}
            ]}),
            vec![
                "/config/rules/0/key",
                "/config/rules/0/value",
                "/config/rules/1/key",
            ],
        ),
        (
            "response_transformer",
            json!({"rules": [
                {"operation": "remove", "target": "header", "key": "server"},
                {"operation": "rename", "target": "header", "key": "x-old", "new_key": "x-new"}
            ]}),
            vec!["/config/rules/0/key", "/config/rules/1/key"],
        ),
        (
            "mesh_route_dispatch",
            json!({"rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"backend_host": "dispatch.internal", "backend_port": 8080},
                "request_transform": [
                    {"operation": "update", "target": "header", "key": "x-route",
                     "value": "literal-dispatch-value"}
                ],
                "response_transform": [
                    {"operation": "update", "target": "header", "key": "x-frame-options",
                     "value": "DENY"},
                    {"operation": "remove", "target": "header", "key": "server"}
                ]
            }]}),
            vec![
                "/config/rules/0/request_transform/0/key",
                "/config/rules/0/request_transform/0/value",
                "/config/rules/0/response_transform/0/key",
                "/config/rules/0/response_transform/1/key",
            ],
        ),
    ];
    for (plugin_name, config, pointers) in cases {
        let desired: GatewayConfig = serde_json::from_value(json!({
            "plugin_configs": [{
                "id": "transform",
                "namespace": "ferrum",
                "plugin_name": plugin_name,
                "scope": "global",
                "config": config,
            }],
        }))
        .unwrap();
        let mut live = serde_json::to_value(&desired.plugin_configs[0]).unwrap();
        for pointer in &pointers {
            *live.pointer_mut(pointer).unwrap() = json!(fp('e'));
        }
        let body = document("ferrum", KEY_ID, json!([]), json!([live])).to_string();
        let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
        let view = export.live_view_with(&desired, &desired).unwrap();
        let mut uncompared: Vec<&str> = view
            .uncompared
            .iter()
            .map(|site| site.pointer.as_str())
            .collect();
        uncompared.sort_unstable();
        assert_eq!(uncompared, pointers, "{plugin_name}");
        assert!(view.masked_ancestors.is_empty(), "{plugin_name}");
        let diffs = compute_diff(&desired, &view.actual).unwrap();
        assert!(diffs.is_empty(), "{plugin_name}: {diffs:?}");

        // A recorded baseline re-reads the same export as unchanged.
        let exports = [export];
        let mut baseline = FingerprintBaseline::default();
        baseline.record(&exports[0]);
        let summary =
            SecretFingerprintSummary::evaluate(&exports, pointers.len(), Some(&baseline), &desired);
        assert!(!summary.baseline_invalidated(), "{plugin_name}");
        assert!(
            summary.baseline_complete,
            "{plugin_name}: {:?}",
            summary.notes
        );
        assert!(
            summary.changes.is_empty(),
            "{plugin_name}: {:?}",
            summary.changes
        );
        assert!(summary.verified(), "{plugin_name}");
    }
}

/// URL userinfo spellings Ferrum Edge's WHATWG parser reads as credentials.
const WHATWG_USERINFO_URLS: [&str; 5] = [
    "https:///svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318/v1",
    "https:/\\svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318/v1",
    "https:\t//svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318/v1",
    "https://svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318\\v1",
    "https:\r\n//svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318/v1",
];

/// GHSA-m3hr-pvjr-278c: Edge withholds a credential-bearing URL anywhere in a
/// plugin config, so a repository URL whose userinfo only a WHATWG parser
/// finds is a secret-bearing site: the fingerprint is put back and counted
/// as uncompared, never reported as drift. `a2a_gateway` `callback_url` is a
/// leaf nothing but the URL userinfo check predicts; `opa_host` and a custom
/// plugin's leaf are predicted sites as well.
#[test]
fn whatwg_url_userinfo_in_plugin_config_is_an_uncompared_site() {
    for url in WHATWG_USERINFO_URLS {
        let cases = [
            (
                "a2a_gateway",
                json!({"callback_url": url}),
                "/config/callback_url",
            ),
            (
                "opa",
                json!({"opa_host": url, "policy_path": "authz/allow"}),
                "/config/opa_host",
            ),
            (
                "acme_widget",
                json!({"upstream": {"endpoint_url": url}}),
                "/config/upstream/endpoint_url",
            ),
        ];
        for (plugin_name, config, pointer) in cases {
            let desired: GatewayConfig = serde_json::from_value(json!({
                "plugin_configs": [{
                    "id": "url-plugin",
                    "namespace": "ferrum",
                    "plugin_name": plugin_name,
                    "scope": "global",
                    "config": config,
                }],
            }))
            .unwrap();
            let mut live = serde_json::to_value(&desired.plugin_configs[0]).unwrap();
            *live.pointer_mut(pointer).unwrap() = json!(fp('e'));
            let body = document("ferrum", KEY_ID, json!([]), json!([live])).to_string();
            let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
            let view = export.live_view_with(&desired, &desired).unwrap();

            let uncompared: Vec<&str> = view
                .uncompared
                .iter()
                .map(|site| site.pointer.as_str())
                .collect();
            assert_eq!(uncompared, [pointer], "{plugin_name} {url:?}");
            assert!(view.masked_ancestors.is_empty(), "{plugin_name}");
            let diffs = compute_diff(&desired, &view.actual).unwrap();
            assert!(diffs.is_empty(), "{plugin_name} {url:?}: {diffs:?}");
        }
    }
}

/// The export comparison's own URL userinfo sweep, outside plugin config:
/// a Consul `address` whose userinfo only a WHATWG parser finds is a
/// secret-bearing site, so its fingerprint is uncompared, never drift.
#[test]
fn whatwg_url_userinfo_in_an_upstream_address_is_an_uncompared_site() {
    for url in WHATWG_USERINFO_URLS {
        let desired: GatewayConfig = serde_json::from_value(json!({
            "upstreams": [{
                "id": "pool",
                "namespace": "ferrum",
                "targets": [{"host": "10.0.0.1", "port": 8080}],
                "service_discovery": {
                    "provider": "consul",
                    "consul": {"address": url, "service_name": "orders"},
                },
            }],
        }))
        .unwrap();
        let mut body = document("ferrum", KEY_ID, json!([]), json!([]));
        body["upstreams"] = serde_json::to_value(&desired.upstreams).unwrap();
        body["counts"]["upstreams"] = json!(1);
        body["upstreams"][0]["service_discovery"]["consul"]["address"] = json!(fp('e'));
        let export = ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap();
        let view = export.live_view_with(&desired, &desired).unwrap();

        assert_eq!(
            uncompared_sites(&view),
            [(
                "pool".to_string(),
                "/service_discovery/consul/address".to_string()
            )],
            "{url:?}"
        );
        assert!(view.masked_ancestors.is_empty(), "{url:?}");
        let diffs = compute_diff(&desired, &view.actual).unwrap();
        assert!(diffs.is_empty(), "{url:?}: {diffs:?}");
    }
}

/// Edge sweeps URL userinfo with its own parser only in a plugin's `config`,
/// not its labels. Text the parser reads a username from is an uncompared
/// site in `config`, but in a label a fingerprint-shaped live value is an
/// ordinary change and must stay in the diff.
#[test]
fn parser_userinfo_sites_cover_plugin_config_but_not_labels() {
    for text in [
        "https: contact ops@example.com",
        "https:///svc:SYNTHETIC-URL-PASSWORD@collector.internal:4318/v1",
    ] {
        let desired: GatewayConfig = serde_json::from_value(json!({
            "plugin_configs": [{
                "id": "mock",
                "namespace": "ferrum",
                "plugin_name": "response_mock",
                "scope": "global",
                "labels": {"contact": text},
                "config": {"rules": [{"path": "/help", "status_code": 200, "body": text}]},
            }],
        }))
        .unwrap();
        let mut live = serde_json::to_value(&desired.plugin_configs[0]).unwrap();
        live["labels"]["contact"] = json!(fp('a'));
        live["config"]["rules"][0]["body"] = json!(fp('b'));
        let body = document("ferrum", KEY_ID, json!([]), json!([live])).to_string();
        let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
        let view = export.live_view_with(&desired, &desired).unwrap();

        assert_eq!(
            uncompared_sites(&view),
            [("mock".to_string(), "/config/rules/0/body".to_string())],
            "{text:?}"
        );
        assert_eq!(view.actual.plugin_configs[0].labels["contact"], fp('a'));
        let diffs = compute_diff(&desired, &view.actual).unwrap();
        assert_eq!(diffs.len(), 1, "{text:?}: {diffs:?}");
        assert_eq!(diffs[0].id, "mock");
        assert_eq!(diffs[0].action, DiffAction::Modify);
    }
}

#[test]
fn a_whole_value_fingerprinted_around_a_secret_is_never_authoritative() {
    let desired: GatewayConfig = serde_json::from_value(json!({
        "plugin_configs": [{
            "id": "otel",
            "namespace": "ferrum",
            "plugin_name": "otel_tracing",
            "scope": "global",
            "config": { "headers": { "x-api-key": PLACEHOLDER, "x-trace": "trace-enabled" } },
        }],
    }))
    .unwrap();
    let mut plugin = live_plugin(&fp('e'), "grpc");
    plugin["config"] = json!({ "headers": fp('c') });
    let body = document("ferrum", KEY_ID, json!([]), json!([plugin])).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();

    assert_eq!(view.masked_ancestors.len(), 1);
    assert_eq!(view.masked_ancestors[0].pointer, "/config/headers");
    assert_eq!(view.uncompared.len(), 1);

    let exports = [export];
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&exports[0]);
    let summary = SecretFingerprintSummary::evaluate(&exports, 1, Some(&baseline), &desired)
        .with_masked_ancestors(view.masked_ancestors.len());
    // The baseline proves the fingerprint unchanged, not its hidden contents.
    assert!(summary.verified());
    assert!(!summary.authoritative());
}

#[test]
fn a_baseline_inside_a_git_worktree_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let nested = dir.path().join("state").join("fingerprints.json");
    let found = enclosing_git_worktree(&nested);
    assert_eq!(found.as_deref(), Some(dir.path()));
}

#[test]
fn the_desired_consumer_is_projected_like_the_export() {
    let desired = desired();
    let consumer: gitforgeops::config::schema::Consumer = serde_json::from_value(json!({
        "id": "app",
        "username": "app",
        "credentials": {
            "keyauth": [{ "key": "k", "legacy": "x" }],
            "jwt": { "secret": "s" },
            "basicauth": [{ "username": "alice", "password": "p" }],
            "mtls_auth": [{ "identity": "CN=app" }, { "identity": " " }],
        },
    }))
    .unwrap();
    let projected = project_consumer_for_export(&consumer);
    assert_eq!(
        serde_json::to_value(&projected.credentials).unwrap(),
        json!({
            "jwt": [{ "secret": "s" }],
            "keyauth": [{ "key": "k" }],
            "mtls_auth": [{ "identity": "CN=app" }],
        })
    );
    let whole = project_desired_for_export(&desired);
    assert!(!whole.consumers[0].credentials.contains_key("basicauth"));
}

#[test]
fn a_baseline_detects_a_secret_that_changed_between_two_exports() {
    let desired = desired();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));

    let unchanged = baseline.compare(&export_with('a', 'b', KEY_ID), &desired);
    assert_eq!(compared_of(unchanged), (2, 0, Vec::new()));

    let changed = baseline.compare(&export_with('c', 'd', KEY_ID), &desired);
    let (_, _, changes) = compared_of(changed);
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].pointer, "/credentials/keyauth/0/key");
    assert_eq!(changes[1].pointer, "/hidden_credentials_fingerprint");
    for change in &changes {
        assert_eq!(change.kind, "Consumer");
        assert_eq!(change.id, "app");
        assert_eq!(change.change, SecretChangeKind::Changed);
    }
}

#[test]
fn a_rotated_gateway_key_or_a_missing_entry_is_not_comparable() {
    let desired = desired();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));

    let rotated = baseline.compare(&export_with('a', 'b', ROTATED_KEY_ID), &desired);
    assert_eq!(rotated, NamespaceSecretComparison::KeyChanged);

    let empty = FingerprintBaseline::default();
    let missing = empty.compare(&export_with('a', 'b', KEY_ID), &desired);
    assert_eq!(missing, NamespaceSecretComparison::NoBaseline);
}

#[test]
fn added_removed_and_unbaselined_secrets_are_reported_separately() {
    let desired = desired();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));
    baseline
        .namespaces
        .get_mut("ferrum")
        .unwrap()
        .resources
        .remove("PluginConfig");

    let consumers = json!([live_consumer(&[fp('a'), fp('c')], &fp('b'))]);
    let plugins = json!([live_plugin(&fp('e'), "grpc")]);
    let body = document("ferrum", KEY_ID, consumers, plugins).to_string();
    let grown = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let (compared, not_in_baseline, changes) = compared_of(baseline.compare(&grown, &desired));
    assert_eq!((compared, not_in_baseline), (1, 1));
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].pointer, "/credentials/keyauth/1/key");
    assert_eq!(changes[0].change, SecretChangeKind::Added);

    let shrunk = baseline.compare(&export_with('a', 'b', KEY_ID), &desired);
    assert_eq!(compared_of(shrunk), (1, 1, Vec::new()));

    let mut wider = FingerprintBaseline::default();
    wider.record(&grown);
    let removed = wider.compare(&export_with('a', 'b', KEY_ID), &desired);
    let (_, _, changes) = compared_of(removed);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].pointer, "/credentials/keyauth/1/key");
    assert_eq!(changes[0].change, SecretChangeKind::Removed);
}

#[test]
fn undeclared_resources_are_left_to_the_ordinary_diff() {
    let empty = GatewayConfig::default();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));
    let comparison = baseline.compare(&export_with('c', 'd', KEY_ID), &empty);
    assert_eq!(compared_of(comparison), (0, 0, Vec::new()));
}

#[test]
fn a_baseline_round_trips_through_a_file_and_rejects_malformed_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fingerprints.json");
    assert_eq!(FingerprintBaseline::load(&path).unwrap(), None);

    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));
    baseline.write(&path).unwrap();
    let loaded = FingerprintBaseline::load(&path).unwrap().unwrap();
    assert_eq!(loaded, baseline);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(BASELINE_FORMAT));
    assert!(!text.contains(PLACEHOLDER));

    let mut wrong_format = serde_json::to_value(&baseline).unwrap();
    wrong_format["format"] = json!("something-else/v9");
    let error = FingerprintBaseline::from_json(&wrong_format.to_string()).unwrap_err();
    assert!(error.to_string().contains("something-else/v9"), "{error}");

    let mut bad_value = serde_json::to_value(&baseline).unwrap();
    bad_value["namespaces"]["ferrum"]["resources"]["Consumer"]["app"]["/x"] = json!("plain");
    assert!(FingerprintBaseline::from_json(&bad_value.to_string()).is_err());

    let mut bad_kind = serde_json::to_value(&baseline).unwrap();
    bad_kind["namespaces"]["ferrum"]["resources"]["Gadget"] = json!({});
    assert!(FingerprintBaseline::from_json(&bad_kind.to_string()).is_err());

    let mut unknown_field = serde_json::to_value(&baseline).unwrap();
    unknown_field["extra"] = json!(true);
    assert!(FingerprintBaseline::from_json(&unknown_field.to_string()).is_err());
}

/// Ferrum Edge v0.9.21 and later keys fingerprints from
/// `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` and uses a random key per
/// process without it, so a restart (or a replica with another key) changes
/// the key id and every fingerprint at once. That is unverified, never drift:
/// no secret change is reported, and the note tells the operator to set the
/// shared fingerprint secret on the gateway.
#[test]
fn a_gateway_restarted_with_a_random_fingerprint_key_is_unverified_not_drift() {
    use gitforgeops::config::repo_config::DriftAlertOn;
    use gitforgeops::verdict::{DiffExit, DriftVerdict};

    let desired = desired();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));

    // Every fingerprint differs under the new process's key.
    let restarted = export_with('c', 'd', ROTATED_KEY_ID);
    let view = restarted.live_view_with(&desired, &desired).unwrap();
    assert!(
        compute_diff(&project_desired_for_export(&desired), &view.actual)
            .unwrap()
            .is_empty()
    );
    let exports = [restarted];
    let summary = SecretFingerprintSummary::evaluate(
        &exports,
        view.uncompared.len(),
        Some(&baseline),
        &desired,
    );
    assert!(summary.key_changed);
    assert!(summary.changes.is_empty(), "{:?}", summary.changes);
    assert!(!summary.verified());
    assert!(summary.notes.iter().any(|note| note.contains("not drifted")
        && note.contains("FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET")));

    let alert = DriftAlertOn::default();
    let drift = DriftVerdict::evaluate(&alert, &[], &[], &[])
        .with_secret_changes(&alert, summary.changes.len());
    assert!(!drift.has_drift());
    let exit = DiffExit::evaluate(
        &drift,
        summary.authoritative(),
        summary.baseline_invalidated(),
        summary.verified(),
        false,
    );
    assert_eq!(exit, DiffExit::BaselineInvalidated);
    assert_ne!(exit.exit_code(), gitforgeops::verdict::DRIFT_EXIT_CODE);
}

#[test]
fn the_summary_is_unverified_without_a_complete_baseline() {
    let desired = desired();
    let export = export_with('a', 'b', KEY_ID);
    let uncompared = export
        .live_view_with(&desired, &desired)
        .unwrap()
        .uncompared
        .len();
    let exports = [export];

    let none = SecretFingerprintSummary::evaluate(&exports, uncompared, None, &desired);
    assert!(!none.verified());
    assert!(none.changes.is_empty());
    assert!(!none.baseline_invalidated());

    let mut baseline = FingerprintBaseline::default();
    baseline.record(&exports[0]);
    let complete =
        SecretFingerprintSummary::evaluate(&exports, uncompared, Some(&baseline), &desired);
    assert!(complete.verified());
    assert!(!complete.baseline_invalidated());
    assert!(complete.notes.is_empty());

    let rotated = [export_with('a', 'b', ROTATED_KEY_ID)];
    let key_changed =
        SecretFingerprintSummary::evaluate(&rotated, uncompared, Some(&baseline), &desired);
    assert!(!key_changed.verified());
    assert!(key_changed.key_changed);
    assert!(key_changed.baseline_invalidated());
    assert!(key_changed.notes[0].contains("fingerprint key changed"));

    // A key change is never verified, even with nothing to compare.
    let empty = GatewayConfig::default();
    let rekeyed = SecretFingerprintSummary::evaluate(&rotated, 0, Some(&baseline), &empty);
    assert!(!rekeyed.verified());

    let nothing_fingerprinted = SecretFingerprintSummary::evaluate(&exports, 0, None, &desired);
    assert!(nothing_fingerprinted.verified());
}

#[test]
fn a_cached_export_is_never_compared_with_the_baseline() {
    let desired = desired();
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&export_with('a', 'b', KEY_ID));

    let consumers = json!([live_consumer(&[fp('c')], &fp('d'))]);
    let mut body = document("ferrum", KEY_ID, consumers, json!([]));
    body["source"] = json!("cached");
    let cached = ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap();
    let summary = SecretFingerprintSummary::evaluate(&[cached], 2, Some(&baseline), &desired);
    assert!(summary.changes.is_empty());
    assert!(!summary.baseline_complete);
    assert!(!summary.verified());
}

// --- Viewer credential --------------------------------------------------------

fn viewer_env(url: &str) -> EnvConfig {
    EnvConfig {
        gateway_url: Some(url.to_string()),
        admin_jwt_viewer_secret: Some(VIEWER_SECRET.to_string()),
        allow_insecure_http: true,
        gateway_max_retries: 0,
        ..EnvConfig::default()
    }
}

#[test]
fn the_viewer_secret_is_checked_without_echoing_either_value() {
    let mut env = viewer_env("https://gateway.example:9000");
    assert_eq!(check_viewer_secret(&env).unwrap(), VIEWER_SECRET);

    env.admin_jwt_viewer_secret = None;
    let missing = check_viewer_secret(&env).unwrap_err().to_string();
    assert!(missing.contains("FERRUM_ADMIN_JWT_VIEWER_SECRET"));

    env.admin_jwt_viewer_secret = Some("short-viewer-secret".to_string());
    let short = check_viewer_secret(&env).unwrap_err().to_string();
    assert!(short.contains("at least 32"), "{short}");
    assert!(!short.contains("short-viewer-secret"), "{short}");

    env.admin_jwt_viewer_secret = Some(ADMIN_SECRET.to_string());
    env.admin_jwt_secret = Some(ADMIN_SECRET.to_string());
    let same = check_viewer_secret(&env).unwrap_err().to_string();
    assert!(same.contains("must differ"), "{same}");
    assert!(!same.contains(ADMIN_SECRET), "{same}");
}

#[test]
fn a_viewer_client_needs_no_admin_secret() {
    let env = viewer_env("https://gateway.example:9000");
    assert!(env.admin_jwt_secret.is_none());
    assert!(AdminClient::new_viewer_scoped(&env, ["ferrum"]).is_ok());
    assert!(AdminClient::new_scoped(&env, ["ferrum"]).is_err());
}

#[test]
fn export_refusals_name_what_to_check() {
    let api_error = |status| Error::ApiError {
        status,
        message: "refused".to_string(),
    };
    let missing = explain_config_export_refusal(404, "ferrum", api_error(404)).to_string();
    assert!(
        missing.contains("GET /config/export") && missing.contains("Upgrade the gateway"),
        "{missing}"
    );
    let unauthorized = explain_config_export_refusal(401, "ferrum", api_error(401)).to_string();
    assert!(unauthorized.contains("FERRUM_ADMIN_JWT_VIEWER_SECRET"));
    let forbidden = explain_config_export_refusal(403, "ferrum", api_error(403)).to_string();
    assert!(forbidden.contains("FERRUM_ADMIN_JWT_VIEWER_NAMESPACES"));
    let other = explain_config_export_refusal(500, "ferrum", api_error(500));
    assert!(matches!(other, Error::ApiError { status: 500, .. }));
}

/// Serve one canned export to every request and record the request heads.
fn spawn_export_stub(body: String, cached: bool, requests: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 8192];
            let mut n = 0;
            while !buf[..n].windows(4).any(|bytes| bytes == b"\r\n\r\n") && n < buf.len() {
                match stream.read(&mut buf[n..]) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => n += read,
                }
            }
            requests
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            let provenance = if cached {
                "x-data-source: cached\r\n"
            } else {
                "x-data-source: database\r\n"
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\n{provenance}content-type: application/json\r\n\
                 connection: close\r\ncontent-length: {}\r\n\r\n{}",
                body.len(),
                body
            );
        }
    });
    format!("http://{addr}")
}

fn bearer_token(request: &str) -> String {
    request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().trim_start_matches("Bearer ").to_string())
        })
        .expect("authorization header")
}

fn verifies_under(token: &str, secret: &str) -> Option<Value> {
    let validation = Validation::new(Algorithm::HS256);
    let key = DecodingKey::from_secret(secret.as_bytes()).ok()?;
    decode::<Value>(token, &key, &validation)
        .ok()
        .map(|data| data.claims)
}

#[tokio::test]
async fn the_export_is_read_with_a_viewer_token_and_cached_data_is_flagged() {
    let consumers = json!([live_consumer(&[fp('a')], &fp('b'))]);
    let body = document("ferrum", KEY_ID, consumers, json!([])).to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let url = spawn_export_stub(body, true, Arc::clone(&requests));
    let mut env = viewer_env(&url);
    env.admin_jwt_secret = Some(ADMIN_SECRET.to_string());
    let client = AdminClient::new_viewer_scoped(&env, ["ferrum"]).unwrap();

    let endpoint = ExportEndpoint::from_env(&env).unwrap();
    assert_eq!(endpoint.as_str(), format!("{url}/config/export"));
    let export = client.get_config_export(&endpoint, "ferrum").await.unwrap();
    assert!(export.cached);
    assert!(client.served_from_cache());
    assert_eq!(export.fingerprints().resources["Consumer"]["app"].len(), 2);

    let request = requests.lock().unwrap()[0].clone();
    assert!(request.starts_with("GET /config/export "), "{request}");
    let lowered = request.to_ascii_lowercase();
    assert!(lowered.contains("x-ferrum-namespace: ferrum"));
    let token = bearer_token(&request);
    let claims = verifies_under(&token, VIEWER_SECRET).expect("signed with the viewer secret");
    assert_eq!(claims["role"], VIEWER_ROLE);
    assert_eq!(claims["ns"], json!(["ferrum"]));
    assert!(verifies_under(&token, ADMIN_SECRET).is_none());
}

#[test]
fn the_viewer_token_is_sent_only_over_https_or_to_a_loopback_ip() {
    for accepted in [
        "https://gateway.example:9000",
        "https://gateway.example:9000/admin/",
        "http://127.0.0.1:9000",
        "http://127.8.9.10:9000",
        "http://[::1]:9000",
    ] {
        let endpoint = ExportEndpoint::from_gateway_url(accepted).unwrap();
        assert!(endpoint.as_str().ends_with("/config/export"), "{accepted}");
        assert!(!endpoint.as_str().contains("//config"), "{accepted}");
    }
    for refused in [
        "http://gateway.example:9000",
        "http://localhost:9000",
        "http://10.0.0.1:9000",
        "ftp://127.0.0.1:9000",
        "https://user:pass@gateway.example:9000",
        "not a url",
    ] {
        let result = ExportEndpoint::from_gateway_url(refused);
        assert!(result.is_err(), "{refused}");
    }
    let error = ExportEndpoint::from_gateway_url("http://localhost:9000").unwrap_err();
    assert!(error.to_string().contains("literal loopback IP"), "{error}");
    // The export endpoint's own refusals: the scheme is named, embedded
    // credentials get their own message, and neither echoes the URL.
    let error = ExportEndpoint::from_gateway_url("ftp://127.0.0.1:9000")
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("viewer token to a ftp:// gateway URL"),
        "{error}"
    );
    let error = ExportEndpoint::from_gateway_url("https://user:pass@gateway.example:9000")
        .unwrap_err()
        .to_string();
    assert!(error.contains("must not embed credentials"), "{error}");
    assert!(
        !error.contains("pass") && !error.contains("gateway.example"),
        "{error}"
    );
}

/// The endpoint embeds `FERRUM_GATEWAY_URL`, an environment secret, so its
/// `Debug` must not render the host, port or path prefix it names.
#[test]
fn export_endpoint_debug_redacts_the_gateway_url() {
    let endpoint = ExportEndpoint::from_gateway_url("https://secret.internal:9443/admin").unwrap();
    let rendered = format!("{endpoint:?}");
    assert!(!rendered.contains("secret.internal"), "{rendered}");
    assert!(!rendered.contains("9443"), "{rendered}");
    assert!(!rendered.contains("/admin"), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
}

// --- Edge v0.9.21's widened export projection --------------------------------

/// Not key material: a label-only PEM frame the TLS-material sweep matches.
const INLINE_KEY: &str = concat!(
    "-----BEGIN ",
    "PRIVATE KEY-----\nnot-key-material\n-----END ",
    "PRIVATE KEY-----"
);

/// A repository with every kind of site Edge v0.9.21's projection withholds
/// and v0.9.20's does not: client-presented trigger operands, a custom plugin's
/// scalar leaves, a new built-in path (`request_termination`
/// `trigger.header_value`) and inline TLS key material on an Upstream.
fn widened_desired() -> GatewayConfig {
    serde_json::from_value(json!({
        "plugin_configs": [
            {
                "id": "gate",
                "namespace": "ferrum",
                "plugin_name": "key_auth",
                "scope": "global",
                "config": {},
                "trigger": {"when": {"all": [
                    {"match": {"header": {
                        "name": "x-skip",
                        "value": {"exact": ["shared-skip-value"], "case_insensitive": true},
                    }}},
                    {"not": {"match": {"query": {"name": "t", "value": {"regex": "^tok"}}}}},
                    {"match": {"path": {"prefix": ["/api"]}}},
                ]}},
            },
            {
                "id": "custom",
                "namespace": "ferrum",
                "plugin_name": "acme_widget",
                "scope": "global",
                "config": {
                    "mode": "strict",
                    "retries": 3,
                    "enabled": true,
                    "nested": {"labels": ["a"]},
                    "unset": null,
                },
            },
            {
                "id": "term",
                "namespace": "ferrum",
                "plugin_name": "request_termination",
                "scope": "global",
                "config": {
                    "status_code": 403,
                    "trigger": {"header_name": "x-kill", "header_value": "kill-switch-1"},
                },
            },
        ],
        "upstreams": [{
            "id": "pool",
            "namespace": "ferrum",
            "targets": [{"host": "10.0.0.1", "port": 8080}],
            "backend_tls_client_key_path": INLINE_KEY,
        }],
    }))
    .unwrap()
}

/// `widened_desired` exported literally (as v0.9.20 does), with `edit`
/// applied to the serialized rows.
fn widened_export(edit: impl FnOnce(&mut Value)) -> ConfigExport {
    let desired = widened_desired();
    let plugins = serde_json::to_value(&desired.plugin_configs).unwrap();
    let mut body = document("ferrum", KEY_ID, json!([]), plugins);
    body["upstreams"] = serde_json::to_value(&desired.upstreams).unwrap();
    body["counts"]["upstreams"] = json!(1);
    edit(&mut body);
    ConfigExport::from_response(&body.to_string(), "ferrum", false).unwrap()
}

fn uncompared_sites(view: &gitforgeops::config_export::ExportLiveView) -> Vec<(String, String)> {
    view.uncompared
        .iter()
        .map(|site| (site.id.clone(), site.pointer.clone()))
        .collect()
}

/// Edge fingerprints every `api_chargeback_sink` insert query parameter.
/// The repository keeps them literal (they are ClickHouse settings), so each
/// fingerprinted one is put back and counted as uncompared, never drift.
#[test]
fn fingerprinted_chargeback_query_params_are_uncompared_not_drift() {
    let desired: GatewayConfig = serde_json::from_value(json!({
        "plugin_configs": [{
            "id": "sink",
            "namespace": "ferrum",
            "plugin_name": "api_chargeback_sink",
            "scope": "global",
            "config": {"clickhouse": {"insert_query_params": {
                "async_insert": "1",
                "date_time_input_format": "best_effort"
            }}},
        }],
    }))
    .unwrap();
    let mut live = serde_json::to_value(&desired.plugin_configs[0]).unwrap();
    let pointers = [
        "/config/clickhouse/insert_query_params/async_insert",
        "/config/clickhouse/insert_query_params/date_time_input_format",
    ];
    for pointer in pointers {
        *live.pointer_mut(pointer).unwrap() = json!(fp('e'));
    }
    let body = document("ferrum", KEY_ID, json!([]), json!([live])).to_string();
    let export = ConfigExport::from_response(&body, "ferrum", false).unwrap();
    let view = export.live_view_with(&desired, &desired).unwrap();
    let mut uncompared: Vec<&str> = view
        .uncompared
        .iter()
        .map(|site| site.pointer.as_str())
        .collect();
    uncompared.sort_unstable();
    assert_eq!(uncompared, pointers);
    assert!(view.masked_ancestors.is_empty());
    let diffs = compute_diff(&desired, &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");
}

#[test]
fn widened_edge_fingerprints_are_uncompared_not_drift() {
    let desired = widened_desired();
    let export = widened_export(|body| {
        let plugins = &mut body["plugin_configs"];
        let gate = &mut plugins[0]["trigger"]["when"]["all"];
        gate[0]["match"]["header"]["value"]["exact"][0] = json!(fp('1'));
        gate[1]["not"]["match"]["query"]["value"]["regex"] = json!(fp('2'));
        let custom = &mut plugins[1]["config"];
        custom["mode"] = json!(fp('3'));
        custom["retries"] = json!(fp('4'));
        custom["enabled"] = json!(fp('5'));
        custom["nested"]["labels"][0] = json!(fp('6'));
        plugins[2]["config"]["trigger"]["header_value"] = json!(fp('7'));
        body["upstreams"][0]["backend_tls_client_key_path"] = json!(fp('8'));
    });
    let view = export.live_view_with(&desired, &desired).unwrap();

    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");
    assert!(
        view.masked_ancestors.is_empty(),
        "{:?}",
        view.masked_ancestors
    );
    let mut sites = uncompared_sites(&view);
    sites.sort();
    let expected: Vec<(String, String)> = [
        ("custom", "/config/enabled"),
        ("custom", "/config/mode"),
        ("custom", "/config/nested/labels/0"),
        ("custom", "/config/retries"),
        ("gate", "/trigger/when/all/0/match/header/value/exact/0"),
        ("gate", "/trigger/when/all/1/not/match/query/value/regex"),
        ("pool", "/backend_tls_client_key_path"),
        ("term", "/config/trigger/header_value"),
    ]
    .into_iter()
    .map(|(id, pointer)| (id.to_string(), pointer.to_string()))
    .collect();
    assert_eq!(sites, expected);

    // Unverified, never drift: `diff --exit-on-drift` exits 6 here, not 2.
    let exports = [export];
    let summary = SecretFingerprintSummary::evaluate(&exports, sites.len(), None, &desired);
    assert!(!summary.verified());
    assert!(!summary.baseline_invalidated());

    // A baseline recorded from the same export covers every new site.
    let mut baseline = FingerprintBaseline::default();
    baseline.record(&exports[0]);
    let proven =
        SecretFingerprintSummary::evaluate(&exports, sites.len(), Some(&baseline), &desired);
    assert!(proven.verified());
    assert!(proven.changes.is_empty(), "{:?}", proven.changes);
}

#[test]
fn a_gateway_that_sends_widened_sites_literally_is_compared_as_usual() {
    // A v0.9.20 gateway does not fingerprint these sites. Predicting them
    // must neither hide a changed value nor count anything as uncompared.
    let desired = widened_desired();
    let view = widened_export(|_| {})
        .live_view_with(&desired, &desired)
        .unwrap();
    assert!(view.uncompared.is_empty(), "{:?}", view.uncompared);
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");

    let view = widened_export(|body| {
        body["plugin_configs"][1]["config"]["retries"] = json!(5);
        let header = &mut body["plugin_configs"][0]["trigger"]["when"]["all"][0];
        header["match"]["header"]["value"]["exact"][0] = json!("another-value");
    })
    .live_view_with(&desired, &desired)
    .unwrap();
    assert!(view.uncompared.is_empty(), "{:?}", view.uncompared);
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    let ids: Vec<&str> = diffs.iter().map(|diff| diff.id.as_str()).collect();
    assert_eq!(ids.len(), 2, "{diffs:?}");
    assert!(
        ids.contains(&"custom") && ids.contains(&"gate"),
        "{diffs:?}"
    );
}

#[test]
fn a_fingerprint_at_a_visible_trigger_predicate_is_still_drift() {
    // Edge keeps `path`, `method`, `host` and other routing predicates
    // visible, so a fingerprint there is a changed value, not a withheld one.
    let desired = widened_desired();
    let view = widened_export(|body| {
        let path = &mut body["plugin_configs"][0]["trigger"]["when"]["all"][2];
        path["match"]["path"]["prefix"][0] = json!(fp('9'));
    })
    .live_view_with(&desired, &desired)
    .unwrap();
    assert!(view.uncompared.is_empty(), "{:?}", view.uncompared);
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_eq!(diffs[0].id, "gate");
    assert_eq!(diffs[0].details[0].field, "trigger");
}

/// Edge keeps `external_identity` and `external_identity_authority` visible
/// (`TRIGGER_VISIBLE_PREDICATES`): they compare an authenticated principal and
/// its verifying realm, which a client cannot assert. A fingerprint there is
/// therefore a changed value, never a withheld secret site.
#[test]
fn external_identity_trigger_predicates_are_visible_not_secret_sites() {
    let desired: GatewayConfig = serde_json::from_value(json!({
        "plugin_configs": [{
            "id": "partner",
            "namespace": "ferrum",
            "plugin_name": "rate_limiting",
            "scope": "global",
            "config": {},
            "trigger": {"when": {"all": [
                {"match": {"external_identity": {"value": {"exact": ["partner-service"]}}}},
                {"match": {"external_identity_authority": [
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                ]}},
                {"match": {"consumer": {"value": {"exact": ["partner"]}}}},
            ]}},
        }],
    }))
    .unwrap();
    let live_view = |pointer: Option<&str>| {
        let mut plugins = serde_json::to_value(&desired.plugin_configs).unwrap();
        if let Some(pointer) = pointer {
            *plugins.pointer_mut(pointer).unwrap() = json!(fp('a'));
        }
        let body = document("ferrum", KEY_ID, json!([]), plugins).to_string();
        ConfigExport::from_response(&body, "ferrum", false)
            .unwrap()
            .live_view_with(&desired, &desired)
    };

    // Sent literally: compared, in sync, nothing uncompared.
    let view = live_view(None).unwrap();
    assert!(view.uncompared.is_empty(), "{:?}", view.uncompared);
    assert!(view.masked_ancestors.is_empty());
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert!(diffs.is_empty(), "{diffs:?}");

    // A fingerprinted operand is drift on `trigger`.
    for pointer in [
        "/0/trigger/when/all/0/match/external_identity/value/exact/0",
        "/0/trigger/when/all/1/match/external_identity_authority/0",
    ] {
        let view = live_view(Some(pointer)).unwrap();
        assert!(
            view.uncompared.is_empty(),
            "{pointer}: {:?}",
            view.uncompared
        );
        assert!(view.masked_ancestors.is_empty(), "{pointer}");
        let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
        assert_eq!(diffs.len(), 1, "{pointer}: {diffs:?}");
        assert_eq!(diffs[0].id, "partner");
        assert_eq!(diffs[0].details[0].field, "trigger");
    }

    // A whole predicate (or its leaf) fingerprinted is not put back from the
    // repository as a withheld value, so the typed decode refuses the row,
    // exactly as for the long-visible `consumer` predicate. Were the new keys
    // unknown, the declared value would be substituted and the row counted
    // as uncompared (or a masked ancestor), hiding a changed authority.
    for pointer in [
        "/0/trigger/when/all/0/match/external_identity",
        "/0/trigger/when/all/0/match",
        "/0/trigger/when/all/1/match/external_identity_authority",
        "/0/trigger/when/all/1/match",
        "/0/trigger/when/all/2/match/consumer",
    ] {
        assert!(live_view(Some(pointer)).is_err(), "{pointer}");
    }
}

/// The generic placeholder/userinfo scan must not reach into a visible
/// trigger predicate: Edge exports it verbatim, so a fingerprint-shaped live
/// operand is a changed value even when the declared operand looks like a URL
/// with userinfo. Client-field operands stay predicted sites.
#[test]
fn visible_trigger_predicates_are_excluded_from_the_generic_secret_scan() {
    let desired: GatewayConfig = serde_json::from_value(json!({
        "plugin_configs": [{
            "id": "partner",
            "namespace": "ferrum",
            "plugin_name": "rate_limiting",
            "scope": "global",
            "config": {},
            "trigger": {"when": {"all": [
                {"match": {"external_identity": {"value": {"exact": ["https://alice@example.test"]}}}},
                {"not": {"match": {"consumer": {"value": {"prefix": ["https://bob@example.test"]}}}}},
                {"match": {"header": {"name": "x-skip", "value": {"exact": ["https://carol@example.test"]}}}},
            ]}},
        }],
    }))
    .unwrap();
    let mut plugins = serde_json::to_value(&desired.plugin_configs).unwrap();
    for pointer in [
        "/0/trigger/when/all/0/match/external_identity/value/exact/0",
        "/0/trigger/when/all/1/not/match/consumer/value/prefix/0",
        "/0/trigger/when/all/2/match/header/value/exact/0",
    ] {
        *plugins.pointer_mut(pointer).unwrap() = json!(fp('b'));
    }
    let body = document("ferrum", KEY_ID, json!([]), plugins).to_string();
    let view = ConfigExport::from_response(&body, "ferrum", false)
        .unwrap()
        .live_view_with(&desired, &desired)
        .unwrap();

    // Only the client-field operand is withheld (and so uncompared).
    let uncompared: Vec<&str> = view
        .uncompared
        .iter()
        .map(|site| site.pointer.as_str())
        .collect();
    assert_eq!(
        uncompared,
        ["/trigger/when/all/2/match/header/value/exact/0"]
    );
    assert!(view.masked_ancestors.is_empty());
    let diffs = compute_diff(&project_desired_for_export(&desired), &view.actual).unwrap();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_eq!(diffs[0].id, "partner");
    assert_eq!(diffs[0].details[0].field, "trigger");
}

/// #801: a viewer export fingerprints every transformer rule `key`, so an
/// imported export must not turn the fingerprint into a rule name. Import
/// refuses it before staging both with and without
/// `--allow-plaintext-plugin-config`, writing nothing.
#[test]
fn importing_a_viewer_export_never_treats_a_key_fingerprint_as_a_name() {
    let cases = [
        (
            "query-cleanup",
            "request_transformer",
            json!({"rules": [
                {"operation": "remove", "target": "query", "key": fp('a')}
            ]}),
            "config.rules.[0].key",
        ),
        (
            "mesh-req-headers",
            "mesh_route_dispatch",
            json!({"rules": [{
                "request_transform": [
                    {"operation": "remove", "target": "header", "key": fp('b')}
                ]
            }]}),
            "config.rules.[0].request_transform.[0].key",
        ),
        (
            "mesh-resp-headers",
            "mesh_route_dispatch",
            json!({"rules": [{
                "response_transform": [
                    {"operation": "remove", "target": "header", "key": fp('c')}
                ]
            }]}),
            "config.rules.[0].response_transform.[0].key",
        ),
    ];
    for (id, plugin_name, config, expected_path) in cases {
        let plugins = json!([{
            "id": id,
            "plugin_name": plugin_name,
            "namespace": "ferrum",
            "scope": "global",
            "enabled": true,
            "config": config,
        }]);
        let source = tempfile::tempdir().unwrap();
        let export_path = source.path().join("export.json");
        std::fs::write(
            &export_path,
            serde_json::to_string(&document("ferrum", KEY_ID, json!([]), plugins)).unwrap(),
        )
        .unwrap();
        // Refused before anything is staged, with or without the plugin's
        // plaintext allowance: the fingerprint is not the name, and the name
        // cannot be recovered from it.
        for allowance in [vec![], vec![plugin_name.to_string()]] {
            let output = source.path().join("resources");
            let bundle = source.path().join("migration.json");
            let error = gitforgeops::import::from_file::import_from_file(
                &export_path,
                &output,
                Some(&bundle),
                &gitforgeops::import::ImportPassthroughPolicy::strict(),
                &allowance,
            )
            .expect_err("a fingerprint at a rule name is never imported")
            .to_string();
            assert!(
                error.contains("key fingerprints")
                    && error.contains(expected_path)
                    && error.contains("unredacted backup"),
                "{id}: {error}"
            );
            assert!(!output.exists() && !bundle.exists());
        }
    }
}
