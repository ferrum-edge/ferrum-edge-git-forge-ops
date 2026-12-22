//! Security-audit and best-practice analysis (`src/diff/security.rs`,
//! `src/diff/best_practice.rs`). The literal-credential and scope-resolution
//! regressions live in `diff_tests.rs`; this file covers the plugin-config and
//! schema-field checks added on top of them.

use gitforgeops::config::schema::{
    BackendScheme, GatewayConfig, HealthCheckConfig, PassiveHealthCheck, PluginAssociation,
    PluginConfig, PluginScope, PluginTrigger, Proxy, ServiceDiscoveryConfig, Upstream,
};
use gitforgeops::diff::best_practice::check_best_practices;
use gitforgeops::diff::security::{audit_security, audit_security_with_policy, security_blockers};
use gitforgeops::plugin_catalog::{PluginProtocol, HTTP_FAMILY_PROTOCOLS};
use gitforgeops::policy::config::{PolicyConfig, PolicyRules, RequireAuthPluginRuleConfig};

/// Fixtures go through serde rather than struct literals: every field these
/// tests do not care about has a `#[serde(default)]`, so this stays readable
/// and does not need updating each time the schema mirror grows a field.
fn from_json<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).expect("fixture must deserialize")
}

fn proxy(id: &str, scheme: Option<BackendScheme>) -> Proxy {
    let mut value = serde_json::json!({
        "id": id,
        "namespace": "ferrum",
        "listen_path": "/api",
        "backend_host": "backend.internal",
        "backend_port": 443,
    });
    if let Some(scheme) = scheme {
        value["backend_scheme"] = serde_json::json!(scheme.as_str());
    }
    from_json(value)
}

fn plugin(id: &str, name: &str, config: serde_json::Value) -> PluginConfig {
    from_json(serde_json::json!({
        "id": id,
        "namespace": "ferrum",
        "plugin_name": name,
        "scope": "global",
        "enabled": true,
        "config": config,
    }))
}

fn upstream(id: &str, target_count: usize) -> Upstream {
    let targets: Vec<serde_json::Value> = (0..target_count)
        .map(|i| serde_json::json!({"host": format!("host-{i}.internal"), "port": 8080}))
        .collect();
    from_json(serde_json::json!({
        "id": id,
        "namespace": "ferrum",
        "targets": targets,
    }))
}

fn plugins_only(configs: Vec<PluginConfig>) -> GatewayConfig {
    GatewayConfig {
        plugin_configs: configs,
        ..Default::default()
    }
}

fn messages(config: &GatewayConfig) -> Vec<String> {
    audit_security(config)
        .into_iter()
        .map(|f| f.message)
        .collect()
}

fn any_message(config: &GatewayConfig, needle: &str) -> bool {
    messages(config).iter().any(|m| m.contains(needle))
}

// ---------------------------------------------------------------------------
// Scheme-aware TLS verification
// ---------------------------------------------------------------------------

#[test]
fn tls_verify_check_is_scheme_aware() {
    // The gateway rejects `backend_tls_verify_server_cert: false` on plaintext
    // schemes outright, so flagging them here is misleading noise.
    for scheme in [BackendScheme::Http, BackendScheme::Tcp, BackendScheme::Udp] {
        let mut p = proxy("p1", Some(scheme));
        p.backend_tls_verify_server_cert = false;
        let cfg = GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        };
        assert!(
            !any_message(&cfg, "backend_tls_verify_server_cert"),
            "{scheme:?} carries no server certificate to verify"
        );
    }

    for scheme in [
        BackendScheme::Https,
        BackendScheme::Tcps,
        BackendScheme::Dtls,
    ] {
        let mut p = proxy("p1", Some(scheme));
        p.backend_tls_verify_server_cert = false;
        let cfg = GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        };
        assert!(
            any_message(&cfg, "backend_tls_verify_server_cert: false"),
            "{scheme:?} negotiates TLS, so the flag is meaningful"
        );
    }
}

#[test]
fn absent_backend_scheme_is_treated_as_https() {
    // `backend_scheme: None` means the gateway defaults to https — reading it
    // as plaintext would silently drop the check.
    let mut p = proxy("p1", None);
    p.backend_tls_verify_server_cert = false;
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    assert!(any_message(&cfg, "backend_tls_verify_server_cert: false"));
}

#[test]
fn security_audit_scans_upstreams_too() {
    let mut up = upstream("pool", 2);
    up.backend_tls_verify_server_cert = false;
    let cfg = GatewayConfig {
        upstreams: vec![up],
        ..Default::default()
    };
    let findings = audit_security(&cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "Upstream");
    assert_eq!(findings[0].namespace, "ferrum");
}

// ---------------------------------------------------------------------------
// New proxy-field findings
// ---------------------------------------------------------------------------

#[test]
fn stream_proxy_protocol_and_passthrough_are_flagged() {
    let mut p = proxy("p1", Some(BackendScheme::Tcps));
    p.stream_proxy_protocol = Some(true);
    p.passthrough = true;
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    assert!(any_message(&cfg, "stream_proxy_protocol: true"));
    assert!(any_message(&cfg, "passthrough: true"));

    let clean = GatewayConfig {
        proxies: vec![proxy("p2", Some(BackendScheme::Tcps))],
        ..Default::default()
    };
    assert!(!any_message(&clean, "stream_proxy_protocol"));
    assert!(!any_message(&clean, "passthrough"));
}

#[test]
fn auth_plugin_with_a_trigger_is_reported_as_conditional() {
    let mut auth = plugin("jwt-1", "jwt_auth", serde_json::json!({}));
    auth.trigger = Some(from_json::<PluginTrigger>(serde_json::json!({
        "when": {"match": {"path": {"prefix": ["/private"]}}},
    })));
    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", Some(BackendScheme::Https))],
        plugin_configs: vec![auth],
        ..Default::default()
    };
    let msgs = messages(&cfg);
    assert!(
        msgs.iter().any(|m| m.contains("carries a trigger")),
        "expected a conditional-auth finding, got {msgs:?}"
    );
    // ... and the proxy is reported as unauthenticated: the trigger leaves
    // every request it does not match without authentication, so the
    // conditional plugin is named but not counted.
    let msgs = auth_messages(&cfg);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(
        msgs[0].contains("runs on every request to proxy p1")
            && msgs[0].contains("not counted: jwt_auth (jwt-1)"),
        "{msgs:?}"
    );
}

#[test]
fn conditional_auth_exemption_downgrades_security_findings_with_exact_identity() {
    let mut conditional = plugin("jwt-1", "jwt_auth", serde_json::json!({}));
    conditional.trigger = Some(from_json::<PluginTrigger>(serde_json::json!({
        "when": {"match": {"path": {"prefix": ["/private"]}}},
    })));
    let mut other_namespace = proxy("p1", Some(BackendScheme::Https));
    other_namespace.namespace = "other".to_string();
    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", Some(BackendScheme::Https)), other_namespace],
        plugin_configs: vec![conditional],
        ..Default::default()
    };
    let mut policy = PolicyConfig::default();
    policy
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/p1".to_string()];

    let findings = audit_security_with_policy(&cfg, Some(&policy));
    let exempt = findings
        .iter()
        .filter(|finding| finding.namespace == "ferrum" && finding.kind == "Proxy")
        .collect::<Vec<_>>();
    assert_eq!(exempt.len(), 2, "{findings:?}");
    assert!(exempt.iter().all(|finding| finding.severity == "info"));
    assert!(exempt
        .iter()
        .all(|finding| finding.message.contains("exemption 'ferrum/p1'")));
    assert!(findings
        .iter()
        .filter(|finding| finding.namespace == "other" && finding.kind == "Proxy")
        .all(|finding| finding.severity == "warning"));
}

#[test]
fn conditional_auth_exemptions_downgrade_supported_stream_and_http_gaps() {
    let trigger = from_json::<PluginTrigger>(serde_json::json!({
        "when": {"match": {"path": {"prefix": ["/private"]}}},
    }));
    let mut stream = proxy("stream", Some(BackendScheme::Tcp));
    stream.listen_path = None;
    stream.listen_port = Some(19001);
    stream.frontend_tls = true;
    let mut mtls = plugin("mtls-1", "mtls_auth", serde_json::json!({}));
    mtls.trigger = Some(trigger.clone());
    let stream_config = GatewayConfig {
        proxies: vec![stream],
        plugin_configs: vec![mtls],
        ..Default::default()
    };
    let mut stream_policy = PolicyConfig::default();
    stream_policy
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/stream".to_string()];

    let mut custom_policy = PolicyConfig::default();
    custom_policy.policies.require_auth_plugin.auth_plugin_names = vec!["company_sso".to_string()];
    custom_policy
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols = std::collections::BTreeMap::from([(
        "company_sso".to_string(),
        HTTP_FAMILY_PROTOCOLS.to_vec(),
    )]);
    custom_policy
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let mut custom = plugin("sso-1", "company_sso", serde_json::json!({}));
    custom.trigger = Some(trigger.clone());
    let custom_config = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![custom],
        ..Default::default()
    };

    let mut mixed_policy = PolicyConfig::default();
    mixed_policy.policies.require_auth_plugin.auth_plugin_names =
        vec!["soap_ws_security".to_string(), "company_sso".to_string()];
    mixed_policy
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols = std::collections::BTreeMap::from([(
        "company_sso".to_string(),
        vec![PluginProtocol::Grpc, PluginProtocol::WebSocket],
    )]);
    mixed_policy
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let mut conditional_custom = plugin("sso-1", "company_sso", serde_json::json!({}));
    conditional_custom.trigger = Some(trigger);
    let mixed_config = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![
            plugin(
                "soap-1",
                "soap_ws_security",
                serde_json::json!({"username_token": {"enabled": true}}),
            ),
            conditional_custom,
        ],
        ..Default::default()
    };

    for (config, policy, identity) in [
        (&stream_config, &stream_policy, "ferrum/stream"),
        (&custom_config, &custom_policy, "ferrum/api"),
        (&mixed_config, &mixed_policy, "ferrum/api"),
    ] {
        let findings = audit_security_with_policy(config, Some(policy));
        let auth_findings = findings
            .iter()
            .filter(|finding| {
                finding.kind == "Proxy"
                    && finding.namespace == "ferrum"
                    && finding.message.contains("conditional")
            })
            .collect::<Vec<_>>();
        assert!(!auth_findings.is_empty(), "{findings:?}");
        assert!(
            auth_findings.iter().all(|finding| {
                finding.severity == "info"
                    && finding.message.contains(&format!("exemption '{identity}'"))
            }),
            "{findings:?}"
        );
        assert!(security_blockers(&findings).is_empty(), "{findings:?}");
    }
}

#[test]
fn conditional_auth_plugin_beside_an_unconditional_one_is_not_missing_auth() {
    let mut conditional = plugin("jwt-1", "jwt_auth", serde_json::json!({}));
    conditional.trigger = Some(from_json::<PluginTrigger>(serde_json::json!({
        "when": {"match": {"protocol": ["http1"]}},
    })));
    let key = plugin("key-1", "key_auth", serde_json::json!({}));
    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", Some(BackendScheme::Https))],
        plugin_configs: vec![conditional, key],
        ..Default::default()
    };
    assert!(auth_messages(&cfg).is_empty());
    // The conditional instance is still surfaced for review.
    assert!(any_message(&cfg, "has a conditional jwt_auth plugin jwt-1"));
}

// ---------------------------------------------------------------------------
// Plugin name and configuration findings
// ---------------------------------------------------------------------------

#[test]
fn retired_plugin_names_are_errors_and_unknown_names_are_warnings() {
    let cfg = plugins_only(vec![plugin("p-1", "oauth2_auth", serde_json::json!({}))]);
    let findings = audit_security(&cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, "error");
    assert!(findings[0].message.contains("retired"));
    assert!(findings[0].message.contains("oauth2_introspection"));

    let cfg = plugins_only(vec![plugin("p-1", "rate_limitting", serde_json::json!({}))]);
    let findings = audit_security(&cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, "warning");
    assert!(findings[0].message.contains("not a built-in plugin"));

    let cfg = plugins_only(vec![plugin("p-1", "rate_limiting", serde_json::json!({}))]);
    assert!(audit_security(&cfg).is_empty());
}

#[test]
fn waf_that_blocks_nothing_is_reported() {
    let monitor = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "monitor"}),
    )]);
    assert!(any_message(&monitor, "mode: monitor"));

    let enforce_only = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "enforce"}),
    )]);
    assert!(any_message(&enforce_only, "monitor-only"));

    let promoted = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "enforce", "default_rule_action": "enforce"}),
    )]);
    assert!(audit_security(&promoted).is_empty());
}

#[test]
fn waf_with_an_unknown_mode_is_reported_as_unknown() {
    // The gateway accepts only enforce, monitor and disabled. Any other value
    // must not be described as `enforce` with rule-action remediation (#840).
    let detect = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "detect"}),
    )]);
    let findings = audit_security(&detect);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, "error");
    assert!(findings[0].message.contains("\"detect\""), "{findings:?}");
    assert!(findings[0].message.contains("set config.mode: enforce"));
    assert!(!findings[0].message.contains("mode: enforce but"));
    assert!(!findings[0].message.contains("default_rule_action"));

    // A promoted rule pack does not make an unknown mode acceptable.
    let promoted = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "detect", "default_rule_action": "enforce"}),
    )]);
    assert!(any_message(&promoted, "\"detect\""));

    // A non-string mode is not a mode the gateway accepts either.
    let numeric = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": 1, "default_rule_action": "enforce"}),
    )]);
    assert!(any_message(
        &numeric,
        "not one of enforce, monitor or disabled"
    ));

    // The gateway matches modes case-sensitively, so `Monitor` is refused too
    // rather than being a passive monitor-mode WAF.
    let capitalised = plugins_only(vec![plugin(
        "waf-1",
        "waf",
        serde_json::json!({"mode": "Monitor"}),
    )]);
    assert!(any_message(&capitalised, "\"Monitor\""));
    assert!(!any_message(&capitalised, "never rejected"));
}

#[test]
fn non_enforcing_validators_and_ai_guards_are_reported() {
    let cfg = plugins_only(vec![
        plugin(
            "ov-1",
            "openapi_validator",
            serde_json::json!({"enforcement_mode": "log_only"}),
        ),
        plugin(
            "fw-1",
            "ai_semantic_firewall",
            serde_json::json!({"mode": "dry_run"}),
        ),
        plugin(
            "tg-1",
            "ai_tool_governor",
            serde_json::json!({"mode": "dry_run"}),
        ),
    ]);
    assert!(any_message(&cfg, "enforcement_mode: log_only"));
    assert_eq!(
        messages(&cfg)
            .iter()
            .filter(|m| m.contains("mode: dry_run"))
            .count(),
        2
    );
}

#[test]
fn ai_guards_that_never_refuse_block_like_a_dry_run() {
    for (name, config, setting) in [
        (
            "ai_semantic_firewall",
            serde_json::json!({"enabled": false}),
            "config.enabled: false",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"default_action": "warn"}),
            "default_action: warn",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"enabled": false}),
            "config.enabled: false",
        ),
        (
            "ai_prompt_shield",
            serde_json::json!({"action": "warn"}),
            "action: warn",
        ),
    ] {
        let findings = audit_security(&plugins_only(vec![plugin("guard-1", name, config)]));
        assert!(
            findings.iter().any(|finding| {
                finding.severity == "error" && finding.message.contains(setting)
            }),
            "{name}: {findings:?}"
        );
        assert!(!security_blockers(&findings).is_empty(), "{findings:?}");
    }

    let enforcing = plugins_only(vec![
        plugin("fw-1", "ai_semantic_firewall", serde_json::json!({})),
        plugin("tg-1", "ai_tool_governor", serde_json::json!({})),
        plugin(
            "shield-1",
            "ai_prompt_shield",
            serde_json::json!({"action": "redact"}),
        ),
    ]);
    assert!(!any_message(&enforcing, "no request is refused"));
}

#[test]
fn security_audit_names_an_authenticator_that_allows_a_missing_token() {
    let with = |plugins: Vec<PluginConfig>| GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: plugins,
        ..Default::default()
    };
    let optional = || {
        plugin(
            "jwks-1",
            "jwks_auth",
            serde_json::json!({"allow_missing_token": true}),
        )
    };
    let msgs = auth_messages(&with(vec![optional()]));
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(
        msgs[0].contains("jwks_auth (jwks-1) with allow_missing_token: true"),
        "{msgs:?}"
    );

    let paired = with(vec![
        optional(),
        plugin("key-1", "key_auth", serde_json::json!({})),
    ]);
    assert!(auth_messages(&paired).is_empty());
}

#[test]
fn cors_wildcard_origin_is_reported_in_both_spellings() {
    for origins in [
        serde_json::json!(["*"]),
        serde_json::json!([{"exact": "*"}]),
        serde_json::json!([{"exact": ["https://app.example.com", "*"]}]),
    ] {
        let cfg = plugins_only(vec![plugin(
            "cors-1",
            "cors",
            serde_json::json!({"allowed_origins": origins}),
        )]);
        assert!(
            any_message(&cfg, "allowed_origins containing"),
            "expected a wildcard finding for {origins}"
        );
    }

    let credentials = plugins_only(vec![plugin(
        "cors-1",
        "cors",
        serde_json::json!({"allowed_origins": ["*"], "allow_credentials": true}),
    )]);
    assert!(any_message(&credentials, "silently drops the credentials"));

    let explicit = plugins_only(vec![plugin(
        "cors-1",
        "cors",
        serde_json::json!({"allowed_origins": ["https://app.example.com"]}),
    )]);
    assert!(audit_security(&explicit).is_empty());
}

#[test]
fn insecure_auth_plugin_settings_are_reported() {
    let cfg = plugins_only(vec![
        plugin(
            "ldap-1",
            "ldap_auth",
            serde_json::json!({"allow_plaintext": true}),
        ),
        plugin(
            "oidc-1",
            "oidc_relying_party",
            serde_json::json!({"session": {"secure": false}}),
        ),
    ]);
    assert!(any_message(&cfg, "allow_plaintext: true"));
    assert!(any_message(&cfg, "session.secure: false"));
    assert!(audit_security(&cfg).iter().all(|f| f.severity == "error"));
}

#[test]
fn fail_open_escape_hatches_are_reported() {
    let cfg = plugins_only(vec![
        plugin(
            "rl-1",
            "rate_limiting",
            serde_json::json!({"redis_failure_policy": "local_fallback"}),
        ),
        plugin(
            "guard-1",
            "ai_request_guard",
            serde_json::json!({"fail_on_uninspectable_body": false}),
        ),
    ]);
    assert!(any_message(&cfg, "redis_failure_policy: local_fallback"));
    assert!(any_message(&cfg, "fail_on_uninspectable_body: false"));
}

#[test]
fn disabled_plugins_skip_configuration_checks_but_not_name_checks() {
    let mut monitor_waf = plugin("waf-1", "waf", serde_json::json!({"mode": "monitor"}));
    monitor_waf.enabled = false;
    let cfg = plugins_only(vec![monitor_waf]);
    assert!(audit_security(&cfg).is_empty());

    let mut retired = plugin("p-1", "semantic_ai_firewall", serde_json::json!({}));
    retired.enabled = false;
    let cfg = plugins_only(vec![retired]);
    // The name alone is a fatal load error for the whole config.
    assert_eq!(audit_security(&cfg).len(), 1);
}

// ---------------------------------------------------------------------------
// Policy-driven auth allowlist
// ---------------------------------------------------------------------------

#[test]
fn security_audit_honours_the_configured_auth_allowlist() {
    let declared = [("company_sso".to_string(), HTTP_FAMILY_PROTOCOLS.to_vec())];
    let policy = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: RequireAuthPluginRuleConfig {
                auth_plugin_names: vec!["company_sso".to_string()],
                custom_auth_plugin_protocols: declared.into_iter().collect(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin("sso-1", "company_sso", serde_json::json!({}))],
        ..Default::default()
    };

    // Without the policy, `company_sso` is not an authenticator.
    assert!(audit_security(&cfg)
        .iter()
        .any(|f| f.message.contains("No auth plugin")));
    // With it, the proxy is considered authenticated.
    assert!(!audit_security_with_policy(&cfg, Some(&policy))
        .iter()
        .any(|f| f.message.contains("No auth plugin")));

    // Undeclared, a custom authenticator runs on plain HTTP only, the
    // gateway's trait default.
    let mut undeclared = policy.clone();
    let rule = &mut undeclared.policies.require_auth_plugin;
    rule.custom_auth_plugin_protocols.clear();
    assert!(audit_security_with_policy(&cfg, Some(&undeclared))
        .iter()
        .any(|f| f.message.contains("on gRPC, WebSocket requests")));

    // And a built-in authenticator no longer counts once the operator has
    // narrowed the list.
    let builtin = GatewayConfig {
        proxies: vec![proxy("p1", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin("jwt-1", "jwt_auth", serde_json::json!({}))],
        ..Default::default()
    };
    assert!(audit_security_with_policy(&builtin, Some(&policy))
        .iter()
        .any(|f| f.message.contains("No auth plugin")));
}

// ---------------------------------------------------------------------------
// Protocol-aware auth coverage
// ---------------------------------------------------------------------------

/// A stream listener: its own port, no HTTP route and, unless `frontend_tls`,
/// no TLS/DTLS termination.
fn stream_proxy(id: &str, scheme: BackendScheme, frontend_tls: bool) -> Proxy {
    from_json(serde_json::json!({
        "id": id,
        "namespace": "ferrum",
        "backend_scheme": scheme.as_str(),
        "backend_host": "backend.internal",
        "backend_port": 9000,
        "listen_port": 19001,
        "frontend_tls": frontend_tls,
    }))
}

fn auth_messages(config: &GatewayConfig) -> Vec<String> {
    messages(config)
        .into_iter()
        .filter(|m| m.starts_with("No auth plugin"))
        .collect()
}

#[test]
fn security_audit_ignores_http_only_authenticators_on_stream_listeners() {
    let http = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin("key-1", "key_auth", serde_json::json!({}))],
        ..Default::default()
    };
    assert!(auth_messages(&http).is_empty());

    for (scheme, transport) in [(BackendScheme::Tcp, "TCP"), (BackendScheme::Udp, "UDP")] {
        let cfg = GatewayConfig {
            proxies: vec![stream_proxy("stream", scheme, false)],
            plugin_configs: vec![plugin("key-1", "key_auth", serde_json::json!({}))],
            ..Default::default()
        };
        let msgs = auth_messages(&cfg);
        let expected = format!("No auth plugin runs on {transport} stream proxy stream");
        assert_eq!(msgs.len(), 1, "{msgs:?}");
        assert!(msgs[0].contains(&expected), "{msgs:?}");
        assert!(msgs[0].contains("key_auth (key-1)"), "{msgs:?}");
    }
}

#[test]
fn security_audit_assesses_stream_identity_separately() {
    let terminated = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcps, true)],
        plugin_configs: vec![plugin("mtls-1", "mtls_auth", serde_json::json!({}))],
        ..Default::default()
    };
    assert!(auth_messages(&terminated).is_empty());

    let plaintext = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Udp, false)],
        plugin_configs: vec![plugin("mtls-1", "mtls_auth", serde_json::json!({}))],
        ..Default::default()
    };
    let msgs = auth_messages(&plaintext);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(msgs[0].contains("can establish an identity on UDP stream proxy"));
    assert!(msgs[0].contains("mtls_auth (mtls-1)"));

    // spiffe_identity only extracts an identity; it never rejects a peer.
    let extraction_only = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcps, true)],
        plugin_configs: vec![plugin("sid-1", "spiffe_identity", serde_json::json!({}))],
        ..Default::default()
    };
    let msgs = auth_messages(&extraction_only);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(msgs[0].contains("No auth plugin runs on TCP stream proxy"));
}

#[test]
fn security_audit_does_not_count_spiffe_identity_on_http_proxies() {
    // On HTTP requests too, spiffe_identity continues when the caller presents
    // no client certificate, so it protects nothing.
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin("sid-1", "spiffe_identity", serde_json::json!({}))],
        ..Default::default()
    };
    let msgs = auth_messages(&cfg);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(
        msgs[0].starts_with("No auth plugin attached to proxy api"),
        "{msgs:?}"
    );
}

#[test]
fn security_audit_requires_an_authenticator_for_grpc_and_websocket_requests() {
    // soap_ws_security declares HTTP_ONLY_PROTOCOLS in Ferrum Edge v0.9.10, so
    // gRPC and WebSocket requests to the proxy skip it.
    let soap_only = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin(
            "soap-1",
            "soap_ws_security",
            serde_json::json!({"username_token": {"enabled": true}}),
        )],
        ..Default::default()
    };
    let msgs = auth_messages(&soap_only);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(
        msgs[0].contains("gRPC, WebSocket requests to proxy api")
            && msgs[0].contains("soap_ws_security (soap-1)"),
        "{msgs:?}"
    );

    let with_key_auth = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![
            plugin(
                "soap-1",
                "soap_ws_security",
                serde_json::json!({"username_token": {"enabled": true}}),
            ),
            plugin("key-1", "key_auth", serde_json::json!({})),
        ],
        ..Default::default()
    };
    assert!(auth_messages(&with_key_auth).is_empty());
}

#[test]
fn security_audit_applies_protocol_rules_to_proxy_group_attachments() {
    let group = |id: &str, name: &str| {
        let mut config = plugin(id, name, serde_json::json!({}));
        config.scope = PluginScope::ProxyGroup;
        config
    };
    let member = |scheme: BackendScheme, plugin_id: &str| {
        let mut p = stream_proxy("stream", scheme, true);
        p.plugins = vec![PluginAssociation {
            plugin_config_id: plugin_id.to_string(),
        }];
        p
    };

    let key_group = GatewayConfig {
        proxies: vec![member(BackendScheme::Tcp, "key-group")],
        plugin_configs: vec![group("key-group", "key_auth")],
        ..Default::default()
    };
    let msgs = auth_messages(&key_group);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(msgs[0].contains("key_auth (key-group)"));

    let mtls_group = GatewayConfig {
        proxies: vec![member(BackendScheme::Dtls, "mtls-group")],
        plugin_configs: vec![group("mtls-group", "mtls_auth")],
        ..Default::default()
    };
    assert!(auth_messages(&mtls_group).is_empty());
}

#[test]
fn skipped_stream_authenticator_triggers_are_not_reported_as_conditional_auth() {
    let mut auth = plugin("key-1", "key_auth", serde_json::json!({}));
    auth.trigger = Some(from_json::<PluginTrigger>(serde_json::json!({
        "when": {"match": {"path": {"prefix": ["/private"]}}},
    })));
    let cfg = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![auth],
        ..Default::default()
    };
    // The plugin-level trigger warning still surfaces the instance; only the
    // proxy-level conditional-auth claim must not appear.
    let msgs = messages(&cfg);
    assert!(
        !msgs.iter().any(|m| m.contains("has a conditional")),
        "{msgs:?}"
    );
    assert_eq!(auth_messages(&cfg).len(), 1);
}

// ---------------------------------------------------------------------------
// Best practices
// ---------------------------------------------------------------------------

fn bp_messages(config: &GatewayConfig) -> Vec<String> {
    check_best_practices(config)
        .into_iter()
        .map(|f| f.message)
        .collect()
}

fn bp_any(config: &GatewayConfig, needle: &str) -> bool {
    bp_messages(config).iter().any(|m| m.contains(needle))
}

#[test]
fn rate_limit_recommendation_matches_the_proxy_protocol() {
    let udp = GatewayConfig {
        proxies: vec![proxy("stream", Some(BackendScheme::Udp))],
        ..Default::default()
    };
    assert!(bp_any(&udp, "attach udp_rate_limiting"));

    let tcp = GatewayConfig {
        proxies: vec![proxy("stream", Some(BackendScheme::Tcp))],
        ..Default::default()
    };
    assert!(bp_any(&tcp, "attach tcp_connection_throttle"));

    let http = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        ..Default::default()
    };
    assert!(bp_any(&http, "attach rate_limiting"));
}

/// `websocket_permessage_deflate` marks a WebSocket route. `terminate` keeps
/// the parsed frame relay, so `ws_rate_limiting` is the advice; `passthrough`
/// relays a negotiated session as raw bytes and Edge refuses
/// `ws_rate_limiting` there, so the advice falls back to `rate_limiting` even
/// when other WebSocket settings are present.
#[test]
fn rate_limit_recommendation_follows_websocket_permessage_deflate() {
    use gitforgeops::config::schema::WebSocketPermessageDeflate;

    let with_mode = |mode: WebSocketPermessageDeflate| {
        let mut ws = proxy("ws", Some(BackendScheme::Https));
        ws.allowed_ws_origins = vec!["https://app.example.test".to_string()];
        ws.websocket_permessage_deflate = mode;
        GatewayConfig {
            proxies: vec![ws],
            ..Default::default()
        }
    };
    assert!(bp_any(
        &with_mode(WebSocketPermessageDeflate::Strip),
        "attach ws_rate_limiting"
    ));
    assert!(bp_any(
        &with_mode(WebSocketPermessageDeflate::Terminate),
        "attach ws_rate_limiting"
    ));
    let passthrough = with_mode(WebSocketPermessageDeflate::Passthrough);
    assert!(
        bp_any(&passthrough, "attach rate_limiting"),
        "{:?}",
        bp_messages(&passthrough)
    );
    assert!(!bp_any(&passthrough, "attach ws_rate_limiting"));

    let mut terminate_only = proxy("ws", Some(BackendScheme::Https));
    terminate_only.websocket_permessage_deflate = WebSocketPermessageDeflate::Terminate;
    let terminate_only = GatewayConfig {
        proxies: vec![terminate_only],
        ..Default::default()
    };
    assert!(bp_any(&terminate_only, "attach ws_rate_limiting"));
}

#[test]
fn rate_limit_check_accepts_the_whole_family() {
    // The old exact-match on `rate_limiting` reported a websocket proxy
    // guarded by `ws_rate_limiting` as unlimited.
    for name in [
        "rate_limiting",
        "ws_rate_limiting",
        "udp_rate_limiting",
        "ai_rate_limiter",
        "graphql",
    ] {
        let cfg = GatewayConfig {
            proxies: vec![proxy("api", Some(BackendScheme::Https))],
            plugin_configs: vec![plugin("rl-1", name, serde_json::json!({}))],
            ..Default::default()
        };
        assert!(
            !bp_any(&cfg, "No rate-limit plugin"),
            "{name} should satisfy the rate-limit check"
        );
    }
}

#[test]
fn observability_check_uses_the_explicit_plugin_set() {
    // `contains("logging")` missed these three entirely.
    for name in ["otel_tracing", "prometheus_metrics", "transaction_debugger"] {
        let cfg = GatewayConfig {
            proxies: vec![proxy("api", Some(BackendScheme::Https))],
            plugin_configs: vec![plugin("obs-1", name, serde_json::json!({}))],
            ..Default::default()
        };
        assert!(
            !bp_any(&cfg, "No observability plugin"),
            "{name} should satisfy the observability check"
        );
    }

    // ... and a disabled logger does not.
    let mut disabled = plugin("obs-1", "http_logging", serde_json::json!({}));
    disabled.enabled = false;
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        plugin_configs: vec![disabled],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "No observability plugin"));
}

#[test]
fn ai_routes_get_ai_specific_recommendations() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", Some(BackendScheme::Https))],
        plugin_configs: vec![plugin("mcp-1", "mcp_gateway", serde_json::json!({}))],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "without ai_token_metrics"));
    assert!(bp_any(&cfg, "without ai_rate_limiter"));
    assert!(bp_any(&cfg, "no prompt guardrail"));

    let guarded = GatewayConfig {
        proxies: vec![proxy("llm", Some(BackendScheme::Https))],
        plugin_configs: vec![
            plugin("mcp-1", "mcp_gateway", serde_json::json!({})),
            plugin("shield-1", "ai_prompt_shield", serde_json::json!({})),
            plugin("tok-1", "ai_token_metrics", serde_json::json!({})),
            plugin("rl-1", "ai_rate_limiter", serde_json::json!({})),
        ],
        ..Default::default()
    };
    assert!(!bp_any(&guarded, "ai_token_metrics"));
    assert!(!bp_any(&guarded, "prompt guardrail"));
}

#[test]
fn http_proxies_are_nudged_toward_compression_and_security_headers() {
    let https = GatewayConfig {
        proxies: vec![proxy("api", Some(BackendScheme::Https))],
        ..Default::default()
    };
    assert!(bp_any(&https, "without a compression plugin"));
    assert!(bp_any(&https, "without a security_headers plugin"));

    // Stream proxies get neither — there is no HTTP response to hardening.
    let tcp = GatewayConfig {
        proxies: vec![proxy("stream", Some(BackendScheme::Tcp))],
        ..Default::default()
    };
    assert!(!bp_any(&tcp, "compression"));
    assert!(!bp_any(&tcp, "security_headers"));
}

#[test]
fn duplicate_plugin_instances_without_priority_override_are_flagged() {
    let mut p = proxy("api", Some(BackendScheme::Https));
    p.plugins = vec![
        PluginAssociation {
            plugin_config_id: "rt-1".to_string(),
        },
        PluginAssociation {
            plugin_config_id: "rt-2".to_string(),
        },
    ];
    let mut first = plugin("rt-1", "request_transformer", serde_json::json!({}));
    first.scope = PluginScope::Proxy;
    first.proxy_id = Some("api".to_string());
    let mut second = plugin("rt-2", "request_transformer", serde_json::json!({}));
    second.scope = PluginScope::Proxy;
    second.proxy_id = Some("api".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![first.clone(), second.clone()],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "none sets priority_override"));

    // An explicit ordering resolves it.
    let mut ordered_first = first;
    ordered_first.priority_override = Some(3000);
    let mut ordered_second = second;
    ordered_second.priority_override = Some(3001);
    let ordered = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![ordered_first, ordered_second],
        ..Default::default()
    };
    assert!(!bp_any(&ordered, "priority_override"));
}

#[test]
fn zero_target_upstreams_are_caught() {
    // The old `== 1` comparison let an upstream with no targets through.
    let cfg = GatewayConfig {
        upstreams: vec![upstream("empty", 0)],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "has 0 target(s)"));

    let ok = GatewayConfig {
        upstreams: vec![Upstream {
            health_checks: Some(from_json::<HealthCheckConfig>(serde_json::json!({}))),
            ..upstream("pair", 2)
        }],
        ..Default::default()
    };
    assert!(!bp_any(&ok, "target(s)"));
}

#[test]
fn unbounded_ejection_and_stale_discovery_are_flagged() {
    let uncapped: PassiveHealthCheck = from_json(serde_json::json!({}));
    assert!(uncapped.max_ejection_percent.is_none());
    let cfg = GatewayConfig {
        upstreams: vec![Upstream {
            health_checks: Some(from_json::<HealthCheckConfig>(
                serde_json::json!({"passive": {}}),
            )),
            service_discovery: Some(from_json::<ServiceDiscoveryConfig>(serde_json::json!({
                "provider": "dns_sd",
                "max_stale_seconds": 0,
                "stale_policy": "retain",
            }))),
            ..upstream("pool", 3)
        }],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "max_ejection_percent unset"));
    assert!(bp_any(&cfg, "stale_policy: retain"));
    assert!(bp_any(&cfg, "max_stale_seconds: 0"));

    let capped = GatewayConfig {
        upstreams: vec![Upstream {
            health_checks: Some(from_json::<HealthCheckConfig>(serde_json::json!({
                "passive": {"max_ejection_percent": 50},
            }))),
            ..upstream("pool", 3)
        }],
        ..Default::default()
    };
    assert!(!bp_any(&capped, "max_ejection_percent"));
}

#[test]
fn duplicate_chargeback_instances_are_flagged() {
    // The gateway's /charges registry is a process singleton, so two effective
    // instances double-count one transaction.
    let mut p = proxy("api", Some(BackendScheme::Https));
    p.plugins = vec![PluginAssociation {
        plugin_config_id: "cb-scoped".to_string(),
    }];
    let mut scoped = plugin("cb-scoped", "api_chargeback", serde_json::json!({}));
    scoped.scope = PluginScope::Proxy;
    scoped.proxy_id = Some("api".to_string());

    // A scoped instance normally replaces the same-name global, so the only
    // way to reach two is a second scoped instance.
    let mut second = plugin("cb-scoped-2", "api_chargeback", serde_json::json!({}));
    second.scope = PluginScope::Proxy;
    second.proxy_id = Some("api".to_string());
    p.plugins.push(PluginAssociation {
        plugin_config_id: "cb-scoped-2".to_string(),
    });

    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![scoped.clone(), second],
        ..Default::default()
    };
    assert!(bp_any(&cfg, "effective api_chargeback instances"));

    // One global plus one scoped merges down to one — no finding.
    let mut single = p;
    single.plugins = vec![PluginAssociation {
        plugin_config_id: "cb-scoped".to_string(),
    }];
    let merged = GatewayConfig {
        proxies: vec![single],
        plugin_configs: vec![
            plugin("cb-global", "api_chargeback", serde_json::json!({})),
            scoped,
        ],
        ..Default::default()
    };
    assert!(!bp_any(&merged, "effective api_chargeback instances"));
}

#[test]
fn reserved_names_block_even_disabled_instances_and_preserve_security_overrides() {
    for name in gitforgeops::plugin_catalog::RESERVED_PLUGIN_NAMES {
        for enabled in [false, true] {
            let mut reserved = plugin("reserved", name, serde_json::json!({}));
            reserved.enabled = enabled;
            let cfg = plugins_only(vec![reserved]);
            let findings = audit_security_with_policy(&cfg, Some(&PolicyConfig::default()));
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].severity, "error");
            assert!(findings[0].message.contains("reserved plugin_name"));
            assert!(gitforgeops::verdict::security_blocker(&findings, false).is_some());
            assert!(gitforgeops::verdict::security_blocker(&findings, true).is_none());
        }
    }
}
