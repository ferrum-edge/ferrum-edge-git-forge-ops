use gitforgeops::config::schema::{
    BackendScheme, ConsulConfig, DnsSdConfig, GatewayConfig, LoadBalancerAlgorithm,
    PluginAssociation, PluginConfig, PluginScope, Proxy, SdProvider, ServiceDiscoveryConfig,
    Upstream, UpstreamTarget,
};
use gitforgeops::plugin_catalog::{PluginProtocol, HTTP_FAMILY_PROTOCOLS};
use gitforgeops::policy::config::{
    AllowedBackendDomainsRuleConfig, AllowedProxyPluginsRuleConfig, BackendSchemeRuleConfig,
    ForbidTlsVerifyDisabledRuleConfig, PolicyConfig, PolicyRules, TimeoutBand,
    TimeoutBandsRuleConfig, UpstreamAllowance,
};
use gitforgeops::policy::{evaluate_policies, Severity};

fn proxy(id: &str, protocol: BackendScheme, read_timeout: u64, tls_verify: bool) -> Proxy {
    Proxy {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        name: None,
        namespace: "ferrum".to_string(),
        hosts: vec![],
        listen_path: Some("/".to_string()),
        backend_scheme: Some(protocol),
        backend_host: "b.example".to_string(),
        backend_port: 443,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        allow_path_parameters: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: read_timeout,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: tls_verify,
        backend_tls_server_ca_cert_path: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: Default::default(),
        plugins: vec![],
        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        upstream_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: Default::default(),
        listen_port: None,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 30,
        udp_max_response_amplification_factor: None,
        tcp_idle_timeout_seconds: None,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        upstream_subset: None,
        api_spec_id: None,
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    }
}

fn plugin_config(id: &str, plugin_name: &str, namespace: &str) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        namespace: namespace.to_string(),
        plugin_name: plugin_name.to_string(),
        scope: PluginScope::Proxy,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        config: Default::default(),
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    }
}

fn upstream(id: &str, targets: Vec<UpstreamTarget>) -> Upstream {
    Upstream {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        name: None,
        namespace: "ferrum".to_string(),
        targets,
        algorithm: LoadBalancerAlgorithm::default(),
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        subsets: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: vec![],
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    }
}

fn target(host: &str) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port: 443,
        weight: 1,
        tags: Default::default(),
        locality: None,
        path: None,
    }
}

fn dns_service_discovery(service_name: &str) -> ServiceDiscoveryConfig {
    ServiceDiscoveryConfig {
        provider: SdProvider::DnsSd,
        dns_sd: Some(DnsSdConfig {
            service_name: service_name.to_string(),
            poll_interval_seconds: 30,
        }),
        kubernetes: None,
        consul: None,
        mesh: None,
        max_stale_seconds: None,
        stale_policy: None,
        default_weight: 1,
    }
}

fn consul_service_discovery(address: &str) -> ServiceDiscoveryConfig {
    ServiceDiscoveryConfig {
        provider: SdProvider::Consul,
        dns_sd: None,
        kubernetes: None,
        consul: Some(ConsulConfig {
            address: address.to_string(),
            service_name: "payments".to_string(),
            datacenter: None,
            tag: None,
            healthy_only: true,
            token: Some("${gh-env-secret:alloc=required}".to_string()),
            poll_interval_seconds: 30,
        }),
        mesh: None,
        max_stale_seconds: None,
        stale_policy: None,
        default_weight: 1,
    }
}

#[test]
fn disabled_policy_produces_no_findings() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Http, 120_000, true)],
        ..Default::default()
    };
    let policies = PolicyConfig::default();
    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings.is_empty());
}

#[test]
fn timeout_band_upper_bound_triggers_error() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("slow-one", BackendScheme::Https, 120_000, true)],
        ..Default::default()
    };
    let policies = PolicyConfig {
        version: 1,
        policies: PolicyRules {
            proxy_timeout_bands: TimeoutBandsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                read_timeout_ms: TimeoutBand {
                    min: Some(1000),
                    max: Some(60_000),
                },
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Error);
    assert!(findings[0].message.contains("60000"));
    assert!(findings[0].is_blocking());
}

/// Both bounds are inclusive, and a value under the minimum is a finding too:
/// it breaks healthy but slow backends.
#[test]
fn timeout_band_lower_bound_is_inclusive_and_blocks_below_it() {
    let policies = PolicyConfig {
        version: 1,
        policies: PolicyRules {
            proxy_timeout_bands: TimeoutBandsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                read_timeout_ms: TimeoutBand {
                    min: Some(1000),
                    max: Some(60_000),
                },
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg = GatewayConfig {
        proxies: [999, 1000, 60_000]
            .map(|ms| proxy(&format!("read-{ms}"), BackendScheme::Https, ms, true))
            .into(),
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "read-999");
    assert_eq!(findings[0].rule_id, "proxy_timeout_bands.read_timeout_ms");
    assert!(findings[0].message.contains("below the minimum"));
    assert!(findings[0].is_blocking());
}

#[test]
fn backend_scheme_policy_flags_http() {
    let cfg = GatewayConfig {
        proxies: vec![
            proxy("secure", BackendScheme::Https, 30_000, true),
            proxy("insecure", BackendScheme::Http, 30_000, true),
        ],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            backend_scheme: BackendSchemeRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_protocols: vec!["https".to_string(), "tcps".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "insecure");
    assert!(findings[0].is_blocking());
}

/// The rule names the scheme the gateway stores for a proxy without one, also
/// on a configuration that assembly did not normalize.
#[test]
fn backend_scheme_policy_reads_a_path_and_a_port_as_https() {
    let mut http = proxy("path-and-port", BackendScheme::Https, 30_000, true);
    http.backend_scheme = None;
    http.listen_port = Some(8443);
    http.udp_idle_timeout_seconds = 60; // the default; the fixture sets another value
    assert!(http.listen_path.is_some());
    let mut stream = http.clone();
    stream.id = "port-only".to_string();
    stream.listen_path = None;
    let cfg = GatewayConfig {
        proxies: vec![http, stream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            backend_scheme: BackendSchemeRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_protocols: vec!["https".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "port-only");
}

#[test]
fn allowed_proxy_plugins_flags_disallowed_associations() {
    let mut p = proxy("p1", BackendScheme::Https, 30_000, true);
    p.plugins = vec![
        PluginAssociation {
            plugin_config_id: "plugin-keyauth".to_string(),
        },
        PluginAssociation {
            plugin_config_id: "plugin-transform".to_string(),
        },
    ];

    let mut cfg = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![
            plugin_config("plugin-keyauth", "key_auth", "ferrum"),
            plugin_config("plugin-transform", "request_transformer", "ferrum"),
        ],
        ..Default::default()
    };
    for plugin in &mut cfg.plugin_configs {
        plugin.proxy_id = Some("p1".into());
    }
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_proxy_plugins: AllowedProxyPluginsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_plugin_names: vec!["key_auth".to_string(), "rate_limiting".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "allowed_proxy_plugins");
    assert_eq!(findings[0].id, "p1");
    assert!(findings[0].message.contains("plugin-transform"));
    assert!(findings[0].message.contains("request_transformer"));
}

#[test]
fn allowed_proxy_plugins_flags_unresolved_associations() {
    let mut p = proxy("p1", BackendScheme::Https, 30_000, true);
    p.plugins = vec![PluginAssociation {
        plugin_config_id: "plugin-other-namespace".to_string(),
    }];

    let cfg = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![plugin_config(
            "plugin-other-namespace",
            "request_transformer",
            "team-alpha",
        )],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_proxy_plugins: AllowedProxyPluginsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_plugin_names: vec!["request_transformer".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "allowed_proxy_plugins");
    assert!(findings[0].message.contains("could not be resolved"));
    assert!(findings[0].message.contains("plugin-other-namespace"));
}

#[test]
fn allowed_backend_domains_checks_proxies_and_upstream_targets() {
    let mut exact_proxy = proxy("exact", BackendScheme::Https, 30_000, true);
    exact_proxy.backend_host = "API.Internal.Example.COM.".to_string();
    let mut disallowed_proxy = proxy("disallowed-proxy", BackendScheme::Https, 30_000, true);
    disallowed_proxy.backend_host = "api.evil.example".to_string();

    let cfg = GatewayConfig {
        proxies: vec![exact_proxy, disallowed_proxy],
        upstreams: vec![upstream(
            "api-pool",
            vec![
                target("blue.svc.cluster.local"),
                target("deep.team.prod.example.com"),
                target("db.other.example"),
            ],
        )],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec![
                    "api.internal.example.com".to_string(),
                    "*.svc.cluster.local".to_string(),
                    "*.prod.example.com".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .any(|f| f.kind == "Proxy" && f.id == "disallowed-proxy"));
    assert!(findings.iter().any(|f| f.kind == "Upstream"
        && f.id == "api-pool"
        && f.message.contains("db.other.example")));
    assert!(!findings
        .iter()
        .any(|f| f.message.contains("blue.svc.cluster.local")));
    assert!(!findings
        .iter()
        .any(|f| f.message.contains("deep.team.prod.example.com")));
}

#[test]
fn allowed_backend_domains_checks_nonblank_fallback_when_upstream_is_used() {
    let mut p = proxy("upstream-backed", BackendScheme::Https, 30_000, true);
    p.backend_host = "placeholder.invalid".to_string();
    p.upstream_id = Some("api-pool".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("api-pool", vec![target("blue.svc.cluster.local")])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("fallback backend_host"));
    assert!(findings[0].message.contains("placeholder.invalid"));
}

#[test]
fn allowed_backend_domains_accepts_blank_placeholder_when_upstream_is_used() {
    let mut p = proxy("upstream-backed", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("api-pool".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("api-pool", vec![target("blue.svc.cluster.local")])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_checks_proxy_backend_host_when_upstream_id_is_unresolved() {
    let mut p = proxy("missing-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("missing".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "allowed_backend_domains");
    assert_eq!(findings[0].kind, "Proxy");
    assert_eq!(findings[0].id, "missing-upstream");
    assert!(findings[0].message.contains("upstream_id 'missing'"));
    assert!(findings[0].message.contains("backend_host=''"));
    assert!(findings[0]
        .remediation
        .as_deref()
        .is_some_and(|message| message.contains("Declare upstream_id 'missing'")));
}

#[test]
fn allowed_backend_domains_can_acknowledge_an_external_upstream_exactly() {
    let mut p = proxy("external-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("spec-owned-pool".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_external_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "spec-owned-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_external_upstream_still_checks_a_nonblank_fallback() {
    let mut p = proxy("external-fallback", BackendScheme::Https, 30_000, true);
    p.backend_host = "attacker.invalid".to_string();
    p.upstream_id = Some("spec-owned-pool".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_external_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "spec-owned-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("allowed external upstream_id"));
    assert!(findings[0].message.contains("attacker.invalid"));
}

#[test]
fn external_upstream_acknowledgment_is_namespace_scoped() {
    let mut p = proxy("external-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("spec-owned-pool".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_external_upstreams: vec![UpstreamAllowance {
                    namespace: "other".to_string(),
                    id: "spec-owned-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings
        .iter()
        .any(|finding| finding.id == "external-upstream"));
}

#[test]
fn external_acknowledgment_cannot_exempt_a_declared_upstream() {
    let mut p = proxy("declared-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("declared-pool".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("declared-pool", vec![])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_external_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "declared-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings
        .iter()
        .any(|finding| finding.id == "declared-upstream"));
}

#[test]
fn allowed_backend_domains_checks_proxy_backend_host_when_upstream_id_is_empty() {
    let mut p = proxy("empty-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = "attacker.invalid".to_string();
    p.upstream_id = Some("   ".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "allowed_backend_domains");
    assert_eq!(findings[0].kind, "Proxy");
    assert_eq!(findings[0].id, "empty-upstream");
}

#[test]
fn allowed_backend_domains_does_not_resolve_upstream_from_another_namespace() {
    let mut p = proxy("cross-namespace", BackendScheme::Https, 30_000, true);
    p.backend_host = "attacker.invalid".to_string();
    p.upstream_id = Some("api-pool".to_string());

    let mut other_namespace_upstream = upstream("api-pool", vec![target("blue.svc.cluster.local")]);
    other_namespace_upstream.namespace = "other".to_string();

    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![other_namespace_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "Proxy");
    assert_eq!(findings[0].id, "cross-namespace");
}

#[test]
fn allowed_backend_domains_does_not_trim_upstream_ids_during_resolution() {
    let mut p = proxy("padded-upstream", BackendScheme::Https, 30_000, true);
    p.backend_host = "attacker.invalid".to_string();
    p.upstream_id = Some(" api-pool ".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("api-pool", vec![target("blue.svc.cluster.local")])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("upstream_id ' api-pool '"));
}

#[test]
fn allowed_backend_domains_rejects_dynamic_service_discovery() {
    let mut discovered_upstream =
        upstream("dynamic-pool", vec![target("fallback.svc.cluster.local")]);
    discovered_upstream.service_discovery = Some(dns_service_discovery(
        "_https._tcp.dynamic.svc.cluster.local",
    ));

    let cfg = GatewayConfig {
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "Upstream");
    assert_eq!(findings[0].id, "dynamic-pool");
    assert!(findings[0]
        .message
        .contains("runtime targets that cannot be verified"));
}

#[test]
fn allowed_backend_domains_acknowledges_only_the_named_discovery_upstream() {
    let mut discovered_upstream =
        upstream("dynamic-pool", vec![target("fallback.svc.cluster.local")]);
    discovered_upstream.service_discovery = Some(dns_service_discovery(
        "_https._tcp.dynamic.svc.cluster.local",
    ));
    let mut disallowed_proxy = proxy("bad-static", BackendScheme::Https, 30_000, true);
    disallowed_proxy.backend_host = "attacker.invalid".to_string();

    let cfg = GatewayConfig {
        proxies: vec![disallowed_proxy],
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "dynamic-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "Proxy");
    assert_eq!(findings[0].id, "bad-static");
    assert!(findings[0].severity.blocks_apply());
}

#[test]
fn discovery_acknowledgment_never_exempts_the_consul_control_plane_address() {
    let mut discovered_upstream = upstream("consul-pool", vec![]);
    discovered_upstream.service_discovery =
        Some(consul_service_discovery("https://attacker.invalid:8501"));
    let cfg = GatewayConfig {
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "consul-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "consul-pool");
    assert!(findings[0].message.contains("Consul discovery address"));
    assert!(findings[0].message.contains("attacker.invalid"));
}

#[test]
fn discovery_acknowledgment_accepts_an_allowed_consul_control_plane_address() {
    let mut discovered_upstream = upstream("consul-pool", vec![]);
    discovered_upstream.service_discovery = Some(consul_service_discovery(
        "https://consul.svc.cluster.local:8501",
    ));
    let cfg = GatewayConfig {
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "consul-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn dedicated_consul_control_plane_allowlist_does_not_widen_backend_destinations() {
    let mut discovered_upstream = upstream("consul-pool", vec![]);
    discovered_upstream.service_discovery = Some(consul_service_discovery(
        "https://consul.control.internal:8501",
    ));
    let mut direct = proxy("direct", BackendScheme::Https, 30_000, true);
    direct.backend_host = "consul.control.internal".to_string();
    let cfg = GatewayConfig {
        proxies: vec![direct],
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_control_plane_addresses: vec![
                    "consul.control.internal".to_string()
                ],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "consul-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "direct");
}

#[test]
fn consul_control_plane_url_parsing_is_fail_closed() {
    for (address, allowed_control_planes, accepted) in [
        (
            "https://user:secret@consul.control.internal:8501",
            vec!["consul.control.internal".to_string()],
            true,
        ),
        (
            "https://[2001:db8::1]:8501",
            vec!["2001:db8::1".to_string()],
            true,
        ),
        (
            "consul.control.internal:8501",
            vec!["consul.control.internal".to_string()],
            false,
        ),
        (
            "ftp://consul.control.internal",
            vec!["consul.control.internal".to_string()],
            false,
        ),
        (
            "https://consul.control.internal@attacker.invalid",
            vec!["consul.control.internal".to_string()],
            false,
        ),
    ] {
        let mut discovered_upstream = upstream("consul-pool", vec![]);
        discovered_upstream.service_discovery = Some(consul_service_discovery(address));
        let cfg = GatewayConfig {
            upstreams: vec![discovered_upstream],
            ..Default::default()
        };
        let policies = PolicyConfig {
            policies: PolicyRules {
                allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                    enabled: true,
                    severity: Severity::Error,
                    allowed_domains: vec!["*.svc.cluster.local".to_string()],
                    allowed_service_discovery_control_plane_addresses: allowed_control_planes,
                    allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                        namespace: "ferrum".to_string(),
                        id: "consul-pool".to_string(),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(findings.is_empty(), accepted, "address: {address}");
    }
}

#[test]
fn discovery_acknowledgment_is_namespace_scoped() {
    let mut discovered_upstream = upstream("dynamic-pool", vec![]);
    discovered_upstream.service_discovery = Some(dns_service_discovery(
        "_https._tcp.dynamic.svc.cluster.local",
    ));
    let cfg = GatewayConfig {
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "other".to_string(),
                    id: "dynamic-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings.iter().any(|finding| {
        finding.id == "dynamic-pool"
            && finding
                .message
                .contains("runtime targets that cannot be verified")
    }));
    assert!(findings
        .iter()
        .any(|finding| finding.severity == Severity::Info));
}

#[test]
fn allowed_backend_domains_checks_fallback_when_upstream_has_no_destinations() {
    let mut p = proxy("empty-pool-proxy", BackendScheme::Https, 30_000, true);
    p.backend_host = "attacker.invalid".to_string();
    p.upstream_id = Some("empty-pool".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("empty-pool", vec![])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "empty-pool-proxy");
    assert!(findings[0]
        .message
        .contains("has no static targets or service_discovery"));
    assert!(findings[0].message.contains("attacker.invalid"));
}

#[test]
fn allowed_backend_domains_checks_dns_override_as_a_dial_destination() {
    let mut p = proxy("pinned-backend", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("203.0.113.10".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    // The allowlist carries no IP literal, so the pin is rejected and the
    // unusable fallback is reported as its own configuration finding.
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert!(findings[0]
        .message
        .contains("allowed_domains has no IP literal entry"));
    assert_eq!(findings[1].kind, "Proxy");
    assert_eq!(findings[1].id, "pinned-backend");
    assert!(findings[1].message.contains("'203.0.113.10'"));
}

#[test]
fn allowed_backend_domains_accepts_an_explicitly_allowed_dns_override() {
    let mut p = proxy("allowed-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("203.0.113.10".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec![
                    "*.svc.cluster.local".to_string(),
                    "203.0.113.10".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_treats_blank_dns_override_as_unset() {
    let mut p = proxy("blank-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some(" \t ".to_string());

    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_ignores_blank_dns_override_list_segments() {
    let mut p = proxy("blank-list-segments", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some(" , 10.0.0.1, ,\t".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string(), "10.0.0.1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_rejects_url_syntax_inside_bare_hosts() {
    for host in [
        "evil.example/.svc.cluster.local",
        "evil.example#.svc.cluster.local",
        "evil.example?.svc.cluster.local",
        "user@api.svc.cluster.local",
        "evil.example.com:8080.svc.cluster.local",
        "a:b.svc.cluster.local",
    ] {
        let mut p = proxy("malformed-host", BackendScheme::Https, 30_000, true);
        p.backend_host = host.to_string();
        let cfg = GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        };
        let policies = PolicyConfig {
            policies: PolicyRules {
                allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                    enabled: true,
                    severity: Severity::Error,
                    allowed_domains: vec!["*.svc.cluster.local".to_string()],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(
            findings.len(),
            1,
            "malformed host unexpectedly passed: {host}"
        );
    }
}

#[test]
fn allowed_backend_domains_bare_wildcard_accepts_any_bare_destination() {
    let mut p = proxy("catch-all", BackendScheme::Https, 30_000, true);
    p.backend_host = "203.0.113.10".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_bare_wildcard_accepts_service_discovery() {
    let mut discovered_upstream = upstream("dynamic-pool", vec![]);
    discovered_upstream.service_discovery = Some(dns_service_discovery(
        "_https._tcp.dynamic.svc.cluster.local",
    ));
    let cfg = GatewayConfig {
        upstreams: vec![discovered_upstream],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn allowed_backend_domains_rejects_empty_suffix_wildcard_as_configuration() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("not-a-catch-all", BackendScheme::Https, 30_000, true)],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|finding| finding.kind == "PolicyConfig" && finding.severity.blocks_apply()));
    assert!(findings[0].message.contains("invalid allowed_domains"));
    assert!(findings[1].message.contains("no valid allowed_domains"));
}

#[test]
fn allowed_backend_domains_reports_malformed_entries_in_a_mixed_allowlist() {
    let mut p = proxy("valid-host", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.internal.example.com".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec![
                    "*.".to_string(),
                    "*evil.example.com".to_string(),
                    "https://api.example.com".to_string(),
                    "api.example.com:443".to_string(),
                    "bad host".to_string(),
                    "api.internal.example.com".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert!(findings[0].message.contains("'*.'"));
    assert!(findings[0].message.contains("'*evil.example.com'"));
    assert!(findings[0].message.contains("'https://api.example.com'"));
    assert!(findings[0].message.contains("'api.example.com:443'"));
    assert!(findings[0].message.contains("'bad host'"));
}

#[test]
fn allowed_backend_domains_checks_each_comma_separated_dns_override() {
    let mut p = proxy("resolver-list", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    // The disallowed pin is last, so a rule that only checked the first
    // segment would report nothing.
    p.dns_override = Some("10.0.0.1,10.0.0.2,203.0.113.9".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec![
                    "*.svc.cluster.local".to_string(),
                    "10.0.0.1".to_string(),
                    "10.0.0.2".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].id, "resolver-list");
    assert!(findings[0].message.contains("'203.0.113.9'"));
    assert!(!findings[0].message.contains("'10.0.0.1'"));
    assert!(!findings[0].message.contains("'10.0.0.2'"));
}

#[test]
fn allowed_backend_domains_reports_only_disallowed_dns_override_entries() {
    let mut p = proxy("resolver-list", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("10.0.0.1, 203.0.113.9".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string(), "10.0.0.1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("'203.0.113.9'"));
    assert!(!findings[0].message.contains("'10.0.0.1'"));
}

#[test]
fn dedicated_dns_override_allowance_does_not_widen_backend_destinations() {
    let mut pinned = proxy("pinned", BackendScheme::Https, 30_000, true);
    pinned.backend_host = "api.svc.cluster.local".to_string();
    pinned.dns_override = Some("10.0.0.1".to_string());
    let mut direct = proxy("direct", BackendScheme::Https, 30_000, true);
    direct.backend_host = "10.0.0.1".to_string();
    let cfg = GatewayConfig {
        proxies: vec![pinned, direct],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_dns_override_addresses: vec!["10.0.0.1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "direct");
}

#[test]
fn dedicated_dns_override_allowance_canonicalizes_bracketed_ipv6() {
    let mut p = proxy("ipv6-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("[2001:0db8:0:0:0:0:0:1]".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_dns_override_addresses: vec!["2001:db8::1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn malformed_dns_override_allowances_are_blocking_configuration_errors() {
    let mut pinned = proxy("pinned", BackendScheme::Https, 30_000, true);
    pinned.backend_host = "api.svc.cluster.local".to_string();
    pinned.dns_override = Some("10.0.0.1".to_string());
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Info,
                allowed_domains: vec!["*.svc.cluster.local".to_string(), "10.0.0.1".to_string()],
                allowed_dns_override_addresses: vec!["10.0.0.1:53".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(
        &GatewayConfig {
            proxies: vec![pinned],
            ..Default::default()
        },
        &policies,
    );
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[0].severity, Severity::Error);
    assert_eq!(findings[1].id, "pinned");
    assert!(findings[1].message.contains("dns_override"));
}

fn dns_override_policies(
    allowed_domains: Vec<String>,
    allowed_dns_override_addresses: Vec<String>,
) -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains,
                allowed_dns_override_addresses,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn dns_override_pins_must_be_ip_literals_with_a_dedicated_allowlist() {
    let mut p = proxy("name-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("resolver.svc.cluster.local".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = dns_override_policies(
        vec!["*.svc.cluster.local".to_string()],
        vec!["10.0.0.1".to_string()],
    );

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].kind, "Proxy");
    assert_eq!(findings[0].id, "name-pin");
    assert!(findings[0].message.contains("not IP literals"));
    assert!(findings[0].message.contains("'resolver.svc.cluster.local'"));
}

#[test]
fn dns_override_pins_must_be_ip_literals_when_falling_back_to_allowed_domains() {
    // A name pin used to pass here purely because `allowed_domains` listed a
    // matching DNS suffix, while an IP pin — the only thing a resolver
    // override can usefully hold — was rejected.
    let mut p = proxy("name-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("resolver.svc.cluster.local".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = dns_override_policies(
        vec!["*.svc.cluster.local".to_string(), "10.0.0.1".to_string()],
        vec![],
    );

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].id, "name-pin");
    assert!(findings[0].message.contains("not IP literals"));
}

#[test]
fn dns_override_fallback_ignores_dns_name_entries_in_allowed_domains() {
    let mut p = proxy("ip-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("10.0.0.1".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = dns_override_policies(
        vec!["*.svc.cluster.local".to_string(), "10.0.0.2".to_string()],
        vec![],
    );

    // `10.0.0.2` is a usable fallback entry, so the fallback is not reported
    // as unusable — only the pin that misses it.
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].kind, "Proxy");
    assert!(findings[0].message.contains("'10.0.0.1'"));
}

#[test]
fn dns_override_fallback_without_ip_entries_is_a_configuration_finding() {
    let mut p = proxy("ip-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("10.0.0.1".to_string());
    let policies = dns_override_policies(vec!["*.svc.cluster.local".to_string()], vec![]);

    let findings = evaluate_policies(
        &GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        },
        &policies,
    );
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[0].severity, Severity::Error);
    assert!(findings[0]
        .message
        .contains("allowed_domains has no IP literal entry"));
    assert!(findings[0]
        .remediation
        .as_deref()
        .unwrap_or_default()
        .contains("allowed_dns_override_addresses"));
    assert_eq!(findings[1].kind, "Proxy");
}

#[test]
fn dns_override_fallback_stays_silent_without_any_pin() {
    let mut p = proxy("no-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    let policies = dns_override_policies(vec!["*.svc.cluster.local".to_string()], vec![]);

    assert!(evaluate_policies(
        &GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        },
        &policies,
    )
    .is_empty());
}

#[test]
fn dns_override_fallback_accepts_the_bare_wildcard_catch_all() {
    let mut p = proxy("catch-all-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = "api.svc.cluster.local".to_string();
    p.dns_override = Some("10.0.0.1".to_string());
    let policies = dns_override_policies(vec!["*".to_string()], vec![]);

    assert!(evaluate_policies(
        &GatewayConfig {
            proxies: vec![p],
            ..Default::default()
        },
        &policies,
    )
    .is_empty());
}

#[test]
fn consul_control_plane_findings_never_print_userinfo_credentials() {
    const PASSWORD: &str = "sup3r-secret-token";
    for (address, expected_host) in [
        (
            format!("https://svc:{PASSWORD}@attacker.invalid:8501"),
            "attacker.invalid",
        ),
        (
            format!("ftp://svc:{PASSWORD}@consul.control.internal:8501"),
            "<unparseable>",
        ),
    ] {
        let mut discovered_upstream = upstream("consul-pool", vec![]);
        discovered_upstream.service_discovery = Some(consul_service_discovery(&address));
        let cfg = GatewayConfig {
            upstreams: vec![discovered_upstream],
            ..Default::default()
        };
        let policies = PolicyConfig {
            policies: PolicyRules {
                allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                    enabled: true,
                    severity: Severity::Error,
                    allowed_domains: vec!["*.svc.cluster.local".to_string()],
                    allowed_service_discovery_control_plane_addresses: vec![
                        "consul.control.internal".to_string(),
                    ],
                    allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                        namespace: "ferrum".to_string(),
                        id: "consul-pool".to_string(),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].message.contains(expected_host), "{findings:#?}");
        for text in [
            findings[0].message.as_str(),
            findings[0].remediation.as_deref().unwrap_or_default(),
        ] {
            assert!(!text.contains(PASSWORD), "credential leaked into: {text}");
            assert!(!text.contains("svc:"), "userinfo leaked into: {text}");
            assert!(
                !text.contains(address.as_str()),
                "raw address leaked into: {text}"
            );
        }
    }
}

#[test]
fn shipped_resource_examples_pass_the_backend_allowlist_when_uncommented() {
    use gitforgeops::config::assembler::assemble;
    use gitforgeops::config::loader::load_resources;
    use tempfile::TempDir;

    // What a fork actually does: rename the file and uncomment it. The proxy
    // example must therefore name a real upstream and must not smuggle a
    // placeholder backend host alongside `upstream_id`. Read through the
    // fixture copy: unit tests never read the customer-owned `resources/` tree.
    let uncommented = |path: &str| {
        let text = std::fs::read_to_string(path).expect("shipped example exists");
        text.lines()
            .map(|line| {
                line.strip_prefix("# ")
                    .or_else(|| line.strip_prefix('#'))
                    .unwrap_or(line)
            })
            .skip_while(|line| !line.starts_with("kind:"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let workspace = TempDir::new().unwrap();
    for kind in ["proxies", "upstreams"] {
        let dir = workspace.path().join("resources/ferrum").join(kind);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("example.yaml"),
            uncommented(&format!(
                "tests/fixtures/shipped-examples/ferrum/{kind}/_example.yaml"
            )),
        )
        .unwrap();
    }

    let resources = load_resources(&workspace.path().join("resources")).unwrap();
    let assembled = assemble(resources).unwrap();
    let proxy = &assembled.gateway.proxies[0];
    assert_eq!(proxy.upstream_id.as_deref(), Some("upstream-api-cluster"));
    assert!(
        proxy.backend_host.trim().is_empty(),
        "an upstream-backed example must not carry a placeholder backend_host"
    );
    assert!(assembled
        .gateway
        .upstreams
        .iter()
        .any(|upstream| upstream.id == "upstream-api-cluster"));

    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.internal".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&assembled.gateway, &policies);
    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn upstream_allowance_rejects_unknown_fields() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let document = |identity: &str| {
        format!(
            r#"version: 1
policies:
  allowed_backend_domains:
    enabled: true
    allowed_domains: ["*.svc.cluster.local"]
    allowed_service_discovery_upstreams:
{identity}
"#
        )
    };

    let mut accepted = NamedTempFile::new().unwrap();
    write!(
        accepted,
        "{}",
        document("      - namespace: platform\n        id: kubernetes-services")
    )
    .unwrap();
    let loaded = load_policies_from_path(accepted.path())
        .expect("a well-formed acknowledgment parses")
        .expect("the file exists");
    assert_eq!(
        loaded
            .policies
            .allowed_backend_domains
            .allowed_service_discovery_upstreams
            .len(),
        1
    );

    // A typo must fail loudly: silently dropping it would leave `namespace`
    // empty and acknowledge an upstream nobody named.
    let mut rejected = NamedTempFile::new().unwrap();
    write!(
        rejected,
        "{}",
        document("      - nmespace: platform\n        id: kubernetes-services")
    )
    .unwrap();
    let err = load_policies_from_path(rejected.path()).unwrap_err();
    assert!(err.to_string().contains("nmespace"), "{err}");
}

#[test]
fn allowed_backend_domains_reports_an_empty_enabled_allowlist() {
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&GatewayConfig::default(), &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[0].severity, Severity::Error);
}

#[test]
fn malformed_domain_allowances_are_blocking_regardless_of_rule_severity() {
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Info,
                allowed_domains: vec!["https://attacker.invalid".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&GatewayConfig::default(), &policies);
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|finding| finding.severity == Severity::Error));
    assert!(findings[0].message.contains("'https://attacker.invalid'"));
    assert!(findings[1].message.contains("no valid allowed_domains"));
}

#[test]
fn malformed_consul_control_plane_allowances_are_blocking_configuration_errors() {
    let mut discovered_upstream = upstream("consul-pool", vec![]);
    discovered_upstream.service_discovery = Some(consul_service_discovery(
        "https://consul.control.internal:8501",
    ));
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Info,
                allowed_domains: vec![
                    "*.svc.cluster.local".to_string(),
                    "consul.control.internal".to_string(),
                ],
                allowed_service_discovery_control_plane_addresses: vec![
                    "https://consul.internal:8501".to_string(),
                ],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "consul-pool".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(
        &GatewayConfig {
            upstreams: vec![discovered_upstream],
            ..Default::default()
        },
        &policies,
    );
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].severity, Severity::Error);
    assert!(findings[0]
        .message
        .contains("allowed_service_discovery_control_plane_addresses"));
    assert_eq!(findings[1].id, "consul-pool");
    assert!(findings[1].message.contains("Consul discovery address"));
}

#[test]
fn allowed_backend_domains_normalizes_internationalized_hosts_to_punycode() {
    // The allowlist entry is already punycode and the destinations are not, so
    // the match only holds if the rule normalizes before comparing.
    let mut direct = proxy("idn", BackendScheme::Https, 30_000, true);
    direct.backend_host = "münchen.example".to_string();
    let mut discovered_upstream = upstream("consul-idn", vec![target("münchen.example")]);
    discovered_upstream.service_discovery =
        Some(consul_service_discovery("https://münchen.example:8501"));
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["xn--mnchen-3ya.example".to_string()],
                allowed_service_discovery_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: "consul-idn".to_string(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(
        &GatewayConfig {
            proxies: vec![direct],
            upstreams: vec![discovered_upstream],
            ..Default::default()
        },
        &policies,
    );
    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn malformed_and_stale_upstream_acknowledgments_are_reported() {
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Warning,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: vec![
                    UpstreamAllowance {
                        namespace: " ferrum".to_string(),
                        id: "pool".to_string(),
                    },
                    UpstreamAllowance {
                        namespace: "ferrum".to_string(),
                        id: "missing".to_string(),
                    },
                ],
                allowed_external_upstreams: vec![UpstreamAllowance {
                    namespace: "ferrum".to_string(),
                    id: String::new(),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&GatewayConfig::default(), &policies);
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.severity == Severity::Error)
            .count(),
        2
    );
    assert!(findings.iter().any(|finding| {
        finding.severity == Severity::Info && finding.message.contains("stale")
    }));
}

#[test]
fn stale_upstream_acknowledgments_are_reported_in_stable_identity_order() {
    let allowances = ["zeta", "alpha"]
        .into_iter()
        .map(|id| UpstreamAllowance {
            namespace: "ferrum".to_string(),
            id: id.to_string(),
        })
        .collect::<Vec<_>>();
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Warning,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                allowed_service_discovery_upstreams: allowances.clone(),
                allowed_external_upstreams: allowances,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let messages = evaluate_policies(&GatewayConfig::default(), &policies)
        .into_iter()
        .map(|finding| finding.message)
        .collect::<Vec<_>>();
    assert!(messages[0].contains("id: 'alpha'"));
    assert!(messages[1].contains("id: 'zeta'"));
    assert!(messages[2].contains("id: 'alpha'"));
    assert!(messages[3].contains("id: 'zeta'"));
}

#[test]
fn duplicate_upstream_identity_is_a_blocking_configuration_error() {
    let cfg = GatewayConfig {
        upstreams: vec![
            upstream("duplicate", vec![target("one.svc.cluster.local")]),
            upstream("duplicate", vec![target("two.svc.cluster.local")]),
        ],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Warning,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Error);
    assert!(findings[0].message.contains("duplicate upstream identity"));
}

#[test]
fn allowed_backend_domains_quotes_an_empty_upstream_target() {
    let cfg = GatewayConfig {
        upstreams: vec![upstream("empty-host", vec![target("")])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("target host=''"));
}

#[test]
fn allowed_backend_domains_wildcard_does_not_match_root_domain() {
    let mut p = proxy("root", BackendScheme::Https, 30_000, true);
    p.backend_host = "example.com".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.example.com".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "allowed_backend_domains");
}

#[test]
fn allowed_backend_domains_wildcard_rejects_leading_empty_label() {
    let mut p = proxy("empty-label", BackendScheme::Https, 30_000, true);
    p.backend_host = ".example.com".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.example.com".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(evaluate_policies(&cfg, &policies).len(), 1);
}

#[test]
fn allowed_backend_domains_suffix_wildcard_does_not_match_ipv4() {
    let mut p = proxy("ip-suffix", BackendScheme::Https, 30_000, true);
    p.backend_host = "203.0.113.10".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.113.10".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(evaluate_policies(&cfg, &policies).len(), 1);
}

#[test]
fn allowed_backend_domains_checks_dns_override_with_routable_upstream() {
    let mut p = proxy("upstream-with-pin", BackendScheme::Https, 30_000, true);
    p.backend_host = String::new();
    p.upstream_id = Some("api-pool".to_string());
    p.dns_override = Some("203.0.113.10".to_string());
    let cfg = GatewayConfig {
        proxies: vec![p],
        upstreams: vec![upstream("api-pool", vec![target("api.svc.cluster.local")])],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["*.svc.cluster.local".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[1].id, "upstream-with-pin");
    assert!(findings[1].message.contains("'203.0.113.10'"));
}

#[test]
fn allowed_backend_domains_canonicalizes_equivalent_ip_literals() {
    let mut p = proxy("loopback", BackendScheme::Https, 30_000, true);
    p.backend_host = "[2001:0db8:0:0:0:0:0:1]".to_string();
    let cfg = GatewayConfig {
        proxies: vec![p],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_backend_domains: AllowedBackendDomainsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_domains: vec!["2001:db8::1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &policies).is_empty());
}

#[test]
fn require_auth_plugin_ignores_disabled_plugins() {
    // Proxy exists; an auth plugin exists in the same namespace at Global
    // scope but has enabled=false. The policy must still fire — disabled
    // plugins don't actually authenticate traffic.
    let p = proxy("p1", BackendScheme::Https, 30_000, true);
    let disabled_auth = PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "jwt-disabled".to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: "jwt_auth".to_string(),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: false,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        config: Default::default(),
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };
    let cfg = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![disabled_auth],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: gitforgeops::policy::config::RequireAuthPluginRuleConfig {
                enabled: true,
                severity: Severity::Error,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(
        findings.len(),
        1,
        "disabled auth plugin must not satisfy require_auth_plugin"
    );
    assert_eq!(findings[0].rule_id, "require_auth_plugin");

    // Same setup but plugin enabled — policy should be satisfied.
    let enabled_auth = PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "jwt-on".to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: "jwt_auth".to_string(),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        config: Default::default(),
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };
    let cfg2 = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![enabled_auth],
        ..Default::default()
    };
    let findings2 = evaluate_policies(&cfg2, &policies);
    assert!(findings2.is_empty(), "enabled auth plugin should satisfy");
}

#[test]
fn require_auth_plugin_uses_explicit_allowlist() {
    // The allowlist accepts canonical auth plugin ids such as `jwt_auth` and
    // rejects unrelated plugin names that merely contain auth-like
    // substrings (e.g. `body_size_audit`, `fake-auth-bypass`).
    use gitforgeops::config::schema::{PluginConfig, PluginScope};

    let make_plugin = |id: &str, name: &str| PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: name.to_string(),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        config: Default::default(),
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };

    let policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: gitforgeops::policy::config::RequireAuthPluginRuleConfig {
                enabled: true,
                severity: Severity::Error,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    // Cases 1 and 2: `jwt` and `basic-auth` are not gateway plugin names and
    // are not on the default allowlist, so a plugin by either name does not
    // count as an authenticator unless the operator lists it.
    for (id, name) in [("jwt-1", "jwt"), ("ba-1", "basic-auth")] {
        let cfg = GatewayConfig {
            proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
            plugin_configs: vec![make_plugin(id, name)],
            ..Default::default()
        };
        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(findings.len(), 1, "{name}: {findings:?}");
        assert!(
            findings[0]
                .message
                .contains("has no enabled authentication plugin in its effective plugin list"),
            "{findings:?}"
        );
    }

    // Case 3: plugin name containing `auth` substring but not on the
    // allowlist (e.g. an audit plugin) — policy must STILL fire.
    let cfg_substring = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![make_plugin("audit-1", "body_size_audit")],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg_substring, &policies);
    assert_eq!(
        findings.len(),
        1,
        "substring-only match must not satisfy the rule under the allowlist"
    );

    // Case 4: custom allowlist lets an org approve a non-default name, once
    // it declares the protocols the plugin authenticates.
    let declared = custom_protocols(&[("company_sso", HTTP_FAMILY_PROTOCOLS)]);
    let custom_policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: gitforgeops::policy::config::RequireAuthPluginRuleConfig {
                enabled: true,
                severity: Severity::Error,
                auth_plugin_names: vec!["company_sso".to_string()],
                custom_auth_plugin_protocols: declared,
                conditional_auth_exemptions: Vec::new(),
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg_custom = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![make_plugin("sso-1", "company_sso")],
        ..Default::default()
    };
    assert!(
        evaluate_policies(&cfg_custom, &custom_policies).is_empty(),
        "custom allowlist entry should satisfy the rule"
    );
    // With the custom allowlist, `jwt` is no longer accepted.
    let cfg_custom_jwt = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![make_plugin("jwt-1", "jwt")],
        ..Default::default()
    };
    assert_eq!(
        evaluate_policies(&cfg_custom_jwt, &custom_policies).len(),
        1,
        "custom allowlist should not fall back to defaults"
    );
}

/// A `custom_auth_plugin_protocols` map.
fn custom_protocols(
    entries: &[(&str, &[PluginProtocol])],
) -> std::collections::BTreeMap<String, Vec<PluginProtocol>> {
    entries
        .iter()
        .map(|(name, protocols)| (name.to_string(), protocols.to_vec()))
        .collect()
}

fn require_auth_policies(auth_plugin_names: Option<&[&str]>) -> PolicyConfig {
    let mut rule = gitforgeops::policy::config::RequireAuthPluginRuleConfig {
        enabled: true,
        severity: Severity::Error,
        ..Default::default()
    };
    if let Some(names) = auth_plugin_names {
        rule.auth_plugin_names = names.iter().map(|name| (*name).to_string()).collect();
    }
    PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: rule,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A stream listener as the gateway sees it: its own port, no HTTP route and,
/// unless `frontend_tls`, no TLS/DTLS termination.
fn stream_proxy(id: &str, scheme: BackendScheme, frontend_tls: bool) -> Proxy {
    let mut p = proxy(id, scheme, 30_000, true);
    p.listen_path = None;
    p.listen_port = Some(19001);
    p.frontend_tls = frontend_tls;
    p
}

fn global_plugin(id: &str, name: &str) -> PluginConfig {
    catalog_plugin(id, name, PluginScope::Global, None, serde_json::json!({}))
}

/// A `soap_ws_security` that checks who sent the message. The gateway leaves
/// every identity check off by default.
fn soap_plugin(id: &str) -> PluginConfig {
    catalog_plugin(
        id,
        "soap_ws_security",
        PluginScope::Global,
        None,
        serde_json::json!({"username_token": {"enabled": true}}),
    )
}

fn group_plugin(id: &str, name: &str) -> PluginConfig {
    catalog_plugin(
        id,
        name,
        PluginScope::ProxyGroup,
        None,
        serde_json::json!({}),
    )
}

fn auth_findings(cfg: &GatewayConfig, policies: &PolicyConfig) -> Vec<String> {
    evaluate_policies(cfg, policies)
        .into_iter()
        .filter(|finding| finding.rule_id == "require_auth_plugin")
        .map(|finding| finding.message)
        .collect()
}

#[test]
fn require_auth_plugin_ignores_http_only_authenticators_on_stream_listeners() {
    let policies = require_auth_policies(None);

    // HTTP + a global key_auth still qualifies.
    let http = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("key-1", "key_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&http, &policies).is_empty());

    // A plain TCP or UDP listener never runs key_auth, so it stays
    // unauthenticated however the plugin is scoped.
    for scheme in [
        BackendScheme::Tcp,
        BackendScheme::Tcps,
        BackendScheme::Udp,
        BackendScheme::Dtls,
    ] {
        let cfg = GatewayConfig {
            proxies: vec![stream_proxy("stream", scheme, false)],
            plugin_configs: vec![global_plugin("key-1", "key_auth")],
            ..Default::default()
        };
        let findings = auth_findings(&cfg, &policies);
        assert_eq!(findings.len(), 1, "{scheme:?}: {findings:?}");
        assert!(findings[0].contains("stream proxy stream"), "{findings:?}");
        assert!(findings[0].contains("key_auth (key-1)"), "{findings:?}");
    }

    // Every HTTP-family authenticator is skipped, even behind TLS termination.
    for name in [
        "jwks_auth",
        "oauth2_introspection",
        "oidc_relying_party",
        "jwt_auth",
        "key_auth",
        "ldap_auth",
        "basic_auth",
        "hmac_auth",
        "soap_ws_security",
    ] {
        let cfg = GatewayConfig {
            proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
            plugin_configs: vec![global_plugin("auth-1", name)],
            ..Default::default()
        };
        assert_eq!(
            auth_findings(&cfg, &policies).len(),
            1,
            "{name} does not run on a TCP listener"
        );
    }
}

#[test]
fn require_auth_plugin_does_not_count_authenticators_on_http_passthrough() {
    let policies = require_auth_policies(None);
    let mut passthrough = proxy("api", BackendScheme::Https, 30_000, true);
    passthrough.passthrough = true;
    let cfg = GatewayConfig {
        proxies: vec![passthrough],
        plugin_configs: vec![global_plugin("key-1", "key_auth")],
        ..Default::default()
    };

    let findings = auth_findings(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("fails closed")
            && findings[0].contains("rejects on non-stream proxies"),
        "{findings:?}"
    );
    assert!(findings[0].contains("key_auth (key-1)"), "{findings:?}");

    let ordinary = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("key-1", "key_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&ordinary, &policies).is_empty());

    let security_findings =
        gitforgeops::diff::security::audit_security_with_policy(&cfg, Some(&policies));
    assert!(security_findings.iter().any(|finding| {
        finding.kind == "Proxy"
            && finding.severity == "warning"
            && finding
                .message
                .contains("No auth plugin counts on HTTP proxy api")
            && finding.message.contains("key_auth (key-1)")
    }));
    assert!(security_findings.iter().any(|finding| {
        finding.kind == "Proxy"
            && finding.message.contains("sets passthrough: true")
            && finding.message.contains("fails closed")
            && finding.message.contains("passthrough: false")
    }));
    let ordinary_security_findings =
        gitforgeops::diff::security::audit_security_with_policy(&ordinary, Some(&policies));
    assert!(!ordinary_security_findings.iter().any(|finding| {
        finding.kind == "Proxy"
            && finding
                .message
                .contains("No auth plugin counts on HTTP proxy")
    }));
}

#[test]
fn require_auth_plugin_assesses_stream_identity_separately() {
    let policies = require_auth_policies(None);

    // Terminating TLS/DTLS with a stream authenticator qualifies on both
    // transports.
    for scheme in [
        BackendScheme::Tcp,
        BackendScheme::Tcps,
        BackendScheme::Udp,
        BackendScheme::Dtls,
    ] {
        let cfg = GatewayConfig {
            proxies: vec![stream_proxy("stream", scheme, true)],
            plugin_configs: vec![global_plugin("auth-1", "mtls_auth")],
            ..Default::default()
        };
        assert!(
            auth_findings(&cfg, &policies).is_empty(),
            "mtls_auth on a terminating {scheme:?} listener establishes an identity"
        );
    }

    // The same authenticator on a listener that never sees a client
    // certificate is reported as a listener problem, not a missing plugin.
    let plaintext = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, false)],
        plugin_configs: vec![global_plugin("mtls-1", "mtls_auth")],
        ..Default::default()
    };
    let findings = auth_findings(&plaintext, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("does not terminate TLS/DTLS"));
    assert!(findings[0].contains("mtls_auth (mtls-1)"));

    let mut passthrough = stream_proxy("stream", BackendScheme::Udp, true);
    passthrough.passthrough = true;
    let passthrough = GatewayConfig {
        proxies: vec![passthrough],
        plugin_configs: vec![global_plugin("mtls-1", "mtls_auth")],
        ..Default::default()
    };
    let findings = auth_findings(&passthrough, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("does not terminate TLS/DTLS"));
}

#[test]
fn require_auth_plugin_does_not_count_spiffe_identity() {
    // spiffe_identity only extracts a SPIFFE ID. On HTTP requests and stream
    // connections alike, a peer without one is let through, so it
    // authenticates nothing and is not a default authenticator.
    use gitforgeops::plugin_catalog::AUTH_PLUGIN_NAMES;
    assert!(!AUTH_PLUGIN_NAMES.contains(&"spiffe_identity"));

    let policies = require_auth_policies(None);
    let proxies = [
        proxy("api", BackendScheme::Https, 30_000, true),
        stream_proxy("stream", BackendScheme::Tcp, true),
        stream_proxy("stream", BackendScheme::Udp, true),
    ];
    for listener in proxies {
        let cfg = GatewayConfig {
            proxies: vec![listener],
            plugin_configs: vec![global_plugin("spiffe-1", "spiffe_identity")],
            ..Default::default()
        };
        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "require_auth_plugin");
        assert!(finding.is_blocking());
        assert!(
            finding.message.contains("no enabled authentication plugin"),
            "{finding:?}"
        );
        let remediation = finding.remediation.as_deref().unwrap_or_default();
        assert!(remediation.contains("mtls_auth"), "{remediation}");
        assert!(!remediation.contains("spiffe_identity"), "{remediation}");
    }

    // Loading a policy file that allowlists it fails; an in-memory allowlist
    // that names it still does not make it an authenticator: it is reported
    // as ignored.
    let explicit = require_auth_policies(Some(&["spiffe_identity"]));
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("spiffe-1", "spiffe_identity")],
        ..Default::default()
    };
    let findings = auth_findings(&cfg, &explicit);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("ignored: spiffe_identity (spiffe-1)"),
        "{findings:?}"
    );
}

#[test]
fn require_auth_plugin_requires_an_authenticator_for_every_http_family_protocol() {
    // Ferrum Edge v0.9.10 filters each request's plugin chain by its protocol.
    // soap_ws_security declares HTTP only, so gRPC and WebSocket requests to
    // a proxy it alone protects reach the backend unauthenticated.
    let policies = require_auth_policies(None);

    let soap_only = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![soap_plugin("soap-1")],
        ..Default::default()
    };
    let findings = evaluate_policies(&soap_only, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings[0];
    assert!(finding.is_blocking());
    assert!(
        finding.message.contains("gRPC, WebSocket requests")
            && finding.message.contains("soap_ws_security (soap-1)"),
        "{finding:?}"
    );
    let remediation = finding.remediation.as_deref().unwrap_or_default();
    assert!(remediation.contains("key_auth"), "{remediation}");
    assert!(!remediation.contains("soap_ws_security"), "{remediation}");

    // Adding an authenticator that runs on gRPC and WebSocket closes the gap.
    let with_jwt = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![soap_plugin("soap-1"), global_plugin("jwt-1", "jwt_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&with_jwt, &policies).is_empty());
}

/// A `jwks_auth` that forwards a request carrying no token.
fn optional_token_plugin(id: &str) -> PluginConfig {
    catalog_plugin(
        id,
        "jwks_auth",
        PluginScope::Global,
        None,
        serde_json::json!({"allow_missing_token": true}),
    )
}

#[test]
fn require_auth_plugin_reads_whether_a_missing_token_is_allowed() {
    let policies = require_auth_policies(None);
    let with = |plugins: Vec<PluginConfig>| GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: plugins,
        ..Default::default()
    };

    let findings = evaluate_policies(&with(vec![optional_token_plugin("jwks-1")]), &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].is_blocking(), "{findings:?}");
    assert!(
        findings[0]
            .message
            .contains("jwks_auth (jwks-1) with allow_missing_token: true"),
        "{findings:?}"
    );
    let remediation = findings[0].remediation.as_deref().unwrap_or_default();
    assert!(remediation.contains("allow_missing_token"), "{remediation}");
    assert!(gitforgeops::verdict::policy_blocker(&findings).is_some());

    // The default, spelled out or not, refuses a request without a token.
    for config in [
        serde_json::json!({}),
        serde_json::json!({"allow_missing_token": false}),
    ] {
        let strict = catalog_plugin("jwks-1", "jwks_auth", PluginScope::Global, None, config);
        assert!(auth_findings(&with(vec![strict]), &policies).is_empty());
    }

    // The gateway forwards such a request only when no other authenticator
    // applies to it, so a second one on every protocol covers the proxy.
    let paired = with(vec![
        optional_token_plugin("jwks-1"),
        global_plugin("key-1", "key_auth"),
    ]);
    assert!(auth_findings(&paired, &policies).is_empty());

    // One that applies to some requests only does not.
    let conditional = with_trigger(
        global_plugin("key-1", "key_auth"),
        serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
    );
    let findings = auth_findings(
        &with(vec![optional_token_plugin("jwks-1"), conditional]),
        &policies,
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("jwks_auth (jwks-1)") && findings[0].contains("key_auth (key-1)"),
        "{findings:?}"
    );
}

#[test]
fn require_auth_plugin_rejects_a_scoped_replacement_that_allows_a_missing_token() {
    let policies = require_auth_policies(None);
    let mut scoped = optional_token_plugin("jwks-api");
    scoped.scope = PluginScope::Proxy;
    scoped.proxy_id = Some("api".to_string());
    let api = proxy("api", BackendScheme::Https, 30_000, true);
    let cfg = GatewayConfig {
        proxies: vec![
            attach(api, &["jwks-api"]),
            proxy("other", BackendScheme::Https, 30_000, true),
        ],
        plugin_configs: vec![global_plugin("jwks-global", "jwks_auth"), scoped],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "api");
    assert!(
        findings[0].message.contains("jwks_auth (jwks-api)"),
        "{findings:?}"
    );
}

#[test]
fn conditional_auth_exemption_does_not_cover_an_optional_token() {
    let mut policies = require_auth_policies(None);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let private_only = serde_json::json!({"match": {"path": {"prefix": ["/private"]}}});
    for plugin in [
        optional_token_plugin("jwks-1"),
        with_trigger(optional_token_plugin("jwks-1"), private_only),
    ] {
        let cfg = GatewayConfig {
            proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
            plugin_configs: vec![plugin],
            ..Default::default()
        };
        let findings = evaluate_policies(&cfg, &policies);
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == "Proxy" && finding.is_blocking()),
            "{findings:?}"
        );
    }
}

#[test]
fn require_auth_plugin_needs_an_identity_check_on_soap_ws_security() {
    let policies = require_auth_policies(None);
    let findings_for = |config: serde_json::Value| {
        let cfg = GatewayConfig {
            proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
            plugin_configs: vec![catalog_plugin(
                "soap-1",
                "soap_ws_security",
                PluginScope::Global,
                None,
                config,
            )],
            ..Default::default()
        };
        auth_findings(&cfg, &policies)
    };

    // Timestamp validation says nothing about who sent the message.
    for config in [
        serde_json::json!({"timestamp": {"require": true}}),
        serde_json::json!({"username_token": {"enabled": false}}),
    ] {
        let findings = findings_for(config);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].contains(
                "soap_ws_security (soap-1) with no enabled username_token, x509_signature or saml check"
            ),
            "{findings:?}"
        );
    }

    // Any identity check covers plain HTTP; only the other protocols remain.
    for check in ["username_token", "x509_signature", "saml"] {
        let mut config = serde_json::json!({});
        config[check] = serde_json::json!({"enabled": true});
        let findings = findings_for(config);
        assert_eq!(findings.len(), 1, "{check}: {findings:?}");
        assert!(
            findings[0].contains("gRPC, WebSocket requests")
                && !findings[0].contains("without an identity"),
            "{check}: {findings:?}"
        );
    }
}

#[test]
fn require_auth_plugin_honours_declared_custom_authenticator_protocols() {
    let mut policies = require_auth_policies(Some(&["company_sso"]));
    policies
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols = custom_protocols(&[("company_sso", HTTP_FAMILY_PROTOCOLS)]);

    let http = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("sso-1", "company_sso")],
        ..Default::default()
    };
    assert!(auth_findings(&http, &policies).is_empty());

    // Declaring the HTTP family does not extend it to stream listeners.
    let stream = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![global_plugin("sso-1", "company_sso")],
        ..Default::default()
    };
    assert_eq!(auth_findings(&stream, &policies).len(), 1);

    // A custom stream authenticator is declared persistently rather than
    // released per PR.
    policies
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols =
        custom_protocols(&[("company_sso", &[PluginProtocol::Tcp][..])]);
    assert!(auth_findings(&stream, &policies).is_empty());
    let findings = auth_findings(&http, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("were ignored: company_sso (sso-1)"),
        "{findings:?}"
    );
}

#[test]
fn require_auth_plugin_applies_protocol_rules_to_proxy_group_attachments() {
    let policies = require_auth_policies(None);

    let key_group = GatewayConfig {
        proxies: vec![attach(
            stream_proxy("stream", BackendScheme::Tcp, true),
            &["key-group"],
        )],
        plugin_configs: vec![group_plugin("key-group", "key_auth")],
        ..Default::default()
    };
    let findings = auth_findings(&key_group, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("key_auth (key-group)"));

    let mtls_group = GatewayConfig {
        proxies: vec![attach(
            stream_proxy("stream", BackendScheme::Udp, true),
            &["mtls-group"],
        )],
        plugin_configs: vec![group_plugin("mtls-group", "mtls_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&mtls_group, &policies).is_empty());

    // The same group authenticator still protects an HTTP member.
    let http_member = GatewayConfig {
        proxies: vec![attach(
            proxy("api", BackendScheme::Https, 30_000, true),
            &["key-group"],
        )],
        plugin_configs: vec![group_plugin("key-group", "key_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&http_member, &policies).is_empty());
}

#[test]
fn require_auth_plugin_fails_closed_for_unverified_stream_authenticators() {
    // A custom authenticator's supported protocols are not visible here, so
    // without a declaration it counts for plain HTTP requests only, the
    // gateway's trait default.
    let policies = require_auth_policies(Some(&["company_sso", "mtls_auth"]));

    let http = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("sso-1", "company_sso")],
        ..Default::default()
    };
    let findings = auth_findings(&http, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("gRPC, WebSocket requests")
            && findings[0].contains("company_sso (sso-1)"),
        "{findings:?}"
    );

    let stream = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![global_plugin("sso-1", "company_sso")],
        ..Default::default()
    };
    assert_eq!(auth_findings(&stream, &policies).len(), 1);

    // The allowlist matches `plugin_name` exactly, as the gateway resolves
    // it: a case variant is neither listed nor run on a stream listener.
    let case_variant = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![global_plugin("mtls-1", "MTLS_AUTH")],
        ..Default::default()
    };
    assert_eq!(auth_findings(&case_variant, &policies).len(), 1);

    let canonical = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![global_plugin("mtls-1", "mtls_auth")],
        ..Default::default()
    };
    assert!(auth_findings(&canonical, &policies).is_empty());
}

/// `plugin` with a `trigger` whose predicate tree is `when`.
fn with_trigger(mut plugin: PluginConfig, when: serde_json::Value) -> PluginConfig {
    let trigger = serde_json::json!({ "when": when });
    plugin.trigger = Some(serde_json::from_value(trigger).expect("trigger fixture"));
    plugin
}

#[test]
fn require_auth_plugin_does_not_count_conditional_authenticators() {
    // A trigger restricts which requests the gateway runs an authenticator on;
    // every request it does not match reaches the backend unauthenticated. No
    // predicate is taken as proof that it matches every request, not even a
    // protocol list naming every HTTP-family protocol.
    let policies = require_auth_policies(None);
    let triggers = [
        serde_json::json!({"match": {"protocol": ["http1"]}}),
        serde_json::json!({"match": {"protocol": [
            "http1", "http2", "http3", "grpc", "grpc_web", "websocket"
        ]}}),
        serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
        serde_json::json!({"match": {"method": ["POST", "PUT", "DELETE"]}}),
        serde_json::json!({"not": {"match": {"path": {"exact": ["/health"]}}}}),
        serde_json::json!({"any": [
            {"match": {"protocol": ["http1"]}},
            {"match": {"method": ["GET"]}}
        ]}),
    ];
    for when in triggers {
        let auth = with_trigger(global_plugin("key-1", "key_auth"), when.clone());
        let cfg = GatewayConfig {
            proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
            plugin_configs: vec![auth],
            ..Default::default()
        };
        let findings = evaluate_policies(&cfg, &policies);
        assert_eq!(findings.len(), 1, "{when}: {findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "require_auth_plugin");
        assert!(finding.is_blocking(), "{when}: {finding:?}");
        assert!(
            finding.message.contains("runs on every request")
                && finding.message.contains("not counted")
                && finding.message.contains("key_auth (key-1)"),
            "{when}: {finding:?}"
        );
        let remediation = finding.remediation.as_deref().unwrap_or_default();
        assert!(
            remediation.contains("code-owned conditional-auth exemption"),
            "{remediation}"
        );

        // `plan` and `apply` refuse on this same predicate.
        assert!(
            gitforgeops::verdict::policy_blocker(&findings).is_some(),
            "{when}"
        );
    }
}

#[test]
fn conditional_auth_exemption_is_exact_and_reports_stale_entries() {
    let conditional = with_trigger(
        global_plugin("key-1", "key_auth"),
        serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
    );
    let mut other_namespace = proxy("api", BackendScheme::Https, 30_000, true);
    other_namespace.namespace = "other".to_string();
    let mut other_conditional = conditional.clone();
    other_conditional.namespace = "other".to_string();
    let cfg = GatewayConfig {
        proxies: vec![
            proxy("api", BackendScheme::Https, 30_000, true),
            other_namespace,
        ],
        plugin_configs: vec![conditional, other_conditional],
        ..Default::default()
    };
    let mut policies = require_auth_policies(None);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];

    let findings = evaluate_policies(&cfg, &policies);
    let auth_findings = findings
        .iter()
        .filter(|finding| finding.rule_id == "require_auth_plugin")
        .collect::<Vec<_>>();
    assert_eq!(auth_findings.len(), 2, "{findings:?}");
    let blocking = auth_findings
        .iter()
        .filter(|finding| finding.is_blocking())
        .collect::<Vec<_>>();
    assert_eq!(blocking.len(), 1, "{findings:?}");
    assert_eq!(blocking[0].namespace, "other");
    assert_eq!(blocking[0].id, "api");
    assert!(blocking[0].message.contains("conditional"));

    let exempt = gitforgeops::plugin_catalog::auth_coverage(
        &gitforgeops::plugin_catalog::EnabledPlugins::new(&cfg),
        &cfg.proxies[0],
        &policies.policies.require_auth_plugin.auth_allowlist(),
    );
    assert!(!exempt.is_authenticated());
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                finding.severity == Severity::Info
                    && finding.namespace == "ferrum"
                    && finding.message.contains("exemption 'ferrum/api'")
            })
            .count(),
        1,
        "{findings:?}"
    );
    assert!(!findings
        .iter()
        .any(|finding| { finding.kind == "PolicyConfig" && finding.message.contains("stale") }));

    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/missing".to_string()];
    let stale = evaluate_policies(&cfg, &policies);
    assert!(stale.iter().any(|finding| {
        finding.kind == "PolicyConfig"
            && finding.severity == Severity::Info
            && finding.message.contains("ferrum/missing")
    }));
    assert!(stale
        .iter()
        .any(|finding| finding.namespace == "ferrum" && finding.is_blocking()));

    let mut other_only = proxy("api", BackendScheme::Https, 30_000, true);
    other_only.namespace = "other".to_string();
    let filtered_document = GatewayConfig {
        proxies: vec![other_only],
        ..Default::default()
    };
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/missing".to_string()];
    assert!(!evaluate_policies(&filtered_document, &policies)
        .iter()
        .any(|finding| finding.kind == "PolicyConfig"));
}

#[test]
fn conditional_auth_exemptions_only_cover_complete_identity_and_protocol_gaps() {
    let trigger = serde_json::json!({"match": {"path": {"prefix": ["/private"]}}});

    let mut http_only = global_plugin("custom-1", "company_sso");
    http_only = with_trigger(http_only, trigger.clone());
    let http_policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: gitforgeops::policy::config::RequireAuthPluginRuleConfig {
                enabled: true,
                severity: Severity::Error,
                auth_plugin_names: vec!["company_sso".to_string()],
                conditional_auth_exemptions: vec!["ferrum/api".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let http_cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![http_only],
        ..Default::default()
    };
    let http_findings = evaluate_policies(&http_cfg, &http_policies)
        .into_iter()
        .filter(|finding| finding.kind == "Proxy")
        .collect::<Vec<_>>();
    assert_eq!(http_findings.len(), 1, "{http_findings:?}");
    assert!(http_findings[0].is_blocking(), "{http_findings:?}");
    assert!(
        http_findings[0].message.contains("gRPC, WebSocket")
            && http_findings[0].message.contains("does not cover this gap"),
        "{http_findings:?}"
    );
    let security_findings =
        gitforgeops::diff::security::audit_security_with_policy(&http_cfg, Some(&http_policies));
    assert!(security_findings.iter().any(|finding| {
        finding.kind == "Proxy"
            && finding.severity == "warning"
            && finding.message.contains("does not cover this gap")
    }));

    let mut mtls = with_trigger(global_plugin("mtls-1", "mtls_auth"), trigger);
    mtls.namespace = "ferrum".to_string();
    let stream_cfg = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcps, false)],
        plugin_configs: vec![mtls],
        ..Default::default()
    };
    let mut stream_policies = require_auth_policies(None);
    stream_policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/stream".to_string()];
    let stream_findings = evaluate_policies(&stream_cfg, &stream_policies)
        .into_iter()
        .filter(|finding| finding.kind == "Proxy")
        .collect::<Vec<_>>();
    assert_eq!(stream_findings.len(), 1, "{stream_findings:?}");
    assert!(stream_findings[0].is_blocking(), "{stream_findings:?}");
    assert!(
        stream_findings[0]
            .message
            .contains("does not terminate TLS/DTLS"),
        "{stream_findings:?}"
    );
    let security_findings = gitforgeops::diff::security::audit_security_with_policy(
        &stream_cfg,
        Some(&stream_policies),
    );
    assert!(security_findings.iter().any(|finding| {
        finding.kind == "Proxy"
            && finding.severity == "warning"
            && finding.message.contains("does not cover this gap")
    }));

    let mut passthrough = proxy("api", BackendScheme::Https, 30_000, true);
    passthrough.passthrough = true;
    let passthrough_config = GatewayConfig {
        proxies: vec![passthrough],
        plugin_configs: vec![with_trigger(
            global_plugin("jwt-1", "jwt_auth"),
            serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
        )],
        ..Default::default()
    };
    let mut passthrough_policy = require_auth_policies(None);
    passthrough_policy
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let passthrough_findings = evaluate_policies(&passthrough_config, &passthrough_policy)
        .into_iter()
        .filter(|finding| finding.kind == "Proxy")
        .collect::<Vec<_>>();
    assert_eq!(passthrough_findings.len(), 1, "{passthrough_findings:?}");
    assert!(
        passthrough_findings[0].is_blocking(),
        "{passthrough_findings:?}"
    );
    assert!(
        passthrough_findings[0]
            .message
            .contains("does not terminate TLS/DTLS"),
        "{passthrough_findings:?}"
    );
    assert!(
        !passthrough_findings[0]
            .message
            .contains("permitted by conditional-auth exemption"),
        "{passthrough_findings:?}"
    );
}

#[test]
fn conditional_auth_exemption_accepts_tls_terminated_stream_mtls() {
    let mut policies = require_auth_policies(None);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/stream".to_string()];
    let conditional = with_trigger(
        global_plugin("mtls-1", "mtls_auth"),
        serde_json::json!({"match": {"sni": {"exact": ["internal.example"]}}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcp, true)],
        plugin_configs: vec![conditional],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, Severity::Info, "{findings:?}");
    assert!(!findings[0].is_blocking(), "{findings:?}");
    assert!(
        findings[0].message.contains("exemption 'ferrum/stream'"),
        "{findings:?}"
    );
}

#[test]
fn conditional_auth_exemption_accepts_declared_http_family_custom_auth() {
    let mut policies = require_auth_policies(Some(&["company_sso"]));
    policies
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols = custom_protocols(&[("company_sso", HTTP_FAMILY_PROTOCOLS)]);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let conditional = with_trigger(
        global_plugin("sso-1", "company_sso"),
        serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![conditional],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, Severity::Info, "{findings:?}");
    assert!(!findings[0].is_blocking(), "{findings:?}");
    assert!(
        findings[0].message.contains("exemption 'ferrum/api'"),
        "{findings:?}"
    );
}

#[test]
fn conditional_auth_exemption_accepts_mixed_unconditional_and_conditional_protocols() {
    let mut policies = require_auth_policies(Some(&["soap_ws_security", "company_sso"]));
    policies
        .policies
        .require_auth_plugin
        .custom_auth_plugin_protocols = custom_protocols(&[(
        "company_sso",
        &[PluginProtocol::Grpc, PluginProtocol::WebSocket],
    )]);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let conditional = with_trigger(
        global_plugin("sso-1", "company_sso"),
        serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![soap_plugin("soap-1"), conditional],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, Severity::Info, "{findings:?}");
    assert!(!findings[0].is_blocking(), "{findings:?}");
    assert!(
        findings[0].message.contains("exemption 'ferrum/api'"),
        "{findings:?}"
    );
}

#[test]
fn conditional_auth_exemptions_are_stale_when_auth_is_missing_or_unconditional() {
    let mut policies = require_auth_policies(None);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];

    let no_auth = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        ..Default::default()
    };
    let findings = evaluate_policies(&no_auth, &policies);
    assert!(findings.iter().any(|finding| {
        finding.kind == "Proxy" && finding.id == "api" && finding.is_blocking()
    }));
    assert!(findings.iter().any(|finding| {
        finding.kind == "PolicyConfig"
            && finding.severity == Severity::Info
            && finding
                .message
                .contains("stale conditional-auth exemption 'ferrum/api'")
    }));

    let fully_authenticated = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("jwt-1", "jwt_auth")],
        ..Default::default()
    };
    let findings = evaluate_policies(&fully_authenticated, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[0].severity, Severity::Info);

    let mut proxy_named_api = proxy("actual-id", BackendScheme::Https, 30_000, true);
    proxy_named_api.name = Some("api".to_string());
    let mismatched_identity = GatewayConfig {
        proxies: vec![proxy_named_api],
        plugin_configs: vec![with_trigger(
            global_plugin("key-1", "key_auth"),
            serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
        )],
        ..Default::default()
    };
    let mut identity_policies = require_auth_policies(None);
    identity_policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let findings = evaluate_policies(&mismatched_identity, &identity_policies);
    let proxy_finding = findings
        .iter()
        .find(|finding| finding.kind == "Proxy")
        .expect("mismatched proxy identity remains blocking");
    assert_eq!(proxy_finding.id, "actual-id");
    assert!(proxy_finding.is_blocking(), "{findings:?}");
}

#[test]
fn conditional_auth_exemption_matching_is_case_sensitive_and_disabled_rule_is_quiet() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![with_trigger(
            global_plugin("key-1", "key_auth"),
            serde_json::json!({"match": {"path": {"prefix": ["/private"]}}}),
        )],
        ..Default::default()
    };
    let mut policies = require_auth_policies(None);
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/API".to_string()];
    let findings = evaluate_policies(&cfg, &policies);
    let proxy_finding = findings
        .iter()
        .find(|finding| finding.kind == "Proxy")
        .expect("case-mismatched exemption does not apply");
    assert_eq!(proxy_finding.severity, Severity::Error);
    assert_eq!(proxy_finding.id, "api");

    policies.policies.require_auth_plugin.enabled = false;
    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/api".to_string()];
    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings.is_empty(), "{findings:?}");

    policies
        .policies
        .require_auth_plugin
        .conditional_auth_exemptions = vec!["ferrum/missing".to_string()];
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].kind, "PolicyConfig");
    assert_eq!(findings[0].severity, Severity::Info);
}

#[test]
fn require_auth_plugin_accepts_conditional_authenticators_beside_an_unconditional_one() {
    let policies = require_auth_policies(None);
    let path_only = serde_json::json!({"match": {"path": {"prefix": ["/admin"]}}});
    let conditional = with_trigger(global_plugin("key-1", "key_auth"), path_only);

    // An unconditional authenticator on every protocol satisfies the rule; a
    // conditional one beside it adds a check and is not reported.
    let cfg = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![conditional.clone(), global_plugin("jwt-1", "jwt_auth")],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert!(findings.is_empty(), "{findings:?}");
    assert!(gitforgeops::verdict::policy_blocker(&findings).is_none());

    // A conditional authenticator does not fill the protocol gap an
    // unconditional HTTP-only one leaves.
    let soap = GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![conditional, soap_plugin("soap-1")],
        ..Default::default()
    };
    let findings = auth_findings(&soap, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("gRPC, WebSocket requests")
            && findings[0].contains("soap_ws_security (soap-1)")
            && findings[0].contains("not counted")
            && findings[0].contains("key_auth (key-1)"),
        "{findings:?}"
    );
}

#[test]
fn require_auth_plugin_rejects_a_conditional_scoped_replacement() {
    // A proxy-scoped instance replaces the global instance of the same
    // `plugin_name` on that proxy. When the scoped one carries a trigger, the
    // unconditional global no longer runs there.
    let policies = require_auth_policies(None);
    let scoped = catalog_plugin(
        "key-api",
        "key_auth",
        PluginScope::Proxy,
        Some("api"),
        serde_json::json!({}),
    );
    let http1_only = serde_json::json!({"match": {"protocol": ["http1"]}});
    let scoped = with_trigger(scoped, http1_only);
    let api = proxy("api", BackendScheme::Https, 30_000, true);
    let cfg = GatewayConfig {
        proxies: vec![
            attach(api, &["key-api"]),
            proxy("other", BackendScheme::Https, 30_000, true),
        ],
        plugin_configs: vec![global_plugin("key-global", "key_auth"), scoped],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "api");
    assert!(findings[0].is_blocking());
    assert!(
        findings[0].message.contains("key_auth (key-api)")
            && !findings[0].message.contains("key-global"),
        "{:?}",
        findings[0]
    );
    assert!(gitforgeops::verdict::policy_blocker(&findings).is_some());

    // The same scoped replacement without a trigger authenticates every
    // request, and the global instance still covers `other` throughout.
    let mut unconditional = cfg.clone();
    unconditional.plugin_configs[1].trigger = None;
    assert!(auth_findings(&unconditional, &policies).is_empty());
}

#[test]
fn require_auth_plugin_does_not_count_conditional_stream_authenticators() {
    let policies = require_auth_policies(None);
    let sni_only = serde_json::json!({"match": {"sni": {"exact": ["internal.example"]}}});
    let mtls = with_trigger(global_plugin("mtls-1", "mtls_auth"), sni_only);
    let cfg = GatewayConfig {
        proxies: vec![stream_proxy("stream", BackendScheme::Tcps, true)],
        plugin_configs: vec![mtls],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].is_blocking());
    assert!(
        findings[0].message.contains("every connection")
            && findings[0].message.contains("mtls_auth (mtls-1)"),
        "{:?}",
        findings[0]
    );

    // The unconditional authenticator on the same listener qualifies.
    let mut unconditional = cfg.clone();
    unconditional.plugin_configs[0].trigger = None;
    assert!(auth_findings(&unconditional, &policies).is_empty());
}

#[test]
fn stream_auth_catalog_matches_the_gateway_protocol_contract() {
    use gitforgeops::plugin_catalog::{
        builtin_auth_protocols, http_family_auth_plugin_names, is_builtin, proxy_transport,
        AuthAllowlist, ProxyTransport, AUTH_PLUGIN_NAMES, STREAM_AUTH_PLUGIN_NAMES,
    };

    let http = proxy("api", BackendScheme::Https, 30_000, true);
    let tcp = stream_proxy("tcp", BackendScheme::Tcps, true);
    let udp = stream_proxy("udp", BackendScheme::Dtls, true);
    assert_eq!(proxy_transport(&http), ProxyTransport::HttpFamily);
    assert_eq!(proxy_transport(&tcp), ProxyTransport::Tcp);
    assert_eq!(proxy_transport(&udp), ProxyTransport::Udp);
    assert_eq!(
        ProxyTransport::HttpFamily.request_protocols(),
        HTTP_FAMILY_PROTOCOLS
    );

    // Pinned to Ferrum Edge v0.9.10: mtls_auth is the only built-in that both
    // runs on stream listeners and rejects an unauthenticated peer there.
    assert_eq!(STREAM_AUTH_PLUGIN_NAMES, &["mtls_auth"]);
    for name in AUTH_PLUGIN_NAMES {
        assert!(is_builtin(name), "{name}");
        let protocols = builtin_auth_protocols(name);
        let stream_capable = STREAM_AUTH_PLUGIN_NAMES.contains(name);
        assert_eq!(protocols.contains(&PluginProtocol::Tcp), stream_capable);
        assert_eq!(protocols.contains(&PluginProtocol::Udp), stream_capable);
        assert!(protocols.contains(&PluginProtocol::Http), "{name} on HTTP");
    }
    // soap_ws_security declares HTTP_ONLY_PROTOCOLS: gRPC and WebSocket
    // requests skip it. Every other built-in covers the whole HTTP family.
    assert_eq!(
        builtin_auth_protocols("soap_ws_security"),
        &[PluginProtocol::Http]
    );
    let http_family = http_family_auth_plugin_names();
    for name in AUTH_PLUGIN_NAMES {
        assert_eq!(http_family.contains(name), *name != "soap_ws_security");
    }
    // A built-in that is not an authenticator runs as one on no protocol.
    assert!(builtin_auth_protocols("spiffe_identity").is_empty());
    assert!(builtin_auth_protocols("rate_limiting").is_empty());

    // An undeclared custom authenticator gets the gateway's trait default.
    let allowlist = AuthAllowlist::new(&["company_sso".to_string()], &Default::default());
    assert_eq!(allowlist.protocols("company_sso"), &[PluginProtocol::Http]);
    assert!(!allowlist.runs_on("company_sso", PluginProtocol::Tcp));
}

#[test]
fn forbid_tls_verify_disabled_covers_upstreams() {
    // Regression guard: the rule used to scan proxies only. Upstream
    // carries the same field, and a proxy can delegate to an upstream —
    // proxy-only scan lets an upstream set tls_verify=false and bypass.
    use gitforgeops::config::schema::{LoadBalancerAlgorithm, Upstream};
    let upstream_insecure = Upstream {
        labels: Default::default(),
        extra: Default::default(),
        id: "api-pool".to_string(),
        name: None,
        namespace: "ferrum".to_string(),
        targets: vec![],
        algorithm: LoadBalancerAlgorithm::default(),
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: false, // <-- the violation
        backend_tls_server_ca_cert_path: None,
        subsets: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: vec![],
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };
    let cfg = GatewayConfig {
        upstreams: vec![upstream_insecure],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            forbid_tls_verify_disabled: ForbidTlsVerifyDisabledRuleConfig {
                enabled: true,
                severity: Severity::Error,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "Upstream");
    assert_eq!(findings[0].id, "api-pool");
}

#[test]
fn forbid_tls_verify_disabled_triggers_on_false() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("risky", BackendScheme::Https, 30_000, false)],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            forbid_tls_verify_disabled: ForbidTlsVerifyDisabledRuleConfig {
                enabled: true,
                severity: Severity::Warning,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(!findings[0].is_blocking()); // warning does not block
}

#[test]
fn next_link_extracts_next_page_url() {
    // The Link header parser SSH key discovery pagination uses.
    use gitforgeops::policy::github_override::{next_link, NextLink};

    let header = r#"<https://api.github.com/repos/x/y/issues/1/events?page=2>; rel="next", <https://api.github.com/repos/x/y/issues/1/events?page=5>; rel="last""#;
    assert_eq!(
        next_link(header),
        NextLink::Next("https://api.github.com/repos/x/y/issues/1/events?page=2".into())
    );

    // Last page: only `prev` + `first`, no `next`.
    let last_page = r#"<https://h/p4>; rel="prev", <https://h/p1>; rel="first""#;
    assert_eq!(next_link(last_page), NextLink::Absent);
}

#[test]
fn override_config_permission_rank_is_monotonic() {
    use gitforgeops::policy::config::OverrideConfig;

    let cfg = OverrideConfig {
        require_label: "x".to_string(),
        required_permission: "write".to_string(),
    };

    assert!(cfg.is_sufficient("admin"));
    assert!(cfg.is_sufficient("maintain"));
    assert!(cfg.is_sufficient("write"));
    assert!(!cfg.is_sufficient("triage"));
    assert!(!cfg.is_sufficient("read"));
    // Unknown actual permission fails closed — don't treat "none" or a
    // typoed response as if it were "read" (rank 0) and silently satisfy.
    assert!(!cfg.is_sufficient("none"));
    assert!(!cfg.is_sufficient("owner"));
}

#[test]
fn override_is_sufficient_fails_closed_on_unknown_required_permission() {
    // Defense in depth: even if validate_overrides is bypassed, a
    // misspelled required_permission must not silently admit every
    // labeler — which would happen if unknown values resolved to rank 0.
    use gitforgeops::policy::config::OverrideConfig;

    let cfg = OverrideConfig {
        require_label: "x".to_string(),
        required_permission: "admn".to_string(), // typo
    };

    assert!(!cfg.is_sufficient("admin"));
    assert!(!cfg.is_sufficient("maintain"));
    assert!(!cfg.is_sufficient("write"));
    assert!(!cfg.is_sufficient("read"));
}

#[test]
fn policy_config_load_rejects_invalid_override_permission() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let mut file = NamedTempFile::new().unwrap();
    writeln!(
        file,
        r#"
version: 1
overrides:
  require_label: gitforgeops/policy-override
  required_permission: admn
"#
    )
    .unwrap();

    let err = load_policies_from_path(file.path()).unwrap_err();
    assert!(
        err.to_string().contains("admn"),
        "expected rejection of misspelled permission, got: {err}"
    );
    assert!(err.to_string().contains("admin"));
}

#[test]
fn policy_config_loads_custom_auth_plugin_protocols() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn rule(protocols: &str) -> String {
        format!(
            "version: 1
policies:
  require_auth_plugin:
    auth_plugin_names: [company_sso, key_auth]
    custom_auth_plugin_protocols:
      {protocols}
"
        )
    }
    let load = |yaml: &str| {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "{yaml}").unwrap();
        load_policies_from_path(file.path())
    };

    let loaded = load(&rule("company_sso: [http, grpc, websocket, tcp]"))
        .unwrap()
        .unwrap();
    let allowlist = loaded.policies.require_auth_plugin.auth_allowlist();
    assert_eq!(
        allowlist.protocols("company_sso"),
        &[
            PluginProtocol::Http,
            PluginProtocol::Grpc,
            PluginProtocol::WebSocket,
            PluginProtocol::Tcp,
        ]
    );

    // A built-in's protocols are the gateway's; declaring them is an error.
    let err = load(&rule("key_auth: [tcp]")).unwrap_err().to_string();
    assert!(err.contains("built-in plugin 'key_auth'"), "{err}");

    // A declaration for a name missing from the allowlist declares nothing.
    let err = load(&rule("company_ssso: [http]")).unwrap_err().to_string();
    assert!(err.contains("'company_ssso'"), "{err}");

    // A legacy alias is not a gateway plugin_name, so it can never match a
    // live plugin; declaring its protocols is an error.
    let err = load(&rule("jwt: [http, grpc, websocket]"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("'jwt', a legacy spelling"), "{err}");

    // Unknown protocols fail to parse.
    assert!(load(&rule("company_sso: [quic]")).is_err());
}

#[test]
fn policy_config_validates_conditional_auth_exemptions_strictly() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let load = |entries: &str| {
        let mut file = NamedTempFile::new().unwrap();
        write!(
            file,
            "version: 1\npolicies:\n  require_auth_plugin:\n    conditional_auth_exemptions: {entries}\n"
        )
        .unwrap();
        load_policies_from_path(file.path())
    };

    assert!(load("[ferrum/api]").unwrap().is_some());
    for (entries, expected) in [
        ("[api]", "exactly <namespace>/<proxy_id>"),
        ("[ferrum/api/extra]", "exactly <namespace>/<proxy_id>"),
        ("[ferrum/*]", "wildcards"),
        ("[ferrum/api, ferrum/api]", "duplicate entry"),
        ("['/api']", "exactly <namespace>/<proxy_id>"),
        ("['ferrum/ api']", "ASCII letters"),
        ("['ferrum/api ']", "ASCII letters"),
        ("['férum/api']", "ASCII letters"),
        ("['./api']", "cannot be '.' or '..'"),
        ("['../api']", "cannot be '.' or '..'"),
        ("['ferrum/.']", "cannot be '.' or '..'"),
        ("['ferrum/..']", "cannot be '.' or '..'"),
    ] {
        let error = load(entries).unwrap_err().to_string();
        assert!(error.contains(expected), "{entries}: {error}");
    }
}

#[test]
fn policy_config_rejects_non_auth_builtins_in_auth_plugin_names() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let load = |names: &str| {
        let mut file = NamedTempFile::new().unwrap();
        write!(
            file,
            "version: 1\npolicies:\n  require_auth_plugin:\n    auth_plugin_names: {names}\n"
        )
        .unwrap();
        load_policies_from_path(file.path())
    };

    // A non-auth built-in could only ever be reported as ignored, and its
    // protocols cannot be declared, so it is rejected at load.
    for name in ["opa", "access_control", "spiffe_identity"] {
        let names = format!("[jwt_auth, {name}]");
        let err = load(&names).unwrap_err().to_string();
        assert!(err.contains(&format!("built-in plugin '{name}'")), "{err}");
        assert!(err.contains("does not authenticate callers"), "{err}");
    }

    // Plugin names are case-sensitive, so a built-in in another case matches
    // nothing; it is refused with the name it probably meant.
    for (name, builtin) in [
        ("Jwt_Auth", "jwt_auth"),
        ("Access_Control", "access_control"),
    ] {
        let names = format!("[mtls_auth, {name}]");
        let err = load(&names).unwrap_err().to_string();
        assert!(err.contains(&format!("'{name}'")), "{err}");
        assert!(err.contains(&format!("Did you mean `{builtin}`?")), "{err}");
    }

    // Authenticators and custom names load; an explicitly listed `jwt` is
    // just another custom name.
    let loaded = load("[jwt_auth, mtls_auth, company_sso, jwt]")
        .unwrap()
        .unwrap();
    let names = &loaded.policies.require_auth_plugin.auth_plugin_names;
    assert_eq!(names.len(), 4);
}

#[test]
fn policy_config_rejects_unknown_fields_at_every_owned_level() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let cases = [
        ("future_top_level", "version: 1\nfuture_top_level: true\n"),
        (
            "future_rule",
            "version: 1\npolicies:\n  future_rule:\n    enabled: true\n",
        ),
        (
            "enabeld",
            "version: 1\npolicies:\n  backend_scheme:\n    enabeld: true\n",
        ),
        (
            "maximum",
            "version: 1\npolicies:\n  proxy_timeout_bands:\n    read_timeout_ms:\n      maximum: 1000\n",
        ),
        (
            "allow_triage",
            "version: 1\noverrides:\n  allow_triage: true\n",
        ),
    ];

    for (unknown, yaml) in cases {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(yaml.as_bytes()).unwrap();
        let error = load_policies_from_path(file.path()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(unknown), "{message}");
        assert!(
            message.contains(&file.path().display().to_string()),
            "{message}"
        );
    }
}

#[test]
fn policy_config_rejects_unsupported_versions() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"version: 2\n").unwrap();
    let error = load_policies_from_path(file.path()).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("version 2"), "{message}");
    assert!(message.contains("expected version 1"), "{message}");
    assert!(
        message.contains(&file.path().display().to_string()),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// Plugin catalog + scope merge
// ---------------------------------------------------------------------------

fn catalog_plugin(
    id: &str,
    name: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
    config: serde_json::Value,
) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: name.to_string(),
        scope,
        proxy_id: proxy_id.map(|s| s.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        config,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    }
}

fn attach(mut p: Proxy, plugin_ids: &[&str]) -> Proxy {
    p.plugins = plugin_ids
        .iter()
        .map(|id| PluginAssociation {
            plugin_config_id: (*id).to_string(),
        })
        .collect();
    p
}

#[test]
fn catalog_holds_the_full_builtin_registry() {
    use gitforgeops::plugin_catalog::{is_builtin, is_reserved, is_retired, BUILTIN_PLUGINS};

    assert_eq!(
        BUILTIN_PLUGINS.len(),
        82,
        "the gateway registers exactly 82 built-in plugins"
    );
    // Names that used to be spelled differently (or not at all) in this repo.
    for name in [
        "jwt_auth",
        "jwks_auth",
        "oauth2_introspection",
        "oidc_relying_party",
        "soap_ws_security",
        "spiffe_identity",
        "ai_semantic_firewall",
        "mcp_gateway",
        "udp_rate_limiting",
    ] {
        assert!(is_builtin(name), "{name} must be in the catalog");
    }
    // The short spellings that were previously hardcoded are NOT plugins.
    for name in ["jwt", "oauth2", "oidc", "request_logging"] {
        assert!(!is_builtin(name), "{name} is not a gateway plugin");
    }
    assert!(is_retired("oauth2_auth"));
    assert!(is_retired("semantic_ai_firewall"));
    assert!(is_reserved("__mesh_bpf_metrics"));
}

#[test]
fn default_auth_plugin_names_cover_every_builtin_authenticator() {
    use gitforgeops::plugin_catalog::AUTH_PLUGIN_NAMES;
    use gitforgeops::policy::config::default_auth_plugin_names;

    let defaults = default_auth_plugin_names();
    assert_eq!(AUTH_PLUGIN_NAMES.len(), 10);
    // Exactly the built-in authenticators: a non-plugin spelling such as
    // `jwt` or `keyauth` would count a same-named custom plugin as an
    // authenticator the operator never listed.
    let builtins: Vec<String> = AUTH_PLUGIN_NAMES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    assert_eq!(defaults, builtins);
    // A proxy protected only by jwt_auth used to be reported unauthenticated.
    let policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: gitforgeops::policy::config::RequireAuthPluginRuleConfig {
                enabled: true,
                severity: Severity::Error,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    for name in AUTH_PLUGIN_NAMES {
        let cfg = GatewayConfig {
            proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
            plugin_configs: vec![catalog_plugin(
                "auth-1",
                name,
                PluginScope::Global,
                None,
                serde_json::json!({}),
            )],
            ..Default::default()
        };
        // soap_ws_security runs on plain HTTP only; see
        // require_auth_plugin_requires_an_authenticator_for_every_http_family_protocol.
        assert_eq!(
            evaluate_policies(&cfg, &policies).is_empty(),
            *name != "soap_ws_security",
            "{name} should satisfy require_auth_plugin"
        );
    }
}

#[test]
fn effective_plugins_scoped_instance_replaces_the_global() {
    use gitforgeops::plugin_catalog::{effective_plugins, EnabledPlugins};

    let p = attach(
        proxy("p1", BackendScheme::Https, 30_000, true),
        &["rl-proxy"],
    );
    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![
            catalog_plugin(
                "rl-global",
                "rate_limiting",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "rl-proxy",
                "rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };

    let effective = effective_plugins(&EnabledPlugins::new(&cfg), &p);
    let ids: Vec<&str> = effective.iter().map(|pl| pl.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["rl-proxy"],
        "the scoped instance replaces the same-name global"
    );
}

#[test]
fn effective_plugins_keeps_the_global_for_other_plugin_names() {
    use gitforgeops::plugin_catalog::{effective_plugins, EnabledPlugins};

    let p = attach(
        proxy("p1", BackendScheme::Https, 30_000, true),
        &["cors-proxy"],
    );
    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![
            catalog_plugin(
                "rl-global",
                "rate_limiting",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "cors-proxy",
                "cors",
                PluginScope::Proxy,
                Some("p1"),
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };

    let ids: Vec<&str> = effective_plugins(&EnabledPlugins::new(&cfg), &p)
        .iter()
        .map(|pl| pl.id.as_str())
        .collect();
    // cors (priority 100) sorts before rate_limiting (2900).
    assert_eq!(ids, vec!["cors-proxy", "rl-global"]);
}

#[test]
fn effective_plugins_excludes_disabled_instances() {
    use gitforgeops::plugin_catalog::{effective_plugins, EnabledPlugins};

    let p = proxy("p1", BackendScheme::Https, 30_000, true);
    let mut disabled = catalog_plugin(
        "auth-global",
        "jwt_auth",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    );
    disabled.enabled = false;
    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![disabled],
        ..Default::default()
    };

    assert!(
        effective_plugins(&EnabledPlugins::new(&cfg), &p).is_empty(),
        "a disabled plugin is skipped by the gateway on every request"
    );
}

#[test]
fn effective_plugins_keeps_every_size_limiting_instance() {
    use gitforgeops::plugin_catalog::{effective_plugins, EnabledPlugins};

    // Size limits are conjunctive: a looser scoped instance must not be able
    // to displace a stricter global one.
    let p = attach(
        proxy("p1", BackendScheme::Https, 30_000, true),
        &["size-proxy"],
    );
    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![
            catalog_plugin(
                "size-global",
                "request_size_limiting",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "size-proxy",
                "request_size_limiting",
                PluginScope::Proxy,
                Some("p1"),
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };

    let ids: Vec<&str> = effective_plugins(&EnabledPlugins::new(&cfg), &p)
        .iter()
        .map(|pl| pl.id.as_str())
        .collect();
    assert_eq!(ids.len(), 2, "both size-limit instances stay effective");
    assert!(ids.contains(&"size-global"));
}

#[test]
fn effective_plugins_sorts_by_priority_override() {
    use gitforgeops::plugin_catalog::{effective_plugins, effective_priority, EnabledPlugins};

    let p = proxy("p1", BackendScheme::Https, 30_000, true);
    let mut late_cors = catalog_plugin(
        "cors-1",
        "cors",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    );
    late_cors.priority_override = Some(9500);
    let logging = catalog_plugin(
        "log-1",
        "http_logging",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    );
    assert_eq!(effective_priority(&logging), 9100);
    assert_eq!(effective_priority(&late_cors), 9500);

    let cfg = GatewayConfig {
        proxies: vec![p.clone()],
        plugin_configs: vec![late_cors, logging],
        ..Default::default()
    };
    let ids: Vec<&str> = effective_plugins(&EnabledPlugins::new(&cfg), &p)
        .iter()
        .map(|pl| pl.id.as_str())
        .collect();
    assert_eq!(ids, vec!["log-1", "cors-1"]);
}

// ---------------------------------------------------------------------------
// waf_enforcement
// ---------------------------------------------------------------------------

fn waf_policies(min_paranoia: Option<u8>) -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            waf_enforcement: gitforgeops::policy::config::WafEnforcementRuleConfig {
                enabled: true,
                severity: Severity::Error,
                min_paranoia_level: min_paranoia,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn waf_config(config: serde_json::Value) -> GatewayConfig {
    GatewayConfig {
        plugin_configs: vec![catalog_plugin(
            "waf-1",
            "waf",
            PluginScope::Global,
            None,
            config,
        )],
        ..Default::default()
    }
}

#[test]
fn waf_enforcement_flags_monitor_mode() {
    let cfg = waf_config(serde_json::json!({"mode": "monitor"}));
    let findings = evaluate_policies(&cfg, &waf_policies(None));
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("mode: monitor"));
    assert!(findings[0].message.contains("waf-1"));
    assert!(findings[0].message.contains("ferrum"));
    assert!(findings[0].is_blocking());
}

#[test]
fn waf_enforcement_flags_enforce_mode_with_only_monitor_rules() {
    // The built-in rule pack ships every rule at monitor, so `mode: enforce`
    // on its own rejects nothing.
    let cfg = waf_config(serde_json::json!({"mode": "enforce"}));
    let findings = evaluate_policies(&cfg, &waf_policies(None));
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("monitor-only"));
}

#[test]
fn waf_enforcement_reports_an_unknown_mode_as_unknown() {
    // `detect` is not a gateway mode; it must not read as `mode: enforce`
    // with rule-action remediation (#840).
    for config in [
        serde_json::json!({"mode": "detect"}),
        serde_json::json!({"mode": "detect", "default_rule_action": "enforce"}),
    ] {
        let cfg = waf_config(config);
        let findings = evaluate_policies(&cfg, &waf_policies(None));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("\"detect\""), "{findings:?}");
        assert!(!findings[0].message.contains("mode: enforce"));
        let remediation = findings[0].remediation.as_deref().unwrap_or_default();
        assert!(remediation.contains("config.mode"), "{remediation}");
        assert!(!remediation.contains("default_rule_action"));
        assert!(findings[0].is_blocking());
    }
}

#[test]
fn waf_enforcement_accepts_a_promoted_rule_pack() {
    for promotion in [
        serde_json::json!({"mode": "enforce", "default_rule_action": "enforce"}),
        serde_json::json!({"mode": "enforce", "rule_modes": {"FE-SQLI-001": "enforce"}}),
        serde_json::json!({"mode": "enforce", "rule_overrides": {"FE-XSS-001": {"action": "enforce"}}}),
        serde_json::json!({"mode": "enforce", "custom_rules": [waf_custom_rule(Some("block"))]}),
    ] {
        let cfg = waf_config(promotion.clone());
        assert!(
            evaluate_policies(&cfg, &waf_policies(None)).is_empty(),
            "expected no finding for {promotion}"
        );
    }
}

/// A complete custom rule the gateway accepts; `action` is omitted when `None`.
fn waf_custom_rule(action: Option<&str>) -> serde_json::Value {
    let mut rule = serde_json::json!({
        "id": "AUDIT-1",
        "category": "custom",
        "target": "url_path",
        "match_kind": "contains",
        "pattern": "/blocked",
    });
    if let Some(action) = action {
        rule["action"] = serde_json::json!(action);
    }
    rule
}

/// WAF configs with no built-in rules whose only enforcement could come from
/// the custom rule, paired with whether the gateway compiles it as enforcing.
fn waf_custom_rule_cases() -> Vec<(serde_json::Value, bool)> {
    let only = |extra: serde_json::Value, action: Option<&str>| {
        let mut config = serde_json::json!({
            "include_default_rules": false,
            "custom_rules": [waf_custom_rule(action)],
        });
        for (key, value) in extra.as_object().unwrap() {
            config[key] = value.clone();
        }
        config
    };
    vec![
        // An omitted action defaults to enforce under global enforce mode,
        // whether `mode` is spelled out or left at its default.
        (only(serde_json::json!({"mode": "enforce"}), None), true),
        (only(serde_json::json!({}), None), true),
        (
            only(serde_json::json!({"mode": "enforce"}), Some("enforce")),
            true,
        ),
        (
            only(serde_json::json!({"mode": "enforce"}), Some("monitor")),
            false,
        ),
        (
            only(serde_json::json!({"mode": "enforce"}), Some("disabled")),
            false,
        ),
        // `rule_modes` and `rule_overrides` for the custom rule's id win over
        // its own (or defaulted) action.
        (
            only(
                serde_json::json!({"mode": "enforce", "rule_modes": {"AUDIT-1": "disabled"}}),
                None,
            ),
            false,
        ),
        (
            only(
                serde_json::json!({
                    "mode": "enforce",
                    "rule_overrides": {"AUDIT-1": {"action": "monitor"}},
                }),
                Some("enforce"),
            ),
            false,
        ),
        (
            only(
                serde_json::json!({
                    "mode": "enforce",
                    "rule_modes": {"AUDIT-1": "monitor"},
                    "rule_overrides": {"AUDIT-1": {"action": "enforce"}},
                }),
                None,
            ),
            false,
        ),
        // A rule above the active paranoia level is not compiled unless
        // `rule_modes` forces it to enforce.
        (
            {
                let mut config = only(serde_json::json!({"mode": "enforce"}), None);
                config["custom_rules"][0]["paranoia_min"] = serde_json::json!(3);
                config
            },
            false,
        ),
        (
            only(
                serde_json::json!({
                    "mode": "enforce",
                    "paranoia_level": 1,
                    "rule_overrides": {"AUDIT-1": {"paranoia_min": 2}},
                }),
                None,
            ),
            false,
        ),
    ]
}

#[test]
fn waf_enforcement_follows_the_effective_custom_rule_action() {
    for (config, enforcing) in waf_custom_rule_cases() {
        let cfg = waf_config(config.clone());
        let findings = evaluate_policies(&cfg, &waf_policies(None));
        if enforcing {
            assert!(
                findings.is_empty(),
                "expected no finding for {config}: {findings:?}"
            );
        } else {
            assert_eq!(findings.len(), 1, "expected one finding for {config}");
            assert!(findings[0].message.contains("no rule enforces"));
            assert!(findings[0].is_blocking());
        }
        // The security audit shares the predicate and must agree.
        let audit_flags = gitforgeops::diff::security::audit_security(&cfg)
            .iter()
            .any(|f| f.message.contains("no rule enforces"));
        assert_eq!(
            audit_flags, !enforcing,
            "security audit disagrees for {config}"
        );
    }
}

#[test]
fn waf_enforcement_checks_paranoia_level_and_body_skip() {
    let cfg = waf_config(serde_json::json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "on_body_too_large": "skip",
    }));
    let findings = evaluate_policies(&cfg, &waf_policies(Some(2)));
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .any(|f| f.message.contains("paranoia_level 1")));
    assert!(findings
        .iter()
        .any(|f| f.message.contains("on_body_too_large: skip")));
}

#[test]
fn waf_enforcement_ignores_disabled_instances() {
    let mut plugin = catalog_plugin(
        "waf-1",
        "waf",
        PluginScope::Global,
        None,
        serde_json::json!({"mode": "monitor"}),
    );
    plugin.enabled = false;
    let cfg = GatewayConfig {
        plugin_configs: vec![plugin],
        ..Default::default()
    };
    assert!(evaluate_policies(&cfg, &waf_policies(None)).is_empty());
}

// ---------------------------------------------------------------------------
// require_ai_guardrails
// ---------------------------------------------------------------------------

fn ai_policies() -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            require_ai_guardrails: gitforgeops::policy::config::RequireAiGuardrailsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn require_ai_guardrails_flags_an_unguarded_ai_route() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![catalog_plugin(
            "mcp-1",
            "mcp_gateway",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        )],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &ai_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("no content guardrail"));
    assert!(findings[0].message.contains("llm"));
}

#[test]
fn require_ai_guardrails_accepts_an_enforcing_guardrail() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "shield-1",
                "ai_prompt_shield",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };
    assert!(evaluate_policies(&cfg, &ai_policies()).is_empty());
}

#[test]
fn require_ai_guardrails_rejects_a_dry_run_guardrail() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "fw-1",
                "ai_semantic_firewall",
                PluginScope::Global,
                None,
                serde_json::json!({"mode": "dry_run"}),
            ),
        ],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &ai_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("mode: dry_run"));
}

#[test]
fn require_ai_guardrails_rejects_a_triggered_guardrail() {
    let guardrail = with_trigger(
        catalog_plugin(
            "shield-1",
            "ai_prompt_shield",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        ),
        serde_json::json!({"match": {"method": ["POST"]}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            guardrail,
        ],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &ai_policies());
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].is_blocking());
    assert!(findings[0].message.contains("a trigger"));
}

#[test]
fn require_ai_guardrails_accepts_a_triggered_guardrail_beside_an_unconditional_one() {
    let conditional = with_trigger(
        catalog_plugin(
            "shield-conditional",
            "ai_prompt_shield",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        ),
        serde_json::json!({"match": {"method": ["POST"]}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            conditional,
            catalog_plugin(
                "shield-enforcing",
                "ai_semantic_firewall",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };

    assert!(evaluate_policies(&cfg, &ai_policies()).is_empty());
}

#[test]
fn require_ai_guardrails_rejects_a_triggered_scoped_replacement() {
    let scoped = with_trigger(
        catalog_plugin(
            "shield-scoped",
            "ai_prompt_shield",
            PluginScope::Proxy,
            Some("llm"),
            serde_json::json!({}),
        ),
        serde_json::json!({"match": {"method": ["POST"]}}),
    );
    let cfg = GatewayConfig {
        proxies: vec![attach(
            proxy("llm", BackendScheme::Https, 30_000, true),
            &["shield-scoped"],
        )],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "shield-global",
                "ai_prompt_shield",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            scoped,
        ],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &ai_policies());
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].is_blocking());
    assert!(findings[0].message.contains("shield-scoped"));
    assert!(!findings[0].message.contains("shield-global"));
}

#[test]
fn require_ai_guardrails_accepts_an_enforcing_companion_to_a_dry_run_guardrail() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "shield-1",
                "ai_prompt_shield",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "fw-1",
                "ai_semantic_firewall",
                PluginScope::Global,
                None,
                serde_json::json!({"mode": "dry_run"}),
            ),
        ],
        ..Default::default()
    };
    assert!(evaluate_policies(&cfg, &ai_policies()).is_empty());
}

#[test]
fn require_ai_guardrails_groups_observing_guardrails_into_one_finding() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "shield-1",
                "ai_prompt_shield",
                PluginScope::Global,
                None,
                serde_json::json!({"mode": "dry_run"}),
            ),
            catalog_plugin(
                "fw-2",
                "ai_semantic_firewall",
                PluginScope::Global,
                None,
                serde_json::json!({"on_error": "warn"}),
            ),
        ],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &ai_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("mode: dry_run"));
    assert!(findings[0].message.contains("on_error: warn"));
    assert!(findings[0].message.contains("ai_prompt_shield"));
    assert!(findings[0].message.contains("ai_semantic_firewall"));
}

fn guardrail_findings(guardrails: &[(&str, serde_json::Value)]) -> Vec<String> {
    let mut plugin_configs = vec![global_plugin("mcp-1", "mcp_gateway")];
    for (index, (name, config)) in guardrails.iter().enumerate() {
        plugin_configs.push(catalog_plugin(
            &format!("guard-{index}"),
            name,
            PluginScope::Global,
            None,
            config.clone(),
        ));
    }
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs,
        ..Default::default()
    };
    let mut policies = ai_policies();
    policies
        .policies
        .require_ai_guardrails
        .guardrail_plugin_names = vec![
        "ai_prompt_shield".to_string(),
        "ai_semantic_firewall".to_string(),
        "ai_tool_governor".to_string(),
    ];
    evaluate_policies(&cfg, &policies)
        .into_iter()
        .map(|finding| finding.message)
        .collect()
}

#[test]
fn require_ai_guardrails_reads_every_setting_that_stops_a_refusal() {
    let topic = |action: &str| serde_json::json!({"id": "t", "examples": ["x"], "action": action});
    let cases = [
        (
            "ai_semantic_firewall",
            serde_json::json!({"enabled": false}),
            "config.enabled: false",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"enabled": false}),
            "config.enabled: false",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"default_action": "warn"}),
            "default_action: warn",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"default_action": "warn", "deny_topics": [topic("warn")]}),
            "default_action: warn",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"builtins": {}, "custom_rules": [topic("warn")]}),
            "no active rule that rejects",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({
                "builtins": {"jailbreak": false},
                "allow_topics": [
                    {"id": "t", "examples": ["x"], "action_on_no_match": "warn"}
                ]
            }),
            "no active rule that rejects",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"inspect": {"request": false, "response": false}}),
            "no active rule that rejects",
        ),
        (
            // The one enabled pack inspects requests, which are not inspected.
            "ai_semantic_firewall",
            serde_json::json!({
                "inspect": {"request": false},
                "builtins": {"prompt_injection": true}
            }),
            "no active rule that rejects",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({
                "streaming_response": "inspect",
                "streaming": {"enforcement": "detect"}
            }),
            "streaming.enforcement: detect",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({
                "streaming_response": "inspect",
                "streaming": {"max_hold_ms": 500, "on_hold_timeout": "forward"}
            }),
            "streaming.on_hold_timeout: forward",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"streaming_response": "skip"}),
            "streaming_response: skip",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"on_error": "allow"}),
            "on_error: allow",
        ),
        (
            "ai_semantic_firewall",
            serde_json::json!({"fail_on_uninspectable_body": false}),
            "fail_on_uninspectable_body: false",
        ),
        (
            "ai_prompt_shield",
            serde_json::json!({"action": "warn"}),
            "action: warn",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"unknown_shape_action": "allow"}),
            "unknown_shape_action: allow",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"tools": {"*": {"action": "dry_run"}}}),
            "tools.*.action: dry_run",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"default_action": "allow"}),
            "default_action: allow",
        ),
        (
            "ai_tool_governor",
            serde_json::json!({"approval": {"fail_on_error": "warn"}}),
            "approval.fail_on_error: warn",
        ),
    ];
    for (name, config, setting) in cases {
        let findings = guardrail_findings(&[(name, config.clone())]);
        assert_eq!(findings.len(), 1, "{name} {config}: {findings:?}");
        assert!(
            findings[0].contains(&format!("{name} plugin guard-0 has"))
                && findings[0].contains(setting),
            "{name} {config}: {findings:?}"
        );

        // An enforcing guardrail beside it still satisfies the requirement.
        let findings = guardrail_findings(&[
            (name, config.clone()),
            ("ai_prompt_shield", serde_json::json!({"action": "redact"})),
        ]);
        assert!(findings.is_empty(), "{name} {config}: {findings:?}");
    }
}

#[test]
fn require_ai_guardrails_accepts_a_firewall_with_a_rejecting_rule() {
    let rejecting = serde_json::json!({"id": "t", "examples": ["x"], "action": "reject"});
    for config in [
        serde_json::json!({}),
        serde_json::json!({"enabled": true, "default_action": "reject"}),
        serde_json::json!({"builtins": {"jailbreak": {"examples": ["x"]}}}),
        serde_json::json!({"inspect": {"request": false}}),
        serde_json::json!({"default_action": "warn", "deny_topics": [rejecting]}),
        serde_json::json!({"default_action": "warn", "custom_rules": [rejecting]}),
        serde_json::json!({
            "default_action": "warn",
            "allow_topics": [{"id": "t", "examples": ["x"]}]
        }),
        serde_json::json!({
            "streaming_response": "inspect",
            "streaming": {"enforcement": "block"}
        }),
    ] {
        let findings = guardrail_findings(&[("ai_semantic_firewall", config.clone())]);
        assert!(findings.is_empty(), "{config}: {findings:?}");
    }
}

#[test]
fn require_ai_guardrails_ignores_non_ai_routes() {
    let cfg = GatewayConfig {
        proxies: vec![proxy("plain", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![catalog_plugin(
            "rl-1",
            "rate_limiting",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        )],
        ..Default::default()
    };
    assert!(evaluate_policies(&cfg, &ai_policies()).is_empty());
}

// ---------------------------------------------------------------------------
// rate_limit_completeness
// ---------------------------------------------------------------------------

fn rate_limit_policies() -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            rate_limit_completeness: gitforgeops::policy::config::RateLimitCompletenessRuleConfig {
                enabled: true,
                severity: Severity::Error,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn rate_limit_config(name: &str, config: serde_json::Value) -> GatewayConfig {
    GatewayConfig {
        plugin_configs: vec![catalog_plugin(
            "rl-1",
            name,
            PluginScope::Global,
            None,
            config,
        )],
        ..Default::default()
    }
}

#[test]
fn rate_limit_completeness_detects_the_removed_top_level_fields() {
    let cfg = rate_limit_config(
        "rate_limiting",
        serde_json::json!({"requests_per_second": 10, "window_seconds": 60}),
    );
    let findings = evaluate_policies(&cfg, &rate_limit_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("requests_per_second"));
    assert!(findings[0].message.contains("top level"));
}

#[test]
fn rate_limit_completeness_flags_missing_and_empty_limits() {
    for config in [
        serde_json::json!({"limit_by": "ip"}),
        serde_json::json!({"limits": []}),
    ] {
        let cfg = rate_limit_config("rate_limiting", config.clone());
        let findings = evaluate_policies(&cfg, &rate_limit_policies());
        assert_eq!(findings.len(), 1, "for {config}");
        assert!(findings[0].message.contains("limits"));
    }
}

#[test]
fn rate_limit_completeness_requires_a_default_scope_and_a_budget() {
    let cfg = rate_limit_config(
        "rate_limiting",
        serde_json::json!({"limits": [{"scope": "consumers", "consumers": ["a"]}]}),
    );
    let findings = evaluate_policies(&cfg, &rate_limit_policies());
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .any(|f| f.message.contains("scope: default")));
    assert!(findings.iter().any(|f| f.message.contains("no budget")));
}

#[test]
fn rate_limit_completeness_accepts_a_complete_config() {
    let cfg = rate_limit_config(
        "rate_limiting",
        serde_json::json!({
            "limit_by": "consumer",
            "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}],
        }),
    );
    assert!(evaluate_policies(&cfg, &rate_limit_policies()).is_empty());
}

#[test]
fn rate_limit_completeness_covers_ai_rate_limiter_and_redis_fallback() {
    let cfg = rate_limit_config(
        "ai_rate_limiter",
        serde_json::json!({"redis_failure_policy": "local_fallback"}),
    );
    let findings = evaluate_policies(&cfg, &rate_limit_policies());
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().any(|f| f.message.contains("token_limit")));
    assert!(findings
        .iter()
        .any(|f| f.message.contains("local_fallback")));

    let ok = rate_limit_config(
        "ai_rate_limiter",
        serde_json::json!({"token_limit": 10_000}),
    );
    assert!(evaluate_policies(&ok, &rate_limit_policies()).is_empty());
}

#[test]
fn rate_limit_completeness_flags_a_written_charge_estimate() {
    let with_action = |action: &str| {
        rate_limit_config(
            "ai_rate_limiter",
            serde_json::json!({"token_limit": 10_000, "on_unmetered_response": action}),
        )
    };

    let findings = evaluate_policies(&with_action("charge_estimate"), &rate_limit_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0]
        .message
        .contains("on_unmetered_response: charge_estimate"));

    assert!(evaluate_policies(&with_action("reject"), &rate_limit_policies()).is_empty());
}

// ---------------------------------------------------------------------------
// plugin_name_is_known
// ---------------------------------------------------------------------------

fn known_name_policies(extra: Vec<String>) -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            plugin_name_is_known: gitforgeops::policy::config::PluginNameIsKnownRuleConfig {
                enabled: true,
                severity: Severity::Warning,
                allowed_extra_plugin_names: extra,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn named_plugin_config(name: &str) -> GatewayConfig {
    GatewayConfig {
        plugin_configs: vec![catalog_plugin(
            "pl-1",
            name,
            PluginScope::Global,
            None,
            serde_json::json!({}),
        )],
        ..Default::default()
    }
}

#[test]
fn plugin_name_admission_errors_are_reported_once_by_security_for_every_policy_configuration() {
    use gitforgeops::diff::{audit_security_with_policy, security_blockers};
    use gitforgeops::plugin_catalog::{RESERVED_PLUGIN_NAMES, RETIRED_PLUGIN_NAMES};

    for name in RETIRED_PLUGIN_NAMES.iter().chain(RESERVED_PLUGIN_NAMES) {
        for enabled in [false, true] {
            let mut cfg = named_plugin_config(name);
            cfg.plugin_configs[0].enabled = enabled;
            for rule_enabled in [false, true] {
                for severity in [Severity::Info, Severity::Warning, Severity::Error] {
                    let mut policy = known_name_policies(vec![name.to_string()]);
                    policy.policies.plugin_name_is_known.enabled = rule_enabled;
                    policy.policies.plugin_name_is_known.severity = severity;
                    let security = audit_security_with_policy(&cfg, Some(&policy));
                    assert_eq!(security.len(), 1, "{name}");
                    assert_eq!(security_blockers(&security).len(), 1, "{name}");
                    assert!(
                        evaluate_policies(&cfg, &policy).is_empty(),
                        "no duplicate {name}"
                    );
                }
            }
            let security = audit_security_with_policy(&cfg, Some(&PolicyConfig::default()));
            assert_eq!(
                security_blockers(&security).len(),
                1,
                "default policy: {name}"
            );
            assert!(evaluate_policies(&cfg, &PolicyConfig::default()).is_empty());
        }
    }
}

#[test]
fn unknown_custom_plugin_names_keep_opt_in_severity_and_allowlist_behavior() {
    for enabled in [false, true] {
        let mut cfg = named_plugin_config("company_sso");
        cfg.plugin_configs[0].enabled = enabled;
        assert!(evaluate_policies(&cfg, &PolicyConfig::default()).is_empty());
        for severity in [Severity::Info, Severity::Warning, Severity::Error] {
            let mut policy = known_name_policies(vec![]);
            policy.policies.plugin_name_is_known.severity = severity;
            let findings = evaluate_policies(&cfg, &policy);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].severity, severity);
            assert_eq!(findings[0].is_blocking(), severity == Severity::Error);
            policy
                .policies
                .plugin_name_is_known
                .allowed_extra_plugin_names
                .push("company_sso".into());
            assert!(evaluate_policies(&cfg, &policy).is_empty());
        }
    }
}

#[test]
fn plugin_name_is_known_warns_on_unknown_names_and_accepts_declared_customs() {
    let cfg = named_plugin_config("company_sso");
    let findings = evaluate_policies(&cfg, &known_name_policies(vec![]));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(!findings[0].is_blocking());

    let declared = known_name_policies(vec!["company_sso".to_string()]);
    assert!(evaluate_policies(&cfg, &declared).is_empty());
}

#[test]
fn plugin_name_is_known_matches_custom_plugin_names_exactly() {
    let exact = named_plugin_config("acme_auth");
    let declared = known_name_policies(vec!["acme_auth".to_string()]);
    assert!(
        evaluate_policies(&exact, &declared).is_empty(),
        "an exact custom name must be accepted"
    );

    let variant = named_plugin_config("Acme_Auth");
    let findings = evaluate_policies(&variant, &declared);
    assert_eq!(findings.len(), 1, "a case variant must not be accepted");
    assert_eq!(findings[0].kind, "PluginConfig");
    assert!(
        findings[0].message.contains("Acme_Auth"),
        "the unknown-name finding must name the configured spelling"
    );
}

#[test]
fn plugin_name_is_known_accepts_every_builtin() {
    use gitforgeops::plugin_catalog::BUILTIN_PLUGINS;

    for builtin in BUILTIN_PLUGINS {
        if builtin.name == "__mesh_bpf_metrics" {
            continue; // reserved — covered by its own test
        }
        let cfg = named_plugin_config(builtin.name);
        assert!(
            evaluate_policies(&cfg, &known_name_policies(vec![])).is_empty(),
            "{} should be accepted",
            builtin.name
        );
    }
}

// ---------------------------------------------------------------------------
// priority_override_range
// ---------------------------------------------------------------------------

fn priority_policies() -> PolicyConfig {
    PolicyConfig {
        policies: PolicyRules {
            priority_override_range: gitforgeops::policy::config::PriorityOverrideRangeRuleConfig {
                enabled: true,
                severity: Severity::Error,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn priority_override_range_flags_values_above_the_gateway_maximum() {
    let mut plugin = catalog_plugin(
        "pl-1",
        "cors",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    );
    plugin.priority_override = Some(60_000);
    let cfg = GatewayConfig {
        plugin_configs: vec![plugin],
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &priority_policies());
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("60000"));
    assert!(findings[0].message.contains("10000"));
}

#[test]
fn priority_override_range_accepts_in_range_and_unset_values() {
    for value in [None, Some(0), Some(9000), Some(10_000)] {
        let mut plugin = catalog_plugin(
            "pl-1",
            "cors",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        );
        plugin.priority_override = value;
        let cfg = GatewayConfig {
            plugin_configs: vec![plugin],
            ..Default::default()
        };
        assert!(
            evaluate_policies(&cfg, &priority_policies()).is_empty(),
            "priority_override {value:?} is within range"
        );
    }
}

#[test]
fn shipped_policy_example_parses_and_keeps_every_rule_opt_in() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::path::Path;

    let loaded = load_policies_from_path(Path::new(".gitforgeops/policies.example.yaml"))
        .expect("the shipped example must parse")
        .expect("the shipped example must exist");

    // The new rules are opt-in, so a repo that copies the example verbatim
    // does not suddenly start blocking applies.
    assert!(!loaded.policies.waf_enforcement.enabled);
    assert!(!loaded.policies.require_ai_guardrails.enabled);
    assert!(!loaded.policies.rate_limit_completeness.enabled);
    assert!(!loaded.policies.plugin_name_is_known.enabled);
    assert!(!loaded.policies.priority_override_range.enabled);

    // And its documented plugin names are real gateway plugins.
    for name in &loaded.policies.allowed_proxy_plugins.allowed_plugin_names {
        assert!(
            gitforgeops::plugin_catalog::is_builtin(name),
            "allowed_proxy_plugins lists {name}, which is not a gateway plugin"
        );
    }
    for name in &loaded.policies.require_auth_plugin.auth_plugin_names {
        assert!(
            gitforgeops::plugin_catalog::is_auth_plugin(name),
            "auth_plugin_names lists {name}, which is not a gateway auth plugin"
        );
    }
}

#[test]
fn a_rule_without_a_severity_warns_and_does_not_block() {
    // `docs/policies.md` and the example file state this default.
    let policy = load_policy_yaml(
        "version: 1\npolicies:\n  proxy_timeout_bands:\n    enabled: true\n    read_timeout_ms: { max: 10000 }\n",
    )
    .unwrap()
    .unwrap();
    let cfg = GatewayConfig {
        proxies: vec![proxy("slow", BackendScheme::Https, 30000, true)],
        ..Default::default()
    };

    let findings = evaluate_policies(&cfg, &policy);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(!findings[0].is_blocking());
}

#[test]
fn allowed_proxy_plugins_checks_effective_namespace_globals() {
    let mut other_proxy = proxy("other", BackendScheme::Https, 30_000, true);
    other_proxy.namespace = "other".into();
    let mut global = plugin_config("global", "request_transformer", "ferrum");
    global.scope = PluginScope::Global;
    let mut allowed_global = plugin_config("allowed", "key_auth", "ferrum");
    allowed_global.scope = PluginScope::Global;
    let mut disabled = plugin_config("disabled", "response_transformer", "ferrum");
    disabled.scope = PluginScope::Global;
    disabled.enabled = false;
    let cfg = GatewayConfig {
        proxies: vec![
            proxy("p1", BackendScheme::Https, 30_000, true),
            proxy("p2", BackendScheme::Https, 30_000, true),
            other_proxy,
        ],
        plugin_configs: vec![global, allowed_global, disabled],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_proxy_plugins: AllowedProxyPluginsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_plugin_names: vec!["key_auth".into()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert_eq!(findings[0].id, "p1");
    assert_eq!(findings[1].id, "p2");
    for finding in findings {
        assert!(finding.is_blocking());
        assert_eq!(finding.namespace, "ferrum");
        assert!(finding.message.contains("plugin global"));
        assert!(finding.message.contains("request_transformer"));
    }
}

#[test]
fn allowed_proxy_plugins_reports_only_effective_scoped_instances() {
    let p = attach(
        proxy("p1", BackendScheme::Https, 30_000, true),
        &["scoped", "disabled"],
    );
    let mut global = plugin_config("global", "request_transformer", "ferrum");
    global.scope = PluginScope::Global;
    let mut scoped = plugin_config("scoped", "request_transformer", "ferrum");
    scoped.proxy_id = Some("p1".into());
    let mut disabled = plugin_config("disabled", "response_transformer", "ferrum");
    disabled.proxy_id = Some("p1".into());
    disabled.enabled = false;
    let cfg = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![global, scoped, disabled],
        ..Default::default()
    };
    let policies = PolicyConfig {
        policies: PolicyRules {
            allowed_proxy_plugins: AllowedProxyPluginsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_plugin_names: vec!["key_auth".into()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].message.contains("plugin scoped"));
    assert!(findings[0].message.contains("request_transformer"));
}

#[test]
fn enabled_allowlists_reject_empty_configuration_even_at_warning_severity() {
    for (rule, key, defaulted) in [
        ("backend_scheme", "allowed_protocols", false),
        ("allowed_proxy_plugins", "allowed_plugin_names", false),
        ("require_ai_guardrails", "guardrail_plugin_names", true),
    ] {
        for enabled in [true, false] {
            for list in [None, Some("[]"), Some("['', '  ']")] {
                let mut yaml = format!(
                    "version: 1\npolicies:\n  {rule}:\n    enabled: {enabled}\n    severity: warning\n"
                );
                if let Some(list) = list {
                    yaml.push_str(&format!("    {key}: {list}\n"));
                }
                let policies: PolicyConfig = gitforgeops::yaml::from_str(&yaml).unwrap();
                let findings = evaluate_policies(&GatewayConfig::default(), &policies);
                if !enabled || (defaulted && list.is_none()) {
                    assert!(findings.is_empty(), "{yaml}: {findings:?}");
                    continue;
                }
                assert_eq!(findings.len(), 1, "{yaml}: {findings:?}");
                let finding = &findings[0];
                assert_eq!(finding.rule_id, rule);
                assert_eq!(finding.id, rule);
                assert_eq!(finding.kind, "PolicyConfig");
                assert_eq!(finding.namespace, "global");
                assert_eq!(finding.severity, Severity::Error);
                assert!(finding.is_blocking());
                assert!(finding.message.contains(key));
            }
        }
    }
}

#[test]
fn policy_config_load_refuses_oversized_input() {
    use gitforgeops::policy::config::load_policies_from_path;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policies.yaml");
    std::fs::write(&path, " ".repeat(1024 * 1024 + 1)).unwrap();

    let error = load_policies_from_path(&path).unwrap_err();
    assert!(error.to_string().contains("1048576 byte limit"), "{error}");
}

#[test]
fn policy_config_load_refuses_a_non_regular_file() {
    use gitforgeops::policy::config::load_policies_from_path;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policies.yaml");
    std::fs::create_dir(&path).unwrap();

    let error = load_policies_from_path(&path).unwrap_err();
    assert!(error.to_string().contains("not a regular file"), "{error}");
}

#[cfg(unix)]
#[test]
fn policy_config_load_refuses_symbolic_links() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("target.yaml");
    std::fs::write(&target, "version: 1\n").unwrap();
    let link = directory.path().join("policies.yaml");
    symlink(&target, &link).unwrap();

    let error = load_policies_from_path(&link).unwrap_err();
    assert!(error.to_string().contains("symbolic links"), "{error}");
}

// ---------------------------------------------------------------------------
// Allowlist entry normalization (#562)
//
// The enabled-rule emptiness check treats whitespace as insignificant
// (`["  "]` is "no nonblank entries"), so matching must too: a padded entry
// such as `" key_auth "` is the same name, not a name no plugin can carry.
// ---------------------------------------------------------------------------

#[test]
fn allowlist_rules_match_padded_entries_the_way_the_emptiness_check_reads_them() {
    // backend_scheme: a padded, upper-cased entry still canonicalizes.
    let cfg = GatewayConfig {
        proxies: vec![proxy("p1", BackendScheme::Https, 30_000, true)],
        ..Default::default()
    };
    let schemes = PolicyConfig {
        policies: PolicyRules {
            backend_scheme: BackendSchemeRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_protocols: vec![" HTTPS ".to_string(), "  ".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &schemes);
    assert!(findings.is_empty(), "{findings:?}");

    // allowed_proxy_plugins.
    let mut p = proxy("p1", BackendScheme::Https, 30_000, true);
    p.plugins = vec![PluginAssociation {
        plugin_config_id: "plugin-keyauth".to_string(),
    }];
    let mut keyauth = plugin_config("plugin-keyauth", "key_auth", "ferrum");
    keyauth.proxy_id = Some("p1".into());
    let cfg = GatewayConfig {
        proxies: vec![p],
        plugin_configs: vec![keyauth],
        ..Default::default()
    };
    let plugins = PolicyConfig {
        policies: PolicyRules {
            allowed_proxy_plugins: AllowedProxyPluginsRuleConfig {
                enabled: true,
                severity: Severity::Error,
                allowed_plugin_names: vec![" key_auth ".to_string(), " ".to_string()],
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let findings = evaluate_policies(&cfg, &plugins);
    assert!(findings.is_empty(), "{findings:?}");

    // require_ai_guardrails.
    let cfg = GatewayConfig {
        proxies: vec![proxy("llm", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![
            catalog_plugin(
                "mcp-1",
                "mcp_gateway",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
            catalog_plugin(
                "shield-1",
                "ai_prompt_shield",
                PluginScope::Global,
                None,
                serde_json::json!({}),
            ),
        ],
        ..Default::default()
    };
    let mut guardrails = ai_policies();
    guardrails
        .policies
        .require_ai_guardrails
        .guardrail_plugin_names = vec![" ai_prompt_shield ".to_string()];
    let findings = evaluate_policies(&cfg, &guardrails);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn auth_allowlist_reads_padded_names_and_validation_sees_the_same_name() {
    use gitforgeops::policy::config::load_policies_from_path;
    use std::io::Write;
    use tempfile::NamedTempFile;

    let allowlist = gitforgeops::plugin_catalog::AuthAllowlist::new(
        &[" key_auth ".to_string(), " company_sso ".to_string()],
        &std::collections::BTreeMap::from([(
            " company_sso ".to_string(),
            vec![PluginProtocol::Http, PluginProtocol::Grpc],
        )]),
    );
    assert!(allowlist.contains("key_auth"));
    assert!(allowlist.contains("company_sso"));
    assert_eq!(
        allowlist.protocols("company_sso"),
        &[PluginProtocol::Http, PluginProtocol::Grpc]
    );

    // A padded non-authenticating built-in is the same mistake as an
    // unpadded one, not a custom authenticator.
    let mut file = NamedTempFile::new().unwrap();
    write!(
        file,
        "version: 1\npolicies:\n  require_auth_plugin:\n    auth_plugin_names: [\" opa \"]\n"
    )
    .unwrap();
    let error = load_policies_from_path(file.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not authenticate callers"), "{error}");
}

fn load_policy_yaml(
    yaml: &str,
) -> gitforgeops::error::Result<Option<gitforgeops::policy::config::PolicyConfig>> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new().unwrap();
    write!(file, "{yaml}").unwrap();
    gitforgeops::policy::config::load_policies_from_path(file.path())
}

#[test]
fn a_padded_custom_protocol_key_loads_against_its_unpadded_allowlist_name() {
    let loaded = load_policy_yaml(
        "version: 1\npolicies:\n  require_auth_plugin:\n    auth_plugin_names: [company_sso]\n    custom_auth_plugin_protocols:\n      \"company_sso \": [http, grpc]\n",
    )
    .unwrap()
    .unwrap();
    let allowlist = loaded.policies.require_auth_plugin.auth_allowlist();
    assert!(allowlist.contains("company_sso"));
    assert_eq!(
        allowlist.protocols("company_sso"),
        &[PluginProtocol::Http, PluginProtocol::Grpc]
    );
}

#[test]
fn custom_protocol_keys_that_trim_to_one_name_are_refused_and_never_broaden() {
    // At policy load: refused, naming both spellings.
    let error = load_policy_yaml(
        "version: 1\npolicies:\n  require_auth_plugin:\n    auth_plugin_names: [company_sso]\n    custom_auth_plugin_protocols:\n      company_sso: [http]\n      \"company_sso \": [http, grpc, websocket]\n",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("declares 'company_sso' twice"), "{error}");

    // A direct caller keeps the narrowest declaration, in either order.
    let narrow = vec![PluginProtocol::Http, PluginProtocol::Grpc];
    let broad = vec![
        PluginProtocol::Http,
        PluginProtocol::Grpc,
        PluginProtocol::WebSocket,
    ];
    for (first, second) in [(&narrow, &broad), (&broad, &narrow)] {
        let allowlist = gitforgeops::plugin_catalog::AuthAllowlist::new(
            &["company_sso".to_string()],
            &std::collections::BTreeMap::from([
                ("company_sso".to_string(), first.clone()),
                (" company_sso".to_string(), second.clone()),
                ("  ".to_string(), broad.clone()),
            ]),
        );
        assert_eq!(allowlist.protocols("company_sso"), narrow.as_slice());
    }
}

#[test]
fn every_plugin_name_allowlist_refuses_a_miscased_builtin() {
    // (rule, rule body naming the entry, refused field, entry, built-in meant)
    let cases = [
        (
            "require_auth_plugin",
            "    auth_plugin_names: [KEY_AUTH]\n",
            "require_auth_plugin.auth_plugin_names",
            "KEY_AUTH",
            "key_auth",
        ),
        (
            "require_auth_plugin",
            "    auth_plugin_names: [KEY_AUTH]\n    custom_auth_plugin_protocols:\n      KEY_AUTH: [http]\n",
            "require_auth_plugin.auth_plugin_names",
            "KEY_AUTH",
            "key_auth",
        ),
        (
            "require_auth_plugin",
            "    auth_plugin_names: [company_sso]\n    custom_auth_plugin_protocols:\n      Key_Auth: [http]\n",
            "require_auth_plugin.custom_auth_plugin_protocols",
            "Key_Auth",
            "key_auth",
        ),
        (
            "allowed_proxy_plugins",
            "    allowed_plugin_names: [key_auth, KEY_AUTH]\n",
            "allowed_proxy_plugins.allowed_plugin_names",
            "KEY_AUTH",
            "key_auth",
        ),
        (
            "require_ai_guardrails",
            "    guardrail_plugin_names: [\" AI_Prompt_Shield\"]\n",
            "require_ai_guardrails.guardrail_plugin_names",
            "AI_Prompt_Shield",
            "ai_prompt_shield",
        ),
    ];
    for (rule, body, field, entry, builtin) in cases {
        for enabled in [true, false] {
            let rules = format!("  {rule}:\n    enabled: {enabled}\n{body}");
            // Undeclared: refused, whether or not either rule is enabled.
            for known in ["", "  plugin_name_is_known:\n    enabled: true\n"] {
                let error = load_policy_yaml(&format!("version: 1\npolicies:\n{rules}{known}"))
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(field), "{error}");
                assert!(
                    error.contains(&format!("Did you mean `{builtin}`?")),
                    "{error}"
                );
                assert!(
                    error.contains("declare it in plugin_name_is_known.allowed_extra_plugin_names"),
                    "{error}"
                );
            }
            // Declared as a custom plugin by exactly that name: loads, even
            // with `plugin_name_is_known` disabled.
            for known_enabled in [true, false] {
                let declared = format!(
                    "  plugin_name_is_known:\n    enabled: {known_enabled}\n    allowed_extra_plugin_names: [{entry}]\n"
                );
                let loaded = load_policy_yaml(&format!("version: 1\npolicies:\n{rules}{declared}"));
                if body.contains("[company_sso]") {
                    // The guard steps aside; the ordinary rule that a
                    // declared protocol needs an allowlist entry still holds.
                    let error = loaded.unwrap_err().to_string();
                    assert!(
                        error.contains("which is not in require_auth_plugin.auth_plugin_names"),
                        "{error}"
                    );
                } else {
                    loaded
                        .unwrap_or_else(|error| panic!("{rule} {entry}: {error}"))
                        .unwrap();
                }
            }
        }
    }

    // A declaration in another case does not cover the entry.
    let error = load_policy_yaml(
        "version: 1\npolicies:\n  allowed_proxy_plugins:\n    allowed_plugin_names: [KEY_AUTH]\n  plugin_name_is_known:\n    allowed_extra_plugin_names: [Key_Auth]\n",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("Did you mean `key_auth`?"), "{error}");

    // Custom names are not built-ins in another case, so any case loads.
    load_policy_yaml(
        "version: 1\npolicies:\n  allowed_proxy_plugins:\n    allowed_plugin_names: [Company_Plugin, key_auth]\n",
    )
    .unwrap()
    .unwrap();
}

#[test]
fn a_policy_entry_does_not_authenticate_a_plugin_named_in_another_case() {
    // The gateway's plugin factories match `plugin_name` exactly, so a policy
    // written for `company_sso` says nothing about a `Company_SSO` plugin.
    let mut rule = gitforgeops::policy::config::RequireAuthPluginRuleConfig {
        enabled: true,
        severity: Severity::Error,
        ..Default::default()
    };
    rule.auth_plugin_names = vec!["company_sso".to_string()];
    rule.custom_auth_plugin_protocols = std::collections::BTreeMap::from([(
        "company_sso".to_string(),
        HTTP_FAMILY_PROTOCOLS.to_vec(),
    )]);
    let policies = PolicyConfig {
        policies: PolicyRules {
            require_auth_plugin: rule,
            ..Default::default()
        },
        ..Default::default()
    };
    let with = |plugin_name: &str| GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("sso-1", plugin_name)],
        ..Default::default()
    };

    assert!(auth_findings(&with("company_sso"), &policies).is_empty());
    let findings = auth_findings(&with("Company_SSO"), &policies);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(!policies
        .policies
        .require_auth_plugin
        .auth_allowlist()
        .contains("Company_SSO"));
}

#[test]
fn a_declared_custom_plugin_named_like_a_builtin_matches_only_itself() {
    // Edge accepts a custom plugin whose name differs from a built-in only by
    // case. Declared under `plugin_name_is_known`, `KEY_AUTH` is that plugin:
    // its entry matches a `KEY_AUTH` PluginConfig with the protocols declared
    // for it, and never the built-in `key_auth`.
    let loaded = load_policy_yaml(
        "version: 1\npolicies:\n  require_auth_plugin:\n    enabled: true\n    auth_plugin_names: [KEY_AUTH]\n    custom_auth_plugin_protocols:\n      KEY_AUTH: [http, grpc, websocket]\n  plugin_name_is_known:\n    enabled: true\n    allowed_extra_plugin_names: [KEY_AUTH]\n",
    )
    .unwrap()
    .unwrap();

    let allowlist = loaded.policies.require_auth_plugin.auth_allowlist();
    assert!(allowlist.contains("KEY_AUTH"));
    assert!(!allowlist.contains("key_auth"));
    assert_eq!(allowlist.protocols("KEY_AUTH"), HTTP_FAMILY_PROTOCOLS);

    let with = |plugin_name: &str| GatewayConfig {
        proxies: vec![proxy("api", BackendScheme::Https, 30_000, true)],
        plugin_configs: vec![global_plugin("auth-1", plugin_name)],
        ..Default::default()
    };

    // The declared custom plugin authenticates every HTTP-family protocol and
    // is a known name.
    let custom = evaluate_policies(&with("KEY_AUTH"), &loaded);
    assert!(custom.is_empty(), "{custom:?}");

    // The built-in is not on this allowlist, so it authenticates nothing.
    let builtin = auth_findings(&with("key_auth"), &loaded);
    assert_eq!(builtin.len(), 1, "{builtin:?}");
}

#[test]
fn padded_extra_plugin_names_are_read_trimmed_by_the_rule_and_the_case_guard() {
    // `plugin_name_is_known` reads a padded declaration as the name it pads.
    let loaded = load_policy_yaml(
        "version: 1\npolicies:\n  plugin_name_is_known:\n    enabled: true\n    severity: error\n    allowed_extra_plugin_names: [\" company_sso \", \"  \"]\n",
    )
    .unwrap()
    .unwrap();
    let with = |plugin_name: &str| GatewayConfig {
        plugin_configs: vec![global_plugin("p1", plugin_name)],
        ..Default::default()
    };
    let known = evaluate_policies(&with("company_sso"), &loaded);
    assert!(known.is_empty(), "{known:?}");
    let unknown = evaluate_policies(&with("company_sso2"), &loaded);
    assert_eq!(unknown.len(), 1, "{unknown:?}");
    assert_eq!(unknown[0].rule_id, "plugin_name_is_known");

    // The miscased-built-in guard honors the same padded declaration.
    let loaded = load_policy_yaml(
        "version: 1\npolicies:\n  allowed_proxy_plugins:\n    enabled: true\n    allowed_plugin_names: [KEY_AUTH]\n  plugin_name_is_known:\n    allowed_extra_plugin_names: [\" KEY_AUTH \"]\n",
    )
    .unwrap()
    .unwrap();
    let mut known = loaded.clone();
    known.policies.plugin_name_is_known.enabled = true;
    let custom = evaluate_policies(&with("KEY_AUTH"), &known);
    assert!(custom.is_empty(), "{custom:?}");
}
