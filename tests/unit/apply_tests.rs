use gitforgeops::apply::{apply_file, spec_owned_skip_messages, ApplyResult};
use gitforgeops::config::schema::{GatewayConfig, Proxy};
use gitforgeops::config::ApplyStrategy;
use gitforgeops::diff::SpecOwnedResource;

#[test]
fn apply_result_into_result_rejects_partial_failure() {
    let result = ApplyResult {
        created: 1,
        updated: 2,
        deleted: 0,
        unmanaged_skipped: 0,
        errors: vec!["Proxy proxy-a update: 500".to_string()],
        ..Default::default()
    };

    let error = result.into_result().unwrap_err();
    let msg = error.to_string();
    assert!(msg.contains("Apply failed after partial success"));
    assert!(msg.contains("Proxy proxy-a update: 500"));
    // The successful-counts portion of the message is what cmd_apply
    // surfaces via the deferred-propagation path: state.record/save
    // runs first, then this error propagates to the CLI. The counts
    // tell operators exactly which portion landed in state.
    assert!(msg.contains("1 created"), "expected created count: {msg}");
    assert!(msg.contains("2 updated"), "expected updated count: {msg}");
    assert!(msg.contains("1 failed"), "expected failed count: {msg}");
}

#[test]
fn apply_result_into_result_propagates_via_err_for_deferred_pattern() {
    // cmd_apply now uses `raw.into_result().err()` to capture the
    // partial-failure error AFTER state.record/state.save runs. This
    // documents that pattern: into_result returns Err on partial
    // failure (even when created+updated > 0), and `.err()` yields
    // Some(error) for deferred propagation.
    let partial = ApplyResult {
        created: 3,
        updated: 0,
        deleted: 0,
        unmanaged_skipped: 0,
        errors: vec!["Consumer alice create: 500".to_string()],
        ..Default::default()
    };
    assert!(
        partial.into_result().err().is_some(),
        "partial failure must yield Some(err) so deferred propagation triggers"
    );

    // Pure success path: into_result returns Ok, .err() yields None →
    // deferred-propagation block is a no-op.
    let success = ApplyResult {
        created: 5,
        updated: 0,
        deleted: 0,
        unmanaged_skipped: 0,
        errors: vec![],
        ..Default::default()
    };
    assert!(
        success.into_result().err().is_none(),
        "clean apply must yield None — deferred propagation must not fire"
    );
}

#[test]
fn apply_file_creates_parent_dirs_and_writes_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("nested/resources.yaml");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            labels: Default::default(),
            extra: Default::default(),
            id: "p1".to_string(),
            name: None,
            namespace: "ferrum".to_string(),
            hosts: vec![],
            listen_path: Some("/p1".to_string()),
            backend_scheme: Some(gitforgeops::config::schema::BackendScheme::Http),
            backend_host: "localhost".to_string(),
            backend_port: 8080,
            backend_path: None,
            strip_listen_path: true,
            preserve_host_header: false,
            allow_path_parameters: true,
            backend_connect_timeout_ms: 5000,
            backend_read_timeout_ms: 30000,
            backend_write_timeout_ms: 30000,
            backend_tls_client_cert_path: None,
            backend_tls_client_key_path: None,
            backend_tls_verify_server_cert: true,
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
            udp_idle_timeout_seconds: 60,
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
        }],
        ..GatewayConfig::default()
    };

    apply_file(&config, path.to_str().unwrap()).unwrap();

    let written = std::fs::read_to_string(path).unwrap();
    assert!(written.contains("p1"));
    assert!(written.contains("proxies:"));
    assert!(written.contains("allow_path_parameters: true"));
}

// --- Apply ordering ----------------------------------------------------------

use gitforgeops::apply::{
    exclusive_prune_denominator, format_prune_percentage, large_prune_exceeds_threshold,
    operation_rank, order_diffs, pending_create_assertion_diffs, preserve_spec_owned_graph,
    stale_view_block, validate_no_desired_spec_tags,
};
use gitforgeops::diff::resource_diff::{state_key, DiffAction, ResourceDiff};

fn diff(action: DiffAction, kind: &str, id: &str) -> ResourceDiff {
    ResourceDiff {
        action,
        kind: kind.to_string(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }
}

fn issued(diffs: Vec<ResourceDiff>) -> Vec<String> {
    order_diffs(diffs)
        .into_iter()
        .map(|d| format!("{:?} {} {}", d.action, d.kind, d.id))
        .collect()
}

#[test]
fn adds_follow_the_dependency_graph() {
    // The old kind-major order issued the Proxy add before the Upstream add,
    // and the gateway rejected it: "upstream_id '…' does not exist in
    // namespace '…'".
    let order = issued(vec![
        diff(DiffAction::Add, "Proxy", "p1"),
        diff(DiffAction::Add, "PluginConfig", "pc1"),
        diff(DiffAction::Add, "Upstream", "u1"),
        diff(DiffAction::Add, "Consumer", "c1"),
    ]);

    assert_eq!(
        order,
        vec![
            "Add Upstream u1",
            "Add Consumer c1",
            "Add PluginConfig pc1",
            "Add Proxy p1",
        ]
    );
}

#[test]
fn deletes_run_in_reverse_dependency_order() {
    let order = issued(vec![
        diff(DiffAction::Delete, "Upstream", "u1"),
        diff(DiffAction::Delete, "Proxy", "p1"),
        diff(DiffAction::Delete, "PluginConfig", "pc1"),
        diff(DiffAction::Delete, "Consumer", "c1"),
    ]);

    assert_eq!(
        order,
        vec![
            "Delete Proxy p1",
            "Delete PluginConfig pc1",
            "Delete Upstream u1",
            "Delete Consumer c1",
        ]
    );
}

#[test]
fn a_mixed_diff_applies_writes_before_deletes() {
    // Deleting an upstream only succeeds once nothing references it, so the
    // proxy modify that drops the reference has to land first.
    let order = issued(vec![
        diff(DiffAction::Delete, "Upstream", "old-upstream"),
        diff(DiffAction::Add, "Proxy", "new-proxy"),
        diff(DiffAction::Modify, "Proxy", "moved-proxy"),
        diff(DiffAction::Add, "Upstream", "new-upstream"),
        diff(DiffAction::Delete, "PluginConfig", "stale-pc"),
        diff(DiffAction::Modify, "PluginConfig", "kept-pc"),
    ]);

    assert_eq!(
        order,
        vec![
            "Add Upstream new-upstream",
            "Modify PluginConfig kept-pc",
            "Add Proxy new-proxy",
            "Modify Proxy moved-proxy",
            "Delete PluginConfig stale-pc",
            "Delete Upstream old-upstream",
        ]
    );
}

#[test]
fn ordering_is_stable_within_a_rank() {
    // Same rank ⇒ original (deterministic) diff order is preserved, so
    // repeated runs issue identical request sequences.
    let order = issued(vec![
        diff(DiffAction::Add, "Upstream", "u-b"),
        diff(DiffAction::Add, "Consumer", "c-a"),
        diff(DiffAction::Add, "Upstream", "u-a"),
    ]);
    assert_eq!(
        order,
        vec!["Add Upstream u-b", "Add Consumer c-a", "Add Upstream u-a"]
    );
}

#[test]
fn every_write_rank_precedes_every_delete_rank() {
    for kind in ["Upstream", "Consumer", "Proxy", "PluginConfig"] {
        let write = operation_rank(&DiffAction::Add, kind);
        let modify = operation_rank(&DiffAction::Modify, kind);
        assert_eq!(write, modify, "Add and Modify share a rank for {kind}");
        for other in ["Upstream", "Consumer", "Proxy", "PluginConfig"] {
            assert!(
                write < operation_rank(&DiffAction::Delete, other),
                "{kind} write must precede {other} delete"
            );
        }
    }
}

#[test]
fn unknown_kinds_get_a_defined_rank() {
    // Forward compatibility: a resource kind this build doesn't know about
    // must still sort deterministically rather than panicking or vanishing.
    let order = issued(vec![
        diff(DiffAction::Add, "FutureKind", "x"),
        diff(DiffAction::Add, "Upstream", "u1"),
    ]);
    assert_eq!(order, vec!["Add Upstream u1", "Add FutureKind x"]);
}

// --- Stale gateway view ------------------------------------------------------

#[test]
fn fresh_view_is_not_blocked() {
    assert!(stale_view_block(false).is_none());
}

#[test]
fn large_prune_threshold_uses_an_exact_ratio() {
    assert!(large_prune_exceeds_threshold(1, 200, 0));
    assert!(large_prune_exceeds_threshold(26, 101, 25));
    assert!(!large_prune_exceeds_threshold(25, 100, 25));
    assert!(!large_prune_exceeds_threshold(0, 0, 0));
    assert!(!large_prune_exceeds_threshold(0, usize::MAX, 0));

    // The comparison widens before multiplication, so large platform values
    // cannot overflow and silently weaken the guard.
    assert!(!large_prune_exceeds_threshold(usize::MAX, usize::MAX, 100));
    assert!(large_prune_exceeds_threshold(usize::MAX, usize::MAX, 99));
    assert_eq!(format_prune_percentage(26, 101), "25.74");
    assert_eq!(format_prune_percentage(0, 0), "0.00");
}

#[test]
fn large_prune_decision_matches_an_independent_reference_across_a_small_domain() {
    // The reference is deliberately computed a different way from the
    // implementation: reduce deletes/denominator and threshold/100 to lowest
    // terms and cross-multiply the reduced fractions. Restating the
    // implementation's own expression here would have asserted nothing.
    fn gcd(mut a: u128, mut b: u128) -> u128 {
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        a.max(1)
    }
    /// `deletes/denominator > threshold/100`, via reduced fractions.
    fn exceeds(deletes: u128, denominator: u128, threshold: u128) -> bool {
        if denominator == 0 {
            return false;
        }
        let (ln, ld) = {
            let g = gcd(deletes, denominator);
            (deletes / g, denominator / g)
        };
        let (rn, rd) = {
            let g = gcd(threshold, 100);
            (threshold / g, 100 / g)
        };
        ln * rd > rn * ld
    }

    for denominator in 0_usize..=250 {
        for deletes in 0_usize..=denominator {
            for threshold in 0_u8..=100 {
                let reference = exceeds(deletes as u128, denominator as u128, threshold as u128);
                assert_eq!(
                    large_prune_exceeds_threshold(deletes, denominator, threshold),
                    reference,
                    "deletes={deletes}, denominator={denominator}, threshold={threshold}"
                );
            }
        }
    }

    // Spot-check the reference itself against hand-computed answers, so a bug
    // in the reference cannot silently agree with a bug in the implementation.
    assert!(exceeds(1, 3, 33));
    assert!(!exceeds(1, 4, 25));
    assert!(!exceeds(0, 10, 0));
    assert!(exceeds(1, 10, 0));
}

// --- Full-replace API-spec graph preservation -------------------------------

fn proxy(id: &str, namespace: &str, api_spec_id: Option<&str>) -> Proxy {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "backend_host": "127.0.0.1",
        "backend_port": 8080,
        "api_spec_id": api_spec_id,
    }))
    .expect("proxy fixture")
}

fn plugin_config(
    id: &str,
    namespace: &str,
    proxy_id: &str,
    api_spec_id: Option<&str>,
) -> gitforgeops::config::schema::PluginConfig {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "plugin_name": "cors",
        "config": {},
        "scope": "proxy",
        "proxy_id": proxy_id,
        "api_spec_id": api_spec_id,
    }))
    .expect("plugin fixture")
}

fn spec_extras(ids: &[&str]) -> gitforgeops::http_client::BackupExtras {
    gitforgeops::http_client::BackupExtras {
        api_specs: Some(serde_json::json!({
            "section_version": "2",
            "items": ids.iter().map(|id| serde_json::json!({
                "id": id,
                "namespace": "team-alpha",
                "proxy_id": "spec-proxy",
                "content_hash": "sha-1",
            })).collect::<Vec<_>>(),
        })),
        gateway_trust_bundles: Some(serde_json::json!([{"revision": 7}])),
        unsupported_sections: Vec::new(),
        unmodeled_nested_fields: Vec::new(),
        ..gitforgeops::http_client::BackupExtras::default()
    }
}

/// [`backup_body`] with the opaque sections `GatewayConfig` does not model
/// spliced back in: a coherent `/backup` answer a test serves to prove that
/// full replace never re-reads it before `/restore`.
fn backup_body_with_extras(
    config: &GatewayConfig,
    extras: &gitforgeops::http_client::BackupExtras,
) -> String {
    let mut body = serde_json::to_value(config).expect("config serializes");
    if let Some(map) = body.as_object_mut() {
        if let Some(api_specs) = extras.api_specs.as_ref() {
            map.insert("api_specs".to_string(), api_specs.clone());
        }
        if let Some(bundles) = extras.gateway_trust_bundles.as_ref() {
            map.insert("gateway_trust_bundles".to_string(), bundles.clone());
        }
    }
    serde_json::to_string(&body).expect("backup body")
}

/// Repo-owned desired rows plus the live spec-owned graph they must be
/// restored alongside: one API spec `spec-a` owning proxy `spec-proxy`,
/// upstream `spec-upstream` and plugin config `spec-plugin`.
fn spec_owned_graph() -> (GatewayConfig, GatewayConfig) {
    let desired = GatewayConfig {
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let mut spec_upstream = upstream("spec-upstream", "team-alpha");
    spec_upstream.api_spec_id = Some("spec-a".to_string());
    let mut spec_proxy = proxy("spec-proxy", "team-alpha", Some("spec-a"));
    spec_proxy
        .plugins
        .push(gitforgeops::config::schema::PluginAssociation {
            plugin_config_id: "spec-plugin".to_string(),
        });
    let actual = GatewayConfig {
        proxies: vec![spec_proxy],
        upstreams: vec![spec_upstream],
        plugin_configs: vec![plugin_config(
            "spec-plugin",
            "team-alpha",
            "spec-proxy",
            Some("spec-a"),
        )],
        ..Default::default()
    };
    (desired, actual)
}

#[test]
fn merging_the_spec_owned_graph_keeps_repo_rows_authoritative() {
    let (desired, actual) = spec_owned_graph();

    let merged =
        preserve_spec_owned_graph(&desired, &actual, &spec_extras(&["spec-a"]), "team-alpha")
            .expect("complete graph should merge");

    assert_eq!(merged.proxies.len(), 1);
    assert_eq!(merged.plugin_configs.len(), 1);
    assert_eq!(merged.upstreams.len(), 2);
    assert_eq!(merged.upstreams[0].id, "repo-upstream");
    assert_eq!(merged.upstreams[1].id, "spec-upstream");
    assert_eq!(merged.upstreams[1].api_spec_id.as_deref(), Some("spec-a"));
}

#[test]
fn full_replace_rejects_repo_collision_with_spec_owned_row() {
    let desired = GatewayConfig {
        proxies: vec![proxy("shared-id", "team-alpha", None)],
        ..Default::default()
    };
    let actual = GatewayConfig {
        proxies: vec![proxy("shared-id", "team-alpha", Some("spec-a"))],
        ..Default::default()
    };

    let error =
        preserve_spec_owned_graph(&desired, &actual, &spec_extras(&["spec-a"]), "team-alpha")
            .unwrap_err()
            .to_string();
    assert!(error.contains("conflicts"), "{error}");
    assert!(error.contains("shared-id"), "{error}");
    assert!(error.contains("spec-a"), "{error}");
}

#[test]
fn every_api_strategy_rejects_repository_authored_spec_ownership_tags() {
    let desired = GatewayConfig {
        proxies: vec![proxy("forged-owner", "team-alpha", Some("spec-a"))],
        ..Default::default()
    };

    let error = validate_no_desired_spec_tags(&desired)
        .unwrap_err()
        .to_string();
    assert!(error.contains("forged-owner"), "{error}");
    assert!(error.contains("admin-generated"), "{error}");
}

#[test]
fn spec_ownership_tags_are_refused_on_every_kind_that_can_carry_one() {
    let mut tagged_upstream = upstream("forged-upstream", "team-alpha");
    tagged_upstream.api_spec_id = Some("spec-a".to_string());
    for (desired, row) in [
        (
            GatewayConfig {
                upstreams: vec![tagged_upstream],
                ..Default::default()
            },
            "Upstream `forged-upstream`",
        ),
        (
            GatewayConfig {
                plugin_configs: vec![plugin_config(
                    "forged-plugin",
                    "team-alpha",
                    "p1",
                    Some("spec-a"),
                )],
                ..Default::default()
            },
            "PluginConfig `forged-plugin`",
        ),
    ] {
        let error = validate_no_desired_spec_tags(&desired)
            .unwrap_err()
            .to_string();
        assert!(error.contains(row), "{error}");
        assert!(error.contains("admin-generated"), "{error}");
    }
}

/// `/restore` deletes the namespace, so a backup whose `api_specs` section does
/// not prove the whole ownership graph must refuse before the request.
#[test]
fn full_replace_refuses_malformed_api_spec_evidence() {
    let (desired, actual) = spec_owned_graph();
    let valid = serde_json::json!({
        "id": "spec-a", "namespace": "team-alpha", "proxy_id": "spec-proxy",
    });
    let with = |field: &str, value: serde_json::Value| {
        let mut item = valid.clone();
        item[field] = value;
        serde_json::json!({"section_version": "2", "items": [item]})
    };
    for (section, reason) in [
        (serde_json::json!([valid]), "`items` array"),
        (with("id", serde_json::Value::Null), "string `id`"),
        (with("id", "".into()), "string `id`"),
        (with("proxy_id", serde_json::Value::Null), "`proxy_id`"),
        (with("proxy_id", "".into()), "`proxy_id`"),
        (
            with("namespace", "team-beta".into()),
            "declares namespace `team-beta`",
        ),
        (
            with("namespace", serde_json::Value::Null),
            "API spec `spec-a`",
        ),
        (
            serde_json::json!({"section_version": "2", "items": [valid, valid]}),
            "duplicate id `spec-a`",
        ),
    ] {
        let extras = gitforgeops::http_client::BackupExtras {
            api_specs: Some(section.clone()),
            ..Default::default()
        };
        let error = preserve_spec_owned_graph(&desired, &actual, &extras, "team-alpha")
            .expect_err(&section.to_string())
            .to_string();
        assert!(error.contains("refusing full_replace"), "{error}");
        assert!(error.contains(reason), "{section}: {error}");
    }
}

#[test]
fn full_replace_refuses_plugin_collisions_and_rows_tagged_with_an_absent_spec() {
    let (mut desired, actual) = spec_owned_graph();
    // A tag whose document is missing would be stripped by the restore.
    let mut orphaned = actual.clone();
    let mut orphan = upstream("orphan", "team-alpha");
    orphan.api_spec_id = Some("spec-gone".to_string());
    orphaned.upstreams.push(orphan);
    let error =
        preserve_spec_owned_graph(&desired, &orphaned, &spec_extras(&["spec-a"]), "team-alpha")
            .unwrap_err()
            .to_string();
    assert!(error.contains("`orphan`"), "{error}");
    assert!(error.contains("`spec-gone`"), "{error}");

    desired.plugin_configs = vec![plugin_config("spec-plugin", "team-alpha", "p1", None)];
    let error =
        preserve_spec_owned_graph(&desired, &actual, &spec_extras(&["spec-a"]), "team-alpha")
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("PluginConfig `spec-plugin` conflicts"),
        "{error}"
    );
}

#[test]
fn interactive_preview_includes_pending_create_ownership_assertions() {
    let desired_upstream = upstream("pending-upstream", "team-alpha");
    let desired = GatewayConfig {
        upstreams: vec![desired_upstream.clone()],
        ..Default::default()
    };
    let actual = GatewayConfig {
        upstreams: vec![desired_upstream],
        ..Default::default()
    };
    let pending =
        std::collections::BTreeSet::from([state_key("team-alpha", "Upstream", "pending-upstream")]);

    let assertions =
        pending_create_assertion_diffs(&desired, &actual, &pending, "team-alpha").unwrap();

    assert_eq!(assertions.len(), 1);
    assert!(matches!(assertions[0].action, DiffAction::Modify));
    assert_eq!(assertions[0].kind, "Upstream");
    assert_eq!(assertions[0].id, "pending-upstream");
}

#[test]
fn full_replace_rejects_incomplete_spec_ownership_graph() {
    let desired = GatewayConfig::default();
    let actual = GatewayConfig::default();
    let error =
        preserve_spec_owned_graph(&desired, &actual, &spec_extras(&["spec-a"]), "team-alpha")
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("no tagged") || error.contains("owning proxy"),
        "{error}"
    );
    assert!(error.contains("spec-a"), "{error}");
}

#[test]
fn full_replace_rejects_a_tagged_proxy_that_is_not_the_declared_owner() {
    let actual = GatewayConfig {
        proxies: vec![proxy("wrong-proxy", "team-alpha", Some("spec-a"))],
        ..Default::default()
    };

    let error = preserve_spec_owned_graph(
        &GatewayConfig::default(),
        &actual,
        &spec_extras(&["spec-a"]),
        "team-alpha",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("spec-proxy"), "{error}");
    assert!(error.contains("exactly one"), "{error}");
}

#[test]
fn full_replace_rejects_spec_owned_rows_from_another_namespace() {
    let actual = GatewayConfig {
        proxies: vec![proxy("spec-proxy", "foreign", Some("spec-a"))],
        ..Default::default()
    };

    let error = preserve_spec_owned_graph(
        &GatewayConfig::default(),
        &actual,
        &spec_extras(&["spec-a"]),
        "team-alpha",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("foreign"), "{error}");
    assert!(error.contains("team-alpha"), "{error}");
}

#[test]
fn exclusive_prune_denominator_excludes_unconfirmed_spec_owned_rows() {
    let actual = GatewayConfig {
        proxies: vec![
            proxy("manual-proxy", "team-alpha", None),
            proxy("spec-proxy", "team-alpha", Some("spec-a")),
        ],
        upstreams: vec![upstream("manual-upstream", "team-alpha"), {
            let mut value = upstream("spec-upstream", "team-alpha");
            value.api_spec_id = Some("spec-a".to_string());
            value
        }],
        plugin_configs: vec![
            plugin_config("manual-plugin", "team-alpha", "manual-proxy", None),
            plugin_config("spec-plugin", "team-alpha", "spec-proxy", Some("spec-a")),
        ],
        ..Default::default()
    };

    assert_eq!(exclusive_prune_denominator(&actual, false), 3);
    assert_eq!(exclusive_prune_denominator(&actual, true), 6);
}

// --- Spec-owned skip messages ------------------------------------------------

fn spec_owned(id: &str, declared_in_repo: bool, pruned: bool) -> SpecOwnedResource {
    SpecOwnedResource {
        kind: "Proxy".to_string(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        api_spec_id: "spec-7".to_string(),
        declared_in_repo,
        pruned,
        // Exclusive mode, the only mode in which the deletion flag prunes.
        prune_eligible: true,
    }
}

fn shared_spec_owned(id: &str) -> SpecOwnedResource {
    SpecOwnedResource {
        prune_eligible: false,
        ..spec_owned(id, false, false)
    }
}

#[test]
fn spec_owned_skip_message_names_the_owning_spec() {
    let messages = spec_owned_skip_messages(&[spec_owned("from-spec", false, false)]);

    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].contains("skipping Proxy `from-spec`"),
        "{}",
        messages[0]
    );
    assert!(messages[0].contains("spec-7"), "{}", messages[0]);
    assert!(
        messages[0].contains("Re-run with --confirm-api-spec-deletion"),
        "the exclusive-mode skip message must say how to override it: {}",
        messages[0]
    );
    assert!(!messages[0].contains("Shared ownership"), "{}", messages[0]);
}

#[test]
fn spec_owned_skip_message_flags_repo_conflict() {
    let messages = spec_owned_skip_messages(&[spec_owned("shared-id", true, false)]);

    assert!(messages[0].starts_with("conflict:"), "{}", messages[0]);
    assert!(
        messages[0].contains("this repo also declares it"),
        "{}",
        messages[0]
    );
    assert!(
        !messages[0].contains("--confirm-api-spec-deletion"),
        "a conflict is not fixed by the deletion flag: {}",
        messages[0]
    );
}

#[test]
fn spec_owned_skip_message_announces_confirmed_deletion() {
    let messages = spec_owned_skip_messages(&[spec_owned("from-spec", false, true)]);

    assert!(
        messages[0].contains("deleting Proxy `from-spec`"),
        "{}",
        messages[0]
    );
    assert!(
        messages[0].contains("--confirm-api-spec-deletion"),
        "{}",
        messages[0]
    );
}

#[test]
fn shared_mode_skip_message_does_not_offer_the_deletion_flag() {
    // Issue #807: shared mode never prunes a spec-owned row, so pointing the
    // operator at `--confirm-api-spec-deletion` sends them round in a loop.
    let messages = spec_owned_skip_messages(&[shared_spec_owned("from-spec")]);

    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].contains("skipping Proxy `from-spec`"),
        "{}",
        messages[0]
    );
    assert!(messages[0].contains("spec-7"), "{}", messages[0]);
    assert!(
        !messages[0].contains("Re-run with --confirm-api-spec-deletion"),
        "shared mode must not suggest a flag that cannot prune: {}",
        messages[0]
    );
    assert!(
        messages[0].contains("Shared ownership never prunes"),
        "{}",
        messages[0]
    );
    assert!(messages[0].contains("/api-specs"), "{}", messages[0]);
}

#[test]
fn spec_owned_skip_messages_is_empty_without_spec_owned_resources() {
    assert!(spec_owned_skip_messages(&[]).is_empty());
}

#[test]
fn apply_result_reports_spec_owned_skips() {
    let result = ApplyResult {
        created: 1,
        spec_owned_skipped: 2,
        ..Default::default()
    };
    let ok = result.into_result().expect("no errors means Ok");
    assert_eq!(ok.spec_owned_skipped, 2);
}

// --- Fatal stops -------------------------------------------------------------

#[test]
fn a_fatal_stop_still_yields_an_error_with_the_partial_counts() {
    // The fatal error rides on the result instead of being returned as Err, so
    // cmd_apply can persist state for the ops that landed first. into_result
    // is what turns it back into a non-zero exit.
    let result = ApplyResult {
        created: 4,
        updated: 1,
        fatal_error: Some(
            "[team-b] gateway admin API is read-only, refusing to apply: ...".to_string(),
        ),
        ..Default::default()
    };

    let msg = result.into_result().unwrap_err().to_string();
    assert!(msg.contains("Apply stopped"), "{msg}");
    assert!(msg.contains("read-only"), "{msg}");
    assert!(
        msg.contains("4 created"),
        "the operator must see what landed before the stop: {msg}"
    );
}

#[test]
fn a_fatal_stop_alongside_per_resource_failures_reports_both() {
    let result = ApplyResult {
        created: 2,
        errors: vec!["Proxy p9 create: 409 duplicate".to_string()],
        fatal_error: Some("[team-b] gateway admin API is read-only".to_string()),
        ..Default::default()
    };

    let msg = result.into_result().unwrap_err().to_string();
    assert!(msg.contains("Apply stopped"), "{msg}");
    assert!(msg.contains("Proxy p9 create"), "{msg}");
    assert!(msg.contains("1 failed"), "{msg}");
}

#[test]
fn a_clean_result_has_no_fatal_error() {
    let result = ApplyResult {
        created: 3,
        ..Default::default()
    };
    assert!(result.fatal_error.is_none());
    assert!(result.into_result().is_ok());
}

// --- All-404 delete warning --------------------------------------------------

#[test]
fn every_delete_404ing_is_called_out() {
    let warning = all_deletes_missing_warning("team-alpha", 3, 3).expect("should warn");
    assert!(warning.contains("[team-alpha]"), "{warning}");
    assert!(
        warning.contains("all 3 delete(s) returned 404"),
        "{warning}"
    );
    assert!(warning.contains("FERRUM_GATEWAY_URL"), "{warning}");
    assert!(
        warning.contains("state entries were still removed"),
        "the operator has to know the next run will not retry them: {warning}"
    );
}

#[test]
fn a_single_tolerated_404_stays_silent() {
    // The gateway cascades deletes server-side, so one follow-up delete
    // finding nothing is routine and must not become noise.
    assert!(all_deletes_missing_warning("team-alpha", 3, 1).is_none());
    assert!(all_deletes_missing_warning("team-alpha", 2, 0).is_none());
    // Nothing was deleted at all — there is no signal here either way.
    assert!(all_deletes_missing_warning("team-alpha", 0, 0).is_none());
}

// --- apply_api against a stub gateway ----------------------------------------

use gitforgeops::apply::{all_deletes_missing_warning, ApplyOptions};
use gitforgeops::config::env::{EnvConfig, GatewayMode};
use gitforgeops::config::schema::Upstream;
use gitforgeops::diff::OwnershipScope;
use gitforgeops::http_client::AdminClient;
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Canned-response gateway on a loopback socket, matched by the first route
/// whose needle appears anywhere in the request (line, headers, or body).
///
/// Reads the full request including its body, so routes can key on a payload —
/// which is how "fail this one resource, accept the others" is expressed.
fn spawn_stub_gateway(routes: Vec<(&'static str, u16, &'static str)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let routes = routes.clone();
            std::thread::spawn(move || loop {
                let request = match read_request(&mut stream) {
                    Some(request) => request,
                    None => return,
                };
                let (status, body) = routes
                    .iter()
                    .find(|(needle, _, _)| request.contains(needle))
                    .map(|(_, status, body)| (*status, *body))
                    .unwrap_or((200, "{}"));
                if write!(
                    stream,
                    "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .is_err()
                {
                    return;
                }
            });
        }
    });
    format!("http://{addr}")
}

/// Owned-response variant that records every request and can attach response
/// headers (notably `X-Data-Source: cached`).
type RecordingRoute = (String, u16, String, Vec<(String, String)>);

fn spawn_recording_gateway(routes: Vec<RecordingRoute>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let thread_requests = Arc::clone(&requests);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let routes = routes.clone();
            let requests = Arc::clone(&thread_requests);
            std::thread::spawn(move || loop {
                let request = match read_request(&mut stream) {
                    Some(request) => request,
                    None => return,
                };
                requests.lock().unwrap().push(request.clone());
                let (status, body, headers) = routes
                    .iter()
                    .find(|(needle, _, _, _)| request.contains(needle))
                    .map(|(_, status, body, headers)| (*status, body.as_str(), headers.as_slice()))
                    .unwrap_or((200, "{}", &[]));
                let conditional;
                let mut extra_headers = String::new();
                let body = if request.starts_with("GET /backup?conditional=true") && status == 200 {
                    conditional = super::conditional_fixtures::wire_envelope(
                        &serde_json::from_str(body).unwrap(),
                        "\"namespace-original\"",
                    )
                    .to_string();
                    extra_headers =
                        "ETag: \"namespace-original\"\r\nCache-Control: no-store\r\n".to_string();
                    conditional.as_str()
                } else {
                    body
                };
                let sealed;
                let body = if request.starts_with("POST /restore") && status == 200 && body == "{}"
                {
                    sealed = super::conditional_fixtures::restore_seal(&request);
                    sealed.as_str()
                } else {
                    body
                };
                let headers = headers
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}\r\n"))
                    .collect::<String>();
                if write!(
                    stream,
                    "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\n{extra_headers}{headers}content-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .is_err()
                {
                    return;
                }
            });
        }
    });
    (format!("http://{addr}"), requests)
}

fn read_request(stream: &mut std::net::TcpStream) -> Option<String> {
    let mut raw: Vec<u8> = Vec::new();
    loop {
        let mut buf = [0_u8; 4096];
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => n,
        };
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw).to_string();
        let Some(header_end) = text.find("\r\n\r\n") else {
            continue;
        };
        let content_length = text
            .to_ascii_lowercase()
            .split("\r\n")
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .map(str::trim)
                    .map(String::from)
            })
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        if raw.len() >= header_end + 4 + content_length {
            return Some(text);
        }
    }
}

/// Namespace scope every test client is built with.
///
/// `AdminClient::new_scoped` is the only public constructor, so tests declare
/// a scope like production call sites do. The stub gateways ignore the token,
/// but this keeps the tests honest about the constructor's contract.
const TEST_NAMESPACES: [&str; 5] = ["team-alpha", "team-a", "team-b", "ferrum", "alpha"];

fn stub_client(url: String) -> AdminClient {
    stub_client_with_retries(url, 0)
}

fn stub_client_with_retries(url: String, gateway_max_retries: u32) -> AdminClient {
    let env = EnvConfig {
        gateway_url: Some(url),
        admin_jwt_secret: Some("test-secret-must-be-32-chars-long".to_string()),
        gateway_mode: GatewayMode::Api,
        gateway_max_retries,
        ..EnvConfig::default()
    };
    AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap()
}

fn upstream(id: &str, namespace: &str) -> Upstream {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "targets": [{"host": "10.0.0.1", "port": 8080}],
    }))
    .expect("upstream fixture")
}

const HEALTHY: &str = r#"{"status":"ok","mode":"database","admin_writes_enabled":true}"#;

fn empty_actuals(namespaces: &[&str]) -> BTreeMap<String, GatewayConfig> {
    namespaces
        .iter()
        .map(|ns| (ns.to_string(), GatewayConfig::default()))
        .collect()
}

/// Attach the original contract evidence to explicitly supplied mutation fixtures.
async fn apply_api(
    desired: &GatewayConfig,
    client: &AdminClient,
    namespaces: &[String],
    ownership: OwnershipScope<'_>,
    actuals: Option<&BTreeMap<String, GatewayConfig>>,
    extras: Option<&BTreeMap<String, gitforgeops::http_client::BackupExtras>>,
    options: &ApplyOptions,
) -> gitforgeops::error::Result<ApplyResult> {
    // Existing mutation regressions supply the original authoritative plan explicitly.
    // Attach its contract evidence without filling deliberately missing map entries.
    let extras = extras.map(|extras| {
        extras
            .iter()
            .map(|(namespace, extras)| {
                let extras = match actuals.and_then(|actuals| actuals.get(namespace)) {
                    Some(actual) => super::conditional_fixtures::planned_extras(
                        actual,
                        namespace,
                        extras.clone(),
                    ),
                    None => extras.clone(),
                };
                (namespace.clone(), extras)
            })
            .collect()
    });
    gitforgeops::apply::apply_api(
        desired,
        client,
        namespaces,
        ownership,
        actuals,
        extras.as_ref(),
        options,
    )
    .await
}

fn no_extras(
    actuals: &BTreeMap<String, GatewayConfig>,
) -> BTreeMap<String, gitforgeops::http_client::BackupExtras> {
    actuals
        .iter()
        .map(|(namespace, config)| {
            (
                namespace.clone(),
                super::conditional_fixtures::planned_extras(config, namespace, Default::default()),
            )
        })
        .collect()
}

#[tokio::test]
async fn full_replace_rejects_unknown_backup_sections_before_preflight_or_mutation() {
    let client = stub_client("http://127.0.0.1:9".to_string());
    let namespaces = ["team-alpha".to_string()];
    let actuals = empty_actuals(&["team-alpha"]);
    let extras = BTreeMap::from([(
        "team-alpha".to_string(),
        gitforgeops::http_client::BackupExtras {
            unsupported_sections: vec!["future_security_policy".to_string()],
            ..Default::default()
        },
    )]);
    let options = ApplyOptions {
        strategy: gitforgeops::config::ApplyStrategy::FullReplace,
        ..Default::default()
    };

    let error = apply_api(
        &GatewayConfig::default(),
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &options,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        gitforgeops::error::Error::UnsupportedBackupSections(_)
    ));
    assert!(error.to_string().contains("future_security_policy"));
}

#[tokio::test]
async fn a_rejected_batch_chunk_falls_back_to_named_per_resource_creates() {
    // The old behaviour returned one opaque "POST /batch: {e}" and abandoned
    // every remaining resource. `/batch` is all-or-nothing per chunk, so
    // nothing landed — replaying the chunk per resource names the resource the
    // gateway actually objected to and still creates the rest.
    let url = spawn_stub_gateway(vec![
        ("GET /health", 200, HEALTHY),
        ("POST /batch", 400, r#"{"error":"batch rejected"}"#),
        (r#""id":"u2""#, 409, r#"{"error":"duplicate id"}"#),
        ("POST /upstreams", 201, "{}"),
    ]);
    let client = stub_client_with_retries(url, 3);

    let desired = GatewayConfig {
        upstreams: vec![
            upstream("u1", "team-alpha"),
            upstream("u2", "team-alpha"),
            upstream("u3", "team-alpha"),
        ],
        ..Default::default()
    };

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a per-resource failure is not fatal");

    assert_eq!(result.created, 2, "the healthy resources still land");
    assert_eq!(result.errors.len(), 1, "got {:?}", result.errors);
    assert!(
        result.errors[0].contains("Upstream u2 create"),
        "the failing resource must be named: {:?}",
        result.errors
    );
    // Order follows the diff, which is not id-sorted; the *set* is what
    // matters for the state update.
    let mut created: Vec<&str> = result
        .applied_incremental
        .iter()
        .map(|op| op.id.as_str())
        .collect();
    created.sort_unstable();
    assert_eq!(created, vec!["u1", "u3"]);
    assert!(result.fatal_error.is_none());
}

#[tokio::test]
async fn api_apply_batch_payload_carries_proxy_path_parameter_opt_in() {
    let mut matrix_proxy = proxy("matrix", "team-alpha", None);
    matrix_proxy.listen_path = Some("/items".into());
    matrix_proxy.backend_scheme = Some(gitforgeops::config::schema::BackendScheme::Https);
    matrix_proxy.allow_path_parameters = true;
    let desired = GatewayConfig {
        proxies: vec![matrix_proxy],
        ..GatewayConfig::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /batch".into(),
            200,
            r#"{"created":{"proxies":1,"consumers":0,"plugin_configs":0,"upstreams":0}}"#.into(),
            vec![],
        ),
    ]);

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.created, 1);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    let requests = requests.lock().unwrap();
    let batch = requests
        .iter()
        .find(|request| request.starts_with("POST /batch "))
        .expect("batch create request");
    let body: serde_json::Value =
        serde_json::from_str(batch.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(body["proxies"][0]["allow_path_parameters"]
        .as_bool()
        .unwrap());
}

#[tokio::test]
async fn ambiguous_batch_is_not_replayed_and_is_recovered_from_authoritative_backup() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let backup = serde_json::to_string(&desired).unwrap();
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /batch".into(),
            503,
            r#"{"error":"upstream response lost"}"#.into(),
            vec![],
        ),
        ("GET /backup".into(), 200, backup, vec![]),
    ];
    routes.extend(tagged_rows(&desired));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client_with_retries(url, 3);

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("reconciliation should prove the committed chunk");

    assert_eq!(result.created, 1);
    assert_eq!(result.applied_incremental.len(), 1);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("POST /batch"))
            .count(),
        1,
        "the ambiguous POST must never be retried"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("POST /upstreams"))
            .count(),
        0,
        "an ambiguous batch must not fall back to individual creates"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("PUT /upstreams/u1"))
            .count(),
        1,
        "exact readback still needs an idempotent ownership assertion"
    );
    let put = requests
        .iter()
        .find(|r| r.starts_with("PUT /upstreams/u1"))
        .unwrap();
    assert!(put.contains("if-match: \"upstreams-u1\"\r\n"), "{put}");
}

#[tokio::test]
async fn ambiguous_create_is_sent_once_and_recovered_from_authoritative_backup() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let backup = serde_json::to_string(&desired).unwrap();
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("POST /batch".into(), 501, "{}".into(), vec![]),
        (
            "POST /upstreams".into(),
            502,
            r#"{"error":"response lost after commit"}"#.into(),
            vec![],
        ),
        ("GET /backup".into(), 200, backup, vec![]),
    ];
    routes.extend(tagged_rows(&desired));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client_with_retries(url, 3);

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("reconciliation should prove the committed create");

    assert_eq!(result.created, 1);
    assert_eq!(result.applied_incremental.len(), 1);
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("POST /upstreams"))
            .count(),
        1,
        "the ambiguous create must never be retried"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("PUT /upstreams/u1"))
            .count(),
        1,
        "exact readback still needs an idempotent ownership assertion"
    );
}

/// An ambiguous create that cannot be proven either way stops the run: the
/// write may have committed, so nothing is replayed, recorded, or attempted in
/// a later namespace.
#[tokio::test]
async fn an_unverifiable_ambiguous_create_stops_the_run_and_records_nothing() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum"), upstream("u2", "team-b")],
        ..Default::default()
    };
    let committed = GatewayConfig {
        upstreams: vec![desired.upstreams[0].clone()],
        ..Default::default()
    };
    let backup = |status, body: String, headers: Vec<(String, String)>| {
        vec![("GET /backup".to_string(), status, body, headers)]
    };
    let exact = || backup(200, serde_json::to_string(&committed).unwrap(), vec![]);
    let cached = vec![("X-Data-Source".to_string(), "cached".to_string())];
    let gone = r#"{"error":"not found"}"#;

    let mut absent_tag = exact();
    absent_tag.push(("GET /upstreams/u1".into(), 404, gone.into(), vec![]));
    let mut refused_assertion = exact();
    refused_assertion.extend(tagged_rows(&committed));
    refused_assertion.push(("PUT /upstreams/u1".into(), 500, "{}".into(), vec![]));

    for (case, routes, reason, assertions) in [
        (
            "unreadable backup",
            backup(500, "{}".into(), vec![]),
            "verification",
            0,
        ),
        (
            "cached backup",
            backup(200, serde_json::to_string(&committed).unwrap(), cached),
            "cached",
            0,
        ),
        (
            "row missing from the conditional read",
            absent_tag,
            "did not show that row",
            0,
        ),
        (
            "ownership assertion refused",
            refused_assertion,
            "ownership assertion failed",
            1,
        ),
    ] {
        let mut routes = routes;
        routes.extend([
            ("GET /health".into(), 200, HEALTHY.into(), vec![]),
            ("POST /batch".into(), 501, "{}".into(), vec![]),
            (
                "POST /upstreams".into(),
                502,
                r#"{"error":"response lost"}"#.into(),
                vec![],
            ),
        ]);
        let (url, requests) = spawn_recording_gateway(routes);
        let planned_actuals = empty_actuals(&["ferrum", "team-b"]);
        let result = apply_api(
            &desired,
            &stub_client(url),
            &["ferrum".to_string(), "team-b".to_string()],
            OwnershipScope::Exclusive,
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .expect("a fatal stop is reported on the result");

        let fatal = result.fatal_error.clone().unwrap_or_default();
        assert!(fatal.contains("Upstream `u1`"), "{case}: {fatal}");
        assert!(fatal.contains(reason), "{case}: {fatal}");
        assert_eq!(result.created, 0, "{case}");
        assert!(result.applied_incremental.is_empty(), "{case}");
        assert!(result.adopted.is_empty(), "{case}");
        let requests = requests.lock().unwrap();
        let sent = |needle: &str| requests.iter().filter(|r| r.starts_with(needle)).count();
        assert_eq!(sent("POST /upstreams"), 1, "{case}: never replayed");
        assert_eq!(sent("PUT /upstreams/u1"), assertions, "{case}");
        assert!(
            requests
                .iter()
                .all(|r| r.starts_with("GET ") || !r.contains("x-ferrum-namespace: team-b")),
            "{case}: no later namespace is written"
        );
    }
}

/// Ferrum Edge's admin write gate while its config database is unavailable.
const DATABASE_UNAVAILABLE_GATE: &str = r#"{"error":"Database is currently unavailable — admin API is temporarily read-only","failure_class":"connectivity"}"#;

#[tokio::test]
async fn database_unavailable_create_and_batch_stop_the_run_without_ambiguity() {
    // #862: a create or batch create refused by Edge's database-unavailable
    // gate was never started. It is re-sent with backoff, and a refusal that
    // outlasts the retries stops the run as "nothing was written": no
    // verification backup, no individual-create fallback, no
    // ambiguous-mutation stop.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha"), upstream("u2", "team-alpha")],
        ..Default::default()
    };
    let retry_now = vec![("Retry-After".to_string(), "0".to_string())];
    for (batch_status, post) in [(503, "POST /batch"), (501, "POST /upstreams")] {
        let batch_body = if batch_status == 503 {
            DATABASE_UNAVAILABLE_GATE.to_string()
        } else {
            "{}".to_string()
        };
        let routes = vec![
            ("GET /health".into(), 200, HEALTHY.into(), vec![]),
            (
                "POST /batch".into(),
                batch_status,
                batch_body,
                retry_now.clone(),
            ),
            (
                "POST /upstreams".into(),
                503,
                DATABASE_UNAVAILABLE_GATE.into(),
                retry_now.clone(),
            ),
        ];
        let (url, requests) = spawn_recording_gateway(routes);
        let client = stub_client_with_retries(url, 3);

        let planned_actuals = empty_actuals(&["team-alpha"]);
        let result = apply_api(
            &desired,
            &client,
            &["team-alpha".to_string()],
            OwnershipScope::Exclusive,
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .expect("the refusal is reported on the result");

        let fatal = result.fatal_error.as_deref().unwrap_or_default();
        assert!(fatal.contains("nothing was written"), "{post}: {fatal}");
        assert!(!fatal.contains("ambiguous"), "{post}: {fatal}");
        assert_eq!(result.created, 0);
        assert!(result.applied_incremental.is_empty());
        let requests = requests.lock().unwrap();
        // Retried (1 + 3 attempts), then the run stops at the first refused
        // write: the second upstream is never attempted.
        assert_eq!(
            requests.iter().filter(|r| r.starts_with(post)).count(),
            4,
            "{post}"
        );
        let first_post = requests.iter().position(|r| r.starts_with(post)).unwrap();
        assert!(
            !requests[first_post..]
                .iter()
                .any(|r| r.starts_with("GET /backup") || r.starts_with("GET /upstreams/")),
            "{post}: a refusal that proves nothing was written needs no verification read"
        );
        if batch_status == 503 {
            assert!(
                !requests.iter().any(|r| r.starts_with("POST /upstreams")),
                "the batch's refusal must not fall back to individual creates"
            );
        }
    }
}

#[tokio::test]
async fn pending_exact_row_gets_an_idempotent_ownership_assertion() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/u1".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&desired));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions {
            pending_create_assertions: std::collections::BTreeSet::from([state_key(
                "team-alpha",
                "Upstream",
                "u1",
            )]),
            ..Default::default()
        },
    )
    .await
    .expect("ownership assertion should succeed");

    assert_eq!(result.updated, 1);
    assert_eq!(result.applied_incremental.len(), 1);
    assert!(matches!(
        result.applied_incremental[0].action,
        DiffAction::Modify
    ));
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("PUT /upstreams/u1"))
            .count(),
        1
    );
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("POST /upstreams")),
        "the uncertain create must not be replayed"
    );
}

/// Issue #338: a pending row whose live copy carries a gateway-populated
/// optional field is both an exact (subset) pending row and an ordinary
/// Modify. It must be planned and written exactly once.
#[tokio::test]
async fn pending_assertion_is_not_duplicated_by_an_ordinary_modify() {
    let desired = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        ..Default::default()
    };
    let mut live = desired.clone();
    live.proxies[0].name = Some("gateway-populated".into());
    let pending = std::collections::BTreeSet::from([state_key("team-alpha", "Proxy", "p1")]);

    // The preview inputs: both halves name the same row ...
    let assertions =
        pending_create_assertion_diffs(&desired, &live, &pending, "team-alpha").unwrap();
    let ordinary = gitforgeops::diff::compute_diff(&desired, &live).unwrap();
    assert_eq!(assertions.len(), 1);
    assert_eq!(ordinary.len(), 1);
    // ... and the shared filter keeps only the ordinary entry.
    assert!(
        gitforgeops::apply::dedupe_pending_assertions(&ordinary, assertions.clone()).is_empty()
    );
    assert_eq!(
        gitforgeops::apply::dedupe_pending_assertions(&[], assertions).len(),
        1,
        "an assertion without an ordinary diff entry is kept"
    );

    let mut routes = vec![("GET /health".into(), 200, HEALTHY.into(), vec![])];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), live)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions {
            pending_create_assertions: pending,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(mutation_lines(&requests), vec!["PUT /proxies/p1 HTTP/1.1"]);
    assert_eq!(result.updated, 1);
    assert_eq!(result.applied_incremental.len(), 1);
    assert!(result.adopted.is_empty());
}

#[tokio::test]
async fn api_write_bodies_omit_timestamps_the_repo_never_declared() {
    // A hand-authored resource carries no `created_at` / `updated_at`. Those
    // timestamps belong to the gateway: the modify body must not assert an
    // apply-run wall clock, and the create body must let the gateway stamp it.
    let mut live_proxy = proxy("p1", "ferrum", None);
    live_proxy.backend_host = "old.example".to_string();
    live_proxy.created_at = Some(gitforgeops::timestamp::Timestamp::now());
    live_proxy.updated_at = Some(gitforgeops::timestamp::Timestamp::now());

    let desired = GatewayConfig {
        proxies: vec![proxy("p1", "ferrum", None)],
        upstreams: vec![upstream("u1", "ferrum")],
        ..Default::default()
    };
    let live = GatewayConfig {
        proxies: vec![live_proxy],
        ..Default::default()
    };

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /proxies/p1".into(), 200, "{}".into(), vec![]),
        ("POST /upstreams".into(), 201, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);

    let planned_actuals = BTreeMap::from([("ferrum".to_string(), live)]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("apply succeeds");

    assert_eq!(result.updated, 1);
    assert_eq!(result.created, 1);

    let requests = requests.lock().unwrap();
    let put = requests
        .iter()
        .find(|request| request.contains("PUT /proxies/p1"))
        .expect("modify issued");
    let put_body = put.split_once("\r\n\r\n").expect("request body").1;
    assert!(!put_body.contains("created_at"), "{put_body}");
    assert!(!put_body.contains("updated_at"), "{put_body}");

    let post = requests
        .iter()
        .find(|request| request.contains("POST /upstreams"))
        .expect("create issued");
    let post_body = post.split_once("\r\n\r\n").expect("request body").1;
    assert!(!post_body.contains("created_at"), "{post_body}");
    assert!(!post_body.contains("updated_at"), "{post_body}");
}

#[tokio::test]
async fn a_create_proven_uncommitted_is_an_ordinary_error_and_later_namespaces_still_apply() {
    // The gateway told us, authoritatively, that nothing landed. That is an
    // ordinary per-resource failure — retryable next run — not a reason to
    // abandon every namespace after it.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum"), upstream("u2", "team-b")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        // Authoritative and empty: the create provably did not commit.
        (
            "GET /backup".into(),
            200,
            serde_json::to_string(&GatewayConfig::default()).unwrap(),
            vec![],
        ),
        ("POST /batch".into(), 501, "{}".into(), vec![]),
        (
            "x-ferrum-namespace: ferrum".into(),
            502,
            r#"{"error":"bad gateway"}"#.into(),
            vec![],
        ),
        ("POST /upstreams".into(), 201, "{}".into(), vec![]),
    ]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum", "team-b"]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a proven no-op is not fatal");

    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].contains("[ferrum] Upstream u1 create"),
        "{:?}",
        result.errors
    );
    assert!(
        result.errors[0].contains("did not commit"),
        "{:?}",
        result.errors
    );
    assert_eq!(result.created, 1, "team-b must still be reconciled");
    assert_eq!(
        result
            .applied_incremental
            .iter()
            .map(|op| op.id.as_str())
            .collect::<Vec<_>>(),
        vec!["u2"]
    );

    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("POST /upstreams")
                && request.contains("x-ferrum-namespace: ferrum"))
            .count(),
        1,
        "the ambiguous create must never be retried"
    );
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("PUT /upstreams/u1")),
        "nothing landed, so there is no ownership to assert"
    );
}

#[tokio::test]
async fn a_create_whose_readback_finds_a_different_row_still_stops_the_run() {
    // Something holds the identity, but not what we sent. That could be a
    // partially applied write or another writer; either way no automatic
    // recovery is safe.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum"), upstream("u2", "team-b")],
        ..Default::default()
    };
    let mut foreign = upstream("u1", "ferrum");
    foreign.targets.clear();
    let live = GatewayConfig {
        upstreams: vec![foreign],
        ..Default::default()
    };
    let (url, _requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "GET /backup".into(),
            200,
            serde_json::to_string(&live).unwrap(),
            vec![],
        ),
        ("POST /batch".into(), 501, "{}".into(), vec![]),
        (
            "POST /upstreams".into(),
            502,
            r#"{"error":"bad gateway"}"#.into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum", "team-b"]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("the stop rides on the result");

    let fatal = result.fatal_error.expect("an unprovable outcome is fatal");
    assert!(fatal.contains("[ferrum]"), "{fatal}");
    assert!(fatal.contains("not the resource we sent"), "{fatal}");
    assert_eq!(result.created, 0);
}

#[tokio::test]
async fn committed_but_not_live_create_is_failed_without_reconciliation_success() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("POST /batch".into(), 501, "{}".into(), vec![]),
        (
            "POST /upstreams".into(),
            503,
            r#"{"error":"reload timed out","applied":false,"reason":"reload_timeout"}"#.into(),
            vec![],
        ),
    ]);
    let client = stub_client_with_retries(url, 3);

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("run-stopping failure is returned in the aggregate");

    assert_eq!(result.created, 0);
    assert!(
        result
            .fatal_error
            .as_deref()
            .is_some_and(|error| error.contains("write committed, awaiting reload")),
        "{:?}",
        result.fatal_error
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("POST /upstreams"))
            .count(),
        1
    );
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("GET /backup")),
        "applied:false is a known failure, not proof that the desired resource is live"
    );
}

#[tokio::test]
async fn cached_backup_blocks_all_apply_mutations_before_the_first_write() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "GET /backup".into(),
            200,
            serde_json::to_string(&GatewayConfig::default()).unwrap(),
            vec![("X-Data-Source".into(), "cached".into())],
        ),
    ]);
    let client = stub_client(url);
    let snapshot = client
        .get_backup_snapshot("team-alpha")
        .await
        .expect("cached backup itself remains readable");
    assert!(snapshot.cached);

    let error = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            snapshot.config,
        )])),
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            snapshot.extras,
        )])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(error, gitforgeops::error::Error::StaleGatewayView(_)),
        "{error:?}"
    );
    // The wording is the operator's only clue about why an apply that looks
    // routine refused, so assert it where it is actually produced.
    let message = error.to_string();
    assert!(message.contains("X-Data-Source: cached"), "{message}");
    assert!(message.contains("API-spec ownership metadata"), "{message}");
    assert!(
        message.contains("--allow-large-prune") && message.contains("does not bypass"),
        "the one override an operator would reach for must be ruled out: {message}"
    );
    let requests = requests.lock().unwrap();
    assert!(
        requests.iter().all(|request| {
            !request.contains("POST ") && !request.contains("PUT ") && !request.contains("DELETE ")
        }),
        "no mutation may be sent from cached ownership data: {requests:?}"
    );
}

#[tokio::test]
async fn full_replace_preserves_the_complete_spec_owned_resource_graph() {
    // Issue #71. `/restore` validates the ownership graph as one unit: an
    // `api_specs` document whose owning proxy is missing, or a tagged row
    // whose spec is missing, is a 400 before anything is deleted. So the body
    // has to carry the repo's desired rows AND the live spec-owned rows AND
    // the live `api_specs` section. Restore never re-extracts resources from
    // the documents, so nothing is duplicated by carrying both.
    let (desired, actual) = spec_owned_graph();
    let extras = spec_extras(&["spec-a"]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
        // This route must remain unused: only the original coherent token may authorize restore.
        (
            "GET /backup".into(),
            200,
            backup_body_with_extras(&actual, &extras),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), actual)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("a namespace with API specs must be restorable");

    assert_eq!(
        result.created, 1,
        "only the repo-owned row counts as applied; preserved spec rows are not this repo's"
    );
    assert_eq!(result.fully_replaced_namespaces, vec!["team-alpha"]);

    let restore = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| request.contains("POST /restore?confirm=true"))
        .cloned()
        .expect("restore request");
    let body: serde_json::Value =
        serde_json::from_str(restore.split_once("\r\n\r\n").expect("request body").1)
            .expect("restore body is JSON");

    assert!(
        !restore.contains("confirm_api_spec_deletion"),
        "preservation must not use the destructive opt-in: {restore}"
    );

    let ids = |section: &str| {
        body[section]
            .as_array()
            .unwrap_or(&Vec::new())
            .iter()
            .filter_map(|value| value["id"].as_str().map(str::to_string))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids("upstreams"), vec!["repo-upstream", "spec-upstream"]);
    assert_eq!(ids("proxies"), vec!["spec-proxy"]);
    assert_eq!(ids("plugin_configs"), vec!["spec-plugin"]);

    // Every tagged row names a spec that is present in `api_specs.items`, and
    // that spec's owning proxy is present and carries the tag — the exact two
    // directions ferrum-edge's restore validator checks.
    assert_eq!(body["api_specs"]["items"][0]["id"], "spec-a");
    assert_eq!(body["api_specs"]["items"][0]["proxy_id"], "spec-proxy");
    for section in ["proxies", "upstreams", "plugin_configs"] {
        for row in body[section].as_array().into_iter().flatten() {
            if let Some(tag) = row["api_spec_id"].as_str() {
                assert_eq!(tag, "spec-a", "{section}: {row}");
            }
        }
    }

    assert!(
        !restore.contains("gateway_trust_bundles"),
        "an absent trust section preserves the live roots: {restore}"
    );

    assert!(restore.contains("if-match: \"namespace-original\"\r\n"));
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| !request.starts_with("GET /backup")));
}

/// A namespace that changed between the payload being built and the POST
/// must abort the restore; the gateway's conditional `/restore` answers 412.
/// Two races end there. A spec rewritten in between would be rolled back to
/// the document this run read first, because `/restore` deletes every spec in
/// the namespace and re-creates exactly what the payload carries. A spec
/// created in between is the more destructive half: it is absent from
/// `api_specs.items`, and a non-empty section makes the gateway delete every
/// spec the payload does not name without consulting
/// `confirm_api_spec_deletion`. Either way the 412 is recorded, the restore
/// is not replayed, and `/backup` is not re-read.
#[tokio::test]
async fn full_replace_does_not_replay_or_re_read_after_a_412_restore() {
    let (desired, actual) = spec_owned_graph();
    let prepared = spec_extras(&["spec-a"]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            412,
            r#"{"error":"namespace changed"}"#.into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), actual)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), prepared)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("the abort is namespace-scoped, not a whole-run stop");

    // Namespace-scoped: recorded so the run still exits non-zero through
    // `into_result`, without taking every other namespace out of the apply.
    assert!(result.fully_replaced_namespaces.is_empty());
    let rendered = result.errors.join("\n");
    assert!(rendered.contains("namespace changed"), "{rendered}");
    assert!(result.into_result().is_err(), "the run must not exit green");
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with("POST /restore"))
            .count()
            == 1,
        "a stale spec snapshot must never be replayed"
    );
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| !request.starts_with("GET /backup")));
}

/// Even a namespace without specs uses the original namespace token, without a reread.
#[tokio::test]
async fn full_replace_without_api_specs_does_not_re_read_the_backup() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&empty_actuals(&["team-alpha"])),
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            gitforgeops::http_client::BackupExtras::default(),
        )])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("a namespace with no specs restores");

    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.contains("GET /backup")),
        "the original namespace token covers all concurrent changes"
    );
}

#[tokio::test]
async fn full_replace_refuses_an_incomplete_spec_owned_graph_before_mutating() {
    // The preservation path is only safe while the graph can be proven whole.
    // A spec document whose tagged rows are missing from the same
    // authoritative backup means the view is incomplete, not that the rows
    // should be deleted.
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let error = apply_api(
        &GatewayConfig::default(),
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&empty_actuals(&["team-alpha"])),
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            spec_extras(&["spec-a"]),
        )])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("spec-a"), "{error}");
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.contains("POST /restore")),
        "an unprovable graph must never reach /restore"
    );
}

#[tokio::test]
async fn confirmed_spec_deletion_leaves_live_trust_bundles_untouched() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let extras = spec_extras(&["spec-a"]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true&confirm_api_spec_deletion=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            GatewayConfig::default(),
        )])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            confirm_api_spec_deletion: true,
            ..Default::default()
        },
    )
    .await
    .expect("confirmed full replace should succeed");

    assert_eq!(result.created, 1);
    let restore = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| {
            request.contains("POST /restore?confirm=true&confirm_api_spec_deletion=true")
        })
        .cloned()
        .expect("confirmed restore request");
    assert!(restore.contains("repo-upstream"), "{restore}");
    assert!(!restore.contains("gateway_trust_bundles"), "{restore}");
    assert!(!restore.contains("api_specs"), "{restore}");
    assert!(!restore.contains("spec-proxy"), "{restore}");
}

#[tokio::test]
async fn empty_spec_snapshot_omits_api_specs_and_trust_to_close_lost_update_races() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let extras = gitforgeops::http_client::BackupExtras {
        api_specs: Some(serde_json::json!({"section_version": "2", "items": []})),
        gateway_trust_bundles: Some(serde_json::json!([{"revision": 7}])),
        unsupported_sections: Vec::new(),
        unmodeled_nested_fields: Vec::new(),
        ..gitforgeops::http_client::BackupExtras::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            GatewayConfig::default(),
        )])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("empty spec snapshot is safe to restore");

    assert_eq!(result.created, 1);
    let restore = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| request.contains("POST /restore?confirm=true"))
        .cloned()
        .expect("restore request");
    assert!(restore.contains("repo-upstream"), "{restore}");
    assert!(!restore.contains("api_specs"), "{restore}");
    assert!(!restore.contains("gateway_trust_bundles"), "{restore}");
}

#[tokio::test]
async fn later_namespace_restore_validation_fails_before_any_namespace_is_mutated() {
    let (url, requests) = spawn_recording_gateway(vec![]);
    let client = stub_client(url);
    let namespaces = vec!["alpha".to_string(), "beta".to_string()];
    let actuals = empty_actuals(&["alpha", "beta"]);
    let extras = BTreeMap::from([
        (
            "alpha".to_string(),
            gitforgeops::http_client::BackupExtras {
                api_specs: Some(serde_json::json!({
                    "section_version": "2",
                    "items": []
                })),
                ..Default::default()
            },
        ),
        (
            "beta".to_string(),
            gitforgeops::http_client::BackupExtras {
                api_specs: Some(serde_json::json!({"section_version": "2"})),
                ..Default::default()
            },
        ),
    ]);

    let error = apply_api(
        &GatewayConfig::default(),
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("items"), "{error}");
    assert!(
        requests.lock().unwrap().is_empty(),
        "alpha must not restore before beta's deterministic error"
    );
}

#[tokio::test]
async fn a_spec_owned_conflict_blocks_only_the_conflicting_namespace() {
    // Two owners writing one row is a correctness problem in *that* namespace.
    // Stopping every other namespace turned one team's mis-declared proxy into
    // an outage for everybody sharing the environment, so the block is scoped
    // and reported as a per-namespace error — the run still exits non-zero.
    let desired_proxy = proxy("shared", "alpha", None);
    let mut spec_proxy = desired_proxy.clone();
    spec_proxy.api_spec_id = Some("spec-a".to_string());
    let desired = GatewayConfig {
        proxies: vec![desired_proxy],
        upstreams: vec![upstream("unrelated", "beta")],
        ..Default::default()
    };
    let actuals = BTreeMap::from([
        (
            "alpha".to_string(),
            GatewayConfig {
                proxies: vec![spec_proxy],
                ..Default::default()
            },
        ),
        ("beta".to_string(), GatewayConfig::default()),
    ]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /batch".into(),
            200,
            r#"{"created":{"upstreams":1,"consumers":0,"proxies":0,"plugin_configs":0}}"#.into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let planned_actuals = actuals.clone();
    let result = apply_api(
        &desired,
        &client,
        &["alpha".to_string(), "beta".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("the conflict rides on the result as a per-namespace error");

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].starts_with("[alpha]"),
        "{:?}",
        result.errors
    );
    assert!(
        result.errors[0].contains("API-spec-owned"),
        "{:?}",
        result.errors
    );
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);

    assert_eq!(result.created, 1, "beta still reconciles");
    assert_eq!(
        result
            .applied_incremental
            .iter()
            .map(|op| op.namespace.as_str())
            .collect::<Vec<_>>(),
        vec!["beta"],
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.contains("x-ferrum-namespace: alpha")),
        "nothing may be written to the conflicting namespace"
    );

    // ...and the run is still a failure.
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn a_spec_owned_conflict_lets_full_replace_restore_the_other_namespaces() {
    let desired_proxy = proxy("shared", "alpha", None);
    let mut spec_proxy = desired_proxy.clone();
    spec_proxy.api_spec_id = Some("spec-a".to_string());
    let desired = GatewayConfig {
        proxies: vec![desired_proxy],
        upstreams: vec![upstream("unrelated", "beta")],
        ..Default::default()
    };
    let actuals = BTreeMap::from([
        (
            "alpha".to_string(),
            GatewayConfig {
                proxies: vec![spec_proxy],
                ..Default::default()
            },
        ),
        ("beta".to_string(), GatewayConfig::default()),
    ]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);

    let result = apply_api(
        &desired,
        &client,
        &["alpha".to_string(), "beta".to_string()],
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&no_extras(&actuals)),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("the conflict rides on the result as a per-namespace error");

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].starts_with("[alpha]") && result.errors[0].contains("API-spec-owned"),
        "{:?}",
        result.errors
    );
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.fully_replaced_namespaces, vec!["beta"]);
    let requests = requests.lock().unwrap();
    let restores: Vec<&String> = requests
        .iter()
        .filter(|request| request.contains("POST /restore"))
        .collect();
    assert_eq!(restores.len(), 1, "{restores:?}");
    assert!(restores[0].contains("x-ferrum-namespace: beta"));
    drop(requests);

    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn three_xx_batch_response_never_records_an_applied_operation() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("POST /batch".into(), 304, "{}".into(), vec![]),
    ]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["team-alpha"]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("nonfatal namespace error is aggregated");

    assert_eq!(result.created, 0);
    assert!(result.applied_incremental.is_empty());
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(
        result
            .fatal_error
            .as_deref()
            .is_some_and(|error| error.contains("304")),
        "{:?}",
        result.fatal_error
    );
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.contains("POST /batch"))
            .count(),
        1
    );
}

#[tokio::test]
async fn bare_restore_403_is_refined_to_a_run_stopping_read_only_error() {
    let read_only_health = r#"{"status":"ok","mode":"file","admin_writes_enabled":false}"#;
    let (url, requests) = spawn_recording_gateway(vec![
        (
            "POST /restore?confirm=true".into(),
            403,
            r#"{"error":"forbidden"}"#.into(),
            vec![],
        ),
        ("GET /health".into(), 200, read_only_health.into(), vec![]),
    ]);
    let client = stub_client(url);

    let error = client
        .post_restore(
            &GatewayConfig::default(),
            "team-a",
            &super::conditional_fixtures::planned_extras(
                &GatewayConfig::default(),
                "team-a",
                Default::default(),
            ),
            false,
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{error:?}"
    );
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("POST /restore"))
            .count(),
        1,
        "restore must not be replayed"
    );
}

#[tokio::test]
async fn a_read_only_plane_stops_the_run_but_keeps_earlier_namespaces_recorded() {
    // The whole point of F1/F2: namespace ferrum applied cleanly, team-b hit a
    // read-only admin plane. Returning Err here threw away ferrum's applied
    // ops, so cmd_apply persisted nothing and the next run re-derived those
    // resources as unmanaged. The ops survive; the error rides on the result.
    let url = spawn_stub_gateway(vec![
        ("GET /health", 200, HEALTHY),
        // Force the per-resource path so the read-only 403 comes from a
        // single-resource create, the way it does mid-namespace.
        ("POST /batch", 501, "{}"),
        (
            "x-ferrum-namespace: team-b",
            403,
            r#"{"error":"Admin API is in read-only mode"}"#,
        ),
        ("POST /upstreams", 201, "{}"),
    ]);
    let client = stub_client(url);

    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum"), upstream("u2", "team-b")],
        ..Default::default()
    };

    let planned_actuals = empty_actuals(&["ferrum", "team-b"]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a fatal stop is reported on the result, not as Err");

    assert_eq!(result.created, 1);
    assert_eq!(
        result
            .applied_incremental
            .iter()
            .map(|op| op.id.as_str())
            .collect::<Vec<_>>(),
        vec!["u1"],
        "the namespace that succeeded must still be recordable in state"
    );
    let fatal = result.fatal_error.clone().expect("read-only is fatal");
    assert!(fatal.contains("[team-b]"), "{fatal}");
    assert!(fatal.contains("read-only"), "{fatal}");

    // ...and it is still a failed run.
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn a_read_only_plane_at_the_first_namespace_stops_immediately() {
    // Nothing landed, but the run must still stop rather than collecting the
    // same 403 once per remaining namespace.
    let url = spawn_stub_gateway(vec![
        ("GET /health", 200, HEALTHY),
        ("POST /batch", 501, "{}"),
        (
            "POST /upstreams",
            403,
            r#"{"error":"Admin API is in read-only mode"}"#,
        ),
    ]);
    let client = stub_client(url);

    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum"), upstream("u2", "team-b")],
        ..Default::default()
    };

    let planned_actuals = empty_actuals(&["ferrum", "team-b"]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("reported on the result");

    assert_eq!(result.created, 0);
    let fatal = result.fatal_error.expect("read-only is fatal");
    assert!(fatal.contains("[ferrum]"), "stopped at the first: {fatal}");
}

#[tokio::test]
async fn a_read_only_preflight_fails_before_any_mutation() {
    // Unchanged behaviour: the up-front GET /health verdict is a hard Err,
    // because nothing has been applied and there is no partial state to save.
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        200,
        r#"{"status":"degraded","mode":"database","admin_writes_enabled":false}"#,
    )]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum"]);
    let err = apply_api(
        &GatewayConfig::default(),
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)));
}

#[tokio::test]
async fn an_explicit_write_refusal_in_a_not_ready_health_document_still_fails_the_preflight() {
    // Edge answers /health with HTTP 503 while draining, in the same document.
    // Its explicit `admin_writes_enabled: false` is still the run-stopping
    // verdict, not a "preflight failed; continuing" warning.
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        503,
        super::http_client_tests::edge_detailed_health("draining", "database", false),
    )]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum"]);
    let err = apply_api(
        &GatewayConfig::default(),
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("status=draining"), "{err}");
}

#[tokio::test]
async fn a_not_ready_gateway_that_accepts_writes_keeps_the_preflight_advisory() {
    // Starting, writes enabled: the preflight warns (the warning itself is
    // pinned by `the_preflight_warns_that_a_writable_gateway_is_not_ready`)
    // and the apply goes on to write; the gateway enforces its own mutation
    // controls.
    let url = spawn_stub_gateway(vec![
        (
            "GET /health",
            503,
            super::http_client_tests::edge_detailed_health("starting", "database", true),
        ),
        // Force the per-resource path so the create is one observable POST.
        ("POST /batch", 501, "{}"),
        ("POST /upstreams", 201, "{}"),
    ]);
    let client = stub_client(url);

    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "ferrum")],
        ..Default::default()
    };
    let planned_actuals = empty_actuals(&["ferrum"]);
    let result = apply_api(
        &desired,
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("an advisory preflight does not stop the run");
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.created, 1, "the write after the preflight happened");
    assert_eq!(
        result
            .applied_incremental
            .iter()
            .map(|op| op.id.as_str())
            .collect::<Vec<_>>(),
        vec!["u1"]
    );
}

#[tokio::test]
async fn a_read_only_mode_in_a_not_ready_health_document_fails_the_preflight() {
    // The mode gate alone: `admin_writes_enabled` is left `true` so only the
    // `dp` mode can refuse.
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        503,
        super::http_client_tests::edge_detailed_health("starting", "dp", true),
    )]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum"]);
    let err = apply_api(
        &GatewayConfig::default(),
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("`dp` mode"), "{err}");
}

#[tokio::test]
async fn a_not_ready_write_refusal_survives_retries_that_cannot_connect() {
    // With the default-style retry budget, a draining gateway that answers
    // once and then closes its listener still stops the run: the recognized
    // document is the answer, not a transient failure to retry past.
    // The second, ready and writable answer would let the run through if it
    // were ever requested.
    let (url, served) = super::http_client_tests::spawn_scripted_health(vec![
        (
            503,
            "application/json",
            super::http_client_tests::edge_detailed_health("draining", "database", false)
                .as_bytes(),
        ),
        (
            200,
            "application/json",
            br#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true}"#,
        ),
    ]);
    let client = stub_client_with_retries(url, 3);

    let planned_actuals = empty_actuals(&["ferrum"]);
    let err = apply_api(
        &GatewayConfig::default(),
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
    assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_read_only_refusal_on_health_fails_the_preflight() {
    // The admin API's explicit read-only 403 on GET /health stops the run
    // before credential handling, as it did before /health learned 503.
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        403,
        r#"{"error":"Admin API is in read-only mode"}"#,
    )]);
    let client = stub_client(url);

    let planned_actuals = empty_actuals(&["ferrum"]);
    let err = apply_api(
        &GatewayConfig::default(),
        &client,
        &["ferrum".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
}

// --- Shared-mode adoption of already-matching rows (issue #129) ---------------

use gitforgeops::apply::{adoption_candidates, adoption_summary_line, AdoptionCandidate};
use gitforgeops::config::schema::Consumer;
use gitforgeops::state::StateFile;
use std::collections::{BTreeSet, HashSet};

fn consumer(id: &str, namespace: &str) -> Consumer {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "username": id,
        "namespace": namespace,
    }))
    .expect("consumer fixture")
}

/// `apply_api` reads timestamps back through serde, so fixtures shared between
/// the desired document and the stubbed backup have to be byte-identical.
fn backup_body(config: &GatewayConfig) -> String {
    serde_json::to_string(config).expect("backup body")
}

/// Serve every row of `config` on `GET /<kind>/{id}` with a strong `ETag`: the
/// read incremental apply makes before each conditional overwrite.
fn tagged_rows(config: &GatewayConfig) -> Vec<RecordingRoute> {
    let document = serde_json::to_value(config).expect("live rows");
    let mut routes = Vec::new();
    for (section, path) in [
        ("proxies", "/proxies"),
        ("consumers", "/consumers"),
        ("upstreams", "/upstreams"),
        ("plugin_configs", "/plugins/config"),
    ] {
        for row in document[section].as_array().into_iter().flatten() {
            let id = row["id"].as_str().expect("row id");
            let etag = format!("\"{section}-{id}\"");
            routes.push((
                format!(
                    "GET {path}/{id}{} ",
                    if section == "consumers" {
                        "/verification"
                    } else {
                        ""
                    }
                ),
                200,
                row.to_string(),
                vec![
                    ("ETag".to_string(), etag),
                    ("Cache-Control".to_string(), "no-store".to_string()),
                ],
            ));
        }
    }
    routes
}

/// [`tagged_rows`] for every namespace's live view.
fn tagged_actuals(actuals: &BTreeMap<String, GatewayConfig>) -> Vec<RecordingRoute> {
    actuals.values().flat_map(tagged_rows).collect()
}

fn scoped_plugin_desired() -> GatewayConfig {
    let mut desired = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        plugin_configs: vec![plugin_config("pc1", "team-alpha", "p1", None)],
        ..Default::default()
    };
    gitforgeops::config::assembler::normalize_proxy_plugin_associations(&mut desired);
    desired
}

fn mutation_lines(requests: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| !request.starts_with("GET "))
        .map(|request| request.lines().next().unwrap().to_string())
        .collect()
}

#[test]
fn adoption_and_pending_recovery_ignore_only_association_order() {
    let mut desired = scoped_plugin_desired();
    desired
        .plugin_configs
        .push(plugin_config("pc2", "team-alpha", "p1", None));
    gitforgeops::config::assembler::normalize_proxy_plugin_associations(&mut desired);
    let mut live = desired.clone();
    live.proxies[0].plugins.reverse();
    let key = state_key("team-alpha", "Proxy", "p1");
    let pending = BTreeSet::from([key]);
    assert_eq!(
        pending_create_assertion_diffs(&desired, &live, &pending, "team-alpha")
            .unwrap()
            .len(),
        1
    );
    let candidates =
        adoption_candidates(&desired, &live, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert!(candidates.iter().any(|candidate| candidate.kind == "Proxy"));
    live.proxies[0].plugins.pop();
    assert!(
        pending_create_assertion_diffs(&desired, &live, &pending, "team-alpha")
            .unwrap()
            .is_empty()
    );
    assert!(
        adoption_candidates(&desired, &live, &BTreeSet::new(), &BTreeSet::new())
            .unwrap()
            .iter()
            .all(|candidate| candidate.kind != "Proxy")
    );
}

#[tokio::test]
async fn new_scoped_plugin_precedes_existing_proxy_and_skips_only_a_confirmed_noop() {
    for (auto_attached, route_changed) in [(true, false), (true, true), (false, false)] {
        let mut desired = scoped_plugin_desired();
        let mut actual = desired.clone();
        actual.plugin_configs.clear();
        actual.proxies[0].plugins.clear();
        let mut after_plugin = actual.clone();
        after_plugin.plugin_configs = desired.plugin_configs.clone();
        if auto_attached {
            after_plugin.proxies[0].plugins = desired.proxies[0].plugins.clone();
        }
        if route_changed {
            desired.proxies[0].backend_port = 9090;
        }
        // The proxy is read after the plugin write, as the gateway left it.
        let mut routes = vec![("GET /health".into(), 200, HEALTHY.into(), vec![])];
        routes.extend(tagged_rows(&after_plugin));
        let (url, requests) = spawn_recording_gateway(routes);
        let key = state_key("team-alpha", "Proxy", "p1");
        let managed = HashSet::from([key.clone()]);
        let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
        let result = apply_api(
            &desired,
            &stub_client(url),
            &["team-alpha".into()],
            OwnershipScope::Shared {
                previously_managed: &managed,
            },
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions {
                managed_ledger: BTreeSet::from([key]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert!(result.fatal_error.is_none());
        assert_eq!(result.created, 1);
        let needs_put = !auto_attached || route_changed;
        assert_eq!(result.updated, usize::from(needs_put));
        let mut expected = vec!["POST /plugins/config HTTP/1.1"];
        if needs_put {
            expected.push("PUT /proxies/p1 HTTP/1.1");
        }
        assert_eq!(mutation_lines(&requests), expected);
        let requests = requests.lock().unwrap();
        let plugin_write = requests
            .iter()
            .position(|r| r.starts_with("POST /plugins/config"))
            .unwrap();
        let proxy_read = requests
            .iter()
            .position(|r| r.starts_with("GET /proxies/p1 "))
            .unwrap();
        assert!(plugin_write < proxy_read);
        assert!(requests.iter().all(|r| !r.starts_with("GET /backup")));
        let drift = gitforgeops::diff::compute_diff(&desired, &after_plugin).unwrap();
        assert_eq!(drift.is_empty(), !needs_put);
    }
}

#[tokio::test]
async fn plugin_updates_precede_proxy_updates_and_deletions_reverse_the_dependency() {
    let desired = scoped_plugin_desired();
    for delete_proxy in [false, true] {
        let mut detached = desired.clone();
        detached.plugin_configs.clear();
        detached.proxies[0].plugins.clear();
        if delete_proxy {
            detached.proxies.clear();
        }
        let (url, requests) = spawn_recording_gateway(tagged_rows(&desired));
        let planned_actuals = BTreeMap::from([("team-alpha".into(), desired.clone())]);
        let result = apply_api(
            &detached,
            &stub_client(url),
            &["team-alpha".into()],
            OwnershipScope::Exclusive,
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert!(result.errors.is_empty());
        assert_eq!(
            mutation_lines(&requests),
            vec![
                if delete_proxy {
                    "DELETE /proxies/p1?cleanup_orphaned_upstream=false HTTP/1.1"
                } else {
                    "PUT /proxies/p1 HTTP/1.1"
                },
                "DELETE /plugins/config/pc1?expected_proxy_ids=p1 HTTP/1.1",
            ]
        );
    }

    let mut actual = desired.clone();
    actual.plugin_configs[0].enabled = false;
    actual.proxies[0].backend_port = 9090;
    let (url, requests) = spawn_recording_gateway(tagged_rows(&actual));
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.errors.is_empty());
    assert_eq!(
        mutation_lines(&requests),
        vec![
            "PUT /plugins/config/pc1?expected_proxy_ids=p1 HTTP/1.1",
            "PUT /proxies/p1 HTTP/1.1"
        ]
    );
}

#[tokio::test]
async fn failed_plugin_write_blocks_its_proxy_and_defers_pruning() {
    let desired = scoped_plugin_desired();
    let mut actual = desired.clone();
    actual.plugin_configs.clear();
    actual.proxies[0].plugins.clear();
    actual.proxies.push(proxy("old", "team-alpha", None));
    let (url, requests) = spawn_recording_gateway(vec![(
        "POST /plugins/config".into(),
        400,
        r#"{"error":"invalid config"}"#.into(),
        vec![],
    )]);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        mutation_lines(&requests),
        vec!["POST /plugins/config HTTP/1.1"]
    );
    assert_eq!(result.errors.len(), 2);
    assert!(
        result.errors[1].contains("Proxy p1 update")
            && result.errors[1].contains("referenced PluginConfig pc1 failed to write"),
        "{:?}",
        result.errors
    );
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.applied_incremental.is_empty());
    assert!(result.into_result().is_err());
}

/// Issue #337: in a mixed namespace a failed plugin write referenced by one
/// new proxy withholds only that proxy's create group. An unrelated new
/// proxy/scoped-plugin cycle still gets its transactional `POST /batch`.
#[tokio::test]
async fn failed_plugin_withholds_only_its_own_cyclic_create_group() {
    let mut group = plugin_config("g1", "team-alpha", "unused", None);
    group.scope = gitforgeops::config::schema::PluginScope::ProxyGroup;
    group.proxy_id = None;
    let mut proxy_a = proxy("pA", "team-alpha", None);
    let mut proxy_b = proxy("pB", "team-alpha", None);
    for (proxy, ids) in [
        (&mut proxy_a, &["g1", "sA"][..]),
        (&mut proxy_b, &["sB"][..]),
    ] {
        proxy.plugins = ids
            .iter()
            .map(|id| gitforgeops::config::schema::PluginAssociation {
                plugin_config_id: (*id).into(),
            })
            .collect();
    }
    let existing = proxy("p0", "team-alpha", None);
    let mut modified = existing.clone();
    modified.backend_port = 9090; // Modify => the namespace is not pure-add.
    let desired = GatewayConfig {
        proxies: vec![modified, proxy_a, proxy_b],
        plugin_configs: vec![
            group,
            plugin_config("sA", "team-alpha", "pA", None),
            plugin_config("sB", "team-alpha", "pB", None),
        ],
        ..Default::default()
    };
    let actual = GatewayConfig {
        proxies: vec![existing],
        upstreams: vec![upstream("stale", "team-alpha")],
        ..Default::default()
    };
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /batch".into(),
            201,
            r#"{"created":{"proxies":1,"consumers":0,"plugin_configs":1,"upstreams":0}}"#.into(),
            vec![],
        ),
        (
            r#""id":"g1""#.into(),
            400,
            r#"{"error":"invalid g1"}"#.into(),
            vec![],
        ),
    ];
    routes.extend(tagged_rows(&actual));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(
        mutation_lines(&requests),
        vec![
            "POST /plugins/config HTTP/1.1",
            "POST /batch HTTP/1.1",
            "PUT /proxies/p0 HTTP/1.1",
        ]
    );
    let batch_body: serde_json::Value = {
        let requests = requests.lock().unwrap();
        let batch = requests
            .iter()
            .find(|r| r.starts_with("POST /batch"))
            .unwrap();
        serde_json::from_str(batch.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let ids = |section: &str| -> Vec<String> {
        batch_body[section]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids("proxies"), vec!["pB"]);
    assert_eq!(ids("plugin_configs"), vec!["sB"]);

    let applied: Vec<_> = result
        .applied_incremental
        .iter()
        .map(|op| format!("{} {}", op.kind, op.id))
        .collect();
    assert_eq!(
        applied,
        vec!["Proxy pB", "PluginConfig sB", "Proxy p0"],
        "{:?}",
        result.errors
    );
    assert_eq!(result.created, 2);
    assert_eq!(result.updated, 1);
    assert_eq!(result.errors.len(), 2, "{:?}", result.errors);
    assert!(
        result.errors[0].starts_with("[team-alpha] PluginConfig g1 create"),
        "{:?}",
        result.errors
    );
    let blocked = &result.errors[1];
    assert!(blocked.contains("Proxy pA create"), "{blocked}");
    assert!(
        blocked.contains("referenced PluginConfig g1 failed to write"),
        "{blocked}"
    );
    assert!(blocked.contains("sA"), "{blocked}");
    assert!(!blocked.contains("pB"), "{blocked}");
    // The failed write still defers this namespace's prune.
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.into_result().is_err());
}

fn guard_plugin(
    id: &str,
    plugin_name: &str,
    scope: gitforgeops::config::schema::PluginScope,
) -> gitforgeops::config::schema::PluginConfig {
    let mut plugin = plugin_config(id, "team-alpha", "unused", None);
    plugin.plugin_name = plugin_name.to_string();
    plugin.scope = scope;
    plugin.proxy_id = None;
    plugin
}

fn listing(mut proxy: Proxy, plugin_ids: &[&str]) -> Proxy {
    proxy.plugins = plugin_ids
        .iter()
        .map(|id| gitforgeops::config::schema::PluginAssociation {
            plugin_config_id: (*id).to_string(),
        })
        .collect();
    proxy
}

fn on_port(mut proxy: Proxy, port: u16) -> Proxy {
    proxy.backend_port = port;
    proxy
}

/// Apply `desired` over `actual` in namespace `team-alpha`; `routes` take
/// precedence over the tagged single-row reads of `actual`.
async fn apply_over(
    desired: &GatewayConfig,
    actual: GatewayConfig,
    mut routes: Vec<RecordingRoute>,
) -> (ApplyResult, Vec<String>) {
    routes.push(("GET /health".into(), 200, HEALTHY.into(), vec![]));
    routes.extend(tagged_rows(&actual));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    let lines = mutation_lines(&requests);
    (result, lines)
}

fn refused(needle: &str) -> RecordingRoute {
    (
        needle.into(),
        400,
        r#"{"error":"invalid config"}"#.into(),
        vec![],
    )
}

/// No proxy lists a `global` config, so the dependency has to be found by
/// scope: neither a new nor an updated route goes out without it.
#[tokio::test]
async fn failed_global_guard_withholds_the_proxies_it_covers() {
    use gitforgeops::config::schema::PluginScope;

    let existing = proxy("p0", "team-alpha", None);
    let own = guard_plugin("own", "key_auth", PluginScope::ProxyGroup);
    let covered_by_own = listing(proxy("p2", "team-alpha", None), &["own"]);
    let actual = GatewayConfig {
        proxies: vec![existing.clone(), covered_by_own.clone()],
        plugin_configs: vec![own.clone()],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![
            on_port(existing, 9090),
            proxy("p1", "team-alpha", None),
            // Its own instance displaces the global one, so it goes ahead.
            on_port(covered_by_own, 9090),
        ],
        plugin_configs: vec![guard_plugin("g", "key_auth", PluginScope::Global), own],
        ..Default::default()
    };
    let (result, writes) =
        apply_over(&desired, actual, vec![refused("POST /plugins/config")]).await;
    assert_eq!(
        writes,
        vec!["POST /plugins/config HTTP/1.1", "PUT /proxies/p2 HTTP/1.1"]
    );
    assert_eq!(result.errors.len(), 3, "{:?}", result.errors);
    for (error, write) in result.errors[1..]
        .iter()
        .zip(["Proxy p0 update", "Proxy p1 create"])
    {
        assert!(
            error.contains(write)
                && error.contains("global PluginConfig g, which guards it, failed to write"),
            "{error}"
        );
    }
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn failed_global_guard_withholds_new_proxies_when_a_batch_is_replayed() {
    use gitforgeops::config::schema::PluginScope;

    let desired = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        plugin_configs: vec![guard_plugin("g", "key_auth", PluginScope::Global)],
        ..Default::default()
    };
    let (result, writes) = apply_over(
        &desired,
        GatewayConfig::default(),
        vec![refused("POST /batch"), refused("POST /plugins/config")],
    )
    .await;
    assert_eq!(
        writes,
        vec!["POST /batch HTTP/1.1", "POST /plugins/config HTTP/1.1"]
    );
    assert_eq!(result.created, 0);
    assert_eq!(result.errors.len(), 2, "{:?}", result.errors);
    assert!(
        result.errors[1].contains("Proxy p1 create")
            && result.errors[1].contains("global PluginConfig g"),
        "{:?}",
        result.errors
    );
}

/// The namespace needs two requests. The one with the global config did not
/// commit, so the one with the proxy is not sent.
#[tokio::test]
async fn uncommitted_batch_chunk_with_a_global_guard_withholds_later_chunks() {
    use gitforgeops::config::schema::PluginScope;

    let padding = "x".repeat(700_000);
    let mut global = guard_plugin("z-guard", "key_auth", PluginScope::Global);
    global.config = serde_json::json!({ "padding": padding });
    let mut new_proxy = proxy("p1", "team-alpha", None);
    new_proxy.name = Some(padding);
    // A scoped config whose id sorts first must not pull its proxy's chunk
    // ahead of the global config.
    let new_proxy = listing(new_proxy, &["a-scoped"]);
    let desired = GatewayConfig {
        proxies: vec![new_proxy],
        plugin_configs: vec![global, plugin_config("a-scoped", "team-alpha", "p1", None)],
        ..Default::default()
    };
    let (result, writes) = apply_over(
        &desired,
        GatewayConfig::default(),
        vec![
            (
                "GET /backup".into(),
                200,
                serde_json::to_string(&GatewayConfig::default()).unwrap(),
                vec![],
            ),
            (
                "POST /batch".into(),
                502,
                r#"{"error":"bad gateway"}"#.into(),
                vec![],
            ),
        ],
    )
    .await;
    assert_eq!(writes, vec!["POST /batch HTTP/1.1"], "{:?}", result.errors);
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.errors.len(), 2, "{:?}", result.errors);
    assert!(result.errors[0].contains("did not commit"));
    assert!(
        result.errors[1].contains("Proxy p1 create")
            && result.errors[1].contains("global PluginConfig z-guard")
            && result.errors[1].contains("a-scoped"),
        "{:?}",
        result.errors
    );
}

#[tokio::test]
async fn failed_global_telemetry_does_not_withhold_proxies() {
    use gitforgeops::config::schema::PluginScope;

    let existing = proxy("p0", "team-alpha", None);
    let desired = GatewayConfig {
        proxies: vec![on_port(existing.clone(), 9090)],
        plugin_configs: vec![guard_plugin("log", "stdout_logging", PluginScope::Global)],
        ..Default::default()
    };
    let actual = GatewayConfig {
        proxies: vec![existing],
        ..Default::default()
    };
    let (result, writes) =
        apply_over(&desired, actual, vec![refused("POST /plugins/config")]).await;
    assert_eq!(
        writes,
        vec!["POST /plugins/config HTTP/1.1", "PUT /proxies/p0 HTTP/1.1"]
    );
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
}

/// `global` to `proxy_group` under the same id takes the plugin off every
/// proxy until each proxy write attaches it again.
#[tokio::test]
async fn in_place_narrowing_of_a_global_guard_is_refused_before_any_write() {
    use gitforgeops::apply::unprotected_transitions;
    use gitforgeops::config::schema::PluginScope;

    let route = proxy("p1", "team-alpha", None);
    let actual = GatewayConfig {
        proxies: vec![route.clone()],
        plugin_configs: vec![guard_plugin("auth", "key_auth", PluginScope::Global)],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![listing(route, &["auth"])],
        plugin_configs: vec![guard_plugin("auth", "key_auth", PluginScope::ProxyGroup)],
        ..Default::default()
    };
    let diffs = gitforgeops::diff::compute_diff(&desired, &actual).unwrap();
    for (strategy, blocked) in [
        (ApplyStrategy::Incremental, true),
        (ApplyStrategy::FullReplace, false),
    ] {
        let preview = unprotected_transitions(
            &strategy,
            [("team-alpha", &desired, &actual)],
            &diffs,
            &Default::default(),
        );
        assert_eq!(preview.contains_key("team-alpha"), blocked, "{preview:?}");
    }

    let (result, writes) = apply_over(&desired, actual, vec![]).await;
    assert!(writes.is_empty(), "{writes:?}");
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    for expected in ["`auth`", "`p1`", "new PluginConfig id", "full_replace"] {
        assert!(result.errors[0].contains(expected), "{:?}", result.errors);
    }
}

/// The replacement the refusal above asks for: attach first, delete last, and
/// keep the old config when attaching fails.
#[tokio::test]
async fn guard_replacement_under_a_new_id_attaches_before_it_deletes() {
    use gitforgeops::config::schema::PluginScope;

    let route = proxy("p1", "team-alpha", None);
    let actual = GatewayConfig {
        proxies: vec![route.clone()],
        plugin_configs: vec![guard_plugin("auth", "key_auth", PluginScope::Global)],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![listing(route, &["auth-group"])],
        plugin_configs: vec![guard_plugin(
            "auth-group",
            "key_auth",
            PluginScope::ProxyGroup,
        )],
        ..Default::default()
    };
    let (result, writes) = apply_over(&desired, actual.clone(), vec![]).await;
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(writes.len(), 3, "{writes:?}");
    assert_eq!(writes[0], "POST /plugins/config HTTP/1.1");
    assert_eq!(writes[1], "PUT /proxies/p1 HTTP/1.1");
    assert!(writes[2].starts_with("DELETE /plugins/config/auth"));

    let (result, writes) = apply_over(&desired, actual, vec![refused("PUT /proxies/p1")]).await;
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(result.deletes_deferred, 1);
}

/// Disabling one global guard while adding another is safe only when the new
/// one landed, whatever their ids.
#[tokio::test]
async fn global_guard_is_not_disabled_when_its_replacement_failed() {
    use gitforgeops::config::schema::PluginScope;

    let route = proxy("p1", "team-alpha", None);
    let old = guard_plugin("a-old", "key_auth", PluginScope::Global);
    let mut disabled = old.clone();
    disabled.enabled = false;
    let actual = GatewayConfig {
        proxies: vec![route.clone()],
        plugin_configs: vec![old],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![route],
        plugin_configs: vec![
            disabled,
            guard_plugin("b-new", "key_auth", PluginScope::Global),
        ],
        ..Default::default()
    };
    let (result, writes) = apply_over(&desired, actual.clone(), vec![]).await;
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(writes[0], "POST /plugins/config HTTP/1.1");
    assert!(writes[1].starts_with("PUT /plugins/config/a-old"));

    let (result, writes) =
        apply_over(&desired, actual, vec![refused("POST /plugins/config")]).await;
    assert_eq!(writes, vec!["POST /plugins/config HTTP/1.1"]);
    assert_eq!(result.errors.len(), 2, "{:?}", result.errors);
    assert!(
        result.errors[1].contains("PluginConfig a-old update")
            && result.errors[1].contains("not sent")
            && result.errors[1].contains("`p1`"),
        "{:?}",
        result.errors
    );
}

#[tokio::test]
async fn global_guard_stays_while_a_proxy_it_covers_could_not_be_deleted() {
    use gitforgeops::config::schema::PluginScope;

    let actual = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        plugin_configs: vec![guard_plugin("auth", "key_auth", PluginScope::Global)],
        ..Default::default()
    };
    let (result, writes) = apply_over(
        &GatewayConfig::default(),
        actual,
        vec![(
            "DELETE /proxies/p1".into(),
            409,
            r#"{"error":"cannot delete proxy"}"#.into(),
            vec![],
        )],
    )
    .await;
    assert_eq!(
        writes,
        vec!["DELETE /proxies/p1?cleanup_orphaned_upstream=false HTTP/1.1"]
    );
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert_eq!(result.deletes_deferred, 1);
}

#[tokio::test]
async fn failed_proxy_delete_retains_its_plugin_and_ledger() {
    let mut routes = vec![(
        "DELETE /proxies/p1".into(),
        409,
        r#"{"error":"cannot delete proxy"}"#.into(),
        vec![],
    )];
    routes.extend(tagged_rows(&scoped_plugin_desired()));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), scoped_plugin_desired())]);
    let result = apply_api(
        &GatewayConfig::default(),
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        mutation_lines(&requests),
        vec!["DELETE /proxies/p1?cleanup_orphaned_upstream=false HTTP/1.1"]
    );
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.applied_incremental.is_empty());
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn delete_404_acknowledgements_gate_plugin_pruning_ledger_and_completion() {
    const SECRET: &str = "delete-response-private-fixture";

    let cases = [
        (String::new(), true),
        (r#"{"error":"not found"}"#.to_string(), true),
        (r#"{"error":"Proxy not found"}"#.to_string(), true),
        (
            format!(r#"{{"applied":false,"applied":false,"error":"{SECRET}"}}"#),
            false,
        ),
        (
            format!(r#"{{"applied":false,"applied":true,"error":"{SECRET}"}}"#),
            false,
        ),
        (
            serde_json::json!({"error": "not found", "reason": {"private": SECRET}}).to_string(),
            false,
        ),
        (
            serde_json::json!({"applied": null, "error": SECRET}).to_string(),
            false,
        ),
        (format!(r#"{{"error":"{SECRET}""#), false),
        (
            serde_json::json!({"applied": false, "reason": SECRET, "error": SECRET}).to_string(),
            false,
        ),
    ];
    for (case, (body, acknowledged)) in cases.into_iter().enumerate() {
        for shared in [false, true] {
            let context = format!("shared={shared} case={case}");
            let actual = scoped_plugin_desired();
            let original_ops = [
                gitforgeops::apply::AppliedOp {
                    kind: "Proxy".to_string(),
                    namespace: "team-alpha".to_string(),
                    id: "p1".to_string(),
                    action: DiffAction::Add,
                },
                gitforgeops::apply::AppliedOp {
                    kind: "PluginConfig".to_string(),
                    namespace: "team-alpha".to_string(),
                    id: "pc1".to_string(),
                    action: DiffAction::Add,
                },
            ];
            let mut state = ledger_of(&original_ops, &actual);
            state.last_applied_at = Some("2026-10-03T00:00:00Z".to_string());
            state.last_applied_commit = Some("prior-complete-commit".to_string());
            let original_ledger = serde_json::to_value(&state.resources).unwrap();
            let original_stamp = (
                state.last_applied_at.clone(),
                state.last_applied_commit.clone(),
            );
            let managed = state.previously_managed_keys();
            let ownership = if shared {
                OwnershipScope::Shared {
                    previously_managed: &managed,
                }
            } else {
                OwnershipScope::Exclusive
            };
            let mut routes = vec![
                ("GET /health".into(), 200, HEALTHY.into(), vec![]),
                ("DELETE /proxies/p1".into(), 404, body.clone(), vec![]),
                (
                    "DELETE /plugins/config/pc1".into(),
                    204,
                    String::new(),
                    vec![],
                ),
            ];
            routes.extend(tagged_rows(&actual));
            let (url, requests) = spawn_recording_gateway(routes);
            let actuals = BTreeMap::from([("team-alpha".to_string(), actual)]);
            let desired = GatewayConfig::default();
            let result = apply_api(
                &desired,
                &stub_client_with_retries(url, 3),
                &["team-alpha".to_string()],
                ownership,
                Some(&actuals),
                Some(&no_extras(&actuals)),
                &ApplyOptions::default(),
            )
            .await
            .unwrap();
            let mut expected = vec!["DELETE /proxies/p1?cleanup_orphaned_upstream=false HTTP/1.1"];
            if acknowledged {
                expected.push("DELETE /plugins/config/pc1?expected_proxy_ids=p1 HTTP/1.1");
            }
            assert_eq!(mutation_lines(&requests), expected, "{context}");
            assert_eq!(
                result.deleted,
                if acknowledged { 2 } else { 0 },
                "{context}"
            );
            assert_eq!(
                result.deletes_missing,
                usize::from(acknowledged),
                "{context}"
            );
            assert_eq!(
                result.applied_incremental.len(),
                result.deleted,
                "{context}"
            );
            assert!(result.adopted.is_empty(), "{context}");
            assert!(!format!("{:?} {:?}", result.errors, result.fatal_error).contains(SECRET));
            assert_eq!(result.fatal_error.is_none(), acknowledged, "{context}");
            let seen = requests.lock().unwrap();
            let deletion = seen
                .iter()
                .find(|request| request.starts_with("DELETE /proxies/p1"))
                .unwrap();
            assert!(deletion.contains("if-match: \"proxies-p1\"\r\n"));
            assert!(deletion.contains("x-ferrum-namespace: team-alpha\r\n"));
            drop(seen);
            record_prune_result(&mut state, &result, &desired);
            let succeeded = result.into_result().is_ok();
            assert_eq!(succeeded, acknowledged, "{context}");
            state.stamp_last_applied_if_clean(succeeded);
            if acknowledged {
                assert!(state.resources.is_empty(), "{context}");
                assert_ne!(state.last_applied_at, original_stamp.0, "{context}");
            } else {
                assert_eq!(
                    serde_json::to_value(&state.resources).unwrap(),
                    original_ledger,
                    "{context}"
                );
                assert_eq!(
                    (state.last_applied_at, state.last_applied_commit),
                    original_stamp,
                    "{context}"
                );
            }
        }
    }
}

#[tokio::test]
async fn post_plugin_confirmation_preserves_ownership_assertions_and_rejects_untrusted_views() {
    for confirmation in [
        "unowned",
        "pending",
        "cached",
        "spec-owned",
        "foreign",
        "failed",
    ] {
        let desired = scoped_plugin_desired();
        let mut actual = desired.clone();
        actual.plugin_configs.clear();
        actual.proxies[0].plugins.clear();
        actual.proxies.push(proxy("old", "team-alpha", None));
        let mut live = desired.clone();
        if confirmation == "spec-owned" {
            live.proxies[0].api_spec_id = Some("external-spec".into());
        } else if confirmation == "foreign" {
            live.proxies[0].namespace = "team-b".into();
        }
        // The proxy is read after the plugin write, as the gateway left it.
        let mut headers = vec![("ETag".into(), "\"p1-after-plugins\"".into())];
        if confirmation == "cached" {
            headers.push(("X-Data-Source".into(), "cached".into()));
        }
        let mut routes = vec![(
            "GET /proxies/p1 ".into(),
            if confirmation == "failed" { 503 } else { 200 },
            serde_json::to_string(&live.proxies[0]).unwrap(),
            headers,
        )];
        routes.extend(tagged_rows(&actual));
        let (url, requests) = spawn_recording_gateway(routes);
        let key = state_key("team-alpha", "Proxy", "p1");
        let old = state_key("team-alpha", "Proxy", "old");
        let managed = HashSet::from([old.clone()]);
        let mut options = ApplyOptions {
            managed_ledger: BTreeSet::from([old]),
            ..Default::default()
        };
        if confirmation != "unowned" {
            options.managed_ledger.insert(key.clone());
        }
        if confirmation == "pending" {
            options.pending_create_assertions.insert(key);
        }
        let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
        let result = apply_api(
            &desired,
            &stub_client(url),
            &["team-alpha".into()],
            OwnershipScope::Shared {
                previously_managed: &managed,
            },
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &options,
        )
        .await
        .unwrap();
        let mut expected = vec!["POST /plugins/config HTTP/1.1"];
        if matches!(confirmation, "unowned" | "pending") {
            expected.extend([
                "PUT /proxies/p1 HTTP/1.1",
                "DELETE /proxies/old?cleanup_orphaned_upstream=false HTTP/1.1",
            ]);
            assert!(result.errors.is_empty());
            let requests = requests.lock().unwrap();
            let put = requests
                .iter()
                .find(|r| r.starts_with("PUT /proxies/p1"))
                .unwrap();
            assert!(put.contains("if-match: \"p1-after-plugins\"\r\n"), "{put}");
        } else {
            assert!(!result.errors.is_empty() || result.fatal_error.is_some());
            assert!(result
                .applied_incremental
                .iter()
                .all(|op| op.kind == "PluginConfig"));
            assert!(result.adopted.is_empty());
        }
        assert_eq!(mutation_lines(&requests), expected, "{confirmation}");
    }
}

#[tokio::test]
async fn new_proxy_and_scoped_plugin_stay_atomic_in_pure_add_and_mixed_namespaces() {
    for mixed in [false, true] {
        for batch_status in [200, 400, 413, 501] {
            let desired = scoped_plugin_desired();
            let actual = GatewayConfig {
                proxies: if mixed {
                    vec![proxy("old", "team-alpha", None)]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            let mut routes = vec![(
                "POST /batch".into(),
                batch_status,
                r#"{"created":{"proxies":1,"plugin_configs":1,"consumers":0,"upstreams":0}}"#
                    .into(),
                vec![],
            )];
            routes.extend(tagged_rows(&actual));
            let (url, requests) = spawn_recording_gateway(routes);
            let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
            let result = apply_api(
                &desired,
                &stub_client(url),
                &["team-alpha".into()],
                OwnershipScope::Exclusive,
                Some(&planned_actuals),
                Some(&no_extras(&planned_actuals)),
                &ApplyOptions::default(),
            )
            .await
            .unwrap();
            let success = batch_status == 200;
            let mut expected = vec!["POST /batch HTTP/1.1"];
            if mixed && success {
                expected.push("DELETE /proxies/old?cleanup_orphaned_upstream=false HTTP/1.1");
            }
            assert_eq!(mutation_lines(&requests), expected);
            assert_eq!(result.created, if success { 2 } else { 0 });
            assert_eq!(result.deletes_deferred, usize::from(mixed && !success));
            assert_eq!(result.errors.is_empty(), success);
            let requests = requests.lock().unwrap();
            let batch = requests
                .iter()
                .find(|r| r.starts_with("POST /batch"))
                .unwrap();
            let body: serde_json::Value =
                serde_json::from_str(batch.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["proxies"][0]["plugins"][0]["plugin_config_id"], "pc1");
            assert_eq!(body["plugin_configs"][0]["proxy_id"], "p1");
        }
    }
}

#[tokio::test]
async fn exact_batch_readback_asserts_proxy_ownership_despite_plugin_put_failure() {
    let desired = scoped_plugin_desired();
    let mut routes = vec![
        ("POST /batch".into(), 503, "{}".into(), vec![]),
        ("GET /backup".into(), 200, backup_body(&desired), vec![]),
        ("PUT /plugins/config/pc1".into(), 500, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&desired));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), GatewayConfig::default())]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Shared {
            previously_managed: &HashSet::new(),
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.fatal_error.is_none());
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.created, 1);
    assert_eq!(result.applied_incremental[0].kind, "Proxy");
    assert_eq!(
        mutation_lines(&requests),
        vec![
            "POST /batch HTTP/1.1",
            "PUT /plugins/config/pc1?expected_proxy_ids=p1 HTTP/1.1",
            "PUT /proxies/p1 HTTP/1.1",
        ]
    );
}

#[tokio::test]
async fn post_plugin_reads_adopt_all_unchanged_exclusive_proxies() {
    let mut desired = scoped_plugin_desired();
    desired.proxies.push(proxy("p2", "team-alpha", None));
    desired
        .plugin_configs
        .push(plugin_config("pc2", "team-alpha", "p2", None));
    gitforgeops::config::assembler::normalize_proxy_plugin_associations(&mut desired);
    let mut actual = desired.clone();
    actual.plugin_configs.clear();
    for proxy in &mut actual.proxies {
        proxy.plugins.clear();
    }
    // Each proxy is read once, after both plugin writes, as the gateway left
    // it. No namespace backup is needed.
    let (url, requests) = spawn_recording_gateway(tagged_rows(&desired));
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.errors.is_empty());
    assert_eq!(result.updated, 0);
    assert_eq!(result.created, 2);
    assert_eq!(result.adopted.len(), 2);
    assert!(result.adopted.iter().all(|op| op.kind == "Proxy"));
    assert_eq!(
        mutation_lines(&requests),
        vec![
            "POST /plugins/config HTTP/1.1",
            "POST /plugins/config HTTP/1.1"
        ]
    );
    let requests = requests.lock().unwrap();
    let reads = requests
        .iter()
        .filter(|request| !request.starts_with("GET /health"))
        .filter(|request| request.starts_with("GET "))
        .map(|request| request.lines().next().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        reads,
        vec!["GET /proxies/p1 HTTP/1.1", "GET /proxies/p2 HTTP/1.1"]
    );
}

#[tokio::test]
async fn existing_plugin_retarget_to_new_proxy_fails_closed() {
    let desired = scoped_plugin_desired();
    let mut actual = desired.clone();
    actual.proxies[0].id = "old".into();
    actual.plugin_configs[0].proxy_id = Some("old".into());
    let mut routes = vec![(
        "PUT /plugins/config/pc1".into(),
        400,
        r#"{"error":"target proxy does not exist"}"#.into(),
        vec![],
    )];
    routes.extend(tagged_rows(&actual));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(result.errors.len(), 2);
    assert!(result.errors[0].contains("target proxy does not exist"));
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.applied_incremental.is_empty());
    assert_eq!(
        mutation_lines(&requests),
        vec!["PUT /plugins/config/pc1?expected_proxy_ids=old,p1 HTTP/1.1"]
    );
}

#[tokio::test]
async fn non_proxy_scope_with_stray_target_does_not_enter_batch_only_path() {
    use gitforgeops::config::schema::PluginScope;

    for scope in [PluginScope::Global, PluginScope::ProxyGroup] {
        let mut desired = scoped_plugin_desired();
        desired.plugin_configs[0].scope = scope;
        desired.proxies[0].plugins.clear();
        let diffs = gitforgeops::diff::compute_diff(&desired, &GatewayConfig::default()).unwrap();
        assert!(gitforgeops::apply::incremental_plugin_attach_notice(
            &Default::default(),
            &diffs,
            &desired,
        )
        .is_none());
        // The API-target library does not replace the CLI's schema/security
        // gate. This isolates dependency classification for malformed targets.
        let (url, requests) =
            spawn_recording_gateway(vec![("POST /batch".into(), 501, "{}".into(), vec![])]);
        let planned_actuals = BTreeMap::from([("team-alpha".into(), GatewayConfig::default())]);
        let result = apply_api(
            &desired,
            &stub_client(url),
            &["team-alpha".into()],
            OwnershipScope::Exclusive,
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert!(result.errors.is_empty());
        assert_eq!(
            mutation_lines(&requests),
            vec![
                "POST /batch HTTP/1.1",
                "POST /plugins/config HTTP/1.1",
                "POST /proxies HTTP/1.1",
            ]
        );
    }
}

#[tokio::test]
async fn mixed_cycle_preview_orders_the_same_writes_as_execution_and_explains_fallback() {
    use gitforgeops::apply::{incremental_plugin_attach_notice, order_incremental_diffs};
    use gitforgeops::review::pr_comment::{
        build_review_comment_with_preview, ReviewValidationStatus,
    };

    let mut desired = scoped_plugin_desired();
    let mut independent = plugin_config("independent", "team-alpha", "unused", None);
    independent.scope = gitforgeops::config::schema::PluginScope::Global;
    independent.proxy_id = None;
    desired.plugin_configs.push(independent);
    let actual = GatewayConfig {
        proxies: vec![proxy("old", "team-alpha", None)],
        ..Default::default()
    };
    let mut old = actual.proxies[0].clone();
    old.backend_port = 9090;
    desired.proxies.push(old);
    let diffs = order_incremental_diffs(
        gitforgeops::diff::compute_diff(&desired, &actual).unwrap(),
        &desired,
    );
    assert_eq!(
        diffs
            .iter()
            .map(|diff| diff.id.as_str())
            .collect::<Vec<_>>(),
        vec!["independent", "pc1", "p1", "old"]
    );
    let note = incremental_plugin_attach_notice(&Default::default(), &diffs, &desired).unwrap();
    let review = build_review_comment_with_preview(
        ReviewValidationStatus::Passed,
        "",
        &diffs,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
        Some(note),
        &Default::default(),
        false,
        None,
        &[],
        &[],
        false,
        &Default::default(),
    );
    assert!(review.contains("POST /batch"));
    assert!(review.contains("never publishes a proxy without its scoped plugin"));
    assert!(!review.contains("--allow-nontransactional-plugin-attach"));
    assert!(!review.contains("GITFORGEOPS_ALLOW_NONTRANSACTIONAL_PLUGIN_ATTACH"));
    assert!(
        incremental_plugin_attach_notice(&ApplyStrategy::FullReplace, &diffs, &desired).is_none()
    );
    let mut routes = vec![(
        "POST /batch".into(),
        200,
        r#"{"created":{"proxies":1,"plugin_configs":1,"consumers":0,"upstreams":0}}"#.into(),
        vec![],
    )];
    routes.extend(tagged_rows(&actual));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.created, 3);
    assert_eq!(result.updated, 1);
    assert_eq!(
        mutation_lines(&requests),
        vec![
            "POST /plugins/config HTTP/1.1",
            "POST /batch HTTP/1.1",
            "PUT /proxies/old HTTP/1.1",
        ]
    );
}

fn access_control(
    id: &str,
    allowed: &[&str],
    denied: &[&str],
) -> gitforgeops::config::schema::PluginConfig {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "team-alpha",
        "plugin_name": "access_control",
        "config": {"allowed_consumers": allowed, "disallowed_consumers": denied},
        "scope": "global",
    }))
    .expect("access_control fixture")
}

fn renamed(id: &str, username: &str) -> Consumer {
    let mut row = consumer(id, "team-alpha");
    row.username = username.to_string();
    row
}

fn ordered_writes(diffs: &[ResourceDiff]) -> Vec<String> {
    diffs
        .iter()
        .map(|d| format!("{:?} {} {}", d.action, d.kind, d.id))
        .collect()
}

#[test]
fn access_control_writes_that_release_a_renamed_username_precede_consumer_writes() {
    use gitforgeops::apply::order_incremental_diffs;

    // Edge v0.9.19 refuses a username change while any access_control config
    // still names the previous username, in either list. `allow` and `deny`
    // name it and drop it; `kept` still names it (the rename cannot land, so
    // moving it would gain nothing); `other` never named it; `cors` is not an
    // access_control config; `gone` is deleted and keeps its delete rank.
    let mut cors = plugin_config("cors", "team-alpha", "p1", None);
    cors.scope = gitforgeops::config::schema::PluginScope::Global;
    cors.proxy_id = None;
    let actual = GatewayConfig {
        consumers: vec![renamed("c1", "alice"), renamed("c2", "bob")],
        upstreams: vec![upstream("u1", "team-alpha")],
        plugin_configs: vec![
            access_control("allow", &["alice", "carol"], &[]),
            access_control("deny", &[], &["alice"]),
            access_control("kept", &["alice"], &[]),
            access_control("other", &["carol"], &[]),
            access_control("gone", &["alice"], &[]),
            cors.clone(),
        ],
        ..Default::default()
    };
    let mut changed_cors = cors;
    changed_cors.enabled = !changed_cors.enabled;
    let mut changed_upstream = upstream("u1", "team-alpha");
    changed_upstream.targets[0].port = 9090;
    let desired = GatewayConfig {
        consumers: vec![renamed("c1", "alice2"), renamed("c2", "bob")],
        upstreams: vec![changed_upstream],
        plugin_configs: vec![
            access_control("allow", &["alice2", "carol"], &[]),
            access_control("deny", &[], &["alice2"]),
            access_control("kept", &["alice", "dave"], &[]),
            access_control("other", &["carol", "dave"], &[]),
            changed_cors,
        ],
        ..Default::default()
    };
    let diffs = order_incremental_diffs(
        gitforgeops::diff::compute_diff(&desired, &actual).unwrap(),
        &desired,
    );
    assert_eq!(
        ordered_writes(&diffs),
        vec![
            "Modify PluginConfig allow",
            "Modify PluginConfig deny",
            "Modify Consumer c1",
            "Modify Upstream u1",
            "Modify PluginConfig cors",
            "Modify PluginConfig kept",
            "Modify PluginConfig other",
            "Delete PluginConfig gone",
        ]
    );

    // Without a rename nothing moves: the same access_control edit stays at
    // its dependency rank, after Consumer and Upstream writes.
    let mut no_rename = desired.clone();
    no_rename.consumers[0].username = "alice".to_string();
    no_rename.consumers.push(renamed("c3", "carol"));
    let diffs = order_incremental_diffs(
        gitforgeops::diff::compute_diff(&no_rename, &actual).unwrap(),
        &no_rename,
    );
    assert_eq!(
        ordered_writes(&diffs)[..3].to_vec(),
        vec![
            "Add Consumer c3",
            "Modify Upstream u1",
            "Modify PluginConfig allow"
        ]
    );
}

#[test]
fn access_control_hoisting_is_per_namespace_and_ignores_retyped_configs() {
    use gitforgeops::apply::order_incremental_diffs;

    // A rename in one namespace never moves another namespace's config, and a
    // config whose plugin type changes keeps its rank.
    let mut elsewhere = access_control("acl", &["alice"], &[]);
    elsewhere.namespace = "team-b".to_string();
    let mut retyped = access_control("retyped", &["alice"], &[]);
    let actual = GatewayConfig {
        consumers: vec![renamed("c1", "alice")],
        plugin_configs: vec![elsewhere.clone(), retyped.clone()],
        ..Default::default()
    };
    let mut elsewhere_desired = elsewhere;
    elsewhere_desired.config = serde_json::json!({"allowed_consumers": ["alice2"]});
    retyped.plugin_name = "cors".to_string();
    retyped.config = serde_json::json!({});
    let desired = GatewayConfig {
        consumers: vec![renamed("c1", "alice2")],
        plugin_configs: vec![elsewhere_desired, retyped],
        ..Default::default()
    };
    let diffs = order_incremental_diffs(
        gitforgeops::diff::compute_diff(&desired, &actual).unwrap(),
        &desired,
    );
    assert_eq!(
        ordered_writes(&diffs),
        vec![
            "Modify Consumer c1",
            "Modify PluginConfig retyped",
            "Modify PluginConfig acl",
        ]
    );
}

#[test]
fn consumer_rename_notice_is_incremental_only_and_explains_the_transition() {
    use gitforgeops::apply::incremental_consumer_rename_notice;

    let actual = GatewayConfig {
        consumers: vec![renamed("c1", "alice")],
        ..Default::default()
    };
    let desired = GatewayConfig {
        consumers: vec![renamed("c1", "alice2")],
        ..Default::default()
    };
    let diffs = gitforgeops::diff::compute_diff(&desired, &actual).unwrap();
    let note = incremental_consumer_rename_notice(&ApplyStrategy::Incremental, &diffs).unwrap();
    assert!(note.contains("refuses a rename (409)"));
    assert!(note.contains("deny-list naming only the new username briefly stops denying it"));
    assert!(note.contains("full_replace"));
    assert!(incremental_consumer_rename_notice(&ApplyStrategy::FullReplace, &diffs).is_none());

    // A Consumer change that keeps its username needs no notice.
    let mut relabelled = actual.clone();
    relabelled.consumers[0].custom_id = Some("crm-1".to_string());
    let diffs = gitforgeops::diff::compute_diff(&relabelled, &actual).unwrap();
    assert!(!diffs.is_empty());
    assert!(incremental_consumer_rename_notice(&ApplyStrategy::Incremental, &diffs).is_none());
}

#[tokio::test]
async fn consumer_rename_applies_after_its_access_control_update_in_one_run() {
    let actual = GatewayConfig {
        consumers: vec![renamed("c1", "alice")],
        plugin_configs: vec![access_control("acl", &["alice"], &["mallory"])],
        ..Default::default()
    };
    let desired = GatewayConfig {
        consumers: vec![renamed("c1", "alice2")],
        plugin_configs: vec![access_control("acl", &["alice2"], &["mallory"])],
        ..Default::default()
    };
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("GET /backup".into(), 200, backup_body(&actual), vec![]),
    ];
    routes.extend(tagged_rows(&actual));
    let (url, requests) = spawn_recording_gateway(routes);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
    assert_eq!(result.updated, 2);
    let mutations = mutation_lines(&requests);
    assert_eq!(mutations.len(), 2, "{mutations:?}");
    assert!(
        mutations[0].starts_with("PUT /plugins/config/acl"),
        "{mutations:?}"
    );
    assert_eq!(mutations[1], "PUT /consumers/c1 HTTP/1.1");
}

fn ledger_of(ops: &[gitforgeops::apply::AppliedOp], desired: &GatewayConfig) -> StateFile {
    let mut state = StateFile::default();
    let desired = gitforgeops::state::ResourceKeys::from_config(desired);
    for op in ops {
        state.record_op(op, &desired).expect("record adopted op");
    }
    state
}

fn candidate_ids(candidates: &[AdoptionCandidate]) -> Vec<String> {
    candidates
        .iter()
        .map(|c| format!("{} {}", c.kind, c.id))
        .collect()
}

// Stateful loopback gateway for prune regressions. A DELETE really removes
// the incumbent, so both the transcript and surviving state are observable.
// HTTP route uniqueness is enforced on create/update; no atomic swap exists.
struct PruneGatewayState {
    live: GatewayConfig,
    requests: Vec<(String, String, String)>,
}

fn spawn_prune_gateway(
    live: GatewayConfig,
    rejection: Option<(&'static str, &'static str, u16)>,
) -> (String, Arc<Mutex<PruneGatewayState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(PruneGatewayState {
        live,
        requests: Vec::new(),
    }));
    let shared = Arc::clone(&state);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                while let Some(request) = read_request(&mut stream) {
                    let (headers, body) = request.split_once("\r\n\r\n").unwrap();
                    let mut words = headers.split_whitespace();
                    let method = words.next().unwrap();
                    let path = words.next().unwrap().split('?').next().unwrap();
                    let namespace = headers
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("x-ferrum-namespace"))
                        .map(|(_, value)| value.trim())
                        .unwrap_or("ferrum");
                    let if_match = headers
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("if-match"))
                        .map(|(_, value)| value.trim().to_string());
                    let (status, response, etag) = {
                        let mut state = shared.lock().unwrap();
                        state
                            .requests
                            .push((method.into(), namespace.into(), path.into()));
                        if method == "GET" && path == "/health" {
                            (200, HEALTHY.to_string(), None)
                        } else if method == "GET" && path == "/cluster" {
                            (404, r#"{"error":"not found"}"#.into(), None)
                        } else if method == "GET" && path == "/backup" {
                            let config = gitforgeops::config::filter_config_by_namespace(
                                &state.live,
                                namespace,
                            );
                            (200, backup_body(&config), None)
                        } else if path.starts_with("/proxies") {
                            let incoming = if matches!(method, "POST" | "PUT") {
                                Some(serde_json::from_str::<Proxy>(body).unwrap())
                            } else {
                                None
                            };
                            let id = incoming
                                .as_ref()
                                .map(|proxy| proxy.id.clone())
                                .unwrap_or_else(|| {
                                    path.strip_prefix("/proxies/").unwrap().to_string()
                                });
                            let stored = state
                                .live
                                .proxies
                                .iter()
                                .find(|proxy| proxy.namespace == namespace && proxy.id == id)
                                .cloned();
                            let current = stored.as_ref().map(prune_etag);
                            let stale = if_match.is_some() && if_match != current;
                            if let Some((_, _, status)) =
                                rejection.filter(|(verb, key, _)| *verb == method && *key == id)
                            {
                                let body = r#"{"error":"injected resource failure"}"#;
                                (status, body.into(), None)
                            } else if stale {
                                (412, r#"{"error":"precondition failed"}"#.into(), None)
                            } else if method == "GET" {
                                match stored {
                                    Some(proxy) => {
                                        (200, serde_json::to_string(&proxy).unwrap(), current)
                                    }
                                    None => (404, r#"{"error":"not found"}"#.into(), None),
                                }
                            } else if let Some(incoming) = incoming {
                                assert_eq!(incoming.namespace, namespace);
                                let conflict = state.live.proxies.iter().any(|proxy| {
                                    proxy.namespace == namespace
                                        && proxy.id != incoming.id
                                        && proxy.hosts == incoming.hosts
                                        && proxy.listen_path == incoming.listen_path
                                });
                                if conflict {
                                    let body = r#"{"error":"proxy route already exists"}"#;
                                    (409, body.into(), None)
                                } else {
                                    state.live.proxies.retain(|proxy| {
                                        proxy.namespace != namespace || proxy.id != incoming.id
                                    });
                                    state.live.proxies.push(incoming);
                                    (200, "{}".into(), None)
                                }
                            } else if method == "DELETE" {
                                state
                                    .live
                                    .proxies
                                    .retain(|proxy| proxy.namespace != namespace || proxy.id != id);
                                (204, String::new(), None)
                            } else {
                                panic!("unexpected proxy request: {request}");
                            }
                        } else {
                            panic!("unexpected request: {request}");
                        }
                    };
                    let etag = etag
                        .map(|etag| format!("etag: {etag}\r\n"))
                        .unwrap_or_default();
                    if write!(
                        stream,
                        "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\n{etag}content-length: {}\r\n\r\n{}",
                        response.len(),
                        response
                    )
                    .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), state)
}

/// The prune gateway's strong entity-tag for a stored proxy. Any change to the
/// row changes it, as Ferrum Edge's does.
fn prune_etag(proxy: &Proxy) -> String {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(proxy).unwrap().hash(&mut hasher);
    format!("\"{:016x}\"", hasher.finish())
}

fn routed_proxy(id: &str, namespace: &str, route: &str) -> Proxy {
    let mut resource = proxy(id, namespace, None);
    resource.listen_path = Some(route.into());
    resource
}

fn proxy_ledger(live: &GatewayConfig) -> StateFile {
    let ops = live
        .proxies
        .iter()
        .map(|proxy| gitforgeops::apply::AppliedOp {
            kind: "Proxy".into(),
            namespace: proxy.namespace.clone(),
            id: proxy.id.clone(),
            action: DiffAction::Add,
        })
        .collect::<Vec<_>>();
    ledger_of(&ops, live)
}

fn record_prune_result(state: &mut StateFile, result: &ApplyResult, desired: &GatewayConfig) {
    let desired = gitforgeops::state::ResourceKeys::from_config(desired);
    for op in result.applied_incremental.iter().chain(&result.adopted) {
        state.record_op(op, &desired).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn failed_rename_cli_preserves_incumbent_and_journal_on_unchanged_retries() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    for mode in ["shared", "exclusive"] {
        let live = GatewayConfig {
            proxies: vec![routed_proxy("api-v1", "ferrum", "/orders")],
            ..Default::default()
        };
        let (url, gateway) = spawn_prune_gateway(live.clone(), None);
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir_all(root.join(".gitforgeops")).unwrap();
        std::fs::create_dir_all(root.join(".state")).unwrap();
        std::fs::create_dir_all(root.join("resources/ferrum/proxies")).unwrap();
        std::fs::write(
            root.join(".gitforgeops/config.yaml"),
            format!(
                "version: 1\ndefault_environment: prod\nenvironments:\n  prod:\n    apply_strategy: incremental\n    ownership:\n      mode: {mode}\n      namespaces: [ferrum]\n      large_prune_threshold_percent: 100\n"
            ),
        )
        .unwrap();
        let desired = routed_proxy("api-v2", "ferrum", "/orders");
        std::fs::write(
            root.join("resources/ferrum/proxies/api-v2.yaml"),
            gitforgeops::yaml::to_string(&serde_json::json!({"kind": "Proxy", "spec": desired}))
                .unwrap(),
        )
        .unwrap();
        let mut state = proxy_ledger(&live);
        state.environment = "prod".into();
        state.last_applied_commit = Some("previous-clean-commit".into());
        let state_path = root.join(".state/prod.json");
        std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        let validator = root.join("validator");
        std::fs::write(&validator, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&validator, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Each run sends one POST. Deferral keeps the routing key occupied,
        // so the second unchanged apply must fail too, preserving the journal.
        for attempt in 1..=2 {
            let mut command = Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
            command.current_dir(root).env_clear();
            for name in ["PATH", "HOME", "TMPDIR"] {
                if let Ok(value) = std::env::var(name) {
                    command.env(name, value);
                }
            }
            let output = command
                .args(["apply", "--auto-approve"])
                .env("FERRUM_GATEWAY_MODE", "api")
                .env("FERRUM_GATEWAY_URL", &url)
                .env("FERRUM_ALLOW_INSECURE_HTTP", "true")
                .env(
                    "FERRUM_ADMIN_JWT_SECRET",
                    "test-secret-must-be-32-chars-long",
                )
                .env("FERRUM_GATEWAY_MAX_RETRIES", "0")
                .env("FERRUM_EDGE_BINARY_PATH", &validator)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{mode}: {stdout}\n{stderr}");
            assert!(
                stdout.contains("0 deleted, 1 deletes deferred"),
                "{stdout}\n{stderr}"
            );
            assert!(
                stderr.contains("[ferrum] DEFER DELETE Proxy `api-v1`"),
                "{stderr}"
            );
            assert!(stderr.contains("proxy route already exists"), "{stderr}");
            let saved: StateFile =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            assert_eq!(saved.resources, state.resources);
            assert_eq!(saved.last_applied_commit, state.last_applied_commit);
            assert!(saved
                .pending_creates
                .contains(&state_key("ferrum", "Proxy", "api-v2")));
            let gateway = gateway.lock().unwrap();
            assert!(gateway
                .requests
                .iter()
                .all(|(method, _, _)| method != "DELETE"));
            assert_eq!(
                gateway
                    .requests
                    .iter()
                    .filter(|(method, _, _)| method == "POST")
                    .count(),
                attempt
            );
            assert_eq!(gateway.live.proxies.len(), 1);
            assert_eq!(gateway.live.proxies[0].id, "api-v1");
        }
    }
}

/// A repository checkout for a CLI apply against a loopback gateway: the
/// environment `prod`, `desired` under `resources/`, and `state` as its ledger.
#[cfg(unix)]
fn cli_apply_repo(environment: &str, desired: &[Proxy], state: &StateFile) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    for directory in [".gitforgeops", ".state"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    std::fs::write(
        root.join(".gitforgeops/config.yaml"),
        format!("version: 1\ndefault_environment: prod\nenvironments:\n  prod:\n{environment}"),
    )
    .unwrap();
    for proxy in desired {
        let directory = root.join(format!("resources/{}/proxies", proxy.namespace));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{}.yaml", proxy.id)),
            gitforgeops::yaml::to_string(&serde_json::json!({"kind": "Proxy", "spec": proxy}))
                .unwrap(),
        )
        .unwrap();
    }
    std::fs::write(
        root.join(".state/prod.json"),
        serde_json::to_vec(state).unwrap(),
    )
    .unwrap();
    let validator = root.join("validator");
    std::fs::write(&validator, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&validator, std::fs::Permissions::from_mode(0o755)).unwrap();
    repo
}

/// Run `gitforgeops apply --auto-approve <flags>` in `root` against `url`.
#[cfg(unix)]
fn run_cli_apply(root: &std::path::Path, url: &str, flags: &[&str]) -> (bool, String) {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
    command.current_dir(root).env_clear();
    for name in ["PATH", "HOME", "TMPDIR"] {
        if let Ok(value) = std::env::var(name) {
            command.env(name, value);
        }
    }
    // As in `diff_exit_tests`: the coverage collector's destination survives
    // env_clear() and the checkout, which is deleted after the test.
    let profile_dir = tempfile::tempdir().unwrap();
    let profile_path = std::env::var_os("LLVM_PROFILE_FILE")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| profile_dir.path().join("default_%m_%p.profraw"));
    let output = command
        .env(
            "LLVM_PROFILE_FILE",
            std::env::current_dir().unwrap().join(profile_path),
        )
        .args(["apply", "--auto-approve"])
        .args(flags)
        .env("FERRUM_GATEWAY_MODE", "api")
        .env("FERRUM_GATEWAY_URL", url)
        .env("FERRUM_ALLOW_INSECURE_HTTP", "true")
        .env(
            "FERRUM_ADMIN_JWT_SECRET",
            "test-secret-must-be-32-chars-long",
        )
        .env("FERRUM_GATEWAY_MAX_RETRIES", "0")
        .env("FERRUM_EDGE_BINARY_PATH", root.join("validator"))
        .output()
        .unwrap();
    let shown = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), shown)
}

#[cfg(unix)]
fn saved_cli_state(root: &std::path::Path) -> StateFile {
    serde_json::from_slice(&std::fs::read(root.join(".state/prod.json")).unwrap()).unwrap()
}

/// The large-prune guard refuses before any write, and measures shared mode
/// against the managed rows only: 1 of 2 managed rows is 50%, although it is
/// 10% of the ten live rows and would pass a 25% threshold.
#[cfg(unix)]
#[test]
fn large_prune_cli_refuses_before_any_write_until_it_is_allowed() {
    let managed = GatewayConfig {
        proxies: vec![
            routed_proxy("kept", "ferrum", "/kept"),
            routed_proxy("removed", "ferrum", "/removed"),
        ],
        ..Default::default()
    };
    let mut with_unmanaged = managed.clone();
    for index in 0..8 {
        with_unmanaged.proxies.push(routed_proxy(
            &format!("admin-{index}"),
            "ferrum",
            &format!("/admin-{index}"),
        ));
    }
    for (mode, live, scope) in [
        ("shared", &with_unmanaged, "managed resources"),
        ("exclusive", &managed, "live resources"),
    ] {
        let (url, gateway) = spawn_prune_gateway(live.clone(), None);
        let mut ledger = proxy_ledger(&managed);
        ledger.environment = "prod".into();
        let repo = cli_apply_repo(
            &format!(
                "    apply_strategy: incremental\n    ownership:\n      mode: {mode}\n      namespaces: [ferrum]\n      large_prune_threshold_percent: 25\n"
            ),
            &managed.proxies[..1],
            &ledger,
        );

        let (ok, shown) = run_cli_apply(repo.path(), &url, &[]);
        assert!(!ok, "{mode}: {shown}");
        assert!(
            shown.contains(&format!(
                "would delete 50.00% of {scope} in scope (1/2, threshold 25%)"
            )),
            "{mode}: {shown}"
        );
        assert!(shown.contains("--allow-large-prune"), "{mode}: {shown}");
        {
            let gateway = gateway.lock().unwrap();
            assert!(
                gateway
                    .requests
                    .iter()
                    .all(|(method, _, _)| method == "GET"),
                "{mode}: {:?}",
                gateway.requests
            );
            assert_eq!(gateway.live.proxies.len(), live.proxies.len());
        }
        assert_eq!(
            saved_cli_state(repo.path()).resources,
            ledger.resources,
            "{mode}: a refused prune leaves the ledger alone"
        );

        let (ok, shown) = run_cli_apply(repo.path(), &url, &["--allow-large-prune"]);
        assert!(ok, "{mode}: {shown}");
        let gateway = gateway.lock().unwrap();
        let deleted: Vec<_> = gateway
            .requests
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, _, path)| path.as_str())
            .collect();
        assert_eq!(deleted, ["/proxies/removed"], "{mode}");
        assert_eq!(gateway.live.proxies.len(), live.proxies.len() - 1);
        assert_eq!(
            saved_cli_state(repo.path())
                .resources
                .into_keys()
                .collect::<Vec<_>>(),
            [state_key("ferrum", "Proxy", "kept")],
            "{mode}"
        );
    }
}

/// A full replace that lands in one namespace and is refused in the next must
/// record exactly the namespace whose `/restore` committed, and must not stamp
/// the run as the last clean apply.
#[cfg(unix)]
#[test]
fn partial_full_replace_cli_records_only_the_restored_namespace() {
    let desired = [
        routed_proxy("a-new", "alpha", "/a"),
        routed_proxy("b-known", "beta", "/b"),
        routed_proxy("b-new", "beta", "/b-new"),
    ];
    let mut ledger = proxy_ledger(&GatewayConfig {
        proxies: vec![desired[1].clone()],
        ..Default::default()
    });
    ledger.environment = "prod".into();
    ledger.last_applied_commit = Some("previous-clean-commit".into());
    let repo = cli_apply_repo(
        "    apply_strategy: full_replace\n    ownership:\n      mode: exclusive\n      namespaces: [alpha, beta]\n",
        &desired,
        &ledger,
    );
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("GET /backup".into(), 200, "{}".into(), vec![]),
        (
            "x-ferrum-namespace: beta".into(),
            400,
            r#"{"error":"restore refused"}"#.into(),
            vec![],
        ),
        ("POST /restore".into(), 200, "{}".into(), vec![]),
    ]);

    let (ok, shown) = run_cli_apply(repo.path(), &url, &[]);
    assert!(!ok, "{shown}");
    assert!(shown.contains("[beta] API request failed (400)"), "{shown}");
    // Each restore carries its own namespace's rows and nothing else; the stub
    // seals whatever it is sent, so the ledger alone would not show that.
    let restores: Vec<_> = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.starts_with("POST /restore"))
        .map(|request| {
            let (head, body) = request.split_once("\r\n\r\n").unwrap();
            let namespace = head
                .lines()
                .find_map(|line| line.strip_prefix("x-ferrum-namespace: "))
                .unwrap_or_default();
            let body: GatewayConfig = serde_json::from_str(body).unwrap();
            let rows: Vec<_> = body
                .proxies
                .into_iter()
                .map(|proxy| (proxy.namespace, proxy.id))
                .collect();
            (namespace.to_string(), rows)
        })
        .collect();
    let row = |namespace: &str, id: &str| (namespace.to_string(), id.to_string());
    assert_eq!(
        restores,
        [
            ("alpha".to_string(), vec![row("alpha", "a-new")]),
            (
                "beta".to_string(),
                vec![row("beta", "b-known"), row("beta", "b-new")]
            ),
        ],
        "{shown}"
    );
    let saved = saved_cli_state(repo.path());
    assert_eq!(
        saved.resources.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            state_key("alpha", "Proxy", "a-new"),
            state_key("beta", "Proxy", "b-known"),
        ])
    );
    assert_eq!(saved.last_applied_commit, ledger.last_applied_commit);
}

#[tokio::test]
async fn create_proven_absent_defers_prune_without_replaying_the_post() {
    let live = GatewayConfig {
        proxies: vec![routed_proxy("retained", "ferrum", "/old")],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![routed_proxy("failed-add", "ferrum", "/new")],
        ..Default::default()
    };
    let (url, gateway) = spawn_prune_gateway(live, Some(("POST", "failed-add", 503)));
    let result = apply_api(
        &desired,
        &stub_client_with_retries(url, 3),
        &["ferrum".into()],
        OwnershipScope::Exclusive,
        None,
        None,
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.fatal_error.is_none());
    assert!(result.applied_incremental.is_empty());
    assert!(result.into_result().is_err());
    let gateway = gateway.lock().unwrap();
    assert_eq!(
        gateway
            .requests
            .iter()
            .filter(|(m, _, _)| m == "POST")
            .count(),
        1
    );
    assert!(gateway.requests.iter().all(|(m, _, _)| m != "DELETE"));
    assert_eq!(gateway.live.proxies[0].id, "retained");
}

#[tokio::test]
async fn failed_pending_create_assertion_also_defers_prunes() {
    let live = GatewayConfig {
        proxies: vec![
            routed_proxy("retained", "ferrum", "/old"),
            routed_proxy("pending", "ferrum", "/new"),
        ],
        ..Default::default()
    };
    let desired = GatewayConfig {
        proxies: vec![live.proxies[1].clone()],
        ..Default::default()
    };
    let (url, gateway) = spawn_prune_gateway(live, Some(("PUT", "pending", 422)));
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["ferrum".into()],
        OwnershipScope::Exclusive,
        None,
        None,
        &ApplyOptions {
            pending_create_assertions: BTreeSet::from([state_key("ferrum", "Proxy", "pending")]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.applied_incremental.is_empty());
    assert!(result.adopted.is_empty());
    assert!(result.into_result().is_err());
    let gateway = gateway.lock().unwrap();
    assert!(gateway
        .requests
        .iter()
        .all(|(m, _, _)| m != "DELETE" && m != "POST"));
    assert_eq!(gateway.live.proxies.len(), 2);
}

#[tokio::test]
async fn failed_modify_defers_its_namespace_prunes_and_other_namespaces_progress() {
    let live = GatewayConfig {
        proxies: vec![
            routed_proxy("retained", "team-a", "/old"),
            routed_proxy("fail-modify", "team-a", "/keep"),
            routed_proxy("pruned", "team-b", "/old"),
        ],
        ..Default::default()
    };
    let mut modified = live.proxies[1].clone();
    modified.backend_port = 9090;
    let desired = GatewayConfig {
        proxies: vec![
            modified,
            routed_proxy("added-a", "team-a", "/new"),
            routed_proxy("added-b", "team-b", "/new"),
        ],
        ..Default::default()
    };
    let mut state = proxy_ledger(&live);
    let managed = state.previously_managed_keys();
    let (url, gateway) = spawn_prune_gateway(live.clone(), Some(("PUT", "fail-modify", 422)));
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-a".into(), "team-b".into()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        None,
        None,
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!((result.created, result.updated, result.deleted), (2, 0, 1));
    assert_eq!(result.deletes_deferred, 1);
    assert_eq!(result.errors.len(), 1);
    assert!(result.errors[0].contains("[team-a] Proxy fail-modify update"));
    record_prune_result(&mut state, &result, &desired);
    assert!(state
        .resources
        .contains_key(&state_key("team-a", "Proxy", "retained")));
    assert!(state
        .resources
        .contains_key(&state_key("team-a", "Proxy", "fail-modify")));
    assert!(state
        .resources
        .contains_key(&state_key("team-a", "Proxy", "added-a")));
    assert!(state
        .resources
        .contains_key(&state_key("team-b", "Proxy", "added-b")));
    assert!(!state
        .resources
        .contains_key(&state_key("team-b", "Proxy", "pruned")));
    assert!(result.into_result().is_err());
    let gateway = gateway.lock().unwrap();
    assert!(gateway
        .requests
        .iter()
        .all(|(method, ns, _)| method != "DELETE" || ns != "team-a"));
    assert!(gateway.requests.contains(&(
        "DELETE".into(),
        "team-b".into(),
        "/proxies/pruned".into()
    )));
    assert!(gateway
        .live
        .proxies
        .iter()
        .any(|proxy| proxy.id == "retained"));
    assert!(gateway.live.proxies.iter().any(|proxy| {
        proxy.id == "fail-modify" && proxy.backend_port == live.proxies[1].backend_port
    }));
    assert!(!gateway
        .live
        .proxies
        .iter()
        .any(|proxy| proxy.id == "pruned"));
}

#[tokio::test]
async fn failed_delete_keeps_its_ledger_entry_and_other_deletes_still_run() {
    let live = GatewayConfig {
        proxies: vec![
            routed_proxy("retained", "ferrum", "/old"),
            routed_proxy("pruned", "ferrum", "/other"),
        ],
        ..Default::default()
    };
    let mut state = proxy_ledger(&live);
    let managed = state.previously_managed_keys();
    let (url, gateway) = spawn_prune_gateway(live, Some(("DELETE", "retained", 409)));
    let desired = GatewayConfig::default();
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["ferrum".into()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        None,
        None,
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(result.deleted, 1);
    assert_eq!(result.deletes_deferred, 0);
    record_prune_result(&mut state, &result, &desired);
    assert!(state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "retained")));
    assert!(!state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "pruned")));
    assert!(result.into_result().is_err());
    let gateway = gateway.lock().unwrap();
    assert_eq!(
        gateway
            .requests
            .iter()
            .filter(|(m, _, _)| m == "DELETE")
            .count(),
        2
    );
    assert_eq!(gateway.live.proxies.len(), 1);
    assert_eq!(gateway.live.proxies[0].id, "retained");
}

#[tokio::test]
async fn successful_writes_are_followed_by_prune_and_update_the_ledger() {
    let live = GatewayConfig {
        proxies: vec![
            routed_proxy("pruned", "ferrum", "/old"),
            routed_proxy("modified", "ferrum", "/keep"),
        ],
        ..Default::default()
    };
    let mut modified = live.proxies[1].clone();
    modified.backend_port = 9090;
    let desired = GatewayConfig {
        proxies: vec![modified, routed_proxy("added", "ferrum", "/new")],
        ..Default::default()
    };
    let mut state = proxy_ledger(&live);
    let managed = state.previously_managed_keys();
    let (url, gateway) = spawn_prune_gateway(live, None);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["ferrum".into()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        None,
        None,
        &ApplyOptions::default(),
    )
    .await
    .unwrap()
    .into_result()
    .unwrap();
    assert_eq!((result.created, result.updated, result.deleted), (1, 1, 1));
    assert_eq!(result.deletes_deferred, 0);
    record_prune_result(&mut state, &result, &desired);
    assert_eq!(state.resources.len(), 2);
    assert!(state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "added")));
    assert!(!state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "pruned")));
    let gateway = gateway.lock().unwrap();
    let mutations = gateway
        .requests
        .iter()
        .filter(|(m, _, _)| m != "GET")
        .collect::<Vec<_>>();
    assert_eq!(mutations.len(), 3);
    assert_eq!(mutations[2].0, "DELETE");
    assert_eq!(gateway.live.proxies.len(), 2);
    assert!(!gateway
        .live
        .proxies
        .iter()
        .any(|proxy| proxy.id == "pruned"));
}

#[tokio::test]
async fn already_matching_rows_are_adopted_and_a_later_removal_is_pruned() {
    // Issue #129's reproduction. Two consumers imported from the gateway match
    // it exactly, so the diff is empty and — before adoption — nothing ever
    // recorded ownership. The ledger stayed `{}`, `old` sat outside the
    // shared-mode delete fence, and removing it from the repo pruned nothing.
    let live = GatewayConfig {
        consumers: vec![
            consumer("old", "team-alpha"),
            consumer("keep", "team-alpha"),
        ],
        ..Default::default()
    };
    let desired = live.clone();

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("GET /backup".into(), 200, backup_body(&live), vec![]),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes.clone());
    let client = stub_client(url);
    let empty_fence: HashSet<String> = HashSet::new();

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), live.clone())]);
    let first = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &empty_fence,
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("an all-matching apply is a clean run");

    assert_eq!(
        (first.created, first.updated, first.deleted),
        (0, 0, 0),
        "adoption changes no gateway configuration"
    );
    assert_eq!(first.adopted.len(), 2, "{:?}", first.adopted);
    assert!(first.adoption_skipped.is_empty(), "{first:?}");

    {
        let requests = requests.lock().expect("recorded requests");
        for id in ["old", "keep"] {
            assert_eq!(
                requests
                    .iter()
                    .filter(|r| r.contains(&format!("PUT /consumers/{id}")))
                    .count(),
                1,
                "each adopted row is claimed with exactly one idempotent PUT: {requests:?}"
            );
        }
        assert!(
            requests
                .iter()
                .all(|r| !r.contains("POST /consumers") && !r.contains("DELETE /consumers")),
            "adoption creates and deletes nothing: {requests:?}"
        );
    }

    // The ledger the next run reads.
    let state = ledger_of(&first.adopted, &desired);
    let managed = state.previously_managed_keys();
    assert_eq!(managed.len(), 2, "{managed:?}");
    assert!(managed.contains(&state_key("team-alpha", "Consumer", "old")));
    assert!(managed.contains(&state_key("team-alpha", "Consumer", "keep")));

    // Remove `old` from the repository. It is now inside the delete fence, so
    // the second apply prunes it — and the large-prune guard has a denominator
    // (the managed set) to measure the deletion against instead of the empty
    // set that made it a no-op.
    let desired_without_old = GatewayConfig {
        consumers: vec![consumer("keep", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), live.clone())]);
    let second = apply_api(
        &desired_without_old,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions {
            managed_ledger: managed.iter().cloned().collect(),
            ..Default::default()
        },
    )
    .await
    .expect("the prune is an ordinary shared-mode delete");

    assert_eq!(second.deleted, 1);
    assert_eq!(second.unmanaged_skipped, 0);
    assert!(
        second.adopted.is_empty(),
        "`keep` is already in the ledger and must not be re-adopted: {:?}",
        second.adopted
    );
    let requests = requests.lock().expect("recorded requests");
    assert!(
        requests.iter().any(|r| r.contains("DELETE /consumers/old")),
        "{requests:?}"
    );
    assert!(
        requests.iter().all(|r| !r.contains("PUT /consumers/keep")),
        "a second run must not re-issue the ownership PUT: {requests:?}"
    );
}

#[tokio::test]
async fn a_row_that_changed_between_diff_and_assertion_is_skipped_and_reported() {
    // The adoption PUT overwrites the row. If an administrator edited it after
    // this run's diff, claiming ownership would silently revert their change,
    // so the confirmation read has to disagree loudly instead.
    let desired = GatewayConfig {
        consumers: vec![consumer("c1", "team-alpha")],
        ..Default::default()
    };
    let mut edited = consumer("c1", "team-alpha");
    edited.username = "edited-by-an-admin".to_string();
    let confirmation = GatewayConfig {
        consumers: vec![edited],
        ..Default::default()
    };

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "GET /backup".into(),
            200,
            backup_body(&confirmation),
            vec![],
        ),
    ];
    // The complete consumer verification shows the edited username.
    routes.extend(tagged_rows(&confirmation));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);
    let empty_fence: HashSet<String> = HashSet::new();

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &empty_fence,
        },
        // The diff ran against a view in which the row still matched.
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a refused consumer claim retains a namespace-scoped failure");

    assert!(result.adopted.is_empty(), "{:?}", result.adopted);
    assert_eq!(result.errors.len(), 1);
    assert!(result.errors[0].contains("remaining namespace claims withheld"));
    assert_eq!(result.adoption_skipped.len(), 1, "{result:?}");
    let message = &result.adoption_skipped[0];
    assert!(message.contains("Consumer `c1`"), "{message}");
    assert!(
        message.contains("changed between this run's diff and the ownership assertion"),
        "{message}"
    );
    let requests = requests.lock().expect("recorded requests");
    assert!(
        requests.iter().all(|r| !r.contains("PUT /consumers/c1")),
        "the admin's edit must not be overwritten: {requests:?}"
    );
}

#[test]
fn a_live_only_field_prevents_adoption() {
    let desired_proxy = proxy("p1", "team-alpha", None);
    let mut live_proxy = desired_proxy.clone();
    live_proxy.extra.insert(
        "future_security_mode".to_string(),
        serde_json::json!("enforced"),
    );
    let desired = GatewayConfig {
        proxies: vec![desired_proxy],
        ..Default::default()
    };
    let actual = GatewayConfig {
        proxies: vec![live_proxy],
        ..Default::default()
    };

    let candidates =
        adoption_candidates(&desired, &actual, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert!(
        candidates.is_empty(),
        "an ownership PUT must not erase a live-only field: {candidates:?}"
    );
}

#[tokio::test]
async fn a_spec_owner_added_during_confirmation_prevents_adoption() {
    let desired = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        ..Default::default()
    };
    let confirmation = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", Some("concurrent-spec-owner"))],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "GET /backup".into(),
            200,
            backup_body(&confirmation),
            vec![],
        ),
    ]);
    let client = stub_client(url);
    let empty_fence: HashSet<String> = HashSet::new();

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &empty_fence,
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a racing spec owner safely skips adoption");

    assert!(result.adopted.is_empty(), "{result:?}");
    assert_eq!(result.adoption_skipped.len(), 1, "{result:?}");
    let requests = requests.lock().expect("recorded requests");
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("PUT /proxies/p1")),
        "the spec-owned row must not be overwritten: {requests:?}"
    );
}

#[tokio::test]
async fn supplied_duplicate_live_rows_refuse_both_apply_strategies_before_any_request() {
    use super::live_duplicate_tests::{duplicate_backup, KINDS};

    for (section, _) in KINDS {
        let actual: GatewayConfig =
            serde_json::from_value(duplicate_backup(section, "team-alpha")).unwrap();
        for strategy in [ApplyStrategy::Incremental, ApplyStrategy::FullReplace] {
            let (url, requests) = spawn_recording_gateway(vec![]);
            let client = stub_client(url);
            let actuals = BTreeMap::from([("team-alpha".to_string(), actual.clone())]);
            let extras = BTreeMap::from([(
                "team-alpha".to_string(),
                gitforgeops::http_client::BackupExtras::default(),
            )]);
            // Deliberately invalid raw state must reach the production duplicate
            // guard before the local wrapper constructs conditional evidence.
            let result = gitforgeops::apply::apply_api(
                &GatewayConfig::default(),
                &client,
                &["team-alpha".to_string()],
                OwnershipScope::Exclusive,
                Some(&actuals),
                Some(&extras),
                &ApplyOptions {
                    strategy,
                    confirm_api_spec_deletion: true,
                    ..Default::default()
                },
            )
            .await;
            assert!(matches!(
                result,
                Err(gitforgeops::error::Error::DuplicateLiveResource(_))
            ));
            assert!(requests.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn duplicate_confirmation_rows_fail_adoption_without_claiming_ownership() {
    use super::live_duplicate_tests::{duplicate_backup, KINDS, SECRET};

    for (section, _) in KINDS {
        let confirmation = duplicate_backup(section, "team-alpha");
        let mut one_row = confirmation.clone();
        one_row[section].as_array_mut().unwrap().truncate(1);
        let desired: GatewayConfig = serde_json::from_value(one_row).unwrap();
        let (url, requests) = spawn_recording_gateway(vec![
            ("GET /health".into(), 200, HEALTHY.into(), vec![]),
            ("GET /backup".into(), 200, confirmation.to_string(), vec![]),
        ]);
        let client = stub_client(url);
        let fence = HashSet::new();
        let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
        let result = apply_api(
            &desired,
            &client,
            &["team-alpha".to_string()],
            OwnershipScope::Shared {
                previously_managed: &fence,
            },
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert!(result.adopted.is_empty());
        assert!(result.applied_incremental.is_empty());
        assert!(result
            .fatal_error
            .as_deref()
            .unwrap()
            .contains("duplicate resource key"));
        let error = result.into_result().unwrap_err().to_string();
        assert!(!error.contains(SECRET), "{error}");
        let requests = requests.lock().unwrap();
        assert!(requests
            .iter()
            .any(|request| request.starts_with("GET /backup")));
        assert!(requests.iter().all(|request| request.starts_with("GET ")));
    }
}

#[test]
fn spec_owned_rows_are_never_adopted() {
    // The `/api-specs` importer owns these rows in both ownership modes.
    // Adopting one would put a resource the repo must never delete inside the
    // delete fence — and the live tag is the only thing that says so, since a
    // repository declaration may never carry `api_spec_id` at all.
    let desired = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        plugin_configs: vec![plugin_config("pc1", "team-alpha", "p1", None)],
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let mut spec_owned_upstream = upstream("u1", "team-alpha");
    spec_owned_upstream.api_spec_id = Some("spec-a".to_string());
    let actual = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", Some("spec-a"))],
        plugin_configs: vec![plugin_config("pc1", "team-alpha", "p1", Some("spec-a"))],
        upstreams: vec![spec_owned_upstream],
        ..Default::default()
    };

    let candidates =
        adoption_candidates(&desired, &actual, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert!(
        candidates.is_empty(),
        "no spec-owned row may be adopted: {:?}",
        candidate_ids(&candidates)
    );

    // Control: the identical rows without the ownership tag are adoptable, so
    // the exclusion above is the tag and not an unrelated mismatch.
    let untagged = GatewayConfig {
        proxies: vec![proxy("p1", "team-alpha", None)],
        plugin_configs: vec![plugin_config("pc1", "team-alpha", "p1", None)],
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let candidates =
        adoption_candidates(&desired, &untagged, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert_eq!(
        candidate_ids(&candidates),
        vec!["Upstream u1", "Proxy p1", "PluginConfig pc1"]
    );
}

/// Issue #340: live rows are looked up through a `(namespace, id)` index, so
/// pairing is independent of live order and never crosses namespaces.
#[test]
fn adoption_pairs_live_rows_by_namespace_and_id_in_any_order() {
    let desired = GatewayConfig {
        upstreams: (0..200)
            .map(|i| upstream(&format!("u{i:03}"), "team-alpha"))
            .collect(),
        ..Default::default()
    };
    let mut live = desired.clone();
    live.upstreams.reverse();
    // Same id in another namespace, and a differing row: neither may pair.
    live.upstreams.push(upstream("u-other", "team-b"));
    live.upstreams[0].targets.clear(); // u199 now differs.
    let mut other_namespace_desired = upstream("u-other", "team-alpha");
    other_namespace_desired.targets.clear();
    let mut desired = desired;
    desired.upstreams.push(other_namespace_desired);

    let candidates =
        adoption_candidates(&desired, &live, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    let ids = candidate_ids(&candidates);
    assert_eq!(ids.len(), 199, "{ids:?}");
    assert_eq!(ids.first().map(String::as_str), Some("Upstream u000"));
    assert!(!ids.contains(&"Upstream u199".to_string()));
    assert!(!ids.contains(&"Upstream u-other".to_string()));
}

#[test]
fn adoption_skips_ledger_entries_and_rows_an_operation_already_covers() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha"), upstream("u2", "team-alpha")],
        consumers: vec![consumer("c1", "team-alpha")],
        ..Default::default()
    };
    let actual = desired.clone();

    let managed = BTreeSet::from([state_key("team-alpha", "Upstream", "u1")]);
    let handled = BTreeSet::from([state_key("team-alpha", "Consumer", "c1")]);
    let candidates = adoption_candidates(&desired, &actual, &managed, &handled).unwrap();
    assert_eq!(candidate_ids(&candidates), vec!["Upstream u2"]);
}

#[test]
fn a_row_absent_or_different_live_is_not_an_adoption_candidate() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha"), upstream("u2", "team-alpha")],
        ..Default::default()
    };
    let mut different = upstream("u1", "team-alpha");
    different.targets.clear();
    let actual = GatewayConfig {
        upstreams: vec![different],
        ..Default::default()
    };

    // `u1` differs (ordinary Modify), `u2` is absent (ordinary Add).
    let candidates =
        adoption_candidates(&desired, &actual, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert!(candidates.is_empty(), "{:?}", candidate_ids(&candidates));
}

#[tokio::test]
async fn a_cached_backup_blocks_adoption() {
    // A cached backup clears `api_spec_id` tags, so it cannot prove a row is
    // not spec-owned — the same reason it blocks every other mutation.
    let desired = GatewayConfig {
        consumers: vec![consumer("c1", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "GET /backup".into(),
            200,
            backup_body(&desired),
            vec![("X-Data-Source".into(), "cached".into())],
        ),
    ]);
    let client = stub_client(url);
    let empty_fence: HashSet<String> = HashSet::new();

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &empty_fence,
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("the run itself is clean; only the claim is withheld");

    assert!(result.adopted.is_empty(), "{:?}", result.adopted);
    assert_eq!(result.adoption_skipped.len(), 1, "{result:?}");
    let message = &result.adoption_skipped[0];
    assert!(message.contains("X-Data-Source: cached"), "{message}");
    let requests = requests.lock().expect("recorded requests");
    assert!(
        requests
            .iter()
            .all(|r| !r.contains("PUT ") && !r.contains("POST ") && !r.contains("DELETE ")),
        "nothing may be claimed from a cached view: {requests:?}"
    );
}

#[tokio::test]
async fn exclusive_mode_records_adoption_without_a_put() {
    // Exclusive ownership is already authoritative for the namespace, so there
    // is nothing to assert. The ledger entry is still written, so the fence is
    // correct if the environment is later switched to `shared`.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let client = stub_client(url);

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("exclusive adoption never touches the gateway");

    assert_eq!(result.adopted.len(), 1);
    assert_eq!(result.adopted[0].id, "u1");
    assert!(result.adoption_skipped.is_empty(), "{result:?}");
    let requests = requests.lock().expect("recorded requests");
    assert!(
        requests.iter().all(|r| r.contains("GET /health")),
        "exclusive adoption issues no confirmation read and no PUT: {requests:?}"
    );
}

#[tokio::test]
async fn a_failed_adoption_put_is_reported_and_not_recorded() {
    // Ownership is recorded only after the gateway acknowledges the claim.
    // Silently continuing would leave the row outside the fence with nothing
    // on screen saying so — which is exactly the failure mode being fixed.
    let desired = GatewayConfig {
        consumers: vec![consumer("c1", "team-alpha")],
        ..Default::default()
    };
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("GET /backup".into(), 200, backup_body(&desired), vec![]),
        (
            "PUT /consumers/c1".into(),
            500,
            r#"{"error":"boom"}"#.into(),
            vec![],
        ),
    ];
    routes.extend(tagged_rows(&desired));
    let (url, _requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);
    let empty_fence: HashSet<String> = HashSet::new();

    let planned_actuals = BTreeMap::from([("team-alpha".to_string(), desired.clone())]);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &empty_fence,
        },
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .expect("a failed claim is an ordinary per-resource failure");

    assert!(result.adopted.is_empty(), "{:?}", result.adopted);
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].contains("Consumer c1 adopt"),
        "{:?}",
        result.errors
    );
    assert!(
        result.into_result().is_err(),
        "an unclaimed row must not report a clean apply"
    );
}

#[test]
fn adoption_summary_line_is_silent_when_nothing_was_adopted() {
    assert_eq!(adoption_summary_line(0), None);
    assert_eq!(
        adoption_summary_line(3).as_deref(),
        Some("Adopted 3 already-matching resource(s) into the ledger")
    );
}

#[tokio::test]
async fn batch_acknowledgement_requires_matching_counts_and_a_commit_status() {
    let exact = r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":1}}"#;
    let cases = [
        (200, exact, true),
        (201, exact, true),
        (202, exact, false),
        (204, "", false),
        (206, exact, false),
        (207, exact, false),
        (299, exact, false),
        (200, "", false),
        (201, "not-json", false),
        (201, "{}", false),
        (201, r#"{"created":{}}"#, false),
        (201, r#"{"created":{"upstreams":1}}"#, false),
        (
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":0}}"#,
            false,
        ),
        (
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":2}}"#,
            false,
        ),
        // The total is correct but the kind is wrong.
        (
            201,
            r#"{"created":{"proxies":1,"consumers":0,"plugin_configs":0,"upstreams":0}}"#,
            false,
        ),
        (
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":"1"}}"#,
            false,
        ),
        (
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":-1}}"#,
            false,
        ),
        (
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":1.5}}"#,
            false,
        ),
        (201, r#"{"created":null}"#, false),
    ];
    for (status, body, acknowledged) in cases {
        let desired = GatewayConfig {
            upstreams: vec![upstream("u1", "team-alpha")],
            ..Default::default()
        };
        let (url, requests) = spawn_recording_gateway(vec![
            ("POST /batch".into(), status, body.into(), vec![]),
            (
                "GET /backup".into(),
                200,
                backup_body(&GatewayConfig::default()),
                vec![],
            ),
        ]);
        let planned_actuals = empty_actuals(&["team-alpha"]);
        let result = apply_api(
            &desired,
            &stub_client_with_retries(url, 3),
            &["team-alpha".into()],
            OwnershipScope::Exclusive,
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(result.created, usize::from(acknowledged), "{status} {body}");
        assert_eq!(result.applied_incremental.len(), usize::from(acknowledged));
        assert!(result.fatal_error.is_none(), "{:?}", result.fatal_error);
        assert_eq!(result.errors.is_empty(), acknowledged);
        assert_eq!(mutation_lines(&requests), vec!["POST /batch HTTP/1.1"]);
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("GET /backup "))
                .count(),
            usize::from(!acknowledged)
        );
        let mut state = StateFile::default();
        record_prune_result(&mut state, &result, &desired);
        assert_eq!(state.resources.len(), usize::from(acknowledged));
        assert_eq!(result.into_result().is_ok(), acknowledged);
    }
}

#[tokio::test]
async fn ambiguous_batch_acknowledgement_uses_authoritative_readback_and_ownership_assertions() {
    for evidence in [
        "exact",
        "absent",
        "partial",
        "different",
        "cached",
        "failed",
        "put-failed",
    ] {
        let desired = GatewayConfig {
            upstreams: vec![upstream("u1", "team-alpha"), upstream("u2", "team-alpha")],
            ..Default::default()
        };
        let mut live = desired.clone();
        match evidence {
            "absent" => live.upstreams.clear(),
            "partial" => live.upstreams.truncate(1),
            "different" => live.upstreams[0].targets.clear(),
            _ => {}
        }
        let headers = if evidence == "cached" {
            vec![("X-Data-Source".into(), "cached".into())]
        } else {
            vec![]
        };
        let mut routes = vec![
            ("POST /batch".into(), 207, "{}".into(), vec![]),
            (
                "GET /backup".into(),
                if evidence == "failed" { 403 } else { 200 },
                backup_body(&live),
                headers,
            ),
            (
                "PUT /upstreams/u2".into(),
                if evidence == "put-failed" { 400 } else { 200 },
                "{}".into(),
                vec![],
            ),
        ];
        routes.extend(tagged_rows(&live));
        let (url, requests) = spawn_recording_gateway(routes);
        let planned_actuals = empty_actuals(&["team-alpha"]);
        let result = apply_api(
            &desired,
            &stub_client_with_retries(url, 3),
            &["team-alpha".into()],
            OwnershipScope::Shared {
                previously_managed: &HashSet::new(),
            },
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        let expected = match evidence {
            "exact" => 2,
            "put-failed" => 1,
            _ => 0,
        };
        assert_eq!(result.created, expected, "{evidence}");
        assert_eq!(result.applied_incremental.len(), expected, "{evidence}");
        assert_eq!(
            result.fatal_error.is_some(),
            matches!(evidence, "partial" | "different" | "cached" | "failed")
        );
        let mut mutations = vec!["POST /batch HTTP/1.1"];
        if matches!(evidence, "exact" | "put-failed") {
            mutations.extend(["PUT /upstreams/u1 HTTP/1.1", "PUT /upstreams/u2 HTTP/1.1"]);
        }
        assert_eq!(mutation_lines(&requests), mutations, "{evidence}");
        let mut state = StateFile::default();
        record_prune_result(&mut state, &result, &desired);
        assert_eq!(state.resources.len(), expected);
        if evidence == "put-failed" {
            assert!(state
                .resources
                .contains_key(&state_key("team-alpha", "Upstream", "u1")));
        }
        assert_eq!(result.into_result().is_ok(), evidence == "exact");
    }
}

#[tokio::test]
async fn invalid_batch_acknowledgement_preserves_prior_namespace_operations() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("first", "alpha"), upstream("second", "team-alpha")],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        (
            "x-ferrum-namespace: alpha".into(),
            201,
            r#"{"created":{"proxies":0,"consumers":0,"plugin_configs":0,"upstreams":1}}"#.into(),
            vec![],
        ),
        ("POST /batch".into(), 207, "{}".into(), vec![]),
        (
            "GET /backup".into(),
            200,
            backup_body(&GatewayConfig::default()),
            vec![("X-Data-Source".into(), "cached".into())],
        ),
    ]);
    let planned_actuals = empty_actuals(&["alpha", "team-alpha"]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["alpha".into(), "team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(result.created, 1);
    assert_eq!(result.applied_incremental.len(), 1);
    assert_eq!(result.applied_incremental[0].id, "first");
    assert!(result.fatal_error.is_some());
    assert_eq!(mutation_lines(&requests), vec!["POST /batch HTTP/1.1"; 2]);
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn uncommitted_cycle_batch_defers_deletes_after_invalid_acknowledgement() {
    let desired = scoped_plugin_desired();
    let actual = GatewayConfig {
        proxies: vec![proxy("old", "team-alpha", None)],
        ..Default::default()
    };
    let (url, requests) = spawn_recording_gateway(vec![
        ("POST /batch".into(), 201, "{}".into(), vec![]),
        ("GET /backup".into(), 200, backup_body(&actual), vec![]),
    ]);
    let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".into()],
        OwnershipScope::Exclusive,
        Some(&planned_actuals),
        Some(&no_extras(&planned_actuals)),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(result.created, 0);
    assert_eq!(result.deleted, 0);
    assert_eq!(result.deletes_deferred, 1);
    assert!(result.applied_incremental.is_empty());
    assert_eq!(result.errors.len(), 1);
    assert_eq!(mutation_lines(&requests), vec!["POST /batch HTTP/1.1"]);
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn malformed_batch_markers_cannot_authorize_pruning_or_ledger_completion() {
    const PRIVATE: &str = "batch-acknowledgement-secret-fixture";
    let counts = serde_json::json!({
        "proxies": 1, "consumers": 0, "plugin_configs": 1, "upstreams": 0
    });
    for body in [
        serde_json::json!({"created": counts, "applied": false, "reason": {"private": PRIVATE}})
            .to_string(),
        format!(r#"{{"created":{counts},"applied":false,"applied":false,"error":"{PRIVATE}"}}"#),
    ] {
        let desired = scoped_plugin_desired();
        let actual = GatewayConfig {
            proxies: vec![proxy("old", "team-alpha", None)],
            ..Default::default()
        };
        let mut state = proxy_ledger(&actual);
        let original_ledger = state.resources.clone();
        let managed = state.resources.keys().cloned().collect::<HashSet<_>>();
        let (url, requests) = spawn_recording_gateway(vec![
            ("POST /batch".into(), 201, body, vec![]),
            ("GET /backup".into(), 200, backup_body(&actual), vec![]),
        ]);
        let planned_actuals = BTreeMap::from([("team-alpha".into(), actual)]);
        let result = apply_api(
            &desired,
            &stub_client_with_retries(url, 3),
            &["team-alpha".into()],
            OwnershipScope::Shared {
                previously_managed: &managed,
            },
            Some(&planned_actuals),
            Some(&no_extras(&planned_actuals)),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!((result.created, result.updated, result.deleted), (0, 0, 0));
        assert_eq!(result.deletes_deferred, 1);
        assert!(result.applied_incremental.is_empty());
        assert!(result.adopted.is_empty());
        assert!(!result.errors.is_empty());
        assert!(!format!("{:?} {:?}", result.errors, result.fatal_error).contains(PRIVATE));
        assert_eq!(mutation_lines(&requests), vec!["POST /batch HTTP/1.1"]);
        record_prune_result(&mut state, &result, &desired);
        state.stamp_last_applied_if_clean(result.fatal_error.is_none() && result.errors.is_empty());
        assert_eq!(state.resources, original_ledger);
        assert!(state.last_applied_at.is_none());
        assert!(result.into_result().is_err());
    }
}

/// Live view and extras for one namespace, decoded the way `cmd_apply`
/// decodes a `/backup` body, so `unmodeled_nested_fields` is populated.
fn decoded_live(
    namespace: &str,
    backup: serde_json::Value,
) -> (GatewayConfig, gitforgeops::http_client::BackupExtras) {
    let snapshot =
        gitforgeops::http_client::BackupSnapshot::from_scoped_body(&backup.to_string(), namespace)
            .unwrap();
    (snapshot.config, snapshot.extras)
}

fn live_upstream(id: &str, namespace: &str, target_extra: serde_json::Value) -> serde_json::Value {
    let mut target = serde_json::json!({"host": "10.0.0.1", "port": 8080});
    if let (Some(target), Some(extra)) = (target.as_object_mut(), target_extra.as_object()) {
        target.extend(extra.clone());
    }
    serde_json::json!({"id": id, "namespace": namespace, "targets": [target]})
}

#[tokio::test]
async fn incremental_apply_refuses_to_rewrite_a_row_carrying_unmodeled_nested_fields() {
    let (alpha_live, alpha_extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [
                live_upstream("u1", "team-alpha", serde_json::json!({"future_target_option": 7})),
                live_upstream("u2", "team-alpha", serde_json::json!({})),
            ]
        }),
    );
    assert_eq!(alpha_extras.unmodeled_nested_fields.len(), 1);
    let (beta_live, beta_extras) = decoded_live(
        "team-b",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream("v1", "team-b", serde_json::json!({}))]
        }),
    );

    // An unrelated field changes on the affected row, on a clean sibling in
    // the same namespace, and on a row in another namespace.
    let mut desired = GatewayConfig {
        upstreams: vec![
            upstream("u1", "team-alpha"),
            upstream("u2", "team-alpha"),
            upstream("v1", "team-b"),
        ],
        ..Default::default()
    };
    for row in &mut desired.upstreams {
        row.algorithm = gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;
    }

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/v1".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&beta_live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([
            ("team-alpha".to_string(), alpha_live),
            ("team-b".to_string(), beta_live),
        ])),
        Some(&BTreeMap::from([
            ("team-alpha".to_string(), alpha_extras),
            ("team-b".to_string(), beta_extras),
        ])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(error.starts_with("[team-alpha] refusing apply"), "{error}");
    assert!(
        error.contains(
            "Upstream 'u1' (namespace 'team-alpha'): .spec.targets[0].future_target_option"
        ),
        "{error}"
    );
    // Nothing in the blocked namespace is written, not even the clean sibling;
    // the other namespace still reconciles.
    assert_eq!(
        mutation_lines(&requests),
        vec!["PUT /upstreams/v1 HTTP/1.1"]
    );
    assert_eq!(result.updated, 1);
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn incremental_apply_may_delete_an_undeclared_row_carrying_unmodeled_nested_fields() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [
                live_upstream("u1", "team-alpha", serde_json::json!({"future_target_option": 7})),
                live_upstream("u2", "team-alpha", serde_json::json!({})),
            ]
        }),
    );
    let mut desired = GatewayConfig {
        upstreams: vec![upstream("u2", "team-alpha")],
        ..Default::default()
    };
    desired.upstreams[0].algorithm =
        gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;

    // The gateway still reports the nested field the typed mirror drops; a
    // delete rewrites nothing, so its read does not refuse it.
    let raw_u1 = live_upstream(
        "u1",
        "team-alpha",
        serde_json::json!({"future_target_option": 7}),
    );
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/u2".into(), 200, "{}".into(), vec![]),
        ("DELETE /upstreams/u1".into(), 204, String::new(), vec![]),
        (
            "GET /upstreams/u1 ".into(),
            200,
            raw_u1.to_string(),
            vec![("ETag".into(), "\"u1-with-future-field\"".into())],
        ),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    let mut lines = mutation_lines(&requests);
    lines.sort();
    assert_eq!(
        lines,
        vec![
            "DELETE /upstreams/u1 HTTP/1.1",
            "PUT /upstreams/u2 HTTP/1.1"
        ]
    );
    let requests = requests.lock().unwrap();
    let delete = requests
        .iter()
        .find(|r| r.starts_with("DELETE /upstreams/u1"))
        .unwrap();
    assert!(
        delete.contains("if-match: \"u1-with-future-field\"\r\n"),
        "{delete}"
    );
}

#[tokio::test]
async fn full_replace_refuses_a_restore_body_that_would_truncate_a_live_row() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [serde_json::json!({
                "id": "u1",
                "namespace": "team-alpha",
                "targets": [{"host": "10.0.0.1", "port": 8080}],
                "health_checks": {"passive": {"future_passive_option": true}}
            })]
        }),
    );
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(
        error.contains("Upstream 'u1' (namespace 'team-alpha'): "),
        "{error}"
    );
    assert!(
        error.contains(".spec.health_checks.passive.future_passive_option"),
        "{error}"
    );
    assert!(mutation_lines(&requests).is_empty());
    assert!(result.fully_replaced_namespaces.is_empty());
}

#[test]
fn unmodeled_nested_field_listing_is_deduplicated_and_bounded() {
    use gitforgeops::http_client::{
        describe_unmodeled_nested_fields, UnmodeledNestedField, MAX_LISTED_UNMODELED_NESTED_FIELDS,
    };
    let field = |id: String| UnmodeledNestedField {
        kind: "Proxy".to_string(),
        namespace: "ferrum".to_string(),
        id,
        path: ".spec.retry.future\noption".to_string(),
    };
    let mut fields = (0..MAX_LISTED_UNMODELED_NESTED_FIELDS + 3)
        .map(|index| field(format!("p{index:03}")))
        .collect::<Vec<_>>();
    fields.push(field("p000".to_string()));

    let entries = describe_unmodeled_nested_fields(&fields);

    assert_eq!(entries.len(), MAX_LISTED_UNMODELED_NESTED_FIELDS + 1);
    assert!(entries[0].starts_with("Proxy 'p000' "), "{entries:?}");
    assert!(entries.iter().all(|entry| !entry.contains('\n')));
    assert_eq!(entries.last().unwrap(), "…and 3 more");

    let exact = describe_unmodeled_nested_fields(&fields[..MAX_LISTED_UNMODELED_NESTED_FIELDS]);
    assert_eq!(exact.len(), MAX_LISTED_UNMODELED_NESTED_FIELDS);
    assert!(!exact.iter().any(|entry| entry.contains("more")));
}

#[tokio::test]
async fn incremental_apply_blocks_only_the_rows_it_will_rewrite() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [
                live_upstream("u1", "team-alpha", serde_json::json!({"future_target_option": 7})),
            ]
        }),
    );
    // Identical to the live row as this build decodes it: no Modify.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let key = state_key("team-alpha", "Upstream", "u1");
    // (case, shared mode, in the ledger, pending create, refused)
    let cases = [
        ("exclusive, unchanged", false, false, false, false),
        (
            "exclusive, unchanged, in the ledger",
            false,
            true,
            false,
            false,
        ),
        ("shared, unchanged, in the ledger", true, true, false, false),
        (
            "exclusive, pending-create assertion",
            false,
            true,
            true,
            true,
        ),
        ("shared, pending-create assertion", true, true, true, true),
        ("shared, adoption", true, false, false, true),
    ];
    for (case, shared, in_ledger, pending, refused) in cases {
        let mut options = ApplyOptions::default();
        if in_ledger {
            options.managed_ledger.insert(key.clone());
        }
        if pending {
            options.pending_create_assertions.insert(key.clone());
        }
        let managed: HashSet<String> = options.managed_ledger.iter().cloned().collect();
        let scope = if shared {
            OwnershipScope::Shared {
                previously_managed: &managed,
            }
        } else {
            OwnershipScope::Exclusive
        };
        let actuals = BTreeMap::from([("team-alpha".to_string(), live.clone())]);
        let live_extras = BTreeMap::from([("team-alpha".to_string(), extras.clone())]);
        let (url, requests) =
            spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
        let result = apply_api(
            &desired,
            &stub_client(url),
            &["team-alpha".to_string()],
            scope,
            Some(&actuals),
            Some(&live_extras),
            &options,
        )
        .await
        .unwrap();

        assert!(mutation_lines(&requests).is_empty(), "{case}");
        if refused {
            assert_eq!(result.errors.len(), 1, "{case}: {:?}", result.errors);
            assert!(
                result.errors[0].contains(
                    "Upstream 'u1' (namespace 'team-alpha'): .spec.targets[0].future_target_option"
                ),
                "{case}: {}",
                result.errors[0]
            );
            assert!(result.adopted.is_empty(), "{case}");
        } else {
            assert!(result.errors.is_empty(), "{case}: {:?}", result.errors);
        }
    }
}

#[tokio::test]
async fn incremental_apply_refuses_a_live_view_supplied_without_its_extras() {
    let (url, requests) = spawn_recording_gateway(vec![]);
    let error = apply_api(
        &GatewayConfig::default(),
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&empty_actuals(&["team-alpha"])),
        None,
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("backup extras"), "{error}");
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn full_replace_refuses_a_preserved_spec_owned_row_carrying_unmodeled_nested_fields() {
    // The repository declares only `repo-upstream`, but the restore body also
    // carries the live spec-owned graph, and `/restore` rewrites every row.
    let (desired, actual) = spec_owned_graph();
    let mut extras = spec_extras(&["spec-a"]);
    let field = gitforgeops::http_client::UnmodeledNestedField {
        kind: "Upstream".to_string(),
        namespace: "team-alpha".to_string(),
        id: "spec-upstream".to_string(),
        path: ".spec.targets[0].future_target_option".to_string(),
    };
    extras.unmodeled_nested_fields.push(field);

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), actual)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].contains(
            "Upstream 'spec-upstream' (namespace 'team-alpha'): .spec.targets[0].future_target_option"
        ),
        "{}",
        result.errors[0]
    );
    assert!(mutation_lines(&requests).is_empty());
    assert!(result.fully_replaced_namespaces.is_empty());
}

/// [`live_upstream`] plus one unknown top-level field, which the live decode
/// keeps in the row's flattened `extra` map.
fn live_upstream_with_top_level_field(id: &str, namespace: &str) -> serde_json::Value {
    let mut row = live_upstream(id, namespace, serde_json::json!({}));
    row["future_upstream_option"] = serde_json::json!(7);
    row
}

#[tokio::test]
async fn incremental_apply_refuses_to_modify_a_row_carrying_an_undeclared_top_level_field() {
    let (alpha_live, alpha_extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [
                live_upstream_with_top_level_field("u1", "team-alpha"),
                live_upstream("u2", "team-alpha", serde_json::json!({})),
            ]
        }),
    );
    assert!(alpha_extras.unmodeled_nested_fields.is_empty());
    let (beta_live, beta_extras) = decoded_live(
        "team-b",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream("v1", "team-b", serde_json::json!({}))]
        }),
    );
    let mut desired = GatewayConfig {
        upstreams: vec![
            upstream("u1", "team-alpha"),
            upstream("u2", "team-alpha"),
            upstream("v1", "team-b"),
        ],
        ..Default::default()
    };
    for row in &mut desired.upstreams {
        row.algorithm = gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;
    }

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/v1".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&beta_live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string(), "team-b".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([
            ("team-alpha".to_string(), alpha_live),
            ("team-b".to_string(), beta_live),
        ])),
        Some(&BTreeMap::from([
            ("team-alpha".to_string(), alpha_extras),
            ("team-b".to_string(), beta_extras),
        ])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    // The PUT would be built from the declaration, which lacks the field, and
    // the gateway would reset it. The whole namespace is refused instead.
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(error.starts_with("[team-alpha] refusing apply"), "{error}");
    assert!(
        error.contains("Upstream 'u1' (namespace 'team-alpha'): .spec.future_upstream_option"),
        "{error}"
    );
    assert!(error.contains("FERRUM_ALLOW_UNKNOWN_FIELDS"), "{error}");
    assert_eq!(
        mutation_lines(&requests),
        vec!["PUT /upstreams/v1 HTTP/1.1"]
    );
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn an_unchanged_row_carrying_an_undeclared_top_level_field_is_not_refused() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream_with_top_level_field("u1", "team-alpha")]
        }),
    );
    // Not drift and not adoptable (adoption needs strict equality), so
    // nothing writes the row and nothing can drop the field.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(mutation_lines(&requests).is_empty());
}

#[tokio::test]
async fn a_top_level_field_the_repository_declares_is_written_not_refused() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream_with_top_level_field("u1", "team-alpha")]
        }),
    );
    // What `FERRUM_ALLOW_UNKNOWN_FIELDS=true` lets a repository declare.
    let mut declared = upstream("u1", "team-alpha");
    declared.algorithm = gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;
    declared
        .extra
        .insert("future_upstream_option".to_string(), serde_json::json!(7));
    let desired = GatewayConfig {
        upstreams: vec![declared],
        ..Default::default()
    };

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/u1".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.updated, 1);
    let put = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| request.starts_with("PUT /upstreams/u1"))
        .cloned()
        .expect("PUT request");
    assert!(put.contains("\"future_upstream_option\":7"), "{put}");
}

/// Edge v0.9.9's `websocket_permessage_deflate` used to decode into the live
/// row's `extra`, so apply refused the whole namespace whenever it rewrote a
/// proxy carrying a non-default value. It is modeled now: the live decode
/// types it, nothing is refused, and the declared value is written.
#[tokio::test]
async fn a_live_websocket_permessage_deflate_is_modeled_and_written_not_refused() {
    use gitforgeops::config::schema::WebSocketPermessageDeflate;

    let mut live_row = serde_json::to_value(proxy("p1", "team-alpha", None)).unwrap();
    live_row["websocket_permessage_deflate"] = serde_json::json!("terminate");
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({"version": "1", "proxies": [live_row]}),
    );
    assert!(extras.unmodeled_nested_fields.is_empty());
    assert!(
        live.proxies[0].extra.is_empty(),
        "{:?}",
        live.proxies[0].extra
    );
    assert_eq!(
        live.proxies[0].websocket_permessage_deflate,
        WebSocketPermessageDeflate::Terminate
    );

    let mut declared = proxy("p1", "team-alpha", None);
    declared.websocket_permessage_deflate = WebSocketPermessageDeflate::Terminate;
    declared.backend_port = 8081;
    let desired = GatewayConfig {
        proxies: vec![declared],
        ..Default::default()
    };

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /proxies/p1".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.updated, 1);
    let put = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| request.starts_with("PUT /proxies/p1"))
        .cloned()
        .expect("PUT request");
    assert!(
        put.contains("\"websocket_permessage_deflate\":\"terminate\""),
        "{put}"
    );
}

#[tokio::test]
async fn full_replace_refuses_a_restore_body_that_would_drop_an_undeclared_top_level_field() {
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream_with_top_level_field("u1", "team-alpha")]
        }),
    );
    // Identical apart from the field: `/restore` still re-creates the row.
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0]
            .contains("Upstream 'u1' (namespace 'team-alpha'): .spec.future_upstream_option"),
        "{}",
        result.errors[0]
    );
    assert!(mutation_lines(&requests).is_empty());
    assert!(result.fully_replaced_namespaces.is_empty());
}

#[tokio::test]
async fn full_replace_carries_a_preserved_spec_owned_row_top_level_field_verbatim() {
    // The spec-owned rows in the restore body are copied from the live view,
    // `extra` included, so their top-level fields survive and do not block.
    let (desired, mut actual) = spec_owned_graph();
    actual.upstreams[0]
        .extra
        .insert("future_upstream_option".to_string(), serde_json::json!(7));
    let extras = spec_extras(&["spec-a"]);
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), actual)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.fully_replaced_namespaces, vec!["team-alpha"]);
    let restore = requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| request.contains("POST /restore?confirm=true"))
        .cloned()
        .expect("restore request");
    assert!(
        restore.contains("\"future_upstream_option\":7"),
        "{restore}"
    );
}

#[tokio::test]
async fn shared_apply_does_not_refuse_a_declared_row_adoption_will_not_write() {
    // Outside the ledger and carrying an unmodeled nested field, but its live
    // copy also has an undeclared top-level field, so it differs from the
    // declaration: `adoption_candidates` skips it and no Modify exists. The
    // run writes nothing to it, so there is nothing to refuse.
    let mut row = live_upstream(
        "u1",
        "team-alpha",
        serde_json::json!({"future_target_option": 7}),
    );
    row["future_upstream_option"] = serde_json::json!(7);
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({"version": "1", "upstreams": [row]}),
    );
    assert_eq!(extras.unmodeled_nested_fields.len(), 1);
    let desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha")],
        ..Default::default()
    };
    let managed = HashSet::new();

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.adopted.is_empty());
    assert!(mutation_lines(&requests).is_empty());
}

#[tokio::test]
async fn preflight_returns_every_namespace_the_apply_will_refuse() {
    let (alpha_live, alpha_extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream_with_top_level_field("u1", "team-alpha")]
        }),
    );
    let mut u1 = upstream("u1", "team-alpha");
    u1.algorithm = gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;
    // `spec-ns` declares a row an API spec owns; `clean` has nothing to refuse.
    let conflicting = proxy("shared", "spec-ns", None);
    let mut spec_owned = conflicting.clone();
    spec_owned.api_spec_id = Some("spec-a".to_string());
    let desired = GatewayConfig {
        proxies: vec![conflicting],
        upstreams: vec![u1, upstream("fresh", "clean")],
        ..Default::default()
    };
    let namespaces = [
        "clean".to_string(),
        "spec-ns".to_string(),
        "team-alpha".to_string(),
    ];
    let actuals = BTreeMap::from([
        ("clean".to_string(), GatewayConfig::default()),
        (
            "spec-ns".to_string(),
            GatewayConfig {
                proxies: vec![spec_owned],
                ..Default::default()
            },
        ),
        ("team-alpha".to_string(), alpha_live),
    ]);
    let mut extras = no_extras(&actuals);
    extras.remove(&namespaces[2]);
    extras.insert("team-alpha".to_string(), alpha_extras);

    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);
    let client = stub_client(url);
    let blocked = gitforgeops::apply::preflight_api_apply(
        &desired,
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(
        blocked.keys().collect::<Vec<_>>(),
        vec!["spec-ns", "team-alpha"]
    );
    assert!(blocked["spec-ns"].contains("API-spec-owned"), "{blocked:?}");
    assert!(
        blocked["team-alpha"].contains(".spec.future_upstream_option"),
        "{blocked:?}"
    );
    assert!(mutation_lines(&requests).is_empty());

    // The preview's variant reports the same set without probing `/health`.
    let preview = gitforgeops::apply::apply_blocked_namespaces(
        &desired,
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(preview, blocked);
    assert_eq!(
        requests.lock().unwrap().len(),
        1,
        "only the preflight's /health"
    );
}

/// Two namespaces whose declared upstream differs from live, so an unrefused
/// apply PUTs one row in each.
fn two_modified_namespaces() -> (
    GatewayConfig,
    Vec<String>,
    BTreeMap<String, GatewayConfig>,
    BTreeMap<String, gitforgeops::http_client::BackupExtras>,
) {
    let (alpha_live, alpha_extras) = decoded_live(
        "team-alpha",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream("u1", "team-alpha", serde_json::json!({}))]
        }),
    );
    let (beta_live, beta_extras) = decoded_live(
        "team-b",
        serde_json::json!({
            "version": "1",
            "upstreams": [live_upstream("v1", "team-b", serde_json::json!({}))]
        }),
    );
    let mut desired = GatewayConfig {
        upstreams: vec![upstream("u1", "team-alpha"), upstream("v1", "team-b")],
        ..Default::default()
    };
    for row in &mut desired.upstreams {
        row.algorithm = gitforgeops::config::schema::LoadBalancerAlgorithm::LeastConnections;
    }
    let namespaces = vec!["team-alpha".to_string(), "team-b".to_string()];
    let actuals = BTreeMap::from([
        ("team-alpha".to_string(), alpha_live),
        ("team-b".to_string(), beta_live),
    ]);
    let extras = BTreeMap::from([
        ("team-alpha".to_string(), alpha_extras),
        ("team-b".to_string(), beta_extras),
    ]);
    (desired, namespaces, actuals, extras)
}

#[tokio::test]
async fn incremental_apply_refuses_a_namespace_the_caller_preflight_refused() {
    let (desired, namespaces, actuals, extras) = two_modified_namespaces();
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_actuals(&actuals));
    let (url, requests) = spawn_recording_gateway(routes);

    // Nothing in the inputs themselves blocks `team-alpha`: the verdict comes
    // only from the caller, as it does when `cmd_apply` withheld allocation
    // for a namespace its preflight refused.
    let result = apply_api(
        &desired,
        &stub_client(url),
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions {
            refused_namespaces: BTreeMap::from([(
                "team-alpha".to_string(),
                "refused by the preflight".to_string(),
            )]),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        result.errors,
        vec!["[team-alpha] refused by the preflight".to_string()]
    );
    assert_eq!(result.updated, 1);
    assert_eq!(
        mutation_lines(&requests),
        vec!["PUT /upstreams/v1 HTTP/1.1"]
    );
    assert!(result.into_result().is_err());
}

#[tokio::test]
async fn full_replace_refuses_a_namespace_the_caller_preflight_refused() {
    let (desired, _, actuals, extras) = two_modified_namespaces();
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("POST /restore".into(), 200, "{}".into(), vec![]),
    ]);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            refused_namespaces: BTreeMap::from([(
                "team-alpha".to_string(),
                "refused by the preflight".to_string(),
            )]),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        result.errors,
        vec!["[team-alpha] refused by the preflight".to_string()]
    );
    assert!(result.fully_replaced_namespaces.is_empty());
    assert!(mutation_lines(&requests).is_empty());
}

/// `team-alpha` declares a new Consumer whose API key is still spelled as its
/// broker placeholder; `team-b` modifies an upstream.
fn placeholder_consumer_inputs() -> (
    GatewayConfig,
    Vec<String>,
    BTreeMap<String, GatewayConfig>,
    BTreeMap<String, gitforgeops::http_client::BackupExtras>,
) {
    let (mut desired, namespaces, mut actuals, extras) = two_modified_namespaces();
    desired.upstreams.retain(|row| row.namespace == "team-b");
    actuals.insert("team-alpha".to_string(), GatewayConfig::default());
    let placeholder: Consumer = serde_json::from_value(serde_json::json!({
        "id": "c1",
        "username": "c1",
        "namespace": "team-alpha",
        "credentials": {"keyauth": {"key": "${gh-env-secret:alloc=generate}"}},
    }))
    .expect("consumer fixture");
    desired.consumers.push(placeholder);
    (desired, namespaces, actuals, extras)
}

#[tokio::test]
async fn apply_refuses_a_namespace_whose_credential_slot_still_holds_its_placeholder() {
    let (desired, namespaces, actuals, extras) = placeholder_consumer_inputs();
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_actuals(&actuals));
    let (url, requests) = spawn_recording_gateway(routes);
    let client = stub_client(url);

    // Before allocation a slot awaiting its value legitimately holds the
    // placeholder, so the preflight and the preview do not refuse it.
    let blocked = gitforgeops::apply::preflight_api_apply(
        &desired,
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(blocked.is_empty(), "{blocked:?}");

    let result = apply_api(
        &desired,
        &client,
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(error.starts_with("[team-alpha] refusing apply"), "{error}");
    assert!(error.contains("`team-alpha/c1/keyauth/key`"), "{error}");
    assert!(error.contains("unresolved"), "{error}");
    assert!(!error.contains("alloc=generate"), "{error}");
    assert_eq!(result.created, 0);
    assert_eq!(result.updated, 1);
    assert_eq!(
        mutation_lines(&requests),
        vec!["PUT /upstreams/v1 HTTP/1.1"]
    );
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| !request.contains("gh-env-secret")));
}

#[tokio::test]
async fn full_replace_refuses_a_restore_body_carrying_an_unresolved_placeholder() {
    let (desired, _, actuals, extras) = placeholder_consumer_inputs();
    let (url, requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("POST /restore".into(), 200, "{}".into(), vec![]),
    ]);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(
        result.errors[0].contains("`team-alpha/c1/keyauth/key`"),
        "{}",
        result.errors[0]
    );
    assert!(result.fully_replaced_namespaces.is_empty());
    assert!(mutation_lines(&requests).is_empty());
}

#[tokio::test]
async fn a_resolved_credential_is_written_normally() {
    let (mut desired, namespaces, actuals, extras) = placeholder_consumer_inputs();
    desired.consumers[0].credentials = BTreeMap::from([(
        "keyauth".to_string(),
        serde_json::json!({"key": "resolved-value-aaaaaaaaaaaaaaaa"}),
    )]);
    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        ("PUT /upstreams/".into(), 200, "{}".into(), vec![]),
    ];
    routes.extend(tagged_actuals(&actuals));
    let (url, requests) = spawn_recording_gateway(routes);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(
        !result.errors.iter().any(|e| e.contains("unresolved")),
        "{:?}",
        result.errors
    );
    assert!(
        requests.lock().unwrap().iter().any(|request| {
            request.starts_with("POST /batch")
                && request.contains("resolved-value-aaaaaaaaaaaaaaaa")
                && !request.contains("gh-env-secret")
        }),
        "the resolved credential was included in the batch without its placeholder"
    );
}

#[tokio::test]
async fn apply_refuses_an_unresolved_plugin_config_secret_before_any_write() {
    let placeholder = "${gh-env-secret:alloc=require}";
    let mut desired = GatewayConfig {
        plugin_configs: vec![plugin_config("pc1", "team-alpha", "p1", None)],
        ..Default::default()
    };
    desired.plugin_configs[0].plugin_name = "opa".to_string();
    desired.plugin_configs[0].config = serde_json::json!({
        "headers": {"authorization": placeholder}
    });
    let namespaces = vec!["team-alpha".to_string()];
    let actuals = empty_actuals(&["team-alpha"]);
    let extras = no_extras(&actuals);
    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(
        error.contains("team-alpha/pc1/@plugin/opa/config/headers/authorization"),
        "{error}"
    );
    assert!(!error.contains(placeholder), "{error}");
    assert_eq!(result.created, 0);
    assert!(mutation_lines(&requests).is_empty());
}

#[tokio::test]
async fn apply_refuses_an_unresolved_service_discovery_secret_before_any_write() {
    let placeholder = "${gh-env-secret:alloc=require}";
    let desired = GatewayConfig {
        upstreams: vec![serde_json::from_value(serde_json::json!({
            "id": "u1",
            "namespace": "team-alpha",
            "targets": [{"host": "10.0.0.1", "port": 8080}],
            "service_discovery": {
                "provider": "consul",
                "consul": {
                    "address": "http://consul.internal:8500",
                    "service_name": "api",
                    "token": placeholder
                }
            }
        }))
        .expect("upstream fixture")],
        ..Default::default()
    };
    let namespaces = vec!["team-alpha".to_string()];
    let actuals = empty_actuals(&["team-alpha"]);
    let extras = no_extras(&actuals);
    let (url, requests) =
        spawn_recording_gateway(vec![("GET /health".into(), 200, HEALTHY.into(), vec![])]);

    let result = apply_api(
        &desired,
        &stub_client(url),
        &namespaces,
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(
        error.contains("team-alpha/u1/@service-discovery/consul/token"),
        "{error}"
    );
    assert!(!error.contains(placeholder), "{error}");
    assert_eq!(result.created, 0);
    assert!(mutation_lines(&requests).is_empty());
}

/// A full replacement carries preserved live spec-owned rows the repository
/// never named. Their secrets travel in the restore request, so they are
/// registered before it is sent: a later response reflecting one (a
/// `/cluster` message on the convergence line) is scrubbed.
#[tokio::test]
async fn full_replace_registers_the_secrets_of_preserved_live_rows() {
    const PRESERVED: &str = "zq7-preserved-spec-plugin-secret-01";
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let (desired, mut actual) = spec_owned_graph();
    actual.plugin_configs[0].config = serde_json::json!({ "api_key": PRESERVED });
    assert!(desired
        .plugin_configs
        .iter()
        .all(|plugin| !plugin.config.to_string().contains(PRESERVED)));
    let reflected = format!("convergence: mode=database (echo {PRESERVED})");
    let extras = spec_extras(&["spec-a"]);
    let (url, _requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);
    apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), actual)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("restore succeeds");
    assert_eq!(
        gitforgeops::display::scrub_text(&reflected),
        "convergence: mode=database (echo [REDACTED])"
    );
}

/// A live PluginConfig whose trigger uses Edge's `external_identity` /
/// `external_identity_authority` predicates decodes with no unmodeled nested
/// field, so apply rewrites it (carrying both predicates) instead of refusing
/// the namespace.
#[tokio::test]
async fn incremental_apply_rewrites_a_row_with_external_identity_trigger_predicates() {
    let trigger = serde_json::json!({"when": {"all": [
        {"match": {"external_identity": {
            "presence": "present",
            "value": {"exact": ["partner-service"]}
        }}},
        {"match": {"external_identity_authority": [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ]}}
    ]}});
    let row = serde_json::json!({
        "id": "partner-limit",
        "namespace": "team-alpha",
        "plugin_name": "rate_limiting",
        "config": {},
        "scope": "global",
        "enabled": true,
        "trigger": trigger,
    });
    let (live, extras) = decoded_live(
        "team-alpha",
        serde_json::json!({"version": "1", "plugin_configs": [row]}),
    );
    assert!(
        extras.unmodeled_nested_fields.is_empty(),
        "{:?}",
        extras.unmodeled_nested_fields
    );

    let mut desired = live.clone();
    desired.plugin_configs[0].enabled = false;

    let mut routes = vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "PUT /plugins/config/partner-limit".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ];
    routes.extend(tagged_rows(&live));
    let (url, requests) = spawn_recording_gateway(routes);
    let result = apply_api(
        &desired,
        &stub_client(url),
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([("team-alpha".to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.updated, 1);
    let requests = requests.lock().unwrap();
    let put = requests
        .iter()
        .find(|request| request.starts_with("PUT /plugins/config/partner-limit"))
        .expect("plugin rewrite");
    let body: serde_json::Value =
        serde_json::from_str(put.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["trigger"], trigger);
    assert_eq!(body["enabled"], false);
}

/// #803: a `full_replace` run reports the change set the diff found (what
/// `plan` previews), not every row the restore payload carries. A pruned
/// unmanaged row counts as deleted, and an in-sync re-run reports nothing.
#[tokio::test]
async fn full_replace_reports_the_planned_changes_not_the_payload_size() {
    let live_proxy = |id: &str| proxy(id, "team-alpha", None);
    let mut changed = live_proxy("changed");
    changed.backend_port = 9090;
    let desired = GatewayConfig {
        proxies: vec![live_proxy("kept"), changed.clone()],
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let live = GatewayConfig {
        proxies: vec![
            live_proxy("kept"),
            live_proxy("changed"),
            live_proxy("manual"),
        ],
        ..Default::default()
    };
    let in_sync = GatewayConfig {
        proxies: vec![live_proxy("kept"), changed],
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };

    for (actual, expected) in [(live, (1, 1, 1)), (in_sync, (0, 0, 0))] {
        let (url, requests) = spawn_recording_gateway(vec![
            ("GET /health".into(), 200, HEALTHY.into(), vec![]),
            (
                "POST /restore?confirm=true".into(),
                200,
                "{}".into(),
                vec![],
            ),
        ]);
        let client = stub_client(url);
        let actuals = BTreeMap::from([("team-alpha".to_string(), actual)]);
        let result = apply_api(
            &desired,
            &client,
            &["team-alpha".to_string()],
            OwnershipScope::Exclusive,
            Some(&actuals),
            Some(&BTreeMap::from([(
                "team-alpha".to_string(),
                gitforgeops::http_client::BackupExtras::default(),
            )])),
            &ApplyOptions {
                strategy: gitforgeops::config::ApplyStrategy::FullReplace,
                ..Default::default()
            },
        )
        .await
        .expect("the namespace restores");

        assert_eq!(
            (result.created, result.updated, result.deleted),
            expected,
            "{result:?}"
        );
        assert_eq!(result.fully_replaced_namespaces, vec!["team-alpha"]);
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.contains("POST /restore")),
            "the namespace is still restored"
        );
    }
}

/// #803: with `--confirm-api-spec-deletion` the restore prunes the live
/// spec-owned graph, and the run reports those rows as deleted; without it
/// the restore carries them over and they are not changes.
#[tokio::test]
async fn full_replace_counts_confirmed_spec_owned_prunes_as_deleted() {
    let desired = GatewayConfig {
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    let live = GatewayConfig {
        proxies: vec![proxy("spec-proxy", "team-alpha", Some("spec-a"))],
        upstreams: vec![upstream("repo-upstream", "team-alpha")],
        ..Default::default()
    };
    for (confirm, route, expected) in [
        (
            true,
            "POST /restore?confirm=true&confirm_api_spec_deletion=true",
            (0, 0, 1),
        ),
        (false, "POST /restore?confirm=true", (0, 0, 0)),
    ] {
        let (url, _requests) = spawn_recording_gateway(vec![
            ("GET /health".into(), 200, HEALTHY.into(), vec![]),
            (route.into(), 200, "{}".into(), vec![]),
        ]);
        let client = stub_client(url);
        let result = apply_api(
            &desired,
            &client,
            &["team-alpha".to_string()],
            OwnershipScope::Exclusive,
            Some(&BTreeMap::from([("team-alpha".to_string(), live.clone())])),
            Some(&BTreeMap::from([(
                "team-alpha".to_string(),
                spec_extras(&["spec-a"]),
            )])),
            &ApplyOptions {
                strategy: gitforgeops::config::ApplyStrategy::FullReplace,
                confirm_api_spec_deletion: confirm,
                ..Default::default()
            },
        )
        .await
        .expect("the namespace restores");
        assert_eq!(
            (result.created, result.updated, result.deleted),
            expected,
            "confirm={confirm}: {result:?}"
        );
        assert!(result.errors.is_empty(), "{result:?}");
        assert_eq!(result.fully_replaced_namespaces, vec!["team-alpha"]);
    }
}

/// #803: the counts are the diff's, measured before the restore. A
/// difference the gateway normalizes on write (here a host name's case) is
/// an update every run, exactly as `plan` lists it.
#[tokio::test]
async fn full_replace_counts_a_gateway_normalized_difference_as_plan_shows_it() {
    let mut desired_proxy = proxy("upper", "team-alpha", None);
    desired_proxy.backend_host = "LOCALHOST".to_string();
    let mut live_proxy = desired_proxy.clone();
    live_proxy.backend_host = "localhost".to_string();
    let desired = GatewayConfig {
        proxies: vec![desired_proxy],
        ..Default::default()
    };
    let live = GatewayConfig {
        proxies: vec![live_proxy],
        ..Default::default()
    };
    let planned = gitforgeops::diff::compute_diff(&desired, &live).expect("the diff computes");
    let (url, _requests) = spawn_recording_gateway(vec![
        ("GET /health".into(), 200, HEALTHY.into(), vec![]),
        (
            "POST /restore?confirm=true".into(),
            200,
            "{}".into(),
            vec![],
        ),
    ]);
    let client = stub_client(url);
    let result = apply_api(
        &desired,
        &client,
        &["team-alpha".to_string()],
        OwnershipScope::Exclusive,
        Some(&BTreeMap::from([("team-alpha".to_string(), live)])),
        Some(&BTreeMap::from([(
            "team-alpha".to_string(),
            gitforgeops::http_client::BackupExtras::default(),
        )])),
        &ApplyOptions {
            strategy: gitforgeops::config::ApplyStrategy::FullReplace,
            ..Default::default()
        },
    )
    .await
    .expect("the namespace restores");
    assert_eq!(planned.len(), 1, "{planned:?}");
    assert_eq!((result.created, result.updated, result.deleted), (0, 1, 0));
    assert_eq!(result.fully_replaced_namespaces, vec!["team-alpha"]);
}

/// The replay follows scoped configs as the plan moves them: a config taken
/// off one proxy and given to another, a repeated association, a target the
/// gateway does not have, and proxies in another namespace under the same ids.
#[test]
fn scoped_plugin_moves_report_exactly_the_proxies_they_uncover() {
    use gitforgeops::apply::unprotected_transitions;
    use gitforgeops::config::schema::PluginScope;

    let scoped = |id: &str, proxy_id: &str| {
        let mut plugin = guard_plugin(id, "key_auth", PluginScope::Proxy);
        plugin.proxy_id = Some(proxy_id.to_string());
        plugin
    };
    let row = |id: &str, plugins: &[&str]| listing(proxy(id, "team-alpha", None), plugins);
    let mut foreign = row("p1", &["moves", "group"]);
    foreign.namespace = "team-beta".to_string();
    let actual = GatewayConfig {
        proxies: vec![
            row("p3", &["group", "group"]),
            row("p1", &["moves"]),
            row("p2", &["group"]),
            row("p4", &["orphaned"]),
            foreign,
        ],
        plugin_configs: vec![
            scoped("moves", "p1"),
            scoped("orphaned", "p4"),
            guard_plugin("group", "key_auth", PluginScope::ProxyGroup),
        ],
        ..Default::default()
    };
    // `moves` leaves p1 for p2, whose own guard `group` turns into a config of
    // p3 alone; `added` protects p1 once its proxy row is written. `orphaned`
    // goes to a proxy that does not exist and `spare` replaces it on p4.
    let mut desired = GatewayConfig {
        proxies: vec![
            row("p1", &["added"]),
            row("p2", &["moves"]),
            row("p3", &["group"]),
            row("p4", &["spare"]),
        ],
        plugin_configs: vec![
            scoped("moves", "p2"),
            guard_plugin("added", "key_auth", PluginScope::ProxyGroup),
            guard_plugin("spare", "key_auth", PluginScope::ProxyGroup),
            scoped("group", "p3"),
            scoped("orphaned", "gone"),
        ],
        ..Default::default()
    };
    let transitions = |desired: &GatewayConfig| {
        let diffs: Vec<_> = ["moves", "group", "orphaned"]
            .iter()
            .map(|id| ("PluginConfig", *id, DiffAction::Modify))
            .chain(["added", "spare"].map(|id| ("PluginConfig", id, DiffAction::Add)))
            .chain(["p1", "p2", "p3", "p4"].map(|id| ("Proxy", id, DiffAction::Modify)))
            .map(
                |(kind, id, action)| gitforgeops::diff::resource_diff::ResourceDiff {
                    action,
                    kind: kind.to_string(),
                    id: id.to_string(),
                    namespace: "team-alpha".to_string(),
                    details: Vec::new(),
                    provisioned_by: None,
                },
            )
            .collect();
        unprotected_transitions(
            &ApplyStrategy::Incremental,
            [("team-alpha", desired, &actual)],
            &diffs,
            &Default::default(),
        )
        .remove("team-alpha")
    };
    assert_eq!(
        transitions(&desired).as_deref(),
        Some(
            "update of PluginConfig `moves` (proxies `p1`); \
             update of PluginConfig `orphaned` (proxies `p4`)"
        ),
        "p2 already has `moves` when `group` leaves it"
    );

    // Without `moves` to cover it, `group` leaving p2 is the gap instead.
    desired.plugin_configs[0].proxy_id = Some("p1".to_string());
    let reported = transitions(&desired).expect("a gap");
    assert!(
        !reported.contains("`moves`"),
        "an update that keeps its target uncovers nothing: {reported}"
    );
}

/// Every refusal of an inconsistent spec-owned graph, with several specs so
/// that the first one in id order is the one reported.
#[test]
fn full_replace_names_the_first_inconsistent_spec_of_several() {
    let graph = || {
        let mut actual = GatewayConfig::default();
        // Document order is not id order.
        for spec in ["c", "a", "b"] {
            let owner = format!("spec-{spec}");
            let mut row = listing(
                proxy(&format!("proxy-{spec}"), "team-alpha", Some(&owner)),
                &[&format!("plugin-{spec}")],
            );
            row.upstream_id = Some(format!("upstream-{spec}"));
            actual.proxies.push(row);
            let mut pool = upstream(&format!("upstream-{spec}"), "team-alpha");
            pool.api_spec_id = Some(owner.clone());
            actual.upstreams.push(pool);
            actual.plugin_configs.push(plugin_config(
                &format!("plugin-{spec}"),
                "team-alpha",
                &format!("proxy-{spec}"),
                Some(&owner),
            ));
        }
        actual
    };
    let items = ["a", "b", "c"].map(|spec| {
        serde_json::json!({
            "id": format!("spec-{spec}"),
            "namespace": "team-alpha",
            "proxy_id": format!("proxy-{spec}"),
        })
    });
    let extras = gitforgeops::http_client::BackupExtras {
        api_specs: Some(serde_json::json!({ "items": items })),
        ..Default::default()
    };
    let merge = |desired: &GatewayConfig, actual: &GatewayConfig| {
        preserve_spec_owned_graph(desired, actual, &extras, "team-alpha")
            .map(|merged| {
                merged
                    .proxies
                    .into_iter()
                    .map(|proxy| proxy.id)
                    .collect::<Vec<_>>()
            })
            .map_err(|error| error.to_string())
    };
    let refused = |desired: &GatewayConfig, actual: &GatewayConfig, expected: &str| {
        let error = merge(desired, actual).unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
    };
    let none = GatewayConfig::default();

    // The same ids in another namespace are no conflict.
    let mut elsewhere = GatewayConfig {
        proxies: vec![proxy("proxy-a", "team-beta", None)],
        upstreams: vec![upstream("upstream-a", "team-beta")],
        ..Default::default()
    };
    assert_eq!(
        merge(&elsewhere, &graph()).unwrap(),
        ["proxy-a", "proxy-c", "proxy-a", "proxy-b"]
    );
    elsewhere.upstreams[0].namespace = "team-alpha".to_string();
    refused(&elsewhere, &graph(), "upstream-a");

    // Two proxies route to foreign pools; `spec-b` comes before `spec-c`, and
    // the first of its two foreign proxies in document order is named.
    let routed = |id: &str, pool: &str| {
        let mut row = proxy(id, "team-alpha", None);
        row.upstream_id = Some(pool.to_string());
        row
    };
    let foreign = GatewayConfig {
        proxies: vec![
            routed("z-first", "upstream-c"),
            routed("y-second", "upstream-b"),
            routed("x-third", "upstream-b"),
        ],
        ..Default::default()
    };
    refused(
        &foreign,
        &graph(),
        "spec-owned upstream `upstream-b` for API spec `spec-b` is referenced by foreign proxy `y-second`",
    );

    let mut broken = graph();
    broken.proxies.retain(|proxy| proxy.id != "proxy-b");
    broken.plugin_configs[0].scope = gitforgeops::config::schema::PluginScope::Global;
    refused(
        &none,
        &broken,
        "API spec `spec-b` must have exactly one tagged owning proxy `proxy-b`",
    );

    let mut broken = graph();
    let mut second = upstream("upstream-a2", "team-alpha");
    second.api_spec_id = Some("spec-a".to_string());
    broken.upstreams.push(second);
    refused(&none, &broken, "API spec `spec-a` has 2 tagged upstreams");

    let mut broken = graph();
    broken.proxies[2].plugins.clear();
    refused(
        &none,
        &broken,
        "spec-owned plugin config `plugin-b` is not a valid association on API spec `spec-b`",
    );
}
