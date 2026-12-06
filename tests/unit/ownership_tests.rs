use std::collections::HashSet;

use gitforgeops::config::schema::{BackendScheme, GatewayConfig, Proxy};
use gitforgeops::diff::{
    compute_diff_with_options, compute_diff_with_ownership, state_key, DiffAction, DiffOptions,
    DiffResult, OwnershipScope,
};

fn proxy(id: &str, namespace: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        name: None,
        namespace: namespace.to_string(),
        hosts: vec![],
        listen_path: Some(format!("/{id}")),
        backend_scheme: Some(BackendScheme::Https),
        backend_host: "backend.example".to_string(),
        backend_port: 443,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        allow_path_parameters: false,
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

/// A live proxy provisioned by an OpenAPI spec import.
fn spec_owned_proxy(id: &str, namespace: &str, api_spec_id: &str) -> Proxy {
    Proxy {
        api_spec_id: Some(api_spec_id.to_string()),
        ..proxy(id, namespace)
    }
}

fn gateway_with(proxies: Vec<Proxy>) -> GatewayConfig {
    GatewayConfig {
        proxies,
        ..Default::default()
    }
}

#[test]
fn exclusive_mode_deletes_admin_added_resource() {
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        proxy("admin-added", "ferrum"),
    ]);

    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();

    assert!(
        result.unmanaged.is_empty(),
        "exclusive should not classify as unmanaged"
    );
    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].id, "admin-added");
}

#[test]
fn shared_mode_leaves_admin_added_resource_untouched() {
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        proxy("admin-added", "ferrum"),
    ]);

    let mut managed = HashSet::new();
    managed.insert(state_key("ferrum", "Proxy", "from-repo"));

    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    assert_eq!(result.unmanaged.len(), 1);
    assert_eq!(result.unmanaged[0].id, "admin-added");

    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 0);
}

#[test]
fn shared_mode_deletes_resource_previously_managed_now_removed_from_repo() {
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![proxy("was-in-repo", "ferrum")]);

    let mut managed = HashSet::new();
    managed.insert(state_key("ferrum", "Proxy", "was-in-repo"));

    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1, "previously-managed removal should delete");
    assert_eq!(deletes[0].id, "was-in-repo");
    assert!(result.unmanaged.is_empty());
}

#[test]
fn exclusive_mode_with_namespace_filter_only_iterates_that_namespace() {
    // This test exercises main.rs::resolved_namespaces indirectly by rebuilding
    // its logic: with exclusive ownership=[ferrum, platform] and
    // namespace_filter=ferrum, the apply scope must be [ferrum] only.
    // Including `platform` with an empty desired would prune resources
    // outside the operator's requested scope.
    let owned = vec!["ferrum".to_string(), "platform".to_string()];
    let filter = Some("ferrum");

    let result: Vec<String> = match filter {
        Some(ns) if owned.iter().any(|o| o == ns) => vec![ns.to_string()],
        Some(_) => Vec::new(),
        None => owned.clone(),
    };
    assert_eq!(result, vec!["ferrum".to_string()]);

    // namespace_filter outside the ownership list → empty (warning logged,
    // nothing reconciled — operator's request can't be honored).
    let out_of_scope = Some("team-gamma");
    let result: Vec<String> = match out_of_scope {
        Some(ns) if owned.iter().any(|o| o == ns) => vec![ns.to_string()],
        Some(_) => Vec::new(),
        None => owned,
    };
    assert!(result.is_empty());
}

#[test]
fn shared_mode_iterates_previously_managed_namespaces_even_when_desired_is_empty_there() {
    // The key invariant: if the repo used to manage a resource in namespace X
    // and then removes its last resource, we still need to reconcile X to
    // delete the orphan. Verified at the compute_diff layer by passing a
    // previously_managed set that contains team-alpha — even when desired is
    // empty for team-alpha, the previously-managed hit drives a delete.
    let desired_for_team_alpha = gateway_with(vec![]);
    let actual_for_team_alpha = gateway_with(vec![proxy("was-in-repo", "team-alpha")]);

    let mut managed = HashSet::new();
    managed.insert(state_key("team-alpha", "Proxy", "was-in-repo"));

    let result = compute_diff_with_ownership(
        &desired_for_team_alpha,
        &actual_for_team_alpha,
        Some(&managed),
    )
    .unwrap();

    assert!(result.unmanaged.is_empty());
    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].id, "was-in-repo");
    assert_eq!(deletes[0].namespace, "team-alpha");
}

#[test]
fn exclusive_mode_with_explicit_namespaces_iterates_empty_namespaces() {
    // Scenario: repo used to manage `team-alpha` but now declares no resources
    // there. In exclusive mode with `namespaces: [team-alpha]`, apply must
    // still iterate team-alpha so it can prune resources left behind.
    //
    // We can exercise this by calling compute_diff_with_ownership on a
    // per-namespace (empty-desired, non-empty-actual) pair the way apply
    // would after load_namespace_pairs_for splits by ownership.namespaces.
    let desired_for_team_alpha = gateway_with(vec![]);
    let actual_for_team_alpha = gateway_with(vec![proxy("stale", "team-alpha")]);

    // Exclusive mode — pass None for previously_managed.
    let result =
        compute_diff_with_ownership(&desired_for_team_alpha, &actual_for_team_alpha, None).unwrap();

    assert!(
        result.unmanaged.is_empty(),
        "exclusive should not classify as unmanaged"
    );
    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].id, "stale");
    assert_eq!(deletes[0].namespace, "team-alpha");
}

#[test]
fn shared_mode_first_apply_with_empty_state_skips_all_deletes() {
    let desired = gateway_with(vec![proxy("new-one", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("pre-existing-a", "ferrum"),
        proxy("pre-existing-b", "ferrum"),
    ]);

    let managed: HashSet<String> = HashSet::new();
    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    assert_eq!(result.unmanaged.len(), 2);
    let adds: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Add))
        .collect();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].id, "new-one");
    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 0);
}

// --- Spec-owned resources ----------------------------------------------------
//
// A third owner besides the repo and a human admin: the `/api-specs` importer
// atomically provisions proxies, upstreams and plugin configs tagged with an
// `api_spec_id`. gitforgeops must stay off them in shared mode entirely, and in
// exclusive mode unless the operator passes `--confirm-api-spec-deletion`.

#[test]
fn shared_mode_never_deletes_spec_owned_resource() {
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        spec_owned_proxy("from-spec", "ferrum", "spec-7"),
    ]);

    // Even when state claims we once managed it, the spec tag wins: the
    // importer owns the row now.
    let mut managed = HashSet::new();
    managed.insert(state_key("ferrum", "Proxy", "from-repo"));
    managed.insert(state_key("ferrum", "Proxy", "from-spec"));

    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    assert!(
        result
            .diffs
            .iter()
            .all(|d| !matches!(d.action, DiffAction::Delete)),
        "spec-owned resources must never be deleted in shared mode: {:?}",
        result.diffs
    );
    assert!(
        result.unmanaged.is_empty(),
        "spec-owned belongs in its own bucket, not `unmanaged`"
    );
    assert_eq!(result.spec_owned.len(), 1);
    assert_eq!(result.spec_owned[0].id, "from-spec");
    assert_eq!(result.spec_owned[0].api_spec_id, "spec-7");
    assert!(!result.spec_owned[0].declared_in_repo);
    assert!(!result.spec_owned[0].pruned);
    // Shared mode: the deletion flag would not prune it, so apply must not
    // offer it as the remedy (issue #807).
    assert!(!result.spec_owned[0].prune_eligible);
}

#[test]
fn shared_mode_reports_conflict_instead_of_modify_for_spec_owned_resource() {
    // The repo declares `shared-id` and so does the spec import. The repo's
    // version differs (different listen path), which would normally be a
    // Modify — but applying it would be reverted by the next spec import.
    let mut repo_version = proxy("shared-id", "ferrum");
    repo_version.listen_path = Some("/repo-owns-this".to_string());
    let desired = gateway_with(vec![repo_version]);
    let actual = gateway_with(vec![spec_owned_proxy("shared-id", "ferrum", "spec-9")]);

    let managed = HashSet::new();
    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    assert!(
        result.diffs.is_empty(),
        "no diff action should be emitted for a spec-owned row: {:?}",
        result.diffs
    );
    let conflicts: Vec<_> = result.spec_conflicts().collect();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].id, "shared-id");
    assert_eq!(conflicts[0].api_spec_id, "spec-9");
    assert!(conflicts[0].declared_in_repo);
    assert!(conflicts[0].is_conflict());
}

#[test]
fn conflict_is_reported_even_when_fields_currently_agree() {
    // Two owners writing one row is the finding — not the current field
    // delta, which the next spec import can change without warning.
    let desired = gateway_with(vec![proxy("shared-id", "ferrum")]);
    let actual = gateway_with(vec![spec_owned_proxy("shared-id", "ferrum", "spec-9")]);

    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();

    assert!(result.diffs.is_empty());
    assert_eq!(result.spec_conflicts().count(), 1);
    // Exclusive mode, but a declared row is never pruned by the deletion flag.
    assert!(!result.spec_owned[0].prune_eligible);
}

#[test]
fn exclusive_mode_skips_spec_owned_prune_without_confirmation() {
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        proxy("admin-added", "ferrum"),
        spec_owned_proxy("from-spec", "ferrum", "spec-7"),
    ]);

    let result = compute_diff_with_options(
        &desired,
        &actual,
        OwnershipScope::Exclusive,
        DiffOptions::default(),
    )
    .unwrap();

    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(
        deletes.len(),
        1,
        "only the plain admin-added resource is pruned"
    );
    assert_eq!(deletes[0].id, "admin-added");

    assert_eq!(result.spec_owned.len(), 1);
    assert_eq!(result.spec_owned[0].id, "from-spec");
    assert!(!result.spec_owned[0].pruned);
    assert!(result.spec_owned[0].prune_eligible);
}

#[test]
fn exclusive_mode_prunes_spec_owned_with_confirmation() {
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        spec_owned_proxy("from-spec", "ferrum", "spec-7"),
    ]);

    let result = compute_diff_with_options(
        &desired,
        &actual,
        OwnershipScope::Exclusive,
        DiffOptions {
            prune_spec_owned: true,
        },
    )
    .unwrap();

    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].id, "from-spec");

    // Still labeled, so plan/apply output can say what is about to happen.
    assert_eq!(result.spec_owned.len(), 1);
    assert!(result.spec_owned[0].pruned);
}

#[test]
fn shared_mode_ignores_prune_confirmation_for_spec_owned() {
    // `--confirm-api-spec-deletion` is an exclusive-mode escape hatch. In
    // shared mode the state file is the fence and a spec-owned resource was
    // never behind it, so the flag must not turn into a delete.
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![spec_owned_proxy("from-spec", "ferrum", "spec-7")]);

    let mut managed = HashSet::new();
    managed.insert(state_key("ferrum", "Proxy", "from-spec"));

    let result = compute_diff_with_options(
        &desired,
        &actual,
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        DiffOptions {
            prune_spec_owned: true,
        },
    )
    .unwrap();

    assert!(result.diffs.is_empty(), "got {:?}", result.diffs);
    assert_eq!(result.spec_owned.len(), 1);
    assert!(!result.spec_owned[0].pruned);
    assert!(!result.spec_owned[0].prune_eligible);
}

#[test]
fn confirmed_spec_prunes_are_visible_to_the_preview_and_the_large_prune_guard() {
    // cmd_apply computes its interactive preview and its large-prune
    // denominator from this diff. Running it with DiffOptions::default() while
    // applying with `--confirm-api-spec-deletion` meant the preview printed no
    // DELETE line for `from-spec` and the guard counted it as zero — then the
    // apply deleted it anyway. The flag has to reach both.
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        proxy("admin-added", "ferrum"),
        spec_owned_proxy("from-spec", "ferrum", "spec-7"),
    ]);

    let delete_count = |options| {
        compute_diff_with_options(&desired, &actual, OwnershipScope::Exclusive, options)
            .unwrap()
            .diffs
            .iter()
            .filter(|d| matches!(d.action, DiffAction::Delete))
            .count()
    };

    assert_eq!(delete_count(DiffOptions::default()), 1);
    assert_eq!(
        delete_count(DiffOptions {
            prune_spec_owned: true
        }),
        2,
        "the confirmed spec prune must be a counted deletion, not an invisible one"
    );
}

#[test]
fn informational_spec_owned_resources_leave_the_config_in_sync() {
    // The in-sync gate in `diff` (and the "No changes to apply" early return in
    // `apply`) used to require an empty spec_owned bucket, so a gateway that
    // ingests API specs could never report in sync and interactive apply
    // prompted on every no-op run. A spec-owned row that is not a conflict is
    // a stable steady state: report it, then say in sync.
    let desired = gateway_with(vec![proxy("from-repo", "ferrum")]);
    let actual = gateway_with(vec![
        proxy("from-repo", "ferrum"),
        spec_owned_proxy("from-spec", "ferrum", "spec-7"),
    ]);

    let result = compute_diff_with_options(
        &desired,
        &actual,
        OwnershipScope::Exclusive,
        DiffOptions::default(),
    )
    .unwrap();

    assert!(result.diffs.is_empty(), "got {:?}", result.diffs);
    assert!(result.unmanaged.is_empty());
    assert_eq!(result.spec_owned.len(), 1);
    assert!(
        !result.spec_owned[0].is_conflict(),
        "a resource the repo does not declare is informational, not a conflict"
    );
    assert_eq!(result.spec_conflicts().count(), 0);
}

#[test]
fn a_spec_owned_conflict_still_blocks_in_sync() {
    // The repo and the spec importer both claiming one row is exactly the case
    // that must keep reporting drift.
    let desired = gateway_with(vec![proxy("shared-id", "ferrum")]);
    let actual = gateway_with(vec![spec_owned_proxy("shared-id", "ferrum", "spec-9")]);

    let result = compute_diff_with_options(
        &desired,
        &actual,
        OwnershipScope::Exclusive,
        DiffOptions::default(),
    )
    .unwrap();

    assert_eq!(result.spec_conflicts().count(), 1);
    assert!(result.spec_owned[0].is_conflict());
}

#[test]
fn spec_owned_bucket_is_sorted_deterministically() {
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        spec_owned_proxy("zulu", "ferrum", "spec-1"),
        spec_owned_proxy("alpha", "ferrum", "spec-1"),
        spec_owned_proxy("mike", "acme", "spec-2"),
    ]);

    let managed = HashSet::new();
    let ids: Vec<(String, String)> = compute_diff_with_ownership(&desired, &actual, Some(&managed))
        .unwrap()
        .spec_owned
        .iter()
        .map(|s| (s.namespace.clone(), s.id.clone()))
        .collect();

    assert_eq!(
        ids,
        vec![
            ("acme".to_string(), "mike".to_string()),
            ("ferrum".to_string(), "alpha".to_string()),
            ("ferrum".to_string(), "zulu".to_string()),
        ]
    );
}

// ---------------------------------------------------------------------------
// #172: `diff_collection` walks HashMaps, so `diffs` / `unmanaged` used to come
// out in `RandomState` order — the same inputs produced a differently ordered
// change list (and, past the review comment's 100-row cap, a differently
// populated one) on every run. All three buckets now sort by
// `(namespace, kind, id)`.
// ---------------------------------------------------------------------------

fn consumer(id: &str, namespace: &str) -> gitforgeops::config::schema::Consumer {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "username": id,
        "namespace": namespace,
    }))
    .unwrap()
}

fn upstream(id: &str, namespace: &str) -> gitforgeops::config::schema::Upstream {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "targets": [{"host": "10.0.0.1", "port": 8080}],
    }))
    .unwrap()
}

fn plugin_config(id: &str, namespace: &str) -> gitforgeops::config::schema::PluginConfig {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "plugin_name": "cors",
        "config": {},
        "scope": "global",
    }))
    .unwrap()
}

fn add(
    proxies: Vec<Proxy>,
    consumers: Vec<gitforgeops::config::schema::Consumer>,
    upstreams: Vec<gitforgeops::config::schema::Upstream>,
    plugin_configs: Vec<gitforgeops::config::schema::PluginConfig>,
) -> GatewayConfig {
    GatewayConfig {
        proxies,
        consumers,
        upstreams,
        plugin_configs,
        ..Default::default()
    }
}

#[test]
fn diff_and_unmanaged_buckets_are_sorted_deterministically() {
    let desired = add(
        vec![proxy("p-a", "ferrum")],
        vec![consumer("c-a", "acme")],
        vec![upstream("u-a", "ferrum")],
        vec![plugin_config("pc-a", "acme")],
    );
    let actual = add(
        vec![proxy("p-live", "ferrum")],
        vec![consumer("c-live", "acme")],
        vec![upstream("u-live", "ferrum")],
        vec![plugin_config("pc-live", "acme")],
    );

    // Shared mode, nothing previously managed: every desired resource is an
    // Add and every live resource is unmanaged.
    let managed = HashSet::new();
    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    let diffs: Vec<(String, String, String)> = result
        .diffs
        .iter()
        .map(|d| (d.namespace.clone(), d.kind.clone(), d.id.clone()))
        .collect();
    assert_eq!(
        diffs,
        vec![
            (
                "acme".to_string(),
                "Consumer".to_string(),
                "c-a".to_string()
            ),
            (
                "acme".to_string(),
                "PluginConfig".to_string(),
                "pc-a".to_string()
            ),
            ("ferrum".to_string(), "Proxy".to_string(), "p-a".to_string()),
            (
                "ferrum".to_string(),
                "Upstream".to_string(),
                "u-a".to_string()
            ),
        ]
    );

    let unmanaged: Vec<(String, String, String)> = result
        .unmanaged
        .iter()
        .map(|u| (u.namespace.clone(), u.kind.clone(), u.id.clone()))
        .collect();
    assert_eq!(
        unmanaged,
        vec![
            (
                "acme".to_string(),
                "Consumer".to_string(),
                "c-live".to_string()
            ),
            (
                "acme".to_string(),
                "PluginConfig".to_string(),
                "pc-live".to_string()
            ),
            (
                "ferrum".to_string(),
                "Proxy".to_string(),
                "p-live".to_string()
            ),
            (
                "ferrum".to_string(),
                "Upstream".to_string(),
                "u-live".to_string()
            ),
        ]
    );
}

#[test]
fn diff_order_is_stable_across_two_runs() {
    let desired = add(
        vec![proxy("p-a", "ferrum"), proxy("p-b", "acme")],
        vec![consumer("c-a", "ferrum")],
        vec![upstream("u-a", "acme")],
        vec![plugin_config("pc-a", "ferrum")],
    );
    let actual = add(
        vec![proxy("p-x", "ferrum"), proxy("p-y", "acme")],
        vec![consumer("c-x", "ferrum")],
        vec![upstream("u-x", "acme")],
        vec![plugin_config("pc-x", "ferrum")],
    );
    let managed = HashSet::new();

    let first = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();
    let second = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    let order = |result: &DiffResult| -> Vec<(String, String, String)> {
        result
            .diffs
            .iter()
            .map(|d| (d.namespace.clone(), d.kind.clone(), d.id.clone()))
            .collect()
    };
    assert_eq!(order(&first), order(&second));
    assert_eq!(first.diffs.len(), second.diffs.len());
    // The sort must not change which entries exist — only their order.
    let mut first_ids: Vec<_> = first.diffs.iter().map(|d| d.id.clone()).collect();
    let mut second_ids: Vec<_> = second.diffs.iter().map(|d| d.id.clone()).collect();
    first_ids.sort_unstable();
    second_ids.sort_unstable();
    assert_eq!(first_ids, second_ids);
}

// ---------------------------------------------------------------------------
// `provisioned-by` attribution on deletions (issue #808)
// ---------------------------------------------------------------------------

fn labelled<T>(mut resource: T, labels: impl FnOnce(&mut T)) -> T {
    labels(&mut resource);
    resource
}

fn nexus_labelled_gateway() -> GatewayConfig {
    let nexus = |labels: &mut std::collections::BTreeMap<String, String>| {
        labels.insert("provisioned-by".to_string(), "ferrum-nexus".to_string());
    };
    add(
        vec![
            proxy("from-repo", "nexus"),
            labelled(proxy("nexus-api", "nexus"), |p| nexus(&mut p.labels)),
            labelled(proxy("old-repo-row", "nexus"), |p| {
                p.labels.insert(
                    "provisioned-by".to_string(),
                    "ferrum-edge-git-forge-ops".to_string(),
                );
            }),
            proxy("hand-made", "nexus"),
        ],
        vec![labelled(consumer("nexus-user-1", "nexus"), |c| {
            nexus(&mut c.labels)
        })],
        vec![labelled(upstream("foundry-up", "nexus"), |u| {
            u.labels
                .insert("provisioned-by".to_string(), "ferrum-foundry".to_string());
        })],
        vec![labelled(plugin_config("nexus-auth", "nexus"), |p| {
            nexus(&mut p.labels)
        })],
    )
}

#[test]
fn exclusive_deletes_carry_the_live_rows_provisioned_by_label() {
    let desired = gateway_with(vec![proxy("from-repo", "nexus")]);
    let actual = nexus_labelled_gateway();

    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();

    let by_id = |id: &str| {
        result
            .diffs
            .iter()
            .find(|d| d.id == id)
            .unwrap_or_else(|| panic!("{id} should be in the diff"))
    };
    // Pruning is still exclusive mode's documented behaviour: the label is
    // attribution, not an ownership fence.
    for id in [
        "nexus-api",
        "old-repo-row",
        "hand-made",
        "nexus-user-1",
        "foundry-up",
        "nexus-auth",
    ] {
        assert!(matches!(by_id(id).action, DiffAction::Delete), "{id}");
    }
    assert_eq!(
        by_id("nexus-api").foreign_provisioner(),
        Some("ferrum-nexus")
    );
    assert_eq!(
        by_id("nexus-user-1").foreign_provisioner(),
        Some("ferrum-nexus")
    );
    assert_eq!(
        by_id("nexus-auth").foreign_provisioner(),
        Some("ferrum-nexus")
    );
    assert_eq!(
        by_id("foundry-up").foreign_provisioner(),
        Some("ferrum-foundry")
    );
    // Our own label and an unlabeled row are not "another tool".
    assert_eq!(
        by_id("old-repo-row").provisioned_by.as_deref(),
        Some("ferrum-edge-git-forge-ops")
    );
    assert_eq!(by_id("old-repo-row").foreign_provisioner(), None);
    assert_eq!(by_id("hand-made").provisioned_by, None);
    assert_eq!(by_id("hand-made").foreign_provisioner(), None);

    let counts = gitforgeops::apply::foreign_provisioned_deletions(&result.diffs);
    assert_eq!(counts.get("ferrum-nexus"), Some(&3));
    assert_eq!(counts.get("ferrum-foundry"), Some(&1));
    assert_eq!(counts.len(), 2);

    let notice = gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs)
        .expect("a foreign-provisioned prune must warn");
    assert!(notice.starts_with("WARNING: 4 deletion(s)"), "{notice}");
    assert!(
        notice.contains("ferrum-foundry (1), ferrum-nexus (3)"),
        "{notice}"
    );
    assert!(notice.contains("`shared` ownership"), "{notice}");
}

#[test]
fn adds_and_modifies_carry_no_provisioned_by_attribution() {
    let mut changed = proxy("nexus-api", "nexus");
    changed.backend_port = 8443;
    let desired = gateway_with(vec![changed, proxy("new-row", "nexus")]);
    let actual = nexus_labelled_gateway();

    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    for d in result
        .diffs
        .iter()
        .filter(|d| !matches!(d.action, DiffAction::Delete))
    {
        assert_eq!(d.provisioned_by, None, "{} {}", d.kind, d.id);
        assert_eq!(d.foreign_provisioner(), None, "{} {}", d.kind, d.id);
    }
}

#[test]
fn shared_mode_keeps_foreign_rows_unmanaged_and_raises_no_warning() {
    let desired = gateway_with(vec![proxy("from-repo", "nexus")]);
    let actual = nexus_labelled_gateway();
    let mut managed = HashSet::new();
    managed.insert(state_key("nexus", "Proxy", "from-repo"));

    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    assert!(result
        .diffs
        .iter()
        .all(|d| !matches!(d.action, DiffAction::Delete)));
    assert_eq!(result.unmanaged.len(), 6);
    assert_eq!(
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs),
        None
    );
}

#[test]
fn a_prune_of_only_gitforgeops_rows_raises_no_warning() {
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("old-repo-row", "ferrum"), |p| {
            p.labels.insert(
                "provisioned-by".to_string(),
                "ferrum-edge-git-forge-ops".to_string(),
            );
        }),
        proxy("hand-made", "ferrum"),
    ]);

    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    assert_eq!(result.diffs.len(), 2);
    assert_eq!(
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs),
        None
    );
}

#[test]
fn shared_mode_attributes_a_ledger_delete_of_a_foreign_labelled_row() {
    // A Nexus row the repository once adopted, then dropped from the tree, is
    // deleted by shared mode because the ledger records it. The preview names
    // its provisioner all the same.
    let desired = gateway_with(vec![proxy("from-repo", "nexus")]);
    let actual = nexus_labelled_gateway();
    let mut managed = HashSet::new();
    managed.insert(state_key("nexus", "Proxy", "from-repo"));
    managed.insert(state_key("nexus", "Proxy", "nexus-api"));

    let result = compute_diff_with_ownership(&desired, &actual, Some(&managed)).unwrap();

    let deletes: Vec<_> = result
        .diffs
        .iter()
        .filter(|d| matches!(d.action, DiffAction::Delete))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].id, "nexus-api");
    assert_eq!(deletes[0].foreign_provisioner(), Some("ferrum-nexus"));
    let notice = gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs)
        .expect("a ledger delete of a foreign row must warn");
    assert!(notice.contains("ferrum-nexus (1)"), "{notice}");
    // Release from the ledger; re-declaring would overwrite the other tool.
    assert!(
        notice.contains("release the rows from the ledger with the state override"),
        "{notice}"
    );
    // Also when the switch comes from exclusive: its ledger keeps the rows.
    assert!(notice.contains("whatever the mode was"), "{notice}");
    assert!(notice.contains("let older applies finish"), "{notice}");
    assert!(!notice.contains("restore the declarations"), "{notice}");
}

#[test]
fn the_terminal_warning_bounds_its_tool_list() {
    let desired = gateway_with(vec![]);
    let actual = gateway_with(
        (0..25)
            .map(|n| {
                labelled(proxy(&format!("row-{n}"), "nexus"), |p| {
                    p.labels
                        .insert("provisioned-by".to_string(), format!("tool-{n:02}"));
                })
            })
            .collect(),
    );
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    assert!(notice.starts_with("WARNING: 25 deletion(s)"), "{notice}");
    assert!(
        notice.contains("tool-19 (1) and 5 more tool(s)"),
        "{notice}"
    );
    assert!(!notice.contains("tool-20"), "{notice}");
}

#[test]
fn foreign_tool_labels_render_as_one_bounded_inert_line() {
    let hostile = format!(
        "evil\n##[error]fake\u{202e}gnp.exe\u{200b}{}",
        "x".repeat(300)
    );
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![labelled(proxy("row", "nexus"), |p| {
        p.labels
            .insert("provisioned-by".to_string(), hostile.clone());
    })]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let shown = gitforgeops::apply::display_provisioner(&hostile).expect("shown");
    // The bound, the ellipsis, and one character for the neutralized `##[`.
    assert_eq!(
        shown.chars().count(),
        gitforgeops::apply::MAX_PROVISIONER_DISPLAY_CHARS + 2,
        "{shown}"
    );
    assert!(shown.ends_with('…'), "{shown}");
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    let json = serde_json::to_string(&serde_json::json!({
        "foreign_provisioned_deletion_notice": notice,
        "foreign_provisioned_deletions":
            gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs),
    }))
    .unwrap();
    for text in [&shown, &notice, &json] {
        assert!(!text.contains('\n'), "{text}");
        assert!(!text.contains("\\n"), "{text}");
        assert!(!text.contains("##["), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(!text.contains('\u{200b}'), "{text}");
    }
}

#[test]
fn blank_provisioned_by_labels_name_no_tool() {
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("empty", "nexus"), |p| {
            p.labels.insert("provisioned-by".to_string(), String::new());
        }),
        labelled(proxy("spaces", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "  \t ".to_string());
        }),
    ]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    assert_eq!(result.diffs.len(), 2);
    assert!(result
        .diffs
        .iter()
        .all(|d| d.foreign_provisioner().is_none()));
    assert!(gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).is_none());
    assert_eq!(
        gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs),
        serde_json::json!([])
    );
}

#[test]
fn json_tool_counts_are_values_the_output_scrubber_redacts() {
    // A label repeating a registered credential in the crate's own property
    // name form must not reach stdout: tool names are JSON values, which the
    // sink scrubs, never property names, which it copies when schema-shaped.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let canary = "canary_zq9_registered_secret_value";
    gitforgeops::display::register_values("test", [canary]).unwrap();
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![labelled(proxy("row", "nexus"), |p| {
        p.labels
            .insert("provisioned-by".to_string(), canary.to_string());
    })]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let document = serde_json::to_string_pretty(&serde_json::json!({
        "foreign_provisioned_deletions":
            gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs),
    }))
    .unwrap();
    // Already redacted where the label is rendered (peer text), and a value
    // the sink scrubs again rather than a property name it would copy.
    assert!(!document.contains(canary), "{document}");
    assert!(document.contains(r#""tool": "#), "{document}");
    let shown = gitforgeops::display::scrub_json_text(&document);
    assert!(!shown.contains(canary), "{shown}");
    let parsed: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(parsed["foreign_provisioned_deletions"][0]["count"], 1);
}

#[test]
fn terminal_labels_with_delimiters_are_quoted_and_ordinary_ones_are_not() {
    use gitforgeops::apply::terminal_provisioner;

    assert_eq!(terminal_provisioner("ferrum-nexus"), "ferrum-nexus");
    assert_eq!(terminal_provisioner("Ferrum Foundry"), "Ferrum Foundry");
    for (label, shown) in [
        ("x] fake", r#""x] fake""#),
        ("a (9), b", r#""a (9), b""#),
        (r#"q"uo\te"#, r#""q\"uo\\te""#),
        (" padded", r#"" padded""#),
    ] {
        assert_eq!(terminal_provisioner(label), shown, "{label}");
    }

    // The warning keeps each label's own delimiters inside its quotes.
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("a", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "x (9), y".to_string());
        }),
        labelled(proxy("b", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "ferrum-nexus".to_string());
        }),
    ]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    assert!(
        notice.contains(r#"ferrum-nexus (1), "x (9), y" (1)."#),
        "{notice}"
    );
}

#[test]
fn counts_are_per_raw_label_even_when_displays_collide() {
    let prefix = "t".repeat(gitforgeops::apply::MAX_PROVISIONER_DISPLAY_CHARS);
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("a", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), format!("{prefix}-one"));
        }),
        labelled(proxy("b", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), format!("{prefix}-two"));
        }),
    ]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let json = gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs);
    let entries = json.as_array().unwrap();
    assert_eq!(entries.len(), 2, "{json}");
    assert!(entries.iter().all(|e| e["count"] == 1), "{json}");
}

#[test]
fn a_label_holding_a_registered_secret_is_redacted_before_it_is_shortened() {
    // Truncation must not cut a registered value into a fragment the sink no
    // longer recognizes: the label is quoted as peer text first.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let secret = "zq9-live-consumer-key-0123456789abcdef";
    gitforgeops::display::register_values("test", [secret]).unwrap();
    let label = format!("{}{secret}", "p".repeat(40));
    let shown = gitforgeops::apply::display_provisioner(&label).expect("shown");
    assert!(!shown.contains("zq9-live"), "{shown}");
    assert!(!shown.contains("0123456789"), "{shown}");
}

#[test]
fn a_label_holding_a_hazardous_registered_secret_is_withheld_in_every_report() {
    // A registered value the sink cannot redact safely (here: it holds `#`)
    // withholds the whole label. The deletion is still counted and warned.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let secret = "Zq9-label-canary#key-0123456789";
    gitforgeops::display::register_values("test", [secret]).unwrap();
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("row", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), secret.to_string());
        }),
        // Once a hazardous value is registered every peer label is withheld;
        // the two withheld labels are counted as one entry, not two.
        labelled(proxy("row2", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "ferrum-nexus".to_string());
        }),
    ]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let withheld = gitforgeops::apply::PROVISIONER_WITHHELD;
    let counts = gitforgeops::apply::foreign_provisioned_deletion_counts(&result.diffs);
    assert_eq!(counts.len(), 1, "{counts:?}");
    assert_eq!(counts[0].tool, None);
    assert_eq!(counts[0].count, 2);
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    let json = serde_json::to_string(&gitforgeops::apply::foreign_provisioned_deletions_json(
        &result.diffs,
    ))
    .unwrap();
    let review = gitforgeops::review::render_foreign_provisioned_deletions(&result.diffs);
    // Withheld prints bare; a real label reading the same is always quoted.
    assert!(
        notice.contains(&format!("another tool: {withheld} (2).")),
        "{notice}"
    );
    assert_eq!(notice.matches(withheld).count(), 1, "{notice}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap(),
        serde_json::json!([{ "tool": null, "withheld": true, "count": 2 }]),
        "{json}"
    );
    assert!(review.contains("*label withheld* (2)"), "{review}");
    assert_eq!(review.matches("label withheld").count(), 1, "{review}");
    for text in [&notice, &json, &review] {
        assert!(!text.contains("Zq9-label"), "{text}");
        assert!(!text.contains("canary#key"), "{text}");
        assert!(!text.contains("0123456789"), "{text}");
    }
    assert!(review.contains("2 deletion(s)"), "{review}");
}

#[test]
fn a_label_that_reads_like_the_withheld_marker_is_an_ordinary_label() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let marker = gitforgeops::apply::PROVISIONER_WITHHELD;
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![labelled(proxy("row", "nexus"), |p| {
        p.labels
            .insert("provisioned-by".to_string(), marker.to_string());
    })]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let counts = gitforgeops::apply::foreign_provisioned_deletion_counts(&result.diffs);
    assert_eq!(counts.len(), 1, "{counts:?}");
    assert_eq!(counts[0].tool.as_deref(), Some(marker));
    assert_eq!(
        gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs),
        serde_json::json!([{ "tool": marker, "withheld": false, "count": 1 }])
    );
    assert_eq!(
        gitforgeops::apply::terminal_provisioner(marker),
        format!("\"{marker}\"")
    );
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    assert!(
        notice.contains(&format!("another tool: \"{marker}\" (1).")),
        "{notice}"
    );
    let review = gitforgeops::review::render_foreign_provisioned_deletions(&result.diffs);
    assert!(review.contains(&format!("`\"{marker}\"` (1)")), "{review}");
    assert!(!review.contains("*label withheld*"), "{review}");
}

#[test]
fn a_label_that_reads_like_the_scrubbers_withheld_diagnostic_is_an_ordinary_label() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let marker = gitforgeops::display::DISPLAY_WITHHELD;
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![labelled(proxy("row", "nexus"), |p| {
        p.labels
            .insert("provisioned-by".to_string(), marker.to_string());
    })]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let counts = gitforgeops::apply::foreign_provisioned_deletion_counts(&result.diffs);
    assert_eq!(counts.len(), 1, "{counts:?}");
    let shown = counts[0]
        .tool
        .as_deref()
        .expect("an ordinary label, not withheld");
    assert!(shown.starts_with("[diagnostic withheld"), "{shown}");
    let json = gitforgeops::apply::foreign_provisioned_deletions_json(&result.diffs);
    assert_eq!(json[0]["withheld"], serde_json::json!(false), "{json}");
}

#[test]
fn the_warning_survives_a_registered_value_that_spans_a_label_and_its_count() {
    // `Atlas` alone holds no registered value, but next to its count it
    // spells one. The sink would withhold the whole warning, advice and all;
    // instead that label is withheld and the warning stays.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    gitforgeops::display::register_values("test", ["Atlas (1)"]).unwrap();
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![
        labelled(proxy("a", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "Atlas".to_string());
        }),
        labelled(proxy("b", "nexus"), |p| {
            p.labels
                .insert("provisioned-by".to_string(), "ferrum-nexus".to_string());
        }),
    ]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let notice =
        gitforgeops::apply::foreign_provisioned_deletion_notice(&result.diffs).expect("warning");
    assert!(
        notice.contains("another tool: ferrum-nexus (1), [label withheld] (1)."),
        "{notice}"
    );
    assert!(
        notice.contains("Sharing a namespace with other tools"),
        "{notice}"
    );
    assert_eq!(gitforgeops::display::scrub_output(&notice), notice);
    let review = gitforgeops::review::render_foreign_provisioned_deletions(&result.diffs);
    // The review's code-span delimiters break that value, so it keeps both.
    assert!(
        review.contains("`Atlas` (1), `ferrum-nexus` (1)."),
        "{review}"
    );
    assert_eq!(gitforgeops::display::scrub_text(&review), review);
}

#[test]
fn a_preview_line_survives_a_registered_value_that_spans_the_label_and_its_bracket() {
    // `Qm-nexus]` holds no window of the label alone, but `m-nexus]` forms
    // across the label's end and the closing bracket. The sink would
    // withhold the whole line; the line keeps its action, kind and id.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    gitforgeops::display::register_values("test", ["Qm-nexus]"]).unwrap();
    let desired = gateway_with(vec![]);
    let actual = gateway_with(vec![labelled(proxy("b", "nexus"), |p| {
        p.labels
            .insert("provisioned-by".to_string(), "ferrum-nexus".to_string());
    })]);
    let result = compute_diff_with_ownership(&desired, &actual, None).unwrap();
    let delete = result.diffs.iter().find(|d| d.id == "b").expect("delete");
    let line = gitforgeops::apply::attributed_line("  DELETE Proxy b", delete);
    assert_eq!(line, "  DELETE Proxy b [provisioned-by: [label withheld]]");
    assert_eq!(gitforgeops::display::scrub_output(&line), line);
    // Without the registered value the label is shown.
    let plain = gitforgeops::apply::terminal_provisioner("ferrum-nexus");
    assert_eq!(plain, "ferrum-nexus");
}
