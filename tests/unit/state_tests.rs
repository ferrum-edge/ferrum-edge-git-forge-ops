use std::sync::Mutex;

use std::collections::BTreeMap;

use gitforgeops::config::schema::GatewayConfig;
use gitforgeops::config::OwnershipMode;
use gitforgeops::diff::resource_diff::{state_key, state_key_namespace, DiffAction, ResourceDiff};
use gitforgeops::state::{AllocationBinding, PendingCreateScope, StateFile};
use tempfile::TempDir;

// Process-wide lock — tests in this file all mutate CWD, and cargo runs tests
// in parallel threads within one binary.
static CWD_LOCK: Mutex<()> = Mutex::new(());

fn with_cwd<F: FnOnce()>(dir: &std::path::Path, f: F) {
    let _guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let original = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::env::set_current_dir(original).unwrap();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn partial_apply_keeps_the_previous_last_applied_metadata() {
    let mut state = StateFile {
        last_applied_at: Some("2026-08-01T00:00:00Z".to_string()),
        last_applied_commit: Some("previous-clean-commit".to_string()),
        ..StateFile::default()
    };

    state.stamp_last_applied_if_clean(false);
    assert_eq!(
        state.last_applied_at.as_deref(),
        Some("2026-08-01T00:00:00Z")
    );
    assert_eq!(
        state.last_applied_commit.as_deref(),
        Some("previous-clean-commit")
    );

    state.stamp_last_applied_if_clean(true);
    assert_ne!(
        state.last_applied_at.as_deref(),
        Some("2026-08-01T00:00:00Z")
    );
}

/// The ledger keeps chrono's `to_rfc3339` spelling (`+00:00`, 0/3/6/9 fraction
/// digits) after the move off chrono, and the stamp orders against older ones.
#[test]
fn last_applied_stamp_keeps_the_rfc3339_offset_spelling() {
    let mut state = StateFile {
        last_applied_at: Some("2026-08-01T00:00:00+00:00".to_string()),
        ..StateFile::default()
    };
    state.stamp_last_applied_if_clean(true);
    let stamp = state.last_applied_at.clone().unwrap();
    assert!(stamp.ends_with("+00:00"), "{stamp}");
    let (seconds, _) = stamp.rsplit_once('+').unwrap();
    let fraction = seconds.split_once('.').map_or("", |(_, digits)| digits);
    assert!(
        [0, 3, 6, 9].contains(&fraction.len()),
        "{stamp}: {} fraction digits",
        fraction.len()
    );
    let parsed = gitforgeops::timestamp::Timestamp::parse_rfc3339(&stamp).unwrap();
    assert_eq!(parsed.to_rfc3339(), stamp);
    let earlier =
        gitforgeops::timestamp::Timestamp::parse_rfc3339("2026-08-01T00:00:00+00:00").unwrap();
    assert!(parsed > earlier);
}

#[test]
fn state_file_writes_and_reads_per_env() {
    let dir = TempDir::new().unwrap();

    with_cwd(dir.path(), || {
        assert!(StateFile::is_first_apply("staging").unwrap());

        let mut state = StateFile::load("staging").unwrap();
        state
            .resources
            .insert(state_key("ferrum", "Proxy", "p1"), "sha256:abc".to_string());
        state.last_applied_at = Some("2026-04-23T00:00:00Z".to_string());
        state.save().unwrap();

        assert!(!StateFile::is_first_apply("staging").unwrap());
        assert!(StateFile::is_first_apply("production").unwrap());

        let reloaded = StateFile::load("staging").unwrap();
        assert_eq!(reloaded.resources.len(), 1);
        assert_eq!(reloaded.environment, "staging");
    });
}

fn assert_state_operations_refuse(environment: &str, message: &str) {
    let state = StateFile {
        environment: environment.to_string(),
        ..StateFile::default()
    };
    let errors = [
        StateFile::load(environment).unwrap_err().to_string(),
        StateFile::lock(environment).unwrap_err().to_string(),
        state.save().unwrap_err().to_string(),
        StateFile::is_first_apply(environment)
            .unwrap_err()
            .to_string(),
    ];
    for error in errors {
        assert!(error.contains(message), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn state_operations_refuse_symlinked_state_directory() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir("outside").unwrap();
        let state = StateFile {
            environment: "production".to_string(),
            resources: std::collections::BTreeMap::from([(
                state_key("ferrum", "Proxy", "p1"),
                "managed:v1".to_string(),
            )]),
            ..StateFile::default()
        };
        let original = serde_json::to_string(&state).unwrap();
        std::fs::write("outside/production.json", &original).unwrap();
        std::os::unix::fs::symlink("outside", ".state").unwrap();

        assert_state_operations_refuse("production", ".state must be a real directory");
        assert_eq!(
            std::fs::read_to_string("outside/production.json").unwrap(),
            original
        );
        assert_eq!(std::fs::read_dir("outside").unwrap().count(), 1);
    });
}

#[cfg(unix)]
#[test]
fn state_operations_refuse_dangling_state_directory_symlink() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::os::unix::fs::symlink("missing", ".state").unwrap();
        assert_state_operations_refuse("production", ".state must be a real directory");
        assert!(!std::path::Path::new("missing").exists());
    });
}

#[test]
fn state_operations_refuse_non_directory_state_path() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::write(".state", "not a directory").unwrap();
        assert_state_operations_refuse("production", ".state must be a real directory");
        assert_eq!(
            std::fs::read_to_string(".state").unwrap(),
            "not a directory"
        );
    });
}

#[cfg(unix)]
#[test]
fn state_operations_refuse_special_state_directory_entry() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let _socket = std::os::unix::net::UnixListener::bind(".state").unwrap();
        assert_state_operations_refuse("production", ".state must be a real directory");
    });
}

#[cfg(unix)]
#[test]
fn state_operations_refuse_symlinked_children_and_nested_environment_paths() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir(".state").unwrap();
        std::fs::create_dir("outside").unwrap();
        std::fs::write("outside/production.json", "untouched").unwrap();
        std::os::unix::fs::symlink("../outside", ".state/nested").unwrap();
        assert_state_operations_refuse("nested/production", "environment name");

        for target in ["../outside/production.json", "../missing"] {
            std::os::unix::fs::symlink(target, ".state/production.json").unwrap();
            std::os::unix::fs::symlink(target, ".state/production.lock").unwrap();
            assert_state_operations_refuse("production", "must be a regular state file");
            std::fs::remove_file(".state/production.json").unwrap();
            std::fs::remove_file(".state/production.lock").unwrap();
        }
        assert_eq!(
            std::fs::read_to_string("outside/production.json").unwrap(),
            "untouched"
        );
        assert!(!std::path::Path::new("missing").exists());
    });
}

#[test]
fn state_operations_refuse_directories_in_place_of_files() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state/production.json").unwrap();
        std::fs::create_dir(".state/production.lock").unwrap();
        assert_state_operations_refuse("production", "must be a regular state file");
    });
}

#[test]
fn state_operations_validate_environment_names_without_creating_state() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        for environment in [
            "",
            "../outside",
            "/absolute",
            "nested/production",
            "nested\\prod",
        ] {
            assert_state_operations_refuse(environment, "environment name");
        }
        assert!(!std::path::Path::new(".state").exists());
    });
}

#[test]
fn scoped_record_preserves_entries_outside_scope() {
    // Regression guard: in shared mode with multiple namespaces, a scoped
    // apply (FERRUM_NAMESPACE=ferrum) used to clear the WHOLE resources
    // map and repopulate only from the namespace-filtered desired. That
    // dropped managed entries for every other namespace, so the next diff
    // classified them as unmanaged and stopped reconciling.
    use gitforgeops::config::schema::{BackendScheme, GatewayConfig, Proxy};

    fn proxy(id: &str, ns: &str) -> Proxy {
        Proxy {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            name: None,
            namespace: ns.to_string(),
            hosts: vec![],
            listen_path: Some(format!("/{id}")),
            backend_scheme: Some(BackendScheme::Https),
            backend_host: "b".to_string(),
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

    let mut state = StateFile::default();
    // Prior state has entries in two namespaces.
    state
        .resources
        .insert(state_key("ferrum", "Proxy", "one"), "sha256:A".to_string());
    let platform_key = state_key("platform", "Proxy", "two");
    state
        .resources
        .insert(platform_key.clone(), "sha256:B".to_string());

    // Scoped apply: only ferrum is in scope, and desired has been filtered
    // to ferrum.
    let desired = GatewayConfig {
        proxies: vec![proxy("one-updated", "ferrum")],
        ..GatewayConfig::default()
    };
    state.record(&desired, &["ferrum".to_string()]);

    // ferrum entries refreshed.
    assert!(state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "one-updated")));
    assert!(!state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "one")));
    // platform entry preserved — this is the invariant the scoped apply
    // must honor.
    assert_eq!(
        state.resources.get(&platform_key),
        Some(&"sha256:B".to_string())
    );
}

#[test]
fn write_ahead_add_reservation_survives_before_gateway_success_is_recorded() {
    use gitforgeops::apply::AppliedOp;
    use gitforgeops::config::schema::{GatewayConfig, Upstream};

    let desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let mut state = StateFile::default();
    let key = state_key("ferrum", "Upstream", "new-upstream");

    assert_eq!(state.reserve_adds(&diffs, &desired).unwrap(), 1);
    assert!(state.pending_creates.contains(&key));
    assert!(
        !state.previously_managed_keys().contains(&key),
        "a pending request must not grant deletion authority"
    );

    state
        .record_op(
            &AppliedOp {
                kind: "Upstream".to_string(),
                namespace: "ferrum".to_string(),
                id: "new-upstream".to_string(),
                action: DiffAction::Add,
            },
            &gitforgeops::state::ResourceKeys::from_config(&desired),
        )
        .unwrap();
    assert!(!state.pending_creates.contains(&key));
    assert!(state.previously_managed_keys().contains(&key));
}

#[test]
fn exact_live_evidence_keeps_create_pending_until_an_idempotent_assertion() {
    use gitforgeops::config::schema::Upstream;

    let desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let key = state_key("ferrum", "Upstream", "new-upstream");
    let mut state = StateFile::default();
    state.reserve_adds(&diffs, &desired).unwrap();

    let mut exact_live = desired.clone();
    // The gateway stamps both fields on the live row; the desired document
    // omits them. The subset match must still hold because timestamps are
    // never compared.
    exact_live.upstreams[0].created_at = Some(gitforgeops::timestamp::Timestamp::now());
    exact_live.upstreams[0].updated_at = Some(gitforgeops::timestamp::Timestamp::now());
    let actual = BTreeMap::from([("ferrum".to_string(), exact_live)]);

    assert_eq!(
        state
            .reconcile_pending_creates(&desired, &actual, PendingCreateScope::Shared)
            .forgotten,
        0
    );
    assert!(state.pending_creates.contains(&key));
    assert!(!state.previously_managed_keys().contains(&key));
}

#[test]
fn pending_create_stays_unmanaged_until_live_evidence_matches() {
    use gitforgeops::config::schema::Upstream;

    let desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let key = state_key("ferrum", "Upstream", "new-upstream");
    let mut state = StateFile::default();
    state.reserve_adds(&diffs, &desired).unwrap();

    let actual = BTreeMap::from([("ferrum".to_string(), GatewayConfig::default())]);
    assert_eq!(
        state
            .reconcile_pending_creates(&desired, &actual, PendingCreateScope::Shared)
            .forgotten,
        0
    );
    assert!(state.pending_creates.contains(&key));
    assert!(!state.previously_managed_keys().contains(&key));
}

#[test]
fn pending_create_without_desired_or_live_row_is_cleared() {
    use gitforgeops::config::schema::Upstream;

    let original_desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let key = state_key("ferrum", "Upstream", "new-upstream");
    let mut state = StateFile::default();
    state.reserve_adds(&diffs, &original_desired).unwrap();

    let empty = GatewayConfig::default();
    let actual = BTreeMap::from([("ferrum".to_string(), empty.clone())]);
    assert_eq!(
        state
            .reconcile_pending_creates(&empty, &actual, PendingCreateScope::Shared)
            .forgotten,
        1
    );
    assert!(!state.pending_creates.contains(&key));
    assert!(!state.previously_managed_keys().contains(&key));
}

/// Build a state file with one journaled pending create whose desired
/// declaration has since been removed, while the row is still live.
fn undeclared_live_pending_row() -> (StateFile, String, BTreeMap<String, GatewayConfig>) {
    use gitforgeops::config::schema::Upstream;

    let original_desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let key = state_key("ferrum", "Upstream", "new-upstream");
    let mut state = StateFile::default();
    state.reserve_adds(&diffs, &original_desired).unwrap();
    let actual = BTreeMap::from([("ferrum".to_string(), original_desired)]);
    (state, key, actual)
}

#[test]
fn shared_mode_forgets_an_undeclared_live_pending_row_and_warns() {
    // The old behaviour returned Err before any namespace was touched, for
    // every mode and strategy, and told the operator to hand-edit `.state` —
    // which `state-guard.yml` blocks. Nothing may wedge here.
    let (mut state, key, actual) = undeclared_live_pending_row();

    let report = state.reconcile_pending_creates(
        &GatewayConfig::default(),
        &actual,
        PendingCreateScope::Shared,
    );

    assert_eq!(report.forgotten, 1);
    assert!(!state.pending_creates.contains(&key));
    assert!(
        !state.previously_managed_keys().contains(&key),
        "forgetting the journal entry must never grant deletion authority"
    );
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    let warning = &report.warnings[0];
    assert!(warning.contains("new-upstream"), "{warning}");
    assert!(warning.contains("UNMANAGED"), "{warning}");
    assert!(warning.contains("will not delete it"), "{warning}");
}

#[test]
fn exclusive_mode_forgets_an_undeclared_live_pending_row_for_the_prune_path() {
    let (mut state, key, actual) = undeclared_live_pending_row();

    let report = state.reconcile_pending_creates(
        &GatewayConfig::default(),
        &actual,
        PendingCreateScope::Exclusive,
    );

    assert_eq!(report.forgotten, 1);
    assert!(!state.pending_creates.contains(&key));
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    assert!(
        report.warnings[0].contains("large-prune guard"),
        "{}",
        report.warnings[0]
    );
}

#[test]
fn full_replace_forgets_every_pending_key_without_warning() {
    // `/restore` replaces the namespace atomically and never consults the
    // journal, so a leftover key is noise, not a decision.
    let (mut state, key, actual) = undeclared_live_pending_row();

    let report = state.reconcile_pending_creates(
        &GatewayConfig::default(),
        &actual,
        PendingCreateScope::FullReplace,
    );

    assert_eq!(report.forgotten, 1);
    assert!(!state.pending_creates.contains(&key));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn full_replace_forgets_a_still_declared_pending_key_too() {
    use gitforgeops::config::schema::Upstream;

    let desired = GatewayConfig {
        upstreams: vec![serde_json::from_value::<Upstream>(serde_json::json!({
            "id": "new-upstream",
            "namespace": "ferrum",
            "targets": [{"host": "127.0.0.1", "port": 8080}]
        }))
        .unwrap()],
        ..GatewayConfig::default()
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Upstream".to_string(),
        id: "new-upstream".to_string(),
        namespace: "ferrum".to_string(),
        details: Vec::new(),
        provisioned_by: None,
    }];
    let mut state = StateFile::default();
    state.reserve_adds(&diffs, &desired).unwrap();
    let actual = BTreeMap::from([("ferrum".to_string(), desired.clone())]);

    let report =
        state.reconcile_pending_creates(&desired, &actual, PendingCreateScope::FullReplace);

    assert_eq!(report.forgotten, 1);
    assert!(state.pending_creates.is_empty());
}

#[test]
fn a_pending_key_outside_the_read_scope_is_left_alone_in_every_mode() {
    // A namespace filter means we have no authoritative view of that
    // namespace. Forgetting the key there would lose the crash-recovery
    // record it exists for.
    let (mut state, key, _) = undeclared_live_pending_row();
    let out_of_scope: BTreeMap<String, GatewayConfig> = BTreeMap::new();

    for scope in [
        PendingCreateScope::Shared,
        PendingCreateScope::Exclusive,
        PendingCreateScope::FullReplace,
    ] {
        let report =
            state.reconcile_pending_creates(&GatewayConfig::default(), &out_of_scope, scope);
        assert_eq!(report.forgotten, 0, "{scope:?}");
        assert!(state.pending_creates.contains(&key), "{scope:?}");
    }
}

#[test]
fn authoritative_absence_removes_stale_managed_denominator_entries() {
    let stale_key = state_key("ferrum", "Upstream", "already-gone");
    let outside_scope_key = state_key("platform", "Upstream", "not-read");
    let mut state = StateFile::default();
    state
        .resources
        .insert(stale_key.clone(), "sha256:stale".to_string());
    state
        .resources
        .insert(outside_scope_key.clone(), "sha256:keep".to_string());
    let actual = BTreeMap::from([("ferrum".to_string(), GatewayConfig::default())]);

    assert_eq!(
        state.reconcile_absent_managed_resources(
            &GatewayConfig::default(),
            &actual,
            &OwnershipMode::Shared
        ),
        1
    );
    assert!(!state.resources.contains_key(&stale_key));
    assert_eq!(
        state.resources.get(&outside_scope_key),
        Some(&"sha256:keep".to_string())
    );
}

/// `rotate` in exclusive mode records a binding for a live Consumer the ledger
/// does not name yet. It stays while the Consumer is declared and live and
/// ownership is exclusive, and goes as soon as one of these ends; an unread
/// namespace proves nothing.
#[test]
fn an_unrecorded_consumers_binding_lives_as_long_as_the_consumer() {
    let consumer: gitforgeops::config::schema::Consumer = serde_json::from_value(
        serde_json::json!({"id": "app", "namespace": "ferrum", "username": "app"}),
    )
    .unwrap();
    let present = GatewayConfig {
        consumers: vec![consumer],
        ..GatewayConfig::default()
    };
    let absent = GatewayConfig::default();
    use OwnershipMode::{Exclusive, Shared};
    for (case, ownership, desired, actual, kept) in [
        (
            "declared and live",
            Exclusive,
            &present,
            Some(&present),
            true,
        ),
        ("now shared", Shared, &present, Some(&present), false),
        (
            "gone from the gateway",
            Exclusive,
            &present,
            Some(&absent),
            false,
        ),
        (
            "no longer declared",
            Exclusive,
            &absent,
            Some(&present),
            false,
        ),
        ("gone from both", Exclusive, &absent, Some(&absent), false),
        ("namespace not read", Exclusive, &absent, None, true),
    ] {
        let mut state = StateFile::default();
        state.update_consumer_basicauth_binding_at_index(
            "ferrum",
            "app",
            0,
            1,
            Some(format!("hmac_sha256_binding:v1:{}", "a".repeat(64))),
        );
        let actual: BTreeMap<_, _> = actual
            .map(|config| ("ferrum".to_string(), config.clone()))
            .into_iter()
            .collect();
        assert_eq!(
            state.reconcile_absent_managed_resources(desired, &actual, &ownership),
            0
        );
        assert_eq!(
            state
                .basicauth_bindings
                .contains_key(&state_key("ferrum", "Consumer", "app")),
            kept,
            "{case}"
        );
        assert!(state.resources.is_empty(), "a binding is not ownership");
    }
}

/// A binding outlives its Consumer only where this run did not read the
/// gateway: elsewhere a recreated Consumer would inherit stale evidence.
#[test]
fn absent_consumer_loses_its_binding_only_in_a_namespace_that_was_read() {
    let gone = state_key("team", "Consumer", "stale");
    let kept = state_key("other", "Consumer", "stale");
    let mut state = StateFile::default();
    for key in [&gone, &kept] {
        state.resources.insert(key.clone(), "prior".to_string());
        state
            .basicauth_bindings
            .insert(key.clone(), vec!["binding".to_string()]);
    }
    let read = BTreeMap::from([("team".to_string(), GatewayConfig::default())]);

    assert_eq!(
        state.reconcile_absent_managed_resources(
            &GatewayConfig::default(),
            &read,
            &OwnershipMode::Exclusive
        ),
        1
    );
    assert_eq!(state.resources.keys().collect::<Vec<_>>(), [&kept]);
    assert_eq!(state.basicauth_bindings.keys().collect::<Vec<_>>(), [&kept]);
}

#[test]
fn state_load_uses_requested_environment_name() {
    // The selected environment path is authoritative. Loading a file through
    // `.state/production.json` should save back to the same path even if the
    // embedded environment field was edited by hand.
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        let key = state_key("ferrum", "Proxy", "p1");
        let state_json = format!(
            r#"{{
            "version": 3,
            "environment": "staging",
            "resources": {{"{key}": "managed:v1"}}
        }}"#
        );
        std::fs::write(".state/production.json", state_json).unwrap();

        let state = StateFile::load("production").unwrap();
        assert_eq!(state.environment, "production");

        // Save must go to .state/production.json, not .state/.json.
        state.save().unwrap();
        assert!(std::path::Path::new(".state/production.json").exists());
        assert!(!std::path::Path::new(".state/.json").exists());
    });
}

#[test]
fn state_load_rejects_malformed_existing_state() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        std::fs::write(".state/production.json", "{not-json").unwrap();

        let err = StateFile::load("production").unwrap_err().to_string();
        assert!(
            err.contains("failed to parse state file"),
            "expected parse error for malformed state, got: {err}"
        );
    });
}

#[test]
fn state_lock_rejects_concurrent_mutation_and_cleans_up_on_drop() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let lock = StateFile::lock("production").unwrap();
        let err = StateFile::lock("production").unwrap_err().to_string();
        assert!(
            err.contains("locked by another gitforgeops process"),
            "expected lock contention error, got: {err}"
        );

        drop(lock);
        let second = StateFile::lock("production").unwrap();
        drop(second);
        assert!(!std::path::Path::new(".state/production.lock").exists());
    });
}

#[test]
fn state_keys_escape_colons_in_namespace_and_id() {
    let key = state_key("team:alpha", "Proxy", "api:v1");

    assert_eq!(state_key_namespace(&key).as_deref(), Some("team:alpha"));
    assert_eq!(
        key,
        "__gitforgeops_state_key_v2:team%3Aalpha:Proxy:api%3Av1"
    );
}

#[test]
fn raw_state_key_namespace_is_rejected() {
    assert_eq!(state_key_namespace("team%3Ablue:Proxy:api"), None);
    assert_eq!(state_key_namespace("team:alpha:Proxy:api:v1"), None);
    assert_eq!(state_key_namespace("team:Proxy:alpha:Consumer:api"), None);
}

#[test]
fn state_load_rejects_raw_resource_keys() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        let state_json = r#"{
            "version": 3,
            "environment": "production",
            "resources": {"ferrum:Proxy:api": "managed:v1"}
        }"#;
        std::fs::write(".state/production.json", state_json).unwrap();

        let err = StateFile::load("production").unwrap_err().to_string();
        assert!(
            err.contains("invalid resource key"),
            "expected invalid key error, got: {err}"
        );
    });
}

#[test]
fn state_file_persists_override_records_for_audit() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let verified = gitforgeops::policy::VerifiedOverride {
            approver: "alice".to_string(),
            permission: "maintain".to_string(),
            pr_number: 7,
            authorized_head: "a".repeat(40),
            review_id: 42,
            applied_revision: "b".repeat(40),
        };
        let mut state = StateFile::load("production").unwrap();
        state.record_verified_override("backend_scheme", &verified);
        state.record_verified_override("proxy_timeout_bands", &verified);
        state.save().unwrap();

        let reloaded = StateFile::load("production").unwrap();
        assert_eq!(reloaded.overrides.len(), 2);
        assert_eq!(reloaded.overrides[0].rule_id, "backend_scheme");
        assert_eq!(reloaded.overrides[0].approver, "alice");
        assert_eq!(reloaded.overrides[0].commit, "b".repeat(40));
        assert_eq!(reloaded.overrides[0].pr_number, Some(7));
        assert_eq!(reloaded.overrides[0].review_id, Some(42));
        assert_eq!(
            reloaded.overrides[0].authorized_head.as_deref(),
            Some("a".repeat(40).as_str())
        );
        assert!(!reloaded.overrides[0].recorded_at.is_empty());
        assert_eq!(reloaded.overrides[1].rule_id, "proxy_timeout_bands");
    });
}

#[test]
fn state_file_records_credential_metadata() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let mut state = StateFile::load("staging").unwrap();
        state.record_credential("ferrum/app/api_key", 0, Some("alice"), Some("42"));
        state.save().unwrap();

        let reloaded = StateFile::load("staging").unwrap();
        let meta = reloaded.credentials.get("ferrum/app/api_key").unwrap();
        assert_eq!(meta.delivered_to.as_deref(), Some("alice"));
        assert_eq!(meta.delivered_run_id.as_deref(), Some("42"));
        let serialized = serde_json::to_string(&reloaded).unwrap();
        assert!(!serialized.contains("sha256_prefix"));
        assert!(!serialized.contains("secretvalue"));
    });
}

fn allocated_slot(
    slot: &str,
    shard: u32,
    value: &str,
    delivered: Option<gitforgeops::secrets::DeliveryResult>,
) -> gitforgeops::secrets::AllocatedSlot {
    gitforgeops::secrets::AllocatedSlot {
        slot: slot.to_string(),
        shard,
        value: value.to_string(),
        alloc: gitforgeops::secrets::PlaceholderAlloc::Generate,
        delivered,
    }
}

/// #352: an allocation journal records exactly the slots in the outcome,
/// which after a partial failure are the ones whose shard PUT succeeded. It
/// survives a save and reload, holds no credential value or ciphertext, and
/// grows the shard count to the committed shards only, not to the count the
/// allocator planned before a later shard failed.
#[test]
fn record_allocation_journals_committed_slots_without_their_values() {
    use gitforgeops::secrets::{AllocateOutcome, DeliveryResult};

    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let mut state = StateFile::load("staging").unwrap();
        let binding = AllocationBinding::new(Some("abc123"), Some("alice"));
        state.record_allocation(&AllocateOutcome::default(), Some("7"), &binding);
        assert!(state.credentials.is_empty());
        assert_eq!(state.credential_shard_count, 1);

        let delivery = DeliveryResult {
            login: "alice".to_string(),
            key_fingerprint: "SHA256:synthetic-fingerprint".to_string(),
            encrypted_b64: "synthetic-delivery-ciphertext".to_string(),
        };
        let partial = AllocateOutcome {
            allocated: vec![
                allocated_slot("ferrum/alpha/keyauth/key", 0, "alpha-secret-value", None),
                allocated_slot(
                    "ferrum/bravo/keyauth/key",
                    2,
                    "bravo-secret-value",
                    Some(delivery),
                ),
            ],
            shard_count: 4,
        };
        state.record_allocation(&partial, Some("7"), &binding);
        state.save().unwrap();

        let reloaded = StateFile::load("staging").unwrap();
        assert_eq!(reloaded.credentials.len(), 2);
        let alpha = &reloaded.credentials["ferrum/alpha/keyauth/key"];
        assert_eq!(alpha.shard, 0);
        assert_eq!(alpha.delivered_to, None);
        assert_eq!(alpha.delivered_run_id.as_deref(), Some("7"));
        assert_eq!(alpha.allocation_commit.as_deref(), Some("abc123"));
        assert_eq!(alpha.allocation_recipient.as_deref(), Some("alice"));
        let bravo = &reloaded.credentials["ferrum/bravo/keyauth/key"];
        assert_eq!(bravo.shard, 2);
        assert_eq!(bravo.delivered_to.as_deref(), Some("alice"));
        assert!(binding.recorded(alpha) && binding.recorded(bravo));
        assert_eq!(
            reloaded.credential_shard_count, 3,
            "the count covers committed shards, not the four the allocator planned"
        );

        let saved = std::fs::read_to_string(StateFile::path_for("staging")).unwrap();
        for secret in [
            "alpha-secret-value",
            "bravo-secret-value",
            "synthetic-delivery-ciphertext",
        ] {
            assert!(
                !saved.contains(secret),
                "a synthetic secret reached the ledger"
            );
        }
    });
}

/// A rotation replaces the slot's value outside any apply, so it must not keep
/// the allocating apply's binding: a retry of that apply would otherwise claim
/// the rotated value as its own.
#[test]
fn record_credential_clears_the_allocation_binding() {
    use gitforgeops::secrets::AllocateOutcome;

    let slot = "ferrum/alpha/keyauth/key";
    let binding = AllocationBinding::new(Some("trigger-sha"), Some("alice"));
    let mut state = StateFile::default();
    let outcome = AllocateOutcome {
        allocated: vec![allocated_slot(slot, 0, "alpha-secret-value", None)],
        shard_count: 1,
    };
    state.record_allocation(&outcome, Some("7"), &binding);
    assert!(binding.recorded(&state.credentials[slot]));

    state.record_credential(slot, 0, Some("alice"), Some("8"));
    let rotated = &state.credentials[slot];
    assert_eq!(rotated.allocation_commit, None);
    assert_eq!(rotated.allocation_recipient, None);
    assert!(!binding.recorded(rotated));
    let serialized = serde_json::to_string(rotated).unwrap();
    assert!(!serialized.contains("allocation_"), "{serialized}");
}

/// A binding matches only when both sides name both values: a missing value
/// never matches another missing value.
#[test]
fn allocation_binding_requires_both_values_on_both_sides() {
    use gitforgeops::state::CredentialMetadata;

    let entry = |commit: Option<&str>, recipient: Option<&str>| CredentialMetadata {
        allocation_commit: commit.map(str::to_string),
        allocation_recipient: recipient.map(str::to_string),
        ..Default::default()
    };
    let bound = AllocationBinding::new(Some("trigger-sha"), Some("alice"));
    assert!(bound.recorded(&entry(Some("trigger-sha"), Some("alice"))));
    for (commit, recipient) in [
        (None, None),
        (Some("trigger-sha"), None),
        (None, Some("alice")),
        (Some("other-sha"), Some("alice")),
        (Some("trigger-sha"), Some("bob")),
    ] {
        assert!(
            !bound.recorded(&entry(commit, recipient)),
            "commit={commit:?} recipient={recipient:?}"
        );
    }

    let no_recipient = AllocationBinding::new(Some("trigger-sha"), None);
    assert!(!no_recipient.recorded(&entry(Some("trigger-sha"), None)));
    let blank_recipient = AllocationBinding::new(Some("trigger-sha"), Some("  "));
    assert_eq!(
        blank_recipient, no_recipient,
        "new() normalizes a blank value"
    );
    let unbound = AllocationBinding::default();
    assert!(!unbound.recorded(&entry(None, None)));
}

/// The configured revision wins over the checkout; the checkout is the
/// fallback only when none is configured, and a blank value counts as unset.
#[test]
fn allocation_binding_prefers_the_configured_revision() {
    let head = || Some("checkout-head".to_string());
    let configured = AllocationBinding::resolve(Some("trigger-sha"), Some("alice"), head).unwrap();
    assert_eq!(configured.revision.as_deref(), Some("trigger-sha"));
    assert_eq!(configured.recipient.as_deref(), Some("alice"));
    for unset in [None, Some(""), Some("   ")] {
        let fallback = AllocationBinding::resolve(unset, Some("alice"), head).unwrap();
        assert_eq!(
            fallback.revision.as_deref(),
            Some("checkout-head"),
            "{unset:?}"
        );
    }
    let unresolvable = AllocationBinding::resolve(None, Some("alice"), || None).unwrap();
    assert_eq!(unresolvable.revision, None);
}

/// #392: only an unset recipient means "no recipient". A set one is trimmed
/// and must then be a GitHub login. A blank one is what a mistyped workflow
/// output expression evaluates to; read as unset, apply would allocate and
/// publish credentials that nobody receives, so it is refused instead.
#[test]
fn allocation_binding_refuses_a_set_but_blank_or_malformed_recipient() {
    let head = || Some("checkout-head".to_string());
    let unset = AllocationBinding::resolve(Some("trigger-sha"), None, head).unwrap();
    assert_eq!(unset.recipient, None);
    let padded = AllocationBinding::resolve(Some("trigger-sha"), Some(" alice\n"), head).unwrap();
    assert_eq!(padded.recipient.as_deref(), Some("alice"));

    for blank in ["", "   ", "\t\n"] {
        let error = AllocationBinding::resolve(Some("trigger-sha"), Some(blank), head)
            .expect_err("a blank recipient is not an unset one");
        assert!(
            error
                .to_string()
                .contains("GITFORGEOPS_ACTOR is set but blank"),
            "{blank:?}: {error}"
        );
    }
    for malformed in ["alice bob", "../alice", "alice/keys", "-alice"] {
        let error = AllocationBinding::resolve(Some("trigger-sha"), Some(malformed), head)
            .expect_err("a set recipient must be a GitHub login");
        assert!(
            error.to_string().contains("not a valid GitHub login"),
            "{malformed:?}: {error}"
        );
    }
}

#[test]
fn public_state_is_identical_when_only_a_consumer_secret_changes() {
    use gitforgeops::config::schema::GatewayConfig;

    fn config(secret: &str) -> GatewayConfig {
        gitforgeops::yaml::from_str(&format!(
            r#"
consumers:
  - id: app
    username: app
    namespace: ferrum
    credentials:
      keyauth:
        - key: {secret}
"#
        ))
        .unwrap()
    }

    let key = state_key("ferrum", "Consumer", "app");
    let mut first = StateFile::default();
    first.record(&config("first-low-entropy-secret"), &["ferrum".to_string()]);
    let mut second = StateFile::default();
    second.record(
        &config("different-low-entropy-secret"),
        &["ferrum".to_string()],
    );

    assert_eq!(first.resources.get(&key), Some(&"managed:v1".to_string()));
    assert_eq!(first.resources, second.resources);
    assert!(!serde_json::to_string(&first)
        .unwrap()
        .contains("first-low-entropy-secret"));
}

#[test]
fn state_load_rejects_version_2_ledgers() {
    // Pre-launch buildout keeps no compatibility loader for earlier ledger
    // revisions: a version-2 file is refused, not upgraded in memory.
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        let key = state_key("ferrum", "Consumer", "app");
        let old = serde_json::json!({
            "version": 2,
            "environment": "production",
            "resources": {key: "sha256:consumer-secret-oracle"}
        });
        std::fs::write(
            ".state/production.json",
            serde_json::to_string_pretty(&old).unwrap(),
        )
        .unwrap();

        let error = StateFile::load("production").unwrap_err().to_string();
        assert!(error.contains("unsupported version 2"), "{error}");
        assert!(error.contains("accepts only version 3"), "{error}");
    });
}

#[test]
fn state_load_rejects_future_versions_instead_of_downgrading_them() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        let state = serde_json::json!({
            "version": 99,
            "environment": "production",
            "resources": {}
        });
        std::fs::write(
            ".state/production.json",
            serde_json::to_string(&state).unwrap(),
        )
        .unwrap();

        let error = StateFile::load("production").unwrap_err().to_string();
        assert!(error.contains("unsupported version 99"), "{error}");
    });
}

#[test]
fn state_save_sanitizes_manually_inserted_resource_hashes() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let mut state = StateFile {
            environment: "production".to_string(),
            ..StateFile::default()
        };
        state.resources.insert(
            state_key("ferrum", "Consumer", "app"),
            "sha256:credential-derived-oracle".to_string(),
        );
        state.save().unwrap();

        let persisted = std::fs::read_to_string(".state/production.json").unwrap();
        assert!(
            !persisted.contains("credential-derived-oracle"),
            "{persisted}"
        );
        assert!(persisted.contains("managed:v1"), "{persisted}");
    });
}

#[test]
fn record_op_preserves_state_for_failed_delete() {
    // For a failed Delete, the resource is absent from `desired` (user
    // removed it from the repo) but still live on the gateway because the
    // delete failed. State must keep tracking that resource so the next
    // compute_diff_with_ownership run retries the deletion instead of
    // classifying it as unmanaged.
    //
    // cmd_apply walks `ApplyResult::applied_incremental` and calls
    // `state.record_op` for each successful op. Failed ops never appear in
    // that list, so their state entries persist untouched and the next
    // apply's diff still sees the resource as managed →
    // generates another Delete → retries.
    use gitforgeops::apply::AppliedOp;
    use gitforgeops::config::schema::{BackendScheme, Consumer, GatewayConfig, Proxy};
    use gitforgeops::diff::resource_diff::DiffAction;

    fn proxy(id: &str, ns: &str) -> Proxy {
        Proxy {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            name: None,
            namespace: ns.to_string(),
            hosts: vec![],
            listen_path: Some(format!("/{id}")),
            backend_scheme: Some(BackendScheme::Https),
            backend_host: "b".to_string(),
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

    // Prior state: two managed resources in `ferrum`.
    let mut state = StateFile::default();
    let keep_key = state_key("ferrum", "Proxy", "keep-me");
    let delete_key = state_key("ferrum", "Proxy", "to-delete");
    state
        .resources
        .insert(keep_key.clone(), "sha256:OLD".to_string());
    state
        .resources
        .insert(delete_key.clone(), "sha256:DEL".to_string());

    // User removed `to-delete` from the repo. Apply tried Delete but the
    // gateway returned 500. Apply also successfully created `new-one`.
    // `desired` reflects the repo state (no `to-delete`).
    let desired = GatewayConfig {
        proxies: vec![proxy("keep-me", "ferrum"), proxy("new-one", "ferrum")],
        ..GatewayConfig::default()
    };

    // Successful ops: only the create. The failed delete is NOT in this list.
    let successful_ops = vec![AppliedOp {
        kind: "Proxy".to_string(),
        namespace: "ferrum".to_string(),
        id: "new-one".to_string(),
        action: DiffAction::Add,
    }];

    let desired_keys = gitforgeops::state::ResourceKeys::from_config(&desired);
    for op in &successful_ops {
        state.record_op(op, &desired_keys).unwrap();
    }

    // Successful create is in state.
    assert!(
        state
            .resources
            .contains_key(&state_key("ferrum", "Proxy", "new-one")),
        "successful Add must record into state"
    );
    // Failed delete's key is PRESERVED — the resource is still managed,
    // and the next diff will retry the delete instead of treating it as
    // unmanaged.
    assert!(
        state.resources.contains_key(&delete_key),
        "failed Delete must NOT remove the key from state, otherwise the resource is orphaned"
    );
    // Pre-existing managed entry is untouched.
    assert!(
        state.resources.contains_key(&keep_key),
        "unchanged managed entry must persist"
    );

    // Now confirm the successful-Delete path also works: same scenario but
    // the delete succeeds. record_op for a Delete should remove the key.
    let mut state2 = state.clone();
    state2
        .record_op(
            &AppliedOp {
                kind: "Proxy".to_string(),
                namespace: "ferrum".to_string(),
                id: "to-delete".to_string(),
                action: DiffAction::Delete,
            },
            &gitforgeops::state::ResourceKeys::from_config(&desired),
        )
        .unwrap();
    assert!(
        !state2.resources.contains_key(&delete_key),
        "successful Delete must remove the key from state"
    );

    // Successful Modify on a Consumer should install the safe marker and not
    // touch other namespaces.
    let mut state3 = StateFile::default();
    let other_key = state_key("platform", "Consumer", "other");
    let app_key = state_key("ferrum", "Consumer", "app");
    state3
        .resources
        .insert(other_key.clone(), "sha256:OTHER".to_string());
    state3
        .resources
        .insert(app_key.clone(), "sha256:STALE".to_string());
    let consumer = Consumer {
        labels: Default::default(),
        extra: Default::default(),
        id: "app".to_string(),
        username: "app".to_string(),
        namespace: "ferrum".to_string(),
        custom_id: None,
        credentials: Default::default(),
        acl_groups: vec![],
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };
    let cfg = GatewayConfig {
        consumers: vec![consumer],
        ..GatewayConfig::default()
    };
    state3
        .record_op(
            &AppliedOp {
                kind: "Consumer".to_string(),
                namespace: "ferrum".to_string(),
                id: "app".to_string(),
                action: DiffAction::Modify,
            },
            &gitforgeops::state::ResourceKeys::from_config(&cfg),
        )
        .unwrap();
    assert_eq!(
        state3.resources.get(&app_key),
        Some(&"managed:v1".to_string()),
        "Modify must install the non-secret ownership marker"
    );
    assert_eq!(
        state3.resources.get(&other_key),
        Some(&"sha256:OTHER".to_string()),
        "out-of-namespace entry must remain untouched"
    );
}

/// Issue #340: `record_op` checks existence against a prebuilt key set. The
/// set is keyed on `(namespace, kind, id)`, never on `id` alone.
#[test]
fn resource_keys_are_namespace_and_kind_scoped() {
    let desired: GatewayConfig = serde_json::from_value(serde_json::json!({
        "proxies": [{"id": "shared", "namespace": "ferrum", "backend_host": "h", "backend_port": 80}],
        "consumers": [{"id": "c1", "username": "c1", "namespace": "ferrum"}],
        "upstreams": [{"id": "u1", "namespace": "platform", "targets": []}],
        "plugin_configs": [{"id": "pc1", "namespace": "ferrum", "plugin_name": "cors", "config": {}, "scope": "global"}],
    }))
    .unwrap();
    let keys = gitforgeops::state::ResourceKeys::from_config(&desired);
    for key in [
        state_key("ferrum", "Proxy", "shared"),
        state_key("ferrum", "Consumer", "c1"),
        state_key("platform", "Upstream", "u1"),
        state_key("ferrum", "PluginConfig", "pc1"),
    ] {
        assert!(keys.contains(&key), "{key}");
    }
    for key in [
        state_key("platform", "Proxy", "shared"),
        state_key("ferrum", "Upstream", "shared"),
        state_key("ferrum", "Upstream", "u1"),
    ] {
        assert!(!keys.contains(&key), "{key}");
    }

    let mut state = StateFile::default();
    let op = |namespace: &str, id: &str| gitforgeops::apply::AppliedOp {
        kind: "Proxy".to_string(),
        namespace: namespace.to_string(),
        id: id.to_string(),
        action: DiffAction::Add,
    };
    state.record_op(&op("ferrum", "shared"), &keys).unwrap();
    state.record_op(&op("platform", "shared"), &keys).unwrap();
    assert!(state
        .resources
        .contains_key(&state_key("ferrum", "Proxy", "shared")));
    assert!(
        !state
            .resources
            .contains_key(&state_key("platform", "Proxy", "shared")),
        "an op for a row absent from desired must not be recorded"
    );
}

#[test]
fn the_mesh_document_attribution_round_trips_and_gates_only_its_own_path() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        let mut state = StateFile {
            environment: "sandbox".to_string(),
            ..StateFile::default()
        };
        // A repository that never published a mesh document attributes none,
        // and the key stays out of the ledger entirely.
        assert!(!state.publishes_mesh_document("assembled/sandbox-mesh.yaml"));
        state.save().unwrap();
        let fresh = std::fs::read_to_string(".state/sandbox.json").unwrap();
        assert!(!fresh.contains("mesh_document_path"), "{fresh}");

        state.record_mesh_publication("assembled/sandbox-mesh.yaml");
        state.save().unwrap();

        let reloaded = StateFile::load("sandbox").unwrap();
        assert!(reloaded.publishes_mesh_document("assembled/sandbox-mesh.yaml"));
        // Attribution is per destination: repointing the configured output
        // path does not hand gitforgeops authority over the new one.
        assert!(!reloaded.publishes_mesh_document("assembled/other-mesh.yaml"));
    });
}

#[test]
fn ledger_serialization_is_deterministic_across_reloads() {
    // `.state/<env>.json` is committed on every apply; a per-process map order
    // would reshuffle the whole resource map and bury the real change.
    let mut state = StateFile::default();
    for i in 0..20 {
        state.resources.insert(
            state_key("ferrum", "Proxy", &format!("p{i:02}")),
            "managed:v1".to_string(),
        );
    }
    let first = serde_json::to_string_pretty(&state).unwrap();
    for _ in 0..5 {
        let reloaded: StateFile = serde_json::from_str(&first).unwrap();
        assert_eq!(serde_json::to_string_pretty(&reloaded).unwrap(), first);
    }
    let keys: Vec<&String> = state.resources.keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

/// #562: an unparsable managed or pending-create key never silently shrinks
/// the shared-mode delete fence or the large-prune denominator. Load refuses
/// it before any command reads the ledger, and save refuses to publish one,
/// so the namespace and fence derivations never see it.
#[test]
fn state_refuses_unparsable_pending_create_keys_on_load_and_save() {
    let dir = TempDir::new().unwrap();
    with_cwd(dir.path(), || {
        std::fs::create_dir_all(".state").unwrap();
        let state_json = r#"{
            "version": 3,
            "environment": "production",
            "resources": {},
            "pending_creates": ["team-a:Proxy:api"]
        }"#;
        std::fs::write(".state/production.json", state_json).unwrap();
        let err = StateFile::load("production").unwrap_err().to_string();
        assert!(err.contains("invalid resource key"), "{err}");

        let mut state = StateFile {
            environment: "staging".to_string(),
            ..StateFile::default()
        };
        state
            .resources
            .insert("not-a-state-key".to_string(), "managed:v1".to_string());
        let err = state.save().unwrap_err().to_string();
        assert!(err.contains("invalid resource key"), "{err}");
        assert!(!std::path::Path::new(".state/staging.json").exists());
    });
}

#[test]
fn state_validates_basicauth_bindings_on_load_and_save() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join(".state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let edge_gateway_hash = format!("hmac_sha256:{}", "0123456789abcdef".repeat(4));
    let argon2_hash =
        "$argon2id$v=19$m=19456,t=2,p=1$YWJjZGVmZ2hpamtsbW5vcA$0123456789abcdef0123456789abcdef0123456789a";
    let valid_tag =
        gitforgeops::diff::basicauth_password_binding("ferrum", "app", 0, "pw", &edge_gateway_hash);

    let invalid_cases: Vec<(&str, String, Vec<String>)> = vec![
        (
            "non-consumer-key",
            state_key("ferrum", "Proxy", "p1"),
            vec![valid_tag.clone()],
        ),
        (
            "raw-gateway-hmac-hash",
            state_key("ferrum", "Consumer", "app"),
            vec![edge_gateway_hash],
        ),
        (
            "raw-argon2-hash",
            state_key("ferrum", "Consumer", "app"),
            vec![argon2_hash.to_string()],
        ),
        (
            "empty-vector",
            state_key("ferrum", "Consumer", "app"),
            vec![],
        ),
        (
            "all-empty-sentinels",
            state_key("ferrum", "Consumer", "app"),
            vec![String::new()],
        ),
        (
            "wrong-version",
            state_key("ferrum", "Consumer", "app"),
            vec![format!("hmac_sha256_binding:v2:{}", "a".repeat(64))],
        ),
        (
            "short-hex",
            state_key("ferrum", "Consumer", "app"),
            vec![format!("hmac_sha256_binding:v1:{}", "a".repeat(63))],
        ),
        (
            "uppercase-hex",
            state_key("ferrum", "Consumer", "app"),
            vec![format!("hmac_sha256_binding:v1:{}", "A".repeat(64))],
        ),
    ];

    for (label, key, values) in invalid_cases {
        let mut bad = StateFile {
            environment: format!("save-{label}"),
            ..StateFile::default()
        };
        bad.basicauth_bindings.insert(key.clone(), values.clone());
        assert!(
            bad.save_in_dir(dir.path()).is_err(),
            "save must reject invalid basicauth binding case `{label}`"
        );
        assert!(!state_dir.join(format!("save-{label}.json")).exists());

        let env_name = format!("load-{label}");
        let disk = serde_json::json!({
            "version": 3,
            "environment": env_name,
            "resources": {},
            "basicauth_bindings": { key: values }
        });
        std::fs::write(
            state_dir.join(format!("{env_name}.json")),
            serde_json::to_string(&disk).unwrap(),
        )
        .unwrap();
        assert!(
            StateFile::load_in_dir(dir.path(), &env_name).is_err(),
            "load must reject invalid basicauth binding case `{label}`"
        );
    }

    let mut valid = StateFile {
        environment: "valid-bindings".to_string(),
        ..StateFile::default()
    };
    valid.basicauth_bindings.insert(
        state_key("ferrum", "Consumer", "app"),
        vec![valid_tag, String::new()],
    );
    valid
        .save_in_dir(dir.path())
        .expect("valid basicauth binding state saves");
    let reloaded =
        StateFile::load_in_dir(dir.path(), "valid-bindings").expect("valid state reloads");
    assert_eq!(reloaded.basicauth_bindings, valid.basicauth_bindings);
}

/// One row of every kind in each of `namespaces`.
fn every_kind_in(namespaces: &[&str]) -> GatewayConfig {
    let rows = |fields: serde_json::Value| -> Vec<serde_json::Value> {
        namespaces
            .iter()
            .map(|namespace| {
                let mut row = fields.clone();
                row["namespace"] = (*namespace).into();
                row
            })
            .collect()
    };
    serde_json::from_value(serde_json::json!({
        "proxies": rows(serde_json::json!({
            "id": "row", "listen_path": "/row", "backend_host": "b", "backend_port": 80,
        })),
        "consumers": rows(serde_json::json!({"id": "row", "username": "row"})),
        "upstreams": rows(serde_json::json!({"id": "row", "targets": []})),
        "plugin_configs": rows(serde_json::json!({
            "id": "row", "plugin_name": "cors", "config": {}, "scope": "global",
        })),
    }))
    .expect("one row of every kind")
}

/// A ledger with a managed row, an unfinished create and a basicauth binding
/// in each of `team` and `other`.
fn two_namespace_ledger() -> StateFile {
    let mut state = StateFile::default();
    for namespace in ["team", "other"] {
        let stale = state_key(namespace, "Consumer", "stale");
        state.resources.insert(stale.clone(), "prior".to_string());
        state
            .pending_creates
            .insert(state_key(namespace, "Proxy", "unfinished"));
        state
            .basicauth_bindings
            .insert(stale, vec![format!("binding-{namespace}")]);
    }
    state
}

fn assert_only_team_was_rebuilt(state: &StateFile) {
    let mut expected: Vec<_> = ["Proxy", "Consumer", "Upstream", "PluginConfig"]
        .iter()
        .map(|kind| state_key("team", kind, "row"))
        .collect();
    let untouched = state_key("other", "Consumer", "stale");
    expected.push(untouched.clone());
    expected.sort();
    let mut recorded: Vec<_> = state.resources.keys().cloned().collect();
    recorded.sort();
    assert_eq!(recorded, expected);
    assert_eq!(state.resources[&untouched], "prior");
    assert_eq!(
        state.pending_creates.iter().collect::<Vec<_>>(),
        [&state_key("other", "Proxy", "unfinished")]
    );
    assert_eq!(
        state.basicauth_bindings.keys().collect::<Vec<_>>(),
        [&untouched]
    );
}

/// `/restore` is atomic per namespace, so its ledger update rebuilds that
/// namespace and leaves every other one alone, including rows the desired
/// document declares there: their own restore may have failed.
#[test]
fn full_replace_record_rebuilds_only_the_restored_namespace() {
    let mut state = two_namespace_ledger();
    state.record_full_replace("team", &every_kind_in(&["team", "other"]));
    assert_only_team_was_rebuilt(&state);

    // An emptied namespace keeps no row that a later run could prune by.
    state.record_full_replace("team", &GatewayConfig::default());
    assert_eq!(
        state.resources.keys().collect::<Vec<_>>(),
        [&state_key("other", "Consumer", "stale")]
    );
}

#[test]
fn scoped_record_covers_every_kind_and_the_pending_and_binding_maps() {
    let mut state = two_namespace_ledger();
    state.record(&every_kind_in(&["team", "other"]), &["team".to_string()]);
    assert_only_team_was_rebuilt(&state);
}
