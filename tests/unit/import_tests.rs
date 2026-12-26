use gitforgeops::config::schema::*;
use gitforgeops::import::split_config;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

/// Import's fail-closed default: no unmodelled top-level field is
/// acknowledged, which is what every pre-existing case expects.
fn strict_passthrough() -> gitforgeops::import::ImportPassthroughPolicy {
    gitforgeops::import::ImportPassthroughPolicy::strict()
}

fn make_test_config() -> GatewayConfig {
    GatewayConfig {
        proxies: vec![Proxy {
            labels: Default::default(),
            extra: Default::default(),
            id: "proxy-test".to_string(),
            name: Some("Test".to_string()),
            namespace: "ferrum".to_string(),
            hosts: vec![],
            listen_path: Some("/test".to_string()),
            backend_scheme: Some(BackendScheme::Http),
            backend_host: "localhost".to_string(),
            backend_port: 8080,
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
            auth_mode: AuthMode::default(),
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
            response_body_mode: ResponseBodyMode::default(),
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
        consumers: vec![Consumer {
            labels: Default::default(),
            extra: Default::default(),
            id: "consumer-test".to_string(),
            username: "testuser".to_string(),
            namespace: "ferrum".to_string(),
            custom_id: None,
            credentials: std::collections::BTreeMap::new(),
            acl_groups: vec![],
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        }],
        ..GatewayConfig::default()
    }
}

#[test]
fn split_config_creates_resource_files() {
    let tmp = tempfile::tempdir().unwrap();
    let config = make_test_config();
    let result = split_config(&config, tmp.path()).unwrap();

    assert_eq!(result.proxies, 1);
    assert_eq!(result.consumers, 1);

    let proxy_path = tmp.path().join("ferrum/proxies/proxy-test.yaml");
    assert!(proxy_path.exists(), "proxy file should be created");

    let consumer_path = tmp.path().join("ferrum/consumers/consumer-test.yaml");
    assert!(consumer_path.exists(), "consumer file should be created");
}

#[test]
fn split_config_produces_loadable_files() {
    let tmp = tempfile::tempdir().unwrap();
    let config = make_test_config();
    split_config(&config, tmp.path()).unwrap();

    let resources = gitforgeops::config::load_resources(tmp.path()).unwrap();
    assert_eq!(resources.len(), 2);
}

#[test]
fn file_import_refuses_documents_over_the_size_limit_without_publishing() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    // Sparse file one byte over the 64 MiB import limit: the bounded read
    // must refuse it without allocating the whole document first.
    let file = std::fs::File::create(&backup_path).unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("exceeds the"), "{error}");
    assert!(
        error.contains("no tree or credential bundle was published"),
        "{error}"
    );
    assert!(
        !output.exists(),
        "an oversized import must not publish a tree"
    );
}

#[test]
fn file_import_rejects_passthrough_fields_without_publishing_them() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let mut config = make_test_config();
    config.consumers[0].extra.insert(
        "future_access_token".to_string(),
        serde_json::json!("plaintext-secret-that-must-not-be-published"),
    );
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("Consumer 'consumer-test'"), "{error}");
    assert!(error.contains("future_access_token"), "{error}");
    assert!(!error.contains("plaintext-secret"), "{error}");
    assert!(
        !output.exists(),
        "a rejected import must not publish an output tree"
    );
}

#[test]
fn file_import_rejects_unknown_credential_types_without_publishing_them() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("credential-migration.json");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "keep-this-recognized-secret"}],
        "custom": [{"nested": {"token": "must-not-be-imported"}}],
        "api_key": [{"key": "must-not-be-imported-either"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(
        error.contains("refusing to import unknown Consumer credential types"),
        "{error}"
    );
    assert!(
        error.contains(
            "Unknown credential type 'custom' on consumer consumer-test in namespace ferrum"
        ),
        "{error}"
    );
    assert!(
        error.contains(
            "Unknown credential type 'api_key' on consumer consumer-test in namespace ferrum"
        ),
        "{error}"
    );
    assert!(error.contains("did you mean 'keyauth'?"), "{error}");
    for known in ["basicauth", "keyauth", "jwt", "hmac_auth", "mtls_auth"] {
        assert!(
            error.contains(known),
            "recognized set must name {known}: {error}"
        );
    }
    assert!(!error.contains("must-not-be-imported"), "{error}");
    assert!(!error.contains("keep-this-recognized-secret"), "{error}");
    assert!(
        !output.exists(),
        "a rejected import must not publish an output tree"
    );
    assert!(
        !bundle_path.exists(),
        "a rejected import must not write a migration bundle"
    );
}

/// The acknowledgement is per field *name*, so a source carrying a second,
/// unreviewed field is still refused — and the refusal names only the field
/// that was not acknowledged.
#[test]
fn acknowledging_one_field_does_not_admit_another() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let mut config = make_test_config();
    config.consumers[0]
        .extra
        .insert("future_label".to_string(), serde_json::json!("team-a"));
    config.consumers[0].extra.insert(
        "future_access_token".to_string(),
        serde_json::json!("plaintext-secret-that-must-not-be-published"),
    );
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let policy = gitforgeops::import::ImportPassthroughPolicy {
        allow_unknown_fields: true,
        acknowledged: ["future_label".to_string()].into_iter().collect(),
    };
    let error =
        gitforgeops::import::from_file::import_from_file(&backup_path, &output, None, &policy, &[])
            .unwrap_err()
            .to_string();

    assert!(error.contains("future_access_token"), "{error}");
    assert!(
        !error.contains("future_label"),
        "an acknowledged field must not be reported: {error}"
    );
    assert!(!error.contains("plaintext-secret"), "{error}");
    assert!(!output.exists(), "a rejected import must publish nothing");
}

/// Acknowledging a field without `FERRUM_ALLOW_UNKNOWN_FIELDS` would emit a
/// tree the strict loader rejects, so it is refused rather than written.
#[test]
fn acknowledged_fields_still_need_the_passthrough_load_policy() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let mut config = make_test_config();
    config.consumers[0]
        .extra
        .insert("future_label".to_string(), serde_json::json!("team-a"));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let policy = gitforgeops::import::ImportPassthroughPolicy {
        allow_unknown_fields: false,
        acknowledged: ["future_label".to_string()].into_iter().collect(),
    };
    let error =
        gitforgeops::import::from_file::import_from_file(&backup_path, &output, None, &policy, &[])
            .unwrap_err()
            .to_string();

    assert!(error.contains("FERRUM_ALLOW_UNKNOWN_FIELDS"), "{error}");
    assert!(!output.exists(), "a rejected import must publish nothing");
}

/// With both halves in place the field is carried verbatim, the tree loads
/// under the same policy that admitted it, and the operator is told which
/// resources relied on the acknowledgement.
#[test]
fn acknowledged_passthrough_round_trips_and_is_reported_for_review() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let mut config = make_test_config();
    config.consumers[0]
        .extra
        .insert("future_label".to_string(), serde_json::json!("team-a"));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let policy = gitforgeops::import::ImportPassthroughPolicy {
        allow_unknown_fields: true,
        acknowledged: ["future_label".to_string()].into_iter().collect(),
    };
    let result =
        gitforgeops::import::from_file::import_from_file(&backup_path, &output, None, &policy, &[])
            .expect("an acknowledged field imports");

    let written =
        std::fs::read_to_string(output.join("ferrum/consumers/consumer-test.yaml")).unwrap();
    assert!(written.contains("future_label"), "{written}");

    let notice = result
        .acknowledged_passthrough_notice()
        .expect("acknowledged fields must be surfaced for review");
    assert!(notice.contains("Consumer consumer-test"), "{notice}");
    assert!(notice.contains("future_label"), "{notice}");

    // The emitted tree is only usable under the policy that admitted it, which
    // is why the acknowledgement requires FERRUM_ALLOW_UNKNOWN_FIELDS.
    gitforgeops::config::load_resources_with_options(
        &output,
        gitforgeops::config::LoadOptions::ALLOW_UNKNOWN_FIELDS,
    )
    .expect("the imported tree loads under the passthrough policy");
    gitforgeops::config::load_resources(&output)
        .expect_err("and is rejected by the strict loader, as documented");
}

/// A clean source pays nothing for the policy: no notice, no refusal.
#[test]
fn a_source_without_unmodelled_fields_reports_no_passthrough_review() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    std::fs::write(
        &backup_path,
        gitforgeops::yaml::to_string(&make_test_config()).unwrap(),
    )
    .unwrap();

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .expect("a modelled source imports under the fail-closed default");

    assert!(result.acknowledged_passthrough_notice().is_none());
}

/// Edge v0.9.9's `websocket_permessage_deflate` is modeled: a backup proxy
/// carrying it imports under the fail-closed default (no
/// `--accept-unknown-field`), the field is written, and the tree loads under
/// the strict loader.
#[test]
fn a_backup_proxy_with_websocket_permessage_deflate_imports_without_acknowledgement() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    // Injected as raw backup JSON, the way the gateway sends it, not through
    // the typed field.
    let mut backup = serde_json::to_value(make_test_config()).unwrap();
    backup["proxies"][0]["websocket_permessage_deflate"] = serde_json::json!("terminate");
    std::fs::write(&backup_path, backup.to_string()).unwrap();

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .expect("a modeled field imports under the fail-closed default");
    assert!(result.acknowledged_passthrough_notice().is_none());

    let written = std::fs::read_to_string(output.join("ferrum/proxies/proxy-test.yaml")).unwrap();
    assert!(
        written.contains("websocket_permessage_deflate: terminate"),
        "{written}"
    );
    let resources = gitforgeops::config::load_resources(&output)
        .expect("the imported tree loads under the strict loader");
    let proxy = resources
        .iter()
        .find_map(|(_, resource)| match resource {
            Resource::Proxy { spec } => Some(spec),
            _ => None,
        })
        .expect("imported proxy");
    assert_eq!(
        proxy.websocket_permessage_deflate,
        WebSocketPermessageDeflate::Terminate
    );
}

#[test]
fn split_config_empty_config() {
    let tmp = tempfile::tempdir().unwrap();
    let config = GatewayConfig::default();
    let result = split_config(&config, tmp.path()).unwrap();

    assert_eq!(result.proxies, 0);
    assert_eq!(result.consumers, 0);
    assert_eq!(result.upstreams, 0);
    assert_eq!(result.plugin_configs, 0);
}

#[test]
fn split_config_rejects_path_traversal_in_namespace() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].namespace = "../evil".to_string();

    let err = split_config(&config, tmp.path()).unwrap_err();
    assert!(
        err.to_string().contains("unsafe"),
        "expected path-traversal rejection, got: {err}"
    );

    let escaped = tmp.path().parent().unwrap().join("evil");
    assert!(
        !escaped.exists(),
        "namespace traversal must not create files outside output_dir"
    );
}

#[test]
fn split_config_rejects_path_traversal_in_id() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].id = "../escape".to_string();

    let err = split_config(&config, tmp.path()).unwrap_err();
    assert!(err.to_string().contains("unsafe"));
}

#[test]
fn split_config_rejects_absolute_path_in_id() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].id = "/etc/passwd".to_string();

    let err = split_config(&config, tmp.path()).unwrap_err();
    assert!(err.to_string().contains("unsafe"));
}

#[test]
fn split_config_rejects_duplicate_output_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    let mut duplicate = config.proxies[0].clone();
    duplicate.backend_host = "other".to_string();
    config.proxies.push(duplicate);

    let err = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(
        err.contains("duplicate namespace/kind/id"),
        "expected duplicate target error, got: {err}"
    );
}

#[test]
fn split_config_refuses_to_overwrite_existing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let target_dir = tmp.path().join("ferrum/proxies");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(target_dir.join("proxy-test.yaml"), "existing").unwrap();

    let config = make_test_config();
    let err = split_config(&config, tmp.path()).unwrap_err().to_string();

    assert!(
        err.contains("refusing to overwrite"),
        "expected overwrite refusal, got: {err}"
    );
}

/// A namespace selection (`FERRUM_NAMESPACE` or `namespace_filter`) applies
/// to file import too (#514): a document carrying any other namespace is
/// refused before a tree, manifest or credential bundle is written, and a
/// document wholly inside the selection imports as before.
#[test]
fn file_import_honors_the_namespace_selection() {
    let source = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].namespace = "team-b".to_string();
    let mixed = source.path().join("mixed.yaml");
    std::fs::write(&mixed, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination = tempfile::tempdir().unwrap();
    let output = destination.path().join("resources");
    let bundle = destination.path().join("bundle.json");
    let error = gitforgeops::import::import_from_file_selected(
        &mixed,
        &output,
        Some("ferrum"),
        Some(&bundle),
        &strict_passthrough(),
        &[],
    )
    .expect_err("a document with another namespace must be refused")
    .to_string();
    assert!(error.contains("team-b"), "{error}");
    assert!(error.contains("ferrum"), "{error}");
    assert!(!output.exists(), "no tree may be staged: {error}");
    assert!(
        !bundle.exists(),
        "no credential bundle may be written: {error}"
    );

    // Without a selection the whole document imports, as before.
    let unselected = tempfile::tempdir().unwrap();
    let result = gitforgeops::import::import_from_file_selected(
        &mixed,
        unselected.path(),
        None,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert_eq!((result.proxies, result.consumers), (1, 1));

    // A document wholly inside the selection imports unchanged.
    let single = source.path().join("single.yaml");
    std::fs::write(
        &single,
        gitforgeops::yaml::to_string(&make_test_config()).unwrap(),
    )
    .unwrap();
    let selected = tempfile::tempdir().unwrap();
    let result = gitforgeops::import::import_from_file_selected(
        &single,
        selected.path(),
        Some("ferrum"),
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert_eq!((result.proxies, result.consumers), (1, 1));
    assert!(selected
        .path()
        .join("ferrum/proxies/proxy-test.yaml")
        .exists());
}

#[test]
fn import_from_file_roundtrip() {
    let tmp_export = tempfile::tempdir().unwrap();
    let config = make_test_config();
    let flat_file = tmp_export.path().join("resources.yaml");
    let yaml = gitforgeops::yaml::to_string(&config).unwrap();
    std::fs::write(&flat_file, yaml).unwrap();

    let tmp_import = tempfile::tempdir().unwrap();
    let result = gitforgeops::import::from_file::import_from_file(
        &flat_file,
        tmp_import.path(),
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert_eq!(result.proxies, 1);
    assert_eq!(result.consumers, 1);

    let loaded = gitforgeops::config::load_resources(tmp_import.path()).unwrap();
    assert_eq!(loaded.len(), 2);

    let output_dir = PathBuf::from(tmp_import.path());
    let proxy_file = output_dir.join("ferrum/proxies/proxy-test.yaml");
    let content = std::fs::read_to_string(&proxy_file).unwrap();
    assert!(content.contains("kind: Proxy"));
    assert!(content.contains("proxy-test"));
}

#[test]
fn file_import_preserves_declared_timestamps_and_omits_absent_ones() {
    let created = gitforgeops::timestamp::Timestamp::parse_rfc3339("2019-05-04T11:22:33Z").unwrap();
    let updated = gitforgeops::timestamp::Timestamp::parse_rfc3339("2021-09-12T08:15:00Z").unwrap();

    let mut config = make_test_config();
    config.proxies[0].created_at = Some(created);
    config.proxies[0].updated_at = Some(updated);
    config.consumers[0].created_at = None;
    config.consumers[0].updated_at = None;

    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    let assembled =
        gitforgeops::config::assemble(gitforgeops::config::load_resources(&output).unwrap())
            .unwrap()
            .gateway;

    let proxy = assembled
        .proxies
        .iter()
        .find(|proxy| proxy.id == "proxy-test")
        .unwrap();
    assert_eq!(proxy.created_at, Some(created));
    assert_eq!(proxy.updated_at, Some(updated));

    let consumer = assembled
        .consumers
        .iter()
        .find(|consumer| consumer.id == "consumer-test")
        .unwrap();
    assert_eq!(consumer.created_at, None);
    assert_eq!(consumer.updated_at, None);

    // The written proxy file carries the gateway's real timestamps verbatim.
    let proxy_file =
        std::fs::read_to_string(output.join("ferrum/proxies/proxy-test.yaml")).unwrap();
    assert!(proxy_file.contains("2019-05-04"), "{proxy_file}");
    let consumer_file =
        std::fs::read_to_string(output.join("ferrum/consumers/consumer-test.yaml")).unwrap();
    assert!(!consumer_file.contains("created_at"), "{consumer_file}");
    assert!(!consumer_file.contains("updated_at"), "{consumer_file}");
}

#[test]
fn file_import_requires_an_explicit_private_bundle_for_live_credentials() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-production-key"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("--credential-bundle-output"), "{error}");
    assert!(!output.exists(), "no resource tree may be published");
}

#[test]
fn file_import_preserves_existing_placeholders_without_a_migration_bundle() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("placeholder-export.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "${gh-env-secret:alloc=require}"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.redacted_credential_values, 0);
    let consumer =
        std::fs::read_to_string(output.join("ferrum/consumers/consumer-test.yaml")).unwrap();
    assert!(
        consumer.contains("${gh-env-secret:alloc=require}"),
        "{consumer}"
    );
}

#[test]
fn malformed_placeholder_import_error_does_not_echo_credential_material() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "${gh-env-secret:alloc=must-not-leak}"}]
    }))
    .unwrap();

    let error = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(
        error.contains("malformed gh-env-secret placeholder"),
        "{error}"
    );
    assert!(!error.contains("must-not-leak"), "{error}");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn unterminated_placeholder_import_fails_closed_without_echoing_credential_material() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "${gh-env-secret:unterminated-sensitive-value"}]
    }))
    .unwrap();

    let error = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(
        error.contains("malformed gh-env-secret placeholder"),
        "{error}"
    );
    assert!(!error.contains("unterminated-sensitive-value"), "{error}");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn file_import_writes_a_private_migration_bundle_that_round_trips_exactly() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "first-live-key", "nested": {"token": "keyauth-nested-token"}}, {"key": "second-live-key"}],
        "jwt": [{"secret": "live-jwt-secret-that-is-long-enough"}],
        "hmac_auth": [{"secret": "live-hmac-secret-that-is-long-enough"}]
    }))
    .unwrap();
    let original_credentials = config.consumers[0].credentials.clone();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("credential-migration.json");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.redacted_credential_values, 5);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&bundle_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let raw_bundle = std::fs::read_to_string(&bundle_path).unwrap();
    let (merged, shards) = gitforgeops::secrets::load_bundles_from_env(&raw_bundle).unwrap();
    assert_eq!(shards.len(), 1);
    assert_eq!(
        merged,
        std::collections::BTreeMap::from([
            (
                "ferrum/consumer-test/hmac_auth/secret".to_string(),
                "live-hmac-secret-that-is-long-enough".to_string(),
            ),
            (
                "ferrum/consumer-test/jwt/secret".to_string(),
                "live-jwt-secret-that-is-long-enough".to_string(),
            ),
            (
                "ferrum/consumer-test/keyauth/[1]/key".to_string(),
                "second-live-key".to_string(),
            ),
            (
                "ferrum/consumer-test/keyauth/key".to_string(),
                "first-live-key".to_string(),
            ),
            (
                "ferrum/consumer-test/keyauth/nested/token".to_string(),
                "keyauth-nested-token".to_string(),
            ),
        ])
    );

    let resources = gitforgeops::config::load_resources(&output).unwrap();
    let mut assembled = gitforgeops::config::assemble(resources).unwrap().gateway;
    super::resolver_fixtures::resolve_secrets_with_mode(
        &mut assembled,
        &merged,
        gitforgeops::config::env::GatewayMode::Api,
    )
    .unwrap();
    assert!(
        assembled.consumers[0].credentials == original_credentials,
        "import -> private bundle seed -> assemble introduced credential drift"
    );

    for entry in walkdir::WalkDir::new(&output) {
        let entry = entry.unwrap();
        if !entry.file_type().is_file() {
            continue;
        }
        let bytes = std::fs::read(entry.path()).unwrap();
        for secret in merged.values() {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "secret leaked into {}",
                entry.path().display()
            );
        }
    }
}

#[test]
fn import_brokers_plugin_config_secrets_and_round_trips_exactly() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    let original_plugin_config = serde_json::json!({
        "endpoint": "https://collector.example/v1/traces?token=live-query-secret",
        "headers": {
            "x-honeycomb-team": "live-header-secret"
        },
        "protocol": "grpc"
    });
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "otel-main".to_string(),
        plugin_name: "otel_tracing".to_string(),
        namespace: "ferrum".to_string(),
        config: original_plugin_config.clone(),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("secret-migration.json");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.redacted_credential_values, 0);
    assert_eq!(result.redacted_plugin_config_values, 2);

    let plugin_yaml =
        std::fs::read_to_string(output.join("ferrum/plugins/otel-main.yaml")).unwrap();
    assert!(!plugin_yaml.contains("live-query-secret"));
    assert!(!plugin_yaml.contains("live-header-secret"));
    assert!(plugin_yaml.contains("protocol: grpc"));
    assert_eq!(
        plugin_yaml
            .matches("${gh-env-secret:alloc=require}")
            .count(),
        2
    );

    let raw_bundle = std::fs::read_to_string(&bundle_path).unwrap();
    let (merged, _) = gitforgeops::secrets::load_bundles_from_env(&raw_bundle).unwrap();
    assert_eq!(
        merged,
        std::collections::BTreeMap::from([
            (
                "ferrum/otel-main/@plugin/otel_tracing/config/endpoint".to_string(),
                "https://collector.example/v1/traces?token=live-query-secret".to_string(),
            ),
            (
                "ferrum/otel-main/@plugin/otel_tracing/config/headers/x-honeycomb-team".to_string(),
                "live-header-secret".to_string(),
            ),
        ])
    );

    let resources = gitforgeops::config::load_resources(&output).unwrap();
    let mut assembled = gitforgeops::config::assemble(resources).unwrap().gateway;
    super::resolver_fixtures::resolve_secrets_with_mode(
        &mut assembled,
        &merged,
        gitforgeops::config::env::GatewayMode::Api,
    )
    .unwrap();
    assert_eq!(assembled.plugin_configs[0].config, original_plugin_config);
}

/// GHSA-5p93-qfr5-m7m9: an `openapi_validator` `bypass.header_present` value
/// is a shared secret that skips request validation. Import used to write it
/// into the plugin's resource file verbatim while brokering the identical
/// `waf` exemption. Both now land in the private migration bundle.
#[test]
fn import_brokers_openapi_validator_bypass_secrets_like_the_waf_exemption() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    for (id, plugin_name, plugin_config) in [
        (
            "oav1",
            "openapi_validator",
            serde_json::json!({"bypass": {
                "paths": ["/health"],
                "header_present": {"x-internal-scan": "synthetic-bypass-shared-value"}
            }}),
        ),
        (
            "waf1",
            "waf",
            serde_json::json!({"mode": "enforce", "global_exemptions": {
                "header_present": {"x-internal-scan": "synthetic-waf-shared-value"}
            }}),
        ),
    ] {
        config.plugin_configs.push(PluginConfig {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            plugin_name: plugin_name.to_string(),
            namespace: "ferrum".to_string(),
            config: plugin_config,
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        });
    }
    let original_plugin_configs: Vec<serde_json::Value> = config
        .plugin_configs
        .iter()
        .map(|plugin| plugin.config.clone())
        .collect();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("secret-migration.json");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert_eq!(result.redacted_plugin_config_values, 2);

    for id in ["oav1", "waf1"] {
        let plugin_yaml =
            std::fs::read_to_string(output.join(format!("ferrum/plugins/{id}.yaml"))).unwrap();
        assert!(!plugin_yaml.contains("synthetic-"), "{id}");
        assert!(
            plugin_yaml.contains("x-internal-scan: ${gh-env-secret:alloc=require}"),
            "{id}"
        );
    }
    let bypass_yaml = std::fs::read_to_string(output.join("ferrum/plugins/oav1.yaml")).unwrap();
    assert!(bypass_yaml.contains("/health"), "{bypass_yaml}");

    let raw_bundle = std::fs::read_to_string(&bundle_path).unwrap();
    let (merged, _) = gitforgeops::secrets::load_bundles_from_env(&raw_bundle).unwrap();
    assert_eq!(
        merged.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "ferrum/oav1/@plugin/openapi_validator/config/bypass/header_present/x-internal-scan",
            "ferrum/waf1/@plugin/waf/config/global_exemptions/header_present/x-internal-scan",
        ]
    );

    let resources = gitforgeops::config::load_resources(&output).unwrap();
    let mut assembled = gitforgeops::config::assemble(resources).unwrap().gateway;
    super::resolver_fixtures::resolve_secrets_with_mode(
        &mut assembled,
        &merged,
        gitforgeops::config::env::GatewayMode::Api,
    )
    .unwrap();
    let mut resolved: Vec<(String, serde_json::Value)> = assembled
        .plugin_configs
        .iter()
        .map(|plugin| (plugin.id.clone(), plugin.config.clone()))
        .collect();
    resolved.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        resolved
            .iter()
            .map(|(_, config)| config.clone())
            .collect::<Vec<_>>()
            == original_plugin_configs,
        "import -> private bundle seed -> assemble changed a plugin config"
    );
}

/// F5: a plugin this build does not know has no schema to classify it by, so
/// only the key/URL sensitivity heuristics run. What they flag is brokered;
/// what they do not would land in the committed file verbatim, so it takes an
/// explicit `--allow-plaintext-plugin-config <plugin_name>` and is named in a
/// review notice afterwards. Capturing `mode: strict` into a GitHub
/// Environment Secret instead would make the imported repo unappliable
/// without telling anyone why.
#[test]
fn custom_plugin_import_brokers_heuristic_matches_and_reports_the_rest() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("secret-migration.json");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "custom".to_string(),
        plugin_name: "enterprise_custom".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({
            "mode": "strict",
            "opaque": {"value": "probably-a-tuning-knob"},
            "signing_key": "custom-unclassified-material",
            "extra_headers": {"x-vendor-auth": "custom-unclassified-header"},
            "api_key": "live-vendor-key",
            "headers": {"x-vendor-auth": "live-vendor-header"}
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &["enterprise_custom".to_string()],
    )
    .unwrap();

    assert_eq!(result.redacted_plugin_config_values, 2);
    let plugin_yaml = std::fs::read_to_string(output.join("ferrum/plugins/custom.yaml")).unwrap();
    assert!(!plugin_yaml.contains("live-vendor-key"), "{plugin_yaml}");
    assert!(!plugin_yaml.contains("live-vendor-header"), "{plugin_yaml}");
    // The plugin still says what it does.
    assert!(plugin_yaml.contains("strict"), "{plugin_yaml}");
    assert!(plugin_yaml.contains("custom-unclassified-material"));
    assert!(plugin_yaml.contains("custom-unclassified-header"));
    assert!(
        plugin_yaml.contains("probably-a-tuning-knob"),
        "{plugin_yaml}"
    );

    let notice = result.custom_plugin_review_notice().expect("review notice");
    assert!(notice.contains("WARNING"), "{notice}");
    assert!(notice.contains("plugin_name=enterprise_custom"), "{notice}");
    assert!(notice.contains("mode"), "{notice}");
    assert!(notice.contains("opaque.value"), "{notice}");
    assert!(notice.contains("signing_key"), "{notice}");
    assert!(notice.contains("extra_headers.x-vendor-auth"), "{notice}");
    assert!(!notice.contains("api_key"), "{notice}");
}

/// Schema-covered builtin secrets are brokered without a plaintext allowance.
#[test]
fn builtin_plugin_import_raises_no_review_notice() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("secret-migration.json");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "otel".to_string(),
        plugin_name: "otel_tracing".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({
            "endpoint": "https://collector.example/v1/traces",
            "headers": {"x-honeycomb-team": "live-team-key"}
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.redacted_plugin_config_values, 2);
    assert!(result.custom_plugin_review_notice().is_none());
}

#[test]
fn spec_owned_plugin_secrets_are_skipped_without_creating_migration_slots() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "spec-otel".to_string(),
        plugin_name: "otel_tracing".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({"authorization": "Bearer spec-owned-secret"}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: Some("payments-v1".to_string()),
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert_eq!(result.skipped_spec_owned, 1);
    assert_eq!(result.redacted_plugin_config_values, 0);
    assert!(!output.join("ferrum/plugins/spec-otel.yaml").exists());
}

#[test]
fn credential_migration_bundle_shards_by_exact_encoded_json_size() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    let values = (0..12)
        .map(|index| {
            serde_json::json!({
                "secret": format!("{}-{index}", "\"".repeat(4_000))
            })
        })
        .collect::<Vec<_>>();
    config.consumers[0]
        .credentials
        .insert("hmac_auth".to_string(), serde_json::Value::Array(values));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("credential-migration.json");
    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    let raw = std::fs::read_to_string(&bundle_path).unwrap();
    let outer: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let shards = outer.as_object().unwrap();
    assert!(
        shards.len() > 1,
        "expected encoded values to require shards"
    );
    for (name, bundle) in shards {
        let compact_size = serde_json::to_vec(bundle).unwrap().len();
        assert!(
            compact_size <= gitforgeops::secrets::bundle::BUNDLE_SOFT_LIMIT_BYTES,
            "{name} encoded to {compact_size} bytes"
        );
    }
    let (merged, parsed_shards) = gitforgeops::secrets::load_bundles_from_env(&raw).unwrap();
    assert_eq!(merged.len(), 12);
    assert_eq!(parsed_shards.len(), shards.len());
}

#[test]
fn credential_migration_bundle_refuses_unbound_shards_before_publication() {
    use gitforgeops::secrets::bundle::{BUNDLE_SOFT_LIMIT_BYTES, MAX_BUNDLE_SHARDS};

    // Each synthetic value needs its own shard. The exact supported ceiling
    // succeeds, while one more slot must leave both destinations unpublished.
    for count in [MAX_BUNDLE_SHARDS, MAX_BUNDLE_SHARDS + 1] {
        let source_dir = tempfile::tempdir().unwrap();
        let backup_path = source_dir.path().join("backup.yaml");
        let mut config = make_test_config();
        config.consumers[0].credentials.clear();
        let values = (0..count)
            .map(|index| {
                serde_json::json!({
                    "secret": format!("{}-{index}", "x".repeat(BUNDLE_SOFT_LIMIT_BYTES / 2))
                })
            })
            .collect::<Vec<_>>();
        config.consumers[0]
            .credentials
            .insert("hmac_auth".to_string(), serde_json::Value::Array(values));
        std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
        let destination = tempfile::tempdir().unwrap();
        let output = destination.path().join("resources");
        let bundle_path = destination.path().join("migration.json");
        let result = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle_path),
            &strict_passthrough(),
            &[],
        );

        if count == MAX_BUNDLE_SHARDS {
            result.unwrap();
            let raw = std::fs::read_to_string(&bundle_path).unwrap();
            let (merged, shards) = gitforgeops::secrets::load_bundles_from_env(&raw).unwrap();
            assert_eq!(merged.len(), count as usize);
            assert_eq!(shards.len(), MAX_BUNDLE_SHARDS as usize);
            assert!(shards.keys().all(|shard| *shard < MAX_BUNDLE_SHARDS));
            assert!(output.exists());
        } else {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("MAX_BUNDLE_SHARDS"), "{error}");
            assert!(error.contains("import"), "{error}");
            assert!(!bundle_path.exists());
            assert!(!output.exists());
        }
    }
}

#[test]
fn credential_migration_bundle_must_stay_outside_the_resource_tree() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-production-key"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let unsafe_bundle = output.join("do-not-commit.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&unsafe_bundle),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(
        error.contains("outside the import resource tree"),
        "{error}"
    );
    assert!(!output.exists());
}

#[test]
fn credential_migration_bundle_cannot_overwrite_its_source_backup() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-production-key"}]
    }))
    .unwrap();
    let original = gitforgeops::yaml::to_string(&config).unwrap();
    std::fs::write(&backup_path, &original).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&backup_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(
        error.contains("may not overwrite its source backup"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(&backup_path).unwrap(), original);
    assert!(!output.exists());
}

#[cfg(unix)]
#[test]
fn credential_migration_bundle_cannot_alias_source_via_symlink_dotdot() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let source_dir = root.path().join("source");
    std::fs::create_dir_all(source_dir.join("sub")).unwrap();
    let source = source_dir.join("backup.yaml");
    std::fs::write(&source, "source backup").unwrap();

    let outside = tempfile::tempdir().unwrap();
    symlink(source_dir.join("sub"), outside.path().join("jump")).unwrap();
    let alias = outside.path().join("jump/../backup.yaml");

    let output = root.path().join("resources");
    let error = gitforgeops::import::from_file::import_from_file(
        &source,
        &output,
        Some(&alias),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("may not overwrite its source backup"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(source).unwrap(), "source backup");
}

#[test]
fn credential_migration_bundle_is_rejected_inside_a_git_worktree() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-production-key"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let unsafe_bundle = std::env::current_dir()
        .unwrap()
        .join(format!(".never-write-{}.json", std::process::id()));
    assert!(!unsafe_bundle.exists());
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&unsafe_bundle),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("outside every Git worktree"), "{error}");
    assert!(!unsafe_bundle.exists());
    assert!(!output.exists());
}

#[cfg(unix)]
#[test]
fn credential_migration_bundle_rejects_dotdot_after_symlink_into_worktree() {
    use std::os::unix::fs::symlink;

    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-production-key"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let outside = tempfile::tempdir().unwrap();
    symlink(
        std::env::current_dir().unwrap().join("src"),
        outside.path().join("jump"),
    )
    .unwrap();
    let unsafe_bundle = outside.path().join("jump/../never-write-credentials.json");

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&unsafe_bundle),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("outside every Git worktree"), "{error}");
    assert!(!std::env::current_dir()
        .unwrap()
        .join("never-write-credentials.json")
        .exists());
    assert!(!output.exists());
}

#[test]
fn imported_resource_yaml_is_byte_deterministic() {
    let mut config = make_test_config();
    // Two recognized types, inserted out of order, so map ordering is what the
    // byte comparison exercises.
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "mtls_auth": [{"identity": "z"}],
        "basicauth": [{"password": "x"}]
    }))
    .unwrap();
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();

    split_config(&config, left.path()).unwrap();
    split_config(&config, right.path()).unwrap();

    for relative in [
        ".gitforgeops-import.json",
        "ferrum/proxies/proxy-test.yaml",
        "ferrum/consumers/consumer-test.yaml",
    ] {
        assert_eq!(
            std::fs::read(left.path().join(relative)).unwrap(),
            std::fs::read(right.path().join(relative)).unwrap(),
            "non-deterministic import output at {relative}"
        );
    }
}

#[test]
fn import_rejects_an_empty_resource_id() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].id.clear();

    let error = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(error.contains("unsafe id"), "{error}");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn import_encodes_leading_underscore_ids_instead_of_dead_ending() {
    // A live id starting with `_` cannot become `_id.yaml` (the loader treats
    // that prefix as intentionally disabled and would silently drop the
    // resource), but failing the whole import is no better: the id belongs to
    // the gateway and the operator cannot rename it from here. The leading
    // character is percent-encoded instead, and identity still comes from
    // `spec.id`, so the resource round-trips.
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].id = "_disabled-by-loader".to_string();

    split_config(&config, tmp.path()).expect("import must not dead-end on an underscore id");
    let written = tmp.path().join("ferrum/proxies/%5Fdisabled-by-loader.yaml");
    assert!(written.is_file(), "expected {}", written.display());

    let loaded = gitforgeops::config::load_resources(tmp.path()).unwrap();
    let ids: Vec<String> = loaded
        .iter()
        .filter_map(|(_, resource)| match resource {
            Resource::Proxy { spec } => Some(spec.id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(ids, vec!["_disabled-by-loader".to_string()]);
}

#[test]
fn import_keeps_encoded_and_literal_ids_distinct() {
    // Encoding only the first character keeps the mapping injective: `_foo`
    // and `%5Ffoo` are different resources and must not collide on one path.
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.proxies[0].id = "_collide".to_string();
    let mut twin = config.proxies[0].clone();
    twin.id = "%5Fcollide".to_string();
    config.proxies.push(twin);

    split_config(&config, tmp.path()).unwrap();
    for name in ["%5Fcollide.yaml", "%255Fcollide.yaml"] {
        let path = tmp.path().join("ferrum/proxies").join(name);
        assert!(path.is_file(), "expected {}", path.display());
    }
}

/// Proxy ids from an import of `config`, in the order the loader assembles them.
fn loaded_proxy_ids(root: &std::path::Path) -> Vec<String> {
    gitforgeops::config::load_resources(root)
        .unwrap()
        .iter()
        .filter_map(|(_, resource)| match resource {
            Resource::Proxy { spec } => Some(spec.id.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn import_keeps_ids_whose_filename_would_exceed_the_component_limit() {
    // Edge accepts ids up to 254 bytes, but `<id>.yaml` is over the common
    // 255-byte filename limit from 251 bytes on. One such id used to fail the
    // whole import with ENAMETOOLONG (issue #834). Ids that fit keep their
    // readable name; longer ones get a short deterministic name, and identity
    // still comes from `spec.id`.
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    let template = config.proxies[0].clone();
    config.proxies.clear();
    let mut expected = Vec::new();
    for (index, id) in [
        "a".repeat(250),
        "a".repeat(251),
        "a".repeat(254),
        format!("{}-one", "b".repeat(248)),
        format!("{}-two", "b".repeat(248)),
        format!("_{}", "c".repeat(253)),
        format!("%{}", "d".repeat(253)),
        format!("{}é", "e".repeat(250)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut proxy = template.clone();
        proxy.id = id.clone();
        proxy.listen_path = Some(format!("/long-{index}"));
        config.proxies.push(proxy);
        expected.push(id);
    }

    split_config(&config, tmp.path()).expect("a long Edge-valid id must not fail the import");

    let dir = tmp.path().join("ferrum/proxies");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names.len(), expected.len(), "{names:?}");
    for name in &names {
        assert!(name.len() <= 255, "{} bytes: {name}", name.len());
        assert!(name.ends_with(".yaml"), "{name}");
        assert!(!name.starts_with('_'), "{name}");
    }
    // An id that fits keeps the readable `<id>.yaml` name.
    assert!(
        names.contains(&format!("{}.yaml", "a".repeat(250))),
        "{names:?}"
    );

    let mut loaded = loaded_proxy_ids(tmp.path());
    loaded.sort();
    expected.sort();
    assert_eq!(loaded, expected);

    // Deterministic: a second import picks the same names.
    let again = tempfile::tempdir().unwrap();
    split_config(&config, again.path()).unwrap();
    let mut second: Vec<String> = std::fs::read_dir(again.path().join("ferrum/proxies"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    second.sort();
    assert_eq!(names, second);
}

#[test]
fn a_long_id_does_not_drop_unrelated_resources_from_the_import() {
    // The issue's reproduction: one 254-byte id beside a short one.
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    let mut long = config.proxies[0].clone();
    long.id = "a".repeat(254);
    long.listen_path = Some("/orders".to_string());
    config.proxies.push(long);

    split_config(&config, tmp.path()).unwrap();
    let mut loaded = loaded_proxy_ids(tmp.path());
    loaded.sort();
    assert_eq!(loaded, vec!["a".repeat(254), "proxy-test".to_string()]);
}

/// Proxy ids per namespace in the order `export` assembles them.
fn assembled_proxy_ids(root: &std::path::Path) -> Vec<(String, String)> {
    let loaded = gitforgeops::config::load_resources(root).unwrap();
    gitforgeops::config::assemble(loaded)
        .unwrap()
        .gateway
        .proxies
        .iter()
        .map(|proxy| (proxy.namespace.clone(), proxy.id.clone()))
        .collect()
}

fn routed_proxy(template: &Proxy, namespace: &str, id: &str, listen_path: &str) -> Proxy {
    let mut proxy = template.clone();
    proxy.namespace = namespace.to_string();
    proxy.id = id.to_string();
    proxy.listen_path = Some(listen_path.to_string());
    proxy
}

fn proxy_file_names(root: &std::path::Path, namespace: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join(namespace).join("proxies"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn import_preserves_the_source_order_of_overlapping_regex_routes() {
    // Edge serves the first matching regex route in configuration order. The
    // source puts `z-priority` (`~/orders/[0-9]+`) before the broader
    // `a-standard` (`~/orders/[^/]+`); id-derived filenames used to assemble
    // them the other way round, silently sending `/orders/42` to a different
    // backend after an otherwise clean migration (issue #835).
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "z-priority", "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", "m-control", "/health"),
            routed_proxy(&template, "ferrum", "a-standard", "~/orders/[^/]+"),
            // Another namespace keeps its own regex order independently.
            routed_proxy(&template, "retail", "y-first", "~/a/.*"),
            routed_proxy(&template, "retail", "b-second", "~/.*"),
        ],
        ..GatewayConfig::default()
    };

    let result = split_config(&config, tmp.path()).unwrap();

    let regex_order = |namespace: &str| -> Vec<String> {
        assembled_proxy_ids(tmp.path())
            .into_iter()
            .filter(|(ns, id)| ns == namespace && id != "m-control")
            .map(|(_, id)| id)
            .collect()
    };
    assert_eq!(regex_order("ferrum"), vec!["z-priority", "a-standard"]);
    assert_eq!(regex_order("retail"), vec!["y-first", "b-second"]);
    // The non-regex control route keeps its readable name.
    assert!(proxy_file_names(tmp.path(), "ferrum").contains(&"m-control.yaml".to_string()));
    // Identity is untouched.
    let mut ids: Vec<String> = assembled_proxy_ids(tmp.path())
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        vec![
            "a-standard",
            "b-second",
            "m-control",
            "y-first",
            "z-priority"
        ]
    );
    // The operator is told why the names changed and what a database-backed
    // gateway does instead.
    let notice = result
        .regex_route_order_notice()
        .expect("a reordering import must explain the filenames");
    assert!(notice.contains("ferrum"), "{notice}");
    assert!(notice.contains("retail"), "{notice}");

    // Deterministic.
    let again = tempfile::tempdir().unwrap();
    split_config(&config, again.path()).unwrap();
    for namespace in ["ferrum", "retail"] {
        assert_eq!(
            proxy_file_names(tmp.path(), namespace),
            proxy_file_names(again.path(), namespace)
        );
    }
}

#[test]
fn import_keeps_plain_names_when_filename_order_already_matches_regex_order() {
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "a-specific", "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", "z-control", "/health"),
            routed_proxy(&template, "ferrum", "b-broad", "~/orders/[^/]+"),
        ],
        ..GatewayConfig::default()
    };

    let result = split_config(&config, tmp.path()).unwrap();
    assert_eq!(
        proxy_file_names(tmp.path(), "ferrum"),
        vec!["a-specific.yaml", "b-broad.yaml", "z-control.yaml"]
    );
    assert!(result.ordered_regex_routes.is_empty());
    // Nothing was renamed, but two regex routes still get the API-mode
    // caveat, and the notice does not claim a rename.
    let notice = result.regex_route_order_notice().expect("API-mode caveat");
    assert!(!notice.contains("were written as"), "{notice}");
    assert!(notice.contains("API mode"), "{notice}");

    // A single regex route has no priority to lose: no notice at all.
    let single = tempfile::tempdir().unwrap();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "z-only", "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", "a-control", "/health"),
        ],
        ..GatewayConfig::default()
    };
    let result = split_config(&config, single.path()).unwrap();
    assert!(result.regex_route_order_notice().is_none());
}

#[test]
fn import_orders_regex_routes_by_the_loaders_byte_order_not_by_id_order() {
    // `a` < `a-b` as ids, but the loader sorts filenames, and `a-b.yaml` <
    // `a.yaml` because `-` sorts before `.`. Source order `a`, `a-b` must
    // still survive.
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "a", "~/x/[0-9]+"),
            routed_proxy(&template, "ferrum", "a-b", "~/x/.*"),
        ],
        ..GatewayConfig::default()
    };

    split_config(&config, tmp.path()).unwrap();
    let ids: Vec<String> = assembled_proxy_ids(tmp.path())
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    assert_eq!(ids, vec!["a", "a-b"]);
}

#[test]
fn ordering_regex_routes_keeps_long_ids_within_the_filename_limit() {
    // A 250-byte id imports under its plain 255-byte name; once its namespace
    // needs ordering, the `%7E<position>-` lead must not push it over the
    // filesystem's component limit and fail the whole import.
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let long_z = format!("z{}", "z".repeat(249));
    let long_a = format!("a{}é", "a".repeat(247));
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", &long_z, "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", &long_a, "~/orders/[^/]+"),
        ],
        ..GatewayConfig::default()
    };

    split_config(&config, tmp.path()).expect("long regex route ids must still import");
    for name in proxy_file_names(tmp.path(), "ferrum") {
        assert!(name.len() <= 255, "{} bytes: {name}", name.len());
    }
    let ids: Vec<String> = assembled_proxy_ids(tmp.path())
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    assert_eq!(ids, vec![long_z, long_a]);
}

#[test]
fn ordering_regex_routes_composes_with_overlong_digest_filenames() {
    // Over-long ids (251–254 bytes) get `%23<prefix>~<sha256>.yaml` digest
    // filenames (issue #834), which start with `%` and sort before ASCII
    // letters. When a short regex route precedes an over-long one — or two
    // over-long ids share a prefix — positional `%7E<position>-` naming must
    // still preserve source order and keep every filename <= 255 bytes.
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let overlong_one = format!("{}-one", "z".repeat(250));
    let overlong_two = format!("{}-two", "z".repeat(250));
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "a-priority", "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", &overlong_one, "~/orders/v1/.*"),
            routed_proxy(&template, "ferrum", &overlong_two, "~/orders/.*"),
        ],
        ..GatewayConfig::default()
    };

    let result = split_config(&config, tmp.path())
        .expect("reordered regex routes with over-long ids must import");
    let names = proxy_file_names(tmp.path(), "ferrum");
    assert_eq!(names.len(), 3, "{names:?}");
    for name in &names {
        assert!(name.len() <= 255, "{} bytes: {name}", name.len());
        assert!(name.starts_with("%7E"), "{name}");
        assert!(name.ends_with(".yaml"), "{name}");
    }
    assert_eq!(result.ordered_regex_routes, vec![("ferrum".to_string(), 3)]);
    let ids: Vec<String> = assembled_proxy_ids(tmp.path())
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    assert_eq!(
        ids,
        vec!["a-priority".to_string(), overlong_one, overlong_two]
    );
}

#[test]
fn ordering_regex_routes_does_not_hide_a_duplicate_id() {
    // `z`, `a`, `z` would get three distinct positional names; the duplicate
    // must still be refused, with nothing written.
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "z", "~/z/.*"),
            routed_proxy(&template, "ferrum", "a", "~/a/.*"),
            routed_proxy(&template, "ferrum", "z", "/plain"),
        ],
        ..GatewayConfig::default()
    };

    let error = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(error.contains("duplicate"), "{error}");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn a_regex_order_an_api_mode_gateway_cannot_keep_is_reported_even_without_renaming() {
    // `a-b.yaml` sorts before `a.yaml`, so the files already load in source
    // order and nothing is renamed. A database-backed gateway still loads `a`
    // first (id order), and appends incrementally added routes, so the
    // caveat is printed whenever a namespace has two regex routes.
    let tmp = tempfile::tempdir().unwrap();
    let template = make_test_config().proxies[0].clone();
    let config = GatewayConfig {
        proxies: vec![
            routed_proxy(&template, "ferrum", "a-b", "~/orders/[0-9]+"),
            routed_proxy(&template, "ferrum", "a", "~/orders/[^/]+"),
        ],
        ..GatewayConfig::default()
    };

    let result = split_config(&config, tmp.path()).unwrap();
    assert_eq!(
        proxy_file_names(tmp.path(), "ferrum"),
        vec!["a-b.yaml", "a.yaml"]
    );
    assert!(result.ordered_regex_routes.is_empty());
    let notice = result
        .regex_route_order_notice()
        .expect("an id-order mismatch must be reported");
    assert!(notice.contains("more than one regex route"), "{notice}");
    assert!(notice.contains("API mode"), "{notice}");
}

#[test]
fn import_reports_backup_sections_it_cannot_represent() {
    // `Resource` models four kinds. API specs and gateway trust bundles are
    // admin-API-managed and must not be written as resource files that
    // `apply` could never round-trip — they are counted and reported instead.
    let result = gitforgeops::import::ImportResult {
        proxies: 2,
        skipped_api_specs: 3,
        skipped_trust_bundles: 1,
        ..Default::default()
    };

    let notice = result
        .unmanaged_sections_notice()
        .expect("expected a notice");
    assert!(notice.contains("3 API spec(s)"), "{notice}");
    assert!(notice.contains("1 gateway trust-bundle"), "{notice}");
    assert!(notice.contains("/api-specs"), "{notice}");
}

// --- Spec-owned resources (G2) ----------------------------------------------

/// A resource carrying an `api_spec_id` is owned by the gateway's OpenAPI-spec
/// ingestion, which rewrites it on every spec import. Writing it as a repo file
/// would give it a second owner and produce drift no edit resolves, so import
/// skips and counts it.
#[test]
fn split_config_skips_spec_provisioned_resources() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();

    // A second proxy, identical except that the spec owns it.
    let mut spec_proxy = config.proxies[0].clone();
    spec_proxy.id = "proxy-from-spec".to_string();
    spec_proxy.api_spec_id = Some("spec-petstore".to_string());
    config.proxies.push(spec_proxy);

    let result = split_config(&config, tmp.path()).unwrap();

    assert_eq!(result.proxies, 1, "only the repo-owned proxy is written");
    assert_eq!(result.skipped_spec_owned, 1);
    assert!(tmp.path().join("ferrum/proxies/proxy-test.yaml").exists());
    assert!(
        !tmp.path()
            .join("ferrum/proxies/proxy-from-spec.yaml")
            .exists(),
        "a spec-provisioned proxy must not be written as a repo file"
    );
}

#[test]
fn split_config_skips_spec_provisioned_upstreams_and_plugin_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let upstream: Upstream = gitforgeops::yaml::from_str(
        "id: pool-from-spec\nnamespace: ferrum\ntargets: []\napi_spec_id: spec-petstore\n",
    )
    .unwrap();
    let plugin: PluginConfig = gitforgeops::yaml::from_str(
        "id: plugin-from-spec\nnamespace: ferrum\nplugin_name: cors\nscope: global\napi_spec_id: spec-petstore\n",
    )
    .unwrap();
    let config = GatewayConfig {
        upstreams: vec![upstream],
        plugin_configs: vec![plugin],
        ..GatewayConfig::default()
    };

    let result = split_config(&config, tmp.path()).unwrap();

    assert_eq!(result.upstreams, 0);
    assert_eq!(result.plugin_configs, 0);
    assert_eq!(result.skipped_spec_owned, 2);
    assert!(
        gitforgeops::config::load_resources(tmp.path())
            .unwrap()
            .is_empty(),
        "nothing spec-owned may land in the resource tree"
    );
}

#[test]
fn import_notice_reports_skipped_spec_provisioned_resources() {
    let result = gitforgeops::import::ImportResult {
        proxies: 2,
        skipped_spec_owned: 4,
        ..Default::default()
    };

    let notice = result
        .unmanaged_sections_notice()
        .expect("expected a notice");
    assert!(
        notice.contains("4 spec-provisioned resources skipped — managed by API spec ingestion"),
        "{notice}"
    );
    assert!(notice.contains("api_spec_id"), "{notice}");
}

#[test]
fn import_notice_covers_spec_owned_and_unmanaged_sections_together() {
    let result = gitforgeops::import::ImportResult {
        skipped_api_specs: 1,
        skipped_trust_bundles: 2,
        skipped_spec_owned: 3,
        ..Default::default()
    };

    let notice = result
        .unmanaged_sections_notice()
        .expect("expected a notice");
    assert!(notice.contains("1 API spec(s)"), "{notice}");
    assert!(notice.contains("2 gateway trust-bundle"), "{notice}");
    assert!(notice.contains("3 spec-provisioned resources"), "{notice}");
}

#[test]
fn import_is_quiet_when_the_backup_has_no_unmanaged_sections() {
    let result = gitforgeops::import::ImportResult {
        proxies: 1,
        ..Default::default()
    };
    assert!(result.unmanaged_sections_notice().is_none());
}

#[test]
fn import_replaces_every_string_credential_leaf_before_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-key", "nested": {"token": "keyauth-nested-token"}}, {"key": "second-key"}],
        "jwt": [{"secret": "live-jwt-secret-that-is-long-enough"}],
        "hmac_auth": [{
            "secret": "live-hmac-secret-that-is-long-enough",
        }],
        "mtls_auth": [{"identity": "CN=production-client"}],
        "basicauth": [{"password_hash": "hmac_sha256:live-hash"}]
    }))
    .unwrap();

    let result = split_config(&config, tmp.path()).unwrap();
    // `mtls_auth[].identity` is a certificate subject, not a secret: it has to
    // match a real certificate, cannot be generated, and blanking it would
    // leave the resource file unable to say which certificate it means.
    assert_eq!(result.redacted_credential_values, 6);

    let consumer =
        std::fs::read_to_string(tmp.path().join("ferrum/consumers/consumer-test.yaml")).unwrap();
    for secret in [
        "live-key",
        "second-key",
        "live-jwt-secret-that-is-long-enough",
        "live-hmac-secret-that-is-long-enough",
        "hmac_sha256:live-hash",
        "keyauth-nested-token",
    ] {
        assert!(
            !consumer.contains(secret),
            "redacted Consumer output contained a credential fixture"
        );
    }
    assert!(
        consumer.contains("CN=production-client"),
        "the mTLS identity must survive import: {consumer}"
    );
    assert_eq!(
        consumer.matches("${gh-env-secret:alloc=require}").count(),
        6,
        "redacted Consumer output did not contain every expected placeholder"
    );
    for entry in walkdir::WalkDir::new(tmp.path()) {
        let entry = entry.unwrap();
        if !entry.file_type().is_file() {
            continue;
        }
        let bytes = std::fs::read(entry.path()).unwrap();
        for secret in [
            "live-key",
            "second-key",
            "live-jwt-secret-that-is-long-enough",
            "live-hmac-secret-that-is-long-enough",
            "hmac_sha256:live-hash",
            "keyauth-nested-token",
        ] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "generated import output contained a credential fixture"
            );
        }
    }
    let notice = result.unmanaged_sections_notice().unwrap();
    assert!(notice.contains("6 credential value(s)"), "{notice}");
}

/// F5: `mtls_auth[].identity` is a certificate subject, not a secret.
/// Brokering it would demand a hand-seeded slot for a public value.
#[test]
fn import_keeps_consumer_identity_fields_out_of_the_broker() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "basicauth": [{"password_hash": "hmac_sha256:live"}],
        "mtls_auth": [{"identity": "CN=production-client"}],
        "keyauth": [{"key": "live-key-value"}]
    }))
    .unwrap();

    let result = split_config(&config, tmp.path()).unwrap();

    assert_eq!(result.redacted_credential_values, 2);
    let consumer =
        std::fs::read_to_string(tmp.path().join("ferrum/consumers/consumer-test.yaml")).unwrap();
    assert!(consumer.contains("CN=production-client"), "{consumer}");
    assert!(!consumer.contains("hmac_sha256:live"), "{consumer}");
    assert!(!consumer.contains("live-key-value"), "{consumer}");
}

#[test]
fn import_from_file_rejects_legacy_basicauth_username_before_publishing() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "basicauth": [{"username": "legacy-user", "password": "legacy-secret-password-value"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("credential-migration.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .expect_err("legacy basicauth username must be refused before publishing")
    .to_string();

    assert!(error.contains("credentials.basicauth[0]"), "{error}");
    assert!(
        error.contains("`username` is not a basicauth entry field"),
        "{error}"
    );
    assert!(
        !output.exists(),
        "import must not publish any tree on failure"
    );
    assert!(
        !bundle_path.exists(),
        "import must not write a credential bundle on failure"
    );
}

#[test]
fn imported_placeholders_derive_the_expected_broker_slots() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "first-value", "nested": {"token": "keyauth-nested-secret"}}, {"key": "second-value"}],
        "jwt": [{"secret": "jwt-secret"}],
        "hmac_auth": [{"secret": "hmac-secret"}]
    }))
    .unwrap();
    let original_credentials = config.consumers[0].credentials.clone();

    split_config(&config, tmp.path()).unwrap();
    let resources = gitforgeops::config::load_resources(tmp.path()).unwrap();
    let assembled = gitforgeops::config::assemble(resources).unwrap();
    let report = super::resolver_fixtures::report_secrets(
        &assembled.gateway,
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    let slots = report
        .results
        .iter()
        .map(|result| result.slot.as_str())
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        slots,
        std::collections::BTreeSet::from([
            "ferrum/consumer-test/hmac_auth/secret",
            "ferrum/consumer-test/jwt/secret",
            "ferrum/consumer-test/keyauth/[1]/key",
            "ferrum/consumer-test/keyauth/key",
            "ferrum/consumer-test/keyauth/nested/token",
        ])
    );

    let bundle = std::collections::BTreeMap::from([
        (
            "ferrum/consumer-test/keyauth/key".to_string(),
            "first-value".to_string(),
        ),
        (
            "ferrum/consumer-test/keyauth/nested/token".to_string(),
            "keyauth-nested-secret".to_string(),
        ),
        (
            "ferrum/consumer-test/keyauth/[1]/key".to_string(),
            "second-value".to_string(),
        ),
        (
            "ferrum/consumer-test/jwt/secret".to_string(),
            "jwt-secret".to_string(),
        ),
        (
            "ferrum/consumer-test/hmac_auth/secret".to_string(),
            "hmac-secret".to_string(),
        ),
    ]);
    let mut round_tripped = assembled.gateway;
    super::resolver_fixtures::resolve_secrets_with_mode(
        &mut round_tripped,
        &bundle,
        gitforgeops::config::env::GatewayMode::Api,
    )
    .unwrap();
    assert_eq!(
        round_tripped.consumers[0].credentials, original_credentials,
        "seeding the derived slots must reconstruct the imported credential document without drift"
    );
}

#[test]
fn unsafe_credential_shape_fails_before_publishing_any_files() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = make_test_config();
    config.consumers[0]
        .credentials
        .insert("hmac_auth".to_string(), serde_json::json!({"secret": 1234}));

    let error = split_config(&config, tmp.path()).unwrap_err().to_string();
    assert!(error.contains("non-string leaf"), "{error}");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn import_requires_an_empty_output_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let sentinel = tmp.path().join("keep.txt");
    std::fs::write(&sentinel, "keep me").unwrap();

    let error = split_config(&make_test_config(), tmp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("non-empty output directory"), "{error}");
    assert_eq!(std::fs::read_to_string(sentinel).unwrap(), "keep me");
}

#[test]
fn import_atomically_creates_an_absent_output_tree() {
    let parent = tempfile::tempdir().unwrap();
    let output = parent.path().join("new-import");

    let result = split_config(&make_test_config(), &output).unwrap();
    assert_eq!(result.proxies, 1);
    assert!(output.join("ferrum/proxies/proxy-test.yaml").exists());
    assert!(std::fs::read_dir(parent.path()).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".gitforgeops-import-")));
}

#[test]
fn file_import_parses_and_reports_the_full_backup_envelope() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let config = make_test_config();
    let mut backup = serde_json::to_value(config).unwrap();
    let object = backup.as_object_mut().unwrap();
    object.insert(
        "api_specs".to_string(),
        serde_json::json!({"section_version": "2", "items": [{"id": "spec-one"}]}),
    );
    object.insert(
        "gateway_trust_bundles".to_string(),
        serde_json::json!([{"revision": 1}]),
    );
    object.insert(
        "namespace_registry".to_string(),
        serde_json::json!({"section_version": "1", "name": "ferrum", "description": "Primary"}),
    );
    object.insert(
        "future_backup_section".to_string(),
        serde_json::json!({"opaque": true}),
    );
    object.insert("ferrum_version".to_string(), serde_json::json!("2.4.0"));
    object.insert(
        "exported_at".to_string(),
        serde_json::json!("2026-08-30T12:00:00Z"),
    );
    object.insert("source".to_string(), serde_json::json!("database"));
    object.insert(
        "counts".to_string(),
        serde_json::json!({
            "proxies": 1,
            "consumers": 1,
            "plugin_configs": 0,
            "upstreams": 0,
            "api_specs": 1,
            "gateway_trust_bundles": 1
        }),
    );
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&backup).unwrap()).unwrap();

    let output = tempfile::tempdir().unwrap();
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        output.path(),
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.skipped_api_specs, 1);
    assert_eq!(result.skipped_trust_bundles, 1);
    assert_eq!(result.skipped_namespace_registry, 1);
    assert_eq!(
        result.unsupported_sections,
        vec!["future_backup_section".to_string()]
    );
    assert_eq!(result.sources.len(), 1);
    assert_eq!(result.sources[0].source_kind, "file");
    assert_eq!(result.sources[0].config_version, "1");
    assert_eq!(
        result.sources[0].credential_representation,
        "canonical-or-file"
    );
    assert_eq!(result.sources[0].ferrum_version.as_deref(), Some("2.4.0"));
    assert_eq!(result.sources[0].source.as_deref(), Some("database"));
    let source_notice = result.source_metadata_notice().unwrap();
    assert!(
        source_notice.contains("ferrum_version=2.4.0"),
        "{source_notice}"
    );
    assert!(source_notice.contains("source=database"), "{source_notice}");
    let notice = result.unmanaged_sections_notice().unwrap();
    assert!(
        notice.contains("1 namespace registry record(s)"),
        "{notice}"
    );
    assert!(notice.contains("future_backup_section"), "{notice}");

    let manifest_path = output
        .path()
        .join(gitforgeops::import::IMPORT_MANIFEST_FILENAME);
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["format_version"], 1);
    assert_eq!(manifest["import"]["skipped_api_specs"], 1);
    assert_eq!(manifest["import"]["skipped_trust_bundles"], 1);
    assert_eq!(manifest["import"]["skipped_namespace_registry"], 1);
    assert_eq!(manifest["import"]["sources"][0]["namespaces"][0], "ferrum");
    assert_eq!(
        manifest["import"]["sources"][0]["declared_counts"]["api_specs"],
        1
    );
}

#[tokio::test]
async fn api_import_rejects_cross_namespace_resources_before_writing() {
    use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
    use gitforgeops::http_client::AdminClient;

    let mut config = make_test_config();
    config.proxies[0].namespace = "other".to_string();
    config.consumers.clear();
    let body = super::conditional_fixtures::wire_envelope(
        &serde_json::to_value(&config).unwrap(),
        "\"namespace-original\"",
    )
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\netag: \"namespace-original\"\r\ncache-control: no-store\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let env = EnvConfig {
        gateway_url: Some(format!("http://{address}")),
        admin_jwt_secret: Some("test-secret-must-be-at-least-32-chars".to_string()),
        gateway_mode: GatewayMode::Api,
        apply_strategy: ApplyStrategy::Incremental,
        ..EnvConfig::default()
    };
    // `new_scoped` is the only public constructor; the import below is
    // scoped to the same single namespace it asks the gateway for.
    let client = AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
    let output = tempfile::tempdir().unwrap();

    let error = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some("ferrum"),
        None,
        &strict_passthrough(),
        &[],
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("conditional evidence unavailable or invalid"),
        "{error}"
    );
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn api_import_refuses_cached_backup_before_writing() {
    use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
    use gitforgeops::http_client::AdminClient;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).unwrap();
        let body =
            r#"{"version":"1","proxies":[],"consumers":[],"plugin_configs":[],"upstreams":[]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-data-source: cached\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let env = EnvConfig {
        gateway_url: Some(format!("http://{address}")),
        admin_jwt_secret: Some("test-secret-must-be-at-least-32-chars".to_string()),
        gateway_mode: GatewayMode::Api,
        apply_strategy: ApplyStrategy::Incremental,
        ..EnvConfig::default()
    };
    // `new_scoped` is the only public constructor; the import below is
    // scoped to the same single namespace it asks the gateway for.
    let client = AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
    let output = tempfile::tempdir().unwrap();

    let error = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some("ferrum"),
        None,
        &strict_passthrough(),
        &[],
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("X-Data-Source: cached"), "{error}");
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
}

/// F6: top-level section names come out of an untrusted backup document, so a
/// crafted key must not carry ANSI escapes or line breaks into the operator's
/// terminal and the CI log.
#[test]
fn unsupported_section_names_are_sanitized_before_being_printed() {
    let result = gitforgeops::import::ImportResult {
        unsupported_sections: vec![
            "future_a\u{1b}[2J\u{1b}[H".to_string(),
            "future_b\nImported: 0 proxies".to_string(),
        ],
        ..Default::default()
    };

    let notice = result.unmanaged_sections_notice().expect("notice");

    assert!(
        !notice.chars().any(|character| character.is_control()),
        "{notice:?}"
    );
    assert!(notice.contains("future_a"), "{notice}");
    assert!(notice.contains("future_b"), "{notice}");
}

/// F11: a `..` under an ancestor that does not exist used to walk the
/// containment resolver up to a component with no file name and report
/// "cannot resolve path", which describes nothing an operator can act on.
/// Collapsing the components lexically first makes the path resolve normally.
#[test]
fn migration_bundle_paths_normalize_dotdot_under_a_missing_ancestor() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.consumers[0].credentials = serde_json::from_value(serde_json::json!({
        "keyauth": [{"key": "live-key"}]
    }))
    .unwrap();
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent
        .path()
        .join("not-created-yet")
        .join("..")
        .join("migration.json");

    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .expect("a normalizable path must not be refused by the containment resolver");

    assert!(destination_parent.path().join("migration.json").exists());
}

// ---------------------------------------------------------------------------
// #126: a Consul ACL token in `Upstream.service_discovery` is live secret
// material in a backup. It must reach the private migration bundle and nothing
// else — not the tree, not the manifest, not stdout.
// ---------------------------------------------------------------------------

fn consul_upstream(token: &str) -> Upstream {
    Upstream {
        labels: Default::default(),
        extra: Default::default(),
        id: "orders".to_string(),
        name: None,
        namespace: "ferrum".to_string(),
        targets: vec![],
        algorithm: LoadBalancerAlgorithm::default(),
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: Some(ServiceDiscoveryConfig {
            provider: SdProvider::Consul,
            dns_sd: None,
            kubernetes: None,
            consul: Some(ConsulConfig {
                address: "https://consul.example.test:8501".to_string(),
                service_name: "orders".to_string(),
                datacenter: None,
                tag: None,
                healthy_only: true,
                token: Some(token.to_string()),
                poll_interval_seconds: 30,
            }),
            mesh: None,
            max_stale_seconds: None,
            stale_policy: None,
            default_weight: 100,
        }),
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

#[test]
fn file_import_brokers_a_consul_discovery_token() {
    let token = "SYNTHETIC-AUDIT-TOKEN";
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.upstreams.push(consul_upstream(token));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("migration.json");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert_eq!(result.redacted_service_discovery_values, 1);

    // The token is in the private bundle, under its canonical slot.
    let raw_bundle = std::fs::read_to_string(&bundle_path).unwrap();
    let (merged, _) = gitforgeops::secrets::load_bundles_from_env(&raw_bundle).unwrap();
    assert_eq!(
        merged
            .get("ferrum/orders/@service-discovery/consul/token")
            .map(String::as_str),
        Some(token)
    );

    // It is nowhere in the published tree, and the discovery identity is.
    let upstream_yaml =
        std::fs::read_to_string(output.join("ferrum/upstreams/orders.yaml")).unwrap();
    assert!(!upstream_yaml.contains(token), "{upstream_yaml}");
    assert!(
        upstream_yaml.contains("${gh-env-secret:alloc=require}"),
        "{upstream_yaml}"
    );
    assert!(
        upstream_yaml.contains("consul.example.test"),
        "{upstream_yaml}"
    );
    assert!(
        upstream_yaml.contains("service_name: orders"),
        "{upstream_yaml}"
    );

    // Nor in any other published file, including the manifest.
    for entry in walk_files(&output) {
        let body = std::fs::read_to_string(&entry).unwrap();
        assert!(
            !body.contains(token),
            "{} leaked the token",
            entry.display()
        );
    }

    // Nor in anything printed to an operator.
    let notice = result.unmanaged_sections_notice().expect("notice");
    assert!(notice.contains("service-discovery secret"), "{notice}");
    assert!(!notice.contains(token), "{notice}");
}

/// URL credentials in the Consul address are not a brokered leaf: import
/// refuses rather than writing them to the tree, and never prints them.
#[test]
fn file_import_refuses_url_credentials_in_a_consul_address() {
    for address in [
        "https://svc-user:SYNTHETIC-URL-PASSWORD@consul.example.test:8501",
        "https:///svc-user:SYNTHETIC-URL-PASSWORD@consul.example.test:8501",
        "https:svc-user:SYNTHETIC-URL-PASSWORD@consul.example.test:8501",
        "https:\\\\svc-user:SYNTHETIC-URL-PASSWORD@consul.example.test:8501",
    ] {
        assert_import_refuses_address(address);
    }
}

fn assert_import_refuses_address(address: &str) {
    let password = "SYNTHETIC-URL-PASSWORD";
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    let mut upstream = consul_upstream("SYNTHETIC-AUDIT-TOKEN");
    upstream
        .service_discovery
        .as_mut()
        .and_then(|sd| sd.consul.as_mut())
        .unwrap()
        .address = address.to_string();
    config.upstreams.push(upstream);
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("migration.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .expect_err("credentials in the address must not be imported")
    .to_string();

    assert!(
        error.contains("service_discovery.consul.address"),
        "{error}"
    );
    assert!(!error.contains(password), "{error}");
    assert!(!bundle_path.exists());
    let written = if output.exists() {
        walk_files(&output)
    } else {
        Vec::new()
    };
    for entry in written {
        let body = std::fs::read_to_string(&entry).unwrap();
        assert!(!body.contains(password), "{} leaked it", entry.display());
    }
}

/// Whatever the source held, the imported tree resolves back to it from the
/// migration bundle alone.
#[test]
fn imported_consul_token_resolves_from_the_migration_bundle() {
    let token = "SYNTHETIC-AUDIT-TOKEN";
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.upstreams.push(consul_upstream(token));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("migration.json");
    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    let raw_bundle = std::fs::read_to_string(&bundle_path).unwrap();
    let (merged, _) = gitforgeops::secrets::load_bundles_from_env(&raw_bundle).unwrap();
    let resources = gitforgeops::config::load_resources(&output).unwrap();
    let mut assembled = gitforgeops::config::assemble(resources).unwrap().gateway;
    super::resolver_fixtures::resolve_secrets_with_mode(
        &mut assembled,
        &merged,
        gitforgeops::config::GatewayMode::Api,
    )
    .unwrap();

    let restored = assembled
        .upstreams
        .iter()
        .find(|upstream| upstream.id == "orders")
        .and_then(|upstream| upstream.service_discovery.as_ref())
        .and_then(|sd| sd.consul.as_ref())
        .and_then(|consul| consul.token.as_deref());
    assert_eq!(restored, Some(token));
}

/// Every regular file under `root`, recursively.
fn walk_files(root: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

// ---------------------------------------------------------------------------
// PR #90 review F5: for a plugin this build has no schema for, a string the
// heuristics do not classify used to be published first and reported second.
// It now fails the import, recoverably.
// ---------------------------------------------------------------------------

fn unknown_plugin_backup(source_dir: &std::path::Path) -> PathBuf {
    let backup_path = source_dir.join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "custom".to_string(),
        plugin_name: "enterprise_custom".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({
            // `auth` is not one of the names the heuristics know, so nothing
            // classifies it — which is exactly the case that must not be
            // published on a guess.
            "auth": "vendor-issued-bearer-material",
            "api_key": "live-vendor-key"
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
    backup_path
}

#[test]
fn unclassified_config_of_an_unknown_plugin_fails_the_import() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = unknown_plugin_backup(source_dir.path());
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("migration.json");

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    // Names the plugin and every unclassified path...
    assert!(error.contains("PluginConfig custom"), "{error}");
    assert!(error.contains("plugin_name=enterprise_custom"), "{error}");
    assert!(error.contains("auth"), "{error}");
    assert!(
        error.contains("--allow-plaintext-plugin-config"),
        "the refusal must name its own remedy: {error}"
    );
    // ...and echoes no value, secret or otherwise.
    assert!(!error.contains("vendor-issued-bearer-material"), "{error}");
    assert!(!error.contains("live-vendor-key"), "{error}");

    // Nothing was published: not the tree, not the migration bundle.
    assert!(!output.exists(), "the resource tree must not be published");
    assert!(
        !bundle_path.exists(),
        "the migration bundle must not be written either"
    );
}

#[test]
fn allowing_the_plugin_writes_the_literal_and_lists_it() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = unknown_plugin_backup(source_dir.path());
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("migration.json");

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &["enterprise_custom".to_string()],
    )
    .unwrap();

    let plugin_yaml = std::fs::read_to_string(output.join("ferrum/plugins/custom.yaml")).unwrap();
    // The allowed leaf stays literal...
    assert!(
        plugin_yaml.contains("vendor-issued-bearer-material"),
        "{plugin_yaml}"
    );
    // ...while a heuristic match is brokered either way.
    assert_eq!(result.redacted_plugin_config_values, 1);
    assert!(!plugin_yaml.contains("live-vendor-key"), "{plugin_yaml}");

    let notice = result.custom_plugin_review_notice().expect("review notice");
    assert!(
        notice.contains("--allow-plaintext-plugin-config"),
        "{notice}"
    );
    assert!(notice.contains("plugin_name=enterprise_custom"), "{notice}");
    assert!(notice.contains("auth"), "{notice}");
    assert!(
        !notice.contains("vendor-issued-bearer-material"),
        "{notice}"
    );
}

/// The allowance is an exact `plugin_name` match: naming a different plugin
/// (or a prefix of the right one) does not open the gate.
#[test]
fn the_plaintext_allowance_matches_plugin_names_exactly() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = unknown_plugin_backup(source_dir.path());
    let destination_parent = tempfile::tempdir().unwrap();

    for allowance in ["enterprise", "enterprise_custom_v2", "other_plugin"] {
        let output = destination_parent.path().join(format!("out-{allowance}"));
        let bundle_path = destination_parent
            .path()
            .join(format!("b-{allowance}.json"));
        let error = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle_path),
            &strict_passthrough(),
            &[allowance.to_string()],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("plugin_name=enterprise_custom"), "{error}");
        assert!(!output.exists());
    }
}

/// Ordinary builtin settings do not require a plaintext allowance.
#[test]
fn builtin_plugins_without_secret_looking_leaves_import_silently() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "otel".to_string(),
        plugin_name: "otel_tracing".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({"sample_rate": "0.1", "service_name": "gateway"}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    assert!(result.custom_plugin_review_notice().is_none());
    let plugin_yaml = std::fs::read_to_string(output.join("ferrum/plugins/otel.yaml")).unwrap();
    assert!(plugin_yaml.contains("sample_rate"), "{plugin_yaml}");
}

/// URL userinfo spellings Ferrum Edge's WHATWG parser reads as credentials.
const WHATWG_USERINFO_URLS: [&str; 6] = [
    "https:///svc:SYNTHETIC-URL-PASSWORD@opa.internal:8181/v1",
    "https:///svc user:SYNTHETIC-URL-PASSWORD@opa.internal:8181/v1",
    "https:/\\svc:SYNTHETIC-URL-PASSWORD@opa.internal:8181/v1",
    "https:\t//svc:SYNTHETIC-URL-PASSWORD@opa.internal:8181/v1",
    "https://svc:SYNTHETIC-URL-PASSWORD@opa.internal:8181\\v1",
    "https:\r\n//svc:SYNTHETIC-URL-PASSWORD@opa.internal:8181/v1",
];

fn single_plugin_backup(
    source: &std::path::Path,
    plugin_name: &str,
    plugin_config: serde_json::Value,
) -> PathBuf {
    let backup_path = source.join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "url-plugin".to_string(),
        plugin_name: plugin_name.to_string(),
        namespace: "ferrum".to_string(),
        config: plugin_config,
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
    backup_path
}

/// GHSA-m3hr-pvjr-278c: URL userinfo in `opa` `opa_host` spelled the way only
/// a WHATWG parser accepts still makes import refuse the plaintext value, and
/// in a custom plugin's endpoint it is brokered out of the resource tree.
#[test]
fn whatwg_url_userinfo_in_plugin_config_never_reaches_the_resource_tree() {
    for url in WHATWG_USERINFO_URLS {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();

        let backup_path = single_plugin_backup(
            source.path(),
            "opa",
            serde_json::json!({"opa_host": url, "policy_path": "authz/allow"}),
        );
        let output = destination.path().join("opa-resources");
        let bundle_path = destination.path().join("opa-migration.json");
        let error = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle_path),
            &strict_passthrough(),
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("refusing to import plaintext plugin config"),
            "{url:?}: {error}"
        );
        assert!(error.contains("plugin_name=opa"), "{error}");
        assert!(error.contains("opa_host"), "{error}");
        assert!(!error.contains("SYNTHETIC-URL-PASSWORD"), "{error}");
        assert!(!output.exists());
        assert!(!bundle_path.exists());

        let backup_path = single_plugin_backup(
            source.path(),
            "acme_widget",
            serde_json::json!({"upstream": {"endpoint_url": url}}),
        );
        let output = destination.path().join("custom-resources");
        let bundle_path = destination.path().join("custom-migration.json");
        let result = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle_path),
            &strict_passthrough(),
            &[],
        )
        .unwrap();
        assert_eq!(result.redacted_plugin_config_values, 1, "{url:?}");
        let plugin_yaml =
            std::fs::read_to_string(output.join("ferrum/plugins/url-plugin.yaml")).unwrap();
        assert!(
            !plugin_yaml.contains("SYNTHETIC-URL-PASSWORD"),
            "{plugin_yaml}"
        );
        assert!(plugin_yaml.contains("${gh-env-secret:"), "{plugin_yaml}");
    }
}

/// A complete credential URL in a literal-text field (here a mock response
/// body) still makes import refuse the plaintext value, in a parser-only
/// spelling too; prose beside it in another rule does not.
#[test]
fn credential_url_tokens_in_a_mock_body_block_the_import() {
    for credential in [
        "https://svc:SYNTHETIC-URL-PASSWORD@vendor.example/hook",
        "https:///svc:SYNTHETIC-URL-PASSWORD@vendor.example/hook",
    ] {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let backup_path = single_plugin_backup(
            source.path(),
            "response_mock",
            serde_json::json!({"rules": [
                {"path": "/help", "status_code": 200, "body": "https: contact ops@example.com"},
                {"path": "/hook", "status_code": 200, "body": credential}
            ]}),
        );
        let output = destination.path().join("resources");
        let error = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            None,
            &strict_passthrough(),
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("refusing to import plaintext plugin config"),
            "{credential:?}: {error}"
        );
        assert!(error.contains("rules.[1].body"), "{error}");
        assert!(!error.contains("rules.[0].body"), "{error}");
        assert!(!error.contains("SYNTHETIC-URL-PASSWORD"), "{error}");
        assert!(!output.exists());
    }
}

fn builtin_plugin_backup(source: &std::path::Path, plugin_name: &str) -> PathBuf {
    let backup_path = source.join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "builtin".to_string(),
        plugin_name: plugin_name.to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({
            "signing_key": "synthetic-signing-material",
            "nested": [{
                "api_key": "synthetic-api-material",
                "dsn": "https://user:synthetic-password@vendor.example/hook"
            }],
            "extra_headers": {"x-vendor-auth": "synthetic-header-material"},
            "mode": "strict"
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    if plugin_name == "otel_tracing" {
        config.plugin_configs[0].config["endpoint"] =
            serde_json::json!("https://collector.example/v1/traces?token=synthetic-endpoint");
    }
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
    backup_path
}

#[test]
fn builtin_unbrokered_secrets_block_before_tree_or_bundle_publication() {
    // Exercise both a builtin without rules and one with existing schema rules.
    for plugin_name in ["a2a_gateway", "otel_tracing"] {
        let source = tempfile::tempdir().unwrap();
        let backup_path = builtin_plugin_backup(source.path(), plugin_name);
        let destination = tempfile::tempdir().unwrap();
        for allowed in [vec![], vec![format!("{plugin_name}_other")]] {
            let output = destination.path().join("resources");
            let bundle_path = destination.path().join("migration.json");
            let error = gitforgeops::import::from_file::import_from_file(
                &backup_path,
                &output,
                Some(&bundle_path),
                &strict_passthrough(),
                &allowed,
            )
            .unwrap_err()
            .to_string();

            assert!(error.contains("refusing to import plaintext plugin config"));
            assert!(error.contains(&format!("plugin_name={plugin_name}")));
            assert!(error.contains("PluginConfig builtin"));
            for path in [
                "signing_key",
                "nested.[0].api_key",
                "nested.[0].dsn",
                "extra_headers.x-vendor-auth",
            ] {
                assert!(error.contains(path), "{error}");
            }
            assert!(!error.contains("synthetic-"), "{error}");
            assert!(!output.exists());
            assert!(!bundle_path.exists());
        }
    }
}

#[test]
fn builtin_plaintext_allowance_writes_and_lists_unbrokered_paths() {
    for plugin_name in ["a2a_gateway", "otel_tracing"] {
        let source = tempfile::tempdir().unwrap();
        let backup_path = builtin_plugin_backup(source.path(), plugin_name);
        let destination = tempfile::tempdir().unwrap();
        let output = destination.path().join("resources");
        let bundle_path = destination.path().join("migration.json");
        let result = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle_path),
            &strict_passthrough(),
            &[plugin_name.to_string()],
        )
        .unwrap();

        let expected_brokered = usize::from(plugin_name == "otel_tracing");
        assert_eq!(result.redacted_plugin_config_values, expected_brokered);
        let yaml = std::fs::read_to_string(output.join("ferrum/plugins/builtin.yaml")).unwrap();
        assert!(yaml.contains("synthetic-signing-material"));
        assert!(yaml.contains("synthetic-api-material"));
        assert!(yaml.contains("synthetic-password"));
        assert!(yaml.contains("synthetic-header-material"));
        assert!(yaml.contains("mode: strict"));
        assert!(!yaml.contains("synthetic-endpoint"));
        if expected_brokered > 0 {
            let bundle = std::fs::read_to_string(&bundle_path).unwrap();
            let (values, _) = gitforgeops::secrets::load_bundles_from_env(&bundle).unwrap();
            assert_eq!(
                values["ferrum/builtin/@plugin/otel_tracing/config/endpoint"],
                "https://collector.example/v1/traces?token=synthetic-endpoint"
            );
        }
        let notice = result
            .custom_plugin_review_notice()
            .expect("builtin review notice");
        assert!(notice.contains(&format!("plugin_name={plugin_name}")));
        assert!(notice.contains("--allow-plaintext-plugin-config"));
        for path in [
            "signing_key",
            "nested.[0].api_key",
            "nested.[0].dsn",
            "extra_headers.x-vendor-auth",
        ] {
            assert!(notice.contains(path), "{notice}");
        }
        assert!(!notice.contains("synthetic-"), "{notice}");
        assert!(!notice.contains("mode"), "{notice}");
        assert!(!notice.contains("endpoint"), "{notice}");
    }
}

/// A backup file is imported without Edge's validation, so an
/// `api_chargeback_sink` insert query parameter Edge would refuse
/// (`token_value`, which no generic key-name heuristic matches) can reach
/// import. It is refused before anything is published, naming the path and
/// echoing no value; the allowance writes it literally beside the ordinary
/// ClickHouse setting.
#[test]
fn credential_named_chargeback_query_params_need_a_plaintext_allowance() {
    let source = tempfile::tempdir().unwrap();
    let backup_path = source.path().join("backup.yaml");
    let mut config = make_test_config();
    config.plugin_configs.push(PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: "chargeback".to_string(),
        plugin_name: "api_chargeback_sink".to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({"clickhouse": {"insert_query_params": {
            "async_insert": "1",
            "token_value": "z9n4-clickhouse-opaque-material"
        }}}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination = tempfile::tempdir().unwrap();
    let output = destination.path().join("resources");
    let bundle_path = destination.path().join("migration.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("refusing to import plaintext plugin config"));
    assert!(error.contains("plugin_name=api_chargeback_sink"), "{error}");
    assert!(
        error.contains("clickhouse.insert_query_params.token_value"),
        "{error}"
    );
    assert!(!error.contains("async_insert"), "{error}");
    assert!(!error.contains("z9n4"), "{error}");
    assert!(!output.exists());
    assert!(!bundle_path.exists());

    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &["api_chargeback_sink".to_string()],
    )
    .unwrap();
    assert_eq!(result.redacted_plugin_config_values, 0);
    let yaml = std::fs::read_to_string(output.join("ferrum/plugins/chargeback.yaml")).unwrap();
    assert!(yaml.contains("z9n4-clickhouse-opaque-material"), "{yaml}");
    assert!(yaml.contains("async_insert"), "{yaml}");
    let notice = result
        .custom_plugin_review_notice()
        .expect("chargeback review notice");
    assert!(
        notice.contains("clickhouse.insert_query_params.token_value"),
        "{notice}"
    );
    assert!(!notice.contains("z9n4"), "{notice}");
}

// ---------------------------------------------------------------------------
// #363: unknown fields *inside* modeled nested structures used to be dropped
// by the typed decode, so import succeeded with a truncated resource. They now
// fail the import, naming the resource and the full field path.
// ---------------------------------------------------------------------------

fn nested_unknown_backup() -> serde_json::Value {
    serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "p",
            "namespace": "ferrum",
            "backend_host": "example.invalid",
            "backend_port": 443,
            "retry": {"max_retries": 2, "future_safety_option": false}
        }],
        "upstreams": [{
            "id": "u",
            "namespace": "ferrum",
            "targets": [
                {"host": "a.example.invalid", "port": 80},
                {"host": "b.example.invalid", "port": 80, "future_target_option": 7}
            ],
            "health_checks": {
                "active": {"http_path": "/healthz", "future_probe_option": {"deep": true}}
            }
        }]
    })
}

#[test]
fn file_import_rejects_nested_unknown_fields_at_every_depth_without_writing() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let bundle_path = destination_parent.path().join("credential-migration.json");
    std::fs::write(&backup_path, nested_unknown_backup().to_string()).unwrap();

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert!(
        error.contains("Proxy 'p' (namespace 'ferrum'): .spec.retry.future_safety_option"),
        "{error}"
    );
    assert!(
        error.contains("Upstream 'u' (namespace 'ferrum'): .spec.targets[1].future_target_option"),
        "{error}"
    );
    assert!(
        error.contains(
            "Upstream 'u' (namespace 'ferrum'): .spec.health_checks.active.future_probe_option"
        ),
        "{error}"
    );
    assert!(!error.contains("targets[0]"), "{error}");
    assert!(error.contains("Nothing has been written"), "{error}");
    assert!(
        !output.exists(),
        "a rejected import must not publish an output tree"
    );
    assert!(
        !bundle_path.exists(),
        "a rejected import must not write a credential bundle"
    );
}

#[test]
fn file_import_rejects_nested_unknown_fields_even_with_the_passthrough_opt_in() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.yaml");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    std::fs::write(
        &backup_path,
        gitforgeops::yaml::to_string(&nested_unknown_backup()).unwrap(),
    )
    .unwrap();
    let policy = gitforgeops::import::ImportPassthroughPolicy {
        allow_unknown_fields: true,
        acknowledged: [
            "retry".to_string(),
            "future_safety_option".to_string(),
            "targets".to_string(),
            "health_checks".to_string(),
        ]
        .into_iter()
        .collect(),
    };

    let error =
        gitforgeops::import::from_file::import_from_file(&backup_path, &output, None, &policy, &[])
            .unwrap_err()
            .to_string();

    assert!(
        error.contains(".spec.retry.future_safety_option"),
        "{error}"
    );
    assert!(!output.exists());
}

#[test]
fn file_import_keeps_opaque_nested_plugin_config_and_modeled_nested_fields() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let backup = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "p",
            "namespace": "ferrum",
            "backend_host": "example.invalid",
            "backend_port": 443,
            "retry": {"max_retries": 2}
        }],
        "plugin_configs": [{
            "id": "otel",
            "plugin_name": "otel_tracing",
            "namespace": "ferrum",
            "scope": "global",
            "config": {"exporter": {"batch": {"max_queue": 2048, "future_knob": true}}}
        }]
    });
    std::fs::write(&backup_path, backup.to_string()).unwrap();

    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    let proxy_yaml = std::fs::read_to_string(output.join("ferrum/proxies/p.yaml")).unwrap();
    assert!(proxy_yaml.contains("max_retries: 2"), "{proxy_yaml}");
    let plugin_yaml = std::fs::read_to_string(output.join("ferrum/plugins/otel.yaml")).unwrap();
    assert!(plugin_yaml.contains("future_knob: true"), "{plugin_yaml}");
}

#[test]
fn live_backup_reads_record_nested_unknown_fields_without_failing() {
    let body = nested_unknown_backup().to_string();
    let snapshot = gitforgeops::http_client::BackupSnapshot::from_body(&body).unwrap();

    assert_eq!(snapshot.config.proxies.len(), 1);
    assert_eq!(snapshot.config.upstreams.len(), 1);
    let paths = snapshot
        .unmodeled_nested_fields
        .iter()
        .map(|field| {
            format!(
                "{} {}/{} {}",
                field.kind, field.namespace, field.id, field.path
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        paths,
        [
            "Proxy ferrum/p .spec.retry.future_safety_option",
            "Upstream ferrum/u .spec.health_checks.active.future_probe_option",
            "Upstream ferrum/u .spec.targets[1].future_target_option",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<std::collections::BTreeSet<_>>()
    );
}

#[tokio::test]
async fn api_import_rejects_nested_unknown_fields_before_writing() {
    use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
    use gitforgeops::http_client::AdminClient;

    let body = serde_json::json!({
        "version": "1",
        "upstreams": [{
            "id": "u",
            "namespace": "ferrum",
            "targets": [{"host": "a.example.invalid", "port": 80}],
            "hash_on_cookie_config": {"path": "/", "future_cookie_option": "strict"}
        }]
    })
    .to_string();
    let body = super::conditional_fixtures::wire_envelope(
        &serde_json::from_str(&body).unwrap(),
        "\"namespace-original\"",
    )
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\netag: \"namespace-original\"\r\ncache-control: no-store\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let env = EnvConfig {
        gateway_url: Some(format!("http://{address}")),
        admin_jwt_secret: Some("test-secret-must-be-at-least-32-chars".to_string()),
        gateway_mode: GatewayMode::Api,
        apply_strategy: ApplyStrategy::Incremental,
        ..EnvConfig::default()
    };
    let client = AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
    let output = tempfile::tempdir().unwrap();

    let error = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some("ferrum"),
        None,
        &strict_passthrough(),
        &[],
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(
        error.contains(
            "Upstream 'u' (namespace 'ferrum'): .spec.hash_on_cookie_config.future_cookie_option"
        ),
        "{error}"
    );
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
}

fn unmodeled_paths(backup: &serde_json::Value) -> std::collections::BTreeSet<String> {
    gitforgeops::http_client::BackupSnapshot::from_body(&backup.to_string())
        .unwrap()
        .unmodeled_nested_fields
        .iter()
        .map(|field| {
            format!(
                "{} {}/{} {}",
                field.kind, field.namespace, field.id, field.path
            )
        })
        .collect()
}

#[test]
fn backup_decode_records_nested_unknowns_in_triggers_stream_arms_and_subsets() {
    let backup = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "tcp",
            "namespace": "ferrum",
            "backend_host": "example.invalid",
            "backend_port": 443,
            "stream_match": {"arms": [
                {"gateways": ["mesh"]},
                {"source_namespace": "payments", "future_arm_option": 1}
            ]}
        }],
        "upstreams": [{
            "id": "u",
            "namespace": "ferrum",
            "targets": [{"host": "a.example.invalid", "port": 80}],
            "subsets": [
                {"name": "stable", "labels": {"release": "stable"}},
                {"name": "canary", "labels": {"release": "canary"}, "future_subset_option": true}
            ]
        }],
        "plugin_configs": [{
            "id": "limit",
            "plugin_name": "rate_limiting",
            "namespace": "ferrum",
            "scope": "global",
            "config": {},
            "trigger": {"when": {"any": [
                {"match": {"method": ["GET"]}},
                {"match": {"path": {"prefix": ["/api"], "future_match_option": "x"}}}
            ]}}
        }]
    });

    assert_eq!(
        unmodeled_paths(&backup),
        [
            "PluginConfig ferrum/limit .spec.trigger.when.any[1].match.path.future_match_option",
            "Proxy ferrum/tcp .spec.stream_match.arms[1].future_arm_option",
            "Upstream ferrum/u .spec.subsets[1].future_subset_option",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<std::collections::BTreeSet<_>>()
    );
}

/// Consumer has no typed nested structure: `credentials` entries are opaque
/// JSON, so nothing below them is ever reported or dropped.
#[test]
fn consumer_credential_entries_are_exempt_from_nested_unknown_detection() {
    let backup = serde_json::json!({
        "version": "1",
        "consumers": [{
            "id": "c",
            "username": "c",
            "namespace": "ferrum",
            "acl_groups": ["readers"],
            "credentials": {"keyauth": [{
                "key": "live-value",
                "future_credential_option": {"deep": {"deeper": true}}
            }]}
        }]
    });

    assert!(unmodeled_paths(&backup).is_empty());
    let snapshot =
        gitforgeops::http_client::BackupSnapshot::from_body(&backup.to_string()).unwrap();
    let entry = &snapshot.config.consumers[0].credentials["keyauth"][0];
    assert_eq!(
        entry["future_credential_option"]["deep"]["deeper"],
        serde_json::json!(true)
    );
}

/// ferrum-edge v0.9.7 `PassiveHealthCheck.consecutive_error_mode`,
/// `consecutive_5xx_ejection_disabled` and `SubsetDefinition.traffic_policy`
/// (operator-settable members) are modeled, so a gateway that sets them
/// imports cleanly and keeps the values.
#[test]
fn file_import_keeps_newer_passive_health_and_subset_traffic_policy_fields() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let backup = serde_json::json!({
        "version": "1",
        "upstreams": [{
            "id": "u",
            "namespace": "ferrum",
            "targets": [
                {"host": "a.example.invalid", "port": 80, "tags": {"release": "canary"}}
            ],
            "health_checks": {"passive": {
                "consecutive_error_mode": true,
                "consecutive_5xx_ejection_disabled": true
            }},
            "subsets": [{
                "name": "canary",
                "labels": {"release": "canary"},
                "traffic_policy": {
                    "load_balancer_algorithm": "consistent_hashing",
                    "hash_on": "header:x-session-id"
                }
            }]
        }]
    });
    assert!(unmodeled_paths(&backup).is_empty());
    std::fs::write(&backup_path, backup.to_string()).unwrap();

    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap();

    let yaml = std::fs::read_to_string(output.join("ferrum/upstreams/u.yaml")).unwrap();
    for expected in [
        "consecutive_error_mode: true",
        "consecutive_5xx_ejection_disabled: true",
        "load_balancer_algorithm: consistent_hashing",
        "header:x-session-id",
    ] {
        assert!(yaml.contains(expected), "missing `{expected}`:\n{yaml}");
    }
}

/// Only the operator-settable subset traffic-policy members are modeled. The
/// mesh-projected ones are rejected by the gateway on operator writes, so a
/// live row carrying them is refused rather than truncated.
#[test]
fn mesh_projected_subset_traffic_policy_members_stay_unmodeled() {
    let backup = serde_json::json!({
        "version": "1",
        "upstreams": [{
            "id": "u",
            "namespace": "ferrum",
            "targets": [{"host": "a.example.invalid", "port": 80}],
            "subsets": [{
                "name": "canary",
                "labels": {},
                "traffic_policy": {"hash_on": "ip", "connect_timeout_ms": 250}
            }]
        }]
    });

    assert_eq!(
        unmodeled_paths(&backup),
        ["Upstream ferrum/u .spec.subsets[0].traffic_policy.connect_timeout_ms".to_string()]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn nested_unknown_import_refusal_lists_a_bounded_number_of_offenders() {
    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    let limit = gitforgeops::http_client::MAX_LISTED_UNMODELED_NESTED_FIELDS;
    let upstreams = (0..limit + 5)
        .map(|index| {
            serde_json::json!({
                "id": format!("u{index:03}"),
                "namespace": "ferrum",
                "targets": [{"host": "a.example.invalid", "port": 80, "future_target_option": 1}]
            })
        })
        .collect::<Vec<_>>();
    let backup = serde_json::json!({"version": "1", "upstreams": upstreams});
    std::fs::write(&backup_path, backup.to_string()).unwrap();

    let error = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap_err()
    .to_string();

    assert_eq!(
        error
            .matches(".spec.targets[0].future_target_option")
            .count(),
        limit,
        "{error}"
    );
    assert!(error.contains("Upstream 'u000'"), "{error}");
    let first_omitted = format!("Upstream 'u{limit:03}'");
    assert!(!error.contains(&first_omitted), "{error}");
    assert!(error.ends_with("\n  …and 5 more"), "{error}");
    assert!(!output.exists());
}

/// #546: the loader refuses a resource file over 1 MiB, so import refuses to
/// render one instead of publishing a tree that cannot be loaded. Nothing is
/// written. A large file under the cap still imports and loads.
#[test]
fn import_refuses_a_rendered_resource_over_the_loader_size_cap() {
    let cap = gitforgeops::config::MAX_REPO_CONFIG_FILE_BYTES as usize;

    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("resources");
    let mut config = make_test_config();
    config.proxies[0].name = Some("n".repeat(cap));
    let error = split_config(&config, &output).unwrap_err().to_string();
    assert!(error.contains("byte limit for resource files"), "{error}");
    assert!(error.contains("proxy-test.yaml"), "{error}");
    assert!(!output.exists(), "nothing may be published");

    let mut config = make_test_config();
    config.proxies[0].name = Some("n".repeat(cap - 64 * 1024));
    split_config(&config, &output).unwrap();
    let rendered = std::fs::metadata(output.join("ferrum/proxies/proxy-test.yaml"))
        .unwrap()
        .len();
    assert!(rendered <= cap as u64, "{rendered}");
    assert_eq!(
        gitforgeops::config::load_resources(&output).unwrap().len(),
        2
    );
}

/// `external_identity` / `external_identity_authority` (Edge v0.9.21 and later)
/// are modeled `PluginTriggerMatch` predicates: a backup carrying them is not
/// an unmodeled nested field, imports with no acknowledgement flag, and the
/// written tree loads under the strict loader.
#[test]
fn import_accepts_external_identity_trigger_predicates_without_acknowledgement() {
    let authority = "ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";
    let backup = serde_json::json!({
        "version": "1",
        "plugin_configs": [{
            "id": "partner-limit",
            "plugin_name": "rate_limiting",
            "namespace": "ferrum",
            "scope": "global",
            "config": {},
            "trigger": {"when": {"all": [
                {"match": {"external_identity": {
                    "presence": "present",
                    "value": {"prefix": ["partner-"]}
                }}},
                {"match": {"external_identity_authority": [authority]}}
            ]}}
        }]
    });
    assert!(unmodeled_paths(&backup).is_empty());

    let source_dir = tempfile::tempdir().unwrap();
    let backup_path = source_dir.path().join("backup.json");
    std::fs::write(&backup_path, backup.to_string()).unwrap();
    let destination_parent = tempfile::tempdir().unwrap();
    let output = destination_parent.path().join("resources");
    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .expect("import needs no acknowledgement for modeled trigger predicates");

    let resources = gitforgeops::config::load_resources(&output)
        .expect("imported tree loads under the strict loader");
    let assembled = gitforgeops::config::assemble(resources).unwrap();
    let plugin = &assembled.gateway.plugin_configs[0];
    assert!(plugin.extra.is_empty(), "{:?}", plugin.extra);
    let all = plugin
        .trigger
        .as_ref()
        .and_then(|trigger| trigger.when.all.as_ref())
        .expect("all branch");
    let identity = all[0]
        .match_
        .as_ref()
        .and_then(|leaf| leaf.external_identity.as_ref())
        .expect("external_identity imported");
    assert_eq!(
        identity
            .value
            .as_ref()
            .and_then(|value| value.prefix.clone()),
        Some(vec!["partner-".to_string()])
    );
    assert_eq!(
        all[1]
            .match_
            .as_ref()
            .and_then(|leaf| leaf.external_identity_authority.clone()),
        Some(vec![authority.to_string()])
    );
}

/// The object-only trigger slots hand their map to the struct's own
/// deserializer, so a nested unknown inside one is still recorded (with its
/// full path) rather than silently dropped.
#[test]
fn backup_decode_records_unknown_keys_inside_identity_trigger_predicates() {
    let backup = serde_json::json!({
        "version": "1",
        "plugin_configs": [{
            "id": "partner",
            "plugin_name": "rate_limiting",
            "namespace": "ferrum",
            "scope": "global",
            "config": {},
            "trigger": {"when": {"all": [
                {"match": {"external_identity": {"future_identity_option": 1}}},
                {"match": {"consumer": {"value": {"exact": ["a"], "future_operand": 2}}}}
            ]}}
        }]
    });
    assert_eq!(
        unmodeled_paths(&backup),
        [
            "PluginConfig ferrum/partner .spec.trigger.when.all[0].match.external_identity.future_identity_option",
            "PluginConfig ferrum/partner .spec.trigger.when.all[1].match.consumer.value.future_operand",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<std::collections::BTreeSet<_>>()
    );
}

/// A `request_transformer` value that is only one of Edge's request variables
/// is a setting: it is imported as written, without a credential bundle, and
/// does not block apply. A secret that merely contains one is still brokered.
#[test]
fn request_variables_import_as_settings_but_a_secret_around_one_does_not() {
    let source = tempfile::tempdir().unwrap();
    let backup_path = source.path().join("backup.yaml");
    let destination = tempfile::tempdir().unwrap();
    let write_backup = |value: &str| {
        let mut config = make_test_config();
        config.consumers.clear();
        config.plugin_configs = vec![serde_json::from_value(serde_json::json!({
            "id": "client-address",
            "plugin_name": "request_transformer",
            "namespace": "ferrum",
            "scope": "global",
            "config": {"rules": [
                {"operation": "update", "target": "header",
                 "key": "x-envoy-external-address", "value": value}
            ]}
        }))
        .unwrap()];
        std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
        config
    };
    let literal_blockers = |config: &_| {
        let findings = gitforgeops::diff::security::audit_security(config);
        gitforgeops::diff::security::security_blockers(&findings)
            .iter()
            .filter(|finding| finding.message.contains("Literal plugin-config secret"))
            .count()
    };
    let import = |name: &str, bundle: Option<&std::path::Path>| {
        let output = destination.path().join(name);
        gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            bundle,
            &strict_passthrough(),
            &[],
        )
        .map(|_| {
            std::fs::read_to_string(output.join("ferrum/plugins/client-address.yaml")).unwrap()
        })
    };

    for (index, value) in ["$(client_ip)", "$(query.routing_key)"].iter().enumerate() {
        let config = write_backup(value);
        let written = import(&format!("variable-{index}"), None)
            .expect("a request variable is not a credential");
        assert!(written.contains(value), "{written}");
        assert!(!written.contains("gh-env-secret"), "{written}");
        assert_eq!(literal_blockers(&config), 0, "{value}");
    }

    // The second is a source Edge refuses as a credential's.
    for (index, value) in ["synthetic-secret-$(client_ip)", "$(header.x-session-id)"]
        .iter()
        .enumerate()
    {
        let config = write_backup(value);
        import(&format!("refused-{index}"), None).expect_err("needs a credential bundle");
        let bundle = destination.path().join(format!("bundle-{index}.json"));
        let written = import(&format!("brokered-{index}"), Some(&bundle)).expect("brokered");
        assert!(!written.contains(value), "{written}");
        assert!(written.contains("gh-env-secret"), "{written}");
        assert_eq!(literal_blockers(&config), 1, "{value}");
    }
}

/// Issue #801: a transformer rule's `key` (and a rename's `new_key`) is the
/// name of the header, query parameter or body field it acts on, not a
/// credential. Import writes those rules without an allowance and nothing
/// lists them for review; the plan-time security scan does not block them
/// either. A credential-looking name still leaves its `value` judged by the
/// schema rule (a long `request_transformer` value is brokered).
#[test]
fn transformer_rule_names_import_without_a_plaintext_allowance() {
    let source = tempfile::tempdir().unwrap();
    let backup_path = source.path().join("backup.yaml");
    let mut config = make_test_config();
    let plugin = |id: &str, plugin_name: &str, rules: serde_json::Value| PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        plugin_name: plugin_name.to_string(),
        namespace: "ferrum".to_string(),
        config: serde_json::json!({ "rules": rules }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: None,
        updated_at: None,
    };
    config.plugin_configs.push(plugin(
        "web-headers",
        "response_transformer",
        serde_json::json!([
            {"operation": "update", "target": "header", "key": "x-frame-options", "value": "DENY"},
            {"operation": "remove", "target": "header", "key": "server"},
            {"operation": "rename", "target": "header", "key": "x-old", "new_key": "x-new"},
            {"operation": "rename", "target": "body", "key": "auth.key", "new_key": "auth.key_id"},
            {"operation": "rename", "target": "body", "key": "person.first name",
             "new_key": "person.given name"},
            // Any non-empty body path segment is a name, a non-breaking space
            // or an identifier containing `eyJ` included.
            {"operation": "remove", "target": "body", "key": "person.middle\u{a0}name"},
            {"operation": "remove", "target": "body", "key": "keyJSON.user.name"}
        ]),
    ));
    config.plugin_configs.push(plugin(
        "api-headers",
        "request_transformer",
        serde_json::json!([
            {"operation": "add", "target": "header", "key": "x-migrated", "value": "true"},
            {"operation": "add", "target": "header", "key": "x-api-key",
             "value": "synthetic-transformer-credential-0801"},
            {"operation": "rename", "target": "query", "key": "apikey", "new_key": "api_key"},
            {"operation": "remove", "target": "query", "key": "search term"},
            // The gateway accepts any query name without CR or LF, the empty
            // name (a `?=value` pair) included.
            {"operation": "remove", "target": "query", "key": ""},
            {"operation": "rename", "target": "query", "key": "q", "new_key": ""},
            {"operation": "remove", "target": "query", "key": "page\tsize"},
            // An `@` with no `:` or `//` before it cannot be URL userinfo.
            {"operation": "remove", "target": "body", "key": "data.@type"},
            {"operation": "remove", "target": "body", "key": "@context"},
            {"operation": "remove", "target": "query", "key": "contact@example.invalid"},
            {"operation": "remove", "target": "query", "key": "user@host:8080"},
            // Bracketed names that only contain or share a prefix with a
            // redaction marker: Edge redacts these fields whole.
            {"operation": "remove", "target": "query", "key": "labels[REDACTED_COUNT]"},
            {"operation": "remove", "target": "query", "key": "labels[REDACTED_QUERY]"},
            {"operation": "remove", "target": "query", "key": "user.[REDACTED]"},
            // An authentication scheme inside a word, and a URL without `@`.
            {"operation": "remove", "target": "query", "key": "pallbearer name"},
            {"operation": "remove", "target": "body", "key": "attendees.pallbearer name"},
            {"operation": "remove", "target": "query", "key": "https://schema.example/profile"}
        ]),
    ));
    config.plugin_configs.push(plugin(
        "mesh-headers",
        "mesh_route_dispatch",
        serde_json::json!([{
            "request_transform": [
                {"operation": "add", "target": "header", "key": "x-route-id", "value": "v1"},
                {"operation": "remove", "key": "x-internal-key"}
            ],
            "response_transform": [
                {"operation": "update", "target": "header", "key": "x-frame-options", "value": "DENY"},
                {"operation": "remove", "key": "server"}
            ]
        }]),
    ));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();

    let destination = tempfile::tempdir().unwrap();
    let output = destination.path().join("resources");
    let bundle_path = destination.path().join("migration.json");
    let result = gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        Some(&bundle_path),
        &strict_passthrough(),
        &[],
    )
    .unwrap();
    assert!(
        result.custom_plugin_review_notice().is_none(),
        "{:?}",
        result.custom_plugin_review_notice()
    );
    // The long header value is brokered; every name stays literal.
    assert_eq!(result.redacted_plugin_config_values, 1);
    let response = std::fs::read_to_string(output.join("ferrum/plugins/web-headers.yaml")).unwrap();
    for name in [
        "x-frame-options",
        "server",
        "x-old",
        "x-new",
        "DENY",
        "auth.key",
        "auth.key_id",
        "person.first name",
        "person.given name",
        "keyJSON.user.name",
    ] {
        assert!(response.contains(name), "{response}");
    }
    let request = std::fs::read_to_string(output.join("ferrum/plugins/api-headers.yaml")).unwrap();
    for name in [
        "x-migrated",
        "x-api-key",
        "apikey",
        "api_key",
        "search term",
    ] {
        assert!(request.contains(name), "{request}");
    }
    assert!(
        !request.contains("synthetic-transformer-credential"),
        "{request}"
    );
    let mesh = std::fs::read_to_string(output.join("ferrum/plugins/mesh-headers.yaml")).unwrap();
    for name in [
        "x-route-id",
        "x-internal-key",
        "x-frame-options",
        "DENY",
        "server",
    ] {
        assert!(mesh.contains(name), "{mesh}");
    }

    // The imported names do not trip the security scan plan and apply run.
    let mut audited = make_test_config();
    audited.plugin_configs = config.plugin_configs.clone();
    audited.plugin_configs[1].config["rules"][1]["value"] =
        serde_json::json!("${gh-env-secret:alloc=require}");
    let findings = gitforgeops::diff::security::audit_security(&audited);
    let blockers = gitforgeops::diff::security::security_blockers(&findings);
    assert!(
        blockers
            .iter()
            .all(|finding| !finding.message.contains("Literal plugin-config secret")),
        "{blockers:#?}"
    );

    // A string the gateway would not read as a name (a credential pasted
    // into a header-name field, a malformed body path) still needs the
    // allowance, and nothing is written without it.
    for (rule, path) in [
        (
            serde_json::json!({"operation": "remove", "target": "header",
                               "key": "Bearer synthetic-transformer-credential-0801"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body",
                               "key": "auth..synthetic-transformer-credential-0801",
                               "new_key": "auth.id"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "remove", "target": "header",
                               "key": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0cmFuc2Zvcm1lciJ9.c3ludGhldGlj"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body", "key": "auth.id",
                               "new_key": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0cmFuc2Zvcm1lciJ9.c3ludGhldGlj"}),
            "rules.[0].new_key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body", "key": "auth.token"}),
            "rules.[0].key",
        ),
        // A credential shape inside a body path: a nested field named like a
        // GitHub token, and a JWT split by `\.` escapes in a destination.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "user.ghp_0123456789abcdefghijABCDEFGHIJ012345"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body", "key": "auth.id",
                               "new_key": "auth.eyJhbGciOiJub25lIn0\\.eyJzdWIiOiJ0cmFuc2Zvcm1lciJ9\\.c3ludGhldGlj"}),
            "rules.[0].new_key",
        ),
        // URL userinfo in a body path segment behind a parent field.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "cfg.https:synthetic:transformer-credential-0801@example"}),
            "rules.[0].key",
        ),
        // ... and split across segments by a dot inside the userinfo.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "cfg.https:synthetic.transformer:credential-0801@example"}),
            "rules.[0].key",
        ),
        // ... for any scheme, with a tab a URL parser drops.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "cfg_data.redis:\t//synthetic.user:transformer-0801@example.invalid"}),
            "rules.[0].key",
        ),
        // Userinfo Edge's URL parser reads, with a space in it.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "https://synthetic user:transformer-0801@example.invalid"}),
            "rules.[0].key",
        ),
        // Any `@` after a `:` or `//`, even in a URL's path (coarse by design),
        // and URLs however they are enclosed or padded.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "https://schema.example/profile/@id"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "x/(foo://synthetic user@example.invalid)"}),
            "rules.[0].key",
        ),
        // The same URL inside quotes the name closes.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "\"https://synthetic user:transformer-0801@example.invalid\""}),
            "rules.[0].key",
        ),
        // ... and with padding inside the enclosure, which a parser trims.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "( https://synthetic user:transformer-0801@example.invalid )"}),
            "rules.[0].key",
        ),
        // A JWS with an unencoded payload (RFC 7797): `$`, `~` and a space
        // in the payload.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19.$0~2 opaque.c2ln"}),
            "rules.[0].key",
        ),
        // A body path whose segment dot divides userinfo with a space in it:
        // Edge's parser reads the whole path.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "https://synthetic.transformer user@example.invalid"}),
            "rules.[0].key",
        ),
        // Userinfo in a network-path reference, with no scheme, bare or
        // delimited.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "('//synthetic:transformer-0801@example.invalid')"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "//synthetic:transformer-0801@example.invalid"}),
            "rules.[0].key",
        ),
        // An HTTP Basic credential in a query name or body path.
        (
            serde_json::json!({"operation": "remove", "target": "query",
                               "key": "Basic c3ludGhldGljOnRyYW5zZm9ybWVyLTA4MDE="}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body", "key": "auth.id",
                               "new_key": "auth.basic c3ludGhldGljOnRyYW5zZm9ybWVyLTA4MDE"}),
            "rules.[0].new_key",
        ),
        // Userinfo whose dot a body path escapes.
        (
            serde_json::json!({"operation": "remove", "target": "body",
                               "key": "cfg.https:synthetic\\.user:transformer-0801@example"}),
            "rules.[0].key",
        ),
        // A JWT whose `alg` member name is written with JSON escapes.
        (
            serde_json::json!({"operation": "remove", "target": "header",
                               "key": "eyJcdTAwNjFsXHUwMDY3Ijoibm9uZSJ9.eyJzdWIiOiJ4In0."}),
            "rules.[0].key",
        ),
        // A JWT whose protected header starts with JSON whitespace, as a
        // rename destination.
        (
            serde_json::json!({"operation": "rename", "target": "body", "key": "auth.id",
                               "new_key": "auth.CiB7InR5cCI6IkpXVCIsICJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"}),
            "rules.[0].new_key",
        ),
        // A rule the gateway refuses: a header add without its `value`, a
        // body rename carrying `value: null`.
        (
            serde_json::json!({"operation": "add", "target": "header",
                               "key": "synthetic-transformer-credential-0801"}),
            "rules.[0].key",
        ),
        (
            serde_json::json!({"operation": "rename", "target": "body",
                               "key": "auth.synthetic-transformer-credential-0801",
                               "new_key": "auth.id", "value": null}),
            "rules.[0].key",
        ),
    ] {
        let mut config = make_test_config();
        config.plugin_configs.push(plugin(
            "pasted",
            "request_transformer",
            serde_json::json!([rule]),
        ));
        std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
        let output = destination.path().join("refused");
        let error = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            None,
            &strict_passthrough(),
            &[],
        )
        .expect_err("a non-name string at a rule name field needs the allowance")
        .to_string();
        assert!(
            error.contains("refusing to import plaintext plugin config") && error.contains(path),
            "{error}"
        );
        assert!(!output.exists());

        // The plan-time security scan blocks the same literal.
        let findings = gitforgeops::diff::security::audit_security(&config);
        let blockers = gitforgeops::diff::security::security_blockers(&findings);
        let expected = format!("Literal plugin-config secret in 'config.{path}'");
        assert!(
            blockers
                .iter()
                .any(|finding| finding.message.contains(&expected)),
            "{rule}: {blockers:#?}"
        );
    }
    // Same refusal and security blocker for `mesh_route_dispatch`
    // `request_transform` and `response_transform` keys that carry a
    // credential shape or fail the route-transform shape checks.
    for field in ["request_transform", "response_transform"] {
        for transform in [
            serde_json::json!({"operation": "remove", "target": "header",
                               "key": "Bearer synthetic-transformer-credential-0801"}),
            serde_json::json!({"operation": "add", "target": "header",
                               "key": "synthetic-transformer-credential-0801"}),
            serde_json::json!({"operation": "remove", "target": "header",
                               "key": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0cmFuc2Zvcm1lciJ9.c3ludGhldGlj"}),
        ] {
            let path = format!("rules.[0].{field}.[0].key");
            let mut config = make_test_config();
            config.plugin_configs.push(plugin(
                "pasted-mesh",
                "mesh_route_dispatch",
                serde_json::json!([{field: [transform.clone()]}]),
            ));
            std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
            let output = destination.path().join("refused-mesh");
            let error = gitforgeops::import::from_file::import_from_file(
                &backup_path,
                &output,
                None,
                &strict_passthrough(),
                &[],
            )
            .expect_err("a non-name mesh route transform key needs the allowance")
            .to_string();
            assert!(
                error.contains("refusing to import plaintext plugin config")
                    && error.contains(&path),
                "{field} {transform}: {error}"
            );
            assert!(!output.exists());

            let findings = gitforgeops::diff::security::audit_security(&config);
            let blockers = gitforgeops::diff::security::security_blockers(&findings);
            let expected = format!("Literal plugin-config secret in 'config.{path}'");
            assert!(
                blockers
                    .iter()
                    .any(|finding| finding.message.contains(&expected)),
                "{field} {transform}: {blockers:#?}"
            );
        }
    }
    // An authoritative source (no export `redaction` section) keeps literal
    // names spelled like the gateway's redaction: a query parameter named
    // `[REDACTED]` or a fingerprint-shaped name imports without an allowance
    // and passes the plan/apply audit.
    let fingerprint =
        "hmac-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let literal_rules = serde_json::json!([
        {"operation": "remove", "target": "query", "key": "[REDACTED]"},
        {"operation": "remove", "target": "query", "key": fingerprint},
        {"operation": "rename", "target": "query", "key": "q", "new_key": "[REDACTED]"}
    ]);
    let mut config = make_test_config();
    config.plugin_configs.push(plugin(
        "literal",
        "request_transformer",
        literal_rules.clone(),
    ));
    std::fs::write(&backup_path, gitforgeops::yaml::to_string(&config).unwrap()).unwrap();
    let output = destination.path().join("literal");
    gitforgeops::import::from_file::import_from_file(
        &backup_path,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .expect("literal names from an authoritative source import");
    let written = std::fs::read_to_string(output.join("ferrum/plugins/literal.yaml")).unwrap();
    assert!(
        written.contains("[REDACTED]") && written.contains(fingerprint),
        "{written}"
    );
    let findings = gitforgeops::diff::security::audit_security(&config);
    let blockers = gitforgeops::diff::security::security_blockers(&findings);
    assert!(
        blockers
            .iter()
            .all(|finding| !finding.message.contains("Literal plugin-config secret")),
        "{blockers:#?}"
    );

    // A redacted `GET /config/export` (its `redaction` section present) is
    // refused outright at ingress before credential capture or output staging,
    // regardless of plugin allowances or whether rule names are fingerprinted.
    let redacted_export = |config: &gitforgeops::config::schema::GatewayConfig| {
        let mut document = serde_json::to_value(config).unwrap();
        document["redaction"] = serde_json::json!({
            "fingerprint_algorithm": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
            "fingerprint_key_id": "0123456789abcdef",
        });
        serde_json::to_string(&document).unwrap()
    };
    for (id, plugin_name, rules) in [
        (
            "pasted",
            "request_transformer",
            serde_json::json!([
                {"operation": "remove", "target": "query", "key": fingerprint}
            ]),
        ),
        (
            "pasted-mesh",
            "mesh_route_dispatch",
            serde_json::json!([{
                "request_transform": [{"operation": "remove", "target": "header", "key": fingerprint}]
            }]),
        ),
        (
            "visible",
            "request_transformer",
            serde_json::json!([
                {"operation": "rename", "target": "query", "key": "[REDACTED]", "new_key": "q2"}
            ]),
        ),
    ] {
        let mut config = make_test_config();
        config.plugin_configs.push(plugin(id, plugin_name, rules));
        std::fs::write(&backup_path, redacted_export(&config)).unwrap();
        for allowance in [vec![], vec![plugin_name.to_string()]] {
            let output = destination.path().join(format!("redacted-{id}"));
            let bundle = destination
                .path()
                .join(format!("redacted-{id}-bundle.json"));
            let error = gitforgeops::import::from_file::import_from_file(
                &backup_path,
                &output,
                Some(&bundle),
                &strict_passthrough(),
                &allowance,
            )
            .expect_err("a redacted GET /config/export envelope is never imported")
            .to_string();
            assert!(
                error.contains("redaction")
                    && error.contains("GET /backup")
                    && error.contains("--from-api"),
                "{id}: {error}"
            );
            assert!(!output.exists() && !bundle.exists());
        }
    }
}

/// Issue #821: `import --from-file` refuses redacted `GET /config/export`
/// envelopes (`"redaction"` field present) before capturing fingerprinted
/// brokered secrets (e.g., `otel_tracing` Authorization headers) into the
/// private credential bundle or staging any resource files.
#[test]
fn file_import_refuses_redacted_config_export_envelope() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let export_path = source_dir.path().join("config-export.json");
    let fingerprint =
        "hmac-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let export = serde_json::json!({
        "version": "1.0",
        "redaction": {
            "mode": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
        },
        "proxies": [],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "otel-1",
                "namespace": "ferrum",
                "plugin_name": "otel_tracing",
                "scope": "global",
                "config": {
                    "endpoint": "https://collector.example/v1/traces",
                    "headers": {
                        "Authorization": fingerprint
                    }
                }
            }
        ]
    });
    std::fs::write(&export_path, serde_json::to_string_pretty(&export).unwrap()).unwrap();

    let output = destination.path().join("out");
    let bundle = destination.path().join("bundle.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &export_path,
        &output,
        Some(&bundle),
        &strict_passthrough(),
        &[],
    )
    .expect_err("redacted GET /config/export must be refused")
    .to_string();

    assert!(error.contains("redaction"), "{error}");
    assert!(error.contains("GET /backup"), "{error}");
    assert!(error.contains("--from-api"), "{error}");
    assert!(!output.exists(), "output tree must not be staged");
    assert!(!bundle.exists(), "credential bundle must not be written");

    // Defense-in-depth: even if an operator manually stripped `"redaction"`
    // from a `GET /config/export` payload, credential capture still refuses
    // `hmac-sha256:<64 hex>` fingerprint values rather than writing them into
    // the private credential bundle as live credentials.
    let stripped_path = source_dir.path().join("stripped-config-export.json");
    let mut stripped = export;
    stripped.as_object_mut().unwrap().remove("redaction");
    std::fs::write(
        &stripped_path,
        serde_json::to_string_pretty(&stripped).unwrap(),
    )
    .unwrap();
    let stripped_err = gitforgeops::import::from_file::import_from_file(
        &stripped_path,
        &output,
        Some(&bundle),
        &strict_passthrough(),
        &[],
    )
    .expect_err("stripped redacted export fingerprint secret must still be refused")
    .to_string();
    assert!(stripped_err.contains("fingerprint"), "{stripped_err}");
    assert!(stripped_err.contains("GET /backup"), "{stripped_err}");
    assert!(!output.exists(), "output tree must not be staged");
    assert!(!bundle.exists(), "credential bundle must not be written");
}

/// Issue #822: `import --from-file` refuses degraded cached `/backup`
/// snapshots (`"source": "cached"`, case-insensitively) at ingress before
/// staging output or capturing credentials, matching `--from-api`.
#[test]
fn file_import_refuses_cached_backup_snapshot() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();

    for source_value in ["cached", "CACHED", " Cached "] {
        let backup_path = source_dir.path().join("cached-backup.json");
        let backup = serde_json::json!({
            "version": "1.0",
            "source": source_value,
            "proxies": [
                {
                    "id": "api-proxy",
                    "namespace": "ferrum",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "api.internal",
                    "backend_port": 443
                }
            ],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": []
        });
        std::fs::write(&backup_path, serde_json::to_string_pretty(&backup).unwrap()).unwrap();

        let output = destination.path().join("out");
        let bundle = destination.path().join("bundle.json");
        let err = gitforgeops::import::from_file::import_from_file(
            &backup_path,
            &output,
            Some(&bundle),
            &strict_passthrough(),
            &[],
        )
        .expect_err("cached backup file must be refused");

        assert!(
            matches!(err, gitforgeops::error::Error::StaleGatewayView(_)),
            "expected StaleGatewayView for {source_value:?}, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("cached"), "{msg}");
        assert!(msg.contains("api_spec_id"), "{msg}");
        assert!(!output.exists(), "output tree must not be staged");
        assert!(!bundle.exists(), "credential bundle must not be written");
    }
}

/// A gateway file that shares one retry policy between proxies through an
/// anchor imports like the gateway loads it, with the `!fixed` backoff tag
/// inside the anchored policy; the same alias into an opaque plugin config,
/// where the gateway does not read the tag as a backoff, is refused.
#[test]
fn file_import_reads_a_shared_retry_policy_with_a_tagged_backoff() {
    let proxy = |id: &str, retry: &str| {
        format!(
            "- id: {id}\n  listen_path: /{id}\n  backend_scheme: http\n  \
             backend_host: 127.0.0.1\n  backend_port: 9101\n  retry: {retry}\n"
        )
    };
    let shared = format!(
        "proxies:\n{}{}",
        proxy(
            "first",
            "&policy\n    max_retries: 2\n    backoff: !fixed {delay_ms: 250}"
        ),
        proxy("second", "*policy"),
    );
    let source_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("gateway.yaml");
    std::fs::write(&source, &shared).unwrap();
    let output = source_dir.path().join("resources");
    let result = gitforgeops::import::from_file::import_from_file(
        &source,
        &output,
        None,
        &strict_passthrough(),
        &[],
    )
    .unwrap_or_else(|error| panic!("{error}\n{shared}"));
    assert_eq!(result.proxies, 2);
    let resources = gitforgeops::config::load_resources(&output).unwrap();
    let mut backoffs = resources
        .iter()
        .filter_map(|(_, resource)| match resource {
            Resource::Proxy { spec } => Some((
                spec.id.clone(),
                serde_json::to_value(spec.retry.as_ref().unwrap()).unwrap(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    backoffs.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(backoffs.len(), 2);
    for (id, retry) in backoffs {
        assert_eq!(retry["max_retries"], 2, "{id}");
        assert_eq!(
            retry["backoff"],
            serde_json::json!({"fixed": {"delay_ms": 250}}),
            "{id}"
        );
    }

    for (destination, refused) in [
        (
            "plugin config",
            format!(
                "proxies:\n{}plugin_configs:\n- id: copied\n  plugin_name: cors\n  \
                 scope: global\n  config:\n    retry: *policy\n",
                proxy("first", "&policy\n    backoff: !fixed {delay_ms: 250}"),
            ),
        ),
        (
            "proxy field",
            format!(
                "proxies:\n{}{}",
                proxy("first", "&policy\n    backoff: !fixed {delay_ms: 250}"),
                proxy("second", "{other: *policy}"),
            ),
        ),
    ] {
        let source = source_dir.path().join("refused.yaml");
        std::fs::write(&source, &refused).unwrap();
        let output = source_dir
            .path()
            .join(format!("refused-{}", destination.len()));
        gitforgeops::import::from_file::import_from_file(
            &source,
            &output,
            None,
            &strict_passthrough(),
            &[],
        )
        .expect_err(destination);
        assert!(!output.exists(), "{destination}");
    }
}
