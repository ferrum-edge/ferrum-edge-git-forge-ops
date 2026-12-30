use std::path::PathBuf;

use gitforgeops::config::{
    apply_overlay, assemble, filter_config_by_namespace, load_resources, schema::Resource,
    select_config_namespace, validate_unique_resource_keys, GatewayConfig,
};

/// `assemble` now returns the gateway document alongside the optional merged
/// mesh document. These tests predate mesh support and only care about the
/// gateway half; mesh assembly has its own coverage in `mesh_tests`.
fn assemble_gateway(resources: Vec<(String, Resource)>) -> GatewayConfig {
    assemble(resources)
        .expect("assemble should succeed")
        .gateway
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/simple-config")
}

fn overlay_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/overlay-test")
}

#[test]
fn assemble_produces_gateway_config() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    let config = assemble_gateway(resources);

    assert_eq!(config.version, "1");
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.consumers.len(), 1);
    assert_eq!(config.upstreams.len(), 1);
    assert_eq!(config.plugin_configs.len(), 1);
}

#[test]
fn assemble_sets_namespace_from_directory() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    let config = assemble_gateway(resources);

    assert_eq!(config.proxies[0].namespace, "ferrum");
    assert_eq!(config.consumers[0].namespace, "ferrum");
    assert_eq!(config.upstreams[0].namespace, "ferrum");
    assert_eq!(config.plugin_configs[0].namespace, "ferrum");
}

#[test]
fn assemble_preserves_resource_ids() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    let config = assemble_gateway(resources);

    assert_eq!(config.proxies[0].id, "proxy-httpbin");
    assert_eq!(config.consumers[0].id, "consumer-alice");
    assert_eq!(config.upstreams[0].id, "upstream-api");
    assert_eq!(config.plugin_configs[0].id, "plugin-keyauth");
}

#[test]
fn assemble_serializes_to_valid_yaml() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    let config = assemble_gateway(resources);
    let yaml = gitforgeops::yaml::to_string(&config).unwrap();

    assert!(yaml.contains("proxy-httpbin"));
    assert!(yaml.contains("consumer-alice"));
    assert!(yaml.contains("upstream-api"));
    assert!(yaml.contains("plugin-keyauth"));
}

#[test]
fn overlay_merges_fields() {
    let mut resources = load_resources(&fixtures_dir()).unwrap();
    apply_overlay(&mut resources, &overlay_dir()).unwrap();
    let config = assemble_gateway(resources);

    let proxy = &config.proxies[0];
    assert_eq!(proxy.id, "proxy-httpbin");
    assert_eq!(proxy.backend_host, "httpbin-prod.internal");
    assert_eq!(proxy.backend_connect_timeout_ms, 3000);
    assert_eq!(proxy.backend_read_timeout_ms, 15000);
    // Original fields should be preserved
    assert_eq!(proxy.listen_path, Some("/httpbin".to_string()));
    assert!(proxy.strip_listen_path);
}

/// Write one overlay document under `<root>/<namespace>/<subdir>/<file>`.
fn write_overlay(root: &std::path::Path, relative: &str, text: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
}

const BACKOFF_BASE: &str = "kind: Proxy\nspec:\n  id: orders\n  listen_path: /orders\n  backend_scheme: http\n  backend_host: orders.example.com\n  backend_port: 8080\n";

/// Overlay `overlay` onto the `orders` proxy (`BACKOFF_BASE` plus `retry`) and
/// return the assembled `retry` as JSON, or the overlay error.
fn overlay_retry(retry: &str, overlay: &str) -> Result<serde_json::Value, String> {
    let temp = tempfile::tempdir().unwrap();
    write_overlay(temp.path(), "ferrum/proxies/orders.yaml", overlay);
    let mut resources = vec![proxy_resource_from_yaml(&format!("{BACKOFF_BASE}{retry}"))];
    apply_overlay(&mut resources, temp.path()).map_err(|error| error.to_string())?;
    let config = assemble_gateway(resources);
    let retry = config.proxies[0].retry.as_ref().expect("retry is set");
    Ok(serde_json::json!({
        "max_retries": retry.max_retries,
        "backoff": serde_json::to_value(&retry.backoff).unwrap(),
    }))
}

/// An overlay may switch a proxy's retry backoff between the mutually
/// exclusive `fixed` and `exponential` variants, even when the base only has
/// the serde default `fixed` (#845).
#[test]
fn overlay_switches_retry_backoff_variant() {
    let exponential = serde_json::json!({"exponential": {"base_ms": 125, "max_ms": 2000}});
    let cases = [
        (
            "default fixed to exponential (map form)",
            "  retry: {max_retries: 2}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {exponential: {base_ms: 125, max_ms: 2000}}\n",
            serde_json::json!({"max_retries": 2, "backoff": exponential.clone()}),
        ),
        (
            "default fixed to exponential (tag form)",
            "  retry: {max_retries: 2}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: !exponential {base_ms: 125, max_ms: 2000}\n",
            serde_json::json!({"max_retries": 2, "backoff": exponential.clone()}),
        ),
        (
            "explicit fixed to exponential",
            "  retry:\n    max_retries: 2\n    backoff: {fixed: {delay_ms: 250}}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {exponential: {base_ms: 125, max_ms: 2000}}\n",
            serde_json::json!({"max_retries": 2, "backoff": exponential.clone()}),
        ),
        (
            "exponential to fixed",
            "  retry:\n    max_retries: 2\n    backoff: {exponential: {base_ms: 125, max_ms: 2000}}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {fixed: {delay_ms: 50}}\n",
            serde_json::json!({"max_retries": 2, "backoff": {"fixed": {"delay_ms": 50}}}),
        ),
    ];
    for (label, retry, overlay, expected) in cases {
        assert_eq!(overlay_retry(retry, overlay), Ok(expected), "{label}");
    }
}

/// The variant switch is the only replacement: within one variant the overlay
/// still deep-merges, a base without `retry` takes the overlay's, and an
/// overlay naming both variants is still refused.
#[test]
fn overlay_retry_backoff_controls() {
    assert_eq!(
        overlay_retry(
            "  retry:\n    max_retries: 2\n    backoff: {fixed: {delay_ms: 250}}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {fixed: {delay_ms: 50}}\n",
        ),
        Ok(serde_json::json!({"max_retries": 2, "backoff": {"fixed": {"delay_ms": 50}}})),
        "a delay within fixed"
    );
    assert_eq!(
        overlay_retry(
            "  retry:\n    max_retries: 2\n    backoff: {exponential: {base_ms: 125, max_ms: 2000}}\n",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {exponential: {max_ms: 4000}}\n",
        ),
        Ok(serde_json::json!({
            "max_retries": 2,
            "backoff": {"exponential": {"base_ms": 125, "max_ms": 4000}},
        })),
        "a partial override within exponential keeps base_ms"
    );
    assert_eq!(
        overlay_retry(
            "",
            "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff: {exponential: {base_ms: 125, max_ms: 2000}}\n",
        ),
        Ok(serde_json::json!({
            "max_retries": 3,
            "backoff": {"exponential": {"base_ms": 125, "max_ms": 2000}},
        })),
        "a base without retry"
    );
    let error = overlay_retry(
        "  retry: {max_retries: 2}\n",
        "kind: Proxy\nspec:\n  id: orders\n  retry:\n    backoff:\n      fixed: {delay_ms: 50}\n      exponential: {base_ms: 125, max_ms: 2000}\n",
    )
    .expect_err("an overlay naming both variants must be refused");
    assert!(error.contains("orders.yaml"), "{error}");
}

#[test]
fn overlay_rejects_legacy_backend_protocol_field() {
    use gitforgeops::config::schema::BackendScheme;

    // Canonical overlay merges cleanly.
    let temp = tempfile::tempdir().unwrap();
    write_overlay(
        temp.path(),
        "team-alpha/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  backend_scheme: https\n",
    );
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];
    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);
    assert_eq!(config.proxies[0].backend_scheme, Some(BackendScheme::Https));

    // Removed legacy alias is rejected as an unknown field under strict mode.
    let temp = tempfile::tempdir().unwrap();
    write_overlay(
        temp.path(),
        "team-alpha/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  backend_protocol: https\n",
    );
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];
    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("backend_protocol"), "{error}");
}

#[test]
fn configured_overlay_nonexistent_dir_is_an_error() {
    let mut resources = load_resources(&fixtures_dir()).unwrap();
    let error = apply_overlay(&mut resources, &PathBuf::from("/nonexistent"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("configured overlay directory"), "{error}");
    assert!(error.contains("/nonexistent"), "{error}");
}

#[test]
fn overlay_rejects_a_known_resource_directory_that_is_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let namespace = temp.path().join("team-alpha");
    std::fs::create_dir_all(&namespace).unwrap();
    let bad_path = namespace.join("proxies");
    std::fs::write(&bad_path, "not a directory").unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("not a directory"), "{error}");
    assert!(error.contains(&bad_path.display().to_string()), "{error}");
}

#[test]
fn overlay_rejects_unknown_resource_directories_and_misplaced_yaml() {
    for (relative, reported_relative) in [
        ("team-alpha/proxys/shared.yaml", "team-alpha/proxys"),
        ("team-alpha/shared.yaml", "team-alpha/shared.yaml"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "kind: Proxy\nspec:\n  id: shared\n  backend_host: changed.internal\n",
        )
        .unwrap();
        let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

        let error = apply_overlay(&mut resources, temp.path())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&temp.path().join(reported_relative).display().to_string()),
            "{error}"
        );
    }
}

#[test]
fn overlay_rejects_yaml_outside_a_namespace_directory() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("shared.yaml");
    std::fs::write(
        &path,
        "kind: Proxy\nspec:\n  id: shared\n  backend_host: changed.internal\n",
    )
    .unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(error.contains("namespace directory"), "{error}");
}

#[test]
fn overlay_rejects_unsupported_files_in_declarative_directories() {
    for name in ["shared.YAML", "shared.yam", "shared.yaml.bak", "notes.txt"] {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("team-alpha/proxies");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(name);
        std::fs::write(
            &path,
            "kind: Proxy\nspec:\n  id: shared\n  backend_host: changed.internal\n",
        )
        .unwrap();
        let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

        let error = apply_overlay(&mut resources, temp.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported file"), "{name}: {error}");
        assert!(
            error.contains(&path.display().to_string()),
            "{name}: {error}"
        );
    }
}

#[test]
fn overlay_allows_explicit_documentation_and_disabled_files() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("README.md"), "overlay documentation").unwrap();
    std::fs::write(directory.join(".gitkeep"), "").unwrap();
    std::fs::write(directory.join("_shared.yaml.bak"), "intentionally disabled").unwrap();
    std::fs::write(
        directory.join("shared.yaml"),
        "kind: Proxy\nspec:\n  id: shared\n  backend_host: changed.internal\n",
    )
    .unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    apply_overlay(&mut resources, temp.path()).unwrap();
}

#[cfg(unix)]
#[test]
fn overlay_rejects_a_symlinked_overlay_root() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = temp.path().join("overlay");
    symlink(&real, &link).unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, &link)
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic links"), "{error}");
    assert!(error.contains(&link.display().to_string()), "{error}");
}

/// `overlays/` itself, not only `overlays/<env>`, must not lead out of the
/// checkout (GHSA-hfxp-g32w-pf8f).
#[cfg(unix)]
#[test]
fn overlay_rejects_a_symlinked_overlays_directory() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside");
    write_overlay(
        &outside.join("staging"),
        "team-alpha/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  backend_host: outside.example\n",
    );
    let checkout = temp.path().join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    let overlays = checkout.join("overlays");
    symlink(&outside, &overlays).unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, &overlays.join("staging"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic links"), "{error}");
    assert!(error.contains(&overlays.display().to_string()), "{error}");
    let Resource::Proxy { spec } = &resources[0].1 else {
        panic!("expected the base proxy");
    };
    assert_eq!(spec.backend_host, "localhost");
}

#[test]
fn overlay_requires_kind_and_resource_id() {
    for (body, expected) in [
        ("spec:\n  id: shared\n", "must declare string field `kind"),
        (
            "kind: Proxy\nspec:\n  backend_host: changed.internal\n",
            "must identify a non-empty resource id",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let overlay_path = temp.path().join("team-alpha/proxies");
        std::fs::create_dir_all(&overlay_path).unwrap();
        let source = overlay_path.join("bad.yaml");
        std::fs::write(&source, body).unwrap();
        let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

        let error = apply_overlay(&mut resources, temp.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "expected {expected}: {error}");
        assert!(error.contains(&source.display().to_string()), "{error}");
    }
}

#[test]
fn duplicate_overlay_target_is_rejected_with_both_paths() {
    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    let first = overlay_path.join("a.yaml");
    let second = overlay_path.join("z.yaml");
    for (path, host) in [(&second, "second.internal"), (&first, "first.internal")] {
        std::fs::write(
            path,
            format!("kind: Proxy\nspec:\n  id: shared\n  backend_host: {host}\n"),
        )
        .unwrap();
    }
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate overlay target"), "{error}");
    assert!(error.contains(&first.display().to_string()), "{error}");
    assert!(error.contains(&second.display().to_string()), "{error}");
}

#[test]
fn overlay_unknown_fields_fail_with_overlay_source_and_full_path() {
    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    let source = overlay_path.join("shared.yaml");
    std::fs::write(
        &source,
        "kind: Proxy\nspec:\n  id: shared\n  backedn_host: typo.internal\n",
    )
    .unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains(&source.display().to_string()), "{error}");
    assert!(error.contains("spec.backedn_host"), "{error}");
}

#[cfg(unix)]
#[test]
fn overlay_rejects_symlinked_files_without_following_them() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside.yaml");
    std::fs::write(
        &outside,
        "kind: Proxy\nspec:\n  id: shared\n  backend_host: outside.internal\n",
    )
    .unwrap();
    let overlay_path = temp.path().join("overlays/team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    let link = overlay_path.join("escape.yaml");
    symlink(&outside, &link).unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, &temp.path().join("overlays"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic links"), "{error}");
    assert!(error.contains(&link.display().to_string()), "{error}");
}

#[test]
fn overlay_matches_by_kind_namespace_and_id() {
    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    std::fs::write(
        overlay_path.join("shared.yaml"),
        r#"
kind: Proxy
spec:
  id: shared
  backend_host: overlayed.internal
"#,
    )
    .unwrap();

    let mut resources = vec![
        ("team-alpha".to_string(), make_consumer("shared")),
        ("team-alpha".to_string(), make_proxy("shared")),
        ("team-beta".to_string(), make_proxy("shared")),
    ];

    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);

    let alpha = config
        .proxies
        .iter()
        .find(|p| p.namespace == "team-alpha" && p.id == "shared")
        .unwrap();
    let beta = config
        .proxies
        .iter()
        .find(|p| p.namespace == "team-beta" && p.id == "shared")
        .unwrap();

    assert_eq!(alpha.backend_host, "overlayed.internal");
    assert_eq!(beta.backend_host, "localhost");
    assert_eq!(config.consumers[0].username, "shared");
}

#[test]
fn overlay_replaces_arrays_by_default_and_merges_additive_fields() {
    let temp = tempfile::tempdir().unwrap();
    let proxy_overlay_path = temp.path().join("team-alpha/proxies");
    let consumer_overlay_path = temp.path().join("team-alpha/consumers");
    let upstream_overlay_path = temp.path().join("team-alpha/upstreams");
    std::fs::create_dir_all(&proxy_overlay_path).unwrap();
    std::fs::create_dir_all(&consumer_overlay_path).unwrap();
    std::fs::create_dir_all(&upstream_overlay_path).unwrap();
    std::fs::write(
        proxy_overlay_path.join("shared.yaml"),
        r#"
kind: Proxy
spec:
  id: shared
  hosts:
    - overlay.example.com
  allowed_methods:
    - GET
  allowed_ws_origins:
    - https://prod.example.com
  plugins:
    - plugin_config_id: auth-overlay
"#,
    )
    .unwrap();
    std::fs::write(
        consumer_overlay_path.join("app.yaml"),
        r#"
kind: Consumer
spec:
  id: app
  acl_groups:
    - prod
"#,
    )
    .unwrap();
    std::fs::write(
        upstream_overlay_path.join("pool.yaml"),
        r#"
kind: Upstream
spec:
  id: pool
  targets:
    - host: base.internal
      port: 8080
      weight: 5
      tags:
        role: canary
    - host: overlay.internal
      port: 9090
"#,
    )
    .unwrap();

    let mut proxy = make_proxy("shared");
    if let Resource::Proxy { spec } = &mut proxy {
        spec.hosts.push("base.example.com".to_string());
        spec.allowed_methods = Some(vec!["GET".to_string(), "POST".to_string()]);
        spec.allowed_ws_origins
            .push("https://base.example.com".to_string());
        spec.plugins
            .push(gitforgeops::config::schema::PluginAssociation {
                plugin_config_id: "auth-base".to_string(),
            });
    }
    let mut consumer = make_consumer("app");
    if let Resource::Consumer { spec } = &mut consumer {
        spec.acl_groups = vec!["base".to_string(), "ops".to_string()];
    }

    let mut resources = vec![
        ("team-alpha".to_string(), proxy),
        ("team-alpha".to_string(), consumer),
        ("team-alpha".to_string(), make_upstream("pool")),
    ];

    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);

    let proxy = &config.proxies[0];
    assert_eq!(proxy.hosts, vec!["overlay.example.com"]);
    assert_eq!(proxy.allowed_methods, Some(vec!["GET".to_string()]));
    assert_eq!(
        proxy.allowed_ws_origins,
        vec!["https://prod.example.com".to_string()]
    );
    assert_eq!(proxy.plugins.len(), 2);
    assert_eq!(proxy.plugins[0].plugin_config_id, "auth-base");
    assert_eq!(proxy.plugins[1].plugin_config_id, "auth-overlay");

    assert_eq!(config.consumers[0].acl_groups, vec!["prod".to_string()]);

    let upstream = &config.upstreams[0];
    assert_eq!(upstream.targets.len(), 2);
    assert_eq!(upstream.targets[0].host, "base.internal");
    assert_eq!(upstream.targets[0].weight, 5);
    assert_eq!(upstream.targets[0].tags.get("role").unwrap(), "canary");
    assert_eq!(upstream.targets[1].host, "overlay.internal");
}

#[test]
fn overlay_rejects_kind_that_disagrees_with_directory() {
    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    std::fs::write(
        overlay_path.join("bad.yaml"),
        r#"
kind: Upstream
spec:
  id: shared
"#,
    )
    .unwrap();

    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];
    let err = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();

    assert!(
        err.contains("declares kind"),
        "expected kind mismatch error, got: {err}"
    );
}

#[test]
fn overlay_rejects_orphan_resource() {
    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    std::fs::write(
        overlay_path.join("missing.yaml"),
        r#"
kind: Proxy
spec:
  id: missing
"#,
    )
    .unwrap();

    let mut resources = vec![("team-alpha".to_string(), make_proxy("present"))];
    let err = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();

    assert!(
        err.contains("team-alpha/Proxy/missing"),
        "expected full overlay key in orphan error, got: {err}"
    );
}

#[test]
fn assemble_empty_resources() {
    let config = assemble_gateway(vec![]);
    assert!(config.proxies.is_empty());
    assert!(config.consumers.is_empty());
    assert!(config.upstreams.is_empty());
    assert!(config.plugin_configs.is_empty());
}

#[test]
fn multi_namespace_assembly() {
    let resources = vec![
        ("ferrum".to_string(), make_proxy("proxy-default")),
        ("team-alpha".to_string(), make_proxy("proxy-alpha")),
    ];
    let config = assemble_gateway(resources);

    assert_eq!(config.proxies.len(), 2);
    assert_eq!(config.proxies[0].namespace, "ferrum");
    assert_eq!(config.proxies[1].namespace, "team-alpha");
}

#[test]
fn namespace_filter_only_keeps_target_namespace() {
    let resources = vec![
        ("ferrum".to_string(), make_proxy("proxy-default")),
        ("team-alpha".to_string(), make_proxy("proxy-alpha")),
    ];
    let config = assemble_gateway(resources);
    let filtered = filter_config_by_namespace(&config, "team-alpha");

    assert_eq!(filtered.proxies.len(), 1);
    assert_eq!(filtered.proxies[0].id, "proxy-alpha");
    assert_eq!(filtered.proxies[0].namespace, "team-alpha");
}

#[test]
fn select_config_namespace_leaves_all_namespaces_when_unfiltered() {
    let resources = vec![
        ("ferrum".to_string(), make_proxy("proxy-default")),
        ("team-alpha".to_string(), make_proxy("proxy-alpha")),
    ];
    let config = assemble_gateway(resources);
    let selected = select_config_namespace(&config, None);

    assert_eq!(selected.proxies.len(), 2);
}

#[test]
fn validate_unique_resource_keys_rejects_duplicates() {
    let config = assemble_gateway(vec![
        ("ferrum".to_string(), make_proxy("same")),
        ("ferrum".to_string(), make_proxy("same")),
    ]);

    let err = validate_unique_resource_keys(&config)
        .unwrap_err()
        .to_string();

    assert!(
        err.contains("duplicate resource key"),
        "expected duplicate resource key error, got: {err}"
    );
}

#[test]
fn validate_unique_resource_keys_runs_after_namespace_selection() {
    let config = assemble_gateway(vec![
        ("ferrum".to_string(), make_proxy("ok")),
        ("team-alpha".to_string(), make_proxy("same")),
        ("team-alpha".to_string(), make_proxy("same")),
    ]);

    let selected = select_config_namespace(&config, Some("ferrum"));
    validate_unique_resource_keys(&selected).unwrap();
}

fn make_proxy(id: &str) -> Resource {
    use gitforgeops::config::schema::*;
    Resource::Proxy {
        spec: Proxy {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            name: None,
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
        },
    }
}

fn make_consumer(id: &str) -> Resource {
    use gitforgeops::config::schema::*;
    Resource::Consumer {
        spec: Consumer {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            username: id.to_string(),
            namespace: "ferrum".to_string(),
            custom_id: None,
            credentials: Default::default(),
            acl_groups: vec![],
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        },
    }
}

fn make_upstream(id: &str) -> Resource {
    use gitforgeops::config::schema::*;
    Resource::Upstream {
        spec: Upstream {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            name: None,
            namespace: "ferrum".to_string(),
            targets: vec![UpstreamTarget {
                host: "base.internal".to_string(),
                port: 8080,
                weight: 1,
                tags: Default::default(),
                locality: None,
                path: None,
            }],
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
        },
    }
}

// ---------------------------------------------------------------------------
// Consumer credential canonicalization
//
// ferrum-edge stores every credential type as an array of entries and
// `GET /backup` always returns that form, so an object-form credential in the
// repo YAML diffs as modified on every run, forever. The assembler normalizes
// object -> single-element array before anything diffs, hashes or serializes.
// ---------------------------------------------------------------------------

fn consumer_config_with_credentials(
    credentials: serde_json::Value,
) -> gitforgeops::config::GatewayConfig {
    use gitforgeops::config::schema::Consumer;

    let mut cfg = gitforgeops::config::GatewayConfig::default();
    let map: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_value(credentials).unwrap();
    cfg.consumers.push(Consumer {
        labels: Default::default(),
        extra: Default::default(),
        id: "app".to_string(),
        username: "app".to_string(),
        namespace: "ferrum".to_string(),
        custom_id: None,
        credentials: map,
        acl_groups: vec![],
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    });
    cfg
}

// --- Backend-scheme normalization (G1) --------------------------------------

/// Parse one `kind: Proxy` document into a loaded resource, so these tests
/// exercise exactly what the loader hands the assembler.
fn proxy_resource_from_yaml(yaml: &str) -> (String, Resource) {
    (
        "ferrum".to_string(),
        gitforgeops::yaml::from_str(yaml).unwrap(),
    )
}

/// The gateway canonicalizes a non-stream proxy's scheme on write, so the
/// desired config has to carry the same resolved value or it diffs against the
/// live gateway on every run.
#[test]
fn assembly_resolves_a_schemeless_http_proxy_to_https() {
    use gitforgeops::config::schema::BackendScheme;

    let config = assemble_gateway(vec![proxy_resource_from_yaml(
        "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n  backend_host: api.internal\n  backend_port: 443\n",
    )]);

    assert_eq!(
        config.proxies[0].backend_scheme,
        Some(BackendScheme::Https),
        "a proxy with no scheme and no listen_port is HTTP-family and defaults to https"
    );

    let yaml = gitforgeops::yaml::to_string(&config.proxies[0]).unwrap();
    assert!(
        yaml.contains("backend_scheme: https") && !yaml.contains("null"),
        "the assembled proxy must serialize the resolved scheme:\n{yaml}"
    );
}

/// A stream proxy's scheme is *not* defaulted by the gateway — it is rejected
/// in validation. Inventing `tcp` here would turn a clear "missing scheme"
/// error into a silently wrong proxy that may have meant `tcps` or `udp`.
#[test]
fn assembly_leaves_a_stream_proxy_scheme_unset() {
    let config = assemble_gateway(vec![proxy_resource_from_yaml(
        "kind: Proxy\nspec:\n  id: db\n  listen_port: 15432\n  backend_host: db.internal\n  backend_port: 5432\n",
    )]);

    assert_eq!(
        config.proxies[0].backend_scheme, None,
        "stream proxies keep an absent scheme so `validate` reports it"
    );
}

/// Ferrum Edge 1.6.0 stores `https` for a proxy with a `listen_path` and a
/// `listen_port`, which only an HTTP-family proxy can have. Fields written with
/// their default value change nothing.
#[test]
fn assembly_resolves_a_schemeless_proxy_with_a_path_and_a_port_to_https() {
    use gitforgeops::config::schema::BackendScheme;

    for extra in [
        "",
        "  frontend_tls: false\n  passthrough: false\n  stream_proxy_protocol: false\n  \
         udp_idle_timeout_seconds: 60\n",
    ] {
        let config = assemble_gateway(vec![proxy_resource_from_yaml(&format!(
            "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n  listen_port: 8443\n{extra}"
        ))]);
        assert_eq!(
            config.proxies[0].backend_scheme,
            Some(BackendScheme::Https),
            "{extra}"
        );
    }
}

/// A field that only stream proxies use contradicts the `listen_path`. The
/// gateway applies no default then and refuses the proxy, so assembly must not
/// hide the missing scheme.
#[test]
fn assembly_leaves_the_scheme_unset_beside_a_stream_only_field() {
    for field in [
        "frontend_tls: true",
        "passthrough: true",
        "stream_proxy_protocol: true",
        "backend_proxy_protocol: v2",
        "stream_match: {arms: []}",
        "tcp_idle_timeout_seconds: 300",
        "udp_idle_timeout_seconds: 61",
        "udp_max_response_amplification_factor: 8.0",
    ] {
        let with_port = |port: &str| {
            assemble_gateway(vec![proxy_resource_from_yaml(&format!(
                "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n{port}  {field}\n"
            ))])
            .proxies[0]
                .backend_scheme
        };
        assert_eq!(with_port("  listen_port: 8443\n"), None, "{field}");
        assert!(with_port("").is_some(), "{field} without a listen_port");
    }
}

#[test]
fn assembly_never_rewrites_an_explicit_scheme() {
    use gitforgeops::config::schema::BackendScheme;

    let config = assemble_gateway(vec![
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: plain\n  listen_path: /p\n  backend_scheme: http\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: stream\n  listen_port: 9000\n  backend_scheme: tcps\n",
        ),
    ]);

    assert_eq!(
        config.proxies[0].backend_scheme,
        Some(BackendScheme::Http),
        "an explicit http must not be upgraded to https"
    );
    assert_eq!(config.proxies[1].backend_scheme, Some(BackendScheme::Tcps));
}

#[test]
fn backend_scheme_normalization_is_idempotent() {
    use gitforgeops::config::assembler::normalize_proxy_backend_schemes;

    let mut config = assemble_gateway(vec![proxy_resource_from_yaml(
        "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n",
    )]);
    let once = config.proxies[0].backend_scheme;
    normalize_proxy_backend_schemes(&mut config);

    assert_eq!(config.proxies[0].backend_scheme, once);
}

/// The gateway stores `udp_max_response_amplification_factor: 8.0` on every
/// UDP or DTLS proxy that omits it, so the assembled proxy must carry the same
/// value or it diffs as a Modify on every run (#848).
#[test]
fn assembly_fills_the_gateway_udp_amplification_default() {
    use gitforgeops::config::assembler::EDGE_DEFAULT_UDP_AMPLIFICATION_FACTOR;

    assert_eq!(EDGE_DEFAULT_UDP_AMPLIFICATION_FACTOR, 8.0);
    let config = assemble_gateway(vec![
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: dns\n  backend_scheme: udp\n  backend_host: dns.internal\n  backend_port: 53\n  listen_port: 5353\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: coap\n  backend_scheme: dtls\n  backend_host: coap.internal\n  backend_port: 5684\n  listen_port: 5684\n",
        ),
    ]);

    for proxy in &config.proxies {
        assert_eq!(
            proxy.udp_max_response_amplification_factor,
            Some(8.0),
            "{} must carry the gateway default",
            proxy.id
        );
    }
}

#[test]
fn assembly_keeps_an_explicit_udp_amplification_factor() {
    let config = assemble_gateway(vec![
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: dns\n  backend_scheme: udp\n  backend_host: dns.internal\n  backend_port: 53\n  listen_port: 5353\n  udp_max_response_amplification_factor: 3.5\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: unlimited\n  backend_scheme: dtls\n  backend_host: coap.internal\n  backend_port: 5684\n  listen_port: 5684\n  udp_max_response_amplification_factor: 0\n",
        ),
    ]);

    assert_eq!(
        config.proxies[0].udp_max_response_amplification_factor,
        Some(3.5)
    );
    assert_eq!(
        config.proxies[1].udp_max_response_amplification_factor,
        Some(0.0),
        "the explicit 0 (unlimited) sentinel must be kept"
    );
}

#[test]
fn assembly_leaves_the_udp_amplification_factor_unset_on_other_schemes() {
    let config = assemble_gateway(vec![
        proxy_resource_from_yaml("kind: Proxy\nspec:\n  id: implicit\n  listen_path: /a\n"),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: http\n  listen_path: /b\n  backend_scheme: http\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: https\n  listen_path: /c\n  backend_scheme: https\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: tcp\n  listen_port: 9000\n  backend_scheme: tcp\n",
        ),
        proxy_resource_from_yaml(
            "kind: Proxy\nspec:\n  id: tcps\n  listen_port: 9001\n  backend_scheme: tcps\n",
        ),
        proxy_resource_from_yaml("kind: Proxy\nspec:\n  id: schemeless\n  listen_port: 9002\n"),
    ]);

    for proxy in &config.proxies {
        assert_eq!(
            proxy.udp_max_response_amplification_factor, None,
            "{} is not a UDP proxy",
            proxy.id
        );
    }
}

#[test]
fn udp_amplification_normalization_is_idempotent_and_converges_with_the_gateway() {
    use gitforgeops::config::assembler::normalize_udp_amplification_defaults;
    use gitforgeops::diff::resource_diff::compute_diff;

    let mut desired = assemble_gateway(vec![proxy_resource_from_yaml(
        "kind: Proxy\nspec:\n  id: dns\n  backend_scheme: udp\n  backend_host: dns.internal\n  backend_port: 53\n  listen_port: 5353\n",
    )]);
    let once = serde_json::to_value(&desired).unwrap();
    normalize_udp_amplification_defaults(&mut desired);
    assert_eq!(serde_json::to_value(&desired).unwrap(), once);

    // What GET /backup returns once Edge stored the proxy: the default filled in.
    let mut live = desired.clone();
    live.proxies[0].udp_max_response_amplification_factor = Some(8.0);
    assert!(
        compute_diff(&desired, &live).unwrap().is_empty(),
        "a UDP proxy without the field must be in sync with the stored default"
    );

    // Without the normalization the same row is a Modify on every run.
    let mut unnormalized = desired.clone();
    unnormalized.proxies[0].udp_max_response_amplification_factor = None;
    assert!(!compute_diff(&unnormalized, &live).unwrap().is_empty());
}

#[test]
fn normalize_wraps_object_form_credentials_in_a_single_element_array() {
    use gitforgeops::config::assembler::normalize_consumer_credentials;

    let mut cfg = consumer_config_with_credentials(serde_json::json!({
        "keyauth": {"key": "k"},
        "jwt": {"secret": "s"},
        "basicauth": {"password_hash": "hmac_sha256:aa"},
    }));

    normalize_consumer_credentials(&mut cfg);

    let creds = &cfg.consumers[0].credentials;
    assert_eq!(creds["keyauth"], serde_json::json!([{"key": "k"}]));
    assert_eq!(creds["jwt"], serde_json::json!([{"secret": "s"}]));
    assert_eq!(
        creds["basicauth"],
        serde_json::json!([{"password_hash": "hmac_sha256:aa"}])
    );
}

#[test]
fn normalize_is_idempotent_on_already_canonical_credentials() {
    use gitforgeops::config::assembler::normalize_consumer_credentials;

    let canonical = serde_json::json!({
        "keyauth": [{"key": "k1"}, {"key": "k2"}],
        "mtls_auth": [{"identity": "CN=app"}],
    });
    let mut cfg = consumer_config_with_credentials(canonical.clone());

    normalize_consumer_credentials(&mut cfg);
    let once = cfg.consumers[0].credentials.clone();
    normalize_consumer_credentials(&mut cfg);
    let twice = cfg.consumers[0].credentials.clone();

    assert_eq!(once, twice, "normalization must be idempotent");
    assert_eq!(once["keyauth"], canonical["keyauth"]);
    assert_eq!(once["mtls_auth"], canonical["mtls_auth"]);
}

#[test]
fn normalize_covers_unknown_credential_types_too() {
    // The gateway normalizes every entry in the credentials map on write,
    // not just the five recognized types — so limiting normalization to the
    // known types would leave custom types drifting for the same reason.
    use gitforgeops::config::assembler::normalize_consumer_credentials;

    let mut cfg = consumer_config_with_credentials(serde_json::json!({
        "some_future_auth": {"token": "t"},
    }));

    normalize_consumer_credentials(&mut cfg);

    assert_eq!(
        cfg.consumers[0].credentials["some_future_auth"],
        serde_json::json!([{"token": "t"}])
    );
}

#[test]
fn normalize_leaves_scalar_credentials_alone() {
    // Wrapping a bare string would change its meaning; ferrum-edge rejects
    // that shape with a better message than gitforgeops could produce.
    use gitforgeops::config::assembler::normalize_consumer_credentials;

    let mut cfg = consumer_config_with_credentials(serde_json::json!({
        "legacy_flat": "a-plain-string",
    }));

    normalize_consumer_credentials(&mut cfg);

    assert_eq!(
        cfg.consumers[0].credentials["legacy_flat"],
        serde_json::json!("a-plain-string")
    );
}

#[test]
fn assemble_emits_canonical_array_credentials_from_the_fixture() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    let config = assemble_gateway(resources);

    let creds = &config.consumers[0].credentials;
    assert_eq!(
        creds["keyauth"],
        serde_json::json!([{"key": "${gh-env-secret:alloc=require}"}]),
        "assemble must hand downstream diff/apply the array form the gateway returns"
    );
}

#[test]
fn normalization_preserves_credential_slot_names() {
    // Cross-module upgrade guard: normalizing object -> array must NOT
    // rename slots, or every already-allocated credential orphans in the
    // GitHub Environment Secret bundle and gets regenerated.
    use super::resolver_fixtures::report_secrets;
    use gitforgeops::config::assembler::normalize_consumer_credentials;

    let placeholder = serde_json::json!("${gh-env-secret:alloc=require}");
    let mut object_form = consumer_config_with_credentials(serde_json::json!({
        "keyauth": {"key": placeholder},
    }));

    let before = report_secrets(&object_form, &std::collections::BTreeMap::new()).unwrap();
    normalize_consumer_credentials(&mut object_form);
    let after = report_secrets(&object_form, &std::collections::BTreeMap::new()).unwrap();

    assert_eq!(before.results.len(), 1);
    assert_eq!(after.results.len(), 1);
    assert_eq!(before.results[0].slot, "ferrum/app/keyauth/key");
    assert_eq!(
        before.results[0].slot, after.results[0].slot,
        "slot name must survive object -> array normalization"
    );
}

/// Mesh fragments ride along in the same `Vec<(String, Resource)>` as gateway
/// resources but land in a different document. Assembling a mixed set must
/// keep them separated in both directions.
#[test]
fn assemble_separates_mesh_fragments_from_gateway_resources() {
    let mesh: Resource = gitforgeops::yaml::from_str(
        "kind: MeshConfig\nid: core\nspec:\n  sidecars:\n    - name: s\n",
    )
    .unwrap();
    let output = assemble(vec![
        ("ferrum".to_string(), make_proxy("proxy-a")),
        ("ferrum".to_string(), mesh),
    ])
    .expect("assemble");

    assert_eq!(output.gateway.proxies.len(), 1);
    assert_eq!(output.mesh.expect("mesh document").sidecars.len(), 1);
}

/// The additive-array special case must not leak across kinds: an overlay
/// list on a gateway resource keeps its existing semantics, and mesh identity
/// rules apply only to mesh fragments.
#[test]
fn overlay_additive_arrays_stay_scoped_to_their_kind() {
    let mut base = vec![("ferrum".to_string(), make_upstream("pool"))];
    let overlay_root = tempfile::tempdir().unwrap();
    let dir = overlay_root.path().join("ferrum/upstreams");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("pool.yaml"),
        "kind: Upstream\nspec:\n  id: pool\n  targets:\n    - host: 10.9.9.9\n      port: 80\n",
    )
    .unwrap();

    apply_overlay(&mut base, overlay_root.path()).unwrap();
    let config = assemble_gateway(base);

    // `spec.targets` is additive by host:port:path, unchanged by mesh support.
    assert!(config.upstreams[0].targets.len() > 1);
}

#[test]
fn provisioner_labels_round_trip_and_do_not_overwrite_imported_origins() {
    let mut config = assemble_gateway(load_resources(&fixtures_dir()).unwrap());
    let labels = &mut config.proxies[0].labels;
    assert_eq!(
        labels.get("provisioned-by").unwrap(),
        "ferrum-edge-git-forge-ops"
    );
    for labels in [
        &config.consumers[0].labels,
        &config.upstreams[0].labels,
        &config.plugin_configs[0].labels,
    ] {
        assert_eq!(
            labels.get("provisioned-by").unwrap(),
            "ferrum-edge-git-forge-ops"
        );
    }
    config.proxies[0]
        .labels
        .insert("provisioned-by".into(), "ferrum-nexus".into());
    config.proxies[0]
        .labels
        .insert("team".into(), "platform".into());
    let resources = vec![(
        "ferrum".to_string(),
        Resource::Proxy {
            spec: config.proxies[0].clone(),
        },
    )];
    let assembled = assemble_gateway(resources);
    assert_eq!(assembled.proxies[0].labels, config.proxies[0].labels);
    let exported = gitforgeops::yaml::to_string(&assembled).unwrap();
    let reloaded: GatewayConfig = gitforgeops::yaml::from_str(&exported).unwrap();
    assert_eq!(reloaded.proxies[0].labels, config.proxies[0].labels);
    assert_eq!(
        serde_json::to_value(&assembled).unwrap(),
        serde_json::to_value(&reloaded).unwrap()
    );
}

/// #546: an overlay file larger than the 1 MiB repository-file cap is refused
/// with a size error before it is buffered or parsed.
#[test]
fn overlay_refuses_a_file_over_the_size_cap() {
    use gitforgeops::config::MAX_REPO_CONFIG_FILE_BYTES;
    let cap = MAX_REPO_CONFIG_FILE_BYTES as usize;

    let temp = tempfile::tempdir().unwrap();
    let overlay_path = temp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&overlay_path).unwrap();
    let body = "kind: Proxy\nspec:\n  id: shared\n  backend_host: overlayed.internal\n";
    let file = overlay_path.join("shared.yaml");
    std::fs::write(
        &file,
        format!("{body}#{}\n", "x".repeat(cap + 1 - body.len() - 2)),
    )
    .unwrap();
    let mut resources = vec![("team-alpha".to_string(), make_proxy("shared"))];

    let error = apply_overlay(&mut resources, temp.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("byte limit"), "{error}");
    assert!(error.contains(&file.display().to_string()), "{error}");
}

/// An overlay matches its base on the effective namespace, so the merged
/// resource must stay in that namespace. Before #562 only a base loaded from
/// `resources/ferrum/` adopted the overlay's namespace: a base under another
/// directory that overrode `spec.namespace` moved back to its directory when
/// the overlay spelled the default `namespace: ferrum`.
#[test]
fn overlay_keeps_the_effective_namespace_it_matched_outside_the_default_directory() {
    let temp = tempfile::tempdir().unwrap();
    write_overlay(
        temp.path(),
        "team-beta/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  namespace: ferrum\n  backend_host: overlayed.internal\n",
    );
    let mut proxy = make_proxy("shared");
    if let Resource::Proxy { spec } = &mut proxy {
        spec.namespace = "team-beta".to_string();
    }
    let mut resources = vec![("team-alpha".to_string(), proxy)];
    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);

    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].backend_host, "overlayed.internal");
    assert_eq!(config.proxies[0].namespace, "team-beta");
}

/// The same overlay against a base loaded from `resources/ferrum/` already
/// kept the matched namespace; it must keep doing so.
#[test]
fn overlay_keeps_the_effective_namespace_it_matched_from_the_default_directory() {
    let temp = tempfile::tempdir().unwrap();
    write_overlay(
        temp.path(),
        "team-beta/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  namespace: ferrum\n  backend_host: overlayed.internal\n",
    );
    let mut proxy = make_proxy("shared");
    if let Resource::Proxy { spec } = &mut proxy {
        spec.namespace = "team-beta".to_string();
    }
    let mut resources = vec![("ferrum".to_string(), proxy)];
    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);

    assert_eq!(config.proxies[0].backend_host, "overlayed.internal");
    assert_eq!(config.proxies[0].namespace, "team-beta");
}

/// Issue #800: a Proxy resource and a Proxy overlay may write the retry
/// backoff in the gateway's YAML tag form; it loads as the map. The tag is
/// still refused on any other kind, even an unknown `spec` field kept under
/// `FERRUM_ALLOW_UNKNOWN_FIELDS`.
#[test]
fn retry_backoff_tag_loads_on_proxies_only() {
    use gitforgeops::config::{load_resources_with_options, LoadOptions};

    let backoff = |config: &GatewayConfig| {
        serde_json::to_value(&config.proxies[0].retry.as_ref().unwrap().backoff).unwrap()
    };
    let tree = tempfile::tempdir().unwrap();
    write_overlay(
        tree.path(),
        "team-alpha/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  listen_path: /shared\n  backend_scheme: http\n  \
         backend_host: 127.0.0.1\n  backend_port: 80\n  retry:\n    \
         backoff: !fixed {delay_ms: 250}\n",
    );
    let mut resources = load_resources(tree.path()).unwrap();
    assert_eq!(
        backoff(&assemble_gateway(resources.clone())),
        serde_json::json!({"fixed": {"delay_ms": 250}})
    );

    let overlay = tempfile::tempdir().unwrap();
    write_overlay(
        overlay.path(),
        "team-alpha/proxies/shared.yaml",
        "kind: Proxy\nspec:\n  id: shared\n  retry:\n    backoff: !fixed {delay_ms: 900}\n",
    );
    apply_overlay(&mut resources, overlay.path()).unwrap();
    assert_eq!(
        backoff(&assemble_gateway(resources)),
        serde_json::json!({"fixed": {"delay_ms": 900}})
    );

    let other = tempfile::tempdir().unwrap();
    write_overlay(
        other.path(),
        "team-alpha/plugins/cfg.yaml",
        "kind: PluginConfig\nspec:\n  id: cfg\n  plugin_name: cors\n  scope: global\n  \
         config: {}\n  retry:\n    backoff: !fixed {delay_ms: 1}\n",
    );
    for allow_unknown_fields in [false, true] {
        let error = load_resources_with_options(
            other.path(),
            LoadOptions {
                allow_unknown_fields,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("kind: Proxy"), "{error}");
    }
}

/// An overlay item merges into the first item with its identity, appended
/// items included; an item without an identity is appended unless an equal one
/// is there already.
#[test]
fn overlay_additive_arrays_merge_into_the_first_match_and_into_appended_items() {
    let target = |yaml: &str| -> gitforgeops::config::schema::UpstreamTarget {
        gitforgeops::yaml::from_str(yaml).unwrap()
    };
    let mut upstream = make_upstream("pool");
    if let Resource::Upstream { spec } = &mut upstream {
        spec.targets = vec![
            target("{host: a, port: 1, weight: 1}"),
            target("{host: a, port: 1, weight: 2}"),
            target("{host: a, port: 1, path: /x, weight: 3}"),
            target("{host: b, port: 1, weight: 4}"),
        ];
    }
    let temp = tempfile::tempdir().unwrap();
    write_overlay(
        temp.path(),
        "team-alpha/upstreams/pool.yaml",
        r#"
kind: Upstream
spec:
  id: pool
  targets:
    - {host: a, port: 1, weight: 10}
    - {host: c, port: 1, weight: 11, tags: {first: "1"}}
    - {host: a, port: 1, tags: {again: "1"}}
    - {host: c, port: 1, weight: 12, tags: {second: "2"}}
    - {host: a, port: 1, path: /x, weight: 13}
"#,
    );
    let mut resources = vec![("team-alpha".to_string(), upstream)];
    apply_overlay(&mut resources, temp.path()).unwrap();
    let config = assemble_gateway(resources);
    let targets: Vec<_> = config.upstreams[0]
        .targets
        .iter()
        .map(|target| {
            let tags: Vec<_> = target.tags.keys().cloned().collect();
            (target.host.as_str(), target.weight, tags.join(","))
        })
        .collect();
    assert_eq!(
        targets,
        [
            ("a", 10, "again".to_string()),
            ("a", 2, String::new()),
            ("a", 13, String::new()),
            ("b", 4, String::new()),
            ("c", 12, "first,second".to_string()),
        ]
    );
}

/// Host `::1` port 80 path `443:` and host `::1:80` port 443 share an identity
/// until the merge replaces host and port and keeps the path. The merged item
/// then no longer takes the next patch: a later item with the identity does,
/// or the patch is appended.
#[test]
fn overlay_targets_follow_an_identity_that_a_merge_changes() {
    let patch = "{host: \"::1:80\", port: 443, weight: 5}";
    let first = "{host: \"::1\", port: 80, path: \"443:\", weight: 1}";
    let same = "{host: \"::1:80\", port: 443, weight: 2}";
    let merged = ("::1:80", 443, Some("443:"), 5);
    let patched = ("::1:80", 443, None, 5);
    for (base, patches, expected) in [
        (vec![first], 1, vec![merged]),
        (vec![first], 2, vec![merged, patched]),
        (vec![first], 3, vec![merged, patched]),
        (vec![first, same], 2, vec![merged, patched]),
        (vec![first, first], 3, vec![merged, merged, patched]),
    ] {
        let mut upstream = make_upstream("pool");
        if let Resource::Upstream { spec } = &mut upstream {
            spec.targets = base
                .iter()
                .map(|target| gitforgeops::yaml::from_str(target).unwrap())
                .collect();
        }
        let temp = tempfile::tempdir().unwrap();
        let targets = format!("    - {patch}\n").repeat(patches);
        write_overlay(
            temp.path(),
            "team-alpha/upstreams/pool.yaml",
            &format!("kind: Upstream\nspec:\n  id: pool\n  targets:\n{targets}"),
        );
        let mut resources = vec![("team-alpha".to_string(), upstream)];
        apply_overlay(&mut resources, temp.path()).unwrap();
        let config = assemble_gateway(resources);
        let actual: Vec<_> = config.upstreams[0]
            .targets
            .iter()
            .map(|target| {
                let path = target.path.as_deref();
                (target.host.as_str(), target.port, path, target.weight)
            })
            .collect();
        assert_eq!(actual, expected, "{base:?} patched {patches} times");
    }
}
