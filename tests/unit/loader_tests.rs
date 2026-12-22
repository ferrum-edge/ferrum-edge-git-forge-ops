use std::path::PathBuf;

use gitforgeops::config::schema::{BackendScheme, Resource};
use gitforgeops::config::{assemble, load_resources};
use gitforgeops::error::Error;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/simple-config")
}

#[test]
fn load_simple_config_finds_all_resources() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    assert_eq!(
        resources.len(),
        4,
        "expected 4 resources (proxy, consumer, upstream, plugin)"
    );
}

#[test]
fn load_simple_config_infers_namespace() {
    let resources = load_resources(&fixtures_dir()).unwrap();
    for (ns, _) in &resources {
        assert_eq!(ns, "ferrum");
    }
}

#[test]
fn load_simple_config_parses_all_kinds() {
    let resources = load_resources(&fixtures_dir()).unwrap();

    let proxy_count = resources
        .iter()
        .filter(|(_, r)| matches!(r, Resource::Proxy { .. }))
        .count();
    let consumer_count = resources
        .iter()
        .filter(|(_, r)| matches!(r, Resource::Consumer { .. }))
        .count();
    let upstream_count = resources
        .iter()
        .filter(|(_, r)| matches!(r, Resource::Upstream { .. }))
        .count();
    let plugin_count = resources
        .iter()
        .filter(|(_, r)| matches!(r, Resource::PluginConfig { .. }))
        .count();

    assert_eq!(proxy_count, 1);
    assert_eq!(consumer_count, 1);
    assert_eq!(upstream_count, 1);
    assert_eq!(plugin_count, 1);
}

#[test]
fn load_nonexistent_dir_returns_error() {
    let result = load_resources(&PathBuf::from("/nonexistent/path"));
    assert!(result.is_err());
}

#[test]
fn loader_rejects_a_known_resource_directory_that_is_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let namespace = tmp.path().join("team-alpha");
    std::fs::create_dir_all(&namespace).unwrap();
    let bad_path = namespace.join("proxies");
    std::fs::write(&bad_path, "not a directory").unwrap();

    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("not a directory"), "{error}");
    assert!(error.contains(&bad_path.display().to_string()), "{error}");
}

#[test]
fn loader_rejects_unknown_resource_directories_and_misplaced_yaml() {
    for (relative, reported_relative) in [
        ("team-alpha/proxys/api.yaml", "team-alpha/proxys"),
        ("team-alpha/api.yaml", "team-alpha/api.yaml"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, minimal_proxy("")).unwrap();

        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(
            error.contains(&tmp.path().join(reported_relative).display().to_string()),
            "{error}"
        );
    }
}

#[test]
fn loader_rejects_yaml_outside_a_namespace_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("api.yaml");
    std::fs::write(&path, minimal_proxy("")).unwrap();

    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(error.contains("namespace directory"), "{error}");
}

#[test]
fn loader_rejects_a_resource_kind_in_the_wrong_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write_resource(
        tmp.path(),
        "proxies",
        "alice.yaml",
        "kind: Consumer\nspec:\n  id: alice\n  username: alice\n",
    );

    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(error.contains("Consumer"), "{error}");
    assert!(error.contains("proxies"), "{error}");
}

#[cfg(unix)]
#[test]
fn loader_rejects_a_symlinked_resource_root() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = tmp.path().join("resources");
    symlink(&real, &link).unwrap();

    let error = load_resources(&link).unwrap_err().to_string();
    assert!(error.contains("symbolic links"), "{error}");
    assert!(error.contains(&link.display().to_string()), "{error}");
}

#[test]
fn load_skips_underscore_prefixed_files() {
    // A copy of the `_example.yaml` files the template ships under
    // `resources/`. The live `resources/` tree is customer-owned, so a
    // downstream copy that declares real resources must not break this test.
    let example_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shipped-examples");
    let resources = load_resources(&example_dir).unwrap();
    assert!(
        resources.is_empty(),
        "files starting with _ should be skipped"
    );

    // The shipped examples are commented out, so also prove the skip holds
    // for an underscore-prefixed file that declares a valid resource.
    let tmp = tempfile::tempdir().unwrap();
    write_resource(tmp.path(), "proxies", "_disabled.yaml", &minimal_proxy(""));
    let resources = load_resources(tmp.path()).unwrap();
    assert!(
        resources.is_empty(),
        "files starting with _ should be skipped even when they declare a resource"
    );
}

#[test]
fn loader_rejects_unsupported_files_in_resource_trees() {
    for name in ["api.YAML", "api.yam", "api.yaml.bak", "notes.txt"] {
        let tmp = tempfile::tempdir().unwrap();
        let path = write_resource(tmp.path(), "proxies", name, &minimal_proxy(""));
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains("unsupported file"), "{name}: {error}");
        assert!(
            error.contains(&path.display().to_string()),
            "{name}: {error}"
        );
        assert!(error.contains("lowercase .yaml or .yml"), "{name}: {error}");
    }
}

#[test]
fn loader_allows_explicit_documentation_and_disabled_files() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = tmp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("README.md"), "resource documentation").unwrap();
    std::fs::write(directory.join(".gitkeep"), "").unwrap();
    std::fs::write(directory.join("_api.yaml.bak"), "intentionally disabled").unwrap();
    std::fs::write(directory.join("api.yaml"), minimal_proxy("")).unwrap();

    let resources = load_resources(tmp.path()).unwrap();
    assert_eq!(resources.len(), 1);
}

/// `mesh/` is walked alongside the four gateway directories. It is listed last
/// so mesh support cannot reorder — or drop — any existing kind.
#[test]
fn load_walks_the_mesh_subdirectory_alongside_gateway_kinds() {
    let tmp = tempfile::tempdir().unwrap();
    let ns = tmp.path().join("ferrum");
    for (subdir, file, body) in [
        (
            "proxies",
            "api.yaml",
            "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n  backend_scheme: http\n  backend_host: h\n  backend_port: 80\n",
        ),
        (
            "consumers",
            "alice.yaml",
            "kind: Consumer\nspec:\n  id: alice\n  username: alice\n",
        ),
        (
            "upstreams",
            "pool.yaml",
            "kind: Upstream\nspec:\n  id: pool\n  targets:\n    - host: h\n      port: 80\n",
        ),
        (
            "plugins",
            "rl.yaml",
            "kind: PluginConfig\nspec:\n  id: rl\n  plugin_name: rate_limiting\n  scope: global\n",
        ),
        ("mesh", "core.yaml", "kind: MeshConfig\nspec: {}\n"),
    ] {
        std::fs::create_dir_all(ns.join(subdir)).unwrap();
        std::fs::write(ns.join(subdir).join(file), body).unwrap();
    }

    let resources = load_resources(tmp.path()).unwrap();

    assert_eq!(resources.len(), 5);
    assert_eq!(
        resources
            .iter()
            .filter(|(_, r)| matches!(r, Resource::MeshConfig { .. }))
            .count(),
        1
    );
    for (namespace, _) in &resources {
        assert_eq!(namespace, "ferrum");
    }
}

fn write_resource(root: &std::path::Path, subdir: &str, name: &str, body: &str) -> PathBuf {
    let directory = root.join("team-alpha").join(subdir);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    std::fs::write(&path, body).unwrap();
    path
}

fn minimal_proxy(extra: &str) -> String {
    format!(
        "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n  backend_scheme: http\n  backend_host: h\n  backend_port: 80\n{extra}"
    )
}

#[test]
fn loader_rejects_unknown_wrapper_and_resource_fields_with_file_and_path() {
    for (extra, expected) in [
        ("metadata: {}\n", ".metadata"),
        ("spec:\n  plguins: []\n", ".spec.plguins"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let body = if extra.starts_with("metadata") {
            format!("{}{}", minimal_proxy(""), extra)
        } else {
            // Inject the typo into the existing spec rather than creating a
            // second YAML `spec` key.
            minimal_proxy("  plguins: []\n")
        };
        let path = write_resource(tmp.path(), "proxies", "api.yaml", &body);
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains(&path.display().to_string()), "{error}");
        assert!(error.contains(expected), "expected {expected}: {error}");
    }
}

#[test]
fn loader_rejects_unknown_or_null_kinds_and_null_required_fields() {
    let proxy = minimal_proxy("");
    for (body, expected) in [
        (
            proxy.replacen("kind: Proxy", "kind: FutureService", 1),
            "unknown resource kind",
        ),
        (
            proxy.replacen("kind: Proxy", "kind: null", 1),
            "missing 'kind'",
        ),
        (
            "kind: Proxy\nspec: null\n".to_string(),
            "invalid resource spec",
        ),
        (
            proxy.replacen("id: api", "id: null", 1),
            "invalid resource spec",
        ),
        (
            proxy.replacen("backend_port: 80", "backend_port: null", 1),
            "invalid resource spec",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), "proxies", "api.yaml", &body);
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains(expected), "expected {expected}: {error}");
    }
}

#[test]
fn loader_rejects_unknown_keys_even_when_their_value_is_null() {
    // A null value must not make an unknown key look absent.
    for (body, expected) in [
        (
            format!("{}future_wrapper: null\n", minimal_proxy("")),
            ".future_wrapper",
        ),
        (
            minimal_proxy("  future_spec_field: null\n"),
            ".spec.future_spec_field",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), "proxies", "api.yaml", &body);
        match load_resources(tmp.path()).unwrap_err() {
            Error::UnknownFields { fields, .. } => assert_eq!(fields, expected),
            other => panic!("expected an unknown-field refusal for {expected}: {other}"),
        }
    }
}

#[test]
fn loader_rejects_null_required_plugin_and_upstream_target_fields() {
    let plugin = "kind: PluginConfig\nspec:\n  id: cid\n  plugin_name: cid\n  scope: global\n";
    let upstream = "kind: Upstream\nspec:\n  id: up\n  targets:\n    - host: h\n      port: 80\n";
    for (subdir, body) in [("plugins", plugin), ("upstreams", upstream)] {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), subdir, "resource.yaml", body);
        load_resources(tmp.path()).expect("the unmodified control loads");
    }
    for (subdir, control, from, to) in [
        ("plugins", plugin, "plugin_name: cid", "plugin_name: null"),
        ("plugins", plugin, "scope: global", "scope: null"),
        ("upstreams", upstream, "host: h", "host: null"),
    ] {
        let body = control.replacen(from, to, 1);
        assert_ne!(body, control);
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), subdir, "resource.yaml", &body);
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains("invalid resource spec"), "{body}: {error}");
    }
}

#[test]
fn loader_treats_null_optional_fields_as_absent() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "proxies",
        "api.yaml",
        "kind: Proxy\nspec:\n  id: api\n  name: null\n  listen_path: /api\n  backend_scheme: null\n  backend_host: h\n  backend_port: 80\n  backend_path: null\n  circuit_breaker: null\n",
    );
    write_resource(
        tmp.path(),
        "upstreams",
        "pool.yaml",
        "kind: Upstream\nspec:\n  id: pool\n  targets:\n    - host: h\n      port: 80\n      path: null\n  health_checks:\n    passive: null\n",
    );
    let assembled = assemble(load_resources(tmp.path()).unwrap()).unwrap();
    let proxy = &assembled.gateway.proxies[0];
    assert!(proxy.name.is_none());
    // An omitted scheme assembles to https on a non-stream proxy, as Edge
    // stores it.
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Https));
    assert!(proxy.backend_path.is_none());
    assert!(proxy.circuit_breaker.is_none());
    let upstream = &assembled.gateway.upstreams[0];
    assert!(upstream.targets[0].path.is_none());
    let health_checks = upstream.health_checks.as_ref().unwrap();
    assert!(health_checks.passive.is_none());
}

#[test]
fn loader_rejects_unknown_nested_fields_in_health_checks_and_plugin_associations() {
    let cases = [
        (
            "upstreams",
            "pool.yaml",
            "kind: Upstream\nspec:\n  id: pool\n  targets:\n    - host: h\n      port: 80\n  health_checks:\n    active:\n      timeot_ms: 50\n",
            "health_checks.active.timeot_ms",
        ),
        (
            "proxies",
            "api.yaml",
            "kind: Proxy\nspec:\n  id: api\n  backend_host: h\n  backend_port: 80\n  plugins:\n    - plugin_config_id: auth\n      priorty: 10\n",
            "plugins[0].priorty",
        ),
    ];

    for (subdir, name, body, expected) in cases {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), subdir, name, body);
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains(expected), "expected {expected}: {error}");
    }
}

#[test]
fn loader_rejects_unknown_mesh_collection_but_preserves_free_form_mesh_items() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "mesh",
        "core.yaml",
        "kind: MeshConfig\nspec:\n  worklaods: []\n",
    );
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains(".spec.worklaods"), "{error}");

    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "mesh",
        "core.yaml",
        "kind: MeshConfig\nspec:\n  workloads:\n    - totally_future_field: preserved\n",
    );
    let resources = load_resources(tmp.path()).expect("mesh item shapes are intentionally opaque");
    let Resource::MeshConfig { spec, .. } = &resources[0].1 else {
        panic!("expected mesh")
    };
    assert_eq!(spec.workloads[0]["totally_future_field"], "preserved");
}

#[test]
fn arbitrary_plugin_config_keys_remain_supported() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "plugins",
        "custom.yaml",
        "kind: PluginConfig\nspec:\n  id: custom\n  plugin_name: custom-plugin\n  scope: global\n  config:\n    vendor_future_key:\n      nested: true\n",
    );
    let resources = load_resources(tmp.path()).expect("plugin config is intentionally free-form");
    let Resource::PluginConfig { spec } = &resources[0].1 else {
        panic!("expected plugin config")
    };
    assert_eq!(spec.config["vendor_future_key"]["nested"], true);
}

#[test]
fn loader_orders_resource_paths_lexically() {
    let tmp = tempfile::tempdir().unwrap();
    for id in ["z-last", "a-first", "m-middle"] {
        write_resource(
            tmp.path(),
            "proxies",
            &format!("{id}.yaml"),
            &format!("kind: Proxy\nspec:\n  id: {id}\n  backend_host: h\n  backend_port: 80\n"),
        );
    }
    let resources = load_resources(tmp.path()).unwrap();
    let ids = resources
        .iter()
        .map(|(_, resource)| match resource {
            Resource::Proxy { spec } => spec.id.as_str(),
            _ => "unexpected",
        })
        .collect::<Vec<_>>();
    assert_eq!(ids, vec!["a-first", "m-middle", "z-last"]);
}

#[cfg(unix)]
#[test]
fn loader_rejects_symlinked_files_without_reading_the_target() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside.yaml");
    std::fs::write(&outside, minimal_proxy("")).unwrap();
    let directory = tmp.path().join("resources/team-alpha/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    let link = directory.join("escape.yaml");
    symlink(&outside, &link).unwrap();

    let error = load_resources(&tmp.path().join("resources"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic links"), "{error}");
    assert!(error.contains(&link.display().to_string()), "{error}");
}

/// OS and file-browser droppings are skipped silently. Finder re-creates
/// `.DS_Store` the moment a folder is opened, so failing on it would let a
/// desktop file manager break a validate-and-apply pipeline, with nothing the
/// author could commit to fix it.
#[test]
fn loader_silently_skips_os_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = tmp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    for artifact in [".DS_Store", "Thumbs.db", "desktop.ini"] {
        std::fs::write(directory.join(artifact), "binary junk").unwrap();
    }
    // ...including at the namespace and tree levels, where a file manager is
    // just as likely to leave one.
    std::fs::write(tmp.path().join("team-alpha/.DS_Store"), "junk").unwrap();
    std::fs::write(tmp.path().join(".DS_Store"), "junk").unwrap();
    std::fs::write(directory.join("api.yaml"), minimal_proxy("")).unwrap();

    let resources = load_resources(tmp.path()).unwrap();
    assert_eq!(resources.len(), 1, "{resources:#?}");
}

/// The skip list is exhaustive by name, not by shape: anything that could be a
/// resource document stays fatal, because a file that looks like configuration
/// and is silently not loaded is how a typo becomes a prune.
#[test]
fn loader_still_rejects_config_shaped_files_next_to_os_artifacts() {
    for name in [
        "ds_store.yaml.bak",
        "thumbs.db",
        "Desktop.ini",
        "settings.json",
        "settings.toml",
        "Makefile",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), "proxies", name, "not configuration");
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains("unsupported file"), "{name}: {error}");
    }

    // Matching is by exact file name: `.DS_Store.yaml` is a lowercase `.yaml`
    // document and is loaded like any other, not skipped by association.
    let tmp = tempfile::tempdir().unwrap();
    write_resource(tmp.path(), "proxies", ".DS_Store.yaml", "not configuration");
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("must contain a YAML object"), "{error}");
}

/// A node-flood document must be refused by the shape bound, with the file
/// named, while it is composed: each alias is charged for the nodes it would
/// copy before the copy is made (issue #561).
#[test]
fn loader_rejects_yaml_past_the_node_bound() {
    let tmp = tempfile::tempdir().unwrap();
    // Anchor expansion: ~1,001,000 parsed nodes from a few KiB of input,
    // far under the tree-read byte cap.
    let base = "x,".repeat(1_000);
    let copies = "*b,".repeat(1_001);
    let body = format!(
        "kind: PluginConfig\nspec:\n  id: p\n  plugin_name: key_auth\n  scope: global\n  config: {{base: &b [{base}], copies: [{copies}]}}\n"
    );
    write_resource(tmp.path(), "plugins", "flood.yaml", &body);
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("expands past the accepted shape"), "{error}");
    assert!(error.contains("flood.yaml"), "{error}");
}

/// Non-string YAML keys would be silently stringified on the way to the JSON
/// value every document becomes, quietly rewriting exactly the sections
/// gitforgeops promises to carry verbatim.
#[test]
fn loader_rejects_non_string_mapping_keys_and_names_the_mapping() {
    let cases = [
        (
            "plugins",
            "kind: PluginConfig\nspec:\n  id: p\n  plugin_name: key_auth\n  scope: global\n  config:\n    status_codes:\n      404: not found\n",
            "`.spec.config.status_codes`",
            "number `404`",
        ),
        (
            "mesh",
            "kind: MeshConfig\nspec:\n  workloads:\n    - labels:\n        true: yes-please\n",
            "`.spec.workloads[0].labels`",
            "boolean `true`",
        ),
        (
            "proxies",
            "kind: Proxy\nspec:\n  id: api\n  backend_host: h\n  backend_port: 80\n  ? [a, b]\n  : value\n",
            "`.spec`",
            "a sequence",
        ),
    ];

    for (subdir, body, location, description) in cases {
        let tmp = tempfile::tempdir().unwrap();
        write_resource(tmp.path(), subdir, "doc.yaml", body);
        let error = load_resources(tmp.path()).unwrap_err().to_string();
        assert!(error.contains("non-string mapping key"), "{error}");
        assert!(error.contains(location), "expected {location}: {error}");
        assert!(
            error.contains(description),
            "expected {description}: {error}"
        );
    }
}

/// YAML merge keys are not supported: `<<` is an ordinary string key, as it is
/// for the gateway's parser, so it surfaces as an unknown field rather than
/// silently doing nothing.
#[test]
fn loader_rejects_yaml_merge_keys_as_an_unknown_field() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "proxies",
        "api.yaml",
        "kind: Proxy\nspec:\n  id: api\n  backend_host: h\n  circuit_breaker: &defaults\n    failure_threshold: 5\n  <<: *defaults\n",
    );
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("unknown configuration field"), "{error}");
    assert!(error.contains(".spec.<<"), "{error}");
}

/// An Upstream document whose passive health check also sets `fields`.
fn upstream_with_passive_fields(fields: &str) -> String {
    format!(
        "kind: Upstream\nspec:\n  id: pool\n  targets:\n    - host: h\n      port: 80\n  \
         health_checks:\n    passive:\n      unhealthy_threshold: 3\n{fields}"
    )
}

/// Ferrum Edge 1.0.0 and later refuse the passive-health
/// `gateway_error_codes` field (accepted through v0.9.21 and never applied).
/// GitForgeOps does not model it, so the strict loader refuses a document that
/// still sets it, naming it, instead of rendering a configuration the gateway
/// would refuse.
#[test]
fn loader_refuses_the_removed_passive_health_field() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "upstreams",
        "pool.yaml",
        &upstream_with_passive_fields("      gateway_error_codes: [502, 504]\n"),
    );
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("unknown configuration field"), "{error}");
    assert!(
        error.contains(".spec.health_checks.passive.gateway_error_codes"),
        "{error}"
    );
}

/// The passive-health fields Ferrum Edge 1.2.0 adds load under strict mode.
/// `split_external_local_origin_errors` was refused before, because Edge 1.0.x
/// and 1.1.x refuse it.
#[test]
fn loader_accepts_the_edge_1_2_passive_health_fields() {
    let tmp = tempfile::tempdir().unwrap();
    write_resource(
        tmp.path(),
        "upstreams",
        "pool.yaml",
        &upstream_with_passive_fields(
            "      min_health_percent: 30\n      consecutive_gateway_errors: 5\n      \
             consecutive_local_origin_failures: 7\n      \
             split_external_local_origin_errors: true\n",
        ),
    );
    let resources = load_resources(tmp.path()).unwrap();
    let Resource::Upstream { spec } = &resources[0].1 else {
        panic!("expected Upstream");
    };
    let passive = spec
        .health_checks
        .as_ref()
        .and_then(|checks| checks.passive.as_ref())
        .expect("passive health check");
    assert_eq!(passive.min_health_percent, Some(30));
    assert_eq!(passive.consecutive_gateway_errors, Some(5));
    assert_eq!(passive.consecutive_local_origin_failures, Some(7));
    assert!(passive.split_external_local_origin_errors);
}

/// Pads `body` with a trailing YAML comment so the file is exactly `len` bytes.
fn padded_yaml(body: &str, len: usize) -> String {
    let padding = len - body.len() - 2;
    format!("{body}#{}\n", "x".repeat(padding))
}

/// #546: a resource file larger than the 1 MiB repository-file cap is refused
/// with a size error before it is buffered or parsed; one at the cap loads.
#[test]
fn loader_refuses_a_resource_file_over_the_size_cap() {
    use gitforgeops::config::MAX_REPO_CONFIG_FILE_BYTES;
    let cap = MAX_REPO_CONFIG_FILE_BYTES as usize;

    let tmp = tempfile::tempdir().unwrap();
    let directory = tmp.path().join("team-alpha/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("api.yaml");
    std::fs::write(&file, padded_yaml(&minimal_proxy(""), cap)).unwrap();
    assert_eq!(load_resources(tmp.path()).unwrap().len(), 1);

    std::fs::write(&file, padded_yaml(&minimal_proxy(""), cap + 1)).unwrap();
    let error = load_resources(tmp.path()).unwrap_err().to_string();
    assert!(error.contains("byte limit"), "{error}");
    assert!(error.contains(&file.display().to_string()), "{error}");
}

/// Run `gitforgeops export` on a repo whose only resource is
/// `resources/team-a/proxies/api.yaml` with `namespace_line` in its spec, and
/// return the exported namespace and stderr. A clean environment, like the
/// suite's other binary spawns.
fn export_team_a_proxy(namespace_line: &str) -> (String, String) {
    let repo = tempfile::tempdir().unwrap();
    let directory = repo.path().join("resources/team-a/proxies");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("api.yaml"),
        format!(
            "kind: Proxy\nspec:\n  id: api\n{namespace_line}  listen_path: /api\n  backend_scheme: http\n  backend_host: h\n  backend_port: 80\n"
        ),
    )
    .unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
    command.env_clear();
    for name in ["PATH", "HOME", "TMPDIR", "LLVM_PROFILE_FILE"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let output = command
        .arg("export")
        .current_dir(repo.path())
        .env("FERRUM_GATEWAY_MODE", "file")
        .output()
        .expect("run gitforgeops export");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "export failed: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.contains("Warning"),
        "stdout must stay YAML: {stdout}"
    );
    let document: serde_json::Value = gitforgeops::yaml::from_str(&stdout).unwrap();
    let namespace = document["proxies"][0]["namespace"]
        .as_str()
        .expect("exported proxy namespace")
        .to_string();
    (namespace, stderr)
}

// #844: placement is unchanged (an explicit `ferrum` is re-homed to the
// directory, any other explicit value wins), but a mismatch now warns and says
// which namespace wins.
#[test]
fn an_explicit_ferrum_namespace_under_another_directory_warns_that_the_directory_wins() {
    let (namespace, stderr) = export_team_a_proxy("  namespace: ferrum\n");
    assert_eq!(namespace, "team-a");
    assert!(
        stderr.contains("Warning:")
            && stderr.contains("api.yaml")
            && stderr.contains("the directory wins")
            && stderr.contains("deployed to namespace 'team-a'"),
        "{stderr}"
    );
}

#[test]
fn an_explicit_other_namespace_warns_that_the_explicit_value_wins() {
    let (namespace, stderr) = export_team_a_proxy("  namespace: team-b\n");
    assert_eq!(namespace, "team-b");
    assert!(
        stderr.contains("Warning:")
            && stderr.contains("the explicit namespace wins")
            && stderr.contains("deployed to namespace 'team-b'"),
        "{stderr}"
    );
}

#[test]
fn a_matching_or_omitted_namespace_does_not_warn() {
    for line in ["  namespace: team-a\n", ""] {
        let (namespace, stderr) = export_team_a_proxy(line);
        assert_eq!(namespace, "team-a");
        assert!(!stderr.contains("namespace"), "{line:?}: {stderr}");
    }
}

#[test]
fn namespace_mismatch_warning_matches_the_assembler() {
    use gitforgeops::config::loader::namespace_mismatch_warning;
    assert_eq!(namespace_mismatch_warning("team-a", "team-a"), None);
    assert_eq!(namespace_mismatch_warning("ferrum", "ferrum"), None);
    let rehomed = namespace_mismatch_warning("team-a", "ferrum").unwrap();
    assert!(rehomed.contains("the directory wins"), "{rehomed}");
    let overridden = namespace_mismatch_warning("team-a", "team-b").unwrap();
    assert!(
        overridden.contains("the explicit namespace wins"),
        "{overridden}"
    );
    // A non-ferrum value under resources/ferrum/ also wins over the directory.
    let from_default = namespace_mismatch_warning("ferrum", "team-b").unwrap();
    assert!(
        from_default.contains("deployed to namespace 'team-b'"),
        "{from_default}"
    );
}
