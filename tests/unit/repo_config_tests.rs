use gitforgeops::config::repo_config::{OwnershipMode, RepoConfig};
use gitforgeops::config::ApplyStrategy;
use std::io::Write;
use tempfile::NamedTempFile;

fn write_repo_config(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

#[test]
fn repo_config_defaults_to_shared_ownership() {
    let yaml = r#"
version: 1
environments:
  staging:
    overlay: staging
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let env = config.environment("staging").unwrap();
    assert_eq!(env.ownership.mode, OwnershipMode::Shared);
    assert!(env.ownership.drift_report);
}

#[test]
fn repo_config_rejects_exclusive_without_namespaces() {
    let yaml = r#"
environments:
  staging:
    overlay: staging
    ownership:
      mode: exclusive
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(err.to_string().contains("ownership.namespaces"));
}

#[test]
fn repo_config_rejects_full_replace_with_shared() {
    let yaml = r#"
environments:
  staging:
    overlay: staging
    apply_strategy: full_replace
    ownership:
      mode: shared
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(err.to_string().contains("full_replace"));
}

#[test]
fn repo_config_accepts_exclusive_with_namespaces() {
    let yaml = r#"
environments:
  production:
    overlay: production
    apply_strategy: full_replace
    ownership:
      mode: exclusive
      namespaces: [ferrum, platform]
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let env = config.environment("production").unwrap();
    assert_eq!(env.ownership.mode, OwnershipMode::Exclusive);
    assert_eq!(
        env.ownership.namespaces.as_deref().unwrap(),
        &["ferrum".to_string(), "platform".to_string()]
    );
    assert_eq!(env.apply_strategy, ApplyStrategy::FullReplace);
}

#[test]
fn repo_config_returns_none_when_missing() {
    let path = std::path::Path::new("/nonexistent/path/should/not/exist.yaml");
    assert!(RepoConfig::load_from_path(path).unwrap().is_none());
}

#[test]
fn repo_config_enumerates_environments_sorted() {
    let yaml = r#"
environments:
  zebra:
    overlay: z
  alpha:
    overlay: a
  mu:
    overlay: m
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    assert_eq!(config.environment_names(), vec!["alpha", "mu", "zebra"]);
}

#[test]
fn repo_config_emits_live_review_namespace_scopes() {
    let yaml = r#"
environments:
  all-shared:
    ownership:
      mode: shared
  filtered:
    namespace_filter: team-a
    live_review: false
    ownership:
      mode: shared
  production:
    ownership:
      mode: exclusive
      namespaces: [team-b, team-a, team-b]
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();

    let scopes = config.environment_scopes();

    assert_eq!(scopes[0].environment, "all-shared");
    assert!(scopes[0].live_review);
    assert_eq!(scopes[0].namespaces, None);
    assert!(!scopes[1].live_review);
    assert_eq!(
        scopes[1].namespaces.as_deref(),
        Some(&["team-a".to_string()][..])
    );
    assert_eq!(
        scopes[2].namespaces.as_deref(),
        Some(&["team-a".to_string(), "team-b".to_string()][..])
    );
}

#[test]
fn monitoring_defaults_to_the_approval_gated_deployment_environment() {
    // Opting out is the default, and opting out must leave the scheduled drift
    // check bound to the deployment environment exactly as it is today — no
    // reviewer-free environment appears because a config file did not mention
    // monitoring.
    let yaml = r#"
environments:
  production:
    ownership:
      mode: shared
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let scopes = config.environment_scopes();

    assert_eq!(scopes[0].monitoring_environment, "production");
    assert!(!scopes[0].unattended_monitoring);
}

#[test]
fn unattended_monitoring_derives_the_monitor_environment() {
    let yaml = r#"
environments:
  production:
    monitoring:
      unattended: true
    ownership:
      mode: shared
  sandbox:
    monitoring:
      unattended: false
    ownership:
      mode: shared
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let scopes = config.environment_scopes();

    let production = scopes
        .iter()
        .find(|scope| scope.environment == "production")
        .expect("production scope");
    assert_eq!(production.monitoring_environment, "production-monitor");
    assert!(production.unattended_monitoring);

    let sandbox = scopes
        .iter()
        .find(|scope| scope.environment == "sandbox")
        .expect("sandbox scope");
    assert_eq!(sandbox.monitoring_environment, "sandbox");
    assert!(!sandbox.unattended_monitoring);
}

#[test]
fn a_deployment_environment_may_not_claim_the_monitoring_suffix() {
    // `audit_settings.py` waives the required-reviewer rule for exactly the
    // `-monitor` suffix, and GitHub resolves Environment names
    // case-insensitively. Any letter case of `-monitor` would bind the
    // reviewer-free monitor Environment as a gateway *write* target.
    for name in [
        "production-monitor",
        "production-MONITOR",
        "staging-Monitor",
        "staging-MoNiToR",
    ] {
        let yaml = format!("environments:\n  {name}:\n    ownership:\n      mode: shared\n");
        let file = write_repo_config(&yaml);
        let error = RepoConfig::load_from_path(file.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains(name), "{error}");
        assert!(error.contains("reserved"), "{error}");
        assert!(error.contains("monitoring.unattended"), "{error}");
    }
}

#[test]
fn a_deployment_environment_may_not_duplicate_another_in_different_case() {
    // GitHub Actions resolves Environment names case-insensitively, so
    // `staging` and `Staging` would collide on the same GitHub Environment.
    let yaml = r#"
environments:
  staging:
    ownership:
      mode: shared
  Staging:
    ownership:
      mode: shared
"#;
    let file = write_repo_config(yaml);
    let error = RepoConfig::load_from_path(file.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("staging"), "{error}");
    assert!(error.contains("Staging"), "{error}");
    assert!(error.contains("case-insensitively"), "{error}");
}

#[test]
fn a_deployment_environment_may_not_take_the_release_name() {
    // The `release` GitHub Environment holds the registry push credentials and
    // the settings audit waives its required reviewer where publishing is
    // enabled. GitHub compares environment names case-insensitively, so every
    // spelling is refused.
    for name in ["release", "Release", "RELEASE"] {
        let yaml = format!("environments:\n  {name}:\n    ownership:\n      mode: shared\n");
        let file = write_repo_config(&yaml);
        let error = RepoConfig::load_from_path(file.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("environment '{name}'")), "{error}");
        assert!(error.contains("reserved"), "{error}");
    }
    // A name that only contains it is an ordinary deployment environment.
    let yaml = "environments:\n  pre-release:\n    ownership:\n      mode: shared\n";
    let file = write_repo_config(yaml);
    assert!(RepoConfig::load_from_path(file.path()).unwrap().is_some());
}

#[test]
fn a_deployment_environment_may_not_take_the_settings_audit_name() {
    // The settings audit waives the required-reviewer and prevent-self-review
    // rules for the `settings-audit` GitHub Environment, which deploys nothing.
    // A deployment environment of that name would apply to its gateway with no
    // reviewer. GitHub compares environment names case-insensitively, so every
    // spelling is refused.
    for name in ["settings-audit", "Settings-Audit", "SETTINGS-AUDIT"] {
        let yaml = format!("environments:\n  {name}:\n    ownership:\n      mode: shared\n");
        let file = write_repo_config(&yaml);
        let error = RepoConfig::load_from_path(file.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("environment '{name}'")), "{error}");
        assert!(error.contains("reserved"), "{error}");
    }
    // A name that only contains it is an ordinary deployment environment.
    let yaml = "environments:\n  settings-audit-lab:\n    ownership:\n      mode: shared\n";
    let file = write_repo_config(yaml);
    assert!(RepoConfig::load_from_path(file.path()).unwrap().is_some());
}

#[test]
fn repo_config_rejects_prune_threshold_above_100() {
    // delete_pct in cmd_apply is 0..=100. A YAML value > 100 would make the
    // guard `delete_pct > threshold` never fire — mass deletions would
    // slip through. Reject at load time.
    let yaml = r#"
environments:
  staging:
    overlay: staging
    ownership:
      mode: shared
      large_prune_threshold_percent: 250
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(
        err.to_string()
            .contains("large_prune_threshold_percent=250"),
        "expected out-of-range rejection, got: {err}"
    );
    assert!(err.to_string().contains("0..=100"));
}

#[test]
fn repo_config_accepts_prune_threshold_at_boundary() {
    // 0 (prune-guard always fires on any delete) and 100 (guard never fires,
    // equivalent to --allow-large-prune) are both valid.
    for n in [0, 1, 50, 100] {
        let yaml = format!(
            "environments:\n  staging:\n    overlay: staging\n    ownership:\n      mode: shared\n      large_prune_threshold_percent: {n}\n"
        );
        let file = write_repo_config(&yaml);
        assert!(
            RepoConfig::load_from_path(file.path()).is_ok(),
            "expected {n} to be accepted"
        );
    }
}

#[test]
fn repo_config_drift_alert_defaults_flag_managed_changes_only() {
    // Default drift_alert_on should alert on managed modifications/deletions
    // but NOT on unmanaged additions (admin-GUI-added resources are expected
    // in shared mode and shouldn't spam the drift check).
    let yaml = r#"
environments:
  staging:
    overlay: staging
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let alert = &config
        .environment("staging")
        .unwrap()
        .ownership
        .drift_alert_on;
    assert!(alert.managed_modified);
    assert!(alert.managed_deleted);
    assert!(!alert.unmanaged_added);
}

#[test]
fn repo_config_drift_alert_defaults_survive_an_ownership_block_that_omits_them() {
    // Regression: `DriftAlertOn` used to derive `Default` (all false) while
    // its serde field defaults said true/true/false. An `ownership:` block
    // that omitted `drift_alert_on:` took the derived path and silently
    // muted the managed-modified and managed-deleted alerts that the
    // no-`ownership:` case above still raised, so the nightly drift check
    // failed open for every environment that configured ownership at all.
    // `serde_default_tests.rs` pins the absent-block / empty-block /
    // `Default` agreement itself for every config type.
    let yaml = r#"
environments:
  staging:
    overlay: staging
    ownership:
      mode: shared
"#;
    let file = write_repo_config(yaml);
    let config = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let alert = &config
        .environment("staging")
        .unwrap()
        .ownership
        .drift_alert_on;
    assert!(alert.managed_modified);
    assert!(alert.managed_deleted);
    assert!(!alert.unmanaged_added);
}

#[test]
fn env_name_allowlist_rejects_shell_metacharacters() {
    use gitforgeops::config::resolved::validate_env_name_is_safe_path_component;
    for bad in [
        "",
        "..",
        ".",
        "foo bar",      // whitespace
        "foo/bar",      // separator
        "foo\\bar",     // separator
        "foo;rm -rf /", // shell metachar
        "foo`evil`",    // backtick
        "foo$x",        // dollar
        "foo\"bar",     // quote
        "foo\0bar",     // null
        "foo'bar",      // apostrophe
        "foo|bar",      // pipe
        "foo&bar",      // ampersand
    ] {
        assert!(
            validate_env_name_is_safe_path_component(bad).is_err(),
            "expected {bad:?} to be rejected by strict allowlist"
        );
    }
    for good in ["staging", "prod", "env-1", "team_alpha", "a", "A1_b-2"] {
        assert!(
            validate_env_name_is_safe_path_component(good).is_ok(),
            "expected {good:?} to pass strict allowlist"
        );
    }
}

#[test]
fn env_names_share_one_grammar_with_bootstrap_and_workflow_guards() {
    // `bootstrap_repo_settings.py` and every workflow guard enforce
    // `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`; the CLI must make the same call.
    use gitforgeops::config::resolved::validate_env_name_is_safe_path_component;
    let longest = "a".repeat(64);
    let too_long = "a".repeat(65);
    for bad in ["_staging", "-staging", "prod.eu", too_long.as_str()] {
        assert!(
            validate_env_name_is_safe_path_component(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
    for good in ["0prod", "staging_", "eu-1", longest.as_str()] {
        assert!(
            validate_env_name_is_safe_path_component(good).is_ok(),
            "expected {good:?} to be accepted"
        );
    }
    let file = write_repo_config("environments:\n  _staging:\n    overlay: staging\n");
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(err.to_string().contains("must start with"), "{err}");
}

#[test]
fn repo_config_rejects_env_name_with_shell_metacharacters() {
    // Full path: YAML loader + validator rejects a weaponized env name at
    // load time, so `envs --format json` can never emit a name that could
    // inject into a workflow shell command.
    let yaml = r#"
environments:
  "foo;rm -rf /":
    overlay: staging
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(
        err.to_string().contains("disallowed characters"),
        "expected strict-allowlist rejection, got: {err}"
    );
}

#[test]
fn resolved_env_rejects_unsafe_environment_names() {
    // Environment names flow into `.state/<name>.json`. A name with path
    // separators or traversal segments would escape .state/ and could let
    // `state.save()` overwrite arbitrary repo files. Reject at validation
    // time so no command path uses an unsafe name.
    use gitforgeops::config::repo_config::{OwnershipConfig, OwnershipMode};
    use gitforgeops::config::resolved::{validate_env_name_is_safe_path_component, ResolvedEnv};
    use gitforgeops::config::ApplyStrategy;

    // Direct helper test: the unsafe cases.
    for bad in ["..", ".", "", "foo/bar", "foo\\bar", "foo\0bar"] {
        assert!(
            validate_env_name_is_safe_path_component(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
    // Normal names pass.
    for good in ["staging", "production", "env-with-dashes", "env_with_under"] {
        assert!(
            validate_env_name_is_safe_path_component(good).is_ok(),
            "expected {good:?} to be accepted"
        );
    }

    // End-to-end: ResolvedEnv::validate catches unsafe names.
    let r = ResolvedEnv {
        name: "../oops".to_string(),
        overlay: None,
        namespace_filter: None,
        namespace_filter_is_environment_scope: false,
        apply_strategy: ApplyStrategy::Incremental,
        ownership: OwnershipConfig {
            mode: OwnershipMode::Shared,
            ..OwnershipConfig::default()
        },
    };
    let err = r.validate().unwrap_err();
    assert!(err.to_string().contains("../oops"));
}

#[test]
fn synthetic_default_honors_explicit_env_over_ferrum_env_var() {
    // Regression guard: with no repo config, resolve_env went through
    // synthetic_default which looked only at env_config.env_name
    // (FERRUM_ENV) and ignored the explicit `--env` selection that had
    // already been computed by resolve_env's `selected`. A call like
    // `gitforgeops --env prod apply` with FERRUM_ENV=default unset would
    // still resolve to "default" and write state to .state/default.json.
    use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
    use gitforgeops::config::resolve_env;

    fn base_env() -> EnvConfig {
        EnvConfig {
            gateway_url: None,
            verify_base_url: None,
            verify_probe_consumers: None,
            verify_probe_consumers_bound: false,
            admin_jwt_secret: None,
            admin_jwt_viewer_secret: None,
            admin_jwt_issuer: "ferrum-edge".to_string(),
            admin_jwt_role: "admin".to_string(),
            admin_jwt_audience: None,
            admin_jwt_ttl_secs: 3600,
            namespace_filter: None,
            allow_unknown_fields: false,
            review_fail_on_blockers: false,
            gateway_mode: GatewayMode::Api,
            apply_strategy: ApplyStrategy::Incremental,
            overlay: None,
            env_name: None,
            github_repository: None,
            github_token: None,
            github_provisioner_token: None,
            creds_bundle_json: None,
            creds_bundle_json_file: None,
            creds_bundle_json_output_file: None,
            file_output_path: "./assembled/resources.yaml".to_string(),
            mesh_file_output_path: "./assembled/mesh.yaml".to_string(),
            edge_binary_path: "ferrum-edge".to_string(),
            tls_no_verify: false,
            allow_insecure_http: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            gateway_connect_timeout_secs: 10,
            gateway_request_timeout_secs: 60,
            github_connect_timeout_secs: 10,
            github_request_timeout_secs: 30,
            gateway_max_retries: 3,
        }
    }

    // Case 1: `--env prod` passed, FERRUM_ENV unset. Resolves to "prod".
    let env_cfg = base_env();
    let resolved = resolve_env(None, &env_cfg, Some("prod")).unwrap();
    assert_eq!(resolved.name, "prod");

    // Case 2: `--env prod` passed, FERRUM_ENV=staging. Explicit wins.
    let mut env_cfg = base_env();
    env_cfg.env_name = Some("staging".to_string());
    let resolved = resolve_env(None, &env_cfg, Some("prod")).unwrap();
    assert_eq!(resolved.name, "prod");

    // Case 3: no explicit, FERRUM_ENV=staging. Falls back to FERRUM_ENV.
    let mut env_cfg = base_env();
    env_cfg.env_name = Some("staging".to_string());
    let resolved = resolve_env(None, &env_cfg, None).unwrap();
    assert_eq!(resolved.name, "staging");

    // Case 4: no explicit, no FERRUM_ENV. Falls back to "default".
    let env_cfg = base_env();
    let resolved = resolve_env(None, &env_cfg, None).unwrap();
    assert_eq!(resolved.name, "default");
}

#[test]
fn resolved_env_rejects_full_replace_plus_shared_from_env_vars() {
    // Regression guard: RepoConfig::validate blocks the combination in YAML,
    // but the synthetic-default path (no .gitforgeops/config.yaml, pure
    // env-var config) used to bypass the check. ResolvedEnv::validate now
    // enforces the same rule on every resolve_env path.
    use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
    use gitforgeops::config::resolve_env;

    let env_config = EnvConfig {
        gateway_url: None,
        verify_base_url: None,
        verify_probe_consumers: None,
        verify_probe_consumers_bound: false,
        admin_jwt_secret: None,
        admin_jwt_viewer_secret: None,
        admin_jwt_issuer: "ferrum-edge".to_string(),
        admin_jwt_role: "admin".to_string(),
        admin_jwt_audience: None,
        admin_jwt_ttl_secs: 3600,
        namespace_filter: None,
        allow_unknown_fields: false,
        review_fail_on_blockers: false,
        gateway_mode: GatewayMode::Api,
        apply_strategy: ApplyStrategy::FullReplace,
        overlay: None,
        env_name: None,
        github_repository: None,
        github_token: None,
        github_provisioner_token: None,
        creds_bundle_json: None,
        creds_bundle_json_file: None,
        creds_bundle_json_output_file: None,
        file_output_path: "./assembled/resources.yaml".to_string(),
        mesh_file_output_path: "./assembled/mesh.yaml".to_string(),
        edge_binary_path: "ferrum-edge".to_string(),
        tls_no_verify: false,
        allow_insecure_http: false,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        gateway_connect_timeout_secs: 10,
        gateway_request_timeout_secs: 60,
        github_connect_timeout_secs: 10,
        github_request_timeout_secs: 30,
        gateway_max_retries: 3,
    };

    // No repo config → synthetic_default picks ownership=shared, carries
    // full_replace from env — incompatible combination.
    let err = resolve_env(None, &env_config, None).unwrap_err();
    assert!(
        err.to_string().contains("full_replace"),
        "expected full_replace+shared rejection, got: {err}"
    );
    assert!(err.to_string().contains("shared"));
}

#[test]
fn repo_config_rejects_unknown_default_environment() {
    let yaml = r#"
environments:
  staging:
    overlay: staging
default_environment: production
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(err.to_string().contains("default_environment"));
}

#[test]
fn repo_config_rejects_empty_environments_map() {
    // An empty `environments` map would emit `[]` from `gitforgeops envs`,
    // and the matrix-job workflows gate on `outputs.envs != '[]'` — so
    // validate/apply/drift jobs would silently skip with no error,
    // producing a no-op pipeline from a "valid" config. The fix is to
    // hard-fail at config load. Operators who don't want a multi-env
    // config should delete the file entirely (synthetic-default kicks in).
    let yaml = r#"
environments: {}
"#;
    let file = write_repo_config(yaml);
    let err = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(
        err.to_string().contains("empty `environments`"),
        "expected an empty-environments error, got: {err}"
    );
}

#[test]
fn repo_config_rejects_unknown_fields_at_every_owned_level() {
    let cases = [
        (
            "future_top_level",
            "version: 1\nenvironments:\n  staging: {}\nfuture_top_level: true\n",
        ),
        (
            "future_environment",
            "version: 1\nenvironments:\n  staging:\n    future_environment: true\n",
        ),
        (
            "future_ownership",
            "version: 1\nenvironments:\n  staging:\n    ownership:\n      future_ownership: true\n",
        ),
        (
            "future_drift_flag",
            "version: 1\nenvironments:\n  staging:\n    ownership:\n      drift_alert_on:\n        future_drift_flag: true\n",
        ),
    ];

    for (unknown, yaml) in cases {
        let file = write_repo_config(yaml);
        let error = RepoConfig::load_from_path(file.path()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(unknown), "{message}");
        assert!(
            message.contains(&file.path().display().to_string()),
            "{message}"
        );
    }
}

#[test]
fn repo_config_rejects_unsupported_versions() {
    let file = write_repo_config("version: 2\nenvironments:\n  staging: {}\n");
    let error = RepoConfig::load_from_path(file.path()).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("version 2"), "{message}");
    assert!(message.contains("expected version 1"), "{message}");
    assert!(
        message.contains(&file.path().display().to_string()),
        "{message}"
    );
}

#[test]
fn shipped_repo_config_example_satisfies_the_closed_schema() {
    let path = std::path::Path::new(".gitforgeops/config.example.yaml");
    let config = RepoConfig::load_from_path(path)
        .expect("the shipped example must parse")
        .expect("the shipped example must exist");
    assert_eq!(config.version, 1);
    assert_eq!(config.default_environment.as_deref(), Some("staging"));
}

/// Every overlay the shipped example selects has to exist in this repository.
/// The README tells operators to copy that file verbatim; an environment
/// pointing at a directory nobody shipped fails `validate` / `plan` / `apply`
/// for that environment, and the `validate-pr` matrix job with it.
#[test]
fn every_overlay_named_by_the_shipped_example_is_present_in_the_repository() {
    let config =
        RepoConfig::load_from_path(std::path::Path::new(".gitforgeops/config.example.yaml"))
            .unwrap()
            .unwrap();

    let overlays = std::path::Path::new(gitforgeops::config::OVERLAYS_ROOT);
    for name in config.environment_names() {
        let Some(overlay) = config
            .environment(&name)
            .and_then(|env| env.overlay.clone())
        else {
            continue;
        };
        let directory = overlays.join(&overlay);
        assert!(
            directory.is_dir(),
            "environment '{name}' selects overlay '{overlay}' but {} does not exist",
            directory.display()
        );
    }
}

#[test]
fn a_missing_overlay_directory_is_reported_up_front_with_environment_and_source() {
    use gitforgeops::config::env::EnvConfig;
    use gitforgeops::config::{resolve_env, validate_overlay_selection};

    let file = write_repo_config(
        "version: 1\nenvironments:\n  sandbox:\n    overlay: sandbox\ndefault_environment: sandbox\n",
    );
    let repo = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
    let env_config = EnvConfig::default();
    let resolved = resolve_env(Some(&repo), &env_config, Some("sandbox")).unwrap();

    let overlays = tempfile::tempdir().unwrap();
    let error = validate_overlay_selection(&resolved, Some(&repo), overlays.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("environment 'sandbox'"), "{error}");
    assert!(error.contains("overlay 'sandbox'"), "{error}");
    assert!(
        error.contains(gitforgeops::config::REPO_CONFIG_PATH),
        "the message must name the file that declared the selection: {error}"
    );
    assert!(
        error.contains(&overlays.path().join("sandbox").display().to_string()),
        "{error}"
    );

    // Once the directory exists, the check is silent.
    std::fs::create_dir_all(overlays.path().join("sandbox")).unwrap();
    validate_overlay_selection(&resolved, Some(&repo), overlays.path()).unwrap();
}

#[test]
fn a_missing_overlay_from_the_env_var_blames_the_env_var_not_the_config_file() {
    use gitforgeops::config::env::EnvConfig;
    use gitforgeops::config::{resolve_env, validate_overlay_selection};

    let env_config = EnvConfig {
        overlay: Some("nope".to_string()),
        ..EnvConfig::default()
    };
    let resolved = resolve_env(None, &env_config, None).unwrap();

    let overlays = tempfile::tempdir().unwrap();
    let error = validate_overlay_selection(&resolved, None, overlays.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("FERRUM_OVERLAY"), "{error}");
    assert!(
        !error.contains(gitforgeops::config::REPO_CONFIG_PATH),
        "no repo config declared this overlay: {error}"
    );
}

#[test]
fn an_environment_without_an_overlay_is_never_checked() {
    use gitforgeops::config::env::EnvConfig;
    use gitforgeops::config::{resolve_env, validate_overlay_selection};

    let resolved = resolve_env(None, &EnvConfig::default(), None).unwrap();
    assert!(resolved.overlay.is_none());
    validate_overlay_selection(&resolved, None, std::path::Path::new("/nonexistent")).unwrap();
}

#[test]
fn overlay_names_are_bounded_components_at_every_selection_boundary() {
    use gitforgeops::config::resolved::overlay_directory;
    use gitforgeops::config::{resolve_env, validate_overlay_selection, EnvConfig};

    let root = tempfile::tempdir().unwrap();
    let too_long = "a".repeat(65);
    for name in [
        "",
        ".",
        "..",
        "../outside",
        "a/../b",
        "a/b",
        "/tmp",
        "a\\b",
        "C:\\tmp",
        "a\0b",
        "a\nb",
        " staging",
        "staging ",
        "é",
        "stage.prod",
        &too_long,
    ] {
        // JSON is also YAML and preserves null/control bytes as escaped input.
        let file = write_repo_config(
            &serde_json::json!({"environments": {"production": {"overlay": name}}}).to_string(),
        );
        let error = RepoConfig::load_from_path(file.path()).unwrap_err();
        assert!(error.to_string().contains("overlay name"), "{error}");

        let env = EnvConfig {
            overlay: Some(name.to_string()),
            ..EnvConfig::default()
        };
        assert!(resolve_env(None, &env, Some("production")).is_err());
        assert!(overlay_directory(root.path(), name).is_err());

        // A direct caller can construct or modify ResolvedEnv without resolve_env.
        let mut resolved = resolve_env(None, &EnvConfig::default(), None).unwrap();
        resolved.overlay = Some(name.to_string());
        let error = validate_overlay_selection(&resolved, None, root.path()).unwrap_err();
        assert!(error.to_string().contains("overlay name"), "{error}");
        assert!(!error.to_string().contains("does not exist"), "{error}");
    }

    for name in ["a", "Stage-1_blue", &"a".repeat(64)] {
        std::fs::create_dir(root.path().join(name)).unwrap();
        let file = write_repo_config(
            &serde_json::json!({"environments": {"production": {"overlay": name}}}).to_string(),
        );
        let repo = RepoConfig::load_from_path(file.path()).unwrap().unwrap();
        let env = EnvConfig {
            overlay: Some("../ignored-fallback".to_string()),
            ..EnvConfig::default()
        };
        let resolved = resolve_env(Some(&repo), &env, Some("production")).unwrap();
        assert_eq!(resolved.name, "production");
        assert_eq!(resolved.overlay.as_deref(), Some(name));
        validate_overlay_selection(&resolved, Some(&repo), root.path()).unwrap();
        assert_eq!(
            overlay_directory(root.path(), name).unwrap(),
            root.path().join(name)
        );
        let env = EnvConfig {
            overlay: Some(name.to_string()),
            ..EnvConfig::default()
        };
        let resolved = resolve_env(None, &env, Some("logical-env")).unwrap();
        validate_overlay_selection(&resolved, None, root.path()).unwrap();
    }
}

#[test]
fn repo_config_refuses_oversized_input() {
    let file = write_repo_config(&" ".repeat(1024 * 1024 + 1));
    let error = RepoConfig::load_from_path(file.path()).unwrap_err();
    assert!(error.to_string().contains("1048576 byte limit"), "{error}");
}

#[test]
fn repo_config_refuses_a_non_regular_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::create_dir(&path).unwrap();

    let error = RepoConfig::load_from_path(&path).unwrap_err();
    assert!(error.to_string().contains("not a regular file"), "{error}");
}

#[cfg(unix)]
#[test]
fn repo_config_refuses_symbolic_links() {
    use std::os::unix::fs::symlink;

    let target = write_repo_config("version: 1\nenvironments: {}\n");
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("config.yaml");
    symlink(target.path(), &link).unwrap();

    let error = RepoConfig::load_from_path(&link).unwrap_err();
    assert!(error.to_string().contains("symbolic links"), "{error}");
}
