use gitforgeops::validate::{
    build_validate_args_for_mode, format_result, format_results, run_validation,
    scrubbed_env_names, validation_context_env, OutputFormat, ValidationResult,
    GATEWAY_VALIDATE_MODE, MESH_ALLOW_NO_CA_ENV, MESH_VALIDATE_MODE, VALIDATION_STANDIN_PREFIX,
};
use std::path::Path;

#[test]
fn github_annotations_escape_workflow_command_data() {
    let result = ValidationResult {
        success: false,
        exit_code: 1,
        stdout: String::new(),
        stderr: "error: bad value 100%".to_string(),
    };

    let output = format_result(&result, OutputFormat::GithubAnnotations);

    assert_eq!(output, "::error ::error: bad value 100%25\n");
}

#[test]
fn github_annotations_emit_generic_error_when_no_line_matches() {
    let result = ValidationResult {
        success: false,
        exit_code: 2,
        stdout: "schema rejected".to_string(),
        stderr: String::new(),
    };

    let output = format_result(&result, OutputFormat::GithubAnnotations);

    assert_eq!(output, "::error ::Validation failed with exit code 2\n");
}

#[cfg(unix)]
fn echo_validator(dir: &Path, name: &str, script: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let validator = dir.join(name);
    std::fs::write(&validator, script).unwrap();
    let mut permissions = std::fs::metadata(&validator).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&validator, permissions).unwrap();
    validator
}

/// A validator that echoes the spec it was handed on both streams, plus one
/// ordinary schema diagnostic that has nothing to do with credentials.
#[cfg(unix)]
const ECHO_SPEC_WITH_PROXY_ERROR: &str = "#!/bin/sh\ncat \"$7\"\necho 'error: proxy httpbin: unknown field `listen_path_typo`' >&2\ncat \"$7\" >&2\nexit 1\n";

#[cfg(unix)]
fn consumer_config(credentials: serde_json::Value) -> gitforgeops::config::schema::GatewayConfig {
    use gitforgeops::config::schema::{Consumer, GatewayConfig};

    GatewayConfig {
        consumers: vec![Consumer {
            labels: Default::default(),
            extra: Default::default(),
            id: "app".to_string(),
            username: "app".to_string(),
            namespace: "ferrum".to_string(),
            custom_id: None,
            credentials: credentials
                .as_object()
                .expect("credentials object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            acl_groups: Vec::new(),
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        }],
        ..GatewayConfig::default()
    }
}

#[cfg(unix)]
#[test]
fn stream_path_parameter_opt_in_reaches_edge_validator_rejection() {
    use gitforgeops::config::schema::{BackendScheme, GatewayConfig, Proxy};

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "stream-matrix",
        "namespace": "ferrum",
        "backend_scheme": "tcp",
        "backend_host": "db.internal",
        "backend_port": 5432,
        "listen_port": 15432,
        "allow_path_parameters": true,
    }))
    .unwrap();
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Tcp));
    let config = GatewayConfig {
        proxies: vec![proxy],
        ..GatewayConfig::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "stream-path-parameters-validator",
        "#!/bin/sh\ncat \"$7\"\necho 'Stream proxies (TCP/UDP) have no request path; allow_path_parameters must be false' >&2\nexit 1\n",
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.success);
    assert!(
        result.stdout.contains("allow_path_parameters: true"),
        "{}",
        result.stdout
    );
    assert!(
        result
            .stderr
            .contains("allow_path_parameters must be false"),
        "{}",
        result.stderr
    );
}

/// F1: a resolved (or literal) consumer credential is redacted from the
/// validator's diagnostics, and everything else the validator said survives.
#[cfg(unix)]
#[test]
fn resolved_credentials_are_redacted_but_other_diagnostics_survive() {
    let secret = "launch-secret-that-must-never-reach-diagnostics";
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));

    for exit_code in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let validator = echo_validator(
            dir.path(),
            &format!("echo-validator-{exit_code}"),
            &ECHO_SPEC_WITH_PROXY_ERROR.replace("exit 1", &format!("exit {exit_code}")),
        );

        // Exit 1 is a completed schema rejection and comes back as a
        // `ValidationResult`; any other code is an execution failure and comes
        // back as `Error::ValidateProcess`. Redaction has already run in both
        // cases, so neither carries the secret and both keep the unrelated
        // diagnostic.
        match run_validation(&config, validator.to_str().unwrap()) {
            Ok(result) => {
                assert_eq!(exit_code, 1);
                assert!(!result.success);
                assert!(
                    !result.stdout.contains(secret),
                    "validator stdout exposed a credential fixture"
                );
                assert!(
                    !result.stderr.contains(secret),
                    "validator stderr exposed a credential fixture"
                );
                assert!(
                    result.stdout.contains("[REDACTED]"),
                    "the credential should be replaced in place, not dropped: {}",
                    result.stdout
                );
                assert!(
                    result.stderr.contains("unknown field `listen_path_typo`"),
                    "an unrelated schema diagnostic must stay visible: {}",
                    result.stderr
                );
                // The consumer id still identifies which resource failed.
                assert!(result.stdout.contains("app"), "{}", result.stdout);
            }
            Err(error) => {
                assert_eq!(exit_code, 2);
                let message = error.to_string();
                assert!(
                    message.contains("exited with code 2"),
                    "an abnormal exit must be reported as an execution error: {message}"
                );
                assert!(
                    !message.contains(secret),
                    "validator execution error exposed a credential fixture"
                );
                assert!(
                    message.contains("[REDACTED]"),
                    "the credential should be replaced in place, not dropped: {message}"
                );
                assert!(
                    message.contains("unknown field `listen_path_typo`"),
                    "an unrelated schema diagnostic must stay visible: {message}"
                );
            }
        }
    }
}

/// F1: a committed literal `keyauth.key` is redacted from validator
/// diagnostics, and everything else the validator said survives. The
/// `simple-config` sample is brokered; this uses an inline document so the
/// scrubber still has a known secret to match.
#[cfg(unix)]
#[test]
fn literal_fixture_credentials_do_not_blank_the_diagnostics() {
    let config =
        consumer_config(serde_json::json!({"keyauth": [{"key": "alice-secret-key-12345"}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(
        !result.stderr.contains("alice-secret-key-12345"),
        "{}",
        result.stderr
    );
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "{}",
        result.stderr
    );
}

/// F1: `basicauth[].username` and `mtls_auth[].identity` are identities, not
/// secrets, so a diagnostic naming them stays readable.
#[cfg(unix)]
#[test]
fn credential_identity_fields_are_not_redacted() {
    let config = consumer_config(serde_json::json!({
        "basicauth": [{"username": "alice-login", "password": "alice-password-value"}],
        "mtls_auth": [{"identity": "CN=alice.example.internal"}],
    }));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(result.stdout.contains("alice-login"), "{}", result.stdout);
    assert!(
        result.stdout.contains("CN=alice.example.internal"),
        "{}",
        result.stdout
    );
    assert!(
        !result.stdout.contains("alice-password-value"),
        "{}",
        result.stdout
    );
}

#[cfg(unix)]
#[test]
fn provenance_scrubs_legacy_brokered_identities_without_hiding_literal_identities() {
    use gitforgeops::secrets::{parse_placeholder, ResolveReport, ResolveResult, SlotStatus};

    // The resolver now refuses this input. Model a legacy resolved snapshot
    // directly to prove that the output defense does not trust classification
    // alone or blanket-redact every identity in the same document.
    let config = consumer_config(serde_json::json!({
        "basicauth": [
            {"username": "synthetic-legacy-login-secret"},
            {"username": "public-login"}
        ],
        "mtls_auth": [
            {"identity": "synthetic-legacy-mtls-secret"},
            {"identity": "public-client.example"}
        ]
    }));
    let mut report = ResolveReport::default();
    for cred_key in ["basicauth/username", "mtls_auth/identity"] {
        report.results.push(ResolveResult {
            consumer_id: "app".to_string(),
            namespace: "ferrum".to_string(),
            cred_key: cred_key.to_string(),
            slot: format!("ferrum/app/{cred_key}"),
            placeholder: parse_placeholder("${gh-env-secret:alloc=require}")
                .unwrap()
                .unwrap(),
            status: SlotStatus::Resolved,
        });
    }
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "legacy-echo", ECHO_SPEC_WITH_PROXY_ERROR);
    let result = gitforgeops::validate::run_validation_with_report(
        &config,
        validator.to_str().unwrap(),
        &report,
    )
    .unwrap();
    let review = gitforgeops::review::validate_for_review_with_report(
        &config,
        None,
        validator.to_str().unwrap(),
        &report,
        &gitforgeops::config::GatewayMode::File,
    );
    for output in [&result.stdout, &result.stderr, &review.output] {
        assert!(!output.contains("synthetic-legacy-"), "{output}");
        assert!(output.contains("public-login"), "{output}");
        assert!(output.contains("public-client.example"), "{output}");
        assert!(output.contains("[REDACTED]"), "{output}");
    }
}

#[cfg(unix)]
#[test]
fn scrubber_provenance_preserves_canonical_indexed_escaped_slots_and_unresolved_siblings() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::secrets::SecretScrubber;
    use std::collections::BTreeMap;

    let placeholder = "${gh-env-secret:alloc=require}";
    let mut config = consumer_config(serde_json::json!({
        "basicauth": [{"username": "public-login"}],
        "keyauth": [
            {"key": placeholder, "a/b~[1]": placeholder, "unseeded": placeholder},
            {"key": placeholder}
        ]
    }));
    config.plugin_configs.push(
        serde_json::from_value(serde_json::json!({
            "id": "plugin", "namespace": "ferrum", "plugin_name": "custom", "scope": "global",
            "config": {"a/b~[1]": ["public-mode", placeholder]}
        }))
        .unwrap(),
    );
    config.upstreams.push(
        serde_json::from_value(serde_json::json!({
            "id": "discovery", "namespace": "ferrum", "targets": [],
            "service_discovery": {"provider": "consul", "consul": {
                "address": "https://consul.example", "service_name": "orders", "token": placeholder
            }}
        }))
        .unwrap(),
    );
    let slots = [
        "ferrum/app/keyauth/key",
        "ferrum/app/keyauth/a~1b~0~21]",
        "ferrum/app/keyauth/[1]/key",
        "ferrum/plugin/@plugin/custom/config/a~1b~0~21]/[1]",
        "ferrum/discovery/@service-discovery/consul/token",
    ];
    // Consumer secrets may not be placeholder text (#379); plugin-config and
    // discovery seeds that spell one are still values.
    let bundle: BTreeMap<String, String> = slots
        .iter()
        .enumerate()
        .map(|(index, slot)| {
            let value = if slot.starts_with("ferrum/app/") {
                format!("synthetic-consumer-secret-{index}")
            } else {
                format!("${{gh-env-secret:alloc=require|len={}}}", 48 + index)
            };
            (slot.to_string(), value)
        })
        .collect();
    let report = resolve_secrets(&mut config, &bundle).unwrap();
    assert_eq!(report.results.len(), 6);
    assert_eq!(report.missing_required().len(), 1);
    for slot in slots {
        assert!(report.results.iter().any(|result| result.slot == slot));
    }
    let scrubber = SecretScrubber::from_gateway_config_with_report(&config, &report);
    let text = format!(
        "public-login public-mode {placeholder} {}",
        bundle.values().cloned().collect::<Vec<_>>().join(" ")
    );
    let output = scrubber.scrub_streams(&text, &text);
    assert!(output.suppressed.is_none(), "{output:?}");
    for text in [&output.stdout, &output.stderr] {
        for value in bundle.values() {
            assert!(!text.contains(value), "{text}");
        }
        assert!(
            text.contains(placeholder),
            "unresolved sibling must stay public: {text}"
        );
        assert!(text.contains("public-login public-mode"), "{text}");
    }
}

/// F2: plugin-config secrets brokered by this release are scrubbed too, while
/// the plugin's non-sensitive settings stay visible.
#[cfg(unix)]
#[test]
fn resolved_plugin_config_secrets_are_redacted() {
    use gitforgeops::config::schema::{GatewayConfig, PluginConfig, PluginScope};

    let secret = "honeycomb-team-key-must-not-be-echoed";
    let config = GatewayConfig {
        plugin_configs: vec![PluginConfig {
            labels: Default::default(),
            extra: Default::default(),
            id: "otel".to_string(),
            plugin_name: "otel_tracing".to_string(),
            namespace: "ferrum".to_string(),
            config: serde_json::json!({
                "headers": {"x-honeycomb-team": secret},
                "sample_rate": "0.1"
            }),
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        }],
        ..GatewayConfig::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.stdout.contains(secret), "{}", result.stdout);
    assert!(!result.stderr.contains(secret), "{}", result.stderr);
    assert!(result.stdout.contains("sample_rate"), "{}", result.stdout);
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "{}",
        result.stderr
    );
}

/// A base64-wrapped echo of the credential is removed too.
#[cfg(unix)]
#[test]
fn common_encodings_of_a_secret_are_redacted() {
    use base64::Engine;

    let secret = "encoded-secret-value-should-not-survive";
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));
    let encoded = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "encoding-validator",
        &format!("#!/bin/sh\necho 'token={encoded}'\nexit 1\n"),
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.stdout.contains(&encoded), "{}", result.stdout);
    assert_eq!(result.stdout, "token=[REDACTED]\n");
}

/// Last-resort suppression: a credential too short to substring-replace
/// cannot be redacted without mangling the diagnostic, so the stream goes
/// instead of the secret.
#[cfg(unix)]
#[test]
fn a_secret_below_the_scrub_floor_falls_back_to_suppression() {
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": "hunter2"}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.stdout.contains("hunter2"), "{}", result.stdout);
    assert!(!result.stderr.contains("hunter2"), "{}", result.stderr);
    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("survived redaction"),
        "{}",
        result.stderr
    );
}

#[cfg(unix)]
#[test]
fn validator_diagnostics_remain_available_for_placeholder_only_credentials() {
    let config = consumer_config(
        serde_json::json!({"keyauth": [{"key": "${gh-env-secret:alloc=require}"}]}),
    );
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    // Nothing is redacted: an unresolved placeholder is repository data.
    assert!(!result.stderr.contains("[REDACTED]"), "{}", result.stderr);
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "{}",
        result.stderr
    );
}

/// #96, second half: with no bundle loaded, the validator sees a stand-in of
/// adequate shape rather than the 30-character placeholder literal, so a repo
/// brokering a `jwt` or `hmac_auth` secret is graded on its structure.
#[cfg(unix)]
#[test]
fn unresolved_placeholders_reach_the_validator_as_shaped_standins() {
    let config = consumer_config(serde_json::json!({
        "jwt": [{"key": "app-issuer", "secret": "${gh-env-secret:alloc=generate}"}],
        "basicauth": [{
            "username": "app",
            "password_hash": "${gh-env-secret:alloc=require}"
        }],
    }));
    let dir = tempfile::tempdir().unwrap();
    // A validator that enforces ferrum-edge's own shape rules on what it was
    // handed: jwt secrets are >= 32 characters, password hashes are
    // `hmac_sha256:<64 hex>`.
    let validator = echo_validator(
        dir.path(),
        "shape-validator",
        r#"#!/bin/sh
secret=$(sed -n 's/.*[ -]secret: *//p' "$7" | tr -d '"')
hash=$(sed -n 's/.*[ -]password_hash: *//p' "$7" | tr -d '"')
if [ "${#secret}" -lt 32 ]; then
  echo "error: jwt secret must be at least 32 characters (got ${#secret})" >&2
  exit 1
fi
case "$hash" in
  hmac_sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "error: basicauth password_hash must be hmac_sha256:<64 hex>" >&2; exit 1 ;;
esac
echo "secret=$secret"
exit 0
"#,
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(result.success, "{}{}", result.stdout, result.stderr);
    assert!(
        result.stdout.contains(VALIDATION_STANDIN_PREFIX),
        "the stand-in must be obviously fake: {}",
        result.stdout
    );
}

/// Edge refuses `ldap_url` and `failover_ldap_urls` with mixed schemes, so an
/// unresolved LDAP endpoint's stand-in takes the scheme of a literal or
/// resolved one (the primary first), and `ldaps` only when none is known.
#[test]
fn ldap_endpoint_standins_keep_the_committed_scheme() {
    use gitforgeops::config::schema::GatewayConfig;
    use gitforgeops::validate::{with_validation_standins, VALIDATION_STANDIN_HOST};

    const PLACEHOLDER: &str = "${gh-env-secret:alloc=require}";
    let ldap = |config: serde_json::Value| -> serde_json::Value {
        let gateway: GatewayConfig = serde_json::from_value(serde_json::json!({
            "plugin_configs": [{"id": "ldap", "namespace": "ferrum", "plugin_name": "ldap_auth",
                "scope": "global", "config": config}]
        }))
        .unwrap();
        with_validation_standins(&gateway)
            .expect("substitution")
            .plugin_configs[0]
            .config
            .clone()
    };

    let patched = ldap(serde_json::json!({
        "ldap_url": "ldap://primary.example:389",
        "failover_ldap_urls": [PLACEHOLDER]
    }));
    let failover = patched["failover_ldap_urls"][0].as_str().unwrap();
    assert!(
        failover.starts_with(&format!("ldap://{VALIDATION_STANDIN_HOST}/")),
        "{failover}"
    );

    let patched = ldap(serde_json::json!({
        "ldap_url": PLACEHOLDER,
        "failover_ldap_urls": ["ldap://failover.example:389"]
    }));
    let primary = patched["ldap_url"].as_str().unwrap();
    assert!(
        primary.starts_with(&format!("ldap://{VALIDATION_STANDIN_HOST}/")),
        "{primary}"
    );

    let patched = ldap(serde_json::json!({
        "ldap_url": PLACEHOLDER,
        "failover_ldap_urls": [PLACEHOLDER]
    }));
    for standin in [&patched["ldap_url"], &patched["failover_ldap_urls"][0]] {
        let standin = standin.as_str().unwrap();
        assert!(
            standin.starts_with(&format!("ldaps://{VALIDATION_STANDIN_HOST}/")),
            "{standin}"
        );
    }
}

/// Stand-ins live only in the validator's temp spec: nothing else in the
/// process ever sees one, and they are stable between runs.
#[test]
fn validation_standins_are_deterministic_shaped_and_input_only() {
    use gitforgeops::config::schema::GatewayConfig;
    use gitforgeops::validate::{validation_standin, with_validation_standins};

    let first = validation_standin("ferrum/app/jwt/[0]/secret", Some("secret"));
    assert_eq!(
        first,
        validation_standin("ferrum/app/jwt/[0]/secret", Some("secret"))
    );
    assert_ne!(
        first,
        validation_standin("ferrum/other/jwt/[0]/secret", Some("secret"))
    );
    assert!(first.starts_with(VALIDATION_STANDIN_PREFIX));
    assert!(first.len() >= 64, "{first}");

    let hashed = validation_standin(
        "ferrum/app/basicauth/[0]/password_hash",
        Some("password_hash"),
    );
    assert!(hashed.starts_with("hmac_sha256:"), "{hashed}");
    assert_eq!(hashed.len(), "hmac_sha256:".len() + 64);

    // A config with no placeholders is handed to the validator untouched.
    assert!(with_validation_standins(&GatewayConfig::default()).is_none());
    let literal =
        consumer_config_for_standins(serde_json::json!({"keyauth": [{"key": "literal"}]}));
    assert!(with_validation_standins(&literal).is_none());

    // The caller's own config is never mutated — only the returned copy is.
    let placeholder = consumer_config_for_standins(
        serde_json::json!({"keyauth": [{"key": "${gh-env-secret:alloc=generate}"}]}),
    );
    let patched = with_validation_standins(&placeholder).expect("substitution");
    assert_eq!(
        placeholder.consumers[0].credentials["keyauth"][0]["key"],
        serde_json::json!("${gh-env-secret:alloc=generate}")
    );
    assert!(patched.consumers[0].credentials["keyauth"][0]["key"]
        .as_str()
        .expect("string")
        .starts_with(VALIDATION_STANDIN_PREFIX));
}

fn consumer_config_for_standins(
    credentials: serde_json::Value,
) -> gitforgeops::config::schema::GatewayConfig {
    use gitforgeops::config::schema::{Consumer, GatewayConfig};

    GatewayConfig {
        consumers: vec![Consumer {
            labels: Default::default(),
            extra: Default::default(),
            id: "app".to_string(),
            username: "app".to_string(),
            namespace: "ferrum".to_string(),
            custom_id: None,
            credentials: credentials
                .as_object()
                .expect("credentials object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            acl_groups: Vec::new(),
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        }],
        ..GatewayConfig::default()
    }
}

fn args_as_strings(settings: &str, spec: &str) -> Vec<String> {
    build_validate_args_for_mode(GATEWAY_VALIDATE_MODE, Path::new(settings), Path::new(spec))
        .into_iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect()
}

#[test]
fn validate_args_pin_file_mode_and_settings() {
    let args = args_as_strings("/tmp/empty.conf", "/tmp/spec.yaml");

    assert_eq!(
        args,
        vec![
            "validate".to_string(),
            "-m".to_string(),
            "file".to_string(),
            "-s".to_string(),
            "/tmp/empty.conf".to_string(),
            "-c".to_string(),
            "/tmp/spec.yaml".to_string(),
        ]
    );
}

#[test]
fn validate_args_never_pass_a_format_flag() {
    // `ferrum-edge validate` has no `--format` / `--json` flag; formatting is
    // done gitforgeops-side by the reporter.
    let args = args_as_strings("/tmp/empty.conf", "/tmp/spec.yaml");

    assert!(!args.iter().any(|a| a.starts_with("--format")));
    assert!(!args.iter().any(|a| a == "--json"));
}

#[test]
fn env_scrub_targets_only_ferrum_variables() {
    let names = [
        "FERRUM_MODE",
        "FERRUM_GATEWAY_URL",
        "FERRUM_ADMIN_JWT_SECRET",
        // The mesh validation-only opt-out is scrubbed like every other
        // inherited variable; gitforgeops sets its own copy afterwards, so a
        // parent value can neither enable nor disable the child's context.
        "FERRUM_MESH_ALLOW_NO_CA",
        "PATH",
        "HOME",
        "TMPDIR",
        "FERRUMISH",
        "NOT_FERRUM_MODE",
        "ferrum_mode",
    ];

    let scrubbed = scrubbed_env_names(names);

    assert_eq!(
        scrubbed,
        vec![
            "FERRUM_MODE",
            "FERRUM_GATEWAY_URL",
            "FERRUM_ADMIN_JWT_SECRET",
            "FERRUM_MESH_ALLOW_NO_CA",
        ]
    );
}

/// A non-UTF-8 `FERRUM_*` name is still removed, and a non-UTF-8 unrelated
/// name is left for the child — neither may be dropped or panic.
#[cfg(unix)]
#[test]
fn env_scrub_matches_the_prefix_on_raw_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let ferrum = OsStr::from_bytes(b"FERRUM_\xffMODE");
    let unrelated = OsStr::from_bytes(b"LEGACY_\xe9");
    let scrubbed = scrubbed_env_names([ferrum, unrelated, OsStr::new("PATH")]);
    assert_eq!(scrubbed, vec![ferrum.to_os_string()]);
}

/// Regression for #330: an unrelated non-UTF-8 environment entry used to
/// panic `std::env::vars()` inside the validator runner. Validation must run
/// the child normally, and a non-UTF-8 `FERRUM_*` name must not reach it.
#[cfg(unix)]
#[test]
fn validate_tolerates_non_utf8_environment_entries() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("resources/ferrum/proxies")).unwrap();
    std::fs::write(
        root.join("resources/ferrum/proxies/app.yaml"),
        "kind: Proxy\nspec:\n  id: app\n  listen_path: /app\n  backend_scheme: http\n  \
         backend_host: 127.0.0.1\n  backend_port: 9101\n",
    )
    .unwrap();
    let env_dump = root.join("child-env");
    let stub = root.join("validator");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\nenv > '{}'\necho ok\nexit 0\n",
            env_dump.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
    command.arg("validate").current_dir(root).env_clear();
    for name in ["PATH", "HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("FERRUM_GATEWAY_MODE", "file")
        .env("FERRUM_EDGE_BINARY_PATH", &stub)
        .env(
            "UNRELATED_LEGACY_VAR",
            std::ffi::OsStr::from_bytes(b"caf\xe9"),
        )
        .env(
            std::ffi::OsStr::from_bytes(b"FERRUM_\xffSTRAY"),
            "must-not-reach-the-child",
        );
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");

    let child_env = std::fs::read(&env_dump).expect("the stub validator ran");
    let child_env = String::from_utf8_lossy(&child_env);
    assert!(
        child_env.contains("UNRELATED_LEGACY_VAR="),
        "unrelated variables pass through: {child_env}"
    );
    assert!(
        !child_env.contains("must-not-reach-the-child"),
        "a non-UTF-8 FERRUM_* name must be scrubbed: {child_env}"
    );
}

#[test]
fn env_scrub_keeps_the_child_environment_usable() {
    let scrubbed = scrubbed_env_names(["PATH", "HOME", "LANG", "SSL_CERT_FILE"]);
    assert!(scrubbed.is_empty(), "{scrubbed:?}");
}

#[cfg(unix)]
fn executable_validator(exit_code: i32) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ferrum-edge-test-validator");
    std::fs::write(
        &path,
        format!("#!/bin/sh\nprintf '%s\\n' validator-diagnostic >&2\nexit {exit_code}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    temp
}

#[cfg(unix)]
#[test]
fn validator_exit_one_is_a_completed_schema_rejection() {
    let temp = executable_validator(1);
    let path = temp.path().join("ferrum-edge-test-validator");

    let result = run_validation(&Default::default(), path.to_str().unwrap()).unwrap();
    assert!(!result.success);
    assert_eq!(result.exit_code, 1);
    assert!(result.stderr.contains("validator-diagnostic"));
}

#[cfg(unix)]
#[test]
fn abnormal_validator_exit_is_an_execution_error() {
    let temp = executable_validator(2);
    let path = temp.path().join("ferrum-edge-test-validator");

    let error = run_validation(&Default::default(), path.to_str().unwrap())
        .unwrap_err()
        .to_string();
    assert!(error.contains("exited with code 2"), "{error}");
    assert!(error.contains("validator-diagnostic"), "{error}");
}

/// A mesh document is validated in a different ferrum-edge mode than a gateway
/// document, and the two are not interchangeable: under `-m mesh`, ferrum-edge
/// infers the localized-file protocol from the `{version?, mesh}` shape handed
/// to `-c` and runs the same parse + normalize + slice-derivation pipeline a
/// mesh node runs at startup.
#[test]
fn mesh_validate_args_pin_mesh_mode_and_settings() {
    let args: Vec<String> = build_validate_args_for_mode(
        MESH_VALIDATE_MODE,
        Path::new("/tmp/empty.conf"),
        Path::new("/tmp/mesh.yaml"),
    )
    .into_iter()
    .map(|a| a.to_string_lossy().to_string())
    .collect();

    assert_eq!(
        args,
        vec![
            "validate".to_string(),
            "-m".to_string(),
            "mesh".to_string(),
            // `-s` still pins settings to an empty file so ferrum.conf
            // auto-discovery cannot fail an otherwise-valid mesh document.
            "-s".to_string(),
            "/tmp/empty.conf".to_string(),
            "-c".to_string(),
            "/tmp/mesh.yaml".to_string(),
        ]
    );
}

#[test]
fn gateway_and_mesh_modes_are_distinct() {
    assert_eq!(GATEWAY_VALIDATE_MODE, "file");
    assert_eq!(MESH_VALIDATE_MODE, "mesh");
    assert_ne!(
        build_validate_args_for_mode(GATEWAY_VALIDATE_MODE, Path::new("s"), Path::new("c")),
        build_validate_args_for_mode(MESH_VALIDATE_MODE, Path::new("s"), Path::new("c")),
        "the two documents must not be validated in the same ferrum-edge mode"
    );
}

/// ferrum-edge resolves `-m mesh` through the same workload-identity gate a
/// mesh node runs at startup and refuses ("mesh mode has no workload
/// identity") before it ever parses the document handed to `-c`. A CI runner
/// has no mesh node's SVID material, so the mesh pass needs ferrum-edge's own
/// validation-only opt-out or every repository declaring a `MeshConfig`
/// fragment fails on the execution context instead of on its content.
#[test]
fn mesh_validation_context_is_the_documented_no_ca_opt_out() {
    assert_eq!(MESH_ALLOW_NO_CA_ENV, "FERRUM_MESH_ALLOW_NO_CA");
    assert_eq!(
        validation_context_env(MESH_VALIDATE_MODE),
        vec![("FERRUM_MESH_ALLOW_NO_CA", "true")]
    );
}

/// The gateway pass has no identity gate to relax, and a gateway document must
/// never be graded under a relaxed mesh context. `-m file` gets no constant
/// identity overrides; its namespace is derived separately from the document.
#[test]
fn gateway_validation_context_injects_nothing() {
    assert!(
        validation_context_env(GATEWAY_VALIDATE_MODE).is_empty(),
        "{:?}",
        validation_context_env(GATEWAY_VALIDATE_MODE)
    );
    // Any mode that is not the mesh pass is treated the same way: the context
    // is an allow-list keyed on one exact mode, not a default.
    assert!(validation_context_env("dp").is_empty());
    assert!(validation_context_env("").is_empty());
}

/// A validator stub that reports the mode it was given and whether the mesh
/// validation-only opt-out reached its environment.
#[cfg(unix)]
const REPORT_MESH_CONTEXT: &str =
    "#!/bin/sh\nprintf 'mode=%s no_ca=%s\\n' \"$3\" \"${FERRUM_MESH_ALLOW_NO_CA-unset}\"\n";

#[cfg(unix)]
#[test]
fn mesh_validator_child_receives_the_no_ca_context() {
    use gitforgeops::config::MeshConfigSpec;
    use gitforgeops::validate::run_mesh_validation;

    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "mesh-context", REPORT_MESH_CONTEXT);
    let binary = validator.to_str().unwrap();

    let result = run_mesh_validation(&MeshConfigSpec::default(), binary).unwrap();

    assert!(result.success, "{result:?}");
    assert_eq!(result.stdout.trim(), "mode=mesh no_ca=true");
}

#[cfg(unix)]
#[test]
fn gateway_validator_child_never_receives_the_no_ca_context() {
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "gateway-context", REPORT_MESH_CONTEXT);

    let result = run_validation(&Default::default(), validator.to_str().unwrap()).unwrap();

    assert!(result.success, "{result:?}");
    assert_eq!(result.stdout.trim(), "mode=file no_ca=unset");
}

/// The context relaxes *where* the document may be validated, never *what*
/// counts as valid: a rejected mesh document is still a failed run, and the
/// validator's own diagnostic is surfaced unchanged. If a ferrum-edge build
/// ever refuses the variable itself, that refusal arrives the same way.
#[cfg(unix)]
#[test]
fn the_no_ca_context_does_not_soften_a_rejected_mesh_document() {
    use gitforgeops::config::MeshConfigSpec;
    use gitforgeops::validate::run_mesh_validation;

    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "mesh-reject",
        "#!/bin/sh\necho \"no_ca=${FERRUM_MESH_ALLOW_NO_CA-unset}\" >&2\necho 'error: mesh.workloads[0]: unknown field' >&2\nexit 1\n",
    );
    let binary = validator.to_str().unwrap();

    let result = run_mesh_validation(&MeshConfigSpec::default(), binary).unwrap();

    assert!(!result.success);
    assert_eq!(result.exit_code, 1);
    assert!(result.stderr.contains("no_ca=true"), "{}", result.stderr);
    assert!(result.stderr.contains("unknown"), "{}", result.stderr);
}

fn result(success: bool, stdout: &str, stderr: &str) -> ValidationResult {
    ValidationResult {
        success,
        exit_code: if success { 0 } else { 1 },
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
    }
}

/// A repo with no mesh config must see byte-identical output to what it saw
/// before mesh support existed.
#[test]
fn format_results_without_mesh_is_unchanged() {
    let gateway = result(true, "Spec: OK\n", "");

    for format in [
        OutputFormat::Text,
        OutputFormat::Json,
        OutputFormat::GithubAnnotations,
    ] {
        assert_eq!(
            format_results(&gateway, None, format),
            format_result(&gateway, format)
        );
    }
}

#[test]
fn validation_json_with_namespace_scope_is_one_document() {
    let scope = gitforgeops::config::NamespaceScope::with_desired(
        Some("does-not-exist"),
        vec!["ferrum".to_string()],
        1,
        &Default::default(),
        0,
    );
    let finding = scope.desired_finding(false);
    let gateway = result(false, "Spec: rejected\n", "error: bad \"value\"\n");
    for mesh in [None, Some(result(true, "Mesh: OK\n", ""))] {
        let formatted = format_results(&gateway, mesh.as_ref(), OutputFormat::Json);
        let output = gitforgeops::config::merge_scope_json(&formatted, &scope, finding.as_ref());
        let value: serde_json::Value = serde_json::from_str(&output).expect("JSON-only output");
        assert_eq!(value["success"], false);
        let gateway_value = if mesh.is_some() {
            &value["gateway"]
        } else {
            &value
        };
        assert_eq!(gateway_value["exit_code"], 1);
        assert_eq!(gateway_value["stdout"], gateway.stdout);
        assert_eq!(gateway_value["stderr"], gateway.stderr);
        assert_eq!(value["namespace"], "does-not-exist");
        assert_eq!(value["desired_count"], 0);
        assert_eq!(value["empty_namespace_filter"], "error");
    }
}

#[test]
fn format_results_text_labels_both_documents() {
    let output = format_results(
        &result(true, "Spec: OK\n", ""),
        Some(&result(
            false,
            "",
            "Mesh spec validation failed: bad selector\n",
        )),
        OutputFormat::Text,
    );

    assert!(output.contains("Gateway document:"), "{output}");
    assert!(output.contains("Mesh document:"), "{output}");
    assert!(output.contains("Validation passed."), "{output}");
    assert!(output.contains("Validation failed."), "{output}");
    assert!(output.contains("bad selector"), "{output}");
}

#[test]
fn format_results_json_conjoins_success() {
    let json: serde_json::Value = serde_json::from_str(&format_results(
        &result(true, "", ""),
        Some(&result(false, "", "boom")),
        OutputFormat::Json,
    ))
    .expect("valid json");

    // Overall success is the conjunction: both documents get published, and a
    // node refusing either one is a broken deploy.
    assert_eq!(json["success"], serde_json::Value::Bool(false));
    assert_eq!(json["gateway"]["success"], serde_json::Value::Bool(true));
    assert_eq!(json["mesh"]["success"], serde_json::Value::Bool(false));
    assert_eq!(json["mesh"]["stderr"], "boom");
}

fn assert_json_stdout_ends_with_one_newline(output: &str) {
    assert!(
        output.ends_with('\n'),
        "JSON stdout must end with a newline: {output:?}"
    );
    assert!(
        !output.ends_with("\n\n"),
        "JSON stdout must not end with extra newlines: {output:?}"
    );
    serde_json::from_str::<serde_json::Value>(output).expect("JSON stdout must parse");
}

#[test]
fn format_json_ends_with_exactly_one_newline() {
    let output = format_result(&result(true, "Spec: OK\n", ""), OutputFormat::Json);
    assert_json_stdout_ends_with_one_newline(&output);
}

#[test]
fn format_results_json_ends_with_exactly_one_newline() {
    let single = format_results(&result(true, "", ""), None, OutputFormat::Json);
    assert_json_stdout_ends_with_one_newline(&single);

    let both = format_results(
        &result(true, "", ""),
        Some(&result(false, "", "boom")),
        OutputFormat::Json,
    );
    assert_json_stdout_ends_with_one_newline(&both);
}

#[test]
fn format_results_github_annotations_cover_both_documents() {
    let output = format_results(
        &result(false, "", "error: gateway is bad"),
        Some(&result(false, "", "error: mesh is bad")),
        OutputFormat::GithubAnnotations,
    );

    assert!(
        output.contains("::error ::error: gateway is bad"),
        "{output}"
    );
    assert!(output.contains("::error ::error: mesh is bad"), "{output}");
}

// ---------------------------------------------------------------------------
// #133: a brokered plugin-config field the gateway *parses* must reach the
// validator as something parseable. `${gh-env-secret:alloc=require}` is not a
// URL, and grading it as one fails the required secretless PR job on the
// brokering rather than on the configuration.
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn plugin_config_for(
    id: &str,
    plugin_name: &str,
    config: serde_json::Value,
) -> gitforgeops::config::schema::GatewayConfig {
    use gitforgeops::config::schema::{GatewayConfig, PluginConfig, PluginScope};

    GatewayConfig {
        plugin_configs: vec![PluginConfig {
            labels: Default::default(),
            extra: Default::default(),
            id: id.to_string(),
            plugin_name: plugin_name.to_string(),
            namespace: "ferrum".to_string(),
            config,
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: Some(gitforgeops::timestamp::Timestamp::now()),
            updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
        }],
        ..GatewayConfig::default()
    }
}

/// A validator that enforces what ferrum-edge's `ldap_auth` enforces: the
/// `ldap_url` must be an absolute URL with an `ldap`/`ldaps` scheme and a
/// host. Anything relative — a broker placeholder included — is rejected.
#[cfg(unix)]
const LDAP_URL_VALIDATOR: &str = r#"#!/bin/sh
url=$(sed -n 's/.*ldap_url: *//p' "$7" | tr -d '"' | tr -d "'")
case "$url" in
  ldap://?*|ldaps://?*) ;;
  *) echo "error: ldap_auth: 'ldap_url' is not a valid URL: relative URL without a base" >&2; exit 1 ;;
esac
echo "ldap_url=$url"
exit 0
"#;

#[cfg(unix)]
#[test]
fn brokered_plugin_urls_reach_the_validator_as_parseable_stand_ins() {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    let config = plugin_config_for(
        "ldap",
        "ldap_auth",
        serde_json::json!({
            "ldap_url": "${gh-env-secret:alloc=require}",
            "bind_dn_template": "uid={username},dc=example,dc=test"
        }),
    );
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "ldap-validator", LDAP_URL_VALIDATOR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(result.success, "{}{}", result.stdout, result.stderr);
    assert!(
        result
            .stdout
            .contains(&format!("ldaps://{VALIDATION_STANDIN_HOST}/")),
        "the stand-in must be an LDAPS URL on the reserved host: {}",
        result.stdout
    );

    // The stand-in lives in the temp spec only: the caller's config, and
    // therefore everything export / apply / state serialize, still holds the
    // placeholder.
    assert_eq!(
        config.plugin_configs[0].config["ldap_url"],
        serde_json::json!("${gh-env-secret:alloc=require}")
    );
    let exported = gitforgeops::yaml::to_string(&config).unwrap();
    assert!(
        exported.contains("${gh-env-secret:alloc=require}"),
        "{exported}"
    );
    assert!(!exported.contains(VALIDATION_STANDIN_HOST), "{exported}");
}

/// A nonsecret sibling that is genuinely wrong must still fail: stand-ins
/// replace brokered leaves, they do not soften validation.
#[cfg(unix)]
#[test]
fn a_broken_sibling_field_still_fails_with_a_stand_in_url() {
    let config = plugin_config_for(
        "ldap",
        "ldap_auth",
        serde_json::json!({"ldap_url": "${gh-env-secret:alloc=require}"}),
    );
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "sibling-validator",
        "#!/bin/sh\ngrep -q 'bind_dn_template' \"$7\" || { echo 'error: ldap_auth: missing bind_dn_template' >&2; exit 1; }\nexit 0\n",
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.success);
    assert!(
        result.stderr.contains("missing bind_dn_template"),
        "{}",
        result.stderr
    );
}

/// Capture the actual private spec before checking its shape. The capture
/// stays inside the test's private directory and is never a diagnostic.
#[cfg(unix)]
fn capturing_validator(dir: &Path, checks: &str) -> std::path::PathBuf {
    echo_validator(
        dir,
        "capture-validator",
        &format!("#!/bin/sh\ncp \"$7\" \"$(dirname \"$0\")/input.yaml\" || exit 2\n{checks}"),
    )
}

#[cfg(unix)]
fn captured_validator_input(dir: &Path) -> gitforgeops::config::GatewayConfig {
    gitforgeops::yaml::from_str(
        std::str::from_utf8(&std::fs::read(dir.join("input.yaml")).unwrap()).unwrap(),
    )
    .unwrap()
}

#[cfg(unix)]
#[test]
fn resolved_placeholder_shaped_values_reach_shape_checks_verbatim() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::validate::run_validation_with_report;
    use std::collections::BTreeMap;

    let placeholder = "${gh-env-secret:alloc=require}";
    let jwt_check = r#"
secret=$(sed -n 's/.*secret: *//p' "$7" | tr -d '"' | tr -d "'")
if [ "${#secret}" -lt 32 ]; then
  cat "$7"
  echo 'error: jwt secret must be at least 32 characters' >&2
  cat "$7" >&2
  exit 1
fi
exit 0
"#;
    for plugin in [false, true] {
        // Ordinary invalid and placeholder-shaped resolved values must fail;
        // unresolved placeholders and valid resolved values must still pass.
        for (seed, success) in [
            (None, true),
            (Some(placeholder), false),
            (Some("invalid-short-value"), false),
            (Some("ldaps://valid.example/long-enough-for-jwt"), true),
        ] {
            let mut config = if plugin {
                plugin_config_for(
                    "ldap",
                    "ldap_auth",
                    serde_json::json!({"ldap_url": placeholder}),
                )
            } else {
                consumer_config(serde_json::json!({"jwt": [{"secret": placeholder}]}))
            };
            let slot = if plugin {
                "ferrum/ldap/@plugin/ldap_auth/config/ldap_url"
            } else {
                "ferrum/app/jwt/secret"
            };
            let bundle: BTreeMap<String, String> = seed
                .map(|value| (slot.to_string(), value.to_string()))
                .into_iter()
                .collect();
            if !plugin && seed == Some(placeholder) {
                // A Consumer secret may not be placeholder text (#379).
                let untouched = gitforgeops::yaml::to_string(&config).unwrap();
                assert!(resolve_secrets(&mut config, &bundle).is_err());
                assert_eq!(gitforgeops::yaml::to_string(&config).unwrap(), untouched);
                continue;
            }
            let report = resolve_secrets(&mut config, &bundle).unwrap();
            let before = gitforgeops::yaml::to_string(&config).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let validator = capturing_validator(
                dir.path(),
                if plugin {
                    LDAP_URL_VALIDATOR
                } else {
                    jwt_check
                },
            );
            let result =
                run_validation_with_report(&config, validator.to_str().unwrap(), &report).unwrap();
            assert_eq!(result.success, success);
            assert_eq!(result.exit_code, i32::from(!success));
            let captured = captured_validator_input(dir.path());
            let actual = if plugin {
                captured.plugin_configs[0].config["ldap_url"]
                    .as_str()
                    .unwrap()
            } else {
                captured.consumers[0].credentials["jwt"][0]["secret"]
                    .as_str()
                    .unwrap()
            };
            if let Some(value) = seed {
                assert_eq!(actual, value);
                assert!(!result.stdout.contains(value));
                assert!(!result.stderr.contains(value));
            } else {
                assert!(actual.contains("gitforgeops-validation-standin"));
            }
            assert_eq!(gitforgeops::yaml::to_string(&config).unwrap(), before);
        }
    }
}

#[cfg(unix)]
#[test]
fn validator_standins_use_canonical_escaped_slots_and_preserve_discovery() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::validate::{run_validation_with_report, validation_standin};
    use std::collections::BTreeMap;

    let placeholder = "${gh-env-secret:alloc=require}";
    let mut config = consumer_config(serde_json::json!({
        "keyauth": [
            {"a/b~[1]": [placeholder, placeholder]},
            {"a/b~[1]": [placeholder, placeholder]}
        ]
    }));
    config.consumers[0].namespace = "n/s~[".to_string();
    config.consumers[0].id = "a/p~[".to_string();
    let mut plugin = plugin_config_for(
        "p/l~[",
        "custom_fixture",
        serde_json::json!({"a/b~[1]": [placeholder, placeholder]}),
    );
    plugin.plugin_configs[0].namespace = "n/s~[".to_string();
    config.plugin_configs = plugin.plugin_configs;
    config.upstreams.push(
        serde_json::from_value(serde_json::json!({
            "id": "discovery", "namespace": "ferrum", "targets": [],
            "service_discovery": {"provider": "consul", "consul": {
                "address": "https://consul.example", "service_name": "orders", "token": placeholder
            }}
        }))
        .unwrap(),
    );
    let resolved_slots = [
        "n~1s~0~2/a~1p~0~2/keyauth/a~1b~0~21]",
        "n~1s~0~2/a~1p~0~2/keyauth/[1]/a~1b~0~21]/[1]",
        "n~1s~0~2/p~1l~0~2/@plugin/custom_fixture/config/a~1b~0~21]/[0]",
        "ferrum/discovery/@service-discovery/consul/token",
    ];
    // Consumer secrets may not be placeholder text (#379); plugin-config and
    // discovery seeds that spell one are still values.
    let seed_for = |slot: &str| {
        if slot.starts_with("n~1s~0~2/a~1p~0~2/") {
            "synthetic-consumer-seed".to_string()
        } else {
            placeholder.to_string()
        }
    };
    for seeded in [false, true] {
        let mut snapshot = config.clone();
        let bundle: BTreeMap<String, String> = resolved_slots
            .iter()
            .filter(|_| seeded)
            .map(|&slot| (slot.to_string(), seed_for(slot)))
            .collect();
        let report = resolve_secrets(&mut snapshot, &bundle).unwrap();
        assert_eq!(report.results.len(), 7);
        for slot in resolved_slots {
            assert!(report.results.iter().any(|result| result.slot == slot));
        }
        let before = gitforgeops::yaml::to_string(&snapshot).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let validator = capturing_validator(dir.path(), "exit 0\n");
        let result =
            run_validation_with_report(&snapshot, validator.to_str().unwrap(), &report).unwrap();
        assert!(result.success);
        let captured = captured_validator_input(dir.path());
        let credentials = &captured.consumers[0].credentials["keyauth"];
        for (entry, index, slot) in [
            (0, 0, resolved_slots[0]),
            (0, 1, "n~1s~0~2/a~1p~0~2/keyauth/a~1b~0~21]/[1]"),
            (1, 0, "n~1s~0~2/a~1p~0~2/keyauth/[1]/a~1b~0~21]"),
            (1, 1, resolved_slots[1]),
        ] {
            let expected = if seeded && resolved_slots.contains(&slot) {
                seed_for(slot)
            } else {
                validation_standin(slot, Some("a/b~[1]"))
            };
            assert_eq!(credentials[entry]["a/b~[1]"][index], expected);
        }
        for (index, slot) in [
            resolved_slots[2],
            "n~1s~0~2/p~1l~0~2/@plugin/custom_fixture/config/a~1b~0~21]/[1]",
        ]
        .iter()
        .enumerate()
        {
            let expected = if seeded && index == 0 {
                placeholder.to_string()
            } else {
                validation_standin(slot, None)
            };
            assert_eq!(
                captured.plugin_configs[0].config["a/b~[1]"][index],
                expected
            );
        }
        // Discovery has no stand-in contract: both resolved and unresolved
        // modeled fields must survive the validator hand-off verbatim.
        assert_eq!(
            gitforgeops::yaml::to_string(&captured.upstreams).unwrap(),
            gitforgeops::yaml::to_string(&snapshot.upstreams).unwrap()
        );
        assert_eq!(gitforgeops::yaml::to_string(&snapshot).unwrap(), before);
    }
}

#[cfg(unix)]
#[test]
fn validator_report_never_grants_standins_to_unreported_or_conflicting_slots() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::secrets::{ResolveReport, SlotStatus};
    use gitforgeops::validate::run_validation_with_report;

    let placeholder = "${gh-env-secret:alloc=require}";
    let mut config = consumer_config(serde_json::json!({"jwt": [{"secret": placeholder}]}));
    config.plugin_configs = plugin_config_for(
        "ldap",
        "ldap_auth",
        serde_json::json!({"ldap_url": placeholder}),
    )
    .plugin_configs;
    let report = resolve_secrets(&mut config, &Default::default()).unwrap();
    let mut wrong_slot = report.clone();
    wrong_slot.results[0].slot = "ferrum/app/jwt/[0]/secret".to_string();
    wrong_slot.results[1].slot = "ferrum/ldap/@plugin/ldap_auth/config/ldap_url/[0]".to_string();
    let mut conflicting = report.clone();
    for mut resolved in report.results {
        resolved.status = SlotStatus::Resolved;
        conflicting.results.push(resolved);
    }
    for report in [ResolveReport::default(), wrong_slot, conflicting] {
        let dir = tempfile::tempdir().unwrap();
        let validator = capturing_validator(dir.path(), "exit 1\n");
        let result =
            run_validation_with_report(&config, validator.to_str().unwrap(), &report).unwrap();
        assert!(!result.success);
        let captured = captured_validator_input(dir.path());
        assert_eq!(
            captured.consumers[0].credentials["jwt"][0]["secret"],
            placeholder
        );
        assert_eq!(captured.plugin_configs[0].config["ldap_url"], placeholder);
    }
}

#[cfg(unix)]
#[test]
fn unresolved_reports_and_report_free_documents_keep_standins_for_every_alloc_mode() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::validate::{run_validation_with_report, validation_standin};

    for alloc in ["require", "generate", "rotate"] {
        let placeholder = format!("${{gh-env-secret:alloc={alloc}}}");
        // Bare objects and canonical index-zero arrays identify the same slot.
        for credential in [
            serde_json::json!({"secret": placeholder}),
            serde_json::json!([{"secret": placeholder}]),
        ] {
            let mut config = consumer_config(serde_json::json!({"jwt": credential}));
            let report = resolve_secrets(&mut config, &Default::default()).unwrap();
            let before = gitforgeops::yaml::to_string(&config).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let validator = capturing_validator(dir.path(), "exit 0\n");
            for with_report in [false, true] {
                let binary = validator.to_str().unwrap();
                let result = if with_report {
                    run_validation_with_report(&config, binary, &report)
                } else {
                    run_validation(&config, binary)
                }
                .unwrap();
                assert!(result.success);
                let captured = captured_validator_input(dir.path());
                let jwt = &captured.consumers[0].credentials["jwt"];
                let entry = if jwt.is_array() { &jwt[0] } else { jwt };
                assert_eq!(
                    entry["secret"],
                    validation_standin("ferrum/app/jwt/secret", Some("secret"))
                );
                assert_eq!(gitforgeops::yaml::to_string(&config).unwrap(), before);
            }
        }
    }
}

/// Shape selection, without a subprocess: endpoint-typed leaves become URLs
/// with the scheme their plugin requires, token-typed leaves keep the opaque
/// 64-hex form, and a header map keeps its keys.
#[test]
fn plugin_config_stand_ins_are_shape_aware_and_input_only() {
    use gitforgeops::config::schema::{GatewayConfig, PluginConfig, PluginScope};
    use gitforgeops::validate::{
        with_validation_standins, VALIDATION_STANDIN_HOST, VALIDATION_STANDIN_PREFIX,
    };

    let plugin = |id: &str, plugin_name: &str, config: serde_json::Value| PluginConfig {
        labels: Default::default(),
        extra: Default::default(),
        id: id.to_string(),
        plugin_name: plugin_name.to_string(),
        namespace: "ferrum".to_string(),
        config,
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: Some(gitforgeops::timestamp::Timestamp::now()),
        updated_at: Some(gitforgeops::timestamp::Timestamp::now()),
    };

    let placeholder = serde_json::json!("${gh-env-secret:alloc=require}");
    let config = GatewayConfig {
        plugin_configs: vec![
            plugin(
                "ldap",
                "ldap_auth",
                serde_json::json!({"ldap_url": placeholder}),
            ),
            plugin(
                "rl",
                "rate_limiting",
                serde_json::json!({"redis_url": placeholder, "limit": "100"}),
            ),
            plugin(
                "otel",
                "otel_tracing",
                serde_json::json!({
                    "endpoint": placeholder,
                    "headers": {"x-honeycomb-team": placeholder}
                }),
            ),
        ],
        ..GatewayConfig::default()
    };

    let patched = with_validation_standins(&config).expect("substitution");
    let value = |index: usize, path: &[&str]| -> String {
        let mut cursor = &patched.plugin_configs[index].config;
        for part in path {
            cursor = &cursor[*part];
        }
        cursor.as_str().expect("string leaf").to_string()
    };

    assert_eq!(
        value(0, &["ldap_url"]).split("://").next(),
        Some("ldaps"),
        "{}",
        value(0, &["ldap_url"])
    );
    assert!(value(1, &["redis_url"]).starts_with("redis://"));
    assert!(value(2, &["endpoint"]).starts_with("https://"));
    for index in 0..3 {
        assert!(
            value(index, &[["ldap_url", "redis_url", "endpoint"][index]])
                .contains(VALIDATION_STANDIN_HOST)
        );
    }

    // A non-endpoint leaf keeps the opaque token shape, and its header key is
    // untouched.
    let header = value(2, &["headers", "x-honeycomb-team"]);
    assert!(header.starts_with(VALIDATION_STANDIN_PREFIX), "{header}");
    assert!(patched.plugin_configs[2].config["headers"]
        .as_object()
        .expect("header map")
        .contains_key("x-honeycomb-team"));

    // A literal sibling is left exactly as written.
    assert_eq!(
        patched.plugin_configs[1].config["limit"],
        serde_json::json!("100")
    );

    // Distinct per slot, stable across calls, and never applied to the input.
    let again = with_validation_standins(&config).expect("substitution");
    assert_eq!(
        patched.plugin_configs[0].config,
        again.plugin_configs[0].config
    );
    assert_ne!(value(0, &["ldap_url"]), value(1, &["redis_url"]));
    assert_eq!(
        config.plugin_configs[0].config["ldap_url"],
        serde_json::json!("${gh-env-secret:alloc=require}")
    );
}

// ---------------------------------------------------------------------------
// Scrubbing fails closed for values a validator can re-encode. Substring
// replacement only protects a secret the child echoed as those exact bytes;
// a PEM key comes back as an indented block scalar and a quoted value comes
// back escaped, and a stream that merely *looks* redacted is worse than one
// that is withheld.
// ---------------------------------------------------------------------------

/// A validator that re-emits the spec as a YAML block scalar, the way a
/// multi-line value actually comes back: indented, wrapped, with no
/// contiguous copy of the original bytes anywhere in the output.
#[cfg(unix)]
const REENCODING_VALIDATOR: &str = r#"#!/bin/sh
echo 'error: consumer app: credential rejected'
echo 'key: |'
sed 's/^/  /' "$7"
exit 1
"#;

#[cfg(unix)]
#[test]
fn a_multi_line_secret_withholds_the_stream_instead_of_half_redacting_it() {
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----";
    let config = consumer_config(serde_json::json!({"mtls_auth": [{"private_key": pem}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "reencoding-validator", REENCODING_VALIDATOR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("not safely scrubbable"),
        "the notice must name the reason: {}",
        result.stderr
    );
    // No line of the key survives, not even one the block scalar indented.
    for line in pem.lines() {
        assert!(!result.stderr.contains(line), "{}", result.stderr);
        assert!(!result.stdout.contains(line), "{}", result.stdout);
    }
}

/// A secret carrying a quote is re-encoded by every emitter that has to quote
/// it. The escaped form is a needle in its own right, so an ordinary
/// single-line diagnostic is still scrubbed rather than lost — but a value
/// that reaches the output through some *other* encoding still withholds.
#[test]
fn json_escaped_and_single_quoted_forms_of_a_secret_are_scrubbed() {
    use gitforgeops::secrets::SecretScrubber;

    let secret = "quote\"and'apostrophe-secret";
    let config = consumer_config_for_standins(serde_json::json!({
        "keyauth": [{"key": secret}]
    }));
    let scrubber = SecretScrubber::from_gateway_config(&config);

    // The JSON-escaped form (`\"`) and the single-quoted YAML form (`''`) are
    // both replaced, not merely detected.
    let json_form = format!(
        "key = \"{}\"",
        secret.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let yaml_form = format!("key = '{}'", secret.replace('\'', "''"));
    for text in [&json_form, &yaml_form] {
        let scrubbed = scrubber.scrub(text);
        assert!(scrubbed.contains("[REDACTED]"), "{scrubbed}");
        assert!(!scrubbed.contains("apostrophe-secret"), "{scrubbed}");
    }
}

/// ...and because a quote is also a re-encoding hazard, the stream as a whole
/// is withheld: the escaped needles above are a best effort, not a guarantee.
#[cfg(unix)]
#[test]
fn a_secret_carrying_a_quote_withholds_the_stream() {
    use gitforgeops::secrets::is_reencoding_hazard;

    assert!(is_reencoding_hazard("quote\"secret-value"));
    assert!(is_reencoding_hazard("multi\nline"));
    assert!(is_reencoding_hazard("trailing-space "));
    assert!(is_reencoding_hazard("comment#marker-value"));
    assert!(is_reencoding_hazard("mapping: indicator"));
    // The common case is untouched.
    assert!(!is_reencoding_hazard("Ax7Kd9QpLm2Rn4Tv6Wy8Zb0Ce3Fh5Jk"));

    let config = consumer_config(serde_json::json!({
        "keyauth": [{"key": "quote\"secret-value"}]
    }));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("not safely scrubbable"),
        "{}",
        result.stderr
    );
    assert!(!result.stderr.contains("secret-value"), "{}", result.stderr);
}

/// A validator that reproduces only part of a secret — a wrapped line, a
/// truncated echo — leaves no needle to replace, so the surviving run is
/// caught by the fragment scan.
#[cfg(unix)]
#[test]
fn a_surviving_fragment_of_a_secret_withholds_the_stream() {
    let secret = "Ax7Kd9QpLm2Rn4Tv6Wy8Zb0Ce3Fh5JkNp1Su4Xz7Bd0Gg";
    let fragment = &secret[..20];
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "truncating-validator",
        &format!("#!/bin/sh\necho 'error: key starts with {fragment}'\nexit 1\n"),
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert_eq!(result.stdout, "");
    assert!(!result.stderr.contains(fragment), "{}", result.stderr);
    assert!(
        result.stderr.contains("run of a resolved secret"),
        "the notice must name the reason: {}",
        result.stderr
    );
}

/// The scrub floor and the fragment window are one contract, not two
/// independent tunables: every value substring replacement is allowed to touch
/// has to be long enough for the scan that checks what the replacement left
/// behind. A window wider than the floor would leave a band of values with a
/// needle and no second line of defence.
#[test]
fn the_fragment_window_never_exceeds_the_scrub_floor() {
    use gitforgeops::secrets::{FRAGMENT_SCAN_LENGTH, MIN_SCRUB_LENGTH};

    // Read through bindings so this stays a runtime check; `scrubber.rs`
    // carries the compile-time `const _: () = assert!(..)` form of the same
    // invariant, which is what actually stops the band from reopening.
    let floor = MIN_SCRUB_LENGTH;
    let window = FRAGMENT_SCAN_LENGTH;
    assert!(
        window > 0 && floor >= window,
        "a scrubbable value must always produce at least one fragment window: \
         floor {floor}, window {window}"
    );
}

/// Emitters do not agree on how to spell a control character or a non-ASCII
/// one — a YAML writer descended from libyaml uses `\e`, `\x7F`, `\N`, `\L`,
/// `\_` where JSON uses `\u00NN` or the raw bytes — so neither needle
/// reproduces the emitted form and such a value cannot be substring-replaced
/// at all.
#[test]
fn control_and_non_ascii_secrets_are_reencoding_hazards() {
    use gitforgeops::secrets::is_reencoding_hazard;

    for value in [
        "Ax7Kd9QpLm2Rn4Tv\u{1b}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{01}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{7f}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{09}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{85}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{a0}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{2028}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{2029}6Wy8Zb0Ce3Fh5Jk",
    ] {
        assert!(is_reencoding_hazard(value), "{value:?}");
    }
    // Printable single-line ASCII is still scrubbed, which is the whole point.
    assert!(!is_reencoding_hazard("Ax7Kd9QpLm2Rn4Tv6Wy8Zb0Ce3Fh5Jk"));
}

/// ...and the classification is load-bearing end to end: the validator echoes
/// the document it was handed in whichever escape its own emitter picked, so
/// the stream is withheld before the child runs rather than printed with a
/// half-matched copy of the credential in it.
#[cfg(unix)]
#[test]
fn a_secret_carrying_a_control_or_non_ascii_character_withholds_the_stream() {
    for (case, secret) in [
        "Ax7Kd9QpLm2Rn4Tv\u{1b}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{7f}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{85}6Wy8Zb0Ce3Fh5Jk",
        "Ax7Kd9QpLm2Rn4Tv\u{2028}6Wy8Zb0Ce3Fh5Jk",
    ]
    .into_iter()
    .enumerate()
    {
        let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));
        let dir = tempfile::tempdir().unwrap();
        let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

        let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

        // Name the case by index: the panic message must not print the secret.
        assert_eq!(result.stdout, "", "case {case}");
        assert!(
            result.stderr.contains("not safely scrubbable"),
            "{}",
            result.stderr
        );
        // Neither the value nor either half of it either side of the escape.
        assert!(!result.stderr.contains(secret), "{}", result.stderr);
        for half in ["Ax7Kd9QpLm2Rn4Tv", "6Wy8Zb0Ce3Fh5Jk"] {
            assert!(!result.stderr.contains(half), "{}", result.stderr);
        }
    }
}

/// Eleven bytes: above the scrub floor, below the window this build once
/// scanned with. A control character in it is what makes the stream go, and it
/// has to do so regardless of how short the value is.
#[cfg(unix)]
#[test]
fn a_short_secret_carrying_a_control_character_withholds_the_stream() {
    let secret = "Qp7\u{1b}Lm2Rn4T";
    assert_eq!(secret.len(), 11);
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("not safely scrubbable"),
        "{}",
        result.stderr
    );
    assert!(!result.stderr.contains("Lm2Rn4T"), "{}", result.stderr);
}

/// The band the fragment window has to cover: a ten-byte credential the
/// validator echoes only part of. There is no needle for a truncated copy, and
/// nothing shorter than the scrub floor to fall back on, so the surviving run
/// is what withholds the stream.
#[cfg(unix)]
#[test]
fn a_short_secret_echoed_in_part_withholds_the_stream() {
    let secret = "Qp7Lm2Rn4T";
    assert_eq!(secret.len(), 10);
    let fragment = &secret[1..];
    let config = consumer_config(serde_json::json!({"keyauth": [{"key": secret}]}));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "truncating-validator",
        &format!("#!/bin/sh\necho 'error: key ends with {fragment}'\nexit 1\n"),
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert_eq!(result.stdout, "");
    assert!(!result.stderr.contains(fragment), "{}", result.stderr);
    assert!(
        result.stderr.contains("run of a resolved secret"),
        "the notice must name the reason: {}",
        result.stderr
    );
}

/// The narrowing that keeps the scan usable: a run the *document* already
/// contains in public text is printed by the validator whether or not a secret
/// exists, so it is not evidence of a leak. Here the header value embeds its
/// own header name.
#[cfg(unix)]
#[test]
fn a_public_run_shared_with_a_secret_does_not_withhold_the_stream() {
    let config = plugin_config_for(
        "otel",
        "otel_tracing",
        serde_json::json!({
            "headers": {"x-honeycomb-team": "x-honeycomb-team-issued-key-material"},
            "sample_rate": "0.1"
        }),
    );
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(
        !result.stdout.contains("issued-key-material"),
        "{}",
        result.stdout
    );
    assert!(result.stdout.contains("sample_rate"), "{}", result.stdout);
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "{}",
        result.stderr
    );
}

/// (d) The case that has to keep working: a single-line API key. Diagnostics
/// stay complete, the credential does not.
#[cfg(unix)]
#[test]
fn an_ordinary_single_line_secret_keeps_full_diagnostics() {
    let secret = "Ax7Kd9QpLm2Rn4Tv6Wy8Zb0Ce3Fh5Jk";
    let config = consumer_config(serde_json::json!({
        "keyauth": [{"key": secret}],
        "hmac_auth": [{"secret": "Zq3Wm8Nb5Vc2Xs9Df6Gh1Jk4Lp7Ty0R"}]
    }));
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(dir.path(), "echo-validator", ECHO_SPEC_WITH_PROXY_ERROR);

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.stdout.contains(secret), "{}", result.stdout);
    assert!(result.stdout.contains("[REDACTED]"), "{}", result.stdout);
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "{}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("withheld"),
        "an ordinary credential must not cost the diagnostics: {}",
        result.stderr
    );
}

#[cfg(unix)]
#[test]
fn review_validates_gateway_and_mesh_before_reporting_passed() {
    use gitforgeops::config::{GatewayConfig, MeshConfigSpec};
    use gitforgeops::review::pr_comment::build_review_comment_with_preview;
    use gitforgeops::review::{validate_for_review_with_report, ReviewValidationStatus};
    use gitforgeops::secrets::ResolveReport;

    let dir = tempfile::tempdir().unwrap();
    let gateway = GatewayConfig::default();
    let mesh = MeshConfigSpec::default();
    for (script, include_mesh, expected) in [
        (
            "#!/bin/sh\necho mode-$3\nif [ \"$3\" = mesh ]; then echo 'mesh rejected' >&2; exit 1; fi\n",
            true,
            ReviewValidationStatus::Rejected,
        ),
        (
            "#!/bin/sh\necho mode-$3\nif [ \"$3\" = file ]; then echo 'gateway rejected' >&2; exit 1; fi\n",
            true,
            ReviewValidationStatus::Rejected,
        ),
        (
            "#!/bin/sh\necho mode-$3\n",
            true,
            ReviewValidationStatus::Passed,
        ),
        (
            "#!/bin/sh\necho mode-$3\nif [ \"$3\" = mesh ]; then exit 1; fi\n",
            false,
            ReviewValidationStatus::Passed,
        ),
    ] {
        let binary = echo_validator(dir.path(), "review-validator", script);
        let result = validate_for_review_with_report(
            &gateway,
            include_mesh.then_some(&mesh),
            binary.to_str().unwrap(),
            &ResolveReport::default(),
            &gitforgeops::config::GatewayMode::Api,
        );
        assert_eq!(result.status, expected, "{}", result.output);
        assert!(result.output.contains("mode-file"));
        assert_eq!(result.output.contains("mode-mesh"), include_mesh);
        assert!(result.execution_error.is_none());
        let comment = build_review_comment_with_preview(
            result.status,
            &result.output,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            &ResolveReport::default(),
            false,
            None,
            &[],
            &[],
            false, &Default::default(),
        );
        assert_eq!(
            comment.contains("Validation: PASSED"),
            expected == ReviewValidationStatus::Passed
        );
        if expected == ReviewValidationStatus::Rejected {
            assert!(comment.contains("Validation: FAILED"));
            assert!(comment.contains("rejected"));
        }
    }
    let result = validate_for_review_with_report(
        &gateway,
        Some(&mesh),
        dir.path().join("missing-validator").to_str().unwrap(),
        &ResolveReport::default(),
        &gitforgeops::config::GatewayMode::Api,
    );
    assert_eq!(result.status, ReviewValidationStatus::ExecutionError);
    assert!(result.execution_error.is_some());
    assert!(result.output.contains("gateway validator execution error"));
    assert!(result.output.contains("mesh validator execution error"));
}

// ---------------------------------------------------------------------------
// Endpoint and key stand-ins shaped for the gateway's own checks (#745). Each
// shape mirrors a Ferrum Edge v0.9.20 (and current main) admission rule, so a
// brokered leaf fails validation only when its configuration is wrong.
// ---------------------------------------------------------------------------

const BROKERED: &str = "${gh-env-secret:alloc=require}";

/// The stand-in that replaced a single brokered leaf of `plugin_name`.
fn plugin_standin(plugin_name: &str, config: serde_json::Value, path: &[&str]) -> String {
    let gateway = plugin_config_for("standin", plugin_name, config);
    let patched =
        gitforgeops::validate::with_validation_standins(&gateway).expect("a brokered leaf");
    let mut cursor = &patched.plugin_configs[0].config;
    for part in path {
        cursor = match part.parse::<usize>() {
            Ok(index) => &cursor[index],
            Err(_) => &cursor[*part],
        };
    }
    cursor.as_str().expect("string stand-in").to_string()
}

/// Edge 1.2.0 accepts only a 32-character hexadecimal `routing_key` for a
/// PagerDuty channel on PagerDuty's own endpoint, so the opaque token would be
/// refused there. An Opsgenie `api_key` has no fixed form and keeps the token;
/// both channels' `api_url` get a URL.
#[test]
fn incident_channel_stand_ins_match_the_gateway_checks() {
    use gitforgeops::validate::{VALIDATION_STANDIN_HOST, VALIDATION_STANDIN_PREFIX};

    let channels = |first: &str, second: &str| {
        serde_json::json!({"channels": {
            first: {"type": "pagerduty", "routing_key": BROKERED},
            second: {"type": "opsgenie", "api_key": BROKERED, "api_url": BROKERED},
        }})
    };
    let key = plugin_standin(
        "proxy_alerts",
        channels("pager", "ops"),
        &["channels", "pager", "routing_key"],
    );
    assert_eq!(key.len(), 32, "{key}");
    assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()), "{key}");
    // Distinct per slot, stable across calls.
    assert_eq!(
        key,
        plugin_standin(
            "proxy_alerts",
            channels("pager", "ops"),
            &["channels", "pager", "routing_key"],
        )
    );
    assert_ne!(
        key,
        plugin_standin(
            "proxy_alerts",
            channels("pager-2", "ops"),
            &["channels", "pager-2", "routing_key"],
        )
    );

    let opsgenie_token = plugin_standin(
        "proxy_alerts",
        channels("pager", "ops"),
        &["channels", "ops", "api_key"],
    );
    assert!(opsgenie_token.starts_with(VALIDATION_STANDIN_PREFIX));
    let api_url = plugin_standin(
        "proxy_alerts",
        channels("pager", "ops"),
        &["channels", "ops", "api_url"],
    );
    assert!(
        api_url.starts_with(&format!("https://{VALIDATION_STANDIN_HOST}/")),
        "{api_url}"
    );
}

/// The host label in front of the reserved stand-in host.
fn standin_host_label(url: &url::Url) -> String {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    let host = url.host_str().expect("host");
    let label = host
        .strip_suffix(&format!(".{VALIDATION_STANDIN_HOST}"))
        .unwrap_or_else(|| panic!("{host} is not under the stand-in host"));
    assert_eq!(label.len(), 32, "{host}");
    assert!(label.bytes().all(|byte| byte.is_ascii_hexdigit()), "{host}");
    label.to_string()
}

/// Edge's `validate_redis_database_selector` admits only an empty path, `/`,
/// or a canonical database number, so the digest path the generic URL
/// stand-in carries was refused for every Redis-backed plugin. Uniqueness
/// moves into a host label and the path selects database 0.
#[test]
fn redis_stand_ins_select_a_database_and_keep_slots_distinct_in_the_host() {
    let mut labels = std::collections::BTreeSet::new();
    for plugin_name in [
        "rate_limiting",
        "ws_rate_limiting",
        "udp_rate_limiting",
        "ai_rate_limiter",
        "graphql",
        "grpc_method_router",
        "request_deduplication",
        "ai_semantic_cache",
        "soap_ws_security",
        "jwks_auth",
        "hmac_auth",
    ] {
        let standin = plugin_standin(
            plugin_name,
            serde_json::json!({"sync_mode": "redis", "redis_url": BROKERED}),
            &["redis_url"],
        );
        let parsed = url::Url::parse(&standin).expect("a URL");
        assert_eq!(parsed.scheme(), "redis", "{standin}");
        // The raw selector Edge inspects, not the parser's normalization.
        assert!(standin.ends_with(".invalid/0"), "{standin}");
        assert_eq!(parsed.path(), "/0", "{standin}");
        assert!(parsed.query().is_none() && parsed.fragment().is_none());
        assert!(parsed.username().is_empty() && parsed.password().is_none());
        assert!(
            labels.insert(standin_host_label(&parsed)),
            "{plugin_name}: {standin}"
        );
    }
}

/// `ws_logging` refuses anything but `ws://` / `wss://`.
#[test]
fn ws_logging_endpoint_stand_in_is_a_websocket_url() {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    let standin = plugin_standin(
        "ws_logging",
        serde_json::json!({"endpoint_url": BROKERED}),
        &["endpoint_url"],
    );
    assert!(
        standin.starts_with(&format!("wss://{VALIDATION_STANDIN_HOST}/")),
        "{standin}"
    );
}

/// `serverless_function` refuses an `aws_endpoint_url` with any path but `/`
/// (or a query); `function_url` takes any path and keeps the digest there.
#[test]
fn aws_endpoint_stand_in_is_an_origin_and_function_url_keeps_its_path() {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    // The row carries its own (brokered) key pair, so the endpoint is not
    // scoped to official AWS hosts.
    let config = serde_json::json!({
        "provider": "aws_lambda",
        "aws_access_key_id": BROKERED,
        "aws_secret_access_key": BROKERED,
        "aws_endpoint_url": BROKERED,
        "function_url": BROKERED
    });
    let origin = plugin_standin("serverless_function", config.clone(), &["aws_endpoint_url"]);
    let parsed = url::Url::parse(&origin).expect("a URL");
    assert_eq!(parsed.scheme(), "https", "{origin}");
    assert_eq!(parsed.path(), "/", "{origin}");
    assert!(parsed.query().is_none() && parsed.fragment().is_none());
    standin_host_label(&parsed);

    let function = plugin_standin("serverless_function", config, &["function_url"]);
    assert!(
        function.starts_with(&format!("https://{VALIDATION_STANDIN_HOST}/")),
        "{function}"
    );
    assert_eq!(
        function.len(),
        format!("https://{VALIDATION_STANDIN_HOST}/").len() + 64
    );
}

/// A Lambda row that signs with ambient AWS credentials may only send them to
/// an official regional endpoint, and Edge's shape-only admission refuses any
/// other `aws_endpoint_url`, so no `.invalid` stand-in can pass. The stand-in
/// is the row's own default regional Lambda origin instead (the field stays
/// present, so Edge never falls back to the caller's
/// `AWS_LAMBDA_ENDPOINT_URL`). A row with its own key pair, that opts out of
/// the scope, or whose region Edge would refuse, gets the ordinary origin.
#[test]
fn an_ambient_credential_lambda_endpoint_stands_in_as_the_regional_origin() {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    let lambda = |extra: serde_json::Value| {
        let mut config = serde_json::json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_function_name": "fn",
            "aws_endpoint_url": BROKERED
        });
        for (key, value) in extra.as_object().unwrap() {
            config[key] = value.clone();
        }
        let gateway = plugin_config_for("lambda", "serverless_function", config);
        gitforgeops::validate::with_validation_standins(&gateway)
            .map(|patched| patched.plugin_configs[0].config.clone())
    };

    for (ambient, origin) in [
        (
            serde_json::json!({"aws_credentials": "default_chain"}),
            "https://lambda.us-east-1.amazonaws.com/",
        ),
        (
            serde_json::json!({}),
            "https://lambda.us-east-1.amazonaws.com/",
        ),
        (
            serde_json::json!({"aws_credentials": "static", "aws_access_key_id": "AKIATEST"}),
            "https://lambda.us-east-1.amazonaws.com/",
        ),
        (
            serde_json::json!({"aws_secret_access_key": BROKERED}),
            "https://lambda.us-east-1.amazonaws.com/",
        ),
        (
            serde_json::json!({"aws_credentials": "default_chain", "aws_region": "us-gov-west-1"}),
            "https://lambda.us-gov-west-1.amazonaws.com/",
        ),
        (
            serde_json::json!({"aws_credentials": "default_chain", "aws_region": "cn-north-1"}),
            "https://lambda.cn-north-1.amazonaws.com.cn/",
        ),
    ] {
        let patched = lambda(ambient.clone()).expect("the copy changed");
        assert_eq!(patched["aws_endpoint_url"], origin, "{ambient}");
        assert_eq!(
            patched.get("aws_credentials"),
            ambient.get("aws_credentials"),
            "{ambient}"
        );
    }

    for ordinary in [
        serde_json::json!({"aws_access_key_id": "AKIATEST", "aws_secret_access_key": BROKERED}),
        serde_json::json!({
            "aws_credentials": "default_chain",
            "allow_custom_endpoint_with_ambient_credentials": true
        }),
        // Edge reports these regions itself; no guessed endpoint hides that.
        serde_json::json!({"aws_credentials": "default_chain", "aws_region": "us-iso-east-1"}),
        serde_json::json!({"aws_credentials": "default_chain", "aws_region": "US-EAST-1"}),
        serde_json::json!({"aws_credentials": "default_chain", "aws_region": null}),
    ] {
        let patched = lambda(ordinary.clone()).expect("the copy changed");
        let endpoint = patched["aws_endpoint_url"].as_str().expect("a stand-in");
        let parsed = url::Url::parse(endpoint).unwrap();
        assert_eq!(parsed.path(), "/", "{ordinary}");
        assert!(
            parsed
                .host_str()
                .unwrap()
                .ends_with(VALIDATION_STANDIN_HOST),
            "{ordinary}"
        );
    }

    // A resolved endpoint is validated exactly as configured.
    let gateway = plugin_config_for(
        "lambda",
        "serverless_function",
        serde_json::json!({
            "provider": "aws_lambda",
            "aws_credentials": "default_chain",
            "aws_region": "us-east-1",
            "aws_function_name": "fn",
            "aws_endpoint_url": "https://lambda-fips.us-east-1.amazonaws.com"
        }),
    );
    assert!(gitforgeops::validate::with_validation_standins(&gateway).is_none());
}

/// A `google_gemini` provider routes the model only through its endpoint, so
/// Edge refuses an endpoint without the `{model}` placeholder; every other
/// provider type accepts it.
#[test]
fn ai_stream_router_endpoint_stand_in_carries_the_model_placeholder() {
    use gitforgeops::validate::VALIDATION_STANDIN_HOST;

    let standin = plugin_standin(
        "ai_stream_router",
        serde_json::json!({"providers": [{
            "name": "gemini",
            "provider_type": "google_gemini",
            "endpoint": BROKERED
        }]}),
        &["providers", "0", "endpoint"],
    );
    assert!(
        standin.starts_with(&format!("https://{VALIDATION_STANDIN_HOST}/")),
        "{standin}"
    );
    assert!(standin.ends_with("/{model}"), "{standin}");
    // Edge swaps the placeholder for a parse-safe token before parsing.
    assert!(url::Url::parse(&standin.replace("{model}", "m")).is_ok());
}

/// Which AWS-LC key type a PKCS#8 `PRIVATE KEY` PEM parses as and signs with.
#[derive(Debug, PartialEq, Eq)]
enum KeyKind {
    Rsa2048,
    P256,
    P384,
    Ed25519,
}

fn pem_key_kind(pem: &str) -> KeyKind {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
        ECDSA_P384_SHA384_FIXED_SIGNING, RSA_PKCS1_SHA256,
    };
    use base64::Engine;

    let body = pem
        .strip_prefix("-----BEGIN PRIVATE KEY-----\n")
        .and_then(|rest| rest.strip_suffix("-----END PRIVATE KEY-----\n"))
        .expect("PKCS#8 PRIVATE KEY armour");
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.replace('\n', ""))
        .expect("base64 body");
    let rng = SystemRandom::new();
    let message = b"edge admission probe";

    if let Ok(key) = RsaKeyPair::from_pkcs8(&der) {
        assert_eq!(key.public_modulus_len(), 256, "a 2048-bit modulus");
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
            .expect("RSA signs");
        return KeyKind::Rsa2048;
    }
    for (alg, kind) in [
        (&ECDSA_P256_SHA256_FIXED_SIGNING, KeyKind::P256),
        (&ECDSA_P384_SHA384_FIXED_SIGNING, KeyKind::P384),
    ] {
        if let Ok(key) = EcdsaKeyPair::from_pkcs8(alg, &der) {
            key.sign(&rng, message).expect("ECDSA signs");
            return kind;
        }
    }
    let key = Ed25519KeyPair::from_pkcs8(&der).expect("an RSA, P-256, P-384 or Ed25519 key");
    assert_eq!(key.sign(message).as_ref().len(), 64);
    KeyKind::Ed25519
}

/// Edge parses a `private_key_jwt` key for the sibling `private_key_jwt_alg`
/// and signs a throwaway assertion with it at admission, so an opaque token
/// stand-in was refused as malformed PEM. The stand-in is a throwaway key of
/// the algorithm's family; an absent algorithm is Edge's `RS256` default, and
/// one Edge refuses on its own gets an RSA key so the validator reports the
/// algorithm.
#[test]
fn private_key_jwt_stand_ins_are_keys_of_the_selected_algorithm_family() {
    for plugin_name in ["oauth2_introspection", "oidc_relying_party"] {
        for (alg, expected) in [
            (None, KeyKind::Rsa2048),
            (Some("RS256"), KeyKind::Rsa2048),
            (Some("RS384"), KeyKind::Rsa2048),
            (Some("RS512"), KeyKind::Rsa2048),
            (Some("ES256"), KeyKind::P256),
            (Some("ES384"), KeyKind::P384),
            (Some("EdDSA"), KeyKind::Ed25519),
            (Some("HS256"), KeyKind::Rsa2048),
        ] {
            let mut client_auth = serde_json::json!({
                "method": "private_key_jwt",
                "client_id": "gateway",
                "private_key_pem": BROKERED
            });
            if let Some(alg) = alg {
                client_auth["private_key_jwt_alg"] = serde_json::json!(alg);
            }
            let pem = plugin_standin(
                plugin_name,
                serde_json::json!({"providers": [{"client_auth": client_auth}]}),
                &["providers", "0", "client_auth", "private_key_pem"],
            );
            assert_eq!(pem_key_kind(&pem), expected, "{plugin_name} {alg:?}");
        }
    }

    // Each provider's key follows its own sibling algorithm, and the client
    // secret beside a different provider keeps the opaque token shape.
    let gateway = plugin_config_for(
        "oidc",
        "oidc_relying_party",
        serde_json::json!({"providers": [
            {"client_auth": {"private_key_pem": BROKERED, "private_key_jwt_alg": "ES384"}},
            {"client_auth": {"private_key_pem": BROKERED, "private_key_jwt_alg": "EdDSA"}},
            {"client_auth": {"client_secret": BROKERED}}
        ]}),
    );
    let patched = gitforgeops::validate::with_validation_standins(&gateway).unwrap();
    let providers = &patched.plugin_configs[0].config["providers"];
    let leaf = |index: usize, field: &str| {
        providers[index]["client_auth"][field]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(pem_key_kind(&leaf(0, "private_key_pem")), KeyKind::P384);
    assert_eq!(pem_key_kind(&leaf(1, "private_key_pem")), KeyKind::Ed25519);
    assert!(leaf(2, "client_secret").starts_with(VALIDATION_STANDIN_PREFIX));
    // The multi-line key survives the temp spec's YAML rendering byte for
    // byte as the gateway's own YAML reader sees it.
    let rendered = gitforgeops::yaml::to_string(&patched).unwrap();
    let reread: serde_json::Value = serde_yaml::from_str(&rendered).unwrap();
    assert!(
        reread["plugin_configs"][0]["config"]["providers"][0]["client_auth"]["private_key_pem"]
            == serde_json::json!(leaf(0, "private_key_pem")),
        "the key changed through the YAML rendering"
    );
    // Never applied to the caller's document.
    assert_eq!(
        gateway.plugin_configs[0].config["providers"][0]["client_auth"]["private_key_pem"],
        serde_json::json!(BROKERED)
    );
}

/// The key stand-in reaches the validator through the 0600 temp spec intact,
/// and, like every stand-in, it is not a scrubber value: a multi-line PEM
/// registered there would withhold every diagnostic. A wrapper that echoes
/// its input still never puts the key in the report: its body is
/// masked on its own, and the ordinary diagnostic beside it stays readable,
/// even though the echoed spec also repeats the literal `private_key_jwt_alg`.
#[cfg(unix)]
#[test]
fn a_private_key_stand_in_is_masked_in_echoed_output_without_withholding_it() {
    let config = plugin_config_for(
        "introspect",
        "oauth2_introspection",
        serde_json::json!({"providers": [{"client_auth": {
            "method": "private_key_jwt",
            "client_id": "gateway",
            "private_key_pem": BROKERED,
            "private_key_jwt_alg": "ES256"
        }}]}),
    );
    let dir = tempfile::tempdir().unwrap();
    let validator = echo_validator(
        dir.path(),
        "pem-validator",
        r#"#!/bin/sh
mode=$(stat -c %a "$7" 2>/dev/null || stat -f %Lp "$7")
[ "$mode" = 600 ] || { echo "error: spec mode $mode" >&2; exit 1; }
grep -q 'BEGIN PRIVATE KEY' "$7" || { echo 'error: private_key_pem is invalid EC PEM' >&2; exit 1; }
if grep -q 'gh-env-secret' "$7"; then echo 'error: placeholder reached the validator' >&2; exit 1; fi
cat "$7"
sed -n 's/.*private_key_pem: //p' "$7" | sed 's/\\n/\n/g' >&2
echo 'error: proxy httpbin: unknown field `listen_path_typo`' >&2
exit 1
"#,
    );

    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();

    assert!(!result.success);
    assert!(
        result.stderr.contains("unknown field `listen_path_typo`"),
        "the diagnostic must not be withheld"
    );
    assert!(!result.stderr.contains("withheld"), "output was withheld");
    let output = format!("{}{}", result.stdout, result.stderr);
    assert!(
        output.contains("[VALIDATION-STANDIN-KEY]"),
        "no key was masked"
    );
    assert!(output.contains("BEGIN PRIVATE KEY"), "the echo did not run");
    // Every 64-character base64 line of the key was masked in both the
    // quoted YAML line and the unescaped PEM.
    let unmasked_key_line = output.lines().any(|line| {
        line.trim_matches(|c: char| c == '"' || c.is_whitespace())
            .len()
            == 64
            && line
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    });
    assert!(!unmasked_key_line, "a key body line reached the report");
    assert!(
        !output.contains("MIG") && !output.contains("MII"),
        "a DER prefix reached the report"
    );
}

/// An api-mode `basicauth` password reaches the admin API in plaintext, which
/// hashes it on write, but the pre-apply validator runs in file mode and
/// refuses a plaintext `password`. Its copy therefore carries a
/// `password_hash` stand-in, resolved or not, and the resolved password never
/// reaches the validator's temp spec or its output. File mode keeps the
/// password, which a file-mode gateway really does refuse.
#[cfg(unix)]
#[test]
fn admin_api_validation_hashes_a_basicauth_password_without_writing_it() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::validate::{run_validation_for_admin_api, run_validation_with_report};
    use std::collections::BTreeMap;

    const PASSWORD: &str = "resolved-basicauth-password-value-0123456789";
    // Edge's file-mode rule, applied to what the validator was handed.
    let file_mode_check = r#"
if grep -Eq '^[ -]*password:' "$7"; then
  echo 'error: file-mode Basic-auth credentials must use password_hash' >&2
  exit 1
fi
hash=$(sed -n 's/.*[ -]password_hash: *//p' "$7" | tr -d '"' | tr -d "'")
case "$hash" in
  hmac_sha256:????????????????????????????????????????????????????????????????) exit 0 ;;
  *) echo "error: basicauth password_hash must be hmac_sha256:<64 hex>" >&2; exit 1 ;;
esac
"#;
    for seed in [Some(PASSWORD), None] {
        let mut config = consumer_config(serde_json::json!({
            "basicauth": [{"password": "${gh-env-secret:alloc=require}"}],
        }));
        let bundle: BTreeMap<String, String> = seed
            .map(|value| {
                (
                    "ferrum/app/basicauth/password".to_string(),
                    value.to_string(),
                )
            })
            .into_iter()
            .collect();
        let report = resolve_secrets(&mut config, &bundle).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let validator = capturing_validator(dir.path(), file_mode_check);
        let result =
            run_validation_for_admin_api(&config, validator.to_str().unwrap(), &report).unwrap();
        // Messages never format the password or the validator's output.
        let resolved = seed.is_some();
        assert!(
            result.success,
            "resolved={resolved}: the admin-API validator copy was refused"
        );
        let raw = std::fs::read_to_string(dir.path().join("input.yaml")).unwrap();
        assert!(
            !raw.contains(PASSWORD),
            "the temp spec carried the password"
        );
        assert!(!result.stdout.contains(PASSWORD) && !result.stderr.contains(PASSWORD));
        let captured = captured_validator_input(dir.path());
        let entry = captured.consumers[0].credentials["basicauth"][0]
            .as_object()
            .unwrap()
            .clone();
        // Edge requires exactly one of `password` / `password_hash`.
        assert_eq!(
            entry.len(),
            1,
            "the validator's basicauth entry has extra fields"
        );
        assert!(entry["password_hash"]
            .as_str()
            .unwrap()
            .starts_with("hmac_sha256:"));
        // The caller's document is untouched: apply still sends the password.
        assert!(config.consumers[0].credentials["basicauth"][0]
            .get("password")
            .is_some());

        // File mode validates what a file-mode gateway would load.
        let dir = tempfile::tempdir().unwrap();
        let validator = capturing_validator(dir.path(), file_mode_check);
        let file =
            run_validation_with_report(&config, validator.to_str().unwrap(), &report).unwrap();
        assert!(
            !file.success,
            "resolved={resolved}: file mode must keep refusing a password"
        );
        let captured = captured_validator_input(dir.path());
        assert!(captured.consumers[0].credentials["basicauth"][0]
            .get("password")
            .is_some());
    }
}

/// Resolved API-mode `basicauth` passwords that violate Edge's admission rules
/// (over 4,096 characters or containing ASCII control characters) fail
/// preflight validation without printing or writing the secret value.
#[cfg(unix)]
#[test]
fn admin_api_validation_rejects_invalid_resolved_basicauth_passwords_without_leaking() {
    use super::resolver_fixtures::resolve_secrets;
    use gitforgeops::validate::run_validation_for_admin_api;
    use std::collections::BTreeMap;

    let too_long = format!("synthetic-too-long-{}", "a".repeat(4096));
    let with_ctrl = "synthetic-ctrl-\x07-password-0123456789".to_string();

    for (password, expected_reason) in [
        (too_long, "must not exceed 4096 characters"),
        (with_ctrl, "must not contain control characters"),
    ] {
        let mut config = consumer_config(serde_json::json!({
            "basicauth": [{"password": "${gh-env-secret:alloc=require}"}],
        }));
        let bundle = BTreeMap::from([(
            "ferrum/app/basicauth/password".to_string(),
            password.clone(),
        )]);
        let report = resolve_secrets(&mut config, &bundle).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let validator = capturing_validator(dir.path(), "exit 0");
        let result =
            run_validation_for_admin_api(&config, validator.to_str().unwrap(), &report).unwrap();
        assert!(
            !result.success,
            "invalid resolved basicauth password must fail preflight"
        );
        assert!(
            result.stderr.contains("ferrum/app/basicauth/password"),
            "diagnostic must name the slot: {}",
            result.stderr
        );
        assert!(
            result.stderr.contains(expected_reason),
            "diagnostic must name the violation ({expected_reason}): {}",
            result.stderr
        );
        assert!(
            !result.stdout.contains(&password) && !result.stderr.contains(&password),
            "diagnostic must never print the password value"
        );
        let raw = std::fs::read_to_string(dir.path().join("input.yaml")).unwrap();
        assert!(
            !raw.contains(&password),
            "temp spec must never contain the resolved password"
        );
    }
}

/// A `basicauth` entry that already names a `password_hash` keeps both fields
/// for the validator, so a password-and-hash conflict is still refused.
#[test]
fn admin_api_basicauth_standins_leave_an_explicit_hash_alone() {
    use gitforgeops::validate::with_admin_api_basicauth_standins;

    let both = consumer_config(serde_json::json!({
        "basicauth": [{"password": "p", "password_hash": "hmac_sha256:00"}],
    }));
    assert!(with_admin_api_basicauth_standins(&both).is_none());
    let hash_only = consumer_config(serde_json::json!({
        "basicauth": [{"password_hash": "hmac_sha256:00"}],
    }));
    assert!(with_admin_api_basicauth_standins(&hash_only).is_none());
    let legacy = consumer_config(serde_json::json!({
        "basicauth": {"password": "p"},
    }));
    let patched = with_admin_api_basicauth_standins(&legacy).expect("a legacy single entry");
    let entry = &patched.consumers[0].credentials["basicauth"];
    assert!(entry.get("password").is_none());
    assert!(entry["password_hash"]
        .as_str()
        .unwrap()
        .starts_with("hmac_sha256:"));
}

/// A repository declaring a `basic_auth` plugin validates: Edge builds the
/// plugin to check its config and refuses without
/// `FERRUM_BASIC_AUTH_HMAC_SECRET`. The validator child gets the public
/// stand-in, and the parent's own value never reaches it.
/// Only a document that declares a `basic_auth` plugin gets the key
/// stand-in; every other gateway child environment is unchanged.
#[cfg(unix)]
#[test]
fn the_basic_auth_key_standin_is_scoped_to_documents_with_a_basic_auth_plugin() {
    use gitforgeops::validate::{
        basic_auth_key_standin_env, BASIC_AUTH_HMAC_SECRET_ENV, BASIC_AUTH_HMAC_SECRET_STANDIN,
        VALIDATION_STANDIN_PREFIX,
    };

    assert_eq!(BASIC_AUTH_HMAC_SECRET_ENV, "FERRUM_BASIC_AUTH_HMAC_SECRET");
    // Edge refuses a key under 32 bytes.
    assert!(BASIC_AUTH_HMAC_SECRET_STANDIN.len() >= 32);
    assert!(BASIC_AUTH_HMAC_SECRET_STANDIN.starts_with(VALIDATION_STANDIN_PREFIX));
    assert_eq!(
        basic_auth_key_standin_env(&gitforgeops::config::GatewayConfig::default()),
        None
    );
    let key_auth = plugin_config_for("key", "key_auth", serde_json::json!({}));
    assert_eq!(basic_auth_key_standin_env(&key_auth), None);
    let basic = plugin_config_for("basic", "basic_auth", serde_json::json!({}));
    assert_eq!(
        basic_auth_key_standin_env(&basic),
        Some((BASIC_AUTH_HMAC_SECRET_ENV, BASIC_AUTH_HMAC_SECRET_STANDIN))
    );
}

#[cfg(unix)]
#[test]
fn a_basic_auth_plugin_validates_with_the_key_standin_only() {
    use gitforgeops::validate::BASIC_AUTH_HMAC_SECRET_STANDIN;

    let config = plugin_config_for("basic", "basic_auth", serde_json::json!({}));
    let dir = tempfile::tempdir().unwrap();
    // Edge's construction rule, applied to the child's environment.
    let validator = echo_validator(
        dir.path(),
        "basic-auth-validator",
        &format!(
            "#!/bin/sh\nif [ \"$FERRUM_BASIC_AUTH_HMAC_SECRET\" != \"{BASIC_AUTH_HMAC_SECRET_STANDIN}\" ]; then\n  \
             echo 'basic_auth: FERRUM_BASIC_AUTH_HMAC_SECRET must be set' >&2\n  exit 1\nfi\nexit 0\n"
        ),
    );
    let result = run_validation(&config, validator.to_str().unwrap()).unwrap();
    assert!(result.success, "{}{}", result.stdout, result.stderr);
}
