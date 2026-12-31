//! `diff --exit-on-drift` end to end, against a stub `/backup`.
//!
//! The verdict itself is a pure function covered in `verdict_tests.rs`; what
//! only the binary can show is that the process actually exits with the drift
//! code, that the finding is printed alongside it, and that an
//! `api_spec_id`-tagged row the repository also declares reaches the verdict
//! at all — the diff engine deliberately suppresses its Modify, so nothing in
//! the ordinary change list stands in for it.
//!
//! Hermetic: a loopback TCP stub answers `GET /backup` per namespace, and the
//! child inherits only the variables named here.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use gitforgeops::verdict::SECRETS_UNVERIFIED_EXIT_CODE;
use tempfile::TempDir;

/// JWT signing secret. The stub ignores the token, but `AdminClient` refuses
/// to build below 32 characters.
pub(super) const JWT_SECRET: &str = "diff-exit-test-secret-at-least-32-chars";

/// Repository proxy in namespace `ferrum`.
pub(super) const FERRUM_PROXY: &str = r#"kind: Proxy
spec:
  id: "app"
  backend_host: "app.internal"
  backend_port: 8080
"#;

/// Repository proxy in namespace `team-b`, on a port the live gateway
/// disagrees with — ordinary managed drift in a second namespace.
const TEAM_B_PROXY: &str = r#"kind: Proxy
spec:
  id: "other"
  backend_host: "other.internal"
  backend_port: 9090
"#;

/// Every drift-alert category muted. A spec-ownership conflict must survive
/// this: `apply` refuses the namespace over it, so it is not drift noise an
/// operator may mute.
const MUTED_DRIFT_CONFIG: &str = r#"version: 1
environments:
  staging:
    ownership:
      drift_alert_on:
        managed_modified: false
        managed_deleted: false
        unmanaged_added: false
"#;

/// One `/backup` document.
pub(super) fn backup(proxies: serde_json::Value) -> String {
    serde_json::json!({
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    })
    .to_string()
}

/// One live `/backup` row. `backend_scheme` is spelled out because the
/// assembler resolves a schemeless repository proxy to `https`, and a live row
/// that left it null would compare as an ordinary Modify — drift from the
/// fixture rather than from the property under test.
pub(super) fn live_proxy(
    id: &str,
    namespace: &str,
    port: u16,
    api_spec_id: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "labels": {"provisioned-by":"ferrum-edge-git-forge-ops"},
        "namespace": namespace,
        "backend_scheme": "https",
        "backend_host": if namespace == "ferrum" { "app.internal" } else { "other.internal" },
        "backend_port": port,
        "api_spec_id": api_spec_id,
    })
}

/// Serve `GET /backup` per `X-Ferrum-Namespace`, returning the base URL.
///
/// Routing on the namespace header rather than the path is what the admin API
/// itself does — `/backup` is one endpoint and the namespace is a header — so
/// a multi-namespace run is exercised the way production drives it.
pub(super) fn spawn_backup_stub(
    namespaces: Vec<(String, String)>,
    requests: Arc<Mutex<Vec<String>>>,
    cached: bool,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let namespaces = namespaces.clone();
            let requests = Arc::clone(&requests);
            std::thread::spawn(move || loop {
                // TCP may split a header across reads. Bound both its size and
                // total read time so malformed fixtures cannot hang the matrix.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut buf = [0_u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let now = std::time::Instant::now();
                    let remaining = deadline.saturating_duration_since(now);
                    if n == buf.len()
                        || remaining.is_zero()
                        || stream.set_read_timeout(Some(remaining)).is_err()
                    {
                        return;
                    }
                    match stream.read(&mut buf[n..]) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => n += read,
                    }
                }
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                requests.lock().unwrap().push(request.clone());
                let body = namespaces
                    .iter()
                    .find(|(namespace, _)| {
                        request.contains(&format!("x-ferrum-namespace: {namespace}"))
                            || request.contains(&format!("X-Ferrum-Namespace: {namespace}"))
                    })
                    .map(|(_, body)| body.clone())
                    .unwrap_or_else(|| backup(serde_json::json!([])));
                let provenance = if cached {
                    "x-data-source: cached\r\n"
                } else {
                    ""
                };
                if write!(
                    stream,
                    "HTTP/1.1 200 STUB\r\n{provenance}content-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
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

struct Repo {
    dir: TempDir,
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Repo {
    fn new(files: &[(&str, &str)], namespaces: Vec<(String, String)>) -> Self {
        Self::with_cache(files, namespaces, false)
    }

    fn with_cache(files: &[(&str, &str)], namespaces: Vec<(String, String)>, cached: bool) -> Self {
        let dir = TempDir::new().expect("tempdir");
        for (relative, contents) in files {
            let path = dir.path().join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("resource tree");
            }
            std::fs::write(&path, contents).expect("write repo file");
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        Self {
            dir,
            url: spawn_backup_stub(namespaces, Arc::clone(&requests), cached),
            requests,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with_env(args, &[])
    }

    fn run_with_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
        command.args(args).current_dir(self.dir.path()).env_clear();
        for name in ["PATH", "HOME", "TMPDIR"] {
            if let Ok(value) = std::env::var(name) {
                command.env(name, value);
            }
        }
        // Keep coverage profiles outside the repository whose bytes we assert
        // are unchanged. Preserve the hosted collector's destination despite
        // env_clear(), resolving relative paths before changing the child cwd.
        let profile_dir = TempDir::new().expect("profile tempdir");
        let profile_path = std::env::var_os("LLVM_PROFILE_FILE")
            .filter(|value| !value.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| profile_dir.path().join("default_%m_%p.profraw"));
        let profile_path = std::env::current_dir()
            .expect("test working directory")
            .join(profile_path);
        command.env("LLVM_PROFILE_FILE", profile_path);
        command
            .env("FERRUM_GATEWAY_MODE", "api")
            .env("FERRUM_GATEWAY_URL", &self.url)
            // The stub speaks cleartext on loopback; the CLI refuses http://
            // gateways unless this says so explicitly.
            .env("FERRUM_ALLOW_INSECURE_HTTP", "true")
            .env("FERRUM_ADMIN_JWT_SECRET", JWT_SECRET)
            .env("FERRUM_GATEWAY_MAX_RETRIES", "0");
        #[cfg(unix)]
        let validator_dir = TempDir::new().unwrap();
        #[cfg(unix)]
        if matches!(args.first().copied(), Some("plan" | "review" | "apply")) {
            use std::os::unix::fs::PermissionsExt;
            let validator = validator_dir.path().join("validator-stub");
            std::fs::write(&validator, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&validator, std::fs::Permissions::from_mode(0o700)).unwrap();
            command.env("FERRUM_EDGE_BINARY_PATH", validator);
        }
        command.envs(env.iter().copied());
        command.output().expect("run gitforgeops")
    }

    fn snapshot(&self) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        walkdir::WalkDir::new(self.dir.path())
            .into_iter()
            .map(Result::unwrap)
            .filter(|entry| entry.file_type().is_file())
            .map(|entry| {
                (
                    entry
                        .path()
                        .strip_prefix(self.dir.path())
                        .unwrap()
                        .to_owned(),
                    std::fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Issue #179: exercise the actual resolver + command gates, not just the
/// masking primitive. CI runs these children against synthetic loopback data.
#[cfg(unix)]
#[test]
fn unresolved_leaf_cli_matrix_preserves_real_drift_and_read_only_behavior() {
    let consumer = serde_json::json!({
        "kind": "Consumer",
        "spec": {
            "id": "app", "username": "app",
            "credentials": {
                "keyauth": [{"key": "${gh-env-secret:alloc=require}"}],
                "basicauth": [{"password_hash": "${gh-env-secret:alloc=require}"}],
                // The literal (non-secret) credential field.
                "mtls_auth": [{"identity": "alice"}]
            }
        }
    })
    .to_string();
    let plugin = serde_json::json!({
        "kind": "PluginConfig",
        "spec": {
            "id": "otel", "plugin_name": "otel_tracing", "scope": "global",
            "config": {
                "authorization": "${gh-env-secret:alloc=require}",
                "protocol": "grpc"
            }
        }
    })
    .to_string();
    for transport in ["absent", "inline", "file"] {
        for population in ["empty", "unrelated", "partial", "full"] {
            if transport == "absent" && population != "empty" {
                continue;
            }
            for change in [
                "none",
                "resolved",
                "literal",
                "literal_secret",
                "extra",
                "removed",
                "plugin",
            ] {
                if change == "resolved" && !matches!(population, "partial" | "full") {
                    continue;
                }
                let mut live = serde_json::json!({
                    "proxies": [], "upstreams": [],
                    "consumers": [{
                        "id": "app", "namespace": "ferrum", "username": "app",
                        "credentials": {
                            "keyauth": [{"key": "synthetic-key-value-0001"}],
                            "basicauth": [{"password_hash": "synthetic-hash-value-0001"}],
                            "mtls_auth": [{"identity": "alice"}]
                        }
                    }],
                    "plugin_configs": [{
                        "id": "otel", "namespace": "ferrum", "plugin_name": "otel_tracing",
                        "scope": "global",
                        "config": {"authorization": "synthetic-bearer-0001", "protocol": "grpc"}
                    }]
                });
                label_live_fixture(&mut live);
                match change {
                    "resolved" => {
                        live["consumers"][0]["credentials"]["keyauth"][0]["key"] =
                            serde_json::json!("synthetic-different-key");
                    }
                    "literal" => {
                        live["consumers"][0]["credentials"]["mtls_auth"][0]["identity"] =
                            serde_json::json!("bob");
                    }
                    "extra" => {
                        live["consumers"][0]["credentials"]["keyauth"]
                            .as_array_mut()
                            .unwrap()
                            .push(serde_json::json!({"key": "synthetic-extra-key"}));
                    }
                    "removed" => {
                        live["consumers"][0]["credentials"]["keyauth"] = serde_json::json!([]);
                    }
                    "plugin" => {
                        live["plugin_configs"][0]["config"]["protocol"] =
                            serde_json::json!("http/protobuf");
                    }
                    _ => {}
                }
                let mut slots = serde_json::Map::new();
                if population != "empty" {
                    slots.insert(
                        "other/other/keyauth/key".into(),
                        "synthetic-unrelated".into(),
                    );
                }
                if matches!(population, "partial" | "full") {
                    slots.insert(
                        "ferrum/app/keyauth/key".into(),
                        "synthetic-key-value-0001".into(),
                    );
                }
                if population == "full" {
                    slots.insert(
                        "ferrum/app/basicauth/password_hash".into(),
                        "synthetic-hash-value-0001".into(),
                    );
                    slots.insert(
                        "ferrum/otel/@plugin/otel_tracing/config/authorization".into(),
                        "synthetic-bearer-0001".into(),
                    );
                }
                let bundle = serde_json::json!({"FERRUM_CREDS_BUNDLE": slots}).to_string();
                // Match the hosted extractor's exact empty outer-object case.
                let bundle = if population == "empty" { "{}" } else { &bundle };
                let mut declared: serde_json::Value = serde_json::from_str(&consumer).unwrap();
                if change == "literal_secret" {
                    declared["spec"]["credentials"]["basicauth"][0]["password_hash"] =
                        serde_json::json!("synthetic-literal-hash");
                }
                let declared = declared.to_string();
                let repo = Repo::new(
                    &[
                        ("resources/ferrum/consumers/app.yaml", &declared),
                        ("resources/ferrum/plugins/otel.yaml", &plugin),
                    ],
                    vec![("ferrum".into(), live.to_string())],
                );
                let bundle_file = repo.dir.path().join("bundle.json");
                std::fs::write(&bundle_file, bundle).unwrap();
                let env = match transport {
                    "inline" => vec![("FERRUM_CREDS_JSON", bundle)],
                    "file" => vec![("FERRUM_CREDS_JSON_FILE", bundle_file.to_str().unwrap())],
                    _ => vec![],
                };
                let before = repo.snapshot();
                for args in [&["diff", "--exit-on-drift"][..], &["plan"], &["review"]] {
                    let output = repo.run_with_env(args, &env);
                    let out = stdout(&output);
                    let diagnostics = format!("{out}\n{}", stderr(&output));
                    let context =
                        format!("{transport}/{population}/{change}/{args:?}: {diagnostics}");
                    let expected_code = match args[0] {
                        "diff" => i32::from(change != "none") * 2,
                        "plan" => i32::from(population != "full" || change == "literal_secret"),
                        _ => 0,
                    };
                    assert_eq!(output.status.code(), Some(expected_code), "{context}");
                    let in_sync = if args[0] == "diff" {
                        out.contains("No differences found")
                    } else if args[0] == "plan" {
                        !["  ADD ", "  MODIFY ", "  DELETE "]
                            .iter()
                            .any(|action| out.contains(action))
                    } else {
                        !out.contains("| Action | Kind | ID | Details |")
                    };
                    assert_eq!(in_sync, change == "none", "{context}");
                    assert_eq!(
                        diagnostics.contains("remain unresolved"),
                        population != "full",
                        "{context}"
                    );
                    assert!(!diagnostics.contains("no credential bundle is available"));
                    for secret in [
                        "synthetic-key-value-0001",
                        "synthetic-hash-value-0001",
                        "synthetic-bearer-0001",
                        "synthetic-different-key",
                        "synthetic-extra-key",
                        "synthetic-unrelated",
                        "synthetic-literal-hash",
                    ] {
                        assert!(!diagnostics.contains(secret), "{context}");
                    }
                    assert_eq!(repo.snapshot(), before, "{context}");
                    assert!(!repo.dir.path().join(".state").exists(), "{context}");
                }
                {
                    let requests = repo.requests.lock().unwrap();
                    assert!(!requests.is_empty());
                    assert!(requests
                        .iter()
                        .all(|request| request.starts_with("GET /backup ")));
                }
                if population != "full" && change == "none" {
                    repo.requests.lock().unwrap().clear();
                    let output = repo.run_with_env(&["apply", "--auto-approve"], &env);
                    assert_eq!(output.status.code(), Some(1));
                    assert!(stderr(&output).contains("required credential slots are missing"));
                    assert!(repo.requests.lock().unwrap().is_empty());
                    // Apply may create a lock file, but must never publish a ledger.
                    let after = repo.snapshot();
                    for (path, bytes) in &before {
                        assert_eq!(after.get(path), Some(bytes));
                    }
                    assert!(after.keys().all(|path| {
                        before.contains_key(path)
                            || (path.starts_with(".state")
                                && path.extension().is_some_and(|ext| ext == "lock"))
                    }));
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn resolved_placeholder_shaped_values_remain_authoritative_in_cli_comparisons() {
    const PLACEHOLDER: &str = "${gh-env-secret:alloc=require}";
    const LIVE: &str = "synthetic-provenance-live-secret";
    // JSON pointers address fixture leaves; slot strings independently spell
    // the broker contract, including zero elision and escaped literal keys.
    let leaves = [
        ("consumers", "/credentials/keyauth/0/key", "keyauth/key"),
        ("consumers", "/credentials/keyauth/1/key", "keyauth/[1]/key"),
        (
            "consumers",
            "/credentials/keyauth/1/api~1key~0[1]",
            "keyauth/[1]/api~1key~0~21]",
        ),
        (
            "plugin_configs",
            "/config/authorization",
            "@plugin/otel_tracing/config/authorization",
        ),
        (
            "plugin_configs",
            "/config/headers/0/api~1key~0[1]",
            "@plugin/otel_tracing/config/headers/[0]/api~1key~0~21]",
        ),
        (
            "upstreams",
            "/service_discovery/consul/token",
            "@service-discovery/consul/token",
        ),
    ];
    // Sharing an id across kinds also checks the reserved slot keyspaces.
    let declared = serde_json::json!({
        "consumers": [{
            "id": "app", "namespace": "ferrum", "username": "app",
            "credentials": {
                "keyauth": [
                    {"key": PLACEHOLDER},
                    {"key": PLACEHOLDER, "api/key~[1]": PLACEHOLDER}
                ]
            }
        }],
        "plugin_configs": [{
            "id": "app", "namespace": "ferrum", "plugin_name": "otel_tracing",
            "scope": "global",
            "config": {
                "authorization": PLACEHOLDER, "protocol": "grpc",
                "headers": [{"api/key~[1]": PLACEHOLDER}]
            }
        }],
        "upstreams": [{
            "id": "app", "namespace": "ferrum", "targets": [],
            "service_discovery": {
                "provider": "consul",
                "consul": {
                    "address": "https://consul.test:8501",
                    "service_name": "app", "token": PLACEHOLDER
                }
            }
        }]
    });
    let consumer =
        serde_json::json!({"kind": "Consumer", "spec": declared["consumers"][0]}).to_string();
    let plugin = serde_json::json!({"kind": "PluginConfig", "spec": declared["plugin_configs"][0]})
        .to_string();
    let upstream =
        serde_json::json!({"kind": "Upstream", "spec": declared["upstreams"][0]}).to_string();
    for transport in ["inline", "file"] {
        for full in [false, true] {
            // A Consumer secret may not be placeholder text (#379), so only
            // plugin-config and discovery leaves are seeded with it.
            for (target_index, &(target_kind, _, _)) in leaves.iter().enumerate() {
                if target_kind == "consumers" {
                    continue;
                }
                for different in [false, true] {
                    let mut live = declared.clone();
                    label_live_fixture(&mut live);
                    let mut slots = serde_json::Map::new();
                    for (index, &(kind, pointer, suffix)) in leaves.iter().enumerate() {
                        *live[kind][0].pointer_mut(pointer).unwrap() = LIVE.into();
                        if index == target_index || full {
                            let value = if index == target_index {
                                PLACEHOLDER
                            } else {
                                LIVE
                            };
                            slots.insert(format!("ferrum/app/{suffix}"), value.into());
                        }
                    }
                    let (kind, pointer, _) = leaves[target_index];
                    if !different {
                        *live[kind][0].pointer_mut(pointer).unwrap() = PLACEHOLDER.into();
                    }
                    let repo = Repo::new(
                        &[
                            ("resources/ferrum/consumers/app.yaml", &consumer),
                            ("resources/ferrum/plugins/app.yaml", &plugin),
                            ("resources/ferrum/upstreams/app.yaml", &upstream),
                        ],
                        vec![("ferrum".into(), live.to_string())],
                    );
                    let bundle = serde_json::json!({"FERRUM_CREDS_BUNDLE": slots}).to_string();
                    let bundle_file = repo.dir.path().join("bundle.json");
                    std::fs::write(&bundle_file, &bundle).unwrap();
                    let env = if transport == "inline" {
                        vec![("FERRUM_CREDS_JSON", bundle.as_str())]
                    } else {
                        vec![("FERRUM_CREDS_JSON_FILE", bundle_file.to_str().unwrap())]
                    };
                    let before = repo.snapshot();
                    for args in [&["diff", "--exit-on-drift"][..], &["plan"], &["review"]] {
                        let output = repo.run_with_env(args, &env);
                        let out = stdout(&output);
                        let diagnostics = format!("{out}\n{}", stderr(&output));
                        let context = format!(
                            "{transport}/full={full}/target={target_index}/different={different}/{args:?}: {diagnostics}"
                        );
                        let expected_code = match args[0] {
                            "diff" => i32::from(different) * 2,
                            "plan" => i32::from(!full),
                            _ => 0,
                        };
                        assert_eq!(output.status.code(), Some(expected_code), "{context}");
                        let in_sync = if args[0] == "diff" {
                            out.contains("No differences found")
                        } else if args[0] == "plan" {
                            !["  ADD ", "  MODIFY ", "  DELETE "]
                                .iter()
                                .any(|action| out.contains(action))
                        } else {
                            !out.contains("| Action | Kind | ID | Details |")
                        };
                        assert_eq!(in_sync, !different, "{context}");
                        assert_eq!(
                            diagnostics
                                .contains("5 broker-controlled leaf/leaves remain unresolved"),
                            !full,
                            "{context}"
                        );
                        assert_eq!(
                            diagnostics.contains("remain unresolved"),
                            !full,
                            "{context}"
                        );
                        if args[0] == "diff" && different {
                            assert!(out.contains("Found 1 difference(s)"), "{context}");
                            let expected_kind = match kind {
                                "consumers" => "Consumer",
                                "plugin_configs" => "PluginConfig",
                                _ => "Upstream",
                            };
                            assert!(
                                out.contains(&format!("MODIFY {expected_kind}")),
                                "{context}"
                            );
                        }
                        assert!(!diagnostics.contains(LIVE), "{context}");
                        assert!(!diagnostics.contains(PLACEHOLDER), "{context}");
                        assert_eq!(repo.snapshot(), before, "{context}");
                        assert!(!repo.dir.path().join(".state").exists(), "{context}");
                    }
                    assert!(repo
                        .requests
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|request| request.starts_with("GET /backup ")));
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn empty_bundle_does_not_make_cached_comparisons_authoritative() {
    let consumer = r#"kind: Consumer
spec:
  id: app
  username: app
  credentials:
    keyauth: [{key: "${gh-env-secret:alloc=require}"}]
"#;
    let live = serde_json::json!({
        "consumers": [{
            "id": "app", "namespace": "ferrum", "username": "app",
            "credentials": {"keyauth": [{"key": "synthetic-cached-key"}]}
        }]
    });
    let repo = Repo::with_cache(
        &[("resources/ferrum/consumers/app.yaml", consumer)],
        vec![("ferrum".into(), live.to_string())],
        true,
    );
    let before = repo.snapshot();
    let env = [("FERRUM_CREDS_JSON", "{}")];
    let approximate = repo.run_with_env(&["diff"], &env);
    assert_eq!(approximate.status.code(), Some(0));
    assert!(stdout(&approximate).contains("MODIFY Consumer"));
    assert!(stderr(&approximate).contains("approximate"));
    assert!(!stderr(&approximate).contains("remain unresolved"));
    assert!(!stdout(&approximate).contains("synthetic-cached-key"));
    assert!(!stderr(&approximate).contains("synthetic-cached-key"));
    assert_eq!(repo.snapshot(), before);
    let strict = repo.run_with_env(&["diff", "--exit-on-drift"], &env);
    assert_eq!(strict.status.code(), Some(1));
    assert!(stderr(&strict).contains("requires an authoritative backup"));
    assert_eq!(repo.snapshot(), before);
    // --require-live needs a PR number to reach the live comparison. The child
    // has no GITHUB_TOKEN or GITHUB_REPOSITORY after env_clear(), so delivery
    // fails locally before constructing an HTTP client; no comment is posted.
    for args in [&["plan"][..], &["review", "--require-live", "--pr", "1"]] {
        let output = repo.run_with_env(args, &env);
        assert_eq!(output.status.code(), Some(1));
        assert!(!stdout(&output).contains("None (in sync)"));
        if args[0] == "plan" {
            assert!(stdout(&output).contains("Live comparison skipped: cached backup data"));
            assert!(stdout(&output).contains("SKIPPED (no live config available)"));
        } else {
            assert!(stderr(&output).contains("Cached backup data was served"));
            assert!(stderr(&output)
                .contains("trusted PR review requires a complete live gateway comparison"));
            assert!(stdout(&output).contains("Changes: Skipped"));
        }
        assert!(!stdout(&output).contains("synthetic-cached-key"));
        assert!(!stderr(&output).contains("synthetic-cached-key"));
        assert_eq!(repo.snapshot(), before);
    }
    assert_eq!(repo.snapshot(), before);
    assert!(repo
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.starts_with("GET /backup ")));
}

/// Issue #380: a live row whose backup carries a nested field this build does
/// not model is refused when apply would rewrite it, and the refusal reaches
/// the process exit status rather than only the per-namespace log.
#[cfg(unix)]
#[test]
fn apply_exits_non_zero_when_a_rewritten_row_carries_unmodeled_nested_fields() {
    // The repository moves the port, so apply would PUT the row, and that PUT
    // would reset the live row's unmodeled retry option to its default.
    let mut row = live_proxy("app", "ferrum", 9090, None);
    row["retry"] = serde_json::json!({"future_retry_option": 1});
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![("ferrum".into(), backup(serde_json::json!([row])))],
    );

    let output = repo.run(&["apply", "--auto-approve"]);

    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(
        error.contains("refusing apply for namespace `ferrum`"),
        "{error}"
    );
    assert!(
        error.contains("Proxy 'app' (namespace 'ferrum')"),
        "{error}"
    );
    assert!(error.contains(".spec.retry.future_retry_option"), "{error}");
    for request in repo.requests.lock().unwrap().iter() {
        assert!(request.starts_with("GET "), "{request}");
    }
}

/// The documented drift exit code.
fn assert_drift_exit(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected the drift exit code; stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
}

/// The documented "in sync, secrets unverified" exit code (#471).
fn assert_secrets_unverified_exit(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(SECRETS_UNVERIFIED_EXIT_CODE),
        "expected the secrets-unverified exit code; stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
    assert!(stderr(output).contains("(in sync, secrets unverified)"));
}

#[test]
fn a_spec_ownership_conflict_with_identical_fields_exits_with_the_drift_code() {
    // The issue-131 reproduction: the repo declares Proxy `app`, the live row
    // carries `api_spec_id`, and its ordinary fields match exactly. The diff
    // engine suppresses the Modify, so without the conflict in the verdict the
    // nightly monitor saw a clean run on a namespace apply refuses.
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![(
            "ferrum".to_string(),
            backup(serde_json::json!([live_proxy(
                "app",
                "ferrum",
                8080,
                Some("spec-1")
            )])),
        )],
    );

    let output = repo.run(&["diff", "--exit-on-drift"]);

    assert_drift_exit(&output);
    let out = stdout(&output);
    assert!(
        out.contains("Proxy app (ferrum) spec=spec-1")
            && out.contains("CONFLICT: also declared in this repo"),
        "the conflict must still be printed: {out}"
    );
    assert!(
        out.contains("API-spec ownership conflicts"),
        "the verdict must say why it exited: {out}"
    );

    // Without the flag, `diff` stays a report: same finding, exit 0.
    let reported = repo.run(&["diff"]);
    assert!(
        reported.status.success(),
        "stdout={} stderr={}",
        stdout(&reported),
        stderr(&reported)
    );
    assert!(
        stdout(&reported).contains("CONFLICT"),
        "{}",
        stdout(&reported)
    );
}

#[test]
fn a_spec_ownership_conflict_with_changed_fields_exits_with_the_drift_code() {
    // Same conflict, live fields deliberately different. The Modify is still
    // suppressed — the repo must not fight the spec importer — so the conflict
    // is the only thing that can carry the verdict.
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![(
            "ferrum".to_string(),
            backup(serde_json::json!([live_proxy(
                "app",
                "ferrum",
                18080,
                Some("spec-1")
            )])),
        )],
    );

    let output = repo.run(&["diff", "--exit-on-drift"]);

    assert_drift_exit(&output);
    let out = stdout(&output);
    assert!(out.contains("CONFLICT"), "{out}");
    assert!(
        !out.contains("MODIFY Proxy app"),
        "the Modify must stay suppressed; the conflict is the finding: {out}"
    );
}

#[test]
fn a_spec_ownership_conflict_survives_every_drift_alert_being_muted() {
    // `drift_alert_on` mutes categories an operator has decided are noise.
    // Two owners writing one row is not one of them.
    // `team-b` carries an ordinary managed modification, which the muted
    // config *does* suppress — that is what proves the config was loaded and
    // that the conflict is not riding along on someone else's category.
    let repo = Repo::new(
        &[
            ("resources/ferrum/proxies/app.yaml", FERRUM_PROXY),
            ("resources/team-b/proxies/other.yaml", TEAM_B_PROXY),
            (".gitforgeops/config.yaml", MUTED_DRIFT_CONFIG),
        ],
        vec![
            (
                "ferrum".to_string(),
                backup(serde_json::json!([live_proxy(
                    "app",
                    "ferrum",
                    8080,
                    Some("spec-1")
                )])),
            ),
            (
                "team-b".to_string(),
                backup(serde_json::json!([live_proxy(
                    "other", "team-b", 19090, None
                )])),
            ),
        ],
    );

    let output = repo.run(&["diff", "--exit-on-drift"]);

    assert_drift_exit(&output);
    let out = stdout(&output);
    assert!(out.contains("CONFLICT"), "{out}");
    assert!(
        out.contains("MODIFY Proxy other (team-b)"),
        "the muted category is still reported, just not alerted on: {out}"
    );
    assert!(
        out.contains("Drift detected (API-spec ownership conflicts)"),
        "the conflict must be the only category in the verdict: {out}"
    );
}

#[test]
fn an_undeclared_spec_owned_row_is_informational_and_exits_zero() {
    // The control. A spec-owned resource the repo does not declare is a stable
    // steady state: reported, never drift. Calling it drift meant any gateway
    // that ingests API specs could never report in sync.
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![(
            "ferrum".to_string(),
            backup(serde_json::json!([
                live_proxy("app", "ferrum", 8080, None),
                live_proxy("spec-app", "ferrum", 8080, Some("spec-1")),
            ])),
        )],
    );

    let output = repo.run(&["diff", "--exit-on-drift"]);

    assert!(
        output.status.success(),
        "an informational spec-owned row is not drift; stdout={} stderr={}",
        stdout(&output),
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("Proxy spec-app (ferrum) spec=spec-1"),
        "it must still be reported: {out}"
    );
    assert!(
        !out.contains("CONFLICT"),
        "the repo does not declare it: {out}"
    );
}

#[test]
fn other_namespaces_are_still_compared_alongside_a_conflict() {
    // A conflict in one namespace must not short-circuit the comparison of
    // the rest: the drift report is the only view the nightly monitor has.
    let repo = Repo::new(
        &[
            ("resources/ferrum/proxies/app.yaml", FERRUM_PROXY),
            ("resources/team-b/proxies/other.yaml", TEAM_B_PROXY),
        ],
        vec![
            (
                "ferrum".to_string(),
                backup(serde_json::json!([live_proxy(
                    "app",
                    "ferrum",
                    8080,
                    Some("spec-1")
                )])),
            ),
            (
                "team-b".to_string(),
                backup(serde_json::json!([live_proxy(
                    "other", "team-b", 19090, None
                )])),
            ),
        ],
    );

    let output = repo.run(&["diff", "--exit-on-drift"]);

    assert_drift_exit(&output);
    let out = stdout(&output);
    assert!(
        out.contains("MODIFY Proxy other (team-b)"),
        "the second namespace must still be compared: {out}"
    );
    assert!(
        out.contains("Proxy app (ferrum) spec=spec-1") && out.contains("CONFLICT"),
        "{out}"
    );
    assert!(
        out.contains("managed resources added or modified")
            && out.contains("API-spec ownership conflicts"),
        "the verdict must name both categories: {out}"
    );
}

#[cfg(unix)]
#[test]
fn plan_fails_only_for_conflicting_live_spec_ownership() {
    for (live_id, expected_code) in [("app", 1), ("spec-app", 0)] {
        let repo = Repo::new(
            &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
            vec![(
                "ferrum".to_string(),
                backup(serde_json::json!([live_proxy(
                    live_id,
                    "ferrum",
                    8080,
                    Some("spec-1")
                )])),
            )],
        );
        let output = repo.run(&["plan"]);
        let out = stdout(&output);
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{out} {}",
            stderr(&output)
        );
        assert!(out.contains("Spec-owned Resources"), "{out}");
        assert_eq!(
            out.contains("=== Apply Blockers ==="),
            expected_code == 1,
            "{out}"
        );
        if expected_code == 1 {
            assert!(
                out.contains("API-spec ownership conflicts block apply in namespace(s): ferrum"),
                "{out}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn malformed_backup_namespaces_refuse_diff_plan_and_apply_without_mutations() {
    for requested in ["ferrum", "team-b"] {
        for namespace in [None, Some("foreign")] {
            let mut row = live_proxy("app", requested, 8080, None);
            match namespace {
                Some(value) => row["namespace"] = value.into(),
                None => {
                    row.as_object_mut().unwrap().remove("namespace");
                }
            }
            let path = format!("resources/{requested}/proxies/app.yaml");
            let repo = Repo::new(
                &[(&path, FERRUM_PROXY)],
                vec![(requested.into(), backup(serde_json::json!([row])))],
            );
            for args in [&["diff"][..], &["plan"], &["apply", "--auto-approve"]] {
                let output = repo.run(args);
                assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
                let error = stderr(&output);
                assert!(error.contains("namespace-scoped backup"), "{error}");
                assert!(error.contains("response identifiers withheld"), "{error}");
                assert!(!stdout(&output).contains("DELETE Proxy"));
            }
            for request in repo.requests.lock().unwrap().iter() {
                assert!(request.starts_with("GET "), "{request}");
            }
        }
    }
}

/// The first backup carries a previously unknown live credential and reflects
/// it in a foreign row's id. Namespace validation runs before admission, so the
/// error must withhold that id without relying on a prior registered snapshot.
#[cfg(unix)]
#[test]
fn first_backup_namespace_refusal_withholds_reflected_live_credentials() {
    const SECRET: &str = "Zq7-first-backup-canary-94b2";
    let body = serde_json::json!({
        "proxies": [live_proxy(SECRET, "foreign", 8080, None)],
        "consumers": [{
            "id": "live-consumer", "namespace": "ferrum", "username": "client",
            "credentials": {"keyauth": [{"key": SECRET}]},
        }],
        "upstreams": [],
        "plugin_configs": [],
    })
    .to_string();
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![("ferrum".to_string(), body)],
    );
    for args in [
        &["diff"][..],
        &["diff", "--format", "json"],
        &["plan"],
        &["plan", "--format", "json"],
        &["apply", "--auto-approve"],
    ] {
        let output = repo.run(args);
        let shown = format!("{}{}", stdout(&output), stderr(&output));
        assert_eq!(output.status.code(), Some(1), "{args:?}: {shown}");
        assert!(shown.contains("namespace-scoped backup"), "{shown}");
        assert!(shown.contains("response identifiers withheld"), "{shown}");
        assert!(!shown.contains(SECRET), "{args:?}: {shown}");
    }
    let requests = repo.requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("GET /backup "))
            .count(),
        5,
        "each CLI run must refuse its first backup"
    );
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
}

#[cfg(unix)]
#[test]
fn duplicate_backup_identities_refuse_cli_comparison_and_mutation() {
    use super::live_duplicate_tests::{duplicate_backup, KINDS, SECRET};

    for (section, _) in KINDS {
        for namespace in ["ferrum", "team-b"] {
            let path = format!("resources/{namespace}/proxies/app.yaml");
            let repo = Repo::new(
                &[(&path, FERRUM_PROXY)],
                vec![(
                    namespace.into(),
                    duplicate_backup(section, namespace).to_string(),
                )],
            );
            for args in [
                &["diff", "--exit-on-drift"][..],
                &["diff", "--format", "json", "--exit-on-drift"],
                &["plan"],
                &["plan", "--format", "json"],
                &["apply", "--auto-approve", "--allow-large-prune"],
                &["review", "--require-live", "--pr", "1"],
                &["review"],
            ] {
                let output = repo.run_with_env(args, &[("FERRUM_NAMESPACE", namespace)]);
                let out = stdout(&output);
                let err = stderr(&output);
                let optional_review = args == ["review"];
                assert_eq!(
                    output.status.code(),
                    Some(i32::from(!optional_review)),
                    "{out}\n{err}"
                );
                assert!(err.contains("duplicate resource key"), "{out}\n{err}");
                assert!(
                    !out.contains(SECRET) && !err.contains(SECRET),
                    "{out}\n{err}"
                );
                if args[0] == "review" {
                    assert!(
                        out.contains("backup contained duplicate resource identities"),
                        "{out}"
                    );
                    assert!(out.contains("Live gateway comparison skipped"), "{out}");
                }
            }
            let requests = repo.requests.lock().unwrap();
            assert!(requests
                .iter()
                .any(|request| request.starts_with("GET /backup")));
            assert!(requests.iter().all(|request| request.starts_with("GET ")));
        }
    }
}

#[test]
fn namespace_filter_does_not_fetch_an_unselected_duplicate_backup() {
    use super::live_duplicate_tests::{duplicate_backup, KINDS};

    for (section, _) in KINDS {
        let repo = Repo::new(
            &[
                ("resources/ferrum/proxies/app.yaml", FERRUM_PROXY),
                ("resources/team-b/proxies/other.yaml", TEAM_B_PROXY),
            ],
            vec![
                (
                    "ferrum".into(),
                    backup(serde_json::json!([live_proxy("app", "ferrum", 8080, None)])),
                ),
                (
                    "team-b".into(),
                    duplicate_backup(section, "team-b").to_string(),
                ),
            ],
        );
        let output = repo.run_with_env(
            &["diff", "--exit-on-drift"],
            &[("FERRUM_NAMESPACE", "ferrum")],
        );
        assert!(
            output.status.success(),
            "{} {}",
            stdout(&output),
            stderr(&output)
        );
        let requests = repo.requests.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(requests.iter().all(|request| !request.contains("team-b")));
    }
}

#[cfg(unix)]
#[test]
fn plan_and_review_preview_adoption_and_its_delete_fence_in_both_modes() {
    for mode in ["shared", "exclusive"] {
        let config = format!(
            r#"version: 1
environments:
  staging:
    ownership:
      mode: {mode}
      namespaces: [ferrum]
"#
        );
        for cached in [false, true] {
            let repo = Repo::with_cache(
                &[
                    ("resources/ferrum/proxies/app.yaml", FERRUM_PROXY),
                    (".gitforgeops/config.yaml", &config),
                ],
                vec![(
                    "ferrum".into(),
                    backup(serde_json::json!([live_proxy("app", "ferrum", 8080, None)])),
                )],
                cached,
            );
            let before = repo.snapshot();
            for command in ["plan", "review"] {
                let output = repo.run(&[command]);
                let out = stdout(&output);
                assert!(output.status.success(), "{out} {}", stderr(&output));
                assert_eq!(out.contains("ADOPT Proxy"), !cached, "{out}");
                assert!(!out.contains("None (in sync)"), "{out}");
                if !cached {
                    assert!(out.contains("delete fence"), "{out}");
                    assert!(out.contains("idempotent PUT"), "{out}");
                    assert!(out.contains("without a PUT"), "{out}");
                }
            }
            assert_eq!(before, repo.snapshot());
            for request in repo.requests.lock().unwrap().iter() {
                assert!(request.starts_with("GET /backup "), "{request}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn ownership_preview_excludes_managed_and_spec_owned_rows_and_shows_pending_assertions() {
    use gitforgeops::diff::resource_diff::state_key;
    use gitforgeops::state::StateFile;

    for situation in [
        "managed",
        "pending",
        "spec-owned",
        "different",
        "full-replace",
    ] {
        let mut state = StateFile::default();
        let key = state_key("ferrum", "Proxy", "app");
        if situation == "managed" {
            state.resources.insert(key.clone(), "managed:v1".into());
        }
        if situation == "pending" {
            state.pending_creates.insert(key);
        }
        let state_json = serde_json::to_string(&state).unwrap();
        let mut files = vec![
            ("resources/ferrum/proxies/app.yaml", FERRUM_PROXY),
            (".state/default.json", state_json.as_str()),
        ];
        if situation == "full-replace" {
            files.push((
                ".gitforgeops/config.yaml",
                r#"version: 1
environments:
  default:
    apply_strategy: full_replace
    ownership:
      mode: exclusive
      namespaces: [ferrum]
"#,
            ));
        }
        let row = live_proxy(
            "app",
            "ferrum",
            if situation == "different" { 9090 } else { 8080 },
            (situation == "spec-owned").then_some("spec-1"),
        );
        let repo = Repo::new(
            &files,
            vec![("ferrum".into(), backup(serde_json::json!([row])))],
        );
        let before = repo.snapshot();
        for command in ["plan", "review"] {
            let output = repo.run(&[command]);
            let out = stdout(&output);
            assert!(!out.contains("ADOPT Proxy"), "{situation}: {out}");
            if situation == "pending" {
                let action = if command == "plan" {
                    "MODIFY Proxy app"
                } else {
                    "| Modify |"
                };
                assert!(out.contains(action), "{out}");
                assert!(!out.contains("None (in sync)"), "{out}");
            }
        }
        assert_eq!(before, repo.snapshot());
    }
}

// These fixtures represent resources after an ordinary successful apply. Keep
// attribution present so the tests isolate their intended credential/ownership
// drift rather than the first-upgrade label backfill.
fn label_live_fixture(live: &mut serde_json::Value) {
    for kind in ["proxies", "consumers", "upstreams", "plugin_configs"] {
        if let Some(items) = live.get_mut(kind).and_then(serde_json::Value::as_array_mut) {
            for item in items {
                item["labels"] = serde_json::json!({"provisioned-by":"ferrum-edge-git-forge-ops"});
            }
        }
    }
}

// --- Viewer credential: GET /config/export ------------------------------------

/// Signing key for viewer-credential runs. The stub ignores the token.
const VIEWER_SECRET: &str = "diff-exit-test-viewer-secret-32-chars";

pub(super) const EXPORT_KEY_ID: &str = "0123456789abcdef";

/// Repository consumer with a brokered keyauth key. No bundle is loaded, so
/// the key stays an unresolved placeholder, as in the drift check.
pub(super) const KEYAUTH_CONSUMER: &str = r#"kind: Consumer
spec:
  id: "app"
  username: "app"
  credentials:
    keyauth: [{key: "${gh-env-secret:alloc=require}"}]
"#;

fn fingerprint(digit: char) -> String {
    format!("hmac-sha256:{}", digit.to_string().repeat(64))
}

/// One `GET /config/export` document for namespace `ferrum`: Consumer `app`
/// with one fingerprinted keyauth key per digit.
pub(super) fn config_export(key_id: &str, keys: &[char]) -> String {
    let keyauth: Vec<serde_json::Value> = keys
        .iter()
        .map(|digit| serde_json::json!({ "key": fingerprint(*digit) }))
        .collect();
    serde_json::json!({
        "version": "1",
        "ferrum_version": "0.9.10",
        "source": "database",
        "namespace": "ferrum",
        "redaction": {
            "fingerprint_algorithm": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
            "fingerprint_key_id": key_id,
        },
        "counts": { "proxies": 0, "consumers": 1, "plugin_configs": 0, "upstreams": 0 },
        "proxies": [],
        "consumers": [{
            "id": "app",
            "namespace": "ferrum",
            "username": "app",
            "labels": { "provisioned-by": "ferrum-edge-git-forge-ops" },
            "credentials": { "keyauth": keyauth },
            "hidden_credentials_fingerprint": fingerprint('f'),
        }],
        "plugin_configs": [],
        "upstreams": [],
    })
    .to_string()
}

/// A repository whose `ferrum` namespace is served as `export`.
fn export_repo(export: String, cached: bool) -> Repo {
    Repo::with_cache(
        &[("resources/ferrum/consumers/app.yaml", KEYAUTH_CONSUMER)],
        vec![("ferrum".to_string(), export)],
        cached,
    )
}

/// The viewer secret set and the admin secret blanked (blank reads as unset),
/// so a request that needed the admin credential could not be made.
pub(super) const VIEWER_ONLY: [(&str, &str); 2] = [
    ("FERRUM_ADMIN_JWT_VIEWER_SECRET", VIEWER_SECRET),
    ("FERRUM_ADMIN_JWT_SECRET", ""),
];

#[test]
fn first_export_namespace_refusal_withholds_response_identifiers() {
    const SECRET: &str = "Zq7-first-export-canary-94b2";
    let mut export: serde_json::Value =
        serde_json::from_str(&config_export(EXPORT_KEY_ID, &['a'])).unwrap();
    export["consumers"][0]["id"] = SECRET.into();
    export["consumers"][0]["namespace"] = "foreign".into();
    let repo = export_repo(export.to_string(), false);
    for args in [&["diff"][..], &["diff", "--format", "json"]] {
        let output = repo.run_with_env(args, &VIEWER_ONLY);
        let shown = format!("{}{}", stdout(&output), stderr(&output));
        assert_eq!(output.status.code(), Some(1), "{shown}");
        assert!(shown.contains("configuration export"), "{shown}");
        assert!(shown.contains("response identifiers withheld"), "{shown}");
        assert!(!shown.contains(SECRET), "{shown}");
    }
    let requests = repo.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| request.starts_with("GET /config/export ")));
}

#[test]
fn a_viewer_diff_reads_the_export_and_does_not_call_unverified_secrets_in_sync() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);

    // Unverified secrets keep --exit-on-drift from returning 0, but with no
    // drift in an alerted category the run is neither drift (2) nor a failed
    // check (1): it exits with the dedicated secrets-unverified code (#471).
    let output = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);

    assert_secrets_unverified_exit(&output);
    assert!(stdout(&output).contains("Fingerprinted secret fields were not verified"));
    assert!(stderr(&output).contains("cannot compute the fingerprint"));
    assert!(!stdout(&output).contains("Configuration is in sync."));

    let accepted = ["diff", "--exit-on-drift", "--accept-unverified-secrets"];
    let output = repo.run_with_env(&accepted, &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!stderr(&output).contains("secrets unverified"));

    // Without --exit-on-drift the exit code is unchanged.
    let output = repo.run_with_env(&["diff", "--format", "json"], &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["in_sync"], false);
    assert_eq!(report["live_source"], "config_export");
    assert_eq!(report["secret_fingerprints"]["verified"], false);

    let json = ["diff", "--exit-on-drift", "--format", "json"];
    let output = repo.run_with_env(&json, &VIEWER_ONLY);
    assert_secrets_unverified_exit(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["in_sync"], false);
    assert_eq!(report["diff_count"], 0);

    let requests = repo.requests.lock().unwrap();
    assert!(!requests.is_empty());
    for request in requests.iter() {
        assert!(request.starts_with("GET /config/export "), "{request}");
    }
}

#[test]
fn a_viewer_diff_still_reports_a_credential_the_repository_does_not_declare() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a', 'b']), false);

    // Drift found on a fresh read is real: it keeps the drift exit code even
    // though the declared key itself stays unverified.
    let output = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);

    assert_drift_exit(&output);
    let out = stdout(&output);
    assert!(out.contains("MODIFY Consumer app (ferrum)"), "{out}");
    assert!(out.contains("credentials: [REDACTED] -> [REDACTED]"));
    assert!(!out.contains("hmac-sha256:"), "{out}");
    assert!(!stderr(&output).contains("secrets unverified"));

    let accepted = ["diff", "--exit-on-drift", "--accept-unverified-secrets"];
    assert_drift_exit(&repo.run_with_env(&accepted, &VIEWER_ONLY));
}

#[test]
fn drift_in_a_cached_export_is_still_not_authoritative() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a', 'b']), true);

    let output = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("requires an authoritative configuration export"));
}

#[test]
fn a_fingerprint_baseline_detects_a_secret_changed_between_exports() {
    let baseline_dir = TempDir::new().unwrap();
    let baseline = baseline_dir.path().join("fingerprints.json");
    let path = baseline.to_str().unwrap();

    let recorded = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);
    let write = ["diff", "--write-fingerprint-baseline", path];
    let first = recorded.run_with_env(&write, &VIEWER_ONLY);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert!(baseline.exists());
    assert!(stderr(&first).contains("Recorded secret fingerprints for 1 namespace(s)"));

    let compare = ["diff", "--exit-on-drift", "--fingerprint-baseline", path];
    let unchanged = recorded.run_with_env(&compare, &VIEWER_ONLY);
    assert_eq!(unchanged.status.code(), Some(0), "{}", stderr(&unchanged));
    assert!(stdout(&unchanged).contains("Configuration is in sync."));

    let rotated = export_repo(config_export(EXPORT_KEY_ID, &['c']), false);
    let changed = rotated.run_with_env(&compare, &VIEWER_ONLY);
    assert_drift_exit(&changed);
    let out = stdout(&changed);
    assert!(
        out.contains("CHANGED Consumer app (ferrum) /credentials/keyauth/0/key"),
        "{out}"
    );
    assert!(out.contains("managed secrets changed since the fingerprint baseline"));

    let rekeyed = export_repo(config_export("fedcba9876543210", &['c']), false);
    let not_comparable = rekeyed.run_with_env(&compare, &VIEWER_ONLY);
    // A key change invalidates the baseline the operator supplied, so this is a
    // failed check (1), not the non-blocking secrets-unverified code (6).
    assert_eq!(
        not_comparable.status.code(),
        Some(1),
        "{}",
        stderr(&not_comparable)
    );
    assert!(stderr(&not_comparable).contains("fingerprint key changed"));
    assert!(stderr(&not_comparable).contains("could not verify them"));
    assert!(stdout(&not_comparable).contains("were not verified"));

    // Explicit acceptance still maps the invalidated baseline to 0.
    let accepted = [
        "diff",
        "--exit-on-drift",
        "--fingerprint-baseline",
        path,
        "--accept-unverified-secrets",
    ];
    assert_eq!(
        rekeyed.run_with_env(&accepted, &VIEWER_ONLY).status.code(),
        Some(0)
    );
}

#[test]
fn a_missing_fingerprint_baseline_file_is_a_failed_check_not_unverified_secrets() {
    // Passing --fingerprint-baseline names the verification control the
    // operator wants. When the file it names does not exist, that control did
    // not run, so the run fails (1) rather than reporting the no-baseline
    // warning code (6).
    let baseline_dir = TempDir::new().unwrap();
    let baseline = baseline_dir.path().join("missing.json");
    let path = baseline.to_str().unwrap();
    assert!(!baseline.exists());
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);

    let args = ["diff", "--exit-on-drift", "--fingerprint-baseline", path];
    let output = repo.run_with_env(&args, &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("does not exist yet"));
    assert!(stderr(&output).contains("could not verify them"));

    // Explicit acceptance still maps it to 0.
    let accepted = [
        "diff",
        "--exit-on-drift",
        "--fingerprint-baseline",
        path,
        "--accept-unverified-secrets",
    ];
    assert_eq!(
        repo.run_with_env(&accepted, &VIEWER_ONLY).status.code(),
        Some(0)
    );
}

#[test]
fn a_refused_baseline_write_with_unverified_secrets_is_a_failed_check() {
    // A run that would otherwise be only "secrets unverified" (6) must still
    // fail (1) when its --write-fingerprint-baseline is refused. Exercises the
    // SecretsUnverified branch specifically: the live extra credential is muted
    // by drift_alert_on, so has_drift() is false, but the refused write is a
    // real failure. The declared keyauth key stays unverified because no
    // --fingerprint-baseline was read.
    let baseline_dir = TempDir::new().unwrap();
    let next = baseline_dir.path().join("next.json");
    let next_path = next.to_str().unwrap();
    let repo = Repo::new(
        &[
            ("resources/ferrum/consumers/app.yaml", KEYAUTH_CONSUMER),
            (".gitforgeops/config.yaml", MUTED_DRIFT_CONFIG),
        ],
        vec![(
            "ferrum".to_string(),
            config_export(EXPORT_KEY_ID, &['a', 'b']),
        )],
    );

    let write = [
        "diff",
        "--exit-on-drift",
        "--write-fingerprint-baseline",
        next_path,
    ];
    let output = repo.run_with_env(&write, &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("refusing to write a fingerprint baseline"));
    assert!(!next.exists());

    // Without the refused write, the same unverified read exits 6. This proves
    // the refusal, not ordinary drift, is what fails the run.
    let unverified = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);
    assert_secrets_unverified_exit(&unverified);
}

#[test]
fn a_baseline_is_not_recorded_from_a_drifted_run_without_force() {
    let baseline_dir = TempDir::new().unwrap();
    let baseline = baseline_dir.path().join("fingerprints.json");
    let next = baseline_dir.path().join("next.json");
    let path = baseline.to_str().unwrap();
    let next_path = next.to_str().unwrap();

    let recorded = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);
    let write = ["diff", "--write-fingerprint-baseline", path];
    let first = recorded.run_with_env(&write, &VIEWER_ONLY);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));

    let rotated = export_repo(config_export(EXPORT_KEY_ID, &['c']), false);
    let rewrite = [
        "diff",
        "--fingerprint-baseline",
        path,
        "--write-fingerprint-baseline",
        next_path,
    ];
    let refused = rotated.run_with_env(&rewrite, &VIEWER_ONLY);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("refusing to write a fingerprint baseline"));
    assert!(stdout(&refused).contains("CHANGED Consumer app (ferrum)"));
    assert!(!next.exists());

    let mut forced = rewrite.to_vec();
    forced.push("--force-baseline");
    let output = rotated.run_with_env(&forced, &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(next.exists());
}

#[test]
fn a_baseline_inside_the_worktree_is_warned_about() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);
    std::fs::create_dir(repo.dir.path().join(".git")).unwrap();

    let args = ["diff", "--fingerprint-baseline", "fingerprints.json"];
    let output = repo.run_with_env(&args, &VIEWER_ONLY);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).contains("is inside the git worktree"));
}

#[test]
fn a_credential_less_consumer_is_not_in_sync_without_a_baseline() {
    // Edge hides basicauth and custom credentials behind one fingerprint per
    // consumer, so a credential added out of band to a consumer the
    // repository declares without credentials is invisible to a comparison.
    let consumer = "kind: Consumer\nspec:\n  id: \"app\"\n  username: \"app\"\n";
    let export = serde_json::json!({
        "version": "1",
        "ferrum_version": "0.9.10",
        "source": "database",
        "namespace": "ferrum",
        "redaction": {
            "fingerprint_algorithm": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
            "fingerprint_key_id": EXPORT_KEY_ID,
        },
        "counts": { "proxies": 0, "consumers": 1, "plugin_configs": 0, "upstreams": 0 },
        "proxies": [],
        "consumers": [{
            "id": "app",
            "namespace": "ferrum",
            "username": "app",
            "labels": { "provisioned-by": "ferrum-edge-git-forge-ops" },
            "credentials": {},
            "hidden_credentials_fingerprint": fingerprint('9'),
        }],
        "plugin_configs": [],
        "upstreams": [],
    })
    .to_string();
    let repo = Repo::new(
        &[("resources/ferrum/consumers/app.yaml", consumer)],
        vec![("ferrum".to_string(), export)],
    );

    let output = repo.run_with_env(&["diff", "--format", "json"], &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["in_sync"], false);
    assert_eq!(report["diff_count"], 0);
    assert_eq!(report["secret_fingerprints"]["verified"], false);
    assert_eq!(report["secret_fingerprints"]["uncompared_fields"], 1);

    let text = repo.run_with_env(&["diff"], &VIEWER_ONLY);
    assert!(!stdout(&text).contains("Configuration is in sync."));
    let strict = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);
    assert_secrets_unverified_exit(&strict);
}

#[test]
fn a_cached_export_is_never_reported_as_in_sync_or_recorded() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a']), true);
    let baseline_dir = TempDir::new().unwrap();
    let baseline = baseline_dir.path().join("fingerprints.json");
    let path = baseline.to_str().unwrap();

    let strict = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);
    assert_eq!(strict.status.code(), Some(1));
    assert!(stderr(&strict).contains("requires an authoritative configuration export"));

    let write = ["diff", "--write-fingerprint-baseline", path];
    let refused = repo.run_with_env(&write, &VIEWER_ONLY);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("refusing to write a fingerprint baseline"));
    assert!(!baseline.exists());

    let report = repo.run_with_env(&["diff"], &VIEWER_ONLY);
    assert_eq!(report.status.code(), Some(0));
    assert!(stderr(&report).contains("approximate"));
    assert!(stdout(&report).contains("Authoritative sync status is unavailable"));
}

#[test]
fn without_a_viewer_secret_diff_falls_back_to_the_admin_backup() {
    let repo = Repo::new(
        &[("resources/ferrum/consumers/app.yaml", KEYAUTH_CONSUMER)],
        vec![("ferrum".to_string(), backup(serde_json::json!([])))],
    );

    let refused = repo.run(&["diff", "--fingerprint-baseline", "fingerprints.json"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("need FERRUM_ADMIN_JWT_VIEWER_SECRET"));
    for flag in ["--force-baseline", "--accept-unverified-secrets"] {
        let refused = repo.run(&["diff", "--exit-on-drift", flag]);
        assert_eq!(refused.status.code(), Some(1), "{flag}");
        assert!(stderr(&refused).contains("need FERRUM_ADMIN_JWT_VIEWER_SECRET"));
    }
    assert!(repo.requests.lock().unwrap().is_empty());

    let report = repo.run(&["diff"]);
    assert_eq!(report.status.code(), Some(0), "{}", stderr(&report));
    let requests = repo.requests.lock().unwrap();
    assert!(!requests.is_empty());
    for request in requests.iter() {
        assert!(request.starts_with("GET /backup "), "{request}");
    }
}

/// One `GET /config/export` document for namespace `ferrum` holding plugin
/// `otel` with `config`.
fn plugin_export(config: serde_json::Value) -> String {
    serde_json::json!({
        "version": "1",
        "ferrum_version": "0.9.10",
        "source": "database",
        "namespace": "ferrum",
        "redaction": {
            "fingerprint_algorithm": "hmac-sha256",
            "fingerprint_prefix": "hmac-sha256:",
            "fingerprint_key_id": EXPORT_KEY_ID,
        },
        "counts": { "proxies": 0, "consumers": 0, "plugin_configs": 1, "upstreams": 0 },
        "proxies": [],
        "consumers": [],
        "plugin_configs": [{
            "id": "otel",
            "namespace": "ferrum",
            "plugin_name": "otel_tracing",
            "scope": "global",
            "labels": { "provisioned-by": "ferrum-edge-git-forge-ops" },
            "config": config,
        }],
        "upstreams": [],
    })
    .to_string()
}

/// Repository plugin `otel` with `config`, as YAML.
fn plugin_yaml(config: serde_json::Value) -> String {
    serde_json::json!({
        "kind": "PluginConfig",
        "spec": {
            "id": "otel",
            "plugin_name": "otel_tracing",
            "scope": "global",
            "config": config,
        },
    })
    .to_string()
}

#[test]
fn a_bundle_resolved_placeholder_stays_uncompared() {
    // `service_label` is secret-bearing only because the repository brokers
    // it. With the bundle loaded the desired value is the resolved string, so
    // the location must come from the configuration before resolution.
    let placeholder = "${gh-env-secret:alloc=require}";
    let config = serde_json::json!({ "service_label": placeholder, "protocol": "grpc" });
    let live = serde_json::json!({ "service_label": fingerprint('e'), "protocol": "grpc" });
    let repo = Repo::new(
        &[("resources/ferrum/plugins/otel.yaml", &plugin_yaml(config))],
        vec![("ferrum".to_string(), plugin_export(live))],
    );
    let slot = "ferrum/otel/@plugin/otel_tracing/config/service_label";
    let bundle = serde_json::json!({ "FERRUM_CREDS_BUNDLE": { slot: "resolved-label-0001" } });
    let bundle = bundle.to_string();
    let mut env: Vec<(&str, &str)> = VIEWER_ONLY.to_vec();
    env.push(("FERRUM_CREDS_JSON", &bundle));

    let args = ["diff", "--exit-on-drift", "--accept-unverified-secrets"];
    let output = repo.run_with_env(&args, &env);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!stdout(&output).contains("MODIFY"));
    assert!(!stdout(&output).contains("resolved-label-0001"));
}

#[test]
fn a_whole_value_fingerprinted_around_a_secret_is_never_accepted() {
    let placeholder = "${gh-env-secret:alloc=require}";
    let headers = serde_json::json!({ "x-api-key": placeholder, "x-trace": "trace-enabled" });
    let config = serde_json::json!({ "headers": headers });
    let live = serde_json::json!({ "headers": fingerprint('c') });
    let repo = Repo::new(
        &[("resources/ferrum/plugins/otel.yaml", &plugin_yaml(config))],
        vec![("ferrum".to_string(), plugin_export(live))],
    );

    let args = ["diff", "--exit-on-drift", "--accept-unverified-secrets"];
    let output = repo.run_with_env(&args, &VIEWER_ONLY);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("--accept-unverified-secrets does not cover this"));
    assert!(stderr(&output).contains("fingerprinted 1 whole value(s)"));

    // Hidden non-secret contents are not "only secrets unverified": the
    // dedicated non-blocking code never covers them.
    let output = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(!stderr(&output).contains("secrets unverified"));

    let json = repo.run_with_env(&["diff", "--format", "json"], &VIEWER_ONLY);
    let report: serde_json::Value = serde_json::from_str(&stdout(&json)).unwrap();
    assert_eq!(report["in_sync"], false);
    assert_eq!(report["secret_fingerprints"]["masked_ancestor_fields"], 1);
    assert_eq!(report["secret_fingerprints"]["authoritative"], false);
}

/// Brokered secrets shorter than eight bytes are refused at resolution: the
/// refusal names the slot and never the value.
#[test]
fn a_short_brokered_value_is_refused_by_slot() {
    let placeholder = "${gh-env-secret:alloc=require}";
    let config = serde_json::json!({ "service_label": placeholder, "protocol": "grpc" });
    let live = serde_json::json!({ "service_label": fingerprint('e'), "protocol": "grpc" });
    let repo = Repo::new(
        &[("resources/ferrum/plugins/otel.yaml", &plugin_yaml(config))],
        vec![("ferrum".to_string(), plugin_export(live))],
    );
    let slot = "ferrum/otel/@plugin/otel_tracing/config/service_label";
    let bundle = serde_json::json!({ "FERRUM_CREDS_BUNDLE": { slot: "s3cr3t!" } }).to_string();
    let mut env: Vec<(&str, &str)> = VIEWER_ONLY.to_vec();
    env.push(("FERRUM_CREDS_JSON", &bundle));

    let output = repo.run_with_env(&["diff", "--accept-unverified-secrets"], &env);
    let shown = format!("{}{}", stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(1), "{shown}");
    assert!(shown.contains(slot), "{shown}");
    assert!(shown.contains("shorter than 8 bytes"), "{shown}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
}

/// A token in the environment shorter than eight bytes is refused by name
/// before anything runs.
#[test]
fn a_short_environment_token_is_refused_by_name() {
    let repo = export_repo(config_export(EXPORT_KEY_ID, &['a']), false);
    let mut env: Vec<(&str, &str)> = VIEWER_ONLY.to_vec();
    env.push(("GITHUB_TOKEN", "abc"));
    let output = repo.run_with_env(&["diff"], &env);
    let shown = format!("{}{}", stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(1), "{shown}");
    assert!(
        shown.contains("GITHUB_TOKEN holds a secret shorter than 8 bytes"),
        "{shown}"
    );
}

/// A secret quoted through `safe()` reaches the sink in sanitized form
/// (`##[` broken up, U+2028 replaced). The diff printer must still never
/// show it.
#[test]
fn a_secret_sanitized_on_its_way_to_the_sink_is_still_removed() {
    for secret in ["Q7##[x9!-key", "zq7\u{2028}line-sep-key"] {
        let placeholder = "${gh-env-secret:alloc=require}";
        let config = serde_json::json!({ "service_label": placeholder, "protocol": "grpc" });
        let live = serde_json::json!({ "service_label": fingerprint('e'), "protocol": "grpc" });
        let mut export: serde_json::Value = serde_json::from_str(&plugin_export(live)).unwrap();
        export["proxies"] = serde_json::json!([{
            "id": secret,
            "namespace": "ferrum",
            "listen_path": "/reflected",
            "backend_scheme": "http",
            "backend_host": "backend.internal",
            "backend_port": 8080,
        }]);
        export["counts"]["proxies"] = serde_json::json!(1);
        let repo = Repo::new(
            &[("resources/ferrum/plugins/otel.yaml", &plugin_yaml(config))],
            vec![("ferrum".to_string(), export.to_string())],
        );
        let slot = "ferrum/otel/@plugin/otel_tracing/config/service_label";
        let bundle = serde_json::json!({ "FERRUM_CREDS_BUNDLE": { slot: secret } }).to_string();
        let mut env: Vec<(&str, &str)> = VIEWER_ONLY.to_vec();
        env.push(("FERRUM_CREDS_JSON", &bundle));

        let output = repo.run_with_env(&["diff", "--accept-unverified-secrets"], &env);
        let shown = format!("{}{}", stdout(&output), stderr(&output));
        assert!(shown.contains("Proxy"), "{shown}");
        for leaked in ["Q7##", "x9!-key", "line-sep-key"] {
            assert!(!shown.contains(leaked), "{leaked}: {shown}");
        }
    }
}

/// A resolved value that equals a fixed report key must not rename that key
/// in JSON output; the value itself is still scrubbed wherever it appears.
#[test]
fn a_secret_equal_to_a_report_key_keeps_the_json_contract() {
    let placeholder = "${gh-env-secret:alloc=require}";
    let config = serde_json::json!({ "service_label": placeholder, "protocol": "grpc" });
    let live = serde_json::json!({ "service_label": fingerprint('e'), "protocol": "grpc" });
    let repo = Repo::new(
        &[("resources/ferrum/plugins/otel.yaml", &plugin_yaml(config))],
        vec![("ferrum".to_string(), plugin_export(live))],
    );
    let slot = "ferrum/otel/@plugin/otel_tracing/config/service_label";
    let bundle = serde_json::json!({ "FERRUM_CREDS_BUNDLE": { slot: "live_source" } }).to_string();
    let mut env: Vec<(&str, &str)> = VIEWER_ONLY.to_vec();
    env.push(("FERRUM_CREDS_JSON", &bundle));

    let args = ["diff", "--format", "json", "--accept-unverified-secrets"];
    let output = repo.run_with_env(&args, &env);
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    for key in ["live_source", "in_sync", "namespace", "diff_count"] {
        assert!(report.get(key).is_some(), "{key} missing: {report}");
    }
    assert!(
        !stdout(&output).contains("\"[REDACTED]\":"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn diff_refuses_short_live_credentials_without_displaying_them() {
    let live = serde_json::json!({"proxies": [], "consumers": [{
        "id": "live-consumer", "namespace": "ferrum", "username": "client",
        "credentials": {"keyauth": [{"key": "Q7short"}]}
    }], "upstreams": [], "plugin_configs": []})
    .to_string();
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![("ferrum".to_string(), live)],
    );
    let output = repo.run(&["diff"]);
    let shown = format!("{}{}", stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(1), "{shown}");
    assert!(shown.contains("shorter than 8 bytes"), "{shown}");
    // The refusal names the resource and field path, never the value.
    assert!(
        shown.contains("Consumer ferrum/live-consumer credentials.keyauth[0].key"),
        "{shown}"
    );
    assert!(!shown.contains("Q7short"), "{shown}");
}

/// Issue #605: a short live value that only the key-name heuristics flag (a
/// `request_transformer` header name under `key`) is an ordinary setting,
/// not a credential. It does not refuse the run.
#[test]
fn diff_tolerates_short_live_settings_only_heuristics_flag() {
    const KEY: &str = "Q7-live-consumer-key-0605";
    let live = serde_json::json!({"proxies": [], "consumers": [{
        "id": "live-consumer", "namespace": "ferrum", "username": "client",
        "credentials": {"keyauth": [{"key": KEY}]}
    }], "upstreams": [], "plugin_configs": [{
        "id": "transform", "namespace": "ferrum", "plugin_name": "request_transformer",
        "scope": "global", "config": {"key": "X-Env", "extra_headers": {"x-tier": "gold"}}
    }]})
    .to_string();
    let repo = Repo::new(
        &[("resources/ferrum/proxies/app.yaml", FERRUM_PROXY)],
        vec![("ferrum".to_string(), live)],
    );
    let output = repo.run(&["diff"]);
    let shown = format!("{}{}", stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(0), "{shown}");
    assert!(!shown.contains("shorter than 8 bytes"), "{shown}");
    assert!(!shown.contains(KEY), "{shown}");
}

#[test]
fn admin_diff_uses_cryptographic_basicauth_bindings_and_catches_reseed_and_oob_drift() {
    use gitforgeops::config::schema::Consumer;
    use gitforgeops::config::GatewayConfig;
    use gitforgeops::diff::{
        align_verified_basicauth_bindings, compute_consumer_basicauth_bindings, compute_diff,
        mask_indeterminate_secret_values, state_key,
    };
    use gitforgeops::secrets::report_secrets_lenient;
    use gitforgeops::state::StateFile;
    use std::collections::BTreeMap;

    let valid_hash = format!("hmac_sha256:{}", "a".repeat(64));
    let other_hash = format!("hmac_sha256:{}", "b".repeat(64));
    let consumer_with = |creds: serde_json::Value| {
        let mut cfg = GatewayConfig::default();
        let consumer: Consumer = serde_json::from_value(serde_json::json!({
            "id": "app",
            "namespace": "ferrum",
            "username": "app",
            "credentials": creds,
        }))
        .unwrap();
        cfg.consumers.push(consumer);
        cfg
    };

    let desired = consumer_with(serde_json::json!({
        "basicauth": [{"password": "resolved-plaintext-password-012345"}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    let live = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": valid_hash}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));

    // Without a recorded binding, raw diff reports drift (fail-closed).
    assert_eq!(
        compute_diff(&desired, &live).unwrap().len(),
        1,
        "missing basicauth binding must surface drift"
    );

    // Record the non-secret cryptographic binding from the applied (desired, live) pair.
    let key = gitforgeops::diff::resource_diff::state_key("ferrum", "Consumer", "app");
    let binding = compute_consumer_basicauth_bindings(&desired.consumers[0], &live.consumers[0])
        .expect("valid plaintext/hash pair produces a binding");
    assert!(!binding[0].contains("resolved-plaintext-password-012345"));
    assert!(!binding[0].contains(&valid_hash));
    let mut bindings = BTreeMap::new();
    bindings.insert(key, binding);

    // Matching (desired password, live hash, recorded binding) converges cleanly.
    let mut aligned_live = live.clone();
    align_verified_basicauth_bindings(&desired, &mut aligned_live, &bindings);
    assert!(
        compute_diff(&desired, &aligned_live).unwrap().is_empty(),
        "verified basicauth binding should converge cleanly"
    );

    // Reseeding / changing the desired password (e.g. failed rotation push) breaks
    // the binding and MUST surface drift so incremental apply pushes the new password.
    let desired_reseeded = consumer_with(serde_json::json!({
        "basicauth": [{"password": "reseeded-new-password-987654321"}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    let mut live_after_reseed = live.clone();
    align_verified_basicauth_bindings(&desired_reseeded, &mut live_after_reseed, &bindings);
    assert_eq!(
        compute_diff(&desired_reseeded, &live_after_reseed)
            .unwrap()
            .len(),
        1,
        "reseeded desired password must surface drift even with an old binding"
    );

    // Out-of-band gateway password change alters the live hash and breaks the binding.
    let mut live_oob = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": other_hash}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    align_verified_basicauth_bindings(&desired, &mut live_oob, &bindings);
    assert_eq!(
        compute_diff(&desired, &live_oob).unwrap().len(),
        1,
        "out-of-band live password_hash change must surface drift"
    );

    // Sibling credential change stays visible even when basicauth binding matches.
    let mut live_key_changed = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": valid_hash}],
        "keyauth": [{"key": "synthetic-different-key-9999"}],
    }));
    align_verified_basicauth_bindings(&desired, &mut live_key_changed, &bindings);
    assert_eq!(compute_diff(&desired, &live_key_changed).unwrap().len(), 1);

    // Malformed live hash never aligns and cannot produce a binding.
    let mut live_bad_hash = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": "hmac_sha256:not-64-hex"}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    assert!(compute_consumer_basicauth_bindings(
        &desired.consumers[0],
        &live_bad_hash.consumers[0]
    )
    .is_none());
    align_verified_basicauth_bindings(&desired, &mut live_bad_hash, &bindings);
    assert_eq!(compute_diff(&desired, &live_bad_hash).unwrap().len(), 1);

    // Entry count change stays visible as drift.
    let mut live_extra_entry = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": valid_hash}, {"password_hash": other_hash}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    align_verified_basicauth_bindings(&desired, &mut live_extra_entry, &bindings);
    assert_eq!(compute_diff(&desired, &live_extra_entry).unwrap().len(), 1);

    // Explicit desired password_hash is still compared verbatim.
    let desired_hash = consumer_with(serde_json::json!({
        "basicauth": [{"password_hash": other_hash}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    assert_eq!(compute_diff(&desired_hash, &live).unwrap().len(), 1);

    // Unresolved broker placeholder is masked against a valid live hash when no bundle is loaded.
    let desired_unresolved = consumer_with(serde_json::json!({
        "basicauth": [{"password": "${gh-env-secret:alloc=require}"}],
        "keyauth": [{"key": "synthetic-key-value-0001"}],
    }));
    let report = report_secrets_lenient(&desired_unresolved, &BTreeMap::new()).unwrap();
    let mut masked_live = live.clone();
    mask_indeterminate_secret_values(&desired_unresolved, &mut masked_live, &report);
    assert!(
        compute_diff(&desired_unresolved, &masked_live)
            .unwrap()
            .is_empty(),
        "unresolved brokered basicauth password should be masked against valid live hash"
    );

    // Single-slot rotation update preserves untouched sibling indices even when
    // collection lengths differ, and failed verification leaves unrelated sibling
    // bindings intact (including when the rotated index is beyond the old ledger).
    let mut state = StateFile::default();
    let sib0 = gitforgeops::diff::basicauth_password_binding(
        "ferrum",
        "app",
        0,
        "slot0-password",
        &valid_hash,
    );
    let sib1_new = gitforgeops::diff::basicauth_password_binding(
        "ferrum",
        "app",
        1,
        "slot1-rotated",
        &other_hash,
    );
    // Old ledger has 1 slot; gateway appended a 2nd entry and we rotate index 1.
    state.set_consumer_basicauth_bindings("ferrum", "app", Some(vec![sib0.clone()]));
    // Failed verification at index 1 (beyond old vec) must not discard sib0.
    state.clear_consumer_basicauth_binding_at_index("ferrum", "app", 1);
    assert_eq!(
        state
            .basicauth_bindings
            .get(&state_key("ferrum", "Consumer", "app")),
        Some(&vec![sib0.clone()])
    );
    // Verified rotate at index 1 with live total_len=2 preserves sib0 and stores sib1_new.
    state.update_consumer_basicauth_binding_at_index("ferrum", "app", 1, 2, Some(sib1_new.clone()));
    assert_eq!(
        state
            .basicauth_bindings
            .get(&state_key("ferrum", "Consumer", "app")),
        Some(&vec![sib0.clone(), sib1_new.clone()])
    );
    // Failed verification at index 1 clears only index 1 and keeps sib0.
    state.update_consumer_basicauth_binding_at_index("ferrum", "app", 1, 2, None);
    assert_eq!(
        state
            .basicauth_bindings
            .get(&state_key("ferrum", "Consumer", "app")),
        Some(&vec![sib0.clone(), String::new()])
    );
    // Shrunk live collection (3 -> 2) rotating index 1 still preserves surviving sib0.
    state.set_consumer_basicauth_bindings(
        "ferrum",
        "app",
        Some(vec![sib0.clone(), String::new(), sib1_new.clone()]),
    );
    state.update_consumer_basicauth_binding_at_index("ferrum", "app", 1, 2, Some(sib1_new.clone()));
    assert_eq!(
        state
            .basicauth_bindings
            .get(&state_key("ferrum", "Consumer", "app")),
        Some(&vec![sib0, sib1_new])
    );
}

#[cfg(unix)]
const ROTATED_PASSWORD: &str = "rotated-password-0001";

/// A declared Consumer that is live with a rotated password, and the state an
/// exclusive `rotate` leaves for it: a binding, no ownership. Returns the live
/// row, that state and the credential bundle.
#[cfg(unix)]
fn rotated_unrecorded_consumer(
    mode: &str,
) -> (
    Repo,
    serde_json::Value,
    gitforgeops::state::StateFile,
    String,
) {
    let live_hash = format!("hmac_sha256:{}", "a".repeat(64));
    let row = serde_json::json!({
        "id": "app",
        "labels": {"provisioned-by": "ferrum-edge-git-forge-ops"},
        "namespace": "ferrum",
        "username": "app",
        "credentials": {"basicauth": [{"password_hash": live_hash}]},
    });
    let mut document: serde_json::Value =
        serde_json::from_str(&backup(serde_json::json!([]))).unwrap();
    document["consumers"] = serde_json::json!([row]);
    let config = format!(
        "version: 1\ndefault_environment: staging\nenvironments:\n  staging:\n    apply_strategy: incremental\n    ownership:\n      mode: {mode}\n      namespaces: [ferrum]\n"
    );
    let repo = Repo::new(
        &[
            (".gitforgeops/config.yaml", config.as_str()),
            (
                "resources/ferrum/consumers/app.yaml",
                "kind: Consumer\nspec:\n  id: app\n  username: app\n  credentials:\n    basicauth:\n      - password: \"${gh-env-secret:alloc=require}\"\n",
            ),
        ],
        vec![("ferrum".to_string(), document.to_string())],
    );
    let mut state = gitforgeops::state::StateFile {
        environment: "staging".to_string(),
        ..Default::default()
    };
    let binding = gitforgeops::diff::basicauth_password_binding(
        "ferrum",
        "app",
        0,
        ROTATED_PASSWORD,
        &live_hash,
    );
    state.update_consumer_basicauth_binding_at_index("ferrum", "app", 0, 1, Some(binding));
    state.save_in_dir(repo.dir.path()).unwrap();
    let slot = gitforgeops::secrets::slot_path("ferrum", "app", "basicauth/password");
    let bundle =
        serde_json::json!({ "FERRUM_CREDS_BUNDLE": { slot: ROTATED_PASSWORD } }).to_string();
    (repo, row, state, bundle)
}

/// Exclusive mode may `rotate` a live Consumer the ledger does not name yet.
/// The next apply adopts it without a write, and must keep the binding that
/// showed there was nothing to write: without it the following diff reports a
/// password change nobody made.
#[cfg(unix)]
#[test]
fn adopting_a_rotated_consumer_keeps_the_binding_that_proved_its_password() {
    use gitforgeops::diff::state_key;
    use gitforgeops::state::StateFile;

    let (repo, _, state, bundle) = rotated_unrecorded_consumer("exclusive");
    let env = [("FERRUM_CREDS_JSON", bundle.as_str())];

    let before = repo.run_with_env(&["diff", "--exit-on-drift"], &env);
    assert_eq!(before.status.code(), Some(0), "{}", stdout(&before));

    let apply = repo.run_with_env(&["apply", "--auto-approve"], &env);
    assert_eq!(apply.status.code(), Some(0), "{}", stderr(&apply));
    for request in repo.requests.lock().unwrap().iter() {
        assert!(request.starts_with("GET "), "nothing to write: {request}");
    }
    let saved = StateFile::load_in_dir(repo.dir.path(), "staging").unwrap();
    let key = state_key("ferrum", "Consumer", "app");
    assert!(saved.resources.contains_key(&key), "adopted");
    assert_eq!(
        saved.basicauth_bindings.get(&key),
        state.basicauth_bindings.get(&key)
    );

    let after = repo.run_with_env(&["diff", "--exit-on-drift"], &env);
    assert_eq!(after.status.code(), Some(0), "{}", stdout(&after));
}

/// The environment may switch to shared ownership between that `rotate` and the
/// first apply. A shared claim compares the declared password with the raw live
/// row, so a binding kept for the unrecorded Consumer would make every apply
/// refuse the claim. An unchanged retry has to converge.
#[cfg(unix)]
#[test]
fn a_switch_to_shared_ownership_after_rotate_converges_on_an_unchanged_retry() {
    use super::conditional_snapshot_tests::{gateway_env, healthy, verified};
    use gitforgeops::diff::state_key;
    use gitforgeops::state::StateFile;

    let (mut repo, row, _, bundle) = rotated_unrecorded_consumer("shared");
    // (row, revision): a write stores a new hash under a new revision.
    let live = Mutex::new((row, 0));
    let (gateway, requests) = gateway_env(move |request, _| {
        let mut live = live.lock().unwrap();
        let tag = format!("\"consumers-app-{}\"", live.1);
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /backup") {
            let mut document: serde_json::Value =
                serde_json::from_str(&backup(serde_json::json!([]))).unwrap();
            document["consumers"] = serde_json::json!([live.0]);
            (200, document.to_string(), vec![])
        } else if request.starts_with("GET /consumers/app/verification ") {
            verified(&live.0, &tag)
        } else if request.starts_with("PUT /consumers/app ") {
            assert!(request
                .to_ascii_lowercase()
                .contains(&format!("if-match: {tag}")));
            live.1 += 1;
            live.0["updated_at"] = format!("2026-01-01T00:00:0{}Z", live.1).into();
            live.0["credentials"]["basicauth"][0]["password_hash"] =
                format!("hmac_sha256:{}", live.1.to_string().repeat(64)).into();
            (200, live.0.to_string(), vec![])
        } else if request.starts_with("GET /cluster ") {
            // Read by `diff` for a note only.
            (404, "{}".to_string(), vec![])
        } else {
            panic!("unexpected request: {:?}", request.lines().next())
        }
    });
    repo.url = gateway.gateway_url.unwrap();
    let env = [("FERRUM_CREDS_JSON", bundle.as_str())];

    let first = repo.run_with_env(&["apply", "--auto-approve"], &env);
    let retry = repo.run_with_env(&["apply", "--auto-approve"], &env);
    assert_eq!(
        retry.status.code(),
        Some(0),
        "first: {}\nretry: {}",
        stderr(&first),
        stderr(&retry)
    );
    let writes = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| !request.starts_with("GET "))
        .count();
    assert_eq!(writes, 1, "one conditional write settles the password");
    let saved = StateFile::load_in_dir(repo.dir.path(), "staging").unwrap();
    let key = state_key("ferrum", "Consumer", "app");
    assert!(saved.resources.contains_key(&key), "recorded");

    let after = repo.run_with_env(&["diff", "--exit-on-drift"], &env);
    assert_eq!(after.status.code(), Some(0), "{}", stdout(&after));
}

/// A gateway that, like Ferrum Edge, loads one export at a time and answers any
/// other from its cache. Each export stays open until another request arrives
/// or a short wait ends, so a client that overlaps them gets a cached one.
fn spawn_single_export_stub(
    exports: Vec<(String, String)>,
    requests: Arc<Mutex<Vec<String>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    let loading = Arc::new((Mutex::new(0_usize), std::sync::Condvar::new()));
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let (exports, requests) = (exports.clone(), Arc::clone(&requests));
            let loading = Arc::clone(&loading);
            std::thread::spawn(move || {
                let wait = std::time::Duration::from_secs(5);
                let _ = stream.set_read_timeout(Some(wait));
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let request = String::from_utf8_lossy(&head).to_ascii_lowercase();
                requests.lock().unwrap().push(request.clone());
                let (count, changed) = &*loading;
                let mut open = count.lock().unwrap();
                *open += 1;
                let source = if *open == 1 { "database" } else { "cached" };
                changed.notify_all();
                let pause = std::time::Duration::from_millis(50);
                let (mut open, _) = changed
                    .wait_timeout_while(open, pause, |open| *open == 1)
                    .unwrap();
                *open -= 1;
                drop(open);
                let body = exports
                    .iter()
                    .find(|(name, _)| request.contains(&format!("x-ferrum-namespace: {name}\r")))
                    .map(|(_, body)| body.as_str())
                    .unwrap_or_default();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nx-data-source: {source}\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    format!("http://{addr}")
}

/// Exports are read one at a time, so none comes from the gateway's cache.
/// Warnings and changes come out in namespace order, and only the selected
/// namespaces are requested.
#[test]
fn a_viewer_diff_of_many_namespaces_reports_them_in_order() {
    let namespaces: Vec<String> = (0..7).map(|index| format!("team-{index}")).collect();
    let files: Vec<(String, String)> = namespaces
        .iter()
        .map(|namespace| {
            (
                format!("resources/{namespace}/proxies/app.yaml"),
                FERRUM_PROXY.to_string(),
            )
        })
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_str()))
        .collect();
    // Each document miscounts its proxies, which is a warning per namespace.
    let exports = namespaces
        .iter()
        .map(|namespace| {
            let mut export: serde_json::Value =
                serde_json::from_str(&config_export("0123456789abcdef", &[])).unwrap();
            export["namespace"] = namespace.as_str().into();
            export["consumers"] = serde_json::json!([]);
            export["counts"]["consumers"] = 0.into();
            export["counts"]["proxies"] = 3.into();
            (namespace.clone(), export.to_string())
        })
        .collect();
    let mut repo = Repo::new(&files, Vec::new());
    repo.url = spawn_single_export_stub(exports, Arc::clone(&repo.requests));
    let output = repo.run_with_env(&["diff", "--exit-on-drift"], &VIEWER_ONLY);
    let (out, err) = (stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(2), "{out}\n{err}");
    let positions = |text: &str, line: &dyn Fn(&str) -> String| -> Vec<usize> {
        namespaces
            .iter()
            .map(|namespace| {
                let line = line(namespace);
                text.find(&line)
                    .unwrap_or_else(|| panic!("missing {line:?}: {text}"))
            })
            .collect()
    };
    for found in [
        positions(&out, &|namespace| format!("ADD Proxy app ({namespace})")),
        positions(&err, &|namespace| {
            format!("GET /config/export for namespace '{namespace}' returned counts")
        }),
    ] {
        assert!(found.is_sorted(), "{found:?}\n{out}\n{err}");
    }
    assert_eq!(repo.requests.lock().unwrap().len(), namespaces.len());
}
