//! `validate` reports an environment pair `<env>` / `<env>-mesh` whose
//! documents share `assembled/<env>-mesh.yaml` before the apply refuses it
//! (#884). The cases mirror `.github/scripts/tests/test_output_files.py`.

use std::path::Path;

use gitforgeops::config::GatewayMode;
use gitforgeops::policy::Severity;
use gitforgeops::validate::output_file_findings;
use tempfile::TempDir;

const GATEWAY: &str = "version: '1'\nproxies: []\nconsumers: []\n";
const MESH: &str = "version: '1'\nmesh: {}\n";
const SHARED: &str = "assembled/staging-mesh.yaml";

fn write(root: &Path, files: &[(&str, &str)]) {
    for (relative, contents) in files {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
}

fn ledger(mesh_document_path: Option<&str>) -> String {
    serde_json::to_string(&gitforgeops::state::StateFile {
        mesh_document_path: mesh_document_path.map(str::to_string),
        ..Default::default()
    })
    .unwrap()
}

/// Severities reported for `environment` in a checkout holding `files`.
/// `staging` publishes mesh policy when `mesh` says so.
fn reported(
    environment: &str,
    mode: Option<GatewayMode>,
    mesh: bool,
    files: &[(&str, &str)],
) -> Vec<Severity> {
    let dir = TempDir::new().unwrap();
    write(dir.path(), files);
    let declared = ["production", "staging", "staging-mesh"].map(str::to_string);
    let findings =
        output_file_findings(dir.path(), environment, mode.as_ref(), &declared, |name| {
            assert_eq!(name, "staging", "only the mesh side is asked");
            mesh
        })
        .unwrap();
    for finding in &findings {
        for part in ["'staging'", "'staging-mesh'", SHARED] {
            assert!(finding.message.contains(part), "{}", finding.message);
        }
    }
    findings
        .into_iter()
        .map(|finding| finding.severity)
        .collect()
}

#[test]
fn only_an_apply_that_would_be_refused_now_is_an_error() {
    let applied = ledger(None);
    let published = ledger(Some(SHARED));
    // `staging` dropped its mesh policy, but its ledger claims the file, so
    // the apply would retract the document there.
    let claimed = [(SHARED, GATEWAY), (".state/staging.json", &published)];
    let held = [(SHARED, GATEWAY), (".state/staging.json", &applied)];
    let mesh_held = [(SHARED, MESH), (".state/staging-mesh.json", &applied)];
    for (environment, mesh, files) in [
        ("staging", true, &held),
        ("staging", false, &claimed),
        ("staging-mesh", false, &mesh_held),
    ] {
        assert_eq!(
            reported(environment, Some(GatewayMode::File), mesh, files),
            [Severity::Error],
            "{environment}"
        );
    }
}

#[test]
fn committed_files_alone_are_never_an_error() {
    let applied = ledger(None);
    let applied = applied.as_str();
    let both_applied = [
        ("assembled/staging.yaml", GATEWAY),
        (SHARED, GATEWAY),
        (".state/staging.json", applied),
        (".state/staging-mesh.json", applied),
    ];
    // Both were applied in file mode at once and the mesh document won, or
    // `staging-mesh` moved to API mode: a ledger beside the other's document
    // does not say which.
    let mesh_won = [
        ("assembled/staging.yaml", GATEWAY),
        (SHARED, MESH),
        (".state/staging.json", applied),
        (".state/staging-mesh.json", applied),
    ];
    for (environment, files) in [
        ("staging", &[][..]),
        ("staging-mesh", &[]),
        ("staging", &[(SHARED, GATEWAY)]),
        ("staging-mesh", &[(SHARED, MESH)]),
        ("staging", &both_applied),
        ("staging-mesh", &mesh_won),
    ] {
        assert_eq!(
            reported(environment, None, true, files),
            [Severity::Warning],
            "{environment}: {files:?}"
        );
    }
    // Told file mode, but nothing holds the file yet.
    for environment in ["staging", "staging-mesh"] {
        assert_eq!(
            reported(environment, Some(GatewayMode::File), true, &[]),
            [Severity::Warning],
            "{environment}"
        );
    }
}

#[test]
fn a_pair_that_cannot_collide_is_not_reported() {
    let applied = ledger(None);
    let applied = applied.as_str();
    let file = [("assembled/staging.yaml", GATEWAY), (SHARED, GATEWAY)];
    let staging_api = [(".state/staging.json", applied), (SHARED, GATEWAY)];
    let mesh_api = [
        ("assembled/staging.yaml", GATEWAY),
        (".state/staging-mesh.json", applied),
    ];
    let mesh_owned = [
        ("assembled/staging.yaml", GATEWAY),
        (".state/staging-mesh.json", applied),
        (SHARED, MESH),
    ];
    let api = Some(GatewayMode::Api);
    for (case, environment, mode, mesh, files) in [
        ("no mesh policy", "staging", None, false, &file[..]),
        ("no mesh policy", "staging-mesh", None, false, &[]),
        ("told API mode", "staging", api.clone(), true, &file),
        (
            "told API mode",
            "staging-mesh",
            api,
            true,
            &[(SHARED, MESH)],
        ),
        ("applied in API mode", "staging", None, true, &staging_api),
        ("other in API mode", "staging", None, true, &mesh_api),
        (
            "other in API mode",
            "staging-mesh",
            None,
            true,
            &staging_api,
        ),
        ("own file", "staging", None, true, &mesh_owned),
        ("own file", "staging-mesh", None, true, &file),
        ("not in a pair", "production", None, true, &file),
    ] {
        assert_eq!(
            reported(environment, mode, mesh, files),
            [],
            "{case}: {environment}"
        );
    }
}

#[test]
fn nothing_is_read_for_an_environment_in_api_mode() {
    let dir = TempDir::new().unwrap();
    // A directory in the file's place, and a ledger that does not parse.
    std::fs::create_dir_all(dir.path().join(SHARED)).unwrap();
    write(dir.path(), &[(".state/staging.json", "{")]);
    let declared = ["staging", "staging-mesh"].map(str::to_string);
    for environment in &declared {
        let findings = output_file_findings(
            dir.path(),
            environment,
            Some(&GatewayMode::Api),
            &declared,
            |_| panic!("the mode already answers"),
        )
        .unwrap();
        assert_eq!(findings, [], "{environment}");
    }
}

#[test]
fn only_a_declared_pair_is_looked_at() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), &[(SHARED, GATEWAY)]);
    let declared = ["staging", "prod-mesh", "staging-mesh-2", "mesh"].map(str::to_string);
    for environment in &declared {
        let findings = output_file_findings(
            dir.path(),
            environment,
            Some(&GatewayMode::File),
            &declared,
            |_| panic!("no pair is declared"),
        )
        .unwrap();
        assert_eq!(findings, [], "{environment}");
    }
}

// -- CLI --------------------------------------------------------------------

#[cfg(unix)]
mod cli {
    use std::process::{Command, Output};

    use super::*;

    const PROXY: &str = "kind: Proxy\nspec:\n  id: api\n  listen_path: /api\n  \
                         backend_scheme: https\n  backend_host: api.internal\n  backend_port: 443\n";
    const FRAGMENT: &str = "kind: MeshConfig\nspec:\n  istio_root_namespace: istio-system\n";

    /// A pull-request checkout: `staging` and `staging-mesh` both applied in
    /// file mode.
    fn checkout(extra: &[(&str, &str)]) -> TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        write(
            dir.path(),
            &[
                (
                    ".gitforgeops/config.yaml",
                    "version: 1\nenvironments:\n  staging: {}\n  staging-mesh: {}\n",
                ),
                ("resources/ferrum/proxies/api.yaml", PROXY),
                ("assembled/staging.yaml", GATEWAY),
                (SHARED, GATEWAY),
                ("ferrum-edge-stub", "#!/bin/sh\nexit 0\n"),
            ],
        );
        write(dir.path(), extra);
        std::fs::set_permissions(
            dir.path().join("ferrum-edge-stub"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        dir
    }

    fn validate(root: &Path, environment: &str, format: &str, mode: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gitforgeops"));
        command
            .args(["--env", environment, "validate", "--format", format])
            .current_dir(root)
            .env_clear()
            .env("LLVM_PROFILE_FILE", "/dev/null")
            .env("FERRUM_EDGE_BINARY_PATH", root.join("ferrum-edge-stub"));
        for name in ["PATH", "HOME", "TMPDIR"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        if let Some(mode) = mode {
            command.env("FERRUM_GATEWAY_MODE", mode);
        }
        command.output().expect("run gitforgeops")
    }

    #[test]
    fn a_collision_fails_validate_only_where_file_mode_is_told() {
        let dir = checkout(&[("resources/ferrum/mesh/core.yaml", FRAGMENT)]);
        // A pull-request job, which sees no mode.
        let output = validate(dir.path(), "staging", "github-annotations", None);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            stdout.contains("::warning ::Environments 'staging' and 'staging-mesh' share"),
            "{stdout}"
        );

        let output = validate(dir.path(), "staging", "github-annotations", Some("file"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            stdout.contains("::error ::assembled/staging-mesh.yaml holds the gateway document"),
            "{stdout}"
        );

        // The validators passed and still say so.
        let output = validate(dir.path(), "staging", "json", Some("file"));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let mut report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let findings = report.as_object_mut().unwrap().remove("output_files");
        assert_eq!(findings.unwrap()[0]["severity"], "error");
        let output = validate(dir.path(), "staging", "json", Some("api"));
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let alone: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(alone["success"], true, "{alone}");
        assert_eq!(report, alone);

        let text = |mode| {
            let output = validate(dir.path(), "staging", "text", Some(mode));
            String::from_utf8(output.stdout).unwrap()
        };
        let (file, api) = (text("file"), text("api"));
        assert!(!api.contains("assembled/"), "{api}");
        let without: Vec<_> = file
            .lines()
            .filter(|line| !line.starts_with("[error] assembled/"))
            .collect();
        assert_eq!(without.len() + 1, file.lines().count(), "{file}");
        assert_eq!(without, api.lines().collect::<Vec<_>>());

        // The other environment owns the file and is not reported.
        let output = validate(dir.path(), "staging-mesh", "text", None);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(!stdout.contains("assembled/"), "{stdout}");
    }

    #[test]
    fn the_other_environments_own_mesh_policy_counts() {
        // `staging-mesh` leaves the fragment's namespace out; `staging` does not.
        let dir = checkout(&[
            (
                ".gitforgeops/config.yaml",
                "version: 1\nenvironments:\n  staging: {}\n  staging-mesh:\n    \
                 namespace_filter: ferrum\n",
            ),
            ("resources/mesh-policy/mesh/core.yaml", FRAGMENT),
        ]);
        std::fs::remove_file(dir.path().join(SHARED)).unwrap();
        let output = validate(dir.path(), "staging-mesh", "text", None);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            stdout.contains("[warning] Environments 'staging' and 'staging-mesh' share"),
            "{stdout}"
        );
    }

    #[test]
    fn a_pair_without_mesh_policy_passes() {
        let dir = checkout(&[]);
        let output = validate(dir.path(), "staging", "json", None);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report.get("output_files").is_none(), "{report}");
    }
}
