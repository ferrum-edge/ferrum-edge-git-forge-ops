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
fn the_pair_is_refused_when_an_apply_would_replace_the_others_document() {
    let applied = ledger(None);
    let published = ledger(Some(SHARED));
    // On a pull request, where no mode is known, from what is committed.
    let both = [
        ("assembled/staging.yaml", GATEWAY),
        (SHARED, GATEWAY),
        (".state/staging.json", applied.as_str()),
    ];
    assert_eq!(reported("staging", None, true, &both), [Severity::Error]);
    // `staging` dropped its mesh policy, but its ledger claims the file, so
    // the apply would retract the document there.
    let claimed = [
        ("assembled/staging.yaml", GATEWAY),
        (SHARED, GATEWAY),
        (".state/staging.json", published.as_str()),
    ];
    assert_eq!(
        reported("staging", None, false, &claimed),
        [Severity::Error]
    );
    // In the apply job, which knows the mode.
    let file = Some(GatewayMode::File);
    assert_eq!(
        reported("staging", file.clone(), true, &[(SHARED, GATEWAY)]),
        [Severity::Error]
    );
    assert_eq!(
        reported("staging-mesh", file, false, &[(SHARED, MESH)]),
        [Severity::Error]
    );
}

#[test]
fn the_pair_is_a_warning_while_the_modes_are_unknown() {
    for environment in ["staging", "staging-mesh"] {
        assert_eq!(
            reported(environment, None, true, &[]),
            [Severity::Warning],
            "{environment}"
        );
        assert_eq!(
            reported(environment, Some(GatewayMode::File), true, &[]),
            [Severity::Warning],
            "{environment}"
        );
    }
    assert_eq!(
        reported("staging", None, true, &[(SHARED, GATEWAY)]),
        [Severity::Warning]
    );
    assert_eq!(
        reported("staging-mesh", None, true, &[(SHARED, MESH)]),
        [Severity::Warning]
    );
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
        ("API beside a mesh", "staging-mesh", None, true, &mesh_owned),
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
    fn a_pull_request_that_adds_the_mesh_policy_fails_validate() {
        let dir = checkout(&[("resources/ferrum/mesh/core.yaml", FRAGMENT)]);
        let output = validate(dir.path(), "staging", "github-annotations", None);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            stdout.contains("::error ::assembled/staging-mesh.yaml holds the gateway document"),
            "{stdout}"
        );

        let output = validate(dir.path(), "staging", "json", None);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], false, "{report}");
        assert_eq!(report["output_files"][0]["severity"], "error", "{report}");

        // The other environment owns the file and is not reported.
        let output = validate(dir.path(), "staging-mesh", "text", None);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(!stdout.contains("assembled/"), "{stdout}");

        // Told that `staging` is in API mode, which publishes no file.
        let output = validate(dir.path(), "staging", "text", Some("api"));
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
