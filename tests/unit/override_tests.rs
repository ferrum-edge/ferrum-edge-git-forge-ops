//! Hosted-only regression fixtures: no live GitHub account or gateway needed.
use std::path::Path;
use std::process::Command;

use gitforgeops::policy::github_override::{authorized_review, OverrideReview, PermissionResponse};
use gitforgeops::policy::override_input::verify_input;
use gitforgeops::policy::OverrideConfig;
use gitforgeops::policy::{OverrideDecision, VerifiedOverride};
use gitforgeops::state::{OverrideRecord, StateFile};
use serde_json::{json, Value};

const LABEL: &str = "gitforgeops/policy-override";

fn review(head: Option<&str>, state: &str, body: &str) -> OverrideReview {
    serde_json::from_value(json!({
        "id": 42, "commit_id": head, "state": state, "body": body,
        "user": {"login": "maintainer"}
    }))
    .unwrap()
}

#[test]
fn override_review_binds_immutable_commit_and_explicit_intent() {
    let head = "a".repeat(40);
    let next = "b".repeat(40);
    let marker = format!("gitforgeops-override {LABEL}");
    for state in ["APPROVED", "COMMENTED"] {
        let reviews = [review(Some(&head), state, &marker)];
        assert!(authorized_review(&reviews, "maintainer", LABEL, &head).is_some());
        assert!(authorized_review(&reviews, "maintainer", LABEL, &next).is_none());
        assert!(authorized_review(&reviews, "different-labeler", LABEL, &head).is_none());
        assert!(authorized_review(&reviews, "maintainer", "different-label", &head).is_none());
    }
    for candidate in [
        review(None, "APPROVED", &marker),
        review(Some(&head), "PENDING", &marker),
        review(Some(&head), "DISMISSED", &marker),
        review(Some(&head), "CHANGES_REQUESTED", &marker),
        review(Some(&head), "APPROVED", "LGTM"),
        review(Some(&head), "APPROVED", &format!("quoted: {marker}")),
    ] {
        assert!(authorized_review(&[candidate], "maintainer", LABEL, &head).is_none());
    }
}

#[test]
fn later_review_revokes_override_and_other_users_cannot_reinstate_it() {
    let head = "a".repeat(40);
    let marker = format!("gitforgeops-override {LABEL}");
    let reviews = [
        review(Some(&head), "APPROVED", &marker),
        review(Some(&head), "CHANGES_REQUESTED", "reconsidered"),
    ];
    assert!(authorized_review(&reviews, "maintainer", LABEL, &head).is_none());
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn write(root: &Path, path: &str, content: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn commit(root: &Path) -> String {
    git(root, &["add", "."]);
    git(root, &["commit", "--no-verify", "-m", "fixture"]);
    git(root, &["rev-parse", "HEAD"]).trim().into()
}

fn fixture() -> (tempfile::TempDir, String, Value) {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init"]);
    git(dir.path(), &["config", "user.name", "Fixture"]);
    git(
        dir.path(),
        &["config", "user.email", "fixture@example.invalid"],
    );
    git(dir.path(), &["config", "commit.gpgsign", "false"]);
    write(dir.path(), "src/main.rs", "// reviewed executable source\n");
    write(
        dir.path(),
        "resources/team/proxies/app.yaml",
        "kind: Proxy\n",
    );
    write(dir.path(), ".gitforgeops/policies.yaml", "version: 1\n");
    let head = commit(dir.path());
    let tree = head_tree(dir.path());
    (dir, head, tree)
}

/// The GitHub recursive-tree evidence for the fixture's current `HEAD`.
fn head_tree(root: &Path) -> Value {
    let tree = git(root, &["ls-tree", "-rz", "HEAD"]);
    let entries: Vec<_> = tree
        .split('\0')
        .filter(|row| !row.is_empty())
        .map(|row| {
            let (metadata, path) = row.split_once('\t').unwrap();
            let fields: Vec<_> = metadata.split_whitespace().collect();
            json!({"path": path, "mode": fields[0], "type": fields[1], "sha": fields[2]})
        })
        .collect();
    json!({"truncated": false, "tree": entries})
}

#[test]
fn actual_input_allows_merge_and_generated_state_only_descendants() {
    let (dir, head, tree) = fixture();
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head.clone())
    );
    // A squash merge can have a distinct commit with the same reviewed input.
    write(dir.path(), ".state/dev.json", "{}\n");
    let merge = commit(dir.path());
    write(dir.path(), "assembled/dev.yaml", "generated\n");
    let descendant = commit(dir.path());
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), true, Some(&merge)),
        Ok(descendant)
    );
    assert!(verify_input(&tree, dir.path(), dir.path(), true, None).is_err());
    assert!(verify_input(&tree, dir.path(), dir.path(), true, Some(&"f".repeat(40))).is_err());
    write(
        dir.path(),
        "resources/team/proxies/app.yaml",
        "kind: Consumer\n",
    );
    commit(dir.path());
    assert!(verify_input(&tree, dir.path(), dir.path(), true, Some(&merge)).is_err());
}

#[test]
fn actual_input_rejects_dirty_executable_policy_overlay_and_untracked_yaml() {
    for path in [
        "src/main.rs",
        ".gitforgeops/policies.yaml",
        "resources/team/proxies/app.yaml",
        "resources/team/proxies/new.yaml",
        "overlays/production/team/proxies/app.yaml",
    ] {
        let (dir, _, tree) = fixture();
        write(dir.path(), path, "changed\n");
        assert!(
            verify_input(&tree, dir.path(), dir.path(), false, None).is_err(),
            "{path}"
        );
    }
    let (dir, _, mut tree) = fixture();
    tree["truncated"] = json!(true);
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());
    assert!(verify_input(&json!({}), dir.path(), dir.path(), false, None).is_err());
}

#[cfg(unix)]
#[test]
fn actual_input_accepts_a_read_only_checkout() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, head, tree) = fixture();
    let permissions: Vec<_> = walkdir::WalkDir::new(dir.path())
        .into_iter()
        .map(|entry| {
            let entry = entry.unwrap();
            let permissions = entry.metadata().unwrap().permissions();
            (entry.into_path(), permissions)
        })
        .collect();
    for (path, permissions) in &permissions {
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(permissions.mode() & !0o222),
        )
        .unwrap();
    }
    let result = verify_input(&tree, dir.path(), dir.path(), false, None);
    // Restore directory permissions so TempDir can remove the fixture even
    // when the assertion fails. The container runs this test as a non-root UID.
    for (path, permissions) in permissions {
        std::fs::set_permissions(path, permissions).unwrap();
    }
    assert_eq!(result, Ok(head));
}

#[test]
fn source_hashing_ignores_git_stat_cache_and_rejects_staged_new_executables() {
    let (dir, _, tree) = fixture();
    git(
        dir.path(),
        &["update-index", "--assume-unchanged", "src/main.rs"],
    );
    write(dir.path(), "src/main.rs", "// hidden dirty source\n");
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());
    let (dir, _, tree) = fixture();
    write(dir.path(), "build.rs", "// newly staged build input\n");
    git(dir.path(), &["add", "build.rs"]);
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());
}

#[test]
fn split_trusted_review_proves_candidate_bytes_and_protected_executable() {
    let (source, _, tree) = fixture();
    let data = tempfile::tempdir().unwrap();
    write(
        data.path(),
        "resources/team/proxies/app.yaml",
        "kind: Proxy\n",
    );
    write(data.path(), ".gitforgeops/policies.yaml", "version: 1\n");
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_ok());
    write(data.path(), ".gitforgeops/policies.yaml", "version: 2\n");
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_err());
    write(data.path(), ".gitforgeops/policies.yaml", "version: 1\n");
    write(
        source.path(),
        "src/main.rs",
        "// different protected executable\n",
    );
    commit(source.path());
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_err());
}

#[test]
fn override_audit_distinguishes_reviewed_and_applied_revisions_and_loads_legacy() {
    let old: OverrideRecord = serde_json::from_value(json!({
        "rule_id": "backend_scheme", "commit": "legacy", "approver": "alice",
        "recorded_at": "2026-01-01T00:00:00Z"
    }))
    .unwrap();
    assert!(old.authorized_head.is_none());
    assert!(old.pr_number.is_none());
    let verified = VerifiedOverride {
        applied_revision: "b".repeat(40),
        ..verified_override()
    };
    let mut state = StateFile::default();
    state.record_verified_override("diff.security", &verified);
    let reloaded: StateFile = serde_json::from_value(serde_json::to_value(state).unwrap()).unwrap();
    assert_eq!(reloaded.overrides.len(), 1);
    assert_eq!(reloaded.overrides[0].approver, "maintainer");
    assert_eq!(reloaded.overrides[0].pr_number, Some(7));
    assert_eq!(reloaded.overrides[0].review_id, Some(42));
    assert_eq!(
        reloaded.overrides[0].authorized_head.as_deref(),
        Some(verified.authorized_head.as_str())
    );
    assert_eq!(reloaded.overrides[0].commit, "b".repeat(40));
}

/// One override decision, every consumer. An active decision carries its
/// verified evidence non-optionally, so the policy gates, the `plan` note, the
/// preview and the ledger audit row cannot disagree: whatever a gate clears is
/// cleared by the approver the audit row names. The old `active` flag beside
/// six Options let `apply_override` clear a finding "by unknown" while
/// `record_verified_override` silently wrote no row.
#[test]
fn every_override_consumer_agrees_on_one_decision() {
    use gitforgeops::policy::github_override::{
        apply_override, apply_override_to_reviewed, plan_override_note, preview_policy_findings,
    };
    use gitforgeops::policy::refusal::refuse_policy_violations;

    let reviewed = vec![policy_finding("backend_scheme", "proxy", "http")];
    let active = active_decision();
    let inactive = OverrideDecision::inactive("label missing");
    for decision in [&active, &inactive] {
        let verified = decision.verified();

        let mut gate_one = reviewed.clone();
        apply_override(&mut gate_one, decision);
        let mut gate_two = reviewed.clone();
        let uncovered = apply_override_to_reviewed(&mut gate_two, decision, &reviewed);
        assert_eq!(uncovered, 0);
        let approver = verified.map(|verified| verified.approver.clone());
        assert_eq!(gate_one[0].overridden_by, approver, "{decision:?}");
        assert_eq!(gate_two[0].overridden_by, approver, "{decision:?}");

        let refusal = refuse_policy_violations(&gate_one, "", Some(decision), None);
        assert_eq!(refusal.is_none(), verified.is_some(), "{refusal:?}");
        let (preview, _) = preview_policy_findings(&reviewed, None, Some(decision));
        assert_eq!(preview[0].overridden_by, approver);

        let note = plan_override_note(decision);
        match decision {
            OverrideDecision::Active(verified) => {
                assert_eq!(
                    note,
                    format!("Blocking findings overridden by @{}.", verified.approver)
                );
                assert!(
                    decision.reason().contains("review 42"),
                    "{}",
                    decision.reason()
                );
            }
            OverrideDecision::Inactive { reason } => {
                assert_eq!(note, format!("Override inactive: {reason}."));
                assert!(refusal.expect("inactive refuses").contains(reason));
            }
        }

        // apply records one audit row per rule a gate cleared, from the same
        // evidence; an inactive decision has nothing to record.
        let mut state = StateFile::default();
        if let Some(verified) = verified {
            for finding in gate_one.iter().filter(|f| f.overridden_by.is_some()) {
                state.record_verified_override(&finding.rule_id, verified);
            }
        }
        let cleared = gate_one
            .iter()
            .filter(|f| f.overridden_by.is_some())
            .count();
        assert_eq!(state.overrides.len(), cleared, "{decision:?}");
        for row in &state.overrides {
            assert_eq!(Some(&row.approver), gate_one[0].overridden_by.as_ref());
            assert_eq!(row.pr_number, Some(7));
            assert_eq!(row.review_id, Some(42));
        }
    }
}

fn permission_response(body: Value) -> PermissionResponse {
    serde_json::from_value(body).unwrap()
}

#[test]
fn maintain_role_satisfies_maintain_requirement_despite_legacy_write_field() {
    // GitHub reports Maintain as legacy `permission: write`; the real rank is
    // only in `role_name`.
    let maintainer = permission_response(json!({"permission": "write", "role_name": "maintain"}));
    assert_eq!(maintainer.effective_permission(), "maintain");
    let cfg = OverrideConfig {
        require_label: LABEL.into(),
        required_permission: "maintain".into(),
    };
    assert!(cfg.is_sufficient(maintainer.effective_permission()));

    let writer = permission_response(json!({"permission": "write", "role_name": "write"}));
    assert!(!cfg.is_sufficient(writer.effective_permission()));

    // Triage collapses to legacy `read`; the full role must still rank as triage.
    let triage = permission_response(json!({"permission": "read", "role_name": "triage"}));
    assert_eq!(triage.effective_permission(), "triage");
}

#[test]
fn custom_or_absent_role_name_falls_back_to_legacy_permission() {
    let custom =
        permission_response(json!({"permission": "write", "role_name": "release-manager"}));
    assert_eq!(custom.effective_permission(), "write");
    let absent = permission_response(json!({"permission": "admin"}));
    assert_eq!(absent.effective_permission(), "admin");
}

/// #562: every file under `.gitforgeops/` is bound input, including files Git
/// ignores. The binary reads `smoke.yaml` from disk, so an excluded untracked
/// copy must not slip past the reviewed tree.
#[test]
fn actual_input_binds_ignored_files_under_gitforgeops() {
    // `.git/info/exclude`
    let (dir, head, tree) = fixture();
    write(dir.path(), ".git/info/exclude", ".gitforgeops/smoke.yaml\n");
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head)
    );
    write(dir.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    assert!(git(dir.path(), &["status", "--porcelain"]).is_empty());
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());

    // `core.excludesFile`
    let (dir, _, tree) = fixture();
    let excludes = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(excludes.path(), "smoke.yaml\n").unwrap();
    git(
        dir.path(),
        &[
            "config",
            "core.excludesFile",
            excludes.path().to_str().unwrap(),
        ],
    );
    write(dir.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    assert!(git(dir.path(), &["status", "--porcelain"]).is_empty());
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());

    // A reviewed `.gitignore` entry.
    let (dir, _, _) = fixture();
    write(dir.path(), ".gitignore", ".gitforgeops/*.local.yaml\n");
    let head = commit(dir.path());
    let tree = head_tree(dir.path());
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head)
    );
    write(dir.path(), ".gitforgeops/smoke.local.yaml", "version: 2\n");
    assert!(git(dir.path(), &["status", "--porcelain"]).is_empty());
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());
}

/// Binding `.gitforgeops/` does not start comparing ignored build and runtime
/// outputs elsewhere.
#[test]
fn actual_input_still_ignores_build_and_runtime_outputs() {
    let (dir, head, tree) = fixture();
    write(dir.path(), ".git/info/exclude", "target/\n.worktrees/\n");
    write(dir.path(), "target/debug/gitforgeops", "binary\n");
    write(dir.path(), ".worktrees/other/src/main.rs", "// elsewhere\n");
    write(dir.path(), ".state/dev.json", "{}\n");
    write(dir.path(), "assembled/resources.yaml", "generated\n");
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head)
    );
}

/// Split trusted review copies only protected configuration into the data
/// checkout. A reviewed `.gitforgeops` file may be absent there, but each file
/// present must be the reviewed blob, and nothing unreviewed may be added.
#[test]
fn split_review_binds_present_gitforgeops_files_to_the_reviewed_tree() {
    let (source, _, _) = fixture();
    write(source.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    write(source.path(), ".gitforgeops/baseline.json", "{}\n");
    commit(source.path());
    let tree = head_tree(source.path());
    let data = tempfile::tempdir().unwrap();
    write(
        data.path(),
        "resources/team/proxies/app.yaml",
        "kind: Proxy\n",
    );
    write(data.path(), ".gitforgeops/policies.yaml", "version: 1\n");
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_ok());
    write(data.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_ok());
    write(
        data.path(),
        ".gitforgeops/smoke.yaml",
        "version: 2\nchecks: {}\n",
    );
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_err());
    write(data.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    write(data.path(), ".gitforgeops/extra/notes.yaml", "unreviewed\n");
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_err());
}

#[cfg(unix)]
#[test]
fn actual_input_refuses_symlinks_under_gitforgeops() {
    let (dir, _, tree) = fixture();
    std::os::unix::fs::symlink("policies.yaml", dir.path().join(".gitforgeops/smoke.yaml"))
        .unwrap();
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());

    let (source, _, tree) = fixture();
    let data = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    write(real.path(), "policies.yaml", "version: 1\n");
    write(
        data.path(),
        "resources/team/proxies/app.yaml",
        "kind: Proxy\n",
    );
    std::os::unix::fs::symlink(real.path(), data.path().join(".gitforgeops")).unwrap();
    assert!(verify_input(&tree, source.path(), data.path(), false, None).is_err());
}

fn policy_finding(rule_id: &str, id: &str, message: &str) -> gitforgeops::policy::PolicyFinding {
    gitforgeops::policy::PolicyFinding {
        rule_id: rule_id.into(),
        severity: gitforgeops::policy::Severity::Error,
        kind: "PluginConfig".into(),
        id: id.into(),
        namespace: "ferrum".into(),
        message: message.into(),
        remediation: None,
        overridden_by: None,
    }
}

fn verified_override() -> VerifiedOverride {
    VerifiedOverride {
        approver: "maintainer".into(),
        permission: "write".into(),
        pr_number: 7,
        authorized_head: "a".repeat(40),
        review_id: 42,
        applied_revision: "a".repeat(40),
    }
}

fn active_decision() -> OverrideDecision {
    OverrideDecision::Active(verified_override())
}

/// #562: apply re-evaluates policy after credential resolution. The override
/// covers the findings plan and review showed; a blocking finding that appears
/// only after resolution refuses apply and says why, without its value.
#[test]
fn override_covers_only_findings_present_before_credential_resolution() {
    use gitforgeops::policy::refusal::refuse_post_resolution_policy_violations;
    use gitforgeops::secrets::{
        PlaceholderAlloc, ResolveReport, ResolveResult, SecretPlaceholder, SecretScrubber,
        SlotStatus,
    };

    let reviewed = vec![policy_finding(
        "backend_scheme",
        "app",
        "http is not allowed",
    )];
    let decision = active_decision();

    // Exactly the reviewed findings: covered, apply continues.
    let mut same = reviewed.clone();
    assert!(
        refuse_post_resolution_policy_violations(&mut same, &reviewed, Some(&decision), None)
            .is_none()
    );
    assert_eq!(same[0].overridden_by.as_deref(), Some("maintainer"));

    // A resolution-only finding is not covered, even with an active override.
    let secret = "Q7m2Vx9c2L-resolved";
    let config: gitforgeops::config::schema::GatewayConfig = serde_json::from_value(json!({
        "consumers": [{
            "id": "app",
            "username": "app",
            "namespace": "ferrum",
            "credentials": {"keyauth": [{"key": secret}]}
        }]
    }))
    .unwrap();
    let report = ResolveReport {
        results: vec![ResolveResult {
            consumer_id: "app".into(),
            namespace: "ferrum".into(),
            cred_key: "keyauth/key".into(),
            slot: gitforgeops::secrets::slot_path("ferrum", "app", "keyauth/key"),
            placeholder: SecretPlaceholder {
                alloc: PlaceholderAlloc::Require,
                length_bytes: 32,
            },
            status: SlotStatus::Resolved,
        }],
        ..ResolveReport::default()
    };
    let scrubber = SecretScrubber::from_gateway_config_with_report(&config, &report);
    let mut resolved = reviewed.clone();
    resolved.push(policy_finding(
        "rate_limit_completeness",
        "limiter",
        &format!("resolved value {secret} weakens the limiter"),
    ));
    let message = refuse_post_resolution_policy_violations(
        &mut resolved,
        &reviewed,
        Some(&decision),
        Some(&scrubber),
    )
    .expect("a resolution-only finding refuses apply");
    assert!(message.contains("after credential resolution"), "{message}");
    assert!(
        message.contains("1 blocking finding(s) appeared only after credential resolution"),
        "{message}"
    );
    assert!(message.contains("does not cover them"), "{message}");
    assert!(message.contains("rate_limit_completeness"), "{message}");
    assert!(!message.contains("backend_scheme"), "{message}");
    assert!(!message.contains(secret), "{message}");
    assert_eq!(resolved[0].overridden_by.as_deref(), Some("maintainer"));
    assert!(resolved[1].is_blocking());

    // The same rule on the same resource with a different message is a
    // different finding than the one reviewed.
    let mut changed = vec![policy_finding(
        "backend_scheme",
        "app",
        "http is not allowed (resolved)",
    )];
    assert!(refuse_post_resolution_policy_violations(
        &mut changed,
        &reviewed,
        Some(&decision),
        None
    )
    .is_some());

    // A multiset: one reviewed finding covers one identical resolved finding.
    // A second identical copy that only resolution produced stays blocking,
    // in apply and in the preview alike.
    let mut duplicated = vec![reviewed[0].clone(), reviewed[0].clone()];
    let message =
        refuse_post_resolution_policy_violations(&mut duplicated, &reviewed, Some(&decision), None)
            .expect("the second identical finding is not covered");
    assert!(
        message.contains("1 blocking finding(s) appeared only after credential resolution"),
        "{message}"
    );
    assert_eq!(duplicated[0].overridden_by.as_deref(), Some("maintainer"));
    assert!(duplicated[1].is_blocking());
    let (preview, uncovered) = gitforgeops::policy::github_override::preview_policy_findings(
        &reviewed,
        Some(&[reviewed[0].clone(), reviewed[0].clone()]),
        Some(&decision),
    );
    assert_eq!(uncovered, 1);
    assert_eq!(preview.len(), 2, "{preview:?}");
    assert_eq!(preview.iter().filter(|f| f.is_blocking()).count(), 1);
    // Two reviewed copies cover two resolved copies.
    let twice = vec![reviewed[0].clone(), reviewed[0].clone()];
    let mut resolved_twice = twice.clone();
    assert!(refuse_post_resolution_policy_violations(
        &mut resolved_twice,
        &twice,
        Some(&decision),
        None
    )
    .is_none());

    // Without an active override every blocking finding refuses as before.
    let mut inactive = reviewed.clone();
    let message = refuse_post_resolution_policy_violations(
        &mut inactive,
        &reviewed,
        Some(&OverrideDecision::inactive("label missing")),
        None,
    )
    .expect("no override");
    assert!(!message.contains("appeared only after"), "{message}");
}

/// #562: `GITFORGEOPS_PR_NUMBER` is either unset/blank or a positive integer.
/// Anything else is an error, never a fallback to the commit's associated PR.
#[test]
fn pr_number_override_must_be_a_positive_integer() {
    use gitforgeops::policy::github_override::parse_pr_number;
    assert_eq!(parse_pr_number(None).unwrap(), None);
    assert_eq!(parse_pr_number(Some("")).unwrap(), None);
    assert_eq!(parse_pr_number(Some("  ")).unwrap(), None);
    assert_eq!(parse_pr_number(Some("7")).unwrap(), Some(7));
    for malformed in [
        "0",
        "-1",
        "+7",
        "7 ",
        " 7",
        "seven",
        "7.0",
        "null",
        "18446744073709551616",
    ] {
        let error = parse_pr_number(Some(malformed)).expect_err(malformed);
        assert!(
            error.to_string().contains("GITFORGEOPS_PR_NUMBER"),
            "{malformed}: {error}"
        );
    }
}

/// #562: plan quotes the approver (GitHub's text) through `peer_text`, which
/// bounds it.
#[test]
fn plan_override_note_quotes_the_approver_through_peer_text() {
    use gitforgeops::policy::github_override::plan_override_note;
    assert_eq!(
        plan_override_note(&active_decision()),
        "Blocking findings overridden by @maintainer."
    );
    let decision = OverrideDecision::Active(VerifiedOverride {
        approver: "x".repeat(20 * 1024),
        ..verified_override()
    });
    let note = plan_override_note(&decision);
    assert!(note.contains("[truncated]"), "{}", note.len());
    assert!(note.len() < 17 * 1024, "{}", note.len());
    assert_eq!(
        plan_override_note(&OverrideDecision::inactive("label missing")),
        "Override inactive: label missing."
    );
}

fn rate_limit_document(redis_failure_policy: &str) -> gitforgeops::config::schema::GatewayConfig {
    serde_json::from_value(json!({
        "plugin_configs": [
            {
                "id": "limiter",
                "namespace": "ferrum",
                "plugin_name": "rate_limiting",
                "scope": "global",
                "config": {
                    "limits": [{"scope": "default", "requests_per_second": 10}],
                    "redis_failure_policy": redis_failure_policy
                }
            },
            {
                "id": "unbounded",
                "namespace": "ferrum",
                "plugin_name": "rate_limiting",
                "scope": "global",
                "config": {}
            }
        ]
    }))
    .unwrap()
}

fn rate_limit_policy() -> gitforgeops::policy::PolicyConfig {
    use gitforgeops::policy::config::{PolicyRules, RateLimitCompletenessRuleConfig};
    gitforgeops::policy::PolicyConfig {
        policies: PolicyRules {
            rate_limit_completeness: RateLimitCompletenessRuleConfig {
                enabled: true,
                severity: gitforgeops::policy::Severity::Error,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

/// #562 review: `plan` and `review` preview the same policy verdict `apply`
/// reaches. A `redis_failure_policy` placeholder whose bundle value is
/// `local_fallback` produces a blocking finding only after credential
/// resolution: an active override clears the committed finding but not that
/// one, in the preview and in apply alike.
#[test]
fn preview_and_apply_agree_on_a_resolution_only_policy_finding() {
    use gitforgeops::policy::github_override::{
        apply_override, preview_policy_findings, RESOLUTION_ONLY_REMEDIATION,
    };
    use gitforgeops::policy::refusal::{
        refuse_policy_violations, refuse_post_resolution_policy_violations,
    };
    use gitforgeops::policy::{evaluate_policies, PolicyFinding};
    use gitforgeops::verdict::policy_blocker;

    let policy = rate_limit_policy();
    let unresolved = evaluate_policies(
        &rate_limit_document("${gh-env-secret:alloc=require}"),
        &policy,
    );
    let resolved = evaluate_policies(&rate_limit_document("local_fallback"), &policy);
    let blocking = |findings: &[PolicyFinding]| findings.iter().filter(|f| f.is_blocking()).count();
    assert_eq!(blocking(&unresolved), 1, "{unresolved:?}");
    assert_eq!(blocking(&resolved), 2, "{resolved:?}");

    let active = active_decision();
    let inactive = OverrideDecision::inactive("label missing");
    for decision in [None, Some(&inactive), Some(&active)] {
        // apply, api mode: gate 1 on the unresolved document, gate 2 after
        // credential resolution.
        let mut gate_one = unresolved.clone();
        if let Some(decision) = decision {
            apply_override(&mut gate_one, decision);
        }
        let first = refuse_policy_violations(&gate_one, "", decision, None);
        let mut gate_two = resolved.clone();
        let second =
            refuse_post_resolution_policy_violations(&mut gate_two, &unresolved, decision, None);
        let apply_refuses = first.is_some() || second.is_some();

        let (preview, uncovered) = preview_policy_findings(&unresolved, Some(&resolved), decision);
        let plan_blocks = policy_blocker(&preview).is_some();
        assert_eq!(plan_blocks, apply_refuses, "{decision:?}");
        assert!(plan_blocks, "{decision:?}");

        if matches!(decision, Some(OverrideDecision::Active(_))) {
            assert!(first.is_none());
            let message = second.expect("resolution-only finding refuses");
            assert!(message.contains("appeared only after credential resolution"));
            assert_eq!(uncovered, 1);
            let open: Vec<_> = preview.iter().filter(|f| f.is_blocking()).collect();
            assert_eq!(open.len(), 1, "{preview:?}");
            assert_eq!(open[0].id, "limiter");
            assert_eq!(
                open[0].remediation.as_deref(),
                Some(RESOLUTION_ONLY_REMEDIATION)
            );
            assert_eq!(policy_blocker(&preview).unwrap().count, 1);
        } else {
            assert_eq!(uncovered, 0);
            assert_eq!(policy_blocker(&preview).unwrap().count, 2);
        }
        // The committed finding appears once, not once per gate.
        assert_eq!(
            preview.iter().filter(|f| f.id == "unbounded").count(),
            1,
            "{preview:?}"
        );

        // File mode never re-checks after resolution, so neither does its
        // preview: the active override clears everything apply gates.
        let (file_preview, _) = preview_policy_findings(&unresolved, None, decision);
        assert_eq!(
            policy_blocker(&file_preview).is_some(),
            first.is_some(),
            "{decision:?}"
        );
    }
}

/// Apply mode (source == data): deleting a reviewed, tracked
/// `.gitforgeops/smoke.yaml` is a difference from the reviewed tree.
#[test]
fn actual_input_refuses_a_deleted_tracked_gitforgeops_file() {
    let (dir, _, _) = fixture();
    write(dir.path(), ".gitforgeops/smoke.yaml", "version: 2\n");
    let head = commit(dir.path());
    let tree = head_tree(dir.path());
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head)
    );
    std::fs::remove_file(dir.path().join(".gitforgeops/smoke.yaml")).unwrap();
    assert!(verify_input(&tree, dir.path(), dir.path(), false, None).is_err());
}

#[cfg(unix)]
#[test]
fn actual_input_refuses_an_executable_bit_the_review_did_not_show() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, _, tree) = fixture();
    let file = dir.path().join("src/main.rs");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Err("executable input mode differs from reviewed revision".into())
    );
}

/// A reviewed symlink is evidence for its target text only: the same link
/// passes, another target or a regular file in its place does not.
#[cfg(unix)]
#[test]
fn actual_input_binds_a_reviewed_source_symlink_to_its_target() {
    use std::os::unix::fs::symlink;

    let (dir, _, _) = fixture();
    let link = dir.path().join("tool");
    symlink("src/main.rs", &link).unwrap();
    let head = commit(dir.path());
    let tree = head_tree(dir.path());
    let verdict = || verify_input(&tree, dir.path(), dir.path(), false, None);
    assert_eq!(verdict(), Ok(head));

    std::fs::remove_file(&link).unwrap();
    symlink("/bin/sh", &link).unwrap();
    assert_eq!(
        verdict(),
        Err("uncommitted executable or repository input".into())
    );

    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, "src/main.rs").unwrap();
    assert_eq!(
        verdict(),
        Err("unsupported or changed executable input type".into())
    );
}

#[cfg(unix)]
#[test]
fn desired_input_must_be_regular_files_in_real_directories() {
    use std::os::unix::fs::symlink;

    // A link below `resources/` names bytes nobody reviewed.
    let (dir, _, tree) = fixture();
    symlink(
        "app.yaml",
        dir.path().join("resources/team/proxies/alias.yaml"),
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Err("symlink in desired input".into())
    );

    // So does a link that was itself part of the reviewed tree.
    commit(dir.path());
    assert_eq!(
        verify_input(&head_tree(dir.path()), dir.path(), dir.path(), false, None),
        Err("authorized desired input is not a regular file".into())
    );

    let (source, _, tree) = fixture();
    let data = tempfile::tempdir().unwrap();
    write(data.path(), "resources", "not a directory\n");
    assert_eq!(
        verify_input(&tree, source.path(), data.path(), false, None),
        Err("desired input root is not a directory".into())
    );
}

/// `ls-tree --full-tree` and `ls-files` disagree below the root, so a
/// subdirectory cannot stand in for the inspected checkout.
#[test]
fn override_source_must_be_the_repository_root() {
    let (dir, head, tree) = fixture();
    assert_eq!(
        verify_input(&tree, &dir.path().join("src"), dir.path(), false, None),
        Err("override source must be a repository root".into())
    );
    assert_eq!(
        verify_input(&tree, dir.path(), dir.path(), false, None),
        Ok(head)
    );
}
