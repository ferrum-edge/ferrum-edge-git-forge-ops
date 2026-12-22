use gitforgeops::diff::{
    best_practice::BestPractice, breaking::BreakingChange, resource_diff::*,
    security::SecurityFinding,
};
use gitforgeops::error::Error;
use gitforgeops::policy::config::OverrideConfig;
use gitforgeops::policy::OverrideDecision;
use gitforgeops::policy::{PolicyFinding, Severity};
use gitforgeops::review::comment_status_is_retryable;
use gitforgeops::review::enforce_comment_delivery;
use gitforgeops::review::live_comparison_precondition_error;
use gitforgeops::review::pr_comment::{
    build_review_comment_with_preview, environment_header, markdown_comment_for_terminal,
    render_spec_owned, ReviewValidationStatus, MAX_REVIEW_COMMENT_BYTES,
};
use gitforgeops::review::{
    enforce_live_comparison, enforce_offline_blockers, redact_comparison_error,
    stale_live_view_error, STALE_LIVE_VIEW_REASON,
};
use gitforgeops::secrets::ResolveReport;

/// The comment `cmd_review` posts, for a run with only validation, changes and
/// audit findings: every other input of `build_review_comment_with_preview`
/// is empty.
fn review_comment(
    validation_success: bool,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    comparison_error: Option<&str>,
) -> String {
    review_comment_with_status(
        validation_status(validation_success),
        validation_output,
        diffs,
        breaking,
        security,
        best_practices,
        comparison_error,
    )
}

fn validation_status(success: bool) -> ReviewValidationStatus {
    if success {
        ReviewValidationStatus::Passed
    } else {
        ReviewValidationStatus::Rejected
    }
}

fn review_comment_with_status(
    validation_status: ReviewValidationStatus,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    comparison_error: Option<&str>,
) -> String {
    build_review_comment_with_preview(
        validation_status,
        validation_output,
        diffs,
        breaking,
        security,
        best_practices,
        &[],
        &[],
        &[],
        None,
        None,
        comparison_error,
        None,
        &ResolveReport::default(),
        false,
        None,
        &[],
        &[],
        false,
        &Default::default(),
    )
}

/// The posted comment with every input but adoptions and offline gate
/// blockers.
#[allow(clippy::too_many_arguments)]
fn review_comment_v2(
    validation_success: bool,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    policy: &[PolicyFinding],
    unmanaged: &[UnmanagedResource],
    spec_owned: &[SpecOwnedResource],
    override_reason: Option<&str>,
    override_cfg: Option<&OverrideConfig>,
    comparison_error: Option<&str>,
    environment_note: Option<&str>,
    secrets: &ResolveReport,
    bundle_loaded: bool,
) -> String {
    review_comment_v2_with_override(
        validation_status(validation_success),
        validation_output,
        diffs,
        breaking,
        security,
        best_practices,
        policy,
        unmanaged,
        spec_owned,
        override_reason,
        override_cfg,
        comparison_error,
        environment_note,
        secrets,
        bundle_loaded,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn review_comment_v2_with_override(
    validation_status: ReviewValidationStatus,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    policy: &[PolicyFinding],
    unmanaged: &[UnmanagedResource],
    spec_owned: &[SpecOwnedResource],
    override_reason: Option<&str>,
    override_cfg: Option<&OverrideConfig>,
    comparison_error: Option<&str>,
    environment_note: Option<&str>,
    secrets: &ResolveReport,
    bundle_loaded: bool,
    security_override: Option<&OverrideDecision>,
) -> String {
    build_review_comment_with_preview(
        validation_status,
        validation_output,
        diffs,
        breaking,
        security,
        best_practices,
        policy,
        unmanaged,
        spec_owned,
        override_reason,
        override_cfg,
        comparison_error,
        environment_note,
        secrets,
        bundle_loaded,
        security_override,
        &[],
        &[],
        false,
        &Default::default(),
    )
}

#[test]
fn truncation_notice_ignores_headings_inside_validator_output() {
    // Validator output is fenced verbatim ahead of every bulk section; a
    // heading-shaped line inside it must not be mistaken for the section.
    let findings: Vec<_> = (0..100)
        .map(|index| PolicyFinding {
            rule_id: "backend_scheme".into(),
            severity: Severity::Error,
            kind: "Proxy".into(),
            id: format!("proxy-{index}"),
            namespace: "tenant".into(),
            message: "m".repeat(500),
            remediation: Some("r".repeat(500)),
            overridden_by: None,
        })
        .collect();
    let comment = review_comment_v2(
        false,
        "error: bad\n### Policy Violations\nmore\n",
        &[],
        &[],
        &[],
        &[],
        &findings,
        &[],
        &[],
        None,
        None,
        None,
        None,
        &ResolveReport::default(),
        true,
    );
    assert!(comment.len() <= MAX_REVIEW_COMMENT_BYTES);
    let notice = comment
        .split("Detail reduced or omitted from:")
        .nth(1)
        .expect("truncation notice");
    assert!(notice.contains("Policy Violations"), "{notice}");
}

#[test]
fn review_comment_shows_validation_pass() {
    let comment = review_comment(true, "", &[], &[], &[], &[], None);
    assert!(comment.contains("PASS"));
}

#[test]
fn oversized_review_preserves_every_blocker_and_names_omitted_sections() {
    use gitforgeops::secrets::placeholder::{PlaceholderAlloc, SecretPlaceholder};
    use gitforgeops::secrets::{ResolveResult, SlotStatus};

    let diffs: Vec<_> = (0..100)
        .map(|index| ResourceDiff {
            action: DiffAction::Modify,
            kind: "Proxy".into(),
            id: format!("proxy-{index}"),
            namespace: "tenant".into(),
            details: (0..20)
                .map(|field| FieldChange {
                    // The review lists field names, never old/new values.
                    // Oversize the rendered input so this exercises truncation.
                    field: format!("field-{field}-{}", "界".repeat(170)),
                    old_value: "unrendered-old-secret".repeat(32),
                    new_value: "unrendered-new-secret".repeat(32),
                })
                .collect(),
            provisioned_by: None,
        })
        .collect();
    let finding = PolicyFinding {
        rule_id: "backend_scheme".into(),
        severity: Severity::Error,
        kind: "Proxy".into(),
        id: "app".into(),
        namespace: "tenant".into(),
        message: "scheme rejected".into(),
        remediation: None,
        overridden_by: None,
    };
    // Heading-like metadata in the verdict must not hide the actual omitted
    // section from the footer's section detection.
    let policy = [
        finding.clone(),
        PolicyFinding {
            rule_id: "### Policy Violations".into(),
            ..finding
        },
    ];
    let security = [SecurityFinding {
        severity: "error".into(),
        kind: "Consumer".into(),
        id: "app".into(),
        namespace: "tenant".into(),
        message: "literal credential".into(),
    }];
    let mut secrets = ResolveReport::default();
    secrets.slot_remaps.push("orphaned broker slot".into());
    secrets.results.push(ResolveResult {
        consumer_id: "app".into(),
        namespace: "tenant".into(),
        cred_key: "keyauth/key".into(),
        slot: "tenant/app/keyauth/key".into(),
        placeholder: SecretPlaceholder {
            alloc: PlaceholderAlloc::Require,
            length_bytes: 32,
        },
        status: SlotStatus::MissingRequired,
    });
    let render = || {
        review_comment_v2(
            false,
            "mesh rejected",
            &diffs,
            &[],
            &security,
            &[],
            &policy,
            &[],
            &[spec_owned_entry("spec-proxy", true, false)],
            None,
            None,
            None,
            None,
            &secrets,
            true,
        )
    };
    let comment = render();
    assert_eq!(comment, render(), "truncation must be deterministic");
    assert!(!comment.contains("unrendered-old-secret"));
    assert!(!comment.contains("unrendered-new-secret"));
    assert!(comment.len() <= MAX_REVIEW_COMMENT_BYTES);
    assert!(
        comment.len() > MAX_REVIEW_COMMENT_BYTES - 2_000,
        "a long table row must not waste the remaining budget: {}",
        comment.len()
    );
    let verdict = comment
        .split("## Ferrum Edge Config Review")
        .next()
        .unwrap();
    for expected in [
        "Apply is blocked",
        "Validation: rejected",
        "Security Findings: 1 total, 1 blocking",
        "Policy Violations: 2 total, 2 blocking",
        "`backend_scheme`",
        "1 **CONFLICT**",
        "Credential Slot Remaps: 1 blocking",
        "1 missing required (blocking)",
    ] {
        assert!(verdict.contains(expected), "missing {expected}: {verdict}");
    }
    let notice = comment
        .split("Detail reduced or omitted from:")
        .nth(1)
        .unwrap();
    for section in [
        "Changes",
        "Security Findings",
        "Policy Violations",
        "Spec-owned Resources",
        "Credential Slot Remaps",
        "Secret Broker Slots",
    ] {
        assert!(notice.contains(section), "{notice}");
    }
}

#[test]
fn review_comment_shows_validation_fail() {
    let comment = review_comment(false, "some error", &[], &[], &[], &[], None);
    assert!(comment.contains("FAIL"));
}

#[test]
fn verified_security_only_override_clears_only_its_verdict() {
    use gitforgeops::policy::VerifiedOverride;

    let decision = OverrideDecision::Active(VerifiedOverride {
        approver: "maintainer".into(),
        permission: "write".into(),
        pr_number: 7,
        authorized_head: "a".repeat(40),
        review_id: 42,
        applied_revision: "b".repeat(40),
    });
    let security = [SecurityFinding {
        severity: "error".into(),
        kind: "Consumer".into(),
        id: "app".into(),
        namespace: "tenant".into(),
        message: "literal credential".into(),
    }];
    let comment = review_comment_v2_with_override(
        ReviewValidationStatus::Passed,
        "",
        &[],
        &[],
        &security,
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
        None,
        &ResolveReport::default(),
        true,
        Some(&decision),
    );
    assert!(!comment.contains("Apply is blocked"));
    assert!(comment.contains("Security Findings: 1 total, 0 blocking, 1 overridden"));
    assert!(comment.contains("Security findings OVERRIDDEN by `maintainer`"));
    assert!(comment.contains("literal credential"));
    // The evidence line is rendered from the verified override itself.
    assert!(
        comment.contains("PR \\#7, review 42, authorized head aaaaaaaa"),
        "{comment}"
    );
}

#[test]
fn review_comment_renders_validator_execution_failure_as_error_never_passed() {
    let comment = review_comment_with_status(
        ReviewValidationStatus::ExecutionError,
        "Validator execution error: binary not found",
        &[],
        &[],
        &[],
        &[],
        None,
    );
    assert!(comment.contains("Validation: ERROR"), "{comment}");
    assert!(comment.contains("binary not found"), "{comment}");
    assert!(!comment.contains("Validation: PASSED"), "{comment}");
}

#[test]
fn review_comment_contains_backticks_in_validator_output_safely() {
    let comment = review_comment_with_status(
        ReviewValidationStatus::ExecutionError,
        "bad value ```\n### injected heading",
        &[],
        &[],
        &[],
        &[],
        None,
    );

    assert!(comment.contains("````\nbad value ```"), "{comment}");
    assert!(comment.contains("injected heading\n````"), "{comment}");
}

#[test]
fn review_comment_bounds_validator_output() {
    let comment = review_comment_with_status(
        ReviewValidationStatus::Rejected,
        &"x".repeat(20_000),
        &[],
        &[],
        &[],
        &[],
        None,
    );

    assert!(
        comment.contains("[validator output truncated]"),
        "{comment}"
    );
    assert!(comment.len() < 13_000, "{}", comment.len());
}

#[test]
fn review_comment_includes_changes_table() {
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Proxy".to_string(),
        id: "proxy-new".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![],
        provisioned_by: None,
    }];
    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    assert!(comment.contains("proxy-new"));
    assert!(comment.contains("Add"));
}

#[test]
fn review_comment_escapes_untrusted_fields_outside_validator_output() {
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Proxy".to_string(),
        id: "row` | forged |\n### Fake pass".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![],
        provisioned_by: None,
    }];
    let comment = review_comment(
        true,
        "",
        &diffs,
        &[],
        &[],
        &[],
        Some("gateway failed\n### Forged heading @reviewers <img src=x>"),
    );

    assert!(!comment.contains("\n### Forged heading"), "{comment}");
    assert!(!comment.contains("@reviewers"), "{comment}");
    assert!(!comment.contains("| forged |"), "{comment}");
    assert!(comment.contains("&#64;reviewers"), "{comment}");
    assert!(comment.contains("&lt;img src=x&gt;"), "{comment}");
}

#[test]
fn review_comment_preserves_table_cell_escape_after_an_input_backslash() {
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Proxy".to_string(),
        id: r"left\|forged-cell".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![],
        provisioned_by: None,
    }];

    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    // Only the pipe is escaped: GFM keeps `\\|` in one cell and shows `\|`.
    assert!(comment.contains(r"`left\\|forged-cell`"), "{comment}");
    let change_row = comment
        .lines()
        .find(|line| line.contains("forged-cell"))
        .expect("change row");
    assert_eq!(change_row.matches('|').count(), 6, "{change_row}");
}

#[test]
fn review_comment_includes_breaking_changes() {
    let breaking = vec![BreakingChange {
        kind: "Proxy".to_string(),
        id: "proxy-1".to_string(),
        reason: "listen_path changed".to_string(),
    }];
    let comment = review_comment(true, "", &[], &breaking, &[], &[], None);
    assert!(comment.contains("listen\\_path changed"));
    assert!(comment.contains("Breaking"));
}

#[test]
fn review_comment_includes_security_findings() {
    let findings = vec![SecurityFinding {
        severity: "warning".to_string(),
        kind: "Consumer".to_string(),
        id: "consumer-1".to_string(),
        namespace: "team-alpha".to_string(),
        message: "Literal credential detected".to_string(),
    }];
    let comment = review_comment(true, "", &[], &[], &findings, &[], None);
    assert!(comment.contains("Literal credential"));
    // Two namespaces can hold same-named resources, so a finding is only
    // actionable when the reader can tell which one it names.
    assert!(comment.contains("team-alpha"));
}

#[test]
fn review_comment_includes_best_practices() {
    let practices = vec![BestPractice {
        severity: "warning".to_string(),
        kind: "Proxy".to_string(),
        id: "proxy-1".to_string(),
        namespace: "team-alpha".to_string(),
        message: "No rate limiting plugin".to_string(),
    }];
    let comment = review_comment(true, "", &[], &[], &[], &practices, None);
    assert!(comment.contains("rate limiting"));
    assert!(comment.contains("team-alpha"));
    assert!(comment.contains("[warning]"));
}

#[test]
fn review_comment_marks_live_comparison_as_skipped() {
    let comment = review_comment(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        Some("Live gateway comparison skipped: gateway unavailable"),
    );
    assert!(comment.contains("Changes: Skipped"));
    assert!(comment.contains("Breaking Changes: Skipped"));
    assert!(comment.contains("gateway unavailable"));
}

#[test]
fn comparison_error_cannot_forge_blocks_or_autolinks() {
    let comment = review_comment(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        Some("### Policy Violations\n1. click https://evil.example or www.evil.example"),
    );

    assert_eq!(
        comment
            .lines()
            .filter(|line| *line == "### Policy Violations")
            .count(),
        0
    );
    assert!(comment.contains("_Reason:_"));
    assert!(!comment.contains("https://evil.example"));
    assert!(!comment.contains("www.evil.example"));
    assert!(comment.contains("https&#58;//evil&#46;example"));
}

/// A pipe is escaped in every code span, not only in table cells: GFM resolves
/// backslash escapes *before* it decides where a cell ends, so one uniform
/// escape is what stops a hostile id from opening a column, and outside a
/// table the escape renders as the pipe itself.
#[test]
fn code_span_escapes_pipes_only_in_table_cells() {
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Proxy".to_string(),
        id: "table|id".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![],
        provisioned_by: None,
    }];
    let breaking = vec![BreakingChange {
        kind: "Proxy".to_string(),
        id: "bullet|id".to_string(),
        reason: "changed".to_string(),
    }];
    let comment = review_comment(true, "", &diffs, &breaking, &[], &[], None);

    assert!(comment.contains("`table\\|id`"), "{comment}");
    // Outside a table GitHub would show the escape's backslash (cmark-gfm),
    // and a list item's pipe cannot end anything.
    assert!(comment.contains("`bullet|id`"), "{comment}");
    // The forged pipe never becomes a cell boundary: the row still has the
    // four columns the header declares.
    let change_row = comment
        .lines()
        .find(|line| line.contains("table"))
        .expect("change row");
    assert_eq!(change_row.matches('|').count(), 6, "{change_row}");
}

#[test]
fn review_comment_replaces_invisible_format_characters_and_blank_inline_fields() {
    let findings = vec![SecurityFinding {
        severity: "warning".to_string(),
        kind: " \t".to_string(),
        id: "safe\u{202e}hidden\u{200b}".to_string(),
        namespace: "ferrum".to_string(),
        message: "credential\u{2066} finding".to_string(),
    }];
    let comment = review_comment(true, "", &[], &[], &findings, &[], None);

    assert!(!comment.contains('\u{202e}'));
    assert!(!comment.contains('\u{200b}'));
    assert!(!comment.contains('\u{2066}'));
    assert!(comment.contains("**(none) `safe�hidden�`**"));
    assert!(comment.contains("credential� finding"));
}

#[test]
fn inline_sanitizers_keep_tabs_and_scrub_line_separators() {
    let findings = vec![SecurityFinding {
        severity: "warning".to_string(),
        kind: "Proxy".to_string(),
        id: "tab\tseparated".to_string(),
        namespace: "ferrum".to_string(),
        message: "line\u{2028}separator\u{2029}pair".to_string(),
    }];
    let comment = review_comment(true, "", &[], &[], &findings, &[], None);

    assert!(comment.contains("tab\tseparated"), "{comment}");
    assert!(comment.contains("line�separator�pair"), "{comment}");
    assert!(!comment.contains('\u{2028}'));
    assert!(!comment.contains('\u{2029}'));
}

#[test]
fn fenced_validation_output_keeps_tabs_and_scrubs_line_separators() {
    let comment = review_comment(
        false,
        "error:\n\tat proxy-a\u{2028}forged",
        &[],
        &[],
        &[],
        &[],
        None,
    );

    assert!(comment.contains("error:\n\tat proxy-a�forged"), "{comment}");
    assert!(!comment.contains('\u{2028}'));
}

#[test]
fn terminal_review_leaves_fenced_validation_output_undecoded() {
    let comment = review_comment(
        false,
        "literal &#96;&#96;&#96; and &lt;tag&gt; and &#46;",
        &[],
        &[],
        &[],
        &[],
        Some("skipped &#46; reason"),
    );
    let terminal = markdown_comment_for_terminal(&comment);

    // Fenced validator output is never entity-escaped on the way in, so
    // decoding it would rewrite the tool's own text — and `&#96;` x3 would
    // decode into a fence that escapes the block.
    assert!(
        terminal.contains("literal &#96;&#96;&#96; and &lt;tag&gt; and &#46;"),
        "{terminal}"
    );
    assert!(!terminal.contains("literal ``` and <tag>"), "{terminal}");
    // Inline text outside the fence still round-trips.
    assert!(terminal.contains("skipped &#46; reason"), "{terminal}");
}

/// Markdown fences do not hide a leading `::` from the Actions runner, so the
/// terminal rendering neutralizes every physical line — including one that is
/// indented, which the runner trims before parsing — without decoding the
/// fenced validator bytes.
#[test]
fn terminal_review_neutralizes_workflow_commands_inside_a_fence() {
    let comment = review_comment(
        false,
        "::error::forged\n\t::warning::indented\nliteral &#96;&#96;&#96; and &#46;",
        &[],
        &[],
        &[],
        &[],
        None,
    );
    let terminal = markdown_comment_for_terminal(&comment);

    for line in terminal.lines() {
        assert!(
            !line.trim_start().starts_with("::"),
            "terminal line parses as a workflow command: {line:?}"
        );
    }
    assert!(terminal.contains('\u{fffd}'), "{terminal}");
    // Fenced content is still not entity-decoded.
    assert!(terminal.contains("literal &#96;&#96;&#96;"), "{terminal}");
    assert!(terminal.contains("&#46;"), "{terminal}");
}

#[test]
fn terminal_review_decodes_only_entities_emitted_by_the_markdown_sanitizer() {
    let comment = review_comment(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        Some("https://api.example/path_with_value & literal &#46;"),
    );
    let terminal = markdown_comment_for_terminal(&comment);

    assert!(terminal.contains("https://api.example/path_with_value & literal &#46;"));
    assert!(!terminal.contains("api&#46;example"));
}

#[test]
fn live_review_rejects_a_vacuous_zero_namespace_comparison() {
    let error = live_comparison_precondition_error(&[]).expect("empty scope must fail closed");
    assert!(error.contains("no trusted namespaces"));
    assert!(live_comparison_precondition_error(&["default".to_string()]).is_none());
}

#[test]
fn trusted_live_review_requires_pr_comment_delivery() {
    let error = enforce_comment_delivery(true, Some("GitHub returned 403"))
        .expect_err("trusted live review must fail when its comment is not delivered");
    assert!(error.to_string().contains("could not post its result"));
    assert!(enforce_comment_delivery(false, Some("GitHub returned 403")).is_ok());
    assert!(enforce_comment_delivery(true, None).is_ok());
}

#[test]
fn github_comment_retries_only_explicit_transient_responses() {
    for status in [408, 429, 503] {
        assert!(comment_status_is_retryable(status), "status {status}");
    }
    for status in [400, 401, 403, 404, 409, 422, 500, 501, 502, 504] {
        assert!(!comment_status_is_retryable(status), "status {status}");
    }
}

#[test]
fn review_comment_v2_uses_configured_override_label_and_permission() {
    let policy = vec![PolicyFinding {
        rule_id: "backend_scheme".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: "my-api".to_string(),
        namespace: "ferrum".to_string(),
        message: "http is not allowed".to_string(),
        remediation: None,
        overridden_by: None,
    }];

    let override_cfg = OverrideConfig {
        require_label: "acme/bypass".to_string(),
        required_permission: "admin".to_string(),
    };

    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        None,
        Some(&override_cfg),
        None,
        None,
        &ResolveReport::default(),
        true, // bundle_loaded — test contexts have a bundle
    );

    assert!(
        comment.contains("acme/bypass"),
        "message should include configured label; got:\n{comment}"
    );
    assert!(
        comment.contains("`admin` permission"),
        "message should include configured permission tier; got:\n{comment}"
    );
    assert!(
        !comment.contains("`write` permission"),
        "stale hardcoded permission should be gone; got:\n{comment}"
    );
}

#[test]
fn review_comment_v2_falls_back_to_defaults_when_no_override_config() {
    let policy = vec![PolicyFinding {
        rule_id: "backend_scheme".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: "my-api".to_string(),
        namespace: "ferrum".to_string(),
        message: "http is not allowed".to_string(),
        remediation: None,
        overridden_by: None,
    }];

    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        None,
        None,
        None,
        None,
        &ResolveReport::default(),
        true, // bundle_loaded — test contexts have a bundle
    );

    assert!(comment.contains("gitforgeops/policy-override"));
    assert!(comment.contains("`write` permission"));
}

#[test]
fn review_comment_sanitizes_policy_text_as_single_line_markdown() {
    let policy = vec![PolicyFinding {
        rule_id: "allowed_backend_domains`".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: "api`\n### Forged Result".to_string(),
        namespace: "ferrum".to_string(),
        message: "bad destination\n\n### Policy Violations\n<!-- hidden".to_string(),
        remediation: Some("remove it\r\n_No blocking violations._".to_string()),
        overridden_by: None,
    }];

    let override_cfg = OverrideConfig {
        require_label: "x`\n\n_No blocking violations._".to_string(),
        required_permission: "write`\n### Forged Permission".to_string(),
    };
    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        Some("missing _override_\n\n_No blocking violations._"),
        Some(&override_cfg),
        None,
        None,
        &ResolveReport::default(),
        true,
    );

    assert_eq!(
        comment
            .lines()
            .filter(|line| *line == "### Policy Violations")
            .count(),
        1
    );
    assert!(!comment.contains("\n### Forged Result"));
    assert!(!comment.lines().any(|line| line.starts_with("<!-- hidden")));
    assert!(comment.contains("&lt;\\!-- hidden"), "{comment}");
    assert!(comment.contains("``api` ### Forged Result``"), "{comment}");
    assert!(!comment.contains("\r"));
    assert_eq!(
        comment
            .lines()
            .filter(|line| *line == "_No blocking violations._")
            .count(),
        0
    );
    assert!(!comment.contains("\n### Forged Permission"));
}

#[test]
fn review_comment_sanitizes_every_resource_section() {
    let forged = "value`|\n\n### Forged Result\n<!-- hidden @github/support";
    let diffs = vec![ResourceDiff {
        action: DiffAction::Modify,
        kind: forged.to_string(),
        id: forged.to_string(),
        namespace: "ferrum".to_string(),
        details: vec![FieldChange {
            field: forged.to_string(),
            old_value: String::new(),
            new_value: String::new(),
        }],
        provisioned_by: None,
    }];
    let breaking = vec![BreakingChange {
        kind: forged.to_string(),
        id: forged.to_string(),
        reason: forged.to_string(),
    }];
    let security = vec![SecurityFinding {
        severity: "error".to_string(),
        kind: forged.to_string(),
        id: forged.to_string(),
        namespace: forged.to_string(),
        message: forged.to_string(),
    }];
    let best_practices = vec![BestPractice {
        severity: forged.to_string(),
        kind: forged.to_string(),
        id: forged.to_string(),
        namespace: forged.to_string(),
        message: forged.to_string(),
    }];
    let unmanaged = vec![UnmanagedResource {
        kind: forged.to_string(),
        id: forged.to_string(),
        namespace: forged.to_string(),
    }];
    let spec_owned = vec![SpecOwnedResource {
        kind: forged.to_string(),
        id: forged.to_string(),
        namespace: forged.to_string(),
        api_spec_id: forged.to_string(),
        declared_in_repo: false,
        pruned: false,
        prune_eligible: false,
    }];
    let environment_note = environment_header(forged, forged, forged);

    let comment = review_comment_v2(
        true,
        "",
        &diffs,
        &breaking,
        &security,
        &best_practices,
        &[],
        &unmanaged,
        &spec_owned,
        None,
        None,
        None,
        Some(&environment_note),
        &ResolveReport::default(),
        true,
    );

    assert!(!comment.lines().any(|line| line == "### Forged Result"));
    assert!(!comment.lines().any(|line| line.starts_with("<!-- hidden")));
    assert!(comment.contains("&lt;\\!-- hidden"), "{comment}");
    assert!(comment.contains("&#64;github/support"));
    assert!(comment.contains("\\|"));
}

#[test]
fn review_comment_neutralizes_mentions_in_inline_findings() {
    let policy = vec![PolicyFinding {
        rule_id: "allowed_backend_domains".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: "api".to_string(),
        namespace: "ferrum".to_string(),
        message: "backend_host='@github/support' is disallowed".to_string(),
        remediation: None,
        overridden_by: None,
    }];
    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        None,
        None,
        None,
        None,
        &ResolveReport::default(),
        true,
    );

    assert!(comment.contains("&#64;github/support"));
    assert!(!comment.contains("@github/support"));
}

#[test]
fn review_comment_preserves_trusted_markup_and_names_empty_code_spans() {
    let policy = vec![PolicyFinding {
        rule_id: "backend_scheme".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: String::new(),
        namespace: String::new(),
        message: "missing identity".to_string(),
        remediation: None,
        overridden_by: None,
    }];
    let note = environment_header("production", "Shared", "Incremental");
    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        None,
        None,
        None,
        Some(&note),
        &ResolveReport::default(),
        true,
    );

    assert!(comment.starts_with("### Apply verdict\n\n"));
    assert!(comment
        .contains("Environment: `production` · Ownership: `Shared` · Strategy: `Incremental`\n\n"));
    assert!(comment.contains("**Proxy `(unnamed)`** (`(unnamed)`): missing identity"));
    assert!(!comment.contains("``"));
}

#[test]
fn review_comment_uses_a_safe_fence_for_validation_output() {
    let comment = review_comment(
        false,
        "failed\n```\n### Forged Result",
        &[],
        &[],
        &[],
        &[],
        None,
    );

    assert!(comment.contains("````\nfailed\n```\n### Forged Result\n````"));
}

#[test]
fn review_comment_scrubs_controls_and_bidi_from_validation_output() {
    let comment = review_comment(
        false,
        "line one\u{1b}[31m\nline \u{202e}two",
        &[],
        &[],
        &[],
        &[],
        None,
    );

    assert!(comment.contains("line one�[31m\nline �two"));
    assert!(!comment.contains('\u{1b}'));
    assert!(!comment.contains('\u{202e}'));
}

#[test]
fn review_comment_credential_section_discloses_bundle_context_when_absent() {
    use gitforgeops::secrets::placeholder::{PlaceholderAlloc, SecretPlaceholder};
    use gitforgeops::secrets::{ResolveReport, ResolveResult, SlotStatus};

    // Build a report that looks like what resolve_secrets would produce
    // against an empty bundle: a single placeholder marked NeedsAllocation.
    let mut report = ResolveReport::default();
    report.results.push(ResolveResult {
        consumer_id: "app".to_string(),
        namespace: "ferrum".to_string(),
        cred_key: "api_key".to_string(),
        slot: "ferrum/app/api_key".to_string(),
        placeholder: SecretPlaceholder {
            alloc: PlaceholderAlloc::Generate,
            length_bytes: 32,
        },
        status: SlotStatus::NeedsAllocation,
    });

    // bundle_loaded=false → disclaimer present, status wording not shown
    let no_bundle = review_comment_v2(
        true,
        "",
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
        &report,
        false,
    );
    assert!(
        no_bundle.contains("actual allocation status is determined at apply time"),
        "expected bundle-context disclaimer when bundle_loaded=false; got:\n{no_bundle}"
    );
    // Without bundle, we show the alloc mode, not a bundle-dependent status.
    assert!(no_bundle.contains("Generate"));
    assert!(!no_bundle.contains("needs allocation (generated on apply)"));

    // bundle_loaded=true → no disclaimer, full status wording
    let with_bundle = review_comment_v2(
        true,
        "",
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
        &report,
        true,
    );
    assert!(!with_bundle.contains("actual allocation status is determined at apply time"));
    assert!(with_bundle.contains("needs allocation (generated on apply)"));

    report.results[0].status = SlotStatus::MissingRequired;
    let missing_required = review_comment_v2(
        true,
        "",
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
        &report,
        true,
    );
    assert!(missing_required.contains("**MISSING (required)**"));
}

#[test]
fn review_comment_cap_renders_the_same_prefix_across_runs() {
    use gitforgeops::config::schema::{GatewayConfig, Proxy};
    use gitforgeops::diff::compute_diff_with_ownership;

    let proxies: Vec<Proxy> = (0..120)
        .map(|index| {
            serde_json::from_value(serde_json::json!({
                "id": format!("p-{index:03}"),
                "namespace": "ferrum",
                "backend_host": "example.com",
                "backend_port": 443,
            }))
            .unwrap()
        })
        .collect();
    let desired = GatewayConfig {
        proxies,
        ..Default::default()
    };
    let actual = GatewayConfig::default();

    let render = || {
        let result =
            compute_diff_with_ownership(&desired, &actual, Some(&std::collections::HashSet::new()))
                .unwrap();
        review_comment_v2(
            true,
            "",
            &result.diffs,
            &[],
            &[],
            &[],
            &[],
            &result.unmanaged,
            &result.spec_owned,
            None,
            None,
            None,
            None,
            &ResolveReport::default(),
            false,
        )
    };

    let first = render();
    let second = render();
    assert_eq!(first, second, "review comment must be deterministic");

    // 120 adds, capped at 100 rows: the deterministic (ns, kind, id) prefix is
    // what a reviewer sees, and the last 20 are named only by the omission row.
    assert!(first.contains("20 additional change(s) omitted"), "{first}");
    assert!(first.contains("p-000"), "{first}");
    assert!(first.contains("p-099"), "{first}");
    assert!(!first.contains("p-119"), "{first}");
}

// --- Spec-owned section ------------------------------------------------------

fn spec_owned_entry(id: &str, declared_in_repo: bool, pruned: bool) -> SpecOwnedResource {
    SpecOwnedResource {
        kind: "Proxy".to_string(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        api_spec_id: "spec-7".to_string(),
        declared_in_repo,
        pruned,
        prune_eligible: pruned,
    }
}

#[test]
fn spec_owned_section_is_omitted_when_empty() {
    assert!(render_spec_owned(&[]).is_empty());
}

#[test]
fn spec_owned_section_lists_resources_with_owning_spec() {
    let md = render_spec_owned(&[spec_owned_entry("from-spec", false, false)]);

    assert!(md.contains("### Spec-owned Resources"), "{md}");
    assert!(md.contains("`from-spec`"), "{md}");
    assert!(md.contains("spec `spec-7`"), "{md}");
    assert!(md.contains("api_spec_id"), "{md}");
    assert!(!md.contains("CONFLICT"), "{md}");
}

#[test]
fn spec_owned_section_calls_out_repo_conflicts() {
    let md = render_spec_owned(&[
        spec_owned_entry("from-spec", false, false),
        spec_owned_entry("shared-id", true, false),
    ]);

    assert!(md.contains("CONFLICT: this repo also declares it"), "{md}");
    assert!(
        md.contains("1 resource(s) are declared both here and by an API spec"),
        "{md}"
    );
}

#[test]
fn spec_owned_section_marks_confirmed_deletions() {
    let md = render_spec_owned(&[spec_owned_entry("from-spec", false, true)]);

    assert!(md.contains("will be DELETED"), "{md}");
    assert!(md.contains("--confirm-api-spec-deletion"), "{md}");
}

#[test]
fn review_comment_v2_renders_spec_owned_section() {
    let spec_owned = vec![spec_owned_entry("shared-id", true, false)];

    let comment = review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &spec_owned,
        None,
        None,
        None,
        None,
        &ResolveReport::default(),
        true,
    );

    assert!(comment.contains("### Spec-owned Resources"), "{comment}");
    assert!(comment.contains("`shared-id`"), "{comment}");
    assert!(comment.contains("CONFLICT"), "{comment}");
}

#[test]
fn review_comment_v2_omits_spec_owned_section_when_empty() {
    let comment = review_comment_v2(
        true,
        "",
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
        true,
    );

    assert!(!comment.contains("### Spec-owned Resources"), "{comment}");
    assert!(
        comment.contains("Spec-owned Resources: 0 total"),
        "{comment}"
    );
}

#[test]
fn review_comment_is_utf8_safe_bounded_and_reports_omissions() {
    let diffs = (0..1_000)
        .map(|index| ResourceDiff {
            action: DiffAction::Modify,
            kind: "Consumer".to_string(),
            id: format!("consumer-{index}-{}", "界".repeat(300)),
            namespace: "tenant".to_string(),
            details: (0..40)
                .map(|field| FieldChange {
                    field: format!("credentials.field-{field}"),
                    old_value: "old".to_string(),
                    new_value: "new".to_string(),
                })
                .collect(),
            provisioned_by: None,
        })
        .collect::<Vec<_>>();
    let validation = format!("error before embedded fence ``` {}", "診".repeat(10_000));

    let comment = review_comment_v2(
        false,
        &validation,
        &diffs,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
        Some("Environment: `production`"),
        &ResolveReport::default(),
        true,
    );

    assert!(
        comment.len() <= MAX_REVIEW_COMMENT_BYTES,
        "{}",
        comment.len()
    );
    assert!(comment.is_char_boundary(comment.len()));
    assert!(comment.contains("omitted"), "{comment}");
    assert!(
        comment.contains("````\nerror before embedded fence ```"),
        "validator-controlled backticks must remain inside a longer fence: {comment}"
    );
    assert!(
        comment.contains("\n````\n\n"),
        "validation fence must close cleanly: {comment}"
    );
}

#[test]
fn review_comment_renders_credential_slot_remaps_as_blocking() {
    // Rendered from the report alone, with no declared slots: the whole point
    // of the finding is that the *bundle* still holds a value the repository
    // stopped declaring, so a section gated on declared slots would hide the
    // shrink-to-nothing case.
    let mut report = ResolveReport::default();
    report.slot_remaps.push(
        "credential slot 'ferrum/app/keyauth/[1]/key' is orphaned: the credential bundle still \
         holds a value for it"
            .to_string(),
    );

    let comment = review_comment_v2(
        true,
        "",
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
        &report,
        true,
    );

    assert!(
        comment.contains("### Credential Slot Remaps"),
        "expected the remap section: {comment}"
    );
    assert!(
        comment.contains("ferrum/app/keyauth/\\[1\\]/key"),
        "the slot must be named (markdown-escaped): {comment}"
    );
    assert!(
        comment.contains("**Apply is blocked.**"),
        "the reviewer must see that this is terminal: {comment}"
    );
    assert!(
        comment.contains("--allow-credential-slot-remap"),
        "the opt-in must be named: {comment}"
    );
}

#[test]
fn review_comment_omits_the_remap_section_when_there_are_none() {
    let comment = review_comment_v2(
        true,
        "",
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
        true,
    );

    assert!(!comment.contains("### Credential Slot Remaps"), "{comment}");
    assert!(
        comment.contains("Credential Slot Remaps: 0 blocking"),
        "{comment}"
    );
}

#[test]
fn review_comment_marks_error_severity_security_findings_as_blocking() {
    let findings = vec![
        SecurityFinding {
            severity: "error".to_string(),
            kind: "Consumer".to_string(),
            id: "app".to_string(),
            namespace: "ferrum".to_string(),
            message: "Literal credential in 'keyauth[0].key' on consumer app".to_string(),
        },
        SecurityFinding {
            severity: "warning".to_string(),
            kind: "Proxy".to_string(),
            id: "p1".to_string(),
            namespace: "ferrum".to_string(),
            message: "No auth plugin attached".to_string(),
        },
    ];

    let comment = review_comment(true, "", &[], &[], &findings, &[], None);

    assert!(
        comment.contains("**Apply is blocked** by 1 error-severity security finding"),
        "the comment must state apply's verdict: {comment}"
    );
    assert!(comment.contains("gh-env-secret"), "{comment}");

    // A warning-only audit is advice, not a blocker.
    let advisory = review_comment(true, "", &[], &[], &findings[1..], &[], None);
    assert!(!advisory.contains("Apply is blocked"), "{advisory}");
}

/// gitforgeops' own banner is markdown, not content. Escaping it turned
/// ``Environment: `default` `` into a line rendering literal backslashes.
#[test]
fn review_comment_environment_header_renders_as_markdown_not_escaped_text() {
    use gitforgeops::review::environment_header;

    let header = environment_header("default", "Shared", "Incremental");
    assert_eq!(
        header,
        "Environment: `default` · Ownership: `Shared` · Strategy: `Incremental`"
    );

    let comment = review_comment_v2(
        true,
        "",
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
        Some(&header),
        &ResolveReport::default(),
        true,
    );
    assert!(comment.starts_with("### Apply verdict\n\n"));
    let header_line = comment
        .lines()
        .find(|line| line.starts_with("Environment: "))
        .unwrap();
    assert_eq!(
        header_line,
        "Environment: `default` · Ownership: `Shared` · Strategy: `Incremental`"
    );
    assert!(comment.contains(&format!("{header}\n\n## Ferrum Edge Config Review")));
    assert!(
        !comment.contains("\\`"),
        "the header must not be escaped: {comment}"
    );
}

/// The three values are still operator input, so each is fenced individually
/// rather than trusted into the line.
#[test]
fn review_comment_environment_header_fences_hostile_environment_names() {
    use gitforgeops::review::environment_header;

    let header = environment_header("`rm -rf`\n## injected", "Shared", "Incremental");
    assert!(!header.contains('\n'), "line breaks flattened: {header}");
    assert!(
        !header.contains("## injected\n"),
        "an injected heading cannot start a line: {header}"
    );
    assert!(header.starts_with("Environment: "), "{header}");
    assert!(header.contains("Ownership: `Shared`"), "{header}");
}

// --- Live-comparison failures must never publish the gateway URL -----------
//
// `FERRUM_GATEWAY_URL` is a GitHub Environment secret, and `reqwest` appends
// `for url (<full url>)` to its transport errors. `cmd_review` posts the
// rendered comment to the pull request and mirrors it into
// `$GITHUB_STEP_SUMMARY`, both world-readable on a public repo.

fn comment_with_comparison_error(reason: &str) -> String {
    review_comment_v2(
        true,
        "",
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        Some(reason),
        None,
        &ResolveReport::default(),
        true,
    )
}

#[test]
fn redacted_transport_error_never_reaches_the_rendered_comment() {
    let leaky = Error::HttpClient(
        "error sending request for url (https://secret-host.internal:9443/backup): \
         connection closed before message completed"
            .to_string(),
    );

    let published = redact_comparison_error(&leaky);
    let comment = comment_with_comparison_error(&published);

    for gateway_fragment in [
        "secret-host.internal",
        "9443",
        "https://secret-host.internal:9443/backup",
    ] {
        assert!(
            !comment.contains(gateway_fragment),
            "rendered comment leaked a gateway identity fragment:\n{comment}"
        );
    }
    // Nothing URL-shaped at all, and the reviewer is still told where to look.
    assert!(!comment.contains("://"), "{comment}");
    assert!(comment.contains("could not be reached"), "{comment}");
    assert!(comment.contains("job log"), "{comment}");
}

#[test]
fn redacted_api_error_keeps_the_status_and_drops_the_body() {
    let leaky = Error::ApiError {
        status: 502,
        message: "upstream https://secret-host.internal:9443 said no <img src=x>".to_string(),
    };

    let published = redact_comparison_error(&leaky);

    assert!(published.contains("HTTP 502"), "{published}");
    assert!(!published.contains("secret-host.internal"), "{published}");
    assert!(!published.contains("<img"), "{published}");
}

#[test]
fn redacted_configuration_errors_describe_the_category_only() {
    for (error, expected) in [
        (Error::NoGatewayUrl, "no gateway URL"),
        (Error::NoJwtSecret, "no admin JWT secret"),
        (
            Error::JwtError("secret too short".to_string()),
            "admin token",
        ),
        (
            Error::Config("FERRUM_GATEWAY_CA_CERT is not valid base64".to_string()),
            "client configuration",
        ),
    ] {
        let published = redact_comparison_error(&error);
        assert!(
            published.contains(expected),
            "{published:?} should mention {expected:?}"
        );
        assert!(published.starts_with("Live gateway comparison skipped:"));
    }
}

// --- A cached /backup is not a live comparison -----------------------------

#[test]
fn cached_backup_degrades_the_review_and_fails_require_live() {
    assert!(stale_live_view_error(false).is_none());

    let reason = stale_live_view_error(true).expect("a cached /backup must degrade the review");
    let comment = comment_with_comparison_error(&reason);

    // The published reason is escaped like any other untrusted string, so the
    // header name survives with its colon entity-encoded.
    assert!(comment.contains("X-Data-Source&#58; cached"), "{comment}");
    assert!(comment.contains("stale"), "{comment}");
    assert!(comment.contains("### Changes: Skipped"), "{comment}");

    let error = enforce_live_comparison(true, Some(&reason))
        .expect_err("--require-live must reject a stale view");
    let rendered = error.to_string();
    assert!(
        rendered.contains("complete live gateway comparison"),
        "{rendered}"
    );
    assert!(rendered.contains("stale"), "{rendered}");
}

#[test]
fn live_comparison_enforcement_is_scoped_to_require_live() {
    assert!(enforce_live_comparison(true, None).is_ok());
    assert!(enforce_live_comparison(false, Some(STALE_LIVE_VIEW_REASON)).is_ok());
}

#[test]
fn offline_blocker_enforcement_is_opt_in() {
    use gitforgeops::verdict::validation_blocker;

    let blockers = vec![validation_blocker(false).expect("validation failure is a blocker")];
    assert!(enforce_offline_blockers(false, &blockers).is_ok());
    let err = enforce_offline_blockers(true, &blockers).unwrap_err();
    assert!(err.to_string().contains("apply is blocked by"), "{err}");
    assert!(enforce_offline_blockers(true, &[]).is_ok());
}

#[test]
fn review_security_verdict_uses_verified_override_without_hiding_findings() {
    use gitforgeops::policy::{github_override::apply_override, VerifiedOverride};

    let security = vec![SecurityFinding {
        severity: "error".into(),
        kind: "Consumer".into(),
        id: "app".into(),
        namespace: "ferrum".into(),
        message: "Literal credential in 'keyauth[0].key' on consumer app".into(),
    }];
    let active = OverrideDecision::Active(VerifiedOverride {
        approver: "reviewer".into(),
        permission: "write".into(),
        pr_number: 7,
        authorized_head: "a".repeat(40),
        review_id: 10,
        applied_revision: "b".repeat(40),
    });
    let inactive = OverrideDecision::inactive("label missing or verification unavailable");
    for decision in [None, Some(&inactive), Some(&active)] {
        let reason = decision.map(OverrideDecision::reason);
        let mut policy = vec![PolicyFinding {
            rule_id: "backend_scheme".into(),
            severity: Severity::Error,
            kind: "Proxy".into(),
            id: "proxy".into(),
            namespace: "ferrum".into(),
            message: "http is not allowed".into(),
            remediation: None,
            overridden_by: None,
        }];
        if let Some(decision) = decision {
            apply_override(&mut policy, decision);
        }
        let comment = review_comment_v2_with_override(
            ReviewValidationStatus::Rejected,
            "mesh rejected",
            &[],
            &[],
            &security,
            &[],
            &policy,
            &[],
            &[],
            reason.as_deref(),
            None,
            None,
            None,
            &ResolveReport::default(),
            false,
            decision,
        );
        let overridden = matches!(decision, Some(OverrideDecision::Active(_)));
        assert!(
            comment.contains("Apply is blocked"),
            "mesh still blocks: {comment}"
        );
        assert_eq!(comment.contains("1 blocking, 0 overridden"), !overridden);
        assert_eq!(
            comment.contains("Security findings OVERRIDDEN by `reviewer`"),
            overridden,
            "{comment}"
        );
        assert!(comment.contains("Literal credential in"), "{comment}");
        assert!(comment.contains("keyauth"), "{comment}");
        assert!(comment.contains("http is not allowed"), "{comment}");
        assert!(comment.contains("Validation: FAILED"), "{comment}");
        assert!(comment.contains("mesh rejected"), "{comment}");
    }
}

#[test]
fn the_mesh_retraction_banner_names_the_destination_and_the_outcome() {
    // Mesh has no live gateway API, so a pending retraction never appears
    // under "Changes". Without this banner it would reach a reviewer as
    // nothing at all.
    use gitforgeops::apply::MeshPublication;
    use gitforgeops::review::render_mesh_retraction;

    let path = "assembled/sandbox-mesh.yaml";

    let published = render_mesh_retraction(MeshPublication::Published, path);
    assert!(published.is_none());
    let never = render_mesh_retraction(MeshPublication::NeverPublished, path);
    assert!(never.is_none());

    let pending = render_mesh_retraction(MeshPublication::Retracted, path);
    let pending = pending.expect("a pending retraction is reported");
    assert!(pending.contains("RETRACT mesh"), "{pending}");
    assert!(pending.contains(path), "{pending}");

    let unattributed = render_mesh_retraction(MeshPublication::Unattributed, path);
    let unattributed = unattributed.expect("a skipped retraction is reported");
    assert!(
        unattributed.contains("RETRACT mesh: skipped"),
        "{unattributed}"
    );

    let narrowed = render_mesh_retraction(MeshPublication::NarrowedScope, path);
    let narrowed = narrowed.expect("a skipped publication is reported");
    assert!(narrowed.contains("Mesh publication skipped"), "{narrowed}");
}

/// A registered value carried by a live field reaches the PR comment only
/// through the display sink, which removes it even under Markdown escaping.
#[test]
fn review_comment_bodies_lose_registered_values_at_the_sink() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    gitforgeops::display::register_values("test", ["zq7Secret-v1", "zq7_live.field_canary.v1"])
        .unwrap();
    let diffs = vec![ResourceDiff {
        action: DiffAction::Modify,
        kind: "PluginConfig".to_string(),
        id: "zq7Secret-v1".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![FieldChange {
            field: "protocol".to_string(),
            old_value: "zq7_live.field_canary.v1".to_string(),
            new_value: "zq7Secret-v1".to_string(),
        }],
        provisioned_by: None,
    }];
    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    let published = gitforgeops::display::scrub_text(&comment);
    assert!(!published.contains("s3cr3t"), "{published}");
    assert!(!published.contains("canary"), "{published}");
    assert!(!published.contains("field\\_canary"), "{published}");
}

/// A live value on a plugin path Ferrum Edge v0.9.19 started redacting, or
/// on a shared secret GHSA-5p93-qfr5-m7m9 classified, is registered from the
/// live snapshot, so a diff that echoes it loses it at the PR comment's sink.
#[test]
fn review_comment_loses_edge_0_9_19_redacted_plugin_values() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    for (plugin_name, value, config) in [
        (
            "request_transformer",
            "zq7-transform-value-v19",
            serde_json::json!({"rules": [{"operation": "add", "target": "header",
                "value": "zq7-transform-value-v19"}]}),
        ),
        (
            "mesh_route_dispatch",
            "zq7-dispatch-value-v19",
            serde_json::json!({"rules": [{"request_transform": [{"operation": "set",
                "value": "zq7-dispatch-value-v19"}]}]}),
        ),
        (
            "ws_logging",
            "zq7-ws-collector-header-v19",
            serde_json::json!({"custom_headers": {"x-collector": "zq7-ws-collector-header-v19"}}),
        ),
        (
            "waf",
            "zq7-waf-header-present-v19",
            serde_json::json!({"global_exemptions": {"header_present": {
                "x-trusted-hop": "zq7-waf-header-present-v19"
            }}}),
        ),
        (
            "openapi_validator",
            "zq7-openapi-bypass-header-value",
            serde_json::json!({"bypass": {"header_present": {
                "x-internal-scan": "zq7-openapi-bypass-header-value"
            }}}),
        ),
        (
            "ai_semantic_firewall",
            "zq7-firewall-snippet-hash-salt",
            serde_json::json!({"privacy": {"snippet_hash_salt": "zq7-firewall-snippet-hash-salt"}}),
        ),
        (
            "fault_injection",
            "zq7-fault-match-header-v19",
            serde_json::json!({"match": {"headers": {"x-chaos": "zq7-fault-match-header-v19"}}}),
        ),
        (
            "response_mock",
            "zq7-mock-match-header-v19",
            serde_json::json!({"rules": [{"match": {"headers": {
                "x-mock": "zq7-mock-match-header-v19"
            }}}]}),
        ),
        (
            "response_mock",
            "zq7-mock-query-condition-v19",
            serde_json::json!({"rules": [{"match": {"query_params": {
                "mock": "zq7-mock-query-condition-v19"
            }}}]}),
        ),
        (
            "ldap_auth",
            "ldaps://zq7-ldap-failover-v19",
            serde_json::json!({"failover_ldap_urls": ["ldaps://zq7-ldap-failover-v19"]}),
        ),
    ] {
        let config = serde_json::from_value(serde_json::json!({
            "plugin_configs": [{"id": "plugin", "namespace": "ferrum",
                "plugin_name": plugin_name, "scope": "global", "config": config}]
        }))
        .unwrap();
        gitforgeops::display::register_gateway_config(&config).unwrap();
        let diffs = vec![ResourceDiff {
            action: DiffAction::Modify,
            kind: "PluginConfig".to_string(),
            id: "plugin".to_string(),
            namespace: "ferrum".to_string(),
            // The changes table renders the field, so the value travels there.
            details: vec![FieldChange {
                field: format!("config {value}"),
                old_value: value.to_string(),
                new_value: "changed".to_string(),
            }],
            provisioned_by: None,
        }];
        let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
        // Markdown escaping may respell the value; the canary survives it.
        assert!(
            comment.contains("zq7"),
            "{plugin_name}: the formatter must actually echo the live value"
        );
        let published = gitforgeops::display::scrub_text(&comment);
        assert!(!published.contains("zq7"), "{plugin_name}: {published}");
        assert!(
            published.contains("[REDACTED]"),
            "{plugin_name}: {published}"
        );
    }
}

/// A live value on a credential or operator-chosen token Ferrum Edge
/// redacts after v0.9.20 is registered from the live snapshot, so a diff that
/// echoes it loses it at the PR comment's sink.
#[test]
fn review_comment_loses_edge_post_0_9_20_redacted_plugin_values() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    for (plugin_name, value, config) in [
        (
            "ai_tool_governor",
            "zq7-approval-header-post-v20",
            serde_json::json!({"approval": {"headers": {
                "x-approval-auth": "zq7-approval-header-post-v20"
            }}}),
        ),
        (
            "mcp_gateway",
            "zq7-mcp-server-header-post-v20",
            serde_json::json!({"servers": {"docs": {"headers": {
                "x-functions-key": "zq7-mcp-server-header-post-v20"
            }}}}),
        ),
        (
            "request_termination",
            "zq7-kill-token-post-v20",
            serde_json::json!({"trigger": {"header": "x-kill",
                "header_value": "zq7-kill-token-post-v20"}}),
        ),
        (
            "transaction_debugger",
            "zq7-debug-selector-post-v20",
            serde_json::json!({"capture_request_header": "x-debug",
                "capture_request_header_value": "zq7-debug-selector-post-v20"}),
        ),
        (
            "waf",
            "zq7-waf-condition-post-v20",
            serde_json::json!({"custom_rules": [{"conditions": {"headers": {
                "x-tenant": "zq7-waf-condition-post-v20"
            }}}]}),
        ),
        (
            "mesh_route_dispatch",
            "zq7-route-operand-post-v20",
            serde_json::json!({"rules": [{"match": {"query_params": {
                "tenant": {"exact": "zq7-route-operand-post-v20"}
            }}}]}),
        ),
    ] {
        let config = serde_json::from_value(serde_json::json!({
            "plugin_configs": [{"id": "plugin", "namespace": "ferrum",
                "plugin_name": plugin_name, "scope": "global", "config": config}]
        }))
        .unwrap();
        gitforgeops::display::register_gateway_config(&config).unwrap();
        let diffs = vec![ResourceDiff {
            action: DiffAction::Modify,
            kind: "PluginConfig".to_string(),
            id: "plugin".to_string(),
            namespace: "ferrum".to_string(),
            details: vec![FieldChange {
                field: format!("config {value}"),
                old_value: value.to_string(),
                new_value: "changed".to_string(),
            }],
            provisioned_by: None,
        }];
        let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
        assert!(
            comment.contains("zq7"),
            "{plugin_name}: the formatter must actually echo the live value"
        );
        let published = gitforgeops::display::scrub_text(&comment);
        assert!(!published.contains("zq7"), "{plugin_name}: {published}");
        assert!(
            published.contains("[REDACTED]"),
            "{plugin_name}: {published}"
        );
    }
}

/// Both formatter paths must be protected by the final publication sink:
/// inline code collapses CRLF to one space; prose escapes Markdown punctuation.
#[test]
fn review_formatter_spellings_of_live_credentials_are_redacted() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    for secret in ["Q7\r\nx9-secret", "Q7_[x]*.!@|credential"] {
        let config = serde_json::from_value(serde_json::json!({
            "consumers": [{"id": "probe", "namespace": "ferrum", "username": "client",
                "credentials": {"keyauth": [{"key": secret}]}}]
        }))
        .unwrap();
        gitforgeops::display::register_gateway_config(&config).unwrap();
        let diffs = vec![ResourceDiff {
            action: DiffAction::Modify,
            kind: "Consumer".to_string(),
            id: secret.to_string(),
            namespace: "ferrum".to_string(),
            details: vec![FieldChange {
                field: format!("changed {secret}"),
                old_value: secret.to_string(),
                new_value: "changed".to_string(),
            }],
            provisioned_by: None,
        }];
        let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
        assert!(
            comment.contains("Q7"),
            "the formatter must actually echo the live value"
        );
        let published = gitforgeops::display::scrub_text(&comment);
        assert!(!published.contains("Q7"), "{published}");
        assert!(published.contains("[REDACTED]"), "{published}");
        assert!(published.contains("changed"), "{published}");
    }
}

/// GHSA-vxj2-vppp-782j: a live `PluginConfig.trigger` header, query or cookie
/// operand is registered from the live snapshot, so a review comment that
/// echoes it loses it at the sink; the text around it survives.
#[test]
fn review_comment_loses_live_trigger_operands() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    for (label, value, trigger) in [
        (
            "header",
            "zq8-trigger-header-operand",
            serde_json::json!({"when": {"match": {"header": {"name": "x-skip-waf",
                "value": {"exact": ["zq8-trigger-header-operand"]}}}}}),
        ),
        (
            "query",
            "zq8-trigger-query-operand",
            serde_json::json!({"when": {"any": [{"match": {"query": {"name": "debug-mode",
                "value": {"prefix": ["zq8-trigger-query-operand"]}}}}]}}),
        ),
        (
            "cookie",
            "zq8-trigger-cookie-operand",
            serde_json::json!({"when": {"not": {"match": {"cookie": {"name": "session-tier",
                "value": {"regex": "zq8-trigger-cookie-operand"}}}}}}),
        ),
    ] {
        let config: gitforgeops::config::schema::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "plugin_configs": [{"id": "plugin", "namespace": "ferrum", "plugin_name": "waf",
                    "scope": "global", "config": {}, "trigger": trigger}]
            }))
            .unwrap();
        gitforgeops::display::register_gateway_config(&config).unwrap();
        let diffs = vec![ResourceDiff {
            action: DiffAction::Modify,
            kind: "PluginConfig".to_string(),
            id: "plugin".to_string(),
            namespace: "ferrum".to_string(),
            details: vec![FieldChange {
                field: format!("trigger {value} session-name"),
                old_value: value.to_string(),
                new_value: "changed".to_string(),
            }],
            provisioned_by: None,
        }];
        let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
        assert!(comment.contains("zq8"), "{label}: the comment must echo it");
        let published = gitforgeops::display::scrub_text(&comment);
        assert!(!published.contains("zq8"), "{label}: {published}");
        assert!(published.contains("[REDACTED]"), "{label}: {published}");
        assert!(published.contains("session"), "{label}: {published}");
    }
}

fn delete_of(id: &str, provisioned_by: Option<&str>) -> ResourceDiff {
    ResourceDiff {
        action: DiffAction::Delete,
        kind: "Proxy".to_string(),
        id: id.to_string(),
        namespace: "nexus".to_string(),
        details: vec![],
        provisioned_by: provisioned_by.map(str::to_string),
    }
}

#[test]
fn review_comment_attributes_a_foreign_provisioned_deletion_in_the_changes_table() {
    let diffs = vec![
        delete_of("nexus-api", Some("ferrum-nexus")),
        delete_of("old-repo-row", Some("ferrum-edge-git-forge-ops")),
    ];
    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    let nexus_row = comment
        .lines()
        .find(|line| line.contains("nexus-api"))
        .expect("nexus row");
    assert!(
        nexus_row.contains("provisioned-by: `ferrum-nexus`"),
        "{nexus_row}"
    );
    let own_row = comment
        .lines()
        .find(|line| line.contains("old-repo-row"))
        .expect("own row");
    assert!(!own_row.contains("provisioned-by"), "{own_row}");
}

#[test]
fn foreign_provisioned_deletion_warning_names_each_tool_and_escapes_labels() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    assert_eq!(
        render_foreign_provisioned_deletions(&[delete_of("mine", None)]),
        ""
    );
    let warning = render_foreign_provisioned_deletions(&[
        delete_of("a", Some("ferrum-nexus")),
        delete_of("b", Some("ferrum-nexus")),
        delete_of("c", Some("evil`\n### Fake pass @team")),
    ]);
    // Its own Markdown block after the environment banner line.
    assert!(
        warning.starts_with("\n\n> **Warning:** 3 deletion(s)"),
        "{warning}"
    );
    assert!(warning.contains("`ferrum-nexus` (2)"), "{warning}");
    assert!(warning.contains("`shared` ownership"), "{warning}");
    assert!(!warning.contains("\n### Fake pass"), "{warning}");
    assert_eq!(warning.trim().lines().count(), 1, "{warning}");
}

#[test]
fn foreign_provisioned_deletion_warning_bounds_the_tool_list_by_rendered_bytes() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    // Long labels whose characters expand when rendered as Markdown code: the
    // list stops at its byte budget, the count stays exact, and the advice
    // after the list is always there.
    let diffs: Vec<_> = (0..120)
        .map(|n| {
            delete_of(
                &format!("row-{n}"),
                Some(&format!("{n:03}{}", "`|_*<&".repeat(90))),
            )
        })
        .collect();
    let warning = render_foreign_provisioned_deletions(&diffs);
    assert!(warning.contains("120 deletion(s)"), "{warning}");
    let listed = warning.matches(" (1)").count();
    assert!((1..120).contains(&listed), "{listed}: {warning}");
    assert!(
        warning.contains(&format!(" and {} more tool(s)", 120 - listed)),
        "{warning}"
    );
    assert!(
        warning.ends_with("\"Sharing a namespace with other tools\"."),
        "{warning}"
    );
    let advice = gitforgeops::apply::FOREIGN_DELETION_ADVICE;
    assert!(
        warning.len() < 2_048 + advice.len() + 256,
        "{}",
        warning.len()
    );
}

#[test]
fn foreign_provisioned_deletion_warning_neutralizes_hostile_labels() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    let warning = render_foreign_provisioned_deletions(&[delete_of(
        "row",
        Some("##[error]fake\u{202e}gnp.exe\u{200b}\r\nnext"),
    )]);
    assert!(!warning.contains("##["), "{warning}");
    assert!(!warning.contains('\u{202e}'), "{warning}");
    assert!(!warning.contains('\u{200b}'), "{warning}");
    assert_eq!(warning.trim().lines().count(), 1, "{warning}");
}

#[test]
fn a_complete_review_comment_keeps_the_warning_and_changes_with_long_labels() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    let diffs: Vec<_> = (0..200)
        .map(|n| {
            delete_of(
                &format!("row-{n}"),
                Some(&format!("{n:03}{}", "`|_*<&".repeat(90))),
            )
        })
        .collect();
    let mut note = environment_header("production", "Exclusive", "Incremental");
    note.push_str(&render_foreign_provisioned_deletions(&diffs));
    let comment = build_review_comment_with_preview(
        ReviewValidationStatus::Passed,
        "",
        &diffs,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
        Some(&note),
        &ResolveReport::default(),
        false,
        None,
        &[],
        &[],
        false,
        &Default::default(),
    );
    assert!(
        comment.len() <= MAX_REVIEW_COMMENT_BYTES,
        "{}",
        comment.len()
    );
    assert!(comment.contains("200 deletion(s)"), "warning missing");
    assert!(
        comment.contains("\"Sharing a namespace with other tools\"."),
        "the warning's advice must survive"
    );
    assert!(comment.contains("### Changes"), "changes table missing");
    assert!(
        comment.contains("| Delete | Proxy | `row-0` |"),
        "first change row missing"
    );
}

#[test]
fn a_label_is_withheld_when_the_final_scrub_would_cut_its_code_span() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    // A registered value that spans the opening backtick: the final scrub of
    // the composed comment (PR post, step summary) would redact the delimiter
    // with it and leave the label as live Markdown. The review shows no label
    // there instead, and the published text keeps no part of it.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    gitforgeops::display::register_values("test", ["`Zq9tail"]).unwrap();
    // No character that would make the review quote the label.
    let label = "Zq9tail_x_ www.e.example GH-12 @team https://e.example";
    let diffs = vec![
        delete_of("row", Some(label)),
        delete_of("other", Some("ferrum-nexus")),
    ];
    let mut comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    comment.push_str(&render_foreign_provisioned_deletions(&diffs));
    let published = gitforgeops::display::scrub_text(&comment);
    assert_eq!(
        published, comment,
        "the final scrub must find nothing left to cut"
    );
    for part in ["Zq9tail", "_x_", "www.", "GH-12", "@team", "https://"] {
        assert!(!published.contains(part), "{part}: {published}");
    }
    let row = published
        .lines()
        .find(|line| line.contains("`row`"))
        .expect("row");
    assert!(
        row.ends_with("| provisioned-by: *label withheld* |"),
        "{row}"
    );
    // Unaffected labels stay, in the table and in the warning.
    assert!(
        published.contains("| `other` | provisioned-by: `ferrum-nexus` |"),
        "{published}"
    );
    assert!(
        published.contains("another tool: `ferrum-nexus` (1), *label withheld* (1)."),
        "{published}"
    );
}

#[test]
fn review_labels_are_code_spans_and_withheld_is_plain_text() {
    use gitforgeops::review::review_provisioner;

    assert_eq!(review_provisioner(Some("ferrum-nexus")), "`ferrum-nexus`");
    assert_eq!(review_provisioner(None), "*label withheld*");
}

#[test]
fn truncation_never_keeps_part_of_an_attributed_row() {
    // Whatever byte the size limit falls on, an attributed Changes row is
    // kept whole or dropped: a cut inside one would add a code-span
    // delimiter next to label text the final-scrub check never saw.
    for extra in 0..40 {
        let diffs: Vec<_> = (0..400)
            .map(|n| {
                delete_of(
                    &format!("row-{n}-{}", "r".repeat(500 + extra * 7)),
                    Some(&format!("tool-{n}-{}", "t".repeat(40))),
                )
            })
            .collect();
        let comment = build_review_comment_with_preview(
            ReviewValidationStatus::Passed,
            "",
            &diffs,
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
            false,
            &Default::default(),
        );
        assert!(comment.contains("Review output was truncated"), "{extra}");
        let rows = comment
            .lines()
            .filter(|line| line.starts_with("| Delete"))
            .count();
        assert!((1..100).contains(&rows), "{extra}: {rows}");
        for line in comment.lines().filter(|line| line.starts_with("| Delete")) {
            assert!(
                line.ends_with("` |") && line.contains("| provisioned-by: `tool-"),
                "{extra}: {line}"
            );
        }
    }
}

#[test]
fn a_label_with_a_backslash_reads_the_same_in_the_table_and_the_warning() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    // GFM (cmark-gfm) removes only the backslash it needs before a table
    // pipe, so a literal backslash is not doubled in the table.
    for (label, cell, text) in [
        // Quoted, as in the terminal; the table adds only its pipe escape.
        (r"north\south", r#"`"north\\south"`"#, r#"`"north\\south"`"#),
        (
            r"north\|south",
            r#"`"north\\\|south"`"#,
            r#"`"north\\|south"`"#,
        ),
    ] {
        let diffs = vec![delete_of("row", Some(label))];
        let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
        assert!(
            comment.contains(&format!("| provisioned-by: {cell} |")),
            "{label}: {comment}"
        );
        let warning = render_foreign_provisioned_deletions(&diffs);
        assert!(
            warning.contains(&format!("another tool: {text} (1).")),
            "{label}: {warning}"
        );
    }
}

#[test]
fn a_label_with_a_pipe_reads_the_same_in_the_table_and_the_warning() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    let diffs = vec![delete_of("row", Some("north|south"))];
    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    // The table cell needs the escape; GFM removes it there.
    assert!(
        comment.contains("| provisioned-by: `north\\|south` |"),
        "{comment}"
    );
    // A blockquote code span would show the backslash, so it has none.
    let warning = render_foreign_provisioned_deletions(&diffs);
    assert!(
        warning.contains("another tool: `north|south` (1)."),
        "{warning}"
    );
}

#[test]
fn review_labels_keep_edge_whitespace_distinguishable() {
    use gitforgeops::review::render_foreign_provisioned_deletions;

    // A code span trims edge spaces, so a padded label is quoted, as in the
    // terminal, and never reads like the unpadded one.
    let diffs = vec![
        delete_of("a", Some("ferrum-nexus")),
        delete_of("b", Some("ferrum-nexus ")),
    ];
    let comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    assert!(
        comment.contains("| `a` | provisioned-by: `ferrum-nexus` |"),
        "{comment}"
    );
    assert!(
        comment.contains("| `b` | provisioned-by: `\"ferrum-nexus \"` |"),
        "{comment}"
    );
    let warning = render_foreign_provisioned_deletions(&diffs);
    assert!(
        warning.contains("another tool: `ferrum-nexus` (1), `\"ferrum-nexus \"` (1)."),
        "{warning}"
    );
}

#[test]
fn the_terminal_review_keeps_code_span_text_literal() {
    use gitforgeops::review::{
        markdown_comment_for_terminal, render_foreign_provisioned_deletions,
    };

    let diffs = vec![
        delete_of("a", Some("north&#46;south")),
        delete_of("b", Some("east|west")),
    ];
    let mut comment = review_comment(true, "", &diffs, &[], &[], &[], None);
    comment.push_str(&render_foreign_provisioned_deletions(&diffs));
    let terminal = markdown_comment_for_terminal(&comment);
    // Code span content is shown as GitHub shows it: literally, except the
    // table's pipe escape, which GFM removes too.
    assert!(
        terminal.contains("| `a` | provisioned-by: `north&#46;south` |"),
        "{terminal}"
    );
    assert!(
        terminal.contains("| `b` | provisioned-by: `east|west` |"),
        "{terminal}"
    );
    assert!(
        terminal.contains("another tool: `east|west` (1), `north&#46;south` (1)."),
        "{terminal}"
    );
}

#[test]
fn traffic_check_names_with_a_pipe_have_no_table_escape() {
    use gitforgeops::review::markdown_comment_for_terminal;
    use gitforgeops::review::pr_comment::render_probe_bindings;
    use gitforgeops::verify::{BindingStatus, ProbeAllowlistState, SlotBinding};

    let bindings = vec![SlotBinding {
        check: "east|west health".to_string(),
        header: "x-key".to_string(),
        slot: "ferrum/probe/keyauth/0".to_string(),
        consumer: Some("ferrum/probe".to_string()),
        status: BindingStatus::Approved,
    }];
    let section = render_probe_bindings(&bindings, &[], ProbeAllowlistState::Listed);
    // A list item, not a table: GitHub would show an escape's backslash.
    assert!(section.contains("check `east|west health` ·"), "{section}");
    let terminal = markdown_comment_for_terminal(&section);
    assert!(
        terminal.contains("check `east|west health` ·"),
        "{terminal}"
    );
}

#[test]
fn code_spans_outside_tables_show_a_pipe_label_exactly() {
    use gitforgeops::review::markdown_comment_for_terminal;

    // The override check compares the label name exactly, so the instruction
    // must show it as is, on GitHub and in the terminal; table cells keep
    // their pipe escape.
    let policy = vec![PolicyFinding {
        rule_id: "backend_scheme".to_string(),
        severity: Severity::Error,
        kind: "Proxy".to_string(),
        id: "my|api".to_string(),
        namespace: "ferrum".to_string(),
        message: "http is not allowed".to_string(),
        remediation: None,
        overridden_by: None,
    }];
    let override_cfg = OverrideConfig {
        require_label: "policy|override".to_string(),
        required_permission: "admin".to_string(),
    };
    let diffs = vec![ResourceDiff {
        action: DiffAction::Add,
        kind: "Proxy".to_string(),
        id: "my|api".to_string(),
        namespace: "ferrum".to_string(),
        details: vec![],
        provisioned_by: None,
    }];
    let comment = review_comment_v2(
        true,
        "",
        &diffs,
        &[],
        &[],
        &[],
        &policy,
        &[],
        &[],
        None,
        Some(&override_cfg),
        None,
        None,
        &ResolveReport::default(),
        true,
    );
    assert!(
        comment.contains("add the `policy|override` label"),
        "{comment}"
    );
    assert!(
        comment.contains("| Add | Proxy | `my\\|api` |"),
        "{comment}"
    );
    let terminal = markdown_comment_for_terminal(&comment);
    assert!(
        terminal.contains("add the `policy|override` label"),
        "{terminal}"
    );
    assert!(
        terminal.contains("| Add | Proxy | `my|api` |"),
        "{terminal}"
    );
}

#[test]
fn an_unprotected_transition_blocks_the_verdict_and_names_the_writes() {
    let unprotected = std::collections::BTreeMap::from([(
        "team-alpha".to_string(),
        "update of PluginConfig `auth` (proxies `p1`)".to_string(),
    )]);
    let comment = build_review_comment_with_preview(
        ReviewValidationStatus::Passed,
        "",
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
        false,
        &unprotected,
    );
    assert!(comment.contains("**Apply is blocked** by the findings"));
    assert!(comment.contains("in namespace `team-alpha`"), "{comment}");
    assert!(comment.contains("auth") && comment.contains("p1"));
    assert!(comment.contains(gitforgeops::apply::COVERAGE_GAP_REMEDY));
}
