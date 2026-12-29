#!/usr/bin/env python3
"""Fail when repository/deployment controls drift below the launch baseline."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote


# Printed last, and only when every control holds. `gitforgeops doctor`
# (src/doctor/github.rs `AUDIT_SUCCESS_LINE`) requires this exact line before
# it reports the audit as passed, so an exit status alone never counts.
AUDIT_SUCCESS_LINE = "All launch protection controls are active."

ALLOWED_ACTION_PATTERNS = {
    "aquasecurity/setup-trivy@*",
    "aquasecurity/trivy-action@*",
    "docker/build-push-action@*",
    "docker/login-action@*",
    "docker/metadata-action@*",
    "docker/setup-buildx-action@*",
    "docker/setup-qemu-action@*",
    "dtolnay/rust-toolchain@*",
    "taiki-e/install-action@*",
}

# The launch-required status checks, spelled as ruleset contexts (the job name,
# not the `Workflow / job` pull-request display label). `settings-audit.yml`
# still passes them explicitly so a workflow diff shows what is enforced;
# `bootstrap_repo_settings.py` imports this tuple to build the ruleset it
# applies, so the writer and the auditor cannot drift apart.
REQUIRED_STATUS_CHECKS = (
    "rust-ci-check",
    "security-cargo-audit",
    "trusted-supply-chain-policy",
    "state-guard-reject-state-edits",
    "gitforgeops-required-static-validation",
)

# Every required context is a GitHub Actions job, so the ruleset binds each to
# the GitHub Actions app (its id on github.com). Unbound, a commit status or a
# check run from any other source with the same name satisfies the rule: a
# collaborator's own token can post one. The bootstrap writes the binding for
# every context. The audit requires it for the contexts in
# `SOURCE_BOUND_STATUS_CHECKS` and warns for the rest. Those come from
# `pull_request_target` workflows, whose definitions a pull request cannot
# edit. The binding alone does not stop a job that holds `checks: write` from
# posting under the name; the workflows rule below does, for every context.
GITHUB_ACTIONS_APP_ID = 15368
SOURCE_BOUND_STATUS_CHECKS = (
    "trusted-supply-chain-policy",
    "state-guard-reject-state-edits",
)

# The required-check binding above names a check, not the workflow that ran it,
# and every job that holds `checks: write` reports through the same app. A
# same-repository pull request can push a head with GITHUB_TOKEN (no workflow
# starts) and post a successful check run under every required name, and a
# writer can delete a failing run and post one in its place; both merge (#470,
# #632). An organization ruleset `workflows` rule closes that for the files it
# lists: only a run of the file at the default branch satisfies it, so neither a
# head without one nor a deleted run can merge. Every workflow that reports a
# required check is listed. A listed workflow runs `main`'s definition, starts
# runs only on opened, synchronize and reopened, and ignores path filters
# (docs/github-launch-controls.md, section 2a). A test keeps this tuple equal to
# the workflows in `check_supply_chain.REQUIRED_CHECK_WORKFLOWS`.
REQUIRED_RULESET_WORKFLOWS = (
    ".github/workflows/supply-chain-policy.yml",
    ".github/workflows/state-guard.yml",
    ".github/workflows/rust-ci.yml",
    ".github/workflows/security.yml",
    ".github/workflows/validate-pr.yml",
)
RELEASE_TAG_PATTERN = "refs/tags/v*"

# `settings-audit.yml` binds this environment so its administration-read token
# is released only to a job running from the protected default branch. It is
# not a deployment target: nothing applies to a gateway through it and it holds
# no gateway credential, so it is exempt from the reviewer and self-review rules
# (a reviewer would park every scheduled run in "waiting for approval", which is
# exactly the silently-stopped audit the workflow exists to prevent) and it does
# not satisfy the at-least-one-protected-environment requirement. Its branch
# policy is audited like any other environment's — that restriction is the whole
# point of moving the token here. Because it has no reviewer it may hold nothing
# but `SETTINGS_AUDIT_TOKEN`. GitHub compares environment names
# case-insensitively, so the name is matched stripped and case-folded, and
# `src/config/repo_config.rs` and the bootstrap refuse it for a deployment
# environment.
SETTINGS_AUDIT_ENVIRONMENT = "settings-audit"
SETTINGS_AUDIT_SECRET = "SETTINGS_AUDIT_TOKEN"

# Every permission the audit token can need, for the messages that name them.
# `src/doctor/github.rs` prints the same text.
AUDIT_TOKEN_PERMISSIONS = (
    "Administration: read and Environments: read for this repository, plus "
    "Actions: read when it is private or internal and Secrets: read where "
    "release.yml publishes (the upstream repository, or "
    "GITFORGEOPS_RELEASE_ENABLED=true)"
)

# `release.yml` publishes from the upstream repository, or wherever repository
# variable `GITFORGEOPS_RELEASE_ENABLED` is `true`. Its `docker` job binds this
# environment, and the Docker Hub push credentials (`DOCKERHUB_*`) are secrets
# of it, never of the repository or organization: GitHub releases those to the
# workflow file any pushed branch carries, which would reach the push token
# without `authorize-release`, the tag-ancestry check or the `v*` tag ruleset.
# The environment's deployment policy admits exactly the default branch and the
# protected release tags. Like `settings-audit` it deploys to no gateway, so it
# is exempt from the reviewer rules (a reviewer would park every publication;
# `authorize-release` is the publication gate) and does not count as the
# protected deployment environment. Because it has no reviewer it may hold
# nothing but registry credentials: `DOCKERHUB_*` and the crates.io publish
# token `CARGO_REGISTRY_TOKEN`, which `release.yml`'s `crates-io` job reads the
# same way. These rules apply only where release
# publishing is enabled; elsewhere an environment of this name is audited like
# any other. GitHub compares environment names case-insensitively, so every
# match here is on the stripped, case-folded name, and
# `src/config/repo_config.rs` refuses the name for a deployment environment.
RELEASE_ENVIRONMENT = "release"
UPSTREAM_REPOSITORY = "ferrum-edge/ferrum-edge-git-forge-ops"
REGISTRY_SECRET_PREFIX = "DOCKERHUB_"
CRATES_IO_SECRET = "CARGO_REGISTRY_TOKEN"
REGISTRY_SECRETS_LABEL = f"{REGISTRY_SECRET_PREFIX}* or {CRATES_IO_SECRET}"


def is_registry_secret(name: str) -> bool:
    """A Docker Hub push credential or the crates.io publish token."""
    folded = name.upper()
    return folded.startswith(REGISTRY_SECRET_PREFIX) or folded == CRATES_IO_SECRET

# A deployment environment that opted into unattended drift monitoring gets a
# second GitHub Environment named `<deployment-env>-monitor`. It exists only so
# a nightly `gitforgeops diff` can read the gateway without parking in "waiting
# for approval" — an approval-gated environment withholds its secrets until a
# human releases the job, which turns scheduled monitoring into no monitoring.
#
# That is a narrow, named exception and not a general weakening: the reviewer
# rule is waived ONLY for this suffix, only when the deployment environment it
# is derived from also exists, and only while the environment holds no
# deployment, broker or state-writing authority (below). `repo_config.rs`
# reserves the suffix so a deployment environment can never be named into the
# waiver, and `check_supply_chain.py` separately fences what `drift-check.yml`
# is allowed to reach at all.
MONITORING_ENVIRONMENT_SUFFIX = "-monitor"

# Secret NAMES that must never appear in a monitoring environment. Names are
# readable through the API; values are not, and are never requested. Presence
# of a name is not proof a value is correct, but absence is proof the job
# cannot reach that authority.
MONITORING_FORBIDDEN_SECRETS = (
    "FERRUM_ADMIN_JWT_SECRET",
    "FERRUM_GH_PROVISIONER_TOKEN",
    "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
    "SETTINGS_AUDIT_TOKEN",
)
MONITORING_FORBIDDEN_SECRET_PREFIXES = ("FERRUM_CREDS_BUNDLE",)

# Monitoring needs the gateway's viewer-capped key. The admin key grants
# write-equivalent authority and is forbidden even alongside the viewer key.
MONITORING_VIEWER_JWT_SECRET = "FERRUM_ADMIN_JWT_VIEWER_SECRET"

# The drift workflow whose last successful run is the monitoring evidence.
MONITORING_WORKFLOW_FILE = "drift-check.yml"
# The cron is daily; two periods of slack absorbs one missed or queued run
# without letting a silently disabled schedule pass for coverage. GitHub
# disables scheduled workflows after 60 days without repository activity, so
# "the cron line is still in the file" proves nothing on its own.
MONITORING_MAX_AGE_HOURS = 48

# A template repository is the copy customers clone from. It has no deployment
# environments and no state-writer App, because nothing on it ever applies to a
# gateway or commits an ownership ledger. Those two controls, and the
# successful-run coverage of unattended drift monitoring, are therefore not
# audited there; everything else is, including any environment that is listed.
TEMPLATE_SKIPPED_CONTROLS = (
    "template repository mode: state-writer App bypass on the default-branch "
    "ruleset is not audited (a template never commits an ownership ledger); "
    "an always-on bypass that is not an App still fails",
    "template repository mode: the at-least-one-protected-environment "
    "requirement is not audited (a template has no deployment target)",
    "template repository mode: unattended drift monitoring coverage (a recent "
    f"successful {MONITORING_WORKFLOW_FILE} run) is not audited (a template "
    "monitors no gateway)",
)


@dataclass
class Audit:
    violations: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    # Accepted states worth an operator's attention. Printed as `WARN:` lines
    # on stdout, so neither the exit code nor `doctor`'s PASS/FAIL parsing
    # changes.
    warnings: list[str] = field(default_factory=list)

    def require(self, condition: bool, violation: str, evidence: str | None = None) -> None:
        if condition:
            if evidence:
                self.evidence.append(evidence)
        else:
            self.violations.append(violation)


def gh_json(path: str, *, paginate: bool = False):
    command = ["gh", "api", path]
    if paginate:
        command.extend(["--paginate", "--slurp"])
    result = subprocess.run(command, check=False, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"GitHub API request failed for {path}: {result.stderr.strip()}")
    return json.loads(result.stdout)


def gh_actions_json(path: str, *, paginate: bool = False):
    """Read an environment, or a workflow's runs.

    GitHub serves these reads without a permission only for public resources.
    A refusal names the permission, because the error itself names only the
    endpoint, and nothing in the path says that an environment needs it.
    """
    try:
        return gh_json(path, paginate=True) if paginate else gh_json(path)
    except RuntimeError as error:
        raise RuntimeError(
            f"{error}; on a private or internal repository this read needs "
            "Actions: read on the audit token"
        ) from error


def flatten_pages(value):
    if not isinstance(value, list):
        raise RuntimeError("paginated GitHub response was not an array")
    flattened = []
    for page in value:
        if not isinstance(page, list):
            raise RuntimeError("paginated GitHub response page was not an array")
        flattened.extend(page)
    return flattened


def audit_action_permissions(
    audit: Audit, workflow: dict, actions: dict, selected: dict
) -> None:
    audit.require(
        workflow.get("default_workflow_permissions") == "read",
        "repository default GITHUB_TOKEN permission must be read",
        "default GITHUB_TOKEN permission: read",
    )
    audit.require(
        workflow.get("can_approve_pull_request_reviews") is False,
        "GitHub Actions must not be allowed to approve pull requests",
        "Actions PR approval: disabled",
    )
    audit.require(
        actions.get("allowed_actions") in {"selected", "local_only"},
        "allowed Actions policy must be selected/local-only, not all actions",
        f"allowed Actions policy: {actions.get('allowed_actions')}",
    )
    audit.require(
        actions.get("sha_pinning_required") is True,
        "repository must require full-SHA pinning for Actions",
        "full-SHA Action pinning: required",
    )
    if actions.get("allowed_actions") == "selected":
        patterns = selected.get("patterns_allowed")
        configured_patterns = set(patterns) if isinstance(patterns, list) else set()
        audit.require(
            selected.get("github_owned_allowed") is True,
            "selected Actions policy must allow GitHub-owned actions used by the workflows",
        )
        audit.require(
            selected.get("verified_allowed") is False,
            "selected Actions policy must not allow every verified Marketplace creator",
        )
        audit.require(
            configured_patterns == ALLOWED_ACTION_PATTERNS,
            "selected Actions allowlist must exactly match the reviewed third-party repositories: "
            f"expected={sorted(ALLOWED_ACTION_PATTERNS)}, actual={sorted(configured_patterns)}",
            f"third-party Action allowlist: {sorted(configured_patterns)}",
        )


def ruleset_targets_branch(ruleset: dict, branch: str) -> bool:
    # The listing includes organization rulesets. Their shape is not this
    # audit's baseline (`audit_required_workflows` checks the one rule taken
    # from them), so only the repository's own rulesets are matched here.
    if ruleset.get("source_type") != "Repository":
        return False
    if ruleset.get("target") != "branch" or ruleset.get("enforcement") != "active":
        return False
    ref_name = ruleset.get("conditions", {}).get("ref_name", {})
    includes = ref_name.get("include", [])
    excludes = ref_name.get("exclude", [])
    candidates = {"~DEFAULT_BRANCH", f"refs/heads/{branch}", branch}
    # This is a launch-control audit, not a general ref-pattern evaluator.
    # Accept exactly one of GitHub's three spellings for the default branch and
    # no exclusion patterns. A broad include or wildcard exclusion is too easy
    # to misread and may leave the protected branch outside the effective set.
    return len(includes) == 1 and includes[0] in candidates and not excludes


def audit_main_ruleset(
    audit: Audit,
    ruleset: dict,
    required_checks: set[str],
    state_writer_app_id: int | None,
    template_repo: bool = False,
) -> None:
    rules = {rule.get("type"): rule for rule in ruleset.get("rules", [])}
    for rule_type in (
        "deletion",
        "non_fast_forward",
        "pull_request",
        "required_status_checks",
        "commit_message_pattern",
    ):
        audit.require(
            rule_type in rules,
            f"main ruleset is missing required rule: {rule_type}",
        )

    pull_request = rules.get("pull_request", {}).get("parameters", {})
    audit.require(
        pull_request.get("required_approving_review_count") == 0,
        "main ruleset must allow root-reviewed PRs without approval submissions",
    )
    audit.require(
        pull_request.get("require_code_owner_review") is False,
        "main ruleset must not require Code Owner approval",
    )
    for field in (
        "require_last_push_approval",
        "require_extra_approval_for_unattributed_changes",
    ):
        audit.require(
            pull_request.get(field, False) is False,
            f"main ruleset must not require additional approval via {field}",
        )
    audit.require(
        pull_request.get("required_review_thread_resolution") is True,
        "main ruleset must require review-thread resolution",
    )
    audit.require(
        pull_request.get("dismiss_stale_reviews_on_push") is True,
        "main ruleset must dismiss stale approvals after reviewable pushes",
    )

    # `[skip ci]` suppresses every workflow, required checks included, so the
    # documented negated contains-rule is a launch control in its own right:
    # an absent, non-negated or differently-patterned rule is not the baseline
    # bootstrap installs (docs/github-launch-controls.md).
    message_parameters = rules.get("commit_message_pattern", {}).get("parameters", {})
    audit.require(
        message_parameters.get("name") == "no skip-ci on main"
        and message_parameters.get("operator") == "contains"
        and message_parameters.get("pattern") == "[skip ci]"
        and message_parameters.get("negate") is True,
        "main ruleset must reject [skip ci] commit messages via a negated "
        "contains commit_message_pattern rule",
        f"commit message pattern: {message_parameters}",
    )

    status_parameters = rules.get("required_status_checks", {}).get("parameters", {})
    # `strict_required_status_checks_policy` (require branches to be up to
    # date before merging) is an owner choice; either value is accepted.
    configured_sources = {
        check.get("context"): check.get("integration_id")
        for check in status_parameters.get("required_status_checks", [])
        if isinstance(check, dict) and check.get("context")
    }
    configured_checks = set(configured_sources)
    missing_checks = sorted(required_checks - configured_checks)
    audit.require(
        not missing_checks,
        f"main ruleset is missing required status checks: {missing_checks}",
        f"required status checks: {sorted(configured_checks)}",
    )
    for check in sorted(required_checks & configured_checks):
        if configured_sources[check] == GITHUB_ACTIONS_APP_ID:
            continue
        if check in SOURCE_BOUND_STATUS_CHECKS:
            audit.violations.append(
                f"main ruleset must bind required check {check!r} to the GitHub "
                f"Actions app (integration_id {GITHUB_ACTIONS_APP_ID}); any source "
                "with that name satisfies it otherwise"
            )
        else:
            audit.warnings.append(
                f"main ruleset accepts required check {check!r} from any source; "
                "re-run the bootstrap to bind it to the GitHub Actions app "
                f"(integration_id {GITHUB_ACTIONS_APP_ID})"
            )

    if template_repo:
        # Template mode drops only the requirement that the bypass be the
        # state-writer App. An always-on bypass that is not an App is still a
        # violation (docs/github-launch-controls.md §5): it can push to `main`
        # past every required check. Pull-request-mode actors (the template's
        # admin role) stay allowed; any other mode is treated as always-on.
        # GitHub omits `bypass_actors` for a token that may not see them, so
        # an absent field is unreadable, never an empty list.
        bypasses = ruleset.get("bypass_actors")
        readable = isinstance(bypasses, list) and all(
            isinstance(bypass, dict) for bypass in bypasses
        )
        audit.require(
            readable,
            "main ruleset bypass actors are unreadable",
            f"bypass actors: {bypasses!r}",
        )
        if readable:
            standing = sorted(
                (str(bypass.get("actor_type")), str(bypass.get("actor_id")), str(bypass.get("bypass_mode")))
                for bypass in bypasses
                if bypass.get("bypass_mode") != "pull_request"
                and bypass.get("actor_type") != "Integration"
            )
            audit.require(
                not standing,
                "main ruleset must not grant an always-on bypass to anything but "
                f"an App, even in template mode: {standing}",
            )
    else:
        bypasses = ruleset.get("bypass_actors", [])
        audit.require(
            len(bypasses) == 1,
            "main ruleset must have exactly one bypass actor in any mode: the state-writer App",
        )
        if len(bypasses) == 1:
            bypass = bypasses[0]
            audit.require(
                bypass.get("actor_type") == "Integration"
                and str(bypass.get("actor_id", "")) == str(state_writer_app_id),
                "main ruleset bypass must be the configured state-writer App",
            )
            audit.require(
                bypass.get("bypass_mode") == "always",
                "main ruleset state-writer App bypass must use always mode",
            )
    audit.evidence.append(
        f"active default-branch ruleset: {ruleset.get('name')} ({ruleset.get('id')})"
    )


def bypass_set(actors) -> frozenset | None:
    """A ruleset's bypass actors as comparable tuples; None when unreadable."""
    if not isinstance(actors, list) or not all(isinstance(a, dict) for a in actors):
        return None
    return frozenset(
        (a.get("actor_type"), str(a.get("actor_id")), a.get("bypass_mode"))
        for a in actors
    )


def audit_required_workflows(
    audit: Audit,
    repository: dict,
    branch_rules: list,
    branch: str,
    rulesets_by_id: dict,
    expected_bypass: frozenset | None,
) -> None:
    """The default branch must require each trusted workflow by path (#470).

    Read from the branch's effective rules, which include organization
    rulesets. A `workflows` entry counts only when it names this repository,
    the exact path and the default branch's ref. Every effective `workflows`
    rule, whatever it lists, must come from a ruleset (`ruleset_id`, resolved
    from the repository's ruleset listing) whose bypass actors equal the
    audited `main` ruleset's (`expected_bypass`): rulesets apply together, so
    a wider bypass on any of them exempts actors from a rule a posted check
    run cannot satisfy, and a narrower one refuses the state-writer App's
    ledger commits even when another rule admits it. An unreadable defining
    ruleset or bypass list is a violation and its entries do not count.
    GitHub offers the rule only through organization or enterprise rulesets,
    so a user-owned repository gets a warning naming the residual risk
    instead of a violation it could never clear.
    """
    repository_id = repository.get("id")
    expected_ref = f"refs/heads/{branch}"
    if repository_id is None:
        audit.violations.append("repository id is unreadable; cannot match workflows rules")
        return
    required: set[str] = set()
    for rule in branch_rules:
        if not isinstance(rule, dict) or rule.get("type") != "workflows":
            continue
        defining = rulesets_by_id.get(rule.get("ruleset_id"))
        bypass = bypass_set(defining.get("bypass_actors")) if defining else None
        if defining is None or bypass is None:
            reason = f"ruleset {rule.get('ruleset_id')} or its bypass actors are unreadable"
        elif expected_bypass is None:
            reason = "the main ruleset's bypass actors could not be established"
        elif bypass != expected_bypass:
            reason = (
                f"its bypass actors {sorted(bypass)} differ from the main "
                f"ruleset's {sorted(expected_bypass)}"
            )
        else:
            workflows = (rule.get("parameters") or {}).get("workflows") or []
            required |= {
                entry.get("path")
                for entry in workflows
                if isinstance(entry, dict)
                and entry.get("repository_id") == repository_id
                and entry.get("ref") == expected_ref
            }
            continue
        audit.violations.append(
            f"the workflows rule from ruleset {rule.get('ruleset_id')} on "
            f"{branch!r} does not count: {reason} "
            "(docs/github-launch-controls.md, section 2a)"
        )
    user_owned = (repository.get("owner") or {}).get("type") == "User"
    missing = [path for path in REQUIRED_RULESET_WORKFLOWS if path not in required]
    for path in REQUIRED_RULESET_WORKFLOWS:
        if path in required:
            audit.evidence.append(f"required workflow: {path} at {expected_ref}")
    if not missing:
        return
    named = ", ".join(missing)
    if user_owned:
        audit.warnings.append(
            f"{branch!r} cannot require {named} by path: GitHub offers the "
            "workflows rule only in organization rulesets. Until the "
            "repository moves to an organization, a collaborator with write "
            "access can merge a head no trusted run judged "
            "(docs/github-launch-controls.md, section 2a)"
        )
    else:
        audit.violations.append(
            f"{branch!r} must require {named} at {expected_ref} through an "
            "organization ruleset workflows rule; the required check name "
            "alone accepts a check run the pull request's own job posts "
            "(docs/github-launch-controls.md, section 2a)"
        )


def ruleset_targets_release_tags(ruleset: dict, pattern: str) -> bool:
    if ruleset.get("source_type") != "Repository":
        return False
    if ruleset.get("target") != "tag" or ruleset.get("enforcement") != "active":
        return False
    ref_name = ruleset.get("conditions", {}).get("ref_name", {})
    return ref_name.get("include", []) == [pattern] and not ref_name.get("exclude", [])


def audit_tag_ruleset(audit: Audit, ruleset: dict) -> None:
    rules = {rule.get("type") for rule in ruleset.get("rules", [])}
    for rule_type in ("creation", "update", "deletion"):
        audit.require(
            rule_type in rules,
            f"release-tag ruleset is missing required rule: {rule_type}",
        )
    # The bypass list is release publishing's only route past the `creation`
    # rule. An empty list is therefore not "maximum strictness": nobody can push
    # a `v*` tag at all and the tag half of release.yml can never fire, so it is
    # reported as a misconfiguration rather than accepted. See
    # docs/github-launch-controls.md section 2, which states the same rule.
    bypasses = ruleset.get("bypass_actors", [])
    audit.require(
        bool(bypasses),
        "release-tag ruleset must name at least one bypass actor; with the creation rule and no bypass, no release tag can ever be pushed",
    )
    narrow_bypasses = all(
        bypass.get("actor_type") in {"Integration", "Team", "User"}
        and isinstance(bypass.get("actor_id"), int)
        and bypass.get("bypass_mode") == "always"
        for bypass in bypasses
    )
    audit.require(
        narrow_bypasses,
        "release-tag ruleset bypasses must be explicit Apps, teams, or users; broad repository roles are forbidden",
    )
    audit.evidence.append(
        f"active release-tag ruleset: {ruleset.get('name')} ({ruleset.get('id')})"
    )


DEFAULT_CONFIG_PATH = Path(".gitforgeops/config.yaml")

_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
)

# Pure-stdlib `.gitforgeops/config.yaml` patterns shared with
# `bootstrap_repo_settings.py`. Kept as raw pattern strings (used with
# `re.match`/`re.fullmatch`/`re.sub`) so the bundled auditor passes
# `tests/unit/git_invocation_tests.rs`.
ENVIRONMENT_NAME_PATTERN = r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z"
_COMMENT_PATTERN = r"(?:\A|\s)#.*\Z"
_MAPPING_KEY_PATTERN = (
    r"""\A(?P<key>"[^"]*"|'[^']*'|[^\s"'#{}\[\],:&*!|>%@`-][^:#]*?)\s*:"""
    r"""(?:\s+(?P<value>.*))?\Z"""
)
_FLOW_UNATTENDED_PATTERN = r"\A\{\s*unattended\s*:\s+(?P<value>[A-Za-z]+)\s*\}\Z"
_YAML_ANCHOR_PATTERN = r"&[^\s{}\[\],]+"

RESERVED_ENVIRONMENTS = {
    RELEASE_ENVIRONMENT: "holds release.yml's registry credentials",
    SETTINGS_AUDIT_ENVIRONMENT: "fences settings-audit.yml's administration-read token",
}


def _ascii_fold(name: str) -> str:
    """Fold ASCII letter case after stripping surrounding whitespace."""
    return name.strip().translate(_ASCII_LOWER_TABLE)


def _strip_comment(line: str) -> str:
    return re.sub(_COMMENT_PATTERN, "", line).rstrip()


def _mapping_entry(stripped: str) -> tuple[str, str] | None:
    """`key: value` -> (key, value); None for anything that is not one."""
    match = re.match(_MAPPING_KEY_PATTERN, stripped)
    if match is None:
        return None
    key = match["key"].strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in "'\"":
        if "\\" in key or (key[0] == "'" and "''" in key[1:-1]):
            return None
        key = key[1:-1]
    return key, (match["value"] or "").strip()


def _environment_entries(
    text: str,
    *,
    strict_values: bool = True,
) -> list[tuple[str, str, list[tuple[int, int, str]]]]:
    """Each key directly under `environments:`, its inline value and body.

    `environments:` must be written as a block mapping (one environment key per
    line). When `strict_values` is True (used when inspecting per-environment
    settings such as `monitoring.unattended`), inline non-empty mappings,
    aliases and tags on an environment entry are refused because they could
    hide a `monitoring:` setting. When `strict_values` is False (names-only
    lookup for `--check-declared-environment`), inline environment values and
    aliases such as `staging: {ownership: {mode: shared}}` or `prod: *base` are
    accepted because only the declared environment keys are read.
    """
    entries: list[tuple[str, str, list[tuple[int, int, str]]]] = []
    inside = False
    seen_block = False
    root: int | None = None
    depth: int | None = None
    text = text.removeprefix("\ufeff")
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw.rstrip())
        if not line.strip() or line.strip() in ("---", "..."):
            continue
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if root is None:
            root = indent
        if indent < root:
            raise ValueError(
                f"config line {number}: inconsistent indentation of the top-level "
                "mapping; cannot read this configuration"
            )
        if indent == root:
            entry = _mapping_entry(stripped)
            if entry is None:
                raise ValueError(
                    f"config line {number}: write the configuration as a block "
                    "mapping (one `key:` per line); cannot read this top-level syntax"
                )
            inside = entry[0] == "environments"
            depth = None
            if inside:
                if seen_block:
                    raise ValueError(
                        f"config line {number}: `environments:` appears twice"
                    )
                seen_block = True
                if entry[1] not in ("", "{}"):
                    raise ValueError(
                        f"config line {number}: write `environments:` as a block "
                        "mapping, one environment per line; cannot read an inline "
                        "environment list"
                    )
            continue
        if not inside:
            continue
        if depth is None:
            depth = indent
        if indent < depth:
            raise ValueError(
                f"config line {number}: inconsistent indentation under "
                "`environments:`; cannot read this configuration"
            )
        if indent > depth:
            if entries:
                entries[-1][2].append((number, indent, stripped))
            continue
        entry = _mapping_entry(stripped)
        if entry is None:
            raise ValueError(
                f"config line {number}: cannot read an environment entry under "
                "`environments:`; write `name:` or `name: {}`"
            )
        name, value = entry
        if not re.match(ENVIRONMENT_NAME_PATTERN, name):
            raise ValueError(
                f"config line {number}: environment name {name!r} must be 1-64 "
                "ASCII letters, digits, '-' or '_', starting with a letter or digit"
            )
        if strict_values:
            if value.startswith(("*", "!")):
                raise ValueError(
                    f"config line {number}: environment {name!r} uses a YAML alias or "
                    "tag, which cannot be read; write its settings out"
                )
            if value not in ("", "{}", "~", "null") and not re.fullmatch(
                _YAML_ANCHOR_PATTERN, value
            ):
                raise ValueError(
                    f"config line {number}: write environment {name!r}'s settings as a "
                    "block mapping (one `key:` per line); only `name:` or `name: {}` "
                    "can be read inline"
                )
        folded = _ascii_fold(name)
        for existing, _, _ in entries:
            if existing == name:
                raise ValueError(
                    f"config line {number}: environment {name!r} is declared twice"
                )
            if _ascii_fold(existing) == folded:
                raise ValueError(
                    f"config line {number}: environment {name!r} collides with "
                    f"{existing!r}; GitHub compares environment names case-insensitively"
                )
        entries.append((name, value, []))
    return entries


def environment_names_from_config(
    text: str,
    *,
    strict_values: bool = True,
) -> list[str]:
    """Read the environment names out of `.gitforgeops/config.yaml`."""
    return [name for name, _, _ in _environment_entries(text, strict_values=strict_values)]


def _unattended_value(name: str, number: int, value: str) -> bool:
    if value in ("true", "True", "TRUE"):
        return True
    if value in ("false", "False", "FALSE"):
        return False
    raise ValueError(
        f"config line {number}: environment {name!r} sets `monitoring.unattended` "
        f"to {value!r}; write `unattended: true` or `unattended: false` on one line"
    )


def unattended_environments_from_config(text: str) -> list[str]:
    """Which environments asked for an unattended drift check?"""
    names: list[str] = []

    def unrepresentable(name: str, number: int) -> ValueError:
        return ValueError(
            f"config line {number}: write environment {name!r}'s `monitoring:` "
            "setting as a block mapping with `unattended: true|false` on one line"
        )

    for name, _value, body in _environment_entries(text):
        child_depth: int | None = None
        monitoring_depth: int | None = None
        setting_depth: int | None = None
        for number, indent, stripped in body:
            if child_depth is None or indent < child_depth:
                child_depth = indent
            if indent == child_depth:
                monitoring_depth = None
                setting_depth = None
                entry = _mapping_entry(stripped)
                if entry is None:
                    raise unrepresentable(name, number)
                if entry[0] == "<<":
                    raise ValueError(
                        f"config line {number}: environment {name!r} uses a YAML "
                        "merge key, which cannot be read; write its settings out"
                    )
                if entry[0] != "monitoring":
                    continue
                if entry[1] == "":
                    monitoring_depth = indent
                    continue
                if entry[1] == "{}":
                    continue
                flow = re.match(_FLOW_UNATTENDED_PATTERN, entry[1])
                if flow is None:
                    raise unrepresentable(name, number)
                if _unattended_value(name, number, flow["value"]) and name not in names:
                    names.append(name)
                continue
            if monitoring_depth is None or indent <= monitoring_depth:
                continue
            if setting_depth is None:
                setting_depth = indent
            entry = _mapping_entry(stripped)
            if indent != setting_depth or entry is None:
                raise unrepresentable(name, number)
            if entry[0] == "unattended":
                if _unattended_value(name, number, entry[1]) and name not in names:
                    names.append(name)
    return names


def refuse_reserved_environments(names: list[str]) -> list[str]:
    """Reject reserved names, `-monitor` suffixes (any case), and folded duplicates.

    GitHub compares environment names case-insensitively, so `Release`,
    `Settings-Audit`, `staging-MONITOR`, and case-only duplicates such as
    `staging` + `Staging` all collide with protected or reserved Environments.
    `src/config/repo_config.rs` refuses the same names.
    """
    seen: dict[str, str] = {}
    for name in names:
        folded = _ascii_fold(name)
        if folded in RESERVED_ENVIRONMENTS:
            raise ValueError(
                f"environment {name!r} is reserved for the {folded!r} GitHub "
                f"Environment that {RESERVED_ENVIRONMENTS[folded]}; rename the "
                "deployment environment"
            )
        if folded.endswith(MONITORING_ENVIRONMENT_SUFFIX):
            raise ValueError(
                f"environment {name!r} uses the reserved "
                f"{MONITORING_ENVIRONMENT_SUFFIX!r} suffix (in any case) for "
                "drift-monitoring environments; rename the deployment environment "
                "and set `monitoring.unattended: true` on its base environment instead"
            )
        previous = seen.get(folded)
        if previous is not None and previous != name:
            raise ValueError(
                f"environments {previous!r} and {name!r} differ only in letter case; "
                "GitHub compares environment names case-insensitively"
            )
        seen[folded] = name
    return names


def is_monitoring_environment(
    name: str,
    all_names: set[str],
    opted_in_bases: set[str] | None = None,
) -> bool:
    """Is this the derived read-only monitoring environment of an opted-in one?

    The suffix alone is not enough: an environment named `anything-monitor`
    with no corresponding opted-in deployment environment would otherwise mint
    its own reviewer waiver. GitHub compares environment names case-insensitively,
    so comparisons fold ASCII letter case. Both reserved non-deployment bases
    (`release` and `settings-audit`) and nested `-monitor` bases are always
    excluded, and the base environment must be a declared deployment environment
    opted into `monitoring.unattended: true`.
    """
    folded = _ascii_fold(name)
    if not folded.endswith(MONITORING_ENVIRONMENT_SUFFIX):
        return False
    base = folded[: -len(MONITORING_ENVIRONMENT_SUFFIX)]
    if (
        not base
        or is_release_environment_name(base)
        or is_settings_audit_environment_name(base)
        or base.endswith(MONITORING_ENVIRONMENT_SUFFIX)
    ):
        return False
    folded_all = {_ascii_fold(item) for item in all_names}
    if base not in folded_all:
        return False
    if not opted_in_bases:
        return False
    folded_opted_in = {_ascii_fold(item) for item in opted_in_bases}
    return base in folded_opted_in


def is_release_environment_name(name: str) -> bool:
    """GitHub environment names compare case-insensitively."""
    return _ascii_fold(name) == RELEASE_ENVIRONMENT


def is_settings_audit_environment_name(name: str) -> bool:
    """GitHub environment names compare case-insensitively."""
    return _ascii_fold(name) == SETTINGS_AUDIT_ENVIRONMENT


# The fine-grained token permission each secret-name listing needs. A refused
# read names it, so the operator sees which permission the audit token lacks.
SECRET_LISTING_PERMISSIONS = {
    "repository": "Secrets: read",
    "organization": "Secrets: read",
    "environment": "Environments: read",
}


def listed_secret_names(path: str, scope: str) -> set[str]:
    """The secret names a paginated listing returns; values are never requested.

    Fails closed on anything it cannot read in full: a missing or non-list
    `secrets` array, an entry without a string `name`, or a missing
    `total_count`, or one that disagrees across pages or with the number of
    distinct names returned (a name repeated in any case is refused). GitHub sends `total_count` on every page, and without
    it completeness cannot be shown. A silently skipped entry could be exactly
    the secret the caller is looking for.
    """
    try:
        pages = gh_json(path, paginate=True)
    except RuntimeError as error:
        raise RuntimeError(
            f"{error}; listing {scope} secret names needs "
            f"{SECRET_LISTING_PERMISSIONS[scope]} on the audit token"
        ) from error
    if not isinstance(pages, list) or not pages:
        raise RuntimeError(f"{scope} secret listing had an unexpected shape")
    names: set[str] = set()
    canonical: set[str] = set()
    returned = 0
    totals: set[int] = set()
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("secrets"), list):
            raise RuntimeError(f"{scope} secret listing had an unexpected shape")
        total = page.get("total_count")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            raise RuntimeError(f"{scope} secret listing had an unexpected shape")
        totals.add(total)
        for item in page["secrets"]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                raise RuntimeError(f"{scope} secret listing had an unexpected shape")
            # Secret names are case-insensitive on GitHub. A name listed twice
            # (overlapping pages) would let a short count look complete.
            if item["name"].upper() in canonical:
                raise RuntimeError(
                    f"{scope} secret listing repeats {item['name']!r}; it cannot be "
                    "shown complete"
                )
            canonical.add(item["name"].upper())
            names.add(item["name"])
            returned += 1
    if len(totals) != 1 or next(iter(totals)) != returned:
        raise RuntimeError(
            f"{scope} secret listing is incomplete: total_count {sorted(totals)} "
            f"but {returned} entries were returned"
        )
    return names


def audit_monitoring_secrets(audit: Audit, repo: str, name: str) -> None:
    """A monitoring environment may hold gateway read material and nothing else.

    Only secret *names* are read — never values, and never through a path that
    could print one. A name present is not proof its value is correct, which is
    why this check proves only presence and absence, never key validity.
    """
    encoded_name = quote(name, safe="")
    secret_names = listed_secret_names(
        f"repos/{repo}/environments/{encoded_name}/secrets?per_page=100",
        "environment",
    )
    forbidden = sorted(
        secret
        for secret in secret_names
        if secret in MONITORING_FORBIDDEN_SECRETS
        or secret.startswith(MONITORING_FORBIDDEN_SECRET_PREFIXES)
    )
    audit.require(
        not forbidden,
        f"monitoring environment {name!r} must not hold deployment, credential-broker "
        f"or state-writing secrets; found {', '.join(forbidden)}. It runs without a "
        "required reviewer, so its authority must stop at reading the gateway",
        f"environment {name}: holds no deployment/broker/state secret",
    )
    audit_monitoring_jwt_keys(audit, name, secret_names)


def audit_monitoring_jwt_keys(audit: Audit, name: str, secret_names: set[str]) -> None:
    """Require the viewer secret's name without requesting its value."""
    audit.require(
        MONITORING_VIEWER_JWT_SECRET in secret_names,
        f"monitoring environment {name!r} must hold {MONITORING_VIEWER_JWT_SECRET}; "
        "a repository administrator must provision the gateway's viewer-capped key",
        f"environment {name}: holds the viewer-capped {MONITORING_VIEWER_JWT_SECRET}",
    )


def audit_registry_secret_scope(audit: Audit, repo: str, metadata) -> None:
    """Registry push credentials must not be repository or organization secrets.

    GitHub releases those to the workflow file any pushed branch carries, so a
    branch-defined job would reach the push token without `authorize-release`,
    the tag-ancestry check or the tag ruleset. Only names are read, never
    values. Organization secrets are listed only on an organization repository.
    """
    scopes = [("repository", f"repos/{repo}/actions/secrets?per_page=100")]
    owner = metadata.get("owner") if isinstance(metadata, dict) else None
    owner_type = owner.get("type") if isinstance(owner, dict) else None
    if not isinstance(owner_type, str):
        # Without the owner type the organization listing could be skipped
        # for an organization repository; fail closed instead of guessing.
        raise RuntimeError(f"repository metadata for {repo} has no owner type")
    if owner_type == "Organization":
        scopes.append(
            ("organization", f"repos/{repo}/actions/organization-secrets?per_page=100")
        )
    for scope, path in scopes:
        exposed = sorted(
            name
            for name in listed_secret_names(path, scope)
            if is_registry_secret(name)
        )
        audit.require(
            not exposed,
            f"registry credentials {', '.join(exposed)} are {scope} secrets; "
            "GitHub releases those to a workflow on any pushed branch. Move them "
            f"into the {RELEASE_ENVIRONMENT!r} environment, delete the {scope} "
            "secrets and rotate the token",
            f"no {REGISTRY_SECRETS_LABEL} {scope} secret: registry credentials "
            f"reach only the {RELEASE_ENVIRONMENT!r} environment",
        )


def audit_release_secrets(audit: Audit, repo: str, name: str) -> None:
    """The reviewer-free registry environment holds registry credentials only.

    A gateway, credential-broker or state-writer secret here would be released
    without a reviewer to every job on the default branch that binds it. Only
    names are read, never values.
    """
    encoded_name = quote(name, safe="")
    secret_names = listed_secret_names(
        f"repos/{repo}/environments/{encoded_name}/secrets?per_page=100",
        "environment",
    )
    foreign = sorted(
        secret
        for secret in secret_names
        if not is_registry_secret(secret)
    )
    audit.require(
        not foreign,
        f"registry-credential environment {name!r} must hold only "
        f"{REGISTRY_SECRETS_LABEL} secrets; found {', '.join(foreign)}. It has no "
        "required reviewer, so deployment, credential-broker or state-writing "
        "authority must never live there",
        f"environment {name}: holds only {REGISTRY_SECRETS_LABEL} secrets",
    )
    if repo.casefold() == UPSTREAM_REPOSITORY:
        # Only the upstream repository publishes the `gitforgeops` crate. Its
        # `crates-io` job is the release's last step, so a missing token would
        # fail only after the image and the GitHub Release are already out.
        audit.require(
            any(secret.casefold() == CRATES_IO_SECRET.casefold() for secret in secret_names),
            f"registry-credential environment {name!r} lacks {CRATES_IO_SECRET}; "
            "release.yml's crates-io job would fail after the GitHub Release is "
            f"published. Set it with `gh secret set {CRATES_IO_SECRET} --repo {repo} "
            f"--env {name}`",
            f"environment {name}: holds {CRATES_IO_SECRET} for the crates-io job",
        )


def audit_settings_audit_secrets(audit: Audit, repo: str, name: str) -> None:
    """The reviewer-free audit-token environment holds the audit token only.

    Any other secret there would be released without a reviewer to every job
    on the default branch that binds the environment. Only names are read,
    never values.
    """
    encoded_name = quote(name, safe="")
    secret_names = listed_secret_names(
        f"repos/{repo}/environments/{encoded_name}/secrets?per_page=100",
        "environment",
    )
    foreign = sorted(
        secret for secret in secret_names if secret.upper() != SETTINGS_AUDIT_SECRET
    )
    audit.require(
        not foreign,
        f"audit-token environment {name!r} must hold only {SETTINGS_AUDIT_SECRET}; "
        f"found {', '.join(foreign)}. It has no required reviewer, so deployment, "
        "credential-broker or state-writing authority must never live there",
        f"environment {name}: holds only {SETTINGS_AUDIT_SECRET}",
    )


def release_publishing_enabled(repo: str, opted_in: bool) -> bool:
    """`release.yml`'s own gate: the upstream repository or an explicit opt-in."""
    return opted_in or repo.casefold() == UPSTREAM_REPOSITORY


def audit_monitoring_coverage(
    audit: Audit, repo: str, monitoring_names: set[str], max_age_hours: int, now: datetime
) -> None:
    """A cron entry is not monitoring coverage; a completed run is.

    The schedule can be disabled by GitHub after 60 days of repository
    inactivity, turned off in the Actions tab, or fail every night against an
    unreachable gateway — and in each case the workflow file still contains a
    perfectly good `cron:` line. So the evidence is the newest *successful* run
    of the drift workflow, not its existence.

    Only enforced once at least one environment has opted into unattended
    monitoring. A repository that has not is reported, accurately, as having
    approval-gated monitoring and no unattended coverage claim.
    """
    if not monitoring_names:
        audit.evidence.append(
            "drift monitoring is approval-gated: no environment declares "
            "`monitoring.unattended`, so scheduled checks wait for a reviewer "
            "and no unattended coverage is claimed"
        )
        return
    listed = ", ".join(sorted(monitoring_names))
    try:
        runs = gh_actions_json(
            f"repos/{repo}/actions/workflows/{MONITORING_WORKFLOW_FILE}/runs"
            "?status=success&per_page=1"
        )
    except RuntimeError as error:
        audit.violations.append(
            f"unattended drift monitoring is configured ({listed}) but its run "
            f"history could not be read: {error}"
        )
        return
    entries = runs.get("workflow_runs") if isinstance(runs, dict) else None
    newest = entries[0] if isinstance(entries, list) and entries else None
    timestamp = newest.get("updated_at") if isinstance(newest, dict) else None
    if not isinstance(timestamp, str):
        audit.violations.append(
            f"unattended drift monitoring is configured ({listed}) but "
            f"{MONITORING_WORKFLOW_FILE} has never completed successfully; a cron "
            "entry alone is not monitoring coverage"
        )
        return
    try:
        completed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        audit.violations.append(
            f"{MONITORING_WORKFLOW_FILE} reported an unparseable completion time "
            f"{timestamp!r}"
        )
        return
    age_hours = (now - completed).total_seconds() / 3600
    audit.require(
        age_hours <= max_age_hours,
        f"unattended drift monitoring last completed successfully {age_hours:.0f}h "
        f"ago ({timestamp}), beyond the {max_age_hours}h window; scheduled "
        "monitoring has stopped even though the cron entry is still present",
        f"drift monitoring completed successfully {age_hours:.0f}h ago "
        f"({timestamp}) for {listed}",
    )


def audit_environment(
    audit: Audit,
    repo: str,
    environment: dict,
    branch: str,
    all_names: set[str] | None = None,
    release_tag: str | None = None,
    opted_in_bases: set[str] | None = None,
) -> None:
    """Audit one environment's reviewer and deployment-ref policy.

    `release_tag` is the protected release tag policy (`v*`) when release
    publishing is enabled; only then does the `release` environment get the
    registry-credential rules instead of a deployment environment's.
    """
    name = environment.get("name")
    if not isinstance(name, str) or not name:
        audit.violations.append("environment listing contained an unnamed environment")
        return
    all_names = all_names or set()
    encoded_name = quote(name, safe="")
    detail = gh_actions_json(f"repos/{repo}/environments/{encoded_name}")
    rules = detail.get("protection_rules", [])
    reviewer_rules = [rule for rule in rules if rule.get("type") == "required_reviewers"]
    has_reviewers = any(rule.get("reviewers") for rule in reviewer_rules)
    monitoring_environment = is_monitoring_environment(name, all_names, opted_in_bases)
    # The settings-audit environment gates a read-only token, not a deployment.
    # Requiring a reviewer there would hold every scheduled run for approval and
    # produce the silently-stopped audit this whole control exists to prevent.
    # Its branch policy is still audited below, and the waiver is paid for by
    # the secret-name fence.
    if is_settings_audit_environment_name(name):
        audit.evidence.append(
            f"environment {name}: reviewer rules waived (gates the "
            "administration-read audit token, deploys nothing)"
        )
        has_reviewers = True
        audit_settings_audit_secrets(audit, repo, name)
    elif is_release_environment_name(name) and release_tag is not None:
        # Holds only the registry push credentials and deploys to no gateway.
        # `authorize-release` gates every publication, and a reviewer would
        # park each push to the default branch. Its ref policy is the fence
        # and is audited exactly below.
        audit.evidence.append(
            f"environment {name}: reviewer rules waived (holds only registry "
            "publication credentials; authorize-release gates publication)"
        )
        has_reviewers = True
        audit_release_secrets(audit, repo, name)
    elif monitoring_environment:
        # Same shape of exception, same reason: a required reviewer on an
        # environment whose only job is a scheduled read produces a check that
        # never completes. The waiver is paid for by the secret-name fence.
        audit.evidence.append(
            f"environment {name}: reviewer rules waived (read-only drift "
            "monitoring for "
            f"{name.strip()[: -len(MONITORING_ENVIRONMENT_SUFFIX)]!r}, mutates nothing)"
        )
        has_reviewers = True
        audit_monitoring_secrets(audit, repo, name)
    else:
        audit.require(
            has_reviewers,
            f"environment {name!r} must require at least one reviewer",
        )
        prevents_self_review = any(
            rule.get("prevent_self_review") is True for rule in reviewer_rules
        )
        audit.require(
            prevents_self_review,
            f"environment {name!r} must prevent self-review",
        )

    policy = detail.get("deployment_branch_policy") or {}
    release_environment = is_release_environment_name(name) and release_tag is not None
    policy_refs: list[tuple[object, object]] = []
    if policy.get("custom_branch_policies") is True:
        pages = gh_actions_json(
            f"repos/{repo}/environments/{encoded_name}/deployment-branch-policies?per_page=100",
            paginate=True,
        )
        if not isinstance(pages, list) or not all(isinstance(page, dict) for page in pages):
            raise RuntimeError("deployment branch policy response had an unexpected shape")
        policies = [
            item
            for page in pages
            for item in page.get("branch_policies", [])
            if isinstance(item, dict)
        ]
        # A policy without `type` is a branch policy, GitHub's default.
        policy_refs = [
            (item.get("type") or "branch", item.get("name")) for item in policies
        ]
    if release_environment:
        # Exactly the default branch and the protected release tags. GitHub's
        # `protected_branches` option admits no tag at all, and any other
        # branch or tag pattern would release the push token to a ref the
        # release gate and tag ruleset do not cover.
        wanted = {("branch", branch), ("tag", release_tag)}
        scope = f"exactly branch {branch!r} and tag {release_tag!r}"
    else:
        wanted = {("branch", branch)}
        scope = f"exact {branch!r}"
    branch_limited = (
        policy.get("protected_branches") is False
        and policy.get("custom_branch_policies") is True
        and len(policy_refs) == len(wanted)
        and set(policy_refs) == wanted
    )
    violation = f"environment {name!r} must restrict deployments to {scope}"
    if policy.get("protected_branches") is True:
        # What this baseline used to set up. GitHub counts branch protection
        # rules for this option and not rulesets, and the baseline protects the
        # default branch with a ruleset.
        violation += (
            "; it uses GitHub's \"protected branches\" option, which does not count "
            "rulesets (re-run bootstrap_repo_settings.py --apply to replace it)"
        )
    audit.require(branch_limited, violation)
    if has_reviewers and branch_limited:
        audit.evidence.append(f"environment {name}: reviewer + branch policy present")


def run(
    repo: str,
    branch: str,
    required_checks: set[str],
    state_writer_app_id: int | None,
    release_tag_pattern: str,
    template_repo: bool = False,
    monitoring_max_age_hours: int = MONITORING_MAX_AGE_HOURS,
    now: datetime | None = None,
    release_publishing: bool = False,
    unattended_monitoring_bases: set[str] | None = None,
) -> Audit:
    audit = Audit()
    if template_repo:
        audit.evidence.extend(TEMPLATE_SKIPPED_CONTROLS)
    workflow = gh_json(f"repos/{repo}/actions/permissions/workflow")
    actions = gh_json(f"repos/{repo}/actions/permissions")
    selected = (
        gh_json(f"repos/{repo}/actions/permissions/selected-actions")
        if actions.get("allowed_actions") == "selected"
        else {}
    )
    audit_action_permissions(audit, workflow, actions, selected)

    summaries = gh_json(f"repos/{repo}/rulesets?per_page=100", paginate=True)
    rulesets = []
    for summary in flatten_pages(summaries):
        identifier = summary.get("id")
        if identifier is not None:
            rulesets.append(gh_json(f"repos/{repo}/rulesets/{identifier}"))
    matching = [item for item in rulesets if ruleset_targets_branch(item, branch)]
    audit.require(
        len(matching) == 1,
        f"expected exactly one active ruleset targeting {branch!r}; found {len(matching)}",
    )
    if len(matching) == 1:
        audit_main_ruleset(
            audit, matching[0], required_checks, state_writer_app_id, template_repo
        )
    branch_rules = flatten_pages(
        gh_json(
            f"repos/{repo}/rules/branches/{quote(branch, safe='')}?per_page=100",
            paginate=True,
        )
    )
    metadata = gh_json(f"repos/{repo}")
    audit_required_workflows(
        audit,
        metadata,
        branch_rules,
        branch,
        {item.get("id"): item for item in rulesets},
        bypass_set(matching[0].get("bypass_actors")) if len(matching) == 1 else None,
    )

    tag_matching = [
        item
        for item in rulesets
        if ruleset_targets_release_tags(item, release_tag_pattern)
    ]
    audit.require(
        len(tag_matching) == 1,
        "expected exactly one active ruleset targeting release tags "
        f"{release_tag_pattern!r}; found {len(tag_matching)}",
    )
    if len(tag_matching) == 1:
        audit_tag_ruleset(audit, tag_matching[0])

    environments = gh_actions_json(
        f"repos/{repo}/environments?per_page=100", paginate=True
    )
    if not isinstance(environments, list) or not all(
        isinstance(page, dict) for page in environments
    ):
        raise RuntimeError("environment listing response had an unexpected shape")
    # The endpoint wraps entries in an `environments` field on every page.
    listed = [
        item
        for page in environments
        for item in page.get("environments", [])
        if isinstance(item, dict)
    ]
    names = {
        item.get("name") for item in listed if isinstance(item.get("name"), str)
    }
    # A template repository has no deployment environment, but it still runs the
    # settings audit, so it still needs the environment that holds the audit
    # token — in both modes.
    audit_token_names = {name for name in names if is_settings_audit_environment_name(name)}
    audit.require(
        bool(audit_token_names),
        f"repository must define the {SETTINGS_AUDIT_ENVIRONMENT!r} environment; "
        "settings-audit.yml binds it so the administration-read token is "
        "released only to the protected default branch",
        f"audit-token environment {SETTINGS_AUDIT_ENVIRONMENT} present",
    )
    # Where release.yml publishes, its registry credentials must be fenced to
    # the protected refs by the `release` environment, in both modes.
    release_tag = None
    non_deployment = set(audit_token_names)
    if release_publishing:
        release_tag = release_tag_pattern
        if release_tag.startswith("refs/tags/"):
            release_tag = release_tag[len("refs/tags/") :]
        release_names = {name for name in names if is_release_environment_name(name)}
        non_deployment |= release_names
        audit.require(
            bool(release_names),
            f"release publishing is enabled, so the repository must define the "
            f"{RELEASE_ENVIRONMENT!r} environment; release.yml's docker job binds "
            "it so the registry credentials are released only to the default "
            "branch and protected release tags",
            f"registry-credential environment {RELEASE_ENVIRONMENT} present",
        )
        audit_registry_secret_scope(audit, repo, metadata)
    opted_in_bases = set(unattended_monitoring_bases or ())
    monitoring_names = {
        name
        for name in names
        if is_monitoring_environment(name, names, opted_in_bases)
    }
    if not template_repo:
        # Neither the audit-token environment, the registry-credential
        # environment nor a read-only monitoring environment is a deployment
        # target, so none can be the one protected environment a deployment
        # repository is required to have.
        audit.require(
            bool(names - non_deployment - monitoring_names),
            "repository must define at least one protected environment",
        )
    for environment in listed:
        audit_environment(
            audit, repo, environment, branch, names, release_tag, opted_in_bases
        )
    if not template_repo:
        audit_monitoring_coverage(
            audit,
            repo,
            monitoring_names,
            monitoring_max_age_hours,
            now or datetime.now(timezone.utc),
        )
    return audit


def default_branch(repo: str) -> str:
    """The repository's default branch, as settings-audit.yml passes it."""
    metadata = gh_json(f"repos/{repo}")
    branch = metadata.get("default_branch") if isinstance(metadata, dict) else None
    if not isinstance(branch, str) or not branch.strip():
        raise RuntimeError(
            f"repository metadata for {repo} has no default_branch; pass --branch"
        )
    return branch


def load_unattended_monitoring_bases(config_path: Path | None) -> set[str]:
    """Read opted-in monitoring base environment names from config.yaml."""
    if config_path is not None:
        if not config_path.is_file():
            raise ValueError(f"config file not found: {config_path}")
        target = config_path
    elif DEFAULT_CONFIG_PATH.is_file():
        target = DEFAULT_CONFIG_PATH
    else:
        return set()
    text = target.read_text(encoding="utf-8")
    refuse_reserved_environments(environment_names_from_config(text))
    return set(unattended_environments_from_config(text))


def check_declared_environment(name: str, config_path: Path | None) -> None:
    """Verify `name` is a declared deployment environment in `.gitforgeops/config.yaml`."""
    target = config_path if config_path is not None else DEFAULT_CONFIG_PATH
    if not target.is_file():
        raise ValueError(f"repository configuration not found: {target}")
    text = target.read_text(encoding="utf-8")
    declared = refuse_reserved_environments(
        environment_names_from_config(text, strict_values=False)
    )
    if name not in declared:
        raise ValueError(
            f"environment {name!r} is not declared in {target}"
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo")
    parser.add_argument(
        "--branch",
        help=(
            "branch the main ruleset must protect; defaults to the repository's "
            "default branch, read from its metadata (settings-audit.yml passes "
            "the same value explicitly)"
        ),
    )
    parser.add_argument("--required-check", action="append", default=[])
    parser.add_argument("--state-writer-app-id", type=int)
    parser.add_argument("--release-tag-pattern", default=RELEASE_TAG_PATTERN)
    parser.add_argument(
        "--monitoring-max-age-hours",
        type=int,
        default=MONITORING_MAX_AGE_HOURS,
        help=(
            "how recently the drift workflow must have completed successfully "
            "before unattended monitoring counts as covered"
        ),
    )
    parser.add_argument(
        "--release-publishing",
        action="store_true",
        help=(
            "release.yml publishes from this repository (repository variable "
            "GITFORGEOPS_RELEASE_ENABLED=true): require the release environment "
            "and no DOCKERHUB_* or CARGO_REGISTRY_TOKEN repository or organization "
            "secret. Always on for the upstream repository"
        ),
    )
    parser.add_argument(
        "--template-repo",
        action="store_true",
        help=(
            "audit the template repository customers copy: skip the state-writer "
            "App bypass, the protected-environment requirement and unattended "
            "drift monitoring coverage, audit everything else"
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=(
            "path to .gitforgeops/config.yaml used to check declared deployment "
            "environments and unattended monitoring opt-ins (defaults to "
            ".gitforgeops/config.yaml when present)"
        ),
    )
    parser.add_argument(
        "--check-declared-environment",
        metavar="NAME",
        help=(
            "verify that NAME is a valid declared deployment environment in "
            ".gitforgeops/config.yaml and exit without calling the GitHub API"
        ),
    )
    args = parser.parse_args()
    if args.check_declared_environment is not None:
        try:
            check_declared_environment(args.check_declared_environment, args.config)
        except (OSError, ValueError) as error:
            print(f"environment preflight failed: {error}", file=sys.stderr)
            return 1
        return 0
    if not args.repo:
        print("settings audit requires --repo", file=sys.stderr)
        return 1
    required_checks = set(args.required_check) or set(REQUIRED_STATUS_CHECKS)
    if args.state_writer_app_id is None and not args.template_repo:
        print(
            "settings audit requires --state-writer-app-id unless --template-repo is set",
            file=sys.stderr,
        )
        return 1
    if not os.environ.get("GH_TOKEN"):
        print(
            f"settings audit requires GH_TOKEN with {AUDIT_TOKEN_PERMISSIONS}",
            file=sys.stderr,
        )
        return 1
    try:
        unattended_bases = (
            set()
            if args.template_repo
            else load_unattended_monitoring_bases(args.config)
        )
        branch = args.branch if args.branch is not None else default_branch(args.repo)
        audit = run(
            args.repo,
            branch,
            required_checks,
            args.state_writer_app_id,
            args.release_tag_pattern,
            args.template_repo,
            args.monitoring_max_age_hours,
            release_publishing=release_publishing_enabled(
                args.repo, args.release_publishing
            ),
            unattended_monitoring_bases=unattended_bases,
        )
    except (
        OSError,
        RuntimeError,
        json.JSONDecodeError,
        AttributeError,
        TypeError,
        ValueError,
    ) as error:
        print(f"settings audit failed closed: {error}", file=sys.stderr)
        return 1

    print("Repository protection evidence:")
    for item in audit.evidence:
        print(f"  PASS: {item}")
    if audit.warnings:
        print("Repository protection warnings:")
        for item in audit.warnings:
            print(f"  WARN: {item}")
    if audit.violations:
        print("Repository protection violations:", file=sys.stderr)
        for item in audit.violations:
            print(f"  FAIL: {item}", file=sys.stderr)
        return 1
    print(AUDIT_SUCCESS_LINE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
