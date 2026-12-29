#!/usr/bin/env python3
"""Apply the gitforgeops launch baseline to a repository. Dry run by default.

GitHub repository settings — Actions policy, rulesets, security features,
labels, environments — are not carried by "Use this template" or by a fork.
Every customer therefore has to recreate them, and
`docs/github-launch-controls.md` describes doing it by hand. This script does
the same work through the REST API so it can be repeated, reviewed as a diff,
and re-run after someone changes a setting in the UI.

It writes nothing without `--apply`. Without that flag it prints the plan and,
for each control, the difference between the repository's current state and the
baseline.

Secrets are deliberately out of scope: this script neither accepts nor prints a
secret value. It ends by listing the exact `gh secret set` commands the operator
still has to run themselves.

The baseline constants live in `audit_settings.py` and are imported from there,
so the writer and the scheduled auditor cannot drift apart.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from audit_settings import (  # noqa: E402  (the path bootstrap above must run first)
    ALLOWED_ACTION_PATTERNS,
    CRATES_IO_SECRET,
    DEFAULT_CONFIG_PATH,
    ENVIRONMENT_NAME_PATTERN,
    GITHUB_ACTIONS_APP_ID,
    RELEASE_ENVIRONMENT,
    RELEASE_TAG_PATTERN,
    REQUIRED_RULESET_WORKFLOWS,
    REQUIRED_STATUS_CHECKS,
    SETTINGS_AUDIT_ENVIRONMENT,
    UPSTREAM_REPOSITORY,
    environment_names_from_config,
    flatten_pages,
    refuse_reserved_environments,
    release_publishing_enabled,
    unattended_environments_from_config,
)

CREATE = "CREATE"
UPDATE = "UPDATE"
UNCHANGED = "UNCHANGED"
BLOCKED = "BLOCKED"
FAILED = "FAILED"

MAIN_RULESET_NAME = "main"
RELEASE_TAG_RULESET_NAME = "release-tags"
# GitHub's built-in repository roles. 5 is Admin; it is the only actor a solo
# maintainer with no team and no App can name.
REPOSITORY_ADMIN_ROLE_ID = 5
STATE_APP_VARIABLE = "GITFORGEOPS_STATE_APP_ID"
TEMPLATE_VARIABLE = "GITFORGEOPS_TEMPLATE_REPO"
# `release.yml` publishes from the upstream repository or where this variable
# is `true`. Read, never written: opting in to publishing is the owner's call.
RELEASE_VARIABLE = "GITFORGEOPS_RELEASE_ENABLED"

OVERRIDE_LABELS = (
    {
        "name": "gitforgeops/policy-override",
        "color": "B60205",
        "description": (
            "Bypass blocking policy violations on this PR (requires write permission)"
        ),
    },
    {
        "name": "gitforgeops/state-override",
        "color": "B60205",
        "description": "Allow this PR to modify the CI-owned .state/ ledger",
    },
)

# Printed as the manual remainder. Values never pass through this script.
# `SETTINGS_AUDIT_TOKEN` is deliberately NOT a repository secret: it reads
# repository administration settings, and a repository secret is released to any
# branch a collaborator can push and dispatch. It lives in the `settings-audit`
# environment, whose branch policy admits only the protected default branch.
AUDIT_TOKEN_SECRET = (
    "SETTINGS_AUDIT_TOKEN",
    "fine-grained PAT or App token with Administration: read",
)
# Registry push credentials for `release.yml`'s docker job. Secrets of the
# `release` environment, never of the repository or organization: those are
# released to the workflow file any pushed branch carries.
RELEASE_ENVIRONMENT_SECRETS = (
    ("DOCKERHUB_USERNAME", "Docker Hub account that pushes the image"),
    ("DOCKERHUB_TOKEN", "Docker Hub access token with push scope on DOCKERHUB_IMAGE"),
)
VIEWER_JWT_ENVIRONMENT_SECRET = (
    "FERRUM_ADMIN_JWT_VIEWER_SECRET",
    "required for api drift monitoring; the gateway's distinct viewer-capped "
    "signing key, at least 32 characters and different from the admin key",
)
ENVIRONMENT_SECRETS = (
    ("FERRUM_GATEWAY_URL", "required for api mode; must be an https:// URL"),
    ("FERRUM_ADMIN_JWT_SECRET", "required for api mode; at least 32 characters"),
    (
        "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
        "required; PEM private key of the state-writer App",
    ),
    (
        "FERRUM_GH_PROVISIONER_TOKEN",
        "required only for the credential broker (allocate/rotate)",
    ),
    # Optional to configure, mandatory to match: every workflow that signs with
    # the admin key binds these four, and an unset secret means "use the
    # default", not "empty". `drift-check.yml` signs with the viewer key, whose
    # role is always `viewer`, so it binds the other three.
    (
        "FERRUM_ADMIN_JWT_ISSUER",
        "optional; default ferrum-edge, must equal the gateway's issuer",
    ),
    ("FERRUM_ADMIN_JWT_ROLE", "optional; default admin"),
    (
        "FERRUM_ADMIN_JWT_AUDIENCE",
        "optional; set only if the gateway configures an audience",
    ),
    (
        "FERRUM_ADMIN_JWT_TTL_SECS",
        "optional; default 3600, must fit the gateway's FERRUM_ADMIN_JWT_MAX_TTL",
    ),
    ("FERRUM_GATEWAY_CA_CERT", "optional; base64 PEM for a private CA"),
    ("FERRUM_GATEWAY_CLIENT_CERT", "optional; base64 PEM, mTLS (needs the key too)"),
    ("FERRUM_GATEWAY_CLIENT_KEY", "optional; base64 PEM, mTLS (needs the cert too)"),
    (
        "FERRUM_VERIFY_BASE_URL",
        "optional; https:// data-plane URL for traffic checks — required for an "
        "environment that is a promotion predecessor",
    ),
)

# Mirrors `MONITORING_ENVIRONMENT_SUFFIX` in `src/config/repo_config.rs` and
# `audit_settings.py`. An environment that sets `monitoring.unattended: true`
# gets a second GitHub Environment with this suffix, holding gateway *read*
# material and nothing else, and no required reviewer — an approval-gated
# environment withholds its secrets until a human releases the job, which turns
# a nightly drift check into no drift check at all.
MONITORING_ENVIRONMENT_SUFFIX = "-monitor"
# Everything a `gitforgeops diff` needs, and nothing more. Notably absent:
# FERRUM_ADMIN_JWT_SECRET (gateway writes), GITFORGEOPS_STATE_APP_PRIVATE_KEY
# (ledger writes), FERRUM_GH_PROVISIONER_TOKEN
# (credential-broker writes) and FERRUM_CREDS_BUNDLE[_N] (credential values a
# comparison does not need). `audit_settings.py` fails the audit if any of them
# is added later, and `check_supply_chain.py` refuses the workflow binding.
MONITORING_ENVIRONMENT_SECRETS = (
    ("FERRUM_GATEWAY_URL", "required; must be an https:// URL"),
    VIEWER_JWT_ENVIRONMENT_SECRET,
    (
        "FERRUM_ADMIN_JWT_ISSUER",
        "optional; default ferrum-edge, must equal the gateway's issuer",
    ),
    (
        "FERRUM_ADMIN_JWT_AUDIENCE",
        "optional; set only if the gateway configures an audience",
    ),
    (
        "FERRUM_ADMIN_JWT_TTL_SECS",
        "optional; default 3600, must fit the gateway's FERRUM_ADMIN_JWT_MAX_TTL",
    ),
    ("FERRUM_GATEWAY_CA_CERT", "optional; base64 PEM for a private CA"),
    ("FERRUM_GATEWAY_CLIENT_CERT", "optional; base64 PEM, mTLS (needs the key too)"),
    ("FERRUM_GATEWAY_CLIENT_KEY", "optional; base64 PEM, mTLS (needs the cert too)"),
)

# One environment-name grammar for the CLI, this script and every workflow
# guard: it becomes a `.state/<name>.json` path, a GitHub Environment, an
# Actions matrix value and (with `-monitor`) a monitoring environment name.
# Keep in step with `validate_env_name_is_safe_path_component` in
# `src/config/resolved.rs`.
ENVIRONMENT_NAME = re.compile(ENVIRONMENT_NAME_PATTERN)
REPOSITORY_NAME = re.compile(r"\A[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
HTTP_STATUS = re.compile(r"\(HTTP (\d{3})\)")


class ApiError(RuntimeError):
    def __init__(self, status: int | None, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class GitHubApi:
    """Thin `gh api` wrapper, split so tests can substitute a fake."""

    def __init__(self, *, dry_run: bool) -> None:
        self.dry_run = dry_run

    def get(self, path: str, *, paginate: bool = False):
        command = ["gh", "api", path]
        if paginate:
            command.extend(["--paginate", "--slurp"])
        return self._decode(*self._run(command))

    def write(self, method: str, path: str, body: dict | None = None):
        command = ["gh", "api", "--method", method, path]
        payload = None
        if body is not None:
            command.append("--input=-")
            payload = json.dumps(body)
        return self._decode(*self._run(command, payload))

    def _run(self, command: list[str], payload: str | None = None):
        result = subprocess.run(
            command, check=False, text=True, capture_output=True, input=payload
        )
        return result.returncode, result.stdout, result.stderr

    @staticmethod
    def _decode(returncode: int, stdout: str, stderr: str):
        if returncode != 0:
            match = HTTP_STATUS.search(stderr)
            status = int(match.group(1)) if match else None
            raise ApiError(status, stderr.strip() or "GitHub API request failed")
        if not stdout.strip():
            return None
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as error:
            raise ApiError(None, f"GitHub API response was not JSON: {error}") from error


@dataclass
class Step:
    action: str
    target: str
    summary: str
    details: list[str] = field(default_factory=list)
    writes: list[tuple[str, str, dict | None]] = field(default_factory=list)


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return any(step.action in {BLOCKED, FAILED} for step in self.steps)


def render(value) -> str:
    return json.dumps(value, sort_keys=True)


def field_differences(current, desired: dict) -> list[str]:
    """Report every declared key whose current value differs.

    Only the keys the baseline declares are compared. GitHub adds defaults to
    rulesets and environments that this script has no opinion about, and
    treating them as drift would make every run report an update.
    """
    if not isinstance(current, dict):
        current = {}
    lines = []
    for key in sorted(desired):
        want = desired[key]
        have = current.get(key, "<absent>")
        if have != want:
            lines.append(f"{key}: {render(have)} -> {render(want)}")
    return lines


def optional_get(api: GitHubApi, path: str, *, absent_statuses=(404,)):
    """GET a resource whose absence is an expected answer, not an error."""
    try:
        return api.get(path)
    except ApiError as error:
        if error.status in absent_statuses:
            return None
        raise


# --------------------------------------------------------------------------
# `.gitforgeops/config.yaml`
# --------------------------------------------------------------------------
# Config parsing and reserved-name checks (`_environment_entries`,
# `environment_names_from_config`, `unattended_environments_from_config`,
# `refuse_reserved_environments`) live in `audit_settings.py` so the writer,
# the scheduled auditor and manual dispatch preflights cannot drift apart.


def resolve_environments(args) -> list[str]:
    if args.environment:
        for name in args.environment:
            if not ENVIRONMENT_NAME.match(name):
                raise ValueError(
                    f"--environment {name!r} must be 1-64 ASCII letters, digits, "
                    "'-' or '_', starting with a letter or digit"
                )
        return refuse_reserved_environments(list(dict.fromkeys(args.environment)))
    config = Path(args.config)
    if not config.is_file():
        return []
    return refuse_reserved_environments(
        environment_names_from_config(config.read_text(encoding="utf-8"))
    )


def resolve_monitoring_environments(args, environments: list[str]) -> list[str]:
    """Deployment environments whose monitoring runs unattended.

    `--environment` overrides the config file for the deployment list, and it
    carries no monitoring opinion, so an explicit list opts nothing in. The
    config file is the only place `monitoring.unattended` can be declared.
    """
    config = Path(args.config)
    if not config.is_file():
        return []
    declared = unattended_environments_from_config(config.read_text(encoding="utf-8"))
    return [name for name in declared if name in environments]


# --------------------------------------------------------------------------
# Actor resolution
# --------------------------------------------------------------------------


def resolve_user(api: GitHubApi, login: str) -> dict:
    user = api.get(f"users/{quote(login, safe='')}")
    identifier = user.get("id") if isinstance(user, dict) else None
    if not isinstance(identifier, int):
        raise ApiError(None, f"GitHub user {login!r} has no numeric id")
    return {"type": "User", "id": identifier}


def resolve_team(api: GitHubApi, slug: str) -> dict:
    org, _, name = slug.partition("/")
    if not org or not name:
        raise ApiError(None, f"team {slug!r} must be spelled org/slug")
    team = api.get(f"orgs/{quote(org, safe='')}/teams/{quote(name, safe='')}")
    identifier = team.get("id") if isinstance(team, dict) else None
    if not isinstance(identifier, int):
        raise ApiError(None, f"team {slug!r} has no numeric id")
    return {"type": "Team", "id": identifier}


def resolve_reviewers(api: GitHubApi, args) -> list[dict]:
    reviewers = [resolve_user(api, login) for login in args.reviewer]
    reviewers.extend(resolve_team(api, slug) for slug in args.reviewer_team)
    return reviewers


def resolve_bypass_actor(api: GitHubApi, spec: str) -> dict:
    """Parse `admin`, `app:<id>`, `user:<login>`, or `team:<org/slug>`."""
    if spec == "admin":
        return {
            "actor_type": "RepositoryRole",
            "actor_id": REPOSITORY_ADMIN_ROLE_ID,
            "bypass_mode": "always",
        }
    kind, _, value = spec.partition(":")
    if not value:
        raise ApiError(None, f"bypass actor {spec!r} must be admin, app:, user:, or team:")
    if kind == "app":
        if not value.isdigit():
            raise ApiError(None, "app: bypass actor takes the numeric App id")
        return {
            "actor_type": "Integration",
            "actor_id": int(value),
            "bypass_mode": "always",
        }
    if kind == "user":
        return {
            "actor_type": "User",
            "actor_id": resolve_user(api, value)["id"],
            "bypass_mode": "always",
        }
    if kind == "team":
        return {
            "actor_type": "Team",
            "actor_id": resolve_team(api, value)["id"],
            "bypass_mode": "always",
        }
    raise ApiError(None, f"bypass actor {spec!r} must be admin, app:, user:, or team:")


# --------------------------------------------------------------------------
# Desired ruleset shapes
# --------------------------------------------------------------------------


def main_ruleset_body(bypass_actors: list[dict]) -> dict:
    return {
        "name": MAIN_RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "bypass_actors": bypass_actors,
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 0,
                    "require_code_owner_review": False,
                    "require_last_push_approval": False,
                    "require_extra_approval_for_unattributed_changes": False,
                    "required_review_thread_resolution": True,
                    "dismiss_stale_reviews_on_push": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    # Not strict: the owner chose not to require branches to be up
                    # to date with main before merging (no re-run per merge).
                    "strict_required_status_checks_policy": False,
                    # Bound to the GitHub Actions app: a status or check run
                    # with the same name from any other source does not count.
                    "required_status_checks": [
                        {"context": context, "integration_id": GITHUB_ACTIONS_APP_ID}
                        for context in REQUIRED_STATUS_CHECKS
                    ],
                },
            },
            # `[skip ci]` suppresses every workflow, required checks included.
            # The ledger commits that used to carry it now use `paths-ignore`
            # in release.yml instead; nothing else may reintroduce the marker.
            {
                "type": "commit_message_pattern",
                "parameters": {
                    "name": "no skip-ci on main",
                    "operator": "contains",
                    "pattern": "[skip ci]",
                    "negate": True,
                },
            },
        ],
    }


def release_tag_ruleset_body(bypass_actors: list[dict]) -> dict:
    return {
        "name": RELEASE_TAG_RULESET_NAME,
        "target": "tag",
        "enforcement": "active",
        "conditions": {
            "ref_name": {"include": [RELEASE_TAG_PATTERN], "exclude": []}
        },
        "bypass_actors": bypass_actors,
        "rules": [
            {"type": "creation"},
            {"type": "update"},
            {"type": "deletion"},
            {"type": "non_fast_forward"},
        ],
    }


def normalize_actors(actors) -> list[list]:
    if not isinstance(actors, list):
        return []
    return sorted(
        [
            actor.get("actor_type"),
            actor.get("actor_id"),
            actor.get("bypass_mode"),
        ]
        for actor in actors
        if isinstance(actor, dict)
    )


def status_check_label(check: dict) -> str:
    """A required check as `context` plus its bound source, for plan output."""
    context = check.get("context")
    source = check.get("integration_id")
    return f"{context} (app {source})" if source else f"{context} (any source)"


def ruleset_differences(current, desired: dict) -> list[str]:
    if not isinstance(current, dict):
        current = {}
    lines = field_differences(
        current, {key: desired[key] for key in ("name", "target", "enforcement")}
    )
    current_ref = (current.get("conditions") or {}).get("ref_name") or {}
    desired_ref = desired["conditions"]["ref_name"]
    for key in ("include", "exclude"):
        have = sorted(current_ref.get(key) or [])
        want = sorted(desired_ref.get(key) or [])
        if have != want:
            lines.append(f"conditions.ref_name.{key}: {render(have)} -> {render(want)}")

    have_actors = normalize_actors(current.get("bypass_actors"))
    want_actors = normalize_actors(desired["bypass_actors"])
    if have_actors != want_actors:
        lines.append(f"bypass_actors: {render(have_actors)} -> {render(want_actors)}")

    current_rules = {
        rule.get("type"): rule
        for rule in current.get("rules", [])
        if isinstance(rule, dict)
    }
    for rule in desired["rules"]:
        rule_type = rule["type"]
        if rule_type not in current_rules:
            lines.append(f"rules.{rule_type}: <absent> -> present")
            continue
        parameters = rule.get("parameters")
        if not parameters:
            continue
        have_parameters = current_rules[rule_type].get("parameters") or {}
        for key in sorted(parameters):
            want = parameters[key]
            have = have_parameters.get(key, "<absent>")
            if key == "required_status_checks":
                have_contexts = sorted(
                    status_check_label(check)
                    for check in (have if isinstance(have, list) else [])
                    if isinstance(check, dict)
                )
                want_contexts = sorted(status_check_label(check) for check in want)
                if have_contexts != want_contexts:
                    lines.append(
                        f"rules.{rule_type}.{key}: "
                        f"{render(have_contexts)} -> {render(want_contexts)}"
                    )
                continue
            if have != want:
                lines.append(
                    f"rules.{rule_type}.{key}: {render(have)} -> {render(want)}"
                )
    return lines


# --------------------------------------------------------------------------
# Steps
# --------------------------------------------------------------------------


def step_repository_variables(api: GitHubApi, repo: str, args) -> list[Step]:
    steps: list[Step] = []
    wanted: list[tuple[str, str]] = []
    if args.template_repo:
        wanted.append((TEMPLATE_VARIABLE, "true"))
    if args.state_writer_app_id is not None:
        wanted.append((STATE_APP_VARIABLE, str(args.state_writer_app_id)))
    for name, value in wanted:
        current = optional_get(api, f"repos/{repo}/actions/variables/{name}")
        if current is None:
            steps.append(
                Step(
                    CREATE,
                    f"variable {name}",
                    f"{name}={value}",
                    [f"value: <absent> -> {render(value)}"],
                    [("POST", f"repos/{repo}/actions/variables", {"name": name, "value": value})],
                )
            )
        elif current.get("value") != value:
            steps.append(
                Step(
                    UPDATE,
                    f"variable {name}",
                    f"{name}={value}",
                    [f"value: {render(current.get('value'))} -> {render(value)}"],
                    [
                        (
                            "PATCH",
                            f"repos/{repo}/actions/variables/{name}",
                            {"name": name, "value": value},
                        )
                    ],
                )
            )
        else:
            steps.append(Step(UNCHANGED, f"variable {name}", f"{name}={value}"))

    if not args.template_repo:
        current = optional_get(api, f"repos/{repo}/actions/variables/{TEMPLATE_VARIABLE}")
        if current is not None and str(current.get("value", "")).lower() == "true":
            # A deployment repository that claims to be a template would have
            # the audit skip the state-App bypass and environment checks.
            steps.append(
                Step(
                    UPDATE,
                    f"variable {TEMPLATE_VARIABLE}",
                    "template mode is not valid on a deployment repository",
                    ["value: \"true\" -> \"false\""],
                    [
                        (
                            "PATCH",
                            f"repos/{repo}/actions/variables/{TEMPLATE_VARIABLE}",
                            {"name": TEMPLATE_VARIABLE, "value": "false"},
                        )
                    ],
                )
            )
    return steps


def step_actions_permissions(api: GitHubApi, repo: str) -> list[Step]:
    current = optional_get(api, f"repos/{repo}/actions/permissions") or {}
    desired = {
        "enabled": True,
        "allowed_actions": "selected",
        "sha_pinning_required": True,
    }
    details = field_differences(current, desired)
    steps = [
        Step(
            UNCHANGED if not details else UPDATE,
            "actions permissions",
            "selected actions only, full-SHA pinning required",
            details,
            []
            if not details
            else [("PUT", f"repos/{repo}/actions/permissions", desired)],
        )
    ]

    patterns = sorted(ALLOWED_ACTION_PATTERNS)
    selected_desired = {
        "github_owned_allowed": True,
        "verified_allowed": False,
        "patterns_allowed": patterns,
    }
    selected_current = (
        optional_get(api, f"repos/{repo}/actions/permissions/selected-actions") or {}
    )
    comparable = dict(selected_current)
    if isinstance(comparable.get("patterns_allowed"), list):
        comparable["patterns_allowed"] = sorted(comparable["patterns_allowed"])
    details = field_differences(comparable, selected_desired)
    steps.append(
        Step(
            UNCHANGED if not details else UPDATE,
            "third-party action allowlist",
            f"{len(patterns)} reviewed repositories, no verified-creator blanket",
            details,
            []
            if not details
            else [
                (
                    "PUT",
                    f"repos/{repo}/actions/permissions/selected-actions",
                    selected_desired,
                )
            ],
        )
    )
    return steps


def step_workflow_permissions(api: GitHubApi, repo: str) -> list[Step]:
    desired = {
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
    }
    current = optional_get(api, f"repos/{repo}/actions/permissions/workflow") or {}
    details = field_differences(current, desired)
    return [
        Step(
            UNCHANGED if not details else UPDATE,
            "workflow token defaults",
            "read-only GITHUB_TOKEN, Actions may not approve pull requests",
            details,
            []
            if not details
            else [("PUT", f"repos/{repo}/actions/permissions/workflow", desired)],
        )
    ]


def step_secret_scanning(api: GitHubApi, repo: str) -> list[Step]:
    repository = api.get(f"repos/{repo}") or {}
    analysis = repository.get("security_and_analysis") or {}
    current = {
        "secret_scanning": (analysis.get("secret_scanning") or {}).get("status"),
        "secret_scanning_push_protection": (
            analysis.get("secret_scanning_push_protection") or {}
        ).get("status"),
    }
    desired = {
        "secret_scanning": "enabled",
        "secret_scanning_push_protection": "enabled",
    }
    details = field_differences(current, desired)
    body = {
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        }
    }
    return [
        Step(
            UNCHANGED if not details else UPDATE,
            "secret scanning",
            "secret scanning and push protection enabled",
            details,
            [] if not details else [("PATCH", f"repos/{repo}", body)],
        )
    ]


def step_private_vulnerability_reporting(api: GitHubApi, repo: str) -> list[Step]:
    path = f"repos/{repo}/private-vulnerability-reporting"
    current = optional_get(api, path) or {}
    enabled = current.get("enabled") is True
    return [
        Step(
            UNCHANGED if enabled else UPDATE,
            "private vulnerability reporting",
            "security researchers can report privately",
            [] if enabled else ["enabled: false -> true"],
            [] if enabled else [("PUT", path, None)],
        )
    ]


def step_dependabot(api: GitHubApi, repo: str) -> list[Step]:
    steps: list[Step] = []
    alerts_path = f"repos/{repo}/vulnerability-alerts"
    try:
        api.get(alerts_path)
        alerts_enabled = True
    except ApiError as error:
        if error.status != 404:
            raise
        alerts_enabled = False
    steps.append(
        Step(
            UNCHANGED if alerts_enabled else UPDATE,
            "dependabot alerts",
            "vulnerability alerts enabled",
            [] if alerts_enabled else ["enabled: false -> true"],
            [] if alerts_enabled else [("PUT", alerts_path, None)],
        )
    )

    fixes_path = f"repos/{repo}/automated-security-fixes"
    current = optional_get(api, fixes_path) or {}
    fixes_enabled = current.get("enabled") is True
    steps.append(
        Step(
            UNCHANGED if fixes_enabled else UPDATE,
            "dependabot security updates",
            "automated security fix pull requests enabled",
            [] if fixes_enabled else ["enabled: false -> true"],
            [] if fixes_enabled else [("PUT", fixes_path, None)],
        )
    )
    return steps


def find_ruleset(api: GitHubApi, repo: str, desired: dict):
    """Return the repository's own copy of the desired ruleset, or None.

    `None` plans a CREATE, so it must mean "the listing was read and holds no
    such ruleset". A listing, page, summary or detail of an unexpected shape is
    an error that names the ruleset, read with the same page rule as the
    scheduled auditor (`audit_settings.flatten_pages`): a ruleset that exists
    is never planned as a duplicate POST because one response was unreadable.

    The match is narrow on purpose: a same-name ruleset for another target,
    source or ref is not repurposed.
    """
    name = desired["name"]
    listing = api.get(f"repos/{repo}/rulesets?per_page=100", paginate=True)
    try:
        summaries = flatten_pages(listing)
    except RuntimeError as error:
        raise ApiError(
            None, f"cannot tell whether ruleset {name!r} exists: {error}"
        ) from error
    for summary in summaries:
        if not isinstance(summary, dict) or summary.get("id") is None:
            raise ApiError(
                None,
                f"cannot tell whether ruleset {name!r} exists: a ruleset summary "
                "has no id",
            )
        detail = api.get(f"repos/{repo}/rulesets/{summary['id']}")
        if not isinstance(detail, dict):
            raise ApiError(
                None,
                f"cannot tell whether ruleset {name!r} exists: ruleset "
                f"{summary['id']} detail was not an object",
            )
        if (
            detail.get("name") == name
            and detail.get("target") == desired["target"]
            and detail.get("source_type") == "Repository"
            and str(detail.get("source", "")).casefold() == repo.casefold()
            and (detail.get("conditions") or {}).get("ref_name")
            == desired["conditions"]["ref_name"]
        ):
            return detail
    return None


def step_ruleset(
    api: GitHubApi, repo: str, name: str, target: str, desired: dict
) -> list[Step]:
    current = find_ruleset(api, repo, desired)
    if current is None:
        return [
            Step(
                CREATE,
                f"{name} ruleset",
                f"active {target} ruleset {name!r}",
                [f"rules.{rule['type']}: <absent> -> present" for rule in desired["rules"]],
                [("POST", f"repos/{repo}/rulesets", desired)],
            )
        ]
    details = ruleset_differences(current, desired)
    return [
        Step(
            UNCHANGED if not details else UPDATE,
            f"{name} ruleset",
            f"active {target} ruleset {name!r} (id {current.get('id')})",
            details,
            []
            if not details
            else [("PUT", f"repos/{repo}/rulesets/{current['id']}", desired)],
        )
    ]


def step_labels(api: GitHubApi, repo: str) -> list[Step]:
    steps: list[Step] = []
    for label in OVERRIDE_LABELS:
        name = label["name"]
        encoded = quote(name, safe="")
        current = optional_get(api, f"repos/{repo}/labels/{encoded}")
        if current is None:
            steps.append(
                Step(
                    CREATE,
                    f"label {name}",
                    label["description"],
                    [f"label {name}: <absent> -> present"],
                    [("POST", f"repos/{repo}/labels", dict(label))],
                )
            )
            continue
        desired = {"color": label["color"], "description": label["description"]}
        comparable = {
            "color": str(current.get("color", "")).upper(),
            "description": current.get("description"),
        }
        details = field_differences(
            comparable, {"color": label["color"].upper(), "description": label["description"]}
        )
        steps.append(
            Step(
                UNCHANGED if not details else UPDATE,
                f"label {name}",
                label["description"],
                details,
                []
                if not details
                else [("PATCH", f"repos/{repo}/labels/{encoded}", desired)],
            )
        )
    return steps


def environment_reviewers(detail: dict) -> tuple[list[dict], bool]:
    rules = detail.get("protection_rules", []) if isinstance(detail, dict) else []
    reviewers: list[dict] = []
    prevents = False
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("type") != "required_reviewers":
            continue
        prevents = prevents or rule.get("prevent_self_review") is True
        for entry in rule.get("reviewers") or []:
            if not isinstance(entry, dict):
                continue
            reviewer = entry.get("reviewer") or {}
            identifier = reviewer.get("id")
            if isinstance(identifier, int):
                reviewers.append({"type": entry.get("type"), "id": identifier})
    return reviewers, prevents


def step_audit_token_environment(
    api: GitHubApi, repo: str, default_branch: str
) -> list[Step]:
    """Create the environment that fences the administration-read audit token.

    `settings-audit.yml` binds it, so the token is released only to a job whose
    ref the environment's deployment-branch policy admits: the exact default
    branch. Created on every repository, template included: a template still
    runs the settings audit.

    No reviewer, deliberately. This environment deploys nothing, and a required
    reviewer would hold every weekly run in "waiting for approval" — the
    silently-stopped audit the schedule-plus-dispatch design exists to prevent.
    `audit_settings.py` waives the reviewer rule for exactly this name.
    """
    encoded = quote(SETTINGS_AUDIT_ENVIRONMENT, safe="")
    detail = optional_get(api, f"repos/{repo}/environments/{encoded}")
    body = {
        "wait_timer": 0,
        "reviewers": [],
        "deployment_branch_policy": dict(CUSTOM_BRANCH_POLICY),
    }
    policy_is_exact, policy_writes = default_branch_policy(
        api, repo, SETTINGS_AUDIT_ENVIRONMENT, detail, default_branch
    )
    target = f"environment {SETTINGS_AUDIT_ENVIRONMENT}"
    summary = f"audit token only, exact {default_branch!r} branch only, no reviewer"
    if detail is None:
        return [
            Step(
                CREATE,
                target,
                summary,
                ["environment: <absent> -> present"],
                [("PUT", f"repos/{repo}/environments/{encoded}", body), *policy_writes],
            )
        ]
    current_reviewers, _ = environment_reviewers(detail)
    details = field_differences(
        {
            # A reviewer added here by hand would park every scheduled audit in
            # "waiting for approval" — reported as drift, and removed by the PUT.
            "reviewers": len(current_reviewers),
            "deployment_branch_policy.exact_default_branch": policy_is_exact,
        },
        {"reviewers": 0, "deployment_branch_policy.exact_default_branch": True},
    )
    return [
        Step(
            UNCHANGED if not details else UPDATE,
            target,
            summary,
            details,
            []
            if not details
            else [("PUT", f"repos/{repo}/environments/{encoded}", body), *policy_writes],
        )
    ]


def branch_policies(pages, environment: str) -> list[dict]:
    """Flatten a `--paginate --slurp` deployment-branch-policy listing.

    Its pages are objects (`{"branch_policies": [...]}`), not arrays, so this
    is the strict counterpart of `audit_settings.flatten_pages` for them. An
    unreadable listing fails closed: read as empty, it would plan a duplicate
    policy and leave the unknown ones in place.
    """

    def unreadable(reason: str) -> ApiError:
        return ApiError(
            None,
            f"cannot read the deployment branch policies of environment "
            f"{environment!r}: {reason}",
        )

    if not isinstance(pages, list):
        raise unreadable("paginated GitHub response was not an array")
    policies = []
    for page in pages:
        if not isinstance(page, dict) or not isinstance(
            page.get("branch_policies"), list
        ):
            raise unreadable("a page has no branch_policies array")
        for item in page["branch_policies"]:
            if not isinstance(item, dict) or item.get("id") is None:
                raise unreadable("a branch policy has no id")
            policies.append(item)
    return policies


# Deployment refs named one by one. GitHub's other option, `protected_branches`,
# counts branch protection rules and not rulesets, and this baseline protects the
# default branch with a ruleset, so that option would not limit the environment
# to it.
CUSTOM_BRANCH_POLICY = {"protected_branches": False, "custom_branch_policies": True}


def default_branch_policy(
    api: GitHubApi, repo: str, name: str, detail: dict | None, default_branch: str
) -> tuple[bool, list[tuple[str, str, dict | None]]]:
    """Whether environment `name` admits exactly the default branch, and the fix.

    The writes go after the PUT that sets `CUSTOM_BRANCH_POLICY`. They remove
    every existing rule before adding the exact one, so an interrupted run
    leaves the environment admitting no more refs than it did.
    """
    policy_path = (
        f"repos/{repo}/environments/{quote(name, safe='')}/deployment-branch-policies"
    )
    policy = (detail or {}).get("deployment_branch_policy") or {}
    current: list[dict] = []
    if policy.get("custom_branch_policies") is True:
        current = branch_policies(
            api.get(f"{policy_path}?per_page=100", paginate=True), name
        )
    # A policy without `type` is a branch policy, GitHub's default.
    refs = [(item.get("type") or "branch", item.get("name")) for item in current]
    if (
        policy.get("protected_branches") is False
        and policy.get("custom_branch_policies") is True
        and refs == [("branch", default_branch)]
    ):
        return True, []
    writes: list[tuple[str, str, dict | None]] = [
        ("DELETE", f"{policy_path}/{item['id']}", None) for item in current
    ]
    writes.append(("POST", policy_path, {"name": default_branch, "type": "branch"}))
    return False, writes


def release_publishing(api: GitHubApi, repo: str) -> bool:
    """`release.yml`'s gate: the upstream repository or the opt-in variable."""
    current = optional_get(api, f"repos/{repo}/actions/variables/{RELEASE_VARIABLE}")
    opted_in = (
        isinstance(current, dict) and str(current.get("value", "")).lower() == "true"
    )
    return release_publishing_enabled(repo, opted_in)


def release_tag_policy() -> str:
    """The `v*` deployment tag policy matching the release-tag ruleset."""
    prefix = "refs/tags/"
    if RELEASE_TAG_PATTERN.startswith(prefix):
        return RELEASE_TAG_PATTERN[len(prefix) :]
    return RELEASE_TAG_PATTERN


def step_release_environment(api: GitHubApi, repo: str, default_branch: str) -> list[Step]:
    """Create the environment that fences the Docker Hub push credentials.

    `release.yml`'s docker job binds it, so GitHub releases its secrets only to
    a job on a ref the deployment policy admits: exactly the default branch and
    the `v*` tags the release-tag ruleset protects. `protected_branches` would
    admit no tag, so the policy is custom. No reviewer is required (each push
    to the default branch publishes, and `authorize-release` is the gate), but
    a reviewer added by hand is kept: it only makes publication stricter.
    """
    encoded = quote(RELEASE_ENVIRONMENT, safe="")
    detail = optional_get(api, f"repos/{repo}/environments/{encoded}")
    tag = release_tag_policy()
    wanted = {("branch", default_branch), ("tag", tag)}
    policy_path = f"repos/{repo}/environments/{encoded}/deployment-branch-policies"
    create_policies = [
        ("POST", policy_path, {"name": default_branch, "type": "branch"}),
        ("POST", policy_path, {"name": tag, "type": "tag"}),
    ]
    target = f"environment {RELEASE_ENVIRONMENT}"
    summary = f"registry credentials only, exact {default_branch!r} branch and {tag!r} tags"
    current_reviewers, prevents = environment_reviewers(detail or {})
    body = {
        "wait_timer": 0,
        "reviewers": current_reviewers,
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    if current_reviewers:
        body["prevent_self_review"] = prevents
    if detail is None:
        return [
            Step(
                CREATE,
                target,
                summary,
                ["environment: <absent> -> present"],
                [("PUT", f"repos/{repo}/environments/{encoded}", body), *create_policies],
            )
        ]
    policy = detail.get("deployment_branch_policy") or {}
    current_policies = []
    if policy.get("custom_branch_policies") is True:
        current_policies = branch_policies(
            api.get(f"{policy_path}?per_page=100", paginate=True), RELEASE_ENVIRONMENT
        )
    refs = [(item.get("type", "branch"), item.get("name")) for item in current_policies]
    policy_is_exact = (
        policy.get("protected_branches") is False
        and policy.get("custom_branch_policies") is True
        and len(refs) == len(wanted)
        and set(refs) == wanted
    )
    details = field_differences(
        {"deployment_branch_policy.exact_branch_and_release_tags": policy_is_exact},
        {"deployment_branch_policy.exact_branch_and_release_tags": True},
    )
    writes: list[tuple[str, str, dict | None]] = []
    if details:
        writes.append(("PUT", f"repos/{repo}/environments/{encoded}", body))
        for item in current_policies:
            writes.append(("DELETE", f"{policy_path}/{item['id']}", None))
        writes.extend(create_policies)
    return [
        Step(
            UNCHANGED if not details else UPDATE,
            target,
            summary,
            details,
            writes,
        )
    ]


def step_monitoring_environments(
    api: GitHubApi, repo: str, environments: list[str], default_branch: str
) -> list[Step]:
    """Create the read-only environment a scheduled drift check binds.

    Deliberately reviewer-free, for the same reason as the audit-token
    environment: a required reviewer holds every nightly run in "waiting for
    approval", which is a monitoring setup that monitors nothing. The waiver is
    narrow — `audit_settings.py` grants it only to `<deployment-env>-monitor`
    where the deployment environment exists, and only while the environment
    holds no deployment, credential-broker or state-writing secret. Its branch
    policy admits only the exact default branch, so another protected ref can
    never be released the monitoring credentials.
    """
    steps: list[Step] = []
    for base in environments:
        name = f"{base}{MONITORING_ENVIRONMENT_SUFFIX}"
        encoded = quote(name, safe="")
        detail = optional_get(api, f"repos/{repo}/environments/{encoded}")
        body = {
            "wait_timer": 0,
            "reviewers": [],
            "deployment_branch_policy": dict(CUSTOM_BRANCH_POLICY),
        }
        policy_is_exact, policy_writes = default_branch_policy(
            api, repo, name, detail, default_branch
        )
        target = f"environment {name}"
        summary = (
            f"read-only drift monitoring for {base}, exact {default_branch!r} branch only, "
            "no reviewer"
        )
        if detail is None:
            steps.append(
                Step(
                    CREATE,
                    target,
                    summary,
                    ["environment: <absent> -> present"],
                    [("PUT", f"repos/{repo}/environments/{encoded}", body), *policy_writes],
                )
            )
            continue
        current_reviewers, _ = environment_reviewers(detail)
        details = field_differences(
            {
                # A reviewer added by hand parks every scheduled check; report
                # it as drift and let the PUT remove it.
                "reviewers": len(current_reviewers),
                "deployment_branch_policy.exact_default_branch": policy_is_exact,
            },
            {"reviewers": 0, "deployment_branch_policy.exact_default_branch": True},
        )
        steps.append(
            Step(
                UNCHANGED if not details else UPDATE,
                target,
                summary,
                details,
                []
                if not details
                else [
                    ("PUT", f"repos/{repo}/environments/{encoded}", body),
                    *policy_writes,
                ],
            )
        )
    return steps


def step_environments(
    api: GitHubApi,
    repo: str,
    environments: list[str],
    reviewers: list[dict],
    default_branch: str,
) -> list[Step]:
    """Create each deployment environment: reviewers and the exact default branch.

    An environment set up with another branch policy, GitHub's
    `protected_branches` option included, is moved to the exact one.
    """
    steps: list[Step] = []
    for name in environments:
        encoded = quote(name, safe="")
        detail = optional_get(api, f"repos/{repo}/environments/{encoded}")
        current_reviewers, prevents = environment_reviewers(detail or {})
        target_reviewers = reviewers or current_reviewers
        if not target_reviewers:
            steps.append(
                Step(
                    BLOCKED,
                    f"environment {name}",
                    "needs at least one reviewer; pass --reviewer LOGIN "
                    "or --reviewer-team org/slug",
                )
            )
            continue
        body = {
            "wait_timer": 0,
            "prevent_self_review": True,
            "reviewers": target_reviewers,
            "deployment_branch_policy": dict(CUSTOM_BRANCH_POLICY),
        }
        policy_is_exact, policy_writes = default_branch_policy(
            api, repo, name, detail, default_branch
        )
        summary = (
            f"{len(target_reviewers)} reviewer(s), self-review prevented, "
            f"exact {default_branch!r} branch only"
        )
        if detail is None:
            steps.append(
                Step(
                    CREATE,
                    f"environment {name}",
                    summary,
                    ["environment: <absent> -> present"],
                    [("PUT", f"repos/{repo}/environments/{encoded}", body), *policy_writes],
                )
            )
            continue
        comparable = {
            "prevent_self_review": prevents,
            "reviewers": sorted(
                (entry["type"], entry["id"]) for entry in current_reviewers
            ),
            "deployment_branch_policy.exact_default_branch": policy_is_exact,
        }
        wanted = {
            "prevent_self_review": True,
            "reviewers": sorted((entry["type"], entry["id"]) for entry in target_reviewers),
            "deployment_branch_policy.exact_default_branch": True,
        }
        details = field_differences(comparable, wanted)
        steps.append(
            Step(
                UNCHANGED if not details else UPDATE,
                f"environment {name}",
                summary,
                details,
                []
                if not details
                else [
                    ("PUT", f"repos/{repo}/environments/{encoded}", body),
                    *policy_writes,
                ],
            )
        )
    return steps


# --------------------------------------------------------------------------
# Planning and reporting
# --------------------------------------------------------------------------


def build_plan(api: GitHubApi, args) -> Plan:
    repo = args.repo
    plan = Plan()

    if args.state_writer_app_id is not None:
        main_bypass = [
            {
                "actor_type": "Integration",
                "actor_id": args.state_writer_app_id,
                "bypass_mode": "always",
            }
        ]
    else:
        main_bypass = [
            {
                "actor_type": "RepositoryRole",
                "actor_id": REPOSITORY_ADMIN_ROLE_ID,
                "bypass_mode": "pull_request",
            }
        ]
        plan.warnings.append(
            "No --state-writer-app-id: the main ruleset bypass is the Repository "
            "Admin role in pull_request mode. Merge with `gh pr merge --admin`. "
            "The settings audit flags this — it requires exactly one always-mode "
            "bypass belonging to the state-writer App — so run it in template mode "
            "or create the App and re-run with --state-writer-app-id."
        )

    environments = [] if args.template_repo else resolve_environments(args)
    reviewers = resolve_reviewers(api, args) if environments else []

    # GitHub Environments, environment secrets, and deployment branch policies
    # exist on private repositories only from Pro upwards, and required
    # reviewers on a private repository need Enterprise. Say so up front, so a
    # FAILED environment step below is read as a plan limit, not a typo.
    repository = optional_get(api, f"repos/{repo}") or {}
    default_branch = repository.get("default_branch") or "main"
    if environments and repository.get("private") is True:
        plan.warnings.append(
            f"{repo} is a private repository. GitHub Environments, environment "
            "secrets, and deployment branch policies need GitHub Pro, Team, or "
            "Enterprise there, and the required reviewers this baseline sets "
            "need GitHub Enterprise (on Free, Pro, and Team they are available "
            "to public repositories only). On a plan without them the "
            "environment steps fail with GitHub's error, this script exits "
            "non-zero, and the settings audit reports every environment without "
            "a reviewer. Pick the repository shape first; see README: GitHub "
            "plan requirements."
        )

    plan.steps.extend(step_repository_variables(api, repo, args))
    plan.steps.extend(step_actions_permissions(api, repo))
    plan.steps.extend(step_workflow_permissions(api, repo))
    plan.steps.extend(step_secret_scanning(api, repo))
    plan.steps.extend(step_private_vulnerability_reporting(api, repo))
    plan.steps.extend(step_dependabot(api, repo))
    plan.steps.extend(
        step_ruleset(api, repo, MAIN_RULESET_NAME, "branch", main_ruleset_body(main_bypass))
    )
    plan.steps.extend(
        step_ruleset(
            api,
            repo,
            RELEASE_TAG_RULESET_NAME,
            "tag",
            release_tag_ruleset_body([resolve_bypass_actor(api, args.release_tag_bypass)]),
        )
    )
    plan.steps.extend(step_labels(api, repo))
    # Created on every repository, template included: the settings audit runs
    # there too, and its administration-read token has to be fenced to the
    # protected branch by an environment rather than left as a repository secret
    # that any pushable branch could dispatch its way to.
    plan.steps.extend(step_audit_token_environment(api, repo, default_branch))
    publishes = release_publishing(api, repo)
    if publishes:
        # Template included: upstream is a template and publishes the image.
        plan.steps.extend(step_release_environment(api, repo, default_branch))

    if args.template_repo:
        plan.notes.append("")
        plan.notes.append(
            "Template repository: deployment environments are not created, and "
            f"repository variable {TEMPLATE_VARIABLE}=true tells the scheduled "
            "settings audit to skip the state-writer App bypass and "
            "protected-environment checks."
        )
    elif environments:
        plan.steps.extend(
            step_environments(api, repo, environments, reviewers, default_branch)
        )
        monitoring = resolve_monitoring_environments(args, environments)
        if monitoring:
            plan.steps.extend(
                step_monitoring_environments(api, repo, monitoring, default_branch)
            )
            plan.warnings.append(
                "Unattended drift monitoring is enabled for "
                f"{', '.join(monitoring)}. Each gets a reviewer-free "
                f"`<env>{MONITORING_ENVIRONMENT_SUFFIX}` environment so the "
                "nightly check is not parked waiting for approval. Give it "
                "the gateway's distinct FERRUM_ADMIN_JWT_VIEWER_SECRET; Ferrum "
                "Edge caps tokens signed with that symmetric key at the viewer "
                "role, regardless of their role claim. Restrict the viewer key "
                "to the namespaces this environment needs with "
                "FERRUM_ADMIN_JWT_VIEWER_NAMESPACES where configured; repository "
                "namespace filters also limit each comparison. Keep the admin "
                "key out of monitor environments. The environment's branch "
                "policy and the workflow's secret fence further bound access; "
                "see docs/github-launch-controls.md."
            )
        else:
            plan.notes.append("")
            plan.notes.append(
                "Drift monitoring is approval-gated: no environment sets "
                "`monitoring.unattended: true`, so each scheduled check waits "
                "for that environment's reviewer and reports `not_completed` "
                "until one approves it. That is the approval boundary working "
                "as configured, not a failure."
            )
    else:
        plan.notes.append("")
        plan.notes.append(
            "No environments were resolved, so no deployment environment was "
            "planned and `gh secret set --env NAME` will fail. Pass --environment "
            "NAME --reviewer LOGIN, or declare the environments in "
            ".gitforgeops/config.yaml, then re-run; the settings audit requires "
            "at least one protected environment on a deployment repository."
        )

    if args.release_tag_bypass == "admin":
        plan.warnings.append(
            "The release-tag ruleset bypass is the Repository Admin role. The "
            "settings audit requires an explicit App, team, or user instead; pass "
            "--release-tag-bypass app:<id>, user:<login>, or team:<org/slug> once "
            "one exists."
        )

    # A repository token cannot write organization rulesets, so this step is
    # printed, not planned; the settings audit fails until it is done (#470).
    plan.notes.append("")
    plan.notes.append(
        "Organization ruleset (not written by this script; needs an organization "
        "owner): require "
        + ", ".join(REQUIRED_RULESET_WORKFLOWS)
        + " at the default branch through a `workflows` rule, with the same "
        "bypass actors as the main ruleset. See docs/github-launch-controls.md, "
        "section 2a; the settings audit fails without it on an organization "
        "repository."
    )
    plan.notes.extend(
        secret_remainder(
            args.repo,
            environments,
            args.template_repo,
            resolve_monitoring_environments(args, environments),
            publishes,
        )
    )
    return plan


def secret_remainder(
    repo: str,
    environments: list[str],
    template_repo: bool,
    monitoring: list[str] | None = None,
    publishes: bool = False,
) -> list[str]:
    monitoring = monitoring or []
    lines = [
        "",
        "Secrets are not set by this script and never pass through it. Run these "
        "yourself and paste each value at the prompt:",
    ]
    audit_name, audit_note = AUDIT_TOKEN_SECRET
    lines.append(f"  # environment {SETTINGS_AUDIT_ENVIRONMENT}")
    lines.append(
        f"  gh secret set {audit_name} --repo {repo} "
        f"--env {SETTINGS_AUDIT_ENVIRONMENT}   # {audit_note}"
    )
    lines.append(
        f"  # Not a repository secret: a repository secret is released to any "
        f"branch a collaborator can push and dispatch. The "
        f"{SETTINGS_AUDIT_ENVIRONMENT} environment's branch policy is what keeps "
        "the administration-read token on the protected default branch."
    )
    if publishes:
        lines.append(f"  # environment {RELEASE_ENVIRONMENT} (release.yml image publishing)")
        for name, note in RELEASE_ENVIRONMENT_SECRETS:
            lines.append(
                f"  gh secret set {name} --repo {repo} --env {RELEASE_ENVIRONMENT}   # {note}"
            )
        if repo.casefold() == UPSTREAM_REPOSITORY:
            # Only the upstream repository owns the `gitforgeops` crate, so only
            # its `crates-io` job publishes; a template copy never needs this.
            lines.append(
                f"  gh secret set {CRATES_IO_SECRET} --repo {repo} --env "
                f"{RELEASE_ENVIRONMENT}   # crates.io API token for the gitforgeops "
                "crate (release.yml crates-io job): publish-new and publish-update "
                "for the first release, which creates the crate; publish-update "
                "alone after it"
            )
        lines.append(
            f"  # Not repository or organization secrets: the {RELEASE_ENVIRONMENT} "
            "environment's policy keeps the push token on the default branch and "
            "release tags. Delete any DOCKERHUB_* repository secret (gh secret "
            f"delete NAME --repo {repo}) and rotate a token that was ever one. "
            "The settings audit token also needs Secrets: read and Environments: "
            "read to check this."
        )
    if template_repo:
        lines.append(
            "  (a template repository needs no other environment secrets: nothing "
            "on it applies to a gateway)"
        )
        return lines
    if not environments:
        lines.append("  (per-environment secrets: none, no environment is declared yet)")
        return lines
    for environment in environments:
        lines.append(f"  # environment {environment}")
        for name, note in ENVIRONMENT_SECRETS:
            lines.append(
                f"  gh secret set {name} --repo {repo} --env {environment}"
                f"   # {note}"
            )
        if environment not in monitoring:
            name, note = VIEWER_JWT_ENVIRONMENT_SECRET
            lines.append(
                f"  gh secret set {name} --repo {repo} --env {environment}"
                f"   # {note}; scheduled drift here waits for approval"
            )
    for environment in monitoring:
        monitor = f"{environment}{MONITORING_ENVIRONMENT_SUFFIX}"
        lines.append(f"  # environment {monitor} (viewer-only drift monitoring)")
        for name, note in MONITORING_ENVIRONMENT_SECRETS:
            lines.append(
                f"  gh secret set {name} --repo {repo} --env {monitor}   # {note}"
            )
        lines.append(
            f"  # Match FERRUM_ADMIN_JWT_ISSUER, FERRUM_ADMIN_JWT_AUDIENCE and "
            f"FERRUM_ADMIN_JWT_TTL_SECS to the gateway; the drift workflow binds "
            f"these optional settings explicitly. Restrict the viewer key to "
            f"the required namespaces with FERRUM_ADMIN_JWT_VIEWER_NAMESPACES "
            f"where configured."
        )
        lines.append(
            f"  # Do NOT set GITFORGEOPS_STATE_APP_PRIVATE_KEY, "
            f"FERRUM_GH_PROVISIONER_TOKEN, FERRUM_ADMIN_JWT_SECRET or FERRUM_CREDS_BUNDLE[_N] on "
            f"{monitor}: the settings audit fails when a monitoring environment "
            "holds deployment, broker or state-writing authority."
        )
    lines.append(
        "  # FERRUM_CREDS_BUNDLE[_N] are written by the credential broker on the "
        "first apply that resolves an alloc=generate placeholder; seed them by "
        "hand only when adopting an existing gateway."
    )
    return lines


def execute(api: GitHubApi, plan: Plan) -> None:
    # A second belt over `main`'s `--apply` check: a client built for a dry run
    # never performs a write, whoever calls this.
    if api.dry_run:
        raise ValueError("refusing to write through a dry-run client")
    for step in plan.steps:
        if step.action in {UNCHANGED, BLOCKED}:
            continue
        try:
            for method, path, body in step.writes:
                api.write(method, path, body)
        except ApiError as error:
            step.action = FAILED
            step.details.append(f"error: HTTP {error.status}: {error.message}")


def report(plan: Plan, *, dry_run: bool) -> None:
    print("gitforgeops repository bootstrap" + (" (dry run)" if dry_run else ""))
    print("")
    for step in plan.steps:
        print(f"  {step.action:<9} {step.target} — {step.summary}")
        for line in step.details:
            print(f"                {line}")
    counts: dict[str, int] = {}
    for step in plan.steps:
        counts[step.action] = counts.get(step.action, 0) + 1
    print("")
    print(
        "  ".join(
            f"{action}={counts.get(action, 0)}"
            for action in (CREATE, UPDATE, UNCHANGED, BLOCKED, FAILED)
        )
    )
    for warning in plan.warnings:
        print(f"\nWARNING: {warning}")
    for note in plan.notes:
        print(note)
    if dry_run:
        print("\nNothing was written. Re-run with --apply to make these changes.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Apply the gitforgeops GitHub launch baseline to a repository."
    )
    parser.add_argument("--repo", required=True, help="owner/name of the repository")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="write the changes; without it the plan and diff are printed only",
    )
    parser.add_argument(
        "--state-writer-app-id",
        type=int,
        help="numeric App id of the state-writer App; becomes the ruleset's sole "
        "always-mode bypass and repository variable " + STATE_APP_VARIABLE,
    )
    parser.add_argument(
        "--environment",
        action="append",
        default=[],
        help="deployment environment to protect; repeatable. Default: the "
        "environments declared in .gitforgeops/config.yaml",
    )
    parser.add_argument(
        "--reviewer",
        action="append",
        default=[],
        help="GitHub login required to approve deployments; repeatable",
    )
    parser.add_argument(
        "--reviewer-team",
        action="append",
        default=[],
        help="org/slug of a team required to approve deployments; repeatable",
    )
    parser.add_argument(
        "--release-tag-bypass",
        default="admin",
        help="who may push a v* tag: admin, app:<id>, user:<login>, team:<org/slug>",
    )
    parser.add_argument(
        "--template-repo",
        action="store_true",
        help="this repository is the template customers copy: create no "
        f"environments and set {TEMPLATE_VARIABLE}=true",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="path to .gitforgeops/config.yaml for environment discovery",
    )
    args = parser.parse_args(argv)

    if not REPOSITORY_NAME.match(args.repo):
        print("--repo must be spelled owner/name", file=sys.stderr)
        return 1
    if args.template_repo and args.environment:
        print(
            "--template-repo and --environment contradict each other: a template "
            "repository has no deployment environment",
            file=sys.stderr,
        )
        return 1
    if not os.environ.get("GH_TOKEN"):
        print(
            "bootstrap requires GH_TOKEN with administration write access to the "
            "repository (GH_TOKEN=$(gh auth token) when your account is an admin)",
            file=sys.stderr,
        )
        return 1

    api = GitHubApi(dry_run=not args.apply)
    try:
        plan = build_plan(api, args)
        if args.apply:
            execute(api, plan)
    except (ApiError, OSError, ValueError) as error:
        print(f"bootstrap failed closed: {error}", file=sys.stderr)
        return 1

    report(plan, dry_run=not args.apply)
    return 1 if plan.blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
