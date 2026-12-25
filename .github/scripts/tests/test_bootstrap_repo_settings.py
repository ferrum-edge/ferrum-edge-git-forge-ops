"""The repository bootstrap must be a faithful, idempotent, dry-run-first writer."""

from __future__ import annotations

import argparse
import copy
import importlib.util
import io
import contextlib
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "bootstrap_repo_settings.py"
SPEC = importlib.util.spec_from_file_location("bootstrap_repo_settings", SCRIPT)
assert SPEC and SPEC.loader
bootstrap = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bootstrap
SPEC.loader.exec_module(bootstrap)

# `bootstrap_repo_settings.py` imports its baseline constants from the auditor,
# so the writer and the scheduled check cannot drift apart. Reach the auditor
# through that same import rather than loading a second copy.
audit_settings = sys.modules["audit_settings"]

REPO = "acme/repo"
APP_ID = 99
REVIEWER_ID = 4242

CONFIG_YAML = """# gitforgeops repo configuration
version: 1

environments:
  staging:
    overlay: staging
    apply_strategy: incremental
    ownership:
      mode: shared
      drift_report: true

  production:
    overlay: production
    apply_strategy: full_replace
    ownership:
      mode: exclusive
      namespaces: [ferrum]

default_environment: staging
"""


class FakeApi:
    """Records writes instead of performing them; 404s anything unseeded."""

    def __init__(self, responses: dict, *, dry_run: bool = True) -> None:
        self.responses = responses
        self.dry_run = dry_run
        self.writes: list[tuple[str, str, dict | None]] = []
        self.reads: list[str] = []

    def get(self, path: str, *, paginate: bool = False):
        self.reads.append(path)
        if path not in self.responses:
            raise bootstrap.ApiError(404, f"gh: Not Found (HTTP 404) for {path}")
        value = self.responses[path]
        if isinstance(value, bootstrap.ApiError):
            raise value
        return copy.deepcopy(value)

    def write(self, method: str, path: str, body: dict | None = None):
        self.writes.append((method, path, body))
        return None


def namespace(**overrides) -> argparse.Namespace:
    values = {
        "repo": REPO,
        "apply": False,
        "state_writer_app_id": APP_ID,
        "environment": [],
        "reviewer": [],
        "reviewer_team": [],
        "release_tag_bypass": "app:1234",
        "template_repo": False,
        "config": "/nonexistent/config.yaml",
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def configured_responses(
    *,
    app_id: int | None = APP_ID,
    template: bool = False,
    environments: tuple[str, ...] = (),
) -> dict:
    if app_id is None:
        main_bypass = [
            {
                "actor_type": "RepositoryRole",
                "actor_id": bootstrap.REPOSITORY_ADMIN_ROLE_ID,
                "bypass_mode": "pull_request",
            }
        ]
    else:
        main_bypass = [
            {"actor_type": "Integration", "actor_id": app_id, "bypass_mode": "always"}
        ]
    main = bootstrap.main_ruleset_body(main_bypass)
    # GitHub returns fields the baseline has no opinion about. They must not
    # register as drift, or every run would report an update.
    main = copy.deepcopy(main)
    main["id"] = 7
    main["source_type"] = "Repository"
    main["source"] = REPO
    for rule in main["rules"]:
        if rule["type"] == "pull_request":
            rule["parameters"]["require_last_push_approval"] = False
            rule["parameters"]["allowed_merge_methods"] = ["merge", "squash"]
    tag = copy.deepcopy(
        bootstrap.release_tag_ruleset_body(
            [{"actor_type": "Integration", "actor_id": 1234, "bypass_mode": "always"}]
        )
    )
    tag["id"] = 8
    tag["source_type"] = "Repository"
    tag["source"] = REPO

    responses = {
        f"repos/{REPO}/actions/permissions": {
            "enabled": True,
            "allowed_actions": "selected",
            "sha_pinning_required": True,
        },
        f"repos/{REPO}/actions/permissions/selected-actions": {
            "github_owned_allowed": True,
            "verified_allowed": False,
            # Deliberately unsorted: the allowlist is a set, not a sequence.
            "patterns_allowed": list(reversed(sorted(bootstrap.ALLOWED_ACTION_PATTERNS))),
        },
        f"repos/{REPO}/actions/permissions/workflow": {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        f"repos/{REPO}": {
            "default_branch": "main",
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            }
        },
        f"repos/{REPO}/private-vulnerability-reporting": {"enabled": True},
        f"repos/{REPO}/vulnerability-alerts": None,
        f"repos/{REPO}/automated-security-fixes": {"enabled": True, "paused": False},
        f"repos/{REPO}/rulesets?per_page=100": [[{"id": 7}, {"id": 8}]],
        f"repos/{REPO}/rulesets/7": main,
        f"repos/{REPO}/rulesets/8": tag,
        "users/octocat": {"id": REVIEWER_ID, "login": "octocat"},
    }
    for label in bootstrap.OVERRIDE_LABELS:
        encoded = label["name"].replace("/", "%2F")
        responses[f"repos/{REPO}/labels/{encoded}"] = {
            "name": label["name"],
            "color": label["color"].lower(),
            "description": label["description"],
        }
    if app_id is not None:
        responses[f"repos/{REPO}/actions/variables/{bootstrap.STATE_APP_VARIABLE}"] = {
            "name": bootstrap.STATE_APP_VARIABLE,
            "value": str(app_id),
        }
    if template:
        responses[f"repos/{REPO}/actions/variables/{bootstrap.TEMPLATE_VARIABLE}"] = {
            "name": bootstrap.TEMPLATE_VARIABLE,
            "value": "true",
        }
    # Present on every configured repository, template included: it fences the
    # administration-read audit token to the protected branch, and holds no
    # reviewer because it deploys nothing.
    responses[
        f"repos/{REPO}/environments/{bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"
    ] = {
        "name": bootstrap.SETTINGS_AUDIT_ENVIRONMENT,
        "protection_rules": [],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    for name in (bootstrap.SETTINGS_AUDIT_ENVIRONMENT, *environments):
        responses[
            f"repos/{REPO}/environments/{name}/deployment-branch-policies?per_page=100"
        ] = [{"branch_policies": [{"id": 17, "name": "main", "type": "branch"}]}]
    for name in environments:
        responses[f"repos/{REPO}/environments/{name}"] = {
            "name": name,
            "protection_rules": [
                {
                    "type": "required_reviewers",
                    "prevent_self_review": True,
                    "reviewers": [
                        {"type": "User", "reviewer": {"id": REVIEWER_ID, "login": "octocat"}}
                    ],
                }
            ],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        }
    return responses


def actions(plan) -> dict[str, str]:
    return {step.target: step.action for step in plan.steps}


class ConfigReaderTests(unittest.TestCase):
    def test_environment_names_come_from_the_environments_block(self):
        self.assertEqual(
            bootstrap.environment_names_from_config(CONFIG_YAML),
            ["staging", "production"],
        )

    def test_nested_keys_and_other_top_level_blocks_are_ignored(self):
        self.assertNotIn(
            "ownership", bootstrap.environment_names_from_config(CONFIG_YAML)
        )
        self.assertEqual(
            bootstrap.environment_names_from_config(
                "version: 1\npolicies:\n  something:\n"
            ),
            [],
        )

    def test_resolve_environments_prefers_the_explicit_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(CONFIG_YAML, encoding="utf-8")
            self.assertEqual(
                bootstrap.resolve_environments(
                    namespace(config=str(config), environment=["sandbox", "sandbox"])
                ),
                ["sandbox"],
            )
            self.assertEqual(
                bootstrap.resolve_environments(namespace(config=str(config))),
                ["staging", "production"],
            )

    def test_a_missing_config_resolves_no_environments(self):
        self.assertEqual(bootstrap.resolve_environments(namespace()), [])

    def test_inline_maps_and_trailing_comments_are_read(self):
        # docs/promotion.md declares `staging: {}` beside a block-mapped
        # `production:`; neither may drop out of the plan.
        self.assertEqual(
            bootstrap.environment_names_from_config(
                "version: 1\nenvironments:\n  staging: {}\n  production:\n"
                "    promotion:\n      requires: staging\n"
            ),
            ["staging", "production"],
        )
        self.assertEqual(
            bootstrap.environment_names_from_config(
                "\ufeffversion: 1\nenvironments:  # deployments\n"
                "  staging:   # pre-production\n    overlay: staging\n"
                "  'qa': {}\n  \"production\":\n"
                "    overlay: production\n"
            ),
            ["staging", "qa", "production"],
        )

    def test_an_entry_the_reader_cannot_represent_fails_instead_of_dropping_out(self):
        for text in (
            # A sequence, not a mapping.
            "environments:\n  - staging\n  - production\n",
            # An inline environment list.
            "environments: {staging: {}, production: {}}\n",
            # A name outside the shared environment grammar.
            "environments:\n  prod.eu: {}\n  production:\n",
            "environments:\n  _staging: {}\n",
            "environments:\n  " + "a" * 65 + ": {}\n",
            # Inconsistent indentation would hide the second environment.
            "environments:\n    staging: {}\n  production: {}\n",
            # Declared twice.
            "environments:\n  staging: {}\n  staging:\n",
            "environments:\n  staging: {}\nenvironments:\n  production: {}\n",
        ):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    bootstrap.environment_names_from_config(text)

    def test_an_indented_root_mapping_is_read(self):
        self.assertEqual(
            bootstrap.environment_names_from_config(
                "---\n  version: 1\n  environments:\n    staging: {}\n"
                "    production:\n      overlay: production\n"
            ),
            ["staging", "production"],
        )
        with self.assertRaises(ValueError):
            bootstrap.environment_names_from_config(
                "  version: 1\nenvironments:\n  staging: {}\n"
            )
        with self.assertRaises(ValueError):
            bootstrap.environment_names_from_config("environments:\n  staging: *base\n")

    def test_explicit_environment_names_use_the_same_grammar(self):
        for name in ("prod.eu", "_staging", "a" * 65, "../x", ""):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    bootstrap.resolve_environments(namespace(environment=[name]))
        self.assertEqual(
            bootstrap.resolve_environments(namespace(environment=["a" * 64, "eu_1-b"])),
            ["a" * 64, "eu_1-b"],
        )


MONITORING_CONFIG_YAML = """version: 1

environments:
  staging:
    overlay: staging
    monitoring:
      unattended: true
    ownership:
      mode: shared

  production:
    overlay: production
    ownership:
      mode: shared
    monitoring:
      unattended: false   # stays approval-gated

  sandbox:
    overlay: sandbox
    ownership:
      mode: shared
"""


class MonitoringConfigReaderTests(unittest.TestCase):
    def test_only_an_explicit_true_opts_an_environment_in(self):
        self.assertEqual(
            bootstrap.unattended_environments_from_config(MONITORING_CONFIG_YAML),
            ["staging"],
        )

    def test_inline_and_commented_monitoring_settings_are_read(self):
        self.assertEqual(
            bootstrap.unattended_environments_from_config(
                "environments:\n  staging: {}\n"
                "  qa:\n    monitoring: {unattended: true}\n"
                "  production:   # gated\n    monitoring:   # scheduled\n"
                "      unattended: true   # opt in\n"
                "  sandbox:\n    monitoring: {}\n"
            ),
            ["qa", "production"],
        )

    def test_a_monitoring_setting_the_reader_cannot_represent_fails(self):
        for text in (
            "environments:\n  staging: {monitoring: {unattended: true}}\n",
            'environments:\n  staging: {"monitor\\x69ng": {unattended: true}}\n',
            "environments:\n  staging: {overlay: staging}\n",
            "environments:\n  staging: &base {overlay: staging}\n",
            "environments:\n  staging:\n    monitoring: {unattended: true, x: 1}\n",
            # Valid YAML the CLI reads as `true`, which must not become an
            # opt-out here.
            "environments:\n  staging:\n    monitoring:\n      unattended:\n"
            "        true\n",
            "environments:\n  staging:\n    monitoring:\n      {unattended: true}\n",
            "environments:\n  staging:\n    monitoring:\n      unattended: yes\n",
            "environments:\n  staging:\n    monitoring:\n      unattended: tRuE\n",
            "environments:\n  staging:\n    monitoring: {unattended: tRuE}\n",
            "environments:\n  base: &base\n    overlay: x\n  staging:\n"
            "    <<: *base\n",
            # An environment body written as a flow mapping.
            "environments:\n  staging:\n    {monitoring: {unattended: true}}\n",
            # A structural key spelled with an escape.
            'environments:\n  staging:\n    "monitor\\x69ng":\n      unattended: true\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    bootstrap.unattended_environments_from_config(text)

    def test_nested_monitoring_content_is_refused_not_read_as_opted_out(self):
        with self.assertRaises(ValueError):
            bootstrap.unattended_environments_from_config(
                "environments:\n  staging:\n    monitoring:\n      nested:\n"
                "        unattended: true\n"
            )

    def test_an_absent_monitoring_block_is_opted_out(self):
        self.assertEqual(
            bootstrap.unattended_environments_from_config(CONFIG_YAML), []
        )

    def test_an_unattended_key_outside_a_monitoring_block_is_ignored(self):
        # `unattended:` directly under an environment, or under `ownership:`,
        # is not the opt-in. Reading it as one would waive a reviewer on the
        # strength of a typo.
        self.assertEqual(
            bootstrap.unattended_environments_from_config(
                "version: 1\nenvironments:\n  staging:\n    unattended: true\n"
            ),
            [],
        )
        self.assertEqual(
            bootstrap.unattended_environments_from_config(
                "version: 1\nenvironments:\n  staging:\n    ownership:\n"
                "      unattended: true\n"
            ),
            [],
        )

    def test_an_explicit_environment_list_carries_no_monitoring_opinion(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(MONITORING_CONFIG_YAML, encoding="utf-8")
            args = namespace(config=str(config), environment=["staging"])
            self.assertEqual(
                bootstrap.resolve_monitoring_environments(args, ["staging"]),
                ["staging"],
            )
            # An environment not in the deployment list never gets a monitor.
            self.assertEqual(
                bootstrap.resolve_monitoring_environments(args, ["production"]),
                [],
            )


class MonitoringEnvironmentPlanTests(unittest.TestCase):
    def _plan(self, config_text: str, *, existing: tuple[str, ...] = ()):
        api = FakeApi(configured_responses(environments=("staging",) + existing))
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(config_text, encoding="utf-8")
            return bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            ), api

    def test_an_opted_in_environment_gets_a_reviewerless_monitor(self):
        plan, _ = self._plan(
            "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
            "      unattended: true\n"
        )
        performed = actions(plan)
        self.assertEqual(performed["environment staging-monitor"], bootstrap.CREATE)
        step = next(
            item for item in plan.steps if item.target == "environment staging-monitor"
        )
        _, _, body = step.writes[0]
        self.assertEqual(body["reviewers"], [])
        self.assertEqual(
            body["deployment_branch_policy"],
            {"protected_branches": False, "custom_branch_policies": True},
        )
        self.assertEqual(
            step.writes[1],
            (
                "POST",
                "repos/acme/repo/environments/staging-monitor/deployment-branch-policies",
                {"name": "main", "type": "branch"},
            ),
        )

    def test_an_exact_default_branch_monitor_is_unchanged(self):
        responses = configured_responses(environments=("staging", "staging-monitor"))
        responses["repos/acme/repo/environments/staging-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        }
        responses[
            "repos/acme/repo/environments/staging-monitor/deployment-branch-policies?per_page=100"
        ] = [{"branch_policies": [{"id": 17, "name": "main", "type": "branch"}]}]
        api = FakeApi(responses)
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
                "      unattended: true\n",
                encoding="utf-8",
            )
            plan = bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            )
        step = next(
            item for item in plan.steps if item.target == "environment staging-monitor"
        )
        self.assertEqual(step.action, bootstrap.UNCHANGED)
        self.assertEqual(step.writes, [])

    def test_inline_and_commented_entries_reach_the_plan(self):
        plan, _ = self._plan(
            "version: 1\nenvironments:\n  staging:   # pre-production\n"
            "    monitoring: {unattended: true}\n  production: {}\n",
            existing=("production",),
        )
        performed = actions(plan)
        for target in (
            "environment staging",
            "environment staging-monitor",
            "environment production",
        ):
            self.assertIn(target, performed)
        self.assertNotIn("environment production-monitor", performed)

    def test_a_byte_order_mark_does_not_hide_the_environments(self):
        plan, _ = self._plan(
            "\ufeffenvironments:\n  staging:\n    monitoring:\n"
            "      unattended: true\n"
        )
        self.assertIn("environment staging-monitor", actions(plan))

    def test_a_flow_key_without_a_separating_space_stops_the_plan(self):
        # YAML reads `{unattended:true}` as one key with a null value, which
        # the CLI refuses; it is never an opt-in.
        with self.assertRaises(ValueError):
            self._plan(
                "environments:\n  staging:\n    monitoring: {unattended:true}\n"
            )

    def test_an_inline_environment_mapping_stops_the_plan(self):
        with self.assertRaises(ValueError):
            self._plan('environments:\n  staging: {"monitor\\x69ng": {unattended: true}}\n')

    def test_a_flow_style_root_stops_the_plan(self):
        for text in (
            "{version: 1, environments: {staging: {}, production: {}}}\n",
            '"environ\\x6dents":\n  staging: {}\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    self._plan(text)

    def test_an_unreadable_monitoring_setting_stops_the_plan(self):
        with self.assertRaises(ValueError):
            self._plan(
                "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
                "      unattended:\n        true\n"
            )

    def test_opting_out_creates_nothing_and_says_monitoring_is_gated(self):
        plan, _ = self._plan(
            "version: 1\nenvironments:\n  staging:\n    overlay: staging\n"
        )
        self.assertNotIn("environment staging-monitor", actions(plan))
        self.assertTrue(
            any(
                "Drift monitoring is approval-gated" in note for note in plan.notes
            ),
            plan.notes,
        )

    def test_a_hand_added_reviewer_on_a_monitor_is_reported_as_drift(self):
        # A reviewer there parks every nightly run in "waiting for approval",
        # which is the failure this environment exists to remove.
        api = FakeApi(configured_responses(environments=("staging", "staging-monitor")))
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
                "      unattended: true\n",
                encoding="utf-8",
            )
            plan = bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            )
        self.assertEqual(
            actions(plan)["environment staging-monitor"], bootstrap.UPDATE
        )

    def test_the_plan_names_the_organization_ruleset_it_cannot_write(self):
        plan, api = self._plan("version: 1\nenvironments:\n  staging: {}\n")
        notes = "\n".join(plan.notes)
        self.assertIn("Organization ruleset (not written by this script", notes)
        self.assertIn(".github/workflows/supply-chain-policy.yml", notes)
        self.assertIn("section 2a", notes)
        self.assertFalse(
            any("orgs/" in str(step.writes) for step in plan.steps),
            "the bootstrap must not plan organization writes",
        )

    def test_the_secret_remainder_lists_viewer_material_and_warns_off_the_rest(self):
        plan, _ = self._plan(
            "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
            "      unattended: true\n"
        )
        notes = "\n".join(plan.notes)
        self.assertIn("--env staging-monitor", notes)
        self.assertIn("FERRUM_ADMIN_JWT_VIEWER_SECRET", notes)
        self.assertIn("gh secret set FERRUM_ADMIN_JWT_SECRET --repo acme/repo --env staging ", notes)
        for name in ("FERRUM_ADMIN_JWT_SECRET", "FERRUM_ADMIN_JWT_ROLE"):
            self.assertNotIn(f"gh secret set {name} --repo acme/repo --env staging-monitor", notes)
        self.assertNotIn(
            "gh secret set FERRUM_ADMIN_JWT_VIEWER_SECRET --repo acme/repo --env staging ",
            notes,
        )
        self.assertIn("FERRUM_ADMIN_JWT_ISSUER", notes)
        self.assertIn("FERRUM_ADMIN_JWT_AUDIENCE", notes)
        self.assertIn("FERRUM_ADMIN_JWT_TTL_SECS", notes)
        self.assertIn("FERRUM_ADMIN_JWT_VIEWER_NAMESPACES", notes)
        self.assertIn("required namespaces", notes)
        self.assertIn("Do NOT set GITFORGEOPS_STATE_APP_PRIVATE_KEY", notes)
        self.assertIn("FERRUM_GH_PROVISIONER_TOKEN, FERRUM_ADMIN_JWT_SECRET", notes)
        # The credential bundle is not read material for a comparison.
        self.assertNotIn(
            "gh secret set FERRUM_CREDS_BUNDLE --repo acme/repo --env staging-monitor",
            notes,
        )

    def test_approval_gated_drift_gets_the_viewer_key_in_its_deployment_environment(self):
        plan, _ = self._plan("version: 1\nenvironments:\n  staging:\n    overlay: staging\n")
        notes = "\n".join(plan.notes)
        self.assertIn(
            "gh secret set FERRUM_ADMIN_JWT_VIEWER_SECRET --repo acme/repo --env staging ",
            notes,
        )
        self.assertIn("gh secret set FERRUM_ADMIN_JWT_SECRET --repo acme/repo --env staging ", notes)
        self.assertIn("scheduled drift here waits for approval", notes)
        self.assertNotIn("--env staging-monitor", notes)

    def test_the_viewer_signing_key_caveat_is_stated_accurately(self):
        plan, _ = self._plan(
            "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
            "      unattended: true\n"
        )
        warnings = "\n".join(plan.warnings)
        self.assertIn("symmetric key", warnings)
        self.assertIn("caps tokens", warnings)
        self.assertIn("viewer role", warnings)
        self.assertIn("FERRUM_ADMIN_JWT_VIEWER_NAMESPACES", warnings)
        self.assertNotIn("write-capable at the gateway", warnings)

    def test_the_suffix_matches_the_binary_and_the_auditor(self):
        self.assertEqual(
            bootstrap.MONITORING_ENVIRONMENT_SUFFIX,
            audit_settings.MONITORING_ENVIRONMENT_SUFFIX,
        )
        rust = (
            Path(__file__).resolve().parents[3] / "src/config/repo_config.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            'pub const MONITORING_ENVIRONMENT_SUFFIX: &str = '
            f'"{bootstrap.MONITORING_ENVIRONMENT_SUFFIX}";',
            rust,
        )

    def test_forbidden_monitoring_secrets_agree_with_the_auditor(self):
        offered = {name for name, _ in bootstrap.MONITORING_ENVIRONMENT_SECRETS}
        self.assertIn(audit_settings.MONITORING_VIEWER_JWT_SECRET, offered)
        for forbidden in audit_settings.MONITORING_FORBIDDEN_SECRETS:
            self.assertNotIn(forbidden, offered)
        for prefix in audit_settings.MONITORING_FORBIDDEN_SECRET_PREFIXES:
            self.assertFalse([name for name in offered if name.startswith(prefix)])


class IdempotencyTests(unittest.TestCase):
    def test_a_configured_repository_reports_everything_unchanged(self):
        api = FakeApi(configured_responses(environments=("production",)))
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  production:\n    overlay: production\n",
                encoding="utf-8",
            )
            plan = bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            )
        self.assertEqual(
            sorted({step.action for step in plan.steps}), [bootstrap.UNCHANGED]
        )
        self.assertEqual(api.writes, [])
        self.assertEqual([step.details for step in plan.steps if step.details], [])

    def test_existing_approval_requirements_are_removed_without_changing_ci(self):
        responses = configured_responses()
        main = responses[f"repos/{REPO}/rulesets/7"]
        review = next(rule for rule in main["rules"] if rule["type"] == "pull_request")
        review["parameters"].update(
            required_approving_review_count=1,
            require_code_owner_review=True,
            require_last_push_approval=True,
            require_extra_approval_for_unattributed_changes=True,
        )
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace())
        changed = [step for step in plan.steps if step.action != bootstrap.UNCHANGED]
        self.assertEqual([step.target for step in changed], ["main ruleset"])
        self.assertEqual(changed[0].action, bootstrap.UPDATE)
        body = changed[0].writes[0][2]
        rules = {rule["type"]: rule for rule in body["rules"]}
        self.assertEqual(
            rules["pull_request"]["parameters"]["required_approving_review_count"], 0
        )
        for field in (
            "require_code_owner_review",
            "require_last_push_approval",
            "require_extra_approval_for_unattributed_changes",
        ):
            self.assertFalse(rules["pull_request"]["parameters"][field])
        original_checks = next(
            rule for rule in main["rules"] if rule["type"] == "required_status_checks"
        )
        self.assertEqual(rules["required_status_checks"], original_checks)
        self.assertTrue(
            rules["pull_request"]["parameters"]["required_review_thread_resolution"]
        )
        self.assertEqual(api.writes, [])

    def test_an_unconfigured_repository_creates_or_updates_every_control(self):
        api = FakeApi({f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]})
        plan = bootstrap.build_plan(api, namespace())
        recorded = actions(plan)
        self.assertEqual(recorded["actions permissions"], bootstrap.UPDATE)
        self.assertEqual(recorded["third-party action allowlist"], bootstrap.UPDATE)
        self.assertEqual(recorded["workflow token defaults"], bootstrap.UPDATE)
        self.assertEqual(recorded["secret scanning"], bootstrap.UPDATE)
        self.assertEqual(
            recorded["private vulnerability reporting"], bootstrap.UPDATE
        )
        self.assertEqual(recorded["dependabot alerts"], bootstrap.UPDATE)
        self.assertEqual(recorded["dependabot security updates"], bootstrap.UPDATE)
        self.assertEqual(recorded["main ruleset"], bootstrap.CREATE)
        self.assertEqual(recorded["release-tags ruleset"], bootstrap.CREATE)
        self.assertEqual(
            recorded["label gitforgeops/policy-override"], bootstrap.CREATE
        )
        self.assertEqual(recorded["label gitforgeops/state-override"], bootstrap.CREATE)
        self.assertEqual(
            recorded[f"variable {bootstrap.STATE_APP_VARIABLE}"], bootstrap.CREATE
        )

    def test_unrelated_rulesets_are_not_repurposed(self):
        responses = configured_responses()
        main = responses[f"repos/{REPO}/rulesets/7"]
        main["name"] = "production-lockdown"
        main["conditions"]["ref_name"]["include"] = ["refs/heads/production"]
        tag = responses[f"repos/{REPO}/rulesets/8"]
        tag["name"] = "production-tags-lockdown"
        tag["conditions"]["ref_name"]["include"] = ["refs/tags/prod-*"]

        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace())
        ruleset_steps = [step for step in plan.steps if step.target.endswith(" ruleset")]

        self.assertEqual([step.action for step in ruleset_steps], [bootstrap.CREATE] * 2)
        self.assertEqual(
            [step.writes[0][:2] for step in ruleset_steps],
            [("POST", f"repos/{REPO}/rulesets")] * 2,
        )

    def test_same_name_with_different_ref_is_not_repurposed(self):
        responses = configured_responses()
        main = responses[f"repos/{REPO}/rulesets/7"]
        main["conditions"]["ref_name"]["include"] = ["refs/heads/production"]

        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace())
        main_step = next(step for step in plan.steps if step.target == "main ruleset")

        self.assertEqual(main_step.action, bootstrap.CREATE)
        self.assertEqual(main_step.writes[0][0], "POST")

    def test_controls_are_planned_in_the_documented_order(self):
        api = FakeApi(configured_responses())
        plan = bootstrap.build_plan(api, namespace())
        targets = [step.target for step in plan.steps]
        self.assertEqual(
            targets,
            [
                f"variable {bootstrap.STATE_APP_VARIABLE}",
                "actions permissions",
                "third-party action allowlist",
                "workflow token defaults",
                "secret scanning",
                "private vulnerability reporting",
                "dependabot alerts",
                "dependabot security updates",
                "main ruleset",
                "release-tags ruleset",
                "label gitforgeops/policy-override",
                "label gitforgeops/state-override",
                f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}",
            ],
        )


class PlanOutputTests(unittest.TestCase):
    def render(self, plan, *, dry_run=True) -> str:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            bootstrap.report(plan, dry_run=dry_run)
        return buffer.getvalue()

    def test_dry_run_output_names_the_action_and_the_difference(self):
        responses = configured_responses()
        responses[f"repos/{REPO}/actions/permissions"] = {
            "enabled": True,
            "allowed_actions": "all",
            "sha_pinning_required": False,
        }
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace())
        rendered = self.render(plan)
        self.assertIn("UPDATE    actions permissions", rendered)
        self.assertIn('allowed_actions: "all" -> "selected"', rendered)
        self.assertIn("sha_pinning_required: false -> true", rendered)
        self.assertIn("UNCHANGED workflow token defaults", rendered)
        self.assertIn("Nothing was written. Re-run with --apply", rendered)
        self.assertIn(
            f"gh secret set SETTINGS_AUDIT_TOKEN --repo {REPO} "
            f"--env {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}",
            rendered,
        )
        self.assertNotIn(
            f"gh secret set SETTINGS_AUDIT_TOKEN --repo {REPO}\n", rendered
        )

    def test_ruleset_diff_names_the_missing_rule_and_the_stale_check_set(self):
        responses = configured_responses()
        ruleset = responses[f"repos/{REPO}/rulesets/7"]
        ruleset["rules"] = [
            rule for rule in ruleset["rules"] if rule["type"] != "commit_message_pattern"
        ]
        for rule in ruleset["rules"]:
            if rule["type"] == "required_status_checks":
                rule["parameters"]["required_status_checks"] = [
                    {"context": "rust-ci-check"}
                ]
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace())
        detail = "\n".join(
            line
            for step in plan.steps
            if step.target == "main ruleset"
            for line in step.details
        )
        self.assertIn("rules.commit_message_pattern: <absent> -> present", detail)
        self.assertIn("rules.required_status_checks.required_status_checks", detail)
        for context in bootstrap.REQUIRED_STATUS_CHECKS:
            self.assertIn(context, detail)

    def test_the_remainder_never_carries_a_secret_value(self):
        api = FakeApi(configured_responses(environments=("production",)))
        plan = bootstrap.build_plan(
            api, namespace(environment=["production"], reviewer=["octocat"])
        )
        rendered = self.render(plan)
        self.assertIn(
            "gh secret set FERRUM_ADMIN_JWT_SECRET --repo acme/repo --env production",
            rendered,
        )
        self.assertIn("FERRUM_CREDS_BUNDLE[_N] are written by the credential broker", rendered)
        # No flag exists that could carry a secret in the first place.
        self.assertNotIn("--secret", rendered)


class BypassTests(unittest.TestCase):
    def test_the_state_writer_app_becomes_the_sole_always_mode_bypass(self):
        api = FakeApi(configured_responses())
        plan = bootstrap.build_plan(api, namespace())
        self.assertEqual(actions(plan)["main ruleset"], bootstrap.UNCHANGED)
        self.assertEqual(plan.warnings, [])

    def test_without_an_app_the_admin_role_is_used_and_the_audit_warning_is_printed(self):
        api = FakeApi(configured_responses(app_id=None))
        plan = bootstrap.build_plan(api, namespace(state_writer_app_id=None))
        self.assertEqual(actions(plan)["main ruleset"], bootstrap.UNCHANGED)
        rendered = "\n".join(plan.warnings)
        self.assertIn("Repository Admin role in pull_request mode", rendered)
        self.assertIn("gh pr merge --admin", rendered)
        self.assertIn("settings audit flags this", rendered)
        self.assertNotIn(
            f"variable {bootstrap.STATE_APP_VARIABLE}", actions(plan)
        )

    def test_switching_from_admin_to_the_app_is_reported_as_a_bypass_update(self):
        api = FakeApi(configured_responses(app_id=None))
        plan = bootstrap.build_plan(api, namespace())
        step = next(step for step in plan.steps if step.target == "main ruleset")
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertTrue(
            any(line.startswith("bypass_actors:") for line in step.details), step.details
        )
        self.assertEqual(
            step.writes[0][:2], ("PUT", f"repos/{REPO}/rulesets/7")
        )
        self.assertEqual(
            step.writes[0][2]["bypass_actors"],
            [{"actor_type": "Integration", "actor_id": APP_ID, "bypass_mode": "always"}],
        )

    def test_an_admin_release_tag_bypass_warns_that_the_audit_rejects_it(self):
        api = FakeApi(configured_responses())
        plan = bootstrap.build_plan(api, namespace(release_tag_bypass="admin"))
        self.assertTrue(
            any("explicit App, team, or user" in warning for warning in plan.warnings),
            plan.warnings,
        )

    def test_bypass_actor_specs_are_parsed_and_validated(self):
        api = FakeApi({"users/octocat": {"id": REVIEWER_ID}, "orgs/acme/teams/plat": {"id": 7}})
        self.assertEqual(
            bootstrap.resolve_bypass_actor(api, "app:55"),
            {"actor_type": "Integration", "actor_id": 55, "bypass_mode": "always"},
        )
        self.assertEqual(
            bootstrap.resolve_bypass_actor(api, "user:octocat"),
            {"actor_type": "User", "actor_id": REVIEWER_ID, "bypass_mode": "always"},
        )
        self.assertEqual(
            bootstrap.resolve_bypass_actor(api, "team:acme/plat"),
            {"actor_type": "Team", "actor_id": 7, "bypass_mode": "always"},
        )
        for invalid in ("nonsense", "app:notanumber", "team:noslug"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(bootstrap.ApiError):
                    bootstrap.resolve_bypass_actor(api, invalid)


class TemplateModeTests(unittest.TestCase):
    def test_template_mode_sets_the_variable_and_creates_no_environment(self):
        api = FakeApi(configured_responses(app_id=None))
        plan = bootstrap.build_plan(
            api, namespace(state_writer_app_id=None, template_repo=True)
        )
        recorded = actions(plan)
        self.assertEqual(
            recorded[f"variable {bootstrap.TEMPLATE_VARIABLE}"], bootstrap.CREATE
        )
        self.assertEqual(
            [target for target in recorded if target.startswith("environment ")],
            [f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"],
        )
        # A template runs the settings audit, so it still gets the environment
        # that fences the audit token; the fixture already has it, so the plan
        # reports it unchanged rather than skipping it.
        self.assertEqual(
            recorded[f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"],
            bootstrap.UNCHANGED,
        )
        rendered = "\n".join(plan.notes)
        self.assertIn("deployment environments are not created", rendered)
        self.assertIn("skip the state-writer App bypass", rendered)
        self.assertIn("a template repository needs no other environment secrets", rendered)
        self.assertIn(
            f"gh secret set SETTINGS_AUDIT_TOKEN --repo {REPO} "
            f"--env {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}",
            rendered,
        )

    def test_template_mode_ignores_a_config_file_full_of_environments(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(CONFIG_YAML, encoding="utf-8")
            api = FakeApi(configured_responses(template=True))
            plan = bootstrap.build_plan(
                api, namespace(template_repo=True, config=str(config))
            )
        self.assertEqual(
            [
                step.target
                for step in plan.steps
                if step.target.startswith("environment ")
            ],
            [f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"],
        )
        self.assertEqual(
            actions(plan)[f"variable {bootstrap.TEMPLATE_VARIABLE}"],
            bootstrap.UNCHANGED,
        )

    def test_a_deployment_repository_turns_the_template_variable_back_off(self):
        api = FakeApi(configured_responses(template=True))
        plan = bootstrap.build_plan(api, namespace())
        step = next(
            step
            for step in plan.steps
            if step.target == f"variable {bootstrap.TEMPLATE_VARIABLE}"
        )
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertEqual(step.writes[0][2]["value"], "false")

    def test_template_mode_and_explicit_environments_are_refused(self):
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            code = bootstrap.main(
                ["--repo", REPO, "--template-repo", "--environment", "production"]
            )
        self.assertEqual(code, 1)
        self.assertIn("contradict each other", buffer.getvalue())


class PlanRequirementTests(unittest.TestCase):
    def test_a_private_repository_with_environments_warns_about_plan_limits(self):
        responses = configured_responses(environments=("production",))
        responses[f"repos/{REPO}"] = dict(responses[f"repos/{REPO}"], private=True)
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace(environment=["production"]))
        rendered = "\n".join(plan.warnings)
        self.assertIn("private repository", rendered)
        self.assertIn("GitHub Enterprise", rendered)
        self.assertIn("exits non-zero", rendered)

    def test_a_public_repository_does_not_warn_about_plan_limits(self):
        responses = configured_responses(environments=("production",))
        responses[f"repos/{REPO}"] = dict(responses[f"repos/{REPO}"], private=False)
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace(environment=["production"]))
        self.assertFalse(
            any("private repository" in warning for warning in plan.warnings),
            plan.warnings,
        )

    def test_a_private_template_repository_does_not_warn(self):
        responses = configured_responses(template=True)
        responses[f"repos/{REPO}"] = dict(responses[f"repos/{REPO}"], private=True)
        api = FakeApi(responses)
        plan = bootstrap.build_plan(api, namespace(template_repo=True, state_writer_app_id=None))
        self.assertFalse(
            any("private repository" in warning for warning in plan.warnings),
            plan.warnings,
        )


class EnvironmentTests(unittest.TestCase):
    def test_environments_are_created_from_config_yaml_with_reviewers(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(CONFIG_YAML, encoding="utf-8")
            api = FakeApi(configured_responses())
            plan = bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            )
        created = [
            step
            for step in plan.steps
            if step.target.startswith("environment ")
            and step.target
            != f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"
        ]
        self.assertEqual(
            [step.target for step in created],
            ["environment staging", "environment production"],
        )
        for step in created:
            self.assertEqual(step.action, bootstrap.CREATE)
            method, path, body = step.writes[0]
            self.assertEqual(method, "PUT")
            self.assertTrue(path.startswith(f"repos/{REPO}/environments/"))
            self.assertTrue(body["prevent_self_review"])
            self.assertEqual(body["reviewers"], [{"type": "User", "id": REVIEWER_ID}])
            self.assertEqual(
                body["deployment_branch_policy"],
                {"protected_branches": False, "custom_branch_policies": True},
            )
            self.assertEqual(
                step.writes[1:],
                [
                    (
                        "POST",
                        f"{path}/deployment-branch-policies",
                        {"name": "main", "type": "branch"},
                    )
                ],
            )

    def test_the_environment_policy_names_the_repositorys_default_branch(self):
        responses = configured_responses()
        responses[f"repos/{REPO}"] = dict(
            responses[f"repos/{REPO}"], default_branch="trunk"
        )
        plan = bootstrap.build_plan(
            FakeApi(responses), namespace(environment=["production"], reviewer=["octocat"])
        )
        for name, action in (
            ("production", bootstrap.CREATE),
            (bootstrap.SETTINGS_AUDIT_ENVIRONMENT, bootstrap.UPDATE),
        ):
            step = next(step for step in plan.steps if step.target == f"environment {name}")
            self.assertEqual(step.action, action)
            self.assertEqual(
                step.writes[-1],
                (
                    "POST",
                    f"repos/{REPO}/environments/{name}/deployment-branch-policies",
                    {"name": "trunk", "type": "branch"},
                ),
            )

    def test_an_environment_without_a_reviewer_is_blocked_not_silently_created(self):
        api = FakeApi(configured_responses())
        plan = bootstrap.build_plan(api, namespace(environment=["production"]))
        step = next(step for step in plan.steps if step.target == "environment production")
        self.assertEqual(step.action, bootstrap.BLOCKED)
        self.assertIn("--reviewer", step.summary)
        self.assertEqual(step.writes, [])
        self.assertTrue(plan.blocked)

    def test_existing_reviewers_survive_a_run_that_names_none(self):
        api = FakeApi(configured_responses(environments=("production",)))
        plan = bootstrap.build_plan(api, namespace(environment=["production"]))
        step = next(step for step in plan.steps if step.target == "environment production")
        self.assertEqual(step.action, bootstrap.UNCHANGED)

    def test_a_self_reviewable_or_unrestricted_environment_is_updated(self):
        responses = configured_responses(environments=("production",))
        detail = responses[f"repos/{REPO}/environments/production"]
        detail["protection_rules"][0]["prevent_self_review"] = False
        detail["deployment_branch_policy"] = None
        api = FakeApi(responses)
        plan = bootstrap.build_plan(
            api, namespace(environment=["production"], reviewer=["octocat"])
        )
        step = next(step for step in plan.steps if step.target == "environment production")
        self.assertEqual(step.action, bootstrap.UPDATE)
        joined = "\n".join(step.details)
        self.assertIn("prevent_self_review: false -> true", joined)
        self.assertIn(
            "deployment_branch_policy.exact_default_branch: false -> true", joined
        )

    def test_the_protected_branches_option_is_replaced_and_reviewers_kept(self):
        # GitHub counts branch protection rules for that option, not rulesets.
        responses = configured_responses(environments=("production",))
        path = f"repos/{REPO}/environments/production"
        responses[path]["deployment_branch_policy"] = {
            "protected_branches": True,
            "custom_branch_policies": False,
        }
        plan = bootstrap.build_plan(
            FakeApi(responses), namespace(environment=["production"])
        )
        step = next(step for step in plan.steps if step.target == "environment production")
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertEqual(
            [write[:2] for write in step.writes],
            [("PUT", path), ("POST", f"{path}/deployment-branch-policies")],
        )
        body = step.writes[0][2]
        self.assertEqual(body["reviewers"], [{"type": "User", "id": REVIEWER_ID}])
        self.assertEqual(
            body["deployment_branch_policy"],
            {"protected_branches": False, "custom_branch_policies": True},
        )

    def test_a_wider_or_mistyped_custom_policy_is_replaced(self):
        path = f"repos/{REPO}/environments/production"
        policies = f"{path}/deployment-branch-policies"
        for listed in (
            [],
            [{"id": 5, "name": "*", "type": "branch"}],
            [{"id": 5, "name": "main", "type": "tag"}],
            [
                {"id": 5, "name": "main", "type": "branch"},
                {"id": 6, "name": "v*", "type": "tag"},
            ],
        ):
            with self.subTest(listed=listed):
                responses = configured_responses(environments=("production",))
                responses[f"{policies}?per_page=100"] = [{"branch_policies": listed}]
                plan = bootstrap.build_plan(
                    FakeApi(responses), namespace(environment=["production"])
                )
                step = next(
                    step for step in plan.steps if step.target == "environment production"
                )
                self.assertEqual(step.action, bootstrap.UPDATE)
                self.assertEqual(
                    [write[:2] for write in step.writes],
                    [
                        ("PUT", path),
                        *(("DELETE", f"{policies}/{item['id']}") for item in listed),
                        ("POST", policies),
                    ],
                )

    def test_reviewer_drift_alone_leaves_an_exact_policy_in_place(self):
        responses = configured_responses(environments=("production",))
        path = f"repos/{REPO}/environments/production"
        responses[path]["protection_rules"][0]["prevent_self_review"] = False
        plan = bootstrap.build_plan(
            FakeApi(responses), namespace(environment=["production"])
        )
        step = next(step for step in plan.steps if step.target == "environment production")
        self.assertEqual([write[:2] for write in step.writes], [("PUT", path)])

    def test_no_environments_resolved_is_reported_as_a_note(self):
        api = FakeApi(configured_responses())
        plan = bootstrap.build_plan(api, namespace())
        self.assertTrue(
            any("No environments were resolved" in note for note in plan.notes),
            plan.notes,
        )
        note = next(note for note in plan.notes if "No environments" in note)
        self.assertIn("--environment NAME --reviewer LOGIN", note)

    @unittest.skipIf(
        os.environ.get("GITHUB_REPOSITORY", "ferrum-edge/ferrum-edge-git-forge-ops")
        != "ferrum-edge/ferrum-edge-git-forge-ops",
        "upstream's README does not constrain customer copies",
    )
    def test_the_readme_creates_the_environment_before_it_uses_it(self):
        # #882: the numbered steps set a `production` secret while nothing had
        # created that environment, and copied a staged configuration.
        readme = (Path(__file__).parents[3] / "README.md").read_text(encoding="utf-8")
        steps = readme[readme.index("## Set up your own repository"):]
        steps = steps[: steps.index("### Add staging in front of production")]
        created = steps.index("--environment production --reviewer SECOND-MAINTAINER --apply")
        confirmed = steps.index("/environments/production")
        used = steps.index("--env production")
        self.assertLess(created, confirmed)
        self.assertLess(confirmed, used)

        block = steps[steps.index("```yaml\n") + len("```yaml\n"):]
        config = textwrap.dedent(block[: block.index("```")])
        self.assertEqual(bootstrap.environment_names_from_config(config), ["production"])
        self.assertNotIn("requires:", config)
        self.assertNotIn("exclusive", config)
        self.assertNotIn("cp .gitforgeops/config.example.yaml", steps)


class AuditTokenEnvironmentTests(unittest.TestCase):
    """`SETTINGS_AUDIT_TOKEN` is fenced by an environment, not a repo secret."""

    def audit_step(self, plan):
        return next(
            step
            for step in plan.steps
            if step.target == f"environment {bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"
        )

    def test_an_unconfigured_repository_creates_it_with_a_branch_policy(self):
        api = FakeApi({f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]})
        step = self.audit_step(bootstrap.build_plan(api, namespace()))
        self.assertEqual(step.action, bootstrap.CREATE)
        method, path, body = step.writes[0]
        self.assertEqual(method, "PUT")
        self.assertEqual(
            path,
            f"repos/{REPO}/environments/{bootstrap.SETTINGS_AUDIT_ENVIRONMENT}",
        )
        self.assertEqual(body["reviewers"], [])
        self.assertEqual(
            body["deployment_branch_policy"],
            {"protected_branches": False, "custom_branch_policies": True},
        )
        self.assertEqual(
            step.writes[1:],
            [
                (
                    "POST",
                    f"{path}/deployment-branch-policies",
                    {"name": "main", "type": "branch"},
                )
            ],
        )

    def test_a_template_repository_gets_it_too(self):
        api = FakeApi({f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]})
        plan = bootstrap.build_plan(
            api, namespace(state_writer_app_id=None, template_repo=True)
        )
        self.assertEqual(self.audit_step(plan).action, bootstrap.CREATE)

    def test_a_configured_audit_environment_is_unchanged(self):
        step = self.audit_step(
            bootstrap.build_plan(FakeApi(configured_responses()), namespace())
        )
        self.assertEqual(step.action, bootstrap.UNCHANGED)
        self.assertEqual(step.writes, [])

    def test_an_audit_environment_with_another_policy_is_updated(self):
        path = f"repos/{REPO}/environments/{bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"
        for policy in (
            None,
            {"protected_branches": True, "custom_branch_policies": False},
        ):
            with self.subTest(policy=policy):
                responses = configured_responses()
                responses[path]["deployment_branch_policy"] = policy
                step = self.audit_step(
                    bootstrap.build_plan(FakeApi(responses), namespace())
                )
                self.assertEqual(step.action, bootstrap.UPDATE)
                self.assertIn(
                    "deployment_branch_policy.exact_default_branch: false -> true",
                    "\n".join(step.details),
                )
                self.assertEqual(
                    [write[:2] for write in step.writes],
                    [("PUT", path), ("POST", f"{path}/deployment-branch-policies")],
                )

    def test_a_reviewer_on_the_audit_environment_is_reported_and_removed(self):
        # A reviewer here holds every scheduled audit in "waiting for approval",
        # which is the silently-stopped audit the schedule exists to avoid.
        responses = configured_responses()
        responses[
            f"repos/{REPO}/environments/{bootstrap.SETTINGS_AUDIT_ENVIRONMENT}"
        ]["protection_rules"] = [
            {
                "type": "required_reviewers",
                "prevent_self_review": True,
                "reviewers": [
                    {"type": "User", "reviewer": {"id": REVIEWER_ID, "login": "octocat"}}
                ],
            }
        ]
        step = self.audit_step(bootstrap.build_plan(FakeApi(responses), namespace()))
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertIn("reviewers: 1 -> 0", "\n".join(step.details))
        self.assertEqual(step.writes[0][2]["reviewers"], [])

    def test_a_deployment_environment_may_not_take_the_audit_name(self):
        # Refused, not warned: the settings audit waives the reviewer rules for
        # this name, so a deployment environment of that name would deploy
        # without a reviewer. GitHub compares environment names
        # case-insensitively.
        for name in ("settings-audit", "Settings-Audit", "SETTINGS-AUDIT"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "is reserved"):
                    bootstrap.build_plan(
                        FakeApi(configured_responses()),
                        namespace(environment=[name], reviewer=["octocat"]),
                    )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  Settings-Audit:\n    overlay: production\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "is reserved"):
                bootstrap.build_plan(
                    FakeApi(configured_responses()),
                    namespace(config=str(config), reviewer=["octocat"]),
                )

    def test_the_audit_environment_name_is_shared_with_the_auditor(self):
        self.assertEqual(
            bootstrap.SETTINGS_AUDIT_ENVIRONMENT,
            audit_settings.SETTINGS_AUDIT_ENVIRONMENT,
        )

    def test_a_deployment_environment_may_not_use_the_monitor_suffix_in_any_case(self):
        # GHSA-6cw8-hjfw-f9gp: `-monitor` is reserved case-insensitively.
        for name in ("staging-monitor", "staging-MONITOR", "staging-Monitor"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "reserved"):
                    bootstrap.build_plan(
                        FakeApi(configured_responses()),
                        namespace(environment=[name], reviewer=["octocat"]),
                    )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  staging-MONITOR:\n    overlay: staging\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "reserved"):
                bootstrap.build_plan(
                    FakeApi(configured_responses()),
                    namespace(config=str(config), reviewer=["octocat"]),
                )

    def test_case_folded_duplicate_environment_names_are_refused(self):
        # GHSA-6cw8-hjfw-f9gp: GitHub compares environment names case-insensitively.
        with self.assertRaisesRegex(ValueError, "case-insensitively"):
            bootstrap.build_plan(
                FakeApi(configured_responses()),
                namespace(environment=["staging", "Staging"], reviewer=["octocat"]),
            )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  staging: {}\n  Staging: {}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "case-insensitively"):
                bootstrap.build_plan(
                    FakeApi(configured_responses()),
                    namespace(config=str(config), reviewer=["octocat"]),
                )


class ReleaseEnvironmentPlanTests(unittest.TestCase):
    """Docker Hub credentials are fenced to `main` and `v*` by `release`."""

    RELEASE_PATH = f"repos/{REPO}/environments/{bootstrap.RELEASE_ENVIRONMENT}"
    POLICY_PATH = f"{RELEASE_PATH}/deployment-branch-policies"

    def publishing_responses(self) -> dict:
        responses = configured_responses()
        responses[f"repos/{REPO}/actions/variables/{bootstrap.RELEASE_VARIABLE}"] = {
            "name": bootstrap.RELEASE_VARIABLE,
            "value": "TRUE",
        }
        return responses

    def fenced(self, responses: dict) -> dict:
        responses[self.RELEASE_PATH] = {
            "name": bootstrap.RELEASE_ENVIRONMENT,
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        }
        responses[f"{self.POLICY_PATH}?per_page=100"] = [
            {
                "branch_policies": [
                    {"id": 31, "name": "main", "type": "branch"},
                    {"id": 32, "name": "v*", "type": "tag"},
                ]
            }
        ]
        return responses

    def release_step(self, plan):
        return next(
            step
            for step in plan.steps
            if step.target == f"environment {bootstrap.RELEASE_ENVIRONMENT}"
        )

    def test_an_unreadable_release_policy_listing_raises(self):
        # Read as empty, an unreadable listing would plan duplicate `main` and
        # `v*` policies and leave an unknown wider rule admitting other refs.
        for listing, reason in (
            (None, "was not an array"),
            ([{"total_count": 2}], "no branch_policies array"),
            ([{"branch_policies": [{"name": "main", "type": "branch"}]}], "has no id"),
        ):
            with self.subTest(listing=listing):
                responses = self.fenced(self.publishing_responses())
                responses[f"{self.POLICY_PATH}?per_page=100"] = listing
                with self.assertRaises(bootstrap.ApiError) as raised:
                    bootstrap.build_plan(FakeApi(responses), namespace())
                self.assertIn(
                    f"environment {bootstrap.RELEASE_ENVIRONMENT!r}",
                    raised.exception.message,
                )
                self.assertIn(reason, raised.exception.message)

    def test_an_opted_in_repository_creates_it_with_an_exact_ref_policy(self):
        plan = bootstrap.build_plan(FakeApi(self.publishing_responses()), namespace())
        step = self.release_step(plan)
        self.assertEqual(step.action, bootstrap.CREATE)
        self.assertEqual(
            step.writes,
            [
                (
                    "PUT",
                    self.RELEASE_PATH,
                    {
                        "wait_timer": 0,
                        "reviewers": [],
                        "deployment_branch_policy": {
                            "protected_branches": False,
                            "custom_branch_policies": True,
                        },
                    },
                ),
                ("POST", self.POLICY_PATH, {"name": "main", "type": "branch"}),
                ("POST", self.POLICY_PATH, {"name": "v*", "type": "tag"}),
            ],
        )
        remainder = "\n".join(plan.notes)
        for name, _ in bootstrap.RELEASE_ENVIRONMENT_SECRETS:
            self.assertIn(
                f"gh secret set {name} --repo {REPO} --env {bootstrap.RELEASE_ENVIRONMENT}",
                remainder,
            )
        self.assertIn("Delete any DOCKERHUB_* repository secret", remainder)

    def test_an_exactly_fenced_environment_is_unchanged(self):
        responses = self.fenced(self.publishing_responses())
        step = self.release_step(bootstrap.build_plan(FakeApi(responses), namespace()))
        self.assertEqual(step.action, bootstrap.UNCHANGED)
        self.assertEqual(step.writes, [])

    def test_a_protected_branches_or_wider_policy_is_replaced(self):
        responses = self.fenced(self.publishing_responses())
        responses[self.RELEASE_PATH]["deployment_branch_policy"] = {
            "protected_branches": True,
            "custom_branch_policies": False,
        }
        step = self.release_step(bootstrap.build_plan(FakeApi(responses), namespace()))
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertEqual(step.writes[-2:], [
            ("POST", self.POLICY_PATH, {"name": "main", "type": "branch"}),
            ("POST", self.POLICY_PATH, {"name": "v*", "type": "tag"}),
        ])

        responses = self.fenced(self.publishing_responses())
        responses[f"{self.POLICY_PATH}?per_page=100"] = [
            {
                "branch_policies": [
                    {"id": 31, "name": "main", "type": "branch"},
                    {"id": 32, "name": "*", "type": "tag"},
                ]
            }
        ]
        step = self.release_step(bootstrap.build_plan(FakeApi(responses), namespace()))
        self.assertEqual(step.action, bootstrap.UPDATE)
        self.assertIn(("DELETE", f"{self.POLICY_PATH}/32", None), step.writes)

    def test_a_hand_added_reviewer_is_kept(self):
        responses = self.fenced(self.publishing_responses())
        responses[self.RELEASE_PATH]["protection_rules"] = [
            {
                "type": "required_reviewers",
                "prevent_self_review": True,
                "reviewers": [
                    {"type": "User", "reviewer": {"id": REVIEWER_ID, "login": "octocat"}}
                ],
            }
        ]
        responses[self.RELEASE_PATH]["deployment_branch_policy"] = None
        step = self.release_step(bootstrap.build_plan(FakeApi(responses), namespace()))
        body = step.writes[0][2]
        self.assertEqual(body["reviewers"], [{"type": "User", "id": REVIEWER_ID}])
        self.assertTrue(body["prevent_self_review"])

    def test_a_repository_that_does_not_publish_gets_nothing(self):
        plan = bootstrap.build_plan(FakeApi(configured_responses()), namespace())
        self.assertFalse(
            any(step.target.endswith(bootstrap.RELEASE_ENVIRONMENT) for step in plan.steps)
        )
        self.assertNotIn("DOCKERHUB_TOKEN", "\n".join(plan.notes))

    def test_upstream_publishes_without_the_variable(self):
        self.assertTrue(
            bootstrap.release_publishing(FakeApi({}), audit_settings.UPSTREAM_REPOSITORY)
        )
        self.assertFalse(bootstrap.release_publishing(FakeApi({}), REPO))

    def test_a_deployment_environment_may_not_take_the_release_name(self):
        # Refused, not warned: a reviewed deployment environment and the
        # reviewer-free registry environment can never be planned as one.
        # GitHub compares environment names case-insensitively.
        for name in ("release", "Release", "RELEASE"):
            for responses in (self.publishing_responses(), configured_responses()):
                with self.subTest(name=name):
                    with self.assertRaisesRegex(ValueError, "is reserved"):
                        bootstrap.build_plan(
                            FakeApi(responses),
                            namespace(environment=[name], reviewer=["octocat"]),
                        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  Release:\n    overlay: production\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "is reserved"):
                bootstrap.build_plan(
                    FakeApi(self.publishing_responses()),
                    namespace(config=str(config), reviewer=["octocat"]),
                )

    def test_main_refuses_the_collision_before_any_call(self):
        api = FakeApi(self.publishing_responses())
        stderr = io.StringIO()
        with patch.object(bootstrap, "GitHubApi", return_value=api), patch.dict(
            "os.environ", {"GH_TOKEN": "test-token"}
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            status = bootstrap.main(
                ["--repo", REPO, "--environment", "release", "--reviewer", "octocat"]
            )
        self.assertEqual(status, 1)
        self.assertIn("is reserved", stderr.getvalue())
        self.assertEqual(api.writes, [])

    def test_the_policy_matches_the_audited_tag_pattern(self):
        self.assertEqual(bootstrap.release_tag_policy(), "v*")
        self.assertEqual(
            bootstrap.RELEASE_ENVIRONMENT, audit_settings.RELEASE_ENVIRONMENT
        )


class WriteGuardTests(unittest.TestCase):
    def test_planning_alone_never_writes(self):
        api = FakeApi({f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]})
        bootstrap.build_plan(api, namespace())
        self.assertEqual(api.writes, [])

    def test_main_without_apply_performs_no_write(self):
        api = FakeApi({f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]})
        original = bootstrap.GitHubApi
        buffer = io.StringIO()
        try:
            bootstrap.GitHubApi = lambda **_: api
            with patch.dict("os.environ", {"GH_TOKEN": "x"}):
                with contextlib.redirect_stdout(buffer):
                    code = bootstrap.main(["--repo", REPO])
        finally:
            bootstrap.GitHubApi = original
        self.assertEqual(code, 0)
        self.assertEqual(api.writes, [])
        self.assertIn("(dry run)", buffer.getvalue())

    def test_a_dry_run_client_refuses_to_execute_writes(self):
        api = FakeApi(
            {f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]}
        )
        plan = bootstrap.build_plan(api, namespace())
        with self.assertRaises(ValueError):
            bootstrap.execute(api, plan)
        self.assertEqual(api.writes, [])

    def test_apply_executes_exactly_the_planned_writes(self):
        api = FakeApi(
            {f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]},
            dry_run=False,
        )
        plan = bootstrap.build_plan(api, namespace(apply=True))
        expected = [write for step in plan.steps for write in step.writes]
        bootstrap.execute(api, plan)
        self.assertEqual(api.writes, expected)
        self.assertTrue(api.writes)
        self.assertNotIn(bootstrap.FAILED, {step.action for step in plan.steps})

    def test_unchanged_steps_contribute_no_write_on_apply(self):
        api = FakeApi(configured_responses(), dry_run=False)
        plan = bootstrap.build_plan(api, namespace(apply=True))
        bootstrap.execute(api, plan)
        self.assertEqual(api.writes, [])

    def test_a_failed_write_is_reported_and_exits_non_zero(self):
        api = FakeApi(
            {f"repos/{REPO}": {}, f"repos/{REPO}/rulesets?per_page=100": [[]]},
            dry_run=False,
        )

        def refuse(method, path, body=None):
            raise bootstrap.ApiError(403, "gh: Forbidden (HTTP 403)")

        api.write = refuse
        plan = bootstrap.build_plan(api, namespace(apply=True))
        bootstrap.execute(api, plan)
        self.assertTrue(plan.blocked)
        self.assertTrue(
            any("HTTP 403" in line for step in plan.steps for line in step.details)
        )

    def test_a_malformed_repository_name_is_refused_before_any_call(self):
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            code = bootstrap.main(["--repo", "not-a-repo"])
        self.assertEqual(code, 1)
        self.assertIn("owner/name", buffer.getvalue())


class SharedConstantTests(unittest.TestCase):
    def test_the_baseline_is_imported_from_the_auditor(self):
        import audit_settings

        self.assertIs(
            bootstrap.ALLOWED_ACTION_PATTERNS, audit_settings.ALLOWED_ACTION_PATTERNS
        )
        self.assertIs(
            bootstrap.REQUIRED_STATUS_CHECKS, audit_settings.REQUIRED_STATUS_CHECKS
        )
        self.assertIs(bootstrap.RELEASE_TAG_PATTERN, audit_settings.RELEASE_TAG_PATTERN)

    def test_the_ruleset_it_writes_satisfies_the_audit_it_ships_with(self):
        import audit_settings

        ruleset = bootstrap.main_ruleset_body(
            [{"actor_type": "Integration", "actor_id": APP_ID, "bypass_mode": "always"}]
        )
        audit = audit_settings.Audit()
        audit_settings.audit_main_ruleset(
            audit, ruleset, set(audit_settings.REQUIRED_STATUS_CHECKS), APP_ID
        )
        self.assertEqual(audit.violations, [])
        self.assertEqual(audit.warnings, [])
        # The audit reads GitHub's copy, which adds `source_type` to the body
        # the bootstrap writes; it matches only repository-sourced rulesets.
        self.assertTrue(
            audit_settings.ruleset_targets_branch(
                {**ruleset, "source_type": "Repository"}, "main"
            )
        )

        tag = bootstrap.release_tag_ruleset_body(
            [{"actor_type": "Integration", "actor_id": 1234, "bypass_mode": "always"}]
        )
        audit = audit_settings.Audit()
        audit_settings.audit_tag_ruleset(audit, tag)
        self.assertEqual(audit.violations, [])
        self.assertTrue(
            audit_settings.ruleset_targets_release_tags(
                {**tag, "source_type": "Repository"}, audit_settings.RELEASE_TAG_PATTERN
            )
        )

    def test_the_ruleset_requires_the_trusted_policy_check_not_the_retired_one(self):
        # GHSA-x5m2-4555-q4cr retire step: the bootstrap writes the
        # protected-definition check and no longer the in-tree job's context.
        ruleset = bootstrap.main_ruleset_body(
            [{"actor_type": "Integration", "actor_id": APP_ID, "bypass_mode": "always"}]
        )
        rule = next(
            rule for rule in ruleset["rules"] if rule["type"] == "required_status_checks"
        )
        contexts = [
            check["context"] for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertIn("trusted-supply-chain-policy", contexts)
        self.assertNotIn("security-supply-chain-policy", contexts)
        self.assertEqual(len(contexts), len(set(contexts)))
        # Every context is bound to the GitHub Actions app, as the manual
        # ruleset method does, so a status from another source cannot satisfy it.
        sources = {
            check.get("integration_id") for check in rule["parameters"]["required_status_checks"]
        }
        self.assertEqual(sources, {15368})
        self.assertEqual(bootstrap.GITHUB_ACTIONS_APP_ID, 15368)

    def test_an_unbound_context_is_planned_as_a_change(self):
        responses = configured_responses()
        ruleset = responses[f"repos/{REPO}/rulesets/7"]
        for rule in ruleset["rules"]:
            if rule["type"] == "required_status_checks":
                for check in rule["parameters"]["required_status_checks"]:
                    check.pop("integration_id", None)
        plan = bootstrap.build_plan(FakeApi(responses), namespace())
        detail = "\n".join(
            line
            for step in plan.steps
            if step.target == "main ruleset"
            for line in step.details
        )
        self.assertIn("trusted-supply-chain-policy (any source)", detail)
        self.assertIn("trusted-supply-chain-policy (app 15368)", detail)


class RulesetListingTests(unittest.TestCase):
    """A ruleset listing that cannot be read never plans a CREATE (#665).

    `None` from `find_ruleset` means "absent" and plans a POST, so every
    unreadable shape must raise instead, using the auditor's page rule.
    """

    LISTING = f"repos/{REPO}/rulesets?per_page=100"

    def _desired(self) -> dict:
        return bootstrap.main_ruleset_body(
            [{"actor_type": "Integration", "actor_id": APP_ID, "bypass_mode": "always"}]
        )

    def _refused(self, responses: dict, reason: str) -> None:
        api = FakeApi(responses)
        with self.assertRaises(bootstrap.ApiError) as raised:
            bootstrap.find_ruleset(api, REPO, self._desired())
        self.assertIn("ruleset 'main'", raised.exception.message)
        self.assertIn(reason, raised.exception.message)
        self.assertEqual(api.writes, [])

    def test_a_listing_that_is_not_an_array_raises(self):
        for listing in (None, {"id": 7}, "rulesets"):
            with self.subTest(listing=listing):
                self._refused({self.LISTING: listing}, "was not an array")

    def test_a_page_that_is_not_an_array_raises(self):
        for page in ({"id": 7}, None, 7):
            with self.subTest(page=page):
                self._refused({self.LISTING: [[], page]}, "page was not an array")

    def test_a_summary_without_an_id_raises(self):
        for summary in ({"name": "main"}, {"id": None}, "7"):
            with self.subTest(summary=summary):
                self._refused({self.LISTING: [[summary]]}, "has no id")

    def test_a_detail_that_is_not_an_object_raises(self):
        for detail in (None, [], "main"):
            with self.subTest(detail=detail):
                self._refused(
                    {self.LISTING: [[{"id": 7}]], f"repos/{REPO}/rulesets/7": detail},
                    "ruleset 7 detail was not an object",
                )

    def test_an_unreadable_listing_stops_the_whole_run(self):
        responses = configured_responses()
        responses[self.LISTING] = [{"id": 7}, {"id": 8}]
        api = FakeApi(responses, dry_run=False)
        stderr = io.StringIO()
        with patch.object(bootstrap, "GitHubApi", return_value=api), patch.dict(
            "os.environ", {"GH_TOKEN": "synthetic"}
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            status = bootstrap.main(
                [
                    "--repo",
                    REPO,
                    "--apply",
                    "--state-writer-app-id",
                    str(APP_ID),
                    "--release-tag-bypass",
                    "app:1234",
                    "--config",
                    "/nonexistent/config.yaml",
                ]
            )
        self.assertEqual(status, 1)
        self.assertIn("bootstrap failed closed", stderr.getvalue())
        self.assertIn("ruleset 'main'", stderr.getvalue())
        self.assertEqual(api.writes, [])

    def test_well_formed_one_and_two_page_listings_still_find_the_ruleset(self):
        desired = self._desired()
        responses = configured_responses()
        for listing in ([[{"id": 7}, {"id": 8}]], [[{"id": 8}], [{"id": 7}]]):
            with self.subTest(listing=listing):
                responses[self.LISTING] = listing
                found = bootstrap.find_ruleset(FakeApi(responses), REPO, desired)
                self.assertIsNotNone(found)
                self.assertEqual(found["id"], 7)
        # An empty listing is the one answer that means "absent".
        responses[self.LISTING] = [[]]
        self.assertIsNone(bootstrap.find_ruleset(FakeApi(responses), REPO, desired))


class BranchPolicyListingTests(unittest.TestCase):
    """The monitor's branch-policy listing fails closed like the ruleset one.

    Read as empty, an unreadable listing would plan a second `main` policy and
    leave the unknown ones in place.
    """

    POLICIES = (
        "repos/acme/repo/environments/staging-monitor/deployment-branch-policies"
        "?per_page=100"
    )

    def _plan(self, listing):
        responses = configured_responses(environments=("staging", "staging-monitor"))
        responses["repos/acme/repo/environments/staging-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        }
        responses[self.POLICIES] = listing
        api = FakeApi(responses)
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\nenvironments:\n  staging:\n    monitoring:\n"
                "      unattended: true\n",
                encoding="utf-8",
            )
            return bootstrap.build_plan(
                api, namespace(config=str(config), reviewer=["octocat"])
            )

    def test_an_unreadable_listing_raises(self):
        for listing, reason in (
            (None, "was not an array"),
            ({"branch_policies": []}, "was not an array"),
            ([[{"id": 17, "name": "main"}]], "no branch_policies array"),
            ([{"total_count": 1}], "no branch_policies array"),
            ([{"branch_policies": {"id": 17}}], "no branch_policies array"),
            ([{"branch_policies": [{"name": "main"}]}], "has no id"),
            ([{"branch_policies": ["main"]}], "has no id"),
        ):
            with self.subTest(listing=listing):
                with self.assertRaises(bootstrap.ApiError) as raised:
                    self._plan(listing)
                self.assertIn("environment 'staging-monitor'", raised.exception.message)
                self.assertIn(reason, raised.exception.message)

    def test_a_two_page_listing_with_a_stray_policy_is_replaced(self):
        plan = self._plan(
            [
                {"branch_policies": [{"id": 17, "name": "main", "type": "branch"}]},
                {"branch_policies": [{"id": 18, "name": "release/*", "type": "branch"}]},
            ]
        )
        step = next(
            item for item in plan.steps if item.target == "environment staging-monitor"
        )
        self.assertEqual(step.action, bootstrap.UPDATE)
        policy_path = (
            "repos/acme/repo/environments/staging-monitor/deployment-branch-policies"
        )
        self.assertEqual(
            [write[:2] for write in step.writes[1:]],
            [
                ("DELETE", f"{policy_path}/17"),
                ("DELETE", f"{policy_path}/18"),
                ("POST", policy_path),
            ],
        )


if __name__ == "__main__":
    unittest.main()
