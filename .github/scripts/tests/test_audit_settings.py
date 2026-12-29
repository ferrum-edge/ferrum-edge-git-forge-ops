import importlib.util
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "audit_settings.py"
SPEC = importlib.util.spec_from_file_location("audit_settings", SCRIPT)
assert SPEC and SPEC.loader
audit_settings = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit_settings
SPEC.loader.exec_module(audit_settings)

REQUIRED_CHECKS = {
    "rust-ci-check",
    "security-cargo-audit",
    "trusted-supply-chain-policy",
    "state-guard-reject-state-edits",
    "gitforgeops-required-static-validation",
}


def secure_responses():
    return {
        "repos/acme/repo/actions/permissions/workflow": {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        "repos/acme/repo/actions/permissions": {
            "allowed_actions": "selected",
            "sha_pinning_required": True,
        },
        "repos/acme/repo/actions/permissions/selected-actions": {
            "github_owned_allowed": True,
            "verified_allowed": False,
            "patterns_allowed": sorted(audit_settings.ALLOWED_ACTION_PATTERNS),
        },
        "repos/acme/repo/rulesets?per_page=100": [[{"id": 7}, {"id": 8}, {"id": 9}]],
        # The organization ruleset behind the `workflows` rule (#470). The
        # repository listing includes it; its bypass mirrors ruleset 7's.
        "repos/acme/repo/rulesets/9": {
            "id": 9,
            "name": "trusted required workflows",
            "source_type": "Organization",
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "bypass_actors": [
                {"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"}
            ],
            "rules": [{"type": "workflows", "parameters": {"workflows": []}}],
        },
        "repos/acme/repo/rulesets/7": {
            "id": 7,
            "name": "protect main",
            "source_type": "Repository",
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "bypass_actors": [
                {"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"}
            ],
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {
                    "type": "pull_request",
                    "parameters": {
                        "required_approving_review_count": 0,
                        "require_code_owner_review": False,
                        "required_review_thread_resolution": True,
                        "dismiss_stale_reviews_on_push": True,
                    },
                },
                {
                    "type": "commit_message_pattern",
                    "parameters": {
                        "name": "no skip-ci on main",
                        "operator": "contains",
                        "pattern": "[skip ci]",
                        "negate": True,
                    },
                },
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": False,
                        "required_status_checks": [
                            {
                                "context": context,
                                "integration_id": audit_settings.GITHUB_ACTIONS_APP_ID,
                            }
                            for context in sorted(REQUIRED_CHECKS)
                        ]
                    },
                },
            ],
        },
        "repos/acme/repo/rulesets/8": {
            "id": 8,
            "name": "protect releases",
            "source_type": "Repository",
            "target": "tag",
            "enforcement": "active",
            "conditions": {
                "ref_name": {"include": ["refs/tags/v*"], "exclude": []}
            },
            "bypass_actors": [
                {"actor_type": "Team", "actor_id": 42, "bypass_mode": "always"}
            ],
            "rules": [
                {"type": "creation"},
                {"type": "update"},
                {"type": "deletion"},
            ],
        },
        "repos/acme/repo": {"id": 1234, "owner": {"type": "Organization"}},
        # Effective rules for `main`, organization rulesets included (#470).
        "repos/acme/repo/rules/branches/main?per_page=100": [
            [
                {
                    "type": "workflows",
                    "ruleset_source_type": "Organization",
                    "ruleset_id": 9,
                    "parameters": {
                        "do_not_enforce_on_create": False,
                        "workflows": [
                            {
                                "repository_id": 1234,
                                "path": path,
                                "ref": "refs/heads/main",
                            }
                            for path in audit_settings.REQUIRED_RULESET_WORKFLOWS
                        ],
                    },
                }
            ]
        ],
        "repos/acme/repo/environments?per_page=100": [
            {
                "total_count": 2,
                "environments": [
                    {"name": "production"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                ],
            }
        ],
        "repos/acme/repo/environments/production": {
            "protection_rules": [
                {
                    "type": "required_reviewers",
                    "prevent_self_review": True,
                    "reviewers": [{"type": "User", "reviewer": {"login": "maintainer"}}],
                }
            ],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        },
        "repos/acme/repo/environments/production"
        "/deployment-branch-policies?per_page=100": [
            {"branch_policies": [{"id": 11, "name": "main", "type": "branch"}]}
        ],
        # Fences the administration-read audit token to the protected branch.
        # No reviewer: it deploys nothing, and one would stall every scheduled
        # run in "waiting for approval".
        f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}": {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        },
        f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
        "/deployment-branch-policies?per_page=100": [
            {"branch_policies": [{"id": 12, "name": "main", "type": "branch"}]}
        ],
        # Reviewer-free, so it may hold the audit token and nothing else.
        f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
        "/secrets?per_page=100": [
            {"total_count": 1, "secrets": [{"name": "SETTINGS_AUDIT_TOKEN"}]}
        ],
    }


class SettingsAuditTests(unittest.TestCase):
    def test_secure_baseline_passes(self):
        responses = secure_responses()
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        self.assertEqual(audit.violations, [])

    def test_insecure_actions_and_human_bypass_fail(self):
        responses = secure_responses()
        responses["repos/acme/repo/actions/permissions/workflow"] = {
            "default_workflow_permissions": "write",
            "can_approve_pull_request_reviews": True,
        }
        responses["repos/acme/repo/actions/permissions"] = {
            "allowed_actions": "all",
            "sha_pinning_required": False,
        }
        responses["repos/acme/repo/rulesets/7"]["bypass_actors"] = [
            {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
        ]
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("default GITHUB_TOKEN", rendered)
        self.assertIn("approve pull requests", rendered)
        self.assertIn("allowed Actions policy", rendered)
        self.assertIn("full-SHA pinning", rendered)
        self.assertIn("configured state-writer App", rendered)

    def test_reintroduced_approval_requirements_are_reported_as_drift(self):
        for field, value, diagnostic in (
            ("required_approving_review_count", 1, "approval submissions"),
            ("require_code_owner_review", True, "Code Owner approval"),
            ("require_last_push_approval", True, "require_last_push_approval"),
            (
                "require_extra_approval_for_unattributed_changes",
                True,
                "require_extra_approval_for_unattributed_changes",
            ),
        ):
            with self.subTest(field=field):
                responses = secure_responses()
                rules = responses["repos/acme/repo/rulesets/7"]["rules"]
                next(rule for rule in rules if rule["type"] == "pull_request")[
                    "parameters"
                ][field] = value
                with patch.object(
                    audit_settings,
                    "gh_json",
                    side_effect=lambda path, paginate=False: responses[path],
                ):
                    audit = audit_settings.run(
                        "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                    )
                self.assertTrue(
                    any(diagnostic in item for item in audit.violations),
                    audit.violations,
                )

    def test_any_additional_main_bypass_mode_fails(self):
        responses = secure_responses()
        responses["repos/acme/repo/rulesets/7"]["bypass_actors"].append(
            {"actor_type": "Team", "actor_id": 42, "bypass_mode": "pull_request"}
        )
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        self.assertTrue(
            any("exactly one bypass actor in any mode" in item for item in audit.violations),
            audit.violations,
        )

    def test_broad_or_excluded_ruleset_targets_fail_closed(self):
        for target, include, exclude in (
            ("branch", ["~DEFAULT_BRANCH", "refs/heads/feature/*"], []),
            ("branch", ["~DEFAULT_BRANCH"], ["refs/heads/ma*"]),
            ("tag", ["refs/tags/v*", "refs/tags/release-*"], []),
            ("tag", ["refs/tags/v*"], ["refs/tags/v1.*"]),
        ):
            with self.subTest(target=target, include=include, exclude=exclude):
                responses = secure_responses()
                ruleset_id = "7" if target == "branch" else "8"
                responses[f"repos/acme/repo/rulesets/{ruleset_id}"]["conditions"][
                    "ref_name"
                ] = {"include": include, "exclude": exclude}
                with patch.object(
                    audit_settings,
                    "gh_json",
                    side_effect=lambda path, paginate=False: responses[path],
                ):
                    audit = audit_settings.run(
                        "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                    )
                self.assertTrue(
                    any("expected exactly one active ruleset" in item for item in audit.violations),
                    audit.violations,
                )

    def test_missing_environment_controls_fail(self):
        responses = secure_responses()
        responses["repos/acme/repo/environments/production"] = {
            "protection_rules": [],
            "deployment_branch_policy": None,
        }
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("require at least one reviewer", rendered)
        self.assertIn("prevent self-review", rendered)
        self.assertIn("restrict deployments", rendered)

    def test_custom_environment_policy_must_name_only_default_branch(self):
        for policy_names in (["main", "feature/*"], ["feature/*"]):
            with self.subTest(policy_names=policy_names):
                responses = secure_responses()
                responses["repos/acme/repo/environments/production"][
                    "deployment_branch_policy"
                ] = {
                    "protected_branches": False,
                    "custom_branch_policies": True,
                }
                responses[
                    "repos/acme/repo/environments/production/deployment-branch-policies?per_page=100"
                ] = [
                    {
                        "branch_policies": [
                            {"name": name} for name in policy_names
                        ]
                    }
                ]
                with patch.object(
                    audit_settings,
                    "gh_json",
                    side_effect=lambda path, paginate=False: responses[path],
                ):
                    audit = audit_settings.run(
                        "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                    )
                self.assertTrue(
                    any("restrict deployments" in item for item in audit.violations),
                    audit.violations,
                )

        responses = secure_responses()
        responses["repos/acme/repo/environments/production"][
            "deployment_branch_policy"
        ] = {"protected_branches": False, "custom_branch_policies": True}
        responses[
            "repos/acme/repo/environments/production/deployment-branch-policies?per_page=100"
        ] = [{"branch_policies": [{"name": "main"}]}]
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        self.assertEqual(audit.violations, [])

    def test_the_protected_branches_option_is_reported_on_every_environment(self):
        # GitHub counts branch protection rules for this option, not rulesets,
        # and the baseline protects the default branch with a ruleset.
        for name in ("production", audit_settings.SETTINGS_AUDIT_ENVIRONMENT):
            with self.subTest(name=name):
                responses = secure_responses()
                responses[f"repos/acme/repo/environments/{name}"][
                    "deployment_branch_policy"
                ] = {"protected_branches": True, "custom_branch_policies": False}
                with patch.object(
                    audit_settings,
                    "gh_json",
                    side_effect=lambda path, paginate=False: responses[path],
                ):
                    audit = audit_settings.run(
                        "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                    )
                self.assertEqual(len(audit.violations), 1, audit.violations)
                self.assertIn(
                    f"environment {name!r} must restrict deployments to exact 'main'",
                    audit.violations[0],
                )
                self.assertIn("does not count rulesets", audit.violations[0])
                self.assertIn("bootstrap_repo_settings.py --apply", audit.violations[0])
                self.assertNotIn(
                    f"environment {name}: reviewer + branch policy present",
                    audit.evidence,
                )

    def test_a_tag_policy_named_like_the_default_branch_fails(self):
        responses = secure_responses()
        responses[
            "repos/acme/repo/environments/production/deployment-branch-policies?per_page=100"
        ] = [{"branch_policies": [{"id": 11, "name": "main", "type": "tag"}]}]
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        self.assertTrue(
            any("restrict deployments" in item for item in audit.violations),
            audit.violations,
        )

    def test_wrong_state_app_and_missing_tag_rule_fail(self):
        responses = secure_responses()
        responses["repos/acme/repo/rulesets/7"]["bypass_actors"][0]["actor_id"] = 100
        responses["repos/acme/repo/rulesets/8"]["rules"] = [
            {"type": "creation"},
            {"type": "deletion"},
        ]
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("configured state-writer App", rendered)
        self.assertIn("missing required rule: update", rendered)

    def test_up_to_date_branch_requirement_is_accepted_either_way(self):
        for strict in (True, False):
            responses = secure_responses()
            next(
                rule
                for rule in responses["repos/acme/repo/rulesets/7"]["rules"]
                if rule["type"] == "required_status_checks"
            )["parameters"]["strict_required_status_checks_policy"] = strict
            with patch.object(
                audit_settings,
                "gh_json",
                side_effect=lambda path, paginate=False: responses[path],
            ):
                audit = audit_settings.run(
                    "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                )
            self.assertEqual(audit.violations, [], (strict, audit.violations))

    def test_stale_reviews_and_broad_tag_bypass_fail(self):
        responses = secure_responses()
        main_rules = responses["repos/acme/repo/rulesets/7"]["rules"]
        next(
            rule for rule in main_rules if rule["type"] == "pull_request"
        )["parameters"]["dismiss_stale_reviews_on_push"] = False
        responses["repos/acme/repo/rulesets/8"]["bypass_actors"] = [
            {
                "actor_type": "RepositoryRole",
                "actor_id": 5,
                "bypass_mode": "always",
            }
        ]
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("dismiss stale approvals", rendered)
        self.assertIn("broad repository roles", rendered)

    def test_tag_ruleset_without_a_bypass_actor_fails(self):
        # `creation` with an empty bypass list means nobody can push a `v*`
        # tag, so release.yml's tag trigger can never fire. The doc
        # (docs/github-launch-controls.md section 2) states the same rule; keep
        # the two aligned.
        responses = secure_responses()
        responses["repos/acme/repo/rulesets/8"]["bypass_actors"] = []
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("at least one bypass actor", rendered)
        # An empty list is vacuously "narrow", so only the new rule fires.
        self.assertNotIn("broad repository roles", rendered)

    def test_broad_verified_action_policy_and_extra_pattern_fail(self):
        responses = secure_responses()
        selected = responses[
            "repos/acme/repo/actions/permissions/selected-actions"
        ]
        selected["verified_allowed"] = True
        selected["patterns_allowed"].append("unreviewed/*")
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        rendered = "\n".join(audit.violations)
        self.assertIn("verified Marketplace", rendered)
        self.assertIn("exactly match", rendered)


class AuditTokenEnvironmentTests(unittest.TestCase):
    """`settings-audit` fences a read-only token; it is not a deployment target."""

    def run_audit(self, responses):
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            return audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )

    def test_a_reviewerless_audit_environment_passes(self):
        audit = self.run_audit(secure_responses())
        self.assertEqual(audit.violations, [])
        rendered = "\n".join(audit.evidence)
        self.assertIn("reviewer rules waived", rendered)

    def test_a_missing_audit_environment_fails(self):
        responses = secure_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {"total_count": 1, "environments": [{"name": "production"}]}
        ]
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                audit_settings.SETTINGS_AUDIT_ENVIRONMENT in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_the_audit_environment_still_needs_a_branch_policy(self):
        # The branch restriction is the entire reason the token moved here:
        # without it a dispatch from any ref would receive it again.
        responses = secure_responses()
        responses[
            f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
        ] = {"protection_rules": [], "deployment_branch_policy": None}
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "restrict deployments" in item
                and audit_settings.SETTINGS_AUDIT_ENVIRONMENT in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_the_audit_environment_alone_is_not_a_deployment_environment(self):
        responses = secure_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 1,
                "environments": [
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT}
                ],
            }
        ]
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "at least one protected environment" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_the_audit_environment_may_hold_only_the_audit_token(self):
        # It has no reviewer, so a gateway, broker or state secret placed there
        # would reach every default-branch job that binds it unreviewed.
        key = (
            f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
            "/secrets?per_page=100"
        )
        for secret in (
            "FERRUM_ADMIN_JWT_SECRET",
            "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
            "FERRUM_CREDS_BUNDLE",
            "DOCKERHUB_TOKEN",
        ):
            with self.subTest(secret=secret):
                responses = secure_responses()
                responses[key] = [
                    {
                        "total_count": 2,
                        "secrets": [{"name": "SETTINGS_AUDIT_TOKEN"}, {"name": secret}],
                    }
                ]
                audit = self.run_audit(responses)
                self.assertTrue(
                    any(
                        "must hold only SETTINGS_AUDIT_TOKEN" in item and secret in item
                        for item in audit.violations
                    ),
                    audit.violations,
                )
        audit = self.run_audit(secure_responses())
        self.assertIn(
            f"environment {audit_settings.SETTINGS_AUDIT_ENVIRONMENT}: holds only "
            "SETTINGS_AUDIT_TOKEN",
            audit.evidence,
        )

    def test_the_audit_environment_name_matches_case_insensitively(self):
        # GitHub treats `Settings-Audit` and `settings-audit` as one
        # environment, so the waiver and its secret fence follow the name in
        # any case, and a recased name still counts as the audit environment.
        responses = secure_responses()
        old = f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
        for key in [key for key in responses if key.startswith(old)]:
            responses["repos/acme/repo/environments/Settings-Audit" + key[len(old):]] = (
                responses.pop(key)
            )
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 2,
                "environments": [{"name": "production"}, {"name": "Settings-Audit"}],
            }
        ]
        audit = self.run_audit(responses)
        self.assertEqual(audit.violations, [])
        self.assertIn("environment Settings-Audit: holds only SETTINGS_AUDIT_TOKEN", audit.evidence)
        self.assertTrue(audit_settings.is_settings_audit_environment_name(" SETTINGS-AUDIT "))
        self.assertFalse(audit_settings.is_settings_audit_environment_name("settings-audit-2"))

    def test_the_workflow_binds_the_environment_it_audits(self):
        workflow = (
            Path(__file__).parents[2] / "workflows" / "settings-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            f"    environment: {audit_settings.SETTINGS_AUDIT_ENVIRONMENT}\n", workflow
        )


def release_responses():
    """Release publishing enabled, Docker Hub credentials fenced correctly."""
    responses = secure_responses()
    responses["repos/acme/repo/environments?per_page=100"] = [
        {
            "total_count": 3,
            "environments": [
                {"name": "production"},
                {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                {"name": audit_settings.RELEASE_ENVIRONMENT},
            ],
        }
    ]
    responses[f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"] = {
        "protection_rules": [],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    responses[
        f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
        "/deployment-branch-policies?per_page=100"
    ] = [
        {
            "branch_policies": [
                {"id": 21, "name": "main", "type": "branch"},
                {"id": 22, "name": "v*", "type": "tag"},
            ]
        }
    ]
    responses[
        f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
        "/secrets?per_page=100"
    ] = [
        {
            "total_count": 2,
            "secrets": [{"name": "DOCKERHUB_USERNAME"}, {"name": "DOCKERHUB_TOKEN"}],
        }
    ]
    responses["repos/acme/repo/actions/secrets?per_page=100"] = [
        {"total_count": 1, "secrets": [{"name": "UNRELATED_SECRET"}]}
    ]
    responses["repos/acme/repo/actions/organization-secrets?per_page=100"] = [
        {"total_count": 0, "secrets": []}
    ]
    return responses


def renamed_release_responses(name):
    """The same fenced setup with the environment spelled `name`."""
    responses = release_responses()
    old = f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
    for key in [key for key in responses if key.startswith(old)]:
        responses[f"repos/acme/repo/environments/{name}" + key[len(old):]] = responses.pop(key)
    listing = responses["repos/acme/repo/environments?per_page=100"][0]["environments"]
    for item in listing:
        if item["name"] == audit_settings.RELEASE_ENVIRONMENT:
            item["name"] = name
    return responses


class ReleaseEnvironmentTests(unittest.TestCase):
    """Docker Hub push credentials are fenced to `main` and `v*` by `release`."""

    def run_audit(self, responses, *, release_publishing=True, template_repo=False):
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            return audit_settings.run(
                "acme/repo",
                "main",
                REQUIRED_CHECKS,
                None if template_repo else 99,
                "refs/tags/v*",
                template_repo,
                release_publishing=release_publishing,
            )

    def assert_violation(self, audit, *fragments):
        self.assertTrue(
            any(all(fragment in item for fragment in fragments) for item in audit.violations),
            audit.violations,
        )

    def test_a_correctly_fenced_release_environment_passes(self):
        audit = self.run_audit(release_responses())
        self.assertEqual(audit.violations, [])
        rendered = "\n".join(audit.evidence)
        self.assertIn("registry publication credentials", rendered)
        self.assertIn("no DOCKERHUB_* or CARGO_REGISTRY_TOKEN repository secret", rendered)
        self.assertIn("no DOCKERHUB_* or CARGO_REGISTRY_TOKEN organization secret", rendered)

    def test_repository_scoped_registry_credentials_fail(self):
        # A repository secret is released to the workflow file any pushed
        # branch carries, so a branch-defined job could read the push token.
        responses = release_responses()
        responses["repos/acme/repo/actions/secrets?per_page=100"] = [
            {
                "total_count": 2,
                "secrets": [{"name": "DOCKERHUB_USERNAME"}, {"name": "DOCKERHUB_TOKEN"}],
            }
        ]
        audit = self.run_audit(responses)
        self.assert_violation(
            audit, "DOCKERHUB_TOKEN, DOCKERHUB_USERNAME", "are repository secrets"
        )

    def test_organization_scoped_registry_credentials_fail(self):
        responses = release_responses()
        responses["repos/acme/repo/actions/organization-secrets?per_page=100"] = [
            {"total_count": 1, "secrets": [{"name": "DOCKERHUB_TOKEN"}]}
        ]
        audit = self.run_audit(responses)
        self.assert_violation(audit, "DOCKERHUB_TOKEN", "are organization secrets")

    def test_crates_io_token_is_fenced_like_registry_credentials(self):
        # The crates.io publish token can push an irreversible crate version,
        # so it gets the same fence as the Docker Hub push credentials.
        for scope, path in (
            ("repository", "repos/acme/repo/actions/secrets?per_page=100"),
            ("organization", "repos/acme/repo/actions/organization-secrets?per_page=100"),
        ):
            with self.subTest(scope=scope):
                responses = release_responses()
                responses[path] = [
                    {"total_count": 1, "secrets": [{"name": "CARGO_REGISTRY_TOKEN"}]}
                ]
                audit = self.run_audit(responses)
                self.assert_violation(audit, "CARGO_REGISTRY_TOKEN", f"are {scope} secrets")

    def test_the_release_environment_may_hold_the_crates_io_token(self):
        responses = release_responses()
        responses[
            f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
            "/secrets?per_page=100"
        ] = [
            {
                "total_count": 2,
                "secrets": [{"name": "DOCKERHUB_TOKEN"}, {"name": "CARGO_REGISTRY_TOKEN"}],
            }
        ]
        audit = self.run_audit(responses)
        self.assertEqual(audit.violations, [])
        self.assertTrue(audit_settings.is_registry_secret("cargo_registry_token"))
        self.assertFalse(audit_settings.is_registry_secret("CARGO_REGISTRY_TOKEN_OLD"))

    def test_the_upstream_release_environment_must_hold_the_crates_io_token(self):
        path = (
            f"repos/{audit_settings.UPSTREAM_REPOSITORY}/environments/"
            f"{audit_settings.RELEASE_ENVIRONMENT}/secrets?per_page=100"
        )
        for names, ok in (
            (["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "CARGO_REGISTRY_TOKEN"], True),
            (["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"], False),
        ):
            with self.subTest(names=names):
                audit = audit_settings.Audit()
                with patch.object(
                    audit_settings,
                    "listed_secret_names",
                    side_effect=lambda listing, scope, names=names: (
                        set(names) if listing == path else self.fail(listing)
                    ),
                ):
                    audit_settings.audit_release_secrets(
                        audit, audit_settings.UPSTREAM_REPOSITORY, audit_settings.RELEASE_ENVIRONMENT
                    )
                if ok:
                    self.assertEqual(audit.violations, [])
                else:
                    self.assert_violation(audit, "lacks CARGO_REGISTRY_TOKEN", "gh secret set")
        # A template copy never publishes the crate, so it needs no token.
        audit = audit_settings.Audit()
        with patch.object(
            audit_settings, "listed_secret_names", return_value={"DOCKERHUB_TOKEN"}
        ):
            audit_settings.audit_release_secrets(
                audit, "acme/repo", audit_settings.RELEASE_ENVIRONMENT
            )
        self.assertEqual(audit.violations, [])

    def test_a_user_owned_repository_lists_no_organization_secrets(self):
        responses = release_responses()
        responses["repos/acme/repo"]["owner"] = {"type": "User"}
        del responses["repos/acme/repo/actions/organization-secrets?per_page=100"]
        # The deleted listing would raise KeyError if it were requested.
        audit = self.run_audit(responses)
        self.assertFalse(
            any("organization secrets" in item for item in audit.violations),
            audit.violations,
        )
        self.assertIn(
            "no DOCKERHUB_* or CARGO_REGISTRY_TOKEN repository secret",
            "\n".join(audit.evidence),
        )

    def test_an_unreadable_secret_listing_fails_closed(self):
        responses = release_responses()
        responses["repos/acme/repo/actions/secrets?per_page=100"] = {"message": "x"}
        with self.assertRaisesRegex(RuntimeError, "repository secret listing"):
            self.run_audit(responses)

    def test_a_missing_release_environment_fails(self):
        responses = release_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 2,
                "environments": [
                    {"name": "production"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                ],
            }
        ]
        audit = self.run_audit(responses)
        self.assert_violation(audit, "must define the 'release' environment")

    def test_an_unrestricted_release_environment_fails(self):
        # An auto-created environment (a workflow named it before anyone
        # configured it) has no deployment policy at all.
        responses = release_responses()
        responses[
            f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
        ]["deployment_branch_policy"] = None
        audit = self.run_audit(responses)
        self.assert_violation(
            audit, "'release' must restrict deployments to exactly branch 'main' and tag 'v*'"
        )

    def test_protected_branches_alone_do_not_fence_the_release_environment(self):
        responses = release_responses()
        responses[
            f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
        ]["deployment_branch_policy"] = {
            "protected_branches": True,
            "custom_branch_policies": False,
        }
        audit = self.run_audit(responses)
        self.assert_violation(audit, "'release' must restrict deployments")

    def test_a_wider_or_mistyped_release_policy_fails(self):
        key = (
            f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
            "/deployment-branch-policies?per_page=100"
        )
        for policies in (
            [{"name": "*", "type": "branch"}, {"name": "v*", "type": "tag"}],
            [{"name": "main", "type": "branch"}, {"name": "*", "type": "tag"}],
            [{"name": "main", "type": "branch"}, {"name": "v*", "type": "branch"}],
            [
                {"name": "main", "type": "branch"},
                {"name": "v*", "type": "tag"},
                {"name": "release/*", "type": "branch"},
            ],
            [{"name": "main", "type": "branch"}],
        ):
            with self.subTest(policies=policies):
                responses = release_responses()
                responses[key] = [{"branch_policies": policies}]
                audit = self.run_audit(responses)
                self.assert_violation(audit, "'release' must restrict deployments")

    def test_the_release_environment_is_not_a_deployment_environment(self):
        responses = release_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 2,
                "environments": [
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                    {"name": audit_settings.RELEASE_ENVIRONMENT},
                ],
            }
        ]
        audit = self.run_audit(responses)
        self.assert_violation(audit, "at least one protected environment")

    def test_template_mode_still_fences_registry_credentials(self):
        responses = release_responses()
        for ruleset in ("7", "9"):
            responses[f"repos/acme/repo/rulesets/{ruleset}"]["bypass_actors"] = [
                {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "pull_request"}
            ]
        responses["repos/acme/repo/actions/secrets?per_page=100"] = [
            {"total_count": 1, "secrets": [{"name": "DOCKERHUB_TOKEN"}]}
        ]
        audit = self.run_audit(responses, template_repo=True)
        self.assert_violation(audit, "DOCKERHUB_TOKEN", "are repository secrets")

    def test_the_release_environment_may_hold_only_registry_credentials(self):
        # It has no reviewer, so a gateway, broker or state secret placed there
        # would reach every default-branch job that binds it unreviewed.
        for secret in (
            "FERRUM_ADMIN_JWT_SECRET",
            "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
            "FERRUM_GH_PROVISIONER_TOKEN",
            "FERRUM_CREDS_BUNDLE",
            "SETTINGS_AUDIT_TOKEN",
            "FERRUM_GATEWAY_URL",
        ):
            with self.subTest(secret=secret):
                responses = release_responses()
                responses[
                    f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
                    "/secrets?per_page=100"
                ] = [
                    {
                        "total_count": 2,
                        "secrets": [{"name": "DOCKERHUB_TOKEN"}, {"name": secret}],
                    }
                ]
                audit = self.run_audit(responses)
                self.assert_violation(
                    audit, "must hold only DOCKERHUB_* or CARGO_REGISTRY_TOKEN secrets", secret
                )

    def test_environment_names_match_case_insensitively(self):
        # GitHub treats `Release` and `release` as one environment.
        audit = self.run_audit(renamed_release_responses("Release"))
        self.assertEqual(audit.violations, [])
        self.assertIn(
            "environment Release: holds only DOCKERHUB_* or CARGO_REGISTRY_TOKEN secrets",
            audit.evidence,
        )
        self.assertTrue(audit_settings.is_release_environment_name(" RELEASE "))
        self.assertFalse(audit_settings.is_release_environment_name("pre-release"))

    def test_release_has_no_monitoring_environment(self):
        for name in ("release-monitor", "RELEASE-MONITOR", "Release-Monitor"):
            with self.subTest(name=name):
                self.assertFalse(
                    audit_settings.is_monitoring_environment(
                        name, {"release", name}, {"release"}
                    )
                )

    def test_settings_audit_has_no_monitoring_environment(self):
        # GHSA-6cw8-hjfw-f9gp: `settings-audit` is a reserved non-deployment
        # environment, so `settings-audit-monitor` (in any case) must never
        # receive the monitoring reviewer waiver.
        for name in (
            "settings-audit-monitor",
            "SETTINGS-AUDIT-MONITOR",
            "Settings-Audit-Monitor",
        ):
            with self.subTest(name=name):
                self.assertFalse(
                    audit_settings.is_monitoring_environment(
                        name,
                        {"settings-audit", name},
                        {"settings-audit"},
                    )
                )

    def test_without_release_publishing_nothing_new_is_required(self):
        # A copy that does not publish needs no release environment and no
        # Secrets: read on its audit token; an environment named `release`
        # there is audited like any other.
        responses = secure_responses()
        audit = self.run_audit(responses, release_publishing=False)
        self.assertEqual(audit.violations, [])
        responses = release_responses()
        audit = self.run_audit(responses, release_publishing=False)
        self.assert_violation(audit, "'release' must require at least one reviewer")

    def test_upstream_or_the_opt_in_enables_release_publishing(self):
        self.assertTrue(
            audit_settings.release_publishing_enabled(
                "Ferrum-Edge/Ferrum-Edge-Git-Forge-Ops", False
            )
        )
        self.assertTrue(audit_settings.release_publishing_enabled("acme/repo", True))
        self.assertFalse(audit_settings.release_publishing_enabled("acme/repo", False))

    def test_a_secret_listing_that_cannot_be_read_in_full_fails_closed(self):
        key = "repos/acme/repo/actions/secrets?per_page=100"
        for pages, message in (
            ([], "unexpected shape"),
            ([{"total_count": 0}], "unexpected shape"),
            ([{"secrets": {"name": "DOCKERHUB_TOKEN"}}], "unexpected shape"),
            ([{"secrets": ["DOCKERHUB_TOKEN"]}], "unexpected shape"),
            ([{"secrets": [{"name": 7}]}], "unexpected shape"),
            ([{"secrets": [{}]}], "unexpected shape"),
            # Without total_count on every page completeness cannot be shown.
            ([{"secrets": [{"name": "A"}]}], "unexpected shape"),
            (
                [
                    {"total_count": 2, "secrets": [{"name": "A"}]},
                    {"secrets": [{"name": "DOCKERHUB_TOKEN"}]},
                ],
                "unexpected shape",
            ),
            ([{"total_count": None, "secrets": []}], "unexpected shape"),
            ([{"total_count": -1, "secrets": []}], "unexpected shape"),
            ([{"total_count": "1", "secrets": [{"name": "A"}]}], "unexpected shape"),
            ([{"total_count": True, "secrets": [{"name": "A"}]}], "unexpected shape"),
            ([{"total_count": 2, "secrets": [{"name": "A"}]}], "incomplete"),
            (
                [
                    {"total_count": 2, "secrets": [{"name": "A"}]},
                    {"total_count": 3, "secrets": [{"name": "B"}]},
                ],
                "incomplete",
            ),
        ):
            with self.subTest(pages=pages):
                responses = release_responses()
                responses[key] = pages
                with self.assertRaisesRegex(RuntimeError, message):
                    self.run_audit(responses)

    def test_overlapping_pages_cannot_make_a_short_listing_look_complete(self):
        # Two pages that repeat a name advertise 2 and return 2 entries, but
        # only one distinct secret: DOCKERHUB_TOKEN could be the one missing.
        key = "repos/acme/repo/actions/secrets?per_page=100"
        for pages in (
            [
                {"total_count": 2, "secrets": [{"name": "A"}]},
                {"total_count": 2, "secrets": [{"name": "A"}]},
            ],
            [{"total_count": 2, "secrets": [{"name": "A"}, {"name": "a"}]}],
        ):
            with self.subTest(pages=pages):
                responses = release_responses()
                responses[key] = pages
                with self.assertRaisesRegex(RuntimeError, "repeats"):
                    self.run_audit(responses)

    def test_a_refused_secret_listing_fails_closed_naming_the_permission(self):
        # Listing the `release` environment's secret names needs
        # Environments: read; repository and organization names need
        # Secrets: read. A token without one is refused (403, or 404 where
        # GitHub hides the resource), and the audit stops, naming it.
        import contextlib
        import io
        import os

        environment_key = (
            f"repos/acme/repo/environments/{audit_settings.RELEASE_ENVIRONMENT}"
            "/secrets?per_page=100"
        )
        for key, permission in (
            (environment_key, "Environments: read"),
            ("repos/acme/repo/actions/secrets?per_page=100", "Secrets: read"),
            ("repos/acme/repo/actions/organization-secrets?per_page=100", "Secrets: read"),
        ):
            for status in ("HTTP 403", "HTTP 404"):
                with self.subTest(key=key, status=status):
                    responses = release_responses()

                    def refused(path, paginate=False, key=key, status=status):
                        if path == key:
                            raise RuntimeError(
                                f"GitHub API request failed for {path}: gh: "
                                f"Resource not accessible by personal access token ({status})"
                            )
                        return responses[path]

                    stdout, stderr = io.StringIO(), io.StringIO()
                    with patch.object(audit_settings, "gh_json", side_effect=refused), patch.object(
                        sys,
                        "argv",
                        [
                            "audit_settings.py",
                            "--repo",
                            "acme/repo",
                            "--branch",
                            "main",
                            "--state-writer-app-id",
                            "99",
                            "--release-publishing",
                        ],
                    ), patch.dict(os.environ, {"GH_TOKEN": "test-token"}), contextlib.redirect_stdout(
                        stdout
                    ), contextlib.redirect_stderr(stderr):
                        status_code = audit_settings.main()
                    self.assertEqual(status_code, 1)
                    message = stderr.getvalue()
                    self.assertIn("settings audit failed closed", message)
                    self.assertIn(status, message)
                    self.assertIn(f"needs {permission} on the audit token", message)
                    self.assertNotIn(audit_settings.AUDIT_SUCCESS_LINE, stdout.getvalue())

    def test_a_missing_token_names_every_permission(self):
        import contextlib
        import io
        import os

        stderr = io.StringIO()
        with patch.object(
            sys, "argv", ["audit_settings.py", "--repo", "acme/repo", "--template-repo"]
        ), patch.dict(os.environ), contextlib.redirect_stderr(stderr):
            os.environ.pop("GH_TOKEN", None)
            self.assertEqual(audit_settings.main(), 1)
        for permission in ("Administration", "Environments", "Actions", "Secrets"):
            self.assertIn(f"{permission}: read", stderr.getvalue())
        # Doctor gives the same advice; its literal continues over lines.
        doctor = Path(__file__).parents[3] / "src/doctor/github.rs"
        self.assertIn(
            audit_settings.AUDIT_TOKEN_PERMISSIONS,
            re.sub(r"\\\n\s*", "", doctor.read_text(encoding="utf-8")),
        )

    def test_a_refused_environment_read_names_the_permission(self):
        # GitHub serves these reads without a permission only on a public
        # repository, and its refusal names only the endpoint.
        environment = f"repos/acme/repo/environments/{audit_settings.SETTINGS_AUDIT_ENVIRONMENT}"
        for key in (
            "repos/acme/repo/environments?per_page=100",
            environment,
            f"{environment}/deployment-branch-policies?per_page=100",
        ):
            with self.subTest(key=key):
                responses = secure_responses()
                self.assertIn(key, responses)

                def refused(path, paginate=False, key=key):
                    if path == key:
                        raise RuntimeError(f"GitHub API request failed for {path}: HTTP 403")
                    return responses[path]

                with patch.object(audit_settings, "gh_json", side_effect=refused):
                    with self.assertRaisesRegex(
                        RuntimeError, r"HTTP 403; .*needs Actions: read on the audit token"
                    ):
                        audit_settings.run(
                            "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
                        )

    def test_metadata_without_an_owner_type_fails_closed(self):
        # Without it the organization-secret listing could be skipped on an
        # organization repository.
        for metadata in (
            {"id": 1234},
            {"id": 1234, "owner": None},
            {"id": 1234, "owner": {}},
            {"id": 1234, "owner": {"type": 7}},
        ):
            with self.subTest(metadata=metadata):
                responses = release_responses()
                responses["repos/acme/repo"] = metadata
                with self.assertRaisesRegex(RuntimeError, "no owner type"):
                    self.run_audit(responses)

    def test_a_complete_multi_page_listing_is_read(self):
        responses = release_responses()
        responses["repos/acme/repo/actions/secrets?per_page=100"] = [
            {"total_count": 2, "secrets": [{"name": "A"}]},
            {"total_count": 2, "secrets": [{"name": "DOCKERHUB_TOKEN"}]},
        ]
        audit = self.run_audit(responses)
        self.assert_violation(audit, "DOCKERHUB_TOKEN", "are repository secrets")

    def test_the_release_workflow_binds_the_environment_it_audits(self):
        workflow = (
            Path(__file__).parents[2] / "workflows" / "release.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(f"    environment: {audit_settings.RELEASE_ENVIRONMENT}\n", workflow)
        self.assertIn(
            f"'{audit_settings.UPSTREAM_REPOSITORY}'", workflow
        )

    def test_the_settings_audit_passes_the_release_opt_in(self):
        workflow = (
            Path(__file__).parents[2] / "workflows" / "settings-audit.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("RELEASE_ENABLED: ${{ vars.GITFORGEOPS_RELEASE_ENABLED }}", workflow)
        self.assertIn("args+=(--release-publishing)", workflow)


def monitoring_responses():
    """`production` opted into unattended monitoring."""
    responses = secure_responses()
    responses["repos/acme/repo/environments?per_page=100"] = [
        {
            "total_count": 3,
            "environments": [
                {"name": "production"},
                {"name": "production-monitor"},
                {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
            ],
        }
    ]
    responses["repos/acme/repo/environments/production-monitor"] = {
        "protection_rules": [],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    responses[
        "repos/acme/repo/environments/production-monitor/deployment-branch-policies?per_page=100"
    ] = [{"branch_policies": [{"id": 17, "name": "main", "type": "branch"}]}]
    responses["repos/acme/repo/environments/production-monitor/secrets?per_page=100"] = [
        {
            "total_count": 2,
            "secrets": [
                {"name": "FERRUM_GATEWAY_URL"},
                {"name": "FERRUM_ADMIN_JWT_VIEWER_SECRET"},
            ],
        }
    ]
    responses[
        "repos/acme/repo/actions/workflows/drift-check.yml/runs?status=success&per_page=1"
    ] = {"workflow_runs": [{"updated_at": "2026-09-21T05:00:00Z"}]}
    return responses


NOW = datetime(2026, 9, 21, 12, 0, tzinfo=timezone.utc)


class MonitoringEnvironmentTests(unittest.TestCase):
    """The narrow reviewer waiver for read-only drift monitoring."""

    def run_audit(
        self,
        responses,
        now=NOW,
        max_age_hours=None,
        unattended_monitoring_bases=None,
    ):
        bases = (
            {"production"}
            if unattended_monitoring_bases is None
            else unattended_monitoring_bases
        )
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            return audit_settings.run(
                "acme/repo",
                "main",
                REQUIRED_CHECKS,
                99,
                "refs/tags/v*",
                False,
                max_age_hours or audit_settings.MONITORING_MAX_AGE_HOURS,
                now,
                unattended_monitoring_bases=bases,
            )

    def test_a_reviewerless_monitoring_environment_passes(self):
        audit = self.run_audit(monitoring_responses())
        self.assertEqual(audit.violations, [])
        rendered = "\n".join(audit.evidence)
        self.assertIn("read-only drift monitoring for 'production'", rendered)
        self.assertIn("holds no deployment/broker/state secret", rendered)

    def test_the_waiver_needs_a_real_deployment_environment_behind_it(self):
        # `anything-monitor` with no `anything` would be a way to mint an
        # unreviewed environment by naming it.
        responses = secure_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 3,
                "environments": [
                    {"name": "production"},
                    {"name": "ghost-monitor"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                ],
            }
        ]
        responses["repos/acme/repo/environments/ghost-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": True,
                "custom_branch_policies": False,
            },
        }
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "'ghost-monitor' must require at least one reviewer" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_monitoring_may_not_hold_deployment_broker_or_state_secrets(self):
        for secret in (
            "FERRUM_ADMIN_JWT_SECRET",
            "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
            "FERRUM_GH_PROVISIONER_TOKEN",
            "SETTINGS_AUDIT_TOKEN",
            "FERRUM_CREDS_BUNDLE",
            "FERRUM_CREDS_BUNDLE_3",
        ):
            with self.subTest(secret=secret):
                responses = monitoring_responses()
                responses[
                    "repos/acme/repo/environments/production-monitor/secrets?per_page=100"
                ] = [
                    {
                        "total_count": 2,
                        "secrets": [
                            {"name": "FERRUM_GATEWAY_URL"},
                            {"name": secret},
                        ],
                    }
                ]
                audit = self.run_audit(responses)
                self.assertTrue(
                    any(
                        "must not hold deployment, credential-broker" in item
                        and secret in item
                        for item in audit.violations
                    ),
                    audit.violations,
                )

    def _with_monitoring_secrets(self, *names):
        responses = monitoring_responses()
        responses[
            "repos/acme/repo/environments/production-monitor/secrets?per_page=100"
        ] = [
            {
                "total_count": len(names),
                "secrets": [{"name": name} for name in names],
            }
        ]
        return responses

    def test_monitoring_may_hold_the_viewer_capped_key(self):
        self.assertNotIn(
            audit_settings.MONITORING_VIEWER_JWT_SECRET,
            audit_settings.MONITORING_FORBIDDEN_SECRETS,
        )
        self.assertFalse(
            audit_settings.MONITORING_VIEWER_JWT_SECRET.startswith(
                audit_settings.MONITORING_FORBIDDEN_SECRET_PREFIXES
            )
        )
        audit = self.run_audit(
            self._with_monitoring_secrets(
                "FERRUM_GATEWAY_URL", "FERRUM_ADMIN_JWT_VIEWER_SECRET"
            )
        )
        self.assertEqual(audit.violations, [])
        self.assertEqual(audit.warnings, [])
        self.assertIn(
            "environment production-monitor: holds the viewer-capped "
            "FERRUM_ADMIN_JWT_VIEWER_SECRET",
            audit.evidence,
        )

    def test_monitoring_requires_the_viewer_key_name(self):
        for names in ((), ("FERRUM_GATEWAY_URL",), ("FERRUM_ADMIN_JWT_SECRET",)):
            with self.subTest(names=names):
                audit = self.run_audit(self._with_monitoring_secrets(*names))
                self.assertTrue(
                    any("must hold FERRUM_ADMIN_JWT_VIEWER_SECRET" in item for item in audit.violations),
                    audit.violations,
                )

    def test_monitoring_holding_both_keys_is_a_violation(self):
        audit = self.run_audit(
            self._with_monitoring_secrets(
                "FERRUM_GATEWAY_URL",
                "FERRUM_ADMIN_JWT_SECRET",
                "FERRUM_ADMIN_JWT_VIEWER_SECRET",
            )
        )
        self.assertTrue(
            any("must not hold" in item and "FERRUM_ADMIN_JWT_SECRET" in item for item in audit.violations),
            audit.violations,
        )
        self.assertEqual(audit.warnings, [])

    def test_monitoring_still_needs_its_branch_policy(self):
        responses = monitoring_responses()
        responses["repos/acme/repo/environments/production-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": None,
        }
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "restrict deployments" in item and "production-monitor" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_monitoring_rejects_generic_protected_branches(self):
        responses = monitoring_responses()
        responses["repos/acme/repo/environments/production-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": True,
                "custom_branch_policies": False,
            },
        }
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "production-monitor" in item and "exact 'main'" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_a_monitoring_environment_is_not_a_deployment_environment(self):
        # An orphaned `*-monitor` is neither waived nor counted: it loses the
        # reviewer waiver (its base does not exist) and it cannot stand in for
        # the protected deployment environment the baseline requires.
        self.assertFalse(
            audit_settings.is_monitoring_environment(
                "production-monitor",
                {"production-monitor", "settings-audit"},
                {"production"},
            )
        )
        self.assertTrue(
            audit_settings.is_monitoring_environment(
                "production-monitor",
                {"production", "production-monitor"},
                {"production"},
            )
        )
        # ASCII case-folded comparison recognizes mixed/upper-case spellings
        # when the base environment exists and opted in.
        self.assertTrue(
            audit_settings.is_monitoring_environment(
                "production-MONITOR",
                {"Production", "production-MONITOR"},
                {"production"},
            )
        )
        # Nested `-monitor-monitor` suffixes are always refused.
        self.assertFalse(
            audit_settings.is_monitoring_environment(
                "production-monitor-monitor",
                {"production", "production-monitor", "production-monitor-monitor"},
                {"production", "production-monitor"},
            )
        )
        # An unopted companion must NOT receive the reviewer waiver.
        self.assertFalse(
            audit_settings.is_monitoring_environment(
                "production-monitor",
                {"production", "production-monitor"},
                set(),
            )
        )
        responses = secure_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 2,
                "environments": [
                    {"name": "production-monitor"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                ],
            }
        ]
        responses["repos/acme/repo/environments/production-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": True,
                "custom_branch_policies": False,
            },
        }
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "'production-monitor' must require at least one reviewer" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_unopted_monitoring_companion_does_not_get_reviewer_waiver(self):
        # GHSA-6cw8-hjfw-f9gp: `production-monitor` exists alongside `production`,
        # but `production` did NOT opt into `monitoring.unattended: true`.
        responses = monitoring_responses()
        audit = self.run_audit(responses, unattended_monitoring_bases=set())
        self.assertTrue(
            any(
                "'production-monitor' must require at least one reviewer" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_settings_audit_monitor_does_not_get_reviewer_waiver(self):
        # GHSA-6cw8-hjfw-f9gp: `settings-audit-monitor` must require reviewers
        # even though `settings-audit` exists in every compliant repository.
        responses = secure_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 3,
                "environments": [
                    {"name": "production"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                    {"name": "settings-audit-monitor"},
                ],
            }
        ]
        responses["repos/acme/repo/environments/settings-audit-monitor"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
        }
        responses[
            "repos/acme/repo/environments/settings-audit-monitor/deployment-branch-policies?per_page=100"
        ] = [{"branch_policies": [{"name": "main"}]}]
        audit = self.run_audit(
            responses,
            unattended_monitoring_bases={"production", "settings-audit"},
        )
        self.assertTrue(
            any(
                "'settings-audit-monitor' must require at least one reviewer" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_check_declared_environment_cli_enforces_config_membership(self):
        import contextlib
        import io
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "version: 1\n"
                "environments:\n"
                "  staging:\n"
                "    monitoring:\n"
                "      unattended: true\n"
                "  production:\n"
                "    ownership:\n"
                "      mode: shared\n",
                encoding="utf-8",
            )
            for env_name, expected in (
                ("staging", 0),
                ("production", 0),
                ("STAGING", 1),
                ("staging-monitor", 1),
                ("staging-MONITOR", 1),
                ("release", 1),
                ("settings-audit", 1),
                ("unknown", 1),
            ):
                with self.subTest(env_name=env_name):
                    stderr = io.StringIO()
                    with patch.object(
                        sys,
                        "argv",
                        [
                            "audit_settings.py",
                            "--config",
                            str(config),
                            "--check-declared-environment",
                            env_name,
                        ],
                    ), contextlib.redirect_stderr(stderr):
                        self.assertEqual(audit_settings.main(), expected, stderr.getvalue())

            # Names-only preflight accepts inline YAML environment mappings
            # and aliases that Rust accepts, while still rejecting reserved
            # names and undeclared targets.
            config.write_text(
                "version: 1\n"
                "environments:\n"
                "  staging: {ownership: {mode: shared}}\n"
                "  production: *base\n",
                encoding="utf-8",
            )
            for env_name, expected in (
                ("staging", 0),
                ("production", 0),
                ("staging-monitor", 1),
                ("unknown", 1),
            ):
                with self.subTest(inline_env=env_name):
                    stderr = io.StringIO()
                    with patch.object(
                        sys,
                        "argv",
                        [
                            "audit_settings.py",
                            "--config",
                            str(config),
                            "--check-declared-environment",
                            env_name,
                        ],
                    ), contextlib.redirect_stderr(stderr):
                        self.assertEqual(audit_settings.main(), expected, stderr.getvalue())

            # A config declaring a `-MONITOR` environment or case-folded duplicate
            # fails closed even when checking another declared environment.
            for bad_yaml in (
                "version: 1\nenvironments:\n  staging: {}\n  staging-MONITOR: {}\n",
                "version: 1\nenvironments:\n  staging: {}\n  Staging: {}\n",
            ):
                config.write_text(bad_yaml, encoding="utf-8")
                stderr = io.StringIO()
                with patch.object(
                    sys,
                    "argv",
                    [
                        "audit_settings.py",
                        "--config",
                        str(config),
                        "--check-declared-environment",
                        "staging",
                    ],
                ), contextlib.redirect_stderr(stderr):
                    self.assertEqual(audit_settings.main(), 1)

    def test_a_deployment_environment_still_needs_its_reviewer(self):
        responses = monitoring_responses()
        responses["repos/acme/repo/environments/production"] = {
            "protection_rules": [],
            "deployment_branch_policy": {
                "protected_branches": True,
                "custom_branch_policies": False,
            },
        }
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "'production' must require at least one reviewer" in item
                for item in audit.violations
            ),
            audit.violations,
        )


class MonitoringCoverageTests(unittest.TestCase):
    """A cron entry is not coverage; a completed run is."""

    def run_audit(self, responses, now=NOW):
        return MonitoringEnvironmentTests.run_audit(
            MonitoringEnvironmentTests(), responses, now
        )

    def test_a_recent_successful_run_is_the_evidence(self):
        audit = self.run_audit(monitoring_responses())
        self.assertEqual(audit.violations, [])
        self.assertTrue(
            any(
                "drift monitoring completed successfully 7h ago" in item
                for item in audit.evidence
            ),
            audit.evidence,
        )

    def test_a_schedule_that_stopped_running_fails(self):
        # GitHub disables scheduled workflows after 60 days of repository
        # inactivity, and the `cron:` line stays in the file either way.
        responses = monitoring_responses()
        responses[
            "repos/acme/repo/actions/workflows/drift-check.yml/runs?status=success&per_page=1"
        ] = {"workflow_runs": [{"updated_at": "2026-09-01T05:00:00Z"}]}
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "scheduled monitoring has stopped" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_a_workflow_that_never_succeeded_fails(self):
        responses = monitoring_responses()
        responses[
            "repos/acme/repo/actions/workflows/drift-check.yml/runs?status=success&per_page=1"
        ] = {"workflow_runs": []}
        audit = self.run_audit(responses)
        self.assertTrue(
            any(
                "has never completed successfully" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_an_unreadable_run_history_fails_closed(self):
        responses = monitoring_responses()
        key = (
            "repos/acme/repo/actions/workflows/drift-check.yml/runs"
            "?status=success&per_page=1"
        )

        def failing(path, paginate=False):
            if path == key:
                raise RuntimeError("403")
            return responses[path]

        with patch.object(audit_settings, "gh_json", side_effect=failing):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*",
                False, audit_settings.MONITORING_MAX_AGE_HOURS, NOW,
                unattended_monitoring_bases={"production"},
            )
        self.assertTrue(
            any(
                "run history could not be read" in item
                and "needs Actions: read on the audit token" in item
                for item in audit.violations
            ),
            audit.violations,
        )

    def test_approval_gated_monitoring_claims_no_coverage(self):
        # No environment opted in, so there is nothing to have stopped — and
        # the evidence says plainly that monitoring waits for a reviewer.
        audit = self.run_audit(secure_responses())
        self.assertEqual(audit.violations, [])
        self.assertTrue(
            any(
                "drift monitoring is approval-gated" in item
                for item in audit.evidence
            ),
            audit.evidence,
        )


class TemplateRepositoryAuditTests(unittest.TestCase):
    """The upstream template has no state-writer App and no environments."""

    def template_responses(self):
        responses = secure_responses()
        # Solo-maintainer template: the admin role holds a pull-request-mode
        # bypass and there is no App to name.
        for ruleset in ("7", "9"):
            responses[f"repos/acme/repo/rulesets/{ruleset}"]["bypass_actors"] = [
                {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "pull_request"}
            ]
        # A template has no deployment environment, but it still runs the
        # settings audit, so it still needs the audit-token environment.
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 1,
                "environments": [
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT}
                ],
            }
        ]
        return responses

    def run_audit(self, responses, *, template_repo):
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            return audit_settings.run(
                "acme/repo",
                "main",
                REQUIRED_CHECKS,
                None if template_repo else 99,
                "refs/tags/v*",
                template_repo,
            )

    def test_template_mode_skips_bypass_environment_and_monitoring_coverage(self):
        audit = self.run_audit(self.template_responses(), template_repo=True)
        self.assertEqual(audit.violations, [])
        rendered = "\n".join(audit.evidence)
        self.assertIn("state-writer App bypass", rendered)
        self.assertIn("protected-environment", rendered)
        self.assertIn("drift monitoring coverage", rendered)
        self.assertEqual(len(audit_settings.TEMPLATE_SKIPPED_CONTROLS), 3)

    def test_the_same_repository_fails_without_template_mode(self):
        audit = self.run_audit(self.template_responses(), template_repo=False)
        rendered = "\n".join(audit.violations)
        self.assertIn("configured state-writer App", rendered)
        self.assertIn("always mode", rendered)
        self.assertIn("at least one protected environment", rendered)

    def test_template_mode_still_audits_everything_else(self):
        responses = self.template_responses()
        responses["repos/acme/repo/actions/permissions"]["sha_pinning_required"] = False
        responses["repos/acme/repo/rulesets/8"]["bypass_actors"] = []
        next(
            rule
            for rule in responses["repos/acme/repo/rulesets/7"]["rules"]
            if rule["type"] == "required_status_checks"
        )["parameters"]["required_status_checks"] = [{"context": "rust-ci-check"}]
        audit = self.run_audit(responses, template_repo=True)
        rendered = "\n".join(audit.violations)
        self.assertIn("full-SHA pinning", rendered)
        self.assertIn("at least one bypass actor", rendered)
        self.assertIn("missing required status checks", rendered)

    def test_template_mode_still_rejects_an_always_on_bypass_that_is_not_an_app(self):
        # #843: template mode skipped the whole bypass block, so an
        # OrganizationAdmin, user, team or role always-bypass passed.
        for actor in (
            {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
            {"actor_type": "User", "actor_id": 1, "bypass_mode": "always"},
            {"actor_type": "Team", "actor_id": 2, "bypass_mode": "always"},
            {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
            {"actor_type": "User", "actor_id": 1, "bypass_mode": "exempt"},
        ):
            with self.subTest(actor=actor):
                responses = self.template_responses()
                for ruleset in ("7", "9"):
                    responses[f"repos/acme/repo/rulesets/{ruleset}"]["bypass_actors"] = [
                        {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "pull_request"},
                        actor,
                    ]
                audit = self.run_audit(responses, template_repo=True)
                self.assertTrue(
                    any("always-on bypass" in item for item in audit.violations),
                    audit.violations,
                )

    def test_template_mode_accepts_an_app_or_pull_request_mode_bypass(self):
        responses = self.template_responses()
        for ruleset in ("7", "9"):
            responses[f"repos/acme/repo/rulesets/{ruleset}"]["bypass_actors"] = [
                {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "pull_request"},
                {"actor_type": "Team", "actor_id": 2, "bypass_mode": "pull_request"},
                {"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"},
            ]
        audit = self.run_audit(responses, template_repo=True)
        self.assertEqual(audit.violations, [])

    def test_template_mode_refuses_unreadable_bypass_actors(self):
        # GitHub omits the field for a token that cannot see it.
        for broken in ("not a list", [None], "missing"):
            with self.subTest(bypass_actors=broken):
                responses = self.template_responses()
                if broken == "missing":
                    del responses["repos/acme/repo/rulesets/7"]["bypass_actors"]
                else:
                    responses["repos/acme/repo/rulesets/7"]["bypass_actors"] = broken
                audit = self.run_audit(responses, template_repo=True)
                self.assertTrue(
                    any("bypass actors are unreadable" in item for item in audit.violations),
                    audit.violations,
                )

    def test_template_mode_still_audits_a_listed_environment(self):
        responses = self.template_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {
                "total_count": 2,
                "environments": [
                    {"name": "production"},
                    {"name": audit_settings.SETTINGS_AUDIT_ENVIRONMENT},
                ],
            }
        ]
        responses["repos/acme/repo/environments/production"] = {
            "protection_rules": [],
            "deployment_branch_policy": None,
        }
        audit = self.run_audit(responses, template_repo=True)
        rendered = "\n".join(audit.violations)
        self.assertIn("require at least one reviewer", rendered)
        self.assertIn("prevent self-review", rendered)

    def test_template_mode_still_requires_the_audit_token_environment(self):
        # A template runs settings-audit.yml too, so the environment that
        # fences its administration-read token is not optional there.
        responses = self.template_responses()
        responses["repos/acme/repo/environments?per_page=100"] = [
            {"total_count": 0, "environments": []}
        ]
        audit = self.run_audit(responses, template_repo=True)
        self.assertTrue(
            any(
                audit_settings.SETTINGS_AUDIT_ENVIRONMENT in item
                for item in audit.violations
            ),
            audit.violations,
        )


class TrustedPolicyCheckTests(unittest.TestCase):
    """GHSA-x5m2-4555-q4cr: the protected-definition policy checks are required.

    `trusted-supply-chain-policy` comes from a `pull_request_target` workflow
    the pull request cannot edit. The retired in-tree
    `security-supply-chain-policy` context and the retired Agent Setup Policy
    `validate-trusted-policy` context are no longer required.
    """

    TRUSTED = "trusted-supply-chain-policy"
    AGENT_POLICY = "validate-trusted-policy"
    RETIRED = "security-supply-chain-policy"

    def audit_ruleset(
        self, contexts: set[str], unbound: frozenset[str] = frozenset()
    ) -> "audit_settings.Audit":
        ruleset = secure_responses()["repos/acme/repo/rulesets/7"]
        next(
            rule for rule in ruleset["rules"] if rule["type"] == "required_status_checks"
        )["parameters"]["required_status_checks"] = [
            {"context": context}
            if context in unbound
            else {"context": context, "integration_id": audit_settings.GITHUB_ACTIONS_APP_ID}
            for context in sorted(contexts)
        ]
        audit = audit_settings.Audit()
        audit_settings.audit_main_ruleset(
            audit, ruleset, set(audit_settings.REQUIRED_STATUS_CHECKS), 99
        )
        return audit

    def test_the_skip_ci_commit_message_rule_is_required_unweakened(self):
        for mutate, label in (
            ("absent", "absent"),
            ("non-negated", "negate"),
            ("different-pattern", "pattern"),
        ):
            with self.subTest(mutate=mutate):
                ruleset = secure_responses()["repos/acme/repo/rulesets/7"]
                if mutate == "absent":
                    ruleset["rules"] = [
                        rule for rule in ruleset["rules"] if rule["type"] != "commit_message_pattern"
                    ]
                else:
                    params = next(
                        rule for rule in ruleset["rules"] if rule["type"] == "commit_message_pattern"
                    )["parameters"]
                    if mutate == "non-negated":
                        params["negate"] = False
                    else:
                        params["pattern"] = "[ci skip]"
                audit = audit_settings.Audit()
                audit_settings.audit_main_ruleset(
                    audit, ruleset, set(audit_settings.REQUIRED_STATUS_CHECKS), 99
                )
                rendered = "\n".join(audit.violations)
                self.assertIn("[skip ci]", rendered, label)

    def test_the_trusted_checks_are_part_of_the_launch_baseline(self):
        self.assertEqual(set(audit_settings.REQUIRED_STATUS_CHECKS), REQUIRED_CHECKS)
        self.assertNotIn(self.RETIRED, audit_settings.REQUIRED_STATUS_CHECKS)
        self.assertFalse(hasattr(audit_settings, "TRANSITIONAL_STATUS_CHECKS"))
        self.assertNotIn(self.AGENT_POLICY, audit_settings.REQUIRED_STATUS_CHECKS)
        self.assertNotIn(self.AGENT_POLICY, audit_settings.SOURCE_BOUND_STATUS_CHECKS)

    def test_a_ruleset_without_the_trusted_checks_fails(self):
        # No longer a warning: the ruleset switch is done.
        for absent in (self.TRUSTED,):
            with self.subTest(absent=absent):
                audit = self.audit_ruleset(REQUIRED_CHECKS - {absent})
                rendered = "\n".join(audit.violations)
                self.assertIn("missing required status checks", rendered)
                self.assertIn(absent, rendered)

    def test_a_ruleset_with_the_trusted_checks_passes_cleanly(self):
        audit = self.audit_ruleset(REQUIRED_CHECKS)
        self.assertEqual(audit.violations, [])
        self.assertEqual(audit.warnings, [])

    def test_the_retired_context_may_stay_until_the_operator_drops_it(self):
        audit = self.audit_ruleset(REQUIRED_CHECKS | {self.RETIRED})
        self.assertEqual(audit.violations, [])
        self.assertEqual(audit.warnings, [])

    def test_the_trusted_check_must_be_bound_to_github_actions(self):
        # Unbound, a commit status a collaborator posts with their own token
        # satisfies the rule.
        for source in (None, 1):
            with self.subTest(source=source):
                ruleset = secure_responses()["repos/acme/repo/rulesets/7"]
                checks = [
                    {"context": context, "integration_id": audit_settings.GITHUB_ACTIONS_APP_ID}
                    for context in sorted(REQUIRED_CHECKS - {self.TRUSTED})
                ]
                checks.append(
                    {"context": self.TRUSTED}
                    if source is None
                    else {"context": self.TRUSTED, "integration_id": source}
                )
                next(
                    rule
                    for rule in ruleset["rules"]
                    if rule["type"] == "required_status_checks"
                )["parameters"]["required_status_checks"] = checks
                audit = audit_settings.Audit()
                audit_settings.audit_main_ruleset(
                    audit, ruleset, set(audit_settings.REQUIRED_STATUS_CHECKS), 99
                )
                rendered = "\n".join(audit.violations)
                self.assertIn("GitHub Actions app", rendered)
                self.assertIn(self.TRUSTED, rendered)

    def test_an_unbound_state_guard_fails_the_audit(self):
        # Its definition is protected too (pull_request_target), so an
        # own-token commit status is the only way to forge it.
        audit = self.audit_ruleset(
            REQUIRED_CHECKS | {self.TRUSTED},
            unbound=frozenset({"state-guard-reject-state-edits"}),
        )
        rendered = "\n".join(audit.violations)
        self.assertIn("'state-guard-reject-state-edits' to the GitHub Actions app", rendered)
        self.assertEqual(
            audit_settings.SOURCE_BOUND_STATUS_CHECKS,
            (
                "trusted-supply-chain-policy",
                "state-guard-reject-state-edits",
            ),
        )

    def test_older_unbound_contexts_are_a_warning(self):
        audit = self.audit_ruleset(
            REQUIRED_CHECKS | {self.TRUSTED},
            unbound=frozenset({"rust-ci-check"}),
        )
        self.assertEqual(audit.violations, [])
        self.assertEqual(len(audit.warnings), 1, audit.warnings)
        self.assertIn("'rust-ci-check' from any source", audit.warnings[0])

    def test_every_required_context_is_enforced(self):
        for context in sorted(REQUIRED_CHECKS):
            with self.subTest(context=context):
                audit = self.audit_ruleset(REQUIRED_CHECKS - {context})
                rendered = "\n".join(audit.violations)
                self.assertIn("missing required status checks", rendered)
                self.assertIn(context, rendered)


class RequiredWorkflowRuleTests(unittest.TestCase):
    """#470: the trusted policy must be required by workflow path, not name only."""

    RULES = "repos/acme/repo/rules/branches/main?per_page=100"

    def run_audit(self, responses):
        with patch.object(
            audit_settings,
            "gh_json",
            side_effect=lambda path, paginate=False: responses[path],
        ):
            return audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )

    def entries(self, responses):
        return responses[self.RULES][0][0]["parameters"]["workflows"]

    def test_every_required_check_workflow_is_a_required_workflow(self):
        # #632: a name-only context can be met by deleting its failing run and
        # posting a check, so every workflow that reports one is listed.
        spec = importlib.util.spec_from_file_location(
            "check_supply_chain_for_audit", SCRIPT.parent / "check_supply_chain.py"
        )
        assert spec and spec.loader
        check_supply_chain = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check_supply_chain)

        self.assertEqual(
            sorted(audit_settings.REQUIRED_RULESET_WORKFLOWS),
            sorted(set(check_supply_chain.REQUIRED_CHECK_WORKFLOWS.values())),
        )
        self.assertEqual(
            len(set(audit_settings.REQUIRED_RULESET_WORKFLOWS)),
            len(audit_settings.REQUIRED_RULESET_WORKFLOWS),
        )
        for path in audit_settings.REQUIRED_RULESET_WORKFLOWS:
            self.assertTrue((Path(__file__).parents[3] / path).is_file(), path)

    def test_a_partial_rule_names_every_missing_workflow(self):
        responses = secure_responses()
        entries = self.entries(responses)
        del entries[1:3]
        audit = self.run_audit(responses)
        self.assertEqual(len(audit.violations), 1)
        self.assertIn("state-guard.yml", audit.violations[0])
        self.assertIn("rust-ci.yml", audit.violations[0])
        self.assertNotIn("supply-chain-policy.yml", audit.violations[0])
        self.assertIn(
            "required workflow: .github/workflows/supply-chain-policy.yml "
            "at refs/heads/main",
            audit.evidence,
        )

    def test_the_organization_rule_is_evidence(self):
        audit = self.run_audit(secure_responses())
        self.assertEqual(audit.violations, [])
        self.assertIn(
            "required workflow: .github/workflows/supply-chain-policy.yml "
            "at refs/heads/main",
            audit.evidence,
        )

    def test_an_organization_ruleset_does_not_count_as_a_second_main_ruleset(self):
        # The repository listing includes parent rulesets by default; one that
        # targets `main` or the release tags must not trip the exactly-one
        # rules for the repository's own rulesets.
        responses = secure_responses()
        responses["repos/acme/repo/rulesets?per_page=100"] = [
            [{"id": 7}, {"id": 8}, {"id": 9}, {"id": 10}, {"id": 11}]
        ]
        for identifier, source in ((10, 7), (11, 8)):
            parent = dict(responses[f"repos/acme/repo/rulesets/{source}"])
            parent.update(id=identifier, source_type="Organization")
            responses[f"repos/acme/repo/rulesets/{identifier}"] = parent
        self.assertEqual(self.run_audit(responses).violations, [])

    def test_a_missing_rule_fails_an_organization_repository(self):
        responses = secure_responses()
        responses[self.RULES] = [[]]
        audit = self.run_audit(responses)
        self.assertEqual(len(audit.violations), 1)
        self.assertIn("supply-chain-policy.yml", audit.violations[0])
        self.assertIn("section 2a", audit.violations[0])

    def test_a_user_owned_repository_gets_a_residual_risk_warning(self):
        responses = secure_responses()
        responses[self.RULES] = [[]]
        responses["repos/acme/repo"]["owner"]["type"] = "User"
        audit = self.run_audit(responses)
        self.assertEqual(audit.violations, [])
        self.assertTrue(
            any("supply-chain-policy.yml" in warning for warning in audit.warnings)
        )

    def test_an_entry_must_name_this_repository_path_and_default_branch(self):
        for field, value in (
            ("repository_id", 4321),
            ("ref", "refs/heads/release"),
            ("path", ".github/workflows/security.yml"),
        ):
            with self.subTest(field=field):
                responses = secure_responses()
                self.entries(responses)[0][field] = value
                self.assertEqual(len(self.run_audit(responses).violations), 1)

    def bypass(self, responses, actors):
        responses["repos/acme/repo/rulesets/9"]["bypass_actors"] = actors

    def test_a_wider_bypass_on_the_organization_ruleset_does_not_count(self):
        for actors in (
            # The write role could skip the one rule a posted check cannot meet.
            [
                {"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"},
                {"actor_type": "RepositoryRole", "actor_id": 4, "bypass_mode": "pull_request"},
            ],
            # No state-writer App: ledger commits to `main` would be refused.
            [],
            # The App, but in another mode.
            [{"actor_type": "Integration", "actor_id": 99, "bypass_mode": "pull_request"}],
        ):
            with self.subTest(actors=actors):
                responses = secure_responses()
                self.bypass(responses, actors)
                audit = self.run_audit(responses)
                # The refused rule, then the requirement it no longer meets.
                self.assertEqual(len(audit.violations), 2)
                self.assertIn("bypass actors", audit.violations[0])
                self.assertIn("must require", audit.violations[1])

    def test_an_unreadable_defining_ruleset_does_not_count(self):
        for change in ("missing", "no-bypass-field"):
            with self.subTest(change=change):
                responses = secure_responses()
                if change == "missing":
                    responses["repos/acme/repo/rulesets?per_page=100"] = [
                        [{"id": 7}, {"id": 8}]
                    ]
                else:
                    del responses["repos/acme/repo/rulesets/9"]["bypass_actors"]
                audit = self.run_audit(responses)
                self.assertEqual(len(audit.violations), 2)
                self.assertIn("unreadable", audit.violations[0])
                self.assertIn("must require", audit.violations[1])

    def add_second_workflow_ruleset(self, responses, actors, paths):
        responses["repos/acme/repo/rulesets/12"] = dict(
            responses["repos/acme/repo/rulesets/9"], id=12, bypass_actors=actors
        )
        responses["repos/acme/repo/rulesets?per_page=100"][0].append({"id": 12})
        rule = {
            "type": "workflows",
            "ruleset_id": 12,
            "parameters": {
                "workflows": [
                    {"repository_id": 1234, "path": path, "ref": "refs/heads/main"}
                    for path in paths
                ]
            },
        }
        responses[self.RULES] = [responses[self.RULES][0] + [rule]]

    def test_every_effective_workflow_ruleset_must_mirror_the_main_bypass(self):
        # Rulesets apply together: a second rule without the state-writer App
        # bypass refuses ledger commits even though ruleset 9 admits the App,
        # and a wider one exempts actors from it. Either is a violation,
        # whatever workflow the second rule lists.
        for actors, paths in (
            ([], audit_settings.REQUIRED_RULESET_WORKFLOWS),
            ([], (".github/workflows/other.yml",)),
            (
                [
                    {"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"},
                    {"actor_type": "RepositoryRole", "actor_id": 4, "bypass_mode": "always"},
                ],
                audit_settings.REQUIRED_RULESET_WORKFLOWS,
            ),
        ):
            with self.subTest(actors=actors, paths=paths):
                responses = secure_responses()
                self.add_second_workflow_ruleset(responses, actors, paths)
                audit = self.run_audit(responses)
                self.assertEqual(len(audit.violations), 1)
                self.assertIn("ruleset 12", audit.violations[0])

    def test_a_second_mirrored_workflow_ruleset_passes(self):
        responses = secure_responses()
        self.add_second_workflow_ruleset(
            responses,
            [{"actor_type": "Integration", "actor_id": 99, "bypass_mode": "always"}],
            (".github/workflows/other.yml",),
        )
        self.assertEqual(self.run_audit(responses).violations, [])

    def test_the_rule_may_be_on_a_later_page(self):
        responses = secure_responses()
        responses[self.RULES] = [[{"type": "deletion"}], responses[self.RULES][0]]
        calls = []

        def answer(path, paginate=False):
            calls.append((path, paginate))
            return responses[path]

        with patch.object(audit_settings, "gh_json", side_effect=answer):
            audit = audit_settings.run(
                "acme/repo", "main", REQUIRED_CHECKS, 99, "refs/tags/v*"
            )
        self.assertEqual(audit.violations, [])
        self.assertIn((self.RULES, True), calls)

    def test_malformed_rules_and_a_missing_repository_id_fail_closed(self):
        responses = secure_responses()
        responses[self.RULES] = [[{"type": "workflows", "ruleset_id": 9, "parameters": None}]]
        self.assertEqual(len(self.run_audit(responses).violations), 1)
        responses = secure_responses()
        del responses["repos/acme/repo"]["id"]
        for entry in self.entries(responses):
            del entry["repository_id"]
        audit = self.run_audit(responses)
        self.assertEqual(len(audit.violations), 1)
        self.assertIn("repository id", audit.violations[0])

    def test_a_status_check_rule_naming_the_context_is_not_enough(self):
        responses = secure_responses()
        responses[self.RULES] = [
            [
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [
                            {
                                "context": "trusted-supply-chain-policy",
                                "integration_id": audit_settings.GITHUB_ACTIONS_APP_ID,
                            }
                        ]
                    },
                }
            ]
        ]
        self.assertEqual(len(self.run_audit(responses).violations), 1)


_REQUIRED_CHECK_ARG_RE = re.compile(r"--required-check '([^']+)'")


class SharedConstantTests(unittest.TestCase):
    def test_required_status_checks_match_the_settings_audit_workflow(self):
        workflow = (
            Path(__file__).resolve().parents[3]
            / ".github"
            / "workflows"
            / "settings-audit.yml"
        ).read_text(encoding="utf-8")
        declared = set(_REQUIRED_CHECK_ARG_RE.findall(workflow))
        self.assertEqual(declared, set(audit_settings.REQUIRED_STATUS_CHECKS))

    def test_release_tag_pattern_is_the_documented_default(self):
        self.assertEqual(audit_settings.RELEASE_TAG_PATTERN, "refs/tags/v*")


class MainEntryPointTests(unittest.TestCase):
    """`main()` as settings-audit.yml and `gitforgeops doctor` invoke it."""

    def invoke(self, argv, metadata):
        import contextlib
        import io
        import os

        calls = []

        def fake_run(repo, branch, *rest, **kwargs):
            calls.append(branch)
            return audit_settings.Audit()

        def fake_gh_json(path, *, paginate=False):
            self.assertEqual(path, "repos/acme/repo")
            return metadata

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(audit_settings, "run", fake_run), patch.object(
            audit_settings, "gh_json", fake_gh_json
        ), patch.object(sys, "argv", ["audit_settings.py", *argv]), patch.dict(
            os.environ, {"GH_TOKEN": "test-token"}
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = audit_settings.main()
        return status, calls, stdout.getvalue(), stderr.getvalue()

    def test_without_branch_the_repository_default_branch_is_audited(self):
        # The workflow passes `--branch "$DEFAULT_BRANCH"`; doctor passes no
        # `--branch` and must reach the same branch.
        status, calls, stdout, _ = self.invoke(
            ["--repo", "acme/repo", "--state-writer-app-id", "99"],
            {"default_branch": "trunk"},
        )
        self.assertEqual(status, 0)
        self.assertEqual(calls, ["trunk"])
        self.assertEqual(stdout.splitlines()[-1], audit_settings.AUDIT_SUCCESS_LINE)

    def test_an_explicit_branch_is_not_rediscovered(self):
        status, calls, _, _ = self.invoke(
            ["--repo", "acme/repo", "--branch", "main", "--template-repo"],
            None,
        )
        self.assertEqual(status, 0)
        self.assertEqual(calls, ["main"])

    def test_release_publishing_follows_the_flag_or_the_upstream_repository(self):
        import contextlib
        import io
        import os

        for argv, expected in (
            (["--repo", "acme/repo"], False),
            (["--repo", "acme/repo", "--release-publishing"], True),
            (["--repo", audit_settings.UPSTREAM_REPOSITORY], True),
        ):
            with self.subTest(argv=argv):
                seen = []

                def fake_run(repo, branch, *rest, **kwargs):
                    seen.append(kwargs.get("release_publishing"))
                    return audit_settings.Audit()

                with patch.object(audit_settings, "run", fake_run), patch.object(
                    sys,
                    "argv",
                    ["audit_settings.py", *argv, "--branch", "main", "--template-repo"],
                ), patch.dict(
                    os.environ, {"GH_TOKEN": "test-token"}
                ), contextlib.redirect_stdout(
                    io.StringIO()
                ), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    self.assertEqual(audit_settings.main(), 0)
                self.assertEqual(seen, [expected])

    def test_metadata_without_a_default_branch_fails_closed(self):
        status, calls, stdout, stderr = self.invoke(
            ["--repo", "acme/repo", "--template-repo"], {"id": 1}
        )
        self.assertEqual(status, 1)
        self.assertEqual(calls, [])
        self.assertIn("pass --branch", stderr)
        self.assertNotIn(audit_settings.AUDIT_SUCCESS_LINE, stdout)


if __name__ == "__main__":
    unittest.main()
