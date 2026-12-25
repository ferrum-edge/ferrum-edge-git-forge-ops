"""The downstream update contract, exercised against real git repositories.

Each case builds an "upstream" repository and a "customer" repository copied
from it at some baseline, lets both sides move, and checks what the update tool
does. The properties under test are the ones a customer has to be able to rely
on before they will ever run this against a repository that deploys:

* an upstream security fix reaches them,
* their resources, overlays, configuration, ownership ledger and generated
  output are never touched,
* a file both sides changed is reported, never overwritten, and does not
  silently advance the baseline.
"""

import contextlib
import errno
import importlib.util
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).parents[3]
UMASK = os.umask(0)
os.umask(UMASK)
SCRIPT = Path(__file__).parents[1] / "template_update.py"
SPEC = importlib.util.spec_from_file_location("template_update", SCRIPT)
template_update = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = template_update
SPEC.loader.exec_module(template_update)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=str(repo), check=True, text=True, capture_output=True
    ).stdout


def write(root: Path, files: dict[str, str]) -> None:
    for relative, contents in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-m", message, "--no-gpg-sign")
    return git(repo, "rev-parse", "HEAD").strip()


def init(root: Path) -> None:
    git(root, "init", "--quiet", "--initial-branch=main", "--template=")
    # `git commit` otherwise detaches `git maintenance run --auto`, which can
    # still be writing `.git/objects` when the directory is removed (#374).
    # Nothing may outlive the git command that started it.
    with (root / ".git/config").open("a", encoding="utf-8") as config:
        config.write(
            "[user]\n\temail = test@example.invalid\n\tname = Test\n"
            "[commit]\n\tgpgsign = false\n"
            "[maintenance]\n\tauto = false\n"
            "[gc]\n\tauto = 0\n"
            "[core]\n\tfsmonitor = false\n\tfsync = none\n"
        )


# The shape of a realistic customer repository: upstream-managed engine and
# workflow files, plus the customer's own resources, overlays, configuration,
# policy and ownership ledger.
UPSTREAM_TREE = {
    "src/main.rs": "fn main() { println!(\"v1\"); }\n",
    "src/apply/api_target.rs": "// v1\n",
    ".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v1\n",
    ".github/scripts/credential_bundles.py": "# v1\n",
    ".github/ferrum-edge-checksums.txt": "aaa111  ferrum-edge\n",
    ".env.example": "FERRUM_GATEWAY_MODE=api\n",
    "CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n",
    "docs/github-launch-controls.md": "# controls v1\n",
    "Cargo.toml": '[package]\nname = "gitforgeops"\nversion = "0.1.0"\n',
    ".github/CODEOWNERS": "* @upstream-maintainer\n",
    "README.md": "# upstream readme\n",
}


CUSTOMER_TREE = {
    "resources/ferrum/proxies/orders.yaml": "kind: Proxy\nspec:\n  id: orders\n",
    "overlays/production/ferrum/proxies/orders.yaml": "kind: Proxy\nspec:\n  id: orders\n",
    ".gitforgeops/config.yaml": "version: 1\nenvironments:\n  production: {}\n",
    ".gitforgeops/policies.yaml": "version: 1\n",
    ".state/production.json": '{"environment":"production","resources":{}}\n',
    "assembled/production.yaml": "version: '1'\n",
    ".github/CODEOWNERS": "* @customer-maintainer\n",
}


_PRISTINE: list[tempfile.TemporaryDirectory] = []


def pristine() -> Path:
    """Both repositories before anything happened, built once and then copied."""
    if not _PRISTINE:
        _PRISTINE.append(tempfile.TemporaryDirectory())
        unittest.addModuleCleanup(lambda: _PRISTINE.pop().cleanup())
        root = Path(_PRISTINE[0].name)
        for name, files in (
            ("upstream", UPSTREAM_TREE),
            # "Use this template": the files, not the history.
            ("customer", {**UPSTREAM_TREE, **CUSTOMER_TREE}),
        ):
            (root / name).mkdir()
            init(root / name)
            write(root / name, files)
            commit(root / name, f"{name} v1")
            # One pack is quicker to copy than a file for each object.
            git(root / name, "gc", "--quiet")
    return Path(_PRISTINE[0].name)


class Fixture:
    """An upstream repository and a customer repository copied from it."""

    def __init__(self, temporary: Path) -> None:
        self.upstream = temporary / "upstream"
        self.customer = temporary / "customer"
        for name in ("upstream", "customer"):
            shutil.copytree(pristine() / name, temporary / name)
        self.baseline = git(self.upstream, "rev-parse", "HEAD").strip()
        template_update.Baseline(
            upstream=str(self.upstream), ref="main", commit=self.baseline
        ).write(self.customer)
        commit(self.customer, "record the baseline")

    def upstream_change(self, files: dict[str, str], message: str) -> str:
        write(self.upstream, files)
        return commit(self.upstream, message)

    def customer_change(self, files: dict[str, str]) -> None:
        write(self.customer, files)
        commit(self.customer, "local change")

    def run(
        self, *args: str, upstream: str | None = None
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repo-root",
                str(self.customer),
                *args,
                # The `=` form, so a value that starts with `-` reaches the
                # script instead of being read by argparse as an option.
                f"--upstream={upstream or self.upstream}",
            ],
            check=False,
            text=True,
            capture_output=True,
        )

    def read(self, relative: str) -> str:
        return (self.customer / relative).read_text(encoding="utf-8")


class TemplateUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self._temporary.name))

    def tearDown(self) -> None:
        self._temporary.cleanup()

    # -- an upstream fix reaches the customer -------------------------------

    def test_an_upstream_fix_is_adopted_and_the_baseline_advances(self):
        target = self.fixture.upstream_change(
            {
                "src/apply/api_target.rs": "// v2: the security fix\n",
                ".github/ferrum-edge-checksums.txt": "bbb222  ferrum-edge\n",
            },
            "upstream v2",
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.fixture.read("src/apply/api_target.rs"), "// v2: the security fix\n"
        )
        self.assertEqual(
            self.fixture.read(".github/ferrum-edge-checksums.txt"),
            "bbb222  ferrum-edge\n",
        )
        baseline = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(baseline["commit"], target)

    def test_an_upstream_changelog_update_is_adopted(self):
        changelog = "# Changelog\n\n## [Unreleased]\n\n- New upstream behavior.\n"
        self.fixture.upstream_change(
            {"CHANGELOG.md": changelog}, "document upstream changes"
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("CHANGELOG.md"), changelog)

    def test_apply_prints_the_checks_to_re_run_before_deploying(self):
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "upstream v2")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command, _ in template_update.POST_ADOPTION_CHECKS:
            self.assertIn(command, result.stdout)

    def test_an_upstream_deletion_is_adopted_too(self):
        (self.fixture.upstream / "src/apply/api_target.rs").unlink()
        self.fixture.upstream_change({}, "upstream removed a file")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.fixture.customer / "src/apply/api_target.rs").exists())

    def _rename_the_license_upstream(self) -> str:
        """Upstream ships `LICENSE.md`, then renames it to `LICENSE` (#705)."""
        self.fixture.upstream_change(
            {"LICENSE.md": "# PolyForm Noncommercial License 1.0.0\n"}, "license v1"
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (self.fixture.upstream / "LICENSE.md").unlink()
        return self.fixture.upstream_change(
            {
                "LICENSE": "# PolyForm Noncommercial License 1.0.0\n\nrevised\n",
                "LICENSE-COMMERCIAL.md": "# Commercial License\n",
            },
            "rename the license",
        )

    def test_the_license_rename_replaces_an_unchanged_license_file(self):
        target = self._rename_the_license_upstream()
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.fixture.customer / "LICENSE.md").exists())
        self.assertEqual(
            self.fixture.read("LICENSE"),
            "# PolyForm Noncommercial License 1.0.0\n\nrevised\n",
        )
        self.assertEqual(self.fixture.read("LICENSE-COMMERCIAL.md"), "# Commercial License\n")
        baseline = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(baseline["commit"], target)

    def test_the_license_rename_reports_an_edited_license_file(self):
        self.fixture.upstream_change(
            {"LICENSE.md": "# PolyForm Noncommercial License 1.0.0\n"}, "license v1"
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.fixture.customer_change({"LICENSE.md": "# our own notice\n"})
        (self.fixture.upstream / "LICENSE.md").unlink()
        self.fixture.upstream_change(
            {"LICENSE": "# PolyForm Noncommercial License 1.0.0\n"}, "rename the license"
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("CONFLICTS (1)", result.stdout)
        self.assertEqual(self.fixture.read("LICENSE.md"), "# our own notice\n")

    def test_vendored_contracts_are_introduced_and_their_pin_bumps_adopted(self):
        # The shipped conformance tests read and hash `contracts/`, so a
        # baseline must never advance past tests whose contract files were
        # left behind: first introduction, then a later pin bump.
        introduced = {
            "contracts/ferrum-contracts/PIN": "tag=contracts-edge-0.9.15\n",
            "contracts/ferrum-contracts/vocabularies/plugin-catalog.json": "[\"cors\"]\n",
            "tests/unit/contracts_tests.rs": "// expects contracts-edge-0.9.15\n",
        }
        self.fixture.upstream_change(introduced, "vendor contracts")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative, content in introduced.items():
            with self.subTest(path=relative):
                self.assertEqual(self.fixture.read(relative), content)

        bumped = {
            "contracts/ferrum-contracts/PIN": "tag=contracts-edge-0.9.16\n",
            "contracts/ferrum-contracts/vocabularies/plugin-catalog.json": "[\"cors\",\"key_auth\"]\n",
            "tests/unit/contracts_tests.rs": "// expects contracts-edge-0.9.16\n",
        }
        target = self.fixture.upstream_change(bumped, "bump contracts pin")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative, content in bumped.items():
            with self.subTest(path=relative):
                self.assertEqual(self.fixture.read(relative), content)
        baseline = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(baseline["commit"], target)

    def test_upstream_mode_replaces_local_permission_and_special_bits(self):
        path = self.fixture.customer / "src/main.rs"
        upstream_path = self.fixture.upstream / "src/main.rs"
        upstream_path.chmod(0o755)
        self.fixture.upstream_change({}, "make upstream executable")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(path.stat().st_mode & 0o7777, 0o777 & ~UMASK)

        path.chmod(0o4755)
        upstream_path.write_text("fn main() { println!(\"v2\"); }\n", encoding="utf-8")
        self.fixture.upstream_change({}, "change executable upstream file")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(path.stat().st_mode & 0o7777, 0o777 & ~UMASK)

        upstream_path.chmod(0o644)
        upstream_path.write_text("fn main() { println!(\"v3\"); }\n", encoding="utf-8")
        self.fixture.upstream_change({}, "make upstream non-executable")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(path.stat().st_mode & 0o7777, 0o666 & ~UMASK)

    def test_only_the_owner_execute_bit_counts_as_a_mode_change(self):
        # Git records a file as executable by its owner bit alone, so a group
        # or other execute bit is not a local edit that blocks an upstream fix.
        (self.fixture.customer / "src/main.rs").chmod(0o645)
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")

    def test_a_local_execute_bit_conflicts_unless_file_mode_is_off(self):
        (self.fixture.customer / "src/main.rs").chmod(0o755)
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        conflict = self.fixture.run("plan")
        self.assertEqual(conflict.returncode, 1, conflict.stdout + conflict.stderr)
        self.assertIn("CONFLICTS (1)", conflict.stdout)

        # With core.fileMode=false Git ignores the work tree's execute bit,
        # and so does the comparison.
        git(self.fixture.customer, "config", "core.fileMode", "false")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")

    # -- customer-owned files and state survive -----------------------------

    def test_customer_resources_state_and_configuration_are_never_touched(self):
        # Upstream shipping its own copy of a customer-owned path must not
        # replace the customer's — this is the failure the whole fence exists
        # for, and it is also exactly how a stale ownership ledger would get
        # restored over a live one.
        self.fixture.upstream_change(
            {
                "src/main.rs": "// v2\n",
                "resources/ferrum/proxies/_example.yaml": "kind: Proxy\n",
                ".state/production.json": '{"environment":"upstream","resources":{}}\n',
                ".gitforgeops/config.yaml": "version: 1\nenvironments:\n  upstream: {}\n",
                ".github/CODEOWNERS": "* @upstream-maintainer\n",
            },
            "upstream v2 with customer-shaped paths",
        )
        before = {path: self.fixture.read(path) for path in CUSTOMER_TREE}
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path, contents in before.items():
            self.assertEqual(self.fixture.read(path), contents, path)

    def test_a_local_edit_upstream_did_not_touch_is_preserved_and_reported(self):
        self.fixture.customer_change({"docs/github-launch-controls.md": "# ours\n"})
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "upstream v2")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.fixture.read("docs/github-launch-controls.md"), "# ours\n"
        )
        self.assertIn("Preserved local edits", result.stdout)

    def test_the_customer_fence_is_applied_to_upstreams_own_tree(self):
        for owned in template_update.CUSTOMER_OWNED:
            with self.subTest(path=owned):
                self.assertTrue(template_update.is_customer_owned(owned))
                self.assertTrue(
                    template_update.is_customer_owned(f"{owned}/nested/file.yaml")
                )
        # And the ledger in particular, since restoring an obsolete one is the
        # specific recovery mistake the runbook warns against.
        self.assertTrue(template_update.is_customer_owned(".state/production.json"))
        self.assertFalse(template_update.is_customer_owned("src/main.rs"))

    # -- conflicts are visible, not resolved --------------------------------

    def test_a_file_changed_on_both_sides_is_a_reported_conflict(self):
        self.fixture.customer_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# ours\n"}
        )
        self.fixture.upstream_change(
            {
                ".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v2\n"
            },
            "upstream v2",
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("CONFLICTS (1)", result.stdout)
        self.assertIn("apply-on-merge.yml", result.stdout)
        # Not overwritten...
        self.assertEqual(
            self.fixture.read(".github/workflows/apply-on-merge.yml"),
            "name: GitForgeOps Apply\n# ours\n",
        )
        # ...and not recorded as adopted.
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )
        self.assertIn("Baseline NOT advanced", result.stderr)

    def test_clean_files_still_adopt_alongside_a_conflict(self):
        self.fixture.customer_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# ours\n"}
        )
        self.fixture.upstream_change(
            {
                ".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v2\n",
                "src/apply/api_target.rs": "// v2: the security fix\n",
            },
            "upstream v2",
        )
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1)
        # The fix lands; the conflict is still the operator's to resolve.
        self.assertEqual(
            self.fixture.read("src/apply/api_target.rs"), "// v2: the security fix\n"
        )

    def test_plan_is_read_only_and_fails_on_a_conflict(self):
        self.fixture.customer_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# ours\n"}
        )
        self.fixture.upstream_change(
            {
                ".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v2\n",
                "src/main.rs": "// v2\n",
            },
            "upstream v2",
        )
        before = self.fixture.read("src/main.rs")
        result = self.fixture.run("plan")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(self.fixture.read("src/main.rs"), before, "plan wrote a file")

    def test_status_reports_without_failing_on_a_conflict(self):
        self.fixture.customer_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# ours\n"}
        )
        self.fixture.upstream_change(
            {
                ".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v2\n"
            },
            "upstream v2",
        )
        result = self.fixture.run("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CONFLICTS", result.stdout)

    # -- resolving a conflict by keeping the local file ----------------------

    def _readme_conflict(self) -> None:
        self.fixture.customer_change({"README.md": "# our team's readme\n"})
        self.fixture.upstream_change({"README.md": "# upstream readme v2\n"}, "v2")

    def test_keeping_the_local_file_resolves_the_conflict_and_advances(self):
        # The runbook tells operators to keep their own README. Without an
        # explicit way to say so, that conflict could never clear and the
        # baseline could never advance again.
        self._readme_conflict()
        result = self.fixture.run("apply", "--keep", "README.md")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Kept by decision (1)", result.stdout)
        self.assertEqual(self.fixture.read("README.md"), "# our team's readme\n")
        self.assertNotEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )

    def test_keep_resolves_only_the_path_it_names(self):
        self._readme_conflict()
        self.fixture.customer_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# ours\n"}
        )
        self.fixture.upstream_change(
            {".github/workflows/apply-on-merge.yml": "name: GitForgeOps Apply\n# v3\n"},
            "v3",
        )
        result = self.fixture.run("apply", "--keep", "README.md")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("CONFLICTS (1)", result.stdout)
        self.assertIn("Baseline NOT advanced", result.stderr)

    def test_keep_refuses_a_path_that_is_not_in_conflict(self):
        # A typo, or a decision left over from an older update, must not read
        # as "resolved".
        self._readme_conflict()
        result = self.fixture.run("apply", "--keep", "README.MD")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not in conflict", result.stderr)
        self.assertEqual(self.fixture.read("README.md"), "# our team's readme\n")

    # -- finding the real baseline of a fresh copy ---------------------------

    def test_detect_baseline_finds_the_commit_a_copy_was_taken_from(self):
        # "Use this template" copies upstream's own baseline.json, which names
        # an older commit than the one actually copied.
        copied = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        self.fixture.upstream_change({"src/main.rs": "// v3\n"}, "v3")
        self.fixture.customer_change({"src/main.rs": "// v2\n"})

        report = self.fixture.run("detect-baseline")
        self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
        self.assertIn(f"exact match: this tree was copied from {copied}", report.stdout)
        self.assertIn("--write", report.stdout)
        # Reporting does not write.
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )

        written = self.fixture.run("detect-baseline", "--write")
        self.assertEqual(written.returncode, 0, written.stderr)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            copied,
        )
        # And with the real baseline, v3 adopts cleanly instead of conflicting.
        adopted = self.fixture.run("apply")
        self.assertEqual(adopted.returncode, 0, adopted.stdout + adopted.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v3\n")

    def test_an_inexact_match_is_reported_but_not_recorded_without_a_decision(self):
        self.fixture.customer_change({"src/main.rs": "// our own edit\n"})
        report = self.fixture.run("detect-baseline", "--write")
        self.assertEqual(report.returncode, 1, report.stdout)
        self.assertIn("closest upstream commit", report.stdout)
        accepted = self.fixture.run("detect-baseline", "--write", "--accept-closest")
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )

    # -- idempotence and identification -------------------------------------

    def test_adopting_twice_is_a_no_op(self):
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "upstream v2")
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        second = self.fixture.run("apply")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("already carries the target", second.stdout)

    def test_identify_answers_which_versions_are_installed(self):
        result = self.fixture.run_identify()
        payload = json.loads(result.stdout)
        self.assertEqual(payload["engine_version"], "0.1.0")
        self.assertEqual(
            payload["template_baseline"]["commit"], self.fixture.baseline
        )
        self.assertEqual(payload["validator_digests"], ["aaa111"])
        self.assertIn("gateway", payload["gateway_version"])

    def test_a_missing_baseline_fails_with_an_actionable_message(self):
        (self.fixture.customer / ".gitforgeops/baseline.json").unlink()
        result = self.fixture.run("status")
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/template-updates.md", result.stderr)

    def test_an_unresolvable_target_names_the_revision(self):
        result = self.fixture.run("status", "--to", "v99.99.99")
        self.assertEqual(result.returncode, 1)
        self.assertIn("v99.99.99", result.stderr)

    def test_baseline_and_command_line_upstreams_reject_git_options(self):
        marker = self.fixture.customer.parent / "upstream-injection-marker"
        malicious_upstream = f"--upload-pack=touch {marker}"
        payload = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        payload["upstream"] = malicious_upstream
        write(
            self.fixture.customer,
            {".gitforgeops/baseline.json": json.dumps(payload)},
        )

        result = self.fixture.run("status")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a Git option", result.stderr)
        self.assertFalse(marker.exists())

    def test_a_command_line_upstream_may_not_be_a_git_option(self):
        # The baseline stays valid, so only the `--upstream` guard of each
        # command path can refuse the value before Git sees it.
        marker = self.fixture.customer.parent / "command-line-injection-marker"
        malicious_upstream = f"--upload-pack=touch {marker}"
        for command in ("status", "plan", "apply", "detect-baseline"):
            with self.subTest(command=command):
                result = self.fixture.run(command, upstream=malicious_upstream)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(
                    "upstream must be a path or URL, not a Git option", result.stderr
                )
                self.assertNotIn(str(template_update.BASELINE_PATH), result.stderr)
                self.assertFalse(marker.exists())

    def test_baseline_commit_must_be_a_full_object_id(self):
        marker = self.fixture.customer.parent / "commit-injection-marker"
        payload = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        payload["commit"] = f"--upload-pack=touch {marker}"
        write(
            self.fixture.customer,
            {".gitforgeops/baseline.json": json.dumps(payload)},
        )

        result = self.fixture.run("status")

        self.assertEqual(result.returncode, 1)
        self.assertIn("full 40- or 64-character", result.stderr)
        self.assertFalse(marker.exists())

    def test_baseline_and_command_line_refs_reject_git_options(self):
        marker = self.fixture.customer.parent / "ref-injection-marker"
        malicious_ref = f"--upload-pack=touch {marker}"
        payload = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        payload["ref"] = malicious_ref
        write(
            self.fixture.customer,
            {".gitforgeops/baseline.json": json.dumps(payload)},
        )

        baseline_result = self.fixture.run("status")
        self.assertEqual(baseline_result.returncode, 1)
        self.assertIn("valid Git ref name", baseline_result.stderr)
        self.assertFalse(marker.exists())

        payload["ref"] = "main"
        write(
            self.fixture.customer,
            {".gitforgeops/baseline.json": json.dumps(payload)},
        )
        command_line_result = self.fixture.run("status", "--to", malicious_ref)
        self.assertEqual(command_line_result.returncode, 1)
        self.assertIn("valid Git ref name", command_line_result.stderr)
        self.assertFalse(marker.exists())

        detect_result = self.fixture.run("detect-baseline", "--to", malicious_ref)
        self.assertEqual(detect_result.returncode, 1)
        self.assertIn("valid Git ref name", detect_result.stderr)
        self.assertFalse(marker.exists())


class UrlUpstreamTests(unittest.TestCase):
    """An upstream named by URL, which is how the shipped default is named.

    `file://` takes the same route through the updater as the HTTPS upstream
    without contacting a server, and fetches into a different ref layout than
    a directory upstream once did (#361).
    """

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self._temporary.name))
        self.url = self.fixture.upstream.as_uri()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_plan_and_status_resolve_the_default_main_ref(self):
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        for command in ("plan", "status"):
            with self.subTest(command=command):
                result = self.fixture.run(command, upstream=self.url)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Adopt (1):", result.stdout)

    def test_apply_adopts_from_the_default_main_ref(self):
        target = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        result = self.fixture.run("apply", upstream=self.url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")
        baseline = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(
            (baseline["upstream"], baseline["ref"], baseline["commit"]),
            (self.url, "main", target),
        )

    def test_head_target_requires_an_explicit_revision(self):
        for ref in ("HEAD", "head", "FETCH_HEAD", "ORIG_HEAD", "CHERRY_PICK_HEAD", "origin/HEAD"):
            for command in ("plan", "apply", "detect-baseline"):
                with self.subTest(ref=ref, command=command):
                    result = self.fixture.run(command, "--to", ref, upstream=self.url)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f"target ref {ref} is ambiguous", result.stderr)

    def test_a_recorded_head_ref_requires_an_explicit_revision(self):
        payload = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        payload["ref"] = "HEAD"
        write(self.fixture.customer, {".gitforgeops/baseline.json": json.dumps(payload)})
        for command in ("plan", "apply", "detect-baseline"):
            with self.subTest(command=command):
                result = self.fixture.run(command, upstream=self.url)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("target ref HEAD is ambiguous", result.stderr)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["ref"], "HEAD"
        )

    def test_a_bare_remote_name_requires_an_explicit_revision(self):
        # `origin` resolves through the copy's `refs/remotes/origin/HEAD`,
        # which is upstream's default branch rather than a named revision.
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        for ref in ("origin", "ORIGIN", "Origin"):
            for command in ("plan", "apply", "detect-baseline"):
                with self.subTest(ref=ref, command=command):
                    result = self.fixture.run(command, "--to", ref, upstream=self.url)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f"target ref {ref} is ambiguous", result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), UPSTREAM_TREE["src/main.rs"])

        payload = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        payload["ref"] = "origin"
        write(self.fixture.customer, {".gitforgeops/baseline.json": json.dumps(payload)})
        for command in ("plan", "apply", "detect-baseline"):
            with self.subTest(recorded="origin", command=command):
                result = self.fixture.run(command, upstream=self.url)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("target ref origin is ambiguous", result.stderr)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["ref"], "origin"
        )

    def test_a_branch_or_tag_really_named_origin_resolves_by_its_full_name(self):
        named = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        git(self.fixture.upstream, "branch", "origin")
        git(self.fixture.upstream, "tag", "origin")
        self.fixture.upstream_change({"src/main.rs": "// v3\n"}, "v3")
        for ref in ("refs/heads/origin", "refs/tags/origin"):
            with self.subTest(ref=ref):
                result = self.fixture.run("status", "--to", ref, upstream=self.url)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"target:   {named}", result.stdout)
        for ref in ("origin/main", "origins", "release/origin"):
            with self.subTest(ref=ref):
                self.assertEqual(template_update.validate_target_ref(ref, "target ref"), ref)

    def test_the_bare_remote_hint_names_both_spellings(self):
        result = self.fixture.run("plan", "--to", "origin", upstream=self.url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(
            "a branch or tag that is really named origin is "
            "refs/heads/origin or refs/tags/origin",
            result.stderr,
        )

    def test_branch_names_that_merely_end_in_head_are_accepted(self):
        for ref in ("ahead", "release/overhead", "HEADS", "v1-HEAD"):
            with self.subTest(ref=ref):
                self.assertEqual(template_update.validate_target_ref(ref, "target ref"), ref)

    def test_detect_baseline_searches_the_default_main_ref(self):
        copied = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        self.fixture.upstream_change({"src/main.rs": "// v3\n"}, "v3")
        self.fixture.customer_change({"src/main.rs": "// v2\n"})
        result = self.fixture.run("detect-baseline", upstream=self.url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"exact match: this tree was copied from {copied}", result.stdout)

    def test_tags_commit_ids_and_remote_tracking_names_still_resolve(self):
        tagged = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        git(self.fixture.upstream, "tag", "v0.2.0")
        head = self.fixture.upstream_change({"src/main.rs": "// v3\n"}, "v3")
        for ref, expected in (
            ("v0.2.0", tagged),
            (tagged, tagged),
            ("main", head),
            ("origin/main", head),
        ):
            with self.subTest(ref=ref):
                result = self.fixture.run("status", "--to", ref, upstream=self.url)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"target:   {expected}", result.stdout)

    def test_remote_tracking_name_cannot_be_shadowed_by_an_upstream_branch(self):
        attacker = self.fixture.upstream_change({"src/main.rs": "// attacker branch\n"}, "attacker")
        git(self.fixture.upstream, "branch", "origin/main")
        protected = self.fixture.upstream_change(
            {"src/main.rs": "// protected main\n"}, "protected"
        )

        result = self.fixture.run("status", "--to", "origin/main", upstream=self.url)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"target:   {protected}", result.stdout)
        self.assertNotIn(f"target:   {attacker}", result.stdout)

    def test_detect_baseline_on_a_remote_tracking_name_ignores_a_shadowing_branch(self):
        git(self.fixture.upstream, "switch", "--quiet", "-c", "origin/main")
        other = self.fixture.upstream_change({"src/main.rs": "// other branch\n"}, "other")
        git(self.fixture.upstream, "switch", "--quiet", "main")
        protected = self.fixture.upstream_change(
            {"src/main.rs": "// protected main\n"}, "protected"
        )
        self.fixture.customer_change({"src/main.rs": "// protected main\n"})

        result = self.fixture.run("detect-baseline", "--to", "origin/main", upstream=self.url)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"exact match: this tree was copied from {protected}", result.stdout)
        self.assertNotIn(other, result.stdout + result.stderr)

    def test_an_unresolved_remote_tracking_name_points_at_the_literal_branch(self):
        git(self.fixture.upstream, "branch", "origin/feature")
        result = self.fixture.run("status", "--to", "origin/feature", upstream=self.url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("could not be resolved", result.stderr)
        self.assertIn(
            "the upstream branch literally named origin/feature is refs/heads/origin/feature",
            result.stderr,
        )

    def test_a_tag_named_like_the_default_branch_is_refused_as_ambiguous(self):
        tagged = self.fixture.upstream_change({"src/main.rs": "// tagged\n"}, "tagged")
        git(self.fixture.upstream, "tag", "main")
        head = self.fixture.upstream_change({"src/main.rs": "// main\n"}, "main")
        # No --to: the recorded (and default) `main` is what every command reads.
        for command in ("status", "plan", "apply", "detect-baseline"):
            with self.subTest(command=command):
                result = self.fixture.run(command, upstream=self.url)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("upstream revision 'main' is ambiguous", result.stderr)
                self.assertIn("refs/tags/main and refs/heads/main both exist", result.stderr)
                self.assertNotIn(tagged, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), UPSTREAM_TREE["src/main.rs"])
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )
        for ref, expected in (("refs/heads/main", head), ("refs/tags/main", tagged)):
            with self.subTest(ref=ref):
                result = self.fixture.run("status", "--to", ref, upstream=self.url)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"target:   {expected}", result.stdout)

    def test_a_branch_and_tag_sharing_any_name_are_refused_as_ambiguous(self):
        git(self.fixture.upstream, "branch", "release")
        tagged = self.fixture.upstream_change({"src/main.rs": "// tagged\n"}, "tagged")
        git(self.fixture.upstream, "tag", "release")
        result = self.fixture.run("status", "--to", "release", upstream=self.url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("upstream revision 'release' is ambiguous", result.stderr)
        self.assertIn("refs/heads/release or refs/tags/release", result.stderr)
        self.assertNotIn(tagged, result.stdout + result.stderr)
        self.assertNotIn(self.fixture.baseline, result.stdout)

    def test_a_branch_named_like_an_abbreviated_commit_id_is_refused(self):
        tagged = self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        self.fixture.upstream_change({"src/main.rs": "// v3\n"}, "v3")
        abbreviated = tagged[:12]
        result = self.fixture.run("status", "--to", abbreviated, upstream=self.url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"target:   {tagged}", result.stdout)

        git(self.fixture.upstream, "branch", abbreviated, self.fixture.baseline)
        result = self.fixture.run("status", "--to", abbreviated, upstream=self.url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(
            f"refs/heads/{abbreviated} and an object ID starting {abbreviated} both exist",
            result.stderr,
        )

    def test_the_upstream_copy_never_starts_background_maintenance(self):
        # A detached `git maintenance` or `gc --auto` started by the fetch can
        # still be writing objects/ when the temporary copy is removed.
        with tempfile.TemporaryDirectory() as workdir:
            mirror = template_update.prepare_mirror(self.url, ("main",), Path(workdir))
            for key, value in (
                ("gc.auto", "0"),
                ("maintenance.auto", "false"),
                ("core.fsmonitor", "false"),
                ("fetch.fsckObjects", "true"),
            ):
                with self.subTest(key=key):
                    self.assertEqual(git(mirror, "config", "--get", key).strip(), value)


class IgnoredRuntimeFileTests(unittest.TestCase):
    """Files Git ignores are not local edits to an upstream-managed path (#362)."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self._temporary.name))
        exclude = self.fixture.customer / ".git/info/exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        # `.git/info/exclude` rather than `.gitignore`: `.gitignore` is
        # upstream-managed, so a customer-only copy is itself a local edit.
        exclude.write_text("__pycache__/\n*.py[cod]\n.DS_Store\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _leave_runtime_files(self) -> None:
        customer = self.fixture.customer
        for relative, contents in (
            (".github/scripts/__pycache__/helper.cpython-314.pyc", b"synthetic cache"),
            (".github/scripts/stale.pyc", b"synthetic cache"),
            ("src/.DS_Store", b"\0\0\0\1Bud1"),
            ("docs/.DS_Store", b"\0\0\0\1Bud1"),
        ):
            path = customer / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
            self.assertTrue(git(customer, "check-ignore", relative).strip(), relative)

    def test_ignored_caches_and_finder_files_keep_an_exact_match(self):
        self._leave_runtime_files()
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"exact match: this tree was copied from {self.fixture.baseline}",
            result.stdout,
        )

    def test_an_untracked_source_file_still_differs(self):
        self._leave_runtime_files()
        write(self.fixture.customer, {".github/scripts/local_helper.py": "print(1)\n"})
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)

    def test_an_uncommitted_edit_to_a_tracked_file_still_differs(self):
        self._leave_runtime_files()
        write(self.fixture.customer, {".github/scripts/credential_bundles.py": "# ours\n"})
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)

    def test_a_deleted_tracked_file_still_differs(self):
        self._leave_runtime_files()
        (self.fixture.customer / "src/apply/api_target.rs").unlink()
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)

    def _outside_git(self):
        # Git stops looking for a repository at the fixture's own directory,
        # whatever happens to enclose the temporary directory.
        shutil.rmtree(self.fixture.customer / ".git")
        return mock.patch.dict(
            os.environ, {"GIT_CEILING_DIRECTORIES": str(self.fixture.customer.parent)}
        )

    def test_a_tree_outside_git_has_no_ignore_rules_to_apply(self):
        with self._outside_git():
            exact = self.fixture.run("detect-baseline")
            self.assertEqual(exact.returncode, 0, exact.stdout + exact.stderr)
            write(self.fixture.customer, {"src/.DS_Store": "finder\n"})
            extra = self.fixture.run("detect-baseline")
        self.assertEqual(extra.returncode, 1, extra.stdout + extra.stderr)
        self.assertIn("1 upstream-managed path(s) differ", extra.stdout)

    def test_the_git_probe_falls_back_to_a_walk_outside_a_repository(self):
        self._leave_runtime_files()
        with self._outside_git():
            paths = template_update._local_paths(self.fixture.customer)
        self.assertIn("src/main.rs", paths)
        self.assertIn("src/.DS_Store", paths)

    def test_detect_baseline_counts_a_local_link_without_following_it(self):
        path = self.fixture.customer / "src/main.rs"
        path.unlink()
        path.symlink_to("local-target.rs")
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)

    def test_git_probe_errors_other_than_non_repository_fail_closed(self):
        # A repository Git refuses to open is not a tree outside Git: walking
        # it instead would count every ignored cache as a local edit.
        with mock.patch.dict(
            os.environ,
            {
                "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "LC_ALL": "C",
            },
        ):
            # Git older than the ownership check ignores the variable and
            # opens the repository, which leaves nothing here to test.
            probe = subprocess.run(
                ["git", "rev-parse", "--is-inside-work-tree"],
                cwd=str(self.fixture.customer),
                check=False,
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0:
                self.skipTest(
                    "this Git does not honour GIT_TEST_ASSUME_DIFFERENT_OWNER"
                )
            with self.assertRaisesRegex(
                template_update.UpdateError,
                "git rev-parse failed.*(?:dubious ownership|unsafe repository)",
            ):
                template_update._local_paths(self.fixture.customer)


class AbandonedTemporaryTests(unittest.TestCase):
    """What an interrupted atomic write leaves behind, and who may remove it."""

    NAME = ".helper.py.template-update-0123456789abcdef"

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self._temporary.name))
        self.scripts = self.fixture.customer / ".github/scripts"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _leave(self, relative: str, *, age: int = 3600) -> Path:
        path = self.fixture.customer / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("incomplete\n", encoding="utf-8")
        then = path.stat().st_mtime - age
        os.utime(path, (then, then))
        return path

    def test_read_only_commands_report_but_keep_it(self):
        temporary = self._leave(f".github/scripts/{self.NAME}")
        for command in ("plan", "status", "detect-baseline"):
            with self.subTest(command=command):
                result = self.fixture.run(command)
                self.assertIn(f"found .github/scripts/{self.NAME}", result.stderr)
                self.assertTrue(temporary.exists())

    def test_apply_removes_an_old_one(self):
        temporary = self._leave(f".github/scripts/{self.NAME}")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"removed .github/scripts/{self.NAME}", result.stderr)
        self.assertFalse(os.path.lexists(temporary))

    def test_a_temporary_a_concurrent_sweep_already_removed_is_skipped(self):
        # Two writes can sweep the same stale temporary at once. The one that
        # loses the race finds the entry already unlinked and must skip it
        # rather than abort the run with a missing-file error.
        temporary = self._leave(f".github/scripts/{self.NAME}")
        real_unlink = os.unlink

        def vanish(name, *, dir_fd=None):
            real_unlink(name, dir_fd=dir_fd)
            raise FileNotFoundError(2, "No such file or directory", str(name))

        with mock.patch("os.unlink", side_effect=vanish):
            template_update._remove_stale_temporaries(
                self.fixture.customer, remove=True
            )
        self.assertFalse(os.path.lexists(temporary))

    def test_detect_baseline_write_removes_an_old_one(self):
        # Left in place it is an untracked file, so it spoils the exact match.
        temporary = self._leave(f"src/{self.NAME}")
        report = self.fixture.run("detect-baseline")
        self.assertEqual(report.returncode, 1, report.stdout + report.stderr)
        written = self.fixture.run("detect-baseline", "--write")
        self.assertEqual(written.returncode, 0, written.stdout + written.stderr)
        self.assertIn("exact match", written.stdout)
        self.assertFalse(os.path.lexists(temporary))

    def test_a_recent_one_may_belong_to_a_running_update_and_is_kept(self):
        temporary = self._leave(f".github/scripts/{self.NAME}", age=0)
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"left .github/scripts/{self.NAME} in place", result.stderr)
        self.assertTrue(temporary.exists())

    def test_only_a_regular_file_with_exactly_that_name_is_removed(self):
        outside = Path(self._temporary.name) / "outside.txt"
        outside.write_text("not ours\n", encoding="utf-8")
        then = outside.stat().st_mtime - 3600
        survivors = [
            self._leave(f".github/scripts/{name}")
            for name in (
                "helper.py.template-update-0123456789abcdef",
                # Use a distinct base name: case-insensitive filesystems
                # otherwise alias this survivor with the removable fixture.
                ".upper.py.template-update-0123456789ABCDEF",
                ".helper.py.template-update-0123456789abcde",
                ".helper.py.template-update-0123456789abcdef0",
                ".helper.py.template-update-0123456789abcdef.bak",
                ".template-update-0123456789abcdef",
            )
        ]
        directory = self.scripts / ".dir.template-update-0123456789abcdef"
        directory.mkdir()
        os.utime(directory, (then, then))
        link = self.scripts / ".link.template-update-0123456789abcdef"
        link.symlink_to(outside)
        os.utime(link, (then, then), follow_symlinks=False)
        removed = self._leave(f".github/scripts/{self.NAME}")

        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(os.path.lexists(removed))
        for path in survivors:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file())
        self.assertTrue(directory.is_dir())
        self.assertTrue(link.is_symlink())
        self.assertEqual(outside.read_text(encoding="utf-8"), "not ours\n")

    # Managed files that sit directly in a directory the recursive walk never
    # enters: the repository root, `.github/` and `.gitforgeops/`.
    BESIDE_FILES = (
        ".Cargo.toml.template-update-0123456789abcdef",
        ".README.md.template-update-0123456789abcdef",
        ".github/.ferrum-edge-checksums.txt.template-update-0123456789abcdef",
        ".github/.dependabot.yml.template-update-0123456789abcdef",
        ".gitforgeops/.smoke.example.yaml.template-update-0123456789abcdef",
        ".gitforgeops/.baseline.json.template-update-0123456789abcdef",
        ".gitforgeops-template-update-0123456789abcdef.tmp",
        ".github/.gitforgeops-template-update-0123456789abcdef.tmp",
    )

    def test_read_only_commands_report_one_beside_a_top_level_file(self):
        left = [self._leave(relative) for relative in self.BESIDE_FILES]
        for command in ("plan", "status", "detect-baseline"):
            with self.subTest(command=command):
                result = self.fixture.run(command)
                for relative in self.BESIDE_FILES:
                    self.assertIn(f"found {relative}", result.stderr)
        for path in left:
            self.assertTrue(path.is_file(), path)

    def test_apply_removes_an_old_one_beside_a_top_level_file(self):
        left = [self._leave(relative) for relative in self.BESIDE_FILES]
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative, path in zip(self.BESIDE_FILES, left):
            with self.subTest(path=relative):
                self.assertIn(f"removed {relative}", result.stderr)
                self.assertFalse(os.path.lexists(path))

    def test_detect_baseline_write_removes_an_old_one_beside_the_baseline(self):
        temporary = self._leave(".gitforgeops/.baseline.json.template-update-0123456789abcdef")
        written = self.fixture.run("detect-baseline", "--write")
        self.assertEqual(written.returncode, 0, written.stdout + written.stderr)
        self.assertFalse(os.path.lexists(temporary))

    def test_a_recent_one_beside_a_top_level_file_is_kept(self):
        temporary = self._leave(".Cargo.toml.template-update-0123456789abcdef", age=0)
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "left .Cargo.toml.template-update-0123456789abcdef in place", result.stderr
        )
        self.assertTrue(temporary.is_file())

    def test_beside_a_top_level_file_only_that_files_own_temporary_is_removed(self):
        # The directories holding top-level managed files also hold the
        # customer's own files, so only the name `write_local` gives one of
        # those managed files is touched, and nothing below them is walked.
        outside = Path(self._temporary.name) / "outside.txt"
        outside.write_text("not ours\n", encoding="utf-8")
        then = outside.stat().st_mtime - 3600
        survivors = [
            self._leave(relative)
            for relative in (
                ".notes.md.template-update-0123456789abcdef",
                ".gitforgeops/.config.yaml.template-update-0123456789abcdef",
                ".github/.CODEOWNERS.template-update-0123456789abcdef",
                "resources/.orders.yaml.template-update-0123456789abcdef",
                ".Cargo.toml.template-update-0123456789ABCDEF",
                "Cargo.toml.template-update-0123456789abcdef",
            )
        ]
        link = self.fixture.customer / ".README.md.template-update-fedcba9876543210"
        link.symlink_to(outside)
        os.utime(link, (then, then), follow_symlinks=False)
        directory = self.fixture.customer / ".Cargo.toml.template-update-fedcba9876543210"
        directory.mkdir()
        os.utime(directory, (then, then))

        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path in survivors:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file())
                self.assertNotIn(path.name, result.stderr)
        self.assertTrue(link.is_symlink())
        self.assertTrue(directory.is_dir())
        self.assertEqual(outside.read_text(encoding="utf-8"), "not ours\n")

    def test_a_nested_clone_does_not_stop_plan_or_apply(self):
        nested = self.fixture.customer / "src/vendor/lib"
        nested.mkdir(parents=True)
        init(nested)
        write(nested, {"lib.rs": "// vendored\n"})
        commit(nested, "vendored")
        inside = self._leave(f"src/vendor/lib/.git/{self.NAME}")
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")

        for command in ("plan", "apply"):
            with self.subTest(command=command):
                result = self.fixture.run(command)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")
        self.assertTrue(inside.exists())

    def test_a_nested_clone_is_one_local_difference_to_detect_baseline(self):
        nested = self.fixture.customer / "src/vendor/lib"
        nested.mkdir(parents=True)
        init(nested)
        write(nested, {"lib.rs": "// vendored\n"})
        commit(nested, "vendored")
        result = self.fixture.run("detect-baseline")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)


class ConfinementTests(unittest.TestCase):
    """Reads and writes stay on real files under the managed paths.

    Every refusal must leave the file outside untouched and the baseline where
    it was, so a refused update is never recorded as an adopted one.
    """

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self._temporary.name))
        self.outside = Path(self._temporary.name) / "outside"
        self.outside.mkdir()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_upstream_file_to_directory_transition_is_planned_and_applied(self):
        upstream_file = self.fixture.upstream / "docs/x"
        customer_file = self.fixture.customer / "docs/x"
        upstream_file.write_text("old\n", encoding="utf-8")
        customer_file.write_text("old\n", encoding="utf-8")
        baseline = commit(self.fixture.upstream, "add docs/x")
        template_update.Baseline(
            str(self.fixture.upstream), "main", baseline
        ).write(self.fixture.customer)
        upstream_file.unlink()
        (self.fixture.upstream / "docs/x").mkdir()
        (self.fixture.upstream / "docs/x/y").write_text("new\n", encoding="utf-8")
        target = commit(self.fixture.upstream, "turn docs/x into directory")

        plan = self.fixture.run("plan")
        self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # The file is gone: its path is now the real directory upstream made it.
        self.assertFalse(customer_file.is_symlink())
        self.assertTrue(customer_file.is_dir())
        self.assertEqual(sorted(path.name for path in customer_file.iterdir()), ["y"])
        self.assertEqual((self.fixture.customer / "docs/x/y").read_text(), "new\n")
        recorded = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(recorded["commit"], target)

    def test_a_directory_waits_while_the_file_it_replaces_is_in_conflict(self):
        (self.fixture.upstream / "docs/x").write_text("old\n", encoding="utf-8")
        (self.fixture.customer / "docs/x").write_text("ours\n", encoding="utf-8")
        baseline = commit(self.fixture.upstream, "add docs/x")
        template_update.Baseline(
            str(self.fixture.upstream), "main", baseline
        ).write(self.fixture.customer)
        (self.fixture.upstream / "docs/x").unlink()
        target = self.fixture.upstream_change(
            {"docs/x/y": "new\n", "src/main.rs": "// v2\n"}, "docs/x becomes a directory"
        )

        plan = self.fixture.run("plan")
        self.assertEqual(plan.returncode, 1, plan.stdout + plan.stderr)
        self.assertIn("CONFLICTS (2)", plan.stdout)
        self.assertIn("docs/x/y — upstream adds it under docs/x", plan.stdout)
        self.assertIn("resolve docs/x first", plan.stdout)

        # Reported as a conflict, not a refusal half-way through the writes.
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("refusing", result.stderr)
        self.assertIn("Baseline NOT advanced", result.stderr)
        self.assertEqual(self.fixture.read("docs/x"), "ours\n")
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")
        recorded = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(recorded["commit"], baseline)

        kept = self.fixture.run("apply", "--keep", "docs/x")
        self.assertEqual(kept.returncode, 1, kept.stdout + kept.stderr)
        self.assertIn("name this path with --keep as well", kept.stdout)

        # Keeping only the new file says why it waits: its parent is still
        # undecided, not a file anybody chose to keep.
        child = self.fixture.run("plan", "--keep", "docs/x/y")
        self.assertEqual(child.returncode, 1, child.stdout + child.stderr)
        self.assertIn("CONFLICTS (1)", child.stdout)
        self.assertIn(
            "docs/x/y — upstream adds it under docs/x, which upstream made a "
            "directory but which is in conflict here; not adopted, kept by --keep",
            child.stdout,
        )
        self.assertNotIn("stays a file", child.stdout)

        both = self.fixture.run("apply", "--keep", "docs/x", "--keep", "docs/x/y")
        self.assertEqual(both.returncode, 0, both.stdout + both.stderr)
        self.assertIn(
            "docs/x/y — upstream adds it under docs/x, which upstream made a "
            "directory but --keep keeps as a file here; not adopted, kept by --keep",
            both.stdout,
        )
        self.assertEqual(self.fixture.read("docs/x"), "ours\n")
        recorded = json.loads(self.fixture.read(".gitforgeops/baseline.json"))
        self.assertEqual(recorded["commit"], target)

        # The decision holds on the next runs, which still can be computed.
        for command in ("status", "plan", "apply"):
            with self.subTest(command=command):
                again = self.fixture.run(command)
                self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
                self.assertIn("docs/x/y — upstream did not change this file", again.stdout)
        self.assertEqual(self.fixture.read("docs/x"), "ours\n")

    def assert_refused(self, result: subprocess.CompletedProcess, message: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("refusing", result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )

    def test_a_linked_file_is_refused_rather_than_written_through(self):
        outside = self.outside / "customer-owned.txt"
        original = self.fixture.read("src/main.rs")
        outside.write_text(original, encoding="utf-8")
        destination = self.fixture.customer / "src/main.rs"
        destination.unlink()
        destination.symlink_to(outside)
        self.fixture.upstream_change({"src/main.rs": "// upstream v2\n"}, "v2")

        for command in ("plan", "status", "apply"):
            with self.subTest(command=command):
                self.assert_refused(
                    self.fixture.run(command), "src/main.rs is a symbolic link"
                )
        self.assertEqual(outside.read_text(encoding="utf-8"), original)
        self.assertTrue(destination.is_symlink())

    def test_a_link_into_customer_owned_data_is_refused(self):
        # The same bytes as upstream's baseline copy, so a comparison made
        # through the link would read it as an untouched file to update.
        ledger = self.fixture.customer / ".state/production.json"
        docs = "docs/github-launch-controls.md"
        ledger.write_text(self.fixture.read(docs), encoding="utf-8")
        (self.fixture.customer / docs).unlink()
        (self.fixture.customer / docs).symlink_to("../.state/production.json")
        self.fixture.upstream_change({docs: "# controls v2\n"}, "v2")

        self.assert_refused(self.fixture.run("apply"), f"{docs} is a symbolic link")
        self.assertEqual(ledger.read_text(encoding="utf-8"), "# controls v1\n")

    def test_a_linked_parent_directory_is_refused(self):
        real = self.outside / "apply"
        real.mkdir()
        original = self.fixture.read("src/apply/api_target.rs")
        (real / "api_target.rs").write_text(original, encoding="utf-8")
        shutil.rmtree(self.fixture.customer / "src/apply")
        (self.fixture.customer / "src/apply").symlink_to(real, target_is_directory=True)
        self.fixture.upstream_change({"src/apply/api_target.rs": "// v2\n"}, "v2")

        self.assert_refused(self.fixture.run("apply"), "src/apply is a symbolic link")
        self.assertEqual((real / "api_target.rs").read_text(encoding="utf-8"), original)
        self.assertEqual(sorted(path.name for path in real.iterdir()), ["api_target.rs"])

    def test_a_linked_top_level_directory_holding_a_stale_temporary_is_refused(self):
        # The sweep opens `.github` and `.gitforgeops` directly for the
        # temporaries beside their managed files. A link there must be refused
        # rather than followed, so nothing outside the repository is swept.
        real = self.outside / "github"
        real.mkdir()
        (real / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")
        temporary = real / ".dependabot.yml.template-update-0123456789abcdef"
        temporary.write_text("incomplete\n", encoding="utf-8")
        then = temporary.stat().st_mtime - 3600
        os.utime(temporary, (then, then))
        shutil.rmtree(self.fixture.customer / ".github")
        (self.fixture.customer / ".github").symlink_to(real, target_is_directory=True)
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")

        self.assert_refused(self.fixture.run("apply"), ".github is a symbolic link")
        self.assertEqual(temporary.read_text(encoding="utf-8"), "incomplete\n")

    def test_a_dangling_link_at_an_added_path_is_refused(self):
        created = self.outside / "created-by-update.rs"
        (self.fixture.customer / "src/new.rs").symlink_to(created)
        self.fixture.upstream_change({"src/new.rs": "// new upstream file\n"}, "v2")

        self.assert_refused(self.fixture.run("apply"), "src/new.rs is a symbolic link")
        self.assertFalse(created.exists())

    def test_a_linked_file_upstream_deletes_is_refused(self):
        outside = self.outside / "kept.rs"
        outside.write_text(self.fixture.read("src/apply/api_target.rs"), encoding="utf-8")
        destination = self.fixture.customer / "src/apply/api_target.rs"
        destination.unlink()
        destination.symlink_to(outside)
        (self.fixture.upstream / "src/apply/api_target.rs").unlink()
        self.fixture.upstream_change({}, "upstream removed a file")

        self.assert_refused(
            self.fixture.run("apply"), "src/apply/api_target.rs is a symbolic link"
        )
        self.assertTrue(outside.exists())
        self.assertTrue(destination.is_symlink())

    def test_a_linked_baseline_record_is_refused(self):
        outside = self.outside / "baseline.json"
        recorded = self.fixture.customer / ".gitforgeops/baseline.json"
        original = recorded.read_text(encoding="utf-8")
        outside.write_text(original, encoding="utf-8")
        recorded.unlink()
        recorded.symlink_to(outside)
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")

        for command in ("identify", "apply"):
            with self.subTest(command=command):
                result = (
                    self.fixture.run_identify()
                    if command == "identify"
                    else self.fixture.run(command)
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(
                    ".gitforgeops/baseline.json is a symbolic link", result.stderr
                )
        self.assertEqual(outside.read_text(encoding="utf-8"), original)
        self.assertNotEqual(self.fixture.read("src/main.rs"), "// v2\n")

    def test_detect_baseline_counts_a_link_instead_of_reading_through_it(self):
        # The target holds upstream's exact bytes, so a comparison made through
        # the link would report an exact match and record the baseline.
        outside = self.outside / "main.rs"
        original = self.fixture.read("src/main.rs")
        outside.write_text(original, encoding="utf-8")
        destination = self.fixture.customer / "src/main.rs"
        destination.unlink()
        destination.symlink_to(outside)
        recorded = self.fixture.customer / ".gitforgeops/baseline.json"
        before = recorded.read_bytes()

        result = self.fixture.run("detect-baseline", "--write")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("1 upstream-managed path(s) differ", result.stdout)
        self.assertNotIn("exact match", result.stdout)
        self.assertEqual(recorded.read_bytes(), before)
        self.assertEqual(outside.read_text(encoding="utf-8"), original)
        self.assertTrue(destination.is_symlink())
        self.assertEqual(os.readlink(destination), str(outside))

    def test_an_upstream_link_is_not_adopted_as_a_file(self):
        (self.fixture.upstream / "docs/link.md").symlink_to("github-launch-controls.md")
        self.fixture.upstream_change({}, "upstream ships a link")

        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("docs/link.md as a symbolic link", result.stderr)
        self.assertFalse(os.path.lexists(self.fixture.customer / "docs/link.md"))

    def test_a_hard_link_is_replaced_rather_than_written_through(self):
        outside = self.outside / "shared.rs"
        original = self.fixture.read("src/main.rs")
        outside.write_text(original, encoding="utf-8")
        destination = self.fixture.customer / "src/main.rs"
        destination.unlink()
        os.link(outside, destination)
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")

        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")
        self.assertEqual(outside.read_text(encoding="utf-8"), original)
        self.assertNotEqual(destination.stat().st_ino, outside.stat().st_ino)

    def test_an_executable_upstream_file_arrives_executable(self):
        script = self.fixture.upstream / ".github/scripts/new_helper.sh"
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        script.chmod(0o755)
        self.fixture.upstream_change({}, "upstream adds a helper")

        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        adopted = self.fixture.customer / ".github/scripts/new_helper.sh"
        self.assertEqual(adopted.read_text(encoding="utf-8"), "#!/bin/sh\n")
        self.assertTrue(adopted.stat().st_mode & 0o100)
        leftovers = [
            path.name
            for path in adopted.parent.iterdir()
            if "template-update" in path.name
        ]
        self.assertEqual(leftovers, [])

    def test_paths_that_do_not_normalize_inside_the_root_are_refused(self):
        root = self.fixture.customer
        for path in (
            "../outside/escaped.txt",
            "src/../../outside/escaped.txt",
            "/tmp/escaped.txt",
            "src//main.rs",
            "src/./main.rs",
            "",
        ):
            with self.subTest(path=path):
                with self.assertRaises(template_update.UpdateError):
                    template_update.write_local(root, path, b"escaped\n")
                with self.assertRaises(template_update.UpdateError):
                    template_update.read_local(root, path)
        self.assertEqual(list(self.outside.iterdir()), [])


class PathShapeTests(unittest.TestCase):
    """A file that becomes a directory, or the reverse, and how a run resumes.

    The baseline may advance only past what was adopted or decided, and every
    state an interrupted or partly resolved update leaves has to be one the
    next run can plan from (#881).
    """

    FILE_MODE = "true"
    # More than any case here changes, so a run that never finishes is noticed.
    MOST_STEPS = 20

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.count = 0
        self.fixture = self.new_fixture()

    def new_fixture(self) -> Fixture:
        self.count += 1
        directory = self.root / str(self.count)
        directory.mkdir()
        fixture = Fixture(directory)
        git(fixture.customer, "config", "core.fileMode", self.FILE_MODE)
        return fixture

    def shared(self, fixture: Fixture, files: dict[str, str]) -> str:
        """Files both sides hold at the recorded baseline."""
        baseline = fixture.upstream_change(files, "shared files")
        write(fixture.customer, files)
        template_update.Baseline(str(fixture.upstream), "main", baseline).write(
            fixture.customer
        )
        commit(fixture.customer, "shared files")
        return baseline

    def recorded(self, fixture: Fixture) -> str:
        return json.loads(fixture.read(".gitforgeops/baseline.json"))["commit"]

    def assert_ok(self, result: subprocess.CompletedProcess, code: int = 0) -> None:
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("template update failed", result.stderr)

    def file_to_directory(self, fixture: Fixture, extra: dict[str, str] | None = None) -> str:
        (fixture.upstream / "docs/x").unlink()
        return fixture.upstream_change(
            {"docs/x/y": "new\n", **(extra or {})}, "docs/x becomes a directory"
        )

    def directory_to_file(self, fixture: Fixture, extra: dict[str, str] | None = None) -> str:
        shutil.rmtree(fixture.upstream / "docs/x")
        return fixture.upstream_change(
            {"docs/x": "file\n", **(extra or {})}, "docs/x becomes a file"
        )

    def test_an_adopted_directory_is_recognized_when_a_conflict_is_kept(self):
        baseline = self.shared(self.fixture, {"docs/x": "old\n"})
        self.fixture.customer_change({"src/main.rs": "local\n"})
        target = self.file_to_directory(self.fixture, {"src/main.rs": "upstream\n"})

        self.assert_ok(self.fixture.run("apply"), 1)
        self.assertEqual(self.fixture.read("docs/x/y"), "new\n")
        self.assertEqual(self.recorded(self.fixture), baseline)
        for command in ("status", "plan"):
            self.assert_ok(self.fixture.run(command), int(command == "plan"))

        self.assert_ok(self.fixture.run("apply", "--keep", "src/main.rs"))
        self.assertEqual(self.recorded(self.fixture), target)
        self.assertEqual(self.fixture.read("src/main.rs"), "local\n")
        self.assertIn("Nothing to adopt", self.fixture.run("status").stdout)

    def test_a_directory_that_becomes_a_file_is_adopted(self):
        baseline = self.shared(
            self.fixture, {"docs/x/y": "old\n", "docs/x/deep/z": "old\n"}
        )
        self.fixture.customer_change({"src/main.rs": "local\n"})
        target = self.directory_to_file(self.fixture, {"src/main.rs": "upstream\n"})

        self.assert_ok(self.fixture.run("plan"), 1)
        self.assert_ok(self.fixture.run("apply"), 1)
        self.assertEqual(self.fixture.read("docs/x"), "file\n")
        self.assertEqual(self.recorded(self.fixture), baseline)
        self.assert_ok(self.fixture.run("apply", "--keep", "src/main.rs"))
        self.assertEqual(self.recorded(self.fixture), target)
        self.assertIn("Nothing to adopt", self.fixture.run("status").stdout)

    def test_a_file_waits_while_the_directory_it_replaces_still_holds_something(self):
        # An edited upstream file, a file of the customer's own, and one Git
        # ignores: none of them may be deleted to make room.
        for name, prepare, conflicts in (
            ("edited", {"docs/x/y": "ours\n"}, ["docs/x", "docs/x/y"]),
            ("added", {"docs/x/own": "ours\n"}, ["docs/x"]),
            ("ignored", {"docs/x/.DS_Store": "ours\n"}, ["docs/x"]),
        ):
            with self.subTest(name):
                fixture = self.new_fixture()
                baseline = self.shared(
                    fixture, {"docs/x/y": "old\n", ".gitignore": ".DS_Store\n"}
                )
                write(fixture.customer, prepare)
                target = self.directory_to_file(fixture)
                (held,) = prepare

                applied = fixture.run("apply")
                self.assert_ok(applied, 1)
                self.assertIn(f"CONFLICTS ({len(conflicts)})", applied.stdout)
                self.assertIn(f"still holds {held}", applied.stdout)
                self.assertEqual(fixture.read(held), "ours\n")
                self.assertEqual(self.recorded(fixture), baseline)

                keep = [f"--keep={path}" for path in conflicts]
                self.assert_ok(fixture.run("apply", *keep))
                self.assertEqual(fixture.read(held), "ours\n")
                self.assertEqual(self.recorded(fixture), target)
                for command in ("status", "plan"):
                    self.assert_ok(fixture.run(command))

                # A later upstream change to the path is reported, not lost.
                fixture.upstream_change({"docs/x": "file v2\n"}, "docs/x v2")
                later = fixture.run("apply")
                self.assert_ok(later, 1)
                self.assertIn("docs/x — ", later.stdout)
                self.assertEqual(self.recorded(fixture), target)

                # Taking upstream's version by hand resolves it.
                shutil.rmtree(fixture.customer / "docs/x")
                write(fixture.customer, {"docs/x": "file v2\n"})
                self.assert_ok(fixture.run("apply"))

    def test_a_new_file_below_a_file_of_ones_own_is_a_conflict(self):
        write(self.fixture.customer, {"docs/x": "ours\n"})
        target = self.fixture.upstream_change(
            {"docs/x/y": "new\n", "src/main.rs": "// v2\n"}, "add docs/x/y"
        )
        applied = self.fixture.run("apply")
        self.assert_ok(applied, 1)
        self.assertIn("a file of your own here", applied.stdout)
        self.assertEqual(self.fixture.read("src/main.rs"), "// v2\n")
        self.assertEqual(self.recorded(self.fixture), self.fixture.baseline)

        self.assert_ok(self.fixture.run("apply", "--keep", "docs/x/y"))
        self.assertEqual(self.fixture.read("docs/x"), "ours\n")
        self.assertEqual(self.recorded(self.fixture), target)
        self.assert_ok(self.fixture.run("status"))

        # A file upstream adds there later is reported as well.
        self.fixture.upstream_change({"docs/x/z": "new\n"}, "add docs/x/z")
        self.assertIn("docs/x/z — ", self.fixture.run("status").stdout)
        self.assert_ok(self.fixture.run("apply"), 1)
        self.assertEqual(self.recorded(self.fixture), target)

    def test_a_link_in_a_replaced_directory_is_never_followed_or_removed(self):
        self.shared(self.fixture, {"docs/x/y": "old\n"})
        outside = self.root / "outside"
        write(outside, {"kept": "outside\n"})
        (self.fixture.customer / "docs/x/link").symlink_to(outside)
        self.directory_to_file(self.fixture)
        result = self.fixture.run("apply")
        self.assert_ok(result, 1)
        self.assertIn("still holds docs/x/link", result.stdout)
        self.assertEqual((outside / "kept").read_text(encoding="utf-8"), "outside\n")

    def docs(self, repo: Path) -> dict[str, str]:
        # A temporary file the interruption left behind is swept once it is old
        # enough (`AbandonedTemporaryTests`); it is not part of the result.
        return {
            path.relative_to(repo).as_posix(): path.read_text(encoding="utf-8")
            for path in (repo / "docs").rglob("*")
            if path.is_file() and "template-update-" not in path.name
        }

    def interrupted_apply(self, fixture: Fixture, steps: int) -> bool:
        """Run `apply`, stopping before filesystem change `steps + 1`.

        False when it finished with fewer changes than that. Any failure but
        the injected one fails the test.
        """
        done = 0
        injected = False

        def limited(function):
            def call(*args, **kwargs):
                nonlocal done, injected
                if done == steps:
                    injected = True
                    raise OSError("interrupted")
                done += 1
                return function(*args, **kwargs)

            return call

        output = io.StringIO()
        with (
            mock.patch.object(template_update.os, "unlink", limited(os.unlink)),
            mock.patch.object(template_update.os, "rmdir", limited(os.rmdir)),
            mock.patch.object(template_update.os, "rename", limited(os.rename)),
            mock.patch.object(template_update.os, "link", limited(os.link)),
            # Confinement support is decided on the real functions.
            mock.patch.object(template_update, "require_confinement_support"),
            # The throwaway upstream copy is removed through the same calls.
            mock.patch.object(
                template_update.tempfile,
                "TemporaryDirectory",
                lambda: contextlib.nullcontext(str(self.scratch())),
            ),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            code = template_update.main(
                ["--repo-root", str(fixture.customer), "apply", f"--upstream={fixture.upstream}"]
            )
        self.assertEqual(code != 0, injected, output.getvalue())
        if injected:
            self.assertIn("template update failed: interrupted", output.getvalue())
        return injected

    def scratch(self) -> Path:
        self.count += 1
        path = self.root / f"scratch-{self.count}"
        path.mkdir()
        return path

    def test_an_interrupted_apply_resumes_from_every_stop_point(self):
        for name, before, change in (
            ("file to directory", {"docs/x": "old\n"}, self.file_to_directory),
            (
                "directory to file",
                {"docs/x/y": "old\n", "docs/x/deep/z": "old\n"},
                self.directory_to_file,
            ),
        ):
            fixture = self.new_fixture()
            baseline = self.shared(fixture, before)
            target = change(fixture, {"src/main.rs": "// v2\n"})
            untouched = self.root / f"untouched-{self.count}"
            fixture.customer.rename(untouched)
            for steps in range(self.MOST_STEPS):
                shutil.rmtree(fixture.customer, ignore_errors=True)
                shutil.copytree(untouched, fixture.customer)
                interrupted = self.interrupted_apply(fixture, steps)
                with self.subTest(name, steps=steps):
                    if interrupted:
                        self.assertEqual(self.recorded(fixture), baseline)
                        self.assert_ok(fixture.run("status"))
                        self.assert_ok(fixture.run("apply"))
                    self.assertEqual(self.recorded(fixture), target)
                    self.assertEqual(
                        self.docs(fixture.customer), self.docs(fixture.upstream)
                    )
                    self.assertEqual(fixture.read("src/main.rs"), "// v2\n")
                if not interrupted:
                    break
            else:
                self.fail(f"{name}: still not done after {self.MOST_STEPS} changes")
            self.assertGreaterEqual(steps, 4, name)

    def test_detect_baseline_reads_an_uncommitted_swap(self):
        for before, change in (
            ({"docs/x": "old\n"}, self.file_to_directory),
            ({"docs/x/y": "old\n"}, self.directory_to_file),
        ):
            with self.subTest(before=before):
                fixture = self.new_fixture()
                self.shared(fixture, before)
                target = change(fixture)
                self.assert_ok(fixture.run("apply"))
                detected = fixture.run("detect-baseline")
                self.assert_ok(detected)
                self.assertIn(f"exact match: this tree was copied from {target}", detected.stdout)


class PathShapeWithoutFileModeTests(PathShapeTests):
    """The same, in a repository whose Git ignores the executable bit."""

    FILE_MODE = "false"


class UpstreamModeTests(unittest.TestCase):
    """An upstream executable-bit change is adopted or reported, never lost (#888)."""

    TOOL = ".github/scripts/tool.sh"

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.fixture = Fixture(Path(self._temporary.name))

    def file_mode(self, value: str) -> None:
        git(self.fixture.customer, "config", "core.fileMode", value)

    def adopt_tool(self, mode: int = 0o644) -> str:
        write(self.fixture.upstream, {self.TOOL: "#!/bin/sh\n"})
        (self.fixture.upstream / self.TOOL).chmod(mode)
        target = commit(self.fixture.upstream, "add a tool")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commit(self.fixture.customer, "adopt the tool")
        return target

    def upstream_mode(self, mode: int, files: dict[str, str] | None = None) -> str:
        write(self.fixture.upstream, files or {})
        (self.fixture.upstream / self.TOOL).chmod(mode)
        return commit(self.fixture.upstream, "change the mode")

    def staged_mode(self) -> str:
        git(self.fixture.customer, "add", "-A")
        return git(self.fixture.customer, "ls-files", "-s", self.TOOL).split()[0]

    def recorded(self) -> str:
        return json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"]

    def test_with_file_mode_the_change_is_adopted_and_staged(self):
        self.file_mode("true")
        self.adopt_tool()
        for files in (None, {self.TOOL: "#!/bin/sh\n# v2\n"}):
            with self.subTest(files=files):
                (self.fixture.upstream / self.TOOL).chmod(0o644)
                target = self.upstream_mode(0o755, files)
                result = self.fixture.run("apply")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.recorded(), target)
                self.assertEqual(self.staged_mode(), "100755")

    def test_without_file_mode_the_baseline_waits_for_the_index(self):
        self.file_mode("false")
        baseline = self.adopt_tool()
        for mode, flag, git_mode, files in (
            (0o755, "+x", "100755", None),
            (0o644, "-x", "100644", {self.TOOL: "#!/bin/sh\n# v2\n"}),
            (0o755, "+x", "100755", {self.TOOL: "#!/bin/sh\n# v3\n"}),
        ):
            with self.subTest(mode=git_mode, files=files):
                target = self.upstream_mode(mode, files)
                command = f"git --literal-pathspecs add --chmod={flag} -- {self.TOOL}"

                planned = self.fixture.run("plan", "--format", "json")
                self.assertEqual(planned.returncode, 0, planned.stderr)
                document = json.loads(planned.stdout)
                self.assertEqual(document["index_updates"], [command])
                (change,) = [
                    entry for entry in document["changes"] if entry["path"] == self.TOOL
                ]
                self.assertEqual(change["action"], template_update.ADOPT)

                # Repeating `apply`, or staging without the mode, is not enough.
                for _ in range(2):
                    result = self.fixture.run("apply")
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(command, result.stdout)
                    self.assertIn("Baseline NOT advanced", result.stderr)
                    self.assertEqual(self.recorded(), baseline)
                    self.assertNotEqual(self.staged_mode(), git_mode)
                self.assertEqual(
                    self.fixture.read(self.TOOL),
                    (self.fixture.upstream / self.TOOL).read_text(encoding="utf-8"),
                )

                subprocess.run(
                    command, shell=True, cwd=self.fixture.customer, check=True
                )
                result = self.fixture.run("apply")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.recorded(), target)
                self.assertEqual(self.staged_mode(), git_mode)
                commit(self.fixture.customer, "adopt the mode")
                baseline = target

    def test_a_new_executable_file_needs_its_mode_recorded_too(self):
        self.file_mode("false")
        self.fixture.upstream_change({"docs/x": "old\n"}, "add docs/x")
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        commit(self.fixture.customer, "adopt docs/x")
        # The hardest place for the index: below what it still calls a file.
        (self.fixture.upstream / "docs/x").unlink()
        write(self.fixture.upstream, {"docs/x/a tool.sh": "#!/bin/sh\n"})
        (self.fixture.upstream / "docs/x/a tool.sh").chmod(0o755)
        target = commit(self.fixture.upstream, "add an executable")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        command = "git --literal-pathspecs add --chmod=+x -- 'docs/x/a tool.sh'"
        self.assertIn(command, result.stdout)
        subprocess.run(command, shell=True, cwd=self.fixture.customer, check=True)
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.recorded(), target)

    def index_state(self) -> tuple[dict, subprocess.CompletedProcess]:
        planned = json.loads(self.fixture.run("plan", "--format", "json").stdout)
        return planned, self.fixture.run("apply")

    def assert_waits(self, result: subprocess.CompletedProcess, message: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Baseline NOT advanced", result.stderr)
        self.assertIn(message, result.stdout)

    def test_a_printed_command_changes_only_the_file_it_names(self):
        self.file_mode("false")
        write(
            self.fixture.upstream,
            {"docs/tool*.sh": "#!/bin/sh\n", "docs/tool-other.sh": "other\n"},
        )
        (self.fixture.upstream / "docs/tool*.sh").chmod(0o755)
        target = commit(self.fixture.upstream, "a name that is also a pattern")
        write(self.fixture.customer, {"docs/tool-local.sh": "ours\n"})
        document, applied = self.index_state()
        self.assert_waits(applied, "")
        (command,) = document["index_updates"]
        subprocess.run(command, shell=True, cwd=self.fixture.customer, check=True)
        staged = git(self.fixture.customer, "diff", "--cached", "--name-only")
        self.assertEqual(staged.split("\n"), ["docs/tool*.sh", ""])
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        self.assertEqual(self.recorded(), target)

    def test_a_file_missing_from_the_index_is_its_own_case(self):
        # Without an entry nothing records the target's mode, even when that
        # is the ordinary one.
        self.file_mode("false")
        baseline = self.adopt_executable()
        git(self.fixture.customer, "rm", "--cached", "--quiet", self.TOOL)
        target = self.upstream_mode(0o644)
        document, applied = self.index_state()
        self.assert_waits(applied, "it is not in Git's index yet")
        self.assertEqual(self.recorded(), baseline)
        (command,) = document["index_updates"]
        self.assertIn("--chmod=-x", command)
        subprocess.run(command, shell=True, cwd=self.fixture.customer, check=True)
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        self.assertEqual(self.recorded(), target)

    def adopt_executable(self) -> str:
        """The tool at mode 100755 on both sides and in the index."""
        write(self.fixture.upstream, {self.TOOL: "#!/bin/sh\n"})
        (self.fixture.upstream / self.TOOL).chmod(0o755)
        target = commit(self.fixture.upstream, "add an executable tool")
        self.assertEqual(self.fixture.run("apply").returncode, 1)
        git(self.fixture.customer, "add", "--chmod=+x", self.TOOL)
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        commit(self.fixture.customer, "adopt the tool")
        return target

    def test_a_staged_edit_is_never_replaced_by_a_printed_command(self):
        self.file_mode("false")
        baseline = self.adopt_tool()
        target = self.upstream_mode(0o755)
        write(self.fixture.customer, {self.TOOL: "staged edit\n"})
        git(self.fixture.customer, "add", self.TOOL)
        write(self.fixture.customer, {self.TOOL: "#!/bin/sh\n"})
        document, applied = self.index_state()
        self.assert_waits(applied, "holds a staged edit")
        self.assertEqual(document["index_updates"], [])
        self.assertEqual(document["index_staged"], [self.TOOL])
        self.assertNotIn("--chmod", applied.stdout)
        detected = self.fixture.run("detect-baseline")
        self.assertNotIn("--chmod", detected.stdout)
        self.assertEqual(self.recorded(), baseline)
        self.assertEqual(git(self.fixture.customer, "show", f":{self.TOOL}"), "staged edit\n")

        # Once it is committed the command loses nothing.
        git(self.fixture.customer, "commit", "--quiet", "-m", "the edit")
        (command,) = self.index_state()[0]["index_updates"]
        subprocess.run(command, shell=True, cwd=self.fixture.customer, check=True)
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        self.assertEqual(self.recorded(), target)

    def test_an_unfinished_merge_is_its_own_case(self):
        self.file_mode("false")
        baseline = self.adopt_executable()
        blob = git(self.fixture.customer, "rev-parse", f":{self.TOOL}").strip()
        git(self.fixture.customer, "rm", "--cached", "--quiet", self.TOOL)
        stages = "".join(
            f"100755 {blob} {stage}\t{self.TOOL}\n" for stage in (1, 2, 3)
        )
        subprocess.run(
            ["git", "update-index", "--index-info"],
            cwd=self.fixture.customer,
            input=stages,
            text=True,
            check=True,
        )
        self.upstream_mode(0o644)
        document, applied = self.index_state()
        self.assert_waits(applied, "Git's index holds an unfinished merge of it")
        # `git add` would settle the merge as a side effect, so it is not offered.
        self.assertEqual(document["index_updates"], [])
        self.assertEqual(document["index_unmerged"], [self.TOOL])
        self.assertNotIn("--chmod", applied.stdout)
        self.assertEqual(self.recorded(), baseline)

    def test_a_new_executable_the_ignore_rules_cover_can_be_staged_on_purpose(self):
        self.file_mode("false")
        self.fixture.customer_change({".git/info/exclude": "*.sh\n", "docs/own": "x\n"})
        write(self.fixture.upstream, {self.TOOL: "#!/bin/sh\n"})
        (self.fixture.upstream / self.TOOL).chmod(0o755)
        target = commit(self.fixture.upstream, "add a tool")
        document, applied = self.index_state()
        self.assert_waits(applied, "your ignore rules cover it")
        (command,) = document["index_updates"]
        self.assertIn(" add --force --chmod=+x -- ", command)
        subprocess.run(command, shell=True, cwd=self.fixture.customer, check=True)
        self.assertEqual(self.fixture.run("apply").returncode, 0)
        self.assertEqual(self.recorded(), target)

    def test_local_noise_is_still_ignored_without_file_mode(self):
        self.file_mode("false")
        self.adopt_tool()
        # Neither the work tree's bit nor an older mode in the index matters
        # to an update that does not change the mode.
        (self.fixture.customer / self.TOOL).chmod(0o755)
        self.assertNotIn("Preserved local edits", self.fixture.run("status").stdout)
        git(self.fixture.customer, "update-index", "--chmod=+x", self.TOOL)
        target = self.fixture.upstream_change({self.TOOL: "#!/bin/sh\n# v2\n"}, "v2")
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.recorded(), target)

    def test_a_kept_file_reports_the_mode_it_did_not_take(self):
        for value in ("true", "false"):
            with self.subTest(file_mode=value):
                self.file_mode(value)
                (self.fixture.upstream / "src/main.rs").chmod(0o644)
                self.fixture.upstream_change({"src/main.rs": f"// {value}\n"}, "base")
                self.assertEqual(self.fixture.run("apply").returncode, 0)
                self.fixture.customer_change({"src/main.rs": "// ours\n"})
                (self.fixture.upstream / "src/main.rs").chmod(0o755)
                self.fixture.upstream_change({"src/main.rs": f"// {value} 2\n"}, "v2")
                for arguments in (("apply",), ("apply", "--keep", "src/main.rs")):
                    result = self.fixture.run(*arguments)
                    self.assertIn("upstream also made it executable", result.stdout)
                self.assertEqual(result.returncode, 0, result.stderr)
                write(self.fixture.customer, {"src/main.rs": f"// {value} 2\n"})
                commit(self.fixture.customer, "take the contents after all")

    def test_detect_baseline_reports_modes_its_match_does_not_count(self):
        self.adopt_tool()
        self.upstream_mode(0o755)
        for value, command in (
            ("true", f"chmod +x -- {self.TOOL}"),
            ("false", f"git --literal-pathspecs add --chmod=+x -- {self.TOOL}"),
        ):
            with self.subTest(file_mode=value):
                self.file_mode(value)
                result = self.fixture.run("detect-baseline")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("1 file(s) differ", result.stdout)
                self.assertIn(command, result.stdout)

    def test_outside_git_the_executable_bit_itself_counts(self):
        self.adopt_tool()
        shutil.rmtree(self.fixture.customer / ".git")
        home = Path(self._temporary.name) / "home"
        write(home, {"config": "[core]\n\tfileMode = false\n"})
        target = self.upstream_mode(0o755)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(home / "config")}):
            result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.fixture.customer / self.TOOL).stat().st_mode & 0o100)
        self.assertEqual(self.recorded(), target)


def ignores_case(directory: Path) -> bool:
    (directory / "case-probe").touch()
    try:
        return (directory / "CASE-PROBE").exists()
    finally:
        (directory / "case-probe").unlink()


class CaseAliasTests(unittest.TestCase):
    """Two names that are one file here stop the update before it starts."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.ignores_case = ignores_case(self.root)
        self.fixture = Fixture(self.root)

    def upstream_tree(self, files: dict[str, str], remove: tuple[str, ...] = ()) -> str:
        """Commit to upstream through the index, which keeps every spelling."""
        upstream = self.fixture.upstream
        git(upstream, "config", "core.ignoreCase", "false")
        for path in remove:
            git(upstream, "rm", "--cached", "--quiet", "--", path)
        for path, content in files.items():
            blob = subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=upstream,
                input=content,
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
            git(upstream, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
        git(upstream, "commit", "--quiet", "-m", "upstream")
        return git(upstream, "rev-parse", "HEAD").strip()

    def shared(self, files: dict[str, str]) -> str:
        baseline = self.upstream_tree(files)
        write(self.fixture.customer, files)
        template_update.Baseline(str(self.fixture.upstream), "main", baseline).write(
            self.fixture.customer
        )
        commit(self.fixture.customer, "shared")
        return baseline

    def contents(self) -> dict[str, bytes]:
        return {
            path.relative_to(self.fixture.customer).as_posix(): path.read_bytes()
            for path in self.fixture.customer.rglob("*")
            if path.is_file() and ".git" not in path.relative_to(self.fixture.customer).parts
        }

    def recorded(self) -> str:
        return json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"]

    def assert_refused(self, *names: str) -> None:
        before = self.contents()
        for command in ("status", "plan", "apply"):
            result = self.fixture.run(command)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("one and the same name", result.stderr)
            for name in names:
                self.assertIn(name, result.stderr)
        self.assertEqual(self.contents(), before)

    def assert_adopted(self, target: str, files: dict[str, str]) -> None:
        result = self.fixture.run("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.recorded(), target)
        contents = self.contents()
        for path, content in files.items():
            self.assertEqual(contents[path], content.encode("utf-8"))

    def test_two_spellings_upstream(self):
        # Without the check, `docs/X/y` passes for adopted because `docs/x/y`
        # is found in its place, and is then removed as `docs/x/y`.
        baseline = self.shared({"docs/x/y": "same\n"})
        after = {"docs/x": "file\n", "docs/X/y": "same\n"}
        target = self.upstream_tree(after, remove=("docs/x/y",))
        if self.ignores_case:
            self.assert_refused("docs/x", "docs/X")
            self.assertEqual(self.recorded(), baseline)
        else:
            self.assert_adopted(target, after)

    def test_two_new_spellings_upstream(self):
        after = {"docs/new/Read": "one\n", "docs/new/read": "two\n"}
        target = self.upstream_tree(after)
        if self.ignores_case:
            self.assert_refused("docs/new/Read", "docs/new/read")
        else:
            self.assert_adopted(target, after)

    def test_a_file_of_ones_own_under_another_spelling(self):
        write(self.fixture.customer, {"docs/Guide/own.md": "ours\n"})
        after = {"docs/guide/new.md": "new\n"}
        target = self.upstream_tree(after)
        if self.ignores_case:
            self.assert_refused("docs/guide", "docs/Guide")
            # What the message says to do is enough.
            os.rename(
                self.fixture.customer / "docs/Guide", self.fixture.customer / "docs/guide"
            )
        self.assert_adopted(target, after)

    def test_a_rename_that_changes_only_case(self):
        self.shared({"docs/Guide.md": "one\n", "docs/Old/gone.md": "two\n"})
        after = {"docs/guide.md": "one\n", "docs/old/kept.md": "three\n"}
        target = self.upstream_tree(after, remove=("docs/Guide.md", "docs/Old/gone.md"))
        if self.ignores_case:
            docs = self.fixture.customer / "docs"
            self.assert_refused("docs/Guide.md", "docs/guide.md")
            os.rename(docs / "Guide.md", docs / "guide.md")
            self.assert_refused("docs/Old", "docs/old")
            # The rename takes along a file upstream removed. It is reported,
            # not left behind without a word.
            os.rename(docs / "Old", docs / "old")
            self.assert_refused("docs/Old/gone.md", "docs/old/gone.md")
            (docs / "old/gone.md").unlink()
        self.assert_adopted(target, after)
        self.assertNotIn("docs/Guide.md", self.contents())
        self.assertNotIn("docs/Old/gone.md", self.contents())

    def test_a_file_that_becomes_a_directory_with_another_case(self):
        self.shared({"docs/x": "old\n"})
        self.fixture.customer_change({"README.md": "ours\n"})
        target = self.upstream_tree(
            {"docs/X/y": "new\n", "README.md": "theirs\n"}, remove=("docs/x",)
        )
        if self.ignores_case:
            self.assert_refused("docs/x", "docs/X")
            # A file of that spelling is still in the way.
            os.rename(self.fixture.customer / "docs/x", self.fixture.customer / "docs/X")
            self.assert_refused("docs/x", "docs/X")
            (self.fixture.customer / "docs/X").unlink()
        stopped = self.fixture.run("apply")
        self.assertEqual(stopped.returncode, 1, stopped.stdout + stopped.stderr)
        self.assertIn("CONFLICTS (1)", stopped.stdout)
        self.assertEqual(self.fixture.read("docs/X/y"), "new\n")
        finished = self.fixture.run("apply", "--keep", "README.md")
        self.assertEqual(finished.returncode, 0, finished.stdout + finished.stderr)
        self.assertEqual(self.recorded(), target)

    def test_the_answer_of_the_file_system_decides(self):
        # Both answers on every platform, whatever the one it runs on gives.
        entry = template_update.TreeEntry("100644", "blob", "0" * 40)
        tree = {"docs/new/a": entry, "docs/new/A": entry}
        for answer in (True, False):
            with (
                self.subTest(ignores_case=answer),
                mock.patch.object(
                    template_update._DiskNames, "ignores_case", return_value=answer
                ),
                self.assertRaisesRegex(template_update.UpdateError, "docs/new/A and docs/new/a")
                if answer
                else contextlib.nullcontext(),
            ):
                template_update._refuse_aliases(self.fixture.customer, {}, tree)
        self.assertEqual(
            template_update._DiskNames(self.fixture.customer).ignores_case("docs/none/here"),
            self.ignores_case,
        )


class ConcurrentEditTests(unittest.TestCase):
    """What changed since the plan was computed is never removed or replaced."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.fixture = Fixture(Path(self._temporary.name))
        self.customer = self.fixture.customer

    def apply(self, *patches) -> tuple[int, str]:
        output = io.StringIO()
        with (
            contextlib.ExitStack() as stack,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            for patch in patches:
                stack.enter_context(patch)
            code = template_update.main(
                [
                    "--repo-root",
                    str(self.customer),
                    "apply",
                    f"--upstream={self.fixture.upstream}",
                ]
            )
        return code, output.getvalue()

    def edit_before(self, function: str, relative: str, edit, *, call: int = 1):
        """Patch `function` to run `edit` before its `call`th use for `relative`."""
        real = getattr(template_update, function)
        calls = 0

        def patched(*args, **kwargs):
            nonlocal calls
            if relative in args:
                calls += 1
                if calls == call:
                    edit()
            return real(*args, **kwargs)

        return mock.patch.object(template_update, function, patched)

    def assert_stopped(self, result: tuple[int, str], message: str) -> None:
        code, output = result
        self.assertEqual(code, 1, output)
        self.assertIn(message, output)
        self.assertIn("continue with:", output)
        self.assertEqual(
            json.loads(self.fixture.read(".gitforgeops/baseline.json"))["commit"],
            self.fixture.baseline,
        )
        self.assertEqual(list(self.customer.rglob("*template-update-*")), [])

    def change_upstream(self) -> None:
        (self.fixture.upstream / "src/apply/api_target.rs").unlink()
        self.fixture.upstream_change(
            {"src/main.rs": "// v2\n", "docs/new.md": "new\n"}, "v2"
        )

    def edits(self):
        def text(path: Path):
            return lambda: path.write_text("ours\n", encoding="utf-8")

        return (
            ("removed upstream", "src/apply/api_target.rs", "changed", text),
            ("replaced upstream", "src/main.rs", "changed", text),
            ("added upstream", "docs/new.md", "appeared", text),
            ("mode", "src/main.rs", "changed", lambda path: lambda: path.chmod(0o755)),
        )

    def test_an_edit_before_the_first_change_changes_nothing(self):
        self.change_upstream()
        for name, relative, what, make in self.edits():
            with self.subTest(name):
                path = self.customer / relative
                edit = make(path)
                snapshot: dict[Path, bytes] = {}

                def remember():
                    edit()
                    snapshot.update(
                        (item, item.read_bytes())
                        for item in self.customer.rglob("*")
                        if item.is_file()
                    )

                result = self.apply(
                    self.edit_before("_require_plan_still_holds", self.customer, remember)
                )
                self.assert_stopped(result, f"{relative} {what} while")
                self.assertIn("No file was changed", result[1])
                self.assertEqual(
                    snapshot,
                    {
                        item: item.read_bytes()
                        for item in self.customer.rglob("*")
                        if item.is_file()
                    },
                )
                git(self.customer, "checkout", "--quiet", ".")
                git(self.customer, "clean", "-fdq")

    def test_an_edit_directly_before_a_change_survives_it(self):
        self.change_upstream()
        for name, relative, what, make in self.edits():
            with self.subTest(name):
                path = self.customer / relative
                result = self.apply(
                    self.edit_before("_require_planned", relative, make(path))
                )
                self.assert_stopped(result, f"{relative} {what} while")
                if name == "mode":
                    self.assertTrue(path.stat().st_mode & 0o100)
                else:
                    self.assertEqual(path.read_text(encoding="utf-8"), "ours\n")
                git(self.customer, "checkout", "--quiet", ".")
                git(self.customer, "clean", "-fdq")

    def test_a_destination_that_appears_after_the_last_check_survives(self):
        self.change_upstream()
        path = self.customer / "docs/new.md"
        real = os.link

        def link(source, name, **kwargs):
            if name == "new.md":
                path.write_text("ours\n", encoding="utf-8")
            return real(source, name, **kwargs)

        result = self.apply(
            mock.patch.object(template_update.os, "link", link),
            mock.patch.object(template_update, "require_confinement_support"),
        )
        self.assert_stopped(result, "docs/new.md appeared while")
        self.assertEqual(path.read_text(encoding="utf-8"), "ours\n")

    def test_a_file_system_without_hard_links_still_takes_new_files(self):
        self.change_upstream()
        code, output = self.apply(
            mock.patch.object(
                template_update.os, "link", side_effect=OSError(errno.ENOTSUP, "no links")
            ),
            mock.patch.object(template_update, "require_confinement_support"),
        )
        self.assertEqual(code, 0, output)
        self.assertEqual(self.fixture.read("docs/new.md"), "new\n")

    def test_an_edited_baseline_record_is_not_replaced(self):
        self.fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
        path = ".gitforgeops/baseline.json"
        edited = self.fixture.read(path).replace("main", "stable")
        code, output = self.apply(
            self.edit_before("_require_planned", path, lambda: write(self.customer, {path: edited}))
        )
        self.assertEqual(code, 1, output)
        self.assertEqual(self.fixture.read(path), edited)

        self.assertIn("continue with:", output)
        self.assertIn("1 path(s) were already updated: src/main.rs", output)

    def test_an_index_that_changes_during_the_update_holds_the_baseline(self):
        tool = "docs/tool.sh"
        customer, upstream = self.customer, self.fixture.upstream
        git(customer, "config", "core.fileMode", "false")
        self.fixture.upstream_change({tool: "#!/bin/sh\n"}, "tool")
        self.assertEqual(self.apply()[0], 0)
        commit(customer, "adopt the tool")
        self.fixture.baseline = git(upstream, "rev-parse", "HEAD").strip()
        (upstream / tool).chmod(0o755)
        commit(upstream, "executable")
        git(customer, "update-index", "--chmod=+x", tool)
        result = self.apply(
            self.edit_before(
                "_require_plan_still_holds",
                customer,
                lambda: git(customer, "update-index", "--chmod=-x", tool),
            )
        )
        self.assert_stopped(result, f"stopped recording that {tool} is executable")
        git(customer, "update-index", "--chmod=+x", tool)
        self.assertEqual(self.apply()[0], 0)

    def test_a_failure_while_preparing_changes_nothing(self):
        # A name near the limit: its temporary must not be longer than it is.
        name = "docs/" + "n" * 230
        self.fixture.upstream_change({f"{name}/y": "old\n"}, "directory")
        self.assertEqual(self.apply()[0], 0)
        commit(self.customer, "adopt it")
        self.fixture.baseline = git(self.fixture.upstream, "rev-parse", "HEAD").strip()
        shutil.rmtree(self.fixture.upstream / name)
        self.fixture.upstream_change({name: "file\n", "src/main.rs": "// v2\n"}, "file")

        def full(_descriptor):
            raise OSError(errno.ENOSPC, "No space left on device")

        result = self.apply(mock.patch.object(template_update.os, "fsync", full))
        self.assert_stopped(result, "No file was changed")
        self.assertEqual(self.fixture.read(f"{name}/y"), "old\n")

        code, output = self.apply()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.fixture.read(name), "file\n")


class ResumeCommandTests(unittest.TestCase):
    """The command an unfinished `apply` prints finishes that very update."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.fixture = Fixture(Path(self._temporary.name))

    def test_it_continues_after_the_branch_moved(self):
        fixture = self.fixture
        fixture.customer_change({"src/main.rs": "ours\n", "README.md": "ours\n"})
        target = fixture.upstream_change(
            {"src/main.rs": "// v2\n", "README.md": "v2\n", "docs/new.md": "new\n"}, "v2"
        )
        # `docs/new.md` is adopted now and gone from the branch afterwards. A
        # run against the branch has nothing to compare it with.
        stopped = fixture.run("apply", "--to", "main", "--keep", "README.md")
        self.assertEqual(stopped.returncode, 1, stopped.stdout + stopped.stderr)
        self.assertIn("pass `--to main` at your next update", stopped.stderr)
        (command,) = {
            line.strip() for line in stopped.stdout.splitlines() if " apply --upstream " in line
        }
        words = shlex.split(command)
        self.assertEqual(words[words.index("--to") + 1], target)
        self.assertEqual(words[words.index("--upstream") + 1], str(fixture.upstream))
        self.assertEqual(words[-2:], ["--keep", "README.md"])

        (fixture.upstream / "docs/new.md").unlink()
        fixture.upstream_change({}, "gone again")
        # As it was printed, from the directory the first run was started in.
        finished = subprocess.run(
            f"{command} --keep src/main.rs",
            shell=True,
            check=False,
            text=True,
            capture_output=True,
        )
        self.assertEqual(finished.returncode, 0, finished.stdout + finished.stderr)
        self.assertEqual(
            json.loads(fixture.read(".gitforgeops/baseline.json"))["commit"], target
        )
        self.assertIn("docs/new.md", fixture.run("plan", "--to", "main").stdout)

    def test_it_does_not_print_a_password(self):
        command = template_update._resume_command(
            Path("."), "https://user:secret@example.invalid/x.git", "0" * 40, ["a b"]
        )
        self.assertNotIn("secret", command)
        self.assertIn("https://CREDENTIALS@example.invalid/x.git", command)
        self.assertTrue(command.endswith("--keep 'a b'"))
        self.assertNotIn("--repo-root", command)


class RecordedTargetTests(unittest.TestCase):
    """After adopting a tag, a bare check compares with that tag (#883)."""

    def test_a_check_against_a_recorded_tag_says_it_cannot_see_newer_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary))
            fixture.upstream_change({"src/main.rs": "// v2\n"}, "v2")
            git(fixture.upstream, "tag", "v2")
            applied = fixture.run("apply", "--to", "v2")
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertNotIn("note:", applied.stderr)
            fixture.upstream_change({"README.md": "# newer\n"}, "newer")

            bare = fixture.run("status")
            self.assertEqual(bare.returncode, 0, bare.stderr)
            self.assertIn("Nothing to adopt", bare.stdout)
            self.assertIn("note: comparing with v2, the fixed revision", bare.stderr)
            self.assertIn("pass --to main", bare.stderr)

            monitored = fixture.run("status", "--to", "main")
            self.assertEqual(monitored.returncode, 0, monitored.stderr)
            self.assertIn("1 to adopt", monitored.stdout)
            self.assertNotIn("note:", monitored.stderr)

            # No answer is a failure, not an empty report.
            self.assertEqual(fixture.run("status", "--to", "not-a-tag").returncode, 1)

    def test_a_recorded_branch_needs_no_note(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = Fixture(Path(temporary)).run("status")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("note:", result.stderr)


class RepositoryContractTests(unittest.TestCase):
    """This repository is the upstream, so its own tree must match the lists."""

    def test_every_upstream_managed_path_exists_upstream(self):
        for path in template_update.UPSTREAM_MANAGED:
            if path in template_update.RETIRED_UPSTREAM_MANAGED:
                continue
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists(), path)

    def test_retired_paths_stay_managed_and_are_gone_upstream(self):
        # A retired path left out of the managed fence would never be compared,
        # so a copy would keep it forever; one still in the tree is not retired.
        self.assertIn("LICENSE.md", template_update.RETIRED_UPSTREAM_MANAGED)
        for path in template_update.RETIRED_UPSTREAM_MANAGED:
            with self.subTest(path=path):
                self.assertIn(path, template_update.UPSTREAM_MANAGED)
                self.assertFalse((ROOT / path).exists(), path)

    def test_both_license_files_are_upstream_managed(self):
        for path in ("LICENSE", "LICENSE-COMMERCIAL.md"):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), path)
                self.assertTrue(template_update.is_upstream_managed(path))

    def test_changelog_and_env_example_are_upstream_managed_but_agent_alias_is_not(self):
        self.assertIn("CHANGELOG.md", template_update.UPSTREAM_MANAGED)
        self.assertIn(".env.example", template_update.UPSTREAM_MANAGED)
        # AGENTS.md is a symlink to CLAUDE.md; managed paths must be regular
        # files because the updater refuses to read or write through links.
        self.assertTrue((ROOT / "AGENTS.md").is_symlink())
        self.assertNotIn("AGENTS.md", template_update.UPSTREAM_MANAGED)

    def test_the_agent_trees_and_their_launcher_tests_are_adopted_together(self):
        # Upstream changes the launchers and the tests that exercise them in
        # the same commits.
        self.assertTrue(
            template_update.is_upstream_managed(".github/scripts/tests/test_agent_launchers.py")
        )
        for path in (
            ".agents/skills/_lib/resolve-agent-bin.sh",
            ".claude/rules/testing.md",
            ".claude/.gitignore",
            ".gitignore",
        ):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), path)
                self.assertTrue(template_update.is_upstream_managed(path))
        self.assertFalse(template_update.is_upstream_managed(".agentsx/file"))

    def test_every_shipped_example_is_upstream_managed(self):
        # The examples are upstream's documentation of its own contract, and
        # each one is named individually rather than by directory because
        # `.gitforgeops/` also holds the customer's real config. A new example
        # that nobody adds here is one no customer ever receives.
        for example in sorted((ROOT / ".gitforgeops").glob("*.example.yaml")):
            relative = f".gitforgeops/{example.name}"
            with self.subTest(example=relative):
                self.assertIn(relative, template_update.UPSTREAM_MANAGED)

    def test_every_tracked_contract_file_is_upstream_managed(self):
        # The conformance tests read these, so an update that adopted the
        # tests without them would leave a downstream repository failing.
        tracked = subprocess.run(
            ["git", "ls-files", "-z", "contracts"],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8").split("\0")
        tracked = [path for path in tracked if path]
        self.assertTrue(tracked)
        for path in tracked:
            with self.subTest(path=path):
                self.assertTrue(template_update.is_upstream_managed(path))

    def test_no_path_is_both_upstream_managed_and_customer_owned(self):
        for owned in template_update.CUSTOMER_OWNED:
            self.assertNotIn(owned, template_update.UPSTREAM_MANAGED)

    def test_the_ledger_and_generated_output_are_customer_owned(self):
        # An update that restored a `.state/` snapshot would hand a repository
        # an ownership ledger describing a gateway it no longer has.
        for path in (".state", "assembled"):
            self.assertIn(path, template_update.CUSTOMER_OWNED)

    def test_this_repository_records_its_own_baseline_shape(self):
        # Upstream's own copy is the template customers clone, so the file has
        # to be there for them to inherit.
        path = ROOT / template_update.BASELINE_PATH
        self.assertTrue(path.is_file(), f"{path} must ship with the template")
        payload = json.loads(path.read_text(encoding="utf-8"))
        for key in ("upstream", "ref", "commit"):
            self.assertIn(key, payload)

    def test_no_upstream_managed_path_is_a_link(self):
        # The updater refuses to adopt a link, so shipping one under a managed
        # path would stop every downstream update at that path.
        for prefix in template_update.UPSTREAM_MANAGED:
            base = ROOT / prefix
            found = [base] if base.is_symlink() else []
            if base.is_dir() and not base.is_symlink():
                for directory, names, files in os.walk(base):
                    found += [
                        Path(directory) / name
                        for name in names + files
                        if (Path(directory) / name).is_symlink()
                    ]
            with self.subTest(path=prefix):
                self.assertEqual(found, [])

    def test_the_runbook_documents_every_post_adoption_check(self):
        runbook = (ROOT / "docs/template-updates.md").read_text(encoding="utf-8")
        for command, _ in template_update.POST_ADOPTION_CHECKS:
            self.assertIn(command, runbook, command)


def _run_identify(self) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo-root", str(self.customer), "identify"],
        check=False,
        text=True,
        capture_output=True,
    )


Fixture.run_identify = _run_identify


if __name__ == "__main__":
    unittest.main()
