"""The release gate's one job: refuse to be satisfied by an absence.

A gate that only catches "the suite failed and we shipped anyway" catches the
loud case. These tests pin the quiet ones — never ran, ran for a different
revision, ran against a different gateway, was cancelled mid-run, or skipped a
scenario and reported no failures.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).parents[3]
SCRIPT = Path(__file__).parents[1] / "lifecycle_result.py"
SPEC = importlib.util.spec_from_file_location("lifecycle_result", SCRIPT)
lifecycle_result = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = lifecycle_result
SPEC.loader.exec_module(lifecycle_result)

REVISION = "a" * 40
OTHER_REVISION = "b" * 40
GATEWAY = "c" * 64
NOW = datetime(2026, 9, 21, 12, 0, tzinfo=timezone.utc)


def passing_result(**overrides):
    result = lifecycle_result.empty_result()
    for identifier in lifecycle_result.REQUIRED_SCENARIO_IDS:
        lifecycle_result.record(result, identifier, lifecycle_result.PASSED, "ok")
    lifecycle_result.seal(result, REVISION, GATEWAY, NOW - timedelta(hours=1))
    result.update(overrides)
    return result


def reasons(
    result,
    revision=REVISION,
    gateway=GATEWAY,
    max_age=None,
    now=NOW,
    *,
    require_all_scenarios=False,
):
    return lifecycle_result.blockers(
        result,
        revision,
        gateway,
        max_age or lifecycle_result.DEFAULT_MAX_AGE_HOURS,
        now,
        require_all_scenarios=require_all_scenarios,
    )


class CertificationTests(unittest.TestCase):
    def test_a_complete_passing_recent_result_certifies_the_revision(self):
        self.assertEqual(reasons(passing_result()), [])

    def test_a_result_for_another_revision_certifies_nothing(self):
        found = reasons(passing_result(), revision=OTHER_REVISION)
        self.assertTrue(any("certifies" in reason for reason in found), found)

    def test_a_result_from_another_gateway_build_certifies_nothing(self):
        found = reasons(passing_result(), gateway="d" * 64)
        self.assertTrue(
            any("gateway build" in reason for reason in found), found
        )

    def test_an_unsealed_result_is_a_cancelled_run(self):
        result = passing_result()
        result["gitforgeops_revision"] = None
        result["sealed_at"] = None
        found = reasons(result)
        self.assertTrue(any("did not finish" in reason for reason in found), found)

    def test_a_result_sealed_without_a_revision_is_not_called_cancelled(self):
        # #842: a finished run whose revision lookup failed is a different
        # problem from a cancelled suite, and verify says which.
        result = passing_result()
        result["gitforgeops_revision"] = ""
        found = reasons(result)
        self.assertTrue(
            any("sealed without a GitForgeOps revision" in reason for reason in found),
            found,
        )
        self.assertFalse(any("did not finish" in reason for reason in found), found)
        rendered = lifecycle_result.render(result)
        self.assertIn("sealed without a revision", rendered)
        self.assertNotIn("UNSEALED", rendered)

    def test_seal_refuses_an_empty_or_abbreviated_revision(self):
        for revision in ("", "   ", "a" * 7, "A" * 40, "g" * 40, "a" * 41):
            with self.subTest(revision=revision):
                result = passing_result()
                with self.assertRaises(lifecycle_result.ResultError) as raised:
                    lifecycle_result.seal(result, revision, GATEWAY, NOW)
                self.assertIn("--revision", str(raised.exception))
                self.assertEqual(result["gitforgeops_revision"], REVISION)
        for revision in ("a" * 40, "b" * 64):
            with self.subTest(revision=revision):
                sealed = lifecycle_result.seal(passing_result(), revision, GATEWAY, NOW)
                self.assertEqual(sealed["gitforgeops_revision"], revision)

    def test_a_sealed_result_without_sealed_at_certifies_nothing(self):
        # Removing only the timestamp from an otherwise passing, correctly
        # revisioned result must still refuse certification.
        for sealed_at in (None, "", 12345, "not a timestamp"):
            with self.subTest(sealed_at=sealed_at):
                result = passing_result()
                result["sealed_at"] = sealed_at
                found = reasons(result)
                self.assertTrue(found, sealed_at)
        result = passing_result()
        del result["sealed_at"]
        self.assertTrue(
            any("sealed_at" in reason for reason in reasons(result)), reasons(result)
        )

    def test_a_future_seal_beyond_clock_skew_certifies_nothing(self):
        result = passing_result()
        lifecycle_result.seal(result, REVISION, GATEWAY, NOW + timedelta(hours=2))
        found = reasons(result)
        self.assertTrue(any("future" in reason for reason in found), found)

    def test_a_stale_result_certifies_nothing(self):
        result = passing_result()
        lifecycle_result.seal(result, REVISION, GATEWAY, NOW - timedelta(days=30))
        found = reasons(result)
        self.assertTrue(any("beyond the" in reason for reason in found), found)

    def test_a_skipped_automated_scenario_is_not_a_passing_one(self):
        for identifier in lifecycle_result.AUTOMATED_SCENARIO_IDS:
            with self.subTest(scenario=identifier):
                result = passing_result()
                lifecycle_result.record(
                    result, identifier, lifecycle_result.SKIPPED, "no gateway"
                )
                found = reasons(result)
                self.assertTrue(
                    any(
                        identifier in reason and "not a passing one" in reason
                        for reason in found
                    ),
                    found,
                )

    def test_skipped_optional_github_scenarios_pass_by_default_and_fail_strict(self):
        result = ci_result()
        self.assertEqual(reasons(result), [])
        strict = reasons(result, require_all_scenarios=True)
        self.assertEqual(len(strict), len(lifecycle_result.OPTIONAL_GITHUB_SCENARIO_IDS), strict)

    def test_failed_not_run_or_absent_optional_github_scenario_always_blocks(self):
        for status in (lifecycle_result.FAILED, lifecycle_result.NOT_RUN):
            with self.subTest(status=status):
                result = ci_result()
                lifecycle_result.record(result, "staged-promotion", status, "broken")
                found = reasons(result)
                self.assertTrue(
                    any("staged-promotion" in reason and status in reason for reason in found),
                    found,
                )
        result = ci_result()
        del result["scenarios"]["staged-promotion"]
        found = reasons(result)
        self.assertTrue(
            any("staged-promotion" in reason and "absent from the result" in reason for reason in found),
            found,
        )

    def test_a_scenario_that_never_ran_is_not_a_passing_one(self):
        result = lifecycle_result.empty_result()
        lifecycle_result.seal(result, REVISION, GATEWAY, NOW)
        found = reasons(result)
        self.assertEqual(len(found), len(lifecycle_result.REQUIRED_SCENARIO_IDS))

    def test_an_absent_scenario_is_not_a_passing_one(self):
        # A result missing a key entirely — an older suite, or a truncated
        # write — must not read as "nothing to report here".
        result = passing_result()
        del result["scenarios"]["create-and-route"]
        found = reasons(result)
        self.assertTrue(
            any("absent from the result" in reason for reason in found), found
        )

    def test_only_passed_authorizes(self):
        self.assertEqual(
            lifecycle_result.AUTHORIZING, frozenset({lifecycle_result.PASSED})
        )
        for status in lifecycle_result.STATUSES:
            if status == lifecycle_result.PASSED:
                continue
            self.assertNotIn(status, lifecycle_result.AUTHORIZING)

    def test_a_missing_result_file_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(lifecycle_result.ResultError) as raised:
                lifecycle_result.load(Path(directory) / "absent.json")
        self.assertIn("absence of a result", str(raised.exception))

    def test_an_unknown_scenario_or_status_is_refused(self):
        result = lifecycle_result.empty_result()
        with self.assertRaises(lifecycle_result.ResultError):
            lifecycle_result.record(result, "invented", lifecycle_result.PASSED)
        with self.assertRaises(lifecycle_result.ResultError):
            lifecycle_result.record(result, "create-and-route", "probably_fine")


GITHUB_HALF = (
    "credentials-generate-and-rotate",
    "ledger-publication-failure",
    "runner-interruption",
    "scheduling-and-attribution",
    "staged-promotion",
)


def ci_result():
    """What CI actually produces: the local half passed, the GitHub half skipped."""
    result = lifecycle_result.empty_result()
    for identifier in lifecycle_result.REQUIRED_SCENARIO_IDS:
        status = (
            lifecycle_result.SKIPPED
            if identifier in GITHUB_HALF
            else lifecycle_result.PASSED
        )
        lifecycle_result.record(result, identifier, status, "ci")
    lifecycle_result.seal(result, REVISION, GATEWAY, NOW - timedelta(hours=1))
    return result


def operator_attestation(
    revision=REVISION,
    status=lifecycle_result.PASSED,
    gateway=GATEWAY,
    sealed_at=NOW - timedelta(hours=2),
):
    attestation = lifecycle_result.empty_result()
    for identifier in GITHUB_HALF:
        lifecycle_result.record(attestation, identifier, status, "run 123: ok")
    lifecycle_result.seal(attestation, revision, gateway, sealed_at)
    return attestation


def attest(result, attestation, revision=REVISION, attested_by="maintainer"):
    return lifecycle_result.attest(result, attestation, revision, attested_by, now=NOW)


class AttestationTests(unittest.TestCase):
    """The GitHub half has to be able to reach the gate — and nothing else may."""

    def test_ci_alone_certifies_default_and_blocks_strict_verification(self):
        self.assertEqual(reasons(ci_result()), [])
        found = reasons(ci_result(), require_all_scenarios=True)
        self.assertEqual(len(found), len(GITHUB_HALF), found)

    def test_an_attestation_fills_the_skipped_scenarios_and_certifies_strict(self):
        result = ci_result()
        filled = attest(result, operator_attestation())
        self.assertEqual(sorted(filled), sorted(GITHUB_HALF))
        self.assertEqual(reasons(result), [])
        self.assertEqual(reasons(result, require_all_scenarios=True), [])
        entry = result["scenarios"]["staged-promotion"]
        self.assertIn("attested by @maintainer", entry["detail"])
        self.assertIn("@maintainer", lifecycle_result.render(result))

    def test_an_attestation_never_overwrites_what_the_suite_ran(self):
        result = ci_result()
        lifecycle_result.record(
            result, "create-and-route", lifecycle_result.FAILED, "route 502"
        )
        attestation = operator_attestation()
        lifecycle_result.record(
            attestation, "create-and-route", lifecycle_result.PASSED, "trust me"
        )
        attest(result, attestation)
        self.assertEqual(
            result["scenarios"]["create-and-route"]["status"], lifecycle_result.FAILED
        )

    def test_an_attestation_never_fills_a_skipped_automated_scenario(self):
        result = ci_result()
        lifecycle_result.record(
            result, "create-and-route", lifecycle_result.SKIPPED, "skipped automated"
        )
        attestation = operator_attestation()
        lifecycle_result.record(
            attestation, "create-and-route", lifecycle_result.PASSED, "trust me"
        )
        filled = attest(result, attestation)
        self.assertNotIn("create-and-route", filled)
        self.assertEqual(
            result["scenarios"]["create-and-route"]["status"], lifecycle_result.SKIPPED
        )
        self.assertTrue(
            any("create-and-route" in reason for reason in reasons(result)),
            reasons(result),
        )

    def test_an_attested_failure_is_recorded_as_a_failure(self):
        result = ci_result()
        attest(result, operator_attestation(status=lifecycle_result.FAILED))
        self.assertEqual(
            result["scenarios"]["staged-promotion"]["status"], lifecycle_result.FAILED
        )
        self.assertTrue(reasons(result))

    def test_an_attestation_for_other_code_is_refused(self):
        with self.assertRaises(lifecycle_result.ResultError) as raised:
            attest(ci_result(), operator_attestation(revision=OTHER_REVISION))
        self.assertIn("proves nothing about this revision", str(raised.exception))

    def test_an_unsealed_attestation_is_refused(self):
        attestation = operator_attestation()
        attestation["gitforgeops_revision"] = None
        with self.assertRaises(lifecycle_result.ResultError):
            attest(ci_result(), attestation)

    def test_an_attestation_from_another_gateway_build_is_refused(self):
        result = ci_result()
        before = json.loads(json.dumps(result))
        with self.assertRaises(lifecycle_result.ResultError) as raised:
            attest(result, operator_attestation(gateway="e" * 64))
        self.assertIn("gateway build", str(raised.exception))
        self.assertEqual(result, before)

    def test_an_attestation_without_a_gateway_build_is_refused(self):
        attestation = operator_attestation()
        attestation["gateway_build"] = None
        with self.assertRaises(lifecycle_result.ResultError):
            attest(ci_result(), attestation)

    def test_an_attestation_into_an_unsealed_run_is_refused(self):
        # Two absent gateway builds are not a match.
        result = ci_result()
        result["gateway_build"] = None
        attestation = operator_attestation()
        attestation["gateway_build"] = None
        with self.assertRaises(lifecycle_result.ResultError):
            attest(result, attestation)

    def test_a_stale_attestation_is_refused(self):
        result = ci_result()
        before = json.loads(json.dumps(result))
        stale = operator_attestation(
            sealed_at=NOW
            - timedelta(hours=lifecycle_result.DEFAULT_MAX_AGE_HOURS + 1)
        )
        with self.assertRaises(lifecycle_result.ResultError) as raised:
            attest(result, stale)
        self.assertIn("window", str(raised.exception))
        self.assertEqual(result, before)

    def test_an_attestation_inside_the_window_is_accepted(self):
        recent = operator_attestation(
            sealed_at=NOW
            - timedelta(hours=lifecycle_result.DEFAULT_MAX_AGE_HOURS - 1)
        )
        self.assertEqual(sorted(attest(ci_result(), recent)), sorted(GITHUB_HALF))

    def test_an_attestation_without_sealed_at_is_refused(self):
        for sealed_at in (None, "not a timestamp"):
            with self.subTest(sealed_at=sealed_at):
                attestation = operator_attestation()
                attestation["sealed_at"] = sealed_at
                with self.assertRaises(lifecycle_result.ResultError):
                    attest(ci_result(), attestation)

    def test_the_lifecycle_workflow_accepts_an_attestation_only_by_dispatch(self):
        workflow = (ROOT / ".github/workflows/lifecycle.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("github_acceptance:", workflow)
        self.assertIn("lifecycle_result.py attest", workflow)
        # Through the environment, never interpolated into the script.
        self.assertIn("ATTESTATION: ${{ inputs.github_acceptance }}", workflow)
        self.assertNotIn('"${{ inputs.github_acceptance }}"', workflow)
        self.assertIn("--attested-by \"$ATTESTED_BY\"", workflow)


class GatewayAllowlistTests(unittest.TestCase):
    ALLOWLIST = f"# comment\n{GATEWAY}  ferrum-edge-linux-x86_64  # note\n\n"

    def test_an_allowlisted_gateway_build_certifies(self):
        allowlist = lifecycle_result.allowlisted_digests(self.ALLOWLIST)
        self.assertEqual(allowlist, [GATEWAY])
        found = lifecycle_result.blockers(
            passing_result(), REVISION, None, 72, NOW, allowlist
        )
        self.assertEqual(found, [])

    def test_a_build_outside_the_allowlist_certifies_nothing(self):
        found = lifecycle_result.blockers(
            passing_result(), REVISION, None, 72, NOW, ["f" * 64]
        )
        self.assertTrue(any("allowlist" in reason for reason in found), found)

    def test_the_release_gate_binds_the_result_to_the_allowlist(self):
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn(
            "--gateway-allowlist .github/ferrum-edge-checksums.txt", release
        )


class CoverageTests(unittest.TestCase):
    """The declared scenarios are the product's promises, enumerated."""

    def test_every_acceptance_scenario_from_the_issue_is_declared(self):
        # One id per acceptance bullet in #263, the promotion path #268 asks
        # this suite to exercise, and the Edge contract copies that the
        # Edge Main Drift workflow runs against Edge `main`. Adding a fail-closed gate to `apply`
        # without adding a scenario here narrows what the suite certifies
        # without narrowing what ships.
        self.assertEqual(
            set(lifecycle_result.REQUIRED_SCENARIO_IDS),
            {
                "create-and-route",
                "reapply-is-a-no-op",
                "modify-and-delete-in-order",
                "conditional-overwrite",
                "conditional-full-replace",
                "credentials-generate-and-rotate",
                "partial-failure-recovery",
                "ledger-publication-failure",
                "runner-interruption",
                "scheduling-and-attribution",
                "staged-promotion",
                "drift-monitoring",
                "file-and-mesh-boundary",
                "edge-contract-copies",
            },
        )

    def test_automated_and_optional_scenarios_partition_declared_scenarios(self):
        automated = set(lifecycle_result.AUTOMATED_SCENARIO_IDS)
        optional = set(lifecycle_result.OPTIONAL_GITHUB_SCENARIO_IDS)
        self.assertEqual(len(automated), 9)
        self.assertEqual(len(optional), 5)
        self.assertTrue(automated.isdisjoint(optional))
        self.assertEqual(automated | optional, set(lifecycle_result.REQUIRED_SCENARIO_IDS))
        self.assertEqual(optional, set(GITHUB_HALF))

    def test_the_driver_implements_every_declared_scenario(self):
        spec = importlib.util.spec_from_file_location(
            "lifecycle_scenarios", ROOT / "tests/lifecycle/scenarios.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(
            sorted(module.SCENARIOS), sorted(lifecycle_result.REQUIRED_SCENARIO_IDS)
        )

    def test_the_runbook_documents_every_declared_scenario(self):
        runbook = (ROOT / "tests/lifecycle/README.md").read_text(encoding="utf-8")
        for identifier, _ in lifecycle_result.REQUIRED_SCENARIOS:
            self.assertIn(identifier, runbook, identifier)


class RenderingTests(unittest.TestCase):
    def test_the_summary_names_the_revision_gateway_and_every_scenario(self):
        rendered = lifecycle_result.render(passing_result())
        self.assertIn(REVISION, rendered)
        self.assertIn(GATEWAY, rendered)
        for identifier in lifecycle_result.REQUIRED_SCENARIO_IDS:
            self.assertIn(f"`{identifier}`", rendered)
        self.assertIn("All automated real-gateway scenarios must be `passed`", rendered)
        self.assertIn("--require-all-scenarios", rendered)

    def test_an_unsealed_result_renders_as_unsealed_rather_than_blank(self):
        rendered = lifecycle_result.render(lifecycle_result.empty_result())
        self.assertIn("UNSEALED", rendered)


class CliTests(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            check=False,
            text=True,
            capture_output=True,
        )

    def test_init_record_seal_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            self.assertEqual(self._run("init", "--result", str(path)).returncode, 0)

            # Unsealed and unrecorded: refused.
            blocked = self._run(
                "verify", "--result", str(path), "--revision", REVISION
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn("::error::", blocked.stdout)

            for identifier in lifecycle_result.REQUIRED_SCENARIO_IDS:
                self.assertEqual(
                    self._run(
                        "record",
                        "--result", str(path),
                        "--scenario", identifier,
                        "--status", "passed",
                        "--detail", "ok",
                    ).returncode,
                    0,
                )
            self.assertEqual(
                self._run(
                    "seal",
                    "--result", str(path),
                    "--revision", REVISION,
                    "--gateway", GATEWAY,
                ).returncode,
                0,
            )
            ok = self._run(
                "verify",
                "--result", str(path),
                "--revision", REVISION,
                "--gateway", GATEWAY,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("::notice::", ok.stdout)

            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(written["gitforgeops_revision"], REVISION)

    def test_seal_cli_fails_loudly_without_a_revision(self):
        # #842: run.sh outside a git checkout used to pass an empty revision,
        # and seal exited 0 with "sealed for  against ...".
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            self.assertEqual(self._run("init", "--result", str(path)).returncode, 0)
            before = path.read_text(encoding="utf-8")
            sealed = self._run(
                "seal",
                "--result", str(path),
                "--revision", "",
                "--gateway", GATEWAY,
            )
            self.assertNotEqual(sealed.returncode, 0, sealed.stdout)
            self.assertIn("full GitForgeOps commit SHA", sealed.stdout)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_verify_cli_accepts_automated_ci_result_by_default_and_enforces_strict_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ci-result.json"
            lifecycle_result.save(path, ci_result())
            # Refresh seal timestamp to current time for CLI verification.
            sealed = self._run(
                "seal",
                "--result", str(path),
                "--revision", REVISION,
                "--gateway", GATEWAY,
            )
            self.assertEqual(sealed.returncode, 0, sealed.stdout)

            default_ok = self._run(
                "verify",
                "--result", str(path),
                "--revision", REVISION,
                "--gateway", GATEWAY,
            )
            self.assertEqual(default_ok.returncode, 0, default_ok.stdout)

            strict_blocked = self._run(
                "verify",
                "--result", str(path),
                "--revision", REVISION,
                "--gateway", GATEWAY,
                "--require-all-scenarios",
            )
            self.assertEqual(strict_blocked.returncode, 1, strict_blocked.stdout)
            self.assertIn("staged-promotion", strict_blocked.stdout)

    def test_attest_refuses_an_attestation_from_another_gateway_build(self):
        with tempfile.TemporaryDirectory() as directory:
            result_path = Path(directory) / "result.json"
            attestation_path = Path(directory) / "attestation.json"
            for path, gateway in ((result_path, GATEWAY), (attestation_path, "e" * 64)):
                self.assertEqual(self._run("init", "--result", str(path)).returncode, 0)
                for identifier in GITHUB_HALF:
                    self.assertEqual(
                        self._run(
                            "record",
                            "--result", str(path),
                            "--scenario", identifier,
                            "--status", "skipped" if path == result_path else "passed",
                        ).returncode,
                        0,
                    )
                sealed = self._run(
                    "seal",
                    "--result", str(path),
                    "--revision", REVISION,
                    "--gateway", gateway,
                )
                self.assertEqual(sealed.returncode, 0)
            before = result_path.read_text(encoding="utf-8")
            refused = self._run(
                "attest",
                "--result", str(result_path),
                "--attestation", str(attestation_path),
                "--revision", REVISION,
                "--attested-by", "maintainer",
            )
            self.assertEqual(refused.returncode, 1, refused.stdout)
            self.assertIn("::error::", refused.stdout)
            self.assertIn("gateway build", refused.stdout)
            self.assertEqual(result_path.read_text(encoding="utf-8"), before)

    def test_verify_refuses_a_missing_file_rather_than_passing(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self._run(
                "verify",
                "--result", str(Path(directory) / "absent.json"),
                "--revision", REVISION,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("absence of a result", result.stdout)


class ReleaseGateWiringTests(unittest.TestCase):
    """The gate has to be wired into publication, not merely shipped."""

    def setUp(self) -> None:
        self.release = (ROOT / ".github/workflows/release.yml").read_text(
            encoding="utf-8"
        )

    def test_publication_verifies_the_lifecycle_result(self):
        self.assertIn("lifecycle_result.py verify", self.release)
        self.assertIn("--revision", self.release)

    def test_the_gate_runs_before_anything_is_published(self):
        gate = self.release.index("lifecycle_result.py verify")
        for later in ("docker/build-push-action@", "name: Build and push Docker image"):
            if later in self.release:
                self.assertLess(gate, self.release.index(later), later)

    def test_the_gate_waits_for_the_run_it_is_gating_on(self):
        # Both workflows start on the same push, so a single sample is always
        # too early — the release would be permanently red and the gate would
        # become something operators re-run past rather than read.
        self.assertIn("head_sha=${RELEASE_SHA}", self.release)
        self.assertIn("still running for", self.release)
        self.assertIn("sleep 30", self.release)

    def test_the_gate_distinguishes_not_yet_run_from_did_not_pass(self):
        # A finished run that did not certify is a different thing from one
        # that has not happened, and only one of them is fixed by waiting.
        self.assertIn("ran for ${RELEASE_SHA} and did not pass", self.release)
        self.assertIn("has not started for ${RELEASE_SHA} yet", self.release)
        self.assertIn("Fix the scenarios it reported, not the gate", self.release)

    def test_the_gate_does_not_stop_at_the_newest_successful_run(self):
        # A newer push-triggered run skips the GitHub-repository scenarios; it
        # must not hide an older dispatched run that carries the attestation.
        self.assertNotIn("sort_by(.updated_at) | last", self.release)
        self.assertIn("sort_by(.updated_at) | reverse", self.release)
        loop = self.release.index("for run_id in $run_ids; do")
        self.assertLess(loop, self.release.index("lifecycle_result.py verify"))
        self.assertIn("published a result that certifies it", self.release)

    def test_the_release_workflow_creates_the_github_release_automatically(self):
        self.assertIn("create-release:", self.release)
        self.assertIn("needs: [authorize-release, docker]", self.release)
        self.assertIn("gh release create", self.release)
        self.assertIn("gh release edit", self.release)
        self.assertIn("gh attestation verify", self.release)
        self.assertLess(
            self.release.index("name: Build and push Docker image"),
            self.release.index("create-release:"),
        )

    def test_the_lifecycle_workflow_seals_and_publishes_its_result(self):
        workflow = (ROOT / ".github/workflows/lifecycle.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("tests/lifecycle/run.sh", workflow)
        self.assertIn("actions/upload-artifact@", workflow)
        # `!cancelled()` rather than `always()`: a cancelled run must leave an
        # unsealed record, which the gate reads as "did not finish".
        self.assertIn("!cancelled()", workflow)


STUB_GH = """#!/usr/bin/env bash
set -eu
case "$1" in
  api)
    case "$2" in
      */artifacts*)
        run_id=$(printf '%s' "$2" | sed -E 's|.*/runs/([0-9]+)/artifacts.*|\\1|')
        if [ "${STUB_ARTIFACT_LIST_ERROR_ID:-}" = "$run_id" ]; then
          echo "gh: Bad Gateway (HTTP 502)" >&2
          exit 1
        fi
        if [ -f "$STUB_RESULTS/$run_id.json" ] || [ "${STUB_EMPTY_ARTIFACT_ID:-}" = "$run_id" ]; then
          printf '[{"artifacts":[{"name":"lifecycle-result-%s","expired":false}]}]\n' "$RELEASE_SHA"
        else
          printf '[{"artifacts":[]}]\n'
        fi
        ;;
      *)
        cat "$STUB_RUNS"
        ;;
    esac
    ;;
  run)
    id=$3
    dir=
    while [ $# -gt 0 ]; do
      if [ "$1" = --dir ]; then dir=$2; fi
      shift
    done
    if [ "${STUB_DOWNLOAD_ERROR_ID:-}" = "$id" ]; then
      echo "gh: Bad Gateway (HTTP 502) no valid artifacts" >&2
      exit 1
    fi
    if [ "${STUB_EMPTY_ARTIFACT_ID:-}" = "$id" ]; then
      mkdir -p "$dir"
      exit 0
    fi
    if [ ! -f "$STUB_RESULTS/$id.json" ]; then
      echo "Error: no artifact matches any of the names or patterns provided" >&2
      exit 1
    fi
    mkdir -p "$dir"
    cp "$STUB_RESULTS/$id.json" "$dir/lifecycle-result.json"
    ;;
  *) exit 2 ;;
esac
"""


def release_gate_script() -> str:
    """The shell the release runs to pick and verify a lifecycle result."""
    lines = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8").splitlines()
    start = next(
        index
        for index, line in enumerate(lines)
        if "name: Require a lifecycle acceptance result for this revision" in line
    )
    run = next(index for index in range(start, len(lines)) if lines[index].strip() == "run: |")
    indent = len(lines[run + 1]) - len(lines[run + 1].lstrip())
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body) + "\n"


@unittest.skipUnless(
    shutil.which("jq") and shutil.which("bash"),
    "jq and bash are required to exercise the release gate's run selection",
)
class ReleaseGateRunSelectionTests(unittest.TestCase):
    """The gate picks the newest successful run whose result certifies."""

    def _gate(
        self,
        runs,
        results,
        *,
        download_error_id="",
        artifact_list_error_id="",
        empty_artifact_id="",
        pages=None,
    ):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / ".github/scripts"
            scripts.mkdir(parents=True)
            shutil.copyfile(SCRIPT, scripts / "lifecycle_result.py")
            (root / ".github/ferrum-edge-checksums.txt").write_text(
                f"{GATEWAY}  ferrum-edge\n", encoding="utf-8"
            )
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "gh").write_text(STUB_GH, encoding="utf-8")
            (bin_dir / "gh").chmod(0o755)
            stub_results = root / "stub-results"
            stub_results.mkdir()
            for run_id, result in results.items():
                lifecycle_result.save(stub_results / f"{run_id}.json", result)
            runs_path = root / "runs.json"
            payload = (
                [{"total_count": sum(len(p) for p in pages), "workflow_runs": p} for p in pages]
                if pages is not None
                else [{"total_count": len(runs), "workflow_runs": runs}]
            )
            runs_path.write_text(
                json.dumps(payload),
                encoding="utf-8",
            )
            summary = root / "summary.md"
            github_output = root / "github-output.txt"
            completed = subprocess.run(
                ["bash", "-c", release_gate_script()],
                cwd=root,
                env={
                    "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                    "REPO": "acme/template-copy",
                    "RELEASE_SHA": REVISION,
                    "GH_TOKEN": "unused",
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "GITHUB_OUTPUT": str(github_output),
                    "STUB_RUNS": str(runs_path),
                    "STUB_RESULTS": str(stub_results),
                    "STUB_DOWNLOAD_ERROR_ID": str(download_error_id),
                    "STUB_ARTIFACT_LIST_ERROR_ID": str(artifact_list_error_id),
                    "STUB_EMPTY_ARTIFACT_ID": str(empty_artifact_id),
                },
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            output_text = github_output.read_text(encoding="utf-8") if github_output.is_file() else ""
            return completed, output_text

    @staticmethod
    def _run(run_id, updated_at, conclusion="success"):
        return {
            "id": run_id,
            "status": "completed",
            "conclusion": conclusion,
            "updated_at": updated_at,
        }

    @staticmethod
    def _fresh(result):
        lifecycle_result.seal(result, REVISION, GATEWAY, datetime.now(timezone.utc))
        return result

    def _attested(self):
        result = ci_result()
        attest(result, operator_attestation())
        return self._fresh(result)

    def _skipped_automated(self):
        result = ci_result()
        lifecycle_result.record(
            result, "create-and-route", lifecycle_result.SKIPPED, "skipped automated"
        )
        return self._fresh(result)

    def test_automated_ci_result_certifies_and_emits_run_id_output(self):
        completed, output_text = self._gate(
            [self._run(202, "2026-09-21T11:00:00Z")],
            {202: self._fresh(ci_result())},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Lifecycle run 202 certifies", completed.stdout)
        self.assertIn("run_id=202\n", output_text)

    def test_an_older_certifying_run_is_not_hidden_by_a_newer_non_certifying_one(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result()), 202: self._skipped_automated()},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Lifecycle run 202 does not certify", completed.stdout)
        self.assertIn("Lifecycle run 101 certifies", completed.stdout)
        self.assertIn("run_id=101\n", output_text)

    def test_the_newest_certifying_run_is_used_first(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result()), 202: self._attested()},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Lifecycle run 202 certifies", completed.stdout)
        self.assertNotIn("Lifecycle run 101", completed.stdout)
        self.assertIn("run_id=202\n", output_text)

    def test_a_run_without_an_artifact_moves_to_the_next_older_run(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result())},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Lifecycle run 202 published no result artifact", completed.stdout)
        self.assertIn("Lifecycle run 101 certifies", completed.stdout)
        self.assertIn("run_id=101\n", output_text)

    def test_a_newer_failed_run_blocks_fallback_to_an_older_passing_run(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z", conclusion="failure"),
            ],
            {101: self._fresh(ci_result()), 202: self._attested()},
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("latest completed lifecycle acceptance run", completed.stdout)
        self.assertEqual(output_text, "")

    def test_an_older_recorded_scenario_failure_blocks_a_newer_passing_run(self):
        attested_fail = ci_result()
        attest(attested_fail, operator_attestation(status=lifecycle_result.FAILED))
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(attested_fail), 202: self._fresh(ci_result())},
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("recorded a failed scenario", completed.stdout)
        self.assertNotIn("Lifecycle run 202 certifies", completed.stdout)
        self.assertEqual(output_text, "")

    def test_a_recorded_scenario_failure_blocks_fallback_to_an_older_passing_run(self):
        attested_fail = ci_result()
        attest(attested_fail, operator_attestation(status=lifecycle_result.FAILED))
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result()), 202: self._fresh(attested_fail)},
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("recorded a failed scenario", completed.stdout)
        self.assertNotIn("Lifecycle run 101 certifies", completed.stdout)
        self.assertEqual(output_text, "")

    def test_artifact_download_api_error_fails_closed_instead_of_falling_back(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result()), 202: self._fresh(ci_result())},
            download_error_id=202,
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("Failed to download lifecycle artifact for run 202", completed.stdout)
        self.assertEqual(output_text, "")

    def test_artifact_list_error_and_incomplete_artifact_fail_closed(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result()), 202: self._fresh(ci_result())},
            artifact_list_error_id=202,
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("Failed to list artifacts for lifecycle run 202", completed.stdout)
        self.assertEqual(output_text, "")

        incomplete, output_text2 = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z"),
                self._run(202, "2026-09-21T11:00:00Z"),
            ],
            {101: self._fresh(ci_result())},
            empty_artifact_id=202,
        )
        self.assertEqual(incomplete.returncode, 1, incomplete.stdout)
        self.assertIn("did not contain lifecycle-result.json", incomplete.stdout)
        self.assertEqual(output_text2, "")

    def test_paginated_second_page_recorded_failure_still_blocks(self):
        attested_fail = ci_result()
        attest(attested_fail, operator_attestation(status=lifecycle_result.FAILED))
        completed, output_text = self._gate(
            [],
            {101: self._fresh(attested_fail), 202: self._fresh(ci_result())},
            pages=[
                [self._run(202, "2026-09-21T11:00:00Z")],
                [self._run(101, "2026-09-21T10:00:00Z")],
            ],
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("recorded a failed scenario", completed.stdout)
        self.assertEqual(output_text, "")

    def test_no_certifying_run_fails_closed(self):
        completed, output_text = self._gate(
            [
                self._run(101, "2026-09-21T10:00:00Z", conclusion="failure"),
                self._run(202, "2026-09-21T11:00:00Z"),
                self._run(303, "2026-09-21T12:00:00Z"),
            ],
            {
                # A failed run is never a candidate, whatever it uploaded.
                101: self._attested(),
                202: self._skipped_automated(),
                303: self._skipped_automated(),
            },
        )
        self.assertEqual(completed.returncode, 1, completed.stdout)
        self.assertIn("published a result that certifies it", completed.stdout)
        self.assertNotIn("certifies " + REVISION + ".", completed.stdout)
        self.assertNotIn("Lifecycle run 101", completed.stdout)
        self.assertEqual(output_text, "")


CREATE_RELEASE_STUB_GH = """#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$STUB_LOG"
case "$1" in
  api)
    if [ "${STUB_API_MODE:-empty}" = "502" ]; then
      echo "gh: Bad Gateway (HTTP 502)" >&2
      exit 1
    fi
    cat "$STUB_RELEASES_JSON"
    exit 0
    ;;
  release)
    while [ $# -gt 0 ]; do
      if [ "$1" = "--notes-file" ]; then
        cp "$2" "$STUB_CAPTURED_NOTES"
      fi
      shift
    done
    exit 0
    ;;
  *) exit 2 ;;
esac
"""


def create_release_script() -> str:
    """The shell the release workflow runs to publish the GitHub Release."""
    lines = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8").splitlines()
    start = next(
        index
        for index, line in enumerate(lines)
        if "name: Publish GitHub Release" in line
    )
    run = next(index for index in range(start, len(lines)) if lines[index].strip() == "run: |")
    indent = len(lines[run + 1]) - len(lines[run + 1].lstrip())
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body) + "\n"


@unittest.skipUnless(
    shutil.which("jq") and shutil.which("bash"),
    "jq and bash are required to exercise the create-release script",
)
class CreateReleaseScriptTests(unittest.TestCase):
    """The automated GitHub Release job creates, updates, and fails closed cleanly."""

    DIGEST = "sha256:" + "d" * 64
    OTHER_DIGEST = "sha256:" + "e" * 64

    def _run_create_release(
        self,
        *,
        ref="refs/tags/v1.0.1",
        digest=DIGEST,
        api_mode="ok",
        existing_releases=(),
        with_notes=True,
    ):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner_temp = root / "runner-temp"
            runner_temp.mkdir()
            (root / "release").mkdir()
            shutil.copyfile(ROOT / "release/baseline.json", root / "release/baseline.json")
            if with_notes:
                (root / "release/notes-v1.0.1.md").write_text(
                    "# GitForgeOps v1.0.1 release notes\n\nBody.\n", encoding="utf-8"
                )
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "gh").write_text(CREATE_RELEASE_STUB_GH, encoding="utf-8")
            (bin_dir / "gh").chmod(0o755)
            log_path = root / "gh.log"
            notes_path = root / "captured-notes.md"
            releases_json = root / "releases.json"
            releases_json.write_text(json.dumps([list(existing_releases)]), encoding="utf-8")
            completed = subprocess.run(
                ["bash", "-c", create_release_script()],
                cwd=root,
                env={
                    "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                    "RUNNER_TEMP": str(runner_temp),
                    "GH_TOKEN": "unused",
                    "REPO": "ferrum-edge/ferrum-edge-git-forge-ops",
                    "RELEASE_SHA": REVISION,
                    "RELEASE_REF": ref,
                    "IMAGE_DIGEST": digest,
                    "DOCKERHUB_IMAGE": "ferrumedge/ferrum-edge-git-forge-ops",
                    "LIFECYCLE_RUN_ID": "987654",
                    "STUB_API_MODE": api_mode,
                    "STUB_RELEASES_JSON": str(releases_json),
                    "STUB_LOG": str(log_path),
                    "STUB_CAPTURED_NOTES": str(notes_path),
                },
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            log = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
            notes = notes_path.read_text(encoding="utf-8") if notes_path.is_file() else ""
            return completed, log, notes

    def test_creates_new_release_with_notes_digests_and_attestation_commands(self):
        completed, log, notes = self._run_create_release(existing_releases=[])
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("release create v1.0.1", log)
        self.assertIn("--verify-tag", log)
        self.assertNotIn("--prerelease", log)
        self.assertIn("# GitForgeOps v1.0.1 release notes", notes)
        self.assertIn(self.DIGEST, notes)
        self.assertIn(REVISION, notes)
        self.assertIn("actions/runs/987654", notes)
        self.assertIn("gh attestation verify", notes)
        self.assertIn("oci://ghcr.io/ferrum-edge/ferrum-edge-git-forge-ops@", notes)
        self.assertIn("oci://docker.io/ferrumedge/ferrum-edge-git-forge-ops@", notes)

    def test_publishes_existing_draft_release_with_draft_false(self):
        completed, log, notes = self._run_create_release(
            existing_releases=[
                {
                    "tag_name": "v1.0.1",
                    "draft": True,
                    "body": f"- **Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`):** `{self.OTHER_DIGEST}`\n",
                }
            ]
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("release edit v1.0.1", log)
        self.assertIn("--draft=false", log)
        self.assertIn("--prerelease=false", log)
        self.assertNotIn("release create", log)
        self.assertIn(self.DIGEST, notes)

    def test_edits_published_release_when_digest_matches(self):
        completed, log, notes = self._run_create_release(
            existing_releases=[
                {
                    "tag_name": "v1.0.1",
                    "draft": False,
                    "body": f"- **Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`):** `{self.DIGEST}`\n",
                }
            ]
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("release edit v1.0.1", log)
        self.assertIn("--draft=false", log)
        self.assertIn("--prerelease=false", log)
        self.assertNotIn("release create", log)
        self.assertIn(self.DIGEST, notes)

    def test_refuses_to_overwrite_published_release_with_different_or_missing_digest(self):
        for label, body in (
            (
                "different digest",
                f"- **Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`):** `{self.OTHER_DIGEST}`\n",
            ),
            (
                "prose mention only",
                f"Previous Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`): `{self.DIGEST}`\n",
            ),
            (
                "two conflicting digest lines",
                f"- **Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`):** `{self.DIGEST}`\n"
                f"- **Multi-arch OCI image digest (`linux/amd64`, `linux/arm64`):** `{self.OTHER_DIGEST}`\n",
            ),
            (
                "missing digest label",
                f"Custom body with `ghcr.io/ferrum-edge/ferrum-edge-git-forge-ops@{self.OTHER_DIGEST}`\n",
            ),
            ("empty body", ""),
        ):
            with self.subTest(case=label):
                completed, log, _ = self._run_create_release(
                    existing_releases=[{"tag_name": "v1.0.1", "draft": False, "body": body}]
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("Refusing to overwrite published release v1.0.1", completed.stdout)
                self.assertNotIn("release edit", log)
                self.assertNotIn("release create", log)

    def test_docker_prepublish_guard_refuses_already_published_release(self):
        lines = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8").splitlines()
        start = next(
            index
            for index, line in enumerate(lines)
            if "name: Refuse to overwrite an already-published release" in line
        )
        run = next(index for index in range(start, len(lines)) if lines[index].strip() == "run: |")
        indent = len(lines[run + 1]) - len(lines[run + 1].lstrip())
        body = []
        for line in lines[run + 1 :]:
            if line.strip() and len(line) - len(line.lstrip()) < indent:
                break
            body.append(line[indent:])
        guard_script = "\n".join(body) + "\n"

        for label, existing, expected_rc in (
            ("no existing release", [], 0),
            ("draft only", [{"tag_name": "v1.0.1", "draft": True}], 0),
            ("already published", [{"tag_name": "v1.0.1", "draft": False}], 1),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bin_dir = root / "bin"
                bin_dir.mkdir()
                (bin_dir / "gh").write_text(CREATE_RELEASE_STUB_GH, encoding="utf-8")
                (bin_dir / "gh").chmod(0o755)
                releases_json = root / "releases.json"
                releases_json.write_text(json.dumps([existing]), encoding="utf-8")
                completed = subprocess.run(
                    ["bash", "-c", guard_script],
                    cwd=root,
                    env={
                        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                        "GH_TOKEN": "unused",
                        "REPO": "ferrum-edge/ferrum-edge-git-forge-ops",
                        "RELEASE_REF": "refs/tags/v1.0.1",
                        "STUB_API_MODE": "ok",
                        "STUB_RELEASES_JSON": str(releases_json),
                        "STUB_LOG": str(root / "gh.log"),
                        "STUB_CAPTURED_NOTES": str(root / "notes.md"),
                    },
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(completed.returncode, expected_rc, completed.stdout + completed.stderr)

    def test_refuses_ambiguous_duplicate_releases_for_tag(self):
        completed, log, _ = self._run_create_release(
            existing_releases=[
                {"tag_name": "v1.0.1", "draft": True, "body": ""},
                {"tag_name": "v1.0.1", "draft": False, "body": ""},
            ]
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Found 2 existing releases or drafts", completed.stdout)
        self.assertNotIn("release edit", log)
        self.assertNotIn("release create", log)

    def test_marks_prerelease_tags_as_prerelease(self):
        completed, log, notes = self._run_create_release(
            ref="refs/tags/v1.0.1-rc.1", existing_releases=[], with_notes=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("release create v1.0.1-rc.1", log)
        self.assertIn("--prerelease", log)
        self.assertIn("# GitForgeOps v1.0.1-rc.1", notes)

    def test_fails_closed_on_transient_api_error_or_bad_digest(self):
        completed, log, _ = self._run_create_release(api_mode="502")
        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn("release create", log)
        self.assertNotIn("release edit", log)

        bad_digest, log2, _ = self._run_create_release(digest="latest")
        self.assertNotEqual(bad_digest.returncode, 0)
        self.assertEqual(log2, "")


if __name__ == "__main__":
    unittest.main()
