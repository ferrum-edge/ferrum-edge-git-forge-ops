"""Two file-mode environments must not replace each other's output (#884).

Each case plays the applies of a repository in order: the step before the
apply, the files the engine would write, the step after it, and the state
commit. Only a combination in which one environment really overwrites the
other's file may fail; every other one has to stay as it is.
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parents[3]
SCRIPT = Path(__file__).parents[1] / "output_files.py"
SPEC = importlib.util.spec_from_file_location("output_files", SCRIPT)
output_files = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(output_files)

FRAGMENT = "kind: MeshConfig\nspec:\n  id: base\n"


class Repository:
    def __init__(self, root: Path, *, fragments: bool) -> None:
        self.root = root
        self.git("init", "--quiet", "--template=")
        for key, value in (
            ("user.name", "Test"),
            ("user.email", "test@example.invalid"),
            ("commit.gpgsign", "false"),
            ("maintenance.auto", "false"),
        ):
            self.git("config", key, value)
        self.write("README.md", "\n")
        self.write("resources/ns/mesh/_example.yaml", FRAGMENT)
        if fragments:
            self.write("resources/ns/mesh/base.yaml", FRAGMENT)
        self.commit()

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def write(self, relative: str, content: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit(self) -> None:
        self.git("add", "-A")
        self.git("commit", "--quiet", "--allow-empty", "-m", "state")

    def step(self, command: str, name: str, declared: list[str]) -> tuple[int, str]:
        environment = {
            "ENVIRONMENT": name,
            "RUNNER_TEMP": str(self.root / ".git"),
            # One environment in each matrix: the two are read together.
            "INDEPENDENT": json.dumps(declared[:1]),
            "PROMOTED": json.dumps(
                [{"environment": other, "requires": declared[0]} for other in declared[1:]]
            ),
        }
        output = io.StringIO()
        with (
            contextlib.chdir(self.root),
            mock.patch.dict(os.environ, environment),
            contextlib.redirect_stdout(output),
        ):
            return output_files.main([command]), output.getvalue()

    def apply(self, name: str, declared: list[str], *, mode: str, mesh: bool) -> tuple[int, str]:
        """One apply job. `mesh`: the engine publishes a mesh document for it."""
        printed = ""
        code = 0
        ledger: dict[str, object] = {"environment": name}
        if mode == "file":
            code, printed = self.step("check", name, declared)
            if code:
                return code, printed
            self.write(f"assembled/{name}.yaml", f"version: '1'\nproxies: []\n# {name}\n")
            if mesh:
                path = f"assembled/{name}-mesh.yaml"
                self.write(path, f"version: '1'\nmesh:\n  proxies: []\n  owner: {name}\n")
                ledger["mesh_document_path"] = path
            code, after = self.step("restore", name, declared)
            printed += after
        self.write(f".state/{name}.json", json.dumps(ledger))
        self.commit()
        return code, printed

    def read(self, relative: str) -> str:
        return (self.root / relative).read_text(encoding="utf-8")


class OutputFileTests(unittest.TestCase):
    PAIR = ["staging", "staging-mesh"]
    SHARED = "assembled/staging-mesh.yaml"

    def repository(self, *, fragments: bool = True) -> Repository:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Repository(Path(temporary.name), fragments=fragments)

    def test_the_second_of_two_real_owners_is_refused_in_both_orders(self):
        for declared in (self.PAIR, self.PAIR[::-1]):
            for first, second in (self.PAIR, self.PAIR[::-1]):
                with self.subTest(declared=declared, first=first):
                    repository = self.repository()
                    code, printed = repository.apply(first, declared, mode="file", mesh=first == "staging")
                    self.assertEqual(code, 0, printed)
                    self.assertIn("::warning::", printed)
                    for name in self.PAIR:
                        self.assertIn(f"'{name}'", printed)
                    owned = repository.read(self.SHARED)

                    # As often as it is tried.
                    for _ in range(2):
                        code, printed = repository.apply(
                            second, declared, mode="file", mesh=second == "staging"
                        )
                        self.assertEqual(code, 1, printed)
                        self.assertIn("::error::", printed)
                        for name in self.PAIR:
                            self.assertIn(f"'{name}'", printed)
                        self.assertEqual(repository.read(self.SHARED), owned)

                    # The owner goes on without a word.
                    again = repository.apply(first, declared, mode="file", mesh=first == "staging")
                    self.assertEqual(again[0], 0, again[1])
                    self.assertNotIn("::error::", again[1])
                    self.assertEqual(repository.read(self.SHARED), owned)

    def test_one_environment_in_api_mode_is_never_refused(self):
        for file_mode in self.PAIR:
            for order in (self.PAIR, self.PAIR[::-1]):
                with self.subTest(file_mode=file_mode, order=order):
                    repository = self.repository()
                    for round_number in range(3):
                        for name in order:
                            code, printed = repository.apply(
                                name,
                                self.PAIR,
                                mode="file" if name == file_mode else "api",
                                mesh=name == "staging",
                            )
                            self.assertEqual(code, 0, printed)
                            # The first round may not know the other's mode yet.
                            if round_number:
                                self.assertEqual(printed, "")

    def test_two_file_environments_without_mesh_policy_work_silently(self):
        for order in (self.PAIR, self.PAIR[::-1]):
            repository = self.repository(fragments=False)
            for name in order * 2:
                with self.subTest(order=order, name=name):
                    self.assertEqual(
                        repository.apply(name, self.PAIR, mode="file", mesh=False), (0, "")
                    )

    def test_fragments_the_first_environment_does_not_publish_only_warn(self):
        # A namespace filter keeps them out of `staging`. No file here shows it.
        for order in (self.PAIR, self.PAIR[::-1]):
            repository = self.repository()
            for name in order * 2:
                with self.subTest(order=order, name=name):
                    code, printed = repository.apply(name, self.PAIR, mode="file", mesh=False)
                    self.assertEqual(code, 0, printed)
                    self.assertNotIn("::error::", printed)

    def test_other_names_are_not_looked_at(self):
        declared = ["staging", "prod-mesh", "staging-mesh-2", "mesh"]
        repository = self.repository()
        for name in declared:
            with self.subTest(name=name):
                self.assertEqual(
                    repository.apply(name, declared, mode="file", mesh=True), (0, "")
                )

    def test_a_retraction_does_not_replace_the_other_gateway_document(self):
        repository = self.repository(fragments=False)
        repository.write(self.SHARED, "version: '1'\nproxies: []\n")
        repository.write(
            ".state/staging.json", json.dumps({"mesh_document_path": self.SHARED})
        )
        repository.commit()
        code, printed = repository.step("check", "staging", self.PAIR)
        self.assertEqual(code, 1, printed)
        self.assertIn("'staging-mesh'", printed)

    def test_documents_are_told_apart_by_their_top_level_keys(self):
        for content, kind in (
            (b"version: '1'\nmesh: {}\n", output_files.MESH),
            (b"version: '1'\nresource_counts:\n  proxies: 0\nproxies: []\n", output_files.GATEWAY),
            (b"version: '1'\nproxies:\n- id: a\n  mesh: b\n", output_files.GATEWAY),
            (b"something: else\n", None),
            (None, None),
        ):
            with self.subTest(content=content):
                self.assertEqual(output_files.document_kind(content), kind)


WORKFLOW = (ROOT / ".github/workflows/apply-on-merge.yml").read_text(encoding="utf-8")
_PROMOTE = WORKFLOW.index("\n  promote:\n")
JOBS = {
    "apply": (WORKFLOW[WORKFLOW.index("\n  apply:\n"):_PROMOTE], "matrix.environment"),
    "promote": (WORKFLOW[_PROMOTE:], "matrix.scope.environment"),
}


class Job:
    """One apply job in its own clone, running the workflow's own commands."""

    def __init__(self, case: "CloneTests", job: str, name: str) -> None:
        self.text, self.matrix = JOBS[job]
        self.name = name
        self.case = case
        self.clone = case.root / f"clone-{len(list(case.root.glob('clone-*')))}"
        self.temp = case.root / f"temp-{self.clone.name}"
        self.temp.mkdir()
        case.git(case.root, "clone", "--quiet", str(case.bare), str(self.clone))
        self.outputs = self.temp / "outputs"
        self.outputs.touch()
        self.outcomes = {"apply": "skipped", "apply-file": "skipped", "output-owner": "skipped"}

    def step(self, name: str) -> str:
        step = self.text[self.text.index(f"- name: {name}\n"):]
        end = re.search(r"\n      - (?:name|uses):|\n  \w", step)
        return step[: end.start()] if end else step

    def run(self, name: str, **variables: str) -> subprocess.CompletedProcess:
        script = self.step(name).split("        run: ", 1)[1]
        if script.startswith("|\n"):
            script = textwrap.dedent(script[2:])
        script = script.replace(f"${{{{ {self.matrix} }}}}", self.name)
        self.case.assertNotIn("${{", script)
        return subprocess.run(
            ["bash", "-c", script],
            cwd=self.clone,
            env={
                **self.case.environment,
                "RUNNER_TEMP": str(self.temp),
                "GITHUB_OUTPUT": str(self.outputs),
                "ENVIRONMENT": self.name,
                "INDEPENDENT": json.dumps(self.case.declared[:1]),
                "PROMOTED": json.dumps(
                    [{"environment": other} for other in self.case.declared[1:]]
                ),
                **variables,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def write(self, relative: str, content: str) -> None:
        path = self.clone / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def apply(self, *, mode: str = "file", mesh: bool = False, between=lambda: None) -> str:
        """Everything up to the commit. Returns what the ownership steps printed."""
        printed = ""
        path = self.clone / f".state/{self.name}.json"
        ledger = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if mode == "file":
            check = self.run("Refuse to replace another environment's output")
            printed += check.stdout
            if check.returncode:
                return printed + self.record(mode)
            self.write(f"assembled/{self.name}.yaml", f"version: '1'\nproxies: []\n# {self.name}\n")
            if mesh:
                shared = f"assembled/{self.name}-mesh.yaml"
                self.write(shared, f"version: '1'\nmesh:\n  owner: {self.name}\n")
                ledger["mesh_document_path"] = shared
            self.outcomes["apply-file"] = "success"
        else:
            self.outcomes["apply"] = "success"
        ledger.update(environment=self.name, applies=ledger.get("applies", 0) + 1, note="é")
        self.write(f".state/{self.name}.json", json.dumps(ledger, indent=2, ensure_ascii=False))
        between()
        if mode == "file":
            restore = self.run("Keep another environment's output")
            self.outcomes["output-owner"] = "failure" if restore.returncode else "success"
            printed += restore.stdout
        return printed + self.record(mode)

    def record(self, mode: str) -> str:
        expression = re.search(r"APPLY_RESULT: \$\{\{ (.*) \}\}", self.text).group(1)
        expression = re.sub(
            r"steps\.([\w-]+)\.outcome", lambda match: repr(self.outcomes[match.group(1)]), expression
        )
        result = eval(expression.replace("&&", " and ").replace("||", " or "), {})
        recorded = self.run(
            "Record promotion result",
            APPLY_RESULT=result,
            MODE=mode,
            REVISION="a" * 40,
            VERIFY_OUTCOME="",
            VERIFY_RESULT="",
            ACTOR="someone",
            PR_NUMBER="1",
            GITHUB_RUN_ID="1",
        )
        self.case.assertEqual(recorded.returncode, 0, recorded.stderr)
        return ""

    def apply_result(self) -> str:
        record = self.clone / f"promotion-records/{self.name}.json"
        return json.loads(record.read_text(encoding="utf-8"))["apply_result"]

    def commit(self) -> subprocess.CompletedProcess:
        completed = self.run(
            "Commit state + assembled (if changed)",
            DEFAULT_BRANCH="trunk",
            STATE_WRITER_TOKEN="none",
            OWNERSHIP=self.outcomes["output-owner"],
        )
        if "refused=true" in self.outputs.read_text(encoding="utf-8"):
            corrected = self.run(
                "Record the refused publication",
                RECORD=f"promotion-records/{self.name}.json",
            )
            self.case.assertEqual(corrected.returncode, 0, corrected.stderr)
        return completed


@unittest.skipUnless(
    shutil.which("bash") and shutil.which("jq"), "bash and jq run the step scripts"
)
class CloneTests(unittest.TestCase):
    """Jobs in clones of one repository, with the steps as the workflow has them."""

    PAIR = OutputFileTests.PAIR
    SHARED = OutputFileTests.SHARED

    def git(self, directory: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=directory,
            env=self.environment,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    def start(self, declared: list[str], files: dict[str, str] | None = None) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.declared = declared
        tools = self.root / "bin"
        tools.mkdir()
        # The retry loop waits between attempts.
        (tools / "sleep").write_text("#!/bin/sh\n", encoding="utf-8")
        (tools / "sleep").chmod(0o755)
        self.environment = {
            "PATH": f"{tools}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.root),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.bare = self.root / "remote.git"
        self.git(self.root, "init", "--quiet", "--bare", "--initial-branch=trunk", str(self.bare))
        seed = self.root / "seed"
        self.git(self.root, "clone", "--quiet", str(self.bare), str(seed))
        self.git(seed, "checkout", "--quiet", "-B", "trunk")
        for name in ("output_files.py", "promotion_record.py", "deployment_scope.py"):
            target = seed / ".github/scripts" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / ".github/scripts" / name, target)
        for relative, content in {
            "resources/ns/mesh/base.yaml": FRAGMENT,
            **(files or {}),
        }.items():
            (seed / relative).parent.mkdir(parents=True, exist_ok=True)
            (seed / relative).write_text(content, encoding="utf-8")
        self.seed = seed
        self.push(seed)

    def push(self, clone: Path) -> None:
        self.git(clone, "add", "-A")
        self.git(
            clone, "-c", "user.name=T", "-c", "user.email=t@example.invalid",
            "commit", "--quiet", "-m", "change",
        )
        self.git(clone, "push", "--quiet", "origin", "HEAD:trunk")

    def committed(self, relative: str) -> str:
        return self.git(self.bare, "show", f"trunk:{relative}")

    def ledger(self, name: str) -> dict:
        return json.loads(self.committed(f".state/{name}.json"))

    def assert_first_kept(self, first: str, second: str) -> None:
        shared = self.committed(self.SHARED)
        self.assertIn("mesh:" if first == "staging" else "proxies:", shared)
        self.assertNotIn("<<<<", shared)
        self.assertEqual(self.ledger(second)["note"], "é")
        self.assertEqual(
            self.ledger("staging").get("mesh_document_path"),
            self.SHARED if first == "staging" else None,
        )
        if second == "staging":
            self.assertIn("# staging\n", self.committed("assembled/staging.yaml"))

    def test_first_publications_at_the_same_moment_keep_both_ledgers(self):
        for job in JOBS:
            for first, second in (self.PAIR, self.PAIR[::-1]):
                with self.subTest(job=job, first=first):
                    self.start(self.PAIR)
                    jobs = [Job(self, job, name) for name in (first, second)]
                    for running in jobs:
                        printed = running.apply(mesh=running.name == "staging")
                        self.assertIn("::warning::", printed)
                    won, lost = (running.commit() for running in jobs)
                    self.assertEqual(won.returncode, 0, won.stdout + won.stderr)
                    self.assertEqual(lost.returncode, 1, lost.stdout + lost.stderr)
                    self.assertIn("Pushed state on attempt 2", lost.stdout)
                    self.assertIn(f"::error::{self.SHARED} holds the", lost.stdout)
                    self.assertIn(f"environment '{first}'", lost.stdout)
                    self.assert_first_kept(first, second)
                    self.assertEqual(self.ledger(second)["applies"], 1)
                    self.assertEqual(
                        [running.apply_result() for running in jobs], ["success", "failure"]
                    )

    def test_one_after_the_other_the_second_is_refused(self):
        for job in JOBS:
            for first, second in (self.PAIR, self.PAIR[::-1]):
                with self.subTest(job=job, first=first):
                    self.start(self.PAIR)
                    # The second environment has a ledger from earlier.
                    earlier = Job(self, job, second)
                    earlier.apply(mode="api")
                    self.assertEqual(earlier.commit().returncode, 0)
                    winner = Job(self, job, first)
                    winner.apply(mesh=first == "staging")
                    self.assertEqual(winner.commit().returncode, 0)
                    loser = Job(self, job, second)
                    printed = loser.apply(mesh=second == "staging")
                    self.assertIn(f"::error::{self.SHARED} holds the", printed)
                    self.assertEqual(loser.apply_result(), "failure")
                    self.assertEqual(loser.commit().returncode, 0)
                    self.assert_first_kept(first, second)
                    if second == "staging":
                        # The refused apply is in the ledger, its claim is not, so
                        # giving up the mesh policy is enough to go on.
                        self.assertEqual(self.ledger(second)["applies"], 2)
                        fixed = Job(self, job, second)
                        self.assertNotIn("::error::", fixed.apply(mesh=False))
                        self.assertEqual(fixed.apply_result(), "success")
                        self.assertEqual(fixed.commit().returncode, 0)

    def test_a_check_that_could_not_finish_commits_everything_else(self):
        self.start(self.PAIR, {self.SHARED: "version: '1'\nproxies: []\n"})
        before = self.committed(self.SHARED)
        job = Job(self, "apply", "staging")
        snapshot = job.temp / "output-files-staging.json"
        job.apply(mesh=True, between=snapshot.unlink)
        self.assertEqual(job.outcomes["output-owner"], "failure")
        self.assertEqual(job.apply_result(), "failure")
        # Another push meanwhile: the document left over must not stop the rebase.
        other = Job(self, "apply", "staging-mesh")
        other.apply()
        self.assertEqual(other.commit().returncode, 0)
        now = self.committed(self.SHARED)
        self.assertNotEqual(now, before)
        committed = job.commit()
        self.assertEqual(committed.returncode, 0, committed.stderr)
        self.assertEqual(self.committed(self.SHARED), now)
        self.assertEqual(self.ledger("staging")["applies"], 1)
        self.assertIn("# staging\n", self.committed("assembled/staging.yaml"))

    def test_harmless_pairs_at_the_same_moment_both_succeed(self):
        for modes, mesh in (
            ({"staging": "file", "staging-mesh": "api"}, True),
            ({"staging": "api", "staging-mesh": "file"}, False),
            ({"staging": "file", "staging-mesh": "file"}, False),
        ):
            for order in (self.PAIR, self.PAIR[::-1]):
                with self.subTest(modes=modes, order=order):
                    self.start(self.PAIR)
                    jobs = [Job(self, "apply", name) for name in order]
                    for job in jobs:
                        job.apply(mode=modes[job.name], mesh=mesh and job.name == "staging")
                    for job in jobs:
                        committed = job.commit()
                        self.assertEqual(committed.returncode, 0, committed.stdout + committed.stderr)
                        self.assertEqual(job.apply_result(), "success")
                        self.assertEqual(self.ledger(job.name)["applies"], 1)

    def test_any_other_conflict_still_stops_the_push(self):
        self.start(self.PAIR)
        job = Job(self, "apply", "staging")
        job.apply(mesh=True)
        for relative in (".state/staging.json", self.SHARED):
            (self.seed / relative).parent.mkdir(exist_ok=True)
        (self.seed / ".state/staging.json").write_text("{}", encoding="utf-8")
        # Not the other environment's document either.
        (self.seed / self.SHARED).write_text("version: '1'\nmesh: {}\n", encoding="utf-8")
        self.push(self.seed)
        committed = job.commit()
        self.assertEqual(committed.returncode, 1)
        self.assertIn("Rebase failed", committed.stderr)
        self.assertEqual(self.committed(".state/staging.json"), "{}")

    def test_line_ending_conversion_is_not_a_change(self):
        self.start(
            self.PAIR,
            {
                ".gitattributes": "assembled/*.yaml text eol=crlf\n",
                self.SHARED: "version: '1'\nproxies: []\n",
            },
        )
        job = Job(self, "apply", "staging")
        self.assertIn(b"\r\n", (job.clone / self.SHARED).read_bytes())
        self.assertNotIn("::error::", job.apply(mesh=False))
        self.assertEqual(job.apply_result(), "success")
        refused = Job(self, "apply", "staging")
        self.assertIn("::error::", refused.apply(mesh=True))
        self.assertEqual(self.git(refused.clone, "status", "--porcelain", "--", "assembled/staging-mesh.yaml"), "")

    def test_a_git_failure_is_not_a_missing_file(self):
        self.start(self.PAIR)
        with contextlib.chdir(self.seed):
            self.assertIsNone(output_files._committed("HEAD", self.SHARED))
            with (
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                output_files._committed("0" * 40, self.SHARED)


class WorkflowTests(unittest.TestCase):
    def test_both_apply_jobs_ask_before_and_after_the_apply(self):
        workflow = (ROOT / ".github/workflows/apply-on-merge.yml").read_text(encoding="utf-8")
        apply, promote = workflow.index("\n  apply:\n"), workflow.index("\n  promote:\n")
        for job, name in (
            (workflow[apply:promote], "matrix.environment"),
            (workflow[promote:], "matrix.scope.environment"),
        ):
            order = [
                job.index(marker)
                for marker in (
                    "id: freshness",
                    "output_files.py check",
                    "- name: Apply (file mode)",
                    "output_files.py restore",
                    "- name: Commit state + assembled (if changed)",
                )
            ]
            self.assertEqual(order, sorted(order))
            for command in ("check", "restore"):
                end = job.index(f"output_files.py {command}")
                step = job[job.rindex("- name:", 0, end):end]
                self.assertIn("steps.deployment-mode.outputs.mode == 'file'", step)
                self.assertIn(f"ENVIRONMENT: ${{{{ {name} }}}}", step)
                self.assertIn("INDEPENDENT: ${{ needs.list-envs.outputs.envs }}", step)
                self.assertIn("PROMOTED: ${{ needs.list-envs.outputs.promotions }}", step)


if __name__ == "__main__":
    unittest.main()
