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
import subprocess
import tempfile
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
