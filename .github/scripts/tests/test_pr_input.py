import hashlib
import importlib.util
import io
import json
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).parents[1] / "pr_input.py"
SPEC = importlib.util.spec_from_file_location("pr_input", SCRIPT)
assert SPEC and SPEC.loader
pr_input = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pr_input)
HEAD_SHA = "a" * 40


def add_file(bundle, name, data, mode=0o644):
    payload = data.encode()
    member = tarfile.TarInfo(name)
    member.size = len(payload)
    member.mode = mode
    bundle.addfile(member, io.BytesIO(payload))


def make_archive(path, extra=None):
    with tarfile.open(path, "w:gz") as bundle:
        root = tarfile.TarInfo("repo-root/")
        root.type = tarfile.DIRTYPE
        bundle.addfile(root)
        add_file(
            bundle,
            "repo-root/resources/team/proxies/api.yaml",
            "kind: Proxy\nspec:\n  id: api\n",
        )
        # Canary executable content is present in the PR archive but must not
        # cross the data boundary into the privileged artifact.
        add_file(
            bundle,
            "repo-root/build.rs",
            'fn main() { println!("{}", std::env::var("FERRUM_ADMIN_JWT_SECRET").unwrap()); }',
            mode=0o755,
        )
        # These are valid inputs to the secretless static workflow, but live
        # review must replace routing and policy with protected-branch files.
        add_file(
            bundle,
            "repo-root/.gitforgeops/config.yaml",
            "version: 1\nenvironments:\n  production: {}\n",
        )
        add_file(
            bundle,
            "repo-root/.gitforgeops/policies.yaml",
            "version: 1\npolicies: {}\n",
        )
        if extra:
            extra(bundle)


def write_changed_paths(root, paths):
    changed_paths = root / "changed-paths.json"
    changed_paths.write_text(json.dumps(paths))
    return changed_paths


class PrInputTests(unittest.TestCase):
    def test_prepare_excludes_executable_canary_and_verifies_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            output = temp / "output"
            make_archive(archive)
            manifest = pr_input.prepare(archive, output, HEAD_SHA)
            self.assertEqual(len(manifest["files"]), 1)
            self.assertFalse((output / "build.rs").exists())
            self.assertFalse((output / ".gitforgeops/config.yaml").exists())
            self.assertFalse((output / ".gitforgeops/policies.yaml").exists())
            pr_input.verify(output, HEAD_SHA)

    def test_prepare_rejects_symlinks_in_declarative_tree(self):
        def extra(bundle):
            member = tarfile.TarInfo("repo-root/resources/team/proxies/escape.yaml")
            member.type = tarfile.SYMTYPE
            member.linkname = "../../../../build.rs"
            bundle.addfile(member)

        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            make_archive(archive, extra)
            with self.assertRaisesRegex(pr_input.InputError, "links are forbidden"):
                pr_input.prepare(archive, temp / "output", HEAD_SHA)

    def test_prepare_rejects_traversal_and_executable_yaml(self):
        for name, mode, expected in [
            ("repo-root/resources/../escape.yaml", 0o644, "unsafe archive path"),
            (
                "repo-root/resources/team/proxies/executable.yaml",
                0o755,
                "executable declarative file",
            ),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"

                def extra(bundle):
                    add_file(bundle, name, "kind: Proxy\nspec: {}\n", mode)

                make_archive(archive, extra)
                with self.assertRaisesRegex(pr_input.InputError, expected):
                    pr_input.prepare(archive, temp / "output", HEAD_SHA)

    def test_prepare_rejects_special_ambiguous_and_oversized_members(self):
        yaml = "repo-root/resources/team/proxies/extra.yaml"

        def special(kind):
            def extra(bundle):
                member = tarfile.TarInfo(yaml)
                member.type = kind
                member.linkname = "repo-root/build.rs"
                bundle.addfile(member)

            return extra

        def regular(name, data="kind: Proxy\nspec: {}\n"):
            return lambda bundle: add_file(bundle, name, data)

        for label, extra, expected in [
            ("hard link", special(tarfile.LNKTYPE), "links are forbidden"),
            ("fifo", special(tarfile.FIFOTYPE), "special files are forbidden"),
            (
                # Extraction order would decide which bytes were reviewed.
                "duplicate",
                regular("repo-root/resources/team/proxies/api.yaml"),
                "duplicate declarative path",
            ),
            (
                "second root",
                regular("other-root/resources/team/proxies/extra.yaml"),
                "more than one top-level root",
            ),
            (
                "oversized",
                regular(yaml, "#" * (pr_input.MAX_FILE_BYTES + 1)),
                "declarative file exceeds",
            ),
        ]:
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"
                output = temp / "output"
                make_archive(archive, extra)
                with self.assertRaisesRegex(pr_input.InputError, expected):
                    pr_input.prepare(archive, output, HEAD_SHA)
                self.assertEqual(
                    list(output.iterdir()), [], "a refused archive writes nothing"
                )

    def test_prepare_rejects_unsupported_declarative_file_extensions(self):
        for name in [
            "resources/team/proxies/api.YAML",
            "resources/team/proxies/api.yam",
            "resources/team/proxies/api.yaml.bak",
            "overlays/prod/team/proxies/api.json",
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"

                def extra(bundle):
                    add_file(bundle, f"repo-root/{name}", "kind: Proxy\nspec: {}\n")

                make_archive(archive, extra)
                with self.assertRaisesRegex(pr_input.InputError, "unsupported file"):
                    pr_input.prepare(archive, temp / "output", HEAD_SHA)

    def test_prepare_allows_documentation_and_intentionally_disabled_files(self):
        def extra(bundle):
            add_file(bundle, "repo-root/resources/team/proxies/README.md", "docs")
            add_file(bundle, "repo-root/resources/team/proxies/.gitkeep", "")
            add_file(
                bundle,
                "repo-root/resources/.gitforgeops-import.json",
                '{"schema_version": 1}',
            )
            add_file(
                bundle,
                "repo-root/resources/team/proxies/_api.yaml.bak",
                "disabled",
            )

        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            output = temp / "output"
            make_archive(archive, extra)
            manifest = pr_input.prepare(archive, output, HEAD_SHA)
            self.assertEqual(
                [entry["path"] for entry in manifest["files"]],
                ["resources/team/proxies/api.yaml"],
            )

    def test_prepare_silently_skips_os_artifacts(self):
        # Finder and Explorer drop these into any directory they display.
        # There is nothing for an author to commit that removes them for good,
        # so the trusted-input gate skips them exactly like the Rust loader.
        def extra(bundle):
            for artifact in sorted(pr_input.OS_ARTIFACT_FILES):
                add_file(
                    bundle, f"repo-root/resources/team/proxies/{artifact}", "junk"
                )
                add_file(bundle, f"repo-root/overlays/prod/team/{artifact}", "junk")

        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            output = temp / "output"
            make_archive(archive, extra)
            manifest = pr_input.prepare(archive, output, HEAD_SHA)
            self.assertEqual(
                [entry["path"] for entry in manifest["files"]],
                ["resources/team/proxies/api.yaml"],
            )

    def test_prepare_still_rejects_config_shaped_lookalikes(self):
        # The skip list matches exact names. Anything that could be a resource
        # document stays fatal: a file that looks like configuration and is
        # silently not loaded is how a typo becomes a prune.
        for name in [
            "resources/team/proxies/thumbs.db",
            "resources/team/proxies/Desktop.ini",
            "resources/team/proxies/ds_store.yaml.bak",
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"

                def extra(bundle, name=name):
                    add_file(bundle, f"repo-root/{name}", "junk")

                make_archive(archive, extra)
                with self.assertRaisesRegex(pr_input.InputError, "unsupported file"):
                    pr_input.prepare(archive, temp / "output", HEAD_SHA)

    def test_prepare_preserves_misplaced_lowercase_yaml_for_strict_validation(self):
        def extra(bundle):
            add_file(bundle, "repo-root/resources/api.yaml", "kind: Proxy\nspec: {}\n")

        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            output = temp / "output"
            make_archive(archive, extra)
            manifest = pr_input.prepare(archive, output, HEAD_SHA)
            self.assertIn(
                "resources/api.yaml",
                [entry["path"] for entry in manifest["files"]],
            )
            pr_input.verify(output, HEAD_SHA)

    def test_verify_rejects_unexpected_and_tampered_files(self):
        for mutation, expected in [
            ("unexpected", "path set differs"),
            ("tamper", "integrity mismatch"),
        ]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"
                output = temp / "output"
                make_archive(archive)
                pr_input.prepare(archive, output, HEAD_SHA)
                if mutation == "unexpected":
                    (output / "unexpected.txt").write_text("nope")
                else:
                    target = output / "resources/team/proxies/api.yaml"
                    target.write_text("tampered")
                with self.assertRaisesRegex(pr_input.InputError, expected):
                    pr_input.verify(output, HEAD_SHA)

    def test_verify_rejects_a_manifest_that_vouches_for_forbidden_input(self):
        """The manifest travels with the artifact, so it cannot widen the input."""
        api = "resources/team/proxies/api.yaml"

        def declare(output, relative):
            path = output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("version: 1\n")
            return {
                "path": relative,
                "size": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }

        def policy(output, manifest):
            manifest["files"].append(declare(output, ".gitforgeops/policies.yaml"))

        def script(output, manifest):
            manifest["files"].append(declare(output, "resources/team/run.sh"))

        def duplicate(_output, manifest):
            manifest["files"].append(dict(manifest["files"][0]))

        def missing(output, _manifest):
            (output / api).unlink()

        def executable(output, _manifest):
            (output / api).chmod(0o755)

        def symlink(output, _manifest):
            # Same bytes, so only the file type can refuse it.
            real = output.parent / "real.yaml"
            (output / api).rename(real)
            (output / api).symlink_to(real)

        def schema(_output, manifest):
            manifest["schema_version"] = 2

        for change, expected in [
            (policy, "unexpected path"),
            (script, "unexpected path"),
            (duplicate, "duplicate path"),
            (missing, "path set differs"),
            (executable, "executable file"),
            (symlink, "non-regular file"),
            (schema, "unsupported review artifact manifest schema"),
        ]:
            with self.subTest(change.__name__), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                archive = temp / "pr.tar.gz"
                output = temp / "output"
                make_archive(archive)
                manifest = pr_input.prepare(archive, output, HEAD_SHA)
                change(output, manifest)
                (output / pr_input.MANIFEST_NAME).write_text(json.dumps(manifest))
                with self.assertRaisesRegex(pr_input.InputError, expected):
                    pr_input.verify(output, HEAD_SHA)

    def test_verify_rejects_head_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            output = temp / "output"
            make_archive(archive)
            pr_input.prepare(archive, output, HEAD_SHA)
            with self.assertRaisesRegex(pr_input.InputError, "head SHA"):
                pr_input.verify(output, "b" * 40)

    def test_a_manifest_that_prepare_writes_is_one_that_verify_reads(self):
        # As many files as `prepare` accepts, with 94-character paths: the
        # manifest is larger than any single input file may be.
        def extra(bundle):
            for index in range(pr_input.MAX_FILES - 1):
                name = f"resources/team/proxies/{index:04}-{'p' * 61}.yaml"
                self.assertEqual(len(name), 94)
                add_file(bundle, f"repo-root/{name}", "kind: Proxy\n")

        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            archive = temp / "pr.tar.gz"
            make_archive(archive, extra)
            manifest = pr_input.prepare(archive, temp / "output", HEAD_SHA)
            size = (temp / "output" / pr_input.MANIFEST_NAME).stat().st_size
            self.assertGreater(size, pr_input.MAX_FILE_BYTES)
            self.assertEqual(len(manifest["files"]), pr_input.MAX_FILES)
            self.assertEqual(
                pr_input.verify(temp / "output", HEAD_SHA), manifest
            )

            # Both sides stop at the same byte, and `prepare` before it writes.
            with mock.patch.object(pr_input, "MAX_MANIFEST_BYTES", size):
                pr_input.prepare(archive, temp / "at-limit", HEAD_SHA)
                pr_input.verify(temp / "at-limit", HEAD_SHA)
            with mock.patch.object(pr_input, "MAX_MANIFEST_BYTES", size - 1):
                with self.assertRaisesRegex(pr_input.InputError, "needs a manifest of"):
                    pr_input.prepare(archive, temp / "over", HEAD_SHA)
                self.assertEqual(list((temp / "over").iterdir()), [])
                with self.assertRaisesRegex(pr_input.InputError, "unreasonably large"):
                    pr_input.verify(temp / "output", HEAD_SHA)

    def test_trusted_targets_are_a_protected_environment_namespace_product(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/ferrum").mkdir(parents=True)
            (root / "resources/team-a").mkdir()
            targets = pr_input.trusted_targets(
                root,
                json.dumps(
                    [
                        {
                            "environment": "staging",
                            "live_review": True,
                            "monitoring_environment": "unused",
                            "unattended_monitoring": False,
                            "namespaces": None,
                        },
                        {
                            "environment": "production",
                            "live_review": True,
                            "monitoring_environment": "unused",
                            "unattended_monitoring": False,
                            "namespaces": ["team-a"],
                        },
                        {
                            "environment": "file-output",
                            "live_review": False,
                            "monitoring_environment": "unused",
                            "unattended_monitoring": False,
                            "namespaces": None,
                        },
                    ]
                ),
                write_changed_paths(
                    root,
                    [
                        "resources/team-a/proxies/api.yaml",
                        "overlays/staging/ferrum/proxies/api.yaml",
                    ],
                ),
            )
            self.assertEqual(
                targets,
                [
                    {"environment": "production", "namespace": "team-a"},
                    {"environment": "staging", "namespace": "ferrum"},
                    {"environment": "staging", "namespace": "team-a"},
                ],
            )

    def test_trusted_targets_reject_symlinked_namespace_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            resources = root / "resources"
            resources.mkdir()
            (resources / "linked").symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(pr_input.InputError, "may not be a symlink"):
                pr_input.trusted_targets(
                    root,
                    '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                    write_changed_paths(root, ["resources/linked/proxies/api.yaml"]),
                )

    def test_trusted_targets_accept_the_optional_promotion_key(self):
        # `promotion_requires` is `skip_serializing_if`, so it is absent for an
        # independent environment and present for a promoted one. Live review
        # routes on neither, but must accept both shapes.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/ferrum").mkdir(parents=True)
            for scope in (
                '{"environment":"production","live_review":true,"namespaces":null,'
                '"monitoring_environment":"production","unattended_monitoring":false}',
                '{"environment":"production","live_review":true,"namespaces":null,'
                '"monitoring_environment":"production","unattended_monitoring":false,'
                '"promotion_requires":"staging"}',
            ):
                with self.subTest(scope=scope):
                    self.assertEqual(
                        pr_input.trusted_targets(
                            root,
                            f"[{scope}]",
                            write_changed_paths(
                                root, ["resources/ferrum/proxies/api.yaml"]
                            ),
                        ),
                        [{"environment": "production", "namespace": "ferrum"}],
                    )

    def test_trusted_targets_reject_malformed_or_duplicate_scope(self):
        cases = [
            '["production"]',
            '[{"environment":"production","live_review":true,"namespaces":["unsafe namespace"],"monitoring_environment":"production","unattended_monitoring":false}]',
            '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false},'
            '{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
            '[{"environment":"production","live_review":true,"namespaces":null,"extra":true,"monitoring_environment":"production","unattended_monitoring":false}]',
            '[{"environment":"production","live_review":"yes","namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
            # A scope missing a field `EnvironmentScope` always serializes is
            # an older or hand-written payload, not a newer one. Accepting it
            # would mean routing on a shape nobody produces.
            '[{"environment":"production","live_review":true,"namespaces":null}]',
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/team").mkdir(parents=True)
            for payload in cases:
                with self.subTest(payload=payload), self.assertRaises(
                    pr_input.InputError
                ):
                    pr_input.trusted_targets(
                        root,
                        payload,
                        write_changed_paths(
                            root, ["resources/team/proxies/api.yaml"]
                        ),
                    )

    def test_trusted_targets_exclude_untouched_and_new_namespaces(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/touched").mkdir(parents=True)
            (root / "resources/untouched").mkdir()
            targets = pr_input.trusted_targets(
                root,
                '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                write_changed_paths(
                    root,
                    [
                        "resources/touched/proxies/api.yaml",
                        "resources/new/proxies/api.yaml",
                    ],
                ),
            )
            self.assertEqual(
                targets,
                [{"environment": "production", "namespace": "touched"}],
            )

    def test_trusted_targets_config_only_change_has_no_live_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/team").mkdir(parents=True)
            targets = pr_input.trusted_targets(
                root,
                '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                write_changed_paths(root, [".gitforgeops/policies.yaml"]),
            )
            self.assertEqual(targets, [])

    def test_trusted_targets_ignore_non_resource_files_under_declarative_roots(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/team").mkdir(parents=True)
            targets = pr_input.trusted_targets(
                root,
                '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                write_changed_paths(
                    root,
                    ["overlays/README.md", "resources/README.md", "resources/team/.gitkeep"],
                ),
            )
            self.assertEqual(targets, [])

    def test_trusted_targets_ignore_non_targetable_namespace_names(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/team").mkdir(parents=True)
            (root / "resources/_shared").mkdir()
            targets = pr_input.trusted_targets(
                root,
                '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                write_changed_paths(
                    root,
                    [
                        "resources/_shared/proxies/api.yaml",
                        "overlays/My Overlay/team/proxies/api.yaml",
                        "resources/team/proxies/api.yaml",
                    ],
                ),
            )
            self.assertEqual(
                targets, [{"environment": "production", "namespace": "team"}]
            )

    def test_trusted_targets_reject_matrix_larger_than_github_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            changed = []
            for index in range(pr_input.MAX_LIVE_REVIEW_TARGETS + 1):
                namespace = f"team-{index}"
                (root / "resources" / namespace).mkdir(parents=True)
                changed.append(f"resources/{namespace}/proxies/api.yaml")
            with self.assertRaisesRegex(pr_input.InputError, "256-job matrix limit"):
                pr_input.trusted_targets(
                    root,
                    '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]',
                    write_changed_paths(root, changed),
                )

    def test_trusted_targets_reject_unsafe_changed_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "resources/team").mkdir(parents=True)
            scopes = '[{"environment":"production","live_review":true,"namespaces":null,"monitoring_environment":"production","unattended_monitoring":false}]'
            for path in ("resources/../escape.yaml", "/resources/team/api.yaml", 7):
                with self.subTest(path=path), self.assertRaises(pr_input.InputError):
                    pr_input.trusted_targets(
                        root, scopes, write_changed_paths(root, [path])
                    )


_QUOTED_STRING_RE = re.compile(r'"([^"]*)"')
_PUB_FIELD_RE = re.compile(r"^    pub (\w+):", re.MULTILINE)
_OPTIONAL_PUB_FIELD_RE = re.compile(r'#\[serde\(skip_serializing_if[^\]]*\]\s*\n\s*pub (\w+):')
_IMPORT_MANIFEST_FILENAME_RE = re.compile(r'pub const IMPORT_MANIFEST_FILENAME: &str = "([^"]+)";')


class AllowlistParityTests(unittest.TestCase):
    """The Rust loader and this gate guard the same `resources/` and
    `overlays/` trees on either side of the trusted-review boundary. A file one
    of them skips and the other rejects (or vice versa) means a PR that passes
    static validation and then fails live review, or worse, an artifact that
    silently omits a resource. Rather than hope the two lists stay in step,
    read the Rust ones and compare."""

    REPO_ROOT = Path(__file__).resolve().parents[3]

    def _rust_array(self, source: str, name: str) -> list[str]:
        start = source.index(f"const {name}:")
        body = source[start : source.index("];", start)]
        return _QUOTED_STRING_RE.findall(body[body.index("=") :])

    def test_trusted_scope_keys_match_the_rust_environment_scope(self):
        """A field added to `EnvironmentScope` must be decided about here.

        This is the check that was missing. `envs --include-scopes` serializes
        that struct, `pr_input` validates its shape with a closed key set, and
        nothing tied the two together — so adding `monitoring_environment` on
        the Rust side broke trusted live review on `main` with a message about
        a contract nobody had touched.

        Failing here instead means the person adding a field is told to decide
        whether live review should route on it, at the moment they add it.
        """
        source = (self.REPO_ROOT / "src/config/repo_config.rs").read_text()
        start = source.index("pub struct EnvironmentScope {")
        body = source[start : source.index("\n}", start)]
        # Field declarations only: skip doc comments and serde attributes.
        fields = set(_PUB_FIELD_RE.findall(body))
        self.assertTrue(fields, body)

        declared = pr_input.TRUSTED_SCOPE_KEYS | pr_input.TRUSTED_SCOPE_OPTIONAL_KEYS
        self.assertEqual(
            fields,
            declared,
            "EnvironmentScope and pr_input's trusted scope contract have drifted",
        )
        # A `skip_serializing_if` field may be absent from the JSON, so it
        # belongs in the optional set and nowhere else.
        skipped = set(_OPTIONAL_PUB_FIELD_RE.findall(body))
        self.assertEqual(skipped, set(pr_input.TRUSTED_SCOPE_OPTIONAL_KEYS))

    def test_non_config_allowlist_matches_the_rust_loader(self):
        strict = (self.REPO_ROOT / "src/config/strict.rs").read_text()
        # `NON_CONFIG_FILES` names the import manifest through a constant, so
        # the literal comes from `import::IMPORT_MANIFEST_FILENAME`.
        expected = set(self._rust_array(strict, "NON_CONFIG_FILES"))
        expected.add(self._import_manifest_filename())
        self.assertEqual(expected, pr_input.NON_CONFIG_FILES)

    def test_os_artifact_allowlist_matches_the_rust_loader(self):
        strict = (self.REPO_ROOT / "src/config/strict.rs").read_text()
        self.assertEqual(
            set(self._rust_array(strict, "OS_ARTIFACT_FILES")),
            pr_input.OS_ARTIFACT_FILES,
        )

    def test_import_manifest_filename_matches_the_rust_constant(self):
        # `.gitforgeops-import.json` is spelled out here but derived from
        # `import::IMPORT_MANIFEST_FILENAME` in Rust; a rename on one side
        # would otherwise make the manifest fatal input to live review.
        self.assertIn(self._import_manifest_filename(), pr_input.NON_CONFIG_FILES)

    def _import_manifest_filename(self) -> str:
        source = (self.REPO_ROOT / "src/import/mod.rs").read_text()
        match = _IMPORT_MANIFEST_FILENAME_RE.search(source)
        assert match, "IMPORT_MANIFEST_FILENAME not found in src/import/mod.rs"
        return match.group(1)


if __name__ == "__main__":
    unittest.main()
