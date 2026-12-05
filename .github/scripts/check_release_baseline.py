#!/usr/bin/env python3
"""Check the committed release pairing against source, docs, and pins.

Everything version-specific is derived from `release/baseline.json`: the
release notes file is `release/notes-<gitforgeops.tag>.md`, and the paired
Ferrum Edge version is `validator.version`. That version must be a plain
`vMAJOR.MINOR.PATCH` tag and must agree with every other place the pairing is
recorded (the allowlist line approving the pinned digest, the Dockerfile
gateway stage, the vendored contracts PIN, the release notes and the release
README), so moving the pin is one reviewed
change that cannot leave a stale copy behind.

`release/baseline.json` describes the release under preparation (whose version
is `Cargo.toml`'s). Pushing tag `vMAJOR.MINOR.PATCH` triggers `release.yml`,
which verifies the merged PR checks, validates this baseline, verifies a fresh
sealed real-gateway lifecycle acceptance result for the exact revision and
pinned gateway build, publishes multi-arch images with signed SLSA provenance
to GHCR and Docker Hub, and automatically creates the GitHub Release carrying
the source SHA, image digest and verification commands. No post-release
record-only commit is required.

Any optional finalized records committed under `release/records/<tag>.json`
remain validated here and immutable on the protected branch
(`check_supply_chain.py` compares them with the base tree).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
RUN_URL = re.compile(
    r"https://github\.com/ferrum-edge/ferrum-edge-git-forge-ops/actions/runs/[0-9]+\Z"
)


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")


def notes_path(record: object) -> str | None:
    """The release notes file the record's GitForgeOps tag names."""
    if not isinstance(record, dict):
        return None
    engine = record.get("gitforgeops")
    tag = engine.get("tag") if isinstance(engine, dict) else None
    if not isinstance(tag, str) or not RELEASE_TAG.fullmatch(tag):
        return None
    return f"release/notes-{tag}.md"


def allowlist_releases(policy: str, digest: str, asset: str) -> list[str]:
    """The `release <tag>` notes on every allowlist line approving `digest`."""
    releases = []
    for line in policy.splitlines():
        record, _, note = line.partition("#")
        if record.strip() != f"{digest}  {asset}":
            continue
        words = note.split()
        releases.extend(
            words[index + 1]
            for index, word in enumerate(words[:-1])
            if word == "release"
        )
    return releases


RECORDS_DIR = "release/records"


def version_key(tag: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in tag.removeprefix("v").split("."))
    return major, minor, patch


def finalized_record_issues(record: object, name: str, policy: str, root: Path) -> list[str]:
    """Why `record` is not a complete support record for a published release."""
    where = f"{RECORDS_DIR}/{name}"
    if not isinstance(record, dict) or record.get("schema_version") != 1:
        return [f"{where} must be a version-1 object"]
    engine = record.get("gitforgeops")
    validator = record.get("validator")
    gateway = record.get("tested_gateway")
    lifecycle = record.get("lifecycle")
    if not all(isinstance(item, dict) for item in (engine, validator, gateway, lifecycle)):
        return [f"{where} has an invalid component object"]
    issues = []
    tag = engine.get("tag")
    version = engine.get("version")
    if not isinstance(tag, str) or not RELEASE_TAG.fullmatch(tag) or tag != f"v{version}":
        return [f"{where} must name a vMAJOR.MINOR.PATCH tag matching its version"]
    if name != f"{tag}.json":
        issues.append(f"{where} must be named {tag}.json")
    if record.get("status") != "supported":
        issues.append(f"{where} must be finalized with status supported")
    if not isinstance(engine.get("source_sha"), str) or not SHA.fullmatch(engine["source_sha"]):
        issues.append(f"{where} needs an exact source SHA")
    if not isinstance(engine.get("image_digest"), str) or not DIGEST.fullmatch(
        engine["image_digest"]
    ):
        issues.append(f"{where} needs an immutable image digest")
    if not isinstance(lifecycle.get("run_url"), str) or not RUN_URL.fullmatch(
        lifecycle["run_url"]
    ):
        issues.append(f"{where} needs a lifecycle run URL")
    edge_version = validator.get("version")
    pin = validator.get("sha256")
    asset = validator.get("asset")
    if (
        not isinstance(edge_version, str)
        or not RELEASE_TAG.fullmatch(edge_version)
        or gateway.get("version") != edge_version
        or not isinstance(pin, str)
        or not _SHA256_HEX_RE.fullmatch(pin)
        or gateway.get("binary_sha256") != pin
        or not isinstance(asset, str)
        or not any(
            line.split("#", 1)[0].strip() == f"{pin}  {asset}" for line in policy.splitlines()
        )
    ):
        issues.append(f"{where} must name one allowlisted validator and matching tested gateway")
    if gateway.get("image") != "docker.io/ferrumedge/ferrum-edge" or not (
        isinstance(gateway.get("image_digest"), str) and DIGEST.fullmatch(gateway["image_digest"])
    ):
        issues.append(f"{where} must name the tested gateway image digest")
    notes = root / f"release/notes-{tag}.md"
    try:
        notes_text = notes.read_text(encoding="utf-8")
    except OSError:
        issues.append(f"{where}: release notes release/notes-{tag}.md must stay committed")
    else:
        if f"# GitForgeOps {tag} release notes" not in notes_text:
            issues.append(f"release/notes-{tag}.md must name {tag}")
    return issues


def load_records(root: Path, policy: str) -> tuple[dict[str, dict], list[str]]:
    """The finalized support records, keyed by release tag."""
    directory = root / RECORDS_DIR
    if not directory.exists():
        return {}, []
    if directory.is_symlink() or not directory.is_dir():
        return {}, [f"{RECORDS_DIR} must be a directory"]
    records: dict[str, dict] = {}
    issues: list[str] = []
    for path in sorted(directory.iterdir()):
        if path.name == "README.md":
            continue
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            issues.append(f"{RECORDS_DIR}/{path.name} is not a release record (<tag>.json)")
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            issues.append(f"{RECORDS_DIR}/{path.name} cannot be read: {error}")
            continue
        problems = finalized_record_issues(record, path.name, policy, root)
        issues.extend(problems)
        if not problems:
            records[record["gitforgeops"]["tag"]] = record
    return records, issues


def pin_edge_version(pin: str) -> str | None:
    for line in pin.splitlines():
        if line.startswith("edge_version "):
            return line.removeprefix("edge_version ")
    return None


UPSTREAM_RELEASES = (
    "https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases"
)


def _parse_workflow(text: str) -> dict | None:
    """Parse a workflow with the repository's strict supply-chain YAML reader."""
    checker_path = Path(__file__).with_name("check_supply_chain.py")
    spec = importlib.util.spec_from_file_location("_gfo_supply_chain_parser", checker_path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        return module.parse_workflow(text)
    except Exception:
        return None


def _strip_bash_comment(line: str) -> str:
    """Strip an unquoted Bash comment (`#` at the start of a new shell word)."""
    in_single = False
    in_double = False
    escaped = False
    at_word_start = True
    for index, ch in enumerate(line):
        if escaped:
            escaped = False
            at_word_start = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            at_word_start = False
            continue
        if ch == "\\":
            escaped = True
            at_word_start = False
            continue
        if in_double:
            if ch == '"':
                in_double = False
            at_word_start = False
            continue
        if ch == "'":
            in_single = True
            at_word_start = False
        elif ch == '"':
            in_double = True
            at_word_start = False
        elif ch == "#" and at_word_start:
            return line[:index]
        elif ch.isspace() or ch in ";|&()":
            at_word_start = True
        else:
            at_word_start = False
    return line


def _active_shell_commands(script: str) -> list[list[str]]:
    """Non-comment logical commands (joining backslash continuations) split with shlex."""
    logical: list[str] = []
    current = ""
    for raw_line in script.splitlines():
        stripped = raw_line.strip()
        if not current and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            current += " " + stripped[:-1].rstrip()
        else:
            current = (current + " " + stripped).strip()
            if current:
                logical.append(current)
            current = ""
    if current:
        logical.append(current.strip())
    commands: list[list[str]] = []
    for line in logical:
        uncommented = _strip_bash_comment(line).strip()
        if not uncommented:
            continue
        try:
            tokens = shlex.split(uncommented, comments=False)
        except ValueError:
            tokens = uncommented.split()
        if tokens:
            commands.append(tokens)
    return commands


def _is_draft_flag(token: str, *, allow_false: bool = False) -> bool:
    if allow_false and token in ("--draft=false", "-d=false"):
        return False
    return (
        token in ("-d", "--draft")
        or token.startswith("-d=")
        or token.startswith("--draft=")
    )


def _has_valid_create_release_job(workflow: str) -> bool:
    """Structurally verify release.yml publishes the GitHub Release automatically."""
    document = _parse_workflow(workflow)
    if not isinstance(document, dict):
        return False
    jobs = document.get("jobs")
    job = jobs.get("create-release") if isinstance(jobs, dict) else None
    if not isinstance(job, dict):
        return False
    if any(str(key).casefold() == "if" for key in job):
        return False
    if job.get("needs") != ["authorize-release", "docker"]:
        return False
    steps = job.get("steps")
    if not isinstance(steps, list):
        return False
    found_create = False
    found_edit = False
    for step in steps:
        if not isinstance(step, dict) or not isinstance(step.get("run"), str):
            continue
        if any(str(key).casefold() == "if" for key in step):
            continue
        for tokens in _active_shell_commands(step["run"]):
            if tokens[:3] == ["gh", "release", "create"]:
                if any(_is_draft_flag(tok, allow_false=True) for tok in tokens[3:]):
                    return False
                found_create = True
            elif tokens[:3] == ["gh", "release", "edit"]:
                if "--draft=false" not in tokens[3:] or any(
                    _is_draft_flag(tok, allow_false=True) for tok in tokens[3:]
                ):
                    return False
                found_edit = True
    return found_create and found_edit


def check(root: Path, release_ref: str | None = None) -> list[str]:
    """Issues with the committed release pairing.

    `release_ref` is the tag being published (`release.yml` passes the pushed
    tag); it must be exactly the candidate's tag and `v` + the Cargo version.
    """
    issues: list[str] = []
    try:
        record = json.loads((root / "release/baseline.json").read_text(encoding="utf-8"))
        notes_file = notes_path(record)
        if notes_file is None:
            return ["release/baseline.json must name a vMAJOR.MINOR.PATCH gitforgeops.tag"]
        cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        readme = (root / "README.md").read_text(encoding="utf-8")
        quickstart = (root / "docs/quickstart.md").read_text(encoding="utf-8")
        notes = (root / notes_file).read_text(encoding="utf-8")
        release_readme = (root / "release/README.md").read_text(encoding="utf-8")
        policy = (root / ".github/ferrum-edge-checksums.txt").read_text(encoding="utf-8")
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        workflow = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
        contracts_pin = (root / "contracts/ferrum-contracts/PIN").read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        return [f"release baseline input cannot be read: {error}"]

    if not isinstance(record, dict) or record.get("schema_version") != 1:
        return ["release/baseline.json must be a version-1 object"]
    engine = record.get("gitforgeops", {})
    validator = record.get("validator", {})
    gateway = record.get("tested_gateway", {})
    lifecycle = record.get("lifecycle", {})
    if not all(isinstance(item, dict) for item in (engine, validator, gateway, lifecycle)):
        return ["release/baseline.json has an invalid component object"]

    version = cargo.get("package", {}).get("version")
    if engine.get("version") != version or engine.get("tag") != f"v{version}":
        issues.append("GitForgeOps release version and tag must match Cargo.toml")
    records, record_issues = load_records(root, policy)
    issues.extend(record_issues)
    if f"Release baseline: [v{version}](release/README.md)" not in readme:
        issues.append(
            f"README Development status must link to the release baseline v{version}"
        )
    if UPSTREAM_RELEASES not in readme:
        issues.append("README Development status must link to GitHub Releases")
    if f"Release baseline: [v{version}]({UPSTREAM_RELEASES}/tag/v{version})" not in quickstart:
        issues.append("quickstart must name and link the GitHub Release it describes")
    if release_ref is not None and (
        release_ref != engine.get("tag") or release_ref != f"v{version}"
    ):
        issues.append(
            f"the pushed tag {release_ref} must equal release/baseline.json's "
            f"gitforgeops.tag {engine.get('tag')} and v + the Cargo version v{version}"
        )
    if f"# GitForgeOps v{version} release notes" not in notes.splitlines():
        issues.append("release notes must name the recorded version")
    if f"# Release baseline: GitForgeOps v{version}" not in release_readme.splitlines():
        issues.append("release/README.md must name the recorded GitForgeOps version")

    pin = validator.get("sha256")
    gateway_binary = gateway.get("binary_sha256")
    if validator.get("version") != gateway.get("version"):
        issues.append("validator and tested gateway versions must agree")
    if (
        pin != gateway_binary
        or not isinstance(pin, str)
        or not _SHA256_HEX_RE.fullmatch(pin)
    ):
        issues.append("tested gateway binary must match the validator SHA-256")
    asset = validator.get("asset")
    if not isinstance(asset, str) or not any(
        line.split("#", 1)[0].strip() == f"{pin}  {asset}"
        for line in policy.splitlines()
    ):
        issues.append("validator SHA-256 must appear in the checked-in allowlist")
    edge_version = validator.get("version")
    if not isinstance(edge_version, str) or not RELEASE_TAG.fullmatch(edge_version):
        issues.append("validator version must be a vMAJOR.MINOR.PATCH Ferrum Edge release tag")
    else:
        # The digest must be the one the allowlist approved for this release,
        # so a former pairing's digest cannot certify a new version (or the
        # reverse).
        if isinstance(pin, str) and isinstance(asset, str):
            releases = allowlist_releases(policy, pin, asset)
            if releases and edge_version not in releases:
                issues.append(
                    f"the allowlist approves the validator SHA-256 for release "
                    f"{', '.join(releases)}, not {edge_version}"
                )
            elif not releases and any(
                line.split("#", 1)[0].strip() == f"{pin}  {asset}"
                for line in policy.splitlines()
            ):
                issues.append(
                    f"the allowlist line approving the validator SHA-256 must note "
                    f"`release {edge_version}`"
                )
        if pin_edge_version(contracts_pin) != edge_version:
            issues.append("contracts PIN edge_version must match the validator version")
        if f"Ferrum Edge {edge_version}" not in " ".join(notes.split()):
            issues.append("release notes must name the paired Ferrum Edge version")
        if f"Ferrum Edge {edge_version}" not in " ".join(release_readme.split()):
            issues.append("release/README.md must name the paired Ferrum Edge version")

    image = gateway.get("image")
    image_digest = gateway.get("image_digest")
    if (
        image != "docker.io/ferrumedge/ferrum-edge"
        or not isinstance(image_digest, str)
        or not DIGEST.fullmatch(image_digest)
    ):
        issues.append("tested gateway must have the versioned Docker Hub image digest")
    elif (
        f"FROM ferrumedge/ferrum-edge:{gateway.get('version')}@{image_digest} AS ferrum-edge"
        not in dockerfile
    ):
        issues.append("Dockerfile gateway base must match the tested gateway version and digest")

    status = record.get("status")
    source_sha = engine.get("source_sha")
    artifact_digest = engine.get("image_digest")
    run_url = lifecycle.get("run_url")
    candidate_tag = engine.get("tag")
    if status == "pending":
        if any(value is not None for value in (source_sha, artifact_digest, run_url)):
            issues.append("pending release must leave source, image, and evidence slots empty")
        if candidate_tag in records:
            issues.append(
                f"{RECORDS_DIR}/{candidate_tag}.json is already finalized; prepare a new "
                "version instead of reopening a published one"
            )
    elif status == "supported":
        if not isinstance(source_sha, str) or not SHA.fullmatch(source_sha):
            issues.append("supported release needs an exact source SHA")
        if not isinstance(artifact_digest, str) or not DIGEST.fullmatch(artifact_digest):
            issues.append("supported release needs an immutable image digest")
        if not isinstance(run_url, str) or not RUN_URL.fullmatch(run_url):
            issues.append("supported release needs a lifecycle run URL")
        if records.get(candidate_tag) != record:
            issues.append(
                f"a supported baseline must be finalized as {RECORDS_DIR}/{candidate_tag}.json "
                "with identical content"
            )
    else:
        issues.append("release status must be pending or supported")

    # Only a release tag publishes (`v*`).
    push = re.search(r"^  push:[ \t]*\n(?P<body>(?:(?:    .*)?\n)*)", workflow, re.MULTILINE)
    if push is None or "tags: ['v*']" not in push.group("body"):
        issues.append("release.yml must publish on release tags")
    elif re.search(r"^\s+branches(?:-ignore)?\s*:", push.group("body"), re.MULTILINE | re.IGNORECASE):
        issues.append("release.yml must not publish on branch pushes")
    if workflow.count("python3 -I .github/scripts/check_release_baseline.py") != 2:
        issues.append("both release jobs must check the baseline")
    exact_gateway_arg = (
        "gateway_args=(--gateway \"$(jq -er '.tested_gateway.binary_sha256' "
        "release/baseline.json)\""
    )
    if exact_gateway_arg not in workflow:
        issues.append("release lifecycle gate must use the exact tested gateway binary")
    if not _has_valid_create_release_job(workflow):
        issues.append("release.yml must publish the GitHub Release automatically")
    return issues


def published_tag() -> str | None:
    """The tag `release.yml` is publishing, from the Actions environment."""
    ref = os.environ.get("GITHUB_REF", "")
    if ref.startswith("refs/tags/"):
        return ref.removeprefix("refs/tags/")
    return None


def main() -> int:
    issues = check(ROOT, release_ref=published_tag())
    for issue in issues:
        print(f"release baseline: {issue}", file=sys.stderr)
    if issues:
        return 1
    print("Release baseline record, docs, validator pin, and gateway base agree.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
