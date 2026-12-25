#!/usr/bin/env python3
"""Keep two file-mode environments from replacing each other's output (#884).

File mode publishes `assembled/<env>.yaml`, the gateway document, and, when the
repository declares mesh policy, `assembled/<env>-mesh.yaml`. The second is also
the gateway document of an environment that is named `<env>-mesh`. Whether that
is a problem depends on facts no single place holds: each environment's mode is
a GitHub Environment variable, and which mesh fragments an environment publishes
is decided while it is applied. So `apply-on-merge.yml` asks three times:

    check    before the apply: refuse when the file is known to be the other
             environment's, warn when it may become so
    restore  after it: put the other environment's gateway document back when
             this apply replaced it by a mesh document, and fail
    yield    when the push of the state commit was rejected: if the other
             environment published the file in the meantime, take this one's
             document out of the commit, so that the ledger can still be pushed

Whenever a document is given up, the ledger's claim to it goes back to what it
was before the apply. The rest of the ledger stays.

Every other combination, one environment in API mode for example, is allowed.

Run from the root of a checkout of the revision being applied.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MESH = "mesh"
GATEWAY = "gateway"

# `yield` exits with this when it took the document out of the commit. Any other
# failure means that it could not tell.
YIELDED = 3

SEE = "Rename one of them in .gitforgeops/config.yaml; see docs/quickstart.md."


def document_kind(content: bytes | None) -> str | None:
    """Which of the two documents this is; None for anything else.

    Both are written by the engine in block style, so their top-level keys, and
    nothing nested or quoted, start a line.
    """
    if content is None:
        return None
    if re.search(rb"^mesh:", content, re.MULTILINE):
        return MESH
    if re.search(rb"^(?:proxies|consumers|plugin_configs|upstreams):", content, re.MULTILINE):
        return GATEWAY
    return None


def _read(path: Path) -> bytes | None:
    return path.read_bytes() if path.is_file() else None


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE).stdout


def _committed(revision: str, path: str) -> str | None:
    """The blob ID of `path` at a revision, None when it is not in there.

    `ls-tree` succeeds with no output for a missing path, so a Git failure
    raises instead of passing for one.
    """
    listing = _git("ls-tree", "-z", revision, "--", path)
    return listing.split()[2].decode("ascii") if listing else None


def _blob(object_id: str | None) -> bytes | None:
    return None if object_id is None else _git("cat-file", "blob", object_id)


def _declares_mesh() -> bool:
    """Whether any resource file could be a mesh fragment.

    Read as text, so it may say yes too often. It only ever decides whether to
    warn.
    """
    for top in ("resources", "overlays"):
        for directory, _, names in os.walk(top):
            for name in names:
                if name.startswith("_") or not name.endswith((".yaml", ".yml")):
                    continue
                if b"MeshConfig" in (_read(Path(directory, name)) or b""):
                    return True
    return False


def _applied_in_api_mode(environment: str) -> bool:
    """The environment has been applied and left no gateway document."""
    return (
        Path(".state", f"{environment}.json").is_file()
        and not Path("assembled", f"{environment}.yaml").is_file()
    )


def _ledger_path(environment: str) -> str:
    return f".state/{environment}.json"


def _mesh_attribution(ledger: bytes | None) -> object:
    content = None if ledger is None else json.loads(ledger)
    return content.get("mesh_document_path") if isinstance(content, dict) else None


def _published_mesh_to(environment: str) -> object:
    return _mesh_attribution(_read(Path(_ledger_path(environment))))


def _set_mesh_attribution(environment: str, value: object) -> None:
    path = Path(_ledger_path(environment))
    content = _read(path)
    if content is None or _mesh_attribution(content) == value:
        return
    ledger = json.loads(content)
    if value is None:
        ledger.pop("mesh_document_path", None)
    else:
        ledger["mesh_document_path"] = value
    # The engine's own format, so that nothing else in the file changes.
    path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")


def _snapshot_path(environment: str) -> Path:
    return Path(os.environ["RUNNER_TEMP"], f"output-files-{environment}.json")


def _save_snapshot(environment: str, path: str) -> None:
    """What `restore` compares with: this checkout as it is before the apply.

    Not the commit, whose bytes differ from an untouched file when Git converts
    line endings, and which only Git can read.
    """
    content = _read(Path(path))
    _snapshot_path(environment).write_text(
        json.dumps(
            {
                "document": None
                if content is None
                else base64.b64encode(content).decode("ascii"),
                "attribution": _published_mesh_to(environment),
            }
        ),
        encoding="utf-8",
    )


def declared_environments(independent: str, promoted: str) -> set[str]:
    return {
        *json.loads(independent or "[]"),
        *(entry["environment"] for entry in json.loads(promoted or "[]")),
    }


def check(environment: str, declared: set[str]) -> int:
    failed = False

    mesh_owner = environment.removesuffix("-mesh")
    if mesh_owner != environment and mesh_owner in declared:
        path = f"assembled/{environment}.yaml"
        kind = document_kind(_read(Path(path)))
        if kind == MESH:
            failed = True
            print(_replaces_mesh(path, environment, mesh_owner))
        elif kind is None and _declares_mesh() and not _applied_in_api_mode(mesh_owner):
            _warn(path, environment, mesh_owner, environment)

    gateway_owner = f"{environment}-mesh"
    if gateway_owner in declared:
        path = f"assembled/{gateway_owner}.yaml"
        _save_snapshot(environment, path)
        kind = document_kind(_read(Path(path)))
        if kind == GATEWAY:
            if _published_mesh_to(environment) == path:
                failed = True
                print(_replaces_gateway(path, environment, gateway_owner, "would replace"))
            elif _declares_mesh():
                _warn(path, environment, environment, gateway_owner)
        elif kind is None and _declares_mesh() and not _applied_in_api_mode(gateway_owner):
            _warn(path, environment, environment, gateway_owner)
    return 1 if failed else 0


def _warn(path: str, applying: str, mesh_owner: str, gateway_owner: str) -> None:
    print(
        f"::warning::Environments '{mesh_owner}' and '{gateway_owner}' share {path} if "
        f"both are applied in file mode and '{mesh_owner}' publishes mesh policy: it is "
        "the mesh document of the first and the gateway document of the second. The "
        f"apply of '{applying}' goes on, because nothing shows yet that both do. Once "
        f"one of them owns the file, the other is refused. {SEE}"
    )


def _replaces_mesh(path: str, environment: str, owner: str) -> str:
    return (
        f"::error::{path} holds the mesh document of environment '{owner}', and "
        f"applying environment '{environment}' would replace it by its own gateway "
        f"document. {SEE} If '{owner}' no longer publishes one in file mode, delete "
        "the file instead."
    )


def _replaces_gateway(path: str, environment: str, owner: str, verb: str) -> str:
    return (
        f"::error::{path} holds the gateway document of environment '{owner}', and the "
        f"mesh document of environment '{environment}' {verb} it. {SEE} If '{owner}' no "
        "longer uses file mode, delete the file instead."
    )


def restore(environment: str, declared: set[str]) -> int:
    owner = f"{environment}-mesh"
    if owner not in declared:
        return 0
    path = f"assembled/{owner}.yaml"
    snapshot = json.loads(_snapshot_path(environment).read_text(encoding="utf-8"))
    if snapshot["document"] is None:
        return 0
    before = base64.b64decode(snapshot["document"])
    if document_kind(before) != GATEWAY or _read(Path(path)) == before:
        return 0
    # The ledger first: the workflow does not commit the document when this
    # step fails half-way, but it does commit the ledger.
    _set_mesh_attribution(environment, snapshot["attribution"])
    Path(path).write_bytes(before)
    print(
        _replaces_gateway(path, environment, owner, "was about to replace")
        + " The file was put back and is not committed; the rest of this apply is."
    )
    return 1


def give_way(environment: str, declared: set[str], upstream: str) -> int:
    """Drop this environment's document from the state commit at HEAD.

    Only when the branch meanwhile got the other environment's document at that
    path. Everything else in the commit is left for the rebase.
    """
    base = _git("merge-base", "HEAD", upstream).decode("ascii").strip()
    pairs = [
        # This environment's mesh document, the other's gateway document.
        (f"{environment}-mesh", f"assembled/{environment}-mesh.yaml", GATEWAY),
        # This environment's gateway document, the other's mesh document.
        (environment.removesuffix("-mesh"), f"assembled/{environment}.yaml", MESH),
    ]
    yielded = False
    for owner, path, theirs_is in pairs:
        if owner == environment or owner not in declared:
            continue
        before, ours, theirs = (
            _committed(revision, path) for revision in (base, "HEAD", upstream)
        )
        if ours == before or theirs in (before, ours):
            continue
        if document_kind(_blob(theirs)) != theirs_is:
            continue
        if before is None:
            _git("rm", "--quiet", "--force", "--", path)
        else:
            _git("checkout", "--quiet", base, "--", path)
        if theirs_is == GATEWAY:
            ledger = _ledger_path(environment)
            _set_mesh_attribution(
                environment, _mesh_attribution(_blob(_committed(base, ledger)))
            )
            if Path(ledger).is_file():
                _git("add", "--", ledger)
            message = _replaces_gateway(path, environment, owner, "was about to replace")
        else:
            message = _replaces_mesh(path, environment, owner)
        _git("commit", "--quiet", "--amend", "--no-edit", "--allow-empty")
        yielded = True
        print(
            message + " Both were applied at the same time and the other was committed "
            "first. Its document stays; the rest of this apply is committed."
        )
    return YIELDED if yielded else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    commands.add_parser("restore")
    commands.add_parser("yield").add_argument("upstream", help="the fetched branch")
    args = parser.parse_args(argv)
    environment = os.environ["ENVIRONMENT"]
    declared = declared_environments(
        os.environ.get("INDEPENDENT", ""), os.environ.get("PROMOTED", "")
    )
    if args.command == "yield":
        return give_way(environment, declared, args.upstream)
    return (check if args.command == "check" else restore)(environment, declared)


if __name__ == "__main__":
    sys.exit(main())
