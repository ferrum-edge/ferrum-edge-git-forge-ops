#!/usr/bin/env python3
"""Keep two file-mode environments from replacing each other's output (#884).

File mode publishes `assembled/<env>.yaml`, the gateway document, and, when the
repository declares mesh policy, `assembled/<env>-mesh.yaml`. The second is also
the gateway document of an environment that is named `<env>-mesh`. Whether that
is a problem depends on facts no single place holds: each environment's mode is
a GitHub Environment variable, and which mesh fragments an environment publishes
is decided while it is applied. So `apply-on-merge.yml` asks twice:

    check    before the apply: refuse when the file is known to be the other
             environment's, warn when it may become so
    restore  after it: put the other environment's gateway document back when
             this apply replaced it by a mesh document, and fail

Every other combination, one environment in API mode for example, is allowed.

Run from the root of a checkout of the revision being applied.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MESH = "mesh"
GATEWAY = "gateway"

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


def _committed(path: str) -> bytes | None:
    result = subprocess.run(
        ["git", "show", f"HEAD:{path}"], check=False, capture_output=True
    )
    return result.stdout if result.returncode == 0 else None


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


def _published_mesh_to(environment: str) -> object:
    content = _read(Path(".state", f"{environment}.json"))
    if content is None:
        return None
    ledger = json.loads(content)
    return ledger.get("mesh_document_path") if isinstance(ledger, dict) else None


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
            print(
                f"::error::{path} holds the mesh document of environment "
                f"'{mesh_owner}', and applying environment '{environment}' would "
                f"replace it by its own gateway document. {SEE} If '{mesh_owner}' no "
                "longer publishes one in file mode, delete the file instead."
            )
        elif kind is None and _declares_mesh() and not _applied_in_api_mode(mesh_owner):
            _warn(path, environment, mesh_owner, environment)

    gateway_owner = f"{environment}-mesh"
    if gateway_owner in declared:
        path = f"assembled/{gateway_owner}.yaml"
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
    before = _committed(path)
    if document_kind(before) != GATEWAY or _read(Path(path)) == before:
        return 0
    subprocess.run(["git", "checkout", "HEAD", "--", path], check=True)
    print(
        _replaces_gateway(path, environment, owner, "was about to replace")
        + " The file was put back and is not committed; the rest of this apply is."
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "restore"))
    args = parser.parse_args(argv)
    environment = os.environ["ENVIRONMENT"]
    declared = declared_environments(
        os.environ.get("INDEPENDENT", ""), os.environ.get("PROMOTED", "")
    )
    return (check if args.command == "check" else restore)(environment, declared)


if __name__ == "__main__":
    sys.exit(main())
