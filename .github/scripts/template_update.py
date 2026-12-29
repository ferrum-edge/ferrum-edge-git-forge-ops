#!/usr/bin/env python3
"""Adopt an upstream GitForgeOps fix into a repository created from the template.

Creating a repository from the template copies files, not history: GitHub gives
the new repository a fresh root commit with no ancestor in common with upstream.
`git merge` therefore has nothing to merge, and publishing a new container image
does not update a copied workflow or a copied `src/`. Without a deliberate
mechanism, an upstream security or correctness fix simply never reaches the
customer.

The mechanism here is an explicit three-way comparison against a recorded
baseline:

    baseline (B)   the upstream commit this tree was last synced from,
                   recorded in `.gitforgeops/baseline.json`
    upstream (U)   the same path at the target upstream ref
    local    (L)   the path as it stands in this repository

Per upstream-managed path:

    B == U                  upstream did not change it      -> skip
    L == B, B != U          customer never touched it       -> take U
    L == U                  already adopted                 -> skip
    otherwise               both sides changed it           -> CONFLICT

A conflict is *reported*, never resolved. Copying an upstream tree over a
customer's file is exactly the failure this exists to prevent, and a machine
cannot know whether a local edit to `apply-on-merge.yml` was a deliberate
policy or a stale copy.

`CUSTOMER_OWNED` is the fence in the other direction: desired resources,
overlays, environment and policy configuration, the ownership ledger, generated
output, and the repository's own CODEOWNERS are never read as upstream-managed
and never written, whatever an upstream tree contains. Secrets and repository
settings live outside Git entirely and are untouched by construction.

Usage::

    template_update.py identify [--repo-root .]
    template_update.py detect-baseline [--upstream PATH|URL] [--to REF] [--write]
    template_update.py status   [--upstream PATH|URL] [--to REF] [--keep PATH ...]
    template_update.py plan     [--upstream PATH|URL] [--to REF] [--keep PATH ...]
                                [--format text|json]
    template_update.py apply    [--upstream PATH|URL] [--to REF] [--keep PATH ...]

`apply` writes only the clean updates and refuses to advance the recorded
baseline while any conflict remains, or while Git's index does not record an
executable-bit change that `core.fileMode=false` hides from it, so a
half-adopted update cannot be mistaken for a completed one. `--keep PATH` is how a conflict is resolved in
favour of the local file: it is a decision named on the command line, never a
default, and it may only name a path that is actually in conflict.

`detect-baseline` answers "which upstream commit was this tree copied from?"
by finding the upstream commit whose upstream-managed files match the local
ones most closely. A repository created with "Use this template" inherits
upstream's own `baseline.json`, which names whatever commit last wrote it —
not the commit the copy was taken from — so a fresh copy should record its
real baseline once before its first update.

Every file this tool reads or writes in the repository is reached one real
directory at a time from the repository root, never through a symbolic link:
a link, or a special file, at a managed path or at any directory above it is
refused with an error before anything is written, except that `detect-baseline`
counts a link at a managed path as a difference, without reading through it. A
path that does not normalize to somewhere under the root is refused outright.
Adopted files are written to temporary files before the first change and moved
into place, so a destination that is a link to (or a hard link of) a file
elsewhere has its own directory entry replaced instead of the other file
written through it.

Where something is not what the plan was computed from, `apply` stops and says
so instead of recovering: a file edited since, a destination that appeared
since, or two names that this file system treats as one (`docs/x` and `docs/X`
where case is ignored).
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

BASELINE_PATH = Path(".gitforgeops/baseline.json")
DEFAULT_UPSTREAM = "https://github.com/ferrum-edge/ferrum-edge-git-forge-ops.git"
DEFAULT_REF = "main"

# Files upstream used to ship and has since removed or renamed. They stay in
# `UPSTREAM_MANAGED` so an update removes a copy's unchanged file (or reports a
# conflict when the copy edited it) instead of leaving it behind for good: a
# path outside the managed fence is never compared, so its removal upstream
# would never reach anyone. `LICENSE.md` became `LICENSE`, the name the other
# Ferrum Edge repositories use.
RETIRED_UPSTREAM_MANAGED = ("LICENSE.md",)

# Paths upstream owns. A customer may edit them, but upstream's version is the
# one that carries security and correctness fixes, so a change on both sides is
# a conflict rather than a silent overwrite in either direction.
UPSTREAM_MANAGED = (
    "src",
    "tests",
    "build.rs",
    # Vendored ferrum-contracts release (PIN, schemas, vocabularies and
    # fixtures) that the shipped conformance tests read and hash.
    "contracts",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "Dockerfile",
    ".dockerignore",
    ".github/workflows",
    ".github/scripts",
    ".github/ferrum-edge-checksums.txt",
    ".github/cargo-audit-policy.json",
    ".github/dependabot.yml",
    # The agent skills, launchers and rules. Upstream changes the launchers and
    # the `.github/scripts/tests` that exercise them together, so a copy adopts
    # both. `AGENTS.md` is a link to `CLAUDE.md`, which the updater refuses, so
    # `CLAUDE.md` carries it.
    ".agents",
    ".claude",
    ".gitignore",
    ".gitforgeops/config.example.yaml",
    ".gitforgeops/policies.example.yaml",
    ".gitforgeops/smoke.example.yaml",
    ".env.example",
    "release",
    "docs",
    "README.md",
    "CHANGELOG.md",
    "CLAUDE.md",
    "SECURITY.md",
    "LICENSE",
    "LICENSE-COMMERCIAL.md",
    *RETIRED_UPSTREAM_MANAGED,
)

# Never read from upstream, never written. This is the customer's repository.
#
# `.github/CODEOWNERS` is here because the template ships upstream's
# maintainers in it and step 3 of the README tells every customer to replace
# them; adopting upstream's copy would hand review of a customer's
# launch-critical paths back to people who do not work there.
CUSTOMER_OWNED = (
    "resources",
    "overlays",
    ".gitforgeops/config.yaml",
    ".gitforgeops/policies.yaml",
    ".state",
    "assembled",
    ".github/CODEOWNERS",
)

# Written by this tool, compared by nothing.
GENERATED = (str(BASELINE_PATH),)

# What must be re-run after adopting an update, in order. Printed by `apply`
# and asserted by the test suite so the runbook and the tool cannot disagree.
POST_ADOPTION_CHECKS = (
    ("cargo fmt --all -- --check", "the engine still formats"),
    ("cargo clippy --all-targets -- -D warnings", "the engine still lints"),
    ("cargo test --test unit_tests", "the engine's own suite"),
    ("cargo test --lib", "the engine's inline library tests"),
    (
        "python3 .github/scripts/check_supply_chain.py",
        "every Action, container and validator input is still immutably pinned",
    ),
    (
        "python3 -m unittest discover -s .github/scripts/tests",
        "the workflow helpers this update may have changed",
    ),
    ("gitforgeops validate", "your resources against the pinned validator"),
    (
        "python3 .github/scripts/bootstrap_repo_settings.py --repo OWNER/REPO",
        "repository settings drift (plan only; add --apply to write)",
    ),
    (
        "gitforgeops --env ENV plan",
        "a no-op reconciliation: an engine update must not move desired state",
    ),
)


class UpdateError(RuntimeError):
    """Something the operator has to decide about."""


FULL_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def validate_object_id(value: object, field: str) -> str:
    """Accept only a full SHA-1 or SHA-256 object ID from repository data."""
    if not isinstance(value, str) or FULL_OBJECT_ID.fullmatch(value) is None:
        raise UpdateError(
            f"{field} must be a full 40- or 64-character lowercase hexadecimal "
            "Git object ID"
        )
    return value


def validate_ref(value: object, field: str) -> str:
    """Reject option-like and syntactically invalid revisions before invoking Git."""
    if not isinstance(value, str) or not value or value.startswith("-"):
        raise UpdateError(f"{field} must be a valid Git ref name")
    result = subprocess.run(
        ["git", "check-ref-format", "--allow-onelevel", value],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise UpdateError(f"{field} must be a valid Git ref name")
    return value


# `HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, `MERGE_HEAD`, ... in any case, alone or as
# the last component (`origin/HEAD`).
PSEUDO_REF = re.compile(r"(?:[A-Z]+_)*HEAD\Z", re.IGNORECASE)

# The one remote the upstream copy configures (`prepare_mirror`).
MIRROR_REMOTE = "origin"


def validate_target_ref(value: object, field: str) -> str:
    """A valid ref that names a revision, not whatever a copy last pointed at."""
    ref = validate_ref(value, field)
    if PSEUDO_REF.fullmatch(ref.rsplit("/", 1)[-1]):
        raise UpdateError(
            f"{field} {ref} is ambiguous: HEAD and the other *HEAD pseudo-refs "
            "move with whichever copy resolves them; provide an explicit branch, "
            "tag, or SHA"
        )
    # Git resolves a bare remote name through `refs/remotes/<name>/HEAD`, which
    # a fetch creates, so it is `origin/HEAD` by another spelling. Compared
    # without case, since a case-insensitive filesystem finds the loose ref
    # under any spelling.
    if ref.lower() == MIRROR_REMOTE:
        raise UpdateError(
            f"{field} {ref} is ambiguous: it names the upstream remote, which "
            "resolves to whichever branch upstream marks as its default; provide "
            "an explicit branch, tag, or SHA (a branch or tag that is really "
            f"named {ref} is refs/heads/{ref} or refs/tags/{ref})"
        )
    return ref


# The rules Git's short-name lookup tries, less `refs/remotes/<name>/HEAD`,
# which only the bare remote name `validate_target_ref` refuses could reach.
SHORT_REF_RULES = ("refs/{}", "refs/tags/{}", "refs/heads/{}", "refs/remotes/{}")
ABBREVIATED_OBJECT_ID = re.compile(r"[0-9a-f]{4,64}\Z", re.IGNORECASE)


def _ref_exists(mirror: Path, refname: str) -> bool:
    result = subprocess.run(
        ["git", "show-ref", "--verify", "--quiet", refname],
        cwd=str(mirror),
        check=False,
        capture_output=True,
    )
    return result.returncode == 0


def _mirror_refname(mirror: Path, ref: str) -> str | None:
    """The one full refname or object ID `ref` names in the upstream copy.

    Git's short-name lookup takes the first rule that matches, so an upstream
    tag named `main` would silently stand in for the `main` branch, and a
    branch named like an abbreviated commit ID for that commit. Every rule is
    checked here instead and a name that more than one of them matches is
    refused. `origin/<branch>` always names the remote-tracking ref, which an
    upstream branch literally named `origin/<branch>` cannot shadow. None means
    nothing in the copy matches (yet).
    """
    if FULL_OBJECT_ID.fullmatch(ref):
        return ref
    if ref.startswith("refs/"):
        return ref if _ref_exists(mirror, ref) else None
    if ref.startswith(f"{MIRROR_REMOTE}/"):
        refname = f"refs/remotes/{ref}"
        return refname if _ref_exists(mirror, refname) else None
    matches = [
        rule.format(ref)
        for rule in SHORT_REF_RULES
        if _ref_exists(mirror, rule.format(ref))
    ]
    if ABBREVIATED_OBJECT_ID.fullmatch(ref) and _git(
        mirror, "rev-parse", f"--disambiguate={ref}", check=False
    ).strip():
        # With no ref matching, `rev-parse` of the bare prefix finds this
        # object; with one, the name is refused below.
        matches.append(ref)
    if len(matches) > 1:
        described = [
            match if match.startswith("refs/") else f"an object ID starting {match}"
            for match in matches
        ]
        exist = "both exist" if len(described) == 2 else "all exist"
        raise UpdateError(
            f"upstream revision {ref!r} is ambiguous: {' and '.join(described)} "
            f"{exist} upstream; name the one you mean in full (for example "
            f"refs/heads/{ref} or refs/tags/{ref}, or a complete commit ID)"
        )
    return matches[0] if matches else None


def _resolves_to_commit(mirror: Path, ref: str) -> bool:
    refname = _mirror_refname(mirror, ref)
    return refname is not None and bool(
        _git(mirror, "rev-parse", "--verify", f"{refname}^{{commit}}", check=False)
    )


# -- confined filesystem access ------------------------------------------------
#
# The path lists above are lexical. What keeps them true on disk is that every
# component is opened with O_NOFOLLOW relative to the directory before it, so a
# link cannot carry a read or a write anywhere the lists do not name.

_DIRECTORY_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
)


def require_confinement_support() -> None:
    """Refuse to run where a path cannot be opened without following links."""
    supported = (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and all(
            call in os.supports_dir_fd
            for call in (
                os.open,
                os.stat,
                os.link,
                os.mkdir,
                os.rename,
                os.rmdir,
                os.unlink,
                os.readlink,
            )
        )
        and os.listdir in os.supports_fd
        and os.stat in os.supports_follow_symlinks
        and hasattr(os, "fchmod")
    )
    if not supported:
        raise UpdateError(
            "this platform cannot open a file without following symbolic links, "
            "so the template updater cannot keep its reads and writes inside the "
            "repository; run it on Linux or macOS"
        )


def _components(relative: str) -> list[str]:
    """The components of a repository-relative path that cannot leave the root."""
    parts = relative.split("/")
    if not relative or "\0" in relative or any(
        part in ("", ".", "..") or part.lower() == ".git" for part in parts
    ):
        raise UpdateError(
            f"refusing {relative!r}: it is not a normalized path inside the repository"
        )
    return parts


def _kind(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "a symbolic link"
    if stat.S_ISDIR(mode):
        return "a directory"
    if stat.S_ISREG(mode):
        return "a regular file"
    return "a special file"


def _lstat_at(parent: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _refusal(relative: str, shown: str, what: str) -> UpdateError:
    return UpdateError(
        f"refusing {relative}: {shown} is {what}. The template updater reads and "
        "writes only regular files reached through real directories inside the "
        "repository; replace the link or special file with the real file or "
        "directory, then re-run"
    )


@contextlib.contextmanager
def _parent_directory(
    root: Path, relative: str, *, create: bool = False, any_shape: bool = False
):
    """The directory holding `relative`, reached without following any link.

    Yields (descriptor, final component), or (None, final component) when a
    parent directory does not exist and `create` is false. With `any_shape`, a
    regular file where a parent directory would be counts as a missing parent,
    since nothing can exist below it. Each component is
    opened relative to the descriptor of the one before it, so a link swapped
    in while the path is walked is refused rather than followed.
    """
    parts = _components(relative)
    try:
        current = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        raise UpdateError(
            f"repository root {root} cannot be opened: {error}"
        ) from error
    missing = False
    try:
        for index, part in enumerate(parts[:-1]):
            shown = "/".join(parts[: index + 1])
            try:
                child = os.open(part, _DIRECTORY_FLAGS, dir_fd=current)
            except FileNotFoundError:
                if not create:
                    missing = True
                    break
                try:
                    os.mkdir(part, dir_fd=current)
                    child = os.open(part, _DIRECTORY_FLAGS, dir_fd=current)
                except OSError as error:
                    raise UpdateError(
                        f"refusing {relative}: {shown} could not be created as a "
                        f"directory: {error}"
                    ) from error
            except OSError as error:
                if any_shape and error.errno == errno.ENOTDIR:
                    info = _lstat_at(current, part)
                    if info is not None and stat.S_ISREG(info.st_mode):
                        missing = True
                        break
                info = _lstat_at(current, part)
                what = "not a directory" if info is None else _kind(info.st_mode)
                raise _refusal(relative, shown, what) from None
            os.close(current)
            current = child
        yield (None if missing else current), parts[-1]
    finally:
        os.close(current)


def read_local(root: Path, relative: str) -> bytes | None:
    """A regular file's bytes, or None when it (or a parent) does not exist."""
    found = _read_local_file(root, relative)
    return None if found is None else found[0]


def _read_local_file(
    root: Path, relative: str, *, any_shape: bool = False
) -> tuple[bytes, int] | None:
    """A regular file's bytes and the mode of the very file they were read from.

    With `any_shape`, a path that is a directory here, or that lies below a
    regular file, holds no file and reads as absent. A link or a special file
    is refused either way.
    """
    with _parent_directory(root, relative, any_shape=any_shape) as (parent, name):
        if parent is None:
            return None
        try:
            descriptor = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
        except FileNotFoundError:
            return None
        except OSError:
            info = _lstat_at(parent, name)
            what = "not readable" if info is None else _kind(info.st_mode)
            raise _refusal(relative, relative, what) from None
        # Checked before `fdopen`, which raises its own error for a directory.
        mode = os.fstat(descriptor).st_mode
        if not stat.S_ISREG(mode):
            os.close(descriptor)
            if any_shape and stat.S_ISDIR(mode):
                return None
            raise _refusal(relative, relative, _kind(mode))
        with os.fdopen(descriptor, "rb") as handle:
            return handle.read(), mode


def _file_above(root: Path, relative: str) -> str | None:
    """The parent of `relative` that is a regular file here, if one is."""
    parts = _components(relative)
    for length in range(1, len(parts)):
        ancestor = "/".join(parts[:length])
        with _parent_directory(root, ancestor) as (parent, name):
            info = None if parent is None else _lstat_at(parent, name)
        if info is None:
            return None
        if stat.S_ISREG(info.st_mode):
            return ancestor
    return None


def _entries_below(root: Path, relative: str) -> list[str]:
    """Everything but directories below `relative`, without following a link.

    Empty when `relative` is not a directory. Nothing is left out (an ignored
    file, a nested clone's `.git`): the caller asks what would be lost if the
    directory went away.
    """
    found: list[str] = []

    def walk(parent: int, name: str, shown: str) -> None:
        descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            for child in sorted(os.listdir(descriptor)):
                info = _lstat_at(descriptor, child)
                if info is None:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    walk(descriptor, child, f"{shown}/{child}")
                else:
                    found.append(f"{shown}/{child}")
        finally:
            os.close(descriptor)

    with _parent_directory(root, relative, any_shape=True) as (parent, name):
        info = None if parent is None else _lstat_at(parent, name)
        if info is not None and stat.S_ISDIR(info.st_mode):
            walk(parent, name, relative)
    return found


def _remove_empty_directory(root: Path, relative: str) -> None:
    """Remove the directory at `relative` when it holds nothing but directories.

    Git does not track an empty directory, so this loses nothing. A file that
    appeared below it since the plan was computed stops the run instead.
    """

    def remove(parent: int, name: str, shown: str) -> None:
        descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            for child in os.listdir(descriptor):
                info = _lstat_at(descriptor, child)
                if info is None:
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    raise UpdateError(
                        f"refusing {relative}: the directory here still holds "
                        f"{shown}/{child}; re-run to plan again"
                    )
                remove(descriptor, child, f"{shown}/{child}")
        finally:
            os.close(descriptor)
        os.rmdir(name, dir_fd=parent)

    with _parent_directory(root, relative) as (parent, name):
        info = None if parent is None else _lstat_at(parent, name)
        if info is not None and stat.S_ISDIR(info.st_mode):
            remove(parent, name, relative)


def _umask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask


# What a path held when it was planned: a file's bytes and mode, or None for no
# file. `_ANYTHING` is for a caller that planned nothing.
Evidence = Optional[tuple[bytes, int]]
_ANYTHING = object()


def _require_planned(
    parent: int | None, name: str, relative: str, planned: object
) -> bool:
    """Whether a regular file is at `name`; refuses one the plan did not see.

    Called directly before each removal and each replacement, so an edit made
    while the update runs is left alone instead of being lost.
    """
    info = None if parent is None else _lstat_at(parent, name)
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise _refusal(relative, relative, _kind(info.st_mode))
    if planned is _ANYTHING:
        return info is not None
    current: Evidence = None
    if info is not None:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
        )
        with os.fdopen(descriptor, "rb") as handle:
            current = handle.read(), os.fstat(handle.fileno()).st_mode
    if current != planned:
        raise _changed_since_planned(relative, current, planned)
    return info is not None


def _changed_since_planned(
    relative: str, current: Evidence, planned: object
) -> UpdateError:
    if planned is None:
        what = "appeared"
    elif current is None:
        what = "was removed"
    else:
        what = "changed"
    return UpdateError(
        f"{relative} {what} while the update was running, so it was left as it "
        "is. Make sure nothing else is writing to this repository, then plan again"
    )


def _temporary_name() -> str:
    # Of fixed length: a name built from the destination's own can be too long
    # for the file system although the destination's is not.
    return f".gitforgeops-template-update-{secrets.token_hex(8)}.tmp"


def _prepare_local(root: Path, relative: str, content: bytes, executable: bool) -> str:
    """Write a temporary file for `relative` and return its path.

    It goes into the closest directory above the destination that exists. The
    destination's own directory may not exist yet, or may still be the file
    this update turns into a directory.
    """
    mode = (0o777 if executable else 0o666) & ~_umask()
    parts = _components(relative)
    for length in range(len(parts) - 1, -1, -1):
        temporary = "/".join([*parts[:length], _temporary_name()])
        with _parent_directory(root, temporary, any_shape=True) as (parent, name):
            if parent is None:
                continue
            descriptor = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o666,
                dir_fd=parent,
            )
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(content)
                    os.fchmod(handle.fileno(), mode)
                    handle.flush()
                    os.fsync(handle.fileno())
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=parent)
                raise
        return temporary
    raise AssertionError("the repository root is always a directory")


def _discard_temporary(root: Path, temporary: str) -> None:
    with _parent_directory(root, temporary, any_shape=True) as (parent, name):
        if parent is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name, dir_fd=parent)


# What a file system without hard links answers to `link`.
_NO_HARD_LINKS = (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS)


def _publish_local(
    root: Path, relative: str, temporary: str, planned: object
) -> None:
    """Move a prepared temporary file to `relative`, if it is still as planned."""
    with (
        _parent_directory(root, temporary) as (source, source_name),
        _parent_directory(root, relative, create=True) as (parent, name),
    ):
        exists = _require_planned(parent, name, relative, planned)
        if not exists and planned is not _ANYTHING:
            # A link, unlike a rename, fails when the name was taken meanwhile.
            try:
                os.link(
                    source_name,
                    name,
                    src_dir_fd=source,
                    dst_dir_fd=parent,
                    follow_symlinks=False,
                )
            except FileExistsError:
                raise _changed_since_planned(relative, None, None) from None
            except OSError as error:
                if error.errno not in _NO_HARD_LINKS:
                    raise
            else:
                os.unlink(source_name, dir_fd=source)
                return
        os.rename(source_name, name, src_dir_fd=source, dst_dir_fd=parent)


def write_local(
    root: Path,
    relative: str,
    content: bytes,
    executable: bool = False,
    planned: object = _ANYTHING,
) -> None:
    """Replace a regular file (or create it) without following any link.

    The bytes go to a temporary file that is renamed over the destination,
    which replaces the destination's own directory entry: a hard link to a
    file elsewhere is detached from it rather than written through. The new
    file's mode is the one Git would check out, `0777` or `0666` less the
    umask; the permission and special bits of the file it replaces are not
    carried over.
    """
    temporary = _prepare_local(root, relative, content, executable)
    try:
        _publish_local(root, relative, temporary, planned)
    except BaseException:
        _discard_temporary(root, temporary)
        raise


def remove_local(root: Path, relative: str, planned: object = _ANYTHING) -> bool:
    """Unlink a regular file; False when there was nothing to remove."""
    with _parent_directory(root, relative, any_shape=True) as (parent, name):
        if not _require_planned(parent, name, relative, planned):
            return False
        os.unlink(name, dir_fd=parent)
        return True


# -- names a file system treats as one ------------------------------------------
#
# Git's trees tell `docs/x` and `docs/X` apart. A file system that ignores case
# does not, so there one of them can be removed or overwritten as the other.


def _folded(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


class _DiskNames:
    """How the entries of this repository are really spelled on disk."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._listings: dict[str, frozenset[str] | None] = {}
        self._ignores_case: dict[str, bool] = {}

    def _listing(self, directory: str) -> frozenset[str] | None:
        """The names in a real directory; None for anything else."""
        if directory not in self._listings:
            names: frozenset[str] | None = None
            if not directory:
                names = frozenset(os.listdir(self.root))
            else:
                with _parent_directory(self.root, directory, any_shape=True) as (
                    parent,
                    name,
                ):
                    info = None if parent is None else _lstat_at(parent, name)
                    if info is not None and stat.S_ISDIR(info.st_mode):
                        descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
                        try:
                            names = frozenset(os.listdir(descriptor))
                        finally:
                            os.close(descriptor)
            self._listings[directory] = names
        return self._listings[directory]

    def is_directory(self, relative: str) -> bool:
        return self._listing(relative) is not None

    def _exists(self, relative: str) -> bool:
        with _parent_directory(self.root, relative, any_shape=True) as (parent, name):
            return parent is not None and _lstat_at(parent, name) is not None

    def spelled(self, relative: str) -> tuple[str, str | None]:
        """(the part of `relative` that exists, its spelling on disk if different)."""
        actual = ""
        asked = ""
        for part in _components(relative):
            names = self._listing(actual)
            if names is None:
                break
            here = f"{actual}/{part}" if actual else part
            if part not in names:
                if not self._exists(here):
                    break
                # It exists under a name the directory does not list: the file
                # system found another spelling of it.
                same = sorted(name for name in names if _folded(name) == _folded(part))
                if not same:
                    raise UpdateError(
                        f"{here} exists here, but its directory lists no such "
                        "name; the template updater cannot tell which file it is"
                    )
                here = f"{actual}/{same[0]}" if actual else same[0]
            asked = f"{asked}/{part}" if asked else part
            actual = here
        return asked, None if actual == asked else actual

    def ignores_case(self, directory: str) -> bool:
        """Whether names in `directory` (existing or not) match in any case.

        Asked of an entry that is there, so a read-only command writes nothing.
        A directory with nothing to ask about answers as the one above it.
        """
        if directory not in self._ignores_case:
            answer: bool | None = None
            names = self._listing(directory) or frozenset()
            for name in sorted(names):
                other = name.swapcase()
                if other not in names and _folded(other) == _folded(name):
                    answer = self._exists(f"{directory}/{other}" if directory else other)
                    break
            if answer is None:
                answer = bool(directory) and self.ignores_case(
                    directory.rpartition("/")[0]
                )
            self._ignores_case[directory] = answer
        return self._ignores_case[directory]

    def same_entry(self, directory: str, one: str, other: str) -> bool:
        if self.ignores_case(directory):
            return True
        # macOS file systems ignore how an accent is composed even where they
        # respect case.
        return sys.platform == "darwin" and unicodedata.normalize(
            "NFC", one
        ) == unicodedata.normalize("NFC", other)


def _refuse_aliases(
    root: Path, before_tree: dict[str, TreeEntry], after_tree: dict[str, TreeEntry]
) -> set[str]:
    """Refuse an update in which two names are one entry on this file system.

    Returns the baseline-only paths that count as already removed: their file
    was renamed by hand to the spelling the target uses.
    """
    disk = _DiskNames(root)
    siblings: dict[tuple[str, str], str] = {}
    for path in sorted(after_tree):
        parts = _components(path)
        for index, part in enumerate(parts):
            directory = "/".join(parts[:index])
            first = siblings.setdefault((directory, _folded(part)), part)
            if first != part and disk.same_entry(directory, first, part):
                prefix = f"{directory}/" if directory else ""
                raise UpdateError(
                    f"upstream has both {prefix}{first} and {prefix}{part}, which "
                    "are one and the same name on this file system, so one would "
                    "replace the other. Nothing was changed. Run the update in a "
                    "checkout on a case-sensitive file system"
                )
    renamed: set[str] = set()
    for path in sorted(set(before_tree) | set(after_tree)):
        asked, actual = disk.spelled(path)
        if actual is None:
            continue
        if path not in after_tree:
            if asked != path:
                # Only a directory above it is spelled differently; the file
                # itself is gone, which is what upstream did.
                renamed.add(path)
                continue
            if actual in after_tree or (
                disk.is_directory(actual)
                and any(name.startswith(f"{actual}/") for name in after_tree)
            ):
                # The file is gone. What is there now has the target's spelling:
                # a file, or the directory upstream made of it, whose entries
                # are checked like any other.
                renamed.add(path)
                continue
            raise UpdateError(
                f"upstream removed {path}, but this repository has it as {actual}, "
                "and both are one and the same name on this file system. Nothing "
                f"was changed. Remove {actual} (`git rm`) if you do not need it, or "
                f"rename it to a name that differs from {path} in more than case, "
                "then re-run"
            )
        raise UpdateError(
            f"upstream has {asked}, but this repository has it as {actual}, and "
            "both are one and the same name on this file system. Nothing was "
            f"changed. Rename it to upstream's spelling (`git mv {shlex.quote(actual)} "
            f"{shlex.quote(asked)}`), then re-run"
        )
    return renamed


@dataclass
class Baseline:
    upstream: str
    ref: str
    commit: str

    @classmethod
    def load(cls, root: Path) -> "Baseline | None":
        content = read_local(root, BASELINE_PATH.as_posix())
        if content is None:
            return None
        try:
            data = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise UpdateError(f"{BASELINE_PATH} is not valid JSON: {error}") from error
        if not isinstance(data, dict):
            raise UpdateError(f"{BASELINE_PATH} must contain a JSON object")
        missing = [key for key in ("upstream", "ref", "commit") if not data.get(key)]
        if missing:
            raise UpdateError(
                f"{BASELINE_PATH} is missing {', '.join(missing)}; it records which "
                "upstream revision this tree was last synced from and an update "
                "cannot be computed without it"
            )
        if not isinstance(data["upstream"], str) or data["upstream"].startswith("-"):
            raise UpdateError(
                f"{BASELINE_PATH} upstream must be a path or URL, not a Git option"
            )
        return cls(
            data["upstream"],
            validate_ref(data["ref"], f"{BASELINE_PATH} ref"),
            validate_object_id(data["commit"], f"{BASELINE_PATH} commit"),
        )

    def write(self, root: Path, planned: object = _ANYTHING) -> None:
        write_local(
            root,
            BASELINE_PATH.as_posix(),
            (
                json.dumps(
                    {
                        "upstream": self.upstream,
                        "ref": self.ref,
                        "commit": self.commit,
                        "_comment": (
                            "The upstream revision this repository's upstream-managed "
                            "files were last synced from. Written by "
                            ".github/scripts/template_update.py; see "
                            "docs/template-updates.md."
                        ),
                    },
                    indent=2,
                )
                + "\n"
            ).encode("utf-8"),
            planned=planned,
        )


UNCHANGED = "unchanged"
ADOPT = "adopt"
ALREADY = "already-adopted"
LOCAL_ONLY = "local-only"
CONFLICT = "conflict"
KEPT = "kept"


@dataclass
class Change:
    path: str
    action: str
    detail: str


@dataclass(frozen=True)
class TreeEntry:
    """One `git ls-tree` row: the mode says whether the blob is a file or a link."""

    mode: str
    kind: str
    object_id: str

    @property
    def regular(self) -> bool:
        return self.kind == "blob" and self.mode in ("100644", "100755")

    @property
    def executable(self) -> bool:
        return self.mode == "100755"

    def describe(self) -> str:
        if self.mode == "120000":
            return "a symbolic link"
        if self.kind == "commit":
            return "a submodule"
        return f"a {self.kind} with mode {self.mode}"


@dataclass(frozen=True)
class IndexUpdate:
    """An executable bit upstream changed that Git's index here lacks."""

    executable: bool
    # What the index has: another "mode", nothing ("missing"), the sides of an
    # unfinished merge ("unmerged"), or an edit that is nowhere else ("staged").
    state: str
    # Missing, and the repository's ignore rules cover the path.
    ignored: bool = False

    def command(self, path: str) -> str | None:
        """How to record it; None when that would replace something staged."""
        if self.state in ("unmerged", "staged"):
            return None
        return _index_command(path, self.executable, force=self.ignored)

    def describe(self) -> str:
        what = f"upstream made it {_mode_name(self.executable)}"
        if self.state == "unmerged":
            return (
                f"{what}, but Git's index holds an unfinished merge of it; resolve "
                "that first"
            )
        if self.state == "staged":
            return (
                f"{what}, but Git's index holds a staged edit that is neither in the "
                "file here nor committed, and `git add` would replace it; commit it, "
                "or unstage it with `git restore --staged`, then run this again"
            )
        if self.ignored:
            return (
                f"{what}; it is not in Git's index, and your ignore rules cover it, "
                "so the command below adds it with --force"
            )
        if self.state == "missing":
            return f"{what}; it is not in Git's index yet"
        return f"{what}; Git's index records the other mode"


@dataclass
class Plan:
    baseline: Baseline
    target: str
    changes: list[Change] = field(default_factory=list)
    # The target revision's managed entries, so `apply` writes exactly the blob
    # and mode the plan was computed from.
    target_tree: dict[str, TreeEntry] = field(default_factory=dict)
    # What each path to adopt held here when it was planned.
    planned: dict[str, Evidence] = field(default_factory=dict)
    # Adopted paths whose executable bit upstream changed while Git's index
    # here does not record the new one, and `core.fileMode=false` keeps
    # `git add` from noticing.
    index_updates: dict[str, IndexUpdate] = field(default_factory=dict)
    # The mode upstream gave each path whose mode it changed, when the index is
    # what records it.
    index_modes: dict[str, str] = field(default_factory=dict)

    @property
    def adoptable(self) -> list[Change]:
        return [change for change in self.changes if change.action == ADOPT]

    @property
    def conflicts(self) -> list[Change]:
        return [change for change in self.changes if change.action == CONFLICT]

    @property
    def preserved(self) -> list[Change]:
        return [change for change in self.changes if change.action == LOCAL_ONLY]

    @property
    def kept(self) -> list[Change]:
        return [change for change in self.changes if change.action == KEPT]


def _git(repo: Path, *args: str, check: bool = True) -> str:
    result = subprocess.run(
        ["git", *args], cwd=str(repo), check=False, text=True, capture_output=True
    )
    if check and result.returncode != 0:
        raise UpdateError(
            f"git {' '.join(args)} failed in {repo}: {result.stderr.strip()}"
        )
    return result.stdout


def _c_locale() -> dict[str, str]:
    """The environment with Git's messages in English, so they can be matched."""
    return {**os.environ, "LC_ALL": "C"}


def _object(mirror: Path, object_id: str) -> bytes:
    result = subprocess.run(
        ["git", "cat-file", "blob", object_id],
        cwd=str(mirror),
        check=False,
        capture_output=True,
    )
    if result.returncode != 0:
        raise UpdateError(
            f"upstream blob {object_id} could not be read: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}"
        )
    return result.stdout


def _honours_file_mode(root: Path) -> bool:
    """False when the customer repository sets `core.fileMode=false`.

    Git then ignores the executable bit in the work tree, so neither does the
    comparison: a checkout on a filesystem without one is not a local edit.
    Outside a Git work tree there is no index to record a mode instead, so the
    executable bit counts whatever a global `core.fileMode` says.
    """
    result = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "config",
            "--type=bool",
            "--get",
            "core.fileMode",
        ],
        cwd=str(root),
        check=False,
        capture_output=True,
        text=True,
        env=_c_locale(),
    )
    if result.returncode == 1:
        return True
    if result.returncode != 0:
        raise UpdateError(
            f"git config core.fileMode failed in {root}: {result.stderr.strip()}"
        )
    return result.stdout.strip() != "false" or not _inside_work_tree(root)


def _index_entries(root: Path) -> dict[str, tuple[str, str]]:
    """The mode and blob Git's index records for each tracked managed path.

    The mode is "unmerged" for the sides of an unfinished merge.
    """
    listing = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--stage",
            "--",
            *UPSTREAM_MANAGED,
        ],
        cwd=str(root),
        check=False,
        capture_output=True,
        env=_c_locale(),
    )
    if listing.returncode != 0:
        raise UpdateError(
            f"git ls-files failed in {root}: "
            f"{listing.stderr.decode('utf-8', 'replace').strip()}"
        )
    entries: dict[str, tuple[str, str]] = {}
    for record in listing.stdout.split(b"\0"):
        meta, _, path = record.partition(b"\t")
        parts = meta.split()
        if len(parts) == 3:
            entries[os.fsdecode(path)] = (
                parts[0].decode("ascii") if parts[2] == b"0" else "unmerged",
                parts[1].decode("ascii"),
            )
    return entries


def _staged_edits(
    root: Path,
    entries: dict[str, tuple[str, str]],
    known: dict[str, set[str | None]],
) -> set[str]:
    """Those paths of `known` whose staged contents exist nowhere else.

    `known` holds the blobs of the file here and upstream. The last commit is
    the other place a staged blob can still be found.
    """
    unknown = {path for path, blobs in known.items() if entries[path][1] not in blobs}
    if not unknown or not _git(
        root, "rev-parse", "--quiet", "--verify", "HEAD", check=False
    ):
        return unknown
    listing = _git(
        root, "--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", *sorted(unknown)
    )
    for record in listing.split("\0"):
        meta, _, path = record.partition("\t")
        if path in unknown and meta.split()[2] == entries[path][1]:
            unknown.discard(path)
    return unknown


def _mode_name(executable: bool) -> str:
    return "executable (mode 100755)" if executable else "non-executable (mode 100644)"


def _index_command(path: str, executable: bool, *, force: bool = False) -> str:
    """The command that records a file and its executable bit in Git's index.

    Literal, because Git reads a path like `tool*.sh` as a pattern otherwise,
    and would change the files it matches as well.
    """
    return (
        f"git --literal-pathspecs add {'--force ' if force else ''}"
        f"--chmod={'+x' if executable else '-x'} -- {shlex.quote(path)}"
    )


def _index_commands(updates: dict[str, IndexUpdate]) -> list[str]:
    commands = (update.command(path) for path, update in sorted(updates.items()))
    return [command for command in commands if command is not None]


def _ignored_paths(root: Path, paths: list[str]) -> set[str]:
    """Those of `paths`, none of them tracked, that `git add` would refuse."""
    if not paths:
        return set()
    # `check-ignore` takes names, not patterns; `./` keeps a leading `:` a name.
    result = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "check-ignore",
            "-z",
            "--stdin",
        ],
        cwd=str(root),
        check=False,
        capture_output=True,
        input=b"".join(b"./" + os.fsencode(path) + b"\0" for path in paths),
        env=_c_locale(),
    )
    # 1: none of them is ignored.
    if result.returncode not in (0, 1):
        raise UpdateError(
            f"git check-ignore failed in {root}: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}"
        )
    return {os.fsdecode(path)[2:] for path in result.stdout.split(b"\0") if path}


def is_customer_owned(path: str) -> bool:
    return any(
        path == owned or path.startswith(f"{owned}/") for owned in CUSTOMER_OWNED
    ) or path in GENERATED


def is_upstream_managed(path: str) -> bool:
    """Inside the upstream-managed fence and outside the customer-owned one."""
    return any(
        path == managed or path.startswith(f"{managed}/")
        for managed in UPSTREAM_MANAGED
    ) and not is_customer_owned(path)


def _tree_entries(mirror: Path, rev: str) -> dict[str, TreeEntry]:
    """Every upstream-managed entry at a revision, with its mode."""
    listing = _git(mirror, "ls-tree", "-r", "-z", rev, "--", *UPSTREAM_MANAGED)
    entries: dict[str, TreeEntry] = {}
    for record in listing.split("\0"):
        meta, _, path = record.partition("\t")
        parts = meta.split()
        # The fence, applied to upstream's own tree: whatever upstream ships
        # under a customer-owned path is not ours to copy.
        if len(parts) == 3 and path and is_upstream_managed(path):
            entries[path] = TreeEntry(*parts)
    return entries


def build_plan(
    root: Path,
    mirror: Path,
    baseline: Baseline,
    target: str,
    keep: tuple[str, ...] = (),
    *,
    index: dict[str, tuple[str, str]] | None = None,
) -> Plan:
    """Classify every upstream-managed path between the baseline and `target`.

    Like Git, only a file's executable bit takes part in the comparison.
    `index` is given when Git ignores that bit in the work tree
    (`core.fileMode=false`). The bit is then noise, except where upstream
    itself changed it: such a change is adopted only once the index, the one
    place this repository records it, carries it too.
    """
    before_tree = _tree_entries(mirror, baseline.commit)
    after_tree = _tree_entries(mirror, target)
    already_removed = _refuse_aliases(root, before_tree, after_tree)
    plan = Plan(baseline=baseline, target=target, target_tree=after_tree)
    for path in sorted(set(before_tree) | set(after_tree)):
        for tree, rev in ((before_tree, baseline.commit), (after_tree, target)):
            entry = tree.get(path)
            if entry is not None and not entry.regular:
                raise UpdateError(
                    f"upstream records {path} as {entry.describe()} at {rev}; the "
                    "template updater adopts only regular files, so this path has "
                    "to be reviewed and adopted by hand"
                )
        before_entry, after_entry = before_tree.get(path), after_tree.get(path)
        # Contents are compared by blob ID; `apply` alone reads upstream's bytes.
        before = None if before_entry is None else before_entry.object_id
        after = None if after_entry is None else after_entry.object_id
        # None when there is no file: upstream may have made this path a
        # directory, or a file out of a directory above it, before or after
        # this repository did.
        evidence = (
            None
            if path in already_removed
            else _read_local_file(root, path, any_shape=True)
        )
        plan.planned[path] = evidence
        local = (
            None if evidence is None else _blob_hash(evidence[0], before or after or "")
        )
        local_executable = evidence is not None and bool(evidence[1] & stat.S_IXUSR)
        before_executable = before_entry is not None and before_entry.executable
        after_executable = after_entry is not None and after_entry.executable
        mode_changed = after is not None and before_executable != after_executable
        recorded = None if index is None else index.get(path, (None,))[0]
        if index is None:
            mode_pending = mode_changed and local_executable != after_executable
        else:
            # The index either records the target's mode or it does not. No
            # entry, or an unfinished merge, records none.
            mode_pending = mode_changed and recorded != after_entry.mode
        index_pending = mode_pending and index is not None
        if mode_changed and index is not None:
            plan.index_modes[path] = after_entry.mode

        def matches(content: str | None, executable: bool) -> bool:
            return local == content and (
                index is not None or local_executable == executable
            )

        if before == after and before_executable == after_executable:
            edited = not matches(before, before_executable)
            plan.changes.append(
                Change(
                    path,
                    LOCAL_ONLY if edited else UNCHANGED,
                    "upstream did not change this file"
                    + ("; your local edit is preserved" if edited else ""),
                )
            )
            continue
        if index_pending and (local == after or local == before):
            plan.index_updates[path] = IndexUpdate(
                after_executable,
                "missing"
                if recorded is None
                else "unmerged"
                if recorded == "unmerged"
                else "mode",
            )
        if matches(after, after_executable) and not index_pending:
            plan.changes.append(
                Change(path, ALREADY, "already matches the target revision")
            )
            continue
        if matches(after, after_executable):
            plan.changes.append(
                Change(
                    path,
                    ADOPT,
                    f"upstream made it {_mode_name(after_executable)}; Git's index "
                    "here does not record that yet",
                )
            )
            continue
        if matches(before, before_executable):
            plan.changes.append(
                Change(
                    path,
                    ADOPT,
                    "upstream changed it, you did not"
                    if after is not None
                    else "upstream removed it, you did not change it",
                )
            )
            continue
        # Whoever merges or keeps the file by hand decides about its mode too.
        mode_note = (
            f"; upstream also made it {_mode_name(after_executable)}"
            if mode_pending
            else ""
        )
        if path in keep:
            plan.changes.append(
                Change(
                    path,
                    KEPT,
                    "changed upstream AND locally; your version kept by --keep"
                    + mode_note,
                )
            )
            continue
        plan.changes.append(
            Change(
                path,
                CONFLICT,
                "changed upstream AND locally since the recorded baseline" + mode_note,
            )
        )

    # A file and a directory cannot share a path. Where upstream swapped one for
    # the other, or this repository did, a new file waits for whatever local
    # content is in its way, instead of stopping `apply` half-way through. What
    # this same update removes is not in its way.
    actions = {change.path: change.action for change in plan.changes}
    removing = {
        path
        for path, action in actions.items()
        if action == ADOPT and path not in after_tree
    }
    for change in plan.changes:
        if change.action != ADOPT or change.path not in after_tree:
            continue
        parent = _file_above(root, change.path)
        if parent is not None and parent not in removing:
            if actions.get(parent) == KEPT:
                why = "which upstream made a directory but --keep keeps as a file here"
                remedy = (
                    f"adopt the removal of {parent} instead, or name this path "
                    "with --keep as well"
                )
            elif actions.get(parent) == CONFLICT:
                why = "which upstream made a directory but which is in conflict here"
                remedy = f"resolve {parent} first"
            else:
                why = "which is a directory upstream but a file of your own here"
                remedy = (
                    f"move or remove {parent} first, or name this path with --keep"
                )
            added = f"upstream adds it under {parent}, {why}"
        else:
            held = [
                path for path in _entries_below(root, change.path) if path not in removing
            ]
            if not held:
                continue
            more = f" and {len(held) - 1} more" if len(held) > 1 else ""
            added = (
                "upstream has a file here, but it is a directory in this "
                f"repository that still holds {held[0]}{more}"
            )
            remedy = (
                "resolve, move or remove what it holds first, or keep the "
                "directory by naming this path with --keep"
            )
        plan.index_updates.pop(change.path, None)
        if change.path in keep:
            change.action = KEPT
            change.detail = f"{added}; not adopted, kept by --keep"
        else:
            change.action = CONFLICT
            change.detail = f"{added}; {remedy}"

    missing = [
        path
        for path, update in plan.index_updates.items()
        if update.state == "missing"
    ]
    for path in _ignored_paths(root, missing):
        plan.index_updates[path] = replace(plan.index_updates[path], ignored=True)
    # `git add` records the contents of the file along with the mode.
    replaced = {
        path: {tree[path].object_id for tree in (before_tree, after_tree) if path in tree}
        for path, update in plan.index_updates.items()
        if update.state == "mode"
    }
    for path in _staged_edits(root, index or {}, replaced):
        plan.index_updates[path] = replace(plan.index_updates[path], state="staged")

    # A `--keep` that matches no conflict is a typo or a stale decision. Either
    # way, silently ignoring it would let an operator believe they had resolved
    # something they had not.
    kept = {change.path for change in plan.kept}
    unmatched = sorted(set(keep) - kept)
    if unmatched:
        raise UpdateError(
            f"--keep names {', '.join(unmatched)}, which "
            f"{'is' if len(unmatched) == 1 else 'are'} not in conflict for this "
            "update; --keep only resolves a reported conflict"
        )
    return plan


def _blob_hash(content: bytes, like: str = "") -> str:
    """The git blob id of `content`, without needing the local tree in git.

    `like` is an object ID of the repository to compare with: 64 characters
    mean SHA-256.
    """
    algorithm = hashlib.sha256 if len(like) == 64 else hashlib.sha1
    return algorithm(b"blob %d\0" % len(content) + content).hexdigest()


def _walk_local(root: Path) -> list[str]:
    """Every entry under the upstream-managed paths, walked without following links."""
    found: list[str] = []
    pending = list(UPSTREAM_MANAGED)
    while pending:
        relative = pending.pop()
        with _parent_directory(root, relative) as (parent, name):
            info = None if parent is None else _lstat_at(parent, name)
            if info is None:
                continue
            if not stat.S_ISDIR(info.st_mode):
                # A link or special file is refused when it is read.
                found.append(relative)
                continue
            descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
            try:
                names = os.listdir(descriptor)
            finally:
                os.close(descriptor)
            # A nested clone's own `.git` is not part of this tree.
            pending.extend(
                f"{relative}/{child}" for child in names if child.lower() != ".git"
            )
    return found


def _inside_work_tree(root: Path) -> bool:
    """Whether `root` is in a Git work tree; anything unclear is an error."""
    inside = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "rev-parse", "--is-inside-work-tree"],
        cwd=str(root),
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
        env=_c_locale(),
    )
    if inside.returncode != 0:
        error = inside.stderr.strip()
        if "not a git repository" in error.lower():
            return False
        raise UpdateError(f"git rev-parse failed in {root}: {error or 'unknown error'}")
    answer = inside.stdout.strip()
    if answer != "true":
        raise UpdateError(
            f"git rev-parse in {root} did not identify a Git work tree: {answer!r}"
        )
    return True


def _local_paths(root: Path) -> list[str]:
    """Upstream-managed paths in this tree that Git would not ignore.

    A Git work tree is listed by Git itself — tracked files plus untracked ones
    its ignore rules do not exclude — so a `__pycache__/` or `.DS_Store` left by
    running the tools is not mistaken for a local edit (#362), while a
    genuinely added source file still is. A tree outside Git has no ignore
    rules to apply, so every file counts.
    """
    if not _inside_work_tree(root):
        return _walk_local(root)
    listing = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            *UPSTREAM_MANAGED,
        ],
        cwd=str(root),
        check=False,
        capture_output=True,
        env=_c_locale(),
    )
    if listing.returncode != 0:
        raise UpdateError(
            f"git ls-files failed in {root}: "
            f"{listing.stderr.decode('utf-8', 'replace').strip()}"
        )
    return sorted({os.fsdecode(path) for path in listing.stdout.split(b"\0") if path})


def _local_managed_hashes(root: Path) -> dict[str, tuple[str, str]]:
    hashes: dict[str, tuple[str, str]] = {}
    for relative in _local_paths(root):
        if not is_upstream_managed(relative):
            continue
        if relative.endswith("/"):
            # Git lists a nested repository as its directory and does not look
            # inside it. It is still something upstream never shipped there.
            hashes[relative.rstrip("/")] = ("repository", "")
            continue
        with _parent_directory(root, relative, any_shape=True) as (parent, name):
            if parent is None:
                continue
            info = _lstat_at(parent, name)
            if info is None:
                continue
            if (
                stat.S_ISDIR(info.st_mode)
                and _index_entries(root).get(relative, ("",))[0] != "160000"
            ):
                # Git still tracks the file this directory replaced. What the
                # directory holds is listed on its own.
                continue
            if stat.S_ISLNK(info.st_mode):
                target = os.fsencode(os.readlink(name, dir_fd=parent))
                hashes[relative] = ("120000", _blob_hash(target))
            elif stat.S_ISREG(info.st_mode):
                content = read_local(root, relative)
                if content is not None:
                    hashes[relative] = ("file", _blob_hash(content))
            else:
                raise _refusal(relative, relative, _kind(info.st_mode))
    return hashes


def _mode_commands(root: Path, mirror: Path, rev: str) -> list[str]:
    """How to give each file here the executable bit upstream records at `rev`."""
    index = None if _honours_file_mode(root) else _index_entries(root)
    differences: dict[str, bool] = {}
    known: dict[str, set[str | None]] = {}
    for path, entry in _tree_entries(mirror, rev).items():
        if not entry.regular:
            continue
        if index is not None:
            recorded = index.get(path, ("",))[0]
            if recorded not in ("100644", "100755"):
                continue
            executable = recorded == "100755"
            known[path] = {entry.object_id}
        else:
            with _parent_directory(root, path, any_shape=True) as (parent, name):
                info = None if parent is None else _lstat_at(parent, name)
            if info is None or not stat.S_ISREG(info.st_mode):
                continue
            executable = bool(info.st_mode & stat.S_IXUSR)
        if executable != entry.executable:
            differences[path] = entry.executable
    if index is not None:
        staged = _staged_edits(root, index, {path: known[path] for path in differences})
        return [
            f"# {shlex.quote(path)} has a staged edit; commit or unstage it first"
            if path in staged
            else _index_command(path, executable)
            for path, executable in sorted(differences.items())
        ]
    return [
        f"chmod {'+x' if executable else '-x'} -- {shlex.quote(path)}"
        for path, executable in sorted(differences.items())
    ]


def _tree_hashes(mirror: Path, rev: str) -> dict[str, tuple[str, str]]:
    # A link's blob holds its target, so the mode takes part in the comparison
    # or a regular file containing that text would match it.
    return {
        path: ("file" if entry.regular else entry.mode, entry.object_id)
        for path, entry in _tree_entries(mirror, rev).items()
        if entry.kind == "blob"
    }


def detect_baseline(
    root: Path, mirror: Path, ref: str, limit: int = 2000
) -> tuple[str, int, int]:
    """The upstream commit on `ref` closest to this tree's upstream-managed files.

    Returns (commit, differing paths, commits examined). Zero differing paths
    is an exact match; anything else is the closest candidate, and the caller
    reports how far off it is rather than pretending it is exact. Ties go to
    the newest commit, which is the one a copy was most likely taken from.
    """
    local = _local_managed_hashes(root)
    refname = _mirror_refname(mirror, ref)
    if refname is None:
        raise UpdateError(f"upstream revision {ref!r} could not be resolved")
    revisions = _git(
        mirror, "rev-list", "--first-parent", f"--max-count={limit}", refname
    ).split()
    if not revisions:
        raise UpdateError(f"upstream revision {ref!r} has no history to search")
    best: tuple[str, int] | None = None
    for rev in revisions:
        upstream = _tree_hashes(mirror, rev)
        differing = sum(
            1
            for path in set(local) | set(upstream)
            if local.get(path) != upstream.get(path)
        )
        if best is None or differing < best[1]:
            best = (rev, differing)
        if differing == 0:
            break
    assert best is not None
    return best[0], best[1], len(revisions)


# Written into the throwaway upstream copy before its first fetch. A fetch
# otherwise starts `git maintenance run --auto` (or `gc --auto`) detached, which
# can still be writing `objects/` while the temporary directory is removed.
# Nothing may outlive the git command that started it.
MIRROR_CONFIG = (
    ("gc.auto", "0"),
    ("maintenance.auto", "false"),
    ("core.fsmonitor", "false"),
    ("fetch.fsckObjects", "true"),
)


def prepare_mirror(upstream: str, refs: tuple[str, ...], workdir: Path) -> Path:
    """A local bare copy of upstream with the revisions this run needs.

    Accepts a path as readily as a URL so the procedure can be rehearsed, and
    tested, entirely offline. Both take the same fetch, and it maps upstream's
    branches to `refs/heads/` and its tags to `refs/tags/`, so `main`, a tag
    and a full commit ID resolve the same way whichever form upstream was given
    in (#361). `origin/<branch>` keeps resolving too. Each name is resolved
    through `_mirror_refname`, so one that is ambiguous upstream is refused.
    """
    mirror = workdir / "upstream"
    source = Path(upstream)
    # The fetch runs inside the mirror, so a relative directory is anchored to
    # where the operator named it first.
    location = str(source.resolve()) if source.is_dir() else upstream
    _git(workdir, "init", "--quiet", "--bare", "--template=", str(mirror))
    _git(mirror, "remote", "add", MIRROR_REMOTE, "--", location)
    # Appended in one go: every `git config` is a process of its own.
    with (mirror / "config").open("a", encoding="utf-8") as config:
        for key, value in (
            *MIRROR_CONFIG,
            (f"remote.{MIRROR_REMOTE}.fetch", "+refs/heads/*:refs/heads/*"),
        ):
            section, _, name = key.rpartition(".")
            section, _, subsection = section.partition(".")
            shown = f'{section} "{subsection}"' if subsection else section
            config.write(f"[{shown}]\n\t{name} = {value}\n")
    _git(mirror, "fetch", "--quiet", "--tags", MIRROR_REMOTE)
    for ref in refs:
        # Fail here, with the ref named, rather than deep inside a comparison.
        # A commit no branch or tag reaches can still be fetched by its ID.
        if not _resolves_to_commit(mirror, ref):
            _git(mirror, "fetch", "--quiet", MIRROR_REMOTE, "--", ref, check=False)
        if not _resolves_to_commit(mirror, ref):
            hint = ""
            if ref.startswith(f"{MIRROR_REMOTE}/") and _ref_exists(
                mirror, f"refs/heads/{ref}"
            ):
                hint = (
                    f"; {ref} names the remote-tracking ref refs/remotes/{ref}, and "
                    f"the upstream branch literally named {ref} is refs/heads/{ref}"
                )
            raise UpdateError(
                f"upstream revision {ref!r} could not be resolved in {upstream}{hint}"
            )
    return mirror


def resolve(mirror: Path, ref: str) -> str:
    refname = _mirror_refname(mirror, ref)
    if refname is None:
        raise UpdateError(f"upstream revision {ref!r} could not be resolved")
    resolved = _git(mirror, "rev-parse", f"{refname}^{{commit}}").strip()
    if not resolved:
        raise UpdateError(f"upstream revision {ref!r} could not be resolved")
    return resolved


# The names an update gives its temporary files, and how old one has to be before
# no run can still be writing it. Earlier versions put the name of the file they
# were writing (the group) in it.
TEMPORARY_NAME = re.compile(
    r"\.gitforgeops-template-update-[0-9a-f]{16}\.tmp"
    r"|\.(.+)\.template-update-[0-9a-f]{16}"
)
STALE_TEMPORARY_SECONDS = 10 * 60


def _sweep_temporaries(
    descriptor: int,
    directory: str,
    owners: frozenset[str] | None,
    *,
    remove: bool,
    now: float,
) -> list[str]:
    """Deal with the temporaries in one open directory; return its subdirectories.

    `owners` limits the sweep to the temporaries of those file names, where a
    name says whose it is; None accepts the temporary of any file.
    """
    minutes = STALE_TEMPORARY_SECONDS // 60
    subdirectories: list[str] = []
    for child in os.listdir(descriptor):
        # A nested clone's own `.git` is not part of this tree.
        if child.lower() == ".git":
            continue
        child_info = _lstat_at(descriptor, child)
        if child_info is None:
            continue
        if stat.S_ISDIR(child_info.st_mode):
            subdirectories.append(child)
            continue
        if not stat.S_ISREG(child_info.st_mode):
            continue
        match = TEMPORARY_NAME.fullmatch(child)
        if match is None:
            continue
        owner = match.group(1)
        if owner is not None and owners is not None and owner not in owners:
            continue
        shown = f"{directory}/{child}" if directory else child
        stale = now - child_info.st_mtime >= STALE_TEMPORARY_SECONDS
        if remove and stale:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(child, dir_fd=descriptor)
                print(
                    f"removed {shown}, left by an interrupted template update",
                    file=sys.stderr,
                )
        elif remove:
            print(
                f"left {shown} in place: it is less than {minutes} "
                "minutes old, so another template update may still be "
                "writing it",
                file=sys.stderr,
            )
        else:
            print(
                f"found {shown}, apparently left by an interrupted "
                "template update; `apply` or `detect-baseline --write` "
                f"removes it once it is {minutes} minutes old",
                file=sys.stderr,
            )
    return subdirectories


def _remove_stale_temporaries(root: Path, *, remove: bool) -> None:
    """Deal with temporary files an interrupted atomic write left behind.

    Only a command that writes (`apply`, `detect-baseline --write`) removes
    one, and only once it is old enough that no other run can still own it;
    otherwise it is reported and left in place. Nothing but a regular file
    with exactly the name an update gives is ever touched.
    """
    now = time.time()
    pending = list(UPSTREAM_MANAGED)
    while pending:
        relative = pending.pop()
        with _parent_directory(root, relative) as (parent, name):
            info = None if parent is None else _lstat_at(parent, name)
            if info is None or not stat.S_ISDIR(info.st_mode):
                continue
            descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
            try:
                subdirectories = _sweep_temporaries(
                    descriptor, relative, None, remove=remove, now=now
                )
            finally:
                os.close(descriptor)
        pending.extend(f"{relative}/{child}" for child in subdirectories)

    # A managed file that is not inside a managed directory — `Cargo.toml` at
    # the root, `.github/dependabot.yml`, the `.gitforgeops/` examples and the
    # baseline record — leaves its temporary in a directory the walk above
    # never enters, and so does one whose directory did not exist yet. That
    # directory is looked at too, without descending, and only for this tool's
    # own names or the temporaries of those files.
    owners: dict[str, tuple[str, set[str]]] = {}
    for relative in (*UPSTREAM_MANAGED, BASELINE_PATH.as_posix()):
        directory, _, name = relative.rpartition("/")
        owners.setdefault(directory, (relative, set()))[1].add(name)
    for directory, (relative, names) in sorted(owners.items()):
        with _parent_directory(root, relative) as (parent, _):
            if parent is None:
                continue
            _sweep_temporaries(
                parent, directory, frozenset(names), remove=remove, now=now
            )


def identify(root: Path) -> dict:
    """Everything needed to say which versions this repository is running."""
    baseline = Baseline.load(root)
    validator = read_local(root, ".github/ferrum-edge-checksums.txt")
    pins = []
    if validator is not None:
        pins = [
            line.split()[0]
            for line in validator.decode("utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#") and line.split()
        ]
    cargo = read_local(root, "Cargo.toml")
    version = None
    if cargo is not None:
        for line in cargo.decode("utf-8").splitlines():
            if line.startswith("version") and "=" in line:
                version = line.split("=", 1)[1].strip().strip('"')
                break
    return {
        "engine_version": version,
        "template_baseline": (
            None
            if baseline is None
            else {
                "upstream": baseline.upstream,
                "ref": baseline.ref,
                "commit": baseline.commit,
            }
        ),
        "validator_digests": pins,
        "gateway_version": (
            "run `gitforgeops doctor --scope gateway` (or GET /health) against "
            "the environment; the gateway reports its own mode and readiness"
        ),
    }


def _resume_command(root: Path, upstream: str, target: str, keep: list[str]) -> str:
    """The `apply` that continues this very update.

    It names the commit rather than the branch. Upstream may move on before the
    next run, and what this update already wrote would then be compared with a
    revision it did not come from.
    """
    # A URL may carry a password, which does not belong in a log.
    shown = re.sub(r"\A(https?://)[^/@]*@", r"\1CREDENTIALS@", upstream)
    # Relative or not, it was found from the directory this runs in.
    started = sys.argv[0] if __name__ == "__main__" else __file__
    words = ["python3", started]
    if root != Path("."):
        words += ["--repo-root", str(root)]
    words += ["apply", "--upstream", shown, "--to", target]
    for path in keep:
        words += ["--keep", path]
    return shlex.join(words)


def _resume_note(target_ref: str, target: str) -> str:
    if target_ref == target:
        return ""
    return (
        f"It names the commit {target_ref} stood for, so that a later upstream "
        "change is not mixed into this update. That commit is then what is "
        f"recorded; to follow {target_ref} again, pass `--to {target_ref}` at your "
        "next update.\n"
    )


def render_plan(plan: Plan, resume: str = "") -> str:
    again = resume or "template_update.py apply"
    lines = [
        "=== GitForgeOps template update ===",
        f"baseline: {plan.baseline.commit} ({plan.baseline.ref})",
        f"target:   {plan.target}",
        "",
    ]
    if plan.adoptable:
        lines.append(f"Adopt ({len(plan.adoptable)}):")
        lines += [f"  {change.path}" for change in plan.adoptable]
        lines.append("")
    if plan.index_updates:
        lines.append(
            f"Executable bits Git will not pick up here ({len(plan.index_updates)}):"
        )
        lines += [
            f"  {path} — {update.describe()}"
            for path, update in sorted(plan.index_updates.items())
        ]
        commands = _index_commands(plan.index_updates)
        lines += ["", "core.fileMode=false hides them from `git add`."]
        if commands:
            lines += [
                "After `apply`, record them in the index from the repository root:",
                *(f"  {command}" for command in commands),
            ]
        lines += [
            "Then finish the update with:",
            f"  {again}",
            "The baseline does not advance before that.",
            "",
        ]
    if plan.preserved:
        lines.append(f"Preserved local edits ({len(plan.preserved)}):")
        lines += [f"  {change.path} — {change.detail}" for change in plan.preserved]
        lines.append("")
    if plan.kept:
        lines.append(f"Kept by decision ({len(plan.kept)}):")
        lines += [f"  {change.path} — {change.detail}" for change in plan.kept]
        lines.append("")
    if plan.conflicts:
        lines.append(f"CONFLICTS ({len(plan.conflicts)}) — resolve these by hand:")
        lines += [f"  {change.path} — {change.detail}" for change in plan.conflicts]
        lines += [
            "",
            "Each of these changed upstream AND in this repository since the "
            "recorded baseline. Nothing is overwritten. Compare them with:",
            "  git -C <upstream-clone> --literal-pathspecs diff "
            f"{plan.baseline.commit}..{plan.target} -- <path>",
            "resolve each one deliberately — take upstream's version, merge the "
            "two, or keep yours by adding `--keep <path>` — then finish the "
            "update with:",
            f"  {again}",
            "",
        ]
    if not plan.adoptable and not plan.conflicts:
        lines.append("Nothing to adopt: this repository already carries the target.")
    lines.append(
        f"{len(plan.adoptable)} to adopt, {len(plan.conflicts)} conflict(s), "
        f"{len(plan.preserved)} local edit(s) preserved."
    )
    return "\n".join(lines) + "\n"


def _require_plan_still_holds(root: Path, plan: Plan) -> None:
    """Refuse to start when anything this update touches is not as planned."""
    removing = {
        change.path for change in plan.adoptable if change.path not in plan.target_tree
    }
    for change in plan.adoptable:
        # The plan only ever names managed paths; a write outside the fence
        # would be a bug, and it is refused as one rather than carried out.
        if not is_upstream_managed(change.path):
            raise UpdateError(f"refusing {change.path}: it is not upstream-managed")
        planned = plan.planned[change.path]
        current = _read_local_file(root, change.path, any_shape=True)
        if current != planned:
            raise _changed_since_planned(change.path, current, planned)
        for held in _entries_below(root, change.path):
            if held not in removing:
                raise _changed_since_planned(held, None, None)


def _require_index_still_holds(root: Path, plan: Plan) -> None:
    """Refuse to finish when the index lost a mode it had when it was planned."""
    if not plan.index_modes:
        return
    index = _index_entries(root)
    for change in plan.changes:
        mode = plan.index_modes.get(change.path)
        if mode is None or change.action not in (ADOPT, ALREADY):
            continue
        if index.get(change.path, (None,))[0] != mode:
            raise UpdateError(
                f"Git's index stopped recording that {change.path} is "
                f"{_mode_name(mode == '100755')} while the update was running"
            )


def apply_plan(
    root: Path, mirror: Path, plan: Plan, written: list[str] | None = None
) -> list[str]:
    """Carry the plan out, adding to `written` as each path is done.

    Everything that can be checked or prepared comes before the first change,
    so running out of space, for one, leaves the repository as it was.
    """
    written = [] if written is None else written
    _require_plan_still_holds(root, plan)
    prepared: dict[str, str] = {}
    try:
        for change in plan.adoptable:
            entry = plan.target_tree.get(change.path)
            if entry is not None:
                prepared[change.path] = _prepare_local(
                    root, change.path, _object(mirror, entry.object_id), entry.executable
                )
        # Removals go first: a file upstream made a directory, or the files of
        # a directory it made a file, have to be gone before the new one is
        # moved into place.
        for change in plan.adoptable:
            if change.path not in prepared and remove_local(
                root, change.path, plan.planned[change.path]
            ):
                written.append(f"removed {change.path}")
        for path, temporary in list(prepared.items()):
            _remove_empty_directory(root, path)
            _publish_local(root, path, temporary, plan.planned[path])
            del prepared[path]
            written.append(path)
    finally:
        for temporary in prepared.values():
            # What cannot be removed now is swept by a later run.
            with contextlib.suppress(OSError, UpdateError):
                _discard_temporary(root, temporary)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("identify", help="which engine, baseline and validator are installed")
    detector = sub.add_parser(
        "detect-baseline",
        help="find the upstream commit this tree was copied from",
    )
    detector.add_argument("--upstream")
    detector.add_argument("--to", default=None)
    detector.add_argument(
        "--write",
        action="store_true",
        help="record the match as the baseline (an inexact one needs --accept-closest)",
    )
    detector.add_argument(
        "--accept-closest",
        action="store_true",
        help="with --write, record the closest commit even though files differ",
    )
    for name in ("status", "plan", "apply"):
        command = sub.add_parser(name)
        command.add_argument("--upstream")
        command.add_argument("--to", default=None)
        command.add_argument(
            "--keep",
            action="append",
            default=[],
            metavar="PATH",
            help="resolve this conflict by keeping the local file (repeatable)",
        )
        if name != "apply":
            command.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(argv)
    root = Path(args.repo_root)

    try:
        require_confinement_support()
        if args.command == "identify":
            print(json.dumps(identify(root), indent=2))
            return 0

        if args.command == "detect-baseline":
            recorded_file = _read_local_file(root, BASELINE_PATH.as_posix())
            recorded = Baseline.load(root)
            upstream = args.upstream or (recorded.upstream if recorded else DEFAULT_UPSTREAM)
            if upstream.startswith("-"):
                raise UpdateError("upstream must be a path or URL, not a Git option")
            ref = validate_target_ref(
                args.to or (recorded.ref if recorded else DEFAULT_REF), "target ref"
            )
            _remove_stale_temporaries(root, remove=args.write)
            with tempfile.TemporaryDirectory() as temporary:
                mirror = prepare_mirror(upstream, (ref,), Path(temporary))
                commit, differing, examined = detect_baseline(root, mirror, ref)
                mode_commands = _mode_commands(root, mirror, commit)
            if differing and not (args.write and args.accept_closest):
                print(
                    f"closest upstream commit: {commit} ({differing} upstream-managed "
                    f"path(s) differ; searched {examined} commit(s) of {ref}). This "
                    "tree has local edits or was copied from a revision outside that "
                    "range, so it is not recorded without a decision: confirm it, "
                    "then re-run with --write --accept-closest, or pass --to the ref "
                    "the copy came from."
                )
                return 1
            if differing:
                print(
                    f"closest upstream commit: {commit} ({differing} path(s) differ); "
                    "recording it because --accept-closest was given. The differing "
                    "paths will surface as local edits or conflicts on the next plan."
                )
            else:
                print(f"exact match: this tree was copied from {commit}.")
            if mode_commands:
                # The match compares contents only, so a baseline recorded here
                # would otherwise pass over these without a word.
                print(
                    f"{len(mode_commands)} file(s) differ from {commit} in their executable "
                    "bit, which the match does not count and later updates will not "
                    "change. To take upstream's, run from the repository root:"
                )
                for command in mode_commands:
                    print(f"  {command}")
            if recorded and recorded.commit == commit:
                print(f"{BASELINE_PATH} already records it.")
                return 0
            if args.write:
                Baseline(upstream=upstream, ref=ref, commit=commit).write(
                    root, recorded_file
                )
                print(f"Recorded {commit} in {BASELINE_PATH}.")
            elif recorded:
                print(
                    f"{BASELINE_PATH} records {recorded.commit} instead. Re-run with "
                    "--write to record the real baseline before your first update."
                )
            return 0

        recorded_file = _read_local_file(root, BASELINE_PATH.as_posix())
        baseline = Baseline.load(root)
        if baseline is None:
            raise UpdateError(
                f"{BASELINE_PATH} is absent, so there is no recorded upstream "
                "revision to compare against. Create it with the upstream commit "
                "this tree was copied from — see docs/template-updates.md."
            )
        upstream = args.upstream or baseline.upstream or DEFAULT_UPSTREAM
        if upstream.startswith("-"):
            raise UpdateError("upstream must be a path or URL, not a Git option")
        target_ref = validate_target_ref(
            args.to or baseline.ref or DEFAULT_REF, "target ref"
        )
        _remove_stale_temporaries(root, remove=args.command == "apply")

        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary)
            mirror = prepare_mirror(upstream, (baseline.commit, target_ref), workdir)
            target = resolve(mirror, target_ref)
            if args.to is None and not (
                _mirror_refname(mirror, target_ref) or ""
            ).startswith(("refs/heads/", "refs/remotes/")):
                # Adopting a tag records it, and a tag does not move: without
                # this, every later check says there is nothing to adopt.
                print(
                    f"note: comparing with {target_ref}, the fixed revision "
                    f"{BASELINE_PATH} records from the last update. Later upstream "
                    f"changes do not show up here; pass --to {DEFAULT_REF} or a "
                    "newer release tag to look for them.",
                    file=sys.stderr,
                )
            index = None if _honours_file_mode(root) else _index_entries(root)
            plan = build_plan(
                root,
                mirror,
                baseline,
                target,
                tuple(args.keep),
                index=index,
            )

            resume = _resume_command(root, upstream, target, args.keep)
            if args.command in ("status", "plan"):
                if args.format == "json":
                    print(
                        json.dumps(
                            {
                                "baseline": baseline.__dict__,
                                "target": target,
                                "changes": [
                                    change.__dict__ for change in plan.changes
                                ],
                                "index_updates": _index_commands(
                                    plan.index_updates
                                ),
                                "index_unmerged": sorted(
                                    path
                                    for path, update in plan.index_updates.items()
                                    if update.state == "unmerged"
                                ),
                                "index_staged": sorted(
                                    path
                                    for path, update in plan.index_updates.items()
                                    if update.state == "staged"
                                ),
                            },
                            indent=2,
                        )
                    )
                else:
                    print(render_plan(plan, resume), end="")
                # `status` answers "is there anything to do", so any answer is
                # a success; `plan` also fails on a conflict so it can gate a
                # pull request. Both fail when no answer could be computed.
                if args.command == "plan" and plan.conflicts:
                    return 1
                return 0

            written: list[str] = []
            try:
                apply_plan(root, mirror, plan, written)
                if not plan.conflicts and not plan.index_updates:
                    _require_index_still_holds(root, plan)
                    Baseline(upstream=upstream, ref=target_ref, commit=target).write(
                        root, recorded_file
                    )
            except (OSError, UpdateError):
                done = (
                    f"{len(written)} path(s) were already updated: "
                    f"{', '.join(written)}"
                    if written
                    else "No file was changed"
                )
                print(
                    f"The update stopped before it was complete. {done}. The "
                    "baseline was not advanced. Once the cause below is dealt with, "
                    f"continue with:\n  {resume}\n{_resume_note(target_ref, target)}",
                    file=sys.stderr,
                )
                raise
            print(render_plan(plan, resume), end="")
            for path in written:
                print(f"updated {path}")
            if plan.conflicts:
                print(
                    "\nBaseline NOT advanced: "
                    f"{len(plan.conflicts)} conflict(s) remain. Resolve them and "
                    "run the `apply` above; a half-adopted update must not be "
                    "recorded as a completed one.",
                    file=sys.stderr,
                )
            if plan.index_updates:
                print(
                    "\nBaseline NOT advanced: Git's index does not record "
                    f"{len(plan.index_updates)} executable-bit change(s) that "
                    "core.fileMode=false hides. Record them as shown above, then "
                    "run the `apply` above.",
                    file=sys.stderr,
                )
            if plan.conflicts or plan.index_updates:
                print(_resume_note(target_ref, target), end="", file=sys.stderr)
                return 1
            print(f"\nBaseline advanced to {target}.")
            print("\nRe-run before deploying:")
            for command, why in POST_ADOPTION_CHECKS:
                print(f"  {command}\n      # {why}")
            return 0
    except UpdateError as error:
        print(f"template update failed: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        # A path that changed underneath a confined walk lands here rather
        # than being followed.
        print(f"template update failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    if shutil.which("git") is None:
        print("git is required", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(main())
