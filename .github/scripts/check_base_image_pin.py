#!/usr/bin/env python3
"""Decide whether the Dockerfile's pinned runtime security packages are still
needed, still sufficient, and still fetchable.

The runtime stage pins a digest of the Debian base. It may install reviewed
point-release packages by exact version and SHA-256 when the digest predates
the fixes. Trivy findings show when a pin is insufficient, but a clean report
does not prove the base already carries a pinned package version. Keep such
pins until the installed package metadata is confirmed. The canary also notices
when the moving tag reports a fix the digest-pinned base does not carry, or
when the digest should be refreshed.

This checker reads the Dockerfile as the single source of truth and compares it
with a Trivy report for the *moving* base tag. Four outcomes (`State`), in
precedence order:

  stale   the base reports a fix this repository does not cover — a newer point
          release than the pinned version, a package that is neither pinned
          nor purged from the runtime image, or a pinned .deb has left the
          Debian pool, which fails the image build on a 404 — or the override
          Git CVE assessment is past its review-by date
  unknown nothing is stale, but the pool check did not confirm every pinned
          .deb (the mirror did not answer, or a package has no pool
          directory). Unknown is never a pass: the canary leaves the tracking
          issue as it is
  repin   no stage is pinned and the clean moving tag no longer matches the
          pinned digest
  ok      every reported fix is covered by a pinned package or by one the
          runtime purges, every pinned .deb is confirmed in the pool, and no
          uncovered fixed CRITICAL/HIGH finding remains

Nothing here needs Docker: it consumes a Trivy JSON report produced by the
canary workflow, so the canary and the `trivy-image` gate judge the same data.

The builder's copied Bookworm Git libraries are invisible to Trivy, so the
Dockerfile assesses their open Debian advisories by hand and dates that
assessment (`ASSESSMENT_LINE`). The daily canary enforces the review-by date
(#673): a new Bookworm zlib or PCRE2 advisory, or a new fixed version, reaches
a maintainer through the tracking issue within one review window instead of
waiting for the next builder bump.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# `FROM <ref>` optionally followed by `AS <stage>`. The final stage is the
# runtime image, and every ref is digest-pinned (check_supply_chain.py).
FROM_LINE = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", re.MULTILINE | re.IGNORECASE)
# `<sha256>  <name>_<version>_<arch>.deb`, as the Dockerfile's `printf` writes
# into SHA256SUMS, one reviewed package per line. (check_supply_chain.py
# refuses any `<<` in the Dockerfile, so it is never a heredoc.)
PACKAGE_ENTRY = re.compile(
    r"(?P<digest>[0-9a-f]{64})\s+(?P<name>[a-z0-9][a-z0-9+.-]*)"
    r"_(?P<version>[^_\s]+)_(?P<arch>[a-z0-9]+)\.deb"
)
# `<arch>) printf` opens the SHA256SUMS block one target architecture builds.
# An `Architecture: all` file names no target, so each entry is attributed to
# the block that lists it.
ARCH_BLOCK = re.compile(r"(?P<target>[a-z0-9]+)\)\s*printf\b")
# `<name>_*) pool=<path> ;;` from the pool-directory case statement, including
# the alternation form `libc6_*|libc-bin_*)` where one source package ships
# several binary packages.
POOL_ENTRY = re.compile(r"(?P<patterns>[A-Za-z0-9_*.|+-]+)\)\s*pool=(?P<pool>\S+)")
# `<name>_*) pool=<path> epoch=<N> ;;`: the reviewed Debian epoch of a pinned
# package. Pool file names omit it, so it is declared beside the pool and the
# builder refuses a .deb whose control `Version` differs from `<N>:<version>`.
EPOCH_ENTRY = re.compile(
    r"(?P<patterns>[A-Za-z0-9_*.|+-]+)\)\s*pool=\S+\s+epoch=(?P<epoch>[0-9]+)\s*;;"
)
# The mirror the stage fetches from, e.g. "https://deb.debian.org/debian/".
MIRROR = re.compile(r'"(?P<mirror>https://[^"]*?)\$pool/\$file"')
# Where a reintroduced package stage should fetch from. The dated archive keeps
# superseded versions, so a pin does not fail on a 404 after a later update.
SNAPSHOT_MIRROR = "https://snapshot.debian.org/archive/debian-security/<YYYYMMDDTHHMMSSZ>/"
# The builder copies its Git and every library it links into this directory.
OVERRIDE_GIT_COPY = "/opt/override-git"
# The dated review of those libraries' open Debian advisories. A Dockerfile
# that copies override Git must carry exactly one such comment line.
ASSESSMENT_LINE = re.compile(
    r"^# Override Git assessment: last reviewed (?P<reviewed>\d{4}-\d{2}-\d{2}), "
    r"review by (?P<review_by>\d{4}-\d{2}-\d{2})\.$",
    re.MULTILINE,
)
# The longest review window a reassessment may grant itself.
MAX_ASSESSMENT_WINDOW = timedelta(days=92)
# How far a "last reviewed" date may run ahead of the checker's UTC date: a
# reviewer east of UTC can write tomorrow's date. Anything later is a future
# claim that would push the deadline out without a review.
ASSESSMENT_CLOCK_SKEW = timedelta(days=1)
# Where a reviewer checks the Bookworm advisories of the copied Git and the
# libraries assessed with it.
ASSESSMENT_TRACKERS = (
    "https://security-tracker.debian.org/tracker/source-package/git",
    "https://security-tracker.debian.org/tracker/source-package/zlib",
    "https://security-tracker.debian.org/tracker/source-package/pcre2",
)

DIGITS = "0123456789"


# --------------------------------------------------------------------------
# Debian version ordering (dpkg's verrevcmp)
# --------------------------------------------------------------------------


def _order(char: str) -> int:
    """dpkg's per-character weight: `~` sorts before everything, including the
    end of a string, so 1.0~rc1 precedes 1.0 and ~deb13u1 precedes ~deb13u2."""
    if char in DIGITS:
        return 0
    if char.isascii() and char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    if char:
        return ord(char) + 256
    return 0


def _compare_part(left: str, right: str) -> int:
    """Compare one version part (upstream or revision) the way dpkg does:
    alternating runs of non-digits, compared by weight, and digits, compared
    numerically with leading zeros ignored."""
    i = j = 0
    while i < len(left) or j < len(right):
        first_diff = 0
        while (i < len(left) and left[i] not in DIGITS) or (
            j < len(right) and right[j] not in DIGITS
        ):
            weight_left = _order(left[i]) if i < len(left) else 0
            weight_right = _order(right[j]) if j < len(right) else 0
            if weight_left != weight_right:
                return -1 if weight_left < weight_right else 1
            i += 1
            j += 1
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        while i < len(left) and left[i] in DIGITS and j < len(right) and right[j] in DIGITS:
            if not first_diff:
                first_diff = int(left[i]) - int(right[j])
            i += 1
            j += 1
        # A longer digit run is the larger number.
        if i < len(left) and left[i] in DIGITS:
            return 1
        if j < len(right) and right[j] in DIGITS:
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def split_version(version: str) -> tuple[int, str, str]:
    """Split `[epoch:]upstream[-revision]`."""
    rest = version.strip()
    epoch = 0
    head, separator, tail = rest.partition(":")
    if separator and head and all(char in DIGITS for char in head):
        epoch = int(head)
        rest = tail
    if "-" in rest:
        upstream, _, revision = rest.rpartition("-")
    else:
        upstream, revision = rest, ""
    return epoch, upstream, revision


def compare_debian_versions(left: str, right: str) -> int:
    """-1, 0 or 1 as `left` sorts before, with, or after `right`."""
    epoch_left, upstream_left, revision_left = split_version(left)
    epoch_right, upstream_right, revision_right = split_version(right)
    if epoch_left != epoch_right:
        return -1 if epoch_left < epoch_right else 1
    result = _compare_part(upstream_left, upstream_right)
    if result:
        return result
    return _compare_part(revision_left, revision_right)


# --------------------------------------------------------------------------
# Dockerfile
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedPackage:
    name: str
    version: str
    arch: str
    digest: str
    # The target architecture whose SHA256SUMS block lists this file. It equals
    # `arch` except for an `Architecture: all` file, which every block lists.
    target_arch: str = ""

    @property
    def target(self) -> str:
        return self.target_arch or self.arch

    @property
    def filename(self) -> str:
        return f"{self.name}_{self.version}_{self.arch}.deb"


@dataclass
class BasePin:
    """What the Dockerfile's runtime stage declares."""

    image: str
    digest: str
    packages: list[PinnedPackage] = field(default_factory=list)
    purged: list[str] = field(default_factory=list)
    pools: dict[str, str] = field(default_factory=dict)
    epochs: dict[str, int] = field(default_factory=dict)
    mirror: str = ""
    copies_override_git: bool = False
    assessment_reviewed: date | None = None
    assessment_review_by: date | None = None

    @property
    def reference(self) -> str:
        return f"{self.image}@{self.digest}"

    def versions_by_name(self) -> dict[str, dict[str, str]]:
        """name -> {target architecture: version}. Every architecture must be
        covered, or a pin that only caught up on amd64 would read as covering
        both. Keyed by the block that lists the file, so an `Architecture: all`
        package is checked once per target architecture."""
        by_name: dict[str, dict[str, str]] = {}
        for package in self.packages:
            by_name.setdefault(package.name, {})[package.target] = package.version
        return by_name

    def debian_version(self, name: str, version: str) -> str:
        """The version a pinned file installs: its file-name version with the
        declared epoch. Never borrowed from a scan of the moving base tag,
        whose epoch says nothing about these immutable bytes. Without a
        declaration the pin compares as epoch 0, so an epoch-bearing fix reads
        as stale until the epoch is reviewed and declared."""
        epoch = self.epochs.get(name)
        return f"{epoch}:{version}" if epoch else version

    def url_for(self, package: PinnedPackage) -> str | None:
        pool = self.pools.get(package.name)
        if pool is None or not self.mirror:
            return None
        return f"{self.mirror}{pool}/{package.filename}"


def logical_lines(text: str) -> list[str]:
    """Join backslash continuations so a multi-line RUN reads as one command."""
    joined: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            buffer += line[:-1].rstrip() + " "
            continue
        joined.append((buffer + line).strip())
        buffer = ""
    if buffer:
        joined.append(buffer.strip())
    return [line for line in joined if line]


_PACKAGE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*")


def parse_purged(text: str) -> list[str]:
    """Package names the runtime stage purges from the pinned base."""
    purged: list[str] = []
    for line in logical_lines(text):
        if "dpkg --purge" not in line:
            continue
        for token in line.split():
            if token in {"RUN", "dpkg"} or token.startswith("-"):
                continue
            if _PACKAGE_NAME_RE.fullmatch(token):
                purged.append(token)
    return purged


def parse_dockerfile(text: str) -> BasePin:
    stages = FROM_LINE.findall(text)
    if not stages:
        raise ValueError("Dockerfile declares no FROM stage")
    runtime_ref = stages[-1][0]
    if "@sha256:" not in runtime_ref:
        raise ValueError(f"runtime base image is not digest-pinned: {runtime_ref}")
    image, _, digest = runtime_ref.partition("@")
    blocks = [(match.start(), match.group("target")) for match in ARCH_BLOCK.finditer(text)]

    def block_for(position: int) -> str:
        target = ""
        for start, name in blocks:
            if start > position:
                break
            target = name
        return target

    packages = [
        PinnedPackage(
            name=match.group("name"),
            version=match.group("version"),
            arch=match.group("arch"),
            digest=match.group("digest"),
            target_arch=block_for(match.start()),
        )
        for match in PACKAGE_ENTRY.finditer(text)
    ]
    pools: dict[str, str] = {}
    for match in POOL_ENTRY.finditer(text):
        for pattern in match.group("patterns").split("|"):
            name = pattern.strip().rstrip("*").rstrip("_")
            if name:
                pools[name] = match.group("pool")
    epochs: dict[str, int] = {}
    for match in EPOCH_ENTRY.finditer(text):
        for pattern in match.group("patterns").split("|"):
            name = pattern.strip().rstrip("*").rstrip("_")
            if name:
                epochs[name] = int(match.group("epoch"))
    mirror_match = MIRROR.search(text)
    assessments = list(ASSESSMENT_LINE.finditer(text))
    if len(assessments) > 1:
        raise ValueError("Dockerfile carries more than one override Git assessment date line")
    reviewed = review_by = None
    if assessments:
        reviewed = date.fromisoformat(assessments[0].group("reviewed"))
        review_by = date.fromisoformat(assessments[0].group("review_by"))
    copies_override_git = any(OVERRIDE_GIT_COPY in line for line in logical_lines(text))
    return BasePin(
        image=image,
        digest=digest,
        packages=packages,
        purged=parse_purged(text),
        pools=pools,
        epochs=epochs,
        mirror=mirror_match.group("mirror") if mirror_match else "",
        copies_override_git=copies_override_git,
        assessment_reviewed=reviewed,
        assessment_review_by=review_by,
    )


# --------------------------------------------------------------------------
# Trivy report
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    vulnerability: str
    severity: str
    package: str
    installed: str
    fixed: str


GATED_SEVERITIES = ("CRITICAL", "HIGH")


def parse_trivy_report(document: dict) -> tuple[list[Finding], str]:
    """Fixed CRITICAL/HIGH OS-package findings, plus the digest actually
    scanned. The gate ignores unfixed findings and everything below HIGH; this
    filters the same way rather than trusting the caller's flags."""
    findings: list[Finding] = []
    for result in document.get("Results") or []:
        if result.get("Class") not in (None, "os-pkgs"):
            continue
        for item in result.get("Vulnerabilities") or []:
            severity = (item.get("Severity") or "").upper()
            fixed = item.get("FixedVersion") or ""
            if severity not in GATED_SEVERITIES or not fixed:
                continue
            findings.append(
                Finding(
                    vulnerability=item.get("VulnerabilityID") or "",
                    severity=severity,
                    package=item.get("PkgName") or "",
                    installed=item.get("InstalledVersion") or "",
                    fixed=fixed,
                )
            )
    digest = ""
    for repo_digest in (document.get("Metadata") or {}).get("RepoDigests") or []:
        _, _, tail = str(repo_digest).partition("@")
        if tail:
            digest = tail
            break
    return findings, digest


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------


class State(Enum):
    """The canary's verdict. The workflow branches on `value`, so these strings
    are its whole vocabulary."""

    OK = "ok"
    REPIN = "repin"
    UNKNOWN = "unknown"
    STALE = "stale"


@dataclass
class Report:
    pinned_digest: str = ""
    current_digest: str = ""
    image: str = ""
    covered_by_pin: list[str] = field(default_factory=list)
    covered_by_purge: list[str] = field(default_factory=list)
    uncovered: list[str] = field(default_factory=list)
    stale_pins: list[str] = field(default_factory=list)
    redundant_pins: list[str] = field(default_factory=list)
    missing_from_pool: list[str] = field(default_factory=list)
    unverified_pool: list[str] = field(default_factory=list)
    assessment_due: list[str] = field(default_factory=list)
    has_pins: bool = False

    @property
    def digest_moved(self) -> bool:
        return bool(self.current_digest) and self.current_digest != self.pinned_digest

    @property
    def has_findings(self) -> bool:
        return bool(self.covered_by_pin or self.covered_by_purge or self.uncovered or self.stale_pins)

    @property
    def state(self) -> State:
        """The one place the verdict is decided, from the evidence collected.
        A pool check that did not complete is never read as a confirmed pool."""
        if self.uncovered or self.stale_pins or self.missing_from_pool or self.assessment_due:
            return State.STALE
        if self.unverified_pool:
            return State.UNKNOWN
        if not self.has_pins and not self.has_findings and self.digest_moved:
            return State.REPIN
        return State.OK


def classify(findings: list[Finding], pin: BasePin, current_digest: str = "") -> Report:
    report = Report(
        image=pin.image,
        pinned_digest=pin.digest,
        current_digest=current_digest,
        has_pins=bool(pin.packages),
    )
    pinned = pin.versions_by_name()
    targets = {package.target for package in pin.packages}
    purged = set(pin.purged)
    reported = {finding.package for finding in findings}

    for finding in findings:
        label = (
            f"{finding.vulnerability} {finding.severity} {finding.package} "
            f"{finding.installed} -> {finding.fixed}"
        )
        if finding.package in purged:
            report.covered_by_purge.append(f"{label} (purged from the runtime image)")
            continue
        versions = pinned.get(finding.package)
        if not versions:
            report.uncovered.append(f"{label} (neither pinned nor purged)")
            continue
        installs = {
            arch: pin.debian_version(finding.package, version)
            for arch, version in versions.items()
        }
        behind = sorted(
            f"{arch}: pinned {installed}"
            for arch, installed in installs.items()
            if compare_debian_versions(installed, finding.fixed) < 0
        )
        # A target architecture whose block lists no file for the package
        # still installs the base's version.
        behind += sorted(f"{arch}: not pinned" for arch in targets - set(versions))
        if behind:
            report.stale_pins.append(f"{label} ({'; '.join(behind)})")
        else:
            report.covered_by_pin.append(label)

    for name in sorted(pinned):
        if name not in reported:
            report.redundant_pins.append(name)

    return report


def check_assessment(pin: BasePin, report: Report, today: date) -> None:
    """The override Git CVE assessment must carry a review-by date at most one
    window after a last-reviewed date that has already happened, and the
    review-by date must not have passed. Bounding the window alone would let
    a future last-reviewed date defer the next review without limit. A
    Dockerfile without the override Git copy has nothing to assess."""
    if not pin.copies_override_git:
        return
    reviewed, review_by = pin.assessment_reviewed, pin.assessment_review_by
    if reviewed is None or review_by is None:
        report.assessment_due.append(
            "the Dockerfile copies override Git but carries no "
            "`# Override Git assessment: last reviewed YYYY-MM-DD, review by YYYY-MM-DD.` line"
        )
        return
    if not reviewed < review_by <= reviewed + MAX_ASSESSMENT_WINDOW:
        report.assessment_due.append(
            f"review window {reviewed} to {review_by} is not between one and "
            f"{MAX_ASSESSMENT_WINDOW.days} days"
        )
    if reviewed > today + ASSESSMENT_CLOCK_SKEW:
        report.assessment_due.append(
            f"last reviewed {reviewed} is in the future (today is {today})"
        )
    if today > review_by:
        report.assessment_due.append(
            f"last reviewed {reviewed}; the review-by date {review_by} has passed (today is {today})"
        )


# --------------------------------------------------------------------------
# Debian pool availability
# --------------------------------------------------------------------------


def head_status(url: str, *, timeout: float = 20.0, attempts: int = 2) -> int | None:
    """HTTP status for a HEAD request, or None when the request never
    completed. A transient network failure must not read as a missing file."""
    last: int | None = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code
        except (urllib.error.URLError, TimeoutError, OSError):
            last = None
            if attempt + 1 == attempts:
                return last
    return last


def check_pool(pin: BasePin, report: Report, *, fetch=head_status) -> None:
    """A superseded point release is dropped from the archive pool, and the
    image build then fails on a 404. Notice it here instead."""
    for package in sorted(pin.packages, key=lambda item: (item.name, item.target)):
        url = pin.url_for(package)
        if url is None:
            report.unverified_pool.append(f"{package.filename} (no pool directory in the Dockerfile)")
            continue
        status = fetch(url)
        if status == 200:
            continue
        if status is None:
            report.unverified_pool.append(f"{package.filename} (pool check did not complete)")
        else:
            report.missing_from_pool.append(f"{package.filename} (HTTP {status} at {url})")


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


HEADLINE = {
    State.OK: "No uncovered fixed CRITICAL/HIGH base-image findings were reported.",
    State.REPIN: "The moving runtime base is clean, but the Dockerfile pins an older digest.",
    State.UNKNOWN: "The pinned runtime packages could not all be confirmed in the Debian pool.",
    State.STALE: "The pinned runtime security packages no longer cover the base image.",
}
RETIRED_HEADLINE = "The digest-pinned runtime base needs no point-release package stage."
ASSESSMENT_HEADLINE = "The override Git CVE assessment in the Dockerfile is due for review."


def headline(report: Report) -> str:
    if report.state is State.OK and not report.has_pins:
        return RETIRED_HEADLINE
    if (
        report.state is State.STALE
        and report.assessment_due
        and not (report.uncovered or report.stale_pins or report.missing_from_pool)
    ):
        return ASSESSMENT_HEADLINE
    return HEADLINE[report.state]


def render(report: Report) -> str:
    lines = [headline(report), ""]
    lines.append(f"- Runtime base image: `{report.image}`")
    lines.append(f"- Digest pinned in the Dockerfile: `{report.pinned_digest}`")
    lines.append(f"- Digest the `{report.image}` tag resolves to now: `{report.current_digest or 'unknown'}`")
    lines.append(
        "- The tag has been rebuilt since the pin."
        if report.digest_moved
        else "- The tag still resolves to the pinned digest."
    )
    lines.append("")

    if report.state is State.REPIN:
        lines += [
            "The current base tag reports no fixed CRITICAL or HIGH vulnerability, but",
            "the runtime image still uses the older digest. Repin the runtime `FROM` to",
            f"`{report.image}@{report.current_digest}` and let the `trivy-image` gate",
            "confirm the rebuilt image before merging.",
            "",
        ]

    if report.stale_pins:
        lines += [
            "**Pinned below the fixed version.** The base reports a fix newer than what",
            "this repository pins, so the built image still ships the vulnerable version:",
            "",
        ]
        lines += [f"- {entry}" for entry in report.stale_pins] + [""]

    if report.uncovered:
        lines += [
            "**Neither pinned nor purged.** The base reports a fix for a package the",
            "runtime stage does not address, so the `trivy-image` gate will fail:",
            "",
        ]
        lines += [f"- {entry}" for entry in report.uncovered] + [""]

    if report.missing_from_pool:
        lines += [
            "**Gone from the Debian pool.** The archive drops a superseded point",
            "release, and `docker build` then fails on a 404 that reads like nothing to",
            "do with this stage. Repin these to the current point release:",
            "",
        ]
        lines += [f"- {entry}" for entry in report.missing_from_pool] + [""]

    if report.stale_pins or report.uncovered or report.missing_from_pool:
        if report.has_pins:
            lines += [
                "Refresh a pin by replacing the version and SHA-256 for **every**",
                "architecture in the Dockerfile's `SHA256SUMS` block, from the package's",
                "immutable pool path. Do not reach for `apt` in the image: the release",
                "stages are required to build from reviewed digests only.",
                "",
            ]
        else:
            lines += [
                "If the current base tag's installed package metadata has the fix on",
                "**every** architecture, repin the runtime `FROM` to that digest.",
                "Otherwise:",
                "",
                "Reintroduce the reviewed `runtime-security-updates` builder stage:",
                "pin each affected package by exact version and the SHA-256 in Debian's",
                "signed package index for **every** architecture, `COPY` the verified",
                "`.deb` files into the runtime, and `dpkg --install` them before the",
                "`dpkg --purge` step. Fetch them from a dated URL such as",
                f"`{SNAPSHOT_MIRROR}$pool/$file`:",
                "deb.debian.org drops a version once a newer one supersedes it. Do not",
                "reach for `apt` in the image: the release stages are required to build",
                "from reviewed digests only.",
                "",
            ]

    if report.assessment_due:
        lines += [
            "**Override Git assessment due.** The builder's copied Bookworm Git",
            "libraries have no dpkg record in the runtime image, so no scan sees them:",
            "",
        ]
        lines += [f"- {entry}" for entry in report.assessment_due] + [""]
        lines += [
            "Check every open and newly fixed Bookworm advisory for the copied",
            "libraries, at least:",
            "",
        ]
        lines += [f"- {url}" for url in ASSESSMENT_TRACKERS] + [""]
        lines += [
            "Redo the Dockerfile's override Git assessment for each one (copy a fixed",
            "Bookworm build, or show the flawed code is unreachable from the CLI's Git",
            "calls), then update its `# Override Git assessment:` line, granting at",
            f"most {MAX_ASSESSMENT_WINDOW.days} days.",
            "",
        ]

    if report.redundant_pins:
        lines += [
            "Pinned, but Trivy reports no fixed CRITICAL or HIGH finding for them.",
            "A clean report does not confirm the installed package version. Check the",
            "base image's installed package metadata before dropping a pin; carrying",
            "a redundant one is harmless:",
            "",
        ]
        lines += [f"- {name}" for name in report.redundant_pins] + [""]

    if report.covered_by_pin:
        lines += ["Covered by a pinned package:", ""]
        lines += [f"- {entry}" for entry in report.covered_by_pin] + [""]

    if report.covered_by_purge:
        lines += ["Covered by a package the runtime purges:", ""]
        lines += [f"- {entry}" for entry in report.covered_by_purge] + [""]

    if report.unverified_pool:
        # Only an overall unknown leaves the issue alone; a stale verdict from
        # another package still opens or updates it.
        consequence = (
            ", so a tracking issue is neither opened nor closed"
            if report.state is State.UNKNOWN
            else ""
        )
        lines += [
            "Pool availability could not be confirmed for these (treated as neither",
            f"missing nor present{consequence}):",
            "",
        ]
        lines += [f"- {entry}" for entry in report.unverified_pool] + [""]

    return "\n".join(lines).rstrip() + "\n"


def write_github_output(report: Report) -> None:
    destination = os.environ.get("GITHUB_OUTPUT")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"state={report.state.value}\n")
        handle.write(f"current_digest={report.current_digest}\n")
        handle.write(f"pinned_digest={report.pinned_digest}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--trivy-report", help="Trivy JSON report for the moving base tag")
    parser.add_argument("--report-file", help="write the Markdown report here")
    parser.add_argument(
        "--print-base-ref",
        action="store_true",
        help="print the runtime base image without its digest and exit, so the "
        "workflow scans the tag the Dockerfile names",
    )
    parser.add_argument("--skip-pool-check", action="store_true", help="do not contact the Debian mirror")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    try:
        pin = parse_dockerfile((root / "Dockerfile").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"cannot read the runtime base pin: {error}", file=sys.stderr)
        return 2

    if args.print_base_ref:
        print(pin.image)
        return 0

    if not args.trivy_report:
        parser.error("--trivy-report is required unless --print-base-ref is given")

    try:
        document = json.loads(Path(args.trivy_report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"cannot read the Trivy report: {error}", file=sys.stderr)
        return 2

    findings, current_digest = parse_trivy_report(document)
    report = classify(findings, pin, current_digest)
    check_assessment(pin, report, datetime.now(timezone.utc).date())
    if not args.skip_pool_check:
        check_pool(pin, report)

    rendered = render(report)
    print(rendered, end="")
    if args.report_file:
        Path(args.report_file).write_text(rendered, encoding="utf-8")
    write_github_output(report)
    return 1 if report.state is State.STALE else 0


if __name__ == "__main__":
    raise SystemExit(main())
