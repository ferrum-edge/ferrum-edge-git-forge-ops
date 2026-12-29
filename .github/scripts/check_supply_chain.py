#!/usr/bin/env python3
"""Enforce immutable executable dependencies in CI and container builds.

The workflow rules read workflow text, never what a command computes when it
runs. Guarded steps are pinned exactly, and GITHUB_ENV, GITHUB_PATH and
BASH_ENV are banned outside the one pinned credential hand-off. A program a
step invokes (the binary, a helper script, or Bash evaluating computed text)
can still write $GITHUB_ENV; that is out of scope here and is left to review
of every workflow change.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path, PurePosixPath
from typing import Callable, NamedTuple


ROOT = Path(__file__).resolve().parents[2]
ACTION_SHA = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$")
USES = re.compile(r"^\s*-?\s*uses\s*:\s*([^\s#]+)", re.MULTILINE)
FROM = re.compile(r"^FROM\b[ \t]*([^\s]+)", re.MULTILINE | re.IGNORECASE)
VALIDATOR_ASSET = "ferrum-edge-linux-x86_64"
DIGEST_ENTRY = re.compile(r"([0-9a-f]{64})\s+" + re.escape(VALIDATOR_ASSET))
# Floor for rust-toolchain.toml; move it with each toolchain bump so a
# candidate cannot silently downgrade the pinned stable channel.
MIN_RUST_TOOLCHAIN = (1, 100, 1)
RUST_TOOLCHAIN_CHANNEL = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII
)
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# Closing delimiters inside single-quoted expression literals are data, even
# in shell comments. GitHub expands expressions before Bash reads the script.
WORKFLOW_EXPRESSION = re.compile(
    r"\$\{\{((?:'(?:[^']|'')*'|(?!\}\})[^'])*)\}\}", re.DOTALL
)
# GitHub resolves contexts and secret names without regard to case:
# `${{ secrets.ferrum_admin_jwt_secret }}` and `${{ SECRETS.FERRUM_ADMIN_JWT_SECRET }}`
# both read FERRUM_ADMIN_JWT_SECRET. Every secret-name match below is therefore
# case-insensitive, and `secret_name_case_violations` requires the canonical
# spelling so a reviewer reading the workflow sees the name the policy sees.
NAMED_SECRET = re.compile(r"\bsecrets\.[A-Za-z_][A-Za-z0-9_]*", re.IGNORECASE)
WHOLE_SECRETS = re.compile(r"\bsecrets\b", re.IGNORECASE)
SECRET_REFERENCE = re.compile(r"\bsecrets\.[A-Za-z_][A-Za-z0-9_]*\b", re.IGNORECASE)
CANONICAL_SECRET_REFERENCE = re.compile(r"secrets\.[A-Z_][A-Z0-9_]*")
BUNDLE_SECRET_PREFIX = "FERRUM_CREDS_BUNDLE"
BUNDLE_BINDING = re.compile(
    r"^\s+(" + BUNDLE_SECRET_PREFIX + r"(?:_\d+)?)\s*:\s*\$\{\{\s*secrets\.("
    + BUNDLE_SECRET_PREFIX
    + r"(?:_\d+)?)\s*\}\}\s*$",
    re.MULTILINE,
)
RUST_SHARD_LIMIT = re.compile(
    r"^pub const MAX_BUNDLE_SHARDS\s*:\s*u32\s*=\s*(\d+)\s*;", re.MULTILINE
)
LOADER_SHARD_LIMIT = re.compile(r"^MAX_BUNDLE_SHARDS\s*=\s*(\d+)\s*$", re.MULTILINE)
BUNDLE_LOADER_STEP = "Load credential bundles"
# Every workflow that binds a GitHub Environment holding gateway credentials.
PRIVILEGED_WORKFLOWS = (
    "apply-on-merge.yml",
    "drift-check.yml",
    "materialize-file.yml",
    "rotate.yml",
)
# Workflows whose operation requires credential values. This list must be
# independent of candidate-controlled secret bindings: otherwise deleting every
# binding would also delete the evidence that the fail-closed loader is needed.
# `drift-check.yml` is deliberately absent because unresolved broker leaves are
# excluded from its live comparison per leaf.
CREDENTIAL_BUNDLE_WORKFLOWS = (
    "apply-on-merge.yml",
    "materialize-file.yml",
    "rotate.yml",
)
BUNDLE_SECRET_BINDING = "secrets.FERRUM_CREDS_BUNDLE"
# Scheduled monitoring runs unattended in an environment with no required
# reviewer, so the fence is what that job can reach at all: read the gateway,
# nothing else.
MONITORING_WORKFLOW = "drift-check.yml"
MONITORING_FORBIDDEN_SECRETS = (
    # Write-equivalent gateway authority; monitoring uses the viewer key.
    "FERRUM_ADMIN_JWT_SECRET",
    # Writes GitHub Environment Secrets — the credential broker's authority.
    "FERRUM_GH_PROVISIONER_TOKEN",
    # Mints a Contents: write token for the ownership ledger.
    "GITFORGEOPS_STATE_APP_PRIVATE_KEY",
    # Reads repository administration settings.
    "SETTINGS_AUDIT_TOKEN",
    # Credential values, which a comparison does not need.
    "FERRUM_CREDS_BUNDLE",
)
# `diff` is the only gateway operation monitoring may perform. `apply`,
# `rotate` and `export --materialize` all mutate something.
MONITORING_ALLOWED_COMMAND = "gitforgeops diff --exit-on-drift"
ADMIN_JWT_SECRET_BINDING = (
    "FERRUM_ADMIN_JWT_SECRET: ${{ secrets.FERRUM_ADMIN_JWT_SECRET }}"
)
# The optional claim settings the README documents as per-environment secrets.
# They are only optional to *configure* — once configured they must reach the
# process, or the run mints a token the gateway rejects.
ADMIN_JWT_OPTIONAL_SETTINGS = (
    "FERRUM_ADMIN_JWT_ISSUER",
    "FERRUM_ADMIN_JWT_ROLE",
    "FERRUM_ADMIN_JWT_AUDIENCE",
    "FERRUM_ADMIN_JWT_TTL_SECS",
)
# Every workflow that reaches the admin REST API. `materialize-file.yml` is
# absent on purpose: it refuses to run outside file mode and never opens an
# admin connection, so it binds no JWT material at all.
ADMIN_API_WORKFLOWS = (
    "apply-on-merge.yml",
    "drift-check.yml",
    "rotate.yml",
    "trusted-pr-review.yml",
)
# Ferrum Edge's second signing key. The gateway authorizes every token signed
# with it as `viewer` whatever the token claims, and `gitforgeops diff` reads
# `GET /config/export` with it when it is set (never touching the admin key).
# Least privilege runs both ways: only scheduled monitoring compares without
# writing, so only `drift-check.yml` may bind it. `plan`, `review` and `apply`
# need `/backup` and cannot use it, and a reconciling job has no reason to hold
# a second gateway key.
VIEWER_JWT_SECRET = "FERRUM_ADMIN_JWT_VIEWER_SECRET"
VIEWER_JWT_SECRET_BINDING = (
    "FERRUM_ADMIN_JWT_VIEWER_SECRET: ${{ secrets.FERRUM_ADMIN_JWT_VIEWER_SECRET }}"
)
VIEWER_JWT_SECRET_REFERENCE = re.compile(
    r"\bsecrets\.FERRUM_ADMIN_JWT_VIEWER_SECRET\b", re.IGNORECASE
)
VIEWER_JWT_WORKFLOW_PATHS = (f".github/workflows/{MONITORING_WORKFLOW}",)
# The viewer key's tokens carry the configured issuer, audience and TTL; the
# role claim is always `viewer`, so `FERRUM_ADMIN_JWT_ROLE` does not apply.
VIEWER_JWT_OPTIONAL_SETTINGS = (
    "FERRUM_ADMIN_JWT_ISSUER",
    "FERRUM_ADMIN_JWT_AUDIENCE",
    "FERRUM_ADMIN_JWT_TTL_SECS",
)
# The protected checker already accepted the viewer binding before the
# workflow switched (#440). Monitoring must now hold only that signing key.
MONITORING_JWT_SECRET_BINDINGS = (VIEWER_JWT_SECRET_BINDING,)
PROBE_CONSUMERS_ENV = "FERRUM_VERIFY_PROBE_CONSUMERS"
PROBE_BOUND_ENV = "FERRUM_VERIFY_PROBE_CONSUMERS_BOUND"
PROBE_CONSUMERS_VALUE = "${{ vars.FERRUM_VERIFY_PROBE_CONSUMERS }}"
PROBE_RUNTIME_ENVIRONMENTS = {
    "apply": "${{ matrix.environment }}",
    "promote": "${{ matrix.scope.environment }}",
}
PROBE_WORKFLOW_STEPS = {
    ".github/workflows/apply-on-merge.yml": (
        ("apply", "Validate", {
            "FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["apply"],
            PROBE_CONSUMERS_ENV: PROBE_CONSUMERS_VALUE,
            PROBE_BOUND_ENV: "true",
        }),
        ("apply", "Apply", {"FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["apply"]}),
        ("apply", "Apply (file mode)", {"FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["apply"]}),
        ("apply", "Verify traffic", {
            "FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["apply"],
            PROBE_CONSUMERS_ENV: PROBE_CONSUMERS_VALUE,
        }),
        ("promote", "Validate", {
            "FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["promote"],
            PROBE_CONSUMERS_ENV: PROBE_CONSUMERS_VALUE,
            PROBE_BOUND_ENV: "true",
        }),
        ("promote", "Apply", {"FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["promote"]}),
        ("promote", "Apply (file mode)", {"FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["promote"]}),
        ("promote", "Verify traffic", {
            "FERRUM_ENV": PROBE_RUNTIME_ENVIRONMENTS["promote"],
            PROBE_CONSUMERS_ENV: PROBE_CONSUMERS_VALUE,
        }),
    ),
    ".github/workflows/trusted-pr-review.yml": (
        ("live-review", "Post trusted live review", {
            PROBE_CONSUMERS_ENV: PROBE_CONSUMERS_VALUE,
            PROBE_BOUND_ENV: "true",
        }),
    ),
}
# These jobs validate inside the same Environment before either publication
# mode mutates it. Pin the flow as well as the bindings: a skipped/nonblocking
# Validate or an Apply using always()/failure() loses that ordering guarantee.
PROBE_APPLY_JOB_GATES = {
    "apply": (
        ["list-envs"],
        "needs.list-envs.outputs.envs != '[]' && needs.list-envs.outputs.envs != ''",
    ),
    "promote": (
        ["list-envs", "apply"],
        "needs.list-envs.outputs.promotions != '[]' && needs.list-envs.outputs.promotions != ''",
    ),
}
PROBE_APPLY_STEP_GATES = {
    "Apply": "steps.deployment-mode.outputs.mode == 'api'",
    "Apply (file mode)": "steps.deployment-mode.outputs.mode == 'file'",
}
# Verify may read FERRUM_ENV for its notice, but may not override that binding
# or add CLI environment/namespace selectors, so its script is pinned exactly
# (`pinned_run_matches` explains the one tolerance: comment lines).
PROBE_VERIFY_RUN = (
    "set -euo pipefail",
    'if [ -z "$APPLIED_CREDS_FILE" ] || [ ! -s "$APPLIED_CREDS_FILE" ]; then',
    'echo "::error::The apply step left no finalized credential bundle, '
    'so traffic cannot be verified against what it deployed."',
    "exit 1",
    "fi",
    "status=0",
    'FERRUM_CREDS_JSON_FILE="$APPLIED_CREDS_FILE" gitforgeops verify || status=$?',
    'case "$status" in',
    "0)",
    'echo "result=passed" >> "$GITHUB_OUTPUT"',
    ";;",
    "5)",
    'echo "result=skipped" >> "$GITHUB_OUTPUT"',
    'echo "::notice::Traffic verification skipped: .gitforgeops/smoke.yaml declares '
    'no checks for $FERRUM_ENV. Nothing was verified; this environment authorizes no promotion."',
    ";;",
    "*)",
    'exit "$status"',
    ";;",
    "esac",
)
# The one permitted env-file write is the credential-file hand-off in each
# "Load credential bundles" step. Pin the complete script, not only its echo:
# rebinding creds_file to a multiline value would inject more variables
# through an otherwise unchanged echo. Apply also hands the path of its
# finalized bundle to Verify traffic, as a step output rather than an env file.
CREDENTIAL_HANDOFF_RUN = (
    "set -euo pipefail",
    'creds_file="${RUNNER_TEMP:-/tmp}/ferrum-creds-${GITHUB_RUN_ID}-${GITHUB_JOB}-$$.json"',
    'python3 -I .github/scripts/credential_bundles.py "$creds_file"',
    'echo "FERRUM_CREDS_JSON_FILE=$creds_file" >> "$GITHUB_ENV"',
)
APPLY_CREDENTIAL_HANDOFF_RUN = CREDENTIAL_HANDOFF_RUN + (
    'applied_file="${RUNNER_TEMP:-/tmp}/ferrum-creds-applied-${GITHUB_RUN_ID}-${GITHUB_JOB}-$$.json"',
    'rm -f "$applied_file"',
    'echo "applied_file=$applied_file" >> "$GITHUB_OUTPUT"',
)
CREDENTIAL_HANDOFF_SHAPES = {
    ".github/workflows/apply-on-merge.yml": APPLY_CREDENTIAL_HANDOFF_RUN,
    ".github/workflows/materialize-file.yml": CREDENTIAL_HANDOFF_RUN,
    ".github/workflows/rotate.yml": CREDENTIAL_HANDOFF_RUN,
}
# Apply writes its finalized bundle, and Verify traffic trusts it, only at the
# path the apply hand-off cleared first. GitHub refuses a duplicate step id, so
# pinning the hand-off's id and both readers ties the path to that hand-off.
APPLY_CREDENTIAL_HANDOFF_ID = "load-bundles"
APPLIED_BUNDLE_VALUE = "${{ steps.load-bundles.outputs.applied_file }}"
APPLIED_BUNDLE_BINDINGS = {
    "Apply": "FERRUM_CREDS_JSON_OUTPUT_FILE",
    "Verify traffic": "APPLIED_CREDS_FILE",
}
# The runner values the hand-off's file name is built from. A workflow or job
# env that rebinds one (to a multiline value, say) changes what the pinned echo
# writes, so neither scope may name them.
CREDENTIAL_HANDOFF_DRIVERS = ("RUNNER_TEMP", "GITHUB_RUN_ID", "GITHUB_JOB")
# GitHub renders a `run:` interpolation before Bash reads the script, so no
# text rule sees the rendered value, and an env, matrix, input, output or event
# value can carry text computed or chosen elsewhere (`env.A` set by
# `fromJSON(...)`, a pull request title). So `run:` may interpolate only an
# allowlisted value, in every workflow and every local action it runs. Outside
# the Environment-bound workflows that is one of these exact spellings: values
# GitHub or the runner sets from a closed alphabet (an event name, a 40-hex
# commit, decimal run counters, a fixed OS or architecture name). Pass any other
# value through step `env:`, where it stays data, and read it as "$NAME".
RUN_TRUSTED_EXPRESSIONS = (
    "github.event_name",
    "github.sha",
    "github.run_id",
    "github.run_attempt",
    "runner.os",
    "runner.arch",
)
# In the Environment-bound workflows each job may interpolate only these:
# environment names the binary and the enumerator validate as safe path
# components, and full commit SHAs. Their local actions may not interpolate
# into `run:` at all.
RUN_EXPRESSIONS = {
    ".github/workflows/apply-on-merge.yml": {
        "apply": ("matrix.environment",),
        "promote": ("matrix.scope.environment",),
    },
    ".github/workflows/trusted-pr-review.yml": {
        "prepare": ("steps.metadata.outputs.head_sha", "steps.metadata.outputs.trusted_sha"),
        "live-review": ("needs.prepare.outputs.head_sha",),
    },
    ".github/workflows/drift-check.yml": {},
    ".github/workflows/materialize-file.yml": {},
    ".github/workflows/rotate.yml": {},
}
# A pinned run value is only as safe as its producer, so the wiring is pinned
# too: each job output a later job interpolates, each matrix, and the lines of
# the step that writes the value. Rewiring one to event data (a branch name, a
# title, an API field) fails here instead of reaching `run:` unseen.
RUN_EXPRESSION_JOB_OUTPUTS = {
    ".github/workflows/apply-on-merge.yml": {
        "list-envs": {
            "envs": "${{ steps.list.outputs.envs }}",
            "promotions": "${{ steps.list.outputs.promotions }}",
        },
    },
    ".github/workflows/trusted-pr-review.yml": {
        "prepare": {
            "head_sha": "${{ steps.metadata.outputs.head_sha }}",
            "trusted_sha": "${{ steps.metadata.outputs.trusted_sha }}",
        },
    },
}
RUN_EXPRESSION_MATRICES = {
    "apply": {"environment": "${{ fromJson(needs.list-envs.outputs.envs) }}"},
    "promote": {"scope": "${{ fromJson(needs.list-envs.outputs.promotions) }}"},
}
# The enumerator step, whole. An entry holding a newline is one command over
# several lines (a quoted jq program): its lines match consecutively, with no
# comment lines dropped inside it.
# The enumerator's `{0,99}` guard is deliberately looser than the shared
# environment-name grammar (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) the CLI
# enforces on the names it emits, so it cannot refuse a name the CLI accepts.
# Tightening it is a two-step change: the protected policy that judges a
# candidate must accept the new script before a workflow can carry it.
APPLY_ENVIRONMENT_LIST_RUN = (
    "set -euo pipefail",
    "if [[ ! -f .gitforgeops/config.yaml ]]; then",
    'echo "::notice::No .gitforgeops/config.yaml on the protected branch; skipping apply. '
    'See docs/github-launch-controls.md to configure deployment environments."',
    'echo "envs=[]" >> "$GITHUB_OUTPUT"',
    'echo "promotions=[]" >> "$GITHUB_OUTPUT"',
    "exit 0",
    "fi",
    "scopes=$(gitforgeops envs --format json --include-scopes | jq -c .)",
    "jq -e '\n"
    'type == "array" and\n'
    "all(.[];\n"
    '(.environment | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"))\n'
    'and ((.promotion_requires // "x") | test("^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")))\n'
    "' <<< \"$scopes\" >/dev/null || {",
    'echo "::error::Every environment must be a single safe path component."',
    "exit 1",
    "}",
    "envs=$(jq -c '[.[] | select(.promotion_requires == null) | .environment]' <<< \"$scopes\")",
    "promotions=$(jq -c '[.[] | select(.promotion_requires != null)\n"
    "| {environment, requires: .promotion_requires}]' <<< \"$scopes\")",
    'echo "envs=$envs" >> "$GITHUB_OUTPUT"',
    'echo "promotions=$promotions" >> "$GITHUB_OUTPUT"',
)
# Trusted review's metadata step does much more, so only the lines that
# produce the two SHAs are pinned: the event SHA is bound from the event,
# checked as 40 hex digits first, and never reassigned; the trusted SHA comes
# from `git rev-parse`; and each output is written by its one echo.
REVIEW_EVENT_HEAD_SHA = "${{ github.event.workflow_run.head_sha }}"
REVIEW_METADATA_PREAMBLE = (
    "set -euo pipefail",
    '[[ "$EVENT_HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid head SHA" >&2; exit 1; }',
)
REVIEW_TRUSTED_SHA_ASSIGNMENT = "trusted_sha=$(git -C trusted rev-parse HEAD)"
REVIEW_METADATA_LINES = {
    "head_sha": ('echo "head_sha=$EVENT_HEAD_SHA"',),
    "trusted_sha": ('echo "trusted_sha=$trusted_sha"', REVIEW_TRUSTED_SHA_ASSIGNMENT),
}
# Outside its two guarded Apply steps, apply-on-merge.yml may invoke the binary
# only on these lines: the enumerator, Validate and Verify traffic.
READ_ONLY_GITFORGEOPS_LINES = (
    "scopes=$(gitforgeops envs --format json --include-scopes | jq -c .)",
    "gitforgeops validate",
    'FERRUM_CREDS_JSON_FILE="$APPLIED_CREDS_FILE" gitforgeops verify || status=$?',
)
# The only other apply-on-merge.yml scalars that may spell the binary: the
# `name:` of the workflow, a job or a step, which GitHub displays and never runs.
GITFORGEOPS_DISPLAY_NAMES = ("GitForgeOps Apply", "Build gitforgeops", "Install gitforgeops")

# The revision a recorded credential allocation is bound to, which lets the
# retry of a failed apply keep the slots it already wrote. It must be the
# triggering merge: the applied head moves when the failed attempt pushes its
# state commit, so a retry bound to that head would refuse its own slots.
ALLOCATION_REVISION_BINDING = "GITFORGEOPS_ALLOCATION_REVISION: ${{ github.sha }}"
APPLY_COMMAND = "run: gitforgeops apply"
STEP_SPLIT = re.compile(r"\n(?=\s*-\s+(?:name|uses):)")
STEP_NAME = re.compile(r"^\s*-\s+name:\s*(.+?)\s*$", re.MULTILINE)
# One reviewed pin per Dependabot bump: allow the new pin alongside the current
# one before switching the workflow, then retire the previous pin in a
# follow-up PR. v2.91.2 is the current workflow pin (#866); v2.91.6 is staged
# for the next Dependabot bump. v2.90.13 was retired once every workflow moved
# to v2.91.2 (#866), v2.90.11 once every workflow moved to v2.90.13 (#860),
# v2.90.6 and v2.90.3 once every workflow moved to v2.90.11, v2.90.2 after
# #719, v2.88.1, v2.87.30 and v2.87.29 after #680, and v2.87.27 in #604.
CARGO_AUDIT_ACTIONS = frozenset(
    {
        # v2.91.2 leaves action.yml and the cargo-audit and cosign manifests
        # byte-identical. main.sh only adds a Windows fallback that extracts
        # zip archives with 7z when unzip is missing; the Linux path, the
        # download and the checksum verification are unchanged. The
        # cargo-llvm-cov manifest adds 0.9.4 and moves `latest` to it, but the
        # exact cargo-llvm-cov 0.9.0 entry the workflows install is identical.
        "taiki-e/install-action@796b71f44efba433c90f3fb578eeb2fc2e0c364c",
        # v2.91.6 leaves action.yml and the cargo-audit and cargo-llvm-cov
        # manifests byte-identical. main.sh only bumps rustup 1.29.2 -> 1.29.4
        # (and its checksums) in the rustup branch and changes `cp -r` to
        # `cp -R` in the protoc branch; download and checksum verification for
        # cargo-audit, cargo-llvm-cov and cosign are unchanged. The cosign
        # manifest adds 3.1.7 and moves `latest`/`3`/`3.1` to it, but the
        # exact cosign 3.1.4 entry edge-main-drift.yml installs is identical.
        "taiki-e/install-action@cb21635faa06ceaf680d847699fdb2eecaf38b39",
    }
)
SECURITY_PUSH_POLICY_PATHS = (
    ".github/actions/**",
    ".github/cargo-audit-policy.json",
    ".github/ferrum-edge-checksums.txt",
    ".github/CODEOWNERS",
)
# The administration-read settings-audit token lives in its own environment, so
# a dispatch from an unprotected ref cannot receive it. Kept in step with
# audit_settings.SETTINGS_AUDIT_ENVIRONMENT and bootstrap_repo_settings.py.
SETTINGS_AUDIT_ENVIRONMENT_BINDING = "\n    environment: settings-audit\n"
SETTINGS_AUDIT_TOKEN_REFERENCE = "secrets.SETTINGS_AUDIT_TOKEN"
# The registry publish credentials (the Docker Hub push credentials and the
# crates.io publish token) are secrets of the `release` environment, whose
# deployment policy admits only the default branch and `v*` tags. A job reads
# an environment secret only through its `environment:` binding; without it the
# same reference resolves to a repository or organization secret, which GitHub
# releases to the workflow file any pushed branch carries. Only release.yml's
# publisher jobs read them or bind the environment: `docker` reads only
# `DOCKERHUB_*`, `crates-io` reads only `CARGO_REGISTRY_TOKEN`, and each reads
# no other secret but GITHUB_TOKEN. Kept in step with
# audit_settings.RELEASE_ENVIRONMENT and bootstrap_repo_settings.py.
RELEASE_ENVIRONMENT = "release"
REGISTRY_SECRET_WORKFLOW = ".github/workflows/release.yml"
REGISTRY_SECRET_JOB = "docker"
REGISTRY_SECRET_PREFIX = "DOCKERHUB_"
CRATES_IO_SECRET_JOB = "crates-io"
CRATES_IO_SECRET = "CARGO_REGISTRY_TOKEN"
REGISTRY_JOB_OTHER_SECRETS = frozenset({"GITHUB_TOKEN"})
# Every job whose `environment:` is computed. GitHub resolves the expression at
# run time, so a computed name (`${{ 'release' }}`, a matrix or input value)
# could bind the reviewer-free `release` environment where the literal check
# below cannot see it. Each pinned value is provably never `release`:
# - the matrix values come from `gitforgeops envs` over the protected branch's
#   `.gitforgeops/config.yaml` (apply-on-merge's `list-envs`, drift-check's
#   `list-envs`, trusted-pr-review's trusted `prepare` targets), whose loader
#   refuses `release` in any case (`src/config/repo_config.rs`); drift-check's
#   `<env>-monitor` derivation cannot produce it either;
# - the dispatch inputs of rotate.yml and materialize-file.yml are refused by
#   the `preflight` job the bound job `needs`, before any binding, unless they
#   are a safe path component other than `release` or `settings-audit`
#   (`DISPATCH_ENVIRONMENT_GUARD`).
# Any other computed binding is refused. The matrix pin is the job's whole
# `strategy.matrix`.
COMPUTED_ENVIRONMENT_BINDINGS = {
    (".github/workflows/apply-on-merge.yml", "apply"): (
        "${{ matrix.environment }}",
        {"environment": "${{ fromJson(needs.list-envs.outputs.envs) }}"},
    ),
    (".github/workflows/apply-on-merge.yml", "promote"): (
        "${{ matrix.scope.environment }}",
        {"scope": "${{ fromJson(needs.list-envs.outputs.promotions) }}"},
    ),
    (".github/workflows/drift-check.yml", "drift"): (
        "${{ matrix.scope.monitoring_environment }}",
        {"scope": "${{ fromJson(needs.list-envs.outputs.scopes) }}"},
    ),
    (".github/workflows/trusted-pr-review.yml", "live-review"): (
        "${{ matrix.environment }}",
        {"include": "${{ fromJson(needs.prepare.outputs.targets) }}"},
    ),
    (".github/workflows/rotate.yml", "rotate"): ("${{ inputs.environment }}", None),
    (".github/workflows/materialize-file.yml", "materialize"): (
        "${{ inputs.environment }}",
        None,
    ),
}
# The producer of each pinned matrix: (job, its outputs, the step that writes
# them, that step's whole script). `environment_producer_violations` holds
# the wiring to these, so a producer cannot be swapped for a literal JSON array
# (`[{"monitoring_environment": "release"}]`) or another step.
DRIFT_ENVIRONMENT_LIST_RUN = (
    "set -euo pipefail",
    "[[ -f .gitforgeops/config.yaml ]] || {\n"
    'echo "::error::Repository configuration is required before binding a deployment environment."\n'
    "exit 1\n"
    "}",
    "scopes=$(gitforgeops envs --format json --include-scopes | jq -c '\n"
    "[ .[] | {\n"
    "environment,\n"
    "monitoring_environment,\n"
    "unattended_monitoring\n"
    "} ]\n"
    "')",
    "jq -e '\n"
    'type == "array" and\n'
    "all(.[]; .environment as $e | .monitoring_environment as $m |\n"
    '($e | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")) and\n'
    '($m | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(-monitor)?$")))\n'
    "' <<< \"$scopes\" >/dev/null || {\n"
    'echo "::error::Every environment must be a single safe path component."\n'
    "exit 1\n"
    "}",
    'echo "scopes=$scopes" >> "$GITHUB_OUTPUT"',
)
REVIEW_TARGETS_RUN = (
    "set -euo pipefail",
    "scopes=$(cd trusted && ./target/release/gitforgeops envs \\\n"
    "--format json --include-scopes | jq -c .)",
    "targets=$(python3 -I trusted/.github/scripts/pr_input.py targets \\\n"
    'trusted "$scopes" "$RUNNER_TEMP/trusted-changed-paths.json")',
    'echo "Trusted source SHA: ${{ steps.metadata.outputs.trusted_sha }}"',
    'echo "Live-review targets: $targets"',
    'echo "targets=$targets" >> "$GITHUB_OUTPUT"',
)
ENVIRONMENT_PRODUCERS = {
    ".github/workflows/apply-on-merge.yml": (
        "list-envs",
        {
            "envs": "${{ steps.list.outputs.envs }}",
            "promotions": "${{ steps.list.outputs.promotions }}",
        },
        "list",
        APPLY_ENVIRONMENT_LIST_RUN,
    ),
    ".github/workflows/drift-check.yml": (
        "list-envs",
        {"scopes": "${{ steps.list.outputs.scopes }}"},
        "list",
        DRIFT_ENVIRONMENT_LIST_RUN,
    ),
    ".github/workflows/trusted-pr-review.yml": (
        "prepare",
        {"targets": "${{ steps.targets.outputs.targets }}"},
        "targets",
        REVIEW_TARGETS_RUN,
    ),
}
DISPATCH_ENVIRONMENT_GUARD_STEP = "Refuse an unsafe or reserved environment input"
DISPATCH_ENVIRONMENT_GUARD_SHELL = "bash"
DISPATCH_ENVIRONMENT_GUARD_ENV = {"INPUT_ENVIRONMENT": "${{ inputs.environment }}"}
DISPATCH_ENVIRONMENT_GUARD = (
    "set -euo pipefail",
    '[[ "$INPUT_ENVIRONMENT" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ ]] || {\n'
    'echo "::error::Environment must be a single safe path component."\n'
    "exit 1\n"
    "}",
    "if [ \"$(printf '%s' \"$INPUT_ENVIRONMENT\" | tr '[:upper:]' '[:lower:]')\" = release ]; then\n"
    'echo "::error::release holds the registry credentials and is not a deployment environment."\n'
    "exit 1\n"
    "fi",
    "if [ \"$(printf '%s' \"$INPUT_ENVIRONMENT\" | tr '[:upper:]' '[:lower:]')\" = settings-audit ]; then\n"
    'echo "::error::settings-audit holds the settings audit token and is not a deployment environment."\n'
    "exit 1\n"
    "fi",
    "case \"$(printf '%s' \"$INPUT_ENVIRONMENT\" | tr '[:upper:]' '[:lower:]')\" in\n"
    "*-monitor)\n"
    'echo "::error::The -monitor suffix is reserved for read-only drift monitoring and is not a deployment environment."\n'
    "exit 1\n"
    ";;\n"
    "esac",
    'python3 -I .github/scripts/audit_settings.py --check-declared-environment "$INPUT_ENVIRONMENT" || {\n'
    'echo "::error::Environment is not declared by the protected main configuration."\n'
    "exit 1\n"
    "}",
)
REGISTRY_SECRET_REFERENCE = re.compile(
    r"\bsecrets\s*(?:\.\s*|\[\s*['\"]\s*)DOCKERHUB_", re.IGNORECASE
)
CRATES_IO_SECRET_REFERENCE = re.compile(
    r"\bsecrets\s*(?:\.\s*|\[\s*['\"]\s*)CARGO_REGISTRY_TOKEN\b", re.IGNORECASE
)


class _RegistryPublisher(NamedTuple):
    """A release.yml job that alone reads one family of registry credentials."""

    job: str
    label: str  # how messages name the credential family
    reference: re.Pattern[str]
    owns: Callable[[str], bool]  # does this upper-cased secret name belong to it


REGISTRY_PUBLISHERS = (
    _RegistryPublisher(
        REGISTRY_SECRET_JOB,
        f"{REGISTRY_SECRET_PREFIX}*",
        REGISTRY_SECRET_REFERENCE,
        lambda name: name.startswith(REGISTRY_SECRET_PREFIX),
    ),
    _RegistryPublisher(
        CRATES_IO_SECRET_JOB,
        CRATES_IO_SECRET,
        CRATES_IO_SECRET_REFERENCE,
        lambda name: name == CRATES_IO_SECRET,
    ),
)
FRESH_HEAD_STEP = "Refresh protected branch and reject stale deployments"
# The checkout that feeds a privileged reconcile has to name the branch, not
# the triggering event's commit, and has to carry enough history for the
# ancestry test below to be answerable.
FRESH_HEAD_CHECKOUT = (
    "ref: ${{ github.event.repository.default_branch }}",
    "fetch-depth: 0",
    "persist-credentials: false",
)
# The guard itself: re-fetch under the lock, move onto the branch head, print
# both revisions, and fail closed when the triggering commit is no longer part
# of the branch.
FRESH_HEAD_CONTROLS = (
    "DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
    "TRIGGER_SHA: ${{ github.sha }}",
    "git fetch --no-tags --force origin",
    'fresh_head=$(git rev-parse "refs/remotes/origin/${DEFAULT_BRANCH}")',
    'git checkout --force -B "$DEFAULT_BRANCH" "refs/remotes/origin/${DEFAULT_BRANCH}"',
    'echo "Triggering commit: $TRIGGER_SHA"',
    'echo "Protected ${DEFAULT_BRANCH} HEAD: $fresh_head"',
    'git cat-file -e "${TRIGGER_SHA}^{commit}"',
    'git merge-base --is-ancestor "$TRIGGER_SHA" "$fresh_head"',
)
# The guard must decide supersession through the shared classifier rather than
# an ad-hoc diff, so the paths that refuse a queued apply stay exactly the paths
# that schedule a replacement one.
#
# Every reconciling job in every `FRESH_HEAD_WORKFLOWS` entry carries it, not
# only apply's. Rotation waits on the same `ferrum-apply-<env>` lock and then
# builds and runs the refreshed head with the same credentials; ancestry alone
# let a later merge spend the dispatched run's environment approval. Strict
# `fresh_head == TRIGGER_SHA` is not the rule either: apply's own ledger commit
# moves the branch while a rotation waits, and the classifier already treats
# that output as inert.
#
# Spelled as a family of families, because a half-present implementation is the
# dangerous case: the classifier invoked without its branch argument silently
# changes what the guard refuses and what its message tells the operator to do.
# The literal-pathspec family this replaces was the bug — it rejected every
# difference, including a merge that schedules no apply of its own, so a queued
# deployment could be cancelled with nothing left to reconcile it.
#
# The classifier is extracted from the triggering commit rather than run from
# the refreshed checkout, so a newer head cannot replace the program deciding
# whether it may ride the older authorization. The checkout-executed form is
# retired: it let the refreshed head approve its own helper changes.
#
# Each family is matched as one uninterrupted run of script lines, not as
# lines found anywhere in the step, so nothing can be spliced between the
# extraction and the interpreter.
#
# The classifier is piped into the interpreter, leaving no destination to
# redirect. The retired temp-file family went through a mutable path, and a
# line such as `trusted_classifier=/dev/null` slipped between the `mktemp` and
# the extraction discarded the trusted copy and ran an empty program that
# approved every revision (#357). `-I` keeps the working directory — the
# refreshed checkout being judged — off the classifier's import path; a plain
# `python3 -` would import a head-supplied `argparse.py` first.
TRIGGER_CLASSIFIER_STDIN = (
    'git show "${TRIGGER_SHA}:.github/scripts/deployment_scope.py" | \\',
    "python3 -I - classify \\",
    '"$TRIGGER_SHA" "$fresh_head" --branch "$DEFAULT_BRANCH"',
)
APPLY_REVISION_BINDINGS = (TRIGGER_CLASSIFIER_STDIN,)
# A piped classifier is only a binding under `pipefail`: without it a failed
# extraction feeds `python3 -` an empty program, which exits 0 and approves the
# revision. So the guard must turn it on first and never touch shell options
# again.
PIPED_BINDING_PRELUDE = "        run: |\n          set -euo pipefail\n"
SHELL_OPTION_COMMAND = re.compile(r"\b(?:set|shopt|eval)\b")
DEPLOYMENT_SCOPE_SCRIPT = Path(".github/scripts/deployment_scope.py")
DEPLOYMENT_INPUT_TUPLE = re.compile(
    r"^DEPLOYMENT_INPUT_PATHS:[^=]*=\s*\((?P<body>.*?)\)\s*$",
    re.MULTILINE | re.DOTALL,
)
GENERATED_PATH_TUPLE = re.compile(
    r"^GENERATED_PATHS:[^=]*=\s*\((?P<body>.*?)\)\s*$",
    re.MULTILINE | re.DOTALL,
)
QUOTED = re.compile(r"""["']([^"']+)["']""")
PUSH_PATHS_BLOCK = re.compile(
    r"^  push:\s*$\n(?:^    (?!paths:).*\n)*^    paths:\s*$\n"
    r"(?P<body>(?:^      - .*\n)*)",
    re.MULTILINE,
)
# The job-level markers that prove the environment lock is already held, and
# every step that must not run before the freshness guard.
#
# `lock` is expressed as patterns rather than one literal binding: what matters
# is that the job binds *an* Environment and serializes on the shared
# `ferrum-apply-<env>` group, not which expression names the environment. A
# workflow with two privileged jobs legitimately spells them differently.
ENVIRONMENT_BINDING = re.compile(r"^    environment: \$\{\{ .+ \}\}$", re.MULTILINE)
APPLY_CONCURRENCY_GROUP = re.compile(
    r"^      group: ferrum-apply-\$\{\{ .+ \}\}$", re.MULTILINE
)
FRESH_HEAD_WORKFLOWS = {
    "apply-on-merge.yml": {
        "gateway": (
            "bash .github/scripts/install-ferrum-edge.sh",
            "run: cargo install --path . --locked",
            "- name: Load credential bundles",
            "run: gitforgeops apply --auto-approve",
        ),
    },
    "rotate.yml": {
        "gateway": (
            "run: cargo install --path . --locked",
            "- name: Load credential bundles",
            "gitforgeops rotate \\",
        ),
    },
}


def action_files(root: Path) -> list[Path]:
    workflows = root / ".github" / "workflows"
    return sorted(
        {
            *workflows.glob("*.yml"),
            *workflows.glob("*.yaml"),
            *(root / ".github" / "actions").glob("**/action.yml"),
            *(root / ".github" / "actions").glob("**/action.yaml"),
        }
    )


WORKFLOW_SUFFIXES = (".yml", ".yaml")


def workflow_extension_violations(root: Path) -> list[str]:
    """Every file in `.github/workflows/` must end in exactly `.yml` or `.yaml`.

    The rules judge what `action_files` globs, and the glob is case-sensitive
    on the Linux runner, so a workflow spelled `x.YML` or `x.Yaml` would skip
    every rule here. Any other name in that directory is refused as well
    rather than guessed at: nothing but reviewed workflows belongs there.
    Subdirectories are not workflows and are left alone.
    """
    workflows = root / ".github" / "workflows"
    if workflows.is_symlink() or not workflows.is_dir():
        return []
    return [
        f"{path.relative_to(root).as_posix()}: a workflow file must end in exactly "
        "`.yml` or `.yaml`; any other spelling would skip every supply-chain rule"
        for path in sorted(workflows.iterdir())
        if (path.is_symlink() or not path.is_dir())
        and not path.name.endswith(WORKFLOW_SUFFIXES)
    ]


def mentions_secret(text: str, reference: str) -> bool:
    """Case-insensitive substring test for a `secrets.<NAME>` reference.

    A substring, not a whole word, so `secrets.FERRUM_CREDS_BUNDLE` still
    matches every `_N` shard.
    """
    return reference.lower() in text.lower()


def secret_name_case_violations(workflow: str, text: str) -> list[str]:
    """Every `secrets.<NAME>` reference must use the canonical upper-case name.

    GitHub would resolve a lower- or mixed-case spelling to the same secret, so
    the spelling is not a different secret; it is a way to read past a
    case-sensitive search. The policy's own matches are case-insensitive too.
    """
    violations: list[str] = []
    seen: set[str] = set()
    for match in SECRET_REFERENCE.finditer(text):
        reference = match.group(0)
        if CANONICAL_SECRET_REFERENCE.fullmatch(reference) or reference in seen:
            continue
        seen.add(reference)
        violations.append(
            f"{workflow}: secret references must be spelled `secrets.<UPPER_CASE_NAME>`; "
            f"found {reference!r}"
        )
    return violations


_SECRETS_INHERIT_RE = re.compile(r"^\s*secrets\s*:\s*inherit\s*$", re.MULTILINE)


def _expression_bodies(text: str) -> list[str]:
    """Every `${{ ... }}` body, quote-aware, plus the tail after an unclosed opener."""
    bodies = [match.group(1) for match in WORKFLOW_EXPRESSION.finditer(text)]
    remainder = WORKFLOW_EXPRESSION.sub("", text)
    opener = remainder.find("${{")
    if opener >= 0:
        bodies.append(remainder[opener + 3 :])
    return bodies


def whole_secrets_context_violations(workflow: str, text: str) -> list[str]:
    """Every `secrets` reference must name exactly one secret.

    `${{ toJSON(secrets) }}`, `${{ fromJSON(toJSON(secrets)) }}` and a bare
    `${{ secrets }}` hand a step every secret the environment holds — the admin
    JWT signing key, the state-writer App private key and the registry token
    alongside the credential bundles — to read a handful of values. Since
    GitHub's 2026-07-28 change, a public-repository run that reads the whole
    secrets context is also held for manual approval before it may start, so
    the privileged workflows silently stop reconciling.

    `secrets['NAME']` is rejected with them: it is one variable substitution
    away from an indexed walk over the whole context, and no workflow here
    needs a dynamic secret name.

    Expressions are delimited by the quote-aware `WORKFLOW_EXPRESSION`, as
    GitHub delimits them: a `}}` inside a single-quoted literal
    (`${{ contains('}}', '}') && secrets[...] }}`) does not end the
    expression. An opener that never closes is scanned to the end of the text,
    so an unterminated expression cannot hide a reference either.
    """
    violations: list[str] = []
    seen: set[str] = set()
    for body in _expression_bodies(text):
        if not WHOLE_SECRETS.search(NAMED_SECRET.sub("", body)):
            continue
        leak = " ".join(("${{" + body + "}}").split())
        if leak in seen:
            continue
        seen.add(leak)
        violations.append(
            f"{workflow}: only `secrets.<NAME>` may be referenced, not {leak!r}"
        )
    if _SECRETS_INHERIT_RE.search(text):
        violations.append(
            f"{workflow}: a called workflow must not inherit the whole secrets context"
        )
    return violations


def credential_shard_limit(root: Path) -> tuple[int | None, list[str]]:
    """Read the bundle-shard ceiling from Rust and from the loader, and pair them.

    The workflows bind each `FERRUM_CREDS_BUNDLE[_N]` secret by name because
    there is no safe way to enumerate the `secrets` context, so the shard count
    is a constant that lives in three places at once. Returns the agreed limit,
    or `None` when the sources disagree (the violations say which).
    """
    violations: list[str] = []
    limits: dict[str, int | None] = {}
    for label, relative, pattern in (
        ("src/secrets/bundle.rs", Path("src/secrets/bundle.rs"), RUST_SHARD_LIMIT),
        (
            ".github/scripts/credential_bundles.py",
            Path(".github/scripts/credential_bundles.py"),
            LOADER_SHARD_LIMIT,
        ),
    ):
        path = root / relative
        match = (
            pattern.search(path.read_text(encoding="utf-8")) if path.is_file() else None
        )
        limits[label] = int(match.group(1)) if match else None
        if limits[label] is None:
            violations.append(f"{label}: MAX_BUNDLE_SHARDS must be declared here")
    rust_limit = limits["src/secrets/bundle.rs"]
    loader_limit = limits[".github/scripts/credential_bundles.py"]
    if rust_limit is not None and loader_limit is not None and rust_limit != loader_limit:
        violations.append(
            f"MAX_BUNDLE_SHARDS disagrees: src/secrets/bundle.rs says {rust_limit}, "
            f".github/scripts/credential_bundles.py says {loader_limit}"
        )
        return None, violations
    if rust_limit is not None and rust_limit < 1:
        violations.append("MAX_BUNDLE_SHARDS must allow at least one bundle shard")
        return None, violations
    return (rust_limit if rust_limit == loader_limit else None), violations


_IMPORT_SHARD_CEILING_RE = re.compile(
    r'if\s+shard\s*>=\s*MAX_BUNDLE_SHARDS\s*\{\s*'
    r'return\s+Err\(shard_ceiling_error\(slot,\s*"import"\)\);\s*\}'
)


def import_shard_ceiling_violations(root: Path) -> list[str]:
    """Keep import packing on the same named-shard ceiling as allocation."""
    path = root / "src/import/mod.rs"
    source = path.read_text(encoding="utf-8") if path.is_file() else ""
    start = source.find("fn render_migration_bundles(")
    end = source.find("\nfn ", start + 1) if start >= 0 else -1
    packing = source[start:end if end >= 0 else None] if start >= 0 else ""
    if not _IMPORT_SHARD_CEILING_RE.search(packing):
        return [
            "src/import/mod.rs: migration packing must refuse shard >= "
            "MAX_BUNDLE_SHARDS with the shared shard_ceiling_error"
        ]
    return []


def named_step(text: str, step_name: str) -> str | None:
    marker = f"      - name: {step_name}\n"
    start = text.find(marker)
    if start < 0:
        return None
    end = text.find("\n      - name: ", start + len(marker))
    return text[start:] if end < 0 else text[start:end]


def credential_bundle_binding_violations(
    workflow: str, text: str, limit: int | None
) -> list[str]:
    """The bundle loader must receive exactly the shards the ceiling allows.

    A missing binding is a shard the loader never sees, so the binary reads the
    slots it holds as unallocated and mints duplicates. A binding past the
    ceiling is a shard the allocator refuses to create, so it can only be dead
    configuration that suggests capacity the Rust side will not use.
    """
    step = named_step(text, BUNDLE_LOADER_STEP)
    if step is None:
        return [f"{workflow}: a {BUNDLE_LOADER_STEP!r} step is required"]
    if limit is None:
        return []
    expected = [BUNDLE_SECRET_PREFIX] + [
        f"{BUNDLE_SECRET_PREFIX}_{shard}" for shard in range(1, limit)
    ]
    bound = dict(BUNDLE_BINDING.findall(step))
    violations: list[str] = []
    missing = [name for name in expected if bound.get(name) != name]
    if missing:
        violations.append(
            f"{workflow}: {BUNDLE_LOADER_STEP!r} must bind every bundle shard secret to an "
            f"env var of the same name; missing or mismatched: {', '.join(missing)}"
        )
    extra = sorted(set(bound) - set(expected))
    if extra:
        violations.append(
            f"{workflow}: {BUNDLE_LOADER_STEP!r} binds shards beyond MAX_BUNDLE_SHARDS "
            f"({limit}): {', '.join(extra)}"
        )
    return violations


def admin_jwt_binding_violations(workflow: str, text: str) -> list[str]:
    """A step that mints an admin JWT must receive every documented claim setting.

    GitHub Environment Secrets are not process environment variables. The README
    documents `FERRUM_ADMIN_JWT_ISSUER`, `_ROLE`, `_AUDIENCE` and `_TTL_SECS` as
    per-environment secrets, but binding only `FERRUM_ADMIN_JWT_SECRET` meant the
    workflows always minted the default issuer and role, no audience, and a
    3600s TTL. A gateway configured with a custom issuer or audience, or a
    `FERRUM_ADMIN_JWT_MAX_TTL` under an hour, answered 401 to every call — while
    a local run with the same values exported succeeded.

    Blank stays "unset": the Rust env parser treats empty and whitespace-only
    values as absent, so binding all four is safe on an environment that
    configures none of them.
    """
    violations: list[str] = []
    for step in STEP_SPLIT.split(text):
        name_match = STEP_NAME.search(step)
        name = name_match.group(1) if name_match else "<unnamed step>"
        for binding, secret, settings in (
            (ADMIN_JWT_SECRET_BINDING, "FERRUM_ADMIN_JWT_SECRET", ADMIN_JWT_OPTIONAL_SETTINGS),
            (VIEWER_JWT_SECRET_BINDING, VIEWER_JWT_SECRET, VIEWER_JWT_OPTIONAL_SETTINGS),
        ):
            if not mentions_secret(step, binding):
                continue
            missing = [
                setting
                for setting in settings
                if f"{setting}: ${{{{ secrets.{setting} }}}}" not in step
            ]
            if missing:
                violations.append(
                    f"{workflow}: step {name!r} binds {secret} but not "
                    f"{', '.join(missing)}; a documented per-environment secret that "
                    "never reaches the process is a 401 the operator cannot explain"
                )
    return violations


def admin_api_jwt_bindings(workflow: str) -> tuple[str, ...]:
    """The signing-key bindings that satisfy one admin-API workflow.

    Monitoring must authenticate with the viewer key; every other admin-API
    workflow needs the admin key.
    """
    if workflow == MONITORING_WORKFLOW:
        return MONITORING_JWT_SECRET_BINDINGS
    return (ADMIN_JWT_SECRET_BINDING,)


def viewer_jwt_scope_violations(workflow: str, text: str) -> list[str]:
    """Only scheduled monitoring may hold the viewer-capped signing key.

    `workflow` is the path relative to the repository root, so a composite
    action or a second file named like the monitoring workflow is refused too.
    """
    if workflow in VIEWER_JWT_WORKFLOW_PATHS or not VIEWER_JWT_SECRET_REFERENCE.search(text):
        return []
    return [
        f"{workflow}: only {MONITORING_WORKFLOW} may bind {VIEWER_JWT_SECRET}; "
        "plan, review and apply read GET /backup and cannot use it, and a job "
        "that does not compare must not hold a second gateway key"
    ]


def allocation_revision_binding_violations(workflow: str, text: str) -> list[str]:
    """Every apply step must bind the allocation revision to the triggering merge.

    A recorded allocation newer than the last clean apply is exempt from the
    revived-slot refusal only for the apply that recorded it, identified by
    `GITFORGEOPS_ALLOCATION_REVISION`. Unbound, the binary falls back to the
    checked-out commit — the refreshed head, which a failed attempt's state
    commit moves — and a re-run refuses the slots its first attempt allocated.
    """
    violations: list[str] = []
    for step in STEP_SPLIT.split(text):
        if APPLY_COMMAND not in step or ALLOCATION_REVISION_BINDING in step:
            continue
        name_match = STEP_NAME.search(step)
        name = name_match.group(1) if name_match else "<unnamed step>"
        violations.append(
            f"{workflow}: step {name!r} must bind {ALLOCATION_REVISION_BINDING!r}; "
            "the applied head moves between attempts, so a retry could not "
            "recognize the credential slots its failed attempt allocated"
        )
    return violations


def stale_deployment_guard_violations(
    workflow: str, text: str, contract: dict
) -> list[str]:
    """A privileged reconcile must read the branch head it actually holds the lock for.

    The concurrency group serializes applies per environment, but
    `actions/checkout` selects the commit that TRIGGERED the run. A merge queued
    behind a running apply therefore reconciles from a `.state/<env>.json` that
    predates the ledger the earlier run publishes — shared mode reads the rows it
    never saw as "never managed" and quietly stops reconciling them — and a
    re-run of an old workflow replays an old desired snapshot over newer
    configuration.

    So an environment-bound job must, after the lock is held and before it
    builds a binary or touches the gateway: check out the protected branch with
    enough history to test ancestry, re-fetch it, move onto its current head,
    print both revisions, and fail closed unless the triggering commit is still
    an ancestor of that head.

    Evaluated **per job**. Measured across a whole file the rule only reads
    correctly while a workflow has exactly one privileged job: `named_step`
    would check the first guard and leave a second job's unchecked, and the
    ordering comparisons would relate steps that never run in the same runner.
    A staged promotion needs a second such job, and it needs its own guard.
    """
    violations: list[str] = []
    # A *reconciling* job is one that holds the lock: it binds a GitHub
    # Environment and serializes on the shared `ferrum-apply-<env>` group.
    # Defining the set that way rather than "jobs that already have a guard"
    # is what makes a missing guard visible — a job identified by the guard it
    # carries cannot be reported for not carrying one.
    reconciling = [
        (name, body)
        for name, body in workflow_jobs(text)
        if ENVIRONMENT_BINDING.search(body) and APPLY_CONCURRENCY_GROUP.search(body)
    ]
    if not reconciling:
        return [
            f"{workflow}: no environment-bound, ferrum-apply-serialized job exists, "
            "so nothing reconciles under the lock the freshness guard depends on"
        ]

    for job, body in reconciling:
        label = f"{workflow}: job {job!r}"
        marker = f"      - name: {FRESH_HEAD_STEP}\n"
        if marker not in body:
            violations.append(
                f"{label}: a {FRESH_HEAD_STEP!r} step must refresh the protected "
                "branch and reject a stale deployment before any gateway step"
            )
            continue
        guard_index = body.index(marker)

        # The privileged checkout is whichever `actions/checkout` precedes the
        # guard in this job. Naming it by step title would force every job to
        # reuse one label; what matters is the three properties.
        checkout = _checkout_before(body, guard_index)
        if checkout is None:
            violations.append(
                f"{label}: a checkout of the protected branch must precede "
                f"{FRESH_HEAD_STEP!r}"
            )
        else:
            for required in FRESH_HEAD_CHECKOUT:
                if required not in checkout:
                    violations.append(
                        f"{label}: the checkout before {FRESH_HEAD_STEP!r} must name "
                        "the protected branch with enough history to test ancestry; "
                        f"missing {required!r}"
                    )

        guard = named_step(body, FRESH_HEAD_STEP) or ""
        for required in FRESH_HEAD_CONTROLS:
            if required not in guard:
                violations.append(f"{label}: {FRESH_HEAD_STEP!r} is missing {required!r}")

        # Unconditional: a job that holds the lock and refreshes onto a newer
        # head must prove that head is the revision its approval covers. Gating
        # this on one workflow name is what left rotation binding by ancestry
        # alone.
        violations.extend(_revision_binding_violations(label, guard))

        for marker in contract["gateway"]:
            # Present AND after the guard. "After" alone would let the step be
            # deleted outright, and a reconciling job that never loads the
            # credential bundle or never builds the binary is not a safer job
            # — it is a differently broken one.
            #
            # `rfind` within the job: an enumerator job builds the binary too,
            # and it is this job's copy that has to come from the refreshed head.
            marker_index = body.rfind(marker)
            if not 0 <= guard_index < marker_index:
                violations.append(
                    f"{label}: {marker!r} must be present and must not run before "
                    "the freshness guard; the binary, the desired state and the "
                    "ledger all come from the refreshed protected head"
                )
    return violations


def _revision_binding_violations(label: str, guard: str) -> list[str]:
    """The guard must run one recognized classifier binding, uninterrupted."""
    lines = [line.strip() for line in guard.splitlines()]
    satisfied = [
        family for family in APPLY_REVISION_BINDINGS if _contains_run(lines, family)
    ]
    if not satisfied:
        # Report the closest family so the message names something
        # actionable rather than every alternative at once.
        closest = max(
            APPLY_REVISION_BINDINGS,
            key=lambda family: sum(1 for item in family if item in lines),
        )
        missing = [item for item in closest if item not in lines]
        detail = (
            f"closest is missing {', '.join(repr(item) for item in missing)}"
            if missing
            else "closest has every line, but not as one uninterrupted sequence"
        )
        return [
            f"{label}: {FRESH_HEAD_STEP!r} must bind PR attribution and "
            "environment approval to unchanged executable and desired inputs; "
            f"no recognized implementation is complete ({detail})"
        ]

    prelude = guard.find(PIPED_BINDING_PRELUDE)
    if prelude < 0:
        return [
            f"{label}: {FRESH_HEAD_STEP!r} pipes the trusted classifier, so its "
            "script must open with 'set -euo pipefail'; otherwise a failed "
            "extraction runs an empty program that approves the revision"
        ]
    changed = [
        line.strip()
        for line in guard[prelude + len(PIPED_BINDING_PRELUDE):].splitlines()
        if not line.strip().startswith("#") and SHELL_OPTION_COMMAND.search(line)
    ]
    if changed:
        return [
            f"{label}: {FRESH_HEAD_STEP!r} pipes the trusted classifier, so it "
            "must not change shell options after 'set -euo pipefail'; found "
            f"{changed[0]!r}"
        ]
    return []


def _contains_run(lines: list[str], family: tuple[str, ...]) -> bool:
    """Whether `family` appears as consecutive lines of `lines`."""
    width = len(family)
    return any(
        tuple(lines[index:index + width]) == family
        for index in range(len(lines) - width + 1)
    )


_STEP_START_OR_CHECKOUT_RE = re.compile(
    r"^      - (?:name:.*|uses: actions/checkout@)",
    re.MULTILINE,
)


def _checkout_before(body: str, guard_index: int) -> str | None:
    """The last `actions/checkout` step in this job before the guard."""
    matches = [
        match
        for match in _STEP_START_OR_CHECKOUT_RE.finditer(body)
        if match.start() < guard_index
    ]
    for match in reversed(matches):
        end = body.find("\n      - ", match.end())
        step = body[match.start():] if end < 0 else body[match.start():end]
        if "uses: actions/checkout@" in step:
            return step
    return None


def deployment_scope_violations(root: Path, apply_workflow: str) -> list[str]:
    """Scheduling and supersession must be the same set of paths.

    `apply-on-merge.yml` only runs for pushes that touch its `paths:` filter,
    and its freshness guard refuses to reconcile a refreshed head that changed a
    deployment input since the triggering merge. When those two sets differ in
    the wrong direction a merge can cancel an authorized apply without
    scheduling anything to replace it — a README-only push used to strand a
    queued configuration change permanently, with the guard telling the operator
    to wait for an apply run that would never exist.

    Equality removes the failure by construction: a path that supersedes always
    schedules a replacement, and a path that schedules nothing can never
    supersede. `.state/**` and `assembled/**` must be in neither — as deployment
    inputs they would reject every queued run, and as triggers the ledger commit
    each apply pushes would re-trigger the workflow that wrote it.
    """
    violations: list[str] = []
    script = root / DEPLOYMENT_SCOPE_SCRIPT
    if not script.is_file():
        return [
            f"{DEPLOYMENT_SCOPE_SCRIPT}: the shared deployment-scope classifier "
            "must exist; apply scheduling and supersession are defined by it"
        ]
    source = script.read_text(encoding="utf-8")
    declared = DEPLOYMENT_INPUT_TUPLE.search(source)
    if declared is None:
        return [
            f"{DEPLOYMENT_SCOPE_SCRIPT}: DEPLOYMENT_INPUT_PATHS must be declared here"
        ]
    scope_paths = QUOTED.findall(declared.group("body"))
    generated = GENERATED_PATH_TUPLE.search(source)
    generated_paths = QUOTED.findall(generated.group("body")) if generated else []
    if not generated_paths:
        violations.append(
            f"{DEPLOYMENT_SCOPE_SCRIPT}: GENERATED_PATHS must name the ledger and "
            "assembled output this workflow writes back to the protected branch"
        )
    for produced in generated_paths:
        if produced in scope_paths:
            violations.append(
                f"{DEPLOYMENT_SCOPE_SCRIPT}: {produced!r} is written by the apply "
                "itself and must not be a deployment input"
            )

    trigger = PUSH_PATHS_BLOCK.search(apply_workflow)
    if trigger is None:
        return violations + [
            "apply-on-merge.yml: a push trigger with an explicit paths filter is "
            "required; an unfiltered trigger re-runs on its own ledger commit"
        ]
    trigger_paths = [
        line.strip().lstrip("- ").strip().strip("'\"")
        for line in trigger.group("body").splitlines()
        if line.strip()
    ]
    for produced in generated_paths:
        if produced in trigger_paths:
            violations.append(
                f"apply-on-merge.yml: {produced!r} must not trigger the workflow "
                "that writes it; the ledger commit would re-trigger the apply"
            )
    missing = sorted(set(scope_paths) - set(trigger_paths))
    extra = sorted(set(trigger_paths) - set(scope_paths))
    if missing:
        violations.append(
            "apply-on-merge.yml: every deployment input must schedule its own "
            "apply or it supersedes a queued run with no replacement; the push "
            f"trigger is missing {', '.join(repr(item) for item in missing)}"
        )
    if extra:
        violations.append(
            "apply-on-merge.yml: the push trigger schedules applies for "
            f"{', '.join(repr(item) for item in extra)}, which "
            f"{DEPLOYMENT_SCOPE_SCRIPT} does not treat as a deployment input; "
            "add them to DEPLOYMENT_INPUT_PATHS or drop them from the trigger"
        )
    return violations


# The privileged workflows whose cargo caches must never be fed by other
# workflows (#547). Every other workflow (the ones that build pull-request
# code, and any added later) is compared against them, so a new or
# unclassified workflow fails closed instead of escaping the rule.
PRIVILEGED_CACHE_WORKFLOWS = (*PRIVILEGED_WORKFLOWS, "trusted-pr-review.yml")
_CACHE_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.S)
# The only expression a cache key prefix may contain. Anything else (a ref,
# an input, a step output) can evaluate to any text, so two prefixes that use
# it cannot be shown to be disjoint.
_COMPARABLE_CACHE_EXPRESSIONS = frozenset({"runner.os"})


def cache_key_family(raw: str) -> tuple[str, str | None]:
    """Normalize one cache key or restore prefix to its comparable family.

    Whitespace inside `${{ }}` is removed and the whole key is case-folded,
    so `${{runner.os}}` and `${{ RUNNER.OS }}` compare equal. The family is
    the text before the first `hashFiles(` expression. Returns the family and
    a problem when the family holds an expression other than `runner.os` or an
    unterminated `${{`, since such a prefix cannot be compared statically.
    """
    # actions/cache trims its inputs with JavaScript `trim()`, which also drops
    # U+FEFF and other Unicode spaces Python's `strip()` keeps. Refuse anything
    # outside printable ASCII rather than model each trimming rule.
    if any(not (" " <= character <= "~") for character in raw.strip(" \t\r\n")):
        return "", (
            f"cache key prefix {raw.strip()!r} has a non-ASCII or control character "
            "the policy cannot compare"
        )
    normalized = _CACHE_EXPRESSION.sub(
        lambda match: "${{" + "".join(match.group(1).split()).casefold() + "}}",
        raw.strip(),
    ).casefold()
    family = normalized.split("${{hashfiles(", 1)[0]
    expressions = _CACHE_EXPRESSION.findall(family)
    for expression in expressions:
        if expression not in _COMPARABLE_CACHE_EXPRESSIONS:
            return family, (
                f"cache key prefix {raw.strip()!r} uses an expression ({expression}) "
                "the policy cannot compare"
            )
    literal = _CACHE_EXPRESSION.sub("", family)
    if "${{" in literal:
        return family, f"cache key prefix {raw.strip()!r} has an unterminated expression"
    # actions/cache rewrites restore keys that start with `!` (dropping the
    # whitespace after it), and a literal space is never needed in a key.
    # Refuse both rather than model the rewrite.
    if family.startswith("!") or any(character.isspace() for character in literal):
        return family, (
            f"cache key prefix {raw.strip()!r} starts with `!` or holds whitespace, "
            "which actions/cache rewrites"
        )
    return family, None


def cache_key_families(document: dict) -> list[tuple[str, str, str | None]]:
    """`(raw, family, problem)` for every `key` and `restore-keys` entry.

    Reads the parsed workflow, so comments, block indicators (`|`, `|+`,
    `>-`) and quoting are decoded as GitHub decodes them, and each line of a
    `restore-keys` value is one prefix. Every mapping key named `key` counts;
    over-reading can only add violations.
    """
    entries: list[tuple[str, str, str | None]] = []
    # A computed `with:` (one `${{ }}` expression) hides the key from this
    # reading, so a cache step must spell its inputs as a mapping with a key.
    for steps in _values_for_key(document, "steps"):
        for step in steps if isinstance(steps, list) else []:
            uses = step.get("uses") if isinstance(step, dict) else None
            if not isinstance(uses, str) or not uses.casefold().startswith("actions/cache"):
                continue
            inputs = step.get("with")
            if not isinstance(inputs, dict) or not any(
                str(name).casefold() == "key" for name in inputs
            ):
                entries.append(
                    (uses, "", "a cache step must spell `with:` as a mapping with a `key`")
                )
    for field in ("key", "restore-keys"):
        for value in _values_for_key(document, field):
            items = value if isinstance(value, list) else [value]
            for item in items:
                if not isinstance(item, str):
                    entries.append((repr(item), "", "cache key is not a string"))
                    continue
                lines = item.splitlines() if field == "restore-keys" else [item]
                for line in lines:
                    if line.strip():
                        entries.append((line.strip(), *cache_key_family(line)))
    return entries


# `runner.os` evaluates to one of these (case-folded). A family is compared in
# every concrete form, so `Linux-cargo-` and `${{ runner.os }}-cargo-` collide.
RUNNER_OS_VALUES = ("linux", "windows", "macos")


def expand_runner_os(family: str) -> list[str]:
    """Every concrete text a normalized family can take on a hosted runner."""
    if "${{runner.os}}" not in family:
        return [family]
    return [family.replace("${{runner.os}}", value) for value in RUNNER_OS_VALUES]


# Events a privileged cache workflow may run on. None of them executes
# pull-request bytes by default, which is what lets the workflow's cache keys
# count as privileged rather than be compared like any other workflow's.
PRIVILEGED_CACHE_TRIGGERS = frozenset({"push", "schedule", "workflow_dispatch", "workflow_run"})


def privileged_trigger_violations(name: str, document: dict) -> list[str]:
    """A privileged cache workflow must not run on a pull-request event."""
    candidates = [value for key, value in document.items() if str(key).casefold() == "on"]
    if len(candidates) != 1:
        return [f"{name}: a privileged cache workflow must declare exactly one `on:`"]
    on = candidates[0]
    if isinstance(on, str):
        events = [on]
    elif isinstance(on, list):
        events = on
    elif isinstance(on, dict):
        events = list(on)
    else:
        return [f"{name}: a privileged cache workflow has an unreadable `on:`"]
    violations = [
        f"{name}: trigger {event!r} is not reviewed for a privileged cache workflow; "
        f"only {', '.join(sorted(PRIVILEGED_CACHE_TRIGGERS))} keep its cache keys trusted"
        for event in events
        if not isinstance(event, str) or event.casefold() not in PRIVILEGED_CACHE_TRIGGERS
    ]
    # A checkout without `ref` builds the triggering revision, so a push
    # trigger must be limited to the protected branch: no other branch, no
    # tags, no ignore lists. The scalar and list forms run on every branch.
    if not isinstance(on, dict) and any(
        isinstance(event, str) and event.casefold() == "push" for event in events
    ):
        violations.append(
            f"{name}: a privileged cache workflow's push trigger must be "
            "limited to `branches: [main]` with no tag or ignore filters"
        )
    if isinstance(on, dict):
        for event, config in on.items():
            if not isinstance(event, str) or event.casefold() != "push":
                continue
            filters = (
                {str(key).casefold(): value for key, value in config.items()}
                if isinstance(config, dict)
                else {}
            )
            branches = filters.get("branches")
            extra = sorted(set(filters) - {"branches", "paths", "paths-ignore"})
            if branches not in (["main"], "main") or extra:
                violations.append(
                    f"{name}: a privileged cache workflow's push trigger must be "
                    "limited to `branches: [main]` with no tag or ignore filters"
                )
    return violations


def privileged_cache_job_violations(root: Path, name: str, document: dict) -> list[str]:
    """A privileged job that saves a cache must build only protected code.

    The privileged exemption covers a cache only when every checkout in the
    same job (including checkouts inside local actions it calls) takes the
    triggering protected revision (no `ref`) or the default branch, from this
    repository. A job that checks out a pull request's head, or any computed
    ref, could build PR code into a cache privileged jobs restore.
    """
    violations: list[str] = []
    jobs = document.get("jobs")
    if not isinstance(jobs, dict):
        return violations
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        reached = _cache_key_documents(root, f"{name} job {job_name}", job, set(), violations)
        if not any(cache_key_families(part) for _, part in reached):
            continue
        for label, part in reached:
            for step in _values_for_key(part, "steps"):
                if not isinstance(step, list):
                    continue
                for item in step:
                    uses = item.get("uses") if isinstance(item, dict) else None
                    if not isinstance(uses, str) or not uses.casefold().startswith("actions/checkout@"):
                        continue
                    if "with" in item and not isinstance(item["with"], dict):
                        violations.append(
                            f"{label}: a checkout in a privileged cache job must spell "
                            "`with:` as a mapping"
                        )
                        continue
                    raw_inputs = item.get("with") or {}
                    # Actions matches input names case-insensitively.
                    inputs: dict[str, object] = {}
                    for input_name, value in raw_inputs.items():
                        folded = str(input_name).casefold()
                        if folded in inputs:
                            violations.append(
                                f"{label}: checkout input {input_name!r} is spelled twice"
                            )
                        inputs[folded] = value
                    ref, repository = inputs.get("ref"), inputs.get("repository")
                    if (ref is not None and ref not in JUDGED_CHECKOUT_REFS) or (
                        repository is not None and repository not in JUDGED_CHECKOUT_REPOSITORIES
                    ):
                        violations.append(
                            f"{label}: a privileged job that saves a cache may check out only "
                            f"the protected revision; checkout ref {ref!r} repository "
                            f"{repository!r} is not reviewed"
                        )
    return violations


def _cache_key_documents(
    root: Path, label: str, document: dict, seen: set[str], violations: list[str]
) -> list[tuple[str, dict]]:
    """`document` plus every local action or reusable workflow it reaches.

    A cache step moved into `./.github/actions/<name>` or a local reusable
    workflow still runs with the caller's trust, so its keys count as the
    caller's. A `./` reference that cannot be read is refused.
    """
    documents = [(label, document)]
    for reference in _values_for_key(document, "uses"):
        if not isinstance(reference, str) or not reference.startswith("./"):
            continue
        if reference in seen:
            continue
        seen.add(reference)
        if reference.startswith("./.github/workflows/"):
            relative = reference[2:].split("@", 1)[0]
            text, refusal = _read_contained_reference(root, tuple(relative.split("/")))
            if text is None:
                violations.append(f"{label}: cache keys in {reference} cannot be read: {refusal}")
                continue
            try:
                nested = parse_workflow(text)
            except WorkflowSyntaxError as error:
                violations.append(f"{label}: cache keys in {reference} cannot be read: {error}")
                continue
        else:
            relative, nested, refusal = resolve_local_action(root, reference)
            if nested is None:
                violations.append(f"{label}: cache keys in {reference} cannot be read: {refusal}")
                continue
        documents.extend(
            _cache_key_documents(root, f"{label} via {relative}", nested, seen, violations)
        )
    return documents


def cache_trust_split_violations(root: Path) -> list[str]:
    """A PR-code cache key must not share a key family with a privileged cache.

    `actions/cache` restores an exact key, then the newest entry whose key has
    the primary key as a prefix, then each `restore-keys` prefix. If a
    pull-request job saved `target/` (compiled build scripts and proc macros)
    under a key a privileged job can restore, PR-built code would run with the
    privileged job's credentials whenever branch cache scoping failed. So no
    family in any other workflow may be a prefix of a privileged family or the
    reverse, in
    any concrete `runner.os` form, including keys in local actions and
    reusable workflows either side reaches. Every family must be statically
    comparable.
    """
    workflows = root / ".github" / "workflows"
    violations: list[str] = []

    def families(name: str) -> list[tuple[str, str, str]]:
        try:
            document = parse_workflow((workflows / name).read_text(encoding="utf-8"))
        except WorkflowSyntaxError as error:
            violations.append(f"{name}: cache keys cannot be read: {error}")
            return []
        if name in PRIVILEGED_CACHE_WORKFLOWS:
            violations.extend(privileged_trigger_violations(name, document))
            violations.extend(privileged_cache_job_violations(root, name, document))
        found = []
        for label, reached in _cache_key_documents(root, name, document, set(), violations):
            for raw, family, problem in cache_key_families(reached):
                if problem:
                    violations.append(f"{label}: {problem}")
                    continue
                for concrete in expand_runner_os(family):
                    found.append((label, raw, concrete))
        return found

    privileged = [found for name in PRIVILEGED_CACHE_WORKFLOWS for found in families(name)]
    reported: set[tuple[str, str, str, str]] = set()
    others = sorted(
        path.name
        for path in workflows.iterdir()
        if path.suffix in {".yml", ".yaml"} and path.name not in PRIVILEGED_CACHE_WORKFLOWS
    )
    for pr_name in others:
        for pr_label, pr_raw, pr_family in families(pr_name):
            for priv_label, priv_raw, priv_family in privileged:
                key = (pr_label, pr_raw, priv_label, priv_raw)
                if key in reported:
                    continue
                if pr_family.startswith(priv_family) or priv_family.startswith(pr_family):
                    reported.add(key)
                    violations.append(
                        f"{pr_label}: cache key family {pr_raw!r} overlaps "
                        f"{priv_label} family {priv_raw!r}; PR-built caches "
                        "must use a key family privileged jobs cannot restore"
                    )
    return violations


_GITFORGEOPS_COMMAND_RE = re.compile(r"gitforgeops [a-z-]+[^\n]*")
_MONITORING_WRITE_PERMISSION_RE = re.compile(
    r"^\s+(?:contents|packages|id-token|actions|pull-requests|deployments|"
    r"issues|statuses|checks|security-events):\s*write\s*$",
    re.MULTILINE,
)


def monitoring_workflow_violations(text: str) -> list[str]:
    """Unattended monitoring must be able to read a gateway and nothing else.

    A scheduled drift check bound to an approval-gated deployment environment
    never runs: GitHub withholds the environment's secrets until a reviewer
    approves the job, so a nightly run parks in "waiting for approval" and
    inspects nothing. Moving the check into its own environment with no
    required reviewer is what makes it unattended — and that is only
    acceptable while the job's reachable authority is a gateway *read*.

    So the fence is enforced here, statically, on top of the environment-level
    secret-name audit: no credential-broker token, no state-writer key, no
    administration-read token, no credential bundle, no write permission, and
    no `gitforgeops` subcommand other than `diff`.
    """
    violations: list[str] = []
    for secret in MONITORING_FORBIDDEN_SECRETS:
        if mentions_secret(text, f"secrets.{secret}"):
            violations.append(
                f"{MONITORING_WORKFLOW}: unattended monitoring may not reach "
                f"{secret!r}; it runs in an environment with no required "
                "reviewer, so its authority must stop at reading the gateway"
            )
    for command in _GITFORGEOPS_COMMAND_RE.findall(text):
        subcommand = command.split()[1]
        if subcommand in {"envs", "version"}:
            # Enumeration runs in the unprivileged job that binds no
            # environment at all.
            continue
        if not command.startswith(MONITORING_ALLOWED_COMMAND):
            violations.append(
                f"{MONITORING_WORKFLOW}: monitoring may only run "
                f"{MONITORING_ALLOWED_COMMAND!r}; found {command!r}"
            )
    if MONITORING_ALLOWED_COMMAND not in text:
        violations.append(
            f"{MONITORING_WORKFLOW}: the drift job must run "
            f"{MONITORING_ALLOWED_COMMAND!r}"
        )
    if _MONITORING_WRITE_PERMISSION_RE.search(text):
        violations.append(
            f"{MONITORING_WORKFLOW}: monitoring must hold no write permission"
        )
    # The outcome taxonomy is the other half of the ask: a check that failed,
    # was skipped, or never ran must not read as a gateway that matched.
    if ".github/scripts/drift_report.py" not in text:
        violations.append(
            f"{MONITORING_WORKFLOW}: outcomes must be classified by "
            "drift_report.py so a failed, skipped or never-started check "
            "cannot be reported as in sync"
        )
    return violations


# The candidate's own classifier, however the interpreter is spelled
# (`python3.12`, `-X utf8`, `--`): any whole path token ending in
# `.github/scripts/changed_files.py` whose directory prefix is not exactly a
# protected checkout. `"$GITHUB_WORKSPACE/..."`, `././...` and
# `foo/trusted/...` are all the candidate's. A text rule only (a path quoted
# mid-way is not seen); the pinned jobs are what bind execution.
_CLASSIFIER_PATH = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'=();|&<>`]))(?P<prefix>[^\s\"'=();|&<>`]*?)"
    r"\.github/scripts/changed_files\.py",
    re.MULTILINE,
)
TRUSTED_CLASSIFIER_PREFIXES = frozenset({"trusted-scope/", "trusted-guard/", "trusted/"})


def invokes_candidate_classifier(text: str) -> bool:
    """Whether `text` names a `changed_files.py` outside a protected checkout."""
    return any(
        match.group("prefix") not in TRUSTED_CLASSIFIER_PREFIXES
        for match in _CLASSIFIER_PATH.finditer(text)
    )


def trusted_classifier_violations(
    workflow: str, text: str, trusted_invocation: str, expected_count: int
) -> list[str]:
    violations: list[str] = []
    if text.count(trusted_invocation) != expected_count:
        violations.append(
            f"{workflow}: path scope must run exactly {expected_count} default-branch trusted classifier invocation(s)"
        )
    if "ref: ${{ github.event.repository.default_branch }}" not in text:
        violations.append(
            f"{workflow}: trusted classifier checkout must use the protected default branch"
        )
    if "ref: ${{ github.event.pull_request.base.sha }}" in text:
        violations.append(
            f"{workflow}: unprotected PR base SHA must not supply trusted classifier code"
        )
    if invokes_candidate_classifier(text):
        violations.append(
            f"{workflow}: path scope must not invoke the candidate-branch classifier"
        )
    if "trusted-scope/" in trusted_invocation:
        fail_safe = "result='{\"complete\":false,\"matches\":true}'"
        if text.count(fail_safe) != expected_count:
            violations.append(
                f"{workflow}: every trusted classifier invocation needs a bootstrap fail-safe"
            )
    return violations


_EDITED_TYPE_RE = re.compile(r"^    types: \[[^\n]*\bedited\b", re.MULTILINE)


def pull_request_trigger_violations(
    workflow: str, text: str, trigger: str = "pull_request"
) -> list[str]:
    violations: list[str] = []
    match = re.search(
        rf"^  {re.escape(trigger)}:\s*$\n(?P<body>(?:^    .*\n)*)",
        text,
        re.MULTILINE,
    )
    if match is None:
        return [f"{workflow}: {trigger} trigger is missing"]
    body = match.group("body")
    if not _EDITED_TYPE_RE.search(body):
        violations.append(
            f"{workflow}: {trigger} trigger must rerun on base-retarget edits"
        )
    if "    branches: [main]" not in body:
        violations.append(
            f"{workflow}: {trigger} trigger must target only protected main"
        )
    return violations


_PULL_REQUEST_TRIGGER_RE = re.compile(r"^  pull_request:\s*$", re.MULTILINE)
_CHECKOUT_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*actions/checkout@", re.MULTILINE)


def state_guard_trigger_violations(text: str) -> list[str]:
    """The ownership-ledger guard must run the definition `main` reviewed.

    Under `on: pull_request` the workflow file itself comes from the pull
    request's head, so one commit could both forge `.state/<env>.json` and
    delete the guard that rejects it, and the check would report success.
    `pull_request_target` always loads the definition from the default branch.

    That trigger is only safe while the job never materializes PR-authored
    bytes, so the two halves are enforced together: the trigger, and the
    absence of any checkout of the pull request's head.
    """
    violations = pull_request_trigger_violations(
        "state-guard.yml", text, "pull_request_target"
    )
    if _PULL_REQUEST_TRIGGER_RE.search(text):
        violations.append(
            "state-guard.yml: the guard must not also accept the head-loaded pull_request trigger"
        )
    for untrusted_ref in (
        "github.event.pull_request.head.sha",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.repo",
    ):
        if f"ref: ${{{{ {untrusted_ref} }}}}" in text:
            violations.append(
                f"state-guard.yml: pull_request_target must never check out {untrusted_ref}"
            )
    checkouts = _CHECKOUT_USES_RE.findall(text)
    if len(checkouts) != 1:
        violations.append(
            "state-guard.yml: exactly one checkout is permitted, and it must name the default branch"
        )
    # Deliveries for one head started out of order on #407, so a shared
    # concurrency group — per PR or per head, cancelling in progress or not —
    # cancelled the newest check suite and left the required check cancelled
    # beside an older success. Under the workflows rule a cancelled run also
    # leaves the rule unsatisfied until someone re-runs it.
    if declares_concurrency(text):
        violations.append(
            "state-guard.yml: the guard must not declare a concurrency group; "
            "a cancelled newest run leaves the required check cancelled"
        )
    return violations


_YAML_ESCAPED_LINE_BREAK = re.compile(r"\\\r?\n[ \t]*")
_YAML_HEX_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))")
_CONCURRENCY_WORD = re.compile(r"concurrency", re.IGNORECASE)


def _decode_yaml_escape(match: re.Match[str]) -> str:
    code = int(next(group for group in match.groups() if group is not None), 16)
    return chr(code) if code <= sys.maxunicode else ""


def declares_concurrency(text: str) -> bool:
    """Whether a workflow could declare `concurrency` at any mapping level.

    A key-shaped regex misses too many YAML spellings of the same key: quoted
    (`"concurrency":`), inside a flow mapping (`{runs-on: x, concurrency: g}`),
    an explicit key (`? concurrency` with `: g` on the next line), behind a tag
    or anchor, or spelled with double-quoted escapes (`"\\x63oncurrency"`).
    Rather than parse YAML, this fails closed: after dropping full-line
    comments and decoding double-quoted escapes, the word may not appear at
    all, in any case. A run script or trailing comment that merely mentions it
    is refused too; reword it.
    """
    return _CONCURRENCY_WORD.search(decoded_workflow_content(text)) is not None


def decoded_workflow_content(text: str) -> str:
    """A workflow without full-line comments, double-quoted escapes decoded.

    Not a YAML parser. It is the fail-closed reading the word-level rules use:
    a key or value spelled with `\\x`/`\\u`/`\\U` escapes or an escaped line
    break reads the same as its plain spelling.
    """
    content = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    content = _YAML_ESCAPED_LINE_BREAK.sub("", content)
    return _YAML_HEX_ESCAPE.sub(_decode_yaml_escape, content)


# The override decision is one default-branch helper, the rule
# `src/policy/github_override.rs` applies: the authorize step runs it, and the
# last step before the guard reports an authorized override runs it again, so
# an override label removed or re-applied, a head pushed, a base retargeted, a
# labeler demoted or a later review while the run was in flight fails that run
# instead of leaving a success behind it.
STATE_GUARD_OVERRIDE_HELPER = "override=trusted-guard/.github/scripts/state_override.py"
STATE_GUARD_AUTHORIZE_STEP = "Verify state-override authority"
STATE_GUARD_AUTHORIZE_CALL = (
    STATE_GUARD_OVERRIDE_HELPER,
    '[ -f "$override" ] || {',
    'python3 -I "$override" authorize >> "$GITHUB_OUTPUT"',
)
STATE_GUARD_RECORD_STEP = "Record authorized override"
STATE_GUARD_RECORD_IF = (
    "${{ steps.detect.outputs.requires_override == 'true' "
    "&& steps.authorize.outcome == 'success' }}"
)
STATE_GUARD_FINAL_RECHECK = (
    STATE_GUARD_OVERRIDE_HELPER,
    '[ -f "$override" ] || {',
    'current_permission=$(python3 -I "$override" recheck)',
    'case "$current_permission" in',
)
# Neither override step reads GitHub itself: the helper is the only decision,
# so an inline re-read (or a second, divergent rule) is refused rather than
# allowed beside it. Matched on active (non-comment) lines only. A command word
# starts a line or follows whitespace, a shell operator, a quote, `=`, `{` or a
# backslash (`\gh` runs `gh`), so `env gh`, `command gh` and `exec gh` count
# too. It may carry any directory prefix (`/usr/bin/gh`, `./jq`,
# `"$HOME/bin/curl"`); its basename must be exactly one of the four and end
# the word, so `github`, `jquery`, `gh-pages` and `$gh_token` do not.
_OVERRIDE_STEP_DIRECT_READ = re.compile(
    r"(?:^|(?<=[\s;|&()`\"'=!{\\]))"
    r"(?:[^\s;|&()`\"'<>/]*/)*"
    r"(?:gh|curl|wget|jq)"
    r"(?=[\s;|&()`\"'}<>]|$)"
    r"|--paginate",
    re.MULTILINE,
)
# Any whole path token naming `state_override.py` whose directory prefix is not
# exactly the protected `trusted-guard/` checkout is the candidate's helper.
_OVERRIDE_HELPER_PATH = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'=();|&<>`]))(?P<prefix>[^\s\"'=();|&<>`]*?)"
    r"\.github/scripts/state_override\.py",
    re.MULTILINE,
)


STATE_GUARD_HELPER_INVOCATION = 'result=$(python3 -I "$helper"'


def state_guard_helper_violations(text: str) -> list[str]:
    """The state guard runs the classifier through its trusted helper variable."""
    if STATE_GUARD_HELPER_INVOCATION in text:
        return []
    return ["state-guard.yml: classifier execution must use the trusted helper variable"]


_CONTINUE_ON_ERROR_RE = re.compile(r"^\s*continue-on-error\s*:", re.MULTILINE)
_IF_CONDITION_RE = re.compile(r"^\s*if:\s*(.*?)\s*$", re.MULTILINE)


def _active_step(text: str, name: str) -> str | None:
    step = named_step(text, name)
    if step is None:
        return None
    return "\n".join(
        "" if line.lstrip().startswith("#") else line for line in step.splitlines()
    )


def state_guard_override_authorize_violations(text: str) -> list[str]:
    """The authorize step decides only through the default-branch helper."""
    active_step = _active_step(text, STATE_GUARD_AUTHORIZE_STEP)
    if active_step is None:
        return [f"state-guard.yml: the {STATE_GUARD_AUTHORIZE_STEP!r} step is missing"]
    violations: list[str] = []
    if "set -euo pipefail" not in active_step:
        violations.append(
            f"state-guard.yml: {STATE_GUARD_AUTHORIZE_STEP!r} must run under set -euo pipefail"
        )
    for required in STATE_GUARD_AUTHORIZE_CALL:
        if required not in active_step:
            violations.append(
                f"state-guard.yml: {STATE_GUARD_AUTHORIZE_STEP!r} must decide through "
                f"the trusted override helper; missing {required!r}"
            )
    if any(
        match.group("prefix") != "trusted-guard/"
        for match in _OVERRIDE_HELPER_PATH.finditer(decoded_workflow_content(text))
    ):
        violations.append(
            "state-guard.yml: the override helper must come from the trusted-guard checkout"
        )
    violations.extend(
        _override_step_direct_read_violations(STATE_GUARD_AUTHORIZE_STEP, active_step)
    )
    return violations


def _override_step_direct_read_violations(name: str, active_step: str) -> list[str]:
    if _OVERRIDE_STEP_DIRECT_READ.search(active_step):
        return [
            f"state-guard.yml: {name!r} must not read GitHub or parse responses "
            "itself; the state_override.py helper is the only decision"
        ]
    return []


def state_guard_override_recheck_violations(text: str) -> list[str]:
    """An authorized override must be re-decided right before it reports."""
    active_step = _active_step(text, STATE_GUARD_RECORD_STEP)
    if active_step is None:
        return [f"state-guard.yml: the {STATE_GUARD_RECORD_STEP!r} step is missing"]
    violations: list[str] = []
    if "set -euo pipefail" not in active_step:
        violations.append(
            f"state-guard.yml: {STATE_GUARD_RECORD_STEP!r} must run under set -euo pipefail"
        )
    if _CONTINUE_ON_ERROR_RE.search(active_step):
        violations.append(
            f"state-guard.yml: {STATE_GUARD_RECORD_STEP!r} must not use continue-on-error"
        )
    conditions = _IF_CONDITION_RE.findall(active_step)
    if conditions != [STATE_GUARD_RECORD_IF]:
        violations.append(
            f"state-guard.yml: {STATE_GUARD_RECORD_STEP!r} must keep its if: condition pinned"
        )
    violations.extend(
        _override_step_direct_read_violations(STATE_GUARD_RECORD_STEP, active_step)
    )
    positions = []
    for required in STATE_GUARD_FINAL_RECHECK:
        position = active_step.find(required)
        if position < 0:
            violations.append(
                f"state-guard.yml: {STATE_GUARD_RECORD_STEP!r} must re-read the pull "
                f"request before reporting success; missing {required!r}"
            )
        positions.append(position)
    for report in ("::warning::", '>> "$GITHUB_STEP_SUMMARY"'):
        position = active_step.find(report)
        if position >= 0 and any(position < check for check in positions):
            violations.append(
                f"state-guard.yml: {STATE_GUARD_RECORD_STEP!r} must finish its final "
                "pull-request recheck before reporting the override"
            )
            break
    return violations


def rust_toolchain_violations(workflow: str, text: str, channel: str) -> list[str]:
    """Every `dtolnay/rust-toolchain` step must select the exact toolchain.

    Checking that the repository's channel appears *somewhere* in the file
    lets a second Rust step — or a copied step that lost its `with:` block —
    install the action's floating default while the first step's pin keeps the
    workflow green. Match every step against the repository pin instead.
    """
    toolchain_line = re.compile(rf"^\s*toolchain:\s*{re.escape(channel)}\s*$", re.MULTILINE)
    for step in STEP_SPLIT.split(text):
        if "dtolnay/rust-toolchain@" not in step:
            continue
        if not toolchain_line.search(step):
            return [
                f"{workflow}: every dtolnay/rust-toolchain step must select exact toolchain {channel}"
            ]
    return []


_CARGO_TOOLCHAIN_OVERRIDE_RE = re.compile(r"\bcargo\s+\+(\d+\.\d+\.\d+)(?=\s|$)")


def cargo_toolchain_violations(workflow: str, text: str, channel: str) -> list[str]:
    """Keep explicit cargo toolchain overrides aligned with the repo channel."""
    for match in _CARGO_TOOLCHAIN_OVERRIDE_RE.finditer(text):
        if match.group(1) != channel:
            return [
                f"{workflow}: explicit cargo toolchain overrides must match "
                f"rust-toolchain.toml channel {channel}"
            ]
    return []


def read_rust_toolchain_channel(path: Path) -> str | None:
    """Read the single pinned channel used by workflows and release provenance."""
    if path.with_name("rust-toolchain").exists():
        return None
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return None
    if set(document) != {"toolchain"}:
        return None
    toolchain = document["toolchain"]
    if not isinstance(toolchain, dict) or not set(toolchain).issubset(
        {"channel", "components", "targets", "profile"}
    ):
        return None
    channel = toolchain.get("channel")
    match = RUST_TOOLCHAIN_CHANNEL.fullmatch(channel) if isinstance(channel, str) else None
    if match is None:
        return None
    if tuple(int(part) for part in match.groups()) < MIN_RUST_TOOLCHAIN:
        return None
    return channel


_DOCKERFILE_PARSER_DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*(syntax|escape|check)[ \t]*=", re.I)
_LINE_CONTINUATION_RE = re.compile(r"(?<!\\)\\[ \t]*$|^\\[ \t]*$")
_TRAILING_CONTINUATION_RE = re.compile(r"\\[ \t]*$")
_DOCKERFILE_INSTRUCTION_RE = re.compile(r"^([A-Za-z]+)(?:\s+(.*))?$")


def dockerfile_instructions(text: str) -> list[str] | None:
    """Return Dockerfile logical instructions, refusing ambiguous syntax.

    Docker parses continuations before instructions. Ambiguous heredoc and
    parser-directive syntax is refused rather than interpreted approximately.
    """
    # Docker's parser splits only at LF and trims only a CR immediately before
    # it. Other Unicode and control whitespace can change where its parser sees
    # continuations, so reject those bytes instead of guessing.
    forbidden_whitespace = (
        "\u00a0\u1680"
        + "".join(chr(codepoint) for codepoint in range(0x2000, 0x2010))
        + "\u2028\u2029\u202f\u205f\u3000\ufeff\x0b\x0c\x1c\x1d\x1e\x1f\x85"
    )
    if any(character in text for character in forbidden_whitespace):
        return None

    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    if "<<" in text:
        # Heredoc recognition is shell-lexer-sensitive. Dockerfiles in this
        # repository do not need heredocs, so refuse ambiguous inputs.
        return None
    if any(line.endswith("\\\\") for line in lines):
        return None

    for line in lines:
        directive = _DOCKERFILE_PARSER_DIRECTIVE_RE.match(line)
        if directive is None:
            continue
        return None

    instructions: list[str] = []
    supported_instructions = {
        "ADD",
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "MAINTAINER",
        "ONBUILD",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    }
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue

        logical = stripped.rstrip(" \t")
        while True:
            if not _LINE_CONTINUATION_RE.search(logical):
                break
            logical = _TRAILING_CONTINUATION_RE.sub("", logical)
            if index >= len(lines):
                return None
            continuation = lines[index]
            index += 1
            continuation = continuation.lstrip(" \t")
            if not continuation or continuation.startswith("#"):
                continue
            logical += " " + continuation.rstrip(" \t")

        instruction = _DOCKERFILE_INSTRUCTION_RE.match(logical)
        if instruction is None or instruction.group(1).upper() not in supported_instructions:
            return None
        instructions.append(logical)

    return instructions


_FROM_KEYWORD_RE = re.compile(r"^FROM\b", re.IGNORECASE)
_FROM_ARGUMENTS_RE = re.compile(
    r"(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+([A-Za-z0-9_.-]+))?",
    re.IGNORECASE,
)
_FROM_LINE_RE = re.compile(r"^FROM[ \t]+(.*)$", re.IGNORECASE)


def docker_builder_toolchain_violations(text: str, channel: str) -> list[str]:
    """Require every Rust FROM image and the sole builder stage to use channel."""
    instructions = dockerfile_instructions(text)
    if instructions is None:
        return ["Dockerfile: could not parse Dockerfile instructions"]

    violations: list[str] = []
    # Independently inspect every physical FROM-looking line. This superset
    # scan ensures a parser discrepancy cannot hide a real Docker stage.
    physical_froms = []
    for physical_line in text.split("\n"):
        if physical_line.endswith("\r"):
            physical_line = physical_line[:-1]
        candidate = physical_line.lstrip(" \t")
        if _FROM_KEYWORD_RE.match(candidate):
            physical_froms.append(candidate)

    def check_from(arguments: str) -> tuple[str, str | None] | None:
        if arguments.endswith("\\"):
            return None
        match = _FROM_ARGUMENTS_RE.fullmatch(arguments)
        if match is None or "$" in match.group(1):
            return None
        return match.group(1), match.group(2)

    checked_physical_froms: list[tuple[str, str | None]] = []
    for line in physical_froms:
        parsed = _FROM_LINE_RE.match(line)
        checked = check_from(parsed.group(1)) if parsed else None
        if checked is None:
            return ["Dockerfile: could not parse FROM instruction"]
        checked_physical_froms.append(checked)

    checked_logical_froms: list[tuple[str, str | None]] = []
    builder_count = 0
    for instruction in instructions:
        parsed_instruction = _DOCKERFILE_INSTRUCTION_RE.match(instruction)
        if parsed_instruction is None:
            return ["Dockerfile: could not parse Dockerfile instructions"]
        if parsed_instruction.group(1).upper() != "FROM":
            continue
        arguments = parsed_instruction.group(2) or ""
        match = check_from(arguments)
        if match is None:
            return ["Dockerfile: could not parse FROM instruction"]

        image, stage_name = match
        checked_logical_froms.append(match)
        if stage_name and stage_name.lower() == "builder":
            builder_count += 1

    builder_uses_rust = False
    rust_image_found = False
    channel_tag = re.compile(rf"{re.escape(channel)}(?:-[A-Za-z0-9_.-]+)?")
    # Physical lines can be shell text or heredoc data. They still must not
    # contain a Rust image on a different channel. Logical instructions are
    # also checked because a continued FROM can hide its image from the
    # physical-line scan.
    for image, stage_name in checked_logical_froms + checked_physical_froms:
        image_name = image.rsplit("/", 1)[-1]
        if not (image_name.startswith("rust:") or image_name.startswith("rust@")):
            continue
        rust_image_found = True
        if stage_name and stage_name.lower() == "builder":
            builder_uses_rust = True
        tagged = image_name.startswith("rust:")
        tag_and_digest = image_name[len("rust:") :] if tagged else ""
        tag = tag_and_digest.split("@", 1)[0]
        if not tagged or not channel_tag.fullmatch(tag):
            violations.append(
                "Dockerfile: every Rust base image version must match "
                f"rust-toolchain.toml channel {channel}"
            )

    if builder_count != 1:
        violations.append("Dockerfile: expected exactly one stage named builder")
    if not rust_image_found or not builder_uses_rust:
        violations.append("Dockerfile: builder stage must use a Rust base image")
    return violations


_ACTION_SHA_SUFFIX_RE = re.compile(r"@[0-9a-f]{40}\b")
_INSTALL_ACTION_RELEASE_RE = re.compile(r"(taiki-e/install-action@<sha> # )v\d+\.\d+\.\d+$")
_PINNED_RUST_COMMENT_RE = re.compile(r"(# pinned action; Rust )\d+\.\d+\.\d+$")
_TOOLCHAIN_VERSION_LINE_RE = re.compile(r"^(\s+toolchain: )\d+\.\d+\.\d+$")


def _verbatim_job_lines(block: str) -> list[str]:
    """A job's lines exactly as written, blanks dropped, pins masked.

    Nothing is comment-stripped: splitting on `#` would let executable
    suffixes hide after a `#` inside (or glued to) a quoted string, where
    the shell still runs them. Immutable action pins are masked to
    `@<sha>` because other rules already judge the pins themselves; what
    this compares is structure, order, conditions and script bytes. The Rust
    version in the install step is checked against rust-toolchain.toml by
    rust_toolchain_violations, so a patch release does not change job shape.
    The release comment after a masked install-action pin is masked too: the
    pin is what runs, and a Dependabot bump rewrites both together.
    """
    lines = []
    for raw_line in block.splitlines():
        if not raw_line.strip():
            continue
        line = _ACTION_SHA_SUFFIX_RE.sub("@<sha>", raw_line.rstrip())
        line = _INSTALL_ACTION_RELEASE_RE.sub(r"\g<1><install-action release>", line)
        line = _PINNED_RUST_COMMENT_RE.sub(r"\g<1><rust toolchain>", line)
        line = _TOOLCHAIN_VERSION_LINE_RE.sub(r"\g<1><rust toolchain>", line)
        lines.append(line)
    return lines


_WORKFLOW_ENV_RE = re.compile(r"^env\s*:", re.MULTILINE)
_DEFAULTS_KEY_RE = re.compile(r"^\s*defaults\s*:", re.MULTILINE)


def _workflow_level_gate_violations(label: str, text: str) -> list[str]:
    """Inherited defaults/env must not reach the pinned gate jobs.

    `defaults.run.shell` (or a workflow `env:` such as `BASH_ENV`) applies
    to every `run:` step in the file, including the pinned ones, without
    changing a byte of the pinned job text.
    """
    violations: list[str] = []
    if _WORKFLOW_ENV_RE.search(text):
        violations.append(
            f"{label}: workflow-level env: would reach the pinned "
            "required gate jobs; keep environment inside the reviewed jobs"
        )
    if _DEFAULTS_KEY_RE.search(text):
        violations.append(
            f"{label}: defaults: at workflow or job level would reach the "
            "pinned required gate jobs' run steps (a bypass shell skips "
            "their scripts); keep shell and working-directory explicit"
        )
    return violations


VALIDATE_PR_JOBS = [
    ("scope", [
        "    runs-on: ubuntu-26.04",
        "    timeout-minutes: 10",
        "    outputs:",
        "      relevant: ${{ steps.classify.outputs.relevant }}",
        "    steps:",
        "      - uses: actions/checkout@<sha> # v7",
        "        with:",
        "          persist-credentials: false",
        "      - name: Check out trusted path classifier",
        "        uses: actions/checkout@<sha> # v7",
        "        with:",
        "          ref: ${{ github.event.repository.default_branch }}",
        "          path: trusted-scope",
        "          persist-credentials: false",
        "      - name: Classify declarative changes",
        "        id: classify",
        "        env:",
        "          GH_TOKEN: ${{ github.token }}",
        "          REPO: ${{ github.repository }}",
        "          PR_NUMBER: ${{ github.event.pull_request.number }}",
        "          EXPECTED_HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
        "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
        "        run: |",
        "          set -euo pipefail",
        "          pages_file=$(mktemp)",
        "          trap 'rm -f \"$pages_file\"' EXIT",
        "          stable=false",
        "          for attempt in 1 2 3; do",
        "            before=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
        "            before_head=$(jq -r '.head.sha' <<< \"$before\")",
        "            before_base=$(jq -r '.base.sha' <<< \"$before\")",
        "            before_ref=$(jq -r '.base.ref' <<< \"$before\")",
        "            before_count=$(jq -r '.changed_files' <<< \"$before\")",
        "            [[ \"$before_head\" =~ ^[0-9a-f]{40}$ && \"$before_base\" =~ ^[0-9a-f]{40}$ && \"$before_count\" =~ ^[0-9]+$ ]] || exit 1",
        "            [ \"$before_head\" = \"$EXPECTED_HEAD_SHA\" ] && [ \"$before_ref\" = \"$DEFAULT_BRANCH\" ] || exit 1",
        "            gh api \"repos/${REPO}/pulls/${PR_NUMBER}/files?per_page=100\" --paginate --slurp > \"$pages_file\"",
        "            after=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
        "            after_head=$(jq -r '.head.sha' <<< \"$after\")",
        "            after_base=$(jq -r '.base.sha' <<< \"$after\")",
        "            after_ref=$(jq -r '.base.ref' <<< \"$after\")",
        "            after_count=$(jq -r '.changed_files' <<< \"$after\")",
        "            if [ \"$before_head\" = \"$after_head\" ] && [ \"$before_base\" = \"$after_base\" ] && \\",
        "               [ \"$before_ref\" = \"$after_ref\" ] && [ \"$before_count\" = \"$after_count\" ]; then",
        "              current_changed=$after_count",
        "              stable=true",
        "              break",
        "            fi",
        "            echo \"::warning::PR file metadata changed during attempt ${attempt}; retrying.\"",
        "          done",
        "          [ \"$stable\" = true ] || exit 1",
        "          helper=trusted-scope/.github/scripts/changed_files.py",
        "          if [ -f \"$helper\" ]; then",
        "            result=$(python3 -I trusted-scope/.github/scripts/changed_files.py \\",
        "              \"$pages_file\" \"$current_changed\" declarative)",
        "          else",
        "            # The helper does not exist on the base of its own bootstrap PR.",
        "            # Run validation fail-safe rather than executing candidate code.",
        "            echo \"::warning::Trusted path classifier is not present on the PR base; validating fail-safe.\"",
        "            result='{\"complete\":false,\"matches\":true}'",
        "          fi",
        "          relevant=$(jq -r '.matches' <<< \"$result\")",
        "          if [ \"$(jq -r '.complete' <<< \"$result\")\" != true ]; then",
        "            echo \"::warning::Changed-file pagination was incomplete; validating fail-safe.\"",
        "            relevant=true",
        "          fi",
        "          echo \"relevant=$relevant\" >> \"$GITHUB_OUTPUT\"",
    ]),
    ("list-envs", [
        "    needs: scope",
        "    if: needs.scope.outputs.relevant == 'true'",
        "    runs-on: ubuntu-26.04",
        "    timeout-minutes: 30",
        "    outputs:",
        "      envs: ${{ steps.list.outputs.envs }}",
        "    steps:",
        "      - uses: actions/checkout@<sha> # v7",
        "        with:",
        "          persist-credentials: false",
        "      - name: Install Rust toolchain",
        "        uses: dtolnay/rust-toolchain@<sha> # pinned action; Rust <rust toolchain>",
        "        with:",
        "          toolchain: <rust toolchain>",
        "      # PR-built `target/` (build scripts, proc macros) stays in its own key",
        "      # family. The privileged workflows restore `<os>-cargo-<toolchain>-<lock>` with no",
        "      # restore-keys, so they can never select a `<os>-pr-cargo-` entry even if",
        "      # cache scoping were wrong. `check_supply_chain.py` enforces the split.",
        "      - name: Cache cargo registry",
        "        uses: actions/cache@<sha> # v6",
        "        with:",
        "          path: |",
        "            ~/.cargo/registry",
        "            ~/.cargo/git",
        "            target",
        "          key: ${{ runner.os }}-pr-cargo-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('**/Cargo.lock') }}",
        "      - name: Build gitforgeops",
        "        run: cargo install --path . --locked",
        "      - name: Enumerate environments",
        "        id: list",
        "        run: |",
        "          set -euo pipefail",
        "          envs=$(gitforgeops envs --format json | jq -c .)",
        "          jq -e '",
        "            type == \"array\" and",
        "            all(.[]; type == \"string\" and test(\"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$\"))",
        "          ' <<< \"$envs\" >/dev/null || {",
        "            echo \"::error::Every environment must be a single safe path component.\"",
        "            exit 1",
        "          }",
        "          echo \"envs=$envs\" >> \"$GITHUB_OUTPUT\"",
    ]),
    ("validate", [
        "    needs: list-envs",
        "    if: needs.list-envs.outputs.envs != '[]' && needs.list-envs.outputs.envs != ''",
        "    runs-on: ubuntu-26.04",
        "    timeout-minutes: 45",
        "    strategy:",
        "      fail-fast: false",
        "      matrix:",
        "        environment: ${{ fromJson(needs.list-envs.outputs.envs) }}",
        "    steps:",
        "      - uses: actions/checkout@<sha> # v7",
        "        with:",
        "          persist-credentials: false",
        "      # The installer runs with GITHUB_TOKEN. This job also builds the pull",
        "      # request's own Cargo tree, so the *script* must not be one the pull",
        "      # request wrote: it comes from the protected default branch instead.",
        "      - name: Check out trusted validator installer",
        "        uses: actions/checkout@<sha> # v7",
        "        with:",
        "          ref: ${{ github.event.repository.default_branch }}",
        "          path: trusted-validator",
        "          persist-credentials: false",
        "      - name: Download verified ferrum-edge binary",
        "        env:",
        "          # The installer resolves the upstream asset by name and refuses to",
        "          # execute any build whose SHA-256 is absent from the reviewed",
        "          # .github/ferrum-edge-checksums.txt allowlist.",
        "          GITHUB_TOKEN: ${{ github.token }}",
        "        # Trusted code, candidate allowlist. A pull request that refreshes the",
        "        # validator pin has to be validated against the digests it is adding,",
        "        # so the second argument is deliberately the candidate's allowlist. A",
        "        # hostile allowlist can only approve a different *genuine upstream*",
        "        # build \u2014 the installer still requires the publisher's own checksum to",
        "        # match \u2014 and this job carries no secret beyond a read-only token.",
        "        # Privileged consumers (trusted-pr-review.yml, apply-on-merge.yml) use",
        "        # the trusted allowlist instead.",
        "        run: |",
        "          bash trusted-validator/.github/scripts/install-ferrum-edge.sh \\",
        "            \"$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge\" \\",
        "            .github/ferrum-edge-checksums.txt",
        "      # The probe also selects its fixture relative to the trusted script.",
        "      # Candidate code or fixtures cannot approve a candidate digest.",
        "      - name: Require resource-label compatibility",
        "        run: |",
        "          bash trusted-validator/.github/scripts/check-validator-resource-labels.sh \\",
        "            \"$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge\"",
        "      - name: Install Rust toolchain",
        "        uses: dtolnay/rust-toolchain@<sha> # pinned action; Rust <rust toolchain>",
        "        with:",
        "          toolchain: <rust toolchain>",
        "      # PR-built `target/` (build scripts, proc macros) stays in its own key",
        "      # family. The privileged workflows restore `<os>-cargo-<toolchain>-<lock>` with no",
        "      # restore-keys, so they can never select a `<os>-pr-cargo-` entry even if",
        "      # cache scoping were wrong. `check_supply_chain.py` enforces the split.",
        "      - name: Cache cargo registry",
        "        uses: actions/cache@<sha> # v6",
        "        with:",
        "          path: |",
        "            ~/.cargo/registry",
        "            ~/.cargo/git",
        "            target",
        "          key: ${{ runner.os }}-pr-cargo-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('**/Cargo.lock') }}",
        "      - name: Install gitforgeops",
        "        run: cargo install --path . --locked",
        "      - name: Validate",
        "        env:",
        "          FERRUM_ENV: ${{ matrix.environment }}",
        "        run: gitforgeops validate --format github-annotations",
        "      - name: Static review output",
        "        if: always()",
        "        env:",
        "          FERRUM_ENV: ${{ matrix.environment }}",
        "        run: gitforgeops review",
        "  # Always run, including pin-only, workflow-only and Rust-only PRs, and when",
        "  # the repository has no configured environments or desired resources. Keep",
        "  # this job fast and self-contained: the Alloy consumer qualification lives in",
        "  # the non-required alloy-consumer.yml workflow.",
    ]),
    ("validator-pairing", [
        "    runs-on: ubuntu-26.04",
        "    timeout-minutes: 10",
        "    permissions:",
        "      contents: read",
        "    steps:",
        "      - uses: actions/checkout@<sha> # v7",
        "        with:",
        "          persist-credentials: false",
        "      - name: Check out trusted pairing installer",
        "        uses: actions/checkout@<sha> # v7",
        "        with:",
        "          ref: ${{ github.event.repository.default_branch }}",
        "          path: trusted-validator",
        "          persist-credentials: false",
        "      - name: Download pairing validator",
        "        env:",
        "          GITHUB_TOKEN: ${{ github.token }}",
        "        run: |",
        "          bash trusted-validator/.github/scripts/install-ferrum-edge.sh \\",
        "            \"$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge\" \\",
        "            .github/ferrum-edge-checksums.txt",
        "      # Keep both the probe and its script-relative fixture on the trusted ref.",
        "      - name: Require resource-label compatibility",
        "        run: |",
        "          bash trusted-validator/.github/scripts/check-validator-resource-labels.sh \\",
        "            \"$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge\"",
    ]),
    ("gitforgeops-required-static-validation", [
        "    name: gitforgeops-required-static-validation",
        "    if: always()",
        "    needs: [validator-pairing, scope, list-envs, validate]",
        "    runs-on: ubuntu-26.04",
        "    timeout-minutes: 10",
        "    env:",
        "      PAIRING_RESULT: ${{ needs.validator-pairing.result }}",
        "      SCOPE_RESULT: ${{ needs.scope.result }}",
        "      RELEVANT: ${{ needs.scope.outputs.relevant }}",
        "      LIST_RESULT: ${{ needs.list-envs.result }}",
        "      VALIDATE_RESULT: ${{ needs.validate.result }}",
        "    steps:",
        "      - name: Require every applicable validation job",
        "        run: |",
        "          set -euo pipefail",
        "          [ \"$PAIRING_RESULT\" = success ] || {",
        "            echo \"::error::The pinned validator resource-label pairing check did not succeed.\"",
        "            exit 1",
        "          }",
        "          [ \"$SCOPE_RESULT\" = success ] || {",
        "            echo \"::error::Declarative change classification did not succeed.\"",
        "            exit 1",
        "          }",
        "          if [ \"$RELEVANT\" != true ]; then",
        "            echo \"No resource, overlay, or repository configuration changes require validation.\"",
        "            exit 0",
        "          fi",
        "          [ \"$LIST_RESULT\" = success ] && [ \"$VALIDATE_RESULT\" = success ] || {",
        "            echo \"::error::One or more required static-validation jobs failed or were skipped.\"",
        "            exit 1",
        "          }",
    ]),
]

RUST_CI_CHECK_JOB = [
    "    runs-on: ubuntu-26.04",
    "    timeout-minutes: 45",
    "    steps:",
    "      - uses: actions/checkout@<sha> # v7",
    "        with:",
    "          persist-credentials: false",
    "      - name: Check out trusted path classifier",
    "        if: github.event_name == 'pull_request'",
    "        uses: actions/checkout@<sha> # v7",
    "        with:",
    "          ref: ${{ github.event.repository.default_branch }}",
    "          path: trusted-scope",
    "          persist-credentials: false",
    "      - name: Detect Rust-impacting PR paths",
    "        if: github.event_name == 'pull_request'",
    "        id: scope",
    "        env:",
    "          GH_TOKEN: ${{ github.token }}",
    "          REPO: ${{ github.repository }}",
    "          PR_NUMBER: ${{ github.event.pull_request.number }}",
    "          EXPECTED_HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
    "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
    "        run: |",
    "          set -euo pipefail",
    "          pages_file=$(mktemp)",
    "          trap 'rm -f \"$pages_file\"' EXIT",
    "          stable=false",
    "          for attempt in 1 2 3; do",
    "            before=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
    "            before_head=$(jq -r '.head.sha' <<< \"$before\")",
    "            before_base=$(jq -r '.base.sha' <<< \"$before\")",
    "            before_ref=$(jq -r '.base.ref' <<< \"$before\")",
    "            before_count=$(jq -r '.changed_files' <<< \"$before\")",
    "            [[ \"$before_head\" =~ ^[0-9a-f]{40}$ && \"$before_base\" =~ ^[0-9a-f]{40}$ && \"$before_count\" =~ ^[0-9]+$ ]] || exit 1",
    "            [ \"$before_head\" = \"$EXPECTED_HEAD_SHA\" ] && [ \"$before_ref\" = \"$DEFAULT_BRANCH\" ] || exit 1",
    "            gh api \"repos/${REPO}/pulls/${PR_NUMBER}/files?per_page=100\" --paginate --slurp > \"$pages_file\"",
    "            after=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
    "            after_head=$(jq -r '.head.sha' <<< \"$after\")",
    "            after_base=$(jq -r '.base.sha' <<< \"$after\")",
    "            after_ref=$(jq -r '.base.ref' <<< \"$after\")",
    "            after_count=$(jq -r '.changed_files' <<< \"$after\")",
    "            if [ \"$before_head\" = \"$after_head\" ] && [ \"$before_base\" = \"$after_base\" ] && \\",
    "               [ \"$before_ref\" = \"$after_ref\" ] && [ \"$before_count\" = \"$after_count\" ]; then",
    "              current_changed=$after_count",
    "              stable=true",
    "              break",
    "            fi",
    "            echo \"::warning::PR file metadata changed during attempt ${attempt}; retrying.\"",
    "          done",
    "          [ \"$stable\" = true ] || exit 1",
    "          helper=trusted-scope/.github/scripts/changed_files.py",
    "          if [ -f \"$helper\" ]; then",
    "            result=$(python3 -I trusted-scope/.github/scripts/changed_files.py \\",
    "              \"$pages_file\" \"$current_changed\" rust)",
    "          else",
    "            # The helper is absent only while the PR that first introduces it",
    "            # is based on an older main. Never execute the candidate copy;",
    "            # classify as incomplete so every Rust gate runs fail-safe.",
    "            echo \"::warning::Trusted path classifier is not present on the PR base; running Rust CI fail-safe.\"",
    "            result='{\"complete\":false,\"matches\":true}'",
    "          fi",
    "          rust=$(jq -r '.matches' <<< \"$result\")",
    "          if [ \"$(jq -r '.complete' <<< \"$result\")\" != true ]; then",
    "            echo \"::warning::Changed-file pagination was incomplete; running Rust CI fail-safe.\"",
    "            rust=true",
    "          fi",
    "          echo \"rust=$rust\" >> \"$GITHUB_OUTPUT\"",
    "      - name: Install Rust toolchain",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: dtolnay/rust-toolchain@<sha> # pinned action; Rust <rust toolchain>",
    "        with:",
    "          toolchain: <rust toolchain>",
    "          components: rustfmt, clippy",
    "      - name: Cache cargo registry + target",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: actions/cache@<sha> # v6",
    "        with:",
    "          path: |",
    "            ~/.cargo/registry",
    "            ~/.cargo/git",
    "            target",
    "          key: ${{ runner.os }}-rust-ci-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('**/Cargo.lock') }}",
    "          restore-keys: |",
    "            ${{ runner.os }}-rust-ci-${{ hashFiles('rust-toolchain.toml') }}-",
    "      - name: cargo fmt --check",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        run: cargo fmt --all -- --check",
    "      - name: cargo clippy",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        run: cargo clippy --all-targets -- -D warnings",
    "      - name: cargo test",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        run: |",
    "          set -euo pipefail",
    "          cargo test --test unit_tests",
    "          # Inline `#[cfg(test)]` modules live in the library target, not the",
    "          # aggregated binary. Run the whole target unfiltered, and refuse a",
    "          # target that silently lists none of its known suites (a cfg,",
    "          # feature or filter change would otherwise pass with zero tests).",
    "          cargo test --lib",
    "          lib_tests=$(cargo test --lib -- --list --format terse)",
    "          for suite in 'secrets::plugin_config::tests::' 'apply::api_target::prepared_apply_tests::'; do",
    "            grep -q \"^${suite}.*: test\\$\" <<< \"$lib_tests\" || {",
    "              echo \"::error::cargo test --lib no longer lists ${suite} tests\"",
    "              exit 1",
    "            }",
    "          done",
]
# The coverage floor sits below the line coverage measured on `main` when the
# gate was introduced (88.17% at 671fd4f). Lowering it is a policy change made
# here, in review, never in the workflow alone.
COVERAGE_LINE_FLOOR = 87
_COVERAGE_FLOOR = re.compile(r"--fail-under-lines (\d{1,3})$")
COVERAGE_FLOOR_PLACEHOLDER = "--fail-under-lines <floor>"
# The whole `coverage` job, pinned like `rust-ci-check`: text matches inside a
# step accept a decoy (`env: {run: ...}` beside the real `run:`, a heredoc
# line) and a quoted path to the candidate's own classifier. Only the floor is
# free, and it is held to COVERAGE_LINE_FLOOR separately.
COVERAGE_JOB = [
    "    runs-on: ubuntu-26.04",
    "    timeout-minutes: 45",
    "    permissions:",
    "      contents: read",
    "      pull-requests: read",
    "    steps:",
    "      - uses: actions/checkout@<sha> # v7",
    "        with:",
    "          persist-credentials: false",
    "      - name: Check out trusted path classifier",
    "        if: github.event_name == 'pull_request'",
    "        uses: actions/checkout@<sha> # v7",
    "        with:",
    "          ref: ${{ github.event.repository.default_branch }}",
    "          path: trusted-scope",
    "          persist-credentials: false",
    "      - name: Detect Rust-impacting PR paths",
    "        if: github.event_name == 'pull_request'",
    "        id: scope",
    "        env:",
    "          GH_TOKEN: ${{ github.token }}",
    "          REPO: ${{ github.repository }}",
    "          PR_NUMBER: ${{ github.event.pull_request.number }}",
    "          EXPECTED_HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
    "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
    "        run: |",
    "          set -euo pipefail",
    "          pages_file=$(mktemp)",
    "          trap 'rm -f \"$pages_file\"' EXIT",
    "          stable=false",
    "          for attempt in 1 2 3; do",
    "            before=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
    "            before_head=$(jq -r '.head.sha' <<< \"$before\")",
    "            before_base=$(jq -r '.base.sha' <<< \"$before\")",
    "            before_ref=$(jq -r '.base.ref' <<< \"$before\")",
    "            before_count=$(jq -r '.changed_files' <<< \"$before\")",
    "            [[ \"$before_head\" =~ ^[0-9a-f]{40}$ && \"$before_base\" =~ ^[0-9a-f]{40}$ && \"$before_count\" =~ ^[0-9]+$ ]] || exit 1",
    "            [ \"$before_head\" = \"$EXPECTED_HEAD_SHA\" ] && [ \"$before_ref\" = \"$DEFAULT_BRANCH\" ] || exit 1",
    "            gh api \"repos/${REPO}/pulls/${PR_NUMBER}/files?per_page=100\" --paginate --slurp > \"$pages_file\"",
    "            after=$(gh api \"repos/${REPO}/pulls/${PR_NUMBER}\")",
    "            after_head=$(jq -r '.head.sha' <<< \"$after\")",
    "            after_base=$(jq -r '.base.sha' <<< \"$after\")",
    "            after_ref=$(jq -r '.base.ref' <<< \"$after\")",
    "            after_count=$(jq -r '.changed_files' <<< \"$after\")",
    "            if [ \"$before_head\" = \"$after_head\" ] && [ \"$before_base\" = \"$after_base\" ] && \\",
    "               [ \"$before_ref\" = \"$after_ref\" ] && [ \"$before_count\" = \"$after_count\" ]; then",
    "              current_changed=$after_count",
    "              stable=true",
    "              break",
    "            fi",
    "            echo \"::warning::PR file metadata changed during attempt ${attempt}; retrying.\"",
    "          done",
    "          [ \"$stable\" = true ] || exit 1",
    "          helper=trusted-scope/.github/scripts/changed_files.py",
    "          if [ -f \"$helper\" ]; then",
    "            result=$(python3 -I trusted-scope/.github/scripts/changed_files.py \\",
    "              \"$pages_file\" \"$current_changed\" rust)",
    "          else",
    "            # Bootstrap the trusted helper by running the complete coverage",
    "            # gate. The PR-controlled helper is deliberately never executed.",
    "            echo \"::warning::Trusted path classifier is not present on the PR base; running coverage fail-safe.\"",
    "            result='{\"complete\":false,\"matches\":true}'",
    "          fi",
    "          rust=$(jq -r '.matches' <<< \"$result\")",
    "          if [ \"$(jq -r '.complete' <<< \"$result\")\" != true ]; then rust=true; fi",
    "          echo \"rust=$rust\" >> \"$GITHUB_OUTPUT\"",
    "      - name: Install Rust toolchain",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: dtolnay/rust-toolchain@<sha> # pinned action; Rust <rust toolchain>",
    "        with:",
    "          toolchain: <rust toolchain>",
    "          components: llvm-tools-preview",
    "      - name: Cache cargo registry + target",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: actions/cache@<sha> # v6",
    "        with:",
    "          path: |",
    "            ~/.cargo/registry",
    "            ~/.cargo/git",
    "            target",
    "          key: ${{ runner.os }}-rust-coverage-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('**/Cargo.lock') }}",
    "          restore-keys: |",
    "            ${{ runner.os }}-rust-coverage-${{ hashFiles('rust-toolchain.toml') }}-",
    "      # Always install from the pinned action's checksum manifest, as",
    "      # security.yml does for cargo-audit. `~/.cargo/bin` is deliberately not",
    "      # cached: a restored binary would skip that verification.",
    "      - name: Install cargo-llvm-cov",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: taiki-e/install-action@<sha> # <install-action release>",
    "        with:",
    "          tool: cargo-llvm-cov@0.9.0",
    "          checksum: true",
    "          fallback: none",
    "      - name: cargo llvm-cov",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        # Floor set below the measured baseline: 88.17% of lines (26615/30185)",
    "        # on main at 671fd4f (issue #562). Raise it as coverage grows; never",
    "        # lower it to land a change.",
    "        run: cargo llvm-cov --lib --test unit_tests --lcov --output-path lcov.info --fail-under-lines <floor>",
    "      - name: Upload coverage artifact",
    "        if: github.event_name != 'pull_request' || steps.scope.outputs.rust == 'true'",
    "        uses: actions/upload-artifact@<sha> # v7",
    "        with:",
    "          name: lcov",
    "          path: lcov.info",
]

# `validate-pr.yml` may also pass the unknown-fields setting to the two steps
# that load resources. This file has to accept that shape on `main` before a
# pull request can add the binding there; both steps get it, or neither.
VALIDATE_PR_UNKNOWN_FIELDS_BINDING = [
    "          # No GitHub Environment is bound here, so only a repository or",
    "          # organization variable reaches this step.",
    "          FERRUM_ALLOW_UNKNOWN_FIELDS: ${{ vars.FERRUM_ALLOW_UNKNOWN_FIELDS }}",
]


def _with_unknown_fields_binding(lines: list[str]) -> list[str]:
    """The pinned job with the binding added below each `FERRUM_ENV` line."""
    bound = []
    for line in lines:
        bound.append(line)
        if line == "          FERRUM_ENV: ${{ matrix.environment }}":
            bound.extend(VALIDATE_PR_UNKNOWN_FIELDS_BINDING)
    return bound


VALIDATE_PR_BOUND_JOBS = [
    (name, _with_unknown_fields_binding(lines) if name == "validate" else lines)
    for name, lines in VALIDATE_PR_JOBS
]


def required_static_validation_violations(text: str) -> list[str]:
    """The required static-validation context must keep its exact verdict job.

    `gitforgeops-required-static-validation` is a required status context
    whose home workflow a candidate controls. Substring checks once let a
    job keep the markers while skipping the checks they name, and pinning
    only the verdict job still let its dependencies be weakened (a scope
    output hardcoded irrelevant, a bypass shell on a dependency job), so
    every job in the workflow is pinned exactly: the aggregate's green
    result must entail that every applicable validation job ran and
    passed. Changing any of these jobs means changing this protected pin
    first.
    """
    violations = _workflow_level_gate_violations("validate-pr.yml", text)
    jobs = [
        (name, _verbatim_job_lines(body)) for name, body in workflow_jobs(text)
    ]
    if jobs not in (VALIDATE_PR_JOBS, VALIDATE_PR_BOUND_JOBS):
        violations.append(
            "validate-pr.yml: every job the required "
            "gitforgeops-required-static-validation context depends on — "
            "scope classification, validator pairing, environment listing, "
            "validation and the verdict job itself — must keep its reviewed "
            "shape exactly; a green required context must entail that every "
            "applicable validation job ran and passed"
        )
    return violations


def rust_ci_test_scope_violations(text: str) -> list[str]:
    """Rust CI must execute the library target unfiltered, beside the suite.

    Inline `#[cfg(test)]` modules compile under clippy's `--all-targets` but
    only run under `cargo test --lib`. A name filter on that command once
    skipped every library test but one, and coverage measured only the
    aggregated binary. `rust-ci-check` is a required home job, so the whole
    job is pinned exactly — header, step order, conditions and scripts:
    moving the gates before the scope step that enables them, adding an
    early successful exit, or swallowing a failure must not satisfy it.
    """
    violations = _workflow_level_gate_violations("rust-ci.yml", text)
    job = workflow_job(text, "rust-ci-check")
    if _verbatim_job_lines(job) != RUST_CI_CHECK_JOB:
        violations.append(
            "rust-ci.yml: rust-ci-check must keep its reviewed header, step "
            "order, conditions and scripts exactly; a green required context "
            "must entail that fmt, clippy and the tests ran"
        )
    test_lines = [
        line.strip()
        for line in policy_step(job, "cargo test")
    ]
    for command in ("cargo test --test unit_tests", "cargo test --lib"):
        if command not in test_lines:
            violations.append(
                f"rust-ci.yml: the cargo test step must run `{command}` unfiltered"
            )
    coverage = _verbatim_job_lines(workflow_job(text, "coverage"))
    floors = [int(match.group(1)) for line in coverage if (match := _COVERAGE_FLOOR.search(line))]
    pinned = [_COVERAGE_FLOOR.sub(COVERAGE_FLOOR_PLACEHOLDER, line) for line in coverage]
    if pinned != COVERAGE_JOB:
        violations.append(
            "rust-ci.yml: coverage must keep its reviewed header, step order, conditions "
            "and scripts exactly: classify with the trusted helper, then measure the "
            "library target and the aggregated suite with --fail-under-lines of at "
            f"least {COVERAGE_LINE_FLOOR}"
        )
    elif any(floor < COVERAGE_LINE_FLOOR for floor in floors):
        violations.append(
            f"rust-ci.yml: --fail-under-lines may not drop below {COVERAGE_LINE_FLOOR}; "
            "lowering the coverage floor is a reviewed change to check_supply_chain.py"
        )
    return violations


def unconfigured_repo_skip_violations(text: str) -> list[str]:
    """`apply-on-merge.yml` must SKIP, not fail, on an unconfigured repository.

    This workflow fires on every push to `main`, including the merge that first
    adds `.gitforgeops/config.example.yaml` to a repo nobody has configured yet.
    Hard-failing there turns `main` red for a state that is simply not set up.
    An empty matrix carries the same guarantee — the `apply` job is gated on a
    non-empty matrix, so no GitHub Environment is bound and the synthetic local
    `default` environment is never applied — without the red workflow.

    Workflows a human explicitly starts keep failing loudly; there the absent
    configuration contradicts a stated intent.
    """
    violations: list[str] = []
    for required in (
        'if [[ ! -f .gitforgeops/config.yaml ]]; then',
        'echo "envs=[]" >> "$GITHUB_OUTPUT"',
        "needs.list-envs.outputs.envs != '[]'",
    ):
        if required not in text:
            violations.append(
                f"apply-on-merge.yml: an unconfigured repository must skip via an empty matrix, missing {required!r}"
            )
    if (
        "Repository configuration is required before binding a deployment environment."
        in text
    ):
        violations.append(
            "apply-on-merge.yml: a push-triggered apply must not fail the merge on absent repository configuration"
        )
    return violations


def state_writer_preflight_violations(workflow: str, text: str) -> list[str]:
    """The state-writer App must be proven present BEFORE the gateway mutation.

    The token itself is minted late on purpose (see
    `state_writer_token_violations`), which means an environment missing the App
    credentials would mutate the gateway and only then fail to record what it
    did. Shared mode reads the missing ledger entries as "never managed" and
    stops reconciling those resources.
    """
    violations: list[str] = []
    preflight = text.find("- name: Require state-writer App credentials")
    if preflight < 0:
        return [
            f"{workflow}: the state-writer App must be verified before any gateway mutation"
        ]
    mint = text.find("- name: Mint narrowly scoped state-writer token")
    if not 0 <= preflight < mint:
        violations.append(
            f"{workflow}: the state-writer preflight must precede the token mint"
        )
    for required in (
        "STATE_APP_ID: ${{ vars.GITFORGEOPS_STATE_APP_ID }}",
        "STATE_APP_PRIVATE_KEY: ${{ secrets.GITFORGEOPS_STATE_APP_PRIVATE_KEY }}",
        'if [ -z "$STATE_APP_ID" ] || [ -z "$STATE_APP_PRIVATE_KEY" ]; then',
    ):
        if required not in text:
            violations.append(
                f"{workflow}: state-writer preflight is missing {required!r}"
            )
    # The App ID is public metadata, not a credential. Reading it from `vars`
    # in one workflow and `secrets` in another is how the settings audit and
    # the workflows drifted apart: the audit proves the ruleset bypass is THIS
    # App by comparing against `vars.GITFORGEOPS_STATE_APP_ID`, and a secret it
    # cannot read is a comparison it cannot make.
    if mentions_secret(text, "secrets.GITFORGEOPS_STATE_APP_ID"):
        violations.append(
            f"{workflow}: the state-writer App ID must be read from vars, matching the settings audit"
        )
    if "app-id: ${{ vars.GITFORGEOPS_STATE_APP_ID }}" not in text:
        violations.append(
            f"{workflow}: the state-writer token mint must use vars.GITFORGEOPS_STATE_APP_ID"
        )
    return violations


def workflow_name_violations(workflow: str, text: str, expected: str) -> list[str]:
    if text.startswith(f"name: {expected}\n"):
        return []
    return [f"{workflow}: workflow name must remain exactly {expected!r}"]


def installer_step_auth_violations(workflow: str, text: str) -> list[str]:
    installer_steps = [
        step
        for step in text.split("\n      - name: ")
        if "install-ferrum-edge.sh" in step
    ]
    if any("GITHUB_TOKEN: ${{ github.token }}" not in step for step in installer_steps):
        return [
            f"{workflow}: every validator download step must use the authenticated GitHub asset API"
        ]
    return []


_TRUSTED_INSTALLER_COMMAND_RE = re.compile(
    r"bash trusted-validator/\.github/scripts/install-ferrum-edge\.sh "
    r"\S+ \.github/ferrum-edge-checksums\.txt"
)


def untrusted_pr_installer_violations(text: str) -> list[str]:
    """Keep the PR token out of scripts supplied by the candidate checkout.

    The validator download step hands `GITHUB_TOKEN` to the installer so the
    release-asset API call is authenticated. Running that installer from the
    pull request's own checkout would hand the token to a script the pull
    request wrote, so the code comes from the protected default branch.

    The *allowlist* deliberately still comes from the candidate. A pull
    request that refreshes the validator pin has to be validated against the
    allowlist it is adding, or the pin could never be refreshed without first
    merging an unvalidated change. The residual risk is bounded: the trusted
    installer still requires the publisher's own checksum file to match the
    bytes it downloaded from `ferrum-edge/ferrum-edge`, so a hostile allowlist
    can at most approve a *different genuine upstream build* rather than
    attacker-supplied bytes, and this job holds no secret beyond a read-only
    token and already runs the pull request's own Cargo build scripts. Every
    privileged consumer (`trusted-pr-review.yml`, `apply-on-merge.yml`) uses
    the trusted allowlist instead.
    """
    violations: list[str] = []

    checkout = named_step(text, "Check out trusted validator installer")
    if checkout is None:
        violations.append(
            "validate-pr.yml: the validator installer must come from a protected "
            "default-branch checkout"
        )
    else:
        for required in (
            "ref: ${{ github.event.repository.default_branch }}",
            "path: trusted-validator",
        ):
            if required not in checkout:
                violations.append(
                    f"validate-pr.yml: trusted validator checkout is missing {required!r}"
                )

    install = named_step(text, "Download verified ferrum-edge binary")
    if install is None:
        violations.append("validate-pr.yml: the validator download step is missing")
        return violations

    # Collapse YAML line continuations so the assertion reads the argv the
    # step actually runs rather than the way it happens to be wrapped. A
    # prose mention of the allowlist in a comment cannot satisfy it.
    command = " ".join(install.replace("\\\n", " ").split())
    if not _TRUSTED_INSTALLER_COMMAND_RE.search(command):
        violations.append(
            "validate-pr.yml: the trusted installer must run with the candidate's "
            "reviewed digest allowlist as its second argument"
        )
    if "bash .github/scripts/install-ferrum-edge.sh" in text:
        violations.append(
            "validate-pr.yml: candidate-checkout installer must not receive the GitHub token"
        )
    return violations


_JOB_BOUNDARY_RE = re.compile(r"^ {0,2}(?!#)\S", re.MULTILINE)


def workflow_job(text: str, job: str) -> str:
    """Read one conventionally indented job; duplicate/missing jobs fail closed.

    The body ends at the next line indented two spaces or less that is not
    a comment (as in `workflow_jobs`): a two-space comment must not end the
    job early, or a job-level `if:`/`continue-on-error:` written after it
    would be invisible to every check reading the job while GitHub still
    applies it.
    """
    matches = list(re.finditer(rf"^  {re.escape(job)}:\n", text, re.MULTILINE))
    if len(matches) != 1:
        return ""
    return _JOB_BOUNDARY_RE.split(text[matches[0].end():], maxsplit=1)[0]


_STEP_BOUNDARY_RE = re.compile(r"^      - ", re.MULTILINE)


def policy_step(job: str, name: str) -> list[str]:
    """Require one real step, excluding comments and adjacent unnamed steps.

    These security steps intentionally have a narrow, reviewed shape. Exact
    lines prevent a commented invocation, conditional, alternate shell, early
    exit or swallowed failure from satisfying the executable contract.
    """
    steps = [
        step
        for step in _STEP_BOUNDARY_RE.split(job)[1:]
        if step.startswith(f"name: {name}\n")
    ]
    if len(steps) != 1:
        return []
    return [
        line.split("#", 1)[0].rstrip()
        for line in steps[0].splitlines()
        if line.split("#", 1)[0].strip()
    ]


def trusted_validator_probe_violations(text: str) -> list[str]:
    """Candidate digests must pass trusted code AND its script-relative fixture."""
    violations: list[str] = []
    for job_name, checkout_name, install_name in (
        (
            "validate",
            "Check out trusted validator installer",
            "Download verified ferrum-edge binary",
        ),
        (
            "validator-pairing",
            "Check out trusted pairing installer",
            "Download pairing validator",
        ),
    ):
        job = workflow_job(text, job_name)
        prefix = f"validate-pr.yml: {job_name}"
        checkout = policy_step(job, checkout_name)
        if (
            len(checkout) != 6
            or not checkout[1].startswith("        uses: actions/checkout@")
            or checkout[2:] != [
                "        with:",
                "          ref: ${{ github.event.repository.default_branch }}",
                "          path: trusted-validator",
                "          persist-credentials: false",
            ]
        ):
            violations.append(
                f"{prefix} requires an unconditional protected default-branch checkout"
            )
        install = policy_step(job, install_name)
        if install != [
            f"name: {install_name}",
            "        env:",
            "          GITHUB_TOKEN: ${{ github.token }}",
            "        run: |",
            "          bash trusted-validator/.github/scripts/install-ferrum-edge.sh \\",
            '            "$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge" \\',
            "            .github/ferrum-edge-checksums.txt",
        ]:
            violations.append(
                f"{prefix} must install with trusted code and the candidate allowlist"
            )
        probe_name = "Require resource-label compatibility"
        if policy_step(job, probe_name) != [
            f"name: {probe_name}",
            "        run: |",
            "          bash trusted-validator/.github/scripts/check-validator-resource-labels.sh \\",
            '            "$RUNNER_TEMP/gitforgeops-validator-bin/ferrum-edge"',
        ]:
            violations.append(
                f"{prefix} must run the trusted resource-label probe without a bypass or token"
            )
        if not (
            0 <= job.find(f"- name: {checkout_name}")
            < job.find(f"- name: {install_name}")
            < job.find(f"- name: {probe_name}")
        ):
            violations.append(f"{prefix} must check out, install, then probe the validator")
    return violations


_CARGO_INSTALL_RE = re.compile(r"\bcargo\s+(?:install|binstall)\b")


def cargo_audit_install_violations(text: str) -> list[str]:
    """Pin the installer and manifest-backed tool; never restore an executable."""
    job = workflow_job(text, "security-cargo-audit")
    violations: list[str] = []
    install_step = policy_step(job, "Install cargo-audit")
    allowed_action_lines = {f"        uses: {action}" for action in CARGO_AUDIT_ACTIONS}
    if (
        len(install_step) != 6
        or install_step[0] != "name: Install cargo-audit"
        or install_step[1] not in allowed_action_lines
        or install_step[2:] != [
            "        with:",
            "          tool: cargo-audit@0.22.1",
            "          checksum: true",
            "          fallback: none",
        ]
    ):
        violations.append(
            "security.yml: cargo-audit 0.22.1 must use the reviewed install-action "
            "with checksums, no fallback, and no conditional or failure bypass"
        )
    if any("cache" in reference.lower() for reference in USES.findall(job)):
        violations.append("security.yml: cargo-audit must not restore the old executable cache")
    if _CARGO_INSTALL_RE.search(job):
        violations.append("security.yml: cargo-audit must not use a registry install fallback")
    if not (
        0 <= job.find("- name: Install cargo-audit")
        < job.find("- name: Enforce cargo audit policy")
    ):
        violations.append("security.yml: install cargo-audit before enforcing its policy")
    return violations


_PUSH_TRIGGER_BLOCK_RE = re.compile(r"^  push:\n((?:^    .*\n)*)", re.MULTILINE)
_PUSH_PATHS_LIST_RE = re.compile(r"^    paths:\n((?:^      - .*\n)*)", re.MULTILINE)


def security_push_trigger_violations(text: str) -> list[str]:
    """Keep post-merge checks for policy-only changes, independently of PRs."""
    match = _PUSH_TRIGGER_BLOCK_RE.search(text)
    if match is None:
        return ["security.yml: push trigger is missing"]
    body = match.group(1)
    violations: list[str] = []
    if "    branches: [main]\n" not in body:
        violations.append("security.yml: push trigger must target protected main")
    paths = _PUSH_PATHS_LIST_RE.search(body)
    entries = (
        [] if paths is None else [
            line[8:].split("#", 1)[0].strip().strip("'\"")
            for line in paths.group(1).splitlines()
        ]
    )
    for path in SECURITY_PUSH_POLICY_PATHS:
        if path not in entries:
            violations.append(f"security.yml: push paths must explicitly include {path}")
    if "paths-ignore:" in body or any(entry.startswith("!") for entry in entries):
        violations.append("security.yml: push paths must not exclude policy inputs")
    return violations


# The exact triggers `security.yml` may carry. `security-cargo-audit` is a
# required context defined by this workflow: the organization ruleset runs
# `main`'s copy on pull requests, but a merged edit becomes `main`'s copy, and
# without the ruleset the pull request's own copy runs. The pinned job switches
# on `github.event_name`. An added trigger — `workflow_dispatch:` above all —
# would run that candidate copy outside `pull_request`, take the `else` branch
# and post a second result under a required check name from a run no rule
# reviewed. So the trigger list is part of the pinned shape.
SECURITY_TRIGGERS = ("pull_request", "push", "schedule")
SECURITY_PULL_REQUEST_SHAPE = {
    "types": ["opened", "synchronize", "reopened", "edited"],
    "branches": ["main"],
}
SECURITY_PUSH_BRANCHES = ["main"]


def security_trigger_violations(text: str) -> list[str]:
    """`security.yml` may run on exactly the reviewed triggers.

    Read from the strict workflow reader, so the checked list is the one the
    runner acts on. The required `security-cargo-audit` job switches on
    `github.event_name`, so an extra trigger would run the candidate's own copy of the workflow on an
    event this policy never reviewed and post another check run under the
    required name. Pin the key set, the pull request types and branch, and the
    push branch.
    """
    try:
        document = parse_workflow(text)
    except WorkflowSyntaxError as error:
        return [
            "security.yml: the trigger list must be in the YAML subset the "
            f"policy reads: {error}"
        ]
    candidates = [value for key, value in document.items() if key.casefold() == "on"]
    if len(candidates) != 1 or not isinstance(candidates[0], dict):
        return ["security.yml: the workflow must declare exactly one `on:` mapping"]
    triggers = candidates[0]
    violations: list[str] = []
    for found in triggers:
        if found.casefold() not in {name.casefold() for name in SECURITY_TRIGGERS}:
            violations.append(
                f"security.yml: the trigger {found!r} is not reviewed; the only "
                f"reviewed triggers are {', '.join(SECURITY_TRIGGERS)}"
            )
    spelled = {found.casefold(): found for found in triggers}
    for name in SECURITY_TRIGGERS:
        if name.casefold() not in spelled:
            violations.append(f"security.yml: the reviewed trigger {name!r} is missing")
    pull_request = triggers.get(spelled.get("pull_request", ""))
    if pull_request is not None and pull_request != SECURITY_PULL_REQUEST_SHAPE:
        violations.append(
            "security.yml: pull_request must keep its reviewed types and branch; "
            f"expected {SECURITY_PULL_REQUEST_SHAPE!r}, found {pull_request!r}"
        )
    push = triggers.get(spelled.get("push", ""))
    if isinstance(push, dict) and push.get("branches") != SECURITY_PUSH_BRANCHES:
        violations.append(
            "security.yml: push must keep its reviewed branch; "
            f"expected {SECURITY_PUSH_BRANCHES!r}, found {push.get('branches')!r}"
        )
    return violations


def allowlisted_validator_digests(text: str) -> list[str]:
    """Return every approved validator digest, in file order."""
    digests: list[str] = []
    for line in text.splitlines():
        record = line.split("#", 1)[0].strip()
        match = DIGEST_ENTRY.fullmatch(record) if record else None
        if match is not None:
            digests.append(match.group(1))
    return digests


def digest_allowlist_violations(text: str) -> list[str]:
    """The validator is pinned by content, so the allowlist must stay exact.

    One `<sha256>  <asset>` record per approved build, comments allowed, and no
    locator fields: a new version tag is a new candidate, but the pin remains
    the digest. Tags name the candidate; content is the trust anchor.
    """
    violations: list[str] = []
    digests: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        record = line.split("#", 1)[0].strip()
        if not record:
            continue
        match = DIGEST_ENTRY.fullmatch(record)
        if match is None:
            violations.append(
                f"ferrum-edge-checksums.txt:{number}: entry must be exactly "
                f"'<64 lowercase hex sha256>  {VALIDATOR_ASSET}' plus an optional '# comment'"
            )
            continue
        digests.append(match.group(1))
    if not digests:
        violations.append(
            "ferrum-edge-checksums.txt must approve at least one validator digest"
        )
    if len(set(digests)) != len(digests):
        violations.append(
            "ferrum-edge-checksums.txt must not repeat an approved validator digest"
        )
    return violations


def validator_locator_violations(texts: list[str]) -> list[str]:
    """Reject any attempt to re-pin the validator by a mutable locator."""
    joined = "\n".join(texts)
    violations: list[str] = []
    if "FERRUM_EDGE_SHA256" in joined:
        violations.append(
            "workflows must not replace the checked-in validator digest with a mutable variable"
        )
    if "FERRUM_EDGE_VERSION" in joined:
        violations.append(
            "workflows must not select the validator by release identity; the reviewed digest allowlist is the pin"
        )
    return violations


# GHSA-x5m2-4555-q4cr. The supply-chain verdict comes from a
# `pull_request_target` workflow, which GitHub always loads from the protected
# default branch: the pull request under review cannot edit the job that
# judges it. It can propose a new shape for LATER pull requests, and that
# proposal is held to the shape below by the protected checker before merge.
SUPPLY_CHAIN_POLICY_WORKFLOW = "supply-chain-policy.yml"
SUPPLY_CHAIN_POLICY_PATH = f".github/workflows/{SUPPLY_CHAIN_POLICY_WORKFLOW}"
SUPPLY_CHAIN_POLICY_JOB = "trusted-supply-chain-policy"
# The checker runs from the protected checkout, isolated, with the candidate
# as `--root`. The working directory is the workspace, never the candidate.
SUPPLY_CHAIN_POLICY_INVOCATION = (
    "python3 -I base/.github/scripts/check_supply_chain.py --root candidate"
)
PINNED_ACTION_COMMIT = "<40-hex commit>"
# Every non-comment line of the workflow, in order, with trailing comments
# dropped. Exact rather than substring: an added key — `env:` (bash reads
# `BASH_ENV` before the first command), `defaults:` (a working directory
# inside the candidate), `if:` (a skipped required job reports success), a
# second trigger, a write permission, `secrets`, an environment, another step —
# is a different line list. The action commit is the only free part, so
# Dependabot can still bump it; the repository-wide rule requires 40 hex.
# Deliberate trade-off: any 40-hex commit is accepted here, including one
# GitHub resolves through a fork of `actions/checkout`, so a commit change to
# this file needs the same exact-head review as any other workflow change.
SUPPLY_CHAIN_POLICY_SHAPE = (
    "name: GitForgeOps Supply-Chain Policy",
    "on:",
    "  pull_request_target:",
    "    types: [opened, synchronize, reopened, edited]",
    "    branches: [main]",
    "permissions:",
    "  contents: read",
    "concurrency:",
    "  group: trusted-supply-chain-policy-${{ github.event.pull_request.number }}",
    "  cancel-in-progress: true",
    "jobs:",
    f"  {SUPPLY_CHAIN_POLICY_JOB}:",
    "    runs-on: ubuntu-26.04",
    "    timeout-minutes: 10",
    "    steps:",
    "      - name: Check out protected supply-chain policy",
    f"        uses: actions/checkout@{PINNED_ACTION_COMMIT}",
    "        with:",
    "          ref: ${{ github.event.repository.default_branch }}",
    "          path: base",
    "          persist-credentials: false",
    "      - name: Check out candidate as policy data",
    f"        uses: actions/checkout@{PINNED_ACTION_COMMIT}",
    "        with:",
    "          repository: ${{ github.event.pull_request.head.repo.full_name }}",
    "          ref: ${{ github.event.pull_request.head.sha }}",
    "          path: candidate",
    "          persist-credentials: false",
    "          allow-unsafe-pr-checkout: true",
    "      - name: Judge candidate with protected supply-chain policy",
    f"        run: {SUPPLY_CHAIN_POLICY_INVOCATION}",
)
# `actions/checkout` (v7.0.1, and v6.1.0 / v5.1.0 / v4.4.0 on the older major
# lines) refuses, in a `pull_request_target` or `workflow_run` run, to check
# out a fork pull request's head or merge commit unless the step sets this
# input. A same-repository head is never refused. The candidate checkout above
# is data for the protected checker under `python3 -I` and nothing in it runs,
# so it opts in: without it every fork pull request fails this required
# check at checkout. `unsafe_pr_checkout_violations` admits the input nowhere
# else.
UNSAFE_PR_CHECKOUT_INPUT = "allow-unsafe-pr-checkout"
# The pinned shape above requires the opt-in on the candidate checkout and
# nowhere else (the contract step of the expand/contract pair that added it).
assert SUPPLY_CHAIN_POLICY_SHAPE.count(f"          {UNSAFE_PR_CHECKOUT_INPUT}: true") == 1
assert SUPPLY_CHAIN_POLICY_SHAPE[
    SUPPLY_CHAIN_POLICY_SHAPE.index("          path: candidate") + 2
] == f"          {UNSAFE_PR_CHECKOUT_INPUT}: true"
_PINNED_USES = re.compile(r"^(\s*(?:-\s+)?uses:\s*[^@\s]+)@[0-9a-f]{40}$")
# YAML starts a comment at a `#` preceded by whitespace. A `#` glued to a
# value is part of it, so it is kept and the line no longer matches. A
# lookbehind rather than `\s+#`: a long run of blanks with no `#` must not
# backtrack quadratically on candidate input.
_TRAILING_COMMENT = re.compile(r"(?<=[ \t])#.*$")


def policy_workflow_shape(text: str) -> list[str]:
    """The non-comment lines of a workflow, with action commits normalized."""
    shape: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        line = _TRAILING_COMMENT.sub("", line).rstrip()
        shape.append(_PINNED_USES.sub(rf"\1@{PINNED_ACTION_COMMIT}", line))
    return shape


def supply_chain_policy_shape_violations(text: str) -> list[str]:
    """The trusted policy workflow must keep exactly its reviewed shape."""
    shape = policy_workflow_shape(text)
    expected = list(SUPPLY_CHAIN_POLICY_SHAPE)
    if shape == expected:
        return []
    index = next(
        (
            position
            for position, (found, wanted) in enumerate(zip(shape, expected))
            if found != wanted
        ),
        min(len(shape), len(expected)),
    )
    wanted = expected[index].strip() if index < len(expected) else "<end of file>"
    found = shape[index].strip() if index < len(shape) else "<end of file>"
    return [
        f"{SUPPLY_CHAIN_POLICY_WORKFLOW}: the trusted policy workflow must keep its "
        "pinned shape (pull_request_target only, contents: read, no secrets or "
        "environment, the candidate checked out as data, and exactly "
        f"{SUPPLY_CHAIN_POLICY_INVOCATION!r}); non-comment line {index + 1} "
        f"should be {wanted!r}, found {found!r}"
    ]


def supply_chain_policy_workflow_violations(root: Path) -> list[str]:
    """The `pull_request_target` policy workflow must exist and keep its shape."""
    path = root / SUPPLY_CHAIN_POLICY_PATH
    if path.is_symlink() or not path.is_file():
        return [
            f"{SUPPLY_CHAIN_POLICY_WORKFLOW}: the trusted supply-chain policy "
            "workflow must remain a regular file"
        ]
    return supply_chain_policy_shape_violations(path.read_text(encoding="utf-8"))


# The only step that may opt in to checking out fork pull request code: the
# candidate data checkout of the `pull_request_target` policy workflow, which
# feeds a protected-branch validator run under `python3 -I` from a separate
# default-branch checkout. An exact `with:` mapping, so the opt-in cannot move
# to a checkout that persists credentials or lands in the workspace root, where
# later steps run.
UNSAFE_PR_CHECKOUT_STEPS = {
    SUPPLY_CHAIN_POLICY_PATH: {
        "repository": "${{ github.event.pull_request.head.repo.full_name }}",
        "ref": "${{ github.event.pull_request.head.sha }}",
        "path": "candidate",
        "persist-credentials": "false",
        UNSAFE_PR_CHECKOUT_INPUT: "true",
    },
}


def _mappings_with_key(node, name: str):
    """Every mapping (at any depth) holding `name` as a key, in any case."""
    if isinstance(node, dict):
        if any(str(key).casefold() == name for key in node):
            yield node
        for value in node.values():
            yield from _mappings_with_key(value, name)
    elif isinstance(node, list):
        for item in node:
            yield from _mappings_with_key(item, name)


def unsafe_pr_checkout_violations(relative: str, document: dict) -> list[str]:
    """`allow-unsafe-pr-checkout` only on a reviewed candidate data checkout.

    `relative` is the workflow or local action path relative to the root.
    """
    holders = [
        mapping
        for mapping in _mappings_with_key(document, UNSAFE_PR_CHECKOUT_INPUT)
    ]
    if not holders:
        return []
    allowed = UNSAFE_PR_CHECKOUT_STEPS.get(relative)
    refusal = (
        f"{relative}: `{UNSAFE_PR_CHECKOUT_INPUT}` is admitted only on the candidate "
        "data checkout of supply-chain-policy.yml, with "
        f"exactly {{repository, ref, path, persist-credentials: false, "
        f"{UNSAFE_PR_CHECKOUT_INPUT}: true}}"
    )
    if allowed is None or len(holders) != 1:
        return [refusal]
    with_block = holders[0]
    steps = [
        step
        for jobs in (value for key, value in document.items() if str(key).casefold() == "jobs")
        if isinstance(jobs, dict)
        for job in jobs.values()
        if isinstance(job, dict)
        for key, job_steps in job.items()
        if str(key).casefold() == "steps" and isinstance(job_steps, list)
        for step in job_steps
        if isinstance(step, dict)
    ]
    owner = next((step for step in steps if step.get("with") is with_block), None)
    uses = owner.get("uses") if owner is not None else None
    if (
        owner is None
        or not isinstance(uses, str)
        or uses.split("@", 1)[0].casefold() != "actions/checkout"
        or set(owner) - {"name", "uses", "with"}
        or with_block != allowed
    ):
        return [refusal]
    return []


def candidate_tree_violations(root: Path) -> list[str]:
    """Every path in the judged tree must be a plain file, a directory, or a
    symlink that stays inside the tree.

    The policy job lays the protected checkout out beside the candidate
    (`base/` next to `candidate/`), and every other workflow runs the same
    tree at the workspace root. A link that is absolute or climbs above the
    tree root therefore reads one file here and a different one everywhere
    else: `.github/scripts` pointing at the workspace's `base/.github/scripts`
    shows this check the protected scripts while later runs execute the pull
    request's own copy. A relative target is followed component by component
    from the link's directory: it may not pass through another link (the
    kernel would take `..` of that link's target, not of its name), and it may
    not climb above the tree root, even to come back in, so `../candidate/x`
    cannot re-enter this layout through the directory name. The resolved
    target is checked too, for chains of links. Every path
    component is visited without following a link, and nothing is read until
    the walk passes. Devices, FIFOs and sockets are refused, since reading
    one can hang or exhaust the job. `.git` directories are the checkout's own
    metadata and are skipped.

    `root` is taken as given, before any resolution, so a root that is itself
    a symlink is refused rather than silently followed.
    """
    if root.is_symlink() or not root.is_dir():
        return [f"{root}: the tree under review must be a real directory"]
    real_root = Path(os.path.realpath(root))
    violations: list[str] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(directory)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (name == ".git" and not (here / name).is_symlink())
        )
        for name in sorted(dirnames + filenames):
            path = here / name
            relative = path.relative_to(root).as_posix()
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                target = os.readlink(path)
                through = None if os.path.isabs(target) else _link_traversal(root, path, target)
                resolved = Path(os.path.realpath(path))
                if through is not None:
                    violations.append(
                        f"{relative}: symlink target passes through another "
                        f"symlink ({through}); only a direct path inside the tree "
                        "resolves the same everywhere"
                    )
                elif (
                    os.path.isabs(target)
                    or _link_climbs(root, path, target)
                    or not (resolved == real_root or resolved.is_relative_to(real_root))
                ):
                    violations.append(
                        f"{relative}: symlink leaves the tree under review "
                        f"({target!r}); it would resolve differently in the "
                        "policy job and in the workflows that run this tree"
                    )
                elif not os.path.exists(path):
                    violations.append(
                        f"{relative}: symlink does not resolve ({target!r})"
                    )
            elif not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                violations.append(
                    f"{relative}: only regular files, directories and in-tree "
                    "symlinks may be reviewed; this is a special file"
                )
    return violations


def _link_climbs(root: Path, path: Path, target: str) -> bool:
    """Whether a relative link target climbs above the tree root, even to return."""
    parts = list(path.parent.relative_to(root).parts)
    for component in target.split("/"):
        if component == "..":
            if not parts:
                return True
            parts.pop()
        elif component not in ("", "."):
            parts.append(component)
    return False


def _link_traversal(root: Path, path: Path, target: str) -> str | None:
    """The first intermediate component of a link target that is itself a link.

    Each prefix of the target, followed from the link's directory, is
    `lstat`-ed; only the final component may be a link (a chain, which the
    walk judges on its own). With no link in between, the text names exactly
    the path the kernel resolves, in every checkout layout.
    """
    parts = list(path.parent.relative_to(root).parts)
    components = [part for part in target.split("/") if part not in ("", ".")]
    for component in components[:-1]:
        if component == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(component)
        prefix = root.joinpath(*parts)
        try:
            if stat.S_ISLNK(os.lstat(prefix).st_mode):
                return "/".join(parts)
        except OSError:
            return None
    return None


# ---------------------------------------------------------------------------
# Strict workflow reader
# ---------------------------------------------------------------------------
# GHSA-x5m2-4555-q4cr. Rules that pattern-match YAML text stay evadable: YAML
# spells one key or value many ways (an indented root, explicit `? key`,
# anchors, aliases, tags, merge keys, flow mappings). So every workflow under
# `.github/workflows/` must be written in a small, unambiguous subset of YAML
# that this stdlib-only reader turns into dicts, lists and strings, and the
# check-name, permission and action-pin rules read that structure. Anything
# outside the subset is a violation reported before any rule runs: a spelling
# this reader does not know cannot carry a meaning past it. A local action a
# workflow runs is held to the same subset (see Local actions).
#
# The subset:
# - top-level keys at column 0, indentation by spaces only, block mappings and
#   block sequences (a sequence nested under a key is indented below it);
# - keys are plain `[A-Za-z0-9_-]+` and unique within their mapping;
# - scalars are plain, single-quoted or double-quoted, each on one line;
# - a block scalar (`|` or `>`, optional `-`/`+`) only as the value of a key in
#   `BLOCK_SCALAR_KEYS`, and a folded one (`>`) only under `FOLDED_SCALAR_KEYS`;
# - a one-line flow sequence of scalars only as the value of a key in
#   `FLOW_SEQUENCE_KEYS` (`branches: [main]`); never a flow mapping;
# - nowhere: anchors, aliases, tags, explicit keys, merge keys, directives,
#   document markers other than one leading `---`, tabs outside block
#   scalars, a byte-order mark, control characters or Unicode line breaks.


class WorkflowSyntaxError(ValueError):
    """A workflow uses YAML outside the subset the policy can read."""


BLOCK_SCALAR_KEYS = frozenset(
    {"run", "script", "body", "description", "if", "path", "restore-keys", "images", "tags"}
)
# A folded scalar (`>`, `>-`, `>+`) only as the value of these keys. YAML keeps
# a line break around a blank or more-indented line of a folded scalar, and
# this reader joins every line with one space, so for `run:` the policy would
# read one shell line where bash runs several: `echo ok #`, a blank line, then
# an env-file write is a comment here and a command on the runner. An `if:`
# expression reads the same either way and runs no shell.
FOLDED_SCALAR_KEYS = frozenset({"if"})
FLOW_SEQUENCE_KEYS = frozenset(
    {
        "branches",
        "branches-ignore",
        "tags",
        "tags-ignore",
        "paths",
        "paths-ignore",
        "types",
        "needs",
        "workflows",
    }
)
_WORKFLOW_KEY = re.compile(r"([A-Za-z0-9_-]+):(?: +(.*))?")
_FORBIDDEN_WORKFLOW_CHARACTER = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f  ﻿]"
)
_BLOCK_SCALAR_HEADERS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})
# Characters that would begin something other than a plain scalar.
_PLAIN_START = frozenset("&*!|>{}[],#'\"%@`")
_DOUBLE_QUOTED_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": " ",
    "P": " ",
}
_HEX_ESCAPE_WIDTHS = {"x": 2, "u": 4, "U": 8}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _cut_comment(text: str) -> str:
    """Drop a comment: YAML starts one at a `#` that follows a space."""
    position = text.find(" #")
    return (text if position < 0 else text[:position]).rstrip(" ")


class _WorkflowReader:
    def __init__(self, text: str) -> None:
        forbidden = _FORBIDDEN_WORKFLOW_CHARACTER.search(text)
        if forbidden is not None:
            line = text.count("\n", 0, forbidden.start()) + 1
            raise WorkflowSyntaxError(
                f"line {line}: character U+{ord(forbidden.group()):04X} is not "
                "allowed (byte-order mark, control character or line separator)"
            )
        self.lines = text.split("\n")
        self.index = 0

    def fail(self, message: str) -> None:
        raise WorkflowSyntaxError(f"line {self.index + 1}: {message}")

    def next_indent(self) -> int | None:
        """Skip blank and comment lines; the next line's indentation."""
        while self.index < len(self.lines):
            line = self.lines[self.index]
            content = line.lstrip(" ")
            if not content or content.startswith("#"):
                self.index += 1
                continue
            if "\t" in line:
                self.fail("tabs are only allowed inside block scalars")
            return len(line) - len(content)
        return None

    def document(self) -> dict:
        indent = self.next_indent()
        if indent == 0 and self.lines[self.index].rstrip(" ") == "---":
            self.index += 1
            indent = self.next_indent()
        if indent is None:
            return {}
        if indent != 0:
            self.fail("the top-level mapping must start at column 0")
        root = self.mapping(0)
        if self.next_indent() is not None:
            self.fail("unexpected content after the top-level mapping")
        return root

    def block_node(self, indent: int):
        content = self.lines[self.index][indent:].rstrip(" ")
        if content == "-" or content.startswith("- "):
            return self.sequence(indent)
        return self.mapping(indent)

    def mapping(self, indent: int) -> dict:
        result: dict = {}
        while True:
            current = self.next_indent()
            if current is None or current < indent:
                return result
            if current > indent:
                self.fail("unexpected indentation")
            content = self.lines[self.index][indent:].rstrip(" ")
            match = _WORKFLOW_KEY.fullmatch(content)
            if match is None:
                self.fail(
                    "expected a plain `key:`; quoted, explicit (`?`), anchored, "
                    "tagged, aliased and merge keys are not supported"
                )
            key = match.group(1)
            if key in result:
                self.fail(f"duplicate key {key!r}")
            result[key] = self.value(key, match.group(2) or "", indent)

    def value(self, key: str, rest: str, indent: int):
        """The value of the key on the current line; leaves the reader after it."""
        if not rest or rest.startswith("#"):
            self.index += 1
            nested = self.next_indent()
            if nested is None or nested <= indent:
                return None
            return self.block_node(nested)
        if rest[0] in "|>":
            if key not in BLOCK_SCALAR_KEYS:
                self.fail(f"a block scalar is not accepted as the value of {key!r}")
            if _cut_comment(rest) not in _BLOCK_SCALAR_HEADERS:
                self.fail("a block scalar header must be one of | |- |+ > >- >+")
            if rest[0] == ">" and key not in FOLDED_SCALAR_KEYS:
                self.fail(
                    f"a folded block scalar (`>`) is not accepted as the value of {key!r}; "
                    "use a literal block scalar (`|`)"
                )
            self.index += 1
            return self.block_scalar(indent, folded=rest[0] == ">")
        if rest[0] == "[":
            if key not in FLOW_SEQUENCE_KEYS:
                self.fail(f"a flow sequence is not accepted as the value of {key!r}")
            result = self.flow_sequence(rest)
        else:
            result = self.scalar(rest)
        self.index += 1
        nested = self.next_indent()
        if nested is not None and nested > indent:
            self.fail("a value may not continue on the next line")
        return result

    def sequence(self, indent: int) -> list:
        items: list = []
        while True:
            current = self.next_indent()
            if current is None or current < indent:
                return items
            if current > indent:
                self.fail("unexpected indentation")
            line = self.lines[self.index].rstrip(" ")
            content = line[indent:]
            if content != "-" and not content.startswith("- "):
                return items
            rest = content[1:].lstrip(" ")
            if not rest or rest.startswith("#"):
                self.index += 1
                nested = self.next_indent()
                items.append(
                    self.block_node(nested) if nested is not None and nested > indent else None
                )
                continue
            if rest == "-" or rest.startswith("- "):
                self.fail("nested compact sequences are not supported")
            if _WORKFLOW_KEY.fullmatch(rest):
                # A compact mapping: read it as a mapping at its first key's column.
                column = len(line) - len(rest)
                self.lines[self.index] = " " * column + rest
                items.append(self.mapping(column))
                continue
            if rest[0] in "|>[":
                self.fail("a sequence item must be a scalar or a mapping")
            items.append(self.scalar(rest))
            self.index += 1
            nested = self.next_indent()
            if nested is not None and nested > indent:
                self.fail("a value may not continue on the next line")

    def scalar(self, text: str) -> str:
        if text[0] in "'\"":
            value, end = self.quoted(text)
            remainder = text[end:]
            if remainder and not (
                remainder[0] == " " and remainder.lstrip(" ")[:1] in ("", "#")
            ):
                self.fail("unexpected text after a quoted scalar")
            return value
        value = _cut_comment(text)
        self.check_plain(value)
        return value

    def check_plain(self, value: str) -> None:
        if (
            not value
            or value[0] in _PLAIN_START
            or (value[0] in "-?:" and value[1:2] in ("", " "))
        ):
            self.fail(
                f"{value[:20]!r} does not start a plain scalar; anchors, aliases, "
                "tags and flow mappings are not supported"
            )
        if ": " in value or value.endswith(":"):
            self.fail("a plain scalar may not contain ': '; quote it")

    def quoted(self, text: str) -> tuple[str, int]:
        quote = text[0]
        out: list[str] = []
        position = 1
        while position < len(text):
            character = text[position]
            if quote == "'":
                if character == "'":
                    if text[position + 1:position + 2] == "'":
                        out.append("'")
                        position += 2
                        continue
                    return "".join(out), position + 1
                out.append(character)
                position += 1
                continue
            if character == '"':
                return "".join(out), position + 1
            if character != "\\":
                out.append(character)
                position += 1
                continue
            code = text[position + 1:position + 2]
            if code in _HEX_ESCAPE_WIDTHS:
                digits = text[position + 2:position + 2 + _HEX_ESCAPE_WIDTHS[code]]
                if len(digits) != _HEX_ESCAPE_WIDTHS[code] or not set(digits) <= _HEX_DIGITS:
                    self.fail("malformed escape in a double-quoted scalar")
                point = int(digits, 16)
                if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
                    self.fail("escape names no Unicode scalar value")
                out.append(chr(point))
                position += 2 + len(digits)
                continue
            if code not in _DOUBLE_QUOTED_ESCAPES:
                self.fail("unsupported escape in a double-quoted scalar")
            out.append(_DOUBLE_QUOTED_ESCAPES[code])
            position += 2
        self.fail("a quoted scalar must close on its own line")
        raise AssertionError("unreachable")

    def flow_sequence(self, text: str) -> list[str]:
        """A one-line `[a, 'b', "c"]` of scalars; nothing nested."""
        items: list[str] = []
        position = self.skip_spaces(text, 1)
        if text[position:position + 1] == "]":
            position += 1
        else:
            while True:
                position = self.skip_spaces(text, position)
                if position < len(text) and text[position] in "'\"":
                    value, end = self.quoted(text[position:])
                    position += end
                else:
                    end = position
                    while end < len(text) and text[end] not in ",]":
                        end += 1
                    value = text[position:end].rstrip(" ")
                    if any(mark in value for mark in "[]{}") or " #" in value:
                        self.fail("a flow sequence item must be a plain or quoted scalar")
                    self.check_plain(value)
                    position = end
                items.append(value)
                position = self.skip_spaces(text, position)
                if position >= len(text):
                    self.fail("a flow sequence must close on its own line")
                if text[position] == ",":
                    position += 1
                    continue
                if text[position] != "]":
                    self.fail("expected ',' or ']' in a flow sequence")
                position += 1
                break
        remainder = text[position:]
        if remainder and not (
            remainder[0] == " " and remainder.lstrip(" ")[:1] in ("", "#")
        ):
            self.fail("unexpected text after a flow sequence")
        return items

    @staticmethod
    def skip_spaces(text: str, position: int) -> int:
        while text[position:position + 1] == " ":
            position += 1
        return position

    def block_scalar(self, indent: int, folded: bool) -> str:
        lines: list[str] = []
        content_indent: int | None = None
        while self.index < len(self.lines):
            line = self.lines[self.index]
            # YAML counts only spaces and tabs as blank; other Unicode
            # spaces are content.
            if not line.strip(" \t"):
                lines.append("")
                self.index += 1
                continue
            current = len(line) - len(line.lstrip(" "))
            if content_indent is None:
                if current <= indent:
                    break
                content_indent = current
            if current < content_indent:
                break
            lines.append(line[content_indent:])
            self.index += 1
        while lines and not lines[-1]:
            lines.pop()
        return (" " if folded else "\n").join(lines)


def parse_workflow(text: str) -> dict:
    """Read a workflow written in the policy's YAML subset, or raise."""
    return _WorkflowReader(text).document()


def _values_for_key(node, name: str):
    """Every value stored under `name` (any case), anywhere in a document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.casefold() == name:
                yield value
            yield from _values_for_key(value, name)
    elif isinstance(node, list):
        for item in node:
            yield from _values_for_key(item, name)


def workflow_action_references(document: dict) -> list[str]:
    """Every `uses:` value in a parsed workflow (steps and reusable jobs)."""
    return [
        value if isinstance(value, str) else repr(value)
        for value in _values_for_key(document, "uses")
    ]


# -- Workflow text fences: env-file channels and guarded bindings -------------
#
# These rules read workflow text: the parsed tree, with YAML comments dropped
# and quoted scalars decoded as GitHub decodes them. They pin the guarded steps
# exactly and ban the env-file channels everywhere else. They do not interpret
# what a command computes. A program a step invokes (the binary, a helper
# script, or Bash itself evaluating computed text such as `base64 -d | bash` or
# `eval "$text"`) can still write $GITHUB_ENV or rebind a variable, and no text
# rule can prove otherwise. Review of every workflow change, which the
# protected-definition check makes unavoidable, is the control for that.
# Within that scope the rules are exact pins and bans, with no shell lexer or
# expression renderer (#476).

# Env-file channels and shell startup files, in any scalar or key. Each binds a
# variable that a later step inherits without naming it there. The runner
# keeps every file-command file of a step in `_runner_file_commands`, named by
# command prefix plus one shared suffix, so `set_env_` and `add_path_` (and
# `save_state_`) spell GITHUB_ENV and GITHUB_PATH by another name. GITHUB_STATE
# names the `save_state_` file, and no step here needs it.
_FILE_CHANNEL = re.compile(
    r"github_env|github_path|github_state|bash_env"
    r"|_runner_file_commands|set_env_|add_path_|save_state_"
    r"|\bgithub\s*(?:\.\s*(?:env|path|output)\b|\[\s*(?:env|path|output)\s*\])"
)
# A redirect or `tee` into any other GitHub file channel. Steps may write only
# their outputs and the job summary.
_GITHUB_FILE_WRITE = re.compile(
    r"(?:>>?|>\||\btee\b[^\n;&|]*)\s*\$\{?github_(?!output\b|step_summary\b)[a-z0-9_]+"
)
# The output and summary files may be named only as a whole, unmodified
# expansion: an append (`>>`) or `tee -a` target, or the summary as a
# `--summary` argument. Any other use, such as `${GITHUB_OUTPUT/set_output_/x}`,
# `${GITHUB_OUTPUT%/*}` or `$(dirname "$GITHUB_OUTPUT")`, can derive the path of
# another file-command file from it.
_OUTPUT_FILE = re.compile(r"github_output|github_step_summary")
_PLAIN_OUTPUT_TARGET = re.compile(
    r"(?:>>[ \t]*|\btee[ \t]+-a[ \t]+)\$(?:\{(?:github_output|github_step_summary)\}"
    r"|(?:github_output|github_step_summary)\b)(?=[\s;&|)]|\Z)"
    r"|--summary[ \t]+\$(?:\{github_step_summary\}|github_step_summary\b)(?=[\s;&|)]|\Z)"
)
# Indirect expansion computes the name it reads; no text rule sees that name.
_INDIRECT_EXPANSION = re.compile(r"\$\{!")
# Keys of an `env:` mapping (any case) that change what a shell or the loader
# runs before a step's own script, or name a file destination GitHub would
# otherwise supply. `sh` reads ENV and Bash BASH_ENV; Bash imports a
# `BASH_FUNC_<name>%%` value as a function that shadows the command, and runs
# PS4 under SHELLOPTS/BASHOPTS xtrace; the dynamic loader's `LD_*` variables
# (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, ...) load other code into every
# dynamically linked program, so the whole prefix is refused.
_ENV_DESTINATION_KEYS = frozenset({
    "env", "bash_env", "shellopts", "bashopts", "ps4",
    "github_output", "github_step_summary", "github_state",
})
_ENV_DESTINATION_PREFIXES = ("bash_func_", "ld_")
_NAMED_GITHUB = re.compile(r"\bgithub\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*", re.IGNORECASE)
_INDEXED_GITHUB = re.compile(
    r"\bgithub(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*)*\s*\[", re.IGNORECASE
)
# Stands in for a `run:` interpolation when judging what it adjoins.
_RUN_SENTINEL = "\ue000"
_BUNDLE_SHARD_NAME = re.compile(BUNDLE_SECRET_PREFIX + r"(?:_[1-9][0-9]*)?")
# `gitforgeops):` is the commit subject `chore(gitforgeops):`; any other `)`
# after the name, as in `$(command -v gitforgeops) apply`, still counts.
_GITFORGEOPS_WORD = re.compile(r"(?<![\w.-])gitforgeops(?![\w/\[-])(?!\):)")


# Bash ANSI-C quoting spells a character by its code: `$'\x67'itforgeops` is
# `gitforgeops` and `$'GITHUB_\x45NV'` is `GITHUB_ENV`. Reading that needs a
# quote-state lexer, which #476 removed: outside quotes Bash reads
# `GITH\UB_ENV` as `GITHUB_ENV`, so decoding escapes outside a real `$'...'`
# span hides names that plain stripping finds. ANSI-C quoting is therefore not
# supported in workflows or the local actions they run: a scalar holding `$'`
# is refused, and `_scan_text` only strips quotes and backslashes.
_ANSI_C_QUOTING_REFUSAL = (
    "ANSI-C quoting (`$'...'`) is not supported in workflows or the local actions "
    "they run; it spells names by character code that no text rule decodes"
)


def _uses_ansi_c_quoting(text: str) -> bool:
    """Whether Bash can read `$'` in `text` once line continuations are joined."""
    return "$'" in text.replace("\\\n", "")


def _strip_shell_quotes_and_escapes(text: str) -> str:
    """Text with quotes, escapes and line continuations removed, preserving case."""
    return text.replace("\\\n", "").replace("$'", "'").replace('$"', '"').translate(
        str.maketrans("", "", "'\"\\")
    )


def _scan_text(text: str) -> str:
    """Casefolded shell text with quotes, escapes and continuations removed.

    Bash reads `GITHUB_""ENV`, `GITHUB_E\\NV`, `$'GITHUB_ENV'` and a name split
    by a backslash-newline as the same word, so every text rule judges this
    form. Escapes are stripped, never decoded; a scalar that uses ANSI-C
    quoting is refused instead (`_uses_ansi_c_quoting`). A name computed by
    expansion (`GITHUB_E${x}NV`) is program behavior.
    """
    return _strip_shell_quotes_and_escapes(text).casefold()


def pinned_run_matches(script: str, shape: tuple[str, ...]) -> bool:
    """Whether a `run:` script is exactly a pinned shape, apart from comment lines.

    Lines are compared without surrounding spaces and tabs. Between entries,
    blank lines and lines starting with `#` are dropped. That is sound only
    because every entry is a complete command: no entry opens a quote,
    here-document or continuation that a later entry closes, so a dropped line
    always sits where Bash reads a new command, and a `#` line there is a
    comment. An entry spanning several lines (one holding a newline) matches
    its lines consecutively, with nothing dropped inside it. A comment holding
    an expression is refused: GitHub renders it before Bash sees the `#`.
    """
    lines = [line.strip(" \t") for line in script.split("\n")]
    index = 0

    def skip_comments() -> bool:
        nonlocal index
        while index < len(lines) and (not lines[index] or lines[index].startswith("#")):
            if "${{" in lines[index]:
                return False
            index += 1
        return True

    for entry in shape:
        expected = entry.split("\n")
        if not skip_comments() or lines[index:index + len(expected)] != expected:
            return False
        index += len(expected)
    return skip_comments() and index == len(lines)


def _script_lines(script: str) -> list[str]:
    """A script's lines without surrounding spaces and tabs, blank and `#` lines dropped."""
    return [
        line for line in (line.strip(" \t") for line in script.split("\n"))
        if line and not line.startswith("#")
    ]


def _env_scopes(node: dict) -> list:
    return [value for key, value in node.items() if key.casefold() == "env"]


def _credential_handoff_refusal(workflow: str, document: dict, job: dict, step: dict) -> str | None:
    """Why a bundle-loader step is not the pinned hand-off, or None when it is."""
    shape = CREDENTIAL_HANDOFF_SHAPES.get(workflow)
    if shape is None:
        return "this workflow has no credential hand-off"
    if any(key in step for key in ("uses", "shell", "working-directory")):
        return "the hand-off runs the default shell in the workspace"
    if shape is APPLY_CREDENTIAL_HANDOFF_RUN and step.get("id") != APPLY_CREDENTIAL_HANDOFF_ID:
        return (
            f"the apply hand-off keeps id {APPLY_CREDENTIAL_HANDOFF_ID}, "
            "which Apply and Verify traffic read"
        )
    if any(key.casefold() == "defaults" for node in (document, job) for key in node):
        return "inherited run defaults may not change the hand-off's shell"
    environment = step.get("env")
    if not isinstance(environment, dict) or not all(
        isinstance(name, str) and _BUNDLE_SHARD_NAME.fullmatch(name)
        and value == f"${{{{ secrets.{name} }}}}"
        for name, value in environment.items()
    ):
        return "the hand-off env binds only credential-bundle shards, each to its own secret"
    drivers = {name.casefold() for name in CREDENTIAL_HANDOFF_DRIVERS}
    for scope in _env_scopes(document) + _env_scopes(job):
        if not isinstance(scope, dict) or drivers.intersection(key.casefold() for key in scope):
            return "workflow and job env may not bind " + ", ".join(CREDENTIAL_HANDOFF_DRIVERS)
    if not isinstance(step.get("run"), str) or not pinned_run_matches(step["run"], shape):
        return "the hand-off script must match its pinned shape"
    return None


_GITHUB_WORD_RE = re.compile(r"\bgithub\b", re.IGNORECASE)
_RUN_SENTINEL_ADJACENT_RE = re.compile(
    f"[a-z0-9_${{}}{_RUN_SENTINEL}]{_RUN_SENTINEL}|{_RUN_SENTINEL}[a-z0-9_{{}}]"
)


def workflow_channel_violations(workflow: str, document: dict) -> list[str]:
    """No workflow may write or rebind an env-file channel, except the pinned hand-off.

    Every key and scalar of every workflow is judged in `_scan_text` form, and
    shell comments count: GITHUB_ENV, GITHUB_PATH, GITHUB_STATE and BASH_ENV
    through quotes, backslashes and line continuations (a name computed by
    expansion is program behavior), the runner's file-command file names, the
    `github.env`/`github.path` contexts, a redirect or `tee` into any
    `$GITHUB_*` file other than GITHUB_OUTPUT and GITHUB_STEP_SUMMARY, any use
    of those two other than as a plain append or `tee -a` target (or the
    summary as a `--summary` argument), indirect expansion, and ANSI-C
    quoting (`$'`), which spells a name by character code. An `env:`
    mapping may not be computed, nor bind a shell startup or loader variable
    (`_ENV_DESTINATION_KEYS`, `BASH_FUNC_*`, `LD_*`) or a GitHub file
    destination.
    Expressions may reach the `github` context only through named dot
    properties, since an index or a whole-context conversion can compute a
    channel name, and a `run:` interpolation may not adjoin a name character
    once quotes are removed, where its rendered value would complete a name no
    rule saw spelled. The one exception is the `run:` of a credential hand-off
    that matches its pin.
    """
    violations: list[str] = []
    handoffs: dict[int, str | None] = {}
    jobs = document.get("jobs")
    for job in jobs.values() if isinstance(jobs, dict) else ():
        steps = job.get("steps") if isinstance(job, dict) else None
        for step in steps if isinstance(steps, list) else ():
            if isinstance(step, dict) and step.get("name") == BUNDLE_LOADER_STEP:
                handoffs[id(step)] = _credential_handoff_refusal(workflow, document, job, step)

    def check(value: str, key: str, label: str, handoff: str | None) -> None:
        scan = _scan_text(value)
        if (
            _FILE_CHANNEL.search(scan)
            or _GITHUB_FILE_WRITE.search(scan)
            or _OUTPUT_FILE.search(_PLAIN_OUTPUT_TARGET.sub("", scan))
        ):
            violations.append(
                f"{label}: GITHUB_ENV, GITHUB_PATH, GITHUB_STATE, BASH_ENV, runner "
                "file-command names, writes to other GitHub file channels, and "
                "GITHUB_OUTPUT or GITHUB_STEP_SUMMARY other than as a plain `>>` or "
                "`tee -a` target are forbidden outside the pinned credential hand-off"
                + (f" ({handoff})" if handoff else "")
            )
        if _INDIRECT_EXPANSION.search(scan):
            violations.append(
                f"{label}: indirect expansion (`${{!name}}`) is forbidden; it reads a "
                "name no rule saw spelled"
            )
        if _uses_ansi_c_quoting(value):
            violations.append(f"{label}: {_ANSI_C_QUOTING_REFUSAL}")
        if "${{" in WORKFLOW_EXPRESSION.sub("", value):
            violations.append(f"{label}: unrecognized GitHub expression syntax is forbidden")
        expressions = list(WORKFLOW_EXPRESSION.finditer(value))
        bodies = [match.group(1) for match in expressions]
        if key.casefold() == "if" and not bodies:
            bodies = [value]  # `if:` is an expression without delimiters.
        if any(
            _GITHUB_WORD_RE.search(_NAMED_GITHUB.sub("", body))
            or _INDEXED_GITHUB.search(body)
            for body in bodies
        ):
            violations.append(
                f"{label}: computed/indexed or whole GitHub context access is forbidden; "
                "use named dot properties"
            )
        # Judge neighbours with quotes and escapes removed, as Bash joins
        # `"${{ a }}""${{ b }}"` into one word; each interpolation is a
        # sentinel, which also counts as a name character beside another.
        spliced = _scan_text(WORKFLOW_EXPRESSION.sub(_RUN_SENTINEL, value))
        if key.casefold() == "run" and _RUN_SENTINEL_ADJACENT_RE.search(spliced):
            violations.append(
                f"{label}: a run interpolation may not adjoin a name character; "
                "GitHub renders it before Bash reads the name"
            )

    def visit(node, path: str, parent: str = "") -> None:
        if isinstance(node, list):
            for index, item in enumerate(node):
                visit(item, f"{path}[{index}]", parent)
            return
        if isinstance(node, str):
            check(node, parent, f"{workflow}: {path}", None)
            return
        if not isinstance(node, dict):
            return
        refusal = handoffs.get(id(node))
        for key, value in node.items():
            label = f"{workflow}: {path}.{key}"
            if _FILE_CHANNEL.search(_scan_text(key)):
                violations.append(f"{label}: binding a GitHub env-file channel is forbidden")
            if parent.casefold() == "env" and (
                key.casefold() in _ENV_DESTINATION_KEYS
                or key.casefold().startswith(_ENV_DESTINATION_PREFIXES)
            ):
                violations.append(
                    f"{label}: binding a shell startup or loader variable (ENV, BASH_ENV, "
                    "BASH_FUNC_*, SHELLOPTS, BASHOPTS, PS4, LD_*) "
                    "or a GitHub file destination is forbidden"
                )
            if key.casefold() == "env" and not isinstance(value, dict):
                violations.append(f"{label}: dynamic env sources are forbidden")
            if isinstance(value, str):
                if key == "run" and id(node) in handoffs and refusal is None:
                    continue  # The pinned hand-off: its write is the permitted one.
                check(value, key, label, refusal if id(node) in handoffs else None)
            else:
                visit(value, f"{path}.{key}", key)

    visit(document, "workflow")
    return violations


# A container image's own `ENV` (LD_PRELOAD, BASH_ENV, ...) applies to every
# step of its job, as `options:` would, so the image is pinned like an action.
_DIGEST_PINNED_IMAGE = re.compile(r"[^\s@${}]+@sha256:[0-9a-f]{64}")


# Issue #562. GitHub's default job timeout is 360 minutes: a hung step holds
# a runner, and in a deployment job the per-environment concurrency group,
# for six hours. Every job therefore declares a literal budget. A job that
# commits the state ledger cannot rely on that budget alone: a job timeout
# cancels the job, and the `!cancelled()` ledger commit after a changed
# gateway is skipped. There every step carries its own timeout and the job
# budget covers their sum plus a margin, so a hung step fails (and is
# recorded) before the job budget can cancel the commit.
MAX_JOB_TIMEOUT_MINUTES = 120
MAX_LEDGER_JOB_TIMEOUT_MINUTES = 360
LEDGER_JOB_MARGIN_MINUTES = 15
# Ledger jobs are known by id and by what they hold, never by a step's display
# name alone: renaming the mint step must not drop the per-step budgets.
LEDGER_JOBS = {
    "apply-on-merge.yml": ("apply", "promote"),
    "rotate.yml": ("rotate",),
}
LEDGER_JOB_STEP = "Mint narrowly scoped state-writer token"
LEDGER_JOB_SECRET = "GITFORGEOPS_STATE_APP_PRIVATE_KEY"
LEDGER_JOB_ACTION = "actions/create-github-app-token@"
_TIMEOUT_MINUTES = re.compile(r"[1-9][0-9]{0,2}")


def _timeout_minutes(node: dict) -> int | None:
    """A node's `timeout-minutes` when it is a literal whole number of minutes."""
    value = node.get("timeout-minutes")
    if isinstance(value, str) and _TIMEOUT_MINUTES.fullmatch(value):
        return int(value)
    return None


def job_timeout_violations(workflow: str, document: dict) -> list[str]:
    """Every job is bounded; a job that commits the ledger is bounded per step."""
    violations: list[str] = []
    jobs = document.get("jobs")
    jobs = jobs if isinstance(jobs, dict) else {}
    named = LEDGER_JOBS.get(PurePosixPath(workflow).name, ())
    violations.extend(
        f"{workflow}: jobs.{job_name}: the ledger-committing job is missing or calls a "
        "reusable workflow; either would drop its per-step budgets"
        for job_name in named
        if not isinstance(jobs.get(job_name), dict) or "uses" in jobs[job_name]
    )
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if "uses" in job:
            # A reusable-workflow call job has no runner of its own and GitHub
            # refuses `timeout-minutes` on it; the called workflow's jobs carry
            # the budgets.
            continue
        label = f"{workflow}: jobs.{job_name}"
        budget = _timeout_minutes(job)
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        ledger = (
            job_name in named
            or LEDGER_JOB_SECRET in json.dumps(job)
            or "app_private_key" in json.dumps(job).casefold()
            or any(
                isinstance(step, dict)
                and isinstance(step.get("uses"), str)
                and step["uses"].startswith(LEDGER_JOB_ACTION)
                for step in steps
            )
            or any(
                isinstance(step, dict) and step.get("name") == LEDGER_JOB_STEP for step in steps
            )
        )
        ceiling = MAX_LEDGER_JOB_TIMEOUT_MINUTES if ledger else MAX_JOB_TIMEOUT_MINUTES
        if budget is None or budget > ceiling:
            violations.append(
                f"{label}: every job needs a literal timeout-minutes between 1 and {ceiling}; "
                "the 360-minute default holds a runner and the deployment lock"
            )
            continue
        if not ledger:
            continue
        step_budgets = [
            _timeout_minutes(step) if isinstance(step, dict) else None for step in steps
        ]
        unbounded = [index + 1 for index, minutes in enumerate(step_budgets) if minutes is None]
        if unbounded:
            violations.append(
                f"{label}: commits the state ledger, so every step needs a literal "
                f"timeout-minutes (steps {unbounded} have none); a job timeout cancels "
                "the job and skips the ledger commit"
            )
            continue
        total = sum(step_budgets)
        if total + LEDGER_JOB_MARGIN_MINUTES > budget:
            violations.append(
                f"{label}: its step timeouts sum to {total} minutes, so the job budget "
                f"must be at least {total + LEDGER_JOB_MARGIN_MINUTES} (step sum plus "
                f"{LEDGER_JOB_MARGIN_MINUTES}); otherwise the job can time out before "
                "a step does and skip the ledger commit"
            )
    return violations


# Issue #562. `python3 -I` ignores `PYTHON*` variables and the user site
# directory and keeps the working directory (often a candidate checkout) and
# the script's directory off the import path. Every workflow interpreter
# runs isolated; a script that needs a sibling module adds its own directory.
_PYTHON_COMMAND = re.compile(
    r"(?<![\w.$-])(?:pypy|python)(?:3(?:\.\d+)?)?(?![\w.-])"
)
_OPTION_TOKEN = re.compile(r"[ \t]+(\S+)")
_SHELL_BOUNDARY = re.compile(r"[;&|<>()`$]")
# Every heredoc opener on a command line, quoted or not (`<<<` is a
# here-string, not an opener).
_HEREDOC_OPENER = re.compile(
    r"(?<!<)<<(?P<dash>-?)[ \t]*(?P<quote>['\"]?)(?P<tag>[A-Za-z_][A-Za-z0-9_]*)(?P=quote)"
)
# Short options that take the next token as their argument (`-X dev`,
# `-W error`), and ones that end option parsing (`-c CODE`, `-m MODULE`).
_ARGUMENT_OPTIONS = frozenset("XW")
_FINAL_OPTIONS = frozenset("cm")
# `python3 -I - <<'TAG'` with the interpreter as the line's command and a
# quoted delimiter: the body is literal Python source for an isolated
# interpreter, so a word like `python` in it starts nothing. An unquoted
# delimiter is still shell (`$(...)` runs), so its body is scanned.
_ISOLATED_HEREDOC = re.compile(
    r"^[ \t]*(?:\S*/)?python(?:3(?:\.\d+)?)?(?:[ \t]+-[A-Za-z]+)*(?:[ \t]+-(?:[ \t]+[^<\s]+)*)?"
    r"[ \t]*(?P<opener><<-?[ \t]*(?P<quote>['\"])(?P<tag>[A-Za-z_][A-Za-z0-9_]*)(?P=quote))[ \t]*$"
)


def _isolated_from(text: str, position: int) -> bool:
    """Whether the interpreter named just before `position` gets `-I`.

    Reads its short options in order, as CPython does: `-I` alone or in a
    cluster (`-Is`) counts until an option that takes an argument consumes
    the next token (`-X -I` is `-X` with argument `-I`) or `-c`/`-m`/an
    operand ends option parsing.
    """
    expecting_argument = False
    # Only the interpreter's own contiguous arguments: no whitespace (a
    # redirection or `;` right after the name) or a shell operator ends them,
    # so `python3<<<x;echo -I` does not borrow `echo`'s `-I`.
    while (token := _OPTION_TOKEN.match(text, position)) is not None:
        word = token.group(1)
        if _SHELL_BOUNDARY.search(word):
            return False
        position = token.end()
        if expecting_argument:
            expecting_argument = False
            continue
        if not word.startswith("-") or word == "-" or word.startswith("--"):
            return False
        for index, letter in enumerate(word[1:]):
            if letter == "I":
                return True
            if letter in _FINAL_OPTIONS:
                return False
            if letter in _ARGUMENT_OPTIONS:
                expecting_argument = index == len(word) - 2
                break
    return False


def _shell_values(node, path: str = ""):
    """Every `shell:` value under `node`, including `defaults.run.shell`."""
    if isinstance(node, list):
        for index, item in enumerate(node):
            yield from _shell_values(item, f"{path}[{index}]")
    elif isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if isinstance(key, str) and key.casefold() == "shell":
                yield child, value
            else:
                yield from _shell_values(value, child)


def python_isolation_violations(workflow: str, document: dict) -> list[str]:
    """Every Python interpreter a workflow or local action `run:` starts is isolated.

    A consistency rule over literal text, like the other workflow text rules
    (#476), not a sandbox: an interpreter named through a variable (`"$PY"`)
    or built at run time is not seen, and review of every workflow change
    covers that. Absolute paths (`/usr/bin/python3`) and every interpreter in
    a `shell:` value count. A mention in quoted shell text
    (`echo "install python3"`) is refused too: telling a command from text is
    a shell parse this reader does not attempt, and refusing is the safe side.
    """
    violations: list[str] = []
    for path, shell in _shell_values(document):
        if not isinstance(shell, str):
            continue
        if any(
            not _isolated_from(shell, match.end()) for match in _PYTHON_COMMAND.finditer(shell)
        ):
            violations.append(
                f"{workflow}: {path}: a Python `shell:` runs the step body unisolated; "
                "use `python3 -I {0}` or a `run:` that invokes `python3 -I`"
            )
    for path, script, _job in _run_scripts(document):
        lines = script.split("\n")
        # Heredocs opened on a command line and not yet closed, in order:
        # (delimiter, strips leading tabs, body is skipped as isolated Python).
        pending: list[tuple[str, bool, bool]] = []
        for number, line in enumerate(lines):
            if pending:
                tag, strip_tabs, skipped = pending[0]
                if (line.lstrip("\t") if strip_tabs else line) == tag:
                    pending.pop(0)
                    continue
                if skipped:
                    continue
                # A body line is text, never a command line: no comment rule
                # (an unquoted body expands `$(...)` even after `#`) and no
                # new heredoc openers. Quoted bodies are scanned too: a
                # `bash <<'SH'` body runs.
            elif line.lstrip().startswith("#"):
                continue
            for match in _PYTHON_COMMAND.finditer(line):
                if not _isolated_from(line, match.end()):
                    violations.append(
                        f"{workflow}: {path}: run Python as `python3 -I`, never "
                        f"{line.strip()!r}; isolated mode keeps the working directory, "
                        "`PYTHON*` variables and the user site off the interpreter"
                    )
                    break
            if pending:
                continue
            isolated = _ISOLATED_HEREDOC.match(line)
            for opener in _HEREDOC_OPENER.finditer(line):
                tag, strip_tabs = opener.group("tag"), bool(opener.group("dash"))
                skipped = (
                    isolated is not None
                    and len(pending) == 0
                    and opener.start() == isolated.start("opener")
                    and _isolated_from(line, _PYTHON_COMMAND.search(line).end())
                    # An opener whose delimiter never closes skips nothing.
                    and any(
                        (later.lstrip("\t") if strip_tabs else later) == tag
                        for later in lines[number + 1:]
                    )
                )
                pending.append((tag, strip_tabs, skipped))
    return violations


def container_options_violations(workflow: str, document: dict) -> list[str]:
    """Job and service containers are digest-pinned, take no `options:` and are not computed.

    `options` is a `docker create` command line: `-e`, `--env` and
    `--env-file` bind the startup and loader variables an `env:` mapping may
    not (`LD_PRELOAD`, `SHELLOPTS`, `PS4`, ...) for every step of a container
    job, and no other option is needed by any workflow here. An image's own
    `ENV` has the same reach, so the image is pinned by `@sha256:` digest. A
    computed container or service mapping could carry either unseen.
    """
    violations: list[str] = []
    jobs = document.get("jobs")
    for job_name, job in jobs.items() if isinstance(jobs, dict) else ():
        if not isinstance(job, dict):
            continue
        containers: list[tuple[str, object]] = []
        for key, value in job.items():
            path = f"jobs.{job_name}.{key}"
            if key.casefold() == "container":
                containers.append((path, value))
            elif key.casefold() == "services":
                if isinstance(value, dict):
                    containers.extend(
                        (f"{path}.{name}", service) for name, service in value.items()
                    )
                else:
                    containers.append((path, value))
        for path, container in containers:
            if isinstance(container, dict):
                if any(key.casefold() == "options" for key in container):
                    violations.append(
                        f"{workflow}: {path}.options: container options are forbidden; "
                        "`-e`/`--env`/`--env-file` bind startup and loader variables "
                        "for every step"
                    )
                images = [value for key, value in container.items() if key.casefold() == "image"]
                image = images[0] if len(images) == 1 else None
            elif isinstance(container, str) and "${{" not in container:
                image = container
            else:
                violations.append(
                    f"{workflow}: {path}: a container or service must be a literal "
                    "image or mapping, never computed"
                )
                continue
            if not isinstance(image, str) or _DIGEST_PINNED_IMAGE.fullmatch(image) is None:
                violations.append(
                    f"{workflow}: {path}: a container or service image must be pinned by "
                    "digest (`@sha256:<64 hex>`); its own ENV applies to every step"
                )
    return violations


def _run_scripts(node, path: str = "", job: str | None = None):
    """Every string `run:` value under `node`: its path, its script and its job id.

    Any key spelled `run` in any case counts, wherever it sits, so a workflow's
    `jobs.<id>.steps` and a composite action's `runs.steps` are both read. The
    job id is the key under the top-level `jobs:`, or None outside one.
    """
    if isinstance(node, list):
        for index, item in enumerate(node):
            yield from _run_scripts(item, f"{path}[{index}]", job)
    elif isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if isinstance(key, str) and key.casefold() == "run" and isinstance(value, str):
                yield child, value, job
            else:
                yield from _run_scripts(value, child, str(key) if path == "jobs" else job)


def _run_interpolation_violations(label: str, document: dict, allowed, refusal: str) -> list[str]:
    """Each `run:` interpolation under `document` is exactly one of `allowed(job)`."""
    violations: list[str] = []
    for path, script, job in _run_scripts(document):
        permitted = allowed(job)
        for match in WORKFLOW_EXPRESSION.finditer(script):
            expression = match.group(1).strip()
            if expression not in permitted:
                violations.append(
                    f"{label}: {path}: interpolation {expression!r} {refusal}; pass the "
                    'value through step env and read it in the script as "$NAME"'
                )
    return violations


def run_expression_violations(workflow: str, document: dict) -> list[str]:
    """A `run:` interpolation renders only an allowlisted value, in every workflow.

    Environment-bound jobs may interpolate only their pinned values
    (`RUN_EXPRESSIONS`), and `run_expression_source_violations` pins where those
    come from. Every other workflow may interpolate only
    `RUN_TRUSTED_EXPRESSIONS`.
    """
    pinned = RUN_EXPRESSIONS.get(workflow)
    if pinned is None:
        return _run_interpolation_violations(
            workflow, document, lambda job: RUN_TRUSTED_EXPRESSIONS,
            "is not an allowlisted run value",
        )
    return _run_interpolation_violations(
        workflow, document, lambda job: pinned.get(job, ()), "is not pinned for this job"
    )


def shell_expression_violations(label: str, document) -> list[str]:
    """No `shell:` value holds an expression, and no `defaults:` is computed.

    A step's `shell:`, and the `defaults.run.shell` a workflow or job gives its
    steps, is the command GitHub runs each script with. A rendered value there
    picks an interpreter no text rule read, as a `run:` interpolation renders
    script, so it must be spelled literally. Every key named `shell` counts,
    wherever it sits (an action input of that name too), and a `defaults:` or
    its `run:` must be a mapping, never a computed value.
    """
    violations: list[str] = []

    def visit(node, path: str) -> None:
        if isinstance(node, list):
            for index, item in enumerate(node):
                visit(item, f"{path}[{index}]")
            return
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            child = f"{path}.{key}"
            folded = key.casefold() if isinstance(key, str) else ""
            if folded == "shell" and (not isinstance(value, str) or "${{" in value):
                violations.append(
                    f"{label}: {child}: a shell may not be computed; spell the command literally"
                )
            elif folded == "defaults":
                if not isinstance(value, dict):
                    violations.append(f"{label}: {child}: run defaults may not be computed")
                else:
                    for name, defaults in value.items():
                        if (
                            isinstance(name, str)
                            and name.casefold() == "run"
                            and not isinstance(defaults, dict)
                        ):
                            violations.append(
                                f"{label}: {child}.{name}: run defaults may not be computed"
                            )
            visit(value, child)

    visit(document, "workflow")
    return violations


def _producer_step(job: dict, step_id: str):
    """The one step of `job` with id `step_id` in any case, or None.

    Ids are compared casefolded, so `id: Metadata` beside `id: metadata` is
    two candidates and neither is taken for the producer.
    """
    steps = job.get("steps")
    found = [
        step for step in (steps if isinstance(steps, list) else [])
        if isinstance(step, dict) and isinstance(step.get("id"), str)
        and step["id"].casefold() == step_id.casefold()
    ]
    return found[0] if len(found) == 1 else None


_EVENT_HEAD_SHA_WORD_RE = re.compile(r"event_head_sha")
_EVENT_HEAD_SHA_READ_RE = re.compile(r"\$(?:event_head_sha\b|\{event_head_sha\})")


def _metadata_line_violations(label: str, script: str) -> list[str]:
    """The metadata step writes the SHAs only through its pinned lines."""
    violations: list[str] = []
    if tuple(_script_lines(script)[:len(REVIEW_METADATA_PREAMBLE)]) != REVIEW_METADATA_PREAMBLE:
        violations.append(f"{label}: the event head SHA must be checked as 40 hex digits first")
    exact_lines = [
        line.strip(" \t") for line in _strip_shell_quotes_and_escapes(script).split("\n")
    ]
    lines = [line.casefold() for line in exact_lines]
    if _EVENT_HEAD_SHA_WORD_RE.search(_EVENT_HEAD_SHA_READ_RE.sub("", "\n".join(lines))):
        violations.append(f"{label}: EVENT_HEAD_SHA may only be read, never reassigned")
    for name, allowed in REVIEW_METADATA_LINES.items():
        permitted = {_strip_shell_quotes_and_escapes(line) for line in allowed}
        reads = re.compile(r"\$(?:" + name + r"\b|\{" + name + r"\})")
        word = re.compile(r"\b" + name + r"\b")
        named = [
            exact_lines[index]
            for index, line in enumerate(lines)
            if word.search(reads.sub("", line))
        ]
        if any(line not in permitted for line in named):
            violations.append(f"{label}: {name} may only be produced by its pinned lines")
    assignment = _strip_shell_quotes_and_escapes(REVIEW_TRUSTED_SHA_ASSIGNMENT)
    if exact_lines.count(assignment) != 1:
        violations.append(f"{label}: trusted_sha must be assigned once, from git rev-parse")
    else:
        echo = _strip_shell_quotes_and_escapes(REVIEW_METADATA_LINES["trusted_sha"][0])
        published = next(
            (index for index, line in enumerate(exact_lines) if line == echo), None
        )
        if published is not None and exact_lines.index(assignment) > published:
            violations.append(
                f"{label}: trusted_sha must be assigned before it is published"
            )
    # The pinned `set -euo pipefail` and the single assignment together mean a
    # line that never runs (a false conditional, an uncalled function, a quoted
    # heredoc) leaves `trusted_sha` unset at its echo, aborting the step. The
    # line model cannot prove a line runs, so that residual rests on `set -u`;
    # env bindings for the produced names are refused at every scope below so
    # none can stand in for the value.
    return violations


def run_expression_source_violations(workflow: str, document: dict) -> list[str]:
    """Each pinned run value keeps its pinned producer."""
    violations: list[str] = []
    jobs = document.get("jobs")
    jobs = jobs if isinstance(jobs, dict) else {}
    for job_name, outputs in RUN_EXPRESSION_JOB_OUTPUTS.get(workflow, {}).items():
        job = jobs.get(job_name)
        declared = job.get("outputs") if isinstance(job, dict) else None
        declared = declared if isinstance(declared, dict) else {}
        for name, expected in outputs.items():
            spellings = [key for key in declared if key.casefold() == name]
            if spellings != [name] or declared[name] != expected:
                violations.append(
                    f"{workflow}: jobs.{job_name}.outputs.{name} must be exactly {expected}"
                )
    if workflow == ".github/workflows/apply-on-merge.yml":
        for job_name, matrix in RUN_EXPRESSION_MATRICES.items():
            job = jobs.get(job_name)
            strategy = job.get("strategy") if isinstance(job, dict) else None
            if not isinstance(strategy, dict) or strategy.get("matrix") != matrix:
                violations.append(
                    f"{workflow}: jobs.{job_name}.strategy.matrix must be exactly {matrix}"
                )
        producers = (("list-envs", "list", APPLY_ENVIRONMENT_LIST_RUN),)
    elif workflow == ".github/workflows/trusted-pr-review.yml":
        producers = (("prepare", "metadata", None),)
    else:
        producers = ()
    for job_name, step_id, shape in producers:
        job = jobs.get(job_name)
        step = _producer_step(job, step_id) if isinstance(job, dict) else None
        label = f"{workflow}: job {job_name!r}, step {step_id!r}"
        if step is None or not isinstance(step.get("run"), str):
            violations.append(f"{label} must exist exactly once and produce the pinned values")
            continue
        if (
            any(key in step for key in ("uses", "shell", "working-directory"))
            or any(key.casefold() == "defaults" for node in (document, job) for key in node)
        ):
            violations.append(f"{label} runs the default shell in the workspace")
        if shape is not None:
            if not pinned_run_matches(step["run"], shape):
                violations.append(f"{label} must match its pinned script")
            continue
        # `step.get("env")` misses an `Env` key while the other rules casefold
        # scope keys, so every env scope that reaches the step is read here.
        step_scopes = _env_scopes(step)
        environment = step_scopes[0] if len(step_scopes) == 1 else None
        if not isinstance(environment, dict) or (
            environment.get("EVENT_HEAD_SHA") != REVIEW_EVENT_HEAD_SHA
        ):
            violations.append(f"{label} must bind EVENT_HEAD_SHA: {REVIEW_EVENT_HEAD_SHA}")
        # A produced SHA name bound in any scope (workflow, prepare job, or the
        # step) would supply its value if the pinned assignment were
        # neutralized, so every scope is compared casefolded against the
        # registry of produced SHA names (the pinned producer lines).
        produced = {name.casefold() for name in REVIEW_METADATA_LINES}
        for scope in _env_scopes(document) + _env_scopes(job) + step_scopes:
            if isinstance(scope, dict) and any(
                isinstance(key, str) and key.casefold() in produced for key in scope
            ):
                violations.append(f"{label}: env may not bind a produced SHA name")
                break
        violations.extend(_metadata_line_violations(label, step["run"]))
    return violations


_FERRUM_ENV_WORD_RE = re.compile(r"\bferrum_env\b")


def guarded_environment_violations(
    workflow: str, document: dict, required_steps: tuple, protected: tuple[str, ...]
) -> list[str]:
    """Require step-local bindings and refuse every other mention of a protected name.

    Each required step must exist once with a literal `env:` mapping holding
    its exact bindings. A protected name may appear nowhere else: not as a key
    in any other mapping (workflow or job env, another step, `with:`), and not
    in any scalar, in `_scan_text` form, including run scripts and their
    comments, and no scalar may use ANSI-C quoting. Verify traffic may read
    FERRUM_ENV only through its pinned script. Dynamic env maps and env-file
    writes, the other ways to bind a name without spelling it, are
    `workflow_channel_violations`.
    """
    violations: list[str] = []
    allowed: dict[int, dict] = {}
    jobs = document.get("jobs")
    for job_name, step_name, bindings in required_steps:
        job = jobs.get(job_name) if isinstance(jobs, dict) else None
        steps = job.get("steps") if isinstance(job, dict) else None
        found = (
            [step for step in steps if isinstance(step, dict) and step.get("name") == step_name]
            if isinstance(steps, list) else []
        )
        label = f"{workflow}: job {job_name!r}, step {step_name!r}"
        if len(found) != 1:
            violations.append(f"{label} must exist exactly once with protected env bindings")
            continue
        environment = found[0].get("env")
        if not isinstance(environment, dict):
            violations.append(f"{label} must have a literal env mapping")
            continue
        allowed[id(environment)] = bindings
        for variable, expected in bindings.items():
            if environment.get(variable) != expected:
                violations.append(f"{label} must bind exactly {variable}: {expected}")

    protected_names = {name.casefold() for name in protected}
    protected_reference = re.compile(
        r"\b(?:" + "|".join(re.escape(name) for name in sorted(protected_names)) + r")\b"
    )

    def check(value: str, label: str, verify_run: bool = False) -> None:
        if _uses_ansi_c_quoting(value):
            violations.append(f"{label}: {_ANSI_C_QUOTING_REFUSAL}")
        scan = _scan_text(value)
        if verify_run:
            scan = _FERRUM_ENV_WORD_RE.sub("", scan)
        if protected_reference.search(scan):
            violations.append(
                f"{label}: protected variable references/rebinding outside step env are forbidden"
            )

    def visit(node, path: str) -> None:
        if isinstance(node, list):
            for index, item in enumerate(node):
                if isinstance(item, str):
                    check(item, f"{workflow}: {path}[{index}]")
                else:
                    visit(item, f"{path}[{index}]")
            return
        if not isinstance(node, dict):
            return
        permitted = allowed.get(id(node), {})
        for key, value in node.items():
            label = f"{workflow}: {path}.{key}"
            if key.casefold() in protected_names and key not in permitted:
                violations.append(
                    f"{label}: protected variable may only be bound in its required step env"
                )
            if isinstance(value, str) and key not in permitted:
                check(value, label, verify_run=(
                    workflow == ".github/workflows/apply-on-merge.yml" and key == "run"
                    and node.get("name") == "Verify traffic"
                    and pinned_run_matches(value, PROBE_VERIFY_RUN)
                ))
            elif isinstance(value, (dict, list)):
                visit(value, f"{path}.{key}")

    visit(document, "workflow")
    return violations


_QUOTED_OR_WHITESPACE_RE = re.compile(r"'(?:[^']|'')*'|\s+")


def _workflow_condition(value) -> str | None:
    """Compare a pinned expression with optional delimiters and whitespace."""
    if not isinstance(value, str):
        return None
    expression = EXPRESSION.fullmatch(value.strip())
    body = expression.group(1) if expression else value
    return _QUOTED_OR_WHITESPACE_RE.sub(
        lambda match: match.group(0) if match.group(0).startswith("'") else "",
        body,
    )


def probe_validation_gate_violations(workflow: str, document: dict) -> list[str]:
    """A successful bound Validate must precede every recognized Apply call."""
    if workflow != ".github/workflows/apply-on-merge.yml":
        return []
    violations: list[str] = []
    jobs = document.get("jobs")
    if not isinstance(jobs, dict):
        return [f"{workflow}: bound Validate/Apply jobs must exist"]
    allowed_mutations: set[int] = set()
    for job_name, (expected_needs, condition) in PROBE_APPLY_JOB_GATES.items():
        job = jobs.get(job_name)
        label = f"{workflow}: job {job_name!r}"
        if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
            violations.append(f"{label}: bound Validate/Apply steps must exist")
            continue
        needs = job.get("needs")
        if isinstance(needs, str):
            needs = [needs]
        if (
            needs != expected_needs
            or _workflow_condition(job.get("if")) != _workflow_condition(condition)
        ):
            violations.append(
                f"{label}: Validate/Apply job flow must retain its blocking dependencies and gate"
            )
        if job.get("continue-on-error", "false") != "false":
            violations.append(
                f"{label}: Validate failure must propagate; job continue-on-error is forbidden"
            )
        # A default shell can swallow the exit code; a default directory can
        # validate a different resource tree. Neither is needed by these jobs.
        if "defaults" in document or "defaults" in job:
            violations.append(
                f"{label}: inherited run defaults may not change Validate/Apply execution"
            )
        steps = job["steps"]
        if job.get("environment") != PROBE_RUNTIME_ENVIRONMENTS[job_name]:
            violations.append(
                f"{label}: GitHub Environment must match the pinned runtime FERRUM_ENV binding"
            )
        verifications = [
            step for step in steps
            if isinstance(step, dict) and step.get("name") == "Verify traffic"
        ]
        if len(verifications) != 1:
            violations.append(f"{label}: exactly one Verify traffic must retain its runtime scope")
        else:
            verify = verifications[0]
            script = verify.get("run")
            if (
                not isinstance(script, str)
                or not pinned_run_matches(script, PROBE_VERIFY_RUN)
                or any(key in verify for key in ("uses", "shell", "working-directory"))
            ):
                violations.append(
                    f"{label}: Verify traffic must retain the pinned command and runtime scope"
                )
        for step_name, variable in APPLIED_BUNDLE_BINDINGS.items():
            bound = [
                step for step in steps
                if isinstance(step, dict) and step.get("name") == step_name
            ]
            environment = bound[0].get("env") if len(bound) == 1 else None
            value = environment.get(variable) if isinstance(environment, dict) else None
            if value != APPLIED_BUNDLE_VALUE:
                violations.append(
                    f"{label}: {step_name!r} must bind exactly {variable}: {APPLIED_BUNDLE_VALUE}"
                )
        # The readers above trust this id; only a step with the loader's name
        # is held to the pinned hand-off, so the id may not move to another.
        loader = _producer_step(job, APPLY_CREDENTIAL_HANDOFF_ID)
        if loader is None or loader.get("name") != BUNDLE_LOADER_STEP:
            violations.append(
                f"{label}: exactly one step may have id {APPLY_CREDENTIAL_HANDOFF_ID}, "
                f"and it must be named {BUNDLE_LOADER_STEP!r}"
            )
        validations = [
            index
            for index, step in enumerate(steps)
            if isinstance(step, dict) and step.get("name") == "Validate"
        ]
        if len(validations) != 1:
            violations.append(f"{label}: exactly one blocking Validate must precede Apply")
            continue
        validation_index = validations[0]
        validation = steps[validation_index]
        if (
            validation.get("run") != "gitforgeops validate"
            or any(key in validation for key in ("if", "uses", "shell", "working-directory"))
            or validation.get("continue-on-error", "false") != "false"
        ):
            violations.append(
                f"{label}: Validate must run gitforgeops validate unconditionally and propagate failure"
            )
        for step_name, step_condition in PROBE_APPLY_STEP_GATES.items():
            mutations = [
                (index, step)
                for index, step in enumerate(steps)
                if isinstance(step, dict) and step.get("name") == step_name
            ]
            if len(mutations) != 1:
                violations.append(f"{label}: {step_name!r} must exist exactly once after Validate")
                continue
            index, step = mutations[0]
            allowed_mutations.add(id(step))
            if (
                index <= validation_index
                or step.get("run") != "gitforgeops apply --auto-approve"
                or any(key in step for key in ("uses", "shell", "working-directory"))
                or _workflow_condition(step.get("if")) != _workflow_condition(step_condition)
            ):
                violations.append(
                    f"{label}: {step_name!r} must run after successful Validate with its mode gate"
                )
    # Added or renamed inline mutations must not escape the guarded pair. A
    # name Bash computes at run time is program behavior, outside these text
    # rules.
    violations.extend(gitforgeops_scalar_violations(workflow, document, allowed_mutations))
    return violations


def gitforgeops_scalar_violations(label: str, document, guarded: set[int]) -> list[str]:
    """Outside the `guarded` steps, every scalar names the binary only as pinned.

    Every scalar counts, not only `run:`: a step's or a default's `shell:`
    runs the script through its command, and an action input can be executed
    by the action. A `run:` line naming the binary must be one of the pinned
    read-only lines; any other scalar may name it only as a pinned display
    name, which runs nothing. Only the `name:` of the workflow (or local
    action), a job or a step is a display name; an action input or env value
    called `name` is not. No scalar may use ANSI-C quoting, which spells the
    name by character code.
    """
    violations: list[str] = []
    read_only = {_scan_text(line) for line in READ_ONLY_GITFORGEOPS_LINES}
    display_names = {_scan_text(name) for name in GITFORGEOPS_DISPLAY_NAMES}
    titled = [document]
    jobs = document.get("jobs") if isinstance(document, dict) else None
    titled.extend(jobs.values() if isinstance(jobs, dict) else ())
    runs = document.get("runs") if isinstance(document, dict) else None
    for parent in [*titled[1:], runs]:
        steps = parent.get("steps") if isinstance(parent, dict) else None
        titled.extend(steps if isinstance(steps, list) else ())
    titled_ids = {id(node) for node in titled if isinstance(node, dict)}

    def permitted(key: str, scan: str, owner: int | None) -> bool:
        if key == "name" and owner in titled_ids and scan.strip(" \t") in display_names:
            return True
        return key == "run" and all(
            not _GITFORGEOPS_WORD.search(line) or line.strip(" \t") in read_only
            for line in scan.split("\n")
        )

    def visit(node, path: str, key: str = "", owner: int | None = None) -> None:
        if isinstance(node, dict):
            if id(node) in guarded:
                return
            for child, value in node.items():
                visit(value, f"{path}.{child}", child, id(node))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                visit(item, f"{path}[{index}]", key)
        elif isinstance(node, str):
            if _uses_ansi_c_quoting(node):
                violations.append(f"{label}: {path}: {_ANSI_C_QUOTING_REFUSAL}")
            scan = _scan_text(node)
            if _GITFORGEOPS_WORD.search(scan) and not permitted(key, scan, owner):
                violations.append(
                    f"{label}: {path}: mutations may only run in the guarded Apply steps; "
                    "elsewhere gitforgeops may appear only on the pinned envs, validate "
                    "and verify run lines and as a pinned display name"
                )

    visit(document, "workflow")
    return violations


def protected_environment_names(workflow: str) -> tuple[str, ...]:
    """The variables `workflow` may bind only in its required step env."""
    protected: tuple[str, ...] = ()
    if workflow in PROBE_WORKFLOW_STEPS:
        protected += (PROBE_CONSUMERS_ENV, PROBE_BOUND_ENV)
    if workflow == ".github/workflows/apply-on-merge.yml":
        # These jobs publish the environment's complete scope. An ad-hoc
        # namespace filter can exempt slots from Validate's authorization.
        protected += ("FERRUM_ENV", "FERRUM_NAMESPACE")
    if workflow == f".github/workflows/{MONITORING_WORKFLOW}":
        protected += (VIEWER_JWT_SECRET, "FERRUM_ADMIN_JWT_SECRET")
    return protected


def probe_consumer_binding_violations(workflow: str, document: dict) -> list[str]:
    """The operator-held probe allowlist cannot be replaced by candidate data."""
    if workflow not in PROBE_WORKFLOW_STEPS:
        return []
    return guarded_environment_violations(
        workflow,
        document,
        PROBE_WORKFLOW_STEPS[workflow],
        protected_environment_names(workflow),
    ) + probe_validation_gate_violations(workflow, document)


def monitoring_jwt_binding_violations(workflow: str, document: dict) -> list[str]:
    """Monitoring binds the viewer key and cannot reintroduce the admin key."""
    if workflow != f".github/workflows/{MONITORING_WORKFLOW}":
        return []
    bindings = {VIEWER_JWT_SECRET: "${{ secrets.FERRUM_ADMIN_JWT_VIEWER_SECRET }}"}
    bindings.update({
        setting: f"${{{{ secrets.{setting} }}}}" for setting in VIEWER_JWT_OPTIONAL_SETTINGS
    })
    return guarded_environment_violations(
        workflow,
        document,
        (("drift", "Check drift", bindings),),
        protected_environment_names(workflow),
    )


_AMBIGUOUS = object()


def _folded(node, key: str):
    """The one value under `key` in any letter case; `_AMBIGUOUS` for several.

    The sibling rules read workflow keys casefolded, so these do too: a
    `Jobs:`, `Environment:` or `Needs:` spelling is the same key here, and two
    spellings of one key are refused rather than one of them picked.
    """
    if not isinstance(node, dict):
        return None
    found = [
        value for name, value in node.items() if isinstance(name, str) and name.casefold() == key
    ]
    if not found:
        return None
    return found[0] if len(found) == 1 else _AMBIGUOUS


def _exact(node, key: str):
    """`node[key]` when that exact spelling is the only one in any letter case.

    Used where a key must be present for a pin to hold (`needs`, `strategy`,
    `matrix`, `outputs`, `jobs`): a spelling GitHub might not read is never
    taken as satisfying the pin. Keys a rule refuses are found with `_folded`.
    """
    if not isinstance(node, dict) or key not in node:
        return None
    return node[key] if _folded(node, key) is node[key] else None


def _bound_environment(job: dict):
    """A job's literal environment name, from either `environment:` form."""
    environment = job.get("environment")
    if isinstance(environment, dict):
        environment = environment.get("name")
    return environment if isinstance(environment, str) else None


def _environment_name(value):
    """The name an `environment:` value binds: a string, or a mapping's `name:`."""
    if isinstance(value, dict):
        value = _folded(value, "name")
    return value


def _decoded_scalars(node):
    """Every key and string value of a parsed document, as GitHub decodes it."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                yield key
            yield from _decoded_scalars(value)
    elif isinstance(node, list):
        for item in node:
            yield from _decoded_scalars(item)
    elif isinstance(node, str):
        yield node


def decoded_secret_context_violations(workflow: str, document: dict) -> list[str]:
    """The whole-context and indexed-secret refusal, over decoded scalars.

    `whole_secrets_context_violations` reads the file's text, so a
    double-quoted escape (`"${{ \\x73ecrets['NAME'] }}"`) hides an indexed or
    whole-context reference from it; GitHub decodes the YAML scalar before it
    evaluates the expression. The parsed tree holds the decoded text.
    """
    violations: list[str] = []
    for scalar in _decoded_scalars(document):
        for violation in whole_secrets_context_violations(workflow, scalar):
            if violation not in violations:
                violations.append(violation)
    return violations


def _unconditioned_step_violations(label: str, document: dict, job: dict, step: dict) -> list[str]:
    """A pinned step runs as written: no shell, directory or env it did not pin.

    `defaults.run.shell` at workflow or job level (`true {0}` turns every
    script into a no-op), `defaults.run.working-directory`, an `env:` that
    could rebind `PATH` and so the commands the script names, and a job
    `container:` that would supply other commands, are refused around the
    step in every letter case; `continue-on-error` on the step or its job
    would turn a failed check into a pass.
    """
    violations: list[str] = []
    if any(_folded(node, "defaults") is not None for node in (document, job)):
        violations.append(f"{label}: no `defaults:` may apply to it (shell, working-directory)")
    if any(_folded(node, "env") is not None for node in (document, job)):
        violations.append(f"{label}: no workflow or job `env:` may apply to it")
    if any(_folded(node, "continue-on-error") is not None for node in (job, step)):
        violations.append(f"{label}: neither it nor its job may `continue-on-error`")
    if _folded(job, "container") is not None:
        violations.append(f"{label}: its job may not run in a `container:` image")
    return violations


def environment_producer_violations(workflow: str, document: dict) -> list[str]:
    """The job output a pinned matrix binding reads is written by its pinned step.

    The matrix pin alone names `needs.<job>.outputs.<name>`; the producing job
    could map that output to a literal (`[{"monitoring_environment":
    "release"}]`) or another step. So the output mapping, the producing step
    (unique id, in any case) and its whole script are pinned, and the step runs
    with the default shell, in the workspace, with no `env:` of its own or
    around it. The commands the script runs come from the protected
    configuration and the binary built from the same revision.
    """
    pin = ENVIRONMENT_PRODUCERS.get(workflow)
    if pin is None:
        return []
    job_name, outputs, step_id, shape = pin
    label = f"{workflow}: jobs.{job_name}"
    jobs = _exact(document, "jobs")
    jobs = jobs if isinstance(jobs, dict) else {}
    job = _exact(jobs, job_name)
    if not isinstance(job, dict):
        return [f"{label} must exist exactly once and produce the bound environment names"]
    violations: list[str] = []
    declared = _exact(job, "outputs")
    declared = declared if isinstance(declared, dict) else {}
    for name, expected in outputs.items():
        spellings = [key for key in declared if isinstance(key, str) and key.casefold() == name]
        if spellings != [name] or declared[name] != expected:
            violations.append(f"{label}.outputs.{name} must be exactly {expected}")
    step = _producer_step(job, step_id)
    step_label = f"{label}, step {step_id!r}"
    if step is None or not isinstance(step.get("run"), str):
        return violations + [f"{step_label} must exist exactly once and run the pinned script"]
    if any(
        not isinstance(key, str) or key.casefold() not in {"name", "id", "if", "run"}
        for key in step
    ):
        violations.append(
            f"{step_label} may set only name, id, if and run (no uses, shell, "
            "working-directory, env or continue-on-error)"
        )
    violations.extend(_unconditioned_step_violations(step_label, document, job, step))
    if not pinned_run_matches(step["run"], shape):
        violations.append(f"{step_label} must match its pinned script")
    return violations


def computed_environment_binding_violations(
    workflow: str, job_name: str, job: dict, document: dict
) -> list[str]:
    """A computed `environment:` is allowed only as a pinned binding.

    See `COMPUTED_ENVIRONMENT_BINDINGS`: every pinned value comes from a source
    that cannot yield the reserved `release` name, and every other computed
    binding is refused, because GitHub would resolve it at run time.
    """
    value = _folded(job, "environment")
    if value is None:
        return []
    label = f"{workflow}: jobs.{job_name}"
    name = _environment_name(value)
    if isinstance(name, str) and "${{" not in name:
        return []
    pin = COMPUTED_ENVIRONMENT_BINDINGS.get((workflow, job_name))
    if pin is None or value != pin[0] or job.get("environment") != pin[0]:
        return [
            f"{label}: a computed `environment:` binding is allowed only as a pinned "
            "binding whose value source cannot name the reserved "
            f"`{RELEASE_ENVIRONMENT}` environment (COMPUTED_ENVIRONMENT_BINDINGS)"
        ]
    binding, matrix = pin
    if matrix is not None:
        strategy = _exact(job, "strategy")
        if not isinstance(strategy, dict) or _exact(strategy, "matrix") != matrix:
            return [f"{label}: strategy.matrix must be exactly {matrix} for {binding}"]
        producer = ENVIRONMENT_PRODUCERS[workflow][0]
        needs = _exact(job, "needs")
        needs = [needs] if isinstance(needs, str) else needs
        if not isinstance(needs, list) or producer not in needs:
            return [f"{label}: binds {binding}, so it must need {producer!r}"]
        return environment_producer_violations(workflow, document)
    # A dispatch input: the bound job must wait for a preflight job that
    # refuses an unsafe or reserved name before the binding is evaluated.
    needs = _exact(job, "needs")
    needs = [needs] if isinstance(needs, str) else needs
    jobs = _exact(document, "jobs")
    preflight = _exact(jobs, "preflight") if isinstance(jobs, dict) else None
    steps = _exact(preflight, "steps") if isinstance(preflight, dict) else None
    guards = [
        step
        for step in (steps if isinstance(steps, list) else [])
        if isinstance(step, dict) and _folded(step, "name") == DISPATCH_ENVIRONMENT_GUARD_STEP
    ]
    guard = guards[0] if len(guards) == 1 else None
    refusal = (
        f"{label}: binds {binding}, so it must need a `preflight` job whose step "
        f"{DISPATCH_ENVIRONMENT_GUARD_STEP!r} runs the pinned guard (`shell: bash`) "
        f"that refuses an unsafe name, `{RELEASE_ENVIRONMENT}`, `settings-audit`, "
        "`*-monitor` or an undeclared environment before the binding"
    )
    # No job condition on either side: `if: always()` on the bound job would
    # run it after a failed preflight, and a preflight that can be skipped or
    # soft-fail guards nothing.
    if (
        not isinstance(needs, list)
        or "preflight" not in needs
        or _folded(job, "if") is not None
        or not isinstance(preflight, dict)
        or _folded(preflight, "if") is not None
        or guard is None
        or set(guard) != {"name", "shell", "env", "run"}
        or guard.get("shell") != DISPATCH_ENVIRONMENT_GUARD_SHELL
        or guard.get("env") != DISPATCH_ENVIRONMENT_GUARD_ENV
        or not isinstance(guard.get("run"), str)
        or not pinned_run_matches(guard["run"], DISPATCH_ENVIRONMENT_GUARD)
    ):
        return [refusal]
    return [
        f"{label}: {violation}"
        for violation in _unconditioned_step_violations(
            f"preflight step {DISPATCH_ENVIRONMENT_GUARD_STEP!r}", document, preflight, guard
        )
    ]


def registry_secret_environment_violations(workflow: str, document: dict) -> list[str]:
    """Only release.yml's publisher jobs read registry credentials, bound to `release`.

    `docker` alone reads `secrets.DOCKERHUB_*` and `crates-io` alone reads
    `secrets.CARGO_REGISTRY_TOKEN` (`REGISTRY_PUBLISHERS`). The parsed tree is
    read, with quoted scalars decoded, so a spelling cannot hide a
    `secrets.DOCKERHUB_*` or `secrets['DOCKERHUB_*']` reference
    (`decoded_secret_context_violations` refuses every indexed or whole-context
    form anyway); anchors, aliases and merge keys never reach here because the
    strict reader refuses them, and every key is read in any letter case.

    - Any other job, even one bound to `release` (or the other publisher), and
      a workflow-level `env:` are refused.
    - Only the publisher jobs may bind the reviewer-free `release` environment,
      in any letter case, and each reads no secret but its own registry
      credentials and GITHUB_TOKEN. A computed binding must be pinned
      (`computed_environment_binding_violations`).
    - A reusable-workflow call job is refused outright: the called workflow's
      jobs can bind this repository's `release` environment and read its
      secrets, and the policy cannot read them.
    - Two spellings of one job id are refused, so a publisher cannot be
      shadowed by a `Docker:` job.
    """
    violations: list[str] = []
    jobs = _folded(document, "jobs")
    if jobs is _AMBIGUOUS:
        return [f"{workflow}: `jobs:` is spelled more than once"]
    if isinstance(jobs, dict):
        outside = {
            key: value
            for key, value in document.items()
            if not (isinstance(key, str) and key.casefold() == "jobs")
        }
    else:
        outside, jobs = document, {}
    outside_text = json.dumps(outside, ensure_ascii=False)
    for registry in REGISTRY_PUBLISHERS:
        if registry.reference.search(outside_text):
            violations.append(
                f"{workflow}: secrets.{registry.label} may be read only by "
                f"{REGISTRY_SECRET_WORKFLOW} jobs.{registry.job}, never at workflow level"
            )
    folded_ids: dict[str, list[str]] = {}
    for job_name in jobs:
        if isinstance(job_name, str):
            folded_ids.setdefault(job_name.casefold(), []).append(job_name)
    for spellings in folded_ids.values():
        if len(spellings) > 1:
            violations.append(
                f"{workflow}: job ids {', '.join(sorted(spellings))} differ only in case"
            )
    publisher_jobs = " or ".join(f"jobs.{registry.job}" for registry in REGISTRY_PUBLISHERS)
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        text = json.dumps(job, ensure_ascii=False)
        own = next(
            (
                registry
                for registry in REGISTRY_PUBLISHERS
                if workflow == REGISTRY_SECRET_WORKFLOW and job_name == registry.job
            ),
            None,
        )
        label = f"{workflow}: jobs.{job_name}"
        if _folded(job, "uses") is not None:
            violations.append(
                f"{label}: a reusable-workflow call is refused; the called workflow's "
                f"jobs could bind the reviewer-free `{RELEASE_ENVIRONMENT}` environment "
                "and read its secrets where this policy cannot read them"
            )
        value = _folded(job, "environment")
        name = _environment_name(value) if value is not _AMBIGUOUS else None
        if value is _AMBIGUOUS or name is _AMBIGUOUS:
            violations.append(f"{label}: `environment:` is spelled more than once")
        for registry in REGISTRY_PUBLISHERS:
            if not registry.reference.search(text):
                continue
            if registry is not own:
                violations.append(
                    f"{label}: secrets.{registry.label} may be read only by "
                    f"{REGISTRY_SECRET_WORKFLOW} jobs.{registry.job}"
                )
            elif value is not job.get("environment") or _bound_environment(job) != RELEASE_ENVIRONMENT:
                violations.append(
                    f"{label}: reads secrets.{registry.label}, so it must "
                    f"bind `environment: {RELEASE_ENVIRONMENT}`; without it the registry "
                    "push token is a repository or organization secret released to any "
                    "pushed branch"
                )
        if (
            own is None
            and isinstance(name, str)
            and name.strip().casefold() == RELEASE_ENVIRONMENT
        ):
            violations.append(
                f"{label}: only {REGISTRY_SECRET_WORKFLOW} "
                f"{publisher_jobs} may bind the reviewer-free "
                f"`{RELEASE_ENVIRONMENT}` environment"
            )
        if value is not _AMBIGUOUS:
            violations.extend(
                computed_environment_binding_violations(workflow, job_name, job, document)
            )
        if own is not None:
            others = sorted(
                {
                    match.group(0).split(".", 1)[1].strip().upper()
                    for match in NAMED_SECRET.finditer(text)
                }
                - REGISTRY_JOB_OTHER_SECRETS
            )
            others = [name for name in others if not own.owns(name)]
            if others:
                violations.append(
                    f"{label}: the registry publishing job may read "
                    f"only {own.label} and GITHUB_TOKEN; found "
                    + ", ".join(others)
                )
    deduplicated: list[str] = []
    for violation in violations:
        if violation not in deduplicated:
            deduplicated.append(violation)
    return deduplicated


# -- Local actions --------------------------------------------------------------
#
# A step's `uses: ./path` runs an action from the checked-out tree, which no
# commit pin covers, so the text fences must read what it runs. Every local
# reference must therefore name, by a plain path, a composite action under
# `.github/actions/` (where `action_files` pins its own `uses:`) that the
# strict reader parses; anything else is refused rather than guessed at. That
# includes a local reusable workflow (`jobs.<id>.uses: ./...`), which would
# carry none of its caller's pins, and a path into another checkout (`trusted/`),
# which the judged tree does not hold. Each action a workflow reaches, directly
# or through another local action, is judged by that workflow's fences.
LOCAL_ACTION_ROOT = (".github", "actions")
LOCAL_ACTION_FILES = ("action.yml", "action.yaml")
_LOCAL_ACTION_COMPONENT = re.compile(r"[A-Za-z0-9_.-]+")


# A candidate-referenced document is read by the trusted policy job, so its
# size is bounded before it is opened: an unbounded read of a huge regular
# file (or, before containment was enforced, a device) can exhaust the job.
MAX_REFERENCED_DOCUMENT_BYTES = 1024 * 1024


def _read_contained_reference(root: Path, parts: tuple[str, ...]) -> tuple[str | None, str | None]:
    """Read one candidate-referenced file, fail-closed.

    The reference comes from candidate YAML, so nothing about it is trusted:
    every component must be a plain path component, the resolved path must
    be exactly the in-tree path those components name (no symbolic link
    anywhere along it), the target must be a regular file, and its size is
    capped before and while it is read. Returns `(text, None)` or
    `(None, refusal)`.
    """
    if not parts or any(
        part in ("", ".", "..") or not _LOCAL_ACTION_COMPONENT.fullmatch(part) for part in parts
    ):
        return None, "must name a file inside the tree by a plain path"
    path = root.joinpath(*parts)
    expected = Path(os.path.realpath(root)).joinpath(*parts)
    if Path(os.path.realpath(path)) != expected:
        return None, "must be a regular file inside the tree reached through no symbolic link"
    try:
        info = os.lstat(path)
    except OSError as error:
        return None, f"cannot be read: {error}"
    if not stat.S_ISREG(info.st_mode):
        return None, "must be a regular file inside the tree reached through no symbolic link"
    if info.st_size > MAX_REFERENCED_DOCUMENT_BYTES:
        return None, f"exceeds the {MAX_REFERENCED_DOCUMENT_BYTES}-byte referenced-document limit"
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_REFERENCED_DOCUMENT_BYTES + 1)
    except OSError as error:
        return None, f"cannot be read: {error}"
    if len(data) > MAX_REFERENCED_DOCUMENT_BYTES:
        return None, f"exceeds the {MAX_REFERENCED_DOCUMENT_BYTES}-byte referenced-document limit"
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError as error:
        return None, f"is not valid UTF-8: {error}"


def resolve_local_action(root: Path, reference: str) -> tuple[str, dict | None, str | None]:
    """The action file a `./` reference runs and its parsed document, or a refusal."""
    parts = reference[2:].removesuffix("/").split("/")
    if (
        len(parts) < 3
        or tuple(parts[:2]) != LOCAL_ACTION_ROOT
        or any(
            part in (".", "..") or not _LOCAL_ACTION_COMPONENT.fullmatch(part)
            for part in parts
        )
    ):
        return reference, None, "must name a directory below ./.github/actions/ by a plain path"
    directory = root.joinpath(*parts)
    found = [
        directory / name for name in LOCAL_ACTION_FILES
        if (directory / name).is_symlink() or (directory / name).exists()
    ]
    if len(found) != 1:
        return reference, None, "must resolve to exactly one action.yml or action.yaml"
    path = found[0]
    relative = "/".join((*parts, path.name))
    text, refusal = _read_contained_reference(root, (*parts, path.name))
    if text is None:
        return relative, None, refusal
    try:
        document = parse_workflow(text)
    except WorkflowSyntaxError as error:
        return relative, None, f"is outside the YAML subset the policy reads: {error}"
    runs = document.get("runs")
    if (
        not isinstance(runs, dict)
        or runs.get("using") != "composite"
        or not isinstance(runs.get("steps"), list)
    ):
        return relative, None, "must be a composite action (runs.using: composite) with steps"
    return relative, document, None


# A local action is judged as the tree carries it, and the runner reads it from
# the workspace when the step runs. A checkout of another revision over the
# workspace root before that step would run an action no rule judged. The
# protected default branch was judged when it merged, so that ref is allowed;
# any other ref or repository, or a path that may be the root, is not.
# A `git checkout` in a `run:` script is program behavior, outside these rules.
JUDGED_CHECKOUT_REFS = ("${{ github.event.repository.default_branch }}",)
JUDGED_CHECKOUT_REPOSITORIES = ("${{ github.repository }}",)
# A plain relative path whose components do not start with `.`: never the root,
# `..`, or a dot directory such as `.github`.
_CHECKOUT_SUBDIRECTORY = re.compile(
    r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/?"
)


def _replaces_workspace(step) -> bool:
    """Whether a step checks an unjudged revision out over the workspace root."""
    if not isinstance(step, dict):
        return False
    uses = [value for key, value in step.items() if key.casefold() == "uses"]
    if not any(
        isinstance(value, str) and value.casefold().startswith("actions/checkout@")
        for value in uses
    ):
        return False
    inputs = [value for key, value in step.items() if key.casefold() == "with"]
    if not inputs:
        return False
    if len(inputs) != 1 or not isinstance(inputs[0], dict):
        return True

    def given(name: str) -> list:
        return [value for key, value in inputs[0].items() if key.casefold() == name]

    paths, refs, repositories = given("path"), given("ref"), given("repository")
    subdirectory = (
        len(paths) == 1
        and isinstance(paths[0], str)
        and _CHECKOUT_SUBDIRECTORY.fullmatch(paths[0]) is not None
    )
    if subdirectory:
        return False  # The workspace's own actions are untouched.
    return (
        len(refs) > 1
        or len(repositories) > 1
        or any(ref not in JUDGED_CHECKOUT_REFS for ref in refs)
        or any(name not in JUDGED_CHECKOUT_REPOSITORIES for name in repositories)
    )


def workspace_checkout_violations(workflow: str, document: dict) -> list[str]:
    """No job runs a local action after checking out an unjudged revision at the root."""
    violations: list[str] = []
    jobs = document.get("jobs")
    for job_name, job in jobs.items() if isinstance(jobs, dict) else ():
        steps = job.get("steps") if isinstance(job, dict) else None
        replaced: str | None = None
        for index, step in enumerate(steps if isinstance(steps, list) else ()):
            local = isinstance(step, dict) and any(
                key.casefold() == "uses" and isinstance(value, str) and value.startswith("./")
                for key, value in step.items()
            )
            if local and replaced is not None:
                violations.append(
                    f"{workflow}: jobs.{job_name}.steps[{index}]: a local action may not run "
                    f"after {replaced} checks another revision out over the workspace root; "
                    "check it out into a subdirectory instead"
                )
            if replaced is None and _replaces_workspace(step):
                replaced = f"jobs.{job_name}.steps[{index}]"
    return violations


def local_action_fence_violations(workflow: str, label: str, action: dict) -> list[str]:
    """The text fences of `workflow`, applied to a local action it runs."""
    violations = workflow_channel_violations(label, action)
    if workflow in RUN_EXPRESSIONS:
        allowed, refusal = (), (
            "is refused: an action an Environment-bound workflow runs may not "
            "interpolate into run:"
        )
    else:
        allowed, refusal = RUN_TRUSTED_EXPRESSIONS, "is not an allowlisted run value"
    violations.extend(
        _run_interpolation_violations(label, action, lambda job: allowed, refusal)
    )
    violations.extend(shell_expression_violations(label, action))
    violations.extend(python_isolation_violations(label, action))
    runs = action.get("runs")
    steps = runs.get("steps") if isinstance(runs, dict) else None
    for index, step in enumerate(steps if isinstance(steps, list) else ()):
        if _replaces_workspace(step):
            violations.append(
                f"{label}: runs.steps[{index}]: a local action may not check another "
                "revision out over the workspace root, where later local actions are read"
            )
    protected = protected_environment_names(workflow)
    if protected:
        violations.extend(guarded_environment_violations(label, action, (), protected))
    if workflow == ".github/workflows/apply-on-merge.yml":
        violations.extend(gitforgeops_scalar_violations(label, action, set()))
    return violations


def local_action_violations(
    root: Path, workflow: str, document: dict, cache: dict | None = None
) -> list[str]:
    """Every local action `workflow` reaches resolves and passes its fences."""
    cache = {} if cache is None else cache
    violations: list[str] = []
    pending = [
        (workflow, reference) for reference in workflow_action_references(document)
        if reference.startswith("./")
    ]
    seen: set[str] = set()
    while pending:
        source, reference = pending.pop(0)
        if reference in seen:
            continue
        seen.add(reference)
        if reference not in cache:
            cache[reference] = resolve_local_action(root, reference)
        relative, action, refusal = cache[reference]
        if action is None:
            violations.append(f"{source}: local action {reference!r} {refusal}")
            continue
        violations.extend(
            local_action_fence_violations(workflow, f"{relative} (run by {workflow})", action)
        )
        pending.extend(
            (relative, nested) for nested in workflow_action_references(action)
            if nested.startswith("./")
        )
    return violations


# Every launch-required status check context, with the one workflow whose job
# of the same key reports it. These are `audit_settings.REQUIRED_STATUS_CHECKS`,
# which `bootstrap_repo_settings.py` writes into the `main` ruleset; a test keeps
# the two in step, because this checker imports nothing from the tree it judges.
REQUIRED_CHECK_WORKFLOWS = {
    "rust-ci-check": ".github/workflows/rust-ci.yml",
    "security-cargo-audit": ".github/workflows/security.yml",
    SUPPLY_CHAIN_POLICY_JOB: SUPPLY_CHAIN_POLICY_PATH,
    "state-guard-reject-state-edits": ".github/workflows/state-guard.yml",
    "gitforgeops-required-static-validation": ".github/workflows/validate-pr.yml",
}


# Every workflow file the protected branch has reviewed. A candidate may not
# add a workflow the checker does not know: a new file runs with repository
# privileges the moment it lands on the default branch, and no per-workflow
# fence below has ever been written for it. Adding one is a two-step change —
# land the allowlist entry (and any fences) first, then the workflow.
KNOWN_WORKFLOWS = frozenset({
    "alloy-consumer.yml",
    "apply-on-merge.yml",
    "base-image-pin-canary.yml",
    # CodeQL and the image scan, which #632 moves out of `security.yml`: a
    # workflow an organization ruleset requires by path may not use CodeQL
    # actions other than `upload-sarif`. It reports no required check.
    "code-scanning.yml",
    "drift-check.yml",
    # The Edge main early warning, moving out of validator-pin-canary.yml so
    # pull requests that change it can run it. Fenced by
    # `edge_main_drift_violations`.
    "edge-main-drift.yml",
    "lifecycle.yml",
    "materialize-file.yml",
    "release.yml",
    "rotate.yml",
    "rust-ci.yml",
    "security.yml",
    "settings-audit.yml",
    "state-guard.yml",
    "supply-chain-policy.yml",
    "trusted-pr-review.yml",
    "validate-pr.yml",
    "validator-pin-canary.yml",
})

# Triggers whose definition comes from the protected default branch while the
# event concerns untrusted pull-request bytes. Only these reviewed workflows
# may use them; a new user is refused until the protected-branch checker
# grows an entry (and fences) for it.
PRIVILEGED_TRIGGER_OWNERS = {
    "pull_request_target": frozenset({
        "state-guard.yml",
        "supply-chain-policy.yml",
    }),
    "workflow_run": frozenset({"trusted-pr-review.yml"}),
}

# The one hosted runner image every job must name. Exact, not a family: a
# floating label (`ubuntu-latest`) silently changes the build environment.
RUNNER_IMAGE = "ubuntu-26.04"


def _workflow_events(document: dict) -> list[str] | None:
    """The trigger event names of a parsed workflow, or None when unreadable."""
    candidates = [value for key, value in document.items() if str(key).casefold() == "on"]
    if len(candidates) != 1:
        return None
    on = candidates[0]
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return on
    if isinstance(on, dict):
        return list(on)
    return None


EDGE_MAIN_DRIFT_WORKFLOW = "edge-main-drift.yml"
# The issue writer's exact condition, whitespace-normalized: it runs after
# any finished check, never for a pull request, and only on the default
# branch. GitHub compares expression strings case-insensitively, so the
# `EDGE_MAIN_DRIFT_REF_GUARD` step repeats the branch check case-sensitively
# before the token-bearing step.
EDGE_MAIN_DRIFT_ISSUE_IF = (
    "!cancelled() && needs.edge-main-drift.result != 'cancelled' && "
    "needs.edge-main-drift.result != 'skipped' && github.event_name != 'pull_request' && "
    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
)
EDGE_MAIN_DRIFT_REF_GUARD = {
    "name": "Require protected default branch",
    "env": {
        "SOURCE_REF": "${{ github.ref }}",
        "EXPECTED_REF": "refs/heads/${{ github.event.repository.default_branch }}",
    },
    "run": (
        '[ "$SOURCE_REF" = "$EXPECTED_REF" ] || { '
        'echo "::error::The Edge main drift issue may be written only from $EXPECTED_REF." '
        "exit 1 }"
    ),
}
# The reviewed report-handling step: its inputs are the check's result and
# report and the job's own token, nothing else; its script is pinned by
# SHA-256 so an edit to it is reviewed here, on the protected branch.
EDGE_MAIN_DRIFT_ISSUE_STEP = {
    "name": "Open, update or close the Edge main tracking issue",
    "env": {
        "GH_TOKEN": "${{ github.token }}",
        "CHECK_RESULT": "${{ needs.edge-main-drift.result }}",
        "OUTCOME": "${{ needs.edge-main-drift.outputs.outcome }}",
        "EDGE_COMMIT": "${{ needs.edge-main-drift.outputs.edge-commit }}",
        "REPORT": "${{ needs.edge-main-drift.outputs.report }}",
    },
    "run_sha256": "e13218132d56cb07b13fa6d8cd16138327daf68f9dd4a745ae53c8156da296e0",
}


def edge_main_drift_violations(text: str) -> list[str]:
    """Fences for `edge-main-drift.yml`, which runs an unpinned Edge binary.

    The job that runs the Edge `main` image (and, on a pull request, the
    candidate's code) gets no secret: no workflow- or job-level `env`, no
    environment, no `secrets.` reference, and only `contents: read`. It stays
    away from the validator allowlist and caches. Only the issue job writes;
    its condition, its case-sensitive default-branch guard and its reviewed
    report step are pinned exactly, so it checks out and runs no code and
    takes nothing from the check job but its result and report.
    """
    name = EDGE_MAIN_DRIFT_WORKFLOW
    violations = workflow_name_violations(name, text, "Edge Main Drift")
    try:
        document = parse_workflow(text)
    except WorkflowSyntaxError:
        return violations
    if document.get("permissions") != {"contents": "read"}:
        violations.append(f"{name}: workflow permissions must be exactly `contents: read`")
    for key in ("env", "defaults"):
        if key in document:
            violations.append(
                f"{name}: workflow-level `{key}` is refused; every job would inherit it"
            )
    jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
    check = jobs.get("edge-main-drift")
    issue = jobs.get("edge-main-drift-issue")
    if not isinstance(check, dict) or not isinstance(issue, dict) or len(jobs) != 2:
        return violations + [
            f"{name}: exactly the `edge-main-drift` and `edge-main-drift-issue` jobs are allowed"
        ]
    for job_id, job in (("edge-main-drift", check), ("edge-main-drift-issue", issue)):
        for key in ("environment", "env", "container", "services", "uses", "secrets"):
            if key in job:
                violations.append(f"{name}: the {job_id} job must not set `{key}`")

    if check.get("permissions") != {"contents": "read"}:
        violations.append(f"{name}: the edge-main-drift job must hold only `contents: read`")
    check_text = json.dumps(check)
    for forbidden in (
        "secrets.",
        "install-ferrum-edge.sh",
        "ferrum-edge-checksums.txt",
        "actions/cache",
    ):
        if forbidden in check_text:
            violations.append(f"{name}: the edge-main-drift job must not use {forbidden!r}")

    if issue.get("permissions") != {"contents": "read", "issues": "write"}:
        violations.append(
            f"{name}: the issue job must hold exactly `contents: read` and `issues: write`"
        )
    if issue.get("needs") != "edge-main-drift":
        violations.append(f"{name}: the issue job must need exactly `edge-main-drift`")
    if " ".join(str(issue.get("if", "")).split()) != EDGE_MAIN_DRIFT_ISSUE_IF:
        violations.append(
            f"{name}: the issue job condition must be exactly {EDGE_MAIN_DRIFT_ISSUE_IF!r}"
        )
    steps = issue.get("steps")
    if not isinstance(steps, list) or len(steps) != 2 or not all(
        isinstance(step, dict) for step in steps
    ):
        return violations + [
            f"{name}: the issue job must run exactly the default-branch guard and the "
            "reviewed report step"
        ]
    guard, report = steps
    if (
        set(guard) != {"name", "env", "run"}
        or guard.get("name") != EDGE_MAIN_DRIFT_REF_GUARD["name"]
        or guard.get("env") != EDGE_MAIN_DRIFT_REF_GUARD["env"]
        or " ".join(str(guard.get("run", "")).split()) != EDGE_MAIN_DRIFT_REF_GUARD["run"]
    ):
        violations.append(
            f"{name}: the issue job must start with the case-sensitive default-branch guard"
        )
    if (
        set(report) != {"name", "env", "run"}
        or report.get("name") != EDGE_MAIN_DRIFT_ISSUE_STEP["name"]
        or report.get("env") != EDGE_MAIN_DRIFT_ISSUE_STEP["env"]
        or hashlib.sha256(str(report.get("run", "")).encode("utf-8")).hexdigest()
        != EDGE_MAIN_DRIFT_ISSUE_STEP["run_sha256"]
    ):
        violations.append(
            f"{name}: the issue job's report step must be the reviewed one (name, inputs and "
            "script pinned); change it here on the protected branch first"
        )
    return violations


def workflow_allowlist_violations(workflow: str, document: dict) -> list[str]:
    """A candidate adds no unreviewed workflow, privileged trigger, or runner.

    `workflow` is the path relative to the repository root. Read from the
    parsed workflow: the file must be in `KNOWN_WORKFLOWS`, a privileged
    trigger (`PRIVILEGED_TRIGGER_OWNERS`) may appear only in its reviewed
    owners, and every job that runs steps must name `RUNNER_IMAGE` exactly
    (a reusable-workflow call job, keyed by `uses:`, has no runner of its own).
    """
    basename = workflow.rsplit("/", 1)[-1]
    violations: list[str] = []
    if basename not in KNOWN_WORKFLOWS:
        violations.append(
            f"{workflow}: workflow is not in the reviewed allowlist "
            "(KNOWN_WORKFLOWS); land the allowlist entry and its fences on the "
            "protected branch before adding the workflow"
        )
    events = _workflow_events(document)
    if events is None:
        violations.append(f"{workflow}: a workflow must declare exactly one readable `on:`")
    else:
        for event in events:
            if not isinstance(event, str):
                violations.append(f"{workflow}: trigger {event!r} is not a plain event name")
                continue
            owners = PRIVILEGED_TRIGGER_OWNERS.get(event.casefold())
            if owners is not None and basename not in owners:
                violations.append(
                    f"{workflow}: trigger {event!r} runs the protected-branch "
                    "definition against untrusted pull-request bytes and is "
                    f"reviewed only for {', '.join(sorted(owners))}"
                )
    for jobs in (value for key, value in document.items() if str(key).casefold() == "jobs"):
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            folded = {str(key).casefold(): value for key, value in job.items()}
            if "uses" in folded:
                continue
            runs_on = folded.get("runs-on")
            if runs_on != RUNNER_IMAGE:
                violations.append(
                    f"{workflow}: job {job_id!r} must run on {RUNNER_IMAGE!r} "
                    f"exactly; found {runs_on!r}"
                )
    return violations


def _impersonated_check(workflow: str, job_id: str, spelled: str) -> str | None:
    """The required context `spelled` names, unless this is that context's own job."""
    context = spelled.strip().casefold()
    home = REQUIRED_CHECK_WORKFLOWS.get(context)
    if home is None or (workflow == home and job_id == context):
        return None
    return context


def policy_check_impersonation_violations(workflow: str, document: dict) -> list[str]:
    """Only a required check's own job may report its context.

    A ruleset requires a check by name, and a check run is named by its job's
    key or its `name:`. A candidate's `pull_request` workflows run its own
    definitions, so a job keyed or named like a required one would put a
    second, candidate-defined result under the required name. For
    `trusted-supply-chain-policy` and `state-guard-reject-state-edits`, which
    come from `pull_request_target` workflows the pull request cannot edit,
    that second result would come from code no protected definition reviewed.
    Read from the parsed workflow: no job key and no job `name:` may equal a
    context in `REQUIRED_CHECK_WORKFLOWS` (in any case, ignoring surrounding
    whitespace) except the job keyed by that context in its own workflow, and
    no job `name:` may be computed with `${{ }}`. A matrix suffix or a reusable
    workflow's `caller / callee` form can never equal a context.

    This is defense in depth. In the #470 experiments a same-name success from
    a separate workflow did not override a failing trusted run; a head no
    trusted run judged, or a deleted run replaced by a posted check, is fenced
    by the organization ruleset that requires every workflow in
    `REQUIRED_CHECK_WORKFLOWS` by path (docs/github-launch-controls.md, 2a;
    #632).

    `workflow` is the path relative to the repository root.
    """
    violations: list[str] = []
    for jobs in (value for key, value in document.items() if key.casefold() == "jobs"):
        if jobs is None:
            continue
        if not isinstance(jobs, dict):
            violations.append(f"{workflow}: `jobs` must be a mapping of jobs")
            continue
        for job_id, job in jobs.items():
            label = f"{workflow}: job {job_id!r}"
            claimed = [_impersonated_check(workflow, job_id, job_id)]
            if not isinstance(job, dict):
                violations.append(f"{label}: a job must be a mapping")
                job = {}
            for key, name in job.items():
                if key.casefold() != "name" or name is None:
                    continue
                if not isinstance(name, str):
                    violations.append(f"{label}: a job display name must be one string")
                elif "${{" in name:
                    violations.append(
                        f"{label}: a job display name must be a literal, so no "
                        "workflow can compute a required check name; "
                        f"found {name!r}"
                    )
                else:
                    claimed.append(_impersonated_check(workflow, job_id, name))
            for context in dict.fromkeys(item for item in claimed if item is not None):
                home = REQUIRED_CHECK_WORKFLOWS[context].rsplit("/", 1)[-1]
                violations.append(
                    f"{label}: only job {context!r} of {home} may define the "
                    f"{context!r} check"
                )
    return violations


def ruleset_workflow_codeql_violations(workflow: str, document: dict) -> list[str]:
    """A workflow the organization ruleset requires may not run CodeQL.

    The workflows in `REQUIRED_CHECK_WORKFLOWS` are required by path through
    an organization ruleset (docs/github-launch-controls.md, 2a; #632), and
    GitHub refuses to start a ruleset workflow that uses any CodeQL action
    except `github/codeql-action/upload-sarif`. Such a run never starts, so
    every pull request would be blocked. CodeQL lives in `code-scanning.yml`.
    The ban covers reusable workflows the file calls, so job-level `uses:`
    and local actions are refused here too.
    """
    if workflow not in set(REQUIRED_CHECK_WORKFLOWS.values()):
        return []
    violations: list[str] = []
    # The ban also covers CodeQL reached through a reusable workflow, and a
    # local action can hide it from this scan. None of these workflows needs
    # either, so both are refused outright.
    for jobs in (value for key, value in document.items() if key.casefold() == "jobs"):
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            if isinstance(job, dict) and any(key.casefold() == "uses" for key in job):
                violations.append(
                    f"{workflow}: job {job_id!r} calls a reusable workflow; a "
                    "ruleset-required workflow must define its steps itself"
                )
    for reference in workflow_action_references(document):
        if reference.strip().startswith("./"):
            violations.append(
                f"{workflow}: a ruleset-required workflow may not use the local "
                f"action {reference!r}"
            )
            continue
        action = reference.strip().split("@", 1)[0].casefold()
        if action.startswith("github/codeql-action/") and action != (
            "github/codeql-action/upload-sarif"
        ):
            violations.append(
                f"{workflow}: a ruleset-required workflow may not use {reference!r}; "
                "GitHub refuses to start it (only upload-sarif is allowed). Run "
                "CodeQL from code-scanning.yml"
            )
    return violations


# Workflows that may grant a token the right to create check runs or commit
# statuses. Empty: with either, a job could report any context name it
# computes at run time, which no static rule can see.
STATUS_WRITE_ALLOWED: frozenset[str] = frozenset()


def status_write_permission_violations(workflow: str, document: dict) -> list[str]:
    """No workflow may let its token create check runs or commit statuses.

    Read from the parsed workflow, at every `permissions:` (workflow and job
    level): a string must be `read-all`, and a mapping may give `checks` and
    `statuses` (any case) only `read` or `none`. `write-all` grants both.
    Workflows in `STATUS_WRITE_ALLOWED` (none) are exempt.
    """
    if workflow in STATUS_WRITE_ALLOWED:
        return []
    violations: list[str] = []
    for permissions in _values_for_key(document, "permissions"):
        if permissions is None:
            continue
        if isinstance(permissions, str):
            if permissions.strip().casefold() != "read-all":
                violations.append(
                    f"{workflow}: permissions: {permissions!r} may grant checks or "
                    "statuses write; use read-all or a mapping"
                )
            continue
        if not isinstance(permissions, dict):
            violations.append(f"{workflow}: permissions must be read-all or a mapping")
            continue
        for scope, level in permissions.items():
            if scope.casefold() not in ("checks", "statuses"):
                continue
            if not (isinstance(level, str) and level.strip().casefold() in ("read", "none")):
                violations.append(
                    f"{workflow}: {scope.casefold()} may only be read; a token that "
                    "writes check runs or commit statuses can report a required "
                    f"check under any name; found {scope}: {level!r}"
                )
    return violations


CARGO_AUDIT_JOB = "security-cargo-audit"
# Stands in for the toolchain, which `rust_toolchain_violations` pins per step.
PINNED_RUST_TOOLCHAIN = "<rust toolchain>"
# The parsed `security-cargo-audit` job. It is a required check defined by the
# pull request itself, so substrings anywhere in the file prove nothing: `true`
# with the trusted command commented out below it, an `exit 0` or `|| true`
# around it, a skipped or failure-tolerant step, an added step or a job-level
# `env:`/`defaults:` (`BASH_ENV`, another shell) all keep every substring and
# report success. Exact rather than substring, like
# `SUPPLY_CHAIN_POLICY_SHAPE`: only action commits (the repository-wide rule
# and `CARGO_AUDIT_ACTIONS` judge them) and the toolchain are free.
CARGO_AUDIT_JOB_SHAPE = {
    "runs-on": "ubuntu-26.04",
    "timeout-minutes": "20",
    "permissions": {"contents": "read"},
    "steps": [
        {
            "uses": f"actions/checkout@{PINNED_ACTION_COMMIT}",
            "with": {"persist-credentials": "false"},
        },
        {
            "name": "Check out trusted cargo-audit policy",
            "if": "github.event_name == 'pull_request'",
            "uses": f"actions/checkout@{PINNED_ACTION_COMMIT}",
            "with": {
                "ref": "${{ github.event.repository.default_branch }}",
                "path": "trusted-cargo-audit",
                "persist-credentials": "false",
            },
        },
        {
            "name": "Install Rust toolchain",
            "uses": f"dtolnay/rust-toolchain@{PINNED_ACTION_COMMIT}",
            "with": {"toolchain": PINNED_RUST_TOOLCHAIN},
        },
        {
            "name": "Install cargo-audit",
            "uses": f"taiki-e/install-action@{PINNED_ACTION_COMMIT}",
            "with": {"tool": "cargo-audit@0.22.1", "checksum": "true", "fallback": "none"},
        },
        {
            "name": "Test audit policy gate",
            "env": {"EVENT_NAME": "${{ github.event_name }}"},
            "run": "\n".join(
                (
                    'if [ "$EVENT_NAME" = pull_request ]; then',
                    "  python3 -I trusted-cargo-audit/.github/scripts/tests/test_check_cargo_audit.py",
                    "else",
                    "  python3 -I .github/scripts/tests/test_check_cargo_audit.py",
                    "fi",
                )
            ),
        },
        {
            "name": "Enforce cargo audit policy",
            "env": {"EVENT_NAME": "${{ github.event_name }}"},
            "run": "\n".join(
                (
                    'if [ "$EVENT_NAME" = pull_request ]; then',
                    "  python3 -I trusted-cargo-audit/.github/scripts/check_cargo_audit.py \\",
                    "    --policy trusted-cargo-audit/.github/cargo-audit-policy.json \\",
                    '    --source-root "$GITHUB_WORKSPACE"',
                    "else",
                    "  python3 -I .github/scripts/check_cargo_audit.py",
                    "fi",
                )
            ),
        },
    ],
}



_PINNED_USES_VALUE = re.compile(r"([^@\s]+)@[0-9a-f]{40}")
# Workflow-level keys that reach every job's shell.
_SHELL_REACHING_WORKFLOW_KEYS = ("env", "defaults")


def _normalized_cargo_audit_step(step):
    """A parsed step with its action commit and toolchain made placeholders."""
    if not isinstance(step, dict):
        return step
    uses = step.get("uses")
    match = _PINNED_USES_VALUE.fullmatch(uses) if isinstance(uses, str) else None
    if match is None:
        return step
    step = {**step, "uses": f"{match.group(1)}@{PINNED_ACTION_COMMIT}"}
    with_inputs = step.get("with")
    if (
        match.group(1) == "dtolnay/rust-toolchain"
        and isinstance(with_inputs, dict)
        and "toolchain" in with_inputs
    ):
        step["with"] = {**with_inputs, "toolchain": PINNED_RUST_TOOLCHAIN}
    return step


def cargo_audit_job_shape_violations(text: str) -> list[str]:
    """The required `security-cargo-audit` job must keep its reviewed, parsed shape.

    Read from the strict workflow reader, so a comment is never a command and
    a command is never hidden in a comment. Workflow-level `env:` and
    `defaults:` are refused too: they reach this job's shell without appearing
    in it.
    """
    try:
        document = parse_workflow(text)
    except WorkflowSyntaxError as error:
        return [
            "security.yml: the cargo-audit gate must be in the YAML subset the "
            f"policy reads: {error}"
        ]
    violations = [
        f"security.yml: workflow-level {key!r} reaches the required {CARGO_AUDIT_JOB!r} "
        "job's shell (a startup file, another shell or working directory); the "
        "workflow must not set it"
        for key in document
        if key.casefold() in _SHELL_REACHING_WORKFLOW_KEYS
    ]
    jobs = document.get("jobs")
    job = jobs.get(CARGO_AUDIT_JOB) if isinstance(jobs, dict) else None
    if not isinstance(job, dict):
        violations.append(f"security.yml: the required {CARGO_AUDIT_JOB!r} job is missing")
        return violations
    return violations + _cargo_audit_shape_differences(job, CARGO_AUDIT_JOB_SHAPE)


def _cargo_audit_shape_differences(job: dict, shape: dict) -> list[str]:
    """How a parsed `security-cargo-audit` job differs from a reviewed shape."""
    violations: list[str] = []
    for key in sorted(set(job) | set(shape)):
        if key != "steps" and job.get(key) != shape.get(key):
            violations.append(
                f"security.yml: {CARGO_AUDIT_JOB} must keep its reviewed job keys; "
                f"{key!r} should be {shape.get(key)!r}, "
                f"found {job.get(key)!r}"
            )
    steps = job.get("steps")
    found_steps = (
        [_normalized_cargo_audit_step(step) for step in steps]
        if isinstance(steps, list)
        else []
    )
    expected_steps = shape["steps"]
    for index in range(max(len(found_steps), len(expected_steps))):
        found = found_steps[index] if index < len(found_steps) else "<end of steps>"
        wanted = expected_steps[index] if index < len(expected_steps) else "<end of steps>"
        if found != wanted:
            violations.append(
                f"security.yml: {CARGO_AUDIT_JOB} must keep its reviewed steps (the "
                "trusted checker, its tests and exception policy on pull requests; "
                "no commented-out, skipped, swallowed or added command); step "
                f"{index + 1} should be {wanted!r}, found {found!r}"
            )
            break
    return violations


def trusted_cargo_audit_policy_violations(text: str) -> list[str]:
    """The dependency gate must run `main`'s checker against `main`'s exceptions.

    Under `on: pull_request` this workflow file is itself supplied by the pull
    request's head, so without this assertion one commit could add a
    cargo-audit exception *and* delete the trusted checkout that stops the
    exception from counting — and the gate would report success. The trusted
    supply-chain runner reads the candidate's copy of `security.yml`, which is
    the only place an assertion about it can be enforced. The parsed job is
    pinned by `cargo_audit_job_shape_violations`; the substring checks below
    keep their specific messages.

    Push and schedule runs keep executing the tree's own checker: there is no
    untrusted author there, and pinning them to the default branch would stop
    a merged policy change from ever taking effect.
    """
    violations = cargo_audit_job_shape_violations(text)

    checkout = named_step(text, "Check out trusted cargo-audit policy")
    if checkout is None:
        violations.append(
            "security.yml: the cargo-audit gate must check out the protected default branch"
        )
    else:
        for required in (
            "if: github.event_name == 'pull_request'",
            "ref: ${{ github.event.repository.default_branch }}",
            "path: trusted-cargo-audit",
        ):
            if required not in checkout:
                violations.append(
                    f"security.yml: trusted cargo-audit checkout is missing {required!r}"
                )

    for required in (
        "python3 -I trusted-cargo-audit/.github/scripts/tests/test_check_cargo_audit.py",
        "python3 -I trusted-cargo-audit/.github/scripts/check_cargo_audit.py",
        "--policy trusted-cargo-audit/.github/cargo-audit-policy.json",
        '--source-root "$GITHUB_WORKSPACE"',
    ):
        if required not in text:
            violations.append(
                f"security.yml: trusted cargo-audit policy runner is missing {required!r}"
            )

    # The findings must still be computed against the candidate's own
    # dependency graph; only the checker and the exception list are pinned.
    if "--policy .github/cargo-audit-policy.json" in text:
        violations.append(
            "security.yml: a pull request must not supply its own cargo-audit exception policy"
        )
    return violations


MINT_STEP = "- name: Mint narrowly scoped state-writer token"


_JOBS_KEY_RE = re.compile(r"^jobs:\s*$", re.MULTILINE)
_TOP_LEVEL_KEY_RE = re.compile(r"^(?!#)\S", re.MULTILINE)
_JOB_HEADER_RE = re.compile(r"^  (?P<name>[A-Za-z0-9_-]+):\n", re.MULTILINE)


def workflow_jobs(text: str) -> list[tuple[str, str]]:
    """Every job under `jobs:`, with its own body.

    Scoped to the `jobs:` mapping rather than every two-space key in the file.
    A bare indentation match also collects `on:`'s triggers — `push`,
    `schedule` — as "jobs", and a per-job security rule that silently runs
    against a trigger block is a rule nobody can reason about.
    """
    start = _JOBS_KEY_RE.search(text)
    if start is None:
        return []
    section = _TOP_LEVEL_KEY_RE.split(text[start.end():], maxsplit=1)[0]
    jobs: list[tuple[str, str]] = []
    for match in _JOB_HEADER_RE.finditer(section):
        # A job's body ends at the next line indented two spaces or less that
        # is not a comment. Bounding it at the next *recognized* header instead
        # would fold a job whose header this parser does not recognize (a
        # quoted key, a trailing comment) into the preceding job, hiding it
        # from the per-job checks that count what each job does.
        body = _JOB_BOUNDARY_RE.split(section[match.end():], maxsplit=1)[0]
        jobs.append((match.group("name"), body))
    return jobs


def privileged_jobs(text: str) -> list[tuple[str, str]]:
    """Every job that mints the state-writer token, with its own body.

    The install-before-mint-before-commit rule is about ONE job's step
    sequence. Measured across a whole file it silently stops meaning anything
    as soon as a workflow has two privileged jobs: `rfind` picks up the second
    job's build and `find` the first job's mint, and the ordering test compares
    steps that never run in the same runner.

    Returning the jobs lets the rule be applied where it is true — in each of
    them — which is both the correct reading and a strictly stronger one.
    """
    return [(name, body) for name, body in workflow_jobs(text) if MINT_STEP in body]


def state_writer_token_violations(
    workflow: str, text: str, commit_step: str
) -> list[str]:
    violations: list[str] = []
    if "token: ${{ steps.state-writer.outputs.token }}" in text:
        violations.append(
            f"{workflow}: state-writer token must not be persisted by checkout"
        )
    jobs = privileged_jobs(text)
    assigned_mints = sum(body.count(MINT_STEP) for _, body in jobs)
    if assigned_mints != text.count(MINT_STEP):
        violations.append(
            f"{workflow}: every state-writer token mint must belong to a validated job"
        )
    if not jobs:
        violations.append(
            f"{workflow}: no job mints the state-writer token, so the ownership "
            "ledger is never published"
        )
    for name, body in jobs:
        install_index = body.rfind("run: cargo install --path . --locked")
        mint_index = body.find(MINT_STEP)
        commit_index = body.find(commit_step)
        if not (install_index >= 0 and install_index < mint_index < commit_index):
            violations.append(
                f"{workflow}: job {name!r}: state-writer token must be minted after "
                "untrusted builds and immediately before state persistence"
            )
    for required in (
        "STATE_WRITER_TOKEN: ${{ steps.state-writer.outputs.token }}",
        "git config --local http.https://github.com/.extraheader",
        "git config --local --unset-all http.https://github.com/.extraheader",
    ):
        if required not in text:
            violations.append(
                f"{workflow}: ephemeral push authentication is missing {required!r}"
            )
    return violations


STATE_PUSH_RETRY_REQUIRED = (
    "DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
    'git push origin "HEAD:$DEFAULT_BRANCH"',
    'git fetch origin "$DEFAULT_BRANCH"',
    'git rebase "origin/$DEFAULT_BRANCH"',
)
STATE_PUSH_RETRY_FORBIDDEN = (
    "git fetch origin main",
    "origin/main",
)


_NEXT_STEP_RE = re.compile(r"\n      - (?:name|uses):")


def state_push_retry_violations(workflow: str, text: str, commit_step: str) -> list[str]:
    """State commits must rebase and push against the repository default branch.

    The freshness guard already parameterises checkout and ancestry on
    ``DEFAULT_BRANCH``; hardcoding ``origin/main`` in the post-mutation push
    retry loop breaks on forks whose default branch is not literally ``main``.
    """
    violations: list[str] = []
    commit_index = text.find(commit_step)
    if commit_index < 0:
        return [f"{workflow}: a {commit_step!r} step is required"]
    commit_block = text[commit_index:]
    next_step = _NEXT_STEP_RE.search(commit_block[1:])
    if next_step is not None:
        commit_block = commit_block[: next_step.start() + 1]
    for forbidden in STATE_PUSH_RETRY_FORBIDDEN:
        if forbidden in commit_block:
            violations.append(
                f"{workflow}: {commit_step!r} must not hardcode {forbidden!r}; "
                "use the repository default branch"
            )
    for required in STATE_PUSH_RETRY_REQUIRED:
        if required not in commit_block:
            violations.append(
                f"{workflow}: {commit_step!r} is missing default-branch push retry "
                f"control {required!r}"
            )
    return violations


# -- Release gate --------------------------------------------------------------
#
# `release.yml`'s `authorize-release` job decides whether a pushed commit may be
# published: the commit must map to exactly one merged pull request whose
# launch checks passed on its head. The job checks out the release commit and
# runs `RELEASE_GATE_HELPER` from it (#473). That code comes from the release
# commit, which this checker judged on its pull request, so the checker pins
# what a pull request must not weaken: the helper's exact invocation, the
# launch check list, the GitHub Actions App binding and the sampling budget.
#
# It also pins a small import, reference and call surface. Those pins catch
# drift and accidental reach; they are not a sandbox. A value passed through a
# variable or computed indirectly may be invisible to them, and the helper's
# control flow is program behavior: a rewritten helper could simply report
# success. Exact-head review of every change to the helper is the control
# against a deliberate rewrite, as for any other script.
RELEASE_GATE_WORKFLOW = ".github/workflows/release.yml"
RELEASE_GATE_HELPER = ".github/scripts/release_gate.py"
RELEASE_GATE_JOB = "authorize-release"
RELEASE_GATE_STEP = "Verify the published commit passed every required check"
# The contexts `bootstrap_repo_settings.py` requires on `main`, as
# `<workflow> / <job>`.
RELEASE_GATE_REQUIRED_CHECKS = (
    "Rust CI / rust-ci-check",
    "Security / security-cargo-audit",
    "GitForgeOps Supply-Chain Policy / trusted-supply-chain-policy",
    "GitForgeOps State Guard / state-guard-reject-state-edits",
    "GitForgeOps PR Static Validation / gitforgeops-required-static-validation",
)
RELEASE_GATE_APP_ID = 15368
RELEASE_GATE_BUDGET_SECONDS = 900
RELEASE_GATE_TIMEOUT_MINUTES = "16"
RELEASE_GATE_HELPER_RUN = (f"python3 -I {RELEASE_GATE_HELPER}",)
RELEASE_GATE_ENV = {
    "GH_TOKEN": "${{ github.token }}",
    "REPO": "${{ github.repository }}",
    "RELEASE_SHA": "${{ github.sha }}",
    "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
}
RELEASE_GATE_MARKERS = (
    "release commit must map to exactly one merged PR",
    "Release merge association is not yet available and unambiguous",
    "--required",
    "bucket,name,workflow",
)
# Module constants of the helper, each bound exactly once, to exactly this.
RELEASE_GATE_PINS = {
    "REQUIRED_CHECKS": RELEASE_GATE_REQUIRED_CHECKS,
    "ACTIONS_APP_ID": RELEASE_GATE_APP_ID,
    "BUDGET_SECONDS": RELEASE_GATE_BUDGET_SECONDS,
}
RELEASE_GATE_IMPORTS = frozenset(
    {"json", "os", "re", "subprocess", "sys", "time", "urllib.parse"}
)
# `from` imports, by module, with the names each may import.
RELEASE_GATE_FROM_IMPORTS = {
    "__future__": frozenset({"annotations"}),
    "typing": frozenset({"Callable"}),
}
# Every use of an imported name, as the whole dotted chain it heads. An
# imported name may not be used bare (except `Callable`), rebound, or followed
# by any other attribute, so the helper cannot walk from an allowed module to
# another (`re.enum.sys`, `urllib.parse.sys`, `json.codecs.open`).
RELEASE_GATE_REFERENCES = frozenset(
    {
        ("Callable",),
        ("json", "JSONDecoder"),
        ("os", "environ"),
        ("re", "compile"),
        ("subprocess", "TimeoutExpired"),
        ("subprocess", "run"),
        ("sys", "stderr"),
        ("sys", "stderr", "write"),
        ("sys", "stdout"),
        ("sys", "stdout", "write"),
        ("time", "monotonic"),
        ("time", "sleep"),
        ("urllib", "parse", "quote"),
    }
)
# References that may only be called, never passed on.
RELEASE_GATE_CALLED = frozenset(
    {("subprocess", "run"), ("sys", "stderr", "write"), ("sys", "stdout", "write")}
)
# The `gh` subcommands the helper may run. Any other (`alias`, `extension`,
# `config`) could define, install or run another program.
RELEASE_GATE_GH_COMMANDS = (("api",), ("pr", "checks"))
RELEASE_GATE_FORBIDDEN_NAMES = frozenset(
    {
        "__builtins__",
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "help",
        "input",
        "locals",
        "open",
        "setattr",
        "vars",
    }
)
RELEASE_GATE_RUN_KEYWORDS = frozenset({"capture_output", "check", "env", "timeout"})
RELEASE_GATE_RUN_ENV = "self.subprocess_env"
RELEASE_GATE_FRAME_ATTRIBUTES = frozenset(
    {
        "ag_code",
        "ag_frame",
        "cr_code",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "gi_code",
        "gi_frame",
        "tb_frame",
        "tb_next",
    }
)
RELEASE_GATE_MAIN_GUARD = "if __name__ == '__main__':\n    raise SystemExit(main())"


def _python_bindings(tree: ast.AST, name: str) -> int:
    """How many places in `tree` bind `name`, in any form Python allows."""
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            count += node.id == name and not isinstance(node.ctx, ast.Load)
        elif isinstance(node, ast.arg):
            count += node.arg == name
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            count += node.name == name
        elif isinstance(node, ast.alias):
            count += (node.asname or node.name.split(".")[0]) == name
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            count += name in node.names
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            count += node.name == name
        elif isinstance(node, ast.MatchMapping):
            count += node.rest == name
    return count


def _module_constant(tree: ast.Module, name: str):
    """The literal value a top-level statement assigns to `name`, or None."""
    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets = [statement.target]
        else:
            continue
        if len(targets) == 1 and isinstance(targets[0], ast.Name) and targets[0].id == name:
            try:
                return ast.literal_eval(statement.value)
            except (ValueError, TypeError, SyntaxError, RecursionError):
                return None
    return None


def _folded_string(node: ast.AST) -> str | None:
    """The text a literal string expression builds, or None if it is not one.

    Folds literals joined by `+`, f-strings of literals and `"sep".join` of a
    literal list or tuple, so `"GITHUB_" + "ENV"` reads as one name. A name
    built from a variable is program behavior, left to review.
    """
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _folded_string(node.left), _folded_string(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                value = value.value
            text = _folded_string(value)
            if text is None:
                return None
            parts.append(text)
        return "".join(parts)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        separator = _folded_string(node.func.value)
        items = [_folded_string(item) for item in node.args[0].elts]
        if separator is None or any(item is None for item in items):
            return None
        return separator.join(items)
    return None


def _reference_chain(node: ast.Name, parents: dict[int, ast.AST]) -> tuple[tuple, ast.expr]:
    """The dotted chain `node` heads (`sys.stdout.write`) and its outermost node."""
    chain = [node.id]
    top: ast.expr = node
    parent = parents.get(id(top))
    while isinstance(parent, ast.Attribute) and parent.value is top:
        chain.append(parent.attr)
        top = parent
        parent = parents.get(id(top))
    return tuple(chain), top


def _release_gate_run_violations(label: str, call: ast.Call) -> list[str]:
    """`subprocess.run` runs a literal `gh api` or `gh pr checks` argument list."""
    command = call.args[0] if len(call.args) == 1 else None
    words: list[str] = []
    for element in command.elts if isinstance(command, ast.List) else []:
        if not (isinstance(element, ast.Constant) and isinstance(element.value, str)):
            break
        words.append(element.value)
    env_keywords = [keyword for keyword in call.keywords if keyword.arg == "env"]
    if (
        words[:1] == ["gh"]
        and any(tuple(words[1 : 1 + len(sub)]) == sub for sub in RELEASE_GATE_GH_COMMANDS)
        and all(keyword.arg in RELEASE_GATE_RUN_KEYWORDS for keyword in call.keywords)
        and len(env_keywords) == 1
        and ast.unparse(env_keywords[0].value) == RELEASE_GATE_RUN_ENV
    ):
        return []
    return [
        f"{label}: line {call.lineno}: subprocess.run may only run a literal `gh api` or "
        "`gh pr checks` argument list, with "
        + ", ".join(sorted(RELEASE_GATE_RUN_KEYWORDS))
        + f" and env={RELEASE_GATE_RUN_ENV}"
    ]


def release_gate_helper_violations(root: Path) -> list[str]:
    """The helper keeps its pinned constants, imports, references and calls."""
    label = RELEASE_GATE_HELPER
    path = root / RELEASE_GATE_HELPER
    if not path.exists() and not path.is_symlink():
        return [f"{label}: release.yml runs the helper, so it must exist"]
    if path.is_symlink() or not path.is_file():
        return [f"{label}: must be a regular file"]
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=label)
    except (SyntaxError, UnicodeDecodeError, ValueError) as error:
        return [f"{label}: the helper must parse as Python: {error}"]
    violations: list[str] = []
    for name, expected in RELEASE_GATE_PINS.items():
        value = _module_constant(tree, name)
        if type(value) is not type(expected) or value != expected:
            violations.append(f"{label}: {name} must be assigned exactly {expected!r}")
        if _python_bindings(tree, name) != 1:
            violations.append(f"{label}: {name} must be bound once, at module level")
        if not any(
            isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
            for node in ast.walk(tree)
        ):
            violations.append(f"{label}: {name} must be read by the gate")
    parents = {
        id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }
    main_guard_name = None
    if tree.body and isinstance(tree.body[-1], ast.If):
        guard_test = tree.body[-1].test
        if isinstance(guard_test, ast.Compare) and isinstance(guard_test.left, ast.Name):
            main_guard_name = guard_test.left
    imported: dict[str, int] = {}
    strings: list[str] = []
    channel_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in RELEASE_GATE_IMPORTS or alias.asname is not None:
                    violations.append(
                        f"{label}: line {node.lineno}: import {alias.name!r} is not allowed "
                        f"(only {', '.join(sorted(RELEASE_GATE_IMPORTS))}, unaliased)"
                    )
                name = alias.asname or alias.name.split(".")[0]
                imported[name] = imported.get(name, 0) + 1
        elif isinstance(node, ast.ImportFrom):
            allowed = RELEASE_GATE_FROM_IMPORTS.get(node.module or "", frozenset())
            for alias in node.names:
                if node.level or alias.name not in allowed or alias.asname is not None:
                    violations.append(
                        f"{label}: line {node.lineno}: `from` imports are allowed only as "
                        + "; ".join(
                            f"from {module} import {', '.join(sorted(names))}"
                            for module, names in sorted(RELEASE_GATE_FROM_IMPORTS.items())
                        )
                    )
                name = alias.asname or alias.name
                imported[name] = imported.get(name, 0) + 1
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            violations.append(
                f"{label}: line {node.lineno}: dunder attribute {node.attr!r} is not allowed"
            )
        elif isinstance(node, ast.Attribute) and node.attr in RELEASE_GATE_FRAME_ATTRIBUTES:
            violations.append(
                f"{label}: line {node.lineno}: frame or generator attribute "
                f"{node.attr!r} is not allowed"
            )
        elif isinstance(node, ast.MatchClass):
            violations.append(
                f"{label}: line {node.lineno}: class patterns read attributes no rule judges"
            )
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.append(node.value)
        text = _folded_string(node)
        if text is not None:
            scanned = _scan_text(text)
            if "github_" in scanned or _FILE_CHANNEL.search(scanned):
                channel_lines.add(node.lineno)
    for line in sorted(channel_lines):
        violations.append(
            f"{label}: line {line}: the helper may not name a GitHub runner variable or "
            "env-file channel, even split across literals"
        )
    roots = {reference[0] for reference in RELEASE_GATE_REFERENCES} | set(imported)
    for name in sorted(roots):
        if imported.get(name, 0) > 1 or _python_bindings(tree, name) != imported.get(name, 0):
            violations.append(f"{label}: {name!r} may be bound only by its one import")
    if _python_bindings(tree, "dict"):
        violations.append(f"{label}: 'dict' may not be rebound")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Name):
            continue
        if node.id.startswith("__") and not (
            node.id == "__name__" and node is main_guard_name
        ):
            violations.append(f"{label}: line {node.lineno}: dunder name {node.id!r} is not allowed")
            continue
        if node.id in RELEASE_GATE_FORBIDDEN_NAMES:
            violations.append(f"{label}: line {node.lineno}: {node.id!r} is not allowed")
            continue
        if node.id not in roots or not isinstance(node.ctx, ast.Load):
            continue
        chain, top = _reference_chain(node, parents)
        parent = parents.get(id(top))
        dotted = ".".join(chain)
        if chain not in RELEASE_GATE_REFERENCES:
            violations.append(
                f"{label}: line {node.lineno}: {dotted} is not an allowed reference"
            )
        elif not isinstance(top.ctx, ast.Load):
            violations.append(f"{label}: line {node.lineno}: {dotted} may only be read")
        elif chain in RELEASE_GATE_CALLED and not (
            isinstance(parent, ast.Call) and parent.func is top
        ):
            violations.append(f"{label}: line {node.lineno}: {dotted} must be called")
        elif chain == ("os", "environ") and not (
            isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Name)
            and parent.func.id == "dict"
            and len(parent.args) == 1
            and parent.args[0] is top
            and not parent.keywords
        ):
            violations.append(
                f"{label}: line {node.lineno}: os.environ may be read only as "
                "`dict(os.environ)`, so the helper never changes the environment gh inherits"
            )
        elif chain == ("subprocess", "run"):
            violations.extend(_release_gate_run_violations(label, parent))
    for marker in RELEASE_GATE_MARKERS:
        if not any(marker in text for text in strings):
            violations.append(f"{label}: missing checked-merge publication gate {marker!r}")
    if not tree.body or ast.unparse(tree.body[-1]) != RELEASE_GATE_MAIN_GUARD:
        violations.append(
            f"{label}: the helper must end with `if __name__ == \"__main__\": "
            "raise SystemExit(main())`"
        )
    return violations


def release_gate_violations(root: Path, document: dict) -> list[str]:
    """`authorize-release` runs the pinned helper right after a plain checkout."""
    label = f"{RELEASE_GATE_WORKFLOW}: job {RELEASE_GATE_JOB!r}, step {RELEASE_GATE_STEP!r}"
    jobs = document.get("jobs")
    job = jobs.get(RELEASE_GATE_JOB) if isinstance(jobs, dict) else None
    steps = job.get("steps") if isinstance(job, dict) else None
    steps = steps if isinstance(steps, list) else []
    gates = [
        step for step in steps
        if isinstance(step, dict) and step.get("name") == RELEASE_GATE_STEP
    ]
    if len(gates) != 1 or not isinstance(gates[0].get("run"), str):
        return [
            f"{RELEASE_GATE_WORKFLOW}: job {RELEASE_GATE_JOB!r} must run step "
            f"{RELEASE_GATE_STEP!r} exactly once"
        ]
    step = gates[0]
    violations: list[str] = []
    if not pinned_run_matches(step["run"], RELEASE_GATE_HELPER_RUN):
        violations.append(f"{label} must run exactly `{RELEASE_GATE_HELPER_RUN[0]}`")
    if any(
        key in step for key in ("uses", "shell", "working-directory", "if", "continue-on-error")
    ):
        violations.append(f"{label} runs the helper unconditionally, in the default shell")
    if any(key.casefold() in ("defaults", "env") for node in (document, job) for key in node):
        violations.append(
            f"{label}: workflow and job env or run defaults may not change what the helper "
            "or gh reads"
        )
    if step.get("env") != RELEASE_GATE_ENV:
        violations.append(
            f"{label} must bind exactly "
            + ", ".join(f"{name}: {value}" for name, value in RELEASE_GATE_ENV.items())
        )
    if step.get("timeout-minutes") != RELEASE_GATE_TIMEOUT_MINUTES:
        violations.append(
            f"{label} must keep timeout-minutes: {RELEASE_GATE_TIMEOUT_MINUTES}, above the "
            f"{RELEASE_GATE_BUDGET_SECONDS}-second sampling budget"
        )
    index = next(position for position, candidate in enumerate(steps) if candidate is step)
    checkout = steps[0] if index == 1 else None
    uses = checkout.get("uses") if isinstance(checkout, dict) else None
    if not (
        isinstance(uses, str)
        and uses.split("@", 1)[0] == "actions/checkout"
        and set(checkout) == {"uses", "with"}
        and checkout["with"] == {"persist-credentials": "false"}
    ):
        violations.append(
            f"{label} must be the job's second step, right after one `actions/checkout` of "
            "the release commit with only `persist-credentials: false` (no ref, repository "
            "or path)"
        )
    return violations + release_gate_helper_violations(root)


_PACKAGE_MANAGER_RE = re.compile(r"\b(?:apt-get|apk|dnf|yum)\b")
_RELEASE_PUSH_TRIGGER_RE = re.compile(
    r"^  push:\s*$\n(?P<body>(?:^    .*\n|^      .*\n)*)",
    re.MULTILINE,
)
_RELEASE_BRANCH_FILTER_RE = re.compile(r"^\s+branches(?:-ignore)?\s*:", re.MULTILINE | re.IGNORECASE)
_FORK_GUARD_RE = re.compile(r"^\s*if: .*repository\.fork", re.MULTILINE)
_JOB_ENVIRONMENT_RE = re.compile(r"^ {4}environment\s*:", re.MULTILINE)
_SECRETS_EXPRESSION_RE = re.compile(r"\$\{\{[^}]*\bsecrets\b", re.IGNORECASE)
_PATHS_FILTER_RE = re.compile(r"^\s+paths\s*:", re.MULTILINE)


RELEASE_RECORDS = Path("release/records")


def release_record_violations(base: Path, candidate: Path) -> list[str]:
    """Finalized release records are immutable.

    `release/records/<tag>.json` is the support record of a published
    release: its source SHA, image digest, validator pin and lifecycle
    evidence. Once a record is on the protected branch, a later change must not
    rewrite or delete it, or the published release's support evidence would
    change after the fact. The protected-branch checker compares every record
    in its own tree (`base`) with the candidate byte for byte; a run whose base
    and candidate are the same tree has nothing to compare.
    """
    base_records = base / RELEASE_RECORDS
    if base.resolve() == candidate.resolve() or not base_records.is_dir():
        return []
    violations: list[str] = []
    for record in sorted(base_records.glob("*.json")):
        if not record.is_file() or record.is_symlink():
            continue
        relative = (RELEASE_RECORDS / record.name).as_posix()
        target = candidate / RELEASE_RECORDS / record.name
        if target.is_symlink() or not target.is_file():
            violations.append(
                f"{relative}: a finalized release record must not be removed"
            )
        elif target.read_bytes() != record.read_bytes():
            violations.append(
                f"{relative}: a finalized release record is immutable; record a "
                "new release instead of rewriting this one"
            )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="repository root to inspect (checker code may live in a trusted checkout)",
    )
    parser.add_argument(
        "--write-manifest",
        type=Path,
        help="write the exact reviewed build inputs after policy validation",
    )
    args = parser.parse_args(argv)
    # Before any read: a link out of the tree, or a special file, would make
    # every later rule judge something other than what the tree carries. The
    # root is judged as given, so a root that is itself a link is refused.
    tree_violations = candidate_tree_violations(Path(os.path.abspath(args.root)))
    if tree_violations:
        print("Supply-chain policy violations:", file=sys.stderr)
        for violation in tree_violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    root = args.root.resolve()
    workflows = root / ".github" / "workflows"
    checked_action_files = action_files(root)
    # Every workflow must be spelled so the rules find it, and be in the YAML
    # subset the structural rules read, before any rule runs
    # (GHSA-x5m2-4555-q4cr).
    workflow_documents: dict[str, dict] = {}
    syntax_violations = workflow_extension_violations(root)
    for workflow in checked_action_files:
        if workflow.parent != workflows:
            continue
        relative = workflow.relative_to(root).as_posix()
        try:
            workflow_documents[relative] = parse_workflow(
                workflow.read_text(encoding="utf-8")
            )
        except WorkflowSyntaxError as error:
            syntax_violations.append(
                f"{relative}: workflow is outside the YAML subset the policy reads "
                f"(see check_supply_chain.py, Strict workflow reader): {error}"
            )
    if syntax_violations:
        print("Supply-chain policy violations:", file=sys.stderr)
        for violation in syntax_violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    violations: list[str] = []
    violations.extend(release_record_violations(ROOT, root))
    toolchain_path = root / "rust-toolchain.toml"
    rust_channel = read_rust_toolchain_channel(toolchain_path)
    if rust_channel is None:
        minimum_rust_toolchain = ".".join(str(part) for part in MIN_RUST_TOOLCHAIN)
        violations.append(
            "rust-toolchain.toml: expected [toolchain].channel to be a stable "
            f"X.Y.Z channel at or above {minimum_rust_toolchain}, "
            "with no legacy rust-toolchain file"
        )
    candidate_checker = root / ".github" / "scripts" / "check_supply_chain.py"
    if candidate_checker.is_symlink() or not candidate_checker.is_file():
        violations.append(
            ".github/scripts/check_supply_chain.py must remain a regular protected policy file"
        )
    action_pins: dict[str, list[str]] = {}
    local_actions: dict = {}
    for workflow in checked_action_files:
        text = workflow.read_text(encoding="utf-8")
        document = workflow_documents.get(workflow.relative_to(root).as_posix())
        if document is not None:
            references = workflow_action_references(document)
            violations.extend(
                unsafe_pr_checkout_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
        else:
            # A local action: its `uses:` are read from the parsed file, as the
            # runner reads them, never from a text scan a spelling can evade.
            try:
                local_document = parse_workflow(text)
                references = workflow_action_references(local_document)
                violations.extend(
                    unsafe_pr_checkout_violations(
                        workflow.relative_to(root).as_posix(), local_document
                    )
                )
            except WorkflowSyntaxError as error:
                references = []
                violations.append(
                    f"{workflow.relative_to(root)}: action is outside the YAML subset "
                    f"the policy reads, so its action pins cannot be read: {error}"
                )
        action_pins[str(workflow.relative_to(root))] = references
        for reference in references:
            if reference.startswith("./"):
                continue  # Judged by local_action_violations.
            if not ACTION_SHA.fullmatch(reference):
                violations.append(
                    f"{workflow.relative_to(root)}: action is not pinned to a 40-hex commit: {reference}"
                )
        if "ubuntu-latest" in text:
            violations.append(
                f"{workflow.relative_to(root)}: runner image must use an explicit Ubuntu release"
            )
        violations.extend(
            rust_toolchain_violations(
                str(workflow.relative_to(root)), text, rust_channel or "<invalid>"
            )
        )
        violations.extend(
            cargo_toolchain_violations(
                str(workflow.relative_to(root)), text, rust_channel or "<invalid>"
            )
        )
        raw_secret_context = whole_secrets_context_violations(
            str(workflow.relative_to(root)), text
        )
        violations.extend(raw_secret_context)
        violations.extend(
            secret_name_case_violations(str(workflow.relative_to(root)), text)
        )
        violations.extend(
            admin_jwt_binding_violations(str(workflow.relative_to(root)), text)
        )
        violations.extend(
            viewer_jwt_scope_violations(workflow.relative_to(root).as_posix(), text)
        )
        if document is not None:
            violations.extend(
                workflow_channel_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                run_expression_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                shell_expression_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                run_expression_source_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                probe_consumer_binding_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                monitoring_jwt_binding_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                registry_secret_environment_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                violation
                for violation in decoded_secret_context_violations(
                    str(workflow.relative_to(root)), document
                )
                if violation not in raw_secret_context
            )
            violations.extend(
                workflow_allowlist_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                policy_check_impersonation_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                status_write_permission_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                ruleset_workflow_codeql_violations(
                    workflow.relative_to(root).as_posix(), document
                )
            )
            violations.extend(
                local_action_violations(
                    root, workflow.relative_to(root).as_posix(), document, local_actions
                )
            )
            violations.extend(
                workspace_checkout_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                container_options_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                job_timeout_violations(workflow.relative_to(root).as_posix(), document)
            )
            violations.extend(
                python_isolation_violations(workflow.relative_to(root).as_posix(), document)
            )
        if "ferrum-edge-linux-x86_64" in text:
            violations.append(
                f"{workflow.relative_to(root)}: download must go through install-ferrum-edge.sh"
            )

    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    if rust_channel is not None:
        violations.extend(docker_builder_toolchain_violations(dockerfile, rust_channel))
    for image in FROM.findall(dockerfile):
        if "@sha256:" not in image:
            violations.append(f"Dockerfile: base image is not digest-pinned: {image}")
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
    if ".git" not in dockerignore:
        violations.append(".dockerignore must exclude .git from untrusted Docker builds")
    docker_instructions = "\n".join(
        line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")
    )
    if _PACKAGE_MANAGER_RE.search(docker_instructions):
        violations.append(
            "Dockerfile: release stages must not install from mutable package repositories"
        )
    if "cargo build --release --locked" not in docker_instructions:
        violations.append("Dockerfile: Cargo release build must enforce Cargo.lock")

    edge_main_drift = workflows / EDGE_MAIN_DRIFT_WORKFLOW
    if edge_main_drift.is_file():
        violations.extend(edge_main_drift_violations(edge_main_drift.read_text(encoding="utf-8")))

    rust_ci = (workflows / "rust-ci.yml").read_text(encoding="utf-8")
    if "tool: cargo-llvm-cov@0.9.0" not in rust_ci:
        violations.append("rust-ci.yml: cargo-llvm-cov must use exact version 0.9.0")
    violations.extend(rust_ci_test_scope_violations(rust_ci))

    for workflow_name, expected_name in (
        ("rust-ci.yml", "Rust CI"),
        ("security.yml", "Security"),
        ("state-guard.yml", "GitForgeOps State Guard"),
        ("validate-pr.yml", "GitForgeOps PR Static Validation"),
        ("validator-pin-canary.yml", "GitForgeOps Validator Pin Canary"),
        ("base-image-pin-canary.yml", "GitForgeOps Base Image Pin Canary"),
    ):
        workflow_text = (workflows / workflow_name).read_text(encoding="utf-8")
        violations.extend(
            workflow_name_violations(workflow_name, workflow_text, expected_name)
        )

    release = (workflows / "release.yml").read_text(encoding="utf-8")
    if "provenance: mode=max" not in release or "sbom: true" not in release:
        violations.append("release.yml: image provenance and SBOM must both be enabled")
    # One manifest digest is pushed to both registries, but an attestation is
    # bound to its `subject-name`: a consumer verifying `docker.io/<image>`
    # finds nothing unless that name is attested too.
    if release.count("uses: actions/attest-build-provenance@") != 2:
        violations.append(
            "release.yml: every published image name needs signed build provenance (GHCR and Docker Hub)"
        )
    for required in (
        "subject-name: ghcr.io/${{ github.repository }}",
        "subject-name: docker.io/${{ vars.DOCKERHUB_IMAGE || 'ferrumedge/ferrum-edge-git-forge-ops' }}",
    ):
        if required not in release:
            violations.append(
                f"release.yml: build provenance is missing subject {required!r}"
            )
    # Only a release tag publishes (#700). `authorize-release` requires a
    # lifecycle result that only an operator-dispatched, attested run can
    # produce, so a branch trigger fails on every merge; it would also
    # publish for the ledger commits `apply-on-merge.yml` and `rotate.yml`
    # push to `main`.
    release_push = _RELEASE_PUSH_TRIGGER_RE.search(release)
    release_push_body = release_push.group("body") if release_push else ""
    if _RELEASE_BRANCH_FILTER_RE.search(release_push_body):
        violations.append(
            "release.yml: the push trigger must not name branches; only release tags publish"
        )
    if "tags: ['v*']" not in release_push_body:
        violations.append("release.yml: push trigger must keep publishing release tags")
    # This repository is a template customers copy. A copy is not a fork, so
    # `github.event.repository.fork == false` is true on it, and gating on that
    # would have every customer repository attempt a Docker Hub publish to the
    # upstream namespace on its first push to `main`. Both release jobs must
    # name the upstream repository, or an explicit opt-in variable.
    release_gate = (
        "if: github.repository == 'ferrum-edge/ferrum-edge-git-forge-ops'"
        " || vars.GITFORGEOPS_RELEASE_ENABLED == 'true'"
    )
    if release.count(release_gate) != 2:
        violations.append(
            "release.yml: both release jobs must be gated on the upstream repository "
            "or GITFORGEOPS_RELEASE_ENABLED, so a template copy never publishes"
        )
    if _FORK_GUARD_RE.search(release):
        violations.append(
            "release.yml: a fork test does not distinguish a template copy from upstream"
        )
    for required in ("authorize-release:", "needs: authorize-release"):
        if required not in release:
            violations.append(
                f"release.yml: missing checked-merge publication gate {required!r}"
            )
    release_document = workflow_documents.get(RELEASE_GATE_WORKFLOW)
    if release_document is not None:
        violations.extend(release_gate_violations(root, release_document))
        release_jobs = release_document.get("jobs")
        docker_job = release_jobs.get("docker") if isinstance(release_jobs, dict) else None
        if not isinstance(docker_job, dict) or _bound_environment(docker_job) != RELEASE_ENVIRONMENT:
            violations.append(
                "release.yml: the docker job must bind "
                f"`environment: {RELEASE_ENVIRONMENT}` so the registry push token is "
                "released only to the default branch and protected release tags"
            )

    apply_workflow = (workflows / "apply-on-merge.yml").read_text(encoding="utf-8")
    if "vars.FERRUM_GATEWAY_MODE != 'file'" in apply_workflow:
        violations.append("apply-on-merge.yml: inequality routing can send unknown modes to API")
    for required in (
        "case \"$mode\" in",
        "steps.deployment-mode.outputs.mode == 'api'",
        "steps.deployment-mode.outputs.mode == 'file'",
        ".github/scripts/merge_context.py",
        "if ! gh api",
    ):
        if required not in apply_workflow:
            violations.append(
                f"apply-on-merge.yml: explicit validated mode mapping is missing {required!r}"
            )
    violations.extend(unconfigured_repo_skip_violations(apply_workflow))
    violations.extend(
        allocation_revision_binding_violations("apply-on-merge.yml", apply_workflow)
    )

    shard_limit, shard_limit_violations = credential_shard_limit(root)
    violations.extend(shard_limit_violations)
    violations.extend(import_shard_ceiling_violations(root))

    for privileged_workflow in PRIVILEGED_WORKFLOWS:
        text = (workflows / privileged_workflow).read_text(encoding="utf-8")
        if (
            privileged_workflow != "apply-on-merge.yml"
            and "Repository configuration is required before binding a deployment environment."
            not in text
        ):
            violations.append(
                f"{privileged_workflow}: must fail before environment binding when repo config is absent"
            )
        # Credential-consuming operations must retain this contract even when
        # a candidate removes every secret reference. Other privileged
        # workflows become covered if they start binding credential bundles.
        if (
            privileged_workflow in CREDENTIAL_BUNDLE_WORKFLOWS
            or mentions_secret(text, BUNDLE_SECRET_BINDING)
        ):
            if ".github/scripts/credential_bundles.py" not in text:
                violations.append(
                    f"{privileged_workflow}: credential bundles must use the fail-closed loader"
                )
            if "except json.JSONDecodeError" in text:
                violations.append(
                    f"{privileged_workflow}: malformed credential bundles must not fail open"
                )
            # The loader reads enumerated env bindings, so every shard the Rust
            # allocator may create has to be bound here by name. Cross-checked
            # against MAX_BUNDLE_SHARDS on both sides.
            violations.extend(
                credential_bundle_binding_violations(
                    privileged_workflow, text, shard_limit
                )
            )
            # $RUNNER_TEMP is wiped with the workspace; a bare `mktemp` lands in
            # a /tmp that self-hosted runners share between jobs and never clean.
            if '"${RUNNER_TEMP:-/tmp}/ferrum-creds-' not in text:
                violations.append(
                    f"{privileged_workflow}: the resolved credential file must live under $RUNNER_TEMP"
                )
        if "[skip ci]" in text:
            violations.append(
                f"{privileged_workflow}: state commits must not suppress required checks with [skip ci]"
            )

    monitoring_text = (workflows / MONITORING_WORKFLOW).read_text(encoding="utf-8")
    violations.extend(monitoring_workflow_violations(monitoring_text))
    violations.extend(cache_trust_split_violations(root))

    for state_writer_workflow in ("apply-on-merge.yml", "rotate.yml"):
        violations.extend(
            state_writer_preflight_violations(
                state_writer_workflow,
                (workflows / state_writer_workflow).read_text(encoding="utf-8"),
            )
        )

    # The per-step rule above only fires where the secret is bound. Name the
    # admin-API workflows too, so silently dropping the whole JWT block from one
    # of them — which would fail authentication rather than fall back to a
    # default — is caught here rather than at 2am against a live gateway.
    for admin_api_workflow in ADMIN_API_WORKFLOWS:
        text = (workflows / admin_api_workflow).read_text(encoding="utf-8")
        accepted = admin_api_jwt_bindings(admin_api_workflow)
        if not any(binding in text for binding in accepted):
            violations.append(
                f"{admin_api_workflow}: an admin-API workflow must bind "
                f"{' or '.join(repr(binding) for binding in accepted)} from the "
                "selected GitHub Environment"
            )

    for fresh_head_workflow, contract in FRESH_HEAD_WORKFLOWS.items():
        violations.extend(
            stale_deployment_guard_violations(
                fresh_head_workflow,
                (workflows / fresh_head_workflow).read_text(encoding="utf-8"),
                contract,
            )
        )

    violations.extend(
        deployment_scope_violations(
            root, (workflows / "apply-on-merge.yml").read_text(encoding="utf-8")
        )
    )

    settings_audit = (workflows / "settings-audit.yml").read_text(encoding="utf-8")
    # The audit token reads repository administration settings. As a repository
    # secret it was released to whatever workflow definition a dispatched ref
    # carried, so any branch a write-access collaborator can push was a path to
    # it. A dedicated environment whose deployment-branch policy admits only the
    # protected default branch is the non-bypassable fence: GitHub refuses to
    # release the secret to a job on any other ref, before a step runs. The
    # in-file ref preflight stays as the readable half of the same rule.
    if SETTINGS_AUDIT_ENVIRONMENT_BINDING not in settings_audit:
        violations.append(
            "settings-audit.yml: the audit job must bind "
            f"{SETTINGS_AUDIT_ENVIRONMENT_BINDING.strip()!r} so the "
            "administration-read token is fenced to the protected default branch"
        )
    for workflow in checked_action_files:
        if workflow.name == "settings-audit.yml":
            continue
        if mentions_secret(workflow.read_text(encoding="utf-8"), SETTINGS_AUDIT_TOKEN_REFERENCE):
            violations.append(
                f"{workflow.relative_to(root)}: the administration-read audit token "
                "may be read only by the environment-bound settings audit"
            )
    # GitHub disables scheduled workflows after 60 days of repository
    # inactivity, and an audit that has silently stopped reports no drift at
    # all. Manual dispatch is the recovery path, and it may select any ref, so
    # it carries the same protected-branch preflight the other manual workflows
    # use before the administration-read token is bound.
    for required in (
        "  workflow_dispatch:",
        "- name: Require protected default branch",
        "SOURCE_REF: ${{ github.ref }}",
        "EXPECTED_REF: refs/heads/${{ github.event.repository.default_branch }}",
        "STATE_WRITER_APP_ID: ${{ vars.GITFORGEOPS_STATE_APP_ID }}",
    ):
        if required not in settings_audit:
            violations.append(
                f"settings-audit.yml: dispatchable audit is missing {required!r}"
            )
    if settings_audit.find("- name: Require protected default branch") > settings_audit.find(
        "GH_TOKEN: ${{ secrets.SETTINGS_AUDIT_TOKEN }}"
    ):
        violations.append(
            "settings-audit.yml: the ref preflight must run before the audit token is bound"
        )

    for rename_sensitive_workflow, trusted_invocation, expected_count in (
        (
            "rust-ci.yml",
            "result=$(python3 -I trusted-scope/.github/scripts/changed_files.py",
            2,
        ),
        (
            "state-guard.yml",
            "helper=trusted-guard/.github/scripts/changed_files.py",
            1,
        ),
        (
            "validate-pr.yml",
            "result=$(python3 -I trusted-scope/.github/scripts/changed_files.py",
            1,
        ),
    ):
        text = (workflows / rename_sensitive_workflow).read_text(encoding="utf-8")
        violations.extend(
            trusted_classifier_violations(
                rename_sensitive_workflow,
                text,
                trusted_invocation,
                expected_count,
            )
        )

    for pr_workflow in (
        "rust-ci.yml",
        "security.yml",
        "validate-pr.yml",
    ):
        text = (workflows / pr_workflow).read_text(encoding="utf-8")
        violations.extend(pull_request_trigger_violations(pr_workflow, text))
    violations.extend(
        state_guard_trigger_violations(
            (workflows / "state-guard.yml").read_text(encoding="utf-8")
        )
    )
    security_workflow = (workflows / "security.yml").read_text(encoding="utf-8")
    violations.extend(supply_chain_policy_workflow_violations(root))
    violations.extend(trusted_cargo_audit_policy_violations(security_workflow))
    violations.extend(cargo_audit_install_violations(security_workflow))
    violations.extend(security_push_trigger_violations(security_workflow))
    violations.extend(security_trigger_violations(security_workflow))
    state_guard = (workflows / "state-guard.yml").read_text(encoding="utf-8")
    violations.extend(state_guard_helper_violations(state_guard))
    violations.extend(state_guard_override_authorize_violations(state_guard))
    violations.extend(state_guard_override_recheck_violations(state_guard))
    override_helper = root / ".github" / "scripts" / "state_override.py"
    if override_helper.is_symlink() or not override_helper.is_file():
        violations.append(
            "state-guard.yml: .github/scripts/state_override.py must remain a "
            "regular file; the guard cannot authorize an override without it"
        )

    for state_workflow, commit_step in (
        ("apply-on-merge.yml", "- name: Commit state + assembled (if changed)"),
        ("rotate.yml", "- name: Commit state update"),
    ):
        text = (workflows / state_workflow).read_text(encoding="utf-8")
        violations.extend(
            state_writer_token_violations(state_workflow, text, commit_step)
        )
        violations.extend(
            state_push_retry_violations(state_workflow, text, commit_step)
        )

    static_review = (workflows / "validate-pr.yml").read_text(encoding="utf-8")
    violations.extend(trusted_validator_probe_violations(static_review))
    if _JOB_ENVIRONMENT_RE.search(static_review):
        violations.append("validate-pr.yml: PR-built code must not bind an Environment")
    # Match the whole `secrets` context, not just `secrets.NAME` /
    # `secrets['NAME']`. `${{ toJSON(secrets) }}`,
    # `${{ fromJSON(toJSON(secrets)) }}` and a bare `${{ secrets }}` hand over
    # every environment secret at once and are exactly what the privileged
    # workflows use to load credential bundles — the form most worth catching
    # in the workflow that must never receive one.
    if _SECRETS_EXPRESSION_RE.search(static_review):
        violations.append("validate-pr.yml: PR-built code must not receive any secrets")
    if _PATHS_FILTER_RE.search(static_review):
        violations.append(
            "validate-pr.yml: a path-filtered workflow cannot provide a stable required check"
        )
    violations.extend(required_static_validation_violations(static_review))
    for required in (
        "trusted-scope/.github/scripts/changed_files.py",
        "ref: ${{ github.event.repository.default_branch }}",
    ):
        if required not in static_review:
            violations.append(
                f"validate-pr.yml: missing stable validation gate control {required!r}"
            )
    if "pull-requests: read" not in static_review:
        violations.append(
            "validate-pr.yml: Pull Requests API access requires pull-requests: read"
        )

    trusted_review = (workflows / "trusted-pr-review.yml").read_text(
        encoding="utf-8"
    )
    prepare_permissions = """  prepare:
    if: >-
      github.event.workflow_run.conclusion == 'success' &&
      github.event.workflow_run.event == 'pull_request'
    runs-on: ubuntu-26.04
    permissions:
      contents: read
      pull-requests: read
"""
    if prepare_permissions not in trusted_review:
        violations.append(
            "trusted-pr-review.yml: prepare job requires explicit pull-requests: read"
        )
    for required in (
        "workflow_run.conclusion == 'success'",
        "steps.metadata.outputs.privileged == 'true'",
        "Add trusted environment and policy configuration",
        "FERRUM_NAMESPACE: ${{ matrix.namespace }}",
        "--include-scopes",
        "--require-live",
        "pr_input.py targets",
        "pr_input.py verify",
        "Verify trusted binary digest",
        "DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
        "select(.base.ref == $base)",
        "current_base=$(jq -r '.base.ref'",
        "PR association is not yet available and unambiguous",
        # `workflow_run.workflows:` matches the workflow's DISPLAY name, which
        # any workflow file may claim. Resolve the triggering run and require
        # its definition path, so a renamed or newly added workflow cannot feed
        # this privileged job a head SHA of its choosing.
        "EXPECTED_WORKFLOW_PATH: .github/workflows/validate-pr.yml",
        'run_path=$(gh api "repos/${REPO}/actions/runs/${RUN_ID}" --jq \'.path\')',
        '[ "$run_path" = "$EXPECTED_WORKFLOW_PATH" ]',
        # Two deliveries for one reviewed commit must not race each other for
        # the environment approval and the PR comment.
        "group: trusted-pr-review-${{ github.event.workflow_run.head_sha }}",
        "cancel-in-progress: true",
    ):
        if required not in trusted_review:
            violations.append(
                f"trusted-pr-review.yml: missing privileged-boundary guard {required!r}"
            )

    codeowners = (root / ".github" / "CODEOWNERS").read_text(
        encoding="utf-8"
    )
    owned_patterns = {
        line.split()[0]
        for line in codeowners.splitlines()
        if line.strip() and not line.lstrip().startswith("#") and line.split()
    }
    for required_pattern in (
        "/.github/workflows/",
        "/.github/actions/",
        "/.github/scripts/",
        "/.github/ferrum-edge-checksums.txt",
        "/.gitforgeops/",
        "/.state",
        "/.state/",
        "/Cargo.toml",
        "/Cargo.lock",
        "/rust-toolchain.toml",
        "/src/",
    ):
        if required_pattern not in owned_patterns:
            violations.append(
                f"CODEOWNERS: launch-critical path is not explicitly owned: {required_pattern}"
            )

    for manual_workflow in ("materialize-file.yml", "rotate.yml"):
        text = (workflows / manual_workflow).read_text(encoding="utf-8")
        for required in (
            "Require protected default branch",
            "SOURCE_REF",
            "EXPECTED_REF",
            "Environment must be a single safe path component",
            "Environment is not declared by the protected main configuration",
        ):
            if required not in text:
                violations.append(
                    f"{manual_workflow}: missing manual-dispatch guard {required!r}"
                )

    for script_name in ("install-ferrum-edge.sh", "refresh-ferrum-edge-pin.sh"):
        script = root / ".github" / "scripts" / script_name
        if script.is_symlink() or not script.is_file():
            violations.append(
                f"{script_name} must remain a regular protected script"
            )
    installer = (root / ".github" / "scripts" / "install-ferrum-edge.sh").read_text(
        encoding="utf-8"
    )
    for required in (
        "ferrum-edge-checksums.txt",
        "allowed_digests",
        "published_sha256",
        "actual_sha256",
        "Authorization: Bearer",
        "--proto '=https'",
        "--tlsv1.2",
        "--fail",
        '"$releases_api/latest"',
        "select(.prerelease | not)",
        '"$releases_api?per_page=5"',
        "select(.name == $name)",
        "install -m 0755",
        # Exactly the release the baseline pins, never "latest": the tag and
        # digest come from release/baseline.json, the tag must be a published
        # non-prerelease release, and the bytes must match the pinned digest.
        "release/baseline.json",
        '"$releases_api/tags/$pinned_tag"',
        ".draft == false and .prerelease == false",
        "pinned_sha256",
        '"$actual_sha256" != "$pinned_sha256"',
    ):
        if required not in installer:
            violations.append(
                f"install-ferrum-edge.sh: missing required validator installer control {required!r}"
            )
    for workflow_name in (
        "apply-on-merge.yml",
        "drift-check.yml",
        "trusted-pr-review.yml",
        "validate-pr.yml",
        "validator-pin-canary.yml",
    ):
        workflow_text = (root / ".github" / "workflows" / workflow_name).read_text(
            encoding="utf-8"
        )
        violations.extend(
            installer_step_auth_violations(workflow_name, workflow_text)
        )
        if workflow_name == "validate-pr.yml":
            violations.extend(untrusted_pr_installer_violations(workflow_text))
    violations.extend(
        validator_locator_violations(
            [workflow.read_text(encoding="utf-8") for workflow in checked_action_files]
        )
    )

    canary = (workflows / "validator-pin-canary.yml").read_text(encoding="utf-8")
    for required in (
        "  schedule:",
        "  workflow_dispatch:",
        "Require protected default branch",
        "EXPECTED_REF: refs/heads/${{ github.event.repository.default_branch }}",
        "issues: write",
        ".github/scripts/refresh-ferrum-edge-pin.sh",
        "gh issue create",
    ):
        if required not in canary:
            violations.append(
                f"validator-pin-canary.yml: missing stale-pin canary control {required!r}"
            )

    checksum_policy = root / ".github" / "ferrum-edge-checksums.txt"
    if checksum_policy.is_symlink() or not checksum_policy.is_file():
        violations.append(
            "ferrum-edge-checksums.txt must remain a regular protected policy file"
        )
        allowlist_text = ""
    else:
        allowlist_text = checksum_policy.read_text(encoding="utf-8")
        violations.extend(digest_allowlist_violations(allowlist_text))
    approved_digests = allowlisted_validator_digests(allowlist_text)

    if violations:
        print("Supply-chain policy violations:", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    if args.write_manifest:
        manifest = {
            "schema_version": 1,
            "source_sha": os.environ.get("GITHUB_SHA", "local"),
            "runner_image": "ubuntu-26.04",
            "rust_toolchain": rust_channel,
            "actions": action_pins,
            "docker_bases": FROM.findall(dockerfile),
            "ferrum_edge_binaries": [
                {"asset": VALIDATOR_ASSET, "sha256": digest}
                for digest in approved_digests
            ],
        }
        args.write_manifest.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print("All Actions, Rust, validator, and container inputs are immutably pinned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
