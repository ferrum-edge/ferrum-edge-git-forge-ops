# GitForgeOps v1.1.0 release notes

GitForgeOps `v1.1.0` is a minor release of the 1.x line that pairs with
published Ferrum Edge v1.1.0 and signed `contracts-edge-1.1.0`, and is the
first release also published to crates.io as the `gitforgeops` crate. The
published GitHub Release automatically appends the exact source commit SHA,
multi-arch GHCR and Docker Hub image digests, automated real-gateway lifecycle
acceptance run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.1.0` pairs with published Ferrum Edge v1.1.0
(`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/47757307009))
and its verified validator asset and multi-platform image index recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.1.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.1.0` revision and pinned Ferrum Edge v1.1.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.0.1` with Ferrum Edge v1.0.1 is superseded and no longer supported once
this release is published.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.1.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.1.0/docs/template-updates.md)
to move an existing copy from `v1.0.1`. The state ledger format is unchanged;
no ledger migration runs.

## Gateway upgrade (operator action)

- **From Edge 1.0.1:** Edge `v1.1.0` keeps the frozen `V001` core schema and
  adds no migrations, so the 1.0.1 database is used as is. ConfigSync stays at
  revision `10`, but the build identity is now `1.1.0+configsync.r10` and CP
  and DP must match it exactly: take a `GET /backup` export, then upgrade
  every CP and every DP immediately afterwards in one window. The Proxy and
  Upstream fields GitForgeOps mirrors are unchanged.
- **Edge 1.1.0 behavior changes:** a request repeating a configured
  `key_auth`, `jwt_auth`, `jwks_auth` or `oauth2_introspection` query
  credential name is refused with `401`; `ai_rate_limiter` answers a request
  larger than the whole effective ceiling with a non-retryable `400`;
  `backend_path` and target `path` ending in `/` join the forwarded path with
  exactly one `/`; and HTTP/3 requests bridged to HTTP/1.1 and HTTP/2 backends
  send the target's authority as `Host`. Review the
  [v1.1.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/2835498fa6b0f270ea3e1110553fed55e2fc3c0c/docs/upgrade_guide.md#upgrading-to-110)
  before rollout.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/2835498fa6b0f270ea3e1110553fed55e2fc3c0c/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.1.0 artifacts (it rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`), as described for GitForgeOps
  `v1.0.1`.

## Changes and known limitations

- **Security hardening (`GHSA-6cw8-hjfw-f9gp`, `RUSTSEC-2026-0649`):**
  hardened `-monitor` GitHub Environment guards across `RepoConfig::validate`,
  `bootstrap_repo_settings.py`, `audit_settings.py`, `check_supply_chain.py`,
  `rotate.yml`, and `materialize-file.yml` — rejecting `-monitor` suffixes
  case-insensitively and ASCII case-folded duplicate environment names,
  excluding `release` and `settings-audit` (and nested `-monitor` bases) from
  the read-only monitoring reviewer waiver, requiring explicit
  `monitoring.unattended: true` on a declared base environment for reviewer-free
  `*-monitor` companions, and enforcing case-insensitive `*-monitor` refusal
  plus `audit_settings.py --check-declared-environment` in `rotate.yml` and
  `materialize-file.yml` preflight before binding the target environment.
  Updated `serde_json` to `1.0.157` (`RUSTSEC-2026-0649`).
  - **Operator upgrade note:** rename any deployment environment using a
    mixed/upper-case `-monitor` suffix or differing only in letter case from
    another environment. If your repository has a reviewer-free
    `<env>-monitor` GitHub Environment whose base `<env>` does not declare
    `monitoring.unattended: true` in `.gitforgeops/config.yaml`, either opt
    `<env>` into `monitoring.unattended: true` or add required reviewers to (or
    delete) the `<env>-monitor` Environment so `settings-audit.yml` continues
    to pass.
- **Edge v1.1.0 and `contracts-edge-1.1.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.1.0. The vendored plugin
  catalog, plugin-config sensitivity and `provisioned-by` vocabularies change
  only their Edge provenance metadata; the resource schema and fixtures are
  unchanged, and the Proxy/Upstream field mirror is regenerated from Edge
  v1.1.0's `openapi.yaml` with no field change.
- **crates.io publication:** `release.yml` now publishes the `gitforgeops`
  crate to crates.io after the GitHub Release succeeds, from the `release`
  environment's `CARGO_REGISTRY_TOKEN`, after a secretless job builds the
  crate from its package.
- **Read-only export without mesh publication (`#825`):** `gitforgeops export
  --no-mesh` skips publishing or retracting the standalone mesh document at
  `FERRUM_MESH_FILE_OUTPUT_PATH`, enabling read-only branch inspection.
- **Foreign-row deletions are attributed:** `diff`, `plan`, the `apply`
  preview and PR review label each `DELETE` of a live row another tool
  provisioned and warn with a count per tool; the docs explain how to share a
  namespace with Ferrum Nexus or another tool (`shared` ownership with
  `incremental` apply).
- **Fixes:** `import --from-file` now rejects redacted `GET /config/export`
  envelopes (`"redaction"` present) and degraded cached backup snapshots
  (`"source": "cached"`, case-insensitively) at ingress before credential
  capture or staging, with defense-in-depth refusal of `hmac-sha256:` export
  fingerprints in credential capture (`#821`, `#822`); `apply-on-merge.yml`
  binds `FERRUM_GATEWAY_MODE` in both `Validate` steps (`apply` and `promote`
  jobs) so file-mode environments validate with file-mode semantics (`#823`);
  `AdminClient::build_transport` ensures a newline separator between decoded
  mTLS client cert and key PEM blocks when the cert lacks a trailing newline
  (`#824`); a Proxy `retry` block now validates, plans, applies and exports
  against the pinned gateway (YAML tag form for `retry.backoff`);
  `request_transformer` and `response_transformer` rule names are no longer
  treated as literal secrets; the shipped mesh example is valid once renamed
  and uncommented; a `full_replace` apply reports its real created, updated
  and deleted counts; `--confirm-api-spec-deletion` is offered only in
  exclusive mode; SSH-key discovery for credential recipients authenticates
  with the read-only `GITHUB_TOKEN` instead of GitHub's anonymous quota.
- **Documentation:** the quickstart shows the real convergence line, the
  README describes what adopting a hand-made gateway shows, the Alloy guide
  explains the brokered `otel_tracing` endpoint, and the state-file docs
  accurately describe `.state/<env>.json` `basicauth_bindings` as non-secret
  domain-separated keyed `HMAC-SHA256` binding tags (`#826`).
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.1.0/CHANGELOG.md)
for the full list.
