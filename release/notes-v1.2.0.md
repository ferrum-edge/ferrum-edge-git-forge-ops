# GitForgeOps v1.2.0 release notes

GitForgeOps `v1.2.0` is a minor release of the 1.x line that pairs with
published Ferrum Edge v1.2.0 and signed `contracts-edge-1.2.0`. The published
GitHub Release automatically appends the exact source commit SHA, multi-arch
GHCR and Docker Hub image digests, automated real-gateway lifecycle acceptance
run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.2.0` pairs with published Ferrum Edge v1.2.0
(`409d89d65fa3df52f014e669d43735337dbd9865`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/51055116922))
and its verified validator asset and multi-platform image index recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.2.0` revision and pinned Ferrum Edge v1.2.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.1.0` with Ferrum Edge v1.1.0 is superseded and no longer supported once
this release is published. No GitForgeOps release paired with Edge v1.1.1.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/template-updates.md)
to move an existing copy from `v1.1.0`. The state ledger format is unchanged;
no ledger migration runs.

## Before you update an existing copy

Three changes in GitForgeOps itself can stop a run that passed on `v1.1.0`:

- **Settings audit:** deployment environments and `settings-audit` must be
  limited to the exact default branch. The audit fails on a repository set up
  earlier until you re-run `bootstrap_repo_settings.py --apply`. Preview it
  without `--apply` first, and leave out `--reviewer` and `--reviewer-team` to
  keep each deployment environment's reviewers: a list you pass replaces them.
  Reviewers on `settings-audit` are removed. Secrets are kept. See
  [launch controls](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/github-launch-controls.md),
  section 3, also for when to rotate `SETTINGS_AUDIT_TOKEN`.
- **Policy checks:** `require_auth_plugin`, `require_ai_guardrails`, the
  security audit and breaking-change detection read a plugin's own settings.
  `jwks_auth` with `allow_missing_token: true`, `soap_ws_security` without an
  enabled identity check, and an AI guardrail that is switched off or only
  reports no longer count. Remove the setting, or attach a plugin that
  enforces.
- **Global plugins:** incremental `apply` refuses, before it writes anything in
  that namespace, a change that takes a request-refusing plugin off a live
  proxy with one write and restores it with a later one (for example `global`
  to `proxy_group` under the same id). Declare the replacement under a new
  plugin config id, or use `full_replace`. See "Guarded routes" in
  [Apply behavior](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/apply.md).

## Gateway upgrade (operator action)

- **From Edge 1.0.1, 1.1.0 or 1.1.1:** Edge `v1.2.0` keeps the frozen `V001`
  core schema and adds no migrations, so the existing database is used as is.
  The ConfigSync build identity is now `1.2.0+configsync.r12` and CP and DP
  must match it exactly: take a `GET /backup` export, then upgrade every CP and
  every DP immediately afterwards in one window.
- **Check your configuration first:** run `gitforgeops validate` with the 1.2.0
  binary. Edge 1.2.0 refuses a `backend_path` or target `path` with `?`, `#` or
  whitespace, and configured regular expressions above its size limits.
  `ferrum-edge validate -m mesh` also refuses a mesh document that a node could
  not start on.
- **Check your traffic:** `jwks_auth` refuses OpenID Connect ID tokens unless a
  provider sets `allow_id_tokens: true`; routes with `serverless_function` or
  `ai_request_guard` answer WebSocket upgrades with `403`; an enforcing
  `ai_response_guard` and a fail-closed `ai_transcript_audit` refuse native
  gRPC and WebSocket requests they cannot inspect; consistent hashing honours target weights.
- Review the
  [v1.2.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-120)
  before rollout. From 1.1.0 or 1.0.1, also review the
  [v1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-111)
  and, from 1.0.1, the
  [v1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-110)
  sections.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.2.0 artifacts. It rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`. Edge 1.2.0 accepts the second field
  again and applies it, so set it afterwards only if you want its effect.

## Changes and known limitations

- **Edge v1.2.0 and `contracts-edge-1.2.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.2.0.
- **Passive health fields:** upstreams can set `min_health_percent`,
  `consecutive_gateway_errors`, `consecutive_local_origin_failures` and
  `split_external_local_origin_errors`, which Edge 1.2.0 adds.
- **PagerDuty and Opsgenie alert channels:** `import` brokers `routing_key`,
  `api_key` and `api_url` of the `proxy_alerts` channels Edge 1.2.0 adds.
- **Traffic readiness probe (`#836`):** an optional per-environment
  `readiness:` probe in `.gitforgeops/smoke.yaml` is polled until it answers
  its expected status before the strict checks run; if its deadline passes,
  `verify` reports `NOT READY` and exits 4 without sending a check.
- **Apply:** a create or batch that Edge refuses because its config database is
  unavailable is retried and then reported as nothing written (`#862`); a
  `full_replace` restore that Edge aborts over undecodable stored data is
  reported as `RestoreDataIntegrity` and names the row to repair (`#861`); UDP
  and DTLS proxies that omit `udp_max_response_amplification_factor` converge
  on Edge's `8.0` default (`#848`).
- **Import, overlays and mesh:** a Proxy overlay can switch `retry.backoff`
  between `fixed` and `exponential` (`#845`); a mesh document is validated
  under the namespaces its resources name (`#847`); `import` keeps overlapping
  regex routes in source order (`#835`) and writes a resource whose id is too
  long for a filename under a digest filename (`#834`); and a resource whose
  `spec.namespace` differs from its directory gets a warning (`#844`).
- **Checks:** `doctor` checks the validator binary's digest against the
  allowlist (`#841`); the lifecycle harness refuses to seal a result without a
  revision (`#842`); an unrecognised `waf` mode is reported as such (`#840`);
  and the template-mode settings audit checks the `main` ruleset's bypass list
  (`#843`).
- **Dependencies:** the runtime image moves to a newer `debian:trixie-slim`
  base and no longer installs Debian packages on top of it, and `Cargo.lock`
  updates `p521` to `0.14.1` and `serde` to `1.0.230`.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/CHANGELOG.md)
for the full list.
