# GitForgeOps v1.2.0 release notes

GitForgeOps `v1.2.0` is a minor release of the 1.x line that pairs with
published Ferrum Edge v1.1.1 and signed `contracts-edge-1.1.1`. The published
GitHub Release automatically appends the exact source commit SHA, multi-arch
GHCR and Docker Hub image digests, automated real-gateway lifecycle acceptance
run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.2.0` pairs with published Ferrum Edge v1.1.1
(`ff9cd8e0fc4a1456505d378d922773e9b3fbdb13`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/48974748091))
and its verified validator asset and multi-platform image index recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.2.0` revision and pinned Ferrum Edge v1.1.1 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.1.0` with Ferrum Edge v1.1.0 is superseded and no longer supported once
this release is published.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/docs/template-updates.md)
to move an existing copy from `v1.1.0`. The state ledger format is unchanged;
no ledger migration runs.

## Gateway upgrade (operator action)

- **From Edge 1.1.0:** Edge `v1.1.1` is a patch release that keeps the frozen
  `V001` core schema and adds no migrations, so the 1.1.0 database is used as
  is. ConfigSync stays at revision `10`, but the build identity is now
  `1.1.1+configsync.r10` and CP and DP must match it exactly: take a
  `GET /backup` export, then upgrade every CP and every DP immediately
  afterwards in one window. The Proxy and Upstream fields GitForgeOps mirrors
  are unchanged.
- **Edge 1.1.1 changes:** native HTTP/3 backends receive a single `Host`
  header, matched case-insensitively and synthesized from the selected
  target's authority whenever `preserve_host_header` is `false` or a request
  plugin removes it; `ferrum-edge health` probes `127.0.0.1` for an
  IPv4-mapped wildcard admin bind; and `serde_json` moves to `1.0.157`
  (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`). Review the
  [v1.1.1 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/ff9cd8e0fc4a1456505d378d922773e9b3fbdb13/docs/upgrade_guide.md#upgrading-to-111)
  before rollout.
- **From Edge 1.0.1:** upgrade in place in the same CP-first order and also
  review the
  [v1.1.0 behavior changes](https://github.com/ferrum-edge/ferrum-edge/blob/ff9cd8e0fc4a1456505d378d922773e9b3fbdb13/docs/upgrade_guide.md#upgrading-to-110),
  as described for GitForgeOps `v1.1.0`.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/ff9cd8e0fc4a1456505d378d922773e9b3fbdb13/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.1.1 artifacts (it rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`), as described for GitForgeOps
  `v1.0.1`.

## Changes and known limitations

- **Edge v1.1.1 and `contracts-edge-1.1.1` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.1.1. The vendored plugin
  catalog, plugin-config sensitivity and `provisioned-by` vocabularies change
  only their Edge provenance metadata; the resource schema records
  `MeshConfig.spec.virtual_service_http_routes` as an optional array and adds
  an invalid fixture for it, which the strict loader already refuses. The
  Proxy/Upstream field mirror is regenerated from Edge v1.1.1's
  `openapi.yaml` with no field change.
- **Traffic readiness probe (`#836`):** an optional per-environment
  `readiness:` probe in `.gitforgeops/smoke.yaml` is polled until it answers
  its expected status before the strict checks run; if its deadline passes,
  `verify` reports `NOT READY` and exits 4 without sending a check.
- **Fixes:** `doctor` checks the validator binary's digest against the
  allowlist (`#841`); a `full_replace` restore Edge aborts with
  `failure_class: data_integrity` is reported as `RestoreDataIntegrity`
  instead of an ambiguous mutation; UDP and DTLS proxies that omit
  `udp_max_response_amplification_factor` converge on Edge's `8.0` default
  (`#848`); a Proxy overlay can switch `retry.backoff` between `fixed` and
  `exponential` (`#845`); a mesh document is validated under the namespaces
  its resources name (`#847`); `import` keeps overlapping regex routes in
  source order (`#835`) and writes a resource whose id is too long for a
  filename under a digest filename (`#834`); the lifecycle harness refuses to
  seal a result without a revision (`#842`); an unrecognised `waf` mode is
  reported as such (`#840`); the template-mode settings audit checks the
  `main` ruleset's bypass list (`#843`); and a resource whose
  `spec.namespace` differs from its directory gets a warning (`#844`).
- **Security:** the runtime image installs `libc6` and `libc-bin`
  `2.41-12+deb13u6` (CVE-2026-136270), and `Cargo.lock` updates `p521` to
  `0.14.1` (`RUSTSEC-2026-0662`) and the yanked `serde` `1.0.229` crates to
  `1.0.230`.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.2.0/CHANGELOG.md)
for the full list.
