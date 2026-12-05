# GitForgeOps v1.0.1 release notes

GitForgeOps `v1.0.1` is the first published GitHub and multi-arch container
release of the 1.0 line (superseding source-only tag `v1.0.0` at
`5956cdcd23`), paired with published Ferrum Edge v1.0.1 and signed
`contracts-edge-1.0.1`. The published GitHub Release automatically appends
the exact source commit SHA, multi-arch GHCR and Docker Hub image digests,
automated real-gateway lifecycle acceptance run URL, and `gh attestation verify`
commands.

## Gateway pairing

GitForgeOps `v1.0.1` pairs with published Ferrum Edge v1.0.1
(`a2974b9f1594de32fec3722612f899946486a8ab`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/47410697525))
and its verified validator asset and multi-platform image index recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.0.1/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.0.1` revision and pinned Ferrum Edge v1.0.1 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.0.1/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.0.1/docs/template-updates.md)
for later fixes.

## Changes and known limitations

- **Fully automated release pipeline:** pushing a `vX.Y.Z` tag runs
  `release.yml` end-to-end with zero manual release ceremony: required PR check
  verification, baseline consistency validation, exact-revision automated
  real-gateway lifecycle verification (all 9 loopback scenarios against the
  pinned Ferrum Edge v1.0.1 binary), multi-arch (`linux/amd64`, `linux/arm64`)
  container publication to GHCR and Docker Hub with signed SLSA build
  provenance attestations, and automatic GitHub Release creation carrying the
  digests and verification commands. Optional 5-scenario GitHub control-plane
  attestation remains available via `lifecycle.yml` `workflow_dispatch` and
  `lifecycle_result.py verify --require-all-scenarios`.
- First published 1.0 source/template and container pairing, governed by the
  1.0 semantic-versioning support policy.
- Paired with published Ferrum Edge v1.0.1 (`a2974b9f1594de32fec3722612f899946486a8ab`).
  Edge `v1.0.1` freezes the `V001` core SQL baseline and moves ConfigSync to
  revision `10` (build identity `1.0.1+configsync.r10`). Operators upgrading
  from a 0.9.x gateway must rebuild the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors` (GitForgeOps no longer models either
  field) and upgrade CP and DP peers together. Review the
  [v1.0.1 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-101),
  the [v1.0.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-100),
  and the [v1.0.1 backup and restore guide](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/admin_backup_restore.md#api-specs-are-included-in-backup-and-restore)
  before rollout. Note that despite older prose in the `v1.0.0` upgrade guide
  section, the published `v1.0.1` build runs strict extension admission during
  `POST /restore` and rejects any stored API spec whose `x-ferrum-upstream`
  still carries a removed passive-health key before deleting any configuration;
  clear those keys on `0.9.21` and verify each export offline with
  `FERRUM_NAMESPACE=<ns> ferrum-edge validate -m database --backup <file>` (or
  `-m cp` for a control plane, with the destination deployment's environment
  settings).
- Removed pre-1.0 compatibility shims ahead of 1.0: dropped the legacy
  `Proxy.backend_protocol` alias and legacy `BackendScheme` wire folding,
  removed the pre-v0.9.21 PluginConfig `/backup` re-read workaround and
  `--allow-nontransactional-plugin-attach` fallback, required `version: 2` in
  `.gitforgeops/smoke.yaml`, and removed legacy dotted and explicit-`[0]`
  consumer credential slot fallbacks.
- Edge `v1.0.1` retains `v0.9.21` and earlier hardening:
  `Proxy.pool_max_requests_per_connection` and deprecated plugin options are
  refused, `hmac_auth` requires `replay_scope`, export fingerprints are keyed
  from `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`, viewer-key reads do not
  receive `ETag`, semicolon path parameters require
  `allow_path_parameters: true`, and PluginConfig updates/deletes enforce
  `expected_proxy_ids`.
- Credential-complete consumer verification and snapshot-conditional full
  replacement, with original row/namespace `If-Match` tokens, opaque Basic
  HMACs, ownership and ledger fences, and no stale-token replay. Rotation
  checks live safety before broker publication and records completion only
  after its conditional gateway write succeeds.
- Pinned scoped resource schema, fixtures and vocabularies to signed, published
  `contracts-edge-1.0.1` (tag object `a834ad82cc4c5e987eba122f542e9d3aee90d1b8`,
  commit `fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`), and vendored
  `vocabularies/plugin-config-sensitivity.json` with a bidirectional parity
  test against `src/secrets/plugin_config.rs` (`rules_for`,
  `export_only_rules_for`, `export_redacted_paths`, and
  `KAFKA_SAFE_PROPERTIES`).
- API-mode shared ownership is the primary deployment profile. File/mesh output
  is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment. The drift workflow uses the distinct viewer
  key; provision it and remove the admin key from monitor environments before
  deployment. Unverified secrets do not certify an in-sync result.
- The container image runs as the non-root user `gitforgeops` (UID/GID
  `65532`) instead of root. Anyone who ran an earlier pre-release `:latest` or
  `:main-<sha>` image against a bind-mounted checkout should pass
  `--user "$(id -u):$(id -g)"` so written files stay owned by the checkout
  owner, and may need to `chown` files earlier root runs left behind.
