# GitForgeOps v1.0.0 release notes

This release's finalized support record,
[`release/records/v1.0.0.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/records/v1.0.0.json)
on upstream `main`, supplies the exact revision, image digest, validator pin,
tested gateway and lifecycle evidence. Copy this note into the GitHub release
when that record is committed; the committed copy remains available after
workflow artifacts expire.

## Candidate pairing

The first supported GitForgeOps v1.0.0 pairing uses published Ferrum Edge v1.0.1
and its verified validator asset and multi-platform image pins. Edge published
`v1.0.1` on 2026-12-04 at tag commit
`a2974b9f1594de32fec3722612f899946486a8ab`
([release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/47410697525)),
superseding the source-only `v1.0.0` tag (`300d8d064e2ebf2e1d729978f696b0d132884576`)
as the first published 1.0 binary and container release.
The release gate publishes only with passing exact-revision lifecycle evidence
against those bytes, including the human GitHub acceptance run; the record
links that evidence.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the exact SHA and digest in the supported record. Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.0.0/docs/quickstart.md), then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.0.0/docs/template-updates.md)
for later fixes.

## Changes and known limitations

- First supported 1.0.0 source/template and container pairing, published through
  the exact-revision release gate under the 1.0 semantic-versioning support
  policy.
- Paired with published Ferrum Edge v1.0.1 (`a2974b9f1594de32fec3722612f899946486a8ab`).
  Edge `v1.0.1` is the first published 1.0 binary and container release (freezing
  the `V001` core SQL baseline and moving ConfigSync to revision `10`, build
  identity `1.0.1+configsync.r10`). Operators upgrading from a 0.9.x gateway
  must rebuild the gateway database from a namespace-complete logical export
  after removing `health_checks.passive.gateway_error_codes` and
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
- Removed pre-1.0 compatibility shims ahead of 1.0.0: dropped the legacy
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
- Adopt credential-complete consumer verification and snapshot-conditional full
  replacement, with original row/namespace `If-Match` tokens, opaque Basic HMACs,
  ownership and ledger fences, and no stale-token replay. Rotation checks live
  safety before broker publication and records completion only after its
  conditional gateway write succeeds. Hosted enforcement qualification on the
  exact released bytes is part of the release gate (#462).
- Pin the scoped resource schema, fixtures and vocabularies to signed, published
  `contracts-edge-1.0.1` (tag object `a834ad82cc4c5e987eba122f542e9d3aee90d1b8`,
  commit `fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`), and vendor
  `vocabularies/plugin-config-sensitivity.json` with a bidirectional parity test
  against `src/secrets/plugin_config.rs` (`rules_for`, `export_only_rules_for`,
  `export_redacted_paths`, and `KAFKA_SAFE_PROPERTIES`). Canonical metadata
  alone grants no production apply or first-release acceptance.
- API-mode shared ownership is the first deployment profile. File/mesh output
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

First-release acceptance (#266) is a human GitHub acceptance run with a
second reviewer, the state-writer GitHub App, a disposable template repository
and an HTTPS gateway, which also provisions and exercises viewer-capped drift
monitoring (#440) in that disposable repository; the upstream template has no
gateway environment of its own. The release record links the sealed result.
