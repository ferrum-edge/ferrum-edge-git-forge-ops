# GitForgeOps v1.5.0 release notes

GitForgeOps `v1.5.0` is a minor release of the 1.x line. It pairs with
Ferrum Edge v1.5.0, reports two environments that would write to the same file
before the merge, and no longer takes plain request variables for secrets.
**Back up the gateway's database before you upgrade the gateway:** Edge 1.5.0 has
the first database migration of the 1.x line.
The published GitHub Release automatically appends the exact source commit SHA,
multi-arch GHCR and Docker Hub image digests, automated real-gateway lifecycle
acceptance run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.5.0` pairs with published Ferrum Edge v1.5.0
(`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/52424798089))
and signed `contracts-edge-1.5.0`. The verified validator asset and
multi-platform image index are recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.5.0` revision and pinned Ferrum Edge v1.5.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.4.0` with Ferrum Edge v1.4.0 is superseded and no longer supported once
this release is published.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/docs/template-updates.md)
to move an existing copy from `v1.4.0`. The state ledger format is unchanged;
no ledger migration runs. No repository setting changes.

## Before you update an existing copy

- **Upgrade the gateway first.** Your copy validates with Ferrum Edge 1.5.0
  after the update. See "Gateway upgrade" below.
- **From `v1.4.0`, one pull request is enough.** The supply-chain checker and the
  workflows are the same in both releases.
- **From `v1.2.0` or older, update in two pull requests,** because your old
  checker refuses the new `validate-pr.yml`. The steps are in
  [When the supply-chain check refuses the update](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/docs/template-updates.md#when-the-supply-chain-check-refuses-the-update).
  Since `v1.4.0`, builds use Rust 1.100.1, a file-mode apply that would replace
  another environment's output fails (`#884`), and generated PagerDuty keys are
  refused. See the `[1.4.0]` section of the changelog.
- **Scripts that read `validate --format json`:** the report can now show
  `success: true` while the command exits with `1`. The reason is in the new key
  `output_files`. This happens only when `FERRUM_GATEWAY_MODE=file` is set.

## Gateway upgrade (operator action)

- **Back up the database first,** with the tools of your database, and test that
  you can restore it. The first 1.5.0 gateway in `database` or `cp` mode adds one
  index to `config_changes` when it starts (SQL migration `V002`, MongoDB index
  plan version 2). File-mode gateways and data planes have no database.
- **Going back needs that backup.** Edge 1.4.0 refuses to start on the migrated
  database. Restoring the backup loses every change made after it, so run no
  `apply` or `rotate` between the backup and the end of the upgrade.
- **Upgrade in one window:** the ConfigSync build identity is now
  `1.5.0+configsync.r12` and CP and DP must match it exactly. Take a `GET /backup`
  export of every namespace, then upgrade every CP, and every DP immediately
  after the CPs. Upgrade native mesh nodes in the same window.
- **PostgreSQL with many namespaces or a slow disk:** apply the migration before
  you start the new gateways, with `FERRUM_MODE=migrate` and
  `FERRUM_MIGRATE_ACTION=up`. At gateway startup,
  `FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS` (default 30) also limits the index
  build.
- **Your configuration:** Edge 1.5.0 adds no setting, changes no default and
  refuses no configuration or backup that 1.4.0 accepted. Run
  `gitforgeops validate` with the 1.5.0 binary all the same.
- **Custom plugins:** rebuild them and test them with 1.5.0.
- Review the
  [v1.5.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-150)
  before rollout. From 1.3.0 or older, also review
  [v1.4.0](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-140),
  [v1.3.0](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-130)
  and [v1.2.1](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-121),
  and from 1.1.x or 1.0.1
  [v1.2.0](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-120),
  [v1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-111)
  and
  [v1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-110).
  The [README upgrade notes](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/README.md#validator-pinning)
  list what can affect a repository.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.5.0 artifacts. It rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`. Edge 1.2.0 and later accept the second
  field again and apply it, so set it afterwards only if you want its effect.

## Changes and known limitations

- **Shared output files:** `validate` reports environments `<env>` and
  `<env>-mesh` that would publish to the same `assembled/<env>-mesh.yaml`. On a
  pull request this is a warning; it is an error only when
  `FERRUM_GATEWAY_MODE=file` is set and the file holds the other environment's
  document.
- **Request variables are not secrets:** `import` and `apply` accept a
  `request_transformer` header or query value that is only a request variable,
  such as `$(client_ip)`. A variable with other text around it, or with a
  credential-like source name, still counts as a secret.
- **`verify`** parses the gateway CA once per traffic check instead of for every
  attempt (`#890`).
- **`doctor`** gives advice for installing the validator that fits the platform.
  Local validation does not run on Windows, and it now says so.
- **Restore errors:** Edge 1.5.0 names a stored resource that it cannot decode in
  the new field `restore_error_details`, and GitForgeOps reads it (`#867`). Edge
  sends the field only for a restore without `If-Match`. GitForgeOps always sends
  `If-Match`, so such a restore still fails with `503` and no name.
- **Edge v1.5.0 and `contracts-edge-1.5.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.5.0. No resource field changes.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.5.0/CHANGELOG.md)
for the full list.
