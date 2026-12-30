# GitForgeOps v1.6.0 release notes

GitForgeOps `v1.6.0` is a minor release of the 1.x line. It pairs with
Ferrum Edge v1.6.0 and retries a restore that the gateway refuses because the
namespace is busy.

- **Existing template copies update in two pull requests.** The supply-chain
  checker of `v1.5.0` and older refuses the new `validate-pr.yml`. Follow
  [When the supply-chain check refuses the update](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/docs/template-updates.md#when-the-supply-chain-check-refuses-the-update).
- **Check your configuration before you upgrade the gateway.** Edge 1.6.0 refuses
  settings that 1.5.0 accepted and ignored or could not enforce. See "Gateway
  upgrade" below.
- **Agent launchers exit `2`** when a worktree adds or changes agent
  configuration. Run `git fetch origin` first. For a branch that you wrote or have
  fully reviewed, pass `--allow-agent-config-changes`.

The published GitHub Release automatically appends the exact source commit SHA,
multi-arch GHCR and Docker Hub image digests, automated real-gateway lifecycle
acceptance run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.6.0` pairs with published Ferrum Edge v1.6.0
(`2c97e5870c91b6bef1e553496b6722a6fdb5f832`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/52691714001))
and signed `contracts-edge-1.6.0`. The verified validator asset and
multi-platform image index are recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.6.0` revision and pinned Ferrum Edge v1.6.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.5.0` with Ferrum Edge v1.5.0 is superseded and no longer supported once
this release is published.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/docs/template-updates.md)
to move an existing copy. The state ledger format is unchanged; no ledger
migration runs. No repository setting changes.

## Before you update an existing copy

- **Upgrade the gateway first.** Your copy validates with Ferrum Edge 1.6.0
  after the update.
- **First pull request:** only `.github/scripts/check_supply_chain.py` of `v1.6.0`.
  **Second pull request:** the rest, with `template_update.py apply --to v1.6.0`.
  Merge both soon after each other. Do not merge past the red check.
- **GitHub variables now reach the CLI.** If one of these is set, it takes effect
  with this release; before, it did nothing in the bundled workflows:
  `FERRUM_ALLOW_UNKNOWN_FIELDS`, `FERRUM_GATEWAY_CONNECT_TIMEOUT_SECS`,
  `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS`, `FERRUM_GATEWAY_MAX_RETRIES`,
  `FERRUM_GITHUB_CONNECT_TIMEOUT_SECS` and `FERRUM_GITHUB_REQUEST_TIMEOUT_SECS`.
  Check their values first.
- From `v1.2.0` or older, also read the `[1.4.0]` section of the changelog.

## Gateway upgrade (operator action)

- **Find what 1.6.0 refuses,** while 1.5.0 still runs. Run `gitforgeops validate`
  with the 1.6.0 binary for every environment, and `ferrum-edge validate --backup`
  on a `GET /backup` export of every namespace. The
  [README upgrade notes](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/README.md#validator-pinning)
  list the settings: mesh patterns, `mesh_authz`, `ai_tool_governor` keys for A2A
  methods, `udp_logging` over DTLS, and `allow_plaintext` in FIPS enforce mode.
- **Review your mesh policies.** Method wildcards, ports with a leading zero and
  single values of `scope` and `permission` claims match now, so some ALLOW
  policies grant more requests.
- **From 1.5.0 there is no database migration.** Going back to 1.5.0 needs no
  database change.
- **From 1.4.0 or older, back up the database first,** with the tools of your
  database, and test that you can restore it. The first 1.6.0 gateway in `database`
  or `cp` mode applies the migration of 1.5.0, and 1.4.0 refuses to start on the
  migrated database. Run no `apply` or `rotate` between the backup and the end of
  the upgrade.
- **Upgrade in one window:** the ConfigSync build identity is now
  `1.6.0+configsync.r12` and CP and DP must match it exactly. Upgrade every CP, and
  every DP immediately after the CPs. Upgrade native mesh nodes in the same window.
- **Custom plugins:** rebuild them and test them with 1.6.0.
- Review the
  [v1.6.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-160)
  before rollout. From an older release, also review the sections that the README
  upgrade notes link: [v1.5.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-150)
  from 1.4.0, and more from 1.3.0 or older.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.6.0 artifacts. It rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`. Edge 1.2.0 and later accept the second
  field again and apply it, so set it afterwards only if you want its effect.

## Changes and known limitations

- **Busy namespace:** `apply` with `full_replace` retries a restore that Edge
  refuses because another writer holds the namespace. Edge 1.6.0 always answers
  this with `503`, `Retry-After: 1` and
  `{"error":"Namespace mutation is temporarily unavailable; retry later"}`. If
  every attempt is refused, the namespace fails with "nothing was written".
  - Edge can wait 120 seconds or longer before it answers. With the default
    `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` of 60 the request usually ends first, and
    the outcome is ambiguous. Set it well above 120, for example `180`.
  - **GitForgeOps `v1.5.0` and older do not retry this answer.** With a timeout
    above 120 seconds against Edge 1.6.0 they stop with an ambiguous outcome,
    although nothing was written. Update the copy soon after the gateway.
- **`backend_scheme`:** a proxy with `listen_path` and `listen_port` may omit it.
  GitForgeOps assembles `https`, as Edge 1.6.0 stores it. The scheme is still
  required for a `listen_port` without a `listen_path`, or with a field that only
  stream proxies use. Merge such a proxy only after the gateway runs 1.6.0.
- **`proxy_group` configs:** Edge 1.6.0 keeps one that no proxy lists yet. Older
  releases delete it with the next proxy write.
- **Previews:** an api-mode `apply` without `--auto-approve` ends with "Nothing was
  applied" when it lists something that needs attention.
- **Large answers:** an error names the 64 MiB limit when `/backup` or
  `/config/export` is larger. It used to report an invalid response.
- **Settings audit:** it names the missing `Actions: read` permission, and all setup
  documents list every permission that the token needs.
- **Edge v1.6.0 and `contracts-edge-1.6.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.6.0. No resource field changes.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.6.0/CHANGELOG.md)
for the full list.
