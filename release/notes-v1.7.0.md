# GitForgeOps v1.7.0 release notes

GitForgeOps `v1.7.0` is a minor release of the 1.x line. It pairs with
Ferrum Edge v1.7.0, which fixes a security problem in two AI plugins, and it fixes
two bugs of GitForgeOps.

- **Existing template copies update in two pull requests,** also from `v1.6.0`. The
  dependency audit of a copy refuses the new `Cargo.lock` until the copy has the new
  audit policy. Follow
  [When the dependency audit refuses the update](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/docs/template-updates.md#when-the-dependency-audit-refuses-the-update).
- **Upgrade the gateway soon if a route has `ai_semantic_cache`, or
  `ai_semantic_firewall` with request inspection.** In Edge 1.6.0 and older, one AI
  request to such a route can use up the memory of the gateway
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)).
- **Check the rules of your AI plugins before you upgrade the gateway.** Edge 1.7.0
  checks text that 1.6.0 let through. See "Gateway upgrade" below.

The published GitHub Release automatically appends the exact source commit SHA,
multi-arch GHCR and Docker Hub image digests, automated real-gateway lifecycle
acceptance run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.7.0` pairs with published Ferrum Edge v1.7.0
(`4b510626b22ca87b3625f7d3db5a550a617899a8`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/52942040459))
and signed `contracts-edge-1.7.0`. The verified validator asset and
multi-platform image index are recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.7.0` revision and pinned Ferrum Edge v1.7.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.6.0` with Ferrum Edge v1.6.0 is superseded and no longer supported once
this release is published.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/docs/template-updates.md)
to move an existing copy. The state ledger format is unchanged; no ledger
migration runs. No repository setting changes.

## Before you update an existing copy

- **Upgrade the gateway first.** Your copy validates with Ferrum Edge 1.7.0
  after the update.
- **First pull request:** only `.github/cargo-audit-policy.json` of `v1.7.0`. From
  `v1.5.0` or older, also `.github/scripts/check_supply_chain.py`. If you added audit
  exceptions of your own, remove only the entry `RUSTSEC-2026-0620` instead.
- **Second pull request:** the rest, with `template_update.py apply --to v1.7.0`.
- **Merge both soon after each other.** Between them, the required check
  `security-cargo-audit` refuses every other pull request, and the `Security` run on
  `main` fails. Do not merge past the red check.
- From `v1.5.0` or older, also read the `[1.6.0]` section of the changelog: six more
  GitHub variables reach the CLI, and the agent launchers stop on changed agent
  configuration. From `v1.2.0` or older, also read the `[1.4.0]` section.

## Gateway upgrade (operator action)

- **Try the rules of your AI plugins in a test environment.** `gitforgeops validate`
  and `ferrum-edge validate` cannot see these changes, because they depend on the
  traffic:
  - `ai_response_guard`, `ai_semantic_firewall`, `ai_prompt_shield` and
    `ai_request_guard` read the sources that an answer cites, and the input and
    results of tools that Google runs. A match there is refused, redacted or reported
    like one in other text, and some length limits count more text.
  - `ai_semantic_firewall` sends this text to its embedding provider, also with
    `mode: dry_run`. Check that the provider may receive it.
  - `ai_tool_governor` with `mode: enforce` governs custom tool calls of the OpenAI
    Responses API. With `default_action: deny` (the default), a call without a key
    under the name of the tool is refused.
- **From 1.6.0 there is no database migration.** A repository that validates with
  1.6.0 also validates with 1.7.0. Going back to 1.6.0 needs no database change.
- **Upgrade in one window:** the ConfigSync build identity is now
  `1.7.0+configsync.r12` and CP and DP must match it exactly. Upgrade every CP, and
  every DP immediately after the CPs. Upgrade native mesh nodes in the same window.
- **Custom plugins:** rebuild them and test them with 1.7.0.
- **From 1.5.0 or older,** Edge refuses settings that 1.5.0 accepted. While the old
  gateway still runs, run `gitforgeops validate` with the 1.7.0 binary for every
  environment, and `ferrum-edge validate --backup` on a `GET /backup` export of every
  namespace. The
  [README upgrade notes](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/README.md#validator-pinning)
  list the settings. Review your mesh policies too: some ALLOW policies grant more
  requests since 1.6.0. Update the copy soon after the gateway, because GitForgeOps
  `v1.5.0` and older do not retry the answer of a busy namespace.
- **From 1.4.0 or older, back up the database first,** with the tools of your
  database, and test that you can restore it. The first 1.7.0 gateway in `database`
  or `cp` mode applies the migration of 1.5.0, and 1.4.0 refuses to start on the
  migrated database. Run no `apply` or `rotate` between the backup and the end of
  the upgrade.
- Review the
  [v1.7.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-170)
  before rollout. From an older release, also review the sections that the README
  upgrade notes link: [v1.6.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-160)
  from 1.5.0, [v1.5.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-150)
  from 1.4.0, and more from 1.3.0 or older.
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.7.0 artifacts. It rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`. Edge 1.2.0 and later accept the second
  field again and apply it, so set it afterwards only if you want its effect.

## Changes and known limitations

- **Rotated passwords in `exclusive` mode** (affects `v1.0.0` to `v1.6.0`): the first
  incremental `apply` after `rotate` changed the basic auth password of a Consumer that
  the ledger did not name yet dropped the proof of that password. The password then
  showed as changed, and the next `apply` wrote it again. The proof now stays. `shared`
  mode is unchanged.
- **Large pull requests** (affects `v1.0.0` to `v1.6.0`): the trusted review refused a
  pull request within the limit of 5,000 files when the list of its files was over
  1 MiB. The limit of the list is now 4 MiB.
- **`curve25519-dalek` 4.1.4** fixes RUSTSEC-2026-0620. GitForgeOps was not affected:
  the flaw needs a build with a nightly toolchain. The audit policy has no exception
  left.
- **Edge v1.7.0 and `contracts-edge-1.7.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.7.0. No resource field changes.
- **Not fixed:** after `rotate` in `exclusive` mode for a Consumer that is not in the
  ledger, a switch to `shared` mode makes the first `apply` fail once with "consumer
  evidence changed". It writes nothing. Run it again.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.7.0/CHANGELOG.md)
for the full list.
