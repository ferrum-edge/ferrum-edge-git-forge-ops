# GitForgeOps v1.4.0 release notes

GitForgeOps `v1.4.0` is a minor release of the 1.x line. It pairs with
Ferrum Edge v1.4.0, plans large configurations faster and makes template updates
safer to interrupt. There is no `v1.3.0`: all Ferrum products move to 1.4.0 together.
The published GitHub Release automatically appends the exact source commit SHA,
multi-arch GHCR and Docker Hub image digests, automated real-gateway lifecycle
acceptance run URL, and `gh attestation verify` commands.

## Gateway pairing

GitForgeOps `v1.4.0` pairs with published Ferrum Edge v1.4.0
(`51db83be5d135b3d0351914a5555d52622a98865`,
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/51850877928))
and signed `contracts-edge-1.4.0`. The verified validator asset and
multi-platform image index are recorded in
[`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.4.0/release/baseline.json).
The release workflow publishes only after verifying all required PR checks,
release baseline pins, and a fresh sealed real-gateway lifecycle acceptance run
against the exact `v1.4.0` revision and pinned Ferrum Edge v1.4.0 binary.
See the [support table](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#support-and-compatibility)
for the precise profile and file/mesh and monitoring boundaries. GitForgeOps
`v1.2.0` with Ferrum Edge v1.2.0 is superseded and no longer supported once
this release is published. No GitForgeOps release paired with Edge v1.2.1 or
v1.3.0.

## Adoption and verification

Use the [immutable source adoption and provenance instructions](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/README.md#adopt-the-immutable-sourcetemplate-revision)
with the tag, source SHA, and OCI digest published on this GitHub Release.
Start with the
[one-gateway quickstart](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.4.0/docs/quickstart.md),
then use
[the downstream update procedure](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.4.0/docs/template-updates.md)
to move an existing copy from `v1.2.0`. The state ledger format is unchanged;
no ledger migration runs. No repository setting changes.

## Before you update an existing copy

- **Upgrade the gateway first.** Your copy validates with Ferrum Edge 1.4.0
  after the update. See "Gateway upgrade" below.
- **Update in two pull requests.** `trusted-supply-chain-policy` judges a pull
  request with the checker on your `main`. The one from `v1.2.0` refuses the new
  `validate-pr.yml`, so a single update pull request stays red. First merge the
  new `.github/scripts/check_supply_chain.py` alone, then the rest. The steps are
  in [When the supply-chain check refuses the update](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.4.0/docs/template-updates.md#when-the-supply-chain-check-refuses-the-update).
- **Rust 1.100.1:** builds use it, and the supply-chain check accepts nothing
  older. `rustup` installs it from `rust-toolchain.toml`.
- **Environment names in file mode (`#884`):** an environment `<env>-mesh` and
  the mesh document of `<env>` are the same file, `assembled/<env>-mesh.yaml`.
  The second apply that would write it now fails. Rename one of the two.
- **PagerDuty keys:** `alloc=generate` and `alloc=rotate` are refused on an
  empty `routing_key` of a `proxy_alerts` channel that uses PagerDuty's own
  endpoint. PagerDuty issues that key: use `alloc=require` and seed it.

## Gateway upgrade (operator action)

- **From Edge 1.0.1 to 1.3.0:** Edge `v1.4.0` keeps the frozen `V001` core schema
  and adds no migrations, so the existing database is used as is. The ConfigSync
  build identity is now `1.4.0+configsync.r12` and CP and DP must match it
  exactly: take a `GET /backup` export, then upgrade every CP and every DP
  immediately afterwards in one window. Upgrade native mesh nodes in it too.
- **Check your configuration first:** run `gitforgeops validate` with the 1.4.0
  binary, and `ferrum-edge validate --backup` on the export of every namespace.
  `POST /restore` now refuses a `proxy`-scoped plugin on a proxy that does not
  support it, for example `tcp_connection_throttle` on a UDP proxy.
  `gitforgeops validate` refuses such a resource already. The backup check also
  covers the rows that API specs own.
- **Writes go live sooner:** a control plane sends an admin write to its data
  planes about a second after the commit, no longer at the next poll. Other
  provisioning scripts should send resources that belong together in one request.
- **MySQL:** without strict mode on the server, a value that is too long for its
  column is now refused instead of cut.
- **Check your traffic:** a backend response that ends early or does not match
  its `Content-Length` over HTTP/3 now fails, `openapi_validator` checks uploaded
  files by their metadata, and `ai_semantic_cache` entries in Redis are not used
  again. `jwks_auth` keeps verified claims in memory unless you set
  `cache_verified_tokens: false`.
- **Custom plugins:** rebuild them for 1.4.0.
- Review the
  [v1.4.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-140),
  [v1.3.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-130)
  and [v1.2.1](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-121)
  upgrade guides before rollout. From 1.1.x or 1.0.1, also review
  [v1.2.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-120),
  [v1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-111)
  and, from 1.0.1,
  [v1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-110).
- **From Edge 0.9.x:** follow the
  [v1.0.0 upgrade procedure](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-100)
  with the 1.4.0 artifacts. It rebuilds the gateway database from a
  namespace-complete logical export after removing
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`. Edge 1.2.0 and later accept the second
  field again and apply it, so set it afterwards only if you want its effect.

## Changes and known limitations

- **Faster on large configurations:** `diff`, `plan` and `review` read up to four
  namespaces at a time, and planning no longer searches whole lists for every
  row (`#880`).
- **Smaller binary:** the release binary has no symbols and is about 22% smaller
  (measured on aarch64 macOS). Debuggers and profilers show no function names.
- **Clearer `full_replace` refusal:** when the gateway refuses the payload with
  `400`, the error says that nothing was changed and how to find the cause.
- **Template updater:** it resumes at the same commit after a stop (`#883`),
  handles files that become directories and the reverse, stops when two names are
  one file on the local file system (`#881`), and no longer skips an
  executable-bit change that `core.fileMode=false` hides (`#888`).
- **Environment variables as plugin secrets:** `api_key_env` of an Opsgenie channel
  and of `ai_semantic_firewall` accepts a `FERRUM_PLUGIN_SECRET_<NAME>`
  reference.
- **Setup guide:** the README setup starts with one shared environment and creates
  it before it is used (`#882`).
- **Edge v1.4.0 and `contracts-edge-1.4.0` pairing:** the validator
  allowlist, `release/baseline.json`, the Dockerfile gateway stage and the
  vendored contracts `PIN` move to Ferrum Edge v1.4.0. No resource field changes.
- API-mode shared ownership remains the primary deployment profile. File/mesh
  output is assembled and validated, with external fleet delivery required.
- Scheduled monitoring needs approval unless `monitoring.unattended` binds its
  restricted monitor environment; unverified secrets do not certify an in-sync
  result.

See [`CHANGELOG.md`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/v1.4.0/CHANGELOG.md)
for the full list.
