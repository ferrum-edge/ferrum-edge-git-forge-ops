# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- `apply` names the stored row to repair when the gateway cannot decode it while it
  answers the conditional backup or the verification of a Consumer. Ferrum Edge
  releases after 1.7.0 send `500` with `failure_class: data_integrity` and the row
  there; the error said only that conditional evidence is unavailable. Such a read is
  no longer retried. Edge up to 1.7.0 answers `503` and names no row, and nothing
  changes with it.

## [1.7.0] - 2026-12-31

- **Template copies from 1.6.0 or older update in two pull requests.** The old audit
  policy refuses the new `Cargo.lock`. Follow
  [When the dependency audit refuses the update](docs/template-updates.md#when-the-dependency-audit-refuses-the-update).
- **Upgrade the gateway soon if a route has `ai_semantic_cache`, or
  `ai_semantic_firewall` with request inspection.** In Ferrum Edge 1.6.0 and older,
  one AI request to such a route can use up the memory of the gateway
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)).
- **Check the rules of your AI plugins before you upgrade the gateway.** Ferrum Edge
  1.7.0 checks text of AI requests and answers that 1.6.0 let through. The README
  upgrade notes list what changes. From Edge 1.5.0 or older, also check your
  configuration, and from 1.4.0 or older back up the database first.

### Changed

- GitForgeOps pairs with Ferrum Edge v1.7.0 and `contracts-edge-1.7.0`. The
  validator, the lifecycle suite's gateway and the gateway in the container image
  move from v1.6.0 to v1.7.0. No resource field, sensitivity rule or plugin name
  changes.
- `curve25519-dalek` 4.1.3 moves to 4.1.4, which fixes RUSTSEC-2026-0620. The
  `cargo-audit` exception for it is removed. gitforgeops was not affected: the flaw
  needs a build with a nightly toolchain, and releases use a stable one.
- `docs/template-updates.md` says what to do when the dependency audit refuses an
  update.

### Fixed

- In `exclusive` ownership mode, the first incremental `apply` after `rotate`
  changed a basic auth password of a Consumer that the ledger did not name yet
  dropped the proof of that password. The next comparison reported the password as
  changed, and the next `apply` wrote it again. An incremental `apply` in this mode
  now keeps the proof while the Consumer is both declared and live. `full_replace`
  still clears it, and `shared` mode is unchanged.
- The trusted pull request review prepares and accepts an input manifest of up to
  4 MiB. Its verification refused one over 1 MiB, which a pull request within the
  5,000 file limit could reach. Input that needs a larger manifest is now refused
  when it is prepared.

## [1.6.0] - 2026-12-30

- **Template copies from 1.5.0 or older update in two pull requests.** The old
  checker refuses the new `validate-pr.yml`. Follow
  [When the supply-chain check refuses the update](docs/template-updates.md#when-the-supply-chain-check-refuses-the-update).
- **Check your configuration before you upgrade the gateway.** Ferrum Edge 1.6.0
  refuses settings that 1.5.0 accepted. The README upgrade notes list what can
  affect a repository. From Edge 1.4.0 or older, also back up the database first:
  the migration of 1.5.0 still applies.

### Added

- The agent launchers accept `--allow-agent-config-changes`, for a worktree whose
  agent configuration you changed yourself or have fully reviewed.

### Changed

- GitForgeOps pairs with Ferrum Edge v1.6.0 and `contracts-edge-1.6.0`. The
  validator, the lifecycle suite's gateway and the gateway in the container image
  move from v1.5.0 to v1.6.0. No resource field, sensitivity rule or plugin name
  changes.
- A proxy with a `listen_path` and a `listen_port` but no `backend_scheme` is
  assembled as `https`, as Ferrum Edge 1.6.0 stores it. The `backend_scheme`
  policy reads it as `https` too, no longer as `tcp`. The scheme is still required
  for a `listen_port` without a `listen_path`, or with a field that only stream
  proxies use, such as `frontend_tls: true`. Edge 1.5.0 and older refuse all of
  these without a scheme.
- `docs/ownership.md` says which `proxy_group` configs a proxy write removes:
  since Edge 1.6.0 only those that lose their last proxy in that write.
- `apply --help` describes `--auto-approve`. An api-mode preview ends with
  "Nothing was applied" when it lists a change or anything else that needs
  attention, such as a refused namespace or an unmanaged resource. Otherwise it
  still ends with "No changes to apply.", after a list of the resources that an
  API spec owns, if there are any. A file-mode preview ends with "Nothing was
  written". What `apply` does and its exit codes are unchanged: without the flag,
  api mode only prints a preview. It exits `0` when the preview is complete and
  `1` when it fails before that, for example on a cached gateway view.
- The agent launchers exit `2` when the worktree adds or changes agent
  configuration (`.agents/`, `.claude/`, `.codex/`, `.mcp.json`, `GEMINI.md`,
  `AGENTS.override.md`, `CLAUDE.local.md` and similar), or when they cannot
  compare it. They compare the bytes, type and executable bit on disk with the
  commit where the worktree left the default branch (`origin/HEAD`, or
  `origin/main` when that is not set). Run `git fetch origin` first.
- The Opus launcher starts Claude without any configured MCP server, and the
  opencode launchers do not load skills from the worktree.
- `code-scanning.yml` requests `actions: read`, which the CodeQL actions need in
  a private repository.

### Fixed

- `apply` with `full_replace` retries a restore that Ferrum Edge refuses because
  another writer holds the namespace, with `503` and
  `{"error":"Namespace mutation is temporarily unavailable; retry later"}`. Edge
  1.6.0 and later always answer this way, older ones only in some cases. GitForgeOps
  1.5.0 and older do not retry this answer and stop with an ambiguous outcome, but
  Edge sends it only before it changes anything. If every attempt is refused, the namespace fails
  with "nothing was written" and other namespaces continue. Edge can wait 120
  seconds or longer for another writer before it answers. With the default
  `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` of 60 the request usually ends first and
  the outcome stays ambiguous; set it well above 120 to get Edge's answer.
- The bundled workflows pass `FERRUM_ALLOW_UNKNOWN_FIELDS`,
  `FERRUM_GATEWAY_CONNECT_TIMEOUT_SECS`, `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS`,
  `FERRUM_GATEWAY_MAX_RETRIES`, `FERRUM_GITHUB_CONNECT_TIMEOUT_SECS` and
  `FERRUM_GITHUB_REQUEST_TIMEOUT_SECS` to the CLI when they are set as GitHub
  variables. Before this, a variable with one of these names had no effect. The
  pull request check `validate-pr.yml` binds no GitHub Environment and passes
  only `FERRUM_ALLOW_UNKNOWN_FIELDS`, from a repository or organization variable.
  By default GitHub passes no variables to a pull request from a fork.
- When a namespace's `/backup` or `/config/export` is over the 64 MiB response
  limit or breaks off, the error says so. It used to report an invalid response
  from the gateway. The limit is unchanged and is now in the Scale table of
  `docs/apply.md`.
- The settings audit names the missing `Actions: read` permission when GitHub
  refuses to list an environment, its branch policies or the drift-check runs.
  The setup documents, the bootstrap script, `doctor` and the audit's own message
  for a missing token list every permission the token needs:
  `Administration: read` and `Environments: read` always, `Actions: read` on a
  private or internal repository, and `Secrets: read` where `release.yml`
  publishes.
- `doctor` says that `FERRUM_ALLOW_INSECURE_HTTP=true` works only for a literal
  loopback IP such as `127.0.0.1`, not for `localhost`.
- The README says that code scanning in a private repository needs a GitHub Code
  Security license, and lists the base-image canary's issue and the dated Git
  assessment under the Day-2 duties.
- The README, `docs/reference.md` and `.env.example` say that `gitforgeops` does
  not load `.env`, and how to load it into a shell. `.env.example` says when
  `review` exits `1` on pending allocation.
- `docs/reference.md` lists authentication plugin settings that let a request
  through without an identity as breaking changes, and says that `drift-check.yml`
  does not bind the role claim.
- `docs/template-updates.md` and the help of `template_update.py` say that
  `detect-baseline` counts a symlinked managed file as a difference instead of
  stopping.
- The lifecycle guides pass `--environment` and `--release-tag-bypass` when they
  bootstrap a new test copy, pass the admin and viewer secrets to an external
  gateway run, and document `FERRUM_ADMIN_JWT_SECRET` and
  `FERRUM_EDGE_BINARY_PATH`, which selects the gateway but not the validator.

## [1.5.0] - 2026-12-29

Back up the gateway's database before you upgrade to Ferrum Edge 1.5.0. It has the
first database migration of the 1.x line, and 1.4.0 refuses to start on the
migrated database.

### Added

- `validate` reports environments `<env>` and `<env>-mesh` that would publish to
  the same `assembled/<env>-mesh.yaml`: an error when `FERRUM_GATEWAY_MODE=file`
  is set and the file holds the other environment's document, a warning when only
  the committed files suggest a collision. `--format json` adds `output_files`
  when there is something to report; an error there makes the command exit `1`
  while `success` keeps the validators' own result.

### Changed

- GitForgeOps pairs with Ferrum Edge v1.5.0 and `contracts-edge-1.5.0`. The
  validator, the lifecycle suite's gateway and the gateway in the container image
  move from v1.4.0 to v1.5.0. No resource field, sensitivity rule or plugin name
  changes. The README upgrade notes cover the database migration.
- A restore that Ferrum Edge aborts for undecodable stored data names the row
  from the structured field `restore_error_details`, which Ferrum Edge 1.5.0 adds.
  The text of `restore_errors` is still read for Ferrum Edge up to 1.4.0 (#867).
  Ferrum Edge names the row only for a restore without `If-Match`. GitForgeOps
  always sends `If-Match`, and Ferrum Edge 1.5.0 still answers that with `503`
  and no name.
- `verify` parses the gateway CA once per traffic check instead of for every
  attempt. Every attempt still opens a new connection and verifies the
  certificate (#890).

### Fixed

- `import` and `apply` no longer take a `request_transformer` header or query
  value that is only a request variable, such as `$(client_ip)`, for a secret. A
  variable with other text around it, or with a credential-like source name such
  as `$(header.authorization)`, still counts as one.
- `doctor` recommends `install-ferrum-edge.sh` on Linux x86_64 only, names the
  published build for macOS and Linux ARM64, and says that local validation does
  not run on Windows.

## [1.4.0] - 2026-12-26

There is no 1.3.0: all Ferrum products move to 1.4.0 together. To update a
template copy from 1.2.0, follow
[When the supply-chain check refuses the update](docs/template-updates.md#when-the-supply-chain-check-refuses-the-update).

### Changed

- GitForgeOps pairs with Ferrum Edge v1.4.0 and `contracts-edge-1.4.0`. The
  validator, the lifecycle suite's gateway and the gateway in the container image
  move from v1.2.0 to v1.4.0. No resource field, sensitivity rule or plugin name
  changes. The README upgrade notes cover Edge 1.2.1, 1.3.0 and 1.4.0.
- When the gateway refuses a `full_replace` payload with `400`, the error says
  that nothing was changed and how to find the cause. Ferrum Edge 1.4.0 refuses,
  for example, a `proxy`-scoped plugin on a proxy that does not support it.
  Before this, the error said only that details were withheld.
- Builds use Rust 1.100.1, and the supply-chain check no longer accepts an older
  toolchain. The builder image moves to `rust:1.100.1-bookworm`. The libraries
  copied from it for the bundled Git carry the zlib fixes of DLA-4951-1
  (CVE-2026-27171 and CVE-2026-85091) and the glibc fixes of DLA-4975-1.
- The release binary is stripped of symbols, which makes it about 22% smaller
  (measured on aarch64 macOS). Panic messages keep their source location.
  Debuggers, profilers and core dumps no longer show function names.
- `diff`, `plan` and `review` read up to four namespaces at a time, and apply
  planning verifies up to four consumers at a time. Output, warnings and the
  reported error keep their order. The first `429`, `5xx` or retried connection
  failure on a read limits the rest of the run to one read at a time. Exports
  read with the viewer credential are still read one at a time.
- Large configurations plan faster: the incremental route guard, spec-preserving
  full replacement and additive overlay arrays no longer search whole lists for
  every row, and breaking-change detection looks up in an index whether a
  resource is in the desired or live configuration (#880).
- The readiness probe parses the gateway CA once instead of for every poll.
  Every poll still opens a new connection and verifies the certificate.
- `apply-on-merge.yml` fails a file-mode apply that would replace another
  environment's output (#884). The mesh document of `<env>` and the gateway
  document of an environment named `<env>-mesh` are the same file,
  `assembled/<env>-mesh.yaml`, and each apply overwrote the other's. The first
  to write it keeps it; rename one of the two. Pairs in which one environment
  uses API mode, or the first publishes no mesh policy, are unaffected. While
  that is not known yet, the workflow warns.
- When the template updater stops before it is complete, it prints the command
  that continues the same update, pinned to the commit being adopted (#883).

### Fixed

- `api_key_env` of a `proxy_alerts` Opsgenie channel and of the
  `ai_semantic_firewall` provider may hold a `FERRUM_PLUGIN_SECRET_<NAME>`
  reference. Before this, the name of the variable was treated as a literal
  secret: `import` refused the plugin config without
  `--allow-plaintext-plugin-config`, `plan` and `apply` were blocked, and the
  suggested `${gh-env-secret:...}` placeholder failed the gateway's own check.
  Any other string there is still refused. As on the gateway, whitespace around
  the name is accepted for `ai_semantic_firewall` only.
- `plan` and `apply` refuse `alloc=generate` and `alloc=rotate` on an empty
  `routing_key` slot of a `proxy_alerts` PagerDuty channel that uses PagerDuty's
  own endpoint. PagerDuty issues that key, as 32 hexadecimal characters. Before
  this, `apply` saved a random value to the GitHub Environment, the gateway
  refused the plugin, and a retry reused the value. Use `alloc=require` and seed
  the slot. If such a value is already stored, replace it with the real key.
- The build caches of `apply-on-merge.yml`, `drift-check.yml`,
  `materialize-file.yml`, `rotate.yml`, `lifecycle.yml`,
  `trusted-pr-review.yml` and `validate-pr.yml` now depend on
  `rust-toolchain.toml` as well as `Cargo.lock`. Before this, a Rust update that
  left `Cargo.lock` alone kept restoring the old compiler's `target/`, which
  cargo cannot reuse, so every run did a full build until `Cargo.lock` changed.
- `trusted-pr-review.yml` restores the build cache that `apply-on-merge.yml` and
  `drift-check.yml` save on the default branch. It used a cache of its own that
  it could never save, because GitHub gives a `workflow_run` job read-only cache
  access, so every trusted review compiled all dependencies.
- The weekly comparison with Edge `main` also reports a new field of the fixed
  retry backoff.
- The template updater no longer advances its baseline past an upstream
  executable-bit change that `core.fileMode=false` hides from Git (#888).
  `apply` prints the `git --literal-pathspecs add --chmod` command to run and
  waits until the index records the mode. Files missing from the index, covered
  by ignore rules or in an unfinished merge have their own message. `plan
  --format json` lists the commands in `index_updates`.
- The template updater handles a file that upstream turns into a directory, and
  the reverse, on every later run (#881). Before this, a retry after a conflict,
  or any run after `--keep`, failed with `Is a directory` or `is a regular
  file`, and a directory that became a file could not be planned at all. Local
  content in the way is reported as a conflict and never deleted.
- The template updater stops, with both names, when two paths are one file on a
  file system that ignores case, and does not remove or replace a file that
  changed while it was running (#881). New files are all written before the
  first removal.
- `docs/template-updates.md` recommends `status --to main` for monitoring
  (#883). After `apply --to <tag>`, a bare `status` compares with that tag for
  good; it now prints a note saying so.
- The README setup steps create the `production` environment before they use it
  and start from one shared environment (#882). A separate section lists what
  the staged example needs before its first merge.

## [1.2.0] - 2026-12-22

### Added

- The four passive-health fields Ferrum Edge 1.2.0 adds are modeled:
  `min_health_percent`, `consecutive_gateway_errors`,
  `consecutive_local_origin_failures` and
  `split_external_local_origin_errors`. Resources and overlays can set them,
  and `import`, `diff` and `apply` keep them. They are left out of the output
  unless set. Before this, the loader refused all four, and `import` and
  `apply` refused an upstream that stored one. `gateway_error_codes` is still
  refused.
- `import` brokers the credentials of the PagerDuty and Opsgenie channels
  Ferrum Edge 1.2.0 adds to `proxy_alerts`: `channels.*.routing_key`,
  `channels.*.api_key` and `channels.*.api_url`. For a brokered `routing_key`,
  validation without a credential bundle uses a stand-in of 32 hexadecimal
  characters, the form Edge requires for PagerDuty's own endpoint.
- The Edge Main Drift and lifecycle OpenAPI comparison also reports a writable
  nested Proxy or Upstream field that Ferrum Edge declares and the companion
  fixtures do not set. Before this, it compared new fields only at the top
  level.
- Traffic verification can wait for configuration propagation before its
  checks (#836). An optional per-environment `readiness:` probe in
  `.gitforgeops/smoke.yaml` (a `GET`/`HEAD` route, literal headers only, with
  `within_secs` of at most 600) is polled until it answers its expected
  status. Then the strict checks run. If the deadline passes first, no check
  is sent and `verify` reports `NOT READY` (`not_ready`) and exits 4. Before
  this, a check sent right after `apply` on a control plane / data plane
  deployment failed on the data plane's `404` although the write was stored,
  because `attempts` never retry a wrong status. The example and guide now
  say so.

### Changed

- Paired the `v1.2.0` release baseline with Ferrum Edge `v1.2.0`
  (`409d89d65fa3df52f014e669d43735337dbd9865`) and `contracts-edge-1.2.0`
  (#857):
  - Bumped `gitforgeops` to `1.2.0` in `Cargo.toml` and `Cargo.lock`, and
    replaced `release/notes-v1.1.0.md` with `release/notes-v1.2.0.md`.
  - Moved `release/baseline.json`, the Dockerfile gateway stage and
    `.github/ferrum-edge-checksums.txt` to Ferrum Edge `v1.2.0` (the `v1.1.1`,
    `v1.1.0`, `v1.0.1` and `v0.9.21` allowlist lines stay for in-flight pull
    requests).
  - Regenerated `tests/fixtures/edge-openapi/resource-fields.json` from Edge
    `v1.2.0`'s `openapi.yaml` (SHA-256
    `95d5f304aa8a7293b45e73d4be30a03f49ebc57a452f6afc5949f0bb4287a52b`); the
    top-level Proxy and Upstream field lists are unchanged.
  - Re-vendored `contracts/ferrum-contracts/` to `contracts-edge-1.2.0`. The
    plugin-config sensitivity vocabulary adds the three `proxy_alerts` rules
    above. The plugin catalog changes only metadata GitForgeOps does not
    mirror, and `provisioned-by` only its Edge provenance. Since
    `contracts-edge-1.1.0`, the resource schema also lists
    `MeshConfig.spec.virtual_service_http_routes` as an optional array, and the
    invalid fixture `mesh-null-virtual-service-http-routes.json` (refused by
    the strict loader) brings the resource fixtures to 14.
  - Updated `release/README.md`, `README.md`, `CLAUDE.md`, `docs/` and
    `tests/lifecycle/README.md` for GitForgeOps `v1.2.0` / Edge `v1.2.0`.

  **Upgrade note:** Edge 1.2.0 needs no database migration, but its ConfigSync
  build identity is `1.2.0+configsync.r12`, so upgrade every CP and then every
  DP in one window. It refuses some configuration that 1.1.x accepted, for
  example a `backend_path` with `?`, `#` or whitespace. Run
  `gitforgeops validate` with the 1.2.0 binary before you move the pin, and see
  "Edge 1.2.0 upgrade notes" in the README.

### Fixed

- `gitforgeops doctor` now checks the validator binary's digest, as the README
  said it did (#841). A new `validator-digest` check hashes the resolved
  `ferrum-edge` binary and passes when its SHA-256 is in
  `.github/ferrum-edge-checksums.txt`; otherwise it warns that local
  validation may differ from CI's. It is a warning, not a failure, because
  macOS and Linux ARM64 builds are never in the Linux x86_64 allowlist. Before
  this, any executable passed both validator checks.

- Incremental apply now accounts for `global` plugin configs when it orders and
  withholds writes. A proxy is not created or updated when an enabled `global`
  plugin that covers it and can refuse requests (authentication,
  authorization, security, traffic, AI or custom) failed to write; this
  includes later `POST /batch` chunks and the individual creates after a
  rejected batch. Before this, only plugin configs the proxy lists were
  checked, and no proxy lists a `global` one. Batches send `global` configs
  before any proxy, plugin config creates go before updates, and a `global`
  config is kept while a proxy it covers could not be deleted.
  **Upgrade note:** a change that takes such a plugin off a live proxy with one
  write and restores it with a later one, for example `global` to
  `proxy_group` under the same id, is now refused before anything in that
  namespace is written. `plan` reports it and exits 1 (JSON
  `unprotected_transitions`), and the PR review says apply is blocked. Declare
  the replacement under a new plugin config id, attach it and remove the old
  config in the same change, or use `full_replace`. See "Guarded routes" in
  `docs/apply.md`.

- A create or `POST /batch` that Ferrum Edge refuses because its config
  database is unavailable (`503` with `failure_class: connectivity` and no
  other marker, from its admin write gate) is no longer an ambiguous mutation
  (#862). The gate refuses before running anything, so the identical request
  is re-sent with backoff, as `/restore` already was. If every attempt is
  refused, the run stops as `GatewayReadOnly` saying nothing was written. The
  same applies to `PUT` and `DELETE`. Before this, the create ran a
  verification backup read, which usually failed or came back cached during
  the same outage, and the run stopped as an ambiguous mutation asking for
  `gitforgeops diff`.

- `require_auth_plugin`, `require_ai_guardrails`, the security audit and
  breaking-change detection now read a plugin's own settings, not only its name
  and trigger.
  - An authenticator that lets a request through without an identity no longer
    counts as authentication: `jwks_auth` with `allow_missing_token: true`, and
    `soap_ws_security` with none of `username_token`, `x509_signature` and
    `saml` enabled. A second authenticator that runs on every request still
    covers the proxy. Changing a live authenticator to such a setting is
    reported as breaking.
  - A guardrail no longer counts when it is switched off (`config.enabled:
    false`), when `ai_semantic_firewall` has no active rule that rejects (for
    example `default_action: warn`), or with `streaming.enforcement: detect`,
    `streaming.on_hold_timeout: forward`, `unknown_shape_action: allow` or a
    `tools."*"` action of `allow` or `dry_run`.
  - The security audit reports an AI guardrail that never refuses as an error,
    as it already did for `mode: dry_run`.

  **Upgrade note:** a repository that uses one of these settings can start to
  fail `plan` and `apply`. Remove the setting, or attach an authenticator or
  guardrail that enforces.

- A `full_replace` restore that Ferrum Edge aborts over undecodable stored
  data now names the row to repair (#861). When Edge's `restore_errors` holds
  its documented `data-integrity failure decoding <type> resource "<id>"`
  entry and the id passes Edge's resource-id grammar, the
  `RestoreDataIntegrity` remedy says, for example, `could not decode the
  stored proxy "orders"`. For `(id unavailable)` or an id outside the grammar
  it names only the type. Any other text names nothing and stays withheld,
  with the rest of the gateway's response. Before this, the remedy said the
  row was named in a response field it withheld, so the operator had to find
  the row some other way.

- Deployment environments and `settings-audit` are now limited to the exact
  default branch. `bootstrap_repo_settings.py` used GitHub's "protected
  branches" option, which counts branch protection rules and not rulesets, while
  the baseline protects `main` with a ruleset. It now writes a custom policy
  with one rule for the default branch, as it already did for `<env>-monitor`,
  and replaces any other policy on the next run. `audit_settings.py`, and so
  `settings-audit.yml` and `gitforgeops doctor`, fail on any other policy and
  say when the old option is the cause.

  **Upgrade note:** the settings audit fails on a repository set up earlier
  until you re-run `bootstrap_repo_settings.py --apply`. Preview it without
  `--apply` first, and leave out `--reviewer` and `--reviewer-team` to keep each
  deployment environment's reviewers: a list you pass replaces them. Reviewers
  on `settings-audit` are removed. Secrets are kept. See
  `docs/github-launch-controls.md` section 3 for the steps, including when to
  rotate `SETTINGS_AUDIT_TOKEN`.

- A `full_replace` restore that Ferrum Edge aborts over undecodable stored
  data (`500` with `failure_class: data_integrity`, no `rollback`) is now
  reported as `RestoreDataIntegrity`: the prior configuration is intact, the
  stored row must be repaired before a re-run, and other namespaces are still
  reconciled. Before this, it stopped the run as an ambiguous mutation saying
  the namespace may already have been replaced. The Edge Main Drift check also
  records `failure_class`, which Ferrum Edge now documents on every restore
  error response through its shared `Error` schema, as reviewed for the 401,
  403, 408, 412, 413 and 507 restore responses; only the 503 `connectivity`
  marker is replayed.

- A `udp` or `dtls` proxy that omits `udp_max_response_amplification_factor`
  now converges (#848). Ferrum Edge stores `8.0` for it on every write, so
  `plan`, `review` and `diff` showed `MODIFY` (`8.0 -> null`) on every run,
  `apply` rewrote the proxy each time and `diff --exit-on-drift` always exited
  2. The assembler now fills in the gateway default, as it already does for an
  omitted HTTP-family `backend_scheme`; an explicit value, including `0`, is
  kept.

- A Proxy overlay can switch `spec.retry.backoff` between `fixed` and
  `exponential` (#845). The base was merged after serde defaults, so even a
  base that set only `retry.max_retries` carried `fixed`, and an overlay
  naming `exponential` (map or `!exponential` tag form) kept both variants;
  the merged resource was refused with `invalid resource spec`. An overlay
  that names the other variant now replaces the backoff; one that names the
  same variant still deep-merges, and one that names both is still refused.

- Mesh validation no longer runs only under Edge's default namespace `ferrum`
  (#847). Edge's mesh validator fails a document whose resources all fall
  outside the active namespace, so a mesh kept only in another namespace (or
  an environment whose `namespace_filter` selects one) could never pass
  `validate`, `plan`, `review` or `apply`. The document is now tried under
  each namespace it names (resource namespaces, policy scope namespaces and
  `export_to` targets, read as Edge reads them), then under `ferrum`, and
  passes in the first namespace Edge accepts it; it fails only when every one
  rejects it, with labelled diagnostics. Only the empty-slice check depends on
  the namespace, so a document that passed before still passes. A mesh
  document without a namespaced resource keeps its one default pass.

- `import` no longer fails the whole migration when one Edge-valid id is 251
  to 254 bytes long (#834). `<id>.yaml` would exceed the 255-byte filename
  limit, so such a resource is written to a deterministic
  `%23<id prefix>~<sha256 of id>.yaml` file instead; `spec.id` and every
  reference keep the full id, and ids that fit keep their `<id>.yaml` name.

- `import` no longer reverses overlapping regex routes (#835). Edge serves the
  first matching regex route in configuration order, and the loader assembles
  proxies in filename order, so id-derived filenames could silently send a
  request to a different backend after a migration. When a namespace's regex
  routes would not load in source order, import names them
  `%7E<position>-<id>.yaml` and prints a notice; `spec.id` is unchanged. The
  notice also names every namespace with more than one regex route: a
  database-backed (API mode) gateway orders proxies by id and appends
  incrementally added ones, so overlapping patterns must not rely on order
  there.

- The lifecycle harness no longer seals a result with an empty revision when
  run outside a git checkout (#842). `tests/lifecycle/run.sh` now resolves the
  revision (`GITHUB_SHA`, else `git rev-parse HEAD`) before it starts and
  refuses to run without one; `lifecycle_result.py seal` refuses anything but a
  full commit SHA; and `verify` reports a result sealed without a revision as
  such instead of as a cancelled run.

- The security audit and the `waf_enforcement` policy rule no longer describe
  a `waf` plugin whose `mode` the gateway does not accept (for example
  `detect`, `Monitor` or a non-string) as `mode: enforce` with advice to set
  `default_rule_action` (#840). They now name the configured value, say the
  gateway accepts only `enforce`, `monitor` or `disabled` (case-sensitive),
  and point at `config.mode`.

- The settings audit in template mode (`--template-repo` /
  `GITFORGEOPS_TEMPLATE_REPO=true`) checks the `main` ruleset's bypass list
  again (#843). It skipped the whole check, so an always-on bypass for a user,
  team, role or `OrganizationAdmin` passed although the launch-controls guide
  says any always-on bypass that is not an App fails. Template mode now drops
  only the requirement that the bypass be the state-writer App;
  pull-request-mode actors (the template's admin role) are still allowed.

- A gateway resource whose explicit `spec.namespace` differs from its
  `resources/<namespace>/` directory now gets a `Warning:` on stderr naming
  the file and the namespace it is deployed to (#844). Placement is
  unchanged: an explicit `namespace: ferrum` is still re-homed to the
  directory, because it reads the same as an omitted field, while any other
  explicit value still wins over the directory. Before, both cases were
  silent, and `docs/resources.md` said the directory always decides.

### Security

- Cover the Trivy image finding CVE-2026-136270 (HIGH, glibc privilege
  escalation through `OUTPUT_CHARSET` in AT_SECURE programs): the runtime image
  installs `libc6` and `libc-bin` `2.41-12+deb13u6` from the Debian security
  pool, pinned by version and SHA-256 like the other runtime security updates.
  The pinned `debian:trixie-slim` base still carries `2.41-12+deb13u5`.
- Repin the runtime base to the `debian:trixie-slim` digest `faa19aad…` and
  remove the package stage that installed `libzstd1`, `login.defs`, `passwd`,
  `libc6` and `libc-bin` on top of the old one. The new base ships each reviewed
  fix on amd64 and arm64, and the newer shadow `1:4.17.5-0+deb13u1`
  (CVE-2026-150246, HIGH). Debian had deleted the superseded `passwd`
  `4.17.4-2+deb13u1` files, so every image build failed with a 404; the build no
  longer downloads Debian packages. The base image pin canary's report now says
  to check for a newer base first, and to fetch any future package pin from a
  dated snapshot.debian.org URL, which keeps superseded versions.
- Switch `.github/workflows/{rust-ci,security,edge-main-drift}.yml` from
  `taiki-e/install-action` v2.90.13 (`b581dad`) to the staged v2.91.2 commit
  (`796b71f`), retire v2.90.13 from `CARGO_AUDIT_ACTIONS` and add it to the
  rejected-pin policy tests, update `docs/dependency-security.md` to link the
  v2.91.2 manifest and installer (same 0.22.1 archive digest), and stage the
  reviewed v2.91.6 commit (`cb21635`) for the next Dependabot bump (#866).
- `check_supply_chain.py` no longer accepts `taiki-e/install-action` v2.90.11
  (`073e1fd`), which no workflow uses, and its comment now names v2.90.13 as
  the current pin (#860). The reviewed v2.91.2 commit (`796b71f`) is staged
  for the next Dependabot bump: its `action.yml` and the cargo-audit and
  cosign manifests are unchanged, `main.sh` only adds a Windows 7z fallback,
  and the cargo-llvm-cov 0.9.0 entry is identical. The policy tests reject
  v2.90.11, and `docs/dependency-security.md` links the cargo-audit manifest
  and installer at the v2.90.13 commit (same 0.22.1 archive digest).
- Update `p521` 0.14.0 -> 0.14.1 (RUSTSEC-2026-0662; 0.14.0 is also yanked)
  and the yanked `serde` 1.0.229 crates to 1.0.230.

## [1.1.0] - 2026-12-07

### Security

- **GHSA-6cw8-hjfw-f9gp:** Hardened `-monitor` GitHub Environment guards across
  `RepoConfig::validate`, `.github/scripts/bootstrap_repo_settings.py`,
  `.github/scripts/audit_settings.py`, and `.github/scripts/check_supply_chain.py`:
  - Deployment environment names ending with `-monitor` are now rejected
    case-insensitively (e.g., `staging-MONITOR`, `staging-Monitor`), and ASCII
    case-folded duplicate environment names (e.g., `staging` and `Staging`) are
    rejected at config load and bootstrap time.
  - `audit_settings.py` now compares GitHub Environment names using ASCII
    case-folding, excludes both `release` and `settings-audit` (as well as nested
    `-monitor` bases) from the read-only monitoring reviewer waiver, and requires
    the base of a `*-monitor` companion to be a declared deployment environment
    explicitly opted into `monitoring.unattended: true` in `.gitforgeops/config.yaml`.
  - `.github/workflows/rotate.yml` and `.github/workflows/materialize-file.yml`
    now reject `*-monitor` (case-insensitively) and enforce declared-environment
    membership via `audit_settings.py --check-declared-environment` in `preflight`
    before binding `environment: ${{ inputs.environment }}`, and
    `check_supply_chain.py` requires only this hardened preflight guard.
  - **Upgrade note:** Rename any deployment environment using a mixed/upper-case
    `-monitor` suffix or differing only in letter case from another environment.
    If your repository has a reviewer-free `<env>-monitor` GitHub Environment
    whose base `<env>` does not declare `monitoring.unattended: true` in
    `.gitforgeops/config.yaml`, either opt `<env>` into `monitoring.unattended: true`
    or add required reviewers to (or delete) the `<env>-monitor` Environment so
    `settings-audit.yml` continues to pass.
- Update `serde_json` to `1.0.157` in `Cargo.lock` for `RUSTSEC-2026-0649` (#829).

### Added

- `gitforgeops export --no-mesh` skips publishing or retracting the standalone
  mesh document at `FERRUM_MESH_FILE_OUTPUT_PATH`, enabling read-only branch
  inspection (`docs/ownership.md`, `docs/reference.md`; #825).

- `release.yml` publishes the `gitforgeops` crate to crates.io in a new
  `crates-io` job, after the GitHub Release succeeds. A secretless
  `crates-verify` job first builds the crate from its package; `crates-io`
  binds the `release` environment, reads its `CARGO_REGISTRY_TOKEN` secret
  and uploads with `--no-verify`, so no dependency build script runs with the
  token. `.github/scripts/publish_crates.py` checks that the tag matches
  `Cargo.toml`, skips a version already on crates.io only when its checksum
  (or, when only git VCS metadata differs on a later commit, its verified
  published archive's packaged sources) matches this checkout's (and fails on
  a yanked or foreign one), retries transient index errors, and waits until
  the version is in the index. The package `include` list ships only the
  sources, the build script and the embedded `audit_settings.py`.
- `check_supply_chain.py` lets only the `crates-io` job read
  `secrets.CARGO_REGISTRY_TOKEN` or bind `release` besides `docker`, and
  `audit_settings.py` fences `CARGO_REGISTRY_TOKEN` like `DOCKERHUB_*`: an
  environment secret of `release`, never a repository or organization secret;
  on the upstream repository the audit also requires it there.
- `diff`, `plan`, the interactive `apply` preview and PR review now attribute
  each `DELETE` they list of a live row whose `provisioned-by` label names
  another tool (`[provisioned-by: ferrum-nexus]` on the line;
  `provisioned-by: <tool>` in the rows the review's Changes table shows) and
  print a warning counting all those rows (per tool for the first 20 tools in
  the terminal or within a byte budget in the review; the JSON array has every
  tool).
  `diff --format json` and `plan --format json` report it as
  `foreign_provisioned_deletion_notice` and `foreign_provisioned_deletions`
  (an array of `{"tool", "withheld", "count"}` objects, one per distinct
  label). Labels are untrusted live text: every display quotes them as peer
  text (registered secrets redacted), shows at most 64 characters of each
  (then `…`) and replaces control, bidi and zero-width characters, terminal
  output and the review double-quote a label holding delimiters or edge
  whitespace, the review shows a label only in
  a code span the final output scrub leaves intact (otherwise *label
  withheld*), the review warning's tool list has a byte budget, labels the
  scrubber withholds are counted together in one entry (`"tool": null,
  "withheld": true` in JSON), and a blank label names no tool. Pruning is
  unchanged: exclusive mode still deletes every undeclared row eligible for
  pruning in an owned namespace (API-spec-owned rows only with
  `--confirm-api-spec-deletion`), and the warning does not block (#808).


### Changed

- Paired the `v1.1.0` release baseline with Ferrum Edge `v1.1.0`
  (`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`) and `contracts-edge-1.1.0`:
  - Bumped `gitforgeops` to `1.1.0` in `Cargo.toml` and `Cargo.lock`, and
    replaced `release/notes-v1.0.1.md` with `release/notes-v1.1.0.md`.
  - Moved `release/baseline.json`, the Dockerfile gateway stage and
    `.github/ferrum-edge-checksums.txt` to Ferrum Edge `v1.1.0` (the `v1.0.1`
    and `v0.9.21` allowlist lines stay for in-flight pull requests).
  - Regenerated `tests/fixtures/edge-openapi/resource-fields.json` from Edge
    `v1.1.0`'s `openapi.yaml` (SHA-256
    `91352fd2cd92ed8bc0158ae6f2d8700466e2e1332537212e4f0824b79de5b754`); the
    Proxy and Upstream field lists are unchanged.
  - Re-vendored `contracts/ferrum-contracts/` to `contracts-edge-1.1.0`. The
    plugin catalog, plugin-config sensitivity and `provisioned-by`
    vocabularies change only their Edge provenance metadata, the resource
    schema and its 13 fixtures are unchanged, and the contract test asserts the
    new tag, commit and Edge version.
  - Updated `release/README.md`, `README.md`, `CLAUDE.md`, `docs/` and
    `tests/lifecycle/README.md` for GitForgeOps `v1.1.0` / Edge `v1.1.0`,
    including Edge 1.1.0's operator changes: no database migration, ConfigSync
    build identity `1.1.0+configsync.r10` (CP and DP upgrade together),
    repeated query credentials refused, `ai_rate_limiter` answering an
    oversized request with `400`, a single `/` when joining `backend_path`, and
    the target's authority as `Host` on HTTP/3 bridges.

- `docs/ownership.md` "Sharing a namespace with other tools", the README
  ownership table note and the `exclusive` comment in
  `.gitforgeops/config.example.yaml` state that a namespace Ferrum Nexus (or
  another tool) provisions into must use `shared` ownership with `incremental`
  apply, explain why the prune guard does not catch it, that Edge itself
  cleans up rows such as unreferenced `proxy_group` configs and orphaned
  upstreams when an apply updates or deletes a proxy (so take a full namespace
  backup before switching to shared), that a Nexus API with `routes`
  enforcement keeps its spec-owned proxy but loses its authentication and
  access-control configs (so it serves without them until taken down), that a
  `full_replace` apply leaves a refused namespace untouched but keeps the
  namespaces it restored before it, when deleted Nexus client consumers lose
  their credentials (repair) and what a point-in-time Edge backup restore
  rolls back (the namespace its `X-Ferrum-Namespace` header selects, or every
  namespace for a database restore) and that the restore scope's writers stay
  paused until reconciled, how to check a switch to exclusive against a live
  plan with the apply's namespace scope, the ledger, declaration and plan
  checks (identifying Nexus rows with Nexus's inventory rules, ids and the
  consumer username match, not the label alone, and settling operator group
  memberships and upstreams on repository proxies in Git; after draining older
  applies) before any switch to shared merges, how to recover (blocking every
  route of the namespace first) without letting the post-merge apply delete
  what is being restored, and that a restore brings back rows retired since
  the snapshot (#808; Nexus side: ferrum-edge/ferrum-nexus#790).
- The foreign-deletion warning (terminal, JSON and review) and each attributed
  preview line withhold a label whose text next to its count or delimiters
  would match a registered secret, instead of the display sink withholding the
  whole warning or line (#808).
- The terminal copy of the PR review (`review` stdout and the job log) now
  leaves code span text as GitHub shows it instead of decoding Markdown
  escapes inside it, and code spans outside table cells (list items, the
  policy override instruction, traffic-check names) no longer carry the table
  pipe escape, which GitHub showed as a backslash (#808).
- PR review code spans in table cells no longer double a literal backslash:
  GFM removes only the backslash before an escaped `|`, so `north\south`
  showed as `north\\south` (#808).

- `docs/alloy-consumer.md` explains that when an Alloy manifest sets
  `gateway.otel_endpoint`, the tree's `otel_tracing` `endpoint` must be a
  broker placeholder, written as `${gh-env-secret:alloc=require}`, with the
  endpoint seeded in the credential bundle. Alloy releases that include
  [ferrum-alloy#373](https://github.com/ferrum-edge/ferrum-alloy/pull/373)
  write the placeholder and print the slot to seed. Earlier exports, including
  Alloy v1.0.0 and the pinned qualification producer, write a literal.
  `validate` does not apply the literal-secret gate, so an otherwise valid
  export passes it, while `plan` and `apply` refuse the literal by default.
  The guide gives the edit and the slot name
  ([ferrum-alloy#366](https://github.com/ferrum-edge/ferrum-alloy/issues/366)).

### Fixed

- `gitforgeops import --from-file` now rejects redacted `GET /config/export`
  envelopes (`"redaction"` field present) at ingress before credential capture
  or output staging, directing operators to an unredacted `GET /backup` snapshot
  or `--from-api`. As defense-in-depth, credential capture also refuses
  `hmac-sha256:<64 hex>` export fingerprint values even if `"redaction"` was
  stripped (#821).
- `gitforgeops import --from-file` now rejects degraded cached backup snapshots
  (`"source": "cached"`, case-insensitively) at ingress with `StaleGatewayView`,
  matching `--from-api` (#822).
- `.github/workflows/apply-on-merge.yml` now binds
  `FERRUM_GATEWAY_MODE: ${{ steps.deployment-mode.outputs.mode }}` in both
  `Validate` steps (`apply` and `promote` jobs), so file-mode environments
  validate with file-mode semantics instead of API-mode defaults (#823).
- `AdminClient::build_transport` now ensures a `\n` separator between decoded
  `FERRUM_GATEWAY_CLIENT_CERT` and `FERRUM_GATEWAY_CLIENT_KEY` PEM blocks when
  the certificate lacks a trailing newline, preventing rustls mTLS identity
  parse failures (#824).
- Updated `README.md`, `docs/ownership.md`, `CLAUDE.md`, and
  `.claude/rules/config-database.md` so `.state/<env>.json` accurately describes
  `basicauth_bindings` as non-secret domain-separated keyed `HMAC-SHA256`
  binding tags rather than claiming no credential-derived hashes exist (#826).

- A `shared`-mode `apply` no longer tells the operator to re-run with
  `--confirm-api-spec-deletion` for a spec-owned row the repository does not
  declare: that flag never prunes in `shared` mode, so the re-run printed the
  same hint again. The skip line now says shared ownership leaves the row alone
  and points to `/api-specs` or exclusive ownership; exclusive-mode runs keep
  the hint (#807).

- `docs/quickstart.md` step 8 now shows the convergence line a successful
  apply actually prints against the pinned Ferrum Edge release
  (`convergence status unavailable: GET /cluster is fleet-global, …`) and
  explains that the namespace-scoped apply token cannot read `GET /cluster`;
  `docs/apply.md` "Post-apply convergence" says what the line holds for each
  `GET /cluster` answer (control plane, data plane, database/file mode, the
  scoped `403`, other failures) instead of calling the fallback "unknown". A
  quickstart unit test pins step 8's sample line to the CLI's constant (#804).

- Credential-recipient SSH-key discovery (`GET /users/{login}/keys`, used by
  `apply` allocation, `rotate` and `export --encrypt-to`) now authenticates
  with the workflow `GITHUB_TOKEN` when one is set, instead of always using
  GitHub's anonymous quota of 60 requests per hour shared by every process
  behind the runner's egress IP. The provisioner token is still never sent
  there. Without a token, or when GitHub refuses it (401, or a 403 that is not
  a rate limit), discovery stays anonymous. An exhausted rate limit (429, or a
  403 with `x-ratelimit-remaining: 0`, `retry-after` or a rate-limit message)
  is reported as such, with when to retry. `rotate.yml` and
  `materialize-file.yml` now bind their read-only `GITHUB_TOKEN` to the step
  that delivers; `apply-on-merge.yml` already bound its job token, which can
  also write pull-request comments (#806).

- README "Adopting an existing gateway" now describes what adopting a gateway
  that GitForgeOps did not create actually shows: `plan` lists one `MODIFY`
  per row without a `provisioned-by` label, `diff` shows the label as its only
  change (`labels: null -> {"provisioned-by":"ferrum-edge-git-forge-ops"}`),
  the first apply reports those rows as `N updated`, and `Adopted M` counts
  only matching rows that already carry `provisioned-by` and were not yet in
  the ledger. The guide now previews with the `shared`/`incremental` settings
  and namespace scope the first apply uses, runs `plan` and an admin-backed
  `diff` with the credential bundle exported against a fresh live read,
  accepts a label `MODIFY` only when it adds `provisioned-by` and keeps every
  existing label, and confirms each imported row in the ledger instead of
  comparing a count with the import total. Step 4 now warns that seeding
  replaces whole bundle secrets and says to merge the imported slots into a
  current copy of an environment's existing bundle using only the 16 shard
  names the workflows load, and step 1 names the environment so its
  `namespace_filter` governs the import. The credential-broker Storage
  section notes that a local bundle file may hold higher shard numbers that
  CI never loads (#805).

- `import` no longer refuses every `request_transformer` and
  `response_transformer` plugin config, and `plan` and `apply` no longer block
  them as literal secrets (#801). A rule's `key` (and a rename's `new_key`),
  and a `mesh_route_dispatch` request or response transform's `key`, name the header,
  query parameter or body field the rule acts on, but the builtin key-name
  heuristic flagged them because the field is called `key`. Those name fields
  are now exempt from that heuristic only where the rule passes local shape
  checks modeled on the gateway's: only the rule fields that plugin accepts, a
  `target` and `operation` it accepts, the fields that operation requires and
  none it forbids (an `add` or `update` has a `value`, a `rename` a `new_key`
  and no `value`), and a valid header name, a query name without CR or LF, or
  a body field path with no empty segment; a rename needs both of its names
  valid. A mesh route transform may omit `target`, which defaults to
  `header`. A query name or body path that may hold URL userinfo (an `@`
  anywhere after a `:` or a `//`, tabs and newlines ignored, which every URL
  with userinfo has however it is quoted, padded or split; coarse by design,
  so `https://example/profile/@id` matches too) or a recognizable credential shape (a JWT or other compact
  JWS/JWE, found by the `alg` its protected header names, an RFC 7797
  unencoded payload included; a GitHub token; a
  word after a `Bearer` that starts a word; an HTTP `Basic` credential)
  anywhere in it, including split by body path `\.` escapes, a rule that fails
  these local shape checks, an invalid header name or a malformed body path
  still needs the allowance and is still a literal-secret finding. Literal
  names spelled like the gateway's redaction (`[REDACTED]`, an `hmac-sha256:`
  fingerprint) are ordinary names, but in a redacted `GET /config/export`
  document (one with a `redaction` section), which fingerprints every rule
  `key` (except a stored literal `[REDACTED]`) and a rename's `new_key` that
  holds URL userinfo or a PEM private key and records no
  per-field redaction, a fingerprint-shaped `key` or `new_key` is refused
  before anything is written, with or without the allowance: it cannot be told
  from a fingerprint that replaced the name, so import from an unredacted
  `GET /backup`. The gateway's own
  rules, such as refusing a gateway-owned header destination, are not repeated
  here; `validate` applies them when it loads the config. A credential with no
  recognizable shape pasted into a name field cannot be told from a name.
  Value handling is unchanged; only ordinary rule names stop requiring
  `--allow-plaintext-plugin-config` (another field of the same plugin still
  can). Viewer drift checks still treat each `key` as the fingerprinted site
  Edge's `/config/export` makes it.

- The shipped `resources/ferrum/mesh/_example.yaml` is accepted by the pinned
  Ferrum Edge validator once renamed and uncommented: its
  `peer_authentications` entry now sets the `scope` Edge 1.0 requires
  (`kind: namespace`), so `validate`, `plan` and file-mode `apply` no longer
  fail with ``missing field `scope` `` (#802). Every shipped `_example.yaml`
  header now says to rename the file *and* uncomment everything from `kind:`
  down; renaming alone left a file of comments that failed to load. New tests
  load all five examples renamed and uncommented, and (with
  `GITFORGEOPS_TEST_EDGE_BINARY`) run `validate` on them against the real
  Ferrum Edge binary.

- A Proxy with a `retry` block now validates, plans, applies and exports
  against the pinned Ferrum Edge v1.0.1 (#800). The gateway's YAML loader
  reads `retry.backoff` only in YAML tag form (`!fixed {delay_ms: …}`,
  `!exponential {base_ms: …, max_ms: …}`) and refused the one-key map
  gitforgeops wrote, so `validate`, `plan` and file-mode `apply` failed and
  `export` wrote a document `ferrum-edge validate` rejected, even for a
  `retry` block that omitted `backoff`. The YAML gitforgeops hands the
  gateway (the validator's spec, `export` and the file-mode document) now
  writes the tag form; JSON (Admin API bodies, diffs) keeps the map. A
  `kind: Proxy` resource or overlay file (at `spec.retry.backoff`) and
  `import --from-file` (at `proxies[N].retry.backoff`) also accept the tag
  form, so Edge-documented YAML and gitforgeops' own export import cleanly;
  the imported tree keeps the map form. Everywhere else the tags are still
  refused, and an alias (of a tagged backoff, or of a `retry` policy or proxy
  holding one) is accepted only where each copied tag lands at another
  proxy's `retry.backoff`. A new real-validator test (`GITFORGEOPS_TEST_EDGE_BINARY`) covers
  `validate`, `plan`, file-mode `apply`, `ferrum-edge validate` on the
  published document and the import round trip.

- A `full_replace` apply now reports the changes its restore made (#803). It
  printed every desired row as created and nothing as updated or deleted, so
  a run that pruned an unmanaged row said `0 deleted`, and an in-sync re-run
  said `4 created` again. The created, updated and deleted counts now come
  from the exclusive-scope diff between the run's desired configuration
  (after credential allocation) and the snapshot the restore is fenced to,
  the comparison `plan` previews, so an in-sync re-run reports
  `0 created, 0 updated, 0 deleted`. `plan` can show less where it cannot
  resolve a brokered credential. With `apply --confirm-api-spec-deletion`,
  the spec-owned rows the restore prunes also count as deleted (`plan` lists
  them as spec-owned). A difference the gateway normalizes away on write
  still counts as updated, as `plan` still shows it. The restore itself is
  unchanged.

## [1.0.1] - 2026-12-05

### Changed

- Automated the `gitforgeops` release cycle end-to-end while keeping every
  automated supply-chain, CI, real-gateway lifecycle, and SLSA build-provenance
  guarantee intact:
  - Split declared lifecycle scenarios in `.github/scripts/lifecycle_result.py`
    into `AUTOMATED_SCENARIO_IDS` (the 9 loopback real-gateway scenarios that
    must always be `passed`) and `OPTIONAL_GITHUB_SCENARIO_IDS` (the 5 manual
    GitHub-control-plane scenarios that default `verify` accepts as `skipped`
    or `passed`, while still failing closed on `failed`, `not_run`, absent,
    unsealed, stale, wrong-revision, or wrong-gateway records). Preserved
    optional `workflow_dispatch` attestation (`attest`) and added
    `--require-all-scenarios` for strict 14/14 verification.
  - Added an automated `create-release` job to `.github/workflows/release.yml`
    (after `authorize-release` and `docker`) that publishes or updates the
    GitHub Release with `release/notes-<tag>.md`, exact source SHA, multi-arch
    GHCR and Docker Hub OCI image digests, certifying lifecycle run URL, and
    `gh attestation verify` commands.
  - Removed the mandatory post-release `release/records/<tag>.json` ceremony
    from `check_release_baseline.py` and the release docs so pushing a `vX.Y.Z`
    tag after merging the release PR is the complete release process (existing
    optional record validation and immutability rules remain intact).
  - Bumped `gitforgeops` to `1.0.1` (`v1.0.1`) in `Cargo.toml`, `Cargo.lock`,
    `release/baseline.json`, `release/notes-v1.0.1.md`, and docs, pinned to
    published Ferrum Edge `v1.0.1` (`a2974b9f1594de32fec3722612f899946486a8ab`)
    and signed `contracts-edge-1.0.1`
    (`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`), superseding source-only tag
    `v1.0.0`.

## [1.0.0] - 2026-12-04

### Changed

- Prepared the `v1.0.0` release baseline paired with published Ferrum Edge
  `v1.0.1` (`a2974b9f1594de32fec3722612f899946486a8ab`) and signed
  `contracts-edge-1.0.1` (`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`):
  - Bumped `gitforgeops` package version to `1.0.0` in `Cargo.toml` and
    `Cargo.lock`.
  - Updated `release/baseline.json`, `Dockerfile`,
    `.github/ferrum-edge-checksums.txt`, and
    `tests/fixtures/edge-openapi/resource-fields.json` to published Ferrum Edge
    `v1.0.1` (Linux x86_64 validator SHA-256
    `42864952129a03bb56ad6310cac76f7bc4e7e9ededf16dae439c8ea86c318cd6`,
    multi-platform image digest
    `sha256:c86003cf66cf4906e9c9753f6570525c9b5a477b32eeebdf313a1821e9bce631`,
    `openapi.yaml` SHA-256
    `f8f157402d2a01d3085e05e3d0be964ad66c4771616613b1c9804b6eeb8a5adf`).
  - Re-vendored `contracts/ferrum-contracts/` to signed `contracts-edge-1.0.1`,
    added `vocabularies/plugin-config-sensitivity.json`, and added a
    bidirectional parity test in `tests/unit/contracts_tests.rs` comparing
    every built-in plugin's sensitivity rules and `KAFKA_SAFE_PROPERTIES`
    against `src/secrets/plugin_config.rs`.
  - Added `release/notes-v1.0.0.md`, removed pre-release
    `release/notes-v0.1.0.md`, and updated `release/README.md`, `README.md`,
    `CLAUDE.md`, `docs/`, and `tests/lifecycle/README.md` for `v1.0.0` / Edge
    `v1.0.1`.
- Removed pre-1.0 backwards-compatibility shims and historical data ahead of
  1.0.0 (initially keeping the prior `v0.9.21` / `contracts-edge-0.9.21` pins
  before the `v1.0.1` / `contracts-edge-1.0.1` pin move above):
  - Dropped the legacy `Proxy` `backend_protocol` field alias, overlay alias
    canonicalization, and legacy `BackendScheme` wire value folding
    (`ws`/`wss`/`grpc`/`grpcs`/`h3`/`tcp_tls`).
  - Removed the pre-`v0.9.21` client-side `/backup` re-read workaround before
    PluginConfig deletes and retargets (#603); PluginConfig writes rely on the
    gateway's atomic `expected_proxy_ids` precondition (`412` ->
    `UnplannedPluginReference`).
  - Removed `apply --allow-nontransactional-plugin-attach` /
    `GITFORGEOPS_ALLOW_NONTRANSACTIONAL_PLUGIN_ATTACH` and the cyclic batch
    `501`/`413` nontransactional fallback (create cycles always require
    transactional `POST /batch`).
  - Removed `LEGACY_SMOKE_CONFIG_VERSION = 1` support from
    `.gitforgeops/smoke.yaml`; `version: 2` is required.
  - Removed pre-1.0 legacy dotted and explicit-`[0]` read-only Consumer
    credential slot fallbacks from `src/secrets/resolver.rs` (retaining
    fail-closed URL userinfo checks in `src/secrets/url_userinfo.rs`).
  - Pruned historical pre-`v0.9.21` and `latest` entries from
    `.github/ferrum-edge-checksums.txt`, retaining the prior `v0.9.21`
    validator digest (alongside the `v1.0.1` digest appended above).
- The `Dockerfile` no longer installs its checksum-pinned `zlib1g`
  `1:1.3.dfsg+really1.3.1-1+deb13u1` (CVE-2026-76844, CVE-2026-85091) and
  `libc6`/`libc-bin` `2.41-12+deb13u5` updates. The pinned
  `debian:trixie-slim` digest already ships those exact versions on amd64 and
  arm64, so the pins only reinstalled them. The `libzstd1` and shadow
  (`login.defs`, `passwd`) pins stay: the base still carries the unfixed
  versions. The base-image pin tests follow the shorter package list.
- `check_supply_chain.py` no longer accepts `taiki-e/install-action` v2.90.3
  (`cfdb7ed`) for the cargo-audit install; every workflow uses v2.90.11, and
  v2.90.6 stays accepted until a follow-up retires it. The policy tests now
  reject v2.90.3, and `docs/dependency-security.md` links the cargo-audit
  manifest and installer at the v2.90.11 commit (same 0.22.1 archive digest).
- Removed the Agent Setup CI and Agent Setup Policy checks (step 3 of 3). No
  other Ferrum repository has an agent-setup validator. Deleted
  `agent-setup-ci.yml`, `agent-setup-policy.yml`, `check_agent_setup.py` and
  `test_agent_setup.py`; its behavioral launcher tests (linked-worktree
  enforcement, the dispatch lock, signal forwarding, provider scrubbing and the
  opencode `--pure` probe) move to `tests/test_agent_launchers.py`.
  `check_supply_chain.py` drops the agent-setup trigger pin, unsafe-checkout
  allowance, known-workflow and `pull_request_target` entries; CODEOWNERS,
  `.gitignore`, the template updater, the agent briefs, README, CLAUDE.md and
  the docs drop their references. `.agents/` and `.claude/` keep their
  CODEOWNERS routing.
- Retiring the Agent Setup CI / Agent Setup Policy checks, step 2 of 3:
  `Agent Setup Policy / validate-trusted-policy` is no longer a launch-required
  context. It is dropped from `audit_settings.REQUIRED_STATUS_CHECKS` (and so
  from the ruleset `bootstrap_repo_settings.py` writes),
  `SOURCE_BOUND_STATUS_CHECKS`, `REQUIRED_RULESET_WORKFLOWS`, the release
  gate's `REQUIRED_CHECKS`, `settings-audit.yml` and `check_supply_chain.py`,
  whose transitional release-gate allowance is removed again.
- Retiring the Agent Setup CI / Agent Setup Policy checks, step 1 of 3:
  `check_supply_chain.py` accepts the release gate's required-check list with
  or without `Agent Setup Policy / validate-trusted-policy`, so the next step
  can drop it under the trusted default-branch checker.
- `check_agent_setup.py` treats the `opus-agents` Claude mirror as optional
  instead of rejecting it, and reports a Claude mirror as unexpected only when
  no canonical `.agents/skills/` skill backs it. This lets a follow-up add the
  `.claude/skills/opus-agents` entrypoint under the trusted default-branch
  validator.
- Version-aware handling for `Proxy.pool_max_requests_per_connection` across
  Ferrum Edge v0.9.20 and v0.9.21 pairings (#739). Ferrum Edge v0.9.21 removed
  the no-op field while keeping `Proxy` `deny_unknown_fields`
  (`ferrum-edge#7218`). Environments may now declare `edge_version` in
  `.gitforgeops/config.yaml` (or fall back to `FERRUM_EDGE_VERSION`, optional
  `v` prefix); the repository's default baseline stays `v0.9.20` (#266). When
  paired with `< v0.9.21` (default), GitForgeOps accepts, emits and diffs
  `pool_max_requests_per_connection` verbatim (preserving v0.9.20's semantics
  where a save omitting the field clears it) and surfaces an actionable
  `gitforgeops error [validator-pool-max-requests-per-connection]` diagnostic
  before apply if an incompatible v0.9.21+ validator rejects it. When paired
  with `>= v0.9.21`, proxy files carrying the field still load cleanly and the
  removed field is omitted from desired state across validate, export, diff,
  plan, review and apply with a stderr notice. Paired fixtures with and without
  the field are added under `tests/fixtures/pool-max-requests/`. The reviewed
  Ferrum Edge v0.9.21 validator digest is appended to
  `.github/ferrum-edge-checksums.txt` (retaining v0.9.20 and all prior lines)
  and `tests/fixtures/edge-openapi/resource-fields.json` is refreshed to
  v0.9.21 while keeping `Proxy.pool_max_requests_per_connection` mirrored for
  the default v0.9.20 pairing.
- Fork pull requests get `trusted-supply-chain-policy` and
  `validate-trusted-policy` verdicts again. `actions/checkout` v7.0.1 refuses a
  fork pull request's head in a `pull_request_target` run unless the step sets
  `allow-unsafe-pr-checkout: true`, so both required checks failed at checkout
  for every fork pull request. `supply-chain-policy.yml` and
  `agent-setup-policy.yml` now set it on their candidate data checkouts, which
  only feed the protected-branch validators run under `python3 -I`.
- `check_supply_chain.py` admits `allow-unsafe-pr-checkout: true` only on those
  two candidate data checkouts, with exactly the reviewed `repository`, `ref`,
  `path` and `persist-credentials: false`, and refuses it on any other step of
  any workflow or local action. The pinned `supply-chain-policy.yml` shape
  requires it, so the opt-in cannot be dropped from that workflow by a pull
  request.
- **BREAKING:** the PolyForm Noncommercial 1.0.0 license file is now
  `LICENSE`, byte-identical to the other Ferrum Edge repositories' text,
  replacing `LICENSE.md` (#705). The template updater manages `LICENSE` and
  keeps `LICENSE.md` as a retired managed path, so an update removes an
  unchanged `LICENSE.md` and reports an edited one as a conflict. A copy whose
  updater predates this change gets `LICENSE.md` removed without `LICENSE`
  being added, and must copy `LICENSE` and `LICENSE-COMMERCIAL.md` from
  upstream by hand (`docs/template-updates.md`).
- The `security-supply-chain-policy` job is retired (#701). `security.yml`'s
  new `security-workflow-scripts` job runs the workflow-script unit tests and
  the tree's own `check_supply_chain.py`; it is not a required context, and
  the candidate-run policy runner is gone. The release gate requires exactly
  the six launch contexts, `trusted-supply-chain-policy` and
  `validate-trusted-policy` included, instead of tolerating those two while
  absent. Remove `security-supply-chain-policy` from the `main` ruleset's
  required checks (by hand or by re-running the bootstrap) once this is on
  `main`: nothing reports it any more.
- `review --fail-on-blockers` no longer fails on missing `alloc=require` slots
  when no credential bundle is loaded (#688). The review verdict already
  reports them as undecidable ("bundle unavailable"); `plan` and `apply` still
  refuse them.
- The public API no longer carries functions only tests called (#692).
  Removed: the `build_review_comment*` shapes other than
  `build_review_comment_with_preview`, `review::validate_for_review`,
  `report_secrets`, `report_secrets_with_mode`, `report_secrets_with_options`,
  `resolve_secrets`, `resolve_secrets_with_mode`, `ConsumerLedger::new`,
  `AdminClient::get_backup`, `NamespaceScope::from_loaded`,
  `SecretScrubber::is_unsafe_to_scrub`, `verify::probe_credential_slots`,
  `verify::authorize_probe_credentials`, `ConfigExport::live_view`,
  `jwt::mint_jwt`, `map_api_error_with_location`, `resource_id_is_path_safe`,
  `BatchCreated::total`, `BackupExtras::is_empty` and
  `config::split_config_by_namespace`.
- Code scanning (CodeQL and the image scan) runs on pull requests only when
  they touch the paths its push trigger watches (#699). Apply's `list-envs`
  job skips the Rust toolchain and build when the repository has no
  `.gitforgeops/config.yaml`, and the promotion summary runs only when a
  matrix is non-empty.
- Rust CI routing now includes `.github/workflows/rotate.yml`, and the Alloy
  consumer qualification also runs for changes to `src/yaml.rs`,
  `src/plugin_catalog.rs` and `src/json_output.rs` (#698).
- `release.yml` publishes images only on `v*` tags (#700). Pushes to `main` no
  longer publish `:latest`/`:main-<sha>`, and failed on every merge because
  only an operator-attested lifecycle run can certify a revision. `:latest`
  now moves with release tags. `check_supply_chain.py` and
  `check_release_baseline.py` refuse a branch trigger on `release.yml`.
- Template updates now adopt `.agents/`, `.claude/` and `.gitignore` together
  with the agent-setup validator that judges them (#702). Local edits there
  show up as ordinary conflicts.
- The settings audit and bootstrap no longer require the retired
  `security-supply-chain-policy` context, and a ruleset without
  `trusted-supply-chain-policy` or `validate-trusted-policy` now fails the
  audit instead of warning (#701).
- The default `require_auth_plugin.auth_plugin_names` allowlist is now exactly
  the ten built-in authenticators (#691). It no longer appends fourteen
  non-plugin spellings (`jwt`, `oidc`, `keyauth`, …), so a custom plugin with
  one of those names no longer counts as an authenticator for the policy rule,
  the security audit or breaking-change detection unless the operator lists
  it. `is_default_auth_plugin_name`, which only tests called, is removed.
- The state loader reads only version-3 ledgers (#690). The in-memory upgrade
  of version-2 ledgers was a compatibility layer the buildout policy rules
  out; a version-2 `.state/<env>.json` is now refused. `save()` still writes
  only the constant `managed:v1` marker per resource key.
- The GitHub acceptance runbook now provisions and exercises viewer-capped
  drift monitoring (#440) in its disposable repository. The upstream template
  has no gateway environment, so that is the only place the step can run end
  to end. The release record and v0.1.0 notes no longer list #440 provisioning
  as a separate upstream step.
- Move #266's pending first-release pairing to published Ferrum Edge v0.9.20
  (`e4a606a00352674daaef08636e3e359e6c48ba18`), which became GitHub's latest
  release and stopped every validating workflow at the checksum allowlist. The
  verified x86_64 validator joins the allowlist (older lines stay), and the
  release record, baseline check, Dockerfile gateway image index, quickstart,
  example config and candidate documentation now name it together. Vendored
  Contracts move to `contracts-edge-0.9.20`; only vocabulary provenance and the
  catalog note change, so the local catalog does not move. v0.9.20 closes
  nested plugin-config and mesh Telemetry objects and adds
  `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`; neither changes a resource or
  admin surface GitForgeOps uses. The client-side reference re-read (#603)
  stays until the exact v0.9.20 build is qualified. Supported status,
  publication fields and all exact-revision lifecycle acceptance remain
  pending.
- Move #266's pending first-release pairing to published Ferrum Edge v0.9.19
  (`510ce7121c3d9754110d330a30a3bd9b7a7b278e`; v0.9.18 was tagged but never
  published), refreshing the stale-validator canary (#626) in the same change.
  The verified x86_64 validator joins the allowlist, and the release record,
  baseline check, Dockerfile gateway image index, quickstart and candidate
  documentation now name it together. Vendored Contracts move to
  `contracts-edge-0.9.19`, whose plugin catalog moves `ai_token_metrics` to
  priority 4070; the local catalog follows. v0.9.19 includes ferrum-edge#6744
  and requires `expected_proxy_ids` on PluginConfig updates and deletes,
  which apply already sends; the client-side reference re-read (#603) stays
  until this exact build is qualified. Generation refuses `len=` below 24 for
  `ai_transcript_audit` `redaction.hash_secret`, whose v0.9.19 minimum is 32
  characters, before any value is allocated. The consumer example notes
  v0.9.19's 16-character `keyauth` minimum and per-namespace `jwt`
  uniqueness. Supported status, publication fields and all exact-revision
  lifecycle acceptance remain pending.
- Plugin-config classification follows Ferrum Edge v0.9.19's
  `plugin_config_projection`, which `/config/export` fingerprints: `waf`
  `global_exemptions.header_present` values are secrets, `ldap_auth`
  `failover_ldap_urls` are endpoints (validator stand-ins keep the scheme the
  config already commits to), and `request_transformer` rule values,
  `mesh_route_dispatch` request-transform values, `ws_logging` custom headers
  and `fault_injection` / `response_mock` match conditions are operator
  values. An operator value of at least 8 bytes is brokered on import,
  masked, scrubbed and blocks apply as a literal plugin-config secret; a
  shorter one is an ordinary literal and never refuses a run. Literal values
  on these paths, including non-string `request_transformer` body values, no
  longer read as permanent viewer-`diff` drift. Generation refuses `len=` below 24 for
  `load_testing` `key`, `ai_semantic_cache` `redis_integrity_key` and
  `oidc_relying_party` `session.encryption_secret[_previous]`, whose v0.9.19
  minimum is 32 characters or bytes (the same for generated ASCII values).
- `age` is pinned to 0.11.5 (from 0.12.1), and `ssh-key` is reduced to its
  `alloc` and `ed25519` features. `age` 0.12's unused P-256 recipients brought
  in `p256` 0.13 → `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387, no patched
  0.5.x), and `ssh-key`'s default features kept optional P-256/P-384/P-521
  edges in `Cargo.lock`. `crypto-bigint` is now absent from the lockfile, so
  no audit exception is needed. Dependabot ignores `age` >= 0.12, and the
  RSA exception's reachability verifier now expects `gitforgeops -> age 0.11.x
  -> rsa 0.9.x`.

- PluginConfig updates and deletes now send the gateway's
  `expected_proxy_ids` association precondition (#569): the proxies the
  plan accounts for referencing the plugin. Ferrum Edge checks the set
  atomically with the write and refuses with `412` when an unplanned proxy
  references the config, which apply still surfaces as
  `UnplannedPluginReference`. Older gateways ignore the parameter.

- The Luna and Sol agent launchers select fast mode the way Ferrum Edge's do
  (#706): `--fast` sends `service_tier="fast"` with `features.fast_mode=true`
  (Luna previously sent the `priority` tier), standard mode sends no
  `features.fast_mode` override, and the Luna launcher accepts `--no-fast`.
- **BREAKING:** `websocket_permessage_deflate` is repository-owned like every
  modeled Proxy field. A live proxy whose value differs from the declaration
  (an undeclared field means `strip`) is reported as drift, and `apply` writes
  the declared value instead of refusing the namespace. Declare the field, or
  re-import, before applying to a gateway that uses `passthrough` or
  `terminate`. (#714)
- The contract conformance test loads every pinned `gitforgeops-resource`
  fixture with the strict production loader, refuses envelope keys outside the
  contract, and fails a re-pin to a contracts release whose envelope is still
  open (ferrum-contracts#73). (#716)
- **BREAKING:** a literal `openapi_validator` `bypass.header_present.*` or
  `ai_semantic_firewall` `privacy.snippet_hash_salt` value in repository YAML
  now blocks `apply`, and `import` of a gateway holding one needs a credential
  import bundle (GHSA-5p93-qfr5-m7m9).
- **BREAKING:** the plugin-config values Ferrum Edge after v0.9.20 redacts as
  credentials or operator-chosen tokens are brokered or classified, not only
  predicted as `/config/export` fingerprint sites. `ai_tool_governor`
  `approval.headers.*`, `mcp_gateway` `servers.*.headers.*`,
  `request_termination` `trigger.header_value`, `transaction_debugger`
  `capture_request_header_value`, `waf` `custom_rules` / `rule_overrides`
  `conditions.headers.*` and `mesh_route_dispatch` match operands (`headers`,
  `without_headers`, `query_params`) are operator values: one of at least 8
  bytes is brokered on import, masked in `diff`/`review` and blocks `apply` as
  a literal; a shorter one stays an ordinary setting. Move such literals into
  `${gh-env-secret:...}` placeholders before applying. `opa` `opa_host` (an
  endpoint Edge projects structurally) stays an export-only site, and the
  `mesh_authz` policy operands Edge redacts stay export-only too (brokering
  them is deferred: most `when` values are principals, IPs and claims). A
  short header value in the two header maps (`x-api-version: "2"`) is an
  ordinary setting, so a live `/backup` holding one never refuses `diff`,
  `plan`, `review` or `apply`. Ferrum Edge v0.9.20 does not redact these
  fields; a v0.9.20 export still compares them as written.
- Every arbitrary header map is now an operator value, not a secret:
  `otel_tracing` `headers.*`, `opa` `headers.*`, `ai_transcript_audit`
  `sink.custom_headers.*` / `headers.*` / `custom_headers.*`, `http_logging`
  and `loki_logging` `custom_headers.*` and `proxy_alerts`
  `channels.*.headers.*`, like `ws_logging` `custom_headers`. A value of at
  least 8 bytes is still brokered, masked, scrubbed and blocks `apply` as a
  literal; a shorter one (Grafana's `X-Scope-OrgID: "12345"`) is an ordinary
  setting, so a live `/backup` holding one no longer refuses every `diff`,
  `plan`, `review` and `apply`. Fields that only ever hold a credential
  (`otel_tracing` `authorization`, `loki_logging` `authorization_header`)
  stay secrets. A short operator value whose header, parameter or field name
  looks like a credential (`authorization`, `*token`, `*key`), whether the
  name is its map key or a sibling field (`request_transformer` and
  `mesh_route_dispatch` request-transform `key`, `request_termination`
  `header`, `transaction_debugger` `capture_request_header`), is still
  written and applied literally, but `import` now names it in a warning
  notice and the security audit (`plan`, `review`, `apply`) reports a
  non-blocking warning, never the value. `validate` runs only the
  gateway validator and does not report it.
- `api_chargeback_sink` `clickhouse.insert_query_params.*` is no longer a
  brokered secret map: it is an export-only site, so every value stays a
  literal setting and a `/config/export` fingerprint there is counted as
  uncompared, never drift. Ferrum Edge v0.9.20 and later redact these values
  but refuse credential-named keys (`password`, `user`, `access_token`,
  `session_id`, anything containing `token`, `secret`, `credential`,
  `passwd` or `api_key`) and the reserved `database` / `query`, so an
  accepted key is a ClickHouse setting (`async_insert`,
  `date_time_input_format: best_effort`), which `import` no longer moves into
  the broker. A credential-named key that reaches the repository anyway (by
  the key-name heuristics or a name Edge refuses) still needs an import
  plaintext allowance and is refused by the literal-secret gate.
- `/config/export` fingerprint docs and `diff` notes no longer say the key is
  the gateway's admin secret: Ferrum Edge after v0.9.20 keys fingerprints from
  `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` (random per process when
  unset; v0.9.20 still uses `FERRUM_ADMIN_JWT_SECRET`). The drift and viewer
  docs tell operators to set it on every gateway replica for baselines that
  survive restarts, and a changed `fingerprint_key_id` stays unverified, never
  drift, with a note naming the setting.
- **BREAKING:** `api_chargeback_sink` `clickhouse.insert_query_params` keys
  are now judged by the key-name heuristics plus every name Ferrum Edge
  refuses there (`user`, `password`, `access_token`, `session_id`, anything
  containing `token`, `secret`, `credential`, `passwd` or `api_key`), and by
  `pwd`, `pass`, `auth`, `sig` and `signature` (#735). File import never runs
  Edge's validation, so a repository can still hold such a key. A value under
  one now needs `--allow-plaintext-plugin-config api_chargeback_sink` on
  import, and `apply` refuses it as a literal secret, long or short. Ordinary
  ClickHouse settings beside it stay literal and ungated.
- **BREAKING:** resource `created_at` / `updated_at` values must be RFC 3339
  (`T`, `t` or a space between date and time, and `Z`, `z` or a `±HH:MM`
  offset) and fall within UTC years 0000 to 9999 (#736). chrono's lenient
  extras now fail at load: no colon in the offset, a `UTC` suffix, unpadded
  fields, spaces inside the stamp, and signed years. So does an offset that
  moves the instant into UTC year -1 or 10000, which chrono wrote back with a
  signed year. Values exported by Ferrum Edge or written by `gitforgeops
  import` are unaffected.

### Added

- The `astra-agents` skill (canonical and Claude entrypoints, briefs, Codex
  `openai.yaml`, `scripts/dispatch-agent.sh` pinned to `gpt-6.2-astra` with
  `medium`/`high`/`xhigh` effort and opt-in fast mode, and a fake-Codex
  `test_dispatch.py`), derived from this repository's hardened `sol-agents`
  launcher. Every dispatch-prohibition list in the agent skills and briefs now
  names `astra-agents`.
- A `.claude/skills/opus-agents` Claude entrypoint, so Claude orchestrators can
  dispatch standalone Claude Code Opus 5.5 1M workers through the shared
  launcher. `check_agent_setup.py` now requires a Claude mirror for every
  canonical skill (`CLAUDE_MIRROR_EXCEPTIONS` is empty), with updated tests.
- The `antigravity-neon-agents` skill (canonical and Claude entrypoints,
  briefs, agent metadata and launcher) dispatches Gemini 4 Neon
  (`gemini-4-neon`) workers through the standalone Google Antigravity `agy`
  CLI. `--effort` takes `low`, `medium`, `high` or `xhigh` (default `high`)
  and refuses `max`, `ultra`, `--fast` and `--model`. Like the other
  launchers it requires a linked worktree, holds the worktree dispatch lock,
  forwards cancellation to the worker, passes the prompt as `--print` and
  disables slash-command and skill expansion. `check_agent_setup.py` refuses
  an `agy` launcher without `--disable-slash-commands` or `--print="$prompt"`,
  or one that enables `--sandbox`.
- A weekly **Edge main early warning** in `validator-pin-canary.yml`
  (job `edge-main-drift`, never a required check) runs the validator and the
  lifecycle suite with the gateway Ferrum Edge `main` would ship next
  (ferrum-edge/ferrum-contracts#76). It resolves Edge's `latest` image, which
  Edge's Main Latest Image workflow moves only to a `main` commit whose CI
  passed, verifies the digest's keyless Cosign signature against that
  workflow, reads the Edge commit from the signed image's revision label, and
  copies `/app/ferrum-edge` out of that digest. With that binary it runs the
  resource-label probe, `gitforgeops validate` for every environment and
  `tests/lifecycle/run.sh` (apply, diff and traffic against a loopback
  gateway). A failure, or a check that could not run (an unresolvable or
  unsigned image, a failed install), opens or updates the one issue labelled
  `edge-main-drift` whose body carries the workflow's marker, and only a
  clean run closes it; the issue also names ferrum-contracts'
  `main_branch_delta` commit and whether it covers the checked commit. The
  job holds `contents: read` and never touches the digest allowlist or the
  release evidence; only the `edge-main-drift-issue` job, which checks out
  and runs nothing, holds `issues: write`, with the repository's own
  `GITHUB_TOKEN`, and only for default-branch runs. The workflow gains a second
  `cron` entry (`17 6 * * 1`) and a `check` dispatch input
  (`validator-pin` or `edge-main`); the existing canary job runs on the daily
  entry or `check: validator-pin`, as before. It lives in this reviewed
  workflow because the protected checker admits no new workflow file
  (`KNOWN_WORKFLOWS`) in the pull request that adds it.
  `.github/scripts/tests/test_edge_main_drift.py` pins the job's read-only
  shape, its triggers and the issue job's guards.
- `LICENSE-COMMERCIAL.md` gives this repository the commercial license the
  other Ferrum Edge repositories ship (#705): ferrum-edge's text with the
  product name "Ferrum Edge GitForgeOps". The README license section links it,
  and template updates adopt it.
- `.github/scripts/release_gate.py`, the release gate as a Python helper
  (#473). `release.yml`'s `authorize-release` job now checks out the release
  commit first and runs `python3 -I .github/scripts/release_gate.py` in place
  of about 340 lines of inline bash and jq. It keeps the inline gate's
  verdicts: one shared 900-second sampling budget checked before every call
  and again after the final identity read, a bounded retry of a missing merge
  association, identity reads bracketing each sample, inconsistent check-run
  page totals treated as a pagination race that polls again, one bounded retry
  of a check-run read that fails with HTTP 5xx, and malformed evidence refused
  without waiting. It is stricter in a few edge cases its docstring lists: a
  SHA with a trailing newline, a non-string check-run conclusion, and `NaN` or
  `Infinity` in a response are refused, and a budget that runs out during a
  call reports only the timeout. Every release-gate scenario runs against the
  helper with a stub `gh`.
- Credential-complete consumer verification and coherent conditional namespace
  snapshots for API mutations (#462). Sensitive response parsers validate identities,
  duplicate records, row-map coverage, strong opaque tokens, source/cache state and
  count seals without exposing credentials, tokens or response bodies. Doctor uses
  GET-only capability probes and reports unavailable evidence as unknown.
- Lifecycle coverage for hidden consumer edits and namespace restore conditions,
  including ABA, empty replacement and confirmed spec deletion. Qualification
  on the published Edge v0.9.17 release, content-pinned (SHA-256), remains
  required; an older fixture or passing parser tests do not establish first-release
  acceptance.
- A hosted consumer qualification check for Alloy's generated GitForgeOps
  resource trees ([Alloy #27](https://github.com/ferrum-edge/ferrum-alloy/issues/27)).
  The non-required `alloy-consumer.yml` workflow (consumer-surface pull
  requests, weekly and on demand) builds the immutable producer, generates
  both original manifest fixtures, and tests strict loading, assembly and real
  Edge validation through the shared runner and CLI. The producer is pinned by
  full commit SHA; mutated generated files cover transport and cross-namespace
  graph refusals, while generic loader refusals, nullable controls and the
  CLI's `api_spec_id` refusal run in the offline unit suite. The required validator-pairing job stays a fast install and
  probe with a 10-minute limit. Validator pins, protected install/probe
  bindings, credential protections and release qualification gates are
  unchanged.
- Support the per-proxy `allow_path_parameters` option for HTTP-family routes
  and preserve the mesh service opt-in through mesh configuration output.
- Scheduled drift monitoring binds only `FERRUM_ADMIN_JWT_VIEWER_SECRET`,
  with the issuer, audience and TTL settings. The protected policy requires
  those exact step-local bindings and refuses the admin key in the drift
  workflow and the viewer key in every other workflow or composite action.
  The settings audit requires the viewer secret name and forbids the admin
  secret name in `<env>-monitor`, even when both exist; it never reads secret
  values. Bootstrap guidance lists the viewer key for each bound API
  environment (the monitor environment for unattended checks, otherwise the
  deployment environment), while retaining deployment admin credentials.
  Operators must provision the distinct gateway viewer key before switching
  the workflow and remove the admin key from monitor environments. Namespace
  restrictions and approval gates remain in place. The bundled drift command
  never certifies unverified secrets as in sync; it adds no
  fingerprint-baseline storage (#440).
- `diff` reads Ferrum Edge's `GET /config/export` with a viewer-capped
  credential when `FERRUM_ADMIN_JWT_VIEWER_SECRET` is set, and never uses the
  admin secret on that path; without it, `diff` keeps reading `GET /backup`
  with the admin credential. Secrets arrive as gateway-keyed fingerprints a
  viewer cannot reproduce. Declared secret-bearing fields (and every declared
  consumer's hidden-credentials fingerprint) are reported as unverified, never
  as in sync: JSON `in_sync` is `false`, and `--exit-on-drift` exits 6 instead
  of 0 unless `--accept-unverified-secrets` is passed (drift found on a fresh
  read still exits 2; a cached read always exits 1). Fingerprinted credentials the
  repository does not declare, and fingerprint-shaped values in non-secret
  fields, are still drift. New `--write-fingerprint-baseline` /
  `--fingerprint-baseline` record an export's fingerprints and report declared
  secrets that changed between two exports as managed drift; a rotated gateway
  key makes the baseline "not comparable", which is not authoritative either.
  Whole values Edge fingerprints around a secret keep a run non-authoritative
  even with that flag or a baseline, and a declared consumer whose export lacks
  its hidden-credentials fingerprint is never verified. Brokered locations stay
  secret-bearing when a credential bundle resolves them. The export-only flags
  are refused when no viewer secret is configured. The viewer token is sent
  only over `https://`, or `http://` to a literal loopback IP address.
  Recording a baseline is refused when the run found drift unless
  `--force-baseline` is passed, and `diff` warns when a baseline path is inside
  a git worktree. A cached export (`X-Data-Source: cached`) never yields an
  in-sync or drift verdict and is never recorded as a baseline. `plan`,
  `review` and `apply` still read `GET /backup` (#432).
- Add exact, code-owned `require_auth_plugin.conditional_auth_exemptions` entries
  for intentionally public proxies. Exempted auth findings stay visible at
  `info`; stale entries are informational, while malformed, wildcard and
  duplicate entries are rejected.
- `Proxy.websocket_permessage_deflate` (Ferrum Edge v0.9.9+; `strip`,
  `passthrough` or `terminate`) is modeled. Repositories can declare it,
  `import` writes it, and `apply` sends it, where before the strict loader,
  import and apply refused it. Best-practice rate-limit advice reads it. (#714)
- A unit test compares the mirrored `Proxy`/`Upstream` fields with the pinned
  Ferrum Edge OpenAPI and fails when a writable gateway field is not modeled,
  or when the validator pin moves without regenerating
  `tests/fixtures/edge-openapi/resource-fields.json`. (#714)

### Changed

- Secret-bearing file writes fail closed off Unix (#568). A private
  (materialized-credential) export, an import credential bundle, the
  credential bundle handoff, and validation's credential-bearing temp spec
  previously reported success on non-Unix platforms without establishing a
  restrictive ACL, leaving the bytes under whatever ACL the destination
  inherited. They now refuse before any secret byte is written on a
  platform that cannot enforce owner-only permissions. Unix behavior and
  ordinary (non-private) publications are unchanged.

- **BREAKING:** the 8-byte credential minimum also applies to live secret
  leaves (including empty leaves and preserved rotation siblings) and authorized
  traffic-probe values. Short values refuse admission before writes, rotation
  delivery or probe requests; errors never quote them. Live placeholder-shaped
  values are registered as credentials. All sources, including complete consumer
  verification evidence and sent admin JWTs, share one deduplicated whole-run
  registration budget: 64 MiB of accounting at `1024 * (UTF-8 byte length + 1)`
  per unique value. Admission checks the budget before creating encodings or
  fragment indexes; oversized values and cumulative overflow refuse the run
  instead of dropping registrations. Further diagnostics show the refusal.
  The sink also registers the review formatter's CRLF-to-one-space and Markdown
  spellings, refusing a value if that formatting reduces it below 8 bytes. Declared repository placeholders, credential identities and the
  reserved broker-sentinel policy retain their existing treatment.

- **BREAKING:** brokered secrets must be at least 8 bytes. A bundle value
  shorter than that is refused when it is resolved (every command that reads
  the slot, before any request), and a non-empty `GH_TOKEN`, `GITHUB_TOKEN`,
  `FERRUM_GH_PROVISIONER_TOKEN`, `FERRUM_ADMIN_JWT_SECRET` or
  `FERRUM_ADMIN_JWT_VIEWER_SECRET` shorter than that stops the CLI at
  startup. The error names the slot or variable, never the value. A secret
  that short cannot be found in output without matching ordinary words, so
  it could not be kept out of what the CLI displays. Re-seed such a slot with
  a longer value or rotate it (generated values are always longer).
  Short enum-like plugin settings (`mode: dry_run`) belong in the resource
  YAML, not the broker.

- The release gate also accepts the Agent Setup Policy's
  `validate-trusted-policy` check (#565): absent is tolerated until the `main`
  ruleset requires it, but a reported result must pass and a required one is
  waited for. The transitional checker pin that let the helper keep the old
  single-check list is gone.
- Align #266's pending first-release pairing with the reviewed Edge v0.9.17
  validator allowed by #529 and its signed standard multi-platform image.
  The release record, explicit baseline check, bundled gateway and current
  candidate documentation now agree. Earlier validator allowlist entries stay
  valid for in-flight PRs; supported status, publication fields and all
  exact-revision lifecycle acceptance requirements remain pending.
- Work with Ferrum Edge v0.9.16's namespace-bounded admin tokens
  ([ferrum-edge#6095](https://github.com/ferrum-edge/ferrum-edge/issues/6095)).
  Edge v0.9.16 and later limit an admin JWT with an `ns` claim to
  namespace-scoped routes and a short allowlist, and every other fleet-global
  route answers `403`. GitForgeOps works against v0.9.15 and against v0.9.16
  and later with no new setting and no wider token:
  - `rotate` reads `admin_writes_enabled` from the detailed `/health` tier
    (v0.9.15) or the tenant tier (v0.9.16 and later). A minimal-tier body
    without it now refuses before any broker or gateway write, with the new
    `GatewayWriteStateUnknown` error and a remedy naming both causes: a token
    the gateway did not accept, or a gateway without the tenant tier. It no
    longer fails as unavailable conditional evidence. `apply` keeps its
    advisory preflight and prints a warning with the same remedy.
  - `doctor --scope gateway` mints exactly the token the environment's runs
    send: its `ns` claim is the namespace list `apply` reconciles, so an
    environment without a namespace filter is probed with its owned (exclusive)
    or declared and previously managed (shared) namespaces, not a claim-less
    token. A `403` from fleet-global `GET /cluster` to a namespace-scoped token
    is proven on `GET /namespaces` instead of being reported as a rejected
    token. The cluster view is reported as `SKIP` with the reason, and a
    missing write state is reported as `UNKNOWN`.
  - The post-apply convergence line says when `/cluster` is not served to the
    run's namespace-scoped token.
  - [Namespace-scoped admin tokens](docs/reference.md#namespace-scoped-admin-tokens)
    lists each route class GitForgeOps calls and its behaviour.
- Cover Trivy alerts #299 (DSA-6549-1) and #300 (GHSA-5qpq-xqfv-j9pg) with
  checksum-pinned Debian Trixie `liblzma5` `5.8.1-1+deb13u2` updates for amd64
  and arm64 (the affected library comes from the `xz-utils` source package).
  Keep the base image and ferrum-edge v0.9.15 pins unchanged.
- Refresh the Ferrum Edge validator and bundled gateway pins to published
  v0.9.15: validator SHA-256
  `69ae2402e1741d96b48ce0011d94088c9a4ec8240019e9dbb17d596cfa2082c5` and
  Docker Hub multi-platform index
  `sha256:29b468dfeea13b1ecaac8dfbc7e019f310e71e647611d43800a1dc64436eaca3`.
  Retain earlier approved validator digests for in-flight pull requests and
  preserve publisher-checksum verification. Edge release 407222520 was
  published at `25b37395ff61bfea0f3ffd189d9011c4984fa755`; its release CI
  succeeded. GitForgeOps hosted validation and exact-revision lifecycle
  acceptance remain required, and the release baseline stays pending.
- Adopt the published `contracts-edge-0.9.15` pin at
  `6fb64c5dc2e014204c17609fc717d976f3b4589e`, updating the adopted plugin
  catalog and attribution vocabulary provenance and byte hashes. The resource
  schema and ten fixtures are unchanged. Edge v0.9.15 changes external identity
  headers and confines plugin-config environment references to
  `FERRUM_PLUGIN_SECRET_<NAME>`, removes LDAP `consumer_mapping`, changes
  `ferrum-mesh` chart ServiceAccounts, and groups IPv6 per-source quotas by `/64`
  by default. Current checked-in examples contain no affected plugin configs and
  this repository does not generate Helm chart manifests; deployments using
  those features must follow the upstream
  [0.9.15 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.15/docs/upgrade_guide.md#upgrading-to-0915).
  This pin update does not qualify production apply or first-release acceptance.
- Refresh the Ferrum Edge validator and bundled gateway pins to published
  v0.9.14: validator SHA-256
  `d0e89b11dbc29f29e6ea8cab4355b7c551638d370fb4c6a52a0ba7444fc6c020` and
  Docker Hub multi-platform index
  `sha256:15442f1b1d1758023fe871fe57be50f19caf34bbe6c499a6812f4ffd0da5e3f8`.
  Retain all earlier approved validator digests for in-flight pull requests and
  preserve publisher-checksum verification. Edge release 405571232 was
  published at `9bd4d5f9caa4ebe8f0ea13e76d8a6e2172eaca7d`; all 20 release jobs
  passed. GitForgeOps hosted validation and exact-revision lifecycle acceptance
  remain required, and the release baseline stays pending.
- Replace the placeholder Required Notice in `LICENSE.md` ("Yoyodyne, Inc.") with Ferrum Edge LLC as the copyright holder.
- Refresh the Ferrum Edge validator and bundled gateway pins to published
  v0.9.13: validator SHA-256
  `bdb8756c30bd2c04c3483ebff26bf0163ebeb0d5dfdc887897a7eb473305ed6c` and
  Docker Hub multi-platform index
  `sha256:6caa0987adb4c0a3a368fcd800bb0459cff3d3e219522e2e9c56280205862e50`.
  Retain all earlier approved validator digests for in-flight pull requests and
  preserve publisher-checksum verification. Edge release 404961860 was published
  at `9b83115de7ec23ab51ec4feae6bed65e596db425`; upstream release jobs passed.
  GitForgeOps hosted validation and exact-revision lifecycle acceptance remain
  required, the release baseline stays pending, and the conditional API
  implementation and `contracts-edge-0.9.11` pin are unchanged.
- Simplify the trusted checker's probe-binding rules (#476). The hand-written
  Bash lexer, expression renderer and rendered matrix/step-output source
  proofs are gone. In their place: the Verify traffic script and the credential-file
  hand-off in each `Load credential bundles` step are pinned line for line
  (comment lines are ignored unless they hold an expression), and every
  workflow is banned from spelling `GITHUB_ENV`, `GITHUB_PATH` or `BASH_ENV`,
  the runner's file-command file names (`set_env_`, `add_path_`,
  `save_state_`, `_runner_file_commands`), indirect expansion, the
  `github.env`/`github.path` contexts, or a redirect or `tee` into any GitHub
  file channel other than `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY`, outside
  that hand-off; those two may appear only as a plain `>>` or `tee -a` target
  (and the summary as `--summary`). Quotes, backslashes and line continuations
  are removed before matching, shell comments count, a `run:` interpolation
  may not adjoin a name character (with quotes removed), and an `env:` mapping
  may not be computed or bind `ENV` or a GitHub file destination. The
  Environment-bound workflows may interpolate into `run:` only a per-job
  allowlist, and each allowlisted value is pinned to its producer by exact
  job-output, matrix and producer-step pins (the enumerator step whole; the
  metadata step's hex-checked event SHA and its two SHA writes). Apply's
  hand-off keeps `id: load-bundles`, and Apply and Verify traffic must read the
  finalized bundle path from it. Outside the guarded Apply steps
  `apply-on-merge.yml` may invoke the binary only on the pinned `envs`,
  `validate` and `verify` lines; `$(command -v gitforgeops) apply` counts as an
  invocation. Protected bindings and the Validate/Apply/Verify flow pins are
  unchanged; the GitHub context-access rules now cover every workflow. The
  rules read workflow text only: a program a step runs (the binary, a helper,
  or Bash evaluating computed text) can still write `$GITHUB_ENV`, which is
  left to review of every workflow change. Some legitimate text now fails the check and must be reworded: a
  shell comment that names an env-file channel or a protected variable
  outside its pinned step, a redirect or `tee` into `$GITHUB_WORKSPACE/...`,
  any name containing `GITHUB_ENV`, `GITHUB_PATH` or a file-command prefix
  (such as `GITHUB_ENVIRONMENT`), an interpolation glued to a name
  (`v${{ matrix.version }}`), and indexed or whole `github` context access
  (`toJSON(github)`, `github.event.commits[0]`) in any workflow.
- `diff --exit-on-drift` exits with the new code `6` ("in sync, secrets
  unverified") instead of `1` when a fresh viewer-credential read found no
  drift in an alerted category and no fingerprint baseline was supplied, so the
  only gap is fingerprinted secrets the viewer cannot verify. `drift_report.py`
  records it as the non-blocking `in_sync_secrets_unverified` outcome, shown as
  a warning in the job summary and as a `::warning::` annotation, so scheduled
  viewer-only monitoring of an in-sync environment that declares secrets no
  longer fails every run and keeps the settings audit's monitoring evidence
  current. Drift still exits `2` and fails the workflow; a cached read, a whole
  value fingerprinted around a secret, a refused baseline write, and a supplied
  `--fingerprint-baseline` that cannot verify secrets (missing file, changed
  gateway fingerprint key, incomplete recorded namespace) still exit `1`.
  `--accept-unverified-secrets` still returns `0`; runs without
  `--exit-on-drift` and apply-time verification are unchanged (#471).
- Align `rust-toolchain.toml`, workflow Rust pins, and the Docker builder rule on
  Rust 1.99.0. The trusted supply-chain checker enforces a 1.99.0 minimum,
  rejects legacy `rust-toolchain` files and unsupported toolchain keys, and
  requires every Rust `FROM` stage to match the parsed channel used in release
  provenance, with exactly one stage named `builder` (#474).

- Refresh the existing 13-file ferrum-contracts adoption to published
  `contracts-edge-0.9.13` at `9626821eb089c71f5d4d71268c7b8276a8a5ab50`, with an
  explicit Edge v0.9.13 mapping and updated vocabulary byte hashes. The resource
  schema and ten fixtures are unchanged; plugin and attribution values remain
  unchanged. The new `backend-egress-policy` v2 and
  `admin-deployment-snapshot` v2 schemas are not consumed here. This pin update
  adds no deployment profiles or Alloy manifest/report consumption and does not
  qualify production apply or first-release acceptance.
- Refresh the existing 13-file ferrum-contracts adoption to published
  `contracts-edge-0.9.14` at `ddbdd845733b7046c4393ac951011dafb774db33`, with an
  explicit Edge v0.9.14 mapping and updated vocabulary byte hashes. The resource
  schema and ten fixtures are unchanged. GitForgeOps does not consume the new
  backend-egress-policy v2, deployment acknowledgement, or gateway-errors
  surfaces, so no parser adaptation is needed. The pin update adds no deployment
  profiles or Alloy manifest/report consumption and does not qualify production
  apply or first-release acceptance.
- Mutation acknowledgements refuse duplicate keys, malformed field types and
  ambiguous envelopes without exposing response bytes (#462). Invalid responses
  cannot authorize retries, pruning, ownership ledger updates or rotation
  completion. DELETE 404 responses also validate any nonempty acknowledgement
  and cannot count `applied:false` as deletion; empty 404 and valid not-found
  responses remain accepted. Ordinary empty 204 acknowledgements remain valid;
  batch counts and conditional restore count seals still require complete matching
  evidence.
- Consumer modify/delete, ownership claims, pending-create and ambiguous-create/batch
  recovery require complete stored evidence. Rotation establishes health, ownership
  and representability before broker publication, then changes only the authorized
  credential with the original row `If-Match`; refusal after delivery reports
  recoverable divergence without recording completion. Basic HMACs remain opaque.
- Every full replacement uses the original coherent snapshot's namespace `If-Match`,
  including empty namespaces and confirmed API-spec deletion. The spec-only reread
  is removed. Proven precommit connectivity retries reuse the identical body and
  token; stale, unsupported and uncertain outcomes never retag or downgrade.
- API import uses exact conditional exports and refuses unsupported hidden/custom
  or legacy credentials before tree or bundle publication. Canonical file imports
  retain explicit provenance; conditional files require authenticated response
  headers. Ordinary diff, plan, review and viewer drift reads keep their endpoints.
- Incremental `apply` needs a gateway that issues strong `ETag` values for
  existing rows and honors conditional writes with `If-Match`. The released
  Ferrum Edge v0.9.6 source contains this capability
  ([source](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.6/src/admin/preconditions.rs),
  [PR 5661](https://github.com/ferrum-edge/ferrum-edge/pull/5661)); this does
  not establish an earliest or minimum version, or prove that a particular
  released binary contains or enforces it. Apply's preflight checks only for a
  strong `ETag` and refuses before credential allocation or writes when none
  is present; creates alone still work, and `doctor --scope gateway` reports
  `gateway-conditional-writes`. A server that ignores `If-Match` is not
  detected. Each modify or delete costs one extra `GET`. This capability does
  not qualify the gateway's backup or consumer representations: the lifecycle
  suite must pass against the exact released build, and pending representation
  fixes are not assumed released.
- Incremental `apply` takes one confirmation `/backup` per namespace instead of
  one per row whose single-row read differs from the plan (#475). A later
  mismatching read reuses the most recent backup only while that backup shows
  the row at the read's server `updated_at`; a row the gateway has rewritten
  since, including a proxy whose association this run's own plugin write
  changed, takes a fresh backup after the read. The plugin-reference guard adds
  a `/backup` read of its own before a plugin delete or retarget.
- `diff --format json` gains two fields on every path: `live_source`
  (`backup` or `config_export`) and `secret_fingerprints` (`null` on the
  `/backup` path). The cached-read warning now names the source it came from,
  says the snapshot may predate the database, and the `--exit-on-drift`
  refusal reads "requires an authoritative backup (GET /backup)" or
  "requires an authoritative configuration export (GET /config/export)".
- `EnvConfig`'s `Debug` output redacts the admin and viewer JWT secrets, the
  GitHub tokens, the inline credential bundle and the mTLS client key.
- Refresh the Ferrum Edge validator and bundled gateway pins to the verified
  published v0.9.12 binary and multi-platform image, resolving the installer
  refusal after the new upstream release. Keep every earlier approved validator
  digest for in-flight pull requests and preserve publisher-checksum verification.
  Upstream Edge artifact qualification is complete; GitForgeOps hosted validation,
  exact-revision lifecycle qualification and external acceptance remain required,
  so the release baseline stays pending. That gateway refresh left the conditional
  API implementation and then-current `contracts-edge-0.9.11` pin unchanged.
  The gateway retains v0.9.10 MCP charset and uninspectable or over-nested
  JSON-RPC batch hardening (GHSA-4f9m-cfqg-fhx9, GHSA-f2jp-59r9-fp64).
- Report an authenticator-loss breaking change when an HTTP proxy is changed to
  passthrough, which Ferrum Edge rejects on non-stream proxies.
- Report `mtls_auth` loss when a stream proxy stops terminating TLS and becomes
  passthrough. Auth-loss reasons distinguish enabled authenticators that no
  longer run from proxies with no enabled authenticator.
- Include `CHANGELOG.md` and `.env.example` in downstream template updates so adopters receive
  release notes and current environment-variable examples.
- Pin the plugin catalog, `provisioned-by` vocabulary, GitForgeOps resource-envelope fixtures,
  and the GitForgeOps-owned resource schema to published ferrum-contracts
  `contracts-edge-0.9.11` at `390edbd5b2485af0988e02f7827fde778d76ae0a`; unit tests check
  vendored hashes, fixture deserialization, schema envelope fields, and compatibility with
  the qualified Ferrum Edge version.

### Removed

- The `composer-agents`, `deepseek-pro-agents`, `fable-agents` (Claude Fable
  5.1), `grok-agents`, `luna-agents` and `opencode-laguna-agents` agent skills
  and their launchers. The remaining skills' do-not-dispatch lists name
  `antigravity-neon-agents` instead, and `check_agent_setup.py` no longer
  exempts `fable-agents` from the Claude mirror requirement.
- `release.yml`'s inert `paths-ignore` entries under its tag-only push
  trigger (#700). GitHub never applies path filters to tag pushes.
- The unused `.claude/skills/sol-agents/agent-brief.md` and
  `continuation-brief.md` copies of the Sol briefs (#706).
- `lifecycle_result.py declare` and `verify --max-age-hours`, which nothing
  used; `verify` always applies the 72-hour window `attest` uses (#703).
- `check_agent_setup.py` no longer requires the `.claude/skills/sol-agents/`
  copies of the Sol briefs (#706).

### Fixed

- `allocate_if_needed` now surfaces already-delivered credential ciphertexts
  across every slot type when its post-allocation re-resolution pass fails,
  matching how partial-allocation and state-journaling failures already retain
  committed ciphertexts instead of dropping them on a bare `?` (`secrets::finalize_allocation`).
- Update the `Dockerfile` runtime-stage comment to reflect that the pinned
  `debian:trixie-slim` digest already ships `libpcre2-8-0` `10.46-1~deb13u3`
  and `liblzma5` `5.8.1-1+deb13u2` (reinstalling the same reviewed versions),
  while `zlib1g` (`+b1`) and `libc6`/`libc-bin` (`+deb13u4`) still need their
  pinned updates.
- Admin API examples use Ferrum Edge's default HTTPS admin port, `9443`
  (#754): `README.md`'s import example used `8081`, and `.env.example`, the
  `FERRUM_GATEWAY_URL` error text and its doc comment paired `https://` with
  the plaintext admin port `9000`. The quickstart labels the approved
  validator SHA-256 as the `ferrum-edge-linux-x86_64` asset's digest and sends
  macOS and Linux ARM64 users to their platform asset's published `.sha256`.
- Full-replace restore errors again show GitForgeOps' own remedy:
  `--confirm-api-spec-deletion` for API specs at risk,
  `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` for an oversized body, and "Do NOT
  re-run apply" after an incomplete rollback (#689). Everything the gateway
  sent stays withheld.
- The release gate no longer says lifecycle acceptance "did not pass" when
  every lifecycle run for the revision was cancelled or skipped; it says no
  run finished and to dispatch one (#700). Dispatched lifecycle runs have
  their own concurrency group, so a merge can no longer cancel an operator's
  attestation run.
- `test_supply_chain_policy.py` tests the checker's own secrets-expression
  pattern, and `test_template_update.py` now covers the command-line
  `--upstream` Git-option guards (#703).
- The PR review comment's "Apply verdict" no longer says "No evaluated
  blocker" while `review --fail-on-blockers` fails (#688). A narrowed
  file-mode publication, colliding publication paths, invalid smoke checks
  and a missing probe-Consumer allowlist are now listed in the verdict with
  their remedies, from the same `apply_blockers` result the flag uses, instead
  of as separate "Apply blocked" lines on the environment banner (or, for the
  narrowed publication, nowhere). A slot remap acknowledged with
  `--allow-credential-slot-remap` no longer reads as blocking.
- The credential-bundle shard-ceiling error no longer tells operators to add
  `FERRUM_CREDS_BUNDLE_<N>` bindings to `drift-check.yml`. That workflow stopped
  loading bundles when unattended monitoring was split from deployment, and the
  supply-chain check refuses such a binding there; the remedy now names only
  `apply-on-merge.yml`, `materialize-file.yml` and `rotate.yml`.
- An allocated slot listed as `NOT DELIVERED` is now explained as having no
  recipient configured for the run. The old text blamed a missing SSH key and
  suggested `rotate`, but a recipient without a compatible key refuses
  allocation before any secret is written, so that cause cannot reach the
  notice.
- Without `GITFORGEOPS_PR_NUMBER`, `plan` and `apply` now pick the PR whose
  override they evaluate by the bundled workflow's own rule (#664). That rule
  is `merge_context.py`'s: the one closed PR with `merged_at` into the
  applied branch (`GITHUB_REF_NAME`, else the default branch) associated with
  `GITHUB_SHA`, preferring an exact `merge_commit_sha` and reading every page.
  The fallback used to take the first PR GitHub listed, from one unpaginated
  page. That could be an open PR, a PR into another branch, or an arbitrary
  one of several. A wrong PR could not clear findings, but it could refuse a
  correctly overridden apply or record the wrong PR in the ledger. An
  ambiguous, failed or malformed lookup still means "no PR" (every finding
  stands), and the note now says why. A shared case file,
  `tests/fixtures/merge-context-cases.json`, keeps the Rust and Python copies
  of the rule in step. `merge_context.py` now also refuses a boolean `number`
  or one outside 1 to 2^64-1. Its `int` check used to let those through,
  because Python's `bool` is an `int`.
- `bootstrap_repo_settings.py` fails closed on a ruleset listing it cannot
  read (#665). It used to read a non-array listing, an empty `gh` answer or a
  non-array page as zero rulesets, and skipped a summary without an `id` or a
  non-object detail. Each of those planned a `CREATE` (with `--apply`, a
  duplicate `POST`) for a ruleset that exists. The listing now goes through
  the settings audit's `flatten_pages`, and every one of those shapes stops
  the run with an error that names the ruleset. A monitor environment's
  branch-policy listing gets the same strict reader, so an unreadable listing
  no longer plans a second policy beside ones it could not see.
- The PR-comment post reads `GITHUB_TOKEN` and `GITHUB_REPOSITORY` through
  `EnvConfig` (#666), like every other GitHub caller and the `can_post_pr`
  gate that decides whether to post. A blank value now fails as
  `GITHUB_TOKEN not set` before any request, not as a 401 for
  `Authorization: Bearer `, and a padded value (a trailing newline from
  `$(cat token)`) is trimmed instead of failing as an invalid header.
- A policy override decision is now either inactive (with its reason) or active
  with its complete verified evidence (approver, permission, PR, authorized
  head, review and applied revision). An active override with a missing piece
  is no longer representable, so the policy and security gates, `plan`,
  `review` and the state-ledger audit row read the same evidence: apply can no
  longer clear a finding "by unknown" while silently writing no audit row. No
  reachable path produced that state before; the type now rules it out.
- The base-image pin canary has an explicit `unknown` state. A Debian pool
  check that did not complete (an unreachable mirror, or a pinned package with
  no pool directory) used to leave the verdict at `ok`, so the workflow closed
  the tracking issue with a comment claiming every pinned `.deb` was still in
  the pool. `unknown` exits 0, warns, and leaves the issue as it is; `stale`
  still wins over it. The workflow refuses a state outside `ok`, `repin`,
  `stale` and `unknown`, and its comment no longer claims that redundant pins
  open an issue.
- `gitforgeops doctor` follow-ups from the #562 audit. The GitHub scope picks
  template mode from `GITFORGEOPS_TEMPLATE_REPO`, as `settings-audit.yml` does,
  passes the App id only outside template mode, fails an App id that is not a
  canonical number before running the auditor, and lets the auditor read the repository's
  default branch (`audit_settings.py` now does so when `--branch` is omitted).
  An auditor exit 0 counts only with its success line; a failed run quotes its
  last stderr line and blames `GH_TOKEN` only for token failures. Blank
  `GH_TOKEN` falls back to `GITHUB_TOKEN`, and a blank slug is no slug. Local
  checks gain `resource-load` (the commands' offline load and assembly per
  environment), fail an unreadable `resources/`, honour `FERRUM_OVERLAY`,
  require the validator's execute permission, and judge the file-mode
  output as publication treats it (a directory destination fails, a device is
  judged by its own permission, otherwise writability of the nearest existing
  ancestor, not its existence). `process-env` runs only in the local
  scope; the gateway scope is skipped on a template and, before assembling the
  tree, in file mode.
- `GitForgeOps Trusted PR Live Review` no longer fails its `prepare` job when
  the reviewed commit is no longer any open PR's head by the time it runs: the
  PR was merged or closed, or pushed again, while static validation ran. Each
  same-source PR that contains the commit is re-read on its own. When every
  one is closed or has a different head, the job ends green with a notice,
  unprivileged, like a fork PR. An empty association, a PR still at the
  commit, or more than one match still fails after the existing retries.
  The resolved PR's re-read gets the same treatment: closed there, it now
  stops instead of continuing; pushed again there, it ends green instead of
  failing; any state other than open or closed fails.
- Secret-scrubbing follow-ups to the display sink (#605):
  - An ordinary run no longer exhausts the secret registration budget
    part-way through, leaving a partial apply. The admin client mints one
    JWT and reuses it until it has less than five minutes (at most half its
    TTL) left, instead of minting and registering a new token per request.
    The time left is checked on both the wall clock and a monotonic clock,
    so setting the system clock back cannot keep a token in use past its
    real expiry, and it is checked again before every retry, so a long
    `Retry-After` never sends a token that has run out.
    Each value is now charged what its spellings and fragment indexes
    actually hold (a few KiB for a 43-byte API key, about 40 KiB for a
    300-byte JWT), and its worst case must fit before they are built; the
    whole-run budget is 128 MiB. Thousands of live credentials and over a
    thousand distinct real-size JWTs fit. A cumulative overflow still refuses
    the run, and a snapshot with millions of values is refused before its
    bookkeeping grows past what the budget admits.
  - Short or empty live values no longer refuse runs where they are not
    credentials. Empty live leaves are skipped. The 8-byte refusal applies to
    Consumer credentials, plugin-config fields a schema rule declares
    (secrets, endpoints, Kafka properties such as `sasl.password`) and
    modeled service-discovery secrets; a short value that only the key-name
    heuristics flag (a `request_transformer` header name under `key`, a
    header-map value, a Kafka producer property not named like a credential,
    a custom plugin's field) is not registered. The refusal names the
    resource and field path, such as
    `Consumer ferrum/app credentials.keyauth[0].key`, never the value, and
    withholds the location when it repeats any credential in the same
    snapshot (a Consumer id that echoes another Consumer's key, say).
  - A credential bundle value that is not a JSON string (an unquoted number,
    say) is refused naming the shard, slot and JSON type. It no longer prints
    `serde_json`'s type error, which quoted the value. A repeated member
    inside such a value is refused without naming the member.
- Restored the client-side reference re-read before PluginConfig deletes and
  retargets (#603). The `expected_proxy_ids` change (#569) had removed it, but
  no released Ferrum Edge up to and including the pinned v0.9.17 enforces
  that parameter, so a proxy that attached a plugin after the plan could be
  silently detached. Apply again reads `/backup` immediately before such a
  write and refuses it as `UnplannedPluginReference` when an unplanned proxy
  references the plugin. It still sends `expected_proxy_ids`, which closes
  the remaining read-to-write window on a gateway that enforces it. The
  re-read stays until the minimum supported Edge release includes
  ferrum-edge#6744.
- The quickstart lists `FERRUM_ADMIN_JWT_VIEWER_SECRET` as a required secret
  for the scheduled drift check and says where it goes (`<env>` or
  `<env>-monitor`); it no longer says the monitor holds the admin key (#574).
- The command reference no longer claims `validate` runs the security audit;
  it points to `plan` for security and policy findings (#575).
- The `deepseek-pro-agents` skill texts (Claude and canonical entrypoints,
  briefs, agent metadata) now name the launcher's actual pin,
  `alibaba-token-plan/deepseek-v4.1-flash`, and say the skill name is
  historical (#576).
- Claude agent entrypoints follow the bounded worker contract: no default
  review trigger or CI babysitting unless assigned, and the controller owns
  post-push monitoring. Implementer briefs describe the ledger's constant
  `managed:v1` marker instead of state hashes. `check_agent_setup.py` now
  refuses those stale instructions, and for a hard-pinned launcher refuses
  skill text that omits the pin, names another model under the pin's provider
  or in a `--model` argument, or agent metadata naming any other model id
  (#577).
- `bootstrap_repo_settings.py` reads inline (`staging: {}`) and commented
  environment entries and `monitoring:` settings, and stops with the line
  number on an entry it cannot read instead of leaving that environment out
  of the plan (#572).
- One environment-name grammar, `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, in the
  CLI, bootstrap (including `--environment`), the validate, drift, rotate and
  materialize workflow guards, and the quickstart. The apply enumerator keeps
  its looser pinned guard, which cannot refuse a name the CLI emits. The CLI
  now refuses a leading `_` or `-`, which the workflows already refused;
  bootstrap and the workflows no longer accept dots or names over 64
  characters, which the CLI already refused (#573).
- Credential-slot retirement checks (array shrink, dropped credential type and
  deleted ledger Consumer) now also find values stored under the legacy `[0]`
  and dotted bundle-key spellings the resolver still reads, so a retired value
  cannot be resolved again by a later regrowth or a reused id.
- A Consul `service_discovery.consul.address` with URL credentials (detected
  as leniently as a URL parser reads them) is a blocking security finding, is
  refused by `import` instead of being written to the resource tree, has its
  userinfo redacted in `diff` output, and is scrubbed from validator output.
- A stale-plan refusal during ambiguous `POST /batch` reconciliation now stops
  every later write in that namespace, as a stale direct write already did:
  remaining creates and updates are reported as withheld, deletes are deferred
  and adoption is skipped (#578).
- After a PluginConfig write, a proxy's precondition check leaves out only the
  associations that write could have rewritten (a `proxy`-scoped write or a
  retarget). An update that keeps a `proxy_group` or `global` scope keeps every
  association to that plugin in the comparison, so a proxy update cannot
  remove an attachment made after the plan.
- The template updater now treats the vendored `contracts/` tree as
  upstream-managed, so adopting a revision that introduces or re-pins
  `contracts/ferrum-contracts/` also adopts the PIN, schemas, vocabularies and
  fixtures its conformance tests read (#570).
- Rust CI now runs for pull requests and main pushes that change only the
  vendored contracts, the Edge checksum allowlist, or the `apply-on-merge.yml`
  and `trusted-pr-review.yml` workflows, all of which the unit suite reads
  (#571).
- Audit batch (#531). Proxy overlays canonicalize `backend_protocol` to
  `backend_scheme` before merging, and refuse conflicting values (#513).
  Additive array merges apply only to Proxy `spec.plugins` and Upstream
  `spec.targets`; same-named arrays on other kinds replace (#515). MeshConfig
  fragment ids with surrounding whitespace are refused by both the loader and
  the overlay matcher (#516). The bare unknown-`labels` diagnostic is
  recognized behind the runner's own `[namespace "…"]` annotation (#517).
  Companion-schema coverage counts authored fixture keys, not Serde defaults
  (#518). A cached 404 is refused before it can complete a delete or drop
  ownership evidence (#519). A hidden-credential baseline needs a valid
  fingerprint per consumer, not just a present field (#520). Committed
  ciphertexts are surfaced when journaling a successful allocation fails
  (#521). Credential bundles (Rust loader and workflow extractor) refuse
  repeated JSON object members without echoing values (#522).
  `FERRUM_GATEWAY_URL` and `FERRUM_VERIFY_BASE_URL` refuse a query string or
  fragment (#523). The README describes the shipped viewer-only drift check
  (#524). Lifecycle certification requires a valid `sealed_at` and allows at
  most one hour of future clock skew (#525). Trusted live review copies the
  trusted `.gitforgeops/smoke.yaml` so the preview shows the declared checks
  (#526). The settings audit requires the negated `[skip ci]` commit-message
  rule on `main` (#527).
- `import --from-file` honors the namespace selection (#514). Under
  `FERRUM_NAMESPACE` or an environment `namespace_filter`, a document that
  contains any other namespace is refused before the tree, import manifest or
  credential migration bundle is written, instead of being published whole. A
  document wholly inside the selection imports as before.
- `diff` with the viewer credential no longer reports permanent drift against a
  Ferrum Edge build that also fingerprints plugin trigger
  `header`/`query`/`cookie` operands, custom-plugin scalars, newer built-in
  plugin paths or TLS private-key material in `GET /config/export`. Those sites
  count as unverified secrets (exit 6 without a baseline); a gateway that sends
  them literally is compared as before. (#715)
- A short operator value that ends in an array index (an element inside a
  structured `request_transformer` body value such as `{"authorization":
  ["..."]}`) is judged by its enclosing key again, so `import` and the
  security audit warn about a credential-named one (#735).

### Performance

- Plan, review and apply analysis builds each document's enabled-plugin index
  once per pass instead of refiltering every plugin config per proxy.
  Validator output is scrubbed with one rebuild instead of one copy per
  matching secret. Consumer slot-identity checks range-scan the bundle, and
  credential allocation tracks shard sizes instead of re-serializing shards
  (#694).

### Security

- Upgrade `age` to 0.13.0 (from 0.11.5) and remove the `rsa`
  RUSTSEC-2023-0071 (Marvin attack) `cargo-audit` exception. `age` 0.13 is on
  the patched `rsa` 0.10.0, which stays in the tree for `ssh-rsa` recipients,
  and on `curve25519-dalek` 5.1.0, so its path leaves the curve25519-dalek
  4.1.3 exception (still needed for `crypto_box` and `ssh-key`). Its P-256
  stack is now on `elliptic-curve` 0.14 / `crypto-bigint` 0.7, so
  RUSTSEC-2026-0387 does not return and Dependabot no longer ignores `age`.
  `age` 0.13 deprecates SSH recipients for new encryption; GitHub publishes
  only SSH keys, so delivery keeps them behind one `SshRecipient` type and
  declares the `legacy` feature that gates them. Deliveries are the same age
  v1 `ssh-ed25519` / `ssh-rsa` format: new tests decrypt Ed25519 and RSA
  deliveries and a payload written by `age` 0.11.5.
- Move `pin-project-lite` from 0.2.17 to 0.2.19: 0.2.17 (and 0.2.18) were
  yanked, which failed the `security-cargo-audit` yanked scan on every pull
  request.
- Record a reviewed `cargo-audit` exception for `curve25519-dalek` 4.1.3
  (RUSTSEC-2026-0620, AVX-512 backend), review by 2027-03-01. 4.x selects
  that backend only on nightly, the supply-chain policy pins the stable
  channel, and every multiplication by a remote key is x-only. `crypto_box`
  and `ssh-key` have no stable release on the patched 5.1.0. Re-review the
  `rsa` 0.9.10 exception (RUSTSEC-2023-0071), which expired on 2026-11-30 and
  failed `security-cargo-audit` on every pull request, until 2027-01-31:
  patched `rsa` 0.10.0 is reachable only through `age` 0.13.0, which is a
  separate change.
- Cover the Trivy image findings for `login.defs` and `passwd`
  `1:4.17.4-2` (CVE-2026-135901, shadow's `newgidmap`) with checksum-pinned
  Debian Trixie security updates to `1:4.17.4-2+deb13u1` for amd64 and arm64
  (`login.defs` is `Architecture: all`, so both pin the same file). The pinned
  `debian:trixie-slim` base is unchanged.
- Cover the Trivy image finding for `libzstd1` `1.5.7+dfsg-1`
  (CVE-2026-124851, HIGH) with a checksum-pinned Debian Trixie security
  update to `1.5.7+dfsg-1+deb13u1` for amd64 and arm64. The pinned
  `debian:trixie-slim` base is unchanged.
- Update `url` to 2.5.9 (with `form_urlencoded` 1.2.3) for RUSTSEC-2026-0592,
  fixing unbounded recursion in `Url::origin()` on nested `blob:` URLs that
  could overflow the stack and abort the process.
- Cover the Trivy image findings for glibc `2.41-12+deb13u4` (CVE-2026-5435,
  CVE-2026-6238, CVE-2026-6368, CVE-2026-6791, CVE-2026-8674, CVE-2026-18374,
  CVE-2026-19499, CVE-2026-19542, CVE-2026-77117, CVE-2026-80489,
  CVE-2026-86805, CVE-2026-89092, CVE-2026-95818 and CVE-2026-97399, MEDIUM
  and LOW) with checksum-pinned Debian Trixie `libc6` and `libc-bin`
  `2.41-12+deb13u5` updates for amd64 and arm64. Debian 13.8 shipped them
  through the main archive, so each pinned package's pool path now names its
  archive (`debian-security/...` or `debian/...`) under one
  `https://deb.debian.org/` mirror. The `debian:trixie-slim` tag still
  resolves to the pinned digest, so the base image is unchanged.
- Update `quinn-udp` to 0.5.16 for RUSTSEC-2026-0538 (GHSA-6pp4-4cxf-xf88),
  a receive-loop spin after a truncated datagram on targets that read one
  datagram per `recvmsg`.
- `rotate.yml` and `materialize-file.yml` refuse `settings-audit` in any
  letter case as a dispatch environment, so a dispatch can no longer bind
  the reviewer-free audit-token environment (GHSA-jx32-rxh5-5q25).
  `check_supply_chain.py` no longer accepts their guard without that refusal.
- `bootstrap_repo_settings.py` refuses a deployment environment named
  `settings-audit` in any letter case. `audit_settings.py` matches that name
  case-insensitively and fails when the audit-token environment holds any
  secret other than `SETTINGS_AUDIT_TOKEN` (GHSA-jx32-rxh5-5q25).
- `check_supply_chain.py` accepts only taiki-e/install-action v2.90.3 for
  `security-cargo-audit`. v2.87.29, v2.87.30, v2.88.1 (#701) and v2.90.2 are
  retired.
- `.gitforgeops/config.yaml` refuses a deployment environment named
  `settings-audit` in any letter case (GHSA-jx32-rxh5-5q25). The settings
  audit waives the reviewer and self-review rules for that GitHub Environment
  because it deploys nothing, so a deployment environment of that name would
  apply to its gateway with no reviewer while the audit still reported the
  launch controls as active. The name is now reserved like `release`.
- Cover the Trivy image findings CVE-2026-76844 and CVE-2026-85091 (HIGH,
  zlib) with checksum-pinned Debian Trixie `zlib1g`
  `1:1.3.dfsg+really1.3.1-1+deb13u1` updates for amd64 and arm64 from the
  security pool. The base image and other pins are unchanged.
  Pool file names omit a Debian epoch, so the `Dockerfile` declares zlib1g's
  reviewed epoch beside its pool (`epoch=1`), the builder refuses any pinned
  `.deb` whose control `Version` is not exactly the reviewed version, and
  `check_base_image_pin.py` compares the declared version with Trivy's fixed
  version. An undeclared epoch is never taken from the scanned base tag: such
  a pin compares as epoch 0 and is reported stale.
- `state-guard.yml` now decides a protected-state override with the
  policy-override rule of `src/policy/github_override.rs` (#657), through one
  default-branch helper, `.github/scripts/state_override.py`, that both the
  authorize step and the final `Record authorized override` step run. The
  account that last added `gitforgeops/state-override` must hold current
  `write`, `maintain` or `admin` and author the authorizing review; the
  permission is read from `role_name`, so a Maintain user is `maintain`
  rather than the legacy `write`. Label events and reviews are numbered
  pages read until one is empty, never `--paginate`, so no `Link` header
  decides completeness. The final step previously re-read only the head,
  base and labels; it now re-runs the whole decision, reviews, labeler and
  permission included, and requires the review it authorized. The job gains
  `issues: read` for the label events, and `check_supply_chain.py` pins both
  helper calls and requires the helper in the tree. The recorded summary
  names the permission the final decision found, not the one authorization
  recorded. Neither override step reads GitHub itself (no `gh`, `curl`,
  `wget`, `jq` or `--paginate` outside comments), so the transitional inline
  head, base and label recheck the previous checker required is gone.

- `release.yml`'s `docker` job now binds the `release` GitHub Environment,
  and the Docker Hub push credentials (`DOCKERHUB_USERNAME`,
  `DOCKERHUB_TOKEN`) belong there instead of in repository secrets. GitHub
  releases a repository secret to the workflow file any pushed branch
  carries, so a write principal who was not a `v*` tag bypass actor could
  read the push token from a branch workflow and publish outside
  `authorize-release`, the tag-ancestry check and the tag ruleset. The
  environment admits exactly the default branch and `v*` tags.
  `check_supply_chain.py` refuses a job that reads `secrets.DOCKERHUB_*`
  without `environment: release`; where publishing is enabled (upstream, or
  `GITFORGEOPS_RELEASE_ENABLED=true` through the new `--release-publishing`,
  which `settings-audit.yml` and `doctor` pass), the settings audit requires
  the environment and its exact ref rules and fails on a `DOCKERHUB_*`
  repository or organization secret (its token needs Secrets: read and
  Environments: read there),
  and the bootstrap creates the environment. Only `release.yml`'s `docker`
  job may read the credentials or bind `release`, and it reads no other
  secret but `GITHUB_TOKEN`; the audit also fails when `release` holds any
  other secret or a secret listing cannot be read in full (every page must
  carry a consistent `total_count`). Indexed and whole-context `secrets`
  references are now found with the quote-aware expression scanner, so a
  `}}` inside a quoted literal or an unclosed `${{` no longer ends the scan,
  and are refused after YAML decoding too, so a double-quoted escape no
  longer hides one from the text rule. A computed `environment:` binding is
  refused unless it is one of the pinned matrix or dispatch-input bindings
  whose source cannot name `release`. Each matrix's producing job output and
  step script are pinned too, and the pinned steps run with no `defaults:`,
  workflow or job `env:`, `container:` or `continue-on-error` around them.
  `rotate.yml` and `materialize-file.yml` now refuse an unsafe or reserved
  environment input in their `preflight` job, with an explicit
  `shell: bash`, before the binding is evaluated. Reusable-workflow call jobs
  are refused (a called workflow could bind `release` unseen), workflow keys
  are read in any letter case, and job ids differing only in case are
  refused. The audit also refuses a secret listing that repeats a name and
  repository metadata without an owner type.
  Existing publishers move the secrets into the environment, delete the
  repository secrets and rotate the token (README, Publishing your own
  image).
- **Breaking:** `release` (in any letter case) is reserved and refused as a
  deployment environment name in `.gitforgeops/config.yaml` and by the
  bootstrap. A repository with such an environment renames it and its GitHub
  Environment (and secrets) before upgrading.

- The PR comment that `review` posts, and that credential delivery posts with
  ciphertext, now goes through the same GitHub client as every other GitHub
  call: HTTPS only, in addition to the timeouts and refused redirects it
  already had, so a cleartext URL can never carry `GITHUB_TOKEN`. The POST
  also pins `X-GitHub-Api-Version: 2022-11-28` like the other calls. The
  origin was already the compiled-in `https://api.github.com`, so no token
  was exposed.

- A required status check is now also enforced by workflow path (#470). In
  sandbox repositories a same-repository pull request's own job pushed a head
  with `GITHUB_TOKEN`, which starts no workflow, and posted a successful
  check run under each required name; the required-check rule alone let it
  merge. An organization ruleset `workflows` rule now requires
  `.github/workflows/supply-chain-policy.yml` at `main` (launch controls
  §2a). The settings audit fails without it on an organization repository,
  or when any ruleset with a `workflows` rule on `main` has bypass actors
  other than the `main` ruleset's, and warns on a user-owned repository; it
  now matches only repository-sourced rulesets for its `main` and tag
  baselines. The bootstrap prints the organization step it cannot write.
  With the rule in place a retargeted pull request needs a push or reopen.

- Every workflow that reports a required check is now required by path, not
  only the supply-chain policy (#632). In the sandbox a write collaborator
  deleted the failing run of an unlisted trusted workflow and posted its
  success from another branch, and the pull request merged. The
  organization ruleset now also lists `state-guard.yml`,
  `agent-setup-policy.yml`, `rust-ci.yml`, `security.yml` and
  `validate-pr.yml`, and the settings audit requires all six. CodeQL and the
  image scan move from `security.yml` to the unlisted `code-scanning.yml`,
  keeping their code-scanning categories so existing alerts carry over:
  GitHub refuses to start a ruleset workflow that uses CodeQL actions other
  than `upload-sarif`, and every job of a listed workflow must pass; the
  supply-chain checker now refuses CodeQL actions, reusable-workflow calls
  and local actions in those workflows. A listed
  workflow runs `main`'s definition, so edits to `rust-ci.yml`,
  `security.yml` and `validate-pr.yml` no longer run on their own pull
  request. Because a listed workflow starts no run on a label, the state
  override is now the `gitforgeops/state-override` label plus a review whose
  body is exactly `gitforgeops-state-override` on the current head, from a
  user with write, maintain or admin permission; re-run the failed guard job
  or reopen the pull request after the review. The reviewer's latest review
  must be the authorizing one, a push needs a fresh review, and revoking
  after a passing run takes effect at the next run (removing the label no
  longer re-runs the guard).

- Replace the deprecated `serde_yaml` 0.9 (and its archived C-translated
  `unsafe-libyaml`, RUSTSEC-2024-0449) with safe-Rust parsing that bounds work
  while it parses (#561). Resource, overlay and import files are composed from
  `granit-parser` events: every alias is charged the nodes and scalar bytes it
  would copy before copying, so an alias bomb is refused instead of expanded,
  and depth is bounded during the parse. Repository settings deserialize
  through `serde-saphyr` under the same budget, and every emitted document is
  rendered by `serde-saphyr`. Plain scalars still resolve as the gateway's
  YAML 1.2 parser reads them (`017`, `1_000`, `yes` stay strings), a
  differential suite checks that against `serde_yaml` 0.9 (now a test-only
  dependency), and rendered documents read back identically under it.
  Refused instead of silently rewritten: application and `%TAG` tags,
  `!!binary` and other non-core tags, `.inf`/`.nan` (formerly JSON `null`),
  and input the two parsers would read differently (raw U+0085/U+2028/U+2029,
  any U+FEFF including a leading byte-order mark, anchor names outside
  `[A-Za-z0-9_-]`, a `?`-leading plain scalar in a flow collection, and a
  `|`/`>` block scalar running to the end of a file without a final
  newline). Anchor copies count against the limits like alias copies. Rendering refuses a
  mapping key over 1,000 bytes, which the gateway's reader could not load.
  Multi-line strings are emitted double-quoted rather than as `|` blocks.
  Typed settings now read scalars through the field type: `'5'` or `1_000`
  fills an integer field, and an empty value no longer fills a required
  string (quote it: `name: ""`).

- Required home jobs are pinned exactly in the supply-chain checker
  (#566). The `gitforgeops-required-static-validation` verdict job
  (needs, `always()`, result wiring and script) and `rust-ci-check`'s
  trusted scope, fmt, clippy and test steps were previously checked by
  substrings/membership, so a candidate could keep the markers while
  exiting successfully before the gates ran. Both now compare the
  complete job/step shapes, so a green required context entails that the
  checks ran. Changing either job means updating the protected pin first.

- The supply-chain checker's cache scanner reads candidate-referenced
  local actions and reusable workflows through one fail-closed reader
  (#567): plain in-tree path components only, the resolved path must be
  exactly the named in-tree regular file with no symbolic link along it,
  and reads are capped at 1 MiB before and while reading. A `uses:`
  reference with parent components can no longer make the trusted policy
  job open a file outside the candidate checkout.
- Scrub secrets from everything the CLI displays (follow-up to #553, which
  bounded peer error text but still displayed whatever a peer reflected from
  the request). All stdout and stderr, `--format json` documents, the final
  `Error:` line, panic messages, and the review comment posted to a PR or
  written to `$GITHUB_STEP_SUMMARY` go through one sink (`src/display.rs`);
  a unit test fails on any other write to stdout or stderr. Each run
  registers every value it resolves, the secret leaves of every live
  `/backup` snapshot and restore payload, every rotated value it publishes,
  every admin JWT it sends (for the whole run), and the GitHub tokens and
  admin JWT secrets in its environment. Admission refuses credentials shorter
  than eight bytes or with an unprotectable review spelling, and bounds the
  cumulative registration cost. The sink replaces admitted values and their
  base64, percent, JSON-escaped, single-quoted, sanitizer and review Markdown
  spellings, and any `Bearer`, JWT- or GitHub-token-shaped word with
  `[REDACTED]` (snake_case JSON property names, the report contract, are left
  alone). A line (including the final `Error:` line, or a JSON string value)
  that still holds an 8-byte run of one, as written or after decoding escapes,
  percent-encoding or HTML references, is withheld;
  runs that are also in the scrubbed configuration or in the tool's own
  messages are public. Peer text (a gateway `error`, `reason` or `rollback`,
  GitHub's `message`, `/namespaces`, `/health`, `/cluster` and
  `/config/export` fields, override logins and permissions) is additionally
  withheld while a registered value is not safely scrubbable. Parsed
  responses keep their raw values, so decisions such as the file-mode write
  refusal never see a scrubbed copy. Age-encrypted credential deliveries are
  written byte for byte; only the text around them is scrubbed. A successful
  response that does not parse is reported by error category and position
  only. Backup and configuration-export namespace refusals withhold response
  identifiers before live credentials can be admitted; export metadata
  refusals likewise omit response-derived values.
- Finish bounding error bodies and validator I/O (follow-up to #553). The
  gateway's structured `error` message is now one bounded line like every
  other displayed error body, and a failed PR-comment POST reads GitHub's
  error body through the same capped reader instead of buffering and
  printing it whole. The `which` lookup and the validator's `--help` probe
  run under the same time and output limits as validation, and
  timeout cleanup kills the validator's process group through `/bin/sh`'s
  `kill` builtin rather than a `kill` found on `PATH`.
- PR validation (`validate-pr.yml`) caches its PR-built cargo `target/` under
  its own `<os>-pr-cargo-` key family instead of the `<os>-cargo-` key the
  privileged apply, drift, materialize and rotate jobs restore.
  `lifecycle.yml` moves to its own `<os>-lifecycle-cargo-` family.
  `check_supply_chain.py` refuses a cache key or restore prefix in any
  non-privileged workflow (or a local action or reusable workflow it reaches)
  that overlaps a privileged workflow's family. It compares parsed keys with
  `runner.os` expanded, and refuses other expressions and non-ASCII
  characters. PR-built build scripts and proc macros therefore cannot reach a
  privileged run even if branch cache scoping fails. (#547)
- Resource and overlay YAML files are read through the bounded repository-file
  reader: a regular file of at most 1 MiB, the same per-file cap PR input
  staging applies, checked by inspected length and by bytes read. A larger
  file is refused with a size error instead of being buffered whole, so a
  single oversized resource or overlay file cannot exhaust memory in the
  validate or apply job. `import` refuses to render a resource file over the
  same cap, before anything is written, instead of publishing a tree the
  loader would refuse. (#546)
- Policy-override label lookup no longer follows the `Link: rel="next"` URL a
  GitHub response supplies. It requests numbered issue-event pages from the
  compiled-in API origin, like the review lookup, so a spoofed or misdirected
  response cannot send the bearer token to another host or path. A full final
  page still needs another read, and the 20-page cap still fails closed. Stub
  tests show a response `Link` is never requested. (#545)
- Pre-authorize `taiki-e/install-action` v2.87.27
  (`ab6895351a88b908e96a4697860d4ffea5e57dbe`) as a cargo-audit installer pin
  alongside v2.87.22, so Dependabot's #542 can switch the workflow under the
  trusted checker. v2.87.22..v2.87.27 changes no action source (`action.yml`,
  `main.sh`) and leaves `manifests/cargo-audit.json` byte-identical; only other
  tools' manifests, upstream CI and codegen changed.
- Retire the v2.87.22 cargo-audit installer pin
  (`83ac0ad63c0167e6f06796fab0fce28db1bf3db0`) now that #542 moved
  `security.yml` to v2.87.27; the trusted checker accepts only the v2.87.27
  pin and tests reject the retired one.
- Retire the v2.87.27 cargo-audit installer pin
  (`ab6895351a88b908e96a4697860d4ffea5e57dbe`) now that #593 moved
  `rust-ci.yml` and `security.yml` to v2.87.29 (#604); the trusted checker
  accepts only the v2.87.29 pin and tests reject the retired one.
  `docs/dependency-security.md` and the checker's rust-toolchain floor
  (`1.99.1`, moving with each bump) follow the same revision.
- Compare trusted-review SHA producer lines with case preserved, require the pinned `trusted_sha`
  assignment to precede its echo, and reject a `trusted_sha` or `head_sha` environment binding in
  every scope that reaches the metadata step (workflow, prepare job and step), so a differently
  cased shell variable or an injected env value cannot redirect the trusted checkout. Add
  regressions for each case. (#505)
- Tighten the protected release-gate helper pins to reject direct frame,
  code, generator and traceback attributes, dunder names outside the
  required main guard, and any `subprocess.run` environment other than
  `self.subprocess_env`. Clarify that the AST checks detect drift and selected
  accidental reach; they are not a sandbox. (#500)
- Pin the release gate in the supply-chain checker (#473). `release.yml` must
  run the gate as exactly `python3 -I .github/scripts/release_gate.py`, with
  only `GH_TOKEN`, `REPO`, `RELEASE_SHA` and `DEFAULT_BRANCH` bound, a 16-minute
  step timeout, no shell, working-directory, condition or tolerated failure, no
  workflow or job env or run defaults, and directly after a plain
  `actions/checkout` of the release commit; any other gate step, including the
  former inline script, is refused. The helper's launch lists, app id and
  budget must be the pinned values, bound once and read. It may import only a
  small standard-library set, unaliased, and use each imported name only as
  one listed reference, with nothing after it, so it cannot walk from an
  allowed module to another (`re.enum.sys`, `json.codecs`). It reads the
  environment only as `dict(os.environ)`, runs only literal `gh api` and
  `gh pr checks` argument lists (never `gh alias` or `gh extension`), and uses
  no dynamic builtins, `help`, dunder attributes or class patterns. No string
  literal may name a `GITHUB_*` runner variable or env-file channel, even
  split across `+`, an f-string or `"".join`. These pins catch drift and
  accidental reach; they are not a sandbox and do not prove control flow.
  Exact-head review of every helper change is the control against a deliberate
  rewrite.
- Refuse computed shells. No `shell:` value may hold a GitHub expression, in
  any workflow or the local actions it runs, and a workflow's or job's
  `defaults:` and its `run:` must be mappings rather than computed values: the
  shell names the command every script runs with, so a rendered value there
  would pick an interpreter no text rule read. The shipped workflows already
  comply.
- Allowlist `run:` interpolations in every workflow (#495). GitHub renders a
  `run:` interpolation into the script before the shell parses it, and an env,
  matrix, input, job- or step-output or event value can carry text computed or
  chosen elsewhere (`env.A` set by `fromJSON(...)`, a pull request title), so
  refusing only computed expressions inside `run:` would be bypassed by
  indirection. A `run:` interpolation is now accepted only when it
  is exactly `github.event_name`, `github.sha`, `github.run_id`,
  `github.run_attempt`, `runner.os` or `runner.arch`, or in an
  Environment-bound job one of its existing per-job pins. Every key named `run`
  is read, so composite actions' `runs.steps` count, and each local action a
  workflow reaches is judged by the same allowlist (Environment-bound
  workflows' local actions still interpolate nothing). Pass any other value
  through step `env:` and read it as `"$NAME"`. The shipped workflows already
  comply.
- Close the remaining supply-chain checker residuals (#493). `env:` mappings may
  no longer bind any `LD_*` loader variable (`LD_AUDIT` included), and job and
  service containers may no longer set `options:` (whose `-e`/`--env`/
  `--env-file` would bind them for every step) or be computed, and their images
  must be pinned by `@sha256:` digest. Bash ANSI-C quoting (`$'...'`) is refused
  in every workflow scalar and reached local action, because it spells names by
  character code (`$'\x67'itforgeops`, `$'GITHUB_\x45NV'`) that no text rule
  decodes; escapes elsewhere are still stripped, so `GITH\UB_ENV` reads as
  `GITHUB_ENV`. `GITHUB_STATE` is refused anywhere, like `GITHUB_ENV`. The
  `apply-on-merge.yml` display-name exemption now covers only the `name:` of the
  workflow, a job or a step, not an action input or env value called `name`.
  Every action file under `.github/actions/` must be in the strict YAML subset,
  and its remote `uses:` are pinned from the parsed file in any key case. No job
  may run a local action after an `actions/checkout` of another ref or
  repository over the workspace root, and a local action may not make such a
  checkout. `.github/actions/**` is now a deployment input, a `security.yml`
  push path and code-owned, each required by the checker.
- Close supply-chain checker residuals (#487). A local action (`uses: ./...`)
  is no longer exempt and unread: every local reference must name, by a plain
  path, a composite action under `.github/actions/` with exactly one
  `action.yml` or `action.yaml`, reached through no symbolic link and inside the
  strict YAML subset, and each one a workflow reaches (also through another
  local action) is judged by that workflow's channel bans, protected names,
  `run:` interpolation rule and, in `apply-on-merge.yml`, binary pin. Any other
  local reference, including a local reusable workflow, fails closed. `env:`
  mappings at every level may no longer bind `BASH_FUNC_*`, `SHELLOPTS`,
  `BASHOPTS`, `PS4`, `LD_PRELOAD` or `LD_LIBRARY_PATH` (in any case), beside
  `ENV` and `BASH_ENV`. `apply-on-merge.yml` now reads every scalar outside the
  guarded Apply steps for the binary, including step and default `shell:`
  values and action inputs; only the pinned read-only `run:` lines and pinned
  display names may name it. The step with `id: load-bundles` in each apply job
  must be the one named `Load credential bundles`, and producer step ids compare
  without regard to case. The docs now name file-command paths discovered from
  the filesystem (`"$RUNNER_TEMP"/*/…`, `/proc/$$/fd`) as program-level, out of
  scope for text rules.
- Refuse a plugin config delete, or an update that moves its scope or target,
  when a proxy outside the plan references the plugin (#475). Ferrum Edge
  removes every association to a deleted plugin config, and every association
  but the target of a `proxy` or `global` one, and the plugin's `ETag` does not
  cover association rows, so a proxy that attached the plugin after the plan
  was silently detached. Apply now re-reads the namespace's `/backup`
  immediately before such a write and refuses it as `UnplannedPluginReference`
  when any referencing proxy is neither in the plan's live view, declared by
  the repository, nor the kept target; the namespace's remaining writes are
  withheld. A proxy that attaches the plugin between that read and the write
  is still detached: the gateway offers no association precondition, and only
  an Edge-side referenced-plugin guard inside the write transaction closes
  that window.
- Harden the trusted supply-chain checker. The strict workflow reader refuses
  folded block scalars (`>`, `>-`, `>+`) for every key except `if`: it joined
  folded lines with spaces where YAML keeps line breaks, so a folded `run:`
  could hide an env-file write behind a `#`. Every file in
  `.github/workflows/` must end in exactly `.yml` or `.yaml`. The required
  `security-cargo-audit` job is pinned by its parsed shape (job keys, every
  step, the exact trusted `run:` scripts; action commits and the Rust
  toolchain stay with their own rules), and `security.yml` may not set a
  workflow-level `env:` or `defaults:`, so a commented-out, skipped or
  swallowed audit command no longer passes. No job may be keyed or named like
  any required context (`state-guard-reject-state-edits` included) except that
  context's own job. Shipped workflows that folded a `run:` or `description:`
  now spell the same value on one line. Template repositories must rewrite
  their own folded scalars outside `if:` as literal (`|`) or one-line scalars;
  a copy with a customized `security-cargo-audit` job, a workflow-level `env:`
  or `defaults:` in `security.yml`, or an extra `security.yml` trigger (such as
  `workflow_dispatch`) now fails the checker too.
- Fail closed on ambiguous consumer verification 404s and remove unconditional update/delete methods.
- Complete the cargo-audit installer rotation to reviewed v2.87.22 commit
  `83ac0ad63c0167e6f06796fab0fce28db1bf3db0` after #465, retiring v2.87.20 while
  retaining cargo-audit 0.22.1, checksum verification and `fallback: none`.
- Pin the operator-held `FERRUM_VERIFY_PROBE_CONSUMERS` binding in both
  apply/promote Validate and Verify traffic steps and trusted live review,
  with `FERRUM_VERIFY_PROBE_CONSUMERS_BOUND: "true"` in Validate and review.
  The protected checker reads parsed workflow structure, including decoded
  YAML scalars, and refuses inherited/dynamic env sources, alternate bindings
  and shell rebinding. All protected operational workflows refuse whole or
  indexed GitHub context access, including computed env/path/output references
  that could inject `BASH_ENV`. In apply, the pinned credential-file hand-off
  is the only allowed `GITHUB_ENV` access. Validate must execute the pinned command
  unconditionally and propagate failure before either Apply mode. Changed
  job dependencies, nonblocking validation, reordered/extra inline mutations,
  alternate execution defaults and mutation conditions that bypass success
  are refused. Adversarial fixtures exercise both bypasses with the checker
  outside the candidate tree, and positive coverage retains the real pinned
  operations and safe step outputs (#453, #440).

- Release waits up to 900 seconds for pending or missing checks on the exact
  merged PR head, preserving source-bound required checks and lifecycle
  qualification. Every poll requires complete check-run history with consistent
  page counts and distinct, consistent run identities; passing CLI output cannot
  hide a missing newer retry (#459).
- Lifecycle admin and data-plane requests share a transport boundary that
  refuses all redirects, permits credentials only over HTTPS or HTTP to a
  literal loopback IP, and bypasses environment proxies for plaintext
  loopback. This covers both out-of-band admin helpers and consumer traffic
  probes without changing the gateway's conditional-write assertions.
- Incremental `apply` no longer overwrites or deletes a row from a stale plan.
  The plan comes from the `/backup` read before credential allocation and
  delivery, so every `PUT` or `DELETE` of an existing row (a modify, a delete,
  a pending-create, ambiguous-create or adoption ownership assertion, and a
  proxy update after scoped-plugin writes) is now conditional: apply reads the
  row with `GET /<kind>/{id}`, refuses it when it gained, lost or changed its
  `api_spec_id` or changed content since the plan, and sends the write with
  `If-Match` on the strong `ETag` Ferrum Edge v0.9.6+ returned. Edge refuses a
  row changed after that read with `412`, atomically with the write. A refusal
  is a per-resource error and withholds every later write in that namespace
  (its deletes are deferred and adoption is skipped); the run exits non-zero.
  A delete whose row is already gone is not sent. When the read differs from
  the plan only because `/backup` normalizes rows the read returns as stored,
  a `/backup` taken after the read settles it, so such a row is not refused
  forever. Consumers use `GET /consumers/{id}/verification` to compare complete
  credential evidence and row tags against the original plan, including hidden
  credential changes that `/backup` cannot show. A proxy read after
  this run's plugin writes ignores only the associations to plugin configs
  this run wrote, so a plugin someone else attached is never detached, and a
  scoped plugin can move off a proxy deleted in the same apply. A `412` that
  answers a retried `PUT` whose earlier attempt committed, shown by a re-read
  of the desired row, counts as applied. A cached read stops the run, and so
  does a read without a strong `ETag` (`ConditionalWriteUnavailable`), since
  an older gateway would ignore `If-Match`. An ambiguous create whose readback
  finds the declared content under an `api_spec_id` no longer claims that
  row. A new `conditional-overwrite` lifecycle scenario certifies the
  gateway's tags and `412` and an apply through them for every overwritten
  kind (GHSA-fh5w-5x4f-86gh).
- The admin client sends its bearer token, and the resolved credentials in
  request bodies, over cleartext `http://` only to a literal loopback IP
  (`127.0.0.0/8`, `::1`), never a hostname such as `localhost`. Every admin
  request retains the parsed, checked target through request construction,
  and the client refuses to build for a remote `http://` gateway or embedded
  URL credentials. HTTPS clients also enforce HTTPS at send time. Plaintext
  loopback clients bypass environment proxies, which could otherwise forward
  credentials to a remote host. `FERRUM_ALLOW_INSECURE_HTTP=true` no longer
  makes a remote cleartext gateway usable (CodeQL alert #298, PR #450).
- Capture one bounded, regular-file data snapshot for the cargo-audit gate's
  manifest, source reachability, Cargo graph, audit and independent yanked
  checks (#454). Original-file replacements can no longer redirect Cargo or
  split the checks across different lockfiles. Refuse symlinked source
  directories/files, special files, oversized source trees and local path
  dependencies. Check RSA reachability with all features and all targets,
  including optional direct RSA paths; hosted regressions cover a real offline
  Cargo graph, deterministic replacements and dangerous source inputs.
- Fail the cargo-audit gate closed when yanked-package verification cannot
  complete (#455). Independently verify every locked crates.io version's
  checksum and explicit yanked status against fresh sparse-index records;
  cargo-audit 0.22.1's JSON and exit status can otherwise omit an index or
  package-lookup failure. Reject workspace redirection for this single-package
  repository so Cargo's effective graph uses the audited root lockfile, and
  validate both bounded, regular-file Cargo inputs before any content read or
  Cargo invocation (#454). Isolate `HOME` alongside `CARGO_HOME` while keeping
  the runner's trusted rustup toolchain store. Complete-gate regression tests
  cover unsafe inputs, workspace redirects and incomplete index evidence.
- The cargo-audit policy gate no longer runs `cargo` from the candidate
  checkout (#448). `cargo tree` and `cargo audit` run from a fresh temporary
  directory with a fresh `CARGO_HOME`, take captured copies of the candidate's
  `Cargo.toml` and `Cargo.lock` through `--manifest-path` and `--file`, and drop
  inherited `CARGO_*`, `__CARGO_*`, `RUSTUP_TOOLCHAIN`, `RUSTC_BOOTSTRAP` and rustc
  wrapper variables. A pull request's
  `.cargo/config[.toml]` aliases or `[env]`, `.cargo/audit.toml` ignore list or
  advisory-database settings, and `rust-toolchain[.toml]` therefore cannot
  change the audit verdict or the RSA dependency-path check; the gate lists
  the candidate files it ignored. A missing or symlinked `Cargo.lock` or
  `Cargo.toml` is refused, and so is a temporary directory inside the
  checkout or below cargo or rustup configuration. Local runs of the checker
  therefore re-download the index, crates and advisory database each time
  and use the rustup default toolchain, not `rust-toolchain.toml`.
- New `supply-chain-policy.yml` reports a `trusted-supply-chain-policy` check
  whose definition the pull request under review cannot edit. It runs on
  `pull_request_target`, checks out the pull request's head as data, and runs
  only the protected branch's checker under `python3 -I` with `--root`, with
  `contents: read`, no secrets and a 10-minute timeout.
  `check_supply_chain.py`:
  - before reading anything, refuses a symlink in the judged tree that is
    absolute, whose target passes through another symlink or climbs above the
    tree root (followed component by component), that resolves outside the
    tree or does not resolve, any special file, and a `--root` that is itself
    a link;
  - requires every workflow to be in a small YAML subset, read by a strict
    stdlib reader before any rule runs. Anchors, aliases, tags, explicit and
    merge keys, quoted keys, flow mappings, an indented root, tabs, markers,
    directives and Unicode line breaks are refused. Block scalars and flow
    sequences are accepted only for listed keys;
  - pins every non-comment line of the new workflow except the
    `actions/checkout` commit;
  - refuses, on the parsed structure, any other job keyed or named
    `trusted-supply-chain-policy`, a computed job display name, and
    `checks`/`statuses` write (or `write-all`) in any workflow.

  The bootstrap now writes the new context alongside
  `security-supply-chain-policy` and binds every required context to the
  GitHub Actions app (`integration_id` 15368). The settings audit warns until
  the `main` ruleset requires the new context. It fails when
  `trusted-supply-chain-policy` or `state-guard-reject-state-edits` is
  unbound, so it is red after this merges until the operator re-runs the
  bootstrap, and it warns for the other unbound contexts. The release gate
  requires a reported result to pass. Add the context to the ruleset after
  this change merges (`docs/github-launch-controls.md`, "Switching the
  supply-chain policy check"). The `security-supply-chain-policy` job stays,
  unchanged, until a later change retires it (GHSA-x5m2-4555-q4cr).
- Upgrade note for repositories made from this template: every workflow in
  `.github/workflows/`, including your own, must now fit the YAML subset
  above, or the supply-chain policy check fails. Common forms to rewrite
  include `permissions: {}`, bracketed lists other than
  `branches`/`tags`/`paths`/`types`/`needs`/`workflows` (for example a
  matrix `environment: [staging, prod]` or `runs-on: [self-hosted, x]`),
  anchors and aliases, a multi-line plain `if:`, and `|2` block scalars. Use
  block style instead. The violation names the file and line.
- A queued rotation whose protected branch moved first prints a
  rotation-specific notice: the freshness guard's refusal text is written for
  apply, but no apply reschedules a rotation, so dispatch it again from the
  current head.
- Traffic checks can no longer spend arbitrary credentials from the
  environment's bundle (GHSA-8mhw-ghx8-9m63). A `slot:` header in
  `.gitforgeops/smoke.yaml` must name a Consumer credential secret slot
  (`<namespace>/<consumer-id>/<credential-type>/<field>` with a built-in type;
  plugin-config, service-discovery and identity slots are refused at load) on a
  `GET` or `HEAD` check. `verify` honours the slot only when it is a brokered
  `${gh-env-secret:...}` secret of a Consumer that a repository administrator
  lists in the new `FERRUM_VERIFY_PROBE_CONSUMERS` GitHub Environment variable
  (comma-separated `<namespace>/<consumer-id>`) **and** that the environment's
  desired configuration labels `gitforgeops/verify-probe: "true"`. The variable
  is the authorization, because no change to `resources/` or `.gitforgeops/`
  can change it (the protected supply-chain checker pins the workflow
  bindings, #453); the label lives in `resources/` and authorizes nothing
  alone. With the variable unset or empty, every check that sends a slot is
  refused; a malformed entry (anything
  but exactly one `/`) is an error. Anything else exits 1 before the bundle is
  read or any request is sent, and the runner (including `runner::run_check`)
  receives only the authorized values, never the bundle. `validate`, `plan` and
  `apply` refuse a slot whose Consumer is missing, unlabelled, outside the
  environment's own declared `namespace_filter` or, when the variable is
  visible to the run, unlisted, before anything changes; `review` reports it
  as `invalid-smoke-checks` and lists each check's header, slot and Consumer
  and every labelled Consumer, by name only. Steps bound to the environment
  also set `FERRUM_VERIFY_PROBE_CONSUMERS_BOUND: "true"`; there an unset, blank
  or malformed variable refuses a slot-sending check exactly as `verify` does,
  and `review` reports it as the separate `probe-consumer-allowlist` blocker
  for a repository administrator, not the pull request author. Without the
  marker an unset list is only "not visible". `apply-on-merge.yml` binds
  `vars.FERRUM_VERIFY_PROBE_CONSUMERS` into both `Validate` steps (with the
  marker) and both `Verify traffic` steps, and `trusted-pr-review.yml` into the
  live review (with the marker).
  `Host`, forwarding (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via`),
  method-override (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`), hop-by-hop and framing headers are refused in every
  check. Breaking: `smoke.yaml` is now `version: 2`; a `version: 1` file (or
  one with no `version`) that names a slot is refused so every slot is
  reviewed again. Create a dedicated, low-privilege probe Consumer, label it,
  list it in `FERRUM_VERIFY_PROBE_CONSUMERS` for each environment, and point
  slot checks at it.
- Traffic-check budgets are bounded (GHSA-p95x-q89j-hrhv). `attempts` is at
  most 10, `timeout_secs` at most 60 and `retry_backoff_ms` at most 30000; an
  environment declares at most 50 checks, and their worst case together (every
  attempt timing out, plus backoff) is at most 15 minutes. `validate`, `plan`
  and `apply` refuse a file over any bound before anything changes, and
  `review` reports it as `invalid-smoke-checks`. `verify` holds the run to that
  worst case plus 30 seconds and reports an interrupted or unstarted check as
  `TIMEOUT`, never a pass. Both `Verify traffic` steps in `apply-on-merge.yml`
  carry a step-level `timeout-minutes: 20` backstop; a step timeout fails only
  the step, so the ledger commit still runs.
- `FERRUM_GATEWAY_URL` and `FERRUM_VERIFY_BASE_URL` are GitHub Environment
  secrets, so no diagnostic echoes them any more (GHSA-pp23-79rj-gp54).
  Transport-validation errors report only the variable name — never the
  scheme, host, port or path — and the `GITHUB_ACTIONS` refusals no longer
  name the remote host. The admin HTTP client strips the request URL from
  `reqwest` failures (`without_url`) before formatting them, so a connection
  or timeout error no longer carries `for url (…)`, and a refused 3xx
  redirect is described only by how its `Location` relates to the configured
  base (same origin and a different path, a changed scheme, or another
  origin) rather than echoed — a normalized Location would evade GitHub's
  exact-value masking. `EnvConfig`'s and `ExportEndpoint`'s `Debug` output
  redact both URLs.
- Plugin-config credential slots now include the plugin type:
  `<ns>/<plugin-id>/@plugin/<plugin_name>/config/<path>` replaces
  `<ns>/<plugin-id>/@plugin-config/config/<path>`. A plugin that keeps its id
  and config path but changes `plugin_name` no longer resolves the previous
  type's stored secret. While the bundle still holds a slot of another type
  under that id, the change is a credential slot remap: `apply` and
  `export --materialize` refuse, and `plan` and `review` report it as
  blocking. `rotate` publishes Consumers only and never resolves a plugin
  config, so it is unaffected. Bundle keys in the old type-less form are never
  looked up.
  A declared plugin with the same id refuses on them until each value is
  reseeded under its typed slot (only if it was issued for that type) and the
  old key is removed. Import, diff and review masking, validator stand-ins and
  output scrubbing use the typed slot (GHSA-j6xj-prxm-wp2q).
- `rotate.yml` binds a queued rotation to the revision it was dispatched from.
  After taking the shared `ferrum-apply-<env>` lock and refreshing onto the
  current head of `main`, its freshness guard now also runs the
  trigger-pinned `deployment_scope.py classify`, as apply does. A rotation is
  refused before it builds anything, loads a credential bundle or writes a
  secret when a later merge changed a deployment input; apply's own ledger
  commits and other inert changes do not refuse it. Re-dispatch a refused
  rotation from the current head. `check_supply_chain.py` now requires the
  binding in every reconciling job of every freshness-guarded workflow, not
  only apply (GHSA-xwxm-vjgq-mxhj).
- The `security-supply-chain-policy` job runs the protected-branch checker
  under `python3 -I`, so no module in the pull request's checkout can load
  before the trusted policy. `check_supply_chain.py` requires the isolated
  invocation, exactly once, and rejects `PYTHONPATH`, `PYTHONSTARTUP` and
  `PYTHONHOME` in `security.yml`. `docs/github-launch-controls.md` now states
  that, until the required check moves to a workflow whose definition comes
  from the protected branch, a green result also depends on reviewing workflow
  changes (GHSA-x5m2-4555-q4cr).
- Repin the Debian Trixie runtime image to the current multi-architecture index.
  Keep the reviewed libpcre2-8-0 10.46-1~deb13u3 update because the published
  Trixie package index still lists the pre-fix u2 version; remove it after the
  base's installed package metadata confirms the fix is already present.
- Fail closed on HTTP passthrough proxies: Ferrum Edge rejects passthrough on
  non-stream proxies and rejects it with `frontend_tls: true`, so GitForgeOps
  does not count their HTTP authenticators. Set `passthrough: false` and
  terminate TLS at the gateway. Conditional-auth exemptions also refuse
  passthrough proxies.
- `require_auth_plugin`, the security audit and the shared auth-coverage
  classification no longer count an authenticator that carries a `trigger` as
  authentication for any protocol. A trigger limits the requests the gateway
  runs the authenticator on, and repository data cannot prove it matches every
  request. A proxy now needs an authenticator without a trigger on every
  protocol its listener serves, including when a scoped instance with a trigger
  replaces an unconditional global one. An intentionally public route needs
  the code-owned conditional-auth exemption. Breaking-change detection still
  treats a conditional authenticator as running. `require_ai_guardrails` also
  refuses conditional guardrails unless an unconditional enforcing guardrail
  is effective.
  `apply` evaluates policy before the state lock on the unresolved document,
  as the security audit sees it, and checks again after API credential
  resolution (GHSA-92v7-rq7m-pxfq).
- Neutralize both GitHub Actions workflow-command syntaxes in terminal output.
  Fenced validator diagnostics and resource IDs could reach stdout with `::`
  at the start of a line or the legacy `##[command]` form anywhere in a line,
  letting resource data forge annotations, add masks, fold logs, or suppress
  later output with `stop-commands`. Shared diagnostic sanitization now breaks
  both forms for validate, plan, apply and review terminal output, while the
  Markdown sent to the GitHub comment and step summary keeps readable text
  (GHSA-955f-64c5-hvfx).
- Local runs refuse a symlinked `.gitforgeops` or `overlays` directory, not
  only a symlinked leaf: repository configuration and overlay reads check every
  directory a relative path names (GHSA-hfxp-g32w-pf8f).
- `openapi_validator` `bypass.header_present` values (shared secrets that skip
  OpenAPI request validation) and `ai_semantic_firewall`
  `privacy.snippet_hash_salt` are classified as plugin-config secrets: import
  brokers them into the migration bundle, a literal value blocks apply, diff
  and review mask them, and the scrubber registers them (GHSA-5p93-qfr5-m7m9).
- `check_agent_setup.py` walks `.agents`, `.claude`, `.github`, `AGENTS.md` and
  `CLAUDE.md` before reading anything and refuses links that leave the tree,
  dangling links, special files and a symlinked root (#727).
- The override Git CVE tripwire pins the merge-base hex check and the bundled
  auditor's one `gh` call with exact occurrence counts and bans Python
  indirection (`getattr`, `eval`, `exec`, `__import__`, `importlib` and
  similar). The Dockerfile's override Git assessment carries a review-by date
  that the daily base-image pin canary enforces (#673).
- `chrono` is no longer a dependency (RUSTSEC-2026-0543: chrono is
  unmaintained; #736). The four things it did (reading the clock, Unix seconds
  for JWT claims, ordering RFC 3339 stamps, and the resource `created_at` /
  `updated_at` fields) move to `src/timestamp.rs`, which is built on the
  standard library. `chrono` and its nine platform crates leave `Cargo.lock`.
  Every serialized timestamp keeps its exact bytes: resource timestamps are
  still UTC with a `Z` and a 0, 3, 6 or 9-digit fraction. The state file's
  `last_applied_at`, `last_rotated` and `recorded_at`, and the apply lock's
  `created_at`, still end in `+00:00`.
