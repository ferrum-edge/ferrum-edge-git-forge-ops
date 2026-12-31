# CLI and configuration reference

Commands, exit codes, environment variables, secrets and review output for
`gitforgeops`. Setup lives in the [README](../README.md) and the
[Quickstart](quickstart.md).

Configuration comes from three places:

1. **`.gitforgeops/config.yaml`, `policies.yaml`, `smoke.yaml`** — committed.
2. **GitHub Environment Secrets** — gateway targets and credentials, per
   environment.
3. **Process environment variables** — runtime settings, mostly for local use.

## Commands

Global flags: `--env <name>` (falls back to `FERRUM_ENV`, then
`default_environment`, then the only environment), `--allow-credential-slot-remap`,
`--allow-empty-namespace`. `--version` / `-V` prints the package version.

```
gitforgeops validate [--format text|json|github|github-annotations]
gitforgeops diff     [--exit-on-drift] [--format text|json]
                     [--fingerprint-baseline PATH] [--write-fingerprint-baseline PATH]
                     [--force-baseline] [--accept-unverified-secrets]
gitforgeops plan     [--format text|json]
gitforgeops apply    [--auto-approve] [--allow-large-prune] [--confirm-api-spec-deletion]
gitforgeops export   [--output PATH] [--materialize] [--encrypt-to GH_LOGIN] [--no-mesh]
gitforgeops import   (--from-api | --from-file PATH) --output-dir DIR
                     [--credential-bundle-output PRIVATE_PATH]
                     [--accept-unknown-field NAME]...
                     [--allow-plaintext-plugin-config PLUGIN_NAME]...
gitforgeops review   [--pr N] [--require-live] [--fail-on-blockers]
gitforgeops verify   [--format text|json]
gitforgeops doctor   [--format text|json] [--scope local|github|gateway|all]...
                     [--repo OWNER/REPO] [--state-writer-app-id N]
gitforgeops envs     [--format json|text] [--include-scopes]
gitforgeops version  [--format text|json]
gitforgeops rotate   --consumer ID --credential PATH [--namespace NS] [--recipient GH_LOGIN]
```

| Command | Does |
|---|---|
| `validate` | Loads and assembles the tree, checks namespace scope, resolves credential placeholders and runs `ferrum-edge validate` (and the mesh validator when mesh resources exist). It also reports an environment pair `<env>` / `<env>-mesh` that would publish to one file ([Shared output files](#shared-output-files)). It does **not** run the security audit or policy checks; use `plan` for those. `--format github` is an alias for `github-annotations`; for `json`, see [`validate` JSON output](#validate-json-output). |
| `diff` | Compares desired state with the live gateway: `GET /config/export` with `FERRUM_ADMIN_JWT_VIEWER_SECRET` when it is set, otherwise `GET /backup` with the admin credential. See [Viewer-credential drift reads](#viewer-credential-drift-reads). |
| `plan` | Shows what `apply` would do, and exits non-zero for every offline reason `apply` would refuse. |
| `apply` | Reconciles the gateway (api mode) or writes the assembled files (file mode). In api mode it only prints a preview unless you pass `--auto-approve`; see [Apply preview](#apply-preview). |
| `export` | Writes the assembled document; `--materialize` resolves placeholders, `--encrypt-to` age-encrypts the result, `--no-mesh` skips writing or retracting the standalone mesh document. |
| `import` | Turns a live gateway or backup file into a resource tree. See [Adopting an existing gateway](../README.md#adopting-an-existing-gateway). |
| `review` | Renders (and with `--pr`, posts) the PR review comment. |
| `verify` | Runs the environment's declared traffic checks. See [Staged promotion](promotion.md). |
| `doctor` | Read-only readiness diagnosis. See [Setup doctor](../README.md#setup-doctor). |
| `envs` | Lists declared environments as JSON for CI matrices; `--include-scopes` adds each environment's namespace and monitoring scope. |
| `version` | Package version and build-time Git commit and `git describe` (`unknown` when built without `.git`). |
| `rotate` | Rotates one Consumer credential slot. See [Rotation](credential-broker.md#rotation). |

### Exit codes

| Command | Codes |
|---|---|
| all | `0` success (including `--help` and `--version`), `1` error or blocking finding, including a usage error such as an unknown flag or subcommand |
| `apply` without `--auto-approve` | `0` when it only prints a [preview](#apply-preview), whatever the preview lists; `1` when it fails before the preview is complete |
| `diff --exit-on-drift` | `0` in sync, `2` drift, `6` no alerted drift but fingerprinted secrets unverified with no baseline supplied (viewer credential), `1` the check could not complete |
| `verify` | `0` all checks passed, `4` a check failed, `5` no checks declared (skipped), `1` could not run |
| `doctor` | `0` nothing blocking, `3` something blocking, `1` the diagnosis itself failed |

`diff --exit-on-drift` counts as drift: managed resources added, modified or
deleted, and unmanaged resources, each as enabled by
`ownership.drift_alert_on`, plus any API-spec ownership conflict, which cannot
be muted. With `--fingerprint-baseline`, a declared resource's secret that
changed since the baseline counts as a managed modification.

`--exit-on-drift` exits `1` when the read cannot support the result:

- **Cached read** (`X-Data-Source: cached`): always `1`, whether or not drift
  was seen, because the snapshot may be stale. Nothing overrides this.
- **Unverified secrets on a fresh read** (viewer-credential path): the viewer
  cannot compute a secret's fingerprint, so only a fingerprint baseline can
  verify it. Every declared Consumer counts here, because its
  hidden-credentials fingerprint can only be checked against a baseline.
  - Drift found: `2`, as usual. The drift is real; unverified secrets only
    undermine a "no drift" claim.
  - No drift found, and no baseline was supplied (or it only lacks an
    incremental entry: a namespace or a resource not yet recorded): `6`
    ("in sync, secrets unverified"), because "in sync" cannot be claimed, yet
    every field the read could compare matched. It is distinct from `0`, `2`
    and `1` so scheduled monitoring can report it as a warning rather than a
    failed check. `--accept-unverified-secrets` returns `0` instead. A refused
    `--write-fingerprint-baseline` in the same run still exits `1`.
  - No drift found, but `--fingerprint-baseline` was supplied and could not
    verify secrets — the file is missing, the gateway's fingerprint key changed
    since it was recorded, or a recorded namespace came back incomplete. The
    verification control the operator set up failed, so the run exits `1`
    (never `6`). `--accept-unverified-secrets` still returns `0`.
- **Whole values fingerprinted around a secret** (viewer-credential path):
  Edge fingerprinted a value that only *contains* a secret (for example a
  plugin `headers` map holding an API key), and its non-secret contents were
  not compared. Drift found elsewhere: `2`. No drift found: `1`, and neither
  a baseline nor `--accept-unverified-secrets` changes that. JSON reports them
  as `secret_fingerprints.masked_ancestor_fields` with `authoritative: false`.

In JSON output, `in_sync` is `true` only when nothing differs, every declared
secret is verified, no whole value was fingerprinted around a secret, and the
read was not cached. The `/backup` path has none of these.
`--fingerprint-baseline`, `--write-fingerprint-baseline`, `--force-baseline`
and `--accept-unverified-secrets` are refused there (exit `1`), since they only
apply to the export.

### Apply preview

`apply` never asks a question. Without `--auto-approve`:

- **api mode** prints the changes, adoptions, refused namespaces and credential
  slots an apply would handle. It changes no resource and allocates no
  credential. A complete preview exits `0`, even when it lists a refused
  namespace or says that apply would stop before any write. A pipeline that must
  deploy has to pass the flag;
- **file mode** writes the files, because there is no live gateway to compare
  with. Only when a credential slot needs allocation does it print a preview,
  write nothing and exit `0`.

Every `apply`, a preview included, removes a file that an earlier run left at
`FERRUM_CREDS_JSON_OUTPUT_FILE` as soon as it has resolved the environment. An
invalid timeout, or an environment that `.gitforgeops/config.yaml` does not
declare, stops the run before that and leaves the file. After a later error, such
as a blank `GITFORGEOPS_ACTOR` or a resource that does not load, it is gone.

Everything that fails before the preview is complete still exits `1`: a tree
that does not load, an error-severity security or policy finding, a missing
required credential, a validation failure, or a gateway that cannot be read or
answers from its cache. Use `plan` for a preview that exits `1` on
[blockers](#plan-blockers). The bundled workflows always pass `--auto-approve`.

### Shared output files

The workflows publish the mesh document of `<env>` and the gateway document of
an environment named `<env>-mesh` to the same `assembled/<env>-mesh.yaml`.
`apply-on-merge.yml` refuses an apply that would replace the other environment's
document. `validate` reports such a declared pair earlier:

- an **error** (exit `1`) when `FERRUM_GATEWAY_MODE=file` is set and the file
  holds the other environment's document. That apply would be refused now;
- a **warning** when that may happen but the environment's mode is not given, as
  in a pull-request job, or when the file does not exist yet. Committed files
  alone never cause an error, because they may be left over from an earlier
  mode;
- nothing when `FERRUM_GATEWAY_MODE=api` is set, when `<env>` neither declares
  nor has published mesh policy, when either environment has a
  `.state/<env>.json` but no file at `assembled/<env>.yaml` (it was applied in
  API mode), or when the validated environment already holds the file (the other
  one's `validate` reports it).

`--format json` adds `output_files`, a list of `{severity, message}`, only when
there is something to report. An error there makes the command exit `1` but
leaves `success` and the validators' own results as they were.

### `validate` JSON output

The shape of `validate --format json` depends on whether the environment
selects mesh resources:

| Top-level keys | Without mesh | With mesh |
|---|---|---|
| `success` | the gateway validator's result | `true` only when both validators passed |
| `exit_code`, `stdout`, `stderr` | the gateway validator's | not present |
| `gateway`, `mesh` | not present | one object each, with `success`, `exit_code`, `stdout` and `stderr` |

A script that reads `.exit_code` or `.stderr` therefore gets `null` as soon as
the first mesh resource is added. Read `.success`, which is present in both
shapes, or use the exit code of the process, which also covers `output_files`
errors and the failures that print no JSON, such as a missing validator binary.

Both shapes also have these top-level keys:

- `namespace`: the namespace filter, or `null`;
- `desired_count`: selected resources, mesh fragments included;
- `on_disk_count` and `on_disk_namespaces`: resources in the tree before the
  filter, and their namespaces;
- `live_count` (`null`), `live_namespaces` (`[]`) and
  `live_filter_matched_nothing` (`false`): shared with `diff` and `plan`.
  `validate` reads no gateway, so they never hold anything else;
- `empty_namespace_filter`: `null`, or `error` or `warning` when the filter
  selects nothing from a tree that has resources. Then
  `empty_namespace_filter_message` holds the reason. An `error` also marks the
  gateway document as failed, whatever its validator said: `success` is `false`
  and `exit_code` is `1`. See [Namespace filters](#namespace-filters).

`output_files` appears only when [Shared output files](#shared-output-files) has
something to report.

### `plan` blockers

`plan` and `apply` share one blocker computation (`src/verdict.rs`), so a clean
`plan` never promises an apply that deterministically fails. `plan` exits `1`
and prints an `=== Apply Blockers ===` section for:

- gateway or mesh validation failing or not running;
- an error-severity [security finding](policies.md#security-audit);
- an error-severity policy violation with no verified override;
- an `alloc=require` slot with no bundle value;
- an unacknowledged credential slot remap;
- pending allocation without `FERRUM_GH_PROVISIONER_TOKEN`
  (`provisioner-token`) or `GITHUB_REPOSITORY` (`provisioning-repository`);
- gateway and mesh file outputs resolving to one file
  (`publication-path-collision`);
- a `.gitforgeops/smoke.yaml` that does not load, or names a slot `verify`
  would refuse (`invalid-smoke-checks`);
- a check that sends a slot while `FERRUM_VERIFY_PROBE_CONSUMERS` is malformed
  in any run, or unset/blank in an environment-bound run
  (`probe-consumer-allowlist`, a repository administrator's fix);
- a live comparison finding declarations that collide with API-spec-owned
  rows;
- a live comparison finding a change that incremental apply cannot make
  without leaving a proxy unguarded between two writes
  ([Guarded routes](apply.md#guarded-routes)).

Warnings never block. Gates that need a live gateway (the large-prune
threshold, a cached backup, per-resource write failures) cannot be decided by
a preview and are not included. Overrides are evaluated exactly as in `apply`;
without a PR every blocker stands.

`review` computes the same verdict and always shows it, but exits `0` by
default. `review --fail-on-blockers` (or
`GITFORGEOPS_REVIEW_FAIL_ON_BLOCKERS=true`) makes it exit `1` on every blocker
above except the two that need the live comparison
(without a credential bundle, `alloc=require` slots are left to `apply`, as
the verdict says);
`--require-live` makes it exit non-zero when the live comparison or the PR
comment fails. The bundled workflows use `--require-live` for trusted live
review and leave static review as comment output.

### Namespace filters

`FERRUM_NAMESPACE` (or an environment's `namespace_filter`) limits a run to one
namespace. `validate`, `plan`, `diff`, `apply` and `export` refuse a filter
that selects no desired resources while the tree is not empty (exit `1`,
naming the namespaces on disk; `export` writes nothing). `--allow-empty-namespace`
turns that into a warning for one run; there is no environment variable for
it. `review` reports the same selection as a warning on stderr and in the PR
comment, and keeps its exit code. In file mode, `plan` and
`apply` refuse an ad-hoc filter that would drop resources from the
document-wide file (`narrowed-file-publication`); set `namespace_filter` on the
environment instead.

API import needs a namespace filter and imports one namespace at a time, with
a JWT scoped to it.
File import (`import --from-file`) publishes the whole document, so under a
namespace filter it refuses a document that contains any other namespace,
before writing the tree or a credential bundle. Import a single-namespace
backup, or clear the filter for that import.

### Credential recipients

`rotate --recipient`, `export --encrypt-to` and `GITFORGEOPS_ACTOR` (during
`apply`) must be a GitHub login: an alphanumeric character followed by up to
38 alphanumerics or hyphens, or a `[bot]` login. They are checked before any
state, bundle or network access. An unset `GITFORGEOPS_ACTOR` means no
recipient; a set but blank one is an error.

## GitHub Environment secrets

Set these per deployment environment (Settings → Environments, or
`gh secret set NAME --env <env>`):

| Secret | Required | Notes |
|---|---|---|
| `FERRUM_GATEWAY_URL` | api mode | Admin API base URL; must be `https://`. |
| `FERRUM_ADMIN_JWT_SECRET` | api mode | HS256 signing secret, at least 32 characters. |
| `FERRUM_ADMIN_JWT_VIEWER_SECRET` | api drift monitoring | The gateway's `FERRUM_ADMIN_JWT_VIEWER_SECRET`, at least 32 characters and different from the admin secret. `diff` then reads with it and never uses the admin secret. Required by the bundled drift workflow; see [Scheduled monitoring](#scheduled-monitoring). |
| `GITFORGEOPS_STATE_APP_PRIVATE_KEY` | yes | State-writer App private key. |
| `FERRUM_GH_PROVISIONER_TOKEN` | to allocate or rotate | App installation token (preferred) or fine-grained PAT with `Secrets: write` + `Environments: write`. |
| `FERRUM_ADMIN_JWT_ISSUER` | optional | `iss` claim; default `ferrum-edge`. |
| `FERRUM_ADMIN_JWT_ROLE` | optional | `role` claim; default `admin` (`viewer` and `operator` cannot do what GitForgeOps needs). |
| `FERRUM_ADMIN_JWT_AUDIENCE` | optional | `aud` claim; sent only when set. |
| `FERRUM_ADMIN_JWT_TTL_SECS` | optional | Token lifetime; default `3600`. Must fit the gateway's `FERRUM_ADMIN_JWT_MAX_TTL`. |
| `FERRUM_GATEWAY_CA_CERT` | optional | Private CA, base64 PEM. |
| `FERRUM_GATEWAY_CLIENT_CERT` / `FERRUM_GATEWAY_CLIENT_KEY` | optional | mTLS client pair, base64 PEM; both or neither. |
| `FERRUM_VERIFY_BASE_URL` | for traffic checks | Data-plane base URL for `verify`. |
| `FERRUM_VERIFY_PROBE_CONSUMERS` | when a check sends a `slot:` | An Environment **variable**, not a secret: comma-separated `<namespace>/<consumer-id>` of the probe Consumers a traffic check may spend. See [Probe credentials](promotion.md#probe-credentials). |
| `FERRUM_CREDS_BUNDLE[_N]` | written by the broker | Credential bundles, shards 0–15. See [Storage](credential-broker.md#storage). |

The JWT claim settings are optional to set, but when set they must match the
gateway exactly, or every admin call returns `401`. A blank secret means
"default", not "empty". The secret, issuer and audience are used byte for byte
(no trimming). `apply-on-merge.yml`, `rotate.yml` and `trusted-pr-review.yml`
bind all four claim settings. `drift-check.yml` binds the issuer, audience and
TTL but not the role, because its viewer tokens always carry the role `viewer`.
`materialize-file.yml` binds none, because it never calls the Admin API.

Minted tokens also carry an `ns` claim listing the namespaces the run touches.
It is omitted only when a run resolves no namespace. Through Ferrum Edge
v0.9.15, only gateways running with `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true`
read it. Edge v0.9.16 and later read it on every gateway; see
[Namespace-scoped admin tokens](#namespace-scoped-admin-tokens).

### Namespace-scoped admin tokens

Ferrum Edge v0.9.16 and later treat an admin JWT that carries an `ns` claim as
a tenant credential, whatever `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` says. The token
reaches the namespace-scoped routes for its claimed namespaces and a short
allowlist of global routes. Every other fleet-global route answers `403`.
Earlier releases give the same token full access. GitForgeOps works against
both without a new setting, and never switches to a token without an `ns`
claim to get around the boundary.

| Route GitForgeOps calls | Edge v0.9.16 and later, with an `ns` claim | GitForgeOps behaviour |
|---|---|---|
| `/backup`, `/restore`, `/batch`, resource CRUD, `/consumers/{id}/verification`, `/config/export` | Allowed for the claimed namespaces | Every request sends an `X-Ferrum-Namespace` inside the claim. |
| `GET /health` | Allowed. A token with an `ns` claim gets the tenant tier: `mode`, `admin_writes_enabled` and the `namespace` block, nothing fleet-wide | `rotate` reads the write state from the detailed tier (v0.9.15) or the tenant tier (v0.9.16 and later). |
| `GET /namespaces` | Allowed, filtered to the claim | Used for live-filter hints, the `doctor` entity-tag probe and the `doctor` token check. |
| `GET /cluster` | `403` (fleet-global) | Post-apply convergence and `doctor` report the cluster view as unavailable to a namespace-scoped credential. |

`GET /health` comes in three tiers. Edge v0.9.15 serves the detailed tier to
any valid admin JWT. Edge v0.9.16 and later serve the tenant tier to a token
with an `ns` claim. The minimal tier carries only `status` and `ready`. A gateway serves it
to an unauthenticated probe, to a token it does not accept for detail, and to
a namespace-scoped token when the build has no tenant tier. On the minimal
tier the write state is unknown. For a ready gateway (HTTP 200):

- `rotate` refuses before any broker or gateway write with
  `GatewayWriteStateUnknown`. Rotation publishes the new secret before its
  gateway write, so it never starts when the write state is unknown. The error
  names both causes: the gateway did not accept the token (check the signing
  secret and claims), or, for a token with an `ns` claim, the gateway has no
  tenant tier (upgrade it to a release that serves one).
- `apply` keeps its advisory preflight. It prints a warning with the same
  remedy and proceeds, and the first refused write reports the truth.
- `doctor --scope gateway` reports `gateway-writable` as `UNKNOWN`.

While Edge is not ready it answers `/health` with HTTP 503 and the same
tiered document, with `ready: false` and `status` set to `starting`,
`unavailable`, `draining`, or `degraded` when a listener failure withdraws
readiness. GitForgeOps treats that document as the gateway's answer and does
not retry it. It is recognized only as Edge v0.9.20 and later send it:
`application/json`, valid UTF-8, no duplicate keys, and exactly one tier's
shape. The minimal tier is exactly `status` and `ready`. The tenant tier adds
exactly `mode`, `admin_writes_enabled` and the `namespace` block. The detailed
tier carries an RFC 3339 `timestamp`, `mode`, `admin_writes_enabled`, the
`namespace` block, the `fips` metadata (its `mode`, `build_profile` and
`provider` labels within their documented sets, `certified` always `false`)
and the `cached_config` summary (exactly `{"available": false}`, or
`available: true` with `loaded_at` and both counts), and no `error` or
`message` key. An optional `database` block must be an object whose `status`
is `connected` or `disconnected`; no other optional diagnostic is validated. `mode` is one of Edge's operating
modes. The `namespace` block is exactly `active`, `serving_scope` and
`data_plane_single_namespace`, and `serving_scope` is the one Edge derives
from `mode`: `single-namespace-data-plane` for `database`, `file`, `dp` and
`mesh`, `control-plane` for `cp`, and `no-data-plane` for `node_agent`.
`data_plane_single_namespace` is true exactly for a single-namespace data
plane. Of the fields checked here, only `namespace.active` may be `null`: it is
`null` on a control plane or node agent, and in the tenant tier also when the
token cannot address the namespace the data plane routes. No other checked
field may be `null` or wrongly typed. Any other 503, including an
HTML maintenance page, unrelated JSON or `status: ok`, is not Edge's answer,
and is retried by HTTP status like any other 5xx read:

- `doctor --scope gateway` reports `gateway-reachable` as `PASS` and adds
  `gateway-ready` as `FAIL` (exit `3`), because the gateway itself says it is
  not serving. The write state and the token are still checked as on a ready
  gateway. A 503 without Edge's document fails `gateway-reachable` with a
  message that says something other than the gateway answered, and leaves
  `gateway-token` `UNKNOWN`.
- `apply`'s preflight still refuses on an explicit `admin_writes_enabled:
  false` or a read-only mode in the 503 document. Otherwise it warns that the
  gateway is not ready and proceeds.
- `rotate` refuses before any broker or gateway write: `GatewayReadOnly` when
  the document refuses writes, and otherwise an error naming the not-ready
  status. That includes a minimal-tier 503, which is not
  `GatewayWriteStateUnknown`.

`doctor --scope gateway` mints the token the environment's runs send: its
`ns` claim is the namespace list `apply`, `plan`, `review` and `diff`
reconcile. With a namespace filter that is the filter. Without one it is the
owned namespaces in exclusive mode, and the declared and previously managed
namespaces in shared mode, so an unfiltered environment is probed with a
namespace-scoped token too. The claim is omitted only when a run would resolve
no namespace. A `403` from `GET /cluster` to a namespace-scoped token is not
taken as a rejected token, because a gateway that bounds `ns` tokens and an
intermediary that blocks `/cluster` both answer that way: the token is proven
on `GET /namespaces`, and `gateway-cluster-view` is `SKIP` with the reason. To read cluster state, use a separate operator
credential outside GitForgeOps. Do not widen the environment's token.

`SETTINGS_AUDIT_TOKEN` (Administration: read and Environments: read; also
Actions: read on a private or internal repository, and Secrets: read where
release publishing is enabled) belongs to the separate `settings-audit`
environment, never to a deployment environment or the repository.
`DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` belong to the `release`
environment, never to the repository or organization. See [GitHub launch controls](github-launch-controls.md).

## GitHub Actions variables

| Variable | Default | Meaning |
|---|---|---|
| `GITFORGEOPS_STATE_APP_ID` | — | Numeric id of the state-writer App. Required for apply and rotate. |
| `FERRUM_GATEWAY_MODE` | `api` | `api` pushes through the Admin API; `file` writes assembled YAML. Other values fail the workflow preflight. |
| `GITFORGEOPS_RELEASE_ENABLED` | unset | Set to `true` to let `release.yml` publish from a repository other than upstream. Its Docker Hub credentials are then secrets of the `release` environment, never repository secrets, and the settings audit checks that. |
| `DOCKERHUB_IMAGE` | `ferrumedge/ferrum-edge-git-forge-ops` | Docker Hub target for `release.yml`. |

The bundled workflows also pass these optional settings to the CLI. Set them as
variables of the GitHub Environment, or of the repository to cover every
environment. An unset variable keeps the default from
[Environment variables](#environment-variables).

| Variable | Read by |
|---|---|
| `FERRUM_ALLOW_UNKNOWN_FIELDS` | apply, drift check, trusted PR review, `rotate.yml`, `materialize-file.yml`, and `validate-pr.yml` and `edge-main-drift.yml` (a repository or organization variable, because they bind no GitHub Environment) |
| `FERRUM_GATEWAY_CONNECT_TIMEOUT_SECS`, `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS`, `FERRUM_GATEWAY_MAX_RETRIES` | api-mode apply, drift check, trusted PR review, `rotate.yml` |
| `FERRUM_GITHUB_CONNECT_TIMEOUT_SECS`, `FERRUM_GITHUB_REQUEST_TIMEOUT_SECS` | apply, trusted PR review, `rotate.yml`, `materialize-file.yml` |

With `monitoring.unattended: true` the drift check binds `<env>-monitor`, so a
variable of `<env>` does not reach it: set the variable there too. By default
GitHub passes no variables to a pull request from a fork, so `validate-pr.yml`
keeps the default there. A private repository can be set to pass variables
to such pull requests; then the variable counts there too.

## Gateway write requirements

API writes need conditional-write support from the gateway: a strong `ETag`
and `If-Match` for incremental overwrites, complete
`GET /consumers/{id}/verification` evidence for Consumer writes, coherent
`GET /backup?conditional=true` snapshots for full replacement and API import
(restore sends the original namespace `If-Match`), and `expected_proxy_ids` on
PluginConfig updates and deletes. A missing capability the client can detect
(no strong `ETag`, incomplete verification evidence, no coherent snapshot)
refuses its operation. A gateway without the association precondition ignores
`expected_proxy_ids` and accepts the write, and the client cannot detect that;
operator qualification of the exact gateway build must establish enforcement.
GET-only doctor probes report unavailable evidence as unknown and
cannot establish write enforcement. The client probes only for the strong
`ETag` and always sends `If-Match`; it does not detect a server that returns
tags but ignores the condition, so operator qualification of the exact released
gateway build must establish enforcement. The Ferrum Edge v0.9.6 tag source
(tagged, never published) includes the capability, with no minimum-version
claim ([tag source](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.6/src/admin/preconditions.rs),
[Edge PR 5661](https://github.com/ferrum-edge/ferrum-edge/pull/5661)). See
[Changes made during an apply](apply.md#changes-made-during-an-apply) and
[Plugin associations](apply.md#plugin-associations).

## Environment variables

Blank values count as unset. Present values are validated before anything else
runs: unknown modes, bad booleans (accepted: `true`, `false`, `1`, `0`,
case-insensitive), malformed numbers, zero for the timeout and TTL settings
(retries accept `0`), and bad URLs are errors. See
[`.env.example`](../.env.example) for a local starting point. `gitforgeops`
does not load a `.env` file; load your copy into the shell first with
`set -a; . ./.env; set +a`.

| Variable | Default | Meaning |
|---|---|---|
| `FERRUM_ENV` | — | Environment from `.gitforgeops/config.yaml`; `--env` wins. |
| `FERRUM_NAMESPACE` | — | Limit the run to one namespace. |
| `FERRUM_OVERLAY` | — | Overlay to use when the selected environment declares none, or when no environment is selected. |
| `FERRUM_GATEWAY_MODE` | `api` | `api` or `file`. |
| `FERRUM_APPLY_STRATEGY` | `incremental` | `incremental` or `full_replace`; repository config wins when an environment is selected. |
| `FERRUM_GATEWAY_URL` | — | Admin API URL. See [Transport security](#transport-security). |
| `FERRUM_ADMIN_JWT_SECRET`, `_ISSUER`, `_ROLE`, `_AUDIENCE`, `_TTL_SECS` | see [secrets](#github-environment-secrets) | Admin JWT settings. |
| `FERRUM_ADMIN_JWT_VIEWER_SECRET` | — | Viewer-capped signing key for `diff`. Issuer, audience and TTL settings apply to its tokens too; the role claim is always `viewer`. |
| `FERRUM_GATEWAY_CA_CERT`, `FERRUM_GATEWAY_CLIENT_CERT`, `FERRUM_GATEWAY_CLIENT_KEY` | — | Base64 PEM TLS material. |
| `FERRUM_TLS_NO_VERIFY` | `false` | Accept any gateway certificate. Local use only. |
| `FERRUM_ALLOW_INSECURE_HTTP` | `false` | Allow an `http://` gateway or data-plane URL, at a literal loopback IP only ([Transport security](#transport-security)). Local use only. |
| `FERRUM_CREDS_JSON_FILE` | — | Path to a credential bundle file: `{"FERRUM_CREDS_BUNDLE": {"<slot>": "<value>"}, ...}`. |
| `FERRUM_CREDS_JSON` | — | The same JSON inline, for small tests. A flat slot map is rejected. |
| `FERRUM_CREDS_JSON_OUTPUT_FILE` | — | Where a completed `apply` writes its final bundle (input plus new slots), mode 0600. Must differ from the input file. |
| `FERRUM_GH_PROVISIONER_TOKEN` | — | Token for writing environment secrets. |
| `FERRUM_FILE_OUTPUT_PATH` | `./assembled/resources.yaml` | File-mode gateway document. |
| `FERRUM_MESH_FILE_OUTPUT_PATH` | `./assembled/mesh.yaml` | Mesh document. Must not resolve to the same file as the gateway document. |
| `FERRUM_EDGE_BINARY_PATH` | `ferrum-edge` | Validator binary. |
| `FERRUM_VERIFY_BASE_URL` | — | Data-plane URL for `verify`. |
| `FERRUM_VERIFY_PROBE_CONSUMERS` | — | Operator allowlist of probe Consumers (`<namespace>/<consumer-id>`, comma-separated). `verify` refuses every check that sends a slot while it is unset; `validate`, `plan`, `apply` and `review` check it when set. |
| `FERRUM_VERIFY_PROBE_CONSUMERS_BOUND` | `false` | Set (`true`) only by workflow steps bound to the environment. Then an unset or blank allowlist refuses a slot-sending check in `validate`, `plan`, `apply` and `review`, as `verify` refuses it, instead of reading as "not visible". A malformed allowlist refuses any run that sends a slot, with or without this marker. |
| `FERRUM_ALLOW_UNKNOWN_FIELDS` | `false` | Keep unknown top-level `spec` fields. See [Writing resources](resources.md#supported-fields-and-unknown-fields). |
| `GITFORGEOPS_REVIEW_FAIL_ON_BLOCKERS` | `false` | Same as `review --fail-on-blockers`. |
| `FERRUM_GATEWAY_CONNECT_TIMEOUT_SECS` | `10` | Admin API connect timeout. |
| `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` | `60` | Admin API request timeout. |
| `FERRUM_GITHUB_CONNECT_TIMEOUT_SECS` | `10` | GitHub API connect timeout. |
| `FERRUM_GITHUB_REQUEST_TIMEOUT_SECS` | `30` | GitHub API request timeout. |
| `FERRUM_GATEWAY_MAX_RETRIES` | `3` | Admin API retries; `0` disables. See [Retries](apply.md#retries). |
| `GITHUB_TOKEN`, `GITHUB_REPOSITORY` | — | GitHub API access for reviews, overrides and allocation. `GITHUB_TOKEN` also authenticates the credential recipient's SSH-key lookup (`apply`, `rotate`, `export --encrypt-to`); without it that lookup is anonymous. |
| `GITFORGEOPS_PR_NUMBER` | — | PR whose override `plan` and `apply` evaluate, and where allocated credentials are posted (set by the bundled apply workflow; `review` takes `--pr`). |
| `GITFORGEOPS_ACTOR` | — | Credential recipient during `apply`. |
| `GITFORGEOPS_ALLOCATION_REVISION` | checked-out commit | Revision allocation records are bound to. |

GitHub API calls always go to `https://api.github.com`; there is no override.

## Transport security

The admin JWT travels in every request and `apply` sends resolved
credentials, so the transport is checked at startup, before any HTTP client
exists:

- `FERRUM_GATEWAY_URL` and `FERRUM_VERIFY_BASE_URL` must be `https://`.
  `http://` needs `FERRUM_ALLOW_INSECURE_HTTP=true`. Other schemes, and URLs
  with embedded `user:password@`, a query string or a fragment, are always
  refused. A path prefix is allowed; request paths are appended to it.
- `FERRUM_ALLOW_INSECURE_HTTP` and `FERRUM_TLS_NO_VERIFY` print a banner, and
  under `GITHUB_ACTIONS=true` are refused unless the host is literally
  loopback (`localhost`, `127.0.0.0/8`, `::1`). Put a private CA in
  `FERRUM_GATEWAY_CA_CERT` instead.
- The admin client itself sends the admin token over cleartext `http://` only
  to a literal loopback IP (`127.0.0.0/8`, `::1`), whatever was
  configured: it refuses to build, and every request refuses to attach the
  token, for a remote `http://` gateway or a hostname such as `localhost`.
  HTTPS clients enforce HTTPS at send time; plaintext loopback clients bypass
  environment proxies. `FERRUM_ALLOW_INSECURE_HTTP=true` therefore makes a
  cleartext gateway usable only at a literal loopback IP.
- `FERRUM_VERIFY_BASE_URL` is held to that send-time rule at load, in every
  context: an `http://` data plane is accepted only at a literal loopback IP
  (`127.0.0.0/8`, `::1`) and only with `FERRUM_ALLOW_INSECURE_HTTP=true`. A
  hostname (`localhost` included) or a remote host is refused, outside
  GitHub Actions too. `verify` checks the exact request URL again before
  sending, enforces HTTPS in its HTTPS clients, and bypasses environment
  proxies for a plaintext loopback check.

See also [GitHub launch controls](github-launch-controls.md#the-gateway-url-must-be-https).

## Validation and diagnostics

`ferrum-edge validate` runs with `-m file` (or `-m mesh`), `-s` pointing at an
empty settings file, and every inherited `FERRUM_*` variable removed, so a
stray setting cannot turn validation into a no-op. The temporary document is
mode 0600 with an unpredictable name. `plan` and `review` fail closed if the
validator cannot run: the result is `ERROR`, a schema rejection is `FAILED`,
and only a completed pass is `PASSED`.

**Secrets are scrubbed from validator output, not hidden wholesale.**
Credentials are resolved before validation, and the validator may echo them.
Every resolved or literal credential, sensitive plugin-config value, plugin
trigger `header`/`query`/`cookie` operand (of at least 8 bytes; `diff` and
`plan` redact shorter ones by position), modeled service-discovery secret and
inline TLS private key, plus its base64 and percent-encoded forms, is
replaced with `[REDACTED]`. Identities (consumer usernames, `mtls_auth`
identities) stay readable. The whole stream is withheld instead when:

- a secret is shorter than 8 bytes;
- a secret contains something an emitter would re-encode: a newline, quote,
  backslash, `#`, `: `, leading or trailing whitespace, or any control or
  non-ASCII character (rotate it to a single-line printable-ASCII value to get
  diagnostics back);
- an 8-byte run of a secret survives the scrub.

**Unresolved placeholders are validated through stand-ins.** Without a bundle
(for example on a fork PR), a placeholder is too short for a `jwt` secret and
is not a URL. Only inside the temporary validation file, each unresolved slot
gets a fake value of the right shape:

| Brokered leaf | Stand-in |
|---|---|
| `basicauth` `password_hash` | `hmac_sha256:<64 hex>` |
| other credentials, token/header/secret plugin config, and plugin trigger operands (also a valid literal `regex`) | `gitforgeops-validation-standin-<64 hex>` |
| `proxy_alerts` PagerDuty `routing_key` | `<32 hex>`, with no prefix |
| endpoint plugin config (`ldap_url`, `jwks_uri`, `endpoint_url`, ...) | `<scheme>://gitforgeops-validation-standin.invalid/<64 hex>` |
| a Redis-backed plugin's `redis_url` | `redis://<32 hex>.gitforgeops-validation-standin.invalid/0` |
| `serverless_function` `aws_endpoint_url` | `https://<32 hex>.gitforgeops-validation-standin.invalid/` |
| `ai_stream_router` provider `endpoint` | `https://gitforgeops-validation-standin.invalid/<64 hex>/{model}` |
| `oauth2_introspection` / `oidc_relying_party` `client_auth.private_key_pem` | a throwaway PKCS#8 key for the sibling `private_key_jwt_alg` |
| TLS private key (Proxy/Upstream `backend_tls_client_key_path`, `mesh_route_dispatch` `client_key_path`) | a `PRIVATE KEY` PEM block whose body is a marker and a hash, not a key |
| `udp_logging` `dtls_key_path` | omitted with `dtls_cert_path` (Edge pairs them; an ephemeral identity is validated instead) |

**An api-mode `basicauth` `password` is validated as a hash.** The admin API
takes a plaintext password and hashes it on write, but the validator runs in
file mode, which refuses a plaintext `password`. In api mode (`validate`,
`plan`, review and `apply`), resolved `basicauth` passwords are checked against
Edge's admission rules (non-empty, at most 4,096 characters, no ASCII control
characters below `0x20` other than tab/LF/CR) without printing the value, and
the validation file carries a `password_hash` stand-in (`hmac_sha256:<64 hex>`
from the slot, never from the password) in place of each `basicauth` `password`,
resolved or not, so the resolved password is never written to it. File mode
keeps the password, which a file-mode gateway refuses. After an API-mode
incremental `apply` or `rotate` commits a Consumer with plaintext `basicauth`
passwords, GitForgeOps verifies the Consumer's `GET /consumers/{id}/verification`
row matches the write response's `updated_at` (and, for `rotate`, updates only
the rotated slot index while verifying the `ETag` moved) and records a
non-secret cryptographic binding (`HMAC-SHA256(key = live password_hash,
domain || namespace || consumer || index || desired_password)`) in
`.state/<env>.json` without ever storing the plaintext password, the gateway
hash, or reading `FERRUM_BASIC_AUTH_HMAC_SECRET`. If post-write verification
fails or shows an intervening revision, or after `full_replace` (`POST /restore`
returns counts only without a per-row revision receipt), bindings are cleared
fail-closed so the next admin comparison surfaces drift. `apply` also drops the
binding of a Consumer that is not in the ledger, unless ownership is `exclusive`
and the Consumer is both declared and live.
On subsequent admin `GET /backup` comparisons (`diff`, `plan`, `review`,
`apply`), an entry converges only when that binding verifies; reseeding the
bundle, recovering from a failed rotation push, or editing the Consumer
out-of-band on the gateway breaks the binding and surfaces drift immediately.

**A `basic_auth` plugin is validated with a stand-in key.** Edge checks a
plugin config by building the plugin, and `basic_auth` will not build without
`FERRUM_BASIC_AUTH_HMAC_SECRET`. The validator never inherits a `FERRUM_*`
variable, so it gets the public constant
`gitforgeops-validation-standin-basic-auth-hmac-key-not-a-secret` instead,
on the validator process only and only when the document declares a
`basic_auth` plugin. The gateway keeps its own key; GitForgeOps
never reads it.

The scheme follows the field (`ldaps://`, `redis://`, `wss://` for
`ws_logging`, otherwise `https://`). The shapes follow the gateway's own
checks: a Redis URL path must be empty, `/` or a database number, an AWS
Lambda endpoint override must be a bare origin, and a `google_gemini` endpoint
must carry the `{model}` placeholder (or name its single exact model), so
those carry the per-slot hash in a host label or before the placeholder
instead. Edge parses a `private_key_jwt` key and signs
a test assertion with it at admission, so its stand-in is a real key generated
for the run (RSA 2048 for `RS256`/`RS384`/`RS512` and when the algorithm is
unset or unsupported, P-256 for `ES256`, P-384 for `ES384`, Ed25519 for
`EdDSA`), held only in memory and in the temporary validation file. It is the
only stand-in that differs between runs. Stand-ins are not secrets and are not
scrubbed from validator output, but a generated key's body is masked there as
`[VALIDATION-STANDIN-KEY]` (across line breaks, at any wrap width) in case a
wrapper around the validator echoes it.

A Lambda row that signs with ambient AWS credentials (`aws_credentials:
default_chain`, or either key left to the environment) may only use an
official regional endpoint, which no `.invalid` stand-in can be. Unless
`allow_custom_endpoint_with_ambient_credentials` is `true`, its unresolved
`aws_endpoint_url` stands in as the row's default regional endpoint,
`https://lambda.<region>.amazonaws.com/` (`amazonaws.com.cn` for a `cn-*`
region), only in the temporary file; the real endpoint is checked when it is
resolved. The validator's environment is not changed, so another row that
relies on `AWS_LAMBDA_ENDPOINT_URL` is still checked against it. A row with
no (or an empty) `aws_region` uses the region the gateway resolves from the
same environment: the first non-empty of `AWS_DEFAULT_REGION` and
`AWS_REGION`. When neither is set, or the selected one is not a valid region
(a malformed `AWS_DEFAULT_REGION` wins over a valid `AWS_REGION`, as it does in
the gateway), `us-east-1` stands in. The gateway reports a malformed environment
region only when admission reaches its effective-region check; it can defer that
check, for example for a `static` row whose access keys are not available on the
validating node. A row whose
configured `aws_region` is not a commercial, GovCloud or China region keeps
the ordinary stand-in, so the gateway reports the region.

`private_key_jwt_alg` and `aws_credentials` look like credentials by name, but
when they hold a value the gateway accepts (`RS256`, `RS384`, `RS512`,
`ES256`, `ES384`, `EdDSA`; `static`, `default_chain`) they are ordinary
settings: import keeps them, the literal-secret check passes them, and they
are not scrubbed from validator output. Any other value is still treated as a
possible secret.

The same holds for `api_key_env` in `proxy_alerts` channels and in the
`ai_semantic_firewall` provider: a `FERRUM_PLUGIN_SECRET_<NAME>` reference the
gateway accepts names a variable and stays literal, and any other string is
treated as a possible secret. The gateway trims the `ai_semantic_firewall` value
first, so whitespace around that name is accepted too.

Resolved values are validated unchanged, except that api-mode `basicauth`
passwords are checked against Edge's password admission rules and replaced by a
`password_hash` stand-in in the file-mode validator's temp spec. Stand-ins are
never exported, applied, delivered or stored.

**Workflow-command injection is blocked.** Resource ids, namespaces and
gateway responses can be attacker-controlled. All diagnostics pass through one
sanitizer (`src/diagnostics.rs`) that replaces control characters and line
separators and prevents any line from starting a `::command::`. The
`github-annotations` format is the one deliberate exception, and it
percent-encodes its data.

## PR review output

`review` renders one comment. It starts with an **Apply verdict**: whether
apply is blocked, and counts for validation, security findings, policy
violations, spec-owned conflicts, slot remaps and broker slots. Then, as
applicable:

| Section | Contents |
|---|---|
| `## Ferrum Edge Config Review` / `### Validation: PASSED` | Gateway and mesh validation (`PASSED`, `FAILED` or `ERROR`). |
| `### Changes` | Add / Modify / Delete per resource, or `None (in sync)`. A Delete of a row whose live `provisioned-by` label names another tool shows `provisioned-by: <tool>` in Details, and the environment banner above carries a warning ([Sharing a namespace with other tools](ownership.md#sharing-a-namespace-with-other-tools)). |
| `### Breaking Changes` | Changes that can break live traffic ([below](#breaking-changes)). |
| `### Security Findings` | Audit findings; blocking ones marked. |
| `### Best Practice Recommendations` | Advisory notes. |
| `### Ownership Adoption` | `ADOPT <Kind> <id>` entries. |
| `### Unmanaged Resources (shared mode)` | Live rows the repository does not manage. |
| `### Spec-owned Resources` | Rows owned by an OpenAPI spec import, and conflicts. |
| `### Policy Violations` | Per-rule findings, with `BLOCKING` or `OVERRIDDEN by @user`. |
| `### Credential Slot Remaps` | Blocking slot reassignments. |
| `### Secret Broker Slots` | Each slot's status (resolved, needs allocation, missing). |

The comment is capped at 60,000 bytes. Detailed lists may be shortened, but
the verdict counts are kept and the footer names what was cut.

In live comparisons, `review`, `diff` and `plan` leave out only broker leaves
that are still unresolved after loading the bundle, so unseeded slots do not
show as permanent drift. Everything else, including resolved secret
differences, is compared. A viewer-credential `diff` also cannot compare
secrets the gateway fingerprints; see
[Viewer-credential drift reads](#viewer-credential-drift-reads).

### Breaking changes

Also reported by `plan`:

- a deleted Proxy or Consumer;
- a Proxy whose `listen_path`, `hosts`, effective `backend_scheme`,
  `upstream_subset`, `listen_port`, `frontend_tls` or `passthrough` changes;
- an authentication plugin config that is deleted, disabled, or given a
  different `plugin_name`, or whose new settings let a request through without
  an identity (`jwks_auth` with `allow_missing_token: true`, or
  `soap_ws_security` with no enabled `username_token`, `x509_signature` or
  `saml` check);
- a surviving proxy (declared or not) that stops running an authenticator it
  runs live (`proxy <ns>/<id> loses authenticator <plugin_name>`), counting
  only authenticators its listener runs. An authenticator with a `trigger`
  still counts as running here, although it never satisfies
  `require_auth_plugin`.

"Authentication plugin" means the `require_auth_plugin` definition: the
policy file's `auth_plugin_names` when present, otherwise the built-ins. Other
plugin edits are not breaking.

Intentionally public proxies that rely on conditional authenticators can be
listed under `policies.require_auth_plugin.conditional_auth_exemptions` in the
code-owned `.gitforgeops/policies.yaml`, using exact `<namespace>/<proxy_id>`
identities. Their auth findings remain visible at `info`; missing or
unnecessary entries are reported as informational stale findings. Wildcards,
malformed identities and duplicates fail policy loading.

### Viewer-credential drift reads

With `FERRUM_ADMIN_JWT_VIEWER_SECRET` set, `diff` reads each namespace from
`GET /config/export` with a token signed by that key. The
gateway caps such a token at `viewer`, so it cannot write, read `GET /backup`
or see a raw secret. `plan`, `review` and `apply` keep reading `GET /backup`
with the admin credential.

- **Fingerprinted fields.** Values the gateway's viewer projection withholds
  (keyauth keys, `jwt`/`hmac_auth` secrets, plugin-config secrets and
  credential-bearing URLs, URL userinfo in a Proxy or Upstream, the Consul
  token) arrive as `hmac-sha256:<64 hex>`. The MAC key derives from the
  gateway-side secret `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` (a
  random key per gateway process when it is unset). Edge deliberately
  does not let a viewer compute it, so `diff` cannot fingerprint the
  repository's value. Where the
  repository declares a secret-bearing value at a fingerprinted location (a
  `${gh-env-secret:…}` placeholder, a URL with userinfo, a Consumer key or
  secret, a plugin-config path the secret classifier flags, the Consul token,
  or an ancestor of one), the field is left out of the comparison and counted
  as unverified. Placeholder locations are read from the repository before a
  credential bundle resolves them, so loading a bundle does not change which
  fields are secret-bearing. Replacing an ancestor also hides that value's
  non-secret contents, so those are counted separately and keep the run
  non-authoritative (see exit codes above). The fingerprinted locations
  GitForgeOps predicts also cover the `header`, `query` and `cookie` operands of a plugin `trigger`
  (its other predicates, including `external_identity` and
  `external_identity_authority`, stay visible and are compared),
  every string, number or boolean in a custom plugin's config, the built-in
  export-redacted plugin paths, and TLS private-key material in a Proxy, Upstream or plugin
  config; a gateway that still sends those values is compared as usual. The
  export does not publish which pointers it redacted, so a
  fingerprint-shaped string anywhere else is compared like any value and shows
  as drift; a field Edge fingerprints but GitForgeOps does not classify, with
  a literal repository value, also shows as drift (noisy, never silent). Where
  the repository declares nothing, the difference is reported. While any
  declared secret is unverified, `diff` prints `No differences found in the
  compared fields` instead of `in sync`.
- **Fingerprint baseline.** `--write-fingerprint-baseline PATH` records the
  fingerprints of every exported resource (other namespaces already in the
  file are kept; refused for cached data). `--fingerprint-baseline PATH`
  compares each declared resource with it and reports secrets `CHANGED`,
  `ADDED` or `REMOVED` since, as managed drift. A missing file means no
  baseline has been recorded; with `--exit-on-drift` that is a failed check
  (`1`), not the no-baseline warning, because the verification the operator
  requested could not run. Both flags need the viewer secret. Recording is
  refused (exit `1`) when the same run found differences or secret changes,
  since the baseline would carry the drift forward; `--force-baseline`
  overrides that.
  `diff` warns when either baseline path lies inside a git worktree. A baseline
  shows change between two exports, never agreement with the repository.
  Fingerprints are comparable only under one `redaction.fingerprint_key_id`.
  The key id changes when the gateway's fingerprint secret rotates, on every
  restart of a gateway that does not set one, and between replicas that do
  not share one. **For a baseline that survives restarts and load-balanced
  replicas, set the same `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` on
  every gateway replica** (at least 32 characters and distinct from every JWT
  secret). It is a gateway setting: GitForgeOps never
  needs or reads it. After a key change the baseline is not comparable: the
  secrets are reported unverified, never as drift or secret changes, and
  `--exit-on-drift` fails (`1`) rather than reporting no secret drift, until a
  new baseline is recorded. Record the baseline from a
  trusted state, such as right after a successful apply; a baseline rewritten by
  every drift check alerts on a change once. It holds keyed fingerprints only;
  keep it out of the repository.
- **Hidden credentials.** `basicauth` and custom credential types are omitted
  from the export. Each consumer carries one `hidden_credentials_fingerprint`
  over them, which only a baseline can compare, so it is unverified on every
  declared Consumer, including one that declares no credentials. A declared
  Consumer whose export lacks the field (a non-conforming gateway) stays
  unverified even with a baseline. `mtls_auth` falls under the hidden
  fingerprint only when none of its identities is valid to Edge; when at least
  one is valid, the export lists the valid identities and the invalid entries
  are neither shown nor fingerprinted, so no baseline can see them change.
- **Consumer projection.** The export keeps only `keyauth[].key`,
  `jwt[].secret`, `hmac_auth[].secret` and `mtls_auth[].identity`; the
  repository's Consumers are projected the same way before comparison. Any
  other non-secret field inside a credential entry (a legacy or extra key) is
  therefore not compared on this path. `diff` drops only blank `mtls_auth`
  identities and does not reproduce the rest of Edge's identity filter, so a
  repository identity Edge rejects shows as drift: a false positive, never a
  hidden change.
- **No spec ownership.** `api_spec_id` is stripped, so spec-owned rows are
  compared like other live rows and spec ownership conflicts are not detected.
- **Cached data.** `X-Data-Source: cached` (or `source: cached`) marks the
  export as possibly stale. The gateway also serves its cached snapshot when
  another export holds the database load, so a retry may get a database read.
  `diff` warns, reports no authoritative result and refuses `--exit-on-drift`.
- **Transport.** The viewer token is sent only to an `https://` gateway URL,
  or over `http://` to a literal loopback IP address (`127.0.0.0/8`, `[::1]`;
  not `localhost`). The admin client enforces the same rule for both credential
  tiers. Any other URL is refused before a request is made.
- **Refusals.** `404` means the gateway predates the export, `401` a viewer key
  or claim mismatch, `403` a namespace outside
  `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` or the token's `ns` claim. Each message
  says what to check.

### Scheduled monitoring

`drift-check.yml` binds only `FERRUM_ADMIN_JWT_VIEWER_SECRET`, with the optional
issuer, audience and TTL settings. The protected checker requires those exact
step-local secret bindings and forbids the admin key, inherited/dynamic env
sources, rebinding and environment-file injection. Namespace filters from the
repository configuration and the gateway's `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`
continue to limit the comparison; neither scope is widened by the key change.

A repository administrator configures the gateway's distinct viewer key
(Ferrum Edge v0.9.9+) and provisions the matching
`FERRUM_ADMIN_JWT_VIEWER_SECRET` through GitHub's **Settings → Environments →
selected environment → Environment secrets** in every API environment the drift
matrix binds: `<env>-monitor` when `monitoring.unattended: true`, otherwise
`<env>` itself. `<env>-monitor` must not hold `FERRUM_ADMIN_JWT_SECRET`;
deployment environments keep the admin key for apply, trusted review and
rotate. The settings audit checks only secret names, requires the viewer name
in `<env>-monitor`, and rejects an admin name there even alongside the viewer.
No tooling reads, prints or copies secret values; an operator enters the value
through the protected secret-entry UI.

Gateways that serve the drift check should also share one
`FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` (Ferrum Edge v0.9.21 and later).
Without it every gateway process keys fingerprints randomly, so they change on
each restart and differ between replicas, and any fingerprint baseline an
operator keeps stops matching (see
[Viewer-credential drift reads](#viewer-credential-drift-reads)). It stays on
the gateway; no GitHub Environment holds it.

The workflow keeps `diff --exit-on-drift` without
`--accept-unverified-secrets` or automatic fingerprint-baseline storage. A fresh
viewer export with no drift but unverified secrets exits `6`, which
`drift_report.py` records as `In sync, secrets unverified`: a warning in the job
summary and a `::warning::` annotation, never "in sync", and not a failure, so
the workflow stays green and the settings audit's last-successful-run evidence
keeps advancing. Drift in an alerted category still exits `2` and fails the
workflow; a cached read or a whole value fingerprinted around a secret still
exits `1` and fails it. The CLI's
explicit acceptance flag still permits exit `0` for unverified secret leaves,
while JSON remains `in_sync: false`; it cannot accept a cached read or masked
ancestors. The settings-audit environment and secretless template mode are
unchanged. File-mode drift jobs still skip before receiving gateway credentials.

## Import details

- `--output-dir` is required and must be empty. The tree is staged and
  published with one directory rename, including `.gitforgeops-import.json`: a
  machine-readable inventory of source metadata, validated counts, totals,
  namespaces and skipped sections. It holds no resource bodies or secrets.
- API import refuses cached, cross-namespace or duplicate-row backups.
- Exact exports preserve hidden/custom/legacy credentials, while ordinary
  `/backup` canonicalizes some credential entries. Import refuses unsupported
  exact credentials before publishing the resource tree or private bundle; its
  manifest records the credential representation. A conditional export file
  without authenticated response headers is refused. Canonical archival/file
  imports do not claim exact provenance.
- Every recognized secret becomes `${gh-env-secret:alloc=require}`: Consumer
  credential secrets, built-in plugin-config secrets covered by the broker
  rules, custom-plugin values the heuristics flag, every non-empty plugin
  trigger `header`/`query`/`cookie` `value` operand, Consul tokens, and inline
  TLS private keys (Proxy and Upstream `backend_tls_client_key_path`,
  `udp_logging` `dtls_key_path`, `mesh_route_dispatch` backend `client_key_path`,
  or a bare key in another plugin string). Identities, key file paths, trigger
  field names and every other trigger predicate stay literal. A trigger operand
  shorter than 8 bytes is captured but listed for re-seeding with a longer
  value, since the broker will not resolve it.
- A TLS private key in a certificate or CA field, a certificate-plus-key
  bundle outside a key field, or `[REDACTED]` in a TLS material field **fails
  the import** with the resource and field named; no flag accepts it. Remove
  the key block from that field at the source (or import from an unredacted
  `GET /backup`) and re-run.
- A secret-looking value outside those rules, or any custom-plugin string the
  heuristics do not flag, **fails the import** before anything is written.
  The key-name heuristic skips a transformer rule's name: the `key` of a
  `request_transformer` or `response_transformer` rule (and a `rename` rule's
  `new_key`), and a `mesh_route_dispatch` request or response transform's
  `key`, written
  in the rule shape checked locally: `rules` a list of rule objects, each with
  only the fields that plugin accepts, a `target` and `operation` it accepts,
  and the fields that operation requires and none it forbids (`add` and
  `update` need a `value`, `rename` a `new_key` and no `value`, `remove`
  neither). A mesh route transform may omit `target`, which defaults to
  `header`, and its `remove` may carry `value: null`. These fields name the header, query parameter or body field the
  rule acts on. Only a string that passes the local name checks is skipped: a
  valid header name, a query name without CR or LF (the empty name
  included), or a body field path with no empty segment and no array index
  in a `rename`; a `rename` needs both names valid. Anything else there,
  including a query name or body path that may hold URL userinfo (an `@`
  anywhere after a `:` or a `//`, tabs and newlines ignored: every URL with
  userinfo has one, however it is quoted, padded, escaped or split by body
  path dots; the check is coarse by design, so an `@` in a URL's path, as in
  `https://example/profile/@id`, or in text after a URL also counts, while
  `data.@type` or `contact@example.com` does not), a JWT or other compact JWS/JWE (recognized by the `alg` its
  protected header names, with two dots after it and anything but a dot
  between them, which also covers an RFC 7797 unencoded payload), a GitHub token, a `Bearer …` value or an HTTP
  `Basic` credential (the scheme starting a word, so `pallbearer` is a name)
  anywhere in a name (split by body path `\.` escapes included), is judged
  like any other secret-looking value. Literal names spelled like the
  gateway's redaction (`[REDACTED]`, an `hmac-sha256:` fingerprint) are
  ordinary names in authoritative `GET /backup` inputs. A redacted
  `GET /config/export` document (carrying a `redaction` envelope) fingerprints
  secrets and rule names and omits `api_spec_id`, so `import --from-file`
  **fails the import** at ingress before credential capture or staging, with no
  flag accepting it: export an unredacted `GET /backup` snapshot or use
  `gitforgeops import --from-api` instead (#821). Likewise, degraded cached
  backup files (`"source": "cached"`, case-insensitively) are refused at
  ingress because they may be stale and omit `api_specs` / `api_spec_id`
  ownership metadata (#822). These checks
  cover the rule's shape and name syntax only: the gateway's own rules, such
  as refusing a gateway-owned header destination, are applied when
  `validate` loads the config. A credential with no
  recognizable shape cannot be told from a name, so check rule names before
  importing. The URL-userinfo and TLS private-key checks still apply, and the
  rule's `value` is judged as above.
  After confirming the named paths hold no credentials, re-run with
  `--allow-plaintext-plugin-config <plugin_name>`; accepted values stay literal
  and are listed in a review notice.
- When anything was captured, `--credential-bundle-output PRIVATE_PATH` is
  required. It is written atomically at mode 0600, sharded like allocation
  (40 KiB, 16 shards), must be outside the tree and any Git worktree, and is
  published before the tree.
- API specs, gateway trust bundles and unknown top-level backup sections are
  reported as skipped. Spec-owned resources are not imported.
- Count seals are checked before publication; a mismatch refuses the import.

Treat the source backup and the credential import bundle as plaintext secrets.
