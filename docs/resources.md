# Writing resources

How the repository tree becomes a gateway configuration: layout, overlays,
schema strictness, plugin associations, mesh fragments and resource labels.
For the environment file (`.gitforgeops/config.yaml`) see the
[README](../README.md#repo-configuration-gitforgeopsconfigyaml).

## Layout

```
resources/
  ferrum/                        # namespace: ferrum
    proxies/my-api.yaml          # kind: Proxy
    consumers/alice.yaml         # kind: Consumer
    upstreams/api-cluster.yaml   # kind: Upstream
    plugins/rate-limit.yaml      # kind: PluginConfig
    mesh/core.yaml               # kind: MeshConfig (a mesh fragment, not a gateway resource)
  team-alpha/
    proxies/alpha-service.yaml

overlays/                        # per-environment deep-merge fragments
  staging/
    ferrum/proxies/my-api.yaml   # overrides backend_host, timeouts, ...
    ferrum/mesh/core.yaml        # matches the mesh fragment by file name
  production/
    ferrum/proxies/my-api.yaml
  sandbox/                       # a selected overlay must exist, even if empty

assembled/                       # file-mode output, written by CI
  staging.yaml
  staging-mesh.yaml

.state/                          # ownership ledger, written by CI; never hand-edit
  staging.json
```

The directory under `resources/` is the resource's namespace, unless the spec
states a different one. A Proxy, Consumer, Upstream or PluginConfig may set
`spec.namespace`; leave it out, or make it equal the directory name:

- Omitted, or equal to the directory: the resource is in the directory's
  namespace.
- `namespace: ferrum` under another directory: the **directory wins**. An
  explicit `ferrum` reads the same as an omitted field, so the resource is
  deployed to the directory's namespace.
- Any other value that differs from the directory: the **explicit value wins**,
  and the resource is deployed to that namespace, not the directory's. Review
  routing by directory (for example per-namespace CODEOWNERS) does not see
  that.

Both mismatches print a `Warning:` on stderr naming the file and the namespace
the resource is deployed to. Move the file to `resources/<namespace>/` to make
the two agree.

One pull request may add, change or delete any number of resources across any
number of namespaces and kinds. Apply groups the work by namespace: each namespace gets
its own `X-Ferrum-Namespace` header, and a failure in `team-alpha` does not
block `team-beta`.

## Loading rules

Loading is fail-closed and deterministic:

- Overlay names (in `.gitforgeops/config.yaml` or `FERRUM_OVERLAY`) and
  environment names are 1–64 ASCII letters, digits, `-` or `_`; an
  environment name also starts with a letter or digit. An overlay
  name selects one directory under `overlays/`; paths and traversal segments
  are rejected.
- A selected overlay directory must exist. The error names the environment,
  the overlay and the file that selected it.
- Files are sorted before parsing, walker errors propagate, and symlinks
  anywhere in `resources/` or the selected overlay are rejected, including a
  symlinked `overlays/` directory.
- Within a namespace, proxies are assembled in filename (byte) order. That
  order is routing priority for regex routes (`listen_path` starting with
  `~`): Edge serves the first matching one in configuration order, so name
  overlapping regex route files so the higher-priority route sorts first.
  When the source's order differs from its ids' filename order, `import`
  writes that namespace's regex routes as `%7E<position>-<id>.yaml` to keep
  it, and says so. A database-backed (API mode) gateway loads proxies ordered
  by id and appends an incrementally added one, so file order does not set
  its regex priority; import names every namespace with more than one regex
  route so overlapping patterns can be made exclusive.
- Each resource or overlay file must be a regular file of at most 1 MiB, the
  same per-file cap PR input staging applies. A larger file is refused with a
  size error before it is buffered or parsed. `import` refuses to render a
  resource file over the cap, before writing anything.
- Two overlay files targeting the same resource are an error that names both.
- Gateway overlay fragments need `kind` and `spec.id`. Mesh fragments use an
  explicit `id` or their file stem.
- Enabled files must end in lowercase `.yaml` or `.yml`. Files starting with
  `_` are disabled. The only other files allowed are `README`, `README.md`,
  `.gitkeep` and the generated `.gitforgeops-import.json`. Anything else,
  including `.YAML` or `.yaml.bak`, fails instead of silently dropping out.
- `.DS_Store`, `Thumbs.db` and `desktop.ini` are skipped silently, because a
  file manager re-creates them.

The trusted PR review applies the same rules to its artifact before it crosses
the privileged boundary.

## Overlays

Overlay object fields deep-merge onto the resource with the same `kind`,
namespace and `spec.id`. A mesh fragment has no `spec.id`: it matches by its
top-level `id`, or else its file stem, in the same namespace directory. Arrays
replace by default, so an environment can narrow lists such as
`allowed_methods`, `hosts`, `allowed_ws_origins` or `acl_groups`. The exceptions
merge by item identity; a same-named array on any other kind (for example an
unknown passthrough field) replaces like every other array:

| List | Merged by |
|---|---|
| Proxy `spec.plugins`, Upstream `spec.targets` | item identity (additive) |
| mesh `spec.workloads` | `spiffe_id` |
| mesh `spec.services` | `name` + `namespace` |

A Proxy's `spec.retry.backoff` holds exactly one of `fixed` or `exponential`.
An overlay that names the other variant replaces the base's backoff (including
the default `fixed: {delay_ms: 100}` of a base that sets only other retry
fields); one that names the base's own variant deep-merges into it, so it can
change a single delay. Naming both variants is an error.

An overlay only patches. A file that matches no resource under `resources/`
(same kind, namespace and id) is an error, so an overlay cannot add a resource.
Mesh fragments follow the same rule. Every resource under `resources/` belongs
to each environment that covers its namespace. To give a resource to one
environment only, put it in a namespace of its own, and set `namespace_filter`
in `.gitforgeops/config.yaml` so that no other environment covers that
namespace. A `PluginConfig` can also stay in the shared namespace with
`enabled: false`, and one overlay can set `enabled: true`.

## Plugin configs and proxy associations

A `PluginConfig` with `scope: proxy` and a `proxy_id` automatically adds
`{plugin_config_id: <its id>}` to that proxy's `plugins` list during assembly.
The plugin and proxy must be in the same namespace:

```yaml
# resources/team-alpha/proxies/orders.yaml
kind: Proxy
spec:
  id: orders
  listen_path: /orders
  backend_host: orders.internal
  backend_port: 443
---
# resources/team-alpha/plugins/orders-keyauth.yaml
kind: PluginConfig
spec:
  id: orders-keyauth
  plugin_name: key_auth
  scope: proxy
  proxy_id: orders
  config: {}
```

The proxy may also list `plugins: [{plugin_config_id: orders-keyauth}]`
explicitly. Assembly keeps explicit entries in order, drops duplicate ids, and
appends missing derived ids in lexical order. Export, apply, diff, plan and the
security and policy checks all use this assembled list, matching the gateway's
own auto-attachment. Disabled configs are still associated but do not count as
authentication.

Rules for other scopes and references:

- `scope: global` needs no association. `scope: proxy_group` needs explicit
  `Proxy.plugins` entries and no `proxy_id`; a `proxy_group` config with a
  `proxy_id` is an error.
- Explicitly referencing a global config, or a config whose `scope` or
  `proxy_id` conflicts with the association, is an error in both ownership
  modes.
- Referencing a config this repository does not declare is a **warning in
  shared mode** (it may be owned by other tooling) and an **error in exclusive
  mode**.
- To detach a proxy-scoped plugin, remove or retarget its `PluginConfig` and
  remove any explicit reference. Clearing `Proxy.plugins` alone does not
  detach a config that still points at the proxy.

Association comparison ignores order but keeps duplicate counts, so live
duplicates are correctable drift. Write ordering and the create-transaction
rules are in [Apply behavior](apply.md#apply-ordering-and-the-batch-fast-path).

## Supported fields and unknown fields

The typed schema rejects unknown keys at every level before assembly, naming
the file and full YAML path. A typo such as `spec.plguins` therefore fails
instead of disappearing. Deliberately opaque values are kept verbatim: plugin
`config`, consumer credential maps, and per-item mesh objects.

A few modeled fields first shipped in Ferrum Edge v0.9.21 (included in the
pinned v1.7.0 release). GitForgeOps and the pinned validator both handle them;
an older gateway does not:

- The plugin `trigger` predicates `external_identity` and
  `external_identity_authority`. GitForgeOps loads, imports, diffs and applies
  them, and the pinned `ferrum-edge validate` checks them. A v0.9.20 validator
  or gateway **rejects** them.
- The mesh list `virtual_service_http_routes`. GitForgeOps loads it, merges it
  across fragments and publishes it in the mesh document (mesh has no import or
  diff), and the pinned `ferrum-edge validate -m mesh` checks it. The v0.9.20
  mesh parser **ignores** it, so a v0.9.20 mesh node runs without those route
  bindings.

A gateway release that adds a field is unusable until GitForgeOps models it.
`FERRUM_ALLOW_UNKNOWN_FIELDS=true` unblocks that for **top-level** `spec`
fields on `Proxy`, `Upstream`, `Consumer` and `PluginConfig`: they are kept
verbatim through overlays, `export`, `diff` and `apply`, and each affected file
gets a `Warning:` on stderr. In CI, set it as a variable of the GitHub
Environment; see
[GitHub Actions variables](reference.md#github-actions-variables). Limits:

- **The pull request check binds no GitHub Environment.** `validate-pr.yml`
  reads only a repository or organization variable. By default GitHub passes
  neither to a pull request from a fork.
- **Nested unknown fields stay fatal** with or without the flag.
- **The flag is for version skew.** Upgrade GitForgeOps when a release catches
  up.
- **A field only the gateway carries is not drift.** `diff` ignores a live
  field this build does not model and the repository does not declare.
  Declaring it is how the repository takes ownership of it.

### Import refuses unmodelled fields

On `import` the value came from the gateway and nobody has read it, and the
credential broker only redacts leaves it models. So import refuses an
unmodelled field instead of writing a possible secret into the tree:

- An unknown top-level field is refused, naming the resource and field (never
  the value). After confirming it is not a credential, re-run with
  `--accept-unknown-field <NAME>` for each field **and**
  `FERRUM_ALLOW_UNKNOWN_FIELDS=true` (without it the strict loader would reject
  the tree import just wrote). Every resource that relied on an
  acknowledgement is listed again at the end.
- An unknown **nested** field (for example `.spec.targets[1].future_option`)
  is refused with no acknowledgement flag. Upgrade GitForgeOps or remove the
  field on the gateway. The refusal lists the first 20 offenders.
- An unknown Consumer credential map key is refused. See
  [Credential shapes](credential-broker.md#credential-shapes).

Nothing is written, neither tree nor credential import bundle, when import
refuses.

### Apply refuses to drop live-only fields

Every write to an existing resource is a full-resource `PUT` (and
`full_replace` re-creates every row), built from the repository's declaration.
A live field the declaration cannot carry would be reset by the gateway. So
`apply` refuses a namespace, before writing anything in it, when a row it will
actually write has:

- a nested field this build cannot represent, or
- an unknown top-level field that the declaration does not name.

Rows that count are incremental updates, pending-create ownership assertions,
shared-mode adoption claims, and every row of a `full_replace` body. A row that
already matches and needs no claim is not written, so it does not block.
Refused namespaces get no credential allocation; other namespaces still
reconcile and the run exits non-zero. The
[apply preview](reference.md#apply-preview) lists each refused namespace with
its reason.

Fix it by upgrading GitForgeOps, removing the field on the gateway, or, for a
top-level field, declaring it under `FERRUM_ALLOW_UNKNOWN_FIELDS=true`. Do not
delete the declaration instead: in `exclusive` mode an undeclared live row is
**deleted** by the next apply.

### YAML rules

- **Merge keys (`<<:`) are not supported.** `<<` stays an ordinary key and is
  reported as unknown field `.spec.<<`. Repeat the fields or use an overlay.
- **Opaque values take string keys only.** Plugin `config`, credential entries
  and mesh items round-trip through JSON, so a non-string key (`404:`,
  `true:`) is rejected rather than quietly stringified.
- **Scalars resolve as the gateway reads them** (YAML 1.2 core schema):
  `017`, `1_000`, `yes` and `on` are strings; `0x1F`, `0o17` and `0b1` are
  integers; `~`, `null` and an empty value are null. Quote a value to keep it
  a string.
- **Refused rather than rewritten:** tags other than `!!str`, `!!int`,
  `!!float`, `!!bool`, `!!null`, `!!map` and `!!seq` (including `!custom`
  tags and `!!binary`), `.inf`/`.nan`, integers outside the 64-bit range,
  repeated keys, and more than one document per file. The one exception is a
  Proxy's retry backoff, below.
- **Proxy retry backoff** may be written either way: as a one-key map, the
  form the Admin API and every JSON document use, or in the YAML tag form the
  Ferrum Edge retry documentation shows. Both load as the same value:

  ```yaml
  retry:
    max_retries: 2
    backoff:
      exponential: {base_ms: 100, max_ms: 2000}  # map form
    # backoff: !exponential {base_ms: 100, max_ms: 2000}   # tag form
    # backoff: !fixed {delay_ms: 250}
  ```

  `!fixed` and `!exponential` are accepted only at `spec.retry.backoff` of a
  `kind: Proxy` resource or overlay file (and at `proxies[N].retry.backoff`
  in a file given to `import --from-file`). An alias that copies such a
  tagged backoff, directly or inside a shared `retry` policy or proxy, is
  accepted only where each copied tag lands at another proxy's
  `retry.backoff`. Every YAML document gitforgeops
  hands the gateway (the validator's input and the `export`/file-mode apply
  output) writes the tag form, because the gateway's YAML loader reads this
  field only as a tag. `import` writes the map form.
  A `retry` block without `backoff` gets the gateway's default, `fixed` with
  `delay_ms: 100`, which `diff` and `export` then show.
- **Refused because YAML readers disagree on them:** raw U+0085, U+2028,
  U+2029 or U+FEFF characters, including a leading byte-order mark (save the
  file without one; write the others as `\N`, `\L`, `\P` or `\uFEFF` in a
  double-quoted string), anchor
  names other than letters, digits, `_` and `-`, a plain value starting with
  `?` inside `[…]` or `{…}` (quote it), and a `|`, `>` or `|+` block scalar
  that runs to the end of a file without a final newline, even if the last
  line is blank (add the newline; `|-` is fine).
- **Anchors and aliases** work, but a file may not expand past 1,000,000
  nodes, 64 MiB of scalar text or 128 levels of nesting, counting every copy
  an anchor or alias makes.
- **Keys** are limited to 1,000 bytes as rendered, so the gateway can read
  every exported document.

## Proxy backend scheme

`backend_scheme` is one of `http`, `https`, `tcp`, `tcps`, `udp` or `dtls`.
WebSocket and gRPC are detected per request, and HTTP/3 is negotiated per
backend.

A proxy with no `backend_scheme` is assembled as `https`, matching how the
gateway stores it; otherwise it would show as modified on every diff. Two kinds
of proxy get no default, because they could be stream proxies: one with a
`listen_port` and no `listen_path`, and one with a `listen_port` and a field that
only stream proxies use, such as `frontend_tls: true`. The gateway rejects them
without a scheme, and guessing would hide that error. Edge 1.5.0 and older reject
every proxy that has a `listen_port` and no scheme.

A `udp` or `dtls` proxy with no `udp_max_response_amplification_factor` is
assembled with `8.0`, the bound the gateway stores for it (Edge's
`DEFAULT_UDP_AMPLIFICATION_FACTOR`); otherwise it would show as modified on
every diff. An explicit value, including `0` (unlimited), is kept as written.
Other schemes leave the field unset.

HTTP-family proxies may set `allow_path_parameters: true` to accept RFC 3986
`;` path parameters (matrix parameters) in request paths. The default is
`false`; stream proxies (`tcp`, `tcps`, `udp` or `dtls`) must keep it false.
Enable it only when the backend uses path parameters. A literal `listen_path`
containing `;` also requires this opt-in. Ferrum Edge strips parameters for
its re-route check, which still refuses a request if the stripped path belongs
to a different route.

`websocket_permessage_deflate` (Ferrum Edge v0.9.9+) sets how a proxy handles
the RFC 7692 `permessage-deflate` WebSocket extension: `strip` (the default,
omitted from exported documents as the gateway omits it), `passthrough` or
`terminate`. `passthrough` relays a negotiated session as raw bytes, so the
gateway refuses it on a proxy with a plugin that parses WebSocket frames
(`waf`, `ws_frame_logging`, `ws_message_size_limiting`, `ws_rate_limiting`, …);
`terminate` inflates every message so those plugins still apply. Stream
proxies must keep `strip`. The field is diffed like any other: a live proxy
whose value differs from the declaration (an undeclared field means `strip`)
shows as drift, and `apply` writes the declared value.

```yaml
kind: Proxy
spec:
  id: chat
  listen_path: /chat
  backend_host: chat.internal
  backend_port: 8443
  websocket_permessage_deflate: terminate
```

## Mesh configuration

Mesh nodes read a standalone `{version, mesh}` document that is separate from
the gateway configuration: the mesh loader rejects `proxies:` and a file-mode
gateway ignores `mesh:`. GitForgeOps therefore produces two documents.

### Fragments

Author mesh config as fragments under `resources/<namespace>/mesh/*.yaml`.
This is the smallest fragment the validator accepts
(`tests/fixtures/mesh-minimal/`); `resources/ferrum/mesh/_example.yaml` shows
more fields (rename it and uncomment everything from `kind:` down, as with
every shipped `_example.yaml`).

```yaml
kind: MeshConfig
id: minimal         # optional; defaults to the file stem. Overlays match on it exactly;
                    # leading or trailing whitespace is rejected.
spec:
  workloads:
    - spiffe_id: spiffe://cluster.local/ns/ferrum/sa/api
      selector:     # required
        labels:
          app: api
      service_name: api
      addresses: ["10.0.0.5"]
      ports:
        - port: 8080
          protocol: http
      trust_domain: cluster.local   # must match the SPIFFE ID
      namespace: ferrum
  services:
    - name: api
      namespace: ferrum
      ports:
        - port: 80
          protocol: http
      allow_path_parameters: true
      workloads:
        - spiffe_id: spiffe://cluster.local/ns/ferrum/sa/api
```

A mesh service may set `allow_path_parameters: true` to opt routes derived
from that service into matrix parameters. It defaults to false. Ferrum Edge
still rejects a request when stripping the parameters would route it to a
different service.

All fragments merge into **one** document:

- `workloads` are keyed by `spiffe_id` and `services` by `(name, namespace)`.
  Entries with different keys concatenate. An entry repeated identically in
  several fragments is kept once. Two different entries with one key are an
  error that names both fragments, so declare each service or workload in one
  fragment. An entry that lacks a key field, such as a service without
  `namespace` or a workload without `spiffe_id`, is not compared: every copy is
  kept, and differences are not reported.
- Every other list field (`peer_authentications`,
  `virtual_service_http_routes`, ...) concatenates.
- Singleton fields (`istio_root_namespace`, `trust_bundles`, `multi_cluster`,
  `outbound_traffic_policy`) may be set by one fragment, or by several that
  agree. A conflict is an error.

The directory namespace is only a handle for `FERRUM_NAMESPACE` filtering,
overlay matching and exclusive ownership. Fragment ids must be unique within a
directory namespace.

`overlays/<env>/<ns>/mesh/<same-file-name>.yaml` deep-merges onto the matching
fragment. `spec.workloads` merges by `spiffe_id` and `spec.services` by
`(name, namespace)`; every other mesh list is **replaced** by the overlay.

### Output

`export` and file-mode `apply` write the merged document to
`FERRUM_MESH_FILE_OUTPUT_PATH` (default `./assembled/mesh.yaml`; the bundled
workflows use `assembled/<env>-mesh.yaml`). Point a mesh node's
`FERRUM_MESH_FILE_CONFIG_PATH` at it with `FERRUM_MESH_CONFIG_PROTOCOL=file`.
Mesh config holds no credential placeholders, so there is no materialize step.

There is **no mesh admin API**. Mesh resources never appear in `diff`, and an
api-mode `apply` only validates the document and prints a notice to publish it
with `export` or a file-mode apply. Distribute the file to mesh nodes the way
you distribute other config.

The gateway and mesh output paths must differ. File-mode `validate`, `plan`
and `apply` (and `export --output`) refuse before writing when they resolve to
the same file, whether or not the repository declares mesh fragments. Two
environments can meet in one file as well: `assembled/<env>-mesh.yaml` is the
mesh document of `<env>` and the gateway document of `<env>-mesh`.
`apply-on-merge.yml` fails a file-mode apply that would replace the other
environment's document; see
[the quickstart](quickstart.md) for the names to avoid.

### Retraction

When a change removes the **last** `MeshConfig` fragment, `export` and
file-mode `apply` rewrite the destination as the empty document instead of
leaving the old policy in place:

```yaml
version: '1'
mesh: {}
```

The file is not deleted, because a mesh node treats a missing file as a fatal
startup error. `plan`, `apply`, `export` and the PR comment print a
`RETRACT mesh` line. Retraction only touches a destination this repository
published: `.state/<env>.json` must record it as `mesh_document_path`, and a
`FERRUM_NAMESPACE`-filtered run never retracts.

### Validation

`validate`, `plan`, `review` and `apply` run `ferrum-edge validate -m file` on
the assembled gateway document once per effective namespace, in lexical order.
Each run gets an empty settings file, an explicit `FERRUM_NAMESPACE`, and no
inherited `FERRUM_*` variables. Any failing slice fails the result, and
diagnostics carry namespace labels. An empty document still gets one pass.

When the repository declares mesh fragments, `validate`, `plan` and `apply`
also run `ferrum-edge validate -m mesh` on the rendered mesh document. That
pass alone sets `FERRUM_MESH_ALLOW_NO_CA=true`, the gateway's validation-only
opt-out from its workload-identity check, because a CI runner is not a mesh
node. It is not passed through from the caller and never reaches a running mesh
node or the published document. Edge's mesh validator also rejects a document
whose resources all fall outside the namespace it runs under, so the mesh
document is tried under each namespace it names (the namespaces of workloads,
services, service entries and the namespaced policy lists, a policy's scope
namespace and each `export_to` target), then under `ferrum`, each pass with
that namespace as `FERRUM_NAMESPACE`. It passes in the first namespace Edge
accepts and fails only when every one rejects it, with each pass's diagnostics
labelled by namespace. A mesh document with no namespaced resource gets one
pass.

The real-binary namespace tests in `tests/unit/validator_namespace_tests.rs`
run only when `GITFORGEOPS_TEST_EDGE_BINARY` points at a `ferrum-edge` binary;
otherwise they skip.

Test fixtures: `tests/fixtures/companion-schema/` is an every-field schema
mirror, not a working mesh document. `tests/fixtures/mesh-minimal/` is the
smallest mesh document the validator must accept. `tests/fixtures/simple-config/`
uses broker placeholders, and `tests/fixtures/literal-credential/` exists only
so the security gate has a committed literal to refuse.

## Resource labels

Assembled proxies, consumers, upstreams and plugin configs carry
`labels: {provisioned-by: ferrum-edge-git-forge-ops}`. An existing
`provisioned-by` value and other declared labels are kept. Add your own under
`spec.labels`; overlays merge them normally. Mesh fragments are not labeled.

Labels need a gateway and `ferrum-edge validate` binary with resource-label
support (Ferrum Edge v0.9.5 or later). If the validator rejects `labels`,
GitForgeOps reports `gitforgeops error [validator-resource-labels]`, names the
validator binary, and explains the upgrade. `plan` then reports a validation
blocker, `review` marks validation `FAILED`, and file-mode `apply` refuses to
publish. The validator pin checks enforce label support before merge and in the
weekday canary.

Labels are informational. The ownership ledger and API-spec rules decide
adoption, reconciliation and deletion.

## Removed gateway fields

The minimum supported Ferrum Edge is the pinned release (`validator.version` in
`release/baseline.json`, currently v1.7.0). Fields an older Edge accepted and
that release removed are not modeled, so a resource file that still sets one
is refused with an `unknown configuration field(s)` error naming it:

- `Proxy.spec.pool_max_requests_per_connection`: a no-op carrier Ferrum Edge
  v0.9.21 removed ([ferrum-edge#7218](https://github.com/ferrum-edge/ferrum-edge/issues/7218)).
- `Upstream.spec.health_checks.passive.gateway_error_codes`: accepted through
  v0.9.21 and never applied; Ferrum Edge 1.0.0 removed it.

Delete such a field from resources and overlays. A live gateway row that still
stores one is treated by the existing rules for fields this build does not
model:

- The passive-health key is nested, so the refusal is unconditional: import
  refuses a source carrying it, and apply refuses to rewrite an upstream that
  stores it, until the value is cleared on the gateway.
- `pool_max_requests_per_connection` is a top-level Proxy field, so the
  version-skew rules in [Supported fields and unknown fields](#supported-fields-and-unknown-fields) apply. By default
  import refuses it and apply refuses to rewrite a proxy that stores it. Import
  accepts it with `--accept-unknown-field pool_max_requests_per_connection`
  and `FERRUM_ALLOW_UNKNOWN_FIELDS=true`, and apply rewrites such a proxy only
  if the repository declares the field under that flag, which sends it to a
  gateway that refuses it since v0.9.21. Clearing it on the gateway is the
  remedy.

`split_external_local_origin_errors` in the same passive block was removed in
Ferrum Edge 1.0.0 too, but 1.2.0 and later accept it again and apply it.
GitForgeOps models it since v1.2.0 together with the three other passive-health
fields Ferrum Edge 1.2.0 adds: `min_health_percent`,
`consecutive_gateway_errors` and `consecutive_local_origin_failures`. All four
are left out of the output unless a resource sets them, because Ferrum Edge
1.0.x and 1.1.x refuse them. A 0.9.x upstream that still stores
`split_external_local_origin_errors: true` had no effect from it; since 1.2.0 it
does, so check such a value before you bring it into the repository.
