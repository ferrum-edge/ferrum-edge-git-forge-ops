# Apply behavior

How `gitforgeops apply` talks to a gateway's Admin API: strategies, retries,
write ordering, run ordering, timeouts and scale. For recovering a failed or
superseded run, see the
[README](../README.md#what-if-apply-fails-after-merge).

## Strategies and namespaces

Apply works one namespace at a time (`apply_api` over
`reconcile::resolved_namespaces`). A failure in `team-alpha` does not stop
`team-beta`; results are reported per namespace in `ApplyResult`.

- **`incremental`** (default) reads `/backup` once per namespace, diffs
  locally, and sends one `POST`/`PUT`/`DELETE` per changed resource. Every
  `PUT` or `DELETE` of an existing row is first read with `GET /<kind>/{id}`
  and sent with `If-Match`. Consumer writes instead use credential-complete
  `GET /consumers/{id}/verification`; see
  [Changes made during an apply](#changes-made-during-an-apply). At about
  100 ms per call, 1,000 creates take about two minutes, and 1,000 modifies or
  deletes about four. A namespace whose diff is only adds uses `POST /batch`
  instead, unless it adds a Consumer with a Basic auth password; see
  [Apply ordering](#apply-ordering-and-the-batch-fast-path).
- **`full_replace`** (exclusive mode only) builds and validates every
  namespace payload from `GET /backup?conditional=true` first, then calls
  `POST /restore?confirm=true` once per namespace with that original snapshot's
  namespace `If-Match`. Some problems found before the first restore stop the
  whole run, others only their own namespace; see
  [What stops a `full_replace`](ownership.md#what-stops-a-full_replace).
  Each restore is atomic for its namespace, but **not across namespaces**: a
  runtime failure on `beta` after `alpha` succeeded leaves `alpha` replaced.
  Scope `full_replace` to one namespace if you need environment-wide
  atomicity. Namespaces that completed keep their ledger results. The
  `Applied:` created, updated and deleted counts are the proxy, consumer,
  upstream and plugin-config differences the restore resolves: the
  exclusive-scope diff between the apply run's desired configuration (after
  credential allocation) and the snapshot the restore is fenced to. A pruned
  live row counts as deleted, and a namespace already in sync reports
  nothing, although its restore is still sent. This is the comparison `plan`
  previews, and it usually lists the same changes. It can differ where `plan`
  had less to go on: `plan` leaves a brokered credential it cannot resolve
  out of the comparison (listing it under Credentials as pending allocation,
  or as a blocker when a required value or an allocation prerequisite is
  missing), while apply compares the row with the resolved value. With `apply --confirm-api-spec-deletion`, the pruned
  spec-owned rows count as deleted too; `plan` does not take that flag and
  lists them as spec-owned rather than as deletes. The counts are measured
  before the restore, so a row whose only difference is one the gateway
  normalizes on write (for example a host name's case, or a brokered Basic
  auth password stored as a hash when no verified binding proves it
  unchanged) counts as updated on every run, as `plan` lists it as `MODIFY`
  every time.

Set the strategy per environment with `apply_strategy` in
`.gitforgeops/config.yaml`, or with `FERRUM_APPLY_STRATEGY` when no
environment is selected.

## Retries

Every Admin API call retries up to `FERRUM_GATEWAY_MAX_RETRIES` times
(default 3; `0` disables; in CI, a
[variable](reference.md#github-actions-variables) of the GitHub Environment).
The response body is read first, because the gateway's error body can override
the status code.

Retried:

- connection-establishment errors (no response was received);
- HTTP 408, 429 and 5xx (except 501) on reads and idempotent `PUT`/`DELETE`. A
  read answered 500 with `failure_class: data_integrity` is not retried: a stored
  row cannot be decoded, and that stays so until it is repaired;
- HTTP 503 with Ferrum Edge's precommit `failure_class: connectivity` and no
  other field besides `error` (no `applied`, `reason`, `rollback`,
  `restore_errors`, `restore_error_details`, `api_specs_at_risk`,
  `confirmation_required`, or any field this build does not model) and a valid
  UTF-8 body, on **every** mutation, creates and `POST /batch` included. Edge's
  admin write gate returns this body, before any handler runs, to every
  config-database mutation for as long as the database is marked unavailable after a failed poll, and `/restore`
  returns it for its own pre-delete aborts, so nothing was written. The
  request is re-sent unchanged (a restore with the identical prepared body and
  namespace token). If every attempt is refused (later attempts that fail to
  connect send nothing and do not change that), a create, batch, `PUT` or
  `DELETE` stops the run as `GatewayReadOnly` saying nothing was written (see
  below), with no verification read and no ambiguous-mutation stop. A `PUT` or
  `DELETE` whose earlier attempt got another retryable answer (a `502`, say)
  may have been applied by it, so it stays a per-resource error. A
  `/restore` reports a per-namespace error and other namespaces continue;
- HTTP 503 on `/restore` when Edge cannot get exclusive access to the namespace:
  the body is
  `{"error":"Namespace mutation is temporarily unavailable; retry later"}` with
  no other field. Edge sends it only before the restore changes anything, so the
  identical prepared body and namespace token are sent again. If every attempt is
  refused, the namespace fails as `RestoreNamespaceBusy` with "nothing was
  written", and other namespaces continue. Usually another write is running. An
  earlier operation with an unknown outcome can also leave the namespace locked;
  that needs the recovery described in Edge's `docs/admin_backup_restore.md`.

  Edge waits for another writer before it answers: first for writes in its own
  process, without a limit, then up to 120 seconds for the namespace's lease in
  the database. With the default `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` of `60`,
  the request usually times out first, which proves nothing: the run stops as
  `AmbiguousMutation` and the restore is not sent again. To get Edge's answer,
  set the timeout well above 120 seconds, for example `180`.

Never retried:

- **Edge's not-ready `/health` document** (HTTP 503 with the documented
  health body). It is the gateway's answer, and a draining gateway may close
  its listener before a retry would land; see
  [Namespace-scoped admin tokens](reference.md#namespace-scoped-admin-tokens).
  Any other `/health` answer is retried by HTTP status alone (408, 429, 5xx
  except 501): mutation markers such as `applied: false` mean nothing on a
  read. If a later attempt then fails to connect, the last HTTP answer is
  reported, not the connection error.
- **501** — for example a standalone-MongoDB gateway without transactions.
  `POST /batch` then falls back to per-resource creates.
- **Any other error from a create or batch `POST`.** The write may have committed.
  GitForgeOps re-reads an authoritative backup instead:
  - the exact resource (or complete batch) is live → an idempotent `PUT`
    records repository ownership, then the create counts. Consumer recovery uses
    a coherent conditional backup and a complete tagged verification read; an
    opaque Basic HMAC cannot prove equality to submitted plaintext;
  - nothing under that id → the create did not commit; it is an ordinary
    failure and the run continues;
  - a different row, or no usable backup → the run stops for reconciliation.
- **`applied: false`** in the body → `CommittedNotLive` (reason
  `config_rejected`, `reload_timeout` or `sequence_unavailable`). The write is
  stored but not live; check gateway health instead of re-sending.
- **Malformed mutation envelopes.** Duplicate keys, incorrectly typed fields,
  null markers and non-object responses cannot establish success or permit a
  retry. Diagnostics withhold response bytes and parser details. Ordinary writes
  accept empty HTTP 204 acknowledgements; batch creates still require matching
  per-kind counts, and conditional restore still requires its complete count seal.
  An invalid acknowledgement leaves the write's outcome uncertain: no blind
  replay, pruning or ledger completion is authorized. Create and batch recovery
  may establish success through authoritative readback and conditional ownership
  assertions; rotation records completion only after confirmed live publication.
- **`/restore` failures** other than the two 503 answers above. A 500 with
  `rollback: incomplete` or `unknown_outcome` is `RestoreNeedsManualRecovery`
  and says not to re-run apply. A 500 with `failure_class: data_integrity` and
  no `rollback` is `RestoreDataIntegrity`: the gateway aborted before deleting
  anything, so the prior configuration is intact, but a stored row in the
  namespace cannot be decoded and every retry fails the same way until it is
  repaired on the gateway. Other namespaces are still reconciled. The error
  names the row (for example `the stored proxy "orders"`) when Ferrum Edge
  identifies it and the id passes Edge's resource-id grammar (an ASCII letter
  or digit, then letters, digits, `.`, `_` or `-`; at most 254 characters).
  The identity comes from the structured field `restore_error_details`,
  `[{"resource_type": "<type>", "resource_id": "<id>"}]`, which Edge 1.5.0
  adds. Edge up to 1.4.0 does not send it; there the text of `restore_errors`
  is read, in its documented form only: `data-integrity failure decoding <type>
  resource "<id>"`. Without an id (`resource_id` left out, or
  `(id unavailable)` in the text), or with an id outside that grammar, only the
  type is named. Any other text names nothing, and neither does a malformed
  `restore_error_details`, more than one entry in it, or one that differs from a
  documented text beside it. Edge up to 1.7.0 gives this `500` only to a restore
  without `If-Match`. GitForgeOps always sends `If-Match`, and Edge then answers
  `503` and names no row. Edge releases after 1.7.0 give the `500` to both. They
  also give it to the two reads before the writes: the conditional backup that
  `full_replace` starts with (`backup_error_details`) and the verification of a
  Consumer (`verification_error_details`). There the run stops as
  `ConditionalWriteUnavailable` before any write, and the error names the row
  under the same rules. A `400` means the gateway's own checks refused the
  payload before it deleted anything, so the namespace is unchanged. The
  repository's resources passed `ferrum-edge validate` before the request, so
  look for the cause in what that check does not see: a gateway of another
  release, or the live rows that API specs own, which `full_replace` sends back
  unchanged. Ferrum Edge 1.4.0 refuses, for example, a `proxy`-scoped plugin on
  a proxy that does not support it, such as `tcp_connection_throttle` on a UDP
  proxy. To see the gateway's reasons, run `ferrum-edge validate --backup` on a
  `GET /backup` export of the namespace, with the gateway's release and
  settings. Restore errors otherwise withhold everything the gateway
  sent (its message, the at-risk spec names, the rollback details) and keep
  only GitForgeOps' own remedy.
- **Request timeouts.** The outcome is unknown; the next run re-diffs.
- **Other 4xx** (400, 401, 403, 404, 409, 412, 422). A `412` answers a
  conditional write; see
  [Changes made during an apply](#changes-made-during-an-apply).
- **3xx.** Redirects are never followed. Because `FERRUM_GATEWAY_URL` is a
  GitHub Environment secret, the error describes the `Location` only by how it
  relates to the configured base (same origin and a different path, a changed
  scheme, or another origin) instead of echoing it; point `FERRUM_GATEWAY_URL`
  at the final origin.

Backoff is full-jitter, up to `500ms · 2^(attempt-1)` and capped at 8 s. A
`Retry-After` (delta-seconds) is honored, capped at 30 s.

## Errors with their own meaning

- **`GatewayReadOnly`.** An authenticated `GET /health` preflight runs before
  the first write. A gateway with `admin_writes_enabled: false`, or in `file`,
  `dp`, `mesh` or `node_agent` mode, fails the run once instead of producing a
  403 per resource. So does a `403` to `GET /health` carrying the admin API's
  explicit "Admin API is in read-only mode" refusal. Edge's not-ready answer
  (HTTP 503 with its health
  document) is read the same way, so its explicit `admin_writes_enabled:
  false` still stops the run; a not-ready gateway that accepts writes only
  prints a warning. An unreachable `/health` only prints a warning. So does a
  minimal-tier body without `admin_writes_enabled`; `rotate` refuses that one
  (see [Namespace-scoped admin tokens](reference.md#namespace-scoped-admin-tokens)).
  A create, batch, `PUT` or `DELETE` that Ferrum Edge still refuses with its
  database-unavailable `503` (`failure_class: connectivity`) after every retry
  stops the run the same way: nothing was written, and the remaining writes
  would be refused too. Re-run once the gateway's database is reachable.
- **`ApiSpecsAtRisk`** (409 with `api_specs_at_risk`) points at
  `--confirm-api-spec-deletion`. See
  [Spec-owned resources](ownership.md#spec-owned-resources).
- **413** on `/restore` names the gateway's
  `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` and suggests incremental mode.
- **`StaleGatewayView`.** A `/backup` answered with `X-Data-Source: cached`
  is the gateway's in-memory fallback, which lacks API-spec documents and
  ownership tags. Every api-mode mutation is refused before allocation or any
  write, and `--allow-large-prune` does not bypass it. A cached single-row
  read before a conditional write stops the run the same way.
- **`StalePlan`.** A row changed after this run planned its write: its
  conditional read disagreed with the plan, or the gateway answered `412` to
  the `If-Match` write. The row is not written and the namespace's remaining
  writes are withheld. See
  [Changes made during an apply](#changes-made-during-an-apply).
- **`UnplannedPluginReference`.** A PluginConfig update or delete would
  have detached the plugin from a proxy outside the plan's expected
  referencing set: apply's reference re-read found that proxy just before
  the write, or the gateway refused the write with `412`. The plugin is not
  written and the namespace's remaining writes are withheld, as for
  `StalePlan`. See [Plugin associations](#plugin-associations).
- **`ConditionalWriteUnavailable`.** A required strong row tag, complete consumer
  verification or coherent conditional snapshot is unavailable or invalid. The
  operation refuses before allocation. Cached reads, audit-admission refusal and
  unsupported transaction topology cannot downgrade to unconditional writes.
  Capability reads do not establish server enforcement of `If-Match`.
- **Namespace-scoped backups** must carry an explicit, matching `namespace` on
  every row, and must not contain duplicate `(namespace, id)` rows within a
  kind. Otherwise the snapshot is rejected before diffing: `diff`, `plan` and
  `apply` fail, `review` withholds its comparison, and `import` refuses.
- **Count seals.** A backup whose `counts` / `resource_counts` disagree with
  its contents is a warning for read-only commands and refuses the namespace
  for `apply` and `import`.
- **404 on DELETE** counts as success; the gateway cascades some deletes
  itself.
- **Namespace discovery** stops with an error after 100,000 rows without a
  complete listing, rather than returning a truncated list.

Incremental errors are collected per resource: 99 successes and 1 failure
report exactly that, and the CLI exits non-zero. Read-only refusals, stale
views, missing entity-tags, unsupported backup sections and restore rollback
damage stop the whole run.

## Apply ordering and the batch fast path

Incremental apply orders the diff by dependency, because the gateway enforces
referential integrity:

| Rank | Operations |
|---|---|
| 0 | Add/Modify Upstream, Add/Modify Consumer |
| 1 | Add PluginConfig, then Modify PluginConfig |
| 2 | Add/Modify Proxy (including new proxy + scoped-plugin create batches) |
| 3 | Delete Proxy |
| 4 | Delete PluginConfig |
| 5 | Delete Upstream, Delete Consumer |

Deletes come last: an upstream cannot be deleted while a proxy references it,
so the proxy change must land first.

- **Failed writes defer deletes.** If any add or modify in a namespace fails,
  every planned delete in that namespace is deferred for this run and reported
  separately. Deferred deletes keep their ledger entries. `plan` and `diff`
  describe deletes as conditional for this reason.
- **Renames are not atomic.** Moving a routing key (for example a
  `listen_path`) to a new proxy id conflicts with the incumbent on every retry.
  Modify the existing id, or stage the replacement on a different routing key
  first.
- **Consumer username renames wait on `access_control`.** The gateway refuses
  (409) a Consumer `username` change while any `access_control` plugin config
  in the namespace still names the previous username in `allowed_consumers` or
  `disallowed_consumers`. So an `access_control` modify that removes the
  previous username of a Consumer renamed in the same run is written at the
  front of rank 0, and the rename follows in the same run. Only declared
  modifies that stay `access_control` move; deletes and every other plugin
  write keep their rank. A config cannot name both usernames during the
  change, so until the rename lands the Consumer still carries its previous
  username: an allow-list naming only the new username briefly refuses it, and
  a deny-list naming only the new username briefly stops denying it. The rename
  still fails while the desired configuration or an undeclared config names
  the previous username. A config deleted in the same run never releases it:
  the refused rename defers that delete on every retry, so remove the config,
  or the previous username from it, in an earlier apply. `diff`, `plan`, the
  apply preview and the PR review print this notice whenever an incremental
  diff renames a Consumer. `full_replace` makes the change atomically per
  namespace.
- **Proxy deletes send `cleanup_orphaned_upstream=false`**, so the gateway
  never deletes an upstream behind the repository's back.
- **Plugin retention.** Proxies are deleted before plugins. Plugins that a
  proxy whose delete failed references are kept, and so are `global` plugins
  that still guard it.
- **Routes stay guarded.** See [Guarded routes](#guarded-routes).

When a namespace's diff is **only adds**, apply uses `POST /batch`: one
transaction per chunk, chunked under the gateway's 1 MiB body limit. A new
proxy and its new scoped plugins always go in the same chunk. A batch counts as
applied only for HTTP 200/201 with a complete `created` object whose
`proxies`, `consumers`, `plugin_configs` and `upstreams` counts match the
chunk. Anything else (including 207) is ambiguous and is resolved by the
readback described under [Retries](#retries), never by replaying the batch.

**Exception:** when one of the added Consumers has a plaintext `basicauth`
`password` (a brokered one counts, because it is resolved by then), apply sends
one create per resource in that namespace instead. It records a
[binding for each password](reference.md#validation-and-diagnostics), which needs
the `updated_at` value of that Consumer's own write, and a batch answers only
with counts. The namespace is then not created in one transaction: if a create
fails, the resources whose creates succeeded stay on the gateway, and the next
apply sends the missing ones. Only a new proxy and its new scoped plugins still
go through `POST /batch` together. A `password_hash` does not have this effect.

A 501 or a definitive rejection (400/409/413/422) allows falling back to
independent creates, except for a new proxy with new scoped plugins: that pair
must be created together in a transactional `POST /batch`, so an unsupported or
oversized cycle is reported rather than publishing an unprotected proxy.

Retargeting an existing plugin to a brand-new proxy cannot use a create-only
batch; the gateway rejects that plugin update, so apply withholds the proxy
create and defers pruning. Create the proxy in an earlier apply, or use
exclusive `full_replace`.

## Guarded routes

Incremental apply writes one row at a time, so it checks at every step that no
route is served without a guard the plan keeps. A guard is authentication (the
`require_auth_plugin` allowlist, or the built-in authenticators without a
policy) and any other plugin that can refuse a request: authorization,
security, traffic and AI plugins, and custom plugins. `cors`, transformation
and telemetry plugins are not guards.

- **A proxy waits for the plugins it depends on.** A proxy create or update is
  withheld when a plugin config it references failed to write, and when an
  enabled `global` guard that covers it failed to write. A `global` guard does
  not cover a proxy with its own instance of the same plugin. This holds for
  single writes, for later `POST /batch` chunks and for the individual creates
  after a rejected batch. Batches carry `global` plugin configs before any
  proxy.
- **A plugin write must not uncover a route.** Ferrum Edge detaches a plugin
  config from its proxies when its scope becomes `global`, or `proxy` with
  another target, and a config that stops being `global` stops covering every
  proxy at once. If the plan would take a guard off a live proxy with one write
  and restore it with a later one, or delete the proxy later, apply refuses the
  namespace before writing anything. `plan` lists the writes under
  `=== Apply Blockers ===`, sets `apply_blocked` and
  `unprotected_transitions` in its JSON and exits 1, and the PR review's
  verdict says apply is blocked. An example is changing a `key_auth` config
  from `global` to `proxy_group` under the same id.
- **An earlier failure stops the writes that relied on it.** Disabling an old
  guard is not sent when the write of its replacement failed.

Since Ferrum Edge 1.3.0, a control plane can send each of these writes to its
data planes about a second after the commit. The order of the writes is what
keeps routes guarded there; the time between them does not matter.

To make such a change with incremental apply, declare the replacement under a
new plugin config id, attach it to the proxies, and remove the old config in the
same change. Apply creates the replacement, attaches it, and deletes the old
config last; if any write fails, the delete is deferred. Two separate applies
also work. `full_replace` (exclusive ownership only) makes the change
atomically per namespace and is not affected by this check.

## Changes made during an apply

`apply` plans each namespace from the `/backup` it reads before allocating and
delivering credentials, so another writer can change the gateway before the
writes go out. Incremental apply therefore never overwrites or deletes an
existing row unconditionally. For every modify, delete, pending-create
ownership assertion, adoption claim and ambiguous-create ownership assertion it:

1. reads the row with `GET /<kind>/{id}` and requires a strong `ETag` for the
   stored row;
2. compares that row with the row it planned against; and
3. sends the `PUT` or `DELETE` with `If-Match: <etag>`.

The Ferrum Edge v0.9.6 tag source (tagged, never published) includes this
conditional-write capability, with no minimum-version claim
([tag source](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.6/src/admin/preconditions.rs),
[Edge PR 5661](https://github.com/ferrum-edge/ferrum-edge/pull/5661)). Apply
probes only for a strong `ETag` and always sends `If-Match`. The operator must
qualify the exact released gateway build to establish that it honors
`If-Match`; a server that returns tags but ignores the condition is not
detected or automatically refused. This capability does not certify the rest
of the gateway's backup or consumer representation for this client. Apply
still requires explicit matching namespaces, authoritative ownership metadata
and comparable consumer credentials; the lifecycle suite must pass against
the exact gateway build. Pending gateway fixes to those representations are
not implied by the v0.9.6 source.

Edge compares the tag and commits the write under one namespace admission lease
that every admin writer (CRUD, `/batch`, `/restore`, `/api-specs`, credential
endpoints) takes, so a change that lands after the read is refused with
`412 Precondition Failed` instead of being overwritten. The read refuses what
changed before it:

- **Ownership moved.** A row that gained, lost or changed its `api_spec_id` is
  not written: an `/api-specs` import claimed it after the plan. See
  [Spec-owned resources](ownership.md#spec-owned-resources).
- **Content changed.** A row that differs in anything but server timestamps is
  not written, so someone else's edit is not reverted. An update is also
  refused when the row now carries a nested field this build cannot represent,
  because the write would reset it.
- **Row gone.** A delete is not sent and counts as already gone; sending it
  could only remove a row someone created since. An update is refused.

The plan's `/backup` is normalized by the gateway as it loads, while the
single-row read returns the row as stored, so a row stored before a
normalization rule existed can read differently without having changed. When
the read disagrees with the plan, apply reads `/backup` once more, after the
read, and goes ahead only if that backup still shows the planned row: a change
made before the read shows there in the plan's own form, and a change made
after it fails the `If-Match`. Such a row is never refused forever.

One such backup serves the whole namespace. A later read that also disagrees
with the plan reuses the namespace's latest backup when the backup shows that
row with the same server `updated_at` as the read. Ferrum Edge advances
`updated_at` on every write to a row, including the association changes a
plugin write makes to a proxy, so both then show the same stored version. Any
other read, such as one of a row this run or another writer changed since that
backup, takes a fresh backup after the read, as above.

A refused write (by the read or by a `412`) is a per-resource error naming the
row, and it proves the namespace's plan stale: **nothing more is sent to that
namespace** in this run. Its remaining creates and updates are reported as
withheld, its deletes are deferred, and adoption is skipped. Other namespaces
continue, and the run exits non-zero. Re-run apply to plan against the current
gateway.

A `412` that answers a retried `PUT` (an earlier attempt reached the gateway,
got a retryable answer and was sent again) may be refusing a replay of this
run's own committed write. Apply reads the row once more and counts the write
as applied when the row now carries what it sent and no API spec owns it.
Consumers are never counted that way: credential transformations, particularly
opaque Basic HMACs, cannot prove that the earlier plaintext write committed.
Their refusal says the earlier attempt may have committed, and the re-run
reconciles it.

A read served from cache (`X-Data-Source: cached`) or one without a strong
`ETag` stops the run: no write can be made conditional on it. The apply
preflight, before any credential is allocated or any row written, reads one
row the run will overwrite to check for a strong tag, so a missing tag is
refused up front rather than after earlier creates landed; `doctor --scope
gateway` checks for the tag too. Neither check verifies that the server honors
`If-Match`; operator qualification of the exact released build must establish
that safety requirement. A read that fails refuses that write like any failed
write.

**Consumers** require exact stored evidence. Before allocation, apply captures
`GET /consumers/{id}/verification` for the consumer targets. Its comparison-only
canonical projection must still match the original archival backup. The raw row
and row token stay separate from that projection. Immediately before modify,
delete, pending assertion or shared ownership claim, complete verification must
match the planned evidence, including hidden/custom fields and legacy entries;
the write uses its row `If-Match`. Unknown fields are not discarded to make a
match. A desired update or replacement that would lose retained credential fields
refuses. Omitted hidden Basic/custom types survive incremental PUT under the
server's omission semantics; they cannot be omitted from a replacement that
keeps that consumer. Basic HMACs use a gateway key and remain opaque; the admin
signing key is never used to infer plaintext equality.

**Full replacement** captures all four resource arrays and row-token maps,
verbatim spec documents and the namespace token in one primary transaction.
The token covers the entire namespace, including trust, ownership and namespace
metadata, and detects delete/recreate or change/revert cycles. Every prepared
restore carries that original token, including empty namespaces and confirmed
spec deletion. `412` abandons the prepared body and requires a new plan; there
is no fresh-token replay. Trust and authoritative empty spec sections remain
omitted under the existing server semantics. The former spec-document reread
is not a concurrency guarantee and is no longer used.

`doctor --scope gateway` probes complete verification and coherent snapshots
using GET only. No consumer to probe means unknown, never pass. A missing
capability refuses the operation that needs it. Ordinary diff, plan, review and
viewer drift reads retain their current endpoints and explain these runtime
requirements. The conditional API owner contract was published at Edge
`c764084b3b51c3f7ffde268c039688d35e49c553`. The paired gateway is published
v1.7.0, with exact binary and image pins in the
[release baseline](../release/baseline.json). The release gate requires
GitForgeOps enforcement qualification against those bytes; each published
[GitHub Release](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases)
links that automated lifecycle acceptance run.
Edge operator changes to review:
[v0.9.15](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.15/docs/upgrade_guide.md#upgrading-to-0915)
(external identity headers; plugin-config environment references only under
`FERRUM_PLUGIN_SECRET_<NAME>`),
[v0.9.17](https://github.com/ferrum-edge/ferrum-edge/blob/669c574c1d1e88e84dccb26a8159939e6694644d/docs/upgrade_guide.md#upgrading-to-0917)
(namespace-bounded admin tokens; cached admin misses report unavailable rather
than deleted),
[v0.9.19](https://github.com/ferrum-edge/ferrum-edge/blob/510ce7121c3d9754110d330a30a3bd9b7a7b278e/docs/upgrade_guide.md#upgrading-to-0919)
(refuses several plugin configurations v0.9.17 accepted; requires
`expected_proxy_ids` on PluginConfig writes),
[v0.9.20](https://github.com/ferrum-edge/ferrum-edge/blob/e4a606a00352674daaef08636e3e359e6c48ba18/docs/upgrade_guide.md#upgrading-to-0920)
(plugin configs reject unknown keys in nested objects; stalled proxy clients
are cut after `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`),
[v0.9.21](https://github.com/ferrum-edge/ferrum-edge/blob/f9915358c8032214f4034a17c28cdf72d14006c3/docs/upgrade_guide.md#upgrading-to-0921)
(removes `Proxy.pool_max_requests_per_connection` and deprecated plugin
options; `/restore` accepts only `api_specs.section_version: "2"`; viewer-key
reads get no `ETag`),
[v1.0.0 / v1.0.1](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-101)
(freezes the `V001` core SQL baseline so 0.9.x databases rebuild from a logical
backup; removes `health_checks.passive.gateway_error_codes` and
`split_external_local_origin_errors`; bumps ConfigSync to `1.0.1+configsync.r10`),
[v1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/2835498fa6b0f270ea3e1110553fed55e2fc3c0c/docs/upgrade_guide.md#upgrading-to-110)
(no database migration; ConfigSync build identity `1.1.0+configsync.r10`;
repeated query credentials are refused; `ai_rate_limiter` answers an oversized
request with `400`; `backend_path` joins with exactly one `/`; HTTP/3 bridged
requests send the target's authority as `Host`),
[v1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/ff9cd8e0fc4a1456505d378d922773e9b3fbdb13/docs/upgrade_guide.md#upgrading-to-111)
(no database migration; ConfigSync build identity `1.1.1+configsync.r10`;
native HTTP/3 backends get one `Host` header with the target's authority
unless it is preserved; `serde_json` security update),
[v1.2.0](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-120)
(no database migration; ConfigSync build identity `1.2.0+configsync.r12`;
`backend_path` and target `path` values with `?`, `#` or whitespace are
refused; configured regular expressions have size limits; `jwks_auth` refuses
OpenID Connect ID tokens unless a provider sets `allow_id_tokens: true`; adds
four passive-health fields and the PagerDuty and Opsgenie alert channels),
[v1.2.1](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-121)
(no database migration; ConfigSync build identity `1.2.1+configsync.r12`; time
limits for connecting to a silent mesh control plane or SPIRE agent),
[v1.3.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-130)
(no database migration; ConfigSync build identity `1.3.0+configsync.r12`; a
control plane broadcasts an admin write soon after the commit; `POST /batch`
can answer `409` until a stored invalid `udp_rate_limiting` attachment is
repaired; adds `cache_verified_tokens` and `redis_local_copy_max_bytes`),
[v1.4.0](https://github.com/ferrum-edge/ferrum-edge/blob/51db83be5d135b3d0351914a5555d52622a98865/docs/upgrade_guide.md#upgrading-to-140)
(no database migration; ConfigSync build identity `1.4.0+configsync.r12`;
`/restore` refuses a `proxy`-scoped plugin on a proxy that does not support it;
MySQL refuses values that are too long for their column),
[v1.5.0](https://github.com/ferrum-edge/ferrum-edge/blob/bb0ac8d7ef7b4730503da236ac2ec4ede0a83366/docs/upgrade_guide.md#upgrading-to-150)
(the first 1.x database migration, SQL `V002` / MongoDB index plan version 2,
which adds one index; 1.4.0 does not start on a migrated database, so back up
the database first; ConfigSync build identity `1.5.0+configsync.r12`; adds
`restore_error_details` to the `500` answer of an unconditional `/restore`),
[v1.6.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-160)
(no new database migration; ConfigSync build identity `1.6.0+configsync.r12`;
refuses mesh and plugin settings that 1.5.0 ignored or could not enforce; a busy
namespace answers `503` with `Retry-After: 1`; a proxy with `listen_path` and
`listen_port` may omit `backend_scheme`; a proxy write keeps a `proxy_group`
config that no proxy lists yet), and
[v1.7.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-170)
(no database migration; ConfigSync build identity `1.7.0+configsync.r12`; AI
plugins check more text of requests and answers; no Admin API change).

**Proxies and their plugins.** Ferrum Edge rewrites a proxy's association list
itself when a scoped plugin is created, retargeted or removed. A proxy this
run reads after its own plugin writes is compared without the associations to
the plugin configs this run created or retargeted, and with every other
association: one someone attached or detached concurrently is a change, so the
repository's list never silently reverts it. A `proxy`-scoped write may attach
the plugin to its target, so those associations are left out; an update that
keeps a plugin's `proxy_group` or `global` scope rewrites no association, so
every association to that plugin stays in the comparison. The same exclusion lets one apply move a
scoped plugin to another proxy and delete the proxy it left.

A delete compares the row as this build decodes it, so a concurrent change
confined to a nested field this build does not model does not refuse a delete.

Creates need no precondition, because `POST` and `POST /batch` are create-only.
After an ambiguous create, the row is read before the verification backup, and
a row that carries an `api_spec_id` is never claimed, even when its content
matches.

### Plugin associations

Deleting a plugin config makes Ferrum Edge remove every proxy association to
it, and updating a plugin config to `scope: proxy` or `scope: global`
removes every association except the `proxy` target. Association rows are
not part of the plugin config's `ETag`, so `If-Match` on the plugin cannot
see a proxy that attached the plugin after the plan.

Every PluginConfig update and delete sends the plan's expected referencing
proxy set (the proxies the plan's live view showed referencing the plugin plus
the proxies the repository declares referencing it) as `expected_proxy_ids`.
Ferrum Edge checks it against the proxies referencing the config at write time,
atomically with the write under its namespace admission lease, and refuses with
`412` when a proxy outside the set (and outside the target an update keeps)
references the config.

That refusal surfaces as `UnplannedPluginReference`, and the namespace's
remaining writes are withheld, as with `StalePlan`. Declare the reference in
the repository to keep it, or re-run apply to accept detaching it: the next
plan's live view then shows the late proxy, so the write proceeds and detaches
it.

## Ordering between runs

Applies to one environment are serialized by the `ferrum-apply-<env>`
concurrency group, which `rotate.yml` shares. A queued run still checked out
its triggering commit, so after taking the lock `apply-on-merge.yml` and
`rotate.yml` fetch the protected branch, move onto its **current** head, and
print both:

```
Triggering commit: 4f2c...
Protected main HEAD: 9ab1...
```

The binary, the desired resources and `.state/<env>.json` all come from that
head. So a merge queued behind another reads the ledger the earlier apply
published. Before building anything, the run is refused if:

- the triggering commit is no longer an ancestor of the head
  (`Stale deployment`), or
- the head changed a [deployment input](../README.md#deployment-inputs-one-list-for-scheduling-and-for-supersession)
  since the triggering commit (`Superseded deployment`).

Both workflows run both checks. For a rotation the triggering commit is the
one it was dispatched from, so its environment approval never carries a newer
binary, helper or resource change; see
[A superseded rotation](../README.md#a-superseded-rotation).

Policy-override lookup and credential delivery stay tied to the triggering
merge's PR; the supersession check guarantees no later PR's input is applied
under that attribution. The classifier is taken from the triggering commit and
piped into an isolated interpreter
(`git show "${TRIGGER_SHA}:..." | python3 -I - classify ...`), so a newer head
cannot approve its own helper changes. `check_supply_chain.py` accepts only
that form. See also
[GitHub launch controls](github-launch-controls.md#scheduling-and-supersession-are-one-list).

## Post-apply convergence

After a successful api-mode apply, GitForgeOps calls `GET /cluster` and prints
one advisory line; it never fails the apply. The line reports only what the
answer contains:

- When the gateway serves the call, a `convergence: mode=…` summary of what
  its answer reports: for example connected data-plane and mesh-node counts
  with the oldest `last_sync_at`, a data plane's control-plane connection, a
  database- or file-mode gateway's message that there is no cluster, or
  `no connected nodes reported`. A `config_diverged` flag adds a warning.
- A `403` to the run's namespace-scoped token, which is what Ferrum Edge
  v0.9.16 and later answer, because `GET /cluster` is fleet-global:
  `convergence status unavailable: GET /cluster is fleet-global, and the
  gateway does not serve it to this run's namespace-scoped admin token`. Against
  those gateways this is the expected line.
- Any other failure (a timeout, an unreadable body):
  `convergence status unavailable`.

To see node counts and sync times, read `GET /cluster` on the control plane
with a separate operator credential that carries no `ns` claim. See
[Namespace-scoped admin tokens](reference.md#namespace-scoped-admin-tokens).

## Timeouts

| Variable | Default | Bounds |
|---|---|---|
| `FERRUM_GATEWAY_CONNECT_TIMEOUT_SECS` | `10` | TCP + TLS connect to the Admin API |
| `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` | `60` | one whole Admin API request |
| `FERRUM_GITHUB_CONNECT_TIMEOUT_SECS` | `10` | TCP + TLS connect to the GitHub API |
| `FERRUM_GITHUB_REQUEST_TIMEOUT_SECS` | `30` | one whole GitHub API request |

Raise the request timeout for a very large `/backup` or a slow `/restore`, and
the connect timeout for a slow load balancer. No timeout makes a response over
64 MiB readable; see [Scale](#scale). In CI, set these as variables of the
GitHub Environment; see
[GitHub Actions variables](reference.md#github-actions-variables).

## Scale

| Dimension | Limit | Notes |
|---|---|---|
| Environments per repository | no fixed limit | Each needs a GitHub Environment; the matrix runs them as parallel jobs, within your plan's concurrent-job limit. |
| Namespaces per environment | no fixed limit | |
| Admin API reads in flight | 4 | `diff`, `plan` and `review` read namespaces, and apply planning reads consumers, up to four at a time. The first `429`, `5xx` or retried connection failure on a read limits the rest of the run to one at a time. Each read keeps its usual retries. Viewer-credential exports and all writes are always sent one at a time. |
| Admin API response | 64 MiB | A namespace whose `GET /backup` is larger cannot be applied or imported. `plan` reports the error and makes no live comparison, but it can still exit `0` on its offline checks. A namespace whose `GET /config/export` is larger cannot be compared with the viewer key. The error names the limit. Spread such a configuration over several namespaces. |
| `import --from-file` document | 64 MiB | A larger file is refused before anything is written. |
| Resources per apply | gateway-limited in api mode | Incremental apply is roughly O(changed resources). `full_replace` sends one large request per namespace; prefer incremental on very large gateways. |
| Credential slots per environment | about 7,000 | 16 bundle shards; see [Storage](credential-broker.md#storage). |
| Bundle write concurrency | one run per environment | The `ferrum-apply-<env>` group covers apply and rotate. |

Every declared environment needs a committed `.gitforgeops/config.yaml`
entry: without the file, `apply-on-merge.yml` deploys nothing and
`drift-check.yml` fails its preflight. The implicit `default` environment is a
local CLI fallback driven by `FERRUM_*` variables, never a workflow target.
