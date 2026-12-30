# Ownership and the state ledger

How GitForgeOps decides what it may change or delete on a gateway. The
[README](../README.md#ownership-modes) has the short version.

## Resource classes

Every live gateway resource is one of:

1. **Declared** — in the repository's desired config now.
2. **Previously managed** — applied by the repository before, no longer
   declared (an intentional removal).
3. **Unmanaged** — on the gateway, never put there by the repository.
4. **Spec-owned** — carries an `api_spec_id`, meaning the gateway's OpenAPI
   spec importer (`/api-specs`) created it.

"Previously managed" comes from the ownership ledger, `.state/<env>.json`.

## `shared` mode (default)

- Declared resources are added and modified.
- Previously managed resources are deleted.
- Unmanaged resources are **left alone** and reported in PR review.
- `full_replace` is rejected, because it would wipe unmanaged resources.

Use it when people still change the gateway outside the repository, or for
sandbox environments.

### Pending-create journal

Immediately before an API create, GitForgeOps records the key in a
pending-create journal in the ledger. Pending keys do not grant deletion
authority. On the next authoritative backup:

- If the live row exactly matches the declaration, an idempotent `PUT` makes
  the repository its last writer, and only then does the key become managed.
  Equality alone never grants deletion authority, because an administrator
  might have created the same row.
- If the row is absent, it is an ordinary add.
- If the declaration has since disappeared, the entry is dropped with a warning
  naming the row. In `shared` mode the row is then unmanaged and never deleted;
  in `exclusive` mode it is an ordinary prune candidate.

The journal survives a crashed process, because the apply workflow commits
state under `if: !cancelled()`. It does not survive a cancelled workflow or a
lost runner; the next run then sees the created row as unmanaged (shared) or
prunable (exclusive). `full_replace` does not use the journal.

## `exclusive` mode

- The repository is authoritative for the namespaces in
  `ownership.namespaces`, which is required.
- Unmanaged resources in those namespaces are **pruned**.
- `ownership.large_prune_threshold_percent` (default `25`) stops an apply that
  would delete more than that share of the prunable live resources in the
  selected owned namespaces, unless `--allow-large-prune` is passed.
  API-spec-owned rows count only with `--confirm-api-spec-deletion`. The
  comparison uses the exact ratio, so an exact match is allowed.

Every command that loads desired resources (`validate`, `plan`, `review`,
`diff`, `export`, `apply`) enforces the namespace list after overlays and
namespace filtering, before validation or any gateway call. Gateway resources
use their effective namespace; `MeshConfig` fragments use their
`resources/<namespace>/mesh/` directory. A fragment from an unowned directory
is refused with its namespace and label (`namespace/mesh/id`). A namespace
filter outside the owned list is refused even when it selects nothing.

Use it for production or regulated environments where Git is the single source
of truth. Do not use it for a namespace another tool also provisions into; see
[Sharing a namespace with other tools](#sharing-a-namespace-with-other-tools).

## Sharing a namespace with other tools

Other Ferrum products create gateway rows of their own. Ferrum Nexus, for
example, creates the proxy and auth plugin of every API it publishes and, once
a portal account or application is approved or issued a credential, a consumer
for it, in the namespace its `FERRUM_NAMESPACE` names, which must be the
gateway's proxy namespace. Those rows are not in your repository, so
GitForgeOps classifies them as unmanaged unless its ledger records them.

- **`shared` mode** never itself deletes an undeclared row its ledger does
  not record; it lists it under unmanaged resources. Use `shared` for any
  namespace another tool provisions into. A row this repository applied or
  adopted earlier (in exclusive mode, for example) stays in the ledger after
  its declaration is removed, and shared mode then deletes it: for an
  existing deployment, follow step 4 below. In either mode, Edge also
  cleans up rows on its own when an apply updates or deletes a proxy, and no
  plan shows it. It removes a `proxy_group` config that loses its last proxy
  in that write, and can remove an upstream (other than a spec-owned one) that
  the change leaves without a reference. Before applying, check each proxy
  `MODIFY` or `DELETE` for an `upstream_id` or group config it stops
  referencing (step 4 says how to keep one). Edge 1.5.0 and older remove every
  `proxy_group` config in the namespace that no proxy references, one that you
  left unattached on purpose included: look for such configs too while your
  gateway runs one of them.
- **`exclusive` mode** prunes them on the next apply, like any other
  undeclared row that is eligible for pruning (rows an API spec import owns are
  kept unless the apply passes `--confirm-api-spec-deletion`; see
  [Spec-owned resources](#spec-owned-resources)). That is the mode's contract,
  not a fault. The
  `large_prune_threshold_percent` guard does not protect you once your own
  rows are live: three Nexus rows next to twelve live declared resources are
  20% of the prunable set, under the default 25%.

The `provisioned-by` label the suite stamps (`ferrum-nexus`, `ferrum-foundry`,
…) is attribution, not ownership, so it does not exempt a row from pruning.
GitForgeOps does show it. When a `DELETE` would remove a row whose live
`provisioned-by` label names a tool other than GitForgeOps, `diff`, `plan` and
the [apply preview](reference.md#apply-preview) append
`[provisioned-by: <tool>]` to that line and print a warning that counts the rows
per tool. PR review adds the label to each such row it shows in the Changes
table (the table lists at most 100 changes, and size trimming can drop more) and
the warning, which counts every such deletion, to the environment banner. In
`--format json`, `diff` and `plan` report the same warning as
`foreign_provisioned_deletion_notice` and the per-tool counts as
`foreign_provisioned_deletions`, an array of
`{"tool": …, "withheld": false, "count": …}` with one entry per distinct label.
The warning's total always counts every such deletion, but its tool list is
bounded (20 tools in the terminal, a byte budget in the review) and counts the
rest as more tools; the JSON array has the complete breakdown, withheld group
included.
Labels are live gateway text, so every display shows at most 64 characters of
one (then `…`), with control, bidi and zero-width characters replaced (two long
labels can therefore look alike), and redacts a registered secret. When a registered
secret cannot be redacted safely, every label is withheld and the reports
count those rows in one entry: bare `[label withheld]` in the terminal,
`{"tool": null, "withheld": true, …}` in JSON, and *label withheld* in the
review. The review shows a label only inside a code span, where Markdown is
inert; if the output scrub run on the comment before it is posted would cut
into that code span (a registered secret that spans its delimiter), the label
is shown as *label withheld* instead. In terminal output and in the review, a
label holding brackets, parentheses, commas, quotes, backslashes or edge
whitespace is shown in double quotes, with `"` and `\` escaped. A blank label
names no tool. The warning never blocks an apply. If you see it and the other tool
still manages those rows, do not apply.

Deleting Nexus rows is not cleanly reversible. With `incremental` apply, an
API Nexus published with the default `docs_only` enforcement loses its proxy
and answers `404`. One published with `routes` enforcement has a proxy its API
spec import owns, which an apply without `--confirm-api-spec-deletion` keeps,
but the authentication, access-control and other configs Nexus attached to
it are ordinary rows and are deleted, so the API keeps serving without them
until an operator takes it down (step 1 of the recovery below). A
`full_replace` apply sends one restore per namespace: Edge refuses the
restore of a namespace where such a proxy still references configs it drops,
and leaves that namespace untouched, but namespaces the same apply restored
before it stay replaced. Restoring an Edge backup taken before the prune brings the rows back
with the credentials they held at that point, and rolls back everything else
the restore covers. Without one, Nexus's repair
(`POST /api/admin/gateway/repair`, then "Restore gateway deployment" per API)
recreates each client consumer but revokes every credential it held, so every
client must issue new keys. As long as the namespace stays exclusive, the next
apply deletes the restored rows again.

To run GitForgeOps next to Nexus on one gateway:

1. Give the namespace Nexus provisions into `shared` ownership, with
   `incremental` apply: `full_replace` works only with `exclusive`, so
   changing just the mode of an environment like the `production` example
   leaves an invalid configuration.

   ```yaml
   production:
     overlay: production
     apply_strategy: incremental
     ownership:
       mode: shared
   ```

   An `exclusive` environment must not list that namespace in
   `ownership.namespaces` (and then cannot declare resources in it); owning
   other namespaces exclusively is safe.
2. Do not declare a resource Nexus created. A declared row is reconciled to
   the repository's version, which overwrites what Nexus deployed. Identify
   Nexus rows with the portal inventory and matching rules in Nexus's
   [runbook](https://github.com/ferrum-edge/ferrum-nexus/blob/main/docs/operations.md#sharing-the-namespace-with-gitforgeops)
   (the gateway ids Nexus stores, and any consumer whose live username
   matches a `ferrum_username` Nexus stores), not only by the
   `provisioned-by: ferrum-nexus` label: the label is an attribution hint
   that an Admin API update can remove. Every "Nexus row" check in steps 4
   and 5 uses those rules.
3. Run every plan you rely on below against the gateway with the scope the
   apply will have: the same environment, gateway and credentials, and the
   same namespace selection. The bundled workflow sets no namespace filter,
   so unset `FERRUM_NAMESPACE` locally (a local value narrows the comparison
   to that one namespace and can hide the one that matters) and keep any
   `namespace_filter` the environment configures. A plan counts only if it
   compared live state: its `=== Changes ===` section must list changes,
   `ADOPT` lines only, or `None (in sync)`, not
   `SKIPPED (no live config available)`, and it must carry no
   `=== Live Data Provenance ===` warning.
4. When an existing environment switches to `shared` (from `exclusive`, or
   when it stops declaring rows Nexus now manages), switching is not enough:
   shared mode still deletes a row the ledger records as applied or adopted
   by this repository once it is no longer declared, and still overwrites a
   row the repository declares. The bundled `apply-on-merge.yml` applies as
   soon as the change merges, and an apply still running the old
   configuration can add to the ledger (an adoption, for example) after you
   checked it. So first drain the old configuration: wait until no
   `apply-on-merge.yml` run for the environment is running or queued, and
   merge nothing else that triggers an apply for it until the switch has
   merged. Keep the workflow enabled: it runs only on pushes to `main`, so
   the switch's merge must trigger it. Then check all three on the
   branch, against the current `main`, and merge:
   - **Ledger:** read `.state/<env>.json` on `main`. If it records a Nexus
     row, remove that entry in the same pull request through the state
     override ([State file trust model](#state-file-trust-model)).
   - **Declarations:** run `gitforgeops export --env <env> --no-mesh` on the
     branch (it prints the assembled gateway resources, overlays included,
     without writing or retracting `assembled/mesh.yaml`) and check that it
     declares none of the Nexus rows' ids. A declaration that stays lets a
     later apply overwrite or reclaim the row.
   - **Plan:** run `gitforgeops plan --env <env>` on the branch as in step 3
     and check that it shows no `DELETE`, `MODIFY` or adoption of a Nexus
     row.

   Before the switch merges, also take a full Edge backup of the namespace
   (its database, or `GET /backup` with `X-Ferrum-Namespace` set to it, no
   `resources` filter, and no `X-Data-Source: cached` on the response), so
   rows Edge cleans up as a side effect of the first shared apply's proxy
   writes (above) can be recreated. If the plan modifies a repository proxy
   that carries an operator's `proxy_group` membership or upstream the
   repository does not declare, settle it in the repository before the
   merge: declare the group config as a `PluginConfig` together with its
   entry in that `Proxy`'s `plugins`, and the upstream as an `Upstream` with
   the `Proxy` keeping its `upstream_id`. Otherwise the first shared apply
   detaches it and Edge deletes it, and an authentication group stops
   protecting the route as soon as the apply lands. After that apply,
   compare the namespace's upstreams, plugin configs and proxy memberships
   with the backup and restore what Edge's cleanup removed.
5. Before switching a namespace from `shared` to `exclusive`, run the plan
   with the new setting as in step 3. Then check every `DELETE` against the
   live rows, not only the attributed ones: a `[provisioned-by: <tool>]`
   suffix shows another tool's row, but a missing or withheld label does not
   prove the row is yours.

If an exclusive apply already deleted Nexus rows:

1. Block every route of the Nexus namespace first, at the ingress in front
   of Edge: the Nexus APIs and every other route there, GitForgeOps's and
   other tools' included, since the prune may also have deleted a
   namespace-global config (an IP restriction, for example) that protected
   all of them, and a surviving `routes` proxy may be serving without its
   policy. Keep each route blocked until it has been verified; the next
   steps take time. Nexus's
   [runbook](https://github.com/ferrum-edge/ferrum-nexus/blob/main/docs/operations.md#sharing-the-namespace-with-gitforgeops)
   (ferrum-edge/ferrum-nexus#790) gives the same recovery from the portal's
   side: block first, switch to shared, restore the matching Edge and Nexus
   backup pair or run the gateway repair, then reconcile, confirm each
   route's policy is back and test it through Edge before lifting the block.
2. Stop the deletions before anything is restored: switch the environment
   to `shared` with `incremental` apply as in step 4 above (drain the old
   applies, run the three checks, merge), and confirm the first apply after
   the merge ran with the shared configuration.
3. If consumers were deleted and you have an Edge backup taken before the
   prune, with the Nexus backup taken with it, that holds the credentials
   clients use now, restoring the pair is the only way to keep those
   credentials working. A backup brings back only the consumers and
   credentials it contains: a consumer created, or a key rotated, after it
   was taken stays lost. Restoring the pair is a
   point-in-time rollback, and its scope depends on the method: Edge's
   `POST /restore?confirm=true` replaces the whole namespace the request
   selects, so send it, and the `GET /backup` it restores, with
   `X-Ferrum-Namespace: <Nexus namespace>` (without the header Edge selects
   `ferrum` and rewrites the restored rows into it). Restoring Edge's
   database with its own tooling rolls back every namespace in that
   database. Across that scope, rows any tool, GitForgeOps included, added
   since disappear, and keys revoked or rotated since come back. Stopping
   Nexus does not stop Edge serving, so extend the block of step 1 to Edge's
   traffic for that whole scope before restoring, and pause every writer to
   that scope (other tools' deployments, Admin API changes) except the
   reconciliation's own writes below; hold the block and the pause until the
   reconciliation is done. Restore it only as Nexus's
   [backup and restore runbook](https://github.com/ferrum-edge/ferrum-nexus/blob/main/docs/operations.md#5-backup-and-restore)
   describes, with the matching Nexus backup and its preserved secrets. Then
   reconcile every change made since the snapshot across the restored scope
   (re-run the GitForgeOps apply and any other tool's deployment, reapply
   revocations and rotations) before reopening the portal or traffic. The
   restore also brings back rows retired since the snapshot, routes and
   consumers any tool deleted. GitForgeOps's ledger no longer records the ones it deleted, so
   shared mode lists them as unmanaged and leaves them live. Compare the
   restored inventory, unmanaged rows included, with what should exist, and
   delete retired rows again.
4. Otherwise (no consumer deleted, or no backup holding the current
   credentials), follow the repair in Nexus's runbook (linked in step 1): the
   gateway repair, then "Restore gateway deployment" per API, reconciliation
   scans that report `complete`, and a test of each API through Edge before
   reopening it. The repair revokes the credentials of every consumer it
   recreates, so each affected client must issue new ones.

## First apply

With no `.state/<env>.json`, `shared` mode treats **every** live resource as
unmanaged. The run prints a loud warning, applies adds and modifies, and
deletes **nothing**. The ledger it commits is what makes later deletions
possible. Adds enter the pending-create journal before the create and the
ledger only after a successful response or a verified ownership `PUT`.

An empty ledger means the repository manages nothing in shared mode. Clearing
it while live resources remain loses the history needed to delete them.

## Adoption of already-matching resources

A declared resource that already matches its live row produces no add or
modify, so nothing would ever record it. Incremental apply therefore adopts
such rows as a final step. A candidate is declared, live, byte-for-byte equal
to the declaration, untouched by this run, missing from the ledger, and not
spec-owned.

| Mode | What adoption does |
|---|---|
| `shared` | Claims the row with an idempotent `PUT`, sent with `If-Match` on a fresh read of the row that must still equal the declaration (with complete preallocation evidence for Consumers). A row that changed since the diff, or changes before the `PUT` lands, is skipped and stays unclaimed, so a concurrent edit is never reverted. |
| `exclusive` | Records the ledger entry without writing. |
| file mode | Nothing extra; the file write records the whole desired set. |
| `full_replace` | Not applicable; a restore rebuilds the namespace's ledger entries. |

`apply` prints `Adopted N already-matching resource(s) into the ledger` plus
one line per resource. `plan`, PR review and the apply preview list pending
adoptions as `ADOPT <Kind> <id>`.

Two rules never relax: nothing is adopted from a cached
(`X-Data-Source: cached`) backup, and spec-owned rows are never adopted. A
failed adoption `PUT` records nothing and is reported as an error.

## State file trust model

`.state/<env>.json` decides two things:

- **What shared mode may delete.** Nothing outside the ledger is removed.
- **What gets reconciled.** Namespaces named by managed and pending entries
  are reconciled along with the namespaces the repository declares, so
  removing the last resource from a namespace still reconciles it.

An authoritative backup also drops ledger keys that are absent from both
desired and live state, so deleted rows do not dilute the large-prune ratio.

The ledger is only safe because CI writes it. `apply-on-merge.yml` and
`rotate.yml` commit it to `main` with the state-writer App token (commit author
`gitforgeops[bot]`). The trust is enforced by:

- **`state-guard.yml`.** It fails any PR that touches `.state` or anything
  under it, including renames. It runs on `pull_request_target`, so the
  guard that runs is always the one on `main`, and it never checks out the PR:
  file lists, labels, reviews and permissions come from the GitHub API. A PR with 3,000
  or more changed files is treated as incomplete. The escape hatch is the exact
  `gitforgeops/state-override` label plus a review whose body is exactly
  `gitforgeops-state-override` on the current head, from the account that last
  added the label, which must currently have `write`, `maintain` or `admin`.
  That account's latest review must be the authorizing one, and any later push
  needs a fresh review. The last step re-checks all of it, review and
  permission included. A label
  or review starts no run: re-run the failed job, or close and reopen the PR.
  The job summary records the reviewer, permission, review, head and run.
- **Runtime path checks.** `.state` must be a real directory and its state and
  lock files regular files; symlinks and other file types are rejected. No
  label bypasses this. Environment names are single safe path components.
- **Owner routing.** CODEOWNERS covers `/.state` and `/.state/`.
- **Git tracking.** `.state/*.json` is tracked; locks and temp files are
  ignored. Keep the shipped `.gitignore` entries. If `.state/` is ignored, the
  ledger never lands on `main` and shared mode silently stops deleting.
- **Post-merge apply.** A forged ledger must survive review and land on `main`
  before it can act.
- **Required status check.** Make the guard a required check before launch;
  see [GitHub launch controls](github-launch-controls.md).

A forged ledger entry names a live resource as previously managed, and the
next apply deletes it. Namespace scoping cannot catch that, which is why the
ledger itself is protected.

### State format

[`src/state.rs`](../src/state.rs) defines the format. The writer emits version
3: a constant `managed:v1` marker per resource key, credential delivery
metadata, the pending-create journal, override evidence, the published mesh
path, and — for API-mode Consumer `basicauth[].password` entries — non-secret
domain-separated `HMAC-SHA256` binding tags (`basicauth_bindings`) keyed by
the gateway's live `password_hash`. Only version 3 is read; any other version
is refused. There are no migrations to run. The ledger never stores plaintext
credentials, raw gateway `password_hash` values, or unkeyed credential hashes.

## Spec-owned resources

A proxy, upstream or plugin config with `api_spec_id` belongs to the gateway's
OpenAPI importer, which re-creates it on every spec import. In **both** modes,
whatever the ledger says:

- **Never modified.** If the repository declares the same
  `(namespace, kind, id)`, that is a conflict: the whole namespace is taken out
  of the run and listed in the apply errors, so the run exits non-zero. Other
  namespaces reconcile normally.
- **Never deleted**, except in `exclusive` mode with
  `apply --confirm-api-spec-deletion`. Otherwise apply lists each skipped row;
  only an exclusive-mode run suggests the flag, since in `shared` mode it
  prunes nothing.
- **Never claimed after the plan.** Every overwrite is sent with `If-Match` on
  a read that must still show the planned owner, so a row an `/api-specs`
  import tags between apply's plan and its write is refused, not modified or
  deleted, and a confirmed spec deletion still requires the owner the plan
  saw. See [Changes made during an apply](apply.md#changes-made-during-an-apply).
- **Always reported** in `plan`, `diff` and the PR comment's
  "Spec-owned Resources" section, regardless of `ownership.drift_report`.
- **Never authored.** An `api_spec_id` in repository YAML is rejected, even
  with the confirmation flag.

### `full_replace` and spec-owned graphs

`/restore` validates API-spec ownership as a unit, so the restore body carries
the repository's rows, the complete live spec-owned graph, and the live
`api_specs` section. All come from the original coherent
`GET /backup?conditional=true` snapshot. The restore carries its namespace
`If-Match`, checked inside the server's replacement transaction. A spec document,
tagged resource, credential, association, trust or namespace metadata change
invalidates the prepared replacement, including ABA changes. A `412` abandons
that body without acquiring a fresh token. Other namespaces retain completed
results and the run exits nonzero. Empty replacement and confirmed spec deletion
require the same original namespace condition.

Two sections are always left out of the body:

- **An empty `api_specs` section.** `items: []` means "wipe", while an absent
  section makes the gateway answer 409 if live specs exist.
- **`gateway_trust_bundles`.** An absent section leaves trust as it is.

`--confirm-api-spec-deletion` is the only way to drop the spec graph.

### What stops a `full_replace`

Apply reads and checks every namespace before the first restore. Two problems
block only their own namespace; the others are still replaced, and the run exits
non-zero:

- a repository/spec id collision, as under **Never modified** above;
- a [live field this build does not model](resources.md#apply-refuses-to-drop-live-only-fields).

Any other failure in this step stops the whole run, and no namespace is changed.
Examples are a backup that is cached, has an unknown top-level section or holds
a row of another namespace, even in a namespace with a collision. An incomplete
spec graph (a spec with no tagged rows, a tagged row whose spec is missing) stops
the run only where apply has to carry the graph: not in a namespace that a
collision blocks, and not with `--confirm-api-spec-deletion`.
