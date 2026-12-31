# Adopting upstream updates in a template copy

Creating a repository from this template copies **files, not history**. The
new repository gets a fresh root commit with no common ancestor, so
`git merge upstream/main` has nothing to merge. And `apply-on-merge.yml`
builds the engine from *your* checkout (`cargo install --path . --locked`), so
a new upstream container image does not change what your repository runs
either.

That is deliberate: your repository runs code you can read and review. It also
means an upstream security or correctness fix reaches you only when you adopt
it. This page shows how, using `.github/scripts/template_update.py`.

**From `v1.6.0` or older to `v1.7.0` or later, update in two pull requests.** Your
old audit policy refuses the new `Cargo.lock`. Read
[When the dependency audit refuses the update](#when-the-dependency-audit-refuses-the-update)
first. From `v1.5.0` or older, your old checker refuses the update too, and the first
pull request takes both files.

**From `v1.5.0` or older to `v1.6.0`, update in two pull requests too.** Only your old
checker refuses that update. Read
[When the supply-chain check refuses the update](#when-the-supply-chain-check-refuses-the-update)
first.

## The model

The tool keeps one recorded baseline and does a three-way comparison:

```
baseline (B)   the upstream commit your tree was last synced from,
               recorded in .gitforgeops/baseline.json
upstream (U)   the same path at the upstream revision you are adopting
local    (L)   the path as it stands in your repository
```

For each upstream-managed file:

| | Result |
| --- | --- |
| `B == U` | upstream did not change it: skipped, your edits kept |
| `L == B`, `B != U` | you never touched it: **adopted** |
| `L == U` | already adopted: skipped |
| otherwise | **conflict**: reported, never overwritten |

The tool never resolves a conflict for you. It cannot know whether your edit
to `apply-on-merge.yml` was a deliberate policy or a stale copy, and copying an
upstream tree over your configuration is exactly what this process exists to
prevent.

## What is whose

**Upstream-managed**: the engine and the machinery around it.

```
src/  tests/  contracts/  build.rs  Cargo.toml  Cargo.lock  rust-toolchain.toml
Dockerfile  .dockerignore
.github/workflows/  .github/scripts/
.github/ferrum-edge-checksums.txt  .github/cargo-audit-policy.json
.github/dependabot.yml
.agents/  .claude/  .gitignore
.gitforgeops/config.example.yaml  .gitforgeops/policies.example.yaml
.gitforgeops/smoke.example.yaml  .env.example
release/  docs/  README.md  CHANGELOG.md  CLAUDE.md  SECURITY.md
LICENSE  LICENSE-COMMERCIAL.md
```

Upstream renamed `LICENSE.md` to `LICENSE`. `LICENSE.md` stays in the
upstream-managed list, so an update removes your copy's unchanged `LICENSE.md`
alongside adding `LICENSE`, or reports a conflict if you edited it, instead of
leaving both files in place. An updater from before that change knows only
`LICENSE.md`: it removes the old file without adding `LICENSE` or
`LICENSE-COMMERCIAL.md`. If yours did, copy both from upstream at the target
revision into the same pull request.

**Yours**: never read from upstream and never written.

```
resources/  overlays/
.gitforgeops/config.yaml  .gitforgeops/policies.yaml
.state/  assembled/
.github/CODEOWNERS
```

Four of these deserve a note:

- **`.state/`** is your ownership ledger. Overwriting it with upstream's copy,
  or restoring an old one during a rollback, would describe a gateway you no
  longer have. Shared mode would treat rows missing from it as never managed
  and stop reconciling them.
- **`.github/CODEOWNERS`** ships with upstream's maintainers, and setup tells
  you to replace them. Adopting upstream's copy would hand review of your
  launch-critical paths back to people outside your organization.
- **`.agents/`, `.claude/` and `.gitignore` are upstream-managed** because
  upstream changes the agent launchers and the tests that exercise them
  together. A local edit to these files shows up as an ordinary conflict. `AGENTS.md` is a link to `CLAUDE.md`; the updater adopts
  no links, so it is not listed and `CLAUDE.md` carries its content.
- **`README.md` is upstream-managed** because it documents the engine and
  changes with it. If you rewrote it for your team, every upstream edit shows
  up as a conflict; keep yours with `--keep README.md`. Putting your own
  description in a separate file avoids the recurring decision.

**Outside Git, and never touched**: repository settings, rulesets, GitHub
Environments, environment secrets, the credential-broker bundles, and the
state-writer App's identity and private key.

The lists are `UPSTREAM_MANAGED` and `CUSTOMER_OWNED` in
`.github/scripts/template_update.py`.
`.github/scripts/tests/test_template_update.py` checks that they do not overlap
and that this repository's tree matches them.

### Links are refused, not followed

The tool reaches every file one real directory at a time from the repository
root and never follows a symbolic link. If an upstream-managed file, a
directory above it, or `.gitforgeops/baseline.json` is a symbolic link or a
special file, `status`, `plan` and `apply` stop with an error naming it
**before writing anything**, and the baseline is not advanced.
`detect-baseline` stops too, with one exception: it counts a symbolic link in
place of an upstream-managed file as one of the differing paths, without
reading through it or naming it. `status` names it if the recorded baseline or
the target revision has a file at that path.
Replace the link with the real file or directory and re-run. The tool also
refuses:

- a path that does not resolve to somewhere under the repository root;
- an upstream revision that records a managed path as a link or a submodule.

Adopted files are written to temporary files first and then moved into place. A
destination that is a hard link is therefore replaced in your repository, and
the other copy is left alone. The tool runs on Linux and
macOS, and refuses to run on a platform that cannot open a file without
following links.

An adopted file gets the mode Git would check it out with: executable or not,
as upstream records it, minus your umask. As in Git, only the owner's execute
bit counts when comparing a local file.

### When `apply` stops before it is complete

`apply` prefers stopping to guessing:

- **Something changed while it ran.** Each path is compared with what was
  planned before the first change, and again directly before it is removed or
  replaced. An edited file, or one that appeared where a new file goes, is left
  as it is and named in the error. Do not edit the repository during an update.
- **Two names that are one file here.** Git tells `docs/x` and `docs/X` apart;
  the usual macOS and Windows file systems do not. If upstream has both, or has
  a name that your repository spells differently, `status`, `plan` and `apply`
  refuse, name both and change nothing. Rename yours as the error says, or run
  the update in a checkout on a case-sensitive file system. There, such names
  work.
- **No space, or another file error.** All new files are written before the
  first removal, so this normally leaves the repository unchanged.

In each case, and when a conflict or an executable bit is left, the baseline is
not advanced and the output holds the command that continues the update. It
names the **commit** that was being adopted. Use it rather than the branch: if
upstream moved on, a run against the branch would compare the files already
adopted with a revision they did not come from. It would miss, for example, a
file that you adopted and upstream has since deleted. When the update is
complete, the baseline records that commit; pass `--to main` at your next
update to follow the branch again. A password in the upstream URL is printed as
`CREDENTIALS`.

### Executable bits with `core.fileMode=false`

When your repository sets `core.fileMode=false`, Git ignores the execute bit in
the work tree, and so does the comparison: a bit that differs there is not a
local edit. Your repository then records a file's mode only in Git's index, and
`git add` does not update it. So when **upstream** changes a mode (or adds an
executable file), `plan` lists it under "Executable bits Git will not pick up
here" with the command that records it:

```bash
git --literal-pathspecs add --chmod=+x -- .github/scripts/tool.sh
```

`apply` writes the file, exits 1 and **does not advance the baseline** until
the index carries the new mode. Run the listed commands from the repository
root, then the `apply` command below them. In `--format json` the commands are
in `index_updates`. Three cases have their own message:

- The file is **not in the index**. The command adds it. If your ignore rules
  cover the file, the command says `--force`, because Git would refuse it
  otherwise; it stays tracked from then on.
- The index holds an **unfinished merge** of the file. Resolve that first; no
  command is printed, since `git add` would settle the merge as a side effect.
  `--format json` lists these in `index_unmerged`.
- The index holds a **staged edit** that is neither in your file nor committed.
  Commit or unstage it first; no command is printed, since `git add` would
  replace it. `--format json` lists these in `index_staged`.

If you keep or merge a file whose mode upstream also changed, the report says
so; set the mode yourself if you want it. `detect-baseline` matches file
contents only and lists the files whose executable bit differs from the commit
it found.

**Leftover temporary files.** An interrupted `apply` can leave files named
`.gitforgeops-template-update-<16 hex digits>.tmp`; earlier versions left
`.<file>.template-update-<16 hex digits>`. `detect-baseline`, `status`, `plan`
and `apply` look for these beside each upstream-managed file and under each
upstream-managed directory. In the repository root, `.github/` and
`.gitforgeops/` they accept the older form only for a managed file's own name.
Only `apply` and `detect-baseline --write` delete one, and only once it is at
least ten minutes old, since a younger one may belong to an update still
running. Otherwise it is reported on stderr and left in place. Only a regular
file with exactly such a name is ever removed, and a nested clone's `.git`
directory is never searched.

## Finding out an update exists

There is no push notification. Check in one of these ways:

1. **Watch the upstream repository** for releases and security advisories (see
   [`SECURITY.md`](../SECURITY.md)). Release notes name the supported gateway
   and validator pairing.
2. **Run `status` on a schedule.** It is read-only and needs no credentials:

   ```bash
   python3 .github/scripts/template_update.py status --to main
   ```

   When there is a conflict, its output includes the `git diff` command to
   inspect the upstream change.

**Name the target.** Without `--to`, the target is the ref your last `apply`
recorded in `.gitforgeops/baseline.json`. After `apply --to v0.2.0` that is the
tag `v0.2.0`, which never moves, so a bare `status` keeps reporting "Nothing to
adopt" whatever upstream publishes (and prints a note saying so).

- To follow upstream's branch, pass `--to main`. It also reports changes that
  are not released yet.
- To adopt releases only, watch the releases page or list the tags, then name
  the newer one yourself; nothing selects it for you:

  ```bash
  git ls-remote --tags --refs --sort=-v:refname \
    https://github.com/ferrum-edge/ferrum-edge-git-forge-ops.git 'v*'
  python3 .github/scripts/template_update.py status --to v0.3.0
  ```

`status` is a report: it exits 0 whenever it could compare the two revisions,
even with updates or conflicts to report. It exits 1 when it could not, for
example because the target does not exist or upstream cannot be reached, so do
not discard the exit code of a scheduled run. `plan` also exits 1 when there is
a conflict, so use `plan` if you want a job to go red.

`plan` and `apply` compare only paths present in the recorded baseline tree or
the target tree. A file you added at a path that exists in neither is not part
of the comparison.

## Before your first update: record your real baseline

"Use this template" copies upstream's own `.gitforgeops/baseline.json`, which
names whichever upstream commit last wrote it, not the commit you copied.
Left alone, files upstream changed between those two commits show up as false
conflicts. Record the real baseline once:

```bash
python3 .github/scripts/template_update.py detect-baseline          # report
python3 .github/scripts/template_update.py detect-baseline --write  # record it
```

It searches upstream's history for the commit whose upstream-managed files
match yours exactly, and records only an exact match. If you have already
edited upstream-managed files, it reports the closest commit and how many paths
differ. Confirm that is the revision you copied, then record it with
`--write --accept-closest`. Commit the result.

In a Git work tree, "your files" are the ones Git lists: tracked files
(including uncommitted edits and deletions) plus untracked files your ignore
rules do not exclude. So a leftover `__pycache__/` or `.DS_Store` does not
spoil an exact match, but an uncommitted new source file does count. Outside
Git there are no ignore rules, so every file under an upstream-managed path
counts.

## Adopting one

```bash
# 1. Where are we?
python3 .github/scripts/template_update.py identify

# 2. What would change?  (read-only; exits 1 on a conflict)
python3 .github/scripts/template_update.py plan --to v0.2.0

# 3. On a branch, never on main.
git switch -c chore/adopt-upstream-v0.2.0
python3 .github/scripts/template_update.py apply --to v0.2.0
```

`--to` takes any upstream revision: a release tag, a branch or a commit SHA.
Without it, the ref recorded in your baseline is used: `main` at first, and
after an `apply --to` whatever that named.
Branch names resolve the same way whether the upstream (`--upstream`, or the
baseline's `upstream`; the HTTPS URL by default) is a URL or a local clone, so
`main` needs no `origin/` prefix.

`HEAD`-style pseudo-refs (`HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, `origin/HEAD`,
...) are refused, whether passed to `--to` or recorded in the baseline,
because they name whatever a clone last pointed at rather than a revision. A
bare `origin` is refused too, since Git reads it as `origin/HEAD`. The check
ignores case; a branch or tag really named `origin` can be given as
`refs/heads/origin` or `refs/tags/origin`.

A short name is resolved without Git's first-match lookup, so an upstream tag
called `main` cannot stand in for the `main` branch. The tool checks every place
the name could live (`refs/<name>`, `refs/tags/<name>`, `refs/heads/<name>`,
`refs/remotes/<name>` and, for a hexadecimal name, an abbreviated commit ID). If
more than one exists it refuses with `upstream revision '<name>' is ambiguous`
and names each match. This applies to `--to` and the recorded ref alike, in
`status`, `plan`, `apply` and `detect-baseline`. Pass the full name instead
(`refs/heads/main`, `refs/tags/main`, or a full commit SHA); a full `refs/...`
name or a 40- or 64-character SHA is used exactly as given.

An `origin/<branch>` target resolves only under `refs/remotes/origin/`, so an
upstream branch literally named `origin/...` cannot shadow it. Select such a
branch by its full `refs/heads/origin/<branch>` name; the error says so when an
`origin/<branch>` target doesn't resolve but that literal branch exists.

The tool fetches into a temporary copy, with background `git gc` and
`git maintenance` disabled, and deletes it when done.

`apply` writes only the clean updates. If any conflict remains it lists them,
**does not advance the baseline**, and exits 1, so a half-adopted update is
never recorded as complete. Resolve each conflict deliberately:

- **Take upstream's version**: copy it in (the output shows the `git diff` to
  inspect). The next run sees it as already adopted.
- **Merge the two**: edit the file, then keep the result as below.
- **Keep yours**: re-run with `--keep <path>` (repeatable).

`--keep` is never a default. It accepts only a path that is actually in
conflict for this update, so a typo or a decision left over from an older
update is refused. Once every conflict is resolved, run the `apply` command the
output shows to record the baseline, and commit. An `apply` that was
interrupted is resumed with the same command, or by repeating the one you ran
if upstream has not moved: what it already wrote counts as adopted.

When upstream turns a file into a directory, the new files under it are
adopted only together with the file's removal. While that file is in conflict,
they are reported as conflicts too. If you keep the file with `--keep`, name
each of them with `--keep` as well, or adopt the removal instead. The same goes
for a new upstream file below a path where you have a file of your own.

When upstream turns a directory into a file, the new file is adopted once the
directory holds nothing but files this update removes. Anything else in it (a
file you edited or added, even one Git ignores) makes the new file a conflict
that names what is in the way. Move or delete that, or keep the directory by
naming the path with `--keep`. A kept file or directory stays reported as a
local edit, and later upstream changes to it are conflicts again.

### Review it like the code change it is

An engine or workflow update changes the program that holds your gateway's
admin credentials and the workflow that decides who may deploy. Read the diff.

Pay particular attention to `.github/workflows/` and `.github/scripts/`: they
define the authorization boundary, the freshness guard and credential delivery.
`check_supply_chain.py` (below) enforces the *shape* of many of those controls,
not your intent.

### Re-run everything before deploying

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --test unit_tests
cargo test --lib
python3 .github/scripts/check_supply_chain.py
python3 -m unittest discover -s .github/scripts/tests
gitforgeops validate
python3 .github/scripts/bootstrap_repo_settings.py --repo OWNER/REPO
gitforgeops --env ENV plan
```

`apply` prints this list when it finishes. Three of them deserve a note:

- **`check_supply_chain.py`** catches an update that landed only half a
  control, such as a workflow whose freshness guard, credential-bundle
  bindings or state-writer ordering no longer match the policy.
- **`bootstrap_repo_settings.py`** without `--apply` is a settings *diff*. If
  an update adds a required status check, your ruleset stays one check short
  until you re-run it with `--apply`.
- **`gitforgeops --env ENV plan` must be a no-op.** An engine update changes
  how desired state is computed, not what it is. If the plan shows resource
  changes you did not make, stop: either the update normalizes something
  differently, or your desired state drifted. Find out which before applying.

### Gateway and validator compatibility stays explicit

An update can carry a new validator pin (`.github/ferrum-edge-checksums.txt`)
and can require a newer gateway. Neither is inferred:

- `identify` prints the engine version (from `Cargo.toml`), the template
  baseline and the allowlisted validator digests.
- The gateway reports its own mode and readiness through
  `gitforgeops doctor --scope gateway` (or a plain `GET /health`).
- Upstream release notes state the supported pairing.

If an update requires a gateway you have not upgraded yet, upgrade the gateway
first. A `validate` failure tagged `validator-resource-labels` (an unknown
`labels` field) means the validator predates resource labels; the message
names the remedy.

### When the dependency audit refuses the update

The required check `security-cargo-audit` judges a pull request with the
`.github/cargo-audit-policy.json` on your `main`, not with the one in the pull
request. Up to `v1.6.0`, that policy has an exception for `curve25519-dalek` 4.1.3
(RUSTSEC-2026-0620). `v1.7.0` has 4.1.4, which fixes the advisory. The exception is
stale then, and the check refuses the update with
`Stale cargo-audit exceptions (finding no longer present)`. So every update from
`v1.6.0` or older to `v1.7.0` or later is such a case.

Do not merge past the red check. Update in two pull requests, with the tag of
the release you adopt in place of `<tag>`:

1. Take only the new audit policy, on a branch of its own from an up-to-date
   `main`:

   ```bash
   git switch main
   git pull --ff-only
   git switch -c chore/adopt-upstream-audit-policy
   git fetch https://github.com/ferrum-edge/ferrum-edge-git-forge-ops.git <tag>
   git checkout FETCH_HEAD -- .github/cargo-audit-policy.json
   git commit -m 'Adopt the upstream audit policy'
   ```

   - **From `v1.5.0` or older,** also check out
     `.github/scripts/check_supply_chain.py` before the commit. The next section
     says why, and what differs from `v1.2.0` or older.
   - **If you added exceptions of your own,** do not check out the policy. Remove
     only its `RUSTSEC-2026-0620` entry, and run
     `git add .github/cargo-audit-policy.json` before the commit. In step 2 the
     updater then reports the file as a conflict; keep yours with
     `--keep .github/cargo-audit-policy.json`.
2. Merge it. Then create your update branch from the new `main`, or update an
   existing one from it, and run `apply --to <tag>` as above. The updater sees that
   the policy is already adopted. The rest now passes.

Merge both soon after each other. Between them, `main` still has 4.1.3, now without
an exception. So `security-cargo-audit` refuses every other pull request, and the
`Security` run on `main` fails. 4.1.3 does not affect GitForgeOps: the flaw needs a
build with a nightly toolchain, and the bundled workflows use a stable one.

### When the supply-chain check refuses the update

`trusted-supply-chain-policy` judges a pull request with the
`check_supply_chain.py` on your `main`, not with the one in the pull request.
The checker pins the exact text of some jobs. When upstream changed such a job,
your old checker refuses the new text, and the update stays red whatever you do
in it. Updating from `v1.5.0` or older to `v1.6.0` or later is such a case, and
so is updating from `v1.2.0` or older to `v1.4.0` or later: the check names
`validate-pr.yml`. Updating from `v1.4.0` to `v1.5.0`, or from `v1.6.0` to `v1.7.0`,
is not: the checker and the workflows are the same in both.

Do not merge past the red check. Update in two pull requests, with the tag of
the release you adopt in place of `<tag>`. For `v1.7.0` or later, the first pull
request also takes the new audit policy, as the section above says.

1. Take only the new checker, on a branch of its own from an up-to-date `main`:

   ```bash
   git switch main
   git pull --ff-only
   git switch -c chore/adopt-upstream-checker
   git fetch https://github.com/ferrum-edge/ferrum-edge-git-forge-ops.git <tag>
   git checkout FETCH_HEAD -- .github/scripts/check_supply_chain.py
   git commit -m 'Adopt the upstream supply-chain checker'
   ```

   Read the difference first; it decides what your repository accepts. The
   required checks pass. From `v1.2.0` or older, `security-workflow-scripts`
   fails, because the new checker does not accept your old workflows yet. It is
   not a required check, unless an organization ruleset requires `security.yml`
   by path
   ([launch controls §2a](github-launch-controls.md#2a-require-the-trusted-workflows-by-path)).
   Then ask the ruleset's owner how to land this step.
2. Merge it, switch back to your update branch, update that from `main`, and
   run `apply --to <tag>` as above. The updater sees that the checker is already
   adopted. The rest now passes.

Merge both soon after each other. From `v1.2.0` or older, the check refuses
every other pull request between them, because `main` still has the old
workflows.

### Agent launchers stop on changed agent configuration

Since `v1.6.0`, the agent launchers under `.agents/skills/` and `.claude/skills/`
exit `2` when a worktree adds or changes agent configuration, such as `.agents/`
or `.claude/`. An update branch does that itself. Run `git fetch origin` first,
so that the launcher compares with the current default branch. Read the files
that it lists, and pass `--allow-agent-config-changes` only when you wrote the
branch or have fully reviewed it.

## Then merge it like any other change

The update is a pull request on your own repository, so it goes through your
own controls: required checks, the state guard, the settings audit, and, once
merged, an environment-approved apply.

`.github/scripts/**`, `.github/workflows/apply-on-merge.yml`, `src/**` and the
Cargo manifests are **deployment inputs**. Merging an update schedules its own
apply and supersedes any apply still queued from an earlier merge. That is
deliberate: new engine code must not ride an older approval, and the earlier
merge's desired state still gets reconciled by the new run. See
[Deployment inputs](../README.md#deployment-inputs-one-list-for-scheduling-and-for-supersession).

The first apply after an update runs new code against your live gateway. Adopt
on a non-production environment first if you have one.

## When an update goes wrong

**Revert the adoption commit.** It is an ordinary commit:

```bash
git revert <adoption-commit>
```

That restores the previous engine, workflows and validator pin. Because
`.gitforgeops/baseline.json` is in the same commit, it also restores the
previous baseline, so `status` shows the update as available again.

**Never revert across a ledger migration.** An engine reads only its own
`.state/<env>.json` version (the ledger's `version` field) and refuses any
other. If the update's release notes say it migrates the ledger and an apply
with the new engine has already written a ledger, the previous engine cannot
read it, so a revert leaves `plan` and `apply` refusing to run. In that case
keep the current ledger and roll forward instead: adopt the fixed release, or
follow the recovery steps in that release's notes. If no fix exists yet, stop
applying (do not merge deployment inputs) and report it upstream. While every
ledger still carries the version the previous engine reads (no apply has run
since a migrating update, or the update migrated nothing), the revert is safe.

**Do not restore an old `.state/<env>.json`.** The ledger only moves forward.
It records what this repository has applied to a live gateway, and reverting
code does not un-apply anything. An older snapshot tells shared mode that rows
it manages were never managed, so it quietly stops reconciling them; in
exclusive mode the next apply can look like a large prune. If the ledger itself
is wrong, repair it deliberately with a state override (the
`gitforgeops/state-override` label and a qualified maintainer's review), never as a side effect of a rollback.

**Do not roll back unrelated live configuration.** The adoption commit only
touches upstream-managed files. Your resources and overlays are not in it, and
the next apply reconciles the desired state you actually want.

After the revert, run the same checks. If an apply with the bad engine already
changed the gateway, run `gitforgeops --env ENV plan` first and read the diff
carefully.

## Publishing images stays opt-in

Adopting an update does not make your repository publish anything.
`release.yml` publishes only from the upstream repository, or where repository
variable `GITFORGEOPS_RELEASE_ENABLED=true` opts in. That variable is yours and
no update sets it. If you publish your own images, point `DOCKERHUB_IMAGE` at a
namespace you control; an update never changes where you push. `release.yml`'s
`docker` job binds the `release` environment, so keep `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` there rather than as repository secrets; if you still have
repository secrets, follow the migration in
[Publishing your own image](../README.md#publishing-your-own-image) before
adopting an update that carries the binding. A copy that does not publish
skips the job, and its settings audit requires nothing new.

## What a supported baseline means

This adoption process starts at a published 1.0 release on
[GitHub Releases](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases).
Upstream does not promise updates for a copy taken from an
arbitrary pre-release revision. From 1.0.0 onward, only the newest published
1.x release is supported, updates within a major version are compatible by the
[release policy](../release/README.md#publishing-and-later-changes) (except a
security fix that cannot be made compatibly, which carries an upgrade note),
and a new major version carries migration steps in its release notes. The
baseline you record has to be a revision upstream still has, and the further
behind you are, the more of the comparison lands in the conflict column. Adopt
regularly and each update stays small.
