# GitHub launch controls

Workflow files enforce what they can inside the repository. Branch rulesets,
environment reviewers and the repository's Actions policy live in GitHub
settings, and merging a pull request cannot turn them on. Configure this
baseline before you connect production credentials.

This document is the specification for that baseline.
`.github/scripts/bootstrap_repo_settings.py` applies sections 1-5 through the
REST API, except the organization ruleset in §2a, which needs an organization
owner, and `.github/scripts/audit_settings.py` re-checks them on a schedule.
The bootstrap script imports its constants from the audit script, so the writer
and the auditor cannot drift apart. Read this document to understand what each
control buys, or to configure it by hand.

The script is idempotent. Without `--apply` it only prints the plan:

```bash
export GH_TOKEN=$(gh auth token)            # an account with admin on the repo
python3 .github/scripts/bootstrap_repo_settings.py --repo owner/repo           # plan
python3 .github/scripts/bootstrap_repo_settings.py --repo owner/repo --apply   # write
```

Useful flags:

| Flag | Effect |
| --- | --- |
| `--state-writer-app-id ID` | Makes the §1 App the `main` ruleset's only bypass and sets `GITFORGEOPS_STATE_APP_ID`. Without it the bypass is the Repository Admin role in pull-request mode, which the settings audit rejects. |
| `--release-tag-bypass SPEC` | Who may push a `v*` tag: `app:<id>`, `user:<login>` or `team:<org/slug>`. The default, `admin`, is a repository role, which the audit rejects. |
| `--environment NAME` | Environment to protect (repeatable). Default: the environments in `.gitforgeops/config.yaml`; an entry the script cannot read stops it with the line number instead of being left out. |
| `--reviewer LOGIN`, `--reviewer-team org/slug` | Required deployment reviewers (repeatable). |
| `--template-repo` | Template mode; see below. |

The script never accepts or prints a secret value. It finishes by listing the
`gh secret set` commands you still need to run.

The script reads the repository's rulesets, and each environment's branch
policies, strictly, with the settings audit's page rule. If it cannot
read a listing, a page or an entry, the run stops before anything is written.
An unreadable answer is never treated as "absent", because that would plan a
duplicate ruleset or branch policy. A ruleset counts as the baseline's only
when its name, target, repository source and ref all match. A same-name
ruleset for another ref is left alone, and a new one is planned.

For the order of operations, follow the [quickstart](quickstart.md). It takes
one gateway, one namespace and one environment from an empty template to a
first apply, and links back here for the rest.

## Template repositories

The upstream repository is the template customers copy. A template has no
deployment environment and no state-writer App, because nothing on it applies
to a gateway or commits an ownership ledger.

Set repository variable `GITFORGEOPS_TEMPLATE_REPO=true` there (or pass
`--template-repo` to the bootstrap script, which sets it). `settings-audit.yml`
then runs the audit with `--template-repo`, which drops exactly three checks
and names each in its evidence output:

- the state-writer App bypass on the default-branch ruleset (§1). Only the
  requirement that the bypass *be the state-writer App* is dropped: any
  always-on bypass that is not an App (a user, team, role or
  `OrganizationAdmin` in `always` mode) still fails, as it does on a
  deployment repository. Pull-request-mode actors, such as the admin role
  the bootstrap writes on a template, are allowed;
- the "at least one protected environment" requirement (§3);
- the [successful-run coverage](#gateway-monitoring-coverage-is-audited-not-assumed)
  of unattended drift monitoring (§5).

Everything else stays enforced, including the environment protection audit of
every environment that *is* listed. An `<env>-monitor` environment gets no
reviewer waiver on a template, because the audit reads no opt-in there.
A deployment repository must leave the variable unset. The bootstrap script
sets it back to `false` if it finds it set there.

## 0. Do this before you merge

Sections 1-5 are prerequisites, not follow-ups. Two workflows fail closed and
stay red on `main` until the settings behind them exist:

| Workflow | Red until | Section |
| --- | --- | --- |
| `Release` | the `main` ruleset declares required checks. Until then `gh pr checks --required` exits non-zero with "no required checks reported", so every `v*` tag fails the publication gate. | [§2](#2-protect-main-with-an-active-ruleset) |
| `GitHub Settings Audit` | the `settings-audit` environment exists and holds `SETTINGS_AUDIT_TOKEN`, repository variable `GITFORGEOPS_STATE_APP_ID` is set (or `GITFORGEOPS_TEMPLATE_REPO=true` on a template), the `main` ruleset binds `state-guard-reject-state-edits` and `trusted-supply-chain-policy` to the GitHub Actions app, and an organization ruleset requires every workflow that reports a required check by path, with the `main` ruleset's bypass actors | [§1](#1-create-the-state-writer-github-app), [§2](#switching-the-supply-chain-policy-check), [§2a](#2a-require-the-trusted-workflows-by-path), [§5](#5-enable-settings-drift-monitoring) |

Neither workflow may assume a control it cannot verify. Configure §1-§5 first
and neither goes red.

Two workflows stay quiet on an unconfigured repository, because nothing has
asked them to do anything yet:

- `GitForgeOps Apply` runs on every qualifying push to `main`. Without
  `.gitforgeops/config.yaml` it emits an empty environment matrix and a
  `::notice::`, and binds no GitHub Environment.
- `GitForgeOps Trusted PR Live Review` resolves no live-review targets and
  skips its Environment-bound job.

Workflows an operator starts on purpose (`rotate`, `materialize-file`) and the
scheduled `drift-check` fail loudly when the configuration is missing.

## 1. Create the state-writer GitHub App

`apply-on-merge.yml` and `rotate.yml` commit `.state/<env>.json` after a
gateway mutation. A protected `main` rejects a direct push by
`github-actions[bot]`, so the workflows mint a short-lived installation token
for a dedicated App instead.

Create and install a GitHub App with:

- repository access limited to this repository;
- **Contents: read and write** as its only write permission;
- no webhook subscription unless your organization needs one for other reasons.

Add the App as the only always-on bypass actor in the `main` ruleset (§2). Then
record its identity in exactly two places:

- Repository **variable** `GITFORGEOPS_STATE_APP_ID`: the numeric App ID. It is
  public metadata, not a credential. `apply-on-merge.yml` and `rotate.yml` use
  it to mint the token, and the settings audit checks that the ruleset's bypass
  actor is this App. `check_supply_chain.py` rejects
  `secrets.GITFORGEOPS_STATE_APP_ID`.
- Environment **secret** `GITFORGEOPS_STATE_APP_PRIVATE_KEY`, in every
  deployment environment. This one is a credential.

`apply-on-merge.yml` and `rotate.yml` check that both exist *before* they touch
the gateway, so a missing App cannot let an apply land unrecorded. The token
itself is minted late, just before the ledger commit, by the commit-pinned
`actions/create-github-app-token` action, which revokes it when the job ends.

Do not substitute a maintainer PAT or an administrator-role bypass. That gives
the state path the authority of a human account, and the settings audit
rejects it.

### Protecting the ledger path

The required `state-guard-reject-state-edits` check protects the path `.state`
and everything under it, including old and new rename paths, whatever the file
type. A PR may change it only with the `gitforgeops/state-override` label
applied and a review whose body is exactly `gitforgeops-state-override`, on the
current head, from the account that last added the label, which must hold
current write, maintain or admin permission (read from `role_name`, so a
Maintain user counts as `maintain`). This is the policy-override rule of
`src/policy/github_override.rs`, decided by the default-branch helper
`.github/scripts/state_override.py`. That user's latest submitted review must
be the authorizing one, so a later review of theirs revokes it, and a push
needs a fresh review. A label or review starts no run of the required workflow
([section 2a](#2a-require-the-trusted-workflows-by-path)): re-run the failed
job, or close and reopen the PR. Label events and reviews are read as numbered
pages until one is empty, never through `Link` headers; a longer history than
the 20-page cap, or a failed permission lookup (an App's bot account answers
404), refuses the override. The last step runs the whole decision again,
re-reading the head, base, labels, labeler, permission and reviews. Revoking
after a run has passed takes effect at the next run. The same authorization is required when the file list cannot
be fully enumerated. Keep both `/.state` and `/.state/` in CODEOWNERS;
the trusted static-validation classifier must cover both as well.

The guard has no concurrency group, so every delivery runs to completion and
cannot cancel another delivery; a manual cancellation or runner failure can
still interrupt a run. Each run is bound to its delivered head, and an
authorized run re-runs the whole override decision just before reporting
success, so the guard is safe whether branch protection reads the newest check
suite or requires every suite's latest run to pass. `check_supply_chain.py`
enforces the `pull_request_target` trigger, a single default-branch checkout
with no PR checkout, the absence of a concurrency declaration, and the final
head/base/label recheck.

At runtime, `.state` must be a real directory and state and lock entries must
be regular files. Symlinks and intermediate environment paths are refused, even
with a state override. A missing state file is fine for a first apply. Run from
an isolated trusted checkout: these metadata checks cannot stop a concurrent
local process from swapping entries while they are in use.

## 2. Protect `main` with an active ruleset

Create one active branch ruleset that targets exactly the default branch, with
no other include or exclude patterns. It must:

- require pull requests, with zero required approvals and no Code Owner,
  last-push or unattributed-change approval requirement;
- require all review conversations to be resolved;
- dismiss stale approvals when new commits are pushed;
- block deletion and non-fast-forward updates;
- reject `[skip ci]` in commit messages (a `commit_message_pattern` rule with
  `negate: true`). That marker suppresses every workflow, required checks
  included. Ledger commits need no marker: `release.yml` publishes only on
  `v*` tags;
- require at least these GitHub Actions job names. Ruleset contexts use the job
  name, not the `Workflow / job` label shown on a PR:
  - `rust-ci-check`
  - `security-cargo-audit`
  - `trusted-supply-chain-policy` (see
    [Switching the supply-chain policy check](#switching-the-supply-chain-policy-check))
  - `state-guard-reject-state-edits`
  - `gitforgeops-required-static-validation`
- have exactly one bypass actor in any mode: the state-writer App, as an
  always-on bypass. Pull-request-only human or team bypasses are not allowed.

Review happens outside the ruleset. Whoever merges reviews every changed file
at the exact head being merged, confirms hosted CI passed, and resolves every
actionable thread. `.github/CODEOWNERS` routes reviews; it is not an approval
gate. The bootstrap script and settings audit both keep the approval count at
zero, so a later settings refresh does not bring the requirement back. No
administrator bypass is needed to merge.

Protect release tags (`v*`) with a tag ruleset that has the `creation`,
`update` and `deletion` rules and **at least one** bypass actor. Each bypass
must be an explicit App, team or user in always-on mode, never a broad
repository role. Release publishing goes through that bypass list: with the
`creation` rule and no bypass actor, nobody can push a `v*` tag. The audit
therefore treats an empty bypass list as a misconfiguration.

The release workflow also checks that a tag's commit is reachable from the
protected default branch. Tag protection stops a branch-controlled workflow
from removing that check before secrets are used.

That only holds for secrets a branch-controlled workflow cannot read at all.
A repository or organization secret is released to the workflow file any
pushed branch carries, so a write principal who is not a tag bypass actor
could add a workflow on a branch, read a repository-scoped Docker Hub token
and publish without `authorize-release`, the ancestry check or the tag
ruleset. Where `release.yml` publishes (upstream, or
`GITFORGEOPS_RELEASE_ENABLED=true`), the Docker Hub credentials are therefore
secrets of a **`release`** GitHub Environment, which the `docker` job binds:

- deployment branches and tags: custom rules for exactly the default branch
  and tag `v*` (the "protected branches" option admits no tag and does not
  count rulesets, and any wider rule releases the token to an unprotected ref);
- `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` set with
  `gh secret set NAME --repo owner/repo --env release`, and no `DOCKERHUB_*`
  repository or organization secret;
- upstream only: `CARGO_REGISTRY_TOKEN`, the crates.io token the `crates-io`
  job publishes the `gitforgeops` crate with, set the same way and likewise
  never a repository or organization secret (a template copy never publishes
  the crate and needs no such secret). Scope it to the `gitforgeops` crate:
  `publish-new` and `publish-update` for the first release, which creates
  the crate, then `publish-update` alone;
- no required reviewer is needed: only a `v*` tag publishes, and
  `authorize-release` is the publication gate. A reviewer you add is kept
  by the bootstrap and accepted by the audit;
- nothing but `DOCKERHUB_*` and `CARGO_REGISTRY_TOKEN` secrets: without a
  reviewer, a gateway,
  credential-broker or state-writer secret there would reach any
  default-branch job that binds it.

The name `release` is reserved in any letter case (GitHub compares
environment names case-insensitively): `.gitforgeops/config.yaml` and the
bootstrap refuse a deployment environment of that name.

`bootstrap_repo_settings.py` creates the environment and its two ref rules
when publishing is enabled. `check_supply_chain.py` lets only `release.yml`'s
publisher jobs bind `release`: `docker`, the only job that may read
`secrets.DOCKERHUB_*`, and `crates-io`, the only job that may read
`secrets.CARGO_REGISTRY_TOKEN`. It requires each to bind it and to read no
other secret but `GITHUB_TOKEN`, and refuses a
workflow-level reference, a reusable-workflow call, and any indexed or
whole-context secrets reference, even behind a quoted `}}` or a YAML escape.
A computed `environment:` (resolved only at run time) is allowed only as one
of the pinned bindings in `COMPUTED_ENVIRONMENT_BINDINGS`: the matrix values
`gitforgeops envs` enumerates from the protected configuration, and the
`rotate.yml` / `materialize-file.yml` dispatch input, which their `preflight`
job refuses (in a pinned `shell: bash` step) when it is not a safe name or is
`release` or `settings-audit`. Each matrix's producer (job output and step
script) is pinned as well, and no `defaults:`, `env:`, `container:` or
`continue-on-error` may apply to a pinned producer or guard. Reusable-workflow call jobs are refused,
because a called workflow could bind `release` where the policy cannot read
it. The settings audit checks the environment, its secrets and the secret
scope (section 5).

**Migrating an existing install.** Create the `release` environment with the
two ref rules before the `release.yml` change reaches the default branch (a
run that binds a missing environment creates it with no rules), set both
secrets in it, delete the repository secrets with
`gh secret delete DOCKERHUB_USERNAME --repo owner/repo` and the same for
`DOCKERHUB_TOKEN`, then rotate the Docker Hub token, which any branch
workflow could read until now.

### Switching the supply-chain policy check

The supply-chain verdict moved from `security-supply-chain-policy` (in
`security.yml`, whose definition the pull request under review supplies
unless the organization ruleset in section 2a lists it) to
`trusted-supply-chain-policy` (in `supply-chain-policy.yml`, which
`pull_request_target` always loads from the protected branch; see
[section 4](#4-restrict-github-actions)). It landed in three steps:

1. **Expand (merged).** `supply-chain-policy.yml` is on `main`.
   Until step 3 merged, `bootstrap_repo_settings.py` wrote both contexts, and
   `audit_settings.py` only warned about a missing
   `trusted-supply-chain-policy`.
2. **Ruleset switch (operator).** Add `trusted-supply-chain-policy` to the
   `main` ruleset and bind the required contexts to GitHub Actions, as
   described below.
3. **Retire (merged, #701).** The audit and bootstrap require only the new
   context, and the checker no longer treats `security-supply-chain-policy`
   as a required context. `security.yml` no longer defines that job: the
   workflow-script unit tests run in its `security-workflow-scripts` job,
   which is not a required context, and the candidate-run policy runner is
   gone. The release gate requires exactly the five contexts listed in
   [The release gate](#the-release-gate). Because nothing reports
   `security-supply-chain-policy` any more, a `main` ruleset that still lists
   it holds every pull request waiting for it: remove it right after the
   retire step merges, by hand (**Settings → Rules → Rulesets → main →
   Require status checks to pass**) or by re-running the bootstrap, which
   writes only the five contexts. A ruleset that still lists it passes the
   audit.

Take step 2 after step 1 has merged, as an administrator:

1. Confirm `.github/workflows/supply-chain-policy.yml` is on `main`. A new
   `pull_request_target` workflow does not run on the pull request that adds
   it, because GitHub loads it from the base branch.
2. Open a pull request from a branch created from `main` **after** that merge
   (a branch from before it lacks the workflow file, so the check fails).
   Confirm that `GitForgeOps Supply-Chain Policy / trusted-supply-chain-policy`
   appears and passes.
3. Add the context and bind it to the GitHub Actions app: a required context
   with no source accepts a commit status of that name from anyone with write
   access, posted with their own token. Either:
   - from an up-to-date checkout of `main`, re-run the bootstrap with the same
     flags you used before (it rewrites the whole `main` ruleset). It writes
     every required context bound to GitHub Actions (`integration_id` 15368).
     Check that the plan's only `main ruleset` change is to
     `rules.required_status_checks.required_status_checks`: it adds
     `trusted-supply-chain-policy (app 15368)`, removes
     `security-supply-chain-policy` (step 3) and moves any existing
     `(any source)` context to `(app 15368)`. Then apply:

     ```bash
     python3 .github/scripts/bootstrap_repo_settings.py --repo owner/repo \
       --state-writer-app-id ID            # plan; add your other flags
     python3 .github/scripts/bootstrap_repo_settings.py --repo owner/repo \
       --state-writer-app-id ID --apply    # write
     ```

   - or, by hand: **Settings → Rules → Rulesets → main → Require status checks
     to pass → Add checks**, enter `trusted-supply-chain-policy`, choose GitHub
     Actions as the source, and save. Set GitHub Actions as the source of the
     other required checks as well, and remove `security-supply-chain-policy`
     (step 3).
4. Confirm the ruleset lists the five launch contexts, each with integration
   15368, and no `security-supply-chain-policy`:

   ```bash
   gh api repos/owner/repo/rulesets --jq '.[] | select(.target == "branch") | .id' |
     xargs -I{} gh api repos/owner/repo/rulesets/{} \
       --jq '.rules[] | select(.type == "required_status_checks")
             | .parameters.required_status_checks[] | "\(.context) \(.integration_id)"'
   ```

   Then dispatch `GitHub Settings Audit` from `main`. The audit fails if one
   of the five contexts is missing, or if `state-guard-reject-state-edits` or
   `trusted-supply-chain-policy` is required from any source other than GitHub
   Actions, and warns for each other context that is not yet bound. The
   scheduled audit therefore stays red until this step adds
   `trusted-supply-chain-policy` and binds both.
5. Pull requests whose branch predates the merge do not carry
   `supply-chain-policy.yml`, so the new check **fails** on them ("must remain
   a regular file"). Re-running it does not help: update the branch from
   `main`. Pull requests branched after the merge report the check on their
   next `opened`, `synchronize`, `reopened` or `edited` event (after §2a,
   `edited` no longer starts a run: push or reopen instead).

## 2a. Require the trusted workflows by path

A required status check names a check, not the workflow that ran it. Binding
it to the GitHub Actions app does not narrow that, because a pull request's own
`pull_request` jobs report through the same app, and so does any job that holds
`checks: write`. Anyone who can push a branch here can therefore satisfy a
required context on a head no trusted run judged. A pull request's own job
requests `contents: write` and `checks: write`, pushes a commit with
`GITHUB_TOKEN` (GitHub starts no workflow for that push) and posts a successful
check run under every required name. The ruleset accepts it and the pull
request merges. Fork pull requests cannot do this: their token is read-only.
A collaborator with write access can also delete a failing run, which removes
its check run, and post a success in its place from a branch no pull request
judges.

Recorded in disposable repositories for #470 and #632 (2026-10-29). These are
the outcomes of the listed attempts, not a general model of how GitHub chooses
among several runs of one workflow:

| Attempt | Result |
|---|---|
| Trusted run fails; a separate `pull_request` workflow then reports a success under the same name (newer by creation and completion, including a `labeled` rerun) | Blocked: "Required status check is failing". |
| `[ci skip]` in the head commit | `pull_request_target` still ran. |
| Retarget from another base to `main`, by hand or by GitHub after the base branch is merged and deleted | With `edited` and `branches: [main]` the trusted run starts and blocks. Without `edited` no trusted run exists and a same-name job alone merged. |
| A `checks: write` job rewrites the failed trusted run | Refused (403, "can only be updated internally by GitHub Actions"). A posted same-name success stays blocked beside the failure. |
| `GITHUB_TOKEN` push, then a posted same-name success, with only the required-check rule | **Merged.** |
| The same, with an organization ruleset `workflows` rule requiring the policy file at `main` | Blocked: "Required workflow … is not satisfied". |
| Under that rule, delete the failed policy run and post a same-name success | Blocked: the rule is still not satisfied. |
| Under that rule, delete the failed run of a trusted workflow the rule does **not** list, and post its success from a `push` workflow on another branch | **Merged.** |
| A listed workflow and a `labeled` event | No run starts. |
| A listed `pull_request` workflow that the pull request edits to fail | One run, of `main`'s definition; it passed. The pull request's copy did not run. |
| A listed workflow fails; an authorizing review is posted and the failed job re-run | The re-run attempt satisfies the rule. A later push blocks again until the new head gets its own run. |
| A listed `pull_request` workflow completes | A `workflow_run` listener on its display name still starts; the run reports its usual file path, and its artifact was listed and downloaded. |
| A listed workflow whose required-style job passes and whose second, unrequired job fails | Blocked: the whole run must pass. |

So the required checks stay, and an organization ruleset also requires, by
workflow path, every workflow that reports one of them: a posted check run does
not satisfy a `workflows` rule, and neither a head with no run of the file nor
a deleted run can merge. GitHub offers this rule only in organization (or
enterprise) rulesets, which need GitHub Team or Enterprise. The listed files are
`audit_settings.REQUIRED_RULESET_WORKFLOWS`; a test keeps them equal to the
workflows in `check_supply_chain.REQUIRED_CHECK_WORKFLOWS`:

- `.github/workflows/supply-chain-policy.yml` (`trusted-supply-chain-policy`)
- `.github/workflows/state-guard.yml` (`state-guard-reject-state-edits`)
- `.github/workflows/rust-ci.yml` (`rust-ci-check`)
- `.github/workflows/security.yml` (`security-cargo-audit`)
- `.github/workflows/validate-pr.yml` (`gitforgeops-required-static-validation`)

As an organization owner, after section 2, and only once `main` carries this
layout (CodeQL in `code-scanning.yml`, not `security.yml`); a listed workflow
runs `main`'s definition, so listing an older `security.yml` stops every pull
request:

1. Read this repository's id: `gh api repos/owner/repo --jq .id`.
2. Decide the bypass actors first: they must equal the `main` ruleset's. On a
   deployment repository that is the state-writer App (`Integration`, its App
   id, `always`), without which ledger commits to `main` are refused. On the
   template it is whatever the `main` ruleset grants (here the admin role,
   `RepositoryRole` 5, in `pull_request` mode). The audit fails on any
   difference, so a wider bypass cannot exempt anyone from this rule unseen.
3. **Organization settings → Repository → Rulesets → New branch ruleset**, or
   `POST /orgs/{org}/rulesets` with this body (deployment-repository bypass
   shown):

   ```json
   {
     "name": "trusted required workflows (repo default branch)",
     "target": "branch",
     "enforcement": "active",
     "conditions": {
       "ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []},
       "repository_name": {"include": ["repo"], "exclude": [], "protected": false}
     },
     "rules": [
       {
         "type": "workflows",
         "parameters": {
           "do_not_enforce_on_create": false,
           "workflows": [
             {"path": ".github/workflows/supply-chain-policy.yml", "ref": "refs/heads/main", "repository_id": 123456789},
             {"path": ".github/workflows/state-guard.yml", "ref": "refs/heads/main", "repository_id": 123456789},
             {"path": ".github/workflows/rust-ci.yml", "ref": "refs/heads/main", "repository_id": 123456789},
             {"path": ".github/workflows/security.yml", "ref": "refs/heads/main", "repository_id": 123456789},
             {"path": ".github/workflows/validate-pr.yml", "ref": "refs/heads/main", "repository_id": 123456789}
           ]
         }
       }
     ],
     "bypass_actors": [
       {"actor_type": "Integration", "actor_id": 654321, "bypass_mode": "always"}
     ]
   }
   ```

4. Dispatch `GitHub Settings Audit`. It reads the branch's effective rules
   (`GET /repos/{repo}/rules/branches/main`) and fails until `workflows` rules
   name this repository, every listed file and `refs/heads/main`. Every
   `workflows` rule on `main`, whatever it lists, must come from a ruleset
   whose bypass actors equal the `main` ruleset's: rulesets apply together, so
   one rule without the App's bypass refuses ledger commits even if another
   admits it. On a user-owned repository, where the rule does not exist, it
   warns instead and the risks above remain. The bootstrap cannot write
   organization rulesets; it prints this step as a reminder.

What changes for pull requests:

- Ruleset workflows run only on `opened`, `synchronize` and `reopened`; the
  file's own `types` are ignored. A pull request retargeted to `main` shows
  "Required workflow is not satisfied" until it is closed and reopened or gets
  a new push. That fails closed.
- A listed workflow runs `main`'s definition against the pull request's code,
  and its `paths` filters are ignored. The pull request's own copy of
  `rust-ci.yml`, `security.yml` or `validate-pr.yml` does not run, so an edit
  to one of them takes effect, and is first exercised, after merge. Review
  such an edit like any other change to a trusted workflow, and watch its
  first run on `main`.
- The whole workflow run must succeed, not only the jobs that report required
  checks (sandbox row above). CodeQL and the container image scan, which report no required check,
  therefore live in the unlisted `code-scanning.yml`: GitHub refuses to start
  a ruleset workflow that uses a CodeQL action other than
  `github/codeql-action/upload-sarif`, and the image scan's gate would turn
  each newly fixed CRITICAL/HIGH finding into a merge block. The supply-chain
  checker refuses a CodeQL action in any workflow in
  `REQUIRED_CHECK_WORKFLOWS`, and, since the ban reaches into called
  workflows, a reusable-workflow call or local action there too.
  `code-scanning.yml` uploads under the categories these results had in
  `security.yml`, so existing alerts and dismissals carry over. `rust-ci.yml`'s `coverage` job does run under
  the rule, so it must pass too.
- A label or review starts no run. The state override is therefore a review,
  not a label event
  ([Protecting the ledger path](#protecting-the-ledger-path)): after the review,
  re-run the failed `state-guard-reject-state-edits` job or close and reopen
  the pull request.
- Each head got one run of each listed workflow in the sandbox, and one run
  of the policy on #631, not two. `supply-chain-policy.yml` keeps its per-PR
  `cancel-in-progress` group,
  which GitHub's ruleset troubleshooting says a ruleset workflow must not
  use; the policy has run under the rule with its group since #631. A run
  cancelled that way leaves the rule unsatisfied for
  that head; re-run it, push, or reopen.

## 3. Protect every deployment environment

**Check your plan first.** On a private repository, GitHub Environments and
their secrets need Pro, Team or Enterprise, and the required reviewer this
section sets needs Enterprise (Free, Pro and Team offer required reviewers on
public repositories only). The bootstrap script warns when the repository is
private, reports an environment GitHub refuses as `FAILED`, and exits non-zero.
The §5 audit then reports each environment without a reviewer. See
[GitHub plan requirements](../README.md#github-plan-requirements) for the
public-versus-private trade-off.

Before enabling any environment-bound workflow, copy
`.gitforgeops/config.example.yaml` to `.gitforgeops/config.yaml`, replace the
examples with your real deployment environments, and commit it. Without it no
privileged workflow binds an environment, but they get there in two ways:

- `apply-on-merge.yml` **skips**: the matrix is empty, so the `apply` job never
  starts.
- `trusted-pr-review.yml` **skips**: it resolves no live-review targets.
- `rotate.yml`, `materialize-file.yml` and `drift-check.yml` **fail** in a
  preflight job that runs before the Environment-bound job.

The synthetic local `default` environment is never eligible for trusted live
review.

**Delete every GitHub Environment that `.gitforgeops/config.yaml` does not
declare**, including the `default` environment GitHub creates on some
repositories. Three exceptions: `settings-audit` (§5), `<env>-monitor` while
`<env>` sets `monitoring.unattended: true` (§3.1), and `release` while release
publishing is enabled (§2), because it holds the registry credentials. Before
you create that configuration file, also keep the environments you named with
`--environment`. The settings audit lists every environment through
`GET /repos/{repo}/environments` and holds each one to the rules below, so one
forgotten unprotected environment keeps the audit red. An unused environment is
also a place to store credentials that no workflow guard covers.

`settings-audit` is exempt from the reviewer and self-review rules only,
because it deploys nothing. A reviewer there would park every scheduled audit
in "waiting for approval". Its branch policy *is* audited, and it does not
count as a protected environment.

For every environment in `.gitforgeops/config.yaml` (the bootstrap script
creates each one when given `--reviewer` or `--reviewer-team`):

- require at least one reviewer;
- prevent self-review;
- disallow administrator bypass, where the plan exposes that setting;
- restrict deployment branches with a custom policy that has one branch rule,
  the exact default branch (`main`). Do not use the "protected branches"
  option; see below;
- keep gateway, TLS, credential-broker and state-App secrets only in that
  environment;
- set its `FERRUM_GATEWAY_URL` secret to an **`https://`** URL.

These rules protect `apply`, `rotate`, `materialize`, drift checks and trusted
PR live review. The manual workflows also check
`github.ref == refs/heads/main`, but the environment branch policy is the
boundary that does not depend on the workflow file: a file on another branch
need not have the in-file condition.

**Name the branch; do not select "Protected branches only".** GitHub documents
that option as admitting
[branches with branch protection rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags),
and every branch when the repository has no such rule. It does not count
rulesets, and this baseline protects `main` with a ruleset (§2), so the option
would not limit the environment to `main`. The bootstrap script writes the
custom policy on every environment it manages, and the settings audit fails on
any other policy.

**If you set up the repository with an earlier version**, its deployment
environments and `settings-audit` use the "protected branches" option:

1. Re-run `bootstrap_repo_settings.py`, first without `--apply` to read the
   plan, then with it. It replaces the policy and keeps the secrets. Leave out
   `--reviewer` and `--reviewer-team` to keep each deployment environment's
   reviewers; a list you pass replaces them. Reviewers on `settings-audit` and
   on a `<env>-monitor` environment are removed, because they would hold every
   scheduled run. To do it by hand, open Settings → Environments, choose
   "Selected branches and tags", and add the branch rule `main`.
2. Dispatch `settings-audit.yml` and check that it passes.
3. If people or tokens you do not fully trust can push branches, rotate
   `SETTINGS_AUDIT_TOKEN`, and review past deployments of each environment
   under the repository's Deployments page.

**Credential bundles are bound by name.** No workflow reads the whole `secrets`
context. `${{ toJSON(secrets) }}` would also hand the bundle loader the admin
JWT signing key and the state-writer App private key, and GitHub holds
public-repository runs that read it for manual approval. Instead the
`Load credential bundles` step of `apply-on-merge.yml`, `materialize-file.yml`
and `rotate.yml` binds `FERRUM_CREDS_BUNDLE` through `FERRUM_CREDS_BUNDLE_15`.
That caps an environment at `MAX_BUNDLE_SHARDS` = 16 shards (about 7,000
credential slots). A shard beyond that would be written but never read back, so
`apply` and `rotate` refuse to create one. To raise the cap, change
`MAX_BUNDLE_SHARDS` in both `src/secrets/bundle.rs` and
`.github/scripts/credential_bundles.py`, and extend those bindings;
`check_supply_chain.py` fails the build if they disagree.

### 3.1 Unattended drift monitoring

`drift-check.yml` runs nightly and reads the gateway with
`gitforgeops diff --exit-on-drift`. Bound to a deployment environment, it
inherits that environment's required reviewer, and
[GitHub withholds an approval-gated environment's secrets](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#environment-secrets)
until a human approves the job. So the nightly run waits for approval and
inspects nothing.

That is the approval boundary working as configured. To monitor without a
human, an environment can opt into a second, reviewer-free environment that
holds gateway read material only:

```yaml
environments:
  production:
    overlay: production
    ownership:
      mode: shared
    monitoring:
      unattended: true      # -> binds the `production-monitor` environment
```

`gitforgeops envs --format json --include-scopes` then reports
`monitoring_environment: production-monitor`, and the drift job binds that.
Without the opt-in, monitoring stays on the deployment environment and the
check reports `Not completed` with the reason, never anything like "in sync".

The bootstrap script creates each `<env>-monitor` with no reviewer and a custom
deployment policy that matches only the exact default branch. That policy is
what stops a workflow dispatched from another protected ref from receiving the
signing secret. The script also prints the `gh secret set` commands for the
read material a comparison needs.

**What a monitoring environment may hold.** Three independent fences apply,
because no human stands in front of it:

- `audit_settings.py` waives the reviewer rule only for `<env>-monitor` where
  `<env>` is itself a listed environment and sets `monitoring.unattended: true`
  in `.gitforgeops/config.yaml`, and only while it holds none of
  `GITFORGEOPS_STATE_APP_PRIVATE_KEY`, `FERRUM_GH_PROVISIONER_TOKEN`,
  `SETTINGS_AUDIT_TOKEN`, `FERRUM_ADMIN_JWT_SECRET` or `FERRUM_CREDS_BUNDLE[_N]`.
  It requires the viewer key name `FERRUM_ADMIN_JWT_VIEWER_SECRET`, checks secret
  **names** only and never requests a value.
- `repo_config.rs` refuses a deployment environment name that ends in the
  reserved suffix.
- `check_supply_chain.py` refuses a `drift-check.yml` that binds any of those
  secrets, holds a write permission, or runs any `gitforgeops` subcommand
  other than `diff`.

The credential bundle is deliberately left out. `diff` excludes unresolved
broker leaves from the live comparison one leaf at a time, so the rest of the
document is still compared in full.

**The bundled check uses the viewer key.** `drift-check.yml` reads
`GET /config/export` with `FERRUM_ADMIN_JWT_VIEWER_SECRET`. Ferrum Edge v0.9.9+
caps tokens signed with that key at `viewer` whatever they claim. The checker
requires the exact step-local viewer binding and issuer/audience/TTL settings,
and rejects the admin key in monitoring. Only this workflow may bind the viewer
key; `plan`, `review`, `apply` and `rotate` need the admin credential.

Unless the gateway also sets `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`, the viewer
key reads every namespace. Repository namespace scopes and gateway viewer
namespace restrictions still apply. The workflow does not pass
`--accept-unverified-secrets` and does not automatically store fingerprint
baselines. A comparison with no drift but unverified secrets exits `6` and is
reported as `In sync, secrets unverified`: a warning, never "in sync", and not
a failure. Explicit CLI acceptance retains its documented limits.

**Turning it off.** When you remove `monitoring.unattended: true`, delete the
`<env>-monitor` GitHub Environment as well. The bootstrap script does not delete
it, and without the opt-in the settings audit holds it to the rules of a
deployment environment, so the audit fails because it has no reviewer. The
nightly check then binds `<env>` again and needs the viewer key there.

**Provisioning.** A repository administrator provisions the gateway's viewer
key as `FERRUM_ADMIN_JWT_VIEWER_SECRET` in every environment the drift matrix
binds, and `<env>-monitor` must not hold `FERRUM_ADMIN_JWT_SECRET`; see
[Scheduled monitoring](reference.md#scheduled-monitoring). On the gateway side,
Ferrum Edge v0.9.21 and later keys export fingerprints from
`FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`; set the same value on every
replica so fingerprints stay stable across restarts. No GitHub Environment
holds it.

### 3.2 Monitoring outcomes

The scheduled check reports six outcomes. Only `In sync` says a gateway was
compared and matched:

| Outcome | Meaning |
| --- | --- |
| `In sync` | the gateway was read and matches the repository |
| `In sync, secrets unverified` | `diff` exit `6`: no drift in an alerted category, but fingerprinted secrets were not verified because the viewer credential cannot compute their fingerprints; a warning, not a failure |
| `Drift detected` | the gateway was read and differs |
| `Check failed` | authentication, connectivity, a cached (non-authoritative) export, a whole value fingerprinted around a secret, or a configuration error — **nothing is known about the gateway** |
| `Skipped (file mode)` | no live Admin API to compare against; a configured absence, not a gap |
| `Not completed` | the comparison never ran: approval pending, cancelled, or the runner was lost |

`drift_report.py` classifies each result and writes the table to the job
summary. `Drift detected`, `Check failed` and `Not completed` fail the
workflow; `Skipped` and `In sync, secrets unverified` do not. The latter is
listed as a warning in the summary and emitted as a `::warning::` annotation, so
a successful run with it still counts as monitoring evidence for the settings
audit, while drift in an alerted category
still fails the run. A matrix entry that produced no record is shown as
`Not completed`, so an environment waiting for approval still appears in the
table.

### The gateway URL must be `https://`

Every environment-bound workflow sends an admin JWT in an `Authorization`
header, and `apply` sends resolved consumer credentials in the request body.
Over cleartext, anything on the path can read both. gitforgeops therefore
refuses a non-`https://` `FERRUM_GATEWAY_URL` at startup, before any HTTP
client exists. Other schemes (`ftp://`, `file://`, `ws://`) and URLs with
embedded `user:password@` credentials are always refused.

Two development-only switches exist. **Both are refused under `GITHUB_ACTIONS`
unless the gateway host is loopback** (`localhost`, `127.0.0.0/8`, `::1`):

- `FERRUM_ALLOW_INSECURE_HTTP=true` allows a cleartext `http://` gateway, but
  only at a literal loopback IP (`127.0.0.0/8`, `::1`). The admin client
  refuses `http://localhost` and every remote `http://` host, in Actions and
  elsewhere; see [Transport security](reference.md#transport-security).
- `FERRUM_TLS_NO_VERIFY=true` keeps TLS but accepts any certificate, so an
  interceptor looks the same as the gateway.

Neither belongs in a GitHub Environment. If a gateway uses a private CA, put
that CA in the environment's `FERRUM_GATEWAY_CA_CERT` secret (base64 PEM)
instead; gitforgeops then trusts that CA only. Both switches print a loud
stderr warning when they take effect, so seeing one in a job log means it
reached CI and should be removed.

### Scheduling and supersession are one list

`apply-on-merge.yml` runs only for pushes that match its `paths:` filter. Its
freshness guard refuses to reconcile a newer protected head that changed a
deployment input since the triggering merge. Both use the same list,
`DEPLOYMENT_INPUT_PATHS` in
[`.github/scripts/deployment_scope.py`](../.github/scripts/deployment_scope.py),
and `check_supply_chain.py` fails the build if they drift apart.

The workflow runs that classifier from the triggering commit, not from the
newer checkout it is judging, so a newer helper change cannot approve itself
under the waiting run's older approval. The trusted copy is piped from
`git show` into `python3 -I -` under `set -euo pipefail`, never written to a
file:

- there is no destination a later line could redirect (to `/dev/null`, say,
  which Python would run as an empty program that approves everything);
- a failed extraction fails the step;
- `-I` keeps a head-supplied module such as `argparse.py` off the import path.

`check_supply_chain.py` accepts only that exact form.

`rotate.yml` runs the same guard with the same classifier. Rotation waits on
the same `ferrum-apply-<env>` lock and then builds and runs the refreshed head
with the gateway, broker and state-writer credentials, so its environment
approval must also cover only the revision it was dispatched from. It is not
held to strict equality: apply's own ledger commit moves the branch while a
rotation waits, and the classifier treats that output as inert. A rotation
refused this way is not rescheduled; dispatch it again from the current head.

Using one list means an approval-gated deployment is not cancelled by accident.
While a merge waits for its reviewer, other merges land on `main`:

- A merge that changes a deployment input (resources, overlays,
  `.gitforgeops/`, engine source, helper scripts, the validator pin, or this
  workflow) **supersedes** the waiting run. It also schedules its own apply,
  which reconciles everything queued before it.
- A merge that changes nothing else (documentation, tests, an unrelated
  workflow) leaves the waiting run alone. It schedules no replacement, so it
  may cancel nothing.

`.state/**` and `assembled/**` are in neither list. The apply writes them, so
they must not reject a queued run or re-trigger the workflow.

To recover a run that was already superseded, see
[Recovering a superseded apply](../README.md#recovering-a-superseded-apply).

## 4. Restrict GitHub Actions

In **Settings → Actions → General**:

- set default workflow permissions to **Read repository contents**;
- disable **Allow GitHub Actions to create and approve pull requests**;
- allow GitHub-owned actions, leave "verified creators" off, and set the
  third-party patterns to exactly:
  - `aquasecurity/setup-trivy@*`
  - `aquasecurity/trivy-action@*`
  - `docker/build-push-action@*`
  - `docker/login-action@*`
  - `docker/metadata-action@*`
  - `docker/setup-buildx-action@*`
  - `docker/setup-qemu-action@*`
  - `dtolnay/rust-toolchain@*`
  - `taiki-e/install-action@*`
- enable **Require actions to be pinned to a full-length commit SHA**.

The patterns end in `@*` only because the settings API allowlist works per
repository. Every actual `uses:` reference must still carry a full 40-hex
commit SHA.

`.github/scripts/check_supply_chain.py` backs this up in CI. It fails on
tag-based action references, floating runner images, unpinned container bases,
missing Rust version pins and disabled release attestations. It also rejects
any workflow expression that reaches the whole `secrets` context
(`toJSON(secrets)`, a bare `${{ secrets }}`, `secrets: inherit`); the
credential broker only ever needs the `FERRUM_CREDS_BUNDLE[_N]` shards, bound
by name.

The `trusted-supply-chain-policy` check runs the **protected branch's** copy
of the checker against the candidate tree, under `python3 -I` so that no module
in the candidate checkout can load before the trusted policy. A pull request
therefore cannot weaken the policy by editing the checker: its edits take
effect only after merge. The protected base judges each candidate, and a
checker change takes effect only after it merges. Use a checker-first,
binding-second sequence: land the checker change under the currently trusted
policy, then submit the workflow binding change after the new checker is on
`main`. Prefer expand/contract pairs (accept both shapes, migrate, then reject
the old one). If the checker-first change cannot pass the trusted check, park
it until a policy-compatible sequence is available; do not merge past a red
required check. The next run on `main` uses the new policy.

The workflow binding rules read workflow text, never what a command
computes. They pin the guarded steps exactly: the Verify traffic script and the
credential-file hand-off in each `Load credential bundles` step must match
their pinned lines (comment lines are ignored unless they hold an expression).
Outside that hand-off, every workflow is banned from spelling `GITHUB_ENV`,
`GITHUB_PATH`, `GITHUB_STATE` or `BASH_ENV`, the runner's file-command file
names (`set_env_`, `add_path_`, `save_state_`, `_runner_file_commands`), the
`github.env`/`github.path` contexts, indirect expansion (`${!name}`), or a
redirect or `tee` into any GitHub file channel other than `GITHUB_OUTPUT` and
`GITHUB_STEP_SUMMARY`. Those two may appear only as a plain `>>` or `tee -a`
target (and the summary as a `--summary` argument), never inside a parameter
expansion or `dirname` that could derive another file-command path. Quotes,
backslashes and line continuations are removed before matching, never
decoded, and shell comments count: `GITH\UB_ENV` reads as `GITHUB_ENV`, as
Bash reads it outside quotes. Bash ANSI-C quoting (`$'...'`) is not supported
in any workflow or the local actions it runs: it spells a name by character
code (`$'GITHUB_\x45NV'`, `$'\x67'itforgeops`), and judging it would need a
quote-state lexer, so any scalar holding `$'` is refused, even in a comment or
as a plain quoted `$`. A name Bash computes by expansion is still program
behavior (below). A `run:` interpolation may not adjoin a name character, with
quotes removed. Every `run:` interpolation must be allowlisted (below); the
Environment-bound workflows may interpolate only a per-job allowlist. Each of
those per-job values is pinned to its producer: the job outputs and matrices
that carry it must be exactly the reviewed expressions, the environment enumerator
step is pinned whole (including its safe-name `jq` guard), and trusted review's
metadata step must check the event head SHA as 40 hex digits first, never
reassign it, take the trusted SHA from `git rev-parse`, and write each SHA
output only through its pinned `echo`. Apply's hand-off keeps
`id: load-bundles`, only the `Load credential bundles` step in each job may
carry that id (compared without regard to case, like every producer id), and
Apply and Verify traffic read the finalized bundle path only from that step's
output. An `env:` mapping at any level may not bind, in any case, `ENV`,
`BASH_ENV`, `BASH_FUNC_*`, `SHELLOPTS`, `BASHOPTS`, `PS4` or any `LD_*` loader
variable (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, ...), each of which
changes what a later step's shell or loader runs before its script. A job
container or service container may not set `options:`, a `docker create`
command line whose `-e`, `--env` or `--env-file` would bind the same variables
for every step of the job, and may not be computed. Its image must be pinned by
digest (`@sha256:<64 hex>`), because an image's own `ENV` reaches every step
the same way. In `apply-on-merge.yml`, every scalar outside the guarded Apply
steps is read for the binary, not only `run:`: a step's or a default's
`shell:` and an action input count, a `run:` line may name it only as a pinned
`envs`, `validate` or `verify` line, and any other scalar only as a pinned
display name. A display name is the `name:` of
the workflow (or local action), a job or a step; an action input or env value
called `name` is not one.

GitHub renders a `run:` interpolation before the shell parses the script, so
its value becomes shell source that no text rule reads. Env, matrix, input,
job- and step-output and event values can all carry text computed or chosen
elsewhere: `env.A` set by `fromJSON(...)` or `format(...)`, a matrix entry, a
job output, a `with:` input, a pull request title or branch name. So in every
workflow, and every local action a workflow runs, a `run:` interpolation must
be exactly one of a short allowlist of values GitHub or the runner sets from a
closed alphabet: `github.event_name`, `github.sha`, `github.run_id`,
`github.run_attempt`, `runner.os` and `runner.arch`, spelled exactly so. The
Environment-bound workflows allow only their per-job pinned values instead, and
their local actions allow none. Everything else is refused, including `env.*`,
`matrix.*`, `inputs.*`, `vars.*`, `secrets.*`, `steps.*.outputs.*`,
`needs.*.outputs.*`, `github.event.*`, `github.head_ref`, `github.ref_name`,
and any function call, literal or operator. Quotes around the interpolation
change nothing, and one in a shell comment counts. Every key named `run` is
read wherever it sits, so a composite action's `runs.steps` count. Pass any
other value through step `env:` and read it in the script as a quoted
variable:

```yaml
- env:
    TITLE: ${{ github.event.pull_request.title }}
  run: echo "$TITLE"
```

The shell is held to the same rule. A step's `shell:`, and the
`defaults.run.shell` a workflow or job gives its steps, names the command each
script runs with, so a rendered value there picks an interpreter no text rule
read. No `shell:` value may hold an expression, in any workflow or local
action (an action input named `shell` included), and `defaults:` and its
`run:` must be mappings, never computed values.

A local action (`uses: ./...`) carries no commit pin, so the checker reads what
it runs. Every local reference must name, by a plain path, a composite action
under `.github/actions/` with exactly one `action.yml` or `action.yaml`, reached
through no symbolic link and written in the same YAML subset as workflows.
Anything else is refused: another action type, a path into another checkout, a
missing or unparsable file, and a local reusable workflow
(`jobs.<id>.uses: ./...`), which would carry none of its caller's pins. Each
local action a workflow reaches, directly or through another local action, is
judged by that workflow's fences: the env-file channel and startup-key bans,
its protected names, the `run:` interpolation allowlist above (no
interpolation at all when the workflow is Environment-bound), and in
`apply-on-merge.yml` the binary pin above. Every
action file under `.github/actions/`, reached or not, must be in that subset,
and its remote `uses:` are pinned to 40-hex commits from the parsed file, in
any key case.

A local action is judged as the tree carries it, but the runner reads it from
the workspace when its step runs. So no job may run a local action after an
`actions/checkout` step that checks another revision out over the workspace
root: a `ref` other than `${{ github.event.repository.default_branch }}`
(judged when it merged) or a `repository` other than `${{ github.repository }}`,
with no `path` or one that is not a plain subdirectory (`.`, `.github`, `..`,
an absolute or computed path). A local action may not make such a checkout at
all, since a later local action would run from it. Check another revision out
into a subdirectory instead. A `git checkout` in a `run:` script is program
behavior, outside these rules.

`.github/actions/**` is a deployment input (it schedules and supersedes
`apply-on-merge.yml` like `.github/scripts/**`), a `security.yml` push path and
code-owned in `CODEOWNERS`; the checker requires all three.

Program-level writes are out of scope. A program a step invokes (the binary, a
helper script, or Bash evaluating computed text such as `base64 -d | bash` or
`eval "$text"`) can still write `$GITHUB_ENV` or rebind a variable, and no text
rule can prove otherwise. That includes a file-command path the step discovers
rather than derives from a spelled name: a glob over the runner's temp directory
(`"$RUNNER_TEMP"/*/set_e*`), `/proc/$$/fd`, or the environment read back through
`env | sed`. Review of every workflow change is the control for that.

These text rules can refuse legitimate workflow text: a redirect or `tee` into
`$GITHUB_WORKSPACE/...`, any name containing `GITHUB_ENV`, `GITHUB_PATH` or a
file-command prefix (`GITHUB_ENVIRONMENT`, say), an interpolation glued to a
name (`v${{ matrix.version }}`), any `run:` interpolation outside the
allowlist (`echo "${{ matrix.os }}"`), indexed or whole `github` context access
(`toJSON(github)`, `github.event.commits[0]`), a shell comment naming a
protected variable or channel, and Bash ANSI-C quoting (`$'`). For example,
`grep -cx $'.*: test$'` is refused; write it as `grep -cx '.*: test'` instead.
A plain single-quoted pattern ending in `$` is refused the same way, because
`$` meets the closing quote: `grep -c ': test$'` holds `$'`. Rephrase such
text, or pass the value through step `env:`.

Review and merge tighter guard logic into the protected branch first. If the
workflow binding form must change, do that in a subsequent pull request judged
by that trusted checker. New checker logic requires fresh exact-head review;
a green verdict from the previous protected checker does not validate it.

That is not a complete boundary on its own. The check runs under
`pull_request`. With the organization ruleset
([section 2a](#2a-require-the-trusted-workflows-by-path)), GitHub runs `main`'s
copy of `security.yml`, so a pull request cannot change how this check runs on
itself. Without the ruleset, GitHub executes the pull request's own copy, and
it is the job that copy defines which runs the checker's rules, so a pull
request that changes workflow definitions can influence what this check
reports.

`trusted-supply-chain-policy` (`supply-chain-policy.yml`) is the check whose
definition the pull request does not supply. It runs on `pull_request_target`,
so GitHub always loads the workflow from the protected default branch. It
checks out the protected branch into `base/` and the pull request's head into
`candidate/` as data, with no persisted credentials, and runs only
`python3 -I base/.github/scripts/check_supply_chain.py --root candidate`, with
a 10-minute timeout. The job holds `contents: read`, no secrets and no
environment, and nothing from the candidate executes. A pull request that
edits `supply-chain-policy.yml` is judged by the protected copy, and its edit
takes effect only after merge.

What the checker enforces for this check:

- **Shape.** Every non-comment line of `supply-chain-policy.yml` is pinned.
  The `actions/checkout` commit is the one free part, so Dependabot can bump
  it. Any 40-hex commit is accepted there, including one GitHub resolves
  through a fork of `actions/checkout`, so a change to that commit needs the
  same exact-head review as any other workflow change. The candidate checkout
  must carry `allow-unsafe-pr-checkout: true`, and nothing else may
  (see the next item).
- **Fork pull requests and `allow-unsafe-pr-checkout`.** `actions/checkout`
  (the pinned v7.0.1, and v6.1.0 / v5.1.0 / v4.4.0) refuses, in a
  `pull_request_target` or `workflow_run` run, to check out a fork pull
  request's head or merge commit unless the step sets
  `allow-unsafe-pr-checkout: true`. A same-repository head is never refused.
  `supply-chain-policy.yml` checks the candidate out only as data for a
  protected-branch checker run under `python3 -I`, so it is the opt-in's only
  legitimate user, and it sets it on its candidate checkout: without it every
  fork pull request fails that required check at checkout. The checker admits the
  input only on that one candidate checkout, with exactly the reviewed
  `repository`, `ref`, `path` and `persist-credentials: false`, and refuses it
  in every other workflow and local action (`unsafe_pr_checkout_violations`).
  The pinned shape of `supply-chain-policy.yml` requires it there.
- **The tree it reads.** Before reading anything, it walks the whole candidate
  without following links. It follows each relative link target component by
  component from the link's directory, and refuses any symlink that is
  absolute, whose target passes through another symlink, whose target climbs
  above the tree root (even if it comes back in), that resolves outside the
  tree, or that does not resolve. It also refuses any device, FIFO or socket.
  With no link in between, a target's text names the path the kernel
  resolves, in every checkout layout. Because `base/` sits beside `candidate/`, a link into `base/`
  would show this check protected files while every other workflow, which
  runs the tree at the workspace root, executes the pull request's own copy.
  Links that stay inside the tree are allowed. A `--root` that is itself a
  link is refused.
- **Workflow syntax.** Every file in `.github/workflows/` must end in exactly
  `.yml` or `.yaml`; the rules find workflows by a case-sensitive glob, so a
  `.YML` or `.Yaml` file would skip all of them. Every workflow must be
  written in a small YAML subset, read by a strict standard-library reader
  before any rule runs. A file outside it fails the check on its own. The
  subset:
  - top-level keys at column 0, space indentation only, block mappings and
    block sequences, and plain `[A-Za-z0-9_-]+` keys, unique per mapping;
  - plain, single-quoted or double-quoted scalars on one line;
  - literal block scalars (`|`) only for `run`, `script`, `body`,
    `description`, `if`, `path`, `restore-keys`, `images` and `tags`, and
    folded ones (`>`, `>-`, `>+`) only for `if`. YAML keeps line breaks
    around blank and more-indented lines of a folded scalar, and the reader
    joins its lines with spaces, so a folded `run:` would show the rules one
    shell line where Bash runs several: a trailing `#` would hide the next
    command from the policy;
  - one-line flow sequences of scalars only for `branches`, `tags`, `paths`
    (and their `-ignore` forms), `types`, `needs` and `workflows`.

  Anchors, aliases, tags, explicit (`?`) keys, merge keys, quoted keys, flow
  mappings, directives, document markers after a leading `---`, tabs outside
  block scalars, a byte-order mark, control characters and Unicode line
  breaks are all refused. YAML spells one key many ways. The rules below read
  the parsed structure, so a spelling the reader does not accept cannot carry
  a meaning past it.
- **The check name.** No job may have a key or `name:` equal to a required
  context (in any case, ignoring surrounding whitespace) except the job keyed
  by that context in its own workflow: `trusted-supply-chain-policy` in
  `supply-chain-policy.yml`, `state-guard-reject-state-edits` in
  `state-guard.yml`, and likewise `rust-ci-check`, `security-cargo-audit` and
  `gitforgeops-required-static-validation` (`REQUIRED_CHECK_WORKFLOWS`, kept equal to the bootstrap's
  `REQUIRED_STATUS_CHECKS` by a test). No job's `name:` may be computed with
  `${{ }}`. Mentioning a context in a script, a step title or an action input
  is fine, since none of those names a check run.

  This rule is defense in depth, not the boundary. In the #470 experiments a
  same-name success from a separate `pull_request` workflow did not override
  a failing trusted run, so such a duplicate mainly adds a failure. The
  boundary against a head no trusted run judged, and against a deleted run
  replaced by a posted check, is the organization ruleset that requires every
  workflow in `REQUIRED_CHECK_WORKFLOWS` by path
  ([section 2a](#2a-require-the-trusted-workflows-by-path)).
- **The cargo-audit gate.** `security-cargo-audit` is defined in
  `security.yml`. The organization ruleset runs `main`'s copy on pull
  requests, but a merged edit becomes `main`'s copy, and without the ruleset
  the pull request's own copy runs. Substrings anywhere in that file prove
  nothing: the trusted command can sit in a comment under a `true`, or
  behind `exit 0` or `|| true`. The parsed job is pinned instead: its keys,
  every step in order, and the exact `run:` scripts that run the protected
  branch's cargo-audit checker, its tests and its exception list. Only the
  action commits and the Rust toolchain (pinned by their own rules) are free.
  A workflow-level `env:` or `defaults:` in `security.yml` is refused, since
  either reaches the job's shell without appearing in it. The pinned shape
  also fixes `runs-on: ubuntu-26.04`, and `security.yml`'s `on:` triggers are
  pinned to the reviewed events (the `pull_request` types and branch, the
  `push` branch and the `schedule`): a runner-image bump or an added trigger
  such as `workflow_dispatch` — which could post a second
  `security-cargo-audit` result from a candidate copy run outside
  `pull_request` — needs a checker PR first, the same two-PR pattern as the
  action pins.
- **Status forgery.** At every `permissions:` in every workflow, `checks` and
  `statuses` may only be `read` or `none`, and a string grant must be
  `read-all` (`write-all` grants both). With write access, a job could post
  a result under any context it computes at run time, which no static rule
  can see. The allow-list (`STATUS_WRITE_ALLOWED`) is empty.
- **Ruleset source.** The bootstrap binds every required context to the GitHub
  Actions app (`integration_id` 15368). The audit fails when
  `trusted-supply-chain-policy` or `state-guard-reject-state-edits` lacks that
  binding: an unbound context accepts a
  commit status from a collaborator's own token. It warns for the other
  contexts. The binding does not stop a `checks: write` job from posting under
  the name through the same app; the `workflows` rule in
  [section 2a](#2a-require-the-trusted-workflows-by-path) does.

### The release gate

`release.yml`'s `authorize-release` job publishes only a commit that maps to
exactly one merged pull request whose launch-required checks passed on its
head, each bound to the GitHub Actions app: `rust-ci-check`,
`security-cargo-audit`, `trusted-supply-chain-policy`,
`state-guard-reject-state-edits` and `gitforgeops-required-static-validation`
(`REQUIRED_CHECKS`).
Every one must be required by the `main` ruleset and pass, and one that has
not reported yet is waited for, as is any other context the ruleset requires.
The job checks out the release commit and runs `.github/scripts/release_gate.py` from
it (#473).

The gate's code comes from the release commit, which the checker judged on its
pull request. So the checker pins what a pull request must not be able to
weaken:

- **Invocation.** The gate step runs exactly
  `python3 -I .github/scripts/release_gate.py`, binds only `GH_TOKEN`, `REPO`,
  `RELEASE_SHA` and `DEFAULT_BRANCH`, keeps `timeout-minutes: 16`, and carries
  no `shell`, `working-directory`, `if` or `continue-on-error`. The workflow
  and job set no `env` or `defaults`. It is the job's second step, right after
  a plain `actions/checkout` of the release commit with only
  `persist-credentials: false`, and the helper must exist.
- **Launch list, app and budget.** `REQUIRED_CHECKS`, `ACTIONS_APP_ID` and
  `BUDGET_SECONDS` are each assigned their pinned value once at module level,
  never rebound, and read.
- **Imports and references.** The helper imports only `json`, `os`, `re`,
  `subprocess`, `sys`, `time` and `urllib.parse`, plus
  `from __future__ import annotations` and `from typing import Callable`,
  unaliased. Each imported name is bound only by its import and used only as
  one listed reference: `json.JSONDecoder`, `os.environ`, `re.compile`,
  `subprocess.run`, `subprocess.TimeoutExpired`, `sys.stdout`, `sys.stderr`
  (and their `write`), `time.monotonic`, `time.sleep`, `urllib.parse.quote`
  and bare `Callable`. Nothing may follow a reference, so the helper cannot
  walk from an allowed module to another one, such as `re.enum.sys`.
- **Environment and commands.** `os.environ` is read only as
  `dict(os.environ)`. Each `subprocess.run` call passes exactly
  `env=self.subprocess_env`. The pin covers only that expression: today the
  helper sets it to `None` in production, so `gh` inherits the process
  environment unchanged, and tests that inject an environment pass its copy,
  but exact-head review, not the checker, keeps that value. Calls use a literal `gh api` or `gh pr checks`
  argument list and only `capture_output`, `check`, `env` and `timeout`. Any
  other `gh` subcommand, such as `alias` or `extension`, is refused.
- **Builtins and names.** No `eval`, `exec`, `open`, `getattr`, `help` or
  similar dynamic builtin, dunder name other than the exact `__name__` in the
  required main guard, dunder attribute, frame/generator/traceback attribute,
  or class pattern. No string literal names a `GITHUB_*` runner variable or
  env-file channel, even when built from several literals with `+`, an f-string
  or `"".join`. The file ends with the standard `main()` guard.

These pins catch drift in the lists, app id and budget, and selected forms of
accidental reach, including direct frame-related attribute access and dunder
names. They are drift detection, not a sandbox: names or values computed
indirectly may be invisible to them, and they do not prove the helper's control
flow. A rewritten helper could simply report success. Exact-head review of
every change to the helper is the control against a deliberate rewrite.
`.github/scripts/tests/test_release_gate.py` runs every release-gate scenario
against the helper with a stub `gh`.

The switch followed the checker-first rule above. The checker learned the
helper before `release.yml` ran it, so the pull request that moved the release
commit's checkout ahead of the gate step and replaced the inline script was
judged by a protected checker that already knew the helper.

### Repository security features

The bootstrap script also turns on **secret scanning**, **secret-scanning push
protection**, **private vulnerability reporting**, and Dependabot
**vulnerability alerts** and **automated security updates**. The scheduled
audit does not read these back. They are free on public repositories, and push
protection is what stops a gateway JWT secret from reaching a commit at all.
To set them by hand, use Settings → Advanced Security and Settings → Code
security.

The script does not turn on **code scanning**, which `code-scanning.yml` reports
to. It is free on public repositories; a private or internal one needs a GitHub
Code Security license
([GitHub plan requirements](../README.md#github-plan-requirements)).

## 5. Enable settings-drift monitoring

Create a GitHub Environment named **`settings-audit`** with a custom deployment
branch policy that admits only the exact default branch (`main`), not the
"protected branches" option (§3), and **no required reviewer**. Create a
fine-grained PAT or read-only GitHub App token with these permissions, and store
it as a secret *of that environment*:

| Permission | When | What the audit reads with it |
| --- | --- | --- |
| **Administration: read** | always | the repository's Actions permissions |
| **Environments: read** | always | the secret names of `settings-audit`, of each audited `<env>-monitor` environment and, where release publishing is enabled, of `release` |
| **Actions: read** | on a private or internal repository | the environments, their reviewers and branch policies, and the runs of `drift-check.yml`; GitHub serves these on a public repository without the permission |
| **Secrets: read** | where release publishing is enabled | repository and organization secret names |

```bash
gh secret set SETTINGS_AUDIT_TOKEN --repo owner/repo --env settings-audit
```

Do not make it a repository secret. GitHub releases a repository secret to
whatever workflow file a dispatched ref carries, so any branch a collaborator
can push would reach the token. `settings-audit.yml` binds
`environment: settings-audit`, and GitHub refuses to release that environment's
secrets to a job from a ref the branch policy does not admit. That holds only
with the exact branch rule above. The workflow's
"Require protected default branch" step is the readable, fail-loud half of the
same rule.

The environment has no reviewer on purpose: it deploys nothing, and a reviewer
would hold every weekly run in "waiting for approval". `audit_settings.py`
waives the reviewer and self-review rules for this name in any letter case,
still audits its branch policy, fails when it holds any secret but
`SETTINGS_AUDIT_TOKEN`, and does not count it as a protected environment.
`bootstrap_repo_settings.py` creates it on every repository, templates
included. Because of that waiver the name `settings-audit` is reserved in any
letter case: `.gitforgeops/config.yaml` and the bootstrap refuse a deployment
environment of that name, and the `rotate.yml` / `materialize-file.yml`
preflight refuses it as a dispatch input.

`settings-audit.yml` runs only from the default branch. It checks:

- Actions permissions;
- the active `main` and release-tag rulesets, including required checks and
  the exact state-writer App bypass;
- the organization `workflows` rule that requires every workflow reporting a
  required check at `main`, and that every ruleset with a `workflows` rule on `main` has
  the `main` ruleset's bypass actors (§2a; a warning on a user-owned
  repository);
- that the `settings-audit` environment exists;
- where release publishing is enabled (upstream, or `--release-publishing`,
  which `settings-audit.yml` passes when `GITFORGEOPS_RELEASE_ENABLED` is
  `true`): that the `release` environment (matched case-insensitively)
  exists with exactly the default-branch and `v*` tag rules and holds only
  `DOCKERHUB_*` and `CARGO_REGISTRY_TOKEN` secrets (and, upstream, does hold
  `CARGO_REGISTRY_TOKEN`), and that no such secret is a repository or
  organization secret (section 2). A secret listing that cannot be read in
  full fails the audit. Listing repository and organization secret names needs
  **Secrets: read** on the audit token there; values are never read;
- every environment's reviewer, self-review and branch policy (exactly the
  default branch, plus `v*` tags for `release`);
- gateway monitoring coverage, where it applies (below).

It runs weekly and on `workflow_dispatch`. GitHub silently disables scheduled
workflows after 60 days without repository activity, and a stopped audit looks
the same as a clean one. On a quiet repository, dispatch it by hand now and
then or re-enable the schedule in the Actions tab. A dispatch may select any
ref, so the first step refuses anything but the protected default branch before
the token reaches a step.

### Gateway monitoring coverage is audited, not assumed

A `cron:` line in `drift-check.yml` does not prove a gateway is watched. GitHub
may have disabled the schedule, someone may have switched it off, or it may
fail every night against an unreachable gateway. The workflow file looks the
same in every case.

So the audit reads the newest *successful* run of `drift-check.yml` and fails
when it is older than `--monitoring-max-age-hours` (default 48: two nightly
periods, enough slack for one missed run). An unreadable run history fails
closed.

This check applies only once some `<env>` sets `monitoring.unattended: true` and
both `<env>` and `<env>-monitor` exist on GitHub. Until then the audit reports:

```
PASS: drift monitoring is approval-gated: no environment declares
      `monitoring.unattended`, so scheduled checks wait for a reviewer and no
      unattended coverage is claimed
```

That line states what is *not* covered; it is not a green tick for monitoring.

### Running the audit locally

You can run the same audit without exposing the token to Actions. The token
needs the [same permissions](#5-enable-settings-drift-monitoring):

```bash
GH_TOKEN=<settings-audit-token> python3 .github/scripts/audit_settings.py \
  --repo owner/repo \
  --branch main \
  --state-writer-app-id 123456 \
  --required-check 'rust-ci-check' \
  --required-check 'security-cargo-audit' \
  --required-check 'trusted-supply-chain-policy' \
  --required-check 'state-guard-reject-state-edits' \
  --required-check 'gitforgeops-required-static-validation'
```

`--required-check` may be omitted; those five contexts are the default.
`--branch` may be omitted too: the audit then reads the repository's default
branch from its metadata, the same value `settings-audit.yml` passes. A `main`
ruleset that lacks `trusted-supply-chain-policy` fails the audit; see
[the ruleset switch](#switching-the-supply-chain-policy-check).
On a template repository, pass `--template-repo` instead of
`--state-writer-app-id` (one of the two is required).

The audit fails closed on missing token scope, API errors, pagination or
response-shape changes, missing controls, and any always-on bypass that is not
an App.

## 6. Keep the validator pin reviewed

The `ferrum-edge` validator is pinned by **content**, not by a URL.
[`release/baseline.json`](../release/baseline.json) names the one release to
install (`validator.version`, `validator.asset`, `validator.sha256`), and
`.github/ferrum-edge-checksums.txt` lists the approved SHA-256 digests.
`.github/scripts/install-ferrum-edge.sh` resolves exactly that release by tag
(`/releases/tags/<tag>`; it must be published, not a draft or prerelease),
checks the publisher's checksum, and refuses to make the bytes executable
unless the digest equals the baseline's and is on the list. The baseline is
read from the same tree as the allowlist the installer is given. There is no
`FERRUM_EDGE_VERSION` workflow variable, and `check_supply_chain.py` fails CI
if a workflow adds one.

A new upstream release therefore changes nothing by itself.
`validator-pin-canary.yml` runs the installer every weekday from the default branch
(and on `workflow_dispatch`) and needs no configuration:

- When the pinned build stops installing or rejects the resource-label probe,
  it fails and opens or updates one tracking issue, *Refresh the pinned
  ferrum-edge validator digest*, with the pinned release's allowlist line and
  the command that regenerates it.
- When Ferrum Edge has published a newer release than the pin, it opens or
  updates the same issue (without failing) with that release's candidate
  allowlist line.
- Once the pin installs, passes the probe and is the newest release, it closes
  that issue.
- It holds `contents: read` and `issues: write`, and never touches a deployment
  environment or gateway credential.

The weekly `edge-main-drift.yml` workflow (cron `17 6 * * 1`, `workflow_dispatch`,
and pull requests that change it, its comparison test or the lifecycle suite) checks this repository against
unreleased Ferrum Edge `main` (ferrum-contracts#76). It runs a binary copied
from Edge's signed `main` image, never an allowlisted one, so it holds only
`contents: read` and binds no environment or secret. Its findings, and a
check that could not run, go to one `edge-main-drift` issue (found by its
body marker) through a separate job that checks out and runs nothing and
holds `issues: write`, for default-branch runs only; only a clean run closes
it. Neither job is
a required check, and the baseline digest and allowlist stay the only validator pin.

To move the pin, review the upstream build and run:

```bash
bash .github/scripts/refresh-ferrum-edge-pin.sh --release vX.Y.Z --append
```

In the same reviewed PR, set `validator` and `tested_gateway` in
`release/baseline.json`, the Dockerfile gateway stage and the contracts pin to
that release; `check_release_baseline.py` refuses a
partial move. **Keep the previous allowlist line**, so PRs that still carry the
previous baseline keep installing their pinned build.

Like `drift-check.yml` and `settings-audit.yml`, the canary's schedule stops
after 60 days without repository activity. Re-enable it from the Actions tab if
the repository goes quiet.

## 7. Verify the trust split

After merging the workflow changes and configuring the controls:

1. Open a same-repository resource PR. `GitForgeOps PR Static Validation`
   must have no environment binding and no gateway secrets.
2. Confirm `GitForgeOps Trusted PR Live Review` starts from `workflow_run`,
   requires environment approval, prints the trusted source SHA and target
   namespace, intersects each environment's protected ownership/filter scope,
   uses protected-branch environment and policy files, and posts the live
   comparison with `FERRUM_NAMESPACE` set. A mistyped namespace filter fails
   `validate`, `plan` and `diff` (exit 1); the bundled workflows set the filter
   to a protected-branch resource namespace. Make the gateway unreachable and
   confirm the trusted job fails rather than posting a skipped comparison as a
   success.
3. Open a fork PR. It must get static validation only. The trusted prepare job
   may resolve metadata, but every artifact, build and Environment step is
   skipped because the head repository differs.
4. Add a test `build.rs` that reads gateway variables. It may run only in the
   secretless static job and must be absent from the sanitized artifact.
5. Add a PR-authored environment remap, or an explicit resource namespace
   outside the protected-branch namespace directories. It must get static
   review only and must not produce a gateway request for that namespace.
6. Add a symlink, traversal path, executable YAML, oversized file, unexpected
   artifact file or hash mismatch. The trusted review must stop before its
   first gateway request.
7. Apply and rotate once. Check that the commits are attributed to the
   state-writer App and that an ordinary direct push to `main` is rejected.
   Confirm apply refuses a missing or ambiguous merge-to-PR association before
   allocating a credential or touching the gateway.
