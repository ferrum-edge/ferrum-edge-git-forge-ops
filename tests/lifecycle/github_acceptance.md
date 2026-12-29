# GitHub acceptance path

Five optional lifecycle scenarios (`OPTIONAL_GITHUB_SCENARIO_IDS`) test
GitHub's own controls rather than the gateway's: environment approvals,
state-writer App permissions, protected-branch ledger writes, scheduling and
attribution. This repository's CI cannot run them: it has no authority to
create a repository, an Environment or a GitHub App, and should not have it.

Automated releases gate on the nine real-gateway scenarios
(`AUTOMATED_SCENARIO_IDS`) and do not block on this manual runbook. When you
want to exercise and attest these five scenarios as well, run them against a
**disposable repository** and record the outcomes in the same acceptance
result file. Until attested they stay `skipped` (accepted by default `verify`,
refused by `verify --require-all-scenarios`).

Budget about an hour, mostly spent waiting for approvals.

---

## 0. Prerequisites

- an account or org where you can create a repository, a GitHub App and
  Environments with required reviewers (on a private repository, required
  reviewers need Enterprise; see
  [GitHub plan requirements](../../README.md#github-plan-requirements))
- **a second human** to be the environment's required reviewer. The baseline
  sets `prevent_self_review: true`, so the account that merges cannot approve
  the apply its merge triggered. That is one of the things under test
- a disposable gateway the repository may mutate freely, reachable over
  `https://` from GitHub Actions
- `gh` authenticated with admin on the new repository

Never point any of this at a real environment. Several steps delete managed
resources and break a ledger write mid-run on purpose.

---

## 1. Create and bootstrap

Create the repository with **Use this template** (not a fork), then:

```bash
export GH_TOKEN=$(gh auth token)
REPO=<you>/gitforgeops-acceptance

python3 .github/scripts/bootstrap_repo_settings.py --repo "$REPO" \
  --state-writer-app-id <app-id> --environment <env> \
  --reviewer <second-maintainer> --release-tag-bypass <release-actor>  # plan
python3 .github/scripts/bootstrap_repo_settings.py --repo "$REPO" \
  --state-writer-app-id <app-id> --environment <env> \
  --reviewer <second-maintainer> --release-tag-bypass <release-actor> \
  --apply  # write
```

`<env>` is the deployment environment that you will declare in
`.gitforgeops/config.yaml`. The new repository has no such file yet, so without
`--environment` the script creates no deployment environment. Repeat the option
for each environment; [`staged-promotion`](#6-staged-promotion) needs two.

`<release-actor>` is who may push a `v*` tag: `app:<id>`, `user:<login>` or
`team:<org/slug>`. Pass it on every run: without it the script sets the
Repository Admin role, which the audit below rejects.

Follow [the quickstart](../../docs/quickstart.md) for the App, the repository
configuration and the environment secrets.

Use the unattended monitoring layout that adopters run. The upstream template
has no gateway environment, so this is the only place viewer-capped drift
monitoring (#440) runs end to end:

- set `monitoring.unattended: true` for the environment, then re-run the script
  above from a checkout with that configuration: it creates `<env>-monitor`;
- configure the gateway's distinct `FERRUM_ADMIN_JWT_VIEWER_SECRET`;
- put the same value only in `<env>-monitor`, which must not hold
  `FERRUM_ADMIN_JWT_SECRET`
  ([quickstart step 5](../../docs/quickstart.md#5-set-the-environment-secrets)).

Dispatch `drift-check.yml` once and confirm it authenticates with the viewer
key and completes. Finish with:

```bash
python3 .github/scripts/audit_settings.py --repo "$REPO" \
  --state-writer-app-id <app-id>
```

Everything below assumes a clean audit, including its
[monitoring-coverage check](../../docs/github-launch-controls.md#gateway-monitoring-coverage-is-audited-not-assumed),
which needs that successful drift run. If it is red, the scenarios would test
your misconfiguration rather than the product.

---

## 2. `scheduling-and-attribution`

The core scenario. Step 1 guards against a past regression in which an
unrelated merge cancelled a queued apply.

1. **A queued apply survives an unrelated merge.** Open a PR adding a proxy;
   merge it. While its apply waits for approval, merge a README-only change.
   Approve the first apply.
   - ✅ It applies. The README merge scheduled no apply of its own, so
     cancelling the queued one would have dropped an authorized change with
     nothing left to reconcile it.
   - ❌ `Superseded deployment` here is the bug.
2. **A later resource merge supersedes safely.** Repeat, but make the second
   merge a resource change. The first apply must refuse with `Superseded
   deployment` **and** the second merge must have its own apply run, which
   reconciles both revisions.
3. **A later engine merge cannot ride an older approval.** Repeat with a
   `src/**` change. Same expectation.
4. **Re-running an older workflow.** Re-run the superseded run from the
   Actions tab. It must refuse, not replay an old desired snapshot.
5. **Credential delivery reaches the PR author.** Add a consumer with
   `alloc=generate` from a *second* account. After the apply, the encrypted
   blob must be commented on that PR, decryptable with that account's SSH key —
   and not with yours.
6. **Policy override attribution.** Enable a blocking policy rule, trip it,
   and confirm the apply refuses. Then add the override label and the
   revision-bound review from an account with `write`, and confirm it proceeds
   and that the audit entry records the PR, the review and the applied
   revision.

```bash
python3 .github/scripts/lifecycle_result.py record \
  --result lifecycle-result.json --scenario scheduling-and-attribution \
  --status passed --detail "runs 1..6: queue, supersession, rerun, delivery, override"
```

---

## 3. `credentials-generate-and-rotate`

1. Merge a consumer with `${gh-env-secret:alloc=generate}`. After the apply,
   decrypt the delivered key and confirm it authenticates through the proxy.
2. Run `rotate.yml` for that slot.
3. Confirm the **new** key authenticates and the **old** one now gets `401`.
4. Search for plaintext, everywhere it could have leaked:
   - the apply and rotate job logs,
   - the PR comment (it must be an age blob, not a value),
   - `git log -p` on the protected branch,
   - every workflow artifact.

5. Use the fault proxy to change a hidden/custom credential before rotation's
   verification. Confirm unsupported or stale evidence refuses before any broker
   PUT. Then change the row after encrypted delivery but before its conditional
   PUT: require refusal, preserve the concurrent row, and leave rotation completion
   unrecorded. A fresh apply must reconcile the delivered value without deleting
   unrelated credentials. Exercise Basic HMAC opacity without deriving equality
   from the admin signing key.

The fourth step is the scenario. The first three only set it up.

```bash
python3 .github/scripts/lifecycle_result.py record \
  --result lifecycle-result.json --scenario credentials-generate-and-rotate \
  --status passed --detail "rotated; old key 401; no plaintext in logs, Git, comments or artifacts"
```

---

## 4. `ledger-publication-failure`

The scenario is the *recovery*, not the failure.

1. Temporarily revoke the state-writer App's Contents: write permission.
2. Merge a resource change and approve the apply. The gateway is mutated; the
   ledger push fails and retries are exhausted. The job goes red.
3. Restore the permission. **Do not hand-edit `.state/`.**
4. Re-run the apply in a fresh runner and confirm it converges: the resources
   applied in step 2 are recognized (adoption records the already-matching
   rows), nothing is duplicated, and the ledger is published.
5. Confirm shared mode did not treat the step-2 rows as unmanaged — remove one
   from the repository and check the next apply deletes it.

If step 4 or 5 exposes a gap, that is a finding: fix the runbook or the
recovery mechanism. Do **not** resolve it by adopting unmanaged resources
wholesale or by rolling back unrelated live configuration.

---

## 5. `runner-interruption`

1. Merge a resource change; approve the apply; cancel the job mid-mutation.
2. Inspect the gateway: some rows landed, and the ledger was never published
   — a cancelled run does not commit state.
3. Re-run. Confirm it reconciles without duplicating work, and that the
   pending-create journal's absence (cancellation does not persist it) simply
   leaves the rows for the ordinary diff to pick up.
4. If a repair genuinely needs `.state/` edited, do it through the
   `gitforgeops/state-override` label and a qualified maintainer's
   `gitforgeops-state-override` review on the head, then re-run the failed
   guard job, and confirm `state-guard.yml` rejects the same edit without the
   review.

---

## 6. `staged-promotion`

Needs two environments and `promotion.requires` on the second.

1. Declare `staging` and `production` in `.gitforgeops/config.yaml`, with
   `promotion.requires: staging` on production, and declare at least one
   traffic check for staging in `.gitforgeops/smoke.yaml`.
2. Merge a resource change. Approve staging's apply.
   - ✅ Production's job does not start until staging has applied **and** its
     traffic checks have passed.
   - ✅ If production declares no traffic check, its job stays green and the
     summary records its traffic result as `skipped`, not `success`.
3. **Break staging's routing without breaking the write** — point the upstream
   at a port nothing listens on, so the gateway accepts the configuration and
   the route answers 502. Merge and approve staging.
   - ✅ Staging's apply succeeds, its traffic check fails, and production is
     blocked with the reason named in the job summary.
   - ❌ Production starting here is the bug the gate exists for.
4. **Move `main` during verification.** While staging's checks run, merge a
   resource change. Production must refuse the promotion rather than silently
   deploying the newer revision, and the newer merge must run its own
   staging→production cycle.
5. Confirm staging's approval granted nothing in production: production's own
   reviewer is still required.

```bash
python3 .github/scripts/lifecycle_result.py record \
  --result lifecycle-result.json --scenario staged-promotion \
  --status passed --detail "502 staging blocked production; mid-flight merge refused"
```

## 7. Seal and publish

Re-seal the record for the revision you actually tested (the upstream commit
or release tag whose template you exercised, not the disposable repository's
own commit) and the gateway build you tested against. The gateway must be the
SHA-256 of the build `install-ferrum-edge.sh` installs for the release
revision; the acceptance run records that build and refuses an attestation for
any other:

```bash
python3 .github/scripts/lifecycle_result.py seal \
  --result lifecycle-result.json \
  --revision <upstream commit being released> --gateway "<gateway binary sha256>"
```

Then optionally attach it to a **GitForgeOps Lifecycle Acceptance** run on the
release ref with your sealed file as its `github_acceptance` input:

```bash
gh workflow run lifecycle.yml --repo ferrum-edge/ferrum-edge-git-forge-ops \
  --ref <release tag or main> \
  -f github_acceptance="$(cat lifecycle-result.json)"
```

That run executes the local scenarios itself, then merges your outcomes into
**only** the scenarios it recorded as `skipped`, each marked `attested by
@<you>`. It refuses an attestation that is unsealed, sealed for a different
revision or gateway build than the one it installed, or sealed more than 72
hours (the `verify` freshness window) before it runs. It never overwrites a
scenario it ran.

To check the merged record strictly across all 14 scenarios yourself, pass
`--require-all-scenarios`:

```bash
python3 .github/scripts/lifecycle_result.py verify \
  --result lifecycle-result.json --revision <upstream commit> \
  --gateway-allowlist .github/ferrum-edge-checksums.txt \
  --require-all-scenarios
```

With `--require-all-scenarios`, it exits 0 only when all 14 scenarios are
`passed`, the revision matches, the gateway build is one the revision's
allowlist trusts, and the record is inside the freshness window.

---

## 8. Clean up

- delete the repository
- delete its Environments and their secrets
- uninstall and delete the GitHub App
- destroy the disposable gateway
- rotate anything you typed by hand that was not generated for this run

A half-deleted acceptance repository with live environment secrets is worse
than no acceptance run at all.
