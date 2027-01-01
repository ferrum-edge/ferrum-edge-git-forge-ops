<p align="center">
  <img src="docs/ferrum_git_forge_ops.png" alt="Ferrum Edge Git Forge Ops" width="300" />
</p>

<h1 align="center">Ferrum Edge GitForgeOps</h1>

<p align="center">GitOps for <a href="https://github.com/ferrum-edge/ferrum-edge">Ferrum Edge</a> — review, apply, and monitor gateway configuration through pull requests</p>

<p align="center">
  <a href="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/actions/workflows/rust-ci.yml"><img src="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/actions/workflows/rust-ci.yml/badge.svg?branch=main" alt="Rust CI" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/actions/workflows/security.yml"><img src="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/actions/workflows/security.yml/badge.svg?branch=main" alt="Security" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="License" /></a>
  <img src="https://img.shields.io/badge/rust-1.100.1-orange?logo=rust" alt="Rust 1.100.1" />
  <a href="https://hub.docker.com/r/ferrumedge/ferrum-edge-git-forge-ops"><img src="https://img.shields.io/docker/pulls/ferrumedge/ferrum-edge-git-forge-ops" alt="Docker Pulls" /></a>
</p>

> **Release status:** published GitForgeOps releases live on
> [GitHub Releases](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases)
> with pinned multi-arch OCI digests and signed SLSA build provenance. From
> 1.0.0 onward, the CLI, configuration, state and workflow formats change only
> as the [compatibility policy](release/README.md#publishing-and-later-changes)
> allows. See [Development status](#development-status).

GitOps for [Ferrum Edge](https://github.com/ferrum-edge/ferrum-edge) gateway
configuration. Gateway resources live in this repository as YAML; pull requests
are validated and reviewed against the live gateway; merges are applied per
environment; and a nightly check reports drift. Everything runs on GitHub
Actions, Environments, Secrets and APIs, with no third-party secret manager.

This repository is a template. Copy it, configure it, and follow
[Set up your own repository](#set-up-your-own-repository), or take the short
path in the [Quickstart](docs/quickstart.md). Check
[GitHub plan requirements](#github-plan-requirements) before choosing a
repository shape.

## Contents

| Get started | Operate | Reference |
|---|---|---|
| [How it works](#how-it-works) | [Ownership modes](#ownership-modes) | [CLI](#cli) |
| [GitHub plan requirements](#github-plan-requirements) | [Policy framework](#policy-framework-gitforgeopspoliciesyaml) | [Repo configuration](#repo-configuration-gitforgeopsconfigyaml) |
| [Set up your own repository](#set-up-your-own-repository) | [Credential broker](#credential-broker-gh-env-secret-placeholders) | [Mesh configuration](#mesh-configuration) |
| [Quickstart guide](docs/quickstart.md) | [Apply and recovery](#apply-and-recovery) | [Trust and security posture](#trust-and-security-posture) |
| [Repository layout](#repository-layout) | [Staged promotion](#staged-promotion) | [Docker](#docker) |
| [Adopting an existing gateway](#adopting-an-existing-gateway) | [Drift detection](#drift-detection) | [Development](#development) |
| [Setup doctor](#setup-doctor) | [Upgrading](#upgrading) | [License](#license) |

## Development status

Release baseline: [v1.7.0](release/README.md). Published releases live on
[GitHub Releases](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases):

- Each published GitHub Release is created automatically by `release.yml` on
  `v*` tags after verifying required PR checks, `release/baseline.json`, and an
  exact-revision automated real-gateway lifecycle acceptance run, and records
  the source SHA, multi-arch image digest, lifecycle run URL, and SLSA
  verification commands.
- [`release/baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/baseline.json)
  pins the current GitForgeOps version and paired Ferrum Edge validator and
  gateway digests.

From 1.0.0 onward, GitForgeOps versions follow semantic versioning. Within a
major version, the CLI (commands, flags, exit codes), repository configuration
(`.gitforgeops/*.yaml`), resource and overlay files, the state ledger and the
bundled workflows change only compatibly. A removal or incompatible change is
announced as a deprecation in a release note first and lands only in a new
major version with migration steps; the one exception is a security fix that
cannot be made compatibly, which may ship in a minor release with an advisory
and an upgrade note ([security policy](SECURITY.md#supported-versions)). State
ledger changes are forward-only migrations. Revisions from before the first
supported release carry no compatibility or upgrade commitment. The
[release policy and adoption steps](release/README.md#publishing-and-later-changes)
give the details.

GitForgeOps has **no database**. Gateway resource types are defined in
[`src/config/schema.rs`](src/config/schema.rs), environment and policy
configuration in [`src/config/repo_config.rs`](src/config/repo_config.rs) and
[`src/policy/config.rs`](src/policy/config.rs), and the JSON ownership ledger in
[`src/state.rs`](src/state.rs). If a database is ever added, its schema
changes follow the same forward-only migration rule; see the
[contributor policy](CLAUDE.md#compatibility-and-schema-policy).

## Features

- **Many environments, one repository.** Declare staging, production and
  others in `.gitforgeops/config.yaml`; each deploys to its own gateway through
  its own GitHub Environment.
- **Ownership modes.** `shared` (default) only touches what the repository has
  applied; `exclusive` makes the repository authoritative for a set of
  namespaces.
- **Policy rules.** Opt-in checks (timeout bands, TLS-only backends, required
  authentication, WAF, AI guardrails, ...) appear in PR review, and
  `severity: error` blocks apply unless a maintainer overrides it on the PR.
- **Credential broker.** Resource files hold `${gh-env-secret:...}`
  placeholders. Values are generated at apply time, stored in GitHub
  Environment Secrets, and delivered age-encrypted to the PR author.
- **Mesh configuration.** `MeshConfig` fragments merge into one standalone
  mesh document for file-protocol mesh nodes.
- **Staged promotion.** An environment can wait until another has applied the
  same revision and passed declared traffic checks.
- **Drift detection** that understands ownership, so shared-mode noise stays
  quiet.

## How it works

1. A pull request changes files under `resources/` or `overlays/`.
2. `validate-pr.yml` builds the PR's code and validates it statically, with no
   secrets and no GitHub Environment.
3. `trusted-pr-review.yml` then runs the protected-branch binary on a
   sanitized copy of the PR's YAML, waits for environment approval, compares it
   with the live gateway, and posts a review comment. Fork PRs get static
   review only.
4. After merge, `apply-on-merge.yml` applies each environment in its own job,
   bound to its GitHub Environment, and commits the ownership ledger
   (`.state/<env>.json`) back to `main`.
5. `drift-check.yml` compares each gateway with the repository every night.

| Workflow | Trigger | Purpose |
|---|---|---|
| `validate-pr.yml` | pull request | Secretless static validation (`gitforgeops-required-static-validation`). |
| `trusted-pr-review.yml` | after PR validation | Environment-gated live review comment. |
| `state-guard.yml` | pull request | Rejects PR edits to `.state/`. |
| `apply-on-merge.yml` | push to `main` (deployment inputs) | Apply per environment, then staged promotions. |
| `drift-check.yml` | daily, manual | Drift report per environment. |
| `rotate.yml` | manual | Rotate one consumer credential. |
| `materialize-file.yml` | manual | Encrypted, fully resolved file for file-mode gateways. |
| `settings-audit.yml` | weekly, manual | Checks GitHub protections against the baseline. |
| `validator-pin-canary.yml` | weekdays, manual | Reports a stale validator digest pin. |
| `base-image-pin-canary.yml` | weekdays, manual | Watches the Docker base image for fixes, and the review-by date of the image's Git assessment. |
| `rust-ci.yml` | pull request, push | Build, test, lint. |
| `security.yml` | pull request, push, weekly | Dependency audit and workflow-script tests. |
| `supply-chain-policy.yml` | pull request (`pull_request_target`) | Trusted supply-chain policy (`trusted-supply-chain-policy`). |
| `code-scanning.yml` | build-input pull requests and pushes, weekly | CodeQL and container image scan (not required). On a private repository it needs [GitHub Code Security](#github-plan-requirements). |
| `alloy-consumer.yml` | consumer-surface pull requests, weekly, manual | Non-required Alloy consumer qualification. |
| `lifecycle.yml` | push, daily, manual | End-to-end acceptance against a real gateway. |
| `release.yml` | `v*` tag | Publish the container image. |

## GitHub plan requirements

The GitHub features below depend on repository visibility, owner and plan.
Checked against GitHub's documentation on
[managing environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments),
[deployment protection rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)
and [Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
on September 16, 2026. Plans change, so confirm there.

| Control | Public repository | Private or internal repository |
|---|---|---|
| Environments and environment secrets (gateway credentials, broker storage) | All plans, including Free | Pro, Team or Enterprise; **not Free** |
| Deployment branch policy (apply only from the default branch) | All plans | Pro, Team or Enterprise |
| Required reviewers on environments (the human gate before apply, live review and rotate) | All plans | **Enterprise only** |
| Actions minutes | Free on standard hosted runners | Plan allowance, then billed |
| Code scanning (the results of `code-scanning.yml`) | All plans | Team or Enterprise **plus a GitHub Code Security license** |
| Requiring the trusted workflows by path (organization ruleset `workflows` rule; see [launch controls §2a](docs/github-launch-controls.md#2a-require-the-trusted-workflows-by-path)) | Organization on Team or Enterprise; **not a user-owned repository** | Organization on Team or Enterprise |

Code Security is a
[separate purchase](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security),
and you also enable it in the repository's settings. Without it GitHub refuses
the results of a private or internal repository with a
[403 error](https://docs.github.com/en/code-security/reference/code-scanning/troubleshoot-analysis-errors/advanced-security-must-be-enabled)
(checked on December 29, 2026), so `code-scanning.yml` fails every week and on
each change to a build input. No required check depends on it: a copy without
the license can disable the workflow in the Actions tab.

The setup below uses a **private** repository with a **required reviewer**,
which needs GitHub Enterprise. On Free, Pro or Team, pick one of:

- **Public repository in an organization on Team or Enterprise.** Every
  control works. Your gateway configuration (routes, hostnames, plugin
  settings) is public; credential values are not. A public repository in a
  Free organization or a personal account gets every control except requiring
  the trusted policy by workflow path, so a collaborator with write access can
  merge a head the policy never judged; the settings audit fails (Free
  organization) or warns (personal account) about it.
- **Private repository on Pro or Team.** Environments, secrets and branch
  policy work, but there is no human approval before apply. The bootstrap
  script reports the environment step as `FAILED` and the weekly settings audit
  flags every environment without a reviewer. A private repository on Free
  cannot use environments at all, so the credential broker does not work.

Do not work around a missing control by removing the reviewer check from the
audit or by moving gateway credentials into repository secrets. The reviewer
keeps a merge from reaching production unattended, and repository secrets are
released to any branch a collaborator can push.

## Set up your own repository

GitHub copies a template's files but none of its settings: rulesets, Actions
policy, environments, secrets, variables and labels must all be recreated.
[GitHub launch controls](docs/github-launch-controls.md) explains each control;
`bootstrap_repo_settings.py` applies most of them. The
[Quickstart](docs/quickstart.md) walks one gateway, one namespace and one
environment through to a first apply and authenticated traffic.

The steps take an empty repository to a first production apply with **one**
deployment environment in shared mode, the smallest setup that deploys. Follow
them in order: a secret can be set only in an environment that exists, and
`main` accepts only pull requests once step 5 has run. Add staging afterwards,
with [Add staging in front of production](#add-staging-in-front-of-production).

1. **Create the repository** from the template (or follow the
   [immutable release instructions](release/README.md#adopt-the-immutable-sourcetemplate-revision)
   to adopt the exact supported revision), and work in the clone:

   ```bash
   gh repo create acme/gateway-config \
     --template ferrum-edge/ferrum-edge-git-forge-ops --private --clone
   cd gateway-config
   ```

   Prefer a template copy over a fork: fork PRs target upstream by default,
   and GitHub disables scheduled workflows on forks (drift check, settings
   audit, validator canary).

2. **Enable Actions.** Settings → Actions → General → allow all actions for
   now (step 5 narrows it). A fork also needs its workflows enabled from the
   Actions tab. GitHub disables schedules after 60 days without activity;
   re-enable them when that happens.

3. **Name your maintainers in `.github/CODEOWNERS`.** Replace every
   `@jeremyjpj0916` with your own handles, using the same set on every line.
   Push it to `main` now, or include it in the pull request of step 11.

   ```bash
   sed -i '' 's/@jeremyjpj0916/@acme-platform-lead/g' .github/CODEOWNERS   # macOS; drop '' on Linux
   ```

4. **Create the state-writer GitHub App.** Apply and rotate commit
   `.state/<env>.json` to a protected `main` with a short-lived App token.
   Create an App with **Contents: read and write** as its only write
   permission and no webhook, install it on this repository only, note its
   numeric App ID and generate a private key.

5. **Apply the launch controls and create the `production` environment.** The
   bootstrap script writes the Actions allowlist and read-only token default,
   secret scanning and push protection, private vulnerability reporting,
   Dependabot, the `main` and `release-tags` rulesets, the
   `gitforgeops/policy-override` and `gitforgeops/state-override` labels, the
   `GITFORGEOPS_STATE_APP_ID` variable, the `settings-audit` environment, and
   each deployment environment you name. Without `--apply` it only prints the
   plan.

   ```bash
   export GH_TOKEN=$(gh auth token)          # an account with admin on the repo
   python3 .github/scripts/bootstrap_repo_settings.py --repo acme/gateway-config \
     --state-writer-app-id 123456 --environment production --reviewer SECOND-MAINTAINER
   python3 .github/scripts/bootstrap_repo_settings.py --repo acme/gateway-config \
     --state-writer-app-id 123456 --environment production --reviewer SECOND-MAINTAINER --apply
   ```

   - `--environment` is needed here because `.gitforgeops/config.yaml`, where
     the script otherwise finds the environments, does not exist yet. Without
     either, it creates no deployment environment and says
     `No environments were resolved`.
   - `--reviewer <login>` (or `--reviewer-team <org/team>`) is the environment's
     required reviewer; without one the environment step is `BLOCKED`. The
     reviewer needs read access to the repository. Environments use
     `prevent_self_review`, so **the person who merged cannot approve the
     apply**: name somebody else. See
     [Quickstart: decide who approves what](docs/quickstart.md#decide-who-approves-what).
   - `--state-writer-app-id` makes the App the `main` ruleset's only bypass.
     Without it, the bootstrap falls back to the Repository Admin role in
     `pull_request` mode, which the settings audit reports as a violation. The
     ruleset requires a pull request but no approving review, so a solo
     maintainer can merge their own PR.

   The environment gets the required reviewer, prevent self-review, and
   deployment limited to the exact default branch (a custom rule, not the
   "protected branches" option; see
   [launch controls §3](docs/github-launch-controls.md#3-protect-every-deployment-environment)).
   Confirm that it exists before you go on:

   ```bash
   gh api repos/acme/gateway-config/environments/production --jq .name    # production
   ```

   Delete every other environment, including a `default` one GitHub may create:
   the audit holds every environment to these rules. Keep the ones you named
   with `--environment`, `settings-audit` and the other
   [exceptions](docs/github-launch-controls.md#3-protect-every-deployment-environment).
   The script never reads or prints a secret value; it ends by listing
   the `gh secret set` commands left for you.

6. **Add the environment secrets** to `production`:

   ```bash
   gh secret set FERRUM_GATEWAY_URL --repo acme/gateway-config --env production
   gh secret set GITFORGEOPS_STATE_APP_PRIVATE_KEY --repo acme/gateway-config \
     --env production < app-private-key.pem        # and so on for each secret
   ```

   | Secret | Required | Notes |
   |---|---|---|
   | `FERRUM_GATEWAY_URL` | api mode | Must be `https://`. |
   | `FERRUM_ADMIN_JWT_SECRET` | api mode | HS256 key, at least 32 characters. |
   | `FERRUM_ADMIN_JWT_VIEWER_SECRET` | api-mode drift monitoring | The gateway's viewer-capped key (Ferrum Edge v0.9.9+). The bundled drift-check workflow binds only this key, so scheduled monitoring fails authentication without it. Set it in the environment the check binds: `<env>` while monitoring is approval-gated, or only `<env>-monitor` with `monitoring.unattended: true` (see [Scheduled monitoring](docs/reference.md#scheduled-monitoring)); other workflows do not bind it. When set locally, `diff` reads `GET /config/export` with it instead of `GET /backup` with the admin key. See [Reading with a viewer-capped credential](#reading-with-a-viewer-capped-credential). |
   | `GITFORGEOPS_STATE_APP_PRIVATE_KEY` | yes | The private key from step 4. |
   | `FERRUM_GH_PROVISIONER_TOKEN` | credential broker | App installation token, or fine-grained PAT with `Secrets: write` + `Environments: write`. |
   | `FERRUM_ADMIN_JWT_ISSUER` / `_ROLE` / `_AUDIENCE` / `_TTL_SECS` | optional | Defaults `ferrum-edge`, `admin`, none, `3600`. If set, must match the gateway or every call is `401`. |
   | `FERRUM_GATEWAY_CA_CERT`, `FERRUM_GATEWAY_CLIENT_CERT`, `FERRUM_GATEWAY_CLIENT_KEY` | optional | Base64 PEM; mTLS needs both cert and key. |
   | `FERRUM_VERIFY_BASE_URL` | traffic checks | Data-plane URL for `gitforgeops verify`. |

   You do not create `FERRUM_CREDS_BUNDLE*`: the broker writes them on the
   first apply that allocates a credential. Full list:
   [CLI and configuration reference](docs/reference.md#github-environment-secrets).

   If a traffic check sends a credential `slot:`, also add the Environment
   **variable** (not a secret) `FERRUM_VERIFY_PROBE_CONSUMERS`: the
   comma-separated `<namespace>/<consumer-id>` of the dedicated probe
   Consumers it may spend, for example
   `gh variable set FERRUM_VERIFY_PROBE_CONSUMERS --env staging --body ferrum/orders-probe`.
   See [Probe credentials](docs/promotion.md#probe-credentials).

7. **Add `SETTINGS_AUDIT_TOKEN`** (a token with **Administration: read** and
   **Environments: read**; add **Actions: read** if this repository is private
   or internal, and **Secrets: read** if it publishes its own image, see
   [Publishing your own image](#publishing-your-own-image))
   to the `settings-audit` environment, never as a repository secret. The
   environment has no reviewer, because it deploys nothing, and is limited to
   the exact default branch.

   ```bash
   gh secret set SETTINGS_AUDIT_TOKEN --repo acme/gateway-config --env settings-audit
   ```

8. **Declare the environment** in `.gitforgeops/config.yaml`, on a branch. The
   name must equal the GitHub Environment from step 5:

   ```yaml
   version: 1

   environments:
     production:
       overlay: production          # -> overlays/production/, which must exist
       apply_strategy: incremental
       ownership:
         mode: shared

   default_environment: production
   ```

   Do not copy `.gitforgeops/config.example.yaml` for a first apply. It shows
   a staged setup whose production is blocked until staging passes traffic
   checks, and prunes what the repository does not declare; see
   [Add staging in front of production](#add-staging-in-front-of-production)
   and [Repo configuration](#repo-configuration-gitforgeopsconfigyaml).

9. **Optionally add `.gitforgeops/policies.yaml`** from
   `policies.example.yaml`. See [Policy framework](#policy-framework-gitforgeopspoliciesyaml).

10. **Know the validator pin.** Every workflow installs exactly the Ferrum
    Edge release `release/baseline.json` pins (`validator.version`), and only
    when its SHA-256 matches both that record and
    `.github/ferrum-edge-checksums.txt`. A new upstream release changes
    nothing until you adopt it: `validator-pin-canary.yml` opens an issue when
    one is published or the pinned build stops installing. Adopt a newer
    pairing through a [template update](docs/template-updates.md). See
    [Validator pinning](#validator-pinning).

11. **Add resources and open a pull request** with the configuration from
    step 8, so the first merge applies both. Files go under
    `resources/<namespace>/{proxies,consumers,upstreams,plugins,mesh}/`, with
    environment differences in `overlays/<name>/`. See
    [Writing resources](docs/resources.md). If a consumer uses
    `alloc=generate`, the pull request's author needs an Ed25519 or RSA SSH key
    on their GitHub account: the new credential is encrypted to it, and the
    apply refuses to allocate without one. This first pull request gets static
    validation only. Live review reads the environments from `main`, which has
    none until it merges.

12. **Merge, have the reviewer approve, and watch the first apply.** The merge
    starts `GitForgeOps Apply`, which waits for the reviewer of `production`.
    With no ledger yet, shared mode treats every live resource as unmanaged: it
    adds and modifies what you declared and deletes **nothing**. See
    [First apply](docs/ownership.md#first-apply).

13. **Verify the trust split** before connecting a gateway that carries real
    traffic, using the checks in
    [GitHub launch controls §7](docs/github-launch-controls.md#7-verify-the-trust-split).

### Add staging in front of production

`.gitforgeops/config.example.yaml` shows this setup: `staging` in shared mode,
and a `production` that waits for it (`promotion.requires: staging`) and is
replaced in full from the repository (`exclusive`, `full_replace`). Every one
of these has to be in place before you merge it. If one of the first four is
missing, **production stays blocked**.

1. **A GitHub Environment for every environment the file declares**, created
   with the bootstrap script as in step 5 and holding the secrets of step 6,
   for its own gateway. Remove the entries you do not use, such as `sandbox`:
   an environment that cannot apply also stops every promotion.
2. **Traffic checks for staging** in `.gitforgeops/smoke.yaml`. Only
   `smoke.example.yaml` ships. With no `smoke.yaml`, or one with no checks for
   `staging`, a successful staging apply is recorded as `not_run` or `skipped`,
   and neither authorizes production.
3. **`FERRUM_VERIFY_BASE_URL`** as a `staging` environment secret: the
   data-plane URL the checks call.
4. **`FERRUM_VERIFY_PROBE_CONSUMERS`** as a `staging` environment variable, and
   the labelled probe Consumer it names, if a check sends a credential `slot:`.
   The example's first check does. See
   [Probe credentials](docs/promotion.md#probe-credentials).
5. **A decision about exclusive ownership.** The first apply in shared mode
   deletes nothing; `exclusive` **deletes** the undeclared resources in its
   `ownership.namespaces`, whoever created them. Two things hold it back.
   Resources an API spec import owns are never deleted by the bundled workflow,
   but declaring one of them in the repository blocks the apply. And an apply
   that would delete more than `ownership.large_prune_threshold_percent`
   (default 25) of what it may prune is refused. Declare what the gateway already
   holds first ([Adopting an existing gateway](#adopting-an-existing-gateway)),
   read the deletions in `gitforgeops --env production plan`, and keep
   `mode: shared` with `apply_strategy: incremental` for a namespace another
   tool provisions into. Promotion works with either mode.

Production keeps its own reviewer: approving staging does not approve it. See
[Staged promotion](#staged-promotion).

To publish your own image instead of using upstream's, see
[Publishing your own image](#publishing-your-own-image).

### Day-2 duties

- **Refresh the validator pin** when the canary opens its issue.
- **Resolve the base-image canary's issue,** "Refresh or review the pinned
  runtime base image packages". It asks for a newer base digest or package
  pin, or for a new assessment of the Git that the image copies from the Rust
  builder. The `Dockerfile` dates that assessment, for at most 92 days; once
  its review-by date passes, the canary fails on every weekday until it is
  renewed. In a template copy, a [template update](docs/template-updates.md)
  normally brings the new `Dockerfile`; if you edit yours instead, a later
  update that changes the file differently reports a conflict.
- **Merge Dependabot PRs** for Actions, crates and base images. One for the
  Rust builder image fails a unit test until the Git assessment is redone for
  the new image.
- **Watch the settings audit.** Dispatch it by hand if the repository goes
  quiet, or run `gitforgeops doctor` ([Setup doctor](#setup-doctor)).
- **Rotate credentials with `rotate.yml`,** never by editing or reordering a
  credential array; see [Credential broker](#credential-broker-gh-env-secret-placeholders).

## Repository layout

```
.gitforgeops/
  config.yaml          # environments, overlays, ownership modes (you create it)
  policies.yaml        # optional policy rules
  smoke.yaml           # optional traffic checks
  baseline.json        # upstream revision this copy is based on
resources/<namespace>/{proxies,consumers,upstreams,plugins,mesh}/*.yaml
overlays/<overlay>/<namespace>/...   # per-environment deep-merge fragments
assembled/             # file-mode output, written by CI
.state/<env>.json      # ownership ledger, written by CI; never hand-edit
```

Resource files, overlays, schema strictness, plugin associations and mesh
fragments are covered in [Writing resources](docs/resources.md).

## Contracts

[ferrum-contracts](https://github.com/ferrum-edge/ferrum-contracts) is Ferrum's central store for
shared vocabularies, JSON schemas and fixtures. GitForgeOps consumes its plugin catalog,
plugin-config sensitivity vocabulary, `provisioned-by` vocabulary and resource fixtures, and
publishes its `gitforgeops-resource` schema.
These files are pinned to `contracts-edge-1.7.0` in
[`contracts/ferrum-contracts/PIN`](contracts/ferrum-contracts/PIN) and vendored under
`contracts/ferrum-contracts/`.
See the [contracts guide](docs/contracts.md) for the pin and conformance checks.
Change shared contracts in ferrum-contracts first, then re-vendor them here; never edit shared copies locally.

Alloy's `edge export --format gitforgeops` resource trees are covered by the
non-required hosted `alloy-consumer.yml` workflow, which runs on consumer-surface
changes, weekly and on demand. It generates both original manifest fixtures
with an immutable producer checkout, loads and assembles the output under
default strictness, and runs GitForgeOps validation with the allowlisted Edge
binary. See the [Alloy consumer guide](docs/alloy-consumer.md)
for producer provenance, negative cases and qualification limits.

## Repo configuration: `.gitforgeops/config.yaml`

This file declares environments. It holds no URLs, secret names or
credentials. It accepts only `version: 1`, and unknown keys fail with the file
path and key.

The file is read before anything else runs, so it must be a plain file in the
checkout: symlinks (the file itself or a symlinked `.gitforgeops` directory),
non-regular files (directories, FIFOs, devices) and files over 1 MiB are
refused before parsing. The same rule applies to
`.gitforgeops/policies.yaml` and `.gitforgeops/smoke.yaml`.

```yaml
version: 1

environments:
  staging:
    overlay: staging             # -> overlays/staging/
    apply_strategy: incremental
    ownership:
      mode: shared

  file-output:
    overlay: production
    live_review: false           # no Admin API: skip live PR review

  production:
    overlay: production
    apply_strategy: full_replace
    ownership:
      mode: exclusive
      namespaces: [ferrum]
      large_prune_threshold_percent: 25
    promotion:
      requires: staging          # optional staged promotion

default_environment: staging
```

| Key | Default | Meaning |
|---|---|---|
| `overlay` | none | Directory under `overlays/`. Must exist, even if empty. |
| `apply_strategy` | `incremental` | `incremental` or `full_replace` (exclusive mode only). |
| `live_review` | `true` | Compare PRs with the live Admin API. Set `false` for file-mode environments and any without a reachable Admin API, or live review waits for approval and then fails to connect. |
| `namespace_filter` | none | Limit the environment to one namespace. |
| `ownership.mode` | `shared` | `shared` or `exclusive`. |
| `ownership.namespaces` | none | Required in exclusive mode. |
| `ownership.drift_report` | `true` | Show unmanaged resources in PR review. |
| `ownership.drift_alert_on` | modified and deleted on, unmanaged added off | What counts as drift. |
| `ownership.large_prune_threshold_percent` | `25` | Deletion guard in both modes: refuse an apply deleting more than this share of the managed set (shared) or prunable live set (exclusive). |
| `monitoring.unattended` | `false` | Run drift checks in `<env>-monitor`; see [below](#unattended-monitoring-and-when-it-is-approval-gated). |
| `promotion.requires` | none | See [Staged promotion](#staged-promotion). |

Environment names must equal the GitHub Environment names and are 1–64 ASCII
letters, digits, `-` or `_`, starting with a letter or digit
(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`); a name ending in `-monitor` is reserved. In file
mode, avoid having both `<env>` and `<env>-mesh`: `<env>`'s mesh document is
`assembled/<env>-mesh.yaml`, and an apply that would replace the other
environment's file is refused. Without the file, the CLI falls back to one implicit local environment driven by
`FERRUM_*` variables, and the workflows deploy nothing.

The apply, live review, drift, rotate and materialize workflows bind the
matching GitHub Environment, so its reviewers, branch policy and secrets apply.
`validate-pr.yml` binds none: PR-built code never receives gateway
credentials.

## Ownership modes

| | `shared` (default) | `exclusive` |
|---|---|---|
| Declared resources | added and modified | added and modified |
| Removed from the repository after being applied | deleted | deleted |
| Never applied by the repository (unmanaged) | **left alone**, shown in review | **deleted** in the listed namespaces |
| `full_replace` | rejected | allowed |
| Safety rail | deletes only what the ledger records, plus the `large_prune_threshold_percent` guard over that managed set | `large_prune_threshold_percent` guard over the prunable live set (override either with `--allow-large-prune`) |

Choose `shared` when people still change the gateway by hand or another tool
(such as Ferrum Nexus) provisions into the same namespace; choose `exclusive`
when Git is the only source of truth. Exclusive mode prunes another tool's rows
too: `plan` marks a `DELETE` whose live row carries another tool's
`provisioned-by` label with `[provisioned-by: <tool>]` and warns, but does not
stop. A row whose label was removed or withheld shows as a bare `DELETE`, so
check deletes against the other tool's own inventory too. See
[Sharing a namespace with other tools](docs/ownership.md#sharing-a-namespace-with-other-tools). Resources created by the
gateway's OpenAPI importer (`api_spec_id`) are never modified or adopted in
either mode, and deleted only with `--confirm-api-spec-deletion` in exclusive
mode.

Details, including first apply, adoption of already-matching rows and
spec-owned resources: [Ownership and the state ledger](docs/ownership.md).

### State file trust model

`.state/<env>.json` records what the repository has applied, and shared mode
deletes only what it lists. A forged entry would make the next apply delete a
live resource, so only CI writes the ledger:

- `apply-on-merge.yml` and `rotate.yml` commit it with the state-writer App.
- `state-guard.yml` fails any PR that touches `.state/`, unless an actor with
  current `write`, `maintain` or `admin` permission authorizes the current head
  by adding the `gitforgeops/state-override` label and submitting a review
  whose body is exactly `gitforgeops-state-override` (the policy-override rule:
  the last labeler must be the reviewer). Make it a required status check, and
  require the workflow by path
  ([launch controls §2a](docs/github-launch-controls.md#2a-require-the-trusted-workflows-by-path)).
- The binary rejects a `.state` that is not a real directory or holds
  symlinks, whatever the label says.
- Keep `.state/*.json` tracked in Git. If it is ignored, the ledger never
  reaches `main` and shared mode stops deleting anything.

The guard has no concurrency group and re-runs the whole override decision
(head, base, labels, labeler, permission and reviews) before reporting
success; `check_supply_chain.py` enforces both (see
[GitHub launch controls](docs/github-launch-controls.md#protecting-the-ledger-path)).

Full rules: [State file trust model](docs/ownership.md#state-file-trust-model).

## Policy framework: `.gitforgeops/policies.yaml`

Optional, opt-in rules checked on every PR. `severity: error` blocks `apply`;
`warning` (the default when a rule sets no `severity`) and `info` only report.
An absent file disables every rule; a present one must be a plain file:
symlinks, non-regular files and files over 1 MiB are refused before parsing.

```yaml
version: 1
policies:
  backend_scheme:
    enabled: true
    severity: error
    allowed_protocols: [https, tcps, dtls]
overrides:
  require_label: gitforgeops/policy-override
  required_permission: write
```

Rules: `proxy_timeout_bands`, `backend_scheme`, `require_auth_plugin`,
`forbid_tls_verify_disabled`, `allowed_proxy_plugins`,
`allowed_backend_domains`, `waf_enforcement`, `require_ai_guardrails`,
`rate_limit_completeness`, `plugin_name_is_known`, `priority_override_range`.
Each is described in [Policy rules](docs/policies.md), and every key is shown in
[`.gitforgeops/policies.example.yaml`](.gitforgeops/policies.example.yaml).

### Overriding a blocking finding

To let a PR through an error-severity policy violation or
[security finding](docs/policies.md#security-audit):

1. An account with the required permission (default `write`) adds the
   `gitforgeops/policy-override` label (or your configured label).
2. The same account submits a PR review on the current head, as **Comment** or
   **Approve**, whose entire body is
   `gitforgeops-override gitforgeops/policy-override` (with your label). An
   ordinary approval is not an override.
3. On the next run GitForgeOps checks the label, who added it, their current
   permission, and that their latest review authorizes the current head. A new
   push, or a dismissed or superseded review, needs a new override review.
   Missing evidence or an API failure keeps the blockers.

The reviewed files must match what runs. Overridden findings stay visible,
marked `OVERRIDDEN by @user`, and the ledger records the PR, review and head.
Validation, credential and ownership gates are never overridable. More detail:
[Override details](docs/policies.md#override-details).

### Overrides are evaluated only on a GitHub pull request

Overrides work only when GitForgeOps can associate a pull request with the
commit. The bundled workflows set `GITFORGEOPS_PR_NUMBER`. Without it, `plan`
and `apply` look for the one merged PR into the applied branch
(`GITHUB_REF_NAME`, otherwise the default branch) that GitHub links to
`GITHUB_SHA`. They use the same rule as the bundled workflow and prefer the PR
whose merge commit is `GITHUB_SHA`. Local runs, and any run where that does not
find exactly one PR, keep every blocking finding and print the note below,
followed by the reason:

> No PR is associated with this commit; overrides were not evaluated. Policy overrides are evaluated only on a GitHub pull request; see README.md#overrides-are-evaluated-only-on-a-github-pull-request.

This is deliberate. There is no environment variable, flag or offline escape
hatch, because one would bypass the label, permission and review checks that
protect production. To try the flow, open a PR on a disposable fork or template
copy, add the label, and submit the override review from an account with the
required permission.

## Credential broker: `${gh-env-secret:...}` placeholders

Consumer credentials (and secret plugin-config, plugin trigger
header/query/cookie operand and service-discovery values, and inline TLS
private keys) never live in the repository:

```yaml
kind: Consumer
spec:
  id: app-mobile
  credentials:
    keyauth:
      - key: "${gh-env-secret:alloc=generate}"
```

- `alloc=generate` creates a value on the first apply, stores it in the
  environment's `FERRUM_CREDS_BUNDLE*` secrets, and posts it age-encrypted to
  the PR author's GitHub SSH key. `alloc=require` (the default) expects a value
  you seeded.
- A literal secret in resource YAML is a blocking security finding.
- Each credential is an array, and **an entry's position is its identity**.
  Deleting or reordering entries can hand one entry's stored secret to
  another, so shrinking a brokered array is refused until you rotate and
  retire the affected slots.
- Rotate with **Actions → GitForgeOps Rotate Credential** (`rotate.yml`).
- File-mode gateways get a committed placeholder file on every merge and a
  fully resolved, encrypted file on demand from `materialize-file.yml`.

Reference, including slot names, the remap rules, storage limits, rotation and
file mode: [Credential broker](docs/credential-broker.md). Public identity
fields: [Credential identities](docs/credential-identities.md).

## Mesh configuration

`kind: MeshConfig` fragments under `resources/<namespace>/mesh/` merge into one
standalone `{version, mesh}` document. `validate`, `plan` and `apply` check it
with `ferrum-edge validate -m mesh`; `export` and a file-mode apply publish it
to `FERRUM_MESH_FILE_OUTPUT_PATH` (`export` does not run the validator, so run
`validate` first). There is no mesh admin API, so mesh config
never appears in `diff`. Removing the last fragment rewrites the file as
`mesh: {}` rather than deleting it. See
[Mesh configuration](docs/resources.md#mesh-configuration).

## Apply and recovery

Apply works namespace by namespace, in dependency order, and records ownership
in the ledger. Retries, write ordering, the batch path and timeouts are in
[Apply behavior](docs/apply.md).

Applies to one environment never overlap: they share the
`ferrum-apply-<env>` concurrency group (with `rotate.yml`). Once a run holds
the lock, it moves onto the **current** head of `main` and applies that, so it
builds from and reconciles against the latest ledger. It refuses to run if its
triggering commit is no longer on `main` (`Stale deployment`) or if a later
merge changed a deployment input (`Superseded deployment`). Rotation follows
the same rules. See
[Ordering between runs](docs/apply.md#ordering-between-runs).

API writes are conditional: incremental overwrites require a strong `ETag` and
send `If-Match`, consumer writes require credential-complete verification, and
full replacement requires the original coherent conditional namespace snapshot.
Rotation checks live ownership and field safety before broker publication and
uses row `If-Match`. GET-only doctor probes report capability availability,
while qualification must establish enforcement on the exact released gateway
bytes. See [conditional apply behavior](docs/apply.md#changes-made-during-an-apply)
and the [first-release record](release/README.md).

### What if apply fails after merge?

Re-run the failed **GitForgeOps Apply** run from the Actions tab. That is safe:

1. Incremental apply re-reads the live gateway, so finished work is skipped.
2. `full_replace` converges regardless of earlier partial state.
3. The ledger only records what succeeded; it never makes a re-run skip work.
4. The re-run refuses if a later merge changed a deployment input. Use that
   merge's run instead; see
   [Recovering a superseded apply](#recovering-a-superseded-apply).

Do **not** simply re-run after these three errors:

- **`RestoreNeedsManualRecovery`** — `/restore` answered 500 with
  `rollback: incomplete` or `unknown_outcome`. The namespace may be partly
  restored. Inspect with `gitforgeops diff`, restore a known backup if needed,
  then reconcile.
- **`CommittedNotLive`** — the gateway stored the write but has not loaded it
  (`applied: false`). Check gateway health instead of re-sending.
- **`RestoreDataIntegrity`** — `/restore` answered 500 with
  `failure_class: data_integrity`. Nothing was deleted, but a stored row in
  the namespace cannot be decoded; repair it on the gateway first, or the
  re-run fails the same way. The error names the row's type and id when
  Ferrum Edge reports them in a form safe to show. With Ferrum Edge releases
  after 1.7.0, `full_replace` usually stops earlier for such a row, at the
  backup it reads first. That error is `ConditionalWriteUnavailable` and names
  the row in the same way.

A resource that is permanently invalid needs a follow-up PR.

### Deployment inputs: one list for scheduling and for supersession

A deployment input is a path that can change what an apply does. The list
lives in [`.github/scripts/deployment_scope.py`](.github/scripts/deployment_scope.py):

| Path | Why |
| --- | --- |
| `resources/**`, `overlays/**` | the desired gateway configuration |
| `.gitforgeops/**` | environments, ownership and policy |
| `src/**`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain`, `rust-toolchain.toml`, `.cargo/**` | the `gitforgeops` binary the job builds |
| `.github/actions/**` | local composite actions a step runs |
| `.github/scripts/**` | helper programs the job runs |
| `.github/ferrum-edge-checksums.txt` | which validator build is trusted |
| `release/baseline.json` | which validator release is installed |
| `.github/workflows/apply-on-merge.yml` | the deployment procedure itself |

The same list is the workflow's `on.push.paths` filter, and
`check_supply_chain.py` fails the build if the two differ. So a change that
supersedes a queued apply always schedules its own, and a change that
schedules nothing (docs, tests, other workflows) never cancels one.
`.state/**` and `assembled/**` are written by the apply itself and are in
neither list.

### Recovering a superseded apply

The refused run names the paths and the head that carries them:

```
::error::Superseded deployment: main at 9ab1... changed deployment-affecting
inputs since triggering commit 4f2c...:
  - resources/ferrum/proxies/orders.yaml
Every one of those paths schedules its own GitForgeOps Apply run, which
reconciles this revision together with everything it carries forward. Wait
for — or re-run — the apply for 9ab1.... See README.md#recovering-a-superseded-apply.
```

Nothing was changed on the gateway. To recover, find the newer run rather than
re-running this one:

1. Open **Actions → GitForgeOps Apply** and find the run for the head named in
   the error.
2. If it is waiting for the environment reviewer, approve it. It applies that
   revision, which also contains your merge.
3. If it failed, re-run it.
4. If there is no such run, push any deployment-input change (for example the
   resource you meant to add) to schedule a fresh apply.

Credentials are delivered by the run that allocates them. If your merge added
a consumer credential and a later merge superseded it, the later PR's author
receives it; rotate the slot with `rotate.yml` to deliver it to the right
person.

#### A superseded rotation

`rotate.yml` runs the same guard with the same classifier. A rotation waits on
the same lock as apply, so a merge can land while it is queued or waiting for
the environment reviewer. When that merge changed a deployment input, the
rotation refuses with the same `Superseded deployment` error, before it builds
anything, loads a credential bundle or writes a secret. The error mentions the
apply run because that is what the newer merge schedules, so whenever the head
moved, the guard first prints a rotation-specific notice that links here.
Rotations are never rescheduled automatically, so to recover:

1. Let the apply for the newer head finish (approve or re-run it as above).
2. Dispatch **Actions → GitForgeOps Rotate Credential** again from `main`. The
   new run is bound to the current head and its own environment approval.

Apply's own ledger commits (`.state/**`, `assembled/**`) and documentation-only
merges do not supersede a queued rotation.

## Staged promotion

Environments deploy independently and in parallel unless one declares a
predecessor:

```yaml
environments:
  staging: {}
  production:
    promotion:
      requires: staging
```

`production` then waits until `staging` has applied **and** passed its traffic
checks for the same source revision. Traffic checks are declared in
`.gitforgeops/smoke.yaml` and run by `gitforgeops verify` against the gateway's
data plane (`FERRUM_VERIFY_BASE_URL`). A check may send only a credential of a
dedicated probe Consumer that a repository administrator lists in the
`FERRUM_VERIFY_PROBE_CONSUMERS` variable of the environment's GitHub
Environment (comma-separated `<namespace>/<consumer-id>`) **and** that the
resources label `gitforgeops/verify-probe: "true"`, and only on a `GET` or
`HEAD` request. The variable is the authorization, because no change to
`resources/` or `.gitforgeops/` can change it (the protected supply-chain
checker pins the workflow lines that bind it); with it unset, every check that
sends a slot is refused. Any other slot
refuses the run before a request is sent, and `validate`, `plan` and `review`
report it before the merge (`smoke.yaml` requires `version: 2`). Checks are bounded (at most 10 attempts, 60 seconds per attempt, 50
checks and a 15-minute worst case per environment), and a file over a bound is
refused at load. An environment with no checks records `skipped`, which
authorizes no promotion. Promotion is one stage deep, and staging's approval
grants nothing in production. See
[Staged promotion and traffic checks](docs/promotion.md).

## Drift detection

`drift-check.yml` runs `gitforgeops diff --exit-on-drift` for each environment
daily. By default `shared` mode alerts on managed resources that were modified
or deleted, not on unmanaged additions (see `ownership.drift_alert_on`).
`exclusive` mode also treats unmanaged resources as drift. API-spec ownership
conflicts are always drift. Each environment is reported as `In sync`,
`In sync, secrets unverified`, `Drift detected`, `Check failed`,
`Skipped (file mode)` or `Not completed`. Only `In sync` means the gateway was
read and matched; `Drift detected`, `Check failed` and `Not completed` fail the
workflow. `In sync, secrets unverified` is a non-blocking warning. See
[Monitoring outcomes](docs/github-launch-controls.md#32-monitoring-outcomes).

```bash
gitforgeops --env production diff --exit-on-drift   # exit 0 in sync, 2 drift, 6 secrets unverified, 1 error
```

### Reading with a viewer-capped credential

Ferrum Edge v0.9.9 can verify admin tokens with a second key,
`FERRUM_ADMIN_JWT_VIEWER_SECRET`, and authorizes every token signed with it as
`viewer` whatever the token claims. When the same setting is present for
GitForgeOps, `diff` reads live state from `GET /config/export` with that key
and never uses the admin key. Without it, `diff` reads `GET /backup` with the
admin credential as before. `plan`, `review` and `apply` always use
`GET /backup`: they preview or perform writes and need raw values and API-spec
ownership tags, which the export does not carry.

The export returns secrets as keyed fingerprints the viewer key cannot
reproduce, hides `basicauth` behind one per-consumer fingerprint, and strips
API-spec ownership. So while any declared secret is unverified, `diff` does not
report `in sync`. With `--exit-on-drift` and no fingerprint baseline, a fresh
read with no drift exits `6` ("in sync, secrets unverified");
`--accept-unverified-secrets` turns that into `0`. A supplied baseline that only
lacks a namespace or resource it has not recorded yet also exits `6`. Without
drift, a supplied baseline that cannot verify secrets (missing file, changed
fingerprint key, incomplete recorded namespace) exits `1` (`0` with that flag),
and a whole value fingerprinted around a secret or a refused baseline write
exits `1` either way; a cached read always exits `1`. Baselines and the other
limits are in
[Viewer-credential drift reads](docs/reference.md#viewer-credential-drift-reads).
Fingerprints stay comparable across gateway restarts and replicas only when
every replica sets the same `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`
(Ferrum Edge v0.9.21 and later; without it each process keys them randomly, and a
changed key leaves secrets unverified, never drifted).
The bundled `drift-check.yml` binds only the viewer secret. See
[Scheduled monitoring](docs/reference.md#scheduled-monitoring).

### Unattended monitoring, and when it is approval-gated

A drift check bound to a deployment environment inherits its required
reviewer, and GitHub withholds the environment's secrets until someone
approves. The nightly run therefore waits and reports `Not completed`, never
`In sync`. To run it unattended, opt in:

```yaml
environments:
  production:
    monitoring:
      unattended: true     # binds `production-monitor` instead
```

The bootstrap creates `production-monitor` with no reviewer, deployment from
the default branch only, and gateway read material only (no state-writer key,
provisioner token or credential bundles). The settings audit,
`check_supply_chain.py` and the config loader each enforce that. Once an
opted-in environment and its `-monitor` environment both exist on GitHub, the
audit also requires a successful drift run in the last 48 hours. If you opt out
again, delete the `production-monitor` environment, or the audit fails because
it has no reviewer.

**Credential scope:** the bundled drift check binds only the viewer-capped
key, and `<env>-monitor` must not hold `FERRUM_ADMIN_JWT_SECRET`; see
[Scheduled monitoring](docs/reference.md#scheduled-monitoring) and
[GitHub launch controls §3.1](docs/github-launch-controls.md#31-unattended-drift-monitoring).

## Setup doctor

`gitforgeops doctor` answers "is this repository ready to deploy, and what is
still wrong?" It changes nothing and prints no secret values.

```bash
gitforgeops doctor                                # local + GitHub checks
gitforgeops doctor --scope all --env production   # also the gateway
gitforgeops doctor --format json
```

| Scope | Needs | Checks |
| --- | --- | --- |
| `local` (default) | nothing | config and overlays (including `FERRUM_OVERLAY`), template vs deployment repository, resource tree and whether it loads and assembles for each environment (offline, as every command does first), policy file, validator binary (present and executable), that the digest allowlist (`.github/ferrum-edge-checksums.txt`) is populated, and whether the binary's SHA-256 is in it (`WARN` when it is not: CI validates only with an allowlisted Linux x86_64 build, so a macOS or ARM64 build always warns), per-mode requirements (file mode: the output location is writable), environment variables |
| `github` (default) | `GH_TOKEN` with Administration: read and Environments: read, plus Actions: read on a private or internal repository; `python3` and the `gh` CLI on `PATH` | runs `audit_settings.py` (the same audit the bootstrap and `settings-audit.yml` use): rulesets, App bypass, environments, labels, required checks. Template mode follows `GITFORGEOPS_TEMPLATE_REPO=true`, as the scheduled audit does; otherwise export `GITFORGEOPS_STATE_APP_ID`. Export `GITFORGEOPS_RELEASE_ENABLED=true` on a repository that publishes its own image to audit the `release` environment too (the token then also needs Secrets: read) |
| `gateway` (opt-in) | the environment's credentials | `GET /health` (connectivity, TLS, readiness, writes enabled) and `GET /cluster` (proves the JWT secret and claims are accepted). On Ferrum Edge v0.9.16 and later, `GET /cluster` refuses a namespace-scoped token. The token is then proven on `GET /namespaces`, and the cluster view is skipped; see [Namespace-scoped admin tokens](docs/reference.md#namespace-scoped-admin-tokens). Skipped in file mode and on a template |

Each check is `PASS`, `FAIL`, `WARN`, `UNKNOWN` (could not be performed, for
example without a token; never counted as a pass) or `SKIP` (does not apply,
such as the Admin API for a file-mode environment). Secrets are reported by
presence only; the gateway scope is where they are actually tested.

```
FAIL    Configured overlays exist: missing overlay directories: staging -> overlays/staging
        -> Create the directory (an empty one is valid) or remove `overlay:` from that environment.
UNKNOWN Repository settings match the launch baseline: no GH_TOKEN with Administration: read

4 passed, 2 failed, 0 warned, 1 unknown, 3 skipped.
```

Exit code `0` means nothing is blocking, `3` means something is, and `1` means
the diagnosis itself failed.

## Adopting an existing gateway

`gitforgeops import` turns a running gateway (or a backup file, with
`--from-file`) into a resource tree. Secrets never reach the tree: each becomes
`${gh-env-secret:alloc=require}`, and the real values go to a separate private
bundle.

1. **Import into an empty scratch directory**, one namespace per run.
   `resources/` already holds `_example.yaml` files, so it is never a valid
   destination.

   ```bash
   export FERRUM_GATEWAY_URL=https://gateway.internal:9443
   export FERRUM_ADMIN_JWT_SECRET=...            # >= 32 chars, matches the gateway
   export FERRUM_NAMESPACE=ferrum

   gitforgeops import --from-api --env production \
     --output-dir /secure/scratch/ferrum \
     --credential-bundle-output /secure/scratch/credential-import.json
   ```

   Name the environment you will apply with. If it sets `namespace_filter`,
   that takes precedence over `FERRUM_NAMESPACE` and must name the namespace
   you mean to import.

   `--credential-bundle-output` is required whenever a secret is captured. It is
   written mode 0600 and must be outside the tree and any Git worktree.

2. **Read the report.** It lists skipped sections (API specs, trust bundles,
   spec-owned resources), the number of redacted values (each is a slot to
   seed), and any plugin values accepted as plaintext. Import stops instead of
   guessing when it finds an unclassified plugin value or a field this build
   does not model. After confirming a value is not a credential, re-run with
   `--allow-plaintext-plugin-config <plugin_name>` or
   `--accept-unknown-field <NAME>` (the latter also needs
   `FERRUM_ALLOW_UNKNOWN_FIELDS=true`). Never accept a real credential as
   plaintext.

3. **Move the tree into place** on a branch. `.gitforgeops-import.json` holds
   no resource bodies or secrets and is worth committing.

   ```bash
   git checkout -b feature/adopt-ferrum-namespace
   cp -R /secure/scratch/ferrum/ferrum/. resources/ferrum/
   cp /secure/scratch/ferrum/.gitforgeops-import.json resources/ferrum/
   ```

4. **Seed the credential bundle.** Each top-level key of the bundle file
   becomes an environment secret of the same name:

   ```bash
   for shard in $(jq -r 'keys[]' /secure/scratch/credential-import.json); do
     jq -c --arg s "$shard" '.[$s]' /secure/scratch/credential-import.json \
       | gh secret set "$shard" --env production
   done
   ```

   `gh secret set` replaces the whole secret. Run the loop as is only when the
   environment has no `FERRUM_CREDS_BUNDLE*` secrets yet. If it already has
   some (it manages other namespaces), the import's bundle holds only this
   namespace's slots and would overwrite them. Instead, add the imported slots
   to your private copy of the environment's bundle file. Keep every existing
   slot in its current shard, put each slot in exactly one shard, and keep each
   shard under GitHub's 48 KB secret limit
   ([Storage](docs/credential-broker.md#storage)). Use only the shard names the
   workflows load: `FERRUM_CREDS_BUNDLE` and `FERRUM_CREDS_BUNDLE_1` through
   `FERRUM_CREDS_BUNDLE_15`. A local `plan` also reads a higher number such as
   `FERRUM_CREDS_BUNDLE_16`, so a slot put there passes step 5 and is missing
   in CI. If the merged slots do not fit in those 16 shards, stop before
   seeding anything. The merge needs a current
   copy of every shard you replace: GitHub never returns secret values, and
   `apply` and `rotate` rewrite shards. If you cannot be sure your copy is
   current, do not upload over it. Run step 5 with that merged file, check that
   every slot `plan` lists is `[resolved]`, and update only the changed shards
   once it passes.

5. **Check locally, then open the PR.** First configure the environment the
   way CI will apply the adoption: `shared` ownership with `incremental` apply
   (`full_replace` works only with `exclusive`). The `exclusive`/`full_replace`
   `production` example above plans differently, so preview with the settings
   the first apply will use:

   ```yaml
   production:
     overlay: production
     apply_strategy: incremental
     # namespace_filter: ferrum   # optional: this namespace only
     ownership:
       mode: shared
   ```

   Preview the same namespaces CI will apply. Step 1 exported
   `FERRUM_NAMESPACE` to scope the import. Left set, it narrows `plan` and
   `diff` to that namespace, while CI applies every namespace the environment
   declares or has managed before. So `unset FERRUM_NAMESPACE` first. If the
   environment should only ever touch this namespace, set `namespace_filter`
   in its config instead: that applies to the preview and to CI alike.

   Every placeholder must resolve. Run `plan` and `diff` in one shell with the
   bundle exported, so `diff` compares the resolved credentials instead of
   masking them. Blank `FERRUM_ADMIN_JWT_VIEWER_SECRET` for the `diff`: with it
   set, `diff` reads the viewer export, which cannot compare credentials,
   instead of `GET /backup` with the admin key:

   ```bash
   unset FERRUM_NAMESPACE
   export FERRUM_CREDS_JSON_FILE=/secure/scratch/credential-import.json  # or the merged file from step 4
   gitforgeops plan --env production
   FERRUM_ADMIN_JWT_VIEWER_SECRET= gitforgeops diff --env production
   ```

   `import` writes rows as the gateway holds them, and assembly then stamps
   `provisioned-by: ferrum-edge-git-forge-ops` on every row that has no
   `provisioned-by` label ([Resource labels](docs/resources.md#resource-labels)).
   So `plan` lists `MODIFY <Kind> <id>` for every row without a
   `provisioned-by` label (created by hand, or by a tool that does not set
   it), and `diff` shows the label as the only change:

   ```
   MODIFY Proxy legacy-api (legacy)
     labels: null -> {"provisioned-by":"ferrum-edge-git-forge-ops"}
   ```

   `diff` prints the whole `labels` map as one field. A row that already has
   other labels shows them on both sides, with `provisioned-by` added only on
   the right.

   A row that already carries a `provisioned-by` label (any value), otherwise
   matches, and is not yet in the environment's ledger is listed as
   `ADOPT <Kind> <id>` instead. A matching row the ledger already records
   needs no change and is not listed.

   Judge the result only against a fresh live read. `plan` must list its
   changes under `=== Changes ===`, not `SKIPPED (no live config available)`,
   with no `=== Live Data Provenance ===` warning and no
   `=== Apply Blockers ===` section. `diff` must not warn that it is
   approximate because cached data was served. If either reports missing or cached live data, retry once
   the gateway serves a database read. The plan is as expected when its changes
   are only `ADOPT` entries and `MODIFY` entries whose only `diff` change is
   that added `provisioned-by` entry, with every existing label kept. Any other
   `ADD` or `DELETE`, a `MODIFY` that touches another field, or a label that is
   removed or changes value means the tree and the gateway differ; resolve it
   before merging.

   After the first apply succeeds, securely delete `/secure/scratch` and
   `unset FERRUM_CREDS_JSON_FILE`.

The first apply, in that `shared` mode, writes the label onto each row without
`provisioned-by`, which counts as an update
(`Applied: 0 created, N updated, …`), and claims each `ADOPT` row, printing
`Adopted M already-matching resource(s) into the ledger`. Both end up in the
ledger. Apply omits the `Adopted` line when M is 0. Then confirm that every
imported row is in the ledger: a row skipped as changed or spec-owned is not,
and shared mode will not delete it later. Check that `resources` in
`.state/production.json`, which CI commits to `main`, has a key ending in
`<namespace>:<Kind>:<id>` (for example `…:legacy:Proxy:legacy-api`) for each
imported row. When none of the imported rows was in the ledger before and the
apply changed nothing else, `updated + adopted` also equals the import total.
A second apply should change nothing. Switch to `exclusive` only after a clean
apply. More options: [Import details](docs/reference.md#import-details).

## CLI

```
gitforgeops validate | diff | plan | apply | export | import | review
            verify | doctor | envs | version | rotate
```

Every command, flag, exit code and environment variable is in the
[CLI and configuration reference](docs/reference.md). For local runs, copy
`.env.example` to `.env`, fill it in, and load it into your shell. `gitforgeops`
reads its settings from the environment and never loads the file itself:

```bash
set -a; . ./.env; set +a
```

`FERRUM_ENV` selects an environment and `FERRUM_CREDS_JSON_FILE` points at a
local credential bundle.

### Install the CLI with Homebrew

The [Ferrum Edge Homebrew tap](https://github.com/ferrum-edge/homebrew-tap) builds `gitforgeops` from the tagged
source on macOS (Apple Silicon only) and Linux (x86_64 and ARM64):

```bash
brew install ferrum-edge/tap/ferrum-gitforgeops
```

Use the fully qualified name the first time; it trusts just that formula. On an
Intel Mac, use the [container image](#docker) instead. The tap pins an exact release
(`brew info ferrum-edge/tap/ferrum-gitforgeops` shows it) and verifies the source
against a SHA-256 digest; that is not Apple Developer ID signing or notarization.
Installing through Homebrew does not change the
terms: PolyForm Noncommercial 1.0.0, with commercial use under a separate commercial
license (see [License](#license)).

## Trust and security posture

- **PR-built code never receives secrets.** `validate-pr.yml` has a read-only
  token and no GitHub Environment. The privileged live review runs the
  protected-branch binary on a sanitized artifact of plain YAML from
  `resources/` and `overlays/` only, per namespace with a namespace-scoped
  token. Build scripts, workflows, symlinks and unexpected files cannot cross
  that boundary. Forks get static review only.
- **Apply runs only after merge,** bound to the GitHub Environment, and only
  for a commit that resolves to exactly one merged PR, so it cannot borrow
  another PR's override or credential recipient.
- **Credential values never enter the repository.** The ledger holds
  ownership markers, delivery metadata, and — for API-mode Consumer
  `basicauth[].password` entries — non-secret domain-separated `HMAC-SHA256`
  binding tags (`basicauth_bindings`) keyed by the gateway's live
  `password_hash`; it never stores plaintext credentials, raw gateway hashes,
  or unkeyed credential hashes.
- **The ledger is CI-owned.** See [State file trust model](#state-file-trust-model).
- **Overrides leave a trail**: label, permission, revision-bound review and
  ledger evidence.
- **Prefer GitHub App installation tokens** for the provisioner token; they
  expire after an hour.
- **The gateway URL must be `https://`**; the only plaintext exception is
  `http://` to a literal loopback IP such as `127.0.0.1` (`localhost` does not
  qualify). See [Transport security](docs/reference.md#transport-security).
- **Dependencies are pinned.** Actions by commit SHA, Rust and tools by exact
  version, the validator by SHA-256 allowlist, Docker bases by digest.
  Releases carry provenance and SBOM attestations. `check_supply_chain.py`
  rejects regressions. See [Dependency security](docs/dependency-security.md).
- **GitHub settings are part of the boundary.** CODEOWNERS alone is advisory;
  the ruleset, environment protections, Actions policy, App bypass and weekly
  settings audit in [GitHub launch controls](docs/github-launch-controls.md)
  are launch requirements.
- **Diagnostics cannot inject workflow commands, and validation is
  hermetic.** See [Validation and diagnostics](docs/reference.md#validation-and-diagnostics).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Docker

The image bundles `gitforgeops` (built from source) and `ferrum-edge` (copied
from the official `ferrumedge/ferrum-edge` image). It runs as the unprivileged
user `gitforgeops` (UID/GID `65532`) with `HOME=/tmp`, so it also works under
`--read-only --tmpfs /tmp` or an arbitrary `--user`. Mount your checkout at
`/repo` and run as its owner, so files written into it stay yours and Git can
inspect it (overrides need the full checkout, including `.git`):

```bash
docker build -t gitforgeops .
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd)":/repo gitforgeops --env staging validate
```

The image carries neither `python3` nor `gh`, so `doctor`'s `github` scope
reports `UNKNOWN` inside it; use `--scope local` or `--scope gateway` there.

The Ferrum Edge, Rust and Debian stages are pinned by digest; update them
through reviewed Dependabot PRs. The runtime never runs `apt-get`;
`base-image-pin-canary.yml` reports when the Debian base has fixes to pick up,
or when the dated assessment of the image's Git is due
([Day-2 duties](#day-2-duties)).

### Published images

`release.yml` publishes only on `v*` tags, for `linux/amd64` and
`linux/arm64`:

- `docker.io/ferrumedge/ferrum-edge-git-forge-ops`
- `ghcr.io/ferrum-edge/ferrum-edge-git-forge-ops`

| Trigger | Tags |
|---|---|
| tag `v1.7.0` | `:1.7.0`, `:1.7`, `:v1.7.0`, `:latest` |

`:latest` comes from `docker/metadata-action`'s default for a release tag.
There is no `:main` image: publication runs only on `v*` tags after verifying
required PR checks and a fresh sealed real-gateway lifecycle result for that
exact revision, and automatically publishes the GitHub Release.

Images carry BuildKit provenance and SBOM attestations, and both GHCR and
Docker Hub images carry GitHub-signed SLSA build provenance attestations. A
release requires an automated real-gateway lifecycle acceptance result for the
same revision (see [Development](#development)).

### Publishing your own image

`release.yml` publishes only on the upstream repository or where the
repository variable `GITFORGEOPS_RELEASE_ENABLED` is `true`. A template copy
does not need it: `apply-on-merge.yml` builds the binary from your checkout. To
publish anyway:

1. Create a Docker Hub repository you can push to.
2. Set repository variables `GITFORGEOPS_RELEASE_ENABLED=true` and
   `DOCKERHUB_IMAGE=<namespace>/<repo>`. The GHCR path comes from the
   repository name.
3. Create a GitHub Environment `release` whose deployment branches and tags
   are limited to exactly your default branch and tag `v*`
   (`bootstrap_repo_settings.py --apply` does this once step 2 is set), and
   store `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` as secrets *of that
   environment*:

   ```bash
   gh secret set DOCKERHUB_USERNAME --repo acme/gateway-config --env release
   gh secret set DOCKERHUB_TOKEN --repo acme/gateway-config --env release
   ```

   Never make them repository or organization secrets. GitHub releases those
   to the workflow file any pushed branch carries, so a collaborator who can
   push a branch could read the push token and publish an image without the
   release gate or the tag ruleset. `release.yml`'s `docker` job binds
   `environment: release`, and GitHub withholds the environment's secrets from
   a job on any other ref. The settings audit (run with
   `--release-publishing`, which `settings-audit.yml` passes when the variable
   is set) fails on a `DOCKERHUB_*` repository or organization secret and on a
   wider deployment policy, and on any other secret in `release`; its token
   then also needs **Secrets: read**. `release`
   (in any letter case) is reserved: it cannot be a deployment environment in
   `.gitforgeops/config.yaml`.
4. Keep default workflow permissions read-only; `release.yml` grants
   `packages: write` to its own job.

**Existing publishers.** If `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` are
repository secrets today, create the `release` environment with the policy
above first (otherwise the first run that binds it creates it unrestricted),
set both secrets in it, delete the repository secrets
(`gh secret delete DOCKERHUB_TOKEN --repo acme/gateway-config`, same for the
username), and rotate the Docker Hub token: any branch workflow could read
the old one.

## Development

```bash
cargo build
cargo test --test unit_tests      # aggregated unit and integration suite
cargo test --lib                  # inline tests under src/
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

`rust-ci.yml` runs these on every PR (skipping the Rust steps when no
Rust-relevant path changed) and on pushes to `main` that touch build inputs.
`security.yml` audits dependencies on every PR, on relevant pushes and weekly;
see [Dependency security policy](docs/dependency-security.md).

**Lifecycle acceptance.** [`tests/lifecycle/`](tests/lifecycle/) runs the real
binary against a real, disposable, loopback Ferrum Edge gateway and real HTTP
traffic. It needs the pinned `ferrum-edge` binary on `PATH`. **Do not point it
at a real gateway**; scenarios delete and mutate resources.

```bash
bash tests/lifecycle/run.sh                              # all scenarios
LIFECYCLE_ONLY=create-and-route bash tests/lifecycle/run.sh
```

Each run seals a result naming the revision, the gateway build and each
scenario. `release.yml` refuses to publish unless a fresh result exists for the
revision being released, against the pinned gateway build, with all 9 automated
real-gateway scenarios `passed` and no scenario `failed` or `not_run`. Optional
scenarios that need a disposable GitHub repository can be attested through
[`github_acceptance.md`](tests/lifecycle/github_acceptance.md).
See the [lifecycle runbook](tests/lifecycle/README.md).

### Validator pinning

The validator binary is pinned by content. `.github/ferrum-edge-checksums.txt`
is the allowlist, one line per approved build:

```
<64 lowercase hex sha256>  ferrum-edge-linux-x86_64  # <publish timestamp> release <tag>
```

`install-ferrum-edge.sh` installs exactly the release
[`release/baseline.json`](release/baseline.json) pins (`validator.version`,
resolved by tag, never "latest"), checks the publisher's `.sha256`, and makes
the binary executable only if its digest equals the baseline's
`validator.sha256` and is on the allowlist. Nothing else can select a different
binary; a newer upstream release is only reported. Keep old lines when adding
new ones so in-flight PRs that still carry the previous baseline stay green.

```bash
bash .github/scripts/refresh-ferrum-edge-pin.sh                    # line for the pinned release
bash .github/scripts/refresh-ferrum-edge-pin.sh --release vX.Y.Z   # line for a release you are moving to
bash .github/scripts/refresh-ferrum-edge-pin.sh --release vX.Y.Z --append
bash .github/scripts/refresh-ferrum-edge-pin.sh --newest           # highest published release tag
bash .github/scripts/refresh-ferrum-edge-pin.sh --newer            # that tag, only if newer than the pin
```

Moving the pin is one reviewed change: append the new line, then set
`validator` and `tested_gateway` in `release/baseline.json`, the Dockerfile
gateway stage and the contracts pin to the new release
(`check_release_baseline.py` refuses a partial move).

**Edge 1.7.0 upgrade notes (from Edge 1.6.0).** GitForgeOps v1.7.0 pins Ferrum
Edge v1.7.0. A template copy from v1.6.0 or older moves to it in two pull
requests: see
[When the dependency audit refuses the update](docs/template-updates.md#when-the-dependency-audit-refuses-the-update).
Edge 1.7.0 adds no setting and no database migration. A repository that validates
with 1.6.0 also validates with 1.7.0. Only AI plugins change:

- **Security fix.** In 1.6.0 and older, one AI request can use up the memory of the
  gateway when its route has `ai_semantic_cache`, or `ai_semantic_firewall` with
  request inspection. Upgrade soon if you use one of them. The
  [advisory](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)
  has the details and a workaround.
- **Your rules can match more.** `ai_response_guard`, `ai_semantic_firewall`,
  `ai_prompt_shield` and `ai_request_guard` now read the sources that an answer
  cites, and the input and results of tools that Google runs. A match there is
  refused, redacted or reported like one in other text. `gitforgeops validate` and
  `ferrum-edge validate` cannot see this, because it depends on the traffic. Try
  your rules in a test environment first.
- **`ai_semantic_firewall` sends this text to its embedding provider,** also with
  `mode: dry_run`. Check that the provider may receive it.
- **`ai_tool_governor` with `mode: enforce`** now also governs custom tool calls of
  the OpenAI Responses API. With `default_action: deny` (the default), a call
  without a key is refused. Add a key for each custom tool under its name; the key
  `custom` is not enough.
- **Length limits count more.** `max_completion_length` of `ai_response_guard`
  counts the cited parts of a Bedrock answer, and `max_prompt_characters` of
  `ai_request_guard` counts more of an earlier answer that a client sends back.
- **Own list in `extraction.response_json_paths`:** add
  `$.candidates[*].groundingMetadata` to let `ai_semantic_firewall` read the sources
  of Gemini answers. Merge that only after the gateway runs 1.7.0, because 1.6.0
  refuses the path.
- **Upgrade in one window.** The build identity is now `1.7.0+configsync.r12`,
  and CP and DP must match it exactly: upgrade every CP and then every DP. Upgrade
  native mesh nodes in that window too, because 1.7.0 refuses a mesh peer of
  another minor version. Run the same 1.7.0 build on every CP and DP gateway in a
  test or acceptance setup.
- **Going back to 1.6.0** needs no database change. Remove
  `$.candidates[*].groundingMetadata` from your own lists first.
- Rebuild custom plugins and test them with 1.7.0.

See the
[v1.7.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-170)
for the full list and the steps.

**Coming from Edge 1.5.0 or older,** also check what Edge 1.6.0 changed. It refuses
settings that 1.5.0 accepted and ignored or could not enforce, and so does 1.7.0. A
repository that validates with 1.5.0 can therefore fail with 1.7.0:

- **Check before you upgrade the gateway.** Run `gitforgeops validate` with the
  1.7.0 binary, for every environment. Also run `ferrum-edge validate --backup`
  with it on a `GET /backup` export of every namespace: that covers the rows that
  your repository does not declare. Correct what they refuse while the old gateway
  still runs.
- **Mesh documents and `mesh_authz`:** identity patterns with `?`, `[` or `]`,
  and method, path and port patterns that Edge cannot match, are refused. A node
  cannot start on such a document. Other values match more than before: a wildcard
  in `methods`, a leading zero in a port, one value of a `scope` or `permission`
  claim. Some ALLOW policies grant more requests, so review them.
- **`ai_tool_governor` with `inspect.a2a_methods: true`:** two exact keys for one
  A2A method are refused, `SetTaskPushNotificationConfig` now included, and a glob
  key matches a method by each of its names.
- **`udp_logging` with `dtls: true`** and no `dtls_ca_cert_path` trusts only the
  gateway's CA bundle when it has one. Records are lost if that bundle does not
  verify the collector.
- **FIPS enforce mode:** eight more plugins refuse `allow_plaintext: true`. Search
  the resource files for it, because `gitforgeops validate` finds it only when
  the run has the gateway's FIPS settings.
- **`ai_semantic_firewall`:** `streaming.max_window_bytes` defaults to `65536`,
  not `4096`, except for `window: bytes`. Declare `4096` to keep the old value.
- **Requests that no check finds:** AI plugins refuse more parameters, and a
  gRPC-Web request with an `x-forwarded-*` trailer is refused. The upgrade guide
  lists them.
- **Update the copy soon after the gateway.** GitForgeOps v1.5.0 and older do not
  retry a restore that Edge 1.6.0 and later refuse for a busy namespace. With
  `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS` above 120 they stop with an ambiguous
  outcome, although nothing was written. See [Retries](docs/apply.md#retries).
- **Going back to 1.5.0** needs no database change either.

Edge 1.6.0 and later store `https` for a proxy with `listen_path` and `listen_port`
but no `backend_scheme`; 1.5.0 refuses it. Merge such a proxy only after the gateway
runs 1.7.0. With a field that only stream proxies use, such as `frontend_tls: true`,
the scheme is still required
([Proxy backend scheme](docs/resources.md#proxy-backend-scheme)). Edge 1.6.0 and
later also keep a `proxy_group` config that no proxy lists yet; older releases delete
it with the next proxy write
([Sharing a namespace](docs/ownership.md#sharing-a-namespace-with-other-tools)).
See the
[v1.6.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-160)
for the full list.

**Coming from Edge 1.4.0 or older,** the first 1.7.0 gateway also applies the
database migration of 1.5.0:

- **Back up the database first,** with the tools of your database, and test
  that you can restore it. The first 1.7.0 gateway in `database` or `cp` mode adds
  one index to `config_changes` when it starts (SQL migration `V002`, MongoDB
  index plan version 2). The frozen `V001` core schema stays. File-mode gateways
  and data planes have no database.
- **There is no way back without that backup.** Edge 1.4.0 refuses to start on
  the migrated database. Restoring the backup loses every change made after it,
  so run no `apply` or `rotate` between the backup and the end of the upgrade.
- **On PostgreSQL with many namespaces or a slow disk,** apply the migration
  before you start the new gateways: run the 1.7.0 binary once with
  `FERRUM_MODE=migrate` and `FERRUM_MIGRATE_ACTION=up`. At gateway startup,
  `FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS` (default 30) also limits the index
  build, and startup fails when the build takes longer.

See the
[v1.5.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-150)
for the full steps.

**Coming from Edge 1.3.0 or older,** also check what Edge 1.2.1, 1.3.0 and 1.4.0
changed. A database of any 1.x release from 1.0.1 on is upgraded in place by the
same migration. These changes can affect a repository or its gateway:

- `POST /restore` refuses a `proxy`-scoped plugin on a proxy that does not
  support it, for example `tcp_connection_throttle` on a UDP proxy.
  `gitforgeops validate` already refuses such a resource, because GitForgeOps
  writes the attachment into the document it checks. Rows that an API spec owns
  are not in that document; `validate --backup` checks them. See
  [Retries](docs/apply.md#retries).
- A namespace that already stores such an attachment for
  `tcp_connection_throttle` or `udp_rate_limiting` can answer `POST /batch`
  with `409` until the attachment is repaired.
- A control plane sends an admin write to its data planes about a second after
  the commit, no longer at the next poll. Each request of an incremental apply
  can therefore go live on its own. GitForgeOps sends a new proxy together with
  its new scoped plugins, and [Guarded routes](docs/apply.md#guarded-routes)
  covers the rest.
- On a MySQL server without strict mode, a value that is too long for its column
  is refused. Before, the server cut it.
- Traffic can behave differently: a backend response cut short by
  `RST_STREAM(NO_ERROR)`, or an HTTP/3 one that does not match its
  `Content-Length`, now fails; `openapi_validator` checks uploaded files by
  their metadata; `ai_semantic_cache` entries in Redis are not used again.
- `jwks_auth` keeps the verified claims of repeated tokens in memory, for at
  most 15 minutes after the last signature check. They can hold personal data.
  `cache_verified_tokens: false` turns this off.
- Custom plugins must be rebuilt, and one that writes out every field of
  `BackendTlsConfig` needs a change.

Edge 1.3.0 adds two plugin settings, `cache_verified_tokens` of `jwks_auth` and
`redis_local_copy_max_bytes` of `ai_semantic_cache`. Plugin `config` is passed
through as written, so GitForgeOps needs no change for them. Edge 1.2.x refuses
both, so merge them only after the gateway runs 1.7.0. See the
[v1.4.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-140), [v1.3.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-130)
and [v1.2.1](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-121)
upgrade guides for the full list.

**Coming from Edge 1.1.x or older,** also check what Edge 1.2.0 changed:

- A proxy `backend_path` or an upstream target `path` with `?`, `#` or any
  whitespace is refused. A row the gateway already stores keeps serving, but
  the next write to it is refused, also when that write changes another field.
  Percent-encode the character or remove it in the same change.
- Configured regular expressions have size limits, `~` listen paths and
  patterns inside configured JSON Schemas included. Ordinary patterns are far
  below them.
- `jwks_auth` refuses a token that identifies itself as an OpenID Connect ID
  token. Set `providers[].allow_id_tokens: true` where ID tokens are accepted
  on purpose.
- A route with `serverless_function` or `ai_request_guard` answers a WebSocket
  upgrade with `403`. An enforcing `ai_response_guard` and a fail-closed
  `ai_transcript_audit` refuse native gRPC and WebSocket requests they cannot
  inspect; a `grpc` block enrolls the gRPC methods they should inspect.
- Consistent hashing honours target weights, so an upstream that sets weights
  can send some keys to another target after the upgrade.
- `ferrum-edge validate -m mesh` also runs the preparation a node runs before
  it installs the document, so a mesh document that a node could not start on
  now fails `validate`, `plan` and `apply`.

Edge 1.2.0 adds four passive-health fields, which GitForgeOps models:
`min_health_percent`, `consecutive_gateway_errors`,
`consecutive_local_origin_failures` and `split_external_local_origin_errors`.
Edge 1.1.x refuses these fields and `allow_id_tokens`, so merge them only after
the gateway runs 1.2.0 or later.
It also adds PagerDuty and Opsgenie channels to `proxy_alerts`; `import`
brokers their `routing_key`, `api_key` and `api_url`. See the
[v1.2.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-120)
for the full list, and, from 1.1.0 or 1.0.1, the
[v1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-111)
and
[v1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/upgrade_guide.md#upgrading-to-110)
sections before rollout.

**Edge 1.x upgrade notes (from 0.9.x gateways).** Since v1.0.1, GitForgeOps no
longer models the removed passive-health `gateway_error_codes` field, and
verifies every nested Proxy/Upstream key it emits against the pinned Edge
release's `openapi.yaml`. `split_external_local_origin_errors`, which 0.9.x
stored without applying it, is back since 1.2.0 and takes effect there.
An existing 0.9.x gateway goes straight to 1.7.0 through Edge's 1.0.0
procedure, reading every `1.0.1` in it as `1.7.0`. When upgrading:

- Run lifecycle jobs against a fresh 1.7.0 database, on every backend. The
  bundled suite creates a throwaway SQLite file per run, but a gateway kept for
  acceptance (and any `LIFECYCLE_DB_URL`) must be rebuilt. On PostgreSQL, MySQL
  and SQLite, 1.x refuses a database created by a 0.9.x release on
  migration-history grounds. MongoDB is not refused that way, but it still
  needs the rebuild, because stored documents carrying removed or unknown keys
  fail 1.x's strict decoding.
- Before taking the migration backup on v0.9.21, clear both passive fields
  from live data (set `split_external_local_origin_errors` again after the
  upgrade if you want its effect). For an independently managed upstream, an Admin API
  `PUT` of the upstream without them is enough. For an upstream an API spec
  owns, remove both keys from the spec's `x-ferrum-upstream` extension and
  re-submit the spec with `PUT /api-specs/{id}`. A row `PUT` leaves the stored
  spec document unchanged, and Edge 1.x runs strict extension admission
  during `POST /restore`, rejecting any stored spec whose `x-ferrum-upstream`
  still carries a removed key before deleting any configuration. Check each
  `GET /backup` export offline before cutover with
  `FERRUM_NAMESPACE=<ns> ferrum-edge validate -m database --backup <file>`
  (or `-m cp` for a control plane), using the destination deployment's
  environment settings and target `FERRUM_NAMESPACE` (see Edge's
  [backup and restore guide](https://github.com/ferrum-edge/ferrum-edge/blob/4b510626b22ca87b3625f7d3db5a550a617899a8/docs/admin_backup_restore.md#checking-a-backup-offline--ferrum-edge-validate---backup)).
- Edge 1.7.0 speaks ConfigSync revision 12 (`1.7.0+configsync.r12`) and refuses
  any peer with another build identity, so CP and DP gateways in any test or
  acceptance setup must run the same 1.7.0 build.

`validator-pin-canary.yml` runs every weekday. When the pinned build no longer
installs, the pinned binary rejects
`tests/fixtures/validator-resource-labels.yaml`, or Ferrum Edge has published a
newer release than the pin, it opens or updates one issue titled *Refresh the
pinned ferrum-edge validator digest*. Only the first two fail the run.
`validate-pr.yml` runs the same label check on every PR as part of
`gitforgeops-required-static-validation`.

The weekly `edge-main-drift.yml` workflow is an early warning, not a pin: it copies the
gateway binary out of Edge's signed `main` image (Cosign-verified against
Edge's Main Latest Image workflow), runs the label probe, compares Edge
`main`'s `openapi.yaml` with the mirrored resource fields, every nested key
GitForgeOps emits and GitForgeOps' copies of the backup, restore and export
envelopes (`tests/unit/edge_main_openapi_tests.rs`), runs
`gitforgeops validate` for every environment and the lifecycle suite (a fresh
throwaway database each run, including `edge-contract-copies`, which runs each
copied Edge rule against the gateway) with it, and opens or closes one
issue labelled `edge-main-drift` (also opened when the check cannot run). It never reads or changes the allowlist.
Dispatch it with `gh workflow run edge-main-drift.yml`; a pull request that changes it,
its `openapi.yaml` comparison test or the lifecycle suite runs it too, fails on drift and
files no issue. The nightly lifecycle workflow runs the same `openapi.yaml` comparison
against the pinned release.

## Upgrading

A template copy has your files, not upstream history, and `apply-on-merge.yml`
builds from your checkout, so upstream fixes reach you only when you adopt
them:

```bash
python3 .github/scripts/template_update.py identify
python3 .github/scripts/template_update.py detect-baseline --write   # once, on a fresh copy
python3 .github/scripts/template_update.py status
python3 .github/scripts/template_update.py plan --to v0.2.0
python3 .github/scripts/template_update.py apply --to v0.2.0
```

The tool compares your recorded baseline (`.gitforgeops/baseline.json`),
upstream and your tree. Files only upstream changed are updated; files only you
changed are kept; files both changed are conflicts you resolve (for example
`--keep README.md`). Your resources, overlays, environment and policy
configuration, `.state/`, `assembled/` and CODEOWNERS are never touched. An
engine update is a deployment input, so merging it schedules an apply. See
[Adopting upstream updates](docs/template-updates.md).

## License

Copyright (c) 2026 Ferrum Edge LLC

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).

**TL;DR**: Permitted noncommercial use is defined by [LICENSE](LICENSE) (PolyForm Noncommercial 1.0.0). For-profit infrastructure use and evaluation with anticipated commercial application require a [commercial license](LICENSE-COMMERCIAL.md). See [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) for the controlling terms and use-case table.
