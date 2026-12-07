# Release baseline: GitForgeOps v1.1.0

[`baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/baseline.json)
pins the GitForgeOps version and paired Ferrum Edge validator and gateway
digests. Pushing tag `vX.Y.Z` after merging the release PR to `main` runs the
complete automated release pipeline in
[`release.yml`](../.github/workflows/release.yml):

1. Verifies the merged pull request passed every required check on `main`.
2. Verifies `release/baseline.json`, `Cargo.toml`, `Dockerfile`, the validator
   allowlist, and `contracts/ferrum-contracts/PIN` agree with the pushed tag.
3. Verifies a fresh, sealed automated real-gateway lifecycle acceptance run
   (`lifecycle.yml`) passed all 9 real-gateway scenarios for the exact tagged
   commit SHA and exact pinned Ferrum Edge binary SHA-256.
4. Builds and pushes the multi-arch (`linux/amd64`, `linux/arm64`) container
   image to GHCR and Docker Hub and publishes signed SLSA build provenance
   attestations for both registry names.
5. Automatically publishes the
   [GitHub Release](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases)
   with the committed [release notes](notes-v1.1.0.md), exact source SHA,
   multi-arch OCI image digest, lifecycle acceptance run URL, and
   `gh attestation verify` commands.

No manual acceptance ceremony, manual `gh release create`, or post-release
record-only commit is required.

The current 1.x pairing is GitForgeOps v1.1.0 with Ferrum Edge v1.1.0
(succeeding GitForgeOps v1.0.1, which paired with Ferrum Edge v1.0.1):

| Artifact | Digest |
| --- | --- |
| v1.1.0 Linux x86_64 binary: the approved validator and the lifecycle suite's gateway | `2a152bd2e1efc40a50246a32239237a5659a69d963c1a58aec39b0466d02de27` (SHA-256) |
| v1.1.0 Linux aarch64 standalone gateway asset | `0c3f5716c4c965452338c606f0bca69f4ade2e2294f772e49f354b2b7101cea4` (SHA-256) |
| v1.1.0 macOS x86_64 standalone gateway asset | `1fc7b926e6d5b6a8abd156297855bffbe600f62fe91b7a0e2d1bcbc7662d1265` (SHA-256) |
| v1.1.0 macOS aarch64 standalone gateway asset | `4654033ab8bfef125cfee3819285e8876435323466b27a9855b1e613c0c3e530` (SHA-256) |
| v1.1.0 Windows x86_64 standalone gateway asset | `d510959bc07c9c9500f6cdd9b1d5016340e603e1fb51f2c3637fcaeb8c6af2c3` (SHA-256) |
| Docker Hub v1.1.0 linux/amd64 image manifest | `sha256:3692cea86f320e019c48ac31c0c81e727999c4be456e7e7ffabadbc230f655c0` |
| Docker Hub v1.1.0 linux/arm64 image manifest | `sha256:3c06ba1d651c0912e3bda7bebd6e3a1efa749d3f0e8daaa56c6b870aba72d8f6` |
| Docker Hub & GHCR v1.1.0 multi-platform index, used by the Dockerfile's gateway stage | `sha256:e1ca062a74e6f5839d5970ee25f6ad1107f93377f4ecc8e49bbc13c6beaf2e09` |

Standalone binaries and OCI manifests are separate artifacts; the container
copies its gateway from the pinned platform image, not the standalone asset. See the
[upstream release](https://github.com/ferrum-edge/ferrum-edge/releases/tag/v1.1.0)
and the [Docker Hub version tag](https://hub.docker.com/r/ferrumedge/ferrum-edge/tags?name=v1.1.0).
Because the Dockerfile pins the index digest, the GitForgeOps image bundles
this verified gateway candidate. Edge v1.1.0 was published on
2026-12-07 at tag commit
`2835498fa6b0f270ea3e1110553fed55e2fc3c0c` via a passing
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/47757307009). The
digests above match the published release assets, their `.sha256` files and the
Docker Hub and GHCR registry APIs. These upstream release facts do not replace
GitForgeOps hosted validation or exact-revision lifecycle acceptance against
these bytes; both remain required.

The standard image's signed SLSA provenance binds the index above to that
source commit, release workflow and `refs/tags/v1.1.0`.
Review the [v1.1.0 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/2835498fa6b0f270ea3e1110553fed55e2fc3c0c/docs/upgrade_guide.md#upgrading-to-110)
before rollout. Upgrading from 1.0.1 replaces the binary or image in place on
the same database (1.1.0 adds no migrations and keeps the frozen `V001`
baseline), but the ConfigSync build identity moves to `1.1.0+configsync.r10`
and CP and DP must match it exactly, so upgrade every CP and then every DP in
one window. Edge 1.1.0 also refuses repeated query credentials, answers an
oversized `ai_rate_limiter` request with `400`, joins `backend_path` with
exactly one `/`, and sends the target's authority as `Host` on HTTP/3 bridges.
Upgrading from 0.9.x follows the
[v1.0.0 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/2835498fa6b0f270ea3e1110553fed55e2fc3c0c/docs/upgrade_guide.md#upgrading-to-100)
with the 1.1.0 artifacts: it rebuilds the gateway database onto the frozen
`V001` baseline and removes `health_checks.passive.gateway_error_codes` and
`split_external_local_origin_errors` (GitForgeOps no longer models either).
Review the
[v0.9.21 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/f9915358c8032214f4034a17c28cdf72d14006c3/docs/upgrade_guide.md#upgrading-to-0921)
too when upgrading from v0.9.20 or earlier. The unpublished v0.9.6, v0.9.16,
v0.9.18 and source-only v1.0.0 tags are not distribution candidates. The scoped
vendored Contracts pin moves to signed `contracts-edge-1.1.0`; that adoption
does not claim conformance or acceptance against the new gateway.

## Support and compatibility

| Combination or profile | Initial support boundary |
| --- | --- |
| GitForgeOps v1.1.0 source/template with Ferrum Edge v1.1.0 | Published 1.x pairing, gated on required PR checks and automated exact-revision real-gateway lifecycle acceptance. The validator is the checked-in v1.1.0 x86_64 asset. |
| GitForgeOps container | Linux AMD64 and ARM64 image at the immutable GitForgeOps digest published on the GitHub Release. The bundled gateway comes from the v1.1.0 OCI index above. The x86_64 standalone validator pin describes GitHub's Linux x86_64 runners, not an ARM64 binary checksum. |
| Earlier or later Ferrum Edge versions | Not a supported pair. v0.9.4 and earlier cannot accept the resource labels GitForgeOps emits. A newer validator added to the checksum allowlist is not automatically a new supported pairing. Upstream v0.9.6, v0.9.16, v0.9.18 and v1.0.0 have no published binary/container distribution. Ferrum Edge v1.0.1, the previous pairing's gateway, is not a supported pair for GitForgeOps v1.1.0. The checked-in checksum allowlist carries the active v1.1.0 validator entry (retaining v1.0.1 and v0.9.21 for in-flight PRs). |
| API mode, one namespace, shared ownership, incremental apply | The first customer deployment profile. It includes PR validation/review, human-approved apply, credential delivery, traffic verification, and ownership ledger publication. See the [quickstart](../docs/quickstart.md). |
| File mode and mesh | Supported as assembly, validation, placeholder-preserving publication, and separate encrypted materialization. File output and mesh documents are **not** delivered to nodes by the bundled workflows; mesh has no admin API. Live fleet rollout and file-mode drift monitoring need an external delivery/observation system. Set `live_review: false` for file-only environments. |
| Multiple environments | Independent matrix jobs can run in parallel, each with its own GitHub Environment approval, concurrency group, and ledger. For ordering, set `promotion.requires: staging` and declare traffic checks in `.gitforgeops/smoke.yaml`; promotion waits for successful staging apply and verify for the same eligible revision. Parallel jobs alone provide no promotion gate. |
| Drift monitoring | By default, the scheduled API diff uses the approval-gated deployment environment. Until approved, it reports `Not completed`, never `In sync`. `monitoring.unattended: true` binds a separate `<env>-monitor` environment limited to the exact default branch and GitHub-side read inputs. The workflow binds the distinct viewer-capped `FERRUM_ADMIN_JWT_VIEWER_SECRET` for `GET /config/export`; provision it per [Scheduled monitoring](../docs/reference.md#scheduled-monitoring). Unverified secrets never certify an in-sync result. See [launch controls §3.1](../docs/github-launch-controls.md#31-unattended-drift-monitoring). |

The lifecycle suite's 9 automated real-gateway scenarios run automatically on
`main` and certify routing, idempotent reapply, ordered modify/delete,
conditional overwrite, conditional full replace, partial-failure recovery,
drift monitoring, file/mesh assembly boundaries, and Edge contract copies
against the pinned gateway build. The
[release workflow](../.github/workflows/release.yml) requires a fresh, sealed
result for the **exact source SHA** and pinned gateway digest with all 9
automated scenarios `passed` and no scenario `failed` or `not_run`, and links
that run on the published GitHub Release. Optional 5-scenario GitHub
control-plane attestation remains available via
[`tests/lifecycle/github_acceptance.md`](../tests/lifecycle/github_acceptance.md).

## Adopt the immutable source/template revision

Pick a published release from
[GitHub Releases](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases).
Copy its tag into `GFO_TAG` and its published source commit SHA into `GFO_SHA`,
and check that the tag resolves to that commit. GitHub's **Use this template**
button always copies the current default branch, so start a clean repository
from the verified source archive instead. Choose repository visibility and
GitHub plan with the
[quickstart prerequisites](../docs/quickstart.md#0-before-you-start) first:
environments on a private repository need Pro, Team or Enterprise, and required
reviewers on one need Enterprise.

```bash
GFO_TAG='PASTE_TAG_FROM_GITHUB_RELEASE'   # for example v1.1.0
GFO_SHA='PASTE_40_HEX_SOURCE_SHA_FROM_GITHUB_RELEASE'
git clone --no-checkout https://github.com/ferrum-edge/ferrum-edge-git-forge-ops.git gitforgeops-upstream
test "$(git -C gitforgeops-upstream rev-parse "${GFO_TAG}^{commit}")" = "$GFO_SHA"
mkdir gateway-config
git -C gitforgeops-upstream archive "$GFO_SHA" | tar -x -C gateway-config
cd gateway-config
git init -b main
git add -A
git commit -m "Adopt GitForgeOps ${GFO_TAG} baseline"
gh repo create OWNER/REPO --private --source . --push  # or --public; see the quickstart prerequisites
python3 .github/scripts/template_update.py detect-baseline --write
git add .gitforgeops/baseline.json
git commit -m 'Record upstream template baseline'
git push
```

Then follow the rest of the quickstart.

Your copy builds the GitForgeOps engine from its own checkout. The validator
installer fetches exactly the Ferrum Edge release this source revision's
`release/baseline.json` pins, checks the publisher's checksum, and refuses the
binary unless its digest equals the baseline's and is on this source revision's
allowlist. So neither step silently accepts new executable bytes, and a newer
upstream release does not change what your copy runs. To pair with a newer
gateway, move to a later tested baseline; do not append a new validator digest
to this pairing.

## Verify the distributed image and provenance

After publication, take `GFO_TAG`, `GFO_SHA` and `IMAGE_DIGEST` from the
published [GitHub Release](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases),
and authenticate `gh` and the OCI registry. The release workflow attests the
same image digest under both registry names. For GHCR, verify the GitHub-signed
SLSA provenance, restricted to this repository, signer workflow, source commit
and release tag:

```bash
IMAGE_DIGEST='PASTE_SHA256_IMAGE_DIGEST_FROM_GITHUB_RELEASE'
gh attestation verify \
  "oci://ghcr.io/ferrum-edge/ferrum-edge-git-forge-ops@${IMAGE_DIGEST}" \
  --repo ferrum-edge/ferrum-edge-git-forge-ops \
  --signer-workflow ferrum-edge/ferrum-edge-git-forge-ops/.github/workflows/release.yml \
  --source-digest "$GFO_SHA" --source-ref "refs/tags/${GFO_TAG}"
```

For Docker Hub, run the same flags against
`oci://docker.io/ferrumedge/ferrum-edge-git-forge-ops@${IMAGE_DIGEST}`.

As a cross-check, the publishing run's `supply-chain-inputs-<source SHA>`
artifact records `published_image_digest` equal to `IMAGE_DIGEST` and
`source_sha` equal to `GFO_SHA`, and the GitHub Release preserves the digest,
source SHA, lifecycle run URL and release notes permanently after Actions
artifacts expire.

## Publishing and later changes

The protected `release.yml` is the only packaging path. To publish a release:

1. Merge the release PR updating `Cargo.toml`, `Cargo.lock`,
   `release/baseline.json`, `release/notes-vX.Y.Z.md`, `CHANGELOG.md`, and
   docs to `main`.
2. Wait for the post-merge `GitForgeOps Lifecycle Acceptance` (`lifecycle.yml`)
   workflow on `main` to pass and seal the 9 automated real-gateway scenarios
   for that commit SHA (or tag immediately — `release.yml` waits up to 20
   minutes for it to finish).
3. Create and push the annotated tag `vX.Y.Z` on the merged `main` commit.

`release.yml` then verifies the merged PR's required checks, checks
`release/baseline.json` matches the tag and `Cargo.toml`, verifies the sealed
exact-revision lifecycle result against the pinned gateway binary, builds and
pushes multi-arch images to GHCR and Docker Hub, attests SLSA provenance under
both registry names, uploads the `supply-chain-inputs` artifact, and
automatically publishes the GitHub Release. Its `docker` job binds the
`release` GitHub Environment, which holds `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` as environment secrets and admits only the default branch
and `v*` tags, so a workflow on any other branch cannot read the push token.
Last, the `crates-io` job publishes the `gitforgeops` crate to crates.io with
`CARGO_REGISTRY_TOKEN`, a secret of the same environment (upstream only). A
crates.io version is permanent, so it runs only after the GitHub Release
succeeded and after the secretless `crates-verify` job built the crate from its
package; it uploads with `cargo publish --no-verify`, so no dependency build
script runs while the token is in the environment. If it fails, fix the cause
and re-run only the failed `crates-io` job (a full re-run stops at the docker
job, which refuses an existing release): it skips a version crates.io already
holds with this checkout's checksum, and fails rather than skips one with
other contents or a yanked one. The token needs the `publish-new` and
`publish-update` scopes for the first release, which creates the crate, and
`publish-update` alone after it; `v1.0.1` and earlier predate this job, so
`v1.1.0` is the first crates.io version. These must never be repository or organization secrets; see
[GitHub launch controls](../docs/github-launch-controls.md) for the setting
and the migration of an existing install. No post-release record-only commit
is required.

After the first supported baseline, announce each fix in a versioned release
note with the affected versions, replacement source SHA, image digest, gateway
pairing and any operator action. From 1.0.0 onward, versions follow semantic
versioning: patch releases carry compatible fixes, minor releases add
compatible features or a new tested gateway pairing, and a breaking CLI,
configuration, state or workflow change is first announced as a deprecation in
a release note and then lands only in a new major version, with explicit
migration steps and a new tested pairing. The one exception is a security fix
that cannot be made compatibly: it may ship in the next minor release with an
advisory naming the first fixed version and an upgrade note. State ledger
changes are forward-only migrations; a release that migrates the ledger says so
in its notes, and its engine is the oldest one that can read the migrated
ledger. Only the newest published 1.x release is supported
([security policy](../SECURITY.md#supported-versions)).

Existing template copies get none of these changes automatically; use
[the downstream update procedure](../docs/template-updates.md) to review and
adopt the exact released revision. No compatibility layer is promised for
formats from before the first release.

## Conditional API adoption qualification (#462)

The candidate pairing pins published Edge v1.1.0 to owner commit
`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`, with content-pinned (SHA-256)
release artifacts, the verified x86_64 asset and default multi-platform image
index listed above. The existing conditional API implementation is unchanged.
Vendored Contracts are pinned to signed, published
`contracts-edge-1.1.0` (tag object `37ca1518e7c19a93bae4d25915c9cfcbf2f4c4a8`,
commit `d773575ae688a5c66f5a0b36949c52700d8a871c`);
all scoped canonical copies and PIN hashes match that tag. The re-pin changes
only Edge provenance metadata in the vendored vocabularies, keeps the
`vocabularies/plugin-config-sensitivity.json` parity test, and does not change
the conditional API implementation. See the
[contracts guide](../docs/contracts.md) for the adoption scope and authority
limits.

Hosted qualification exercises complete consumer verification, hidden
credential conflicts, rotation conflicts before and after broker delivery, and
the required `conditional-full-replace` lifecycle scenario against these exact
released bytes; none of the 9 automated scenarios may be skipped. The release
gate refuses to publish without passing automated lifecycle evidence for the
exact revision and pinned gateway build, and links that run on the published
GitHub Release.

Qualification covers original-token restore, spec-owned graph and verbatim
documents, trust preservation, ABA, empty namespaces and confirmed spec deletion;
exact-token/body precommit retry; and no replay after ambiguous commit, audit or
fence refusal, unsupported topology or `applied:false`. The automated suite
seals the exact client SHA and released server bytes. Optional GitHub
control-plane acceptance (`tests/lifecycle/github_acceptance.md`) remains
available for manual attestation via `lifecycle.yml` `workflow_dispatch` when
exercising a disposable customer template repository with a second reviewer,
the state-writer GitHub App, and viewer-capped drift monitoring (#440).
