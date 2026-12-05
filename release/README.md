# First supported baseline: GitForgeOps v1.0.0

Two kinds of record live here. [`baseline.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/blob/main/release/baseline.json)
describes the release being prepared; its `status` is `pending` until that
release is published. Each published release then keeps a finalized, immutable
support record in [`records/<tag>.json`](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/tree/main/release/records/)
with `status` `supported` and its three release fields
(`gitforgeops.source_sha`, `gitforgeops.image_digest`, `lifecycle.run_url`)
filled. **A GitForgeOps release is supported only when its record exists in
`release/records/` on upstream `main`.** A Cargo version, a `main` image or a
successful development run is not a published baseline, and preparing the
next release never changes an existing record.

A tag's own source archive cannot contain its finalized record, because the
image digest can only be committed after the image is published. Read the
records on upstream `main` when adopting a tag. The
[release notes](notes-v1.0.0.md) are committed here so the pairing stays
discoverable after Actions artifacts expire.

The intended first pairing is GitForgeOps v1.0.0 with Ferrum Edge v1.0.1:

| Artifact | Digest |
| --- | --- |
| v1.0.1 Linux x86_64 binary: the approved validator and the lifecycle suite's gateway | `42864952129a03bb56ad6310cac76f7bc4e7e9ededf16dae439c8ea86c318cd6` (SHA-256) |
| v1.0.1 Linux aarch64 standalone gateway asset | `cb30b6188962f6f6936fe9bd49be3105110a1d71189119b1ae09b8a5c2a29a28` (SHA-256) |
| v1.0.1 macOS x86_64 standalone gateway asset | `cfc7ec29fd92dec88ebf4237bcad9d6cc56019217bdb85f8a3858e393e68354d` (SHA-256) |
| v1.0.1 macOS aarch64 standalone gateway asset | `114e31eacf53ec100efd7fa09f43cf7ef1356b02bd027b9b33fcd0b7d34c8653` (SHA-256) |
| v1.0.1 Windows x86_64 standalone gateway asset | `5031eb920d0d0719ae559cf43acd9667b38caa3374fb39baa92aac0b8452e76b` (SHA-256) |
| Docker Hub v1.0.1 linux/amd64 image manifest | `sha256:cb3a77389103ceb12a9ace9ad5e55e55e6061031f977dcccd14fb5090d077977` |
| Docker Hub v1.0.1 linux/arm64 image manifest | `sha256:55b1bfcbc57159a179ce0edaa2af1ce7e961384e76f962ac5f678c0b18085ebb` |
| Docker Hub & GHCR v1.0.1 multi-platform index, used by the Dockerfile's gateway stage | `sha256:c86003cf66cf4906e9c9753f6570525c9b5a477b32eeebdf313a1821e9bce631` |

Standalone binaries and OCI manifests are separate artifacts; the container
copies its gateway from the pinned platform image, not the standalone asset. See the
[upstream release](https://github.com/ferrum-edge/ferrum-edge/releases/tag/v1.0.1)
and the [Docker Hub version tag](https://hub.docker.com/r/ferrumedge/ferrum-edge/tags?name=v1.0.1).
Because the Dockerfile pins the index digest, the GitForgeOps image bundles
this verified gateway candidate. Edge v1.0.1 was published on 2026-12-04 at
tag commit `a2974b9f1594de32fec3722612f899946486a8ab` via a passing
[release run](https://github.com/ferrum-edge/ferrum-edge/actions/runs/47410697525)
(superseding the source-only `v1.0.0` tag `300d8d064e2ebf2e1d729978f696b0d132884576`,
which had no binary or container release due to macOS runner timeouts). The
digests above match the published release assets, their `.sha256` files and the
Docker Hub and GHCR registry APIs. These upstream release facts do not replace
GitForgeOps hosted validation or exact-revision lifecycle acceptance against
these bytes; both remain required.

The standard image's signed SLSA provenance binds the index above to that
source commit, release workflow and `refs/tags/v1.0.1`.
Review the [v1.0.1 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-101)
and [v1.0.0 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-100)
before rollout: upgrading from 0.9.x rebuilds the gateway database onto the
frozen `V001` baseline, removes `health_checks.passive.gateway_error_codes` and
`split_external_local_origin_errors` (GitForgeOps no longer models either), and
moves ConfigSync to revision `10` (`1.0.1+configsync.r10`).
Review the
[v0.9.21 operator changes](https://github.com/ferrum-edge/ferrum-edge/blob/f9915358c8032214f4034a17c28cdf72d14006c3/docs/upgrade_guide.md#upgrading-to-0921)
too when upgrading from v0.9.20 or earlier. The unpublished v0.9.6, v0.9.16,
v0.9.18 and source-only v1.0.0 tags are not distribution candidates. The scoped
vendored Contracts pin moves to signed `contracts-edge-1.0.1`; that adoption
does not claim conformance or acceptance against the new gateway.

## Support and compatibility

| Combination or profile | Initial support boundary |
| --- | --- |
| GitForgeOps v1.0.0 source/template with Ferrum Edge v1.0.1 | Intended first pairing; supported only after the record is finalized against passing exact-revision lifecycle evidence. The validator is the checked-in v1.0.1 x86_64 asset. |
| GitForgeOps container | Linux AMD64 and ARM64 image at the recorded immutable GitForgeOps digest. The bundled gateway comes from the v1.0.1 OCI index above. The x86_64 standalone validator pin describes GitHub's Linux x86_64 runners, not an ARM64 binary checksum. |
| Earlier or later Ferrum Edge versions | Not a supported pair. v0.9.4 and earlier cannot accept the resource labels GitForgeOps emits. A newer validator added to the checksum allowlist is not automatically a new supported pairing. Upstream v0.9.6, v0.9.16, v0.9.18 and v1.0.0 have no published binary/container distribution. The checked-in checksum allowlist carries the active v1.0.1 validator entry (retaining v0.9.21 for in-flight PRs). |
| API mode, one namespace, shared ownership, incremental apply | The first customer deployment profile. It includes PR validation/review, human-approved apply, credential delivery, traffic verification, and ownership ledger publication. See the [quickstart](../docs/quickstart.md). |
| File mode and mesh | Supported as assembly, validation, placeholder-preserving publication, and separate encrypted materialization. File output and mesh documents are **not** delivered to nodes by the bundled workflows; mesh has no admin API. Live fleet rollout and file-mode drift monitoring need an external delivery/observation system. Set `live_review: false` for file-only environments. |
| Multiple environments | Independent matrix jobs can run in parallel, each with its own GitHub Environment approval, concurrency group, and ledger. For ordering, set `promotion.requires: staging` and declare traffic checks in `.gitforgeops/smoke.yaml`; promotion waits for successful staging apply and verify for the same eligible revision. Parallel jobs alone provide no promotion gate. |
| Drift monitoring | By default, the scheduled API diff uses the approval-gated deployment environment. Until approved, it reports `Not completed`, never `In sync`. `monitoring.unattended: true` binds a separate `<env>-monitor` environment limited to the exact default branch and GitHub-side read inputs. The workflow binds the distinct viewer-capped `FERRUM_ADMIN_JWT_VIEWER_SECRET` for `GET /config/export`; provision it per [Scheduled monitoring](../docs/reference.md#scheduled-monitoring). Unverified secrets never certify an in-sync result. See [launch controls §3.1](../docs/github-launch-controls.md#31-unattended-drift-monitoring). |

The lifecycle suite's file/mesh scenario certifies the assembly boundary, not
production fleet delivery. Its GitHub acceptance scenarios cover environment
approvals, scheduling, attribution and the state-writer App. A skipped or stale
scenario cannot authorize publication: the
[release workflow](../.github/workflows/release.yml) requires a sealed result
for the **exact source SHA**. Record that run's URL in `lifecycle.run_url` when
publishing.

## Adopt the immutable source/template revision

Pick the release to adopt from its finalized record,
`release/records/<tag>.json` on upstream `main` (`status` `supported`). Copy its
`gitforgeops.tag` into `GFO_TAG` and its `gitforgeops.source_sha` into
`GFO_SHA`, and check that the protected tag resolves to that commit. GitHub's
**Use this template** button always copies the current default branch, so
start a clean repository from the verified source archive instead. Choose
repository visibility and GitHub plan with the
[quickstart prerequisites](../docs/quickstart.md#0-before-you-start) first:
environments on a private repository need Pro, Team or Enterprise, and required
reviewers on one need Enterprise.

```bash
GFO_TAG='PASTE_TAG_FROM_RELEASE_RECORD'   # gitforgeops.tag, for example v1.0.0
GFO_SHA='PASTE_40_HEX_SOURCE_SHA_FROM_RELEASE_RECORD'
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

After publication, take `GFO_TAG`, `GFO_SHA` and `IMAGE_DIGEST` from the same record,
and authenticate `gh` and the OCI registry. The release workflow attests the
same image digest under both registry names. For GHCR, verify the GitHub-signed
SLSA provenance, restricted to this repository, signer workflow, source commit
and release tag:

```bash
IMAGE_DIGEST='PASTE_SHA256_IMAGE_DIGEST_FROM_RELEASE_RECORD'
gh attestation verify \
  "oci://ghcr.io/ferrum-edge/ferrum-edge-git-forge-ops@${IMAGE_DIGEST}" \
  --repo ferrum-edge/ferrum-edge-git-forge-ops \
  --signer-workflow ferrum-edge/ferrum-edge-git-forge-ops/.github/workflows/release.yml \
  --source-digest "$GFO_SHA" --source-ref "refs/tags/${GFO_TAG}"
```

For Docker Hub, run the same flags against
`oci://docker.io/ferrumedge/ferrum-edge-git-forge-ops@${IMAGE_DIGEST}`.

As a cross-check, the publishing run's `supply-chain-inputs-<source SHA>`
artifact should show `published_image_digest` equal to `IMAGE_DIGEST` and
`source_sha` equal to `GFO_SHA`. That artifact expires after 90 days, so it is **not** the release
record; the committed record and release notes are.

## Publishing and later changes

The protected `release.yml` is the only packaging path. Before building, it
checks the merged PR's required checks and a sealed lifecycle result for the
exact commit, and `check_release_baseline.py` refuses a pushed tag that is not
exactly `baseline.json`'s `gitforgeops.tag` (`v` + the Cargo version). Its `docker` job binds the `release` GitHub Environment, which
holds `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` as environment secrets and
admits only the default branch and `v*` tags, so a workflow on any other
branch cannot read the push token. They must never be repository or
organization secrets; see
[GitHub launch controls](../docs/github-launch-controls.md) for the setting
and the migration of an existing install. It then publishes to both registries, attests provenance under
each name, and uploads the `supply-chain-inputs` artifact with the resulting
digest. **After** the image exists, finalize the release in one record-only
commit: fill `baseline.json` with that digest, the exact source SHA and the
lifecycle run URL, set `status` to `supported`, and add an identical copy as
`release/records/<tag>.json`. `check_release_baseline.py` requires the two to
match, and the protected supply-chain check refuses any later change that
rewrites or deletes a record. `release.yml` publishes only on `v*` tags, so the
record-only commit does not republish the image or move `latest`. Publish
the GitHub release with the committed notes and link to the record. To prepare
the next release, move `baseline.json` (and `Cargo.toml`) to the new version
with `status` `pending`; the published release's record stays as it is.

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

The candidate pairing pins published Edge v1.0.1 to owner commit
`a2974b9f1594de32fec3722612f899946486a8ab`, with content-pinned (SHA-256)
release artifacts, the verified x86_64 asset and default multi-platform image
index listed above. The existing conditional API implementation is unchanged.
Vendored Contracts are pinned to signed, published
`contracts-edge-1.0.1` (tag object `a834ad82cc4c5e987eba122f542e9d3aee90d1b8`,
commit `fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`);
all scoped canonical copies and PIN hashes match that tag. The contract
adoption vendors `vocabularies/plugin-config-sensitivity.json` with a parity
test and does not change the conditional API implementation. See the
[contracts guide](../docs/contracts.md) for the adoption scope and authority
limits.

Hosted qualification must exercise complete consumer verification, hidden
credential conflicts, rotation conflicts before and after broker delivery, and
the required `conditional-full-replace` lifecycle scenario against these exact
released bytes; that scenario must not be made green by skipping it. The
release gate refuses to publish without that passing lifecycle evidence for the
exact revision; the release's record in `release/records/` names it.

Qualification must cover original-token restore, spec-owned graph and verbatim
documents, trust preservation, ABA, empty namespaces and confirmed spec deletion;
exact-token/body precommit retry; and no replay after ambiguous commit, audit or
fence refusal, unsupported topology or `applied:false`. Seal the exact client SHA
and released server bytes. Source/parser evidence alone is not enforcement.
The first-release acceptance (#266) requires a second human reviewer, the
state-writer GitHub App, a disposable customer template repository and an HTTPS
gateway acceptance run. That disposable repository is also where viewer-capped
drift monitoring (#440) is provisioned and exercised, because the upstream
template has no gateway environment.
