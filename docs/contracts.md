# Shared Ferrum contracts

GitForgeOps pins the shared Ferrum contracts release in
[`contracts/ferrum-contracts/PIN`](../contracts/ferrum-contracts/PIN). The vendored plugin
catalog, plugin-config sensitivity vocabulary, `provisioned-by` vocabulary, GitForgeOps
resource-envelope fixtures, and the GitForgeOps-owned resource schema are byte-for-byte copies
from `contracts-edge-1.0.1`. The contract test verifies every file's SHA-256, checks that the
pinned Edge version maps to the contracts tag and appears in the validator checksum allowlist,
compares plugin names and priorities plus retired and reserved names with the local catalog,
compares every built-in plugin's sensitivity rules and `KAFKA_SAFE_PROPERTIES` with
`src/secrets/plugin_config.rs` in both directions (and checks `export_redacted_paths`), checks
the assembler's `provisioned-by` label, loads every valid resource fixture and refuses every
invalid one with the strict production loader (`load_resources`, the same path `import`,
`validate` and `apply` use), and checks the schema's top-level envelope against that loader.
`check_release_baseline.py` also requires the PIN's `edge_version` to equal `validator.version`
in [`release/baseline.json`](../release/baseline.json).

The loader accepts only `kind` and `spec` (plus `id` on a MeshConfig) and refuses any other
wrapper key. The `contracts-edge-1.0.1` envelope schema retains the closure introduced in
`contracts-edge-0.9.21`: it is closed (`additionalProperties: false`) and admits `id` only on
a MeshConfig, resolving
[ferrum-contracts#73](https://github.com/ferrum-edge/ferrum-contracts/issues/73). Three invalid
fixtures pin the closure (`proxy-unknown-wrapper-key`, `proxy-with-id`, `upstream-null-id`); the
strict loader refuses each of them. The contract test fails on a re-pin to any release whose
envelope is open again.

The published [contracts-edge-1.0.1 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.0.1)
is a signed annotated tag (`a834ad82cc4c5e987eba122f542e9d3aee90d1b8`) that resolves to commit
`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`. It was published on
2026-12-04 at 23:30:55 UTC. Its Edge vocabulary provenance identifies published
Edge v1.0.1 at `a2974b9f1594de32fec3722612f899946486a8ab`; the plugin catalog
pins that source's `openapi.yaml` SHA-256 to
`f8f157402d2a01d3085e05e3d0be964ad66c4771616613b1c9804b6eeb8a5adf`.
All 13 resource fixtures and the resource envelope schema are unchanged from the previous pin.

Every plugin name, priority, retired and reserved name is unchanged, so the local catalog
does not move. This pin newly vendors `vocabularies/plugin-config-sensitivity.json` (82 built-in
plugins, 125 sensitivity rules, and 32 `kafka_safe_producer_properties`), enforced by
`local_plugin_config_sensitivity_matches_the_pinned_contract` in `tests/unit/contracts_tests.rs`.
Operators should review the Edge
[v1.0.1 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-101)
and [v1.0.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/a2974b9f1594de32fec3722612f899946486a8ab/docs/upgrade_guide.md#upgrading-to-100)
before rollout: upgrading from 0.9.x rebuilds the gateway database onto the frozen `V001`
baseline, removes `health_checks.passive.gateway_error_codes` and
`split_external_local_origin_errors`, and bumps ConfigSync to `1.0.1+configsync.r10`.
Other new contract surfaces remain outside this repository's adopted scope.

The previous pin was the published [contracts-edge-0.9.21 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-0.9.21),
which resolves to `92d8da5be93ea1ece9f47729b1f7aa10ae8a7c3f`, with Edge v0.9.21 provenance
at `f9915358c8032214f4034a17c28cdf72d14006c3`.

The attribution vocabulary keeps its values from the prior pin; its Edge release and
source metadata now identify v1.0.1. Attribution still grants no ownership or
authorization.

This repository vendors only the resource schema, its fixtures and the three
vocabularies listed above. The canonical release's shared Alloy v1 status is
EXISTING/implemented at its qualified owner.
That metadata does not qualify production apply or publish Alloy. This pin update adds no
deployment profiles, Alloy manifest consumption or diagnostic-report consumption here.
GitForgeOps hosted conformance, exact-byte hosted gateway qualification and
[first-release acceptance](../release/README.md) remain separate gates; canonical
artifact availability does not establish their success.

The plugin catalog also describes config schemas and per-plugin scope constraints. This repository
does not duplicate those values in its local catalog, so the conformance test compares the catalog
fields GitForgeOps does carry: built-in names, priorities, retired names, and reserved names.

## Bumping the pin

1. Choose a new immutable `contracts-edge-*` tag with a published release that is neither draft
   nor prerelease. Read its commit SHA from
   `gh api repos/ferrum-edge/ferrum-contracts/git/ref/tags/<tag>` and dereference the object
   if the tag points to an annotated tag.
2. Download the adopted vocabularies, GitForgeOps resource schema and fixtures from that exact
   commit into the matching paths under `contracts/ferrum-contracts/`.
3. Rewrite `PIN` in the format ferrum-contracts defines for every consumer
   ([consumer-pins.md](https://github.com/ferrum-edge/ferrum-contracts/blob/main/docs/consumer-pins.md#format)):
   `tag <tag>`, `commit <sha>`, `edge_version <vX.Y.Z>`, then one `<sha256>  <path>` row per
   vendored file (`sha256sum` text-mode lines, two spaces), sorted by path byte order. The
   contract test parses it strictly and refuses any other line.
4. Update `edge_version` in `PIN`, then the three literals (tag, commit, Edge version) that
   `vendored_contract_files_match_the_pin_hashes` in `tests/unit/contracts_tests.rs` asserts;
   no other test names the adopted pin (the parser tests use a fixed sample). The Edge version
   must already be in `.github/ferrum-edge-checksums.txt` and must equal `validator.version` in
   `release/baseline.json` (move the Edge pin in the same change; see
   [the release baseline](../release/README.md)). `.gitattributes` marks the vendored tree
   `-text`, so checkouts never rewrite the bytes `PIN` hashes.
5. Resolve drift through the owning implementation or the upstream contract, then re-vendor; do
   not patch a shared vendored file locally.
6. Keep `vocabularies/plugin-config-sensitivity.json` vendored alongside the other adopted
   vocabularies; `local_plugin_config_sensitivity_matches_the_pinned_contract` in
   `tests/unit/contracts_tests.rs` checks every built-in plugin's sensitive config paths against
   `src/secrets/plugin_config.rs` (`rules_for`, `export_only_rules_for`, `export_redacted_paths`)
   and `KAFKA_SAFE_PROPERTIES` against `kafka_safe_producer_properties` in both directions.
7. Open a PR and let the existing Rust CI run the contract test.
