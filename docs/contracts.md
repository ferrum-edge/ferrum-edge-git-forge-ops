# Shared Ferrum contracts

GitForgeOps pins the shared Ferrum contracts release in
[`contracts/ferrum-contracts/PIN`](../contracts/ferrum-contracts/PIN). The vendored plugin
catalog, plugin-config sensitivity vocabulary, `provisioned-by` vocabulary, GitForgeOps
resource-envelope fixtures, and the GitForgeOps-owned resource schema are byte-for-byte copies
from `contracts-edge-1.6.0`. The contract test verifies every file's SHA-256, checks that the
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
wrapper key. The `contracts-edge-1.6.0` envelope schema retains the closure introduced in
`contracts-edge-0.9.21`: it is closed (`additionalProperties: false`) and admits `id` only on
a MeshConfig, resolving
[ferrum-contracts#73](https://github.com/ferrum-edge/ferrum-contracts/issues/73). Three invalid
fixtures pin the closure (`proxy-unknown-wrapper-key`, `proxy-with-id`, `upstream-null-id`); the
strict loader refuses each of them. The contract test fails on a re-pin to any release whose
envelope is open again.

The published [contracts-edge-1.6.0 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.6.0)
is a signed annotated tag (`93ada44d275bd689083e06132b649b6a29be878a`) that resolves to commit
`844e283df52724a5ca98255224d44b702e5bc9ac`. Its Edge vocabulary provenance identifies published
Edge v1.6.0 at `2c97e5870c91b6bef1e553496b6722a6fdb5f832`; the plugin catalog
pins that source's `openapi.yaml` SHA-256 to
`9fc22497782a392b0f22697671780485f25dde34f599c8668f6de7aa0f826b40`.

The re-pin goes from `contracts-edge-1.5.0` to 1.6.0. It changes no schema major. In the
vendored set:

- `vocabularies/plugin-config-sensitivity.json` changes only its Edge provenance metadata. It
  holds 82 built-in plugins, 128 sensitivity rules and 32 `kafka_safe_producer_properties`, as
  before. `src/secrets/plugin_config.rs` declares the same rules, enforced by
  `local_plugin_config_sensitivity_matches_the_pinned_contract` in
  `tests/unit/contracts_tests.rs`.
- `vocabularies/plugin-catalog.json` changes its Edge provenance, the `openapi.yaml` digest, a
  note and the `active_phases` of two plugins: `rate_limiting` now also lists
  `on_final_request_body`, and `ai_transcript_audit` lists `on_backend_path_resolved` and
  `on_response_stream_selected`. The plugins ran these phases before. GitForgeOps does not mirror
  the phases. Every plugin name, priority, retired and reserved name is unchanged, so the local
  catalog does not move.
- `vocabularies/provisioned-by.json` changes only its Edge provenance metadata.
- The resource envelope schema and its 14 fixtures are byte-identical.

Operators should review the Edge
[v1.6.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-160)
before rollout. 1.6.0 adds no database migration, but refuses settings that 1.5.0 ignored or could
not enforce. The ConfigSync build identity is `1.6.0+configsync.r12`, so CP and DP move together.
From 1.4.0 or older, back up the gateway database first: the first database migration of the 1.x
line, in [1.5.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-150),
still applies. Upgrading from an older release also takes in the changes of
[1.4.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-140),
[1.3.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-130),
[1.2.1](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-121),
[1.2.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-120),
[1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-111)
and [1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-110).
Upgrading from 0.9.x follows the
[v1.0.0 procedure](https://github.com/ferrum-edge/ferrum-edge/blob/2c97e5870c91b6bef1e553496b6722a6fdb5f832/docs/upgrade_guide.md#upgrading-to-100)
with 1.6.0 artifacts: it rebuilds the gateway database onto the frozen `V001` baseline and
removes `health_checks.passive.gateway_error_codes`.
Other new contract surfaces remain outside this repository's adopted scope.

The previous published pairing, GitForgeOps v1.5.0, pinned the
[contracts-edge-1.5.0 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.5.0),
a signed annotated tag (`ae1ac3b3fc966cf6ee340bbf110e5a8ca898f1da`) that resolves to
`80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`, with Edge v1.5.0 provenance at
`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`.

The attribution vocabulary keeps its values from the prior pin; its Edge release and
source metadata now identify v1.6.0. Attribution still grants no ownership or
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
