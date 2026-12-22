# Shared Ferrum contracts

GitForgeOps pins the shared Ferrum contracts release in
[`contracts/ferrum-contracts/PIN`](../contracts/ferrum-contracts/PIN). The vendored plugin
catalog, plugin-config sensitivity vocabulary, `provisioned-by` vocabulary, GitForgeOps
resource-envelope fixtures, and the GitForgeOps-owned resource schema are byte-for-byte copies
from `contracts-edge-1.2.0`. The contract test verifies every file's SHA-256, checks that the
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
wrapper key. The `contracts-edge-1.2.0` envelope schema retains the closure introduced in
`contracts-edge-0.9.21`: it is closed (`additionalProperties: false`) and admits `id` only on
a MeshConfig, resolving
[ferrum-contracts#73](https://github.com/ferrum-edge/ferrum-contracts/issues/73). Three invalid
fixtures pin the closure (`proxy-unknown-wrapper-key`, `proxy-with-id`, `upstream-null-id`); the
strict loader refuses each of them. The contract test fails on a re-pin to any release whose
envelope is open again.

The published [contracts-edge-1.2.0 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.2.0)
is a signed annotated tag (`96e98bc5935049d0175bcb95838042c555bc9994`) that resolves to commit
`119cafd9bb306fb0bad461cd97b5189134538935`. Its Edge vocabulary provenance identifies published
Edge v1.2.0 at `409d89d65fa3df52f014e669d43735337dbd9865`; the plugin catalog
pins that source's `openapi.yaml` SHA-256 to
`95d5f304aa8a7293b45e73d4be30a03f49ebc57a452f6afc5949f0bb4287a52b`.

The re-pin changes no schema major. In the vendored set:

- `vocabularies/plugin-config-sensitivity.json` adds three `proxy_alerts` rules for the
  PagerDuty and Opsgenie channels: `channels.*.api_url` (endpoint URL), `channels.*.routing_key`
  and `channels.*.api_key` (secrets). It now holds 82 built-in plugins, 128 sensitivity rules
  and 32 `kafka_safe_producer_properties`. `src/secrets/plugin_config.rs` declares the same
  rules, enforced by `local_plugin_config_sensitivity_matches_the_pinned_contract` in
  `tests/unit/contracts_tests.rs`.
- `vocabularies/plugin-catalog.json` lists ten more plugins that require `config` while enabled
  and one more phase for `a2a_gateway`. Every plugin name, priority, retired and reserved name
  is unchanged, so the local catalog does not move.
- `vocabularies/provisioned-by.json` changes only its Edge provenance metadata.
- The resource envelope schema's rules and its 14 fixtures are unchanged from
  `contracts-edge-1.1.1`. Since that release the schema lists
  `MeshConfig.spec.virtual_service_http_routes` as an optional array, and
  `invalid/mesh-null-virtual-service-http-routes.json` pins that rule, which the strict loader
  has enforced since #749.

Operators should review the Edge
[v1.2.0 upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-120)
before rollout: 1.2.0 adds no database migration, but its ConfigSync build identity is
`1.2.0+configsync.r12`, so CP and DP move together. Upgrading from 1.0.1 or 1.1.0 also takes in
the [1.1.0](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-110)
and [1.1.1](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-111)
changes. Upgrading from 0.9.x follows the
[v1.0.0 procedure](https://github.com/ferrum-edge/ferrum-edge/blob/409d89d65fa3df52f014e669d43735337dbd9865/docs/upgrade_guide.md#upgrading-to-100)
with 1.2.0 artifacts: it rebuilds the gateway database onto the frozen `V001` baseline and
removes `health_checks.passive.gateway_error_codes`.
Other new contract surfaces remain outside this repository's adopted scope.

The previous published pairing, GitForgeOps v1.1.0, pinned the
[contracts-edge-1.1.0 release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.1.0),
a signed annotated tag (`37ca1518e7c19a93bae4d25915c9cfcbf2f4c4a8`) that resolves to
`d773575ae688a5c66f5a0b36949c52700d8a871c`, with Edge v1.1.0 provenance at
`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`.

The attribution vocabulary keeps its values from the prior pin; its Edge release and
source metadata now identify v1.2.0. Attribution still grants no ownership or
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
