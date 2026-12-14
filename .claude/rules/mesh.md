---
paths:
  - "src/config/{schema,loader,assembler}.rs"
  - "src/apply/file_target.rs"
  - "src/validate/**"
  - "resources/*/mesh/**"
  - "overlays/**"
  - "tests/unit/mesh_tests.rs"
---

# Mesh document rules

- `MeshConfig` fragments are not gateway resources. Merge them into one standalone
  `{version: "1", mesh: {...}}` document and never include them in the gateway document or live
  resource diff.
- Merge fragment collection fields deterministically. Workloads merge by `spiffe_id`; services
  merge by `(name, namespace)`. Deep-equal duplicates deduplicate, while conflicting identities or
  singleton fields are errors naming both fragments.
- Arrays not explicitly documented as additive replace during overlay application.
- Respect namespace filtering before merge. A namespace-filtered run that selects no fragment
  publishes nothing and must never treat the empty selection as evidence that the repository
  declares no mesh.
- Mesh is file-only. File-mode export/apply publishes it atomically to
  `FERRUM_MESH_FILE_OUTPUT_PATH`; API-mode apply validates it and reports that no mesh admin API
  exists rather than attempting a push.
- Publication reconciles. Removing the last fragment retracts the destination by rewriting it as
  `{version: '1', mesh: {}}` — never by deleting it, never on a path the state ledger does not
  attribute to this repository (`StateFile::mesh_document_path`), and never from a run narrower than
  the environment's publication scope. Retraction failures are
  errors, never silent successes, and `plan`, `apply`, `export` and PR review all report it.
- Validate rendered mesh bytes through `ferrum-edge validate -m mesh` with the same scrubbed child
  environment and private temporary-file handling as gateway validation. Edge rejects an empty
  namespace slice and checks nothing else per namespace, so try each namespace the document names
  (the lists Edge's `MeshValidateInventory` counts: item, policy scope and `export_to` namespaces),
  then `ferrum`, and accept the first pass that succeeds. Do not mirror Edge's slice visibility
  rules, and never forward the parent's filter or `--allow-empty-namespace`.
- `MeshConfigSpec` types the top-level collections (merging needs them); the strict loader rejects
  an unknown collection. Per-item values stay opaque `serde_json::Value` and round-trip verbatim.
  Do not mirror Edge's runtime-derived `#[serde(skip)]` mesh fields.

## Verification

Put mesh behavior coverage in `tests/unit/mesh_tests.rs` and run the mandatory repository gate from
`CLAUDE.md` before every commit.
