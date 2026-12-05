# Optional finalized release records

Published GitForgeOps releases are created automatically by
`.github/workflows/release.yml` as
[GitHub Releases](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/releases)
carrying the release notes, source commit SHA, multi-arch GHCR and Docker Hub
image digests, lifecycle acceptance run URL, and `gh attestation verify`
commands. No post-release commit under `release/records/` is required.

If an optional finalized record `<tag>.json` is committed here,
`check_release_baseline.py` validates its schema and pins, and
`check_supply_chain.py` enforces that once on the protected branch it cannot be
rewritten or deleted. See [the release guide](../README.md).
