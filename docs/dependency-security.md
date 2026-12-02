# Dependency security policy

The `Security` workflow runs `cargo audit` through
`.github/scripts/check_cargo_audit.py`:

- on every pull request to `main`;
- on pushes to `main` that touch build inputs or security policy inputs;
- weekly on a schedule.

The push filter explicitly includes `.github/cargo-audit-policy.json`,
`.github/ferrum-edge-checksums.txt` and `.github/CODEOWNERS`, and
`check_supply_chain.py` rejects removing or excluding them. That way policy
checks run again after a policy-only merge. Validator compatibility is checked
on pull requests and by the canary, not here.

CI installs cargo-audit **0.22.1** with the `taiki-e/install-action` commit
pinned in [`security.yml`](../.github/workflows/security.yml), using
`checksum: true` and `fallback: none`. The action pin fixes the installer code.
`CARGO_AUDIT_ACTIONS` in
[`check_supply_chain.py`](../.github/scripts/check_supply_chain.py) lists the reviewed commits it accepts: a Dependabot bump
adds the new commit, the workflow switches to it, and a follow-up retires the
old one. The accepted commits share the same exact cargo-audit 0.22.1 manifest
entry. The
[committed cargo-audit manifest](https://github.com/taiki-e/install-action/blob/cfdb7ed4ccc7c7dce37759eae89dc5674b469b39/manifests/cargo-audit.json)
records the 0.22.1 Linux x86-64 archive SHA-256
`c32506f338bdcdaef5a17fb9f33abb6ecf9561324cfd34237fd335f9283a1eab`, and the
[installer source](https://github.com/taiki-e/install-action/blob/cfdb7ed4ccc7c7dce37759eae89dc5674b469b39/main.sh)
verifies that digest before extracting. (The action SHA alone says nothing
about the contents of an external release asset.) With fallback disabled, an
unsupported version or platform fails instead of installing from the registry.
The job installs the tool on every run and does not cache `~/.cargo/bin`.
Policy tests enforce the install method, version, checksum and fallback
inputs, and the absence of that cache.

## CI trust boundary

On pull requests, the workflow runs the checker, its tests and the exception
policy from a separate checkout of the protected default branch, and
`--source-root` points the audit and reachability checks at the candidate tree.
A pull request therefore cannot approve its own dependency finding by weakening
the checker or adding an exception. The organization ruleset runs `main`'s copy
of `security.yml` on pull requests, but a merged change becomes `main`'s copy,
and without the ruleset the pull request's own copy runs. So
`check_supply_chain.py` checks that this arrangement is still in place;
otherwise one commit could add an exception and remove the trusted checkout in
the same change.

Push and schedule runs use the tree's own checker and policy. Those events have
no untrusted author, and pinning them to the default branch would stop a merged
policy change from ever taking effect.

### PR-built caches stay out of privileged jobs

`validate-pr.yml` builds pull-request code, including build scripts and proc
macros, into a cached `target/`. It saves that cache under the
`<os>-pr-cargo-<Cargo.lock hash>` key. The privileged workflows
(`apply-on-merge.yml`, `drift-check.yml`, `materialize-file.yml`, `rotate.yml`)
use the `<os>-cargo-<Cargo.lock hash>` key with no `restore-keys`, and
`trusted-pr-review.yml` uses its own `<os>-trusted-pr-` family.
`actions/cache` restores an exact key, then the newest entry whose key starts
with the primary key, then each `restore-keys` prefix, so neither family may
be a prefix of the other. GitHub's branch cache scoping already keeps a pull
request's cache entries away from default-branch runs. The separate families
keep PR-built artifacts out of privileged jobs even if that scoping or a later
workflow edit goes wrong.

`check_supply_chain.py` reads every `key` and `restore-keys` entry from the
parsed workflows (comments, block indicators and quoting decoded). It
normalizes `${{ }}` spacing and case and cuts each key at its first
`hashFiles(`. `runner.os` is expanded to each of `linux`, `windows` and
`macos`, so a literal `Linux-cargo-` key collides with `${{ runner.os }}-cargo-`.
Keys in local composite actions (`./.github/actions/...`) and local reusable
workflows count as their caller's, recursively. The checker then refuses any
family in any other workflow (`validate-pr.yml`, `rust-ci.yml`,
`alloy-consumer.yml`, `lifecycle.yml` and any workflow added later) that is
a prefix of a privileged family, or the reverse. `lifecycle.yml` therefore
uses its own `<os>-lifecycle-cargo-` family. A key may contain only printable
ASCII without spaces, and may not start with `!`: `actions/cache` trims
Unicode spaces such as U+FEFF and rewrites `!`-prefixed restore keys, and a
textual comparison would miss both. A privileged workflow keeps its exemption
only while it runs on `push`, `schedule`, `workflow_dispatch` or
`workflow_run`. A pull-request trigger on one of them is refused, and a push
trigger must be limited to `branches: [main]`. Within a privileged workflow, a
job that saves a cache may check out only the triggering revision (no `ref`)
or the default branch, from this repository, with input names matched
case-insensitively. A job that builds a pull request's head therefore cannot
use the privileged family. The triggering revision is `main` for push,
schedule and `workflow_run`. For `workflow_dispatch` it is whichever ref the
dispatching maintainer selects, which needs write access. A key prefix may use no expression except
`runner.os`: any other expression could evaluate to anything, so the
separation could not be checked.

### Candidate cargo configuration is ignored

A trusted checker is not enough if the commands it runs read configuration
from the tree under review. Cargo discovers `.cargo/config.toml` (and the
legacy `.cargo/config`) in the working directory and every ancestor, so a
candidate `[alias]` could redefine `audit`. Rustup selects a toolchain from
`rust-toolchain.toml` or `rust-toolchain` the same way, including a `path`
toolchain inside the checkout. cargo-audit reads `./.cargo/audit.toml`, whose
ignore list, advisory-database location and yanked settings decide what it
reports. None of these is looked up next to `--manifest-path` or `--file`.

So `check_cargo_audit.py` never runs cargo from the candidate checkout:

- `cargo tree --manifest-path <snapshot>/Cargo.toml` and
  `cargo audit --file <snapshot>/Cargo.lock` run from a fresh temporary
  directory with fresh, empty `HOME` and `CARGO_HOME` directories; `RUSTUP_HOME`
  retains the runner's installed toolchain store outside the candidate tree;
- inherited `CARGO_*` variables (including `CARGO_ALIAS_<name>`), cargo's
  internal `__CARGO_*` overrides, `RUSTUP_TOOLCHAIN`, `RUSTC`,
  `RUSTC_BOOTSTRAP`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`
  and `RUSTDOCFLAGS` are removed from their environment, so the toolchain is
  the runner's default from the workflow's pinned toolchain step;
- `Cargo.toml` and `Cargo.lock` must be regular files, not symlinks, and a
  missing lockfile is refused rather than generated. Both files are checked
  before any content read, reachability check or Cargo invocation. Reads refuse
  symlinks and special files at open time and are bounded to 1 MiB for the
  manifest and 8 MiB for the lockfile;
- the gate captures these files once, along with bounded regular Rust files
  under `src/`, into a private data snapshot outside the checkout. Manifest
  reachability, the source scan, Cargo's graph, cargo-audit and the independent
  yanked scan all use that capture. Replacing original files after capture
  cannot change the evidence or make Cargo reopen a symlink, device or
  oversized input. Source traversal pins each directory with a descriptor and
  refuses symlinked directories, symlinked files and special files before
  interpreting source. Each Rust file is limited to 1 MiB, with a 32 MiB
  total, 4,096 entries and 32 nested directories for the source tree;
- this single-package repository must keep `gitforgeops` and its audited
  `Cargo.lock` at the root. `package.workspace`, any `[workspace]` table and an
  ancestor `Cargo.toml` above either the checkout or snapshot are refused.
  Cargo can otherwise select a different workspace's graph and lockfile,
  leaving the root audit disconnected from the compiled dependencies.
  Introducing a workspace requires a reviewed change to this policy that
  establishes and audits the effective workspace graph;
- local path dependencies, including target dependencies, patches and
  replacements, are refused because they would reopen manifests outside the
  captured package. Cargo receives the captured manifest, lockfile and Rust
  source layout; candidate configuration, build scripts and other repository
  files are not copied, and neither Cargo command compiles or executes them;
- the gate refuses to run when the temporary directory is inside the
  checkout, or when any of those configuration files exists at or above it
  (point `TMPDIR` elsewhere).

Candidate copies of these files are ignored, not rejected: the log lists the
ones present. A local `.cargo/audit.toml` ignore list therefore has no effect on
the gate; record a reviewed exception in `.github/cargo-audit-policy.json`
instead. The tests drive the checker with a stand-in `cargo` that answers
differently whenever it can see candidate configuration, and assert it never
does. Complete-gate tests deterministically replace the original files during
and after capture, exercise dangerous source inputs, and verify that captured
private-key APIs and yanked evidence cannot be hidden by later replacements.

### The expand/contract cost

Because the policy comes from `main`, a pull request that *changes* the policy
is not judged by its own change:

- **Adding an exception.** The PR that adds the entry to
  `.github/cargo-audit-policy.json` is judged by `main`'s policy, which lacks
  it, so `Security` stays red on that PR. Merging it past that required check
  takes a deliberate admin decision, because the baseline ruleset has no human
  bypass. Every later PR is green.
- **Removing a dependency that has an exception.** A PR that drops the crate
  *and* its policy entry is judged by `main`'s policy, which still names the
  crate, so the gate reports `stale exception: <pkg>@<ver> is no longer in the
  dependency graph`. Land the policy removal first, or merge past the red check
  as above.

The supply-chain policy has the same cost for the same reason; it is the price
of a gate that cannot approve itself. Do not work around it by pointing
`--policy` at the candidate tree. That is the bypass the trusted checkout
exists to close, and `check_supply_chain.py` rejects it.

## What fails the gate

The gate fails on `vulnerability`, `unsound` and `yanked` findings unless the
exact finding is recorded in `.github/cargo-audit-policy.json`. Every other
bucket (`unmaintained`, `notice`, and any bucket a future cargo-audit adds) is
reported as a non-fatal `::warning::` naming the advisory and package, so an
"unmaintained" notice does not turn every open pull request red before someone
can triage it. A maintainer can still add a reviewed exception for one if it
needs to be tracked to a deadline.

The gate also fails when `cargo audit` exits 1 but no findings were parsed, or
when `vulnerabilities.count` disagrees with the parsed list. A change in the
report format fails loudly instead of reading as clean.

### Complete yanked checks

`--deny yanked` alone does not prove that cargo-audit 0.22.1 checked the locked
versions. In the [published crate](https://crates.io/crates/cargo-audit/0.22.1),
`src/auditor.rs` turns an index-fetch error into `None`, then skips the yanked
scan when the index is absent. `src/config.rs::OutputConfig::is_quiet` treats
JSON output as quiet, suppressing the fetch warning. Individual
`find_yanked` errors are printed and discarded without failing the report.
The corresponding [upstream auditor source](https://github.com/RustSec/rustsec/blob/efcde93a237dc51f8c32d84d880bf97b442835c8/cargo-audit/src/auditor.rs)
and [output configuration](https://github.com/RustSec/rustsec/blob/efcde93a237dc51f8c32d84d880bf97b442835c8/cargo-audit/src/config.rs)
show these paths. Matching stderr cannot catch the quiet fetch failure.

The checker therefore performs an independent, mandatory scan of
`https://index.crates.io/`, using Cargo's documented
[sparse-index paths and record format](https://doc.rust-lang.org/cargo/reference/registry-index.html).
It fetches each crate once with at most eight concurrent requests and verifies
every locked crates.io version against exactly one record with a matching
name, version and checksum and an explicit boolean `yanked` field. There is
no local index cache or offline fallback. Each request has a 30-second socket
timeout and a 16 MiB response limit; failed, redirected, truncated, malformed,
missing or ambiguous records are operational failures (exit 2), even when the
only advisory is the reviewed RSA exception. An outage may therefore block
Security until crates.io is available again.

Only a completed scan prints `yanked scan complete` with the number of checked
package versions. Independently found yanked versions join the existing
blocking findings without duplicating cargo-audit warnings. The registry source
must be crates.io's canonical lockfile source; other registries are refused
until a reviewed scanner supports them. Local and Git dependencies have no
registry yanked status. Saved `--audit-json` reports still require the scan.
The tests exercise the complete gate with both whole-index and per-package
failures, including quiet JSON and an otherwise reviewed RSA report.

## Exceptions

An exception must name the advisory (except for yanked packages), the exact
package and version, an owner, the reachable call paths, compensating
controls, an upstream tracking link and a review deadline (`review_by`) at most
120 days away. Expired exceptions fail before the audit is evaluated. Stale
exceptions fail once an upgrade removes or changes the finding. So an exception
cannot silently cover a different version or outlive its reason.

**An expired exception blocks everything, not just the weekly job.** The
deadline check runs on every trigger above. From the day after `review_by`,
the `security-cargo-audit` job fails for every PR until the entry is
re-reviewed or removed. The gate emits a `::warning::` (without failing) for
any exception whose `review_by` is 21 days away or less.

## Reachability verifiers

An exception can name a machine-checked reachability premise in its
`reachability` field. Entries without the field are matched by
`(kind, advisory, package)`. Either way the version is ignored, so a patch bump
of the vulnerable crate cannot silently switch the verifier off. Some packages
must always resolve to a verifier (currently `rsa`). An exception for one of
them that resolves to no verifier, or names a verifier the gate does not
implement, is a policy error.

## Current RSA exception

`rsa 0.9.10` is affected by RUSTSEC-2023-0071. At the 2026-08-30 review,
RustCrypto had not published a stable patched release. At the 2026-12-02
re-review, `rsa 0.10.0` is published and patched, but only `age 0.13.0`
depends on it (see [Why age stays on 0.11](#why-age-stays-on-011)), so the
exception is extended briefly while that upgrade is done separately. The
lockfile has one remaining dependency path:

```text
gitforgeops -> age 0.11.5 (ssh feature) -> rsa 0.9.10
```

The `jsonwebtoken` dependency uses its `aws_lc_rs` provider with default
features disabled. Admin JWTs are HS256-only, so it does not pull in the
RustCrypto RSA implementation. `aws-lc-rs` is also a direct dependency: it
generates the throwaway RSA, ECDSA and Ed25519 keys that stand in for a
brokered `private_key_jwt` key during validation. That is AWS-LC code, not
the `rsa` crate, so it adds no path to this advisory.

The remaining path is in `src/secrets/delivery.rs`. GitHub supplies an SSH
*public* key, `age::ssh::Recipient` parses it, and gitforgeops encrypts a
credential locally for that recipient. The CLI never accepts an SSH private
key and never calls RSA signing or decryption. The advisory is about timing of
private-key operations, which this path cannot reach. The test suite covers
encryption to both Ed25519 and RSA recipients. `age` rejects SSH-RSA recipient
keys smaller than 2048 bits.

The `age-encryption-only` verifier checks that premise before accepting the
exception. It requires:

- an `age 0.11` requirement in `Cargo.toml` with exactly the `ssh` and `armor`
  features (in any order);
- a dependency graph containing only `gitforgeops -> age 0.11.x -> rsa 0.9.x`,
  checked with `--all-features --target all` so optional and platform-specific
  direct RSA paths cannot escape the exception guard;
- no `age::` references under `src/` outside the reviewed delivery module, and
  only the reviewed `age` APIs inside it.

Adding a decrypt or private-key feature, or a second RSA dependency path,
therefore fails the required audit check even though the advisory and deadline
are unchanged. A hosted regression runs real Cargo against a tiny offline
registry fixture: the default-feature graph accepts the age-only path, while
enabling an optional direct RSA dependency makes the complete gate refuse the
exception. The fixture requires no network or compilation.

The API scan is syntactic. It strips comments and string literals, then matches
literal `age::<path>` references in `src/**/*.rs`. It does not resolve
re-exports or aliases and does not look at `tests/` or `build.rs`. Treat it as a
tripwire on the reviewed module boundary, not a proof of unreachability; the
reviewer signs off on the reachability argument above.

Patch upgrades such as `age 0.11.6` or `rsa 0.9.11` pass the graph check
unchanged, so a routine Dependabot bump needs no script edit. When the flagged
`rsa` version changes, update the exception's `version`. When `rsa` leaves the
graph entirely, the gate reports a stale exception.

The exception owner must re-review or remove the entry by 2027-01-31. The
preferred resolution is an `age` release whose stable RSA dependency contains
the upstream constant-time work; `age 0.13.0` (on `rsa 0.10.0`) is that
release. Dropping SSH-RSA recipient compatibility is a
fallback only if a safe upstream route remains unavailable at review time.

## Current curve25519-dalek exception

`curve25519-dalek 4.1.3` is affected by RUSTSEC-2026-0620 (incorrect scalar
multiplication in the AVX-512 backend). The only patched release is 5.1.0.
Three dependency paths remain on 4.1.3, and none has a stable release on
`curve25519-dalek` >= 5.1.0 (`crypto_box` 0.10.0-pre.0 pins the affected
5.0.0-pre.1):

```text
gitforgeops -> crypto_box 0.9.1 (seal) -> curve25519-dalek 4.1.3
gitforgeops -> age 0.11.5 (ssh feature) -> curve25519-dalek 4.1.3
gitforgeops -> ssh-key 0.6.7 (ed25519) -> ed25519-dalek 2.2.0 -> curve25519-dalek 4.1.3
```

Two independent premises keep the flaw unreachable:

- In 4.0.0-4.1.3 the AVX-512 backend is selected only by a nightly build.
  `rust-toolchain.toml` pins stable 1.100.0, and `check_supply_chain.py`
  accepts only a numeric `x.y.z` channel and requires every
  `dtolnay/rust-toolchain` step and the Dockerfile's Rust builder to match it.
  Nothing sets `RUSTFLAGS`, `target-cpu` or a `curve25519_dalek_backend` cfg.
- No path multiplies an attacker-chosen Edwards or Ristretto point.
  `crypto_box` seals GitHub secrets with `Scalar * MontgomeryPoint` (x-only)
  and a fixed-base `MontgomeryPoint::mul_base`. `age`'s `ssh-ed25519`
  recipient decompresses the key, converts it with `to_montgomery` and then
  runs x25519 Diffie-Hellman. `ssh-key` is used only to parse GitHub public
  keys and compute their SHA-256 fingerprint; nothing verifies an Ed25519
  signature. The advisory states that x-only multiplication is unaffected.

The exception owner must re-review or remove the entry by 2027-03-01. Moving
`age` to 0.13 removes its path; the finding disappears once `crypto_box` and
`ssh-key` have stable releases on `curve25519-dalek` >= 5.1.0, or once those
uses are replaced.

## Why age stays on 0.11

`age` 0.12 adds native P-256 / hybrid post-quantum (`tag` / `tagpq`)
recipients and depends unconditionally on `p256` 0.13 and `hpke` 0.12. That
pulls in `elliptic-curve` 0.13 → `crypto-bigint` 0.5.5, which is affected by
RUSTSEC-2026-0387 (timing variability in operations meant to be constant-time).
The fix is only in `crypto-bigint` 0.7.6 and later, and there is no patched
0.5.x. gitforgeops never uses those recipients: it encrypts only to
`ssh-ed25519` / `ssh-rsa` recipients. So `Cargo.toml` pins `age 0.11.5`, the
maintained 0.11 line, which has the July 2026 armor fixes and is patched for
RUSTSEC-2024-0433. That keeps `p256`, `hpke` and `crypto-bigint` out of
`Cargo.lock` entirely, with no exception.

`ssh-key` is declared with `default-features = false` and only `alloc` +
`ed25519`. Production code only parses GitHub public keys and computes their
SHA-256 fingerprint; RSA and Ed25519 public-key parsing need only `alloc`.
The tests build an Ed25519 key pair. The default `ecdsa` / `std` features kept
optional `p256` / `p384` / `p521` edges in the lockfile even though they were
never compiled, and cargo-audit reads the lockfile.

`.github/dependabot.yml` ignores `age` >= 0.12 so the pin is not bumped back
automatically. Move to a newer `age` once its P-256 dependencies are on
`elliptic-curve` 0.14 (`crypto-bigint` >= 0.7.6), and retarget the
`age-encryption-only` verifier (`AGE_VERSION_REQUIREMENT`,
`EXPECTED_RSA_TREE`) in the same change.

## Maintenance

`cargo audit` is not part of the Rust toolchain. Install the version CI pins in
`.github/workflows/security.yml`:

```bash
cargo install cargo-audit --version 0.22.1 --locked
```

Then run the same checks locally. None of these change `Cargo.lock`:

```bash
python3 -m unittest discover -s .github/scripts/tests -v
python3 .github/scripts/check_cargo_audit.py
cargo tree --locked --all-features --target all -i rsa@0.9.10
cargo test --test unit_tests
```

Run locally, `check_cargo_audit.py` behaves exactly as it does in CI. Each gate
run shares fresh, empty `HOME` and `CARGO_HOME` directories between its
`cargo tree` and `cargo audit` calls, so every run downloads the crates.io index,
the needed crate manifests and the RustSec advisory database again. Your
`~/.cargo` cache, registry configuration and `~/.cargo/audit.toml` are not used. Each call also
runs from a temporary directory, so
the repository's `rust-toolchain.toml` does not apply: cargo comes from your
rustup default toolchain (or `PATH`), and `RUSTUP_TOOLCHAIN` is ignored. To
match CI, make the channel pinned in `rust-toolchain.toml` your rustup default.
The independent yanked scan also fetches fresh sparse-index records and
requires connectivity to `index.crates.io`.

`cargo audit` reads the captured `Cargo.lock` as-is. Run `cargo update` only
when you mean to move the lockfile; it is an upgrade, not a check.

Never use `cargo audit --ignore` in CI. Add a narrowly scoped policy entry
instead, and only after documenting reachability and controls.
