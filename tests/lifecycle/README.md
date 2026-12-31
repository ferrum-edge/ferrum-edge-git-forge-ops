# Lifecycle acceptance suite

The unit suite checks that the code does what the code says. This suite checks
that the *product* does what the README says, with a real Ferrum Edge gateway,
a real upstream, the real `gitforgeops` binary and real HTTP traffic through
the routes it creates.

[`release.yml`](../../.github/workflows/release.yml) refuses to publish without
its sealed result.

---

## What it certifies

One scenario per acceptance promise. The ids are declared once, in
[`.github/scripts/lifecycle_result.py`](../../.github/scripts/lifecycle_result.py),
and a test checks that this file lists each of them.

The harness (`run.sh`) runs nine automated real-gateway scenarios itself
(`AUTOMATED_SCENARIO_IDS`): `create-and-route`, `reapply-is-a-no-op`,
`modify-and-delete-in-order`, `conditional-overwrite`,
`conditional-full-replace`, `partial-failure-recovery`, `drift-monitoring`,
`file-and-mesh-boundary` and `edge-contract-copies`. Every one of those nine
must be `passed` to certify a release. The other five
(`OPTIONAL_GITHUB_SCENARIO_IDS`) require a disposable GitHub repository and
record `skipped` in automated CI; they are optional for automated releases and
can be attested by hand when desired (see below).

| Scenario | Question it answers |
| --- | --- |
| `create-and-route` | Do an upstream, proxy, scoped plugin and consumer actually serve authenticated traffic? |
| `reapply-is-a-no-op` | Does applying the same desired state again change nothing — no normalization-induced false drift? |
| `modify-and-delete-in-order` | Do modify and delete succeed in dependency-safe order — including the large-prune guard refusing first, and `--allow-large-prune` carrying it through — and does an unmanaged row survive shared mode? |
| `conditional-overwrite` | Strong row tags and stale writes refuse for every kind, including complete consumer verification and hidden-only credential changes; the client preserves hidden types and converges. |
| `conditional-full-replace` | The real gateway enforces the coherent namespace token through ABA, empty replacement and confirmed-deletion requests, and the full-replacement client converges. |
| `credentials-generate-and-rotate` | Does a rotated credential authenticate, does the old one stop, and does no plaintext reach a log, a commit, a comment or an artifact? |
| `partial-failure-recovery` | Do the recovery safeguards preserve successful work and ownership across an injected partial failure and an ambiguous response? |
| `ledger-publication-failure` | When state publication is rejected after a gateway mutation and retries are exhausted, does a fresh runner recover ownership by the documented procedure — rather than treating a runner-local ledger as durable? |
| `runner-interruption` | After an interruption mid-mutation, does the documented reconciliation path work, with state-override authorization only where it is genuinely required? |
| `scheduling-and-attribution` | Queued and superseded applies, unrelated later merges (a queued apply must survive one), re-runs of an older workflow, PR-author credential delivery, policy-override attribution. |
| `staged-promotion` | Does an opted-in production environment stay blocked until staging applied *and* served traffic for the same revision — and does breaking staging's routing block it even though the gateway accepted the write? |
| `drift-monitoring` | Is drift distinguishable from a failed check and from a skipped one? |
| `file-and-mesh-boundary` | For the advertised file/mesh profile: assembly that preserves placeholders, a separate mesh document, and 0600 materialization that never touches the committed artifact — and that assembly is *not* reported as live fleet deployment. Encrypted delivery to a GitHub key is `credentials-generate-and-rotate`'s. |
| `edge-contract-copies` | Do GitForgeOps' copies of Edge rules still match the gateway? See [Edge contract copies](#edge-contract-copies). |

### Automated vs. optional GitHub scenarios

All nine scenarios in `AUTOMATED_SCENARIO_IDS` run automatically in CI against
the real pinned `ferrum-edge` gateway and **must** be `passed` — a skipped,
failed, unrun or absent automated scenario always blocks publication.

Five scenarios in `OPTIONAL_GITHUB_SCENARIO_IDS` need a disposable GitHub
repository, which CI cannot create. The harness records them as `skipped` with
the reason. Default `lifecycle_result.py verify` accepts `skipped` or `passed`
for those five optional scenarios while still refusing `failed`, `not_run` or
absent entries. Pass `--require-all-scenarios` when you want strict 14/14
verification after running the optional
[GitHub half](#the-github-repository-half) and submitting an attestation via
`workflow_dispatch`.

---

## Running it

### Prerequisites

- `python3` (standard library only)
- the `gitforgeops` binary on `PATH` (`cargo install --path . --locked`)
- the `ferrum-edge` binary on `PATH`, installed with
  [`install-ferrum-edge.sh`](../../.github/scripts/install-ferrum-edge.sh),
  which checks it against the allowlisted SHA-256 digests

No database is needed: the config store is a SQLite file the run creates and
deletes. The suite uses the approved validator binary as the gateway too, so it
certifies the build this repository already trusts and adds no second
artifact to pin.

The Ferrum Edge v0.9.6 tag source (tagged, never published) contains strong
`ETag` and `If-Match` handling ([source](https://github.com/ferrum-edge/ferrum-edge/blob/v0.9.6/src/admin/preconditions.rs),
[PR 5661](https://github.com/ferrum-edge/ferrum-edge/pull/5661)); that source
sets no minimum version and proves nothing about a released binary. The
`conditional-overwrite` scenario must pass against the exact released build to
qualify it, including the CLI's namespace and credential checks. This
qualification also covers the gateway's backup and consumer representations.
The consumer-verification and coherent replacement scenarios target published
Edge v1.7.0 at `4b510626b22ca87b3625f7d3db5a550a617899a8`, with the exact approved
x86_64 binary recorded in `release/baseline.json`. The release gate requires
automated hosted qualification of the exact client revision against those bytes.
No automated scenario may be skipped to make an older pin pass, and the
published GitHub Release links the certifying lifecycle run.

The Python harness checks its admin and data-plane URLs before use and sends
credentials only over HTTPS or HTTP to literal loopback IPs (`127.0.0.0/8`,
`::1`). It refuses every redirect and ignores environment proxies for plaintext
loopback requests. Both out-of-band admin helpers and traffic probes share
this boundary. HTTP hostnames, including `localhost`, are refused, matching
the CLI's admin transport policy. The external-gateway mode above still uses
`127.0.0.1` and disposable credentials.

### Commands

Scenarios run in sequence and change shared state (one deletes the proxy), so
each deploys what it needs first. That is why any scenario can run alone with
`LIFECYCLE_ONLY`.

```bash
# Everything, sealed into ./lifecycle-result.json
bash tests/lifecycle/run.sh

# One scenario, while you are working on it
LIFECYCLE_ONLY=create-and-route bash tests/lifecycle/run.sh

# Against a gateway you started yourself, with its disposable secrets
FERRUM_ADMIN_JWT_SECRET='<admin secret of that gateway>' \
LIFECYCLE_VIEWER_SECRET='<viewer secret of that gateway>' \
LIFECYCLE_GATEWAY_EXTERNAL=1 LIFECYCLE_ADMIN_PORT=9000 LIFECYCLE_PROXY_PORT=9001 \
  bash tests/lifecycle/run.sh

# Read the result the way the release gate does
python3 .github/scripts/lifecycle_result.py verify \
  --result lifecycle-result.json --revision "$(git rev-parse HEAD)"
```

| Variable | Purpose |
| --- | --- |
| `LIFECYCLE_RESULT` | where to seal the result (default `./lifecycle-result.json`) |
| `GITHUB_SHA` | the full commit SHA the result certifies (default `git rev-parse HEAD`). Outside a git checkout (a source archive) set it, or the runner refuses to start |
| `LIFECYCLE_ONLY` | run one scenario id |
| `LIFECYCLE_ADMIN_PORT` | admin API port (default `18080`) |
| `LIFECYCLE_PROXY_PORT` | data-plane port (default `18081`) — a separate listener |
| `LIFECYCLE_DB_TYPE` / `LIFECYCLE_DB_URL` | config store (default a SQLite file in the throwaway workdir) |
| `LIFECYCLE_GATEWAY_CMD` | how to start the gateway. Left unset, the runner reads the build's own `--help`, picks the first of `serve`/`server`/`run`/`start`/`gateway` it offers, and falls back to the bare binary (a gateway configured entirely through `FERRUM_*`) |
| `LIFECYCLE_GATEWAY_MODE` | `FERRUM_MODE` for the gateway (default `database`) |
| `LIFECYCLE_GATEWAY_EXTERNAL` | do not start a gateway; one is already listening |
| `FERRUM_ADMIN_JWT_SECRET` | with `LIFECYCLE_GATEWAY_EXTERNAL`, that gateway's disposable `FERRUM_ADMIN_JWT_SECRET`, which signs the suite's admin tokens. Without it the runner signs them with a generated secret, and the gateway refuses them. Ignored when the runner starts the gateway |
| `LIFECYCLE_VIEWER_SECRET` | with `LIFECYCLE_GATEWAY_EXTERNAL`, that gateway's disposable `FERRUM_ADMIN_JWT_VIEWER_SECRET` (`edge-contract-copies` reads `GET /config/export` with it) |
| `FERRUM_EDGE_BINARY_PATH` | the `ferrum-edge` binary that the runner starts and records in the result (default `ferrum-edge` on `PATH`). Needed with `LIFECYCLE_GATEWAY_EXTERNAL` too: the runner stops without it. `gitforgeops` does not receive it and validates with `ferrum-edge` from `PATH`, so put the same build there |
| `GITFORGEOPS_BINARY` | the binary under test (default `gitforgeops` on `PATH`) |

If the gateway does not answer `GET /health` within 30 seconds, the run **fails**
and prints the command it used and the subcommands that build offers. It never
falls back to skipping every scenario; a suite that silently certifies nothing
is worse than a red one.

### Cleanup

`run.sh` owns one temporary directory and removes it on exit, including on
failure and `Ctrl-C`. It holds the repository tree, the gateway log, the
credential bundle and the upstream's port file. The same trap stops both
background processes (gateway and upstream).

Only the sealed result file survives a run. It holds no secret: scenario ids,
statuses, one-line details, the revision and the gateway build's digest.

### Disposability is a requirement, not a convenience

Every credential the suite uses (admin JWT signing secret, consumer key, broker
bundle) is generated for the run and destroyed with it. The gateway listens on
loopback only. **Do not point this suite at a real gateway or give it a real
environment's secrets**: several scenarios change resources out of band and
delete managed ones.

---

## Redacted failure evidence

A failing lifecycle run is the most likely place for a live credential to reach
a log: the values are real, and the instinct on failure is to dump everything.
So redaction happens when output is captured, not when it is printed.

- Every `gitforgeops` stdout/stderr the harness captures goes through
  `Harness.redact()`, keyed on the secrets *this run* created.
- Scenario failure details are redacted before they are written into the
  result file.
- `run.sh` strips the admin secret and the consumer key from the gateway log
  before printing its tail on failure.
- The test upstream never echoes a request header and never logs a request
  line.

When you need more than the redacted tail, re-run with
`LIFECYCLE_GATEWAY_EXTERNAL=1` against a gateway whose log you control, and
keep that log off CI.

---

## Injecting failures

`partial-failure-recovery` needs the admin API to misbehave on demand.
[`fault_proxy.py`](fault_proxy.py) is a standard-library reverse proxy the
scenario starts on loopback in front of the real gateway. It forwards every
request unchanged except the ones a fault names, and it never logs a request
line or header (forwarded requests carry the admin token) and records its own
errors by exception type only. The scenario routes only its faulted
`gitforgeops apply` runs through it, under the client's default retry budget,
and judges the outcome from the gateway's rows and the ledger, read directly,
and from the proxy's `(method, path)` log of what the client sent. Each case
starts from `ensure_deployed` and ends with an ordinary re-run that must
converge:

| Case | Injected | Safeguard asserted |
| --- | --- | --- |
| cached view | every `GET /backup` flagged `X-Data-Source: cached` | apply exits 1 naming the cached view; only reads are sent; no row, ownership record or pending-create entry changes |
| refused write | `PUT /upstreams/orders-upstream` answered 500 without forwarding | the independent proxy update and a new upstream are kept, and the failing run records the new upstream's ownership; the namespace's delete is never sent and its ownership record stays; apply exits nonzero |
| committed create, 500 | `POST /upstreams` forwarded, then answered 500 | the authoritative backup proves the exact row live; one POST and one ownership PUT are sent, and the row is recorded and later pruned as managed |
| lost `/batch` answer | a two-row `POST /batch` forwarded, then the connection closed unanswered | both rows are verified live and recorded; one `POST /batch`, one ownership PUT per row and no per-resource create are sent; both are later pruned as managed |
| foreign row | `POST /upstreams` forwarded, another writer changes the row, then the connection closed | `AmbiguousMutation` stops the run: one POST, no write to the row, no ownership claim, and the later proxy write withheld; `diff` reports drift and a re-run recovers |

Nothing is judged until every proxy handler, `after_commit` hooks included,
has finished (`FaultProxy.drain`); the client can exit first. A fault that never
fired, a failing hook, a proxy error or a handler that does not finish then
fails the scenario as a harness failure before the exit code is judged, so a
renamed endpoint or a broken harness cannot produce a vacuous pass. Files a
case added are removed even when it fails, so the next scenario's apply prunes
the rows the ledger owns; shared mode leaves an unowned one in place. Process interruption (SIGKILL, runner loss) and
its ledger recovery stay with `runner-interruption`, which needs the GitHub
half.

---

## Edge contract copies

GitForgeOps carries its own copies of several Edge rules and uses each against
a live gateway. `edge-contract-copies` runs every copy against the gateway
under test. In `lifecycle.yml` that is the pinned release; the
[Edge Main Drift](../../.github/workflows/edge-main-drift.yml) workflow runs
the same suite against Edge `main`, so a change there fails the drift check
before Edge releases it.

| Copy | What the scenario does |
| --- | --- |
| JSON-object rules (`src/config/json_object.rs`) | For every trigger position that must be an object, Edge (`POST /plugins/config`, a `stdout_logging` instance) and `gitforgeops validate` accept the object, and refuse the same values written as the object's positional array: Edge with `400`, gitforgeops with its own "a JSON object" diagnostic. Without the guard the array would build the same trigger, so only the guard can refuse it. |
| Backend scheme normalization (`normalize_proxy_backend_schemes` in `src/config/assembler.rs`) | HTTP-family proxies written to Edge without `backend_scheme` (direct on port 443, direct on port 80, through an upstream, with a `listen_path` and a `listen_port`) diff in sync with the same proxies declared without one, so Edge's derived scheme is GitForgeOps' `https`. Without a scheme, a stream proxy and a proxy with a `listen_path` and a stream-only field are refused by Edge (`400`) and by `gitforgeops validate`; both accept the stream proxy with one. |
| Restore handling (`src/apply/api_target.rs`, `src/http_client.rs`) | `POST /restore` without `?confirm=true`, with a batch-shaped row (conditionally and not) and with a mistyped field answers `400`; a body without `api_specs` while the namespace holds a spec answers `409` with `api_specs_at_risk` and `confirmation_required`. The namespace ETag proves none of them wrote anything. |
| `GET /backup` decode (`BackupSnapshot`, the conditional decode) | After the namespace gets a registry row, `gitforgeops import --from-api` reports no unsupported section, and a `full_replace` apply carries the backup through `POST /restore` and converges. |
| Brokered credentials through pre-apply validation (`src/validate/standin.rs`) | A consumer whose keyauth key, jwt and hmac_auth secrets and basicauth password are all brokered and resolved validates and applies through `gitforgeops` together with a declared `basic_auth` route, and the basicauth password then authenticates through it (a wrong one, or none, is refused). |
| Closed Consumer projection (`src/config_export.rs`) | The same consumer reaches a viewer through `GET /config/export` with every secret fingerprinted and none in plaintext, basicauth omitted and the mtls identity visible. It compares in sync with the viewer secret (exit 6), its fingerprints are in the recorded baseline and verify (exit 0), an out-of-band edit is drift (exit 2), and a jwt secret rotated on the gateway is drift naming `/credentials/jwt/0/secret`. |

`run.sh` starts the gateway with a generated `FERRUM_BASIC_AUTH_HMAC_SECRET`
(basicauth hashing and the `basic_auth` plugin need one) and a generated
`FERRUM_ADMIN_JWT_VIEWER_SECRET`, which it exports to the scenarios as `GITFORGEOPS_LIFECYCLE_VIEWER_SECRET`. With
`LIFECYCLE_GATEWAY_EXTERNAL=1`, pass your gateway's disposable viewer secret as
`LIFECYCLE_VIEWER_SECRET`; without it this scenario fails.

The scenario runs last: the namespace registry row it creates stays for the
rest of the run.

The static half of the same check compares each copy with Edge's
`openapi.yaml` (`tests/unit/edge_main_openapi_tests.rs`): the
`BackupResponse`, `RestoreRequest` and `RestoreResponse` fields, every
`POST /restore` response field and `rollback` / `failure_class` value, the
`error` text for a busy namespace, the
`GET /config/export` envelope and its credential projection. Edge Main Drift
runs it against Edge `main`'s spec, and `lifecycle.yml` against the pinned
release's.

---

## The GitHub-repository half

Five scenarios test GitHub's own controls: environment approvals, state-writer
App permissions, protected-branch ledger writes, scheduling and attribution.
This repository's CI cannot run them, because it has no authority to create
repositories, environments or Apps. You run them against a **disposable
repository** and record the outcomes in the same result file.

See [`github_acceptance.md`](github_acceptance.md) for the procedure. In
short:

```bash
# 1. Create a disposable repository from the template, then:
export GH_TOKEN=$(gh auth token)
python3 .github/scripts/bootstrap_repo_settings.py \
  --repo <you>/gitforgeops-acceptance --state-writer-app-id <id> \
  --environment <env> --reviewer <second-maintainer> \
  --release-tag-bypass <release-actor> --apply

# 2. Work through github_acceptance.md, then record each outcome:
python3 .github/scripts/lifecycle_result.py record \
  --result lifecycle-result.json \
  --scenario scheduling-and-attribution --status passed \
  --detail "run 123456: docs-only merge did not strand the queued apply"

# 3. Re-seal, so the record certifies the upstream revision you tested.
python3 .github/scripts/lifecycle_result.py seal \
  --result lifecycle-result.json \
  --revision <upstream commit> --gateway "<gateway digest>"

# 4. Optional: attach the attestation to a dispatched lifecycle run on the
#    release ref:
gh workflow run lifecycle.yml --ref <release tag or main> \
  -f github_acceptance="$(cat lifecycle-result.json)"
```

The dispatched run merges your outcomes into **only** the scenarios it recorded
as `skipped`, attributed to you. It refuses an attestation sealed for another
revision, for a different gateway build than the one it installs, or more than
72 hours before it runs, and it never overwrites a scenario it ran itself.
Note that automated releases do not require this manual attestation step; it is
available whenever you want full 14/14 attested evidence (verified locally with
`lifecycle_result.py verify --require-all-scenarios`).

Delete the repository, its environments and its App installation when you are
done.

---

## Adding a scenario

A new fail-closed gate in `apply` without a matching scenario here is a
behavior that ships uncertified. When adding one:

1. Add the id and its description to `REQUIRED_SCENARIOS` in
   `.github/scripts/lifecycle_result.py`.
2. Implement it in `scenarios.py` and register it in `SCENARIOS`.
3. Add a row to the table at the top of this file.

`test_lifecycle_result.py` checks that all three agree, so a half-added
scenario fails the build.

The conditional trust fixture is public test material copied verbatim from
`tests/fixtures/test_rsa_public.pem` at Edge owner
`c764084b3b51c3f7ffde268c039688d35e49c553`; it contains no private key.
`conditional-full-replace` seeds a real spec-owned proxy/upstream/plugin graph
and trust bundle, verifies document and trust preservation, and then exercises
client-confirmed spec deletion. These checks must run on the published v1.7.0
release bytes, without skipping old-pin incompatibilities.
