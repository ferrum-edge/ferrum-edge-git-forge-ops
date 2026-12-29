# Credential broker

Credentials never live in the repository. Resource files hold
`${gh-env-secret:...}` placeholders, and the values live in GitHub Environment
Secrets. The [README](../README.md#credential-broker-gh-env-secret-placeholders)
has the overview; this page is the reference. Public identity fields have their
own page: [Credential identities](credential-identities.md).

## Placeholders

```yaml
kind: Consumer
spec:
  id: app-mobile
  credentials:
    keyauth:
      - key: "${gh-env-secret:alloc=generate}"
    jwt:
      - secret: "${gh-env-secret:alloc=generate|len=32}"
```

Syntax: `${gh-env-secret:alloc=<mode>|len=<bytes>}`.

| Option | Meaning |
|---|---|
| `alloc=require` (default) | The value must already be in the bundle; apply fails otherwise. |
| `alloc=generate` | Generate a value on apply if the bundle has none. |
| `alloc=rotate` | Same as `generate` at apply time. Marks the slot as meant for rotation; re-rotation is always an explicit `rotate` run. |
| `len=<16..=256>` | Bytes of entropy for generated values. Default `32`, which encodes to 43 base64url characters. Some secrets need at least `24`; see [What the broker will not generate](#what-the-broker-will-not-generate). |

Placeholders are the only accepted on-disk form for secrets. Before it reads
the bundle, contacts a gateway or allocates anything, `apply` audits the
unresolved document and refuses every error-severity security finding, which
includes any credential secret that is not a valid placeholder (even an
unquoted number such as `key: 12345`). `plan` exits non-zero on the same set,
and the PR comment marks them blocking. The same gate covers plugin-config
leaves classified as secrets or endpoints (even on disabled plugins) and
modeled service-discovery secrets. Only a valid broker placeholder is exempt;
other interpolation syntax or a malformed placeholder is rejected. The escape
hatch is the policy override label, for emergencies only.

## Credential shapes

Ferrum Edge authenticates exactly five credential types. Each is an **array**
of entries, and each entry holds exactly the fields Edge admits (Edge v0.9.21
`Consumer::validate_fields`; `validate`, `plan` and `apply` refuse any other
field with the reason):

| Type | Entry fields | Notes |
|---|---|---|
| `keyauth` | `key` (required) | at least 16 non-whitespace characters, at most 4096 |
| `jwt` | `secret`, and nothing else | at least 32 non-whitespace characters |
| `hmac_auth` | `secret`, and nothing else | at least 32 non-whitespace characters, unique per namespace |
| `mtls_auth` | `identity`, and nothing else | certificate CN / SAN / fingerprint; a public identity, written literally |
| `basicauth` | exactly one of `password` **or** `password_hash` | the login is the consumer's own `username`; the hash form is `hmac_sha256:<64 hex>` |

A `basicauth` entry has no `username`: Edge keys basicauth on the consumer's
`username`. Write the login there.

- **Write the array form.** `GET /backup` returns arrays, so an object form
  (`keyauth: {key: ...}`) would read as drift. Assembly normalizes the object
  form, but the array form is canonical.
- **Unknown types are refused.** Any other `credentials` key (for example
  `api_key` or `basic_auth`) validates on the gateway but is never used for
  authentication, so `validate`, `plan`, `apply` and `import` refuse it,
  naming the consumer, the key and the valid set. Common misspellings get a
  suggestion (`api_key` → `keyauth`, `basic_auth` → `basicauth`).
- **Removal is asymmetric.** Omitting `keyauth`, `jwt`, `hmac_auth` or
  `mtls_auth` deletes the stored entries on the next apply; omitting
  `basicauth` keeps what the gateway has. Write an explicit empty array
  (`keyauth: []`) to clear one of the first four. Either way, retire the
  type's slots from the bundle too, or the change is refused as a
  [slot remap](#entry-position-is-the-slot-identity).

## What the broker will not generate

Plan and apply check these before any GitHub call or secret write:

- A secret for which the gateway requires at least 32 characters or bytes, with
  `len` under 24, the smallest that encodes to 32 ASCII characters: `jwt` and
  `hmac_auth`, and these plugin-config secrets:
  `ai_semantic_cache` `redis_integrity_key`, `ai_transcript_audit`
  `redaction.hash_secret`, `load_testing` `key`, and `oidc_relying_party`
  `session.encryption_secret` and `session.encryption_secret_previous`.
- `basicauth` passwords in **file mode**. A file-mode gateway needs
  `password_hash`, an HMAC under the gateway's own
  `FERRUM_BASIC_AUTH_HMAC_SECRET`, which GitForgeOps does not have. Set the hash
  by hand, or use api mode, where the admin API hashes a plaintext password.
- `basicauth` `password_hash`, in either mode.
- Plugin-config **endpoints** (`ldap_auth.ldap_url`, a `redis_url`, an OIDC
  `discovery_url`, ...). Use `alloc=require` and seed the real endpoint.
- The `routing_key` of a `proxy_alerts` PagerDuty channel that uses PagerDuty's
  own endpoint. PagerDuty issues it (32 hexadecimal characters); use
  `alloc=require` and seed the slot.
- Consul ACL tokens. They are minted by the Consul cluster; use
  `alloc=require` and seed the slot.
- `mtls_auth.identity`. It is refused as a placeholder in every mode, even
  seeded; see
  [Credential identities](credential-identities.md).

A bundle value of `[REDACTED]` is refused: that is what `GET /consumers/...`
returns, so the bundle was seeded from the wrong endpoint. Re-seed from
`GET /backup` or rotate the slot.

A Consumer credential secret whose bundle value is placeholder text is refused
too: a value equal to the placeholder committed at that slot, or any value in
the `${gh-env-secret:…}` grammar. The check trims surrounding whitespace before
matching, recognizes the prefix without regard to ASCII letter case, and also
refuses a trimmed value that starts with the prefix but has no closing `}`.
Such text is known from the repository and has almost no entropy, so it can
never be a live credential. Every command that reads Consumer slots from the
bundle refuses it (`validate`, `plan`, `diff`, `review`, `apply`,
`export --materialize` and `rotate`, which also checks the Consumer's other
slots). The error names the slot and the reason, never the value. Re-seed the
slot with the real secret or rotate it. This is the one exception to the rule
that a supplied value counts as resolved whatever its bytes spell;
plugin-config and service-discovery slots keep that rule.

## Slot names

Slot names are derived from `(namespace, id, path)`; you never write them.
The path runs from the credential type to the placeholder. Index 0 of a
credential array is omitted:

```text
keyauth: [{key: K}]              ->  ferrum/app-mobile/keyauth/key
keyauth: [{key: K}, {key: K2}]   ->  ferrum/app-mobile/keyauth/key
                                     ferrum/app-mobile/keyauth/[1]/key
jwt:     [{secret: S}]           ->  ferrum/app-mobile/jwt/secret
```

`gitforgeops rotate --credential` takes the same
path: `keyauth/key`, `jwt/secret`, `hmac_auth/secret`, `basicauth/password`, or
`keyauth/[1]/key`. Renaming a consumer gives it new slots.

Secrets outside `Consumer.credentials` get a reserved `@` segment:

```text
PluginConfig.config leaf     ->  <ns>/<plugin-id>/@plugin/<plugin_name>/config/<path>
                                 ferrum/ldap/@plugin/ldap_auth/config/ldap_url
PluginConfig.trigger operand ->  <ns>/<plugin-id>/@plugin/<plugin_name>/trigger/<path>
                                 ferrum/waf/@plugin/waf/trigger/when/not/match/header/value/exact/[0]
Upstream.service_discovery   ->  <ns>/<upstream-id>/@service-discovery/<path>
                                 ferrum/orders/@service-discovery/consul/token
Proxy backend TLS client key ->  <ns>/<proxy-id>/@proxy/backend_tls_client_key_path
Upstream backend TLS client key -> <ns>/<upstream-id>/@upstream/backend_tls_client_key_path
```

Plugin-config and trigger array paths keep every index, including `[0]`.

A plugin `trigger` is brokered operand by operand. The values a `header`,
`query` or `cookie` predicate compares (`value.exact[]`, `value.prefix[]`,
`value.regex`) are what a client sends to make the plugin run or skip, so
Ferrum Edge withholds every one of them, whatever its length, and so does
GitForgeOps: `import` captures it, `diff` and `plan` show it as `[REDACTED]`
inside an otherwise readable trigger, and a committed literal is a blocking
finding. Validator output and the review comment are scrubbed of every
operand of at least 8 bytes; while the document holds a shorter literal
operand, validator output is withheld outright. A trigger that does not decode is reported by field and
expected shape only, never with the decoder's quote of the value. A brokered operand must be at least 8 bytes,
because a shorter value cannot be removed from free text: `import` still
captures a short one (and names its slot), but resolution refuses it until
the slot is re-seeded with a longer operand and the clients sending it are
updated. A slot seeded with placeholder text is refused the same way as a
Consumer secret's. Field names, `presence`, `multi_value`, `case_insensitive`, the tree
(`all`, `any`, `not`) and every other predicate (`path`, `method`, `host`,
`sni`, `protocol`, `source_cidr`, `namespace`, `proxy_id`, `listen_port`,
`consumer`, `external_identity`, `external_identity_authority`,
`auth_method`, `spiffe_id`) stay literal and reviewable; a
placeholder in one of them is refused, because it has no slot and would reach
the gateway as text, and `import` refuses a live trigger that has one.
`import --from-api`, and file import of an Edge `/backup` document (one with
its `ferrum_version` / `exported_at` / `source` / `counts` envelope), also
refuse a live operand that spells placeholder text (it is live data, not a
declaration); a GitForgeOps export keeps such a string as the placeholder it
is. Trigger
slots belong to the plugin's type like its config slots, so the type-change
check below covers them too. Retiring a trigger operand means removing its
list, predicate or branch (Edge refuses an empty list), so a stored trigger
slot whose operand path the trigger no longer has is refused as a slot remap:
remove
it from the bundle, or re-adding an operand at that path would resurrect the
retired value.

A plugin-config slot names the plugin type as well as its id, because what a
config path means, and where the plugin sends it, depends on the type (the
same `headers.*` path is a secret for more than one plugin, and some of them
send it to an endpoint their own config names). Changing a plugin's
`plugin_name` while keeping its id therefore gives it new slots: the previous
type's stored values are never resolved into it. See
[Entry position is the slot identity](#entry-position-is-the-slot-identity)
for what happens to the old values.

Bundle keys in the earlier type-less form (`<ns>/<plugin-id>/@plugin-config/config/<path>`)
are never read. A declared plugin with the same id refuses on them. If a value
was issued for the plugin's current type, copy it to the typed slot. In every
case, remove the old key.

Service discovery is brokered leaf by leaf. The only modeled secret is the
Consul ACL token. `consul.address`, `service_name`, `datacenter` and `tag`
stay readable for review and are checked by the `allowed_backend_domains`
policy. `dns_sd`, `kubernetes` and `mesh` discovery hold no secrets. The Consul
token is otherwise treated like a consumer credential: `import` captures it,
`diff` prints `[REDACTED]`, validator output is scrubbed, and a committed
literal is a blocking finding. `consul.address` must not carry URL
credentials (`https://user:password@host`): a committed one is a blocking
finding, `import` refuses a gateway whose address has them rather than writing
them to the tree, `diff` shows such a live address as
`https://[REDACTED]@host`, and validator output is scrubbed of them. Put a Consul ACL token in `consul.token` instead.

TLS private keys are brokered when they are inline. Ferrum Edge reads a TLS
source field as inline PEM when it starts with `-----BEGIN `, so
`backend_tls_client_key_path` on a Proxy or Upstream, `udp_logging`
`dtls_key_path` and `mesh_route_dispatch`
`rules[].destination.backend_tls.client_key_path` can hold the key itself.
Inline key material is detected the way Edge detects it: a PEM block whose
label names a private key, anywhere in the value, or any PEM armour or control
character in a private-key field. A filesystem path
(`/etc/ferrum/tls/client.key`), a provider URI (`vault://`, `k8s://`) or a
placeholder is a reference and stays literal everywhere. Private-key fields in
plugin config are located by schema, so a header or map entry that happens to
be named `private_key` keeps its ordinary handling.

- `import` moves an inline key into the credential import bundle and writes
  `${gh-env-secret:alloc=require}`: Proxy and Upstream keys under the slots
  above, plugin-config keys under their `@plugin` slot. A bare key in another
  plugin string (for example inside `ai_federation`
  `google_service_account_json`) is brokered the same way.
- A private key in a certificate or CA field (including `mtls_auth` issuer CAs
  and `soap_ws_security` trusted certificates), a certificate-plus-key bundle
  outside a private-key field, or a key in a PluginConfig's undeclared
  top-level field (even an acknowledged one) is never brokered: the value also
  holds a certificate that must stay reviewable, or the field is unmodeled. `import` refuses it, naming the
  resource and field, and no plaintext allowance applies. Remove the key block
  from that field on the gateway and re-run. Edge's backend and DTLS
  certificate loaders read only the certificate records there, and some fields
  (`mtls_auth` `ca_certificate_pem`) reject any extra record, so the key block
  is not needed.
- `import` also refuses `[REDACTED]` in a TLS material field: the backup was
  read through a redacting endpoint.
- A committed inline key, in any of these places, is a blocking finding.
- `diff`, `plan` and the review comment print `[REDACTED]` for the key and keep
  paths visible. A live key file or provider URI is compared even when the
  repository's brokered key is unresolved. Validator output and everything the
  CLI displays are scrubbed of the key, including its LF and CRLF spellings
  and each encoded body line; because a PEM block is multi-line, validator
  diagnostics are withheld while one is resolved.
- The broker never generates a TLS key: `alloc=generate` or `alloc=rotate`
  is refused when the slot has no value, because the key must match the
  configured certificate (an existing seed is reused under either label).
  Seed the slot with the PEM key. A seed is
  checked like a literal: placeholder text at a key slot, or a
  certificate-plus-key bundle seeded for a certificate field or an ordinary
  plugin string, is refused, naming the slot but never the value. A
  declaration at a key field that starts with `${gh-env-secret:` but does not
  parse (a missing `}`, say) is refused too, since Edge would read it as a
  file path. A `PUBLIC KEY` record after a signing key (`client_auth`
  `private_key_pem`) does not make a bundle; only certificate records do.
- Where a key is unresolved (no bundle, or file-mode `apply`, which validates
  the publication document), the validator gets a PEM-shaped stand-in. Edge
  parses an inline Proxy, Upstream or `mesh_route_dispatch` key but does not
  pair it with the certificate, so that validates. `udp_logging` pairs its
  DTLS key with `dtls_cert_path`, which no stand-in can satisfy, so when DTLS
  is enabled and `dtls_cert_path` is a non-empty string the validation copy
  omits both and Edge validates the rest of the plugin with an ephemeral
  identity; otherwise the declared shape reaches Edge's own checks. The real pair is validated wherever the bundle is
  loaded (`validate`, `plan`, `review`).

Everything the CLI displays is scrubbed too: stdout, stderr, JSON output,
the final `Error:` line and the review comment. Every value a run resolves
or rotates in, the secrets of every live snapshot it reads or restore it
sends, complete consumer verification evidence (including preserved rotation
siblings), authorized traffic-probe credentials, every admin JWT it sends (a
client mints one and reuses it until it has less than five minutes, at most
half its TTL, left, by both the wall clock and a monotonic clock, rechecked
before every retry), and
the GitHub tokens and admin JWT secrets it reads from the environment become
`[REDACTED]`, as do their base64, percent, JSON-escaped and single-quoted
spellings, and the review
formatter's CRLF-to-one-space and Markdown-escaped spellings. A `Bearer`
credential or a JWT or GitHub token is also redacted by its shape. A line that
still holds an 8-byte run of one (also after decoding escapes, percent-encoding
or HTML references) is withheld, unless that run is also public text: the scrubbed
configuration or the tool's own messages. Text a gateway or GitHub sends
back is withheld while any registered value is not safely scrubbable (the
validator-output rule above). Decisions read responses as received; only the
displayed copy is scrubbed. Age-encrypted deliveries are written byte for
byte.

**Fail-closed admission.** Live credentials, plugin-config fields a schema
rule declares (secrets, endpoints, and Kafka producer properties named like a
credential), modeled service-discovery secrets and
authorized traffic-probe credentials must be at least 8 bytes, just like
brokered values. A short one refuses the run when its snapshot or complete
consumer verification evidence is admitted, before it can authorize a write or
rotation delivery; the refusal names the resource and field path (for example
`Consumer ferrum/app credentials.keyauth[0].key`), never the value; a location
that repeats any credential in the same snapshot is withheld. An empty
live leaf has nothing to protect and is skipped. A short live value that only
the key-name heuristics flag (a header-map value, a Kafka producer property not named like a
credential, a custom plugin's secret-looking field) may be an ordinary setting: it is not registered and
does not refuse the run. Operator-chosen values Ferrum Edge redacts without
requiring them to be secret (a `request_transformer` rule value, a
`mesh_route_dispatch` request-transform value or match operand, a `ws_logging`
custom header or any other plugin header map (`otel_tracing`, `opa`,
`ai_transcript_audit`, `http_logging`, `loki_logging` and `proxy_alerts`
headers, an `ai_tool_governor` approval header or `mcp_gateway` server
header), a `fault_injection` or `response_mock` match condition, a `waf`
custom-rule or override header condition, the `request_termination` and
`transaction_debugger` selector header values) are never refused
either. One of at least 8 bytes is brokered on import, protected, and blocks
apply as a literal; a shorter one is an ordinary setting that stays literal.
So is a header or query `request_transformer` rule value that is exactly one of
Ferrum Edge's request variables (`$(consumer.username)`, `$(client_ip)`,
`$(request_id)`, `$(header.<name>)`, `$(query.<name>)`): the gateway fills it in
per request. With any other text around it, or with a credential-like source
name, the value is treated as a secret as before.
When such a short value's header, parameter or field name looks like a
credential (`authorization`, a name ending in `token` or `key`), whether the
name is its map key or a sibling field such as a `request_transformer` rule's
`key`, `import` names it in a warning notice and the security audit (`plan`,
`review`, `apply`; not `validate`) reports a non-blocking warning, because it
cannot be brokered or redacted. `api_chargeback_sink` ClickHouse insert query
parameters are not brokered: Ferrum Edge refuses credential-named keys there,
so an ordinary key's value is a ClickHouse setting and stays literal and
ungated. A repository or backup file can still hold a credential-named key
(file import does not run Edge's validation), so each key is checked against
the key-name heuristics and every name Edge refuses (`user`, `password`,
`access_token`, `session_id`, anything containing `token`, `secret`,
`credential`, `passwd` or `api_key`), plus `pwd`, `pass`, `auth`, `sig` and
`signature`. A value under such a key, long or short, needs
`--allow-plaintext-plugin-config` on import and blocks apply as a literal
secret. A short probe value refuses projection/header
resolution, before any probe request. Admission also refuses a value whose
review formatter spelling falls below 8 bytes after CRLF collapse or trimming,
rather than admitting a short spelling that would suppress ordinary prose. A
live leaf that equals `${gh-env-secret:...}` is a real credential and is
registered without the repository-placeholder exemption.
Credential identities (`mtls_auth.identity`, and the consumer's own
`username`) remain non-secret. Unresolved placeholders and short non-secret settings declared in
resource YAML retain their existing policy; reserved broker sentinels remain
refused.

A short bundle value is refused when its slot is resolved. A shorter non-empty
`GH_TOKEN`, `GITHUB_TOKEN`, `FERRUM_GH_PROVISIONER_TOKEN`,
`FERRUM_ADMIN_JWT_SECRET` or `FERRUM_ADMIN_JWT_VIEWER_SECRET` stops the CLI
at startup. Errors identify the source (a live/probe credential, slot or
variable), never the value. Generated values (`alloc=generate`, `len` 16 or
more) always meet the minimum; keep short non-secret settings such as
`mode: dry_run` in resource YAML.

All sources share one cumulative registration budget for the entire run.
Repeated values, including values seen in multiple snapshots or sent through
different paths, are counted once; no registered value or token is evicted.
The 128 MiB accounting budget charges each unique value what its spellings
and fragment indexes actually hold (a few KiB for a 43-byte API key, about
40 KiB for a 300-byte JWT), and a value's worst case must fit before they are
built, so an oversized value is refused without allocating them. Thousands of
live credentials and over a thousand distinct admin JWTs fit. Oversized values
or a cumulative overflow refuse the run with a secret-free error instead of
silently dropping protection. Subsequent admissions fail, and diagnostics are
replaced by that refusal, even if a reporting command would otherwise continue
after a failed live read.

A credential bundle value must be a JSON string. Any other JSON value (an
unquoted number, say) is refused with an error naming the shard, slot and JSON
type, never the value. A repeated object member inside such a value is
refused without naming the member.

## Entry position is the slot identity

Only an entry's **index** goes into its slot name. For a credential type with
more than one entry, list order therefore decides who gets which stored value:

```text
before:  keyauth: [{key: A}, {key: B}]      A -> ferrum/app/keyauth/key
                                            B -> ferrum/app/keyauth/[1]/key

delete the first entry:
after:   keyauth: [{key: B}]                B -> ferrum/app/keyauth/key   <-- A's stored value
```

The credential you meant to retire stays live under B, and `[1]` is orphaned
in the bundle, ready to be handed to the next entry added there.

What GitForgeOps does about it:

| Situation | Result |
|---|---|
| A brokered array has more than one entry | Warning (a reorder cannot be detected from the document). |
| The bundle holds a slot at an index the array no longer has (a shrink, including deleting the last entry) | **Refused.** |
| A credential type was dropped from a Consumer while its slot is still in the bundle | **Refused.** |
| The bundle holds a slot of a different plugin type (or the type-less form) under a declared plugin's id | **Refused.** The value is never resolved into the plugin, even when the refusal is accepted. |
| The ledger records a Consumer as applied, it is no longer declared, and its slots are still in the bundle | **Refused** (only in runs that load that whole namespace). |
| A Consumer the ledger does not record resolves an `alloc=generate`/`alloc=rotate` value already in the bundle | **Refused** (the value may belong to a retired Consumer with a reused id). |

Refusals stop `apply`, `export --materialize` and `rotate`; `plan` prints a
`Credential Slot Remaps` section and exits non-zero; the PR comment shows them
as blocking. Messages name slots, never values. The ledger-backed checks (the
last two rows) run in `plan`, `review`, `apply` and `export --materialize`;
`rotate` requires a managed Consumer in shared mode; exclusive scope is checked too.

The revived-slot check exempts `alloc=require`, and exempts a slot recorded by
a failed apply only when its retry has the same triggering revision
(`GITFORGEOPS_ALLOCATION_REVISION` in the bundled workflow, otherwise the
checked-out commit) and the same recipient. `apply` records each allocated slot
as soon as its bundle shard reaches GitHub, so a retry reuses delivered values.
Until that retry completes, `plan` and `review` runs without
`GITFORGEOPS_ACTOR` report those slots as refusals.

Plugin-config arrays get the same shrink refusal and multi-entry warning
(`ferrum/oidc/@plugin/oidc_relying_party/config/providers/[1]/client_auth/client_secret`).
`rotate` does not publish plugin configs, so the remedy there is to reseed and
retire slots in the bundle. The same applies to a plugin type change: seed the
values the new type needs under its own slots and remove the old type's keys,
keeping every other slot. Changing the type back later would otherwise
resurrect a value nobody reviewed for that plugin.

### Retiring or shifting entries safely

To delete the **last** entry:

1. Rotate its slot while it is still declared.
2. Revoke the old credential wherever it was issued.
3. Remove the entry from the YAML and its slot key from the bundle, keeping
   every other slot. Merge.

To delete an entry that shifts later entries (A from `[A, B]`):

1. Rotate each surviving entry at its current index (rotate B at `[1]`).
2. In the private bundle, move B's rotated value from
   `ferrum/app/keyauth/[1]/key` to `ferrum/app/keyauth/key`, and remove the
   vacated keys. For a sharded bundle, edit only the affected shard and update
   only its secret.
3. Remove A from the YAML and merge.

Rotation replaces a value and sends it to the gateway, but it does not remove
bundle keys or revoke anything at an external issuer.

`--allow-credential-slot-remap` downgrades these refusals to warnings for one
CLI run (`plan`, `apply`, `export --materialize`, `rotate`), for a deliberate
reassignment. There is no environment variable for it, and the bundled apply
workflow never passes it. After accepting a deletion with the flag, retire the
slot before re-adding the type. Accepting a plugin type change never resolves
the old type's value into the plugin; it only lets the run proceed. An environment whose ledger is missing, or does
not record Consumers the bundle already serves through `alloc=generate`, is
refused until the slots are retired or accepted once with the flag.

## Storage

Values live in JSON bundles, one GitHub Environment Secret each:
`FERRUM_CREDS_BUNDLE`, `FERRUM_CREDS_BUNDLE_1`, ... `FERRUM_CREDS_BUNDLE_15`.

- Each bundle is `{ "<slot>": "<value>", ... }`.
- A bundle is sharded by a deterministic hash once it nears 40 KiB (GitHub's
  secret limit is 48 KB). That is roughly 440 slots per bundle and about 7,000
  per environment.
- `MAX_BUNDLE_SHARDS` is 16. `import`, `apply` and `rotate` refuse to create a
  17th shard.
- The prefix is reserved. When a bundle file is loaded, only the canonical
  spellings `FERRUM_CREDS_BUNDLE` and `FERRUM_CREDS_BUNDLE_<N>` are accepted;
  a name such as `FERRUM_CREDS_BUNDLE_01` would alias a shard and fails.
- The workflows load only the 16 names above. The CLI reading a local bundle
  file also accepts a higher shard number (so a repository that allocated
  beyond an older ceiling keeps resolving), which means a slot placed in, say,
  `FERRUM_CREDS_BUNDLE_16` resolves in a local `plan` but is missing in CI.
  When you assemble shards by hand, use only the names above.

### Loading bundles in workflows

`apply-on-merge.yml`, `materialize-file.yml` and `rotate.yml` bind every
bundle secret **by name** in their "Load credential bundles" step, rather than
reading the whole secrets context:

```yaml
env:
  FERRUM_CREDS_BUNDLE: ${{ secrets.FERRUM_CREDS_BUNDLE }}
  FERRUM_CREDS_BUNDLE_1: ${{ secrets.FERRUM_CREDS_BUNDLE_1 }}
  # ... through FERRUM_CREDS_BUNDLE_15
```

`.github/scripts/credential_bundles.py` validates them (blank means unset;
every value must be a JSON object of string slots to string values; an
out-of-range name is an error) and writes them to a fresh mode-0600 file under
`$RUNNER_TEMP`, exported as `FERRUM_CREDS_JSON_FILE`. Nothing reaches the log.
The binary also accepts inline `FERRUM_CREDS_JSON` for small local tests.

To add capacity, raise `MAX_BUNDLE_SHARDS` in both `src/secrets/bundle.rs`
and `.github/scripts/credential_bundles.py`, and add the matching
`FERRUM_CREDS_BUNDLE_<N>` bindings to those workflows.
`check_supply_chain.py` fails the build if they disagree.

## Allocation and delivery

On apply, each `alloc=generate` (or first-time `alloc=rotate`) slot with no
value is allocated:

1. Generate `len` random bytes (default 32) from the OS CSPRNG, encoded as
   base64url without padding, and reserve each value's shard. No network
   access yet.
2. If a recipient is configured, find their first age-compatible SSH key
   (Ed25519 or RSA) from `GET /users/{login}/keys`, 100 keys per page, at most
   20 pages. This lookup runs once per apply. It authenticates with the
   workflow's `GITHUB_TOKEN` when one is set (the bundled workflows bind it;
   in `apply-on-merge.yml` it is the job token that also posts the delivery
   comment, so it carries `pull-requests: write`, and it is sent only to
   GitHub's own key endpoint), never with the provisioner token; without one it is anonymous, and
   GitHub's anonymous limit of 60 requests per hour is shared by every process
   behind the same egress IP. A token GitHub refuses (401, or a 403 that is not
   a rate limit) falls back to the anonymous lookup, and an exhausted rate
   limit is reported with when to retry. Encrypt each new value locally
   with age to that key and hold the ciphertext; nothing is posted yet. An
   incomplete search, a recipient with no compatible key or an encryption
   error aborts here, before any secret is written. With no recipient, this
   step is skipped and no delivery ciphertext is created.
3. Fetch the environment's public key
   (`GET /repos/{repo}/environments/{env}/secrets/public-key`).
4. Seal each updated shard with libsodium `crypto_box_seal` and `PUT` it to
   `FERRUM_CREDS_BUNDLE[_N]`, one PUT per shard.
5. Journal the committed slots, then surface the ciphertext computed in step 2
   as a PR comment (stdout when there is no PR or the post fails). Slots
   without a recipient are listed as not delivered. The recipient decrypts
   locally.

A failure in steps 1–3 writes nothing and delivers nothing; the next apply
starts over. If a shard PUT fails partway through the batch:

- Shards whose PUT was confirmed are journaled and their ciphertext is still
  surfaced.
- Shards after the failed one were never attempted. They are not journaled or
  delivered, and the next apply allocates them afresh.
- The failed PUT itself is ambiguous: an error, such as a lost response, does
  not prove GitHub did not store the shard. Its slots are neither journaled nor
  delivered, yet the bundle may already hold their new values. The next apply
  may then refuse a slot as a revived value, or, for a Consumer the state
  ledger already manages, publish a value nobody received. To recover, retire
  the suspect slot from the credential bundle, then re-run an apply with a
  recipient configured so a fresh value is allocated and delivered. `rotate`
  is not a general fix here: it needs a Consumer that is already applied (and
  owned, in shared mode), and its target must match the old bundle value when
  directly comparable (see [Rotation](#rotation)). An ambiguous PUT can leave
  the bundle ahead of the gateway, so for those credential types rotation can
  refuse until that is reconciled.

If journaling fails after every PUT succeeds, the ciphertext is still surfaced
before the error is reported.

The recipient is the merged PR's author (`GITFORGEOPS_ACTOR` in the bundled
workflow). A recipient must be a valid GitHub login; a set but blank
`GITFORGEOPS_ACTOR` is a configuration error, not "no recipient".

Allocation needs `FERRUM_GH_PROVISIONER_TOKEN` (a GitHub App installation
token, preferred, or a fine-grained PAT with `Secrets: write` and
`Environments: write`) and `GITHUB_REPOSITORY`. `plan` reports each missing one
as a blocker when allocation is pending.

## Rotation

Run **Actions → GitForgeOps Rotate Credential** (`rotate.yml`) with an
environment, consumer, credential path and optional namespace (default
`ferrum`). It generates a new value, writes the environment secret, delivers
the value age-encrypted to whoever started the workflow, and pushes the updated
stored Consumer to the Admin API with its row `If-Match`. It shares the
environment's apply concurrency group.

The age ciphertext is computed before the environment secret is written: a
recipient with no compatible SSH key, or a failed key search, refuses the
rotation with the secret unchanged. The ciphertext is printed only after the
write succeeds and before the gateway push, so a failed push leaves the
recipient holding the new value. Without `--recipient`, no ciphertext is
created.

The CLI equivalent is
`gitforgeops rotate --consumer ID --credential PATH [--namespace NS] [--recipient LOGIN]`.
Without `--namespace`, the environment's `namespace_filter`, then
`FERRUM_NAMESPACE`, then `ferrum` is used.

Rules:

- Only Consumer `keyauth/key`, `jwt/secret`, `hmac_auth/secret` and api-mode
  `basicauth/password` (including indexed entries) can be rotated. Hashes,
  identities, unknown fields and `@plugin` / `@service-discovery` /
  `@proxy` / `@upstream` slots are refused before anything is written.
- Rotation is refused in file mode; use materialization instead.
- The target must be a placeholder on a declared Consumer in the namespace,
  and its sibling slots must already resolve.
- A literal secret anywhere on the declared Consumer refuses rotation. An `apply`
  override does not carry over. Broker the literal with `alloc=require`, seed it
  and apply first.

Before any broker write, rotation establishes writable health (`GET /health` must
report `admin_writes_enabled: true`; a minimal-tier body without it refuses, see
[Namespace-scoped admin tokens](reference.md#namespace-scoped-admin-tokens)), repository ownership,
complete authoritative verification and representability of the stored row. The
current target must match an available old bundle value when directly comparable;
Basic's gateway-keyed HMAC remains opaque. Without an old target value, the
complete stored row establishes the baseline; no plaintext equality is inferred.
Unsupported legacy or hidden fields that the server would canonicalize away refuse
before delivery. Publication changes only the authorized
credential leaf in the complete stored row, preserving unrelated entries and custom
credentials, and uses the original row token. A conditional refusal after delivery
is recoverable broker/gateway divergence: completion is not recorded, and a fresh
apply can reconcile. No unconditional rotation or dedicated credential-deletion
shortcut is used.

For externally issued secrets (a Consul token, a precomputed password hash),
mint the replacement at the source, reseed the existing slot keeping every
other bundle entry, then run `apply`.

## File mode

A file-mode gateway reads one assembled YAML at boot. Committing it with
credentials inlined would defeat the broker, so file mode has two stages.

**1. Placeholder assembly (every merge).** `apply-on-merge.yml` runs
`gitforgeops apply --auto-approve` with `FERRUM_GATEWAY_MODE=file`,
`FERRUM_FILE_OUTPUT_PATH=assembled/<env>.yaml` and
`FERRUM_MESH_FILE_OUTPUT_PATH=assembled/<env>-mesh.yaml`. The file is written
before allocation, so it keeps the placeholders and is safe to commit. The same
run can still allocate and deliver credentials and update the ledger.

Both files are written atomically (temp file, `fsync`, `rename`). The gateway
document carries a `resource_counts` seal that the gateway checks, so a
truncated file fails loudly.

**2. Materialization (on demand).** Run **Actions → GitForgeOps Materialize
File** (`materialize-file.yml`) with an environment. Bound to that GitHub
Environment, it runs:

```bash
gitforgeops export --materialize --encrypt-to "$ACTOR" --output out/assembled-<env>.age
```

which:

- refuses anything `apply`'s security gate refuses, such as a committed
  literal credential (an `apply` override does not carry over);
- replaces placeholders with bundle values, byte for byte;
- refuses if any slot has no value (run `apply` first);
- age-encrypts the whole document to the actor's GitHub SSH key.

The `.age` file (and the placeholder-free mesh document, if any) is uploaded
as an artifact with **1-day retention**. Decrypt it locally:

```bash
age -d -i ~/.ssh/id_ed25519 < assembled-production.age > assembled.yaml
```

Access is controlled by the environment's protection rules. If the actor has
no compatible SSH key on GitHub, materialization fails and points to
<https://github.com/settings/keys>. The key lookup uses the workflow's
read-only `GITHUB_TOKEN`, as allocation uses the apply job's; run by hand, set `GITHUB_TOKEN`
to avoid the anonymous rate limit.

### Supported hosts

A production file-mode gateway, and wherever its materialized document is
written, runs on **Linux**. macOS is a development host. Windows is not
supported for file-mode publication: no mode is applied to the gateway
document there, and private outputs are refused before writing.

Publication protects a document with POSIX mode bits only: `0640` for a new
gateway document (an existing file's owner and group bits are kept, `other`
is always cleared) and `0600` for private outputs. GitForgeOps neither strips
nor checks ACLs. An ACL the destination directory passes to new files can
grant access the mode bits do not show:

- **Linux:** a default ACL (`setfacl -d`, shown by `getfacl` as `default:`
  entries) is copied onto the temporary file. A named-user or named-group
  entry then reads through the ACL mask that `0640` sets to `r--`.
- **macOS:** an inheritable entry (for example `everyone allow read`, shown by
  `ls -le`) is applied to every new file.

Publish only into a directory with no default or inheritable ACL entries, and
keep it that way. On macOS, never hold a materialized document carrying
production credentials.

## Audit trail

`.state/<env>.json` records, per slot: `last_rotated`, `delivered_to`,
`delivered_run_id`, and for slots `apply` allocated, `allocation_commit` and
`allocation_recipient` (cleared by `rotate`). CI commits the ledger, so
`git log .state/<env>.json` is the delivery history. The ledger never stores
plaintext credentials, gateway `password_hash` values, or unkeyed credential
hashes; for API-mode Consumer `basicauth[].password` entries it stores only a
non-secret domain-separated `HMAC-SHA256` binding keyed by the gateway's stored
`password_hash` so admin comparisons can detect reseeds and out-of-band gateway
edits without reading `FERRUM_BASIC_AUTH_HMAC_SECRET`.
