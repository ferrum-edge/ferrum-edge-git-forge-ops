use std::collections::BTreeMap;

use base64::Engine;
use rand::Rng;
use reqwest::Client;

use crate::config::GatewayMode;

use super::bundle::{
    merge_bundles, reserve_shard, serialize_bundle, shard_secret_name, CredentialBundle, ShardSizes,
};
use super::delivery::{discover_recipient_at, DeliveryResult};
use super::github_api::{fetch_public_key_at, put_environment_secret_at, DEFAULT_GITHUB_API_BASE};
use super::placeholder::PlaceholderAlloc;
use super::resolver::{
    check_generation_allowed, credential_type_from_slot, current_gateway_mode, ResolveReport,
    ResolveResult, SlotStatus, MAX_CREDENTIAL_VALUE_CHARS, MIN32_CREDENTIAL_TYPES,
    REDACTED_SENTINEL,
};

#[derive(Debug, Clone)]
pub struct AllocatedSlot {
    pub slot: String,
    pub shard: u32,
    pub value: String,
    pub alloc: PlaceholderAlloc,
    pub delivered: Option<DeliveryResult>,
}

#[derive(Debug, Clone, Default)]
pub struct AllocateOutcome {
    pub allocated: Vec<AllocatedSlot>,
    pub shard_count: u32,
}

/// Failure result from `allocate_and_deliver` that still carries any already-
/// committed slots (their shards were successfully PUT to GitHub before the
/// failure). Callers surface `partial.allocated` so recipients can decrypt
/// their credentials even though later shards failed.
#[derive(Debug)]
pub struct AllocationFailure {
    pub source: Box<crate::error::Error>,
    pub partial: AllocateOutcome,
}

impl AllocationFailure {
    fn with_partial(source: crate::error::Error, partial: AllocateOutcome) -> Self {
        Self {
            source: Box::new(source),
            partial,
        }
    }
}

impl std::fmt::Display for AllocationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for AllocationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl From<crate::error::Error> for AllocationFailure {
    fn from(source: crate::error::Error) -> Self {
        Self::with_partial(source, AllocateOutcome::default())
    }
}

/// Generate + publish any slots that need allocation (first-apply
/// `alloc=generate` or first-apply `alloc=rotate`), and deliver new values to
/// the PR author via age encryption.
///
/// Two-phase for partial-failure safety:
///   1. Plan: assign each candidate to a shard, generate its value, and
///      encrypt the delivery ciphertext. No GitHub writes yet. Fails
///      cleanly if delivery fails or shard cap is exceeded — `shards` is
///      left unchanged.
///   2. Commit: for each target shard, PUT the updated bundle to GitHub.
///      Only on a successful PUT do we mutate `shards` and record the
///      slot in `outcome.allocated`. If a shard PUT fails, earlier
///      shards are already committed (their GitHub Env Secret reflects
///      the new values) and their ciphertexts are in the returned
///      `AllocationFailure::partial`. Subsequent shards are dropped —
///      those recipients would have a ciphertext the gateway never saw,
///      which is worse than no ciphertext (next apply reallocates and
///      redelivers).
///
/// Callers must surface `partial.allocated` before propagating the
/// error — otherwise recipients whose shards DID commit lose their
/// decryption material.
///
/// `discovery_token` authenticates the recipient's SSH-key lookup: pass the
/// read-only `GITHUB_TOKEN`, never `provisioner_token`. `None` looks the key
/// up anonymously.
#[allow(clippy::too_many_arguments)]
pub async fn allocate_and_deliver(
    client: &Client,
    repo: &str,
    environment: &str,
    provisioner_token: &str,
    pr_author: Option<&str>,
    discovery_token: Option<&str>,
    report: &ResolveReport,
    shards: &mut BTreeMap<u32, CredentialBundle>,
    shard_count: &mut u32,
) -> Result<AllocateOutcome, AllocationFailure> {
    allocate_and_deliver_at(
        client,
        DEFAULT_GITHUB_API_BASE,
        repo,
        environment,
        provisioner_token,
        pr_author,
        discovery_token,
        report,
        shards,
        shard_count,
    )
    .await
}

/// [`allocate_and_deliver`] against an explicit GitHub API origin.
///
/// Production callers use [`allocate_and_deliver`], which pins
/// [`DEFAULT_GITHUB_API_BASE`]. Tests inject an in-process loopback origin.
#[allow(clippy::too_many_arguments)]
pub async fn allocate_and_deliver_at(
    client: &Client,
    api_base: &str,
    repo: &str,
    environment: &str,
    provisioner_token: &str,
    pr_author: Option<&str>,
    discovery_token: Option<&str>,
    report: &ResolveReport,
    shards: &mut BTreeMap<u32, CredentialBundle>,
    shard_count: &mut u32,
) -> Result<AllocateOutcome, AllocationFailure> {
    let mut outcome = AllocateOutcome::default();

    let candidates: Vec<&ResolveResult> = report
        .results
        .iter()
        .filter(|r| matches!(r.status, SlotStatus::NeedsAllocation))
        .collect();

    if candidates.is_empty() {
        outcome.shard_count = *shard_count;
        return Ok(outcome);
    }

    // Validate the entire batch before even discovering GitHub keys. A later
    // invalid candidate must not allow earlier candidates to reach delivery.
    let mode = current_gateway_mode()?;
    for candidate in &candidates {
        report.check_generation_allowed_for(candidate, &mode)?;
    }

    // Phase 1: plan shard assignments, generate values, and encrypt delivery
    // ciphertexts. No GitHub writes and no mutation of `shards` yet.
    //
    // `staged` is a clone of `shards` that we mutate as we plan, so each
    // `pick_shard` call sees the projected size including earlier candidates
    // from this same batch. Without it, a first-apply with `shard_count=1`
    // hashes every new slot to shard 0; each candidate's projected size is
    // computed against the same pre-batch `shards`, so all candidates pass
    // the soft-limit check independently and the resulting serialized shard
    // can blow past GitHub's hard limit at PUT time. The real `shards` is
    // still only mutated in phase 2 on successful PUT.
    struct Planned {
        slot: String,
        value: String,
        shard: u32,
        alloc: PlaceholderAlloc,
        delivered: Option<DeliveryResult>,
    }
    let mut planned: Vec<Planned> = Vec::new();
    let mut staged: BTreeMap<u32, CredentialBundle> = shards.clone();
    let mut staged_sizes = ShardSizes::of(&staged);

    for candidate in candidates {
        // Fails before any GitHub write, so a `len=` that violates the
        // gateway's minimum leaves `shards` untouched. The credential type
        // comes from the report, where the resolver captured it as a slot
        // *component*; parsing it back out of the slot string is only the
        // fallback.
        let value = generate_credential_value_with_mode(
            &candidate.slot,
            candidate.placeholder.length_bytes,
            report.credential_type_for(&candidate.slot),
            &mode,
        )
        .map_err(|source| AllocationFailure::with_partial(source, outcome.clone()))?;

        // `reserve_shard` prefers the shard the slot already lives on. If we
        // ran pick_shard after `shard_count` has grown, the hash-based target
        // could differ from the slot's current shard — we'd write the fresh
        // value to shard N while a stale copy lingers on shard M. Because
        // `merge_bundles` iterates shards in ascending order, whichever copy
        // sits on the higher shard index wins; that can silently revert to a
        // stale value. It also refuses to grow past MAX_BUNDLE_SHARDS, which
        // is the count of bundle secrets the workflows bind by name.
        let shard = reserve_shard(
            &candidate.slot,
            value.len(),
            &staged,
            &staged_sizes,
            shard_count,
            "allocating",
        )
        .map_err(|source| AllocationFailure::with_partial(source, outcome.clone()))?;

        // Reserve in `staged` before discovering any recipient keys, so
        // every slot's capacity check also completes without network I/O.
        staged_sizes.stage(&mut staged, shard, candidate.slot.clone(), value.clone());

        planned.push(Planned {
            slot: candidate.slot.clone(),
            value,
            shard,
            alloc: candidate.placeholder.alloc,
            delivered: None,
        });
    }

    // Discover the recipient's SSH key once for the whole batch, then encrypt
    // every delivery locally. Key discovery is a rate-limited GitHub request
    // walk (authenticated with the read-only `discovery_token` when there is
    // one, never with the provisioner token); repeating it per slot spends
    // the limit on identical answers. All of this happens BEFORE any GitHub write: if the
    // recipient has no compatible SSH key or discovery fails, phase 1 aborts
    // with nothing committed, and the next run can retry once keys are fixed.
    if let Some(login) = pr_author {
        let Some(recipient) = discover_recipient_at(client, api_base, login, discovery_token)
            .await
            .map_err(|source| AllocationFailure::with_partial(source, outcome.clone()))?
        else {
            let slots = planned.len();
            return Err(AllocationFailure::with_partial(
                crate::error::Error::Config(format!(
                    "Refusing to allocate {slots} credential slot(s): recipient @{login} has no compatible SSH public key on GitHub. \
                     Ask them to add an Ed25519 or RSA key at https://github.com/settings/keys, then retry. \
                     To allocate without delivery, unset the recipient (no GITFORGEOPS_ACTOR)."
                )),
                outcome.clone(),
            ));
        };
        for candidate in &mut planned {
            let delivered = recipient
                .encrypt(candidate.value.as_bytes())
                .map_err(|source| AllocationFailure::with_partial(source, outcome.clone()))?;
            candidate.delivered = Some(delivered);
        }
    }

    // Group by target shard so we PUT each shard at most once.
    let mut by_shard: BTreeMap<u32, Vec<Planned>> = BTreeMap::new();
    for p in planned {
        by_shard.entry(p.shard).or_default().push(p);
    }

    let pubkey = fetch_public_key_at(client, api_base, repo, environment, provisioner_token)
        .await
        .map_err(|source| AllocationFailure::with_partial(source, outcome.clone()))?;

    // Phase 2: per-shard PUT; commit to `shards` and `outcome` only on
    // successful PUT. If a PUT fails, earlier shards are already live on
    // GitHub — their slots and ciphertexts stay in `partial.allocated` so
    // the caller surfaces them. Subsequent shards are dropped (their
    // ciphertexts would reference values the gateway never saw).
    for (shard, batch) in by_shard {
        let mut shard_bundle = shards.get(&shard).cloned().unwrap_or_default();
        for p in &batch {
            shard_bundle.insert(p.slot.clone(), p.value.clone());
        }

        let serialized = match serialize_bundle(&shard_bundle) {
            Ok(s) => s,
            Err(e) => {
                outcome.shard_count = *shard_count;
                return Err(AllocationFailure::with_partial(e, outcome));
            }
        };
        let secret_name = shard_secret_name(shard);

        match put_environment_secret_at(
            client,
            api_base,
            repo,
            environment,
            &secret_name,
            serialized.as_bytes(),
            &pubkey,
            provisioner_token,
        )
        .await
        {
            Ok(()) => {
                shards.insert(shard, shard_bundle.clone());
                for p in batch {
                    outcome.allocated.push(AllocatedSlot {
                        slot: p.slot,
                        shard,
                        value: p.value,
                        alloc: p.alloc,
                        delivered: p.delivered,
                    });
                }
            }
            Err(e) => {
                outcome.shard_count = *shard_count;
                return Err(AllocationFailure::with_partial(e, outcome));
            }
        }
    }

    outcome.shard_count = *shard_count;
    Ok(outcome)
}

/// Complete the post-allocation handoff after [`allocate_and_deliver`] returns:
/// journal every committed slot, re-resolve the configuration from the updated
/// bundle, and surface any already-delivered ciphertexts before propagating an
/// error from allocation, journaling or re-resolution.
///
/// Every GitHub Environment Secret write is an external commit of its own, so
/// once any shard PUT succeeds a later failure must never drop its delivery
/// ciphertexts: the next run will see those slots as already present in the
/// bundle and will not re-allocate or re-deliver them.
///
/// On `Ok(outcome)`, `surface` is not called here; the caller prints its
/// summary and surfaces `outcome` before mutating the gateway. On `Err`,
/// `surface` has already been called for every committed slot (if any).
pub async fn finalize_allocation<J, R, S, SFut>(
    allocation: Result<AllocateOutcome, AllocationFailure>,
    journal: J,
    resolve: R,
    surface: S,
) -> crate::error::Result<AllocateOutcome>
where
    J: FnOnce(&AllocateOutcome) -> crate::error::Result<()>,
    R: FnOnce() -> crate::error::Result<()>,
    S: FnOnce(AllocateOutcome) -> SFut,
    SFut: std::future::Future<Output = crate::error::Result<()>>,
{
    let outcome = match allocation {
        Ok(outcome) => outcome,
        Err(failure) => {
            // Shard-atomic commit failed partway through: the shards in
            // `failure.partial.allocated` were successfully PUT to GitHub
            // before the failure, so their new values are live on the
            // gateway side. Surface those ciphertexts NOW — if we let the
            // error propagate without surfacing, recipients for already-
            // committed shards have no decryption material and the next
            // apply will see the slot as resolved (bundle has the value)
            // so no re-delivery fires. Subsequent shards in the batch are
            // not in `partial.allocated` (their PUT never succeeded), so
            // they'll show up as NeedsAllocation on the next apply.
            //
            // Journal the committed slots before the error propagates. The
            // Consumers that own them are not in the ledger yet, so without
            // this record the retry would refuse its own slots as revived
            // values (#352). Unwritten shards are not in `partial` and stay
            // unrecorded.
            let journaled = journal(&failure.partial);
            if !failure.partial.allocated.is_empty() {
                surface(failure.partial).await?;
            }
            if let Err(journal_error) = journaled {
                return Err(crate::error::Error::Config(format!(
                    "{}; recording the credential slots that were committed also failed: \
                     {journal_error}",
                    failure.source
                )));
            }
            return Err(*failure.source);
        }
    };

    // The shards are externally committed even if journaling them fails:
    // surface the committed ciphertexts exactly as the partial-failure
    // branch does, then report the persistence failure. Retry metadata is
    // not durable in that case, and the error says so instead of letting
    // the recipient lose material no later pass will redeliver.
    if let Err(journal_error) = journal(&outcome) {
        if !outcome.allocated.is_empty() {
            surface(outcome).await?;
        }
        return Err(crate::error::Error::Config(format!(
            "credentials were allocated and committed, but recording them in state failed: \
             {journal_error}. The delivered ciphertexts above are the committed values; \
             retry allocation journaling is not durable, so keep them — a retry may refuse \
             these slots as revived values until state is repaired."
        )));
    }

    // Re-resolve so `desired` picks up freshly allocated values. The shards
    // are already externally committed and journaled, so a failure on this
    // second resolve pass must surface the delivered ciphertexts before the
    // error propagates — otherwise every recipient's ciphertext is dropped
    // and no later run will re-deliver the already-committed slots.
    if let Err(resolve_error) = resolve() {
        if !outcome.allocated.is_empty() {
            surface(outcome).await?;
        }
        return Err(crate::error::Error::Config(format!(
            "credentials were allocated, committed, and recorded in state, but re-resolving \
             the configuration failed: {resolve_error}. The delivered ciphertexts above are the \
             committed values; keep them — a retry will reuse these bundle slots without \
             re-delivering them."
        )));
    }

    Ok(outcome)
}

/// Rotate a specific slot: generate a new value, write to GitHub, deliver to
/// the invoking user.
///
/// Ordering matters: encrypt the delivery ciphertext **before** PUT, and fail
/// closed when the caller requested a recipient but key discovery finds no
/// compatible SSH key. This keeps rotation
/// atomic from the operator's perspective: the GitHub secret is changed only
/// after the new value has a deliverable ciphertext.
///
/// `discovery_token` is as for [`allocate_and_deliver`].
#[allow(clippy::too_many_arguments)]
pub async fn rotate_and_deliver(
    client: &Client,
    repo: &str,
    environment: &str,
    provisioner_token: &str,
    recipient_login: Option<&str>,
    discovery_token: Option<&str>,
    slot: &str,
    length_bytes: usize,
    shards: &mut BTreeMap<u32, CredentialBundle>,
    shard_count: &mut u32,
) -> Result<AllocatedSlot, AllocationFailure> {
    rotate_and_deliver_at(
        client,
        DEFAULT_GITHUB_API_BASE,
        repo,
        environment,
        provisioner_token,
        recipient_login,
        discovery_token,
        slot,
        length_bytes,
        shards,
        shard_count,
    )
    .await
}

/// [`rotate_and_deliver`] against an explicit GitHub API origin.
///
/// Production callers use [`rotate_and_deliver`], which pins
/// [`DEFAULT_GITHUB_API_BASE`]. Tests inject an in-process loopback origin.
#[allow(clippy::too_many_arguments)]
pub async fn rotate_and_deliver_at(
    client: &Client,
    api_base: &str,
    repo: &str,
    environment: &str,
    provisioner_token: &str,
    recipient_login: Option<&str>,
    discovery_token: Option<&str>,
    slot: &str,
    length_bytes: usize,
    shards: &mut BTreeMap<u32, CredentialBundle>,
    shard_count: &mut u32,
) -> Result<AllocatedSlot, AllocationFailure> {
    let partial = AllocateOutcome::default();

    // Rotation publishes Consumers only. Reserved resource slots and every
    // generation refusal must fail before GitHub key discovery or writes.
    let mode = current_gateway_mode()?;
    check_rotation_allowed(slot, length_bytes, &mode)?;
    let value = generate_credential_value_with_mode(slot, length_bytes, None, &mode)
        .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?;

    // Capacity and serialization refusals also precede key discovery.
    let sizes = ShardSizes::of(shards);
    let target_shard = reserve_shard(slot, value.len(), shards, &sizes, shard_count, "rotating")
        .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?;
    let mut staged_bundle = shards.get(&target_shard).cloned().unwrap_or_default();
    staged_bundle.insert(slot.to_string(), value.clone());
    let serialized = serialize_bundle(&staged_bundle)
        .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?;

    let pubkey = fetch_public_key_at(client, api_base, repo, environment, provisioner_token)
        .await
        .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?;

    // Encrypt delivery BEFORE the PUT. If the recipient has no compatible
    // SSH key (or the API fails), we bail with a hard error and the
    // GitHub Environment Secret stays untouched — the caller can retry
    // once the recipient fixes their keys. Mirrors the same invariant
    // allocate_and_deliver already enforces.
    let delivered = if let Some(login) = recipient_login {
        match discover_recipient_at(client, api_base, login, discovery_token)
            .await
            .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?
        {
            Some(recipient) => Some(
                recipient
                    .encrypt(value.as_bytes())
                    .map_err(|source| AllocationFailure::with_partial(source, partial.clone()))?,
            ),
            None => {
                return Err(AllocationFailure::with_partial(
                    crate::error::Error::Config(format!(
                        "Refusing to rotate slot '{slot}': recipient @{login} has no compatible SSH public key on GitHub. \
                         Ask them to add an Ed25519 or RSA key at https://github.com/settings/keys, then retry. \
                         To rotate without delivery, re-run without --recipient."
                    )),
                    partial,
                ));
            }
        }
    } else {
        None
    };

    let secret_name = shard_secret_name(target_shard);
    let allocated = AllocatedSlot {
        slot: slot.to_string(),
        shard: target_shard,
        value,
        alloc: PlaceholderAlloc::Rotate,
        delivered,
    };

    put_environment_secret_at(
        client,
        api_base,
        repo,
        environment,
        &secret_name,
        serialized.as_bytes(),
        &pubkey,
        provisioner_token,
    )
    .await
    .map_err(|source| AllocationFailure::with_partial(source, partial))?;

    shards.insert(target_shard, staged_bundle);
    Ok(allocated)
}

fn random_value(length_bytes: usize) -> String {
    let mut buf = vec![0u8; length_bytes];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf)
}

/// Generate a credential value for `slot`, enforcing ferrum-edge's value
/// constraints at the point of generation.
///
/// The generator emits base64url-no-pad, so `length_bytes` entropy bytes
/// become `ceil(n*4/3)` characters. The `len=` range the placeholder parser
/// accepts is `16..=256`, i.e. 22..=342 characters — always within the
/// 4096-character cap, and always ≥32 characters *except* for the low end of
/// the range, which is why `jwt`/`hmac_auth` need a floor of their own.
///
/// Enforced here:
///
/// * `jwt` / `hmac_auth` secrets, and the plugin-config leaves the shared
///   policy lists, must be ≥32 characters, so `len=` must be at
///   least [`super::resolver::MIN_ENTROPY_BYTES_FOR_32_CHARS`] (24). `len=16` is rejected with
///   an actionable error rather than silently clamped — silently growing a
///   credential the operator explicitly sized would be a surprise, and the
///   alternative (emitting a 22-character secret) is a credential the gateway
///   rejects at write time.
/// * No value may exceed [`MAX_CREDENTIAL_VALUE_CHARS`].
/// * The reserved sentinel [`REDACTED_SENTINEL`] is never stored. base64url
///   cannot produce it, so this is a tripwire for a future encoding change.
///
/// Basic-auth hashes, identity fields, file-mode basic-auth generation and
/// non-generatable discovery tokens are refused by the shared policy too.
/// The resolver runs the same generation checks at plan time
/// (`check_generation_constraints`) so `plan`/`diff` fail before any GitHub
/// write; this is the last line of defense for callers that reach the
/// allocator directly (notably `gitforgeops rotate`, whose `--credential`
/// argument never passes through the resolver's placeholder walk).
pub fn generate_credential_value(slot: &str, length_bytes: usize) -> crate::error::Result<String> {
    generate_credential_value_typed(slot, length_bytes, None)
}

/// [`generate_credential_value`] with the credential type supplied
/// structurally.
///
/// The type decides whether the ≥32-character `jwt`/`hmac_auth` floor applies,
/// so getting it wrong silently emits a credential the gateway rejects. The
/// resolver already knows the type as a slot *component* before the slot
/// string is joined ([`ResolveReport::slot_credential_types`]), so
/// `allocate_and_deliver` passes it through and checks agreement with the slot.
///
/// `cred_type == None` falls back to splitting the slot
/// ([`credential_type_from_slot`]) — the path `gitforgeops rotate` takes,
/// where the slot is built from CLI arguments and no report exists. If *that*
/// also fails to yield a type, this is a hard error: a slot we cannot classify
/// is a slot whose minimum-length rule we cannot apply, and the previous
/// `.unwrap_or_default()` turned that into an empty type string that quietly
/// skipped the floor.
pub fn generate_credential_value_typed(
    slot: &str,
    length_bytes: usize,
    cred_type: Option<&str>,
) -> crate::error::Result<String> {
    generate_credential_value_with_mode(slot, length_bytes, cred_type, &current_gateway_mode()?)
}

/// Generate with an explicit gateway mode, using the resolver's full policy.
pub fn generate_credential_value_with_mode(
    slot: &str,
    length_bytes: usize,
    cred_type: Option<&str>,
    mode: &GatewayMode,
) -> crate::error::Result<String> {
    check_generation_allowed(slot, cred_type, length_bytes, mode)?;
    let cred_type = credential_type_from_slot(slot).unwrap_or_default();

    let value = random_value(length_bytes);
    let chars = value.chars().count();

    if MIN32_CREDENTIAL_TYPES.contains(&cred_type.as_str()) && chars < 32 {
        return Err(crate::error::Error::Config(format!(
            "internal: generated {cred_type} secret for slot '{slot}' is {chars} characters, \
             below ferrum-edge's 32-character minimum"
        )));
    }
    if chars > MAX_CREDENTIAL_VALUE_CHARS {
        return Err(crate::error::Error::Config(format!(
            "internal: generated value for slot '{slot}' is {chars} characters, above \
             ferrum-edge's {MAX_CREDENTIAL_VALUE_CHARS}-character cap"
        )));
    }
    if value == REDACTED_SENTINEL {
        return Err(crate::error::Error::Config(format!(
            "internal: generated value for slot '{slot}' is the reserved sentinel \
             '{REDACTED_SENTINEL}'"
        )));
    }

    Ok(value)
}

/// Validate the Consumer-only rotation contract before any external action.
/// Plugin allocation through apply remains supported; rotating plugin or
/// discovery slots needs a resource-specific publication contract of its own.
pub fn check_rotation_allowed(
    slot: &str,
    length_bytes: usize,
    mode: &GatewayMode,
) -> crate::error::Result<()> {
    check_generation_allowed(slot, None, length_bytes, mode)?;
    if !matches!(mode, GatewayMode::Api) {
        return Err(crate::error::Error::Config(
            "Refusing to rotate: rotation requires an api-mode gateway".into(),
        ));
    }
    let parts: Vec<&str> = slot.split('/').collect();
    let field = match parts.get(3..) {
        Some([field]) => Some(*field),
        Some([index, field])
            if index
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|n| n > 0) =>
        {
            Some(*field)
        }
        _ => None,
    };
    if matches!(
        (parts.get(2).copied(), field),
        (Some("keyauth"), Some("key"))
            | (Some("jwt" | "hmac_auth"), Some("secret"))
            | (Some("basicauth"), Some("password"))
    ) {
        return Ok(());
    }
    Err(crate::error::Error::Config(format!(
        "Refusing to rotate slot '{slot}': rotate supports only Consumer keyauth/key, \
         jwt/secret, hmac_auth/secret and api-mode basicauth/password (including [N] entries). \
         PluginConfig and Upstream slots cannot be published by this command. \
         Reissue externally managed secrets at their provider, reseed the bundle and apply."
    )))
}

/// Utility re-export for consumers who need to flatten shards after allocation.
pub fn merged(shards: &BTreeMap<u32, CredentialBundle>) -> CredentialBundle {
    merge_bundles(shards)
}
