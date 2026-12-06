use std::collections::{BTreeMap, HashMap, HashSet};

use crate::config::schema::{Consumer, PassthroughFields, PluginConfig, Upstream};
use crate::config::GatewayConfig;
use crate::secrets::plugin_config::ConfigPathComponent;
use crate::secrets::plugin_trigger;
use crate::secrets::resolver::{consumer_credential_slot, plugin_config_slot, plugin_trigger_slot};
use crate::secrets::{ResolveReport, SlotStatus};

/// Exclude only unresolved broker-controlled leaves from a live comparison
/// after resolution, regardless of whether a bundle is absent, empty or partial.
///
/// The report must come from resolving this desired configuration. Value text
/// is not provenance: a resolved secret can itself resemble broker syntax.
/// Matching Consumer credentials and PluginConfig config values are aligned
/// leaf-by-leaf. Literal siblings, extra live entries, shape differences,
/// adds/deletes, and every nonsecret field remain visible, so review loses no
/// actionable drift signal beyond exact values it cannot authoritatively know.
pub fn mask_indeterminate_secret_values(
    desired: &GatewayConfig,
    actual: &mut GatewayConfig,
    report: &ResolveReport,
) {
    let unresolved: HashSet<&str> = report
        .results
        .iter()
        .filter(|result| result.status != SlotStatus::Resolved)
        .map(|result| result.slot.as_str())
        .collect();
    if unresolved.is_empty() {
        return;
    }

    let mut desired_consumers: HashMap<(&str, &str), &Consumer> =
        HashMap::with_capacity(desired.consumers.len());
    for consumer in &desired.consumers {
        desired_consumers
            .entry((consumer.namespace.as_str(), consumer.id.as_str()))
            .or_insert(consumer);
    }
    for live in &mut actual.consumers {
        if let Some(expected) = desired_consumers.get(&(live.namespace.as_str(), live.id.as_str()))
        {
            for (credential_type, desired_value) in &expected.credentials {
                if let Some(live_value) = live.credentials.get_mut(credential_type) {
                    if credential_type == "basicauth" {
                        mask_unresolved_basicauth_passwords(
                            &expected.namespace,
                            &expected.id,
                            desired_value,
                            live_value,
                            &unresolved,
                        );
                    }
                    mask_unresolved_leaves(
                        desired_value,
                        live_value,
                        &mut Vec::new(),
                        &|path, _| {
                            let slot = consumer_credential_slot(
                                &expected.namespace,
                                &expected.id,
                                credential_type,
                                path,
                            );
                            unresolved.contains(slot.as_str())
                        },
                    );
                }
            }
        }
    }

    let mut desired_plugin_configs: HashMap<(&str, &str), &PluginConfig> =
        HashMap::with_capacity(desired.plugin_configs.len());
    for plugin in &desired.plugin_configs {
        desired_plugin_configs
            .entry((plugin.namespace.as_str(), plugin.id.as_str()))
            .or_insert(plugin);
    }
    for live in &mut actual.plugin_configs {
        if let Some(expected) =
            desired_plugin_configs.get(&(live.namespace.as_str(), live.id.as_str()))
        {
            mask_unresolved_leaves(
                &expected.config,
                &mut live.config,
                &mut Vec::new(),
                &|path, live_text| {
                    // At a schema TLS key source only live key material is
                    // masked: a live key file or provider URI stays compared.
                    if crate::secrets::tls_material::is_plugin_key_source(
                        &expected.plugin_name,
                        path,
                    ) && !crate::secrets::tls_material::is_private_key_material(
                        live_text,
                        Some(crate::secrets::tls_material::TlsMaterialField::PrivateKey),
                    ) {
                        return false;
                    }
                    let slot = plugin_config_slot(
                        &expected.namespace,
                        &expected.id,
                        &expected.plugin_name,
                        path,
                    );
                    unresolved.contains(slot.as_str())
                },
            );
            mask_unresolved_trigger_operands(expected, live, &unresolved);
        }
    }

    // The modeled `Upstream.service_discovery` secrets are brokered exactly
    // like the two above, so a bundle-less run compares an unresolvable
    // placeholder against the gateway's real token and would report permanent
    // drift on a credential nobody touched. Only the classified leaves are
    // aligned; `consul.address`, `service_name`, `datacenter` and `tag` stay
    // authoritative.
    let mut desired_upstreams: HashMap<(&str, &str), &Upstream> =
        HashMap::with_capacity(desired.upstreams.len());
    for upstream in &desired.upstreams {
        desired_upstreams
            .entry((upstream.namespace.as_str(), upstream.id.as_str()))
            .or_insert(upstream);
    }
    for live in &mut actual.upstreams {
        let Some(expected) = desired_upstreams.get(&(live.namespace.as_str(), live.id.as_str()))
        else {
            continue;
        };
        let (Some(expected_sd), Some(live_sd)) = (
            expected.service_discovery.as_ref(),
            live.service_discovery.as_mut(),
        ) else {
            continue;
        };
        for field in crate::secrets::service_discovery::SD_SECRET_FIELDS {
            let Some(placeholder) =
                crate::secrets::service_discovery::secret_leaf(expected_sd, field.path)
            else {
                continue;
            };
            let slot = crate::secrets::service_discovery::slot(
                &expected.namespace,
                &expected.id,
                field.path,
            );
            if !unresolved.contains(slot.as_str()) {
                continue;
            }
            if let Some(slot) =
                crate::secrets::service_discovery::secret_leaf_mut(live_sd, field.path)
            {
                if slot.is_some() {
                    *slot = Some(placeholder.clone());
                }
            }
        }
    }

    // A brokered `backend_tls_client_key_path` the bundle did not resolve is
    // compared the same way: the gateway's real key is not drift the run can
    // prove. A path on either side, and every sibling field, stays
    // authoritative.
    let desired_keys: HashMap<(&str, &str, &str), &String> =
        crate::secrets::backend_tls::client_keys(desired)
            .into_iter()
            .map(|key| ((key.owner.kind(), key.namespace, key.id), key.value))
            .collect();
    for live in crate::secrets::backend_tls::client_keys_mut(actual) {
        let Some(placeholder) =
            desired_keys.get(&(live.owner.kind(), live.namespace.as_str(), live.id.as_str()))
        else {
            continue;
        };
        let slot = crate::secrets::backend_tls::slot(live.owner, &live.namespace, &live.id);
        // Only live key *material* is masked: a live path or provider URI is
        // a reference the run can compare, so a move between a key file and
        // the broker stays visible.
        let live_is_material = live
            .value
            .as_deref()
            .is_some_and(crate::secrets::backend_tls::is_client_key_material);
        if unresolved.contains(slot.as_str()) && live_is_material {
            *live.value = Some((*placeholder).clone());
        }
    }
}

/// Align the unresolved brokered `trigger` operands of one plugin with the
/// live trigger, operand by operand ([`plugin_trigger`]). Every other
/// predicate, an operand at a path the live trigger does not have, and a
/// live shape difference stay visible.
fn mask_unresolved_trigger_operands(
    expected: &PluginConfig,
    live: &mut PluginConfig,
    unresolved: &HashSet<&str>,
) {
    let (Some(desired_trigger), Some(live_trigger)) =
        (expected.trigger.as_ref(), live.trigger.as_ref())
    else {
        return;
    };
    let desired_json = plugin_trigger::trigger_json(desired_trigger);
    let mut live_json = plugin_trigger::trigger_json(live_trigger);
    let mut changed = false;
    for (path, text) in plugin_trigger::trigger_operand_strings(&desired_json) {
        let slot = plugin_trigger_slot(
            &expected.namespace,
            &expected.id,
            &expected.plugin_name,
            &path,
        );
        if !unresolved.contains(slot.as_str()) {
            continue;
        }
        if let Some(serde_json::Value::String(actual)) =
            plugin_trigger::trigger_value_mut(&mut live_json, &path)
        {
            *actual = text.to_string();
            changed = true;
        }
    }
    if !changed {
        return;
    }
    // Only operand strings changed, so the live trigger keeps its shape.
    if let Ok(masked) = plugin_trigger::trigger_from_json(live, live_json) {
        live.trigger = Some(masked);
    }
}

fn mask_unresolved_leaves(
    desired: &serde_json::Value,
    live: &mut serde_json::Value,
    path: &mut Vec<ConfigPathComponent>,
    is_unresolved: &impl Fn(&[ConfigPathComponent], &str) -> bool,
) {
    match (desired, live) {
        (serde_json::Value::String(expected), serde_json::Value::String(actual))
            if is_unresolved(path, actual) =>
        {
            *actual = expected.clone();
        }
        (serde_json::Value::Object(expected), serde_json::Value::Object(actual)) => {
            for (key, expected_child) in expected {
                if let Some(actual_child) = actual.get_mut(key) {
                    path.push(ConfigPathComponent::Key(key.clone()));
                    mask_unresolved_leaves(expected_child, actual_child, path, is_unresolved);
                    path.pop();
                }
            }
        }
        (serde_json::Value::Array(expected), serde_json::Value::Array(actual)) => {
            for (index, (expected_child, actual_child)) in
                expected.iter().zip(actual.iter_mut()).enumerate()
            {
                path.push(ConfigPathComponent::Index(index));
                mask_unresolved_leaves(expected_child, actual_child, path, is_unresolved);
                path.pop();
            }
        }
        _ => {}
    }
}

/// Diff fields whose values must never be rendered verbatim to stdout/logs.
///
/// Whole-field suppression, for the two fields that are secret material
/// through and through. A field that merely *contains* a modeled secret leaf
/// is not listed here — it is redacted leaf-by-leaf by
/// [`redact_sensitive_leaves`] so the reviewable half stays reviewable.
pub fn is_sensitive_diff_field(kind: &str, field: &str) -> bool {
    matches!(
        (kind, field),
        ("Consumer", "credentials") | ("PluginConfig", "config")
    )
}

/// Replace the modeled secret leaves inside an otherwise reviewable field
/// change with [`crate::secrets::REDACTION`].
///
/// `Upstream.service_discovery` carries a provider credential (the Consul ACL
/// token) next to the fields that say what is being discovered. Suppressing
/// the whole field the way [`is_sensitive_diff_field`] does would hide a
/// control-plane address or service-name change — exactly the drift a reviewer
/// is there to catch — so only the classified leaves are replaced.
///
/// Redact even placeholder-shaped strings: the field diff has no resolution
/// provenance, and either side may hold accepted secret material with that shape.
///
/// `PluginConfig.trigger` is the same case: its `header` / `query` / `cookie`
/// operands can be shared tokens ([`plugin_trigger`]), while the field names,
/// paths, methods, protocols and identity predicates beside them are exactly
/// what a reviewer needs to read, so only the sensitive operands are replaced.
fn redact_sensitive_leaves(kind: &str, changes: &mut [FieldChange]) {
    // Proxy/Upstream TLS fields, and a PluginConfig's undeclared top-level
    // fields (its `config` is suppressed whole by `is_sensitive_diff_field`).
    if matches!(kind, "Proxy" | "Upstream" | "PluginConfig") {
        redact_private_key_changes(changes);
    }
    let (field, redact): (&str, fn(&str) -> Option<String>) = match kind {
        "Upstream" => ("service_discovery", redact_service_discovery_json),
        "PluginConfig" => ("trigger", redact_trigger_json),
        _ => return,
    };
    for change in changes.iter_mut().filter(|c| c.field == field) {
        for side in [&mut change.old_value, &mut change.new_value] {
            if let Some(redacted) = redact(side) {
                *side = redacted;
            }
        }
    }
}

/// Replace TLS private-key material ([`crate::secrets::tls_material`]) in
/// Proxy and Upstream field changes with [`crate::secrets::REDACTION`], leaf
/// by leaf: inline PEM in `backend_tls_client_key_path`, or a key block in a
/// certificate field. A path or provider URI stays visible, so moving a key
/// file or switching between a file and the broker is still reviewable.
///
/// At the brokered field a placeholder-shaped value is redacted too, as for
/// service discovery: the field diff has no resolution provenance, and a
/// seeded bundle value may have that shape.
fn redact_private_key_changes(changes: &mut [FieldChange]) {
    for change in changes.iter_mut() {
        for side in [&mut change.old_value, &mut change.new_value] {
            if let Some(redacted) = redact_private_key_json(&change.field, side) {
                *side = redacted;
            }
        }
    }
}

/// One serialized field value with its private-key leaves redacted, or
/// `None` when nothing needed replacing.
fn redact_private_key_json(field: &str, serialized: &str) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(serialized).ok()?;
    let mut redacted = false;
    if field == crate::secrets::backend_tls::CLIENT_KEY_FIELD {
        if let serde_json::Value::String(text) = &mut value {
            if crate::secrets::parse_placeholder(text).is_some() {
                *text = crate::secrets::REDACTION.to_string();
                redacted = true;
            }
        }
    }
    for site in crate::secrets::tls_material::private_key_sites_in_field(field, &value) {
        if let Some(serde_json::Value::String(text)) = value_at_mut(&mut value, &site.path) {
            *text = crate::secrets::REDACTION.to_string();
            redacted = true;
        }
    }
    if !redacted {
        return None;
    }
    serde_json::to_string(&value).ok()
}

fn value_at_mut<'a>(
    mut value: &'a mut serde_json::Value,
    path: &[ConfigPathComponent],
) -> Option<&'a mut serde_json::Value> {
    for part in path {
        value = match part {
            ConfigPathComponent::Key(key) => value.as_object_mut()?.get_mut(key)?,
            ConfigPathComponent::Index(index) => value.as_array_mut()?.get_mut(*index)?,
        };
    }
    Some(value)
}

/// Redact every non-empty client-field operand of one serialized `trigger`
/// value, whatever its length and placeholder-shaped ones included, or `None`
/// when nothing needed replacing. Redaction is by position, so a short
/// operand the scrubber cannot match in free text is still withheld here. A
/// value that is not JSON is left to the caller, as above.
fn redact_trigger_json(serialized: &str) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(serialized).ok()?;
    if value.is_null() {
        return None;
    }
    let sensitive: Vec<Vec<ConfigPathComponent>> = plugin_trigger::secret_trigger_operands(&value)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    if sensitive.is_empty() {
        return None;
    }
    for path in &sensitive {
        if let Some(leaf) = plugin_trigger::trigger_value_mut(&mut value, path) {
            *leaf = serde_json::Value::String(crate::secrets::REDACTION.to_string());
        }
    }
    serde_json::to_string(&value).ok()
}

/// Redact the modeled secret leaves of one serialized `service_discovery`
/// value, or `None` when nothing needed replacing (or the text is not the
/// JSON object we expect, in which case it is left to the caller — the field
/// is `null` on adds and deletes).
fn redact_service_discovery_json(serialized: &str) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(serialized).ok()?;
    let mut redacted = false;
    for field in crate::secrets::service_discovery::SD_SECRET_FIELDS {
        let Some(serde_json::Value::String(leaf)) = json_leaf_mut(&mut value, field.path) else {
            continue;
        };
        *leaf = crate::secrets::REDACTION.to_string();
        redacted = true;
    }
    // The address stays reviewable; only a credential in its userinfo is
    // replaced (a live row can hold one even though the repository cannot).
    if let Some(serde_json::Value::String(address)) =
        json_leaf_mut(&mut value, &["consul", "address"])
    {
        if let Some(safe) = crate::secrets::service_discovery::redact_url_userinfo(address) {
            *address = safe;
            redacted = true;
        }
    }
    if !redacted {
        return None;
    }
    serde_json::to_string(&value).ok()
}

/// Resolve an object path in a JSON document, or `None` if any segment is
/// missing or not an object. Never returns an intermediate node: a partial
/// match must not be mistaken for the leaf.
fn json_leaf_mut<'a>(
    value: &'a mut serde_json::Value,
    path: &[&str],
) -> Option<&'a mut serde_json::Value> {
    let mut cursor = value;
    for part in path {
        cursor = cursor.as_object_mut()?.get_mut(*part)?;
    }
    Some(cursor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffAction {
    Add,
    Modify,
    Delete,
}

#[derive(Debug, Clone)]
pub struct FieldChange {
    pub field: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone)]
pub struct ResourceDiff {
    pub action: DiffAction,
    pub kind: String,
    pub id: String,
    pub namespace: String,
    pub details: Vec<FieldChange>,
    /// For a `Delete`, the live row's `provisioned-by` label, if it has one.
    ///
    /// Attribution only (the label is informational by contract, never an
    /// ownership signal): previews print it so an operator sees that a prune
    /// removes rows another tool, such as Ferrum Nexus, created. `None` for
    /// adds and modifies.
    pub provisioned_by: Option<String>,
}

/// The `provisioned-by` value GitForgeOps stamps on every assembled resource.
pub const GITFORGEOPS_PROVISIONER: &str = "ferrum-edge-git-forge-ops";

impl ResourceDiff {
    /// The tool other than GitForgeOps that provisioned the live row this
    /// `Delete` removes, per its `provisioned-by` label. A blank label names
    /// no tool. The value is raw live text: render it through
    /// [`crate::apply::display_provisioner`].
    pub fn foreign_provisioner(&self) -> Option<&str> {
        if !matches!(self.action, DiffAction::Delete) {
            return None;
        }
        self.provisioned_by
            .as_deref()
            .filter(|value| !value.trim().is_empty() && *value != GITFORGEOPS_PROVISIONER)
    }
}

#[derive(Debug, Clone)]
pub struct UnmanagedResource {
    pub kind: String,
    pub id: String,
    pub namespace: String,
}

/// A live resource the gateway's OpenAPI-spec ingestion owns (`api_spec_id`
/// is set).
///
/// These have a third owner — neither this repo nor a human admin, but the
/// `/api-specs` importer, which re-provisions them atomically from the spec
/// document. gitforgeops reports them and stays off them: a Modify would be
/// reverted on the next spec import, and a Delete would silently break the
/// spec's contract.
#[derive(Debug, Clone)]
pub struct SpecOwnedResource {
    pub kind: String,
    pub id: String,
    pub namespace: String,
    /// `api_spec_id` as reported by the live resource.
    pub api_spec_id: String,
    /// The repo *also* declares this `(namespace, kind, id)`. Two owners are
    /// writing the same row — the repo is fighting the spec importer, and the
    /// Modify that would normally be emitted is suppressed.
    pub declared_in_repo: bool,
    /// The resource is scheduled for deletion anyway, because the run carries
    /// the explicit `--confirm-api-spec-deletion` opt-in.
    pub pruned: bool,
    /// The run owns this namespace exclusively and the repo does not declare
    /// the row, so `--confirm-api-spec-deletion` would schedule it for
    /// deletion. False for a conflict, and in shared mode, where the
    /// flag never prunes a spec-owned row: the state file is the fence there
    /// and a spec-owned row was never in it.
    pub prune_eligible: bool,
}

impl SpecOwnedResource {
    /// True when this entry is a repo-vs-spec ownership conflict rather than a
    /// resource we are merely staying off.
    pub fn is_conflict(&self) -> bool {
        self.declared_in_repo
    }
}

#[derive(Debug, Clone, Default)]
pub struct DiffResult {
    pub diffs: Vec<ResourceDiff>,
    pub unmanaged: Vec<UnmanagedResource>,
    /// Live resources tagged with an `api_spec_id`. Reported in their own
    /// bucket rather than folded into `unmanaged`: the classification applies
    /// in *both* ownership modes, and it carries the conflict signal.
    pub spec_owned: Vec<SpecOwnedResource>,
}

impl DiffResult {
    /// Spec-owned resources the repo also declares — the ones an operator has
    /// to resolve by hand (drop the file, or stop managing the spec).
    pub fn spec_conflicts(&self) -> impl Iterator<Item = &SpecOwnedResource> {
        self.spec_owned.iter().filter(|s| s.is_conflict())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum OwnershipScope<'a> {
    Shared {
        previously_managed: &'a HashSet<String>,
    },
    Exclusive,
}

/// Knobs that change which diff entries are *materialized* (as opposed to
/// which ownership fence applies).
#[derive(Debug, Clone, Copy, Default)]
pub struct DiffOptions {
    /// Mirrors `apply --confirm-api-spec-deletion`. Off (the default),
    /// spec-owned live resources are never emitted as deletions. On, exclusive
    /// mode prunes them like anything else — the operator has said so
    /// explicitly. Shared mode ignores this: the state file is the fence there
    /// and a spec-owned resource was never in it.
    pub prune_spec_owned: bool,
}

/// Compare resources only when every live identity is unambiguous.
pub fn compute_diff(
    desired: &GatewayConfig,
    actual: &GatewayConfig,
) -> crate::error::Result<Vec<ResourceDiff>> {
    Ok(compute_diff_with_scope(desired, actual, OwnershipScope::Exclusive)?.diffs)
}

/// Compute a diff, honoring ownership constraints.
///
/// When `previously_managed` is `Some`, resources present in `actual` but not in
/// `previously_managed` (and not in `desired`) are classified as *unmanaged*
/// rather than as deletions. This models `shared` ownership: we only touch what
/// this repo has previously applied.
///
/// When `previously_managed` is `None`, all resources in `actual` not in
/// `desired` are emitted as `Delete` actions (the classic `exclusive` mode).
pub fn compute_diff_with_ownership(
    desired: &GatewayConfig,
    actual: &GatewayConfig,
    previously_managed: Option<&HashSet<String>>,
) -> crate::error::Result<DiffResult> {
    let scope = match previously_managed {
        Some(previously_managed) => OwnershipScope::Shared { previously_managed },
        None => OwnershipScope::Exclusive,
    };
    compute_diff_with_scope(desired, actual, scope)
}

pub fn compute_diff_with_scope(
    desired: &GatewayConfig,
    actual: &GatewayConfig,
    ownership_scope: OwnershipScope<'_>,
) -> crate::error::Result<DiffResult> {
    compute_diff_with_options(desired, actual, ownership_scope, DiffOptions::default())
}

pub fn compute_diff_with_options(
    desired: &GatewayConfig,
    actual: &GatewayConfig,
    ownership_scope: OwnershipScope<'_>,
    options: DiffOptions,
) -> crate::error::Result<DiffResult> {
    // Check all four kinds before any collection can collapse a live row or
    // yield a partial change set. Direct callers need the same backup boundary.
    crate::config::validate_unique_live_resource_keys(actual)?;
    let mut result = DiffResult::default();
    let ctx = CollectionContext {
        ownership_scope,
        options,
    };

    diff_collection(
        &desired.proxies,
        &actual.proxies,
        "Proxy",
        |p| p.id.clone(),
        |p| p.namespace.clone(),
        |p| p.api_spec_id.clone(),
        |p| p.labels.get("provisioned-by").cloned(),
        ctx,
        &mut result,
    );
    diff_collection(
        &desired.consumers,
        &actual.consumers,
        "Consumer",
        |c| c.id.clone(),
        |c| c.namespace.clone(),
        // Consumers are never provisioned by spec ingestion — the admin API's
        // `api_spec_id` tag exists on proxies, upstreams and plugin configs only.
        |_| None,
        |c| c.labels.get("provisioned-by").cloned(),
        ctx,
        &mut result,
    );
    diff_collection(
        &desired.upstreams,
        &actual.upstreams,
        "Upstream",
        |u| u.id.clone(),
        |u| u.namespace.clone(),
        |u| u.api_spec_id.clone(),
        |u| u.labels.get("provisioned-by").cloned(),
        ctx,
        &mut result,
    );
    diff_collection(
        &desired.plugin_configs,
        &actual.plugin_configs,
        "PluginConfig",
        |p| p.id.clone(),
        |p| p.namespace.clone(),
        |p| p.api_spec_id.clone(),
        |p| p.labels.get("provisioned-by").cloned(),
        ctx,
        &mut result,
    );

    // `actual` is walked through a HashMap, so all three buckets come out in
    // arbitrary order. They are rendered verbatim into PR comments and plan
    // output — sort them so re-runs of an unchanged config produce an
    // unchanged report. `(namespace, kind, id)` is the canonical identity used
    // by `state_key` and rejected as a duplicate by
    // `validate_unique_resource_keys`, so it is a total order here.
    result
        .diffs
        .sort_by(|a, b| (&a.namespace, &a.kind, &a.id).cmp(&(&b.namespace, &b.kind, &b.id)));
    result
        .unmanaged
        .sort_by(|a, b| (&a.namespace, &a.kind, &a.id).cmp(&(&b.namespace, &b.kind, &b.id)));
    result
        .spec_owned
        .sort_by(|a, b| (&a.namespace, &a.kind, &a.id).cmp(&(&b.namespace, &b.kind, &b.id)));

    Ok(result)
}

pub fn state_key(namespace: &str, kind: &str, id: &str) -> String {
    format!(
        "{}:{}:{kind}:{}",
        STATE_KEY_PREFIX,
        encode_state_key_component(namespace),
        encode_state_key_component(id)
    )
}

pub fn state_key_namespace(key: &str) -> Option<String> {
    parse_state_key(key).map(|(namespace, _kind, _id)| decode_state_key_component(namespace))
}

pub fn state_key_kind(key: &str) -> Option<&str> {
    parse_state_key(key).map(|(_namespace, kind, _id)| kind)
}

const STATE_KEY_PREFIX: &str = "__gitforgeops_state_key_v2";
const STATE_KEY_KINDS: [&str; 4] = ["Proxy", "Consumer", "Upstream", "PluginConfig"];

fn parse_state_key(key: &str) -> Option<(&str, &str, &str)> {
    let mut parts = key.splitn(4, ':');
    let prefix = parts.next()?;
    if prefix != STATE_KEY_PREFIX {
        return None;
    }
    let namespace = parts.next()?;
    let kind = parts.next()?;
    let id = parts.next()?;
    if !namespace.is_empty() && !id.is_empty() && is_state_key_kind(kind) {
        Some((namespace, kind, id))
    } else {
        None
    }
}

fn is_state_key_kind(value: &str) -> bool {
    STATE_KEY_KINDS.contains(&value)
}

fn encode_state_key_component(value: &str) -> String {
    value.replace('%', "%25").replace(':', "%3A")
}

fn decode_state_key_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let first = chars.next();
            let second = chars.next();
            match (first, second) {
                (Some('2'), Some('5')) => out.push('%'),
                (Some('3'), Some('A')) | (Some('3'), Some('a')) => out.push(':'),
                (Some(a), Some(b)) => {
                    out.push('%');
                    out.push(a);
                    out.push(b);
                }
                (Some(a), None) => {
                    out.push('%');
                    out.push(a);
                }
                (None, _) => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// The per-run knobs `diff_collection` needs, bundled so the argument list
/// stays readable.
#[derive(Debug, Clone, Copy)]
struct CollectionContext<'a> {
    ownership_scope: OwnershipScope<'a>,
    options: DiffOptions,
}

#[allow(clippy::too_many_arguments)]
fn diff_collection<T: serde::Serialize + PassthroughFields>(
    desired: &[T],
    actual: &[T],
    kind: &str,
    id_fn: impl Fn(&T) -> String,
    ns_fn: impl Fn(&T) -> String,
    spec_fn: impl Fn(&T) -> Option<String>,
    provisioner_fn: impl Fn(&T) -> Option<String>,
    ctx: CollectionContext<'_>,
    result: &mut DiffResult,
) {
    let desired_map: std::collections::HashMap<(String, String), &T> =
        desired.iter().map(|r| ((ns_fn(r), id_fn(r)), r)).collect();
    let actual_map: std::collections::HashMap<(String, String), &T> =
        actual.iter().map(|r| ((ns_fn(r), id_fn(r)), r)).collect();

    for ((namespace, id), desired_res) in &desired_map {
        match actual_map.get(&(namespace.clone(), id.clone())) {
            Some(actual_res) => {
                // The live row belongs to a spec import. Modifying it would be
                // reverted on the next `PUT /api-specs`, so record the
                // ownership conflict and emit no Modify. Reported even when
                // the fields happen to agree today: two owners writing one row
                // is the finding, not the current field delta.
                if let Some(api_spec_id) = spec_fn(actual_res) {
                    result.spec_owned.push(SpecOwnedResource {
                        kind: kind.to_string(),
                        id: id.clone(),
                        namespace: namespace.clone(),
                        api_spec_id,
                        declared_in_repo: true,
                        pruned: false,
                        // A declared row is never pruned, whatever the mode.
                        prune_eligible: false,
                    });
                    continue;
                }
                let mut details = compare_fields(kind, *desired_res, *actual_res);
                // Redact at construction, not at print time: a `FieldChange`
                // is rendered by plan/diff stdout *and* by the PR comment, and
                // a secret that never enters the struct cannot be forgotten by
                // one of them.
                redact_sensitive_leaves(kind, &mut details);
                if !details.is_empty() {
                    result.diffs.push(ResourceDiff {
                        action: DiffAction::Modify,
                        kind: kind.to_string(),
                        id: id.clone(),
                        namespace: namespace.clone(),
                        details,
                        provisioned_by: None,
                    });
                }
            }
            None => {
                result.diffs.push(ResourceDiff {
                    action: DiffAction::Add,
                    kind: kind.to_string(),
                    id: id.clone(),
                    namespace: namespace.clone(),
                    details: Vec::new(),
                    provisioned_by: None,
                });
            }
        }
    }

    for ((namespace, id), actual_res) in &actual_map {
        if desired_map.contains_key(&(namespace.clone(), id.clone())) {
            continue;
        }

        // Spec-owned rows are off-limits to the repo's prune in both modes.
        // Exclusive mode can still be told to take them, but only through the
        // explicit `--confirm-api-spec-deletion` opt-in.
        if let Some(api_spec_id) = spec_fn(actual_res) {
            let prune_eligible = matches!(ctx.ownership_scope, OwnershipScope::Exclusive);
            let prune = prune_eligible && ctx.options.prune_spec_owned;
            result.spec_owned.push(SpecOwnedResource {
                kind: kind.to_string(),
                id: id.clone(),
                namespace: namespace.clone(),
                api_spec_id,
                declared_in_repo: false,
                pruned: prune,
                prune_eligible,
            });
            if !prune {
                continue;
            }
            result.diffs.push(ResourceDiff {
                action: DiffAction::Delete,
                kind: kind.to_string(),
                id: id.clone(),
                namespace: namespace.clone(),
                details: Vec::new(),
                provisioned_by: provisioner_fn(actual_res),
            });
            continue;
        }

        match ctx.ownership_scope {
            OwnershipScope::Shared { previously_managed } => {
                let was_managed = previously_managed.contains(&state_key(namespace, kind, id));
                if was_managed {
                    // We previously applied this resource, repo no longer declares
                    // it → delete.
                    result.diffs.push(ResourceDiff {
                        action: DiffAction::Delete,
                        kind: kind.to_string(),
                        id: id.clone(),
                        namespace: namespace.clone(),
                        details: Vec::new(),
                        provisioned_by: provisioner_fn(actual_res),
                    });
                } else {
                    // Admin-added, never managed by us → leave alone.
                    result.unmanaged.push(UnmanagedResource {
                        kind: kind.to_string(),
                        id: id.clone(),
                        namespace: namespace.clone(),
                    });
                }
            }
            OwnershipScope::Exclusive => {
                // Exclusive mode: everything not in desired gets deleted.
                result.diffs.push(ResourceDiff {
                    action: DiffAction::Delete,
                    kind: kind.to_string(),
                    id: id.clone(),
                    namespace: namespace.clone(),
                    details: Vec::new(),
                    provisioned_by: provisioner_fn(actual_res),
                });
            }
        }
    }
}

/// Field-level delta between one desired and one live resource.
///
/// Unknown top-level fields (`config::schema::PassthroughFields`) are part of
/// the comparison in one direction only. A key the *repo* declares is compared
/// like any other field: declaring it is how a repo takes ownership of it, and
/// export/apply push it. A key that only the *live* resource carries — a field
/// a newer gateway invented that this client does not model and the repo never
/// named — is skipped. Reporting it would turn every gateway upgrade into
/// permanent, unfixable drift on every resource: `apply` cannot clear it (the
/// gateway re-adds its own field) and `drift-check --exit-on-drift` would never
/// go green again. Same rule as unmanaged resources: what the repo never
/// claimed, the repo does not reconcile.
/// Whether `value` has Ferrum Edge's `basicauth` `password_hash` format
/// (`hmac_sha256:<64 lowercase hex>`).
fn is_valid_basicauth_password_hash(value: &str) -> bool {
    value.strip_prefix("hmac_sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn plaintext_basicauth_password(entry: &serde_json::Value) -> Option<&str> {
    let map = entry.as_object()?;
    if map.len() != 1 {
        return None;
    }
    map.get("password").and_then(serde_json::Value::as_str)
}

fn hashed_basicauth_password_hash(entry: &serde_json::Value) -> Option<&str> {
    let map = entry.as_object()?;
    if map.len() != 1 {
        return None;
    }
    map.get("password_hash")
        .and_then(serde_json::Value::as_str)
        .filter(|value| is_valid_basicauth_password_hash(value))
}

/// Mask unresolved brokered `basicauth` `password` placeholders against valid
/// live `password_hash` entries so `diff` / `plan` / `review` without a bundle
/// do not report false drift on an unresolved slot while keeping shape, count,
/// malformed hashes, and resolved passwords authoritative.
fn mask_unresolved_basicauth_passwords(
    namespace: &str,
    id: &str,
    desired_basic: &serde_json::Value,
    live_basic: &mut serde_json::Value,
    unresolved: &HashSet<&str>,
) {
    match (desired_basic, live_basic) {
        (serde_json::Value::Array(d_entries), serde_json::Value::Array(a_entries))
            if d_entries.len() == a_entries.len() =>
        {
            for (index, (d_entry, a_entry)) in
                d_entries.iter().zip(a_entries.iter_mut()).enumerate()
            {
                let slot = consumer_credential_slot(
                    namespace,
                    id,
                    "basicauth",
                    &[
                        ConfigPathComponent::Index(index),
                        ConfigPathComponent::Key("password".to_string()),
                    ],
                );
                if unresolved.contains(slot.as_str())
                    && plaintext_basicauth_password(d_entry).is_some()
                    && hashed_basicauth_password_hash(a_entry).is_some()
                {
                    *a_entry = d_entry.clone();
                }
            }
        }
        (d_entry @ serde_json::Value::Object(_), a_entry @ serde_json::Value::Object(_)) => {
            let slot = consumer_credential_slot(
                namespace,
                id,
                "basicauth",
                &[ConfigPathComponent::Key("password".to_string())],
            );
            if unresolved.contains(slot.as_str())
                && plaintext_basicauth_password(d_entry).is_some()
                && hashed_basicauth_password_hash(a_entry).is_some()
            {
                *a_entry = d_entry.clone();
            }
        }
        _ => {}
    }
}

/// Derive the non-secret cryptographic binding stored in `.state/<env>.json`
/// for one API-mode Consumer `basicauth` `password` entry.
///
/// The MAC is keyed by the gateway's own stored `password_hash` and covers the
/// namespace, consumer id, entry index, and desired plaintext password. Neither
/// the plaintext password nor the gateway hash is ever written to state, and
/// GitForgeOps never reads `FERRUM_BASIC_AUTH_HMAC_SECRET`. Changing either the
/// desired password (bundle reseed / failed rotation push) or the live gateway
/// hash (out-of-band edit) breaks the binding and surfaces drift immediately.
pub fn basicauth_password_binding(
    namespace: &str,
    id: &str,
    index: usize,
    desired_password: &str,
    live_password_hash: &str,
) -> String {
    use aws_lc_rs::hmac;

    let key = hmac::Key::new(hmac::HMAC_SHA256, live_password_hash.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"gitforgeops:basicauth-binding:v1\0");
    ctx.update(namespace.as_bytes());
    ctx.update(b"\0");
    ctx.update(id.as_bytes());
    ctx.update(b"\0");
    ctx.update(index.to_string().as_bytes());
    ctx.update(b"\0");
    ctx.update(desired_password.as_bytes());
    let tag = ctx.sign();
    let mut out = String::with_capacity("hmac_sha256_binding:v1:".len() + tag.as_ref().len() * 2);
    out.push_str("hmac_sha256_binding:v1:");
    for byte in tag.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether `value` is a valid versioned `basicauth` binding tag
/// (`hmac_sha256_binding:v1:<64 lowercase hex>`).
pub fn is_valid_basicauth_binding_tag(value: &str) -> bool {
    value
        .strip_prefix("hmac_sha256_binding:v1:")
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// Extract the `(collection_len, live_password_hash)` at `index` from a live
/// Consumer's `basicauth` credentials. Returns `None` if the entry is absent
/// or does not carry a valid `hmac_sha256:<64 hex>` hash.
pub fn extract_basicauth_password_hash_at(
    consumer: &Consumer,
    index: usize,
) -> Option<(usize, &str)> {
    match consumer.credentials.get("basicauth")? {
        serde_json::Value::Array(entries) => {
            let hash = hashed_basicauth_password_hash(entries.get(index)?)?;
            Some((entries.len(), hash))
        }
        entry @ serde_json::Value::Object(_) if index == 0 => {
            let hash = hashed_basicauth_password_hash(entry)?;
            Some((1, hash))
        }
        _ => None,
    }
}

/// Whether `live` matches `desired` on every field except `created_at`,
/// `updated_at`, and `credentials.basicauth`. Used before certifying a
/// post-write `basicauth` binding so a concurrent edit to any other field
/// refuses certification.
pub fn consumer_matches_desired_except_basicauth(desired: &Consumer, live: &Consumer) -> bool {
    let mut desired_copy = desired.clone();
    let mut live_copy = live.clone();
    desired_copy.credentials.remove("basicauth");
    live_copy.credentials.remove("basicauth");
    compare_fields("Consumer", &desired_copy, &live_copy).is_empty()
}

/// Whether `consumer` declares at least one plaintext `basicauth` `password`
/// entry (`{"password": <string>}`).
pub fn consumer_has_plaintext_basicauth(consumer: &Consumer) -> bool {
    match consumer.credentials.get("basicauth") {
        Some(serde_json::Value::Array(entries)) => entries
            .iter()
            .any(|entry| plaintext_basicauth_password(entry).is_some()),
        Some(entry @ serde_json::Value::Object(_)) => plaintext_basicauth_password(entry).is_some(),
        _ => false,
    }
}

/// Compute per-entry cryptographic bindings for a Consumer's plaintext
/// `basicauth` passwords against its live gateway `password_hash` entries.
///
/// Returns `None` when the Consumer has no plaintext `basicauth` entries, when
/// the desired/live shapes or lengths differ, or when any plaintext entry is
/// not paired with a valid live `hmac_sha256:<64 hex>` hash.
pub fn compute_consumer_basicauth_bindings(
    desired: &Consumer,
    live: &Consumer,
) -> Option<Vec<String>> {
    let desired_basic = desired.credentials.get("basicauth")?;
    let live_basic = live.credentials.get("basicauth")?;
    match (desired_basic, live_basic) {
        (serde_json::Value::Array(d_entries), serde_json::Value::Array(a_entries))
            if d_entries.len() == a_entries.len() =>
        {
            let mut bindings = Vec::with_capacity(d_entries.len());
            let mut has_plaintext = false;
            for (index, (d_entry, a_entry)) in d_entries.iter().zip(a_entries.iter()).enumerate() {
                if let Some(password) = plaintext_basicauth_password(d_entry) {
                    let live_hash = hashed_basicauth_password_hash(a_entry)?;
                    bindings.push(basicauth_password_binding(
                        &desired.namespace,
                        &desired.id,
                        index,
                        password,
                        live_hash,
                    ));
                    has_plaintext = true;
                } else {
                    bindings.push(String::new());
                }
            }
            has_plaintext.then_some(bindings)
        }
        (d_entry @ serde_json::Value::Object(_), a_entry @ serde_json::Value::Object(_)) => {
            let password = plaintext_basicauth_password(d_entry)?;
            let live_hash = hashed_basicauth_password_hash(a_entry)?;
            Some(vec![basicauth_password_binding(
                &desired.namespace,
                &desired.id,
                0,
                password,
                live_hash,
            )])
        }
        _ => None,
    }
}

fn binding_matches(expected: &str, recorded: &str) -> bool {
    !recorded.is_empty()
        && aws_lc_rs::constant_time::verify_slices_are_equal(
            expected.as_bytes(),
            recorded.as_bytes(),
        )
        .is_ok()
}

/// Align API-mode `basicauth` plaintext `password` entries on `actual` ONLY
/// when `.state/<env>.json` carries a matching cryptographic binding for the
/// exact `(namespace, id, index, desired_password, live_password_hash)` tuple.
///
/// Missing bindings, changed desired passwords (bundle reseed or failed
/// rotation push), changed live hashes (out-of-band gateway edits), malformed
/// hashes, length changes, and explicit `password_hash` declarations are never
/// aligned and surface as drift / updates.
pub fn align_verified_basicauth_bindings(
    desired: &GatewayConfig,
    actual: &mut GatewayConfig,
    bindings: &BTreeMap<String, Vec<String>>,
) {
    if bindings.is_empty() {
        return;
    }
    let mut desired_consumers: HashMap<(&str, &str), &Consumer> =
        HashMap::with_capacity(desired.consumers.len());
    for consumer in &desired.consumers {
        desired_consumers
            .entry((consumer.namespace.as_str(), consumer.id.as_str()))
            .or_insert(consumer);
    }
    for live in &mut actual.consumers {
        let Some(expected) = desired_consumers.get(&(live.namespace.as_str(), live.id.as_str()))
        else {
            continue;
        };
        let key = state_key(&live.namespace, "Consumer", &live.id);
        let Some(recorded) = bindings.get(&key) else {
            continue;
        };
        let (Some(desired_basic), Some(actual_basic)) = (
            expected.credentials.get("basicauth"),
            live.credentials.get_mut("basicauth"),
        ) else {
            continue;
        };
        match (desired_basic, actual_basic) {
            (serde_json::Value::Array(d_entries), serde_json::Value::Array(a_entries))
                if d_entries.len() == a_entries.len() && d_entries.len() == recorded.len() =>
            {
                for (index, ((d_entry, a_entry), rec)) in d_entries
                    .iter()
                    .zip(a_entries.iter_mut())
                    .zip(recorded.iter())
                    .enumerate()
                {
                    if let (Some(password), Some(live_hash)) = (
                        plaintext_basicauth_password(d_entry),
                        hashed_basicauth_password_hash(a_entry),
                    ) {
                        let expected_binding = basicauth_password_binding(
                            &expected.namespace,
                            &expected.id,
                            index,
                            password,
                            live_hash,
                        );
                        if binding_matches(&expected_binding, rec) {
                            *a_entry = d_entry.clone();
                        }
                    }
                }
            }
            (d_entry @ serde_json::Value::Object(_), a_entry @ serde_json::Value::Object(_))
                if recorded.len() == 1 =>
            {
                if let (Some(password), Some(live_hash)) = (
                    plaintext_basicauth_password(d_entry),
                    hashed_basicauth_password_hash(a_entry),
                ) {
                    let expected_binding = basicauth_password_binding(
                        &expected.namespace,
                        &expected.id,
                        0,
                        password,
                        live_hash,
                    );
                    if binding_matches(&expected_binding, &recorded[0]) {
                        *a_entry = d_entry.clone();
                    }
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn compare_fields<T: serde::Serialize + PassthroughFields>(
    kind: &str,
    desired: &T,
    actual: &T,
) -> Vec<FieldChange> {
    let mut desired_val = serde_json::to_value(desired).unwrap_or_default();
    let mut actual_val = serde_json::to_value(actual).unwrap_or_default();
    // Compare sorted copies, but report association changes in wire order.
    let original_plugins = (kind == "Proxy").then(|| {
        (
            desired_val.get("plugins").cloned().unwrap_or_default(),
            actual_val.get("plugins").cloned().unwrap_or_default(),
        )
    });
    normalize_associations_for_comparison(kind, &mut desired_val);
    normalize_associations_for_comparison(kind, &mut actual_val);

    let mut changes = Vec::new();
    if desired_val == actual_val {
        return changes;
    }

    if let (serde_json::Value::Object(d_map), serde_json::Value::Object(a_map)) =
        (&desired_val, &actual_val)
    {
        for (key, d_val) in d_map {
            if key == "created_at" || key == "updated_at" {
                continue;
            }
            let a_val = a_map.get(key).unwrap_or(&serde_json::Value::Null);
            if d_val != a_val {
                let (d_val, a_val) = if key == "plugins" {
                    original_plugins
                        .as_ref()
                        .map(|(desired, actual)| (desired, actual))
                        .unwrap_or((d_val, a_val))
                } else {
                    (d_val, a_val)
                };
                changes.push(FieldChange {
                    field: key.clone(),
                    old_value: serde_json::to_string(a_val).unwrap_or_default(),
                    new_value: serde_json::to_string(d_val).unwrap_or_default(),
                });
            }
        }

        for (key, a_val) in a_map {
            if key == "created_at" || key == "updated_at" {
                continue;
            }
            // Live-only unmodelled field the repo never declared — not drift.
            if actual.passthrough().contains_key(key) && !desired.passthrough().contains_key(key) {
                continue;
            }
            if !d_map.contains_key(key) {
                changes.push(FieldChange {
                    field: key.clone(),
                    old_value: serde_json::to_string(a_val).unwrap_or_default(),
                    new_value: "null".to_string(),
                });
            }
        }
    }

    changes
}

/// Edge stores associations without a defined read order. Normalize only a
/// serialized comparison copy of Proxy.plugins; wire/export order and every
/// other array (including opaque plugin config) remain meaningful and intact.
pub(crate) fn normalize_associations_for_comparison(kind: &str, value: &mut serde_json::Value) {
    if kind != "Proxy" {
        return;
    }
    if let Some(serde_json::Value::Array(plugins)) = value.get_mut("plugins") {
        plugins.sort_by(|a, b| {
            a.get("plugin_config_id")
                .and_then(serde_json::Value::as_str)
                .cmp(
                    &b.get("plugin_config_id")
                        .and_then(serde_json::Value::as_str),
                )
        });
    }
}
