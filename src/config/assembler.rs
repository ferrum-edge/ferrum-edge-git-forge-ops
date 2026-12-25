use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use super::schema::{
    BackendScheme, GatewayConfig, MeshConfigSpec, PluginAssociation, PluginScope, Resource,
};
use super::strict::{self, LoadOptions};

/// Everything one load+assemble pass produces.
///
/// Mesh configuration is deliberately **not** a field on `GatewayConfig`.
/// ferrum-edge does have a `mesh:` key on its own gateway document, but it is
/// inert there — gateway file mode never reads it, and there is no `mesh`
/// section on `GET /backup` / `POST /restore`. The only consumer of a mesh
/// document is a mesh-protocol node reading a *standalone*
/// `{version: "1", mesh: {...}}` file whose loader is `deny_unknown_fields`
/// and rejects `proxies:` outright. Keeping the two documents apart in the
/// type system is what stops mesh config from ever leaking into the gateway
/// output (or a gateway resource into the mesh document).
#[derive(Debug, Clone, Default)]
pub struct AssembledOutput {
    pub gateway: GatewayConfig,
    /// `None` when the repo declares no `MeshConfig` resources at all — the
    /// signal that no mesh document should be written or validated.
    pub mesh: Option<MeshConfigSpec>,
    /// Directory namespace and diagnostic label of each selected mesh fragment.
    /// Retained across merging; namespaces inside mesh entries are not scope.
    pub mesh_sources: Vec<(String, String)>,
    /// Filter diagnosis populated by the CLI load boundary. Assembly itself
    /// leaves this at [`Default`]; `load_and_assemble_all` fills it after
    /// overlays and namespace selection.
    pub namespace_scope: super::namespace_guard::NamespaceScope,
}

impl AssembledOutput {
    /// Enforce exclusive ownership on the fragments that survived filtering.
    pub fn validate_mesh_scope(&self, env: &str, owned: &[String]) -> crate::error::Result<()> {
        let violations: Vec<String> = self
            .mesh_sources
            .iter()
            .filter(|(namespace, _)| !owned.contains(namespace))
            .map(|(namespace, label)| format!("MeshConfig {label} in namespace '{namespace}'"))
            .collect();
        if !violations.is_empty() {
            return Err(crate::error::Error::Config(format!(
                "exclusive env '{env}' declares ownership.namespaces={owned:?}, but desired mesh fragments include namespaces outside that list:\n  {}\nEither add the namespace to ownership.namespaces, move the fragment to an owned namespace, or switch ownership.mode to 'shared'.",
                violations.join("\n  ")
            )));
        }
        Ok(())
    }
}

/// Assemble loaded resources into a `GatewayConfig` plus an optional merged
/// mesh document.
///
/// Sets each gateway resource's `namespace` field to the directory-inferred
/// namespace when the spec's value is `ferrum`, which is both the serde
/// default for an omitted field and what an explicit `namespace: ferrum`
/// reads as. Any other explicit `namespace` wins over the directory. The
/// loader warns when an explicit value differs from the directory
/// ([`super::loader::namespace_mismatch_warning`]). Then canonicalizes consumer credentials via
/// [`normalize_consumer_credentials`] and proxy backend schemes via
/// [`normalize_proxy_backend_schemes`], fills the gateway's UDP/DTLS
/// amplification default via [`normalize_udp_amplification_defaults`], then
/// derives proxy-scoped plugin
/// associations via [`normalize_proxy_plugin_associations`]. Mesh fragments
/// are merged by [`merge_mesh_fragments`].
pub fn assemble(resources: Vec<(String, Resource)>) -> crate::error::Result<AssembledOutput> {
    assemble_with_namespace_filter(resources, None)
}

/// [`assemble`], restricting **mesh fragments** to those loaded from
/// `resources/<namespace_filter>/mesh/`.
///
/// Gateway resources are intentionally left alone here: they carry their own
/// `namespace` field (which may override the directory), so they are filtered
/// downstream by `select_config_namespace` on the effective namespace. A mesh
/// fragment has no such field — its directory *is* its only handle — so the
/// filter has to be applied at merge time or not at all.
pub fn assemble_with_namespace_filter(
    resources: Vec<(String, Resource)>,
    namespace_filter: Option<&str>,
) -> crate::error::Result<AssembledOutput> {
    let mut config = GatewayConfig::default();
    let mut mesh_fragments: Vec<(String, MeshConfigSpec)> = Vec::new();
    let mut mesh_sources = Vec::new();
    let mut mesh_fragment_ids: HashSet<(String, String)> = HashSet::new();

    for (namespace, resource) in resources {
        match resource {
            Resource::Proxy { mut spec } => {
                if spec.namespace == "ferrum" {
                    spec.namespace = namespace;
                }
                spec.labels
                    .entry("provisioned-by".to_string())
                    .or_insert_with(|| "ferrum-edge-git-forge-ops".to_string());
                config.proxies.push(spec);
            }
            Resource::Consumer { mut spec } => {
                if spec.namespace == "ferrum" {
                    spec.namespace = namespace;
                }
                spec.labels
                    .entry("provisioned-by".to_string())
                    .or_insert_with(|| "ferrum-edge-git-forge-ops".to_string());
                config.consumers.push(spec);
            }
            Resource::Upstream { mut spec } => {
                if spec.namespace == "ferrum" {
                    spec.namespace = namespace;
                }
                spec.labels
                    .entry("provisioned-by".to_string())
                    .or_insert_with(|| "ferrum-edge-git-forge-ops".to_string());
                config.upstreams.push(spec);
            }
            Resource::PluginConfig { mut spec } => {
                if spec.namespace == "ferrum" {
                    spec.namespace = namespace;
                }
                spec.labels
                    .entry("provisioned-by".to_string())
                    .or_insert_with(|| "ferrum-edge-git-forge-ops".to_string());
                config.plugin_configs.push(spec);
            }
            Resource::MeshConfig { id, spec } => {
                if let Some(filter) = namespace_filter {
                    if namespace != filter {
                        continue;
                    }
                }
                let label = match id {
                    Some(id) if !id.trim().is_empty() => {
                        // The loader names both files; this covers callers
                        // that assemble resources they built themselves.
                        if !mesh_fragment_ids.insert((namespace.clone(), id.clone())) {
                            return Err(crate::error::Error::Config(format!(
                                "duplicate MeshConfig fragment {namespace}/mesh/{id}; a fragment \
                                 id must be unique within its namespace"
                            )));
                        }
                        format!("{namespace}/mesh/{id}")
                    }
                    _ => format!("{namespace}/mesh"),
                };
                mesh_sources.push((namespace, label.clone()));
                mesh_fragments.push((label, spec));
            }
        }
    }

    normalize_consumer_credentials(&mut config);
    normalize_proxy_backend_schemes(&mut config);
    normalize_udp_amplification_defaults(&mut config);
    normalize_proxy_plugin_associations(&mut config);

    Ok(AssembledOutput {
        gateway: config,
        mesh: merge_mesh_fragments(mesh_fragments)?,
        mesh_sources,
        namespace_scope: super::namespace_guard::NamespaceScope::default(),
    })
}

/// Derive the associations ferrum-edge stores when a proxy-scoped plugin is
/// written. Run after overlays and namespace inference, before comparison,
/// security/policy analysis, export or apply, so they all see the same graph.
///
/// Keep explicit associations in their authored order (first occurrence wins)
/// and append missing derived IDs in lexical order, independent of resource
/// load order. Disabled configs still have stored associations; whether they
/// execute is decided by `plugin_catalog::effective_plugins`.
///
/// Only a `scope: proxy` config in the proxy's effective namespace contributes
/// an association. Global and proxy-group configs are never auto-attached.
/// Explicit invalid references are retained for validation/security findings,
/// not silently repaired. Repeating normalization is a no-op.
pub fn normalize_proxy_plugin_associations(config: &mut GatewayConfig) {
    let mut scoped: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for plugin in &config.plugin_configs {
        if plugin.scope == PluginScope::Proxy {
            if let Some(proxy_id) = plugin.proxy_id.as_deref() {
                scoped
                    .entry((plugin.namespace.as_str(), proxy_id))
                    .or_default()
                    .insert(plugin.id.as_str());
            }
        }
    }

    for proxy in &mut config.proxies {
        let mut seen = HashSet::new();
        proxy
            .plugins
            .retain(|association| seen.insert(association.plugin_config_id.clone()));
        if let Some(plugin_ids) = scoped.get(&(proxy.namespace.as_str(), proxy.id.as_str())) {
            for plugin_id in plugin_ids {
                if seen.insert((*plugin_id).to_string()) {
                    proxy.plugins.push(PluginAssociation {
                        plugin_config_id: (*plugin_id).to_string(),
                    });
                }
            }
        }
    }
}

/// Fold every `MeshConfig` fragment into the single document a mesh node
/// loads.
///
/// Every mesh node reads the *same* `{version, mesh}` document and derives its
/// own slice from it, so there is exactly one merged object no matter how many
/// files or namespaces contributed to it.
///
/// * **Collection fields concatenate** in load order. Cross-references inside
///   a mesh document (a service naming a workload's SPIFFE ID, a policy naming
///   a service) are resolved against the merged whole, so splitting a mesh
///   across files is purely an authoring convenience.
/// * **`workloads` and `services` additionally check identity.** Both have a
///   mesh-wide primary key (`spiffe_id`; `(name, namespace)`) — the same keys
///   overlays merge on — so two fragments defining one key differently is an
///   authoring conflict, not a longer list, and is rejected naming both
///   fragments. Byte-identical duplicates are deduplicated instead. See
///   [`merge_mesh_identified_collection`].
/// * **Scalar / singleton fields take the one value that is set.** Two
///   fragments setting the *same* value agree and are accepted; two fragments
///   setting *different* values are a genuine authoring conflict with no
///   defensible resolution (last-writer-wins would depend on directory walk
///   order), so it is an error naming both fragments.
///
/// Returns `None` when there were no fragments at all — distinct from
/// `Some(default)`, which would mean "a mesh document was authored and it
/// happens to be empty".
pub fn merge_mesh_fragments(
    fragments: Vec<(String, MeshConfigSpec)>,
) -> crate::error::Result<Option<MeshConfigSpec>> {
    if fragments.is_empty() {
        return Ok(None);
    }

    let mut merged = MeshConfigSpec::default();
    // Remembers which fragment last set each singleton, so a conflict error
    // can name both sides instead of just the loser.
    let mut singleton_origin: HashMap<&'static str, String> = HashMap::new();
    // Per identified collection (`workloads`, `services`): identity -> merged
    // position and defining fragment.
    let mut workload_index = IdentityIndex::new();
    let mut service_index = IdentityIndex::new();

    for (origin, fragment) in fragments {
        let MeshConfigSpec {
            istio_root_namespace,
            workloads,
            services,
            mesh_policies,
            ext_authz_providers,
            peer_authentications,
            service_entries,
            request_authentications,
            telemetry_resources,
            destination_rules,
            virtual_service_cors_policies,
            virtual_service_http_routes,
            proxy_configs,
            sidecars,
            waypoint_bindings,
            trust_bundles,
            multi_cluster,
            outbound_traffic_policy,
            extension_configs,
        } = fragment;

        // `workloads` and `services` have mesh-wide primary keys, so two
        // fragments defining the same one is an authoring conflict rather than
        // a longer list — see `merge_mesh_identified_collection`.
        merge_mesh_identified_collection(
            "workloads",
            &mut merged.workloads,
            workloads,
            ArrayIdentity::MeshWorkloadSpiffeId,
            &origin,
            &mut workload_index,
        )?;
        merge_mesh_identified_collection(
            "services",
            &mut merged.services,
            services,
            ArrayIdentity::MeshServiceNameNamespace,
            &origin,
            &mut service_index,
        )?;
        merged.mesh_policies.extend(mesh_policies);
        merged.ext_authz_providers.extend(ext_authz_providers);
        merged.peer_authentications.extend(peer_authentications);
        merged.service_entries.extend(service_entries);
        merged
            .request_authentications
            .extend(request_authentications);
        merged.telemetry_resources.extend(telemetry_resources);
        merged.destination_rules.extend(destination_rules);
        merged
            .virtual_service_cors_policies
            .extend(virtual_service_cors_policies);
        merged
            .virtual_service_http_routes
            .extend(virtual_service_http_routes);
        merged.proxy_configs.extend(proxy_configs);
        merged.sidecars.extend(sidecars);
        merged.waypoint_bindings.extend(waypoint_bindings);
        merged.extension_configs.extend(extension_configs);

        merge_mesh_singleton(
            "istio_root_namespace",
            &mut merged.istio_root_namespace,
            istio_root_namespace,
            &origin,
            &mut singleton_origin,
        )?;
        merge_mesh_singleton(
            "trust_bundles",
            &mut merged.trust_bundles,
            trust_bundles,
            &origin,
            &mut singleton_origin,
        )?;
        merge_mesh_singleton(
            "multi_cluster",
            &mut merged.multi_cluster,
            multi_cluster,
            &origin,
            &mut singleton_origin,
        )?;
        merge_mesh_singleton(
            "outbound_traffic_policy",
            &mut merged.outbound_traffic_policy,
            outbound_traffic_policy,
            &origin,
            &mut singleton_origin,
        )?;
    }

    Ok(Some(merged))
}

/// Identity of an entry in one identified mesh collection -> its position in
/// the merged list and the fragment that defined it. One per collection,
/// carried across every fragment of a merge.
type IdentityIndex = HashMap<String, (usize, String)>;

/// Concatenate one mesh collection whose entries carry a mesh-wide identity,
/// rejecting two fragments that define the *same* identity differently.
///
/// The identity rules are the overlay rules ([`array_merge_identity`]):
/// workloads are keyed by `spiffe_id`, services by `(name, namespace)`. Those
/// are the mesh's own primary keys — a workload's SPIFFE ID is how every
/// policy, waypoint binding and authorization rule refers to it — so a merged
/// document holding two different entries under one key has no defensible
/// reading. Which one wins would depend on directory walk order, exactly the
/// reason [`merge_mesh_singleton`] refuses conflicting scalars.
///
/// Three cases:
///
/// * **New identity** — appended and recorded in `index` with its merged
///   position and fragment, so a later duplicate is a hash lookup rather than
///   a rescan of the merged list, and a conflict can name both sides.
/// * **Same identity, deep-equal entry** — the fragments agree. Deduplicated
///   silently: shared boilerplate copied into two fragments is harmless, and
///   emitting the entry twice would be a document the gateway then has to
///   reconcile.
/// * **Same identity, different entry** — `Error::Config` naming the identity
///   and both fragments.
///
/// Entries with no readable identity (a workload with no `spiffe_id`, a
/// service missing `name` or `namespace`) are appended unchecked;
/// `ferrum-edge validate -m mesh` is the authority on required fields and
/// reports them far better than a merge-time guess could.
///
/// Every other mesh collection stays a plain concatenation: `mesh_policies`,
/// `peer_authentications`, `service_entries`, `destination_rules`, `sidecars`
/// and friends are lists of rules, where two entries that look similar are two
/// rules and both apply.
fn merge_mesh_identified_collection(
    field: &'static str,
    merged: &mut Vec<serde_json::Value>,
    incoming: Vec<serde_json::Value>,
    identity: ArrayIdentity,
    origin: &str,
    index: &mut IdentityIndex,
) -> crate::error::Result<()> {
    for item in incoming {
        let Some(item_identity) = array_item_identity(&item, identity) else {
            merged.push(item);
            continue;
        };

        match index.get(&item_identity) {
            Some((position, _)) if merged.get(*position) == Some(&item) => continue,
            Some((_, previous)) => {
                return Err(crate::error::Error::Config(format!(
                    "conflicting mesh `{field}` entry {item_identity}: fragment {previous} and \
                     fragment {origin} both define it, with different contents. Mesh {field} are \
                     keyed by {}, so only one definition can apply — merge them into a single \
                     fragment, or give the entries distinct identities.",
                    identity_key_description(identity)
                )));
            }
            None => {
                index.insert(item_identity, (merged.len(), origin.to_string()));
                merged.push(item);
            }
        }
    }
    Ok(())
}

/// Human-readable name of the fields an [`ArrayIdentity`] is built from, for
/// conflict messages.
fn identity_key_description(identity: ArrayIdentity) -> &'static str {
    match identity {
        ArrayIdentity::MeshWorkloadSpiffeId => "spiffe_id",
        ArrayIdentity::MeshServiceNameNamespace => "(name, namespace)",
        ArrayIdentity::Generic => "id / name",
    }
}

fn merge_mesh_singleton<T: PartialEq + std::fmt::Debug>(
    field: &'static str,
    slot: &mut Option<T>,
    incoming: Option<T>,
    origin: &str,
    origins: &mut HashMap<&'static str, String>,
) -> crate::error::Result<()> {
    let Some(incoming) = incoming else {
        return Ok(());
    };

    match slot {
        Some(existing) if *existing != incoming => {
            let previous = origins
                .get(field)
                .cloned()
                .unwrap_or_else(|| "<unknown>".to_string());
            Err(crate::error::Error::Config(format!(
                "conflicting mesh `{field}`: fragment {previous} sets {existing:?} but fragment \
                 {origin} sets {incoming:?}. A mesh document has exactly one value for this \
                 field — set it in one fragment, or make both fragments agree."
            )))
        }
        Some(_) => Ok(()),
        None => {
            *slot = Some(incoming);
            origins.insert(field, origin.to_string());
            Ok(())
        }
    }
}

/// Canonicalize every consumer credential to ferrum-edge's array-of-entries
/// form: `keyauth: {key: K}` becomes `keyauth: [{key: K}]`.
///
/// ferrum-edge stores each credential type as an **array**. A bare object is
/// tolerated by admin-API writes (normalized server-side), but `GET /backup`
/// always returns the array form — so a repo YAML written in the object form
/// diffs as modified against the live gateway on every single run, forever,
/// and `drift-check --exit-on-drift` never goes green. Normalizing here, once,
/// before anything diffs, hashes, or serializes, means the desired config and
/// the gateway's own representation agree.
///
/// Applied to **all** credential keys, recognized (`basicauth`, `keyauth`,
/// `jwt`, `hmac_auth`, `mtls_auth`) or not: the gateway normalizes every entry
/// in the map on write, so limiting this to the known five would leave custom
/// types drifting for exactly the same reason.
///
/// Only objects are wrapped. Arrays are already canonical (this function is
/// idempotent), and scalars are left alone — wrapping a string would change
/// its meaning, and ferrum-edge rejects that shape anyway with a better
/// message than gitforgeops could produce.
///
/// # Slot stability
///
/// This runs before the secret resolver walks the credential tree, so
/// placeholders are now one array level deeper than they used to be. Slot
/// names are unaffected: the walker elides array index 0, so
/// `keyauth: {key: "${…}"}` and `keyauth: [{key: "${…}"}]` both derive
/// `<ns>/<id>/keyauth/key`. Existing allocations therefore survive the
/// upgrade instead of orphaning and regenerating. See
/// `secrets::resolver::is_elided`.
///
/// # Round-trip hazard
///
/// Omitting `keyauth`, `jwt`, `hmac_auth` or `mtls_auth` from a consumer
/// **deletes** those entries on the gateway; omitting `basicauth`
/// **preserves** what is already stored. Unknown map keys are refused by
/// validate/plan/broker before apply. Normalization does not change which
/// keys are present, so it cannot itself delete anything — but it is worth
/// knowing that an empty array (`keyauth: []`) is the explicit "remove
/// these" spelling, not a no-op.
pub fn normalize_consumer_credentials(config: &mut GatewayConfig) {
    for consumer in config.consumers.iter_mut() {
        for value in consumer.credentials.values_mut() {
            if value.is_object() {
                let entry = std::mem::replace(value, serde_json::Value::Null);
                *value = serde_json::Value::Array(vec![entry]);
            }
        }
    }
}

/// Resolve every HTTP-family proxy's `backend_scheme` to the value the gateway
/// will store for it.
///
/// ferrum-edge canonicalizes the field on write:
/// `Proxy::resolve_dispatch_kind_fields` (`src/config/types.rs`) sets
/// `backend_scheme = Some(effective_scheme())` for every **non-stream** proxy,
/// and the DB column defaults to `https` besides. So a proxy that omits the
/// field in the repo comes back from `GET /backup` as `backend_scheme: https`.
/// Without normalizing here, `compare_fields` sees desired `null` versus live
/// `"https"` and reports a Modify on every run, and `breaking.rs` reports
/// "backend_scheme changed" on every PR that touches such a proxy — drift and a
/// breaking-change banner that no edit can clear.
///
/// **Stream proxies are deliberately left alone.** The gateway does *not*
/// default a stream proxy's scheme (its `effective_scheme` returns a `tcp`
/// sentinel that is never dispatched on); it rejects the config in validation
/// instead. Inventing `tcp` here would convert a clear "stream proxy is missing
/// backend_scheme" validation error into a silently-wrong `tcp` proxy that may
/// have meant `tcps` or `udp`. The stream discriminator is `listen_port`, the
/// same one the gateway uses.
///
/// Idempotent: a proxy that already names a scheme keeps it, whatever it is.
pub fn normalize_proxy_backend_schemes(config: &mut GatewayConfig) {
    for proxy in config.proxies.iter_mut() {
        if proxy.backend_scheme.is_none() && !crate::plugin_catalog::is_stream_proxy(proxy) {
            proxy.backend_scheme = Some(BackendScheme::Https);
        }
    }
}

/// The response amplification budget ferrum-edge stores for a UDP or DTLS
/// proxy that names none: `DEFAULT_UDP_AMPLIFICATION_FACTOR` in Edge's
/// `src/udp_amplification.rs` (8.0 from v1.1.0 to the pinned v1.2.0).
pub const EDGE_DEFAULT_UDP_AMPLIFICATION_FACTOR: f32 = 8.0;

/// Give every UDP or DTLS proxy that omits
/// `udp_max_response_amplification_factor` the value the gateway will store.
///
/// ferrum-edge's `Proxy::normalize_fields` (`src/config/types.rs`) runs on every
/// write and sets the factor to [`EDGE_DEFAULT_UDP_AMPLIFICATION_FACTOR`] when
/// the proxy's dispatch kind is UDP (`backend_scheme` `udp` or `dtls`) and the
/// field is unset, so `GET /backup` returns `8.0`. Without mirroring that here,
/// `compare_fields` sees desired `null` versus live `8.0` and reports a Modify
/// on every run, `apply` rewrites the proxy every time, and
/// `diff --exit-on-drift` never exits 0 (#848).
///
/// An explicit value, including the `0` "unlimited" sentinel, is kept as
/// written. Other schemes are untouched: the gateway leaves them `None`.
/// Idempotent.
pub fn normalize_udp_amplification_defaults(config: &mut GatewayConfig) {
    for proxy in config.proxies.iter_mut() {
        if matches!(
            proxy.backend_scheme,
            Some(BackendScheme::Udp) | Some(BackendScheme::Dtls)
        ) && proxy.udp_max_response_amplification_factor.is_none()
        {
            proxy.udp_max_response_amplification_factor =
                Some(EDGE_DEFAULT_UDP_AMPLIFICATION_FACTOR);
        }
    }
}

/// Deep-merge overlay resources into the base set by matching on resource
/// kind, effective namespace, and `id`.
///
/// Overlay files are **partial** — they only contain the fields to override,
/// not all required fields. This function parses them as raw YAML values
/// (not typed `Resource` structs) and merges into the base resource's JSON
/// representation. Arrays replace the base value by default so overlays can
/// narrow restrictive lists. A short, kind-specific list of arrays is
/// *additive* instead, merging by item identity — see
/// [`array_merge_identity`].
///
/// Mesh fragments participate on the same terms as the gateway kinds. They
/// match on `(namespace, "MeshConfig", fragment id)`, where the fragment id
/// defaults to the file stem on both sides, so
/// `overlays/<env>/<ns>/mesh/core.yaml` deep-merges onto
/// `resources/<ns>/mesh/core.yaml`.
pub fn apply_overlay(
    base: &mut [(String, Resource)],
    overlay_dir: &Path,
) -> crate::error::Result<()> {
    apply_overlay_with_options(base, overlay_dir, LoadOptions::STRICT)
}

/// [`apply_overlay`] with an explicit unknown-field policy.
///
/// The merged document is re-validated through the strict loader, so an overlay
/// is free to *set* an unknown top-level field (or override one the base
/// declared) on exactly the same terms as the base tree.
pub fn apply_overlay_with_options(
    base: &mut [(String, Resource)],
    overlay_dir: &Path,
    options: LoadOptions,
) -> crate::error::Result<()> {
    // `overlays/` itself, not only `overlays/<env>`, must not lead out of the
    // checkout (GHSA-hfxp-g32w-pf8f).
    super::repo_file::refuse_symlinked_ancestors(overlay_dir)?;
    let root_metadata = match std::fs::symlink_metadata(overlay_dir) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(crate::error::Error::Config(format!(
                "configured overlay directory does not exist or is not a directory: {}",
                overlay_dir.display()
            )));
        }
        Err(source) => {
            return Err(crate::error::Error::FileRead {
                path: overlay_dir.to_path_buf(),
                source,
            });
        }
    };
    if root_metadata.file_type().is_symlink() {
        return Err(crate::error::Error::ConfigSymlink(
            overlay_dir.to_path_buf(),
        ));
    }
    if !root_metadata.is_dir() {
        return Err(crate::error::Error::Config(format!(
            "configured overlay directory does not exist or is not a directory: {}",
            overlay_dir.display()
        )));
    }

    let mut base_index = HashMap::new();
    for (idx, (base_ns, base_res)) in base.iter().enumerate() {
        let key = resource_key(base_ns, base_res);
        if let Some(previous) = base_index.insert(key.clone(), idx) {
            return Err(crate::error::Error::Config(format!(
                "duplicate base resource key for overlay lookup: {}/{}/{} at indexes {} and {}",
                key.namespace, key.kind, key.id, previous, idx
            )));
        }
    }

    let overlay_fragments = load_overlay_fragments(overlay_dir)?;

    let mut overlay_targets: HashMap<ResourceKey, PathBuf> = HashMap::new();
    for overlay in overlay_fragments {
        let overlay_id = overlay_fragment_id(&overlay)?;

        if overlay_id.is_empty() {
            return Err(crate::error::Error::Config(format!(
                "overlay file {} must identify a non-empty resource id (gateway kinds use `spec.id`; mesh fragments use top-level `id` or a non-empty file stem)",
                overlay.path.display()
            )));
        }

        // A mesh fragment's namespace is its directory, full stop — there is
        // no `spec.namespace` to consult (the namespaces inside a mesh
        // document belong to its individual workloads and services).
        let overlay_ns = if overlay.kind == "MeshConfig" {
            overlay.namespace.clone()
        } else {
            overlay_effective_namespace(&overlay.value, &overlay.namespace)
        };
        let overlay_key = ResourceKey {
            kind: overlay.kind,
            namespace: overlay_ns,
            id: overlay_id,
        };
        if let Some(previous) = overlay_targets.insert(overlay_key.clone(), overlay.path.clone()) {
            return Err(crate::error::Error::Config(format!(
                "duplicate overlay target {}/{}/{} in {} and {}",
                overlay_key.namespace,
                overlay_key.kind,
                overlay_key.id,
                previous.display(),
                overlay.path.display()
            )));
        }

        match base_index
            .get(&overlay_key)
            .copied()
            .map(|idx| &mut base[idx])
        {
            Some((ref mut base_ns, ref mut base_resource)) => {
                let base_value = serde_json::to_value(&*base_resource)?;
                let merged =
                    deep_merge_values(base_value, overlay.value, &mut Vec::new(), overlay.kind);
                *base_resource = strict::resource_from_json_value(merged, &overlay.path, options)?;

                // The overlay matched on the base's effective namespace, and
                // may spell the default `namespace: ferrum` (which `assemble`
                // replaces with the directory). Re-anchor the directory to
                // that matched namespace for every base, not only one loaded
                // from `resources/ferrum/`, so the merge cannot move the row.
                *base_ns = overlay_key.namespace;
            }
            None => {
                return Err(crate::error::Error::OrphanOverlay {
                    id: format!(
                        "{}/{}/{}",
                        overlay_key.namespace, overlay_key.kind, overlay_key.id
                    ),
                    path: overlay.path,
                });
            }
        }
    }

    Ok(())
}

/// Load overlay files as raw JSON values (not typed structs).
/// Overlay files are partial and may lack required fields.
struct OverlayFragment {
    namespace: String,
    kind: &'static str,
    /// File stem, used as the fragment id for kinds whose documents carry no
    /// `spec.id` (mesh).
    stem: String,
    path: PathBuf,
    value: serde_json::Value,
}

/// Identity an overlay fragment targets.
///
/// Gateway kinds address a resource by `spec.id`. Mesh fragments have no id
/// in the mesh schema, so they use the gitforgeops-side fragment name:
/// explicit top-level `id`, else the file stem — matching what
/// `loader::load_resources` stamps onto the base fragment.
fn overlay_fragment_id(overlay: &OverlayFragment) -> crate::error::Result<String> {
    if overlay.kind == "MeshConfig" {
        // Fragment ids are matched verbatim against the base fragment's id,
        // so surrounding whitespace is rejected at both boundaries rather
        // than trimmed on one side only (which orphaned identical ids and
        // let a spaced overlay select an unspaced base).
        if let Some(raw) = overlay.value.get("id").and_then(|v| v.as_str()) {
            if raw.trim() != raw {
                return Err(crate::error::Error::Config(format!(
                    "overlay {} declares a MeshConfig id with surrounding whitespace; \
                     fragment ids are matched exactly, so remove the whitespace",
                    overlay.path.display()
                )));
            }
            if !raw.is_empty() {
                return Ok(raw.to_string());
            }
        }
        return Ok(overlay.stem.clone());
    }

    Ok(overlay
        .value
        .get("spec")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string())
}

fn load_overlay_fragments(overlay_dir: &Path) -> crate::error::Result<Vec<OverlayFragment>> {
    let mut results = Vec::new();

    let namespace_entries =
        std::fs::read_dir(overlay_dir).map_err(|source| crate::error::Error::FileRead {
            path: overlay_dir.to_path_buf(),
            source,
        })?;
    let mut namespace_entries = namespace_entries
        .map(|entry| {
            entry.map_err(|source| crate::error::Error::FileRead {
                path: overlay_dir.to_path_buf(),
                source,
            })
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    namespace_entries.sort_by_key(std::fs::DirEntry::file_name);

    for ns_entry in namespace_entries {
        let ns_path = ns_entry.path();
        let ns_type = ns_entry
            .file_type()
            .map_err(|source| crate::error::Error::FileRead {
                path: ns_path.clone(),
                source,
            })?;
        if ns_type.is_symlink() {
            return Err(crate::error::Error::ConfigSymlink(ns_path));
        }
        if !ns_type.is_dir() {
            if ns_type.is_file() {
                if strict::enabled_yaml_file(&ns_path, "overlay tree")? {
                    return Err(crate::error::Error::Config(format!(
                        "YAML file is outside a namespace directory in overlay tree: {}",
                        ns_path.display()
                    )));
                }
            } else {
                return Err(crate::error::Error::Config(format!(
                    "special filesystem entry is forbidden in overlay tree: {}",
                    ns_path.display()
                )));
            }
            continue;
        }

        let namespace = ns_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                crate::error::Error::Config(format!(
                    "overlay namespace directory is not valid UTF-8 or is empty: {}",
                    ns_path.display()
                ))
            })?
            .to_string();

        strict::validate_namespace_tree(&ns_path, "overlay tree")?;

        for (subdir, kind) in strict::RESOURCE_SUBDIRECTORIES {
            let subdir_path = ns_path.join(subdir);
            let subdir_metadata = match std::fs::symlink_metadata(&subdir_path) {
                Ok(metadata) => metadata,
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(crate::error::Error::FileRead {
                        path: subdir_path,
                        source,
                    });
                }
            };
            if subdir_metadata.file_type().is_symlink() {
                return Err(crate::error::Error::ConfigSymlink(subdir_path));
            }
            if !subdir_metadata.is_dir() {
                return Err(crate::error::Error::ConfigNotDirectory(subdir_path));
            }

            let mut paths = Vec::new();
            for entry in WalkDir::new(&subdir_path).follow_links(false) {
                let entry = entry.map_err(|source| {
                    let path = source
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| subdir_path.clone());
                    crate::error::Error::WalkDir { path, source }
                })?;
                let path = entry.path();
                if entry.file_type().is_symlink() {
                    return Err(crate::error::Error::ConfigSymlink(path.to_path_buf()));
                }
                if !entry.file_type().is_file() {
                    if !entry.file_type().is_dir() {
                        return Err(crate::error::Error::Config(format!(
                            "special filesystem entry is forbidden in overlay tree: {}",
                            path.display()
                        )));
                    }
                    continue;
                }
                if !strict::enabled_yaml_file(path, "overlay tree")? {
                    continue;
                }

                paths.push(path.to_path_buf());
            }
            paths.sort();

            for path in paths {
                let contents = super::repo_file::read_tree_file(&path)?;

                let json_value = strict::yaml_file_value(&contents, &path)?;
                let object = json_value.as_object().ok_or_else(|| {
                    crate::error::Error::Config(format!(
                        "overlay file {} must contain a YAML object",
                        path.display()
                    ))
                })?;
                let declared_kind = object
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        crate::error::Error::Config(format!(
                            "overlay file {} must declare string field `kind: {kind}`",
                            path.display()
                        ))
                    })?;
                if declared_kind != kind {
                    return Err(crate::error::Error::Config(format!(
                        "overlay file {} declares kind {declared_kind:?} but is under {subdir}/ ({kind})",
                        path.display()
                    )));
                }
                if !object.get("spec").is_some_and(serde_json::Value::is_object) {
                    return Err(crate::error::Error::Config(format!(
                        "overlay file {} must contain an object field `spec`",
                        path.display()
                    )));
                }
                let allowed_wrapper_keys: &[&str] = if kind == "MeshConfig" {
                    &["kind", "id", "spec"]
                } else {
                    &["kind", "spec"]
                };
                strict::reject_unknown_paths(
                    &path,
                    object
                        .keys()
                        .filter(|key| !allowed_wrapper_keys.contains(&key.as_str()))
                        .map(|key| format!(".{key}")),
                )?;

                results.push(OverlayFragment {
                    namespace: namespace.clone(),
                    kind,
                    stem: path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .unwrap_or_default()
                        .to_string(),
                    path,
                    value: json_value,
                });
            }
        }
    }

    Ok(results)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ResourceKey {
    kind: &'static str,
    namespace: String,
    id: String,
}

fn resource_key(directory_namespace: &str, resource: &Resource) -> ResourceKey {
    match resource {
        Resource::Proxy { spec } => ResourceKey {
            kind: "Proxy",
            namespace: effective_namespace(directory_namespace, &spec.namespace),
            id: spec.id.clone(),
        },
        Resource::Consumer { spec } => ResourceKey {
            kind: "Consumer",
            namespace: effective_namespace(directory_namespace, &spec.namespace),
            id: spec.id.clone(),
        },
        Resource::Upstream { spec } => ResourceKey {
            kind: "Upstream",
            namespace: effective_namespace(directory_namespace, &spec.namespace),
            id: spec.id.clone(),
        },
        Resource::PluginConfig { spec } => ResourceKey {
            kind: "PluginConfig",
            namespace: effective_namespace(directory_namespace, &spec.namespace),
            id: spec.id.clone(),
        },
        // Mesh fragments key on the directory namespace and the fragment name
        // (file stem unless the file declares an `id`). There is no
        // `spec.namespace` to override with: the namespaces in a mesh
        // document belong to its individual entries, not the document.
        Resource::MeshConfig { id, .. } => ResourceKey {
            kind: "MeshConfig",
            namespace: directory_namespace.to_string(),
            id: id.clone().unwrap_or_default(),
        },
    }
}

fn effective_namespace(directory_namespace: &str, spec_namespace: &str) -> String {
    if spec_namespace == "ferrum" {
        directory_namespace.to_string()
    } else {
        spec_namespace.to_string()
    }
}

fn overlay_effective_namespace(value: &serde_json::Value, directory_namespace: &str) -> String {
    value
        .get("spec")
        .and_then(|s| s.get("namespace"))
        .and_then(|v| v.as_str())
        .map(|ns| effective_namespace(directory_namespace, ns))
        .unwrap_or_else(|| directory_namespace.to_string())
}

fn deep_merge_values(
    base: serde_json::Value,
    overlay: serde_json::Value,
    path: &mut Vec<String>,
    kind: &'static str,
) -> serde_json::Value {
    use serde_json::Value;

    match (base, overlay) {
        (Value::Object(base_map), Value::Object(overlay_map))
            if switches_backoff_variant(path, kind, &base_map, &overlay_map) =>
        {
            Value::Object(overlay_map)
        }
        (Value::Object(mut base_map), Value::Object(overlay_map)) => {
            for (key, overlay_val) in overlay_map {
                path.push(key.clone());
                let merged = if let Some(base_val) = base_map.remove(&key) {
                    deep_merge_values(base_val, overlay_val, path, kind)
                } else {
                    overlay_val
                };
                path.pop();
                base_map.insert(key, merged);
            }
            Value::Object(base_map)
        }
        (Value::Array(base_items), Value::Array(overlay_items)) => {
            match array_merge_identity(path, kind) {
                Some(identity) => merge_array_values(base_items, overlay_items, identity, kind),
                None => Value::Array(overlay_items),
            }
        }
        (_, overlay) => overlay,
    }
}

/// The variants of a Proxy's `spec.retry.backoff` ([`super::schema::BackoffStrategy`]),
/// as the one-key map JSON and repository files carry (the YAML tag form loads
/// as the same map).
const BACKOFF_VARIANTS: [&str; 2] = ["fixed", "exponential"];

/// Whether an overlay's Proxy `spec.retry.backoff` selects the other variant
/// than the base, in which case it replaces the base value instead of
/// deep-merging into it (#845).
///
/// The variants are mutually exclusive keys. The base is serialized after
/// serde defaults, so even a base that only sets `retry.max_retries` carries
/// `{"fixed": {"delay_ms": 100}}`; merging `{"exponential": {...}}` into that
/// kept both keys and the strict reload refused the merged resource. An
/// overlay that names the base's own variant still deep-merges (so it can
/// change one delay), and one that names both variants is left to the strict
/// reload to refuse.
fn switches_backoff_variant(
    path: &[String],
    kind: &'static str,
    base: &serde_json::Map<String, serde_json::Value>,
    overlay: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    if kind != "Proxy"
        || !matches!(path, [spec, retry, backoff] if spec == "spec" && retry == "retry" && backoff == "backoff")
    {
        return false;
    }
    let mut keys = overlay.keys();
    match (keys.next(), keys.next()) {
        (Some(variant), None) => {
            BACKOFF_VARIANTS.contains(&variant.as_str()) && !base.contains_key(variant)
        }
        _ => false,
    }
}

/// How an item inside an additive array is identified for merge purposes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ArrayIdentity {
    /// `id` / `plugin_config_id` / `name`, else `host:port:path` — covers
    /// `Proxy.spec.plugins` and `Upstream.spec.targets`.
    Generic,
    /// A mesh `Workload`, identified by its SPIFFE ID — the mesh's own
    /// primary key for a workload.
    MeshWorkloadSpiffeId,
    /// A mesh `MeshService`, identified by `(name, namespace)`. Name alone is
    /// not enough: the same service name legitimately exists in several mesh
    /// namespaces, and collapsing them would let a `staging` overlay silently
    /// rewrite the `prod` namespace's service.
    MeshServiceNameNamespace,
}

/// Decide whether an array at `path` (within a resource of `kind`) merges by
/// item identity instead of being replaced wholesale.
///
/// **Replace is the default and stays the default.** An overlay that sets a
/// list is usually narrowing it (allow-lists, CORS origins, retryable status
/// codes), and additive semantics would make narrowing impossible to express.
/// Only lists where an environment overlay plausibly wants to *add a member
/// or tweak one member's fields* are additive:
///
/// | kind | path | identity |
/// |---|---|---|
/// | Proxy | `spec.plugins` | `plugin_config_id` |
/// | Upstream | `spec.targets` | `host:port:path` |
/// | MeshConfig | `spec.workloads` | `spiffe_id` |
/// | MeshConfig | `spec.services` | `(name, namespace)` |
///
/// Every other mesh array (`mesh_policies`, `peer_authentications`,
/// `service_entries`, `destination_rules`, `sidecars`, ...) keeps replace
/// semantics: those are security- and routing-relevant policy lists where an
/// overlay saying "these are the peer authentications for staging" must mean
/// exactly that, not "these plus whatever the base declared".
fn array_merge_identity(path: &[String], kind: &'static str) -> Option<ArrayIdentity> {
    let [spec, field] = path else {
        return None;
    };
    if spec != "spec" {
        return None;
    }

    match (kind, field.as_str()) {
        ("MeshConfig", "workloads") => Some(ArrayIdentity::MeshWorkloadSpiffeId),
        ("MeshConfig", "services") => Some(ArrayIdentity::MeshServiceNameNamespace),
        ("MeshConfig", _) => None,
        ("Proxy", "plugins") | ("Upstream", "targets") => Some(ArrayIdentity::Generic),
        _ => None,
    }
}

fn merge_array_values(
    mut base_items: Vec<serde_json::Value>,
    overlay_items: Vec<serde_json::Value>,
    identity: ArrayIdentity,
    kind: &'static str,
) -> serde_json::Value {
    // The first item of each identity, which is the one an overlay item merges
    // into. Appended items join it, so a later overlay item with the same
    // identity merges into them too.
    let mut first_position: HashMap<String, usize> = HashMap::with_capacity(base_items.len());
    for (position, item) in base_items.iter().enumerate() {
        if let Some(key) = array_item_identity(item, identity) {
            first_position.entry(key).or_insert(position);
        }
    }
    for overlay_item in overlay_items {
        if let Some(overlay_identity) = array_item_identity(&overlay_item, identity) {
            if let Some(&position) = first_position.get(&overlay_identity) {
                let base_item =
                    std::mem::replace(&mut base_items[position], serde_json::Value::Null);
                base_items[position] =
                    deep_merge_values(base_item, overlay_item, &mut Vec::new(), kind);
                // Two targets can share an identity yet differ in the fields
                // it is built from (host `::1` port 80 path `443:`, and host
                // `::1:80` port 443), so a merge can move the item to another
                // one. The next item then becomes the first of the old one.
                let merged_identity = array_item_identity(&base_items[position], identity);
                if merged_identity.as_ref() != Some(&overlay_identity) {
                    let next = base_items
                        .iter()
                        .enumerate()
                        .skip(position + 1)
                        .find(|(_, item)| {
                            array_item_identity(item, identity).as_ref() == Some(&overlay_identity)
                        })
                        .map(|(next, _)| next);
                    match next {
                        Some(next) => first_position.insert(overlay_identity, next),
                        None => first_position.remove(&overlay_identity),
                    };
                    if let Some(key) = merged_identity {
                        let first = first_position.entry(key).or_insert(position);
                        *first = position.min(*first);
                    }
                }
            } else {
                first_position.insert(overlay_identity, base_items.len());
                base_items.push(overlay_item);
            }
        } else if !base_items.iter().any(|item| item == &overlay_item) {
            base_items.push(overlay_item);
        }
    }

    serde_json::Value::Array(base_items)
}

fn array_item_identity(value: &serde_json::Value, identity: ArrayIdentity) -> Option<String> {
    let map = value.as_object()?;

    match identity {
        ArrayIdentity::MeshWorkloadSpiffeId => map
            .get("spiffe_id")
            .and_then(|value| value.as_str())
            .map(|spiffe_id| format!("spiffe_id:{spiffe_id}")),
        ArrayIdentity::MeshServiceNameNamespace => {
            let name = map.get("name").and_then(|value| value.as_str())?;
            // A mesh service without an explicit namespace is not the same
            // service as one in `ferrum` — ferrum-edge resolves that default
            // itself, and guessing it here could merge two distinct entries.
            let namespace = map.get("namespace").and_then(|value| value.as_str())?;
            Some(format!("service:{namespace}/{name}"))
        }
        ArrayIdentity::Generic => {
            for key in ["id", "plugin_config_id", "name"] {
                if let Some(value) = map.get(key).and_then(|value| value.as_str()) {
                    return Some(format!("{key}:{value}"));
                }
            }

            if let (Some(host), Some(port)) = (
                map.get("host").and_then(|value| value.as_str()),
                map.get("port"),
            ) {
                let path = map
                    .get("path")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                return Some(format!("target:{host}:{port}:{path}"));
            }

            None
        }
    }
}
