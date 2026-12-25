pub mod assembler;
pub mod env;
pub(crate) mod json_object;
pub mod loader;
pub mod namespace_guard;
pub mod repo_config;
mod repo_file;
pub mod resolved;
pub mod schema;
mod strict;

pub use assembler::{
    apply_overlay, apply_overlay_with_options, assemble, assemble_with_namespace_filter,
    merge_mesh_fragments, AssembledOutput,
};
pub use env::{load_env_config, ApplyStrategy, EnvConfig, GatewayMode};
pub use loader::{load_resources, load_resources_with_options};
pub use namespace_guard::{
    gateway_resource_count, merge_scope_json, NamespaceFilterFinding, NamespaceScope,
    EMPTY_NAMESPACE_EXIT_CODE,
};
pub use repo_config::{
    EnvironmentConfig, OwnershipConfig, OwnershipMode, RepoConfig, REPO_CONFIG_PATH,
};
pub use repo_file::{read_bounded_repo_file, MAX_REPO_CONFIG_FILE_BYTES};
pub use resolved::{
    resolve_env, validate_env_name_is_safe_path_component, validate_overlay_selection, ResolvedEnv,
    OVERLAYS_ROOT,
};
pub use schema::{GatewayConfig, MeshConfigSpec, PassthroughFields, Resource};
pub use strict::LoadOptions;

use std::collections::{BTreeSet, HashMap};

pub fn filter_config_by_namespace(config: &GatewayConfig, namespace: &str) -> GatewayConfig {
    GatewayConfig {
        version: config.version.clone(),
        proxies: config
            .proxies
            .iter()
            .filter(|proxy| proxy.namespace == namespace)
            .cloned()
            .collect(),
        consumers: config
            .consumers
            .iter()
            .filter(|consumer| consumer.namespace == namespace)
            .cloned()
            .collect(),
        plugin_configs: config
            .plugin_configs
            .iter()
            .filter(|plugin_config| plugin_config.namespace == namespace)
            .cloned()
            .collect(),
        upstreams: config
            .upstreams
            .iter()
            .filter(|upstream| upstream.namespace == namespace)
            .cloned()
            .collect(),
    }
}

/// [`filter_config_by_namespace`] for each of `namespaces`, in their order, in
/// one pass over `config`.
pub fn split_config_by_namespaces(
    config: &GatewayConfig,
    namespaces: &[String],
) -> Vec<GatewayConfig> {
    let empty = GatewayConfig {
        version: config.version.clone(),
        proxies: Vec::new(),
        consumers: Vec::new(),
        plugin_configs: Vec::new(),
        upstreams: Vec::new(),
    };
    let mut slices = vec![empty; namespaces.len()];
    let mut first_slice: HashMap<&str, usize> = HashMap::with_capacity(namespaces.len());
    for (position, namespace) in namespaces.iter().enumerate() {
        first_slice.entry(namespace).or_insert(position);
    }
    let slice_of = |namespace: &str| first_slice.get(namespace).copied();

    for proxy in &config.proxies {
        if let Some(slice) = slice_of(&proxy.namespace) {
            slices[slice].proxies.push(proxy.clone());
        }
    }
    for consumer in &config.consumers {
        if let Some(slice) = slice_of(&consumer.namespace) {
            slices[slice].consumers.push(consumer.clone());
        }
    }
    for plugin_config in &config.plugin_configs {
        if let Some(slice) = slice_of(&plugin_config.namespace) {
            slices[slice].plugin_configs.push(plugin_config.clone());
        }
    }
    for upstream in &config.upstreams {
        if let Some(slice) = slice_of(&upstream.namespace) {
            slices[slice].upstreams.push(upstream.clone());
        }
    }
    // A namespace listed again gets the same slice as its first entry.
    for (position, namespace) in namespaces.iter().enumerate() {
        if let Some(first) = slice_of(namespace).filter(|first| *first != position) {
            slices[position] = slices[first].clone();
        }
    }
    slices
}

pub fn select_config_namespace(
    config: &GatewayConfig,
    namespace_filter: Option<&str>,
) -> GatewayConfig {
    match namespace_filter {
        Some(namespace) => filter_config_by_namespace(config, namespace),
        None => config.clone(),
    }
}

pub fn collect_namespaces(config: &GatewayConfig) -> Vec<String> {
    let mut namespaces = BTreeSet::new();

    for proxy in &config.proxies {
        namespaces.insert(proxy.namespace.clone());
    }
    for consumer in &config.consumers {
        namespaces.insert(consumer.namespace.clone());
    }
    for upstream in &config.upstreams {
        namespaces.insert(upstream.namespace.clone());
    }
    for plugin_config in &config.plugin_configs {
        namespaces.insert(plugin_config.namespace.clone());
    }

    namespaces.into_iter().collect()
}

/// Reject ambiguous live identities before comparison or ownership decisions.
/// Diagnostics include keys only, never resource bodies or credential values.
pub fn validate_unique_live_resource_keys(config: &GatewayConfig) -> crate::error::Result<()> {
    validate_unique_resource_keys(config).map_err(|error| {
        crate::error::Error::DuplicateLiveResource(format!(
            "invalid live snapshot: {error}; refusing duplicate live resource identities"
        ))
    })
}

pub fn validate_unique_resource_keys(config: &GatewayConfig) -> crate::error::Result<()> {
    let mut seen = BTreeSet::new();

    for proxy in &config.proxies {
        insert_resource_key(&mut seen, &proxy.namespace, "Proxy", &proxy.id)?;
    }
    for consumer in &config.consumers {
        insert_resource_key(&mut seen, &consumer.namespace, "Consumer", &consumer.id)?;
    }
    for upstream in &config.upstreams {
        insert_resource_key(&mut seen, &upstream.namespace, "Upstream", &upstream.id)?;
    }
    for plugin_config in &config.plugin_configs {
        insert_resource_key(
            &mut seen,
            &plugin_config.namespace,
            "PluginConfig",
            &plugin_config.id,
        )?;
    }

    Ok(())
}

fn insert_resource_key(
    seen: &mut BTreeSet<(String, &'static str, String)>,
    namespace: &str,
    kind: &'static str,
    id: &str,
) -> crate::error::Result<()> {
    let key = (namespace.to_string(), kind, id.to_string());
    if !seen.insert(key) {
        return Err(crate::error::Error::Config(format!(
            "duplicate resource key: namespace={namespace:?}, kind={kind}, id={id:?}"
        )));
    }
    Ok(())
}
