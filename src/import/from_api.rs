use std::path::Path;

use crate::config::GatewayConfig;
use crate::http_client::AdminClient;
use crate::import::{
    split_config_with_inventory, ImportInventory, ImportPassthroughPolicy, ImportResult,
    ImportSourceMetadata,
};

/// `passthrough_policy` carries the `--accept-unknown-field` acknowledgements
/// and `FERRUM_ALLOW_UNKNOWN_FIELDS`; `allow_plaintext_plugin_config` lists
/// `plugin_name`s whose unclassifiable config strings the operator has
/// reviewed and accepted as plaintext. Both are enforced before anything is
/// staged; see [`split_config_with_inventory`].
pub async fn import_from_api(
    client: &AdminClient,
    output_dir: &Path,
    namespace_filter: Option<&str>,
    credential_bundle_output: Option<&Path>,
    passthrough_policy: &ImportPassthroughPolicy,
    allow_plaintext_plugin_config: &[String],
) -> crate::error::Result<ImportResult> {
    let mut namespaces = match namespace_filter {
        Some(namespace) => vec![namespace.to_string()],
        None => client.list_namespaces().await?,
    };
    namespaces.sort();
    namespaces.dedup();

    // Fetch and validate the entire source before the first filesystem write.
    // This avoids a failure on namespace N leaving namespaces 1..N-1 stranded
    // in an output tree that a safe rerun refuses to overwrite.
    let mut combined = GatewayConfig::default();
    let mut backup_version: Option<String> = None;
    let mut skipped_api_specs = 0;
    let mut skipped_trust_bundles = 0;
    let mut skipped_namespace_registry = 0;
    let mut unsupported_sections = std::collections::BTreeSet::new();
    let mut sources = Vec::new();
    let mut unmodeled_nested_fields = Vec::new();

    for namespace in namespaces {
        let snapshot = client.get_conditional_backup(&namespace).await?;
        if snapshot.cached {
            return Err(crate::error::Error::StaleGatewayView(format!(
                "refusing to import namespace '{namespace}' from X-Data-Source: cached: the snapshot may be stale and omits API-spec ownership metadata; wait for the config database to recover"
            )));
        }
        for evidence in snapshot.extras.consumer_evidence.values() {
            crate::http_client::conditional::require_publishable_credentials(&evidence.row, true)?;
        }
        // Read-only live comparisons treat a mismatched count seal as
        // advisory. Mutation-authorizing reads refuse it, and import also
        // refuses because this document would become permanent repository
        // state and a mismatch means it may be truncated.
        if let Some(notice) = snapshot.seal_violation_notice() {
            return Err(crate::error::Error::Config(format!(
                "refusing to import namespace '{namespace}': the backup's count seal does not match the document it sealed ({notice}). The snapshot may be truncated; publishing it would make a partial configuration the repository's desired state."
            )));
        }

        match &backup_version {
            Some(version) if version != &snapshot.config.version => {
                return Err(crate::error::Error::Config(format!(
                    "namespace '{namespace}' backup version {:?} does not match earlier namespace version {:?}",
                    snapshot.config.version, version
                )));
            }
            None => backup_version = Some(snapshot.config.version.clone()),
            _ => {}
        }

        sources.push(ImportSourceMetadata::from_snapshot(
            "api",
            vec![namespace.clone()],
            &snapshot,
        ));

        combined.proxies.extend(snapshot.config.proxies);
        combined.consumers.extend(snapshot.config.consumers);
        combined.upstreams.extend(snapshot.config.upstreams);
        combined
            .plugin_configs
            .extend(snapshot.config.plugin_configs);

        // API specs and gateway trust bundles live outside the four resource
        // kinds this repo models, so they are counted and reported rather than
        // written out as resource files that `apply` could never round-trip.
        skipped_api_specs += snapshot.extras.api_spec_count();
        skipped_trust_bundles += snapshot.extras.trust_bundle_count();
        skipped_namespace_registry += snapshot.extras.namespace_registry_count();
        unsupported_sections.extend(snapshot.unsupported_sections);
        unmodeled_nested_fields.extend(snapshot.unmodeled_nested_fields);
    }

    if let Some(version) = backup_version {
        combined.version = version;
    }
    split_config_with_inventory(
        &combined,
        output_dir,
        ImportInventory {
            skipped_api_specs,
            skipped_trust_bundles,
            skipped_namespace_registry,
            unsupported_sections: unsupported_sections.into_iter().collect(),
            sources,
            unmodeled_nested_fields,
            live_source: true,
            // `--from-api` reads the authoritative `GET /backup`.
            redacted_export: false,
        },
        credential_bundle_output,
        true,
        passthrough_policy,
        allow_plaintext_plugin_config,
    )
}
