pub mod from_api;
pub mod from_file;

pub use from_api::import_from_api;
pub use from_file::{import_from_file, import_from_file_selected};

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::schema::{
    is_known_credential_type, unknown_credential_type_message, GatewayConfig, Resource,
};
use crate::http_client::{describe_unmodeled_nested_fields, BackupSnapshot, UnmodeledNestedField};
use crate::secrets::bundle::{shard_ceiling_error, MAX_BUNDLE_SHARDS};
use crate::secrets::{
    capture_and_redact_import_backend_tls_keys, capture_and_redact_import_credentials,
    capture_and_redact_import_plugin_config_secrets,
    capture_and_redact_import_plugin_trigger_secrets,
    capture_and_redact_import_service_discovery_secrets, CredentialBundle, UnbrokeredPluginConfig,
    IMPORT_REQUIRED_PLACEHOLDER,
};

pub const IMPORT_MANIFEST_FILENAME: &str = ".gitforgeops-import.json";

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ImportResourceCounts {
    pub proxies: usize,
    pub consumers: usize,
    pub upstreams: usize,
    pub plugin_configs: usize,
    pub api_specs: usize,
    pub gateway_trust_bundles: usize,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ImportSourceMetadata {
    /// `api` or `file`.
    pub source_kind: String,
    /// Namespaces represented by this source payload, sorted lexically.
    pub namespaces: Vec<String>,
    pub config_version: String,
    /// Exact authenticated snapshot or canonical archival/file representation.
    pub credential_representation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ferrum_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub counts: ImportResourceCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_counts: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_counts: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_sections: Vec<String>,
}

impl ImportSourceMetadata {
    pub(crate) fn from_snapshot(
        source_kind: &str,
        namespaces: Vec<String>,
        snapshot: &BackupSnapshot,
    ) -> Self {
        Self {
            source_kind: source_kind.to_string(),
            namespaces,
            config_version: snapshot.config.version.clone(),
            credential_representation: if snapshot.extras.conditional.is_some() {
                "exact-stored"
            } else {
                "canonical-or-file"
            }
            .to_string(),
            ferrum_version: snapshot.ferrum_version.clone(),
            exported_at: snapshot.exported_at.clone(),
            source: snapshot.source.clone(),
            counts: ImportResourceCounts {
                proxies: snapshot.config.proxies.len(),
                consumers: snapshot.config.consumers.len(),
                upstreams: snapshot.config.upstreams.len(),
                plugin_configs: snapshot.config.plugin_configs.len(),
                api_specs: snapshot.extras.api_spec_count(),
                gateway_trust_bundles: snapshot.extras.trust_bundle_count(),
            },
            declared_counts: snapshot.counts.clone(),
            resource_counts: snapshot.resource_counts.clone(),
            unsupported_sections: snapshot.unsupported_sections.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ImportInventory {
    pub skipped_api_specs: usize,
    pub skipped_trust_bundles: usize,
    pub skipped_namespace_registry: usize,
    pub unsupported_sections: Vec<String>,
    pub sources: Vec<ImportSourceMetadata>,
    /// Nested fields the typed decode discarded; see
    /// [`reject_import_unmodeled_nested_fields`].
    pub unmodeled_nested_fields: Vec<UnmodeledNestedField>,
    /// The source is live gateway data (`import --from-api`, or an Edge
    /// `/backup` envelope read from a file), never an authored document, so
    /// broker-placeholder text in it is live data, not a repository
    /// declaration; see
    /// [`reject_live_marker_trigger_operands`].
    pub live_source: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportResult {
    /// Number of proxy files written.
    pub proxies: usize,
    /// Number of consumer files written.
    pub consumers: usize,
    /// Number of upstream files written.
    pub upstreams: usize,
    /// Number of plugin config files written.
    pub plugin_configs: usize,
    /// API spec documents present in the source backup but **not** written.
    /// `Resource` models four kinds; API specs are managed through the admin
    /// API (`/api-specs`) and have no GitOps representation here.
    pub skipped_api_specs: usize,
    /// Gateway trust-bundle records present in the source backup but not
    /// written, for the same reason.
    pub skipped_trust_bundles: usize,
    /// Namespace registry metadata rows present in the source backup but not
    /// written; namespaces are managed through `/namespaces` and left untouched
    /// by `gitforgeops apply`.
    pub skipped_namespace_registry: usize,
    /// Proxies / upstreams / plugin configs that carry an `api_spec_id` and
    /// were therefore **not** written as repo files.
    ///
    /// The gateway's OpenAPI-spec ingestion owns these: it creates, updates and
    /// deletes them whenever the spec is re-imported. Writing them into
    /// `resources/` would declare the repo their owner too, and the two owners
    /// then fight — every spec re-import shows up as drift, and every apply
    /// tries to push the repo's stale copy back. `diff` already reports them in
    /// their own "spec-owned" section, which is where they belong.
    pub skipped_spec_owned: usize,
    /// Number of literal credential leaves replaced with broker placeholders.
    pub redacted_credential_values: usize,
    /// Number of sensitive plugin-config strings replaced with broker
    /// placeholders. This includes schema-declared endpoints/header maps and
    /// fail-closed strings from custom plugin configs.
    pub redacted_plugin_config_values: usize,
    /// Number of sensitive `PluginConfig.trigger` operands (the values a
    /// `header` / `query` / `cookie` predicate compares) replaced with broker
    /// placeholders.
    pub redacted_plugin_trigger_values: usize,
    /// Number of modeled `Upstream.service_discovery` secrets (the Consul ACL
    /// token) replaced with broker placeholders.
    pub redacted_service_discovery_values: usize,
    /// Number of inline Proxy/Upstream `backend_tls_client_key_path` private
    /// keys replaced with broker placeholders.
    pub redacted_backend_tls_key_values: usize,
    /// Future/unknown top-level backup sections that this build cannot import.
    pub unsupported_sections: Vec<String>,
    /// Validated, non-secret provenance retained in the import manifest.
    pub sources: Vec<ImportSourceMetadata>,
    /// Plugins whose config strings required explicit plaintext allowance:
    /// builtin heuristic matches outside broker rules, or custom unflagged leaves.
    /// Surfaced by [`ImportResult::custom_plugin_review_notice`] so an operator reads
    /// them before committing.
    ///
    /// Deliberately kept out of the import manifest: the manifest is a
    /// stable, machine-readable inventory of *what was imported*, and this is
    /// a transient human review prompt about what the classifier could not
    /// judge. Nothing downstream keys on it.
    #[serde(skip)]
    pub unbrokered_plugin_config: Vec<UnbrokeredPluginConfig>,

    /// Plugins whose short operator values (header or query values under 8
    /// bytes, too short to broker) are named like credentials. They were
    /// written literally; surfaced by
    /// [`ImportResult::short_credential_plugin_config_notice`]. Kept out of the
    /// manifest like `unbrokered_plugin_config`.
    #[serde(skip)]
    pub short_credential_plugin_config: Vec<UnbrokeredPluginConfig>,

    /// Captured plugin trigger operand slots whose value is shorter than 8
    /// bytes. The broker refuses to resolve them until re-seeded with a
    /// longer value; surfaced by [`ImportResult::short_plugin_trigger_notice`].
    /// Slot names only. Kept out of the manifest like
    /// `unbrokered_plugin_config`.
    #[serde(skip)]
    pub short_plugin_trigger_slots: Vec<String>,

    /// `Kind id: field, field` for every resource carrying an unmodelled
    /// top-level field the operator acknowledged with `--accept-unknown-field`.
    /// Surfaced by [`ImportResult::acknowledged_passthrough_notice`]. Kept out
    /// of the manifest for the same reason as `unbrokered_plugin_config`: it is
    /// a transient review prompt, not an inventory of what was imported.
    #[serde(skip)]
    pub acknowledged_passthrough: Vec<String>,

    /// `(namespace, regex route count)` for every namespace whose regex
    /// routes were written under order-preserving filenames, because their
    /// id-derived names would have assembled them in a different order.
    /// Surfaced by [`ImportResult::regex_route_order_notice`]. Kept out of the
    /// manifest like `unbrokered_plugin_config`.
    #[serde(skip)]
    pub ordered_regex_routes: Vec<(String, usize)>,

    /// Namespaces with two or more regex routes, whether or not their
    /// filenames needed renaming. A database-backed gateway does not take
    /// regex priority from the files at all (it loads proxies ordered by id,
    /// and an incrementally added route joins the end of its list), so the
    /// source's priority holds there only if the patterns never overlap.
    /// Surfaced by [`ImportResult::regex_route_order_notice`]; kept out of the
    /// manifest.
    #[serde(skip)]
    pub regex_route_namespaces: Vec<String>,
}

impl ImportResult {
    /// Operator-facing note about backup sections this tool does not import,
    /// or `None` when the backup carried none.
    pub fn unmanaged_sections_notice(&self) -> Option<String> {
        if self.skipped_api_specs == 0
            && self.skipped_trust_bundles == 0
            && self.skipped_namespace_registry == 0
            && self.skipped_spec_owned == 0
            && self.redacted_credential_values == 0
            && self.redacted_plugin_config_values == 0
            && self.redacted_plugin_trigger_values == 0
            && self.redacted_service_discovery_values == 0
            && self.redacted_backend_tls_key_values == 0
            && self.unsupported_sections.is_empty()
        {
            return None;
        }
        let mut notice = String::new();
        if self.skipped_api_specs > 0
            || self.skipped_trust_bundles > 0
            || self.skipped_namespace_registry > 0
        {
            notice.push_str(&format!(
                "Not imported: {} API spec(s), {} gateway trust-bundle record(s), and {} \
                 namespace registry record(s). These are managed through the admin API \
                 (`/api-specs`, `/gateway-trust-bundles`, `/namespaces`), not through this repo, \
                 and are left untouched by `gitforgeops apply`.",
                self.skipped_api_specs, self.skipped_trust_bundles, self.skipped_namespace_registry
            ));
        }
        if self.skipped_spec_owned > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} spec-provisioned resources skipped — managed by API spec ingestion. They carry \
                 an `api_spec_id`, so the gateway rewrites them on every spec import; committing \
                 them here would make the repo a second owner and produce permanent conflicts.",
                self.skipped_spec_owned
            ));
        }
        if self.redacted_credential_values > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} credential value(s) were replaced with `{IMPORT_REQUIRED_PLACEHOLDER}`; seed the derived GitHub Environment Secret slots before apply.",
                self.redacted_credential_values
            ));
        }
        if self.redacted_plugin_config_values > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} sensitive plugin config value(s) were replaced with `{IMPORT_REQUIRED_PLACEHOLDER}`; seed the derived GitHub Environment Secret slots before apply.",
                self.redacted_plugin_config_values
            ));
        }
        if self.redacted_plugin_trigger_values > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} plugin trigger header/query/cookie operand(s) were replaced with `{IMPORT_REQUIRED_PLACEHOLDER}`; seed the derived GitHub Environment Secret slots before apply.",
                self.redacted_plugin_trigger_values
            ));
        }
        if self.redacted_service_discovery_values > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} service-discovery secret(s) were replaced with `{IMPORT_REQUIRED_PLACEHOLDER}`; seed the derived GitHub Environment Secret slots before apply.",
                self.redacted_service_discovery_values
            ));
        }
        if self.redacted_backend_tls_key_values > 0 {
            if !notice.is_empty() {
                notice.push(' ');
            }
            notice.push_str(&format!(
                "{} inline backend TLS client key(s) were replaced with `{IMPORT_REQUIRED_PLACEHOLDER}`; seed the derived GitHub Environment Secret slots before apply.",
                self.redacted_backend_tls_key_values
            ));
        }
        if !self.unsupported_sections.is_empty() {
            if !notice.is_empty() {
                notice.push(' ');
            }
            // Section names come straight out of an untrusted backup
            // document. Printing them raw lets a crafted key inject ANSI
            // escapes or newlines into an operator's terminal and CI log, the
            // same hazard `source_metadata_notice` already routes around.
            notice.push_str(&format!(
                "Unsupported backup section(s) were not imported: {}.",
                self.unsupported_sections
                    .iter()
                    .map(|section| diagnostic_metadata(section))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Some(notice)
    }

    /// Loud per-plugin review list for the builtin or custom plugins the operator
    /// allowed through with `--allow-plaintext-plugin-config`.
    ///
    /// Builtin heuristic matches outside broker rules and unflagged custom
    /// strings fail import unless the plugin was named on the command line
    /// (see `enforce_plaintext_plugin_config_allowance`). This notice lists
    /// the exact leaves written verbatim on the operator's say-so.
    pub fn custom_plugin_review_notice(&self) -> Option<String> {
        if self.unbrokered_plugin_config.is_empty() {
            return None;
        }
        let mut notice = String::from(
            "WARNING: these plugin config values were written verbatim because --allow-plaintext-plugin-config named their plugin. These paths are secret-looking builtin fields outside this build's broker rules, or unclassified custom-plugin strings. Confirm once more that none of them is a credential before committing:",
        );
        for plugin in &self.unbrokered_plugin_config {
            let mut paths = plugin
                .paths
                .iter()
                .take(MAX_PATHS_PER_PLUGIN)
                .map(|path| diagnostic_metadata(path))
                .collect::<Vec<_>>();
            if plugin.paths.len() > MAX_PATHS_PER_PLUGIN {
                paths.push(format!(
                    "[{} more]",
                    plugin.paths.len() - MAX_PATHS_PER_PLUGIN
                ));
            }
            notice.push_str(&format!(
                "\n  PluginConfig {} ({}, plugin_name={}): {}",
                diagnostic_metadata(&plugin.plugin_id),
                diagnostic_metadata(&plugin.namespace),
                diagnostic_metadata(&plugin.plugin_name),
                paths.join(", ")
            ));
        }
        Some(notice)
    }

    /// Why some proxy files are named `%7E<position>-<id>.yaml`, and which
    /// namespaces' regex priority a database-backed gateway does not take from
    /// the files, or `None` when no namespace has two regex routes.
    ///
    /// Edge serves the first matching regex route in configuration order.
    /// The loader assembles a namespace's proxies in filename order, so the
    /// operator has to know the prefix carries routing priority. A
    /// database-backed gateway orders proxies by id on a full load and
    /// appends an incrementally added one, so its priority between
    /// overlapping regex routes is not the files' order at all.
    pub fn regex_route_order_notice(&self) -> Option<String> {
        if self.ordered_regex_routes.is_empty() && self.regex_route_namespaces.is_empty() {
            return None;
        }
        let mut notice = String::from("NOTICE:");
        if !self.ordered_regex_routes.is_empty() {
            let namespaces = self
                .ordered_regex_routes
                .iter()
                .map(|(namespace, count)| {
                    format!("{} ({count} regex routes)", diagnostic_metadata(namespace))
                })
                .collect::<Vec<_>>()
                .join(", ");
            notice.push_str(&format!(
                " regex routes in namespace(s) {namespaces} were written as \
                 `{REGEX_ORDER_FILENAME_PREFIX}<position>-<id>.yaml`. Edge serves the first \
                 matching regex route (`listen_path` starting with `~`) in configuration order, \
                 and their id-derived filenames would have assembled them in a different order \
                 than the source. The prefix is that priority: keep it when renaming these \
                 files, and name a new regex route so it sorts into the intended position. File \
                 mode publishes this order."
            ));
        }
        if !self.regex_route_namespaces.is_empty() {
            let namespaces = self
                .regex_route_namespaces
                .iter()
                .map(|namespace| diagnostic_metadata(namespace))
                .collect::<Vec<_>>()
                .join(", ");
            notice.push_str(&format!(
                " Namespace(s) {namespaces} declare more than one regex route. A \
                 database-backed (API mode) gateway does not take regex priority from these \
                 files: it orders proxies by id on a full load, and a route an incremental \
                 update adds joins the end of the list until the next full reload. Before \
                 applying to an API-mode environment, make sure no two of these patterns can \
                 match the same path."
            ));
        }
        Some(notice)
    }

    /// Warning for captured plugin trigger operands shorter than 8 bytes.
    /// They are secrets and left the tree like every operand, but the broker
    /// will not resolve a value that short (it could not be removed from this
    /// tool's output), so apply refuses until each slot is re-seeded.
    pub fn short_plugin_trigger_notice(&self) -> Option<String> {
        if self.short_plugin_trigger_slots.is_empty() {
            return None;
        }
        let mut notice = String::from(
            "WARNING: these plugin trigger header/query/cookie operands are shorter than 8 bytes. They were moved to the migration bundle like every trigger operand, but the broker refuses to resolve a value that short, so apply refuses until each slot is re-seeded with an operand of at least 8 bytes (update the clients that send it first):",
        );
        for slot in self
            .short_plugin_trigger_slots
            .iter()
            .take(MAX_PATHS_PER_PLUGIN)
        {
            notice.push_str(&format!("\n  {}", diagnostic_metadata(slot)));
        }
        if self.short_plugin_trigger_slots.len() > MAX_PATHS_PER_PLUGIN {
            notice.push_str(&format!(
                "\n  [{} more]",
                self.short_plugin_trigger_slots.len() - MAX_PATHS_PER_PLUGIN
            ));
        }
        Some(notice)
    }

    /// Warning for short operator values whose name looks like a credential
    /// (`authorization`, `x-functions-key`). Under 8 bytes they cannot be
    /// brokered or redacted, so import kept them literal; name each one so an
    /// operator replaces a real credential before committing.
    pub fn short_credential_plugin_config_notice(&self) -> Option<String> {
        if self.short_credential_plugin_config.is_empty() {
            return None;
        }
        let mut notice = String::from(
            "WARNING: these plugin config values are named like credentials but are shorter than 8 bytes, so they were written verbatim as ordinary settings (too short to broker or redact). If any of them is a credential, replace it with a longer one held in ${gh-env-secret:alloc=require} before committing:",
        );
        for plugin in &self.short_credential_plugin_config {
            let mut paths = plugin
                .paths
                .iter()
                .take(MAX_PATHS_PER_PLUGIN)
                .map(|path| diagnostic_metadata(path))
                .collect::<Vec<_>>();
            if plugin.paths.len() > MAX_PATHS_PER_PLUGIN {
                paths.push(format!(
                    "[{} more]",
                    plugin.paths.len() - MAX_PATHS_PER_PLUGIN
                ));
            }
            notice.push_str(&format!(
                "\n  PluginConfig {} ({}, plugin_name={}): {}",
                diagnostic_metadata(&plugin.plugin_id),
                diagnostic_metadata(&plugin.namespace),
                diagnostic_metadata(&plugin.plugin_name),
                paths.join(", ")
            ));
        }
        Some(notice)
    }

    /// Loud review list for unmodelled top-level fields carried into the tree
    /// under `--accept-unknown-field`.
    ///
    /// The acknowledgement asserts these are not credentials. It is an
    /// assertion, not a check — nothing in this build can verify it — so name
    /// every field that relied on it before the tree is committed.
    pub fn acknowledged_passthrough_notice(&self) -> Option<String> {
        if self.acknowledged_passthrough.is_empty() {
            return None;
        }
        Some(format!(
            "WARNING: these resources carry top-level fields this build does not model. They were written verbatim because `--accept-unknown-field` acknowledged them; gitforgeops did not and cannot check whether any of them is a credential. Read them before committing:\n  {}",
            self.acknowledged_passthrough.join("\n  ")
        ))
    }

    /// Bounded one-line source provenance suitable for CLI output. The same
    /// data is persisted in full in the machine-readable import manifest.
    pub fn source_metadata_notice(&self) -> Option<String> {
        if self.sources.is_empty() {
            return None;
        }
        const MAX_SOURCE_LINES: usize = 20;
        const MAX_NAMESPACES_PER_SOURCE: usize = 20;
        let mut lines = self
            .sources
            .iter()
            .take(MAX_SOURCE_LINES)
                .map(|source| {
                    let mut namespaces = source
                        .namespaces
                        .iter()
                        .take(MAX_NAMESPACES_PER_SOURCE)
                        .map(|value| diagnostic_metadata(value))
                        .collect::<Vec<_>>();
                    if source.namespaces.len() > MAX_NAMESPACES_PER_SOURCE {
                        namespaces.push(format!(
                            "[{} more in manifest]",
                            source.namespaces.len() - MAX_NAMESPACES_PER_SOURCE
                        ));
                    }
                    format!(
                        "Import source: kind={} namespaces={} config_version={} ferrum_version={} exported_at={} source={}",
                        diagnostic_metadata(&source.source_kind),
                        if namespaces.is_empty() {
                            "<none>".to_string()
                        } else {
                            namespaces.join(",")
                        },
                        diagnostic_metadata(&source.config_version),
                        source
                            .ferrum_version
                            .as_deref()
                            .map(diagnostic_metadata)
                            .unwrap_or_else(|| "<absent>".to_string()),
                        source
                            .exported_at
                            .as_deref()
                            .map(diagnostic_metadata)
                            .unwrap_or_else(|| "<absent>".to_string()),
                        source
                            .source
                            .as_deref()
                            .map(diagnostic_metadata)
                            .unwrap_or_else(|| "<absent>".to_string()),
                    )
                })
                .collect::<Vec<_>>();
        if self.sources.len() > MAX_SOURCE_LINES {
            lines.push(format!(
                "Import sources: {} additional source record(s) are available in {}",
                self.sources.len() - MAX_SOURCE_LINES,
                IMPORT_MANIFEST_FILENAME
            ));
        }
        Some(lines.join("\n"))
    }
}

/// Render one untrusted backup-sourced value for an import diagnostic.
///
/// Delegates to the shared log sanitizer: the treatment this function
/// introduced (control characters folded to `U+FFFD`, bounded length) is now
/// applied to every diagnostic that interpolates untrusted text, not just
/// import's. See [`crate::diagnostics`].
fn diagnostic_metadata(value: &str) -> String {
    crate::diagnostics::sanitize(value)
}

/// Split a flat gateway configuration into per-resource YAML files.
///
/// The function refuses unsafe path components, duplicate source resources that
/// would target the same path, and pre-existing output files. Callers should use
/// an empty output directory or clean it intentionally before importing.
///
/// # Warning for library callers: captured secrets are discarded
///
/// Every credential and sensitive plugin-config string in `config` is replaced
/// with [`IMPORT_REQUIRED_PLACEHOLDER`] before anything is written, and the
/// live values it captured are **dropped on return** — this entry point has
/// nowhere to put them. That is safe (nothing leaks) but lossy: the emitted
/// tree cannot be applied until every derived slot is seeded from somewhere
/// else, and if `config` was the only copy of those values, they are gone.
///
/// The CLI does not use this path. `import --from-api` / `--from-file` go
/// through `split_config_with_inventory`, which requires
/// `--credential-bundle-output` whenever the source carries a live secret and
/// writes the captured values to a private mode-0600 bundle *before* the
/// redacted tree. Prefer those unless you genuinely want the placeholders and
/// nothing else.
///
/// # Spec-owned resources are skipped
///
/// A proxy, upstream or plugin config carrying an `api_spec_id` belongs to the
/// gateway's OpenAPI-spec ingestion, which recreates it from the spec on every
/// import. Writing it into `resources/` would give it a second owner: the next
/// spec import rewrites the live copy, `diff` reports the repo's now-stale copy
/// as drift, and `apply` pushes it back — a conflict no edit resolves. They are
/// counted in [`ImportResult::skipped_spec_owned`] instead, and surfaced by
/// [`ImportResult::unmanaged_sections_notice`].
///
/// # Unmodelled resource fields fail closed
///
/// A top-level field this build's typed mirror does not model is carried
/// through `extra` and would be written into the tree verbatim, where the
/// credential broker never sees it. This entry point refuses every such field:
/// it applies [`ImportPassthroughPolicy::strict`]. The CLI's
/// `--accept-unknown-field <NAME>` (with `FERRUM_ALLOW_UNKNOWN_FIELDS=true`)
/// is the documented way to accept one after reading the source.
///
/// # Unknown Consumer credential types fail closed
///
/// A `credentials` map key outside [`crate::config::schema::KNOWN_CREDENTIAL_TYPES`]
/// is refused before any tree file or migration bundle is written. Ferrum Edge
/// never authenticates those keys, so there is nothing worth migrating and no
/// acknowledgement flag. Remove the type on the gateway and re-import.
///
/// # Unbrokered plugin config fails closed
///
/// A plugin this build has no schema for is classified by the key/URL
/// heuristics alone, and a string they do not flag would be committed as
/// written. This entry point allows none of that: an unclassifiable leaf is an
/// error. The CLI's `--allow-plaintext-plugin-config <plugin_name>` is the
/// documented way to accept them after reading the list.
/// Builtin plugins also require this allowance for secret-looking key/URL
/// heuristic matches outside their schema-declared broker rules.
pub fn split_config(
    config: &GatewayConfig,
    output_dir: &Path,
) -> crate::error::Result<ImportResult> {
    split_config_with_inventory(
        config,
        output_dir,
        ImportInventory::default(),
        None,
        false,
        &ImportPassthroughPolicy::strict(),
        &[],
    )
}

/// Fail-closed gates on this path are evaluated before a single file is staged.
///
/// `passthrough_policy` governs top-level resource fields this build does not
/// model (`--accept-unknown-field` plus `FERRUM_ALLOW_UNKNOWN_FIELDS`); an
/// unacknowledged one aborts the whole import.
///
/// Unknown Consumer `credentials` map keys abort with no acknowledgement flag:
/// Ferrum Edge never authenticates them, so there is nothing worth migrating.
///
/// `allow_plaintext_plugin_config` holds exact `plugin_name`s whose
/// unbrokered config strings the operator has reviewed and
/// accepted as plaintext (`--allow-plaintext-plugin-config`). Any other plugin
/// with such a string aborts the import too.
pub(crate) fn split_config_with_inventory(
    config: &GatewayConfig,
    output_dir: &Path,
    inventory: ImportInventory,
    credential_bundle_output: Option<&Path>,
    require_credential_bundle: bool,
    passthrough_policy: &ImportPassthroughPolicy,
    allow_plaintext_plugin_config: &[String],
) -> crate::error::Result<ImportResult> {
    reject_import_unmodeled_nested_fields(&inventory.unmodeled_nested_fields)?;
    let mut safe_config = config.clone();
    reject_import_passthrough_fields(&safe_config, passthrough_policy)?;
    reject_import_unknown_credential_types(&safe_config)?;
    crate::config::schema::validate_credential_entry_shapes(&safe_config)?;
    reject_import_trigger_placeholders(&safe_config)?;
    if inventory.live_source {
        reject_live_marker_trigger_operands(&safe_config)?;
    }
    let acknowledged_passthrough = acknowledged_passthrough_review(&safe_config);
    // Before any capture replaces a leaf: a key in a field another capture
    // would broker (a Consul token) must be refused, not captured.
    crate::secrets::reject_unbrokerable_backend_private_keys(&safe_config)?;
    let captured_credentials = capture_and_redact_import_credentials(&mut safe_config)?;
    let plugin_capture = capture_and_redact_import_plugin_config_secrets(&mut safe_config)?;
    let captured_triggers = capture_and_redact_import_plugin_trigger_secrets(&mut safe_config)?;
    let captured_discovery = capture_and_redact_import_service_discovery_secrets(&mut safe_config)?;
    let captured_backend_tls = capture_and_redact_import_backend_tls_keys(&mut safe_config)?;
    let unbrokered_plugin_config = enforce_plaintext_plugin_config_allowance(
        plugin_capture.unbrokered,
        allow_plaintext_plugin_config,
    )?;
    let credential_count = captured_credentials.len();
    let plugin_config_count = plugin_capture.captured.len();
    let plugin_trigger_count = captured_triggers.captured.len();
    let service_discovery_count = captured_discovery.len();
    let backend_tls_key_count = captured_backend_tls.len();
    let mut captured_secrets = captured_credentials;
    for (slot, value) in plugin_capture.captured {
        if captured_secrets.insert(slot.clone(), value).is_some() {
            return Err(crate::error::Error::Config(format!(
                "secret slot '{slot}' is produced by both a consumer credential and plugin config"
            )));
        }
    }
    for (slot, value) in captured_triggers.captured {
        if captured_secrets.insert(slot.clone(), value).is_some() {
            return Err(crate::error::Error::Config(format!(
                "secret slot '{slot}' is produced by a plugin trigger operand and another resource"
            )));
        }
    }
    for (slot, value) in captured_discovery {
        if captured_secrets.insert(slot.clone(), value).is_some() {
            return Err(crate::error::Error::Config(format!(
                "secret slot '{slot}' is produced by a service-discovery field and another resource"
            )));
        }
    }
    for (slot, value) in captured_backend_tls {
        if captured_secrets.insert(slot.clone(), value).is_some() {
            return Err(crate::error::Error::Config(format!(
                "secret slot '{slot}' is produced by a backend TLS client key and another resource"
            )));
        }
    }
    let mut result = ImportResult {
        skipped_api_specs: inventory.skipped_api_specs,
        skipped_trust_bundles: inventory.skipped_trust_bundles,
        skipped_namespace_registry: inventory.skipped_namespace_registry,
        unsupported_sections: inventory.unsupported_sections,
        sources: inventory.sources,
        redacted_credential_values: credential_count,
        redacted_plugin_config_values: plugin_config_count,
        redacted_plugin_trigger_values: plugin_trigger_count,
        short_plugin_trigger_slots: captured_triggers.short,
        redacted_service_discovery_values: service_discovery_count,
        redacted_backend_tls_key_values: backend_tls_key_count,
        unbrokered_plugin_config,
        short_credential_plugin_config: plugin_capture.short_credential_named,
        acknowledged_passthrough,
        ..ImportResult::default()
    };
    if require_credential_bundle
        && !captured_secrets.is_empty()
        && credential_bundle_output.is_none()
    {
        return Err(crate::error::Error::Config(format!(
            "the source contains {} live secret value(s) across consumer credentials, plugin config, plugin triggers, service discovery and backend TLS client keys; re-run import with --credential-bundle-output PATH to write their canonical broker slots to a private mode-0600 migration bundle outside the resource tree",
            captured_secrets.len()
        )));
    }
    if let Some(path) = credential_bundle_output {
        validate_migration_bundle_location(path, output_dir)?;
    }
    let mut targets = BTreeSet::new();
    let mut planned_writes = Vec::new();

    let ProxyFilenames {
        names,
        ordered,
        regex_namespaces,
    } = proxy_filenames(&safe_config.proxies)?;
    result.ordered_regex_routes = ordered;
    result.regex_route_namespaces = regex_namespaces;
    for (proxy, filename) in safe_config.proxies.iter().zip(names) {
        let Some(filename) = filename else {
            result.skipped_spec_owned += 1;
            continue;
        };
        let namespace = safe_path_component(&proxy.namespace, "namespace")?;
        let dir = output_dir.join(namespace).join("proxies");
        let resource = Resource::Proxy {
            spec: proxy.clone(),
        };
        let yaml = serialize_resource_yaml(&resource)?;
        plan_resource_file(&dir, filename, yaml, &mut targets, &mut planned_writes)?;
        result.proxies += 1;
    }

    for consumer in &safe_config.consumers {
        let namespace = safe_path_component(&consumer.namespace, "namespace")?;
        let dir = output_dir.join(namespace).join("consumers");
        let resource = Resource::Consumer {
            spec: consumer.clone(),
        };
        let yaml = serialize_resource_yaml(&resource)?;
        let filename = resource_filename(&consumer.id, "id")?;
        plan_resource_file(&dir, filename, yaml, &mut targets, &mut planned_writes)?;
        result.consumers += 1;
    }

    for upstream in &safe_config.upstreams {
        if upstream.api_spec_id.is_some() {
            result.skipped_spec_owned += 1;
            continue;
        }
        let namespace = safe_path_component(&upstream.namespace, "namespace")?;
        let dir = output_dir.join(namespace).join("upstreams");
        let resource = Resource::Upstream {
            spec: upstream.clone(),
        };
        let yaml = serialize_resource_yaml(&resource)?;
        let filename = resource_filename(&upstream.id, "id")?;
        plan_resource_file(&dir, filename, yaml, &mut targets, &mut planned_writes)?;
        result.upstreams += 1;
    }

    for pc in &safe_config.plugin_configs {
        if pc.api_spec_id.is_some() {
            result.skipped_spec_owned += 1;
            continue;
        }
        let namespace = safe_path_component(&pc.namespace, "namespace")?;
        let dir = output_dir.join(namespace).join("plugins");
        let resource = Resource::PluginConfig { spec: pc.clone() };
        let yaml = serialize_resource_yaml(&resource)?;
        let filename = resource_filename(&pc.id, "id")?;
        plan_resource_file(&dir, filename, yaml, &mut targets, &mut planned_writes)?;
        result.plugin_configs += 1;
    }

    let manifest = ImportManifest {
        format_version: 1,
        import: &result,
    };
    let mut manifest_json = serde_json::to_string_pretty(&manifest)?;
    manifest_json.push('\n');
    planned_writes.push((output_dir.join(IMPORT_MANIFEST_FILENAME), manifest_json));

    // Validate the documented empty-destination contract before replacing a
    // pre-existing migration artifact. `publish_import_tree` repeats this
    // check immediately before staging/publication to close the race window.
    inspect_import_destination(output_dir)?;

    // Publish the private migration bundle first. If the later directory
    // rename fails, the complete credentials remain safely recoverable and a
    // retry can atomically replace this same file. The inverse order could
    // leave a published repo tree whose live credentials had already been
    // discarded from memory.
    if let Some(path) = credential_bundle_output {
        let bundle_json = render_migration_bundles(&captured_secrets)?;
        crate::apply::publish_private_export(
            path.to_str().ok_or_else(|| {
                crate::error::Error::Config(format!(
                    "credential migration bundle path {} is not valid UTF-8",
                    path.display()
                ))
            })?,
            bundle_json.as_bytes(),
        )?;
    }

    publish_import_tree(output_dir, planned_writes)?;

    Ok(result)
}

/// What `import` does with unknown top-level resource fields.
///
/// A gateway newer than this build returns fields the typed mirror does not
/// model. On the *load* path they are governed by `FERRUM_ALLOW_UNKNOWN_FIELDS`
/// and carried verbatim, because the operator wrote them and knows what they
/// are. Import is the opposite situation: the values come from the gateway,
/// nobody has read them, and the secret broker only redacts fields it models —
/// so an unmodelled `future_access_token` would be written into a resource
/// file and committed in plaintext. Import therefore fails closed by default
/// and needs a per-field acknowledgement to proceed.
#[derive(Debug, Clone, Default)]
pub struct ImportPassthroughPolicy {
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS`. Required alongside an acknowledgement:
    /// without it the strict loader rejects the very tree import just wrote,
    /// so importing the field could only ever produce an unusable repo.
    pub allow_unknown_fields: bool,
    /// `--accept-unknown-field NAME`, repeatable. Names the operator has
    /// reviewed and asserts are not credentials. Deliberately not implied by
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS`: that flag says "gitforgeops does not
    /// model this", which is not a statement about secrecy.
    pub acknowledged: BTreeSet<String>,
}

impl ImportPassthroughPolicy {
    /// Fail closed on everything. The default for library callers.
    pub fn strict() -> Self {
        Self::default()
    }
}

/// Every importable resource paired with its unknown top-level fields.
///
/// Spec-owned proxies, upstreams and plugin configs are excluded because they
/// are skipped rather than written; consumers carry no `api_spec_id`.
fn passthrough_fields(config: &GatewayConfig) -> Vec<(&'static str, &str, Vec<&str>)> {
    config
        .proxies
        .iter()
        .filter(|resource| resource.api_spec_id.is_none())
        .map(|resource| ("Proxy", resource.id.as_str(), &resource.extra))
        .chain(
            config
                .consumers
                .iter()
                .map(|resource| ("Consumer", resource.id.as_str(), &resource.extra)),
        )
        .chain(
            config
                .upstreams
                .iter()
                .filter(|resource| resource.api_spec_id.is_none())
                .map(|resource| ("Upstream", resource.id.as_str(), &resource.extra)),
        )
        .chain(
            config
                .plugin_configs
                .iter()
                .filter(|resource| resource.api_spec_id.is_none())
                .map(|resource| ("PluginConfig", resource.id.as_str(), &resource.extra)),
        )
        .filter(|(_, _, extra)| !extra.is_empty())
        .map(|(kind, id, extra)| {
            (
                kind,
                id,
                extra.keys().map(String::as_str).collect::<Vec<_>>(),
            )
        })
        .collect()
}

/// Refuse fields whose sensitivity this version cannot classify, before any
/// import output (including a migration bundle) is planned or published.
///
/// Field *names* are reported; values never are. A name that has not been
/// acknowledged is refused outright — this build cannot tell a display label
/// from a bearer token, and the broker will not redact what it does not model,
/// so writing it would commit a possible credential to Git.
fn reject_import_passthrough_fields(
    config: &GatewayConfig,
    policy: &ImportPassthroughPolicy,
) -> crate::error::Result<()> {
    let carried = passthrough_fields(config);
    if carried.is_empty() {
        return Ok(());
    }

    let mut unacknowledged: BTreeSet<&str> = BTreeSet::new();
    let mut offender: Option<(&str, &str)> = None;
    for (kind, id, fields) in &carried {
        for field in fields {
            if !policy.acknowledged.contains(*field) {
                unacknowledged.insert(field);
                offender.get_or_insert((kind, id));
            }
        }
    }

    if let Some((kind, id)) = offender {
        let names = unacknowledged
            .iter()
            .map(|field| diagnostic_metadata(field))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(crate::error::Error::Config(format!(
            "cannot safely import {kind} '{}': this build does not model the top-level field(s) [{names}], \
             so the credential broker cannot tell whether they hold secrets and would write them into the \
             resource tree verbatim. Upgrade gitforgeops to a version that models them, or — after reading \
             the source and confirming they are not credentials — re-run with \
             `--accept-unknown-field <NAME>` for each and FERRUM_ALLOW_UNKNOWN_FIELDS=true.",
            diagnostic_metadata(id)
        )));
    }

    if !policy.allow_unknown_fields {
        return Err(crate::error::Error::Config(
            "every unmodelled field in this source is acknowledged, but FERRUM_ALLOW_UNKNOWN_FIELDS is not set. \
             The strict loader would reject the resource files this import is about to write, so the tree \
             could not be validated or applied. Set FERRUM_ALLOW_UNKNOWN_FIELDS=true and re-run."
                .to_string(),
        ));
    }

    Ok(())
}

/// Refuse a source whose resources carry fields this build does not model
/// below the top level, before any import output (including a migration
/// bundle) is planned or published.
///
/// The typed decode has already dropped these values, so writing the tree
/// would silently truncate the resource. Unlike top-level fields there is no
/// acknowledgement flag: the repository loader rejects nested unknown fields
/// even under `FERRUM_ALLOW_UNKNOWN_FIELDS`, so there is no representation to
/// carry them into. Deliberately opaque islands (plugin `config`, credential
/// entries) are JSON values and never reach this list.
fn reject_import_unmodeled_nested_fields(
    fields: &[UnmodeledNestedField],
) -> crate::error::Result<()> {
    if fields.is_empty() {
        return Ok(());
    }
    let mut message = String::from(
        "refusing to import: the source carries nested field(s) this build of gitforgeops does \
         not model, and writing the resource tree would silently discard them. Upgrade \
         gitforgeops to a version that models them, or remove them on the gateway and \
         re-import. Nothing has been written.",
    );
    for entry in describe_unmodeled_nested_fields(fields) {
        message.push_str("\n  ");
        message.push_str(&entry);
    }
    Err(crate::error::Error::Config(message))
}

/// Refuse Consumer `credentials` map keys Ferrum Edge never authenticates,
/// before any import output (including a migration bundle) is planned or
/// published.
///
/// Every offender is listed. Diagnostics are built from
/// [`unknown_credential_type_message`] so they name the key, consumer,
/// namespace, and recognized set, and suggest the canonical spelling for
/// known misspellings. There is no acknowledgement flag: a type that never
/// authenticates has nothing worth migrating.
/// Refuse broker syntax in a trigger predicate that has no broker slot, on
/// every row import would write, before any tree file or migration bundle is
/// planned. The repository load boundary refuses the same document
/// ([`crate::secrets::plugin_trigger::validate_trigger_placeholders`]), so
/// writing it would publish a tree no later command accepts. Spec-owned rows
/// are not written and are skipped. Names the path, never a value.
fn reject_import_trigger_placeholders(config: &GatewayConfig) -> crate::error::Result<()> {
    for plugin in config
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.api_spec_id.is_none())
    {
        crate::secrets::plugin_trigger::check_trigger_placeholders(plugin).map_err(|error| {
            crate::error::Error::Config(format!(
                "refusing to import: {error}. Nothing has been written."
            ))
        })?;
    }
    Ok(())
}

/// Refuse a live trigger operand that spells broker-placeholder text.
///
/// Capture keeps a valid `${gh-env-secret:…}` string as-is so an exported,
/// unmaterialized file round-trips. A live gateway read, or an Edge backup
/// saved to disk, has no such provenance: the operand is what clients must send, and keeping it would
/// publish it in the tree as a placeholder, capture nothing and later have
/// apply resolve or allocate a different value. The resolver already refuses
/// placeholder text as a trigger bundle value. Only trigger operands are
/// checked here; Consumer and plugin-config secrets keep the shared
/// round-trip behaviour. Names slots, never values.
fn reject_live_marker_trigger_operands(config: &GatewayConfig) -> crate::error::Result<()> {
    use crate::secrets::plugin_trigger::{secret_trigger_operands, trigger_json};
    let mut slots = Vec::new();
    for plugin in config
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.api_spec_id.is_none())
    {
        let Some(trigger) = plugin.trigger.as_ref() else {
            continue;
        };
        let json = trigger_json(trigger);
        for (path, text) in secret_trigger_operands(&json) {
            if text
                .trim()
                .get(.."${gh-env-secret:".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("${gh-env-secret:"))
            {
                slots.push(crate::secrets::resolver::plugin_trigger_slot(
                    &plugin.namespace,
                    &plugin.id,
                    &plugin.plugin_name,
                    &path,
                ));
            }
        }
    }
    if slots.is_empty() {
        return Ok(());
    }
    Err(crate::error::Error::Config(format!(
        "refusing to import: the gateway backup has plugin trigger operand(s) that spell \
         gh-env-secret placeholder text, which would be published as a placeholder instead of \
         being captured. Replace each operand at the gateway with a real value (and update the \
         clients that send it), then re-import. Nothing has been written.\n  {}",
        slots
            .iter()
            .map(|slot| diagnostic_metadata(slot))
            .collect::<Vec<_>>()
            .join("\n  ")
    )))
}

fn reject_import_unknown_credential_types(config: &GatewayConfig) -> crate::error::Result<()> {
    let mut offenders: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for consumer in &config.consumers {
        for credential_type in consumer.credentials.keys() {
            if !is_known_credential_type(credential_type) {
                offenders.insert((
                    consumer.namespace.as_str(),
                    consumer.id.as_str(),
                    credential_type.as_str(),
                ));
            }
        }
    }
    if offenders.is_empty() {
        return Ok(());
    }

    let mut message = String::from(
        "refusing to import unknown Consumer credential types: a type Ferrum Edge never \
         authenticates has nothing worth migrating. Remove it on the gateway and re-import. \
         Nothing has been written.",
    );
    for (namespace, consumer_id, credential_type) in offenders {
        message.push_str("\n  ");
        message.push_str(&unknown_credential_type_message(
            credential_type,
            consumer_id,
            namespace,
        ));
    }
    Err(crate::error::Error::Config(message))
}

/// Human-readable list of the acknowledged unmodelled fields that were carried
/// into the tree, so they are reviewed before the import is committed.
fn acknowledged_passthrough_review(config: &GatewayConfig) -> Vec<String> {
    passthrough_fields(config)
        .into_iter()
        .map(|(kind, id, fields)| {
            format!(
                "{kind} {}: {}",
                diagnostic_metadata(id),
                fields
                    .iter()
                    .map(|field| diagnostic_metadata(field))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .collect()
}

/// Longest per-plugin path list rendered in a notice or a refusal. A crafted
/// backup could otherwise turn one plugin into a megabyte of terminal output.
const MAX_PATHS_PER_PLUGIN: usize = 50;

/// Refuse before publication unless every plugin with unbrokered strings has
/// been named via `--allow-plaintext-plugin-config <plugin_name>`.
/// Builtin heuristic matches outside broker rules and unflagged custom strings
/// require review at the source. The operator may accept non-credentials as
/// plaintext; schema-covered builtin secrets and custom heuristic matches are
/// brokered regardless. Diagnostics name plugin ids and paths, never values.
fn enforce_plaintext_plugin_config_allowance(
    unbrokered: Vec<UnbrokeredPluginConfig>,
    allowed: &[String],
) -> crate::error::Result<Vec<UnbrokeredPluginConfig>> {
    let refused: Vec<&UnbrokeredPluginConfig> = unbrokered
        .iter()
        .filter(|plugin| !allowed.contains(&plugin.plugin_name))
        .collect();
    if refused.is_empty() {
        return Ok(unbrokered);
    }

    let mut message = String::from(
        "refusing to import plaintext plugin config: these paths are secret-looking builtin fields outside this build's broker rules, or unclassified custom-plugin strings, and would be committed to the repository as written. Read them at the source, and if none is a credential re-run with --allow-plaintext-plugin-config <plugin_name> for each (exact plugin_name, repeatable). Nothing has been written.",
    );
    for plugin in refused {
        let mut paths = plugin
            .paths
            .iter()
            .take(MAX_PATHS_PER_PLUGIN)
            .map(|path| diagnostic_metadata(path))
            .collect::<Vec<_>>();
        if plugin.paths.len() > MAX_PATHS_PER_PLUGIN {
            paths.push(format!(
                "[{} more]",
                plugin.paths.len() - MAX_PATHS_PER_PLUGIN
            ));
        }
        message.push_str(&format!(
            "\n  PluginConfig {} ({}, plugin_name={}): {}",
            diagnostic_metadata(&plugin.plugin_id),
            diagnostic_metadata(&plugin.namespace),
            diagnostic_metadata(&plugin.plugin_name),
            paths.join(", ")
        ));
    }
    Err(crate::error::Error::Config(message))
}

fn serialize_resource_yaml(resource: &Resource) -> crate::error::Result<String> {
    // HashMap-backed credential/tag fields otherwise inherit randomized map
    // iteration order. serde_json::Value uses a sorted map in this build, so
    // this intermediate representation makes byte output deterministic.
    let canonical = serde_json::to_value(resource)?;
    Ok(crate::yaml::to_string(&canonical)?)
}

#[derive(Serialize)]
struct ImportManifest<'a> {
    format_version: u32,
    import: &'a ImportResult,
}

fn plan_resource_file(
    dir: &Path,
    filename: String,
    yaml: String,
    targets: &mut BTreeSet<std::path::PathBuf>,
    planned_writes: &mut Vec<(std::path::PathBuf, String)>,
) -> crate::error::Result<()> {
    let path = dir.join(filename);
    if !targets.insert(path.clone()) {
        return Err(crate::error::Error::Config(format!(
            "import would write multiple resources to {}; duplicate namespace/kind/id in source config",
            path.display()
        )));
    }
    if path.exists() {
        return Err(crate::error::Error::Config(format!(
            "refusing to overwrite existing import target {}; choose an empty output directory or remove the file first",
            path.display()
        )));
    }
    // The loader refuses a resource file over this cap, so writing one would
    // publish a tree that cannot be loaded. Refuse while nothing is written.
    let limit = crate::config::MAX_REPO_CONFIG_FILE_BYTES;
    if yaml.len() as u64 > limit {
        return Err(crate::error::Error::Config(format!(
            "import would write {} ({} bytes), over the {limit} byte limit for resource files; nothing has been written",
            path.display(),
            yaml.len()
        )));
    }
    planned_writes.push((path, yaml));
    Ok(())
}

fn render_migration_bundles(captured: &CredentialBundle) -> crate::error::Result<String> {
    let mut shards: BTreeMap<u32, CredentialBundle> = BTreeMap::from([(0, BTreeMap::new())]);
    let mut shard_sizes = BTreeMap::from([(0_u32, 2_usize)]); // `{}`

    for (slot, value) in captured {
        // Exact compact-JSON size, including escaping. Imported values are not
        // generated base64 and may contain quotes/control characters whose
        // encoded size is much larger than `value.len()`.
        let entry_size =
            serde_json::to_string(slot)?.len() + 1 + serde_json::to_string(value)?.len();
        let shard = (0..shards.len() as u32)
            .find(|candidate| {
                let current = shard_sizes.get(candidate).copied().unwrap_or(2);
                current + usize::from(current > 2) + entry_size
                    <= crate::secrets::bundle::BUNDLE_SOFT_LIMIT_BYTES
            })
            .unwrap_or(shards.len() as u32);
        if shard >= MAX_BUNDLE_SHARDS {
            return Err(shard_ceiling_error(slot, "import"));
        }
        let current = shard_sizes.get(&shard).copied().unwrap_or(2);
        let projected = current + usize::from(current > 2) + entry_size;
        if projected > crate::secrets::bundle::BUNDLE_SOFT_LIMIT_BYTES {
            return Err(crate::error::Error::Config(format!(
                "credential slot '{slot}' cannot fit within GitHub's credential-bundle secret size limit"
            )));
        }
        shard_sizes.insert(shard, projected);
        shards
            .entry(shard)
            .or_default()
            .insert(slot.clone(), value.clone());
    }

    let outer = shards
        .into_iter()
        .map(|(shard, bundle)| (crate::secrets::bundle::shard_secret_name(shard), bundle))
        .collect::<BTreeMap<_, _>>();
    let mut json = serde_json::to_string_pretty(&outer)?;
    json.push('\n');
    Ok(json)
}

fn validate_migration_bundle_location(
    bundle: &Path,
    output_dir: &Path,
) -> crate::error::Result<()> {
    let lexical_bundle = lexically_normalized_absolute(bundle)?;
    let lexical_output = lexically_normalized_absolute(output_dir)?;
    if lexical_bundle == lexical_output || lexical_bundle.starts_with(&lexical_output) {
        return Err(crate::error::Error::Config(format!(
            "credential migration bundle must be outside the import resource tree {}; choose a private path elsewhere",
            output_dir.display()
        )));
    }
    if let Some(worktree) = containing_git_worktree(&lexical_bundle)? {
        return Err(crate::error::Error::Config(format!(
            "credential migration bundle must be outside every Git worktree; {} is inside {}",
            lexical_bundle.display(),
            worktree.display()
        )));
    }

    // Repeat after resolving existing symlinked ancestors. The lexical check
    // prevents replacing a symlink *located* in the resource tree/repo; this
    // check prevents an outside-looking path from resolving back into one.
    let resolved_bundle = resolve_for_containment(bundle)?;
    let resolved_output = resolve_for_containment(output_dir)?;
    if resolved_bundle == resolved_output || resolved_bundle.starts_with(&resolved_output) {
        return Err(crate::error::Error::Config(format!(
            "credential migration bundle resolves inside the import resource tree {}; choose a private path elsewhere",
            output_dir.display()
        )));
    }
    if let Some(worktree) = containing_git_worktree(&resolved_bundle)? {
        return Err(crate::error::Error::Config(format!(
            "credential migration bundle must be outside every Git worktree; {} resolves inside {}",
            bundle.display(),
            worktree.display()
        )));
    }
    Ok(())
}

pub(crate) fn validate_migration_bundle_source(
    bundle: &Path,
    source: &Path,
) -> crate::error::Result<()> {
    let same_lexical_path =
        lexically_normalized_absolute(bundle)? == lexically_normalized_absolute(source)?;
    let same_resolved_path = resolve_for_containment(bundle)? == resolve_for_containment(source)?;
    if same_lexical_path || same_resolved_path {
        return Err(crate::error::Error::Config(format!(
            "credential migration bundle must be a separate file and may not overwrite its source backup {}",
            source.display()
        )));
    }
    Ok(())
}

fn lexically_normalized_absolute(path: &Path) -> crate::error::Result<PathBuf> {
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(crate::error::Error::Config(format!(
                        "path {} escapes the filesystem root",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(normalized)
}

fn containing_git_worktree(path: &Path) -> crate::error::Result<Option<PathBuf>> {
    let start = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    for ancestor in start.ancestors() {
        match std::fs::symlink_metadata(ancestor.join(".git")) {
            Ok(_) => return Ok(Some(ancestor.to_path_buf())),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(crate::error::Error::Io(source)),
        }
    }
    Ok(None)
}

/// Resolve path components in filesystem order, canonicalizing every existing
/// component while still accepting a final path that does not exist yet.
/// Processing `..` only after an existing symlink has been resolved preserves
/// the kernel's path semantics; processing it lexically first could make the
/// containment check inspect a different destination from the later write.
fn resolve_for_containment(path: &Path) -> crate::error::Result<PathBuf> {
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return Err(crate::error::Error::Config(format!(
                        "path {} escapes the filesystem root",
                        path.display()
                    )));
                }
            }
            Component::Normal(name) => {
                let candidate = resolved.join(name);
                match std::fs::canonicalize(&candidate) {
                    Ok(canonical) => resolved = canonical,
                    Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                        resolved.push(name);
                    }
                    Err(source) => return Err(crate::error::Error::Io(source)),
                }
            }
        }
    }
    Ok(resolved)
}

/// Publish a complete import as one directory rename. Import is documented for
/// an empty destination; enforcing that contract lets a late parse/write error
/// leave the old tree untouched instead of stranding a partial migration that
/// a rerun then refuses to overwrite.
fn publish_import_tree(
    output_dir: &Path,
    planned_writes: Vec<(PathBuf, String)>,
) -> crate::error::Result<()> {
    let destination_existed = inspect_import_destination(output_dir)?;

    let parent = output_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".gitforgeops-import-")
        .tempdir_in(parent)?;

    for (target, yaml) in planned_writes {
        let relative = target.strip_prefix(output_dir).map_err(|_| {
            crate::error::Error::Config(format!(
                "planned import target {} escaped output directory {}",
                target.display(),
                output_dir.display()
            ))
        })?;
        let staged_path = staging.path().join(relative);
        if let Some(dir) = staged_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged_path)?;
        file.write_all(yaml.as_bytes())?;
        file.sync_all()?;
    }

    apply_import_root_permissions(output_dir, staging.path())?;
    sync_import_directories(staging.path())?;

    // Re-check immediately before publication so a concurrent writer cannot be
    // replaced after the initial emptiness test.
    if destination_existed {
        let metadata = std::fs::symlink_metadata(output_dir)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(crate::error::Error::Config(format!(
                "import output {} changed type while the import was being staged",
                output_dir.display()
            )));
        }
        if std::fs::read_dir(output_dir)?.next().is_some() {
            return Err(crate::error::Error::Config(format!(
                "import output directory {} changed while the import was being staged",
                output_dir.display()
            )));
        }
    } else {
        match std::fs::symlink_metadata(output_dir) {
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(crate::error::Error::Config(format!(
                    "import output {} appeared while the import was being staged",
                    output_dir.display()
                )));
            }
            Err(source) => return Err(crate::error::Error::Io(source)),
        }
    }

    publish_staging_directory(staging.path(), output_dir, destination_existed)?;

    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;

    Ok(())
}

fn inspect_import_destination(output_dir: &Path) -> crate::error::Result<bool> {
    match std::fs::symlink_metadata(output_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(crate::error::Error::Config(format!(
                    "import output {} must be an empty directory and may not be a symlink",
                    output_dir.display()
                )));
            }
            if std::fs::read_dir(output_dir)?.next().is_some() {
                return Err(crate::error::Error::Config(format!(
                    "refusing to import into non-empty output directory {}; choose an empty directory",
                    output_dir.display()
                )));
            }
            Ok(true)
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(crate::error::Error::Io(source)),
    }
}

/// Persist the staged directory entries before making the root rename
/// durable. File contents were fsynced individually above; syncing every
/// directory closes the remaining crash window where a nested filename could
/// disappear after the root was published.
#[cfg(unix)]
fn sync_import_directories(root: &Path) -> crate::error::Result<()> {
    let mut directories = walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|entry| match entry {
            Ok(entry) if entry.file_type().is_dir() => Some(Ok(entry.into_path())),
            Ok(_) => None,
            Err(source) => Some(Err(crate::error::Error::Config(format!(
                "failed to inspect staged import tree: {source}"
            )))),
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for directory in directories {
        std::fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_import_directories(_root: &Path) -> crate::error::Result<()> {
    Ok(())
}

/// POSIX rename can atomically replace an existing empty directory. Keep the
/// destination in place until that single syscall so a crash can never leave
/// an absent tree. Platforms without that guarantee use a guarded fallback
/// and restore the empty directory if publication fails.
#[cfg(unix)]
fn publish_staging_directory(
    staged: &Path,
    output: &Path,
    _destination_existed: bool,
) -> crate::error::Result<()> {
    std::fs::rename(staged, output)?;
    Ok(())
}

#[cfg(not(unix))]
fn publish_staging_directory(
    staged: &Path,
    output: &Path,
    destination_existed: bool,
) -> crate::error::Result<()> {
    if destination_existed {
        std::fs::remove_dir(output)?;
    }
    if let Err(source) = std::fs::rename(staged, output) {
        if destination_existed && !output.exists() {
            let _ = std::fs::create_dir(output);
        }
        return Err(crate::error::Error::Io(source));
    }
    Ok(())
}

#[cfg(unix)]
fn apply_import_root_permissions(existing: &Path, staged: &Path) -> crate::error::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = match std::fs::symlink_metadata(existing) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(crate::error::Error::Config(format!(
                "import output {} changed type while the import was being staged",
                existing.display()
            )));
        }
        Ok(metadata) => metadata.permissions().mode() & 0o777,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => 0o755,
        Err(source) => return Err(crate::error::Error::Io(source)),
    };
    std::fs::set_permissions(staged, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn apply_import_root_permissions(_existing: &Path, _staged: &Path) -> crate::error::Result<()> {
    Ok(())
}

/// Reject values that would break out of `output_dir` (path traversal, absolute
/// paths, null bytes). Resource identifiers originate from an admin API or
/// user YAML and must not be trusted as filesystem path components.
fn safe_path_component<'a>(value: &'a str, field: &str) -> crate::error::Result<&'a str> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(crate::error::Error::Config(format!(
            "unsafe {field} {value:?} — cannot use as filesystem path component"
        )));
    }
    Ok(value)
}

/// Filename for one imported resource, derived from its id.
///
/// A leading `_` is the loader's "intentionally disabled" marker, so an id like
/// `_internal-api` cannot become `_internal-api.yaml` — the file would be
/// written and then skipped on every subsequent load, silently dropping the
/// resource from desired state (and, in exclusive mode, pruning it). Failing
/// the whole import instead is no better: the id is the gateway's, the
/// operator cannot rename it from here, and one such resource dead-ends the
/// migration entirely.
///
/// So the leading character is percent-encoded — `_internal-api` becomes
/// `%5Finternal-api.yaml`. The loader reads a resource's identity from
/// `spec.id`, never from the filename, so the encoded name round-trips
/// unchanged. A leading `%` is encoded too (`%25…`), which keeps the mapping
/// injective: without it `%5Ffoo` and `_foo` would collide on one path (caught
/// by `plan_resource_file`, but as a confusing duplicate-target error).
///
/// Edge accepts ids up to 254 bytes, but most filesystems cap one path
/// component at 255 bytes, so `<id>.yaml` stops fitting at 251 bytes and one
/// such id used to fail the whole import with `ENAMETOOLONG` (issue #834). A
/// name that would exceed [`MAX_RESOURCE_FILENAME_BYTES`] becomes
/// `%23<readable id prefix>~<sha256(id) hex>.yaml` instead. The `%23` lead is
/// reserved: the encoding above only ever produces `%5F` or `%25` after a
/// leading `%`, so no ordinary id maps to it, and the digest of the full id
/// keeps two long ids with a shared prefix apart. `spec.id` is unchanged.
fn resource_filename(id: &str, field: &str) -> crate::error::Result<String> {
    let safe = safe_path_component(id, field)?;
    let encoded = match safe.as_bytes().first() {
        Some(b'_') => format!("%5F{}", &safe[1..]),
        Some(b'%') => format!("%25{}", &safe[1..]),
        _ => safe.to_string(),
    };
    let filename = format!("{encoded}{RESOURCE_FILE_EXTENSION}");
    if filename.len() <= MAX_RESOURCE_FILENAME_BYTES {
        return Ok(filename);
    }
    let digest = hex::encode(Sha256::digest(safe.as_bytes()));
    let budget = MAX_RESOURCE_FILENAME_BYTES
        - LONG_ID_FILENAME_PREFIX.len()
        - 1
        - digest.len()
        - RESOURCE_FILE_EXTENSION.len();
    let mut end = budget.min(safe.len());
    while !safe.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!(
        "{LONG_ID_FILENAME_PREFIX}{}~{digest}{RESOURCE_FILE_EXTENSION}",
        &safe[..end]
    ))
}

/// Longest resource filename import writes: the 255-byte path-component
/// limit of ext4, APFS, NTFS and most other filesystems.
const MAX_RESOURCE_FILENAME_BYTES: usize = 255;
const RESOURCE_FILE_EXTENSION: &str = ".yaml";
/// Reserved lead of a digest-based filename for an over-long id; see
/// [`resource_filename`].
const LONG_ID_FILENAME_PREFIX: &str = "%23";
/// Reserved lead of an order-preserving regex route filename; see
/// [`proxy_filenames`]. The encoding in [`resource_filename`] only ever
/// writes `%5F`, `%25`, or `%23` after a leading `%`, so no id-derived name
/// starts with it.
const REGEX_ORDER_FILENAME_PREFIX: &str = "%7E";

/// Does Edge treat this proxy's `listen_path` as a regex route?
fn is_regex_route(proxy: &crate::config::schema::Proxy) -> bool {
    proxy
        .listen_path
        .as_deref()
        .is_some_and(|path| path.starts_with('~'))
}

/// Filenames for every proxy import writes (`None` for a spec-owned proxy,
/// which is skipped), plus the namespaces whose regex routes had to be
/// renamed to keep their order.
///
/// Edge serves the first matching regex route in configuration order, and
/// the loader assembles one namespace's proxies in filename (byte) order. An
/// id-derived name can therefore reverse two overlapping regex routes and
/// send a request to a different backend, with every file still valid
/// (issue #835). When a namespace's regex routes would not load in source
/// order, each of them is named
/// `%7E<zero-padded source position>-<id-derived name>`, which sorts them
/// back into it. Other proxies, and namespaces already in order, keep their
/// usual names. `spec.id` is never changed.
fn proxy_filenames(
    proxies: &[crate::config::schema::Proxy],
) -> crate::error::Result<ProxyFilenames> {
    let mut names = Vec::with_capacity(proxies.len());
    let mut regex_routes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, proxy) in proxies.iter().enumerate() {
        if proxy.api_spec_id.is_some() {
            names.push(None);
            continue;
        }
        names.push(Some(resource_filename(&proxy.id, "id")?));
        if is_regex_route(proxy) {
            regex_routes
                .entry(proxy.namespace.as_str())
                .or_default()
                .push(index);
        }
    }

    // Every id-derived name per namespace, to see a duplicate id before
    // renaming could hide it behind distinct positional paths.
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut has_duplicate: BTreeSet<&str> = BTreeSet::new();
    for (proxy, name) in proxies.iter().zip(&names) {
        if let Some(name) = name {
            if !seen.insert((proxy.namespace.as_str(), name.as_str())) {
                has_duplicate.insert(proxy.namespace.as_str());
            }
        }
    }

    let mut ordered = Vec::new();
    let mut regex_namespaces = Vec::new();
    for (namespace, indices) in regex_routes {
        if indices.len() > 1 {
            regex_namespaces.push(namespace.to_string());
        }
        // A duplicate id keeps its colliding name, so `plan_resource_file`
        // refuses it exactly as it would without regex routes.
        if has_duplicate.contains(namespace) {
            continue;
        }
        let in_order = indices
            .windows(2)
            .all(|pair| names[pair[0]] < names[pair[1]]);
        if in_order {
            continue;
        }
        let width = indices.len().to_string().len().max(4);
        for (position, index) in indices.iter().enumerate() {
            if let Some(name) = names[*index].as_mut() {
                *name = ordered_regex_filename(position + 1, width, name);
            }
        }
        ordered.push((namespace.to_string(), indices.len()));
    }
    Ok(ProxyFilenames {
        names,
        ordered,
        regex_namespaces,
    })
}

/// `%7E<position>-<id-derived stem>.yaml`, shortened to the 255-byte path
/// component limit most filesystems enforce.
///
/// The position alone keeps the name unique among the namespace's regex
/// routes, and the reserved `%7E` lead keeps it apart from every id-derived
/// name (including `%23…` digest names for over-long ids), so the stem is
/// only for a reader and may be cut (on a character boundary). Without the
/// cut, an id of 243 bytes or more (or a 255-byte digest filename) that
/// imports fine under its plain name would fail the whole import once it
/// needs ordering.
fn ordered_regex_filename(position: usize, width: usize, id_filename: &str) -> String {
    let stem = id_filename
        .strip_suffix(RESOURCE_FILE_EXTENSION)
        .unwrap_or(id_filename);
    let lead = format!("{REGEX_ORDER_FILENAME_PREFIX}{position:0width$}-");
    let budget =
        MAX_RESOURCE_FILENAME_BYTES.saturating_sub(lead.len() + RESOURCE_FILE_EXTENSION.len());
    let mut end = budget.min(stem.len());
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{lead}{}{RESOURCE_FILE_EXTENSION}", &stem[..end])
}

/// [`proxy_filenames`]'s answer.
struct ProxyFilenames {
    /// One per source proxy, in source order; `None` for a spec-owned one.
    names: Vec<Option<String>>,
    /// `(namespace, regex route count)` for every renamed namespace.
    ordered: Vec<(String, usize)>,
    /// Namespaces with more than one regex route.
    regex_namespaces: Vec<String>,
}
