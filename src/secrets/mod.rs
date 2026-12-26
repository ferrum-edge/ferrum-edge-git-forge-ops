pub mod allocator;
pub(crate) mod backend_tls;
pub mod bundle;
pub mod delivery;
pub mod github_api;
pub mod placeholder;
pub(crate) mod plugin_config;
pub(crate) mod plugin_trigger;
pub mod resolver;
pub mod scrubber;
pub(crate) mod service_discovery;
mod template_source;
pub(crate) mod tls_material;
pub(crate) mod url_userinfo;

pub use allocator::{
    allocate_and_deliver, allocate_and_deliver_at, finalize_allocation, generate_credential_value,
    generate_credential_value_typed, rotate_and_deliver, rotate_and_deliver_at, AllocateOutcome,
    AllocatedSlot, AllocationFailure,
};
pub use bundle::{
    credential_handoff_destination, load_bundles_from_env, merge_bundles, parse_bundles_from_json,
    remove_bundle_handoff, serialize_bundle, serialize_bundle_document, write_bundle_handoff,
    CredentialBundle, LoadedBundles,
};
pub use delivery::{
    check_recipient_login, deliver_to_author, discover_recipient, discover_recipient_at,
    is_valid_github_login, DeliveryRecipient, DeliveryResult,
};
pub use github_api::{
    fetch_public_key_at, github_api_client, put_environment_secret_at, EnvSecretPublicKey,
    DEFAULT_GITHUB_API_BASE,
};
pub use placeholder::{parse_placeholder, PlaceholderAlloc, SecretPlaceholder};
#[doc(hidden)]
pub use plugin_config::{
    declared_rule_paths as plugin_config_declared_rule_paths,
    export_redacted_path_strings as plugin_config_export_redacted_paths,
    kafka_safe_properties as plugin_config_kafka_safe_properties,
};
pub use resolver::{
    capture_and_redact_import_backend_tls_keys, capture_and_redact_import_credentials,
    capture_and_redact_import_plugin_config_secrets,
    capture_and_redact_import_plugin_trigger_secrets,
    capture_and_redact_import_service_discovery_secrets, reject_unbrokerable_backend_private_keys,
    report_secrets_lenient, report_secrets_with_mode_and_options,
    resolve_secrets_with_mode_and_options, resolve_secrets_with_options, slot_path,
    unresolved_placeholder_slots, validate_known_credential_types, ConsumerCoverage,
    ConsumerLedger, PluginConfigCapture, ResolveOptions, ResolveReport, ResolveResult,
    SlotRemapPolicy, SlotStatus, UnbrokeredPluginConfig, IMPORT_REQUIRED_PLACEHOLDER,
    MAX_CREDENTIAL_VALUE_CHARS, MIN32_CREDENTIAL_TYPES, MIN_ENTROPY_BYTES_FOR_32_CHARS,
    REDACTED_SENTINEL,
};
pub use scrubber::{
    is_reencoding_hazard, ScrubbedOutput, SecretScrubber, SuppressionReason, FRAGMENT_SCAN_LENGTH,
    MIN_SCRUB_LENGTH, REDACTION,
};
