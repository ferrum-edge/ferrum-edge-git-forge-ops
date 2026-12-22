pub mod api_target;
pub mod file_target;
mod route_guard;

pub use api_target::{
    adoption_candidates, adoption_summary_line, all_deletes_missing_warning, apply_api,
    apply_blocked_namespaces, attributed_line, dedupe_pending_assertions, display_provisioner,
    exclusive_prune_denominator, foreign_provisioned_deletion_counts,
    foreign_provisioned_deletion_notice, foreign_provisioned_deletions,
    foreign_provisioned_deletions_json, format_prune_percentage,
    incremental_consumer_rename_notice, incremental_plugin_attach_notice, incremental_prune_notice,
    large_prune_exceeds_threshold, operation_rank, order_diffs, order_incremental_diffs,
    pending_create_assertion_diffs, preflight_api_apply, preserve_spec_owned_graph,
    quote_provisioner, render_with_surviving_labels, spec_owned_skip_messages, stale_view_block,
    terminal_provisioner, validate_no_desired_spec_tags, AdoptionCandidate, AppliedOp,
    ApplyOptions, ApplyResult, BlockedNamespaces, ForeignProvisionerCount, FOREIGN_DELETION_ADVICE,
    MAX_PROVISIONER_DISPLAY_CHARS, PROVISIONER_WITHHELD,
};
pub use file_target::{
    apply_file, apply_mesh_file, ensure_distinct_publication_paths, plan_mesh_publication,
    publish_export, publish_private_export, reconcile_mesh_file, render_file_yaml,
    render_mesh_yaml, MeshPublication, MeshRetractionScope, MESH_DOCUMENT_VERSION,
};
pub use route_guard::{unprotected_transitions, COVERAGE_GAP_REMEDY};

/// Ownership changes must be explicit in every apply preview.
pub const ADOPTION_PREVIEW_NOTICE: &str = "Adoption adds matching rows to the ownership ledger. \
    Shared mode issues an idempotent PUT after a fresh equality check and widens the delete fence: \
    removing a declaration later permits deletion. Exclusive mode records ownership without a PUT. \
    Changed or cached confirmation snapshots skip adoption.";
