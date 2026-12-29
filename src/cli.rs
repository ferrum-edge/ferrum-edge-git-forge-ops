use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "gitforgeops",
    about = "GitOps for Ferrum Edge gateway configuration",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Select an environment declared in `.gitforgeops/config.yaml`.
    /// Overrides `FERRUM_ENV` if both are set.
    #[arg(long, global = true)]
    pub env: Option<String>,

    /// Accept a credential-array shape change that reassigns a stored broker
    /// slot. Credential slot identity is the entry's array index, so shrinking
    /// a multi-entry credential hands the retired slot's value to whichever
    /// entry shifts into its index and orphans the rest; without this flag
    /// that is refused. Rotation replaces the value and sends it at its current
    /// slot but does not remove the bundle key. Before shrinking or shifting
    /// the array, move each surviving rotated value to its new canonical slot
    /// in the private bundle and remove vacated keys, preserving unrelated
    /// entries. The bundled apply workflow does not pass this CLI-only flag.
    ///
    /// The same refusal covers a retired Consumer's slots: a credential type
    /// the Consumer no longer declares, and, in `plan`, `review` and `apply`,
    /// a deleted Consumer the state ledger still records (only in runs that
    /// load its whole namespace) or a stored `alloc=generate` or
    /// `alloc=rotate` value for a Consumer the ledger does not record. It also
    /// covers a PluginConfig whose id still has stored slots of another plugin
    /// type (or of the retired type-less form); those values are never
    /// resolved into the plugin, even when accepted.
    ///
    /// Global rather than per-subcommand because the refusal comes from
    /// credential resolution itself, which `plan`, `apply`, `review`,
    /// `export --materialize` and `rotate` all go through.
    #[arg(long, global = true)]
    pub allow_credential_slot_remap: bool,

    /// Accept a namespace filter that selected zero desired resources while
    /// the on-disk tree is non-empty. Without this flag `validate`, `plan`,
    /// `diff`, `apply` and `export` refuse that mismatch as an error-severity
    /// finding (exit 1); `review` only warns.
    /// There is deliberately no environment variable — continuing against an
    /// empty selection is a per-run decision, not a repository setting.
    #[arg(long, global = true)]
    pub allow_empty_namespace: bool,
}

#[derive(Subcommand)]
pub enum Commands {
    Validate {
        #[arg(long, value_enum, default_value_t = ValidateFormat::Text)]
        format: ValidateFormat,
    },
    Export {
        #[arg(long, short)]
        output: Option<String>,
        /// Replace `${gh-env-secret:...}` placeholders with resolved values from
        /// the credential bundle. Without this flag, placeholders are preserved
        /// verbatim so the output is safe to commit.
        #[arg(long)]
        materialize: bool,
        /// Age-encrypt the output to this GitHub user's SSH public key before
        /// writing. Requires `--materialize` — encrypting placeholders is
        /// pointless. The encrypted output is safe to store in workflow
        /// artifacts or comments; the recipient decrypts with their SSH key.
        #[arg(long)]
        encrypt_to: Option<String>,
        /// Skip publishing or retracting the standalone mesh document at
        /// `FERRUM_MESH_FILE_OUTPUT_PATH`. Use this for read-only inspection
        /// (for example `gitforgeops export --env <env> --no-mesh`) so export
        /// does not mutate the working tree.
        #[arg(long)]
        no_mesh: bool,
    },
    Diff {
        #[arg(long)]
        exit_on_drift: bool,
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
        /// Compare the secret fingerprints of `GET /config/export` with this
        /// baseline file and report every declared resource's secret that
        /// changed since. Needs `FERRUM_ADMIN_JWT_VIEWER_SECRET`. A missing
        /// file means no baseline yet. Keep the file outside the repository.
        #[arg(long, value_name = "PATH")]
        fingerprint_baseline: Option<String>,
        /// Record this run's export fingerprints in this file (other
        /// namespaces already in it are kept). Needs
        /// `FERRUM_ADMIN_JWT_VIEWER_SECRET`; refused when the export was
        /// served from cache. May name the same file as
        /// `--fingerprint-baseline`, which is read first.
        #[arg(long, value_name = "PATH")]
        write_fingerprint_baseline: Option<String>,
        /// With `--write-fingerprint-baseline`, record the baseline even when
        /// this run found differences or secret changes. Without it, such a
        /// run refuses to record, because the baseline would carry the drift
        /// forward.
        #[arg(long)]
        force_baseline: bool,
        /// With `--exit-on-drift`, return the in-sync result (0) even though
        /// fingerprinted secrets could not be verified. Without it, a run with
        /// no fingerprint baseline exits 6 (in sync, secrets unverified). A
        /// supplied baseline that cannot verify secrets (missing file, changed
        /// gateway fingerprint key, incomplete recorded namespace) exits 1
        /// instead; the flag turns that to 0 as well. Drift found on a fresh
        /// read exits 2 either way, a cached read always exits 1, and a whole
        /// value fingerprinted around a secret always exits 1 — the flag does
        /// not cover it.
        #[arg(long)]
        accept_unverified_secrets: bool,
    },
    Plan {
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
    },
    Apply {
        /// Apply the changes. In api mode, apply without this flag only prints
        /// a preview: it changes no resource and allocates no credential. A
        /// complete preview exits 0, whatever it lists. In file mode, apply
        /// writes the files without it, unless a credential slot needs
        /// allocation: then it only prints a preview. As soon as the
        /// environment is resolved, every apply, a preview included, removes
        /// an old file at FERRUM_CREDS_JSON_OUTPUT_FILE, even if a later check
        /// fails. Apply never prompts.
        #[arg(long)]
        auto_approve: bool,
        /// Allow apply even when the plan would delete more than
        /// `ownership.large_prune_threshold_percent` of in-scope managed
        /// resources (shared) or prunable live resources (exclusive).
        /// Does not bypass the stale (cached) gateway-view safety gate.
        #[arg(long)]
        allow_large_prune: bool,
        /// Allow deleting API-spec-owned rows. In `full_replace`, drops the
        /// namespace's API specs instead of carrying their graph through; in
        /// exclusive incremental mode, permits pruning tagged resources.
        /// Destructive: without this flag `apply` preserves them.
        #[arg(long)]
        confirm_api_spec_deletion: bool,
    },
    Import {
        /// Import one API namespace. Requires FERRUM_NAMESPACE or an
        /// environment namespace filter so claim-scoped gateways cannot
        /// mistake an unauthorized empty namespace listing for success.
        #[arg(long, conflicts_with = "from_file")]
        from_api: bool,
        #[arg(long, conflicts_with = "from_api")]
        from_file: Option<String>,
        /// Destination for the imported resource tree. Required and with no
        /// default: `import` refuses a non-empty destination, and this repo
        /// ships `_example.yaml` files under `resources/`, so a `./resources`
        /// default could only ever fail. Import into an empty scratch
        /// directory, review it, then move the tree into `resources/`.
        #[arg(long, value_name = "DIR")]
        output_dir: String,
        /// Required when the source contains credentials. Writes canonical
        /// slot-to-value bundles atomically at mode 0600; must be outside the
        /// imported resource tree and every Git worktree.
        #[arg(long, value_name = "PATH")]
        credential_bundle_output: Option<String>,
        /// Acknowledge one top-level resource field this build does not model,
        /// so import may write it into the tree verbatim. Repeatable. Import
        /// otherwise refuses such a field: the credential broker only redacts
        /// what it models, so an unmodelled value could be a secret committed
        /// in plaintext. Read the source and confirm the field is not a
        /// credential first. Requires FERRUM_ALLOW_UNKNOWN_FIELDS=true, without
        /// which the strict loader would reject the files import just wrote.
        #[arg(long, value_name = "NAME")]
        accept_unknown_field: Vec<String>,
        /// Accept unbrokered plaintext config for this plugin, by exact
        /// `plugin_name`. Repeatable.
        ///
        /// Builtin plugins require this for secret-looking key/URL heuristic
        /// matches outside their broker rules. Custom plugins require it for
        /// strings the heuristics do not flag. Without this flag import fails
        /// before writing the tree or bundle and lists the paths, never values.
        /// After reviewing the source, accept only non-credentials; accepted
        /// paths stay literal and appear in a review notice. Schema-covered
        /// builtin secrets and custom heuristic matches are still brokered.
        #[arg(long, value_name = "PLUGIN_NAME")]
        allow_plaintext_plugin_config: Vec<String>,
    },
    Review {
        #[arg(long)]
        pr: Option<u64>,
        /// Fail when the live gateway comparison cannot be completed.
        /// Intended for the trusted, credentialed PR-review workflow.
        #[arg(long)]
        require_live: bool,
        /// Exit 1 when the same offline apply blockers that make `plan`
        /// exit 1 are present. Default review stays 0 so existing CI that
        /// keys off the process status is unchanged; the PR comment is
        /// identical either way. Also set by
        /// GITFORGEOPS_REVIEW_FAIL_ON_BLOCKERS=true.
        #[arg(long)]
        fail_on_blockers: bool,
    },
    /// Emit JSON listing environments declared in repo config (used by CI matrix).
    Envs {
        #[arg(long, value_enum, default_value_t = EnvsFormat::Json)]
        format: EnvsFormat,
        /// Include each environment's configured namespace scope in JSON.
        /// Used to bound trusted PR live-review matrix entries.
        #[arg(long)]
        include_scopes: bool,
    },
    /// Run this environment's declared traffic checks against its data plane.
    ///
    /// A successful apply proves the gateway accepted a configuration write.
    /// This proves it is serving it. Checks are declared in
    /// `.gitforgeops/smoke.yaml`; there is no hook and no shell, because a
    /// promotion gate runs with deployment credentials in its environment.
    ///
    /// Exits 0 when every declared check passes, 4 when one does not, and 5
    /// (skipped) when no check is declared for the environment. Skipped is
    /// not a pass: it authorizes no promotion.
    Verify {
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
    },
    /// Read-only readiness diagnosis: is this repository able to deploy, and
    /// what is still misconfigured?
    ///
    /// Provisions nothing, applies nothing, rotates nothing, and prints no
    /// secret value. Checks are grouped by trust boundary — `local` needs no
    /// credential, `github` needs a token with the read permissions listed in
    /// docs/github-launch-controls.md section 5, `gateway` needs the
    /// environment's own credentials and issues reads only.
    Doctor {
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
        /// Which trust boundaries to check. Repeatable. Defaults to `local`
        /// and `github`: the gateway scope is opt-in because it needs an
        /// environment's deployment credentials.
        #[arg(long, value_enum)]
        scope: Vec<DoctorScope>,
        /// `owner/repo` for the GitHub-metadata scope. Defaults to
        /// `GITHUB_REPOSITORY`.
        #[arg(long)]
        repo: Option<String>,
        /// Numeric id of the state-writer GitHub App (repository variable
        /// `GITFORGEOPS_STATE_APP_ID`; public metadata, not a credential).
        #[arg(long)]
        state_writer_app_id: Option<String>,
    },
    /// Print the Cargo package version and build-time git metadata.
    Version {
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
    },
    /// Rotate a Consumer credential slot in api mode. Requires provisioner token.
    Rotate {
        #[arg(long)]
        consumer: String,
        /// Consumer field: keyauth/key, jwt/secret, hmac_auth/secret or
        /// basicauth/password; use <type>/[N]/<field> for later entries.
        /// Hashes, identities, PluginConfig and Upstream slots cannot be rotated.
        #[arg(long)]
        credential: String,
        /// Target namespace; defaults to the resolved environment filter
        /// (configured namespace_filter, then FERRUM_NAMESPACE), then ferrum.
        #[arg(long)]
        namespace: Option<String>,
        /// GitHub login to deliver the rotated credential to (age-encrypted).
        #[arg(long)]
        recipient: Option<String>,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum ValidateFormat {
    Text,
    Json,
    Github,
    GithubAnnotations,
}

/// Which trust boundary a `doctor` run is allowed to cross.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum DoctorScope {
    /// Repository and process environment. No credential.
    Local,
    /// Repository administration metadata, through `audit_settings.py`.
    Github,
    /// The environment's gateway. Reads only, and opt-in because it needs
    /// that environment's deployment credentials.
    Gateway,
    /// Every scope above.
    All,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum EnvsFormat {
    Json,
    Text,
}

/// Machine-readable report for `plan`, `diff`, and `version`. `validate` keeps
/// its own [`ValidateFormat`] because it also emits GitHub Actions annotations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
}
