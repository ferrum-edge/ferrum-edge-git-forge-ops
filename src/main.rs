use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process;

use clap::Parser;

use gitforgeops::apply;
use gitforgeops::cli;
use gitforgeops::config::{
    self, resolve_env, EnvConfig, GatewayConfig, GatewayMode, OwnershipMode, RepoConfig,
    ResolvedEnv,
};
use gitforgeops::config_export;
use gitforgeops::diagnostics::{safe, safe_block, safe_line, safe_path};
use gitforgeops::diff;
use gitforgeops::display;
use gitforgeops::http_client::conditional::PreparedConsumerRotation;
use gitforgeops::http_client::AdminClient;
use gitforgeops::import;
use gitforgeops::policy;
use gitforgeops::policy::refusal::{
    refuse_policy_violations, refuse_post_resolution_policy_violations,
};
use gitforgeops::reconcile::{previously_managed, resolved_namespaces};
use gitforgeops::review;
use gitforgeops::secrets;
use gitforgeops::state::{AllocationBinding, StateFile};
use gitforgeops::validate;
use gitforgeops::verdict::{self, ApplyGateInputs};
use gitforgeops::{eout, eoutln, out, outln};

// Keep human-readable reports on stderr when stdout carries a JSON document.
macro_rules! reportln {
    ($json_mode:expr) => {
        reportln!($json_mode, "");
    };
    ($json_mode:expr, $($args:tt)*) => {
        if $json_mode {
            eoutln!($($args)*);
        } else {
            outln!($($args)*);
        }
    };
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Everything this process shows goes through `display`, which removes
    // every secret the run resolves, generates or sends. Register from here
    // on, and start with the tokens in the environment: a peer's text can
    // echo them.
    display::enable_display_scrubbing();
    display::install_panic_hook();
    for name in [
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "FERRUM_GH_PROVISIONER_TOKEN",
        "FERRUM_ADMIN_JWT_SECRET",
        "FERRUM_ADMIN_JWT_VIEWER_SECRET",
    ] {
        if let Ok(value) = std::env::var(name) {
            if let Err(error) = display::register_values(name, [value]) {
                eoutln!("Error: {}", safe_block(&error));
                process::exit(1);
            }
        }
    }
    // Help, version and usage errors go through the sink like everything
    // else. `--help` and `--version` exit 0. A usage or parse error exits 1,
    // the documented error code, never clap's default 2: that is
    // `DRIFT_EXIT_CODE`, and a mistyped `diff --exit-on-drift` flag must not
    // read as drift.
    let cli = cli::Cli::try_parse().unwrap_or_else(|error| {
        let rendered = error.render().to_string();
        if error.use_stderr() {
            eout!("{rendered}");
            process::exit(1);
        }
        out!("{rendered}");
        process::exit(0);
    });
    let explicit_env = cli.env.clone();
    // `--allow-credential-slot-remap` downgrades the credential-slot-remap
    // refusal to a report. The reporting commands (`diff`, `plan`, `review`)
    // always resolve in reporting mode so they can render the hazard
    // themselves; `plan` then supplies its own non-zero exit. `review`
    // stays exit 0 unless `--fail-on-blockers` (or the matching env) is set.
    let resolve_options =
        secrets::ResolveOptions::allowing_slot_remap(cli.allow_credential_slot_remap);

    let result = match cli.command {
        cli::Commands::Validate { format } => cmd_validate(
            validate_format(format),
            explicit_env.as_deref(),
            cli.allow_empty_namespace,
        ),
        cli::Commands::Export {
            output,
            materialize,
            encrypt_to,
            no_mesh,
        } => {
            cmd_export(
                output.as_deref(),
                materialize,
                encrypt_to.as_deref(),
                no_mesh,
                explicit_env.as_deref(),
                resolve_options,
                cli.allow_empty_namespace,
            )
            .await
        }
        cli::Commands::Diff {
            exit_on_drift,
            format,
            fingerprint_baseline,
            write_fingerprint_baseline,
            force_baseline,
            accept_unverified_secrets,
        } => {
            cmd_diff(
                exit_on_drift,
                format,
                explicit_env.as_deref(),
                cli.allow_empty_namespace,
                ExportDiffFlags {
                    read: fingerprint_baseline.map(PathBuf::from),
                    write: write_fingerprint_baseline.map(PathBuf::from),
                    force_baseline,
                    accept_unverified_secrets,
                },
            )
            .await
        }
        cli::Commands::Plan { format } => {
            cmd_plan(
                explicit_env.as_deref(),
                cli.allow_credential_slot_remap,
                cli.allow_empty_namespace,
                format,
            )
            .await
        }
        cli::Commands::Apply {
            auto_approve,
            allow_large_prune,
            confirm_api_spec_deletion,
        } => {
            cmd_apply(
                auto_approve,
                allow_large_prune,
                confirm_api_spec_deletion,
                explicit_env.as_deref(),
                resolve_options,
                cli.allow_empty_namespace,
            )
            .await
        }
        cli::Commands::Import {
            from_api,
            from_file,
            output_dir,
            credential_bundle_output,
            accept_unknown_field,
            allow_plaintext_plugin_config,
        } => {
            cmd_import(
                from_api,
                from_file.as_deref(),
                &output_dir,
                credential_bundle_output.as_deref(),
                &accept_unknown_field,
                &allow_plaintext_plugin_config,
                explicit_env.as_deref(),
            )
            .await
        }
        cli::Commands::Review {
            pr,
            require_live,
            fail_on_blockers,
        } => {
            cmd_review(
                pr,
                require_live,
                fail_on_blockers,
                cli.allow_credential_slot_remap,
                explicit_env.as_deref(),
            )
            .await
        }
        cli::Commands::Envs {
            format,
            include_scopes,
        } => cmd_envs(format, include_scopes),
        cli::Commands::Verify { format } => cmd_verify(format, explicit_env.as_deref()).await,
        cli::Commands::Doctor {
            format,
            scope,
            repo,
            state_writer_app_id,
        } => {
            cmd_doctor(
                format,
                &scope,
                repo.as_deref(),
                state_writer_app_id.as_deref(),
                explicit_env.as_deref(),
            )
            .await
        }
        cli::Commands::Version { format } => cmd_version(format),
        cli::Commands::Rotate {
            consumer,
            credential,
            namespace,
            recipient,
        } => {
            cmd_rotate(
                &consumer,
                &credential,
                namespace.as_deref(),
                recipient.as_deref(),
                explicit_env.as_deref(),
                resolve_options,
            )
            .await
        }
    };

    if let Err(e) = display::registration_result()
        .map_err(|e| -> Box<dyn std::error::Error> { Box::new(e) })
        .and(result)
    {
        // Last line of defense for anything a printer below did not
        // already sanitize: an error Display can carry a resource id, a
        // YAML path or a gateway response body. The sink removes the run's
        // secrets from it: a peer's error text can reflect them.
        eoutln!("Error: {}", safe_block(&e));
        process::exit(1);
    }
}

fn validate_format(format: cli::ValidateFormat) -> validate::OutputFormat {
    match format {
        cli::ValidateFormat::Text => validate::OutputFormat::Text,
        cli::ValidateFormat::Json => validate::OutputFormat::Json,
        cli::ValidateFormat::Github | cli::ValidateFormat::GithubAnnotations => {
            validate::OutputFormat::GithubAnnotations
        }
    }
}

fn load_repo_config() -> Result<Option<RepoConfig>, Box<dyn std::error::Error>> {
    Ok(RepoConfig::load()?)
}

fn resolve_runtime(
    explicit_env: Option<&str>,
) -> Result<(EnvConfig, ResolvedEnv, Option<RepoConfig>), Box<dyn std::error::Error>> {
    let env_config = config::load_env_config()?;
    let repo = load_repo_config()?;
    let resolved = resolve_env(repo.as_ref(), &env_config, explicit_env)?;
    // Up front, before any resource file is read: a configured overlay that is
    // not in the tree is a repository mistake, and the error should name the
    // environment and the file that selected it rather than surfacing from the
    // middle of the assembly pipeline.
    config::validate_overlay_selection(
        &resolved,
        repo.as_ref(),
        &PathBuf::from(config::OVERLAYS_ROOT),
    )?;
    Ok((env_config, resolved, repo))
}

/// Load, overlay and assemble the repo into the gateway document plus the
/// optional standalone mesh document.
///
/// Most commands only care about the gateway half and take `.gateway`;
/// `validate`, `plan`, `review`, `export` and file-mode `apply` also act on `.mesh`.
fn load_and_assemble_all(
    resolved: &ResolvedEnv,
    env_config: &EnvConfig,
) -> Result<config::AssembledOutput, Box<dyn std::error::Error>> {
    let assembled = gitforgeops::pipeline::load_and_assemble(
        &PathBuf::from("./resources"),
        &PathBuf::from(config::OVERLAYS_ROOT),
        resolved,
        env_config,
    )?;
    Ok(assembled)
}

/// [`load_and_assemble_all`] for the commands that only reconcile gateway
/// resources. Mesh config has no live admin API, so `diff` and `rotate`
/// have nothing to do with it. Review still validates the mesh document.
fn load_and_assemble_for(
    resolved: &ResolvedEnv,
    env_config: &EnvConfig,
) -> Result<GatewayConfig, Box<dyn std::error::Error>> {
    Ok(load_and_assemble_all(resolved, env_config)?.gateway)
}

fn print_namespace_finding(finding: &config::NamespaceFilterFinding) {
    let stream = if finding.is_error() {
        "Error"
    } else {
        "Warning"
    };
    eoutln!("{stream}: {}", safe_block(&finding.message));
}

fn print_live_filter_warning(message: &str) {
    eoutln!("Warning: {}", safe_block(message));
}

fn attach_validate_scope(
    formatted: String,
    output_format: validate::OutputFormat,
    scope: &config::NamespaceScope,
    finding: Option<&config::NamespaceFilterFinding>,
    live_warning: Option<&str>,
) -> String {
    match output_format {
        validate::OutputFormat::Json => config::merge_scope_json(&formatted, scope, finding),
        validate::OutputFormat::Text => {
            let mut output = format!("{}\n", scope.text_line());
            if let Some(finding) = finding {
                output.push_str(&format!(
                    "[{}] {}\n",
                    finding.severity_label(),
                    finding.message
                ));
            }
            if let Some(warning) = live_warning {
                output.push_str(&format!("Warning: {warning}\n"));
            }
            output.push_str(&formatted);
            output
        }
        validate::OutputFormat::GithubAnnotations => {
            let mut output = formatted;
            if let Some(finding) = finding {
                output.push_str(&validate::workflow_annotation(
                    finding.severity_label(),
                    &finding.message,
                ));
            }
            if let Some(warning) = live_warning {
                output.push_str(&validate::workflow_annotation("warning", warning));
            }
            output
        }
    }
}

/// Add [`validate::output_file_findings`] to a `validate` report. Without a
/// finding the report is unchanged.
fn attach_output_files(
    formatted: String,
    output_format: validate::OutputFormat,
    findings: &[validate::OutputFileFinding],
) -> String {
    if findings.is_empty() {
        return formatted;
    }
    match output_format {
        validate::OutputFormat::Json => {
            let Ok(serde_json::Value::Object(mut report)) = serde_json::from_str(&formatted) else {
                return formatted;
            };
            let findings = findings
                .iter()
                .map(|finding| {
                    serde_json::json!({
                        "severity": finding.severity.as_str(),
                        "message": finding.message,
                    })
                })
                .collect();
            report.insert("output_files".to_string(), findings);
            serde_json::to_string_pretty(&report).unwrap_or(formatted)
        }
        validate::OutputFormat::Text => findings
            .iter()
            .map(|finding| format!("[{}] {}\n", finding.severity.as_str(), finding.message))
            .chain([formatted])
            .collect(),
        validate::OutputFormat::GithubAnnotations => [formatted]
            .into_iter()
            .chain(findings.iter().map(|finding| {
                validate::workflow_annotation(finding.severity.as_str(), &finding.message)
            }))
            .collect(),
    }
}

fn print_or_collect_scope_json(
    json_mode: bool,
    scope: &config::NamespaceScope,
    finding: Option<&config::NamespaceFilterFinding>,
    extra: serde_json::Value,
) {
    if !json_mode {
        outln!("{}", scope.text_line());
        return;
    }
    let mut document = scope.json_fields();
    if let Some(object) = document.as_object_mut() {
        match finding {
            Some(finding) => {
                object.insert(
                    "empty_namespace_filter".to_string(),
                    serde_json::Value::String(finding.severity_label().to_string()),
                );
                object.insert(
                    "empty_namespace_filter_message".to_string(),
                    serde_json::Value::String(finding.message.clone()),
                );
            }
            None => {
                object.insert(
                    "empty_namespace_filter".to_string(),
                    serde_json::Value::Null,
                );
            }
        }
        if let Some(fields) = extra.as_object() {
            for (key, value) in fields {
                object.insert(key.clone(), value.clone());
            }
        }
    }
    outln!(
        "{}",
        serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_string())
    );
}

fn load_credential_bundles(
    env_config: &EnvConfig,
) -> Result<
    (
        secrets::CredentialBundle,
        BTreeMap<u32, secrets::CredentialBundle>,
    ),
    Box<dyn std::error::Error>,
> {
    // Prefer the file-path form. At scale (many shards × 48 KB), the
    // inline env-var form collides with OS env-block size limits; the
    // file path skips that bound entirely.
    if let Some(path) = &env_config.creds_bundle_json_file {
        if !path.trim().is_empty() {
            let raw = std::fs::read_to_string(path).map_err(|source| {
                gitforgeops::error::Error::FileRead {
                    path: std::path::PathBuf::from(path),
                    source,
                }
            })?;
            if !raw.trim().is_empty() {
                return Ok(secrets::load_bundles_from_env(&raw)?);
            }
        }
    }
    match &env_config.creds_bundle_json {
        Some(raw) if !raw.trim().is_empty() => Ok(secrets::load_bundles_from_env(raw)?),
        _ => Ok((BTreeMap::new(), BTreeMap::new())),
    }
}

/// Resolve credentials for read-only paths (diff, plan, review, validate).
///
/// `alloc=rotate` placeholders are resolved with their stored bundle values,
/// identical to `alloc=generate` — otherwise the placeholder literal
/// `${gh-env-secret:alloc=rotate}` would compare as modified against every
/// live gateway value on every diff and surface as persistent false drift
/// (and fail `drift-check.yml --exit-on-drift`). Rotation is now always
/// explicit via `gitforgeops rotate`, so there's no two-pass allocate-then-
/// replace dance to preserve.
///
/// Credential-slot remaps are *reported* rather than raised here. These
/// callers exist to render a picture of the repository: aborting mid-walk
/// would replace a diff, a plan or a PR comment with one error line, and the
/// hazard would be the only thing the reviewer could not see in context. Each
/// caller decides what the report means — `plan` exits non-zero, `review`
/// renders it as blocking (and `--fail-on-blockers` then exits non-zero),
/// `diff` keeps reporting drift. The refusal itself belongs to the mutating
/// paths (`apply`, `export --materialize`, `rotate`), which resolve with the
/// operator's own [`secrets::ResolveOptions`].
///
/// `ledger` adds the retired-Consumer checks (see [`consumer_ledger`]). `plan`
/// and `review` pass it so they render what `apply` will refuse; `validate` and
/// `diff` do not gate on remaps and pass `None`.
fn resolve_credentials(
    cfg: &mut GatewayConfig,
    env_config: &EnvConfig,
    ledger: Option<&secrets::ConsumerLedger>,
) -> Result<secrets::ResolveReport, Box<dyn std::error::Error>> {
    let (bundle, _) = load_credential_bundles(env_config)?;
    let options = secrets::ResolveOptions::allowing_slot_remap(true);
    let options = match ledger {
        Some(ledger) => options.with_consumer_ledger(ledger),
        None => options,
    };
    Ok(secrets::resolve_secrets_with_options(
        cfg, &bundle, options,
    )?)
}

/// The state-ledger evidence the resolver needs to catch a retired Consumer's
/// slot (#332).
///
/// Coverage mirrors [`mesh_retraction_scope`]: a Consumer missing from the
/// document counts as deleted only when this run loaded every Consumer of its
/// namespace. That is an unfiltered run, or one filtered by the environment's
/// own declared `namespace_filter`, which then covers that namespace only. An
/// ad-hoc `FERRUM_NAMESPACE` covers nothing, because a Consumer it does not
/// load may still be declared.
///
/// `binding` names this apply, so a recorded allocation counts as pending only
/// for the apply that made it. Resolve it once per command with
/// [`AllocationBinding::from_env`] and hand the same value to the journal.
fn consumer_ledger(
    resolved: &ResolvedEnv,
    state: &StateFile,
    binding: &AllocationBinding,
) -> secrets::ConsumerLedger {
    let coverage = match resolved.namespace_filter.as_deref() {
        None => secrets::ConsumerCoverage::Complete,
        Some(namespace) if resolved.namespace_filter_is_environment_scope => {
            secrets::ConsumerCoverage::Namespace(namespace.to_string())
        }
        Some(_) => secrets::ConsumerCoverage::Partial,
    };
    secrets::ConsumerLedger::from_state(state, coverage, binding)
}

/// Is a credential bundle available to this invocation?
///
/// Used only to describe the review's allocation-status context. Bundle
/// presence does not determine whether individual leaves resolved and must
/// never gate live-comparison masking.
fn credential_bundle_loaded(env_config: &EnvConfig) -> bool {
    let has_content = |value: Option<&str>| value.is_some_and(|raw| !raw.trim().is_empty());
    has_content(env_config.creds_bundle_json_file.as_deref())
        || has_content(env_config.creds_bundle_json.as_deref())
}

/// [`gitforgeops::pipeline::enforce_exclusive_scope`], re-run by the
/// commands that narrow the desired set after loading it.
fn enforce_exclusive_scope(
    resolved: &ResolvedEnv,
    desired: &GatewayConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    Ok(gitforgeops::pipeline::enforce_exclusive_scope(
        resolved, desired,
    )?)
}

/// Append `comment` to `$GITHUB_STEP_SUMMARY` when running under GitHub
/// Actions. The step summary is always writable, so this is a reliable
/// fallback when PR comment posting is blocked (fork PRs, read-only
/// tokens). No-op when the env var is unset (local runs).
fn write_review_to_step_summary(comment: &str) -> Result<(), Box<dyn std::error::Error>> {
    let path = match std::env::var("GITHUB_STEP_SUMMARY") {
        Ok(p) if !p.trim().is_empty() => p,
        _ => return Ok(()),
    };
    // Shown in the job summary: through the display sink like stdout.
    let comment = &display::scrub_text(comment);
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(
        file,
        "> _PR comment posting was blocked (typical on fork PRs). The review is shown below as a step summary fallback._\n"
    )?;
    file.write_all(comment.as_bytes())?;
    if !comment.ends_with('\n') {
        writeln!(file)?;
    }
    Ok(())
}

/// Emit the age-armored ciphertext for each newly-allocated slot so the
/// recipient can decrypt. Without this, the allocator produced encrypted
/// blobs and the binary logged only the recipient's SSH fingerprint — the
/// actual ciphertext was dropped, so the "delivery" was recorded in state
/// but never reached the user.
///
/// Delivery routing:
/// - If `GITFORGEOPS_PR_NUMBER`, `GITHUB_TOKEN`, and `GITHUB_REPOSITORY` are
///   all set, post as a PR comment (so the PR author sees it even after
///   merge).
/// - Otherwise, print to stdout with decrypt instructions. Local runs and
///   non-PR-driven applies (direct push to main) take this path.
async fn surface_delivered_credentials(
    env_config: &EnvConfig,
    outcome: &secrets::AllocateOutcome,
) -> gitforgeops::error::Result<()> {
    if outcome.allocated.is_empty() {
        return Ok(());
    }

    // The ciphertext is data for the recipient: written byte for byte, while
    // the text around it goes through the display sink.
    let mut body = display::Composed::new();
    body.text("## GitForgeOps — New Credentials Allocated\n\n");
    body.text(
        "The credentials below were generated during apply. Each blob is age-encrypted to the recipient's GitHub-published SSH key. Decrypt locally:\n\n",
    );
    body.text("```\nage -d -i ~/.ssh/id_ed25519 < blob.age\n```\n\n");

    let mut undelivered: Vec<&str> = Vec::new();

    for slot in &outcome.allocated {
        body.text(format!("### `{}`\n\n", slot.slot));
        match &slot.delivered {
            Some(d) => {
                body.text(format!(
                    "Encrypted to **@{}** (SSH fingerprint `{}`):\n\n",
                    d.login, d.key_fingerprint
                ));
                body.text("```\n");
                body.data(d.encrypted_b64.as_str());
                if !d.encrypted_b64.ends_with('\n') {
                    body.text("\n");
                }
                body.text("```\n\n");
            }
            None => {
                undelivered.push(slot.slot.as_str());
                body.text(
                    "**NOT DELIVERED** — no recipient was configured for this run, so no ciphertext was created.\n\n",
                );
            }
        }
    }

    // Values are already committed to the bundle here, so refusing would
    // strand them undelivered. `cmd_apply` refuses a malformed number before
    // allocation; if one still arrives, never post to a guessed PR: warn and
    // deliver the ciphertext on stdout instead.
    let pr_number = match policy::github_override::pr_number_from_env() {
        Ok(number) => number,
        Err(error) => {
            eoutln!(
                "Warning: {error}; the credential delivery is NOT posted to any PR and falls back to stdout."
            );
            None
        }
    };
    let can_post_pr = pr_number.is_some()
        && env_config.github_token.is_some()
        && env_config.github_repository.is_some();

    if let (Some(pr), true) = (pr_number, can_post_pr) {
        match review::post_composed_pr_comment(env_config, pr, &body).await {
            Ok(()) => {
                eoutln!(
                    "Posted encrypted credential delivery to PR #{pr} ({} slot(s)).",
                    outcome.allocated.len()
                );
                return Ok(());
            }
            Err(e) => {
                // Fall through to stdout — losing the blob is worse than
                // double-printing it.
                eoutln!(
                    "Warning: failed to post credentials to PR #{pr}: {e}. Falling back to stdout."
                );
            }
        }
    }

    // Stdout fallback. Also warn if any slots weren't delivered at all.
    outln!();
    body.text("\n");
    display::write_composed_stdout(&body);
    if !undelivered.is_empty() {
        eoutln!(
            "Warning: {} slot(s) were not delivered (no recipient configured): {}",
            undelivered.len(),
            safe(undelivered.join(", "))
        );
    }
    Ok(())
}

/// Persist the allocation metadata for every slot whose shard PUT succeeded.
///
/// Each GitHub Environment Secret write is an external commit of its own, so
/// its non-secret metadata is saved the moment the allocator returns, whether
/// the batch completed or failed partway. A retry then finds the slots it
/// already wrote recorded as pending allocations rather than as revived
/// values, and allocates only what is still missing.
fn journal_allocation(
    state: &mut StateFile,
    outcome: &secrets::AllocateOutcome,
    binding: &AllocationBinding,
) -> gitforgeops::error::Result<()> {
    if outcome.allocated.is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("GITHUB_RUN_ID").ok();
    state.record_allocation(outcome, run_id.as_deref(), binding);
    state.save()
}

/// Generate + publish any credentials that need allocation or rotation, deliver
/// them to the PR author (or workflow actor), and re-resolve placeholders so
/// `desired` carries the real values for this apply run.
///
/// Returns the allocation outcome (or `None` if nothing needed allocation);
/// `per_shard` and `shard_count` carry the post-allocation shard map. Every
/// committed slot is journaled in `state` and saved before this returns,
/// on success and on a partial failure alike, and any failure after a shard
/// commit (partial allocation, state journaling or post-allocation
/// re-resolution) surfaces the committed slots' delivered ciphertexts before
/// propagating the error.
#[allow(clippy::too_many_arguments)]
async fn allocate_if_needed(
    desired: &mut GatewayConfig,
    env_config: &EnvConfig,
    resolved: &ResolvedEnv,
    report: &secrets::ResolveReport,
    per_shard: &mut BTreeMap<u32, secrets::CredentialBundle>,
    shard_count: &mut u32,
    state: &mut StateFile,
    resolve_options: secrets::ResolveOptions<'_>,
    binding: &AllocationBinding,
) -> Result<Option<secrets::AllocateOutcome>, Box<dyn std::error::Error>> {
    if report.needs_allocation().is_empty() {
        return Ok(None);
    }

    if let Some(blocker) = verdict::credential_provisioning_blockers(
        report,
        env_config.github_provisioner_token.is_some(),
        env_config.github_repository.is_some(),
    )
    .first()
    {
        return Err(blocker.kind.remedy().into());
    }

    let token = env_config
        .github_provisioner_token
        .as_deref()
        .ok_or(verdict::BlockerKind::ProvisionerToken.remedy())?;
    let repo = env_config
        .github_repository
        .as_deref()
        .ok_or(verdict::BlockerKind::ProvisioningRepository.remedy())?;

    // Deliver to the same normalized recipient the allocation journal records,
    // so delivery and the retry binding can never disagree about who holds
    // the values.
    let client = secrets::github_api_client(env_config)?;

    let allocation = secrets::allocate_and_deliver(
        &client,
        repo,
        &resolved.name,
        token,
        binding.recipient.as_deref(),
        env_config.github_token.as_deref(),
        report,
        per_shard,
        shard_count,
    )
    .await;

    let outcome = secrets::finalize_allocation(
        allocation,
        |committed| journal_allocation(state, committed, binding),
        || {
            // Re-resolve so `desired` picks up freshly allocated values. The
            // allocator only produces values for slots classified as
            // NeedsAllocation (first-apply generate OR first-apply rotate).
            // Already-allocated placeholders were resolved in the initial
            // `resolve_secrets_with_options` pass.
            let merged = secrets::merge_bundles(per_shard);
            let _ = secrets::resolve_secrets_with_options(desired, &merged, resolve_options)?;
            Ok(())
        },
        |committed| async move { surface_delivered_credentials(env_config, &committed).await },
    )
    .await?;

    Ok(Some(outcome))
}

/// One namespace's desired/live pair, plus the backup-only sections that came
/// down with the live fetch.
///
/// `extras` (`api_specs`, `gateway_trust_bundles`) rides along because
/// `full_replace` has to hand them straight back to `/restore` — carrying them
/// from the fetch the caller already performed saves a second full `/backup`
/// download per namespace inside `apply_api`.
struct NamespaceSnapshot {
    namespace: String,
    desired: GatewayConfig,
    actual: GatewayConfig,
    extras: gitforgeops::http_client::BackupExtras,
    cached: bool,
}

/// Load per-namespace (desired, actual) snapshots from the gateway for the
/// given namespace list.
///
/// Iterates an explicit namespace list so exclusive-mode apply can reconcile
/// namespaces that the repo has emptied (still need to fetch gateway state to
/// prune). For shared mode, the caller passes the namespaces present in
/// `desired` (or a single-element list for a namespace filter).
async fn load_namespace_pairs_for(
    client: &AdminClient,
    desired: &GatewayConfig,
    namespaces: &[String],
) -> gitforgeops::error::Result<Vec<NamespaceSnapshot>> {
    let mut desired = config::split_config_by_namespaces(desired, namespaces).into_iter();
    let mut pairs = Vec::with_capacity(namespaces.len());
    client
        .for_each_backup_snapshot(namespaces, |namespace, snapshot| {
            pairs.push(NamespaceSnapshot {
                namespace: namespace.to_string(),
                desired: next_slice(&mut desired, namespace)?,
                actual: snapshot.config,
                extras: snapshot.extras,
                cached: snapshot.cached,
            });
            Ok(())
        })
        .await?;
    Ok(pairs)
}

/// The next of [`config::split_config_by_namespaces`]' slices, which are taken
/// in the order of the live reads they pair with. A missing one is refused: an
/// empty desired side would read as a plan to delete the whole namespace.
fn next_slice(
    slices: &mut impl Iterator<Item = GatewayConfig>,
    namespace: &str,
) -> gitforgeops::error::Result<GatewayConfig> {
    slices.next().ok_or_else(|| {
        gitforgeops::error::Error::Config(format!(
            "internal error: no desired configuration was prepared for namespace `{namespace}`"
        ))
    })
}

/// Every `namespace:Kind:id` the ownership ledger already lists as managed.
fn ledger_keys(state: &StateFile) -> std::collections::BTreeSet<String> {
    state.resources.keys().cloned().collect()
}

/// Keys an apply already has an operation for, and which adoption must
/// therefore leave alone: every diff entry plus the pending-create ownership
/// assertions.
fn adoption_handled_keys(
    diffs: &[diff::ResourceDiff],
    state: &StateFile,
) -> std::collections::BTreeSet<String> {
    diffs
        .iter()
        .map(|d| diff::resource_diff::state_key(&d.namespace, &d.kind, &d.id))
        .chain(state.pending_creates.iter().cloned())
        .collect()
}

/// Compute ownership work from the unmasked snapshot. Masking unresolved secrets
/// is appropriate for drift display, but cannot establish equality for adoption.
fn ownership_preview(
    pairs: &[NamespaceSnapshot],
    state: &StateFile,
    strategy: &config::ApplyStrategy,
) -> gitforgeops::error::Result<(Vec<diff::ResourceDiff>, Vec<apply::AdoptionCandidate>)> {
    if !matches!(strategy, config::ApplyStrategy::Incremental) {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut pending = Vec::new();
    for pair in pairs {
        pending.extend(apply::pending_create_assertion_diffs(
            &pair.desired,
            &pair.actual,
            &state.pending_creates,
            &pair.namespace,
        )?);
    }
    let (mut diffs, _, _, _) =
        compute_namespace_diffs(pairs, None, diff::DiffOptions::default(), None)?;
    diffs.extend(pending.iter().cloned());
    let handled = adoption_handled_keys(&diffs, state);
    let ledger = ledger_keys(state);
    let mut adoptions = Vec::new();
    for pair in pairs {
        adoptions.extend(apply::adoption_candidates(
            &pair.desired,
            &pair.actual,
            &ledger,
            &handled,
        )?);
    }
    Ok((pending, adoptions))
}

fn cached_namespace_names(namespace_pairs: &[NamespaceSnapshot]) -> Vec<String> {
    namespace_pairs
        .iter()
        .filter(|pair| pair.cached)
        .map(|pair| pair.namespace.clone())
        .collect()
}

type NamespaceDiffs = (
    Vec<diff::ResourceDiff>,
    Vec<diff::BreakingChange>,
    Vec<diff::UnmanagedResource>,
    Vec<diff::SpecOwnedResource>,
);

/// `options` mirrors the apply-time decisions that change which entries the
/// diff materializes. Preview-only commands (`diff`, `plan`, `review`) pass the
/// default; `apply` passes its own `--confirm-api-spec-deletion` so the preview
/// it prints and the large-prune guard it evaluates describe the run that is
/// about to happen. Computing the preview with the default while applying with
/// the flag hid spec-owned deletions from both.
///
/// `policy_cfg` supplies the repository's auth-plugin allowlist for breaking
/// detection, so a deleted, disabled or renamed authenticator is classified
/// the same way `require_auth_plugin` and the security audit classify it.
/// Callers that discard the breaking list pass `None` (built-in defaults).
fn compute_namespace_diffs(
    namespace_pairs: &[NamespaceSnapshot],
    previously_managed: Option<&HashSet<String>>,
    options: diff::DiffOptions,
    policy_cfg: Option<&policy::PolicyConfig>,
) -> gitforgeops::error::Result<NamespaceDiffs> {
    compute_diffs_for_pairs(
        namespace_pairs
            .iter()
            .map(|pair| (&pair.desired, &pair.actual)),
        previously_managed,
        options,
        policy_cfg,
    )
}

/// [`compute_namespace_diffs`] over borrowed `(desired, actual)` pairs, for a
/// caller that has already moved its snapshots into per-namespace maps.
fn compute_diffs_for_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a GatewayConfig, &'a GatewayConfig)>,
    previously_managed: Option<&HashSet<String>>,
    options: diff::DiffOptions,
    policy_cfg: Option<&policy::PolicyConfig>,
) -> gitforgeops::error::Result<NamespaceDiffs> {
    let mut diffs = Vec::new();
    let mut breaking = Vec::new();
    let mut unmanaged = Vec::new();
    let mut spec_owned = Vec::new();

    let ownership_scope = match previously_managed {
        Some(previously_managed) => diff::OwnershipScope::Shared { previously_managed },
        None => diff::OwnershipScope::Exclusive,
    };

    for (desired, actual) in pairs {
        let result = diff::compute_diff_with_options(desired, actual, ownership_scope, options)?;
        let namespace_breaking =
            diff::detect_breaking_changes_with_policy(&result.diffs, desired, actual, policy_cfg);

        diffs.extend(result.diffs);
        unmanaged.extend(result.unmanaged);
        spec_owned.extend(result.spec_owned);
        breaking.extend(namespace_breaking);
    }

    Ok((diffs, breaking, unmanaged, spec_owned))
}

/// The namespaces `apply` would refuse because writing their plan row by row
/// would leave a proxy unprotected for a while; see
/// [`apply::unprotected_transitions`]. Only API mode writes rows.
fn unprotected_transitions(
    env_config: &EnvConfig,
    resolved: &ResolvedEnv,
    namespace_pairs: &[NamespaceSnapshot],
    diffs: &[diff::ResourceDiff],
    policy_cfg: Option<&policy::PolicyConfig>,
) -> BTreeMap<String, String> {
    if env_config.gateway_mode != GatewayMode::Api {
        return BTreeMap::new();
    }
    apply::unprotected_transitions(
        &resolved.apply_strategy,
        namespace_pairs
            .iter()
            .map(|pair| (pair.namespace.as_str(), &pair.desired, &pair.actual)),
        diffs,
        &policy::config::effective_auth_allowlist(policy_cfg),
    )
}

/// True when the spec-owned bucket holds something an operator must resolve
/// before the repo and the gateway can agree.
///
/// A plain spec-owned row is *informational*: the resource has a third owner
/// and this run stays off it, which is a stable, correct steady state. Treating
/// the bucket's mere non-emptiness as drift meant any gateway that ingests API
/// specs could never report "in sync" and interactive `apply` prompted on every
/// no-op run. Only a conflict — the repo declaring a row the spec importer owns
/// — actually needs a human.
fn spec_owned_blocks_sync(spec_owned: &[diff::SpecOwnedResource]) -> bool {
    spec_owned.iter().any(|s| s.is_conflict())
}

/// Render the spec-owned bucket for text-mode previews on stdout.
///
/// Mirrors the unmanaged block: a header, then one line per resource. Unlike
/// unmanaged, it is NOT gated on `ownership.drift_report` — a repo declaring a
/// resource an API spec owns is a correctness problem in both ownership modes,
/// not drift noise an operator may want muted.
fn print_spec_owned(spec_owned: &[diff::SpecOwnedResource]) {
    print_spec_owned_report(spec_owned, false);
}

fn print_spec_owned_report(spec_owned: &[diff::SpecOwnedResource], json_mode: bool) {
    if spec_owned.is_empty() {
        return;
    }
    reportln!(json_mode, "=== Spec-owned Resources ===");
    // With `--confirm-api-spec-deletion` these are not "never touched" — the
    // run is about to delete the non-conflicting ones, and they appear as
    // DELETE entries in the change list above. Saying otherwise while deleting
    // them is the worst of both.
    if spec_owned.iter().any(|s| s.pruned) {
        reportln!(
            json_mode,
            "(carry an `api_spec_id`; --confirm-api-spec-deletion is set, so the ones marked \
             DELETE below WILL be deleted by this run)"
        );
    } else {
        reportln!(
            json_mode,
            "(carry an `api_spec_id`; provisioned by an OpenAPI spec import, never touched here)"
        );
    }
    for s in spec_owned {
        let note = if s.declared_in_repo {
            "  [CONFLICT: also declared in this repo]"
        } else if s.pruned {
            "  [DELETE: --confirm-api-spec-deletion]"
        } else {
            ""
        };
        reportln!(
            json_mode,
            "  {} {} ({}) spec={}{}",
            safe(&s.kind),
            safe(&s.id),
            safe(&s.namespace),
            safe(&s.api_spec_id),
            note
        );
    }
    reportln!(json_mode);
}

/// Reserved rule id recorded in the state file's override ledger when a
/// maintainer overrides the pre-resolve security audit.
///
/// Policy findings carry their own `rule_id`; the audit is one gate rather
/// than a registry of rules, so a bypass of it is recorded under a single id
/// that cannot collide with a policy rule (`.` is not used in rule ids).
const SECURITY_AUDIT_RULE_ID: &str = "diff.security";

/// Print the pre-resolve security audit for `apply`, blockers first.
///
/// Written to stderr rather than stdout: `apply`'s stdout carries the change
/// list an operator (or a workflow step summary) reads back, and a refusal has
/// to survive being piped away from it.
fn print_security_findings(findings: &[diff::SecurityFinding]) {
    if findings.is_empty() {
        return;
    }
    eoutln!("=== Security Findings ===");
    let blockers = diff::security_blockers(findings);
    for finding in &blockers {
        eoutln!(
            "  [{}] {} {} ({}): {}",
            safe(&finding.severity),
            safe(&finding.kind),
            safe(&finding.id),
            safe(&finding.namespace),
            safe_line(&finding.message)
        );
    }
    for finding in findings
        .iter()
        .filter(|finding| finding.severity != diff::BLOCKING_SEVERITY)
    {
        eoutln!(
            "  [{}] {} {} ({}): {}",
            safe(&finding.severity),
            safe(&finding.kind),
            safe(&finding.id),
            safe(&finding.namespace),
            safe_line(&finding.message)
        );
    }
    eoutln!();
}

/// Best-effort post-apply convergence line. Never fails an apply — a gateway
/// that cannot answer `GET /cluster` (older build, DP/CP not in play, network
/// blip, or a fleet-global refusal of this run's namespace-scoped token)
/// produces one "unavailable" line and nothing else.
async fn convergence_line(client: &AdminClient) -> String {
    client.convergence_report().await
}

fn fmt_resolution_note(resolved: &ResolvedEnv, report: &secrets::ResolveReport) -> Option<String> {
    if report.results.is_empty() {
        return None;
    }
    let mut lines = vec![format!("Secret broker slots (env {}):", resolved.name)];
    for r in &report.results {
        let status = match r.status {
            secrets::SlotStatus::Resolved => "resolved",
            secrets::SlotStatus::NeedsAllocation => "needs-allocation",
            secrets::SlotStatus::MissingRequired => "MISSING (required)",
        };
        lines.push(format!("  [{status}] {}", r.slot));
    }
    Some(lines.join("\n"))
}

/// One-line inventory of a merged mesh document.
///
/// Mesh resources never reach the gateway diff — there is no mesh admin API
/// to compare against, and every mesh node derives its own slice from the
/// same published document — so counts are the honest limit of what a preview
/// can say about them.
fn mesh_summary_line(mesh: &config::MeshConfigSpec) -> String {
    let summary = mesh.summary();
    if summary.is_empty() {
        "empty mesh document".to_string()
    } else {
        summary
    }
}

/// What a mesh reconciliation in this run is allowed to conclude from "the
/// assembler produced no mesh document".
///
/// Two independent facts, both required before a retraction may rewrite the
/// destination: the ledger has to attribute the path to this repository, and
/// the run has to have seen every fragment the repository declares.
/// `FERRUM_NAMESPACE` narrows which fragments the assembler loads at all, and
/// the published document is mesh-wide, so a filtered run selecting nothing is
/// not evidence that nothing is declared.
fn mesh_retraction_scope(
    resolved: &ResolvedEnv,
    state: &StateFile,
    output_path: &str,
) -> apply::MeshRetractionScope {
    apply::MeshRetractionScope {
        ledger_attributed: state.publishes_mesh_document(output_path),
        covers_repository: resolved.covers_environment(),
    }
}

/// File mode, narrowed by an ad-hoc `FERRUM_NAMESPACE` below the environment's
/// publication scope, and the filter actually dropped a loaded resource. The
/// gateway file is document-wide, so such an apply would replace every other
/// namespace with nothing. A filter that selects everything on disk narrows
/// nothing.
fn file_publication_narrowed(
    env_config: &EnvConfig,
    resolved: &ResolvedEnv,
    scope: &config::NamespaceScope,
) -> bool {
    env_config.gateway_mode == GatewayMode::File
        && !resolved.covers_environment()
        && scope.desired_count < scope.on_disk_count
}

/// Operator-facing line for a mesh reconciliation that publishes no declared
/// document. `None` when there is nothing worth saying (a document was
/// published, or nothing was ever published here).
///
/// `preview` renders the same outcome in the future tense, so `plan` and the
/// `apply` it previews describe one event rather than two.
fn mesh_retraction_line(
    publication: apply::MeshPublication,
    output_path: &str,
    preview: bool,
) -> Option<String> {
    match publication {
        apply::MeshPublication::Published | apply::MeshPublication::NeverPublished => None,
        apply::MeshPublication::Retracted => Some(if preview {
            format!(
                "RETRACT mesh: {output_path} will be rewritten as an empty mesh document (the repository declares no MeshConfig fragments)"
            )
        } else {
            format!(
                "RETRACT mesh: rewrote {output_path} as an empty mesh document (the repository declares no MeshConfig fragments)"
            )
        }),
        apply::MeshPublication::AlreadyRetracted => Some(format!(
            "RETRACT mesh: {output_path} already holds the empty mesh document (the repository declares no MeshConfig fragments)"
        )),
        apply::MeshPublication::Unattributed => Some(format!(
            "Warning: the repository declares no MeshConfig fragments, but {output_path} exists and is not a document gitforgeops published; leaving it untouched. Remove it by hand once no mesh node reads it."
        )),
        apply::MeshPublication::NarrowedScope => Some(format!(
            "Notice: this namespace-filtered run does not see every MeshConfig fragment the environment publishes, and the mesh document is mesh-wide, so {output_path} is left as published. Re-run without FERRUM_NAMESPACE to publish or retract it."
        )),
    }
}

/// Offline refusals every deployment-preview command shares with `apply`,
/// checked before anything is assembled, resolved, published or recorded.
///
/// * A file-mode run publishes the gateway and mesh documents one after the
///   other; destinations naming one file would keep only the last write while
///   the run reported both.
/// * `verify` reads `.gitforgeops/smoke.yaml` only after `apply` has changed the
///   gateway, so a malformed check has to be refused here, by the same loader,
///   instead of surfacing after the change. An absent file is fine.
///
/// `review` reports the same two checks as [`verdict::BlockerKind`]s instead of
/// failing outright; see [`preflight_publication_paths`] and
/// [`preflight_smoke_checks`].
fn preflight_deployment_inputs(env_config: &EnvConfig) -> Result<(), Box<dyn std::error::Error>> {
    preflight_publication_paths(env_config)?;
    preflight_smoke_checks()?;
    Ok(())
}

/// File mode only, whether or not the repository declares a `MeshConfig`: a
/// later mesh fragment must not start overwriting the gateway document.
fn preflight_publication_paths(env_config: &EnvConfig) -> gitforgeops::error::Result<()> {
    if env_config.gateway_mode != GatewayMode::File {
        return Ok(());
    }
    apply::ensure_distinct_publication_paths(
        &env_config.file_output_path,
        &env_config.mesh_file_output_path,
    )
}

fn preflight_smoke_checks() -> gitforgeops::error::Result<()> {
    gitforgeops::verify::SmokeConfig::load().map(|_| ())
}

/// The operator's probe-Consumer allowlist as this run sees it.
struct OperatorAllowlist {
    /// The parsed list, when it names at least one Consumer.
    list: Option<gitforgeops::verify::ProbeConsumerAllowlist>,
    state: gitforgeops::verify::ProbeAllowlistState,
    /// Why the variable does not parse; the error names the operator action.
    malformed: Option<gitforgeops::error::Error>,
}

/// Read `FERRUM_VERIFY_PROBE_CONSUMERS` once.
///
/// A workflow step bound to the environment also sets
/// `FERRUM_VERIFY_PROBE_CONSUMERS_BOUND=true`. There an unset or blank
/// variable means the operator set no allowlist (`ProbeAllowlistState::Unset`),
/// which is what `verify` will see. Without the marker an unset or blank
/// allowlist may be unavailable to the run (a secretless pull request's
/// `plan` or `review`), so it is only not visible. A malformed value is an
/// operator error in every run that sends a slot, with or without the marker.
fn operator_allowlist(env_config: &EnvConfig) -> OperatorAllowlist {
    use gitforgeops::verify::{ProbeAllowlistState, ProbeConsumerAllowlist};
    let parsed = env_config
        .verify_probe_consumers
        .as_deref()
        .map(ProbeConsumerAllowlist::parse);
    match parsed {
        Some(Err(error)) => OperatorAllowlist {
            list: None,
            state: ProbeAllowlistState::Malformed,
            malformed: Some(error),
        },
        Some(Ok(list)) if !list.is_empty() => OperatorAllowlist {
            list: Some(list),
            state: ProbeAllowlistState::Listed,
            malformed: None,
        },
        _ => OperatorAllowlist {
            list: None,
            state: if env_config.verify_probe_consumers_bound {
                ProbeAllowlistState::Unset
            } else {
                ProbeAllowlistState::NotVisible
            },
            malformed: None,
        },
    }
}

/// Every `slot:` header the environment's declared checks send, bound to the
/// Consumer of the *unresolved* desired configuration it would spend, plus
/// every Consumer that carries the probe label. Names only, never a value.
struct ProbeBindingPreview {
    bindings: Vec<gitforgeops::verify::SlotBinding>,
    labelled: Vec<String>,
    allowlist: gitforgeops::verify::ProbeAllowlistState,
    /// The operator-side refusal `verify` would raise while a check sends a
    /// slot: the allowlist is malformed, or unset in an environment-bound
    /// run. Not something the pull request can fix.
    operator_error: Option<gitforgeops::error::Error>,
}

impl ProbeBindingPreview {
    /// The slot refusal `verify` would raise after the gateway changed.
    fn check(&self, environment: &str) -> gitforgeops::error::Result<()> {
        gitforgeops::verify::refuse_unbound_slots(environment, &self.bindings)
    }
}

/// `desired` must be the assembled configuration *before* credential
/// resolution: a slot is a probe credential only while its leaf is still a
/// `${gh-env-secret:...}` placeholder.
fn probe_binding_preview(
    env_config: &EnvConfig,
    resolved: &ResolvedEnv,
    desired: &GatewayConfig,
) -> gitforgeops::error::Result<ProbeBindingPreview> {
    use gitforgeops::verify::{
        bind_probe_slots, labelled_probe_consumers, missing_allowlist_error, ProbeAllowlistState,
    };
    let operator = operator_allowlist(env_config);
    let smoke = gitforgeops::verify::SmokeConfig::load()?;
    let checks = smoke
        .as_ref()
        .and_then(|smoke| smoke.declared_checks(&resolved.name));
    // Only an ad-hoc `FERRUM_NAMESPACE` leaves other namespaces to another
    // run. `verify` assembles under the environment's own declared scope, so
    // a slot outside that scope is refused here exactly as it will be there.
    let adhoc_namespace = resolved
        .namespace_filter
        .as_deref()
        .filter(|_| !resolved.namespace_filter_is_environment_scope);
    let bindings = match checks {
        Some(checks) => bind_probe_slots(checks, desired, operator.list.as_ref(), adhoc_namespace),
        None => Vec::new(),
    };
    let sends_slot = !bindings.is_empty();
    let operator_error = match operator.state {
        ProbeAllowlistState::Malformed if sends_slot => operator.malformed,
        ProbeAllowlistState::Unset if sends_slot => Some(missing_allowlist_error(&resolved.name)),
        _ => None,
    };
    Ok(ProbeBindingPreview {
        bindings,
        labelled: labelled_probe_consumers(desired),
        allowlist: operator.state,
        operator_error,
    })
}

/// The probe-credential binding `verify` enforces only after `apply` changed
/// the gateway, refused here, before anything changes: a slot must be a
/// brokered secret of a Consumer labelled `gitforgeops/verify-probe: "true"`,
/// and, when this run can see `FERRUM_VERIFY_PROBE_CONSUMERS`, one the
/// operator lists there. An unset or blank allowlist in an environment-bound
/// run, or a malformed allowlist in any run that sends a slot, is refused
/// first, as `verify` would refuse it. `review` reports both as blockers and
/// renders the row as missing or malformed rather than merely not visible.
fn preflight_probe_bindings(
    env_config: &EnvConfig,
    resolved: &ResolvedEnv,
    desired: &GatewayConfig,
) -> gitforgeops::error::Result<()> {
    let mut preview = probe_binding_preview(env_config, resolved, desired)?;
    if let Some(error) = preview.operator_error.take() {
        return Err(error);
    }
    preview.check(&resolved.name)
}

/// Print one document's plan-time validation verdict and return whether it
/// counts as passing.
///
/// Failure to start or execute `ferrum-edge` is an ERROR, not a successful
/// skip. A plan is a launch safety signal and must fail closed when the
/// authoritative validator did not run.
fn report_plan_validation(
    label: &str,
    result: &Result<validate::ValidationResult, gitforgeops::error::Error>,
    json_mode: bool,
) -> bool {
    match result {
        Ok(r) => {
            if r.success {
                reportln!(json_mode, "{label}: PASSED");
            } else {
                reportln!(json_mode, "{label}: FAILED");
                if json_mode {
                    eout!("{}", safe_block(&r.stderr));
                } else {
                    out!("{}", safe_block(&r.stderr));
                }
            }
            r.success
        }
        Err(e) => {
            reportln!(json_mode, "{label}: ERROR ({})", safe_block(e));
            false
        }
    }
}

fn cmd_validate(
    output_format: validate::OutputFormat,
    explicit_env: Option<&str>,
    allow_empty_namespace: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (env_config, resolved, repo) = resolve_runtime(explicit_env)?;
    preflight_deployment_inputs(&env_config)?;
    let assembled = load_and_assemble_all(&resolved, &env_config)?;
    preflight_probe_bindings(&env_config, &resolved, &assembled.gateway)?;
    let output_files = validate::output_file_findings(
        Path::new("."),
        &resolved.name,
        config::env::gateway_mode_is_set().then_some(&env_config.gateway_mode),
        &repo
            .as_ref()
            .map(RepoConfig::environment_names)
            .unwrap_or_default(),
        |environment| {
            if environment == resolved.name {
                return assembled.mesh.is_some();
            }
            // An environment that does not assemble fails its own `validate`.
            resolve_env(repo.as_ref(), &env_config, Some(environment))
                .map_err(Into::into)
                .and_then(|other| load_and_assemble_all(&other, &env_config))
                .is_ok_and(|other| other.mesh.is_some())
        },
    )?;
    let mut gateway_config = assembled.gateway;
    let namespace_scope = assembled.namespace_scope;
    enforce_exclusive_scope(&resolved, &gateway_config)?;
    let desired_finding = namespace_scope.desired_finding(allow_empty_namespace);
    if let Some(finding) = &desired_finding {
        print_namespace_finding(finding);
    }
    let secret_report = resolve_credentials(&mut gateway_config, &env_config, None)?;

    let mut result = validate::run_validation_for_mode(
        &gateway_config,
        &env_config.edge_binary_path,
        &secret_report,
        &env_config.gateway_mode,
    )?;

    // Mesh config is a second, independently-loaded document with its own
    // validator mode. Only run it when the repo actually declares mesh
    // resources — otherwise behavior (and output) is exactly as before.
    let mesh_result = match &assembled.mesh {
        Some(mesh) => Some(validate::run_mesh_validation(
            mesh,
            &env_config.edge_binary_path,
        )?),
        None => None,
    };

    if desired_finding
        .as_ref()
        .is_some_and(|finding| finding.is_error())
    {
        result.success = false;
        result.exit_code = config::EMPTY_NAMESPACE_EXIT_CODE;
    }
    let formatted = attach_validate_scope(
        validate::format_results(&result, mesh_result.as_ref(), output_format),
        output_format,
        &namespace_scope,
        desired_finding.as_ref(),
        None,
    );
    let formatted = attach_output_files(formatted, output_format, &output_files);
    out!("{}", formatted);

    // A failure in either document is a failure overall: both get published,
    // and a node refusing either one is a broken deploy.
    if let Some(finding) = &desired_finding {
        if finding.is_error() {
            process::exit(config::EMPTY_NAMESPACE_EXIT_CODE);
        }
    }
    if !result.success {
        process::exit(result.exit_code);
    }
    if let Some(mesh_result) = &mesh_result {
        if !mesh_result.success {
            process::exit(mesh_result.exit_code);
        }
    }
    // Not a verdict on either document, so their results stay as reported.
    if output_files
        .iter()
        .any(|finding| finding.severity.blocks_apply())
    {
        process::exit(1);
    }

    Ok(())
}

async fn cmd_export(
    output_path: Option<&str>,
    materialize: bool,
    encrypt_to: Option<&str>,
    no_mesh: bool,
    explicit_env: Option<&str>,
    resolve_options: secrets::ResolveOptions<'_>,
    allow_empty_namespace: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let allocation_binding = AllocationBinding::from_env()?;
    if encrypt_to.is_some() && !materialize {
        return Err(
            "`--encrypt-to` requires `--materialize` (encrypting placeholders is pointless)".into(),
        );
    }
    // Refuse a bad recipient before the bundle, state or any request.
    if let Some(login) = encrypt_to {
        secrets::check_recipient_login(login)?;
    }
    if materialize && encrypt_to.is_none() && output_path.is_none() && display::stdout_is_terminal()
    {
        return Err(
            "refusing to print materialized credentials to an interactive terminal; use --output PATH (written mode 0600) or --encrypt-to LOGIN"
                .into(),
        );
    }

    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    // Export reconciles the mesh destination before it writes `--output`, so
    // a shared path would leave only the gateway document behind. Skip the
    // collision check when `--no-mesh` disables mesh file reconciliation.
    if !no_mesh {
        if let Some(path) = output_path {
            apply::ensure_distinct_publication_paths(path, &env_config.mesh_file_output_path)?;
        }
    }
    let assembled = load_and_assemble_all(&resolved, &env_config)?;
    // The exported document is what a file-mode gateway is handed, so a
    // filter that selected nothing refuses before the bundle, the state or
    // any write, exactly as `apply` refuses before publishing (#562).
    if let Some(finding) = assembled
        .namespace_scope
        .desired_finding(allow_empty_namespace)
    {
        print_namespace_finding(&finding);
        if finding.is_error() {
            process::exit(config::EMPTY_NAMESPACE_EXIT_CODE);
        }
    }
    let mut gateway_config = assembled.gateway;
    enforce_exclusive_scope(&resolved, &gateway_config)?;

    if materialize {
        // Fail fast if credentials cannot be fully resolved — we don't want
        // to hand an admin a file that still has `${gh-env-secret:...}`
        // strings in it, and we won't allocate fresh secrets during export
        // (that's the job of `apply`).
        //
        // The resolution report is the authority on what is still
        // unresolved: it classifies every slot against the same bundle the
        // resolve consumed. Re-scanning the resolved document instead would
        // read a seeded plugin-config or discovery value that happens to
        // spell a broker placeholder as an empty slot (#364). The resolve
        // itself refuses a Consumer secret whose bundle value is placeholder
        // text (#379).
        //
        // Materializing writes resolved values out, so it refuses a retired
        // Consumer's slot (#332) exactly like `apply` does: the state ledger
        // is the evidence, under the operator's own remap policy.
        //
        // It also refuses everything `apply`'s security gate refuses, on the
        // unresolved document and before the bundle or state is read.
        refuse_materialize_security_blockers(&gateway_config, &resolved)?;
        let (bundle, _) = load_credential_bundles(&env_config)?;
        let state = StateFile::load(&resolved.name)?;
        let ledger = consumer_ledger(&resolved, &state, &allocation_binding);
        let options = resolve_options.with_consumer_ledger(&ledger);
        let report = secrets::resolve_secrets_with_options(&mut gateway_config, &bundle, options)?;
        let remaining = report.unresolved();
        if !remaining.is_empty() {
            return Err(format!(
                "refusing to materialize: {} credential slot(s) have no value yet — run `gitforgeops apply` to allocate/rotate, then retry:\n  {}",
                remaining.len(),
                remaining
                    .iter()
                    .map(|r| r.slot.as_str())
                    .collect::<Vec<_>>()
                    .join("\n  ")
            )
            .into());
        }
    }
    // When `!materialize`: skip resolve entirely so placeholder strings
    // remain as `${gh-env-secret:...}`. Output is safe to commit.

    // Route through the file-target renderer so exported YAML carries the
    // `resource_counts` anti-truncation seal that ferrum-edge's file-mode
    // loader checks. Both output paths below (plain and age-encrypted) derive
    // from this one document, so the seal travels with either — a materialized
    // export is exactly the artifact a file-mode gateway consumes.
    let yaml = apply::render_file_yaml(&gateway_config)?;

    // Build the gateway payload before publishing anything: delivery can
    // still fail here (no compatible SSH key for `--encrypt-to`), and a
    // failed export must not leave a freshly reconciled mesh document
    // behind as its only effect.
    let plaintext_materialized = materialize && encrypt_to.is_none();
    let payload: Vec<u8> = if let Some(login) = encrypt_to {
        let client = secrets::github_api_client(&env_config)?;
        match secrets::deliver_to_author(
            &client,
            login,
            yaml.as_bytes(),
            env_config.github_token.as_deref(),
        )
        .await?
        {
            Some(delivery) => {
                eoutln!(
                    "Encrypted to @{} (ssh key {})",
                    safe(&delivery.login),
                    safe(&delivery.key_fingerprint)
                );
                delivery.encrypted_b64.into_bytes()
            }
            None => {
                return Err(format!(
                    "@{login} has no compatible SSH public keys on GitHub; cannot encrypt. Ask them to add an Ed25519 or RSA key at https://github.com/settings/keys."
                )
                .into());
            }
        }
    } else {
        yaml.into_bytes()
    };

    // The mesh document is a separate artifact with a separate destination —
    // it cannot ride inside the gateway document (the mesh loader is
    // deny_unknown_fields and would reject `proxies:`), and `--output` names
    // the gateway file. It also carries no credential placeholders, so
    // `--materialize` / `--encrypt-to` have nothing to act on: it is always
    // published verbatim to FERRUM_MESH_FILE_OUTPUT_PATH.
    //
    // Publication is a reconciliation, not a conditional write: a repository
    // that deleted its last fragment has to converge the destination too, or
    // every mesh node reading it keeps enforcing policy nobody declares any
    // more. `export` does not write the ledger, so it reads the attribution
    // record and leaves it alone — a retraction is idempotent, and the next
    // `apply` records it. `--no-mesh` opts out for read-only inspection so
    // stdout/file export does not create, overwrite, or retract the mesh file.
    if !no_mesh {
        let mesh_state = StateFile::load(&resolved.name)?;
        let mesh_publication = apply::reconcile_mesh_file(
            assembled.mesh.as_ref(),
            &env_config.mesh_file_output_path,
            mesh_retraction_scope(&resolved, &mesh_state, &env_config.mesh_file_output_path),
        )?;
        match (&assembled.mesh, mesh_publication) {
            (Some(mesh), apply::MeshPublication::Published) => eoutln!(
                "Exported mesh document to {} ({})",
                env_config.mesh_file_output_path,
                safe_line(mesh_summary_line(mesh))
            ),
            _ => {
                if let Some(line) =
                    mesh_retraction_line(mesh_publication, &env_config.mesh_file_output_path, false)
                {
                    eoutln!("{line}");
                }
            }
        }
    }

    match output_path {
        Some(path) => {
            if plaintext_materialized {
                apply::publish_private_export(path, &payload)?;
            } else {
                apply::publish_export(path, &payload)?;
            }
            eoutln!("Exported to {}", path);
        }
        None => {
            if plaintext_materialized {
                eoutln!(
                    "WARNING: writing plaintext materialized credentials to non-interactive stdout; ensure the receiving process and destination are private. Prefer --output PATH (mode 0600) or --encrypt-to LOGIN."
                );
            }
            display::write_data_stdout(&payload)?;
        }
    }

    Ok(())
}

/// `diff` flags for the viewer-credential (`GET /config/export`) path.
struct ExportDiffFlags {
    /// `--fingerprint-baseline`
    read: Option<PathBuf>,
    /// `--write-fingerprint-baseline`
    write: Option<PathBuf>,
    /// `--force-baseline`
    force_baseline: bool,
    /// `--accept-unverified-secrets`
    accept_unverified_secrets: bool,
}

/// The refusal `diff --exit-on-drift` returns when it found no drift but the
/// gateway fingerprinted a whole value around a secret, hiding its non-secret
/// contents. No flag accepts it.
fn masked_ancestor_refusal() -> gitforgeops::error::Error {
    gitforgeops::error::Error::StaleGatewayView(
        "--exit-on-drift cannot report no drift: the gateway fingerprinted whole value(s) that \
         contain a secret, so their non-secret contents were not compared (see the notes \
         above); refusing to return the in-sync (0) result. --accept-unverified-secrets does \
         not cover this"
            .to_string(),
    )
}

/// The refusal `diff --exit-on-drift` returns when `--fingerprint-baseline`
/// was supplied but the baseline could not verify secrets: the file is
/// missing, the gateway's fingerprint key changed since it was recorded, or a
/// namespace it covers is incomplete. The verification control the operator
/// set up failed, so the run cannot report the in-sync (0) result. Drift found
/// on the same read is real and keeps the drift exit code.
fn unverified_secrets_refusal() -> gitforgeops::error::Error {
    gitforgeops::error::Error::StaleGatewayView(
        "--exit-on-drift requires every declared secret to be verified before it reports no \
         drift, but the supplied fingerprint baseline could not verify them (see the notes \
         above); refusing to return the in-sync (0) result. Record a complete fingerprint \
         baseline under the gateway's current key, or pass --accept-unverified-secrets"
            .to_string(),
    )
}

/// Ends `diff --exit-on-drift` with [`verdict::SECRETS_UNVERIFIED_EXIT_CODE`]:
/// a fresh read found no drift in an alerted category and no fingerprint
/// baseline was supplied, so fingerprinted secrets were not verified and the
/// run cannot say "in sync". The distinct code lets scheduled monitoring report
/// it as a warning rather than as a match (0) or a failed check (1). Drift
/// found on the same read is real and keeps the drift exit code.
fn exit_secrets_unverified() -> ! {
    eoutln!(
        "Note: --exit-on-drift found no drift in the alerted categories, but no fingerprint baseline was supplied and fingerprinted secret fields were not verified (see the notes above), so it does not return the in-sync (0) result; exiting {} (in sync, secrets unverified). Compare against a complete fingerprint baseline under the gateway's current key, or pass --accept-unverified-secrets to exit 0.",
        verdict::SECRETS_UNVERIFIED_EXIT_CODE
    );
    process::exit(verdict::SECRETS_UNVERIFIED_EXIT_CODE);
}

/// The exports a viewer-credential `diff` read, and the fingerprinted fields
/// it could not compare with the repository.
struct ExportComparison {
    exports: Vec<config_export::ConfigExport>,
    uncompared: usize,
    /// Whole values fingerprinted around a secret; never authoritative.
    masked_ancestors: usize,
}

/// [`load_namespace_pairs_for`] over `GET /config/export` with the viewer
/// credential. Each pair's live side is [`config_export::ConfigExport::live_view_with`]
/// and its desired side is projected the way the export projects Consumers.
///
/// `unresolved` is the desired configuration before credential resolution, so
/// a brokered value stays secret-bearing once a bundle has replaced it.
async fn load_export_pairs_for(
    client: &AdminClient,
    env_config: &EnvConfig,
    desired: &GatewayConfig,
    unresolved: &GatewayConfig,
    namespaces: &[String],
) -> gitforgeops::error::Result<(Vec<NamespaceSnapshot>, ExportComparison)> {
    let endpoint = gitforgeops::http_client::ExportEndpoint::from_env(env_config)?;
    let mut desired = config::split_config_by_namespaces(desired, namespaces).into_iter();
    let mut unresolved = config::split_config_by_namespaces(unresolved, namespaces).into_iter();
    let mut pairs = Vec::with_capacity(namespaces.len());
    let mut comparison = ExportComparison {
        exports: Vec::new(),
        uncompared: 0,
        masked_ancestors: 0,
    };
    // One at a time: the gateway loads one export from its database at once and
    // answers any other from its cache, which no comparison may rest on.
    for namespace in namespaces {
        let export = client.get_config_export(&endpoint, namespace).await?;
        let desired_ns = next_slice(&mut desired, namespace)?;
        let unresolved_ns = next_slice(&mut unresolved, namespace)?;
        if let Some(notice) = &export.count_seal_notice {
            eoutln!(
                "Warning: GET /config/export for namespace '{}' returned counts that do not match the document ({}). Resource data is used as received.",
                safe(namespace),
                safe_line(notice)
            );
        }
        let view = export.live_view_with(&desired_ns, &unresolved_ns)?;
        pairs.push(NamespaceSnapshot {
            namespace: namespace.clone(),
            desired: config_export::project_desired_for_export(&desired_ns),
            actual: view.actual,
            extras: gitforgeops::http_client::BackupExtras::default(),
            cached: export.cached,
        });
        comparison.uncompared += view.uncompared.len();
        comparison.masked_ancestors += view.masked_ancestors.len();
        comparison.exports.push(export);
    }
    Ok((pairs, comparison))
}

/// Explain, on stderr, what a viewer-credential `diff` could not compare.
fn print_fingerprint_notes(
    summary: &config_export::SecretFingerprintSummary,
    baseline_requested: bool,
    baseline_found: bool,
) {
    if baseline_requested && !baseline_found {
        eoutln!(
            "Note: the fingerprint baseline file does not exist yet; no secret could be checked for changes."
        );
    }
    for note in &summary.notes {
        eoutln!("Note: {}.", safe_line(note));
    }
    if summary.masked_ancestors > 0 {
        eoutln!(
            "Note: the gateway fingerprinted {} whole value(s) that contain a secret, so their non-secret contents were not compared either. No baseline or flag makes such a run authoritative.",
            summary.masked_ancestors
        );
    }
    if summary.uncompared == 0 {
        return;
    }
    if summary.baseline_complete {
        eoutln!(
            "Note: {} fingerprinted secret field(s) on declared resources were compared with the fingerprint baseline, not with the repository: the result says whether each changed since the baseline was recorded, not whether it matches the repository.",
            summary.uncompared
        );
    } else {
        eoutln!(
            "Note: {} fingerprinted secret field(s) on declared resources were not verified. GET /config/export fingerprints secrets with a key derived from a gateway-side secret (FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET), so the viewer credential cannot compute the fingerprint of the repository's value. Pass --fingerprint-baseline with a baseline recorded by --write-fingerprint-baseline to detect changes between exports.",
            summary.uncompared
        );
    }
}

async fn cmd_diff(
    exit_on_drift: bool,
    format: cli::ReportFormat,
    explicit_env: Option<&str>,
    allow_empty_namespace: bool,
    flags: ExportDiffFlags,
) -> Result<(), Box<dyn std::error::Error>> {
    let json_mode = matches!(format, cli::ReportFormat::Json);
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    // With a viewer secret configured, diff reads GET /config/export with it
    // and never touches the admin secret. Without one, it falls back to
    // GET /backup with the admin credential.
    let read_export = env_config.admin_jwt_viewer_secret.is_some();
    let export_only_flag = flags.read.is_some()
        || flags.write.is_some()
        || flags.force_baseline
        || flags.accept_unverified_secrets;
    if !read_export && export_only_flag {
        return Err(gitforgeops::error::Error::Config(
            "--fingerprint-baseline, --write-fingerprint-baseline, --force-baseline and \
             --accept-unverified-secrets need FERRUM_ADMIN_JWT_VIEWER_SECRET: they apply to \
             GET /config/export, which diff reads only with the viewer credential"
                .to_string(),
        )
        .into());
    }
    let mut baseline_files = BTreeSet::new();
    baseline_files.extend(flags.read.iter().chain(&flags.write));
    for path in baseline_files {
        if let Some(root) = config_export::enclosing_git_worktree(path) {
            eoutln!(
                "Warning: fingerprint baseline {} is inside the git worktree at {}. It holds keyed fingerprints only, but keep it outside the repository so it is never committed.",
                safe_path(path),
                safe_path(&root)
            );
        }
    }
    let baseline = match &flags.read {
        Some(path) => config_export::FingerprintBaseline::load(path)?,
        None => None,
    };
    let assembled = load_and_assemble_all(&resolved, &env_config)?;
    let mut desired = assembled.gateway;
    let mut namespace_scope = assembled.namespace_scope;
    enforce_exclusive_scope(&resolved, &desired)?;
    let desired_finding = namespace_scope.desired_finding(allow_empty_namespace);
    if let Some(finding) = &desired_finding {
        print_namespace_finding(finding);
    }
    // Kept for the export path: secret-bearing locations are read from the
    // configuration as committed, before a bundle replaces placeholders.
    let unresolved_desired = desired.clone();
    let secret_report = resolve_credentials(&mut desired, &env_config, None)?;
    let state = StateFile::load(&resolved.name)?;
    let managed = previously_managed(&resolved, &state);
    let namespaces = resolved_namespaces(&resolved, &desired, &state);
    let client = if read_export {
        AdminClient::new_viewer_scoped(&env_config, &namespaces)
    } else {
        AdminClient::new_scoped(&env_config, &namespaces)
    };
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            print_or_collect_scope_json(
                json_mode,
                &namespace_scope,
                desired_finding.as_ref(),
                serde_json::json!({ "in_sync": false, "diff_count": 0 }),
            );
            if desired_finding
                .as_ref()
                .is_some_and(|finding| finding.is_error())
            {
                process::exit(config::EMPTY_NAMESPACE_EXIT_CODE);
            }
            return Err(error.into());
        }
    };
    let loaded = if read_export {
        load_export_pairs_for(
            &client,
            &env_config,
            &desired,
            &unresolved_desired,
            &namespaces,
        )
        .await
        .map(|(pairs, comparison)| (pairs, Some(comparison)))
    } else {
        load_namespace_pairs_for(&client, &desired, &namespaces)
            .await
            .map(|pairs| (pairs, None))
    };
    let (mut namespace_pairs, export_comparison) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => {
            print_or_collect_scope_json(
                json_mode,
                &namespace_scope,
                desired_finding.as_ref(),
                serde_json::json!({ "in_sync": false, "diff_count": 0 }),
            );
            if desired_finding
                .as_ref()
                .is_some_and(|finding| finding.is_error())
            {
                process::exit(config::EMPTY_NAMESPACE_EXIT_CODE);
            }
            return Err(error.into());
        }
    };
    let live_count: usize = namespace_pairs
        .iter()
        .map(|pair| config::gateway_resource_count(&pair.actual))
        .sum();
    namespace_scope.set_live_count(live_count);
    if namespace_scope.filter.is_some() && live_count == 0 {
        if let Ok(listed) = client.list_namespaces().await {
            namespace_scope.set_live_namespaces(listed);
        }
    }
    let live_warning = namespace_scope.live_warning();
    if let Some(warning) = &live_warning {
        print_live_filter_warning(warning);
    }
    let live_source = if read_export {
        "configuration export (GET /config/export)"
    } else {
        "backup (GET /backup)"
    };
    if read_export {
        eoutln!(
            "Note: live state was read from GET /config/export with the viewer credential (FERRUM_ADMIN_JWT_VIEWER_SECRET). The export strips api_spec_id, so API-spec-owned rows are compared like any other live row and spec ownership conflicts are not detected; plan and review read GET /backup and do detect them."
        );
    }
    let cached_namespaces = cached_namespace_names(&namespace_pairs);
    if !cached_namespaces.is_empty() {
        eoutln!(
            "Warning: diff is approximate because cached {live_source} data was served for namespace(s) {}. The cached snapshot may be older than the configuration database, and API-spec ownership metadata is unavailable, so no authoritative sync or drift decision is possible until the gateway serves a database read again.",
            safe(cached_namespaces.join(", "))
        );
        if exit_on_drift {
            return Err(gitforgeops::error::Error::StaleGatewayView(format!(
                "--exit-on-drift requires an authoritative {live_source}, but namespace(s) {} were served from cache; refusing to return either the in-sync (0) or drift (2) result",
                cached_namespaces.join(", ")
            ))
            .into());
        }
    }
    // Mask only leaves still unresolved after loading any available bundle.
    // The primitive preserves resolved values, siblings and structural drift.
    if cached_namespaces.is_empty() {
        for pair in &mut namespace_pairs {
            diff::mask_indeterminate_secret_values(&desired, &mut pair.actual, &secret_report);
            if !read_export {
                diff::align_verified_basicauth_bindings(
                    &desired,
                    &mut pair.actual,
                    &state.basicauth_bindings,
                );
            }
        }
        if let Some(note) = secret_report.unresolved_comparison_note() {
            eoutln!("Note: {}", safe_block(note));
        }
    }
    let (diffs, _breaking, unmanaged, spec_owned) = compute_namespace_diffs(
        &namespace_pairs,
        managed.as_ref(),
        diff::DiffOptions::default(),
        None,
    )?;
    let diffs = apply::order_incremental_diffs(diffs, &desired);
    let plugin_attach_notice =
        apply::incremental_plugin_attach_notice(&resolved.apply_strategy, &diffs, &desired);
    let consumer_rename_notice =
        apply::incremental_consumer_rename_notice(&resolved.apply_strategy, &diffs);
    let foreign_deletion_notice = apply::foreign_provisioned_deletion_notice(&diffs);

    let fingerprint_report = export_comparison.as_ref().map(|comparison| {
        config_export::SecretFingerprintSummary::evaluate(
            &comparison.exports,
            comparison.uncompared,
            baseline.as_ref(),
            &desired,
        )
        .with_masked_ancestors(comparison.masked_ancestors)
    });
    if let Some(summary) = &fingerprint_report {
        print_fingerprint_notes(summary, flags.read.is_some(), baseline.is_some());
    }
    let fingerprint_changes: &[config_export::SecretChange] = fingerprint_report
        .as_ref()
        .map(|summary| summary.changes.as_slice())
        .unwrap_or_default();
    let fingerprints_verified = fingerprint_report
        .as_ref()
        .is_none_or(config_export::SecretFingerprintSummary::verified);
    let fields_authoritative = fingerprint_report
        .as_ref()
        .is_none_or(config_export::SecretFingerprintSummary::authoritative);

    let mut baseline_refusal = None;
    if flags.write.is_some() && export_comparison.is_some() {
        if !cached_namespaces.is_empty() {
            return Err(gitforgeops::error::Error::StaleGatewayView(format!(
                "refusing to write a fingerprint baseline: namespace(s) {} were served from cache",
                cached_namespaces.join(", ")
            ))
            .into());
        }
        let drifted = !diffs.is_empty() || !fingerprint_changes.is_empty();
        if drifted && !flags.force_baseline {
            let reason = format!(
                "refusing to write a fingerprint baseline: this run found {} difference(s) and {} secret change(s), and a baseline recorded from a drifted gateway carries the drift forward. Reconcile first, or pass --force-baseline",
                diffs.len(),
                fingerprint_changes.len()
            );
            eoutln!("Warning: {reason}.");
            baseline_refusal = Some(gitforgeops::error::Error::Config(reason));
        }
    }
    let record_to = flags.write.as_ref().filter(|_| baseline_refusal.is_none());
    if let (Some(path), Some(comparison)) = (record_to, &export_comparison) {
        let existing = config_export::FingerprintBaseline::load(path)?;
        let mut recorded = existing.unwrap_or_default();
        for export in &comparison.exports {
            recorded.record(export);
        }
        recorded.write(path)?;
        eoutln!(
            "Recorded secret fingerprints for {} namespace(s) in {}.",
            comparison.exports.len(),
            safe_path(path)
        );
    }

    let in_sync = diffs.is_empty()
        && unmanaged.is_empty()
        && !spec_owned_blocks_sync(&spec_owned)
        && fingerprint_changes.is_empty();
    let live_source_key = if read_export {
        "config_export"
    } else {
        "backup"
    };
    let fingerprint_json = fingerprint_report.as_ref().map(|summary| {
        serde_json::json!({
            "uncompared_fields": summary.uncompared,
            "masked_ancestor_fields": summary.masked_ancestors,
            "authoritative": summary.authoritative(),
            "baseline_complete": summary.baseline_complete,
            "verified": summary.verified(),
            "changes": summary.changes,
            "notes": summary.notes,
        })
    });
    print_or_collect_scope_json(
        json_mode,
        &namespace_scope,
        desired_finding.as_ref(),
        serde_json::json!({
            "in_sync": in_sync
                && fingerprints_verified
                && fields_authoritative
                && cached_namespaces.is_empty(),
            "diff_count": diffs.len(),
            "live_filter_warning": live_warning,
            "plugin_attach_notice": plugin_attach_notice,
            "consumer_rename_notice": consumer_rename_notice,
            "foreign_provisioned_deletion_notice": foreign_deletion_notice,
            "foreign_provisioned_deletions": apply::foreign_provisioned_deletions_json(&diffs),
            "live_source": live_source_key,
            "secret_fingerprints": fingerprint_json,
        }),
    );
    if let Some(finding) = &desired_finding {
        if finding.is_error() {
            process::exit(config::EMPTY_NAMESPACE_EXIT_CODE);
        }
    }

    // Honor drift_alert_on flags so operators can selectively suppress
    // categories (e.g. a noisy staging env where only destructive changes
    // should alert). Only categories with their flag set contribute to the
    // drift decision — except an API-spec ownership conflict, which has no
    // flag because `apply` blocks the namespace over it. See
    // `gitforgeops::verdict::DriftVerdict`.
    let alert = &resolved.ownership.drift_alert_on;
    let drift = verdict::DriftVerdict::evaluate(alert, &diffs, &unmanaged, &spec_owned)
        .with_secret_changes(alert, fingerprint_changes.len());
    // Drift found on a fresh read is real: it keeps the drift exit code even
    // with unverified secrets (and wins over a refused baseline write, whose
    // warning is already printed). Without drift, unverified secrets make
    // `--exit-on-drift` exit SECRETS_UNVERIFIED_EXIT_CODE rather than 0, unless
    // a refused baseline write already makes the run fail (1). A supplied
    // `--fingerprint-baseline` that could not verify secrets (file missing,
    // key changed, recorded namespace incomplete) is a failed check too, not
    // the non-blocking code. A cached read never gets here with
    // `--exit-on-drift`; it was refused above. Whole values fingerprinted
    // around a secret also hid non-secret contents; neither a baseline nor
    // --accept-unverified-secrets covers that.
    let report_invalidated = fingerprint_report
        .as_ref()
        .is_some_and(config_export::SecretFingerprintSummary::baseline_invalidated);
    let baseline_invalidated = flags.read.is_some() && (baseline.is_none() || report_invalidated);
    let diff_exit = verdict::DiffExit::evaluate(
        &drift,
        fields_authoritative,
        baseline_invalidated,
        fingerprints_verified,
        flags.accept_unverified_secrets,
    );
    let refusal = match diff_exit {
        _ if !exit_on_drift => baseline_refusal,
        verdict::DiffExit::Drift => None,
        verdict::DiffExit::MaskedSecretAncestors => Some(masked_ancestor_refusal()),
        verdict::DiffExit::BaselineInvalidated => Some(unverified_secrets_refusal()),
        verdict::DiffExit::InSync | verdict::DiffExit::SecretsUnverified => baseline_refusal,
    };
    let secrets_unverified =
        exit_on_drift && refusal.is_none() && diff_exit == verdict::DiffExit::SecretsUnverified;

    if json_mode {
        if let Some(error) = refusal {
            return Err(error.into());
        }
        if exit_on_drift && cached_namespaces.is_empty() && drift.has_drift() {
            process::exit(drift.exit_code());
        }
        if secrets_unverified {
            exit_secrets_unverified();
        }
        return Ok(());
    }

    if in_sync {
        // Spec-owned rows are still reported — an operator should know a third
        // owner is in play — but they do not make the configuration
        // out-of-sync on their own.
        print_spec_owned(&spec_owned);
        if !cached_namespaces.is_empty() {
            outln!(
                "No differences found in the cached snapshot. Authoritative sync status is unavailable."
            );
        } else if !fingerprints_verified || !fields_authoritative {
            outln!(
                "No differences found in the compared fields. Fingerprinted secret fields were not verified (see the note above)."
            );
        } else {
            outln!("No differences found. Configuration is in sync.");
        }
        if let Some(error) = refusal {
            return Err(error.into());
        }
        if secrets_unverified {
            exit_secrets_unverified();
        }
        return Ok(());
    }

    if !diffs.is_empty() {
        outln!("Found {} difference(s):\n", diffs.len());
        for d in &diffs {
            let action = match d.action {
                diff::DiffAction::Add => "ADD",
                diff::DiffAction::Modify => "MODIFY",
                diff::DiffAction::Delete => "DELETE",
            };
            outln!(
                "{}",
                apply::attributed_line(
                    &format!(
                        "  {} {} {} ({})",
                        action,
                        safe(&d.kind),
                        safe(&d.id),
                        safe(&d.namespace)
                    ),
                    d
                )
            );
            for change in &d.details {
                if diff::is_sensitive_diff_field(&d.kind, &change.field) {
                    // Consumer credentials and plugin config can carry actual
                    // secret material. Printing them here would leak to CI
                    // logs, which are visible to anyone with run access.
                    outln!("    {}: [REDACTED] -> [REDACTED]", safe(&change.field));
                } else {
                    outln!(
                        "    {}: {} -> {}",
                        safe(&change.field),
                        safe_line(&change.old_value),
                        safe_line(&change.new_value)
                    );
                }
            }
        }
    }

    if !fingerprint_changes.is_empty() {
        outln!(
            "\nSecret fields changed since the fingerprint baseline ({}):",
            fingerprint_changes.len()
        );
        for change in fingerprint_changes {
            outln!(
                "  {} {} {} ({}) {}",
                change.change.label(),
                safe(&change.kind),
                safe(&change.id),
                safe(&change.namespace),
                safe(&change.pointer)
            );
        }
        outln!();
    }

    if let Some(note) = &foreign_deletion_notice {
        outln!("{}\n", safe_block(note));
    }
    if let Some(note) = apply::incremental_prune_notice(&resolved.apply_strategy, &diffs) {
        outln!("{}\n", safe_block(note));
    }
    if let Some(note) = plugin_attach_notice {
        outln!("{}\n", safe_block(note));
    }
    if let Some(note) = consumer_rename_notice {
        outln!("{}\n", safe_block(note));
    }

    if !unmanaged.is_empty() && resolved.ownership.drift_report {
        outln!(
            "\nUnmanaged resources (mode: {:?}, not touched by apply):",
            resolved.ownership.mode
        );
        for u in &unmanaged {
            outln!(
                "  {} {} ({})",
                safe(&u.kind),
                safe(&u.id),
                safe(&u.namespace)
            );
        }
    }

    if !spec_owned.is_empty() {
        outln!();
        print_spec_owned(&spec_owned);
    }

    if let Some(error) = refusal {
        return Err(error.into());
    }
    if exit_on_drift && drift.has_drift() {
        outln!(
            "Drift detected ({}); exiting {}.",
            safe(drift.reasons().join(", ")),
            verdict::DRIFT_EXIT_CODE
        );
        process::exit(drift.exit_code());
    }
    if secrets_unverified {
        exit_secrets_unverified();
    }

    Ok(())
}

async fn cmd_plan(
    explicit_env: Option<&str>,
    allow_credential_slot_remap: bool,
    allow_empty_namespace: bool,
    format: cli::ReportFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let allocation_binding = AllocationBinding::from_env()?;
    let json_mode = matches!(format, cli::ReportFormat::Json);
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    preflight_deployment_inputs(&env_config)?;
    let assembled = load_and_assemble_all(&resolved, &env_config)?;
    preflight_probe_bindings(&env_config, &resolved, &assembled.gateway)?;
    let desired_mesh = assembled.mesh;
    let mut desired = assembled.gateway;
    let mut namespace_scope = assembled.namespace_scope;
    // Plan must see the same scope/validation errors as apply would hit, so
    // the preview matches reality. Without this, a plan could print "None
    // (in sync)" for an exclusive env whose filter doesn't match ownership —
    // apply would then fail when the operator tries to act on the preview.
    enforce_exclusive_scope(&resolved, &desired)?;
    let desired_finding = namespace_scope.desired_finding(allow_empty_namespace);
    if let Some(finding) = &desired_finding {
        print_namespace_finding(finding);
    }
    // Audit security BEFORE resolving credentials. audit_security flags
    // literal (non-placeholder) credential strings as a security issue
    // ("use ${...} for secrets"). If we resolve first, placeholders are
    // replaced with real values — which, post-substitution, look like
    // literals to the auditor. Running pre-resolve keeps the audit on
    // the repo's actual committed state.
    let policy_cfg = policy::load_policies()?;
    let no_ledger = HashSet::new();
    let security_findings = diff::audit_security_with_scope(
        &desired,
        policy_cfg.as_ref(),
        match resolved.ownership.mode {
            OwnershipMode::Shared => diff::OwnershipScope::Shared {
                previously_managed: &no_ledger,
            },
            OwnershipMode::Exclusive => diff::OwnershipScope::Exclusive,
        },
    );
    // Apply's first policy gate evaluates the unresolved document; capture it
    // before resolution so the preview gates exactly as apply does.
    let unresolved_policy_findings = policy_cfg
        .as_ref()
        .map(|cfg| policy::evaluate_policies(&desired, cfg))
        .unwrap_or_default();
    // Loaded before resolution: the ledger is the evidence for the
    // retired-Consumer slot checks apply will refuse on.
    let state = StateFile::load(&resolved.name)?;
    let ledger = consumer_ledger(&resolved, &state, &allocation_binding);
    let secret_report = resolve_credentials(&mut desired, &env_config, Some(&ledger))?;
    reportln!(json_mode, "=== Environment ===");
    reportln!(
        json_mode,
        "name={}  overlay={}  namespace_filter={}  strategy={:?}  ownership={:?}",
        safe(&resolved.name),
        safe(resolved.overlay.as_deref().unwrap_or("<none>")),
        safe(resolved.namespace_filter.as_deref().unwrap_or("<all>")),
        resolved.apply_strategy,
        resolved.ownership.mode,
    );
    reportln!(json_mode, "{}", namespace_scope.text_line());
    reportln!(json_mode);

    reportln!(json_mode, "=== Validation ===");
    let val_result = validate::run_validation_for_mode(
        &desired,
        &env_config.edge_binary_path,
        &secret_report,
        &env_config.gateway_mode,
    );
    let mut validation_ok = report_plan_validation("gateway", &val_result, json_mode);
    if let Some(mesh) = &desired_mesh {
        let mesh_result = validate::run_mesh_validation(mesh, &env_config.edge_binary_path);
        validation_ok &= report_plan_validation("mesh", &mesh_result, json_mode);
    }
    reportln!(json_mode);

    // Counts only: mesh resources have no live gateway API to diff against, so
    // they never appear under "=== Changes ===". A pending retraction is
    // previewed here too — it is a real change to a live control document, and
    // a preview that stayed silent about it would be the same silence the
    // publish path used to have. Only file mode publishes (and therefore
    // retracts) the document; an api-mode apply prints its no-mesh-API notice
    // instead and touches nothing.
    let mesh_publication = match env_config.gateway_mode {
        GatewayMode::File => Some(apply::plan_mesh_publication(
            desired_mesh.as_ref(),
            &env_config.mesh_file_output_path,
            mesh_retraction_scope(
                &resolved,
                &StateFile::load(&resolved.name)?,
                &env_config.mesh_file_output_path,
            ),
        )?),
        GatewayMode::Api => None,
    };
    let mesh_retraction_preview = mesh_publication.and_then(|publication| {
        mesh_retraction_line(publication, &env_config.mesh_file_output_path, true)
    });
    if desired_mesh.is_some() || mesh_retraction_preview.is_some() {
        reportln!(json_mode, "=== Mesh ===");
        match (&desired_mesh, &mesh_retraction_preview) {
            (Some(mesh), _) => reportln!(
                json_mode,
                "mesh: {} (published to {})\n",
                safe_line(mesh_summary_line(mesh)),
                env_config.mesh_file_output_path
            ),
            (None, Some(line)) => reportln!(json_mode, "{}\n", safe_block(line)),
            (None, None) => {}
        }
    }

    if let Some(note) = fmt_resolution_note(&resolved, &secret_report) {
        reportln!(json_mode, "=== Credentials ===");
        reportln!(json_mode, "{}\n", safe_block(note));
        if let Some(note) = secret_report.unresolved_comparison_note() {
            reportln!(json_mode, "{}\n", safe_block(note));
        }
    }

    // A shrunk credential array reassigns a stored broker slot. `apply` and
    // `rotate` refuse it outright; plan prints it here and carries it into the
    // exit code, so the preview an operator reads matches what apply will do.
    let remap_blocked =
        verdict::slot_remap_blocker(&secret_report, allow_credential_slot_remap).is_some();
    if !secret_report.slot_remaps.is_empty() {
        reportln!(json_mode, "=== Credential Slot Remaps ===");
        for remap in &secret_report.slot_remaps {
            reportln!(json_mode, "  {}", safe_line(remap));
        }
        if remap_blocked {
            reportln!(
                json_mode,
                "\nThe slot reassignment(s) above block apply. Rotation replaces the value and sends it \
                 to the gateway at its current slot but does not remove the bundle key. Before \
                 shrinking or shifting a Consumer array, move surviving rotated values to their new \
                 canonical slots in the private bundle and remove vacated keys, preserving \
                 unrelated entries. Reseed plugin-config and trigger slots and retire orphaned keys from the bundle, or re-run with \
                 --allow-credential-slot-remap to accept the reassignment."
            );
        } else {
            reportln!(json_mode, "\nAccepted via --allow-credential-slot-remap.");
        }
        reportln!(json_mode);
    }

    let mut adoptions = Vec::new();
    let mut unprotected = BTreeMap::new();
    let managed = previously_managed(&resolved, &state);
    let namespaces = resolved_namespaces(&resolved, &desired, &state);
    let client = AdminClient::new_scoped(&env_config, &namespaces);
    let (diffs, breaking, unmanaged, spec_owned, actual_available, provenance_note) = match &client
    {
        Ok(c) => match load_namespace_pairs_for(c, &desired, &namespaces).await {
            Ok(mut namespace_pairs) => {
                let live_count: usize = namespace_pairs
                    .iter()
                    .map(|pair| config::gateway_resource_count(&pair.actual))
                    .sum();
                namespace_scope.set_live_count(live_count);
                if namespace_scope.filter.is_some() && live_count == 0 {
                    if let Ok(listed) = c.list_namespaces().await {
                        namespace_scope.set_live_namespaces(listed);
                    }
                }
                let cached = cached_namespace_names(&namespace_pairs);
                if cached.is_empty() {
                    let (pending, candidates) =
                        ownership_preview(&namespace_pairs, &state, &resolved.apply_strategy)?;
                    adoptions = candidates;
                    for pair in &mut namespace_pairs {
                        diff::mask_indeterminate_secret_values(
                            &desired,
                            &mut pair.actual,
                            &secret_report,
                        );
                        diff::align_verified_basicauth_bindings(
                            &desired,
                            &mut pair.actual,
                            &state.basicauth_bindings,
                        );
                    }
                    let (mut d, b, u, s) = compute_namespace_diffs(
                        &namespace_pairs,
                        managed.as_ref(),
                        diff::DiffOptions::default(),
                        policy_cfg.as_ref(),
                    )?;
                    let pending = apply::dedupe_pending_assertions(&d, pending);
                    d.extend(pending);
                    unprotected = unprotected_transitions(
                        &env_config,
                        &resolved,
                        &namespace_pairs,
                        &d,
                        policy_cfg.as_ref(),
                    );
                    (d, b, u, s, true, None)
                } else {
                    (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        false,
                        Some(format!(
                            "Live comparison skipped: cached backup data was served for namespace(s) {}. API-spec ownership is unknown until the gateway configuration database recovers.",
                            safe(cached.join(", "))
                        )),
                    )
                }
            }
            Err(e @ gitforgeops::error::Error::BackupNamespace(_))
            | Err(e @ gitforgeops::error::Error::DuplicateLiveResource(_)) => return Err(e.into()),
            Err(e) => {
                eoutln!("Could not fetch live config: {}", safe_block(e));
                (Vec::new(), Vec::new(), Vec::new(), Vec::new(), false, None)
            }
        },
        Err(e) => {
            eoutln!("Could not create API client: {}", safe_block(e));
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), false, None)
        }
    };

    let diffs = apply::order_incremental_diffs(diffs, &desired);
    let plugin_attach_notice =
        apply::incremental_plugin_attach_notice(&resolved.apply_strategy, &diffs, &desired);
    let consumer_rename_notice =
        apply::incremental_consumer_rename_notice(&resolved.apply_strategy, &diffs);
    let foreign_deletion_notice = apply::foreign_provisioned_deletion_notice(&diffs);

    if let Some(note) = &provenance_note {
        reportln!(json_mode, "=== Live Data Provenance ===");
        reportln!(json_mode, "WARNING: {}\n", safe_block(note));
    }

    let live_warning = namespace_scope.live_warning();
    if let Some(warning) = &live_warning {
        print_live_filter_warning(warning);
    }
    if namespace_scope.live_count.is_some() {
        reportln!(json_mode, "{}", namespace_scope.text_line());
    }
    if desired_finding.is_some() || live_warning.is_some() {
        reportln!(json_mode, "=== Namespace Filter ===");
        if let Some(finding) = &desired_finding {
            reportln!(
                json_mode,
                "  [{}] {}",
                finding.severity_label(),
                safe_block(&finding.message)
            );
        }
        if let Some(warning) = &live_warning {
            reportln!(json_mode, "  [warning] {}", safe_block(warning));
        }
        reportln!(json_mode);
    }

    reportln!(json_mode, "=== Changes ===");
    if !actual_available {
        reportln!(json_mode, "SKIPPED (no live config available)\n");
    } else if diffs.is_empty() && adoptions.is_empty() {
        reportln!(json_mode, "None (in sync)\n");
    } else {
        for d in &diffs {
            let action = match d.action {
                diff::DiffAction::Add => "ADD",
                diff::DiffAction::Modify => "MODIFY",
                diff::DiffAction::Delete => "DELETE",
            };
            reportln!(
                json_mode,
                "{}",
                apply::attributed_line(
                    &format!("  {} {} {}", action, safe(&d.kind), safe(&d.id)),
                    d
                )
            );
        }
        reportln!(json_mode);
    }

    if !adoptions.is_empty() {
        reportln!(json_mode, "{}", apply::ADOPTION_PREVIEW_NOTICE);
        for candidate in &adoptions {
            reportln!(
                json_mode,
                "  ADOPT {} {} ({})",
                safe(&candidate.kind),
                safe(&candidate.id),
                safe(&candidate.namespace)
            );
        }
        reportln!(json_mode);
    }

    reportln!(
        json_mode,
        "{}",
        gitforgeops::verdict::CONDITIONAL_APPLY_NOTICE
    );
    if let Some(note) = &foreign_deletion_notice {
        reportln!(json_mode, "{}\n", safe_block(note));
    }
    if let Some(note) = apply::incremental_prune_notice(&resolved.apply_strategy, &diffs) {
        reportln!(json_mode, "{}\n", safe_block(note));
    }
    if let Some(note) = plugin_attach_notice {
        reportln!(json_mode, "{}\n", safe_block(note));
    }
    if let Some(note) = consumer_rename_notice {
        reportln!(json_mode, "{}\n", safe_block(note));
    }

    if !unmanaged.is_empty() && resolved.ownership.drift_report {
        reportln!(json_mode, "=== Unmanaged Resources ===");
        reportln!(
            json_mode,
            "(mode={:?}; these exist on the gateway but were never managed by this repo)",
            resolved.ownership.mode
        );
        for u in &unmanaged {
            reportln!(
                json_mode,
                "  {} {} ({})",
                safe(&u.kind),
                safe(&u.id),
                safe(&u.namespace)
            );
        }
        reportln!(json_mode);
    }

    print_spec_owned_report(&spec_owned, json_mode);

    if !breaking.is_empty() {
        reportln!(json_mode, "=== Breaking Changes ===");
        for bc in &breaking {
            reportln!(
                json_mode,
                "  {} {}: {}",
                safe(&bc.kind),
                safe(&bc.id),
                safe_line(&bc.reason)
            );
        }
        reportln!(json_mode);
    }

    let bp_findings = diff::check_best_practices(&desired);

    // Policy findings are evaluated before they are printed, because the
    // override decision they are printed *with* is the same one that decides
    // whether they block. `apply` resolves that override once and shares it
    // between the two fail-closed reporters; plan does the same so a preview
    // and the post-merge apply cannot disagree. Apply gates the unresolved
    // document and, in api mode, the resolved one with the override limited
    // to unresolved findings; `preview_policy_findings` shows both gates.
    let resolved_policy_findings = (env_config.gateway_mode == GatewayMode::Api).then(|| {
        policy_cfg
            .as_ref()
            .map(|cfg| policy::evaluate_policies(&desired, cfg))
            .unwrap_or_default()
    });
    let (mut policy_findings, _) = policy::github_override::preview_policy_findings(
        &unresolved_policy_findings,
        resolved_policy_findings.as_deref(),
        None,
    );
    let mut resolution_only_uncovered = 0;
    let security_overridable = verdict::security_blocker(&security_findings, false).is_some();
    let policy_overridable = policy_findings.iter().any(|f| f.is_blocking());
    let mut security_overridden = false;
    let mut override_note: Option<String> = None;
    if security_overridable || policy_overridable {
        let override_cfg = policy_cfg
            .as_ref()
            .map(|cfg| cfg.overrides.clone())
            .unwrap_or_default();
        match policy::github_override::resolve_override_pr(&env_config).await? {
            policy::github_override::OverridePr::Pr(pr) => {
                match policy::check_override(&env_config, &override_cfg, pr).await {
                    Ok(decision) => {
                        (policy_findings, resolution_only_uncovered) =
                            policy::github_override::preview_policy_findings(
                                &unresolved_policy_findings,
                                resolved_policy_findings.as_deref(),
                                Some(&decision),
                            );
                        security_overridden =
                            matches!(decision, policy::OverrideDecision::Active(_));
                        override_note =
                            Some(policy::github_override::plan_override_note(&decision));
                    }
                    // Fail closed. An override that could not be verified is not
                    // an override, and turning an unreachable GitHub API into a
                    // clean plan is exactly the drift this verdict exists to
                    // prevent.
                    Err(e) => {
                        override_note = Some(format!(
                            "Override could not be evaluated ({e}); every blocking finding stands."
                        ));
                    }
                }
            }
            policy::github_override::OverridePr::None { reason } => {
                override_note = Some(policy::github_override::no_pr_override_note(&reason));
            }
        }
    }

    // security_findings was computed pre-resolve above; reuse it here.
    let security_gate = verdict::security_blocker(&security_findings, security_overridden);
    if !security_findings.is_empty() {
        reportln!(json_mode, "=== Security Findings ===");
        for sf in &security_findings {
            reportln!(
                json_mode,
                "  [{}] {} {}: {}",
                safe(&sf.severity),
                safe(&sf.kind),
                safe(&sf.id),
                safe_line(&sf.message)
            );
        }
        if let Some(gate) = security_gate {
            // Same set `apply` refuses on, so the preview and the post-merge
            // apply cannot disagree about whether this repo is applyable.
            reportln!(
                json_mode,
                "\n{} error-severity finding(s) block apply. Consumer credentials belong in the \
                 broker as ${{gh-env-secret:...}} placeholders; a literal value in repository YAML \
                 is a committed secret. Identities (an mtls_auth identity) are not secrets and \
                 are not reported here.",
                gate.count
            );
        }
        reportln!(json_mode);
    }

    if !bp_findings.is_empty() {
        reportln!(json_mode, "=== Best Practice Recommendations ===");
        for bp in &bp_findings {
            reportln!(
                json_mode,
                "  {} {}: {}",
                safe(&bp.kind),
                safe(&bp.id),
                safe_line(&bp.message)
            );
        }
        reportln!(json_mode);
    }

    if !policy_findings.is_empty() {
        reportln!(json_mode, "=== Policy Violations ===");
        for pf in &policy_findings {
            let overridden = match &pf.overridden_by {
                Some(by) => format!(" (overridden by @{})", safe(by)),
                None => String::new(),
            };
            reportln!(
                json_mode,
                "  [{}] {}: {} {} ({}): {}{}",
                pf.severity.as_str(),
                safe(&pf.rule_id),
                safe(&pf.kind),
                safe(&pf.id),
                safe(&pf.namespace),
                safe_line(&pf.message),
                overridden
            );
        }
        if resolution_only_uncovered > 0 {
            reportln!(
                json_mode,
                "  {resolution_only_uncovered} blocking finding(s) {}.",
                policy::github_override::RESOLUTION_ONLY_REMEDIATION
            );
        }
        reportln!(json_mode);
    }

    if let Some(note) = &override_note {
        reportln!(json_mode, "=== Override ===");
        reportln!(json_mode, "{}\n", safe_block(note));
    }

    // Plan's exit code is the preview's verdict: non-zero for everything that
    // would stop `apply` and is decidable without a gateway, plus ownership
    // conflicts and unprotected transitions proven by the authoritative live
    // comparison above. One shared computation with `apply` (see `gitforgeops::verdict`) so the two cannot
    // drift — a plan that exits 0 for a repository apply deterministically
    // refuses is the failure mode this replaces. Every blocker has already
    // been printed in full above; the summary names the classes so a CI log
    // says why the process failed without being re-read from the top.
    let blockers = verdict::apply_blockers(ApplyGateInputs {
        validation_ok,
        security_findings: &security_findings,
        security_overridden,
        policy_findings: &policy_findings,
        secret_report: &secret_report,
        allow_credential_slot_remap,
        provisioner_token_present: env_config.github_provisioner_token.is_some(),
        github_repository_present: env_config.github_repository.is_some(),
        file_publication_narrowed: file_publication_narrowed(
            &env_config,
            &resolved,
            &namespace_scope,
        ),
        // `preflight_deployment_inputs` already refused both before assembly.
        publication_paths_collide: false,
        smoke_checks_invalid: false,
        probe_allowlist_invalid: false,
    });
    let offline_summary = verdict::blocker_summary(&blockers);
    let conflict_namespaces: std::collections::BTreeSet<&str> = spec_owned
        .iter()
        .filter(|resource| actual_available && resource.is_conflict())
        .map(|resource| resource.namespace.as_str())
        .collect();
    if json_mode {
        print_or_collect_scope_json(
            true,
            &namespace_scope,
            desired_finding.as_ref(),
            serde_json::json!({
                "live_filter_warning": live_warning,
                "plugin_attach_notice": plugin_attach_notice,
                "consumer_rename_notice": consumer_rename_notice,
                "foreign_provisioned_deletion_notice": foreign_deletion_notice,
                "foreign_provisioned_deletions": apply::foreign_provisioned_deletions_json(&diffs),
                "conditional_apply_notice": verdict::CONDITIONAL_APPLY_NOTICE,
                "unprotected_transitions": unprotected,
                "apply_blocked": offline_summary.is_some()
                    || !conflict_namespaces.is_empty()
                    || !unprotected.is_empty()
                    || desired_finding.as_ref().is_some_and(|finding| finding.is_error()),
            }),
        );
    }

    let empty_namespace_error = desired_finding
        .as_ref()
        .is_some_and(|finding| finding.is_error());
    if offline_summary.is_some()
        || !conflict_namespaces.is_empty()
        || !unprotected.is_empty()
        || empty_namespace_error
    {
        reportln!(json_mode, "=== Apply Blockers ===");
        for blocker in &blockers {
            reportln!(json_mode, "  {}", safe_block(blocker.summary()));
        }
        if !conflict_namespaces.is_empty() {
            reportln!(
                json_mode,
                "  API-spec ownership conflicts block apply in namespace(s): {}. Remove the competing repository declarations or reconcile ownership with the API spec.",
                safe(
                    conflict_namespaces
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            );
        }
        for (namespace, writes) in &unprotected {
            reportln!(
                json_mode,
                "  Incremental apply would leave proxies unprotected between two writes in namespace {}: {}. {}.",
                safe(namespace),
                safe_line(writes),
                apply::COVERAGE_GAP_REMEDY
            );
        }
        if empty_namespace_error {
            reportln!(
                json_mode,
                "  empty-namespace-filter (1): namespace filter selected 0 desired resources while the on-disk tree is non-empty; pass --allow-empty-namespace to continue (exit {})",
                config::EMPTY_NAMESPACE_EXIT_CODE
            );
        }
        if let Some(summary) = offline_summary {
            reportln!(json_mode, "\n{}", safe_block(summary));
        }
        process::exit(1);
    }

    Ok(())
}

async fn cmd_apply(
    auto_approve: bool,
    allow_large_prune: bool,
    confirm_api_spec_deletion: bool,
    explicit_env: Option<&str>,
    resolve_options: secrets::ResolveOptions<'_>,
    allow_empty_namespace: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    // The finalized-bundle handoff describes this apply and nothing older.
    // Clear it before anything else, so a run that stops early leaves no file
    // for a later `verify` step to mistake for this deployment's credentials.
    let credential_handoff = secrets::credential_handoff_destination(
        env_config.creds_bundle_json_output_file.as_deref(),
        env_config.creds_bundle_json_file.as_deref(),
    )?;
    if let Some(path) = &credential_handoff {
        secrets::remove_bundle_handoff(path)?;
    }
    // The credential recipient and allocation revision, resolved once for the
    // ledger, delivery and the journal. A set-but-blank or malformed
    // recipient is refused here, before any state, bundle, gateway or GitHub
    // access, rather than read as "no recipient".
    let allocation_binding = AllocationBinding::from_env()?;
    // The PR number routes override evaluation and the credential delivery
    // comment. Refuse a malformed one here, before allocation, so delivery
    // never has to choose between a wrong PR and a stranded secret.
    policy::github_override::pr_number_from_env()?;
    let assembled = load_and_assemble_all(&resolved, &env_config)?;

    // The same empty-filter refusal `validate`, `plan` and `diff` apply. In file
    // mode a mistyped filter would otherwise publish an empty gateway document.
    if let Some(finding) = assembled
        .namespace_scope
        .desired_finding(allow_empty_namespace)
    {
        print_namespace_finding(&finding);
        if finding.is_error() {
            return Err(format!("Refusing to apply: {}", finding.message).into());
        }
    }
    // A file-mode document is document-wide: an ad-hoc filter would publish a
    // subset over the whole gateway file. Checked before the state lock, the
    // bundle read and validation, like every other offline refusal.
    if let Some(blocker) = verdict::narrowed_file_publication_blocker(file_publication_narrowed(
        &env_config,
        &resolved,
        &assembled.namespace_scope,
    )) {
        return Err(format!("Refusing to apply: {}", blocker.summary()).into());
    }
    if let Err(error) = preflight_deployment_inputs(&env_config) {
        return Err(format!("Refusing to apply: {error}").into());
    }
    if let Err(error) = preflight_probe_bindings(&env_config, &resolved, &assembled.gateway) {
        return Err(format!("Refusing to apply: {error}").into());
    }
    let desired_mesh = assembled.mesh;
    let mut desired = assembled.gateway;

    // Exclusive ownership: enforce namespace scope before anything else so the
    // operator fails fast on a misconfigured resource, not deep in apply.
    enforce_exclusive_scope(&resolved, &desired)?;

    // Literal consumer credentials block apply; they are not an advisory.
    //
    // The audit must see the UNRESOLVED document. `check_literal_credentials`
    // calls any credential string that is not a `${gh-env-secret:...}`
    // placeholder a committed secret, so auditing after resolution would flag
    // every correctly brokered value and miss nothing else. Running it here —
    // before the state lock, before the credential bundle is read, and before
    // any gateway call, health preflight, credential allocation or file
    // publish — is what makes it impossible for an apply to publish a secret
    // that was committed to the repository.
    let policy_cfg = policy::load_policies()?;
    let no_ledger = HashSet::new();
    let security_findings = diff::audit_security_with_scope(
        &desired,
        policy_cfg.as_ref(),
        match resolved.ownership.mode {
            OwnershipMode::Shared => diff::OwnershipScope::Shared {
                previously_managed: &no_ledger,
            },
            OwnershipMode::Exclusive => diff::OwnershipScope::Exclusive,
        },
    );
    print_security_findings(&security_findings);
    // The same predicate `plan` previews with. `apply` evaluates the override
    // separately below (it needs the approver's name for the state ledger), so
    // this asks the pre-override question.
    let security_gate = verdict::security_blocker(&security_findings, false);
    let security_blocked = security_gate.is_some();

    // One override decision serves both fail-closed reporters: the same PR
    // label, added by the same sufficiently-permissioned account, clears the
    // security audit and the policy rules. Resolved once so apply makes at
    // most one round trip, and only when something could actually be
    // overridden.
    let override_cfg = policy_cfg
        .as_ref()
        .map(|cfg| cfg.overrides.clone())
        .unwrap_or_default();
    let override_decision = if security_blocked || policy_cfg.is_some() {
        // No PR is an inactive override that says why, so both refusals
        // below print the reason with the CI/PR-only note.
        match policy::github_override::resolve_override_pr(&env_config).await? {
            policy::github_override::OverridePr::Pr(pr) => {
                Some(policy::check_override(&env_config, &override_cfg, pr).await?)
            }
            policy::github_override::OverridePr::None { reason } => {
                Some(policy::OverrideDecision::inactive(
                    &policy::github_override::no_pr_override_note(&reason),
                ))
            }
        }
    } else {
        None
    };
    // The one source every override consumer below reads: the gates clear
    // findings only for a verified override, and the audit rows are written
    // from the same evidence.
    let verified_override = override_decision
        .as_ref()
        .and_then(policy::OverrideDecision::verified);

    // Overridden rule ids are captured as they are cleared and written into
    // state after apply, so an audit can see which blocking findings were
    // bypassed and by whom.
    let mut overridden_for_audit: Vec<String> = Vec::new();

    if let Some(gate) = security_gate {
        let blocker_count = gate.count;
        match verified_override {
            Some(verified) => {
                eoutln!(
                    "{blocker_count} error-severity security finding(s) overridden by @{}; continuing.",
                    safe(&verified.approver)
                );
                overridden_for_audit.push(SECURITY_AUDIT_RULE_ID.to_string());
            }
            None => {
                eoutln!(
                    "Refusing to apply: {blocker_count} error-severity security finding(s) listed above. \
                     Consumer credentials belong in the broker as ${{gh-env-secret:...}} placeholders; a literal \
                     value in repository YAML is a committed secret and applying it publishes it to the gateway. \
                     To override, add the '{}' label and submit its revision-bound override review from an account with '{}' permission.",
                    safe(&override_cfg.require_label),
                    safe(&override_cfg.required_permission)
                );
                match &override_decision {
                    Some(policy::OverrideDecision::Inactive { reason }) => {
                        eoutln!("(override inactive: {})", safe_block(reason))
                    }
                    Some(policy::OverrideDecision::Active(_)) => {}
                    None => {
                        eoutln!("({})", policy::github_override::NO_PR_OVERRIDE_NOTE)
                    }
                }
                return Err("unresolved security findings".into());
            }
        }
    }

    // Policy enforcement, sharing the override decision resolved before the
    // security gate. Evaluated on the unresolved document, as the security
    // audit sees it, and refused here, before the state lock, the credential
    // bundle read, secret resolution, validation, credential allocation or
    // any gateway write or file publish. Overridden rule_ids are captured here
    // and written into state after a successful apply so audits can see which
    // blocking findings were bypassed by whom.
    // The pre-resolution findings are what `plan` and `review` showed, so they
    // are the only findings an override review could have seen. The api-mode
    // re-check after credential resolution limits the override to them.
    let mut reviewed_policy_findings: Vec<policy::PolicyFinding> = Vec::new();
    if let Some(policy_cfg) = &policy_cfg {
        let mut findings = policy::evaluate_policies(&desired, policy_cfg);
        reviewed_policy_findings = findings.clone();
        if let Some(d) = &override_decision {
            policy::github_override::apply_override(&mut findings, d);
        }

        for f in &findings {
            if f.overridden_by.is_some() {
                overridden_for_audit.push(f.rule_id.clone());
            }
        }

        // Post-override findings, which is exactly what
        // `verdict::policy_blocker` expects and what `plan` feeds it.
        if let Some(message) =
            refuse_policy_violations(&findings, "", override_decision.as_ref(), None)
        {
            eout!("{message}");
            return Err("unresolved policy violations".into());
        }
    }

    let _state_lock = StateFile::lock(&resolved.name)?;
    let mut state = StateFile::load(&resolved.name)?;

    // First resolve: classify placeholders with the current bundle.
    //
    // In file mode we MUST NOT mutate `desired`: the file-mode branch below
    // serializes `desired` to a committed-to-repo YAML, and replacing
    // placeholders with real bundle values here would leak credentials into
    // the committed artifact. `report_secrets_with_mode_and_options` walks and classifies without
    // touching `cfg`.
    //
    // In api mode we want the mutation: apply_api pushes `desired` to the
    // gateway, which needs real values for already-allocated slots. The
    // allocator fills in first-apply gaps (generate or rotate with no
    // existing value) afterward; rotation of an already-allocated slot is
    // an explicit `gitforgeops rotate` operation, not something apply does.
    let (_merged, mut per_shard) = load_credential_bundles(&env_config)?;
    let mut shard_count = state.credential_shard_count.max(1);
    let initial_bundle = secrets::merge_bundles(&per_shard);
    // Only this first resolve consults the ledger. The re-resolve after
    // allocation sees this run's own new values for Consumers the ledger does
    // not record yet, which are not revived slots.
    let ledger = consumer_ledger(&resolved, &state, &allocation_binding);
    let initial_options = resolve_options.with_consumer_ledger(&ledger);
    let secret_report = match env_config.gateway_mode {
        GatewayMode::File => secrets::report_secrets_with_mode_and_options(
            &desired,
            &initial_bundle,
            GatewayMode::File,
            initial_options,
        )?,
        GatewayMode::Api => {
            secrets::resolve_secrets_with_options(&mut desired, &initial_bundle, initial_options)?
        }
    };

    // Config-string policy checks also need to see resolved values. Keep the
    // early unresolved-document gate above, then recheck API mode after secret
    // resolution so substitution cannot make a blocking finding disappear.
    // The override covers only findings also present before resolution: a
    // blocking finding that appears only here was never shown by plan or
    // review, so no override review could have accepted it.
    if env_config.gateway_mode == GatewayMode::Api {
        if let Some(policy_cfg) = &policy_cfg {
            let mut findings = policy::evaluate_policies(&desired, policy_cfg);
            let scrubber =
                secrets::SecretScrubber::from_gateway_config_with_report(&desired, &secret_report);
            if let Some(message) = refuse_post_resolution_policy_violations(
                &mut findings,
                &reviewed_policy_findings,
                override_decision.as_ref(),
                Some(&scrubber),
            ) {
                eout!("{message}");
                return Err("unresolved policy violations".into());
            }
            for finding in &findings {
                if finding.overridden_by.is_some()
                    && !overridden_for_audit.contains(&finding.rule_id)
                {
                    overridden_for_audit.push(finding.rule_id.clone());
                }
            }
        }
    }

    // Missing required credentials → fail fast before we touch the gateway.
    // `plan` reports this class through the same predicate, so a repository
    // that plans clean cannot refuse here.
    if verdict::required_credentials_blocker(&secret_report).is_some() {
        let missing = secret_report.missing_required();
        eoutln!(
            "Refusing to apply: {} required credential slot(s) have no value:",
            missing.len()
        );
        for m in missing {
            eoutln!("  {}", safe(&m.slot));
        }
        return Err("required credential slots are missing".into());
    }

    let val_result = match env_config.gateway_mode {
        GatewayMode::File => validate::run_validation(&desired, &env_config.edge_binary_path),
        GatewayMode::Api => validate::run_validation_for_admin_api(
            &desired,
            &env_config.edge_binary_path,
            &secret_report,
        ),
    }?;
    if verdict::validation_blocker(val_result.success).is_some() {
        let formatted = validate::format_result(&val_result, validate::OutputFormat::Text);
        eout!("{}", formatted);
        eoutln!("Refusing to apply because validation failed.");
        return Err("validation failed".into());
    }

    // The mesh document is published by the file-mode arm below, so it must
    // clear the same gate the gateway document does. Checked here, before any
    // credential allocation or gateway write, so a bad mesh document cannot
    // half-apply an environment.
    if let Some(mesh) = &desired_mesh {
        let mesh_result = validate::run_mesh_validation(mesh, &env_config.edge_binary_path)?;
        if verdict::validation_blocker(mesh_result.success).is_some() {
            let formatted = validate::format_result(&mesh_result, validate::OutputFormat::Text);
            eout!("{}", formatted);
            eoutln!("Refusing to apply because mesh validation failed.");
            return Err("mesh validation failed".into());
        }
        if matches!(env_config.gateway_mode, GatewayMode::Api) {
            // There is no mesh admin API — no push endpoint, no `mesh`
            // section on /backup or /restore. Say so rather than letting an
            // api-mode apply look like it delivered the mesh document.
            eoutln!(
                "Notice: {} mesh fragment(s) assembled, but FERRUM_GATEWAY_MODE=api has no mesh push path (ferrum-edge exposes no mesh admin API). Run `gitforgeops export` or a file-mode apply to publish {} for mesh nodes.",
                safe_line(mesh_summary_line(mesh)),
                env_config.mesh_file_output_path
            );
        }
    }

    let is_first_apply = StateFile::is_first_apply(&resolved.name)?;
    if is_first_apply && matches!(resolved.ownership.mode, OwnershipMode::Shared) {
        eoutln!(
            "Notice: first apply for environment '{}' in shared mode. Resources on the gateway but not in this repo will be treated as unmanaged and left alone.",
            safe(&resolved.name)
        );
    }

    let namespaces = resolved_namespaces(&resolved, &desired, &state);

    // Stash partial-failure errors from apply_api so state.record/save runs
    // BEFORE we propagate. In shared ownership this is critical: if some
    // resources were created/updated successfully and we exit on error
    // without recording, those resources lose their managed flag, the next
    // apply classifies them as unmanaged, and future removals stop being
    // pruned. See apply_api comments — per-resource errors are aggregated
    // (record-and-continue) rather than aborting the batch, precisely so
    // partial successes can be observed.
    let mut deferred_apply_error: Option<gitforgeops::error::Error> = None;

    // Per-op success records from apply_api. cmd_apply uses these to update
    // state.resources INCREMENTALLY (only for ops that actually landed),
    // not by full-replace from `desired`. The full-replace approach drops
    // failed-Delete keys from state — in shared mode that orphans the
    // resource (next diff classifies it as unmanaged, no more delete
    // retries). File mode leaves these empty, and the file-mode state path
    // below stamps everything from `desired` as managed (no per-op concept
    // — the file write is atomic, success means everything's recorded).
    let mut successful_ops: Vec<apply::AppliedOp> = Vec::new();
    // Declared rows that already matched the gateway exactly and were claimed
    // into the ledger by this run. Recorded exactly like a successful op — the
    // whole point is that they become managed — but kept separate so the
    // summary can say how many rows the repo took ownership of without
    // changing anything.
    let mut adopted_ops: Vec<apply::AppliedOp> = Vec::new();
    let mut fully_replaced: Vec<String> = Vec::new();
    let mut verified_basicauth_bindings: BTreeMap<(String, String), Option<Vec<String>>> =
        BTreeMap::new();

    // Set by the file-mode arm below: mesh is file-only, and an api-mode
    // apply neither publishes nor retracts the document.
    let mut mesh_publication: Option<apply::MeshPublication> = None;
    match env_config.gateway_mode {
        GatewayMode::Api => {
            // The shared repository-load boundary already rejected
            // `api_spec_id`; repeat the invariant here for defense in depth
            // before any API-side effect. The API target also enforces it for
            // library callers.
            apply::validate_no_desired_spec_tags(&desired)?;
            let client = AdminClient::new_scoped(&env_config, &namespaces)?;

            // The preview must be computed with the same options the apply
            // will run under, or it describes a different run: with
            // `--confirm-api-spec-deletion` the spec-owned prunes are real
            // DELETEs, and leaving them out of the preview asked the operator
            // to approve a change set that understated what would happen.
            let diff_options = diff::DiffOptions {
                prune_spec_owned: confirm_api_spec_deletion,
            };

            if !auto_approve {
                let managed = previously_managed(&resolved, &state);
                let mut namespace_pairs =
                    load_namespace_pairs_for(&client, &desired, &namespaces).await?;
                if let Some(message) = apply::stale_view_block(client.served_from_cache()) {
                    return Err(gitforgeops::error::Error::StaleGatewayView(message).into());
                }
                for pair in &mut namespace_pairs {
                    diff::align_verified_basicauth_bindings(
                        &desired,
                        &mut pair.actual,
                        &state.basicauth_bindings,
                    );
                }
                let (mut diffs, _, unmanaged, spec_owned) = compute_namespace_diffs(
                    &namespace_pairs,
                    managed.as_ref(),
                    diff_options,
                    policy_cfg.as_ref(),
                )?;
                let (pending, adoptions) =
                    ownership_preview(&namespace_pairs, &state, &resolved.apply_strategy)?;
                let pending = apply::dedupe_pending_assertions(&diffs, pending);
                diffs.extend(pending);
                let diffs = apply::order_incremental_diffs(diffs, &desired);

                // The per-namespace refusals the apply would report, from the
                // same preparation it runs. A run-wide preparation error is
                // shown rather than returned, so the rest of the preview is
                // still printed.
                let mut preview_actuals = BTreeMap::new();
                let mut preview_extras = BTreeMap::new();
                for pair in namespace_pairs {
                    preview_actuals.insert(pair.namespace.clone(), pair.actual);
                    preview_extras.insert(pair.namespace, pair.extras);
                }
                let refusal = apply::apply_blocked_namespaces(
                    &desired,
                    &client,
                    &namespaces,
                    match managed.as_ref() {
                        Some(previously_managed) => {
                            diff::OwnershipScope::Shared { previously_managed }
                        }
                        None => diff::OwnershipScope::Exclusive,
                    },
                    Some(&preview_actuals),
                    Some(&preview_extras),
                    &apply::ApplyOptions {
                        strategy: resolved.apply_strategy.clone(),
                        pending_create_assertions: state.pending_creates.clone(),
                        managed_ledger: ledger_keys(&state),
                        confirm_api_spec_deletion,
                        refused_namespaces: apply::BlockedNamespaces::new(),
                        authenticators: policy::config::effective_auth_allowlist(
                            policy_cfg.as_ref(),
                        ),
                    },
                )
                .await;
                let (blocked, preparation_error) = match refusal {
                    Ok(blocked) => (blocked, None),
                    Err(error) => (apply::BlockedNamespaces::new(), Some(error)),
                };
                let refused = blocked.keys().map(String::as_str);
                let allocatable = secret_report.without_namespaces(refused);
                // A refused namespace is listed once, under REFUSE with its
                // reason. Nothing in it would be applied, so its changes,
                // adoptions and spec-owned rows stay out of the lists above.
                let applies = |namespace: &str| !blocked.contains_key(namespace);
                let diffs: Vec<_> = diffs
                    .into_iter()
                    .filter(|d| applies(d.namespace.as_str()))
                    .collect();
                let adoptions: Vec<_> = adoptions
                    .into_iter()
                    .filter(|candidate| applies(candidate.namespace.as_str()))
                    .collect();
                let spec_owned: Vec<_> = spec_owned
                    .into_iter()
                    .filter(|resource| applies(resource.namespace.as_str()))
                    .collect();

                if diffs.is_empty()
                    && unmanaged.is_empty()
                    && adoptions.is_empty()
                    && !spec_owned_blocks_sync(&spec_owned)
                    && blocked.is_empty()
                    && preparation_error.is_none()
                    && allocatable.needs_allocation().is_empty()
                {
                    // Informational spec-owned rows are reported but do not
                    // manufacture a change to approve.
                    print_spec_owned(&spec_owned);
                    outln!("No changes to apply.");
                    return Ok(());
                }
                outln!("Will apply {} change(s):", diffs.len());
                outln!("{}", gitforgeops::verdict::CONDITIONAL_APPLY_NOTICE);
                if let Some(note) = apply::incremental_plugin_attach_notice(
                    &resolved.apply_strategy,
                    &diffs,
                    &desired,
                ) {
                    outln!("{}", safe_block(note));
                }
                if let Some(note) =
                    apply::incremental_consumer_rename_notice(&resolved.apply_strategy, &diffs)
                {
                    outln!("{}", safe_block(note));
                }
                for d in &diffs {
                    let action = match d.action {
                        diff::DiffAction::Add => "ADD",
                        diff::DiffAction::Modify => "MODIFY",
                        diff::DiffAction::Delete => "DELETE",
                    };
                    outln!(
                        "{}",
                        apply::attributed_line(
                            &format!("  {} {} {}", action, safe(&d.kind), safe(&d.id)),
                            d
                        )
                    );
                }
                if let Some(note) = apply::foreign_provisioned_deletion_notice(&diffs) {
                    outln!("{}", safe_block(note));
                }
                if let Some(note) =
                    apply::incremental_prune_notice(&resolved.apply_strategy, &diffs)
                {
                    outln!("{}", safe_block(note));
                }
                if !adoptions.is_empty() {
                    outln!(
                        "\n{} already-matching resource(s) would be adopted into the ownership ledger:",
                        adoptions.len()
                    );
                    outln!("{}", apply::ADOPTION_PREVIEW_NOTICE);
                    for candidate in &adoptions {
                        outln!("  ADOPT {} {}", safe(&candidate.kind), safe(&candidate.id));
                    }
                }
                if !unmanaged.is_empty() {
                    outln!(
                        "\n{} unmanaged resource(s) on gateway (not touched in shared mode).",
                        unmanaged.len()
                    );
                }
                if !spec_owned.is_empty() {
                    outln!();
                    print_spec_owned(&spec_owned);
                }
                if !blocked.is_empty() {
                    outln!(
                        "\n{} namespace(s) would be refused; nothing in them would be written and \
                         no credential would be allocated for them:",
                        blocked.len()
                    );
                    for (namespace, reason) in &blocked {
                        outln!("  REFUSE [{}] {}", safe(namespace), safe_line(reason));
                    }
                }
                if let Some(error) = &preparation_error {
                    outln!(
                        "\nApply would stop before any write: {}",
                        safe_line(error.to_string())
                    );
                }
                let pending_creds = allocatable.needs_allocation();
                if !pending_creds.is_empty() {
                    outln!(
                        "\n{} credential slot(s) would be allocated on apply:",
                        pending_creds.len()
                    );
                    for r in pending_creds {
                        outln!("  [new] {}", safe(&r.slot));
                    }
                }
                outln!("\nNothing was applied. Use --auto-approve to apply.");
                return Ok(());
            }

            // Large-prune safety check runs BEFORE allocation. The check
            // inspects the diff against the placeholder-containing desired
            // (allocation would only replace string values, not change which
            // resources exist), so pruning behavior is unaffected. Placing
            // allocation after this gate means a blocked apply leaves GitHub
            // env secrets untouched — otherwise we'd burn a generated value
            // that the gateway never receives.
            let mut namespace_pairs = Vec::new();
            let planned_managed = previously_managed(&resolved, &state);
            let scope = match planned_managed.as_ref() {
                Some(previously_managed) => diff::OwnershipScope::Shared { previously_managed },
                None => diff::OwnershipScope::Exclusive,
            };
            let evidence_options = apply::ApplyOptions {
                strategy: resolved.apply_strategy.clone(),
                pending_create_assertions: state.pending_creates.clone(),
                managed_ledger: ledger_keys(&state),
                confirm_api_spec_deletion,
                refused_namespaces: apply::BlockedNamespaces::new(),
                authenticators: policy::config::effective_auth_allowlist(policy_cfg.as_ref()),
            };
            for namespace in &namespaces {
                let mut snapshot =
                    if matches!(resolved.apply_strategy, config::ApplyStrategy::FullReplace) {
                        client.get_conditional_backup(namespace).await?
                    } else {
                        client.get_backup_snapshot_for_mutation(namespace).await?
                    };
                let mut diff_actual = snapshot.config.clone();
                diff::align_verified_basicauth_bindings(
                    &desired,
                    &mut diff_actual,
                    &state.basicauth_bindings,
                );
                if matches!(resolved.apply_strategy, config::ApplyStrategy::Incremental) {
                    let targets = apply::api_target::consumer_evidence_targets(
                        &desired,
                        &diff_actual,
                        namespace,
                        scope,
                        &evidence_options,
                    )?;
                    // Capture evidence against the unmodified archival snapshot so
                    // sibling edits on a Consumer with a verified Basic password
                    // never trip StalePlan.
                    client
                        .capture_consumer_evidence(&mut snapshot, namespace, &targets)
                        .await?;
                }
                namespace_pairs.push(NamespaceSnapshot {
                    namespace: namespace.clone(),
                    desired: config::filter_config_by_namespace(&desired, namespace),
                    actual: diff_actual,
                    extras: snapshot.extras,
                    cached: snapshot.cached,
                });
            }
            if let Some(message) = apply::stale_view_block(client.served_from_cache()) {
                // This gate intentionally precedes credential allocation. A
                // cached backup omits API-spec ownership metadata, so no
                // mutation is safe and no unrelated GitHub secret should be
                // allocated for a run that cannot proceed.
                return Err(gitforgeops::error::Error::StaleGatewayView(message).into());
            }
            // `/backup` was just read for every namespace in scope. Preserve
            // each config/extras pair from the same response so full-replace
            // preflight never combines two different gateway snapshots. The
            // snapshots are moved, not cloned: every later step (preflight,
            // journal reconciliation, the prune guard and the apply itself)
            // borrows these maps.
            let mut actual_by_namespace: BTreeMap<String, GatewayConfig> = BTreeMap::new();
            let mut extras_by_namespace: BTreeMap<String, gitforgeops::http_client::BackupExtras> =
                BTreeMap::new();
            let mut desired_by_namespace: Vec<(String, GatewayConfig)> =
                Vec::with_capacity(namespace_pairs.len());
            for pair in namespace_pairs {
                actual_by_namespace.insert(pair.namespace.clone(), pair.actual);
                extras_by_namespace.insert(pair.namespace.clone(), pair.extras);
                desired_by_namespace.push((pair.namespace, pair.desired));
            }
            let paired_snapshots = || {
                desired_by_namespace
                    .iter()
                    .filter_map(|(namespace, desired)| {
                        actual_by_namespace
                            .get(namespace)
                            .map(|actual| (desired, actual))
                    })
            };

            // This boundary precedes every external credential write and
            // state journal mutation. It rejects read-only planes,
            // unsupported restore sections, and every namespace's
            // deterministic full-replace error before any unrelated side
            // effect can occur. apply_api repeats the preflight immediately
            // before its first gateway mutation.
            //
            // A repo/spec ownership conflict is deliberately *not* one of
            // these: it blocks its own namespace only, and surfaces as a
            // per-namespace error during apply so the rest of the environment
            // still reconciles. So is a refusal to rewrite a row carrying
            // fields this build does not model, for the same reason. Both come
            // back as `blocked`, so the side effects below skip those
            // namespaces: nothing in them will be written.
            let preflight_managed = previously_managed(&resolved, &state);
            let blocked = apply::preflight_api_apply(
                &desired,
                &client,
                &namespaces,
                match preflight_managed.as_ref() {
                    Some(previously_managed) => diff::OwnershipScope::Shared { previously_managed },
                    None => diff::OwnershipScope::Exclusive,
                },
                Some(&actual_by_namespace),
                Some(&extras_by_namespace),
                &apply::ApplyOptions {
                    strategy: resolved.apply_strategy.clone(),
                    pending_create_assertions: state.pending_creates.clone(),
                    managed_ledger: ledger_keys(&state),
                    confirm_api_spec_deletion,
                    refused_namespaces: apply::BlockedNamespaces::new(),
                    authenticators: policy::config::effective_auth_allowlist(policy_cfg.as_ref()),
                },
            )
            .await?;

            // Recover any create whose non-idempotent POST may have committed
            // before a prior process died. Pending rows are not deletion
            // authority: an exact desired row remains pending until the API
            // target asserts ownership with an idempotent PUT. A row that is
            // live but no longer declared is forgotten and handed back to the
            // ordinary ownership rules for the run's mode — the journal must
            // never be able to wedge an environment, because CI is the only
            // writer of `.state/<env>.json` and `state-guard.yml` blocks the
            // hand edit that a fail-closed arm would demand.
            let pending_scope = if matches!(
                resolved.apply_strategy,
                gitforgeops::config::ApplyStrategy::FullReplace
            ) {
                gitforgeops::state::PendingCreateScope::FullReplace
            } else if matches!(resolved.ownership.mode, OwnershipMode::Shared) {
                gitforgeops::state::PendingCreateScope::Shared
            } else {
                gitforgeops::state::PendingCreateScope::Exclusive
            };
            let reconciled_pending =
                state.reconcile_pending_creates(&desired, &actual_by_namespace, pending_scope);
            for warning in &reconciled_pending.warnings {
                eoutln!("Warning: {}", safe_block(warning));
            }
            let reconciled_absent = state.reconcile_absent_managed_resources(
                &desired,
                &actual_by_namespace,
                &resolved.ownership.mode,
            );
            if reconciled_pending.changed() || reconciled_absent > 0 {
                state.save()?;
            }
            let managed = previously_managed(&resolved, &state);
            let (diffs, _, _, _) = compute_diffs_for_pairs(
                paired_snapshots(),
                managed.as_ref(),
                diff_options,
                policy_cfg.as_ref(),
            )?;
            let delete_count = diffs
                .iter()
                .filter(|d| matches!(d.action, diff::DiffAction::Delete))
                .count();
            // Pick the denominator from the same set the diff uses to
            // bound deletes — otherwise the percentage gets diluted by
            // resources the diff would never touch.
            //
            //   - Shared mode: deletes only target previously-managed
            //     resources (compute_diff_with_ownership filters on the
            //     `previously_managed` set). Denominator = managed set in
            //     scope. CLAUDE.md defines large_prune_threshold_percent
            //     against managed resources for this reason: deleting 8 of
            //     10 managed should report 80%, not get diluted to 8% just
            //     because 90 admin-added resources also exist on the
            //     gateway.
            //
            //   - Exclusive mode: every live resource in scope that this run
            //     may prune is in the denominator. API-spec-owned rows stay
            //     outside it unless their deletion was explicitly confirmed;
            //     otherwise untouchable rows could dilute the safety guard.
            //
            // Both branches naturally cap at 100% (delete_count is bounded
            // by the same set used as the denominator), so threshold = 100
            // disables the guard as documented.
            let denominator = match managed.as_ref() {
                Some(managed_set) => {
                    let ns_set: std::collections::HashSet<&str> =
                        namespaces.iter().map(String::as_str).collect();
                    managed_set
                        .iter()
                        .filter(|k| {
                            diff::resource_diff::state_key_namespace(k)
                                .map(|ns| ns_set.contains(ns.as_str()))
                                .unwrap_or(false)
                        })
                        .count()
                }
                None => paired_snapshots()
                    .map(|(_, actual)| {
                        apply::exclusive_prune_denominator(actual, confirm_api_spec_deletion)
                    })
                    .sum(),
            };
            // No managed resources (shared bootstrap) or no live resources
            // (exclusive bootstrap with empty gateway) → no delete is
            // possible; skip the guard rather than dividing by zero.
            if delete_count > 0 && denominator > 0 {
                let threshold = resolved.ownership.large_prune_threshold_percent;
                if apply::large_prune_exceeds_threshold(delete_count, denominator, threshold)
                    && !allow_large_prune
                {
                    let scope_label = if managed.is_some() {
                        "managed resources"
                    } else {
                        "live resources"
                    };
                    let delete_pct = apply::format_prune_percentage(delete_count, denominator);
                    return Err(format!(
                        "Refusing to apply: would delete {}% of {} in scope ({}/{}, threshold {}%). Re-run with --allow-large-prune to proceed.",
                        delete_pct, scope_label, delete_count, denominator, threshold
                    )
                    .into());
                }
            }

            // All safety gates passed — now allocate credentials. Rotation
            // on an already-allocated slot is a separate explicit operation
            // (`gitforgeops rotate`); apply never re-rotates automatically.
            //
            // The GitHub Environment Secret write is an external commit of
            // its own. `allocate_if_needed` persists the shard and delivery
            // metadata of every committed slot before it returns, including
            // after a partial failure, so neither a later shard nor a gateway
            // or reporting failure can leave the ledger claiming the slot was
            // never allocated.
            //
            // Slots in a namespace the apply will refuse are left unallocated:
            // generating and delivering a credential the gateway never
            // receives only hands the recipient a value that does not work.
            // The next unblocked apply allocates them.
            let refused = blocked.keys().map(String::as_str);
            let allocatable = secret_report.without_namespaces(refused);
            let withheld =
                secret_report.needs_allocation().len() - allocatable.needs_allocation().len();
            if withheld > 0 {
                let mut held_back: Vec<&str> = secret_report
                    .needs_allocation()
                    .into_iter()
                    .map(|result| result.namespace.as_str())
                    .filter(|namespace| blocked.contains_key(*namespace))
                    .collect();
                held_back.sort_unstable();
                held_back.dedup();
                eoutln!(
                    "Not allocating {} credential slot(s) in namespace(s) this apply refuses: {}",
                    withheld,
                    safe(held_back.join(", "))
                );
            }
            let allocation = allocate_if_needed(
                &mut desired,
                &env_config,
                &resolved,
                &allocatable,
                &mut per_shard,
                &mut shard_count,
                &mut state,
                resolve_options,
                &allocation_binding,
            )
            .await?;

            if let Some(outcome) = &allocation {
                eoutln!("Allocated {} credential slot(s):", outcome.allocated.len());
                for slot in &outcome.allocated {
                    match &slot.delivered {
                        Some(d) => eoutln!(
                            "  {} -> @{} (ssh {})",
                            safe(&slot.slot),
                            safe(&d.login),
                            safe(&d.key_fingerprint)
                        ),
                        None => eoutln!(
                            "  {} -> NOT DELIVERED (no recipient configured)",
                            safe(&slot.slot)
                        ),
                    }
                }
            }

            // Surface the encrypted delivery blob BEFORE apply_api. The
            // allocator has already written the new value to the GitHub
            // Env Secret, so if apply_api fails here, the bundle will be
            // treated as resolved on the next run and no later delivery
            // attempt will happen — the recipient would be permanently
            // locked out. By surfacing first, we guarantee the ciphertext
            // reaches the recipient (PR comment or stdout) regardless of
            // whether the gateway push succeeds. A failed gateway push
            // just means a subsequent apply will pick up the already-
            // committed bundle value and push it again.
            if let Some(outcome) = &allocation {
                surface_delivered_credentials(&env_config, outcome).await?;
            }

            // Write-ahead journal for non-idempotent creates. This must be
            // durable before the first POST, but it deliberately does not
            // grant deletion authority. A later authoritative backup either
            // leads to an idempotent ownership assertion or leaves the pending
            // Add retryable.
            //
            // `full_replace` is exempt: `/restore` is atomic per namespace and
            // never consumes the journal, so writing keys there only creates
            // entries a later run has to clean up. So is every namespace the
            // apply refuses, for the same reason.
            let journaled: Vec<diff::ResourceDiff> = diffs
                .into_iter()
                .filter(|d| !blocked.contains_key(&d.namespace))
                .collect();
            if !matches!(
                resolved.apply_strategy,
                gitforgeops::config::ApplyStrategy::FullReplace
            ) && state.reserve_adds(&journaled, &desired)? > 0
            {
                state.save()?;
            }

            let mut raw = apply::apply_api(
                &desired,
                &client,
                &namespaces,
                match managed.as_ref() {
                    Some(previously_managed) => diff::OwnershipScope::Shared { previously_managed },
                    None => diff::OwnershipScope::Exclusive,
                },
                Some(&actual_by_namespace),
                Some(&extras_by_namespace),
                &apply::ApplyOptions {
                    strategy: resolved.apply_strategy.clone(),
                    pending_create_assertions: state.pending_creates.clone(),
                    managed_ledger: ledger_keys(&state),
                    confirm_api_spec_deletion,
                    // The preflight's verdict, not a fresh one: the journal
                    // reconciliation above can change what a re-derivation
                    // would conclude, and the side effects skipped for these
                    // namespaces (allocation, delivery, journaling) mean their
                    // rows are not fit to write.
                    refused_namespaces: blocked,
                    authenticators: policy::config::effective_auth_allowlist(policy_cfg.as_ref()),
                },
            )
            .await?;

            // Print counts up front so partial-success runs surface what
            // landed even when we're about to propagate an error.
            outln!(
                "Applied: {} created, {} updated, {} deleted, {} deletes deferred, {} unmanaged skipped, {} spec-owned skipped",
                raw.created,
                raw.updated,
                raw.deleted,
                raw.deletes_deferred,
                raw.unmanaged_skipped,
                raw.spec_owned_skipped
            );
            if let Some(line) = apply::adoption_summary_line(raw.adopted.len()) {
                outln!("{}", safe_block(line));
            }

            // Pull the per-op records out before `into_result()` consumes
            // `raw`. These drive the incremental state update below.
            successful_ops = std::mem::take(&mut raw.applied_incremental);
            adopted_ops = std::mem::take(&mut raw.adopted);
            fully_replaced = std::mem::take(&mut raw.fully_replaced_namespaces);
            let written_consumer_updated_at = std::mem::take(&mut raw.written_consumer_updated_at);

            // Certify fresh cryptographic basicauth bindings ONLY for incremental
            // Consumer creates/updates whose post-write verification row matches
            // the exact `updated_at` returned by our acknowledged write and every
            // non-basicauth field of `desired`. If verification fails, shows an
            // intervening revision, or lacks a write receipt (e.g. full_replace
            // `/restore`, which returns counts only), clear stale bindings
            // fail-closed so the next admin comparison surfaces drift.
            for op in &successful_ops {
                if op.kind != "Consumer"
                    || !matches!(op.action, diff::DiffAction::Add | diff::DiffAction::Modify)
                {
                    continue;
                }
                let key = (op.namespace.clone(), op.id.clone());
                let Some(desired_consumer) = desired
                    .consumers
                    .iter()
                    .find(|c| c.namespace == op.namespace && c.id == op.id)
                else {
                    verified_basicauth_bindings.insert(key, None);
                    continue;
                };
                if !diff::consumer_has_plaintext_basicauth(desired_consumer) {
                    verified_basicauth_bindings.insert(key, None);
                    continue;
                }
                let Some(expected_updated_at) = written_consumer_updated_at.get(&key) else {
                    verified_basicauth_bindings.insert(key, None);
                    continue;
                };
                match client
                    .get_consumer_verification(&op.id, &op.namespace)
                    .await
                {
                    Ok(Some(evidence)) => {
                        let updated_at_matches = evidence
                            .row
                            .get("updated_at")
                            .and_then(serde_json::Value::as_str)
                            == Some(expected_updated_at.as_str());
                        let live_consumer = if updated_at_matches {
                            serde_json::from_value::<config::schema::Consumer>(evidence.row).ok()
                        } else {
                            None
                        };
                        match live_consumer {
                            Some(live)
                                if diff::consumer_matches_desired_except_basicauth(
                                    desired_consumer,
                                    &live,
                                ) =>
                            {
                                let bindings = diff::compute_consumer_basicauth_bindings(
                                    desired_consumer,
                                    &live,
                                );
                                verified_basicauth_bindings.insert(key, bindings);
                            }
                            _ => {
                                eoutln!(
                                    "Warning: consumer '{}/{}' changed before post-write basicauth verification; clearing stored binding so the next diff/apply treats it as drift.",
                                    safe(&op.namespace),
                                    safe(&op.id)
                                );
                                verified_basicauth_bindings.insert(key, None);
                            }
                        }
                    }
                    Ok(None) => {
                        verified_basicauth_bindings.insert(key, None);
                    }
                    Err(err) => {
                        eoutln!(
                            "Warning: could not verify basicauth password binding for '{}/{}': {}. Clearing stored binding so the next diff/apply treats it as drift.",
                            safe(&op.namespace),
                            safe(&op.id),
                            safe_line(err.to_string())
                        );
                        verified_basicauth_bindings.insert(key, None);
                    }
                }
            }

            // Defer propagation: record state for the successful portion
            // first, then surface the failure summary at the end of cmd_apply.
            // This is the *only* path a failure takes now — apply_api reports
            // even a run-stopping error (a read-only plane, a stale view, a
            // restore needing recovery) on the result rather than returning
            // early, precisely so the namespaces that already landed reach the
            // state file before we exit non-zero.
            deferred_apply_error = raw.into_result().err();

            // Convergence is a read-only, advisory postscript: with a CP/DP
            // deployment the admin write lands on the control plane and the
            // data planes pick it up asynchronously, so "apply succeeded" is
            // not yet "the fleet is serving it". Only reported on a clean run
            // — after a partial failure the divergence question is moot until
            // the errors above are dealt with.
            if deferred_apply_error.is_none() {
                outln!("{}", convergence_line(&client).await);
            }
        }
        GatewayMode::File => {
            // File mode has no gateway diff or auto-approve gate in the
            // normal sense, but it DOES have a side-effecting allocation
            // step. Preserve the same plan-preview semantics so a dry-run
            // can inspect pending allocations without writing to GitHub.
            let pending = secret_report.needs_allocation();
            if !auto_approve && !pending.is_empty() {
                outln!(
                    "Would write placeholder file to {} and allocate {} credential slot(s):",
                    env_config.file_output_path,
                    pending.len()
                );
                for r in pending {
                    outln!("  [new] {}", safe(&r.slot));
                }
                outln!("\nNothing was written. Use --auto-approve to proceed.");
                return Ok(());
            }

            // Refuse missing provisioning capability before publishing either
            // document. Allocation itself stays after placeholder publication.
            if let Some(blocker) = verdict::credential_provisioning_blockers(
                &secret_report,
                env_config.github_provisioner_token.is_some(),
                env_config.github_repository.is_some(),
            )
            .first()
            {
                return Err(blocker.kind.remedy().into());
            }

            // Write the placeholder-preserving file FIRST. `desired` still
            // has `${gh-env-secret:...}` strings because the initial resolve
            // doesn't replace rotate placeholders and the allocator hasn't
            // run yet. This is the committed-to-repo form; the real values
            // come via the separate `materialize-file.yml` workflow.
            apply::apply_file(&desired, &env_config.file_output_path)?;
            outln!("Written to {}", env_config.file_output_path);

            // The mesh document goes to its own path as its own
            // `{version, mesh}` document. It is never folded into the gateway
            // file: gateway file mode ignores a `mesh:` key entirely, and the
            // mesh node's loader rejects a document that carries gateway
            // resources. Mesh config holds no credential placeholders, so
            // there is no materialize step for it — what is written here is
            // final.
            //
            // Total over `desired_mesh`: a repository that just deleted its
            // last fragment converges the destination to the explicit empty
            // document instead of leaving the previous one on disk (and, under
            // `apply-on-merge.yml`, committed on the default branch) for every
            // mesh node to keep enforcing.
            mesh_publication = Some(apply::reconcile_mesh_file(
                desired_mesh.as_ref(),
                &env_config.mesh_file_output_path,
                mesh_retraction_scope(&resolved, &state, &env_config.mesh_file_output_path),
            )?);
            match (&desired_mesh, mesh_publication) {
                (Some(mesh), _) => outln!(
                    "Written mesh document to {} ({})",
                    env_config.mesh_file_output_path,
                    safe_line(mesh_summary_line(mesh))
                ),
                (None, Some(publication)) => {
                    if let Some(line) =
                        mesh_retraction_line(publication, &env_config.mesh_file_output_path, false)
                    {
                        outln!("{line}");
                    }
                }
                (None, None) => {}
            }

            // Now allocate. The in-memory mutation after the disk write is
            // harmless — the file has already been serialized with
            // placeholders intact, and the allocated values go to the
            // GitHub Env Secret for `materialize` to consume. Committed slots
            // are journaled before this returns, even when a later shard
            // fails.
            let allocation = allocate_if_needed(
                &mut desired,
                &env_config,
                &resolved,
                &secret_report,
                &mut per_shard,
                &mut shard_count,
                &mut state,
                resolve_options,
                &allocation_binding,
            )
            .await?;

            if let Some(outcome) = &allocation {
                surface_delivered_credentials(&env_config, outcome).await?;
            }
        }
    }

    // Update state.resources from what actually succeeded, not from
    // `desired`. A wholesale rewrite from `desired` would drop the entry
    // for any failed Delete (the resource is absent from `desired`, so
    // its key gets removed from state) — in shared mode that orphans the
    // still-live resource: the next compute_diff_with_ownership would
    // classify it as unmanaged and stop retrying the deletion.
    //
    //   - File mode: no per-op concept. The file write is atomic, success
    //     means the entire desired set is recorded. Use record() with the
    //     full namespaces scope.
    //   - Api mode incremental: walk successful_ops; Add/Modify update the
    //     hash from desired, Delete removes the key. Failed ops are never
    //     in this list, so their state entries persist untouched.
    //   - Api mode full_replace: any namespace that completed gets a clean
    //     rebuild from desired (atomic /restore semantics). Namespaces
    //     that failed full_replace are NOT in `fully_replaced` and so are
    //     left alone.
    match env_config.gateway_mode {
        GatewayMode::File => {
            state.record(&desired, &namespaces);
            // Attribution, not content: the ledger records *that* this
            // repository publishes the mesh document at this path, which is
            // the gate a later retraction has to pass. Recorded for a
            // retraction too — the empty document sitting there is still this
            // repository's artifact, and forgetting it would make the next run
            // report the file it just wrote as somebody else's.
            if matches!(
                mesh_publication,
                Some(
                    apply::MeshPublication::Published
                        | apply::MeshPublication::Retracted
                        | apply::MeshPublication::AlreadyRetracted
                )
            ) {
                state.record_mesh_publication(&env_config.mesh_file_output_path);
            }
        }
        GatewayMode::Api => {
            for ns in &fully_replaced {
                state.record_full_replace(ns, &desired);
            }
            let desired_keys = gitforgeops::state::ResourceKeys::from_config(&desired);
            for op in &successful_ops {
                state.record_op(op, &desired_keys)?;
            }
            // Adoption records ownership of rows nothing had to change. Without
            // this, a resource that was already identical on the first apply
            // never entered the ledger, so shared mode's delete fence never
            // covered it and a later removal from the repository pruned nothing.
            for op in &adopted_ops {
                state.record_op(op, &desired_keys)?;
            }
            for ((ns, id), bindings) in verified_basicauth_bindings {
                state.set_consumer_basicauth_bindings(&ns, &id, bindings);
            }
            state.stamp_last_applied_if_clean(deferred_apply_error.is_none());
        }
    }
    state.credential_shard_count = shard_count;
    // `overridden_by` is set only from a verified override, so every cleared
    // rule has evidence to record. The verified actual source revision and
    // reviewed PR head are distinct for a merge and for later
    // generated-state-only commits.
    if let Some(verified) = verified_override {
        for rule_id in &overridden_for_audit {
            state.record_verified_override(rule_id, verified);
        }
    }
    state.save()?;

    if let Some(e) = deferred_apply_error {
        return Err(e.into());
    }

    // Only a completed apply hands its bundle on. The allocator updated
    // `per_shard` in memory and the GitHub Environment Secret, never the input
    // file, so a separate `verify` that rereads the input cannot see a slot
    // this run generated and deployed.
    if let Some(path) = &credential_handoff {
        secrets::write_bundle_handoff(path, &per_shard)?;
    }

    Ok(())
}

async fn cmd_import(
    from_api: bool,
    from_file: Option<&str>,
    output_dir: &str,
    credential_bundle_output: Option<&str>,
    accept_unknown_field: &[String],
    allow_plaintext_plugin_config: &[String],
    explicit_env: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let output_path = PathBuf::from(output_dir);
    let credential_bundle_path = credential_bundle_output.map(PathBuf::from);
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    // Resolved here with every other policy read, so the import path itself
    // stays free of process-environment access.
    let passthrough_policy = import::ImportPassthroughPolicy {
        allow_unknown_fields: env_config.allow_unknown_fields,
        acknowledged: accept_unknown_field.iter().cloned().collect(),
    };

    let result = if from_api {
        // On a namespace-claim gateway, an unscoped discovery token gets an
        // intentionally empty `/namespaces` response. Treating that as a
        // successful all-namespace import could atomically publish an empty
        // tree. Require one explicit scope so the token and every backup read
        // carry the exact same namespace authority.
        let namespace = resolved.namespace_filter.as_deref().ok_or_else(|| {
            gitforgeops::error::Error::Config(
                "API import requires an explicit namespace. Set FERRUM_NAMESPACE or the selected environment's namespace filter, then import one namespace at a time."
                    .to_string(),
            )
        })?;
        let client = AdminClient::new_scoped(&env_config, [namespace])?;
        import::import_from_api(
            &client,
            &output_path,
            Some(namespace),
            credential_bundle_path.as_deref(),
            &passthrough_policy,
            allow_plaintext_plugin_config,
        )
        .await?
    } else if let Some(file_path) = from_file {
        // The same selection the API branch requires: a file holding other
        // namespaces is refused rather than published whole.
        import::import_from_file_selected(
            &PathBuf::from(file_path),
            &output_path,
            resolved.namespace_filter.as_deref(),
            credential_bundle_path.as_deref(),
            &passthrough_policy,
            allow_plaintext_plugin_config,
        )?
    } else {
        eoutln!("Specify --from-api or --from-file <PATH>");
        process::exit(1);
    };

    outln!(
        "Imported: {} proxies, {} consumers, {} upstreams, {} plugin_configs",
        result.proxies,
        result.consumers,
        result.upstreams,
        result.plugin_configs
    );
    outln!(
        "Import manifest: {}",
        output_path.join(import::IMPORT_MANIFEST_FILENAME).display()
    );
    if let Some(path) = credential_bundle_path {
        outln!(
            "Secret migration bundle: {} (private mode 0600; seed the listed FERRUM_CREDS_BUNDLE* environment secrets, then securely delete the local file)",
            path.display()
        );
    }
    if let Some(notice) = result.source_metadata_notice() {
        outln!("{}", safe_block(notice));
    }
    if let Some(notice) = result.unmanaged_sections_notice() {
        outln!("{}", safe_block(notice));
    }
    if let Some(notice) = result.regex_route_order_notice() {
        eoutln!("{}", safe_block(notice));
    }
    // Loud and last, so it is the final thing on screen: these are the values
    // gitforgeops could not classify and a human has to.
    if let Some(notice) = result.acknowledged_passthrough_notice() {
        eoutln!("{}", safe_block(notice));
    }
    if let Some(notice) = result.custom_plugin_review_notice() {
        eoutln!("{}", safe_block(notice));
    }
    if let Some(notice) = result.short_credential_plugin_config_notice() {
        eoutln!("{}", safe_block(notice));
    }
    if let Some(notice) = result.short_plugin_trigger_notice() {
        eoutln!("{}", safe_block(notice));
    }

    Ok(())
}

async fn cmd_review(
    pr: Option<u64>,
    require_live: bool,
    fail_on_blockers: bool,
    allow_credential_slot_remap: bool,
    explicit_env: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let allocation_binding = AllocationBinding::from_env()?;
    if require_live && pr.is_none() {
        return Err(gitforgeops::error::Error::Config(
            "review --require-live requires --pr so the result has a durable delivery target"
                .to_string(),
        )
        .into());
    }
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    let fail_on_blockers = fail_on_blockers || env_config.review_fail_on_blockers;
    // The refusals `plan` and `apply` raise before assembly. Review reports
    // them as offline blockers instead, so the comment is still posted and
    // default `review` still exits 0.
    let publication_path_error = preflight_publication_paths(&env_config).err();
    let smoke_error = preflight_smoke_checks().err();
    let preflight_errors = [&publication_path_error, &smoke_error];
    for error in preflight_errors.into_iter().flatten() {
        eoutln!("{}", safe_block(error));
    }
    let assembled = load_and_assemble_all(&resolved, &env_config)?;
    // The probe-credential binding, judged on the unresolved configuration
    // before credentials are resolved into it. A file that does not load is
    // already a blocker, so it is not bound a second time.
    // A missing or malformed operator allowlist is reported apart from the
    // smoke checks: the pull request author cannot fix it.
    let (probe_preview, probe_error, allowlist_error) = if smoke_error.is_some() {
        (None, None, None)
    } else {
        match probe_binding_preview(&env_config, &resolved, &assembled.gateway) {
            Ok(mut preview) => {
                let refused = preview.check(&resolved.name).err();
                let operator = preview.operator_error.take();
                (Some(preview), refused, operator)
            }
            Err(error) => (None, Some(error), None),
        }
    };
    for error in [&probe_error, &allowlist_error].into_iter().flatten() {
        eoutln!("{}", safe_block(error));
    }
    let smoke_invalid = smoke_error.is_some() || probe_error.is_some();
    let probe_allowlist_invalid = allowlist_error.is_some();
    let file_publication_narrowed =
        file_publication_narrowed(&env_config, &resolved, &assembled.namespace_scope);
    // Review never refuses an empty selection (its comment must still post
    // and default review exits 0), but the same filter refuses `validate`,
    // `plan`, `diff`, `apply` and `export`, so it says so on stderr and on
    // the comment's banner (#562).
    let namespace_warning = assembled.namespace_scope.desired_finding(true);
    if let Some(finding) = &namespace_warning {
        print_namespace_finding(finding);
    }
    let mut desired = assembled.gateway;
    // PR review preview must match apply's real validation surface, so a
    // reviewer looking at the comment sees the same errors the post-merge
    // apply would produce.
    enforce_exclusive_scope(&resolved, &desired)?;
    // Audit pre-resolve so placeholder-resolved values aren't misreported as
    // literal credentials (see cmd_plan for full rationale).
    let policy_cfg = policy::load_policies()?;
    let no_ledger = HashSet::new();
    let security_findings = diff::audit_security_with_scope(
        &desired,
        policy_cfg.as_ref(),
        match resolved.ownership.mode {
            OwnershipMode::Shared => diff::OwnershipScope::Shared {
                previously_managed: &no_ledger,
            },
            OwnershipMode::Exclusive => diff::OwnershipScope::Exclusive,
        },
    );
    // Apply's first policy gate sees the unresolved document.
    let unresolved_policy_findings = policy_cfg
        .as_ref()
        .map(|cfg| policy::evaluate_policies(&desired, cfg))
        .unwrap_or_default();
    let state = StateFile::load(&resolved.name)?;
    let ledger = consumer_ledger(&resolved, &state, &allocation_binding);
    let secret_report = resolve_credentials(&mut desired, &env_config, Some(&ledger))?;
    let bundle_loaded = credential_bundle_loaded(&env_config);

    let review::ReviewValidation {
        status: validation_status,
        output: validation_output,
        execution_error: validation_execution_error,
    } = review::validate_for_review_with_report(
        &desired,
        assembled.mesh.as_ref(),
        &env_config.edge_binary_path,
        &secret_report,
        &env_config.gateway_mode,
    );

    let mut adoptions = Vec::new();
    let mut unprotected = BTreeMap::new();
    let managed = previously_managed(&resolved, &state);
    let namespaces = resolved_namespaces(&resolved, &desired, &state);
    let client = AdminClient::new_scoped(&env_config, &namespaces);

    let (diffs, breaking, unmanaged, spec_owned, comparison_error) = if let Some(error) =
        review::live_comparison_precondition_error(&namespaces)
    {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Some(error))
    } else {
        match &client {
            Ok(c) => match load_namespace_pairs_for(c, &desired, &namespaces).await {
                // A `/backup` served from the gateway's in-memory snapshot
                // is not the live view this review claims to publish, so
                // the computed diff is dropped rather than presented as a
                // comparison. `--require-live` fails on the recorded
                // reason below. The per-namespace provenance is checked as
                // well as the client's sticky flag so the reason can name
                // exactly which namespaces came back cached.
                Ok(mut namespace_pairs) => {
                    let cached = cached_namespace_names(&namespace_pairs);
                    match review::stale_live_view_error(c.served_from_cache() || !cached.is_empty())
                    {
                        Some(mut reason) => {
                            if !cached.is_empty() {
                                reason.push_str(&format!(
                                    " Cached backup data was served for namespace(s) {}; API-spec ownership is unknown until the gateway configuration database recovers.",
                                    safe(cached.join(", "))
                                ));
                            }
                            eoutln!("{}", safe_block(&reason));
                            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Some(reason))
                        }
                        None => {
                            // Bundle presence says nothing about whether a
                            // particular leaf resolved. Use resolution provenance.
                            let (pending, candidates) = ownership_preview(
                                &namespace_pairs,
                                &state,
                                &resolved.apply_strategy,
                            )?;
                            adoptions = candidates;
                            for pair in &mut namespace_pairs {
                                diff::mask_indeterminate_secret_values(
                                    &desired,
                                    &mut pair.actual,
                                    &secret_report,
                                );
                                diff::align_verified_basicauth_bindings(
                                    &desired,
                                    &mut pair.actual,
                                    &state.basicauth_bindings,
                                );
                            }
                            let (mut d, b, u, s) = compute_namespace_diffs(
                                &namespace_pairs,
                                managed.as_ref(),
                                diff::DiffOptions::default(),
                                policy_cfg.as_ref(),
                            )?;
                            let pending = apply::dedupe_pending_assertions(&d, pending);
                            d.extend(pending);
                            unprotected = unprotected_transitions(
                                &env_config,
                                &resolved,
                                &namespace_pairs,
                                &d,
                                policy_cfg.as_ref(),
                            );
                            (d, b, u, s, None)
                        }
                    }
                }
                // Unredacted on stderr only. The comment built below is
                // posted to the PR and mirrored into the step summary, and
                // a transport error's Display carries the gateway URL —
                // an environment secret. See `review::redact_comparison_error`.
                Err(e) => {
                    eoutln!("Live gateway comparison failed: {}", safe_block(&e));
                    (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Some(review::redact_comparison_error(&e)),
                    )
                }
            },
            Err(e) => {
                eoutln!("Live gateway comparison failed: {}", safe_block(e));
                (
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Some(review::redact_comparison_error(e)),
                )
            }
        }
    };

    let diffs = apply::order_incremental_diffs(diffs, &desired);

    // security_findings was computed pre-resolve above; reuse it here.
    let bp_findings = diff::check_best_practices(&desired);

    // The same two gates apply runs: unresolved findings with the whole
    // override, then (api mode) resolved findings with the override limited
    // to unresolved ones (see cmd_plan).
    let resolved_policy_findings = (env_config.gateway_mode == GatewayMode::Api).then(|| {
        policy_cfg
            .as_ref()
            .map(|cfg| policy::evaluate_policies(&desired, cfg))
            .unwrap_or_default()
    });
    let (mut policy_findings, _) = policy::github_override::preview_policy_findings(
        &unresolved_policy_findings,
        resolved_policy_findings.as_deref(),
        None,
    );
    let override_cfg = policy_cfg
        .as_ref()
        .map(|cfg| cfg.overrides.clone())
        .unwrap_or_default();
    // Apply and plan share one verified decision across policy and security.
    // Security-only repositories also use the default override configuration.
    let override_decision = match pr {
        Some(pr_number)
            if policy_cfg.is_some()
                || verdict::security_blocker(&security_findings, false).is_some() =>
        {
            let decision = policy::github_override::check_review_override(
                &env_config,
                &override_cfg,
                pr_number,
            )
            .await?;
            (policy_findings, _) = policy::github_override::preview_policy_findings(
                &unresolved_policy_findings,
                resolved_policy_findings.as_deref(),
                Some(&decision),
            );
            Some(decision)
        }
        _ => None,
    };

    let mut ownership_note = review::environment_header(
        &resolved.name,
        &format!("{:?}", resolved.ownership.mode),
        &format!("{:?}", resolved.apply_strategy),
    );
    if let Some(note) =
        apply::incremental_plugin_attach_notice(&resolved.apply_strategy, &diffs, &desired)
    {
        ownership_note.push_str(note);
        ownership_note.push_str("\n\n");
    }
    if let Some(note) = apply::incremental_consumer_rename_notice(&resolved.apply_strategy, &diffs)
    {
        ownership_note.push_str(note);
        ownership_note.push_str("\n\n");
    }
    ownership_note.push_str(&review::render_foreign_provisioned_deletions(&diffs));
    // A pending mesh retraction is a change to a live control document that
    // never shows up under "Changes" — mesh has no live gateway API to diff
    // against. It rides on the environment banner rather than as a late
    // section so it survives `finalize_comment`'s size bounding, which trims
    // from the end.
    if env_config.gateway_mode == GatewayMode::File {
        let publication = apply::plan_mesh_publication(
            assembled.mesh.as_ref(),
            &env_config.mesh_file_output_path,
            mesh_retraction_scope(&resolved, &state, &env_config.mesh_file_output_path),
        )?;
        if let Some(note) =
            review::render_mesh_retraction(publication, &env_config.mesh_file_output_path)
        {
            ownership_note.push_str(&note);
        }
    }
    if namespace_warning.is_some() {
        ownership_note.push_str(&review::render_empty_namespace_selection(
            &assembled.namespace_scope,
        ));
    }
    // Which Consumer each traffic-check slot would spend, and every Consumer
    // carrying the probe label, so a label or slot a change adds is visible.
    if let Some(preview) = &probe_preview {
        let section = review::pr_comment::render_probe_bindings(
            &preview.bindings,
            &preview.labelled,
            preview.allowlist,
        );
        ownership_note.push_str(&section);
    }

    let security_overridden =
        matches!(override_decision, Some(policy::OverrideDecision::Active(_)));
    // Same computation `plan` uses for its exit code. The comment's verdict
    // counts the findings classes from the findings themselves and lists every
    // other class from this vec, so it blocks whenever `--fail-on-blockers`
    // would fail on one of them, and the flag only changes the exit code.
    let mut blockers = verdict::apply_blockers(ApplyGateInputs {
        validation_ok: matches!(validation_status, review::ReviewValidationStatus::Passed),
        security_findings: &security_findings,
        security_overridden,
        policy_findings: &policy_findings,
        secret_report: &secret_report,
        allow_credential_slot_remap,
        provisioner_token_present: env_config.github_provisioner_token.is_some(),
        github_repository_present: env_config.github_repository.is_some(),
        file_publication_narrowed,
        publication_paths_collide: publication_path_error.is_some(),
        smoke_checks_invalid: smoke_invalid,
        probe_allowlist_invalid,
    });
    // Without a bundle every `alloc=require` slot reads as missing, which is
    // no evidence either way: the verdict says the bundle is unavailable and
    // that apply checks those slots, and does not count them. The flag must
    // not fail on what the verdict cannot decide (#688). `plan` and `apply`
    // keep the blocker.
    if !bundle_loaded {
        blockers.retain(|blocker| blocker.kind != verdict::BlockerKind::RequiredCredentials);
    }
    // The classes with no findings section or count line of their own. Their
    // remedies are fixed text, so nothing from the environment or the smoke
    // file reaches the PR.
    let gate_blockers: Vec<verdict::ApplyBlocker> = blockers
        .iter()
        .filter(|blocker| {
            matches!(
                blocker.kind,
                verdict::BlockerKind::ProvisionerToken
                    | verdict::BlockerKind::ProvisioningRepository
                    | verdict::BlockerKind::NarrowedFilePublication
                    | verdict::BlockerKind::PublicationPathCollision
                    | verdict::BlockerKind::InvalidSmokeChecks
                    | verdict::BlockerKind::ProbeConsumerAllowlist
            )
        })
        .copied()
        .collect();

    let override_reason = override_decision
        .as_ref()
        .map(policy::OverrideDecision::reason);
    let comment = review::pr_comment::build_review_comment_with_preview(
        validation_status,
        &validation_output,
        &diffs,
        &breaking,
        &security_findings,
        &bp_findings,
        &policy_findings,
        &unmanaged,
        &spec_owned,
        override_reason.as_deref(),
        Some(&override_cfg),
        comparison_error.as_deref(),
        Some(&ownership_note),
        &secret_report,
        bundle_loaded,
        override_decision.as_ref(),
        &adoptions,
        &gate_blockers,
        allow_credential_slot_remap,
        &unprotected,
    );

    let mut comment_delivery_error = None;
    match pr {
        Some(pr_number) => {
            // Fork PRs: GITHUB_TOKEN is downgraded to read-only by GitHub
            // regardless of the workflow's `permissions:` block, so the
            // POST to /issues/{n}/comments returns 403. We still want the
            // review content visible, so fall back to $GITHUB_STEP_SUMMARY
            // (which the runner always lets us write) and to stdout.
            // Ordinary/fork review keeps the historical step-summary fallback.
            // Trusted `--require-live` review treats comment delivery as part
            // of the required reviewer-facing result and fails after writing
            // the same fallback evidence.
            match review::post_pr_comment(&env_config, pr_number, &comment).await {
                Ok(()) => {
                    outln!("Posted review comment to PR #{}", pr_number);
                }
                Err(e) => {
                    eoutln!(
                        "Warning: could not post PR comment (typical on fork PRs where GITHUB_TOKEN is read-only): {}",
                        safe_block(&e)
                    );
                    write_review_to_step_summary(&comment)?;
                    out!("{}", review::markdown_comment_for_terminal(&comment));
                    // Recorded rather than raised here: when the live
                    // comparison also failed, that is the root cause and has
                    // to be the reported one, and its gate only runs below.
                    // `review::enforce_comment_delivery` then turns this into
                    // the same hard failure `--require-live` demands.
                    comment_delivery_error = Some(e.to_string());
                }
            }
        }
        None => {
            out!("{}", review::markdown_comment_for_terminal(&comment));
        }
    }

    // Order matters: a trusted review that could neither compare against the
    // gateway nor post its comment reports the comparison failure, which is
    // what the reviewer has to act on.
    review::enforce_live_comparison(require_live, comparison_error.as_deref())?;
    review::enforce_comment_delivery(require_live, comment_delivery_error.as_deref())?;
    // Provisioning blockers are part of `blockers`, so they fail the run only
    // under `--fail-on-blockers` like every other offline gate. The secretless
    // PR check has no bundle, so every `alloc=generate` slot reads as awaiting
    // allocation there; an unconditional exit would fail every PR in a repo
    // with one generated credential.
    review::enforce_offline_blockers(fail_on_blockers, &blockers)?;
    if let Some(error) = validation_execution_error {
        return Err(format!("validator execution failed during review: {error}").into());
    }
    Ok(())
}

/// Run the environment's declared traffic checks.
///
/// Deliberately separate from `apply`: configuration acceptance and healthy
/// traffic are different results, and collapsing them is what lets a
/// promotion proceed on a gateway that took the write and serves a 502.
///
/// Three results, three exit codes. Every declared check passed: 0. A declared
/// check did not pass: `VERIFY_FAILED_EXIT_CODE` (4). No check is declared for
/// the environment (no `smoke.yaml`, or no checks in it for this
/// environment): `VERIFY_SKIPPED_EXIT_CODE` (5), because nothing was verified
/// and nothing failed, and a deployment job must be able to record that as
/// `skipped` rather than fail on it. Everything else that stops a declared
/// check from running — an unparsable `smoke.yaml`, no data-plane URL, an
/// unreadable bundle, a slot that is not a verification probe credential — is
/// an error (exit 1), never a pass.
async fn cmd_verify(
    format: cli::ReportFormat,
    explicit_env: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    let smoke = gitforgeops::verify::SmokeConfig::load()?;
    let checks = smoke
        .as_ref()
        .and_then(|smoke| smoke.declared_checks(&resolved.name));

    let report = match checks {
        None => gitforgeops::verify::VerifyReport::skipped(&resolved.name),
        Some(checks) => {
            let base_url = env_config.verify_base_url.clone().ok_or_else(|| {
                gitforgeops::error::Error::Config(
                    "FERRUM_VERIFY_BASE_URL is not set. Traffic verification reaches the \
                     gateway's DATA plane, which is a different endpoint from the admin API \
                     in FERRUM_GATEWAY_URL."
                        .to_string(),
                )
            })?;
            // Header values may name credential-bundle slots, and this job
            // holds the environment's whole bundle. A check may spend only a
            // brokered secret of a Consumer that the operator lists in
            // FERRUM_VERIFY_PROBE_CONSUMERS (a GitHub Environment variable no
            // change to resources/ can reach) and that the desired
            // configuration labels as a verification probe. Anything else
            // refuses the run before the bundle is read or a request is sent.
            // The runner only ever sees that projection, never the bundle. An
            // authorized slot the bundle lacks fails its check rather than
            // sending an empty header.
            let credentials = if checks.sends_credentials() {
                let desired = load_and_assemble_for(&resolved, &env_config)?;
                let operator = operator_allowlist(&env_config);
                if let Some(error) = operator.malformed {
                    return Err(error.into());
                }
                let authorization = gitforgeops::verify::authorize_probe_slots(
                    &resolved.name,
                    checks,
                    &desired,
                    operator.list.as_ref(),
                )?;
                let (bundle, _) = load_credential_bundles(&env_config)?;
                authorization.project(&bundle)?
            } else {
                gitforgeops::verify::ProbeCredentials::none()
            };

            gitforgeops::verify::runner::run(
                &resolved.name,
                &base_url,
                checks,
                &credentials,
                // A private CA is configuration; `FERRUM_TLS_NO_VERIFY` is
                // deliberately not honoured here. A check that accepts any
                // certificate has not verified TLS, and a promotion gate that
                // passes against an interceptor is worse than no gate.
                env_config.ca_cert.as_deref(),
            )
            .await
        }
    };

    match format {
        cli::ReportFormat::Text => out!("{}", report.render_text()),
        cli::ReportFormat::Json => out!("{}", gitforgeops::json_output::pretty(&report)?),
    }
    if report.exit_code() != 0 {
        process::exit(report.exit_code());
    }
    Ok(())
}

/// Read-only readiness diagnosis.
///
/// Three properties are load-bearing and are why this is not just a wrapper
/// around the existing commands:
///
/// 1. **It never mutates.** No settings writer, no gateway write, no
///    credential allocation, no state lock. The gateway scope issues only
///    `GET`s: `/health`, `/cluster`, `/namespaces` and the capability reads
///    listed in `doctor::gateway`.
/// 2. **It never guesses.** A check that could not run reports `UNKNOWN`, and
///    `UNKNOWN` is not a pass — a laptop with no administration-read token has
///    not verified the branch ruleset, and saying so is the whole point.
/// 3. **It owns no baseline.** Repository settings are judged by
///    `audit_settings.py`, the same script `bootstrap_repo_settings.py` writes
///    and the scheduled audit runs, so the three cannot drift apart.
async fn cmd_doctor(
    format: cli::ReportFormat,
    scopes: &[cli::DoctorScope],
    repository: Option<&str>,
    state_writer_app_id: Option<&str>,
    explicit_env: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use gitforgeops::doctor::{self, Check, Scope, Status};

    let selected: Vec<cli::DoctorScope> = if scopes.is_empty() {
        // The gateway scope needs an environment's deployment credentials, so
        // it is never implied. Everything that can be answered without one is.
        vec![cli::DoctorScope::Local, cli::DoctorScope::Github]
    } else if scopes.contains(&cli::DoctorScope::All) {
        vec![
            cli::DoctorScope::Local,
            cli::DoctorScope::Github,
            cli::DoctorScope::Gateway,
        ]
    } else {
        scopes.to_vec()
    };

    let root = std::path::PathBuf::from(".");
    let mut report = doctor::Report::default();

    let env_result = config::load_env_config();
    let env_config = env_result.as_ref().ok().cloned();

    if selected.contains(&cli::DoctorScope::Local) {
        // The env parse is itself a finding: `load_env_config` refuses an
        // invalid enum, boolean or integer, and an operator seeing that
        // failure from the middle of `apply` has no idea which variable is at
        // fault. It needs no credential, so it belongs to the local scope.
        report.push(match &env_result {
            Ok(env) => Check::pass(
                "process-env",
                "Process environment parses",
                Scope::Local,
                format!(
                    "mode={:?}, apply_strategy={:?}",
                    env.gateway_mode, env.apply_strategy
                ),
            ),
            Err(error) => Check::new(
                "process-env",
                "Process environment parses",
                Scope::Local,
                Status::Fail,
                format!("{error}"),
            )
            .remedy(
                "Every present FERRUM_* value must parse. A blank value means \
                 \"unset\" and uses the documented default; an invalid one fails \
                 before resources or credentials are read. See .env.example.",
            ),
        });
        report.extend(doctor::local::run(&root, env_config.as_ref()));
    }

    // Template mode is the repository variable settings-audit.yml reads,
    // never inferred from a missing `.gitforgeops/config.yaml`.
    let context =
        doctor::github::GithubContext::from_lookup(repository, state_writer_app_id, |name| {
            std::env::var(name).ok()
        });

    if selected.contains(&cli::DoctorScope::Github) {
        report.extend(doctor::github::run(&root, &context));
    }

    if selected.contains(&cli::DoctorScope::Gateway) {
        let skipped = |detail: String| {
            Check::new(
                "gateway-reachable",
                "Gateway is reachable",
                Scope::Gateway,
                Status::Skipped,
                detail,
            )
        };
        // Both absent. Either one alone is an incomplete deployment
        // configuration, which the gateway scope reports as unknown.
        let no_credentials = env_config
            .as_ref()
            .is_some_and(|env| env.gateway_url.is_none() && env.admin_jwt_secret.is_none());
        let template_checkout =
            doctor::local::repository_kind(&root) == doctor::local::RepositoryKind::Template;
        match (&env_result, resolve_runtime(explicit_env)) {
            // "A template has no deployment target": the repository variable
            // says so outright, and a checkout with no repository config and
            // no gateway credentials has nothing to probe. Neither is unknown.
            _ if context.template_repo => report.push(skipped(format!(
                "{}=true: the template repository has no deployment target",
                doctor::github::TEMPLATE_REPO_VARIABLE
            ))),
            (Ok(env), _)
                if matches!(env.gateway_mode, GatewayMode::Api)
                    && template_checkout
                    && no_credentials =>
            {
                report.push(skipped(format!(
                    "template repository: no {} and no gateway credentials, so there \
                     is no deployment target to probe",
                    config::repo_config::REPO_CONFIG_PATH
                )))
            }
            // File mode has no Admin API. Decided before the tree is
            // assembled for the token scope: a tree that does not load is the
            // local scope's finding, not a reason to call this unknown.
            (Ok(env), resolved) if matches!(env.gateway_mode, GatewayMode::File) => {
                let check = skipped("file mode has no Admin API to contact".to_string());
                report.push(match resolved {
                    Ok((_, resolved, _)) => check.for_environment(&resolved.name),
                    Err(_) => check,
                });
            }
            (Ok(env), Ok((_, resolved, _))) => {
                // Probe with exactly the token the environment's runs mint:
                // its `ns` claim is the namespace list apply, plan, review and
                // drift checks reconcile. Without a namespace filter that is
                // still a claim (the owned namespaces, or the declared and
                // previously managed ones), never a fleet-global token.
                let mut env = env.clone();
                env.namespace_filter = resolved.namespace_filter.clone();
                match doctor_token_namespaces(&resolved, &env) {
                    Ok(namespaces) => {
                        let checks = doctor::gateway::run(&resolved.name, &env, &namespaces).await;
                        report.extend(checks);
                    }
                    Err(error) => report.push(
                        Check::new(
                            "gateway-token-scope",
                            "The environment's token scope resolves",
                            Scope::Gateway,
                            Status::Unknown,
                            format!(
                                "the namespaces this environment's runs claim could not be \
                                 resolved, so no gateway check ran: {error}"
                            ),
                        )
                        .for_environment(&resolved.name)
                        .remedy(
                            "Doctor probes with the token apply mints, whose `ns` claim comes \
                             from the resources and the state ledger. Fix the error above \
                             (`gitforgeops validate` reports it too) and re-run.",
                        ),
                    ),
                }
            }
            (Err(error), _) => report.push(Check::new(
                "gateway-environment",
                "An environment could be selected",
                Scope::Gateway,
                Status::Unknown,
                format!(
                    "the process environment did not parse, so no gateway client could \
                     be built: {error}"
                ),
            )),
            (_, Err(error)) => report.push(
                Check::new(
                    "gateway-environment",
                    "An environment could be selected",
                    Scope::Gateway,
                    Status::Unknown,
                    format!("no environment could be resolved: {error}"),
                )
                .remedy("Pass --env NAME, or set FERRUM_ENV."),
            ),
        }
    }

    match format {
        cli::ReportFormat::Text => out!("{}", report.render_text()),
        cli::ReportFormat::Json => out!("{}", gitforgeops::json_output::pretty(&report)?),
    }
    if !report.is_ready() {
        process::exit(report.exit_code());
    }
    Ok(())
}

/// The `ns` claim a run of `resolved` mints: [`resolved_namespaces`] over the
/// assembled desired configuration and the state ledger, exactly as `apply`,
/// `plan`, `review` and `diff` compute it. Reads only.
fn doctor_token_namespaces(
    resolved: &ResolvedEnv,
    env_config: &EnvConfig,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let desired = load_and_assemble_for(resolved, env_config)?;
    let state = StateFile::load(&resolved.name)?;
    Ok(resolved_namespaces(resolved, &desired, &state))
}

fn cmd_version(format: cli::ReportFormat) -> Result<(), Box<dyn std::error::Error>> {
    let info = gitforgeops::version::BuildInfo::current();
    match format {
        cli::ReportFormat::Text => out!("{}", info.render_text()),
        cli::ReportFormat::Json => out!("{}", info.render_json()?),
    }
    Ok(())
}

fn cmd_envs(
    format: cli::EnvsFormat,
    include_scopes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let repo = load_repo_config()?;
    if include_scopes {
        if !matches!(format, cli::EnvsFormat::Json) {
            return Err(gitforgeops::error::Error::Config(
                "envs --include-scopes requires --format json".to_string(),
            )
            .into());
        }
        let scopes = match repo {
            Some(r) => r.environment_scopes(),
            None => vec![gitforgeops::config::repo_config::EnvironmentScope {
                environment: ResolvedEnv::default_env_name(),
                live_review: false,
                namespaces: None,
                // The synthetic local default is never a trusted workflow
                // target, so it never gains a monitoring environment either.
                monitoring_environment: ResolvedEnv::default_env_name(),
                unattended_monitoring: false,
                // Nor is it ever a promotion participant.
                promotion_requires: None,
            }],
        };
        out!("{}", gitforgeops::json_output::compact(&scopes)?);
        return Ok(());
    }
    let names = match repo {
        Some(r) => r.environment_names(),
        None => vec![ResolvedEnv::default_env_name()],
    };
    match format {
        cli::EnvsFormat::Text => {
            for n in names {
                outln!("{n}");
            }
        }
        cli::EnvsFormat::Json => {
            out!("{}", gitforgeops::json_output::compact(&names)?);
        }
    }
    Ok(())
}

async fn cmd_rotate(
    consumer: &str,
    credential: &str,
    namespace: Option<&str>,
    recipient: Option<&str>,
    explicit_env: Option<&str>,
    resolve_options: secrets::ResolveOptions<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Refuse a bad recipient before the bundle, the state lock or any request.
    if let Some(login) = recipient {
        secrets::check_recipient_login(login)?;
    }
    let (env_config, resolved, _repo) = resolve_runtime(explicit_env)?;
    // Validate the whole desired input before reading a bundle or creating a
    // state lock, including invalid identity placeholders in sibling consumers.
    let desired_for_check = load_and_assemble_for(&resolved, &env_config)?;
    let ns = namespace
        .or(resolved.namespace_filter.as_deref())
        .unwrap_or("ferrum");
    // Rotation publishes one credential change on the complete stored Consumer.
    // The declaration must pass the literal-credential gate `apply` runs, on the
    // unresolved document before any bundle read, state lock, secret write or gateway call.
    refuse_rotation_security_blockers(&desired_for_check, ns, consumer)?;

    let repo = env_config
        .github_repository
        .clone()
        .ok_or_else(|| gitforgeops::error::Error::Config("GITHUB_REPOSITORY not set".into()))?;
    let token = env_config.github_provisioner_token.clone().ok_or_else(|| {
        gitforgeops::error::Error::Config("FERRUM_GH_PROVISIONER_TOKEN not set".into())
    })?;

    // Load current bundle to know shard layout.
    // Use the shared helper so both FERRUM_CREDS_JSON (inline) and
    // FERRUM_CREDS_JSON_FILE (path) are honored. The workflow uses the file
    // form — reading only the inline var left per_shard empty, and
    // rotate_and_deliver would then write a shard containing ONLY the
    // rotated slot, overwriting every other slot in that shard on GitHub.
    let (_merged, mut per_shard) = load_credential_bundles(&env_config)?;

    let _state_lock = StateFile::lock(&resolved.name)?;
    let mut state = StateFile::load(&resolved.name)?;
    let slot = secrets::resolver::slot_path(ns, consumer, credential);

    // ALL preflight checks must run BEFORE rotate_and_deliver mutates the
    // GitHub Environment Secret. If any of these fire after the secret is
    // written, we've corrupted the store for a rotation that can't complete
    // — the new value lives in GitHub, the gateway still has the old one,
    // and the state file isn't updated because the push eventually fails.
    //
    // Preflight 1: gateway mode must be api. File mode has no gateway to
    // push to; rotation in file mode has no completion path.
    if !matches!(env_config.gateway_mode, GatewayMode::Api) {
        return Err(
            "Refusing to rotate: gateway_mode is 'file'. Rotation requires a live Admin API to push the new value. Use the materialize-file.yml workflow to get a new flat file for file-mode gateways."
                .into(),
        );
    }

    // Do not let a reserved Upstream/PluginConfig slot masquerade as a
    // Consumer credential when the resources happen to share an id.
    // Length is checked again below using the actual placeholder declaration.
    secrets::allocator::check_rotation_allowed(&slot, 32, &env_config.gateway_mode)?;

    // Preflight 1b: in exclusive mode, the same ownership-scope rules
    // apply/diff/plan/review enforce must apply here too. A manual rotate
    // on an exclusive env targeting a consumer whose namespace isn't in
    // `ownership.namespaces` would push a consumer the ownership contract
    // never signed for — exactly the violation enforce_exclusive_scope
    // exists to prevent.
    enforce_exclusive_scope(&resolved, &desired_for_check)?;

    // Preflight 2: target slot corresponds to an actual placeholder in the
    // repo. A typo in --credential or pointing at a literal value would
    // otherwise write random bytes into an orphaned Env Secret with no
    // gateway-side reference.
    let empty_bundle = BTreeMap::new();
    // Lenient: this scan only answers "does a placeholder exist at this slot",
    // so a generation-constraint complaint about some *other* slot must not
    // abort a rotation that has nothing to do with it.
    let placeholder_report = secrets::report_secrets_lenient(&desired_for_check, &empty_bundle)?;
    let target_placeholder = placeholder_report.results.iter().find(|r| r.slot == slot);
    let placeholder_length = match target_placeholder {
        Some(r) => r.placeholder.length_bytes,
        None => {
            return Err(format!(
                "Refusing to rotate: no `${{gh-env-secret:...}}` placeholder at slot '{slot}'.\n\
                 Rotate only operates on consumer credential fields that reference a placeholder in\n\
                 the repo. Check that consumer '{consumer}' in namespace '{ns}' has a credential\n\
                 key '{credential}' whose value is a gh-env-secret placeholder."
            )
            .into());
        }
    };
    secrets::allocator::check_rotation_allowed(
        &slot,
        placeholder_length,
        &env_config.gateway_mode,
    )?;

    // Preflight 3: target consumer is declared in the repo. Without this,
    // rotate_and_deliver writes a secret the gateway push will then refuse
    // because there's no consumer to update.
    let target_consumer_exists = desired_for_check
        .consumers
        .iter()
        .any(|c| c.namespace == ns && c.id == consumer);
    if !target_consumer_exists {
        return Err(format!(
            "Refusing to rotate: consumer '{ns}/{consumer}' is not present in repo desired state. Add the consumer to resources/ first."
        )
        .into());
    }

    // Preflight 4: no OTHER placeholders on this consumer remain unresolved
    // against the current bundle. Publication would fail and leave the store/gateway
    // split; mutating GitHub before running the check guarantees that split happens.
    let current_bundle = secrets::merge_bundles(&per_shard);
    let sibling_consumer = desired_for_check
        .consumers
        .iter()
        .find(|c| c.namespace == ns && c.id == consumer)
        .cloned();
    if let Some(c) = sibling_consumer {
        let mut single = gitforgeops::config::GatewayConfig::default();
        // Note: replace the target slot as if it were already rotated, so
        // sibling-placeholder detection doesn't flag the slot we're about
        // to rotate.
        let mut shim_bundle = current_bundle.clone();
        shim_bundle.insert(slot.clone(), "__rotate-preflight-shim__".to_string());
        single.consumers.push(c);
        // The report says which slots found a value (#364). A sibling whose
        // seeded value is placeholder text is refused by the resolve (#379).
        let sibling_report =
            secrets::resolve_secrets_with_options(&mut single, &shim_bundle, resolve_options)?;
        let unresolved_siblings = sibling_report.unresolved();
        if !unresolved_siblings.is_empty() {
            return Err(format!(
                "Refusing to rotate: consumer '{ns}/{consumer}' has {} other unresolved placeholder(s):\n  {}\n\
                 Run `gitforgeops apply` to allocate missing slots before rotating — otherwise the gateway push would fail after the new secret is already written.",
                unresolved_siblings.len(),
                unresolved_siblings.iter().map(|r| r.slot.as_str()).collect::<Vec<_>>().join("\n  ")
            )
            .into());
        }
    }

    if matches!(resolved.ownership.mode, OwnershipMode::Shared)
        && !state
            .resources
            .contains_key(&diff::resource_diff::state_key(ns, "Consumer", consumer))
    {
        return Err(
            "rotation requires a repository-owned consumer; apply and claim it first".into(),
        );
    }

    let mut shard_count = state.credential_shard_count.max(1);

    let client = secrets::github_api_client(&env_config)?;
    // Construct the gateway client before replacing the write-only secret:
    // invalid JWT/TLS configuration is a preflight error too.
    let gateway_client = AdminClient::new_scoped(&env_config, [ns])?;

    let current_consumer = desired_for_check
        .consumers
        .iter()
        .find(|row| row.namespace == ns && row.id == consumer)
        .ok_or("rotation consumer missing")?;
    let prepared_rotation = PreparedConsumerRotation::prepare(
        &gateway_client,
        current_consumer,
        credential,
        current_bundle.get(&slot).map(String::as_str),
    )
    .await?;

    let outcome = match secrets::rotate_and_deliver(
        &client,
        &repo,
        &resolved.name,
        &token,
        recipient,
        env_config.github_token.as_deref(),
        &slot,
        placeholder_length,
        &mut per_shard,
        &mut shard_count,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(failure) => {
            if !failure.partial.allocated.is_empty() {
                surface_delivered_credentials(&env_config, &failure.partial).await?;
            }
            return Err(failure.source.into());
        }
    };

    // Emit the encrypted delivery blob FIRST, before attempting the
    // gateway push. rotate_and_deliver has already written the new value
    // to the GitHub Env Secret; if we returned Err from the push without
    // having printed the ciphertext, the recipient would have no way to
    // recover the value — the bundle's new entry would be treated as
    // resolved on subsequent runs and the allocator wouldn't re-deliver.
    //
    // A gateway push failure after successful delivery is recoverable:
    // the next `gitforgeops apply` picks up the bundle value and pushes
    // it through. Lost blob is not recoverable; order must be delivery
    // first.
    match &outcome.delivered {
        Some(d) => {
            outln!(
                "Delivered age-encrypted blob to @{} (ssh key {}):\n",
                safe(&d.login),
                safe(&d.key_fingerprint)
            );
            let mut blob = display::Composed::new();
            blob.data(d.encrypted_b64.as_str()).text("\n");
            display::write_composed_stdout(&blob);
        }
        None => {
            if recipient.is_some() {
                outln!(
                    "Warning: recipient had no compatible SSH keys; secret written but not delivered."
                );
            }
        }
    }

    // Now push to the gateway.
    let updated_bundle = secrets::merge_bundles(&per_shard);
    let rotated_value = updated_bundle
        .get(&slot)
        .ok_or("rotated slot missing from committed bundle")?;
    let basicauth_index = prepared_rotation.basicauth_index();
    let pre_rotate_token = prepared_rotation.pre_rotate_token().to_string();
    let push_status = prepared_rotation
        .publish_with_updated_at(&gateway_client, rotated_value)
        .await;

    // Persist rotation state ONLY on full success. Saving before the gateway
    // push check would claim the rotation completed even when the gateway
    // never received the new value — audits would show "rotated at T" while
    // the old credential kept authenticating. On failure, leave state alone;
    // the next successful `gitforgeops apply` (which picks up the fresh
    // bundle value naturally) or re-rotate will record accurate metadata.
    match push_status {
        Ok(written_updated_at) => {
            state.credential_shard_count = shard_count;
            state.record_credential(
                &slot,
                outcome.shard,
                outcome.delivered.as_ref().map(|d| d.login.as_str()),
                std::env::var("GITHUB_RUN_ID").ok().as_deref(),
            );
            if let Some(rot_idx) = basicauth_index {
                let mut refreshed = false;
                if let Some(expected_updated_at) = written_updated_at.as_deref() {
                    match gateway_client.get_consumer_verification(consumer, ns).await {
                        Ok(Some(evidence)) => {
                            let updated_at_matches = evidence
                                .row
                                .get("updated_at")
                                .and_then(serde_json::Value::as_str)
                                == Some(expected_updated_at);
                            if updated_at_matches && evidence.token.as_str() != pre_rotate_token {
                                if let Ok(live) =
                                    serde_json::from_value::<config::schema::Consumer>(evidence.row)
                                {
                                    if let Some((total_len, live_hash)) =
                                        diff::extract_basicauth_password_hash_at(&live, rot_idx)
                                    {
                                        let binding = diff::basicauth_password_binding(
                                            ns,
                                            consumer,
                                            rot_idx,
                                            rotated_value,
                                            live_hash,
                                        );
                                        state.update_consumer_basicauth_binding_at_index(
                                            ns,
                                            consumer,
                                            rot_idx,
                                            total_len,
                                            Some(binding),
                                        );
                                        refreshed = true;
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            eoutln!(
                                "Warning: rotated basicauth password on gateway, but could not verify post-write hash for '{}/{}': {}. Clearing that slot's binding so the next admin diff/apply treats it as drift.",
                                safe(ns),
                                safe(consumer),
                                safe_line(err.to_string())
                            );
                        }
                        Ok(None) => {}
                    }
                }
                if !refreshed {
                    state.clear_consumer_basicauth_binding_at_index(ns, consumer, rot_idx);
                }
            }
            state.save()?;
            outln!("Rotated slot {} in shard {}", safe(&slot), outcome.shard);
            outln!(
                "Gateway consumer '{}/{}' updated.",
                safe(ns),
                safe(consumer)
            );
        }
        Err(e) => {
            // Hard-fail: the credential store and gateway are out of sync.
            // The recipient has the blob (printed above), so they're not
            // stranded; run apply to close the gap.
            return Err(format!(
                "Rotated credential stored (GitHub Env Secret) + delivered, but gateway push FAILED: {e}\n\
                 State NOT persisted; gateway completion was not confirmed. The new value lives\n\
                 in the GitHub Env Secret; run `gitforgeops apply` to push it through and record\n\
                 rotation metadata. If the recipient tries to authenticate with the new value\n\
                 before reconciliation, authentication may fail."
            )
            .into());
        }
    }

    Ok(())
}

/// Refuse to materialize a document carrying a finding the `apply` security
/// gate blocks, above all a literal credential.
///
/// Materialization writes the whole resolved document for a file-mode
/// gateway, so a literal committed to `resources/` that `apply` refused would
/// otherwise go live through the materialized file. Like `apply`, the audit
/// sees the **unresolved** document, before the credential bundle or state is
/// read. There is no override: `apply`'s override is bound to a reviewed
/// revision, and an export has none.
fn refuse_materialize_security_blockers(
    desired: &GatewayConfig,
    resolved: &ResolvedEnv,
) -> Result<(), Box<dyn std::error::Error>> {
    let policy_cfg = policy::load_policies()?;
    let no_ledger = HashSet::new();
    let security_findings = diff::audit_security_with_scope(
        desired,
        policy_cfg.as_ref(),
        match resolved.ownership.mode {
            OwnershipMode::Shared => diff::OwnershipScope::Shared {
                previously_managed: &no_ledger,
            },
            OwnershipMode::Exclusive => diff::OwnershipScope::Exclusive,
        },
    );
    let blockers = diff::security_blockers(&security_findings);
    if blockers.is_empty() {
        return Ok(());
    }
    print_security_findings(&security_findings);
    Err(format!(
        "refusing to materialize: {} security blocker(s) that `apply` also refuses. An `apply` \
         security override does not carry over to `export --materialize`: replace each literal \
         with a `${{gh-env-secret:alloc=require}}` placeholder, seed its slot in the credential \
         bundle and run `gitforgeops apply` before materializing.",
        blockers.len()
    )
    .into())
}

/// Refuse a rotation whose Consumer row carries a finding the `apply`
/// security gate blocks, above all a literal credential.
///
/// Rotation `PUT`s the whole desired Consumer, so a repository-readable key
/// beside the brokered slot would be published as live authentication
/// material. There is no override: `apply`'s override is bound to a reviewed
/// revision, and a dispatched rotation has none. Findings name the field,
/// never its value.
fn refuse_rotation_security_blockers(
    desired: &GatewayConfig,
    namespace: &str,
    consumer_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let blockers = diff::consumer_security_blockers(desired, namespace, consumer_id);
    if blockers.is_empty() {
        return Ok(());
    }
    print_security_findings(&blockers);
    Err(format!(
        "Refusing to rotate: consumer '{}/{}' has {} security blocker(s) that `apply` also \
         refuses. Rotation publishes the whole Consumer, so every credential on it must be \
         brokered, and an `apply` security override does not carry over to `rotate`: replace \
         each literal with a `${{gh-env-secret:alloc=require}}` placeholder, seed its slot in \
         the credential bundle and run `gitforgeops apply` before rotating.",
        safe(namespace),
        safe(consumer_id),
        blockers.len()
    )
    .into())
}
