use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{validate_env_name_is_safe_path_component, GatewayConfig, OwnershipMode};
use crate::diff::resource_diff::{state_key, state_key_namespace};

pub const STATE_DIR: &str = ".state";
const STATE_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialMetadata {
    pub slot: String,
    pub shard: u32,
    pub last_rotated: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_run_id: Option<String>,
    /// The triggering revision of the apply that allocated this slot (see
    /// [`AllocationBinding`]). Absent on rotations, on entries recorded before
    /// allocations were bound, and when the apply could not name a revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_commit: Option<String>,
    /// The login the allocating apply intended to deliver to. Absent when the
    /// apply had no recipient; such an entry never marks a retry as pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_recipient: Option<String>,
}

/// Set by the apply workflow to the commit that triggered the run.
pub const ALLOCATION_REVISION_ENV: &str = "GITFORGEOPS_ALLOCATION_REVISION";

/// Set by the apply workflow to the merged PR's author: the GitHub login that
/// generated credentials are delivered to. Unset means no recipient.
pub const RECIPIENT_ENV: &str = "GITFORGEOPS_ACTOR";

/// The apply a recorded credential allocation belongs to.
///
/// A recorded allocation newer than the last clean apply exempts its slot from
/// the revived-slot refusal, but only for the apply that made it: the same
/// revision and the same intended recipient (#352). Anything else — a later
/// revision, another recipient — would inherit a value it was never meant to
/// hold.
///
/// The revision is [`ALLOCATION_REVISION_ENV`] when set: the workflow binds it
/// to the triggering merge commit, which stays the same across re-runs of one
/// workflow run. The checked-out head does not — the apply job moves onto the
/// refreshed protected branch, and a failed attempt pushes a state commit
/// there before its retry starts. Without the variable (a local CLI run), it
/// is the checked-out commit, so a retry from the same checkout matches and one
/// after pulling new commits does not. A blank revision counts as unset.
///
/// The recipient is [`RECIPIENT_ENV`]. Only an unset variable means "no
/// recipient"; a set one must be a GitHub login (see
/// [`AllocationBinding::resolve`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllocationBinding {
    pub revision: Option<String>,
    pub recipient: Option<String>,
}

impl AllocationBinding {
    /// A binding from already-trusted values; blank values become `None`.
    /// Environment input goes through [`AllocationBinding::resolve`], which
    /// refuses a blank or malformed recipient instead.
    pub fn new(revision: Option<&str>, recipient: Option<&str>) -> Self {
        Self {
            revision: non_blank(revision),
            recipient: non_blank(recipient),
        }
    }

    /// Resolve this process's binding from [`ALLOCATION_REVISION_ENV`] (or the
    /// checked-out commit) and [`RECIPIENT_ENV`]. Call once per command, before
    /// any request or write, and pass the result to every consumer, so the
    /// ledger and the journal agree.
    pub fn from_env() -> crate::error::Result<Self> {
        let configured = std::env::var(ALLOCATION_REVISION_ENV).ok();
        let recipient = match std::env::var(RECIPIENT_ENV) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(crate::error::Error::Config(format!(
                    "{RECIPIENT_ENV} is not valid UTF-8; set it to the credential recipient's \
                     GitHub login, or unset it to allocate without delivery"
                )));
            }
        };
        Self::resolve(
            configured.as_deref(),
            recipient.as_deref(),
            git_rev_parse_head,
        )
    }

    /// [`AllocationBinding::from_env`] with its inputs made explicit.
    /// `checkout_head` is consulted only when no revision is configured.
    ///
    /// A `recipient` of `None` is the only "no recipient". A set recipient is
    /// trimmed and must then be a GitHub login. A blank one is refused, not
    /// read as unset: it is what a mistyped workflow output expression
    /// evaluates to, and reading it as unset would let `apply` allocate and
    /// publish credentials that nobody receives.
    pub fn resolve(
        configured_revision: Option<&str>,
        recipient: Option<&str>,
        checkout_head: impl FnOnce() -> Option<String>,
    ) -> crate::error::Result<Self> {
        let recipient = recipient.map(str::trim);
        match recipient {
            Some("") => {
                return Err(crate::error::Error::Config(format!(
                    "{RECIPIENT_ENV} is set but blank; set it to the credential recipient's \
                     GitHub login, or unset it to allocate without delivery"
                )));
            }
            Some(login) => crate::secrets::check_recipient_login(login)?,
            None => {}
        }
        let revision = non_blank(configured_revision).or_else(checkout_head);
        Ok(Self::new(revision.as_deref(), recipient))
    }

    /// Whether `metadata` records an allocation made by this apply.
    ///
    /// Both bindings must be present on both sides and equal. A missing value
    /// never matches, not even another missing value: an entry recorded before
    /// allocations were bound, or by an apply that had no recipient, proves
    /// nothing about who holds the value, and a run that cannot name its own
    /// revision or recipient cannot claim one. An undelivered value has no
    /// holder, so retiring its slot for a fresh one costs nothing.
    pub fn recorded(&self, metadata: &CredentialMetadata) -> bool {
        match (
            self.revision.as_deref(),
            self.recipient.as_deref(),
            metadata.allocation_commit.as_deref(),
            metadata.allocation_recipient.as_deref(),
        ) {
            (Some(revision), Some(recipient), Some(commit), Some(recorded)) => {
                revision == commit && recipient == recorded
            }
            _ => false,
        }
    }
}

fn non_blank(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OverrideRecord {
    pub rule_id: String,
    pub commit: String,
    pub approver: String,
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_id: Option<u64>,
}

/// Per-environment state file at `.state/<env>.json`. Written by apply +
/// rotate; read by all commands that need to distinguish managed vs
/// unmanaged gateway resources.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFile {
    pub version: u32,
    pub environment: String,
    pub last_applied_at: Option<String>,
    pub last_applied_commit: Option<String>,
    pub resources: BTreeMap<String, String>,
    /// Creates durably announced before their non-idempotent POST, but not yet
    /// proven to have landed. These keys are deliberately *not* part of the
    /// shared-mode delete fence: a crashed request must not grant deletion
    /// authority over a row that an administrator may have created later.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending_creates: BTreeSet<String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialMetadata>,
    #[serde(default = "default_shard_count")]
    pub credential_shard_count: u32,
    #[serde(default)]
    pub overrides: Vec<OverrideRecord>,
    /// The mesh-document destination this repository has published to, if it
    /// ever has. It is the *attribution* record for
    /// `FERRUM_MESH_FILE_OUTPUT_PATH`: retraction (rewriting the destination
    /// as an empty mesh document once the last `MeshConfig` fragment is gone)
    /// only ever touches a path gitforgeops itself wrote. Holds a path, never
    /// any mesh content — the document is a public artifact, but the ledger is
    /// not where it lives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_document_path: Option<String>,
    /// Non-secret cryptographic bindings (`HMAC-SHA256(key = live password_hash,
    /// msg = domain || namespace || id || index || desired_password)`) for
    /// API-mode Consumer `basicauth[].password` entries recorded from
    /// mutation-attributed verification reads after apply/rotate. Never holds
    /// plaintext passwords, gateway hashes, or unkeyed credential hashes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub basicauth_bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug)]
pub struct StateLock {
    path: PathBuf,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        if matches!(state_directory_exists(), Ok(true)) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Inspect the directory entry itself: following a symlink here would let an
/// unprotected repository path supply the shared-mode ownership ledger.
fn state_directory_exists_at(state_dir: &Path) -> crate::error::Result<bool> {
    match std::fs::symlink_metadata(state_dir) {
        Ok(metadata) if metadata.is_dir() => Ok(true),
        Ok(_) => Err(crate::error::Error::Config(format!(
            "{} must be a real directory; symlinks and non-directories are refused",
            state_dir.display()
        ))),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(crate::error::Error::Io(source)),
    }
}

fn state_directory_exists() -> crate::error::Result<bool> {
    state_directory_exists_at(Path::new(STATE_DIR))
}

fn ensure_state_directory_at(state_dir: &Path) -> crate::error::Result<()> {
    if !state_directory_exists_at(state_dir)? {
        match std::fs::create_dir(state_dir) {
            Ok(()) => {}
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(crate::error::Error::Io(source)),
        }
    }
    if !state_directory_exists_at(state_dir)? {
        return Err(crate::error::Error::Config(format!(
            "{} disappeared while preparing the state directory",
            state_dir.display()
        )));
    }
    Ok(())
}

fn ensure_state_directory() -> crate::error::Result<()> {
    ensure_state_directory_at(Path::new(STATE_DIR))
}

/// Call only with a direct child of `.state`, after validating the environment
/// name. No intermediate path component beneath `.state` is permitted.
fn state_file_exists_at(state_dir: &Path, path: &Path) -> crate::error::Result<bool> {
    if !state_directory_exists_at(state_dir)? {
        return Ok(false);
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(crate::error::Error::Config(format!(
            "{} must be a regular state file; symlinks and non-files are refused",
            path.display()
        ))),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(crate::error::Error::Io(source)),
    }
}

fn state_file_exists(path: &Path) -> crate::error::Result<bool> {
    state_file_exists_at(Path::new(STATE_DIR), path)
}

fn default_shard_count() -> u32 {
    1
}

impl Default for StateFile {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            environment: "default".to_string(),
            last_applied_at: None,
            last_applied_commit: None,
            resources: BTreeMap::new(),
            pending_creates: BTreeSet::new(),
            credentials: BTreeMap::new(),
            credential_shard_count: default_shard_count(),
            overrides: Vec::new(),
            mesh_document_path: None,
            basicauth_bindings: BTreeMap::new(),
        }
    }
}

impl StateFile {
    pub fn path_for(environment: &str) -> PathBuf {
        Path::new(STATE_DIR).join(format!("{environment}.json"))
    }

    pub fn lock(environment: &str) -> crate::error::Result<StateLock> {
        validate_env_name_is_safe_path_component(environment)?;
        ensure_state_directory()?;
        let path = Path::new(STATE_DIR).join(format!("{environment}.lock"));
        state_file_exists(&path)?;
        // This lock is deliberately fail-closed: a crashed process can leave a
        // stale file behind, and operators must remove it after inspecting the
        // recorded PID/time. Automatic stale detection is unreliable across CI
        // runners and could permit overlapping read-modify-write applies.
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(crate::error::Error::Config(format!(
                    "state file for environment '{environment}' is locked by another gitforgeops process; wait for it to finish or remove {} if the prior process crashed",
                    path.display()
                )));
            }
            Err(source) => return Err(crate::error::Error::Io(source)),
        };

        if let Err(source) = writeln!(
            file,
            "pid={}\ncreated_at={}",
            std::process::id(),
            crate::timestamp::Timestamp::now().to_rfc3339()
        ) {
            let _ = std::fs::remove_file(&path);
            return Err(crate::error::Error::Io(source));
        }
        Ok(StateLock { path })
    }

    pub fn load(environment: &str) -> crate::error::Result<Self> {
        Self::load_in_dir(Path::new("."), environment)
    }

    /// Load a state file from `<base_dir>/.state/<environment>.json` without
    /// mutating process-wide CWD.
    pub fn load_in_dir(base_dir: &Path, environment: &str) -> crate::error::Result<Self> {
        validate_env_name_is_safe_path_component(environment)?;
        let state_dir = base_dir.join(STATE_DIR);
        let path = state_dir.join(format!("{environment}.json"));
        if !state_file_exists_at(&state_dir, &path)? {
            return Ok(Self {
                environment: environment.to_string(),
                ..Self::default()
            });
        }
        let contents = match std::fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(source) => return Err(crate::error::Error::FileRead { path, source }),
        };

        let mut state = serde_json::from_str::<Self>(&contents)
            .map_err(|source| crate::error::Error::StateParse { path, source })?;
        if state.version != STATE_VERSION {
            return Err(crate::error::Error::Config(format!(
                "state file for environment '{environment}' has unsupported version {}; this build accepts only version {STATE_VERSION}",
                state.version
            )));
        }
        // Normalize environment to the requested name so save() always targets
        // the correct `.state/<env>.json` file, regardless of what the on-disk
        // field says.
        state.environment = environment.to_string();
        state.validate_resource_keys()?;
        Ok(state)
    }

    fn validate_resource_keys(&self) -> crate::error::Result<()> {
        for key in self.resources.keys().chain(self.pending_creates.iter()) {
            if state_key_namespace(key).is_none() {
                return Err(crate::error::Error::Config(format!(
                    "state file contains invalid resource key {key:?}; expected __gitforgeops_state_key_v2:<namespace>:<kind>:<id>"
                )));
            }
        }
        for (key, entries) in &self.basicauth_bindings {
            if state_key_namespace(key).is_none()
                || crate::diff::state_key_kind(key) != Some("Consumer")
            {
                return Err(crate::error::Error::Config(format!(
                    "state file basicauth_bindings contains invalid Consumer key {key:?}; expected __gitforgeops_state_key_v2:<namespace>:Consumer:<id>"
                )));
            }
            if entries.is_empty() || entries.iter().all(String::is_empty) {
                return Err(crate::error::Error::Config(format!(
                    "state file basicauth_bindings entry for {key:?} must contain at least one versioned binding tag"
                )));
            }
            for tag in entries {
                if !tag.is_empty() && !crate::diff::is_valid_basicauth_binding_tag(tag) {
                    return Err(crate::error::Error::Config(format!(
                        "state file basicauth_bindings entry for {key:?} contains an invalid tag; expected hmac_sha256_binding:v1:<64 lowercase hex> or empty sentinel"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn save(&self) -> crate::error::Result<()> {
        self.save_in_dir(Path::new("."))
    }

    /// Save this state file under `<base_dir>/.state/<environment>.json` without
    /// mutating process-wide CWD.
    pub fn save_in_dir(&self, base_dir: &Path) -> crate::error::Result<()> {
        validate_env_name_is_safe_path_component(&self.environment)?;
        self.validate_resource_keys()?;
        let state_dir = base_dir.join(STATE_DIR);
        ensure_state_directory_at(&state_dir)?;
        let path = state_dir.join(format!("{}.json", self.environment));
        state_file_exists_at(&state_dir, &path)?;
        let tmp_path = path.with_extension(format!(
            "json.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        // Serialize a sanitized copy even when a library caller constructed a
        // StateFile directly or a loaded file carried another marker value:
        // save() is the boundary that guarantees no resource hash can be
        // committed as public state.
        let mut public_state = self.clone();
        public_state.version = STATE_VERSION;
        for marker in public_state.resources.values_mut() {
            *marker = managed_resource_marker();
        }
        let json = serde_json::to_string_pretty(&public_state)?;

        let write_result = (|| -> crate::error::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            drop(file);
            state_file_exists_at(&state_dir, &path)?;
            std::fs::rename(&tmp_path, &path)?;
            if let Ok(dir) = std::fs::File::open(&state_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() && matches!(state_directory_exists_at(&state_dir), Ok(true)) {
            let _ = std::fs::remove_file(&tmp_path);
        }

        write_result
    }

    /// True when this appears to be the first apply for this environment: no
    /// prior state on disk. Used to decide whether `shared` ownership needs
    /// a bootstrap warning. Invalid state paths are errors, not a first apply.
    pub fn is_first_apply(environment: &str) -> crate::error::Result<bool> {
        validate_env_name_is_safe_path_component(environment)?;
        Ok(!state_file_exists(&Self::path_for(environment))?)
    }

    /// Rewrite the `resources` map with a non-secret ownership marker for every resource in
    /// `config`, but only for keys whose namespace falls within
    /// `scope_namespaces`. Entries outside that scope are preserved.
    ///
    /// This matters when a scoped apply (e.g. `FERRUM_NAMESPACE=ferrum` on a
    /// shared-mode env) narrows `config` to just one namespace. Clearing the
    /// whole map would drop managed-resource keys for every OTHER namespace
    /// the repo tracks — the next shared-mode diff would then classify those
    /// resources as unmanaged and stop issuing deletes/drift alerts for
    /// removals, silently breaking ownership tracking after a routine
    /// scoped apply.
    pub fn record(&mut self, config: &GatewayConfig, scope_namespaces: &[String]) {
        use std::collections::HashSet;
        let scope: HashSet<&str> = scope_namespaces.iter().map(String::as_str).collect();

        // Drop only the entries for namespaces we're reconciling right now;
        // everything else stays as the last apply recorded it.
        self.resources.retain(|key, _| {
            state_key_namespace(key)
                .map(|ns| !scope.contains(ns.as_str()))
                .unwrap_or(false)
        });
        self.pending_creates.retain(|key| {
            state_key_namespace(key)
                .map(|ns| !scope.contains(ns.as_str()))
                .unwrap_or(false)
        });
        self.basicauth_bindings.retain(|key, _| {
            state_key_namespace(key)
                .map(|ns| !scope.contains(ns.as_str()))
                .unwrap_or(false)
        });

        for proxy in &config.proxies {
            if !scope.contains(proxy.namespace.as_str()) {
                continue;
            }
            let key = state_key(&proxy.namespace, "Proxy", &proxy.id);
            self.resources.insert(key, managed_resource_marker());
        }
        for consumer in &config.consumers {
            if !scope.contains(consumer.namespace.as_str()) {
                continue;
            }
            let key = state_key(&consumer.namespace, "Consumer", &consumer.id);
            self.resources.insert(key, managed_resource_marker());
        }
        for upstream in &config.upstreams {
            if !scope.contains(upstream.namespace.as_str()) {
                continue;
            }
            let key = state_key(&upstream.namespace, "Upstream", &upstream.id);
            self.resources.insert(key, managed_resource_marker());
        }
        for pc in &config.plugin_configs {
            if !scope.contains(pc.namespace.as_str()) {
                continue;
            }
            let key = state_key(&pc.namespace, "PluginConfig", &pc.id);
            self.resources.insert(key, managed_resource_marker());
        }

        self.last_applied_at = Some(crate::timestamp::Timestamp::now().to_rfc3339());
        self.last_applied_commit = git_rev_parse_head();
    }

    /// Apply a single successful per-resource operation to `resources`.
    ///
    /// Use this for partial-failure-safe state updates: cmd_apply iterates
    /// `ApplyResult::applied_incremental` and calls this for each Op,
    /// leaving failed-op entries untouched. Critical for shared mode: a
    /// failed Delete must NOT remove its key from state, or the next run
    /// classifies the still-live resource as unmanaged and stops retrying
    /// deletion. Add/Modify prove the resource still exists in `desired` and
    /// store a non-secret ownership marker; Delete removes the key.
    /// Out-of-scope entries are never touched here.
    ///
    /// `desired` is the desired document's [`ResourceKeys`], built once by the
    /// caller for the whole run: looking each op up by scanning the document
    /// made recording a large apply O(n²).
    pub fn record_op(
        &mut self,
        op: &crate::apply::AppliedOp,
        desired: &ResourceKeys,
    ) -> crate::error::Result<()> {
        use crate::diff::resource_diff::DiffAction;
        let key = state_key(&op.namespace, &op.kind, &op.id);

        match op.action {
            DiffAction::Delete => {
                self.resources.remove(&key);
                self.pending_creates.remove(&key);
                self.basicauth_bindings.remove(&key);
            }
            DiffAction::Add | DiffAction::Modify => {
                if desired.contains(&key) {
                    self.resources
                        .insert(key.clone(), managed_resource_marker());
                    self.pending_creates.remove(&key);
                }
            }
        }
        Ok(())
    }

    /// Durably journal resources this run is about to create.
    ///
    /// The caller saves these reservations immediately before the first API
    /// mutation. A pending key is not ownership: it stays outside `resources`
    /// and therefore outside the shared-mode delete fence. On the next run,
    /// [`Self::reconcile_pending_creates`] keeps it pending until an
    /// idempotent update explicitly asserts repository ownership.
    /// Existing Modify/Delete ownership is already present and is intentionally
    /// left untouched until those operations succeed.
    pub fn reserve_adds(
        &mut self,
        diffs: &[crate::diff::resource_diff::ResourceDiff],
        desired: &GatewayConfig,
    ) -> crate::error::Result<usize> {
        use crate::diff::resource_diff::DiffAction;

        let desired = ResourceKeys::from_config(desired);
        let mut reserved = 0;
        for diff in diffs
            .iter()
            .filter(|diff| matches!(diff.action, DiffAction::Add))
        {
            let key = state_key(&diff.namespace, &diff.kind, &diff.id);
            if !desired.contains(&key) {
                return Err(crate::error::Error::Config(format!(
                    "cannot journal create for {} `{}` in namespace `{}` because it is absent from the desired configuration",
                    diff.kind, diff.id, diff.namespace
                )));
            }
            if !self.resources.contains_key(&key) && self.pending_creates.insert(key) {
                reserved += 1;
            }
        }
        Ok(reserved)
    }

    /// Reconcile write-ahead create records against an authoritative backup.
    ///
    /// Exact current desired/live equality is intentionally *not* enough to
    /// claim ownership: an administrator could have created the same row while
    /// our POST outcome was unknown. The pending key stays journaled so the
    /// apply target can issue an idempotent PUT and record ownership only after
    /// that explicit assertion succeeds. A row absent from both desired and
    /// live can be forgotten.
    ///
    /// The awkward case is a live row whose desired declaration disappeared.
    /// Its provenance is genuinely unknowable, but refusing to reconcile is
    /// the one response that must never be chosen: the journal is written by
    /// CI before the first POST and read by CI on the next run, so a hard
    /// error there wedges the environment until somebody hand-edits
    /// `.state/<env>.json` — which `state-guard.yml` exists to prevent. Every
    /// resolution below therefore drops the key and lets the *ordinary*
    /// ownership rules decide the row's fate:
    ///
    /// - [`PendingCreateScope::Shared`] — the row is not in `resources`, so
    ///   dropping the key leaves it outside the delete fence and it is
    ///   reported as unmanaged. It is never deleted. A warning names it,
    ///   because "gitforgeops may have created this and then forgot" is
    ///   exactly the kind of orphan an operator has to look at.
    /// - [`PendingCreateScope::Exclusive`] — the repo is authoritative for the
    ///   namespace, so the row is an ordinary prune candidate and the
    ///   large-prune guard applies to it like any other.
    /// - [`PendingCreateScope::FullReplace`] — `/restore` replaces the whole
    ///   namespace atomically; the journal has no say in what survives.
    ///
    /// Returns the keys that were forgotten and the warnings to surface.
    pub fn reconcile_pending_creates(
        &mut self,
        desired: &GatewayConfig,
        actual_by_namespace: &BTreeMap<String, GatewayConfig>,
        scope: PendingCreateScope,
    ) -> PendingCreateReconciliation {
        let pending = self.pending_creates.iter().cloned().collect::<Vec<_>>();
        let mut report = PendingCreateReconciliation::default();
        let desired = ResourceKeys::from_config(desired);
        let mut live_keys: HashMap<String, ResourceKeys> = HashMap::new();

        for key in pending {
            if self.resources.contains_key(&key) {
                self.pending_creates.remove(&key);
                report.forgotten += 1;
                continue;
            }

            // `validate_resource_keys()` rejects this shape on load and save,
            // so it should be unreachable. Drop it rather than erroring: a
            // journal entry nothing can parse is not a reason to refuse every
            // future apply.
            let Some(namespace) = state_key_namespace(&key) else {
                self.pending_creates.remove(&key);
                report.forgotten += 1;
                report.warnings.push(format!(
                    "dropped unparseable pending-create key {key:?} from the state journal"
                ));
                continue;
            };
            let Some(actual) = actual_by_namespace.get(&namespace) else {
                // A namespace filter can intentionally leave pending entries
                // outside this invocation's authoritative read scope.
                continue;
            };

            // Full replacement does not consult the journal at all, and the
            // restore is authoritative for every row in the namespace.
            if scope == PendingCreateScope::FullReplace {
                self.pending_creates.remove(&key);
                report.forgotten += 1;
                continue;
            }

            let desired_exists = desired.contains(&key);
            let live_exists = live_keys
                .entry(namespace.clone())
                .or_insert_with(|| ResourceKeys::from_config(actual))
                .contains(&key);
            match (desired_exists, live_exists) {
                (true, _) => {
                    // Still desired: keep the journal entry. An absent or
                    // different row takes the ordinary Add/Modify path; an
                    // exact row gets a synthetic idempotent Modify assertion.
                    // Either enters the managed fence only after success.
                }
                (false, false) => {
                    self.pending_creates.remove(&key);
                    report.forgotten += 1;
                }
                (false, true) => {
                    self.pending_creates.remove(&key);
                    report.forgotten += 1;
                    report.warnings.push(match scope {
                        PendingCreateScope::Shared => format!(
                            "pending create {key:?} names a row that is live on the gateway but no longer declared in this repository. Its provenance cannot be proven, so it is being forgotten and reported as UNMANAGED — gitforgeops will not delete it. If this repository created it, remove it through the gateway admin API by hand."
                        ),
                        PendingCreateScope::Exclusive => format!(
                            "pending create {key:?} names a row that is live on the gateway but no longer declared in this repository. Forgetting the journal entry; exclusive ownership means the ordinary prune path (and the large-prune guard) now decides its fate."
                        ),
                        // Handled above.
                        PendingCreateScope::FullReplace => format!(
                            "pending create {key:?} was forgotten before a full replacement of namespace `{namespace}`."
                        ),
                    });
                }
            }
        }

        report
    }

    /// Remove managed-ledger entries that an authoritative backup proves are
    /// absent both from the repository and the gateway.
    ///
    /// Without this garbage collection, externally deleted rows remain in the
    /// large-prune denominator forever and can dilute a later destructive
    /// change. Entries outside the current namespace read scope are untouched.
    ///
    /// A `basicauth` binding normally goes with its ledger entry. Exclusive
    /// `rotate` also certifies a live Consumer the ledger does not name yet, so
    /// in that mode the binding stays while the Consumer is both declared and
    /// live: the incremental apply that adopts the Consumer must not turn the
    /// password it just compared into drift. ([`Self::record_full_replace`]
    /// still clears it.) Shared mode drops it, because a shared claim compares
    /// the declared password with the raw live row and would refuse the
    /// unrecorded Consumer on every apply.
    pub fn reconcile_absent_managed_resources(
        &mut self,
        desired: &GatewayConfig,
        actual_by_namespace: &BTreeMap<String, GatewayConfig>,
        ownership: &OwnershipMode,
    ) -> usize {
        let before = self.resources.len();
        let desired = ResourceKeys::from_config(desired);
        let mut live_keys: HashMap<String, ResourceKeys> = HashMap::new();
        self.resources.retain(|key, _| {
            let Some(namespace) = state_key_namespace(key) else {
                // Loading/saving rejects malformed keys. Retain defensively so
                // this maintenance pass never turns corruption into deletion.
                return true;
            };
            let Some(actual) = actual_by_namespace.get(&namespace) else {
                return true;
            };
            desired.contains(key)
                || live_keys
                    .entry(namespace)
                    .or_insert_with(|| ResourceKeys::from_config(actual))
                    .contains(key)
        });
        let resources = &self.resources;
        self.basicauth_bindings.retain(|key, _| {
            let Some(namespace) = state_key_namespace(key) else {
                return true;
            };
            let Some(actual) = actual_by_namespace.get(&namespace) else {
                return true;
            };
            resources.contains_key(key)
                || (matches!(ownership, OwnershipMode::Exclusive)
                    && desired.contains(key)
                    && live_keys
                        .entry(namespace)
                        .or_insert_with(|| ResourceKeys::from_config(actual))
                        .contains(key))
        });
        before.saturating_sub(self.resources.len())
    }

    /// Drop all `resources` entries in `namespace` and rebuild from `desired`.
    /// Use only after a successful `apply_full_replace` for that namespace —
    /// /restore is atomic, so on success the namespace's live state is
    /// authoritative and equals `desired`.
    pub fn record_full_replace(&mut self, namespace: &str, desired: &GatewayConfig) {
        self.resources.retain(|key, _| {
            state_key_namespace(key)
                .map(|ns| ns != namespace)
                .unwrap_or(false)
        });
        self.pending_creates.retain(|key| {
            state_key_namespace(key)
                .map(|ns| ns != namespace)
                .unwrap_or(false)
        });
        self.basicauth_bindings.retain(|key, _| {
            state_key_namespace(key)
                .map(|ns| ns != namespace)
                .unwrap_or(false)
        });
        for p in desired.proxies.iter().filter(|p| p.namespace == namespace) {
            self.resources.insert(
                state_key(&p.namespace, "Proxy", &p.id),
                managed_resource_marker(),
            );
        }
        for c in desired
            .consumers
            .iter()
            .filter(|c| c.namespace == namespace)
        {
            self.resources.insert(
                state_key(&c.namespace, "Consumer", &c.id),
                managed_resource_marker(),
            );
        }
        for u in desired
            .upstreams
            .iter()
            .filter(|u| u.namespace == namespace)
        {
            self.resources.insert(
                state_key(&u.namespace, "Upstream", &u.id),
                managed_resource_marker(),
            );
        }
        for p in desired
            .plugin_configs
            .iter()
            .filter(|p| p.namespace == namespace)
        {
            self.resources.insert(
                state_key(&p.namespace, "PluginConfig", &p.id),
                managed_resource_marker(),
            );
        }
    }

    /// Stamp last_applied_* metadata. Call after recording per-op or
    /// full-replace results, so the timestamp reflects the latest run
    /// regardless of which code path updated `resources`.
    pub fn stamp_last_applied(&mut self) {
        self.last_applied_at = Some(crate::timestamp::Timestamp::now().to_rfc3339());
        self.last_applied_commit = git_rev_parse_head();
    }

    /// Stamp completion metadata only when the aggregate apply converged
    /// cleanly. Successful per-resource ownership updates are still persisted
    /// after a partial run, but `last_applied_*` must continue to identify the
    /// most recent commit that landed in full.
    pub fn stamp_last_applied_if_clean(&mut self, apply_succeeded: bool) {
        if apply_succeeded {
            self.stamp_last_applied();
        }
    }

    pub fn record_credential(
        &mut self,
        slot: &str,
        shard: u32,
        delivered_to: Option<&str>,
        delivered_run_id: Option<&str>,
    ) {
        let metadata = credential_metadata(slot, shard, delivered_to, delivered_run_id);
        self.credentials.insert(slot.to_string(), metadata);
    }

    /// Journal every slot an allocation committed to the GitHub Environment
    /// Secret.
    ///
    /// `outcome` holds only slots whose shard PUT succeeded: the full outcome
    /// of a completed allocation, or [`crate::secrets::AllocationFailure`]'s
    /// `partial` when a later shard failed. A shard that never reached GitHub
    /// is therefore never recorded. Only non-secret metadata is written (slot,
    /// shard, delivered login, run id and the allocating apply's
    /// [`AllocationBinding`]), never the value. The shard count grows to cover
    /// every committed shard.
    ///
    /// An allocation recorded after the last clean apply is what lets
    /// [`crate::secrets::ConsumerLedger`] recognize the retry of a failed
    /// apply, instead of refusing the slots it already wrote as revived. The
    /// binding limits that to the same apply.
    pub fn record_allocation(
        &mut self,
        outcome: &crate::secrets::AllocateOutcome,
        delivered_run_id: Option<&str>,
        binding: &AllocationBinding,
    ) {
        for slot in &outcome.allocated {
            let delivered_to = slot.delivered.as_ref().map(|d| d.login.as_str());
            let metadata = CredentialMetadata {
                allocation_commit: binding.revision.clone(),
                allocation_recipient: binding.recipient.clone(),
                ..credential_metadata(&slot.slot, slot.shard, delivered_to, delivered_run_id)
            };
            self.credentials.insert(slot.slot.clone(), metadata);
            let covered = slot.shard.saturating_add(1);
            self.credential_shard_count = self.credential_shard_count.max(covered);
        }
    }

    /// Record one audit row for a rule a verified override cleared. Taking the
    /// [`crate::policy::VerifiedOverride`] itself, never an inactive decision,
    /// means an override that cleared a gate always leaves its row.
    pub fn record_verified_override(
        &mut self,
        rule_id: &str,
        verified: &crate::policy::VerifiedOverride,
    ) {
        self.overrides.push(OverrideRecord {
            rule_id: rule_id.into(),
            commit: verified.applied_revision.clone(),
            approver: verified.approver.clone(),
            recorded_at: crate::timestamp::Timestamp::now().to_rfc3339(),
            pr_number: Some(verified.pr_number),
            authorized_head: Some(verified.authorized_head.clone()),
            review_id: Some(verified.review_id),
        });
    }

    /// True when this repository is on record as the publisher of the mesh
    /// document at `output_path`.
    ///
    /// Retraction is a destructive rewrite of a path the operator configured,
    /// so it is gated on provenance rather than on the file merely being
    /// there. An environment that never declared a `MeshConfig` fragment — or
    /// one whose destination was repointed at a file somebody else owns —
    /// answers `false` and is left alone.
    pub fn publishes_mesh_document(&self, output_path: &str) -> bool {
        self.mesh_document_path.as_deref() == Some(output_path)
    }

    /// Record `output_path` as this repository's mesh-document destination.
    ///
    /// Called for a retraction as well as an ordinary publish: a retracted
    /// document is still a gitforgeops artifact sitting at that path, and
    /// forgetting it would make the very next run report the empty document it
    /// just wrote as somebody else's file.
    pub fn record_mesh_publication(&mut self, output_path: &str) {
        self.mesh_document_path = Some(output_path.to_string());
    }

    pub fn set_consumer_basicauth_bindings(
        &mut self,
        namespace: &str,
        id: &str,
        bindings: Option<Vec<String>>,
    ) {
        let key = state_key(namespace, "Consumer", id);
        match bindings {
            Some(values) if !values.is_empty() && values.iter().any(|v| !v.is_empty()) => {
                self.basicauth_bindings.insert(key, values);
            }
            _ => {
                self.basicauth_bindings.remove(&key);
            }
        }
    }

    /// Update a single `basicauth` array slot binding without certifying or
    /// discarding untouched sibling indices (used by `rotate`). Even if the
    /// live `basicauth` array length differs from the previously recorded
    /// ledger vector (e.g. an entry was appended or removed on the gateway),
    /// bindings at surviving sibling indices are preserved and re-checked on
    /// every subsequent comparison.
    pub fn update_consumer_basicauth_binding_at_index(
        &mut self,
        namespace: &str,
        id: &str,
        index: usize,
        total_len: usize,
        binding: Option<String>,
    ) {
        let Some(tag) = binding else {
            self.clear_consumer_basicauth_binding_at_index(namespace, id, index);
            return;
        };
        if total_len == 0 || index >= total_len {
            return;
        }
        let key = state_key(namespace, "Consumer", id);
        let mut entries = self.basicauth_bindings.remove(&key).unwrap_or_default();
        entries.resize(total_len, String::new());
        entries[index] = tag;
        if entries.iter().any(|v| !v.is_empty()) {
            self.basicauth_bindings.insert(key, entries);
        }
    }

    /// Clear a single `basicauth` array slot binding when rotation verification
    /// fails, preserving all surviving sibling bindings and leaving the ledger
    /// untouched when there is no stale tag at `index` to clear.
    pub fn clear_consumer_basicauth_binding_at_index(
        &mut self,
        namespace: &str,
        id: &str,
        index: usize,
    ) {
        let key = state_key(namespace, "Consumer", id);
        let Some(existing) = self.basicauth_bindings.get_mut(&key) else {
            return;
        };
        if index >= existing.len() {
            return;
        }
        existing[index].clear();
        if existing.iter().all(String::is_empty) {
            self.basicauth_bindings.remove(&key);
        }
    }

    pub fn previously_managed_keys(&self) -> std::collections::HashSet<String> {
        self.resources.keys().cloned().collect()
    }
}

/// Which ownership rules apply to a run reconciling its pending-create journal.
///
/// The journal never decides an outcome on its own; it only says which of the
/// ordinary rules a forgotten row falls back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingCreateScope {
    /// Shared ownership: an undeclared live row is unmanaged and untouchable.
    Shared,
    /// Exclusive ownership: an undeclared live row is an ordinary prune
    /// candidate, subject to the large-prune guard.
    Exclusive,
    /// `full_replace`: `/restore` is authoritative for the whole namespace.
    FullReplace,
}

/// Outcome of [`StateFile::reconcile_pending_creates`].
#[derive(Debug, Default)]
pub struct PendingCreateReconciliation {
    /// Journal entries removed by this pass.
    pub forgotten: usize,
    /// Operator-facing lines about rows whose provenance could not be proven.
    pub warnings: Vec<String>,
}

impl PendingCreateReconciliation {
    pub fn changed(&self) -> bool {
        self.forgotten > 0
    }
}

/// Every `namespace:Kind:id` state key a gateway document declares.
///
/// Built once per document so each existence check is a set lookup rather
/// than a scan of the document; the ledger operations check one key per
/// applied op, pending create or managed entry.
#[derive(Debug, Clone, Default)]
pub struct ResourceKeys(HashSet<String>);

impl ResourceKeys {
    pub fn from_config(config: &GatewayConfig) -> Self {
        let proxies = config
            .proxies
            .iter()
            .map(|r| state_key(&r.namespace, "Proxy", &r.id));
        let consumers = config
            .consumers
            .iter()
            .map(|r| state_key(&r.namespace, "Consumer", &r.id));
        let upstreams = config
            .upstreams
            .iter()
            .map(|r| state_key(&r.namespace, "Upstream", &r.id));
        let plugin_configs = config
            .plugin_configs
            .iter()
            .map(|r| state_key(&r.namespace, "PluginConfig", &r.id));
        Self(
            proxies
                .chain(consumers)
                .chain(upstreams)
                .chain(plugin_configs)
                .collect(),
        )
    }

    pub fn contains(&self, key: &str) -> bool {
        self.0.contains(key)
    }
}

fn managed_resource_marker() -> String {
    // Only the key participates in ownership reconciliation. The value is a
    // constant so the ledger never hashes resource content (which can include
    // resolved credentials).
    "managed:v1".to_string()
}

/// Unbound metadata for a slot written now. A rotation records exactly this,
/// so it clears any earlier [`AllocationBinding`].
fn credential_metadata(
    slot: &str,
    shard: u32,
    delivered_to: Option<&str>,
    delivered_run_id: Option<&str>,
) -> CredentialMetadata {
    CredentialMetadata {
        slot: slot.to_string(),
        shard,
        last_rotated: crate::timestamp::Timestamp::now().to_rfc3339(),
        delivered_to: delivered_to.map(str::to_string),
        delivered_run_id: delivered_run_id.map(str::to_string),
        allocation_commit: None,
        allocation_recipient: None,
    }
}

fn git_rev_parse_head() -> Option<String> {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}
