//! Two file-mode environments that publish to one file, reported before the merge.
//!
//! The bundled workflows publish `assembled/<env>.yaml`, the gateway document,
//! and `assembled/<env>-mesh.yaml`, the mesh document. The second is also the
//! gateway document of an environment named `<env>-mesh` (#884).
//! `apply-on-merge.yml` refuses an apply that would replace the other
//! environment's document (`.github/scripts/output_files.py`). `validate`
//! applies the same rule to the same committed files, so that the pull request
//! already says so.
//!
//! The pair only collides when both environments are applied in file mode and
//! `<env>` publishes mesh policy. The mode is a GitHub Environment variable,
//! which a pull-request job does not see. There it is read from what earlier
//! applies committed: a gateway document at `assembled/<env>.yaml` means file
//! mode, a ledger without one means API mode, and neither means unknown.

use std::path::Path;

use crate::config::{read_bounded_repo_file, GatewayMode};
use crate::policy::Severity;
use crate::state::StateFile;

const MESH_SUFFIX: &str = "-mesh";

/// Largest published document read, as large as any document this tool takes
/// from a gateway or a backup file.
const MAX_DOCUMENT_BYTES: u64 = 64 * 1024 * 1024;

const SEE: &str = "Rename one of them in .gitforgeops/config.yaml; see docs/quickstart.md.";

/// One shared output file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputFileFinding {
    /// `Error` when an apply would replace the other environment's document,
    /// `Warning` while that cannot be told yet.
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Document {
    Gateway,
    Mesh,
}

/// Which of the two documents a file holds; `None` for anything else.
///
/// Both are written in block style, so their top-level keys, and nothing
/// nested or quoted, start a line. The same test as `output_files.py`.
fn document_kind(content: &str) -> Option<Document> {
    let starts = |keys: &[&str]| {
        content
            .split('\n')
            .any(|line| keys.iter().any(|key| line.starts_with(key)))
    };
    if starts(&["mesh:"]) {
        Some(Document::Mesh)
    } else if starts(&["proxies:", "consumers:", "plugin_configs:", "upstreams:"]) {
        Some(Document::Gateway)
    } else {
        None
    }
}

/// Report every output file `environment` shares with another declared one.
///
/// `root` is the checkout. `mode` is the environment's own gateway mode when
/// the run was told it, `None` when it only has the default. `publishes_mesh`
/// says whether an environment's assembled configuration has a mesh document;
/// it is asked only about a declared pair.
///
/// Nothing is reported when `environment` already owns the file (the other
/// environment's own `validate` reports that), when either is in API mode, or
/// when no mesh document is or was published.
pub fn output_file_findings(
    root: &Path,
    environment: &str,
    mode: Option<&GatewayMode>,
    declared: &[String],
    publishes_mesh: impl Fn(&str) -> bool,
) -> crate::error::Result<Vec<OutputFileFinding>> {
    let is_declared = |name: &str| declared.iter().any(|other| other == name);
    let gateway_owner = format!("{environment}{MESH_SUFFIX}");
    let pairs = [
        environment
            .strip_suffix(MESH_SUFFIX)
            .filter(|mesh_owner| is_declared(mesh_owner))
            .map(|mesh_owner| (mesh_owner, environment)),
        is_declared(&gateway_owner).then_some((environment, gateway_owner.as_str())),
    ];

    let document = |name: &str| -> crate::error::Result<Option<Document>> {
        let path = root.join("assembled").join(format!("{name}.yaml"));
        Ok(read_bounded_repo_file(&path, MAX_DOCUMENT_BYTES)?
            .as_deref()
            .and_then(document_kind))
    };
    // `None`: not known.
    let in_file_mode = |name: &str| -> crate::error::Result<Option<bool>> {
        if let Some(mode) = mode.filter(|_| name == environment) {
            return Ok(Some(*mode == GatewayMode::File));
        }
        if document(name)? == Some(Document::Gateway) {
            return Ok(Some(true));
        }
        let applied = root.join(StateFile::path_for(name)).is_file();
        Ok(applied.then_some(false))
    };

    let mut findings = Vec::new();
    for (mesh_owner, gateway_owner) in pairs.into_iter().flatten() {
        let path = format!("assembled/{gateway_owner}.yaml");
        let holds = document(gateway_owner)?;
        let owned_by = match holds {
            Some(Document::Mesh) => Some(mesh_owner),
            Some(Document::Gateway) => Some(gateway_owner),
            None => None,
        };
        if owned_by == Some(environment) {
            continue;
        }
        let publishes = owned_by == Some(mesh_owner)
            || StateFile::load_in_dir(root, mesh_owner)?.publishes_mesh_document(&path)
            || publishes_mesh(mesh_owner);
        if !publishes {
            continue;
        }
        // A mesh document at the path was published in file mode.
        let mesh_in_file_mode = if owned_by == Some(mesh_owner) {
            Some(true)
        } else {
            in_file_mode(mesh_owner)?
        };
        let finding = match (mesh_in_file_mode, in_file_mode(gateway_owner)?, owned_by) {
            (Some(false), _, _) | (_, Some(false), _) => continue,
            (Some(true), Some(true), Some(owner)) => OutputFileFinding {
                severity: Severity::Error,
                message: replaces(&path, environment, owner, owner == mesh_owner),
            },
            _ => OutputFileFinding {
                severity: Severity::Warning,
                message: format!(
                    "Environments '{mesh_owner}' and '{gateway_owner}' share {path} if both are \
                     applied in file mode: it is the mesh document of the first and the gateway \
                     document of the second. Nothing committed shows yet that both are. Once one \
                     of them owns the file, the apply of the other is refused. {SEE}"
                ),
            },
        };
        findings.push(finding);
    }
    Ok(findings)
}

fn replaces(path: &str, environment: &str, owner: &str, owner_publishes_mesh: bool) -> String {
    let (theirs, ours) = if owner_publishes_mesh {
        ("mesh", "gateway")
    } else {
        ("gateway", "mesh")
    };
    format!(
        "{path} holds the {theirs} document of environment '{owner}', and applying environment \
         '{environment}' in file mode would replace it by its own {ours} document, which \
         apply-on-merge.yml refuses. {SEE} If one of them no longer uses file mode, delete the \
         gateway or mesh document it left in assembled/ instead."
    )
}
