//! Two file-mode environments that publish to one file, reported before the merge.
//!
//! The bundled workflows publish `assembled/<env>.yaml`, the gateway document,
//! and `assembled/<env>-mesh.yaml`, the mesh document. The second is also the
//! gateway document of an environment named `<env>-mesh` (#884), and
//! `apply-on-merge.yml` refuses an apply that would replace the other
//! environment's document (`.github/scripts/output_files.py`).
//!
//! `validate` reports an **error** only when it is told that its environment is
//! in file mode and the file holds the other environment's document: that apply
//! would be refused now. What only the committed files suggest is a
//! **warning**, because they may be left over from an earlier mode, and a
//! pull-request job sees no mode.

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
    /// `Error` when the apply would be refused now, `Warning` when it may be.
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
/// the run was told it. `publishes_mesh` says whether an environment's
/// assembled configuration has a mesh document; it is asked only about a
/// declared pair.
///
/// Silent when nothing can collide: `environment` is told to be in API mode
/// (then no file is read), no mesh document is or was published, or one of the
/// two was applied and left its own path empty, as API mode does. Silent too
/// when `environment` holds the file: the other one's `validate` reports it.
pub fn output_file_findings(
    root: &Path,
    environment: &str,
    mode: Option<&GatewayMode>,
    declared: &[String],
    publishes_mesh: impl Fn(&str) -> bool,
) -> crate::error::Result<Vec<OutputFileFinding>> {
    if mode == Some(&GatewayMode::Api) {
        return Ok(Vec::new());
    }
    let told_file_mode = mode.is_some();
    let is_declared = |name: &str| declared.iter().any(|other| other == name);
    let gateway_owner = format!("{environment}{MESH_SUFFIX}");
    let pairs = [
        environment
            .strip_suffix(MESH_SUFFIX)
            .filter(|mesh_owner| is_declared(mesh_owner))
            .map(|mesh_owner| (mesh_owner, environment)),
        is_declared(&gateway_owner).then_some((environment, gateway_owner.as_str())),
    ];
    let applied_in_api_mode = |name: &str| {
        !(told_file_mode && name == environment)
            && root.join(StateFile::path_for(name)).is_file()
            && !root.join(format!("assembled/{name}.yaml")).exists()
    };

    let mut findings = Vec::new();
    for (mesh_owner, gateway_owner) in pairs.into_iter().flatten() {
        let path = format!("assembled/{gateway_owner}.yaml");
        let holder = read_bounded_repo_file(&root.join(&path), MAX_DOCUMENT_BYTES)?
            .as_deref()
            .and_then(document_kind)
            .map(|document| match document {
                Document::Mesh => mesh_owner,
                Document::Gateway => gateway_owner,
            });
        if holder == Some(environment) {
            continue;
        }
        if holder != Some(mesh_owner) {
            // An unreadable ledger fails its own environment's commands.
            let publishes = StateFile::load_in_dir(root, mesh_owner)
                .is_ok_and(|ledger| ledger.publishes_mesh_document(&path))
                || publishes_mesh(mesh_owner);
            if !publishes || applied_in_api_mode(mesh_owner) {
                continue;
            }
        }
        if applied_in_api_mode(gateway_owner) {
            continue;
        }
        findings.push(match holder {
            Some(holder) if told_file_mode => OutputFileFinding {
                severity: Severity::Error,
                message: replaces(&path, environment, holder, holder == mesh_owner),
            },
            _ => OutputFileFinding {
                severity: Severity::Warning,
                message: format!(
                    "Environments '{mesh_owner}' and '{gateway_owner}' share {path} if both are \
                     applied in file mode: it is the mesh document of the first and the gateway \
                     document of the second. {} {SEE}",
                    match holder {
                        Some(holder) => format!(
                            "It now holds the document of '{holder}', so a file-mode apply of \
                             '{environment}' is refused."
                        ),
                        None => "Once one of them owns the file, a file-mode apply of the other \
                                 is refused."
                            .to_string(),
                    }
                ),
            },
        });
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
         apply-on-merge.yml refuses. {SEE} If '{owner}' no longer publishes it in file \
         mode, delete the file instead."
    )
}
