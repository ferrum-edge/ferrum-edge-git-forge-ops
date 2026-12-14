use std::collections::HashMap;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use super::schema::Resource;
use super::strict::{self, LoadOptions};
use crate::diagnostics::{safe_line, safe_path};

/// Walk `resources/<namespace>/` directories and parse each `.yaml`/`.yml` file
/// as a `Resource`. Returns `(namespace, Resource)` pairs.
///
/// Directory structure expected:
/// ```text
/// resources/
///   <namespace>/
///     proxies/    -> Proxy resources
///     consumers/  -> Consumer resources
///     upstreams/  -> Upstream resources
///     plugins/    -> PluginConfig resources
///     mesh/       -> MeshConfig fragments
/// ```
///
/// Files starting with `_` are skipped (convention for examples/templates).
///
/// `mesh/` differs from the four gateway directories: its files are
/// *fragments* of one shared mesh document rather than individually
/// addressable gateway resources, and a mesh document has no top-level
/// namespace of its own. The directory namespace is recorded for
/// `FERRUM_NAMESPACE` filtering and overlay matching only; the namespaces
/// that matter to the mesh live inside each workload / service / policy
/// entry. A mesh fragment with no explicit `id` is named after its file stem
/// so overlays have something stable to target, and two fragments with the
/// same name in one namespace are rejected, naming both files.
///
/// A Proxy, Consumer, Upstream or PluginConfig may also state
/// `spec.namespace`. [`super::assemble`] keeps any value except `ferrum` and
/// replaces `ferrum`, which is also what an omitted field deserializes to,
/// with the directory namespace. When the file states a namespace that
/// differs from its directory, the loader warns on stderr and says which one
/// wins (#844); placement itself is unchanged.
pub fn load_resources(resources_dir: &Path) -> crate::error::Result<Vec<(String, Resource)>> {
    load_resources_with_options(resources_dir, LoadOptions::STRICT)
}

/// [`load_resources`] with an explicit unknown-field policy.
///
/// `main` passes the policy derived from `FERRUM_ALLOW_UNKNOWN_FIELDS`; every
/// other caller gets the fail-closed default from [`load_resources`].
pub fn load_resources_with_options(
    resources_dir: &Path,
    options: LoadOptions,
) -> crate::error::Result<Vec<(String, Resource)>> {
    let root_metadata = match std::fs::symlink_metadata(resources_dir) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(crate::error::Error::NoResourcesDir(
                resources_dir.to_path_buf(),
            ));
        }
        Err(source) => {
            return Err(crate::error::Error::FileRead {
                path: resources_dir.to_path_buf(),
                source,
            });
        }
    };
    if root_metadata.file_type().is_symlink() {
        return Err(crate::error::Error::ConfigSymlink(
            resources_dir.to_path_buf(),
        ));
    }
    if !root_metadata.is_dir() {
        return Err(crate::error::Error::NoResourcesDir(
            resources_dir.to_path_buf(),
        ));
    }

    let mut results = Vec::new();

    // Iterate namespace directories directly under resources/
    let namespace_entries =
        std::fs::read_dir(resources_dir).map_err(|source| crate::error::Error::FileRead {
            path: resources_dir.to_path_buf(),
            source,
        })?;
    let mut namespace_entries = namespace_entries
        .map(|entry| {
            entry.map_err(|source| crate::error::Error::FileRead {
                path: resources_dir.to_path_buf(),
                source,
            })
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    namespace_entries.sort_by_key(std::fs::DirEntry::file_name);

    for ns_entry in namespace_entries {
        let ns_path = ns_entry.path();
        let ns_type = ns_entry
            .file_type()
            .map_err(|source| crate::error::Error::FileRead {
                path: ns_path.clone(),
                source,
            })?;
        if ns_type.is_symlink() {
            return Err(crate::error::Error::ConfigSymlink(ns_path));
        }
        if !ns_type.is_dir() {
            if ns_type.is_file() {
                if strict::enabled_yaml_file(&ns_path, "resource tree")? {
                    return Err(crate::error::Error::Config(format!(
                        "YAML file is outside a namespace directory in resource tree: {}",
                        ns_path.display()
                    )));
                }
            } else {
                return Err(crate::error::Error::Config(format!(
                    "special filesystem entry is forbidden in resource tree: {}",
                    ns_path.display()
                )));
            }
            continue;
        }

        let namespace = ns_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                crate::error::Error::Config(format!(
                    "resource namespace directory is not valid UTF-8 or is empty: {}",
                    ns_path.display()
                ))
            })?
            .to_string();

        strict::validate_namespace_tree(&ns_path, "resource tree")?;

        // Fragment id -> source file, for this directory namespace.
        let mut mesh_fragment_files: HashMap<String, PathBuf> = HashMap::new();

        // Walk subdirectories: proxies/, consumers/, upstreams/, plugins/, mesh/
        for (subdir, expected_kind) in strict::RESOURCE_SUBDIRECTORIES {
            let subdir_path = ns_path.join(subdir);
            let subdir_metadata = match std::fs::symlink_metadata(&subdir_path) {
                Ok(metadata) => metadata,
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(crate::error::Error::FileRead {
                        path: subdir_path,
                        source,
                    });
                }
            };
            if subdir_metadata.file_type().is_symlink() {
                return Err(crate::error::Error::ConfigSymlink(subdir_path));
            }
            if !subdir_metadata.is_dir() {
                return Err(crate::error::Error::ConfigNotDirectory(subdir_path));
            }

            let mut paths = Vec::new();
            for entry in WalkDir::new(&subdir_path).follow_links(false) {
                let entry = entry.map_err(|source| {
                    let path = source
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| subdir_path.clone());
                    crate::error::Error::WalkDir { path, source }
                })?;
                let path = entry.path();
                if entry.file_type().is_symlink() {
                    return Err(crate::error::Error::ConfigSymlink(path.to_path_buf()));
                }
                if !entry.file_type().is_file() {
                    if !entry.file_type().is_dir() {
                        return Err(crate::error::Error::Config(format!(
                            "special filesystem entry is forbidden in resource tree: {}",
                            path.display()
                        )));
                    }
                    continue;
                }

                if !strict::enabled_yaml_file(path, "resource tree")? {
                    continue;
                }

                paths.push(path.to_path_buf());
            }
            paths.sort();

            for path in paths {
                let contents = super::repo_file::read_tree_file(&path)?;

                // Read the stated namespace from the YAML itself: after
                // deserialization an explicit `ferrum` and an omitted field
                // are the same string.
                let value = strict::yaml_file_value(&contents, &path)?;
                let stated_namespace = value
                    .get("spec")
                    .and_then(|spec| spec.get("namespace"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                let mut resource = strict::resource_from_json_value(value, &path, options)?;
                let declared_kind = strict::resource_kind(&resource);
                if declared_kind != expected_kind {
                    return Err(crate::error::Error::Config(format!(
                        "resource file {} declares kind {declared_kind:?} but is under {subdir}/ ({expected_kind})",
                        path.display()
                    )));
                }

                if !matches!(resource, Resource::MeshConfig { .. }) {
                    if let Some(stated) = stated_namespace.as_deref() {
                        if let Some(warning) = namespace_mismatch_warning(&namespace, stated) {
                            // stderr, never stdout: `export` writes YAML there.
                            crate::eoutln!("Warning: {}: {}", safe_path(&path), safe_line(warning));
                        }
                    }
                }

                // Mesh fragments have no id inside the mesh schema, so an
                // unnamed one takes the file stem. Overlays match on that
                // name; without it, two fragments in the same namespace would
                // be indistinguishable to `apply_overlay`.
                if let Resource::MeshConfig { id, .. } = &mut resource {
                    if let Some(raw) = id.as_deref() {
                        if raw.trim() != raw {
                            return Err(crate::error::Error::Config(format!(
                                "resource file {} declares a MeshConfig id with surrounding \
                                 whitespace; fragment ids are matched exactly, so remove the \
                                 whitespace",
                                path.display()
                            )));
                        }
                    }
                    if id.as_deref().map(str::trim).unwrap_or("").is_empty() {
                        *id = path
                            .file_stem()
                            .and_then(|stem| stem.to_str())
                            .map(|stem| stem.to_string());
                    }
                    // Two fragments sharing a name would merge into one
                    // ambiguous document and leave overlays unable to say
                    // which one they target, so reject them here, the same
                    // way duplicate gateway keys are rejected.
                    if let Some(fragment_id) = id.clone() {
                        if let Some(previous) =
                            mesh_fragment_files.insert(fragment_id.clone(), path.clone())
                        {
                            return Err(crate::error::Error::Config(format!(
                                "duplicate MeshConfig fragment {namespace}/mesh/{fragment_id} in {} \
                                 and {}; a fragment id (top-level `id`, or the file stem) must be \
                                 unique within its namespace — rename one fragment or merge them",
                                previous.display(),
                                path.display()
                            )));
                        }
                    }
                }

                results.push((namespace.clone(), resource));
            }
        }
    }

    Ok(results)
}

/// The warning for a gateway resource whose explicit `spec.namespace` differs
/// from the namespace its directory implies, naming the namespace it is
/// deployed to. `None` when they agree.
///
/// Mirrors [`super::assemble`]: an explicit `ferrum` is indistinguishable
/// from an omitted field there, so the directory wins; any other explicit
/// value wins over the directory.
pub fn namespace_mismatch_warning(directory: &str, stated: &str) -> Option<String> {
    if stated == directory {
        return None;
    }
    Some(if stated == "ferrum" {
        format!(
            "spec.namespace is 'ferrum' but the file is under resources/{directory}/; the \
             directory wins and the resource is deployed to namespace '{directory}', because an \
             explicit 'ferrum' is treated like an omitted field. Move the file to \
             resources/ferrum/ to deploy it there, or remove spec.namespace."
        )
    } else {
        format!(
            "spec.namespace '{stated}' differs from the directory resources/{directory}/; the \
             explicit namespace wins and the resource is deployed to namespace '{stated}', not \
             '{directory}'. Move the file to resources/{stated}/, or remove spec.namespace to \
             deploy it to '{directory}'."
        )
    })
}
