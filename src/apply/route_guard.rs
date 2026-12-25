//! Keeps routes protected while incremental apply writes one row at a time.
//!
//! The plan is reviewed as a whole, but incremental apply reaches it through a
//! sequence of single-row writes, any of which can fail. Which plugins run on a
//! proxy depends on several of those rows: its association list, the scoped
//! configs it lists, and every enabled `global` config in the namespace, which
//! no proxy ever lists. [`RouteGuard`] replays the sequence against the live
//! rows and answers two questions before each write:
//!
//! * may this **proxy** be written? Not while a plugin config it depends on
//!   failed to write, whether it lists that config or a `global` one covers it
//!   ([`RouteGuard::failed_dependencies`]);
//! * may this **plugin config** be written? Not when some proxy would lose
//!   protection it has now and is meant to keep
//!   ([`RouteGuard::exposed_by`]).
//!
//! The second question is also asked for the whole ordered plan before
//! anything is written ([`coverage_gaps`]), so a change that cannot be made
//! without such a gap is refused up front instead of halfway through.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::api_target::order_incremental_diffs;
use crate::config::schema::{PluginAssociation, PluginConfig, PluginScope, Proxy};
use crate::config::{ApplyStrategy, GatewayConfig};
use crate::diff::resource_diff::{DiffAction, ResourceDiff};
use crate::plugin_catalog::{
    auth_coverage, effective_plugins, guards_requests, AuthAllowlist, EnabledPlugins,
    PluginProtocol,
};

/// Most proxies one message names.
const LISTED_PROXIES: usize = 10;

/// What stands between a caller and one proxy's backend.
#[derive(Debug, Default)]
struct Protection {
    /// Request protocols on which an unconditional authenticator runs.
    authenticated: BTreeSet<PluginProtocol>,
    /// Names of the effective plugins that can refuse a request
    /// ([`guards_requests`]), each with `false`, and again with `true` when an
    /// instance runs on every request rather than only on those its trigger
    /// matches.
    guards: BTreeSet<(String, bool)>,
}

impl Protection {
    /// Does `after` lack something `self` provides and `planned` keeps?
    ///
    /// `planned` is `None` for a proxy the plan deletes: until that delete
    /// lands the proxy still serves traffic, so it keeps everything it has.
    fn loses(&self, after: &Protection, planned: Option<&Protection>) -> bool {
        self.authenticated.iter().any(|protocol| {
            !after.authenticated.contains(protocol)
                && planned.is_none_or(|planned| planned.authenticated.contains(protocol))
        }) || self.guards.iter().any(|guard| {
            !after.guards.contains(guard)
                && planned.is_none_or(|planned| planned.guards.contains(guard))
        })
    }
}

/// One plugin config write: the row it leaves behind, or `None` for a delete.
#[derive(Clone, Copy)]
struct PluginWrite<'c, 'a> {
    id: &'c str,
    row: Option<&'a PluginConfig>,
}

impl PluginWrite<'_, '_> {
    /// `proxy` with the association change Ferrum Edge makes in the same
    /// transaction: a `proxy` config is attached to its target and to nothing
    /// else, a `global` or deleted config to nothing, and a `proxy_group`
    /// config keeps the associations it has.
    fn rewire<'p>(&self, proxy: &'p Proxy) -> Cow<'p, Proxy> {
        let attached = lists(proxy, self.id);
        let wanted = match self.row {
            None => false,
            Some(row) => match row.scope {
                PluginScope::Global => false,
                PluginScope::ProxyGroup => attached,
                PluginScope::Proxy => row.proxy_id.as_deref() == Some(proxy.id.as_str()),
            },
        };
        if attached == wanted {
            return Cow::Borrowed(proxy);
        }
        let mut proxy = proxy.clone();
        if wanted {
            proxy.plugins.push(PluginAssociation {
                plugin_config_id: self.id.to_string(),
            });
        } else {
            proxy
                .plugins
                .retain(|association| association.plugin_config_id != self.id);
        }
        Cow::Owned(proxy)
    }
}

fn lists(proxy: &Proxy, plugin_id: &str) -> bool {
    proxy
        .plugins
        .iter()
        .any(|association| association.plugin_config_id == plugin_id)
}

/// One namespace's proxies and plugin configs at a point of the run.
#[derive(Clone)]
struct GatewayRows<'a> {
    proxies: BTreeMap<String, Cow<'a, Proxy>>,
    /// Plugin config id to the ids of the proxies whose association list names
    /// it, whether or not such a config exists. Kept in step with `proxies` by
    /// [`GatewayRows::store_proxy`] and [`GatewayRows::remove_proxy`], the only
    /// two places that change it.
    listed_by: BTreeMap<String, BTreeSet<String>>,
    plugins: BTreeMap<String, &'a PluginConfig>,
    /// Ids of the `global` plugin configs.
    globals: BTreeSet<String>,
}

impl<'a> GatewayRows<'a> {
    fn of(config: &'a GatewayConfig, namespace: &str) -> Self {
        let mut rows = Self {
            proxies: BTreeMap::new(),
            listed_by: BTreeMap::new(),
            plugins: BTreeMap::new(),
            globals: BTreeSet::new(),
        };
        for proxy in config.proxies.iter().filter(|p| p.namespace == namespace) {
            rows.store_proxy(Cow::Borrowed(proxy));
        }
        for plugin in config
            .plugin_configs
            .iter()
            .filter(|p| p.namespace == namespace)
        {
            rows.store_plugin(plugin);
        }
        rows
    }

    fn store_proxy(&mut self, proxy: Cow<'a, Proxy>) {
        self.remove_proxy(&proxy.id);
        for association in &proxy.plugins {
            self.listed_by
                .entry(association.plugin_config_id.clone())
                .or_default()
                .insert(proxy.id.clone());
        }
        self.proxies.insert(proxy.id.clone(), proxy);
    }

    fn remove_proxy(&mut self, id: &str) {
        let Some(proxy) = self.proxies.remove(id) else {
            return;
        };
        for association in &proxy.plugins {
            // Gone already when the proxy lists the same config twice.
            if let Some(listing) = self.listed_by.get_mut(&association.plugin_config_id) {
                listing.remove(id);
                if listing.is_empty() {
                    self.listed_by.remove(&association.plugin_config_id);
                }
            }
        }
    }

    /// The proxies a write to plugin config `id` can concern when neither side
    /// of it is `global`, in id order: the ones that list it, and the one the
    /// written row names as its target.
    fn related_proxies(&self, write: PluginWrite<'_, 'a>) -> BTreeSet<&str> {
        self.listed_by
            .get(write.id)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .chain(write.row.and_then(|row| row.proxy_id.as_deref()))
            .collect()
    }

    fn store_plugin(&mut self, plugin: &'a PluginConfig) {
        if plugin.scope == PluginScope::Global {
            self.globals.insert(plugin.id.clone());
        } else {
            self.globals.remove(&plugin.id);
        }
        self.plugins.insert(plugin.id.clone(), plugin);
    }

    /// Every plugin config that can be effective on `proxy`: the globals and
    /// the ones it lists, as they stand after `write`.
    fn candidates(&self, proxy: &Proxy, write: Option<PluginWrite<'_, 'a>>) -> EnabledPlugins<'a> {
        let written = write.map(|write| write.id);
        let ids: BTreeSet<&str> = self
            .globals
            .iter()
            .map(String::as_str)
            .chain(
                proxy
                    .plugins
                    .iter()
                    .map(|association| association.plugin_config_id.as_str()),
            )
            .filter(|id| Some(*id) != written)
            .collect();
        EnabledPlugins::from_plugins(
            ids.into_iter()
                .filter_map(|id| self.plugins.get(id).copied())
                .chain(write.and_then(|write| write.row)),
        )
    }

    fn protection(
        &self,
        proxy: &Proxy,
        write: Option<PluginWrite<'_, 'a>>,
        authenticators: &AuthAllowlist,
    ) -> Protection {
        let enabled = self.candidates(proxy, write);
        let coverage = auth_coverage(&enabled, proxy, authenticators);
        let mut protection = Protection::default();
        if coverage.listener_establishes_identity {
            protection.authenticated = coverage
                .transport
                .request_protocols()
                .iter()
                .copied()
                .filter(|protocol| !coverage.uncovered.contains(protocol))
                .collect();
        }
        for plugin in effective_plugins(&enabled, proxy) {
            if !guards_requests(&plugin.plugin_name) {
                continue;
            }
            protection
                .guards
                .insert((plugin.plugin_name.clone(), false));
            if !plugin.is_conditional() {
                protection.guards.insert((plugin.plugin_name.clone(), true));
            }
        }
        protection
    }

    fn write_plugin(&mut self, write: PluginWrite<'_, 'a>) {
        // Any other proxy neither lists the config nor becomes its target, so
        // the write leaves its associations alone.
        let rewired: Vec<Proxy> = self
            .related_proxies(write)
            .into_iter()
            .filter_map(|id| self.proxies.get(id))
            .filter_map(|proxy| match write.rewire(proxy) {
                Cow::Owned(rewired) => Some(rewired),
                Cow::Borrowed(_) => None,
            })
            .collect();
        for proxy in rewired {
            self.store_proxy(Cow::Owned(proxy));
        }
        match write.row {
            Some(plugin) => self.store_plugin(plugin),
            None => {
                self.plugins.remove(write.id);
                self.globals.remove(write.id);
            }
        }
    }
}

/// The repository's rows, by id.
struct DesiredRows<'a> {
    proxies: BTreeMap<&'a str, &'a Proxy>,
    plugins: BTreeMap<&'a str, &'a PluginConfig>,
}

impl<'a> DesiredRows<'a> {
    fn of(config: &'a GatewayConfig, namespace: &str) -> Self {
        Self {
            proxies: config
                .proxies
                .iter()
                .filter(|p| p.namespace == namespace)
                .map(|p| (p.id.as_str(), p))
                .collect(),
            plugins: config
                .plugin_configs
                .iter()
                .filter(|p| p.namespace == namespace)
                .map(|p| (p.id.as_str(), p))
                .collect(),
        }
    }

    /// The write `action` on plugin config `id` makes. `None` when the
    /// repository declares no such row, which apply does not write either.
    fn plugin_write<'c>(&self, action: &DiffAction, id: &'c str) -> Option<PluginWrite<'c, 'a>> {
        if *action == DiffAction::Delete {
            return Some(PluginWrite { id, row: None });
        }
        self.plugins.get(id).map(|row| PluginWrite {
            id,
            row: Some(*row),
        })
    }

    /// Move `rows` past one write that landed.
    fn land(&self, rows: &mut GatewayRows<'a>, kind: &str, action: &DiffAction, id: &str) {
        match (kind, action) {
            ("Proxy", DiffAction::Delete) => {
                rows.remove_proxy(id);
            }
            ("Proxy", _) => {
                if let Some(proxy) = self.proxies.get(id).copied() {
                    rows.store_proxy(Cow::Borrowed(proxy));
                }
            }
            ("PluginConfig", _) => {
                if let Some(write) = self.plugin_write(action, id) {
                    rows.write_plugin(write);
                }
            }
            _ => {}
        }
    }
}

/// Follows one namespace's incremental apply; see the module documentation.
pub(super) struct RouteGuard<'a> {
    /// The gateway as this run's landed writes left it.
    live: GatewayRows<'a>,
    /// The gateway after every planned write.
    planned: GatewayRows<'a>,
    desired: DesiredRows<'a>,
    authenticators: &'a AuthAllowlist,
    /// Plugin configs whose write failed or was withheld.
    failed_plugins: BTreeSet<String>,
}

impl<'a> RouteGuard<'a> {
    pub(super) fn new(
        namespace: &str,
        actual: &'a GatewayConfig,
        desired: &'a GatewayConfig,
        diffs: &[ResourceDiff],
        authenticators: &'a AuthAllowlist,
    ) -> Self {
        let live = GatewayRows::of(actual, namespace);
        let desired = DesiredRows::of(desired, namespace);
        let mut planned = live.clone();
        for diff in diffs {
            desired.land(&mut planned, &diff.kind, &diff.action, &diff.id);
        }
        Self {
            live,
            planned,
            desired,
            authenticators,
            failed_plugins: BTreeSet::new(),
        }
    }

    /// Record a write the gateway accepted.
    pub(super) fn landed(&mut self, kind: &str, action: &DiffAction, id: &str) {
        self.desired.land(&mut self.live, kind, action, id);
    }

    /// Record a plugin config whose write failed or was withheld.
    pub(super) fn plugin_failed(&mut self, id: &str) {
        self.failed_plugins.insert(id.to_string());
    }

    pub(super) fn any_plugin_failed(&self) -> bool {
        !self.failed_plugins.is_empty()
    }

    /// Why `proxies` must not be written now: a plugin config one of them
    /// depends on failed to write.
    ///
    /// A proxy depends on every config it lists, and on each planned `global`
    /// config that is effective on it and can refuse a request. Ferrum Edge
    /// does not let a proxy list a `global` config, so the association list
    /// alone never shows that dependency.
    pub(super) fn failed_dependencies<'p>(
        &self,
        proxies: impl IntoIterator<Item = &'p Proxy>,
    ) -> Option<String> {
        if self.failed_plugins.is_empty() {
            return None;
        }
        let mut referenced = BTreeSet::new();
        let mut global = BTreeSet::new();
        for proxy in proxies {
            referenced.extend(
                self.failed_plugins
                    .iter()
                    .map(String::as_str)
                    .filter(|id| lists(proxy, id)),
            );
            global.extend(
                effective_plugins(&self.planned.candidates(proxy, None), proxy)
                    .into_iter()
                    .filter(|plugin| {
                        plugin.scope == PluginScope::Global
                            && guards_requests(&plugin.plugin_name)
                            && self.failed_plugins.contains(&plugin.id)
                    })
                    .map(|plugin| plugin.id.as_str()),
            );
        }
        let list = |ids: BTreeSet<&str>| ids.into_iter().collect::<Vec<_>>().join(", ");
        let mut reasons = Vec::new();
        if !referenced.is_empty() {
            reasons.push(format!(
                "referenced PluginConfig {} failed to write",
                list(referenced)
            ));
        }
        if !global.is_empty() {
            reasons.push(format!(
                "global PluginConfig {}, which guards it, failed to write",
                list(global)
            ));
        }
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }

    /// The live proxies that would lose protection they have now, and that the
    /// plan keeps, if this plugin config write went out now. Empty for every
    /// other kind of write.
    ///
    /// A proxy the plan deletes counts until it is gone: a failed write defers
    /// that delete, and the route stays.
    pub(super) fn exposed_by(&self, diff: &ResourceDiff) -> Vec<String> {
        if diff.kind != "PluginConfig" {
            return Vec::new();
        }
        let Some(write) = self.desired.plugin_write(&diff.action, &diff.id) else {
            return Vec::new();
        };
        let global = |row: &PluginConfig| row.scope == PluginScope::Global;
        let before = self.live.plugins.get(&diff.id).copied();
        // A new `global` config takes nothing away from any proxy.
        if before.is_none() && write.row.is_some_and(global) {
            return Vec::new();
        }
        let everywhere = before.is_some_and(global) || write.row.is_some_and(global);
        let candidates: Vec<(&String, &Cow<'_, Proxy>)> = if everywhere {
            self.live.proxies.iter().collect()
        } else {
            self.live
                .related_proxies(write)
                .into_iter()
                .filter_map(|id| self.live.proxies.get_key_value(id))
                .collect()
        };
        candidates
            .into_iter()
            .filter(|(id, proxy)| {
                let planned = self
                    .planned
                    .proxies
                    .get(*id)
                    .map(|proxy| self.planned.protection(proxy, None, self.authenticators));
                let rewired = write.rewire(proxy);
                self.live
                    .protection(proxy, None, self.authenticators)
                    .loses(
                        &self
                            .live
                            .protection(&rewired, Some(write), self.authenticators),
                        planned.as_ref(),
                    )
            })
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// One planned plugin config write that would leave live proxies without
/// protection until a later write of the same run restores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CoverageGap {
    action: DiffAction,
    plugin_id: String,
    proxies: Vec<String>,
}

/// Replay one namespace's plan in write order and collect the writes that
/// would open a gap even if every write succeeded.
pub(super) fn coverage_gaps(
    namespace: &str,
    actual: &GatewayConfig,
    desired: &GatewayConfig,
    diffs: Vec<ResourceDiff>,
    authenticators: &AuthAllowlist,
) -> Vec<CoverageGap> {
    // Only plugin config writes can take protection away from another row.
    if !diffs.iter().any(|diff| diff.kind == "PluginConfig") {
        return Vec::new();
    }
    let diffs = order_incremental_diffs(diffs, desired);
    let mut guard = RouteGuard::new(namespace, actual, desired, &diffs, authenticators);
    let mut gaps = Vec::new();
    for diff in &diffs {
        let proxies = guard.exposed_by(diff);
        if !proxies.is_empty() {
            gaps.push(CoverageGap {
                action: diff.action.clone(),
                plugin_id: diff.id.clone(),
                proxies,
            });
        }
        guard.landed(&diff.kind, &diff.action, &diff.id);
    }
    gaps
}

/// `` `a`, `b` and 3 more ``.
pub(super) fn proxy_list(ids: &[String]) -> String {
    let mut listed = ids
        .iter()
        .take(LISTED_PROXIES)
        .map(|id| format!("`{id}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let omitted = ids.len().saturating_sub(LISTED_PROXIES);
    if omitted > 0 {
        listed.push_str(&format!(" and {omitted} more"));
    }
    listed
}

/// How a change refused for a coverage gap can be made. Fixed text, printed
/// wherever such a refusal is reported.
pub const COVERAGE_GAP_REMEDY: &str = "Declare the replacement under a new PluginConfig id, attach it, and remove the old config in the same change: apply attaches the replacement before it deletes the old config. Or split the change across two applies, or use full_replace (exclusive ownership only), which is atomic per namespace";

/// The writes that open `gaps` and the proxies each one affects; `None`
/// without a gap.
fn describe_gaps(gaps: &[CoverageGap]) -> Option<String> {
    let writes = gaps
        .iter()
        .map(|gap| {
            let verb = match gap.action {
                DiffAction::Add => "create",
                DiffAction::Modify => "update",
                DiffAction::Delete => "delete",
            };
            format!(
                "{verb} of PluginConfig `{}` (proxies {})",
                gap.plugin_id,
                proxy_list(&gap.proxies)
            )
        })
        .collect::<Vec<_>>();
    (!writes.is_empty()).then(|| writes.join("; "))
}

/// The refusal for a namespace whose plan has `gaps`; `None` without one.
pub(super) fn coverage_gap_block(namespace: &str, gaps: &[CoverageGap]) -> Option<String> {
    describe_gaps(gaps).map(|writes| {
        format!(
            "refusing apply for namespace `{namespace}`: incremental apply writes one row at a time, and these writes would leave proxies without authentication or another guard they have now, until a later write restores it or deletes the proxy: {writes}. {COVERAGE_GAP_REMEDY}. No resource in this namespace was written; other namespaces were reconciled normally"
        )
    })
}

/// The namespaces incremental apply refuses because its plan has a coverage
/// gap, keyed to the writes that open it. [`COVERAGE_GAP_REMEDY`] goes with
/// them.
///
/// `namespaces` pairs each namespace with its desired and live documents, and
/// `diffs` holds the changes of all of them. Empty under `full_replace`, which
/// replaces a namespace in one transaction.
pub fn unprotected_transitions<'a>(
    strategy: &ApplyStrategy,
    namespaces: impl IntoIterator<Item = (&'a str, &'a GatewayConfig, &'a GatewayConfig)>,
    diffs: &[ResourceDiff],
    authenticators: &AuthAllowlist,
) -> BTreeMap<String, String> {
    if !matches!(strategy, ApplyStrategy::Incremental) {
        return BTreeMap::new();
    }
    namespaces
        .into_iter()
        .filter_map(|(namespace, desired, actual)| {
            let diffs = diffs
                .iter()
                .filter(|diff| diff.namespace == namespace)
                .cloned()
                .collect();
            let gaps = coverage_gaps(namespace, actual, desired, diffs, authenticators);
            describe_gaps(&gaps).map(|writes| (namespace.to_string(), writes))
        })
        .collect()
}
