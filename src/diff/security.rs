use crate::config::schema::{PluginConfig, PluginScope, Proxy};
use crate::config::GatewayConfig;
use crate::diagnostics::{sanitize, sanitize_line};
use crate::diff::resource_diff::OwnershipScope;
use crate::plugin_catalog::{
    allows_uninspectable_body, auth_coverage, cfg_array, cfg_bool, cfg_str, effective_scheme,
    guardrail_never_refuses, has_local_redis_fallback, is_auth_plugin, is_builtin, is_reserved,
    is_retired, permissive_instance_list, plugin_instance_list, proxy_transport,
    retired_replacement, scheme_is_tls, waf_has_enforcing_rule, waf_mode_kind,
    waf_skips_oversized_body, AuthAllowlist, AuthCoverage, EnabledPlugins, RetiredRemediation,
    WafMode, RETIRED_PLUGIN_NAMES, STREAM_AUTH_PLUGIN_NAMES, WAF_UNKNOWN_MODE_DETAIL,
};
use crate::policy::config::effective_auth_allowlist;
use crate::policy::PolicyConfig;
use crate::secrets::plugin_config::{
    render_config_path, sensitive_string_paths, short_credential_named_paths, value_at,
};
use crate::secrets::plugin_trigger;
use crate::secrets::resolver::is_identity_credential_leaf;
use crate::secrets::tls_material::{plugin_private_key_sites, private_key_sites, KeyPlacement};

#[derive(Debug, Clone)]
pub struct SecurityFinding {
    pub severity: String,
    pub kind: String,
    pub id: String,
    pub namespace: String,
    pub message: String,
}

impl SecurityFinding {
    /// Build a finding, sanitizing the untrusted parts once at the point they
    /// enter the struct.
    ///
    /// Every message below interpolates a repository-authored id, namespace,
    /// plugin name or config path, and the CLI prints findings straight to
    /// stdout/stderr. Sanitizing here rather than at each `format!` keeps the
    /// guarantee whole: a finding can neither carry a line break into an
    /// Actions log nor begin a line with `::`. See [`crate::diagnostics`].
    fn new(severity: &str, kind: &str, id: &str, namespace: &str, message: String) -> Self {
        Self {
            severity: severity.to_string(),
            kind: sanitize(kind),
            id: sanitize(id),
            namespace: sanitize(namespace),
            message: sanitize_line(&message),
        }
    }

    fn error(kind: &str, id: &str, namespace: &str, message: String) -> Self {
        Self::new(BLOCKING_SEVERITY, kind, id, namespace, message)
    }

    fn warning(kind: &str, id: &str, namespace: &str, message: String) -> Self {
        Self::new("warning", kind, id, namespace, message)
    }

    fn info(kind: &str, id: &str, namespace: &str, message: String) -> Self {
        Self::new("info", kind, id, namespace, message)
    }
}

/// Severity string that blocks `apply`. Matches
/// [`crate::policy::Severity::blocks_apply`] so the two gates share one notion
/// of "this must not reach a gateway".
pub const BLOCKING_SEVERITY: &str = "error";

/// The findings that must stop an `apply`.
///
/// Pure and total so the gate itself is testable without a gateway, a repo
/// checkout, or a process: `apply` refuses when this is non-empty (absent an
/// override), and `plan` exits non-zero on exactly the same set, so a preview
/// and the post-merge apply never disagree.
///
/// The load-bearing member is `check_literal_credentials`: a consumer
/// credential *secret* string that is not a `${gh-env-secret:…}` placeholder
/// is a secret committed to the repository, and applying it publishes it to
/// the gateway. That is only true of the **pre-resolve** config — see
/// [`audit_security_with_policy`]. Credential *identities*
/// (`basicauth[].username`, `mtls_auth[].identity`) are excluded: they are
/// public halves the broker cannot generate, so blocking on them refused
/// configurations this repo's own `import` produces.
pub fn security_blockers(findings: &[SecurityFinding]) -> Vec<&SecurityFinding> {
    findings
        .iter()
        .filter(|finding| finding.severity == BLOCKING_SEVERITY)
        .collect()
}

/// The apply-blocking findings on one declared Consumer row.
///
/// `rotate` publishes the whole desired Consumer with a single `PUT`, so every
/// credential on that row, not only the rotated slot, must pass the
/// literal-credential gate `apply` runs. Auditing only the published row keeps
/// an unrelated proxy or plugin finding from blocking the rotation, while a
/// secret the repository can read never rides along with a brokered one.
///
/// Like [`audit_security_with_policy`], this must see the **unresolved**
/// document.
pub fn consumer_security_blockers(
    config: &GatewayConfig,
    namespace: &str,
    consumer_id: &str,
) -> Vec<SecurityFinding> {
    let row = GatewayConfig {
        consumers: config
            .consumers
            .iter()
            .filter(|consumer| consumer.namespace == namespace && consumer.id == consumer_id)
            .cloned()
            .collect(),
        ..Default::default()
    };
    let findings = audit_security(&row);
    security_blockers(&findings).into_iter().cloned().collect()
}

/// Audit with the repository's default notion of what counts as authentication.
pub fn audit_security(config: &GatewayConfig) -> Vec<SecurityFinding> {
    audit_security_with_policy(config, None)
}

/// Audit against a resolved policy configuration.
///
/// The auth-plugin allowlist is the operator's statement of what counts as
/// authentication in this repo, so when a policy config is available it wins
/// over the built-in defaults; without one the ten built-in authenticators of
/// `plugin_catalog::AUTH_PLUGIN_NAMES` are used.
///
/// Must run **before** `secrets::resolve_secrets_with_options`: the literal-credential
/// check treats any secret string that is not a `${...}` placeholder as a
/// committed secret, so auditing a resolved config flags every allocated
/// credential.
pub fn audit_security_with_policy(
    config: &GatewayConfig,
    policy: Option<&PolicyConfig>,
) -> Vec<SecurityFinding> {
    audit_security_with_scope(config, policy, OwnershipScope::Exclusive)
}

/// Audit a repository's view of the graph. Shared repositories may reference
/// live plugin configs owned elsewhere; declared conflicts still block apply.
pub fn audit_security_with_scope(
    config: &GatewayConfig,
    policy: Option<&PolicyConfig>,
    ownership_scope: OwnershipScope<'_>,
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();

    let auth = effective_auth_allowlist(policy);

    for consumer in &config.consumers {
        for (cred_type, cred_value) in &consumer.credentials {
            if !crate::config::schema::is_known_credential_type(cred_type) {
                findings.push(SecurityFinding::error(
                    "Consumer",
                    &consumer.id,
                    &consumer.namespace,
                    crate::config::schema::unknown_credential_type_message(
                        cred_type,
                        &consumer.id,
                        &consumer.namespace,
                    ),
                ));
                continue;
            }
            check_literal_credentials(
                &consumer.id,
                &consumer.namespace,
                cred_type,
                cred_type,
                None,
                cred_value,
                &mut findings,
            );
        }
    }

    check_literal_backend_private_keys(config, &mut findings);

    let enabled = EnabledPlugins::new(config);
    for proxy in &config.proxies {
        let exemption = policy
            .map(|cfg| &cfg.policies.require_auth_plugin)
            .filter(|cfg| cfg.has_conditional_auth_exemption(&proxy.namespace, &proxy.id));
        check_proxy(&enabled, proxy, &auth, exemption.is_some(), &mut findings);
        check_proxy_plugin_associations(config, proxy, ownership_scope, &mut findings);
    }

    // An Upstream carries the same TLS-verification flag as a Proxy, and a
    // proxy that delegates to an upstream dials through the upstream's
    // settings — scanning proxies alone leaves that bypass unreported.
    for upstream in &config.upstreams {
        check_literal_service_discovery_secrets(upstream, &mut findings);

        if !upstream.backend_tls_verify_server_cert {
            findings.push(SecurityFinding::warning(
                "Upstream",
                &upstream.id,
                &upstream.namespace,
                format!(
                    "upstream {} in namespace {} sets backend_tls_verify_server_cert: false — backend certificates are accepted unvalidated; trust the backend CA via backend_tls_server_ca_cert_path instead",
                    upstream.id, upstream.namespace
                ),
            ));
        }
    }

    for plugin in &config.plugin_configs {
        check_literal_plugin_config_secrets(plugin, &mut findings);
        check_literal_plugin_trigger_secrets(plugin, &mut findings);
        check_plugin(plugin, &mut findings);
    }

    findings
}

fn check_proxy(
    enabled: &EnabledPlugins<'_>,
    proxy: &Proxy,
    auth: &AuthAllowlist,
    has_exemption: bool,
    findings: &mut Vec<SecurityFinding>,
) {
    // Only authenticators the gateway runs on each of this proxy's request
    // protocols count: a TCP or UDP listener skips every HTTP-family plugin,
    // `key_auth` included, and gRPC and WebSocket requests skip an HTTP-only
    // one such as `soap_ws_security`. An authenticator carrying a trigger
    // never counts, because it only runs on the requests its predicate
    // matches, and one whose settings let a request through without an
    // identity never counts because it refuses none of those.
    let coverage = auth_coverage(enabled, proxy, auth);
    let exemption_gap = coverage.conditional_exemption_gap(auth);
    let exempt = has_exemption
        && !coverage.is_authenticated()
        && !coverage.conditional.is_empty()
        && exemption_gap.is_none();
    let exemption_note = format!(
        "; permitted by conditional-auth exemption '{}/{}'",
        proxy.namespace, proxy.id
    );
    let uncovered_exemption_note = format!(
        "; conditional-auth exemption '{}/{}' does not cover this gap: {}",
        proxy.namespace,
        proxy.id,
        exemption_gap
            .as_deref()
            .unwrap_or("no conditional authenticator applies")
    );

    if !coverage.is_authenticated() {
        let mut message = missing_auth_message(proxy, &coverage, auth);
        if has_exemption && !exempt {
            message.push_str(&uncovered_exemption_note);
        }
        findings.push(if exempt {
            SecurityFinding::info(
                "Proxy",
                &proxy.id,
                &proxy.namespace,
                format!("{message}{exemption_note}"),
            )
        } else {
            SecurityFinding::warning("Proxy", &proxy.id, &proxy.namespace, message)
        });
    }

    // A conditional auth plugin only runs when its trigger matches, so every
    // request the predicate misses reaches the backend unauthenticated. It is
    // never counted as authentication above; this names each instance so the
    // exemption it creates is reviewed.
    for plugin in &coverage.conditional {
        let message = format!(
            "proxy {} in namespace {} has a conditional {} plugin {}, which carries a trigger — requests the trigger does not match are served unauthenticated{}",
            proxy.id,
            proxy.namespace,
            plugin.plugin_name,
            plugin.id,
            if exempt {
                exemption_note.as_str()
            } else if has_exemption {
                uncovered_exemption_note.as_str()
            } else {
                ""
            }
        );
        findings.push(if exempt {
            SecurityFinding::info("Proxy", &proxy.id, &proxy.namespace, message)
        } else {
            SecurityFinding::warning(
                "Proxy",
                &proxy.id,
                &proxy.namespace,
                format!("{message}; drop the trigger to authenticate every request"),
            )
        });
    }

    let scheme = effective_scheme(proxy);
    if scheme_is_tls(scheme) && !proxy.backend_tls_verify_server_cert {
        findings.push(SecurityFinding::warning(
            "Proxy",
            &proxy.id,
            &proxy.namespace,
            format!(
                "proxy {} in namespace {} dials {} with backend_tls_verify_server_cert: false — backend certificates are accepted unvalidated; trust the backend CA via backend_tls_server_ca_cert_path instead",
                proxy.id,
                proxy.namespace,
                scheme.as_str()
            ),
        ));
    }

    if proxy.stream_proxy_protocol == Some(true) {
        findings.push(SecurityFinding::warning(
            "Proxy",
            &proxy.id,
            &proxy.namespace,
            format!(
                "proxy {} in namespace {} sets stream_proxy_protocol: true — the client IP is taken from an inbound PROXY header, which any direct connection can forge; keep it only behind a trusted L4 hop listed in FERRUM_TRUSTED_PROXIES",
                proxy.id, proxy.namespace
            ),
        ));
    }

    if proxy.passthrough {
        let message = if proxy_transport(proxy).is_stream() {
            format!(
                "proxy {} in namespace {} sets passthrough: true — TLS is forwarded untouched, so no request is inspected and every attached plugin (auth included) is inert; unset passthrough to terminate TLS at the gateway",
                proxy.id, proxy.namespace
            )
        } else {
            format!(
                "proxy {} in namespace {} sets passthrough: true, which Ferrum Edge rejects on non-stream proxies; GitForgeOps fails closed and does not count HTTP authenticators; set passthrough: false and terminate TLS at the gateway",
                proxy.id, proxy.namespace
            )
        };
        findings.push(SecurityFinding::warning(
            "Proxy",
            &proxy.id,
            &proxy.namespace,
            message,
        ));
    }
}

fn missing_auth_message(
    proxy: &Proxy,
    coverage: &AuthCoverage<'_>,
    auth: &AuthAllowlist,
) -> String {
    let id = proxy.id.as_str();
    let ns = proxy.namespace.as_str();
    let transport = coverage.transport.as_str();

    // Conditional authenticators are named rather than silently dropped, so a
    // proxy guarded only by one does not read as having no authenticator.
    let conditional = if coverage.conditional.is_empty() {
        String::new()
    } else {
        format!(
            "; conditional authenticators carrying a trigger were not counted: {}",
            plugin_instance_list(&coverage.conditional)
        )
    };

    // So are the ones whose own settings let a request through without an
    // identity, with the setting.
    let permissive = if coverage.permissive.is_empty() {
        String::new()
    } else {
        format!(
            "; authenticators whose settings let a request through without an identity were not counted: {}",
            permissive_instance_list(&coverage.permissive)
        )
    };

    if !coverage.transport.is_stream() {
        if proxy.passthrough {
            let (inert, attach) = if coverage.inapplicable.is_empty() {
                (
                    "none attached".to_string(),
                    ", then attach an authenticator",
                )
            } else {
                (plugin_instance_list(&coverage.inapplicable), "")
            };
            return format!(
                "No auth plugin counts on HTTP proxy {id} in namespace {ns}: passthrough: true is rejected by Ferrum Edge on non-stream proxies, so GitForgeOps fails closed; inert authenticators: {inert}. Set passthrough: false and terminate TLS at the gateway{attach}"
            );
        }
        if coverage.applicable.is_empty()
            && coverage.conditional.is_empty()
            && coverage.permissive.is_empty()
        {
            return format!(
                "No auth plugin attached to proxy {id} in namespace {ns} — its effective plugin list contains no enabled authenticator; attach one of: {}",
                auth.names().join(", ")
            );
        }
        if coverage.applicable.is_empty() && coverage.conditional.is_empty() {
            return format!(
                "No auth plugin refuses every request without an identity to proxy {id} in namespace {ns}{permissive} — those requests reach the backend unauthenticated; remove the setting, or attach an authenticator without it, one of: {}",
                auth.names().join(", ")
            );
        }
        if coverage.applicable.is_empty() {
            return format!(
                "No auth plugin runs on every request to proxy {id} in namespace {ns}{conditional}{permissive} — requests a trigger does not match reach the backend unauthenticated; attach an authenticator without a trigger, one of: {}",
                auth.names().join(", ")
            );
        }
        return format!(
            "No auth plugin runs on {} requests to proxy {id} in namespace {ns} — the gateway skips its authenticators ({}) for them, so they reach the backend unauthenticated{conditional}{permissive}; attach an authenticator that runs on HTTP, gRPC and WebSocket requests, or declare a custom authenticator's protocols under require_auth_plugin.custom_auth_plugin_protocols",
            crate::plugin_catalog::protocol_list(&coverage.uncovered),
            plugin_instance_list(&coverage.applicable)
        );
    }

    if coverage.applicable.is_empty() {
        let ignored = if coverage.inapplicable.is_empty() {
            String::new()
        } else {
            format!(
                "; authenticators that do not authenticate {transport} connections were ignored: {}",
                plugin_instance_list(&coverage.inapplicable)
            )
        };
        return format!(
            "No auth plugin runs on {transport} stream proxy {id} in namespace {ns}{conditional}{ignored} — attach one of: {} without a trigger and terminate TLS/DTLS on the listener (frontend_tls: true)",
            STREAM_AUTH_PLUGIN_NAMES.join(", ")
        );
    }

    format!(
        "No auth plugin can establish an identity on {transport} stream proxy {id} in namespace {ns} — its stream authenticators ({}) read the client certificate, but the listener does not terminate TLS/DTLS (frontend_tls: {}, passthrough: {}); set frontend_tls: true without passthrough",
        plugin_instance_list(&coverage.applicable),
        proxy.frontend_tls,
        proxy.passthrough
    )
}

/// Association errors must remain visible after assembly derives valid scoped
/// attachments. Check disabled configs too: their stored graph still has to
/// agree with scope, even though they cannot satisfy the auth check.
fn check_proxy_plugin_associations(
    config: &GatewayConfig,
    proxy: &Proxy,
    ownership_scope: OwnershipScope<'_>,
    findings: &mut Vec<SecurityFinding>,
) {
    for association in &proxy.plugins {
        let plugin_id = &association.plugin_config_id;
        let plugin = config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.namespace == proxy.namespace && plugin.id == *plugin_id);
        let reason = match plugin {
            None => Some("no PluginConfig with that ID is declared in this repository namespace"),
            Some(plugin) => match plugin.scope {
                PluginScope::Global => Some("scope: global cannot be explicitly associated"),
                PluginScope::Proxy if plugin.proxy_id.as_deref() != Some(proxy.id.as_str()) => {
                    Some("scope: proxy requires proxy_id to match this proxy")
                }
                _ => None,
            },
        };
        if let Some(reason) = reason {
            let severity =
                if plugin.is_none() && matches!(ownership_scope, OwnershipScope::Shared { .. }) {
                    "warning"
                } else {
                    BLOCKING_SEVERITY
                };
            let remedy = if plugin.is_none() {
                "declare the config in this repository or confirm it is owned elsewhere"
            } else {
                "correct the declared PluginConfig scope/proxy_id to match the intended association"
            };
            findings.push(SecurityFinding::new(
                severity,
                "Proxy",
                &proxy.id,
                &proxy.namespace,
                format!(
                    "proxy {} in namespace {} has invalid plugin association {plugin_id}: {reason}; {remedy}",
                    proxy.id, proxy.namespace
                ),
            ));
        }
    }
}

/// Is this `allowed_origins` entry the any-origin wildcard? CORS origins are
/// either bare strings or match objects, so `"*"` and `{exact: "*"}` are the
/// same policy written two ways.
fn is_wildcard_origin(entry: &serde_json::Value) -> bool {
    if entry.as_str() == Some("*") {
        return true;
    }
    match entry.get("exact") {
        Some(serde_json::Value::String(s)) => s == "*",
        Some(serde_json::Value::Array(values)) => values.iter().any(|v| v.as_str() == Some("*")),
        _ => false,
    }
}

fn check_plugin(plugin: &PluginConfig, findings: &mut Vec<SecurityFinding>) {
    let id = plugin.id.as_str();
    let ns = plugin.namespace.as_str();
    let name = plugin.plugin_name.as_str();

    if plugin.scope == PluginScope::ProxyGroup && plugin.proxy_id.is_some() {
        findings.push(SecurityFinding::error(
            "PluginConfig",
            id,
            ns,
            format!(
                "plugin config {id} in namespace {ns} has scope: proxy_group with a proxy_id; scope: proxy_group requires proxy_id to be omitted, with targets declared through Proxy.plugins"
            ),
        ));
    }

    // Admission checks apply even to disabled instances. These names cannot
    // be made valid by a policy allowlist or warning severity.
    if is_retired(name) {
        findings.push(SecurityFinding::error(
            "PluginConfig",
            id,
            ns,
            format!(
                "plugin {id} in namespace {ns} uses the retired plugin_name: {name} — the gateway refuses to load any config mentioning {}; {}",
                RETIRED_PLUGIN_NAMES.join(" or "),
                match retired_replacement(name) {
                    RetiredRemediation::ReplaceWith(successors) =>
                        format!("replace it with {}", successors.join(" or ")),
                    RetiredRemediation::RenamedTo(successor) =>
                        format!("rename it to {successor}"),
                    RetiredRemediation::Remove => "remove this plugin config".to_string(),
                }
            ),
        ));
        return;
    }

    if is_reserved(name) {
        findings.push(SecurityFinding::error(
            "PluginConfig",
            id,
            ns,
            format!(
                "plugin {id} in namespace {ns} uses the reserved plugin_name: {name}; remove this hand-configured instance because the mesh data plane injects it when required"
            ),
        ));
        return;
    }

    if !is_builtin(name) {
        findings.push(SecurityFinding::warning(
            "PluginConfig",
            id,
            ns,
            format!(
                "plugin {id} in namespace {ns} uses plugin_name: {name}, which is not a built-in plugin — the gateway logs it as unknown and applies no policy from it; fix the spelling or confirm the custom plugin is compiled into your gateway build"
            ),
        ));
        return;
    }

    // Everything below reads the instance's own configuration, which the
    // gateway only consults for enabled instances.
    if !plugin.enabled {
        return;
    }

    let cfg = &plugin.config;

    match name {
        "waf" => {
            match waf_mode_kind(cfg) {
                WafMode::Passive(mode) => {
                    findings.push(SecurityFinding::error(
                        "PluginConfig",
                        id,
                        ns,
                        format!(
                            "waf plugin {id} in namespace {ns} has mode: {mode} — matched requests are recorded but never rejected; set config.mode: enforce"
                        ),
                    ));
                }
                WafMode::Unknown(mode) => {
                    findings.push(SecurityFinding::error(
                        "PluginConfig",
                        id,
                        ns,
                        format!(
                            "waf plugin {id} in namespace {ns} has mode: {mode}, {WAF_UNKNOWN_MODE_DETAIL}; set config.mode: enforce"
                        ),
                    ));
                }
                WafMode::Enforce if !waf_has_enforcing_rule(cfg) => {
                    findings.push(SecurityFinding::error(
                        "PluginConfig",
                        id,
                        ns,
                        format!(
                            "waf plugin {id} in namespace {ns} has mode: enforce but no rule enforces — the built-in rules are monitor-only and no default_rule_action, rule_modes, rule_overrides or enabled enforcing custom_rules entry promotes a rule to enforcement; set config.default_rule_action: enforce"
                        ),
                    ));
                }
                WafMode::Enforce => {}
            }
            if waf_skips_oversized_body(cfg) {
                findings.push(SecurityFinding::warning(
                    "PluginConfig",
                    id,
                    ns,
                    format!(
                        "waf plugin {id} in namespace {ns} has on_body_too_large: skip — bodies over max_scan_bytes bypass inspection; remove the key to keep the fail_closed default"
                    ),
                ));
            }
        }
        "openapi_validator" => {
            if let Some(mode) = cfg_str(cfg, &["enforcement_mode"]) {
                if mode == "log_only" || mode == "disabled" {
                    findings.push(SecurityFinding::error(
                        "PluginConfig",
                        id,
                        ns,
                        format!(
                            "openapi_validator plugin {id} in namespace {ns} has enforcement_mode: {mode} — schema violations are logged and forwarded to the backend; set config.enforcement_mode: block (the default)"
                        ),
                    ));
                }
            }
        }
        "ai_prompt_shield" | "ai_semantic_firewall" | "ai_tool_governor" => {
            if let Some(found) = guardrail_never_refuses(plugin) {
                findings.push(SecurityFinding::error(
                    "PluginConfig",
                    id,
                    ns,
                    format!(
                        "{name} plugin {id} in namespace {ns} has {} — no request is refused over its content; {}",
                        found.setting, found.remedy
                    ),
                ));
            }
        }
        "cors" => {
            let wildcard = cfg_array(cfg, &["allowed_origins"])
                .is_some_and(|origins| origins.iter().any(is_wildcard_origin));
            if wildcard {
                findings.push(SecurityFinding::error(
                    "PluginConfig",
                    id,
                    ns,
                    format!(
                        "cors plugin {id} in namespace {ns} has allowed_origins containing \"*\" — any site may read responses from this proxy; list the origins that need access"
                    ),
                ));
                if cfg_bool(cfg, &["allow_credentials"]) == Some(true) {
                    findings.push(SecurityFinding::warning(
                        "PluginConfig",
                        id,
                        ns,
                        format!(
                            "cors plugin {id} in namespace {ns} combines allow_credentials: true with a \"*\" origin — the gateway silently drops the credentials grant rather than echoing it, so browsers will not send cookies; replace the wildcard with explicit origins"
                        ),
                    ));
                }
            }
        }
        "ldap_auth" if cfg_bool(cfg, &["allow_plaintext"]) == Some(true) => {
            findings.push(SecurityFinding::error(
                    "PluginConfig",
                    id,
                    ns,
                    format!(
                    "ldap_auth plugin {id} in namespace {ns} has allow_plaintext: true — bind credentials cross the network unencrypted; use ldaps:// or enable starttls"
                ),
            ));
        }
        "oidc_relying_party" if cfg_bool(cfg, &["session", "secure"]) == Some(false) => {
            findings.push(SecurityFinding::error(
                    "PluginConfig",
                    id,
                    ns,
                    format!(
                    "oidc_relying_party plugin {id} in namespace {ns} has session.secure: false — the session cookie is sent over plaintext HTTP; remove the key to keep the secure default"
                ),
            ));
        }
        _ => {}
    }

    // Fail-open escape hatches shared across several plugins.
    if has_local_redis_fallback(cfg) {
        findings.push(SecurityFinding::warning(
            "PluginConfig",
            id,
            ns,
            format!(
                "{name} plugin {id} in namespace {ns} has redis_failure_policy: local_fallback — a Redis outage silently degrades the shared budget into a per-replica one; use the fail-closed policy instead"
            ),
        ));
    }
    if allows_uninspectable_body(cfg) {
        findings.push(SecurityFinding::warning(
            "PluginConfig",
            id,
            ns,
            format!(
                "{name} plugin {id} in namespace {ns} has fail_on_uninspectable_body: false — a body the plugin cannot parse is forwarded unchecked; remove the key to keep the fail-closed default"
            ),
        ));
    }

    // A trigger on an auth plugin decides whether a route is authenticated at
    // all. Flagged here as well as per-proxy so an unattached-but-committed
    // instance is still surfaced.
    if is_auth_plugin(name) && plugin.is_conditional() {
        findings.push(SecurityFinding::warning(
            "PluginConfig",
            id,
            ns,
            format!(
                "{name} plugin {id} in namespace {ns} carries a trigger — authentication only runs when the predicate matches, leaving the remaining requests public; drop the trigger unless the exemption is intended"
            ),
        ));
    }
}

/// Exempt only strings the broker can resolve; lookalikes remain literals.
fn is_broker_placeholder(value: &str) -> bool {
    matches!(crate::secrets::parse_placeholder(value), Some(Ok(_)))
}

/// Match the import and diagnostic-scrubber classification before resolution.
/// Disabled plugins are included because their config is still published.
/// Findings identify the resource and field, never the classified value.
fn check_literal_plugin_config_secrets(plugin: &PluginConfig, findings: &mut Vec<SecurityFinding>) {
    let private_keys: std::collections::BTreeMap<_, _> =
        plugin_private_key_sites(&plugin.plugin_name, &plugin.config)
            .into_iter()
            .map(|site| (site.path, site.placement))
            .collect();
    for path in sensitive_string_paths(&plugin.plugin_name, &plugin.config) {
        let Some(serde_json::Value::String(value)) = value_at(&plugin.config, &path) else {
            continue;
        };
        if is_broker_placeholder(value) {
            continue;
        }
        let placement = match private_keys.get(&path).copied() {
            Some(KeyPlacement::Other)
                if crate::secrets::tls_material::contains_certificate_block(value) =>
            {
                Some(KeyPlacement::Certificate)
            }
            placement => placement,
        };
        let path = render_config_path(&path);
        let message = match placement {
            Some(KeyPlacement::KeySource | KeyPlacement::Other) => format!(
                "Literal TLS private key in 'config.{path}' on plugin {} ({}) in namespace {} (use ${{gh-env-secret:alloc=require}} and seed the derived broker slot with the PEM key, or reference a key file)",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
            Some(KeyPlacement::Certificate) => format!(
                "Literal TLS private key in 'config.{path}' on plugin {} ({}) in namespace {} (keep only certificates in this field; put the key in the plugin's key field as ${{gh-env-secret:alloc=require}}, or reference a key file)",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
            None => format!(
                "Literal plugin-config secret in 'config.{path}' on plugin {} ({}) in namespace {} (use ${{gh-env-secret:alloc=require}} and seed the derived broker slot)",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
        };
        findings.push(SecurityFinding::error(
            "PluginConfig",
            &plugin.id,
            &plugin.namespace,
            message,
        ));
    }
    for path in crate::secrets::tls_material::passthrough_private_key_sites(&plugin.extra) {
        let path = render_config_path(&path);
        findings.push(SecurityFinding::error(
            "PluginConfig",
            &plugin.id,
            &plugin.namespace,
            format!(
                "Literal TLS private key in undeclared field '{path}' on plugin {} ({}) in namespace {} (an unmodeled field is never brokered; remove the key or move it to the plugin's key field as ${{gh-env-secret:alloc=require}})",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
        ));
    }
    // A header or query value too short to broker or redact (so never a
    // placeholder) is an ordinary setting, and nothing above gates it; when
    // its name looks like a credential, say so (never the value) instead of
    // applying it silently.
    for path in short_credential_named_paths(&plugin.plugin_name, &plugin.config) {
        let path = render_config_path(&path);
        findings.push(SecurityFinding::warning(
            "PluginConfig",
            &plugin.id,
            &plugin.namespace,
            format!(
                "Short credential-named plugin-config value in 'config.{path}' on plugin {} ({}) in namespace {}: it is under 8 bytes, so it is kept as an ordinary setting, committed and applied literally, and cannot be brokered or redacted; if it is a credential, use a longer one through ${{gh-env-secret:alloc=require}}",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
        ));
    }
}

/// TLS private-key material committed in a Proxy or Upstream: inline PEM in
/// `backend_tls_client_key_path`, or a certificate-plus-key bundle (or any
/// other private-key block) in another field. `apply` would publish it to the
/// gateway, so it blocks exactly like a literal consumer credential. The
/// whole body is swept, undeclared passthrough fields included, the way Edge
/// sweeps it. A filesystem path, provider URI or broker placeholder is a
/// reference and passes. The finding names the field, never the value.
fn check_literal_backend_private_keys(config: &GatewayConfig, findings: &mut Vec<SecurityFinding>) {
    let Ok(rows) = crate::secrets::backend_tls::resource_bodies(config) else {
        // Serializing a typed row cannot fail; if it ever did, fail closed.
        findings.push(SecurityFinding::error(
            "Proxy",
            "",
            "",
            "could not serialize a Proxy or Upstream to check it for literal TLS private keys"
                .to_string(),
        ));
        return;
    };
    for row in rows {
        let kind = row.owner.kind();
        let noun = kind.to_ascii_lowercase();
        for site in private_key_sites(&row.body) {
            // A well-formed broker declaration at the brokered field (even one
            // with a line break the placeholder parser trims) is not material.
            if crate::secrets::backend_tls::is_brokered_site(&site.path)
                && matches!(
                    crate::secrets::plugin_config::value_at(&row.body, &site.path),
                    Some(serde_json::Value::String(text)) if is_broker_placeholder(text)
                )
            {
                continue;
            }
            let path = render_config_path(&site.path);
            let remedy = if crate::secrets::backend_tls::is_brokered_site(&site.path) {
                "use ${gh-env-secret:alloc=require} and seed the derived broker slot with the PEM key, or reference a key file"
            } else {
                "keep only certificates in this field; put the key in backend_tls_client_key_path as ${gh-env-secret:alloc=require}, or reference a key file"
            };
            findings.push(SecurityFinding::error(
                kind,
                row.id,
                row.namespace,
                format!(
                    "Literal TLS private key in '{path}' on {noun} {} in namespace {} ({remedy})",
                    row.id, row.namespace
                ),
            ));
        }
    }
}

/// A `PluginConfig.trigger` `header` / `query` / `cookie` operand
/// ([`crate::secrets::plugin_trigger`]), at any length, that is not a broker
/// placeholder is a shared token committed to the repository: whoever knows it
/// decides whether the plugin runs. Blocking, like a literal plugin-config
/// secret, with the same remedy; a brokered value must be at least 8 bytes.
/// Field names and every other predicate stay reviewable literals. Disabled
/// plugins are included because their trigger is still published. Names the
/// path, never the value.
fn check_literal_plugin_trigger_secrets(
    plugin: &PluginConfig,
    findings: &mut Vec<SecurityFinding>,
) {
    let Some(trigger) = plugin.trigger.as_ref() else {
        return;
    };
    let json = plugin_trigger::trigger_json(trigger);
    for (path, value) in plugin_trigger::secret_trigger_operands(&json) {
        if is_broker_placeholder(value) {
            continue;
        }
        let path = plugin_trigger::render_trigger_path(&path);
        findings.push(SecurityFinding::error(
            "PluginConfig",
            &plugin.id,
            &plugin.namespace,
            format!(
                "Literal plugin-trigger secret in '{path}' on plugin {} ({}) in namespace {} (a client that knows this operand decides whether the plugin runs; use ${{gh-env-secret:alloc=require}} and seed the derived broker slot with an operand of at least 8 bytes)",
                plugin.id, plugin.plugin_name, plugin.namespace
            ),
        ));
    }
}

/// A modeled `Upstream.service_discovery` secret that is not a broker
/// placeholder is a credential committed to the repository, and `apply` would
/// publish it to the gateway. Blocking, exactly like a literal consumer
/// credential.
///
/// Only the classified leaves are checked: `consul.address` and
/// `service_name` identify the control plane and the service, are meant to be
/// authored literally, and are covered by the `allowed_backend_domains`
/// policy instead. The finding names the field, never the value.
fn check_literal_service_discovery_secrets(
    upstream: &crate::config::schema::Upstream,
    findings: &mut Vec<SecurityFinding>,
) {
    if upstream
        .service_discovery
        .as_ref()
        .is_some_and(crate::secrets::service_discovery::consul_address_has_userinfo)
    {
        findings.push(SecurityFinding::error(
            "Upstream",
            &upstream.id,
            &upstream.namespace,
            format!(
                "URL credentials in 'service_discovery.consul.address' on upstream {} in namespace {} (remove the userinfo from the address; put a Consul ACL token in 'service_discovery.consul.token' as ${{gh-env-secret:alloc=require}})",
                upstream.id, upstream.namespace
            ),
        ));
    }
    for (field, value) in crate::secrets::service_discovery::present_secrets(upstream) {
        if is_broker_placeholder(value) {
            continue;
        }
        let path = crate::secrets::service_discovery::render_path(field.path);
        findings.push(SecurityFinding::error(
            "Upstream",
            &upstream.id,
            &upstream.namespace,
            format!(
                "Literal service-discovery secret in 'service_discovery.{path}' on upstream {} in namespace {} (use ${{gh-env-secret:alloc=require}} and seed the derived broker slot)",
                upstream.id, upstream.namespace
            ),
        ));
    }
}

/// Flag every literal (non-placeholder) secret string under one consumer
/// credential type.
///
/// Two positions are tracked separately as the walk descends, and the
/// distinction is the whole point of the function:
///
/// * `credential_type` is the **structural** top-level key of the credential
///   map (`basicauth`, `mtls_auth`, `keyauth`). Unknown keys are rejected
///   before this walk, so a custom type never reaches leaf classification.
///   It never changes.
/// * `leaf` is the enclosing object key of the string being classified
///   (`None` for a bare string). An array index does not change which field a
///   leaf is, so it carries through array recursion unchanged — the same rule
///   [`crate::secrets::scrubber`] and the import capture walk follow.
/// * `path` is the human-readable location for the diagnostic
///   (`mtls_auth[0].identity`) and is not consulted for any decision.
///
/// Only `(credential_type, leaf)` decides the identity exemption, so
/// `basicauth[0].username` is exempt while the same leaf name under another
/// recognized type is still a secret. Unknown map keys never get here.
fn check_literal_credentials(
    consumer_id: &str,
    namespace: &str,
    credential_type: &str,
    path: &str,
    leaf: Option<&str>,
    value: &serde_json::Value,
    findings: &mut Vec<SecurityFinding>,
) {
    match value {
        serde_json::Value::String(s) if !is_broker_placeholder(s) => {
            // `basicauth[].username` and `mtls_auth[].identity` are the public
            // halves of their credentials: `import` deliberately preserves
            // them verbatim, the broker refuses to generate them, and the
            // scrubber leaves them readable so a diagnostic can still say
            // which credential it is about. Calling them committed secrets
            // blocked `apply` on the output of this repo's own importer.
            // One classifier for all four call sites — see
            // [`is_identity_credential_leaf`].
            if is_identity_credential_leaf(credential_type, leaf) {
                return;
            }
            findings.push(literal_credential_finding(consumer_id, namespace, path));
        }
        // YAML reads an unquoted `key: 12345` or `secret: true` as a number
        // or boolean, yet the gateway still receives it as authentication
        // material. A non-string scalar at a secret leaf is as literal as a
        // string; identity leaves stay exempt, exactly as above.
        serde_json::Value::Number(_) | serde_json::Value::Bool(_)
            if !is_identity_credential_leaf(credential_type, leaf) =>
        {
            findings.push(literal_credential_finding(consumer_id, namespace, path));
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let nested_path = format!("{path}.{k}");
                check_literal_credentials(
                    consumer_id,
                    namespace,
                    credential_type,
                    &nested_path,
                    Some(k.as_str()),
                    v,
                    findings,
                );
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let nested_path = format!("{path}[{idx}]");
                check_literal_credentials(
                    consumer_id,
                    namespace,
                    credential_type,
                    &nested_path,
                    leaf,
                    item,
                    findings,
                );
            }
        }
        _ => {}
    }
}

fn literal_credential_finding(consumer_id: &str, namespace: &str, path: &str) -> SecurityFinding {
    SecurityFinding::error(
        "Consumer",
        consumer_id,
        namespace,
        format!(
            "Literal credential in '{path}' on consumer {consumer_id} in namespace {namespace} (use ${{gh-env-secret:...}} for secrets)"
        ),
    )
}
