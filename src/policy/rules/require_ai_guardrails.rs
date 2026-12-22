use crate::config::schema::PluginConfig;
use crate::config::GatewayConfig;
use crate::plugin_catalog::{effective_plugins, guardrail_gap, is_ai_plugin, EnabledPlugins};
use crate::policy::config::RequireAiGuardrailsRuleConfig;
use crate::policy::{PolicyCheck, PolicyFinding};

pub struct RequireAiGuardrailsRule {
    config: RequireAiGuardrailsRuleConfig,
}

impl RequireAiGuardrailsRule {
    pub fn new(config: RequireAiGuardrailsRuleConfig) -> Self {
        Self { config }
    }
}

impl PolicyCheck for RequireAiGuardrailsRule {
    fn rule_id(&self) -> &str {
        "require_ai_guardrails"
    }

    fn evaluate(&self, cfg: &GatewayConfig) -> Vec<PolicyFinding> {
        let mut findings = Vec::new();
        if !self.config.enabled {
            return findings;
        }
        if self
            .config
            .guardrail_plugin_names
            .iter()
            .all(|s| s.trim().is_empty())
        {
            return vec![crate::policy::empty_allowlist_finding(
                self.rule_id(),
                "guardrail_plugin_names",
            )];
        }

        // Read entries the way the emptiness check above does: surrounding
        // whitespace is insignificant and a blank entry names nothing. Case
        // is significant, as in the gateway's plugin resolution.
        let guardrails: Vec<&str> = self
            .config
            .guardrail_plugin_names
            .iter()
            .map(|name| crate::plugin_catalog::normalize_allowlist_name(name))
            .filter(|name| !name.is_empty())
            .collect();
        let guardrail_list = guardrails.join(", ");
        let enabled = EnabledPlugins::new(cfg);

        for proxy in &cfg.proxies {
            let effective = effective_plugins(&enabled, proxy);
            if !effective
                .iter()
                .any(|plugin| is_ai_plugin(&plugin.plugin_name))
            {
                continue;
            }

            let attached: Vec<&&PluginConfig> = effective
                .iter()
                .filter(|plugin| guardrails.contains(&plugin.plugin_name.as_str()))
                .collect();

            if attached.is_empty() {
                findings.push(PolicyFinding {
                    rule_id: self.rule_id().to_string(),
                    severity: self.config.severity,
                    kind: "Proxy".to_string(),
                    id: proxy.id.clone(),
                    namespace: proxy.namespace.clone(),
                    message: format!(
                        "proxy {} in namespace {} carries AI plugins but no content guardrail (none of: {guardrail_list})",
                        proxy.id, proxy.namespace
                    ),
                    remediation: Some(format!(
                        "Attach one of {guardrail_list} to proxy {} (or a global instance in namespace {})",
                        proxy.id, proxy.namespace
                    )),
                    overridden_by: None,
                });
                continue;
            }

            // The requirement is met by the route as a whole: one effective,
            // enforcing guardrail protects it, so an observing companion (a
            // dry-run firewall alongside an enforcing shield) is not a finding.
            // Only when none of the attached guardrails enforces does the route
            // lack enforcement, and then one finding names each instance.
            let attached_count = attached.len();
            let ineffective: Vec<(&&PluginConfig, &'static str)> = attached
                .into_iter()
                .filter_map(|plugin| guardrail_gap(plugin).map(|reason| (plugin, reason)))
                .collect();

            if ineffective.len() < attached_count {
                continue;
            }

            let plural = ineffective.len() > 1;
            let descriptions: Vec<String> = ineffective
                .iter()
                .map(|(plugin, reason)| {
                    format!("{} plugin {} has {reason}", plugin.plugin_name, plugin.id)
                })
                .collect();
            let plugin_ids: Vec<&str> = ineffective
                .iter()
                .map(|(plugin, _)| plugin.id.as_str())
                .collect();

            findings.push(PolicyFinding {
                rule_id: self.rule_id().to_string(),
                severity: self.config.severity,
                kind: "Proxy".to_string(),
                id: proxy.id.clone(),
                namespace: proxy.namespace.clone(),
                message: format!(
                    "proxy {} in namespace {} is guarded by {} — the guardrail{} let{} requests through that {} should refuse",
                    proxy.id,
                    proxy.namespace,
                    descriptions.join("; "),
                    if plural { "s" } else { "" },
                    if plural { "" } else { "s" },
                    if plural { "they" } else { "it" },
                ),
                remediation: Some(format!(
                    "Remove the setting from plugin{} {} so {} keep{} the gateway's enforcing default",
                    if plural { "s" } else { "" },
                    plugin_ids.join(", "),
                    if plural { "they" } else { "it" },
                    if plural { "" } else { "s" },
                )),
                overridden_by: None,
            });
        }

        findings
    }
}
