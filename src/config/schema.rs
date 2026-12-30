use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::timestamp::Timestamp;

fn default_namespace() -> String {
    "ferrum".to_string()
}

fn default_config_version() -> String {
    "1".to_string()
}

fn default_true() -> bool {
    true
}

fn default_weight() -> u32 {
    1
}

fn default_connect_timeout() -> u64 {
    5000
}

fn default_read_timeout() -> u64 {
    30000
}

fn default_write_timeout() -> u64 {
    30000
}

pub(crate) fn default_udp_idle_timeout() -> u64 {
    60
}

// --- Enums ---

/// Backend wire scheme, mirroring `ferrum_edge::config::types::BackendScheme`.
///
/// WebSocket and gRPC are detected per request rather than declared, and HTTP/3
/// is negotiated per backend, so the canonical set has six variants: `http`,
/// `https`, `tcp`, `tcps`, `udp`, and `dtls`.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum BackendScheme {
    Http,
    Https,
    Tcp,
    Tcps,
    Udp,
    Dtls,
}

impl BackendScheme {
    /// Canonical wire name — matches what `Serialize` emits.
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendScheme::Http => "http",
            BackendScheme::Https => "https",
            BackendScheme::Tcp => "tcp",
            BackendScheme::Tcps => "tcps",
            BackendScheme::Udp => "udp",
            BackendScheme::Dtls => "dtls",
        }
    }

    /// Parses one of the six canonical wire values. Returns `None` for
    /// anything else.
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "http" => Some(BackendScheme::Http),
            "https" => Some(BackendScheme::Https),
            "tcp" => Some(BackendScheme::Tcp),
            "tcps" => Some(BackendScheme::Tcps),
            "udp" => Some(BackendScheme::Udp),
            "dtls" => Some(BackendScheme::Dtls),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for BackendScheme {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        BackendScheme::from_wire(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown backend scheme `{raw}`, expected one of: http, https, tcp, tcps, udp, dtls"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancerAlgorithm {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
    LeastLatency,
    ConsistentHashing,
    Random,
    Passthrough,
}

/// Outbound PROXY-protocol mode for stream backend connects.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendProxyProtocol {
    V2,
}

/// Destination mesh topology for mesh service discovery.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MeshSdTopology {
    #[default]
    Ambient,
    Sidecar,
}

impl MeshSdTopology {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What the gateway does with a discovered target set that has gone stale.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SdStalePolicy {
    Retain,
    #[default]
    Withdraw,
    FailReadiness,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HealthProbeType {
    #[default]
    Http,
    Tcp,
    Udp,
    Grpc,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SdProvider {
    DnsSd,
    Kubernetes,
    Consul,
    Mesh,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    Single,
    Multi,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResponseBodyMode {
    #[default]
    Stream,
    Buffer,
}

/// Per-proxy handling of the RFC 7692 `permessage-deflate` WebSocket
/// extension (Ferrum Edge v0.9.9+). Mirrors the gateway's
/// `WebSocketPermessageDeflate`, including its serialization: the gateway
/// omits the `strip` default, so the mirror does too and an undeclared value
/// compares equal to a live default.
///
/// - `strip` (default): the client's extension offer never reaches the backend,
///   so every message stays inspectable by frame-parsing plugins.
/// - `passthrough`: `permessage-deflate` is negotiated end to end and relayed
///   as raw bytes. The gateway refuses it on a proxy with a plugin that needs
///   the parsed WebSocket relay (`waf`, `ws_frame_logging`,
///   `ws_message_size_limiting`, `ws_rate_limiting`, …).
/// - `terminate`: the gateway negotiates each leg itself and inflates every
///   message before plugins see it.
///
/// Stream proxies (TCP/UDP) must keep `strip`; the gateway validator says so.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WebSocketPermessageDeflate {
    #[default]
    Strip,
    Passthrough,
    Terminate,
}

impl WebSocketPermessageDeflate {
    /// The gateway default, which neither side serializes.
    pub fn is_strip(&self) -> bool {
        *self == Self::Strip
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginScope {
    Global,
    Proxy,
    ProxyGroup,
}

// --- Sub-structs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginAssociation {
    pub plugin_config_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// `BTreeMap`, not `HashMap`: this map is serialized straight into the
    /// exported document and into every admin-API request body. `HashMap`
    /// iteration order varies *per map instance* (`RandomState` re-seeds on
    /// every `new`), so the same input would export different bytes on every
    /// run — republishing the file-mode document (and costing a gateway
    /// reload) for a configuration that never changed.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// Istio-style `region/zone/subzone` locality for this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// A named subset of upstream targets identified by label selectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubsetDefinition {
    pub name: String,
    /// Ordered for the same reason as [`UpstreamTarget::tags`].
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_policy: Option<SubsetTrafficPolicy>,
}

/// Per-subset overrides of the upstream's load-balancing settings.
///
/// Only the operator-settable members of ferrum-edge's `SubsetTrafficPolicy`
/// are mirrored. The rest (`tls`, `connect_timeout_ms`, the HTTP
/// connection-pool caps, `max_retries`, `passive_health_check`) are projected
/// from mesh DestinationRules, and the gateway rejects them on every
/// operator-provided load. Left unmodeled, a live row carrying them is
/// refused by import and by any apply that would rewrite it, rather than
/// being silently truncated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubsetTrafficPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balancer_algorithm: Option<LoadBalancerAlgorithm>,
    /// Same format as [`Upstream::hash_on`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_on: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveHealthCheck {
    #[serde(default = "default_health_path")]
    pub http_path: String,
    #[serde(default = "default_health_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_health_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_health_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_healthy_status_codes")]
    pub healthy_status_codes: Vec<u16>,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub probe_type: HealthProbeType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
}

fn default_health_path() -> String {
    "/health".to_string()
}
fn default_health_interval() -> u64 {
    10
}
fn default_health_timeout() -> u64 {
    5000
}
fn default_health_threshold() -> u32 {
    3
}
fn default_healthy_status_codes() -> Vec<u16> {
    vec![200, 302]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassiveHealthCheck {
    #[serde(default = "default_passive_unhealthy_codes")]
    pub unhealthy_status_codes: Vec<u16>,
    #[serde(default = "default_health_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_passive_window")]
    pub unhealthy_window_seconds: u64,
    #[serde(default = "default_passive_window")]
    pub healthy_after_seconds: u64,
    /// Cap (0-100) on the share of targets that may be ejected at once.
    /// `None` means no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ejection_percent: Option<u8>,
    /// Panic threshold (0-100): when a smaller share of targets than this is
    /// healthy, passive ejections are ignored. `None` or `0` disables it.
    /// Ferrum Edge 1.2.0 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_health_percent: Option<u8>,
    /// Consecutive gateway failures (HTTP 502/503/504 and local-origin
    /// failures) before ejection. `None` or `0` disables the detector.
    /// Ferrum Edge 1.2.0 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_gateway_errors: Option<u32>,
    /// Consecutive local-origin failures before ejection. `None` or `0`
    /// disables the detector. Ferrum Edge 1.2.0 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_local_origin_failures: Option<u32>,
    /// Keep local-origin failures out of the detectors that count response
    /// statuses. Ferrum Edge 0.9.x accepted this key without applying it and
    /// 1.0.x and 1.1.x refuse it; 1.2.0 applies it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_external_local_origin_errors: bool,
    // `gateway_error_codes` was accepted by Ferrum Edge through v0.9.21 and
    // never applied; Edge 1.0.0 and later refuse it. It is not modeled, so
    // the strict loader refuses a repository document that still sets it.
    /// Count `unhealthy_threshold` against the consecutive failure streak
    /// instead of the sliding window (Istio `consecutive5xxErrors`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub consecutive_error_mode: bool,
    /// Disable the consecutive-5xx detector (Istio `consecutive5xxErrors: 0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub consecutive_5xx_ejection_disabled: bool,
}

fn default_passive_unhealthy_codes() -> Vec<u16> {
    vec![500, 502, 503, 504]
}
fn default_passive_window() -> u64 {
    30
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<ActiveHealthCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<PassiveHealthCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashOnCookieConfig {
    #[serde(default = "default_cookie_path")]
    pub path: String,
    #[serde(default = "default_cookie_ttl")]
    pub ttl_seconds: u64,
    /// Emit the hash cookie as a session cookie (no `Max-Age`/`Expires`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session_cookie: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default = "default_true")]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

fn default_cookie_path() -> String {
    "/".to_string()
}
fn default_cookie_ttl() -> u64 {
    3600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSdConfig {
    pub service_name: String,
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

fn default_sd_poll_interval() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KubernetesConfig {
    #[serde(default = "default_k8s_namespace")]
    pub namespace: String,
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_name: Option<String>,
    /// Whether the discovered address is `IPv4` or `IPv6`. Optional; `null`
    /// (omitted) means automatic. The value is validated by `ferrum-edge
    /// validate`, not here — like every other closed-value field this mirror
    /// carries as a string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_selector: Option<String>,
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

fn default_k8s_namespace() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsulConfig {
    pub address: String,
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datacenter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default = "default_true")]
    pub healthy_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

/// Ferrum mesh service discovery. Required when `provider = mesh`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshSdConfig {
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
    #[serde(default, skip_serializing_if = "MeshSdTopology::is_default")]
    pub topology: MeshSdTopology,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDiscoveryConfig {
    pub provider: SdProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_sd: Option<DnsSdConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consul: Option<ConsulConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<MeshSdConfig>,
    /// Maximum tolerated discovery staleness in seconds (5..=86400; `0` means
    /// unbounded and is env-gated by the gateway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stale_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_policy: Option<SdStalePolicy>,
    #[serde(default = "default_weight")]
    pub default_weight: u32,
}

/// Retry backoff, mirroring the gateway's externally tagged enum.
///
/// JSON (Admin API bodies, diffs) carries the variant as a one-key map,
/// `{"fixed": {"delay_ms": 100}}`, which is also how repository files write
/// it. The gateway's YAML file loader reads this enum only in YAML tag form,
/// `!fixed {delay_ms: 100}`, and refuses the map. Every YAML document
/// gitforgeops renders goes through [`crate::yaml::to_string`], whose own
/// serializer (and only it) switches this type to the tag form (see
/// [`crate::yaml::yaml_enum_tags_for`]);
/// [`crate::yaml::parse_value_with`] reads the tag form back as the map in
/// Proxy resources and imported gateway documents.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackoffStrategy {
    Fixed { delay_ms: u64 },
    Exponential { base_ms: u64, max_ms: u64 },
}

impl Serialize for BackoffStrategy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;

        #[derive(Serialize)]
        struct FixedBody {
            delay_ms: u64,
        }
        #[derive(Serialize)]
        struct ExponentialBody {
            base_ms: u64,
            max_ms: u64,
        }

        let tags = crate::yaml::yaml_enum_tags_for::<S>();
        match *self {
            Self::Fixed { delay_ms } if tags => serde_saphyr::Tagged(
                FixedBody { delay_ms },
                Some(crate::yaml::BACKOFF_FIXED_TAG.to_string()),
            )
            .serialize(serializer),
            Self::Exponential { base_ms, max_ms } if tags => serde_saphyr::Tagged(
                ExponentialBody { base_ms, max_ms },
                Some(crate::yaml::BACKOFF_EXPONENTIAL_TAG.to_string()),
            )
            .serialize(serializer),
            // Everywhere else, exactly what `#[derive(Serialize)]` emits.
            Self::Fixed { delay_ms } => {
                let mut variant =
                    serializer.serialize_struct_variant("BackoffStrategy", 0, "fixed", 1)?;
                variant.serialize_field("delay_ms", &delay_ms)?;
                variant.end()
            }
            Self::Exponential { base_ms, max_ms } => {
                let mut variant =
                    serializer.serialize_struct_variant("BackoffStrategy", 1, "exponential", 2)?;
                variant.serialize_field("base_ms", &base_ms)?;
                variant.serialize_field("max_ms", &max_ms)?;
                variant.end()
            }
        }
    }
}

impl Default for BackoffStrategy {
    fn default() -> Self {
        Self::Fixed { delay_ms: 100 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_success_threshold")]
    pub success_threshold: u32,
    #[serde(default = "default_circuit_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_failure_status_codes")]
    pub failure_status_codes: Vec<u16>,
    #[serde(default = "default_half_open_max")]
    pub half_open_max_requests: u32,
    #[serde(default = "default_true")]
    pub trip_on_connection_errors: bool,
}

fn default_failure_threshold() -> u32 {
    5
}
fn default_success_threshold() -> u32 {
    3
}
fn default_circuit_timeout() -> u64 {
    30
}
fn default_failure_status_codes() -> Vec<u16> {
    vec![500, 502, 503, 504]
}
fn default_half_open_max() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryConfig {
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default)]
    pub retryable_status_codes: Vec<u16>,
    #[serde(default = "default_retryable_methods")]
    pub retryable_methods: Vec<String>,
    #[serde(default)]
    pub backoff: BackoffStrategy,
    #[serde(default = "default_true")]
    pub retry_on_connect_failure: bool,
}

fn default_max_retries() -> u32 {
    3
}
fn default_retryable_methods() -> Vec<String> {
    vec![
        "GET".to_string(),
        "HEAD".to_string(),
        "OPTIONS".to_string(),
        "PUT".to_string(),
        "DELETE".to_string(),
    ]
}

// --- Stream (L4) match predicates ---

/// VirtualService-style L4 match predicates for a stream proxy. Arms are OR'd;
/// predicates within an arm are AND'd. Rejected by the gateway on udp/dtls
/// proxies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamMatchCriteria {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arms: Vec<StreamMatchArm>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamMatchArm {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_subnets: Vec<String>,
    /// `mesh` or `namespace/name` gateway selectors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
}

// --- Plugin trigger predicates ---

/// Conditional-execution predicate tree for a plugin instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginTrigger {
    #[serde(deserialize_with = "crate::config::json_object::deserialize_object")]
    pub when: PluginTriggerNode,
}

/// One node of the predicate tree. Exactly one field is expected to be set;
/// the gateway is the authority on that constraint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginTriggerNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object_vec")]
    pub all: Option<Vec<PluginTriggerNode>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object_vec")]
    pub any: Option<Vec<PluginTriggerNode>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub not: Option<Box<PluginTriggerNode>>,
    /// Boxed (serde-transparent) so a leaf with every predicate slot does not
    /// inflate `PluginConfig`, and with it every `Resource`.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub match_: Option<Box<PluginTriggerMatch>>,
}

/// A leaf predicate. Exactly one field is expected to be set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginTriggerMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub path: Option<PluginTriggerStringMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub host: Option<PluginTriggerStringMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub sni: Option<PluginTriggerStringMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub header: Option<PluginTriggerFieldMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub query: Option<PluginTriggerFieldMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub cookie: Option<PluginTriggerFieldMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Vec<PluginTriggerProtocol>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_cidr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub consumer: Option<PluginTriggerIdentityMatch>,
    /// Unmapped external identity (present only when no gateway Consumer is
    /// mapped). Edge v0.9.21 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub external_identity: Option<PluginTriggerIdentityMatch>,
    /// Verifying authorities (64-hex realm digests) of the unmapped external
    /// identity; the list is an OR. Edge v0.9.21 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_identity_authority: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub spiffe_id: Option<PluginTriggerIdentityMatch>,
}

/// String comparison. Exactly one of `exact` / `prefix` / `regex` is expected.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginTriggerStringMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub case_insensitive: bool,
}

/// Header / query / cookie predicate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginTriggerFieldMatch {
    pub name: String,
    #[serde(default)]
    pub presence: PluginTriggerPresence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub value: Option<PluginTriggerStringMatch>,
    #[serde(default)]
    pub multi_value: PluginTriggerMultiValue,
}

/// Authenticated-identity predicate.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginTriggerIdentityMatch {
    #[serde(default)]
    pub presence: PluginTriggerPresence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub value: Option<PluginTriggerStringMatch>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginTriggerPresence {
    #[default]
    Present,
    Absent,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginTriggerMultiValue {
    #[default]
    Any,
    All,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PluginTriggerProtocol {
    Http1,
    Http2,
    Http3,
    Grpc,
    GrpcWeb,
    Websocket,
    Tcp,
    Udp,
    Dtls,
}

// --- Top-level resources ---

/// Unknown **top-level** `spec` fields a resource carried through unmodelled.
///
/// # Why a pass-through exists at all
///
/// The typed mirror is authoritative-by-rejection: a field it does not model is
/// an error, which is what stops a typo from silently dropping out of desired
/// state. The cost is that a gateway release adding a field breaks every repo
/// that starts using it, with no remedy but a new gitforgeops release. The
/// escape hatch is `FERRUM_ALLOW_UNKNOWN_FIELDS=true`: unknown *top-level*
/// fields are kept verbatim in this map and travel through overlay merge,
/// export, diff and apply untouched, letting the gateway — the authoritative
/// schema — judge them.
///
/// # Why only top-level
///
/// A nested unknown field cannot be carried this way without mirroring
/// `#[serde(flatten)]` onto every nested struct, which would turn each of them
/// into a silent-accept surface and re-open the original bug at depth. Nested
/// unknowns stay hard errors in both modes.
///
/// # Ownership
///
/// A key that appears only on the *live* side (a field a newer gateway invented
/// and the repo never declared) is **not** drift: gitforgeops is not
/// authoritative over fields it does not model and the repo does not name. Only
/// a key the desired resource declares is compared. See
/// `diff::resource_diff::compare_fields`.
///
/// Not drift is not the same as safe to overwrite: a PUT or `/restore` row
/// built from the declaration would drop such a key, so apply refuses to
/// rewrite a row carrying one (`apply::api_target::unmodeled_field_block`).
pub trait PassthroughFields {
    fn passthrough(&self) -> &BTreeMap<String, serde_json::Value>;
}

macro_rules! impl_passthrough_fields {
    ($($type:ty),+ $(,)?) => {
        $(
            impl PassthroughFields for $type {
                fn passthrough(&self) -> &BTreeMap<String, serde_json::Value> {
                    &self.extra
                }
            }
        )+
    };
}

impl_passthrough_fields!(Proxy, Consumer, Upstream, PluginConfig);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proxy {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_path: Option<String>,
    /// Backend wire scheme. Optional on HTTP-family proxies (the gateway
    /// defaults it to `https`), required on stream proxies and on the other
    /// proxies that `plugin_catalog::needs_explicit_scheme` names.
    ///
    /// `skip_serializing_if` matters here: a DB-backed gateway never returns
    /// `null` for this field (the column defaults to `https` and
    /// `Proxy::resolve_dispatch_kind_fields` canonicalizes `None` → `Some` for
    /// every proxy that has a default on write). Emitting an explicit `backend_scheme:
    /// null` would therefore diff against the live value forever. Assembly
    /// applies the same normalization to the desired config — see
    /// `assembler::normalize_proxy_backend_schemes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_scheme: Option<BackendScheme>,
    /// Optional (empty) when `upstream_id` supplies the dial address.
    #[serde(default)]
    pub backend_host: String,
    /// Optional (0) when `upstream_id` supplies the dial address.
    #[serde(default)]
    pub backend_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_path: Option<String>,
    #[serde(default = "default_true")]
    pub strip_listen_path: bool,
    #[serde(default)]
    pub preserve_host_header: bool,
    /// Accept RFC 3986 `;` path parameters on HTTP-family requests. Ferrum
    /// Edge rejects this option on stream proxies, which have no request path.
    #[serde(default)]
    pub allow_path_parameters: bool,
    #[serde(default = "default_connect_timeout")]
    pub backend_connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout")]
    pub backend_read_timeout_ms: u64,
    #[serde(default = "default_write_timeout")]
    pub backend_write_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_client_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_client_key_path: Option<String>,
    #[serde(default = "default_true")]
    pub backend_tls_verify_server_cert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_server_ca_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_cache_ttl_seconds: Option<u64>,
    #[serde(default)]
    pub auth_mode: AuthMode,
    #[serde(default)]
    pub plugins: Vec<PluginAssociation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_idle_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_enable_http_keep_alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_enable_http2: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_tcp_keepalive_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_keep_alive_interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_keep_alive_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_initial_stream_window_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_initial_connection_window_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_adaptive_window: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_max_frame_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http2_max_concurrent_streams: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_http3_connections_per_backend: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_id: Option<String>,
    /// Names a subset declared in the referenced upstream's `subsets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_subset: Option<String>,
    /// Admin-only ownership tag set by the spec-import API. Never hand-authored,
    /// but must round-trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryConfig>,
    #[serde(default)]
    pub response_body_mode: ResponseBodyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub frontend_tls: bool,
    #[serde(default)]
    pub passthrough: bool,
    #[serde(default = "default_udp_idle_timeout")]
    pub udp_idle_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_max_response_amplification_factor: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket_idle_timeout_seconds: Option<u64>,
    /// RFC 7692 `permessage-deflate` handling for WebSocket upgrades; see
    /// [`WebSocketPermessageDeflate`]. Omitted when `strip`, as the gateway
    /// omits it.
    #[serde(default, skip_serializing_if = "WebSocketPermessageDeflate::is_strip")]
    pub websocket_permessage_deflate: WebSocketPermessageDeflate,
    /// Trust an inbound PROXY-protocol header on this stream listener. Only
    /// safe behind a trusted L4 hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_proxy_protocol: Option<bool>,
    /// Emit an outbound PROXY-protocol header on stream backend connects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_proxy_protocol: Option<BackendProxyProtocol>,
    /// L4 match predicates evaluated before this stream route is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_match: Option<StreamMatchCriteria>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_ws_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// Unknown top-level fields, carried verbatim. Empty unless
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS=true` let them past the strict loader —
    /// see [`PassthroughFields`]. No `skip_serializing_if` is needed: a
    /// flattened empty map contributes no entries, so an untouched resource
    /// serializes byte-identically to one without this field.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consumer {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    pub username: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_id: Option<String>,
    /// Credential type → array of entries. Ordered for the same reason as
    /// [`UpstreamTarget::tags`], with a second one: the credential broker
    /// walks this map to derive slot names, and a stable walk keeps the
    /// per-run ordering of allocations and of the review comment reproducible.
    ///
    /// Serde still accepts any map key so a typo round-trips into diagnostics
    /// instead of disappearing at parse. [`KNOWN_CREDENTIAL_TYPES`] is the
    /// closed set Ferrum Edge authenticates; `validate`, `plan`, `import`, and
    /// the credential broker refuse every other key before apply or
    /// publication.
    #[serde(default)]
    pub credentials: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub acl_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// Unknown top-level fields, carried verbatim. Empty unless
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS=true` let them past the strict loader —
    /// see [`PassthroughFields`]. No `skip_serializing_if` is needed: a
    /// flattened empty map contributes no entries, so an untouched resource
    /// serializes byte-identically to one without this field.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Built-in Ferrum Edge Consumer credential types.
///
/// Matches OpenAPI `BuiltInCredentialType` / runtime `ALLOWED_CREDENTIAL_TYPES`
/// exactly: `basicauth`, `keyauth`, `jwt`, `hmac_auth`, `mtls_auth`. The
/// gateway will store any other map key as an opaque custom type, but auth
/// plugins never index those keys, so gitforgeops refuses them before apply
/// and before import writes a tree or migration bundle.
pub const KNOWN_CREDENTIAL_TYPES: [&str; 5] =
    ["basicauth", "keyauth", "jwt", "hmac_auth", "mtls_auth"];

/// Docs / marketing-site spellings that look like credential types but are
/// never authenticated by Ferrum Edge. Suggestion text is the only use.
const CREDENTIAL_TYPE_SUGGESTIONS: &[(&str, &str)] =
    &[("api_key", "keyauth"), ("basic_auth", "basicauth")];

/// True only for an exact built-in type key. Case variants and aliases are
/// unknown types: `key_auth` is not `keyauth`.
pub fn is_known_credential_type(key: &str) -> bool {
    KNOWN_CREDENTIAL_TYPES.contains(&key)
}

/// Canonical type to suggest for a known misspelling, if any.
pub fn suggest_credential_type(unknown: &str) -> Option<&'static str> {
    CREDENTIAL_TYPE_SUGGESTIONS
        .iter()
        .copied()
        .find(|(alias, _)| alias.eq_ignore_ascii_case(unknown))
        .map(|(_, canonical)| canonical)
}

/// Comma-separated recognized set for diagnostics. Order matches
/// [`KNOWN_CREDENTIAL_TYPES`].
pub fn recognized_credential_types_list() -> String {
    KNOWN_CREDENTIAL_TYPES.join(", ")
}

/// Error-severity diagnostic naming the unknown key, the consumer, and the
/// recognized set. Known misspellings include a `did you mean` hint.
pub fn unknown_credential_type_message(
    unknown: &str,
    consumer_id: &str,
    namespace: &str,
) -> String {
    let recognized = recognized_credential_types_list();
    let mut message = format!(
        "Unknown credential type '{unknown}' on consumer {consumer_id} in namespace {namespace}; \
         Ferrum Edge authenticates only {recognized}"
    );
    if let Some(suggestion) = suggest_credential_type(unknown) {
        message.push_str(&format!(" (did you mean '{suggestion}'?)"));
    }
    message
}

/// How Ferrum Edge admits the fields of one credential entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialEntryShape {
    /// The entry holds this one field and nothing else.
    Exactly(&'static str),
    /// The entry holds exactly one of these fields and nothing else.
    OneOf(&'static [&'static str]),
    /// The entry must hold this field; Edge leaves its other fields alone.
    Requires(&'static str),
}

/// The entry shape Ferrum Edge admits for each credential type
/// (`Consumer::validate_fields` in Edge's `src/config/types.rs`, and the
/// `*Credential` schemas of its `openapi.yaml`; the Edge Main Drift and
/// lifecycle workflows compare this with the spec). A `basicauth` entry carries
/// no `username`: Edge keys basicauth on the consumer's own `username`.
pub const CREDENTIAL_ENTRY_SHAPES: [(&str, CredentialEntryShape); 5] = [
    (
        "basicauth",
        CredentialEntryShape::OneOf(&["password", "password_hash"]),
    ),
    ("keyauth", CredentialEntryShape::Requires("key")),
    ("jwt", CredentialEntryShape::Exactly("secret")),
    ("hmac_auth", CredentialEntryShape::Exactly("secret")),
    ("mtls_auth", CredentialEntryShape::Exactly("identity")),
];

/// Why Ferrum Edge would refuse this credential entry's fields, if it would.
pub fn credential_entry_shape_error(
    credential_type: &str,
    entry: &serde_json::Map<String, serde_json::Value>,
    consumer_username: &str,
) -> Option<String> {
    let (_, shape) = CREDENTIAL_ENTRY_SHAPES
        .iter()
        .find(|(known, _)| *known == credential_type)?;
    let quoted = |fields: &[&str]| {
        fields
            .iter()
            .map(|field| format!("`{field}`"))
            .collect::<Vec<_>>()
            .join(" or ")
    };
    if credential_type == "basicauth" && entry.contains_key("username") {
        return Some(format!(
            "`username` is not a basicauth entry field: Ferrum Edge keys basicauth on the \
             consumer's own `username` ({consumer_username:?}). Delete `username` from the entry, \
             which holds exactly one of `password` or `password_hash`"
        ));
    }
    match shape {
        CredentialEntryShape::Exactly(field) => {
            let extra: Vec<&str> = entry
                .keys()
                .map(String::as_str)
                .filter(|key| key != field)
                .collect();
            if !entry.contains_key(*field) || !extra.is_empty() {
                return Some(format!(
                    "a {credential_type} entry holds exactly one field, `{field}`{}",
                    if extra.is_empty() {
                        String::new()
                    } else {
                        format!("; remove {}", quoted(&extra))
                    }
                ));
            }
        }
        CredentialEntryShape::OneOf(fields) => {
            let present = fields
                .iter()
                .filter(|field| entry.contains_key(**field))
                .count();
            let extra: Vec<&str> = entry
                .keys()
                .map(String::as_str)
                .filter(|key| !fields.contains(key))
                .collect();
            if present != 1 || !extra.is_empty() {
                return Some(format!(
                    "a {credential_type} entry holds exactly one of {}{}",
                    quoted(fields),
                    if extra.is_empty() {
                        String::new()
                    } else {
                        format!("; remove {}", quoted(&extra))
                    }
                ));
            }
        }
        CredentialEntryShape::Requires(field) => {
            if !entry.contains_key(*field) {
                return Some(format!("a {credential_type} entry requires `{field}`"));
            }
        }
    }
    None
}

/// Refuse every Consumer credential entry whose fields Ferrum Edge would
/// refuse ([`CREDENTIAL_ENTRY_SHAPES`]), at the shared load boundary so
/// `validate`, `plan`, `diff`, review, `export` and `apply` all fail on it
/// before any bundle, validator or gateway is touched.
pub fn validate_credential_entry_shapes(config: &GatewayConfig) -> crate::error::Result<()> {
    for consumer in &config.consumers {
        for (credential_type, value) in &consumer.credentials {
            let entries: Vec<&serde_json::Map<String, serde_json::Value>> = match value {
                serde_json::Value::Array(items) => items
                    .iter()
                    .filter_map(serde_json::Value::as_object)
                    .collect(),
                serde_json::Value::Object(entry) => vec![entry],
                _ => Vec::new(),
            };
            for (index, entry) in entries.into_iter().enumerate() {
                if let Some(problem) =
                    credential_entry_shape_error(credential_type, entry, &consumer.username)
                {
                    return Err(crate::error::Error::Config(format!(
                        "consumer {} in namespace {}: credentials.{credential_type}[{index}]: \
                         {problem}",
                        consumer.id, consumer.namespace
                    )));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upstream {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub targets: Vec<UpstreamTarget>,
    #[serde(default)]
    pub algorithm: LoadBalancerAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_on_cookie_config: Option<HashOnCookieConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_checks: Option<HealthCheckConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_discovery: Option<ServiceDiscoveryConfig>,
    /// Named subsets of targets, selected by `Proxy.upstream_subset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsets: Option<Vec<SubsetDefinition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_client_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_client_key_path: Option<String>,
    #[serde(default = "default_true")]
    pub backend_tls_verify_server_cert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_server_ca_cert_path: Option<String>,
    /// Backend TLS SNI override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_sni: Option<String>,
    /// Backend certificate SAN allow-list (cert pinning by SAN).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_tls_san_allow_list: Vec<String>,
    /// Admin-only ownership tag set by the spec-import API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// Unknown top-level fields, carried verbatim. Empty unless
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS=true` let them past the strict loader —
    /// see [`PassthroughFields`]. No `skip_serializing_if` is needed: a
    /// flattened empty map contributes no entries, so an untouched resource
    /// serializes byte-identically to one without this field.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginConfig {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    pub plugin_name: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub config: serde_json::Value,
    pub scope: PluginScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_override: Option<u16>,
    /// Conditional-execution predicate tree for this plugin instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::config::json_object::deserialize_optional_object")]
    pub trigger: Option<PluginTrigger>,
    /// Admin-only ownership tag set by the spec-import API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// Unknown top-level fields, carried verbatim. Empty unless
    /// `FERRUM_ALLOW_UNKNOWN_FIELDS=true` let them past the strict loader —
    /// see [`PassthroughFields`]. No `skip_serializing_if` is needed: a
    /// flattened empty map contributes no entries, so an untouched resource
    /// serializes byte-identically to one without this field.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl PluginConfig {
    /// Does a `trigger` restrict which requests this instance runs on?
    ///
    /// Any trigger counts, whatever its predicate: the gateway evaluates it
    /// against each request, and repository data cannot prove that it matches
    /// every request a listener serves. Enforcement that requires a plugin to
    /// run on every request must therefore not be satisfied by a conditional
    /// instance.
    pub fn is_conditional(&self) -> bool {
        self.trigger.is_some()
    }
}

// --- Root config ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    #[serde(default = "default_config_version")]
    pub version: String,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub consumers: Vec<Consumer>,
    #[serde(default)]
    pub plugin_configs: Vec<PluginConfig>,
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            version: default_config_version(),
            proxies: Vec::new(),
            consumers: Vec::new(),
            plugin_configs: Vec::new(),
            upstreams: Vec::new(),
        }
    }
}

// --- Mesh configuration ---

/// Typed top-level mirror of the **user-authored** fields of ferrum-edge's
/// `modes::mesh::config::MeshConfig`, with deliberately opaque collection
/// items.
///
/// # Why this is not a deep mirror
///
/// `ferrum-edge validate -m mesh` is the authoritative validator for contents
/// (gitforgeops shells out to it for every mesh document it produces).
/// Mirroring the ~40 nested Istio-shaped types would buy nothing but a second,
/// always-stale schema, so every per-item shape stays a `serde_json::Value`
/// that round-trips verbatim. The companion still enumerates top-level
/// collections because fragment merging needs them; the strict loader rejects
/// an unknown collection instead of silently dropping it before validation.
///
/// # What is deliberately absent
///
/// The runtime-derived `#[serde(skip)]` fields on ferrum-edge's `MeshConfig`
/// (`node_waypoint_assertors`, `local_inbound_services`,
/// `local_ingress_listeners`, `declared_ingress_http_ports`,
/// `local_workload_addresses`, the node-waypoint capture inventories, the
/// sidecar-ingress projections and the UDP egress tables) are never
/// operator-settable and never on the wire. They are not mirrored: authoring
/// them is meaningless and emitting them would be rejected noise.
///
/// # Namespaces
///
/// A mesh document has **no** top-level namespace. Its constituent resources
/// (workloads, services, peer authentications, ...) carry their own
/// `namespace` fields inside their `Value` payloads. The directory a fragment
/// is loaded from (`resources/<ns>/mesh/`) is bookkeeping for
/// `FERRUM_NAMESPACE` filtering and overlay matching only — it never rewrites
/// anything inside the mesh document.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MeshConfigSpec {
    /// Istio root namespace for mesh-wide policy resources. `None` leaves
    /// ferrum-edge's own default (`istio-system`) in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub istio_root_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mesh_policies: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ext_authz_providers: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_authentications: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_entries: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_authentications: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_resources: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_rules: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_service_cors_policies: Vec<serde_json::Value>,
    /// Mesh bindings of VirtualService HTTP routes (Edge v0.9.21 and later).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_service_http_routes: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_configs: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sidecars: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waypoint_bindings: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_bundles: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_cluster: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_traffic_policy: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_configs: Vec<serde_json::Value>,
}

impl MeshConfigSpec {
    /// True when the fragment declares nothing at all. Used to decide whether
    /// a mesh document is worth emitting or validating.
    pub fn is_empty(&self) -> bool {
        *self == MeshConfigSpec::default()
    }

    /// Non-empty collection counts, in declaration order, as
    /// `"3 workloads, 1 service"`. Empty string when nothing is declared.
    /// Drives the lightweight `plan` summary — mesh resources have no live
    /// admin API to diff against, so counts are all a preview can honestly
    /// report.
    pub fn summary(&self) -> String {
        let counts: [(&str, usize); 15] = [
            ("workload", self.workloads.len()),
            ("service", self.services.len()),
            ("mesh policy", self.mesh_policies.len()),
            ("ext authz provider", self.ext_authz_providers.len()),
            ("peer authentication", self.peer_authentications.len()),
            ("service entry", self.service_entries.len()),
            ("request authentication", self.request_authentications.len()),
            ("telemetry resource", self.telemetry_resources.len()),
            ("destination rule", self.destination_rules.len()),
            ("CORS policy", self.virtual_service_cors_policies.len()),
            (
                "VirtualService HTTP route binding",
                self.virtual_service_http_routes.len(),
            ),
            ("proxy config", self.proxy_configs.len()),
            ("sidecar", self.sidecars.len()),
            ("waypoint binding", self.waypoint_bindings.len()),
            ("extension config", self.extension_configs.len()),
        ];

        let mut parts: Vec<String> = counts
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(label, n)| {
                if *n == 1 {
                    format!("1 {label}")
                } else {
                    format!("{n} {label}s")
                }
            })
            .collect();

        for (label, present) in [
            ("trust bundles", self.trust_bundles.is_some()),
            ("multi-cluster", self.multi_cluster.is_some()),
            (
                "outbound traffic policy",
                self.outbound_traffic_policy.is_some(),
            ),
        ] {
            if present {
                parts.push(label.to_string());
            }
        }

        parts.join(", ")
    }
}

// --- Resource file wrapper ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Resource {
    Proxy {
        spec: Proxy,
    },
    Consumer {
        spec: Consumer,
    },
    Upstream {
        spec: Upstream,
    },
    PluginConfig {
        spec: PluginConfig,
    },
    /// A mesh-configuration **fragment**. Unlike the gateway kinds, several
    /// fragments merge into a single document rather than each becoming one
    /// addressable gateway resource.
    ///
    /// `id` is a gitforgeops-side fragment name, not part of the mesh schema:
    /// mesh documents have no resource ids, so overlays need *something* to
    /// match on. The loader defaults it to the file stem, and it is never
    /// serialized into the emitted mesh document (which carries only
    /// `version` and `mesh`).
    MeshConfig {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        spec: MeshConfigSpec,
    },
}
