use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use reqwest::{Client, Method, RequestBuilder};
use serde::{Deserialize, Serialize};

use crate::config::schema::{Consumer, GatewayConfig, PluginConfig, Proxy, Upstream};
use crate::config::EnvConfig;
use crate::config_export::ConfigExport;
use crate::diagnostics::{safe, safe_line};
use crate::jwt::{self, JwtOptions};

pub mod conditional;
mod ordered_reads;
use conditional::{ConditionalMetadata, ConsumerEvidence};
use ordered_reads::ReadTurns;

/// Most namespaces [`AdminClient::issues_entity_tags`] looks in for a row.
const ENTITY_TAG_PROBE_NAMESPACES: usize = 20;

/// Page size requested from paginated list endpoints. The server clamps to
/// 1000, so this is the largest single round-trip it will serve.
const LIST_PAGE_LIMIT: i64 = 1000;

/// Hard cap on how long a `Retry-After` may park a CLI run. The gateway sends
/// `Retry-After: 1` for admission contention; a pathological value should not
/// wedge CI.
const RETRY_AFTER_CAP: Duration = Duration::from_secs(30);

/// Largest gateway response body buffered whole. A `/backup` of a large
/// namespace is big but bounded; an unbounded read lets a hostile or broken
/// endpoint exhaust memory before any parse or timeout logic runs.
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Largest error body read from a non-gateway API (GitHub). Only a bounded,
/// single-line excerpt ever reaches an error message.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

/// How much of a peer's error text is scrubbed ([`crate::display::peer_text`]).
/// Only the first [`MAX_ERROR_MESSAGE_CHARS`] are ever displayed, so the
/// window only needs room for a secret that starts inside the displayed part
/// to end inside it too; the rest of a body (up to
/// [`MAX_RESPONSE_BODY_BYTES`]) is never processed, which bounds scrubbing
/// time and memory.
const MAX_SCRUBBED_ERROR_CHARS: usize = 16 * 1024;

/// A diagnostic for a successful response whose body did not parse.
///
/// `serde_json`'s own message quotes the offending value ("invalid type:
/// string \"…\""), and a peer can make that value anything the request
/// carried, the bearer token included. Only the error's category and
/// position are kept.
pub(crate) fn malformed_response(context: &str, error: &serde_json::Error) -> crate::error::Error {
    crate::error::Error::HttpClient(format!(
        "{context}: malformed response body ({:?} error at line {}, column {}); its contents are withheld",
        error.classify(),
        error.line(),
        error.column()
    ))
}

/// Collapse an API error body to one bounded line for display.
///
/// Error bodies are peer-controlled: they can echo request material (which,
/// on credential-bearing calls, may include a secret), embed newlines that
/// forge log lines, or be arbitrarily large. Control characters become
/// spaces and the result is truncated, so what is printed is an excerpt,
/// never the body verbatim.
///
/// The excerpt is peer text, so it goes through
/// [`crate::display::peer_text`] before it is cut: a cut through a secret
/// would leave a prefix no needle matches. The result is only ever
/// displayed; nothing decides on it.
pub(crate) fn bounded_error_message(body: &str) -> String {
    let window = body
        .char_indices()
        .nth(MAX_SCRUBBED_ERROR_CHARS)
        .map_or(body, |(end, _)| &body[..end]);
    let body = crate::display::peer_text(window);
    let mut out = String::with_capacity(body.len().min(MAX_ERROR_MESSAGE_CHARS + 16));
    for (index, ch) in body.chars().enumerate() {
        if index >= MAX_ERROR_MESSAGE_CHARS {
            out.push_str(" …[truncated]");
            return out;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

/// Read a response body with a hard byte cap, failing closed past it.
///
/// The body is decoded lossily; the flag says whether the bytes were valid
/// UTF-8, for a caller that must not accept a repaired body as evidence. The
/// error is GitForgeOps' own text and safe to display: it carries neither the
/// request URL nor anything from the body.
async fn read_body_capped(mut resp: reqwest::Response) -> Result<(String, bool), String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| transport_error("reading the gateway's response failed", e))?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(format!(
                "gateway response body exceeds the {MAX_RESPONSE_BODY_BYTES}-byte limit; refusing to buffer it"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(match String::from_utf8(bytes) {
        Ok(body) => (body, true),
        Err(error) => (
            String::from_utf8_lossy(error.as_bytes()).into_owned(),
            false,
        ),
    })
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error response and reduce it
/// to a displayable diagnostic: the structured `message` field when the
/// body is a JSON object carrying one (GitHub's error shape), bounded with
/// [`bounded_error_message`]; otherwise a withheld-contents note. Raw
/// excerpts are never returned — an unstructured body can reflect request
/// material from a credential-bearing call.
pub(crate) async fn read_error_body(resp: reqwest::Response) -> String {
    read_error_body_for_classification(resp).await.0
}

/// [`read_error_body`] plus the unscrubbed structured `message`, if any.
///
/// The second value is for classifying the refusal (for example, telling a
/// secondary rate limit from an authentication refusal) and must never be
/// displayed: display scrubbing can withhold the whole message, which would
/// otherwise erase the only signal.
pub(crate) async fn read_error_body_for_classification(
    mut resp: reqwest::Response,
) -> (String, Option<String>) {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let room = MAX_ERROR_BODY_BYTES - bytes.len();
                bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        if let Some(message) = value.get("message").and_then(serde_json::Value::as_str) {
            return (bounded_error_message(message), Some(message.to_string()));
        }
    }
    (
        format!(
            "unstructured error body withheld ({} bytes read)",
            bytes.len()
        ),
        None,
    )
}

/// `POST /batch` body-size cap enforced by the gateway (1 MiB). We chunk below
/// it with headroom for the JSON envelope.
pub const BATCH_MAX_BODY_BYTES: usize = 1024 * 1024;
const BATCH_ENVELOPE_OVERHEAD: usize = 512;

/// Marker substring of the read-only refusal body the admin API returns for
/// config mutations. The canonical wording is
/// `"Admin API is in read-only mode"`, but the phrase reaches us wrapped in
/// several ways — prefixed by a middlebox, re-cased, or embedded in a longer
/// sentence by a newer build — so the classifier matches the distinctive part
/// case-insensitively rather than demanding the exact string.
const READ_ONLY_MARKER: &str = "read-only mode";

/// Gateway modes in which the admin API refuses config writes unconditionally,
/// regardless of `FERRUM_ADMIN_READ_ONLY`.
const READ_ONLY_MODES: [&str; 4] = ["file", "dp", "mesh", "node_agent"];

/// Client for the Ferrum Edge Admin API.
///
/// The client owns a reusable `reqwest::Client`, so per-command gateway calls
/// share connection pooling, TLS configuration, JWT auth, and retry behavior.
pub struct AdminClient {
    client: Client,
    gateway_url: url::Url,
    jwt_secret: String,
    jwt_options: JwtOptions,
    max_retries: u32,
    /// Set when any `GET /backup` came back with `X-Data-Source: cached`.
    /// Sticky and conservative: once the client has seen a cached view, every
    /// later prune decision in the same run is treated as potentially stale.
    saw_cached_backup: AtomicBool,
    read_turns: ReadTurns,
    /// The bearer token this client sends, reused until it nears expiry (see
    /// [`AdminClient::token_at`]). One token per lifetime keeps the number
    /// of unique secrets the display sink has to protect small, however many
    /// requests a run makes.
    token_cache: Mutex<Option<CachedJwt>>,
    /// Where the cached token's age is read from. The system clocks outside
    /// tests.
    clock: Clock,
}

/// A source of [`ClockReading`]s.
type Clock = Arc<dyn Fn() -> ClockReading + Send + Sync>;

/// Both clocks a cached admin token is checked against: the wall clock its
/// claims are written in, and a monotonic clock that a wall-clock change
/// cannot move.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClockReading {
    /// Unix seconds.
    pub(crate) wall: i64,
    pub(crate) monotonic: Instant,
}

impl ClockReading {
    pub(crate) fn now() -> Self {
        Self {
            wall: crate::timestamp::Timestamp::now().unix_seconds(),
            monotonic: Instant::now(),
        }
    }
}

/// A minted token and the monotonic instant after which it is not reused.
///
/// The wall-clock bound alone is not enough: a clock set back after minting,
/// but not back past `iat`, would keep the token in use after the gateway's
/// clock has passed its `exp`. The monotonic deadline counts the real time
/// since minting, which no clock change can extend.
struct CachedJwt {
    minted: jwt::MintedJwt,
    reuse_until: Instant,
}

/// Mint a fresh admin token once the current one has less than this left
/// to live (capped at half the configured TTL), so a request and its
/// retries never carry a token that expires mid-flight.
pub const JWT_REFRESH_MARGIN_SECS: i64 = 300;

/// How long before its `exp` `minted` stops being reused: at most
/// [`JWT_REFRESH_MARGIN_SECS`], and at most half its lifetime.
fn refresh_margin(minted: &jwt::MintedJwt) -> i64 {
    let lifetime = minted.expires_at.saturating_sub(minted.issued_at);
    JWT_REFRESH_MARGIN_SECS.min(lifetime / 2)
}

impl AdminClient {
    /// Build an Admin API client from resolved process/repo environment config.
    ///
    /// Private on purpose. A client built here mints admin tokens with no `ns`
    /// claim, which a gateway running `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`
    /// rejects outright — and, worse, which a gateway *not* running it accepts
    /// for every namespace. [`AdminClient::new_scoped`] is the only public
    /// door, so a new call site has to say what it is allowed to touch.
    ///
    /// Transport construction enforces HTTPS, or plaintext to a literal
    /// loopback IP without a proxy, even when `env` was constructed directly
    /// rather than through [`crate::config::env::validate_gateway_transport`].
    fn new(env: &EnvConfig) -> crate::error::Result<Self> {
        let (client, gateway_url) = Self::build_transport(env)?;
        let jwt_secret = env
            .admin_jwt_secret
            .clone()
            .ok_or(crate::error::Error::NoJwtSecret)?;
        if jwt_secret.len() < MIN_JWT_SECRET_LEN {
            return Err(crate::error::Error::Config(format!(
                "FERRUM_ADMIN_JWT_SECRET must be at least {MIN_JWT_SECRET_LEN} characters \
                 to match ferrum-edge's minimum (got {})",
                jwt_secret.len()
            )));
        }
        Ok(Self {
            client,
            gateway_url,
            jwt_secret,
            jwt_options: JwtOptions::from_env(env),
            max_retries: env.gateway_max_retries,
            saw_cached_backup: AtomicBool::new(false),
            read_turns: ReadTurns::new(),
            token_cache: Mutex::new(None),
            clock: Arc::new(ClockReading::now),
        })
    }

    /// Build a read-only client whose tokens are signed with
    /// `FERRUM_ADMIN_JWT_VIEWER_SECRET` and scoped to `namespaces`.
    ///
    /// The gateway authorizes a token that verifies under its viewer secret as
    /// `viewer` whatever the token claims, so this client can read
    /// [`AdminClient::get_config_export`] and `GET /namespaces` but every
    /// write, and `GET /backup`, answers `403`. The admin secret is neither
    /// needed nor used. The token claims `role: viewer` so the gateway's logs
    /// do not show a role the key cannot grant.
    ///
    /// Refused, naming the settings and never the values: a missing viewer
    /// secret, one shorter than the gateway's 32-character minimum, and one
    /// equal to `FERRUM_ADMIN_JWT_SECRET` (the gateway refuses that pairing at
    /// startup, and such a "viewer" key would really be the admin key).
    pub fn new_viewer_scoped<I, S>(env: &EnvConfig, namespaces: I) -> crate::error::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (transport, gateway_url) = Self::build_transport(env)?;
        let viewer_secret = check_viewer_secret(env)?.to_string();
        let mut client = Self {
            client: transport,
            gateway_url,
            jwt_secret: viewer_secret,
            jwt_options: JwtOptions::from_env(env),
            max_retries: env.gateway_max_retries,
            saw_cached_backup: AtomicBool::new(false),
            read_turns: ReadTurns::new(),
            token_cache: Mutex::new(None),
            clock: Arc::new(ClockReading::now),
        };
        client.jwt_options.role = crate::config_export::VIEWER_ROLE.to_string();
        client.set_namespace_scope(namespaces);
        Ok(client)
    }

    /// Build transport independently of the signing key. HTTPS clients also
    /// reject plaintext at send time; the loopback exception bypasses proxies
    /// so an environment proxy cannot forward credentials to a remote host.
    fn build_transport(env: &EnvConfig) -> crate::error::Result<(Client, url::Url)> {
        let gateway_url = env
            .gateway_url
            .as_deref()
            .ok_or(crate::error::Error::NoGatewayUrl)?;
        let parsed = credential_target(gateway_url)?;
        // Timeouts prevent CI from hanging indefinitely when the gateway is
        // unreachable or slow. Defaults: connect 10s, total request 60s.
        // `/backup` on large configs or `/restore` on slow commits may need
        // the request timeout raised via env.
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(env.gateway_connect_timeout_secs))
            .timeout(Duration::from_secs(env.gateway_request_timeout_secs))
            // Admin mutations must never be redirected. Following a 301/302
            // can rewrite POST to GET, while following a 307/308 can replay a
            // destructive body against a different authority or path.
            .redirect(reqwest::redirect::Policy::none());

        if parsed.scheme() == "https" {
            builder = builder.https_only(true);
        } else {
            builder = builder.no_proxy();
        }

        // Dev-only, and gated well before here: `FERRUM_TLS_NO_VERIFY` warns
        // loudly on every run and is refused under `GITHUB_ACTIONS` for any
        // gateway host that is not loopback. A private CA belongs in
        // `FERRUM_GATEWAY_CA_CERT` (below) instead of here.
        if env.tls_no_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }

        if let Some(ref ca_b64) = env.ca_cert {
            let ca_pem = base64::engine::general_purpose::STANDARD
                .decode(ca_b64)
                .map_err(|e| crate::error::Error::HttpClient(format!("CA cert decode: {e}")))?;
            let cert = reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|e| crate::error::Error::HttpClient(format!("CA cert parse: {e}")))?;
            builder = builder
                .add_root_certificate(cert)
                .tls_built_in_root_certs(false);
        }

        match (env.client_cert.as_ref(), env.client_key.as_ref()) {
            (Some(cert_b64), Some(key_b64)) => {
                let cert_pem = base64::engine::general_purpose::STANDARD
                    .decode(cert_b64)
                    .map_err(|e| {
                        crate::error::Error::HttpClient(format!("client cert decode: {e}"))
                    })?;
                let key_pem = base64::engine::general_purpose::STANDARD
                    .decode(key_b64)
                    .map_err(|e| {
                        crate::error::Error::HttpClient(format!("client key decode: {e}"))
                    })?;
                let mut combined = cert_pem;
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                combined.extend_from_slice(&key_pem);
                let identity = reqwest::Identity::from_pem(&combined)
                    .map_err(|e| crate::error::Error::HttpClient(format!("identity parse: {e}")))?;
                builder = builder.identity(identity);
            }
            (Some(_), None) => {
                return Err(crate::error::Error::Config(
                    "FERRUM_GATEWAY_CLIENT_CERT is set but FERRUM_GATEWAY_CLIENT_KEY is missing"
                        .to_string(),
                ));
            }
            (None, Some(_)) => {
                return Err(crate::error::Error::Config(
                    "FERRUM_GATEWAY_CLIENT_KEY is set but FERRUM_GATEWAY_CLIENT_CERT is missing"
                        .to_string(),
                ));
            }
            (None, None) => {}
        }

        let client = match builder.build() {
            Ok(client) => client,
            Err(error) => {
                let message = transport_error("building the gateway HTTP client", error);
                return Err(crate::error::Error::HttpClient(message));
            }
        };

        Ok((client, parsed))
    }

    /// Build a client whose JWTs are scoped to the exact namespaces the
    /// command has resolved.
    ///
    /// The only public constructor. Keeping scoping in construction makes it
    /// difficult for a new admin-API call site to accidentally mint an
    /// unscoped token on gateways that require the `ns` claim.
    ///
    /// An empty `namespaces` deliberately still builds a client — some
    /// commands legitimately have no namespace set to declare — but it mints
    /// an unscoped token, so pass the resolved set whenever one exists.
    pub fn new_scoped<I, S>(env: &EnvConfig, namespaces: I) -> crate::error::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut client = Self::new(env)?;
        client.set_namespace_scope(namespaces);
        Ok(client)
    }

    /// Narrow the `ns` claim minted into admin tokens to the namespaces this
    /// run actually touches. Through Ferrum Edge v0.9.15 only gateways running
    /// with `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true` read it; Edge v0.9.16
    /// and later bound every token that carries it (see
    /// [`AdminClient::is_namespace_bounded`]).
    pub fn set_namespace_scope<I, S>(&mut self, namespaces: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.jwt_options = self.jwt_options.clone().with_namespaces(namespaces);
        // A token minted under the old scope must never be sent again.
        *self
            .token_cache
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// True when this client's tokens carry an `ns` claim.
    ///
    /// Ferrum Edge v0.9.16 and later treat such a token as a tenant credential
    /// whatever `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` says: it reaches the
    /// namespace-scoped routes for its claimed namespaces plus a short
    /// allowlist of global ones (`GET /health`, `GET /namespaces`, `GET
    /// /plugins`, …), and every other fleet-global route, `GET /cluster`
    /// included, answers `403`. Callers use this to tell that expected refusal
    /// from a rejected token. Earlier releases give such a token full access.
    pub fn is_namespace_bounded(&self) -> bool {
        !self.jwt_options.namespaces.is_empty()
    }

    /// True when `error` is a `403` to a
    /// [namespace-bounded](AdminClient::is_namespace_bounded) client: on a
    /// fleet-global route the gateway (Edge v0.9.16 and later) or an
    /// intermediary refused the route to this token, which is not a rejected
    /// token. Only meaningful for routes outside Edge's `ns`-claim allowlist;
    /// keyed on the typed status, never on the gateway's text.
    pub fn is_namespace_bounded_refusal(&self, error: &crate::error::Error) -> bool {
        self.is_namespace_bounded()
            && matches!(error, crate::error::Error::ApiError { status: 403, .. })
    }

    /// True when any `/backup` in this run was served from the in-memory
    /// snapshot rather than the config database.
    pub fn served_from_cache(&self) -> bool {
        self.saw_cached_backup.load(Ordering::Relaxed)
    }

    /// Read this client's tokens' age from `clock` instead of the system
    /// clocks.
    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    fn token(&self) -> crate::error::Result<String> {
        self.token_at((self.clock)())
    }

    /// The bearer token for a request made at `now`.
    ///
    /// One token is minted per client and reused until it has less than
    /// [`JWT_REFRESH_MARGIN_SECS`] (at most half its configured TTL) left;
    /// then, or when the clock reads earlier than its `iat`, a fresh one
    /// replaces it. "Left" is measured on both clocks: by the wall clock
    /// against the token's `exp`, and by the monotonic clock against the
    /// same span counted from the mint, so setting the wall clock back
    /// cannot keep a token in use past its real expiry. The gateway does not
    /// track `jti`, so reuse within the lifetime is accepted. Minting per
    /// request instead registered a new secret with the display sink for
    /// every call, which exhausted the run's registration budget part-way
    /// through an ordinary apply.
    ///
    /// Every use, reused or fresh, is registered with the display sink: the
    /// registration of a known value is cheap, and a refused registration
    /// stops every later request rather than only the next fresh mint.
    pub(crate) fn token_at(&self, now: ClockReading) -> crate::error::Result<String> {
        let mut cache = self
            .token_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let reusable = cache
            .as_ref()
            .filter(|cached| {
                let minted = &cached.minted;
                let margin = refresh_margin(minted);
                minted.issued_at <= now.wall
                    && now.wall < minted.expires_at.saturating_sub(margin)
                    && now.monotonic < cached.reuse_until
            })
            .map(|cached| cached.minted.token.clone());
        if let Some(token) = reusable {
            drop(cache);
            crate::display::register_sent_token(&token)?;
            return Ok(token);
        }
        let minted = jwt::mint_jwt_at(&self.jwt_secret, &self.jwt_options, now.wall)?;
        // A peer's error text can reflect this request's Authorization
        // header; displayed errors must have the token removed. Register
        // before the token can be cached or sent.
        crate::display::register_sent_token(&minted.token)?;
        let token = minted.token.clone();
        let reusable_for = minted
            .expires_at
            .saturating_sub(minted.issued_at)
            .saturating_sub(refresh_margin(&minted));
        // A span the monotonic clock cannot represent is not reused at all.
        let reuse_until = u64::try_from(reusable_for)
            .ok()
            .and_then(|secs| now.monotonic.checked_add(Duration::from_secs(secs)))
            .unwrap_or(now.monotonic);
        *cache = Some(CachedJwt {
            minted,
            reuse_until,
        });
        Ok(token)
    }

    fn url(&self, path: &str) -> String {
        let mut target = self.gateway_url.as_str().trim_end_matches('/').to_string();
        target.push_str(path);
        target
    }

    /// [`AdminClient::authorize`] for a path under the gateway URL.
    fn authorized(&self, path: &str) -> crate::error::Result<Authorized<'_>> {
        self.authorize(self.url(path))
    }

    /// The only way to build a request that carries the admin bearer token.
    ///
    /// The token is attached only after `url` is shown to be `https://`, or
    /// cleartext `http://` to a literal loopback IP ([`credential_target`]).
    /// Every admin call builds its request through the returned
    /// [`Authorized`], so no call can send the token to a remote host in
    /// cleartext, whatever was configured. [`AdminClient::send_with_retry`]
    /// supplies the token for each attempt.
    fn authorize(&self, target: String) -> crate::error::Result<Authorized<'_>> {
        let parsed = credential_target(&target)?;
        Ok(Authorized {
            client: &self.client,
            url: parsed,
        })
    }

    /// Send an HTTP request with automatic retry on transient failures.
    ///
    /// The retry decision is made by [`classify_retry`] from the status code
    /// and the parsed error body, so semantics like "durably committed but not
    /// live" (`applied: false`) and "rollback incomplete" are honoured rather
    /// than blindly re-sending. `Retry-After` is respected when present,
    /// capped at [`RETRY_AFTER_CAP`].
    ///
    /// Request timeouts are still NOT retried — their state is ambiguous (the
    /// write may have applied). The higher-level workflow re-runs safely
    /// because `apply_incremental` re-diffs against live state.
    ///
    /// `build` is handed the bearer token for each attempt, taken from
    /// [`AdminClient::token`] just before that attempt is sent: retry delays
    /// can outlast the margin a token had left when the first attempt went
    /// out, so a retry never reuses the first attempt's token unchecked.
    async fn send_with_retry<F>(
        &self,
        kind: RequestKind,
        build: F,
    ) -> crate::error::Result<RawResponse>
    where
        F: Fn(&str) -> RequestBuilder,
    {
        self.send_with_retry_policy(kind, build, RetryPolicy::Standard)
            .await
    }

    /// [`AdminClient::send_with_retry`] under an explicit [`RetryPolicy`].
    async fn send_with_retry_policy<F>(
        &self,
        kind: RequestKind,
        build: F,
        policy: RetryPolicy,
    ) -> crate::error::Result<RawResponse>
    where
        F: Fn(&str) -> RequestBuilder,
    {
        let max_attempts = self.max_retries.saturating_add(1);
        // Set once an attempt got an HTTP response and was retried anyway: the
        // gateway saw that attempt, which may have committed a write. A retry
        // after a connect error does not count, nor does one after Edge's
        // precommit refusal: neither wrote anything.
        let mut answered_before = false;
        // The most recent HTTP answer, kept for health reads and for Edge's
        // precommit refusal. A health read reports it if every later attempt
        // fails in transport, so "something answered" is not erased by a
        // listener that closed between attempts. A refusal is reported if
        // every later attempt fails to connect, which sends nothing, so the
        // write is still known not to have happened.
        let mut last_answer: Option<RawResponse> = None;

        // Every iteration returns, or retries only while `attempt <
        // max_attempts`, so the loop always ends in one of its returns.
        let mut attempt = 0;
        loop {
            attempt += 1;
            // Held for this attempt only, and taken before the token is minted
            // and the request's timeout starts.
            let turn = if kind == RequestKind::Read {
                self.read_turns.next().await
            } else {
                None
            };
            // Registered with the display sink by `token`.
            let token = self.token()?;
            match build(&token).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if kind == RequestKind::Read && (status == 429 || status >= 500) {
                        self.read_turns.stop_overlapping();
                    }
                    let data_source = header_string(&resp, "x-data-source");
                    if resp.headers().get_all("x-data-source").iter().any(|value| {
                        value
                            .to_str()
                            .is_ok_and(|source| source.eq_ignore_ascii_case("cached"))
                    }) {
                        self.saw_cached_backup.store(true, Ordering::Relaxed);
                    }
                    let location = header_string(&resp, "location");
                    let etag = header_string(&resp, "etag");
                    let cache_control = header_string(&resp, "cache-control");
                    let content_type = header_string(&resp, "content-type");
                    let retry_after = parse_retry_after(header_string(&resp, "retry-after"));
                    let evidence_headers_valid = ["etag", "cache-control", "x-data-source"]
                        .iter()
                        .all(|name| {
                            let values = resp.headers().get_all(*name);
                            values.iter().count() <= 1
                                && values.iter().all(|value| value.to_str().is_ok())
                        });
                    // A body-read failure (truncated stream, over the cap)
                    // must not discard the status: a 412 whose body cannot
                    // be read is still a conditional refusal, and dropping
                    // it would let later writes proceed in a stale
                    // namespace. The placeholder parses as no envelope,
                    // which every consumer treats fail-closed. The reason is
                    // kept for the reads whose document can be that large.
                    let (body, body_utf8, body_error) = match read_body_capped(resp).await {
                        Ok((body, body_utf8)) => (body, body_utf8, None),
                        Err(reason) => (String::from("<no body>"), false, Some(reason)),
                    };
                    let raw = RawResponse {
                        status,
                        body,
                        body_utf8,
                        body_error,
                        data_source,
                        location,
                        etag,
                        cache_control,
                        content_type,
                        evidence_headers_valid,
                        retried: answered_before,
                    };

                    if is_success_status(status) {
                        return Ok(raw);
                    }

                    let (retryable, precommit_refusal) = match policy {
                        RetryPolicy::Health => {
                            // Edge's not-ready document is the answer itself.
                            if not_ready_health(&raw).is_some() {
                                return Ok(raw);
                            }
                            // A GET changes nothing, so a body's mutation
                            // markers (`applied: false`, rollback state) say
                            // nothing about retrying it: the status decides.
                            (
                                classify_retry(status, &ApiErrorBody::default(), kind)
                                    == RetryDecision::Retry,
                                false,
                            )
                        }
                        RetryPolicy::Standard => match ApiErrorBody::parse_mutation(&raw.body) {
                            // Lossily decoded bytes cannot prove the gateway's
                            // precommit refusal, so they cannot authorize
                            // replaying a create.
                            Ok(parsed)
                                if !raw.body_utf8
                                    && is_precommit_connectivity_refusal(status, &parsed) =>
                            {
                                (kind == RequestKind::Read, false)
                            }
                            Ok(parsed) => (
                                classify_retry(status, &parsed, kind) == RetryDecision::Retry,
                                proves_never_started(status, &parsed, kind),
                            ),
                            Err(_) if kind == RequestKind::Read => (
                                classify_retry(status, &ApiErrorBody::default(), kind)
                                    == RetryDecision::Retry,
                                false,
                            ),
                            // A malformed envelope may conceal applied:false or
                            // an incomplete rollback. It cannot authorize
                            // another write.
                            Err(_) => (false, false),
                        },
                    };
                    if retryable && attempt < max_attempts {
                        if !precommit_refusal {
                            answered_before = true;
                        }
                        last_answer =
                            (policy == RetryPolicy::Health || precommit_refusal).then_some(raw);
                        drop(turn);
                        match retry_after {
                            Some(delay) => tokio::time::sleep(delay).await,
                            None => backoff_sleep(attempt).await,
                        }
                        continue;
                    }
                    return Ok(raw);
                }
                Err(e) if e.is_connect() && attempt < max_attempts => {
                    if kind == RequestKind::Read {
                        self.read_turns.stop_overlapping();
                    }
                    drop(turn);
                    backoff_sleep(attempt).await;
                }
                Err(e) => {
                    if let Some(answer) = last_answer {
                        // A refusal is still the outcome only when this
                        // attempt sent nothing either; after a timeout or a
                        // reset the request may have reached the gateway.
                        if policy == RetryPolicy::Health || e.is_connect() {
                            return Ok(answer);
                        }
                    }
                    let message = transport_error("request to the gateway failed", e);
                    return Err(crate::error::Error::HttpClient(message));
                }
            }
        }
    }

    /// Turn a completed response into `Ok(())` or a typed error.
    fn check(&self, resp: &RawResponse, kind: RequestKind) -> crate::error::Result<()> {
        if is_success_status(resp.status) {
            if kind == RequestKind::Read || (resp.status == 204 && resp.body.is_empty()) {
                return Ok(());
            }
            let acknowledgement = ApiErrorBody::parse_mutation(&resp.body)?;
            if acknowledgement.applied != Some(false) {
                return Ok(());
            }
        }
        let error = map_api_error_with_redirect_base(
            resp.status,
            &resp.body,
            kind,
            resp.location.as_deref(),
            Some(self.gateway_url.as_str()),
        );
        // "Nothing was written" holds only if no attempt got another answer
        // and the refusal's bytes were read exactly.
        if (resp.retried || !resp.body_utf8)
            && matches!(
                &error,
                crate::error::Error::GatewayReadOnly(reason)
                    if reason == DATABASE_UNAVAILABLE_REFUSAL
            )
        {
            return Err(crate::error::Error::ApiError {
                status: resp.status,
                message: DATABASE_UNAVAILABLE_UNPROVEN.to_string(),
            });
        }
        Err(error)
    }

    /// [`AdminClient::check`] for config mutations, with one extra step: an
    /// unclassified 403 is re-checked against `GET /health`.
    ///
    /// A read-only admin plane usually says so in the body, but not every
    /// deployment does — a proxy can rewrite the body, and some builds answer a
    /// bare 403. Consulting the authenticated health projection turns that into
    /// the same run-stopping [`crate::error::Error::GatewayReadOnly`] the
    /// explicit body produces, so the run reports "the plane refuses writes"
    /// once instead of N identical permission errors.
    ///
    /// Strictly best-effort: a `/health` that cannot be reached or that reports
    /// writes as enabled leaves the original 403 exactly as it was.
    async fn check_mutation(
        &self,
        resp: &RawResponse,
        kind: RequestKind,
    ) -> crate::error::Result<()> {
        match self.check(resp, kind) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.refine_mutation_error(e).await),
        }
    }

    async fn refine_mutation_error(&self, error: crate::error::Error) -> crate::error::Error {
        if !matches!(error, crate::error::Error::ApiError { status: 403, .. }) {
            return error;
        }
        match self.probe_health().await {
            Ok(probe) => match write_block_reason(&probe.health) {
                Some(reason) => crate::error::Error::GatewayReadOnly(format!(
                    "the gateway answered 403 to a config mutation and GET /health confirms it \
                     will not accept writes: {reason} No further resources were attempted."
                )),
                None => error,
            },
            Err(crate::error::Error::GatewayReadOnly(reason)) => {
                crate::error::Error::GatewayReadOnly(format!(
                    "the gateway answered 403 to a config mutation and {reason} No further \
                     resources were attempted."
                ))
            }
            Err(_) => error,
        }
    }

    /// Authenticated `GET /health`, for a caller that needs a **ready**
    /// gateway. Carries `mode`, `ready` and `admin_writes_enabled` — the
    /// ahead-of-time signal for read-only mode — when the gateway serves this
    /// token more than its minimal tier. See [`HealthStatus`] for the tiers.
    ///
    /// A gateway that answers with its not-ready document (see
    /// [`AdminClient::probe_health`]) is an error: one that explicitly refuses
    /// writes is [`crate::error::Error::GatewayReadOnly`], and any other is an
    /// `ApiError` naming its 503 status.
    pub async fn get_health(&self) -> crate::error::Result<HealthStatus> {
        let probe = self.probe_health().await?;
        if probe.is_ready() {
            return Ok(probe.health);
        }
        if let Some(reason) = write_block_reason(&probe.health) {
            return Err(crate::error::Error::GatewayReadOnly(reason));
        }
        Err(crate::error::Error::ApiError {
            status: probe.http_status,
            message: format!(
                "GET /health reports the gateway is not ready: {}",
                probe.readiness()
            ),
        })
    }

    /// Authenticated `GET /health`, keeping a not-ready answer.
    ///
    /// Ferrum Edge answers `/health` with HTTP 503 and `ready: false` while it
    /// is `starting`, `unavailable` or `draining` (or `degraded` with readiness
    /// withdrawn), in the same tiered document a ready gateway sends with 200.
    /// That is the gateway answering, not a transport failure, and the
    /// document can still carry an explicit `admin_writes_enabled: false`, so
    /// it is returned with [`HealthProbe::is_ready`] false. Only a 503 whose
    /// response is that documented shape ([`parse_not_ready_health`]) counts:
    /// an intermediary's maintenance page or unrelated JSON is an `ApiError`
    /// carrying its HTTP status ([`health_answer_error`]).
    ///
    /// Retries follow [`RetryPolicy::Health`]: a recognized not-ready document
    /// ends them (it is the gateway's answer, and a draining gateway may close
    /// its listener before a retry would land), any other answer is retried
    /// by HTTP status alone, and the last HTTP answer survives a later
    /// transport failure.
    ///
    /// A `403` carrying the admin API's explicit read-only refusal is
    /// [`crate::error::Error::GatewayReadOnly`], as on any other admin call.
    pub async fn probe_health(&self) -> crate::error::Result<HealthProbe> {
        let target = self.authorized("/health")?;
        let resp = self
            .send_with_retry_policy(
                RequestKind::Read,
                |bearer| target.request(Method::GET, bearer),
                RetryPolicy::Health,
            )
            .await?;
        if let Some(health) = not_ready_health(&resp) {
            return Ok(HealthProbe {
                http_status: resp.status,
                health,
            });
        }
        if !is_success_status(resp.status) {
            return Err(health_answer_error(
                resp.status,
                &resp.body,
                resp.location.as_deref(),
                self.gateway_url.as_str(),
            ));
        }
        let health = serde_json::from_str::<HealthStatus>(&resp.body)
            .map_err(|e| malformed_response("GET /health", &e))?;
        Ok(HealthProbe {
            http_status: resp.status,
            health,
        })
    }

    /// Authenticated `GET /cluster`. CP/DP connection state, used for the
    /// best-effort post-apply convergence report.
    ///
    /// Advisory only: every caller must treat a failure as "unknown", never as
    /// an apply failure. Database/file-mode gateways answer with an
    /// informational `{mode, message}` rather than an error.
    pub async fn get_cluster(&self) -> crate::error::Result<ClusterStatus> {
        let body = self.get_cluster_body().await?;
        parse_cluster_status(&body)
    }

    /// One-line post-apply convergence report from `GET /cluster`.
    ///
    /// Never an error: convergence is advisory. A `403` to a
    /// [namespace-bounded](AdminClient::is_namespace_bounded) client is the
    /// expected fleet-global refusal of Ferrum Edge v0.9.16 and later and is
    /// reported as such ([`CONVERGENCE_NAMESPACE_BOUNDED`]); any other failure
    /// is [`CONVERGENCE_UNAVAILABLE`].
    pub async fn convergence_report(&self) -> String {
        match self.get_cluster().await {
            Ok(status) => convergence_summary(&status),
            Err(error) if self.is_namespace_bounded_refusal(&error) => {
                CONVERGENCE_NAMESPACE_BOUNDED.to_string()
            }
            Err(_) => CONVERGENCE_UNAVAILABLE.to_string(),
        }
    }

    /// `GET /cluster` up to, but not including, parsing the body.
    ///
    /// Separates "the gateway accepted the token" (a 2xx) from "the body is a
    /// shape this build does not model", which `get_cluster` folds into one
    /// error. `doctor` needs the first answer even when the second fails.
    pub async fn get_cluster_body(&self) -> crate::error::Result<String> {
        let target = self.authorized("/cluster")?;
        let resp = self
            .send_with_retry(RequestKind::Read, |bearer| {
                target.request(Method::GET, bearer)
            })
            .await?;
        self.check(&resp, RequestKind::Read)?;
        Ok(resp.body)
    }

    /// Fetch the namespace's live configuration plus the backup-only sections
    /// (`api_specs`, `gateway_trust_bundles`) that `GatewayConfig` does not
    /// model.
    pub async fn get_backup_snapshot(
        &self,
        namespace: &str,
    ) -> crate::error::Result<BackupSnapshot> {
        let resp = self.send_backup_read(namespace).await?;
        self.accept_backup(&resp, namespace)
    }

    /// [`AdminClient::get_backup_snapshot`] for each of `namespaces`, with a
    /// few requests in flight at once ([`ordered_reads`]).
    ///
    /// `each` receives the snapshots one at a time in the order of
    /// `namespaces`. Nothing else about a response (parsing, secret
    /// registration, warnings, its error) happens before its turn either, so
    /// the run reads as if the requests had been made one after another. The
    /// first error in that order, `each`'s own included, ends the reads and
    /// drops the requests still in flight.
    ///
    /// For read-only comparisons. Each snapshot is one `GET /backup`; the set
    /// is not one transaction, exactly as with one call per namespace.
    pub async fn for_each_backup_snapshot(
        &self,
        namespaces: &[String],
        mut each: impl FnMut(&str, BackupSnapshot) -> crate::error::Result<()>,
    ) -> crate::error::Result<()> {
        let names: Vec<&str> = namespaces.iter().map(String::as_str).collect();
        ordered_reads::read_in_order(
            &self.read_turns,
            &names,
            |namespace| self.send_backup_read(namespace),
            |namespace, resp| each(namespace, self.accept_backup(&resp, namespace)?),
        )
        .await
    }

    async fn send_backup_read(&self, namespace: &str) -> crate::error::Result<RawResponse> {
        let target = self.authorized("/backup")?;
        self.send_with_retry(RequestKind::Read, |bearer| {
            target
                .request(Method::GET, bearer)
                .header("X-Ferrum-Namespace", namespace)
        })
        .await
    }

    fn accept_backup(
        &self,
        resp: &RawResponse,
        namespace: &str,
    ) -> crate::error::Result<BackupSnapshot> {
        self.check(resp, RequestKind::Read)?;

        let cached = resp
            .data_source
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("cached"))
            .unwrap_or(false);
        if cached {
            self.saw_cached_backup.store(true, Ordering::Relaxed);
        }

        let mut snapshot = BackupSnapshot::from_scoped_body(resp.readable_body()?, namespace)?;
        snapshot.cached = cached
            || snapshot
                .source
                .as_deref()
                .is_some_and(|source| source.trim().eq_ignore_ascii_case("cached"));
        if snapshot.cached {
            self.saw_cached_backup.store(true, Ordering::Relaxed);
        }
        // A live read never fails on the count seal (see `SealStrictness`),
        // but an operator should know the gateway's own inventory disagreed
        // with what it sent — and `import` turns the same notice into a hard
        // refusal, because that document becomes permanent repo state.
        if let Some(notice) = snapshot.seal_violation_notice() {
            crate::eoutln!(
                "Warning: GET /backup for namespace '{}' returned a count seal that does not match the document ({}). The seal was discarded; resource data is used as received.",
                safe(namespace),
                safe_line(notice)
            );
        }
        Ok(snapshot)
    }

    /// `GET /config/export` for one namespace: the read-only, fingerprinted
    /// snapshot drift detection reads with a viewer credential.
    ///
    /// The request goes to `endpoint`, whose transport was checked when it was
    /// built ([`ExportEndpoint::from_env`]): the bearer token never travels
    /// over plain `http://` except to a literal loopback address. The URL is
    /// taken from the endpoint, not from this client, so the check is the one
    /// the request actually used.
    ///
    /// A cached export (`X-Data-Source: cached`, or `source: cached` in the
    /// body) sets the same sticky flag as a cached `/backup`. Refusals are
    /// explained in terms an operator can act on (see
    /// [`explain_config_export_refusal`]).
    pub async fn get_config_export(
        &self,
        endpoint: &ExportEndpoint,
        namespace: &str,
    ) -> crate::error::Result<ConfigExport> {
        let target = self.authorize(endpoint.as_str().to_string())?;
        let resp = self
            .send_with_retry(RequestKind::Read, |bearer| {
                target
                    .request(Method::GET, bearer)
                    .header("X-Ferrum-Namespace", namespace)
            })
            .await?;
        if let Err(error) = self.check(&resp, RequestKind::Read) {
            return Err(explain_config_export_refusal(resp.status, namespace, error));
        }
        let header_cached = resp
            .data_source
            .as_deref()
            .is_some_and(|source| source.eq_ignore_ascii_case("cached"));
        let export = ConfigExport::from_response(resp.readable_body()?, namespace, header_cached)?;
        if export.cached {
            self.saw_cached_backup.store(true, Ordering::Relaxed);
        }
        Ok(export)
    }

    /// Fetch a backup that will be used to authorize gateway or ownership
    /// mutations. Unlike read-only live comparisons, mutation paths must not
    /// act on resource arrays that disagree with the gateway's count seal.
    pub async fn get_backup_snapshot_for_mutation(
        &self,
        namespace: &str,
    ) -> crate::error::Result<BackupSnapshot> {
        let snapshot = self.get_backup_snapshot(namespace).await?;
        snapshot.require_consistent_seal(namespace)?;
        Ok(snapshot)
    }

    /// Complete consumer evidence is admin-only, audit-admitted and never cached.
    pub async fn get_consumer_verification(
        &self,
        id: &str,
        namespace: &str,
    ) -> crate::error::Result<Option<ConsumerEvidence>> {
        let resp = self.send_verification_read(id, namespace).await?;
        Self::accept_verification(&resp, id, namespace)
    }

    async fn send_verification_read(
        &self,
        id: &str,
        namespace: &str,
    ) -> crate::error::Result<RawResponse> {
        validate_resource_id_for_path(id)?;
        let path = format!("/consumers/{id}/verification");
        let target = self.authorized(&path)?;
        self.send_with_retry(RequestKind::Read, |bearer| {
            target
                .request(Method::GET, bearer)
                .header("X-Ferrum-Namespace", namespace)
        })
        .await
    }

    fn accept_verification(
        resp: &RawResponse,
        id: &str,
        namespace: &str,
    ) -> crate::error::Result<Option<ConsumerEvidence>> {
        if !resp.evidence_headers_valid {
            return Err(conditional::invalid());
        }
        if resp.status == 404 {
            if resp
                .data_source
                .as_deref()
                .is_some_and(|source| source != "database")
            {
                return Err(conditional::invalid());
            }
            if !conditional::is_consumer_not_found(&resp.body) {
                return Err(conditional::invalid());
            }
            return Ok(None);
        }
        if resp.status != 200 {
            return Err(refused_evidence(resp, "verification_error_details"));
        }
        ConsumerEvidence::from_response(
            &resp.body,
            namespace,
            id,
            resp.etag.as_deref(),
            resp.data_source.as_deref(),
            resp.cache_control.as_deref(),
        )
        .map(Some)
    }

    /// One primary transaction supplies every row and the namespace revision token.
    pub async fn get_conditional_backup(
        &self,
        namespace: &str,
    ) -> crate::error::Result<BackupSnapshot> {
        let target = self.authorized("/backup?conditional=true")?;
        let resp = self
            .send_with_retry(RequestKind::Read, |bearer| {
                target
                    .request(Method::GET, bearer)
                    .header("X-Ferrum-Namespace", namespace)
            })
            .await?;
        if !resp.evidence_headers_valid {
            return Err(conditional::invalid());
        }
        if resp.status != 200 {
            return Err(refused_evidence(&resp, "backup_error_details"));
        }
        conditional::conditional_backup(
            &resp.body,
            namespace,
            resp.etag.as_deref(),
            resp.data_source.as_deref(),
            resp.cache_control.as_deref(),
        )
        .map_err(|error| {
            if matches!(error, crate::error::Error::StaleGatewayView(_)) {
                self.saw_cached_backup.store(true, Ordering::Relaxed);
            }
            match (error, &resp.body_error) {
                (crate::error::Error::ConditionalWriteUnavailable(_), Some(reason)) => {
                    crate::error::Error::ConditionalWriteUnavailable(format!(
                        "{reason}; no write was authorized"
                    ))
                }
                (error, _) => error,
            }
        })
    }

    /// Capture only consumers this run might write; other incremental rows need no new route.
    ///
    /// The reads overlap ([`ordered_reads`]), but each answer is checked against
    /// the plan in id order, and the first failure in that order is the error.
    pub async fn capture_consumer_evidence(
        &self,
        snapshot: &mut BackupSnapshot,
        namespace: &str,
        ids: &BTreeSet<String>,
    ) -> crate::error::Result<()> {
        let BackupSnapshot { config, extras, .. } = snapshot;
        let mut planned_rows: HashMap<&str, &Consumer> = HashMap::new();
        for row in &config.consumers {
            planned_rows.entry(&row.id).or_insert(row);
        }
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let send = |id| self.send_verification_read(id, namespace);
        ordered_reads::read_in_order(&self.read_turns, &ids, send, |id, resp| {
            let evidence = Self::accept_verification(&resp, id, namespace)?.ok_or_else(|| {
                crate::error::Error::StalePlan(
                    "consumer disappeared while planning; re-run apply".to_string(),
                )
            })?;
            let planned = planned_rows.get(id).ok_or_else(conditional::invalid)?;
            if !evidence.matches_archival(planned)? {
                return Err(crate::error::Error::StalePlan(
                    "consumer changed while capturing complete planned evidence; re-run apply"
                        .to_string(),
                ));
            }
            extras.consumer_evidence.insert(id.to_string(), evidence);
            Ok(())
        })
        .await
    }

    /// Recovery needs exact credentials; canonical archival exports cannot prove a write.
    pub async fn get_complete_backup(
        &self,
        namespace: &str,
    ) -> crate::error::Result<BackupSnapshot> {
        self.get_conditional_backup(namespace).await
    }

    /// List every namespace the token can see, following pagination.
    ///
    /// `GET /namespaces` answers `{data, pagination}` with a default page size
    /// of 100 (max 1000). Requesting the max and looping until the reported
    /// total is covered keeps `import --from-api` from silently truncating.
    pub async fn list_namespaces(&self) -> crate::error::Result<Vec<String>> {
        let mut pages: Vec<Vec<String>> = Vec::new();
        let mut offset: i64 = 0;
        let mut accumulated: usize = 0;

        loop {
            let path = format!("/namespaces?offset={offset}&limit={LIST_PAGE_LIMIT}");
            let target = self.authorized(&path)?;
            let resp = self
                .send_with_retry(RequestKind::Read, |bearer| {
                    target.request(Method::GET, bearer)
                })
                .await?;
            self.check(&resp, RequestKind::Read)?;

            let page: Page<String> = serde_json::from_str(&resp.body)
                .map_err(|e| malformed_response("GET /namespaces", &e))?;
            let total = page.pagination.as_ref().map(|p| p.total);
            let received = page.data.len();
            accumulated = accumulated.checked_add(received).ok_or_else(|| {
                crate::error::Error::HttpClient("GET /namespaces: row count overflow".to_string())
            })?;
            let next = next_page_offset(offset, received, LIST_PAGE_LIMIT, total, accumulated)?;
            pages.push(page.data);

            match next {
                Some(next) => offset = next,
                None => break,
            }
        }

        Ok(merge_pages(pages))
    }

    /// Replace a namespace's configuration atomically.
    ///
    /// `extras` carries a concurrency-safe `api_specs` section when one can be
    /// proven safe. Gateway trust bundles are deliberately never replayed by
    /// GitOps: an absent section is a server-side no-op, so a trust rotation
    /// that races an otherwise unrelated restore cannot be rolled back.
    pub async fn post_restore(
        &self,
        config: &GatewayConfig,
        namespace: &str,
        extras: &BackupExtras,
        confirm_api_spec_deletion: bool,
    ) -> crate::error::Result<()> {
        let token = extras
            .conditional
            .as_ref()
            .ok_or_else(conditional::invalid)?;
        if token.namespace != namespace {
            return Err(conditional::invalid());
        }
        let body = build_restore_body(config, extras, confirm_api_spec_deletion)?;
        let path = if confirm_api_spec_deletion {
            "/restore?confirm=true&confirm_api_spec_deletion=true"
        } else {
            "/restore?confirm=true"
        };
        let target = self.authorized(path)?;
        let resp = self
            .send_with_retry(RequestKind::Restore, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .header("If-Match", token.namespace_token.as_str())
                    .json(&body)
            })
            .await
            .map_err(|error| match error {
                // Once a non-idempotent restore request leaves this process,
                // a transport failure cannot prove whether the namespace was
                // replaced. Stop all later namespaces for reconciliation.
                crate::error::Error::HttpClient(message) => {
                    crate::error::Error::AmbiguousMutation(format!(
                        "POST /restore ended without an HTTP response: {message}. The namespace may already have been replaced; inspect it with `gitforgeops diff` before retrying."
                    ))
                }
                other => other,
            })?;
        if resp.status == 412 {
            return Err(crate::error::Error::StalePlan(
                "namespace changed after the coherent snapshot; conditional restore refused. \
                 Re-plan from current state; the prepared body was not replayed"
                    .to_string(),
            ));
        }
        self.check_mutation(&resp, RequestKind::Restore)
            .await
            .map_err(conditional::withhold_restore_error)?;
        if resp.status != 200 {
            return Err(crate::error::Error::AmbiguousMutation(
                "conditional restore returned an unexpected success status; do not replay"
                    .to_string(),
            ));
        }
        conditional::require_restore_seal(&resp.body, &body)?;
        Ok(())
    }

    /// Create-only bulk import. All-or-nothing in one transaction; it cannot
    /// update, so callers must only send pure-Add sets.
    ///
    /// Returns `Ok(None)` on **501**, which standalone-MongoDB gateways answer
    /// with because they have no multi-document transaction — the caller falls
    /// back to per-resource CRUD.
    pub async fn post_batch(
        &self,
        batch: &BatchCreate,
        namespace: &str,
    ) -> crate::error::Result<Option<BatchCreated>> {
        let target = self.authorized("/batch")?;
        let resp = self
            .send_with_retry(RequestKind::NonIdempotentMutation, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .json(batch)
            })
            .await
            .map_err(|error| {
                if batch.consumers.is_empty() {
                    error
                } else {
                    conditional::withhold_error(error)
                }
            })?;

        if resp.status == 501 {
            let refusal = ApiErrorBody::parse_mutation(&resp.body)?;
            if refusal.applied.is_none() && refusal.rollback.is_none() {
                return Ok(None);
            }
            if refusal.applied != Some(false) {
                return Err(crate::error::Error::AmbiguousMutation(
                    "batch rejection contradicts a precommit refusal; do not replay".to_string(),
                ));
            }
        }
        self.check_mutation(&resp, RequestKind::NonIdempotentMutation)
            .await
            .map_err(|error| {
                if batch.consumers.is_empty() {
                    error
                } else {
                    conditional::withhold_error(error)
                }
            })?;

        // Only a complete acknowledgement proves this create transaction landed.
        // Keep the accepted 200 variant, but do not infer success from arbitrary
        // 2xx statuses or substitute the request's counts for missing evidence.
        if !matches!(resp.status, 200 | 201) {
            return Err(crate::error::Error::AmbiguousMutation(format!(
                "POST /batch returned unexpected success status {}; verify the committed rows",
                resp.status
            )));
        }
        let created = serde_json::from_str::<BatchResponse>(&resp.body)
            .map_err(|_| {
                crate::error::Error::AmbiguousMutation(
                    "POST /batch returned missing or malformed created counts".to_string(),
                )
            })?
            .created;
        if created != batch.counts() {
            return Err(crate::error::Error::AmbiguousMutation(format!(
                "POST /batch created counts {created:?} do not match submitted counts {:?}",
                batch.counts()
            )));
        }
        Ok(Some(created))
    }

    pub async fn create_proxy(&self, proxy: &Proxy, namespace: &str) -> crate::error::Result<()> {
        let target = self.authorized("/proxies")?;
        let resp = self
            .send_with_retry(RequestKind::NonIdempotentMutation, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .json(proxy)
            })
            .await?;
        self.check_mutation(&resp, RequestKind::NonIdempotentMutation)
            .await
    }

    pub async fn create_consumer(
        &self,
        consumer: &Consumer,
        namespace: &str,
    ) -> crate::error::Result<()> {
        let _ = self
            .create_consumer_with_updated_at(consumer, namespace)
            .await?;
        Ok(())
    }

    pub async fn create_consumer_with_updated_at(
        &self,
        consumer: &Consumer,
        namespace: &str,
    ) -> crate::error::Result<Option<String>> {
        let target = self.authorized("/consumers")?;
        let resp = self
            .send_with_retry(RequestKind::NonIdempotentMutation, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .json(consumer)
            })
            .await?;
        self.check_mutation(&resp, RequestKind::NonIdempotentMutation)
            .await
            .map_err(conditional::withhold_error)?;
        Ok(response_updated_at(&resp.body))
    }

    pub async fn create_upstream(
        &self,
        upstream: &Upstream,
        namespace: &str,
    ) -> crate::error::Result<()> {
        let target = self.authorized("/upstreams")?;
        let resp = self
            .send_with_retry(RequestKind::NonIdempotentMutation, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .json(upstream)
            })
            .await?;
        self.check_mutation(&resp, RequestKind::NonIdempotentMutation)
            .await
    }

    pub async fn create_plugin_config(
        &self,
        pc: &PluginConfig,
        namespace: &str,
    ) -> crate::error::Result<()> {
        let target = self.authorized("/plugins/config")?;
        let resp = self
            .send_with_retry(RequestKind::NonIdempotentMutation, |bearer| {
                target
                    .request(Method::POST, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .json(pc)
            })
            .await?;
        self.check_mutation(&resp, RequestKind::NonIdempotentMutation)
            .await
    }

    /// Read one proxy, consumer, upstream or plugin config for a conditional
    /// write: the row and the strong entity-tag Ferrum Edge issued for it.
    ///
    /// `Ok(None)` is a 404: no row holds the id. A row served from the
    /// gateway's in-memory cache (`X-Data-Source: cached`) is refused as a
    /// stale view, and a response without a strong `ETag` is refused as
    /// [`crate::error::Error::ConditionalWriteUnavailable`]. Ferrum Edge
    /// issues tags only for a read from its configuration database, so either
    /// answer means no write can be made conditional on what was read.
    pub async fn get_tagged(
        &self,
        kind: &str,
        id: &str,
        namespace: &str,
    ) -> crate::error::Result<Option<TaggedResource>> {
        if kind == "Consumer" {
            return Ok(self
                .get_consumer_verification(id, namespace)
                .await?
                .map(|evidence| TaggedResource {
                    etag: evidence.token.as_str().to_string(),
                    body: evidence.row,
                }));
        }
        let path = resource_path(kind, id)?;
        let target = self.authorized(&path)?;
        let resp = self
            .send_with_retry(RequestKind::Read, |bearer| {
                target
                    .request(Method::GET, bearer)
                    .header("X-Ferrum-Namespace", namespace)
            })
            .await?;
        // Cached evidence is refused before anything is concluded from the
        // response — including absence. A cached 404 may predate a row the
        // database still holds; accepting it as "already gone" would let a
        // prune record a successful delete and discard the ownership
        // evidence a later shared-mode prune needs.
        let cached = resp
            .data_source
            .as_deref()
            .is_some_and(|source| source.eq_ignore_ascii_case("cached"));
        if cached {
            return Err(crate::error::Error::StaleGatewayView(format!(
                "Refusing to overwrite {kind} `{id}` in namespace `{namespace}`: the gateway \
                 served GET {path} from its in-memory cache (X-Data-Source: cached), which may \
                 predate the configuration database and carries no entity-tag to make the write \
                 conditional on. Wait for the database to recover and retry."
            )));
        }
        if resp.status == 404 {
            return Ok(None);
        }
        self.check(&resp, RequestKind::Read)?;
        let Some(etag) = strong_entity_tag(resp.etag.as_deref()) else {
            return Err(crate::error::Error::ConditionalWriteUnavailable(format!(
                "GET {path} in namespace `{namespace}` returned no strong ETag, so a write to \
                 {kind} `{id}` cannot be made conditional (If-Match) on the row this run \
                 validated. Use a gateway build that issues strong ETags for proxies, consumers, \
                 upstreams and plugin configs, and qualify the exact released build to confirm it \
                 honors If-Match; this client does not detect a server that ignores the condition. \
                 No overwrite was attempted."
            )));
        };
        let body = serde_json::from_str(&resp.body).map_err(|_| {
            crate::error::Error::HttpClient(
                "invalid resource response; details withheld".to_string(),
            )
        })?;
        Ok(Some(TaggedResource { etag, body }))
    }

    /// `PUT` one resource only if its stored row still carries `etag`.
    ///
    /// A `412 Precondition Failed` is [`ConditionalUpdate::Refused`]: Ferrum
    /// Edge compares the tag and commits the write under one namespace
    /// admission lease, so a 412 proves the row changed after it was read and
    /// this attempt wrote nothing. After a retried attempt, the change may be
    /// that earlier attempt's own commit; the caller decides.
    /// `expected_proxy_ids` carries the plugin-association precondition
    /// (issue #569) for `PluginConfig` writes: every proxy the caller
    /// expects to reference the config and accepts this write detaching.
    /// Ferrum Edge requires it unconditionally and refuses the write with
    /// `412` when a proxy outside the set references the config, checked
    /// atomically with the write under the namespace admission lease.
    pub async fn update_if_match<T: Serialize>(
        &self,
        kind: &str,
        id: &str,
        resource: &T,
        namespace: &str,
        etag: &str,
        expected_proxy_ids: Option<&BTreeSet<String>>,
    ) -> crate::error::Result<ConditionalUpdate> {
        let (outcome, _) = self
            .update_if_match_with_updated_at(
                kind,
                id,
                resource,
                namespace,
                etag,
                expected_proxy_ids,
            )
            .await?;
        Ok(outcome)
    }

    pub async fn update_if_match_with_updated_at<T: Serialize>(
        &self,
        kind: &str,
        id: &str,
        resource: &T,
        namespace: &str,
        etag: &str,
        expected_proxy_ids: Option<&BTreeSet<String>>,
    ) -> crate::error::Result<(ConditionalUpdate, Option<String>)> {
        let mut path = resource_path(kind, id)?;
        if let Some(expected) = expected_proxy_ids {
            path = format!(
                "{path}?expected_proxy_ids={}",
                expected_proxy_ids_query(expected)?
            );
        }
        let target = self.authorized(&path)?;
        let resp = self
            .send_with_retry(RequestKind::Mutation, |bearer| {
                target
                    .request(Method::PUT, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .header("If-Match", etag)
                    .json(resource)
            })
            .await?;
        if resp.status == 412 {
            if expected_proxy_ids.is_some() {
                if let Some(detail) = association_precondition_refusal(&resp.body) {
                    return Err(crate::error::Error::UnplannedPluginReference(format!(
                        "not sent: {detail} Declare the reference in the repository to keep it, \
                         or re-run apply to accept detaching it"
                    )));
                }
            }
            return Ok((
                ConditionalUpdate::Refused(PreconditionRefusal {
                    after_retry: resp.retried,
                    message: precondition_failed_message("PUT", &path, resp.retried),
                }),
                None,
            ));
        }
        self.check_mutation(&resp, RequestKind::Mutation)
            .await
            .map_err(|error| {
                if kind == "Consumer" {
                    conditional::withhold_error(error)
                } else {
                    error
                }
            })?;
        Ok((ConditionalUpdate::Applied, response_updated_at(&resp.body)))
    }

    /// Whether the gateway issues the strong `ETag` every conditional
    /// overwrite needs, learned from one existing row: `Some(true)` when that
    /// row has a strong entity tag, `Some(false)` when it does not, or `None`
    /// when no row was found to read. Reads only: a list page and one
    /// single-resource read.
    pub async fn issues_entity_tags(&self) -> crate::error::Result<Option<bool>> {
        let namespaces = self.list_namespaces().await?;
        for namespace in namespaces.iter().take(ENTITY_TAG_PROBE_NAMESPACES) {
            for kind in ["Proxy", "Upstream", "PluginConfig", "Consumer"] {
                let Some(id) = self.first_row_id(kind, namespace).await? else {
                    continue;
                };
                match self.get_tagged(kind, &id, namespace).await {
                    Ok(Some(_)) => return Ok(Some(true)),
                    Ok(None) => {}
                    Err(crate::error::Error::ConditionalWriteUnavailable(_)) => {
                        return Ok(Some(false));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(None)
    }

    /// The id of the first `kind` row in `namespace`, from one list page.
    async fn first_row_id(
        &self,
        kind: &str,
        namespace: &str,
    ) -> crate::error::Result<Option<String>> {
        let path = format!("{}?offset=0&limit=1", collection_path(kind)?);
        let target = self.authorized(&path)?;
        let resp = self
            .send_with_retry(RequestKind::Read, |bearer| {
                target
                    .request(Method::GET, bearer)
                    .header("X-Ferrum-Namespace", namespace)
            })
            .await?;
        self.check(&resp, RequestKind::Read)?;
        let page: Page<serde_json::Value> = serde_json::from_str(&resp.body).map_err(|_| {
            crate::error::Error::HttpClient(
                "invalid resource response; details withheld".to_string(),
            )
        })?;
        let id = page.data.first().and_then(|row| row["id"].as_str());
        Ok(id.map(str::to_string))
    }

    /// `DELETE` one resource only if its stored row still carries `etag`.
    /// An empty or valid not-found 404 is tolerated; a 412 is
    /// [`crate::error::Error::StalePlan`], as for
    /// [`AdminClient::update_if_match`]. Proxy deletion opts out of the
    /// server-side orphan cleanup.
    pub async fn delete_if_match(
        &self,
        kind: &str,
        id: &str,
        namespace: &str,
        etag: &str,
        expected_proxy_ids: Option<&BTreeSet<String>>,
    ) -> crate::error::Result<DeleteOutcome> {
        let mut path = resource_path(kind, id)?;
        let mut query: Vec<String> = Vec::new();
        if kind == "Proxy" {
            query.push("cleanup_orphaned_upstream=false".to_string());
        }
        if let Some(expected) = expected_proxy_ids {
            query.push(format!(
                "expected_proxy_ids={}",
                expected_proxy_ids_query(expected)?
            ));
        }
        if !query.is_empty() {
            path = format!("{path}?{}", query.join("&"));
        }
        self.delete(kind, &path, namespace, etag)
            .await
            .map_err(|error| {
                if kind == "Consumer" && !matches!(error, crate::error::Error::StalePlan(_)) {
                    conditional::withhold_error(error)
                } else {
                    error
                }
            })
    }

    /// Conditional DELETE path with 404 tolerance.
    ///
    /// The 404 is reported (as [`DeleteOutcome::NotFound`]) rather than
    /// flattened into `Ok(())`: individually a 404 is benign, but a namespace
    /// where *every* delete 404s is the signature of a misrouted run, and the
    /// caller can only say that if it can count them.
    async fn delete(
        &self,
        kind: &str,
        path: &str,
        namespace: &str,
        etag: &str,
    ) -> crate::error::Result<DeleteOutcome> {
        let target = self.authorized(path)?;
        let resp = self
            .send_with_retry(RequestKind::Mutation, |bearer| {
                target
                    .request(Method::DELETE, bearer)
                    .header("X-Ferrum-Namespace", namespace)
                    .header("If-Match", etag)
            })
            .await?;
        if resp.status == 412 {
            if let Some(detail) = association_precondition_refusal(&resp.body) {
                return Err(crate::error::Error::UnplannedPluginReference(format!(
                    "not sent: {detail} Declare the reference in the repository to keep it, \
                     or re-run apply to accept detaching it"
                )));
            }
            let message = precondition_failed_message("DELETE", path, resp.retried);
            return Err(crate::error::Error::StalePlan(message));
        }
        if resp.status == 404 {
            // Consumer deletes require Edge's exact not-found acknowledgement;
            // a router response cannot prove that the consumer is gone.
            if kind == "Consumer" {
                if !conditional::is_consumer_not_found(&resp.body) {
                    return Err(conditional::invalid());
                }
                return Ok(DeleteOutcome::NotFound);
            }
            if !resp.body.is_empty() {
                let acknowledgement = ApiErrorBody::parse_mutation(&resp.body)?;
                if acknowledgement.applied == Some(false) {
                    return Err(conditional::withhold_error(map_api_error(
                        resp.status,
                        &resp.body,
                        RequestKind::Mutation,
                    )));
                }
            }
            return Ok(DeleteOutcome::NotFound);
        }
        self.check_mutation(&resp, RequestKind::Mutation).await?;
        Ok(DeleteOutcome::Deleted)
    }
}

/// A request target the admin bearer token may be sent to.
///
/// Only [`AdminClient::authorize`] builds one, after checking the transport,
/// so every request that carries the token went through that check.
struct Authorized<'a> {
    client: &'a Client,
    url: url::Url,
}

impl Authorized<'_> {
    fn request(&self, method: Method, token: &str) -> RequestBuilder {
        self.client
            .request(method, self.url.clone())
            .bearer_auth(token)
    }
}

/// Parse the exact request target before attaching credentials. Retain the
/// parsed URL through request construction rather than sending the original
/// string after checking a separate representation. Plaintext requires a
/// literal loopback IP (`127.0.0.0/8`, `::1`), never a resolver-controlled name.
///
/// `FERRUM_ALLOW_INSECURE_HTTP=true` admits a cleartext gateway URL at
/// configuration time; it does not extend this to a remote host.
fn credential_target(target: &str) -> crate::error::Result<url::Url> {
    use crate::config::env::{credential_transport, CredentialTransport};
    let parsed = url::Url::parse(target).map_err(|_| unusable_gateway_url())?;
    match credential_transport(&parsed) {
        CredentialTransport::Allowed => Ok(parsed),
        CredentialTransport::EmbeddedCredentials => Err(crate::error::Error::Config(
            "FERRUM_GATEWAY_URL must not embed credentials (value withheld)".to_string(),
        )),
        CredentialTransport::Refused => Err(cleartext_credential_refused()),
    }
}

fn unusable_gateway_url() -> crate::error::Error {
    crate::error::Error::Config(
        "FERRUM_GATEWAY_URL is not a usable URL; the value is an environment secret and is \
         withheld"
            .to_string(),
    )
}

fn cleartext_credential_refused() -> crate::error::Error {
    crate::error::Error::Config(
        "refusing to send credentials unless the gateway uses https://, or cleartext http:// \
         to a literal loopback IP; the value is an environment secret and is withheld. Use \
         https://, or http:// only to 127.0.0.0/8 or [::1]. FERRUM_ALLOW_INSECURE_HTTP=true does not \
         extend cleartext to a remote host"
            .to_string(),
    )
}

/// One resource read for a conditional write.
#[derive(Clone)]
pub struct TaggedResource {
    /// The `ETag` header exactly as received (quoted), sent back verbatim in
    /// `If-Match`.
    pub etag: String,
    /// The complete row the tag describes. Consumers use the dedicated
    /// verification route; ordinary redacted consumer reads cannot authorize writes.
    pub body: serde_json::Value,
}

/// The single-resource admin path for a managed kind.
fn resource_path(kind: &str, id: &str) -> crate::error::Result<String> {
    validate_resource_id_for_path(id)?;
    let collection = collection_path(kind)?;
    Ok(format!("{collection}/{id}"))
}

/// The admin collection path for a managed kind.
fn collection_path(kind: &str) -> crate::error::Result<&'static str> {
    match kind {
        "Proxy" => Ok("/proxies"),
        "Consumer" => Ok("/consumers"),
        "Upstream" => Ok("/upstreams"),
        "PluginConfig" => Ok("/plugins/config"),
        other => {
            let message = format!("no admin endpoint for kind `{other}`");
            Err(crate::error::Error::Config(message))
        }
    }
}

/// The `ETag` value when it is one strong entity-tag (RFC 9110 §8.8.3).
///
/// A weak tag (`W/"…"`) never satisfies `If-Match`, and a list or malformed
/// value cannot name one representation, so neither can make a write
/// conditional.
pub fn strong_entity_tag(raw: Option<&str>) -> Option<String> {
    let tag = raw?.trim();
    let opaque = tag.strip_prefix('"')?.strip_suffix('"')?;
    let valid = !opaque.is_empty()
        && opaque
            .bytes()
            .all(|byte| byte == 0x21 || (0x23..=0x7e).contains(&byte));
    valid.then(|| tag.to_string())
}

/// What a conditional `PUT` ([`AdminClient::update_if_match`]) did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalUpdate {
    Applied,
    /// `412 Precondition Failed`: the row no longer carries the tag.
    Refused(PreconditionRefusal),
}

/// A `412 Precondition Failed` answer to a conditional write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreconditionRefusal {
    /// An earlier attempt of the same request reached the gateway and was
    /// retried, so it may itself have committed the write.
    pub after_retry: bool,
    pub message: String,
}

/// The comma-separated `expected_proxy_ids` value for a PluginConfig
/// write (issue #569). Path validation alone does not make an id safe
/// inside a query value — it admits `,`, `&` and `+`, which would let one
/// id masquerade as two expected ids or reshape the query — so each id is
/// also percent-encoded down to the unreserved set. Ferrum Edge decodes
/// the value and then applies its own id grammar, refusing an id this
/// contract cannot name with a `400` rather than acting on a split one.
fn expected_proxy_ids_query(expected: &BTreeSet<String>) -> crate::error::Result<String> {
    fn encode_id(id: &str) -> String {
        let mut encoded = String::with_capacity(id.len());
        for byte in id.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    encoded.push(byte as char)
                }
                _ => encoded.push_str(&format!("%{byte:02X}")),
            }
        }
        encoded
    }
    for id in expected {
        validate_resource_id_for_path(id)?;
        // Encoding cannot save a comma: Ferrum Edge form-decodes the whole
        // value before splitting on commas, so `a%2Cb` would arrive as two
        // expected ids and silently widen the set. Refuse instead.
        if id.contains(',') {
            return Err(crate::error::Error::Config(format!(
                "proxy id `{id}` contains a comma, which the expected_proxy_ids \
                 precondition cannot represent truthfully; rename the proxy before applying"
            )));
        }
    }
    Ok(expected
        .iter()
        .map(|id| encode_id(id))
        .collect::<Vec<_>>()
        .join(","))
}

/// Ferrum Edge's association-precondition refusal (issue #569), reduced
/// like every displayed gateway error body: the parsed `error` field only,
/// bounded to one line. `None` when the 412 is an ordinary `If-Match`
/// refusal, which keeps its existing `StalePlan` handling.
fn association_precondition_refusal(body: &str) -> Option<String> {
    let parsed = ApiErrorBody::parse(body);
    let error = parsed.error.as_deref()?;
    if !error.contains("outside expected_proxy_ids") {
        return None;
    }
    Some(bounded_error_message(error))
}

fn precondition_failed_message(method: &str, path: &str, retried: bool) -> String {
    let retried = if retried {
        " An earlier attempt of this request reached the gateway and was retried, so it may \
         itself have committed the write."
    } else {
        ""
    };
    format!(
        "not applied: the gateway answered 412 Precondition Failed to the conditional \
         {method} {path}, so the row changed after this run read and validated it and the \
         write was refused.{retried} Re-run apply to plan against the current gateway"
    )
}

/// Render a `reqwest` transport failure with its request URL removed.
///
/// `reqwest::Error`'s `Display` appends `for url (…)`; `FERRUM_GATEWAY_URL` is
/// a GitHub Environment secret, so that URL — its host, port and path prefix —
/// must never reach CI or local logs. [`reqwest::Error::without_url`] drops the
/// suffix, and `context` names the failed operation without restating the
/// endpoint.
fn transport_error(context: &str, error: reqwest::Error) -> String {
    // Name the transport class outright rather than deferring to reqwest's
    // top-level `Display`, which reads the same for a refused connection and a
    // timeout. The remaining failures keep reqwest's own text, stripped of the
    // `for url (…)` suffix it appends.
    if error.is_connect() {
        format!("{context}: could not connect")
    } else if error.is_timeout() {
        format!("{context}: timed out")
    } else {
        format!("{context}: {}", error.without_url())
    }
}

/// Classify a 3xx `Location` against the configured gateway base without
/// disclosing either value.
///
/// The `Location` header usually names the gateway — often a normalized
/// variant of `FERRUM_GATEWAY_URL` (an added slash, a canonicalized path) that
/// GitHub's exact-value masking would not match — so it must never be printed.
/// What an operator needs is the *shape* of the move: a different path on the
/// same origin, the same host under a changed scheme, a wholly different
/// origin, or a relative path. None of those name a host, port or path prefix.
fn describe_redirect(base: Option<&str>, location: Option<&str>) -> String {
    let Some(raw) = location.map(str::trim).filter(|value| !value.is_empty()) else {
        return "It carried no usable `Location` header. ".to_string();
    };
    let base = base.and_then(|raw| url::Url::parse(raw).ok());
    let destination = match url::Url::parse(raw) {
        Ok(parsed) => parsed,
        // A relative or scheme-relative reference still has to be classified:
        // resolve it against the base and compare, so `//other.host/x` is not
        // mistaken for a same-origin path.
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            match base.as_ref().and_then(|base| base.join(raw).ok()) {
                Some(resolved) => resolved,
                None => return "It pointed at a relative path. ".to_string(),
            }
        }
        Err(_) => {
            return "It carried a `Location` that is not a URL gitforgeops can classify. "
                .to_string();
        }
    };
    let Some(base) = base else {
        return "It pointed at another origin. ".to_string();
    };
    let same_host = destination.host_str() == base.host_str()
        && destination.port_or_known_default() == base.port_or_known_default();
    if !same_host {
        "It pointed at a different origin. ".to_string()
    } else if destination.scheme() == base.scheme() {
        "It pointed at the same origin under a different path. ".to_string()
    } else {
        format!(
            "It pointed at the same host under a changed scheme ({}://). ",
            destination.scheme()
        )
    }
}

/// Whether a tolerated DELETE actually removed something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    /// The gateway answered an empty or valid not-found 404.
    NotFound,
}

// --- Response plumbing -------------------------------------------------------

/// How [`AdminClient::send_with_retry_policy`] treats a non-2xx answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// Every admin call: the body can override the status ([`classify_retry`]).
    Standard,
    /// `GET /health`: Edge's not-ready document ([`not_ready_health`]) is
    /// returned at once; any other answer is retried by HTTP status alone,
    /// since mutation markers mean nothing on a read; and the most recent HTTP
    /// answer is returned if every later attempt fails in transport.
    Health,
}

fn response_updated_at(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value
        .get("updated_at")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A fully-read response. The body is buffered eagerly so the retry classifier
/// can inspect it before deciding whether to re-send.
#[derive(Clone)]
struct RawResponse {
    status: u16,
    body: String,
    /// Whether the body bytes were valid UTF-8 before lossy decoding.
    body_utf8: bool,
    /// Why the body could not be read whole; `body` is a placeholder then.
    body_error: Option<String>,
    data_source: Option<String>,
    /// `Location`, kept only so a 3xx can name where the admin API is
    /// actually being served from. Redirects are never followed.
    location: Option<String>,
    /// `ETag`, which a single-resource `GET` carries for a conditional write.
    etag: Option<String>,
    cache_control: Option<String>,
    /// `Content-Type`, which decides whether a `503` can be Edge's not-ready
    /// health document ([`not_ready_health`]).
    content_type: Option<String>,
    evidence_headers_valid: bool,
    /// An earlier attempt got an HTTP response that may have been applied and
    /// was retried. A conditional write answered `412` after that may have
    /// been refused because its own earlier attempt committed, and a later
    /// precommit refusal cannot say nothing was written. Retries after connect
    /// errors and after Edge's precommit refusal ([`proves_never_started`])
    /// leave it unset: those attempts wrote nothing.
    retried: bool,
}

impl RawResponse {
    /// The body, or why it could not be read. Without this, the placeholder
    /// would be reported as a malformed document from the gateway.
    fn readable_body(&self) -> crate::error::Result<&str> {
        match &self.body_error {
            Some(reason) => Err(crate::error::Error::HttpClient(reason.clone())),
            None => Ok(&self.body),
        }
    }
}

/// What kind of call is being made, for retry/error classification. `/restore`
/// gets its own kind because a failed restore has rollback semantics no other
/// endpoint shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Read,
    /// PUT and DELETE calls whose endpoint semantics are idempotent.
    Mutation,
    /// Create and batch POSTs. An error response can arrive after the server
    /// committed the write, so these are never replayed automatically.
    NonIdempotentMutation,
    Restore,
}

/// The admin API's shared error envelope. Every field is optional — the
/// gateway populates the subset relevant to the failure.
#[derive(Clone, Default, Deserialize)]
pub struct ApiErrorBody {
    #[serde(default)]
    pub error: Option<String>,
    /// `false` ⇒ the write is durable but not live yet. Retrying re-applies it.
    #[serde(default)]
    pub applied: Option<bool>,
    /// `config_rejected` | `reload_timeout` | `sequence_unavailable`.
    #[serde(default)]
    pub reason: Option<String>,
    /// `/restore` only: `completed` | `incomplete` | `not_needed` | `unknown_outcome`,
    /// and on a 503 from Edge 1.0 `not_needed_after_intervening_write` |
    /// `skipped_after_intervening_write` | `unknown_clear_outcome`.
    #[serde(default)]
    pub rollback: Option<String>,
    /// `connectivity` | `data_integrity`. Edge sets it on restore's own aborts
    /// (503 `connectivity`, 500 `data_integrity`) and on the 503 its admin
    /// write gate returns for every config-database write while the database
    /// is marked unavailable. GitForgeOps honours `connectivity` on every
    /// mutation through [`is_precommit_connectivity_refusal`].
    #[serde(default)]
    pub failure_class: Option<String>,
    #[serde(default)]
    pub restore_errors: Option<Vec<serde_json::Value>>,
    /// The structured identity of the row a data-integrity restore abort could
    /// not decode, beside the unchanged `restore_errors` (Edge 1.5.0 and later).
    /// Kept as sent, `null` included, so a malformed value is seen as present
    /// ([`restore_abort_row`]) and does not spoil the rest of the envelope.
    #[serde(default, deserialize_with = "present_value")]
    pub restore_error_details: Option<serde_json::Value>,
    /// Present on the 409 that guards API specs from a full replace.
    #[serde(default)]
    pub api_specs_at_risk: Option<serde_json::Value>,
    #[serde(default)]
    pub confirmation_required: Option<String>,
    /// Names of every other top-level field, values discarded. Edge's
    /// precommit refusal carries none, so a body that adds one (a `created`
    /// count, say) is not that refusal ([`is_precommit_connectivity_refusal`]).
    #[serde(flatten)]
    pub unmodeled_fields: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}

/// Any JSON value, with `null` kept apart from an absent field.
fn present_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

impl ApiErrorBody {
    /// Best-effort diagnostic parsing for reads and read-only refusals.
    /// An empty envelope is not evidence of mutation success or safe replay.
    pub fn parse(body: &str) -> Self {
        Self::parse_mutation(body).unwrap_or_default()
    }

    /// Mutation evidence must be a unique-key object with correctly typed markers.
    /// Never retain parser errors: their text can include secret field names or values.
    fn parse_mutation(body: &str) -> crate::error::Result<Self> {
        let invalid = || {
            crate::error::Error::AmbiguousMutation(
                "mutation response is malformed or ambiguous; details withheld. \
                 The write may have committed; reconcile current gateway state without replaying"
                    .to_string(),
            )
        };
        let value = conditional::parse_sensitive(body).map_err(|_| invalid())?;
        let object = value.as_object().ok_or_else(invalid)?;
        // Optional means absent, not null: a null applied marker cannot prove
        // live publication, and null refusal markers cannot prove safe replay.
        if [
            "error",
            "applied",
            "reason",
            "rollback",
            "failure_class",
            "restore_errors",
            "api_specs_at_risk",
            "confirmation_required",
        ]
        .iter()
        .any(|field| object.get(*field).is_some_and(serde_json::Value::is_null))
        {
            return Err(invalid());
        }
        serde_json::from_value(value).map_err(|_| invalid())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    Retry,
    NoRetry,
}

/// Decide whether a failed request may be re-sent.
///
/// Retryable statuses are connect failures (handled by the caller), 408, 429
/// and *every* 5xx except 501. The whole 5xx range is taken rather than an
/// allow-list of the four the gateway itself emits: a CDN or load balancer in
/// front of the admin API answers with its own vendor codes (520–527, 529,
/// 530, 561, 598, 599) which are transient by definition, and an allow-list
/// silently turns those into hard failures. **501 is never retried** — a
/// standalone-MongoDB gateway will answer it forever. Body markers override
/// the status:
///
/// - `applied: false` ⇒ the write is durably committed but not live. Retrying
///   re-applies it (and a create answers 409 on the second attempt).
/// - `/restore` 500 or 503 with `rollback: incomplete | unknown_outcome |
///   skipped_after_intervening_write | unknown_clear_outcome` ⇒ the namespace
///   may be half-restored; a retry re-runs a destructive replace.
/// - 503 with `failure_class: connectivity` and no other marker
///   ([`is_precommit_connectivity_refusal`]) ⇒ Ferrum Edge refused the
///   mutation before running it, so nothing was written: safe to retry on
///   every request kind, including a create, a batch create and `/restore`.
/// - `/restore` 503 with only Edge's busy-namespace `error`
///   ([`is_busy_namespace_refusal`]) ⇒ Edge could not lock the namespace, so
///   nothing was deleted or written: safe to retry.
/// - 500 with `failure_class: data_integrity` on a read ⇒ a stored row cannot
///   be decoded ([`is_undecodable_row_refusal`]). A retry would read the same
///   row, so it is never retried.
/// - `/restore` 500 with `failure_class: data_integrity` ⇒ nothing was
///   deleted, but the same stored data fails every retry: never retried.
pub fn classify_retry(status: u16, body: &ApiErrorBody, kind: RequestKind) -> RetryDecision {
    if status == 501 {
        return RetryDecision::NoRetry;
    }
    if body.applied == Some(false) {
        return RetryDecision::NoRetry;
    }
    if kind == RequestKind::Read && is_undecodable_row_refusal(status, body) {
        return RetryDecision::NoRetry;
    }
    // The answers that prove a create, a batch create or a restore was never
    // started, so replaying it cannot duplicate a committed write.
    if proves_never_started(status, body, kind) {
        return RetryDecision::Retry;
    }
    if kind == RequestKind::NonIdempotentMutation {
        return RetryDecision::NoRetry;
    }
    if kind == RequestKind::Restore {
        // A restore is destructive and not generally idempotent. Only the
        // gateway's explicit precommit refusals (above) prove replay is safe;
        // every other response requires reconciliation.
        return RetryDecision::NoRetry;
    }
    match status {
        // 501 already returned NoRetry above, so the range is safe to take
        // wholesale.
        408 | 429 => RetryDecision::Retry,
        s if (500..=599).contains(&s) => RetryDecision::Retry,
        _ => RetryDecision::NoRetry,
    }
}

/// Ferrum Edge's answer when a stored row it has to read cannot be decoded:
/// `500` with `failure_class: data_integrity`. It stays the same until the row
/// is repaired. The conditional backup and the consumer verification send it in
/// releases after 1.7.0; up to 1.7.0 they answer `503`.
fn is_undecodable_row_refusal(status: u16, body: &ApiErrorBody) -> bool {
    status == 500 && body.failure_class.as_deref() == Some("data_integrity")
}

/// Ferrum Edge's refusal of a mutation it never started: `503` whose body
/// holds `failure_class: connectivity`, at most an `error` message, and no
/// other field. Edge's admin write gate answers exactly this, before any
/// handler runs, to every config-database mutation (CRUD, batch, specs,
/// restore) while the database is marked unavailable, and `/restore` answers
/// it for its own pre-delete aborts. Any other field beside it (`applied`,
/// `reason`, `rollback`, `restore_errors`, `restore_error_details`, the
/// API-spec guard's fields, or one this build does not model, such as a `created` count) means the response is
/// not that refusal alone, so it proves nothing.
pub fn is_precommit_connectivity_refusal(status: u16, body: &ApiErrorBody) -> bool {
    status == 503
        && body.failure_class.as_deref() == Some("connectivity")
        && has_no_outcome_field(body)
}

/// Ferrum Edge's stable `error` text while a namespace's config admission is
/// held elsewhere (ferrum-edge `src/config/db_backend.rs`,
/// `MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE`). The Edge Main Drift and lifecycle
/// workflows compare it with Edge's `openapi.yaml`
/// (`tests/unit/edge_main_openapi_tests.rs`).
pub const BUSY_NAMESPACE_ERROR: &str = "Namespace mutation is temporarily unavailable; retry later";

/// Ferrum Edge's refusal of a `/restore` because it could not get exclusive
/// access to the namespace: `503` with [`BUSY_NAMESPACE_ERROR`] as `error` and
/// no other field. Usually another writer holds the namespace, or an operation
/// whose outcome is unknown left it locked. Edge (checked from 0.9.21 on) sends
/// it only before the restore deletes or replaces anything.
///
/// Edge first waits for other writes in its own process, without a limit, and
/// then up to 120 seconds for another writer's lease. That is longer than the
/// default `FERRUM_GATEWAY_REQUEST_TIMEOUT_SECS`. After that wait, Edge up to
/// 1.5.0 answers with `failure_class: connectivity` instead
/// ([`is_precommit_connectivity_refusal`]).
///
/// Only `/restore` decides on it. A create keeps its own handling of a `503`.
pub fn is_busy_namespace_refusal(status: u16, body: &ApiErrorBody) -> bool {
    status == 503
        && body.error.as_deref() == Some(BUSY_NAMESPACE_ERROR)
        && body.failure_class.is_none()
        && has_no_outcome_field(body)
}

/// Whether the answer proves that Ferrum Edge never started this request.
fn proves_never_started(status: u16, body: &ApiErrorBody, kind: RequestKind) -> bool {
    is_precommit_connectivity_refusal(status, body)
        || (kind == RequestKind::Restore && is_busy_namespace_refusal(status, body))
}

/// No field besides `error` and `failure_class`.
fn has_no_outcome_field(body: &ApiErrorBody) -> bool {
    body.applied.is_none()
        && body.rollback.is_none()
        && body.reason.is_none()
        && body.restore_errors.is_none()
        && body.restore_error_details.is_none()
        && body.api_specs_at_risk.is_none()
        && body.confirmation_required.is_none()
        && body.unmodeled_fields.is_empty()
}

/// A create, batch create, `PUT` or `DELETE` that Ferrum Edge still refused
/// with [`is_precommit_connectivity_refusal`] after every retry, when no
/// attempt got any other answer. Nothing was written, and every later write
/// would be refused the same way, so the run stops as
/// [`crate::error::Error::GatewayReadOnly`]. GitForgeOps' own text:
/// `conditional::withhold_error` keeps it.
pub(crate) const DATABASE_UNAVAILABLE_REFUSAL: &str = "the gateway refused a config mutation \
     before running it because its config database is unavailable (HTTP 503, failure_class: \
     connectivity), so nothing was written. No further resources were attempted; re-run apply \
     once the gateway's database is reachable again.";
/// The same refusal on a `PUT` or `DELETE` whose earlier attempt got another
/// retryable answer (a `502`, say), which may have been applied, or whose
/// bytes were not valid UTF-8. Not "nothing was written", so it stays an
/// ordinary error (for a create, the ambiguous-outcome reconciliation).
const DATABASE_UNAVAILABLE_UNPROVEN: &str = "the gateway answered HTTP 503 with failure_class: \
     connectivity (its config database is unavailable), but an earlier attempt got another \
     answer or the response was not valid UTF-8, so the write may have been applied. The next \
     run re-reads the gateway and reconciles it.";

/// `rollback` values after which the namespace may be partly cleared or
/// partly restored. Edge 1.0 adds the two `503` values: another writer took
/// the namespace lease before the rollback (`skipped_after_intervening_write`),
/// or the clear's commit outcome is unknown (`unknown_clear_outcome`); Edge
/// keeps the namespace admission guard held and asks for manual recovery.
fn rollback_needs_manual_recovery(rollback: Option<&str>) -> bool {
    matches!(
        rollback,
        Some("incomplete")
            | Some("unknown_outcome")
            | Some("skipped_after_intervening_write")
            | Some("unknown_clear_outcome")
    )
}

/// `rollback` values proving the prior configuration is intact: rolled back
/// (`completed`) or never deleted (`not_needed`, and Edge 1.0's
/// `not_needed_after_intervening_write`, a definitive atomic clear abort).
fn rollback_left_prior_state(rollback: Option<&str>) -> bool {
    matches!(
        rollback,
        Some("completed") | Some("not_needed") | Some("not_needed_after_intervening_write")
    )
}

// GitForgeOps' own next step for the six `/restore` failures that have one.
// `post_restore` withholds the gateway's text but keeps these
// (`conditional::withhold_restore_error`). None carries response data except
// the data-integrity remedy's row identity, which is shown only in Edge's
// checked form (`restore_abort_row`).
const API_SPECS_AT_RISK_REMEDY: &str = "API specs are managed through the admin API, not this \
     repo. Use incremental apply to keep them, or re-run `gitforgeops apply \
     --confirm-api-spec-deletion` to delete the complete ownership graph deliberately.";
const RESTORE_MANUAL_RECOVERY_REMEDY: &str = "the namespace may hold a partially restored \
     configuration. Do NOT re-run apply — inspect the gateway with `gitforgeops diff`, restore \
     from a known backup if needed, then reconcile.";
const RESTORE_BUSY_NAMESPACE_ADVICE: &str = "the gateway could not get exclusive access to this \
     namespace, so it refused the restore before changing anything: nothing was written. Usually \
     another write is running: re-run apply. If the restore is refused again, check the gateway's \
     log; an earlier operation may have left the namespace locked (see Ferrum Edge's \
     docs/admin_backup_restore.md).";
const RESTORE_DATA_INTEGRITY_INTACT: &str = "the gateway aborted the restore before deleting \
     anything, so the namespace's prior configuration is intact.";
const RESTORE_DATA_INTEGRITY_REPAIR: &str = "Re-running apply fails the same way until that row \
     is repaired on the gateway.";

/// The opening of Ferrum Edge's `SnapshotDataIntegrityError` text, the one
/// `restore_errors` entry of a data-integrity restore abort
/// (ferrum-edge `src/config/db_backend.rs`): `data-integrity failure decoding
/// <type> resource "<id>"`, or `… <type> resource (id unavailable)`. The type
/// is one of Edge's own static labels and the id is Rust `{:?}` quoting.
/// Edge up to 1.4.0 identifies the row only here.
const RESTORE_INTEGRITY_PREFIX: &str = "data-integrity failure decoding ";
const RESTORE_INTEGRITY_ID_UNAVAILABLE: &str = " resource (id unavailable)";
const RESTORE_INTEGRITY_ID_OPEN: &str = " resource \"";
/// Edge's resource type labels (`proxy`, `plugin_config`, `api_spec`, …) are
/// short lowercase identifiers; anything else is not shown.
const MAX_RESTORE_INTEGRITY_TYPE_LEN: usize = 32;

/// What a data-integrity restore abort safely says about the row Edge could
/// not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreIntegrityRow<'a> {
    /// Nothing in Edge's documented form: free text is never shown.
    Unidentified,
    /// The resource type, with Edge reporting that the id is unavailable.
    TypeOnly(&'a str),
    /// The resource type, with an id outside Edge's resource-id grammar,
    /// which is withheld.
    TypeWithheldId(&'a str),
    /// The resource type and an id that passes Edge's resource-id grammar.
    Row { kind: &'a str, id: &'a str },
}

/// Read the undecodable row's identity from a data-integrity abort's
/// `restore_errors`, accepting only Edge's exact `SnapshotDataIntegrityError`
/// form in a one-entry array. The type must be a short lowercase identifier
/// and the id must pass Edge's own resource-id grammar
/// (`validate_resource_id`: 1–254 characters, an ASCII letter or digit, then
/// ASCII letters, digits, `.`, `_` or `-`). Such an id contains nothing Rust's
/// `{:?}` would escape, so the quoted text is the id itself. A quoted value
/// that holds any `"` identifies nothing, so text after a quoted value can
/// never pass as one. Anything else is withheld rather than partly shown.
pub fn restore_integrity_row(
    restore_errors: Option<&[serde_json::Value]>,
) -> RestoreIntegrityRow<'_> {
    let Some([serde_json::Value::String(entry)]) = restore_errors else {
        return RestoreIntegrityRow::Unidentified;
    };
    let Some(rest) = entry.strip_prefix(RESTORE_INTEGRITY_PREFIX) else {
        return RestoreIntegrityRow::Unidentified;
    };
    let Some(type_len) = rest.find(' ') else {
        return RestoreIntegrityRow::Unidentified;
    };
    let (kind, tail) = rest.split_at(type_len);
    if !is_restore_integrity_type(kind) {
        return RestoreIntegrityRow::Unidentified;
    }
    if tail == RESTORE_INTEGRITY_ID_UNAVAILABLE {
        return RestoreIntegrityRow::TypeOnly(kind);
    }
    match tail
        .strip_prefix(RESTORE_INTEGRITY_ID_OPEN)
        .and_then(|quoted| quoted.strip_suffix('"'))
    {
        Some(id) if is_edge_resource_id(id) => RestoreIntegrityRow::Row { kind, id },
        // Any quote inside: more text after a quoted value, or an escaped
        // quote we do not unpick. Not the documented single quoted id.
        Some(id) if id.contains('"') => RestoreIntegrityRow::Unidentified,
        // The documented quoting around an id that fails the grammar (or
        // holds another escape): the type is still Edge's label, the id is
        // not shown.
        Some(_) => RestoreIntegrityRow::TypeWithheldId(kind),
        None => RestoreIntegrityRow::Unidentified,
    }
}

/// The undecodable row's identity from a data-integrity abort: Edge's
/// structured `restore_error_details` when the field is present, otherwise the
/// text of `restore_errors` ([`restore_integrity_row`]), which is all Edge up
/// to 1.4.0 sends.
///
/// The field is `[{"resource_type": "<type>", "resource_id": "<id>"}]`, with
/// `resource_id` left out when Edge does not know it. Its values pass the same
/// display checks as the text's. A field in any other shape, `null` and any
/// number of entries but one included, identifies nothing. A member this build
/// does not know is ignored and never shown, so Edge may add one.
///
/// Neither does a field the text contradicts: an entry of `restore_errors` that
/// opens as Edge's documented text must be exactly what Edge writes for this
/// type and id. An entry in any other form contradicts nothing.
pub fn restore_abort_row<'a>(
    details: Option<&'a serde_json::Value>,
    restore_errors: Option<&'a [serde_json::Value]>,
) -> RestoreIntegrityRow<'a> {
    match details {
        Some(details) => restore_details_row(details, restore_errors.unwrap_or_default())
            .unwrap_or(RestoreIntegrityRow::Unidentified),
        None => restore_integrity_row(restore_errors),
    }
}

/// The one entry of a `restore_error_details` field, when the field is well
/// formed and `restore_errors` agrees with it.
fn restore_details_row<'a>(
    details: &'a serde_json::Value,
    restore_errors: &[serde_json::Value],
) -> Option<RestoreIntegrityRow<'a>> {
    let [entry] = details.as_array()?.as_slice() else {
        return None;
    };
    let kind = entry.get("resource_type")?.as_str()?;
    let id = match entry.get("resource_id") {
        Some(id) => Some(id.as_str()?),
        None => None,
    };
    // Compared as sent, before any display rule: two ids that are both
    // withheld may still differ.
    let text = match id {
        Some(id) => format!("{RESTORE_INTEGRITY_PREFIX}{kind} resource {id:?}"),
        None => format!("{RESTORE_INTEGRITY_PREFIX}{kind}{RESTORE_INTEGRITY_ID_UNAVAILABLE}"),
    };
    let contradicted = restore_errors
        .iter()
        .filter_map(serde_json::Value::as_str)
        .any(|entry| entry.starts_with(RESTORE_INTEGRITY_PREFIX) && entry != text);
    if contradicted || !is_restore_integrity_type(kind) {
        return None;
    }
    Some(match id {
        None => RestoreIntegrityRow::TypeOnly(kind),
        Some(id) if is_edge_resource_id(id) => RestoreIntegrityRow::Row { kind, id },
        Some(_) => RestoreIntegrityRow::TypeWithheldId(kind),
    })
}

fn is_restore_integrity_type(kind: &str) -> bool {
    let mut bytes = kind.bytes();
    kind.len() <= MAX_RESTORE_INTEGRITY_TYPE_LEN
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// Ferrum Edge's `validate_resource_id` grammar
/// (`^[A-Za-z0-9][A-Za-z0-9._-]*$`, at most 254 characters).
fn is_edge_resource_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= MAX_RESOURCE_ID_LEN
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Whether peer text survives [`crate::display::shown_peer_text`] unchanged:
/// it holds no registered secret and none is a re-encoding hazard. The
/// grammar checks make a value printable; this keeps a credential that
/// happens to fit them out of the error.
fn peer_text_shown_unchanged(text: &str) -> bool {
    crate::display::shown_peer_text(text).as_deref() == Some(text)
}

/// GitForgeOps' remedy for a data-integrity restore abort, naming the row
/// when [`restore_abort_row`] can show it. It carries nothing else from
/// the response, so `post_restore` keeps it whole while withholding the rest.
/// A type or id the display registry would alter is withheld as well.
fn restore_data_integrity_remedy(row: RestoreIntegrityRow<'_>) -> String {
    let row = undecodable_row_text(row);
    format!("{RESTORE_DATA_INTEGRITY_INTACT} {row} {RESTORE_DATA_INTEGRITY_REPAIR}")
}

/// The error for a refused evidence read: [`conditional::invalid`], or the row
/// to repair when Edge says that it cannot decode one. `details_field` holds its
/// identity in the same form, and under the same checks, as a restore's
/// `restore_error_details`. Nothing else of the response is shown.
fn refused_evidence(resp: &RawResponse, details_field: &str) -> crate::error::Error {
    if !resp.body_utf8 || !is_undecodable_row_refusal(resp.status, &ApiErrorBody::parse(&resp.body))
    {
        return conditional::invalid();
    }
    let Ok(body) = conditional::parse_sensitive(&resp.body) else {
        return conditional::invalid();
    };
    let row = undecodable_row_text(restore_abort_row(body.get(details_field), None));
    crate::error::Error::ConditionalWriteUnavailable(format!(
        "the gateway could not give authoritative conditional evidence; no write was authorized. \
         {row} {RESTORE_DATA_INTEGRITY_REPAIR} Other response details withheld."
    ))
}

/// Which stored row the gateway could not decode, in GitForgeOps' own words.
fn undecodable_row_text(row: RestoreIntegrityRow<'_>) -> String {
    let row = match row {
        RestoreIntegrityRow::Row { kind, .. }
        | RestoreIntegrityRow::TypeOnly(kind)
        | RestoreIntegrityRow::TypeWithheldId(kind)
            if !peer_text_shown_unchanged(kind) =>
        {
            RestoreIntegrityRow::Unidentified
        }
        RestoreIntegrityRow::Row { kind, id } if !peer_text_shown_unchanged(id) => {
            RestoreIntegrityRow::TypeWithheldId(kind)
        }
        other => other,
    };
    match row {
        RestoreIntegrityRow::Row { kind, id } => {
            format!("The gateway could not decode the stored {kind} \"{id}\" in this namespace.")
        }
        RestoreIntegrityRow::TypeOnly(kind) => format!(
            "The gateway could not decode a stored {kind} in this namespace and did not report \
             its id."
        ),
        RestoreIntegrityRow::TypeWithheldId(kind) => format!(
            "The gateway could not decode a stored {kind} in this namespace; its id is withheld \
             because it is not a valid resource id or is not safe to show."
        ),
        RestoreIntegrityRow::Unidentified => "A stored row in the namespace could not be \
             decoded, and the gateway's answer did not identify it in a form safe to show."
            .to_string(),
    }
}

/// A `400`. Edge answers it only from the checks it runs before it deletes
/// anything (ferrum-edge `src/admin/restore_admission.rs` and the target
/// checks after it), so the namespace is unchanged. The declared rows were
/// validated before the request; the live spec-owned rows it carries were not.
const RESTORE_PAYLOAD_REFUSED_ADVICE: &str = "the gateway refused the payload before deleting \
     anything, so the namespace is unchanged. Run `gitforgeops validate` with the Ferrum Edge \
     release the gateway runs: it checks the resources this repository declares. The payload also \
     carries the live rows that API specs own; to check those, run `ferrum-edge validate --backup` \
     on a `GET /backup` export of the namespace.";

const RESTORE_BODY_LIMIT_ADVICE: &str = "payload exceeds the gateway's restore body limit \
     (FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB, default 100 MiB). Split the namespace or switch to \
     the incremental apply strategy.";

/// The `GET /config/export` URL, checked for the transport a viewer bearer
/// token may use.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportEndpoint {
    url: String,
}

/// The URL is derived from `FERRUM_GATEWAY_URL`, an environment secret, so it
/// renders `<redacted>` rather than the host, port and path prefix it names.
impl fmt::Debug for ExportEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportEndpoint")
            .field("url", &"<redacted>")
            .finish()
    }
}

impl ExportEndpoint {
    /// Build from `FERRUM_GATEWAY_URL`. See [`ExportEndpoint::from_gateway_url`].
    pub fn from_env(env: &EnvConfig) -> crate::error::Result<Self> {
        let gateway_url = env
            .gateway_url
            .as_deref()
            .ok_or(crate::error::Error::NoGatewayUrl)?;
        Self::from_gateway_url(gateway_url)
    }

    /// Accept `https://`, or plain `http://` only to a literal loopback IP
    /// address (`127.0.0.0/8` or `::1`; not a name such as `localhost`, which
    /// a resolver could point elsewhere). Embedded `user:password@` and every
    /// other scheme are refused. The admin client enforces the same transport
    /// rule for both credential tiers, independently of insecure opt-ins.
    pub fn from_gateway_url(gateway_url: &str) -> crate::error::Result<Self> {
        use crate::config::env::{credential_transport, CredentialTransport};
        let parsed = url::Url::parse(gateway_url).map_err(invalid_gateway_url)?;
        match credential_transport(&parsed) {
            CredentialTransport::Allowed => {}
            CredentialTransport::EmbeddedCredentials => {
                return Err(crate::error::Error::Config(
                    "FERRUM_GATEWAY_URL must not embed credentials".to_string(),
                ));
            }
            CredentialTransport::Refused => {
                return Err(crate::error::Error::Config(format!(
                    "refusing to send the viewer token to a {scheme}:// gateway URL: \
                     GET /config/export needs https://, or http:// to a literal loopback IP \
                     address (127.0.0.1 or [::1])",
                    scheme = parsed.scheme()
                )));
            }
        }
        let base = gateway_url.trim_end_matches('/');
        let path = crate::config_export::CONFIG_EXPORT_PATH;
        Ok(Self {
            url: format!("{base}{path}"),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.url
    }
}

fn invalid_gateway_url(error: url::ParseError) -> crate::error::Error {
    crate::error::Error::Config(format!("FERRUM_GATEWAY_URL is not a valid URL: {error}"))
}

/// Minimum length Ferrum Edge enforces for both admin JWT secrets.
const MIN_JWT_SECRET_LEN: usize = 32;

/// The configured `FERRUM_ADMIN_JWT_VIEWER_SECRET`, or a refusal that names
/// the settings involved and never either value.
///
/// Mirrors the gateway's own startup checks: at least 32 characters, and not
/// equal to `FERRUM_ADMIN_JWT_SECRET`.
pub fn check_viewer_secret(env: &EnvConfig) -> crate::error::Result<&str> {
    let Some(secret) = env.admin_jwt_viewer_secret.as_deref() else {
        return Err(crate::error::Error::Config(
            "FERRUM_ADMIN_JWT_VIEWER_SECRET is not set (in CI, add it to the GitHub \
             Environment's secrets for this environment)"
                .to_string(),
        ));
    };
    if secret.len() < MIN_JWT_SECRET_LEN {
        return Err(crate::error::Error::Config(format!(
            "FERRUM_ADMIN_JWT_VIEWER_SECRET must be at least {MIN_JWT_SECRET_LEN} characters to \
             match ferrum-edge's minimum (got {})",
            secret.len()
        )));
    }
    if env.admin_jwt_secret.as_deref() == Some(secret) {
        return Err(crate::error::Error::Config(
            "FERRUM_ADMIN_JWT_VIEWER_SECRET must differ from FERRUM_ADMIN_JWT_SECRET: the gateway \
             refuses that pairing, and a viewer key equal to the admin key grants admin"
                .to_string(),
        ));
    }
    Ok(secret)
}

/// Turn a failed `GET /config/export` into an error that says what to check.
///
/// - `404`: the gateway does not serve `GET /config/export`.
/// - `401`: the viewer token was rejected (wrong secret or claim settings).
/// - `403`: the namespace is outside what the credential may read
///   (`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` or the token's `ns` claim).
///
/// Every other failure is returned unchanged.
pub fn explain_config_export_refusal(
    status: u16,
    namespace: &str,
    error: crate::error::Error,
) -> crate::error::Error {
    let remedy = match status {
        404 => {
            "the gateway does not serve GET /config/export. Upgrade the gateway to a supported \
             Ferrum Edge release, or unset FERRUM_ADMIN_JWT_VIEWER_SECRET so diff reads GET \
             /backup with the admin credential"
        }
        401 => {
            "the gateway rejected the viewer token. FERRUM_ADMIN_JWT_VIEWER_SECRET must equal the \
             gateway's FERRUM_ADMIN_JWT_VIEWER_SECRET, and FERRUM_ADMIN_JWT_ISSUER, \
             FERRUM_ADMIN_JWT_AUDIENCE and FERRUM_ADMIN_JWT_TTL_SECS must match its settings"
        }
        403 => {
            "the viewer credential may not read this namespace. Check the gateway's \
             FERRUM_ADMIN_JWT_VIEWER_NAMESPACES and namespace-claim settings"
        }
        _ => return error,
    };
    crate::error::Error::Config(format!(
        "GET /config/export for namespace '{}' failed: {remedy} ({error})",
        safe(namespace)
    ))
}

fn is_success_status(status: u16) -> bool {
    (200..=299).contains(&status)
}

/// Map a failing response to the most specific error variant available.
pub fn map_api_error(status: u16, body: &str, kind: RequestKind) -> crate::error::Error {
    map_api_error_with_redirect_base(status, body, kind, None, None)
}

/// [`map_api_error`] with the response's `Location` header and the configured
/// gateway base URL, which only the 3xx arm consults: it describes how the
/// redirect's `Location` relates to the base without echoing either value.
/// Without a base it can only say whether a destination is relative or an
/// absolute URL at some unclassifiable other origin.
pub fn map_api_error_with_redirect_base(
    status: u16,
    body: &str,
    kind: RequestKind,
    location: Option<&str>,
    base: Option<&str>,
) -> crate::error::Error {
    let parsed = ApiErrorBody::parse(body);
    // An unparsed body is peer-controlled bytes and is withheld entirely:
    // bounded or not, an excerpt can carry request material reflected from
    // a credential-bearing call. A parsed `error` field is the gateway's
    // own structured diagnostic and is kept, reduced to one bounded line
    // like every other displayed error body. Classification below may still
    // inspect the raw body internally; it never displays it.
    let message = parsed
        .error
        .as_deref()
        .map(bounded_error_message)
        .unwrap_or_else(|| {
            format!(
            "the gateway returned an unstructured error body ({} bytes); its contents are withheld",
            body.len()
        )
        });

    // The client is built with `redirect::Policy::none()` so a destructive
    // body is never replayed against a different authority, which means a 3xx
    // arrives here as a plain failure. Without this arm it read as "API error
    // (301): " with an empty body, and the actual cause — an admin URL that
    // has moved, or a load balancer terminating TLS and bouncing http→https —
    // was invisible. Applies to reads as much as to mutations.
    if (300..=399).contains(&status) {
        let destination = describe_redirect(base, location);
        return crate::error::Error::ApiError {
            status,
            message: format!(
                "the gateway answered a redirect (HTTP {status}) instead of a response. \
                 {destination}gitforgeops never follows redirects on admin calls — a 301/302 \
                 would rewrite a POST into a GET and a 307/308 would replay a destructive body \
                 against another origin. Point FERRUM_GATEWAY_URL at the final origin (scheme, \
                 host, port and any path prefix) and re-run."
            ),
        };
    }

    if status == 403 && is_read_only_refusal(parsed.error.as_deref().unwrap_or(body)) {
        return crate::error::Error::GatewayReadOnly(
            "the gateway rejected a config mutation with \"Admin API is in read-only mode\" \
             (FERRUM_ADMIN_READ_ONLY, an unavailable config database, or a file/dp/mesh/node_agent \
             gateway). No further resources were attempted."
                .to_string(),
        );
    }

    if kind != RequestKind::Read {
        match ApiErrorBody::parse_mutation(body) {
            Ok(_) => {}
            // A bare 403 still permits the read-only health diagnosis, but
            // untrusted response bytes never enter its diagnostic.
            Err(_) if status == 403 => {
                return crate::error::Error::ApiError {
                    status,
                    message: "mutation refused; response details withheld".to_string(),
                };
            }
            Err(error) => return error,
        }
    }

    // Edge refused the write before starting it, and refuses every other
    // write the same way while its database is down: not an ambiguous
    // mutation, and continuing would only collect the same refusal. A restore
    // keeps its own mapping below: its pre-delete aborts carry this marker
    // for one namespace's admission too, not only for a plane-wide outage.
    if matches!(
        kind,
        RequestKind::Mutation | RequestKind::NonIdempotentMutation
    ) && is_precommit_connectivity_refusal(status, &parsed)
    {
        return crate::error::Error::GatewayReadOnly(DATABASE_UNAVAILABLE_REFUSAL.to_string());
    }

    if status == 409 && parsed.api_specs_at_risk.is_some() {
        let at_risk = describe_api_specs_at_risk(&parsed.api_specs_at_risk);
        return crate::error::Error::ApiSpecsAtRisk(format!(
            "full_replace refused: the namespace holds API spec(s) this payload would delete \
             ({at_risk}). {API_SPECS_AT_RISK_REMEDY} Gateway said: {message}"
        ));
    }

    // Refused before it started, for this namespace only: not an ambiguous
    // mutation, and other namespaces are still applied. A type of its own, so
    // no text from the gateway can pass for it.
    if kind == RequestKind::Restore && is_busy_namespace_refusal(status, &parsed) {
        return crate::error::Error::RestoreNamespaceBusy(
            RESTORE_BUSY_NAMESPACE_ADVICE.to_string(),
        );
    }

    // Only `post_restore` sends this kind, and it withholds the gateway's text,
    // so the variant carries the tool's own remedy alone.
    if kind == RequestKind::Restore
        && matches!(status, 500 | 503)
        && rollback_needs_manual_recovery(parsed.rollback.as_deref())
    {
        return crate::error::Error::RestoreNeedsManualRecovery(
            RESTORE_MANUAL_RECOVERY_REMEDY.to_string(),
        );
    }

    // Edge's pre-delete snapshot abort over undecodable stored data: nothing
    // was deleted, so this is not an ambiguous mutation, and it is not
    // replayed (`classify_retry`). Any `rollback` or `applied` marker beside it
    // means the abort was not the whole story and keeps the generic mapping.
    if kind == RequestKind::Restore
        && status == 500
        && parsed.failure_class.as_deref() == Some("data_integrity")
        && parsed.rollback.is_none()
        && parsed.applied.is_none()
    {
        // Only `post_restore` sends this kind, and it withholds the gateway's
        // text, so the variant carries the tool's own remedy alone, with the
        // row identity only in Edge's checked form.
        return crate::error::Error::RestoreDataIntegrity(restore_data_integrity_remedy(
            restore_abort_row(
                parsed.restore_error_details.as_ref(),
                parsed.restore_errors.as_deref(),
            ),
        ));
    }

    if parsed.applied == Some(false) {
        return crate::error::Error::CommittedNotLive {
            // Peer text like `error`: scrubbed and bounded before display.
            reason: parsed
                .reason
                .as_deref()
                .map(bounded_error_message)
                .unwrap_or_else(|| "unspecified".to_string()),
            message: format!(
                "{message} — the change is persisted but the running gateway has not picked it up. \
                 Re-applying would re-send an already-committed write; check gateway health instead."
            ),
        };
    }

    if kind == RequestKind::Restore
        && (matches!(status, 408 | 429) || (500..=599).contains(&status))
        && !(status == 503 && parsed.failure_class.as_deref() == Some("connectivity"))
        && !rollback_left_prior_state(parsed.rollback.as_deref())
    {
        return crate::error::Error::AmbiguousMutation(format!(
            "POST /restore returned HTTP {status} without proving a pre-commit rejection or completed rollback. The namespace may already have been replaced; inspect it with `gitforgeops diff` before retrying. Gateway said: {message}"
        ));
    }

    if status == 413 {
        // The advice depends on which body was too large: only `/restore` has
        // its own (much larger) limit and a strategy-level workaround.
        let advice = match kind {
            RequestKind::Restore => RESTORE_BODY_LIMIT_ADVICE.to_string(),
            RequestKind::NonIdempotentMutation => format!(
                "the create or POST /batch body exceeds the gateway's admin request body limit. \
                 Incremental apply chunks POST /batch bodies under {BATCH_MAX_BODY_BYTES} bytes \
                 (1 MiB) and never splits a proxy/scoped-plugin dependency group, so a single \
                 resource or dependency group above that size cannot be sent. Reduce that \
                 resource or group."
            ),
            RequestKind::Mutation | RequestKind::Read => {
                "the request body exceeds the gateway's admin request body limit. Reduce the size \
                 of this resource."
                    .to_string()
            }
        };
        return crate::error::Error::ApiError {
            status,
            message: format!("{message} — {advice}"),
        };
    }

    crate::error::Error::ApiError { status, message }
}

/// Does a 403 body say the admin plane is refusing writes?
///
/// Matching the canonical body byte-for-byte was too brittle: the refusal
/// arrives re-cased, whitespace-padded, or wrapped in a longer sentence
/// depending on the build and on whatever sits in front of the gateway, and a
/// missed match downgrades a whole-run stop into N per-resource errors. Keyed
/// on the distinctive phrase instead. Narrow enough that the other 403s
/// (namespace-claim and role rejections) never match.
pub fn is_read_only_refusal(message: &str) -> bool {
    message.to_ascii_lowercase().contains(READ_ONLY_MARKER)
}

fn describe_api_specs_at_risk(at_risk: &Option<serde_json::Value>) -> String {
    match at_risk {
        Some(serde_json::Value::Array(items)) => format!("{} spec(s)", items.len()),
        Some(serde_json::Value::Number(n)) => format!("{n} spec(s)"),
        Some(other) => bounded_error_message(&other.to_string()),
        None => "count unknown".to_string(),
    }
}

fn header_string(resp: &reqwest::Response, name: &str) -> Option<String> {
    let mut values = resp.headers().get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok().map(str::to_string)
}

/// `Retry-After` in delta-seconds form, clamped to [`RETRY_AFTER_CAP`]. The
/// HTTP-date form is ignored — the admin API only emits seconds.
fn parse_retry_after(raw: Option<String>) -> Option<Duration> {
    let secs: u64 = raw?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(RETRY_AFTER_CAP))
}

// --- Pagination --------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Pagination {
    #[serde(default)]
    pub offset: i64,
    #[serde(default)]
    pub limit: i64,
    #[serde(default)]
    pub total: i64,
}

/// The `{data, pagination}` envelope every admin list endpoint returns.
#[derive(Debug, Clone, Deserialize)]
pub struct Page<T> {
    #[serde(default = "Vec::new")]
    pub data: Vec<T>,
    #[serde(default)]
    pub pagination: Option<Pagination>,
}

/// Bound raw rows, including duplicates, even when a server supplies a total.
/// A server can ignore offsets and keep returning pages with a misleading total.
const MAX_PAGINATED_ROWS: usize = 100_000;

/// Offset of the next page, or `None` when the listing is complete.
///
/// An empty page or a covered total completes the listing. Without an envelope,
/// a short page completes it; a full page needs another request. Exceeding the
/// row bound, reaching it without completion evidence, or overflowing the next
/// offset is an error: callers must never mistake a safety stop for inventory.
pub fn next_page_offset(
    requested_offset: i64,
    received: usize,
    limit: i64,
    total: Option<i64>,
    accumulated: usize,
) -> crate::error::Result<Option<i64>> {
    let limit_error = || {
        crate::error::Error::HttpClient(format!(
            "GET /namespaces: pagination safety limit of {MAX_PAGINATED_ROWS} rows reached before a complete inventory could be established"
        ))
    };
    if accumulated > MAX_PAGINATED_ROWS {
        return Err(limit_error());
    }
    let complete = received == 0
        || match total {
            Some(total) => (accumulated as u128) >= total.max(0) as u128,
            None => limit <= 0 || (received as u128) < limit as u128,
        };
    if complete {
        return Ok(None);
    }
    if accumulated == MAX_PAGINATED_ROWS {
        return Err(limit_error());
    }
    let next = i64::try_from(received)
        .ok()
        .and_then(|received| requested_offset.checked_add(received))
        .filter(|next| *next > requested_offset)
        .ok_or_else(|| {
            crate::error::Error::HttpClient(
                "GET /namespaces: pagination offset overflow; inventory is incomplete".to_string(),
            )
        })?;
    Ok(Some(next))
}

/// Flatten paged results, dropping duplicates while preserving first-seen
/// order. Namespaces are a union of registry rows and derived resource
/// namespaces, so a row can legitimately appear twice across page boundaries
/// if the set shifts mid-listing.
pub fn merge_pages(pages: Vec<Vec<String>>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut merged = Vec::new();
    for page in pages {
        for item in page {
            if seen.insert(item.clone()) {
                merged.push(item);
            }
        }
    }
    merged
}

// --- Backup / restore --------------------------------------------------------

/// Sections of `GET /backup` that `GatewayConfig` deliberately does not model.
/// Held as opaque JSON for fail-closed inspection. API specs require
/// concurrency-safe restore handling; trust bundles are never replayed by
/// GitOps because restore omission preserves their current live value.
#[derive(Clone, Default)]
pub struct BackupExtras {
    /// `{section_version, items}`. Absent on cached-fallback exports.
    pub api_specs: Option<serde_json::Value>,
    /// Array; namespace singleton. Three-valued on restore: absent = no-op,
    /// present-empty = revoke, present non-empty = authoritative.
    pub gateway_trust_bundles: Option<serde_json::Value>,
    /// Optional `{section_version, name, description?}` registry metadata row
    /// exported on full database-backed backups. Never replayed on `/restore`:
    /// omitting it preserves the target namespace's registry row.
    pub namespace_registry: Option<serde_json::Value>,
    /// Top-level sections returned by a newer gateway that this build does not
    /// understand. Incremental reconciliation can leave them alone; a
    /// full-replace must fail closed rather than omit them from `/restore`.
    pub unsupported_sections: Vec<String>,
    /// Copy of [`BackupSnapshot::unmodeled_nested_fields`], carried here so
    /// every apply path that receives a live view also learns which rows it
    /// cannot rewrite without truncating them.
    pub unmodeled_nested_fields: Vec<UnmodeledNestedField>,
    /// Original coherent snapshot token. Never refreshed to authorize an old body.
    pub conditional: Option<ConditionalMetadata>,
    /// Complete stored rows captured before allocation, separate from comparison views.
    pub consumer_evidence: std::collections::BTreeMap<String, ConsumerEvidence>,
}

impl BackupExtras {
    /// Number of API spec documents carried, for reporting.
    pub fn api_spec_count(&self) -> usize {
        match self.api_specs.as_ref().and_then(|v| v.get("items")) {
            Some(serde_json::Value::Array(items)) => items.len(),
            _ => 0,
        }
    }

    /// Number of trust-bundle records carried, for reporting.
    pub fn trust_bundle_count(&self) -> usize {
        match self.gateway_trust_bundles.as_ref() {
            Some(serde_json::Value::Array(items)) => items.len(),
            Some(_) => 1,
            None => 0,
        }
    }

    /// Number of namespace-registry records carried (`0` or `1`), for reporting.
    pub fn namespace_registry_count(&self) -> usize {
        usize::from(self.namespace_registry.is_some())
    }
}

/// How a count seal that disagrees with the decoded document is treated.
///
/// The seal is an anti-truncation device, and the two consumers want opposite
/// things from a disagreement:
///
/// * **Import** reads a document once and turns it into the repository's
///   permanent desired state. A seal that does not match means the source may
///   be truncated, and publishing a partial tree is unrecoverable, so it is a
///   hard error.
/// * **Read-only live comparisons** (`diff`, `plan`, review, drift-check) run against a
///   gateway whose seal is emitted by a different codebase on every request.
///   A gateway that omits `counts.upstreams`, or a cached-fallback export that
///   elides `api_specs` while retaining `counts.api_specs`, would otherwise
///   take those commands down over metadata that no mutation is authorized
///   from. Record the disagreement, drop the seal, and keep going. Apply and
///   API-target mutation paths re-establish strictness before using the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealStrictness {
    /// Import: a disagreeing seal fails the read.
    Strict,
    /// Live reads: a disagreeing seal is recorded in
    /// [`BackupSnapshot::seal_violations`] and the seal itself is discarded.
    Advisory,
}

/// Top-level fields of a `GET /backup` body this build understands.
///
/// Pinned to ferrum-edge's `BackupPayload` (`src/admin/backup.rs`), which is
/// constructed in exactly one place (`src/admin/mod.rs`, the `GET /backup`
/// handler) and serializes these twelve fields — `gateway_trust_bundles`,
/// `api_specs`, and `namespace_registry` being `Option`, so they are absent on
/// filtered, cached-fallback, or unregistered-namespace exports. `conditional`
/// (the thirteenth gateway field, on `?conditional=true` only) is lifted out
/// first by [`conditional::conditional_backup`], whose own list is
/// [`conditional::CONDITIONAL_BACKUP_FIELDS`].
///
/// `resource_counts` is *not* a gateway field: it is gitforgeops' own
/// file-mode anti-truncation seal (`apply::file_target`), allow-listed so a
/// round-trip through a locally exported document is not misread as an unknown
/// section.
///
/// Deliberately fail-closed: anything else stops full replace
/// (`ensure_restore_sections_supported`) rather than being silently dropped
/// from a `/restore` body that would then delete it. Update this list in step
/// with the companion, never by widening it to whatever a gateway happens to
/// send. The Edge Main Drift and lifecycle workflows compare it with Edge's
/// `BackupResponse` schema (`tests/unit/edge_main_openapi_tests.rs`).
pub const BACKUP_TOP_LEVEL_FIELDS: &[&str] = &[
    "version",
    "proxies",
    "consumers",
    "plugin_configs",
    "upstreams",
    "api_specs",
    "gateway_trust_bundles",
    "namespace_registry",
    "ferrum_version",
    "exported_at",
    "source",
    "counts",
    "resource_counts",
];

/// The full `BackupResponse` envelope.
#[derive(Clone, Default)]
pub struct BackupSnapshot {
    pub config: GatewayConfig,
    pub extras: BackupExtras,
    /// `X-Data-Source: cached` — the gateway served its in-memory snapshot
    /// because the config database was unavailable.
    pub cached: bool,
    pub ferrum_version: Option<String>,
    pub exported_at: Option<String>,
    pub source: Option<String>,
    /// Backup-provided count inventory. Validated against the decoded
    /// resource and extra sections before it is retained for import
    /// provenance.
    pub counts: Option<serde_json::Value>,
    /// File-mode anti-truncation seal, when importing a gitforgeops/ferrum
    /// flat document rather than an admin backup.
    pub resource_counts: Option<serde_json::Value>,
    /// Top-level sections not understood by this gitforgeops build. Import
    /// reports these explicitly instead of silently discarding future backup
    /// capabilities.
    pub unsupported_sections: Vec<String>,
    /// Count-seal disagreements found while decoding. Always empty under
    /// [`SealStrictness::Strict`] (the decode returns `Err` instead); under
    /// [`SealStrictness::Advisory`] this is what the caller warns about, and
    /// `counts` / `resource_counts` are `None`.
    pub seal_violations: Vec<String>,
    /// Fields inside a modeled nested structure of a resource (for example
    /// `retry.future_option` on a Proxy) that this build does not model.
    ///
    /// Unknown *top-level* resource fields survive in each resource's
    /// `#[serde(flatten)]` `extra` map; nested ones cannot, so the typed decode
    /// discards them. They are recorded here instead so import can refuse the
    /// source rather than publish a silently truncated resource tree, and apply
    /// refuses to rewrite the affected rows (the list is also carried on
    /// [`BackupExtras::unmodeled_nested_fields`]). Read-only live comparisons
    /// ignore it.
    pub unmodeled_nested_fields: Vec<UnmodeledNestedField>,
}

/// One unmodeled field found below the top level of a backup resource. Every
/// member comes from an untrusted document; sanitize before printing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmodeledNestedField {
    /// `Proxy`, `Consumer`, `Upstream` or `PluginConfig`, or the raw backup
    /// section name when the path could not be attributed to a resource.
    pub kind: String,
    pub namespace: String,
    pub id: String,
    /// Resource-relative path in the repository loader's notation, for
    /// example `.spec.targets[0].future_option`.
    pub path: String,
}

/// Most distinct offenders one unmodeled-nested-field diagnostic lists. A
/// crafted backup could otherwise turn one refusal into megabytes of output.
pub const MAX_LISTED_UNMODELED_NESTED_FIELDS: usize = 20;

/// Render the distinct offenders as sanitized
/// `Kind 'id' (namespace 'ns'): path` entries in a stable order, listing at
/// most [`MAX_LISTED_UNMODELED_NESTED_FIELDS`] followed by an
/// `…and N more` entry.
pub fn describe_unmodeled_nested_fields<'a>(
    fields: impl IntoIterator<Item = &'a UnmodeledNestedField>,
) -> Vec<String> {
    let offenders = fields
        .into_iter()
        .map(|field| {
            (
                field.kind.as_str(),
                field.namespace.as_str(),
                field.id.as_str(),
                field.path.as_str(),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut entries = offenders
        .iter()
        .take(MAX_LISTED_UNMODELED_NESTED_FIELDS)
        .map(|(kind, namespace, id, path)| {
            format!(
                "{} '{}' (namespace '{}'): {}",
                safe(kind),
                safe(id),
                safe(namespace),
                safe(path)
            )
        })
        .collect::<Vec<_>>();
    if offenders.len() > MAX_LISTED_UNMODELED_NESTED_FIELDS {
        entries.push(format!(
            "…and {} more",
            offenders.len() - MAX_LISTED_UNMODELED_NESTED_FIELDS
        ));
    }
    entries
}

impl BackupSnapshot {
    /// Validate wire identities before repository-oriented defaults can invent them.
    pub fn from_scoped_body(body: &str, namespace: &str) -> crate::error::Result<Self> {
        let value: serde_json::Value = serde_json::from_str(body).map_err(|_| {
            crate::error::Error::HttpClient("invalid backup response; details withheld".to_string())
        })?;
        for section in ["proxies", "consumers", "upstreams", "plugin_configs"] {
            if let Some(rows) = value.get(section).and_then(serde_json::Value::as_array) {
                for row in rows {
                    if row.get("namespace").and_then(serde_json::Value::as_str) != Some(namespace) {
                        // This response's credentials have not been admitted
                        // yet. Even its identifiers may reflect them, so no
                        // response-derived value is safe to quote here.
                        return Err(crate::error::Error::BackupNamespace(format!(
                            "namespace-scoped backup for {namespace:?} returned a {section} row \
                             with a missing or foreign namespace; refusing the snapshot \
                             (response identifiers withheld)"
                        )));
                    }
                }
            }
        }
        Self::from_value_with_strictness(value, SealStrictness::Advisory)
    }

    /// Parse a backup body. The four managed sections deserialize into the
    /// permissive `GatewayConfig`; the rest is picked out by key. Unknown
    /// future top-level sections are retained by name so full-replace can fail
    /// closed instead of silently deleting data it cannot carry through.
    pub fn from_body(body: &str) -> crate::error::Result<Self> {
        let value: serde_json::Value = serde_json::from_str(body).map_err(|_| {
            crate::error::Error::HttpClient("invalid backup response; details withheld".to_string())
        })?;
        // Live reads are advisory: see [`SealStrictness`]. Callers that turn a
        // backup into permanent repository state re-check
        // `seal_violations` and refuse.
        Self::from_value_with_strictness(value, SealStrictness::Advisory)
    }

    /// Parse an already-decoded JSON/YAML-compatible backup value with the
    /// import path's strict seal enforcement.
    pub fn from_value(value: serde_json::Value) -> crate::error::Result<Self> {
        Self::from_value_with_strictness(value, SealStrictness::Strict)
    }

    /// Parse an already-decoded JSON/YAML-compatible backup value. Shared by
    /// API and file import so both paths inventory the same opaque sections.
    pub fn from_value_with_strictness(
        mut value: serde_json::Value,
        strictness: SealStrictness,
    ) -> crate::error::Result<Self> {
        // Lift the non-`GatewayConfig` sections *out* of the document rather
        // than copying them out of it: a production `/backup` is megabytes of
        // JSON, and cloning the whole tree just to keep two keys doubled peak
        // memory for every namespace fetched. `GatewayConfig` ignores unknown
        // keys, so removing them changes nothing about what it deserializes.
        let mut extras = BackupExtras::default();
        let mut ferrum_version = None;
        let mut exported_at = None;
        let mut source = None;
        let mut counts = None;
        let mut resource_counts = None;
        let mut unsupported_sections = Vec::new();
        if let Some(map) = value.as_object_mut() {
            unsupported_sections = map
                .keys()
                .filter(|key| !BACKUP_TOP_LEVEL_FIELDS.contains(&key.as_str()))
                .cloned()
                .collect();
            unsupported_sections.sort();
            extras.unsupported_sections = unsupported_sections.clone();
            for key in &unsupported_sections {
                map.remove(key);
            }

            extras.api_specs = take_api_specs(map)?;
            extras.gateway_trust_bundles = take_trust_bundles(map)?;
            extras.namespace_registry = take_namespace_registry(map)?;
            ferrum_version = take_optional_string(map, "ferrum_version")?;
            exported_at = take_optional_string(map, "exported_at")?;
            source = take_optional_string(map, "source")?;
            // Integrity metadata is not part of GatewayConfig, but import
            // validates and inventories it rather than silently stripping it.
            counts = map.remove("counts");
            resource_counts = map.remove("resource_counts");
        }

        // `serde_ignored` reports every field the typed mirror skipped. Unknown
        // top-level sections were removed above and unknown top-level resource
        // fields land in each resource's flattened `extra` map, so what is
        // reported here is exactly the nested data the decode would lose.
        let mut ignored = Vec::new();
        let config: GatewayConfig = serde_ignored::deserialize(value, |path| {
            ignored.push(ignored_backup_field(&path));
        })
        .map_err(|_| {
            crate::error::Error::Config("invalid backup payload; details withheld".to_string())
        })?;
        // Live credentials are this run's secrets too: a later response or a
        // restore payload can carry them.
        crate::display::register_gateway_config(&config)?;
        crate::config::validate_unique_live_resource_keys(&config)?;
        let unmodeled_nested_fields: Vec<UnmodeledNestedField> = ignored
            .into_iter()
            .map(|field| field.attribute(&config))
            .collect();
        extras.unmodeled_nested_fields = unmodeled_nested_fields.clone();
        let mut seal_violations = Vec::new();
        counts = canonicalize_count_seal(
            "counts",
            counts.as_ref(),
            &config,
            &extras,
            true,
            &mut seal_violations,
        );
        resource_counts = canonicalize_count_seal(
            "resource_counts",
            resource_counts.as_ref(),
            &config,
            &extras,
            false,
            &mut seal_violations,
        );
        if matches!(strictness, SealStrictness::Strict) {
            if let Some(violation) = seal_violations.first() {
                return Err(crate::error::Error::Config(violation.clone()));
            }
        }

        Ok(Self {
            config,
            extras,
            cached: false,
            ferrum_version,
            exported_at,
            source,
            counts,
            resource_counts,
            unsupported_sections,
            seal_violations,
            unmodeled_nested_fields,
        })
    }

    /// One-line operator summary of every count-seal disagreement, or `None`
    /// when the seal agreed (or was absent).
    pub fn seal_violation_notice(&self) -> Option<String> {
        if self.seal_violations.is_empty() {
            return None;
        }
        Some(self.seal_violations.join("; "))
    }

    /// Refuse to use a potentially truncated live backup for a mutation.
    pub fn require_consistent_seal(&self, namespace: &str) -> crate::error::Result<()> {
        if let Some(notice) = self.seal_violation_notice() {
            return Err(crate::error::Error::Config(format!(
                "refusing to mutate namespace '{namespace}': the backup's count seal does not match the document it sealed ({notice}). The snapshot may be truncated; retry after the gateway returns a consistent backup"
            )));
        }
        Ok(())
    }
}

/// A field `serde_ignored` reported while decoding a backup, split into the
/// resource section, the resource's index in it, and the remaining path.
struct IgnoredBackupField {
    section: String,
    index: Option<usize>,
    path: String,
}

enum IgnoredPathSegment {
    Key(String),
    Index(usize),
}

fn ignored_path_segments(path: &serde_ignored::Path<'_>, segments: &mut Vec<IgnoredPathSegment>) {
    match path {
        serde_ignored::Path::Root => {}
        serde_ignored::Path::Seq { parent, index } => {
            ignored_path_segments(parent, segments);
            segments.push(IgnoredPathSegment::Index(*index));
        }
        serde_ignored::Path::Map { parent, key } => {
            ignored_path_segments(parent, segments);
            segments.push(IgnoredPathSegment::Key(key.clone()));
        }
        // `Option` / newtype traversal is a decoding detail, not part of the
        // document's shape.
        serde_ignored::Path::Some { parent }
        | serde_ignored::Path::NewtypeStruct { parent }
        | serde_ignored::Path::NewtypeVariant { parent } => {
            ignored_path_segments(parent, segments);
        }
    }
}

fn ignored_backup_field(path: &serde_ignored::Path<'_>) -> IgnoredBackupField {
    let mut segments = Vec::new();
    ignored_path_segments(path, &mut segments);
    let mut segments = segments.into_iter().peekable();
    let section = match segments.next() {
        Some(IgnoredPathSegment::Key(section)) => section,
        Some(IgnoredPathSegment::Index(index)) => index.to_string(),
        None => String::new(),
    };
    let index = match segments.peek() {
        Some(IgnoredPathSegment::Index(index)) => Some(*index),
        _ => None,
    };
    if index.is_some() {
        segments.next();
    }
    let mut rendered = String::from(if index.is_some() { ".spec" } else { "" });
    for segment in segments {
        match segment {
            IgnoredPathSegment::Key(key) => {
                rendered.push('.');
                rendered.push_str(&key);
            }
            IgnoredPathSegment::Index(index) => {
                rendered.push('[');
                rendered.push_str(&index.to_string());
                rendered.push(']');
            }
        }
    }
    IgnoredBackupField {
        section,
        index,
        path: rendered,
    }
}

impl IgnoredBackupField {
    /// Name the resource the field belongs to, using the decoded identity.
    fn attribute(self, config: &GatewayConfig) -> UnmodeledNestedField {
        let identity = self.index.and_then(|index| match self.section.as_str() {
            "proxies" => config
                .proxies
                .get(index)
                .map(|resource| ("Proxy", &resource.namespace, &resource.id)),
            "consumers" => config
                .consumers
                .get(index)
                .map(|resource| ("Consumer", &resource.namespace, &resource.id)),
            "upstreams" => config
                .upstreams
                .get(index)
                .map(|resource| ("Upstream", &resource.namespace, &resource.id)),
            "plugin_configs" => config
                .plugin_configs
                .get(index)
                .map(|resource| ("PluginConfig", &resource.namespace, &resource.id)),
            _ => None,
        });
        match identity {
            Some((kind, namespace, id)) => UnmodeledNestedField {
                kind: kind.to_string(),
                namespace: namespace.clone(),
                id: id.clone(),
                path: self.path,
            },
            None => UnmodeledNestedField {
                kind: self.section,
                namespace: String::new(),
                id: self
                    .index
                    .map(|index| format!("[{index}]"))
                    .unwrap_or_default(),
                path: self.path,
            },
        }
    }
}

/// Validate a count seal and retain only the numeric fields this build
/// understands. The source document is untrusted input: copying arbitrary
/// extra values from `counts` into the import manifest would create a covert
/// path for credential material to enter the otherwise non-secret resource
/// tree.
///
/// Disagreements are appended to `violations` rather than returned as errors,
/// and a seal with any disagreement is discarded (`None`) instead of being
/// half-retained. The caller decides what a violation means; see
/// [`SealStrictness`].
fn canonicalize_count_seal(
    section_name: &str,
    value: Option<&serde_json::Value>,
    config: &GatewayConfig,
    extras: &BackupExtras,
    include_backup_extras: bool,
    violations: &mut Vec<String>,
) -> Option<serde_json::Value> {
    let value = value?;
    let Some(object) = value.as_object() else {
        violations.push(format!(
            "invalid backup payload: top-level '{section_name}' must be an object"
        ));
        return None;
    };
    let before = violations.len();
    let mut canonical = serde_json::Map::new();

    for (key, actual) in [
        ("proxies", config.proxies.len()),
        ("consumers", config.consumers.len()),
        ("plugin_configs", config.plugin_configs.len()),
        ("upstreams", config.upstreams.len()),
    ] {
        // Ferrum Edge's file seal predates the upstream section and permits
        // `resource_counts.upstreams` to be omitted only when the decoded
        // document actually contains zero upstreams. Database backup `counts`
        // remains a complete four-kind seal.
        let omitted_zero_upstreams =
            section_name == "resource_counts" && key == "upstreams" && actual == 0;
        check_declared_count(
            section_name,
            object,
            key,
            actual,
            !omitted_zero_upstreams,
            violations,
        );
        canonical.insert(key.to_string(), serde_json::json!(actual));
    }
    if include_backup_extras {
        for (key, actual) in [
            ("api_specs", extras.api_spec_count()),
            ("gateway_trust_bundles", extras.trust_bundle_count()),
        ] {
            check_declared_count(section_name, object, key, actual, false, violations);
            if object.contains_key(key) {
                canonical.insert(key.to_string(), serde_json::json!(actual));
            }
        }
    }
    if violations.len() != before {
        return None;
    }
    Some(serde_json::Value::Object(canonical))
}

fn check_declared_count(
    section_name: &str,
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    actual: usize,
    required: bool,
    violations: &mut Vec<String>,
) {
    let Some(value) = object.get(key) else {
        if required {
            violations.push(format!(
                "invalid backup payload: top-level '{section_name}' is missing required count '{key}'"
            ));
        }
        return;
    };
    let Some(declared) = value.as_u64().and_then(|count| usize::try_from(count).ok()) else {
        violations.push(format!(
            "invalid backup payload: '{section_name}.{key}' must be a non-negative integer"
        ));
        return;
    };
    if declared != actual {
        violations.push(format!(
            "invalid backup payload: '{section_name}.{key}' declares {declared} but the document contains {actual}"
        ));
    }
}

/// Remove optional string metadata while rejecting a present malformed value.
fn take_optional_string(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> crate::error::Result<Option<String>> {
    match map.remove(key) {
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(serde_json::Value::Null) | None => Ok(None),
        Some(other) => Err(crate::error::Error::Config(format!(
            "invalid backup payload: top-level '{key}' must be a string when present, got {}",
            json_type_name(&other)
        ))),
    }
}

fn take_api_specs(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> crate::error::Result<Option<serde_json::Value>> {
    let Some(value) = map.remove("api_specs") else {
        return Ok(None);
    };
    let items = value.as_object().and_then(|section| section.get("items"));
    if !matches!(items, Some(serde_json::Value::Array(_))) {
        return Err(crate::error::Error::Config(format!(
            "invalid backup payload: top-level 'api_specs' must be an object containing an 'items' array, got {}",
            json_type_name(&value)
        )));
    }
    Ok(Some(value))
}

fn take_trust_bundles(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> crate::error::Result<Option<serde_json::Value>> {
    let Some(value) = map.remove("gateway_trust_bundles") else {
        return Ok(None);
    };
    if !value.is_array() {
        return Err(crate::error::Error::Config(format!(
            "invalid backup payload: top-level 'gateway_trust_bundles' must be an array, got {}",
            json_type_name(&value)
        )));
    }
    Ok(Some(value))
}

fn take_namespace_registry(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> crate::error::Result<Option<serde_json::Value>> {
    let Some(value) = map.remove("namespace_registry") else {
        return Ok(None);
    };
    let Some(section) = value.as_object() else {
        return Err(crate::error::Error::Config(format!(
            "invalid backup payload: top-level 'namespace_registry' must be an object, got {}",
            json_type_name(&value)
        )));
    };
    let valid_keys = section
        .keys()
        .all(|key| matches!(key.as_str(), "section_version" | "name" | "description"));
    let valid_version = section
        .get("section_version")
        .and_then(serde_json::Value::as_str)
        == Some("1");
    let valid_name = section
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|name| !name.is_empty());
    let valid_description = section.get("description").is_none_or(|desc| {
        desc.is_null()
            || desc
                .as_str()
                .is_some_and(|text| text.chars().count() <= 1024)
    });
    if !valid_keys || !valid_version || !valid_name || !valid_description {
        return Err(crate::error::Error::Config(
            "invalid backup payload: top-level 'namespace_registry' has an unsupported shape"
                .to_string(),
        ));
    }
    Ok(Some(value))
}

fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Build the `POST /restore` body.
///
/// `RestorePayload` has no `deny_unknown_fields`, so the serialized
/// `GatewayConfig` (including `version`, which the gateway validates against
/// `CURRENT_CONFIG_VERSION`) is accepted as-is. The backup-only sections are
/// spliced in as opaque values rather than being modeled on `GatewayConfig` —
/// that struct mirrors what this tool manages, and API specs are not it.
///
/// The `api_specs` section travels with the spec-owned rows the caller already
/// merged into `config`: the gateway validates the two halves against each
/// other and rejects either one on its own. An **empty** section is
/// deliberately dropped instead of forwarded — the gateway reads `items: []`
/// as an intentional wipe, whereas an absent section makes it count the
/// namespace's live specs and answer `409` if any exist, which is the only
/// guard against a spec created after our backup was taken.
pub fn build_restore_body(
    config: &GatewayConfig,
    extras: &BackupExtras,
    confirm_api_spec_deletion: bool,
) -> crate::error::Result<serde_json::Value> {
    let mut body = serde_json::to_value(config)?;
    if !body.is_object() {
        return Err(crate::error::Error::Config(
            "gateway config did not serialize as a JSON object".to_string(),
        ));
    }

    if !confirm_api_spec_deletion {
        if let Some(api_specs) = extras.api_specs.as_ref() {
            let items = api_specs
                .get("items")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| {
                    crate::error::Error::Config(
                        "refusing restore: `api_specs` is not an object with an `items` array"
                            .to_string(),
                    )
                })?;
            let carry = !items.is_empty();
            if let (true, Some(map)) = (carry, body.as_object_mut()) {
                map.insert("api_specs".to_string(), api_specs.clone());
            }
        }
    }
    // Trust roots have their own authoritative API and revision. Restore's
    // absent-section contract preserves the current live value, whereas
    // replaying the earlier backup value creates a lost-update race.
    Ok(body)
}

// --- Batch -------------------------------------------------------------------

/// `POST /batch` payload. Create-only, `additionalProperties: false`, so only
/// the four resource arrays are sent — no `version`, no backup metadata.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BatchCreate {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<Upstream>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<Consumer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<Proxy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub plugin_configs: Vec<PluginConfig>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub struct BatchCreated {
    pub proxies: usize,
    pub consumers: usize,
    pub plugin_configs: usize,
    pub upstreams: usize,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    created: BatchCreated,
}

impl BatchCreate {
    pub fn len(&self) -> usize {
        self.upstreams.len() + self.consumers.len() + self.proxies.len() + self.plugin_configs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Add every resource of `other`.
    pub(crate) fn absorb(&mut self, other: BatchCreate) {
        self.upstreams.extend(other.upstreams);
        self.consumers.extend(other.consumers);
        self.proxies.extend(other.proxies);
        self.plugin_configs.extend(other.plugin_configs);
    }

    pub fn counts(&self) -> BatchCreated {
        BatchCreated {
            proxies: self.proxies.len(),
            consumers: self.consumers.len(),
            plugin_configs: self.plugin_configs.len(),
            upstreams: self.upstreams.len(),
        }
    }
}

/// Split a batch so no single request exceeds the gateway's 1 MiB body cap.
///
/// Items are packed in dependency order (upstreams and consumers, then
/// plugin configs no proxy of this batch is tied to, then plugin/proxy
/// groups). A `global` config is such a plugin config: every proxy depends on
/// it, so no proxy may travel in a chunk before it. Associated proxies and plugin configs in this batch
/// stay in one transaction: scoped configs require their proxy to exist and
/// proxies require their referenced configs. Each chunk is still
/// all-or-nothing on its own; the caller reports partial progress if a later
/// chunk fails.
///
/// A single dependency group larger than the cap is emitted on its own — the
/// gateway will reject it with 413, which is a clearer diagnostic than a
/// silent drop.
///
/// Takes the batch **by value**: every resource ends up in exactly one chunk,
/// so moving them through costs nothing where borrowing forced a clone of the
/// entire payload (on top of the caller's clone out of `desired`).
pub fn split_batch(batch: BatchCreate, max_bytes: usize) -> crate::error::Result<Vec<BatchCreate>> {
    let budget = max_bytes.saturating_sub(BATCH_ENVELOPE_OVERHEAD).max(1);
    let mut chunks: Vec<BatchCreate> = Vec::new();
    let mut current = BatchCreate::default();
    let mut current_bytes = 0usize;

    for group in batch_dependency_groups(batch) {
        // Counting a complete envelope per group is conservative and keeps
        // the actual merged body below the cap whenever each group fits.
        let size = serde_json::to_vec(&group)?.len();
        if !current.is_empty() && current_bytes + size > budget {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.absorb(group);
        current_bytes += size;
    }

    if !current.is_empty() {
        chunks.push(current);
    }
    Ok(chunks)
}

/// Connected proxy/plugin create components must never cross a chunk boundary.
///
/// Groups without a proxy come before every group with one, so a proxy is never
/// created ahead of a `global` config that covers it.
///
/// Also used by incremental apply to withhold only the create groups whose
/// proxy depends on a PluginConfig that failed to write, so one blocked
/// group cannot prevent unrelated groups from reaching `POST /batch`.
pub(crate) fn batch_dependency_groups(mut batch: BatchCreate) -> Vec<BatchCreate> {
    fn root(parents: &mut [usize], mut index: usize) -> usize {
        while parents[index] != index {
            parents[index] = parents[parents[index]];
            index = parents[index];
        }
        index
    }

    // Stable component roots and payload order regardless of caller input.
    // Association order inside each proxy remains untouched.
    batch
        .upstreams
        .sort_by(|a, b| (&a.namespace, &a.id).cmp(&(&b.namespace, &b.id)));
    batch
        .consumers
        .sort_by(|a, b| (&a.namespace, &a.id).cmp(&(&b.namespace, &b.id)));
    batch
        .plugin_configs
        .sort_by(|a, b| (&a.namespace, &a.id).cmp(&(&b.namespace, &b.id)));
    batch
        .proxies
        .sort_by(|a, b| (&a.namespace, &a.id).cmp(&(&b.namespace, &b.id)));
    let mut groups = Vec::new();
    for upstream in batch.upstreams {
        groups.push(BatchCreate {
            upstreams: vec![upstream],
            ..Default::default()
        });
    }
    for consumer in batch.consumers {
        groups.push(BatchCreate {
            consumers: vec![consumer],
            ..Default::default()
        });
    }
    let plugin_count = batch.plugin_configs.len();
    let mut parents: Vec<_> = (0..plugin_count + batch.proxies.len()).collect();
    let plugins: std::collections::BTreeMap<_, _> = batch
        .plugin_configs
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.namespace.as_str(), p.id.as_str()), i))
        .collect();
    let proxies: std::collections::BTreeMap<_, _> = batch
        .proxies
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.namespace.as_str(), p.id.as_str()), plugin_count + i))
        .collect();
    let mut join = |a, b| {
        let a = root(&mut parents, a);
        let b = root(&mut parents, b);
        parents[b] = a;
    };
    for (i, proxy) in batch.proxies.iter().enumerate() {
        for association in &proxy.plugins {
            if let Some(&plugin) = plugins.get(&(
                proxy.namespace.as_str(),
                association.plugin_config_id.as_str(),
            )) {
                join(plugin, plugin_count + i);
            }
        }
    }
    for (i, plugin) in batch.plugin_configs.iter().enumerate() {
        if plugin.scope != crate::config::schema::PluginScope::Proxy {
            continue;
        }
        if let Some(proxy) = plugin
            .proxy_id
            .as_deref()
            .and_then(|id| proxies.get(&(plugin.namespace.as_str(), id)))
        {
            join(i, *proxy);
        }
    }
    let mut connected = std::collections::BTreeMap::<usize, BatchCreate>::new();
    for (i, plugin) in batch.plugin_configs.into_iter().enumerate() {
        connected
            .entry(root(&mut parents, i))
            .or_default()
            .plugin_configs
            .push(plugin);
    }
    for (i, proxy) in batch.proxies.into_iter().enumerate() {
        connected
            .entry(root(&mut parents, plugin_count + i))
            .or_default()
            .proxies
            .push(proxy);
    }
    let (with_proxies, plugins_only): (Vec<_>, Vec<_>) = connected
        .into_values()
        .partition(|group| !group.proxies.is_empty());
    groups.extend(plugins_only);
    groups.extend(with_proxies);
    groups
}

// --- Health ------------------------------------------------------------------

/// Authenticated `GET /health` projection. Only the fields gitforgeops acts on
/// are modeled; the endpoint returns considerably more.
///
/// Ferrum Edge answers in tiers, all of which deserialize here:
///
/// * **detailed** — an admin JWT the gateway accepts for detail. Carries
///   `mode` and `admin_writes_enabled`. Through Edge v0.9.15 every valid
///   admin JWT gets it, including one with an `ns` claim.
/// * **tenant** — Edge v0.9.16 and later, for a namespace-bounded token (one
///   carrying an `ns` claim). Carries `mode`, `admin_writes_enabled` and the
///   `namespace` serving block, and nothing fleet-wide.
/// * **minimal** — `status` and `ready` only: an unauthenticated probe, a
///   token the gateway did not accept for detail, or a namespace-bounded token
///   on a gateway without the tenant tier. `admin_writes_enabled` is absent,
///   so the write state is unknown; [`require_writes_enabled`] refuses it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HealthStatus {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub ready: Option<bool>,
    /// `cp`, `dp`, `database`, `file`, `mesh`, `node_agent`.
    #[serde(default)]
    pub mode: Option<String>,
    /// `false` ⇒ config-database mutations are refused right now.
    #[serde(default)]
    pub admin_writes_enabled: Option<bool>,
}

/// The HTTP status Ferrum Edge answers `/health` with while not ready.
const HEALTH_NOT_READY_STATUS: u16 = 503;

/// The `status` values Ferrum Edge documents for a not-ready `/health`
/// (HTTP 503, `ready: false`): `starting` before startup completes,
/// `unavailable` after a lost listener or dependency, `draining` once the
/// process is terminating, and `degraded` when a listener failure is
/// configured to withdraw readiness. `ok` is never sent with 503.
pub const NOT_READY_HEALTH_STATUSES: [&str; 4] =
    ["starting", "unavailable", "draining", "degraded"];

/// What `GET /health` answered with Ferrum Edge's health document: the
/// document itself and the HTTP status that carried it, a 2xx when the gateway
/// is ready or 503 when it is not.
#[derive(Debug, Clone)]
pub struct HealthProbe {
    pub http_status: u16,
    pub health: HealthStatus,
}

impl HealthProbe {
    /// `false` for Edge's 503 not-ready document.
    pub fn is_ready(&self) -> bool {
        is_success_status(self.http_status)
    }

    /// `status=<status>, ready=<ready>, HTTP <code>` for display. The status
    /// of a not-ready document is one of [`NOT_READY_HEALTH_STATUSES`]; a
    /// ready one's is peer text and is scrubbed.
    pub fn readiness(&self) -> String {
        format!(
            "status={}, ready={}, HTTP {}",
            crate::display::peer_text(self.health.status.as_deref().unwrap_or("unknown")),
            self.health
                .ready
                .map(|ready| ready.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.http_status,
        )
    }
}

/// The warnings `apply`'s advisory write preflight prints for a `/health`
/// answer that does not refuse writes: one for a gateway that is not ready,
/// and one for the minimal tier, whose write state is unknown. Empty for a
/// ready gateway that reports writes enabled.
pub fn health_preflight_warnings(probe: &HealthProbe, namespace_bounded: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if !probe.is_ready() {
        warnings.push(format!(
            "Warning: admin preflight GET /health reports the gateway is not ready ({}); \
             continuing, and the gateway enforces its own mutation controls.",
            probe.readiness()
        ));
    }
    // The minimal tier: the write state is unknown. The preflight stays
    // advisory, and the first refused write reports it.
    if probe.health.admin_writes_enabled.is_none() {
        warnings.push(format!(
            "Warning: admin preflight GET /health did not report admin_writes_enabled; \
             continuing. {}",
            health_tier_remedy(namespace_bounded)
        ));
    }
    warnings
}

/// Ferrum Edge's not-ready `/health` document, or `None` when the response
/// is not one.
///
/// Edge (v0.9.20 and later) serves every `/health` answer as
/// `application/json`, and its body is one of three tiers, each a JSON object
/// without duplicate keys whose `status` is one of
/// [`NOT_READY_HEALTH_STATUSES`] and whose `ready` is the boolean `false`:
///
/// * **minimal** — exactly `status` and `ready`;
/// * **tenant** — exactly those plus a string `mode`, a boolean
///   `admin_writes_enabled` and the `namespace` serving report;
/// * **detailed** — a string `mode`, a boolean `admin_writes_enabled`, an
///   RFC 3339 `timestamp`, the `namespace` serving report, the `fips`
///   metadata and the `cached_config` summary, among Edge's other
///   diagnostics, and never an `error` or `message` envelope key.
///
/// In both authenticated tiers `mode` is one of Edge's operating modes and
/// the `namespace` block's `serving_scope` is the one Edge derives from it.
///
/// Anything else — another media type, HTML, plain text, an error envelope,
/// a `null` or wrongly typed documented field, duplicate keys, or a body that
/// matches no tier — is not the gateway's health answer. The caller also
/// requires the bytes to have been valid UTF-8 ([`not_ready_health`]).
pub fn parse_not_ready_health(content_type: Option<&str>, body: &str) -> Option<HealthStatus> {
    if !content_type.is_some_and(is_json_media_type) {
        return None;
    }
    let value = conditional::parse_sensitive(body).ok()?;
    let object = value.as_object()?;
    let status = object.get("status")?.as_str()?;
    if !NOT_READY_HEALTH_STATUSES.contains(&status) {
        return None;
    }
    if object.get("ready")? != &serde_json::Value::Bool(false) {
        return None;
    }
    // `status` and `ready` are present, so two keys is exactly the minimal tier.
    if object.len() != 2 && !is_tenant_health(object) && !is_detailed_health(object) {
        return None;
    }
    serde_json::from_value::<HealthStatus>(value).ok()
}

/// [`parse_not_ready_health`] over a response that was a `503` with valid
/// UTF-8 bytes: a lossily repaired body is not Edge's document.
fn not_ready_health(resp: &RawResponse) -> Option<HealthStatus> {
    if resp.status != HEALTH_NOT_READY_STATUS || !resp.body_utf8 {
        return None;
    }
    parse_not_ready_health(resp.content_type.as_deref(), &resp.body)
}

/// The write state the tenant and detailed tiers carry.
fn has_health_write_state(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    object.get("mode").is_some_and(serde_json::Value::is_string)
        && object
            .get("admin_writes_enabled")
            .is_some_and(serde_json::Value::is_boolean)
}

/// The tenant tier: exactly `status`, `ready`, `mode`, `admin_writes_enabled`
/// and `namespace`.
fn is_tenant_health(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    object.len() == 5 && has_health_write_state(object) && has_mode_namespace(object, false)
}

/// The detailed tier as both Edge v0.9.20 and later build it: from `status`,
/// an RFC 3339 `timestamp` and `mode`, always adding `admin_writes_enabled`,
/// `fips`, `namespace` and `cached_config`, and never an error envelope.
/// The optional `database` block, when present, must be an object whose
/// `status` is `connected` or `disconnected`; the other optional diagnostics
/// are not inspected.
fn is_detailed_health(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    has_health_write_state(object)
        && object
            .get("timestamp")
            .and_then(serde_json::Value::as_str)
            .is_some_and(is_rfc3339)
        && has_mode_namespace(object, true)
        && object.get("fips").is_some_and(is_fips_metadata)
        && object.get("cached_config").is_some_and(is_cached_config)
        && object.get("database").is_none_or(is_database_health)
        && !object.contains_key("error")
        && !object.contains_key("message")
}

/// Edge's `database` block: an object whose required `status` is one of the
/// two labels the handler emits. Its other fields stay open.
fn is_database_health(value: &serde_json::Value) -> bool {
    value
        .get("status")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|status| matches!(status, "connected" | "disconnected"))
}

fn is_rfc3339(stamp: &str) -> bool {
    crate::timestamp::Timestamp::parse_rfc3339(stamp).is_ok()
}

/// The `serving_scope` Edge derives from its operating mode: a process with a
/// proxy data plane (`database`, `file`, `dp`, `mesh`) serves one namespace,
/// a control plane serves none itself, and a node agent has no data plane.
/// `None` for a mode Edge does not have.
fn serving_scope_for_mode(mode: &str) -> Option<&'static str> {
    match mode {
        "database" | "file" | "dp" | "mesh" => Some("single-namespace-data-plane"),
        "cp" => Some("control-plane"),
        "node_agent" => Some("no-data-plane"),
        _ => None,
    }
}

/// A `namespace` block consistent with the document's own `mode`.
fn has_mode_namespace(object: &serde_json::Map<String, serde_json::Value>, detailed: bool) -> bool {
    let Some(scope) = object
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .and_then(serving_scope_for_mode)
    else {
        return false;
    };
    object
        .get("namespace")
        .is_some_and(|block| is_namespace_serving_report(block, scope, detailed))
}

/// Edge's `fips` metadata: every documented field present with its type, the
/// three labels within their documented sets, and `certified` always `false`.
fn is_fips_metadata(value: &serde_json::Value) -> bool {
    let Some(fips) = value.as_object() else {
        return false;
    };
    let string = |key| fips.get(key).is_some_and(serde_json::Value::is_string);
    let boolean = |key| fips.get(key).is_some_and(serde_json::Value::is_boolean);
    let label = |key, allowed: &[&str]| {
        fips.get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|label| allowed.contains(&label))
    };
    label("mode", &["off", "enforce"])
        && boolean("enforcing")
        && boolean("build_capable")
        && label("build_profile", &["crypto-ring", "fips"])
        && label("provider", &["ring", "aws-lc-fips"])
        && boolean("module_self_test_passed")
        && boolean("provider_algorithms_approved")
        && fips.get("certified") == Some(&serde_json::Value::Bool(false))
        && string("boundary_documentation")
}

/// Edge's `cached_config` summary, in one of the two shapes its handler
/// emits: exactly `{"available": false}`, or `available: true` with exactly
/// an RFC 3339 `loaded_at` and non-negative integer `proxy_count` and
/// `consumer_count`.
fn is_cached_config(value: &serde_json::Value) -> bool {
    let Some(cached) = value.as_object() else {
        return false;
    };
    match cached.get("available") {
        Some(serde_json::Value::Bool(false)) => cached.len() == 1,
        Some(serde_json::Value::Bool(true)) => {
            let count = |key| {
                cached
                    .get(key)
                    .is_some_and(|count| count.as_u64().is_some())
            };
            cached.len() == 4
                && cached
                    .get("loaded_at")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(is_rfc3339)
                && count("proxy_count")
                && count("consumer_count")
        }
        _ => false,
    }
}

/// `application/json`, with or without parameters such as `charset`.
fn is_json_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
}

/// Edge's `NamespaceServingReport`, exactly as its one builder emits it:
/// `active`, `serving_scope` and `data_plane_single_namespace`, nothing else.
///
/// `serving_scope` must be `expected_scope`, the one the document's `mode`
/// implies ([`serving_scope_for_mode`]); `data_plane_single_namespace` is true
/// exactly for `single-namespace-data-plane`. `active` names the routed
/// namespace only on a single-namespace data plane, and is `null` otherwise.
/// The tenant tier may also null it on a data plane whose namespace the token
/// cannot address, so only the `detailed` tier requires it there.
fn is_namespace_serving_report(
    value: &serde_json::Value,
    expected_scope: &str,
    detailed: bool,
) -> bool {
    let Some(block) = value.as_object() else {
        return false;
    };
    if block.len() != 3 {
        return false;
    }
    if block
        .get("serving_scope")
        .and_then(serde_json::Value::as_str)
        != Some(expected_scope)
    {
        return false;
    }
    let single = expected_scope == "single-namespace-data-plane";
    if block.get("data_plane_single_namespace") != Some(&serde_json::Value::Bool(single)) {
        return false;
    }
    match block.get("active") {
        Some(serde_json::Value::String(_)) => single,
        Some(serde_json::Value::Null) => !(detailed && single),
        _ => false,
    }
}

/// A non-2xx `GET /health` that is not Edge's not-ready document, as an
/// `ApiError` carrying its HTTP status.
///
/// Not the shared mutation mapper: a `GET` changes nothing, so a body that
/// happens to carry `applied: false` must not become a mutation diagnosis. A
/// redirect keeps the shared redirect explanation, and a `403` with the admin
/// API's explicit read-only refusal is still
/// [`crate::error::Error::GatewayReadOnly`].
fn health_answer_error(
    status: u16,
    body: &str,
    location: Option<&str>,
    base: &str,
) -> crate::error::Error {
    if (300..=399).contains(&status) {
        return map_api_error_with_redirect_base(
            status,
            body,
            RequestKind::Read,
            location,
            Some(base),
        );
    }
    let parsed = ApiErrorBody::parse(body);
    // The admin API's explicit read-only refusal stops a run wherever it
    // appears, as the shared mapper treats it on every other admin call.
    if status == 403 && is_read_only_refusal(parsed.error.as_deref().unwrap_or(body)) {
        return crate::error::Error::GatewayReadOnly(
            "GET /health answered HTTP 403 with the admin API's read-only refusal (\"Admin API \
             is in read-only mode\": FERRUM_ADMIN_READ_ONLY, an unavailable config database, or \
             a file/dp/mesh/node_agent gateway), so the gateway will not accept config writes."
                .to_string(),
        );
    }
    let message = parsed
        .error
        .as_deref()
        .map(bounded_error_message)
        .unwrap_or_else(|| {
            format!(
                "the response is not Ferrum Edge's health document ({} bytes); its contents \
                 are withheld",
                body.len()
            )
        });
    crate::error::Error::ApiError { status, message }
}

/// Reason the gateway will refuse config writes, or `None` when it accepts
/// them. Runs before any mutation so an apply fails once, clearly, instead of
/// N times with a per-resource 403.
///
/// `admin_writes_enabled` is authoritative when present. Mode is a second
/// gate: file/dp/mesh/node_agent gateways are read-only unconditionally, and
/// older builds may not report the flag at all.
pub fn write_block_reason(health: &HealthStatus) -> Option<String> {
    if let Some(mode) = health.mode.as_deref() {
        let normalized = mode.to_ascii_lowercase();
        if READ_ONLY_MODES.contains(&normalized.as_str()) {
            return Some(format!(
                "gateway is running in `{}` mode, where the admin API never accepts config \
                 mutations. Point FERRUM_GATEWAY_URL at a database/cp-mode gateway, or switch \
                 FERRUM_GATEWAY_MODE=file and publish a config file instead.",
                crate::display::peer_text(mode)
            ));
        }
    }
    if health.admin_writes_enabled == Some(false) {
        return Some(format!(
            "GET /health reports admin_writes_enabled=false (status={}, mode={}). The admin API is \
             in read-only mode, its config database is unavailable, or the active failover pool \
             disallows writes.",
            crate::display::peer_text(health.status.as_deref().unwrap_or("unknown")),
            crate::display::peer_text(health.mode.as_deref().unwrap_or("unknown")),
        ));
    }
    None
}

/// Refuse unless `GET /health` positively reports that the gateway accepts
/// config writes.
///
/// For operations that must not start on an unknown write state: consumer
/// credential rotation publishes the new secret to the broker before its
/// gateway write, so it establishes a writable plane first. A plane that
/// refuses writes is [`crate::error::Error::GatewayReadOnly`]; a body without
/// `admin_writes_enabled` (the minimal tier, see [`HealthStatus`]) is
/// [`crate::error::Error::GatewayWriteStateUnknown`], whose remediation depends
/// on whether the token was `namespace_bounded`
/// ([`AdminClient::is_namespace_bounded`]).
pub fn require_writes_enabled(
    health: &HealthStatus,
    namespace_bounded: bool,
) -> crate::error::Result<()> {
    if let Some(reason) = write_block_reason(health) {
        return Err(crate::error::Error::GatewayReadOnly(reason));
    }
    if health.admin_writes_enabled == Some(true) {
        return Ok(());
    }
    Err(crate::error::Error::GatewayWriteStateUnknown(format!(
        "GET /health did not report admin_writes_enabled (status={}, mode={}), so whether the \
         gateway accepts config writes is unknown; nothing was written. {}",
        crate::display::peer_text(health.status.as_deref().unwrap_or("unknown")),
        crate::display::peer_text(health.mode.as_deref().unwrap_or("unknown")),
        health_tier_remedy(namespace_bounded),
    )))
}

/// What to do when `GET /health` answered with its minimal tier.
pub fn health_tier_remedy(namespace_bounded: bool) -> &'static str {
    if namespace_bounded {
        "The gateway served its minimal health tier to this run's namespace-scoped admin \
         token (it carries an `ns` claim). That has two causes. Either the gateway did not \
         accept the token: check that the signing secret, issuer, audience and role match the \
         gateway. Or the gateway accepted it but has no tenant tier: Ferrum Edge v0.9.15 and \
         earlier report the write state to an accepted token in the detailed tier, and Edge \
         v0.9.16 and later are to report it to a namespace-scoped token in the tenant tier; \
         upgrade the gateway to a release that serves the tenant health tier. Either way, do \
         not switch to a token without an `ns` claim. Run `gitforgeops doctor --scope \
         gateway` to tell the two apart."
    } else {
        "The gateway served its minimal health tier, which it serves when it does not accept \
         the admin token for detail. Run `gitforgeops doctor --scope gateway` and check that \
         the signing secret, issuer, audience and role match the gateway."
    }
}

// --- Cluster / convergence ---------------------------------------------------

/// `GET /cluster`, modeled loosely.
///
/// The endpoint returns one of three shapes (CP, DP, or an informational
/// `{mode, message}` for database/file gateways). Rather than a tagged enum
/// that breaks on an unknown `mode`, every field is optional and the union is
/// flattened: a shape this build has never seen still deserializes, and
/// [`convergence_summary`] just reports less.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClusterStatus {
    /// `cp` | `dp` | `database` | `file` | …
    #[serde(default)]
    pub mode: Option<String>,
    /// Set on the informational (non-CP/DP) shape.
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub connected_data_planes: Option<u64>,
    #[serde(default)]
    pub data_planes: Vec<ClusterNode>,
    #[serde(default)]
    pub connected_mesh_nodes: Option<u64>,
    #[serde(default)]
    pub mesh_nodes: Vec<ClusterNode>,
    /// DP mode: this node's view of its control plane.
    #[serde(default)]
    pub control_plane: Option<ControlPlaneStatus>,
}

/// A connected data-plane or mesh node as the CP reports it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClusterNode {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub connected_at: Option<String>,
    /// RFC 3339. When the CP last broadcast config to this node.
    #[serde(default)]
    pub last_sync_at: Option<String>,
    /// Not in the CP-mode schema today, but read if a build starts reporting
    /// per-node divergence — the warning is worth surfacing wherever it shows.
    #[serde(default)]
    pub config_diverged: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ControlPlaneStatus {
    #[serde(default)]
    pub url: Option<String>,
    /// `online` | `offline`.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub is_primary: Option<bool>,
    #[serde(default)]
    pub connected_since: Option<String>,
    #[serde(default)]
    pub last_config_received_at: Option<String>,
    /// Sticky: a non-empty ConfigSync delta was rejected and no authoritative
    /// snapshot has landed since.
    #[serde(default)]
    pub config_diverged: Option<bool>,
    #[serde(default)]
    pub config_diverged_since: Option<String>,
    #[serde(default)]
    pub config_divergence_recoveries_total: Option<u64>,
}

/// Text shown when `/cluster` could not be reached or parsed. Never a failure —
/// convergence is advisory, and a gateway that does not serve `/cluster` is
/// perfectly healthy.
pub const CONVERGENCE_UNAVAILABLE: &str = "convergence status unavailable";

/// Text shown when `/cluster` refused a namespace-bounded token. Ferrum Edge
/// v0.9.16 and later keep fleet-global routes from tokens carrying an `ns`
/// claim, so this is expected and, like every convergence line, advisory.
pub const CONVERGENCE_NAMESPACE_BOUNDED: &str = "convergence status unavailable: GET /cluster \
     is fleet-global, and the gateway does not serve it to this run's namespace-scoped admin \
     token";

impl ClusterStatus {
    /// Number of connected nodes, preferring the CP's own counters over the
    /// array lengths (they can disagree if a node disconnects mid-serialize).
    fn node_counts(&self) -> (u64, u64) {
        (
            self.connected_data_planes
                .unwrap_or(self.data_planes.len() as u64),
            self.connected_mesh_nodes
                .unwrap_or(self.mesh_nodes.len() as u64),
        )
    }

    fn nodes(&self) -> impl Iterator<Item = &ClusterNode> {
        self.data_planes.iter().chain(self.mesh_nodes.iter())
    }

    fn diverged(&self) -> bool {
        self.nodes().any(|n| n.config_diverged == Some(true))
            || self
                .control_plane
                .as_ref()
                .and_then(|cp| cp.config_diverged)
                == Some(true)
    }
}

/// Parse a `GET /cluster` body. Fields stay as the gateway sent them;
/// [`convergence_summary`] and doctor pass the ones they display through
/// [`crate::display::peer_text`].
pub fn parse_cluster_status(body: &str) -> crate::error::Result<ClusterStatus> {
    serde_json::from_str::<ClusterStatus>(body).map_err(|e| malformed_response("GET /cluster", &e))
}

/// One-line post-apply convergence report.
///
/// Pure, so the wording is unit-testable without a gateway. Callers hand it
/// whatever `/cluster` returned; anything the response does not carry is simply
/// left out of the line.
pub fn convergence_summary(status: &ClusterStatus) -> String {
    // Every interpolated field is peer text; decisions above read the raw
    // values, only this displayed copy is scrubbed.
    let peer = |value: Option<&str>, missing: &str| match value {
        Some(value) => crate::display::peer_text(value),
        None => missing.to_string(),
    };
    let mode = peer(status.mode.as_deref(), "unknown");

    if let Some(cp) = &status.control_plane {
        let mut line = format!(
            "convergence: mode={mode}, control plane {} is {}",
            peer(cp.url.as_deref(), "<unknown url>"),
            peer(cp.status.as_deref(), "unknown"),
        );
        if let Some(at) = &cp.last_config_received_at {
            line.push_str(&format!(
                "; last config received {}",
                crate::display::peer_text(at)
            ));
        }
        if cp.config_diverged == Some(true) {
            line.push_str(&format!(
                "; WARNING: config_diverged since {}",
                peer(cp.config_diverged_since.as_deref(), "unknown")
            ));
        }
        return line;
    }

    let (data_planes, mesh_nodes) = status.node_counts();
    if data_planes == 0 && mesh_nodes == 0 && status.control_plane.is_none() {
        // Database/file-mode gateways answer `{mode, message}` — there is no
        // cluster to converge, which is information, not a warning.
        return match status.message.as_deref() {
            Some(message) => format!(
                "convergence: mode={mode} ({})",
                crate::display::peer_text(message)
            ),
            None => format!("convergence: mode={mode}, no connected nodes reported"),
        };
    }

    let mut line = format!(
        "convergence: mode={mode}, {data_planes} data-plane node(s), {mesh_nodes} mesh node(s) connected"
    );
    match oldest_last_sync(status) {
        Some(oldest) => line.push_str(&format!(
            "; oldest last_sync_at {}",
            crate::display::peer_text(oldest)
        )),
        None => line.push_str("; no last_sync_at reported"),
    }
    if status.diverged() {
        line.push_str("; WARNING: at least one node reports config_diverged");
    }
    line
}

/// The least-recently-synced node's `last_sync_at`, echoed back in its original
/// spelling.
///
/// Ordering is done on the parsed instant rather than the raw string, so a node
/// reporting a non-UTC offset does not sort as if it were UTC. Values that do
/// not parse as RFC 3339 are ignored — the summary is advisory and a garbage
/// stamp should not become the headline.
fn oldest_last_sync(status: &ClusterStatus) -> Option<&str> {
    status
        .nodes()
        .filter_map(|n| {
            let raw = n.last_sync_at.as_deref()?;
            let parsed = crate::timestamp::Timestamp::parse_rfc3339(raw).ok()?;
            Some((parsed, raw))
        })
        .min_by_key(|(parsed, _)| *parsed)
        .map(|(_, raw)| raw)
}

// --- Path safety -------------------------------------------------------------

/// Longest resource id the gateway accepts in a path segment.
const MAX_RESOURCE_ID_LEN: usize = 254;

/// Characters that would let an id escape its path segment.
const PATH_UNSAFE_CHARS: [char; 5] = ['/', '\\', '?', '#', '%'];

/// Reject ids that cannot be safely interpolated into a URL path segment.
///
/// This is a **path-safety** check, deliberately *not* a re-implementation of
/// the server's id grammar (`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`). The two are not
/// the same job, and conflating them breaks reconciliation: a gateway can
/// hold resources whose ids predate the current grammar (or were created
/// through another client), and refusing to build a URL for them means the
/// repo can never delete or update them — the namespace stops converging, with
/// no way out short of hand-editing the database. Validating what the gateway
/// *would accept on create* is the gateway's job; ours is only to guarantee
/// the id lands in the segment we aimed it at.
///
/// So `~`, a leading `-`, `_` or `.`, and anything else the grammar happens to
/// exclude are all allowed through: the gateway will answer 400 or 404 for an
/// id it genuinely dislikes, which is the honest outcome. What is refused is
/// everything that changes *which* endpoint is addressed — the separators in
/// [`PATH_UNSAFE_CHARS`], the relative segments `.` and `..`, and any
/// non-printable or non-ASCII byte (which would otherwise be percent-encoded,
/// silently changing the id, or smuggle a control character into the request
/// line).
fn validate_resource_id_for_path(id: &str) -> crate::error::Result<()> {
    if id.is_empty() {
        return Err(crate::error::Error::Config(
            "resource id cannot be empty when used in API path".to_string(),
        ));
    }

    if id.chars().count() > MAX_RESOURCE_ID_LEN {
        return Err(crate::error::Error::Config(format!(
            "resource id exceeds the {MAX_RESOURCE_ID_LEN}-character limit: {id}",
        )));
    }

    if id == "." || id == ".." {
        return Err(crate::error::Error::Config(format!(
            "resource id contains unsafe characters for API path segment: {id} \
             (relative path segments would address a different endpoint)",
        )));
    }

    // `is_ascii_graphic` is 0x21..=0x7E: excludes control characters, DEL,
    // space, and every non-ASCII byte.
    let safe = id
        .chars()
        .all(|c| c.is_ascii_graphic() && !PATH_UNSAFE_CHARS.contains(&c));

    if !safe {
        return Err(crate::error::Error::Config(format!(
            "resource id contains unsafe characters for API path segment: {id} \
             (must be printable ASCII with no {})",
            PATH_UNSAFE_CHARS
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(" ")
        )));
    }

    Ok(())
}

async fn backoff_sleep(attempt: u32) {
    // Full-jitter backoff based on 500ms · 2^(attempt-1), capped at 8s.
    // Keep a small floor so retries never hammer a recovering gateway with an
    // immediate zero-delay retry.
    let exp = attempt.saturating_sub(1).min(4);
    let cap_ms = (500u64 * (1u64 << exp)).min(8_000);
    let delay_ms = rand::random_range(100..=cap_ms.max(100));
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
}

impl fmt::Debug for TaggedResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TaggedResource(<redacted>)")
    }
}

impl fmt::Debug for BackupExtras {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupExtras(<redacted>)")
    }
}

impl fmt::Debug for BackupSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupSnapshot(<redacted>)")
    }
}

impl fmt::Debug for RawResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawResponse(<redacted>)")
    }
}

impl fmt::Debug for ApiErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiErrorBody(<redacted>)")
    }
}

// The accept/reject matrix of a private helper, exercised without a gateway:
// the alternative is a network round-trip per id, which the suite forbids.
#[cfg(test)]
mod resource_id_path_tests {
    use super::validate_resource_id_for_path;

    #[test]
    fn resource_ids_are_validated_for_path_safety_not_server_grammar() {
        // The gateway's *create* grammar is `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`, but a
        // live gateway can hold ids that predate it or came from another client.
        // Refusing to build a URL for those makes them undeletable and the
        // namespace can never converge — so anything that stays inside its path
        // segment is allowed through and the gateway gets to have the last word.
        for id in [
            "proxy-01._~A",
            "proxy~01",
            "-leading-dash",
            ".leading-dot",
            "_leading",
            "UPPER_case.9",
            "a",
            &"a".repeat(254),
        ] {
            assert!(
                validate_resource_id_for_path(id).is_ok(),
                "{id:?} is path-safe and must be accepted"
            );
        }
    }

    #[test]
    fn resource_ids_that_escape_the_path_segment_are_rejected() {
        for id in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a?confirm=true",
            "a#frag",
            "a%2f",
            "has space",
            "tab\there",
            "null\0byte",
            "café",
        ] {
            let err = validate_resource_id_for_path(id);
            assert!(err.is_err(), "expected {id:?} to be rejected");
        }
    }
}

#[cfg(test)]
mod bounded_error_message_tests {
    use super::bounded_error_message;

    #[test]
    fn error_body_is_one_bounded_line() {
        let body = format!("line one\nforged: ok\r\n{}", "x".repeat(5000));
        let bounded = bounded_error_message(&body);
        assert!(!bounded.contains('\n'));
        assert!(!bounded.contains('\r'));
        assert!(bounded.chars().count() <= 512 + " …[truncated]".chars().count());
        assert!(bounded.ends_with("[truncated]"));
    }

    #[test]
    fn short_error_body_survives() {
        assert_eq!(bounded_error_message("nope: bad thing"), "nope: bad thing");
    }

    #[test]
    fn structured_gateway_errors_are_one_bounded_line() {
        let body = serde_json::json!({
            "error": format!("first line\nforged: ok\r\n{}", "x".repeat(5000)),
        })
        .to_string();
        let rendered = super::map_api_error(400, &body, super::RequestKind::Read).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(!rendered.contains('\r'), "{rendered}");
        assert!(rendered.contains("first line forged: ok"), "{rendered}");
        assert!(rendered.contains("[truncated]"), "{rendered}");
        assert!(!rendered.contains(&"x".repeat(600)), "{rendered}");
    }

    /// Serve one HTTP 403 with `body`, and return what `read_error_body`
    /// makes of it.
    async fn read_error_body_of(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let _ = socket.read(&mut request).await;
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            // The reader stops at its cap; the peer closing early is fine.
            let _ = socket.write_all(&body).await;
        });
        let resp = reqwest::Client::new()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();
        let message = super::read_error_body(resp).await;
        server.abort();
        message
    }

    #[tokio::test]
    async fn github_error_bodies_are_bounded_and_unstructured_ones_withheld() {
        // An oversized, unstructured body (which could reflect the bearer
        // token) is neither buffered whole nor excerpted.
        let mut huge = b"Authorization: Bearer synthetic-token ".to_vec();
        huge.resize(4 * 1024 * 1024, b'x');
        let withheld = read_error_body_of(huge).await;
        assert!(!withheld.contains("synthetic-token"), "{withheld}");
        assert!(withheld.contains("withheld"), "{withheld}");
        assert!(
            withheld.contains(&format!("{} bytes read", super::MAX_ERROR_BODY_BYTES)),
            "{withheld}"
        );

        // GitHub's structured `message` survives as one bounded line.
        let structured = serde_json::json!({
            "message": format!("Bad credentials\nforged: ok {}", "y".repeat(2000)),
        })
        .to_string();
        let message = read_error_body_of(structured.into_bytes()).await;
        assert!(
            message.starts_with("Bad credentials forged: ok"),
            "{message}"
        );
        assert!(!message.contains('\n'), "{message}");
        assert!(message.ends_with("[truncated]"), "{message}");
    }

    #[tokio::test]
    async fn reflected_resolved_secrets_are_scrubbed_from_displayed_errors() {
        // Registered for this test's thread only.
        crate::display::enable_display_scrubbing_on_this_thread();
        const SECRET: &str = "zq7-display-scrub-canary-91f3";
        crate::display::register_values("test", [SECRET]).unwrap();

        // Gateway: the structured `error` field echoes the value.
        let body = serde_json::json!({
            "error": format!("invalid plugin header value {SECRET} for x-api-key"),
        })
        .to_string();
        let rendered = super::map_api_error(400, &body, super::RequestKind::Read).to_string();
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(
            rendered.contains("invalid plugin header value [REDACTED] for x-api-key"),
            "{rendered}"
        );

        // GitHub: the structured `message` echoes it.
        let body = serde_json::json!({
            "message": format!("Validation Failed: {SECRET} is not allowed"),
        })
        .to_string();
        let message = read_error_body_of(body.into_bytes()).await;
        assert_eq!(message, "Validation Failed: [REDACTED] is not allowed");

        // A fragment that survives redaction withholds the peer text.
        let partial = &SECRET[..SECRET.len() - 1];
        let body = serde_json::json!({ "error": format!("bad value {partial}") }).to_string();
        let rendered = super::map_api_error(400, &body, super::RequestKind::Read).to_string();
        assert!(!rendered.contains(partial), "{rendered}");
        assert!(
            rendered.contains(crate::display::DISPLAY_WITHHELD),
            "{rendered}"
        );

        // The tool's own prose around a value is kept by the sink.
        let local = format!("refusing to materialize {SECRET}: rerun `gitforgeops apply` later");
        assert_eq!(
            crate::display::scrub_text(&local),
            "refusing to materialize [REDACTED]: rerun `gitforgeops apply` later"
        );
    }

    #[tokio::test]
    async fn hazardous_registered_values_withhold_peer_text() {
        crate::display::enable_display_scrubbing_on_this_thread();
        // Non-ASCII and multiline values can come back re-encoded
        // (`p\u00e4ss…`, a folded YAML scalar) past every needle.
        crate::display::register_values(
            "test",
            ["p\u{e4}ssw\u{f6}rd-zq7-123", "zq7-line-one\nzq7-line-two"],
        )
        .unwrap();
        for echoed in [
            r#"{"error":"bad password p\u00e4ssw\u00f6rd-zq7-123"}"#,
            r#"{"error":"bad value zq7-line-one\\nzq7-line-two"}"#,
        ] {
            let rendered = super::map_api_error(400, echoed, super::RequestKind::Read).to_string();
            assert!(!rendered.contains("rd-zq7-123"), "{rendered}");
            assert!(!rendered.contains("zq7-line"), "{rendered}");
            assert!(
                rendered.contains(crate::display::DISPLAY_WITHHELD),
                "{rendered}"
            );
        }
        let message = read_error_body_of(
            br#"{"message":"bad password p\u00e4ssw\u00f6rd-zq7-123"}"#.to_vec(),
        )
        .await;
        assert_eq!(message, crate::display::DISPLAY_WITHHELD);
    }

    /// A reading of both clocks `secs` seconds after `(wall, monotonic)`.
    fn clock_after(wall: i64, monotonic: std::time::Instant, secs: i64) -> super::ClockReading {
        super::ClockReading {
            wall: wall + secs,
            monotonic: monotonic + std::time::Duration::from_secs(secs.unsigned_abs()),
        }
    }

    /// The `exp` claim of an admin token.
    fn token_expiry(token: &str) -> i64 {
        use base64::Engine;
        let payload = token.split('.').nth(1).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        claims["exp"].as_i64().unwrap()
    }

    /// Issue #605: a client mints one admin token and reuses it for every
    /// request until it nears expiry, so a long run registers a handful of
    /// tokens with the display sink instead of one per request.
    #[test]
    fn one_admin_token_serves_every_request_until_it_nears_expiry() {
        crate::display::enable_display_scrubbing_on_this_thread();
        let env = crate::config::EnvConfig {
            gateway_url: Some("http://127.0.0.1:9".into()),
            admin_jwt_secret: Some("test-secret-must-be-32-chars-long".into()),
            admin_jwt_ttl_secs: 3600,
            ..Default::default()
        };
        let mut client = super::AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
        let first = client.token().unwrap();
        for path in ["/backup", "/consumers/c1", "/health"]
            .iter()
            .cycle()
            .take(1500)
        {
            client.authorized(path).unwrap();
            assert_eq!(client.token().unwrap(), first);
        }
        crate::display::registration_result().unwrap();
        assert_eq!(crate::display::scrub_text(&first), "[REDACTED]");

        // Driven by explicit clocks: reused until less than the refresh
        // margin is left, then replaced.
        let now = 4_000_000_000;
        let t0 = std::time::Instant::now();
        let at = |secs: i64| clock_after(now, t0, secs);
        let fresh = client.token_at(at(0)).unwrap();
        assert_ne!(fresh, first, "an expired token must be replaced");
        assert_eq!(client.token_at(at(1)).unwrap(), fresh);
        let refresh_after = 3600 - super::JWT_REFRESH_MARGIN_SECS;
        assert_eq!(client.token_at(at(refresh_after - 1)).unwrap(), fresh);
        let renewed = client.token_at(at(refresh_after)).unwrap();
        assert_ne!(renewed, fresh);
        // A wall clock that reads earlier than the token's `iat` never
        // reuses it, though the monotonic clock moved on.
        let mut back = at(refresh_after + 1);
        back.wall = now + refresh_after - 10;
        assert_ne!(client.token_at(back).unwrap(), renewed);
        // A short TTL refreshes at half its lifetime.
        let short = crate::config::EnvConfig {
            admin_jwt_ttl_secs: 60,
            ..env.clone()
        };
        let short = super::AdminClient::new_scoped(&short, ["ferrum"]).unwrap();
        let token = short.token_at(at(0)).unwrap();
        assert_eq!(short.token_at(at(29)).unwrap(), token);
        assert_ne!(short.token_at(at(30)).unwrap(), token);

        // A token minted for the old namespace scope is never sent again.
        let later = at(refresh_after + 2);
        let scoped = client.token_at(later).unwrap();
        client.set_namespace_scope(["ferrum", "team-alpha"]);
        assert_ne!(client.token_at(later).unwrap(), scoped);
        crate::display::registration_result().unwrap();
    }

    /// Review of #608: a wall clock set back after minting, but not back
    /// past `iat`, must not stretch a token's reuse past its real expiry.
    /// The monotonic clock still counts the time since the mint.
    #[test]
    fn a_wall_clock_set_back_above_iat_cannot_extend_token_reuse() {
        crate::display::enable_display_scrubbing_on_this_thread();
        let env = crate::config::EnvConfig {
            gateway_url: Some("http://127.0.0.1:9".into()),
            admin_jwt_secret: Some("test-secret-must-be-32-chars-long".into()),
            admin_jwt_ttl_secs: 3600,
            ..Default::default()
        };
        let client = super::AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
        let issued = 4_000_000_000;
        let t0 = std::time::Instant::now();
        let token = client.token_at(clock_after(issued, t0, 0)).unwrap();
        let reuse_for = 3600 - super::JWT_REFRESH_MARGIN_SECS;
        // Both clocks agree the token is still inside its reuse window.
        assert_eq!(
            client
                .token_at(clock_after(issued, t0, reuse_for - 1))
                .unwrap(),
            token
        );
        // 3,601 real seconds after the mint the gateway's clock is past
        // `exp`, but the local wall clock was set back 600 s and reads only
        // `iat + 3001`, inside the wall-clock window.
        let mut rolled_back = clock_after(issued, t0, 3601);
        rolled_back.wall = issued + 3001;
        assert!(rolled_back.wall < token_expiry(&token) - super::JWT_REFRESH_MARGIN_SECS);
        let renewed = client.token_at(rolled_back).unwrap();
        assert_ne!(renewed, token, "a token past its real expiry was reused");
        assert_eq!(token_expiry(&renewed), issued + 3001 + 3600);
        // The fresh token is reused from its own mint.
        let mut next = clock_after(issued, t0, 3602);
        next.wall = issued + 3002;
        assert_eq!(client.token_at(next).unwrap(), renewed);
        crate::display::registration_result().unwrap();
    }

    /// Review of #608: retry delays can outlast what the first attempt's
    /// token had left. Every attempt takes a token that is valid when it is
    /// sent. TTL 120 (margin 60): a token reused at age 59 has 61 s left,
    /// and three 30 s `Retry-After` delays would send it at age 149.
    #[tokio::test]
    async fn every_retry_attempt_carries_a_token_valid_when_it_is_sent() {
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        crate::display::enable_display_scrubbing_on_this_thread();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let env = crate::config::EnvConfig {
            gateway_url: Some(format!("http://{address}")),
            admin_jwt_secret: Some("test-secret-must-be-32-chars-long".into()),
            admin_jwt_ttl_secs: 120,
            gateway_max_retries: 3,
            ..Default::default()
        };
        let issued = 4_000_000_000;
        let t0 = std::time::Instant::now();
        // Seconds since `issued` on both clocks. The stub advances it by the
        // 30 s each `Retry-After` stands for, and answers `Retry-After: 0`
        // so the test does not wait.
        let elapsed = Arc::new(AtomicI64::new(0));
        let mut client = super::AdminClient::new_scoped(&env, ["ferrum"]).unwrap();
        let clock = Arc::clone(&elapsed);
        client.set_clock(Arc::new(move || {
            clock_after(issued, t0, clock.load(Ordering::SeqCst))
        }));
        let first = client.token().unwrap();
        elapsed.store(59, Ordering::SeqCst);

        let sent: Arc<Mutex<Vec<(String, i64)>>> = Arc::default();
        let server = {
            let elapsed = Arc::clone(&elapsed);
            let sent = Arc::clone(&sent);
            tokio::spawn(async move {
                for attempt in 1..=4 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = socket.read(&mut chunk).await.unwrap();
                        assert!(read > 0, "request ended early");
                        request.extend_from_slice(&chunk[..read]);
                    }
                    let request = String::from_utf8(request).unwrap();
                    let token = request
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("authorization")
                                .then(|| value.trim().strip_prefix("Bearer ").map(str::to_string))?
                        })
                        .unwrap();
                    let now = issued + elapsed.fetch_add(30, Ordering::SeqCst);
                    sent.lock().unwrap().push((token, now));
                    let response = if attempt < 4 {
                        let body = r#"{"error":"busy"}"#;
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nretry-after: 0\r\n\
                             content-type: application/json\r\ncontent-length: {}\r\n\
                             connection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
                            .to_string()
                    };
                    socket.write_all(response.as_bytes()).await.unwrap();
                    let _ = socket.shutdown().await;
                }
            })
        };

        client.get_cluster_body().await.unwrap();
        server.await.unwrap();
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 4, "one request and three retries");
        assert_eq!(
            sent[0].0, first,
            "the first attempt reuses the cached token"
        );
        for (token, now) in sent.iter() {
            let left = token_expiry(token) - now;
            assert!(
                left > 60,
                "a token with {left} s left was sent at {}",
                now - issued
            );
        }
        assert!(
            sent.iter().skip(1).any(|(token, _)| *token != first),
            "a retry reused the first attempt's token"
        );
        crate::display::registration_result().unwrap();
    }

    #[test]
    fn a_minted_admin_token_is_scrubbed_however_it_is_reflected() {
        crate::display::enable_display_scrubbing_on_this_thread();
        let client = super::AdminClient::new_scoped(
            &crate::config::EnvConfig {
                gateway_url: Some("http://127.0.0.1:9".into()),
                admin_jwt_secret: Some("test-secret-must-be-32-chars-long".into()),
                ..Default::default()
            },
            ["ferrum"],
        )
        .unwrap();
        let token = client.token().unwrap();
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(token.as_bytes());
        for (echoed, leaked) in [
            (format!("rejected token={token}"), token.clone()),
            // Glued to another word, so only the registered value catches it.
            (format!("rejected ref:x{token}"), token.clone()),
            // Re-encoded: neither the raw token nor a JWT-shaped word.
            (format!("rejected header {encoded}"), encoded.clone()),
        ] {
            let body = serde_json::json!({ "error": echoed });
            let rendered =
                super::map_api_error(401, &body.to_string(), super::RequestKind::Read).to_string();
            assert!(!rendered.contains(&leaked), "{rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
        // A fragment of the signature: no needle matches, so the scan
        // withholds the text.
        let signature = token.rsplit('.').next().unwrap();
        let fragment = &signature[2..signature.len() - 2];
        let body = serde_json::json!({ "error": format!("rejected sig {fragment}") });
        let rendered =
            super::map_api_error(401, &body.to_string(), super::RequestKind::Read).to_string();
        assert!(!rendered.contains(fragment), "{rendered}");
        assert!(
            rendered.contains(crate::display::DISPLAY_WITHHELD),
            "{rendered}"
        );
    }

    #[test]
    fn malformed_successful_responses_never_quote_their_contents() {
        const REFLECTED: &str = "eyJ-zq7-reflected-request-material";
        let health =
            serde_json::from_str::<super::HealthStatus>(&format!(r#"{{"ready":"{REFLECTED}"}}"#))
                .unwrap_err();
        let rendered = super::malformed_response("GET /health", &health).to_string();
        assert!(!rendered.contains(REFLECTED), "{rendered}");
        assert!(rendered.contains("GET /health"), "{rendered}");
        let cluster = super::parse_cluster_status(&format!(
            r#"{{"mode":"x","connected_data_planes":"{REFLECTED}"}}"#
        ))
        .unwrap_err();
        assert!(!cluster.to_string().contains(REFLECTED), "{cluster}");
        let namespaces =
            serde_json::from_str::<super::Page<String>>(&format!(r#"{{"data":"{REFLECTED}"}}"#))
                .unwrap_err();
        let rendered = super::malformed_response("GET /namespaces", &namespaces).to_string();
        assert!(!rendered.contains(REFLECTED), "{rendered}");
    }

    #[test]
    fn accepted_cluster_fields_stay_raw_and_are_scrubbed_where_displayed() {
        crate::display::enable_display_scrubbing_on_this_thread();
        const TOKEN: &str = "zq7-cluster-field-canary-31b9";
        crate::display::register_sent_token(TOKEN).unwrap();
        let with_control_plane = super::parse_cluster_status(&format!(
            r#"{{"mode":"database","control_plane":{{"url":"https://cp/{TOKEN}","status":"{TOKEN}",
                "last_config_received_at":"{TOKEN}"}}}}"#
        ))
        .unwrap();
        let with_message = super::parse_cluster_status(&format!(
            r#"{{"mode":"{TOKEN}","message":"echo {TOKEN}"}}"#
        ))
        .unwrap();
        for status in [&with_control_plane, &with_message] {
            let rendered = super::convergence_summary(status);
            assert!(!rendered.contains(TOKEN), "{rendered}");
            assert!(rendered.starts_with("convergence: mode="), "{rendered}");
        }
        // Parsed values are what the gateway sent: decisions read them raw.
        assert_eq!(with_message.mode.as_deref(), Some(TOKEN));
        assert_eq!(
            with_message.message.as_deref(),
            Some(&*format!("echo {TOKEN}"))
        );
    }

    /// The `/health` mode decides write safety; scrubbing it for display must
    /// never change that decision, even when a registered value is not
    /// safely scrubbable and every peer string is withheld.
    #[test]
    fn file_mode_refusal_holds_when_a_registered_value_cannot_be_scrubbed() {
        crate::display::enable_display_scrubbing_on_this_thread();
        // `#` makes the value a re-encoding hazard: peer text is withheld.
        crate::display::register_values("test", ["zq7-signing#key-value-0042"]).unwrap();
        assert_eq!(
            crate::display::peer_text("file"),
            crate::display::DISPLAY_WITHHELD
        );
        // A sparse read-only health response: no `admin_writes_enabled`.
        let health: super::HealthStatus =
            serde_json::from_str(r#"{"status":"ok","mode":"file"}"#).unwrap();
        assert_eq!(health.mode.as_deref(), Some("file"));
        let reason = super::write_block_reason(&health).expect("file mode must refuse writes");
        assert!(reason.contains("never accepts config"), "{reason}");
        assert!(matches!(
            super::require_writes_enabled(&health, false),
            Err(crate::error::Error::GatewayReadOnly(_))
        ));
    }

    #[test]
    fn scrubbing_memory_does_not_grow_with_the_number_of_words() {
        // Alternating word and separator characters: the worst case for a
        // tokenizer that keeps one entry per word.
        let text = "a ".repeat(4 * 1024 * 1024);
        let (redacted, peak) =
            crate::alloc_meter::peak_bytes(|| crate::display::redact_credential_shapes(&text));
        assert_eq!(redacted.len(), text.len());
        // The output string itself, and nothing proportional to word count.
        assert!(
            peak <= text.len() + 64 * 1024,
            "redacting {} bytes peaked at {peak} bytes",
            text.len()
        );

        // A peer's error text is scrubbed in a fixed window, whatever its size.
        let error = "a ".repeat(16 * 1024 * 1024);
        let (message, peak) =
            crate::alloc_meter::peak_bytes(|| super::bounded_error_message(&error));
        assert!(message.ends_with("[truncated]"), "{message}");
        assert!(
            peak <= 1024 * 1024,
            "a {}-byte error message peaked at {peak} bytes",
            error.len()
        );
    }

    #[test]
    fn every_displayed_peer_field_is_scrubbed() {
        crate::display::enable_display_scrubbing_on_this_thread();
        const SECRET: &str = "zq7-peer-field-canary-77d0";
        crate::display::register_values("test", [SECRET]).unwrap();
        let cases = [
            (
                200,
                super::RequestKind::Mutation,
                serde_json::json!({"error": "failed", "applied": false, "reason": SECRET}),
            ),
            (
                500,
                super::RequestKind::Restore,
                serde_json::json!({
                    "error": "failed", "rollback": "incomplete",
                    "restore_errors": [format!("row {SECRET}")],
                }),
            ),
            (
                409,
                super::RequestKind::Mutation,
                serde_json::json!({"error": "refused", "api_specs_at_risk": {"note": SECRET}}),
            ),
        ];
        for (status, kind, body) in cases {
            let error = super::map_api_error(status, &body.to_string(), kind);
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains(SECRET), "{rendered}");
        }
    }

    #[test]
    fn reflected_bearer_credentials_are_redacted_without_registration() {
        // Minted by the client (the admin JWT) or read from the environment
        // (GitHub tokens): caught by shape, not by a registry entry.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6cTcifQ.c2lnbmF0dXJlLXpxNw";
        let github = "ghs_zq7AAAABBBBCCCCDDDDEEEE";
        for (body, leaked) in [
            (
                serde_json::json!({ "error": format!("rejected Authorization: Bearer {jwt}") }),
                jwt,
            ),
            (
                serde_json::json!({ "error": format!("token {github} lacks scope") }),
                github,
            ),
            (
                serde_json::json!({ "error": "header was 'bearer opaque-zq7-token-value'" }),
                "opaque-zq7-token-value",
            ),
        ] {
            let rendered =
                super::map_api_error(401, &body.to_string(), super::RequestKind::Read).to_string();
            assert!(!rendered.contains(leaked), "{rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
        assert_eq!(
            crate::display::redact_credential_shapes("the bearer of bad news"),
            "the bearer [REDACTED] bad news"
        );
    }

    #[test]
    fn unstructured_gateway_bodies_are_withheld_not_excerpted() {
        // A reflected credential in an unparsed body must not survive into
        // the displayed error at any length.
        let error = super::map_api_error(
            400,
            "echo: authorization synthetic-secret plus a long tail of peer bytes",
            super::RequestKind::Read,
        );
        let rendered = error.to_string();
        assert!(!rendered.contains("synthetic-secret"), "{rendered}");
        assert!(rendered.contains("withheld"), "{rendered}");
    }
}
