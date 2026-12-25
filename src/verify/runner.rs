//! Issue the declared checks against a data-plane base URL.
//!
//! This talks to the *data plane*, not the admin API: the question is whether
//! a client can reach the route that was just deployed, which is a different
//! question from whether the admin API accepted the write. The two even have
//! different URLs, so `FERRUM_VERIFY_BASE_URL` is its own setting rather than
//! a reuse of `FERRUM_GATEWAY_URL`.
//!
//! Every attempt is bounded and every retry is counted, because a promotion
//! gate that can hang is a promotion gate that is never blocked — it is just
//! late, indefinitely. The whole run is bounded too: [`run`] holds it to the
//! checks' declared worst case (itself capped at load) plus a short grace, and
//! a check the deadline interrupts is reported as timed out, never passed.

use std::time::Duration;

use base64::Engine as _;

use super::{
    resolve_headers, CheckResult, EnvironmentChecks, Outcome, ProbeCredentials, ReadinessProbe,
    SmokeCheck, VerifyReport, MAX_ENVIRONMENT_VERIFY_BUDGET_SECS, VERIFY_DEADLINE_GRACE_SECS,
};

/// Build a client for one check. Each gets its own because the per-check
/// timeout is the bound that matters; [`Clients`] says how long one is kept.
///
/// There is deliberately **no** `danger_accept_invalid_certs` here, and it is
/// not an oversight that `FERRUM_TLS_NO_VERIFY` does not reach it. A check
/// that accepts any certificate has not verified TLS; it has verified that
/// *something* answered. A promotion gate that passes against an interceptor
/// is worse than no gate, because it is believed.
///
/// A data plane behind a private CA is supported the way the admin client
/// supports it: give the CA. `FERRUM_GATEWAY_CA_CERT` is already an
/// environment secret and already bound in the workflow, so this is a
/// configuration the operator has rather than a check they have to weaken.
///
/// Redirects are **not** followed. A check states the status the route must
/// answer with, so a `301` is an answer to compare, not an instruction. And
/// following one would re-send the declared headers — including a resolved
/// credential slot in an ordinary header such as `X-API-Key`, which reqwest
/// does not strip — to whatever host the `Location` names.
///
/// Transport mirrors the admin client: an `https://` target is held to HTTPS
/// in reqwest too, and a plaintext target — only ever a literal loopback IP,
/// see [`check_target`] — bypasses environment proxies, so an `HTTP_PROXY`
/// can neither read a check's credential in cleartext nor answer for the
/// origin and make the check pass.
fn client(
    check: &SmokeCheck,
    ca_cert: Option<&str>,
    target: &url::Url,
) -> crate::error::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(check.timeout())
        .connect_timeout(Duration::from_secs(check.timeout_secs.min(10)))
        .redirect(reqwest::redirect::Policy::none())
        // No connection outlives its request, so none is ever reused.
        .pool_max_idle_per_host(0);
    builder = if target.scheme() == "https" {
        builder.https_only(true)
    } else {
        builder.no_proxy()
    };

    if let Some(ca_b64) = ca_cert {
        let ca_pem = base64::engine::general_purpose::STANDARD
            .decode(ca_b64)
            .map_err(|error| {
                crate::error::Error::HttpClient(format!("verify CA cert decode: {error}"))
            })?;
        let certificate = reqwest::Certificate::from_pem(&ca_pem).map_err(|error| {
            crate::error::Error::HttpClient(format!("verify CA cert parse: {error}"))
        })?;
        builder = builder
            .add_root_certificate(certificate)
            .tls_built_in_root_certs(false);
    }

    builder
        .build()
        .map_err(|error| crate::error::Error::HttpClient(format!("verify client: {error}")))
}

/// Where [`send_check`] takes the client of each attempt from.
///
/// Every attempt opens its own connection whichever it is. A readiness poll
/// asks whether the route is reachable now, and the retry rule relies on a
/// connect error proving that nothing was sent.
enum Clients {
    /// A new client per attempt.
    PerAttempt,
    /// One client for every poll of one readiness sequence, whose check, trust
    /// and target never change. Built at the first poll that needs it, with
    /// connection pooling off. A later poll may resume the TLS session an
    /// earlier one verified; the checks that follow use their own clients and
    /// verify the certificate again. A client that cannot be built is not
    /// remembered, so each poll reports it.
    Readiness(Option<reqwest::Client>),
}

impl Clients {
    fn next(
        &mut self,
        check: &SmokeCheck,
        ca_cert: Option<&str>,
        target: &url::Url,
    ) -> crate::error::Result<reqwest::Client> {
        match self {
            Self::PerAttempt => client(check, ca_cert, target),
            Self::Readiness(Some(client)) => Ok(client.clone()),
            Self::Readiness(prepared) => {
                Ok(prepared.insert(client(check, ca_cert, target)?).clone())
            }
        }
    }
}

fn join(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

/// The URL a check may be sent to, decided at send time.
///
/// `FERRUM_VERIFY_BASE_URL` is already held to this at load
/// ([`crate::config::env::validate_verify_transport`]); checking again here,
/// on the exact URL the request uses, is the same defense in depth as the
/// admin client's `credential_target`: a check can carry a credential, so it
/// travels only over `https://`, or cleartext `http://` to a literal loopback
/// IP. A hostname never qualifies, `localhost` included. The refusal never
/// names the URL, which is an environment secret.
fn check_target(url: &str) -> Result<url::Url, String> {
    let refused = || {
        "refused before sending: a traffic check travels only over https://, or cleartext \
         http:// to a literal loopback IP (127.0.0.0/8 or [::1]), with no credentials \
         embedded in the URL; the data-plane URL is an environment secret and is withheld"
            .to_string()
    };
    use crate::config::env::{credential_transport, CredentialTransport};
    let parsed = url::Url::parse(url).map_err(|_| refused())?;
    // Embedded credentials and a refused transport get the same message.
    match credential_transport(&parsed) {
        CredentialTransport::Allowed => Ok(parsed),
        CredentialTransport::EmbeddedCredentials | CredentialTransport::Refused => Err(refused()),
    }
}

/// Run one check, retrying on an unreachable or timed-out attempt.
///
/// A *wrong status* is not retried: the gateway answered, and answering
/// differently later would mean the route is flapping, which is not a thing to
/// paper over with another attempt.
///
/// Nor is an ambiguous attempt of a request that is unsafe to replay. A
/// timeout, or a failure after the connection was established, says nothing
/// about whether the endpoint acted on the request; for a `POST`, a `PATCH` or
/// an extension method, sending it again could repeat the side effect and let
/// the second answer pass the check. Only a connection that was never
/// established — so carried no request — is retried for such a method, unless
/// the check declares `replay_safe`.
///
/// `credentials` is the projection of [`super::authorize_probe_slots`]
/// built, never the environment's bundle: like [`run`], a single check can
/// only resolve a slot that was authorized for verification.
pub async fn run_check(
    base_url: &str,
    check: &SmokeCheck,
    credentials: &ProbeCredentials,
    ca_cert: Option<&str>,
) -> CheckResult {
    send_check(
        base_url,
        check,
        credentials,
        ca_cert,
        &mut Clients::PerAttempt,
    )
    .await
}

/// [`run_check`] with the clients its attempts use.
async fn send_check(
    base_url: &str,
    check: &SmokeCheck,
    credentials: &ProbeCredentials,
    ca_cert: Option<&str>,
    clients: &mut Clients,
) -> CheckResult {
    let url = join(base_url, &check.path);
    let failed = |outcome: Outcome, attempts: u32, detail: String| CheckResult {
        name: check.name.clone(),
        method: check.method.clone(),
        path: check.path.clone(),
        expected_status: check.expect_status,
        actual_status: None,
        outcome,
        attempts,
        detail,
    };
    let target = match check_target(&url) {
        Ok(target) => target,
        Err(detail) => return failed(Outcome::Unreachable, 0, detail),
    };
    // Fail closed on a slot that is not in the bundle. Sending the request
    // without the credential would make a check that expects 401 pass for
    // entirely the wrong reason.
    let headers = match resolve_headers(&check.headers, credentials.values()) {
        Ok(headers) => headers,
        Err(errors) => {
            return failed(
                Outcome::Unreachable,
                0,
                format!(
                    "credential slot(s) not in the bundle or refused by admission: {}",
                    errors.join(", ")
                ),
            )
        }
    };
    let mut last = Outcome::Unreachable;
    let mut detail = String::from("no attempt was made");
    let mut attempts = 0;
    let mut replay_refused = false;

    for attempt in 0..check.attempts {
        attempts = attempt + 1;
        if attempt > 0 {
            tokio::time::sleep(check.backoff(attempt)).await;
        }
        let client = match clients.next(check, ca_cert, &target) {
            Ok(client) => client,
            Err(error) => return failed(Outcome::Unreachable, attempts, error.to_string()),
        };
        let method = match reqwest::Method::from_bytes(check.method.as_bytes()) {
            Ok(method) => method,
            Err(_) => {
                return failed(
                    Outcome::Unreachable,
                    attempts,
                    "method is not an HTTP method".to_string(),
                )
            }
        };
        let mut request = client.request(method, target.clone());
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        match request.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                // The body is deliberately never read: a failing route can
                // return anything, including a credential echoed back.
                return CheckResult {
                    name: check.name.clone(),
                    method: check.method.clone(),
                    path: check.path.clone(),
                    expected_status: check.expect_status,
                    actual_status: Some(status),
                    outcome: if status == check.expect_status {
                        Outcome::Passed
                    } else {
                        Outcome::Unexpected
                    },
                    attempts,
                    detail: format!("got {status}"),
                };
            }
            Err(error) => {
                if error.is_timeout() {
                    last = Outcome::TimedOut;
                    detail = format!("timed out after {}s", check.timeout_secs);
                } else {
                    last = Outcome::Unreachable;
                    // `reqwest`'s Display can carry the URL; the path is
                    // already reported and the base URL is an environment
                    // secret.
                    detail = if error.is_connect() {
                        "could not connect".to_string()
                    } else {
                        "request failed".to_string()
                    };
                }
                // No client keeps a connection, so there is no pooled one to
                // reuse: a connect error means this request was never
                // written. Anything later may have reached the endpoint.
                if !error.is_connect() && !check.replays_ambiguous_attempts() {
                    replay_refused = true;
                    break;
                }
            }
        }
    }

    let detail = if replay_refused {
        format!(
            "{detail} on attempt {attempts}; not retried, because {} is not idempotent and \
             the endpoint may already have applied it (declare `replay_safe: true` only if \
             a replay is harmless)",
            check.method
        )
    } else {
        format!("{detail} after {attempts} attempt(s)")
    };
    CheckResult {
        name: check.name.clone(),
        method: check.method.clone(),
        path: check.path.clone(),
        expected_status: check.expect_status,
        actual_status: None,
        outcome: last,
        attempts,
        detail,
    }
}

/// The outer deadline for `checks`: their declared worst case, never more
/// than [`MAX_ENVIRONMENT_VERIFY_BUDGET_SECS`], plus
/// [`VERIFY_DEADLINE_GRACE_SECS`].
pub fn deadline_budget(checks: &EnvironmentChecks) -> Duration {
    let cap = Duration::from_secs(MAX_ENVIRONMENT_VERIFY_BUDGET_SECS);
    let grace = Duration::from_secs(VERIFY_DEADLINE_GRACE_SECS);
    checks.worst_case_budget().min(cap).saturating_add(grace)
}

/// Run every check, one after another, within [`deadline_budget`].
///
/// `credentials` is the projection of [`super::authorize_probe_slots`]
/// built, never the environment's bundle: a check can only resolve a slot
/// that was authorized for verification.
pub async fn run(
    environment: &str,
    base_url: &str,
    checks: &EnvironmentChecks,
    credentials: &ProbeCredentials,
    ca_cert: Option<&str>,
) -> VerifyReport {
    run_within(
        environment,
        base_url,
        checks,
        credentials,
        ca_cert,
        deadline_budget(checks),
    )
    .await
}

/// [`run`] with an explicit outer deadline.
///
/// A check still running when `budget` elapses is abandoned and reported as
/// [`Outcome::TimedOut`]; a check not yet started is not sent at all and is
/// reported the same way. Either fails the verification.
pub async fn run_within(
    environment: &str,
    base_url: &str,
    checks: &EnvironmentChecks,
    credentials: &ProbeCredentials,
    ca_cert: Option<&str>,
    budget: Duration,
) -> VerifyReport {
    let deadline = tokio::time::Instant::now() + budget;
    let mut results = Vec::with_capacity(checks.checks.len());
    let readiness = match &checks.readiness {
        Some(probe) => Some(wait_until_ready(base_url, probe, ca_cert, deadline).await),
        None => None,
    };
    if let Some(readiness) = readiness.as_ref().filter(|result| !result.outcome.passed()) {
        // The data plane is not serving the revision yet (or the probe could
        // not be sent). A check sent now would report that as a wrong status
        // on a route that is merely late; none is sent.
        for check in &checks.checks {
            results.push(CheckResult {
                name: check.name.clone(),
                method: check.method.clone(),
                path: check.path.clone(),
                expected_status: check.expect_status,
                actual_status: None,
                outcome: Outcome::NotReady,
                attempts: 0,
                detail: format!(
                    "not run: the readiness probe did not pass ({})",
                    readiness.outcome.label()
                ),
            });
        }
        return VerifyReport {
            environment: environment.to_string(),
            readiness: Some(readiness.clone()),
            results,
        };
    }
    for check in &checks.checks {
        // Checked before starting, so a check is never begun (and a request
        // never sent) after the deadline.
        if tokio::time::Instant::now() >= deadline {
            results.push(deadline_result(
                check,
                format!(
                    "not run: the {}s verification deadline had already elapsed",
                    budget.as_secs()
                ),
            ));
            continue;
        }
        let attempt = run_check(base_url, check, credentials, ca_cert);
        match tokio::time::timeout_at(deadline, attempt).await {
            Ok(result) => results.push(result),
            Err(_) => results.push(deadline_result(
                check,
                format!(
                    "interrupted: the {}s verification deadline elapsed before the check finished",
                    budget.as_secs()
                ),
            )),
        }
    }
    VerifyReport {
        environment: environment.to_string(),
        readiness,
        results,
    }
}

/// Poll `probe` until it answers its expected status, for at most its
/// `within_secs` and never past `outer_deadline`.
///
/// Unlike a check, any answer other than the expected status — typically the
/// `404` of a data plane that has not polled the control plane yet — and any
/// failed attempt is tried again after `interval_ms`. Each poll is a
/// single-attempt check over a new connection, so transport rules, reserved
/// headers and redirect handling are the checks' own. A poll refused before it
/// was sent (a transport the runner will not use) cannot improve by waiting and
/// ends the wait at once.
///
/// Passing reports [`Outcome::Passed`]; running out of time reports
/// [`Outcome::NotReady`] with the last answer seen.
pub async fn wait_until_ready(
    base_url: &str,
    probe: &ReadinessProbe,
    ca_cert: Option<&str>,
    outer_deadline: tokio::time::Instant,
) -> CheckResult {
    let check = probe.as_check();
    let started = tokio::time::Instant::now();
    let deadline = (started + probe.within()).min(outer_deadline);
    let credentials = ProbeCredentials::none();
    let mut clients = Clients::Readiness(None);
    let mut polls = 0;
    let mut last_status = None;
    let mut last = String::from("no poll was sent");
    while tokio::time::Instant::now() < deadline {
        polls += 1;
        let poll = send_check(base_url, &check, &credentials, ca_cert, &mut clients);
        match tokio::time::timeout_at(deadline, poll).await {
            Ok(result) if result.outcome.passed() => {
                return CheckResult {
                    attempts: polls,
                    detail: format!(
                        "{} after {polls} poll(s) in {:.1}s",
                        result.detail,
                        started.elapsed().as_secs_f64()
                    ),
                    ..result
                };
            }
            Ok(result) if result.attempts == 0 => {
                return CheckResult {
                    attempts: polls,
                    ..result
                };
            }
            Ok(result) => {
                last_status = result.actual_status;
                last = result.detail;
            }
            Err(_) => {
                last_status = None;
                last = "the last poll was still waiting at the deadline".to_string();
            }
        }
        let next = (tokio::time::Instant::now() + probe.interval()).min(deadline);
        tokio::time::sleep_until(next).await;
    }
    CheckResult {
        name: check.name,
        method: check.method,
        path: check.path,
        expected_status: check.expect_status,
        actual_status: last_status,
        outcome: Outcome::NotReady,
        attempts: polls,
        detail: format!(
            "not served within {}s after {polls} poll(s) (last: {last}); the data plane has \
             not picked up this revision, or the readiness route is wrong",
            probe.within_secs
        ),
    }
}

fn deadline_result(check: &SmokeCheck, detail: String) -> CheckResult {
    CheckResult {
        name: check.name.clone(),
        method: check.method.clone(),
        path: check.path.clone(),
        expected_status: check.expect_status,
        actual_status: None,
        outcome: Outcome::TimedOut,
        attempts: 0,
        detail,
    }
}
