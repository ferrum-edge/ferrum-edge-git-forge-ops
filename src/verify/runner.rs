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
/// timeout is the bound that matters.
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
    trust: Option<Vec<reqwest::Certificate>>,
    target: &url::Url,
) -> crate::error::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(check.timeout())
        .connect_timeout(Duration::from_secs(check.timeout_secs.min(10)))
        .redirect(reqwest::redirect::Policy::none());
    builder = if target.scheme() == "https" {
        builder.https_only(true)
    } else {
        builder.no_proxy()
    };

    if let Some(certificates) = trust {
        builder = builder.tls_built_in_root_certs(false);
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }

    builder
        .build()
        .map_err(|error| crate::error::Error::HttpClient(format!("verify client: {error}")))
}

/// The certificates of `FERRUM_GATEWAY_CA_CERT` (base64 of PEM).
fn parse_ca(ca_b64: &str) -> crate::error::Result<Vec<reqwest::Certificate>> {
    #[cfg(test)]
    tests::CA_PARSES.with(|parses| parses.set(parses.get() + 1));
    let ca_pem = base64::engine::general_purpose::STANDARD
        .decode(ca_b64)
        .map_err(|error| {
            crate::error::Error::HttpClient(format!("verify CA cert decode: {error}"))
        })?;
    reqwest::Certificate::from_pem_bundle(&ca_pem)
        .map_err(|error| crate::error::Error::HttpClient(format!("verify client: {error}")))
}

/// The CA of one check, or of one readiness sequence, parsed at most once.
///
/// It is parsed by the first attempt that needs it, so an unusable CA is
/// reported where it always was: after the target and the credential slots, on
/// the first attempt. A CA that cannot be parsed is not remembered, so each
/// readiness poll reports it.
///
/// Only the parsed certificates are kept, never a client. A client keeps
/// connections (a timed-out HTTP/2 request leaves its connection open) and TLS
/// sessions, and a resumed session skips the certificate. Every attempt must
/// open its own connection and verify the certificate it is shown; [`send_check`]
/// also relies on that to know that a connect error sent no request.
struct Trust<'a> {
    ca_cert: Option<&'a str>,
    parsed: Option<Vec<reqwest::Certificate>>,
}

impl<'a> Trust<'a> {
    fn new(ca_cert: Option<&'a str>) -> Self {
        Self {
            ca_cert,
            parsed: None,
        }
    }

    fn certificates(&mut self) -> crate::error::Result<Option<Vec<reqwest::Certificate>>> {
        let Some(ca_b64) = self.ca_cert else {
            return Ok(None);
        };
        if self.parsed.is_none() {
            self.parsed = Some(parse_ca(ca_b64)?);
        }
        Ok(self.parsed.clone())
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
    send_check(base_url, check, credentials, &mut Trust::new(ca_cert)).await
}

/// [`run_check`] with the CA to trust, which a readiness sequence shares
/// between its polls.
async fn send_check(
    base_url: &str,
    check: &SmokeCheck,
    credentials: &ProbeCredentials,
    trust: &mut Trust<'_>,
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
        let client = match trust
            .certificates()
            .and_then(|certificates| client(check, certificates, &target))
        {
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
                // Each attempt builds its own client, so there is no pooled
                // connection: a connect error means this request was never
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
    let mut trust = Trust::new(ca_cert);
    let mut polls = 0;
    let mut last_status = None;
    let mut last = String::from("no poll was sent");
    while tokio::time::Instant::now() < deadline {
        polls += 1;
        let poll = send_check(base_url, &check, &credentials, &mut trust);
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    thread_local! {
        /// CA parses on this thread. `#[tokio::test]` runs on one thread, so
        /// tests do not see each other's.
        pub(super) static CA_PARSES: Cell<usize> = const { Cell::new(0) };
    }

    fn parses_during(before: usize) -> usize {
        CA_PARSES.with(Cell::get) - before
    }

    /// A self-signed certificate; nothing is ever verified against it here.
    const CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
        MIIBiTCCAS+gAwIBAgIUXZlZpMZlK6UNdXhoxLNul6hS5gUwCgYIKoZIzj0EAwIw\n\
        GTEXMBUGA1UEAwwOdmVyaWZ5IHRlc3QgQ0EwIBcNMjYxMjI2MTQ0NTQ5WhgPMjEy\n\
        NjEyMDIxNDQ1NDlaMBkxFzAVBgNVBAMMDnZlcmlmeSB0ZXN0IENBMFkwEwYHKoZI\n\
        zj0CAQYIKoZIzj0DAQcDQgAE1YUbExWaycoeZuh/tH64EwpjljROrRPO8Mv2A9wM\n\
        t5rpUcBFwefhyUABNZtzL7s1vnzs49H5ZStCEPrc6YnJ1KNTMFEwHQYDVR0OBBYE\n\
        FPlltiQ9aZEaNs5VzJwgWUbOlLMPMB8GA1UdIwQYMBaAFPlltiQ9aZEaNs5VzJwg\n\
        WUbOlLMPMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhANXyd+p4\n\
        Vn60GHlF5J/bGYqLRX+DqJeMj9lhXSAOJzZ4AiBJXkuOwuM4ioczYDrTQCAiEq1E\n\
        N2sW2AN4lUDSINZpcw==\n\
        -----END CERTIFICATE-----\n";

    fn ca() -> String {
        base64::engine::general_purpose::STANDARD.encode(CA_PEM)
    }

    fn check(attempts: u32) -> SmokeCheck {
        serde_json::from_value(serde_json::json!({
            "name": "orders",
            "path": "/orders",
            "expect_status": 200,
            "timeout_secs": 5,
            "attempts": attempts,
            "retry_backoff_ms": 1,
        }))
        .expect("a check")
    }

    /// Accept and drop connections, so that every attempt fails after it has
    /// dialed. Returns the base URL and the number of connections accepted.
    fn dropping_endpoint() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind endpoint");
        let base = format!("https://{}", listener.local_addr().expect("address"));
        let dialed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&dialed);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        (base, dialed)
    }

    #[tokio::test]
    async fn the_attempts_of_a_check_share_one_parsed_ca_and_still_dial_each_time() {
        let (base, dialed) = dropping_endpoint();
        let ca = ca();
        let none = ProbeCredentials::none();
        let before = CA_PARSES.with(Cell::get);

        let result = run_check(&base, &check(3), &none, Some(&ca)).await;
        assert_eq!(result.outcome, Outcome::Unreachable, "{}", result.detail);
        assert_eq!(result.attempts, 3);
        assert_eq!(dialed.load(Ordering::SeqCst), 3);
        assert_eq!(parses_during(before), 1);

        // The next check is on its own.
        run_check(&base, &check(2), &none, Some(&ca)).await;
        assert_eq!(dialed.load(Ordering::SeqCst), 5);
        assert_eq!(parses_during(before), 2);
    }

    #[tokio::test]
    async fn an_unusable_ca_ends_a_check_on_its_first_attempt() {
        let (base, dialed) = dropping_endpoint();
        let none = ProbeCredentials::none();
        let result = run_check(&base, &check(3), &none, Some("not base64!")).await;
        assert_eq!(result.outcome, Outcome::Unreachable);
        assert_eq!(result.attempts, 1);
        assert!(
            result.detail.contains("verify CA cert decode"),
            "{}",
            result.detail
        );

        // A target the runner will not use is reported before the CA.
        let before = CA_PARSES.with(Cell::get);
        let result = run_check("http://example.com", &check(3), &none, Some("not base64!")).await;
        assert_eq!(result.attempts, 0);
        assert!(
            result.detail.contains("refused before sending"),
            "{}",
            result.detail
        );
        assert_eq!(parses_during(before), 0);
        assert_eq!(dialed.load(Ordering::SeqCst), 0);
    }
}
