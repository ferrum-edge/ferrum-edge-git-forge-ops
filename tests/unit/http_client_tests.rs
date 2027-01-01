use base64::Engine as _;
use gitforgeops::config::env::{ApplyStrategy, EnvConfig, GatewayMode};
use gitforgeops::config::schema::{GatewayConfig, Proxy, Upstream};
use gitforgeops::http_client::convergence_summary;
use gitforgeops::http_client::{
    build_restore_body, classify_retry, is_read_only_refusal, map_api_error, merge_pages,
    next_page_offset, split_batch, write_block_reason, AdminClient, ApiErrorBody, BackupExtras,
    BackupSnapshot, BatchCreate, ClusterStatus, DeleteOutcome, ExportEndpoint, HealthStatus,
    RequestKind, RetryDecision, BATCH_MAX_BODY_BYTES,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;

fn base_env() -> EnvConfig {
    EnvConfig {
        gateway_url: Some("https://gateway.example:9000".to_string()),
        admin_jwt_secret: Some("test-secret-must-be-32-chars-long".to_string()),
        gateway_mode: GatewayMode::Api,
        apply_strategy: ApplyStrategy::Incremental,
        ..EnvConfig::default()
    }
}

#[test]
fn admin_client_rejects_client_cert_without_key() {
    let mut env = base_env();
    env.client_cert = Some("dummy".to_string());
    env.client_key = None;

    let err = match AdminClient::new_scoped(&env, TEST_NAMESPACES) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(
        err.contains("FERRUM_GATEWAY_CLIENT_KEY"),
        "expected missing-key error, got: {err}"
    );
}

#[test]
fn admin_client_rejects_client_key_without_cert() {
    let mut env = base_env();
    env.client_cert = None;
    env.client_key = Some("dummy".to_string());

    let err = match AdminClient::new_scoped(&env, TEST_NAMESPACES) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(
        err.contains("FERRUM_GATEWAY_CLIENT_CERT"),
        "expected missing-cert error, got: {err}"
    );
}

#[test]
fn admin_client_rejects_short_jwt_secret() {
    let mut env = base_env();
    env.admin_jwt_secret = Some("too-short".to_string());

    let err = match AdminClient::new_scoped(&env, TEST_NAMESPACES) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(
        err.contains("at least 32 characters"),
        "expected short-secret error, got: {err}"
    );
}

/// The gateway measures its minimum over the exact secret bytes, so padding
/// counts toward the length and a short core padded out to 32 bytes is kept
/// whole rather than being rejected after a trim.
#[test]
fn admin_client_measures_jwt_secret_length_over_exact_bytes() {
    let mut env = base_env();
    env.admin_jwt_secret = Some("  short-core-padded-to-32-bytes  ".to_string());
    AdminClient::new_scoped(&env, TEST_NAMESPACES)
        .expect("a 33-byte secret meets the minimum even with padding");

    env.admin_jwt_secret = Some("  too-short  ".to_string());
    let err = match AdminClient::new_scoped(&env, TEST_NAMESPACES) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(
        err.contains("at least 32 characters"),
        "expected short-secret error, got: {err}"
    );
}

#[test]
fn admin_client_builds_without_mtls() {
    let env = base_env();
    AdminClient::new_scoped(&env, TEST_NAMESPACES).expect("client should build without mTLS");
}

/// Minimal DER/PEM generator for an ephemeral self-signed Ed25519 X.509 v3
/// certificate and matching PKCS#8 private key, so tests never commit static
/// private key material.
fn ephemeral_mtls_pem_pair() -> (String, String) {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + content.len());
        out.push(tag);
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .expect("generate ephemeral Ed25519 key");
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519 key");

    // AlgorithmIdentifier for id-Ed25519 (OID 1.3.101.112).
    let ed25519_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
    // CN=test-client
    let cn_attr = der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0c, b"test-client"),
    ]);
    let name = der_seq(&[der_tlv(0x31, &cn_attr)]);
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let spki = der_seq(&[
        ed25519_alg.clone(),
        der_bit_string(key_pair.public_key().as_ref()),
    ]);
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[0x02])), // v3
        der_tlv(0x02, &[0x01]),                 // serialNumber = 1
        ed25519_alg.clone(),                    // signature algorithm
        name.clone(),                           // issuer
        validity,                               // validity
        name,                                   // subject
        spki,                                   // subjectPublicKeyInfo
    ]);
    let signature = key_pair.sign(&tbs);
    let cert_der = der_seq(&[tbs, ed25519_alg, der_bit_string(signature.as_ref())]);

    let wrap_pem = |label: &str, der: &[u8]| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    };
    (
        wrap_pem("CERTIFICATE", &cert_der),
        wrap_pem("PRIVATE KEY", pkcs8.as_ref()),
    )
}

#[test]
fn admin_client_mtls_handles_cert_without_trailing_newline() {
    // Issue #824: a decoded client certificate lacking a trailing `\n` must
    // not fuse `-----END CERTIFICATE-----` and `-----BEGIN PRIVATE KEY-----`
    // onto one line and break rustls PEM identity parsing.
    let (cert_with_nl, key_with_nl) = ephemeral_mtls_pem_pair();
    let cert_no_nl = cert_with_nl.trim_end_matches('\n');
    let key_no_nl = key_with_nl.trim_end_matches('\n');

    for (label, cert, key) in [
        ("cert without newline", cert_no_nl, key_with_nl.as_str()),
        ("both without newline", cert_no_nl, key_no_nl),
        (
            "both with newline",
            cert_with_nl.as_str(),
            key_with_nl.as_str(),
        ),
    ] {
        let mut env = base_env();
        env.client_cert = Some(base64::engine::general_purpose::STANDARD.encode(cert));
        env.client_key = Some(base64::engine::general_purpose::STANDARD.encode(key));
        AdminClient::new_scoped(&env, TEST_NAMESPACES)
            .unwrap_or_else(|e| panic!("mTLS client should build ({label}): {e}"));
    }
}

/// Run `test`, the caller's own path, alone in a child process that inherits no
/// proxy variable or setting and sees `env` instead: both are process-global.
/// True in the child, which runs the body; false in the parent once it passed.
pub(super) fn in_isolated_child(test: &str, env: &[(&str, &str)]) -> bool {
    const CHILD: &str = "GITFORGEOPS_ISOLATED_TEST";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", test]).env_clear();
    for name in ["PATH", "HOME", "TMPDIR", "LLVM_PROFILE_FILE"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let output = command
        .env(CHILD, "1")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// `FERRUM_GATEWAY_CA_CERT` makes a private gateway certificate acceptable, and
/// only that one: another private certificate stays refused, and a value that
/// is not a certificate is an error or trusts nothing. (That the public roots
/// are dropped too cannot be shown here: it takes a publicly trusted key.)
#[tokio::test]
async fn the_configured_gateway_ca_admits_only_its_own_private_certificate() {
    use super::promotion_tests::{replica, serve_replicas};
    use gitforgeops::error::Error;

    if !in_isolated_child(
        "unit::http_client_tests::the_configured_gateway_ca_admits_only_its_own_private_certificate",
        &[],
    ) {
        return;
    }
    let tickets = rustls::crypto::ring::Ticketer::new().unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let (pinned, trusted) = replica(&tickets);
    let (_, untrusted) = replica(&tickets);
    let pem = |der: &[u8]| {
        let body = encode(der);
        encode(
            format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n").as_bytes(),
        )
    };
    let ca = pem(&pinned);
    let no_certificate = encode(b"valid base64, but no certificate");
    let env = |url: String, ca: Option<&str>| EnvConfig {
        gateway_url: Some(url),
        gateway_max_retries: 0,
        ca_cert: ca.map(str::to_string),
        ..base_env()
    };
    let health = |config, ca| {
        let env = env(serve_replicas(vec![(config, 401)]), ca);
        async move {
            AdminClient::new_scoped(&env, TEST_NAMESPACES)
                .expect("client builds")
                .get_health()
                .await
                .expect_err("the stub never answers ready")
        }
    };

    // Only a completed handshake can deliver the stub's 401.
    let answered = health(Arc::clone(&trusted), Some(ca.as_str())).await;
    assert!(
        matches!(answered, Error::ApiError { status: 401, .. }),
        "{answered}"
    );
    for (case, config, ca) in [
        ("another certificate", untrusted, Some(ca.as_str())),
        ("no pinned CA", Arc::clone(&trusted), None),
        ("no certificate in the CA", trusted, Some(&no_certificate)),
    ] {
        let refused = health(config, ca).await;
        assert!(matches!(refused, Error::HttpClient(_)), "{case}: {refused}");
    }

    for (ca, reason) in [
        ("not base64!".to_string(), "CA cert decode"),
        (
            pem(b"not a certificate"),
            "building the gateway HTTP client",
        ),
    ] {
        let malformed = env("https://gateway.example:9000".into(), Some(&ca));
        let error = AdminClient::new_scoped(&malformed, TEST_NAMESPACES)
            .err()
            .expect("a malformed CA is refused")
            .to_string();
        assert!(error.contains(reason), "{error}");
    }
}

#[tokio::test]
async fn admin_client_honors_the_configured_request_timeout() {
    // A gateway that accepts the request and never answers: only the
    // configured request timeout (1s here, 60s by default) ends the call.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        // Parked in the channel, unanswered, until the test drops `rx`.
        let _ = tx.send(stream);
    });

    let mut env = base_env();
    env.gateway_url = Some(format!("http://{addr}"));
    env.gateway_request_timeout_secs = 1;
    env.gateway_max_retries = 0;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let started = std::time::Instant::now();
    let error = client.get_health().await.unwrap_err().to_string();
    let elapsed = started.elapsed();
    assert!(error.contains("timed out"), "{error}");
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "the 1s request timeout was not applied: {elapsed:?}"
    );
    drop(rx);
}

#[tokio::test]
async fn admin_client_get_backup_sends_namespace_and_bearer_token() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        tx.send(request).unwrap();
        let body =
            r#"{"version":"1","proxies":[],"consumers":[],"plugin_configs":[],"upstreams":[]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let mut env = base_env();
    env.gateway_url = Some(format!("HTTP://{addr}/admin/"));
    env.gateway_request_timeout_secs = 5;
    env.gateway_max_retries = 0;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let backup = client.get_backup_snapshot("team-alpha").await.unwrap();
    assert!(backup.config.proxies.is_empty());

    let request = rx.recv().unwrap();
    assert!(request.starts_with("GET /admin/backup HTTP/1.1"));
    assert!(request.contains("authorization: Bearer "));
    assert!(request.contains("x-ferrum-namespace: team-alpha"));
}

#[tokio::test]
async fn scoped_admin_client_mints_the_resolved_namespace_claim() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).to_string())
            .unwrap();
        let body =
            r#"{"version":"1","proxies":[],"consumers":[],"plugin_configs":[],"upstreams":[]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let mut env = base_env();
    env.gateway_url = Some(format!("http://{addr}"));
    let client =
        AdminClient::new_scoped(&env, ["team-beta", "team-alpha", "team-beta", ""]).unwrap();
    client.get_backup_snapshot("team-alpha").await.unwrap();

    let request = rx.recv().unwrap();
    let token = request
        .lines()
        .find_map(|line| line.strip_prefix("authorization: Bearer "))
        .expect("authorization header");
    let payload = token.split('.').nth(1).expect("JWT payload");
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url payload");
    let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("JSON claims");
    assert_eq!(claims["ns"], serde_json::json!(["team-beta", "team-alpha"]));
}

#[tokio::test]
async fn admin_client_rejects_unsafe_resource_ids_in_paths() {
    let env = base_env();
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let err = client
        .delete_if_match(
            "Proxy",
            "../consumers/victim?confirm=true",
            "team-alpha",
            "\"tag\"",
            None,
        )
        .await;
    assert!(err.is_err(), "expected unsafe id to be rejected");
    let msg = err.err().unwrap().to_string();
    assert!(
        msg.contains("unsafe characters"),
        "unexpected error message: {msg}"
    );
}

#[tokio::test]
async fn admin_client_accepts_safe_resource_id_in_paths() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        tx.send(request).unwrap();
        write!(
            stream,
            "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n"
        )
        .unwrap();
    });

    let mut env = base_env();
    env.gateway_url = Some(format!("http://{addr}"));
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let outcome = client
        .delete_if_match("Proxy", "proxy-01._~A", "team-alpha", "\"tag\"", None)
        .await
        .unwrap();
    assert_eq!(outcome, DeleteOutcome::Deleted);

    let request = rx.recv().unwrap();
    // `cleanup_orphaned_upstream=false` opts out of the server-side cascade
    // that would silently delete the proxy's last-referenced upstream and make
    // the diff's own upstream delete 404.
    assert!(
        request
            .starts_with("DELETE /proxies/proxy-01._~A?cleanup_orphaned_upstream=false HTTP/1.1"),
        "unexpected request line: {request}"
    );
}

#[tokio::test]
async fn plugin_delete_sends_expected_proxy_ids_and_maps_association_412() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        tx.send(request).unwrap();
        let body = r#"{"error":"plugin config 'pc1' is referenced by proxies outside expected_proxy_ids: late-proxy; re-read the namespace and retry with the current referencing set"}"#;
        write!(
            stream,
            "HTTP/1.1 412 Precondition Failed\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let mut env = base_env();
    env.gateway_url = Some(format!("http://{addr}"));
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    // One id carries query separators: they must be percent-encoded so the
    // value cannot split into extra expected ids or reshape the query.
    let expected: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["pa".to_string(), "x&y+z".to_string()]);
    let err = client
        .delete_if_match(
            "PluginConfig",
            "pc1",
            "team-alpha",
            "\"tag\"",
            Some(&expected),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::UnplannedPluginReference(_)),
        "expected UnplannedPluginReference, got: {err:?}"
    );
    assert!(err.to_string().contains("late-proxy"), "names proxy: {err}");

    let request = rx.recv().unwrap();
    assert!(
        request.contains("DELETE /plugins/config/pc1?expected_proxy_ids=pa,x%26y%2Bz "),
        "request line carries the precondition: {request}"
    );

    // A comma cannot be represented: the gateway decodes before splitting,
    // so the client refuses before anything is sent.
    let comma: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["a,b".to_string()]);
    let err = client
        .delete_if_match("PluginConfig", "pc1", "team-alpha", "\"tag\"", Some(&comma))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("cannot represent truthfully"),
        "comma id refused client-side: {err}"
    );
}

#[tokio::test]
async fn admin_client_rejects_ids_over_the_length_limit() {
    let env = base_env();
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let too_long = "a".repeat(255);
    let err = client
        .delete_if_match("Proxy", &too_long, "team-alpha", "\"tag\"", None)
        .await;
    assert!(
        err.err().unwrap().to_string().contains("254"),
        "expected the 254-character limit to be named"
    );
}

// --- Pagination --------------------------------------------------------------

#[test]
fn next_page_offset_advances_until_the_total_is_covered() {
    assert_eq!(
        next_page_offset(0, 100, 100, Some(250), 100).unwrap(),
        Some(100)
    );
    assert_eq!(
        next_page_offset(100, 100, 100, Some(250), 200).unwrap(),
        Some(200)
    );
    assert_eq!(
        next_page_offset(200, 50, 100, Some(250), 250).unwrap(),
        None
    );
    assert_eq!(next_page_offset(0, 100, 100, Some(80), 100).unwrap(), None);
    assert_eq!(next_page_offset(0, 0, 100, Some(500), 0).unwrap(), None);
}

#[test]
fn next_page_offset_without_envelope_requires_a_short_page() {
    assert_eq!(next_page_offset(0, 100, 100, None, 100).unwrap(), Some(100));
    assert_eq!(
        next_page_offset(100, 100, 100, None, 200).unwrap(),
        Some(200)
    );
    assert_eq!(next_page_offset(0, 12, 100, None, 12).unwrap(), None);
    assert_eq!(next_page_offset(100, 99, 100, None, 199).unwrap(), None);
}

#[test]
fn next_page_offset_cap_requires_completion_evidence_with_or_without_total() {
    for total in [None, Some(9_000_000_000), Some(i64::MAX)] {
        assert_eq!(
            next_page_offset(99_800, 100, 100, total, 99_900).unwrap(),
            Some(99_900)
        );
        let error = next_page_offset(99_900, 100, 100, total, 100_000).unwrap_err();
        assert!(error.to_string().contains("pagination safety limit"));
    }
    assert_eq!(
        next_page_offset(99_900, 100, 100, Some(100_000), 100_000).unwrap(),
        None
    );
    assert_eq!(
        next_page_offset(99_901, 99, 100, None, 100_000).unwrap(),
        None
    );
    // A misleading small total cannot excuse an oversized page either.
    assert!(next_page_offset(0, 100_001, 100, Some(1), 100_001).is_err());
    assert!(next_page_offset(0, usize::MAX, 100, None, usize::MAX).is_err());
}

#[test]
fn next_page_offset_overflow_is_an_error_not_a_complete_inventory() {
    for offset in [i64::MAX, i64::MAX - 50] {
        let error = next_page_offset(offset, 100, 100, Some(i64::MAX), 100).unwrap_err();
        assert!(error.to_string().contains("offset overflow"));
    }
}

#[tokio::test]
async fn namespace_walk_repeated_pages_is_bounded_before_deduplication_and_import() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for total in [None, Some(9_000_000_000_i64)] {
        // Two deliberately oversized pages exercise the actual production cap
        // without 100,000 requests or a test-only runtime limit override.
        let mut body = serde_json::json!({"data": vec!["same"; 50_000]});
        if let Some(total) = total {
            body["pagination"] = serde_json::json!({"total": total});
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(10), async move {
                for offset in [0, 50_000] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).await.unwrap();
                        request.push(byte[0]);
                    }
                    let request = String::from_utf8(request).unwrap();
                    assert!(request
                        .starts_with(&format!("GET /namespaces?offset={offset}&limit=1000 ")));
                    let body = body.to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            })
            .await
            .expect("namespace fixture did not receive its two complete requests");
        });
        let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
        let output = tempfile::tempdir().unwrap();
        // This public caller must propagate the listing failure before creating
        // files or asking for any backup. Diff/plan use the same listing only
        // as an optional diagnostic, and receive no partial namespace vector.
        let error = gitforgeops::import::from_api::import_from_api(
            &client,
            output.path(),
            None,
            None,
            &gitforgeops::import::ImportPassthroughPolicy::strict(),
            &[],
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("pagination safety limit"),
            "{error}"
        );
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn namespace_walk_completes_and_deduplicates_ordinary_pages() {
    let url = spawn_stub_gateway(vec![
        (
            "GET /namespaces?offset=0&limit=1000 ",
            200,
            r#"{"data":["alpha","beta"],"pagination":{"total":4}}"#,
        ),
        (
            "GET /namespaces?offset=2&limit=1000 ",
            200,
            r#"{"data":["beta","gamma"],"pagination":{"total":4}}"#,
        ),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    assert_eq!(
        client.list_namespaces().await.unwrap(),
        vec!["alpha", "beta", "gamma"]
    );
}

#[test]
fn merge_pages_flattens_and_dedups_preserving_order() {
    let merged = merge_pages(vec![
        vec!["ferrum".to_string(), "team-a".to_string()],
        // `team-a` can legitimately reappear across a page boundary: the
        // listing is a union of registry rows and derived namespaces and can
        // shift mid-walk.
        vec!["team-a".to_string(), "team-b".to_string()],
    ]);
    assert_eq!(merged, vec!["ferrum", "team-a", "team-b"]);
}

#[test]
fn merge_pages_on_no_pages_is_empty() {
    assert!(merge_pages(Vec::new()).is_empty());
}

// --- Retry classification ----------------------------------------------------

fn body(json: &str) -> ApiErrorBody {
    ApiErrorBody::parse(json)
}

#[test]
fn retry_classification_table() {
    let empty = ApiErrorBody::default();
    let cases: &[(u16, RetryDecision)] = &[
        (408, RetryDecision::Retry),
        (429, RetryDecision::Retry),
        (500, RetryDecision::Retry),
        (502, RetryDecision::Retry),
        (503, RetryDecision::Retry),
        (504, RetryDecision::Retry),
        // Vendor 5xx from whatever sits in front of the admin API (Cloudflare
        // 520/522/524, 529, 530, nginx-ish 599). All transient by definition —
        // an allow-list of the gateway's own four codes turned each of these
        // into a hard apply failure.
        (520, RetryDecision::Retry),
        (522, RetryDecision::Retry),
        (524, RetryDecision::Retry),
        (529, RetryDecision::Retry),
        (599, RetryDecision::Retry),
        // 501 is permanent: a standalone-MongoDB gateway has no multi-document
        // transaction and will answer it forever.
        (501, RetryDecision::NoRetry),
        (400, RetryDecision::NoRetry),
        (401, RetryDecision::NoRetry),
        (403, RetryDecision::NoRetry),
        (404, RetryDecision::NoRetry),
        (409, RetryDecision::NoRetry),
        (413, RetryDecision::NoRetry),
    ];
    for (status, expected) in cases {
        assert_eq!(
            classify_retry(*status, &empty, RequestKind::Mutation),
            *expected,
            "status {status} classified wrong"
        );
    }
}

#[test]
fn a_read_that_finds_an_undecodable_row_is_not_retried() {
    let undecodable = body(r#"{"error":"aborted","failure_class":"data_integrity"}"#);
    let outage = body(r#"{"error":"unavailable","failure_class":"connectivity"}"#);
    for (status, answer, expected) in [
        (500, &undecodable, RetryDecision::NoRetry),
        (503, &undecodable, RetryDecision::Retry),
        (500, &outage, RetryDecision::Retry),
    ] {
        assert_eq!(
            classify_retry(status, answer, RequestKind::Read),
            expected,
            "{status} {answer:?}"
        );
    }
    // Writes keep their own rules.
    assert_eq!(
        classify_retry(500, &undecodable, RequestKind::Mutation),
        RetryDecision::Retry
    );
}

#[test]
fn applied_false_is_never_retried() {
    // Durable but not live: the write is committed, so a retry re-applies it
    // (and a create answers 409 the second time round).
    let b = body(r#"{"error":"reload timed out","applied":false,"reason":"reload_timeout"}"#);
    assert_eq!(b.applied, Some(false));
    assert_eq!(b.reason.as_deref(), Some("reload_timeout"));
    assert_eq!(
        classify_retry(503, &b, RequestKind::Mutation),
        RetryDecision::NoRetry
    );
}

#[test]
fn non_idempotent_create_and_batch_responses_are_never_retried() {
    let empty = ApiErrorBody::default();
    for status in [408, 429, 500, 502, 503, 504, 520, 599] {
        assert_eq!(
            classify_retry(status, &empty, RequestKind::NonIdempotentMutation),
            RetryDecision::NoRetry,
            "HTTP {status} after a POST has an ambiguous commit outcome"
        );
    }
}

#[test]
fn restore_500_with_dirty_rollback_is_never_retried() {
    for rollback in ["incomplete", "unknown_outcome"] {
        let b = body(&format!(
            r#"{{"error":"restore failed","rollback":"{rollback}","failure_class":"data_integrity"}}"#
        ));
        assert_eq!(
            classify_retry(500, &b, RequestKind::Restore),
            RetryDecision::NoRetry,
            "rollback={rollback} must not be retried — a retry re-runs a destructive replace"
        );
    }

    // A clean rollback is safer than an incomplete one, but a destructive
    // restore is still not generally idempotent. Only the gateway's explicit
    // precommit refusals (`failure_class: connectivity` and the busy-namespace
    // 503) permit replay.
    let clean = body(r#"{"error":"restore failed","rollback":"completed"}"#);
    assert_eq!(
        classify_retry(500, &clean, RequestKind::Restore),
        RetryDecision::NoRetry
    );
}

#[test]
fn restore_failure_without_commit_proof_is_ambiguous_and_run_stopping() {
    let error = gitforgeops::http_client::map_api_error(
        502,
        r#"{"error":"response lost"}"#,
        RequestKind::Restore,
    );
    assert!(
        matches!(error, gitforgeops::error::Error::AmbiguousMutation(_)),
        "{error:?}"
    );

    let rolled_back = gitforgeops::http_client::map_api_error(
        500,
        r#"{"error":"validation failed","rollback":"completed"}"#,
        RequestKind::Restore,
    );
    assert!(
        matches!(rolled_back, gitforgeops::error::Error::ApiError { .. }),
        "{rolled_back:?}"
    );
}

#[test]
fn edge_1_0_restore_503_rollback_values_are_classified() {
    // Edge 1.0 documents three more `rollback` values on a `503`. Two leave
    // the namespace possibly cleared and keep Edge's admission guard held:
    // manual recovery, never a retry. The third proves nothing was deleted.
    for rollback in ["skipped_after_intervening_write", "unknown_clear_outcome"] {
        let raw = format!(r#"{{"error":"restore failed","rollback":"{rollback}"}}"#);
        assert_eq!(
            classify_retry(503, &body(&raw), RequestKind::Restore),
            RetryDecision::NoRetry,
            "rollback={rollback}"
        );
        let error = gitforgeops::http_client::map_api_error(503, &raw, RequestKind::Restore);
        assert!(
            matches!(
                error,
                gitforgeops::error::Error::RestoreNeedsManualRecovery(_)
            ),
            "rollback={rollback}: {error:?}"
        );
    }
    let untouched =
        r#"{"error":"restore aborted","rollback":"not_needed_after_intervening_write"}"#;
    assert_eq!(
        classify_retry(503, &body(untouched), RequestKind::Restore),
        RetryDecision::NoRetry
    );
    let error = gitforgeops::http_client::map_api_error(503, untouched, RequestKind::Restore);
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
}

#[test]
fn restore_503_connectivity_is_retryable() {
    let b = body(r#"{"error":"datastore unavailable","failure_class":"connectivity"}"#);
    assert_eq!(
        classify_retry(503, &b, RequestKind::Restore),
        RetryDecision::Retry
    );
    // Edge #7912: the admin write gate refuses a restore before its handler
    // runs, while the database is marked unavailable, with this exact body.
    let gate = body(
        r#"{"error":"Database is currently unavailable — admin API is temporarily read-only","failure_class":"connectivity"}"#,
    );
    assert_eq!(
        classify_retry(503, &gate, RequestKind::Restore),
        RetryDecision::Retry
    );
}

/// Ferrum Edge's refusal while another writer holds the namespace.
const NAMESPACE_BUSY: &str =
    r#"{"error":"Namespace mutation is temporarily unavailable; retry later"}"#;

#[test]
fn restore_refused_for_a_busy_namespace_is_retryable_and_not_ambiguous() {
    // Edge answers a restore this way only before it deletes or replaces
    // anything, without `failure_class`.
    let busy = body(NAMESPACE_BUSY);
    assert_eq!(
        classify_retry(503, &busy, RequestKind::Restore),
        RetryDecision::Retry
    );
    match map_api_error(503, NAMESPACE_BUSY, RequestKind::Restore) {
        gitforgeops::error::Error::RestoreNamespaceBusy(message) => {
            assert!(message.contains("nothing was written"), "{message}");
        }
        other => panic!("expected RestoreNamespaceBusy, got {other:?}"),
    }

    // Other requests keep their rules: a create is sent once.
    assert_eq!(
        classify_retry(503, &busy, RequestKind::NonIdempotentMutation),
        RetryDecision::NoRetry
    );
    assert_eq!(
        classify_retry(503, &busy, RequestKind::Mutation),
        RetryDecision::Retry
    );

    // Only that exact answer proves that the restore never started.
    for (status, raw) in [
        (500, NAMESPACE_BUSY),
        (502, NAMESPACE_BUSY),
        (504, NAMESPACE_BUSY),
        (503, r#"{"error":"Config admission unavailable"}"#),
        (
            503,
            r#"{"error":"namespace mutation is temporarily unavailable; retry later"}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later."}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later","reason":"reload_timeout"}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later","restore_errors":["x"]}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later","restore_error_details":null}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later","failure_class":"data_integrity"}"#,
        ),
        (
            503,
            r#"{"error":"Namespace mutation is temporarily unavailable; retry later","detail":null}"#,
        ),
    ] {
        assert_eq!(
            classify_retry(status, &body(raw), RequestKind::Restore),
            RetryDecision::NoRetry,
            "{status} {raw}"
        );
        assert!(
            matches!(
                map_api_error(status, raw, RequestKind::Restore),
                gitforgeops::error::Error::AmbiguousMutation(_)
            ),
            "{status} {raw}"
        );
    }
}

/// Ferrum Edge's admin write gate while its config database is unavailable.
const DATABASE_UNAVAILABLE_GATE: &str = r#"{"error":"Database is currently unavailable — admin API is temporarily read-only","failure_class":"connectivity"}"#;

#[test]
fn edge_database_unavailable_refusal_is_replayed_and_stops_every_mutation_kind() {
    // #862: the gate refuses every config-database mutation before running
    // it, so even a create or batch create may be re-sent, and the refusal
    // that outlasts the retries is not an ambiguous mutation.
    let gate = body(DATABASE_UNAVAILABLE_GATE);
    for kind in [
        RequestKind::Mutation,
        RequestKind::NonIdempotentMutation,
        RequestKind::Restore,
    ] {
        assert_eq!(classify_retry(503, &gate, kind), RetryDecision::Retry);
    }
    for kind in [RequestKind::Mutation, RequestKind::NonIdempotentMutation] {
        match map_api_error(503, DATABASE_UNAVAILABLE_GATE, kind) {
            gitforgeops::error::Error::GatewayReadOnly(message) => {
                assert!(message.contains("nothing was written"), "{message}");
                assert!(
                    message.contains("config database is unavailable"),
                    "{message}"
                );
                assert!(!message.contains("temporarily read-only"), "{message}");
            }
            other => panic!("expected GatewayReadOnly, got {other:?}"),
        }
    }
    // A restore keeps its own per-namespace mapping.
    assert!(matches!(
        map_api_error(503, DATABASE_UNAVAILABLE_GATE, RequestKind::Restore),
        gitforgeops::error::Error::ApiError { status: 503, .. }
    ));

    // Only the bare refusal proves nothing was written.
    for raw in [
        r#"{"error":"x","failure_class":"connectivity","applied":true}"#,
        r#"{"error":"x","failure_class":"connectivity","reason":"sequence_unavailable"}"#,
        r#"{"error":"x","failure_class":"connectivity","rollback":"completed"}"#,
        r#"{"error":"x","failure_class":"connectivity","restore_errors":["x"]}"#,
        r#"{"error":"x","failure_class":"connectivity","restore_error_details":[]}"#,
        r#"{"error":"x","failure_class":"connectivity","restore_error_details":null}"#,
        r#"{"error":"x","failure_class":"connectivity","api_specs_at_risk":["s"]}"#,
        r#"{"error":"x","failure_class":"connectivity","confirmation_required":"x"}"#,
        // Fields this build does not model are not part of the gate's refusal.
        r#"{"error":"x","failure_class":"connectivity","created":{"upstreams":1}}"#,
        r#"{"error":"x","failure_class":"connectivity","audit_unavailable_reason":"spool_unavailable"}"#,
        r#"{"error":"x","failure_class":"connectivity","detail":null}"#,
        r#"{"error":"x","failure_class":"data_integrity"}"#,
        r#"{"error":"x","failure_class":"Connectivity"}"#,
        r#"{"error":"x"}"#,
    ] {
        assert_eq!(
            classify_retry(503, &body(raw), RequestKind::NonIdempotentMutation),
            RetryDecision::NoRetry,
            "{raw}"
        );
        assert!(
            !matches!(
                map_api_error(503, raw, RequestKind::NonIdempotentMutation),
                gitforgeops::error::Error::GatewayReadOnly(_)
            ),
            "{raw}"
        );
    }
    // A committed-but-not-live write keeps its own meaning.
    assert!(matches!(
        map_api_error(
            503,
            r#"{"error":"x","failure_class":"connectivity","applied":false,"reason":"reload_timeout"}"#,
            RequestKind::NonIdempotentMutation,
        ),
        gitforgeops::error::Error::CommittedNotLive { .. }
    ));
    // The marker on another status proves nothing.
    for status in [500, 502, 504] {
        assert_eq!(
            classify_retry(status, &gate, RequestKind::NonIdempotentMutation),
            RetryDecision::NoRetry
        );
        assert!(matches!(
            map_api_error(
                status,
                DATABASE_UNAVAILABLE_GATE,
                RequestKind::NonIdempotentMutation
            ),
            gitforgeops::error::Error::ApiError { .. }
        ));
    }
    // A malformed envelope never authorizes a replay.
    let duplicated = r#"{"failure_class":"connectivity","failure_class":"connectivity"}"#;
    assert!(matches!(
        map_api_error(503, duplicated, RequestKind::NonIdempotentMutation),
        gitforgeops::error::Error::AmbiguousMutation(_)
    ));
}

/// Read one request, headers and body.
fn read_whole_request(stream: &mut std::net::TcpStream) {
    let mut bytes = Vec::new();
    let mut byte = [0_u8];
    while !bytes.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
    }
    let length = String::from_utf8_lossy(&bytes)
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|length| length.parse::<usize>().ok())
        })
        .unwrap_or(0);
    let mut request_body = vec![0_u8; length];
    stream.read_exact(&mut request_body).unwrap();
}

fn answer_with_immediate_retry(stream: &mut std::net::TcpStream, status: u16, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\nconnection: close\r\n\
         retry-after: 0\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
}

/// Answer exactly one request, then stop listening before replying, so every
/// later attempt fails to connect and sends nothing.
fn serve_one_then_refuse(status: u16, body: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_whole_request(&mut stream);
        drop(listener);
        answer_with_immediate_retry(&mut stream, status, body);
    });
    format!("http://{addr}")
}

/// Answer the first request, then read the second and close the connection
/// without an answer.
fn serve_one_then_hang_up(status: u16, body: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_whole_request(&mut stream);
        answer_with_immediate_retry(&mut stream, status, body);
        let (mut stream, _) = listener.accept().unwrap();
        read_whole_request(&mut stream);
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn a_restore_refused_for_a_busy_namespace_stays_refused_only_while_nothing_is_sent() {
    async fn restore(url: String) -> gitforgeops::error::Error {
        let mut env = base_env();
        env.gateway_url = Some(url);
        env.gateway_request_timeout_secs = 5;
        env.gateway_max_retries = 2;
        let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
        client
            .post_restore(
                &GatewayConfig::default(),
                "team-alpha",
                &super::conditional_fixtures::planned_extras(
                    &GatewayConfig::default(),
                    "team-alpha",
                    BackupExtras::default(),
                ),
                false,
            )
            .await
            .unwrap_err()
    }

    // Retries that cannot connect send nothing, so the refusal still stands.
    match restore(serve_one_then_refuse(503, NAMESPACE_BUSY.as_bytes())).await {
        gitforgeops::error::Error::RestoreNamespaceBusy(message) => {
            assert!(message.contains("nothing was written"), "{message}");
        }
        other => panic!("expected RestoreNamespaceBusy, got {other:?}"),
    }

    // A retry that was sent and got no answer may have replaced the namespace.
    let error = restore(serve_one_then_hang_up(503, NAMESPACE_BUSY.as_bytes())).await;
    assert!(
        matches!(error, gitforgeops::error::Error::AmbiguousMutation(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_refused_create_whose_retries_cannot_connect_is_still_a_refusal() {
    // #862: after the gate's refusal, retries that fail to connect send
    // nothing, so the create is still known not to have been written. It is
    // the run-stopping refusal, not an ambiguous transport failure.
    let mut env = base_env();
    env.gateway_url = Some(serve_one_then_refuse(
        503,
        DATABASE_UNAVAILABLE_GATE.as_bytes(),
    ));
    env.gateway_request_timeout_secs = 5;
    env.gateway_max_retries = 2;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u1",
        "namespace": "team-alpha",
        "targets": [{"host": "10.0.0.1", "port": 8080}],
    }))
    .unwrap();
    match client.create_upstream(&upstream, "team-alpha").await {
        Err(gitforgeops::error::Error::GatewayReadOnly(message)) => {
            assert!(message.contains("nothing was written"), "{message}");
        }
        other => panic!("expected GatewayReadOnly, got {other:?}"),
    }

    // Any other answer before the connect failures proves nothing.
    let mut env = base_env();
    env.gateway_url = Some(serve_one_then_refuse(503, br#"{"error":"response lost"}"#));
    env.gateway_request_timeout_secs = 5;
    env.gateway_max_retries = 2;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    assert!(matches!(
        client.create_upstream(&upstream, "team-alpha").await,
        Err(gitforgeops::error::Error::ApiError { status: 503, .. })
    ));
}

/// Answer `requests` requests with `200` and `sent` spaces of a body announced
/// as `announced` bytes long, closing each connection.
fn serve_spaces(
    requests: usize,
    announced: usize,
    sent: usize,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming().take(requests) {
            let mut stream = stream.unwrap();
            let mut bytes = Vec::new();
            let mut byte = [0_u8];
            while !bytes.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                bytes.push(byte[0]);
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\
                 content-length: {announced}\r\n\r\n"
            );
            let chunk = vec![b' '; 1024 * 1024];
            let mut left = sent;
            while left > 0 {
                let next = left.min(chunk.len());
                // The client stops reading at its limit and closes.
                if stream.write_all(&chunk[..next]).is_err() {
                    break;
                }
                left -= next;
            }
        }
    });
    (format!("http://{addr}"), server)
}

/// The error of each read whose document can outgrow the response limit, from
/// a gateway that answers like [`serve_spaces`].
async fn whole_document_read_errors(
    announced: usize,
    sent: usize,
) -> [gitforgeops::error::Error; 3] {
    let (url, server) = serve_spaces(3, announced, sent);
    let client = AdminClient::new_scoped(&stub_env(url.clone()), TEST_NAMESPACES).unwrap();
    let endpoint = ExportEndpoint::from_gateway_url(&url).unwrap();
    let errors = [
        client.get_backup_snapshot("ferrum").await.unwrap_err(),
        client.get_conditional_backup("ferrum").await.unwrap_err(),
        client
            .get_config_export(&endpoint, "ferrum")
            .await
            .map(|_| ())
            .unwrap_err(),
    ];
    // Off the runtime's thread: the client closes its connection there, and
    // the server may still be writing to it.
    tokio::task::spawn_blocking(move || server.join().unwrap())
        .await
        .unwrap();
    errors
}

#[tokio::test]
async fn an_oversized_success_response_is_reported_as_too_large() {
    // One byte over the limit. The body is only spaces, which is not JSON
    // either: the size is reported, not a parse error.
    const OVERSIZED: usize = 64 * 1024 * 1024 + 1;
    let errors = whole_document_read_errors(OVERSIZED, OVERSIZED).await;
    for error in &errors {
        let message = error.to_string();
        assert!(
            message.contains("response body exceeds the 67108864-byte limit"),
            "{message}"
        );
        assert!(!message.contains("invalid"), "{message}");
    }
    // Apply stops the whole run on this class and not on a transport error.
    assert!(matches!(
        errors[1],
        gitforgeops::error::Error::ConditionalWriteUnavailable(_)
    ));
}

#[tokio::test]
async fn a_truncated_success_response_names_the_read_and_not_the_gateway_url() {
    for error in whole_document_read_errors(1000, 10).await {
        let message = error.to_string();
        assert!(
            message.contains("reading the gateway's response failed"),
            "{message}"
        );
        assert!(!message.contains("127.0.0.1"), "{message}");
    }
}

/// Answer every request with the same raw bytes, counting the requests.
fn serve_bytes_counting(status: u16, body: &'static [u8]) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut bytes = Vec::new();
            let mut byte = [0_u8];
            while !bytes.ends_with(b"\r\n\r\n") {
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                bytes.push(byte[0]);
            }
            let length = String::from_utf8_lossy(&bytes)
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|length| length.parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut request_body = vec![0_u8; length];
            let _ = stream.read_exact(&mut request_body);
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\n\
                 connection: close\r\nretry-after: 0\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    (format!("http://{addr}"), served)
}

#[tokio::test]
async fn a_refusal_that_is_not_valid_utf8_never_replays_a_create() {
    // #862: bytes that are not valid UTF-8 decode lossily into the refusal's
    // shape but cannot prove it. The create reaches a gateway that keeps
    // answering, is sent exactly once, and is not called unwritten.
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u1",
        "namespace": "team-alpha",
        "targets": [{"host": "10.0.0.1", "port": 8080}],
    }))
    .unwrap();
    let mut probes = vec![(
        b"{\"error\":\"\xff\",\"failure_class\":\"connectivity\"}".as_slice(),
        1,
    )];
    // The same gateway with valid bytes: the refusal is replayed, which
    // proves the count above is not just a stub that answers once.
    probes.push((DATABASE_UNAVAILABLE_GATE.as_bytes(), 3));
    for (body, expected) in probes {
        let (url, served) = serve_bytes_counting(503, body);
        let mut env = base_env();
        env.gateway_url = Some(url);
        env.gateway_request_timeout_secs = 5;
        env.gateway_max_retries = 2;
        let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
        let error = client
            .create_upstream(&upstream, "team-alpha")
            .await
            .unwrap_err();
        assert_eq!(served.load(Ordering::SeqCst), expected, "{error:?}");
        if expected == 1 {
            match error {
                gitforgeops::error::Error::ApiError {
                    status: 503,
                    message,
                } => assert!(!message.contains("nothing was written"), "{message}"),
                other => panic!("expected ApiError 503, got {other:?}"),
            }
        } else {
            assert!(
                matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
                "{error:?}"
            );
        }
    }
}

#[test]
fn restore_500_data_integrity_abort_is_distinct_and_never_retried() {
    // Edge aborts before deleting anything when the rollback snapshot meets
    // undecodable stored data: the prior configuration is intact, so this is
    // not an ambiguous mutation, but a replay fails the same way.
    let raw = r#"{"error":"Restore aborted: the prior configuration contains a data-integrity error","failure_class":"data_integrity","restore_errors":["data-integrity failure decoding proxy resource \"proxy-123\""]}"#;
    assert_eq!(
        classify_retry(500, &body(raw), RequestKind::Restore),
        RetryDecision::NoRetry
    );
    let error = gitforgeops::http_client::map_api_error(500, raw, RequestKind::Restore);
    match &error {
        gitforgeops::error::Error::RestoreDataIntegrity(message) => {
            assert!(
                message.contains("prior configuration is intact"),
                "{message}"
            );
            // #861: the row Edge names is shown, so the operator knows what
            // to repair; Edge's free-text `error` is not.
            assert!(
                message.contains("could not decode the stored proxy \"proxy-123\""),
                "{message}"
            );
            assert!(!message.contains("Restore aborted"), "{message}");
        }
        other => panic!("expected RestoreDataIntegrity, got {other:?}"),
    }

    // Any marker beside the abort keeps the generic restore mapping.
    let dirty =
        r#"{"error":"restore failed","failure_class":"data_integrity","rollback":"incomplete"}"#;
    assert!(matches!(
        gitforgeops::http_client::map_api_error(500, dirty, RequestKind::Restore),
        gitforgeops::error::Error::RestoreNeedsManualRecovery(_)
    ));
    let applied = r#"{"error":"restore failed","failure_class":"data_integrity","applied":true}"#;
    assert!(matches!(
        gitforgeops::http_client::map_api_error(500, applied, RequestKind::Restore),
        gitforgeops::error::Error::AmbiguousMutation(_)
    ));
    // Only a 500 carries the abort; another status keeps its own meaning.
    let other_status = r#"{"error":"restore failed","failure_class":"data_integrity"}"#;
    assert!(matches!(
        gitforgeops::http_client::map_api_error(502, other_status, RequestKind::Restore),
        gitforgeops::error::Error::AmbiguousMutation(_)
    ));
    // Outside `/restore` the marker decides nothing.
    assert!(matches!(
        gitforgeops::http_client::map_api_error(500, other_status, RequestKind::Mutation),
        gitforgeops::error::Error::ApiError { status: 500, .. }
    ));
}

/// Edge's `SnapshotDataIntegrityError` text in a one-entry `restore_errors`.
fn integrity_errors(entries: &[&str]) -> Vec<serde_json::Value> {
    entries
        .iter()
        .map(|entry| serde_json::Value::String((*entry).to_string()))
        .collect()
}

#[test]
fn restore_integrity_row_accepts_only_edges_checked_identity() {
    use gitforgeops::http_client::{restore_integrity_row, RestoreIntegrityRow};

    let row = |entries: &[&str]| {
        let errors = integrity_errors(entries);
        match restore_integrity_row(Some(&errors)) {
            RestoreIntegrityRow::Unidentified => "unidentified".to_string(),
            RestoreIntegrityRow::TypeOnly(kind) => format!("type {kind}"),
            RestoreIntegrityRow::TypeWithheldId(kind) => format!("type {kind}, id withheld"),
            RestoreIntegrityRow::Row { kind, id } => format!("{kind} {id}"),
        }
    };

    // Edge's two documented forms, for each kind of label it uses.
    assert_eq!(
        row(&[r#"data-integrity failure decoding proxy resource "proxy-123""#]),
        "proxy proxy-123"
    );
    assert_eq!(
        row(&[r#"data-integrity failure decoding plugin_config resource "Auth.v2_key-1""#]),
        "plugin_config Auth.v2_key-1"
    );
    assert_eq!(
        row(&["data-integrity failure decoding api_spec resource (id unavailable)"]),
        "type api_spec"
    );
    let longest = format!(
        r#"data-integrity failure decoding upstream resource "{}""#,
        "a".repeat(254)
    );
    assert_eq!(row(&[&longest]), format!("upstream {}", "a".repeat(254)));

    // The documented quoting around an id outside Edge's resource-id grammar,
    // or holding a `{:?}` escape: the type is shown, the id never is.
    for id in [
        "",
        "-leading-dash",
        ".hidden",
        "has space",
        "slash/inside",
        "back\\\\slash",
        "line\\nbreak",
        "café",
        "tick`tick",
        "x".repeat(255).as_str(),
    ] {
        let entry = format!(r#"data-integrity failure decoding consumer resource "{id}""#);
        assert_eq!(row(&[&entry]), "type consumer, id withheld", "{entry}");
    }

    // Anything else is free text and identifies nothing.
    for entries in [
        vec![],
        vec!["spec-private-name"],
        vec![r#"data-integrity failure decoding proxy resource "a" and more"#],
        vec![r#"data-integrity failure decoding proxy resource "a"#],
        // Trailing text that itself ends in a quote, and an escaped quote.
        vec![r#"data-integrity failure decoding proxy resource "orders" and "other""#],
        vec![r#"data-integrity failure decoding proxy resource "a" ""#],
        vec![r#"data-integrity failure decoding proxy resource "quote\"inside""#],
        vec![r#"data-integrity failure decoding Proxy resource "a""#],
        vec![r#"data-integrity failure decoding _proxy resource "a""#],
        vec![r#"data-integrity failure decoding proxy-1 resource "a""#],
        vec![r#"data-integrity failure decoding proxy row "a""#],
        vec!["data-integrity failure decoding proxy resource (id unavailable) "],
        vec![" data-integrity failure decoding proxy resource (id unavailable)"],
        vec!["data-integrity failure decoding proxy"],
        vec![
            r#"data-integrity failure decoding proxy resource "a""#,
            r#"data-integrity failure decoding proxy resource "b""#,
        ],
    ] {
        assert_eq!(row(&entries), "unidentified", "{entries:?}");
    }
    let long_type = format!(
        r#"data-integrity failure decoding {} resource "a""#,
        "a".repeat(33)
    );
    assert_eq!(row(&[&long_type]), "unidentified");
    assert_eq!(
        restore_integrity_row(None),
        RestoreIntegrityRow::Unidentified
    );
    let not_a_string = vec![serde_json::json!({"type": "proxy", "id": "a"})];
    assert_eq!(
        restore_integrity_row(Some(&not_a_string)),
        RestoreIntegrityRow::Unidentified
    );
}

/// #867: Edge's structured identity is read first, under the text's rules, and
/// is withheld when it is malformed or the text names another row.
#[test]
fn restore_abort_row_prefers_the_structured_identity_and_never_guesses() {
    use gitforgeops::http_client::{restore_abort_row, RestoreIntegrityRow};
    use serde_json::json;

    let row = |details: Option<serde_json::Value>, entries: &[&str]| {
        let errors = integrity_errors(entries);
        match restore_abort_row(details.as_ref(), Some(&errors)) {
            RestoreIntegrityRow::Unidentified => "unidentified".to_string(),
            RestoreIntegrityRow::TypeOnly(kind) => format!("type {kind}"),
            RestoreIntegrityRow::TypeWithheldId(kind) => format!("type {kind}, id withheld"),
            RestoreIntegrityRow::Row { kind, id } => format!("{kind} {id}"),
        }
    };
    let text = r#"data-integrity failure decoding proxy resource "orders""#;
    let no_id = "data-integrity failure decoding proxy resource (id unavailable)";
    let bad_id = r#"data-integrity failure decoding proxy resource "secret value""#;
    let orders = json!([{"resource_type": "proxy", "resource_id": "orders"}]);
    let proxy = json!([{"resource_type": "proxy"}]);

    // Edge up to 1.4.0: the text alone.
    assert_eq!(row(None, &[text]), "proxy orders");

    for (details, entry, expected) in [
        (&orders, text, "proxy orders"),
        (&proxy, no_id, "type proxy"),
        // The point of the field: Edge may reword its text.
        (&orders, "proxy orders is unreadable", "proxy orders"),
        (&proxy, "proxy is unreadable", "type proxy"),
        // The text names another row, another type, or an id the field lacks.
        (
            &orders,
            r#"data-integrity failure decoding proxy resource "other""#,
            "unidentified",
        ),
        (
            &orders,
            r#"data-integrity failure decoding upstream resource "orders""#,
            "unidentified",
        ),
        (&orders, no_id, "unidentified"),
        (&orders, bad_id, "unidentified"),
        (&proxy, text, "unidentified"),
    ] {
        assert_eq!(
            row(Some(details.clone()), &[entry]),
            expected,
            "{details} {entry}"
        );
    }
    // An id that is not shown is still compared, quoted as Edge quotes it.
    let withheld = |id: &str| json!([{"resource_type": "proxy", "resource_id": id}]);
    let quoted = r#"data-integrity failure decoding proxy resource "a\"b""#;
    for (id, entry, expected) in [
        ("secret value", bad_id, "type proxy, id withheld"),
        ("a\"b", quoted, "type proxy, id withheld"),
        ("secret other", bad_id, "unidentified"),
        ("a\"c", quoted, "unidentified"),
        (
            "a\"b",
            r#"data-integrity failure decoding upstream resource "a\"b""#,
            "unidentified",
        ),
        ("orders", &format!("{text} and more"), "unidentified"),
    ] {
        assert_eq!(row(Some(withheld(id)), &[entry]), expected, "{id} {entry}");
    }
    // A member this build does not know is ignored.
    let extended = json!([{"resource_type": "proxy", "resource_id": "orders", "reason": "x"}]);
    assert_eq!(row(Some(extended), &[text]), "proxy orders");

    // Malformed: no fallback to the text, which is fine here.
    for details in [
        json!(null),
        json!("proxy orders"),
        json!({"resource_type": "proxy", "resource_id": "orders"}),
        json!([]),
        json!([{"resource_type": "proxy", "resource_id": "orders"},
               {"resource_type": "proxy", "resource_id": "orders"}]),
        json!(["proxy"]),
        json!([{}]),
        json!([{"resource_id": "orders"}]),
        json!([{"resource_type": null, "resource_id": "orders"}]),
        json!([{"resource_type": "Proxy", "resource_id": "orders"}]),
        json!([{"resource_type": "proxy row", "resource_id": "orders"}]),
        json!([{"resource_type": "a".repeat(33), "resource_id": "orders"}]),
        json!([{"resource_type": "proxy", "resource_id": null}]),
        json!([{"resource_type": "proxy", "resource_id": 7}]),
    ] {
        assert_eq!(
            row(Some(details.clone()), &[text]),
            "unidentified",
            "{details}"
        );
    }
    // Every documented text must agree.
    assert_eq!(row(Some(orders.clone()), &[text, bad_id]), "unidentified");
    assert_eq!(
        restore_abort_row(Some(&orders), None),
        RestoreIntegrityRow::Row {
            kind: "proxy",
            id: "orders"
        }
    );

    // Through the error, a malformed field spoils neither the abort's meaning
    // nor its remedy, and its content is not shown.
    let remedy = |details: serde_json::Value| {
        let raw = json!({
            "error": "restore aborted",
            "failure_class": "data_integrity",
            "restore_errors": ["reworded private-detail"],
            "restore_error_details": details,
        })
        .to_string();
        match map_api_error(500, &raw, RequestKind::Restore) {
            gitforgeops::error::Error::RestoreDataIntegrity(message) => message,
            other => panic!("expected RestoreDataIntegrity, got {other:?}"),
        }
    };
    let named = remedy(orders);
    assert!(
        named.contains("could not decode the stored proxy \"orders\""),
        "{named}"
    );
    for details in [
        json!(null),
        json!("private-detail"),
        json!([{"private-detail": 1}]),
    ] {
        let message = remedy(details);
        assert!(
            message.contains("prior configuration is intact"),
            "{message}"
        );
        assert!(
            message.contains("did not identify it in a form safe to show"),
            "{message}"
        );
        assert!(!message.contains("private-detail"), "{message}");
    }
}

#[test]
fn restore_data_integrity_remedy_names_only_the_checked_row() {
    let remedy = |restore_errors: serde_json::Value| {
        let raw = serde_json::json!({
            "error": "Restore aborted: free text the tool never shows",
            "failure_class": "data_integrity",
            "restore_errors": restore_errors,
        })
        .to_string();
        match map_api_error(500, &raw, RequestKind::Restore) {
            gitforgeops::error::Error::RestoreDataIntegrity(message) => message,
            other => panic!("expected RestoreDataIntegrity, got {other:?}"),
        }
    };

    let named = remedy(serde_json::json!([
        r#"data-integrity failure decoding consumer resource "billing-svc""#
    ]));
    assert!(
        named.contains("could not decode the stored consumer \"billing-svc\" in this namespace"),
        "{named}"
    );
    let type_only = remedy(serde_json::json!([
        "data-integrity failure decoding api_spec resource (id unavailable)"
    ]));
    assert!(
        type_only.contains("a stored api_spec in this namespace and did not report its id"),
        "{type_only}"
    );
    let withheld = remedy(serde_json::json!([
        r#"data-integrity failure decoding proxy resource "secret value""#
    ]));
    assert!(
        withheld.contains("a stored proxy in this namespace; its id is withheld"),
        "{withheld}"
    );
    assert!(!withheld.contains("secret value"), "{withheld}");
    let free_text = remedy(serde_json::json!(["row private-detail failed"]));
    assert!(
        free_text.contains("did not identify it in a form safe to show"),
        "{free_text}"
    );
    assert!(!free_text.contains("private-detail"), "{free_text}");

    for message in [&named, &type_only, &withheld, &free_text] {
        assert!(
            message.contains("prior configuration is intact"),
            "{message}"
        );
        assert!(message.contains("until that row is repaired"), "{message}");
        assert!(
            !message.contains("free text the tool never shows"),
            "{message}"
        );
    }
}

#[test]
fn restore_data_integrity_remedy_withholds_a_registered_value_that_fits_the_grammar() {
    // An id (or type) in Edge's grammar can still equal a credential this run
    // registered with the display sink; the remedy must not carry it.
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    const ID_CANARY: &str = "zq7-restore-integrity-canary-861";
    const TYPE_CANARY: &str = "zqrestoreintegritytypecanary";
    gitforgeops::display::register_values("test", [ID_CANARY, TYPE_CANARY]).unwrap();
    let remedy = |entry: String| {
        let raw = serde_json::json!({
            "error": "restore aborted",
            "failure_class": "data_integrity",
            "restore_errors": [entry],
        })
        .to_string();
        match map_api_error(500, &raw, RequestKind::Restore) {
            gitforgeops::error::Error::RestoreDataIntegrity(message) => message,
            other => panic!("expected RestoreDataIntegrity, got {other:?}"),
        }
    };

    let id = remedy(format!(
        r#"data-integrity failure decoding proxy resource "{ID_CANARY}""#
    ));
    assert!(
        id.contains("a stored proxy in this namespace; its id is withheld"),
        "{id}"
    );
    assert!(!id.contains(ID_CANARY), "{id}");

    for entry in [
        format!(r#"data-integrity failure decoding {TYPE_CANARY} resource "orders""#),
        format!("data-integrity failure decoding {TYPE_CANARY} resource (id unavailable)"),
    ] {
        let kind = remedy(entry);
        assert!(
            kind.contains("did not identify it in a form safe to show"),
            "{kind}"
        );
        assert!(!kind.contains(TYPE_CANARY), "{kind}");
        assert!(!kind.contains("orders"), "{kind}");
    }

    // An unregistered id is still named.
    let named = remedy(r#"data-integrity failure decoding proxy resource "orders""#.to_string());
    assert!(named.contains(r#"the stored proxy "orders""#), "{named}");
}

#[test]
fn api_error_body_tolerates_non_json_bodies() {
    // Load balancers and proxies emit HTML error pages; the classifier must
    // degrade to the status-only decision rather than blowing up.
    let b = ApiErrorBody::parse("<html>502 Bad Gateway</html>");
    assert!(b.error.is_none());
    assert_eq!(
        classify_retry(502, &b, RequestKind::Mutation),
        RetryDecision::Retry
    );
}

// --- Stub gateway ------------------------------------------------------------

/// Serve canned responses on a loopback socket, matched by request line.
///
/// Multi-request by design: the 403-then-`/health` re-check needs two calls,
/// and reqwest may send them down one keep-alive connection or open a second
/// one. Both are handled. Still network-free in the sense that matters — no
/// dependency outside the test process.
fn spawn_stub_gateway(routes: Vec<(&'static str, u16, &'static str)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let routes = routes.clone();
            std::thread::spawn(move || loop {
                let mut buf = [0_u8; 8192];
                let n = match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, body) = routes
                    .iter()
                    .find(|(needle, _, _)| request.contains(needle))
                    .map(|(_, status, body)| (*status, *body))
                    .unwrap_or((404, "{}"));
                if write!(
                    stream,
                    "HTTP/1.1 {status} STUB\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .is_err()
                {
                    return;
                }
            });
        }
    });
    format!("http://{addr}")
}

/// Namespace scope every test client is built with.
///
/// `AdminClient::new_scoped` is the only public constructor, so tests declare
/// a scope like production call sites do. The stub gateways ignore the token,
/// but this keeps the tests honest about the constructor's contract.
const TEST_NAMESPACES: [&str; 5] = ["team-alpha", "team-a", "team-b", "ferrum", "alpha"];

fn stub_env(url: String) -> EnvConfig {
    let mut env = base_env();
    env.gateway_url = Some(url);
    // Keep the failure paths instant: a retried 5xx would otherwise sleep
    // through the backoff schedule.
    env.gateway_max_retries = 0;
    env
}

#[tokio::test]
async fn connection_drop_after_create_delivery_is_not_replayed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let thread_received = Arc::clone(&received);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let received = Arc::clone(&thread_received);
            std::thread::spawn(move || {
                let mut bytes = [0_u8; 8192];
                if stream.read(&mut bytes).is_ok() {
                    // The complete request reached the server, then the
                    // connection vanished before any HTTP response. This is
                    // the ambiguous-after-delivery case RFC 9110 forbids a
                    // client from blindly replaying.
                    received.fetch_add(1, Ordering::SeqCst);
                }
                // Drop without a response.
            });
        }
    });

    let mut env = stub_env(format!("http://{addr}"));
    env.gateway_max_retries = 1;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u1",
        "namespace": "team-alpha",
        "targets": [{"host": "127.0.0.1", "port": 8080}],
    }))
    .unwrap();

    let error = client
        .create_upstream(&upstream, "team-alpha")
        .await
        .unwrap_err();
    assert!(
        matches!(error, gitforgeops::error::Error::HttpClient(_)),
        "{error:?}"
    );
    assert_eq!(
        received.load(Ordering::SeqCst),
        1,
        "a request delivered before the response connection dropped must not be replayed"
    );
}

#[tokio::test]
async fn connection_drop_after_restore_delivery_is_an_ambiguous_mutation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let thread_received = Arc::clone(&received);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let received = Arc::clone(&thread_received);
            std::thread::spawn(move || {
                let mut bytes = [0_u8; 8192];
                if stream.read(&mut bytes).is_ok() {
                    received.fetch_add(1, Ordering::SeqCst);
                }
                // The restore may have committed; deliberately drop without
                // a response to exercise the unknown-outcome path.
            });
        }
    });

    let env = stub_env(format!("http://{addr}"));
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let error = client
        .post_restore(
            &GatewayConfig::default(),
            "team-alpha",
            &super::conditional_fixtures::planned_extras(
                &GatewayConfig::default(),
                "team-alpha",
                BackupExtras::default(),
            ),
            false,
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, gitforgeops::error::Error::AmbiguousMutation(_)),
        "{error:?}"
    );
    assert_eq!(received.load(Ordering::SeqCst), 1);
}

// --- Delete tolerance --------------------------------------------------------

#[tokio::test]
async fn unclassified_mutation_403_is_upgraded_via_health() {
    // Some deployments answer a bare 403 with no read-only marker in the body.
    // Left as a generic ApiError it repeated once per resource; the health
    // re-check turns it back into the single run-stopping error.
    let url = spawn_stub_gateway(vec![
        ("DELETE /proxies/", 403, r#"{"error":"forbidden"}"#),
        (
            "GET /health",
            200,
            r#"{"status":"degraded","mode":"database","admin_writes_enabled":false}"#,
        ),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();

    let err = client
        .delete_if_match("Proxy", "p1", "team-alpha", "\"tag\"", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "expected the 403 to be upgraded, got: {err:?}"
    );
    assert!(err.to_string().contains("admin_writes_enabled=false"));
}

#[tokio::test]
async fn a_403_on_a_writable_gateway_stays_a_plain_api_error() {
    // A namespace-claim or role rejection is also 403 and must NOT be
    // mistaken for a read-only plane — that would abandon every other
    // namespace over one permission problem.
    let url = spawn_stub_gateway(vec![
        (
            "DELETE /proxies/",
            403,
            r#"{"error":"Namespace claim does not cover team-alpha"}"#,
        ),
        (
            "GET /health",
            200,
            r#"{"status":"ok","mode":"database","admin_writes_enabled":true}"#,
        ),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();

    let err = client
        .delete_if_match("Proxy", "p1", "team-alpha", "\"tag\"", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::ApiError { status: 403, .. }),
        "expected the 403 to stand, got: {err:?}"
    );
}

#[tokio::test]
async fn the_health_recheck_is_best_effort() {
    // An unreachable/erroring /health must leave the original 403 untouched
    // rather than inventing a verdict either way.
    let url = spawn_stub_gateway(vec![
        ("DELETE /proxies/", 403, r#"{"error":"forbidden"}"#),
        ("GET /health", 500, r#"{"error":"boom"}"#),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();

    let err = client
        .delete_if_match("Proxy", "p1", "team-alpha", "\"tag\"", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::ApiError { status: 403, .. }),
        "expected the original error, got: {err:?}"
    );
}

/// `reqwest::Error`'s `Display` appends `for url (…)`, and `FERRUM_GATEWAY_URL`
/// is a GitHub Environment secret. A connection failure must not echo the
/// configured host, port or path prefix into CI or local logs.
#[tokio::test]
async fn transport_failures_do_not_disclose_the_gateway_url() {
    // A port no concurrent test is assigned refuses the connection at once; the admin
    // client is then exercised on its non-retrying error path.
    let addr = super::promotion_tests::refused_port();

    let host = addr.ip().to_string();
    // With the colon, so the check stays specific for a one-digit port.
    let port = format!(":{}", addr.port());
    let env = stub_env(format!("http://{addr}"));
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();

    let error = client.get_health().await.unwrap_err().to_string();
    assert!(!error.contains(&host), "gateway host disclosed: {error}");
    assert!(!error.contains(&port), "gateway port disclosed: {error}");
    assert!(
        !error.contains("/health"),
        "gateway path disclosed: {error}"
    );
    assert!(
        !error.contains("for url"),
        "the URL suffix was not stripped: {error}"
    );
}

#[tokio::test]
async fn admin_mutations_reject_redirects_without_following_them() {
    let redirect_target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = redirect_target.local_addr().unwrap();
    let (target_tx, target_rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = redirect_target.accept() {
            target_tx.send(()).unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request);
            let _ = write!(
                stream,
                "HTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\n{{}}"
            );
        }
    });

    let source = TcpListener::bind("127.0.0.1:0").unwrap();
    let source_addr = source.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = source.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request);
        let body = r#"{"error":"redirect not permitted"}"#;
        write!(
            stream,
            "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://{target_addr}/captured\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let client =
        AdminClient::new_scoped(&stub_env(format!("http://{source_addr}")), TEST_NAMESPACES)
            .unwrap();
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u1",
        "namespace": "team-alpha",
        "targets": [{"host": "127.0.0.1", "port": 8080}],
    }))
    .unwrap();
    let error = client
        .create_upstream(&upstream, "team-alpha")
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 307, .. }
        ),
        "{error:?}"
    );
    // A bare "API error (307)" told the operator nothing, but the `Location`
    // usually names the secret-backed gateway URL — often as a normalized
    // variant GitHub's exact-value masking would not catch — so it must be
    // classified, never echoed. The hint the operator needs is the shape of
    // the move.
    let message = error.to_string();
    assert!(
        !message.contains(&target_addr.to_string()),
        "the redirect target must not be disclosed: {message}"
    );
    assert!(
        !message.contains("captured"),
        "the redirect path must not be disclosed: {message}"
    );
    assert!(message.contains("a different origin"), "{message}");
    assert!(message.contains("FERRUM_GATEWAY_URL"), "{message}");
    assert!(message.contains("never follows redirects"), "{message}");
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        target_rx.try_recv().is_err(),
        "the redirect target must never receive the admin mutation"
    );
}

/// A redirect whose `Location` sits on the gateway's own origin — the common
/// `/admin` → `/admin/` canonicalization — is classified without echoing the
/// host, port or path. This is exactly the normalized variant GitHub's
/// exact-value masking would not catch.
#[tokio::test]
async fn redirect_on_the_gateway_origin_is_classified_not_echoed() {
    let source = TcpListener::bind("127.0.0.1:0").unwrap();
    let source_addr = source.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = source.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request);
        let body = r#"{"error":"moved"}"#;
        write!(
            stream,
            "HTTP/1.1 301 Moved Permanently\r\nlocation: http://{source_addr}/admin/backup\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let client =
        AdminClient::new_scoped(&stub_env(format!("http://{source_addr}")), TEST_NAMESPACES)
            .unwrap();
    let message = client
        .get_backup_snapshot("team-alpha")
        .await
        .unwrap_err()
        .to_string();

    assert!(
        !message.contains(&source_addr.to_string()),
        "the gateway host:port must not be disclosed: {message}"
    );
    assert!(
        !message.contains("/admin/backup"),
        "the redirect path must not be disclosed: {message}"
    );
    assert!(
        message.contains("same origin under a different path"),
        "{message}"
    );
}

// --- Error mapping -----------------------------------------------------------

#[test]
fn read_only_403_maps_to_a_dedicated_error() {
    let err = map_api_error(
        403,
        r#"{"error":"Admin API is in read-only mode"}"#,
        RequestKind::Mutation,
    );
    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "expected GatewayReadOnly, got: {err:?}"
    );
    assert!(err.to_string().contains("read-only"));
}

#[test]
fn read_only_403_match_tolerates_rewording() {
    // The exact-string match missed every variant a real deployment produces —
    // a re-cased body, a middlebox prefix, a longer sentence from a newer
    // build — and each miss downgraded a whole-run stop into N per-resource
    // 403s that apply then plodded through.
    for body in [
        r#"{"error":"Admin API is in read-only mode"}"#,
        r#"{"error":"  admin api is in READ-ONLY MODE  "}"#,
        r#"{"error":"request rejected: the Admin API is in read-only mode (config database unavailable)"}"#,
        "Admin API is in read-only mode",
    ] {
        let err = map_api_error(403, body, RequestKind::Mutation);
        assert!(
            matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
            "expected GatewayReadOnly for {body:?}, got: {err:?}"
        );
    }

    assert!(is_read_only_refusal("Admin API is in READ-Only Mode"));
    assert!(!is_read_only_refusal(
        "Namespace claim does not cover team-alpha"
    ));
}

#[test]
fn other_403s_stay_generic_api_errors() {
    // Role/namespace-claim rejections are also 403 but are a different
    // problem, and must not short-circuit the apply as read-only.
    let err = map_api_error(
        403,
        r#"{"error":"Namespace claim does not cover team-alpha"}"#,
        RequestKind::Mutation,
    );
    assert!(matches!(
        err,
        gitforgeops::error::Error::ApiError { status: 403, .. }
    ));
}

#[test]
fn api_specs_409_is_actionable() {
    let err = map_api_error(
        409,
        r#"{"error":"restore would delete API specs","api_specs_at_risk":["spec-a","spec-b"],"confirmation_required":"confirm_api_spec_deletion=true"}"#,
        RequestKind::Restore,
    );
    assert!(matches!(err, gitforgeops::error::Error::ApiSpecsAtRisk(_)));
    let msg = err.to_string();
    assert!(msg.contains("2 spec(s)"), "should count the specs: {msg}");
    assert!(
        msg.contains("--confirm-api-spec-deletion"),
        "should name the opt-in flag: {msg}"
    );
}

#[test]
fn restore_rollback_failure_demands_manual_recovery() {
    let err = map_api_error(
        500,
        r#"{"error":"import failed","rollback":"incomplete","restore_errors":["proxy-a"]}"#,
        RequestKind::Restore,
    );
    assert!(matches!(
        err,
        gitforgeops::error::Error::RestoreNeedsManualRecovery(_)
    ));
    let msg = err.to_string();
    assert!(msg.contains("Do NOT re-run apply"), "got: {msg}");
    // `post_restore` withholds the gateway's text, so the variant carries
    // only the tool's remedy.
    assert!(!msg.contains("proxy-a"), "got: {msg}");
    assert!(!msg.contains("import failed"), "got: {msg}");
}

#[test]
fn applied_false_maps_to_committed_not_live() {
    let err = map_api_error(
        503,
        r#"{"error":"reload timed out","applied":false,"reason":"reload_timeout"}"#,
        RequestKind::Mutation,
    );
    match err {
        gitforgeops::error::Error::CommittedNotLive { reason, .. } => {
            assert_eq!(reason, "reload_timeout");
        }
        other => panic!("expected CommittedNotLive, got {other:?}"),
    }
}

#[test]
fn malformed_mutation_diagnostics_never_expose_response_or_parser_values() {
    const PRIVATE: &str = "malformed-response-secret-fixture";
    for kind in [
        RequestKind::Mutation,
        RequestKind::NonIdempotentMutation,
        RequestKind::Restore,
    ] {
        for body in [
            format!(r#"{{"applied":false,"applied":false,"error":"{PRIVATE}"}}"#),
            serde_json::json!({"applied": false, "reason": {"private": PRIVATE}}).to_string(),
            serde_json::json!({"applied": PRIVATE}).to_string(),
            format!(r#"{{"{PRIVATE}":"unfinished""#),
            format!("<html>{PRIVATE}</html>"),
        ] {
            for status in [200, 503] {
                let error = map_api_error(status, &body, kind);
                assert!(matches!(
                    error,
                    gitforgeops::error::Error::AmbiguousMutation(_)
                ));
                assert!(!format!("{error:?} {error}").contains(PRIVATE));
            }
        }
    }
}

#[test]
fn a_redirect_without_a_location_still_explains_itself() {
    let error = map_api_error(301, "", RequestKind::Read);
    let message = error.to_string();
    assert!(matches!(
        error,
        gitforgeops::error::Error::ApiError { status: 301, .. }
    ));
    assert!(message.contains("no usable `Location` header"), "{message}");
    assert!(message.contains("FERRUM_GATEWAY_URL"), "{message}");
}

#[test]
fn payload_too_large_names_the_limit_knob() {
    let err = map_api_error(413, r#"{"error":"body too large"}"#, RequestKind::Restore);
    assert!(err
        .to_string()
        .contains("FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB"));
}

/// Issue #339: the redirect explanation is one sentence stream, not a string
/// literal with the source indentation embedded in it.
#[test]
fn redirect_message_reads_with_single_spaces() {
    for location in [Some("https://gateway.example/admin"), Some("   "), None] {
        let message = gitforgeops::http_client::map_api_error_with_redirect_base(
            307,
            "",
            RequestKind::NonIdempotentMutation,
            location,
            None,
        )
        .to_string();
        assert!(!message.contains("  "), "{location:?}: {message:?}");
        assert!(
            message.contains("instead of a response. It "),
            "{location:?}: {message}"
        );
        assert!(
            message.contains("(scheme, host, port and any path prefix)"),
            "{message}"
        );
    }
}

/// The `Location` is described by how it relates to the configured base, never
/// by its own host, port or path — those are the secret-backed gateway URL.
#[test]
fn redirect_location_is_classified_against_the_configured_base() {
    let base = "https://gateway.example:9000";
    for (location, expected) in [
        (
            "https://gateway.example:9000/other",
            "same origin under a different path",
        ),
        ("https://gateway.example:9443/other", "a different origin"),
        ("http://gateway.example:9000/other", "changed scheme"),
        ("https://elsewhere.example/x", "a different origin"),
        ("/admin/", "same origin under a different path"),
        ("//elsewhere.example/x", "a different origin"),
    ] {
        let message = gitforgeops::http_client::map_api_error_with_redirect_base(
            301,
            "",
            RequestKind::Read,
            Some(location),
            Some(base),
        )
        .to_string();
        assert!(message.contains(expected), "{location}: {message}");
        assert!(
            !message.contains("gateway.example") && !message.contains("elsewhere.example"),
            "{location} disclosed its host: {message}"
        );
    }
}

/// Issue #339: only `/restore` gets restore-limit advice. A create or batch
/// 413 names the batch body cap incremental apply chunks under.
#[test]
fn payload_too_large_advice_depends_on_the_request_kind() {
    let body = r#"{"error":"body too large"}"#;
    for kind in [
        RequestKind::Restore,
        RequestKind::NonIdempotentMutation,
        RequestKind::Mutation,
        RequestKind::Read,
    ] {
        let error = map_api_error(413, body, kind);
        // Batch replay classification keys on the status, so it must survive.
        assert!(
            matches!(
                error,
                gitforgeops::error::Error::ApiError { status: 413, .. }
            ),
            "{kind:?}: {error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("body too large"), "{message}");
        let restore_advice = message.contains("FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB")
            || message.contains("incremental apply strategy");
        assert_eq!(
            restore_advice,
            kind == RequestKind::Restore,
            "{kind:?}: {message}"
        );
        let batch_advice =
            message.contains("POST /batch") && message.contains(&BATCH_MAX_BODY_BYTES.to_string());
        assert_eq!(
            batch_advice,
            kind == RequestKind::NonIdempotentMutation,
            "{kind:?}: {message}"
        );
    }
}

// --- Restore body ------------------------------------------------------------

fn backup_extras() -> BackupExtras {
    BackupExtras {
        api_specs: Some(serde_json::json!({
            "section_version": "2",
            "items": [{"id": "spec-a"}, {"id": "spec-b"}],
        })),
        gateway_trust_bundles: Some(serde_json::json!([{ "revision": 7 }])),
        namespace_registry: Some(serde_json::json!({
            "section_version": "1",
            "name": "team-alpha",
            "description": "Production APIs",
        })),
        unsupported_sections: Vec::new(),
        unmodeled_nested_fields: Vec::new(),
        ..BackupExtras::default()
    }
}

#[test]
fn restore_body_carries_the_api_spec_section_and_never_replays_trust_bundles() {
    // ferrum-edge validates `api_specs.items` against the tagged rows in the
    // same payload and rejects either half on its own, so the section has to
    // travel with the spec-owned graph the caller merged into the config.
    let extras = backup_extras();
    let body = build_restore_body(&GatewayConfig::default(), &extras, false).unwrap();
    assert_eq!(
        body.get("api_specs"),
        extras.api_specs.as_ref(),
        "the live section must be forwarded verbatim"
    );
    assert!(
        body.get("gateway_trust_bundles").is_none(),
        "an absent trust section preserves the live roots without a lost-update window"
    );
    assert!(
        body.get("namespace_registry").is_none(),
        "an absent namespace_registry section preserves the live namespace metadata"
    );
}

#[test]
fn restore_body_rejects_a_malformed_api_spec_section() {
    let extras = BackupExtras {
        api_specs: Some(serde_json::json!({"section_version": "2"})),
        ..Default::default()
    };
    let error = build_restore_body(&GatewayConfig::default(), &extras, false).unwrap_err();
    assert!(error.to_string().contains("`items` array"), "{error}");
}

#[test]
fn confirmed_restore_drops_api_specs_and_leaves_trust_unchanged() {
    let body = build_restore_body(&GatewayConfig::default(), &backup_extras(), true).unwrap();
    assert!(
        body.get("api_specs").is_none(),
        "the destructive opt-in must omit the section so /restore deletes it"
    );
    assert!(
        body.get("gateway_trust_bundles").is_none(),
        "an absent trust section preserves the live value without replaying a stale backup"
    );
}

#[test]
fn restore_body_omits_absent_sections_entirely() {
    // Three-valued trust-bundle contract: absent = no-op, present-empty =
    // revoke. A backup that omitted the section must restore as a no-op, so we
    // must not synthesize an empty array.
    let body =
        build_restore_body(&GatewayConfig::default(), &BackupExtras::default(), false).unwrap();
    assert!(body.get("api_specs").is_none());
    assert!(body.get("gateway_trust_bundles").is_none());
}

#[test]
fn restore_body_omits_an_authoritative_empty_api_spec_section() {
    let extras = BackupExtras {
        api_specs: Some(serde_json::json!({
            "section_version": "2",
            "items": [],
        })),
        gateway_trust_bundles: Some(serde_json::json!([{"revision": 7}])),
        unsupported_sections: Vec::new(),
        unmodeled_nested_fields: Vec::new(),
        ..BackupExtras::default()
    };
    let body = build_restore_body(&GatewayConfig::default(), &extras, false).unwrap();
    assert!(body.get("api_specs").is_none());
    assert!(body.get("gateway_trust_bundles").is_none());
    assert_eq!(body["version"], "1");
}

#[test]
fn backup_extras_counts_report_what_was_carried() {
    let extras = backup_extras();
    assert_eq!(extras.api_spec_count(), 2);
    assert_eq!(extras.trust_bundle_count(), 1);

    let none = BackupExtras::default();
    assert_eq!(none.api_spec_count(), 0);
    assert_eq!(none.trust_bundle_count(), 0);
}

#[test]
fn backup_snapshot_parses_the_full_envelope() {
    let snapshot = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "ferrum_version": "2.4.0",
            "exported_at": "2026-08-24T00:00:00Z",
            "source": "database",
            "counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0, "upstreams": 0,
                "api_specs": 1, "gateway_trust_bundles": 0
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": [],
            "api_specs": {"section_version": "2", "items": [{"id": "spec-a"}]},
            "gateway_trust_bundles": [],
            "namespace_registry": {"section_version": "1", "name": "default", "description": "Default"}
        }"#,
    )
    .unwrap();

    assert_eq!(snapshot.ferrum_version.as_deref(), Some("2.4.0"));
    assert_eq!(snapshot.source.as_deref(), Some("database"));
    assert_eq!(snapshot.extras.api_spec_count(), 1);
    // Present-but-empty is distinct from absent and must survive the round trip.
    assert_eq!(
        snapshot.extras.gateway_trust_bundles,
        Some(serde_json::json!([]))
    );
    assert_eq!(
        snapshot.extras.namespace_registry,
        Some(
            serde_json::json!({"section_version": "1", "name": "default", "description": "Default"})
        )
    );
    assert!(snapshot.config.proxies.is_empty());
    assert!(snapshot.counts.is_some());
    assert!(snapshot.unsupported_sections.is_empty());
}

#[test]
fn backup_snapshot_names_unknown_top_level_sections() {
    let snapshot = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": [],
            "future_z": {},
            "future_a": []
        }"#,
    )
    .unwrap();

    assert_eq!(
        snapshot.unsupported_sections,
        vec!["future_a".to_string(), "future_z".to_string()]
    );
}

#[test]
fn backup_snapshot_rejects_malformed_inventory_sections() {
    for (section, malformed) in [
        ("api_specs", serde_json::json!([])),
        (
            "api_specs",
            serde_json::json!({"section_version": "2", "items": {}}),
        ),
        ("gateway_trust_bundles", serde_json::json!({})),
        ("namespace_registry", serde_json::json!([])),
        (
            "namespace_registry",
            serde_json::json!({"section_version": "2", "name": "default"}),
        ),
        (
            "namespace_registry",
            serde_json::json!({"section_version": "1", "name": ""}),
        ),
        (
            "namespace_registry",
            serde_json::json!({"section_version": "1", "name": "default", "unknown": true}),
        ),
        (
            "namespace_registry",
            serde_json::json!({"section_version": "1", "name": "default", "description": "é".repeat(1025)}),
        ),
    ] {
        let mut backup = serde_json::json!({
            "version": "1",
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        });
        backup
            .as_object_mut()
            .unwrap()
            .insert(section.to_string(), malformed);
        let error = BackupSnapshot::from_value(backup).unwrap_err().to_string();
        assert!(error.contains(section), "{error}");
    }
}

#[test]
fn backup_snapshot_rejects_malformed_source_metadata() {
    let error = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "ferrum_version": 240,
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("ferrum_version"), "{error}");
}

#[test]
fn backup_snapshot_rejects_missing_malformed_and_mismatched_count_seals() {
    for counts in [
        serde_json::json!([]),
        serde_json::json!({
            "proxies": 0, "consumers": 0, "plugin_configs": 0
        }),
        serde_json::json!({
            "proxies": 1, "consumers": 0, "plugin_configs": 0, "upstreams": 0
        }),
        serde_json::json!({
            "proxies": "zero", "consumers": 0, "plugin_configs": 0, "upstreams": 0
        }),
    ] {
        let mut backup = serde_json::json!({
            "version": "1",
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        });
        backup
            .as_object_mut()
            .unwrap()
            .insert("counts".to_string(), counts);
        let error = BackupSnapshot::from_value(backup).unwrap_err().to_string();
        assert!(error.contains("counts"), "{error}");
    }
}

/// Import decodes strictly: the document becomes the repository's permanent
/// desired state, so a seal that disagrees means it may be truncated.
fn import_decode(body: &str) -> gitforgeops::error::Result<BackupSnapshot> {
    BackupSnapshot::from_value(serde_json::from_str(body).expect("valid json"))
}

#[test]
fn backup_snapshot_validates_file_resource_count_seal() {
    let error = import_decode(
        r#"{
            "version": "1",
            "resource_counts": {
                "proxies": 0, "consumers": 1, "plugin_configs": 0, "upstreams": 0
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("resource_counts.consumers"), "{error}");
}

#[test]
fn file_resource_count_seal_allows_only_an_omitted_zero_upstream_count() {
    let snapshot = import_decode(
        r#"{
            "version": "1",
            "resource_counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap();
    assert_eq!(snapshot.resource_counts.unwrap()["upstreams"], 0);

    let error = import_decode(
        r#"{
            "version": "1",
            "resource_counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0
            },
            "proxies": [], "consumers": [], "plugin_configs": [],
            "upstreams": [{
                "id": "u1", "namespace": "ferrum",
                "targets": [{"host": "127.0.0.1", "port": 8080}]
            }]
        }"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("missing required count 'upstreams'"),
        "{error}"
    );

    let error = import_decode(
        r#"{
            "version": "1",
            "resource_counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0, "upstreams": 1
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("resource_counts.upstreams"), "{error}");
}

/// Read-only live comparisons preserve compatibility with seal variants, but
/// mutation paths must reject every mismatch before trusting the resource
/// arrays as authoritative.
#[test]
fn live_backup_reads_downgrade_count_seal_mismatches_to_advisories() {
    for body in [
        // A gateway that omits `counts.upstreams` entirely.
        r#"{
            "version": "1",
            "counts": {"proxies": 0, "consumers": 0, "plugin_configs": 0},
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
        // A cached-fallback export that elides api_specs but keeps its count.
        r#"{
            "version": "1",
            "counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0, "upstreams": 0,
                "api_specs": 3
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
        // An outright mismatch on a managed kind.
        r#"{
            "version": "1",
            "resource_counts": {
                "proxies": 0, "consumers": 7, "plugin_configs": 0, "upstreams": 0
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    ] {
        let snapshot = BackupSnapshot::from_body(body).expect("live read must not fail");
        assert!(
            !snapshot.seal_violations.is_empty(),
            "the disagreement must still be recorded: {body}"
        );
        assert!(snapshot.seal_violation_notice().is_some());
        let mutation_error = snapshot
            .require_consistent_seal("ferrum")
            .expect_err("a mismatched seal must never authorize a mutation")
            .to_string();
        assert!(mutation_error.contains("refusing to mutate namespace 'ferrum'"));
        assert!(mutation_error.contains("snapshot may be truncated"));
        // A seal that disagrees is discarded rather than half-retained.
        assert!(snapshot.counts.is_none() || snapshot.resource_counts.is_none());

        // The same document is refused outright on the import path.
        assert!(import_decode(body).is_err(), "{body}");
    }
}

/// An agreeing seal still round-trips on a live read.
#[test]
fn live_backup_reads_keep_a_seal_that_agrees() {
    let snapshot = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "counts": {"proxies": 0, "consumers": 0, "plugin_configs": 0, "upstreams": 0},
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap();

    assert!(snapshot.seal_violations.is_empty());
    snapshot
        .require_consistent_seal("ferrum")
        .expect("an agreeing seal is safe for mutation");
    assert_eq!(snapshot.counts.unwrap()["proxies"], 0);
}

#[test]
fn backup_snapshot_does_not_copy_opaque_count_values_into_import_metadata() {
    let snapshot = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "counts": {
                "proxies": 0, "consumers": 0, "plugin_configs": 0, "upstreams": 0,
                "future_private_note": "must-not-enter-the-import-manifest"
            },
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": []
        }"#,
    )
    .unwrap();

    let retained = snapshot.counts.unwrap();
    assert!(retained.get("future_private_note").is_none(), "{retained}");
    assert_eq!(retained["proxies"], 0);
}

/// A realistic, complete `GET /backup` body: every top-level section
/// ferrum-edge's `BackupPayload` can emit, populated the way a namespace with
/// both repo-owned and API-spec-owned resources actually looks.
const FULL_BACKUP: &str = include_str!("../fixtures/backup/full-backup.json");

#[test]
fn a_complete_gateway_backup_has_no_unsupported_sections() {
    // `KNOWN_TOP_LEVEL` is what decides whether full replace is possible at
    // all, and it fails closed. Pin it to a whole real envelope so a section
    // added to the companion's `BackupPayload` shows up here as a red test
    // rather than as a refused `full_replace` in somebody's pipeline.
    let snapshot = BackupSnapshot::from_body(FULL_BACKUP).expect("fixture parses");

    assert!(
        snapshot.extras.unsupported_sections.is_empty(),
        "unrecognized backup section(s): {:?}",
        snapshot.extras.unsupported_sections
    );

    assert_eq!(snapshot.ferrum_version.as_deref(), Some("2.9.1"));
    assert_eq!(snapshot.source.as_deref(), Some("database"));
    assert!(!snapshot.cached);

    assert_eq!(snapshot.config.proxies.len(), 2);
    assert_eq!(snapshot.config.consumers.len(), 1);
    assert_eq!(snapshot.config.plugin_configs.len(), 2);
    assert_eq!(snapshot.config.upstreams.len(), 2);
    assert_eq!(snapshot.extras.api_spec_count(), 1);
    assert_eq!(snapshot.extras.trust_bundle_count(), 1);

    // The ownership tags are what full replace has to carry through; losing
    // them in the permissive schema would silently hand the spec importer's
    // rows to the prune path.
    assert_eq!(
        snapshot
            .config
            .proxies
            .iter()
            .filter_map(|proxy| proxy.api_spec_id.as_deref())
            .collect::<Vec<_>>(),
        vec!["spec-orders"]
    );
    assert_eq!(
        snapshot
            .config
            .upstreams
            .iter()
            .filter_map(|upstream| upstream.api_spec_id.as_deref())
            .collect::<Vec<_>>(),
        vec!["spec-orders"]
    );
    assert_eq!(
        snapshot
            .config
            .plugin_configs
            .iter()
            .filter_map(|plugin| plugin.api_spec_id.as_deref())
            .collect::<Vec<_>>(),
        vec!["spec-orders"]
    );
}

#[test]
fn a_complete_gateway_backup_round_trips_into_a_restore_body() {
    let snapshot = BackupSnapshot::from_body(FULL_BACKUP).expect("fixture parses");
    let body = build_restore_body(&snapshot.config, &snapshot.extras, false).unwrap();

    // Every section `/restore` accepts, and nothing it does not.
    assert_eq!(body["api_specs"]["items"][0]["id"], "spec-orders");
    assert!(body.get("gateway_trust_bundles").is_none());
    for section in [
        "version",
        "proxies",
        "consumers",
        "plugin_configs",
        "upstreams",
    ] {
        assert!(body.get(section).is_some(), "missing {section}");
    }
}

#[test]
fn backup_snapshot_retains_unknown_section_names_for_restore_safety() {
    let snapshot = BackupSnapshot::from_body(
        r#"{
            "version": "1",
            "proxies": [], "consumers": [], "plugin_configs": [], "upstreams": [],
            "future_z": {},
            "future_a": []
        }"#,
    )
    .unwrap();

    assert_eq!(
        snapshot.extras.unsupported_sections,
        vec!["future_a".to_string(), "future_z".to_string()]
    );
}

// --- Batch -------------------------------------------------------------------

/// Build resources through serde so these tests stay decoupled from the
/// (permissive, frequently extended) schema struct's field list.
fn upstream(id: &str) -> Upstream {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "team-alpha",
        "targets": [{"host": "10.0.0.1", "port": 8080}],
    }))
    .expect("upstream fixture")
}

fn proxy(id: &str) -> Proxy {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "team-alpha",
        "listen_path": format!("/{id}"),
        "backend_host": "localhost",
        "backend_port": 8080,
    }))
    .expect("proxy fixture")
}

#[test]
fn split_batch_keeps_one_chunk_when_it_fits() {
    let batch = BatchCreate {
        upstreams: vec![upstream("u1")],
        proxies: vec![proxy("p1")],
        ..BatchCreate::default()
    };
    let chunks = split_batch(batch, BATCH_MAX_BODY_BYTES).unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].len(), 2);
}

#[test]
fn split_batch_preserves_dependency_order_across_chunks() {
    // A tiny budget forces one resource per chunk. Upstreams must all land
    // before the proxies that reference them, or the gateway rejects the
    // proxy with "upstream_id '…' does not exist".
    let batch = BatchCreate {
        upstreams: vec![upstream("u1"), upstream("u2")],
        proxies: vec![proxy("p1"), proxy("p2")],
        ..BatchCreate::default()
    };
    let chunks = split_batch(batch, 600).unwrap();
    assert!(chunks.len() > 1, "expected the budget to force chunking");

    let order: Vec<&str> = chunks
        .iter()
        .flat_map(|c| {
            c.upstreams
                .iter()
                .map(|_| "upstream")
                .chain(c.proxies.iter().map(|_| "proxy"))
        })
        .collect();
    let first_proxy = order.iter().position(|k| *k == "proxy").unwrap();
    let last_upstream = order.iter().rposition(|k| *k == "upstream").unwrap();
    assert!(
        last_upstream < first_proxy,
        "upstreams must precede proxies across chunk boundaries: {order:?}"
    );
    assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), 4);
}

#[test]
fn split_batch_on_empty_input_produces_no_requests() {
    assert!(split_batch(BatchCreate::default(), BATCH_MAX_BODY_BYTES)
        .unwrap()
        .is_empty());
}

#[test]
fn split_batch_keeps_proxy_plugin_components_together_without_reordering_associations() {
    let mut first = proxy("p1");
    first.plugins = serde_json::from_value(serde_json::json!([
        {"plugin_config_id": "shared"}, {"plugin_config_id": "scoped"},
    ]))
    .unwrap();
    let mut second = proxy("p2");
    second.plugins = serde_json::from_value(serde_json::json!([
        {"plugin_config_id": "shared"},
    ]))
    .unwrap();
    let batch = BatchCreate {
        upstreams: vec![upstream("u1")],
        proxies: vec![first, second, proxy("independent")],
        plugin_configs: serde_json::from_value(serde_json::json!([
            {
                "id": "scoped", "namespace": "team-alpha", "plugin_name": "cors",
                "scope": "proxy", "proxy_id": "p1", "config": {},
            },
            {
                "id": "shared", "namespace": "team-alpha", "plugin_name": "cors",
                "scope": "proxy_group", "config": {},
            },
        ]))
        .unwrap(),
        ..Default::default()
    };
    // Even a deliberately tiny budget cannot split a dependency component.
    let mut reordered = batch.clone();
    reordered.proxies.reverse();
    reordered.plugin_configs.reverse();
    let chunks = split_batch(batch, 600).unwrap();
    assert_eq!(
        serde_json::to_value(split_batch(reordered, 600).unwrap()).unwrap(),
        serde_json::to_value(&chunks).unwrap()
    );
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].upstreams[0].id, "u1");
    assert_eq!(chunks[1].proxies.len(), 2);
    assert_eq!(chunks[1].plugin_configs.len(), 2);
    assert_eq!(chunks[2].proxies[0].id, "independent");
    assert_eq!(chunks.iter().map(BatchCreate::len).sum::<usize>(), 6);
    assert_eq!(chunks[1].proxies[0].plugins[0].plugin_config_id, "shared");
    assert_eq!(chunks[1].proxies[0].plugins[1].plugin_config_id, "scoped");
}

#[test]
fn split_batch_sends_unattached_plugin_configs_before_any_proxy() {
    let mut route = proxy("p1");
    route.plugins =
        serde_json::from_value(serde_json::json!([{"plugin_config_id": "a-scoped"}])).unwrap();
    let batch = BatchCreate {
        proxies: vec![route],
        plugin_configs: serde_json::from_value(serde_json::json!([
            {
                "id": "a-scoped", "namespace": "team-alpha", "plugin_name": "cors",
                "scope": "proxy", "proxy_id": "p1", "config": {},
            },
            {
                "id": "z-global", "namespace": "team-alpha", "plugin_name": "key_auth",
                "scope": "global", "config": {},
            },
        ]))
        .unwrap(),
        ..Default::default()
    };
    let chunks = split_batch(batch, 600).unwrap();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].plugin_configs[0].id, "z-global");
    assert!(chunks[0].proxies.is_empty());
    assert_eq!(chunks[1].proxies[0].id, "p1");
    assert_eq!(chunks[1].plugin_configs[0].id, "a-scoped");
}

#[test]
fn batch_counts_mirror_the_payload() {
    let batch = BatchCreate {
        upstreams: vec![upstream("u1"), upstream("u2")],
        proxies: vec![proxy("p1")],
        ..BatchCreate::default()
    };
    let counts = batch.counts();
    assert_eq!(counts.upstreams, 2);
    assert_eq!(counts.proxies, 1);
    assert_eq!((counts.consumers, counts.plugin_configs), (0, 0));
}

#[test]
fn batch_payload_omits_empty_sections() {
    // `BatchCreateRequest` is `additionalProperties: false` and create-only;
    // sending `version` or empty arrays is needless surface.
    let batch = BatchCreate {
        upstreams: vec![upstream("u1")],
        ..BatchCreate::default()
    };
    let json = serde_json::to_value(&batch).unwrap();
    assert!(json.get("upstreams").is_some());
    assert!(json.get("proxies").is_none());
    assert!(json.get("version").is_none());
}

// --- Health preflight --------------------------------------------------------

#[test]
fn write_block_reason_passes_a_writable_gateway() {
    let health = serde_json::from_str::<HealthStatus>(
        r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true}"#,
    )
    .unwrap();
    assert!(write_block_reason(&health).is_none());
}

#[test]
fn write_block_reason_flags_read_only_mode() {
    let health = serde_json::from_str::<HealthStatus>(
        r#"{"status":"degraded","ready":true,"mode":"database","admin_writes_enabled":false}"#,
    )
    .unwrap();
    let reason = write_block_reason(&health).expect("should block");
    assert!(reason.contains("admin_writes_enabled=false"), "{reason}");
}

#[test]
fn write_block_reason_flags_modes_that_never_accept_writes() {
    for mode in ["file", "dp", "mesh", "node_agent", "FILE"] {
        let health = serde_json::from_str::<HealthStatus>(&format!(
            r#"{{"status":"ok","ready":true,"mode":"{mode}"}}"#
        ))
        .unwrap();
        assert!(
            write_block_reason(&health).is_some(),
            "{mode} mode is read-only unconditionally"
        );
    }
}

#[test]
fn write_block_reason_tolerates_a_sparse_health_body() {
    // Older builds (or an unauthenticated projection) report only status/ready.
    // Absence of the flag is not evidence of read-only mode.
    let health = serde_json::from_str::<HealthStatus>(r#"{"status":"ok","ready":true}"#).unwrap();
    assert!(write_block_reason(&health).is_none());
}

#[test]
fn health_fields_gitforgeops_does_not_act_on_never_fail_the_preflight() {
    // Only the fields the write gate reads are modeled (#695): an unmodeled
    // field of an unexpected shape must not turn a writable gateway into a
    // health-parse failure.
    let health = serde_json::from_str::<HealthStatus>(
        r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true,"config_rejected":{"reason":"older document"}}"#,
    )
    .unwrap();
    assert!(write_block_reason(&health).is_none());
}

// --- Namespace-bounded tokens (Ferrum Edge v0.9.16) -------------------------
//
// Edge v0.9.16 bounds an admin JWT carrying an `ns` claim to the
// namespace-scoped routes for its claimed namespaces plus an allowlist of
// global ones. Each route class GitForgeOps reaches with such a token:
//
// * namespace-scoped (`/backup`, `/restore`, `/batch`, resource CRUD, consumer
//   verification, `/config/export`): always sent with an `X-Ferrum-Namespace`
//   inside the claim (`conditional_snapshot_tests`);
// * allowlisted `GET /health`: the detailed tier (v0.9.15) or the tenant tier
//   (v0.9.16) reports the write state, the minimal tier does not (below);
// * allowlisted `GET /namespaces`: filtered to the claim; the doctor's token
//   proof (`doctor_tests`);
// * fleet-global `GET /cluster`: `403`, reported as a namespace-scoped
//   refusal, never as a rejected token (below and `doctor_tests`).

/// Ferrum Edge v0.9.15's detailed tier (abridged), served to any valid admin
/// JWT whether or not it carries an `ns` claim.
const DETAILED_HEALTH: &str = r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true,"database":{"status":"connected","type":"postgres"},"cached_config":{"available":false}}"#;

/// Ferrum Edge v0.9.16's tenant tier, served to a token with an `ns` claim.
const TENANT_HEALTH: &str = r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true,"namespace":{"active":"team-alpha","serving_scope":"single_namespace_data_plane","data_plane_single_namespace":true}}"#;

/// The minimal tier: an unauthenticated probe, or a token the gateway does
/// not serve more.
const MINIMAL_HEALTH: &str = r#"{"status":"ok","ready":true}"#;

#[test]
fn the_write_state_is_read_from_the_detailed_and_tenant_health_tiers() {
    use gitforgeops::http_client::require_writes_enabled;
    for body in [DETAILED_HEALTH, TENANT_HEALTH] {
        let health = serde_json::from_str::<HealthStatus>(body).unwrap();
        assert_eq!(health.admin_writes_enabled, Some(true), "{body}");
        for bounded in [true, false] {
            require_writes_enabled(&health, bounded).unwrap();
        }
    }
}

#[test]
fn a_minimal_health_tier_is_an_unknown_write_state_not_a_writable_one() {
    use gitforgeops::http_client::require_writes_enabled;
    let health = serde_json::from_str::<HealthStatus>(MINIMAL_HEALTH).unwrap();
    for bounded in [true, false] {
        let error = require_writes_enabled(&health, bounded).unwrap_err();
        assert!(
            matches!(
                error,
                gitforgeops::error::Error::GatewayWriteStateUnknown(_)
            ),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("admin_writes_enabled"), "{message}");
        assert!(message.contains("nothing was written"), "{message}");
        if bounded {
            assert!(message.contains("`ns` claim"), "{message}");
            assert!(message.contains("tenant tier"), "{message}");
            assert!(message.contains("do not switch"), "{message}");
        } else {
            assert!(message.contains("signing secret"), "{message}");
        }
    }
}

#[test]
fn a_tenant_tier_that_reports_writes_disabled_is_read_only() {
    use gitforgeops::http_client::require_writes_enabled;
    let body = TENANT_HEALTH.replace(
        r#""admin_writes_enabled":true"#,
        r#""admin_writes_enabled":false"#,
    );
    let health = serde_json::from_str::<HealthStatus>(&body).unwrap();
    let error = require_writes_enabled(&health, true).unwrap_err();
    assert!(
        matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{error:?}"
    );
}

#[test]
fn only_a_client_with_a_namespace_scope_is_namespace_bounded() {
    let env = base_env();
    let scoped = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    assert!(scoped.is_namespace_bounded());
    let empty: [&str; 0] = [];
    let unscoped = AdminClient::new_scoped(&env, empty).unwrap();
    assert!(!unscoped.is_namespace_bounded());
    // Blank entries are dropped, so they do not make a claim either.
    let blank = AdminClient::new_scoped(&env, [""]).unwrap();
    assert!(!blank.is_namespace_bounded());
}

#[tokio::test]
async fn a_cluster_refusal_of_a_namespace_scoped_token_is_reported_as_such() {
    let url = spawn_stub_gateway(vec![(
        "GET /cluster ",
        403,
        r#"{"error":"global route '/cluster' is unavailable to admin JWTs with an `ns` claim"}"#,
    )]);
    let scoped = AdminClient::new_scoped(&stub_env(url.clone()), TEST_NAMESPACES).unwrap();
    assert_eq!(
        scoped.convergence_report().await,
        gitforgeops::http_client::CONVERGENCE_NAMESPACE_BOUNDED
    );
    let empty: [&str; 0] = [];
    let unscoped = AdminClient::new_scoped(&stub_env(url), empty).unwrap();
    assert_eq!(
        unscoped.convergence_report().await,
        gitforgeops::http_client::CONVERGENCE_UNAVAILABLE
    );
}

#[tokio::test]
async fn a_readable_cluster_view_keeps_the_full_convergence_line() {
    let url = spawn_stub_gateway(vec![(
        "GET /cluster ",
        200,
        r#"{"mode":"database","message":"no cluster"}"#,
    )]);
    let scoped = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    assert_eq!(
        scoped.convergence_report().await,
        "convergence: mode=database (no cluster)"
    );
}

// --- GET /cluster + convergence summary --------------------------------------

#[test]
fn cluster_status_parses_cp_shape() {
    let body = r#"{
      "mode": "cp",
      "connected_data_planes": 2,
      "data_planes": [
        {"node_id":"abc-123","version":"0.9.0","namespace":"ferrum","status":"online",
         "connected_at":"2025-01-15T10:30:00Z","last_sync_at":"2025-01-15T10:35:00Z"},
        {"node_id":"def-456","version":"0.9.0","namespace":"staging","status":"online",
         "connected_at":"2025-01-15T10:31:00Z","last_sync_at":"2025-01-15T10:32:00Z"}
      ],
      "connected_mesh_nodes": 1,
      "mesh_nodes": [
        {"node_id":"mesh-789","version":"0.9.0","namespace":"ferrum","status":"online",
         "connected_at":"2025-01-15T10:32:00Z","last_sync_at":"2025-01-15T10:40:00Z"}
      ]
    }"#;

    let status: ClusterStatus = serde_json::from_str(body).expect("cp shape parses");
    assert_eq!(status.mode.as_deref(), Some("cp"));
    assert_eq!(status.data_planes.len(), 2);
    assert_eq!(status.mesh_nodes.len(), 1);

    let summary = convergence_summary(&status);
    assert!(summary.contains("2 data-plane node(s)"), "{summary}");
    assert!(summary.contains("1 mesh node(s)"), "{summary}");
    // Oldest across BOTH node lists, not just the first one.
    assert!(
        summary.contains("oldest last_sync_at 2025-01-15T10:32:00Z"),
        "{summary}"
    );
    assert!(!summary.contains("WARNING"), "{summary}");
}

#[test]
fn cluster_status_parses_dp_shape_and_warns_on_divergence() {
    let body = r#"{
      "mode": "dp",
      "control_plane": {
        "url": "http://cp-host:50051",
        "status": "online",
        "is_primary": true,
        "connected_since": "2025-01-15T10:30:00Z",
        "last_config_received_at": "2025-01-15T10:35:00Z",
        "config_diverged": true,
        "config_diverged_since": "2025-01-15T10:36:00Z",
        "config_divergence_recoveries_total": 3
      }
    }"#;

    let status: ClusterStatus = serde_json::from_str(body).expect("dp shape parses");
    let summary = convergence_summary(&status);
    assert!(summary.contains("http://cp-host:50051"), "{summary}");
    assert!(summary.contains("online"), "{summary}");
    assert!(
        summary.contains("last config received 2025-01-15T10:35:00Z"),
        "{summary}"
    );
    assert!(
        summary.contains("WARNING: config_diverged since 2025-01-15T10:36:00Z"),
        "{summary}"
    );
}

#[test]
fn cluster_status_parses_informational_shape() {
    let body =
        r#"{"mode":"database","message":"cluster status is only meaningful in CP/DP modes"}"#;

    let status: ClusterStatus = serde_json::from_str(body).expect("informational shape parses");
    let summary = convergence_summary(&status);
    assert!(summary.contains("mode=database"), "{summary}");
    assert!(summary.contains("only meaningful in CP/DP"), "{summary}");
    assert!(!summary.contains("WARNING"), "{summary}");
}

#[test]
fn cluster_status_tolerates_missing_fields() {
    // Every field optional: an empty object, a node with no timestamps, and an
    // unknown extra key must all survive. The endpoint is advisory; a shape
    // this build has not seen must not become an error.
    let empty: ClusterStatus = serde_json::from_str("{}").expect("empty object parses");
    assert!(empty.mode.is_none());
    let summary = convergence_summary(&empty);
    assert!(summary.contains("mode=unknown"), "{summary}");

    let partial: ClusterStatus = serde_json::from_str(
        r#"{"mode":"cp","data_planes":[{"node_id":"a"}],"future_field":{"nested":1}}"#,
    )
    .expect("partial + unknown fields parse");
    assert_eq!(partial.data_planes.len(), 1);
    assert!(partial.data_planes[0].last_sync_at.is_none());
    let summary = convergence_summary(&partial);
    assert!(summary.contains("1 data-plane node(s)"), "{summary}");
    assert!(summary.contains("no last_sync_at reported"), "{summary}");
}

#[test]
fn convergence_summary_warns_on_per_node_divergence() {
    let status: ClusterStatus = serde_json::from_str(
        r#"{"mode":"cp","connected_data_planes":1,
            "data_planes":[{"node_id":"a","last_sync_at":"2025-01-15T10:35:00Z",
                            "config_diverged":true}]}"#,
    )
    .expect("parses");

    let summary = convergence_summary(&status);
    assert!(
        summary.contains("WARNING: at least one node reports config_diverged"),
        "{summary}"
    );
}

#[test]
fn convergence_summary_ignores_unparsable_timestamps() {
    // A garbage stamp must not become the headline "oldest" value.
    let status: ClusterStatus = serde_json::from_str(
        r#"{"mode":"cp","connected_data_planes":2,
            "data_planes":[{"node_id":"a","last_sync_at":"not-a-timestamp"},
                           {"node_id":"b","last_sync_at":"2025-01-15T10:35:00Z"}]}"#,
    )
    .expect("parses");

    let summary = convergence_summary(&status);
    assert!(
        summary.contains("oldest last_sync_at 2025-01-15T10:35:00Z"),
        "{summary}"
    );
    assert!(!summary.contains("not-a-timestamp"), "{summary}");
}

#[test]
fn convergence_summary_orders_by_instant_not_string() {
    // 09:00-01:00 is 10:00Z, which is LATER than 09:30Z despite sorting
    // earlier lexicographically.
    let status: ClusterStatus = serde_json::from_str(
        r#"{"mode":"cp","connected_data_planes":2,
            "data_planes":[{"node_id":"a","last_sync_at":"2025-01-15T09:00:00-01:00"},
                           {"node_id":"b","last_sync_at":"2025-01-15T09:30:00Z"}]}"#,
    )
    .expect("parses");

    let summary = convergence_summary(&status);
    assert!(
        summary.contains("oldest last_sync_at 2025-01-15T09:30:00Z"),
        "{summary}"
    );
}

#[test]
fn scoped_backup_requires_explicit_matching_namespace_for_every_resource_kind() {
    use gitforgeops::http_client::BackupSnapshot;

    for section in ["proxies", "consumers", "upstreams", "plugin_configs"] {
        for namespace in ["ferrum", "team"] {
            for wire_namespace in [None, Some("foreign"), Some(namespace)] {
                let mut row = serde_json::json!({
                    "id": "row", "username": "row", "targets": [],
                    "plugin_name": "key_auth", "scope": "global"
                });
                if let Some(value) = wire_namespace {
                    row["namespace"] = value.into();
                }
                let mut body = serde_json::json!({});
                body[section] = serde_json::json!([row]);
                let result = BackupSnapshot::from_scoped_body(&body.to_string(), namespace);
                assert_eq!(
                    result.is_ok(),
                    wire_namespace == Some(namespace),
                    "{result:?}"
                );
                if let Err(error) = result {
                    assert!(error.to_string().contains("row"));
                }
            }
        }
    }
}

/// The admin token, and the consumer credentials in request bodies, never
/// travel in cleartext to anything but a literal loopback IP, whatever was
/// configured. The refusal names no part of the secret-backed URL.
#[test]
fn the_admin_client_never_sends_its_token_in_cleartext_to_a_remote_host() {
    for (url, accepted) in [
        ("https://gateway.example:9000", true),
        ("HTTPS://gateway.example:9000/admin/", true),
        ("http://127.0.0.1:9000", true),
        ("http://127.255.255.254:9000", true),
        ("http://[::1]:9000", true),
        ("http://localhost:9000", false),
        ("http://localhost.:9000", false),
        ("http://127.0.0.1.example:9000", false),
        ("http://[::ffff:127.0.0.1]:9000", false),
        ("http://gateway.example:9000", false),
        ("http://10.0.0.5:9000", false),
        ("http://192.168.1.5:9000", false),
        ("http://[::]:9000", false),
        ("ftp://127.0.0.1:9000", false),
    ] {
        for viewer in [false, true] {
            let mut env = base_env();
            env.gateway_url = Some(url.to_string());
            env.allow_insecure_http = true;
            env.tls_no_verify = true;
            env.admin_jwt_viewer_secret = Some("test-viewer-secret-at-least-32-chars".to_string());
            let built = if viewer {
                env.admin_jwt_secret = None;
                AdminClient::new_viewer_scoped(&env, TEST_NAMESPACES)
            } else {
                AdminClient::new_scoped(&env, TEST_NAMESPACES)
            };
            assert_eq!(built.is_ok(), accepted, "{url}, viewer={viewer}");
            if let Err(error) = built {
                let message = error.to_string();
                assert!(message.contains("literal loopback IP"), "{message}");
                assert!(!message.contains("gateway.example"), "{message}");
                assert!(!message.contains("10.0.0.5"), "{message}");
            }
        }
    }
}

#[test]
fn both_admin_credential_tiers_refuse_embedded_url_credentials() {
    for url in [
        "https://private-user:private-password@gateway.example:9000",
        "http://private-user:private-password@127.0.0.1:9000",
    ] {
        let mut env = base_env();
        env.gateway_url = Some(url.to_string());
        env.admin_jwt_viewer_secret = Some("test-viewer-secret-at-least-32-chars".to_string());
        for built in [
            AdminClient::new_scoped(&env, TEST_NAMESPACES),
            AdminClient::new_viewer_scoped(&env, TEST_NAMESPACES),
        ] {
            let message = match built {
                Err(error) => error.to_string(),
                Ok(_) => panic!("embedded URL credentials must be refused"),
            };
            assert!(message.contains("must not embed credentials"), "{message}");
            assert!(!message.contains("private-user"), "{message}");
            assert!(!message.contains("private-password"), "{message}");
            assert!(!message.contains("gateway.example"), "{message}");
        }
    }
}

#[tokio::test]
async fn https_clients_refuse_a_plaintext_export_endpoint_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = ExportEndpoint::from_gateway_url(&format!("http://{addr}")).unwrap();

    for viewer in [false, true] {
        let mut env = base_env();
        env.gateway_url = Some(format!("https://{addr}"));
        env.allow_insecure_http = true;
        env.admin_jwt_viewer_secret = Some("test-viewer-secret-at-least-32-chars".to_string());
        let client = if viewer {
            AdminClient::new_viewer_scoped(&env, TEST_NAMESPACES)
        } else {
            AdminClient::new_scoped(&env, TEST_NAMESPACES)
        }
        .unwrap();
        let error = client
            .get_config_export(&endpoint, "team-alpha")
            .await
            .unwrap_err();
        assert!(matches!(error, gitforgeops::error::Error::HttpClient(_)));
        assert!(!error.to_string().contains(&addr.to_string()));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "an HTTPS client must never open a plaintext connection"
        );
    }
}

#[test]
fn loopback_backup_bypasses_environment_proxies() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    // Isolate proxy variables in a child test process so concurrent tests do
    // not inherit them. The child serves and verifies a real loopback backup.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unit::http_client_tests::admin_client_get_backup_sends_namespace_and_bearer_token",
        ])
        .envs([
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
            ("HTTPS_PROXY", proxy_url.as_str()),
            ("https_proxy", proxy_url.as_str()),
            ("ALL_PROXY", proxy_url.as_str()),
            ("all_proxy", proxy_url.as_str()),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
        ])
        // hyper-util's proxy matcher treats a process with REQUEST_METHOD
        // set as CGI and ignores HTTP_PROXY, which would make this test pass
        // even without `.no_proxy()`.
        .env_remove("REQUEST_METHOD")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a proxy must never receive loopback credentials"
    );
}

// --- Edge's not-ready /health (HTTP 503) -------------------------------------

/// Ferrum Edge's three `/health` tiers as it sends them with HTTP 503 while not
/// ready (abridged where the detailed tier carries more).
const NOT_READY_MINIMAL: &str = r#"{"status":"starting","ready":false}"#;
const NOT_READY_TENANT: &str = r#"{"status":"draining","ready":false,"mode":"database","admin_writes_enabled":false,"namespace":{"active":"team-alpha","serving_scope":"single-namespace-data-plane","data_plane_single_namespace":true}}"#;
/// A complete detailed-tier `/health` document as both Edge v0.9.20 and
/// `origin/main` build it for a not-ready gateway: the handler's always-present
/// fields (`timestamp`, `mode`, `admin_writes_enabled`, `fips`, `namespace`,
/// `cached_config`), the namespace block its builder derives from `mode`, and
/// the database block of a database-backed mode. Optional diagnostics vary by
/// deployment; `jwks_trust` stands in for them.
pub(super) fn edge_detailed_health(
    status: &str,
    mode: &str,
    admin_writes_enabled: bool,
) -> &'static str {
    use serde_json::json;
    let namespace = match mode {
        "cp" => {
            json!({"active": null, "serving_scope": "control-plane", "data_plane_single_namespace": false})
        }
        "node_agent" => {
            json!({"active": null, "serving_scope": "no-data-plane", "data_plane_single_namespace": false})
        }
        _ => {
            json!({"active": "ferrum", "serving_scope": "single-namespace-data-plane", "data_plane_single_namespace": true})
        }
    };
    let mut document = json!({
        "status": status,
        "ready": false,
        "timestamp": "2026-11-21T00:00:00.123456+00:00",
        "mode": mode,
        "admin_writes_enabled": admin_writes_enabled,
        "fips": {
            "mode": "off",
            "enforcing": false,
            "build_capable": false,
            "build_profile": "crypto-ring",
            "provider": "ring",
            "module_self_test_passed": false,
            "provider_algorithms_approved": false,
            "certified": false,
            "boundary_documentation": "docs/fips.md"
        },
        "namespace": namespace,
        "cached_config": {
            "available": true,
            "loaded_at": "2026-11-20T23:59:00+00:00",
            "proxy_count": 3,
            "consumer_count": 2
        },
        "jwks_trust": {
            "fresh": 0,
            "grace": 0,
            "expired": 0,
            "max_age_seconds": {"fresh": 0, "grace": 0, "expired": 0}
        }
    });
    if matches!(mode, "database" | "cp") {
        document["database"] = json!({"status": "connected", "type": "postgres"});
    }
    Box::leak(document.to_string().into_boxed_str())
}

/// [`edge_detailed_health`] for an unavailable control plane that accepts
/// writes.
fn not_ready_detailed() -> &'static str {
    edge_detailed_health("unavailable", "cp", true)
}

/// The media type Edge serves `/health` with.
const JSON: Option<&str> = Some("application/json");

#[test]
fn every_documented_not_ready_health_document_is_recognized() {
    use gitforgeops::http_client::{parse_not_ready_health, NOT_READY_HEALTH_STATUSES};
    for status in NOT_READY_HEALTH_STATUSES {
        let body = format!(r#"{{"status":"{status}","ready":false}}"#);
        let health = parse_not_ready_health(JSON, &body).unwrap_or_else(|| panic!("{body}"));
        assert_eq!(health.status.as_deref(), Some(status));
        assert_eq!(health.ready, Some(false));
        assert_eq!(health.admin_writes_enabled, None, "minimal tier");
    }
    let tenant = parse_not_ready_health(JSON, NOT_READY_TENANT).expect("tenant tier");
    assert_eq!(tenant.admin_writes_enabled, Some(false));
    assert_eq!(tenant.mode.as_deref(), Some("database"));
    let detailed = parse_not_ready_health(JSON, not_ready_detailed()).expect("detailed tier");
    assert_eq!(detailed.admin_writes_enabled, Some(true));
    assert!(parse_not_ready_health(JSON, NOT_READY_MINIMAL).is_some());
    // Media-type parameters and case do not matter.
    assert!(
        parse_not_ready_health(Some("Application/JSON; charset=utf-8"), NOT_READY_MINIMAL)
            .is_some()
    );
    // A tenant token whose bound does not admit the routed namespace gets a
    // `null` `active`, which is Edge's documented shape.
    let unserved = r#"{"status":"starting","ready":false,"mode":"dp","admin_writes_enabled":false,"namespace":{"active":null,"serving_scope":"single-namespace-data-plane","data_plane_single_namespace":true}}"#;
    assert!(parse_not_ready_health(JSON, unserved).is_some());
}

#[test]
fn a_503_body_that_only_resembles_edges_health_document_is_not_recognized() {
    use gitforgeops::http_client::parse_not_ready_health;
    for body in [
        "",
        "<html><body>Service temporarily unavailable</body></html>",
        "Service Unavailable",
        r#"{"error":"upstream maintenance"}"#,
        r#"["starting",false]"#,
        // `ok` is never sent with 503, nor is `ready: true`.
        r#"{"status":"ok","ready":false}"#,
        r#"{"status":"starting","ready":true}"#,
        // Both fields are required, with their documented types.
        r#"{"status":"starting"}"#,
        r#"{"ready":false}"#,
        r#"{"status":"starting","ready":"false"}"#,
        r#"{"status":"maintenance","ready":false}"#,
        r#"{"status":"STARTING","ready":false}"#,
        // Duplicate keys: the last `ready` must not win over the first.
        r#"{"status":"starting","ready":true,"ready":false}"#,
        r#"{"status":"ok","status":"starting","ready":false}"#,
        // A maintenance envelope that borrowed `status` and `ready`.
        r#"{"status":"starting","ready":false,"error":"scheduled maintenance"}"#,
        r#"{"status":"unavailable","ready":false,"error":"scheduled maintenance","namespace":17,"admin_writes_enabled":null}"#,
        r#"{"status":"unavailable","ready":false,"mode":"cp","admin_writes_enabled":false,"timestamp":"maintenance","error":"scheduled maintenance"}"#,
        r#"{"status":"draining","ready":false,"mode":"cp","admin_writes_enabled":false}"#,
    ] {
        assert!(parse_not_ready_health(JSON, body).is_none(), "{body}");
    }
    // The body alone is not enough: Edge always sends `application/json`.
    for content_type in [
        None,
        Some("text/html"),
        Some("text/plain"),
        Some("application/jsonx"),
    ] {
        assert!(
            parse_not_ready_health(content_type, NOT_READY_MINIMAL).is_none(),
            "{content_type:?}"
        );
    }
}

/// Apply `change` to a copy of `document` and say whether the result is still
/// recognized, so each negative case below breaks exactly one rule of an
/// otherwise valid tier.
fn recognized_after(document: &str, change: impl FnOnce(&mut serde_json::Value)) -> bool {
    let mut value: serde_json::Value = serde_json::from_str(document).unwrap();
    change(&mut value);
    gitforgeops::http_client::parse_not_ready_health(JSON, &value.to_string()).is_some()
}

#[test]
fn each_documented_tier_field_is_validated() {
    use serde_json::json;
    let set = |key: &'static str, to: serde_json::Value| {
        move |value: &mut serde_json::Value| value[key] = to
    };
    let remove = |key: &'static str| {
        move |value: &mut serde_json::Value| {
            value.as_object_mut().unwrap().remove(key);
        }
    };
    let scope = |key: &'static str, to: serde_json::Value| {
        move |value: &mut serde_json::Value| value["namespace"][key] = to
    };

    for document in [not_ready_detailed(), NOT_READY_TENANT] {
        assert!(recognized_after(document, |_| {}), "{document}");
        // `mode` and `admin_writes_enabled`: present, typed, never null.
        assert!(!recognized_after(document, set("mode", json!(null))));
        assert!(!recognized_after(document, set("mode", json!(7))));
        assert!(!recognized_after(document, remove("mode")));
        assert!(!recognized_after(
            document,
            set("admin_writes_enabled", json!(null))
        ));
        assert!(!recognized_after(
            document,
            set("admin_writes_enabled", json!("no"))
        ));
        assert!(!recognized_after(document, remove("admin_writes_enabled")));
        // The namespace block: present, exactly Edge's three fields, the
        // closed scope set, and consistent with itself.
        assert!(!recognized_after(document, remove("namespace")));
        assert!(!recognized_after(document, set("namespace", json!(17))));
        assert!(!recognized_after(
            document,
            scope("serving_scope", json!("anything"))
        ));
        assert!(!recognized_after(
            document,
            scope("serving_scope", json!(null))
        ));
        assert!(!recognized_after(
            document,
            scope("data_plane_single_namespace", json!("yes"))
        ));
        assert!(!recognized_after(document, scope("active", json!(3))));
        assert!(!recognized_after(document, scope("extra", json!(true))));
        assert!(!recognized_after(document, |value| {
            value["namespace"].as_object_mut().unwrap().remove("active");
        }));
        // An error envelope is never part of Edge's health document.
        assert!(!recognized_after(
            document,
            set("error", json!("maintenance"))
        ));
        assert!(!recognized_after(
            document,
            set("message", json!("maintenance"))
        ));
    }

    // `serving_scope` follows `mode`, as Edge's builder derives it.
    let control_plane = json!({"active": null, "serving_scope": "control-plane", "data_plane_single_namespace": false});
    let no_data_plane = json!({"active": null, "serving_scope": "no-data-plane", "data_plane_single_namespace": false});
    let single = |active: serde_json::Value| json!({"active": active, "serving_scope": "single-namespace-data-plane", "data_plane_single_namespace": true});
    let with = |mode: &'static str, block: serde_json::Value| {
        move |value: &mut serde_json::Value| {
            value["mode"] = json!(mode);
            value["namespace"] = block;
        }
    };
    for document in [not_ready_detailed(), NOT_READY_TENANT] {
        // Paired cases: each mode with its own scope is recognized, and the
        // same mode with another mode's scope is not.
        assert!(recognized_after(
            document,
            with("cp", control_plane.clone())
        ));
        assert!(!recognized_after(
            document,
            with("cp", single(json!("ferrum")))
        ));
        assert!(!recognized_after(
            document,
            with("cp", no_data_plane.clone())
        ));
        assert!(recognized_after(
            document,
            with("node_agent", no_data_plane.clone())
        ));
        assert!(!recognized_after(
            document,
            with("node_agent", control_plane.clone())
        ));
        assert!(!recognized_after(
            document,
            with("node_agent", single(json!("ferrum")))
        ));
        for mode in ["database", "file", "dp", "mesh"] {
            assert!(
                recognized_after(document, with(mode, single(json!("ferrum")))),
                "{mode}"
            );
            assert!(
                !recognized_after(document, with(mode, control_plane.clone())),
                "{mode}"
            );
            assert!(
                !recognized_after(document, with(mode, no_data_plane.clone())),
                "{mode}"
            );
        }
        // A mode Edge does not have has no scope to match.
        assert!(!recognized_after(
            document,
            with("gateway", control_plane.clone())
        ));
        assert!(!recognized_after(
            document,
            with("CP", control_plane.clone())
        ));
        // Within the right scope, the block must still agree with itself.
        assert!(!recognized_after(
            document,
            with(
                "cp",
                json!({"active": "ferrum", "serving_scope": "control-plane", "data_plane_single_namespace": false})
            )
        ));
        assert!(!recognized_after(
            document,
            with(
                "node_agent",
                json!({"active": null, "serving_scope": "no-data-plane", "data_plane_single_namespace": true})
            )
        ));
    }
    // Only the tenant tier hides the routed namespace from a token it does
    // not admit; the detailed tier always names it.
    assert!(recognized_after(
        NOT_READY_TENANT,
        with("dp", single(json!(null)))
    ));
    assert!(!recognized_after(
        not_ready_detailed(),
        with("dp", single(json!(null)))
    ));

    // The detailed tier's always-present `fips` and `cached_config`, with
    // their documented types. Other diagnostics are not inspected.
    let fips = |key: &'static str, to: serde_json::Value| {
        move |value: &mut serde_json::Value| value["fips"][key] = to
    };
    let cached = |key: &'static str, to: serde_json::Value| {
        move |value: &mut serde_json::Value| value["cached_config"][key] = to
    };
    let detailed = not_ready_detailed();
    assert!(!recognized_after(detailed, remove("fips")));
    assert!(!recognized_after(detailed, set("fips", json!("off"))));
    assert!(!recognized_after(detailed, fips("certified", json!(true))));
    assert!(!recognized_after(detailed, fips("enforcing", json!("no"))));
    assert!(!recognized_after(detailed, fips("provider", json!(null))));
    assert!(!recognized_after(detailed, |value| {
        value["fips"].as_object_mut().unwrap().remove("mode");
    }));
    assert!(!recognized_after(detailed, remove("cached_config")));
    assert!(!recognized_after(
        detailed,
        set("cached_config", json!(true))
    ));
    assert!(!recognized_after(
        detailed,
        cached("available", json!("unknown"))
    ));
    assert!(!recognized_after(detailed, |value| {
        value["cached_config"]
            .as_object_mut()
            .unwrap()
            .remove("available");
    }));
    assert!(!recognized_after(
        detailed,
        cached("proxy_count", json!(-1))
    ));
    assert!(!recognized_after(
        detailed,
        cached("consumer_count", json!("2"))
    ));
    assert!(!recognized_after(
        detailed,
        cached("loaded_at", json!("yesterday"))
    ));
    assert!(recognized_after(
        detailed,
        set("cached_config", json!({"available": false}))
    ));
    assert!(recognized_after(
        detailed,
        set("listener_failures", json!({"failures_total": 1}))
    ));
    // Only the two cache shapes Edge emits: an unavailable cache carries
    // nothing else, and an available one carries its timestamp and both
    // counts.
    assert!(!recognized_after(
        detailed,
        cached("available", json!(false))
    ));
    assert!(!recognized_after(
        detailed,
        set(
            "cached_config",
            json!({"available": false, "proxy_count": 0})
        )
    ));
    assert!(!recognized_after(
        detailed,
        set("cached_config", json!({"available": true}))
    ));
    assert!(!recognized_after(detailed, |value| {
        value["cached_config"]
            .as_object_mut()
            .unwrap()
            .remove("loaded_at");
    }));
    assert!(!recognized_after(detailed, cached("extra", json!(1))));
    // The documented FIPS labels.
    for (key, label) in [
        ("mode", "maintenance"),
        ("build_profile", "custom"),
        ("provider", "openssl"),
    ] {
        assert!(
            !recognized_after(detailed, fips(key, json!(label))),
            "{key}"
        );
    }
    assert!(recognized_after(detailed, |value| {
        value["fips"]["mode"] = json!("enforce");
        value["fips"]["build_profile"] = json!("fips");
        value["fips"]["provider"] = json!("aws-lc-fips");
    }));
    // The optional `database` block is an object with a documented `status`.
    for database in [
        json!("maintenance"),
        json!({}),
        json!({"status": null}),
        json!({"status": 7}),
        json!({"status": "maintenance"}),
    ] {
        assert!(
            !recognized_after(detailed, set("database", database.clone())),
            "{database}"
        );
    }
    for status in ["connected", "disconnected"] {
        assert!(recognized_after(
            detailed,
            set("database", json!({"status": status, "type": "postgres"}))
        ));
    }
    assert!(recognized_after(detailed, remove("database")));

    // The detailed tier's RFC 3339 timestamp.
    assert!(recognized_after(
        not_ready_detailed(),
        set("timestamp", json!("2026-11-21T00:00:00Z"))
    ));
    for stamp in [
        json!("maintenance"),
        json!("2026-11-21"),
        json!("2026-13-01T00:00:00Z"),
        json!(1_763_683_200),
        json!(null),
    ] {
        assert!(
            !recognized_after(not_ready_detailed(), set("timestamp", stamp.clone())),
            "{stamp}"
        );
    }
    assert!(!recognized_after(not_ready_detailed(), remove("timestamp")));
    // The tenant tier has exactly five keys.
    assert!(!recognized_after(
        NOT_READY_TENANT,
        set("cached_config", json!({}))
    ));
}

#[tokio::test]
async fn probe_health_keeps_a_not_ready_answer_and_get_health_refuses_it() {
    // Unavailable, writes enabled: the probe sees the gateway; a caller that
    // needs a ready gateway gets a 503 error naming the state.
    let url = spawn_stub_gateway(vec![("GET /health", 503, not_ready_detailed())]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let probe = client.probe_health().await.expect("Edge's document");
    assert!(!probe.is_ready());
    assert_eq!(probe.http_status, 503);
    assert_eq!(probe.health.admin_writes_enabled, Some(true));
    let error = client.get_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("status=unavailable"), "{error}");

    // An explicit `admin_writes_enabled: false` on a 503 is kept.
    let url = spawn_stub_gateway(vec![("GET /health", 503, NOT_READY_TENANT)]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.get_health().await.unwrap_err();
    assert!(
        matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("status=draining"), "{error}");
}

#[tokio::test]
async fn probe_health_of_a_ready_gateway_is_unchanged() {
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        200,
        r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true}"#,
    )]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let probe = client.probe_health().await.expect("ready");
    assert!(probe.is_ready());
    assert_eq!(probe.http_status, 200);
    let health = client.get_health().await.expect("ready");
    assert_eq!(health.admin_writes_enabled, Some(true));
}

#[tokio::test]
async fn an_intermediary_503_stays_an_api_error() {
    for body in [
        "<html>maintenance</html>",
        r#"{"error":"maintenance window"}"#,
        r#"{"status":"ok","ready":false}"#,
    ] {
        let url = spawn_stub_gateway(vec![("GET /health", 503, body)]);
        let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
        let error = client.probe_health().await.unwrap_err();
        assert!(
            matches!(
                error,
                gitforgeops::error::Error::ApiError { status: 503, .. }
            ),
            "{body}: {error:?}"
        );
    }
}

#[tokio::test]
async fn unclassified_mutation_403_is_upgraded_via_a_not_ready_health_document() {
    // The health re-check reads the explicit write flag from Edge's 503
    // document too, so a draining read-only plane still stops the run once.
    let url = spawn_stub_gateway(vec![
        ("DELETE /proxies/", 403, r#"{"error":"forbidden"}"#),
        ("GET /health", 503, NOT_READY_TENANT),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let err = client
        .delete_if_match("Proxy", "p1", "team-alpha", "\"tag\"", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("admin_writes_enabled=false"));
}

/// A one-connection-per-request `/health` responder that answers each request
/// from `script` in turn, `(status, content type, body)`, and then closes its
/// listener, so any further attempt fails to connect. Returns the URL and the
/// number of requests it answered.
pub(super) fn spawn_scripted_health(
    script: Vec<(u16, &'static str, &'static [u8])>,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    std::thread::spawn(move || {
        for (status, content_type, body) in script {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0_u8; 8192];
            let _ = stream.read(&mut buf);
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} STUB\r\ncontent-type: {content_type}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
        // `listener` drops here: later attempts are refused.
    });
    (format!("http://{addr}"), served)
}

#[tokio::test]
async fn a_recognized_not_ready_document_is_not_retried_away() {
    // A draining read-only gateway's answer is final: with retries enabled it
    // is requested once, and its refusal is what the caller sees.
    // A second, ready and writable answer would change the result if it
    // were ever requested.
    let (url, served) = spawn_scripted_health(vec![
        (503, "application/json", NOT_READY_TENANT.as_bytes()),
        (
            200,
            "application/json",
            br#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true}"#,
        ),
    ]);
    let mut env = stub_env(url);
    env.gateway_max_retries = 3;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let probe = client.probe_health().await.expect("Edge's document");
    assert!(!probe.is_ready());
    assert_eq!(probe.health.admin_writes_enabled, Some(false));
    assert_eq!(served.load(Ordering::SeqCst), 1, "not retried");
}

#[tokio::test]
async fn an_unrecognized_503_is_still_retried() {
    // An intermediary's maintenance page is transient as far as this client
    // knows, so the read-retry policy still applies to it.
    let (url, served) = spawn_scripted_health(vec![
        (503, "text/html", b"<html>maintenance</html>"),
        (503, "application/json", NOT_READY_MINIMAL.as_bytes()),
    ]);
    let mut env = stub_env(url);
    env.gateway_max_retries = 1;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let probe = client
        .probe_health()
        .await
        .expect("second answer is Edge's");
    assert_eq!(probe.health.status.as_deref(), Some("starting"));
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_unrecognized_503_with_a_mutation_marker_is_a_plain_read_error() {
    // `applied: false` describes a write; on a GET it is just a body that is
    // not Edge's health document, and it must not become CommittedNotLive.
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        503,
        r#"{"error":"deployment pending","applied":false,"reason":"config_rejected"}"#,
    )]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
    assert!(!error.to_string().contains("committed"), "{error}");
}

#[tokio::test]
async fn edges_document_under_another_media_type_is_not_recognized() {
    let (url, _) = spawn_scripted_health(vec![(503, "text/plain", NOT_READY_MINIMAL.as_bytes())]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_mutation_marker_does_not_stop_a_health_retry() {
    // `applied: false` would stop a write's retry; on a GET it is just a body
    // that is not Edge's document, and the 503 status is retried.
    let (url, served) = spawn_scripted_health(vec![
        (
            503,
            "application/json",
            br#"{"error":"deployment pending","applied":false}"#,
        ),
        (503, "application/json", NOT_READY_MINIMAL.as_bytes()),
    ]);
    let mut env = stub_env(url);
    env.gateway_max_retries = 1;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let probe = client
        .probe_health()
        .await
        .expect("second answer is Edge's");
    assert_eq!(probe.health.status.as_deref(), Some("starting"));
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_later_connection_failure_does_not_erase_an_http_answer() {
    // An intermediary answers 503 once and closes its listener: the retry
    // cannot connect, and the report must still say an HTTP answer arrived.
    let (url, served) =
        spawn_scripted_health(vec![(503, "text/html", b"<html>maintenance</html>")]);
    let mut env = stub_env(url);
    env.gateway_max_retries = 1;
    let client = AdminClient::new_scoped(&env, TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_health_body_that_is_not_utf8_is_not_recognized() {
    // A complete document with a correctly encoded U+FFFD in a diagnostic
    // string: valid UTF-8, and Edge may send one in a sanitized detail.
    let mut document: serde_json::Value =
        serde_json::from_str(edge_detailed_health("unavailable", "cp", false)).unwrap();
    document["logging"] = serde_json::json!({"detail": "x\u{FFFD}"});
    let encoded = document.to_string();
    assert!(
        encoded.contains('\u{FFFD}'),
        "serde_json keeps it unescaped"
    );
    let encoded: &'static str = Box::leak(encoded.into_boxed_str());
    let (url, _) = spawn_scripted_health(vec![(503, "application/json", encoded.as_bytes())]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let probe = client.probe_health().await.expect("valid UTF-8 document");
    assert_eq!(probe.health.admin_writes_enabled, Some(false));

    // The same document with a raw invalid byte where the U+FFFD was: lossy
    // decoding would turn it back into the document above, so the raw bytes
    // decide.
    let invalid = encoded
        .as_bytes()
        .windows(3)
        .position(|bytes| bytes == "\u{FFFD}".as_bytes())
        .map(|at| {
            let mut bytes = encoded.as_bytes().to_vec();
            bytes.splice(at..at + 3, [0xff]);
            bytes
        })
        .expect("the encoded replacement character");
    let invalid: &'static [u8] = Box::leak(invalid.into_boxed_slice());
    let (url, _) = spawn_scripted_health(vec![(503, "application/json", invalid)]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_read_only_refusal_on_health_is_still_a_read_only_plane() {
    let url = spawn_stub_gateway(vec![(
        "GET /health",
        403,
        r#"{"error":"Admin API is in read-only mode"}"#,
    )]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("GET /health answered HTTP 403"),
        "{error}"
    );
}

#[tokio::test]
async fn unclassified_mutation_403_is_upgraded_via_a_read_only_health_refusal() {
    let url = spawn_stub_gateway(vec![
        ("DELETE /proxies/", 403, r#"{"error":"forbidden"}"#),
        (
            "GET /health",
            403,
            r#"{"error":"Admin API is in read-only mode"}"#,
        ),
    ]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let err = client
        .delete_if_match("Proxy", "p1", "team-alpha", "\"tag\"", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_complete_document_with_a_malformed_diagnostic_is_an_http_error() {
    let mut document: serde_json::Value =
        serde_json::from_str(edge_detailed_health("unavailable", "database", false)).unwrap();
    document["cached_config"]["available"] = serde_json::json!("unknown");
    let body: &'static str = Box::leak(document.to_string().into_boxed_str());
    let url = spawn_stub_gateway(vec![("GET /health", 503, body)]);
    let client = AdminClient::new_scoped(&stub_env(url), TEST_NAMESPACES).unwrap();
    let error = client.probe_health().await.unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::ApiError { status: 503, .. }
        ),
        "{error:?}"
    );
}

#[test]
fn the_preflight_warns_that_a_writable_gateway_is_not_ready() {
    use gitforgeops::http_client::{
        health_preflight_warnings, parse_not_ready_health, HealthProbe,
    };
    let not_ready = HealthProbe {
        http_status: 503,
        health: parse_not_ready_health(JSON, edge_detailed_health("starting", "database", true))
            .expect("Edge's document"),
    };
    let warnings = health_preflight_warnings(&not_ready, false);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("not ready (status=starting, ready=false, HTTP 503)"),
        "{warnings:?}"
    );
    // The minimal tier adds the unknown-write-state warning.
    let minimal = HealthProbe {
        http_status: 503,
        health: parse_not_ready_health(JSON, NOT_READY_MINIMAL).expect("minimal tier"),
    };
    assert_eq!(health_preflight_warnings(&minimal, false).len(), 2);
    // A ready, writable gateway warns about nothing.
    let ready = HealthProbe {
        http_status: 200,
        health: serde_json::from_str::<HealthStatus>(
            r#"{"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true}"#,
        )
        .unwrap(),
    };
    assert!(health_preflight_warnings(&ready, false).is_empty());
}
