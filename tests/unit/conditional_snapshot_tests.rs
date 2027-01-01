use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use gitforgeops::apply::{apply_api, ApplyOptions};
use gitforgeops::config::schema::Consumer;
use gitforgeops::config::{ApplyStrategy, EnvConfig, GatewayConfig};
use gitforgeops::diff::resource_diff::state_key;
use gitforgeops::diff::OwnershipScope;
use gitforgeops::http_client::conditional::{
    conditional_backup, require_preserved_credentials, require_publishable_credentials,
    ConsumerEvidence, PreparedConsumerRotation,
};
use gitforgeops::http_client::{AdminClient, BackupExtras, BackupSnapshot};
use serde_json::{json, Value};

use super::conditional_fixtures::{envelope, planned_extras, restore_seal, snapshot};

const NS: &str = "team-alpha";
const ROW_TAG: &str = "\"consumers-c1\"";
const NS_TAG: &str = "\"namespace-original\"";
const SECRET: &str = "fixture-secret-aaaaaaaaaaaaaaaaaaaaaaaa";

fn consumer() -> Consumer {
    serde_json::from_value(json!({
        "id": "c1", "namespace": NS, "username": "client",
        "credentials": {"keyauth": [{"key": SECRET}]}
    }))
    .unwrap()
}

fn config() -> GatewayConfig {
    GatewayConfig {
        consumers: vec![consumer()],
        ..Default::default()
    }
}

fn evidence(row: &Value, tag: &str) -> ConsumerEvidence {
    ConsumerEvidence::from_response(
        &row.to_string(),
        NS,
        "c1",
        Some(tag),
        None,
        Some("no-store"),
    )
    .unwrap()
}

fn basic() -> Value {
    json!([{"password_hash": format!("hmac_sha256:{}", "a".repeat(64))}])
}

#[test]
fn verification_keeps_complete_basic_custom_and_legacy_fields_without_debug_leaks() {
    let mut row = serde_json::to_value(consumer()).unwrap();
    row["credentials"]["basicauth"] = basic();
    row["credentials"]["custom"] = json!([{"private": {"url": "https://secret.example/private"}}]);
    row["credentials"]["jwt"] = json!({"secret": SECRET, "legacy": "opaque-value"});
    let exact = evidence(&row, ROW_TAG);
    assert_eq!(exact.row, row);
    let debug = format!("{exact:?} {:?}", exact.token);
    for private in [SECRET, ROW_TAG, "secret.example", "hmac_sha256"] {
        assert!(!debug.contains(private));
    }
    assert!(require_publishable_credentials(&row, false).is_err());
    assert!(require_publishable_credentials(&row, true).is_err());
}

#[test]
fn preserving_opaque_known_credentials_refuses_server_canonicalization_even_when_declared() {
    for entry in [
        json!({"secret": SECRET, "legacy": "retained"}),
        json!([{ "secret": SECRET, "legacy": "retained" }]),
    ] {
        let mut desired = consumer();
        desired.credentials.insert("jwt".to_string(), entry);
        let raw = serde_json::to_value(&desired).unwrap();
        for replacement in [false, true] {
            let error = require_preserved_credentials(&raw, &desired, replacement).unwrap_err();
            assert!(!format!("{error:?} {error}").contains(SECRET));
        }
    }
    let desired = consumer();
    let mut raw = serde_json::to_value(&desired).unwrap();
    raw["credentials"]["basicauth"] = basic();
    raw["credentials"]["custom"] = json!({"legacy": "opaque-value"});
    assert!(require_preserved_credentials(&raw, &desired, false).is_ok());
    assert!(require_preserved_credentials(&raw, &desired, true).is_err());
}

#[test]
fn verification_refuses_wrong_identity_cache_weak_or_missing_tags_and_duplicate_keys() {
    let row = serde_json::to_value(consumer()).unwrap();
    for (namespace, id, tag, source, cache) in [
        ("foreign", "c1", Some(ROW_TAG), None, Some("no-store")),
        (NS, "foreign", Some(ROW_TAG), None, Some("no-store")),
        (NS, "c1", None, None, Some("no-store")),
        (NS, "c1", Some("W/\"weak\""), None, Some("no-store")),
        (NS, "c1", Some("\"a\", \"b\""), None, Some("no-store")),
        (NS, "c1", Some(ROW_TAG), Some("cached"), Some("no-store")),
        (NS, "c1", Some(ROW_TAG), Some("replica"), Some("no-store")),
        (NS, "c1", Some(ROW_TAG), None, None),
    ] {
        let error =
            ConsumerEvidence::from_response(&row.to_string(), namespace, id, tag, source, cache)
                .unwrap_err();
        assert!(!format!("{error:?} {error}").contains(SECRET));
    }
    for body in [
        format!(r#"{{"id":"c1","id":"c1","credentials":{{"keyauth":[{{"key":"{SECRET}"}}]}}}}"#),
        format!(r#"{{"username": "{SECRET}", "credentials": "{SECRET}"}}"#),
        format!(r#"{{"{SECRET}": "{SECRET}""#),
    ] {
        let error =
            ConsumerEvidence::from_response(&body, NS, "c1", Some(ROW_TAG), None, Some("no-store"))
                .unwrap_err();
        assert!(!format!("{error:?} {error}").contains(SECRET));
    }
}

#[test]
fn empty_snapshot_still_validates_namespace_and_strong_namespace_token() {
    let raw = envelope(&GatewayConfig::default(), &BackupExtras::default(), NS_TAG).to_string();
    for (namespace, tag) in [
        ("", Some(NS_TAG)),
        ("foreign\nnamespace", Some(NS_TAG)),
        (NS, None),
        (NS, Some("W/\"weak\"")),
        (NS, Some(" \"namespace-original\"")),
    ] {
        assert!(conditional_backup(&raw, namespace, tag, None, Some("no-store")).is_err());
    }
}

#[test]
fn coherent_snapshot_requires_all_maps_exact_coverage_seals_and_header_agreement() {
    let good = envelope(&config(), &BackupExtras::default(), NS_TAG);
    let mut mutations = Vec::new();
    let mut changed = good.clone();
    changed["conditional"]["namespace_etag"] = json!("\"another\"");
    mutations.push(changed);
    for section in ["proxies", "consumers", "upstreams", "plugin_configs"] {
        let mut changed = good.clone();
        changed["conditional"]["row_etags"]
            .as_object_mut()
            .unwrap()
            .remove(section);
        mutations.push(changed);
        let mut changed = good.clone();
        changed["conditional"]["row_etags"][section]["foreign"] = json!(ROW_TAG);
        mutations.push(changed);
    }
    let mut changed = good.clone();
    changed["conditional"]["row_etags"]["consumers"] = json!({});
    mutations.push(changed);
    let mut changed = good.clone();
    changed["consumers"]
        .as_array_mut()
        .unwrap()
        .push(good["consumers"][0].clone());
    mutations.push(changed);
    for field in ["id", "namespace"] {
        let mut changed = good.clone();
        changed["consumers"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        mutations.push(changed);
    }
    for (field, value) in [
        ("source", json!("cached")),
        ("counts", json!({})),
        ("conditional", Value::Null),
    ] {
        let mut changed = good.clone();
        changed[field] = value;
        mutations.push(changed);
    }
    for section in ["api_specs", "gateway_trust_bundles"] {
        let mut changed = good.clone();
        let rows = json!([{"id": "extra", "namespace": "foreign"}]);
        if section == "api_specs" {
            changed[section]["items"] = rows;
        } else {
            changed[section] = rows;
        }
        changed["counts"][section] = json!(1);
        mutations.push(changed);
    }
    for changed in mutations {
        let error = conditional_backup(
            &changed.to_string(),
            NS,
            Some(NS_TAG),
            None,
            Some("no-store"),
        )
        .unwrap_err();
        let diagnostic = format!("{error:?} {error}");
        assert!(!diagnostic.contains(SECRET));
        assert!(!diagnostic.contains(NS_TAG));
    }
    let snapshot = snapshot(&config(), NS, &BackupExtras::default());
    assert_eq!(
        snapshot.extras.consumer_evidence["c1"].row["credentials"]["keyauth"][0]["key"],
        SECRET
    );
    let debug = format!("{snapshot:?} {:?}", snapshot.extras);
    assert!(!debug.contains(SECRET));
    assert!(!debug.contains(NS_TAG));
}

pub(super) type Reply = (u16, String, Vec<(String, String)>);

/// What the stub gateway received, and a guard over its reply closure.
///
/// A `panic!` in a reply runs on the stub's thread, where it never reached
/// the test: the client saw a dropped connection, so a test that expected an
/// error passed while the "must not" guard fired. The stub catches the panic,
/// records it and answers 500, and dropping this handle fails the test
/// (#697). Keep it bound (`_requests`, not `_`) for the whole test.
pub(super) struct Requests {
    seen: Arc<Mutex<Vec<String>>>,
    panics: Arc<Mutex<Vec<String>>>,
}

impl Requests {
    pub(super) fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Vec<String>>> {
        self.seen.lock()
    }
}

impl Drop for Requests {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let panics = self
            .panics
            .lock()
            .map(|panics| panics.to_vec())
            .unwrap_or_default();
        assert!(
            panics.is_empty(),
            "the stub gateway's reply panicked: {panics:?}"
        );
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| message.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

pub(super) fn gateway_env(
    reply: impl Fn(&str, usize) -> Reply + Send + Sync + 'static,
) -> (EnvConfig, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Requests {
        seen: Arc::new(Mutex::new(Vec::new())),
        panics: Arc::new(Mutex::new(Vec::new())),
    };
    let recorded = Arc::clone(&requests.seen);
    let panics = Arc::clone(&requests.panics);
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut byte = [0];
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                bytes.push(byte[0]);
                if bytes.ends_with(b"\r\n\r\n") {
                    let headers = String::from_utf8(bytes.clone()).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|length| length.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).unwrap();
                    bytes.extend(body);
                    break;
                }
            }
            let request = String::from_utf8(bytes).unwrap();
            let mut seen = recorded.lock().unwrap();
            let position = seen.len();
            seen.push(request.clone());
            drop(seen);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                reply(&request, position)
            }));
            let (status, body, headers) = outcome.unwrap_or_else(|payload| {
                panics.lock().unwrap().push(panic_message(&*payload));
                (500, String::new(), vec![])
            });
            let headers = headers
                .iter()
                .map(|(key, value)| format!("{key}: {value}\r\n"))
                .collect::<String>();
            write!(
                stream,
                "HTTP/1.1 {status} fixture\r\nconnection: close\r\n{headers}content-length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let env = EnvConfig {
        gateway_url: Some(url),
        admin_jwt_secret: Some("fixture-admin-key-aaaaaaaaaaaaaaaa".to_string()),
        gateway_max_retries: 1,
        namespace_filter: Some(NS.to_string()),
        ..Default::default()
    };
    (env, requests)
}

fn gateway(
    reply: impl Fn(&str, usize) -> Reply + Send + Sync + 'static,
) -> (AdminClient, Requests) {
    let (env, requests) = gateway_env(reply);
    (AdminClient::new_scoped(&env, [NS]).unwrap(), requests)
}

pub(super) fn healthy() -> Reply {
    (
        200,
        json!({"status": "ok", "mode": "database", "admin_writes_enabled": true}).to_string(),
        vec![],
    )
}

pub(super) fn verified(row: &Value, tag: &str) -> Reply {
    (
        200,
        row.to_string(),
        vec![
            ("ETag".to_string(), tag.to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
        ],
    )
}

#[tokio::test]
async fn malformed_create_and_conditional_put_acknowledgements_are_redacted_and_never_replayed() {
    for status in [200, 503] {
        for body in [
            format!(r#"{{"applied":false,"applied":false,"error":"{SECRET}"}}"#),
            format!(r#"{{"applied":false,"applied":true,"error":"{SECRET}"}}"#),
            json!({"applied": false, "reason": {"private": SECRET}}).to_string(),
            json!({"applied": null, "error": SECRET}).to_string(),
            json!({"applied": SECRET}).to_string(),
            json!({"error": {"private": SECRET}}).to_string(),
            format!(r#"{{"{SECRET}":"unfinished""#),
            format!("<html>{SECRET}</html>"),
            "[]".to_string(),
            String::new(),
        ] {
            for create in [true, false] {
                let response = body.clone();
                let (client, requests) = gateway(move |_, _| (status, response.clone(), vec![]));
                let current = consumer();
                let error = if create {
                    client.create_consumer(&current, NS).await.unwrap_err()
                } else {
                    client
                        .update_if_match("Consumer", "c1", &current, NS, ROW_TAG, None)
                        .await
                        .unwrap_err()
                };
                assert!(matches!(
                    error,
                    gitforgeops::error::Error::AmbiguousMutation(_)
                ));
                assert!(!format!("{error:?} {error}").contains(SECRET));
                assert!(!format!("{error:?} {error}").contains(ROW_TAG));
                let seen = requests.lock().unwrap();
                assert_eq!(seen.len(), 1);
                if create {
                    assert!(seen[0].starts_with("POST /consumers "));
                } else {
                    assert!(seen[0].starts_with("PUT /consumers/c1 "));
                    assert!(seen[0].contains(&format!("if-match: {ROW_TAG}\r\n")));
                }
            }
        }
    }
}

#[tokio::test]
async fn valid_resource_acknowledgements_and_empty_204_deletes_remain_accepted() {
    for (status, body) in [
        (201, serde_json::to_value(consumer()).unwrap().to_string()),
        (200, "{}".to_string()),
        (200, json!({"applied": true}).to_string()),
        (204, String::new()),
    ] {
        let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
        let current = consumer();
        client.create_consumer(&current, NS).await.unwrap();
        assert!(matches!(
            client
                .update_if_match("Consumer", "c1", &current, NS, ROW_TAG, None)
                .await
                .unwrap(),
            gitforgeops::http_client::ConditionalUpdate::Applied
        ));
        assert_eq!(requests.lock().unwrap().len(), 2);
    }
    for (status, body, accepted) in [
        (204, String::new(), true),
        (
            200,
            json!({"applied": false, "reason": {"private": SECRET}}).to_string(),
            false,
        ),
        (
            200,
            json!({"applied": false, "reason": "reload_timeout", "error": SECRET}).to_string(),
            false,
        ),
    ] {
        let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
        let result = client
            .delete_if_match("Consumer", "c1", NS, ROW_TAG, None)
            .await;
        assert_eq!(result.is_ok(), accepted);
        if let Err(error) = result {
            assert!(!format!("{error:?} {error}").contains(SECRET));
        }
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn delete_404_acknowledgements_are_kind_specific_and_never_replayed() {
    use gitforgeops::error::Error;
    use gitforgeops::http_client::DeleteOutcome;

    for kind in ["Proxy", "Consumer", "Upstream", "PluginConfig"] {
        let owner_message = match kind {
            "PluginConfig" => "Plugin config not found".to_string(),
            _ => format!("{kind} not found"),
        };
        let cases = [
            (String::new(), true, false),
            (json!({"error": "not found"}).to_string(), true, false),
            (json!({"error": owner_message}).to_string(), true, false),
            (
                format!(r#"{{"applied":false,"applied":false,"error":"{SECRET}"}}"#),
                false,
                false,
            ),
            (
                format!(r#"{{"applied":false,"applied":true,"error":"{SECRET}"}}"#),
                false,
                false,
            ),
            (
                format!(r#"{{"applied":true,"applied":false,"error":"{SECRET}"}}"#),
                false,
                false,
            ),
            (
                format!(r#"{{"error":"not found","error":"{SECRET}"}}"#),
                false,
                false,
            ),
            (
                json!({"error": "not found", "reason": {"private": SECRET}}).to_string(),
                false,
                false,
            ),
            (
                json!({"applied": null, "error": SECRET}).to_string(),
                false,
                false,
            ),
            (json!({"applied": SECRET}).to_string(), false, false),
            (
                json!({"error": {"private": SECRET}}).to_string(),
                false,
                false,
            ),
            (format!(r#"{{"error":"{SECRET}""#), false, false),
            (format!("<html>{SECRET}</html>"), false, false),
            ("[]".to_string(), false, false),
            (" ".to_string(), false, false),
            (
                json!({"applied": false, "reason": SECRET, "error": SECRET}).to_string(),
                false,
                true,
            ),
        ];
        for (case, (body, accepted, committed_not_live)) in cases.into_iter().enumerate() {
            let accepted =
                accepted && (kind != "Consumer" || body == r#"{"error":"Consumer not found"}"#);
            let response = body.clone();
            let (client, requests) = gateway(move |_, _| (404, response.clone(), vec![]));
            let result = client.delete_if_match(kind, "c1", NS, ROW_TAG, None).await;
            let context = format!("{kind} case={case}");
            if accepted {
                assert_eq!(result.unwrap(), DeleteOutcome::NotFound, "{context}");
            } else {
                let error = result.unwrap_err();
                if kind == "Consumer" {
                    assert!(
                        matches!(error, Error::ConditionalWriteUnavailable(_)),
                        "{context}"
                    );
                } else if committed_not_live {
                    assert!(matches!(error, Error::CommittedNotLive { .. }), "{context}");
                } else {
                    assert!(matches!(error, Error::AmbiguousMutation(_)), "{context}");
                }
                let diagnostic = format!("{error:?} {error}");
                assert!(!diagnostic.contains(SECRET), "{context}");
                assert!(!diagnostic.contains(ROW_TAG), "{context}");
            }
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "{context}");
            assert!(seen[0].starts_with("DELETE "), "{context}");
            assert!(seen[0].contains(&format!("x-ferrum-namespace: {NS}\r\n")));
            assert!(seen[0].contains(&format!("if-match: {ROW_TAG}\r\n")));
        }
    }
}

#[tokio::test]
async fn malformed_consumer_writes_never_prune_or_update_the_managed_ledger() {
    use gitforgeops::apply::AppliedOp;
    use gitforgeops::diff::resource_diff::{state_key, DiffAction};
    use gitforgeops::state::{ResourceKeys, StateFile};

    for create in [true, false] {
        let mut old = consumer();
        old.id = "old".to_string();
        let mut actual = GatewayConfig {
            consumers: vec![old],
            ..Default::default()
        };
        let mut desired = config();
        if !create {
            actual.consumers.push(consumer());
            desired.consumers[0].username = "updated".to_string();
        }
        let extras = planned_extras(&actual, NS, BackupExtras::default());
        let mut state = StateFile::default();
        let actual_keys = ResourceKeys::from_config(&actual);
        for row in &actual.consumers {
            state
                .record_op(
                    &AppliedOp {
                        kind: "Consumer".to_string(),
                        namespace: NS.to_string(),
                        id: row.id.clone(),
                        action: DiffAction::Add,
                    },
                    &actual_keys,
                )
                .unwrap();
        }
        let original_ledger = serde_json::to_value(&state.resources).unwrap();
        let managed = state.resources.keys().cloned().collect::<HashSet<_>>();
        let raw = serde_json::to_value(consumer()).unwrap();
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("GET /consumers/c1/verification ") && !create {
                verified(&raw, ROW_TAG)
            } else if request.starts_with("POST /consumers ") && create {
                (
                    201,
                    format!(r#"{{"applied":false,"applied":false,"error":"{SECRET}"}}"#),
                    vec![],
                )
            } else if request.starts_with("PUT /consumers/c1 ") && !create {
                (
                    200,
                    json!({"applied": false, "reason": {"private": SECRET}}).to_string(),
                    vec![],
                )
            } else {
                panic!("an ambiguous write must not authorize pruning or another mutation")
            }
        });
        let result = apply_api(
            &desired,
            &client,
            &[NS.to_string()],
            OwnershipScope::Shared {
                previously_managed: &managed,
            },
            Some(&BTreeMap::from([(NS.to_string(), actual)])),
            Some(&BTreeMap::from([(NS.to_string(), extras)])),
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!((result.created, result.updated, result.deleted), (0, 0, 0));
        assert!(result.fatal_error.is_some());
        assert!(result.applied_incremental.is_empty());
        assert!(result.adopted.is_empty());
        let desired_keys = ResourceKeys::from_config(&desired);
        for op in result.applied_incremental.iter().chain(&result.adopted) {
            state.record_op(op, &desired_keys).unwrap();
        }
        state.stamp_last_applied_if_clean(result.fatal_error.is_none() && result.errors.is_empty());
        assert_eq!(
            serde_json::to_value(&state.resources).unwrap(),
            original_ledger
        );
        assert!(state
            .resources
            .contains_key(&state_key(NS, "Consumer", "old")));
        assert!(state.last_applied_at.is_none());
        assert!(!format!("{:?} {:?}", result.errors, result.fatal_error).contains(SECRET));
        assert!(!requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.starts_with("DELETE ")));
        assert!(result.into_result().is_err());
    }
}

#[tokio::test]
async fn router_404_during_consumer_delete_preserves_the_managed_ledger() {
    use gitforgeops::apply::AppliedOp;
    use gitforgeops::diff::resource_diff::{state_key, DiffAction};
    use gitforgeops::state::{ResourceKeys, StateFile};

    let actual = config();
    let extras = planned_extras(&actual, NS, BackupExtras::default());
    let key = state_key(NS, "Consumer", "c1");
    let mut state = StateFile::default();
    state
        .record_op(
            &AppliedOp {
                kind: "Consumer".to_string(),
                namespace: NS.to_string(),
                id: "c1".to_string(),
                action: DiffAction::Add,
            },
            &ResourceKeys::from_config(&actual),
        )
        .unwrap();
    let original_ledger = serde_json::to_value(&state.resources).unwrap();
    let managed = HashSet::from([key.clone()]);
    let raw = serde_json::to_value(consumer()).unwrap();
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /consumers/c1/verification ") {
            verified(&raw, ROW_TAG)
        } else if request.starts_with("DELETE /consumers/c1 ") {
            (404, r#"{"error":"Not Found"}"#.to_string(), vec![])
        } else {
            panic!("an unexpected request must not authorize deletion")
        }
    });
    let result = apply_api(
        &GatewayConfig::default(),
        &client,
        &[NS.to_string()],
        OwnershipScope::Shared {
            previously_managed: &managed,
        },
        Some(&BTreeMap::from([(NS.to_string(), actual)])),
        Some(&BTreeMap::from([(NS.to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.deleted, 0);
    assert_eq!(result.deletes_missing, 0);
    assert!(result.applied_incremental.is_empty());
    assert!(result.errors.is_empty());
    assert!(result
        .fatal_error
        .as_deref()
        .unwrap_or_default()
        .contains("authoritative conditional evidence unavailable"));
    let desired_keys = ResourceKeys::from_config(&GatewayConfig::default());
    for op in result.applied_incremental.iter().chain(&result.adopted) {
        state.record_op(op, &desired_keys).unwrap();
    }
    assert_eq!(
        serde_json::to_value(&state.resources).unwrap(),
        original_ledger
    );
    assert!(state.resources.contains_key(&key));
    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("GET /health "));
    assert!(seen[1].starts_with("GET /consumers/c1/verification "));
    assert!(seen[2].starts_with("DELETE /consumers/c1 "));
}

#[tokio::test]
async fn preallocation_capture_checks_archival_projection_but_retains_exact_hidden_fields() {
    let mut archival = config();
    archival.consumers[0]
        .credentials
        .insert("jwt".to_string(), json!([{"secret": SECRET}]));
    let mut raw = serde_json::to_value(&archival.consumers[0]).unwrap();
    raw["credentials"]["jwt"] = json!({"secret": SECRET, "legacy": "hidden-value"});
    let complete = evidence(&raw, ROW_TAG);
    assert!(complete.matches_archival(&archival.consumers[0]).unwrap());
    let mut changed = archival.consumers[0].clone();
    changed.username = "concurrent".to_string();
    assert!(!complete.matches_archival(&changed).unwrap());
    for conflict in [false, true] {
        let mut served = raw.clone();
        if conflict {
            served["username"] = json!("concurrent");
        }
        let (client, requests) = gateway(move |_, _| verified(&served, ROW_TAG));
        let mut planned =
            BackupSnapshot::from_value(serde_json::to_value(&archival).unwrap()).unwrap();
        let result = client
            .capture_consumer_evidence(&mut planned, NS, &BTreeSet::from(["c1".to_string()]))
            .await;
        assert_eq!(result.is_err(), conflict);
        if !conflict {
            assert_eq!(planned.extras.consumer_evidence["c1"].row, raw);
        }
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn sensitive_http_reads_refuse_duplicate_headers_and_cached_evidence_stays_sticky() {
    let raw = serde_json::to_value(consumer()).unwrap();
    let (client, _requests) = gateway(move |_, _| {
        let (status, body, mut headers) = verified(&raw, ROW_TAG);
        headers.push(("ETag".to_string(), ROW_TAG.to_string()));
        (status, body, headers)
    });
    let error = client
        .get_consumer_verification("c1", NS)
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(ROW_TAG));
    let mut raw = envelope(&config(), &BackupExtras::default(), NS_TAG);
    raw["source"] = json!("cached");
    let (client, _requests) = gateway(move |_, _| verified(&raw, NS_TAG));
    assert!(client.get_conditional_backup(NS).await.is_err());
    assert!(client.served_from_cache());
}

/// Both evidence reads, as the error each one gives.
async fn evidence_read_error(client: &AdminClient, backup: bool) -> gitforgeops::error::Error {
    if backup {
        client.get_conditional_backup(NS).await.unwrap_err()
    } else {
        client
            .get_consumer_verification("c1", NS)
            .await
            .unwrap_err()
    }
}

#[tokio::test]
async fn evidence_reads_name_the_row_edge_cannot_decode() {
    // Edge after 1.7.0 answers both reads with `500` and the row. Re-reading
    // cannot help, so the read is not repeated. The row passes the same checks
    // as a restore's, and nothing else of the answer is shown.
    for (backup, field) in [
        (true, "backup_error_details"),
        (false, "verification_error_details"),
    ] {
        for (details, shown) in [
            (
                json!([{"resource_type": "consumer", "resource_id": "c1"}]),
                "could not decode the stored consumer \"c1\"",
            ),
            (
                json!([{"resource_type": "api_spec"}]),
                "could not decode a stored api_spec in this namespace and did not report its id",
            ),
            (
                json!([{"resource_type": "proxy", "resource_id": format!("{SECRET} x")}]),
                "a stored proxy in this namespace; its id is withheld",
            ),
            (json!([]), "did not identify it in a form safe to show"),
            (Value::Null, "did not identify it in a form safe to show"),
            (
                json!([{"resource_type": SECRET}]),
                "did not identify it in a form safe to show",
            ),
        ] {
            let body = json!({"error": SECRET, "failure_class": "data_integrity", field: details})
                .to_string();
            let (client, requests) = gateway(move |_, _| (500, body.clone(), vec![]));
            let error = evidence_read_error(&client, backup).await;
            assert_eq!(requests.lock().unwrap().len(), 1, "{field}: {details}");
            assert!(
                matches!(
                    error,
                    gitforgeops::error::Error::ConditionalWriteUnavailable(_)
                ),
                "{error:?}"
            );
            let rendered = format!("{error:?} {error}");
            assert!(error.to_string().contains(shown), "{field}: {rendered}");
            assert!(rendered.contains("no write was authorized"), "{rendered}");
            assert!(!rendered.contains(SECRET), "{rendered}");
        }
    }
}

#[tokio::test]
async fn evidence_reads_name_no_row_unless_edge_reports_a_data_integrity_error() {
    // Edge up to 1.7.0 answers `503`. Any other refusal, or an ambiguous body,
    // names nothing and is retried like every failed read.
    let named = json!([{"resource_type": "consumer", "resource_id": "c1"}]);
    for (backup, field) in [
        (true, "backup_error_details"),
        (false, "verification_error_details"),
    ] {
        for (status, body) in [
            (503, json!({"error": "unavailable"}).to_string()),
            (
                503,
                json!({"failure_class": "data_integrity", field: named}).to_string(),
            ),
            (500, json!({"error": SECRET, field: named}).to_string()),
            (
                500,
                json!({"failure_class": "connectivity", field: named}).to_string(),
            ),
            (
                500,
                format!(
                    r#"{{"failure_class":"data_integrity","failure_class":"data_integrity","{field}":{named}}}"#
                ),
            ),
        ] {
            let sent = body.clone();
            let (client, requests) = gateway(move |_, _| (status, sent.clone(), vec![]));
            let error = evidence_read_error(&client, backup).await;
            assert_eq!(requests.lock().unwrap().len(), 2, "{status} {body}");
            let rendered = format!("{error:?} {error}");
            assert!(
                rendered.contains("conditional evidence unavailable or invalid"),
                "{status} {body}: {rendered}"
            );
            assert!(!rendered.contains("could not decode"), "{rendered}");
            assert!(!rendered.contains(SECRET), "{rendered}");
        }
    }
}

#[tokio::test]
async fn verification_404_requires_the_exact_consumer_not_found_body() {
    for (body, is_gone) in [
        (r#"{"error":"Consumer not found"}"#, true),
        (r#"{"error":"Not Found"}"#, false),
        (
            r#"{"error":"Consumer not found","detail":"route missing"}"#,
            false,
        ),
        (
            r#"{"error":"Consumer not found","error":"Not Found"}"#,
            false,
        ),
        ("not json", false),
    ] {
        let response = body.to_string();
        let (client, requests) = gateway(move |_, _| (404, response.clone(), vec![]));
        let result = client.get_consumer_verification("c1", NS).await;
        if is_gone {
            assert!(result.unwrap().is_none());
        } else {
            assert!(matches!(
                result.unwrap_err(),
                gitforgeops::error::Error::ConditionalWriteUnavailable(_)
            ));
        }
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn hidden_only_consumer_conflicts_refuse_modify_delete_and_pending_claim() {
    for action in ["modify", "delete", "pending"] {
        let mut actual = config();
        let entries = actual.consumers[0].credentials.get_mut("keyauth").unwrap();
        entries[0]["hidden"] = json!("original");
        let extras = planned_extras(&actual, NS, BackupExtras::default());
        let mut changed = serde_json::to_value(&actual.consumers[0]).unwrap();
        changed["credentials"]["keyauth"][0]["hidden"] = json!("concurrent");
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("GET /consumers/c1/verification ") {
                verified(&changed, "\"changed-row\"")
            } else {
                panic!("unexpected request; body withheld")
            }
        });
        let mut desired = actual.clone();
        let mut options = ApplyOptions::default();
        match action {
            "modify" => desired.consumers[0].username = "new-name".to_string(),
            "delete" => desired.consumers.clear(),
            _ => {
                options
                    .pending_create_assertions
                    .insert(state_key(NS, "Consumer", "c1"));
            }
        }
        let result = apply_api(
            &desired,
            &client,
            &[NS.to_string()],
            OwnershipScope::Exclusive,
            Some(&BTreeMap::from([(NS.to_string(), actual)])),
            Some(&BTreeMap::from([(NS.to_string(), extras)])),
            &options,
        )
        .await
        .unwrap();
        assert!(!result.errors.is_empty());
        assert!(result.applied_incremental.is_empty());
        assert!(requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.starts_with("GET ")));
    }
}

#[tokio::test]
async fn shared_consumer_claim_conflict_withholds_later_claims_and_delete_authority() {
    let mut actual = config();
    let mut second = consumer();
    second.id = "c2".to_string();
    actual.consumers.push(second.clone());
    let extras = planned_extras(&actual, NS, BackupExtras::default());
    let ordinary = serde_json::to_string(&actual).unwrap();
    let mut changed = serde_json::to_value(consumer()).unwrap();
    changed["credentials"]["custom"] = json!([{"hidden": SECRET}]);
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /consumers/c1/verification ") {
            verified(&changed, "\"changed-row\"")
        } else if request.starts_with("GET /consumers/c2/verification ") {
            verified(&serde_json::to_value(&second).unwrap(), "\"consumers-c2\"")
        } else if request.starts_with("GET /backup ") {
            (200, ordinary.clone(), vec![])
        } else {
            panic!("a stale claim must not authorize another write")
        }
    });
    let result = apply_api(
        &actual,
        &client,
        &[NS.to_string()],
        OwnershipScope::Shared {
            previously_managed: &HashSet::new(),
        },
        Some(&BTreeMap::from([(NS.to_string(), actual.clone())])),
        Some(&BTreeMap::from([(NS.to_string(), extras)])),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(result.adopted.is_empty());
    assert!(!result.errors.is_empty());
    assert!(!result.errors.join(" ").contains(SECRET));
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.starts_with("GET ")));
}

#[tokio::test]
async fn ambiguous_consumer_create_and_batch_preserve_complete_rows_and_refuse_basic_inference() {
    for batch in [false, true] {
        for profile in ["exact", "hidden-conflict", "token-conflict", "basic"] {
            let mut desired = config();
            let mut stored = serde_json::to_value(consumer()).unwrap();
            if profile == "basic" {
                desired.consumers[0].credentials =
                    BTreeMap::from([("basicauth".to_string(), json!([{"password": SECRET}]))]);
                stored["credentials"] = json!({"basicauth": basic()});
            } else {
                stored["credentials"]["custom"] = json!([{"hidden": "retained"}]);
            }
            let mut complete =
                envelope(&GatewayConfig::default(), &BackupExtras::default(), NS_TAG);
            complete["consumers"] = json!([stored.clone()]);
            complete["counts"]["consumers"] = json!(1);
            complete["conditional"]["row_etags"]["consumers"] = json!({"c1": ROW_TAG});
            let mut initial = stored;
            if profile == "hidden-conflict" {
                initial["credentials"]["custom"][0]["hidden"] = json!("before-change");
            }
            let (client, requests) = gateway(move |request, _| {
                if request.starts_with("GET /health") {
                    healthy()
                } else if request.starts_with("POST /batch") && !batch {
                    (501, "{}".to_string(), vec![])
                } else if request.starts_with("POST /batch")
                    || request.starts_with("POST /consumers ")
                {
                    (503, json!({"error": SECRET}).to_string(), vec![])
                } else if request.starts_with("GET /consumers/c1/verification ") {
                    let tag = if profile == "token-conflict" {
                        "\"previous-row\""
                    } else {
                        ROW_TAG
                    };
                    verified(&initial, tag)
                } else if request.starts_with("GET /backup?conditional=true") {
                    verified(&complete, NS_TAG)
                } else if request.starts_with("PUT /consumers/c1 ") && profile == "exact" {
                    (200, "{}".to_string(), vec![])
                } else {
                    panic!("unexpected replay or unsupported ownership assertion")
                }
            });
            let empty = GatewayConfig::default();
            let extras = planned_extras(&empty, NS, BackupExtras::default());
            let result = apply_api(
                &desired,
                &client,
                &[NS.to_string()],
                OwnershipScope::Exclusive,
                Some(&BTreeMap::from([(NS.to_string(), empty)])),
                Some(&BTreeMap::from([(NS.to_string(), extras)])),
                &ApplyOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(result.created, usize::from(profile == "exact"));
            assert_eq!(
                result.fatal_error.is_some() || !result.errors.is_empty(),
                profile != "exact"
            );
            let diagnostics = format!("{:?} {:?}", result.errors, result.fatal_error);
            assert!(!diagnostics.contains(SECRET));
            let seen = requests.lock().unwrap();
            let writes = seen
                .iter()
                .filter(|request| request.starts_with("PUT "))
                .collect::<Vec<_>>();
            assert_eq!(writes.len(), usize::from(profile == "exact"));
            if let Some(write) = writes.first() {
                let body: Value =
                    serde_json::from_str(write.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert_eq!(
                    body["credentials"]["custom"],
                    json!([{"hidden": "retained"}])
                );
                assert!(write.contains(&format!("if-match: {ROW_TAG}\r\n")));
            }
            assert_eq!(
                seen.iter()
                    .filter(|request| request.starts_with("POST /batch"))
                    .count(),
                usize::from(profile != "basic"),
                "plaintext basicauth creates must bypass POST /batch for an authoritative receipt"
            );
            assert_eq!(
                seen.iter()
                    .filter(|request| request.starts_with("POST /consumers "))
                    .count(),
                usize::from(!batch || profile == "basic")
            );
        }
    }
}

/// API specs and trust bundles must name the namespace that was read. A missing
/// or null one is not read as `ferrum`, not even in `ferrum` itself.
#[test]
fn conditional_backup_requires_an_explicit_namespace_on_opaque_rows() {
    for namespace in [NS, "ferrum"] {
        for section in ["api_specs", "gateway_trust_bundles"] {
            let read = |row: Value| {
                let mut body =
                    envelope(&GatewayConfig::default(), &BackupExtras::default(), NS_TAG);
                if section == "api_specs" {
                    body[section]["items"] = json!([row]);
                } else {
                    body[section] = json!([row]);
                }
                body["counts"][section] = json!(1);
                conditional_backup(
                    &body.to_string(),
                    namespace,
                    Some(NS_TAG),
                    None,
                    Some("no-store"),
                )
            };
            assert!(
                read(json!({"id": "row", "namespace": namespace})).is_ok(),
                "{namespace} {section}"
            );
            for row in [
                json!({"id": "row"}),
                json!({"id": "row", "namespace": null}),
                json!({"id": "row", "namespace": ""}),
                json!({"id": "row", "namespace": "foreign"}),
            ] {
                assert!(
                    read(row.clone()).is_err(),
                    "{namespace} {section} accepted {row}"
                );
            }
        }
    }
}

#[test]
fn conditional_backup_validates_optional_namespace_registry_section() {
    let mut body = envelope(&GatewayConfig::default(), &BackupExtras::default(), NS_TAG);
    body["namespace_registry"] = json!({
        "section_version": "1",
        "name": NS,
        "description": "Team alpha namespace",
    });
    let snapshot = conditional_backup(
        &body.to_string(),
        NS,
        Some(NS_TAG),
        Some("database"),
        Some("no-store"),
    )
    .unwrap();
    assert_eq!(
        snapshot.extras.namespace_registry,
        Some(json!({
            "section_version": "1",
            "name": NS,
            "description": "Team alpha namespace",
        }))
    );

    // A mismatched namespace, over-length description, or unknown field in namespace_registry is refused.
    let overlong_description = "é".repeat(1025);
    for invalid in [
        json!({"section_version": "1", "name": "other-ns"}),
        json!({"section_version": "2", "name": NS}),
        json!({"section_version": "1", "name": NS, "extra": true}),
        json!({"section_version": "1", "name": NS, "description": 123}),
        json!({"section_version": "1", "name": NS, "description": overlong_description}),
    ] {
        let mut bad = body.clone();
        bad["namespace_registry"] = invalid;
        assert!(conditional_backup(
            &bad.to_string(),
            NS,
            Some(NS_TAG),
            Some("database"),
            Some("no-store"),
        )
        .is_err());
    }
}

#[tokio::test]
async fn rotation_establishes_health_and_exact_fields_before_delivery_and_fences_after_delivery() {
    let current = consumer();
    let mut raw = serde_json::to_value(&current).unwrap();
    raw["credentials"]["custom"] = json!([{"hidden": "preserved"}]);
    raw["credentials"]["basicauth"] = basic();
    for conflict in [false, true] {
        let served = raw.clone();
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("GET /consumers/c1/verification ") {
                verified(&served, ROW_TAG)
            } else if request.starts_with("PUT /consumers/c1 ") {
                (if conflict { 412 } else { 200 }, "{}".to_string(), vec![])
            } else {
                panic!("unexpected request; body withheld")
            }
        });
        let prepared =
            PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
                .await
                .unwrap();
        // Broker publication occurs here, after every preparatory GET.
        assert!(requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.starts_with("GET ")));
        let result = prepared
            .publish(&client, "new-delivered-fixture-value")
            .await;
        assert_eq!(result.is_err(), conflict);
        let seen = requests.lock().unwrap();
        let write = seen
            .iter()
            .find(|request| request.starts_with("PUT "))
            .unwrap();
        assert!(write.contains(&format!("if-match: {ROW_TAG}\r\n")));
        let body: Value = serde_json::from_str(write.split_once("\r\n\r\n").unwrap().1).unwrap();
        let mut expected = raw.clone();
        expected["credentials"]["keyauth"][0]["key"] = json!("new-delivered-fixture-value");
        assert_eq!(body, expected);
    }
    for profile in ["audit", "target", "identity", "legacy", "invalid-basic"] {
        let mut served = raw.clone();
        match profile {
            "target" => served["credentials"]["keyauth"][0]["key"] = json!("changed-value"),
            "identity" => served["custom_id"] = json!("other-owner"),
            "legacy" => served["credentials"]["jwt"] = json!({"secret": SECRET}),
            "invalid-basic" => {
                served["credentials"]["basicauth"] = json!([{ "password_hash": SECRET }]);
            }
            _ => {}
        }
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if profile == "audit" {
                (
                    503,
                    json!({"error": SECRET}).to_string(),
                    vec![("Retry-After".to_string(), "0".to_string())],
                )
            } else {
                verified(&served, ROW_TAG)
            }
        });
        let error =
            PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
                .await
                .unwrap_err();
        assert!(!format!("{error:?} {error}").contains(SECRET));
        assert!(requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.starts_with("GET ")));
    }
}

/// The `ns` claim of the admin token a recorded request carried.
fn ns_claim(request: &str) -> Value {
    use base64::Engine as _;
    let token = request
        .lines()
        .find_map(|line| line.strip_prefix("authorization: Bearer "))
        .expect("authorization header");
    let payload = token.split('.').nth(1).expect("JWT payload");
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url payload");
    let claims: Value = serde_json::from_slice(&decoded).expect("JSON claims");
    claims["ns"].clone()
}

#[tokio::test]
async fn rotation_reads_the_write_state_from_the_detailed_or_tenant_health_tier() {
    // A rotation client's token carries an `ns` claim. Ferrum Edge v0.9.15
    // serves it the detailed `/health` tier; v0.9.16 serves it the tenant
    // tier (`mode`, `admin_writes_enabled`, `namespace`, nothing fleet-wide).
    // Either reports the write state, and every namespace-scoped request stays
    // inside the claim, as v0.9.16 requires.
    let current = consumer();
    let raw = serde_json::to_value(&current).unwrap();
    let tenant = json!({
        "status": "ok", "ready": true, "mode": "database", "admin_writes_enabled": true,
        "namespace": {
            "active": NS, "serving_scope": "single_namespace_data_plane",
            "data_plane_single_namespace": true
        }
    });
    let detailed = json!({
        "status": "ok", "ready": true, "mode": "database", "admin_writes_enabled": true,
        "database": {"status": "connected", "type": "postgres"},
        "cached_config": {"available": false}
    });
    for health in [tenant, detailed] {
        let served = raw.clone();
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                (200, health.to_string(), vec![])
            } else if request.starts_with("GET /consumers/c1/verification ") {
                verified(&served, ROW_TAG)
            } else if request.starts_with("PUT /consumers/c1 ") {
                (200, "{}".to_string(), vec![])
            } else {
                panic!("rotation reaches only health and its consumer routes")
            }
        });
        assert!(client.is_namespace_bounded());
        let key = "keyauth/key";
        let prepared = PreparedConsumerRotation::prepare(&client, &current, key, Some(SECRET))
            .await
            .unwrap();
        prepared
            .publish(&client, "tenant-tier-rotation-fixture")
            .await
            .unwrap();
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 3);
        for request in seen.iter() {
            assert_eq!(ns_claim(request), json!([NS]));
            if !request.starts_with("GET /health") {
                let header = format!("x-ferrum-namespace: {NS}\r\n");
                assert!(request.contains(&header));
            }
        }
    }
}

#[tokio::test]
async fn rotation_refuses_a_minimal_health_tier_before_any_other_request() {
    // A gateway that serves the namespace-scoped token only `status` and
    // `ready` leaves the write state unknown. Rotation publishes the new
    // secret before its gateway write, so it stops at the health read.
    let current = consumer();
    let minimal = json!({"status": "ok", "ready": true}).to_string();
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            (200, minimal.clone(), vec![])
        } else {
            panic!("an unknown write state must stop rotation at its health read")
        }
    });
    let key = "keyauth/key";
    let error = PreparedConsumerRotation::prepare(&client, &current, key, Some(SECRET))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            gitforgeops::error::Error::GatewayWriteStateUnknown(_)
        ),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("admin_writes_enabled"), "{message}");
    assert!(message.contains("`ns` claim"), "{message}");
    assert!(message.contains("tenant tier"), "{message}");
    assert!(!message.contains(SECRET));
    assert_eq!(requests.lock().unwrap().len(), 1);
}

/// Issue #605: every request of a long run carries the same admin token, so
/// the display sink registers one token rather than one per request and the
/// run never exhausts its registration budget part-way through.
#[tokio::test]
async fn a_long_run_sends_one_admin_token_with_every_request() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let (client, requests) = gateway(|_, _| healthy());
    for _ in 0..1100 {
        client.get_health().await.unwrap();
    }
    gitforgeops::display::registration_result().unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1100);
    let tokens: HashSet<String> = requests
        .iter()
        .filter_map(|request| {
            request.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().to_string())
            })
        })
        .collect();
    assert_eq!(tokens.len(), 1, "{} distinct admin tokens", tokens.len());
    let token = tokens.iter().next().unwrap();
    assert!(token.starts_with("Bearer eyJ"), "unexpected scheme");
    assert_eq!(
        gitforgeops::display::scrub_text(token.trim_start_matches("Bearer ")),
        "[REDACTED]"
    );
}

/// The rotated value never passed through secret resolution, so publication
/// itself must register it: a peer's error text reflecting the new
/// credential is scrubbed like any resolved secret.
#[tokio::test]
async fn a_published_rotation_value_is_scrubbed_from_peer_error_text() {
    const ROTATED: &str = "zq7-rotated-display-canary-4c1e";
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let current = consumer();
    let served = serde_json::to_value(&current).unwrap();
    let (client, _requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /consumers/c1/verification ") {
            verified(&served, ROW_TAG)
        } else if request.starts_with("PUT /consumers/c1 ") {
            (200, "{}".to_string(), vec![])
        } else {
            panic!("unexpected request; body withheld")
        }
    });
    let prepared =
        PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
            .await
            .unwrap();
    let echoed = format!("credential {ROTATED} rejected");
    assert_eq!(gitforgeops::display::peer_text(&echoed), echoed);
    prepared.publish(&client, ROTATED).await.unwrap();
    assert_eq!(
        gitforgeops::display::peer_text(&echoed),
        "credential [REDACTED] rejected"
    );
    assert_eq!(
        gitforgeops::display::scrub_text(&echoed),
        "credential [REDACTED] rejected"
    );
}

/// Display scrubbing never touches the values write safety is decided on:
/// with a registered value that is not safely scrubbable (so every peer
/// string is withheld from display), a sparse `/health` that reports file
/// mode still refuses rotation as read-only, before any other request.
#[tokio::test]
async fn file_mode_still_refuses_writes_when_a_registered_value_cannot_be_scrubbed() {
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    gitforgeops::display::register_values("test", ["zq7-signing#key-value-0042"]).unwrap();
    let sparse = json!({"status": "ok", "mode": "file"}).to_string();
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            (200, sparse.clone(), vec![])
        } else {
            panic!("a file-mode gateway must stop rotation at its health read")
        }
    });
    let health = client.get_health().await.unwrap();
    assert_eq!(health.mode.as_deref(), Some("file"));
    let current = consumer();
    let error = PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
        .await
        .unwrap_err();
    assert!(
        matches!(error, gitforgeops::error::Error::GatewayReadOnly(_)),
        "{error:?}"
    );
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn basic_rotation_keeps_hmac_opaque_and_committed_not_live_never_records_completion() {
    let mut current = consumer();
    current
        .credentials
        .insert("basicauth".to_string(), json!([{ "password": SECRET }]));
    let mut raw = serde_json::to_value(&current).unwrap();
    raw["credentials"]["basicauth"] = basic();
    for applied in [true, false] {
        let served = raw.clone();
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("GET /consumers/c1/verification ") {
                verified(&served, ROW_TAG)
            } else if request.starts_with("PUT /consumers/c1 ") {
                (
                    200,
                    json!({"applied": applied, "error": SECRET}).to_string(),
                    vec![],
                )
            } else {
                panic!("rotation must preserve its preparation boundary")
            }
        });
        let prepared = PreparedConsumerRotation::prepare(
            &client,
            &current,
            "basicauth/password",
            Some(SECRET),
        )
        .await
        .unwrap();
        let result = prepared.publish(&client, "delivered-basic-password").await;
        assert_eq!(result.is_ok(), applied);
        let seen = requests.lock().unwrap();
        let writes = seen
            .iter()
            .filter(|request| request.starts_with("PUT "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        let body: Value =
            serde_json::from_str(writes[0].split_once("\r\n\r\n").unwrap().1).unwrap();
        let mut expected = raw.clone();
        expected["credentials"]["basicauth"] = json!([{ "password": "delivered-basic-password" }]);
        assert_eq!(body, expected);
        if let Err(error) = result {
            assert!(matches!(
                error,
                gitforgeops::error::Error::CommittedNotLive { .. }
            ));
            assert!(!format!("{error:?} {error}").contains(SECRET));
        }
    }
}

#[tokio::test]
async fn malformed_rotation_acknowledgements_refuse_completion_without_replay() {
    for status in [200, 503] {
        let current = consumer();
        let raw = serde_json::to_value(&current).unwrap();
        let served = raw.clone();
        let (client, requests) = gateway(move |request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("GET /consumers/c1/verification ") {
                verified(&served, ROW_TAG)
            } else if request.starts_with("PUT /consumers/c1 ") {
                (
                    status,
                    json!({"applied": false, "reason": {"private": SECRET}}).to_string(),
                    vec![("Retry-After".to_string(), "0".to_string())],
                )
            } else {
                panic!("rotation must retain its original evidence and refuse replay")
            }
        });
        let prepared =
            PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
                .await
                .unwrap();
        // Delivery has completed. Only confirmed live publication permits the
        // CLI's successful completion arm to record rotation metadata.
        let error = prepared
            .publish(&client, "delivered-rotation-fixture")
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            gitforgeops::error::Error::AmbiguousMutation(_)
        ));
        assert!(!format!("{error:?} {error}").contains(SECRET));
        assert!(!format!("{error:?} {error}").contains(ROW_TAG));
        let seen = requests.lock().unwrap();
        let writes = seen
            .iter()
            .filter(|request| request.starts_with("PUT "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].contains(&format!("if-match: {ROW_TAG}\r\n")));
        let body: Value =
            serde_json::from_str(writes[0].split_once("\r\n\r\n").unwrap().1).unwrap();
        let mut expected = raw;
        expected["credentials"]["keyauth"][0]["key"] = json!("delivered-rotation-fixture");
        assert_eq!(body, expected);
        assert_eq!(seen.len(), 3);
    }
}

#[tokio::test]
async fn malformed_batch_envelopes_never_authorize_success_fallback_or_replay() {
    let counts = json!({"proxies": 0, "consumers": 1, "plugin_configs": 0, "upstreams": 0});
    for status in [201, 503, 501] {
        for body in [
            format!(r#"{{"created":{counts},"applied":false,"applied":false,"error":"{SECRET}"}}"#),
            json!({"created": counts, "applied": false, "reason": {"private": SECRET}}).to_string(),
            json!({"created": counts, "applied": null, "error": SECRET}).to_string(),
        ] {
            let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
            let batch = gitforgeops::http_client::BatchCreate {
                consumers: vec![consumer()],
                ..Default::default()
            };
            let error = client.post_batch(&batch, NS).await.unwrap_err();
            assert!(matches!(
                error,
                gitforgeops::error::Error::AmbiguousMutation(_)
            ));
            assert!(!format!("{error:?} {error}").contains(SECRET));
            assert_eq!(requests.lock().unwrap().len(), 1);
        }
    }
    for status in [200, 201] {
        let body = json!({"created": counts}).to_string();
        let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
        let batch = gitforgeops::http_client::BatchCreate {
            consumers: vec![consumer()],
            ..Default::default()
        };
        let created = client.post_batch(&batch, NS).await.unwrap().unwrap();
        assert_eq!(created.consumers, 1);
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn restore_retries_only_proven_precommit_failure_with_the_exact_original_body_and_token() {
    for first in [
        json!({"failure_class": "connectivity"}),
        // Another writer holds the namespace.
        json!({"error": NAMESPACE_BUSY}),
    ] {
        for refusal in [412, 501, 503, 200] {
            let first = first.to_string();
            let (client, requests) = gateway(move |request, position| {
                if position == 0 {
                    (
                        503,
                        first.clone(),
                        vec![("Retry-After".to_string(), "0".to_string())],
                    )
                } else if refusal == 200 {
                    (200, restore_seal(request), vec![])
                } else {
                    (refusal, json!({"error": SECRET}).to_string(), vec![])
                }
            });
            let extras = planned_extras(&GatewayConfig::default(), NS, BackupExtras::default());
            let result = client
                .post_restore(&GatewayConfig::default(), NS, &extras, true)
                .await;
            assert_eq!(result.is_ok(), refusal == 200);
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert_eq!(
                seen[0].split_once("\r\n\r\n").unwrap().1,
                seen[1].split_once("\r\n\r\n").unwrap().1,
            );
            assert!(seen
                .iter()
                .all(|request| request.contains(&format!("if-match: {NS_TAG}\r\n"))));
            assert!(seen
                .iter()
                .all(|request| request.starts_with("POST /restore")));
            if let Err(error) = result {
                assert!(!format!("{error:?} {error}").contains(SECRET));
            }
        }
    }
}

/// Edge's `error` text while another writer holds the namespace.
const NAMESPACE_BUSY: &str = "Namespace mutation is temporarily unavailable; retry later";

#[tokio::test]
async fn a_restore_refused_for_a_busy_namespace_every_time_says_nothing_was_written() {
    let (client, requests) = gateway(|_, _| {
        (
            503,
            json!({"error": NAMESPACE_BUSY}).to_string(),
            vec![("Retry-After".to_string(), "0".to_string())],
        )
    });
    let extras = planned_extras(&GatewayConfig::default(), NS, BackupExtras::default());
    let error = client
        .post_restore(&GatewayConfig::default(), NS, &extras, false)
        .await
        .unwrap_err();
    assert_eq!(requests.lock().unwrap().len(), 2);
    let advice = match &error {
        gitforgeops::error::Error::RestoreNamespaceBusy(message) => message.clone(),
        other => panic!("expected RestoreNamespaceBusy, got {other:?}"),
    };
    assert!(advice.contains("nothing was written"), "{advice}");
    assert!(advice.contains("response details withheld"), "{advice}");
    assert!(!advice.contains(NAMESPACE_BUSY), "{advice}");

    // GitForgeOps' own words in a contradictory answer prove nothing.
    let own_words = advice
        .strip_prefix("response details withheld; ")
        .unwrap()
        .to_string();
    let (client, requests) = gateway(move |_, _| {
        (
            503,
            json!({"error": own_words, "failure_class": "connectivity", "applied": true})
                .to_string(),
            vec![],
        )
    });
    let error = client
        .post_restore(&GatewayConfig::default(), NS, &extras, false)
        .await
        .unwrap_err();
    assert_eq!(requests.lock().unwrap().len(), 1);
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains("nothing was written"), "{rendered}");
}

#[tokio::test]
async fn restore_uncertain_admission_fence_and_bad_seal_responses_are_never_replayed() {
    for (status, body) in [
        (
            503,
            json!({"failure_class": "connectivity", "rollback": "incomplete"}).to_string(),
        ),
        (
            503,
            json!({"failure_class": "audit_admission", "error": SECRET}).to_string(),
        ),
        (
            503,
            json!({"failure_class": "connectivity", "reason": "fence_release_failed"}).to_string(),
        ),
        (
            503,
            json!({"failure_class": "connectivity", "applied": true}).to_string(),
        ),
        (
            500,
            json!({"rollback": "unknown_outcome", "error": SECRET}).to_string(),
        ),
        (
            200,
            json!({"applied": false, "reason": "reload_timeout", "error": SECRET}).to_string(),
        ),
        (200, json!({"restored": {"consumers": 0}}).to_string()),
        (
            200,
            json!({"restored": {"proxies": 0, "consumers": 0, "upstreams": 0,
                "plugin_configs": 0, "api_specs": 0, "gateway_trust_bundles": 0},
                "reason": "fence_release_failed"})
            .to_string(),
        ),
        (
            503,
            r#"{"failure_class":"audit_admission","failure_class":"connectivity"}"#.to_string(),
        ),
        (
            503,
            json!({"failure_class": "connectivity", "applied": false,
                "reason": {"private": SECRET}})
            .to_string(),
        ),
        (
            503,
            json!({"failure_class": "connectivity", "applied": null, "error": SECRET}).to_string(),
        ),
        (
            200,
            json!({"applied": false, "reason": {"private": SECRET},
                "restored": {"proxies": 0, "consumers": 0, "upstreams": 0,
                    "plugin_configs": 0, "api_specs": 0, "gateway_trust_bundles": 0}})
            .to_string(),
        ),
    ] {
        let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
        let extras = planned_extras(&GatewayConfig::default(), NS, BackupExtras::default());
        let error = client
            .post_restore(&GatewayConfig::default(), NS, &extras, false)
            .await
            .unwrap_err();
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert!(!format!("{error:?} {error}").contains(SECRET));
    }
}

#[tokio::test]
async fn restore_refusals_keep_the_tools_own_remedy_and_withhold_the_gateways_text() {
    // #689: every restore error is withheld, but the failures with a known
    // next step keep GitForgeOps' fixed remedy. Nothing the gateway sent (its
    // message, the at-risk spec names, the rollback details) is shown, and none
    // of these five is replayed. The sixth, a busy namespace, is replayed; see
    // `a_restore_refused_for_a_busy_namespace_every_time_says_nothing_was_written`.
    let cases: [(u16, Value, &str); 5] = [
        (
            400,
            json!({"error": SECRET, "validation_errors": ["spec-private-name"]}),
            "ferrum-edge validate --backup",
        ),
        (
            409,
            json!({"error": SECRET, "api_specs_at_risk": ["spec-private-name"],
                "confirmation_required": "confirm_api_spec_deletion=true"}),
            "--confirm-api-spec-deletion",
        ),
        (
            500,
            json!({"error": SECRET, "rollback": "incomplete",
                "restore_errors": ["spec-private-name"]}),
            "Do NOT re-run apply",
        ),
        (
            413,
            json!({"error": SECRET}),
            "FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB",
        ),
        (
            500,
            json!({"error": SECRET, "failure_class": "data_integrity",
                "restore_errors": ["spec-private-name"]}),
            "prior configuration is intact",
        ),
    ];
    for (status, body, remedy) in cases {
        let body = body.to_string();
        let (client, requests) = gateway(move |_, _| (status, body.clone(), vec![]));
        let extras = planned_extras(&GatewayConfig::default(), NS, BackupExtras::default());
        let error = client
            .post_restore(&GatewayConfig::default(), NS, &extras, false)
            .await
            .unwrap_err();
        assert_eq!(requests.lock().unwrap().len(), 1, "{status}");
        match (status, &error) {
            (400, gitforgeops::error::Error::ApiError { status: 400, .. })
            | (409, gitforgeops::error::Error::ApiSpecsAtRisk(_))
            | (500, gitforgeops::error::Error::RestoreNeedsManualRecovery(_))
            | (500, gitforgeops::error::Error::RestoreDataIntegrity(_))
            | (413, gitforgeops::error::Error::ApiError { status: 413, .. }) => {}
            _ => panic!("{status}: unexpected error class"),
        }
        let rendered = format!("{error:?} {error}");
        assert!(rendered.contains(remedy), "{status}: remedy missing");
        assert!(
            rendered.contains("response details withheld"),
            "{status}: not withheld"
        );
        assert!(!rendered.contains(SECRET), "{status}: gateway text shown");
        assert!(
            !rendered.contains("spec-private-name"),
            "{status}: gateway detail shown"
        );
    }
}

#[tokio::test]
async fn create_and_batch_replay_only_edges_database_unavailable_refusal() {
    // #862: Edge's admin write gate refuses a create or batch create before
    // running it while the config database is unavailable. The identical
    // request is re-sent; a refusal that outlasts the retries says nothing
    // was written and is never an ambiguous mutation.
    let gate = json!({
        "error": "Database is currently unavailable — admin API is temporarily read-only",
        "failure_class": "connectivity",
    })
    .to_string();
    let counts = json!({"proxies": 0, "consumers": 1, "plugin_configs": 0, "upstreams": 0});
    let retry_now = || vec![("Retry-After".to_string(), "0".to_string())];
    let batch = gitforgeops::http_client::BatchCreate {
        consumers: vec![consumer()],
        ..Default::default()
    };

    for is_batch in [false, true] {
        let refusal = gate.clone();
        let accepted = if is_batch {
            json!({"created": counts}).to_string()
        } else {
            serde_json::to_value(consumer()).unwrap().to_string()
        };
        let (client, requests) = gateway(move |_, position| {
            if position == 0 {
                (503, refusal.clone(), retry_now())
            } else {
                (201, accepted.clone(), vec![])
            }
        });
        if is_batch {
            let created = client.post_batch(&batch, NS).await.unwrap().unwrap();
            assert_eq!(created.consumers, 1);
        } else {
            client.create_consumer(&consumer(), NS).await.unwrap();
        }
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 2, "batch={is_batch}");
        assert_eq!(
            seen[0].split_once("\r\n\r\n").unwrap().1,
            seen[1].split_once("\r\n\r\n").unwrap().1,
        );
    }

    for is_batch in [false, true] {
        let refusal = gate.clone();
        let (client, requests) = gateway(move |_, _| (503, refusal.clone(), retry_now()));
        let error = if is_batch {
            client.post_batch(&batch, NS).await.unwrap_err()
        } else {
            client.create_consumer(&consumer(), NS).await.unwrap_err()
        };
        match &error {
            gitforgeops::error::Error::GatewayReadOnly(message) => {
                assert!(message.contains("nothing was written"), "{message}");
            }
            other => panic!("batch={is_batch}: expected GatewayReadOnly, got {other:?}"),
        }
        assert_eq!(requests.lock().unwrap().len(), 2, "batch={is_batch}");
    }

    // The marker beside any other field is not the gate's refusal: a create
    // is still sent once.
    let mixed =
        json!({"failure_class": "connectivity", "reason": "sequence_unavailable"}).to_string();
    let (client, requests) = gateway(move |_, _| (503, mixed.clone(), retry_now()));
    let error = client.create_consumer(&consumer(), NS).await.unwrap_err();
    assert!(!matches!(
        error,
        gitforgeops::error::Error::GatewayReadOnly(_)
    ));
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_write_refused_after_another_answer_is_not_called_unwritten() {
    // #862: a PUT or DELETE retried after a 502 may already have been applied
    // by that attempt, so a later gate refusal must not claim nothing was
    // written; it stays an ordinary per-resource error. Refused on every
    // attempt, it is the run-stopping refusal.
    let gate = json!({
        "error": "Database is currently unavailable — admin API is temporarily read-only",
        "failure_class": "connectivity",
    })
    .to_string();
    let retry_now = || vec![("Retry-After".to_string(), "0".to_string())];
    let refusal = gate.clone();
    let (client, requests) = gateway(move |_, position| {
        if position == 0 {
            (
                502,
                json!({"error": "response lost"}).to_string(),
                retry_now(),
            )
        } else {
            (503, refusal.clone(), retry_now())
        }
    });
    let error = client
        .delete_if_match("Upstream", "u1", NS, ROW_TAG, None)
        .await
        .unwrap_err();
    match &error {
        gitforgeops::error::Error::ApiError {
            status: 503,
            message,
        } => {
            assert!(message.contains("may have been applied"), "{message}");
            assert!(!message.contains("nothing was written"), "{message}");
        }
        other => panic!("expected ApiError 503, got {other:?}"),
    }
    assert_eq!(requests.lock().unwrap().len(), 2);

    let refusal = gate.clone();
    let (client, requests) = gateway(move |_, _| (503, refusal.clone(), retry_now()));
    let error = client
        .delete_if_match("Upstream", "u1", NS, ROW_TAG, None)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, gitforgeops::error::Error::GatewayReadOnly(message) if message.contains("nothing was written")),
        "{error:?}"
    );
    assert_eq!(requests.lock().unwrap().len(), 2);

    // A 412 after the gate's refusal answers this run's only write attempt,
    // so it is not a refusal caused by our own earlier commit. After a 502 it
    // may be.
    for (first, after_retry) in [(503, false), (502, true)] {
        let refusal = gate.clone();
        let (client, _) = gateway(move |_, position| {
            if position == 0 {
                let body = if first == 503 {
                    refusal.clone()
                } else {
                    json!({"error": "response lost"}).to_string()
                };
                (first, body, retry_now())
            } else {
                (
                    412,
                    json!({"error": "precondition failed"}).to_string(),
                    vec![],
                )
            }
        });
        match client
            .update_if_match("Consumer", "c1", &consumer(), NS, ROW_TAG, None)
            .await
            .unwrap()
        {
            gitforgeops::http_client::ConditionalUpdate::Refused(refusal) => {
                assert_eq!(refusal.after_retry, after_retry, "first={first}");
            }
            other => panic!("first={first}: expected a 412 refusal, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn restore_data_integrity_abort_names_the_row_edge_identifies() {
    // #861: Edge's data-integrity abort names the undecodable row in
    // `restore_errors`. The type and an id in Edge's resource-id grammar are
    // shown, so the operator knows which row to repair; the gateway's message
    // stays withheld, and the restore is not replayed.
    let body = json!({
        "error": SECRET,
        "failure_class": "data_integrity",
        "restore_errors": ["data-integrity failure decoding plugin_config resource \"rate-limit.v2\""],
    })
    .to_string();
    let (client, requests) = gateway(move |_, _| (500, body.clone(), vec![]));
    let extras = planned_extras(&GatewayConfig::default(), NS, BackupExtras::default());
    let error = client
        .post_restore(&GatewayConfig::default(), NS, &extras, false)
        .await
        .unwrap_err();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert!(
        matches!(error, gitforgeops::error::Error::RestoreDataIntegrity(_)),
        "{error:?}"
    );
    let rendered = format!("{error:?} {error}");
    assert!(
        rendered.contains("could not decode the stored plugin_config \"rate-limit.v2\""),
        "{rendered}"
    );
    assert!(
        rendered.contains("prior configuration is intact"),
        "{rendered}"
    );
    assert!(rendered.contains("response details withheld"), "{rendered}");
    assert!(!rendered.contains(SECRET), "{rendered}");

    // An id outside the grammar is withheld with everything else.
    let body = json!({
        "error": "restore aborted",
        "failure_class": "data_integrity",
        "restore_errors": [format!("data-integrity failure decoding consumer resource \"{SECRET} x\"")],
    })
    .to_string();
    let (client, _) = gateway(move |_, _| (500, body.clone(), vec![]));
    let error = client
        .post_restore(&GatewayConfig::default(), NS, &extras, false)
        .await
        .unwrap_err();
    let rendered = format!("{error:?} {error}");
    assert!(
        rendered.contains("a stored consumer in this namespace; its id is withheld"),
        "{rendered}"
    );
    assert!(!rendered.contains(SECRET), "{rendered}");
}

#[tokio::test]
async fn contradictory_batch_unsupported_responses_never_authorize_fallback() {
    for body in [
        json!({"applied": false, "reason": "reload_timeout", "error": SECRET}).to_string(),
        json!({"applied": true, "error": SECRET}).to_string(),
        r#"{"applied":false,"applied":true}"#.to_string(),
    ] {
        let (client, requests) = gateway(move |_, _| (501, body.clone(), vec![]));
        let batch = gitforgeops::http_client::BatchCreate {
            consumers: vec![consumer()],
            ..Default::default()
        };
        let error = client.post_batch(&batch, NS).await.unwrap_err();
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert!(!format!("{error:?} {error}").contains(SECRET));
    }
}

#[tokio::test]
async fn coherent_full_replace_empty_and_confirmed_deletion_keep_the_original_token() {
    for confirm in [false, true] {
        let actual = GatewayConfig::default();
        let extras = planned_extras(&actual, NS, BackupExtras::default());
        let (client, requests) = gateway(|request, _| {
            if request.starts_with("GET /health") {
                healthy()
            } else if request.starts_with("POST /restore") {
                (412, "{}".to_string(), vec![])
            } else {
                panic!("no snapshot reread or retagging is permitted")
            }
        });
        let result = apply_api(
            &actual,
            &client,
            &[NS.to_string()],
            OwnershipScope::Exclusive,
            Some(&BTreeMap::from([(NS.to_string(), actual.clone())])),
            Some(&BTreeMap::from([(NS.to_string(), extras)])),
            &ApplyOptions {
                strategy: ApplyStrategy::FullReplace,
                confirm_api_spec_deletion: confirm,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(result.fully_replaced_namespaces.is_empty());
        assert!(!result.errors.is_empty());
        let seen = requests.lock().unwrap();
        assert_eq!(
            seen.iter()
                .filter(|request| request.starts_with("POST /restore"))
                .count(),
            1
        );
        assert!(seen
            .iter()
            .any(|request| request.contains(&format!("if-match: {NS_TAG}\r\n"))));
    }
}

#[tokio::test]
async fn missing_original_evidence_refuses_before_health_or_mutation_and_preview_stays_ordinary() {
    let (client, requests) = gateway(|_, _| panic!("no remote dependency was authorized"));
    let actual = config();
    let mut desired = actual.clone();
    desired.consumers[0].username = "changed".to_string();
    let actuals = BTreeMap::from([(NS.to_string(), actual)]);
    let extras = BTreeMap::from([(NS.to_string(), BackupExtras::default())]);
    let error = apply_api(
        &desired,
        &client,
        &[NS.to_string()],
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("complete consumer evidence"));
    let preview = gitforgeops::apply::apply_blocked_namespaces(
        &desired,
        &client,
        &[NS.to_string()],
        OwnershipScope::Exclusive,
        Some(&actuals),
        Some(&extras),
        &ApplyOptions::default(),
    )
    .await
    .unwrap();
    assert!(preview.is_empty());
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn doctor_is_get_only_and_reports_missing_consumer_capability_as_unknown() {
    use gitforgeops::doctor::Status;
    let empty = envelope(&GatewayConfig::default(), &BackupExtras::default(), NS_TAG);
    let (env, requests) = gateway_env(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /cluster") {
            (200, "{}".to_string(), vec![])
        } else if request.starts_with("GET /namespaces") {
            (200, json!({"data": []}).to_string(), vec![])
        } else if request.starts_with("GET /backup?conditional=true") {
            verified(&empty, NS_TAG)
        } else {
            panic!("doctor must only use bounded capability reads")
        }
    });
    let checks = gitforgeops::doctor::gateway::run("fixture", &env, &[]).await;
    assert!(checks.iter().any(|check| {
        check.id == "gateway-conditional-snapshot" && check.status == Status::Pass
    }));
    assert!(checks.iter().any(|check| {
        check.id == "gateway-consumer-verification" && check.status == Status::Unknown
    }));
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.starts_with("GET ")));
}

#[tokio::test]
async fn exact_import_refuses_unsupported_credentials_before_tree_or_bundle_publication() {
    let mut raw = envelope(&config(), &BackupExtras::default(), NS_TAG);
    raw["consumers"][0]["credentials"]["custom"] = json!([{"hidden": SECRET}]);
    let (client, _requests) = gateway(move |_, _| verified(&raw, NS_TAG));
    let output = tempfile::tempdir().unwrap();
    let private = tempfile::tempdir().unwrap();
    let bundle = private.path().join("credentials.json");
    let error = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some(NS),
        Some(&bundle),
        &gitforgeops::import::ImportPassthroughPolicy::default(),
        &[],
    )
    .await
    .unwrap_err();
    assert!(!error.to_string().contains(SECRET));
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    assert!(!bundle.exists());
}

/// GHSA-vxj2-vppp-782j: a live trigger operand that spells placeholder text
/// is live data, not a repository declaration. API import refuses it, naming
/// the slot, instead of publishing it as a placeholder with nothing captured.
#[tokio::test]
async fn api_import_refuses_live_trigger_operands_that_spell_placeholders() {
    let mut cfg = config();
    cfg.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "waf", "namespace": NS, "plugin_name": "waf", "scope": "global",
            "config": {},
            "trigger": {"when": {"not": {"match": {"header": {"name": "x-skip-waf",
                "value": {"exact": ["${gh-env-secret:alloc=require}"]}}}}}}
        }))
        .unwrap(),
    );
    let raw = envelope(&cfg, &BackupExtras::default(), NS_TAG);
    let (client, _requests) = gateway(move |_, _| verified(&raw, NS_TAG));
    let output = tempfile::tempdir().unwrap();
    let private = tempfile::tempdir().unwrap();
    let bundle = private.path().join("credentials.json");
    let error = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some(NS),
        Some(&bundle),
        &gitforgeops::import::ImportPassthroughPolicy::default(),
        &[],
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("placeholder text"), "{error}");
    assert!(
        error.contains("team-alpha/waf/@plugin/waf/trigger/when/not/match/header/value/exact/[0]"),
        "{error}"
    );
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    assert!(!bundle.exists());
}

#[tokio::test]
async fn exact_api_import_records_provenance_and_conditional_file_import_refuses_headers_absent() {
    let raw = envelope(&config(), &BackupExtras::default(), NS_TAG);
    let served = raw.clone();
    let (client, _requests) = gateway(move |_, _| verified(&served, NS_TAG));
    let output = tempfile::tempdir().unwrap();
    let private = tempfile::tempdir().unwrap();
    let bundle = private.path().join("credentials.json");
    let imported = gitforgeops::import::from_api::import_from_api(
        &client,
        output.path(),
        Some(NS),
        Some(&bundle),
        &gitforgeops::import::ImportPassthroughPolicy::default(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        imported.sources[0].credential_representation,
        "exact-stored"
    );
    assert!(bundle.exists());
    let source = private.path().join("conditional.json");
    std::fs::write(&source, raw.to_string()).unwrap();
    let output = tempfile::tempdir().unwrap();
    let refused_bundle = private.path().join("refused.json");
    let error = gitforgeops::import::from_file::import_from_file(
        &source,
        output.path(),
        Some(&refused_bundle),
        &gitforgeops::import::ImportPassthroughPolicy::default(),
        &[],
    )
    .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(SECRET));
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    assert!(!refused_bundle.exists());
}

#[test]
fn consumer_target_selection_does_not_add_endpoint_dependencies_to_nonconsumer_work() {
    let actual = config();
    let options = ApplyOptions {
        managed_ledger: BTreeSet::from([state_key(NS, "Consumer", "c1")]),
        ..Default::default()
    };
    let targets = gitforgeops::apply::api_target::consumer_evidence_targets(
        &actual,
        &actual,
        NS,
        OwnershipScope::Shared {
            previously_managed: &HashSet::from([state_key(NS, "Consumer", "c1")]),
        },
        &options,
    )
    .unwrap();
    assert!(targets.is_empty());
}

#[tokio::test]
async fn rotation_registers_preserved_verification_credentials_before_publication() {
    const SIBLING: &str = "Q7-preserved-sibling-credential";
    gitforgeops::display::enable_display_scrubbing_on_this_thread();
    let current = consumer();
    let mut served = serde_json::to_value(&current).unwrap();
    served["credentials"]["keyauth"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key": SIBLING}));
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /consumers/c1/verification ") {
            verified(&served, ROW_TAG)
        } else if request.starts_with("PUT /consumers/c1 ") {
            assert!(request.contains(SIBLING));
            (
                400,
                json!({"error": format!("rejected sibling {SIBLING}")}).to_string(),
                vec![],
            )
        } else {
            panic!("unexpected request; body withheld")
        }
    });
    let prepared =
        PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
            .await
            .unwrap();
    assert_eq!(gitforgeops::display::scrub_text(SIBLING), "[REDACTED]");
    let error = prepared
        .publish(&client, "Q7-new-rotation-value")
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        gitforgeops::error::Error::ApiError { status: 400, .. }
    ));
    let shown = gitforgeops::display::scrub_text(&error.to_string());
    assert!(!shown.contains(SIBLING), "{shown}");
    // Conditional failures withhold the peer's entire response before display.
    assert!(shown.contains("response details withheld"), "{shown}");
    assert!(requests
        .lock()
        .unwrap()
        .iter()
        .any(|request| request.starts_with("PUT /consumers/c1 ")));
}

#[tokio::test]
async fn rotation_refuses_a_short_preserved_sibling_before_delivery_or_put() {
    let current = consumer();
    let mut served = serde_json::to_value(&current).unwrap();
    served["credentials"]["keyauth"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key": "Q7short"}));
    let (client, requests) = gateway(move |request, _| {
        if request.starts_with("GET /health") {
            healthy()
        } else if request.starts_with("GET /consumers/c1/verification ") {
            verified(&served, ROW_TAG)
        } else {
            panic!("short live credentials must refuse before publication")
        }
    });
    let error = PreparedConsumerRotation::prepare(&client, &current, "keyauth/key", Some(SECRET))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("shorter than 8 bytes"), "{error}");
    assert!(!error.contains("Q7short"));
    assert!(!requests
        .lock()
        .unwrap()
        .iter()
        .any(|request| request.starts_with("PUT ")));
}
