//! Overlapping gateway reads: several requests in flight, one deterministic
//! outcome.
//!
//! Each stub controls when a request is answered by waiting on what it has
//! already seen, never on the clock, so an answer order is forced rather than
//! hoped for. A client that sent one request at a time would leave such a stub
//! waiting; the wait is bounded and fails the test.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use gitforgeops::config::schema::Consumer;
use gitforgeops::config::{EnvConfig, GatewayConfig};
use gitforgeops::error::Error;
use gitforgeops::http_client::{AdminClient, BackupSnapshot};
use serde_json::{json, Value};

/// The most reads that may overlap (`ordered_reads::READ_WINDOW`).
const WINDOW: usize = 4;

#[derive(Default)]
struct Seen {
    /// Request keys in arrival order.
    started: Vec<String>,
    /// Request keys whose answer was decided, in that order.
    answered: Vec<String>,
    in_flight: usize,
    peak: usize,
    /// A wait that never came true.
    stuck: Vec<String>,
}

impl Seen {
    fn starts(&self, key: &str) -> usize {
        self.started.iter().filter(|seen| *seen == key).count()
    }

    fn has_answered(&self, key: &str) -> bool {
        self.answered.iter().any(|seen| seen == key)
    }
}

struct Stub {
    client: AdminClient,
    seen: Arc<(Mutex<Seen>, Condvar)>,
}

impl Stub {
    /// Answer each request, keyed by its namespace or (for a verification
    /// read) its consumer id, with `answer(key, seen)` once `ready(key, seen)`
    /// holds.
    fn new(
        ready: impl Fn(&str, &Seen) -> bool + Send + Sync + 'static,
        answer: impl Fn(&str, &Seen) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new((Mutex::new(Seen::default()), Condvar::new()));
        let shared = Arc::clone(&seen);
        let (ready, answer) = (Arc::new(ready), Arc::new(answer));
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let (shared, ready, answer) =
                    (Arc::clone(&shared), Arc::clone(&ready), Arc::clone(&answer));
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let key = request_key(&String::from_utf8_lossy(&head));
                    let (seen, changed) = &*shared;
                    let mut state = seen.lock().unwrap();
                    state.started.push(key.clone());
                    state.in_flight += 1;
                    state.peak = state.peak.max(state.in_flight);
                    changed.notify_all();
                    let (mut state, wait) = changed
                        .wait_timeout_while(state, Duration::from_secs(5), |state| {
                            !ready(&key, state)
                        })
                        .unwrap();
                    if wait.timed_out() {
                        state.stuck.push(key.clone());
                    }
                    let (status, body) = answer(&key, &state);
                    state.answered.push(key);
                    state.in_flight -= 1;
                    changed.notify_all();
                    drop(state);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} STUB\r\netag: \"row\"\r\ncache-control: no-store\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        let client = AdminClient::new_scoped(
            &EnvConfig {
                gateway_url: Some(url),
                admin_jwt_secret: Some("test-secret-must-be-32-chars-long".into()),
                gateway_max_retries: 0,
                ..Default::default()
            },
            ["team-alpha"],
        )
        .unwrap();
        Self { client, seen }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        let seen = self.seen.0.lock().unwrap();
        assert!(seen.stuck.is_empty(), "never overlapped: {:?}", seen.stuck);
        seen
    }
}

fn request_key(head: &str) -> String {
    let path = head.split_whitespace().nth(1).unwrap_or_default();
    if let Some(id) = path
        .strip_prefix("/consumers/")
        .and_then(|rest| rest.strip_suffix("/verification"))
    {
        return id.to_string();
    }
    head.lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("x-ferrum-namespace: ")
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn names(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("ns-{index:02}")).collect()
}

fn backup_of(namespace: &str) -> (u16, String) {
    let body = json!({
        "proxies": [], "consumers": [], "plugin_configs": [],
        "upstreams": [{"id": namespace, "namespace": namespace, "targets": []}],
    });
    (200, body.to_string())
}

/// The namespaces whose snapshot was handed over, in that order, and how the
/// reads ended.
async fn read_backups(stub: &Stub, namespaces: &[String]) -> (Vec<String>, Result<(), Error>) {
    let mut accepted = Vec::new();
    let result = stub
        .client
        .for_each_backup_snapshot(namespaces, |namespace, snapshot| {
            assert_eq!(snapshot.config.upstreams[0].id, namespace);
            accepted.push(namespace.to_string());
            Ok(())
        })
        .await;
    (accepted, result)
}

#[tokio::test]
async fn backups_overlap_within_the_window_and_arrive_in_namespace_order() {
    // Nothing is answered before a full window arrived, and the first
    // namespace answers only after the rest of its window did.
    let stub = Stub::new(
        |key, seen| seen.started.len() >= WINDOW && (key != "ns-00" || seen.has_answered("ns-03")),
        |key, _| backup_of(key),
    );
    let namespaces = names(10);
    let (accepted, result) = read_backups(&stub, &namespaces).await;
    result.unwrap();
    assert_eq!(accepted, namespaces);

    let seen = stub.seen();
    assert_eq!(seen.started.len(), 10, "one read per namespace");
    assert_eq!(seen.peak, WINDOW);
}

#[tokio::test]
async fn the_first_error_in_namespace_order_wins_whichever_answers_first() {
    let stub = Stub::new(
        |key, seen| key != "ns-01" || seen.has_answered("ns-02"),
        |key, _| match key {
            "ns-01" => (403, r#"{"error":"first refusal"}"#.to_string()),
            "ns-02" => (404, r#"{"error":"second refusal"}"#.to_string()),
            _ => backup_of(key),
        },
    );
    let (accepted, result) = read_backups(&stub, &names(20)).await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("first refusal"), "{error}");
    assert_eq!(accepted, ["ns-00"]);
    let seen = stub.seen();
    assert!(
        seen.started.iter().all(|key| key.as_str() <= "ns-04"),
        "nothing past the window is requested: {:?}",
        seen.started
    );
}

#[tokio::test]
async fn an_error_from_the_caller_ends_the_reads() {
    let stub = Stub::new(|_, _| true, |key, _| backup_of(key));
    let mut calls = 0;
    let result = stub
        .client
        .for_each_backup_snapshot(&names(20), |_, _| {
            calls += 1;
            Err(Error::Config("stop here".to_string()))
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("stop here"));
    assert_eq!(calls, 1);
    assert!(stub.seen().started.len() <= WINDOW);
}

#[tokio::test]
async fn a_failure_overlap_may_cause_is_read_again_one_at_a_time() {
    // A front proxy that refuses overlapping requests: it recovers once the
    // client comes back for the refused namespace.
    let stub = Stub::new(
        |key, seen| key != "ns-00" || seen.has_answered("ns-01"),
        |key, seen| {
            if key == "ns-00" || seen.starts("ns-01") > 1 {
                backup_of(key)
            } else {
                (429, r#"{"error":"too many requests"}"#.to_string())
            }
        },
    );
    let namespaces = names(6);
    let (accepted, result) = read_backups(&stub, &namespaces).await;
    result.unwrap();
    assert_eq!(accepted, namespaces);
    let seen = stub.seen();
    assert_eq!(seen.starts("ns-00"), 1);
    assert_eq!(seen.starts("ns-01"), 2);
    let serial: Vec<_> = seen.started[seen.started.len() - 5..].to_vec();
    assert_eq!(serial, namespaces[1..]);
}

#[tokio::test]
async fn a_failure_that_persists_alone_is_the_reported_error() {
    let stub = Stub::new(
        |_, _| true,
        |key, _| match key {
            "ns-01" => (500, r#"{"error":"broken namespace"}"#.to_string()),
            _ => backup_of(key),
        },
    );
    let (accepted, result) = read_backups(&stub, &names(6)).await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("broken namespace"), "{error}");
    assert_eq!(accepted, ["ns-00"]);
    assert_eq!(stub.seen().starts("ns-01"), 2);
}

#[tokio::test]
async fn reading_no_namespace_sends_nothing() {
    let stub = Stub::new(|_, _| true, |key, _| backup_of(key));
    let (accepted, result) = read_backups(&stub, &[]).await;
    result.unwrap();
    assert!(accepted.is_empty());
    assert!(stub.seen().started.is_empty());
}

// --- Consumer verification evidence -----------------------------------------

fn consumer(id: &str) -> Consumer {
    serde_json::from_value(json!({
        "id": id, "namespace": "team-alpha", "username": id, "credentials": {}
    }))
    .unwrap()
}

fn planned(ids: &[&str]) -> BackupSnapshot {
    let config = GatewayConfig {
        consumers: ids.iter().map(|id| consumer(id)).collect(),
        ..Default::default()
    };
    BackupSnapshot::from_value(serde_json::to_value(config).unwrap()).unwrap()
}

fn stored(id: &str) -> Value {
    serde_json::to_value(consumer(id)).unwrap()
}

fn ids(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

const CONSUMERS: [&str; 6] = ["c0", "c1", "c2", "c3", "c4", "c5"];

#[tokio::test]
async fn consumer_evidence_overlaps_and_matches_every_row() {
    let stub = Stub::new(
        |key, seen| seen.started.len() >= WINDOW && (key != "c0" || seen.has_answered("c3")),
        |key, _| (200, stored(key).to_string()),
    );
    let mut snapshot = planned(&CONSUMERS);
    stub.client
        .capture_consumer_evidence(&mut snapshot, "team-alpha", &ids(&CONSUMERS))
        .await
        .unwrap();
    for id in CONSUMERS {
        assert_eq!(snapshot.extras.consumer_evidence[id].row, stored(id));
    }
    let seen = stub.seen();
    assert_eq!(seen.started.len(), CONSUMERS.len());
    assert_eq!(seen.peak, WINDOW);
}

#[tokio::test]
async fn consumer_evidence_reports_the_first_refusal_in_id_order() {
    let missing = || (404, r#"{"error":"Consumer not found"}"#.to_string());
    let changed = |id: &str| {
        let mut row = stored(id);
        row["username"] = json!("concurrent");
        (200, row.to_string())
    };
    for (missing_id, changed_id, expected) in [
        ("c1", "c2", "consumer disappeared while planning"),
        ("c2", "c1", "consumer changed while capturing"),
    ] {
        // The later refusal is answered first.
        let stub = Stub::new(
            |key, seen| key != "c1" || seen.has_answered("c2"),
            move |key, _| match key {
                key if key == missing_id => missing(),
                key if key == changed_id => changed(key),
                key => (200, stored(key).to_string()),
            },
        );
        let mut snapshot = planned(&CONSUMERS);
        let error = stub
            .client
            .capture_consumer_evidence(&mut snapshot, "team-alpha", &ids(&CONSUMERS))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::StalePlan(_)), "{error:?}");
        assert!(error.to_string().contains(expected), "{error}");
        let captured: Vec<_> = snapshot.extras.consumer_evidence.keys().collect();
        assert_eq!(captured, ["c0"]);
        assert_eq!(stub.seen().starts("c5"), 0);
    }
}

#[tokio::test]
async fn consumer_evidence_still_refuses_a_row_the_plan_never_saw() {
    let stub = Stub::new(|_, _| true, |key, _| (200, stored(key).to_string()));
    let mut snapshot = planned(&["c0"]);
    let error = stub
        .client
        .capture_consumer_evidence(&mut snapshot, "team-alpha", &ids(&["c0", "c1"]))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::ConditionalWriteUnavailable(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_empty_selection_reads_no_consumer() {
    let stub = Stub::new(|_, _| true, |key, _| (200, stored(key).to_string()));
    let mut snapshot = planned(&CONSUMERS);
    stub.client
        .capture_consumer_evidence(&mut snapshot, "team-alpha", &BTreeSet::new())
        .await
        .unwrap();
    assert!(snapshot.extras.consumer_evidence.is_empty());
    assert!(stub.seen().started.is_empty());
}

// --- Per-namespace slices ----------------------------------------------------

#[test]
fn splitting_a_config_equals_filtering_it_per_namespace() {
    use gitforgeops::config::{filter_config_by_namespace, split_config_by_namespaces};

    let row = |id: &str, namespace: &str| json!({"id": id, "namespace": namespace});
    let mut proxies = Vec::new();
    let mut consumers = Vec::new();
    let mut plugins = Vec::new();
    let mut upstreams = Vec::new();
    for (id, namespace) in [("x", "b"), ("x", "a"), ("y", "b"), ("z", "c"), ("w", "a")] {
        let mut proxy = row(id, namespace);
        proxy["backend_host"] = json!("h");
        proxy["backend_port"] = json!(1);
        proxies.push(proxy);
        let mut consumer = row(id, namespace);
        consumer["username"] = json!(id);
        consumers.push(consumer);
        let mut plugin = row(id, namespace);
        plugin["plugin_name"] = json!("cors");
        plugin["scope"] = json!("global");
        plugin["config"] = json!({});
        plugins.push(plugin);
        let mut upstream = row(id, namespace);
        upstream["targets"] = json!([]);
        upstreams.push(upstream);
    }
    let config: GatewayConfig = serde_json::from_value(json!({
        "version": "7", "proxies": proxies, "consumers": consumers,
        "plugin_configs": plugins, "upstreams": upstreams,
    }))
    .unwrap();
    // `c` is not selected, `none` has no rows, and `b` is listed twice.
    let namespaces = ["b", "none", "a", "b"].map(String::from);
    let slices = split_config_by_namespaces(&config, &namespaces);
    assert_eq!(slices.len(), namespaces.len());
    for (namespace, slice) in namespaces.iter().zip(&slices) {
        assert_eq!(
            serde_json::to_value(slice).unwrap(),
            serde_json::to_value(filter_config_by_namespace(&config, namespace)).unwrap(),
            "{namespace}"
        );
    }
}
