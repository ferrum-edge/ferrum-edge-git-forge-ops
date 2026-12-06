//! Differential checks of `gitforgeops::yaml` against `serde_yaml` 0.9, the
//! parser the gateway reads YAML with (issue #561).
//!
//! `parse_value` must give the gateway's reading of a document, or refuse it
//! when that reading cannot reach JSON unchanged. `to_string` output must read
//! back identically under both parsers.

use gitforgeops::yaml::{self, RESOURCE_LIMITS};
use serde_json::{json, Value};

/// How the gateway reads `document`.
enum Gateway {
    Reads(Value),
    /// Read, but not as JSON: a tag, a non-string key, a non-finite float.
    Lossy,
    /// Refused outright.
    Refuses,
}

fn gateway_reading(document: &str) -> Gateway {
    match serde_yaml::from_str::<serde_yaml::Value>(document) {
        Err(_) => Gateway::Refuses,
        Ok(value) if !json_shaped(&value) => Gateway::Lossy,
        Ok(value) => Gateway::Reads(serde_json::to_value(value).unwrap()),
    }
}

fn json_shaped(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Tagged(_) => false,
        serde_yaml::Value::Number(number) => number.as_f64().is_none_or(f64::is_finite),
        serde_yaml::Value::Sequence(items) => items.iter().all(json_shaped),
        serde_yaml::Value::Mapping(mapping) => mapping
            .iter()
            .all(|(key, value)| key.is_string() && json_shaped(value)),
        _ => true,
    }
}

/// The JSON value the gateway's typed reader gives `value`: a tagged node
/// (`!fixed {delay_ms: 1}`) is how its YAML loader spells an externally
/// tagged enum, which every JSON reader spells `{"fixed": {"delay_ms": 1}}`.
pub(crate) fn gateway_json(value: serde_yaml::Value) -> Value {
    match value {
        serde_yaml::Value::Tagged(tagged) => {
            let serde_yaml::value::TaggedValue { tag, value } = *tagged;
            let variant = tag.to_string();
            let variant = variant.strip_prefix('!').unwrap_or(&variant).to_string();
            json!({ variant: gateway_json(value) })
        }
        serde_yaml::Value::Sequence(items) => {
            Value::Array(items.into_iter().map(gateway_json).collect())
        }
        serde_yaml::Value::Mapping(mapping) => Value::Object(
            mapping
                .into_iter()
                .map(|(key, value)| {
                    let key = key.as_str().expect("JSON-shaped key").to_string();
                    (key, gateway_json(value))
                })
                .collect(),
        ),
        other => serde_json::to_value(other).unwrap(),
    }
}

/// Documents the gateway reads that gitforgeops refuses on purpose.
const REFUSED_ON_PURPOSE: [&str; 5] = [
    // YAML 1.2 forbids a plain `-` before a flow indicator; libyaml allows it.
    "[-]\n",
    // Raw line separators (see `yaml::parse_value`).
    "k: \"\u{85}\u{2028}\"\n",
    // serde_yaml keeps the undecoded text; other readers decode it.
    "k: !!binary aGk=\n",
    // A leading byte-order mark: libyaml counts it toward the first line's
    // indentation, so some documents read differently (see below).
    "\u{feff}k: bom\n",
    // serde_yaml reads a global tag as a bare string, turning `1` into "1".
    "%TAG !e! tag:example.com,2000:\n---\nk: !e!x 1\n",
];

/// The contract: where both accept a document they read the same value;
/// gitforgeops never accepts what the gateway reads lossily; and it refuses
/// what the gateway reads only where listed above. It may accept YAML 1.2
/// syntax libyaml's 1.1 scanner refuses (`[a:]`, `[:a]`): the gateway never
/// reads repository bytes, only what [`yaml::to_string`] renders.
fn assert_agrees(document: &str) {
    let ours = yaml::parse_value(document, RESOURCE_LIMITS);
    match (gateway_reading(document), ours) {
        (Gateway::Reads(expected), Ok(actual)) => {
            assert_eq!(actual, expected, "document {document:?}");
        }
        (Gateway::Reads(expected), Err(error)) => assert!(
            REFUSED_ON_PURPOSE.contains(&document),
            "refused {document:?} ({error}); the gateway reads {expected}"
        ),
        (Gateway::Lossy, Ok(actual)) => {
            panic!("accepted {document:?} as {actual}; the gateway reads it lossily")
        }
        (Gateway::Lossy | Gateway::Refuses, Err(_)) | (Gateway::Refuses, Ok(_)) => {}
    }
}

const TOKENS: [&str; 22] = [
    "0", "1", "7", "9", "-", "+", ".", "e", "E", "_", "x", "o", "b", "f", "inf", "nan", "Inf",
    "NaN", "INF", ":", "~", "a",
];

/// Every one-, two- and three-token plain scalar resolves as the gateway
/// resolves it: number, boolean, null or string.
#[test]
fn plain_scalars_resolve_like_the_gateway() {
    let mut scalars = vec![String::new()];
    for first in TOKENS {
        scalars.push(first.to_string());
        for second in TOKENS {
            scalars.push(format!("{first}{second}"));
            for third in TOKENS {
                scalars.push(format!("{first}{second}{third}"));
            }
        }
    }
    for scalar in &scalars {
        assert_agrees(&format!("k: {scalar}\n"));
        assert_agrees(&format!("[{scalar}]\n"));
        assert_agrees(&format!("k: '{scalar}'\n"));
    }
}

#[test]
fn named_scalars_resolve_like_the_gateway() {
    for scalar in [
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        "Yes",
        "ON",
        "true",
        "True",
        "TRUE",
        "tRue",
        "false",
        "null",
        "Null",
        "NULL",
        "nULL",
        "~",
        "017",
        "00",
        "-0",
        "+0",
        "0x1F",
        "0X1F",
        "-0x1F",
        "0o17",
        "-0o17",
        "0b101",
        "-0b101",
        "0x_1",
        "1_000",
        "1,000",
        "12:30",
        "12:30:45",
        "2001-12-14",
        "2001-12-14t21:59:43.10-05:00",
        "1e3",
        "1E3",
        "1e+3",
        "1e-3",
        ".5",
        "5.",
        "-.5",
        "+.5",
        "1e999",
        "-1e999",
        "inf",
        "nan",
        ".inf",
        "-.inf",
        "+.inf",
        ".nan",
        ".NaN",
        "18446744073709551615",
        "18446744073709551616",
        "-9223372036854775808",
        "-9223372036854775809",
        "340282366920938463463374607431768211455",
        "3402823669209384634633746074317682114550",
        "9007199254740993",
        "0.1",
        "1.0",
        "100000000000000000000000000000.5",
    ] {
        assert_agrees(&format!("k: {scalar}\n"));
        assert_agrees(&format!("k: !!str {scalar}\n"));
        assert_agrees(&format!("k: !!int {scalar}\n"));
        assert_agrees(&format!("k: !!float {scalar}\n"));
        assert_agrees(&format!("k: !!bool {scalar}\n"));
        assert_agrees(&format!("k: !!null {scalar}\n"));
        assert_agrees(&format!("{scalar}: v\n"));
    }
}

/// Document structure: quoting and escapes, block scalars and chomping,
/// anchors, flow collections, explicit keys, comments and markers.
#[test]
fn documents_compose_like_the_gateway() {
    for document in [
        "",
        "# only a comment\n",
        "---\n",
        "--- \nk: v\n...\n",
        "%YAML 1.2\n---\nk: v\n",
        "k: \"tab\\there \\u263A \\U0001F600 \\x41 \\\\ \\\" \\/ \\0\"\n",
        "k: 'it''s'\n",
        "k: \"line one\\\n  continued\"\n",
        "k: plain\n  continued\n  lines\n",
        "k: |\n  literal\n  text\n",
        "k: |-\n  strip\n\n",
        "k: |+\n  keep\n\n\n",
        "k: >\n  folded\n  text\n\n  para\n",
        "k: >-\n  folded\n",
        "k: |2\n    indented\n",
        "a: &x {b: [1, 2]}\nc: *x\n",
        "a: &x 1\nb: *x\na2: &x 2\nc: *x\n",
        "- &s str\n- *s\n- [*s, *s]\n",
        "<<: {a: 1}\nb: 2\n",
        "a: &d {x: 1}\nb:\n  <<: *d\n  y: 2\n",
        "'<<': 1\n",
        "{a: 1, b: [x, y], c: {d: e}}\n",
        "[a, b, ]\n",
        "{a: 1, }\n",
        "? a\n: b\n",
        "? [a, b]\n: c\n",
        "a:\n- 1\n- 2\n",
        "a:\n  - 1\n  -\n  - 3\n",
        "k: v # trailing comment\n",
        "k: v#not-a-comment\n",
        "k:v\n",
        "k: [a, {b: c}]\n",
        "\u{feff}k: bom\n",
        "k: v\r\nj: w\r\n",
        "k:\tv\n",
        "k: \"\u{85}\u{2028}\"\n",
        "k: !!str\n",
        "k: !!null\n",
        "!!map {a: 1}\n",
        "!!seq [1]\n",
        "k: !!binary aGk=\n",
        "k: !foo bar\n",
        "k: ! bar\n",
        "k: !<tag:yaml.org,2002:str> 5\n",
        "%TAG !e! tag:example.com,2000:\n---\nk: !e!x 1\n",
        "a: 1\na: 2\n",
        "a: 1\n'a': 2\n",
        "1: a\n'1': b\n",
        "null: a\n",
        ": a\n",
        "---\na: 1\n---\nb: 2\n",
        "a: *unknown\n",
        "a: &x [*x]\n",
        "k: @reserved\n",
        "k: `reserved\n",
        "k: [unclosed\n",
        "k: \"unclosed\n",
    ] {
        assert_agrees(document);
    }
}

fn hostile_strings() -> Vec<String> {
    let mut strings: Vec<String> = [
        "",
        " ",
        "017",
        "1_000",
        "00",
        "yes",
        "on",
        "y",
        "n",
        "No",
        "TRUE",
        "True",
        "~",
        "null",
        "NULL",
        ".inf",
        "-.inf",
        ".nan",
        "0x1F",
        "0o17",
        "0b101",
        "+12",
        "-0",
        "0.",
        "1e3",
        ".5",
        "12:30",
        "2001-12-14",
        "-",
        "- x",
        "a: b",
        "a:b",
        "#x",
        "x #y",
        " lead",
        "trail ",
        "\n",
        "a\nb",
        "a\n",
        "a\n\n",
        "\na",
        "\t",
        "a\tb",
        "'",
        "\"",
        "''",
        "@x",
        "`x",
        "*a",
        "&a",
        "!x",
        "!!str",
        "%x",
        "|",
        "> x",
        "? x",
        ":",
        "[x]",
        "{x}",
        ",",
        "é",
        "\u{0}",
        "\u{7}",
        "\u{1b}[31m",
        "\u{7f}",
        "\u{85}",
        "\u{a0}",
        "\u{2028}",
        "\u{2029}",
        "\u{feff}x",
        "\u{1F600}",
        "${gh-env-secret:alloc=generate}",
        "${gh-env-secret:alloc=require}",
        "<<",
        "=",
        "0",
        "1",
        "-1",
        "1.0",
        "+.inf",
        "9223372036854775808",
        "--- x",
        "---",
        "...",
        "x\r\ny",
        "\r",
        "a  b",
        "a\\b",
        "\\",
        "C:\\path",
        "%YAML",
        "a,b",
        "a]b",
        "a}b",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    strings.push("word ".repeat(40));
    strings.push("x".repeat(300));
    strings.push(format!("{}\n{}", "long line ".repeat(20), "tail "));
    strings
}

/// What gitforgeops emits reads back unchanged in the gateway and in
/// gitforgeops, as keys, values and sequence items.
#[test]
fn rendered_documents_read_back_identically() {
    for string in hostile_strings() {
        let document = json!({
            "k": string,
            string.clone(): {"nested": [string, {"deep": string}]},
            "list": [string, 1, -1, 0.1, -0.0, 1e300, u64::MAX, i64::MIN, true, null, {}, []],
        });
        let rendered = yaml::to_string(&document).unwrap();
        let gateway: serde_yaml::Value = serde_yaml::from_str(&rendered)
            .unwrap_or_else(|error| panic!("gateway refuses {rendered:?}: {error}"));
        assert_eq!(
            serde_json::to_value(gateway).unwrap(),
            document,
            "{rendered}"
        );
        assert_eq!(
            yaml::parse_value(&rendered, RESOURCE_LIMITS).unwrap(),
            document,
            "{rendered}"
        );
        assert_eq!(
            yaml::from_str::<Value>(&rendered).unwrap(),
            document,
            "{rendered}"
        );
        assert!(
            !rendered.contains(": |") && !rendered.contains(": >"),
            "{rendered}"
        );
    }
}

/// Classes where granit-parser and libyaml both accept a document but read
/// it differently. Each must be refused, never read with granit's value.
#[test]
fn reader_disagreements_are_refused() {
    let mut documents: Vec<String> = Vec::new();
    // `?` starting a plain scalar in flow context: libyaml's explicit key.
    for flow in [
        "[?x]",
        "[?x, y]",
        "{?x: 1}",
        "{?x}",
        "[?x: y]",
        "[?true]",
        "k: [?abc]",
        "[a, ?b]",
        "{a: ?b}",
        "[?]",
        "[!!str ?x]",
    ] {
        documents.push(format!("{flow}\n"));
    }
    // Anchor names libyaml ends early, reading the rest as content.
    for anchor in [
        "k: &a:prefix token-value\n",
        "k: &a?prefix token-value\n",
        "k: &a:prefix\n",
        "k: &a:b value\nx: {*a:b}\n",
        "- &é x\n- *é\n",
        "k: &a.b v\nj: *a.b\n",
    ] {
        documents.push(anchor.to_string());
    }
    // Byte-order marks, leading or not.
    for bom in [
        "\u{feff}k: v\n",
        "\u{feff}\u{feff}k: v\n",
        "\u{feff}\u{feff}\u{feff}k: v\n",
        "k: \u{feff}v\n",
        "\u{feff}k: |1\n  abc\n# footer",
        "\u{feff}- |1\n  abc\n...",
        "\u{feff}k: |1\r\n  abc\r\n# footer",
        "\u{feff}---\n[? x]\n",
    ] {
        documents.push(bom.to_string());
    }
    // Block scalars running to the end of a file without a final line break.
    // Some of these (a whitespace-only last line within the indent) read the
    // same under both readers; they are refused conservatively.
    for header in ["|", "|+", ">", ">+", "|2", ">2", "|+2", "|2+"] {
        for body in [
            "abc",
            "abc\n  def",
            "abc\n\n  def",
            "abc\n  ",
            "abc\n   ",
            "abc\n\n  ",
        ] {
            documents.push(format!("k: {header}\n  {body}"));
            documents.push(format!("- {header}\n  {body}"));
            documents.push(format!(
                "a:\n  k: {header}\n    {}",
                body.replace("\n  ", "\n    ")
            ));
        }
    }
    for document in &documents {
        let gateway = match gateway_reading(document) {
            Gateway::Reads(value) => Some(value),
            Gateway::Lossy | Gateway::Refuses => None,
        };
        // Either reader may refuse; neither may accept a different value.
        for (reader, read) in [
            (
                "parse_value",
                yaml::parse_value(document, RESOURCE_LIMITS).ok(),
            ),
            ("from_str", yaml::from_str::<Value>(document).ok()),
        ] {
            if let Some(read) = read {
                assert_eq!(Some(&read), gateway.as_ref(), "{reader} on {document:?}");
            }
        }
        assert!(
            yaml::parse_value(document, RESOURCE_LIMITS).is_err(),
            "parse_value accepted {document:?}"
        );
    }
    // The same constructs with a final line break, or written unambiguously,
    // read as the gateway reads them.
    for document in [
        "k: |\n  abc\n",
        "k: >\n  abc\n",
        "k: |+\n  abc\n\n",
        "k: |-\n  abc",
        "k: |\n  abc\nj: x",
        "k: |\n  abc\n# comment",
        "k: |\n  abc\n...",
        "k: |\n  abc\r",
        "k: &a-1_B x\nj: *a-1_B\n",
        "['?x']\n",
        "[? x]\n",
        "- ?x\n",
        "k: ?x\n",
        "k: \"\\uFEFFv\"\n",
    ] {
        assert_agrees(document);
        assert!(
            yaml::parse_value(document, RESOURCE_LIMITS).is_ok(),
            "{document:?}"
        );
    }
}

/// A long key is either rendered as the gateway can read it or refused;
/// libyaml limits implicit keys to 1024 *bytes*, serde-saphyr to 1024
/// characters.
#[test]
fn long_keys_render_readably_or_are_refused() {
    for (unit, widths) in [
        ("a", 990..1200),
        ("é", 490..530),
        ("😀", 240..270),
        ("\u{1}", 240..270),
        ("aé", 320..360),
    ] {
        for width in widths {
            let key = unit.repeat(width);
            let document = json!({ "outer": { key.clone(): "v" } });
            match yaml::to_string(&document) {
                Ok(rendered) => {
                    let gateway: serde_yaml::Value = serde_yaml::from_str(&rendered)
                        .unwrap_or_else(|error| {
                            panic!("gateway refuses {} {unit:?}: {error}", width)
                        });
                    assert_eq!(serde_json::to_value(gateway).unwrap(), document);
                }
                Err(error) => {
                    let message = error.to_string();
                    assert!(message.contains("`.outer`"), "{message}");
                    assert!(!message.contains(&key), "{message}");
                }
            }
        }
    }
    assert!(yaml::to_string(&json!({ "é".repeat(513): 1 })).is_err());
}

/// serde-saphyr stops at the first `...`; malformed text after it must still
/// refuse the settings file rather than be ignored.
#[test]
fn settings_refuse_malformed_text_after_a_document_end() {
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Settings {
        environments: std::collections::BTreeMap<String, Value>,
    }
    for document in [
        "environments: {prod: {}}\n...\n[",
        "environments: {prod: {}}\n...\n\"unclosed",
        "environments: {prod: {}}\n...\nk: &a.b v\n",
    ] {
        assert!(
            yaml::from_str::<Settings>(document).is_err(),
            "{document:?}"
        );
        assert!(
            yaml::parse_value(document, RESOURCE_LIMITS).is_err(),
            "{document:?}"
        );
    }
    assert!(yaml::from_str::<Settings>("environments: {prod: {}}\n...\n").is_ok());
}

/// Typed settings read plain scalars into string fields as the gateway's
/// typed deserializer does, and refuse what it refuses.
#[test]
fn typed_settings_read_like_the_gateway() {
    #[derive(Debug, PartialEq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        name: String,
        #[serde(default)]
        count: Option<u32>,
        #[serde(default)]
        enabled: Option<bool>,
    }

    for document in [
        "name: plain\n",
        "name: 017\n",
        "name: yes\n",
        "name: 1_000\n",
        "name: '5'\ncount: 5\n",
        "name: x\ncount: 0x10\n",
        "name: x\nenabled: true\n",
        "name: x\nenabled: True\n",
        "name: x\nenabled: yes\n",
        "name: x\nenabled: on\n",
        "name: x\ncount: -1\n",
        "name: x\ncount: 1.5\n",
        "name: x\nother: 1\n",
        "name: x\nname: y\n",
        "name: !foo x\n",
        "<<: {name: x}\n",
        "a: &x {name: y}\n",
    ] {
        let gateway = serde_yaml::from_str::<Settings>(document).ok();
        let ours = yaml::from_str::<Settings>(document).ok();
        // serde_yaml ignores an application tag on a typed field; settings
        // refuse it, as resources do.
        let expected = if document.contains("!foo") {
            None
        } else {
            gateway
        };
        assert_eq!(ours, expected, "document {document:?}");
    }
}

/// Edge's YAML loader reads a proxy's retry backoff only as a YAML tag
/// (issue #800). `parse_value_with` reads that tag at the position its mode
/// names, as the one-key map the gateway's typed reader means by it, and
/// refuses it, like every application tag, anywhere else and in
/// `parse_value`.
#[test]
fn retry_backoff_tags_read_as_the_gateway_reads_them() {
    use yaml::BackoffTags::{GatewayDocument, ProxyResource};

    for (mode, document, expected) in [
        (
            ProxyResource,
            "kind: Proxy\nspec:\n  retry:\n    backoff: !fixed {delay_ms: 250}\n",
            json!({"kind": "Proxy", "spec": {"retry": {"backoff": {"fixed": {"delay_ms": 250}}}}}),
        ),
        (
            ProxyResource,
            "spec:\n  retry:\n    backoff: !exponential\n      base_ms: 10\n      max_ms: 900\nkind: Proxy\n",
            json!({"kind": "Proxy", "spec": {"retry": {"backoff": {"exponential": {"base_ms": 10, "max_ms": 900}}}}}),
        ),
        (
            GatewayDocument,
            "proxies:\n- id: a\n  retry: {backoff: !fixed {delay_ms: 5}}\n- id: b\n  retry:\n    backoff: !exponential {base_ms: 1, max_ms: 2}\n",
            json!({"proxies": [
                {"id": "a", "retry": {"backoff": {"fixed": {"delay_ms": 5}}}},
                {"id": "b", "retry": {"backoff": {"exponential": {"base_ms": 1, "max_ms": 2}}}},
            ]}),
        ),
        // An alias of the tagged backoff itself may fill another backoff.
        (
            GatewayDocument,
            "proxies:\n- retry: {backoff: &b !fixed {delay_ms: 5}}\n- retry: {backoff: *b}\n",
            json!({"proxies": [
                {"retry": {"backoff": {"fixed": {"delay_ms": 5}}}},
                {"retry": {"backoff": {"fixed": {"delay_ms": 5}}}},
            ]}),
        ),
        // So may an alias of a node holding one (a shared retry policy, a
        // repeated proxy), when the copied tag lands at a backoff again.
        (
            GatewayDocument,
            "proxies:\n- id: a\n  retry: &policy\n    max_retries: 2\n    backoff: !fixed {delay_ms: 250}\n- id: b\n  retry: *policy\n",
            json!({"proxies": [
                {"id": "a", "retry": {"max_retries": 2, "backoff": {"fixed": {"delay_ms": 250}}}},
                {"id": "b", "retry": {"max_retries": 2, "backoff": {"fixed": {"delay_ms": 250}}}},
            ]}),
        ),
        (
            GatewayDocument,
            "proxies:\n- &p {retry: {backoff: !exponential {base_ms: 1, max_ms: 2}}}\n- *p\n",
            json!({"proxies": [
                {"retry": {"backoff": {"exponential": {"base_ms": 1, "max_ms": 2}}}},
                {"retry": {"backoff": {"exponential": {"base_ms": 1, "max_ms": 2}}}},
            ]}),
        ),
        // Anchors inside the tagged mapping are ordinary values.
        (
            GatewayDocument,
            "proxies:\n- retry: {backoff: !fixed {delay_ms: &d 5}, max_retries: *d}\n",
            json!({"proxies": [{"retry": {"backoff": {"fixed": {"delay_ms": 5}}, "max_retries": 5}}]}),
        ),
    ] {
        let ours = yaml::parse_value_with(document, RESOURCE_LIMITS, mode).unwrap();
        assert_eq!(ours, expected, "{document}");
        let gateway: serde_yaml::Value = serde_yaml::from_str(document).unwrap();
        assert_eq!(gateway_json(gateway), expected, "{document}");
        // Without a mode the tag is an ordinary refused application tag.
        let error = yaml::parse_value(document, RESOURCE_LIMITS)
            .expect_err(document)
            .to_string();
        assert!(error.contains("unsupported YAML tag"), "{document}: {error}");
    }

    for (mode, refused) in [
        // Not a backoff position, or not the mode's position.
        (ProxyResource, "kind: Proxy\nk: !fixed {delay_ms: 1}\n"),
        (ProxyResource, "kind: Proxy\nretry:\n  backoff: !fixed {delay_ms: 1}\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  config:\n    retry:\n      backoff: !fixed {delay_ms: 1}\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    other: !fixed {delay_ms: 1}\n"),
        (ProxyResource, "proxies:\n- retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        (GatewayDocument, "kind: Proxy\nspec:\n  retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        (GatewayDocument, "proxies:\n- spec:\n    retry:\n      backoff: !fixed {delay_ms: 1}\n"),
        (GatewayDocument, "plugin_configs:\n- retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        // The resource position belongs to a Proxy only.
        (ProxyResource, "kind: PluginConfig\nspec:\n  retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        (ProxyResource, "spec:\n  retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        // Not a backoff variant, or not a mapping.
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    backoff: !linear {delay_ms: 1}\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    backoff: !fixed 100\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    backoff: !fixed [100]\n"),
        // Not the plain local handle.
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    backoff: !<!fixed> {delay_ms: 1}\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  retry:\n    backoff: !!fixed {delay_ms: 1}\n"),
        (ProxyResource, "%TAG ! tag:example.com,2000:\n---\nkind: Proxy\nspec:\n  retry:\n    backoff: !fixed {delay_ms: 1}\n"),
        // An alias may not carry a tagged backoff anywhere but a backoff,
        // whether it copies the backoff itself or a node holding one: into an
        // opaque plugin config, under another key, or one level off.
        (GatewayDocument, "proxies:\n- retry: {backoff: &b !fixed {delay_ms: 5}}\nplugin_configs:\n- config: {retry: {backoff: *b}}\n"),
        (GatewayDocument, "proxies:\n- retry: {backoff: &b !fixed {delay_ms: 5}}\n- retry: {other: *b}\n"),
        (GatewayDocument, "proxies:\n- retry: &r {backoff: !fixed {delay_ms: 5}}\n- retry: {other: *r}\n"),
        (GatewayDocument, "proxies:\n- retry: &r {backoff: !fixed {delay_ms: 5}}\nplugin_configs:\n- config: {retry: *r}\n"),
        (GatewayDocument, "proxies:\n- retry: &r {backoff: !fixed {delay_ms: 5}}\n- *r\n"),
        (GatewayDocument, "proxies:\n- &p {retry: {backoff: !fixed {delay_ms: 5}}}\nplugin_configs:\n- config: *p\n"),
        (GatewayDocument, "proxies: &ps\n- retry: {backoff: !fixed {delay_ms: 5}}\nother: *ps\n"),
        (ProxyResource, "kind: Proxy\nspec:\n  retry: {backoff: &b !fixed {delay_ms: 5}}\n  extra: *b\n"),
    ] {
        let error = yaml::parse_value_with(refused, RESOURCE_LIMITS, mode)
            .expect_err(refused)
            .to_string();
        assert!(error.contains("tag"), "{refused}: {error}");
    }
}

/// The tag spelling composes exactly the node count, scalar bytes and depth
/// of the equivalent map spelling, so it meets the same limits.
#[test]
fn retry_backoff_tags_are_charged_like_the_map() {
    let tagged =
        "kind: Proxy\nspec:\n  retry:\n    backoff: !exponential {base_ms: 1, max_ms: 2}\n";
    let map = "kind: Proxy\nspec:\n  retry:\n    backoff: {exponential: {base_ms: 1, max_ms: 2}}\n";
    let anchored_tag =
        "proxies:\n- retry: {backoff: &b !fixed {delay_ms: 5}}\n- retry: {backoff: *b}\n";
    let anchored_map =
        "proxies:\n- retry: {backoff: &b {fixed: {delay_ms: 5}}}\n- retry: {backoff: *b}\n";
    for max_nodes in 1..40 {
        for max_depth in 1..9 {
            for max_scalar_bytes in [1, 40, 60, 80, 1000] {
                let limits = yaml::Limits {
                    max_depth,
                    max_nodes,
                    max_scalar_bytes,
                };
                for (mode, tagged, map) in [
                    (yaml::BackoffTags::ProxyResource, tagged, map),
                    (
                        yaml::BackoffTags::GatewayDocument,
                        anchored_tag,
                        anchored_map,
                    ),
                ] {
                    let tagged = yaml::parse_value_with(tagged, limits, mode);
                    let map = yaml::parse_value_with(map, limits, mode);
                    assert_eq!(
                        tagged.is_ok(),
                        map.is_ok(),
                        "{limits:?}: tag {tagged:?} map {map:?}"
                    );
                    if let (Ok(tagged), Ok(map)) = (tagged, map) {
                        assert_eq!(tagged, map);
                    }
                }
            }
        }
    }
}

/// `to_string` renders a typed backoff as the gateway's YAML tag, and only
/// YAML: the same value stays a one-key map in JSON (Admin API bodies, diffs).
#[test]
fn typed_backoff_renders_as_a_tag_in_yaml_only() {
    use gitforgeops::config::schema::BackoffStrategy;

    let fixed = BackoffStrategy::Fixed { delay_ms: 100 };
    let exponential = BackoffStrategy::Exponential {
        base_ms: 50,
        max_ms: 5000,
    };
    assert_eq!(
        serde_json::to_value(&fixed).unwrap(),
        json!({"fixed": {"delay_ms": 100}})
    );
    assert_eq!(
        serde_json::to_value(&exponential).unwrap(),
        json!({"exponential": {"base_ms": 50, "max_ms": 5000}})
    );
    for (value, tag, expected) in [
        (
            &fixed,
            "!fixed",
            json!({"backoff": {"fixed": {"delay_ms": 100}}}),
        ),
        (
            &exponential,
            "!exponential",
            json!({"backoff": {"exponential": {"base_ms": 50, "max_ms": 5000}}}),
        ),
    ] {
        let rendered = yaml::to_string(&json_wrapper(value)).unwrap();
        assert!(
            rendered.starts_with(&format!("backoff: {tag}")),
            "{rendered}"
        );
        let gateway: serde_yaml::Value = serde_yaml::from_str(&rendered).unwrap();
        assert_eq!(gateway_json(gateway), expected, "{rendered}");
    }

    fn json_wrapper(
        backoff: &BackoffStrategy,
    ) -> std::collections::BTreeMap<&'static str, &BackoffStrategy> {
        std::collections::BTreeMap::from([("backoff", backoff)])
    }
}

/// The tag form is for the YAML render's own serializer only: JSON a
/// `Serialize` impl produces while the render runs keeps the one-key map, even
/// through a writer whose type names the render's serializer, and so does an
/// independent `serde_saphyr` render.
#[test]
fn json_serialized_during_a_yaml_render_keeps_the_backoff_map() {
    use gitforgeops::config::schema::BackoffStrategy;

    struct EmbedsJson(BackoffStrategy);
    impl serde::Serialize for EmbedsJson {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let json = serde_json::to_string(&self.0).map_err(serde::ser::Error::custom)?;
            let value = serde_json::to_value(&self.0).map_err(serde::ser::Error::custom)?;
            let mut writer = Sink::<S>(Vec::new(), std::marker::PhantomData);
            serde_json::to_writer(&mut writer, &self.0).map_err(serde::ser::Error::custom)?;
            let written = String::from_utf8(writer.0).map_err(serde::ser::Error::custom)?;
            let saphyr = serde_saphyr::to_string(&self.0).map_err(serde::ser::Error::custom)?;
            let mut map = serde::Serializer::serialize_map(serializer, Some(5))?;
            serde::ser::SerializeMap::serialize_entry(&mut map, "json", &json)?;
            serde::ser::SerializeMap::serialize_entry(&mut map, "value", &value)?;
            serde::ser::SerializeMap::serialize_entry(&mut map, "writer", &written)?;
            serde::ser::SerializeMap::serialize_entry(&mut map, "saphyr", &saphyr)?;
            serde::ser::SerializeMap::serialize_entry(&mut map, "typed", &self.0)?;
            serde::ser::SerializeMap::end(map)
        }
    }
    /// A writer whose type carries the enclosing serializer's type.
    struct Sink<T>(Vec<u8>, std::marker::PhantomData<T>);
    impl<T> std::io::Write for Sink<T> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let rendered = yaml::to_string(&EmbedsJson(BackoffStrategy::Fixed { delay_ms: 7 })).unwrap();
    let read: serde_yaml::Value = serde_yaml::from_str(&rendered).unwrap();
    assert_eq!(
        gateway_json(read),
        json!({
            "json": "{\"fixed\":{\"delay_ms\":7}}",
            "value": {"fixed": {"delay_ms": 7}},
            "writer": "{\"fixed\":{\"delay_ms\":7}}",
            "saphyr": "fixed:\n  delay_ms: 7\n",
            "typed": {"fixed": {"delay_ms": 7}},
        }),
        "{rendered}"
    );
    assert!(rendered.contains("typed: !fixed"), "{rendered}");
}
