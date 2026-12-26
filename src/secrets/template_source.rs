//! Which `$(header.<name>)` and `$(query.<name>)` sources Ferrum Edge refuses
//! in a `request_transformer` value because the name reads as a credential's.
//!
//! A copy of Edge v1.4.0's rule, so that a variable is judged as the gateway
//! judges it: `template_source_name_is_sensitive`
//! (`src/plugins/request_transformer.rs`), `CREDENTIAL_CONTEXT_HEADERS`
//! (`src/plugins/utils/replay_partition.rs`) and the name classifier behind
//! `is_sensitive_header_name` (`src/plugins/utils/metadata_redaction.rs`, whose
//! comments explain each list). The item names are Edge's, to make the two easy
//! to compare; update this file when Edge changes them. The names an operator
//! adds on the gateway with `FERRUM_LOG_REDACT_METADATA_KEYS` are not known
//! here; the gateway itself still refuses those.

/// Whether Edge refuses `name` as a template source. Edge lowercases a header
/// name before it asks; a query name is judged as written.
pub(super) fn template_source_name_is_sensitive(name: &str) -> bool {
    let folded = name.to_ascii_lowercase().replace('_', "-");
    CREDENTIAL_CONTEXT_HEADERS.contains(&folded.as_str())
        || is_dedup_internal_metadata_key(name)
        || is_mesh_metrics_internal_metadata_key(name)
        || is_grpc_web_request_trailers_metadata_key(name)
        || DEFAULT_SENSITIVE_METADATA_KEYS
            .iter()
            .any(|needle| contains_ascii_case_insensitive(name, needle))
        || is_sensitive_token_metadata_key(name)
        || is_sensitive_api_key_metadata_key(name)
        || is_credential_class_name(name)
}

const CREDENTIAL_CONTEXT_HEADERS: &[&str] = &[
    "api-key",
    "apikey",
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-access-token",
    "x-amz-security-token",
    "x-api-key",
    "x-auth-token",
    "x-forwarded-authorization",
    "x-goog-api-key",
];

const DEFAULT_SENSITIVE_METADATA_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "cache_request_headers_snapshot",
    // Base64-encoded backend trailer values retained request-locally so
    // gRPC-Web can distinguish same-name initial headers from true trailers.
    "grpc_web_shadowed_trailers",
    "claim_header.",
    "bearer",
    "password",
    "secret",
    // SSE reconnection identifiers (Last-Event-ID) are origin-defined opaque
    // resume cursors; substring match covers `sse:last_event_id` and variants.
    "last_event_id",
    "last-event-id",
];

const CREDENTIAL_CLASS_SEGMENTS: &[&str] = &[
    "session",
    "sessions",
    "sess",
    "sessid",
    "sessionid",
    "sid",
    "jwt",
    "jws",
    "jwe",
    "passwd",
    "pwd",
    "passphrase",
    "passcode",
    "pin",
    "otp",
    "totp",
    "hotp",
    // Singular `token` as a whole segment: the token classifier's rule,
    // repeated here so the lowercased retry also catches spellings whose
    // alternating case shatters the segment (`ToKeN` -> `To`/`Ke`/`N`).
    "token",
    "credential",
    "credentials",
    "cred",
    "creds",
    "signature",
    "signatures",
    "sig",
    "csrf",
    "xsrf",
];

const CREDENTIAL_CLASS_STEMS: &[&str] = &[
    "session",
    "sessid",
    "passw",
    "passkey",
    "passphrase",
    "passcode",
    "pwd",
    "credential",
    "jwt",
    "jws",
    "jwe",
    "signature",
    "assertion",
    "csrf",
    "xsrf",
    "totp",
    "hotp",
    "otpseed",
    "otpsecret",
    "otpcode",
    "otpkey",
    "mfacode",
    "mfasecret",
    "mfaseed",
    "pincode",
    "pinblock",
    "hsmpin",
    "simpin",
    "cardpin",
    "userpin",
    "adminpin",
    "devicepin",
    "sopin",
];

const CREDENTIAL_KEY_QUALIFIERS: &[&str] = &[
    "api",
    "mfa",
    "integrity",
    "aes",
    "rsa",
    "crypto",
    "crypt",
    "ecdsa",
    "ed25519",
    "x25519",
    "chacha",
    "private",
    "access",
    "secret",
    "signing",
    "session",
    "client",
    "master",
    "encryption",
    "decryption",
    "ssh",
    "pgp",
    "gpg",
    "hmac",
    "jwt",
];

const BENIGN_PASS_ENDINGS: &[&str] = &[
    "bypass",
    "compass",
    "surpass",
    "overpass",
    "underpass",
    "trespass",
    "encompass",
];

const KEY_MATERIAL_TRAILERS: &[&str] = &[
    "id", "ids", "pem", "der", "data", "value", "values", "file", "path", "bytes", "b64", "base64",
    "hex", "json", "material", "pair", "raw", "blob", "bin", "string", "secret",
];

const CREDENTIAL_TOKEN_QUALIFIERS: &[&str] = &[
    "access", "refresh", "id", "bearer", "auth", "session", "api", "csrf", "xsrf", "oauth", "jwt",
    "security", "secret", "client", "service", "personal",
];

const BENIGN_KEY_WORDS: &[&str] = &[
    "monkey", "donkey", "turkey", "hockey", "jockey", "whiskey", "monkeys", "donkeys", "turkeys",
];

const BENIGN_KEY_WORD_PREFIXES: &[&str] = &[
    "keyboard",
    "keyword",
    "keyspace",
    "keystroke",
    "keynote",
    "keypad",
    "keyhole",
    "keyframe",
    "keydown",
    "keyup",
    "keyless",
    "keystone",
    "keychain",
    "keycap",
    "keylogger",
    "keypress",
];

const BENIGN_SHORT_CLASS_SEGMENTS: &[&str] = &[
    "spin",
    "spins",
    "hairpin",
    "hairpins",
    "linchpin",
    "linchpins",
    "tailspin",
    "backspin",
    "topspin",
    "sidespin",
    "tenpin",
    "tenpins",
    "clothespin",
    "sacred",
    "assess",
    "obsess",
    "reassess",
    "lupin",
    "lupins",
];

const BENIGN_LEADING_SHORT_CLASS_WORDS: &[&str] = &[
    "pinned",
    "pinning",
    "pinpoint",
    "pinpoints",
    "pine",
    "pines",
    "pineapple",
    "pink",
    "pint",
    "pints",
    "pinch",
    "pinyin",
    "pinout",
    "pinouts",
    "pinball",
    "pinhole",
    "pinwheel",
    "pinata",
    "pinion",
    "sign",
    "signs",
    "signal",
    "signals",
    "signaled",
    "signaling",
    "signalling",
    "signed",
    "signer",
    "signers",
    "signing",
    "signup",
    "signin",
    "signoff",
    "signpost",
    "signage",
    "signet",
    "significant",
    "significance",
    "sigma",
    "sigh",
    "sigil",
    "side",
    "sides",
    "sidebar",
    "sidebars",
    "sidecar",
    "sidecars",
    "sideways",
    "sidle",
    "sidekick",
    "sideload",
    "siding",
    "credit",
    "credits",
    "credited",
    "credible",
    "credibility",
    "credo",
    "credence",
    "credulous",
    "sessile",
];

const SHORT_CLASS_OWNER_QUALIFIERS: &[&str] = &[
    "db", "vendor", "user", "admin", "hsm", "sim", "card", "device", "master", "client", "api",
    "app", "service", "root", "account", "login", "auth", "sms", "email", "totp", "hmac", "jwt",
    "gpg", "pgp", "ssh", "tls", "door", "atm", "bank", "wallet", "puk", "tenant", "customer",
    "merchant", "partner", "org", "team", "owner", "operator", "consumer", "member",
];

const SHORT_CLASS_TRAILERS: &[&str] = &[
    "s", "value", "values", "code", "codes", "id", "ids", "number", "num", "hash", "data",
    "string", "secret", "seed", "key", "token", "block", "base64", "b64", "b64url", "hex", "pem",
    "der", "raw", "bytes", "bin", "blob", "json", "encoded", "utf8", "utf16", "ascii", "latin1",
];

const QUALIFIED_SHORT_CLASSES: &[(&str, usize)] = &[
    ("pin", 1),
    ("sid", 1),
    ("otp", 1),
    ("sig", 1),
    ("cred", 1),
    ("sess", 1),
];

const INTERNAL_ONLY_METADATA_KEY_PREFIX: &str = "_dedup_";

const INTERNAL_ONLY_GRPC_WEB_REQUEST_TRAILERS_KEY: &str = "grpc_web.request_trailers";

const INTERNAL_ONLY_MESH_METRICS_PREFIX: &str = "mesh.metrics.";

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn for_each_metadata_key_segment(mut key: &str, mut visit: impl FnMut(&str)) {
    while let Some(first_non_ascii) = key.find(|ch: char| !ch.is_ascii()) {
        visit_ascii_metadata_key_segments(&key[..first_non_ascii], &mut visit);
        let Some(non_ascii_char) = key[first_non_ascii..].chars().next() else {
            break;
        };
        key = &key[first_non_ascii + non_ascii_char.len_utf8()..];
    }
    visit_ascii_metadata_key_segments(key, &mut visit);
}

fn visit_ascii_metadata_key_segments(key: &str, visit: &mut impl FnMut(&str)) {
    let mut start: Option<usize> = None;
    // Index of the most recent uppercase character in the current segment.
    // Used to split acronym boundaries (`APIKey` → `API` + `Key`,
    // `APIToken` → `API` + `Token`) without splitting single-letter prefixes
    // (`AToken` stays one leading `A` + `Token` only when a longer uppercase
    // run precedes the final capital).
    let mut last_upper: Option<usize> = None;
    let mut previous_was_lower_or_digit = false;

    for (idx, ch) in key.char_indices() {
        if !ch.is_ascii_alphanumeric() {
            if let Some(segment_start) = start.take() {
                visit(&key[segment_start..idx]);
            }
            last_upper = None;
            previous_was_lower_or_digit = false;
            continue;
        }

        if ch.is_ascii_uppercase() {
            if previous_was_lower_or_digit {
                if let Some(segment_start) = start {
                    visit(&key[segment_start..idx]);
                }
                start = Some(idx);
            } else if start.is_none() {
                start = Some(idx);
            }
            last_upper = Some(idx);
            previous_was_lower_or_digit = false;
            continue;
        }

        if ch.is_ascii_lowercase() {
            if let (Some(segment_start), Some(upper_idx)) = (start, last_upper) {
                // `APIKey`: flush `API`, keep `Key` with this lowercase.
                if upper_idx > segment_start {
                    visit(&key[segment_start..upper_idx]);
                    start = Some(upper_idx);
                }
            } else if start.is_none() {
                start = Some(idx);
            }
            last_upper = None;
            previous_was_lower_or_digit = true;
            continue;
        }

        // Digits: extend the current segment; treat like lowercase for the
        // next camelCase boundary (`token2Value` → `token2` + `Value`).
        if start.is_none() {
            start = Some(idx);
        }
        last_upper = None;
        previous_was_lower_or_digit = true;
    }

    if let Some(segment_start) = start {
        visit(&key[segment_start..]);
    }
}

fn is_sensitive_token_metadata_key(key: &str) -> bool {
    let mut has_token_segment = false;

    for_each_metadata_key_segment(key, |segment| {
        if segment.eq_ignore_ascii_case("token") {
            has_token_segment = true;
        }
    });

    // Singular `token` is credential-shaped regardless of its producer or
    // provider prefix. An allowlist of known contexts fails open for custom
    // plugins (`vendor_token`) and new providers (`openaiToken`). Usage
    // counters conventionally use the distinct plural segment `tokens`, so
    // `ai_total_tokens` and peers remain observable.
    has_token_segment
}

fn is_sensitive_api_key_metadata_key(key: &str) -> bool {
    let mut has_api = false;
    let mut has_key = false;
    let mut has_apikey = false;

    for_each_metadata_key_segment(key, |segment| {
        if segment.eq_ignore_ascii_case("apikey") {
            has_apikey = true;
        }
        if segment.eq_ignore_ascii_case("api") {
            has_api = true;
        }
        if segment.eq_ignore_ascii_case("key") {
            has_key = true;
        }
    });

    has_apikey || (has_api && has_key)
}

fn has_inline_key_material(lower: &str) -> bool {
    CREDENTIAL_KEY_QUALIFIERS.iter().any(|qualifier| {
        lower
            .find(qualifier)
            .is_some_and(|offset| names_key_material(&lower[offset + qualifier.len()..]))
    }) || has_reverse_inline_key_material(lower)
}

fn has_reverse_inline_key_material(lower: &str) -> bool {
    lower.match_indices("key").any(|(offset, _)| {
        let end = offset + "key".len();
        if BENIGN_KEY_WORDS
            .iter()
            .any(|word| lower[..end].ends_with(word))
        {
            return false;
        }
        let rest = &lower[end..];
        let rest = rest.strip_prefix('s').unwrap_or(rest);
        let rest = rest.trim_start_matches(|ch: char| ch.is_ascii_digit());
        CREDENTIAL_KEY_QUALIFIERS
            .iter()
            .any(|qualifier| rest.starts_with(qualifier))
    })
}

fn is_bare_key_segment(lower: &str) -> bool {
    let rest = lower
        .strip_prefix("key")
        .map(|rest| rest.strip_prefix('s').unwrap_or(rest));
    rest.is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
}

fn ends_credential_pass(lower: &str) -> bool {
    lower.ends_with("pass") && !BENIGN_PASS_ENDINGS.contains(&lower)
}

fn is_token_count_shape(rest: &str) -> bool {
    // Complete counter expressions only, never prefixes (`tokensingleuse`
    // must not pass as `tokens` + `in…`).
    const COUNTER_SUFFIXES: &[&str] = &[
        "",
        "per",
        "persecond",
        "perminute",
        "perhour",
        "perday",
        "perrequest",
        "used",
        "total",
        "count",
        "in",
        "out",
        "input",
        "output",
        "remaining",
        "limit",
        "max",
        "min",
        "sent",
        "received",
        "consumed",
        "estimated",
        "budget",
    ];
    rest.strip_prefix('s')
        .is_some_and(|after| COUNTER_SUFFIXES.contains(&after))
}

fn is_credential_token_plural(lower: &str, in_token_credential_context: bool) -> bool {
    lower.strip_suffix("tokens").is_some_and(|prefix| {
        // Joined in front, possibly through descriptors (`refreshopaquetokens`);
        // two-letter qualifiers (`id`) only count directly in front.
        in_token_credential_context
            || CREDENTIAL_TOKEN_QUALIFIERS.iter().any(|qualifier| {
                !prefix.is_empty()
                    && (prefix.ends_with(qualifier)
                        || (qualifier.len() >= 4 && prefix.contains(qualifier)))
            })
    })
}

fn opens_token_credential_context(lower: &str) -> bool {
    CREDENTIAL_TOKEN_QUALIFIERS.iter().any(|qualifier| {
        lower == *qualifier
            || lower.strip_prefix(qualifier).is_some_and(|rest| {
                !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit())
            })
            || (qualifier.len() >= 4 && lower.contains(qualifier))
    })
}

fn has_token_compound(lower: &str) -> bool {
    // Any singular `token` that continues inside the segment fails closed
    // for unknown representations (`tokenopaque`, `vendortokensigned`),
    // except complete plural counter expressions (`tokens`, `tokensused`)
    // and the tokenizer vocabulary.
    lower.match_indices("token").any(|(offset, _)| {
        let rest = &lower[offset + "token".len()..];
        !rest.is_empty() && !is_token_count_shape(rest) && !rest.starts_with("iz")
    })
}

fn names_mfa_material(text: &str) -> bool {
    ["code", "seed", "secret", "key", "token", "pin"]
        .iter()
        .any(|word| text.contains(word))
}

fn is_credential_suffix(rest: &str) -> bool {
    let after_digits = rest.trim_start_matches(|ch: char| ch.is_ascii_digit());
    if after_digits.len() < rest.len() && after_digits.is_empty() {
        return true;
    }
    SHORT_CLASS_TRAILERS
        .iter()
        .chain(KEY_MATERIAL_TRAILERS)
        .any(|trailer| trailer.len() >= 2 && after_digits.starts_with(trailer))
}

fn names_key_material(text: &str) -> bool {
    if BENIGN_KEY_WORDS.contains(&text) {
        return false;
    }
    text.match_indices("key").any(|(offset, _)| {
        let from_key = &text[offset..];
        // Fail closed: after a key-material qualifier, `key` followed by any
        // representation (`keyjwk`, `keystring`, `keyseed`) is key material,
        // unless the rest of the text is exactly an ordinary word (or its
        // plural): `keyboard` is ordinary, `keywordsbase64` is not.
        !BENIGN_KEY_WORD_PREFIXES.iter().any(|word| {
            from_key
                .strip_prefix(word)
                .is_some_and(|after| after.is_empty() || after == "s")
        })
    })
}

fn opens_key_context(lower: &str) -> bool {
    CREDENTIAL_KEY_QUALIFIERS
        .iter()
        .any(|qualifier| lower.contains(qualifier))
}

fn has_qualified_short_class(lower: &str) -> bool {
    if BENIGN_SHORT_CLASS_SEGMENTS.contains(&lower) {
        return false;
    }
    // A segment that STARTS with a short class and continues is a credential
    // compound (`pincleartext`, `sidvalue`, `otpseed`) unless it is a listed
    // ordinary word (`pinned`, `signal`, `sidecar`, `credit`): unrecognized
    // representations fail closed.
    if QUALIFIED_SHORT_CLASSES
        .iter()
        .any(|(class, _)| lower.len() > class.len() && lower.starts_with(class))
        && !BENIGN_LEADING_SHORT_CLASS_WORDS.contains(&lower)
    {
        return true;
    }
    QUALIFIED_SHORT_CLASSES.iter().any(|(class, min_prefix)| {
        lower.match_indices(class).any(|(offset, _)| {
            let prefix = &lower[..offset];
            let rest = &lower[offset + class.len()..];
            // A real trailer word makes it a compound whatever precedes it;
            // the bare plural `s` only counts after a full qualifier.
            // Also after a grammatical plural (`credsvalue`, `pinshash`).
            if !rest.is_empty()
                && (is_credential_suffix(rest)
                    || rest
                        .strip_prefix('s')
                        .is_some_and(|plural| !plural.is_empty() && is_credential_suffix(plural)))
            {
                return true;
            }
            // After a recognized owner qualifier (`db`, `vendor`, `user`, …)
            // any representation fails closed (`dbpincleartext`,
            // `vendorsigheader`); ordinary words such as `mapping` or `inside`
            // have no such qualifier in front.
            if !rest.is_empty()
                && SHORT_CLASS_OWNER_QUALIFIERS
                    .iter()
                    .any(|owner| prefix.ends_with(owner))
            {
                return true;
            }
            !prefix.is_empty() && prefix.len() >= *min_prefix && (rest.is_empty() || rest == "s")
        })
    })
}

fn lowered_segment_is_credential(lower: &str, in_key_context: bool) -> bool {
    CREDENTIAL_CLASS_SEGMENTS.contains(&lower)
        || (lower.len() > "token".len() && lower.ends_with("token"))
        || has_token_compound(lower)
        || CREDENTIAL_CLASS_STEMS
            .iter()
            .any(|stem| lower.contains(stem))
        || has_qualified_short_class(lower)
        || (in_key_context && names_key_material(lower))
        || has_inline_key_material(lower)
}

fn is_credential_class_name(key: &str) -> bool {
    // CamelCase splitting runs before case folding, so an irregular mix
    // (`JwT`, `HSM_PiN`, `mFaRecoveryCode`) would split inside a credential
    // word. Judge the delimiter-only (fully lowercased) spelling with every
    // rule too, failing closed: a camelCase name whose joined lowercase form
    // is a credential compound is treated as one. It only allocates when the
    // key has an uppercase letter.
    classify_credential_class_segments(key)
        || (key.bytes().any(|byte| byte.is_ascii_uppercase())
            && classify_credential_class_segments(&key.to_ascii_lowercase()))
}

fn classify_credential_class_segments(key: &str) -> bool {
    let mut sensitive = false;
    let mut in_key_context = false;
    let mut previous_is_pass = false;
    let mut previous_is_bare_key = false;
    let mut in_mfa_context = false;
    let mut in_token_credential_context = false;
    for_each_metadata_key_segment(key, |segment| {
        if sensitive {
            return;
        }
        let lower = segment.to_ascii_lowercase();
        let lower = lower.as_str();
        // `pass` + `phrase` / `code` / `word` split across segments
        // (`passPhrase`, `pass_code`); `pass_through` stays visible.
        sensitive = lowered_segment_is_credential(lower, in_key_context)
            || (previous_is_pass
                && ["phrase", "code", "word", "wd", "key"]
                    .iter()
                    .any(|word| lower.starts_with(word)))
            // `mfa` + `code` / `seed` / … split across segments (`mfa_seed`).
            || (in_mfa_context && names_mfa_material(lower))
            || lower
                .find("mfa")
                .is_some_and(|offset| names_mfa_material(&lower[offset + "mfa".len()..]));
        sensitive = sensitive
            || is_credential_token_plural(lower, in_token_credential_context)
            // Reverse order across segments: `key_private`, `x-key-signing`.
            || (previous_is_bare_key && opens_key_context(lower));
        in_token_credential_context |= opens_token_credential_context(lower);
        previous_is_pass = ends_credential_pass(lower);
        previous_is_bare_key = is_bare_key_segment(lower);
        in_mfa_context |= lower.contains("mfa");
        // Once a qualifier appears, the context stays open for the rest of
        // the key: a later `key` segment is key material.
        in_key_context |= opens_key_context(lower);
    });
    sensitive
}

fn is_dedup_internal_metadata_key(key: &str) -> bool {
    if !key.as_bytes().first().is_some_and(|byte| *byte == b'_') {
        return false;
    }

    // Fast path for the canonical / case-folded `_dedup_*` prefix.
    if key
        .as_bytes()
        .get(..INTERNAL_ONLY_METADATA_KEY_PREFIX.len())
        .is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case(INTERNAL_ONLY_METADATA_KEY_PREFIX.as_bytes())
        })
    {
        return true;
    }

    // Normalized spellings (`_dedup-…`, `_DedupRedisLockToken`, …): leading `_`
    // with first segment exactly `dedup`.
    let mut first_segment_is_dedup: Option<bool> = None;
    for_each_metadata_key_segment(key, |segment| {
        if first_segment_is_dedup.is_none() {
            first_segment_is_dedup = Some(segment.eq_ignore_ascii_case("dedup"));
        }
    });
    first_segment_is_dedup == Some(true)
}

fn is_mesh_metrics_internal_metadata_key(key: &str) -> bool {
    key.as_bytes()
        .get(..INTERNAL_ONLY_MESH_METRICS_PREFIX.len())
        .is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case(INTERNAL_ONLY_MESH_METRICS_PREFIX.as_bytes())
        })
}

fn is_grpc_web_request_trailers_metadata_key(key: &str) -> bool {
    key.eq_ignore_ascii_case(INTERNAL_ONLY_GRPC_WEB_REQUEST_TRAILERS_KEY)
}
