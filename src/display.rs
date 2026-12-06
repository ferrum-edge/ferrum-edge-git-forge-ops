//! The one sink for user-visible text.
//!
//! Everything this program shows a person goes through here: stdout and
//! stderr (via [`outln!`](crate::outln), [`out!`](crate::out),
//! [`eoutln!`](crate::eoutln) and [`eout!`](crate::eout)), every `--format
//! json` document, the final `Error:` line, panic messages, and the Markdown
//! the review posts to a pull request or writes to `$GITHUB_STEP_SUMMARY`
//! ([`scrub_text`]). A test (`no_direct_output_outside_the_sink`) fails when
//! code writes to stdout or stderr any other way.
//!
//! # Why at the sink
//!
//! A run sends secrets: resolved credentials travel in gateway requests, a
//! rotation publishes a freshly generated value, every admin request carries
//! a minted JWT, GitHub calls carry a token. A peer can reflect any of them
//! in what it sends back — an error message, a namespace name, a `/health`
//! field — and that text reaches output by many routes. Scrubbing each route
//! where a value is parsed changes the values decisions are made on (a
//! scrubbed `/health` `mode` stops being `file`), and misses the next route
//! someone adds. So parsed values stay raw for logic, and the secrets are
//! removed from the final rendered text instead.
//!
//! # What is registered
//!
//! The CLI calls [`enable_display_scrubbing`] at startup. From then on the
//! process registers every snapshot the resolver resolves
//! ([`register_resolved`]), every rotated value it publishes and every token
//! it reads from the environment ([`register_values`]), every admin JWT it
//! sends ([`register_sent_token`]; a client mints one and reuses it until it
//! nears expiry), and the secrets of every live document it reads or sends
//! ([`register_gateway_config`]), for the rest of the run. Every secret
//! admitted from a credential, a schema-declared plugin field, a probe, a
//! broker or a token must be at least [`MIN_SCRUB_LENGTH`] bytes: admission
//! refuses shorter values, naming the source (and a live leaf's resource and
//! field path), never the value. Empty live leaves, and short ones only the
//! key-name heuristics flag, are not registered. Admission deduplicates all
//! sources under one cumulative budget, checks a value's worst case before
//! building its encodings and windows, and charges what they actually hold.
//! A refusal withholds further diagnostics and makes the CLI fail even when a
//! reporting command would ordinarily tolerate a live-read failure. Library
//! callers opt in to retention; minimum-length admission still applies. A test
//! opts in its own thread only
//! ([`enable_display_scrubbing_on_this_thread`]), so parallel tests never see
//! each other's canaries.
//!
//! # The policy ([`scrub_text`])
//!
//! 1. Every registered value and its single-line re-encodings (base64 in four
//!    alphabets, percent, JSON escaping with and without `\u` escapes for
//!    non-ASCII, single-quoted YAML, and the forms this crate's sanitizers
//!    give control characters) become [`REDACTION`]. A `Bearer` credential
//!    and a JWT or GitHub token by its shape are redacted too, registered or
//!    not.
//! 2. Any [`FRAGMENT_SCAN_LENGTH`]-byte run of a registered value or of one of
//!    its encodings that survives withholds the whole line (a JSON string
//!    value, in a JSON document) with [`DISPLAY_WITHHELD`]. The scan covers
//!    the text as written and as decoded from backslash escapes (JSON, YAML
//!    double-quoted, Rust; twice, for double encoding), percent-encoding,
//!    HTML character references and doubled single quotes, so a re-encoded
//!    value cannot slip past as a different spelling. A run that also occurs
//!    in public text is not evidence: the scrubbed configuration the value
//!    came from, or the tool's own string literals (`build.rs` collects them),
//!    so an ordinary remedy that shares eight letters with a seeded value is
//!    still printed.
//!
//! Text a peer sent gets the stricter [`peer_text`] at the point it is
//! interpolated, which withholds it while a registered value is not safely
//! scrubbable ([`is_reencoding_hazard`]), the validator-output policy.
//!
//! Ciphertext a run produces for a person (an age-encrypted credential) is
//! written byte for byte: [`Composed`] scrubs the text around it and leaves
//! the ciphertext alone, so a registered value can never corrupt it.
//!
//! # Not routed through here
//!
//! Data a command was asked to write, not text it shows: the `export`
//! document ([`write_data_stdout`], which `--materialize` fills with real
//! credentials on purpose), credential bundles, state files, fingerprint
//! baselines and the files `import` writes. Scrubbing them would corrupt
//! them.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

use base64::Engine;

use crate::config::GatewayConfig;
use crate::secrets::scrubber::{
    gateway_secret_values, json_escaped, live_secret_leaves, percent_encoded, yaml_single_quoted,
};
use crate::secrets::{
    is_reencoding_hazard, ResolveReport, FRAGMENT_SCAN_LENGTH, MIN_SCRUB_LENGTH, REDACTION,
};

/// Shown in place of a line (or a JSON string, or a peer's text) that could
/// not be shown without risking a secret.
pub const DISPLAY_WITHHELD: &str =
    "[diagnostic withheld: it may carry a secret that could not be redacted]";

/// The string literals of this crate's non-test sources (see `build.rs`).
/// A run of a secret that occurs here is the tool's own prose, not a leak.
static PUBLIC_PROSE: &str = include_str!(concat!(env!("OUT_DIR"), "/display_corpus.txt"));

/// The longest excerpt of peer text [`peer_text`] processes and returns.
const MAX_PEER_TEXT_CHARS: usize = 16 * 1024;

/// Whole-run admission budget, in accounted bytes. Each unique value is
/// charged what its [`Entry`] actually holds — spellings (kept twice: in the
/// entry and the needle index), fragment windows (kept in the entry and the
/// private-window set) and fixed per-entry and per-needle overheads — and,
/// before anything is built, its worst case must fit ([`worst_case_cost`]),
/// so an oversized value is refused without allocating its indexes. This is
/// an accounting limit, not a claim about allocator-exact resident memory.
///
/// A typical 43-byte API key is charged a few KiB and a 300-byte admin
/// JWT about 40 KiB, so tens of thousands of live credentials fit, beside
/// the handful of admin tokens a client mints (it reuses one per lifetime).
const REGISTRATION_BUDGET: usize = 128 * 1024 * 1024;
/// Fixed cost of one admitted value: its `entries` slot, `Entry` header and
/// hash-table slack.
const ENTRY_OVERHEAD_BYTES: usize = 256;
/// Fixed cost of one needle, per copy: its `String` header, index-bucket
/// slot and hash-table slack.
const NEEDLE_OVERHEAD_BYTES: usize = 64;
/// One window in the private-window set: the 8-byte key, its control byte,
/// load-factor and growth slack, and the transient sets a registration
/// builds over it.
const INDEXED_WINDOW_BYTES: usize = 32;
/// An upper bound on the bytes of all of a value's [`spellings`] per input
/// byte. Summed per byte over every spelling at its worst: the value (1),
/// four base64 alphabets (16/3), percent (3), single-quoted YAML (2), two
/// JSON escapings (6 each, a control byte as `\u00XX`), the sanitizer's
/// U+FFFD (3) and space (1) forms, and the review formatter's Markdown
/// escapes (5 each, `@` as `&#64;`) and code spans (3 each, a control byte
/// as U+FFFD). That is under 44; 48 leaves room.
const SPELLING_BYTES_PER_INPUT_BYTE: usize = 48;
/// Constant part of the spelling bound (base64 padding, `…`, `(none)`,
/// `(unnamed)`).
const SPELLING_CONSTANT_BYTES: usize = 256;
/// An upper bound on the number of a value's [`spellings`].
const MAX_SPELLINGS: usize = 16;

const BUDGET_REFUSAL: &str = "Secret registration budget exceeded; refusing the run because its credentials cannot all be protected in displayed output.";

type Window = [u8; FRAGMENT_SCAN_LENGTH];

fn window_at(bytes: &[u8], at: usize) -> Option<Window> {
    Window::try_from(bytes.get(at..at + FRAGMENT_SCAN_LENGTH)?).ok()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|candidate| candidate == needle)
}

/// One unique admitted value, with its spellings and fragment windows.
struct Entry {
    windows: Vec<Window>,
    needles: Vec<String>,
    hazardous: bool,
}

/// Every spelling of `value` the sink looks for: the value, its encodings,
/// and the forms this crate's own sanitizers turn it into (control
/// characters as U+FFFD or as spaces).
fn spellings(value: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let bytes = value.as_bytes();
    let mut all = vec![
        value.to_string(),
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
        percent_encoded(value),
        yaml_single_quoted(value),
        ascii_json_escaped(value),
    ];
    all.extend(json_escaped(value));
    // As `crate::diagnostics` renders it (unsafe characters, including
    // U+2028/U+2029, as U+FFFD; `##[` broken up), and with control
    // characters as spaces (`bounded_error_message`).
    all.push(crate::diagnostics::sanitized_spelling(value));
    if value.chars().any(char::is_control) {
        all.push(
            value
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect(),
        );
    }
    // Use the review formatter itself, so its CRLF collapse, trimming,
    // unsafe-character handling and Markdown escapes cannot drift from us.
    all.extend(crate::review::pr_comment::secret_spellings(value));
    all.retain(|spelling| !spelling.is_empty());
    all.sort();
    all.dedup();
    all
}

/// JSON escaping with every non-ASCII character as `\uXXXX` (what an
/// `ensure_ascii` serializer writes), without the surrounding quotes.
fn ascii_json_escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out
}

impl Entry {
    fn new(value: &str) -> Self {
        let hazardous = is_reencoding_hazard(value);
        let mut needles: Vec<String> = spellings(value)
            .into_iter()
            .filter(|spelling| spelling.len() >= MIN_SCRUB_LENGTH)
            .collect();
        needles.sort();
        needles.dedup();
        // Sized exactly, so the window list never over-allocates by growth.
        let mut windows = Vec::with_capacity(
            needles
                .iter()
                .map(|needle| (needle.len() + 1).saturating_sub(FRAGMENT_SCAN_LENGTH))
                .sum(),
        );
        for needle in &needles {
            windows.extend(
                needle
                    .as_bytes()
                    .windows(FRAGMENT_SCAN_LENGTH)
                    .filter_map(|w| Window::try_from(w).ok()),
            );
        }
        windows.sort_unstable();
        windows.dedup();
        windows.shrink_to_fit();
        Self {
            windows,
            needles,
            hazardous,
        }
    }

    /// What this entry is charged against [`REGISTRATION_BUDGET`].
    fn cost(&self, value: &str) -> usize {
        let needles = self
            .needles
            .iter()
            .map(|needle| needle.len().saturating_add(NEEDLE_OVERHEAD_BYTES))
            .fold(0usize, usize::saturating_add);
        ENTRY_OVERHEAD_BYTES
            .saturating_add(value.len())
            // Each needle is held by the entry and by the needle index.
            .saturating_add(needles.saturating_mul(2))
            .saturating_add(
                self.windows.len().saturating_mul(
                    std::mem::size_of::<Window>().saturating_add(INDEXED_WINDOW_BYTES),
                ),
            )
    }
}

/// The most an [`Entry`] for a `length`-byte value can be charged, and the
/// most building one can allocate: checked before building it, so an
/// oversized value is refused without spelling or indexing it.
fn worst_case_cost(length: usize) -> usize {
    let spelling_bytes = length
        .saturating_mul(SPELLING_BYTES_PER_INPUT_BYTE)
        .saturating_add(SPELLING_CONSTANT_BYTES);
    // Every spelling byte starts at most one window.
    let windows = spelling_bytes;
    ENTRY_OVERHEAD_BYTES
        .saturating_add(length)
        .saturating_add(
            spelling_bytes
                .saturating_add(MAX_SPELLINGS.saturating_mul(NEEDLE_OVERHEAD_BYTES))
                .saturating_mul(2),
        )
        .saturating_add(
            windows
                .saturating_mul(std::mem::size_of::<Window>().saturating_add(INDEXED_WINDOW_BYTES)),
        )
}

/// One value offered for admission, and where it came from when that is
/// more specific than the registration's source (a live leaf's resource and
/// field path). Never the value itself.
struct Candidate {
    value: String,
    location: Option<String>,
}

impl Candidate {
    fn bare(value: String) -> Self {
        Self {
            value,
            location: None,
        }
    }
}

/// Shown in a refusal in place of a location that repeats a credential.
const WITHHELD_LOCATION: &str =
    "a resource whose id or field path repeats a credential (location withheld)";

/// Does `location`, or a decoded view of it, repeat any value in `batch`:
/// an eight-byte run of any of its [`spellings`] (or its hex, in any letter
/// case), or the whole of a spelling shorter than that? A short value is compared in every
/// spelling, so a location carrying `Q7!x9` as `UTcheDk=` is caught.
///
/// Spellings are built only for values that could be admitted at all; a
/// location is withheld outright beside a larger one, whose encodings are
/// never built and so cannot be ruled out. A location is short (it is
/// sanitized and bounded), so its runs are collected once and each value is
/// scanned against them.
fn repeats_a_candidate(location: &str, batch: &[Candidate]) -> bool {
    let mut views = vec![location.as_bytes().to_vec()];
    any_decoded_view(location.as_bytes(), |view| {
        views.push(view.to_vec());
        false
    });
    // Hex is case-insensitive to every decoder, so a mixed-case spelling
    // (`6b3F7a`) must match too: compare ASCII-lowercased copies of each view
    // against the lowercase hex spelling. Folding can only add matches, so it
    // can only withhold more.
    let folded: Vec<Vec<u8>> = views
        .iter()
        .filter(|view| view.iter().any(u8::is_ascii_uppercase))
        .map(|view| view.to_ascii_lowercase())
        .collect();
    views.extend(folded);
    let runs: HashSet<Window> = views
        .iter()
        .flat_map(|view| view.windows(FRAGMENT_SCAN_LENGTH))
        .filter_map(|run| Window::try_from(run).ok())
        .collect();
    let repeats = |spelling: &str| {
        if spelling.len() < FRAGMENT_SCAN_LENGTH {
            return views
                .iter()
                .any(|view| contains_bytes(view, spelling.as_bytes()));
        }
        spelling
            .as_bytes()
            .windows(FRAGMENT_SCAN_LENGTH)
            .any(|run| Window::try_from(run).is_ok_and(|run| runs.contains(&run)))
    };
    batch.iter().any(|candidate| {
        let value = candidate.value.as_str();
        if worst_case_cost(value.len()) > REGISTRATION_BUDGET {
            return true;
        }
        let hex = hex::encode(value);
        let mut all = spellings(value);
        all.push(hex.to_ascii_uppercase());
        all.push(hex);
        all.iter()
            .filter(|spelling| !spelling.is_empty())
            .any(|spelling| repeats(spelling))
    })
}

/// The most new values one registration can stage against `available`:
/// each is charged at least [`ENTRY_OVERHEAD_BYTES`], so no more can fit.
/// The staging list and its duplicate set never hold more than this, so
/// their own memory is covered by the per-entry overhead they are charged.
fn staging_limit(available: usize) -> usize {
    available / ENTRY_OVERHEAD_BYTES
}

fn short_secret_refusal(described: &str) -> String {
    format!("{described} holds a secret shorter than {MIN_SCRUB_LENGTH} bytes; refusing the run. Use a longer credential so it can be protected in displayed output.")
}

fn short_spelling_refusal(described: &str) -> String {
    format!("{described} has a review-formatted spelling shorter than {MIN_SCRUB_LENGTH} bytes; refusing the run. Use a longer credential so it can be protected in displayed output.")
}

/// Can `value` be protected in displayed output at all? Every needle the
/// sink would look for, including the review formatter's (CRLF collapse or
/// trimming can shorten an eight-byte value), must be at least
/// [`MIN_SCRUB_LENGTH`] bytes.
fn protectable(value: &str) -> bool {
    value.len() >= MIN_SCRUB_LENGTH
        && crate::review::pr_comment::secret_spellings(value)
            .iter()
            .all(|spelling| spelling.len() >= MIN_SCRUB_LENGTH)
}

/// Unique secrets for the whole run, regardless of their source. Repeated
/// snapshots update public-run evidence without retaining duplicate documents.
#[derive(Default)]
struct Registry {
    entries: HashMap<String, Entry>,
    /// A window is private if any registration has no public explanation for it.
    private_windows: HashSet<Window>,
    /// First window of a needle → the needles, longest first.
    needles: HashMap<Window, Vec<String>>,
    hazardous: bool,
    used: usize,
    refusal: Option<String>,
}

impl Registry {
    /// The single admission path for resolutions, live evidence, probes and
    /// tokens. All or nothing: nothing is indexed unless every candidate is
    /// admitted.
    fn register(
        &mut self,
        source: &str,
        candidates: &[Candidate],
        document: Option<&GatewayConfig>,
    ) -> crate::error::Result<()> {
        if let Some(reason) = &self.refusal {
            return Err(crate::error::Error::Config(reason.clone()));
        }
        for candidate in candidates {
            if candidate.value.len() < MIN_SCRUB_LENGTH {
                let described = self.described(source, candidate, candidates);
                return Err(self.refuse(short_secret_refusal(&described)));
            }
        }
        // Build each new entry only once its worst case fits what is left,
        // and charge what it actually holds. The staging itself grows one
        // admitted value at a time, never sized by the candidate count: a
        // batch of millions of small values is refused once the budget is
        // spent, before its bookkeeping outgrows what was admitted.
        let available = REGISTRATION_BUDGET.saturating_sub(self.used);
        let max_staged = staging_limit(available);
        let mut charged = 0usize;
        let mut seen: HashSet<&str> = HashSet::new();
        let mut pending: Vec<(&str, Entry)> = Vec::new();
        for candidate in candidates {
            if self.entries.contains_key(&candidate.value)
                || seen.contains(candidate.value.as_str())
            {
                continue;
            }
            if pending.len() >= max_staged
                || worst_case_cost(candidate.value.len()) > available.saturating_sub(charged)
            {
                return Err(self.refuse(BUDGET_REFUSAL.to_string()));
            }
            // CRLF collapse or trimming can make even an eight-byte raw value
            // too short to protect. Refuse that case rather than registering
            // a short needle that would withhold ordinary prose throughout
            // the run.
            if !protectable(&candidate.value) {
                let described = self.described(source, candidate, candidates);
                return Err(self.refuse(short_spelling_refusal(&described)));
            }
            seen.insert(candidate.value.as_str());
            let entry = Entry::new(&candidate.value);
            charged = charged.saturating_add(entry.cost(&candidate.value));
            pending.push((candidate.value.as_str(), entry));
        }
        // The worst-case check above already bounds this; keep the budget a
        // hard limit even if a spelling ever outgrows that bound.
        if charged > available {
            return Err(self.refuse(BUDGET_REFUSAL.to_string()));
        }
        self.used += charged;
        for (value, entry) in pending {
            self.hazardous |= entry.hazardous;
            self.add_needles(&entry.needles);
            self.entries.insert(value.to_string(), entry);
        }
        // Do not retain documents: repeated live reads must not accumulate
        // copies or owners. Only the secret windows' public/private evidence
        // survives. A bare value/token has no public document.
        let public_text =
            document.map(|config| self.redact(&serde_json::to_string(config).unwrap_or_default()));
        let relevant_windows: HashSet<Window> = candidates
            .iter()
            .filter_map(|candidate| self.entries.get(&candidate.value))
            .flat_map(|entry| entry.windows.iter().copied())
            .collect();
        let public_windows: HashSet<Window> = public_text
            .as_deref()
            .unwrap_or_default()
            .as_bytes()
            .windows(FRAGMENT_SCAN_LENGTH)
            .filter_map(|window| {
                let window = Window::try_from(window).ok()?;
                relevant_windows.contains(&window).then_some(window)
            })
            .collect();
        for candidate in candidates {
            if let Some(entry) = self.entries.get(&candidate.value) {
                self.private_windows.extend(
                    entry
                        .windows
                        .iter()
                        .filter(|window| !public_windows.contains(*window))
                        .copied(),
                );
            }
        }
        Ok(())
    }

    /// `source`, with the candidate's location when it has one. The location
    /// (a resource id and field path from the peer) is checked here: once
    /// the refusal is set, it is displayed in place of everything else, and
    /// never scrubbed again. It is scrubbed against what is registered, and
    /// withheld whole when it repeats any value of the refused batch, which
    /// is not registered yet (one Consumer's id can echo another's new
    /// credential).
    fn described(&self, source: &str, candidate: &Candidate, batch: &[Candidate]) -> String {
        match &candidate.location {
            Some(location) if repeats_a_candidate(location, batch) => {
                format!("{source} at {WITHHELD_LOCATION}")
            }
            Some(location) => format!("{source} at {}", self.scrub_json_string(location)),
            None => source.to_string(),
        }
    }

    /// Refuse every later registration and every later display, for the
    /// rest of the run.
    fn refuse(&mut self, reason: String) -> crate::error::Error {
        self.refusal = Some(reason.clone());
        crate::error::Error::Config(reason)
    }

    fn add_needles(&mut self, needles: &[String]) {
        for needle in needles {
            let Some(prefix) = window_at(needle.as_bytes(), 0) else {
                continue;
            };
            let bucket = self.needles.entry(prefix).or_default();
            if !bucket.iter().any(|known| known == needle) {
                bucket.push(needle.clone());
                bucket.sort_by_key(|known| std::cmp::Reverse(known.len()));
            }
        }
    }

    /// Replace every needle, then every credential-shaped word.
    fn redact(&self, text: &str) -> String {
        if self.needles.is_empty() {
            return redact_credential_shapes(text);
        }
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        'scan: while at < bytes.len() {
            if let Some(bucket) = window_at(bytes, at).and_then(|w| self.needles.get(&w)) {
                for needle in bucket {
                    if bytes[at..].starts_with(needle.as_bytes()) {
                        out.extend_from_slice(REDACTION.as_bytes());
                        at += needle.len();
                        continue 'scan;
                    }
                }
            }
            out.push(bytes[at]);
            at += 1;
        }
        // A needle is whole UTF-8 and starts on a character boundary, so
        // replacing it keeps the text valid.
        let replaced = String::from_utf8(out)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
        redact_credential_shapes(&replaced)
    }

    /// Is this surviving run evidence of a secret, rather than a run that is
    /// public anyway?
    fn is_leak(&self, window: &Window, cache: &mut HashMap<Window, bool>) -> bool {
        if !self.private_windows.contains(window) {
            return false;
        }
        *cache
            .entry(*window)
            .or_insert_with(|| !contains_bytes(PUBLIC_PROSE.as_bytes(), window))
    }

    /// Does `bytes` hold a surviving run?
    fn has_leak(&self, bytes: &[u8], cache: &mut HashMap<Window, bool>) -> bool {
        bytes.len() >= FRAGMENT_SCAN_LENGTH
            && (0..=bytes.len() - FRAGMENT_SCAN_LENGTH)
                .any(|at| window_at(bytes, at).is_some_and(|w| self.is_leak(&w, cache)))
    }

    /// Byte ranges of every surviving run in `bytes`.
    fn leak_ranges(&self, bytes: &[u8], cache: &mut HashMap<Window, bool>) -> Vec<(usize, usize)> {
        if !self.has_windows() || bytes.len() < FRAGMENT_SCAN_LENGTH {
            return Vec::new();
        }
        (0..=bytes.len() - FRAGMENT_SCAN_LENGTH)
            .filter(|&at| window_at(bytes, at).is_some_and(|w| self.is_leak(&w, cache)))
            .map(|at| (at, at + FRAGMENT_SCAN_LENGTH))
            .collect()
    }

    fn has_windows(&self) -> bool {
        !self.private_windows.is_empty()
    }

    /// Does a decoded spelling of `text` carry a surviving run? It cannot be
    /// replaced in place, so the caller withholds.
    fn leaks_when_decoded(&self, text: &str, cache: &mut HashMap<Window, bool>) -> bool {
        self.has_windows() && any_decoded_view(text.as_bytes(), |view| self.has_leak(view, cache))
    }

    /// The sink's policy for one block of text (see the module docs).
    fn scrub_text(&self, text: &str) -> String {
        if let Some(reason) = &self.refusal {
            return reason.clone();
        }
        let redacted = self.redact(text);
        if !self.has_windows() {
            return redacted;
        }
        let mut cache = HashMap::new();
        let hits = self.leak_ranges(redacted.as_bytes(), &mut cache);
        let mut out = String::with_capacity(redacted.len());
        let mut start = 0;
        for line in redacted.split_inclusive('\n') {
            let end = start + line.len();
            let body = line.trim_end_matches(['\n', '\r']);
            let withheld = hits.iter().any(|&(from, to)| from < end && to > start)
                || self.leaks_when_decoded(body, &mut cache);
            if withheld {
                out.push_str(DISPLAY_WITHHELD);
                out.push_str(&line[body.len()..]);
            } else {
                out.push_str(line);
            }
            start = end;
        }
        out
    }

    /// One JSON string value: redacted, or withheld whole.
    fn scrub_json_string(&self, value: &str) -> String {
        if let Some(reason) = &self.refusal {
            return reason.clone();
        }
        let redacted = self.redact(value);
        let mut cache = HashMap::new();
        if self.has_leak(redacted.as_bytes(), &mut cache)
            || self.leaks_when_decoded(&redacted, &mut cache)
        {
            return DISPLAY_WITHHELD.to_string();
        }
        redacted
    }

    /// The stricter policy for text a peer sent (see [`peer_text`]).
    fn peer_text(&self, text: &str) -> String {
        if let Some(reason) = &self.refusal {
            return reason.clone();
        }
        self.shown_peer_text(text)
            .unwrap_or_else(|| DISPLAY_WITHHELD.to_string())
    }

    /// [`Self::peer_text`]'s excerpt, or `None` when it is withheld.
    fn shown_peer_text(&self, text: &str) -> Option<String> {
        if self.refusal.is_some() || self.hazardous {
            return None;
        }
        // Only a bounded excerpt is ever shown, so only that much is
        // processed: an accepted response field can be tens of megabytes.
        let (text, truncated) = match text.char_indices().nth(MAX_PEER_TEXT_CHARS) {
            Some((end, _)) => (&text[..end], true),
            None => (text, false),
        };
        let mut redacted = self.redact(text);
        let mut cache = HashMap::new();
        if self.has_leak(redacted.as_bytes(), &mut cache)
            || self.leaks_when_decoded(&redacted, &mut cache)
        {
            return None;
        }
        if truncated {
            redacted.push_str(" [truncated]");
        }
        Some(redacted)
    }
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

thread_local! {
    static THREAD_ENABLED: Cell<bool> = const { Cell::new(false) };
    static LOCAL: RefCell<Registry> = RefCell::new(Registry::default());
}

/// Register, from now on, every secret this process resolves, generates or
/// sends, for the whole process. The CLI calls this first thing.
pub fn enable_display_scrubbing() {
    ENABLED.store(true, Ordering::SeqCst);
}

/// [`enable_display_scrubbing`] for the calling thread only: what it
/// registers applies only to text scrubbed on that thread. For tests, which
/// run in parallel threads of one process.
pub fn enable_display_scrubbing_on_this_thread() {
    THREAD_ENABLED.with(|enabled| enabled.set(true));
}

fn registering() -> bool {
    ENABLED.load(Ordering::SeqCst) || THREAD_ENABLED.with(Cell::get)
}

fn with_registry<T>(f: impl FnOnce(&Registry) -> T) -> T {
    if ENABLED.load(Ordering::SeqCst) {
        f(&GLOBAL.lock().unwrap_or_else(PoisonError::into_inner))
    } else {
        LOCAL.with(|local| f(&local.borrow()))
    }
}

fn with_registry_mut<T>(f: impl FnOnce(&mut Registry) -> T) -> T {
    if ENABLED.load(Ordering::SeqCst) {
        f(&mut GLOBAL.lock().unwrap_or_else(PoisonError::into_inner))
    } else {
        LOCAL.with(|local| f(&mut local.borrow_mut()))
    }
}

/// Admit a live or outgoing document. Placeholder-shaped leaves are real
/// credentials here; unlike repository declarations they get no exemption.
///
/// Empty leaves are skipped: there is nothing to protect. A credential,
/// rule-declared plugin secret or endpoint, modeled service-discovery
/// secret or TLS private key shorter than [`MIN_SCRUB_LENGTH`] bytes refuses the run, naming the
/// resource and field path (never the value). A leaf flagged only by the
/// key-name heuristics (`*key`, a header map) that is too short to protect is
/// not registered: it may be an ordinary setting such as a header name, and a
/// short needle could not be meaningfully scrubbed anyway.
pub fn register_gateway_config(config: &GatewayConfig) -> crate::error::Result<()> {
    let candidates = live_secret_leaves(config)
        .into_iter()
        .filter(|leaf| {
            !leaf.value.is_empty()
                && (leaf.required
                    // Too large to index at all: admission refuses it on the
                    // budget before spelling it.
                    || worst_case_cost(leaf.value.len()) > REGISTRATION_BUDGET
                    || protectable(&leaf.value))
        })
        .map(|leaf| Candidate {
            value: leaf.value,
            location: Some(leaf.location),
        })
        .collect();
    register("a live gateway credential", candidates, Some(config))
}

/// Register a resolved snapshot, retaining the declared-manifest policy:
/// unresolved placeholders and short committed literals remain repository data.
pub fn register_resolved(
    config: &GatewayConfig,
    report: &ResolveReport,
) -> crate::error::Result<()> {
    let values = gateway_secret_values(config, report);
    register(
        "a resolved credential",
        values
            .into_iter()
            .filter(|value| value.len() >= MIN_SCRUB_LENGTH)
            .map(Candidate::bare)
            .collect(),
        Some(config),
    )
}

/// Admit bare secrets (rotation, probe credentials, environment and sent tokens).
/// Empty environment tokens are absent; probe values must pass the minimum.
/// Sources must be trusted descriptions, never values.
pub fn register_values<I, S>(source: &str, values: I) -> crate::error::Result<()>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    register(
        source,
        values
            .into_iter()
            .map(Into::into)
            .filter(|value| !value.is_empty())
            .map(Candidate::bare)
            .collect(),
        None,
    )
}

pub(crate) fn register_probe_value(value: &str) -> crate::error::Result<()> {
    register(
        "a traffic probe credential",
        vec![Candidate::bare(value.to_string())],
        None,
    )
}

fn register(
    source: &str,
    candidates: Vec<Candidate>,
    document: Option<&GatewayConfig>,
) -> crate::error::Result<()> {
    if registering() {
        with_registry_mut(|registry| registry.register(source, &candidates, document))
    } else if let Some(short) = candidates
        .iter()
        .find(|candidate| candidate.value.len() < MIN_SCRUB_LENGTH)
    {
        let described = match &short.location {
            Some(location) if repeats_a_candidate(location, &candidates) => {
                format!("{source} at {WITHHELD_LOCATION}")
            }
            Some(location) => format!("{source} at {location}"),
            None => source.to_string(),
        };
        Err(crate::error::Error::Config(short_secret_refusal(
            &described,
        )))
    } else {
        Ok(())
    }
}

/// Register each sent JWT for the whole run, under the same cumulative budget.
pub fn register_sent_token(token: &str) -> crate::error::Result<()> {
    register_values("an admin JWT", [token])
}

/// A swallowed live-read error must never turn a refused registration into a
/// successful CLI run (e.g. review's ordinary offline fallback).
pub fn registration_result() -> crate::error::Result<()> {
    with_registry(|registry| match &registry.refusal {
        Some(reason) => Err(crate::error::Error::Config(reason.clone())),
        None => Ok(()),
    })
}

/// The sink's policy for text, without writing it: for output that leaves
/// the process another way (a PR comment, the step summary).
pub fn scrub_text(text: &str) -> String {
    with_registry(|registry| registry.scrub_text(text))
}

/// [`scrub_text`] for a JSON document: each string value is redacted or
/// withheld on its own, so the document stays valid JSON.
pub fn scrub_json_text(text: &str) -> String {
    with_registry(|registry| rewrite_json_strings(text, |value| registry.scrub_json_string(value)))
}

/// Whether the sink would show `text` unchanged, written as plain text or as
/// a JSON string value. A caller that composes live text with its own prose
/// (a label next to a count) checks the composed result, because a
/// registered value can span the joint even when no part holds it alone.
pub fn displays_unchanged(text: &str) -> bool {
    with_registry(|registry| {
        registry.scrub_text(text) == text && registry.scrub_json_string(text) == text
    })
}

/// What the sink does to `text` before writing it: [`scrub_json_text`] for a
/// JSON document, [`scrub_text`] for anything else.
pub fn scrub_output(text: &str) -> String {
    let trimmed = text.trim();
    let json = (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok();
    if json {
        scrub_json_text(text)
    } else {
        scrub_text(text)
    }
}

/// Make text a peer sent safe to interpolate into a diagnostic: a gateway
/// `error` or `reason`, GitHub's `message`, a namespace name from
/// `/namespaces`, a `/health` or `/cluster` field, a `/config/export` field.
///
/// Stricter than the sink, because nothing in it is the tool's own prose: it
/// is withheld whole when a registered value is not safely scrubbable
/// ([`is_reencoding_hazard`]: a peer can re-encode it past every needle),
/// or when a run of one survives redaction, and only a bounded excerpt is
/// kept. Use it only on the displayed copy; decisions read the raw value.
pub fn peer_text(text: &str) -> String {
    with_registry(|registry| registry.peer_text(text))
}

/// [`peer_text`] with the withholding outcome as data: `None` when the text
/// is withheld (or a registration was refused), never a marker string a peer
/// could also send.
pub fn shown_peer_text(text: &str) -> Option<String> {
    with_registry(|registry| registry.shown_peer_text(text))
}

/// Write `text` to stdout through the sink. Used by [`out!`](crate::out) and
/// [`outln!`](crate::outln).
pub fn write_stdout(text: &str) {
    if text.is_empty() {
        return;
    }
    let scrubbed = scrub_output(text);
    // display-sink: the one stdout writer.
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = stdout
        .write_all(scrubbed.as_bytes())
        .and_then(|()| stdout.flush())
    {
        // `println!`'s behavior: a closed or failing stdout is fatal.
        panic!("failed printing to stdout: {error}");
    }
}

/// Write `text` to stderr through the sink. Used by [`eout!`](crate::eout)
/// and [`eoutln!`](crate::eoutln).
pub fn write_stderr(text: &str) {
    if text.is_empty() {
        return;
    }
    let scrubbed = scrub_output(text);
    // A failure is ignored: there is nowhere left to report it.
    // display-sink: the one stderr writer.
    let _ = std::io::stderr().lock().write_all(scrubbed.as_bytes());
}

/// Write a data payload to stdout unchanged: the `export` document, which
/// `--materialize` fills with real credentials because that is what was asked
/// for. Not for anything a person reads as diagnostics.
pub fn write_data_stdout(payload: &[u8]) -> std::io::Result<()> {
    // display-sink: data, not display (see the module docs).
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(payload)?;
    stdout.flush()
}

/// Output that mixes text with ciphertext the run produced for a person (an
/// age-encrypted credential). [`Composed::render`] scrubs the text parts and
/// keeps every data part byte for byte, so the recipient can still decrypt
/// whatever values are registered.
#[derive(Debug, Clone, Default)]
pub struct Composed {
    parts: Vec<(bool, String)>,
}

impl Composed {
    pub fn new() -> Self {
        Self::default()
    }

    /// Text that goes through the sink.
    pub fn text(&mut self, text: impl Into<String>) -> &mut Self {
        self.parts.push((false, text.into()));
        self
    }

    /// Ciphertext, written unchanged. Only for data this process produced
    /// (never peer text): it is not scrubbed.
    pub fn data(&mut self, data: impl Into<String>) -> &mut Self {
        self.parts.push((true, data.into()));
        self
    }

    /// The text parts scrubbed, the data parts as given.
    pub fn render(&self) -> String {
        self.parts
            .iter()
            .map(|(data, part)| {
                if *data {
                    part.clone()
                } else {
                    scrub_text(part)
                }
            })
            .collect()
    }
}

/// Write a [`Composed`] message to stdout.
pub fn write_composed_stdout(message: &Composed) {
    if let Err(error) = write_data_stdout(message.render().as_bytes()) {
        panic!("failed printing to stdout: {error}");
    }
}

/// Whether stdout is an interactive terminal.
pub fn stdout_is_terminal() -> bool {
    // display-sink: a query, writes nothing.
    std::io::stdout().is_terminal()
}

/// Route panic messages through the sink: a panic payload can carry any
/// value the code was holding.
pub fn install_panic_hook() {
    // display-sink: installs the hook, which writes only scrubbed text.
    std::panic::set_hook(Box::new(|info| {
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|message| (*message).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "Box<dyn Any>".to_string());
        let location = info
            .location()
            .map(|location| format!(" at {location}"))
            .unwrap_or_default();
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let message = format!("\nthread '{name}' panicked{location}:\n{payload}\n");
        // The panic can come from inside the sink with the registry held;
        // never wait for it.
        let scrubbed = if ENABLED.load(Ordering::SeqCst) {
            match GLOBAL.try_lock() {
                Ok(registry) => Some(registry.scrub_text(&message)),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    Some(poisoned.into_inner().scrub_text(&message))
                }
                Err(std::sync::TryLockError::WouldBlock) => None,
            }
        } else {
            LOCAL
                .try_with(|local| {
                    local
                        .try_borrow()
                        .ok()
                        .map(|registry| registry.scrub_text(&message))
                })
                .ok()
                .flatten()
        };
        let text = scrubbed.unwrap_or_else(|| format!("\nthread '{name}' panicked{location}\n"));
        // display-sink: the panic hook, already scrubbed above.
        let _ = std::io::stderr().lock().write_all(text.as_bytes());
    }));
}

/// `println!` through the display sink.
#[macro_export]
macro_rules! outln {
    () => {
        $crate::display::write_stdout("\n")
    };
    ($($arg:tt)*) => {
        $crate::display::write_stdout(&::std::format!("{}\n", ::std::format_args!($($arg)*)))
    };
}

/// `print!` through the display sink.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::display::write_stdout(&::std::format!($($arg)*))
    };
}

/// `eprintln!` through the display sink.
#[macro_export]
macro_rules! eoutln {
    () => {
        $crate::display::write_stderr("\n")
    };
    ($($arg:tt)*) => {
        $crate::display::write_stderr(&::std::format!("{}\n", ::std::format_args!($($arg)*)))
    };
}

/// `eprint!` through the display sink.
#[macro_export]
macro_rules! eout {
    ($($arg:tt)*) => {
        $crate::display::write_stderr(&::std::format!($($arg)*))
    };
}

/// GitHub token prefixes, each followed by at least 16 token characters.
const GITHUB_TOKEN_PREFIXES: [&str; 6] = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];

/// Whether one of the credential shapes [`redact_credential_shapes`]
/// recognizes appears anywhere in `text`, including inside a longer word or
/// split by backslash escapes, which the display sink's word boundaries miss:
/// `field.ghp_…`, `a.eyJ….eyJ….…`, `eyJ…\.eyJ…\.…`, `x.Bearer token`.
/// A JWT or other compact JOSE value (JWS or JWE, signature or encrypted key
/// possibly empty) is recognized by its protected header, which must name
/// its `alg`, however the JSON spells it ([`embeds_compact_jose`]), so an
/// identifier such as
/// `keyJSON.user.name` is not one. For callers that exempt a string from
/// secret handling only when it carries none of these. Linear in the length
/// of `text`, allocating three copies of it and one decode buffer.
pub(crate) fn embeds_credential_shape(text: &str) -> bool {
    let flat: String = text.chars().filter(|&c| c != '\\').collect();
    let github = GITHUB_TOKEN_PREFIXES.iter().any(|prefix| {
        flat.match_indices(prefix).any(|(at, _)| {
            flat[at + prefix.len()..]
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .take(16)
                .count()
                == 16
        })
    });
    // ASCII lowercasing keeps byte offsets.
    let lower = flat.to_ascii_lowercase();
    // Authentication schemes are looked for in the text as written too: a
    // backslash the flat copy drops may be the boundary before the scheme
    // (`x\Bearer token`), and Edge keeps it in a query name.
    let written = text.to_ascii_lowercase();
    github
        || embeds_bearer_credential(&lower)
        || embeds_bearer_credential(&written)
        || embeds_basic_credential(&flat, &lower)
        || embeds_basic_credential(text, &written)
        || embeds_compact_jose(&flat)
}

/// Whether `lower` (ASCII-lowercased) holds `bearer` starting a word,
/// blanks, then a word.
fn embeds_bearer_credential(lower: &str) -> bool {
    scheme_words(lower, "bearer").any(|at| {
        let rest = &lower[at + "bearer".len()..];
        let word = rest.trim_start_matches([' ', '\t']);
        word.len() < rest.len() && word.chars().next().is_some_and(|c| !c.is_whitespace())
    })
}

/// Offsets of `scheme` in `lower` where it starts a word: at the start of the
/// text or after a character that is not an ASCII letter or digit (a space,
/// a body path `.`, a `-`), so `pallbearer` holds no `bearer`.
fn scheme_words<'a>(lower: &'a str, scheme: &'a str) -> impl Iterator<Item = usize> + 'a {
    lower
        .match_indices(scheme)
        .map(|(at, _)| at)
        .filter(move |&at| {
            lower.as_bytes()[..at]
                .last()
                .is_none_or(|c| !c.is_ascii_alphanumeric())
        })
}

/// Whether `text` holds an HTTP Basic credential: the `basic` scheme in any
/// case (`lower` is `text` ASCII-lowercased, so offsets agree), blanks, then
/// a base64 token decoding to `user-id:password` (RFC 7617 §2; the colon is
/// required, padding optional). Tokens following different `basic` words do
/// not overlap, so each character is decoded at most once.
fn embeds_basic_credential(text: &str, lower: &str) -> bool {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const STANDARD_ANY_PADDING: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    scheme_words(lower, "basic").any(|at| {
        let rest = &text[at + "basic".len()..];
        let token = rest.trim_start_matches([' ', '\t']);
        if token.len() == rest.len() {
            return false;
        }
        let token = &token[..token
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
            .unwrap_or(token.len())];
        STANDARD_ANY_PADDING
            .decode(token)
            .is_ok_and(|decoded| decoded.contains(&b':'))
    })
}

/// Whether `text` holds a compact JOSE value (a JWS or JWE, such as a JWT):
/// a run of base64url characters whose decoding names an `alg` member
/// ([`decodes_to_alg_member`]), directly followed by a `.`, with another `.`
/// somewhere after that one. Every JWS and JWE protected header must name its
/// `alg`, and the parts after it may be empty (an unsecured JWT's signature, a
/// JWE's encrypted key under direct encryption) or, in a JWS with an
/// unencoded payload (RFC 7797 §5.2), hold characters outside the base64url
/// alphabet (printable ASCII but `.`, such as `~` and `$`). This check is
/// broader than that: it requires only the delimiting dots, and accepts
/// anything else between them. The header may start anywhere in its run (`x-<jwt>`), so the run
/// is decoded at all four character alignments. One pass over the runs, which
/// do not overlap, with one reused decode buffer.
fn embeds_compact_jose(text: &str) -> bool {
    let base64url = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
    let bytes = text.as_bytes();
    let Some(last_dot) = bytes.iter().rposition(|&c| c == b'.') else {
        return false;
    };
    let mut decoded = Vec::new();
    let mut start = 0;
    while start < last_dot {
        if !base64url(bytes[start]) {
            start += 1;
            continue;
        }
        let end = start + bytes[start..].iter().take_while(|&&c| base64url(c)).count();
        if end < last_dot
            && bytes[end] == b'.'
            && decodes_to_alg_member(&text[start..end], &mut decoded)
        {
            return true;
        }
        start = end;
    }
    false
}

/// Whether some suffix of the base64url `part`, decoded, holds a JSON member
/// name equal to `alg` (`"alg"` followed by optional whitespace and `:`),
/// letters written plainly or as `\uXXXX` escapes, as RFC 8259 allows and
/// RFC 7515 compares them. Decodes `part` from each of its first four
/// characters, which covers every suffix's byte alignment.
fn decodes_to_alg_member(part: &str, decoded: &mut Vec<u8>) -> bool {
    let sextet = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        _ => 63,
    };
    (0..4.min(part.len())).any(|offset| {
        decoded.clear();
        let (mut bits, mut width) = (0u32, 0u32);
        for &c in &part.as_bytes()[offset..] {
            bits = (bits << 6) | u32::from(sextet(c));
            width += 6;
            if width >= 8 {
                width -= 8;
                decoded.push((bits >> width) as u8);
                bits &= (1 << width) - 1;
            }
        }
        names_alg_member(decoded)
    })
}

/// Whether `json` holds the member name `alg` (see [`decodes_to_alg_member`]).
/// Each attempt starts at a `"` and reads a bounded token, then the
/// whitespace before `:`, which no other attempt reads again.
fn names_alg_member(json: &[u8]) -> bool {
    let letter = |at: usize, expected: u8| -> Option<usize> {
        match json.get(at..)? {
            [c, ..] if *c == expected => Some(at + 1),
            [b'\\', b'u', hex @ ..] if hex.len() >= 4 => {
                let digits = std::str::from_utf8(&hex[..4]).ok()?;
                (u32::from_str_radix(digits, 16).ok()? == u32::from(expected)).then_some(at + 6)
            }
            _ => None,
        }
    };
    json.iter().enumerate().any(|(quote, &c)| {
        c == b'"'
            && b"alg"
                .iter()
                .try_fold(quote + 1, |at, &expected| letter(at, expected))
                .filter(|&at| json.get(at) == Some(&b'"'))
                .is_some_and(|at| {
                    json[at + 1..]
                        .iter()
                        .find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
                        == Some(&b':')
                })
    })
}

/// Replace credential-shaped words with [`REDACTION`]: the word after a
/// `Bearer` scheme, a JWT (`eyJ…` in three dot-separated parts, which is what
/// the admin client sends), and a GitHub token by its documented prefix.
/// These are caught by shape as a backstop to the registered values.
///
/// One streaming pass: besides the output, it keeps only the bounds of the
/// previous word and whether the gap after it was blank, so memory does not
/// grow with the number of words.
pub fn redact_credential_shapes(text: &str) -> String {
    // Not `=`: it would join `token=<JWT>` into one word that no longer starts
    // with the JWT. Base64url JWTs and GitHub tokens never contain it.
    fn is_word_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/')
    }
    fn is_credential_shaped(word: &str) -> bool {
        let jwt =
            word.starts_with("eyJ") && word.split('.').filter(|part| !part.is_empty()).count() == 3;
        let github = GITHUB_TOKEN_PREFIXES
            .iter()
            .any(|prefix| word.starts_with(prefix) && word.len() >= prefix.len() + 16);
        jwt || github
    }
    fn run_end(text: &str, start: usize, word: bool) -> usize {
        text[start..]
            .char_indices()
            .find(|&(_, c)| is_word_char(c) != word)
            .map_or(text.len(), |(offset, _)| start + offset)
    }

    let mut out = String::with_capacity(text.len());
    let mut previous_word: Option<(usize, usize)> = None;
    let mut blank_gap = false;
    let mut position = 0;
    while let Some(c) = text[position..].chars().next() {
        if is_word_char(c) {
            let end = run_end(text, position, true);
            let segment = &text[position..end];
            let after_bearer = blank_gap
                && previous_word
                    .is_some_and(|(start, end)| text[start..end].eq_ignore_ascii_case("bearer"));
            if after_bearer || is_credential_shaped(segment) {
                out.push_str(REDACTION);
            } else {
                out.push_str(segment);
            }
            previous_word = Some((position, end));
            blank_gap = false;
            position = end;
        } else {
            let end = run_end(text, position, false);
            let segment = &text[position..end];
            blank_gap = segment.chars().all(|c| c == ' ' || c == '\t');
            out.push_str(segment);
            position = end;
        }
    }
    out
}

/// Re-encode every string literal of a JSON document through `scrub`,
/// leaving structure, key order and formatting alone. A literal `scrub`
/// returns unchanged is kept byte for byte.
///
/// A property name in this crate's snake_case schema form (`namespace`,
/// `diff_count`) is the report contract and is never rewritten, even when
/// it happens to equal a registered value. Any other property name (a label
/// key, a header name, a resource id used as a map key) is data and is
/// scrubbed like a value.
fn rewrite_json_strings(text: &str, scrub: impl Fn(&str) -> String) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'"' {
            at += 1;
            continue;
        }
        let start = at;
        at += 1;
        while at < bytes.len() && bytes[at] != b'"' {
            at += if bytes[at] == b'\\' { 2 } else { 1 };
        }
        let end = (at + 1).min(bytes.len());
        let literal = &text[start..end];
        out.push_str(&text[copied..start]);
        let is_key = text[end..].trim_start().starts_with(':');
        let schema_key =
            is_key && is_schema_key(&literal[1..literal.len().saturating_sub(1).max(1)]);
        if schema_key {
            out.push_str(literal);
            copied = end;
            at = end;
            continue;
        }
        match serde_json::from_str::<String>(literal) {
            Ok(value) => {
                let scrubbed = scrub(&value);
                if scrubbed == value {
                    out.push_str(literal);
                } else {
                    out.push_str(
                        &serde_json::to_string(&scrubbed)
                            .unwrap_or_else(|_| format!("\"{DISPLAY_WITHHELD}\"")),
                    );
                }
            }
            Err(_) => out.push_str(&format!("\"{DISPLAY_WITHHELD}\"")),
        }
        copied = end;
        at = end;
    }
    out.push_str(&text[copied..]);
    out
}

/// A property name in the crate's own schema form: lowercase ASCII, digits
/// and underscores, starting with a letter.
fn is_schema_key(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Run `check` over each spelling of `bytes` a peer's re-encoding would
/// hide a value behind, decoded: backslash escapes, percent-encoding, HTML
/// character references and doubled single quotes, each alone and each
/// followed by another (a Markdown comment escapes `_` with a backslash and
/// `.` as `&#46;`). Views are built one at a time and dropped, and the walk
/// stops at the first `true`, so memory stays at two copies of `bytes`.
fn any_decoded_view(bytes: &[u8], mut check: impl FnMut(&[u8]) -> bool) -> bool {
    for decode in DECODERS {
        let Some(once) = decode(bytes).filter(|once| once.as_slice() != bytes) else {
            continue;
        };
        if check(&once) {
            return true;
        }
        for decode_again in DECODERS {
            if let Some(twice) = decode_again(&once).filter(|twice| *twice != once) {
                if check(&twice) {
                    return true;
                }
            }
        }
    }
    false
}

type Decoder = fn(&[u8]) -> Option<Vec<u8>>;

/// The decoders [`any_decoded_view`] applies; each returns `None` when the
/// input has nothing for it to decode.
const DECODERS: [Decoder; 5] = [
    |bytes| bytes.contains(&b'\\').then(|| unescape_backslashes(bytes)),
    |bytes| bytes.contains(&b'%').then(|| percent_decode(bytes)),
    |bytes| bytes.contains(&b'&').then(|| html_unescape(bytes)),
    // A sanitizer's U+FFFD, inserted or substituted, dropped: what is left
    // around it must not spell a secret either.
    |bytes| {
        contains_bytes(bytes, "\u{fffd}".as_bytes()).then(|| {
            String::from_utf8_lossy(bytes)
                .replace('\u{fffd}', "")
                .into_bytes()
        })
    },
    |bytes| {
        bytes.windows(2).any(|pair| pair == b"''").then(|| {
            String::from_utf8_lossy(bytes)
                .replace("''", "'")
                .into_bytes()
        })
    },
];

fn hex_value(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

fn push_char(out: &mut Vec<u8>, code: u32) -> bool {
    match char::from_u32(code) {
        Some(character) => {
            let mut buffer = [0u8; 4];
            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            true
        }
        None => false,
    }
}

/// Decode JSON, YAML double-quoted and Rust escapes. Anything unrecognized is
/// kept as written.
fn unescape_backslashes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'\\' || at + 1 >= bytes.len() {
            out.push(bytes[at]);
            at += 1;
            continue;
        }
        let kind = bytes[at + 1];
        let simple = match kind {
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'0' => Some(0),
            b'b' => Some(8),
            b'f' => Some(12),
            b'v' => Some(11),
            b'e' => Some(27),
            // Any other escaped ASCII punctuation is the character itself
            // (JSON's `\/`, Markdown's `\_`, a shell's `\#`).
            other if other.is_ascii_punctuation() || other == b' ' => Some(other),
            _ => None,
        };
        if let Some(byte) = simple {
            out.push(byte);
            at += 2;
            continue;
        }
        match kind {
            b'x' => {
                if let Some(byte) = bytes.get(at + 2..at + 4).and_then(hex_value) {
                    out.push(byte as u8);
                    at += 4;
                    continue;
                }
            }
            b'u' if bytes.get(at + 2) == Some(&b'{') => {
                if let Some(close) = bytes[at + 3..].iter().position(|&b| b == b'}') {
                    if let Some(code) = hex_value(&bytes[at + 3..at + 3 + close]) {
                        if push_char(&mut out, code) {
                            at += 4 + close;
                            continue;
                        }
                    }
                }
            }
            b'u' => {
                if let Some(high) = bytes.get(at + 2..at + 6).and_then(hex_value) {
                    if (0xD800..0xDC00).contains(&high)
                        && bytes.get(at + 6) == Some(&b'\\')
                        && bytes.get(at + 7) == Some(&b'u')
                    {
                        if let Some(low) = bytes.get(at + 8..at + 12).and_then(hex_value) {
                            if (0xDC00..0xE000).contains(&low) {
                                let code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                                if push_char(&mut out, code) {
                                    at += 12;
                                    continue;
                                }
                            }
                        }
                    }
                    if push_char(&mut out, high) {
                        at += 6;
                        continue;
                    }
                }
            }
            b'U' => {
                if let Some(code) = bytes.get(at + 2..at + 10).and_then(hex_value) {
                    if push_char(&mut out, code) {
                        at += 10;
                        continue;
                    }
                }
            }
            _ => {}
        }
        out.push(bytes[at]);
        at += 1;
    }
    out
}

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            if let Some(byte) = bytes.get(at + 1..at + 3).and_then(hex_value) {
                out.push(byte as u8);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    out
}

/// HTML named references for the characters [`is_reencoding_hazard`] cares
/// about and the ASCII punctuation an encoder might spell by name.
const HTML_NAMED: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("nbsp", '\u{a0}'),
    ("num", '#'),
    ("colon", ':'),
    ("bsol", '\\'),
    ("sol", '/'),
    ("NewLine", '\n'),
    ("Tab", '\t'),
    ("excl", '!'),
    ("dollar", '$'),
    ("percnt", '%'),
    ("lpar", '('),
    ("rpar", ')'),
    ("ast", '*'),
    ("plus", '+'),
    ("comma", ','),
    ("period", '.'),
    ("semi", ';'),
    ("equals", '='),
    ("quest", '?'),
    ("commat", '@'),
    ("lsqb", '['),
    ("lbrack", '['),
    ("rsqb", ']'),
    ("rbrack", ']'),
    ("Hat", '^'),
    ("lowbar", '_'),
    ("grave", '`'),
    ("lcub", '{'),
    ("lbrace", '{'),
    ("verbar", '|'),
    ("vert", '|'),
    ("rcub", '}'),
    ("rbrace", '}'),
];

fn html_unescape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'&' {
            if let Some(length) = bytes[at + 1..]
                .iter()
                .take(12)
                .position(|&byte| byte == b';')
            {
                let Ok(reference) = std::str::from_utf8(&bytes[at + 1..at + 1 + length]) else {
                    out.push(bytes[at]);
                    at += 1;
                    continue;
                };
                let code = if let Some(hex) = reference
                    .strip_prefix("#x")
                    .or_else(|| reference.strip_prefix("#X"))
                {
                    hex_value(hex.as_bytes())
                } else if let Some(decimal) = reference.strip_prefix('#') {
                    decimal.parse::<u32>().ok()
                } else {
                    HTML_NAMED
                        .iter()
                        .find(|(name, _)| *name == reference)
                        .map(|(_, character)| *character as u32)
                };
                if let Some(code) = code {
                    if push_char(&mut out, code) {
                        at += length + 2;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enable() {
        enable_display_scrubbing_on_this_thread();
    }

    #[test]
    fn embedded_credential_shapes_are_found_anywhere_in_a_name() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        const JWT: &str = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJvcGFxdWUtMDgwMSJ9.c3ludGhldGlj";
        const GITHUB: &str = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
        // A protected header with leading JSON whitespace and another key
        // first (its encoding has no `eyJ`), an unsecured JWT with an empty
        // signature, and a compact JWE under direct encryption (empty
        // encrypted key).
        let spaced = URL_SAFE_NO_PAD.encode("\n {\"typ\":\"JWT\", \"alg\":\"HS256\"}");
        assert!(!spaced.contains("eyJ"), "{spaced}");
        let spaced_jws = format!("{spaced}.eyJzdWIiOiJ4In0.c2ln");
        let unsecured = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.".to_string();
        let jwe_header = URL_SAFE_NO_PAD.encode("{\"enc\":\"A128GCM\",\"alg\":\"dir\"}");
        let jwe = format!("{jwe_header}..aXY.Y2lwaGVy.dGFn");
        // The `alg` member name written with JSON escapes, so its encoding
        // carries no literal `"alg"`.
        let escaped = URL_SAFE_NO_PAD.encode("{\"\\u0061l\\u0067\":\"none\"}");
        let escaped_jwt = format!("{escaped}.eyJzdWIiOiJ4In0.");
        // A JWS with an unencoded payload (RFC 7797 §5.2): the payload holds
        // printable characters outside base64url, such as `$`, `~` and a
        // space.
        let unencoded_header =
            URL_SAFE_NO_PAD.encode("{\"alg\":\"HS256\",\"b64\":false,\"crit\":[\"b64\"]}");
        let unencoded = format!("{unencoded_header}.$0~2 opaque.c2ln");
        for text in [
            JWT.to_string(),
            format!("user.{JWT}"),
            format!("x-{JWT}"),
            JWT.replace('.', "\\."),
            format!("auth.{}", JWT.replace('.', "\\.")),
            spaced_jws.clone(),
            format!("user.{spaced_jws}"),
            unsecured,
            jwe.clone(),
            format!("auth.{jwe}"),
            escaped_jwt.clone(),
            format!("x-{escaped_jwt}"),
            unencoded.clone(),
            format!("user.{unencoded}"),
            format!("{unencoded_header}.~.c2ln"),
            GITHUB.to_string(),
            format!("user.{GITHUB}"),
            "Bearer opaque".to_string(),
            "user.bearer\topaque".to_string(),
            // HTTP Basic `user:pass` and `user:password`, padded or not, in
            // any case, behind a prefix or split by a body path escape.
            "Basic dXNlcjpwYXNz".to_string(),
            "user.basic\tdXNlcjpwYXNz".to_string(),
            "x.BASIC  dXNlcjpwYXNzd29yZA==".to_string(),
            "auth.Basic dXNlcjpwYXNzd29yZA".to_string(),
            "auth.Basic dXNlcjpw\\YXNz".to_string(),
            "x-Bearer opaque".to_string(),
            // A backslash before the scheme is its boundary, in a query name
            // and before an ordinary character in a body path.
            "x\\Bearer opaque".to_string(),
            "x\\Basic dXNlcjpwYXNz".to_string(),
            "user.x\\Bearer opaque".to_string(),
        ] {
            assert!(embeds_credential_shape(&text), "{text}");
        }
        for text in [
            "keyJSON.user.name",
            "eyJSON.user.name",
            "eyJhbGciOiJub25lIn0",
            "eyJhbGciOiJub25lIn0.only-one-more",
            "x-frame-options",
            "ghp_short",
            "bearer",
            "bearer.token",
            "person.first name",
            "basic_auth",
            "x-basic-auth",
            "Basic realm",
            "basic dXNlcg",
            "basic",
            // The scheme inside a word is not one.
            "pallbearer name",
            "attendees.pallbearer name",
            "xbasic dXNlcjpwYXNz",
        ] {
            assert!(!embeds_credential_shape(text), "{text}");
        }
        // Linear and allocation-free in the input's shape: a long part, a
        // long run of parts, and both together.
        let long = "eyJ".repeat(1 << 20);
        assert!(!embeds_credential_shape(&long));
        assert!(!embeds_credential_shape(&format!("{long}.a.b")));
        // A header deep inside a long part is still decoded and found.
        let header = URL_SAFE_NO_PAD.encode("{\"alg\":\"none\"}");
        assert!(embeds_credential_shape(&format!("{long}{header}.a.b")));
        assert!(embeds_credential_shape(&format!("{long}{header}.~ $.b")));
        assert!(!embeds_credential_shape(&format!("{header}.only-one-more")));
        assert!(!embeds_credential_shape(&"eyJ~.".repeat(1 << 19)));
        assert!(!embeds_credential_shape(&"basic ".repeat(1 << 20)));
        assert!(!embeds_credential_shape(&format!(
            "basic {}",
            "A".repeat(1 << 20)
        )));
        let parts = "a.".repeat(1 << 20);
        assert!(!embeds_credential_shape(&parts));
        assert!(embeds_credential_shape(&format!("{parts}{header}.{parts}")));
    }

    #[test]
    fn registered_values_and_their_encodings_are_redacted() {
        enable();
        const SECRET: &str = "zq7-sink-canary-value-5d1c";
        register_values("test", [SECRET]).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(SECRET);
        let text = format!("plain {SECRET}\nbase64 {encoded}\nquoted '{SECRET}'\n");
        assert_eq!(
            scrub_text(&text),
            "plain [REDACTED]\nbase64 [REDACTED]\nquoted '[REDACTED]'\n"
        );
    }

    /// A peer field is processed and shown only up to a bounded excerpt.
    #[test]
    fn peer_text_memory_is_bounded() {
        let field = r"\%&'' ".repeat(10 * 1024 * 1024);
        let (shown, peak) = crate::alloc_meter::peak_bytes(|| peer_text(&field));
        assert!(shown.ends_with("[truncated]"), "{}", shown.len());
        assert!(peak <= 2 * 1024 * 1024, "peer_text peaked at {peak} bytes");
    }

    /// A secret too short to find in output is refused, naming where it
    /// came from and never the value.
    #[test]
    fn short_secrets_are_refused_by_source() {
        enable();
        register_values("GITHUB_TOKEN", [""]).unwrap();
        let error = register_values("GITHUB_TOKEN", ["s3cr3t!"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("GITHUB_TOKEN"), "{error}");
        assert!(error.contains("8 bytes"), "{error}");
        assert!(!error.contains("s3cr3t"), "{error}");
        assert!(register_values("GITHUB_TOKEN", ["long-enough-value"]).is_err());
        assert!(registration_result().is_err());
    }

    fn live_config(secret: &str) -> GatewayConfig {
        serde_json::from_value(serde_json::json!({
            "consumers": [{"id": "consumer", "namespace": "ferrum", "username": "client",
                "credentials": {"keyauth": [{"key": secret}],
                    "basicauth": [{"username": "x", "password": secret}],
                    "mtls_auth": [{"identity": "x"}]}}],
            "plugin_configs": [{"id": "plugin", "namespace": "ferrum", "plugin_name": "otel_tracing", "scope": "global",
                "config": {"authorization": secret}}],
            "upstreams": [{"id": "upstream", "namespace": "ferrum", "targets": [],
                "service_discovery": {"provider": "consul", "consul": {
                    "address": "https://consul.example", "service_name": "service", "token": secret}}}]
        })).unwrap()
    }

    /// A short credential, schema-declared plugin secret (a field that only
    /// ever holds a credential, such as `otel_tracing` `authorization`; an
    /// arbitrary header map is an operator value and never refuses) or
    /// discovery secret refuses the run, naming the resource and field path
    /// but never the value. An empty one has nothing to protect and is
    /// skipped.
    #[test]
    fn live_admission_refuses_short_leaves_without_registering_them() {
        enable();
        for length in 0..MIN_SCRUB_LENGTH {
            for (kind, location) in [
                (
                    "consumer",
                    "Consumer ferrum/consumer credentials.basicauth[0].password",
                ),
                ("plugin", "PluginConfig ferrum/plugin config.authorization"),
                (
                    "discovery",
                    "Upstream ferrum/upstream service_discovery.consul.token",
                ),
            ] {
                LOCAL.with(|local| *local.borrow_mut() = Registry::default());
                let value = "Q7!x9z?"[..length].to_string();
                let mut config = live_config(&value);
                if kind != "consumer" {
                    config.consumers.clear();
                }
                if kind != "plugin" {
                    config.plugin_configs.clear();
                }
                if kind != "discovery" {
                    config.upstreams.clear();
                }
                let result = crate::http_client::BackupSnapshot::from_body(
                    &serde_json::to_string(&config).unwrap(),
                );
                LOCAL.with(|local| {
                    let registry = local.borrow();
                    assert!(registry.entries.is_empty());
                    assert!(registry.needles.is_empty());
                });
                if value.is_empty() {
                    result.unwrap();
                    registration_result().unwrap();
                    continue;
                }
                let error = result.unwrap_err().to_string();
                assert!(
                    error.contains(&format!(
                        "a live gateway credential at {location} holds a secret shorter than 8 bytes"
                    )),
                    "{error}"
                );
                assert!(!error.contains(&value), "{error}");
                assert!(registration_result().is_err());
                assert!(!scrub_text("failed peer response").contains("peer response"));
            }
        }
    }

    /// Review of #608: a refusal's location comes from the peer and is never
    /// scrubbed again once the refusal is set. When one Consumer's id
    /// repeats another's credential from the same, not yet admitted, batch,
    /// the location is withheld rather than shown.
    #[test]
    fn refusal_locations_never_repeat_a_credential_of_the_refused_batch() {
        enable();
        const CREDENTIAL: &str = "Q7-mirrored-secret-8f2d-zz41";
        let fragment = &CREDENTIAL[3..15];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(CREDENTIAL);
        let snapshot = |id: &str| {
            serde_json::json!({
                "consumers": [
                    {"id": id, "namespace": "ferrum", "username": "short-holder",
                        "credentials": {"keyauth": [{"key": "Q7!x9"}]}},
                    {"id": "holder", "namespace": "ferrum", "username": "long-holder",
                        "credentials": {"keyauth": [{"key": CREDENTIAL}]}}
                ]
            })
            .to_string()
        };
        for id in [
            CREDENTIAL.to_string(),
            format!("team-{fragment}"),
            encoded.clone(),
        ] {
            LOCAL.with(|local| *local.borrow_mut() = Registry::default());
            let error = crate::http_client::BackupSnapshot::from_body(&snapshot(&id))
                .unwrap_err()
                .to_string();
            assert!(error.contains("shorter than 8 bytes"), "{error}");
            assert!(error.contains(WITHHELD_LOCATION), "{error}");
            // The refusal replaces every later display, unscrubbed.
            let shown = scrub_text("later diagnostic");
            for leaked in [CREDENTIAL, fragment, encoded.as_str(), id.as_str()] {
                assert!(!error.contains(leaked), "{leaked} shown: {error}");
                assert!(!shown.contains(leaked), "{leaked} shown: {shown}");
            }
            LOCAL.with(|local| assert!(local.borrow().entries.is_empty()));
        }
        // A location that repeats nothing is still named.
        LOCAL.with(|local| *local.borrow_mut() = Registry::default());
        let error = crate::http_client::BackupSnapshot::from_body(&snapshot("plain-consumer"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("at Consumer ferrum/plain-consumer credentials.keyauth[0].key"),
            "{error}"
        );
    }

    /// Review of #608, round 2: a credential shorter than eight bytes is
    /// compared in every spelling, so an id carrying it encoded is withheld;
    /// and beside a value too large to spell, every location is withheld.
    #[test]
    fn refusal_locations_never_repeat_an_encoded_short_or_oversized_credential() {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        enable();
        const SHORT: &str = "Q7!x9";
        let oversized = "Q7-secret".repeat(128 * 1024);
        assert!(worst_case_cost(oversized.len()) > REGISTRATION_BUDGET);
        let fragment = STANDARD.encode(&oversized.as_bytes()[9..33]);
        let consumer = |id: &str, key: &str| {
            serde_json::json!({"id": id, "namespace": "ferrum", "username": id,
                "credentials": {"keyauth": [{"key": key}]}})
        };
        let refuse = |consumers: Vec<serde_json::Value>| {
            LOCAL.with(|local| *local.borrow_mut() = Registry::default());
            let body = serde_json::json!({ "consumers": consumers }).to_string();
            crate::http_client::BackupSnapshot::from_body(&body)
                .unwrap_err()
                .to_string()
        };
        // (id, the short key it encodes, the batch's other consumer)
        let cases = vec![
            (STANDARD.encode(SHORT), SHORT, None),
            (URL_SAFE_NO_PAD.encode(SHORT), SHORT, None),
            (hex::encode(SHORT), SHORT, None),
            (hex::encode("k?z"), "k?z", None),
            (hex::encode_upper("k?z"), "k?z", None),
            // Mixed-case hex decodes to the same bytes.
            ("6b3F7a".to_string(), "k?z", None),
            (percent_encoded(SHORT), SHORT, None),
            (
                fragment,
                SHORT,
                Some(consumer("holder", oversized.as_str())),
            ),
        ];
        assert_eq!(cases[0].0, "UTcheDk=");
        assert_eq!(cases[4].0, "6B3F7A");
        for (id, key, other) in cases {
            let error = refuse(
                [Some(consumer(id.as_str(), key)), other]
                    .into_iter()
                    .flatten()
                    .collect(),
            );
            assert!(error.contains("shorter than 8 bytes"), "{error}");
            assert!(error.contains(WITHHELD_LOCATION), "{error}");
            // The sticky refusal, returned again and shown in place of
            // every later display.
            let sticky = registration_result().unwrap_err().to_string();
            let shown = scrub_text("later diagnostic");
            for text in [&error, &sticky, &shown] {
                assert!(!text.contains(id.as_str()), "{id} shown: {text}");
                assert!(!text.contains(key), "{text}");
            }
            LOCAL.with(|local| assert!(local.borrow().entries.is_empty()));
        }
        // A location that repeats nothing is still named.
        let error = refuse(vec![consumer("plain-consumer", SHORT)]);
        assert!(
            error.contains("at Consumer ferrum/plain-consumer credentials.keyauth[0].key"),
            "{error}"
        );
    }

    /// Review of #608: staging for a batch grows one admitted value at a
    /// time, never sized by the candidate count, so a batch of a million
    /// small values is refused on the budget without first allocating
    /// bookkeeping for all of them.
    #[test]
    fn a_huge_batch_is_refused_before_its_staging_outgrows_the_budget() {
        // What staging holds per value is covered by the overhead each
        // value is charged, and every value is charged at least that.
        assert!(
            std::mem::size_of::<(&str, Entry)>() + 2 * std::mem::size_of::<&str>()
                <= ENTRY_OVERHEAD_BYTES
        );
        assert!(worst_case_cost(MIN_SCRUB_LENGTH) >= ENTRY_OVERHEAD_BYTES);
        assert_eq!(
            staging_limit(REGISTRATION_BUDGET),
            REGISTRATION_BUDGET / ENTRY_OVERHEAD_BYTES
        );

        let candidates: Vec<Candidate> = (0..1_000_000u32)
            .map(|index| Candidate::bare(format!("Q7v{index:07}")))
            .collect();
        let mut registry = Registry {
            used: REGISTRATION_BUDGET - 256 * 1024,
            ..Registry::default()
        };
        let (result, peak) =
            crate::alloc_meter::peak_bytes(|| registry.register("test", &candidates, None));
        let error = result.unwrap_err().to_string();
        assert!(error.contains("registration budget exceeded"), "{error}");
        // Sized by the candidate count, the staging alone would hold over
        // 70 MiB here.
        assert!(peak <= 2 * 1024 * 1024, "staging peaked at {peak} bytes");
        assert!(registry.entries.is_empty());
        assert_eq!(registry.used, REGISTRATION_BUDGET - 256 * 1024);
    }

    /// Leaves only the key-name heuristics flag (a builtin's `*key` field or
    /// header map, a custom plugin's secret-looking field) may be ordinary
    /// settings, such as a header name: too short to protect, they are not
    /// registered and never refuse the run. Long ones are still protected.
    #[test]
    fn short_heuristic_plugin_leaves_are_not_registered_and_do_not_refuse() {
        enable();
        const LONG: &str = "Q7-heuristic-long-value-31c5";
        let config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "plugin_configs": [
                {"id": "transform", "namespace": "ferrum", "plugin_name": "request_transformer",
                    "scope": "global",
                    "config": {"key": "X-Env", "extra_headers": {"x-tier": "gold"},
                        "api_key": LONG, "routing_key": ""}},
                {"id": "custom", "namespace": "ferrum", "plugin_name": "zq7_custom_plugin",
                    "scope": "global", "config": {"secret": "abc"}},
                {"id": "kafka", "namespace": "ferrum", "plugin_name": "kafka_logging",
                    "scope": "global",
                    "config": {"producer_config": {"security.protocol": "SSL"}}}
            ]
        }))
        .unwrap();
        crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
            .unwrap();
        registration_result().unwrap();
        for short in ["X-Env", "gold", "abc", "SSL"] {
            assert_eq!(
                scrub_text(&format!("header {short}")),
                format!("header {short}")
            );
        }
        assert_eq!(scrub_text(LONG), REDACTION);
        LOCAL.with(|local| assert_eq!(local.borrow().entries.len(), 1));

        // A Kafka producer property named like a credential is declared, and
        // a short one still refuses, by resource and field path.
        LOCAL.with(|local| *local.borrow_mut() = Registry::default());
        let config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "plugin_configs": [{"id": "kafka", "namespace": "ferrum",
                "plugin_name": "kafka_logging", "scope": "global",
                "config": {"producer_config": {"sasl.password": "pw-q7"}}}]
        }))
        .unwrap();
        let error =
            crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("PluginConfig ferrum/kafka config.producer_config.sasl.password"),
            "{error}"
        );
        assert!(!error.contains("pw-q7"), "{error}");
    }

    /// Ferrum Edge v0.9.19 redacts operator-chosen plugin values (a
    /// `request_transformer` rule value, a `response_mock` match condition).
    /// They are protected when long enough, but a short one is an ordinary
    /// setting and does not refuse the run. A declared shared secret such as
    /// a `waf` `header_present` value still does.
    #[test]
    fn short_operator_plugin_values_do_not_refuse_but_declared_secrets_do() {
        enable();
        const LONG: &str = "Q7-transform-long-value-8e21";
        let config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "plugin_configs": [
                {"id": "transform", "namespace": "ferrum", "plugin_name": "request_transformer",
                    "scope": "global",
                    "config": {"rules": [
                        {"operation": "add", "target": "header", "value": "1"},
                        {"operation": "add", "target": "header", "value": LONG}
                    ]}},
                {"id": "mock", "namespace": "ferrum", "plugin_name": "response_mock",
                    "scope": "global",
                    "config": {"rules": [{"match": {"query_params": {"page": "2"}}}]}}
            ]
        }))
        .unwrap();
        crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
            .unwrap();
        registration_result().unwrap();
        assert_eq!(scrub_text("value 1 page 2"), "value 1 page 2");
        assert_eq!(scrub_text(LONG), REDACTION);

        LOCAL.with(|local| *local.borrow_mut() = Registry::default());
        let config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "plugin_configs": [{"id": "waf", "namespace": "ferrum", "plugin_name": "waf",
                "scope": "global",
                "config": {"global_exemptions": {"header_present": {"x-hop": "pw-q7"}}}}]
        }))
        .unwrap();
        let error =
            crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("PluginConfig ferrum/waf config.global_exemptions.header_present.x-hop"),
            "{error}"
        );
        assert!(!error.contains("pw-q7"), "{error}");
    }

    #[test]
    fn live_admission_refuses_a_formatter_spelling_too_short_to_protect() {
        enable();
        let value = "Q7\r\nx9yz";
        assert_eq!(value.len(), MIN_SCRUB_LENGTH);
        let result = crate::http_client::BackupSnapshot::from_body(
            &serde_json::to_string(&live_config(value)).unwrap(),
        );
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("review-formatted spelling shorter than 8 bytes"),
            "{error}"
        );
        assert!(!error.contains("Q7"));
        LOCAL.with(|local| assert!(local.borrow().entries.is_empty()));
    }

    #[test]
    fn live_admission_registers_placeholder_shaped_leaves_and_keeps_identity_exemptions() {
        enable();
        const VALUE: &str = "${gh-env-secret:alloc=require}";
        let config = live_config(VALUE);
        // The manifest collector must retain its placeholder policy.
        assert!(crate::secrets::SecretScrubber::from_gateway_config(&config).is_empty());
        crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
            .unwrap();
        assert_eq!(scrub_text(VALUE), REDACTION);
        assert_eq!(
            scrub_text(&base64::engine::general_purpose::STANDARD.encode(VALUE)),
            REDACTION
        );
        assert_eq!(scrub_text("x"), "x");
    }

    #[test]
    fn repeated_live_reads_and_cross_source_registrations_share_one_budget() {
        enable();
        let config = live_config("Q7-live-deduplicated-key");
        let body = serde_json::to_string(&config).unwrap();
        crate::http_client::BackupSnapshot::from_body(&body).unwrap();
        let used = LOCAL.with(|local| local.borrow().used);
        for _ in 0..32 {
            crate::http_client::BackupSnapshot::from_body(&body).unwrap();
            register_sent_token("Q7-live-deduplicated-key").unwrap();
            crate::secrets::resolve_secrets_with_mode_and_options(
                &mut config.clone(),
                &Default::default(),
                crate::config::GatewayMode::Api,
                Default::default(),
            )
            .unwrap();
            let headers = std::collections::BTreeMap::from([(
                "X-Key".to_string(),
                crate::verify::HeaderValue::slot("slot"),
            )]);
            crate::verify::resolve_headers(
                &headers,
                &std::collections::BTreeMap::from([(
                    "slot".to_string(),
                    "Q7-live-deduplicated-key".to_string(),
                )]),
            )
            .unwrap();
        }
        LOCAL.with(|local| {
            let registry = local.borrow();
            assert_eq!(registry.entries.len(), 1);
            assert_eq!(registry.used, used);
        });
        assert_eq!(scrub_text("Q7-live-deduplicated-key"), REDACTION);
    }

    /// Deterministic, incompressible test text: `length` base62 characters.
    fn noise(seed: u64, length: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ALPHABET[(state % 62) as usize] as char
            })
            .collect()
    }

    #[test]
    fn cumulative_budget_refuses_the_next_source_instead_of_dropping_it() {
        enable();
        // Unique 16 KiB values through every source, until one is refused.
        let mut admitted = 0usize;
        let error = loop {
            assert!(admitted < 1000, "the budget never ran out");
            let value = format!("Q7-budget-{admitted}-{}", noise(admitted as u64, 16 * 1024));
            let result: Result<(), String> = match admitted % 3 {
                0 => crate::http_client::BackupSnapshot::from_body(
                    &serde_json::to_string(&live_config(&value)).unwrap(),
                )
                .map(|_| ())
                .map_err(|error| error.to_string()),
                1 => crate::secrets::resolve_secrets_with_mode_and_options(
                    &mut live_config(&value),
                    &Default::default(),
                    crate::config::GatewayMode::Api,
                    Default::default(),
                )
                .map(|_| ())
                .map_err(|error| error.to_string()),
                _ => {
                    let headers = std::collections::BTreeMap::from([(
                        "X-Key".to_string(),
                        crate::verify::HeaderValue::slot("slot"),
                    )]);
                    crate::verify::resolve_headers(
                        &headers,
                        &std::collections::BTreeMap::from([("slot".to_string(), value)]),
                    )
                    .map(|_| ())
                    .map_err(|errors| errors.join("; "))
                }
            };
            match result {
                Ok(()) => admitted += 1,
                Err(error) => break error,
            }
        };
        assert!(error.contains("registration budget exceeded"), "{error}");
        assert!(!error.contains("Q7-budget"), "{error}");
        // Charged what their indexes hold, not a flat 1 KiB per input byte
        // (which admitted three of these).
        assert!(admitted >= 16, "only {admitted} values fit");
        let error = register_sent_token("Q7-overflow-token")
            .unwrap_err()
            .to_string();
        assert!(error.contains("registration budget exceeded"), "{error}");
        assert!(!error.contains("overflow-token"));
        assert!(registration_result().is_err());
        assert!(register_values("another source", ["Q7-another-key"]).is_err());
        assert_eq!(scrub_text("unregistered private peer data"), BUDGET_REFUSAL);
        LOCAL.with(|local| {
            let registry = local.borrow();
            assert!(registry.used <= REGISTRATION_BUDGET, "{}", registry.used);
            assert_eq!(registry.entries.len(), admitted);
        });
    }

    /// Issue #605: an ordinary run registers thousands of live credentials
    /// and, even if every request minted its own token, over a thousand
    /// real-size admin JWTs. All of it fits, and all of it stays protected.
    #[test]
    fn real_size_tokens_and_thousands_of_live_credentials_fit_the_budget() {
        enable();
        let consumers: Vec<serde_json::Value> = (0..2500u64)
            .map(|n| {
                serde_json::json!({
                    "id": format!("consumer-{n}"), "namespace": "ferrum",
                    "username": format!("client-{n}"),
                    "credentials": {"keyauth": [{"key": noise(n + 1, 43)}]}
                })
            })
            .collect();
        let config: GatewayConfig =
            serde_json::from_value(serde_json::json!({ "consumers": consumers })).unwrap();
        crate::http_client::BackupSnapshot::from_body(&serde_json::to_string(&config).unwrap())
            .unwrap();
        let options = crate::jwt::JwtOptions {
            audience: Some("ferrum-admin-api".to_string()),
            ..Default::default()
        }
        .with_namespaces(["ferrum", "team-alpha", "team-beta"]);
        let mut tokens = Vec::new();
        for _ in 0..1200 {
            let now = crate::timestamp::Timestamp::now().unix_seconds();
            let token = crate::jwt::mint_jwt_at("test-secret-must-be-32-chars-long", &options, now)
                .unwrap()
                .token;
            assert!(token.len() >= 284, "{}", token.len());
            register_sent_token(&token).unwrap();
            tokens.push(token);
        }
        registration_result().unwrap();
        for token in [&tokens[0], &tokens[1199]] {
            assert_eq!(scrub_text(token), REDACTION);
        }
        for key in [noise(1, 43), noise(2500, 43)] {
            assert_eq!(scrub_text(&format!("key {key}")), "key [REDACTED]");
        }
        LOCAL.with(|local| {
            let registry = local.borrow();
            assert_eq!(registry.entries.len(), 2500 + 1200);
            assert!(registry.used <= REGISTRATION_BUDGET);
        });
    }

    #[test]
    fn oversized_live_value_is_refused_before_encoding_or_window_allocation() {
        enable();
        let body = serde_json::to_string(&live_config(&"Q7-secret".repeat(128 * 1024))).unwrap();
        let (result, peak) =
            crate::alloc_meter::peak_bytes(|| crate::http_client::BackupSnapshot::from_body(&body));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("registration budget exceeded"));
        assert!(peak < 32 * 1024 * 1024, "admission allocated {peak} bytes");
        LOCAL.with(|local| assert!(local.borrow().entries.is_empty()));
    }

    /// Every sent token stays registered for the whole run, however many
    /// requests follow: a response can be rendered long after it arrived.
    #[test]
    fn sent_tokens_stay_registered_for_the_run() {
        enable();
        let token = |n: usize| format!("zq7-sent-token-{n:04}-signature-part");
        for n in 0..1000 {
            register_sent_token(&token(n)).unwrap();
        }
        assert_eq!(scrub_text(&token(0)), REDACTION);
        // A fragment of the first token is still recognized.
        assert_eq!(
            scrub_text(&format!("id {}", &token(0)[4..20])),
            DISPLAY_WITHHELD
        );
    }

    /// Ciphertext is written byte for byte, whatever is registered; only the
    /// text around it is scrubbed.
    #[test]
    fn composed_output_keeps_ciphertext_intact() {
        enable();
        const ARMOR: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
        let payload = format!("{ARMOR}\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNzaC1lZDI1NTE5\n-----END AGE ENCRYPTED FILE-----\n");
        // Values that occur inside the armor and the base64.
        register_values("test", [ARMOR, "YWdlLWVuY3J5cHRpb24"]).unwrap();
        // Short punctuation values cannot be registered at all; force them
        // into this thread's registry to prove the data path ignores it.
        LOCAL.with(|local| {
            local
                .borrow_mut()
                .add_needles(&["-----".to_string(), "/////////".to_string()])
        });
        let mut message = Composed::new();
        message.text(format!("Encrypted to @octocat, header {ARMOR}:\n"));
        message.data(payload.as_str());
        let rendered = message.render();
        assert!(rendered.ends_with(&payload), "{rendered}");
        assert!(
            rendered.starts_with("Encrypted to @octocat, header [REDACTED]"),
            "{rendered}"
        );
    }

    #[test]
    fn a_surviving_run_withholds_only_its_line() {
        enable();
        const SECRET: &str = "zq7-sink-fragment-canary-77ab";
        register_values("test", [SECRET]).unwrap();
        let partial = &SECRET[..SECRET.len() - 2];
        let text = format!("first line\nreflected {partial}\nlast line\n");
        assert_eq!(
            scrub_text(&text),
            format!("first line\n{DISPLAY_WITHHELD}\nlast line\n")
        );
    }

    /// A run of a secret that is also the tool's own prose is not evidence:
    /// the remedy still prints.
    #[test]
    fn runs_shared_with_the_tools_own_prose_are_public() {
        enable();
        register_values("test", ["seeded-materialized-key"]).unwrap();
        let line = "refusing to materialize: 1 credential slot(s) have no value yet";
        assert!(PUBLIC_PROSE.contains("refusing to materialize"));
        assert_eq!(scrub_text(line), line);
        // A longer run than the prose explains is still withheld.
        assert_eq!(scrub_text("got seeded-materialized"), DISPLAY_WITHHELD);
    }

    /// Re-encoded spellings are decoded before the scan, so a non-ASCII or
    /// multi-line value cannot pass as escapes, percent-encoding or HTML
    /// references.
    #[test]
    fn re_encoded_values_are_caught_when_decoded() {
        enable();
        register_values(
            "test",
            ["p\u{e4}ssw\u{f6}rd-zq7-123", "zq7-line-one\nzq7-line-two"],
        )
        .unwrap();
        for reflected in [
            r"bad password p\u00e4ssw\u00f6rd-zq7-123",
            r"bad password p\xc3\xa4ssw\xc3\xb6rd-zq7-123",
            "bad password p%C3%A4ssw%C3%B6rd-zq7-123",
            "bad password p&#228;ssw&#xf6;rd-zq7-123",
            r"bad value zq7-line-one\\nzq7-line-two",
        ] {
            let scrubbed = scrub_text(reflected);
            assert!(
                scrubbed == DISPLAY_WITHHELD || !scrubbed.contains("zq7"),
                "{reflected} -> {scrubbed}"
            );
        }
        // Peer text is withheld outright while such a value is registered.
        assert_eq!(peer_text("anything at all"), DISPLAY_WITHHELD);
    }

    /// Escaped for Markdown (`_` as `\_`, `.` as `&#46;`, the way the PR
    /// comment writes untrusted text): two encodings in one value.
    #[test]
    fn values_escaped_twice_over_are_caught() {
        enable();
        const SECRET: &str = "zq7_md.ca_ny.va_ue.x9";
        register_values("test", [SECRET]).unwrap();
        let markdown = SECRET.replace('_', "\\_").replace('.', "&#46;");
        assert_eq!(scrub_text(&format!("- {markdown}")), "- [REDACTED]");
    }

    /// Schema keys are the report contract; data keys are scrubbed.
    #[test]
    fn json_schema_keys_survive_matching_a_secret() {
        enable();
        register_values("test", ["namespace", "Zq7-Label-Key-Value"]).unwrap();
        let document = r#"{"namespace":"namespace","labels":{"Zq7-Label-Key-Value":"x"}}"#;
        let parsed: serde_json::Value = serde_json::from_str(&scrub_output(document)).unwrap();
        assert_eq!(parsed["namespace"], "[REDACTED]");
        assert!(
            parsed["labels"].get("Zq7-Label-Key-Value").is_none(),
            "{parsed}"
        );
        assert_eq!(parsed["labels"]["[REDACTED]"], "x");
    }

    /// The forms `crate::diagnostics` gives a value are found too.
    #[test]
    fn sanitized_spellings_are_found() {
        enable();
        register_values("test", ["Q7##[x9!-key", "zq7\u{2028}line-sep-key"]).unwrap();
        for value in ["Q7##[x9!-key", "zq7\u{2028}line-sep-key"] {
            let sanitized = crate::diagnostics::sanitize(value);
            assert_eq!(scrub_text(&format!("id {sanitized}")), "id [REDACTED]");
        }
        // Broken up any other way around a U+FFFD, the run is still caught.
        assert_eq!(
            scrub_text("id Q7##\u{fffd}[x9!-\u{fffd}key"),
            DISPLAY_WITHHELD
        );
    }

    #[test]
    fn json_documents_keep_their_shape() {
        enable();
        const SECRET: &str = "zq7-json-canary-value-0c4e";
        register_values("test", [SECRET]).unwrap();
        let partial = &SECRET[..SECRET.len() - 3];
        // Written by hand: `json!` would sort the keys.
        let document = format!(
            "{{\n  \"zeta\": \"value {SECRET}\",\n  \"alpha\": \"{partial}\",\n  \
             \"nested\": [\"p\\\\{partial}\", \"fine\"]\n}}\n"
        );
        let scrubbed = scrub_output(&document);
        let parsed: serde_json::Value = serde_json::from_str(&scrubbed).unwrap();
        assert_eq!(parsed["zeta"], "value [REDACTED]");
        assert_eq!(parsed["alpha"], DISPLAY_WITHHELD);
        assert_eq!(parsed["nested"][0], DISPLAY_WITHHELD);
        assert_eq!(parsed["nested"][1], "fine");
        // Key order and formatting are the document's own.
        assert!(scrubbed.find("zeta").unwrap() < scrubbed.find("alpha").unwrap());
        assert!(!scrubbed.contains(partial), "{scrubbed}");
    }

    #[test]
    fn credential_shapes_are_redacted_unregistered() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6cTcifQ.c2lnbmF0dXJlLXpxNw";
        assert_eq!(
            scrub_text(&format!("rejected Authorization: Bearer {jwt}")),
            "rejected Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            scrub_text("token ghs_zq7AAAABBBBCCCCDDDDEEEE lacks scope"),
            "token [REDACTED] lacks scope"
        );
    }

    /// Nothing is registered unless this process or thread opted in.
    #[test]
    fn registration_is_opt_in() {
        register_values("test", ["zq7-unregistered-value-9e0d"]).unwrap();
        assert_eq!(
            scrub_text("zq7-unregistered-value-9e0d"),
            "zq7-unregistered-value-9e0d"
        );
    }

    /// Accepted `/namespaces` names reach the empty-filter warning and the
    /// JSON scope fields as scrubbed copies; the comparison keeps the raw
    /// names.
    #[test]
    fn live_namespace_names_are_scrubbed_where_displayed() {
        enable();
        const TOKEN: &str = "zq7-namespace-token-canary-0b7f";
        register_sent_token(TOKEN).unwrap();
        let partial = &TOKEN[2..TOKEN.len() - 2];
        let scope = crate::config::NamespaceScope {
            filter: Some("team-alpha".to_string()),
            on_disk_namespaces: vec!["team-alpha".to_string()],
            on_disk_count: 1,
            desired_count: 1,
            live_count: Some(0),
            live_namespaces: vec![TOKEN.to_string(), partial.to_string()],
        };
        assert!(scope.live_filter_matched_nothing());
        let warning = scope.live_warning().unwrap();
        let json = scope.json_fields().to_string();
        for rendered in [&warning, &json] {
            assert!(!rendered.contains(partial), "{rendered}");
        }
        assert!(warning.contains(DISPLAY_WITHHELD), "{warning}");
    }

    /// `/config/export` and `/backup` diagnostics quote response fields; a
    /// fragment of a sent token there never survives.
    #[test]
    fn export_and_backup_diagnostics_never_quote_a_reflected_fragment() {
        enable();
        const TOKEN: &str = "zq7-export-token-canary-4a9e";
        register_sent_token(TOKEN).unwrap();
        let fragment = &TOKEN[3..TOKEN.len() - 3];
        let namespace = serde_json::json!({ "namespace": fragment }).to_string();
        let fingerprint = serde_json::json!({
            "namespace": "team-alpha",
            "redaction": { "fingerprint_algorithm": fragment, "fingerprint_prefix": fragment },
        })
        .to_string();
        let backup = serde_json::json!({
            "consumers": [{ "id": fragment, "namespace": "other" }],
        })
        .to_string();
        let errors = [
            crate::config_export::ConfigExport::from_response(&namespace, "team-alpha", false)
                .err()
                .unwrap(),
            crate::config_export::ConfigExport::from_response(&fingerprint, "team-alpha", false)
                .err()
                .unwrap(),
            crate::http_client::BackupSnapshot::from_scoped_body(&backup, "team-alpha")
                .err()
                .unwrap(),
        ];
        for error in errors {
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains(fragment), "{rendered}");
            assert!(rendered.contains("withheld"), "{rendered}");
        }
    }

    /// Every write to stdout or stderr goes through this module. A new
    /// `println!` (or `io::stdout()`, or an inherited child stream) fails
    /// here; an exception needs a `display-sink:` comment on its line or the
    /// line above saying why it is safe.
    #[test]
    fn no_direct_output_outside_the_sink() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let forbidden = [
            "println!",
            "eprintln!",
            "print!",
            "eprint!",
            "dbg!",
            "io::stdout",
            "io::stderr",
            "stdout()",
            "stderr()",
            "Stdio::inherit",
            "set_hook",
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        let mut violations = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).unwrap();
            // This module's own tests name the patterns.
            let source = if file.ends_with("display.rs") {
                &source[..source.find("#[cfg(test)]\nmod tests").unwrap()]
            } else {
                &source[..]
            };
            let lines: Vec<&str> = source.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                let hit = forbidden.iter().any(|pattern| {
                    code.match_indices(pattern).any(|(at, _)| {
                        !code[..at]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                    })
                });
                let justified = line.contains("display-sink:")
                    || index
                        .checked_sub(1)
                        .is_some_and(|above| lines[above].contains("display-sink:"));
                if hit && !justified {
                    violations.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "write through crate::display (outln!/eoutln!/out!/eout!) instead:\n{}",
            violations.join("\n")
        );
    }
}
