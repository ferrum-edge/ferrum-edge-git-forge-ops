use std::collections::BTreeMap;

use crate::apply::MeshPublication;
use crate::diff::best_practice::BestPractice;
use crate::diff::breaking::BreakingChange;
use crate::diff::resource_diff::{DiffAction, ResourceDiff, SpecOwnedResource, UnmanagedResource};
use crate::diff::security::SecurityFinding;
use crate::policy::config::OverrideConfig;
use crate::policy::github_override::OverrideDecision;
use crate::policy::PolicyFinding;
use crate::secrets::{ResolveReport, SlotStatus};
use crate::verify::{BindingStatus, ProbeAllowlistState, SlotBinding};

/// GitHub accepts issue comments up to 65,536 characters. Keep a byte-based
/// safety margin so multi-byte UTF-8 and future envelope changes cannot turn a
/// successful trusted review into an API rejection.
pub const MAX_REVIEW_COMMENT_BYTES: usize = 60_000;
const MAX_SECTION_ITEMS: usize = 100;
const MAX_DETAILS_PER_DIFF: usize = 20;
const MAX_INLINE_BYTES: usize = 512;
const MAX_VALIDATION_BYTES: usize = 8_192;
// The footer can name every section AND close an identifier's dynamic code
// span (up to MAX_INLINE_BYTES + 1 backticks). Reserve space for both.
const TRUNCATION_NOTICE_RESERVE: usize = 1_024;

/// Characters that carry no visible meaning in a review comment but can
/// misrepresent one: C0/C1 controls (terminal escapes among them), the bidi
/// overrides and isolates, zero-width and word joiners, the soft hyphen, the
/// byte-order mark, and the Unicode line/paragraph separators — which end a
/// line for some renderers while surviving a `\n`-based flattening.
///
/// A tab is exempt: it is ordinary layout in validator output and in resource
/// identifiers, and replacing it mangles the text without removing any
/// spoofing risk. Callers that must keep real line breaks (fenced validator
/// output) exempt `\n` themselves; the inline callers map `\r`/`\n` to a
/// space before consulting this predicate.
pub(crate) fn is_unsafe_format_character(character: char) -> bool {
    (character.is_control() && character != '\t')
        || matches!(
            character,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewValidationStatus {
    Passed,
    Rejected,
    ExecutionError,
}

/// A bounded, count-complete verdict precedes every bulk section. Counts use
/// the full input slices, never the detail caps. Keep this block independent
/// of environment banners, validator output, and finding message lengths.
///
/// `gate_blockers` are the offline apply blockers that no count line below
/// describes (see [`build_review_comment_with_preview`]); any one of them
/// blocks. `slot_remaps_acknowledged` is `--allow-credential-slot-remap`,
/// which clears the slot-remap blocker exactly as
/// [`crate::verdict::slot_remap_blocker`] does. `unprotected` is
/// [`crate::apply::unprotected_transitions`]; its namespaces cannot apply.
#[allow(clippy::too_many_arguments)]
fn verdict_summary(
    validation: ReviewValidationStatus,
    security: &[SecurityFinding],
    policy: &[PolicyFinding],
    spec_owned: &[SpecOwnedResource],
    secrets: &ResolveReport,
    bundle_loaded: bool,
    decision: Option<&OverrideDecision>,
    gate_blockers: &[crate::verdict::ApplyBlocker],
    slot_remaps_acknowledged: bool,
    unprotected: &BTreeMap<String, String>,
) -> String {
    let security_count = security
        .iter()
        .filter(|finding| finding.severity == crate::diff::security::BLOCKING_SEVERITY)
        .count();
    let security_blocking = if matches!(decision, Some(OverrideDecision::Active(_))) {
        0
    } else {
        security_count
    };
    let policy_blocking = policy
        .iter()
        .filter(|finding| finding.is_blocking())
        .count();
    let conflicts = spec_owned.iter().filter(|row| row.is_conflict()).count();
    let missing = secrets.missing_required().len();
    let slot_remaps_blocking = !slot_remaps_acknowledged && !secrets.slot_remaps.is_empty();
    let blocked = !gate_blockers.is_empty()
        || validation != ReviewValidationStatus::Passed
        || security_blocking > 0
        || policy_blocking > 0
        || conflicts > 0
        || slot_remaps_blocking
        || !unprotected.is_empty()
        || (bundle_loaded && missing > 0);
    let mut md = String::from("### Apply verdict\n\n");
    md.push_str(if blocked {
        "> **Apply is blocked** by the findings summarized below.\n\n"
    } else {
        "> No evaluated blocker. Gateway-dependent gates and unavailable credential evidence still apply.\n\n"
    });
    md.push_str(&format!(
        "- Validation: {}.\n- Security Findings: {} total, {security_blocking} blocking, {} overridden.\n- Policy Violations: {} total, {policy_blocking} blocking.\n- Spec-owned Resources: {} total, {conflicts} **CONFLICT**(s); conflicting namespaces cannot apply.\n- Credential Slot Remaps: {} {}.\n",
        match validation {
            ReviewValidationStatus::Passed => "passed",
            ReviewValidationStatus::Rejected => "rejected; blocks apply",
            ReviewValidationStatus::ExecutionError => "unavailable; blocks apply",
        },
        security.len(),
        security_count - security_blocking,
        policy.len(),
        spec_owned.len(),
        secrets.slot_remaps.len(),
        if slot_remaps_acknowledged {
            "acknowledged with `--allow-credential-slot-remap`; not blocking"
        } else {
            "blocking unless explicitly acknowledged with `--allow-credential-slot-remap`"
        },
    ));
    if bundle_loaded {
        md.push_str(&format!(
            "- Secret Broker Slots: {} total, {missing} missing required (blocking), \
             {} awaiting generation (requires provisioning environment).\n",
            secrets.results.len(),
            secrets.needs_allocation().len(),
        ));
    } else {
        md.push_str(&format!(
            "- Secret Broker Slots: {} declared; bundle unavailable, required-slot status must be checked at apply.\n",
            secrets.results.len(),
        ));
    }
    let rules: std::collections::BTreeSet<_> = policy
        .iter()
        .filter(|finding| finding.is_blocking())
        .map(|finding| finding.rule_id.as_str())
        .collect();
    if !rules.is_empty() {
        md.push_str("- Blocking policy rules: ");
        md.push_str(
            &rules
                .iter()
                .take(12)
                .map(|rule| bounded_inline_code(rule))
                .collect::<Vec<_>>()
                .join(", "),
        );
        if rules.len() > 12 {
            md.push_str(&format!(
                "; {} additional rule id(s) omitted",
                rules.len() - 12
            ));
        }
        md.push_str(".\n");
    }
    if let Some(verified) = decision.and_then(OverrideDecision::verified) {
        md.push_str(&format!(
            "- Override evidence: {}. Validation and other admission gates remain enforced.\n",
            bounded_markdown_text(&verified.evidence()),
        ));
    }
    md.push('\n');
    md
}

#[allow(clippy::too_many_arguments)]
fn build_review_comment_inner(
    validation_status: ReviewValidationStatus,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    comparison_error: Option<&str>,
    security_override: Option<&OverrideDecision>,
    has_adoptions: bool,
) -> String {
    let mut md = String::new();

    md.push_str("## Ferrum Edge Config Review\n\n");

    match validation_status {
        ReviewValidationStatus::Passed => md.push_str("### Validation: PASSED\n\n"),
        ReviewValidationStatus::Rejected | ReviewValidationStatus::ExecutionError => {
            let label = if validation_status == ReviewValidationStatus::Rejected {
                "FAILED"
            } else {
                "ERROR"
            };
            md.push_str(&format!("### Validation: {label}\n\n"));
            let validation_output = bounded_validation_output(validation_output);
            let fence = markdown_fence(&validation_output);
            md.push_str(&fence);
            md.push('\n');
            md.push_str(&validation_output);
            if !validation_output.ends_with('\n') {
                md.push('\n');
            }
            md.push_str(&fence);
            md.push_str("\n\n");
        }
    }

    if let Some(reason) = comparison_error {
        md.push_str("### Changes: Skipped\n\n");
        // The label keeps the untrusted reason off column zero, where an
        // unescaped list bullet or setext underline would still open a block.
        md.push_str("_Reason:_ ");
        md.push_str(&bounded_markdown_text(reason));
        md.push_str("\n\n");
    } else if !diffs.is_empty() {
        md.push_str("### Changes\n\n");
        md.push_str("| Action | Kind | ID | Details |\n");
        md.push_str("|--------|------|----|---------|\n");
        for diff in diffs.iter().take(MAX_SECTION_ITEMS) {
            let action = match diff.action {
                DiffAction::Add => "Add",
                DiffAction::Modify => "Modify",
                DiffAction::Delete => "Delete",
            };
            let details = if let Some(tool) = diff.foreign_provisioner() {
                format!(
                    "provisioned-by: {}",
                    review_provisioner(crate::apply::display_provisioner(tool).as_deref())
                )
            } else if diff.details.is_empty() {
                String::from("-")
            } else {
                let mut fields = diff
                    .details
                    .iter()
                    .take(MAX_DETAILS_PER_DIFF)
                    .map(|detail| bounded_markdown_text(&detail.field))
                    .collect::<Vec<_>>()
                    .join(", ");
                let omitted = diff.details.len().saturating_sub(MAX_DETAILS_PER_DIFF);
                if omitted > 0 {
                    fields.push_str(&format!(", … {omitted} more field(s)"));
                }
                fields
            };
            let row = |details: &str| {
                format!(
                    "| {} | {} | {} | {} |\n",
                    action,
                    bounded_markdown_text(&diff.kind),
                    bounded_table_code(&diff.id),
                    details
                )
            };
            let mut line = row(&details);
            if diff.foreign_provisioner().is_some() && !survives_final_scrub(&line) {
                line = row(&format!("provisioned-by: {}", review_provisioner(None)));
            }
            md.push_str(&line);
        }
        append_omitted_table_row(&mut md, diffs.len(), "change");
        md.push('\n');
    } else if has_adoptions {
        md.push_str("### Changes: Ownership adoption\n\n");
    } else {
        md.push_str("### Changes: None (in sync)\n\n");
    }

    if let Some(reason) = comparison_error {
        md.push_str("### Breaking Changes: Skipped\n\n");
        md.push_str("_Reason:_ ");
        md.push_str(&bounded_markdown_text(reason));
        md.push_str("\n\n");
    } else if !breaking.is_empty() {
        md.push_str("### Breaking Changes\n\n");
        for change in breaking.iter().take(MAX_SECTION_ITEMS) {
            md.push_str(&format!(
                "- **{} {}**: {}\n",
                bounded_markdown_text(&change.kind),
                bounded_inline_code(&change.id),
                bounded_markdown_text(&change.reason)
            ));
        }
        append_omitted_list_item(&mut md, breaking.len(), "breaking change");
        md.push('\n');
    }

    if !security.is_empty() {
        md.push_str("### Security Findings\n\n");
        for finding in security.iter().take(MAX_SECTION_ITEMS) {
            let icon = if finding.severity == "error" {
                "ERROR"
            } else {
                "WARNING"
            };
            md.push_str(&format!(
                "- [{}] **{} {}** ({}): {}\n",
                icon,
                bounded_markdown_text(&finding.kind),
                bounded_inline_code(&finding.id),
                bounded_inline_code(&finding.namespace),
                bounded_markdown_text(&finding.message)
            ));
        }
        append_omitted_list_item(&mut md, security.len(), "security finding");
        md.push('\n');
        // Mirror apply's security verdict, including its verified override.
        // Keep every finding visible whether it blocks apply or is overridden.
        let blocking = security
            .iter()
            .filter(|finding| finding.severity == crate::diff::security::BLOCKING_SEVERITY)
            .count();
        if let Some(verified) = security_override
            .and_then(OverrideDecision::verified)
            .filter(|_| blocking > 0)
        {
            md.push_str(&format!(
                "> **Security findings OVERRIDDEN by {}**: {blocking} error-severity finding(s) remain listed above but do not block apply under this verified PR override. Validation and other admission gates still apply.\n\n",
                bounded_inline_code(&verified.approver),
            ));
        } else if blocking > 0 {
            md.push_str(&format!(
                "> **Apply is blocked** by {blocking} error-severity security finding(s). \
                 Consumer credentials must be committed as `${{gh-env-secret:...}}` placeholders — \
                 a literal value in repository YAML is a committed secret, and applying it \
                 publishes it to the gateway.\n\n"
            ));
        }
    }

    if !best_practices.is_empty() {
        md.push_str("### Best Practice Recommendations\n\n");
        for finding in best_practices.iter().take(MAX_SECTION_ITEMS) {
            md.push_str(&format!(
                "- [{}] **{} {}** ({}): {}\n",
                bounded_markdown_text(&finding.severity),
                bounded_markdown_text(&finding.kind),
                bounded_inline_code(&finding.id),
                bounded_inline_code(&finding.namespace),
                bounded_markdown_text(&finding.message)
            ));
        }
        append_omitted_list_item(&mut md, best_practices.len(), "recommendation");
        md.push('\n');
    }

    md
}

fn truncate_utf8(value: &str, max_bytes: usize) -> (&str, usize) {
    if value.len() <= max_bytes {
        return (value, 0);
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    (&value[..end], value.len().saturating_sub(end))
}

/// Keep one hostile or runaway validator diagnostic from consuming GitHub's
/// entire comment limit. The dynamic fence prevents repository-controlled
/// backticks from terminating the code block, and the scrub keeps terminal
/// escapes and bidi overrides out of a block that is otherwise rendered
/// verbatim. Line feeds and tabs survive — they are the diagnostic's layout.
fn bounded_validation_output(output: &str) -> String {
    let scrubbed: String = output
        .chars()
        .map(|character| {
            if character != '\n' && is_unsafe_format_character(character) {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect();
    let (bounded, omitted) = truncate_utf8(&scrubbed, MAX_VALIDATION_BYTES);
    if omitted > 0 {
        format!("{bounded}\n[validator output truncated]\n[{omitted} UTF-8 byte(s) omitted]")
    } else {
        bounded.to_string()
    }
}

fn markdown_fence(output: &str) -> String {
    let longest_run = output
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    "`".repeat(longest_run.saturating_add(1).max(3))
}

/// Render untrusted prose without letting it open a Markdown block, table
/// cell, link, HTML tag, GitHub mention, or autolink. Newlines are flattened
/// because every caller places the value inside an existing paragraph, list
/// item, or table row.
///
/// Two escaping styles, deliberately: HTML entities where a backslash escape
/// would not help, and a backslash before the ASCII punctuation CommonMark
/// lets one neutralize. `@` kills user mentions and the email autolink; `:`
/// and `.` kill GFM's extended autolinks (`https://evil.example` needs the
/// colon, `www.evil.example` needs a dotted domain), so untrusted text can
/// never publish a clickable destination. Entities render as the original
/// character, so the reader still sees the message the tool wrote.
fn escape_markdown_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\r' | '\n' => escaped.push(' '),
            _ if is_unsafe_format_character(character) => escaped.push('\u{fffd}'),
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '@' => escaped.push_str("&#64;"),
            ':' => escaped.push_str("&#58;"),
            '.' => escaped.push_str("&#46;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '#' | '|' | '!' => {
                escaped.push('\\');
                escaped.push(character);
            }
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Surrounding whitespace is trimmed before escaping: four leading spaces at
/// the start of a line open an indented code block, and a value that is only
/// whitespace or only scrubbed formatting characters would otherwise render
/// as a hole in the sentence.
fn bounded_markdown_text(value: &str) -> String {
    let (bounded, omitted) = truncate_utf8(value.trim(), MAX_INLINE_BYTES);
    let mut escaped = escape_markdown_text(bounded);
    if omitted > 0 {
        escaped.push('…');
    }
    if escaped.is_empty() {
        "(none)".to_string()
    } else {
        escaped
    }
}

/// Dynamic inline-code fence for untrusted identifiers. A pipe is escaped for
/// GFM table parsing, and line breaks are flattened so an identifier cannot
/// terminate its surrounding list or row.
fn inline_code_text(value: &str) -> String {
    // GFM's table parser treats only `\|` as an escape: it never splits a
    // cell there and removes that one backslash before inline parsing. Other
    // backslashes reach the code span unchanged and display literally, so
    // they must not be doubled. An input `\|` becomes `\\|`, which still
    // cannot end the cell and displays as `\|` (checked with cmark-gfm).
    inline_code_plain_text(value).replace('|', "\\|")
}

/// [`inline_code_text`] without the table escapes, for a code span outside a
/// table (a blockquote, a list item), where a backslash before `|` would be
/// shown literally.
fn inline_code_plain_text(value: &str) -> String {
    let value: String = value
        .replace("\r\n", " ")
        .trim()
        .chars()
        .map(|character| match character {
            '\r' | '\n' => ' ',
            // Bidi overrides and zero-width characters survive a code span,
            // so an identifier could still be displayed as one it is not.
            _ if is_unsafe_format_character(character) => '\u{fffd}',
            _ => character,
        })
        .collect();
    // An empty code span renders as an adjacent pair of backticks, which
    // swallows the text between it and the next one.
    if value.is_empty() {
        "(unnamed)".to_string()
    } else {
        value
    }
}

/// Exactly the payload spellings used by the review's two inline formatters.
/// Kept beside them so display admission follows any future escaping change.
pub(crate) fn secret_spellings(value: &str) -> [String; 6] {
    let (bounded, omitted) = truncate_utf8(value, MAX_INLINE_BYTES);
    let bounded = if omitted > 0 {
        format!("{bounded}…")
    } else {
        bounded.to_string()
    };
    [
        escape_markdown_text(value),
        bounded_markdown_text(value),
        inline_code_text(value),
        inline_code_text(&bounded),
        inline_code_plain_text(value),
        inline_code_plain_text(&bounded),
    ]
}

/// A code span in a GFM table cell: [`inline_code_text`], with its pipe
/// escape, fenced.
fn table_inline_code(value: &str) -> String {
    fenced_inline_code(inline_code_text(value))
}

/// A code span anywhere but a table cell (list items, blockquotes, prose):
/// no pipe escape, which GitHub would show there as a literal backslash.
fn inline_code(value: &str) -> String {
    fenced_inline_code(inline_code_plain_text(value))
}

fn fenced_inline_code(value: String) -> String {
    let longest_run = value
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest_run.saturating_add(1).max(1));
    if value.starts_with('`')
        || value.starts_with(' ')
        || value.ends_with('`')
        || value.ends_with(' ')
    {
        format!("{fence} {value} {fence}")
    } else {
        format!("{fence}{value}{fence}")
    }
}

/// Render the comment's own environment banner: which environment this preview
/// ran for, under which ownership mode and apply strategy.
///
/// gitforgeops writes this line itself, so it is markdown, not content —
/// running the assembled line through `bounded_markdown_text` escaped
/// gitforgeops' own backticks and rendered `Environment: \`default\`` with
/// literal backslashes. The three values are still fenced individually with
/// [`bounded_inline_code`] (an environment name is operator input), and the
/// caller inserts the result verbatim.
pub fn environment_header(env_name: &str, ownership_mode: &str, apply_strategy: &str) -> String {
    format!(
        "Environment: {} · Ownership: {} · Strategy: {}",
        bounded_inline_code(env_name),
        bounded_inline_code(ownership_mode),
        bounded_inline_code(apply_strategy),
    )
}

fn bounded_inline_code(value: &str) -> String {
    let (bounded, omitted) = truncate_utf8(value, MAX_INLINE_BYTES);
    if omitted > 0 {
        inline_code(&format!("{bounded}…"))
    } else {
        inline_code(bounded)
    }
}

/// [`bounded_inline_code`] for a GFM table cell.
fn bounded_table_code(value: &str) -> String {
    let (bounded, omitted) = truncate_utf8(value, MAX_INLINE_BYTES);
    if omitted > 0 {
        table_inline_code(&format!("{bounded}…"))
    } else {
        table_inline_code(bounded)
    }
}

/// Undo, for terminal display, exactly the escaping `escape_markdown_text`
/// applied.
///
/// The published comment is Markdown: GitHub renders `&#46;` back as `.` and
/// `\_` back as `_`, but a terminal shows both literally, so `plan`/`review`
/// stdout would read as escaped noise. Entities are decoded before the
/// backslash escapes, and `&amp;` last of all, so a decoded `&` can never
/// combine with the text after it into a second entity — the transform is the
/// exact inverse, and an input that literally contained `&#46;` still prints
/// as `&#46;`.
///
/// Fenced blocks are left undecoded. Validator output is placed in them
/// verbatim, never escaped, so decoding there would rewrite the tool's own text
/// — and a literal ``&#96;&#96;&#96;`` inside one would decode into a fence
/// that terminates the block early.
///
/// Every physical line then goes through `crate::diagnostics::sanitize_line`,
/// fenced or not. The terminal sink is a GitHub Actions job log, where the
/// runner parses a line that begins with `::` (after leading whitespace) or
/// contains `##[command]` anywhere as a workflow command. Markdown fencing is
/// invisible to that parser, so the validator bytes this function deliberately
/// preserves for the rendered comment must be neutralized before they reach
/// stdout — otherwise a diagnostic can forge log evidence, add masks, fold
/// output or silence the real annotations a later step emits. Per-line
/// sanitization avoids truncating the whole comment at the 64 KiB budget used
/// by `crate::diagnostics::sanitize_block`; the published Markdown stays
/// unsanitized.
pub fn markdown_comment_for_terminal(value: &str) -> String {
    let mut rendered = String::with_capacity(value.len());
    let mut open_fence: Option<usize> = None;
    for line in value.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let fence_run = markdown_fence_run(content);
        let decoded = match (open_fence, fence_run) {
            (None, Some(run)) if !content.trim_start()[run..].contains('`') => {
                open_fence = Some(run);
                content.to_string()
            }
            (Some(open), Some(run))
                if run >= open && content.trim_start()[run..].trim().is_empty() =>
            {
                open_fence = None;
                content.to_string()
            }
            (Some(_), _) => content.to_string(),
            (None, _) => decode_markdown_escapes_outside_code_spans(content),
        };
        rendered.push_str(&crate::diagnostics::sanitize_line(&decoded));
        if line.ends_with('\n') {
            rendered.push('\n');
        }
    }
    rendered
}

/// Length of a line's leading backtick run when the line is a fence marker.
fn markdown_fence_run(line: &str) -> Option<usize> {
    let run = line
        .trim_start()
        .chars()
        .take_while(|character| *character == '`')
        .count();
    (run >= 3).then_some(run)
}

/// [`decode_markdown_escapes`] for the prose of one line, leaving code spans
/// as they are: their content was never escaped (GitHub shows it literally),
/// except for the `\|` a table cell needs, which GFM removes and so is
/// removed here too.
fn decode_markdown_escapes_outside_code_spans(line: &str) -> String {
    let in_table = line.trim_start().starts_with('|');
    let bytes = line.as_bytes();
    let mut rendered = String::with_capacity(line.len());
    let mut prose_start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            // An escaped character, a backtick included, is prose.
            b'\\' => index += 2,
            b'`' => {
                let open_start = index;
                while index < bytes.len() && bytes[index] == b'`' {
                    index += 1;
                }
                let run = index - open_start;
                let Some((content_end, close_end)) = closing_backtick_run(bytes, index, run) else {
                    // No closing run: the backticks are literal prose.
                    continue;
                };
                rendered.push_str(&decode_markdown_escapes(&line[prose_start..open_start]));
                let content = &line[index..content_end];
                rendered.push_str(&line[open_start..index]);
                if in_table {
                    rendered.push_str(&content.replace("\\|", "|"));
                } else {
                    rendered.push_str(content);
                }
                rendered.push_str(&line[content_end..close_end]);
                index = close_end;
                prose_start = close_end;
            }
            _ => index += 1,
        }
    }
    rendered.push_str(&decode_markdown_escapes(
        &line[prose_start.min(line.len())..],
    ));
    rendered
}

/// The next backtick run of exactly `run` backticks at or after `from`, as
/// (start, end) byte offsets.
fn closing_backtick_run(bytes: &[u8], from: usize, run: usize) -> Option<(usize, usize)> {
    let mut index = from;
    while index < bytes.len() {
        if bytes[index] == b'`' {
            let start = index;
            while index < bytes.len() && bytes[index] == b'`' {
                index += 1;
            }
            if index - start == run {
                return Some((start, index));
            }
        } else {
            index += 1;
        }
    }
    None
}

fn decode_markdown_escapes(value: &str) -> String {
    let decoded = value
        .replace("&#64;", "@")
        .replace("&#58;", ":")
        .replace("&#46;", ".")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        // Last: an `&` decoded any earlier could form one of the sequences
        // above out of text that was never an entity.
        .replace("&amp;", "&");

    let mut rendered = String::with_capacity(decoded.len());
    let mut characters = decoded.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            rendered.push(character);
            continue;
        }
        match characters.next() {
            Some(escaped)
                if matches!(
                    escaped,
                    '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '#' | '|' | '!'
                ) =>
            {
                rendered.push(escaped)
            }
            Some(other) => {
                rendered.push('\\');
                rendered.push(other);
            }
            None => rendered.push('\\'),
        }
    }
    rendered
}

fn append_omitted_list_item(md: &mut String, total: usize, label: &str) {
    let omitted = total.saturating_sub(MAX_SECTION_ITEMS);
    if omitted > 0 {
        md.push_str(&format!("- _{omitted} additional {label}(s) omitted_\n"));
    }
}

fn append_omitted_table_row(md: &mut String, total: usize, label: &str) {
    let omitted = total.saturating_sub(MAX_SECTION_ITEMS);
    if omitted > 0 {
        md.push_str(&format!(
            "| … |  |  | _{omitted} additional {label}(s) omitted_ |\n"
        ));
    }
}

fn append_omitted_two_column_row(md: &mut String, total: usize, label: &str) {
    let omitted = total.saturating_sub(MAX_SECTION_ITEMS);
    if omitted > 0 {
        md.push_str(&format!(
            "| … | _{omitted} additional {label}(s) omitted_ |\n"
        ));
    }
}

/// Byte offset and text of every `### ` heading outside a fenced code block.
fn section_headings(md: &str) -> Vec<(usize, &str)> {
    let mut headings = Vec::new();
    let mut open_fence: Option<usize> = None;
    let mut offset = 0;
    for line in md.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\n', '\r']);
        let ticks = trimmed.bytes().take_while(|byte| *byte == b'`').count();
        match open_fence {
            Some(width) if ticks >= width && trimmed.len() == ticks => open_fence = None,
            Some(_) => {}
            None if ticks >= 3 => open_fence = Some(ticks),
            None => {
                if let Some(text) = trimmed.strip_prefix("### ") {
                    headings.push((offset, text));
                }
            }
        }
        offset += line.len();
    }
    headings
}

fn finalize_comment(md: String) -> String {
    if md.len() <= MAX_REVIEW_COMMENT_BYTES {
        return md;
    }

    let budget = MAX_REVIEW_COMMENT_BYTES.saturating_sub(TRUNCATION_NOTICE_RESERVE);
    let mut end = budget.min(md.len());
    while end > 0 && !md.is_char_boundary(end) {
        end -= 1;
    }
    while end > 0 && md.as_bytes()[end - 1] == b'`' {
        end -= 1;
    }
    // Never keep part of an attributed Changes row. Its label's code span was
    // checked against the final scrub with the row whole (see
    // `survives_final_scrub`); a cut inside it would add a closing delimiter
    // and a boundary that check never saw. Such rows are bounded, so dropping
    // the partial one loses little.
    let line_start = md[..end].rfind('\n').map_or(0, |newline| newline + 1);
    if md[line_start..end].starts_with("| ")
        && md[line_start..]
            .lines()
            .next()
            .is_some_and(|row| row.contains("| provisioned-by: "))
    {
        end = line_start;
    }
    // Cut at a UTF-8 boundary rather than dropping a potentially enormous
    // table row. The complete verdict is already above all detail. Terminate
    // any code fence/inline span opened by the retained detail before the notice.
    let mut bounded = md[..end].to_string();
    let omitted = md.len().saturating_sub(end);
    let sections = [
        "Validation:",
        "Changes",
        "Breaking Changes",
        "Security Findings",
        "Best Practice Recommendations",
        "Ownership Adoption",
        "Unmanaged Resources",
        "Spec-owned Resources",
        "Policy Violations",
        "Credential Slot Remaps",
        "Secret Broker Slots",
    ];
    // Real headings only: validator output is placed verbatim inside a fence
    // ahead of every bulk section, so a `### Policy Violations` line inside it
    // must not stand in for the section itself.
    let headings = section_headings(&md);
    let omitted_sections: Vec<_> = sections
        .into_iter()
        .filter(|section| {
            headings.iter().enumerate().any(|(index, (_, text))| {
                text.starts_with(section)
                    && headings.get(index + 1).map_or(md.len(), |(next, _)| *next) > end
            })
        })
        .collect();
    // Rendered code spans use backtick runs. A matching run closes a truncated
    // span; fences occur only in the bounded validation section, before bulk.
    let trailing_line = bounded.rsplit('\n').next().unwrap_or_default();
    let bytes = trailing_line.as_bytes();
    let mut index = 0;
    let mut open_span = None;
    while index < bytes.len() {
        if open_span.is_none() && bytes[index] == b'\\' {
            index += 2;
        } else if bytes[index] == b'`' {
            let start = index;
            while index < bytes.len() && bytes[index] == b'`' {
                index += 1;
            }
            let length = index - start;
            match open_span {
                None => open_span = Some(length),
                Some(open) if open == length => open_span = None,
                Some(_) => {}
            }
        } else {
            index += 1;
        }
    }
    if let Some(length) = open_span {
        bounded.push_str(&"`".repeat(length));
    }
    bounded.push_str(&format!(
        "\n\n> Review output was truncated to fit GitHub's comment limit ({omitted} UTF-8 byte(s) omitted). Detail reduced or omitted from: {}. Complete blocking counts remain in Apply verdict above; use smaller scoped reviews to inspect omitted detail.\n",
        omitted_sections.join(", "),
    ));
    debug_assert!(bounded.len() <= MAX_REVIEW_COMMENT_BYTES);
    bounded
}

/// The mesh-retraction banner, or `None` when the mesh document needs no
/// comment.
///
/// Mesh resources never appear under "Changes" — there is no mesh admin API to
/// compare against — so a post-merge apply that will rewrite the published
/// mesh document as empty would otherwise reach a reviewer as nothing at all.
/// Returned as its own rendered block so `cmd_review` can put it beside the
/// environment banner, above every size-bounded section.
pub fn render_mesh_retraction(publication: MeshPublication, output_path: &str) -> Option<String> {
    let body = match publication {
        MeshPublication::Published | MeshPublication::NeverPublished => return None,
        MeshPublication::Retracted => format!(
            "**RETRACT mesh** — this repository declares no `MeshConfig` fragments any more. The post-merge apply rewrites {} as an empty mesh document, so mesh nodes stop enforcing the deleted policy.",
            bounded_inline_code(output_path)
        ),
        MeshPublication::AlreadyRetracted => format!(
            "**RETRACT mesh** — this repository declares no `MeshConfig` fragments, and {} already holds the empty mesh document. Nothing to publish.",
            bounded_inline_code(output_path)
        ),
        MeshPublication::Unattributed => format!(
            "**RETRACT mesh: skipped** — this repository declares no `MeshConfig` fragments, but {} is not a document gitforgeops published. It is left untouched; remove it by hand once no mesh node reads it.",
            bounded_inline_code(output_path)
        ),
        MeshPublication::NarrowedScope => format!(
            "**Mesh publication skipped** — this namespace-filtered review does not see every `MeshConfig` fragment the environment publishes, and the mesh document is mesh-wide. {} is left as published.",
            bounded_inline_code(output_path)
        ),
    };
    Some(format!("\n\n{body}"))
}

/// Most namespaces with an unprotected transition the verdict lists.
const MAX_UNPROTECTED_NAMESPACES: usize = 10;

/// Most on-disk namespaces the empty-selection note names.
const MAX_EMPTY_SELECTION_NAMESPACES: usize = 10;

/// The note a review whose namespace filter selected no desired resources
/// carries on its environment banner (#562). `validate`, `plan`, `diff`,
/// `apply` and `export` refuse the same selection; review only reports it, so
/// the comment still posts and default review exits 0. Names are fenced and
/// bounded, because on-disk namespace directories come from the pull request.
pub fn render_empty_namespace_selection(scope: &crate::config::NamespaceScope) -> String {
    let filter = bounded_inline_code(scope.filter.as_deref().unwrap_or("<unset>"));
    let mut namespaces: Vec<String> = scope
        .on_disk_namespaces
        .iter()
        .take(MAX_EMPTY_SELECTION_NAMESPACES)
        .map(|namespace| bounded_inline_code(namespace))
        .collect();
    let omitted = scope
        .on_disk_namespaces
        .len()
        .saturating_sub(MAX_EMPTY_SELECTION_NAMESPACES);
    if omitted > 0 {
        namespaces.push(format!("and {omitted} more"));
    }
    format!(
        "\n\n**Namespace filter selected nothing** — filter {filter} selected 0 desired \
         resources while the tree holds {} in namespace(s) {}. `validate`, `plan`, `diff`, \
         `apply` and `export` refuse this selection unless `--allow-empty-namespace` is \
         passed; this review compared an empty desired set.",
        scope.on_disk_count,
        namespaces.join(", ")
    )
}

/// Most traffic-check slot bindings, and most labelled Consumers, the probe
/// section lists. It rides on the environment banner, above the size-bounded
/// sections, so it is held to a small, fixed size.
const MAX_PROBE_BINDING_ITEMS: usize = 20;
/// Longest identifier one probe-section entry prints.
const MAX_PROBE_IDENTIFIER_BYTES: usize = 128;

/// A traffic-check name in a list item (never a table cell), so without the
/// table's pipe escape, which a list item would show literally.
fn probe_identifier(value: &str) -> String {
    let (bounded, omitted) = truncate_utf8(value, MAX_PROBE_IDENTIFIER_BYTES);
    if omitted > 0 {
        inline_code(&format!("{bounded}…"))
    } else {
        inline_code(bounded)
    }
}

/// The traffic-check credential section: each `slot:` header the
/// environment's declared checks send, the Consumer it would spend and
/// whether `verify` may send it, then every Consumer carrying the probe
/// label, so a slot or a label a change adds is visible to its reviewer.
/// Empty when there is neither.
///
/// Names only — checks, headers, slots and Consumers, each fenced — and fixed
/// status wording. No credential value reaches this function.
pub fn render_probe_bindings(
    bindings: &[SlotBinding],
    labelled: &[String],
    allowlist: ProbeAllowlistState,
) -> String {
    if bindings.is_empty() && labelled.is_empty() {
        return String::new();
    }
    let mut md = String::from(
        "\n\n**Traffic-check credentials** — the Consumer each `slot:` header in \
         `.gitforgeops/smoke.yaml` would spend (names only, never a value):\n",
    );
    for binding in bindings.iter().take(MAX_PROBE_BINDING_ITEMS) {
        let consumer = match &binding.consumer {
            Some(consumer) => probe_identifier(consumer),
            None => "(no Consumer)".to_string(),
        };
        let allowlist_refused = binding.status == BindingStatus::AllowlistNotVisible
            && matches!(
                allowlist,
                ProbeAllowlistState::Unset | ProbeAllowlistState::Malformed
            );
        let description = match (binding.status, allowlist) {
            (BindingStatus::AllowlistNotVisible, ProbeAllowlistState::Unset) => {
                "labelled probe Consumer; the operator allowlist is missing for this environment"
            }
            (BindingStatus::AllowlistNotVisible, ProbeAllowlistState::Malformed) => {
                "labelled probe Consumer; the operator allowlist is malformed for this run"
            }
            _ => binding.status.describe(),
        };
        let verdict = if binding.status.is_refusal() || allowlist_refused {
            "**refused**"
        } else {
            "ok"
        };
        md.push_str(&format!(
            "\n- check {} · header {} · slot {} → {consumer}: {verdict}, {}",
            probe_identifier(&binding.check),
            probe_identifier(&binding.header),
            probe_identifier(&binding.slot),
            description
        ));
    }
    let omitted = bindings.len().saturating_sub(MAX_PROBE_BINDING_ITEMS);
    if omitted > 0 {
        md.push_str(&format!(
            "\n- _{omitted} additional slot binding(s) omitted_"
        ));
    }
    if bindings.is_empty() {
        md.push_str("\n- _no declared check sends a slot_");
    }
    if !labelled.is_empty() {
        let names: Vec<String> = labelled
            .iter()
            .take(MAX_PROBE_BINDING_ITEMS)
            .map(String::as_str)
            .map(probe_identifier)
            .collect();
        md.push_str("\n\nConsumers labelled `gitforgeops/verify-probe: \"true\"`: ");
        md.push_str(&names.join(", "));
        let omitted = labelled.len().saturating_sub(MAX_PROBE_BINDING_ITEMS);
        if omitted > 0 {
            md.push_str(&format!(" and {omitted} more"));
        }
        md.push('.');
    }
    let note = match allowlist {
        ProbeAllowlistState::Listed => "",
        ProbeAllowlistState::NotVisible => {
            "\n\n`FERRUM_VERIFY_PROBE_CONSUMERS` is not visible to this review, so the \
             operator allowlist was not checked here. `verify` refuses every slot whose \
             Consumer the operator does not list there; a label alone authorizes nothing."
        }
        ProbeAllowlistState::Unset => {
            "\n\n`FERRUM_VERIFY_PROBE_CONSUMERS` is not set for this environment, so \
             `verify` would refuse every check that sends a slot. A repository \
             administrator must set it; the pull request cannot."
        }
        ProbeAllowlistState::Malformed => {
            "\n\n`FERRUM_VERIFY_PROBE_CONSUMERS` does not parse for this environment. A \
             repository administrator must correct it; the pull request cannot."
        }
    };
    md.push_str(note);
    md
}

/// Warning for deletions of rows another tool provisioned, per their live
/// `provisioned-by` label. Empty when there are none.
///
/// It rides on the environment banner (like the mesh retraction note, and
/// like it starting with a blank line so it is its own block) so the
/// comment's size bounding, which trims from the end, cannot drop it.
pub fn render_foreign_provisioned_deletions(diffs: &[ResourceDiff]) -> String {
    let by_tool = crate::apply::foreign_provisioned_deletion_counts(diffs);
    if by_tool.is_empty() {
        return String::new();
    }
    crate::apply::render_with_surviving_labels(&by_tool, render_foreign_deletion_warning)
}

fn render_foreign_deletion_warning(by_tool: &[crate::apply::ForeignProvisionerCount]) -> String {
    let total: usize = by_tool.iter().map(|entry| entry.count).sum();
    // Bounded by rendered bytes, not by item count: escaping can more than
    // double a label, and the advice after the list must always fit.
    let mut tools = String::new();
    let mut listed = 0;
    for entry in by_tool {
        let item = format!(
            "{} ({})",
            review_provisioner_in_text(entry.tool.as_deref()),
            entry.count
        );
        let separator = if listed == 0 { "" } else { ", " };
        if listed > 0 && tools.len() + separator.len() + item.len() > FOREIGN_DELETION_LIST_BYTES {
            break;
        }
        tools.push_str(separator);
        tools.push_str(&item);
        listed += 1;
    }
    let omitted = by_tool.len() - listed;
    if omitted > 0 {
        tools.push_str(&format!(" and {omitted} more tool(s)"));
    }
    format!(
        "\n\n> **Warning:** {total} deletion(s) remove rows whose `provisioned-by` label names \
         another tool: {tools}. {}",
        crate::apply::FOREIGN_DELETION_ADVICE
    )
}

/// Whether the final scrub of the composed comment (before it is posted or
/// written to the step summary) leaves `text` unchanged.
///
/// A label is only inert inside its code span, and a registered value that
/// spans a code-span delimiter would be redacted together with it, leaving
/// the label as live Markdown (links, mentions, autolinks, references).
/// Scrubbing cannot match across lines: a registered value holding a line
/// break is a re-encoding hazard, and then every label is withheld anyway.
/// So a line that scrubs to itself here keeps its code spans in the
/// published comment.
fn survives_final_scrub(text: &str) -> bool {
    crate::display::displays_unchanged(text)
}

/// A `provisioned-by` label in its [`crate::apply::display_provisioner`] form
/// as review Markdown: a bounded code span holding the label quoted as the
/// terminal quotes it ([`crate::apply::quote_provisioner`], so edge
/// whitespace, which a code span would trim, stays visible), or plain
/// *label withheld* for
/// `None`. Callers check the composed line with [`survives_final_scrub`] and
/// fall back to `None` when the code span would not survive.
/// This form is for a table cell; [`review_provisioner_in_text`] is for
/// running text such as the warning.
pub fn review_provisioner(shown: Option<&str>) -> String {
    match shown {
        Some(shown) => bounded_table_code(&crate::apply::quote_provisioner(shown.to_string())),
        None => String::from("*label withheld*"),
    }
}

/// [`review_provisioner`] outside a table: no table escapes, so a label such
/// as `north|south` renders as itself.
pub fn review_provisioner_in_text(shown: Option<&str>) -> String {
    match shown {
        Some(shown) => bounded_inline_code(&crate::apply::quote_provisioner(shown.to_string())),
        None => String::from("*label withheld*"),
    }
}

/// Rendered-byte budget for the tool list in the foreign-deletion warning.
/// Each tool is at most [`crate::apply::MAX_PROVISIONER_DISPLAY_CHARS`]
/// characters, so the first one always fits.
const FOREIGN_DELETION_LIST_BYTES: usize = 2_048;

/// The "Spec-owned resources" section, or an empty string when there are none.
///
/// Split out from `build_review_comment_with_preview` so the wording is testable on its
/// own, and so conflicts (the repo declares a row an API spec owns) get louder
/// treatment than the merely-informational entries.
pub fn render_spec_owned(spec_owned: &[SpecOwnedResource]) -> String {
    if spec_owned.is_empty() {
        return String::new();
    }

    let mut md = String::from("### Spec-owned Resources\n\n");
    md.push_str(
        "These gateway resources carry an `api_spec_id`: they are provisioned by an OpenAPI \
         spec import, not by this repo. gitforgeops does not modify or prune them.\n\n",
    );

    let conflicts = spec_owned
        .iter()
        .filter(|resource| resource.is_conflict())
        .count();
    for resource in spec_owned.iter().take(MAX_SECTION_ITEMS) {
        let note = if resource.is_conflict() {
            " — **CONFLICT: this repo also declares it**"
        } else if resource.pruned {
            " — will be DELETED (`--confirm-api-spec-deletion`)"
        } else {
            ""
        };
        md.push_str(&format!(
            "- **{} {}** ({}) owned by spec {}{}\n",
            bounded_markdown_text(&resource.kind),
            bounded_inline_code(&resource.id),
            bounded_inline_code(&resource.namespace),
            bounded_inline_code(&resource.api_spec_id),
            note
        ));
    }
    append_omitted_list_item(&mut md, spec_owned.len(), "spec-owned resource");
    md.push('\n');

    if conflicts > 0 {
        md.push_str(&format!(
            "> {conflicts} resource(s) are declared both here and by an API spec. The spec importer wins \
             on its next run, so the repo's version will be silently reverted. Remove the \
             resource file, or stop managing that spec through `/api-specs`.\n\n"
        ));
    }

    md
}

/// The review comment `cmd_review` posts.
///
/// `gate_blockers` are the offline apply blockers from
/// [`crate::verdict::apply_blockers`] that have no findings section or count
/// line of their own: missing provisioning prerequisites, a narrowed or
/// colliding file publication, invalid smoke checks and a missing probe
/// allowlist. Each is listed in the verdict with its remedy, so the verdict
/// blocks whenever `review --fail-on-blockers` would fail on one of them.
/// `slot_remaps_acknowledged` is `--allow-credential-slot-remap`.
/// `unprotected` is [`crate::apply::unprotected_transitions`], decided against
/// the live gateway; each entry is listed in the verdict and blocks it.
#[allow(clippy::too_many_arguments)]
pub fn build_review_comment_with_preview(
    validation_status: ReviewValidationStatus,
    validation_output: &str,
    diffs: &[ResourceDiff],
    breaking: &[BreakingChange],
    security: &[SecurityFinding],
    best_practices: &[BestPractice],
    policy: &[PolicyFinding],
    unmanaged: &[UnmanagedResource],
    spec_owned: &[SpecOwnedResource],
    override_reason: Option<&str>,
    override_cfg: Option<&OverrideConfig>,
    comparison_error: Option<&str>,
    environment_note: Option<&str>,
    secrets: &ResolveReport,
    bundle_loaded: bool,
    security_override: Option<&OverrideDecision>,
    adoptions: &[crate::apply::AdoptionCandidate],
    gate_blockers: &[crate::verdict::ApplyBlocker],
    slot_remaps_acknowledged: bool,
    unprotected: &BTreeMap<String, String>,
) -> String {
    let mut md = build_review_comment_inner(
        validation_status,
        validation_output,
        diffs,
        breaking,
        security,
        best_practices,
        comparison_error,
        security_override,
        !adoptions.is_empty(),
    );

    if comparison_error.is_none() {
        md.push_str(crate::verdict::CONDITIONAL_APPLY_NOTICE);
        md.push_str("\n\n");
    }

    if comparison_error.is_none() && !adoptions.is_empty() {
        md.push_str("### Ownership Adoption\n\n");
        md.push_str(crate::apply::ADOPTION_PREVIEW_NOTICE);
        md.push_str("\n\n");
        for candidate in adoptions.iter().take(MAX_SECTION_ITEMS) {
            md.push_str(&format!(
                "- ADOPT {} {} ({})\n",
                bounded_markdown_text(&candidate.kind),
                bounded_inline_code(&candidate.id),
                bounded_inline_code(&candidate.namespace),
            ));
        }
        append_omitted_list_item(&mut md, adoptions.len(), "adoption");
        md.push('\n');
    }

    // Already-rendered markdown from `environment_header` — gitforgeops'
    // own banner, whose untrusted components are fenced there. Escaping it
    // again here would print the fences as literal backslash-backticks.
    if let Some(note) = environment_note {
        md.insert_str(0, &format!("{note}\n\n"));
    }

    if !unmanaged.is_empty() {
        md.push_str("### Unmanaged Resources (shared mode)\n\n");
        md.push_str(
            "These resources exist on the gateway but were not applied by this repo. They will not be modified or deleted.\n\n",
        );
        for resource in unmanaged.iter().take(MAX_SECTION_ITEMS) {
            md.push_str(&format!(
                "- **{} {}** ({})\n",
                bounded_markdown_text(&resource.kind),
                bounded_inline_code(&resource.id),
                bounded_inline_code(&resource.namespace)
            ));
        }
        append_omitted_list_item(&mut md, unmanaged.len(), "unmanaged resource");
        md.push('\n');
    }

    md.push_str(&render_spec_owned(spec_owned));

    if !policy.is_empty() {
        md.push_str("### Policy Violations\n\n");
        let has_blocking = policy
            .iter()
            .any(|finding| finding.overridden_by.is_none() && finding.severity.blocks_apply());
        for finding in policy.iter().take(MAX_SECTION_ITEMS) {
            let status_tag = match (&finding.overridden_by, finding.severity.blocks_apply()) {
                (Some(by), _) => format!(" · OVERRIDDEN by {}", bounded_inline_code(by)),
                (None, true) => " · BLOCKING".to_string(),
                (None, false) => String::new(),
            };
            md.push_str(&format!(
                "- [{}] {} on **{} {}** ({}): {}{}\n",
                finding.severity.as_str(),
                bounded_inline_code(&finding.rule_id),
                bounded_markdown_text(&finding.kind),
                bounded_inline_code(&finding.id),
                bounded_inline_code(&finding.namespace),
                bounded_markdown_text(&finding.message),
                status_tag
            ));
            if let Some(remediation) = &finding.remediation {
                md.push_str(&format!("  - _{}_\n", bounded_markdown_text(remediation)));
            }
        }
        append_omitted_list_item(&mut md, policy.len(), "policy finding");
        md.push('\n');
        if has_blocking {
            let default_label = "gitforgeops/policy-override".to_string();
            let default_permission = "write".to_string();
            let (label, permission) = match override_cfg {
                Some(config) => (&config.require_label, &config.required_permission),
                None => (&default_label, &default_permission),
            };
            md.push_str(&format!(
                "> **Apply is blocked** until the listed violations are resolved. To override, add the {} label and submit its revision-bound override review (requires {} permission on this repo).\n\n",
                bounded_inline_code(label),
                bounded_inline_code(permission),
            ));
        }
        if let Some(reason) = override_reason {
            md.push_str(&format!(
                "_Override status: {}_\n\n",
                bounded_markdown_text(reason)
            ));
        }
    }

    // Slot remaps are rendered even when the config declares no placeholder
    // slots at all: the whole point of the finding is that the *bundle* still
    // holds a value the repository stopped declaring, so gating it on
    // `secrets.results` would hide exactly the shrink-to-nothing case.
    if !secrets.slot_remaps.is_empty() {
        md.push_str("### Credential Slot Remaps\n\n");
        md.push_str(
            "A Consumer credential or plugin-config array changed shape in a way that reassigns \
             a stored broker slot, a retired Consumer's or plugin trigger operand's slot is still \
             in the credential bundle, or a PluginConfig changed `plugin_name` (or still has retired type-less \
             `@plugin-config` keys). Slot identity is the entry's array index under the Consumer \
             id, so the entry that shifted into a vacated index, or a Consumer that reuses a \
             retired id, inherits a credential that was meant to be retired. A plugin type change \
             inherits nothing: the old value is never resolved into the new type, and changing \
             the type back would resurrect it.\n\n",
        );
        for remap in secrets.slot_remaps.iter().take(MAX_SECTION_ITEMS) {
            md.push_str(&format!("- {}\n", bounded_markdown_text(remap)));
        }
        append_omitted_list_item(&mut md, secrets.slot_remaps.len(), "slot remap");
        md.push('\n');
        md.push_str(if slot_remaps_acknowledged {
            "> Acknowledged with `--allow-credential-slot-remap`: apply accepts the \
             reassignments listed above.\n\n"
        } else {
            "> **Apply is blocked.** Rotation replaces the value and sends it at its current slot \
             but does not remove the bundle key. Before shrinking or shifting a Consumer array, move \
             surviving rotated values to their new canonical slots in the private bundle and \
             remove vacated keys, preserving unrelated entries. Reseed plugin-config and trigger \
             slots and retire orphaned keys from the bundle, or re-run with `--allow-credential-slot-remap` \
             to accept the reassignment.\n\n"
        });
    }

    if !secrets.results.is_empty() {
        md.push_str("### Secret Broker Slots\n\n");
        if !bundle_loaded {
            md.push_str(
                "_This CI context has no access to the credential bundle \
                 (typical for PRs from forks or runs without an environment \
                 binding). The table below shows which placeholders are \
                 declared; **actual allocation status is determined at apply \
                 time**, not here._\n\n",
            );
        }
        if let Some(note) = secrets.unresolved_comparison_note() {
            md.push_str(&format!("_{note}_\n\n"));
        }
        md.push_str("| Slot | Declared as |\n|------|-------------|\n");
        for result in secrets.results.iter().take(MAX_SECTION_ITEMS) {
            let label = if bundle_loaded {
                match result.status {
                    SlotStatus::Resolved => "resolved".to_string(),
                    SlotStatus::NeedsAllocation => {
                        "needs allocation (generated on apply)".to_string()
                    }
                    SlotStatus::MissingRequired => "**MISSING (required)**".to_string(),
                }
            } else {
                format!("{:?}", result.placeholder.alloc)
            };
            md.push_str(&format!(
                "| {} | {} |\n",
                bounded_table_code(&result.slot),
                label
            ));
        }
        append_omitted_two_column_row(&mut md, secrets.results.len(), "secret broker slot");
        md.push('\n');
    }

    let mut summary = verdict_summary(
        validation_status,
        security,
        policy,
        spec_owned,
        secrets,
        bundle_loaded,
        security_override,
        gate_blockers,
        slot_remaps_acknowledged,
        unprotected,
    );
    for blocker in gate_blockers {
        summary.push_str(&format!("- **Apply is blocked:** {}\n", blocker.summary()));
    }
    for (namespace, writes) in unprotected.iter().take(MAX_UNPROTECTED_NAMESPACES) {
        summary.push_str(&format!(
            "- **Apply is blocked:** incremental apply would leave proxies unprotected between two writes in namespace {}: {}\n",
            bounded_inline_code(namespace),
            bounded_markdown_text(writes),
        ));
    }
    if !unprotected.is_empty() {
        let omitted = unprotected.len().saturating_sub(MAX_UNPROTECTED_NAMESPACES);
        if omitted > 0 {
            summary.push_str(&format!(
                "- {omitted} more namespace(s) are blocked for the same reason.\n"
            ));
        }
        summary.push_str(&format!("  {}.\n", crate::apply::COVERAGE_GAP_REMEDY));
    }
    summary.push_str(&format!("- Ownership adoptions: {}.\n\n", adoptions.len()));
    summary.push_str(&format!(
        "Detail totals: {} Changes; {} Breaking Changes; {} Best Practice Recommendations; {} Unmanaged Resources.\n\n",
        diffs.len(), breaking.len(), best_practices.len(), unmanaged.len(),
    ));
    md.insert_str(0, &summary);
    finalize_comment(md)
}
