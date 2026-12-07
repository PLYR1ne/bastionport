//! Automerge gate evaluation (ADR-002).
//!
//! This module reads a snapshot and reports whether the gates pass. It does not
//! call the forge, merge, sign, or read secrets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Required CI check names. A pull request merges only when every one is green.
pub const REQUIRED_CHECKS: &[&str] = &[
    "test",
    "clippy",
    "guardian",
    "postgres-restart",
    "smoke-airgap",
    "provenance",
];

const SNAPSHOT_SCHEMA: &str = "enki.gate-snapshot/v1";
const VERDICT_SCHEMA: &str = "enki.council-verdict/v1";

/// How the pull request lands when the gates pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeMethod {
    /// Merge commit. Used when the repository allows one and the base branch
    /// does not require linear history.
    MergeCommit,
    /// Squash. Used when linear history is required, or when a merge commit is
    /// not allowed and a squash is.
    Squash,
}

impl MergeMethod {
    pub fn as_api(self) -> &'static str {
        match self {
            Self::MergeCommit => "merge",
            Self::Squash => "squash",
        }
    }
}

/// Result of evaluating one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateDecision {
    pub action: GateAction,
    pub reasons: Vec<String>,
    /// Two non-author `PASS` or `PASS WITH NOTES` verdicts for this head, and
    /// no unresolved `BLOCK`. Other gates can still wait while this is true.
    pub quorum_met: bool,
}

impl GateDecision {
    pub fn is_merge(&self) -> bool {
        matches!(self.action, GateAction::Merge { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateAction {
    Merge { method: MergeMethod },
    Wait,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("failed to read {path}: {message}")]
    Io { path: String, message: String },
    #[error("invalid gate snapshot: {0}")]
    Invalid(String),
}

/// Read a snapshot file and evaluate it.
pub fn evaluate_snapshot_file(path: &Path) -> Result<GateDecision, GateError> {
    let text = fs::read_to_string(path).map_err(|error| GateError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    })?;
    evaluate_snapshot_str(&text)
}

/// Evaluate the JSON snapshot in `text`.
pub fn evaluate_snapshot_str(text: &str) -> Result<GateDecision, GateError> {
    let value = parse_json(text)?;
    let snapshot = snapshot_from_json(&value)?;
    Ok(evaluate_snapshot(&snapshot))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    pull_request: u64,
    head_sha: String,
    observed_sha: Option<String>,
    author: String,
    draft: bool,
    paused: bool,
    parent: ParentState,
    allow_merge_commit: bool,
    allow_squash_merge: bool,
    linear_history: bool,
    checks: Vec<CheckState>,
    documents: Vec<VerdictDocument>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParentState {
    None,
    Open,
    Merged,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckState {
    name: String,
    conclusion: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerdictDocument {
    schema: String,
    pull_request: u64,
    head_sha: String,
    verdicts: Vec<Verdict>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Verdict {
    reviewer: String,
    result: VerdictResult,
    resolved: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerdictResult {
    Pass,
    PassWithNotes,
    Block,
}

fn evaluate_snapshot(snapshot: &Snapshot) -> GateDecision {
    let mut reasons = BTreeSet::new();
    if snapshot.draft {
        reasons.insert("pull request is a draft".to_string());
    }
    if snapshot.paused {
        reasons.insert("emergency stop is engaged (governance/AUTOMERGE_PAUSED)".to_string());
    }
    match snapshot.parent {
        ParentState::None | ParentState::Merged => {}
        ParentState::Open => {
            reasons.insert("stacked parent is still open; merge base-first".to_string());
        }
        ParentState::Closed => {
            reasons.insert("stacked parent is closed and was not merged".to_string());
        }
    }
    if let Some(observed) = &snapshot.observed_sha {
        if observed != &snapshot.head_sha {
            reasons.insert("pinned head sha does not equal the pull request head".to_string());
        }
    }
    for name in REQUIRED_CHECKS {
        let matched: Vec<&CheckState> = snapshot
            .checks
            .iter()
            .filter(|check| check.name == *name)
            .collect();
        if matched.is_empty() {
            reasons.insert(format!("missing required check {name}"));
            continue;
        }
        if matched
            .iter()
            .any(|check| check.conclusion == "pending" || check.conclusion.is_empty())
        {
            reasons.insert(format!("required check {name} is still pending"));
        } else if matched.iter().any(|check| check.conclusion != "success") {
            reasons.insert(format!("required check {name} is not green"));
        }
    }
    let quorum_met = council_reasons(snapshot, &mut reasons);
    let method = match select_method(snapshot) {
        Ok(method) => Some(method),
        Err(reason) => {
            reasons.insert(reason);
            None
        }
    };
    if method.is_none() {
        reasons.insert("merge method could not be selected".to_string());
    }
    if reasons.is_empty() && quorum_met {
        GateDecision {
            action: GateAction::Merge {
                method: method.expect("method is set when selection succeeded"),
            },
            reasons: vec!["gates passed".to_string()],
            quorum_met: true,
        }
    } else {
        if reasons.is_empty() {
            reasons.insert("council quorum is not met".to_string());
        }
        GateDecision {
            action: GateAction::Wait,
            reasons: reasons.into_iter().collect(),
            quorum_met,
        }
    }
}

/// Records council reasons and reports whether quorum holds.
/// Quorum is two non-author passes for this head and no unresolved BLOCK.
fn council_reasons(snapshot: &Snapshot, reasons: &mut BTreeSet<String>) -> bool {
    if snapshot.documents.is_empty() {
        reasons.insert("no council verdict is recorded".to_string());
        return false;
    }
    let mut applicable = false;
    let mut unresolved = false;
    let mut blocked_reviewers = BTreeSet::new();
    let mut passes = BTreeSet::new();
    for document in &snapshot.documents {
        if document.schema != VERDICT_SCHEMA {
            reasons.insert(format!(
                "ignored council document with schema {}",
                document.schema
            ));
            continue;
        }
        if document.pull_request != snapshot.pull_request || document.head_sha != snapshot.head_sha
        {
            continue;
        }
        applicable = true;
        for verdict in &document.verdicts {
            if verdict.reviewer.is_empty() {
                reasons.insert("council verdict is missing a reviewer".to_string());
                continue;
            }
            match verdict.result {
                VerdictResult::Block if !verdict.resolved => {
                    unresolved = true;
                    blocked_reviewers.insert(verdict.reviewer.clone());
                    passes.remove(&verdict.reviewer);
                }
                VerdictResult::Pass | VerdictResult::PassWithNotes
                    if verdict.reviewer != snapshot.author
                        && !blocked_reviewers.contains(&verdict.reviewer) =>
                {
                    passes.insert(verdict.reviewer.clone());
                }
                _ => {}
            }
        }
    }
    if !applicable {
        reasons.insert("no council verdict matches this pull request and head sha".to_string());
    }
    if unresolved {
        reasons.insert("unresolved BLOCK verdict".to_string());
    }
    if passes.len() < 2 {
        reasons.insert(format!(
            "council has {} non-author pass verdict(s); 2 are required",
            passes.len()
        ));
    }
    applicable && !unresolved && passes.len() >= 2
}

fn select_method(snapshot: &Snapshot) -> Result<MergeMethod, String> {
    if snapshot.linear_history {
        if snapshot.allow_squash_merge {
            return Ok(MergeMethod::Squash);
        }
        return Err(
            "base branch requires linear history and squash merges are disabled".to_string(),
        );
    }
    if snapshot.allow_merge_commit {
        return Ok(MergeMethod::MergeCommit);
    }
    if snapshot.allow_squash_merge {
        return Ok(MergeMethod::Squash);
    }
    Err("repository allows neither merge commits nor squash merges".to_string())
}

fn snapshot_from_json(value: &Json) -> Result<Snapshot, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::Invalid("snapshot must be an object".to_string()))?;
    let schema = required_string(object, "schema")?;
    if schema != SNAPSHOT_SCHEMA {
        return Err(GateError::Invalid(format!(
            "schema must be {SNAPSHOT_SCHEMA}"
        )));
    }
    let documents = match object.get("verdict_documents") {
        None => Vec::new(),
        Some(Json::Array(items)) => items
            .iter()
            .map(document_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(GateError::Invalid(
                "verdict_documents must be an array".to_string(),
            ))
        }
    };
    let checks = match object.get("checks") {
        None => Vec::new(),
        Some(Json::Array(items)) => items
            .iter()
            .map(check_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(GateError::Invalid("checks must be an array".to_string())),
    };
    Ok(Snapshot {
        pull_request: required_u64(object, "pull_request")?,
        head_sha: required_string(object, "head_sha")?,
        observed_sha: optional_string(object, "observed_sha")?,
        author: required_string(object, "author")?,
        draft: required_bool(object, "draft")?,
        paused: required_bool(object, "paused")?,
        parent: parent_from_string(&required_string(object, "parent")?)?,
        allow_merge_commit: required_bool(object, "allow_merge_commit")?,
        allow_squash_merge: required_bool(object, "allow_squash_merge")?,
        linear_history: required_bool(object, "linear_history")?,
        checks,
        documents,
    })
}

fn parent_from_string(value: &str) -> Result<ParentState, GateError> {
    match value {
        "none" => Ok(ParentState::None),
        "open" => Ok(ParentState::Open),
        "merged" => Ok(ParentState::Merged),
        "closed" => Ok(ParentState::Closed),
        other => Err(GateError::Invalid(format!(
            "parent must be none, open, merged, or closed, not {other}"
        ))),
    }
}

fn check_from_json(value: &Json) -> Result<CheckState, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::Invalid("check must be an object".to_string()))?;
    Ok(CheckState {
        name: required_string(object, "name")?,
        conclusion: required_string(object, "conclusion")?,
    })
}

fn document_from_json(value: &Json) -> Result<VerdictDocument, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::Invalid("verdict document must be an object".to_string()))?;
    let verdicts = match object.get("verdicts") {
        Some(Json::Array(items)) => items
            .iter()
            .map(verdict_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(GateError::Invalid(
                "verdict document is missing verdicts".to_string(),
            ))
        }
    };
    Ok(VerdictDocument {
        schema: required_string(object, "schema")?,
        pull_request: required_u64(object, "pull_request")?,
        head_sha: required_string(object, "head_sha")?,
        verdicts,
    })
}

fn verdict_from_json(value: &Json) -> Result<Verdict, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::Invalid("verdict must be an object".to_string()))?;
    let result = match required_string(object, "result")?.as_str() {
        "PASS" => VerdictResult::Pass,
        "PASS_WITH_NOTES" | "PASS WITH NOTES" => VerdictResult::PassWithNotes,
        "BLOCK" => VerdictResult::Block,
        other => {
            return Err(GateError::Invalid(format!(
                "verdict result must be PASS, PASS WITH NOTES, or BLOCK, not {other}"
            )))
        }
    };
    let resolved = optional_bool(object, "block_resolved")?.unwrap_or(false);
    Ok(Verdict {
        reviewer: required_string(object, "reviewer")?,
        result,
        resolved,
    })
}

fn required_string(object: &BTreeMap<String, Json>, key: &str) -> Result<String, GateError> {
    match object.get(key) {
        Some(Json::String(value)) if !value.is_empty() => Ok(value.clone()),
        Some(Json::Number(value)) => Ok(value.clone()),
        _ => Err(GateError::Invalid(format!("missing string `{key}`"))),
    }
}

fn optional_string(
    object: &BTreeMap<String, Json>,
    key: &str,
) -> Result<Option<String>, GateError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        _ => Err(GateError::Invalid(format!("`{key}` must be a string"))),
    }
}

fn required_bool(object: &BTreeMap<String, Json>, key: &str) -> Result<bool, GateError> {
    match object.get(key) {
        Some(Json::Bool(value)) => Ok(*value),
        _ => Err(GateError::Invalid(format!("missing bool `{key}`"))),
    }
}

fn optional_bool(object: &BTreeMap<String, Json>, key: &str) -> Result<Option<bool>, GateError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(value)) => Ok(Some(*value)),
        _ => Err(GateError::Invalid(format!("`{key}` must be a bool"))),
    }
}

fn required_u64(object: &BTreeMap<String, Json>, key: &str) -> Result<u64, GateError> {
    match object.get(key) {
        Some(Json::Number(value)) => value
            .parse()
            .map_err(|_| GateError::Invalid(format!("`{key}` is not an integer"))),
        Some(Json::String(value)) => value
            .parse()
            .map_err(|_| GateError::Invalid(format!("`{key}` is not an integer"))),
        _ => Err(GateError::Invalid(format!("missing integer `{key}`"))),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }
}

pub(crate) fn parse_json(text: &str) -> Result<Json, GateError> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        index: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.index != parser.bytes.len() {
        return Err(GateError::Invalid("snapshot has trailing data".to_string()));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl Parser<'_> {
    fn parse_value(&mut self) -> Result<Json, GateError> {
        self.skip_ws();
        let byte = self.peek()?;
        match byte {
            b'n' => self.consume_literal(b"null", Json::Null),
            b't' => self.consume_literal(b"true", Json::Bool(true)),
            b'f' => self.consume_literal(b"false", Json::Bool(false)),
            b'"' => Ok(Json::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => Ok(Json::Number(self.parse_number()?)),
            _ => Err(GateError::Invalid("invalid JSON value".to_string())),
        }
    }

    fn parse_array(&mut self) -> Result<Json, GateError> {
        self.bump(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek()? == b']' {
                self.index += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.index += 1,
                b']' => {
                    self.index += 1;
                    break;
                }
                _ => return Err(GateError::Invalid("expected ',' or ']'".to_string())),
            }
        }
        Ok(Json::Array(items))
    }

    fn parse_object(&mut self) -> Result<Json, GateError> {
        self.bump(b'{')?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek()? == b'}' {
                self.index += 1;
                break;
            }
            if self.peek()? != b'"' {
                return Err(GateError::Invalid("expected object key".to_string()));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.bump(b':')?;
            let value = self.parse_value()?;
            fields.insert(key, value);
            self.skip_ws();
            match self.peek()? {
                b',' => self.index += 1,
                b'}' => {
                    self.index += 1;
                    break;
                }
                _ => return Err(GateError::Invalid("expected ',' or '}'".to_string())),
            }
        }
        Ok(Json::Object(fields))
    }

    fn parse_string(&mut self) -> Result<String, GateError> {
        self.bump(b'"')?;
        let mut out = Vec::new();
        while self.index < self.bytes.len() {
            let byte = self.bytes[self.index];
            self.index += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| GateError::Invalid("string is not utf-8".to_string()))
                }
                b'\\' => {
                    let escape =
                        self.bytes.get(self.index).copied().ok_or_else(|| {
                            GateError::Invalid("truncated string escape".to_string())
                        })?;
                    self.index += 1;
                    match escape {
                        b'"' | b'\\' | b'/' => out.push(escape),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'u' => {
                            let character = self.parse_hex_char()?;
                            let mut buf = [0; 4];
                            out.extend(character.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => {
                            return Err(GateError::Invalid("unsupported string escape".to_string()))
                        }
                    }
                }
                byte if byte < 0x20 => {
                    return Err(GateError::Invalid(
                        "raw control character in string".to_string(),
                    ))
                }
                byte => out.push(byte),
            }
        }
        Err(GateError::Invalid("unterminated string".to_string()))
    }

    fn parse_hex_char(&mut self) -> Result<char, GateError> {
        if self.index + 4 > self.bytes.len() {
            return Err(GateError::Invalid("truncated unicode escape".to_string()));
        }
        let hex = std::str::from_utf8(&self.bytes[self.index..self.index + 4])
            .map_err(|_| GateError::Invalid("invalid unicode escape".to_string()))?;
        self.index += 4;
        let code = u32::from_str_radix(hex, 16)
            .map_err(|_| GateError::Invalid("invalid unicode escape".to_string()))?;
        char::from_u32(code).ok_or_else(|| GateError::Invalid("invalid unicode scalar".to_string()))
    }

    fn parse_number(&mut self) -> Result<String, GateError> {
        let start = self.index;
        if self.peek()? == b'-' {
            self.index += 1;
        }
        if self.index >= self.bytes.len() || !self.bytes[self.index].is_ascii_digit() {
            return Err(GateError::Invalid("invalid number".to_string()));
        }
        while self.index < self.bytes.len() && self.bytes[self.index].is_ascii_digit() {
            self.index += 1;
        }
        if self.index < self.bytes.len() && matches!(self.bytes[self.index], b'.' | b'e' | b'E') {
            return Err(GateError::Invalid(
                "only integer JSON numbers are accepted".to_string(),
            ));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.index])
            .map_err(|_| GateError::Invalid("invalid number".to_string()))?;
        Ok(text.to_string())
    }

    fn consume_literal(&mut self, literal: &[u8], value: Json) -> Result<Json, GateError> {
        if self.bytes[self.index..].starts_with(literal) {
            self.index += literal.len();
            Ok(value)
        } else {
            Err(GateError::Invalid("invalid JSON literal".to_string()))
        }
    }

    fn skip_ws(&mut self) {
        while self.index < self.bytes.len() && self.bytes[self.index].is_ascii_whitespace() {
            self.index += 1;
        }
    }

    fn peek(&self) -> Result<u8, GateError> {
        self.bytes
            .get(self.index)
            .copied()
            .ok_or_else(|| GateError::Invalid("unexpected end of JSON".to_string()))
    }

    fn bump(&mut self, expected: u8) -> Result<(), GateError> {
        if self.peek()? == expected {
            self.index += 1;
            Ok(())
        } else {
            Err(GateError::Invalid(format!(
                "expected '{}'",
                expected as char
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(reviewer: &str, result: &str, resolved: bool) -> String {
        format!(
            r#"{{"reviewer":"{reviewer}","result":"{result}","block_resolved":{resolved}}}"#,
            resolved = if resolved { "true" } else { "false" }
        )
    }

    fn document(verdicts: &str) -> String {
        format!(
            r#"{{"schema":"enki.council-verdict/v1","pull_request":8,"head_sha":"abc","verdicts":[{verdicts}]}}"#
        )
    }

    fn checks() -> String {
        REQUIRED_CHECKS
            .iter()
            .map(|name| format!(r#"{{"name":"{name}","conclusion":"success"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn snapshot(
        parent: &str,
        documents: &str,
        extra_checks: &str,
        paused: bool,
        draft: bool,
    ) -> String {
        format!(
            r#"{{
              "schema":"enki.gate-snapshot/v1",
              "pull_request":8,
              "head_sha":"abc",
              "observed_sha":"abc",
              "author":"user_author",
              "draft":{draft},
              "paused":{paused},
              "parent":"{parent}",
              "allow_merge_commit":true,
              "allow_squash_merge":true,
              "linear_history":false,
              "checks":[{checks}{extra}],
              "verdict_documents":[{documents}]
            }}"#,
            draft = if draft { "true" } else { "false" },
            paused = if paused { "true" } else { "false" },
            checks = checks(),
            extra = extra_checks,
            documents = documents,
        )
    }

    fn passing_documents() -> String {
        document(&format!(
            "{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS WITH NOTES", false)
        ))
    }

    #[test]
    fn dispatch_pin_waits_unless_head_matches_and_quorum_holds() {
        let matched =
            evaluate_snapshot_str(&snapshot("none", &passing_documents(), "", false, false))
                .unwrap();
        assert!(matched.is_merge());

        let moved = snapshot("none", &passing_documents(), "", false, false).replace(
            "\"observed_sha\":\"abc\"",
            "\"observed_sha\":\"defdefdefdefdefdefdefdefdefdefdefdefde\"",
        );
        let decision = evaluate_snapshot_str(&moved).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason == "pinned head sha does not equal the pull request head"));

        let other_head = document(&format!(
            "{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS WITH NOTES", false)
        ))
        .replace("\"head_sha\":\"abc\"", "\"head_sha\":\"def\"");
        let decision =
            evaluate_snapshot_str(&snapshot("none", &other_head, "", false, false)).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("no council verdict matches")));

        let one_pass = document(&verdict("user_a", "PASS", false));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &one_pass, "", false, false)).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("1 non-author")));

        let blocked = document(&format!(
            "{},{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS WITH NOTES", false),
            verdict("user_c", "BLOCK", false)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &blocked, "", false, false)).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("unresolved BLOCK")));

        let author_pass = document(&format!(
            "{},{}",
            verdict("user_author", "PASS", false),
            verdict("user_a", "PASS WITH NOTES", false)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &author_pass, "", false, false)).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("1 non-author")));
        assert!(!decision.quorum_met);
    }

    #[test]
    fn quorum_met_is_independent_of_the_other_gates() {
        let red = snapshot(
            "none",
            &passing_documents(),
            r#",{"name":"test","conclusion":"failure"}"#,
            false,
            false,
        );
        let decision = evaluate_snapshot_str(&red).unwrap();
        assert!(decision.quorum_met);
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("test")));

        let blocked = document(&format!(
            "{},{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS WITH NOTES", false),
            verdict("user_c", "BLOCK", false)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &blocked, "", false, false)).unwrap();
        assert!(!decision.quorum_met);
        assert!(!decision.is_merge());

        let decision =
            evaluate_snapshot_str(&snapshot("none", &passing_documents(), "", false, false))
                .unwrap();
        assert!(decision.quorum_met);
        assert!(decision.is_merge());
    }

    #[test]
    fn two_non_author_passes_merge_with_a_merge_commit() {
        let decision =
            evaluate_snapshot_str(&snapshot("none", &passing_documents(), "", false, false))
                .unwrap();
        assert_eq!(
            decision.action,
            GateAction::Merge {
                method: MergeMethod::MergeCommit
            }
        );
        assert_eq!(decision.action_method_api(), "merge");
    }

    #[test]
    fn linear_history_selects_squash_and_keeps_squash_when_merge_commits_are_off() {
        let mut text = snapshot("merged", &passing_documents(), "", false, false);
        text = text.replace("\"linear_history\":false", "\"linear_history\":true");
        let decision = evaluate_snapshot_str(&text).unwrap();
        assert_eq!(
            decision.action,
            GateAction::Merge {
                method: MergeMethod::Squash
            }
        );
        text = text.replace(
            "\"allow_merge_commit\":true",
            "\"allow_merge_commit\":false",
        );
        text = text.replace("\"linear_history\":true", "\"linear_history\":false");
        let decision = evaluate_snapshot_str(&text).unwrap();
        assert_eq!(
            decision.action,
            GateAction::Merge {
                method: MergeMethod::Squash
            }
        );
    }

    #[test]
    fn missing_or_red_checks_wait() {
        let text = snapshot("none", &passing_documents(), "", false, false)
            .replace(r#"{"name":"provenance","conclusion":"success"}"#, "");
        let decision = evaluate_snapshot_str(&text.replace(",]", "]")).unwrap();
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("provenance")));
        let text = snapshot(
            "none",
            &passing_documents(),
            r#",{"name":"test","conclusion":"failure"}"#,
            false,
            false,
        );
        let decision = evaluate_snapshot_str(&text).unwrap();
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("test")));
        assert!(!decision.is_merge());
    }

    #[test]
    fn council_rules_reject_authors_blocks_and_stale_documents() {
        let only_author = document(&format!(
            "{},{}",
            verdict("user_author", "PASS", false),
            verdict("user_a", "PASS", false)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &only_author, "", false, false)).unwrap();
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("1 non-author")));

        let blocked = document(&format!(
            "{},{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS_WITH_NOTES", false),
            verdict("user_c", "BLOCK", false)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &blocked, "", false, false)).unwrap();
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("BLOCK")));

        let resolved = document(&format!(
            "{},{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_b", "PASS", false),
            verdict("user_c", "BLOCK", true)
        ));
        let decision =
            evaluate_snapshot_str(&snapshot("none", &resolved, "", false, false)).unwrap();
        assert!(decision.is_merge());

        let stale = document(&verdict("user_a", "PASS", false)).replace("\"abc\"", "\"stale\"");
        let text = snapshot(
            "none",
            &format!("{stale},{}", passing_documents()),
            "",
            false,
            false,
        );
        let decision = evaluate_snapshot_str(&text).unwrap();
        assert!(decision.is_merge());
    }

    #[test]
    fn pause_draft_and_open_parent_wait() {
        for (parent, paused, draft, needle) in [
            ("none", true, false, "emergency stop"),
            ("none", false, true, "draft"),
            ("open", false, false, "base-first"),
            ("closed", false, false, "closed"),
        ] {
            let decision =
                evaluate_snapshot_str(&snapshot(parent, &passing_documents(), "", paused, draft))
                    .unwrap();
            assert!(
                decision
                    .reasons
                    .iter()
                    .any(|reason| reason.contains(needle)),
                "{needle} missing from {:?}",
                decision.reasons
            );
            assert!(!decision.is_merge());
        }
    }

    #[test]
    fn same_reviewer_block_overrides_pass() {
        let docs = document(&format!(
            "{},{},{}",
            verdict("user_a", "PASS", false),
            verdict("user_a", "BLOCK", false),
            verdict("user_b", "PASS", false)
        ));
        let decision = evaluate_snapshot_str(&snapshot("none", &docs, "", false, false)).unwrap();
        assert!(!decision.is_merge());
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("BLOCK")));
    }

    impl GateDecision {
        fn action_method_api(&self) -> &'static str {
            match self.action {
                GateAction::Merge { method } => method.as_api(),
                GateAction::Wait => "wait",
            }
        }
    }
}
