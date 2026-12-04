//! Turn rostered Origin comments and Slack messages into one verdict document.
//!
//! This does not merge, sign, or read secrets. The automerge script fetches the
//! messages. Guardian only attributes them and writes the ADR-002 document.
//! Quorum stays in `gates`: two non-author passes, and no unresolved block.

use std::collections::{BTreeMap, BTreeSet};

use crate::gates::{parse_json, GateError, Json};

/// Build `enki.council-verdict/v1` JSON from a `enki.council-sources/v1` object.
pub fn council_document(text: &str) -> Result<String, GateError> {
    let value = parse_json(text)?;
    let object = value
        .as_object()
        .ok_or_else(|| GateError::Invalid("council sources must be an object".to_string()))?;
    let schema = required_str(object, "schema")?;
    if schema != "enki.council-sources/v1" {
        return Err(GateError::Invalid(
            "schema must be enki.council-sources/v1".to_string(),
        ));
    }
    let pull_request = required_u64(object, "pull_request")?;
    let head_sha = required_str(object, "head_sha")?;
    let roster = object
        .get("roster")
        .and_then(Json::as_object)
        .ok_or_else(|| GateError::Invalid("council sources are missing roster".to_string()))?;
    let seats = parse_roster(roster)?;
    let mut by_reviewer: BTreeMap<String, Attributed> = BTreeMap::new();
    for (index, item) in array(object, "origin")?.iter().enumerate() {
        let comment = item
            .as_object()
            .ok_or_else(|| GateError::Invalid("origin comment must be an object".to_string()))?;
        let author = required_str(comment, "author_id")?;
        let Some(seat) = seats.iter().find(|seat| seat.reviewer == author) else {
            continue;
        };
        accept(
            &mut by_reviewer,
            seat,
            comment.get("body").and_then(Json::as_str).unwrap_or(""),
            order_key(comment, "at", index),
            pull_request,
            head_sha,
        );
    }
    for (index, item) in array(object, "slack")?.iter().enumerate() {
        let message = item
            .as_object()
            .ok_or_else(|| GateError::Invalid("slack message must be an object".to_string()))?;
        let user = required_str(message, "user")?;
        let Some(seat) = seats
            .iter()
            .find(|seat| seat.slack_user_ids.iter().any(|id| id == user))
        else {
            continue;
        };
        accept(
            &mut by_reviewer,
            seat,
            message.get("text").and_then(Json::as_str).unwrap_or(""),
            order_key(message, "ts", index),
            pull_request,
            head_sha,
        );
    }
    Ok(render(pull_request, head_sha, &by_reviewer))
}

struct Seat {
    reviewer: String,
    slack_user_ids: Vec<String>,
}

struct Attributed {
    order: String,
    result: String,
    resolved: bool,
}

fn parse_roster(roster: &BTreeMap<String, Json>) -> Result<Vec<Seat>, GateError> {
    let schema = required_str(roster, "schema")?;
    if schema != "enki.council-roster/v1" {
        return Err(GateError::Invalid(
            "roster schema must be enki.council-roster/v1".to_string(),
        ));
    }
    let seats_json = roster
        .get("seats")
        .and_then(Json::as_array)
        .ok_or_else(|| GateError::Invalid("roster is missing seats".to_string()))?;
    let mut seats = Vec::new();
    let mut seen_reviewers = BTreeSet::new();
    let mut seen_slack = BTreeSet::new();
    for seat in seats_json {
        let object = seat
            .as_object()
            .ok_or_else(|| GateError::Invalid("roster seat must be an object".to_string()))?;
        let _seat_name = required_str(object, "seat")?;
        let reviewer = required_str(object, "reviewer")?;
        if !seen_reviewers.insert(reviewer.to_string()) {
            return Err(GateError::Invalid(format!(
                "roster reviewer {reviewer} is listed twice"
            )));
        }
        let mut slack_user_ids = Vec::new();
        for id in object
            .get("slack_user_ids")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                GateError::Invalid("roster seat is missing slack_user_ids".to_string())
            })?
        {
            let id = id
                .as_str()
                .ok_or_else(|| GateError::Invalid("slack user id must be a string".to_string()))?;
            if id.is_empty() {
                return Err(GateError::Invalid(
                    "slack user id must not be empty".to_string(),
                ));
            }
            if !seen_slack.insert(id.to_string()) {
                return Err(GateError::Invalid(format!(
                    "slack user {id} is listed on two seats"
                )));
            }
            slack_user_ids.push(id.to_string());
        }
        seats.push(Seat {
            reviewer: reviewer.to_string(),
            slack_user_ids,
        });
    }
    Ok(seats)
}

fn accept(
    found: &mut BTreeMap<String, Attributed>,
    seat: &Seat,
    body: &str,
    order: String,
    pull_request: u64,
    head_sha: &str,
) {
    let Some(parsed) = latest_matching_block(body, pull_request, head_sha) else {
        return;
    };
    let replace = match found.get(&seat.reviewer) {
        Some(existing) => order > existing.order,
        None => true,
    };
    if replace {
        found.insert(
            seat.reviewer.clone(),
            Attributed {
                order,
                result: parsed.result,
                resolved: parsed.resolved,
            },
        );
    }
}

struct Parsed {
    result: String,
    resolved: bool,
}

fn latest_matching_block(body: &str, pull_request: u64, head_sha: &str) -> Option<Parsed> {
    let mut found = None;
    let lines: Vec<&str> = body.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let line = normalize_line(lines[index]);
        let Some(rest) = strip_key(&line, "enki-verdict") else {
            index += 1;
            continue;
        };
        if rest.contains("pr:") && rest.contains("head:") {
            if let Some(parsed) = parse_inline(rest, pull_request, head_sha) {
                found = Some(parsed);
            }
            index += 1;
            continue;
        }
        let Some(result) = canonical_result(rest.trim()) else {
            index += 1;
            continue;
        };
        let mut pr = None;
        let mut head = None;
        let mut resolved = false;
        index += 1;
        while index < lines.len() {
            let next = normalize_line(lines[index]);
            if next.is_empty() || strip_key(&next, "enki-verdict").is_some() {
                break;
            }
            if let Some(value) = strip_key(&next, "pr") {
                pr = value.trim().parse::<u64>().ok();
            } else if let Some(value) = strip_key(&next, "head") {
                head = Some(value.trim().to_string());
            } else if let Some(value) = strip_key(&next, "block_resolved") {
                resolved = value.trim() == "true";
            }
            index += 1;
        }
        if pr == Some(pull_request) && head.as_deref() == Some(head_sha) {
            found = Some(Parsed {
                result: result.to_string(),
                resolved,
            });
        }
    }
    found
}

fn parse_inline(rest: &str, pull_request: u64, head_sha: &str) -> Option<Parsed> {
    let mut result = None;
    let mut pr = None;
    let mut head = None;
    let mut resolved = false;
    let mut current = String::new();
    let mut key = "enki-verdict";
    for word in rest.split_whitespace() {
        if let Some((name, _)) = word.split_once(':') {
            if matches!(name, "pr" | "head" | "block_resolved" | "enki-verdict") {
                store_field(
                    key,
                    current.trim(),
                    &mut result,
                    &mut pr,
                    &mut head,
                    &mut resolved,
                );
                key = name;
                current = word[name.len() + 1..].to_string();
                continue;
            }
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    store_field(
        key,
        current.trim(),
        &mut result,
        &mut pr,
        &mut head,
        &mut resolved,
    );
    let result = result?;
    if pr == Some(pull_request) && head.as_deref() == Some(head_sha) {
        Some(Parsed { result, resolved })
    } else {
        None
    }
}

fn store_field(
    key: &str,
    value: &str,
    result: &mut Option<String>,
    pr: &mut Option<u64>,
    head: &mut Option<String>,
    resolved: &mut bool,
) {
    match key {
        "enki-verdict" => {
            if let Some(parsed) = canonical_result(value) {
                *result = Some(parsed.to_string());
            }
        }
        "pr" => *pr = value.parse().ok(),
        "head" => *head = Some(value.to_string()),
        "block_resolved" => *resolved = value == "true",
        _ => {}
    }
}

fn canonical_result(value: &str) -> Option<&'static str> {
    match value.trim() {
        "PASS" => Some("PASS"),
        "PASS WITH NOTES" | "PASS_WITH_NOTES" => Some("PASS WITH NOTES"),
        "BLOCK" => Some("BLOCK"),
        _ => None,
    }
}

fn normalize_line(line: &str) -> String {
    line.trim().trim_start_matches('>').trim().to_string()
}

fn strip_key<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let prefix = format!("{key}:");
    lower
        .starts_with(&prefix)
        .then(|| line[prefix.len()..].trim())
}

fn order_key(object: &BTreeMap<String, Json>, field: &str, index: usize) -> String {
    let stamp = object
        .get(field)
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    format!("{stamp}:{:08}", index)
}

fn array<'a>(object: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a [Json], GateError> {
    match object.get(key) {
        Some(value) => value
            .as_array()
            .ok_or_else(|| GateError::Invalid(format!("`{key}` must be an array"))),
        None => Ok(&[]),
    }
}

fn required_str<'a>(object: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, GateError> {
    object
        .get(key)
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| GateError::Invalid(format!("missing string `{key}`")))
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

fn render(pull_request: u64, head_sha: &str, verdicts: &BTreeMap<String, Attributed>) -> String {
    let mut body = String::new();
    for (reviewer, verdict) in verdicts {
        if !body.is_empty() {
            body.push_str(",\n");
        }
        body.push_str(&format!(
            "    {{\"reviewer\":{},\"result\":{},\"block_resolved\":{}}}",
            json_string(reviewer),
            json_string(&verdict.result),
            if verdict.resolved { "true" } else { "false" }
        ));
    }
    let verdicts = if body.is_empty() {
        "[]".to_string()
    } else {
        format!("[\n{body}\n  ]")
    };
    format!(
        "{{\n  \"schema\":\"enki.council-verdict/v1\",\n  \"pull_request\":{pull_request},\n  \"head_sha\":{},\n  \"verdicts\":{verdicts}\n}}\n",
        json_string(head_sha)
    )
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(origin: &str, slack: &str) -> String {
        format!(
            r#"{{
              "schema":"enki.council-sources/v1",
              "pull_request":10,
              "head_sha":"abc123",
              "author":"user_author",
              "roster":{{
                "schema":"enki.council-roster/v1",
                "seats":[
                  {{"seat":"gemini","reviewer":"council:gemini","slack_user_ids":["U_GEMINI"]}},
                  {{"seat":"cursor","reviewer":"council:cursor","slack_user_ids":["U_CURSOR"]}}
                ]
              }},
              "origin":[{origin}],
              "slack":[{slack}]
            }}"#
        )
    }

    #[test]
    fn slack_seats_and_origin_ids_become_one_document() {
        let text = sources(
            r#"{"author_id":"council:cursor","body":"enki-verdict: PASS\npr: 10\nhead: abc123\n","at":"2026-12-03T00:00:00Z"}"#,
            r#"{"user":"U_GEMINI","text":"enki-verdict: PASS WITH NOTES pr: 10 head: abc123","ts":"100.0"}"#,
        );
        let document = council_document(&text).expect("document");
        assert!(document.contains("\"reviewer\":\"council:cursor\""));
        assert!(document.contains("\"reviewer\":\"council:gemini\""));
        assert!(document.contains("\"result\":\"PASS WITH NOTES\""));
        assert!(document.contains("\"head_sha\":\"abc123\""));
    }

    #[test]
    fn messages_from_outside_the_roster_and_the_wrong_head_are_ignored() {
        let text = sources(
            r#"{"author_id":"user_stranger","body":"enki-verdict: PASS\npr: 10\nhead: abc123\n","at":"2026-12-03T00:00:00Z"}"#,
            r#"{"user":"U0CMAMUM7V5","text":"enki-verdict: PASS\npr: 10\nhead: abc123\nSent using Cursor","ts":"100.0"},{"user":"U_GEMINI","text":"enki-verdict: PASS\npr: 10\nhead: stale\n","ts":"101.0"}"#,
        );
        let document = council_document(&text).expect("document");
        assert!(document.contains("\"verdicts\":[]"));
    }

    #[test]
    fn the_later_verdict_for_a_seat_replaces_the_earlier_one() {
        let text = sources(
            "[]",
            r#"{"user":"U_GEMINI","text":"enki-verdict: BLOCK\npr: 10\nhead: abc123\n","ts":"100.0"},{"user":"U_GEMINI","text":"enki-verdict: PASS\npr: 10\nhead: abc123\n","ts":"200.0"}"#,
        );
        let fixed = text.replace("\"origin\":[[]],", "\"origin\":[],");
        let document = council_document(&fixed).expect("document");
        assert!(document.contains("\"result\":\"PASS\""));
        assert!(!document.contains("BLOCK"));
    }
}
