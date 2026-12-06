#!/usr/bin/env bash
# Evaluate ADR-002 gates and merge through Origin's Merge Pull Request API.
# Do not arm native merge-when-ready. Installation user tokens and service
# accounts are refused for that operation, so this script calls Merge Pull Request.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# shellcheck disable=SC1091
source "${root}/scripts/origin-lib.sh"

# workflow_dispatch sets REQUIRE_OBSERVED_SHA. The pinned head is an input,
# not a decision: a missing or short SHA waits, and the gates below still
# require the pull request head, two non-author passes, and no open BLOCK.
pr_number="${PR_NUMBER:-}"
if [[ "${REQUIRE_OBSERVED_SHA:-}" == "true" && ! "$pr_number" =~ ^[0-9]+$ ]]; then
  printf 'decision: wait\n'
  printf 'reason: dispatch pr_number must be a pull request number\n'
  exit 0
fi
if [[ "${REQUIRE_OBSERVED_SHA:-}" == "true" ]]; then
  pinned=$(printf '%s' "${HEAD_SHA:-}" | tr '[:upper:]' '[:lower:]')
  if [[ ! "$pinned" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'decision: wait\n'
    printf 'reason: dispatch head must be a 40-character sha\n'
    exit 0
  fi
  HEAD_SHA="$pinned"
elif [[ -n "${HEAD_SHA:-}" ]]; then
  HEAD_SHA=$(printf '%s' "$HEAD_SHA" | tr '[:upper:]' '[:lower:]')
fi

if ! origin_app_configured; then
  printf 'decision: wait\n'
  printf 'reason: ORIGIN_APP_PRIVATE_KEY, ORIGIN_APP_ID, or ORIGIN_INSTALLATION_ID is not configured\n'
  exit 0
fi

command -v jq >/dev/null
command -v openssl >/dev/null
command -v curl >/dev/null

if [[ ! "$pr_number" =~ ^[0-9]+$ ]]; then
  printf 'PR_NUMBER must be the pull request number\n' >&2
  exit 1
fi

owner="$(origin_owner)"
repo="$(origin_repo_name)"
token="$(origin_mint_token)"

pr_json=$(curl -fsS -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${pr_number}")
author=$(jq -r '[.author.user.id, .author.app.id, .author.serviceAccount.id] | map(select(. != null and . != "")) | .[0] // empty' <<<"$pr_json")
if [[ -z "$author" ]]; then
  printf 'pull request %s has no author id\n' "$pr_number" >&2
  exit 1
fi
head_sha=$(jq -r '.version.headSha // .head.sha // empty' <<<"$pr_json")
head_sha=$(printf '%s' "$head_sha" | tr '[:upper:]' '[:lower:]')
if [[ ! "$head_sha" =~ ^[0-9a-f]{40}$ ]]; then
  printf 'pull request %s has no head sha\n' "$pr_number" >&2
  exit 1
fi
printf 'pull request %s current head %s pinned head %s\n' "$pr_number" "$head_sha" "${HEAD_SHA:-unset}"
draft=$(jq -r 'if .draft then "true" else "false" end' <<<"$pr_json")
base_ref=$(jq -r '.base.ref // "main"' <<<"$pr_json")

paused=false
if [[ -f governance/AUTOMERGE_PAUSED ]]; then
  paused=true
fi
if jq -e '[.labels[]?.name] | index("governance/AUTOMERGE_PAUSED") or index("AUTOMERGE_PAUSED")' >/dev/null <<<"$pr_json"; then
  paused=true
fi
pause_body=$(mktemp)
pause_code=$(curl -sS -o "$pause_body" -w '%{http_code}' -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/contents?path=governance/AUTOMERGE_PAUSED&ref=${base_ref}")
rm -f "$pause_body"
case "$pause_code" in
  200) paused=true ;;
  404) ;;
  *)
    printf 'reading the emergency stop on %s returned HTTP %s\n' "$base_ref" "$pause_code" >&2
    exit 1
    ;;
esac

parent="none"
parent_number=$(jq -r '.stack.parentPullRequest.number // empty' <<<"$pr_json")
if [[ -n "$parent_number" ]]; then
  parent_json=$(curl -fsS -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${parent_number}")
  if jq -e '.merged == true' >/dev/null <<<"$parent_json"; then
    parent="merged"
  elif [[ "$(jq -r '.state' <<<"$parent_json")" == "closed" ]]; then
    parent="closed"
  else
    parent="open"
  fi
fi

checks='[]'
add_check() {
  local name="$1" conclusion="$2"
  if [[ -z "$conclusion" ]]; then
    return
  fi
  checks=$(jq -c --argjson checks "$checks" --arg name "$name" --arg conclusion "$conclusion" \
    '$checks + [{name:$name, conclusion:$conclusion}]' <<<"null")
}
add_check test "${CHECK_TEST:-}"
add_check clippy "${CHECK_CLIPPY:-}"
add_check guardian "${CHECK_GUARDIAN:-}"
add_check postgres-restart "${CHECK_POSTGRES_RESTART:-}"
add_check smoke-airgap "${CHECK_SMOKE_AIRGAP:-}"
add_check provenance "${CHECK_PROVENANCE:-}"

docs='[]'
COUNCIL_HEAD_SHA="$head_sha" COUNCIL_AUTHOR="$author" bash scripts/council-collect.sh
verdict_path="governance/verdicts/pr-${pr_number}.json"
if [[ -f "$verdict_path" ]]; then
  docs=$(jq -c --argjson docs "$docs" --slurpfile item "$verdict_path" '$docs + $item' <<<"null")
fi

page_token=""
while true; do
  if [[ -z "$page_token" ]]; then
    runs=$(curl -fsS -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/commits/${head_sha}/check-runs?pageSize=100")
  else
    encoded=$(jq -rn --arg token "$page_token" '$token | @uri')
    runs=$(curl -fsS -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/commits/${head_sha}/check-runs?pageSize=100&pageToken=${encoded}")
  fi
  while IFS= read -r run; do
    [[ -z "$run" ]] && continue
    name=$(jq -r '.name // empty' <<<"$run")
    run_id=$(jq -r '.id // .checkRunId // empty' <<<"$run")
    if [[ "$name" == "council-verdict" && -n "$run_id" ]]; then
      summary=$(jq -r '.output.summary // .output.text // empty' <<<"$run")
      if [[ -z "$summary" ]]; then
        detail_body=$(mktemp)
        detail_code=$(curl -sS -o "$detail_body" -w '%{http_code}' -H "Authorization: Bearer ${token}" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/check-runs/${run_id}")
        if [[ "$detail_code" == "200" ]]; then
          summary=$(jq -r '.output.summary // .output.text // empty' <"$detail_body")
        fi
        rm -f "$detail_body"
      fi
      if [[ -n "$summary" ]] && jq -e 'type == "object"' >/dev/null 2>&1 <<<"$summary"; then
        docs=$(jq -c --argjson docs "$docs" --argjson item "$summary" '$docs + [$item]' <<<"null")
      fi
      continue
    fi
    case "$name" in
      test | clippy | guardian | postgres-restart | smoke-airgap | provenance) ;;
      *) continue ;;
    esac
    status=$(jq -r '.status // empty' <<<"$run")
    conclusion=$(jq -r '.conclusion // empty' <<<"$run")
    if [[ "$status" != "completed" ]]; then
      mapped="pending"
    else
      case "$conclusion" in
        success) mapped="success" ;;
        failure | timed_out | cancelled | action_required | stale) mapped="failure" ;;
        *) mapped="pending" ;;
      esac
    fi
    add_check "$name" "$mapped"
  done < <(jq -c '.checkRuns // .check_runs // [] | .[]' <<<"$runs")
  page_token=$(jq -r 'if (.nextPageToken // "") != "" then .nextPageToken elif (.next_page_token // "") != "" then .next_page_token else empty end' <<<"$runs")
  [[ -z "$page_token" ]] && break
done

allow_merge_commit=$(jq -r '.allow_merge_commit' governance/merge-settings.json)
allow_squash_merge=$(jq -r '.allow_squash_merge' governance/merge-settings.json)
linear_history=$(jq -r '.linear_history' governance/merge-settings.json)

snapshot=$(mktemp)
jq -n \
  --argjson pull_request "$pr_number" \
  --arg head_sha "$head_sha" \
  --arg observed_sha "${HEAD_SHA:-}" \
  --arg author "$author" \
  --argjson draft "$draft" \
  --argjson paused "$paused" \
  --arg parent "$parent" \
  --argjson allow_merge_commit "$allow_merge_commit" \
  --argjson allow_squash_merge "$allow_squash_merge" \
  --argjson linear_history "$linear_history" \
  --argjson checks "$checks" \
  --argjson verdict_documents "$docs" \
  '{
    schema: "enki.gate-snapshot/v1",
    pull_request: $pull_request,
    head_sha: $head_sha,
    author: $author,
    draft: $draft,
    paused: $paused,
    parent: $parent,
    allow_merge_commit: $allow_merge_commit,
    allow_squash_merge: $allow_squash_merge,
    linear_history: $linear_history,
    checks: $checks,
    verdict_documents: $verdict_documents
  } + (if $observed_sha == "" then {} else {observed_sha: $observed_sha} end)' >"$snapshot"

output=$(cargo run -q -p guardian -- gates --file "$snapshot")
rm -f "$snapshot"
printf '%s\n' "$output"
decision=$(printf '%s\n' "$output" | sed -n 's/^decision: //p' | head -n 1)
if [[ "$decision" != "merge" ]]; then
  exit 0
fi
method=$(printf '%s\n' "$output" | sed -n 's/^merge_method: //p' | head -n 1)
# The read token may have aged while Cargo compiled. Mint a fresh five-minute token for the merge.
token="$(origin_mint_token)"
payload=$(jq -n --arg sha "$head_sha" --arg method "$method" '{expectedHeadSha:$sha, mergeMethod:$method}')
response=$(mktemp)
code=$(curl -sS -o "$response" -w '%{http_code}' -X POST -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' --data "$payload" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${pr_number}/merge")
if [[ "$code" != "200" ]]; then
  printf 'merge refused with HTTP %s\n' "$code" >&2
  cat "$response" >&2
  rm -f "$response"
  exit 1
fi
jq -r '"merged \(.mergeCommitSha // "unknown")"' <"$response"
rm -f "$response"
