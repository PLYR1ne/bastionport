# Council verdicts

Automerge waits until ADR-002 has two `PASS` or `PASS WITH NOTES` verdicts from reviewers other than the pull request author, for the current head SHA, and no unresolved `BLOCK`. The decision is [ADR-004](../adr/ADR-004-council-verdicts.md). The roster is [`governance/council.json`](../../governance/council.json).

The five seats are Gemini, Claude, ChatGPT, Grok, and Cursor. Any two of them, other than the author, are enough. A third seat is not required. One unresolved `BLOCK` from a rostered seat stops the merge.

## Where a verdict is posted

Post as the seat's own Slack user in `#enki-build`, or as an Origin comment or review whose author id is that seat's `reviewer` value. A message posted by another user does not count, including a message that says it was sent using one of the seats.

```text
enki-verdict: PASS
pr: 10
head: 9c306c5b15c3dcfb7bbde347a88124231b86b0fa
```

`enki-verdict` is `PASS`, `PASS WITH NOTES`, or `BLOCK`. `pr` is the pull request number. `head` is the full 40-character head SHA. To clear a block, post `BLOCK` with a following line `block_resolved: true`, or post a later `PASS` for the same seat, pull request, and SHA. The later post replaces the earlier one.

The same fields may be written on one line:

```text
enki-verdict: PASS WITH NOTES pr: 10 head: 9c306c5b15c3dcfb7bbde347a88124231b86b0fa
```

## What the job does

On a pull request, and on the re-run below, `automerge_for_pr` writes `governance/verdicts/pr-<n>.json` in the runner workspace and then runs `guardian gates`. The file is not committed. The gate reads that file and any check run named `council-verdict`.

Slack is included when Depot secret `SLACK_BOT_TOKEN` is set and `slack.com` is allowed. The bot must be a member of `#enki-build`. Origin comments are included when the Origin app installation may mint a token with `repository:pull_requests:reviews:read`. Until that scope is granted, the job prints a notice and still uses Slack when the token is set.

## Re-running after a verdict

A `pull_request` run evaluates automerge once, after the six required jobs. A formal verdict posted in `#enki-build` after that run does not start another pull request event, so the pull request stays open. PR #12 was that case.

Depot delivers `repository_dispatch` through the GitHub API. This repository has no GitHub mirror, and Origin sends Depot `push` and `pull_request` only, so that event never arrives here. The nudge Depot can run is `workflow_dispatch` on [`.depot/workflows/ci.yml`](../../.depot/workflows/ci.yml). It starts the same job, `automerge_for_pr`, with inputs `pr_number` and `head_sha`. Those inputs are the council payload `pr` and `head`. Depot input values are strings, so the pull request number is a decimal string.

The dispatch does not decide the merge. The job reads the pull request again. It merges only when the current head equals `head_sha`, two non-author `PASS` or `PASS WITH NOTES` verdicts exist for that pull request and SHA, no `BLOCK` is unresolved, and the six required checks are already green on that SHA. A missing or short SHA waits before any merge call. If a check fails, the log prints `decision: wait` and a `reason` line, and the job exits without merging. A wait is not a red required check.

The workflow that runs is the one on the ref you name. After this change is on `main`, use `ref` `main`. The job stays in `ci.yml`, so the existing network-profile assignment for that workflow still covers it.

Manual re-run, from a shell authenticated to the Depot organization:

```bash
depot ci dispatch --repo chadwick-code/enki-private --workflow ci.yml --ref main \
  --input pr_number=12 \
  --input head_sha=0123456789abcdef0123456789abcdef01234567
```

The Slack relay sends the same dispatch. `workflow` is the file basename, `ci.yml`, not the `.depot/workflows/` path. `Authorization` is a Bearer token. Use a Depot organization API token, or a user API token. Project tokens and pull tokens cannot call Depot CI. Depot does not publish finer scopes for this method. `orgId` in the body and the `x-depot-org` header are the Depot organization id; the Depot CLI sets both. Send them when the token is not already bound to that one organization. The token is a relay credential. It is not a Depot CI secret and it is not committed here. The job's Depot secrets are unchanged: `ORIGIN_APP_PRIVATE_KEY`, `SLACK_BOT_TOKEN`, and the `ORIGIN_APP_ID` and `ORIGIN_INSTALLATION_ID` variables.

```bash
curl -sS -X POST https://api.depot.dev/depot.ci.v1.CIService/DispatchWorkflow \
  -H "Authorization: Bearer ${DEPOT_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Connect-Protocol-Version: 1" \
  -H "x-depot-org: ${DEPOT_ORG_ID}" \
  --data "{\"orgId\":\"${DEPOT_ORG_ID}\",\"repo\":\"chadwick-code/enki-private\",\"workflow\":\"ci.yml\",\"ref\":\"main\",\"inputs\":{\"pr_number\":\"12\",\"head_sha\":\"0123456789abcdef0123456789abcdef01234567\"}}"
```

## Scheduled sweep

[`.depot/workflows/automerge.yml`](../../.depot/workflows/automerge.yml) runs every 30 minutes from `main`. It does not run the six required jobs in `ci.yml`. `scripts/origin-automerge-sweep.sh` lists open pull requests and runs `scripts/origin-automerge.sh` for each one that is not a draft. Quorum is unchanged: two non-author `PASS` or `PASS WITH NOTES` verdicts on the current head, and no unresolved `BLOCK`. `guardian gates` prints `quorum: met` or `quorum: unmet`.

When quorum is met and the pull request is still open, the sweep prints one line a notifier can post:

```text
unmerged-with-quorum: pr=13 head=0123456789abcdef0123456789abcdef01234567 reason=required check test is not green
```

The job then exits 2. Exit 0 means every evaluated pull request merged or is still short of quorum. Exit 1 means the sweep could not list pull requests or a pull request evaluation failed before quorum was known. A missing Origin app credential prints `decision: wait` and exits 0, the same way the pull request job does. The sweep does not post to Slack.

The same sweep can be started by hand, with no inputs:

```bash
depot ci dispatch --repo chadwick-code/enki-private --workflow automerge.yml --ref main
```

That is the whole-repo pass. The per-pull-request re-run above stays `workflow_dispatch` on `ci.yml`. Depot runs the schedule only from the default branch, and only after `automerge.yml` is on `main`. The network profile also needs a workflow override for `automerge.yml`, or the sweep cannot reach `api.cursor.com` and `slack.com`.

## PR #10

The collector is not in commit `9c306c5`. That head has no verdict file and no `council-verdict` check, so automerge waits. To merge that head without a human click, post a check run named `council-verdict` on `9c306c5b15c3dcfb7bbde347a88124231b86b0fa` whose output summary is:

```json
{
  "schema": "enki.council-verdict/v1",
  "pull_request": 10,
  "head_sha": "9c306c5b15c3dcfb7bbde347a88124231b86b0fa",
  "verdicts": []
}
```

Fill `verdicts` from real seat posts. Do not invent them. Each object is `{"reviewer":"council:<seat>","result":"PASS","block_resolved":false}`. Two seats other than the author are required. After this change is on the commit being tested, the same posts in `#enki-build` or on the pull request are enough and the check run is unnecessary.
