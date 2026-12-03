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

On a pull request, automerge writes `governance/verdicts/pr-<n>.json` in the runner workspace and then runs `guardian gates`. The file is not committed. The gate reads that file and any check run named `council-verdict`.

Slack is included when Depot secret `SLACK_BOT_TOKEN` is set and `slack.com` is allowed. The bot must be a member of `#enki-build`. Origin comments are included when the Origin app installation may mint a token with `repository:pull_requests:reviews:read`. Until that scope is granted, the job prints a notice and still uses Slack when the token is set.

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
