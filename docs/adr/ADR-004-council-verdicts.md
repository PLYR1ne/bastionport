# ADR-004: Council verdicts for automerge

- **Status:** Proposed
- **Date:** 2026-12-03
- **Decider:** Chadwick, repository owner
- **Supersedes:** none
- **Superseded by:** none

## Context

ADR-002 merges a pull request only when two reviewers other than the author record `PASS` or `PASS WITH NOTES` for that pull request and that head SHA, and no `BLOCK` is unresolved. The record is `governance/verdicts/pr-<n>.json` or a check run named `council-verdict`.

On PR #10 the required CI jobs were green and the automerge job exited 0. The pull request stayed open. The checkout had no verdict file, and the head had no `council-verdict` check run, so `guardian gates` printed `decision: wait` and `reason: no council verdict is recorded`. The script treats wait as success so a missing credential or a missing verdict does not turn the required jobs red.

The file also cannot be committed onto the head it names. The gate compares `head_sha` to the pull request head, and a commit's SHA depends on the bytes in that commit. Writing the file into the pull request changes the head and the recorded SHA no longer matches.

The council reviews in Slack `#enki-build`. The seats are Gemini, Claude, ChatGPT, Grok, and Cursor. Messages Chadwick posts, including ones marked as sent using one of those seats, are not that seat speaking.

## Decision

`governance/council.json` is the roster. Each seat has a stable reviewer id `council:<seat>` and the Slack user ids of the bots that speak for that seat. ADR-002's quorum does not change: two non-author passes, and no unresolved `BLOCK`. The roster only decides who may cast a verdict. Five seats do not raise the quorum to five.

A verdict is these lines, in Slack `#enki-build` or in an Origin pull request comment or review body:

```text
enki-verdict: PASS
pr: 10
head: <full 40-character head sha>
```

`PASS WITH NOTES` and `BLOCK` are the other results. `block_resolved: true` on its own line clears a block. A single line with the same fields is accepted. The head must be the full SHA. One seat's later message for that same pull request and SHA replaces its earlier one.

The automerge job writes `governance/verdicts/pr-<n>.json` in the workspace after checkout and before `guardian gates`. It does not commit the file. `guardian council` attributes messages. It does not merge. A Slack message counts only when its user id is on a seat. An Origin comment counts only when its author id equals that seat's reviewer id. Other authors, including Chadwick's Slack user, are ignored. The reviewer field in the document is the seat id, not a name claimed in the message.

Slack is read only when the Depot secret `SLACK_BOT_TOKEN` is set. The bot must be in `#enki-build`, and `slack.com` must be on the network profile. Without the secret, the job says so and still reads Origin comments. Origin comment reads use a second installation token that asks for `repository:pull_requests:reviews:read`. If the installation does not grant that scope, the job says so and does not fail the required checks. The merge token's scopes are unchanged.

## Consequences

- A pull request still needs two rostered passes on its current head. Pushing a new commit requires new verdicts for the new SHA.
- PR #10 does not gain this collector until this change is on the commit automerge checks out. Its current head can be merged by a `council-verdict` check run, described in [the council doc](../governance/council-verdicts.md), or by a one-time human merge.
- Replacing `council:<seat>` with a real Origin actor id is a roster edit. It is not a per-pull-request action.
