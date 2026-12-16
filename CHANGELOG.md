# Changelog

## 1.3.0

- **Ticket check, off by default.** `checks.ticket: review` (or `block`) asks that a pull request names the ticket it was made for. `ticket_projects` says which keys count. In hosted mode the tracker connected to the project is asked whether the ticket exists and is still open.
- **Comparison with the ticket, off by default, GitHub App only.** `checks.conformance: review` has a model read the change beside its Jira or GitHub ticket and list what was asked for and not done, and what was done and not asked for. It can only ask for a human approval: it never passes a change and never blocks one, whatever level is set. The engine and this Action call no model.
- **The attestation names controls.** `predicate.controls` lists the SOC 2 and ISO/IEC 27001 controls the statement is evidence for, and which part of it. `checks` gains `ticket` and `conformance` (counts only: what a ticket says is not put in a statement). The `predicateType` is unchanged.
- The workflow example also runs on `edited`, so adding the ticket to the title re-checks the pull request.

**Upgrading on `@v1`:** nothing changes until you turn a check on. If you use `checks.ticket`, add `edited` to the `pull_request` types in your workflow.

## 1.2.0

- **Dependencies check, on by default at `review`.** A dependency a pull request adds or moves to a version with a known vulnerability needs a human approval; `checks.dependencies: block` stops the merge on a high or critical one. Looked up in OSV from the runner. Only the package name, ecosystem and version are sent. Reads `requirements*.txt`, `package.json`, `package-lock.json`, `yarn.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `go.mod`, `Cargo.lock` and `Gemfile.lock`. If OSV cannot be reached the gate asks for a human and says why.
- **Rules for one agent** (`agents:` in the rules file). An entry applies to that agent's pull requests and can only tighten the rules above it.
- **`evolune-gate check`**: the same checks on your own machine, over `git diff`, with `install-hook` for a pre-push or pre-commit hook and a pre-commit hook id.
- New inputs: `dependency-lookup`, `osv-api-url`.
- The attestation's `checks` gains `dependencies`, and `policy.rules` gains `applied_agent`. The `predicateType` is unchanged.

**Upgrading on `@v1`:** a pull request that adds a vulnerable dependency will need a human approval, and the Action makes one outbound call to `api.osv.dev` when a manifest changes. To keep the 1.1 behaviour, set `checks: {dependencies: off}` or `dependency-lookup: false`.

## 1.1.0

The gate now judges what is in a pull request as well as who approved it.

- **Secrets check, on by default.** A key, token or password in the lines a pull request adds blocks the merge. Named provider formats (AWS, GitHub, Stripe, Slack, Anthropic, OpenAI, Google, npm, PyPI, private keys, database URLs) block; a generic `password = "..."` asks for a human approval. The matched text is never printed, stored or sent.
- **Migrations check, on by default at `review`.** A dropped table or column, a `TRUNCATE`, a type change, a required column with no default or a rename in an Alembic, Django or SQL migration needs a human approval, even with `min_approvers: 0`. Set `checks.migrations: block` to stop the merge instead.
- **Other scanners through SARIF** (`sarif-path`). Their findings are judged by the same rules (`checks.sarif`, default `high`), and `required_scanners` makes the gate wait until a named scanner has reported.
- **Waivers (hosted mode).** A named person accepts one finding with a reason and an end date; it is in the audit ledger and in the signed attestation.
- **The attestation records the checks:** what was covered, every finding (rule, file, line, fingerprint) and every waiver. The `predicateType` is unchanged; the new fields are additions.
- In hosted mode the scan runs on the runner and only the findings are sent. The diff is not.
- New outputs: `findings`, `blocking-findings`.

**Upgrading on `@v1`:** a pull request that adds a real key will start to fail, and one with a destructive migration will need a human approval. To keep the 1.0 behaviour, set `checks: {secrets: off, migrations: off, sarif: off}`.

## 1.0.2

Security fixes from a pre-production review.

- **An approval of an older commit no longer counts.** A human approved commit A, the agent pushed commit B, and the gate passed B on that approval. Only an approval of the pull request's latest commit now counts (`require_fresh_approval`, on by default; set it to `false` to go back).
- **A pull request too large for GitHub to list in full fails closed.** The gate read at most 300 files, so a protected path or a size cap could hide past them. It now reads up to GitHub's own caps (3000 files, 250 commits) and, when GitHub returns fewer than the pull request has, requires a human, and a protected-path approver when there are protected paths. Size caps use GitHub's count.
- **The gate's comment can no longer be pre-empted.** Anyone could paste the comment marker into a comment of their own and the gate would try to edit it. Only a comment written by a bot account is treated as the gate's.


## 1.0.1

Fixes found by an end-to-end test on a real repository. Upgrade by keeping `@v1`; to get the new reporting, update your workflow as in the README's Quick start.

- **Security: a pull request could relax its own rules.** The gate read `.evolune/gate.yml` from the checkout, which on a pull request is the pull request's own version, so a change that set `min_approvers: 0` approved itself. The rules are now always read from the base branch through the API, and a pull request that edits the rules file always needs a human approval. The GitHub App read the file at the pull request's head commit and is fixed the same way.
- **The verdict is now one commit status, `Evolune Gate`, that every run updates** (success, pending or failure). Before, each run left its own job result, so a pull request stayed red after a valid approval because the failing run from when it was opened was still there. Require the status in your branch rule and set `fail-on: never`. This needs `statuses: write`; without it the gate warns and carries on as before. The GitHub App now updates its existing check run on the same commit instead of adding a new one.
- No checkout step is needed any more.
- The README now says that private repositories on GitHub's Free plan cannot require status checks, so there the gate cannot block a merge.

## 1.0.0

First public release.

- Identifies the agent behind a pull request: Claude Code, GitHub Copilot coding agent, OpenAI Codex, Devin, Cursor, Google Jules, Gemini, Amazon Kiro, OpenHands, Aider, Sweep, Factory and EvoluneOS, with Dependabot and Renovate classed as automation. Each identification carries a confidence level and the human operator.
- Enforces one approval policy at the merge from `.evolune/gate.yml`: minimum human approvals, the operator cannot approve their own agent's work, bots never count, protected paths with named approvers, size caps, and allowed or blocked agents.
- Writes an in-toto Statement v1 in a DSSE envelope for every verdict. Hosted mode signs it with Ed25519; local mode writes it unsigned with its digest.
- Hosted mode: with an Evolune API key, the workspace's approval policy is laid over the repository file and verdicts are recorded in the workspace.
- `evolune-gate-verify` checks a signed attestation against the published public key.
