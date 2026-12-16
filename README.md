# Evolune Gate

**Every AI coding agent now governs itself inside its own console. Nothing governs the merge across all of them.**

Evolune Gate is a GitHub Action (and a GitHub App) that works out *which* agent authored a pull request — Claude Code, GitHub Copilot, OpenAI Codex, Devin, Cursor, Jules, Kiro, OpenHands, Aider and more — and enforces one approval policy at the merge, whichever tool opened it:

- **A human who is not the agent's operator must approve.** The person who ran the agent cannot wave its work through.
- **Protected paths need a named approver.** `infra/**`, migrations, workflows — whatever you list.
- **Bots never count as approvers.** A review bot's "LGTM" is advice, not sign-off.
- **A signed attestation is produced for every verdict** — an in-toto Statement in a DSSE envelope — so an auditor can prove who approved what, under which policy, without trusting anyone's dashboard.

No Evolune account is needed. Add the Action, optionally add a rules file, done.

## Quick start

```yaml
# .github/workflows/evolune-gate.yml
name: Evolune Gate
on:
  pull_request:
    types: [opened, edited, synchronize, reopened, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]
permissions:
  contents: read
  pull-requests: write
  statuses: write
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: evolune-Product/gate@v1
        with:
          fail-on: never
```

No checkout step is needed: the gate reads the pull request and the rules through the API.

## Enforcing it

The gate reports its verdict as one commit status named **`Evolune Gate`**, and every run updates that same status: **success** when the policy is met (or the change is not agent-authored), **pending** while approvals are missing, **failure** when it is blocked.

To make the policy binding, add a branch protection rule or ruleset on your default branch that **requires the `Evolune Gate` status**. A pull request then cannot merge until the gate passes, and it turns green the moment the right approval lands.

- Require the **status**, not the job. The job runs once per event (opened, each review, each push), and GitHub keeps every run's result, so an early failing run would stay red beside the later passing one. That is why the Quick start sets `fail-on: never`.
- **Private repositories on GitHub's Free plan cannot require status checks.** GitHub only offers branch protection there on public repositories or paid plans. Without it, the gate still evaluates, comments and sets its status, but it cannot stop a merge; it is advice.

## Rules file (optional)

`.evolune/gate.yml` in the repository root. **The gate always reads it from the pull request's base branch**, never from the pull request itself, so a change cannot relax the rules that judge it. A pull request that edits the rules file always needs at least one human approval, and its new rules apply only once it is merged.

```yaml
gate:
  min_approvers: 1
  operator_cannot_approve: true
  protected_paths: ["infra/**", "db/migrations/**", ".github/workflows/**"]
  protected_path_approvers: [your-cto, platform-lead]
  blocked_agents: []          # vendor keys, e.g. [unknown_bot]
  scope: agents               # or "all" to gate human PRs the same way
```

Every key is optional; see [`examples/gate.yml`](examples/gate.yml) for all of them.

## Content checks

Since 1.1.0 the gate also reads the lines a pull request **adds**:

| Check | Finds | Default |
|---|---|---|
| `secrets` | Committed keys and tokens (AWS, GitHub, Stripe, Slack, Anthropic, OpenAI, Google, npm, PyPI, private keys, database URLs with a password) and literals assigned to names like `password` or `api_key` | `block` |
| `migrations` | In Alembic, Django and `.sql` migrations: dropped tables and columns, `TRUNCATE`, column type changes, a required column with no default, renames. A `downgrade()` is not read: undoing a migration is supposed to drop what it made | `review` |
| `dependencies` (1.2.0) | A dependency the pull request adds or moves to a version with a known vulnerability, looked up in [OSV](https://osv.dev) | `review` |

```yaml
gate:
  checks:
    secrets: block        # block | review | off
    migrations: review
    dependencies: review
    sarif: high           # other scanners: the severity that blocks, or off
    ticket: off           # the pull request must name its ticket
    conformance: off      # compare the change with the ticket (GitHub App only)
  required_scanners: []   # e.g. [semgrep]: the gate waits until it has reported
```

- **`block`**: a high or critical finding fails the gate until it is fixed. A lesser one (a generic `password = "..."` the gate cannot be sure of) needs a human approval. **`review`**: every finding needs a human approval, even when `min_approvers` is 0.
- A finding names the rule, the file and the line. **The matched text is never printed, stored or sent**, in the comment, the attestation or hosted mode.
- Placeholders (`AKIAIOSFODNN7EXAMPLE`, `your_api_key`, `${{ secrets.X }}`) and values read from the environment are not findings.
- A file GitHub returns no diff for (too large) cannot be checked, so the pull request then needs a human approval.
- The checks run on the same pull requests as the rest of the gate: agent-authored ones, or every one with `scope: all`.

### Dependencies

When a pull request touches a manifest or lock file, the gate reads the dependencies it **adds or moves** and asks OSV whether each version has a known vulnerability. A dependency the pull request does not touch is not looked up: this is a check on the change, not an audit of the repository.

- Read from: `requirements*.txt` (pinned lines), `package.json`, `package-lock.json`, `yarn.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`. A range in `package.json` (`^4.17.15`) is looked up at its lowest version.
- One finding per package: how many vulnerabilities, the most severe, and the versions that fix them. Advisories that name the same vulnerability are counted once. A package published as malware is always critical.
- At `review` (the default) a vulnerable dependency needs a human approval. At `block`, a high or critical one fails the gate until the version is changed or the finding is waived.
- **What is sent to OSV is the package name, its ecosystem and the version.** No code, no file path and no repository name. Set `dependency-lookup: false` to send nothing, or `osv-api-url` to use a mirror.
- If OSV cannot be reached the gate says so and asks for a human approval. A lookup that failed is never reported as "nothing found".
- A waiver covers that package version and the vulnerabilities known at the time. A vulnerability published later is a new finding.

### Tickets

Off by default. Two checks, for teams that work from tickets:

```yaml
gate:
  checks:
    ticket: review         # block | review | off
    conformance: review    # review | off
  ticket_projects: [PAY]   # or [GH] for this repository's own issues
```

**`ticket`** asks that the pull request names one: `PAY-12` in the title, branch, description or a commit, or `Closes #12` for a GitHub issue. On its own the gate can only see that a key is there. In hosted mode it also asks the Jira or GitHub connection of the project linked to this repository: a key that does not exist is a finding, and so is a ticket that is already closed. If the tracker cannot be reached, the pull request needs a human approval. This check is a fixed rule.

**`conformance`** has a model read the change beside the ticket and list what the ticket asks for that is not there, and what is there that the ticket does not ask for. It is different in kind from every other check, so:

- It can only ask for a human approval. It never passes a change and never blocks one; `block` is read as `review`.
- It runs on the GitHub App only, with the model key of your own Evolune workspace. The Action never calls a model.
- The change and the ticket are sent to that model provider. Lines that look like credentials are removed first, and a file with a private key is left out.
- It does not run for a pull request from a fork.
- The comment, the status and the attestation say how many points differ, not what the ticket says. The points are on the Gate page.

### Rules for one agent

Some agents get a shorter leash. An entry under `agents:` applies to pull requests from that agent, on top of the rules for everyone:

```yaml
gate:
  min_approvers: 1
  agents:
    devin:
      min_approvers: 2
      protected_paths: ["db/**"]
      checks: { migrations: block }
    unknown_bot:
      block: true
```

**An entry can only tighten.** More approvals, more protected paths, a smaller size cap, a stricter check. An entry that asks for less than the rules above it (or less than the workspace policy, in hosted mode) is ignored for that key, so a rules file cannot exempt an agent. Keys an entry may set: `min_approvers`, `min_review_score`, `max_files_changed`, `max_diff_lines`, `protected_paths`, `required_scanners`, `operator_cannot_approve`, `require_fresh_approval`, `checks`, and `block: true`. The agent keys are listed in [`examples/gate.yml`](examples/gate.yml). The comment and the attestation say when an agent's entry applied.

### Before you push

The same checks run on your own machine, over `git diff`, before a pull request exists:

```bash
pip install "evolune-gate[yaml] @ git+https://github.com/evolune-Product/gate@v1"

evolune-gate check                 # what you are about to push
evolune-gate check --staged        # what you are about to commit
evolune-gate check --base main     # everything this branch adds to main
evolune-gate install-hook          # run it before every push (--hook pre-commit for commits)
```

It exits 1 when something would block the merge. A finding that only needs a human approval is printed and does not stop the push (`--strict` makes it). `--offline` skips the dependency lookup, so nothing leaves the machine. `--agent claude_code` applies that agent's rules; otherwise the agent is read from the commits. With [pre-commit](https://pre-commit.com), use the `evolune-gate` hook id from this repository.

This is a convenience, not the control. A hook can be skipped with `--no-verify`; the gate on the pull request cannot. The local check reads the rules file in your working tree and knows nothing of the workspace policy or of waivers, which live on the server.

### Other scanners

Any scanner that writes [SARIF](https://sarifweb.azurewebsites.net/) joins the same verdict: Semgrep, Trivy, gitleaks, CodeQL and others. Run it earlier in the job and pass the file:

```yaml
      - run: semgrep scan --sarif --output semgrep.sarif || true
      - uses: evolune-Product/gate@v1
        with:
          sarif-path: semgrep.sarif        # paths or globs, comma separated
```

A result at or above `checks.sarif` (default `high`) on a file the pull request touches blocks; lower ones are listed and decide nothing. A SARIF path that matches no file fails the job: a scanner that crashed must not look like one that found nothing.

### Waivers

A finding that is a false positive, or a risk someone accepts, is **waived**, not ignored. In hosted mode a person who administers the workspace waives it on the Gate page with a reason and an end date (90 days at most). The waiver is written to the audit ledger and into every signed attestation while it applies, and it covers that finding in that repository only. Local mode has no waivers: fix the finding, or set the check to `review`.

## What it detects

| Vendor | Signals |
|---|---|
| Claude Code | `Co-Authored-By: Claude <noreply@anthropic.com>`, "Generated with Claude Code" |
| GitHub Copilot coding agent | `copilot-swe-agent[bot]` author, Copilot co-author trailer, `copilot/` branches |
| OpenAI Codex | `codex/` branches, Codex connector bot, co-author trailer |
| Devin | `devin-ai-integration[bot]`, "Link to Devin run" |
| Cursor | `cursoragent`, `Cursor Agent <cursoragent@cursor.com>`, `cursor/` branches |
| Google Jules, Gemini, Amazon Kiro, OpenHands, Aider, Sweep, Factory, EvoluneOS | bot logins, trailers, branch prefixes |
| Dependabot, Renovate | classified as automation, not AI |

A disclosed signal (bot author, co-author trailer) is **high** confidence; a branch prefix or message marker alone is **medium**; an unrecognised `[bot]` author is **low** and reported as `unknown_bot`. The **operator** — the accountable human — is the PR author for a human-opened PR, otherwise the "Requested by" line, the assignee, or the first human committer.

## Hosted mode

With an Evolune API key (scope `gate:write`), the Action sends the PR context to your Evolune workspace:

- your project's **approval policy** is laid over the repo file (min approvers, protected paths, size caps, review-score floor),
- the attestation comes back **signed** with the platform key published at `GET /gate/public-key`,
- every verdict lands on the **Gate page** and in the hash-chained audit ledger.

```yaml
      - uses: evolune-Product/gate@v1
        with:
          evolune-api-key: ${{ secrets.EVOLUNE_API_KEY }}
```

Or install the **Evolune Gate GitHub App** instead of the Action: it keeps one `Evolune Gate` check run and one comment per PR up to date, with no workflow file at all. Require that check in your branch rule.

## Verifying an attestation

```bash
pip install "evolune-gate[verify] @ git+https://github.com/evolune-Product/gate@v1"
evolune-gate-verify evolune-gate-attestation.intoto.json --api https://api.evoluneos.com
```

Exit codes: `0` the signature verifies, `1` it does not, `2` the attestation is unsigned (local mode). Pass `--public-key` instead of `--api` to verify offline against a key you already hold.

The envelope is standard [DSSE](https://github.com/secure-systems-lab/dsse) over an [in-toto Statement v1](https://github.com/in-toto/attestation); `predicateType` is `https://evoluneos.com/attestations/governed-change/v1`. Local-mode attestations are unsigned (a runner has no key to sign with) and carry the statement and its digest only.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `github-token` | `${{ github.token }}` | Reads the PR and the base-branch rules; posts the comment and status |
| `evolune-api-key` | — | Hosted mode |
| `evolune-api-url` | `https://api.evoluneos.com` | Hosted mode endpoint |
| `config-path` | `.evolune/gate.yml` | Rules file, read from the base branch |
| `comment` | `true` | Post and keep updating one PR comment |
| `status-context` | `Evolune Gate` | Commit status to set and keep updating (`statuses: write`); `none` turns it off |
| `fail-on` | `needs_approval` | When the job itself fails: `needs_approval`, `blocked` or `never`. Use `never` when a branch rule requires the status |
| `attestation-path` | `evolune-gate-attestation.intoto.json` | Where the attestation is written |
| `sarif-path` | — | SARIF files from other scanners (paths or globs, comma separated) |
| `dependency-lookup` | `true` | Look changed dependencies up in OSV. Only package names and versions are sent |
| `osv-api-url` | — | An OSV mirror to use instead of `https://api.osv.dev` |

Outputs: `status`, `agent`, `operator`, `attestation-path`, `attestation-digest`, `details-url`, `findings`, `blocking-findings`.

## Versions

`@v1` follows the latest 1.x release; pin `@v1.3.0` (or a commit SHA) for an exact version. Releases are listed in [CHANGELOG.md](CHANGELOG.md).

## Runners and forks

- The Action runs on the runner's own `python3` (3.10 or newer) with nothing to install: Linux and macOS runners. PyYAML is used to read the rules file when present; a JSON rules file needs nothing at all.
- On a pull request **from a fork**, GitHub gives the job a read-only token and no secrets. The gate still evaluates, and the verdict is in the job summary, but it cannot post its comment or its status, and hosted mode is unavailable. If your branch rule requires the `Evolune Gate` status, a fork's pull request waits until a maintainer merges it another way. For repositories that take many fork contributions, install the GitHub App instead: it reports on forks too.

## Design notes

- `evolune_gate/engine.py` is pure Python, standard library only, and is the same file the Evolune backend runs. A verdict never depends on which path produced it.
- Approval counting uses the **latest review state per login**: a later "changes requested" cancels an earlier approval.
- **Only an approval of the latest commit counts** (`require_fresh_approval`, on by default). A push after the approval needs a fresh one, the same as GitHub's "dismiss stale approvals".
- If GitHub returns fewer files or commits than the pull request has (it caps at 3000 files and 250 commits), the gate fails closed: a human must approve, and a protected-path approver when you have protected paths.
- The engine and the Action never call a model: every check they make is a fixed rule. The same pull request gets the same verdict, with one exception: the dependency check reflects what OSV knows on the day, so a vulnerability published later can change it. The optional comparison with a ticket is made by a model, outside the engine, and the engine lets it do one thing: ask for a human.
- The attestation lists the SOC 2 and ISO/IEC 27001 controls it is evidence for (`predicate.controls`). That is a pointer for an auditor, not a claim that a control is met.
- It reads what GitHub records about the pull request and, since 1.1.0, the lines the pull request adds. That reading happens on your runner. In hosted mode the findings are sent to Evolune and the diff is not.
- The only thing sent to a third party is the dependency lookup: a package name and a version, to OSV. It can be switched off.

Apache-2.0. Built by [Evolune EdgeTech](https://evolune.in) — see [evoluneos.com/the-gate](https://evoluneos.com/the-gate).
