"""Evolune Gate — GitHub Action entrypoint.

Reads the workflow event, fetches the pull request with the job's
GITHUB_TOKEN, works out which agent authored it, evaluates the policy, and
reports: a job summary, a PR comment it keeps updating, an attestation file,
and an exit code that fails the job when the policy is not met.

Two modes, chosen by whether `evolune-api-key` is set:

  local   everything runs here, from `.evolune/gate.yml`; the attestation is
          unsigned (no key on a runner to sign with)
  hosted  the context is sent to Evolune, the workspace's approval policy is
          laid over the repo file, and the attestation comes back signed by
          the platform key published at /gate/public-key

Content checks (committed secrets, destructive migrations) always run here,
on the runner, over the diff GitHub returns. In hosted mode the findings are
sent and the diff is not: source code never leaves the runner. Results from
other scanners join through `sarif-path`.

Dependencies the change adds or moves are looked up in OSV from here: a
package name and a version are sent, nothing else. `dependency-lookup: false`
switches that off.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from evolune_gate import config, github_api, osv  # noqa: E402
from evolune_gate.engine import (  # noqa: E402
    ENGINE_VERSION, RULE_FILES, STATUS_BLOCKED, STATUS_NEEDS_APPROVAL, STATUS_PASS, STATUS_SKIPPED, GateRules,
    build_statement, context_from_github, evaluate, findings_from_sarif, summary_markdown,
)

# How each verdict shows as the commit status a branch rule can require.
_STATUS_STATE = {STATUS_PASS: "success", STATUS_SKIPPED: "success",
                 STATUS_NEEDS_APPROVAL: "pending", STATUS_BLOCKED: "failure"}
_STATUS_LEAD = {STATUS_PASS: "Approved", STATUS_SKIPPED: "Not agent-authored; not gated",
                STATUS_NEEDS_APPROVAL: "Waiting", STATUS_BLOCKED: "Blocked"}


def _status_description(status: str, reasons: list[str]) -> str:
    lead = _STATUS_LEAD[status]
    if status in (STATUS_NEEDS_APPROVAL, STATUS_BLOCKED) and reasons:
        return f"{lead}: {reasons[0]}"
    return lead


def _input(name: str, default: str = "") -> str:
    return os.environ.get("INPUT_" + name.upper().replace("-", "_"), default).strip() or default


def _output(name: str, value) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{name}={value}\n")


def _summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(markdown + "\n")


def _event() -> dict:
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _pr_number(event: dict) -> int | None:
    pr = event.get("pull_request") or (event.get("issue") or {}).get("pull_request") and event.get("issue")
    if pr and pr.get("number"):
        return int(pr["number"])
    override = _input("pr-number")
    return int(override) if override.isdigit() else None


def _load_sarif(ctx, spec: str) -> None:
    """Add the findings of every SARIF file matching `spec` (paths or globs,
    separated by commas or new lines) to the context. A file that is named
    and cannot be read is an error, not an empty report: a scanner that
    crashed must not look like a scanner that found nothing."""
    for pattern in [p.strip() for p in spec.replace("\n", ",").split(",") if p.strip()]:
        paths = sorted(glob.glob(pattern, recursive=True))
        if not paths:
            raise SystemExit(f"::error::evolune-gate: sarif-path '{pattern}' matched no file")
        for path in paths:
            try:
                with open(path, encoding="utf-8") as f:
                    doc = json.load(f)
            except (OSError, ValueError) as exc:
                raise SystemExit(f"::error::evolune-gate: could not read SARIF file {path}: {exc}")
            findings, meta = findings_from_sarif(doc)
            ctx.findings.extend(findings)
            for tool in meta["tools"]:
                if tool not in ctx.reports:
                    ctx.reports.append(tool)
            print(f"evolune-gate: {path}: {meta['total']} result(s) from {', '.join(meta['tools']) or 'no tool'}"
                  + (" (only the most severe 500 kept)" if meta["truncated"] else ""))


def _hosted(api_url: str, api_key: str, ctx, repo_rules) -> dict:
    # The scan has run here; what is sent is the findings, without the diff.
    body = json.dumps({"context": ctx.prescanned().as_dict(), "repo_rules": repo_rules,
                       "evaluator": f"evolune-gate/action@{os.environ.get('GITHUB_WORKFLOW', 'workflow')}"}).encode()
    req = urllib.request.Request(f"{api_url.rstrip('/')}/v1/gate/evaluate", data=body, method="POST", headers={
        "Authorization": f"Bearer {api_key}", "Content-Type": "application/json", "User-Agent": "evolune-gate",
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise SystemExit(f"::error::evolune-gate: Evolune API answered {exc.code}: {detail}")


def main() -> int:
    token = _input("github-token") or os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    event = _event()
    number = _pr_number(event)
    if not (token and repo and number):
        print("::warning::evolune-gate: not a pull request event (or no token); nothing to gate")
        _output("status", "skipped")
        return 0

    try:
        pr, commits, files, reviews = github_api.pull_bundle(token, repo, number)
    except github_api.GitHubError as exc:
        print(f"::error::evolune-gate: could not read the pull request: {exc}")
        return 1
    ctx = context_from_github(pr, commits, files, reviews)
    if not ctx.repo:
        ctx.repo = repo

    # The rules come from the base branch, never from the checkout: the
    # checkout holds the pull request's own copy, and a change must not be
    # judged by rules it rewrote.
    config_path = _input("config-path", ".evolune/gate.yml")
    base_ref = (pr.get("base") or {}).get("ref") or ""
    repo_rules = None
    if base_ref:
        try:
            repo_rules = config.parse_rules(github_api.get_file(token, repo, config_path, base_ref), config_path)
        except github_api.GitHubError as exc:
            print(f"::warning::evolune-gate: could not read {config_path} from {base_ref} ({exc}); "
                  f"using the default rules")
    print(f"evolune-gate: rules from {config_path} on {base_ref or '?'}: "
          f"{'found' if repo_rules else 'none, default rules apply'}")
    rule_files = tuple(dict.fromkeys((config_path.removeprefix("./"),) + RULE_FILES))
    sarif_spec = _input("sarif-path")
    if sarif_spec:
        _load_sarif(ctx, sarif_spec)
    # Known vulnerabilities in the dependencies this change adds or moves.
    # Looked up here, on the runner, in both modes: the hosted evaluation is
    # sent the findings and has no diff to read the dependencies from.
    base_rules = GateRules.from_dict(repo_rules, source="repo-yaml") if repo_rules else GateRules()
    uses_deps = base_rules.check_dependencies != "off" or any(
        "check_dependencies" in entry for entry in base_rules.agents.values())
    if uses_deps and _input("dependency-lookup", "true").lower() in ("1", "true", "yes"):
        deps = osv.attach(ctx, api_url=_input("osv-api-url") or None)
        if deps["status"] == "failed":
            print(f"::warning::evolune-gate: {deps.get('error')}; {deps['packages']} changed dependencies "
                  f"were not looked up")
        elif deps["packages"]:
            print(f"evolune-gate: looked up {deps['packages']} changed dependencies in OSV, "
                  f"{deps['vulnerable']} with known vulnerabilities")
    api_key = _input("evolune-api-key")
    api_url = _input("evolune-api-url", "https://api.evoluneos.com")

    if api_key:
        result = _hosted(api_url, api_key, ctx, repo_rules)
        verdict_d = result["verdict"]
        status = verdict_d["status"]
        envelope = result.get("attestation")
        digest = result.get("attestation_digest")
        markdown = result["summary_markdown"]
        details = result.get("details_url")
        mode = "hosted"
    else:
        verdict = evaluate(ctx, base_rules, rule_files=rule_files)
        verdict_d = verdict.as_dict()
        status = verdict.status
        envelope, digest, details = None, None, None
        if status != STATUS_SKIPPED:
            statement = build_statement(ctx, verdict, evaluated_at=datetime.now(timezone.utc).isoformat(),
                                        evaluator=f"evolune-gate/action-local@{os.environ.get('GITHUB_WORKFLOW', 'workflow')}")
            payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
            envelope = {"payloadType": "application/vnd.in-toto+json",
                        "payload": base64.b64encode(payload).decode(), "signatures": []}
            digest = hashlib.sha256(payload).hexdigest()
        markdown = summary_markdown(ctx, verdict, attestation_digest=digest)
        mode = "local"

    ident = verdict_d.get("identity") or {}
    print(f"evolune-gate v{ENGINE_VERSION} [{mode}] {repo}#{number}: {status}"
          f" — {ident.get('vendor_name') or 'human'} (operator: {ident.get('operator') or '-'})")
    for reason in verdict_d.get("reasons") or []:
        print(f"  - {reason}")
    for f in verdict_d.get("findings") or []:
        if f.get("action") == "note" or f.get("waived"):
            continue
        level = "error" if f.get("action") == "block" else "warning"
        # A finding about the pull request itself (its ticket) has no file.
        where = f"file={f['path']},line={f.get('line') or 1}," if f.get("path") else ""
        print(f"::{level} {where}title=Evolune Gate: {f.get('check')}/{f.get('rule')}::{f.get('message')}")

    att_path = _input("attestation-path", "evolune-gate-attestation.intoto.json")
    if envelope:
        with open(att_path, "w", encoding="utf-8") as f:
            json.dump(envelope, f)
        _output("attestation-path", att_path)

    _summary(markdown)
    if _input("comment", "true").lower() in ("1", "true", "yes") and status != STATUS_SKIPPED:
        try:
            github_api.upsert_comment(token, repo, number, markdown)
        except github_api.GitHubError as exc:
            print(f"::warning::evolune-gate: could not post the PR comment ({exc}); "
                  f"grant `pull-requests: write` to the job")

    context = _input("status-context", "Evolune Gate")
    if context.lower() not in ("none", "false", "off") and ctx.head_sha:
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{repo}"
                   f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}")
        try:
            github_api.set_status(token, repo, ctx.head_sha, state=_STATUS_STATE[status], context=context,
                                  description=_status_description(status, verdict_d.get("reasons") or []),
                                  target_url=details or run_url)
        except github_api.GitHubError as exc:
            print(f"::warning::evolune-gate: could not set the '{context}' commit status ({exc}); "
                  f"grant `statuses: write` to the job")

    _output("status", status)
    _output("agent", ident.get("vendor") or "")
    _output("operator", ident.get("operator") or "")
    _output("attestation-digest", digest or "")
    _output("findings", (verdict_d.get("checks") or {}).get("total", 0))
    _output("blocking-findings", (verdict_d.get("checks") or {}).get("blocking", 0))
    if details:
        _output("details-url", details)

    fail_on = _input("fail-on", "needs_approval")
    if status == STATUS_BLOCKED and fail_on in ("blocked", "needs_approval"):
        print("::error::evolune-gate: blocked by policy")
        return 1
    if status == STATUS_NEEDS_APPROVAL and fail_on == "needs_approval":
        print("::error::evolune-gate: waiting for the approvals the policy requires")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
