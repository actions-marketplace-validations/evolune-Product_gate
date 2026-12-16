"""Engine tests for the package. The Evolune backend runs the same engine file
and carries the full suite; these pin the behaviour a user of the Action
depends on, with no network and no Evolune account."""
from __future__ import annotations

import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evolune_gate import (  # noqa: E402
    STATUS_BLOCKED, STATUS_NEEDS_APPROVAL, STATUS_PASS, STATUS_SKIPPED, GateContext, GateRules, build_statement,
    evaluate, findings_from_sarif, identify, pae,
)
from evolune_gate.config import load_rules  # noqa: E402

AGENT_COMMIT = {"sha": "1" * 40, "author_login": "ravi",
                "message": "fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>"}


def ctx(**over):
    base = {"repo": "acme/api", "number": 1, "head_sha": "f" * 40, "head_ref": "feature/x",
            "author_login": "ravi", "author_type": "User",
            "commits": [AGENT_COMMIT], "files": [{"path": "src/a.py", "additions": 1, "deletions": 0}], "reviews": []}
    base.update(over)
    return GateContext.from_dict(base)


def test_human_pr_is_skipped():
    assert evaluate(ctx(commits=[{"sha": "2" * 40, "author_login": "ravi", "message": "x"}]), GateRules()).status == STATUS_SKIPPED


def test_agent_pr_needs_a_human_who_is_not_the_operator():
    v = evaluate(ctx(reviews=[{"login": "ravi", "state": "APPROVED", "submitted_at": "a"}]), GateRules())
    assert v.status == STATUS_NEEDS_APPROVAL
    v = evaluate(ctx(reviews=[{"login": "meera", "state": "APPROVED", "submitted_at": "a"}]), GateRules())
    assert v.status == STATUS_PASS


def test_identity_vendors():
    assert identify(ctx()).vendor == "claude_code"
    assert identify(ctx(author_login="devin-ai-integration[bot]", author_type="Bot", commits=[])).vendor == "devin"
    assert identify(ctx(commits=[], head_ref="copilot/x")).vendor == "github_copilot"


def test_blocked_agent():
    v = evaluate(ctx(reviews=[{"login": "meera", "state": "APPROVED", "submitted_at": "a"}]),
                 GateRules(blocked_agents=["claude_code"]))
    assert v.status == STATUS_BLOCKED


def test_rules_file_round_trip(tmp_path):
    p = tmp_path / "gate.json"
    p.write_text(json.dumps({"gate": {"min_approvers": 2, "protected_paths": ["infra/**"]}}), encoding="utf-8")
    rules = GateRules.from_dict(load_rules(str(p)))
    assert rules.min_approvers == 2 and rules.protected_paths == ["infra/**"]
    assert load_rules(str(tmp_path / "missing.yml")) is None


def test_statement_and_pae():
    c = ctx()
    st = build_statement(c, evaluate(c, GateRules()), evaluated_at="t", evaluator="e")
    assert st["_type"] == "https://in-toto.io/Statement/v1"
    payload = json.dumps(st, sort_keys=True, separators=(",", ":")).encode()
    assert pae("application/vnd.in-toto+json", payload).startswith(b"DSSEv1 28 application/vnd.in-toto+json ")
    assert base64.b64decode(base64.b64encode(payload)) == payload


def test_editing_the_rules_file_needs_a_human_even_at_zero():
    edit = ctx(files=[{"path": ".evolune/gate.yml", "additions": 1, "deletions": 1}])
    assert evaluate(edit, GateRules(min_approvers=0)).status == STATUS_NEEDS_APPROVAL
    assert evaluate(ctx(), GateRules(min_approvers=0)).status == STATUS_PASS
    approved = ctx(files=[{"path": ".evolune/gate.yml"}],
                   reviews=[{"login": "meera", "state": "APPROVED", "submitted_at": "a"}])
    assert evaluate(approved, GateRules(min_approvers=0)).status == STATUS_PASS


def test_rules_parse_from_text():
    from evolune_gate.config import parse_rules
    assert parse_rules('{"gate": {"min_approvers": 3}}', "gate.json") == {"min_approvers": 3}
    assert parse_rules("", ".evolune/gate.yml") is None
    assert parse_rules(None, ".evolune/gate.yml") is None


# Assembled at run time, so this file holds nothing a scanner would flag.
_KEY = "AKIA" + "Q7Z2M4K9T1B5" + "X3RD"


def _leak(**over):
    patch = '@@ -0,0 +1,1 @@\n+AWS_ACCESS_KEY_ID = "' + _KEY + '"'
    return ctx(files=[{"path": "config/prod.py", "additions": 1, "deletions": 0, "patch": patch}], **over)


def test_a_committed_secret_blocks_whoever_approved():
    v = evaluate(_leak(reviews=[{"login": "meera", "state": "APPROVED"}]), GateRules())
    assert v.status == STATUS_BLOCKED
    assert v.findings[0]["rule"] == "aws-access-key-id" and _KEY not in json.dumps(v.as_dict())
    off = GateRules.from_dict({"checks": {"secrets": "off"}})
    assert evaluate(_leak(reviews=[{"login": "meera", "state": "APPROVED"}]), off).status == STATUS_PASS


def test_hosted_mode_sends_findings_and_never_the_diff():
    sent = _leak().prescanned().as_dict()
    assert _KEY not in json.dumps(sent) and all("patch" not in f for f in sent["files"])
    assert len(sent["findings"]) == 1 and sent["scan"]["status"] == "ran"


def test_a_destructive_migration_needs_a_human():
    patch = "@@ -0,0 +1,2 @@\n+def upgrade():\n+    op.drop_table('invoices')"
    c = ctx(files=[{"path": "migrations/versions/a1.py", "additions": 2, "deletions": 0, "patch": patch}])
    assert evaluate(c, GateRules(min_approvers=0)).status == STATUS_NEEDS_APPROVAL


def test_sarif_findings_block_on_changed_files(tmp_path):
    doc = {"runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": [{
        "ruleId": "sqli", "level": "error", "message": {"text": "sqli"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 3}}}]}]}]}
    findings, meta = findings_from_sarif(doc)
    assert meta["tools"] == ["semgrep"]
    c = ctx(findings=findings, reports=meta["tools"], reviews=[{"login": "meera", "state": "APPROVED"}])
    assert evaluate(c, GateRules()).status == STATUS_BLOCKED


# ── 1.2: dependencies, rules for one agent, the local check ──────────────────

import subprocess  # noqa: E402

from evolune_gate import cli, osv  # noqa: E402
from evolune_gate.engine import changed_dependencies  # noqa: E402

REQ_PATCH = "@@ -1,1 +1,2 @@\n flask==3.0.0\n+requests==2.19.0"


def _req_ctx(**over):
    return ctx(files=[{"path": "requirements.txt", "additions": 1, "deletions": 0, "patch": REQ_PATCH}], **over)


def _fake_osv(monkeypatch, ids=("GHSA-a",), severity="HIGH", fail=False):
    calls = []

    def call(url, body, timeout):
        calls.append((url, body))
        if fail:
            raise osv.OsvError("OSV could not be reached (test)")
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": i} for i in ids]} for _ in body["queries"]]}
        return {"id": url.rsplit("/", 1)[-1], "database_specific": {"severity": severity}}
    monkeypatch.setattr(osv, "_call", call)
    return calls


def test_the_lookup_sends_only_package_names_and_versions(monkeypatch):
    calls = _fake_osv(monkeypatch)
    c = _req_ctx(reviews=[{"login": "meera", "state": "APPROVED"}])
    assert osv.attach(c) == {"status": "ran", "packages": 1, "vulnerable": 1}
    assert calls[0][1] == {"queries": [{"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.19.0"}]}
    assert "acme" not in json.dumps([b for _, b in calls]) and "requirements.txt" not in json.dumps([b for _, b in calls])
    v = evaluate(c, GateRules())
    assert v.status == STATUS_PASS and v.findings[0]["check"] == "dependencies" and v.findings[0]["action"] == "review"
    assert evaluate(c, GateRules.from_dict({"checks": {"dependencies": "block"}})).status == STATUS_BLOCKED


def test_a_lookup_that_fails_is_not_a_clean_result(monkeypatch):
    _fake_osv(monkeypatch, fail=True)
    c = _req_ctx()
    assert osv.attach(c)["status"] == "failed"
    v = evaluate(c, GateRules(min_approvers=0))
    assert v.status == STATUS_NEEDS_APPROVAL and any("could not be reached" in r for r in v.reasons)


def test_rules_for_one_agent_only_tighten():
    rules = GateRules.from_dict({"min_approvers": 1, "agents": {"claude code": {"min_approvers": 2},
                                                                "devin": {"min_approvers": 0}}})
    one = [{"login": "meera", "state": "APPROVED"}]
    assert evaluate(ctx(reviews=one), rules).status == STATUS_NEEDS_APPROVAL
    assert rules.for_agent("devin").min_approvers == 1


def test_parse_diff_reads_paths_counts_and_binary_files():
    text = (
        "diff --git a/src/a.py b/src/a.py\nindex 1..2 100644\n--- a/src/a.py\n+++ b/src/a.py\n"
        "@@ -1,2 +1,3 @@\n x\n-y\n+z\n+w\n"
        "diff --git a/old.txt b/old.txt\ndeleted file mode 100644\n--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
        "diff --git a/logo.png b/logo.png\nnew file mode 100644\nBinary files /dev/null and b/logo.png differ\n")
    a, old, logo = cli.parse_diff(text)
    assert (a["path"], a["additions"], a["deletions"], a["status"]) == ("src/a.py", 2, 1, "modified")
    assert a["patch"].startswith("@@ -1,2 +1,3 @@") and old["status"] == "removed"
    assert logo["path"] == "logo.png" and "patch" not in logo and logo["additions"] == 1


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _repo(tmp_path):
    root = str(tmp_path)
    _git(root, "init", "-q", "-b", "main", ".")
    _git(root, "config", "user.email", "dev@example.com")
    _git(root, "config", "user.name", "Dev")
    _git(root, "config", "core.autocrlf", "false")
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "checkout", "-qb", "feature")
    return root


def test_check_finds_a_secret_in_what_is_about_to_be_pushed(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    (tmp_path / "config.py").write_text(f'AWS_ACCESS_KEY_ID = "{_KEY}"\n', encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\nrequests==2.19.0\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "add config\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
    monkeypatch.chdir(root)
    calls = _fake_osv(monkeypatch)

    assert cli.main(["check", "--base", "main"]) == 1
    out = capsys.readouterr().out
    assert "secrets/aws-access-key-id  config.py:1" in out and "dependencies/GHSA-a  requirements.txt:2" in out
    assert "agent: Claude Code" in out and _KEY not in out and len(calls) == 2

    # Offline: nothing is asked of anyone.
    calls.clear()
    assert cli.main(["check", "--base", "main", "--offline", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert calls == [] and data["ok"] is False and data["checks"]["dependencies"]["status"] == "not_run"
    assert _KEY not in json.dumps(data)


def test_check_passes_a_clean_change_and_strict_fails_on_review(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\nrequests==2.19.0\n", encoding="utf-8")
    monkeypatch.chdir(root)
    _fake_osv(monkeypatch)
    assert cli.main(["check", "--staged"]) == 0 and "nothing found" in capsys.readouterr().out
    _git(root, "add", "-A")
    assert cli.main(["check", "--staged"]) == 0            # a finding to review does not stop a push
    assert "1 will need a human approval" in capsys.readouterr().out
    assert cli.main(["check", "--staged", "--strict"]) == 1


def test_hook_is_installed_once_and_never_over_someone_elses(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    assert cli.main(["install-hook"]) == 0
    hook = tmp_path / ".git" / "hooks" / "pre-push"
    assert "evolune-gate check" in hook.read_text(encoding="utf-8")
    assert cli.main(["install-hook"]) == 0                 # ours: replaced
    assert cli.main(["uninstall-hook"]) == 0 and not hook.exists()
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert cli.main(["install-hook"]) == 1 and "mine" in hook.read_text(encoding="utf-8")
    assert cli.main(["uninstall-hook"]) == 1 and hook.exists()
    assert cli.main(["install-hook", "--hook", "pre-commit"]) == 0
    assert "check --staged" in (tmp_path / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")


def test_the_pull_request_must_name_its_ticket_when_asked():
    rules = GateRules.from_dict({"checks": {"ticket": "block"}, "ticket_projects": ["PAY"]})
    approved = [{"login": "meera", "state": "APPROVED", "submitted_at": "2026-12-01T00:00:00Z"}]
    v = evaluate(ctx(reviews=approved), rules)
    assert v.status == "blocked" and [f["rule"] for f in v.findings] == ["no-ticket"]
    assert evaluate(ctx(reviews=approved, title="PAY-12: refunds"), rules).status == "pass"


def test_the_action_never_compares_with_the_ticket():
    v = evaluate(ctx(title="PAY-12: refunds"), GateRules.from_dict({"checks": {"conformance": "block"}}))
    assert v.checks["conformance"]["status"] == "not_run" and v.checks["conformance"]["level"] == "review"
    assert not [f for f in v.findings if f["check"] == "conformance"]


def test_the_local_check_mentions_a_missing_ticket_and_does_not_fail_on_it(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    (tmp_path / "gate.json").write_text('{"gate": {"checks": {"ticket": "block"}}}', encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(root, "add", "a.py")
    _git(root, "commit", "-q", "-m", "add refunds")
    monkeypatch.chdir(root)
    run = ["check", "--base", "main", "--offline", "--config", "gate.json"]
    assert cli.main(run) == 0 and "no ticket in the branch name or commits" in capsys.readouterr().out
    _git(root, "commit", "-q", "--amend", "-m", "PAY-12: add refunds")
    assert cli.main(run) == 0 and "no ticket" not in capsys.readouterr().out
