"""`evolune-gate` — run the gate's content checks on your own machine.

    evolune-gate check                 what you are about to push
    evolune-gate check --staged        what you are about to commit
    evolune-gate check --base main     everything this branch adds to main
    evolune-gate install-hook          run the check before every push

The same engine and the same rules file as the merge gate, over `git diff`.
It finds committed secrets, destructive migrations and dependencies with
known vulnerabilities before a pull request exists.

This is a convenience, not the control. A hook can be skipped with
`git push --no-verify`; the gate on the pull request cannot. Two things the
merge gate has that this does not: the workspace policy and waivers (both
live on the server), and the rules of the base branch (this reads the rules
file in your working tree).

Nothing is sent anywhere except, for the dependency check, the name and
version of each package the change adds, to OSV. `--offline` skips that.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys

from . import config, osv
from .engine import (
    ENGINE_VERSION, RULE_FILES, VENDOR_BY_KEY, Commit, GateContext, GateRules, identify, judge_findings, ticket_refs,
)

HOOK_MARK = "# evolune-gate hook"
_DIFF_HEAD_RE = re.compile(r'^diff --git "?a/(.*?)"? "?b/(.*?)"?$')


class GitError(Exception):
    pass


def _git(args: list[str], cwd: str | None = None, check: bool = True) -> str:
    try:
        done = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=cwd, capture_output=True)
    except OSError as exc:
        raise GitError(f"git could not be run ({exc})") from None
    if done.returncode != 0 and check:
        raise GitError(done.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else ""


def parse_diff(text: str) -> list[dict]:
    """The files of a `git diff`, in the shape the engine reads: path,
    additions, deletions, status and the unified diff of each."""
    files: list[dict] = []
    current: dict | None = None
    patch: list[str] = []

    def close():
        if current is not None:
            if patch:
                current["patch"] = "\n".join(patch)
            elif current.pop("_binary", False):
                current["additions"] = max(current["additions"], 1)   # unread, and reported as such
            current.pop("_binary", None)

    for line in text.split("\n"):
        if line.startswith("diff --git "):
            close()
            m = _DIFF_HEAD_RE.match(line)
            current = {"path": m.group(2) if m else "", "additions": 0, "deletions": 0, "status": "modified"}
            patch = []
            files.append(current)
        elif current is None:
            continue
        elif not patch and not line.startswith("@@"):
            if line.startswith("+++ ") and line[4:].strip() != "/dev/null":
                name = line[4:].strip().strip('"')
                current["path"] = name[2:] if name.startswith("b/") else name
            elif line.startswith("deleted file"):
                current["status"] = "removed"
            elif line.startswith("new file"):
                current["status"] = "added"
            elif line.startswith(("Binary files", "GIT binary patch")):
                current["_binary"] = True
        else:
            patch.append(line)
            if line.startswith("+"):
                current["additions"] += 1
            elif line.startswith("-"):
                current["deletions"] += 1
    close()
    return [f for f in files if f["path"]]


def _base(cwd: str, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for ref in ("@{upstream}", "origin/HEAD", "origin/main", "origin/master", "main", "master"):
        if _git(["rev-parse", "--verify", "--quiet", ref], cwd, check=False).strip():
            return ref
    return None


def build_context(cwd: str, *, base: str | None, staged: bool, everything: bool) -> tuple[GateContext, str]:
    """The change as a GateContext, and a few words on what was compared."""
    ctx = GateContext(diff_expected=True)
    ctx.head_ref = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd, check=False).strip()
    diff_args = ["diff", "--no-color", "--no-ext-diff", "-U3"]
    if staged:
        diff, compared = _git([*diff_args, "--cached"], cwd), "staged changes"
    else:
        ref = _base(cwd, base)
        if ref is None:
            raise GitError("no base to compare with: pass --base <branch>, or use --staged")
        start = _git(["merge-base", ref, "HEAD"], cwd).strip()
        diff = _git([*diff_args, start] if everything else [*diff_args, start, "HEAD"], cwd)
        compared = f"{'working tree' if everything else 'HEAD'} against {ref}"
        log = _git(["log", "--format=%H%x1f%an%x1f%ae%x1f%B%x1e", f"{start}..HEAD"], cwd, check=False)
        for entry in log.split("\x1e"):
            parts = entry.strip("\n").split("\x1f")
            if len(parts) == 4 and parts[0]:
                ctx.commits.append(Commit(sha=parts[0], message=parts[3], author_name=parts[1],
                                          author_email=parts[2]))
    ctx.files = parse_diff(diff)
    return ctx, compared


def _rules(root: str, path: str | None) -> tuple[GateRules, str]:
    for candidate in ([path] if path else list(RULE_FILES)):
        full = candidate if os.path.isabs(candidate) else os.path.join(root, candidate)
        loaded = config.load_rules(full)
        if loaded is not None:
            return GateRules.from_dict(loaded, source="repo-yaml"), candidate
    if path:
        raise GitError(f"rules file {path} was not found or could not be read")
    return GateRules(), "default rules"


def check(args) -> int:
    root = _git(["rev-parse", "--show-toplevel"], os.getcwd()).strip()
    rules, rules_from = _rules(root, args.config)
    ctx, compared = build_context(root, base=args.base, staged=args.staged, everything=args.all)
    identity = identify(ctx)
    vendor = (args.agent or identity.vendor or "").strip().lower().replace("-", "_").replace(" ", "_")
    rules = rules.for_agent(vendor)
    # The ticket belongs to the pull request, which does not exist yet: its
    # title is where most people name one. Say so here, judge it there.
    wants_ticket = rules.check_ticket != "off" and not args.staged
    names_ticket = bool(ticket_refs(ctx, rules.ticket_projects))
    rules.check_ticket = rules.check_conformance = "off"

    if rules.check_dependencies != "off" and not args.offline:
        osv.attach(ctx)
    findings, checks = judge_findings(ctx, rules, identity)
    blocking = [f for f in findings if f["action"] == "block"]
    review = [f for f in findings if f["action"] == "review"]
    failed = bool(blocking) or (args.strict and bool(review))

    if args.json:
        print(json.dumps({"engine": ENGINE_VERSION, "compared": compared, "rules": rules_from,
                          "agent": vendor or None, "findings": findings, "checks": checks,
                          "ok": not failed}, indent=2))
        return 1 if failed else 0

    agent = VENDOR_BY_KEY[vendor].name if vendor in VENDOR_BY_KEY else (vendor or "none detected")
    print(f"evolune-gate {ENGINE_VERSION}: {len(ctx.files)} changed file(s), {compared}")
    print(f"  rules: {rules_from}" + (f" (stricter rules for {agent})" if rules.applied_agent else "")
          + f" · agent: {agent}")
    for f in findings:
        label = {"block": "BLOCK ", "review": "REVIEW", "note": "note  "}[f["action"]]
        where = f"{f['path']}:{f['line']}" if f["line"] else f["path"]
        print(f"  {label}  {f['severity']:<8}  {f['check']}/{f['rule']}  {where}")
        print(f"          {f['message']}")
    coverage = checks["coverage"]
    if coverage.get("unscanned_count"):
        print(f"  not read (binary or too large): {', '.join(coverage.get('unscanned') or [])}")
    deps = checks["dependencies"]
    if deps["status"] == "failed":
        print(f"  warning: the vulnerability database could not be reached; {deps['packages']} "
              f"changed dependencies were not looked up")
    elif deps["status"] == "not_run":
        print("  dependency check skipped (--offline)")
    if wants_ticket and not names_ticket:
        print("  no ticket in the branch name or commits: put its key in the pull request title")

    if not findings:
        print("  nothing found")
    else:
        parts = []
        if blocking:
            parts.append(f"{len(blocking)} must be fixed before this can merge")
        if review:
            parts.append(f"{len(review)} will need a human approval")
        print("  " + "; ".join(parts) + "." if parts else "  nothing that needs action")
    return 1 if failed else 0


def _hook_path(name: str) -> str:
    folder = _git(["rev-parse", "--git-path", "hooks"], os.getcwd()).strip()
    return os.path.join(os.path.abspath(folder), name)


def install_hook(args) -> int:
    path = _hook_path(args.hook)
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            if HOOK_MARK not in f.read() and not args.force:
                print(f"evolune-gate: {path} already exists and is not ours. Add `evolune-gate check` to it, "
                      f"or pass --force to replace it.", file=sys.stderr)
                return 1
    command = "check --staged" if args.hook == "pre-commit" else "check"
    script = (
        "#!/bin/sh\n"
        f"{HOOK_MARK} (remove with: evolune-gate uninstall-hook --hook {args.hook})\n"
        "# Skipping it with --no-verify skips only this copy; the merge gate still runs.\n"
        "if command -v evolune-gate >/dev/null 2>&1; then\n"
        f"  exec evolune-gate {command}\n"
        "fi\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        f"  exec python3 -m evolune_gate {command}\n"
        "fi\n"
        f"exec python -m evolune_gate {command}\n"
    )
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"evolune-gate: installed {path}")
    return 0


def uninstall_hook(args) -> int:
    path = _hook_path(args.hook)
    if not os.path.exists(path):
        print(f"evolune-gate: no {args.hook} hook to remove")
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        if HOOK_MARK not in f.read():
            print(f"evolune-gate: {path} is not ours; left alone", file=sys.stderr)
            return 1
    os.remove(path)
    print(f"evolune-gate: removed {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evolune-gate", description="Run the Evolune Gate content checks locally.")
    ap.add_argument("--version", action="version", version=f"evolune-gate {ENGINE_VERSION}")
    sub = ap.add_subparsers(dest="command")

    c = sub.add_parser("check", help="check the change you are about to push or commit")
    c.add_argument("--base", help="branch or commit to compare with (default: the upstream branch, else main)")
    c.add_argument("--staged", action="store_true", help="check what is staged for the next commit")
    c.add_argument("--all", action="store_true", help="include changes that are not committed yet")
    c.add_argument("--config", help="rules file (default: .evolune/gate.yml in the repository)")
    c.add_argument("--agent", help="apply the rules for this agent, e.g. claude_code (default: detected from commits)")
    c.add_argument("--offline", action="store_true", help="skip the dependency lookup; nothing leaves this machine")
    c.add_argument("--strict", action="store_true", help="also fail on findings that only need a human approval")
    c.add_argument("--json", action="store_true", help="print the result as JSON")
    c.set_defaults(run=check)

    for name, run, text in (("install-hook", install_hook, "run the check from a git hook"),
                            ("uninstall-hook", uninstall_hook, "remove the hook")):
        h = sub.add_parser(name, help=text)
        h.add_argument("--hook", choices=("pre-push", "pre-commit"), default="pre-push")
        if name == "install-hook":
            h.add_argument("--force", action="store_true", help="replace a hook that is already there")
        h.set_defaults(run=run)

    args = ap.parse_args(argv)
    if not getattr(args, "run", None):
        ap.print_help()
        return 2
    try:
        return args.run(args)
    except GitError as exc:
        print(f"evolune-gate: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
