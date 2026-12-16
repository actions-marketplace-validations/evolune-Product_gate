"""Look the changed dependencies up in OSV (https://osv.dev).

The engine names the packages a pull request adds or moves and reads the
answer; this module is the one network call in between. What is sent is a
package name, its ecosystem and a version. No code and no file path leaves
the runner.

Set `OSV_API_URL` to use a mirror. A lookup that fails is reported as
failed, never as "nothing found": the verdict then asks for a human.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .engine import GateContext, changed_dependencies, changed_manifests, findings_from_osv, osv_queries

DEFAULT_API = "https://api.osv.dev"
MAX_DETAILS = 60          # vulnerability records fetched for one pull request


class OsvError(Exception):
    pass


def _call(url: str, body: dict | None, timeout: float):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET", headers={
        "User-Agent": "evolune-gate", **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        raise OsvError(f"OSV answered {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise OsvError(f"OSV could not be reached ({getattr(exc, 'reason', exc)})") from None


def lookup(packages: list[dict], *, api_url: str | None = None, timeout: float = 15.0):
    """(results, details): the OSV ids for each package, in order, and the
    record of each id, up to MAX_DETAILS."""
    base = (api_url or os.environ.get("OSV_API_URL") or DEFAULT_API).rstrip("/")
    answer = _call(f"{base}/v1/querybatch", {"queries": osv_queries(packages)}, timeout)
    rows = answer.get("results") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or len(rows) != len(packages):
        raise OsvError("OSV returned an answer of the wrong shape")
    results = [[str(v.get("id")) for v in ((row or {}).get("vulns") or []) if (v or {}).get("id")] for row in rows]
    details: dict[str, dict] = {}
    for ids in results:
        for vid in ids:
            if vid in details or len(details) >= MAX_DETAILS:
                continue
            record = _call(f"{base}/v1/vulns/{urllib.parse.quote(vid, safe='')}", None, timeout)
            if isinstance(record, dict):
                details[vid] = record
    return results, details


def attach(ctx: GateContext, *, api_url: str | None = None) -> dict:
    """Run the lookup for `ctx` and put the outcome on it: `ctx.deps` says
    what happened and the findings join `ctx.findings`. Returns `ctx.deps`."""
    packages = changed_dependencies(ctx)
    ctx.findings = [f for f in ctx.findings if f.get("source") != "osv"]
    if not packages:
        # A manifest changed but nothing readable was added (a removal, or a
        # file too large for GitHub to return): nothing to ask.
        ctx.deps = {"status": "ran", "packages": 0, "vulnerable": 0, "manifests": changed_manifests(ctx)[:10]}
        return ctx.deps
    try:
        results, details = lookup(packages, api_url=api_url)
    except OsvError as exc:
        ctx.deps = {"status": "failed", "packages": len(packages), "vulnerable": 0, "error": str(exc)[:200]}
        return ctx.deps
    findings = findings_from_osv(packages, results, details)
    ctx.findings.extend(findings)
    ctx.deps = {"status": "ran", "packages": len(packages), "vulnerable": len(findings)}
    return ctx.deps
