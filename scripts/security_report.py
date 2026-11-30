#!/usr/bin/env python3
"""Security gate + Webex notifier for the SecureShip pipeline.

Two sub-commands:

  gate    Read the JSON reports from Bandit, pip-audit and Trivy, decide
          PASS/FAIL against a policy, post a summary to Webex, and exit 1
          on FAIL so Jenkins marks the build red.

  notify  Post a plain one-off message to Webex (used for "deployed" and
          "build broke before the gate" messages).

Only the Python standard library is used, so it runs anywhere Python 3 does.

Environment variables (Jenkins injects the first two from credentials):
  WEBEX_BOT_TOKEN   bot access token from developer.webex.com
  WEBEX_ROOM_ID     id of the Webex space the bot posts into
  FAIL_ON_TRIVY     comma list of Trivy severities that fail the build
                    (default: CRITICAL,HIGH)
  FAIL_ON_BANDIT    comma list of Bandit severities that fail the build
                    (default: HIGH)
  FAIL_ON_PIP_AUDIT "true"/"false" - fail on any pip-audit finding (default true)

Examples:
  python scripts/security_report.py gate --reports reports --dry-run
  python scripts/security_report.py notify --message "Deployed build 12"
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

WEBEX_MESSAGES_URL = "https://webexapis.com/v1/messages"
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
TOP_N = 5  # findings listed per tool in the Webex message


# --------------------------------------------------------------------------
# Loading reports
# --------------------------------------------------------------------------
def load_json(path):
    """Return parsed JSON, or None if the file is missing / empty / broken.

    None matters: a scanner that crashed and wrote no report must NOT be
    treated as "no vulnerabilities". The gate fails closed on None.
    """
    p = Path(path)
    if not p.is_file() or p.stat().st_size == 0:
        return None
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError:
        return None


# --------------------------------------------------------------------------
# Parsers -> list of normalised finding dicts
# --------------------------------------------------------------------------
def parse_trivy(data):
    """Trivy `--format json` output -> findings."""
    findings = []
    for result in (data or {}).get("Results") or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities") or []:
            findings.append({
                "tool": "trivy",
                "id": v.get("VulnerabilityID", "?"),
                "package": v.get("PkgName", "?"),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
                "severity": (v.get("Severity") or "UNKNOWN").upper(),
                "title": v.get("Title") or "",
                "target": target,
            })
    return findings


def parse_bandit(data):
    """Bandit `-f json` output -> findings."""
    findings = []
    for r in (data or {}).get("results") or []:
        findings.append({
            "tool": "bandit",
            "id": r.get("test_id", "?"),
            "package": f"{r.get('filename', '?')}:{r.get('line_number', '?')}",
            "installed": "",
            "fixed": "",
            "severity": (r.get("issue_severity") or "UNKNOWN").upper(),
            "title": r.get("issue_text", ""),
            "target": r.get("test_name", ""),
        })
    return findings


def parse_pip_audit(data):
    """pip-audit `-f json` output -> findings.

    pip-audit has no severity field, so findings are tagged "VULN".
    Handles both the current {"dependencies": [...]} shape and the
    older top-level-list shape.
    """
    deps = data.get("dependencies", []) if isinstance(data, dict) else (data or [])
    findings = []
    for dep in deps:
        for v in dep.get("vulns") or []:
            findings.append({
                "tool": "pip-audit",
                "id": v.get("id", "?"),
                "package": dep.get("name", "?"),
                "installed": dep.get("version", ""),
                "fixed": ", ".join(v.get("fix_versions") or []),
                "severity": "VULN",
                "title": (v.get("description") or "")[:120],
                "target": "requirements.txt",
            })
    return findings


# --------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------
def _csv_env(name, default):
    raw = os.environ.get(name, default)
    return {s.strip().upper() for s in raw.split(",") if s.strip()}


def load_policy():
    return {
        "trivy": _csv_env("FAIL_ON_TRIVY", "CRITICAL,HIGH"),
        "bandit": _csv_env("FAIL_ON_BANDIT", "HIGH"),
        "pip_audit": os.environ.get("FAIL_ON_PIP_AUDIT", "true").lower() == "true",
    }


def count_by_severity(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def evaluate(reports, policy):
    """Decide PASS/FAIL.

    reports: {"trivy": list|None, "bandit": list|None, "pip-audit": list|None}
             (None = the report file was missing -> fail closed)
    Returns (passed: bool, reasons: list[str])
    """
    reasons = []
    for tool, findings in reports.items():
        if findings is None:
            reasons.append(f"{tool}: no report produced (scanner error) - failing closed")

    trivy = reports.get("trivy") or []
    blocked = [f for f in trivy if f["severity"] in policy["trivy"]]
    if blocked:
        reasons.append(f"Trivy: {len(blocked)} finding(s) at {'/'.join(sorted(policy['trivy']))}")

    bandit = reports.get("bandit") or []
    blocked = [f for f in bandit if f["severity"] in policy["bandit"]]
    if blocked:
        reasons.append(f"Bandit: {len(blocked)} finding(s) at {'/'.join(sorted(policy['bandit']))}")

    pa = reports.get("pip-audit") or []
    if policy["pip_audit"] and pa:
        reasons.append(f"pip-audit: {len(pa)} vulnerable dependency finding(s)")

    return (not reasons, reasons)


# --------------------------------------------------------------------------
# Message formatting
# --------------------------------------------------------------------------
def _sort_key(f):
    sev = f["severity"]
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _counts_line(findings):
    if findings is None:
        return "report missing"
    if not findings:
        return "0 findings"
    counts = count_by_severity(findings)
    ordered = sorted(counts, key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 99)
    return ", ".join(f"{counts[s]} {s}" for s in ordered)


def build_markdown(reports, passed, reasons, meta):
    """Build the Webex markdown message (Webex limit is ~7000 chars)."""
    icon = "✅" if passed else "🚨"
    status = "PASSED" if passed else "BLOCKED"
    lines = [
        f"## {icon} Security gate {status} - {meta.get('job', 'secureship')} #{meta.get('build', '?')}",
        f"**Commit:** `{meta.get('commit', 'unknown')[:8]}`  **Branch:** {meta.get('branch', 'unknown')}",
        "",
        f"- **Bandit (code):** {_counts_line(reports.get('bandit'))}",
        f"- **pip-audit (dependencies):** {_counts_line(reports.get('pip-audit'))}",
        f"- **Trivy (container image):** {_counts_line(reports.get('trivy'))}",
    ]
    if reasons:
        lines += ["", "**Why it was blocked:**"] + [f"- {r}" for r in reasons]

    for tool in ("bandit", "pip-audit", "trivy"):
        findings = sorted(reports.get(tool) or [], key=_sort_key)[:TOP_N]
        if not findings:
            continue
        lines += ["", f"**Top {tool} findings:**"]
        for f in findings:
            fix = f" -> fix: `{f['fixed']}`" if f["fixed"] else ""
            ver = f" {f['installed']}" if f["installed"] else ""
            lines.append(f"- `{f['severity']}` **{f['id']}** {f['package']}{ver}{fix} - {f['title'][:90]}")

    if meta.get("build_url"):
        lines += ["", f"[Open build in Jenkins]({meta['build_url']})"]
    text = "\n".join(lines)
    return text[:6900]


# --------------------------------------------------------------------------
# Webex
# --------------------------------------------------------------------------
def post_to_webex(markdown, token, room_id):
    body = json.dumps({"roomId": room_id, "markdown": markdown}).encode()
    req = urllib.request.Request(
        WEBEX_MESSAGES_URL,
        data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - fixed https URL
            return resp.status
    except urllib.error.HTTPError as exc:
        print(f"Webex API error {exc.code}: {exc.read().decode(errors='replace')}", file=sys.stderr)
        return exc.code
    except urllib.error.URLError as exc:
        print(f"Could not reach Webex: {exc.reason}", file=sys.stderr)
        return None


def send(markdown, dry_run):
    if dry_run:
        print("----- DRY RUN: message that would be sent to Webex -----")
        print(markdown)
        return
    token = os.environ.get("WEBEX_BOT_TOKEN")
    room = os.environ.get("WEBEX_ROOM_ID")
    if not token or not room:
        print("WEBEX_BOT_TOKEN / WEBEX_ROOM_ID not set - printing instead.", file=sys.stderr)
        print(markdown)
        return
    status = post_to_webex(markdown, token, room)
    print(f"Webex responded with HTTP {status}")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_meta(args):
    return {
        "job": args.job or os.environ.get("JOB_NAME", "secureship"),
        "build": args.build or os.environ.get("BUILD_NUMBER", "local"),
        "commit": args.commit or os.environ.get("GIT_COMMIT", "unknown"),
        "branch": args.branch or os.environ.get("GIT_BRANCH", "unknown"),
        "build_url": args.build_url or os.environ.get("BUILD_URL", ""),
    }


def cmd_gate(args):
    rdir = Path(args.reports)
    raw = {
        "bandit": load_json(rdir / "bandit.json"),
        "pip-audit": load_json(rdir / "pip-audit.json"),
        "trivy": load_json(rdir / "trivy.json"),
    }
    reports = {
        "bandit": None if raw["bandit"] is None else parse_bandit(raw["bandit"]),
        "pip-audit": None if raw["pip-audit"] is None else parse_pip_audit(raw["pip-audit"]),
        "trivy": None if raw["trivy"] is None else parse_trivy(raw["trivy"]),
    }
    passed, reasons = evaluate(reports, load_policy())
    send(build_markdown(reports, passed, reasons, build_meta(args)), args.dry_run)

    # Also write a machine-readable summary Jenkins can archive.
    summary = {
        "passed": passed,
        "reasons": reasons,
        "counts": {t: (None if f is None else count_by_severity(f)) for t, f in reports.items()},
    }
    (rdir / "gate-summary.json").write_text(json.dumps(summary, indent=2))
    print(f"GATE: {'PASS' if passed else 'FAIL'}")
    for r in reasons:
        print(f"  - {r}")
    return 0 if passed else 1


def cmd_notify(args):
    send(args.message, args.dry_run)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    g = sub.add_parser("gate", help="evaluate reports, notify Webex, exit 1 on fail")
    g.add_argument("--reports", default="reports", help="folder holding the JSON reports")
    for opt in ("job", "build", "commit", "branch", "build-url"):
        g.add_argument(f"--{opt}")
    g.add_argument("--dry-run", action="store_true", help="print instead of posting")
    g.set_defaults(func=cmd_gate)

    n = sub.add_parser("notify", help="send a plain markdown message")
    n.add_argument("--message", required=True)
    n.add_argument("--dry-run", action="store_true")
    n.set_defaults(func=cmd_notify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
