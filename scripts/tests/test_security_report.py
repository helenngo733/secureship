"""Unit tests for the security gate. Uses sample reports in fixtures/."""
import json
import shutil
from pathlib import Path

import pytest

from scripts import security_report as sr

FIX = Path(__file__).parent / "fixtures"
DEFAULT_POLICY = {"trivy": {"CRITICAL", "HIGH"}, "bandit": {"HIGH"}, "pip_audit": True}


def load(name):
    return json.loads((FIX / name).read_text())


# ---------- parsers ----------
def test_parse_trivy_counts_os_and_python_findings():
    findings = sr.parse_trivy(load("trivy.json"))
    assert len(findings) == 3
    assert sr.count_by_severity(findings) == {"CRITICAL": 1, "MEDIUM": 1, "HIGH": 1}


def test_parse_trivy_handles_result_without_vulnerabilities():
    findings = sr.parse_trivy(load("trivy-clean.json"))
    assert [f["severity"] for f in findings] == ["LOW"]


def test_parse_bandit():
    findings = sr.parse_bandit(load("bandit.json"))
    assert {f["id"] for f in findings} == {"B602", "B201", "B404"}


def test_parse_pip_audit_skips_clean_packages():
    findings = sr.parse_pip_audit(load("pip-audit.json"))
    assert {f["package"] for f in findings} == {"urllib3", "requests"}
    assert findings[0]["fixed"] == "1.26.5"


def test_parse_pip_audit_old_list_format():
    old = [{"name": "x", "version": "1", "vulns": [{"id": "V-1", "fix_versions": []}]}]
    assert len(sr.parse_pip_audit(old)) == 1


# ---------- policy ----------
def test_vulnerable_build_is_blocked():
    reports = {
        "bandit": sr.parse_bandit(load("bandit.json")),
        "pip-audit": sr.parse_pip_audit(load("pip-audit.json")),
        "trivy": sr.parse_trivy(load("trivy.json")),
    }
    passed, reasons = sr.evaluate(reports, DEFAULT_POLICY)
    assert not passed
    assert len(reasons) == 3


def test_clean_build_passes_even_with_low_findings():
    reports = {
        "bandit": sr.parse_bandit(load("bandit-clean.json")),
        "pip-audit": sr.parse_pip_audit(load("pip-audit-clean.json")),
        "trivy": sr.parse_trivy(load("trivy-clean.json")),
    }
    passed, reasons = sr.evaluate(reports, DEFAULT_POLICY)
    assert passed, reasons


def test_missing_report_fails_closed():
    reports = {"bandit": [], "pip-audit": [], "trivy": None}
    passed, reasons = sr.evaluate(reports, DEFAULT_POLICY)
    assert not passed
    assert "failing closed" in reasons[0]


def test_policy_can_be_loosened_with_env(monkeypatch):
    monkeypatch.setenv("FAIL_ON_TRIVY", "CRITICAL")
    policy = sr.load_policy()
    reports = {"bandit": [], "pip-audit": [],
               "trivy": [{"severity": "HIGH", "tool": "trivy"}]}
    assert sr.evaluate(reports, policy)[0] is True


# ---------- message + CLI ----------
def test_markdown_mentions_status_and_top_finding():
    reports = {"bandit": sr.parse_bandit(load("bandit.json")), "pip-audit": [], "trivy": []}
    md = sr.build_markdown(reports, False, ["Bandit: 2"], {"build": "7", "commit": "abcdef123456"})
    assert "BLOCKED" in md and "#7" in md and "B602" in md and "`abcdef12`" in md


@pytest.mark.parametrize("suffix,expected_exit", [("", 1), ("-clean", 0)])
def test_gate_cli_exit_codes(tmp_path, capsys, suffix, expected_exit):
    for tool in ("bandit", "pip-audit", "trivy"):
        shutil.copy(FIX / f"{tool}{suffix}.json", tmp_path / f"{tool}.json")
    code = sr.main(["gate", "--reports", str(tmp_path), "--dry-run"])
    assert code == expected_exit
    assert (tmp_path / "gate-summary.json").exists()
    assert "DRY RUN" in capsys.readouterr().out
