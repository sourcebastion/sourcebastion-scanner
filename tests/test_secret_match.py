"""M068 S02: Kingfisher beside Gitleaks, matched inside the scan.

Covers Kingfisher's failure modes and the Gitleaks value digests the match
needs, with both tools faked. The correlation policy itself is platform-owned
(M066) and is covered by the platform's hosted matcher tests.
"""

import json
import secrets
import string
import subprocess
from pathlib import Path

import pytest

from sourcebastion.external_scanners import GitleaksScanner, KingfisherScanner, ScannerExecutionError
from sourcebastion.secret_match import ValueDigester


def value():
    """A random stand-in for a secret, so a leak can't hide behind a fixed string."""
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))


# Kingfisher wrapper -----------------------------------------------------------

@pytest.mark.parametrize("fault, code", [
    ("crash", "execution_failed"), ("killed", "execution_failed"), ("timeout", "scan_timeout"),
    ("malformed", "invalid_output"), ("no_report", "output_missing"),
])
def test_kingfisher_failures_are_stable_codes_without_values(tmp_path, monkeypatch, fault, code):
    secret = value()
    scanner = KingfisherScanner(ValueDigester())
    monkeypatch.setattr(scanner, "is_installed", lambda: True)

    def run(command, **_):
        report = Path(command[command.index("--output") + 1])
        if fault == "timeout":
            raise subprocess.TimeoutExpired(command, 1, output=secret)
        if fault == "malformed":
            report.write_text('{"findings": [{"snippet": "%s"}]}\n' % secret)
        elif fault != "no_report":
            report.write_text(json.dumps({"findings": []}))
        status = {"crash": 1, "killed": -9}.get(fault, 0)
        return subprocess.CompletedProcess(command, status, secret, secret)

    monkeypatch.setattr("sourcebastion.external_scanners.subprocess.run", run)
    with pytest.raises(ScannerExecutionError) as raised:
        scanner.scan_current_tree(str(tmp_path))
    assert raised.value.code == code
    assert secret not in str(raised.value) and secret not in repr(raised.value)


def test_kingfisher_runs_offline_and_removes_its_report(tmp_path, monkeypatch):
    scanner = KingfisherScanner(ValueDigester())
    monkeypatch.setattr(scanner, "is_installed", lambda: True)
    reports = []

    def run(command, **_):
        assert {"--no-validate", "--no-update-check", "--git-history=none", "--no-dedup"} <= set(command)
        report = Path(command[command.index("--output") + 1])
        reports.append(report)
        report.write_text(json.dumps({"findings": [{
            "rule": {"name": "twitter-api-key", "id": "betterleaks.twitter-api-key"},
            "finding": {"snippet": value(), "path": str(tmp_path / "a.py"), "line": 4, "column_start": 3},
        }]}) + "\n")
        return subprocess.CompletedProcess(command, 200, "", "")

    monkeypatch.setattr("sourcebastion.external_scanners.subprocess.run", run)
    rows = scanner.scan_current_tree(str(tmp_path))
    assert [(row.rule, row.path, row.line, row.column) for row in rows] == [("twitter-api-key", "a.py", 4, 3)]
    assert not reports[0].exists() and not reports[0].parent.exists()


# Gitleaks value digests ------------------------------------------------------

def _gitleaks(monkeypatch, rows, *, unredacted_fault=False):
    """The Gitleaks wrapper with a fake gitleaks reporting (rule, path, line,
    column, secret) rows: redacted, or with values when --redact is absent."""
    scanner = GitleaksScanner()
    monkeypatch.setattr(scanner, "is_installed", lambda: True)
    calls = []

    def run(command, **_):
        redacted = "--redact" in command
        report = Path(command[command.index("--report-path") + 1])
        calls.append(("redacted" if redacted else "unredacted", report))
        if not redacted and unredacted_fault:
            return subprocess.CompletedProcess(command, 2, "", "")
        report.write_text(json.dumps([
            {"RuleID": rule, "File": path, "StartLine": line, "EndLine": line, "StartColumn": column,
             "EndColumn": column + 32, "Secret": "REDACTED" if redacted else secret,
             "Match": "REDACTED" if redacted else secret}
            for rule, path, line, column, secret in rows]))
        return subprocess.CompletedProcess(command, 1 if rows else 0, "", "")

    monkeypatch.setattr("sourcebastion.external_scanners.subprocess.run", run)
    return scanner, calls


def test_gitleaks_digests_each_finding_only_when_asked_and_keeps_its_findings(tmp_path, monkeypatch):
    first, second = value(), value()
    rows = [("generic-api-key", "a.py", 1, 4, first), ("github-pat", "b.py", 7, 0, second)]
    plain, plain_calls = _gitleaks(monkeypatch, rows)
    expected = plain.scan_current_tree(str(tmp_path))
    assert [kind for kind, _ in plain_calls] == ["redacted"] and plain.value_digests is None

    digest = ValueDigester()
    scanner, calls = _gitleaks(monkeypatch, rows)
    scanner.value_digester = digest
    redacted_matches = []

    def observe(_root, matches, _findings, *, scan_started_ns):
        assert scan_started_ns is not None
        redacted_matches.extend(match["Secret"] for match in matches)

    scanner.redacted_report_observer = observe
    findings = scanner.scan_current_tree(str(tmp_path))
    assert findings == expected
    assert scanner.value_digests == [digest(first), digest(second)]
    assert redacted_matches == ["REDACTED", "REDACTED"]
    assert [kind for kind, _ in calls] == ["redacted", "unredacted"]
    unredacted = calls[1][1]
    assert not unredacted.exists() and not unredacted.parent.exists()
    assert first not in json.dumps(findings) and second not in json.dumps(findings)


def test_a_failed_unredacted_run_leaves_gitleaks_findings_and_no_digests(tmp_path, monkeypatch):
    rows = [("generic-api-key", "a.py", 1, 4, value())]
    plain, _ = _gitleaks(monkeypatch, rows)
    expected = plain.scan_current_tree(str(tmp_path))
    scanner, _ = _gitleaks(monkeypatch, rows, unredacted_fault=True)
    scanner.value_digester = ValueDigester()
    assert scanner.scan_current_tree(str(tmp_path)) == expected
    assert scanner.value_digests is None


def test_a_location_reported_twice_gets_no_digest(tmp_path, monkeypatch):
    scanner, _ = _gitleaks(monkeypatch, [("generic-api-key", "a.py", 1, 4, value()),
                                         ("generic-api-key", "a.py", 1, 4, value())])
    scanner.value_digester = ValueDigester()
    scanner.scan_current_tree(str(tmp_path))
    assert scanner.value_digests == [None, None]
