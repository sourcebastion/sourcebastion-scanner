"""M068 S02: Kingfisher beside Gitleaks, matched inside the scan.

Covers each S02 deduplication gate on the matcher, Kingfisher's failure modes,
and the Gitleaks value digests the match needs, with both tools faked.
"""

import itertools
import json
import secrets
import string
import subprocess
from pathlib import Path

import pytest

from sourcebastion.external_scanners import GitleaksScanner, KingfisherScanner, ScannerExecutionError
from sourcebastion.schema import compute_finding_id
from sourcebastion.secret_match import KingfisherRow, ValueDigester, match, rule_family


def value():
    """A random stand-in for a secret, so a leak can't hide behind a fixed string."""
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))


def gitleaks_finding(path, line, rule="generic-api-key"):
    rule_id = rule
    return {"rule_id": rule_id, "file": path, "line": line, "scanner": "gitleaks",
            "finding_id": compute_finding_id(rule_id, path, line)}


# Matcher ---------------------------------------------------------------------

def test_one_occurrence_both_detectors_find_is_one_finding_under_the_gitleaks_identity():
    digest, secret = ValueDigester(), value()
    found = gitleaks_finding("app.py", 3)
    annotated, only = match([found], [digest(secret)],
                            [KingfisherRow("brave-search-api-key", "app.py", 3, 8, digest(secret))])
    assert only == []
    assert annotated == [{**found, "detector_sources": ["gitleaks", "kingfisher"]}]


def test_two_values_on_one_line_stay_two_findings():
    digest, first, second = ValueDigester(), value(), value()
    annotated, only = match([gitleaks_finding("app.py", 3)], [digest(first)],
                            [KingfisherRow("brave-search-api-key", "app.py", 3, 40, digest(second))])
    assert annotated[0]["detector_sources"] == ["gitleaks"]
    assert [finding["rule_id"] for finding in only] == ["kingfisher:brave-search-api-key"]



def test_values_that_differ_only_in_whitespace_are_distinct():
    """Each detector's value is hashed exactly: trimming made these one occurrence."""
    digest, secret = ValueDigester(), value()
    assert digest(secret) != digest(secret + " ") and digest(secret) != digest(" " + secret)
    annotated, only = match([gitleaks_finding("app.py", 3)], [digest(secret + " ")],
                            [KingfisherRow("brave-search-api-key", "app.py", 3, 8, digest(secret))])
    assert annotated[0]["detector_sources"] == ["gitleaks"]
    assert [finding["rule_id"] for finding in only] == ["kingfisher:brave-search-api-key"]
    assert digest("") is None and digest(None) is None

def test_two_kingfisher_only_values_of_one_rule_on_one_line_get_distinct_stable_identities():
    def rows(digest):
        return [KingfisherRow("twitter-api-key", "a.py", 2, column, digest(value())) for column in (50, 7)]

    first = match([], [], rows(ValueDigester()))[1]
    repeat = match([], [], rows(ValueDigester()))[1]
    assert [finding["rule_id"] for finding in first] == ["kingfisher:twitter-api-key",
                                                         "kingfisher:twitter-api-key#2"]
    assert len({finding["finding_id"] for finding in first}) == 2
    assert [finding["finding_id"] for finding in first] == [finding["finding_id"] for finding in repeat]


def test_one_value_in_two_places_stays_two_findings():
    digest, secret = ValueDigester(), value()
    annotated, only = match([gitleaks_finding("a.py", 1)], [digest(secret)], [
        KingfisherRow("brave-search-api-key", "a.py", 1, 0, digest(secret)),
        KingfisherRow("brave-search-api-key", "b.py", 5, 0, digest(secret)),
    ])
    assert annotated[0]["detector_sources"] == ["gitleaks", "kingfisher"]
    assert [(finding["file"], finding["line"]) for finding in only] == [("b.py", 5)]


def test_an_ambiguous_pair_stays_two_findings():
    digest, secret = ValueDigester(), value()
    # Same value on another line, and a value neither side could read.
    annotated, only = match([gitleaks_finding("a.py", 1), gitleaks_finding("a.py", 9)],
                            [digest(secret), None], [
        KingfisherRow("brave-search-api-key", "a.py", 2, 0, digest(secret)),
        KingfisherRow("brave-search-api-key", "a.py", 9, 0, None),
    ])
    assert [finding["detector_sources"] for finding in annotated] == [["gitleaks"], ["gitleaks"]]
    assert [(finding["file"], finding["line"]) for finding in only] == [("a.py", 2), ("a.py", 9)]


def test_order_never_changes_the_result():
    digest = ValueDigester()
    shared, other = value(), value()
    gitleaks = [(gitleaks_finding("a.py", 1), digest(shared)), (gitleaks_finding("b.py", 4), digest(other))]
    rows = [KingfisherRow("brave-search-api-key", "a.py", 1, 0, digest(shared)),
            KingfisherRow("twitter-api-key", "c.py", 2, 9, digest(value())),
            KingfisherRow("twitter-api-key", "c.py", 2, 1, digest(value()))]
    results = set()
    for g in itertools.permutations(gitleaks):
        for r in itertools.permutations(rows):
            annotated, only = match([f for f, _ in g], [d for _, d in g], list(r))
            annotated.sort(key=lambda finding: finding["finding_id"])
            results.add(json.dumps([annotated, only], sort_keys=True))
    assert len(results) == 1


def test_only_provider_specific_kingfisher_only_findings_are_kept_but_any_rule_confirms():
    digest, secret = ValueDigester(), value()
    annotated, only = match([gitleaks_finding("a.py", 1)], [digest(secret)], [
        KingfisherRow("generic-credential-uri", "a.py", 1, 0, digest(secret)),
        KingfisherRow("private-key", "k.pem", 1, 0, digest(value())),
        KingfisherRow("generic-credential-uri", "b.py", 1, 0, digest(value())),
        KingfisherRow("mapbox-api-token", "c.py", 1, 0, digest(value())),
    ])
    assert annotated[0]["detector_sources"] == ["gitleaks", "kingfisher"]
    assert [finding["rule_id"] for finding in only] == ["kingfisher:mapbox-api-token"]
    assert only[0]["assessment"] == "not_assessed"
    assert only[0]["finding_id"] == compute_finding_id("kingfisher:mapbox-api-token", "c.py", 1)


def test_rule_families_follow_d18():
    assert {rule: rule_family(rule) for rule in (
        "twitter-api-key", "secrets/openrouter", "generic-credential-uri", "jwt", "private-key",
        "kingfisher.connection-string.password.unquoted", "betterleaks.generic-api-key", "curl-auth-header",
    )} == {"twitter-api-key": "provider", "secrets/openrouter": "provider",
           "generic-credential-uri": "generic", "jwt": "format", "private-key": "format",
           "kingfisher.connection-string.password.unquoted": "format",
           "betterleaks.generic-api-key": "generic", "curl-auth-header": "format"}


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
