"""M068 S02: Kingfisher beside Gitleaks, matched inside the scan.

Covers each S02 deduplication gate on the matcher, then the same gates and
Kingfisher's failure modes through the scan contract with both tools faked.
"""

import hashlib
import itertools
import json
import secrets
import string
import subprocess
from pathlib import Path

import pytest

from sourcebastion.external_scanners import KingfisherScanner, ScannerExecutionError
from sourcebastion.incremental_contract import execute_scan_plan
from sourcebastion.schema import compute_finding_id
from sourcebastion.secret_match import KingfisherRow, ValueDigester, match, rule_family

SCANNER_IMAGE = "ghcr.io/sourcebastion/sourcebastion-scanner@sha256:" + "1" * 64
# Patching external_scanners.subprocess.run patches the shared module, so the
# fakes pass every other command, such as git, to the real one.
REAL_RUN = subprocess.run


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
        assert {"--no-validate", "--no-update-check", "--git-history=none"} <= set(command)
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


# Scan contract ----------------------------------------------------------------

def _git(path, *args):
    return REAL_RUN(["git", "-C", str(path), *args], check=True, capture_output=True, text=True).stdout.strip()


def _source(tmp_path):
    source = tmp_path / "source"
    source.mkdir(parents=True)
    _git(source, "init", "-b", "main")
    _git(source, "config", "user.name", "M068")
    _git(source, "config", "user.email", "m068@example.invalid")
    (source / "app.py").write_text("print('fixture')\n", encoding="utf-8")
    _git(source, "add", "app.py")
    _git(source, "commit", "-m", "fixture")
    return source, _git(source, "rev-parse", "HEAD")


def _plan(head_sha, names=("gitleaks", "kingfisher")):
    components = [{"name": name, "mode": "full", "reason": "capability_full_only", "compatibility_key": "3" * 64,
                   "covered_paths": [], "deleted_paths": [], "iac_units": []} for name in names]
    body = {
        "schema_version": "sourcebastion.scan-plan.v1", "job_id": "job-1", "account_id": "account-1",
        "source": {"provider_host": "github.com", "repository_id": "repository-1", "ref": "refs/heads/main",
                   "head_sha": head_sha},
        "created_at": "2026-12-03T00:00:00Z", "baseline": None,
        "scanner": {"image": SCANNER_IMAGE, "result_schema_version": "sourcebastion.scan-result.v1",
                    "finding_identity_version": "finding-v2", "config_digest": "sha256:" + "2" * 64,
                    "enabled_components": list(names)},
        "mode": "full", "components": components,
        "limits": {"max_execution_seconds": 1800, "max_findings": 100, "max_path_bytes": 4096,
                   "max_scope_entries": 100, "max_source_bytes": 1024 * 1024},
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {**body, "plan_digest": hashlib.sha256(canonical).hexdigest()}


class Tools:
    """Fake Gitleaks and Kingfisher that report fixed values at fixed places."""

    def __init__(self, gitleaks, kingfisher, *, kingfisher_fault=None, unredacted_fault=False):
        self.gitleaks, self.kingfisher = gitleaks, kingfisher
        self.kingfisher_fault, self.unredacted_fault = kingfisher_fault, unredacted_fault
        self.calls = []

    def __call__(self, command, **kwargs):
        if command[0] not in ("gitleaks", "kingfisher"):
            return REAL_RUN(command, **kwargs)
        self.calls.append(command[:2])
        if command[:2] in (["gitleaks", "version"], ["kingfisher", "--version"]):
            version = "8.30.1\n" if command[0] == "gitleaks" else "kingfisher 2.20.0\n"
            return subprocess.CompletedProcess(command, 0, version, "")
        if command[0] == "gitleaks":
            redacted = "--redact" in command
            if not redacted and self.unredacted_fault:
                return subprocess.CompletedProcess(command, 2, "", "")
            Path(command[command.index("--report-path") + 1]).write_text(json.dumps([
                {"RuleID": rule, "File": path, "StartLine": line, "EndLine": line, "StartColumn": column,
                 "EndColumn": column + 32, "Secret": "REDACTED" if redacted else secret,
                 "Match": "REDACTED" if redacted else secret}
                for rule, path, line, column, secret in self.gitleaks]))
            return subprocess.CompletedProcess(command, 1 if self.gitleaks else 0, "", "")
        if self.kingfisher_fault == "crash":
            return subprocess.CompletedProcess(command, 1, "", "")
        if self.kingfisher_fault == "timeout":
            raise subprocess.TimeoutExpired(command, 1)
        root = Path(command[2])
        Path(command[command.index("--output") + 1]).write_text(json.dumps({"findings": [
            {"rule": {"name": rule}, "finding": {"snippet": secret, "path": str(root / path), "line": line,
                                                 "column_start": column}}
            for rule, path, line, column, secret in self.kingfisher]}) + "\n")
        return subprocess.CompletedProcess(command, 200 if self.kingfisher else 0, "", "")


def _scan(tmp_path, monkeypatch, tools, names=("gitleaks", "kingfisher"), workers="2"):
    source, head = _source(tmp_path)
    monkeypatch.setenv("SOURCEBASTION_MAX_CONCURRENT_SCANNERS", workers)
    monkeypatch.setattr("sourcebastion.external_scanners.subprocess.run", tools)
    envelope = execute_scan_plan(str(source), _plan(head, names), SCANNER_IMAGE)
    return envelope, {component["name"]: component for component in envelope["components"]}


def test_contract_merges_one_occurrence_and_keeps_provider_only_findings(tmp_path, monkeypatch):
    shared, other, generic = value(), value(), value()
    tools = Tools([("generic-api-key", "app.py", 1, 4, shared)],
                  [("twitter-api-key", "app.py", 1, 4, shared), ("mapbox-api-token", "app.py", 1, 60, other),
                   ("generic-credential-uri", "cfg.py", 2, 0, generic)])
    envelope, components = _scan(tmp_path, monkeypatch, tools)
    gitleaks, kingfisher = components["gitleaks"], components["kingfisher"]
    assert gitleaks["findings"][0]["finding_id"] == compute_finding_id("generic-api-key", "app.py", 1)
    assert gitleaks["findings"][0]["detector_sources"] == ["gitleaks", "kingfisher"]
    assert kingfisher["status"] == "complete"
    assert [finding["rule_id"] for finding in kingfisher["findings"]] == ["kingfisher:mapbox-api-token"]
    assert envelope["detector_versions"] == {"gitleaks": "8.30.1", "kingfisher": "2.20.0"}
    text = json.dumps(envelope)
    assert shared not in text and other not in text and generic not in text


@pytest.mark.parametrize("fault", ["crash", "timeout"])
def test_contract_keeps_gitleaks_and_publishes_a_kingfisher_failure(tmp_path, monkeypatch, fault):
    secret = value()
    tools = Tools([("generic-api-key", "app.py", 1, 4, secret)], [], kingfisher_fault=fault)
    envelope, components = _scan(tmp_path, monkeypatch, tools)
    assert components["gitleaks"]["status"] == "complete"
    assert [finding["rule_id"] for finding in components["gitleaks"]["findings"]] == ["generic-api-key"]
    assert "detector_sources" not in components["gitleaks"]["findings"][0]
    assert components["kingfisher"]["status"] == "failed"
    assert components["kingfisher"]["diagnostic_code"] in {"execution_failed", "scan_timeout"}
    assert secret not in json.dumps(envelope)


def test_contract_reports_kingfisher_unmatched_when_gitleaks_values_are_unavailable(tmp_path, monkeypatch):
    secret = value()
    tools = Tools([("generic-api-key", "app.py", 1, 4, secret)], [("twitter-api-key", "app.py", 1, 4, secret)],
                  unredacted_fault=True)
    _, components = _scan(tmp_path, monkeypatch, tools)
    assert components["gitleaks"]["status"] == "complete"
    assert "detector_sources" not in components["gitleaks"]["findings"][0]
    assert (components["kingfisher"]["status"], components["kingfisher"]["diagnostic_code"],
            components["kingfisher"]["findings"]) == ("failed", "comparison_unavailable", [])


def test_contract_result_is_the_same_serially_concurrently_and_on_repeat(tmp_path, monkeypatch):
    shared = value()

    def tools():
        return Tools([("generic-api-key", "app.py", 1, 4, shared)],
                     [("twitter-api-key", "app.py", 1, 4, shared), ("twitter-api-key", "x.py", 3, 9, value()),
                      ("twitter-api-key", "x.py", 3, 2, value())])

    results = []
    for index, workers in enumerate(("1", "2", "2")):
        _, components = _scan(tmp_path / str(index), monkeypatch, tools(), workers=workers)
        results.append(json.dumps({name: c["findings"] for name, c in components.items()}, sort_keys=True))
    assert len(set(results)) == 1


def test_a_plan_without_kingfisher_is_unchanged(tmp_path, monkeypatch):
    tools = Tools([("generic-api-key", "app.py", 1, 4, value())], [])
    envelope, components = _scan(tmp_path, monkeypatch, tools, names=("gitleaks",))
    assert "detector_versions" not in envelope
    assert "detector_sources" not in components["gitleaks"]["findings"][0]
    assert all(call[0] != "kingfisher" for call in tools.calls)
    assert sum(call[0] == "gitleaks" and call[1] == "dir" for call in tools.calls) == 1
