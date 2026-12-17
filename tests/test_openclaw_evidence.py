import hashlib
import json
import shutil
import subprocess

import pytest

from sourcebastion.external_scanners import GitleaksScanner, ScannerExecutionError
from sourcebastion.secret_match import ValueDigester


PATH = "ui/src/i18n/.i18n/ca.tm.jsonl"
CACHE = hashlib.sha256(b"synthetic-control-translation").hexdigest()
CONTROL = hashlib.sha256(b"synthetic-control-32").hexdigest()[:32]
EVIDENCE = "false_positive_evidence_v1"
PIN = {"rule_id": "FP-001", "ruleset_commit": "d2046a7f38563281e648c742bcdb26e79722af08"}


@pytest.fixture
def scanner(monkeypatch):
    for name in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
        monkeypatch.delenv(name, raising=False)
    tool = GitleaksScanner()
    tool.version = "8.30.1"
    monkeypatch.setattr(tool, "is_installed", lambda: True)
    return tool


def report(monkeypatch, payload):
    def run(command, **kwargs):
        assert command[command.index("--report-path") + 1] == "-"
        assert kwargs["stdout"] == subprocess.PIPE and kwargs["stderr"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(command, 1, payload)
    monkeypatch.setattr(subprocess, "run", run)


def row(**changes):
    return dict({"File": PATH, "RuleID": "generic-api-key", "StartLine": 4, "EndLine": 4,
                 "StartColumn": 4, "EndColumn": 80, "Secret": CACHE,
                 "Match": f'cache_key":"{CACHE}"'}, **changes)


@pytest.mark.parametrize("custom", [False, True])
def test_hosted_volume_controls_probe_and_scan(monkeypatch, tmp_path, custom):
    for name in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
        monkeypatch.delenv(name, raising=False)
    if custom:
        (tmp_path / ".gitleaks.toml").touch()
    calls = []

    def run(command, **kwargs):
        assert command[0] == "/opt/scanners/gitleaks/usr/bin/gitleaks"
        calls.append(command[1])
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "v8.30.1")
        report_path = command[command.index("--report-path") + 1]
        if custom:
            assert "--config" in command
            with open(report_path, "w") as stream:
                stream.write("[]")
        else:
            assert report_path == "-"
        return subprocess.CompletedProcess(command, 0, b"[]")

    monkeypatch.setattr(subprocess, "run", run)
    tool = GitleaksScanner()
    tool.use_hosted_volume()
    assert tool.scan_openclaw_current_tree(str(tmp_path)) == []
    assert calls == ["version", "dir"]
    with pytest.raises(ValueError, match="already probed"):
        tool.use_hosted_volume()


def test_single_pass_preserves_same_line_control(scanner, monkeypatch, tmp_path):
    rows = [row(), row(StartColumn=108, EndColumn=150, Secret=CONTROL, Match=f'api_key":"{CONTROL}"')]
    report(monkeypatch, json.dumps(rows).encode())
    scanner.value_digester = digest = ValueDigester()
    seen = []
    scanner.redacted_report_observer = lambda root, matches, issues, **kw: seen.extend(matches)
    findings = scanner.scan_openclaw_current_tree(str(tmp_path))
    assert scanner.value_digests == [digest(CACHE), digest(CONTROL)]
    assert [item.get(EVIDENCE) for item in findings] == [PIN, None]
    assert [item["StartColumn"] for item in seen] == [4, 108]
    assert all(value not in json.dumps([seen, findings]) for value in (CACHE, CONTROL))


@pytest.mark.parametrize("rows", [
    [row(), row()], [row(), row(StartColumn=None)], [row(Secret=CONTROL)],
    [row(File="unrelated/ca.tm.jsonl")], [row(RuleID="custom")],
    [row(Match=f'api_key":"{CACHE}"')], [row(EndLine=5)], [row(StartColumn=True)],
])
def test_no_evidence_for_uncertain_or_unrelated_matches(scanner, monkeypatch, tmp_path, rows):
    report(monkeypatch, json.dumps(rows).encode())
    findings = scanner.scan_openclaw_current_tree(str(tmp_path))
    assert len(findings) == len(rows)
    assert not any(EVIDENCE in item for item in findings)


def test_invalid_output_does_not_expose_report(scanner, monkeypatch, tmp_path):
    report(monkeypatch, CACHE.encode())
    with pytest.raises(ScannerExecutionError) as error:
        scanner.scan_openclaw_current_tree(str(tmp_path))
    assert CACHE not in str(error.value) and error.value.__context__ is None


@pytest.mark.parametrize("config", ["repository", "environment", "version"])
def test_only_pinned_default_configuration(scanner, monkeypatch, tmp_path, config):
    if config == "repository":
        (tmp_path / ".gitleaks.toml").touch()
    elif config == "environment":
        monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "custom")
    else:
        scanner.version = "unknown"
    scanner.scan_current_tree = lambda path: [path]
    assert scanner.scan_openclaw_current_tree(str(tmp_path)) == [str(tmp_path)]


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="requires pinned Gitleaks")
def test_real_same_line_matches_keep_stock_findings(tmp_path, monkeypatch):
    path = tmp_path / PATH
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"cache_key": CACHE, "segment_id": "synthetic", "api_key": CONTROL},
                               separators=(",", ":")) + "\n")
    scanner = GitleaksScanner()
    baseline = scanner.scan_current_tree(str(tmp_path))
    if scanner.version != "8.30.1":
        pytest.skip("fixture qualified for 8.30.1 only")
    calls = []
    run = subprocess.run

    def record(command, **kwargs):
        calls.append(command[:2])
        return run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", record)
    scanner.value_digester = ValueDigester()
    findings = scanner.scan_openclaw_current_tree(str(tmp_path))
    assert calls == [["gitleaks", "dir"]]
    assert len(findings) == 2
    assert [item.pop(EVIDENCE, None) for item in findings] == [PIN, None]
    assert findings == baseline
