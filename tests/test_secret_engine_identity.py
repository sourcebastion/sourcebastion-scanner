"""Current-tree engine attribution, independent of the detector rule name."""
import json
import shutil
import subprocess
from unittest.mock import patch

import pytest

from sourcebastion.external_scanners import BetterleaksScanner, GitleaksScanner, ScannerExecutionError
from sourcebastion.schema import compute_finding_id


@pytest.mark.parametrize("adapter,engine,version", [
    (GitleaksScanner, "gitleaks", "8.30.1"),
    (BetterleaksScanner, "betterleaks", "1.10.1"),
])
def test_identity_bound_to_adapter(adapter, engine, version):
    tool = adapter()
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, version)) as run:
        assert tool.installed()
    assert run.call_args.args[0] == [engine, "version"]
    with pytest.raises(AttributeError):
        tool.executable = "/tools/other"
    row = tool._finding({"RuleID": "generic-api-key", "StartLine": 1, "scanner": "other",
                         "scanner_version": "0.0.0", "Secret": "fixture-only"}, "demo.json")
    assert (row["scanner"], row["scanner_version"]) == (engine, version)
    assert row["finding_id"] == compute_finding_id("generic-api-key", "demo.json", 1)
    assert ("gitleaks_entropy" in row) == (engine == "gitleaks")
    assert "fixture-only" not in json.dumps(row)


def test_betterleaks_refuses_unqualified_version_and_hosted_paths(tmp_path, monkeypatch):
    tool = BetterleaksScanner()
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "8.30.1")):
        with pytest.raises(ScannerExecutionError, match="betterleaks.*invalid_output"):
            tool.installed()
    with pytest.raises(ValueError):
        tool.use_hosted_volume()
    with pytest.raises(ScannerExecutionError, match="scope_unresolved"):
        tool.scan_openclaw_current_tree(str(tmp_path))
    for name in (".gitleaks.toml", ".betterleaks.toml", ".betterleaksignore", ".gitleaksignore"):
        path = tmp_path / name
        path.touch()
        with pytest.raises(ScannerExecutionError, match="scope_unresolved"):
            tool.scan_current_tree(str(tmp_path))
        path.unlink()
    monkeypatch.setenv("BETTERLEAKS_CONFIG", "untrusted")
    with pytest.raises(ScannerExecutionError, match="scope_unresolved"):
        tool.scan_current_tree(str(tmp_path))


@pytest.mark.skipif(not all(shutil.which(name) for name in ("gitleaks", "betterleaks")),
                    reason="requires both offline scanner binaries")
def test_two_real_scanners_same_occurrence(tmp_path, monkeypatch):
    import hashlib
    control = hashlib.sha256(b"synthetic-adapter-control").hexdigest()
    (tmp_path / "demo.json").write_text(json.dumps({"api_key": control}))
    rows = []
    for adapter in (GitleaksScanner, BetterleaksScanner):
        if adapter is BetterleaksScanner:
            caller = tmp_path.parent / (tmp_path.name + "-caller")
            caller.mkdir()
            monkeypatch.chdir(caller)
            for name in (".betterleaksignore", ".gitleaksignore"):
                (caller / name).write_text("demo.json:generic-api-key:1\n")
        row, = adapter().scan_current_tree(str(tmp_path))
        assert control not in json.dumps(row)
        rows.append(row)
    assert [row["scanner"] for row in rows] == ["gitleaks", "betterleaks"]
    assert rows[0]["finding_id"] == rows[1]["finding_id"]
    assert {row["rule_id"] for row in rows} == {"generic-api-key"}
