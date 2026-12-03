import json
import random
import shutil
import string
import subprocess
from pathlib import Path

import pytest

from sourcebastion.config import Config
from sourcebastion.external_scanners import ExternalScannerManager, GitleaksScanner
from sourcebastion.scanner import SecurityScanner


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="requires the pinned Gitleaks binary")
def test_redacted_stock_scans_export_detection_metadata(tmp_path):
    # These deterministic strings are created offline and have no provider rights.
    rng = random.Random(670817)
    fixtures = {}
    alphabet = string.ascii_letters + string.digits
    root = tmp_path / "source"
    root.mkdir()
    for index in range(48):
        token = "".join(rng.choices(alphabet, k=32))
        if index < 24:
            assignment, candidate = "STRIPE_PUBLISHABLE_KEY", "pk_test_" + token
        elif index < 36:
            assignment, candidate = "STRIPE_PRIVATE_KEY", "sk_test_" + token
        else:
            assignment, candidate = "SERVICE_API_KEY", "pk_test_" + token
        name = f"case{index}.py"
        fixtures[name] = candidate
        (root / name).write_text(f'{assignment} = "{candidate}"\n')
    output = tmp_path / "vulnerabilities.json"
    scanner = SecurityScanner(Config(severity="all", output_file=str(output)))
    scanner.external = ExternalScannerManager(enabled_scanners=["gitleaks"], max_workers=1)
    scan = scanner.scan(str(root))
    first = json.loads(output.read_text())["vulnerabilities"]
    second = GitleaksScanner().scan_current_tree(str(root))
    observed = {row["file"]: row["gitleaks_entropy"] for row in first}
    assert len(first) == len(fixtures) == 48
    assert observed == {row["file"]: row["gitleaks_entropy"] for row in scan["complete_issues"]}
    assert observed == {row["file"]: row["gitleaks_entropy"] for row in second}
    assert all(type(entropy) is float and 0 < entropy <= 8 for entropy in observed.values())
    assert all("secret_likelihood" not in row for row in (*first, *second))
    assert all(row["severity"] == "critical" for row in first)
    encoded = json.dumps(first)
    assert all(value not in encoded for value in fixtures.values())


@pytest.mark.skipif(shutil.which("gitleaks") is None or shutil.which("git") is None,
                    reason="requires the pinned Gitleaks binary and Git")
def test_only_current_tree_exposes_in_process_redacted_matches(tmp_path):
    alphabet = string.ascii_letters + string.digits
    publishable = "pk_test_" + "".join(random.Random(671128).choices(alphabet, k=32))
    (tmp_path / "settings.env").write_text(f'STRIPE_PUBLISHABLE_KEY="{publishable}"\n')
    for args in (
        ("init", "-q"), ("add", "."),
        ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"),
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    scanner = GitleaksScanner()
    observed = []

    def observer(root, matches, findings, *, scan_started_ns):
        observed.append((root, [match["Secret"] for match in matches], len(findings)))

    scanner.redacted_report_observer = observer
    current = scanner.scan_current_tree(str(tmp_path))
    history, report = scanner.scan_with_raw_output(str(tmp_path))
    Path(report).unlink()
    assert observed == [(str(tmp_path), ["REDACTED"], 1)]
    assert {row["rule_id"] for row in (*current, *history)} == {"generic-api-key"}
    assert len(current) == len(history) == 1
