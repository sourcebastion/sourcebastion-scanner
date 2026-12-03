"""Portable M036 scan-plan execution and result-envelope contract."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import hashlib
import hmac
import json
import math
import os
import re
import resource
import stat
import sys
import subprocess
import tempfile
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict

from sourcebastion.external_scanners import ExternalScannerManager, KingfisherScanner, ScannerExecutionError
from sourcebastion import secret_match


PLAN_VERSION = "sourcebastion.scan-plan.v1"
RESULT_VERSION = "sourcebastion.scan-result.v1"
COMPONENT_NAMES = {
    "gitleaks": "gitleaks",
    "semgrep": "semgrep",
    "custom_php": "php-vuln",
    "kics": "kics",
    "grype": "grype",
    # M068 S02: only the private deep secret scanning image has Kingfisher, and
    # only a plan the platform sends with this component runs it.
    "kingfisher": "kingfisher",
}
_FINDING_SCANNERS = {
    "gitleaks": {"gitleaks"},
    "semgrep": {"semgrep"},
    "custom_php": {"php-vuln-scanner"},
    "kics": {"kics"},
    "grype": {"grype"},
    "kingfisher": {"kingfisher"},
}
MAX_PLAN_BYTES = 256 * 1024
MAX_COMPONENTS = 16
MAX_BASELINE_AGE_SECONDS = 7 * 24 * 60 * 60
MAX_FINDING_BYTES = 64 * 1024
MAX_FINDING_NODES = 4096
MAX_FINDING_DEPTH = 8
MAX_FINDINGS_METADATA_BYTES = 8 * 1024 * 1024
MAX_RESULT_BYTES = 16 * 1024 * 1024
_GIT_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_PREFIXED_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMAGE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
_IDENTITY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PROVIDER = re.compile(r"^[a-z0-9.-]{1,255}$")
_REF = re.compile(r"^refs/(?:heads|pull|tags)/[^\x00-\x1f\\]{1,240}$")
_PLAN_MODES = {"full", "partial", "reuse"}
_PLAN_REASONS = {
    "capability_full_only",
    "capability_reuse_only",
    "component_config_changed",
    "component_identity_incomplete",
    "component_incompatible",
    "component_scope_changed",
    "component_unchanged",
    "dependency_inputs_changed",
    "no_compatible_baseline",
}
_MODE_REASONS = {
    "full": _PLAN_REASONS - {"component_scope_changed", "component_unchanged"},
    "partial": {"component_scope_changed"},
    "reuse": {"component_unchanged"},
}
_LIMIT_CEILINGS = {
    "max_execution_seconds": 1800,
    "max_findings": 100_000,
    "max_path_bytes": 2 * 1024 * 1024,
    "max_scope_entries": 10_000,
    "max_source_bytes": 512 * 1024 * 1024,
}
_RESULT_STATUSES = {"complete", "failed", "not_run"}
_DIAGNOSTIC_CODES = ScannerExecutionError.VALID_CODES | {
    "unsupported_mode",
    "findings_limit_exceeded",
    "finding_ownership_mismatch",
    "finding_scope_mismatch",
    "duplicate_finding",
    "metadata_limit_exceeded",
    "execution_limit_exceeded",
    "component_unchanged",
    "cancelled",
    # Kingfisher ran, but Gitleaks' values from the same scan and scope weren't
    # available, so its findings couldn't be matched and none are reported.
    "comparison_unavailable",
}
_PARTIAL_COMPONENTS = {"gitleaks", "semgrep", "custom_php", "kics", "kingfisher"}
_VERSION_VALUE = re.compile(r"^[0-9A-Za-z.+-]{1,64}$")


class IncrementalContractError(ValueError):
    """A bounded, non-sensitive contract validation failure."""


def canonical_json(value: Dict[str, Any]) -> bytes:
    """Encode deterministic JSON for contract digests."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise IncrementalContractError("contract_json_invalid") from exc


def _sha256(value: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _object_without_duplicate_keys(pairs: list) -> Dict[str, Any]:
    value = {}
    for key, item in pairs:
        if key in value:
            raise IncrementalContractError("scan_plan_invalid")
        value[key] = item
    return value


def _invalid() -> None:
    raise IncrementalContractError("scan_plan_invalid")


def _exact_dict(
    value: Any,
    fields: set,
    error_code: str = "scan_plan_invalid",
) -> Dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise IncrementalContractError(error_code)
    return value


def _valid_identity(value: Any) -> bool:
    return isinstance(value, str) and _IDENTITY.fullmatch(value) is not None


def _valid_ref(value: Any) -> bool:
    if not isinstance(value, str) or _REF.fullmatch(value) is None:
        return False
    remainder = value.split("/", 2)[-1]
    return not (
        ".." in value
        or "//" in value
        or "@{" in value
        or value.endswith(("/", "."))
        or any(character in value for character in " ~^:?*[")
        or any(
            not part or part.startswith(".") or part.endswith((".", ".lock"))
            for part in remainder.split("/")
        )
    )


def _valid_path(value: Any, allow_root: bool = False) -> bool:
    if allow_root and value == ".":
        return True
    if not isinstance(value, str) or not value or "\0" in value or "\\" in value:
        return False
    pure = PurePosixPath(value)
    return not (
        pure.is_absolute()
        or pure.as_posix() != value
        or value.endswith("/")
        or "//" in value
        or any(part in {"", ".", ".."} for part in pure.parts)
        or unicodedata.normalize("NFC", value) != value
        or len(value.encode("utf-8")) > 4096
        or any(len(part.encode("utf-8")) > 255 for part in pure.parts)
    )


def _validate_scope(value: Any, limit: int, allow_root: bool = False) -> list:
    if not isinstance(value, list) or len(value) > limit:
        _invalid()
    if not all(_valid_path(path, allow_root=allow_root) for path in value):
        _invalid()
    if value != sorted(set(value)):
        _invalid()
    return value


def _validate_scan_plan(plan: Dict[str, Any]) -> None:
    _exact_dict(
        plan,
        {
            "schema_version",
            "job_id",
            "account_id",
            "source",
            "created_at",
            "baseline",
            "scanner",
            "mode",
            "components",
            "limits",
            "plan_digest",
        },
    )
    if not _valid_identity(plan["job_id"]) or not _valid_identity(plan["account_id"]):
        _invalid()

    source = _exact_dict(
        plan["source"], {"provider_host", "repository_id", "ref", "head_sha"}
    )
    provider = source["provider_host"]
    if (
        not isinstance(provider, str)
        or _PROVIDER.fullmatch(provider) is None
        or provider.startswith((".", "-"))
        or provider.endswith((".", "-"))
        or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in provider.split(".")
        )
        or not _valid_identity(source["repository_id"])
        or not _valid_ref(source["ref"])
        or not isinstance(source["head_sha"], str)
        or _GIT_OID.fullmatch(source["head_sha"]) is None
    ):
        _invalid()

    if not isinstance(plan["created_at"], str):
        _invalid()
    try:
        created = datetime.fromisoformat(plan["created_at"].replace("Z", "+00:00"))
    except ValueError:
        _invalid()
    canonical_time = (
        created.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    if created.tzinfo is None or plan["created_at"] != canonical_time:
        _invalid()

    limits = _exact_dict(plan["limits"], set(_LIMIT_CEILINGS))
    for name, ceiling in _LIMIT_CEILINGS.items():
        value = limits[name]
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1 <= value <= ceiling
        ):
            _invalid()

    scanner = _exact_dict(
        plan["scanner"],
        {
            "image",
            "result_schema_version",
            "finding_identity_version",
            "config_digest",
            "enabled_components",
        },
    )
    if (
        not isinstance(scanner["image"], str)
        or _IMAGE.fullmatch(scanner["image"]) is None
        or scanner["result_schema_version"] != RESULT_VERSION
        or not _valid_identity(scanner["finding_identity_version"])
        or not isinstance(scanner["config_digest"], str)
        or _PREFIXED_DIGEST.fullmatch(scanner["config_digest"]) is None
        or not isinstance(scanner["enabled_components"], list)
    ):
        _invalid()

    components = plan["components"]
    if not isinstance(components, list) or not 1 <= len(components) <= MAX_COMPONENTS:
        _invalid()
    names = []
    scope_entries = 0
    path_bytes = 0
    incremental = False
    for component in components:
        component = _exact_dict(
            component,
            {
                "name",
                "mode",
                "reason",
                "compatibility_key",
                "covered_paths",
                "deleted_paths",
                "iac_units",
            },
        )
        name = component["name"]
        mode = component["mode"]
        reason = component["reason"]
        if (
            name not in COMPONENT_NAMES
            or mode not in _PLAN_MODES
            or reason not in _PLAN_REASONS
            or reason not in _MODE_REASONS[mode]
            or not isinstance(component["compatibility_key"], str)
            or _DIGEST.fullmatch(component["compatibility_key"]) is None
        ):
            _invalid()
        covered = _validate_scope(component["covered_paths"], limits["max_scope_entries"])
        deleted = _validate_scope(component["deleted_paths"], limits["max_scope_entries"])
        units = _validate_scope(
            component["iac_units"], limits["max_scope_entries"], allow_root=True
        )
        if set(covered) & set(deleted):
            _invalid()
        if mode != "partial" and (covered or deleted or units):
            _invalid()
        if mode == "partial" and not (covered or deleted or units):
            _invalid()
        if units and name != "kics":
            _invalid()
        names.append(name)
        incremental = incremental or mode in {"partial", "reuse"}
        scope_entries += len(covered) + len(deleted) + len(units)
        path_bytes += sum(len(path.encode("utf-8")) for path in covered + deleted + units)
    if (
        names != sorted(set(names))
        or scanner["enabled_components"] != names
        or scope_entries > limits["max_scope_entries"]
        or path_bytes > limits["max_path_bytes"]
    ):
        _invalid()

    baseline = plan["baseline"]
    if baseline is not None:
        baseline = _exact_dict(
            baseline,
            {
                "run_id",
                "sha",
                "age_seconds",
                "same_ref",
                "ancestor",
                "applied",
                "complete",
            },
        )
        if (
            isinstance(baseline["run_id"], bool)
            or not isinstance(baseline["run_id"], int)
            or baseline["run_id"] < 1
            or not isinstance(baseline["sha"], str)
            or _GIT_OID.fullmatch(baseline["sha"]) is None
            or isinstance(baseline["age_seconds"], bool)
            or not isinstance(baseline["age_seconds"], int)
            or not 0 <= baseline["age_seconds"] <= MAX_BASELINE_AGE_SECONDS
            or any(
                baseline[field] is not True
                for field in ("same_ref", "ancestor", "applied", "complete")
            )
        ):
            _invalid()
    expected_mode = "incremental" if incremental else "full"
    if incremental != (baseline is not None) or plan["mode"] != expected_mode:
        _invalid()


def validate_scan_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Validate untrusted in-memory plan data and return a detached value."""
    if not isinstance(plan, dict) or plan.get("schema_version") != PLAN_VERSION:
        raise IncrementalContractError("scan_plan_version_unsupported")
    _validate_scan_plan(plan)
    supplied = plan.get("plan_digest")
    body = {key: value for key, value in plan.items() if key != "plan_digest"}
    if (
        not isinstance(supplied, str)
        or _DIGEST.fullmatch(supplied) is None
        or not hmac.compare_digest(supplied, _sha256(body))
    ):
        raise IncrementalContractError("scan_plan_digest_mismatch")
    return json.loads(canonical_json(plan).decode("utf-8"))


def load_scan_plan(path: str) -> Dict[str, Any]:
    """Load a portable plan and verify its version and canonical digest."""
    try:
        encoded = Path(path).read_bytes()
        if len(encoded) > MAX_PLAN_BYTES:
            raise IncrementalContractError("scan_plan_invalid")
        plan = json.loads(
            encoded.decode("utf-8"),
            object_pairs_hook=_object_without_duplicate_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise IncrementalContractError("scan_plan_invalid") from exc
    return validate_scan_plan(plan)


def _observed_head(source_path: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", source_path, "rev-parse", "--verify", "HEAD^{commit}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IncrementalContractError("source_head_unavailable") from exc
    return result.stdout.strip().lower()


def _validate_source_tree(source_path: str, max_source_bytes: int) -> None:
    """Bound regular source content without following repository symlinks."""
    total = 0
    try:
        for current_root, directory_names, file_names in os.walk(
            source_path, followlinks=False
        ):
            if ".git" in directory_names:
                if (Path(current_root) / ".git").is_symlink():
                    raise IncrementalContractError("source_tree_invalid")
                directory_names.remove(".git")
            for directory_name in directory_names:
                if (Path(current_root) / directory_name).is_symlink():
                    raise IncrementalContractError("source_tree_invalid")
            for file_name in file_names:
                if file_name == ".git":
                    continue
                file_path = Path(current_root) / file_name
                metadata = file_path.lstat()
                if not stat.S_ISREG(metadata.st_mode):
                    raise IncrementalContractError("source_tree_invalid")
                total += metadata.st_size
                if total > max_source_bytes:
                    raise IncrementalContractError("source_limit_exceeded")
    except IncrementalContractError:
        raise
    except OSError as exc:
        raise IncrementalContractError("source_tree_invalid") from exc


def _finding_in_component_scope(finding: Dict[str, Any], component: Dict[str, Any]) -> bool:
    """Check finding ownership against file or complete-IaC unit coverage."""
    path = finding.get("file")
    if not _valid_path(path):
        return False
    if component["name"] != "kics":
        return path in component["covered_paths"]
    return any(
        unit == "." or path == unit or path.startswith(f"{unit}/")
        for unit in component["iac_units"]
    )


def _finding_size(finding: Dict[str, Any]) -> int | None:
    """Return canonical bytes for bounded JSON metadata, or None if unsafe."""
    identity = finding.get("rule_id") or finding.get("title")
    line = finding.get("line", 1)
    if (
        not isinstance(finding.get("scanner"), str)
        or not isinstance(identity, str)
        or not identity
        or not isinstance(finding.get("file"), str)
        or not finding["file"]
        or isinstance(line, bool)
        or not isinstance(line, int)
        or line < 1
    ):
        return None
    stack = [(finding, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_FINDING_NODES or depth > MAX_FINDING_DEPTH:
            return None
        if value is None or isinstance(value, (str, int, bool)):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                return None
            continue
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                return None
            stack.extend((item, depth + 1) for item in value.values())
            continue
        if isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)
            continue
        return None
    try:
        encoded = canonical_json(finding)
    except (IncrementalContractError, RecursionError):
        return None
    return len(encoded) if len(encoded) <= MAX_FINDING_BYTES else None


def _finding_sizes(findings: list[Any]) -> list[int] | None:
    sizes = []
    for finding in findings:
        if not isinstance(finding, dict):
            return None
        size = _finding_size(finding)
        if size is None:
            return None
        sizes.append(size)
    return sizes


def _duplicate_findings(findings: list[Dict[str, Any]]) -> bool:
    """Detect repeated logical identities within one component result."""
    seen: set[bytes] = set()
    for finding in findings:
        identity = canonical_json(
            {
                "scanner": finding.get("scanner"),
                "rule_id": finding.get("rule_id") or finding.get("title"),
                "file": finding.get("file"),
                "line": finding.get("line", 1),
            }
        )
        if identity in seen:
            return True
        seen.add(identity)
    return False


# M066 D12: optional per-component numbers in the v1 envelope. Emitted only
# when the platform declares it accepts them, because older platforms check
# the envelope's keys exactly.
COMPONENT_METRICS_ENV = "SOURCEBASTION_COMPONENT_METRICS"
MAX_COMPONENT_SECONDS = 1800
MAX_PEAK_RSS_BYTES = 1 << 40
MEMORY_LABELS = ("measured", "partial", "unavailable")


def component_metrics_enabled() -> bool:
    return os.environ.get(COMPONENT_METRICS_ENV) == "1"


def _children_maxrss_bytes() -> int:
    """High-water RSS of the largest waited child process, in bytes.

    ``ru_maxrss`` is kibibytes on Linux and bytes on macOS. It is the largest
    single process, not the sum of a process tree, so it is labelled partial.
    """
    value = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return int(value) if sys.platform == "darwin" else int(value) * 1024


def _component_metric(elapsed: float, before: int | None, after: int | None) -> Dict[str, Any] | None:
    """One component's metric, or None when elapsed time is out of bounds.

    Peak memory is known only when this component ran alone (``before`` and
    ``after`` sampled around it) and raised the children's high-water mark.
    Anything else is ``unavailable``, never zero.
    """
    if not (isinstance(elapsed, float) and math.isfinite(elapsed) and 0 <= elapsed <= MAX_COMPONENT_SECONDS):
        return None
    metric: Dict[str, Any] = {"elapsed_seconds": round(elapsed, 3), "memory": "unavailable"}
    if before is not None and after is not None and before < after <= MAX_PEAK_RSS_BYTES:
        metric.update(peak_rss_bytes=after, memory="partial")
    return metric


def _validate_component_metrics(value: Any, plan: Dict[str, Any]) -> None:
    planned = {item["name"] for item in plan["components"]}
    if not isinstance(value, dict) or not set(value) <= planned:
        _result_invalid()
    for metric in value.values():
        if not isinstance(metric, dict) or not {"elapsed_seconds", "memory"} <= set(metric) <= {
                "elapsed_seconds", "memory", "peak_rss_bytes"}:
            _result_invalid()
        elapsed, memory, peak = metric["elapsed_seconds"], metric["memory"], metric.get("peak_rss_bytes")
        if (isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed)
                or not 0 <= elapsed <= MAX_COMPONENT_SECONDS or memory not in MEMORY_LABELS
                or (memory == "unavailable") != (peak is None)
                or (peak is not None and (type(peak) is not int or not 0 <= peak <= MAX_PEAK_RSS_BYTES))):
            _result_invalid()


def execute_scan_plan(
    source_path: str,
    plan: Dict[str, Any],
    scanner_image: str,
) -> Dict[str, Any]:
    """Execute one full-mode plan and return its bound result envelope."""
    plan = validate_scan_plan(plan)
    if plan.get("scanner", {}).get("image") != scanner_image:
        raise IncrementalContractError("scanner_image_mismatch")
    _validate_source_tree(source_path, plan["limits"]["max_source_bytes"])
    observed_head = _observed_head(source_path)
    if plan.get("source", {}).get("head_sha") != observed_head:
        raise IncrementalContractError("source_head_mismatch")

    manager = ExternalScannerManager(
        enabled_scanners=[COMPONENT_NAMES[item["name"]] for item in plan["components"]]
    )
    planned_names = {item["name"] for item in plan["components"]}
    kingfisher_rows = None
    if "kingfisher" in planned_names:
        digester = secret_match.ValueDigester()
        manager.scanners["kingfisher"] = KingfisherScanner(digester)
        if "gitleaks" in planned_names:
            manager.scanners["gitleaks"].value_digester = digester
    started_at = datetime.now(timezone.utc).replace(microsecond=0)
    started_monotonic = time.monotonic()
    component_results = []
    total_findings = 0
    finding_metadata_bytes = 0
    cancelled = False

    def runnable(component):
        if component["mode"] == "reuse":
            return False
        if component["mode"] != "partial":
            return True
        return component["name"] in _PARTIAL_COMPONENTS and bool(
            component["covered_paths"] or component["iac_units"]
        )

    metrics: Dict[str, Any] = {}
    serial = manager.max_workers <= 1

    def run_component(component):
        name, mode = component["name"], component["mode"]
        scanner = manager.scanners[COMPONENT_NAMES[name]]
        component_started = time.perf_counter()  # monotonic; the deadline keeps time.monotonic
        rss_before = _children_maxrss_bytes() if serial else None
        try:
            return _run_component(component, name, mode, scanner)
        finally:
            metric = _component_metric(time.perf_counter() - component_started, rss_before,
                                       _children_maxrss_bytes() if serial else None)
            if metric is not None:
                metrics[name] = metric

    def _run_component(component, name, mode, scanner):
        scanner.set_execution_deadline(
            started_monotonic + plan["limits"]["max_execution_seconds"]
        )
        if mode == "partial" and name == "kics":
            findings = scanner.scan_units(source_path, component["iac_units"])
        elif mode == "partial":
            findings = scanner.scan_paths(source_path, component["covered_paths"])
        elif name in ("gitleaks", "kingfisher"):
            findings = scanner.scan_current_tree(source_path)
        else:
            findings = scanner.scan(source_path)
        return findings, time.monotonic()

    # Tools run concurrently; findings validation and aggregate limits retain
    # plan order. All tools share the same bounded plan deadline.
    with ExitStack() as stack:
        pool = None
        futures = {}
        if manager.max_workers > 1:
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=manager.max_workers))
            for component in plan["components"]:
                if runnable(component):
                    futures[component["name"]] = pool.submit(run_component, component)
        for component in plan["components"]:
            name = component["name"]
            mode = component["mode"]
            if cancelled:
                findings = []
                status = "failed"
                diagnostic_code = "cancelled"
            elif mode == "reuse":
                findings = []
                status = "not_run"
                diagnostic_code = "component_unchanged"
            elif (
                mode == "partial"
                and name in _PARTIAL_COMPONENTS
                and not component["covered_paths"]
                and not component["iac_units"]
            ):
                findings = []
                status = "complete"
                diagnostic_code = None
            elif mode == "partial" and name not in _PARTIAL_COMPONENTS:
                findings = []
                status = "not_run"
                diagnostic_code = "unsupported_mode"
            else:
                try:
                    if pool is None:
                        findings, finished_monotonic = run_component(component)
                    else:
                        findings, finished_monotonic = futures[name].result()
                    if (
                        finished_monotonic - started_monotonic
                        > plan["limits"]["max_execution_seconds"]
                    ):
                        findings = []
                        status = "failed"
                        diagnostic_code = "execution_limit_exceeded"
                        cancelled = True
                    elif name == "kingfisher" and isinstance(findings, list):
                        # Rows, not findings: they become findings, or
                        # confirmations of Gitleaks', once every component ends.
                        kingfisher_rows, findings = findings, []
                        status = "complete"
                        diagnostic_code = None
                    elif not isinstance(findings, list):
                        findings = []
                        status = "failed"
                        diagnostic_code = "invalid_output"
                    elif (finding_sizes := _finding_sizes(findings)) is None:
                        findings = []
                        status = "failed"
                        diagnostic_code = "metadata_limit_exceeded"
                    elif any(
                        finding.get("scanner") not in _FINDING_SCANNERS[name]
                        for finding in findings
                    ):
                        findings = []
                        status = "failed"
                        diagnostic_code = "finding_ownership_mismatch"
                    elif mode == "partial" and any(
                        not _finding_in_component_scope(finding, component)
                        for finding in findings
                    ):
                        findings = []
                        status = "failed"
                        diagnostic_code = "finding_scope_mismatch"
                    elif _duplicate_findings(findings):
                        findings = []
                        status = "failed"
                        diagnostic_code = "duplicate_finding"
                    elif total_findings + len(findings) > plan["limits"]["max_findings"]:
                        findings = []
                        status = "failed"
                        diagnostic_code = "findings_limit_exceeded"
                    elif (
                        finding_metadata_bytes + sum(finding_sizes)
                        > MAX_FINDINGS_METADATA_BYTES
                    ):
                        findings = []
                        status = "failed"
                        diagnostic_code = "metadata_limit_exceeded"
                    else:
                        total_findings += len(findings)
                        finding_metadata_bytes += sum(finding_sizes)
                        status = "complete"
                        diagnostic_code = None
                except KeyboardInterrupt:
                    cancelled = True
                    findings = []
                    status = "failed"
                    diagnostic_code = "cancelled"
                except ScannerExecutionError as exc:
                    findings = []
                    status = "failed"
                    diagnostic_code = exc.code
                except Exception:
                    findings = []
                    status = "failed"
                    diagnostic_code = "execution_failed"
            if cancelled:
                for future in futures.values():
                    future.cancel()
            component_results.append(
                {
                    "name": name,
                    "status": status,
                    "compatibility_key": component["compatibility_key"],
                    "covered_paths": component["covered_paths"],
                    "deleted_paths": component["deleted_paths"],
                    "iac_units": component["iac_units"],
                    "findings": findings,
                    "diagnostic_code": diagnostic_code,
                }
            )

    if kingfisher_rows is not None:
        total_findings, finding_metadata_bytes = _apply_secret_match(
            component_results, plan, kingfisher_rows, manager.scanners.get("gitleaks"),
            total_findings, finding_metadata_bytes)

    body = {
        "schema_version": RESULT_VERSION,
        "observed_head_sha": observed_head,
        "plan_digest": plan["plan_digest"],
        "scanner_image": scanner_image,
        "started_at": started_at.isoformat().replace("+00:00", "Z"),
        "finished_at": (
            datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "components": component_results,
    }
    if "kingfisher" in planned_names:
        versions = {
            name: manager.scanners[COMPONENT_NAMES[name]].version
            for name in ("gitleaks", "kingfisher")
            if name in planned_names and getattr(manager.scanners[COMPONENT_NAMES[name]], "version", None)
        }
        body["detector_versions"] = {
            name: value for name, value in versions.items() if _VERSION_VALUE.fullmatch(value)
        }
    if component_metrics_enabled() and metrics:
        body["component_metrics"] = {
            item["name"]: metrics[item["name"]] for item in plan["components"] if item["name"] in metrics
        }
    return validate_result_envelope(
        {**body, "result_digest": _sha256(body)},
        plan,
    )


def _apply_secret_match(results, plan, rows, gitleaks_scanner, total_findings, metadata_bytes):
    """Match Kingfisher's rows with Gitleaks' findings from the same scan (M068 S02).

    Runs after every component has ended, in plan order, so completion order
    can't change the result. Gitleaks' findings change only by gaining their
    detector sources, and only when the match can be made. Otherwise Kingfisher
    alone fails, and Gitleaks' result is untouched.
    """
    by_name = {result["name"]: result for result in results}
    planned = {component["name"]: component for component in plan["components"]}
    kingfisher, gitleaks = by_name["kingfisher"], by_name.get("gitleaks")
    if kingfisher["status"] != "complete":
        return total_findings, metadata_bytes

    def unavailable(code):
        kingfisher.update(status="failed", diagnostic_code=code, findings=[])
        return total_findings, metadata_bytes

    digests = getattr(gitleaks_scanner, "value_digests", None)
    if (gitleaks is None or gitleaks["status"] != "complete" or digests is None
            or len(digests) != len(gitleaks["findings"])
            or planned["gitleaks"]["mode"] != planned["kingfisher"]["mode"]
            or planned["gitleaks"]["covered_paths"] != planned["kingfisher"]["covered_paths"]):
        return unavailable("comparison_unavailable")
    annotated, only = secret_match.match(gitleaks["findings"], digests, rows)
    before, after, added = (_finding_sizes(gitleaks["findings"]), _finding_sizes(annotated),
                            _finding_sizes(only))
    if before is None or after is None or added is None:
        return unavailable("metadata_limit_exceeded")
    if planned["kingfisher"]["mode"] == "partial" and any(
            not _finding_in_component_scope(finding, planned["kingfisher"]) for finding in only):
        return unavailable("finding_scope_mismatch")
    if _duplicate_findings(only):
        return unavailable("duplicate_finding")
    if total_findings + len(only) > plan["limits"]["max_findings"]:
        return unavailable("findings_limit_exceeded")
    metadata = metadata_bytes - sum(before) + sum(after) + sum(added)
    if metadata > MAX_FINDINGS_METADATA_BYTES:
        return unavailable("metadata_limit_exceeded")
    gitleaks["findings"], kingfisher["findings"] = annotated, only
    return total_findings + len(only), metadata


def _result_invalid() -> None:
    raise IncrementalContractError("result_envelope_invalid")


def _parse_result_time(value: Any) -> datetime:
    if not isinstance(value, str):
        _result_invalid()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _result_invalid()
    if parsed.tzinfo is None:
        _result_invalid()
    return parsed.astimezone(timezone.utc)


def validate_result_envelope(
    envelope: Dict[str, Any],
    plan: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate a scanner result and bind it to the exact accepted plan."""
    if not isinstance(envelope, dict):
        _result_invalid()
    try:
        if len(canonical_json(envelope)) > MAX_RESULT_BYTES:
            _result_invalid()
    except (IncrementalContractError, RecursionError):
        _result_invalid()
    result = _exact_dict(
        envelope,
        {
            "schema_version",
            "observed_head_sha",
            "plan_digest",
            "scanner_image",
            "started_at",
            "finished_at",
            "components",
            "result_digest",
        }
        | ({"component_metrics"} if isinstance(envelope, dict) and "component_metrics" in envelope else set())
        | ({"detector_versions"} if isinstance(envelope, dict) and "detector_versions" in envelope else set()),
        "result_envelope_invalid",
    )
    if result["schema_version"] != RESULT_VERSION:
        raise IncrementalContractError("result_version_unsupported")
    plan = validate_scan_plan(plan)
    if "component_metrics" in result:
        _validate_component_metrics(result["component_metrics"], plan)
    planned_names = {component["name"] for component in plan["components"]}
    if "detector_versions" in result:
        versions = result["detector_versions"]
        if ("kingfisher" not in planned_names or not isinstance(versions, dict)
                or not set(versions) <= planned_names & {"gitleaks", "kingfisher"}
                or any(not isinstance(value, str) or not _VERSION_VALUE.fullmatch(value)
                       for value in versions.values())):
            _result_invalid()
    if (
        result["observed_head_sha"] != plan["source"]["head_sha"]
        or result["plan_digest"] != plan["plan_digest"]
        or result["scanner_image"] != plan["scanner"]["image"]
    ):
        raise IncrementalContractError("result_binding_mismatch")
    if (
        not isinstance(result["observed_head_sha"], str)
        or _GIT_OID.fullmatch(result["observed_head_sha"]) is None
        or not isinstance(result["plan_digest"], str)
        or _DIGEST.fullmatch(result["plan_digest"]) is None
        or not isinstance(result["scanner_image"], str)
        or _IMAGE.fullmatch(result["scanner_image"]) is None
    ):
        _result_invalid()
    started = _parse_result_time(result["started_at"])
    finished = _parse_result_time(result["finished_at"])
    if finished < started:
        _result_invalid()

    components = result["components"]
    if not isinstance(components, list) or len(components) != len(plan["components"]):
        _result_invalid()
    finding_count = 0
    finding_metadata_bytes = 0
    for component, planned in zip(components, plan["components"]):
        component = _exact_dict(
            component,
            {
                "name",
                "status",
                "compatibility_key",
                "covered_paths",
                "deleted_paths",
                "iac_units",
                "findings",
                "diagnostic_code",
            },
            "result_envelope_invalid",
        )
        status = component["status"]
        if (
            component["name"] != planned["name"]
            or component["compatibility_key"] != planned["compatibility_key"]
            or component["covered_paths"] != planned["covered_paths"]
            or component["deleted_paths"] != planned["deleted_paths"]
            or component["iac_units"] != planned["iac_units"]
            or status not in _RESULT_STATUSES
            or (status == "complete" and component["diagnostic_code"] is not None)
            or (
                status != "complete"
                and component["diagnostic_code"] not in _DIAGNOSTIC_CODES
            )
            or not isinstance(component["findings"], list)
            or (status != "complete" and component["findings"])
            or (
                planned["mode"] == "reuse"
                and (
                    status != "not_run"
                    or component["diagnostic_code"] != "component_unchanged"
                )
            )
            or (
                planned["mode"] != "reuse"
                and status == "not_run"
                and component["diagnostic_code"] != "unsupported_mode"
            )
        ):
            _result_invalid()
        finding_sizes = _finding_sizes(component["findings"])
        if finding_sizes is None or any(
            finding.get("scanner") not in _FINDING_SCANNERS[component["name"]]
            for finding in component["findings"]
        ):
            _result_invalid()
        if _duplicate_findings(component["findings"]):
            _result_invalid()
        if planned["mode"] == "partial" and any(
            not _finding_in_component_scope(finding, planned)
            for finding in component["findings"]
        ):
            _result_invalid()
        finding_count += len(component["findings"])
        finding_metadata_bytes += sum(finding_sizes)
    if finding_count > plan["limits"]["max_findings"]:
        _result_invalid()
    if finding_metadata_bytes > MAX_FINDINGS_METADATA_BYTES:
        _result_invalid()

    supplied_digest = result["result_digest"]
    body = {key: value for key, value in result.items() if key != "result_digest"}
    if (
        not isinstance(supplied_digest, str)
        or _DIGEST.fullmatch(supplied_digest) is None
        or not hmac.compare_digest(supplied_digest, _sha256(body))
    ):
        raise IncrementalContractError("result_digest_mismatch")
    return json.loads(canonical_json(result).decode("utf-8"))


def write_result_envelope(path: str, envelope: Dict[str, Any]) -> None:
    """Atomically write the canonical result envelope."""
    target = Path(path)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(canonical_json(envelope))
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, target)
    except OSError as exc:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except OSError:
                pass
        raise IncrementalContractError("result_write_failed") from exc
