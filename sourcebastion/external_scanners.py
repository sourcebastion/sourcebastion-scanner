"""Wrappers for external open-source security scanners"""

import subprocess
import csv
import glob
import io
import json
import logging
import tempfile
import shutil
import os
import re
import sys
import time
import yaml
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List, Dict, Any, Iterator, Optional, Tuple
from abc import ABC, abstractmethod
from sourcebastion import source_profile
from sourcebastion.schema import compute_finding_id
from sourcebastion.secret_match import parse_kingfisher

logger = logging.getLogger(__name__)
MAX_SCANNER_CONCURRENCY = 10
KICS_QUERY_TIMEOUT_SECONDS = 300
# Bound command arguments independently of the operating system's exec limit.
OPENGREP_MAX_INCLUDE_BYTES = 48 * 1024
OPENGREP_LITERAL_PREFIX = re.compile(r"[A-Za-z0-9_./+ -]+")


def _semgrep_source_languages(path: str) -> tuple[bool, bool]:
    """Find the custom rule-pack languages in one pass over source names."""
    root = Path(path)
    names = (
        iter((root.name,)) if root.is_file()
        else (name for _, _, files in os.walk(root) for name in files)
    )
    table = source_profile.load_table()
    has_php = has_js = False
    for name in names:
        language = source_profile.language(name, table)
        has_php = has_php or language == "php"
        has_js = has_js or language in ("javascript", "typescript")
        if has_php and has_js:
            break
    return has_php, has_js


def _semgrep_resource_flags() -> list[str]:
    """Bound the engine's parallelism by the execution environment."""
    cgroup = Path("/sys/fs/cgroup")
    memory_limits = []
    for path in (cgroup / "memory.max", cgroup / "memory" / "memory.limit_in_bytes"):
        try:
            limit = int(path.read_text(encoding="ascii"))
        except (OSError, ValueError):
            continue
        if limit > 0:
            memory_limits.append(limit)
    try:
        physical_memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, OSError, ValueError):
        physical_memory = 0
    if physical_memory > 0:
        memory_limits.append(physical_memory)
    # Use the small-runner budget if no limit is available to Python.
    available_mib = min(memory_limits, default=1024**3) // 1024**2

    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    try:
        quota, period = (cgroup / "cpu.max").read_text(encoding="ascii").split()
        cpus = min(cpus, max(1, int(quota) // int(period)))
    except (OSError, ValueError, ZeroDivisionError):
        pass

    # Leave memory for the engine, result conversion and concurrent scanners.
    # Semgrep's per-rule/file limit is separate from the container's hard cap.
    jobs = max(1, min(2, cpus, available_mib // 4096))
    rule_memory_mib = max(1, min(512, available_mib // (4 * jobs)))
    return [f"--jobs={jobs}", f"--max-memory={rule_memory_mib}", "--max-target-bytes=1000000"]


def _semgrep_profile_excludes() -> list[str]:
    """Translate the profiler's vendored and generated classes into globs."""
    patterns = []
    table = source_profile.load_table()
    for path_class in ("vendored", "generated"):
        rules = table.classes[path_class]
        for directory in rules.get("directories", ()):
            # Directory classification is case-insensitive; file names below
            # follow the profiler's case-sensitive suffix and prefix rules.
            glob = "".join(
                f"[{letter.lower()}{letter.upper()}]" if letter.isalpha() else letter
                for letter in directory
            )
            patterns.append(glob + "/")
        patterns.extend(f"*{suffix}" for suffix in rules.get("name_suffixes", ()))
        patterns.extend(f"{prefix}*" for prefix in rules.get("name_prefixes", ()))
    return [f"--exclude={pattern}" for pattern in patterns]


def _kics_profile_excludes(path: str) -> list[list[str]]:
    """Discover exclusions once; passing recursive globs makes KICS rewalk the tree."""
    table = source_profile.load_table()
    classes = [table.classes[name] for name in ("vendored", "generated")]
    excluded_dirs = {name.lower() for rules in classes for name in rules.get("directories", ())}
    prefixes = tuple(name for rules in classes for name in rules.get("name_prefixes", ()))
    suffixes = tuple(name for rules in classes for name in rules.get("name_suffixes", ()))
    total_limit = 256 * 1024
    try:
        argument_limit = os.sysconf("SC_ARG_MAX")
        if argument_limit > 0:
            environment_bytes = sum(len(os.fsencode(key)) + len(os.fsencode(value)) + 10
                                    for key, value in os.environ.items())
            # Leave space for the terminators, other arguments and pointers.
            total_limit = min(total_limit, argument_limit - environment_bytes - 4096)
    except (AttributeError, OSError, ValueError):
        pass
    chunks: list[list[str]] = [[]]
    chunk_bytes = total_bytes = 0
    for directory, dirs, files in os.walk(Path(path).absolute()):
        removed = [name for name in dirs if name.lower() in excluded_dirs]
        dirs[:] = [name for name in dirs if name != ".git" and name not in removed]
        removed.extend(name for name in files if name.startswith(prefixes) or name.endswith(suffixes))
        for name in removed:
            target = Path(directory) / name
            if target.is_symlink():
                continue
            value = str(target)
            if any(marker in value for marker in "*?["):
                value = glob.escape(value.replace("\\", "\\\\"))
            # Include CSV quoting and separators in the byte budget. Split
            # before reaching the kernel's bound on a single argument.
            value_bytes = len(os.fsencode(value)) + value.count('"') + 3
            total_bytes += value_bytes
            if value_bytes > 64 * 1024 or total_bytes > total_limit:
                logger.warning("KICS profile exclusions exceeded the argument limit; scanning all paths")
                return []
            if chunk_bytes + value_bytes > 64 * 1024:
                chunks.append([])
                chunk_bytes = 0
            chunks[-1].append(value)
            chunk_bytes += value_bytes
    return chunks if chunks[0] else []


def configured_scanner_concurrency() -> int:
    """One per-source tool limit shared by local and container orchestration."""
    raw = os.environ.get("SOURCEBASTION_MAX_CONCURRENT_SCANNERS")
    if raw is None:
        raw = os.environ.get("SOURCEBASTION_SCANNER_WORKERS")
        if raw is not None:
            logger.warning("SOURCEBASTION_SCANNER_WORKERS is deprecated; use "
                           "SOURCEBASTION_MAX_CONCURRENT_SCANNERS")
        else:
            raw = str(MAX_SCANNER_CONCURRENCY)
    if (not raw.isascii() or not raw.isdecimal()
            or not 1 <= int(raw) <= MAX_SCANNER_CONCURRENCY):
        raise ValueError("SOURCEBASTION_MAX_CONCURRENT_SCANNERS must be between 1 and 10")
    return int(raw)


@contextmanager
def _scoped_source_tree(source_root: str, covered_paths: List[str]) -> Iterator[Path]:
    """Copy complete planned files into an isolated tree with stable paths."""
    root = Path(source_root).resolve()
    with tempfile.TemporaryDirectory(prefix="ez-appsec-scope-") as temporary:
        scoped_root = Path(temporary)
        for relative_path in covered_paths:
            relative = Path(relative_path)
            source = root / relative
            try:
                resolved = source.resolve(strict=True)
                resolved.relative_to(root)
            except (OSError, ValueError) as exc:
                raise ValueError("planned source path is unavailable") from exc
            if source.is_symlink() or not resolved.is_file():
                raise ValueError("planned source path is unavailable")
            destination = scoped_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(resolved, destination)
        yield scoped_root


def _scoped_result_path(value: Any, scoped_root: Path) -> str:
    """Convert a scanner's staged path back to its repository-relative path."""
    if not isinstance(value, str) or not value:
        raise ValueError("scanner returned an invalid scoped path")
    candidate = Path(value)
    try:
        if candidate.is_absolute():
            candidate = candidate.relative_to(scoped_root)
    except ValueError as exc:
        raise ValueError("scanner returned a path outside its scope") from exc
    normalized = candidate.as_posix()
    if normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or normalized.startswith("/") or ".." in candidate.parts:
        raise ValueError("scanner returned an invalid scoped path")
    return normalized


def _path_in_units(path: str, units: List[str]) -> bool:
    """Return whether a repository-relative path belongs to a planned IaC unit."""
    return any(
        unit == "." or path == unit or path.startswith(f"{unit}/")
        for unit in units
    )


def _validate_local_module_reference(
    owner: Path, value: Any, resolved_root: Path, units: List[str]
) -> None:
    """Require a local module source to resolve inside a planned unit."""
    if not isinstance(value, str):
        raise ValueError("IaC scope cannot be resolved")
    if not value.startswith(("./", "../")):
        return
    referenced = (owner.parent / value).resolve()
    try:
        relative = referenced.relative_to(resolved_root).as_posix()
    except ValueError as exc:
        raise ValueError("IaC scope cannot be resolved") from exc
    if not referenced.is_dir() or not _path_in_units(relative, units):
        raise ValueError("IaC scope cannot be resolved")


def _validate_local_terraform_references(scoped_root: Path, units: List[str]) -> None:
    """Reject local Terraform modules outside the complete planned unit set."""
    resolved_root = scoped_root.resolve()
    module_blocks = re.compile(r'\bmodule\s+"[^"]+"\s*\{(?P<body>.*?)\}', re.DOTALL)
    source_value = re.compile(r'\bsource\s*=\s*(?P<value>"[^"]*"|[^\s}]+)')
    for terraform_file in scoped_root.rglob("*.tf"):
        try:
            content = terraform_file.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError("IaC scope cannot be resolved") from exc
        blocks = list(module_blocks.finditer(content))
        for block in blocks:
            source = source_value.search(block.group("body"))
            if source is None or not source.group("value").startswith('"'):
                raise ValueError("IaC scope cannot be resolved")
            _validate_local_module_reference(
                terraform_file,
                source.group("value")[1:-1],
                resolved_root,
                units,
            )
        unmatched = module_blocks.sub("", content)
        if re.search(r'\bmodule\b', unmatched):
            raise ValueError("IaC scope cannot be resolved")
    for terraform_json in scoped_root.rglob("*.tf.json"):
        try:
            body = json.loads(terraform_json.read_text(encoding="utf-8"))
            modules = body.get("module", {})
        except (AttributeError, OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("IaC scope cannot be resolved") from exc
        if not isinstance(modules, dict):
            raise ValueError("IaC scope cannot be resolved")
        for module in modules.values():
            if not isinstance(module, dict) or "source" not in module:
                raise ValueError("IaC scope cannot be resolved")
            _validate_local_module_reference(
                terraform_json,
                module["source"],
                resolved_root,
                units,
            )


def _kustomize_reference_values(body: Dict[str, Any]) -> Iterator[Any]:
    """Yield file and directory references that affect a Kustomize unit."""
    for key in (
        "resources",
        "bases",
        "components",
        "patchesStrategicMerge",
        "configurations",
        "crds",
        "generators",
        "transformers",
        "validators",
    ):
        values = body.get(key, [])
        if not isinstance(values, list):
            raise ValueError("IaC scope cannot be resolved")
        yield from values
    patches = body.get("patches", [])
    if not isinstance(patches, list):
        raise ValueError("IaC scope cannot be resolved")
    for patch in patches:
        if isinstance(patch, str):
            yield patch
        elif isinstance(patch, dict) and "path" in patch:
            yield patch["path"]
    for key in ("configMapGenerator", "secretGenerator"):
        generators = body.get(key, [])
        if not isinstance(generators, list):
            raise ValueError("IaC scope cannot be resolved")
        for generator in generators:
            if not isinstance(generator, dict):
                raise ValueError("IaC scope cannot be resolved")
            for source_key in ("files", "envs"):
                values = generator.get(source_key, [])
                if not isinstance(values, list):
                    raise ValueError("IaC scope cannot be resolved")
                for value in values:
                    if isinstance(value, str) and "=" in value:
                        value = value.split("=", 1)[1]
                    yield value


def _validate_kustomize_references(scoped_root: Path, units: List[str]) -> None:
    """Require every Kustomize input to be present in the planned unit set."""
    resolved_root = scoped_root.resolve()
    candidates = {
        *scoped_root.rglob("kustomization.yaml"),
        *scoped_root.rglob("kustomization.yml"),
        *scoped_root.rglob("Kustomization"),
    }
    for manifest in candidates:
        try:
            body = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError("IaC scope cannot be resolved") from exc
        if not isinstance(body, dict):
            raise ValueError("IaC scope cannot be resolved")
        for value in _kustomize_reference_values(body):
            if not isinstance(value, str) or "://" in value:
                raise ValueError("IaC scope cannot be resolved")
            referenced = (manifest.parent / value).resolve()
            try:
                relative = referenced.relative_to(resolved_root).as_posix()
            except ValueError as exc:
                raise ValueError("IaC scope cannot be resolved") from exc
            if not referenced.exists() or not _path_in_units(relative, units):
                raise ValueError("IaC scope cannot be resolved")


@contextmanager
def _scoped_iac_tree(source_root: str, units: List[str]) -> Iterator[Path]:
    """Copy complete planned IaC files or directories into an isolated tree."""
    root = Path(source_root).resolve()
    with tempfile.TemporaryDirectory(prefix="ez-appsec-iac-") as temporary:
        scoped_root = Path(temporary)
        copied: set[str] = set()
        for unit in units:
            relative = Path(unit)
            if (
                unit != "."
                and (relative.is_absolute() or ".." in relative.parts or relative.as_posix() != unit)
            ):
                raise ValueError("IaC scope cannot be resolved")
            source = root if unit == "." else root / relative
            try:
                resolved = source.resolve(strict=True)
                resolved.relative_to(root)
            except (OSError, ValueError) as exc:
                raise ValueError("IaC scope cannot be resolved") from exc
            if source.is_symlink():
                raise ValueError("IaC scope cannot be resolved")
            candidates = [resolved] if resolved.is_file() else resolved.rglob("*")
            for candidate in candidates:
                if ".git" in candidate.relative_to(root).parts:
                    continue
                if candidate.is_symlink():
                    raise ValueError("IaC scope cannot be resolved")
                if candidate.is_dir():
                    continue
                if not candidate.is_file():
                    raise ValueError("IaC scope cannot be resolved")
                repository_path = candidate.relative_to(root).as_posix()
                if repository_path in copied:
                    continue
                copied.add(repository_path)
                destination = scoped_root / repository_path
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(candidate, destination)
        _validate_local_terraform_references(scoped_root, units)
        _validate_kustomize_references(scoped_root, units)
        yield scoped_root


# Per-component budgets, resolved at run time. `scan` bounds the component's
# own analysis; `setup` bounds work done before it that is not analysis.
#
# KICS is 600 rather than the 120 it shipped with: `kics scan -p .` runs with
# no path exclusions, so its cost tracks repository size, and 120 stopped being
# enough on an ordinary repository. Raising it is a stopgap -- bounding the work
# is the actual fix (#52) -- but a stopgap that can be changed without building
# an image is worth having.
#
# grype's `setup` covers a vulnerability-database refresh, whose cost tracks
# network throughput rather than the repository. 120 demonstrably failed on a
# cold container. The better answer is not to fetch it during a scan at all
# (#54); until then this is at least tunable.
DEFAULT_COMPONENT_TIMEOUTS = {
    "gitleaks": {"scan": 60},
    "betterleaks": {"scan": 60},
    # M068 S02: Kingfisher's median was 1.14x Gitleaks' on the S01 sample.
    "kingfisher": {"scan": 120},
    "semgrep": {"scan": 900},
    "kics": {"scan": 600},
    "grype": {"scan": 300, "setup": 300},
}

# A tool that cannot answer `--version` inside this is broken, not slow, so the
# ceiling only goes down: SOURCEBASTION_PROBE_TIMEOUT_SECONDS (1-30) lets a
# controlled diagnostic force a probe timeout (M066 S01/T05).
PROBE_TIMEOUT_SECONDS = 30
PROBE_TIMEOUT_VARIABLE = "SOURCEBASTION_PROBE_TIMEOUT_SECONDS"


_VERSION = re.compile(r"v?(\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,40})")


def _tool_version(output: Any) -> Optional[str]:
    """The first version number a tool prints, without any other output."""
    found = _VERSION.search(output) if isinstance(output, str) else None
    return found.group(1) if found else None


def probe_timeout_seconds() -> int:
    raw = os.environ.get(PROBE_TIMEOUT_VARIABLE)
    if raw is None:
        return PROBE_TIMEOUT_SECONDS
    if not raw.isdigit() or not 1 <= int(raw) <= PROBE_TIMEOUT_SECONDS:
        raise ValueError(f"{PROBE_TIMEOUT_VARIABLE} must be an integer between 1 and {PROBE_TIMEOUT_SECONDS}")
    return int(raw)


class ScannerExecutionError(RuntimeError):
    """A bounded, non-sensitive failure for one enabled scanner component."""

    VALID_CODES = frozenset(
        {
            "not_installed",
            # The execution deadline ran out before the tool could run.
            "timeout",
            # M066 D11: the `--version` probe, or the scan itself, ran past its
            # ceiling. Distinct so a probe under contention is not mistaken for
            # a slow scan. The platform accepts both in scan-result v1.
            "probe_timeout",
            "scan_timeout",
            "execution_failed",
            "output_missing",
            "invalid_output",
            "scope_unresolved",
        }
    )

    def __init__(self, scanner: str, code: str):
        if code not in self.VALID_CODES:
            raise ValueError(f"unknown scanner failure code: {code}")
        self.scanner = scanner
        self.code = code
        super().__init__(f"{scanner} scanner failed ({code})")


class ScannerWrapper(ABC):
    """Base class for external scanner wrappers"""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.name = getattr(self, "component_name", self.__class__.__name__.lower())
        self._execution_deadline: Optional[float] = None
        self._configured: dict = {}
        self.scan_coverage: Optional[dict[str, int]] = None

    def configure_timeouts(self, settings) -> None:
        """Apply per-scanner configuration for this component, if any."""
        for kind in ("scan", "setup"):
            value = getattr(settings, "timeout" if kind == "scan" else "setup_timeout", None)
            if value is not None:
                self._configured[kind] = int(value)

    def _budget(self, kind: str) -> float:
        """The configured, environment-set, or default ceiling for *kind*.

        Precedence is narrowest last: the component default, then the
        environment so a hosted deployment can retune without building an
        image, then the repository's own configuration.
        """
        import os as _os

        # Imported lazily so loading the scanner wrappers never loads, or
        # cycles through, configuration.
        from sourcebastion.config import MAX_SCANNER_TIMEOUT_SECONDS

        default = DEFAULT_COMPONENT_TIMEOUTS.get(self.name, {}).get(kind)
        if default is None:
            raise ValueError(f"no {kind} budget defined for {self.name}")
        variable = f"SOURCEBASTION_{kind.upper()}_TIMEOUT_{self.name.upper().replace('-', '_')}"
        raw = _os.environ.get(variable)
        if raw is not None:
            # Rejected rather than defaulted: an operator who set this believes
            # it took effect, and a silently ignored value is worse than a
            # refusal that names the variable.
            if not raw.isdigit() or not 1 <= int(raw) <= MAX_SCANNER_TIMEOUT_SECONDS:
                raise ValueError(
                    f"{variable} must be an integer between 1 and {MAX_SCANNER_TIMEOUT_SECONDS}"
                )
            default = int(raw)
        return self._timeout(self._configured.get(kind, default))

    def set_execution_deadline(self, deadline: float) -> None:
        """Limit subsequent tool calls to an absolute monotonic deadline."""
        self._execution_deadline = deadline

    def _timeout(self, scanner_ceiling: float) -> float:
        """Return the smaller scanner timeout and remaining contract budget."""
        if self._execution_deadline is None:
            return scanner_ceiling
        remaining = self._execution_deadline - time.monotonic()
        if remaining <= 0:
            self._fail("timeout")
        return min(scanner_ceiling, remaining)

    def installed(self) -> bool:
        """Probe once per run; later checks reuse the answer (M066 S01/T05).

        ``ExternalScannerManager`` probes every enabled tool before its pool starts,
        so the `--version` probes no longer compete with running scans.
        """
        cached = getattr(self, "_installed", None)
        if cached is None:
            cached = self._installed = bool(self.is_installed())
        return cached

    def _fail(self, code: str) -> None:
        """Raise a stable failure without including command output or source data."""
        raise ScannerExecutionError(self.name, code)

    @abstractmethod
    def is_installed(self) -> bool:
        """Check if scanner is installed"""
        pass

    @abstractmethod
    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run scan and return normalized results"""
        pass

    @abstractmethod
    def scan_with_raw_output(self, path: str) -> Tuple[List[Dict[str, Any]], str]:
        """Run scan and return both normalized results and raw output file path"""
        pass

    @abstractmethod
    def install_command(self) -> str:
        """Return installation command"""
        pass

    def _add_v2_fields(self, finding: Dict[str, Any], category: str) -> Dict[str, Any]:
        """
        Inject v2 fields into a finding dict.
        Computes finding_id from rule_id, file, and line.
        Adds category (scanner-specific) and schema_version.
        """
        rule_id = finding.get("rule_id") or finding.get("title") or "unknown"
        file_path = finding.get("file", "unknown")
        line = finding.get("line", 1)

        finding["finding_id"] = compute_finding_id(rule_id, file_path, line)
        finding["category"] = category
        finding["schema_version"] = "2"
        return finding

    def _add_ai_remediation_fields(
        self,
        finding: Dict[str, Any],
        source: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Default remediation enrichment: no-op. Scanners override this when
        their raw output exposes fix/remediation signal (e.g. grype fix versions,
        semgrep autofix, kics remediation).
        """
        return finding


class GitleaksScanner(ScannerWrapper):
    """Wrapper for gitleaks secrets detection"""

    component_name = "gitleaks"
    _hosted_volume = False

    @property
    def executable(self):
        # The adapter selects both the engine and its identity. A caller
        # cannot substitute a different executable after the version probe.
        if self._hosted_volume and self.component_name == "gitleaks":
            return "/opt/scanners/gitleaks/usr/bin/gitleaks"
        return self.component_name

    def use_hosted_volume(self) -> None:
        """Trusted controller only, before probing. Never search PATH on failure."""
        if getattr(self, "_installed", None) is not None:
            raise ValueError("Gitleaks already probed")
        self._hosted_volume = True
    # Trusted in-process consumers can observe redacted current-tree matches
    # while the corresponding read-only source snapshot is still available.
    redacted_report_observer = None
    # Set for one hosted scan whose plan includes Kingfisher (M068 D13). Each
    # current-tree finding then gets its value's digest, in finding order, in
    # value_digests, or None for all of them when the values can't be read.
    value_digester = None
    value_digests: Optional[List[Optional[bytes]]] = None
    version: Optional[str] = None

    def _add_ai_remediation_fields(
        self,
        finding: Dict[str, Any],
        source: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Secrets always need rotation + scrubbing; populate fix metadata."""
        src = source or {}
        rule_id = src.get("RuleID") or finding.get("rule_id") or "secret"
        finding["fix_type"] = "code_change"
        finding["fix_complexity"] = "moderate"
        finding["effort_mins"] = 30
        finding["affected_symbol"] = rule_id
        finding["ai_context"] = {
            "secret_kind": rule_id,
            "remediation_steps": [
                "rotate the exposed secret immediately",
                "remove the secret from the working tree and rewrite history",
                "store the new secret in a secrets manager",
            ],
        }
        return finding

    def is_installed(self) -> bool:
        """Check if gitleaks is installed"""
        try:
            result = subprocess.run(
                [self.executable, "version"],
                capture_output=True,
                check=True,
                text=True,
                timeout=self._timeout(probe_timeout_seconds()),
            )
            self.version = _tool_version(result.stdout)
            return True
        except subprocess.TimeoutExpired:
            self._fail("probe_timeout")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def install_command(self) -> str:
        """Return installation command"""
        return "brew install gitleaks  # or: go install github.com/gitleaks/gitleaks/v8@latest"

    def _digest_values(self, path, config_path, ignore_path, observed) -> Optional[List[Optional[bytes]]]:
        """Digest each finding's value from a second, unredacted run (M068 D13).

        The unredacted report is written to a private directory that is removed
        before this returns, and only digests are kept. A finding the second run
        doesn't reproduce at exactly one location gets no digest, so it can't
        match. Any failure here returns None: it can only make Kingfisher's
        comparison unavailable, never change Gitleaks' own findings.
        """
        try:
            with tempfile.TemporaryDirectory(prefix="sourcebastion-values-") as private:
                report = os.path.join(private, "gitleaks.json")
                command = [self.executable, "dir", path, "--report-path", report, "--report-format", "json"]
                if config_path is not None:
                    command.extend(["--config", config_path])
                if ignore_path is not None:
                    command.extend(["--gitleaks-ignore-path", ignore_path])
                result = subprocess.run(command, capture_output=True, text=True, timeout=self._budget("scan"))
                if result.returncode not in (0, 1):
                    return None
                with open(report, encoding="utf-8") as handle:
                    encoded = handle.read()
                data = json.loads(encoded) if encoded.strip() else []
                if not isinstance(data, list):
                    return None
                location = ("RuleID", "StartLine", "EndLine", "StartColumn", "EndColumn")
                digests: Dict[tuple, Optional[bytes]] = {}
                for match in data:
                    key = (_scoped_result_path(match.get("File"), Path(path)),
                           *(match.get(name) for name in location))
                    digests[key] = None if key in digests else self.value_digester(match.get("Secret"))
                return [digests.get((finding_path, *(match.get(name) for name in location)))
                        for finding_path, match in observed]
        except Exception:
            return None
    
    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run gitleaks scan"""
        issues, _ = self.scan_with_raw_output(path)
        return issues

    def scan_openclaw_current_tree(self, source_root: str) -> List[Dict[str, Any]]:
        """Trusted hosted caller only: opt in for an independently identified OpenClaw tree."""
        from sourcebastion.openclaw_evidence import annotate, read_matches

        self.value_digests = None
        root = Path(source_root).absolute()
        if not self.installed():
            self._fail("not_installed")
        if (self.version != "8.30.1" or os.path.lexists(root / ".gitleaks.toml")
                or any(name in os.environ for name in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"))):
            return self.scan_current_tree(source_root)

        command = [self.executable, "dir", str(root), "--report-path", "-", "--report-format", "json",
                   "--no-banner"]
        ignore = root / ".gitleaksignore"
        if ignore.is_file():
            command.extend(["--gitleaks-ignore-path", str(ignore)])
        started = time.time_ns()
        failure = None
        try:
            # stdout is a private pipe, never a report file, log or observer input.
            result = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=self._budget("scan"))
            if result.returncode not in (0, 1):
                failure = "execution_failed"
            else:
                matches, candidates, self.value_digests = read_matches(
                    result.stdout, root, self.value_digester, _scoped_result_path)
                if bool(result.returncode) != bool(matches):
                    failure = "invalid_output"
        except subprocess.TimeoutExpired:
            failure = "scan_timeout"
        except ScannerExecutionError:
            raise
        except Exception:
            failure = "invalid_output"
        finally:
            result = None
        if failure:
            self.value_digests = None
            self._fail(failure)
        issues = [self._finding(match, match["File"]) for match in matches]
        annotate(issues, candidates)
        if self.redacted_report_observer is not None:
            self.redacted_report_observer(str(root), matches, issues, scan_started_ns=started)
        return issues

    def scan_current_tree(self, source_root: str) -> List[Dict[str, Any]]:
        """Scan the complete current tree for the portable scan contract."""
        repository_config = Path(source_root) / ".gitleaks.toml"
        repository_ignore = Path(source_root) / ".gitleaksignore"
        issues, raw_output_path = self._scan_with_raw_output(
            source_root,
            current_tree=True,
            config_path=(
                str(repository_config) if repository_config.is_file() else None
            ),
            ignore_path=(
                str(repository_ignore) if repository_ignore.is_file() else None
            ),
        )
        try:
            return issues
        finally:
            try:
                os.unlink(raw_output_path)
            except OSError:
                pass

    def scan_paths(self, source_root: str, covered_paths: List[str]) -> List[Dict[str, Any]]:
        """Scan complete current-tree content for only the planned paths."""
        try:
            with _scoped_source_tree(source_root, covered_paths) as scoped_root:
                repository_config = Path(source_root) / ".gitleaks.toml"
                repository_ignore = Path(source_root) / ".gitleaksignore"
                issues, raw_output_path = self._scan_with_raw_output(
                    str(scoped_root),
                    current_tree=True,
                    config_path=(
                        str(repository_config) if repository_config.is_file() else None
                    ),
                    ignore_path=(
                        str(repository_ignore) if repository_ignore.is_file() else None
                    ),
                )
                try:
                    return issues
                finally:
                    try:
                        os.unlink(raw_output_path)
                    except OSError:
                        pass
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("invalid_output")
    
    def scan_with_raw_output(self, path: str) -> Tuple[List[Dict[str, Any]], str]:
        """Run gitleaks scan and return raw output file path.

        History mode (``gitleaks detect``) needs a Git repository. A tree with
        no ``.git`` (an exported archive, or a hosted checkout packed without
        history) would otherwise report zero secrets silently, so it is
        scanned as a current tree instead, with the repository's own gitleaks
        configuration and ignore file when present.
        """
        if not (Path(path) / ".git").exists():
            repository_config = Path(path) / ".gitleaks.toml"
            repository_ignore = Path(path) / ".gitleaksignore"
            return self._scan_with_raw_output(
                path,
                current_tree=True,
                config_path=(
                    str(repository_config) if repository_config.is_file() else None
                ),
                ignore_path=(
                    str(repository_ignore) if repository_ignore.is_file() else None
                ),
            )
        return self._scan_with_raw_output(
            path,
            current_tree=False,
            config_path=None,
            ignore_path=None,
        )

    def _scan_with_raw_output(
        self,
        path: str,
        *,
        current_tree: bool,
        config_path: Optional[str],
        ignore_path: Optional[str],
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Run either the legacy Git-history scan or bounded current-tree scan."""
        self.value_digests = None
        if not self.installed():
            self._fail("not_installed")
        
        # Create temporary file for raw output
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
            raw_output_path = temp_file.name
        completed = False
        
        try:
            if current_tree:
                command = [
                    self.executable,
                    "dir",
                    path,
                    "--report-path",
                    raw_output_path,
                    "--report-format",
                    "json",
                    "--redact",
                ]
                if config_path is not None:
                    command.extend(["--config", config_path])
                if ignore_path is not None:
                    command.extend(["--gitleaks-ignore-path", ignore_path])
            else:
                command = [
                    self.executable,
                    "detect",
                    "--source",
                    path,
                    "--report-path",
                    raw_output_path,
                    "--report-format",
                    "json",
                    "--redact",
                ]
            observer = self.redacted_report_observer if current_tree else None
            scan_started_ns = time.time_ns() if observer is not None else None
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self._budget("scan"),
            )

            # Gitleaks uses exit 1 to report that leaks were found. Other exit
            # codes mean the scan did not complete.
            if result.returncode not in (0, 1):
                self._fail("execution_failed")
            
            try:
                with open(raw_output_path, encoding="utf-8") as report:
                    encoded_report = report.read()
            except FileNotFoundError:
                self._fail("output_missing")

            if not encoded_report.strip():
                if result.returncode == 0:
                    data = []
                else:
                    self._fail("invalid_output")
            else:
                data = json.loads(encoded_report)

            if not isinstance(data, list):
                self._fail("invalid_output")
            
            issues = []
            digest_values = current_tree and self.value_digester is not None
            observations = []
            for match in data:
                finding_path = match.get("File", "unknown")
                if current_tree:
                    finding_path = _scoped_result_path(finding_path, Path(path))
                if digest_values:
                    observations.append((finding_path, match))
                issues.append(self._finding(match, finding_path))

            if digest_values:
                self.value_digests = self._digest_values(path, config_path, ignore_path, observations)
            if observer is not None:
                observer(path, data, issues, scan_started_ns=scan_started_ns)

            completed = True
            return issues, raw_output_path
        except subprocess.TimeoutExpired:
            self._fail("scan_timeout")
        except json.JSONDecodeError:
            self._fail("invalid_output")
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("execution_failed")
        finally:
            if not completed:
                try:
                    os.unlink(raw_output_path)
                except OSError:
                    pass

    def _finding(self, match, finding_path):
        entropy = match.get("Entropy")
        finding = {
            "type": "Secrets",
            "rule_id": match.get("RuleID", "exposed-secret"),
            "title": f"Exposed {match.get('RuleID', 'Secret')}",
            "description": "Potential secret found; detected value redacted.",
            "file": finding_path,
            "line": match.get("StartLine", 1),
            "severity": "critical",
            "scanner": self.component_name,
        }
        if self.version is not None:
            finding["scanner_version"] = self.version
        if self.component_name == "gitleaks":
            finding["gitleaks_entropy"] = entropy if type(entropy) in (int, float) and 0 <= entropy <= 8 else None
        return self._add_ai_remediation_fields(self._add_v2_fields(finding, "hardcoded-secret"), match)


class BetterleaksScanner(GitleaksScanner):
    """Offline current-tree comparison only. Never registered in the scanner manager."""

    component_name = "betterleaks"

    def use_hosted_volume(self):
        raise ValueError("Betterleaks is not enabled for hosted scans")

    def install_command(self):
        return "Install Betterleaks 1.10.1 on the trusted PATH"

    def is_installed(self):
        if not super().is_installed():
            return False
        if self.version != "1.10.1":
            self._fail("invalid_output")
        return True

    def _scan_with_raw_output(self, path, *, current_tree, config_path, ignore_path):
        # Never opt in to executing a repository's Betterleaks configuration.
        # Reject unsupported modes instead of silently changing scan coverage.
        if (not current_tree or config_path or ignore_path
                or any(key in os.environ for key in (
                    "BETTERLEAKS_CONFIG", "BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"))
                or any((Path(path) / name).exists() for name in (".betterleaks.toml", ".betterleaksignore"))):
            self._fail("scope_unresolved")
        # Betterleaks otherwise searches the caller's working directory.
        with tempfile.TemporaryDirectory(prefix="sourcebastion-ignores-") as private:
            empty = Path(private) / ".betterleaksignore"
            empty.touch(mode=0o600)
            return super()._scan_with_raw_output(
                path, current_tree=True, config_path=None, ignore_path=str(empty),
            )

    def scan_openclaw_current_tree(self, source_root):
        self._fail("scope_unresolved")

    def scan_paths(self, source_root, covered_paths):
        self._fail("scope_unresolved")


class KingfisherScanner(ScannerWrapper):
    """Kingfisher beside Gitleaks, in the private deep secret scanning image (M068 S02).

    ``ExternalScannerManager`` never creates this wrapper, so the CLI and the
    public image never run it. The platform's hosted program creates it, with
    the digester it also gives the Gitleaks wrapper, only when staging enables
    Kingfisher. It always runs offline: no validation and no update check. It
    returns locations and value digests, not findings, for the platform-owned
    matcher to combine with Gitleaks' once both have run (M066).
    """

    component_name = "kingfisher"
    OK_EXIT = (0, 200)  # 200: findings were reported

    def __init__(self, digester, enabled: bool = True):
        super().__init__(enabled)
        self.digester = digester
        self.version: Optional[str] = None

    def is_installed(self) -> bool:
        try:
            result = subprocess.run(
                ["kingfisher", "--version"],
                capture_output=True,
                check=True,
                text=True,
                timeout=self._timeout(probe_timeout_seconds()),
            )
        except subprocess.TimeoutExpired:
            self._fail("probe_timeout")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
        self.version = _tool_version(result.stdout)
        return True

    def install_command(self) -> str:
        return "Kingfisher is available only in the private deep secret scanning image"

    def scan(self, path: str) -> List[Dict[str, Any]]:
        self._fail("execution_failed")  # rows, not findings: only the scan contract runs this

    def scan_with_raw_output(self, path: str) -> Tuple[List[Dict[str, Any]], str]:
        self._fail("execution_failed")

    def scan_current_tree(self, source_root: str):
        return self._rows(source_root)

    def scan_paths(self, source_root: str, covered_paths: List[str]):
        try:
            with _scoped_source_tree(source_root, covered_paths) as scoped_root:
                return self._rows(str(scoped_root))
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("invalid_output")

    def _rows(self, root: str):
        if not self.installed():
            self._fail("not_installed")
        # The report holds values, so it stays in a private directory that is
        # removed before this returns, on every path. --no-dedup reports every
        # occurrence: by default Kingfisher reports a repeated value at one
        # location only, which would drop the others' Kingfisher-only findings.
        with tempfile.TemporaryDirectory(prefix="sourcebastion-kingfisher-") as private:
            report = os.path.join(private, "kingfisher.json")
            command = [
                "kingfisher", "scan", root, "--format", "json", "--output", report,
                "--no-validate", "--no-update-check", "--git-history=none", "--no-dedup",
            ]
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=self._budget("scan"))
            except subprocess.TimeoutExpired:
                self._fail("scan_timeout")
            if result.returncode not in self.OK_EXIT:
                self._fail("execution_failed")
            try:
                with open(report, encoding="utf-8") as handle:
                    encoded = handle.read()
            except FileNotFoundError:
                self._fail("output_missing")
            try:
                return parse_kingfisher(encoded, lambda value: _scoped_result_path(value, Path(root)),
                                        self.digester)
            except (ValueError, TypeError, AttributeError):
                self._fail("invalid_output")


RULES_LANGUAGE_MAP = {
    "python": "python",
    "ruby": "ruby",
    "java": "java",
    "javascript": "javascript",
    "js": "javascript",
    "typescript": "javascript",
    "ts": "javascript",
    "php": "php",
    "laravel": "php",
    "django": "python",
    "rails": "ruby",
    "spring": "java",
    "express": "javascript",
}


def resolve_rules_dirs(language_names: List[str]) -> List[str]:
    """Map language/framework names to rule directory paths."""
    package_rules = Path(__file__).parent.parent / "rules"
    docker_rules = Path("/app/rules")
    rules_root = package_rules if package_rules.is_dir() else docker_rules

    dirs: List[str] = []
    for name in language_names:
        key = name.lower()
        if key == "all":
            if not rules_root.is_dir():
                break
            for lang_dir in sorted(rules_root.iterdir()):
                if lang_dir.is_dir() and not lang_dir.name.startswith("."):
                    dirs.append(str(lang_dir))
            break
        mapped = RULES_LANGUAGE_MAP.get(key, key)
        candidate = rules_root / mapped
        if candidate.is_dir():
            dirs.append(str(candidate))
        else:
            logger.warning(f"No rule pack found for '{name}' (looked in {candidate})")
    return dirs


class SemgrepScanner(ScannerWrapper):
    """OpenGrep SAST behind the existing semgrep component contract."""

    component_name = "semgrep"

    def __init__(self, enabled: bool = True, extra_rules_dirs: Optional[List[str]] = None):
        super().__init__(enabled)
        self.extra_rules_dirs = extra_rules_dirs or []

    def _fail(self, code: str) -> None:
        # The inventory entrypoint does not configure application logging.
        # Always publish operational errors to stderr, without tool messages
        # (which may quote customer source, paths or credentials).
        print(f"semgrep: error code={code}", file=sys.stderr, flush=True)
        super()._fail(code)

    @staticmethod
    def _environment() -> Dict[str, str]:
        # OpenGrep also recognizes some SEMGREP_* options. Explicit local
        # configs are the only rule inputs allowed to reach the engine.
        return {key: value for key, value in os.environ.items()
                if not key.startswith(("SEMGREP_", "OPENGREP_"))}

    def _add_ai_remediation_fields(
        self,
        finding: Dict[str, Any],
        source: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Use semgrep's autofix and metadata to populate remediation hints."""
        src = source or {}
        extra = src.get("extra", {}) if isinstance(src, dict) else {}
        metadata = extra.get("metadata", {}) if isinstance(extra, dict) else {}
        autofix = extra.get("fix") if isinstance(extra, dict) else None

        if autofix:
            finding["fix_type"] = "code_change"
            finding["fix_complexity"] = "trivial"
            finding["effort_mins"] = 5
        else:
            finding["fix_type"] = "code_change"
            finding["fix_complexity"] = "moderate"
            finding["effort_mins"] = 30

        check_id = src.get("check_id") if isinstance(src, dict) else None
        if check_id:
            finding["affected_symbol"] = str(check_id).rsplit(".", 1)[-1]

        cwe = metadata.get("cwe") if isinstance(metadata, dict) else None
        owasp = metadata.get("owasp") if isinstance(metadata, dict) else None
        references = metadata.get("references") if isinstance(metadata, dict) else None
        ai_ctx: Dict[str, Any] = {}
        if cwe:
            ai_ctx["cwe"] = cwe
        if owasp:
            ai_ctx["owasp"] = owasp
        if references:
            ai_ctx["references"] = references
        if autofix:
            ai_ctx["autofix"] = autofix
        if ai_ctx:
            finding["ai_context"] = ai_ctx
        return finding

    # Semgrep check IDs that are code quality, not security - exclude to reduce false positives
    CODE_QUALITY_CHECK_IDS = {
        # Code style and formatting
        "python.use-none-param",
        "python.bad-open-file-mode",
        "python.bad-exception-caught",
        "python.bad-open-mode",
        "python.duplicate-function-def",
        "python.useless-return",
        "python.useless-else",
        "python.redundant-unless",
        "python.unreachable-code",
        # Best practices (not security)
        "python.use-setliteral",
        "python.use-dict-literal",
        "python.use-list-literal",
        "javascript.comparison-with-nan",
        "javascript.useless-assignment",
        "javascript.no-delete-var",
        "javascript.no-empty-block",
        "javascript.no-template-curly-in-string",
        "javascript.no-const-assign",
        # Error handling (code quality)
        "javascript.no-throw-literal",
        "javascript.catch-error-name",
        "javascript.no-console-spam",
        # Performance/optimization
        "javascript.performance",
        "javascript.performance.*",
        "python.performance.*",
        # Testing
        "pytest.*",
        "unittest.*",
        "mocha.*",
        "jest.*",
        # Code complexity (not security)
        "complexity",
        "cyclomatic-complexity",
        "cognitive-complexity",
        "max-params",
        "max-lines",
        "max-len",
    }

    def is_installed(self) -> bool:
        """Probe the pinned OpenGrep CLI."""
        try:
            subprocess.run(
                ["opengrep", "--version"],
                capture_output=True,
                check=True,
                env=self._environment(),
                timeout=self._timeout(probe_timeout_seconds()),
            )
            return True
        except subprocess.TimeoutExpired:
            self._fail("probe_timeout")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def install_command(self) -> str:
        """Return installation command"""
        return "Install OpenGrep from https://github.com/opengrep/opengrep/releases"

    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run semgrep scan"""
        issues, raw_path = self.scan_with_raw_output(path)
        try:
            os.unlink(raw_path)
        except OSError:
            pass
        return issues

    def scan_paths(self, source_root: str, covered_paths: List[str]) -> List[Dict[str, Any]]:
        """Scan complete copies of only the capability-approved source files."""
        try:
            with _scoped_source_tree(source_root, covered_paths) as scoped_root:
                repository_ignore = Path(source_root) / ".semgrepignore"
                if repository_ignore.is_file():
                    if repository_ignore.is_symlink():
                        self._fail("invalid_output")
                    shutil.copy2(repository_ignore, scoped_root / ".semgrepignore")
                issues, raw_output_path = self.scan_with_raw_output(
                    str(scoped_root), require_complete_coverage=True
                )
                try:
                    for finding in issues:
                        finding["file"] = _scoped_result_path(
                            finding.get("file"), scoped_root
                        )
                        finding["finding_id"] = compute_finding_id(
                            finding.get("rule_id") or finding.get("title") or "unknown",
                            finding["file"],
                            finding.get("line", 1),
                        )
                    return issues
                finally:
                    try:
                        os.unlink(raw_output_path)
                    except OSError:
                        pass
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("invalid_output")

    def _scan_arguments(
        self, path: str, shard_prefixes: tuple[str, ...] | None,
        resources: tuple[int, int] | None = None,
    ) -> list[str]:
        # Root-anchored include globs are generated from literal path prefixes.
        # Preserve ordinary target selection and resource defaults otherwise.
        includes = []
        if shard_prefixes is not None:
            for prefix in shard_prefixes:
                if (not isinstance(prefix, str) or not OPENGREP_LITERAL_PREFIX.fullmatch(prefix)
                        or any(part in ("", ".", "..") for part in prefix.split("/"))):
                    self._fail("invalid_output")
                includes.append(f"--include=/{prefix}")
            if sum(len(flag) + 1 for flag in includes) > OPENGREP_MAX_INCLUDE_BYTES:
                self._fail("invalid_output")
        if resources is not None:
            jobs, memory_mib = resources
            resource_flags = [f"--jobs={jobs}", f"--max-memory={memory_mib}", "--max-target-bytes=1000000"]
        else:
            resource_flags = _semgrep_resource_flags()

        # Select custom rules using the whole source, even when one shard only
        # scans a subset. All shards use the same profile excludes and rules.
        has_php, has_js = _semgrep_source_languages(path)
        config_flags = []
        for enabled, rules in (
            (has_php, Path(__file__).parent.parent / "custom-semgrep-rules.yaml"),
            (has_js, Path(__file__).with_name("data") / "js-semgrep-rules.yaml"),
        ):
            if enabled and rules.exists():
                config_flags.append(f"--config={rules}")
                logger.info("Using custom vulnerability rules from %s", rules)

        sast_rules_root = "/usr/local/share/sast-rules"
        sast_langs = ("c", "csharp", "go", "java", "javascript", "python", "scala")
        rules_dirs = [os.path.join(sast_rules_root, lang) for lang in sast_langs]
        config_flags.extend(
            f"--config={directory}" for directory in (*rules_dirs, *self.extra_rules_dirs)
            if os.path.isdir(directory)
        )
        if not config_flags:
            config_flags = [f"--config={directory}" for directory in resolve_rules_dirs(["all"])
                            if os.path.isdir(directory)]
        if not config_flags:
            logger.error("OpenGrep requires local rules. Use the scanner image or select a local rule pack.")
            self._fail("execution_failed")

        return ["opengrep", "scan", *config_flags, *resource_flags, *_semgrep_profile_excludes(), *includes]

    def list_shard_targets(self, path: str, prefixes: tuple[str, ...] = ()) -> list[str]:
        """List the engine's selected paths for a prospective shard."""
        try:
            root = Path(path).absolute()
            arguments = self._scan_arguments(str(root), prefixes)
            if not self.installed():
                self._fail("not_installed")
            result = subprocess.run(
                [*arguments, "--x-ls", str(root)], capture_output=True,
                env=self._environment(), timeout=self._budget("scan"),
            )
            if result.returncode != 0:
                self._fail("execution_failed")
            targets = set()
            output = os.fsdecode(result.stdout).removesuffix("\n")
            for line in output.split("\n") if output else ():
                target = Path(line)
                relative = target.relative_to(root)
                if ".." in relative.parts or not relative.parts or not target.is_file():
                    self._fail("invalid_output")
                targets.add(relative.as_posix())
            return sorted(targets)
        except subprocess.TimeoutExpired:
            self._fail("scan_timeout")
        except ValueError:
            self._fail("invalid_output")
        except OSError:
            self._fail("execution_failed")

    def scan_assigned_paths(
        self, path: str, prefixes: tuple[str, ...], *, jobs: int, memory_mib: int,
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Run caller-assigned targets with explicit engine limits."""
        if (type(jobs) is not int or not 1 <= jobs <= MAX_SCANNER_CONCURRENCY
                or type(memory_mib) is not int or not 1 <= memory_mib <= 8192):
            self._fail("invalid_output")
        return self._scan_with_raw_output(
            path, require_complete_coverage=False, shard_prefixes=prefixes,
            retain_file_memory_warnings=True, resources=(jobs, memory_mib),
        )

    def scan_with_raw_output(
        self, path: str, *, require_complete_coverage: bool = False
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Run semgrep scan and return raw output file path."""
        return self._scan_with_raw_output(path, require_complete_coverage=require_complete_coverage, shard_prefixes=None)

    def _read_opengrep_report(self, raw_output_path: str) -> dict:
        report = Path(raw_output_path)
        try:
            with report.open(encoding="utf-8") as stream:
                return json.load(stream)
        except UnicodeDecodeError:
            # OpenGrep can emit invalid UTF-8 in skipped-path diagnostic text.
            pass

        def unique_fields(pairs):
            fields = dict(pairs)
            if len(fields) != len(pairs):
                self._fail("invalid_output")
            return fields

        data = json.loads(
            report.read_text(encoding="utf-8", errors="surrogateescape"),
            object_pairs_hook=unique_fields,
        )
        paths = data.get("paths") if isinstance(data, dict) else None
        skipped = paths.get("skipped") if isinstance(paths, dict) else None
        if not isinstance(skipped, list):
            self._fail("invalid_output")

        repaired = 0
        for entry in skipped:
            details = entry.get("details") if isinstance(entry, dict) else None
            if isinstance(details, str):
                repaired_details, count = re.subn(r"[\udc80-\udcff]", "\ufffd", details)
                if count:
                    entry["details"] = repaired_details
                    repaired += 1
        if not repaired:
            self._fail("invalid_output")

        # Encoding strictly after repairing diagnostic prose rejects malformed
        # paths, rule IDs, keys, and any other unexpected invalid field.
        try:
            with report.open("w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=False, allow_nan=False)
        except ValueError:
            self._fail("invalid_output")
        print(f"semgrep: repaired skipped path detail encoding count={repaired}", file=sys.stderr, flush=True)
        return data

    def _scan_with_raw_output(
        self, path: str, *, require_complete_coverage: bool, shard_prefixes: tuple[str, ...] | None,
        retain_file_memory_warnings: bool = False,
        resources: tuple[int, int] | None = None,
    ) -> Tuple[List[Dict[str, Any]], str]:
        self.scan_coverage = None
        if not self.installed():
            self._fail("not_installed")
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
            raw_output_path = temp_file.name
        completed = False
        try:
            arguments = self._scan_arguments(path, shard_prefixes, resources)
            print("semgrep: scan started (engine=opengrep, rules=local)", file=sys.stderr, flush=True)
            started = time.monotonic()
            result = subprocess.run(
                [
                    *arguments,
                    "--verbose", "--json", "--output", raw_output_path, path,
                ],
                capture_output=True,
                text=True,
                env=self._environment(),
                timeout=self._budget("scan"),
            )

            print(f"semgrep: process exited code={result.returncode} "
                  f"elapsed_seconds={time.monotonic() - started:.1f}",
                  file=sys.stderr, flush=True)
            # Recognize engine failures even when the Python CLI itself exits 2.
            # Emit fixed categories only: arbitrary stderr includes source text.
            stderr = result.stderr or ""
            engine_failed = False
            for marker, category in (("out of memory", "memory_exhaustion"),
                                     ("Out_of_memory", "memory_exhaustion"),
                                     ("SIGKILL", "engine_killed"),
                                     ("SIGSEGV", "engine_crashed"),
                                     ("unexpected output", "engine_error")):
                if marker in stderr:
                    engine_failed = True
                    print(f"semgrep: diagnostic={category}", file=sys.stderr, flush=True)
            # OpenGrep also uses exit 2 for a file-scoped AST builder error.
            # Require a report that can account for that exit below.
            if (result.returncode not in (0, 1, 2)
                    or (engine_failed and (result.returncode == 2 or shard_prefixes is not None))):
                self._fail("execution_failed")

            try:
                data = self._read_opengrep_report(raw_output_path)
            except FileNotFoundError:
                self._fail("output_missing")

            if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                self._fail("invalid_output")
            # OpenGrep's `errors` collection is not a verdict on the scan. It
            # carries per-file problems -- a file it could not fully parse, a
            # file that hit OpenGrep's own per-file timeout -- in the same list
            # as genuinely fatal ones, and distinguishes them with `level`.
            # OpenGrep itself exits 0 for the non-fatal kind.
            #
            # Treating the whole collection as fatal discarded every finding in
            # a repository because one vendored, minified or non-Python file
            # would not parse, and surfaced to the customer as "the scan
            # produced no report". A repository is allowed to contain a file
            # semgrep cannot read; that is reduced coverage, not a broken scan.
            #
            # `level` is the discriminator rather than `type`, because `type`
            # is sometimes a bare string and sometimes a [tag, payload] pair.
            # It is an allowlist, not a denylist: only `warn` and `info` are
            # known to be non-fatal, so a missing, null, empty, unrecognised
            # or non-string level fails closed. The pinned engine also emits
            # a file-scoped AST builder error with level `error` and exit 0
            # or 2.
            # Preserve its other results only for that known diagnostic.
            #
            # A scoped scan is held to a stricter rule -- see
            # `require_complete_coverage` below.
            errors = data.get("errors", [])
            if not isinstance(errors, list) or any(not isinstance(error, dict) for error in errors):
                self._fail("invalid_output")
            memory_limited_paths = set()
            memory_count_known = True
            root = Path(path).absolute()

            def assigned_path(value):
                target = Path(value)
                if target.is_absolute():
                    target = target.relative_to(root)
                if not target.parts or ".." in target.parts:
                    self._fail("invalid_output")
                return target.as_posix()

            if errors:
                counts = {}
                known_types = {"PartialParsing", "ParseError", "Timeout", "OutOfMemory",
                               "SemgrepFatalError", "SemgrepError", "PatternParseError",
                               "RuleParseError", "InvalidRuleSchemaError", "LexicalError",
                               "AstBuilderError", "MatchingError", "TooManyMatches"}
                for error in errors:
                    kind = error.get("type")
                    if isinstance(kind, list) and kind:
                        kind = kind[0]
                    if kind in ("Out of memory", "OutOfMemory"):
                        kind = "OutOfMemory"
                        skipped_path = error.get("path")
                        if isinstance(skipped_path, str) and skipped_path:
                            memory_limited_paths.add(
                                assigned_path(skipped_path) if retain_file_memory_warnings else skipped_path
                            )
                        else:
                            memory_count_known = False
                    if kind == "Rule parse error":
                        kind = "RuleParseError"
                    if kind == "Syntax error":
                        kind = "ParseError"
                    if kind in ("AST builder error", "AstBuilderError"):
                        kind = "AstBuilderError"
                    kind = kind if isinstance(kind, str) and kind in known_types else "other"
                    counts[kind] = counts.get(kind, 0) + 1
                print("semgrep: error_counts=" + json.dumps(counts, sort_keys=True),
                      file=sys.stderr, flush=True)
                if shard_prefixes is not None and counts.get("OutOfMemory") and (
                    not retain_file_memory_warnings or not memory_count_known
                ):
                    self._fail("execution_failed")
            # OpenGrep can exit 2 for a file-level warning. An indexed shard
            # may report the paths limited by memory when other paths ran.
            recoverable_error_paths = set(memory_limited_paths) if retain_file_memory_warnings else set()
            for error in errors:
                level = error.get("level")
                kind = error.get("type")
                if isinstance(kind, list) and kind:
                    kind = kind[0]
                error_path = error.get("path")
                if (result.returncode in (0, 2) and level == "error" and error.get("code") == 2
                        and kind in ("AST builder error", "AstBuilderError")
                        and isinstance(error_path, str) and error_path):
                    recoverable_error_paths.add(assigned_path(error_path) if retain_file_memory_warnings else error_path)
                    continue
                if not isinstance(level, str) or level.lower() not in {"warn", "info"}:
                    self._fail("execution_failed")
            # These are the engine's skipped path entries. Count them without
            # copying source paths into the report or scanner logs.
            paths = data.get("paths")
            if result.returncode == 2:
                scanned = paths.get("scanned") if isinstance(paths, dict) else None
                if (not recoverable_error_paths or not isinstance(scanned, list)
                        or any(not isinstance(item, str) or not item for item in scanned)):
                    self._fail("execution_failed")
                scanned_paths = {assigned_path(item) for item in scanned} if retain_file_memory_warnings else set(scanned)
                if not scanned_paths.difference(recoverable_error_paths):
                    self._fail("execution_failed")
            skipped = paths.get("skipped", []) if isinstance(paths, dict) else None
            reasons = {
                "exceeded_size_limit": "size_limit_skips",
                "cli_exclude_flags_match": "profile_excluded_paths",
            }
            coverage = None
            if isinstance(skipped, list):
                coverage = dict.fromkeys(reasons.values(), 0)
                for item in skipped:
                    reason = item.get("reason") if isinstance(item, dict) else None
                    if isinstance(reason, str) and reason in reasons:
                        coverage[reasons[reason]] += 1
                if memory_count_known:
                    coverage["memory_limit_skips"] = len(memory_limited_paths)
                if any(coverage.values()):
                    print("semgrep: coverage=" + json.dumps(coverage, sort_keys=True),
                          file=sys.stderr, flush=True)

            # Partial results replace baseline observations in every covered
            # path. A skipped/unparsed file cannot authorize that replacement.
            if require_complete_coverage and (errors or (coverage and any(coverage.values()))):
                self._fail("execution_failed")
            degraded = len(errors)
            if degraded:
                # Count only. These messages quote the offending source lines,
                # and scanner logs are not a place to reproduce customer code.
                logger.warning(
                    "semgrep reported %d non-fatal file error(s); "
                    "coverage for those files is incomplete",
                    degraded,
                )

            issues = []
            filtered_count = 0

            for result_item in data.get("results", []):
                check_id = result_item.get("check_id", "")
                severity = result_item.get("extra", {}).get("severity", "")
                metadata = result_item.get("extra", {}).get("metadata", {})
                message = result_item.get("extra", {}).get("message", "")

                # Skip code quality findings to reduce false positives
                if self._is_code_quality(check_id, metadata, message):
                    filtered_count += 1
                    continue

                # Downgrade INFO severity to low impact or skip entirely
                if severity.upper() == "INFO":
                    # Only keep INFO if it has explicit security metadata
                    if not self._is_security_finding(metadata):
                        filtered_count += 1
                        continue

                finding = {
                    "type": "SAST",
                    "rule_id": check_id,
                    "title": check_id,
                    "description": message,
                    "file": result_item.get("path", "unknown"),
                    "line": result_item.get("start", {}).get("line", 1),
                    "severity": self._map_severity(severity, metadata),
                    "scanner": "semgrep",
                }
                finding = self._add_v2_fields(finding, "sast")
                finding = self._add_ai_remediation_fields(finding, result_item)
                issues.append(finding)

            if filtered_count > 0:
                logger.info(f"Semgrep: Filtered out {filtered_count} code quality/low-severity findings")

            self.scan_coverage = coverage
            completed = True
            return issues, raw_output_path
        except subprocess.TimeoutExpired:
            self._fail("scan_timeout")
        except json.JSONDecodeError:
            self._fail("invalid_output")
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("execution_failed")
        finally:
            if not completed:
                try:
                    os.unlink(raw_output_path)
                except OSError:
                    pass

    def _is_code_quality(self, check_id: str, metadata: dict, message: str) -> bool:
        """Check if a Semgrep finding is code quality (not security)"""
        # Direct match against code quality check IDs
        for quality_check in self.CODE_QUALITY_CHECK_IDS:
            if quality_check in check_id.lower():
                return True

        # Check metadata for non-security categories
        category = metadata.get("category", "").lower()
        cwe = metadata.get("cwe", "")

        # Code quality categories
        quality_categories = [
            "best practice",
            "performance",
            "correctness",
            "maintainability",
            "readability",
            "code style",
            "style",
            "complexity",
            "testing",
            "quality",
            "error-handling",
        ]

        for qc in quality_categories:
            if qc in category:
                return True

        # Findings without CWE or OWASP references are likely code quality
        if not cwe and "owasp" not in category and "security" not in category:
            # Check if message mentions security
            if not any(security_term in message.lower()
                      for security_term in ["vulnerability", "injection", "xss", "csrf", "sql", "secret", "credential", "auth"]):
                return True

        return False

    def _is_security_finding(self, metadata: dict) -> bool:
        """Check if a finding has explicit security metadata"""
        if metadata.get("cwe"):
            return True
        category = metadata.get("category", "").lower()
        if "owasp" in category or "security" in category:
            return True
        if metadata.get("owasp"):
            return True
        if metadata.get("security-severity"):
            return True
        if metadata.get("impact"):
            return True
        return False

    def _map_severity(self, semgrep_severity: str, metadata: dict = None) -> str:
        """Map semgrep severity + GitLab security-severity metadata to standard levels."""
        if metadata is None:
            metadata = {}

        sev = (semgrep_severity or "").upper()

        # Use GitLab security-severity if available (more accurate)
        security_severity = metadata.get("security-severity", "").lower()
        if security_severity:
            return security_severity

        # Fallback to semgrep severity level
        # ERROR → high, WARNING → medium, INFO → skip (handled by caller)
        mapping = {
            "ERROR": "high",
            "WARNING": "medium",
        }
        return mapping.get(sev, "medium")


class KicsScanner(ScannerWrapper):
    """Wrapper for KICS infrastructure as code scanning"""

    component_name = "kics"

    @staticmethod
    def _find_assets_path() -> Optional[Path]:
        """Locate the query assets distributed alongside the KICS binary."""
        candidates = []
        configured = os.environ.get("KICS_ASSETS_PATH")
        if configured:
            candidates.append(Path(configured))

        binary = shutil.which("kics")
        if binary:
            candidates.append(Path(binary).resolve().parent / "assets")

        for candidate in candidates:
            if (candidate / "queries").is_dir() and (candidate / "libraries").is_dir():
                return candidate
        return None

    def _add_ai_remediation_fields(
        self,
        finding: Dict[str, Any],
        source: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """KICS findings are config misconfigurations; populate config-fix metadata."""
        src = source or {}
        query = src.get("query", {}) if isinstance(src, dict) else {}
        result_item = src.get("result", {}) if isinstance(src, dict) else {}

        finding["fix_type"] = "config"
        finding["fix_complexity"] = "trivial"
        finding["effort_mins"] = 10

        query_name = (
            (query.get("query_name") or query.get("queryName"))
            if isinstance(query, dict)
            else None
        )
        if query_name:
            finding["affected_symbol"] = query_name

        ai_ctx: Dict[str, Any] = {}
        expected = result_item.get("expected_value") if isinstance(result_item, dict) else None
        actual = result_item.get("actual_value") if isinstance(result_item, dict) else None
        category = query.get("category") if isinstance(query, dict) else None
        platform = query.get("platform") if isinstance(query, dict) else None
        if expected is not None:
            ai_ctx["expected_value"] = expected
        if actual is not None:
            ai_ctx["actual_value"] = actual
        if category:
            ai_ctx["category"] = category
        if platform:
            ai_ctx["platform"] = platform
        if ai_ctx:
            finding["ai_context"] = ai_ctx
        return finding

    # KICS queries that are code quality, not security - exclude these to reduce false positives
    CODE_QUALITY_QUERIES = {
        # Code quality/pattern matching
        "Unused container instruction",
        "Container image tag",
        "Container image digest is missing",
        "Container image uses latest tag",
        "Dockerfile command not latest",
        "Dockerfile instruction should not be used multiple times",
        "Dockerfile line length should be less than 200 characters",
        "Dockerfile use JSON array for RUN instructions",
        "File permissions",
        "Inappropriate file permissions",
        "Root user in container",
        "User in Dockerfile",
        "Missing health check",
        "Health check not enabled",
        "Kubernetes labels not present",
        "Kubernetes annotations not present",
        "Metadata labels not set",
        "Missing Kubernetes labels",
        "Missing Kubernetes annotations",
        "Terraform output not defined",
        "Terraform module has no source",
        "Terraform module source is missing",
        "Terraform variable not defined",
        "Terraform variable is not used",
        "Terraform output description",
        "Terraform variable description",
        "Terraform resource description",
        "Terraform module description",
        "Terraform provider description",
        "Terraform resource tag",
        "Terraform module tag",
        "Terraform provider tag",
        "Terraform variable tag",
        "Terraform output tag",
        "AWS resource missing tags",
        "Missing tags",
        "Resource tagging",
        "Description missing",
        "Description is missing",
        "Comment missing",
        "Best practices",
        "Optimization",
        "Performance",
        "Cost optimization",
        "Cost",
        "Resource naming",
        "Naming convention",
        "Naming",
        "Consistency",
        "Maintainability",
        "Readability",
        "Code style",
        "Style",
        "Format",
        "Formatting",
        "Lint",
        "Linter",
        "Best Practice",
        "Code organization",
        "Code structure",
        "Code layout",
        "Code pattern",
        "Pattern",
    }

    def is_installed(self) -> bool:
        """Check if kics is installed"""
        try:
            subprocess.run(
                ["kics", "version"],
                capture_output=True,
                check=True,
                timeout=self._timeout(probe_timeout_seconds()),
            )
            return self._find_assets_path() is not None
        except subprocess.TimeoutExpired:
            self._fail("probe_timeout")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def install_command(self) -> str:
        """Return installation command"""
        return "brew install kics  # or: docker pull checkmarx/kics:latest"

    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run KICS scan"""
        issues, raw_path = self.scan_with_raw_output(path)
        try:
            os.unlink(raw_path)
        except OSError:
            pass
        return issues

    def scan_units(self, source_root: str, units: List[str]) -> List[Dict[str, Any]]:
        """Scan complete planner-authorized IaC units and normalize their paths."""
        try:
            with _scoped_iac_tree(source_root, units) as scoped_root:
                issues, raw_output_path = self.scan_with_raw_output(
                    str(scoped_root), require_complete_coverage=True
                )
                try:
                    for finding in issues:
                        finding["file"] = _scoped_result_path(
                            finding.get("file"), scoped_root
                        )
                        if not _path_in_units(finding["file"], units):
                            self._fail("invalid_output")
                        finding["finding_id"] = compute_finding_id(
                            finding.get("rule_id") or finding.get("title") or "unknown",
                            finding["file"],
                            finding.get("line", 1),
                        )
                    return issues
                finally:
                    try:
                        os.unlink(raw_output_path)
                    except OSError:
                        pass
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("scope_unresolved")

    def scan_with_raw_output(
        self, path: str, *, require_complete_coverage: bool = False
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Run KICS scan and return raw output file path."""
        self.scan_coverage = None
        if not self.installed():
            self._fail("not_installed")

        exclusions = _kics_profile_excludes(path)
        if exclusions and require_complete_coverage:
            self._fail("scope_unresolved")
        exclude_flags = []
        for chunk in exclusions:
            buffer = io.StringIO()
            csv.writer(buffer).writerow(chunk)
            exclude_flags.extend(["--exclude-paths", buffer.getvalue().removesuffix("\r\n")])

        # kics -o expects a directory; it writes results.json inside it.
        # We use a temp dir for kics output, then copy results to a standalone
        # temp file so the caller can os.unlink it without leaving the dir behind.
        output_dir = tempfile.mkdtemp()
        kics_output_path = os.path.join(output_dir, "results.json")
        assets_path = self._find_assets_path()
        if assets_path is None:
            shutil.rmtree(output_dir, ignore_errors=True)
            self._fail("not_installed")

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as standalone:
            standalone_path = standalone.name
        completed = False

        try:
            result = subprocess.run(
                [
                    "kics", "scan", "-p", path,
                    "-q", str(assets_path / "queries"),
                    "-b", str(assets_path / "libraries"),
                    "-f", "json", "-o", output_dir,
                    "--timeout", str(KICS_QUERY_TIMEOUT_SECONDS), *exclude_flags,
                ],
                capture_output=True,
                text=True,
                timeout=self._budget("scan"),
            )

            # KICS uses 20-60 for successful scans that found results.
            if result.returncode not in (0, 20, 30, 40, 50, 60):
                self._fail("execution_failed")

            try:
                with open(kics_output_path) as f:
                    data = json.load(f)
            except FileNotFoundError:
                self._fail("output_missing")

            if not isinstance(data, dict) or not isinstance(data.get("queries"), list):
                self._fail("invalid_output")

            issues = []
            filtered_count = 0
            for query in data.get("queries", []):
                # KICS emits snake_case: `query_name`, `files`, and
                # `file_name` within each occurrence. The camelCase spellings
                # read here before -- `queryName`, `results`, `file` -- appear
                # nowhere in its output, so the occurrence loop below never
                # ran and no KICS finding ever reached a caller. Nothing
                # failed; the component simply returned an empty list for
                # every repository.
                #
                # Both spellings are accepted, the real one first. A document
                # shaped differently by some future KICS should degrade to a
                # parse failure a reader can see, not to silence.
                query_name = query.get("query_name") or query.get("queryName") or ""
                description = query.get("description", "")

                # Skip code quality findings to reduce false positives
                occurrences = query.get("files") or query.get("results") or []

                if self._is_code_quality(query_name, description):
                    filtered_count += len(occurrences)
                    continue

                # Skip INFO severity findings (mostly informational, low security impact)
                severity = query.get("severity", "MEDIUM")
                if severity == "INFO":
                    filtered_count += len(occurrences)
                    continue

                for result_item in occurrences:
                    finding = {
                        "type": "Infrastructure as Code",
                        "rule_id": query_name,
                        "title": query_name,
                        "description": description,
                        "file": (
                            result_item.get("file_name")
                            or result_item.get("file")
                            or "unknown"
                        ),
                        "line": result_item.get("line", 1),
                        "severity": self._map_severity(severity),
                        "scanner": "kics",
                    }
                    finding = self._add_v2_fields(finding, "iac")
                    finding = self._add_ai_remediation_fields(
                        finding, {"query": query, "result": result_item}
                    )
                    issues.append(finding)

            if filtered_count > 0:
                logger.info(f"KICS: Filtered out {filtered_count} code quality/low-severity findings")

            # Copy kics results to the standalone file for the caller
            shutil.copy2(kics_output_path, standalone_path)
            self.scan_coverage = {"profile_excluded_paths": sum(map(len, exclusions))}
            completed = True
            return issues, standalone_path
        except subprocess.TimeoutExpired:
            self._fail("scan_timeout")
        except json.JSONDecodeError:
            self._fail("invalid_output")
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("execution_failed")
        finally:
            shutil.rmtree(output_dir, ignore_errors=True)
            if not completed:
                try:
                    os.unlink(standalone_path)
                except OSError:
                    pass

    def _is_code_quality(self, query_name: str, description: str) -> bool:
        """Check if a KICS query is code quality (not security)"""
        query_lower = query_name.lower()
        desc_lower = description.lower()

        # Direct matches against code quality keywords
        for quality_keyword in self.CODE_QUALITY_QUERIES:
            if quality_keyword.lower() in query_lower:
                return True
            if quality_keyword.lower() in desc_lower:
                return True

        # Pattern-based exclusion
        code_quality_patterns = [
            # Best practice/optimization
            "best practice",
            "optimization",
            "performance",
            "cost optimization",
            "resource naming",
            "naming convention",
            "maintainability",
            "readability",
            "code style",
            "code organization",
            "code structure",
            "code layout",
            "code pattern",
            # Formatting/low-impact
            "line length",
            "formatting",
            "format",
            "indentation",
            # Documentation
            "description missing",
            "comment missing",
            "documentation",
            # Tags/metadata (low security impact)
            "missing tags",
            "resource tagging",
            "metadata labels",
            "metadata annotations",
            # Container health/monitoring (important but not security-critical)
            "health check",
            "liveness probe",
            "readiness probe",
            # User/permissions (context-dependent, often false positive)
            "root user",
            "runs as root",
            "user in dockerfile",
        ]

        for pattern in code_quality_patterns:
            if pattern in query_lower or pattern in desc_lower:
                return True

        return False

    def _map_severity(self, kics_severity: str) -> str:
        """Map KICS severity to standard levels"""
        mapping = {
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
        }
        return mapping.get(kics_severity, "medium")


class GrypeScanner(ScannerWrapper):
    """Wrapper for grype vulnerability scanning"""

    component_name = "grype"

    @staticmethod
    def _artifact_path(artifact: Dict[str, Any]) -> str:
        """Return the repository-relative manifest path reported by Grype."""
        for location in artifact.get("locations") or []:
            if not isinstance(location, dict):
                continue
            path = location.get("path") or location.get("accessPath")
            if not path:
                continue
            normalized = str(path).replace("\\", "/")
            while normalized.startswith("./"):
                normalized = normalized[2:]
            return normalized.lstrip("/")
        return ""

    def _add_ai_remediation_fields(
        self,
        finding: Dict[str, Any],
        source: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Grype findings are dependency CVEs; fix is usually a version upgrade."""
        src = source or {}
        vulnerability = src.get("vulnerability", {}) if isinstance(src, dict) else {}
        artifact = src.get("artifact", {}) if isinstance(src, dict) else {}
        fix = vulnerability.get("fix", {}) if isinstance(vulnerability, dict) else {}
        fix_state = fix.get("state") if isinstance(fix, dict) else None
        fix_versions = fix.get("versions") if isinstance(fix, dict) else None

        if fix_state == "fixed" and fix_versions:
            finding["fix_type"] = "upgrade"
            finding["fix_complexity"] = "trivial"
            finding["effort_mins"] = 5
        elif fix_state == "wont-fix":
            finding["fix_type"] = "suppress"
            finding["fix_complexity"] = "moderate"
            finding["effort_mins"] = 15
        else:
            finding["fix_type"] = "upgrade"
            finding["fix_complexity"] = "complex"
            finding["effort_mins"] = 60

        artifact_name = artifact.get("name") if isinstance(artifact, dict) else None
        if artifact_name:
            finding["affected_symbol"] = artifact_name

        ai_ctx: Dict[str, Any] = {}
        artifact_version = artifact.get("version") if isinstance(artifact, dict) else None
        if artifact_name:
            ai_ctx["package"] = artifact_name
        if artifact_version:
            ai_ctx["current_version"] = artifact_version
        if fix_versions:
            ai_ctx["fix_versions"] = fix_versions
        if fix_state:
            ai_ctx["fix_state"] = fix_state
        cvss = vulnerability.get("cvss") if isinstance(vulnerability, dict) else None
        if cvss:
            ai_ctx["cvss"] = cvss
        if ai_ctx:
            finding["ai_context"] = ai_ctx
        return finding

    def is_installed(self) -> bool:
        """Check if grype is installed"""
        try:
            subprocess.run(
                ["grype", "--version"],
                capture_output=True,
                check=True,
                timeout=self._timeout(probe_timeout_seconds()),
            )
            return True
        except subprocess.TimeoutExpired:
            self._fail("probe_timeout")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def install_command(self) -> str:
        """Return installation command"""
        return "brew install grype  # or: curl https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh"

    def _install_dependencies(self, path: str) -> None:
        """Install project dependencies so grype/syft can enumerate packages."""
        if os.environ.get("SOURCEBASTION_SCAN_OFFLINE") == "1":
            # Directory catalogers read pinned manifests/lockfiles directly.
            # A hosted checkout is immutable and must never execute installers.
            return
        p = Path(path)
        installers = [
            (p / "package-lock.json", None),
            (p / "yarn.lock",         None),
            (p / "package.json",      ["npm", "install", "--ignore-scripts", "--package-lock-only"]),
            (p / "Pipfile.lock",      ["pipenv", "install", "--deploy"]),
            # `sys.executable -m pip`, not bare `pip`. The images provision pip
            # with `python3 -m ensurepip`, which installs no unversioned `pip`
            # console script, so bare `pip` raised FileNotFoundError here and
            # surfaced as `grype scanner failed (not_installed)` -- naming the
            # wrong tool, since grype was present and working. Every other
            # entry in this list is a genuinely external binary, where a bare
            # name is right; pip is the one that belongs to the interpreter
            # already running us.
            (p / "requirements.txt",  [sys.executable, "-m", "pip", "install", "-r", str(p / "requirements.txt"), "--target", str(p / ".grype-deps")]),
            (p / "go.sum",            ["go", "mod", "download"]),
            (p / "Gemfile.lock",      ["bundle", "install"]),
        ]
        for marker, cmd in installers:
            if marker.exists():
                if cmd is None:
                    return
                logger.info(f"Generating dependency manifest via: {' '.join(cmd)}")
                try:
                    result = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        cwd=path,
                        timeout=self._budget("scan"),
                    )
                except FileNotFoundError:
                    self._fail("not_installed")
                if result.returncode != 0:
                    self._fail("execution_failed")
                return

    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run grype scan"""
        issues, _ = self.scan_with_raw_output(path)
        return issues

    def scan_with_raw_output(self, path: str) -> Tuple[List[Dict[str, Any]], str]:
        """Run grype scan and return raw output file path"""
        if not self.installed():
            self._fail("not_installed")

        with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
            raw_output_path = temp_file.name
        completed = False

        try:
            offline = os.environ.get("SOURCEBASTION_SCAN_OFFLINE") == "1"
            grype_env = dict(os.environ)
            if offline:
                grype_env.update(
                    GRYPE_DB_AUTO_UPDATE="false",
                    GRYPE_CHECK_FOR_APP_UPDATE="false",
                    GRYPE_DB_VALIDATE_AGE="true",
                    GRYPE_DB_VALIDATE_BY_HASH_ON_START="true",
                )
                grype_env.setdefault("GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "120h")
            db_check = subprocess.run(
                ["grype", "db", "status"],
                capture_output=True,
                # Status verifies database integrity; its cost tracks the
                # advisory snapshot, so use setup rather than the version probe.
                timeout=self._budget("setup"),
                env=grype_env,
            )
            if db_check.returncode != 0:
                if offline:
                    logger.error("Offline Grype database is missing, invalid, or stale; refresh the external database")
                    self._fail("execution_failed")
                logger.info("grype database missing, updating...")
                db_update = subprocess.run(
                    ["grype", "db", "update"],
                    capture_output=True,
                    # Setup, not analysis: this cost tracks network throughput
                    # and database size, not the repository being scanned.
                    timeout=self._budget("setup"),
                    env=grype_env,
                )
                if db_update.returncode != 0:
                    self._fail("execution_failed")

            self._install_dependencies(path)

            result = subprocess.run(
                ["grype", "dir:" + path, "-o", "json", "--file", raw_output_path],
                capture_output=True,
                text=True,
                timeout=self._budget("scan"),
                env=grype_env,
            )

            # Exit 1 is a complete report when fail-on-severity is configured.
            if result.returncode not in (0, 1):
                self._fail("execution_failed")

            try:
                with open(raw_output_path) as f:
                    data = json.load(f)
            except FileNotFoundError:
                self._fail("output_missing")

            if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
                self._fail("invalid_output")

            issues = []
            for match in data.get("matches", []):
                vulnerability = match.get("vulnerability", {})
                cve_id = vulnerability.get("id")
                artifact = match.get("artifact", {})
                artifact_name = artifact.get("name", "unknown")
                artifact_path = self._artifact_path(artifact)
                finding = {
                    "type": "Dependency",
                    "rule_id": cve_id or artifact_name,
                    "title": f"{artifact_name} - {cve_id}",
                    "description": vulnerability.get("description", "Known vulnerability in dependency"),
                    "file": artifact_path or "dependency: " + artifact_name,
                    "line": 1,
                    "severity": vulnerability.get("severity", "medium").lower(),
                    "scanner": "grype",
                    "cve_id": cve_id,
                }
                finding = self._add_v2_fields(finding, "dependency")
                finding = self._add_ai_remediation_fields(finding, match)
                issues.append(finding)

            completed = True
            return issues, raw_output_path
        except subprocess.TimeoutExpired:
            self._fail("scan_timeout")
        except json.JSONDecodeError:
            self._fail("invalid_output")
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("execution_failed")
        finally:
            if not completed:
                try:
                    os.unlink(raw_output_path)
                except OSError:
                    pass


class PHPVulnScanner(ScannerWrapper):
    """Custom PHP vulnerability scanner with SQLi, XSS, and command injection detection"""

    component_name = "php-vuln"

    def is_installed(self) -> bool:
        """Check if PHP scanner is available (always available for this package)"""
        return True

    def install_command(self) -> str:
        """Return installation command"""
        return "Included with ez-appsec"

    def scan(self, path: str) -> List[Dict[str, Any]]:
        """Run PHP vulnerability scan"""
        issues, _ = self.scan_with_raw_output(path)
        return issues

    def scan_paths(self, source_root: str, covered_paths: List[str]) -> List[Dict[str, Any]]:
        """Run file-local PHP rules against complete planned PHP files only."""
        try:
            with _scoped_source_tree(source_root, covered_paths) as scoped_root:
                issues, raw_output_path = self.scan_with_raw_output(str(scoped_root))
                try:
                    for finding in issues:
                        finding["file"] = _scoped_result_path(
                            finding.get("file"), scoped_root
                        )
                        finding.setdefault("line", 1)
                        finding.setdefault(
                            "rule_id", finding.get("title") or "custom-php-rule"
                        )
                        self._add_v2_fields(finding, "sast")
                    return issues
                finally:
                    try:
                        os.unlink(raw_output_path)
                    except OSError:
                        pass
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("invalid_output")

    def scan_with_raw_output(self, path: str) -> Tuple[List[Dict[str, Any]], str]:
        """Run PHP vulnerability scan and return raw output file path"""
        try:
            from sourcebastion.php_vuln_scanner_simple import run_php_scanners

            issues = run_php_scanners(path)

            with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
                raw_output_path = temp_file.name
                json.dump({
                    "issues": issues,
                    "total": len(issues),
                    "scanner": "php-vuln-scanner",
                    "language": "php"
                }, temp_file, indent=2)

            return issues, raw_output_path
        except ImportError:
            self._fail("not_installed")
        except ScannerExecutionError:
            raise
        except Exception:
            self._fail("execution_failed")


class GrypeImageScanner:
    """Scans container images for OS-level CVEs using grype."""

    def is_installed(self) -> bool:
        try:
            subprocess.run(["grype", "--version"], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def scan(self, image: str, registry_auth: str = None) -> List[Dict[str, Any]]:
        if not self.is_installed():
            raise ScannerExecutionError("grype-image", "not_installed")

        if not image:
            raise ValueError("Image reference is required (e.g. 'nginx:latest')")

        env = os.environ.copy()
        if registry_auth:
            parts = registry_auth.split(":", 1)
            if len(parts) != 2:
                raise ValueError("--registry-auth must be in user:token format")
            env["GRYPE_REGISTRY_AUTH_USERNAME"] = parts[0]
            env["GRYPE_REGISTRY_AUTH_PASSWORD"] = parts[1]

        with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
            raw_output_path = temp_file.name

        try:

            db_check = subprocess.run(["grype", "db", "status"], capture_output=True, env=env)
            if db_check.returncode != 0:
                logger.info("grype database missing, updating...")
                subprocess.run(["grype", "db", "update"], capture_output=True, timeout=120, env=env)

            # grype exits non-zero when it finds vulns; we read findings from
            # --file regardless, so we don't check returncode. We only surface
            # an error if the output file is missing entirely (grype crashed
            # before writing it).
            proc = subprocess.run(
                ["grype", image, "-o", "json", "--file", raw_output_path],
                capture_output=True,
                text=True,
                timeout=600,
                env=env,
            )

            try:
                with open(raw_output_path) as f:
                    data = json.load(f)
            except FileNotFoundError:
                raise ScannerExecutionError("grype-image", "output_missing") from None

            if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
                raise ScannerExecutionError("grype-image", "invalid_output")

            issues = []
            for match in data.get("matches", []):
                vulnerability = match.get("vulnerability", {})
                artifact = match.get("artifact", {})
                artifact_name = artifact.get("name", "unknown")
                artifact_version = artifact.get("version", "")
                cve_id = vulnerability.get("id") or artifact_name
                rule_id = f"{cve_id}:{artifact_name}@{artifact_version}"
                severity_raw = (vulnerability.get("severity") or "medium").lower()
                if severity_raw not in ("low", "medium", "high", "critical"):
                    severity_raw = "medium"

                finding = {
                    "type": "Dependency",
                    "category": "container_scanning",
                    "rule_id": rule_id,
                    "title": f"{artifact_name} - {vulnerability.get('id', 'unknown')}",
                    "description": vulnerability.get("description", "Known vulnerability in container image package"),
                    "file": f"image: {image}",
                    "line": 1,
                    "severity": severity_raw,
                    "scanner": "grype",
                    "cve_id": cve_id,
                    "cve": vulnerability.get("id"),
                }
                finding["finding_id"] = compute_finding_id(rule_id, finding["file"], finding["line"])
                finding["schema_version"] = "2"
                issues.append(finding)

            return issues
        except subprocess.TimeoutExpired:
            raise ScannerExecutionError("grype-image", "scan_timeout") from None
        except json.JSONDecodeError:
            raise ScannerExecutionError("grype-image", "invalid_output") from None
        except ScannerExecutionError:
            raise
        except Exception:
            raise ScannerExecutionError("grype-image", "execution_failed") from None
        finally:
            try:
                os.unlink(raw_output_path)
            except OSError:
                pass


class ExternalScannerManager:
    """Manages all external scanners"""

    def __init__(self, enabled_scanners: Optional[List[str]] = None, scanner_settings: Optional[dict] = None,
                 max_workers: Optional[int] = None):
        """
        Initialize scanner manager

        Args:
            enabled_scanners: List of scanner names to enable (None = all)
        """
        if max_workers is None:
            max_workers = configured_scanner_concurrency()
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= MAX_SCANNER_CONCURRENCY:
            raise ValueError("scanner concurrency must be between 1 and 10")
        self.max_workers = max_workers
        # Refuse a bad probe ceiling here, as a configuration error, rather
        # than at the first probe.
        probe_timeout_seconds()
        self.scanners = {
            "gitleaks": GitleaksScanner(),
            "semgrep": SemgrepScanner(),
            "php-vuln": PHPVulnScanner(),
            "kics": KicsScanner(),
            "grype": GrypeScanner(),
        }

        if enabled_scanners:
            for scanner_name in self.scanners:
                self.scanners[scanner_name].enabled = scanner_name in enabled_scanners

        for scanner_name, settings in (scanner_settings or {}).items():
            scanner = self.scanners.get(scanner_name)
            if scanner is not None:
                scanner.configure_timeouts(settings)
    
    def get_installed(self) -> Dict[str, bool]:
        """Get status of all scanners"""
        return {
            name: scanner.is_installed()
            for name, scanner in self.scanners.items()
        }
    
    def get_install_instructions(self) -> str:
        """Get installation instructions for missing scanners"""
        instructions = []
        for name, scanner in self.scanners.items():
            if not scanner.is_installed():
                instructions.append(f"{name}: {scanner.install_command()}")
        
        return "\n".join(instructions)
    
    def scan_all(self, path: str) -> List[Dict[str, Any]]:
        """Run all enabled scanners, failing if any component is incomplete."""
        if self.max_workers > 1:
            issues, _ = self._scan_parallel(path, raw=False)
            return issues
        self._probe_enabled()
        all_issues = []
        
        for name, scanner in self.scanners.items():
            if scanner.enabled:
                logger.info(f"Running {name} scan...")
                try:
                    issues = scanner.scan(path)
                except ScannerExecutionError:
                    raise
                except Exception:
                    raise ScannerExecutionError(name, "execution_failed") from None
                all_issues.extend(issues)
                logger.info(f"{name} found {len(issues)} issues")
        
        return all_issues
    
    def scan_all_with_raw_outputs(self, path: str) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """Run enabled scanners and return outputs only after all complete."""
        if self.max_workers > 1:
            return self._scan_parallel(path, raw=True)
        self._probe_enabled()
        all_issues = []
        raw_outputs = {}
        
        for name, scanner in self.scanners.items():
            if scanner.enabled:
                logger.info(f"Running {name} scan...")
                try:
                    issues, raw_path = scanner.scan_with_raw_output(path)
                except ScannerExecutionError:
                    for completed_path in raw_outputs.values():
                        try:
                            os.unlink(completed_path)
                        except OSError:
                            pass
                    raise
                except Exception:
                    for completed_path in raw_outputs.values():
                        try:
                            os.unlink(completed_path)
                        except OSError:
                            pass
                    raise ScannerExecutionError(name, "execution_failed") from None
                all_issues.extend(issues)
                if raw_path:
                    raw_outputs[name] = raw_path
                logger.info(f"{name} found {len(issues)} issues")
        
        return all_issues, raw_outputs

    def _probe_enabled(self) -> None:
        """Probe each enabled tool once, one at a time, before any scan starts.

        The probe runs outside each tool's scan, so it maps unexpected errors to
        a stable code itself, as the scan loops do for the scan.
        """
        for name, scanner in self.scanners.items():
            probe = getattr(scanner, "installed", None)
            if scanner.enabled and probe is not None:
                try:
                    probe()
                except ScannerExecutionError:
                    raise
                except Exception:
                    raise ScannerExecutionError(name, "execution_failed") from None

    def _scan_parallel(self, path: str, *, raw: bool) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """Bound concurrent tools and retain configured-order aggregation."""
        enabled = [(name, scanner) for name, scanner in self.scanners.items() if scanner.enabled]
        if not enabled:
            return [], {}
        self._probe_enabled()
        created_outputs = []

        def run(name, scanner):
            logger.info("Running %s scan...", name)
            try:
                result = scanner.scan_with_raw_output(path) if raw else (scanner.scan(path), None)
                issues, raw_path = result
                if raw_path:
                    created_outputs.append(raw_path)
                logger.info("%s found %s issues", name, len(issues))
                return issues, raw_path
            except ScannerExecutionError:
                raise
            except Exception:
                raise ScannerExecutionError(name, "execution_failed") from None

        pool = ThreadPoolExecutor(max_workers=min(self.max_workers, len(enabled)))
        futures = []
        completed = []
        success = False
        try:
            for name, scanner in enabled:
                futures.append(pool.submit(run, name, scanner))
            # Completion order must not change findings or raw-output ordering.
            for future in as_completed(futures):
                future.result()
            completed = [future.result() for future in futures]
            success = True
        finally:
            # Wait for already-running tools (each keeps its component timeout)
            # before deleting outputs; queued work is cancelled on any failure.
            pool.shutdown(wait=True, cancel_futures=not success)
            if raw and not success:
                for raw_path in created_outputs:
                    try:
                        os.unlink(raw_path)
                    except OSError:
                        pass
        issues = [finding for findings, _ in completed for finding in findings]
        outputs = {name: raw_path for (name, _), (_, raw_path) in zip(enabled, completed) if raw_path}
        return issues, outputs
