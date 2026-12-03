"""Match Kingfisher's secret findings with Gitleaks' inside one scan (M068 S02).

Values never leave the scan. Each detector's reported value becomes an HMAC
digest under a key made for that scan, held in memory, and only redacted
findings are returned.

An occurrence both detectors report at the same path and line with the same
value is one finding. It keeps its Gitleaks identity and lists both detectors
(D15). Everything else stays separate: two values on one line, one value in two
places, and a value one detector reports on another line or without a value.
Kingfisher-only findings are kept only for provider-specific rules (D16, with
D18's definition) and are marked not assessed (D14).
"""
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from sourcebastion.schema import compute_finding_id

# D18 (R1 (a)): a rule is provider-specific when it matches one issuing
# service's credential format. These markers name the other two families, as
# in S01's aggregation.
GENERIC = ("generic", "entropy", "keyword")
FORMAT = ("private-key", "privatekey", "jwt", "password", "connection-string", "credential-uri", "curl-auth",
          "basic-auth", "uri", "jdbc", "ldap", "ftp", "redis", "postgres", "mongodb", "sqlserver", "mysql", "odbc")
# Kingfisher drops these namespaces from a rule's display name.
_NAMESPACES = ("betterleaks.", "veles.")
NOT_ASSESSED = "not_assessed"


def _has(name: str, markers) -> bool:
    return any(re.search(r"(?<![a-z0-9])" + re.escape(marker) + r"(?![a-z0-9])", name) for marker in markers)


def rule_family(rule: str) -> str:
    """"provider", "format" or "generic" for a Kingfisher rule name.

    Markers match as whole words anywhere in the name, because Kingfisher's own
    rules are dotted: kingfisher.connection-string.password.unquoted is a
    password rule.
    """
    name = rule.lower()
    for namespace in _NAMESPACES:
        name = name.removeprefix(namespace)
    if _has(name, GENERIC):
        return "generic"
    if _has(name, FORMAT):
        return "format"
    return "provider"


class ValueDigester:
    """Digests values under a key that exists only for one scan.

    The value is hashed exactly as the detector reported it. Normalizing it,
    even by trimming whitespace, would make distinct values one occurrence and
    drop a Kingfisher-only finding.
    """

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def __call__(self, value: Any) -> Optional[bytes]:
        if not isinstance(value, str) or not value:
            return None
        return hmac.new(self._key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()


@dataclass(frozen=True)
class KingfisherRow:
    """One Kingfisher finding, reduced to its location and value digest."""

    rule: str
    path: str
    line: int
    column: int
    digest: Optional[bytes] = field(repr=False, compare=False)


def parse_kingfisher(report: str, relative: Callable[[Any], str], digest: ValueDigester) -> List[KingfisherRow]:
    """Kingfisher's JSON report, which holds exactly one envelope.

    Raises ValueError, never with report content, when the report isn't one.
    """
    documents = [json.loads(line) for line in report.splitlines() if line.strip()]
    if len(documents) != 1 or not isinstance(documents[0], dict) or not isinstance(
            documents[0].get("findings"), list):
        raise ValueError("unexpected Kingfisher report")
    rows = []
    for item in documents[0]["findings"]:
        rule = item.get("rule") if isinstance(item, dict) else None
        found = item.get("finding") if isinstance(item, dict) else None
        name = rule.get("name") if isinstance(rule, dict) else None
        line, column = (found.get(key) if isinstance(found, dict) else None for key in ("line", "column_start"))
        if (not isinstance(name, str) or not name or type(line) is not int or line < 1
                or type(column) is not int or column < 0):
            raise ValueError("unexpected Kingfisher finding")
        rows.append(KingfisherRow(name, relative(found.get("path")), line, column, digest(found.get("snippet"))))
    return rows


def _kingfisher_finding(rule_id: str, rule: str, path: str, line: int) -> Dict[str, Any]:
    return {
        "type": "Secrets",
        "rule_id": rule_id,
        "title": f"Exposed {rule}",
        "description": "Potential secret found; detected value redacted.",
        "file": path,
        "line": line,
        "severity": "critical",
        "scanner": "kingfisher",
        "detector_sources": ["kingfisher"],
        "assessment": NOT_ASSESSED,
        "finding_id": compute_finding_id(rule_id, path, line),
        "category": "hardcoded-secret",
        "schema_version": "2",
    }


def match(gitleaks: List[Dict[str, Any]], gitleaks_digests: List[Optional[bytes]],
          rows: List[KingfisherRow]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return Gitleaks' findings with their detector sources, and the
    Kingfisher-only findings to keep.

    Neither input order nor completion order changes the result.
    """
    if len(gitleaks) != len(gitleaks_digests):
        raise ValueError("every Gitleaks finding needs a digest slot")
    seen_by_kingfisher = {(row.path, row.line, row.digest) for row in rows if row.digest is not None}
    seen_by_gitleaks = set()
    annotated = []
    for finding, digest in zip(gitleaks, gitleaks_digests):
        occurrence = (finding.get("file"), finding.get("line"), digest)
        both = digest is not None and occurrence in seen_by_kingfisher
        if digest is not None:
            seen_by_gitleaks.add(occurrence)
        annotated.append({**finding, "detector_sources": ["gitleaks", "kingfisher"] if both else ["gitleaks"]})

    # A repeated report of one occurrence counts once. Distinct occurrences of
    # one rule on one line are numbered by position, never by value (D15).
    kept = sorted({(row.path, row.line, row.column, row.rule) for row in rows
                   if (row.digest is None or (row.path, row.line, row.digest) not in seen_by_gitleaks)
                   and rule_family(row.rule) == "provider"})
    ordinal: Dict[Tuple[str, int, str], int] = {}
    only = []
    for path, line, _, rule in kept:
        number = ordinal[(path, line, rule)] = ordinal.get((path, line, rule), 0) + 1
        rule_id = f"kingfisher:{rule}" + (f"#{number}" if number > 1 else "")
        only.append(_kingfisher_finding(rule_id, rule, path, line))
    return annotated, only
