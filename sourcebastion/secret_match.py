"""Kingfisher adapter pieces for the hosted cross-detector match (M068 S02).

Values never leave the scan. Each detector's reported value becomes an HMAC
digest under a key made for that scan, held in memory. This module creates
those digests and reduces Kingfisher's report to its location rows. The
correlation policy that combines them with Gitleaks' findings is
platform-owned (M066): it runs inside the same isolated scanner process and
returns only redacted findings.
"""
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional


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
