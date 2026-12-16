"""Hosted FP-001: evaluate the reviewed native predicate without suppressing a row."""

import json
import re
from collections import defaultdict


# False Positive Rules v0.1.0, gitleaks/openclaw.toml. No runtime fetch.
RULESET = "d2046a7f38563281e648c742bcdb26e79722af08"
_PATH = re.compile(r"(?:^|/)ui/src/i18n/\.i18n/[a-zA-Z-]+\.tm\.jsonl\Z")
_CACHE = re.compile(r'cache_key":"([a-f0-9]{64})"')
_LOCATION = ("StartLine", "EndLine", "StartColumn", "EndColumn")


def read_matches(encoded, root, digester, scoped_path):
    rows = json.loads(encoded)
    if not isinstance(rows, list):
        raise ValueError("invalid Gitleaks report")
    matches, candidates = [], {}
    digests = [] if digester is not None else None
    positions = defaultdict(set)
    ambiguous = set()
    seen = {}
    for index, row in enumerate(rows):
        path = scoped_path(row["File"], root)
        rule = row["RuleID"]
        secret, match = row.get("Secret"), row.get("Match")
        location = tuple(row.get(key) for key in _LOCATION)
        line, end_line, column, end_column = location
        group = (path, rule, line)
        if (not all(type(n) is int and 1 <= n <= 2**31 - 1 for n in location)
                or end_line != line or end_column < column or column in positions[group]):
            ambiguous.add(group)
        positions[group].add(column)
        if rule == "generic-api-key" and _PATH.search(path) and isinstance(match, str):
            cache = _CACHE.fullmatch(match)
            if cache and cache[1] == secret and group not in ambiguous:
                candidates[index] = group

        if digests is not None:
            key = (path, rule, location)
            try:
                if key in seen:
                    digests[seen[key]] = None
                    digests.append(None)
                else:
                    seen[key] = index
                    digests.append(digester(secret))
            except Exception:
                digests = None  # Optional correlation cannot discard detector results.

        # Reproduce the stock redacted generic assignment for the likelihood
        # observer. Never pass through arbitrary other fields or raw context.
        redacted = "REDACTED"
        if (rule == "generic-api-key" and isinstance(secret, str) and secret
                and isinstance(match, str) and secret in match):
            redacted = match.replace(secret, "REDACTED")
        matches.append(dict(File=path, RuleID=rule, Entropy=row.get("Entropy"),
                            Secret="REDACTED", Match=redacted, **dict(zip(_LOCATION, location))))

    return matches, [i for i, group in candidates.items() if group not in ambiguous], digests


def annotate(issues, candidates):
    for index in candidates:
        issues[index]["false_positive_evidence_v1"] = {"rule_id": "FP-001", "ruleset_commit": RULESET}
