"""Advisory reason codes derived from the redacted Gitleaks report."""

import base64
import binascii
import math
import os
from pathlib import PurePosixPath
import re
import stat
from contextlib import ExitStack


_PATH_CLASSES = {
    "test": {"test", "tests", "__tests__", "fixtures", "testdata"},
    "documentation": {"doc", "docs", "documentation", "example", "examples", "samples"},
    "vendor": {"vendor", "vendored", "third_party", "node_modules"},
    "generated": {"generated", "__generated__"},
}

# Use known IDs from the pinned upstream rules. A repository can define
# additional IDs, so a name that merely has a provider prefix proves nothing.
_CREDENTIAL_RULES = {
    "aws-access-token", "aws-amazon-bedrock-api-key-long-lived",
    "aws-amazon-bedrock-api-key-short-lived", "gcp-api-key", "github-app-token",
    "github-fine-grained-pat", "github-oauth", "github-pat", "github-refresh-token",
    "jwt", "jwt-base64", "private-key", "slack-app-token", "slack-bot-token",
    "slack-config-access-token", "slack-config-refresh-token",
    "slack-legacy-bot-token", "slack-legacy-token", "slack-legacy-workspace-token",
    "slack-user-token", "slack-webhook-url", "stripe-access-token",
}

_MAX_FILE_BYTES = 64 * 1024
_MAX_EXACT_CHECKS = 128
_PUBLISHABLE_ASSIGNMENT = re.compile(
    rb"(?:(?P<stripe>stripe_publishable_key|stripe_public_key)"
    rb"|(?P<clerk>(?:next_public_|vite_)?clerk_publishable_key)"
    rb"|(?P<supabase>(?:next_public_|vite_)?supabase_publishable_key)"
    rb"|(?P<ed25519>ed25519_verification_key)|(?P<ed448>ed448_verification_key)"
    rb"""|(?P<x25519>x25519_recipient_key)|(?P<x448>x448_recipient_key))[ \t]*[:=][ \t]*['"]?""",
    re.IGNORECASE,
)
_STRIPE_PUBLISHABLE_KEY = re.compile(rb"pk_(?:test|live)_[A-Za-z0-9]{24,128}")
_SUPABASE_PUBLISHABLE_KEY = re.compile(rb"sb_publishable_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}")
_CLERK_DEV_HOST = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.clerk\.accounts\.dev\$")
_PLACEHOLDER = re.compile(rb"(?:YOUR_(?:SERVICE_)?API_KEY_HERE|<your-api-key>|<your-key>)", re.IGNORECASE)
# RFC 8410 section 4 specifies SubjectPublicKeyInfo with absent parameters
# and a byte-aligned BIT STRING. Each bounded DER form has a fixed header.
_PUBLIC_KEY_DER = {
    "x25519": (bytes.fromhex("302a300506032b656e032100"), 32),
    "x448": (bytes.fromhex("3042300506032b656f033900"), 56),
    "ed25519": (bytes.fromhex("302a300506032b6570032100"), 32),
    "ed448": (bytes.fromhex("3043300506032b6571033a00"), 57),
}


def _read_regular_file(root, file_path, scan_started_ns):
    parts = PurePosixPath(file_path).parts
    if not parts or parts[0] == "/" or any(part in {"..", ".git"} for part in parts):
        return b""
    if not hasattr(os, "O_NOFOLLOW"):
        return b""
    with ExitStack() as descriptors:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        descriptors.callback(os.close, fd)
        for name in parts[:-1]:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            descriptors.callback(os.close, fd)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        descriptors.callback(os.close, fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE_BYTES
                or max(info.st_mtime_ns, info.st_ctime_ns) > scan_started_ns):
            return b""
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(_MAX_FILE_BYTES + 1)
        final = os.fstat(fd)
        stable = (info.st_size, info.st_mtime_ns, info.st_ctime_ns) == (
            final.st_size, final.st_mtime_ns, final.st_ctime_ns
        )
        return data if stable and len(data) <= _MAX_FILE_BYTES else b""


def _is_publishable_key(family, value):
    if family == "stripe":
        return _STRIPE_PUBLISHABLE_KEY.fullmatch(value) is not None
    if family == "supabase":
        # The opaque shape identifies a client key. The application's row
        # access policies still govern who can read or write data.
        return _SUPABASE_PUBLISHABLE_KEY.fullmatch(value) is not None
    if family == "clerk" and value.startswith(b"pk_test_") and len(value) <= 128:
        payload = value[len(b"pk_test_"):]
        try:
            hostname = base64.b64decode(payload, validate=True)
        except binascii.Error:
            return False
        return base64.b64encode(hostname) == payload and _CLERK_DEV_HOST.fullmatch(hostname) is not None
    return False


def _is_der_public_key(family, value):
    header, key_size = _PUBLIC_KEY_DER[family]
    der_size = len(header) + key_size
    if len(value) != 4 * ((der_size + 2) // 3):
        return False
    try:
        der = base64.b64decode(value, validate=True)
    except binascii.Error:
        return False
    return len(der) == der_size and der.startswith(header) and base64.b64encode(der) == value


def gitleaks_benign_codes(root, findings, *, scan_started_ns):
    """Inspect a bounded set of exact, single-line generic matches in the scanned tree.

    History findings never use this function. The already-redacted detector
    output supplies the match context and coordinates, never the candidate.
    Only categorical decisions leave the scanner.
    """
    credential_lines = {
        (path, match["StartLine"])
        for path, match in findings
        if isinstance(match.get("RuleID"), str) and match["RuleID"] in _CREDENTIAL_RULES
        and type(match.get("StartLine")) is int
    }
    candidates = []
    for index, (path, match) in enumerate(findings):
        if match.get("RuleID") != "generic-api-key" or match.get("Secret") != "REDACTED":
            continue
        line, start, end = (match.get(key) for key in ("StartLine", "StartColumn", "EndColumn"))
        enclosing = match.get("Match")
        if (not all(type(n) is int for n in (line, start, end)) or not 1 <= line <= _MAX_FILE_BYTES
                or (path, line) in credential_lines or line != match.get("EndLine")
                or not 1 <= start <= end <= _MAX_FILE_BYTES
                or not isinstance(enclosing, str) or len(enclosing) > 512 or enclosing.count("REDACTED") != 1):
            continue
        # Gitleaks 8.30.1 includes the preceding newline in both byte columns.
        if line > 1:
            start -= 1
            end -= 1
            if start < 1:
                continue
        try:
            before, after = (part.encode("utf-8") for part in enclosing.split("REDACTED"))
        except UnicodeError:
            continue
        # Named publishable assignments are identifiable from the redacted
        # context. Check them before using the remaining budget on broad matches.
        assignment = _PUBLISHABLE_ASSIGNMENT.fullmatch(before)
        family = assignment.lastgroup if assignment else None
        if after in (b'"', b"'"):
            if not before.endswith(after):
                continue
        else:
            # An unquoted value is unambiguous only in a standalone dotenv
            # assignment with a known client-key name.
            name = PurePosixPath(path).name
            if (after not in (b"", b"\r") or not family or not before.rstrip(b" \t").endswith(b"=")
                    or not (name == ".env" or name.startswith(".env.") or name.endswith(".env"))):
                continue
        priority = 2 if family is None else int(family in _PUBLIC_KEY_DER)
        candidates.append((priority, path, line, start, end, index, before, after, family))

    result = {}
    loaded_path = None
    lines = []
    for _, path, line, start, end, index, before, after, family in sorted(candidates)[:_MAX_EXACT_CHECKS]:
        if path != loaded_path:
            loaded_path = path
            try:
                lines = _read_regular_file(root, path, scan_started_ns).split(b"\n")
            except (OSError, ValueError):
                lines = []
        if line > len(lines):
            continue
        source_line = lines[line - 1]
        # Anchor to the exact redacted span. A truncated or changed line is
        # insufficient, including differently encoded detector coordinates.
        if end > len(source_line):
            continue
        span = source_line[start - 1:end]
        if len(span) <= len(before) + len(after) or not span.startswith(before) or not span.endswith(after):
            continue
        if ((after in (b"", b"\r") or family in _PUBLIC_KEY_DER)
                and source_line.removesuffix(b"\r").strip(b" \t") != span.removesuffix(b"\r")):
            continue
        value = span[len(before):len(span) - len(after)]
        if family in _PUBLIC_KEY_DER:
            if _is_der_public_key(family, value):
                result[index] = "v1:public-key"
        elif _is_publishable_key(family, value):
            result[index] = "v1:public-key"
        elif _PLACEHOLDER.fullmatch(value):
            result[index] = "v1:placeholder"
    return result


def gitleaks_likelihood_code(rule_id: object, file_path: object, entropy: object) -> str | None:
    """Classify available evidence without needing the match or secret fields."""
    if not isinstance(rule_id, str):
        return None
    if rule_id in _CREDENTIAL_RULES:
        return "v1:credential-format"
    if rule_id != "generic-api-key":
        return None

    if isinstance(file_path, str) and file_path:
        path = PurePosixPath(file_path.lower())
        directories = set(path.parts[:-1])
        for label, names in _PATH_CLASSES.items():
            if directories & names:
                return f"v1:generic-{label}"
        if path.name.startswith("test_") or path.name.endswith(
            ("_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts")
        ):
            return "v1:generic-test"
    if type(entropy) in (float, int) and 0 < entropy <= 8 and math.isfinite(entropy):
        return "v1:generic-entropy"
    return "v1:generic"
