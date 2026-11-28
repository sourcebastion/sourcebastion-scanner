"""Score a frozen external public-key corpus without retaining fixture values."""
import base64
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from sourcebastion.external_scanners import GitleaksScanner


REVISION = "65ca494727a52944c204441c860b039e6786b99b"
FILES = {
    "ed25519": ("ed25519_test.json", "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3"),
    "ed448": ("ed448_test.json", "3b3c7995853deb2fbbb49fba0fd292f314dc081f9154bd33252f294ca211289a"),
    "x25519": ("x25519_asn_test.json", "810a65ec0fc0c0f46bf6bf26b71675d01f5409dbfac781ad0ea9273d5d08d660"),
    "x448": ("x448_asn_test.json", "8990d57f222f3fb68c34ac4a52dc89e8eba100724e15a6821bab626e2f7e6be5"),
}
PACK_SIZE = 64
HIGH = {"v1:public-key", "v1:placeholder"}


def public_values(path, algorithm):
    name, digest = FILES[algorithm]
    data = (path / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Corpus digest did not match {name}")
    groups = json.loads(data)["testGroups"]
    values = (
        [group["publicKeyDer"] for group in groups if any(case["result"] == "valid" for case in group["tests"])]
        if algorithm.startswith("ed")
        else [case["public"] for group in groups for case in group["tests"] if case["result"] == "valid"]
    )
    return list(dict.fromkeys(base64.b64encode(bytes.fromhex(value)).decode() for value in values))


def normalized(rows, exclude=()):
    return Counter(
        json.dumps({key: value for key, value in row.items() if key not in exclude}, sort_keys=True)
        for row in rows
    )


def run_pack(keys, algorithm, pack):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, ed448, x25519, x448

    factory, length = {
        "ed25519": (ed25519.Ed25519PrivateKey, 32), "ed448": (ed448.Ed448PrivateKey, 57),
        "x25519": (x25519.X25519PrivateKey, 32), "x448": (x448.X448PrivateKey, 56),
    }[algorithm]
    name = f'{algorithm.upper()}_{"VERIFICATION" if algorithm.startswith("ed") else "RECIPIENT"}_KEY'
    seed = hashlib.sha512(f"m067-guard-rfc8410-{algorithm}-{pack}".encode()).digest()
    guard_key = factory.from_private_bytes(seed[:length])
    private = base64.b64encode(guard_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )).decode()
    neighboring = base64.b64encode(guard_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    token = "ghp_" + hashlib.sha256(seed).hexdigest()[:36]
    sandbox = "sk_test_" + hashlib.sha256(seed + b"sandbox").hexdigest()[:48]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for index, key in enumerate(keys):
            (root / f"case-{index:03d}.env").write_text(f'{name}="{key}"\n')
        guards = {
            "guard-private.env": f'{name}="{private}"\n',
            "guard-compound.env": f'{name}="{neighboring}"; GITHUB_TOKEN="{token}"\n',
            "guard-wrong-name.env": f'SERVICE_API_KEY="{neighboring}"\n',
            "guard-sandbox.env": f'STRIPE_PUBLISHABLE_KEY="{sandbox}"\n',
        }
        for path, content in guards.items():
            (root / path).write_text(content)
        scanner = GitleaksScanner()
        with patch("sourcebastion.external_scanners.gitleaks_benign_codes", return_value={}):
            baseline = scanner.scan_current_tree(directory)
        enhanced = scanner.scan_current_tree(directory)
        repeat = scanner.scan_current_tree(directory)
        encoded = normalized(enhanced)
        assert encoded == normalized(repeat)
        assert normalized(enhanced, ("secret_likelihood",)) == normalized(baseline, ("secret_likelihood",))
        fixture_values = (*keys, private, neighboring, token, sandbox)
        assert all(not any(value in row for value in fixture_values) for row in encoded)
        public = [row for row in enhanced if row["file"] not in guards]
        guard_rows = [row for row in enhanced if row["file"] in guards]
        high = [row for row in public if row.get("secret_likelihood") in HIGH]
        assert len(high) == len({row["file"] for row in high})
        return Counter(
            cases=len(keys), detected=len({row["file"] for row in public}), high=len(high),
            guard_cases=len(guards), guard_detected=len({row["file"] for row in guard_rows}),
            guard_high=sum(row.get("secret_likelihood") in HIGH for row in guard_rows),
            baseline_high=sum(row.get("secret_likelihood") in HIGH for row in baseline),
        )


def main():
    data = Path(sys.argv[1])
    families = {}
    for algorithm in FILES:
        keys = public_values(data, algorithm)
        counts = Counter()
        for offset in range(0, len(keys), PACK_SIZE):
            counts.update(run_pack(keys[offset:offset + PACK_SIZE], algorithm, offset // PACK_SIZE))
        families[algorithm] = dict(counts)
    totals = Counter()
    for counts in families.values():
        totals.update(counts)
    highs = totals["high"] + totals["guard_high"]
    precision = totals["high"] / highs if highs else None
    interval = None
    if precision is not None:
        z = 1.959963984540054
        denominator = 1 + z**2 / highs
        center = (precision + z**2 / (2 * highs)) / denominator
        spread = z * math.sqrt(precision * (1 - precision) / highs + z**2 / (4 * highs**2)) / denominator
        interval = [round(max(0.0, center - spread), 6), round(min(1.0, center + spread), 6)]
    passes = (
        highs >= 20 and precision >= 0.95
        and totals["guard_detected"] == totals["guard_cases"] and not totals["guard_high"]
    )
    result = {
        "corpus_revision": REVISION,
        "gitleaks": subprocess.check_output(["gitleaks", "version"], text=True).strip(),
        "fixture_groups": families,
        "totals": dict(totals),
        "high_precision": precision, "wilson_95_percent": interval,
        "passes_high_gate": passes,
        "repeat_rows_unchanged": True, "non_annotation_fields_unchanged": True,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if passes else 1


if __name__ == "__main__":
    sys.exit(main())
