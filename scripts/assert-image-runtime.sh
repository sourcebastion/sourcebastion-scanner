#!/usr/bin/env bash
# Verify the final image identity, Python pin and runtime contents.
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo "usage: $0 IMAGE" >&2
  exit 2
fi
image=$1
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
expected_python="$(python3 "$root/scripts/python_version.py" current)"
docker run --rm -i --network none --entrypoint python3 "$image" - "$expected_python" \
  "$(cat "$root/.github/bundled-native-libraries.json")" \
  "$(cat "$root/third-party-notices/manifest.json")" \
  "$(cat "$root/.github/scanner-versions.json")" \
  "$(sha256sum "$root/third-party-notices/SOURCE-AVAILABILITY.md")" <<'PY'
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

assert os.getuid() != 0, "image defaults to root"
assert pwd.getpwuid(os.getuid()).pw_name == "sourcebastion", "wrong default user"
assert os.environ.get("HOME") == "/home/sourcebastion", "wrong HOME"
assert Path.cwd() == Path("/scan"), "wrong working directory"
assert tuple(sys.version_info[:3]) == tuple(map(int, sys.argv[1].split("."))), "wrong Python version"
for directory in [Path("/scan"), Path.home() / ".cache"]:
    with tempfile.TemporaryFile(dir=directory) as handle:
        handle.write(b"runtime write probe")
assert importlib.util.find_spec("pip") is not None, "pip required for dependency discovery"
for executable in ["npm", "gitleaks", "grype", "kics", "opengrep", "sourcebastion"]:
    assert shutil.which(executable), f"missing runtime tool: {executable}"
assert not shutil.which("semgrep") and importlib.util.find_spec("semgrep") is None
assert not Path("/usr/local/share/sast-rules/ruby.yml").exists()
opengrep_pin = json.loads(sys.argv[4])["opengrep"]
asset_arch = {"x86_64": "x86", "aarch64": "aarch64"}[platform.machine()]
with Path(shutil.which("opengrep")).open("rb") as binary:
    digest = hashlib.file_digest(binary, "sha256").hexdigest()
assert digest == opengrep_pin[f"linux_{asset_arch}_sha256"], "wrong OpenGrep binary"
assert subprocess.check_output(["opengrep", "--version"], text=True).strip() == opengrep_pin["version"]
for executable in ["gcc", "g++", "make", "rustc"]:
    assert not shutil.which(executable), f"unexpected build tool: {executable}"
assert not Path("/app/setup.py").exists(), "build context leaked into runtime"
# Inspect installed wheel data without loading any bundled shared library.
notices = Path("/usr/local/share/sourcebastion/third-party-notices")
engine_notices = notices / f"opengrep-{opengrep_pin['version']}"
for name in ("LICENSE", "COPYRIGHT", "NOTICE.md"):
    assert (engine_notices / name).stat().st_size > 0, f"missing OpenGrep {name}"
manifest = json.loads((notices / "manifest.json").read_text())
assert manifest == json.loads(sys.argv[3]), "wrong retained notice manifest"
# Every bundled scanner tool must carry a retained license notice. gitleaks and
# Grype are pinned by version; KICS is pinned by image digest and keyed by its
# release version. This closes the gap where a new bundled binary could ship
# without a notice and still pass presence-only checks.
pins = json.loads(sys.argv[4])
for tool in ("gitleaks", "grype"):
    component = next((c for c in manifest["components"]
                      if c["id"] == f"{tool}-{pins[tool]['version']}"), None)
    assert component is not None and "LICENSE" in component["license_files"], \
        f"bundled tool lacks retained notice: {tool}"
assert any(c["id"].startswith("kics-") and "LICENSE" in c["license_files"]
           for c in manifest["components"]), "bundled KICS lacks retained notice"
availability = hashlib.sha256((notices / "SOURCE-AVAILABILITY.md").read_bytes()).hexdigest()
assert availability == sys.argv[5].split()[0], "wrong source directions"
covered = set()
for component in manifest["components"]:
    for name, digest in component["license_files"].items():
        actual = hashlib.sha256((notices / component["id"] / name).read_bytes()).hexdigest()
        assert actual == digest, f"missing/changed license: {component['id']}/{name}"
    covered.update(component["native_sha256"])
observed = []
for distribution in importlib.metadata.distributions():
    for member in distribution.files or []:
        path = Path(str(member))
        vendored = any(part.endswith(".libs") for part in path.parts[:-1])
        vendored |= "/semgrep/bin/libs/" in "/" + str(member)
        vendored |= path.name.startswith("lib") and ".so" in path.name
        if not vendored or ".so" not in path.name:
            continue
        raw = distribution.locate_file(member).read_bytes()
        assert raw.startswith(b"\x7fELF"), f"non-ELF bundled library: {member}"
        digest = hashlib.sha256(raw).hexdigest()
        assert digest in covered, f"bundled library lacks retained notice: {member}"
        observed.append({"distribution": re.sub(r"[-_.]+", "-", distribution.metadata["Name"]).lower(),
                         "version": distribution.version, "path": str(member),
                         "bytes": len(raw), "sha256": digest})
target = "musllinux_1_2_" + platform.machine()
expected = [{key: row[key] for key in ("distribution", "version", "path", "bytes", "sha256")}
            for row in json.loads(sys.argv[2])["targets"][target]
            if row["distribution"] == "pydantic-core"]
# Wheel installers spread .data/{purelib,platlib} into site-packages (PEP 427).
# Keep the file's installed path, owner, version, size and bytes exact.
def installed_native_path(path):
    return re.sub(r"^[^/]+\.data/(?:purelib|platlib)/", "", path)

for row in expected:
    row["path"] = installed_native_path(row["path"])
order = lambda row: (row["distribution"], row["path"])
if sorted(observed, key=order) != sorted(expected, key=order):
    print("Expected bundled natives:", json.dumps(sorted(expected, key=order)))
    print("Observed bundled natives:", json.dumps(sorted(observed, key=order)))
    raise AssertionError("installed bundled native set differs from reviewed manifest")
print(f"{target}: {len(observed)} bundled native files, retained licenses and source directions verified")
print(f"sourcebastion user, Python {sys.argv[1]}, writable scan/cache paths and runtime-only contents verified")
PY
