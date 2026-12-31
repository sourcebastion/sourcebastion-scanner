"""Source-authored semantic fixtures; no whole-corpus or M046 acceptance."""

from collections import Counter
from copy import deepcopy
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tempfile

COLLECTIONS = (
    "roots",
    "analysis_scopes",
    "installed_environments",
    "declarations",
    "input_references",
    "occurrences",
    "relationships",
    "applications",
    "losses",
    "applicability",
    "dependency_selectors",
)
ANCHOR_FIELDS = {
    "roots": ("kind", "path"),
    "analysis_scopes": ("kind",),
    "installed_environments": ("kind",),
    "declarations": ("kind",),
    "input_references": ("kind", "role"),
    "occurrences": ("evidence_kind",),
    "applications": ("ecosystem",),
    "losses": ("dimension", "reason"),
}
ID_FIELDS = frozenset(
    {
        "root_id",
        "analysis_scope_id",
        "installed_environment_id",
        "occurrence_id",
        "relationship_id",
        "parent_id",
        "child_id",
        "selector_id",
    }
)
ID_LIST_FIELDS = frozenset(
    {
        "selection_declaration_ids",
        "root_ids",
        "analysis_scope_ids",
        "installed_environment_ids",
    }
)
EXPECTATIONS = Path("evaluation/m046/canonical-source-expectations-v1.json")
CORPUS = Path("tests/fixtures/inventory/corpus.json")
GO_SOURCE_FILES = frozenset({"go.mod", "go.sum", "main.go", "main_test.go", "toolchain.json", "gomod/main.go", "gomod/main_test.go",
                             "gomod/vendor.go", "gomod/vendor_test.go"})


def render(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def anchor(collection, row, aliases=None):
    # Never bind by equal package name/purl. Grouped lock edges additionally
    # bind the parent through an already uniquely source-bound occurrence.
    value = {key: row[key] for key in ("source", *ANCHOR_FIELDS.get(collection, ()))}
    if collection in {"dependency_selectors", "relationships"}:
        try:
            value["parent_id"] = row["parent_id"] if aliases is None else aliases[row["parent_id"]]
        except KeyError:
            raise ValueError("expectation-unbound-source-anchor") from None
    return render(value)


def normalize(row, aliases):
    result = deepcopy(row)

    def bound(value):
        if value is None:
            return None
        if value not in aliases:
            raise ValueError("expectation-unknown-record-reference")
        return aliases[value]

    if "id" in result:
        result["id"] = bound(result["id"])
    for key in ID_FIELDS & result.keys():
        result[key] = bound(result[key])
    for key in ID_LIST_FIELDS & result.keys():
        # Sorting preserves multiplicity, including duplicate evidence links.
        result[key] = sorted(bound(value) for value in result[key])
    return result


def compare(expected, actual):
    """Compare complete contextual record multisets and coverage/stage fields.

    The caller separately validates the Inventory and controller envelope.
    This finite comparator refuses duplicate source anchors rather than
    guessing which equal-purl occurrence owns a later reference.
    """
    if set(expected["records"]) != set(COLLECTIONS):
        raise ValueError("expectation-collection-contract-mismatch")
    aliases, labels = {}, set()
    for collection in COLLECTIONS:
        wanted, observed = expected["records"][collection], actual[collection]
        if len(wanted) != len(observed):
            raise ValueError("expectation-record-count-mismatch")
        by_anchor = {}
        for row in wanted:
            label, key = row["id"], anchor(collection, row)
            if label in labels or key in by_anchor:
                raise ValueError("expectation-ambiguous-source-anchor")
            labels.add(label)
            by_anchor[key] = label
        seen = set()
        for row in observed:
            key = anchor(collection, row, aliases)
            if key not in by_anchor or key in seen or row["id"] in aliases:
                raise ValueError("expectation-unbound-source-anchor")
            seen.add(key)
            aliases[row["id"]] = by_anchor[key]
    expected_aliases = {label: label for label in labels}
    for collection in COLLECTIONS:
        wanted = Counter(render(normalize(row, expected_aliases)) for row in expected["records"][collection])
        observed = Counter(render(normalize(row, aliases)) for row in actual[collection])
        if observed != wanted:
            raise ValueError("expectation-record-fields-mismatch")
    wanted, observed = deepcopy(expected["coverage"]), deepcopy(actual["coverage"])
    wanted_inputs = Counter(render(normalize(row, expected_aliases)) for row in wanted.pop("inputs"))
    observed_inputs = Counter(render(normalize(row, aliases)) for row in observed.pop("inputs"))
    if wanted != observed or wanted_inputs != observed_inputs:
        raise ValueError("expectation-coverage-mismatch")
    if expected["stages"] != actual["stages"]:
        raise ValueError("expectation-stages-mismatch")


def bounded_file(path, maximum, *, retain=False):
    """Finite trusted-preparation evidence; no persistent cross-call custody."""
    def identity(metadata):
        return tuple(getattr(metadata, field) for field in (
            "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink"
        ))

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        initial = os.fstat(descriptor)
        if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or not 0 < initial.st_size <= maximum:
            raise ValueError("go-preparation-file-contract-refused")
        digest, total, prefix, chunks = hashlib.sha256(), 0, b"", []
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > maximum or total > initial.st_size:
                raise ValueError("go-preparation-file-budget-exceeded")
            digest.update(chunk)
            prefix = (prefix + chunk[:20])[:20]
            if retain:
                chunks.append(chunk)
        if total != initial.st_size or identity(initial) != identity(os.fstat(descriptor)) or identity(initial) != identity(os.lstat(path)):
            raise ValueError("changed-go-preparation-file")
        return {"sha256": digest.hexdigest(), "bytes": total, "identity": identity(initial)}, b"".join(chunks) if retain else prefix
    finally:
        os.close(descriptor)


def bind_go_runtime(binary, preparation):
    from sourcebastion.inventory.go_sources import Runtime

    if not binary.is_absolute() or not preparation.is_absolute():
        raise ValueError("absolute-go-preparation-paths-required")
    manifest_binding, raw = bounded_file(preparation, 1024 * 1024, retain=True)
    manifest = json.loads(raw)
    if manifest["schema_version"] == "sourcebastion.provider-preparation/1":
        assert manifest["status"] == "trusted-preparation-only"
        binary_digest_key, binary_size_key = "go_source_binary_sha256", "go_source_binary_bytes"
    elif manifest["schema_version"] == "sourcebastion.go-image-preparation/1":
        # The release image carries its own maintained helper and build
        # manifest. Bind those bytes directly, without rebuilding a provider
        # or relabelling image evidence as a provider preparation receipt.
        assert "status" not in manifest
        binary_digest_key, binary_size_key = "binary_sha256", "binary_bytes"
    else:
        raise ValueError("unknown-go-preparation-schema")
    assert set(manifest["source_files"]) == GO_SOURCE_FILES
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    assert manifest["architecture"] == architecture and manifest["cgo_enabled"] == "0"
    source = Path("cmd/inventory-provider")
    files, bindings, source_raw = {}, {}, {}
    for name in sorted(GO_SOURCE_FILES):
        binding, content = bounded_file(source / name, 2 * 1024 * 1024, retain=True)
        assert binding["sha256"] == manifest["source_files"][name]
        files[name], bindings[name], source_raw[name] = binding["sha256"], binding, content
    pins = json.loads(source_raw["toolchain.json"])
    assert manifest["go_version"] == pins["version"]
    assert manifest["go_archive_sha256"] == pins[f"linux_{architecture}_sha256"]
    binary_binding, elf = bounded_file(binary, 64 * 1024 * 1024)
    assert elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == {"amd64": 62, "arm64": 183}[architecture]
    assert binary_binding["identity"][2] & 0o111
    assert binary_binding["sha256"] == manifest[binary_digest_key]
    assert binary_binding["bytes"] == manifest[binary_size_key]
    runtime = Runtime(binary, binary_binding["sha256"])

    def unchanged():
        assert bounded_file(binary, 64 * 1024 * 1024)[0] == binary_binding
        assert bounded_file(preparation, 1024 * 1024)[0] == manifest_binding
        for name in GO_SOURCE_FILES:
            assert bounded_file(source / name, 2 * 1024 * 1024)[0] == bindings[name]

    receipt = {
        "preparation_sha256": manifest_binding["sha256"],
        "binary_sha256": runtime.sha256,
        "binary_bytes": binary_binding["bytes"],
        "architecture": architecture,
        "go_version": pins["version"],
        "go_archive_sha256": manifest["go_archive_sha256"],
        "cgo_enabled": "0",
        "source_files": files,
        "scope": "Explicit trusted preparation manifest/source/binary binding with pre/post identity checks; no independent build attestation or persistent custody.",
    }
    return runtime, receipt, unchanged


def fixture_source(case, historical, directory):
    """Materialize only source-authored fixtures, never a customer checkout."""
    files = {row["path"]: row["utf8"] for row in case["fixture_files"]}
    links = case.get("fixture_symlinks", {})
    assert files == historical["files"] and links == historical["symlinks"]
    root = Path(directory)
    sentinel = None
    if links:
        allowed = {
            "symlink-escape": {"requirements.txt": "../outside.txt"},
            "symlink-cycle": {"a": "b", "b": "a"},
        }
        assert links == allowed[case["case"]] and not files
        root = root / "source"
        root.mkdir()
        sentinel = root.parent / "outside.txt"
        sentinel.write_bytes(b"outside-sentinel==9.9.9\n")
    for row in case["fixture_files"]:
        path = Path(row["path"])
        assert not path.is_absolute() and ".." not in path.parts
        content = row["utf8"].encode()
        assert sha(content) == row["sha256"]
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    for name, target in links.items():
        (root / name).symlink_to(target)
    def stable_identity(path):
        metadata = path.lstat()
        # Reading the sentinel may update atime. That observation does not
        # change its bytes, ownership, inode or modification timestamps.
        return tuple(getattr(metadata, field) for field in (
            "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"
        ))

    sentinel_identity = stable_identity(sentinel) if sentinel else None

    def unchanged():
        if links:
            assert {p.name for p in root.iterdir()} == set(links)
            assert all(
                (root / name).is_symlink() and os.readlink(root / name) == target for name, target in links.items()
            )
            assert stable_identity(sentinel) == sentinel_identity
            assert sentinel.read_bytes() == b"outside-sentinel==9.9.9\n"

    # Preserve prior ordinary-fixture identities. Symlink literals are part
    # of the new fixture identities; no outside file is admitted as source.
    identity = {"files": files, "symlinks": links} if links else files
    return root, sha(render(identity)), unchanged


def fixture_case_id(name):
    if type(name) is not str or re.fullmatch(r"[a-z][a-z0-9-]{0,79}", name) is None:
        raise ValueError("invalid-fixture-case-id")
    return name


def begin_fixture(case, progress=None):
    if progress is not None:
        progress.pop("case", None)
    name = fixture_case_id(case["case"])
    if progress is not None:
        progress["case"] = name
    return name


def failure_record(error, case=None):
    record = {"status": "native-source-expectations-failed", "reason": type(error).__name__}
    try:
        record["case"] = fixture_case_id(case)
    except ValueError:
        pass
    return record


def verify(binary, preparation, *, progress=None, upgrade_report=False):
    if sys.flags.optimize:
        raise RuntimeError("optimized-probe-runtime-refused")
    from sourcebastion.inventory import contract
    from sourcebastion.inventory.budget import PipelineBudget
    from sourcebastion.inventory.compose_source import compose_source
    from sourcebastion.inventory.contract import Environment, Inventory, InventoryLimits, Producer, canonical_bytes
    from sourcebastion.inventory.inputs import Source
    from sourcebastion.inventory.registry import DiscoveryConfig, REGISTRY_SHA256

    installed = Path(contract.__file__).resolve().parent
    checkout = Path("sourcebastion/inventory").resolve()
    assert not installed.is_relative_to(Path.cwd().resolve())

    def modules(root):
        return {
            path.relative_to(root).as_posix(): sha(path.read_bytes())
            for path in sorted(root.rglob("*"))
            if path.is_file() and path.suffix in {".py", ".cjs", ".js", ".json", ".mjs"}
        }

    source_modules = modules(checkout)
    assert modules(installed) == source_modules
    go_runtime, go_receipt, go_unchanged = bind_go_runtime(binary, preparation)
    raw = EXPECTATIONS.read_bytes()
    assert len(raw) <= 1024 * 1024
    expectations = json.loads(raw)
    assert expectations["schema_version"] == "m046.canonical-source-expectations/1"
    corpus_raw = CORPUS.read_bytes()
    assert sha(corpus_raw) == expectations["historical_oracle_sha256"]
    historical = {case["id"]: case for case in json.loads(corpus_raw)}
    config = DiscoveryConfig()
    producer = Producer(
        name="native-source-expectations",
        version="1",
        code_sha256=sha(render(source_modules)),
        registry_sha256=REGISTRY_SHA256,
        config_sha256=config.sha256,
    )
    records = []
    names = set()
    for case in expectations["cases"]:
        case_name = begin_fixture(case, progress)
        assert case_name not in names
        names.add(case_name)
        with tempfile.TemporaryDirectory() as directory:
            root, source_sha256, fixture_unchanged = fixture_source(case, historical[case["case"]], directory)
            with Source(root) as source:
                budget = PipelineBudget(source, config=config, deadline=source.deadline)
                value = compose_source(source, source_sha256=source_sha256, producer=producer, config=config, go_runtime=go_runtime, budget=budget)
                after_composition = budget.consumed
                encoded = canonical_bytes(value)
                budget.guard()
                actual = Inventory.model_validate_json(encoded)
                assert set(json.loads(encoded)) == set(COLLECTIONS) | {
                    "schema_version",
                    "source_sha256",
                    "producer",
                    "limits",
                    "environment",
                    "environment_sha256",
                    "coverage",
                    "stages",
                }
                assert actual.source_sha256 == source_sha256 and actual.producer == producer
                assert actual.schema_version == "sourcebastion.inventory/1"
                assert actual.environment == Environment() and actual.environment_sha256 == Environment().sha256
                assert actual.limits == InventoryLimits()
                observed = json.loads(encoded)
                # Upgrade mode retains the actual full record projection even
                # on disagreement, so maintainers can inspect a failed gate.
                # The separate upgrade comparator still fails against the
                # independent base oracle; this never updates expectations.
                disagreement = None
                try:
                    compare(case, observed)
                except ValueError as error:
                    if not upgrade_report:
                        raise
                    disagreement = str(error)
                source.validate()
                budget.guard()
                repeated = compose_source(source, source_sha256=source_sha256, producer=producer, config=config, go_runtime=go_runtime, budget=budget)
                assert canonical_bytes(repeated) == encoded
                source.validate()
                budget.guard()
                assert 0 <= after_composition <= budget.consumed <= budget.maximum == config.semantic_checks
                assert budget.refusal_reason is None
                fixture_unchanged()
            fixture_unchanged()
            records.append({
                "case": case["case"], "inventory_sha256": sha(encoded),
                "observed": {"records": {key: observed[key] for key in COLLECTIONS},
                             "coverage": observed["coverage"], "stages": observed["stages"]},
                "expectation_disagreement": disagreement,
                "cooperative_budget": {
                    "maximum": budget.maximum,
                    "after_composition": after_composition,
                    "after_repeat": budget.consumed,
                    "config_sha256": config.sha256,
                    "deadline_policy": "one-per-case-Source-deadline-shared-across-both-compositions-and-validation",
                },
            })
    if progress is not None:
        progress.pop("case", None)
    assert modules(installed) == modules(checkout) == source_modules
    assert EXPECTATIONS.read_bytes() == raw and CORPUS.read_bytes() == corpus_raw
    go_unchanged()
    print(
        json.dumps(
            {
                "schema_version": "m046.canonical-source-expectations-proof/1",
                "expectations_sha256": sha(raw),
                "historical_oracle_sha256": sha(corpus_raw),
                "python": platform.python_version(),
                "architecture": platform.machine(),
                "source_modules": source_modules,
                "go_runtime": go_receipt,
                "cooperative_budget_scope": "Existing reference/adapter semantic sites share one ledger per fixture Source across repeats. Serialization/schema validation are deadline-guarded but not wholly semantic-charged; no whole-job/kernel-resource or test-preparation accounting claim.",
                "cases": records,
                "scope": f"{len(records)} reviewed original source cases, full record/coverage comparison and repeatability; no controller custody, real matching, shared kernel resources or S03/M046 acceptance.",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    progress = {}
    try:
        if sys.flags.optimize:
            raise RuntimeError("optimized-probe-runtime-refused")
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--go-binary", required=True, type=Path)
        parser.add_argument("--go-preparation", required=True, type=Path)
        parser.add_argument("--upgrade-report", action="store_true")
        arguments = parser.parse_args()
        verify(arguments.go_binary, arguments.go_preparation, progress=progress, upgrade_report=arguments.upgrade_report)
    except Exception as error:
        print(json.dumps(failure_record(error, progress.get("case"))))
        raise
