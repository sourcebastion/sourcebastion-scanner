"""Source custody and conservative projection; native classifier tests live in Go."""
import hashlib
import json

import pytest

from sourcebastion.inventory import go_sources
from sourcebastion.inventory.compose_source import compose_source
from sourcebastion.inventory.contract import Inventory, Producer, canonical_bytes
from sourcebastion.inventory.inputs import Source
from sourcebastion.inventory.registry import DiscoveryConfig, REGISTRY_SHA256


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)
    return file


def run(root, config=None):
    config = config or DiscoveryConfig()
    with Source(root) as source:
        return compose_source(source, source_sha256="a" * 64, licenses=True, config=config,
                              producer=Producer(name="test", version="1", code_sha256="b" * 64,
                                                registry_sha256=REGISTRY_SHA256, config_sha256=config.sha256))


@pytest.fixture
def helper(monkeypatch):
    """Project trusted helper observations; no classifier algorithm duplicated."""
    def parse(content, *, mode, **kwargs):
        kwargs["check"]()
        value = {"source_sha256": hashlib.sha256(content).hexdigest()}
        if mode == "vendor":
            value["modules"] = [
                {"name": line.split()[1], "version": line.split()[2], "line": i + 1, "replaced": "=>" in line}
                for i, line in enumerate(content.decode().splitlines()) if line.startswith("# ")
            ]
        else:
            value["files"] = {
                digest: {"source_sha256": digest, "classifier": "github.com/google/licensecheck@v0.3.1",
                         "expression": text}
                for digest, text in json.loads(content).items()
            }
        return value
    monkeypatch.setattr(go_sources, "parse", parse)


def test_vendor_unknown_conflict_and_replacement_remain_distinct(tmp_path, helper):
    write(tmp_path, "vendor/modules.txt",
          "# example.org/a v1.2.3\n# example.org/b v1.0.0 => ../local\n# example.org/c v1.0.0\n")
    write(tmp_path, "vendor/example.org/a/LICENSE", "MIT")
    write(tmp_path, "vendor/example.org/a/sub/COPYING", "Apache-2.0")
    write(tmp_path, "vendor/example.org/b/LICENSE", "MIT")
    write(tmp_path, "vendor/example.org/c/LICENSE", "NOASSERTION")
    result = run(tmp_path)
    assert result.stages.inventory == "partial"
    rows = {row.name: row for row in result.occurrences}
    assert rows["example.org/a"].selected_version == "v1.2.3"
    assert rows["example.org/b"].selected_version is None
    assert {r.expression for r in result.licenses if r.occurrence_id == rows["example.org/a"].id} == {"MIT", "Apache-2.0"}
    assert [r.occurrence_id for r in result.license_gaps] == [rows["example.org/b"].id]
    assert all(row.activation == "unknown" and row.directness == "unknown" for row in rows.values())
    assert not result.relationships
    encoded = canonical_bytes(result)
    assert canonical_bytes(Inventory.model_validate_json(encoded)) == encoded
    assert b"../local" not in encoded


def test_nested_module_does_not_lend_its_license_to_parent(tmp_path, helper):
    write(tmp_path, "vendor/modules.txt", "# example.org/a v1.0.0\n# example.org/a/child v1.0.0\n")
    write(tmp_path, "vendor/example.org/a/child/LICENSE", "MIT")
    result = run(tmp_path)
    rows = {r.name: r for r in result.occurrences}
    assert result.licenses[0].occurrence_id == rows["example.org/a/child"].id
    assert result.license_gaps[0].occurrence_id == rows["example.org/a"].id


def test_symlink_license_refuses_inventory(tmp_path, helper):
    write(tmp_path, "vendor/modules.txt", "# example.org/a v1.0.0\n")
    file = write(tmp_path, "vendor/example.org/a/LICENSE", "MIT")
    file.unlink()
    file.symlink_to(tmp_path / "outside")
    result = run(tmp_path)
    assert result.stages.inventory == "failed" and not result.occurrences


def test_ignored_license_is_a_gap_not_an_unignored_lookup(tmp_path, helper):
    write(tmp_path, "vendor/modules.txt", "# example.org/a v1.0.0\n")
    path = "vendor/example.org/a/LICENSE"
    write(tmp_path, path, "MIT")
    result = run(tmp_path, DiscoveryConfig(ignored=(path,)))
    assert len(result.license_gaps) == 1 and not result.licenses


def test_missing_runtime_is_visible_without_fabricated_packages(tmp_path):
    write(tmp_path, "vendor/modules.txt", "# example.org/a v1.0.0\n")
    result = run(tmp_path)
    assert result.stages.inventory == "partial" and not result.occurrences
    assert any(r.reason == "go-parser-runtime-unavailable" for r in result.coverage.inputs)


def test_two_vendor_trees_keep_separate_source_contexts(tmp_path, helper):
    for path, expression in (("one", "MIT"), ("two", "Apache-2.0")):
        write(tmp_path, f"{path}/vendor/modules.txt", "# example.org/a v1.0.0\n")
        write(tmp_path, f"{path}/vendor/example.org/a/LICENSE", expression)
    result = run(tmp_path)
    assert len({r.root_id for r in result.occurrences}) == 2
    assert len({r.occurrence_id for r in result.licenses}) == 2
    assert len(result.occurrences) == len(result.licenses) == 2
