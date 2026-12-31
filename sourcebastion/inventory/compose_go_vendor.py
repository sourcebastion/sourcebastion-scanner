"""Committed vendor-tree observations; declarations/build selection stay separate."""

import hashlib
import json
from pathlib import PurePosixPath

from . import go_sources
from .contract import AnalysisScope, InputCoverage, Locator, Occurrence, ProviderReference, Root, identifier, package_purl
from .inputs import InputRefusal
from .licenses import observe

VERSION = "sourcebastion.go-vendor/1"


def extend(state, runtime):
    manifests = [r for r in state.result.inputs
                 if r.format == "go-vendor" and r.disposition != "ignored" and r.sha256]
    if not manifests:
        return
    # Discover once, under the same source/deadline/ignore policy. Do not follow
    # symlinks, inspect a host module cache or execute source/project tooling.
    candidates = []
    for entry in state.source.discover(ignored=state.config.ignored):
        state.step()
        if entry.kind != "ignored" and PurePosixPath(entry.path).name.upper().startswith(("LICENSE", "COPYING")):
            candidates.append(entry)
    for row in manifests:
        state.step()
        item = state.source.read(row.path)
        if item.sha256 != row.sha256:
            raise InputRefusal("changed-go-vendor-input")
        result = go_sources.parse(item.content, runtime=runtime, deadline=state.source.deadline,
                                  check=state.step, mode="vendor")
        if not isinstance(result, dict):
            state.inputs[row.path] = InputCoverage(
                source_path=row.path, source_sha256=row.sha256, format=row.format,
                parser=VERSION, disposition=result.disposition, reason=result.reason)
            continue
        modules = result.get("modules")
        if not isinstance(modules, list) or len(modules) > state.limits.occurrences:
            raise InputRefusal("invalid-go-source-observation")
        origin = Locator(path=row.path, source_sha256=row.sha256, locator="vendor-tree", parser=VERSION)
        root = Root(id=identifier("root", origin.model_dump()),
                    path=str(PurePosixPath(row.path).parent.parent), source=origin)
        scope = AnalysisScope(id=identifier("scope", origin.model_dump()), kind="manifest-input", source=origin)
        state.retain(state.roots, root)
        state.retain(state.scopes, scope)
        state.mark_context(row.path, scope.id)
        state.root_contexts[row.path].add(root.id)
        prefixes = {}
        for module in modules:
            state.step()
            # Validate the private helper output before using names as paths.
            package_purl("golang", module["name"], module["version"])
            if (type(module["line"]) is not int or module["line"] < 1
                    or type(module["replaced"]) is not bool or module["name"] in prefixes):
                raise InputRefusal("invalid-go-source-observation")
            prefixes[module["name"]] = []
        vendor = str(PurePosixPath(row.path).parent) + "/"
        for entry in candidates:
            state.step()
            if not entry.path.startswith(vendor):
                continue
            parent = PurePosixPath(entry.path[len(vendor):]).parent
            while str(parent) != ".":
                state.step()
                if str(parent) in prefixes:
                    prefixes[str(parent)].append(entry)
                    break
                parent = parent.parent
        license_files, texts = {}, {}
        for module in modules:
            for entry in ([] if module["replaced"] else prefixes[module["name"]]):
                state.step()
                if entry.kind != "file":
                    raise InputRefusal("unsafe-go-vendor-license")
                item = state.source.read(entry.path)
                license_files[entry.path] = item
                try:
                    texts[item.sha256] = item.content.decode("utf-8")
                except UnicodeDecodeError:
                    raise InputRefusal("invalid-input-encoding") from None
        classified = {}
        if texts:
            batch = go_sources.parse(json.dumps(texts, ensure_ascii=True).encode(), runtime=runtime,
                                     deadline=state.source.deadline, check=state.step, mode="licenses")
            if not isinstance(batch, dict):
                raise InputRefusal(batch.reason)
            classified = batch.get("files")
            if not isinstance(classified, dict) or set(classified) != set(texts):
                raise InputRefusal("invalid-go-source-observation")
        for module in modules:
            state.step()
            source = origin.model_copy(update={"locator": f"module:line[{module['line']}]"})
            version = None if module["replaced"] else module["version"]
            values = dict(source=source, ecosystem="golang", name=module["name"],
                          selected_version=version, purl=package_purl("golang", module["name"], version),
                          evidence_kind="locked", root_id=root.id, analysis_scope_id=scope.id,
                          directness="unknown", scopes=("unknown",), activation="unknown")
            occurrence = Occurrence(id=identifier("occurrence", {**values, "source": source.model_dump()}), **values)
            refs, observations = [], []
            # Replacement origin/identity is unresolved; never assign the
            # original registry version or its license to a local replacement.
            for entry in ([] if module["replaced"] else prefixes[module["name"]]):
                state.step()
                license_file = license_files[entry.path]
                classification = classified[license_file.sha256]
                if (classification.get("source_sha256") != license_file.sha256
                        or classification.get("classifier") != "github.com/google/licensecheck@v0.3.1"
                        or type(classification.get("expression")) is not str):
                    raise InputRefusal("invalid-go-source-observation")
                raw = json.dumps(classification, sort_keys=True, separators=(",", ":")).encode()
                digest = hashlib.sha256(raw).hexdigest()
                refs.append(ProviderReference(provider_output_sha256=digest, raw_record_sha256=digest))
                locator = Locator(path=entry.path, source_sha256=license_file.sha256,
                                  locator="whole-file:licensecheck@v0.3.1", parser=VERSION)
                observation = observe(occurrence, locator, classification["expression"], "provider")
                if observation is None:
                    raise InputRefusal("invalid-go-source-observation")
                observations.append(observation)
                state.inputs[entry.path] = InputCoverage(
                    source_path=entry.path, source_sha256=license_file.sha256, format=None,
                    parser=VERSION, disposition="parsed", reason="vendor-license-classification")
            occurrence = occurrence.model_copy(update={"provider_references": tuple(dict.fromkeys(refs))})
            state.retain(state.occurrences, occurrence, state.limits.occurrences)
            for observation in observations:
                state.retain(state.licenses, observation)
        state.enumerated = True
        state.graph = "partial"
        state.unresolved_versions |= any(m["replaced"] for m in modules)
        state.inputs[row.path] = InputCoverage(
            source_path=row.path, source_sha256=row.sha256, format=row.format, parser=VERSION,
            disposition="unresolved", reason="vendor-tree-is-not-build-selection")
