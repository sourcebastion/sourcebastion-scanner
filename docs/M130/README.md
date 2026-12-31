# M130 — offline vendored Go evidence

## M130/S01/T05

Owner approval in the platform1357 conversation: read committed vendor versions
and license evidence offline. Additional implementation/review budget:12k tokens,
with a6k checkpoint requiring an exact-fixture demonstration. Earlier release
and investigation spend is separate and is not reset by this extension.

Outcome: scanner inventory exposes source-bound vendored Go versions and license
observations that the declaration-only adapter previously omitted.

Standard tools: the existing trusted Go helper, `golang.org/x/mod/module` identity
validation, and pinned `github.com/google/licensecheck v0.3.1` (already in the
Syft dependency lock). A small adapter interprets `vendor/modules.txt`; the
restricted Syft provider is not added to the runtime. No new provider or service.

The scanner owns bounded source reads and evidence generation. The platform still
owns scheduling, publication and grading. The helper reads bytes on stdin, not
paths, and runs under the existing deadline/process isolation. It cannot modify
source or platform state. Failures are explicit coverage/failure results; normal
platform retry policy applies. Release approval and scope changes remain human
decisions. Trusted administrators prepare the immutable runtime; customer source
is untrusted. No retained data is changed or deleted; rollback uses the previous
scanner image and existing publication procedure.

Excluded: registry/network enrichment, host module caches, customer commands,
MVS/build selection, resolving replacements, declaring a complete dependency
graph, and clearing existing license uncertainty. Vendored observations do not
replace `go.mod` minimum declarations from other scopes. A vendor manifest is
source evidence, not proof of the contents of a distributed binary.

## Evidence semantics

- Vendor header versions are separate `locked` occurrences scoped to that tree.
  Replacements have no selected version or inherited original-package license.
- License files are assigned to their nearest module prefix. Nested licenses
  are included; nested modules do not lend licenses to parents. Ignore policy,
  no-follow reads, shared byte/work/deadline limits and source revalidation apply.
  Unreadable/unsafe license files make their module unassessed, preserving other
  inventory. Source mutation or global budget/deadline exhaustion still stops.
  Encoded classification batches stay within the native2MiB input ceiling.
- Pinned licensecheck must match100% of normalized words with exactly one
  non-URL match. Other results are `NOASSERTION`; multiple/conflicting files
  remain separate observations. The SPDX parser still validates identifiers.
  This is classifier evidence, not a legal conclusion.
- Each observation retains file hash, classifier identity and canonical private
  classifier-record hash as its provider reference. License text remains source
  material; it is not copied into customer-facing metadata.
- Inventory remains partial: no build activation, directness or full dependency
  graph is inferred. Existing unknown declarations and the Python license gap
  are not repaired by borrowing vendored identities.

The exact-commit qualification uses only the vendor manifest and license-file
subset of commit `1dc6ca798017266904fccdceb48f27fee5286723`. It is not a full scan,
a published assessment or staging acceptance.
