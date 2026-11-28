# Version and release management

SourceBastion Scanner uses semantic versions, but releases are deliberately
manual. A release changes public container tags and therefore requires both a
reviewed source change and the owner's approval of the protected `release`
environment.

## Prepare a release

1. Open a pull request that updates `VERSION` to the next `MAJOR.MINOR.PATCH`
   value and adds a useful entry to `CHANGELOG.md`.
2. Merge only after all required checks and the independent review pass.
3. Merging changes `VERSION` on `main`, and `Release dispatch` then requests
   the `Release` workflow. If the initiator cannot run, dispatch `Release` by
   hand from `main` with the exact version prefixed by `v` (for example
   `v1.7.31`).
4. The owner approves the protected `release` environment. The same person
   may also have merged the release pull request.

The workflow rejects a version that does not match `VERSION`, a non-semantic
version, a dispatch outside `main`, or a published tag. It creates a draft
release, builds all five variants under run-scoped staging tags, attaches SBOM
and provenance records, and scans the standard image by digest. Only after
every build and scan succeeds does it promote the full-version, full-commit,
and compatibility tags and publish the GitHub release.

## Tag policy

- Full semantic tags such as `v1.7.31` and full commit-SHA tags are immutable.
- `latest`, `slim`, `micro`, `thin`, and `semgrep` are compatibility pointers
  that move only when a reviewed release succeeds.
- A failed workflow may leave a draft release and run-scoped staging images.
  Re-run the failed workflow from the same `main` commit: the workflow resumes
  only a matching draft and never moves or reuses a published full-version tag.

Verify a released image with:

```bash
gh attestation verify \
  oci://ghcr.io/sourcebastion/sourcebastion-scanner@sha256:<digest> \
  --repo sourcebastion/sourcebastion-scanner
```
