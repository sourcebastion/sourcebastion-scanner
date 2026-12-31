# M130/S01/T05 — vendor evidence

1. Confirm the retained run's source commit and available vendor material.
2. Extend the existing bounded helper and canonical composition path; preserve
   declaration/build uncertainty and missing/conflicting licenses.
3. Demonstrate the exact fixture's vendor evidence offline, test isolation,
   replacements, conflicts and runtime binding, and obtain independent review.
4. Publish through the existing scanner release process (owner-controlled release
   environment), then qualify the new image before any authorized fixture rescan.
   Let the normal worker publish a new assessment; never alter retained reports.
   Platform ingest must first use the matching scanner library/registry, since
   the old validator rejects `go-vendor`/`golang` input coverage. Qualify those
   platform-library and scanner-image pins together before enabling this producer.

Current: exact-fixture offline demonstration and focused regressions passed.
Independent review, release and live acceptance are pending.
