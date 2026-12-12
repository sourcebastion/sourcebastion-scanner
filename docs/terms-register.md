# Terms register

One row per engine, rule pack, vulnerability feed and bundled binary. Each row
records the version pin, license, source, how it is used, the duties it carries,
and the date it was checked. This is the handover document for legal review and
the source of truth for "we can show the terms we sell under".

The rows derive from the machine-readable pins — `scanner-versions.json`
(OpenGrep, gitleaks, Grype), `third-party-notices/manifest.json` (native
libraries and KICS) and `scripts/install-sast-rules.sh` (GitLab `sast-rules`) —
not a hand-written list. For a completeness cross-check, generate a Syft SBOM of
the released image and diff its component names against this register:

```sh
syft <scanner-image> -o spdx-json | jq -r '.packages[].name' | sort
```

The register lists only the licensing-relevant components (engines, rule packs,
feeds and tools), not every statically linked Go module, which each upstream's
own notices cover.

**Update rule:** a version bump that changes a license, or the addition or
removal of a component, is not accepted until this row is updated and its
license text is retained in `third-party-notices/`. A release that ships a
bundled binary without a retained notice is refused by
`scripts/assert-image-runtime.sh`.

| Component | Pin | License | Source | How used | Duties | Checked |
| --- | --- | --- | --- | --- | --- | --- |
| OpenGrep (SAST engine) | 2.1.0, SHA-256 per arch (`.github/scanner-versions.json`) | LGPL-2.1 | <https://github.com/opengrep/opengrep> | Shipped binary; run as a hosted service | Notice + source offer (LGPL) — retained in `third-party-notices/opengrep-2.1.0/` | 2026-11-27 |
| GitLab `sast-rules` (SAST rule pack) | commit `83144bd2ec7d3200cda96347fa923f81c8ad8413`, archive SHA-256 `c18525ac…` (`scripts/install-sast-rules.sh`) | MIT | <https://gitlab.com/gitlab-org/security-products/sast-rules> | Shipped rule pack (one patched C# rule) | Notice — LICENSE retained in the image | 2026-11-27 |
| gitleaks (secret scanner) | 8.30.1, SHA-256 per arch | MIT | <https://github.com/gitleaks/gitleaks> | Shipped binary | Notice — retained in `third-party-notices/gitleaks-8.30.1/` | 2026-12-12 |
| Grype (vulnerability scanner) | 0.119.0, SHA-256 per arch | Apache-2.0 | <https://github.com/anchore/grype> | Shipped binary | Notice — retained in `third-party-notices/grype-0.119.0/` | 2026-12-12 |
| KICS (IaC scanner) | v2.1.20, built from commit `e1f23cad…` with one patch | Apache-2.0 | <https://github.com/Checkmarx/kics> | Shipped binary + bundled queries | Notice + MODIFICATIONS — retained in `third-party-notices/kics-2.1.20/` | 2026-12-03 |
| Grype vulnerability database (feed) | fetched at runtime, not shipped | per-provider (NVD, GitHub Security Advisories, distribution trackers, …) | <https://grype.anchore.io> | Fetched at scan time; not distributed or mirrored | Attribution wherever advisory text is shown (reports, UI, API) — see M069/S04 | 2026-12-12 |

## Notes

- **"Fetch, don't host."** The Grype database is downloaded by Grype onto the
  scan node; SourceBastion does not mirror or redistribute it, so the upstream
  providers' redistribution terms do not attach. Attribution duties still apply
  wherever SourceBastion shows advisory text.
- **No Semgrep Registry rules.** Scanner #250 removed the `p/ruby` download and
  the `p/security-audit` fallback; OpenGrep runs only with local rules.
  Customer-supplied rules via `--rules` remain the customer's, and they must hold
  the rights to them.
- **No Pro engine.** Scans never run `semgrep login` or install the Semgrep Pro
  engine or Pro rules.
