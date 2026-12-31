# M130 vendor evidence acceptance

## Offline qualification

Exact source commit `1dc6ca798017266904fccdceb48f27fee5286723`, vendor
manifest/license subset; network disabled, source read-only,2CPU/2GiB/128PID
container using the existing scanner Python runtime and newly built Go helper.

-203 vendor occurrences;170 versioned,33 replacements unversioned.
-187 license observations,130 canonical and57 unassessed;35 occurrences without
  license observations. Counts of observations are not counts of graded packages.
-Inventory partial, no refusal codes. Post-review canonical inventory hash:
  `405556afd079af36c6badaad8583f320b147d7b7bad52e060e9c602040bf3147`.
  The filename correction removes one spurious source-code license observation.
-Initial batched run took4.49seconds including container startup on this workstation.
  This is a single sample, not a full-scan latency guarantee.
-Go helper tests passed.91 focused Python tests passed, covering existing Go
  behavior, vendor projection and preparation-manifest binding.
-Review regressions cover `licenses/` directories, `license.go`, British
  `LICENCE`, named licenses such as `LICENSE.MPL-2.0`, non-UTF-8/symlink omissions
  and >2MiB combined encoded requests. Requests split at the native byte limit;
  a failed batch leaves affected modules unassessed without clearing other
  vendor occurrences or independent Python records. An unreadable sibling
  prevents partial credit from a readable license in the same module.
-Broader workstation inventory suite:1675 passed/115 failed/1 skipped.
  The same suite on unchanged main299af25:1669 passed/115 failed/1 skipped;
  failing test IDs match exactly. The workstation lacks Linux `/proc` and parts
  of the prepared Node runtime. This is baseline comparison, not a green full
  suite; required Linux CI still gates merge.

## Pending

Independent review, packaged-image CI/release and live fixture publication.
No deployed scanner, retained report, policy or assessment has been changed.
Overall licensing is still unassessed; declaring it assessed is not an acceptance
criterion for this evidence-capture fix.
