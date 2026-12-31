# Bounded PR #228 annotation review

The review boundary is the 34 check annotations at original head
`5fbc4fccdb3b0b10c23b5e117338a10c3d13d02f`, archived here as
`PR228_ANNOTATIONS.json`. The two full SARIF profiles also contain historical
findings and must not be treated as 34 new regressions. Their exact inputs are
hashed in `ALERT_INPUTS.json`.

| Group | Original annotation count | Finding and next action |
| --- | ---: | --- |
| `process_wait.rs` executable and reference-app `SystemRoot` executable | 2 | Addressed by the separate compiler-bound executable fixes already present in the integrated 0.3 head. They are not changed again here. |
| Replacement/publication completed child-output pathname metadata and reads | 6 | This patch retains authenticated file handles, waits for child exit, then performs bounded reads through those handles. The resulting CodeQL outcome awaits a scan. |
| Fixture root passed to child as a separate positional argument | 6 | The roots are admitted as private directories; these arguments are values rather than executable names or shell text. Review the child command's path contract if further strengthening is needed. An equality check against the same value or a path prefix derived from itself would not add admission. |
| Evidence marker reads in `owned_connection.rs` | 5 | The parent owns the admitted root, but these reads still resolve names. A later narrow change can retain the particular original handles or use an authenticated read operation while preserving each marker's expected size and absence semantics. |
| Readiness/diagnostic and live traffic-log reads | 3 | Missing or empty output can be legitimate while the producer is running. Do not substitute the nonempty configuration reader or rewind a descriptor shared with a live child. Retained handles with positioned reads need their own focused lifecycle design. |
| Intentional role-record mutation writes | 2 | These are test controls. Preserve the control's exact corruption/failure behavior while considering authenticated write access; do not remove the operation just to clear an alert. |
| Missing-record rename/read/restore control | 5 | Absence and restoration are the tested behavior. A broad replacement with a nonempty reader that masks `NotFound` would alter the test. Keep the fault control intact unless a dedicated authenticated operation can preserve those semantics. |
| Replacement/retirement observation reads | 4 | These remain pathname reads. A scoped authenticated observation reader may be suitable after confirming whether each observation can be empty or missing. No blanket reader migration is part of this patch. |
| Unix reference-app private fixture creation | 1 | Existing creation uses exclusive creation with private permissions. A separately scoped switch to the reviewed private-file creator may make admission uniform; examine its initial-empty and parent-directory requirements before changing it. |

The candidate fixture flows originate from `QPERIAPT_PUBLIC_SERVICE_EVIDENCE`
and, in the Windows profile, `QPERIAPT_PRIVATE_FIXTURE_ROOT`. The current fixture
construction already checks absolute roots and admits their private parent via
`OwnedPrivateDirectory`, then creates fresh private directories. The taint
paths do not by themselves establish that those checks are bypassed. The raw
pathname operations still merit the concrete lifetime and bounded-read review
performed here.

The six completed-log annotations are original source locations, not a claimed
count of cleared alerts. No query suppression, taint-breaking identity check,
gate relaxation, source exclusion, or timeout adjustment is proposed.
