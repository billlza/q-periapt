# Artifact tooling validation for the CI repair

The original hosted check failed five assertions after the workflow gained
read-only CodeQL configuration access. The predecessor permission test still
rejected every security-events field. The retained before/after logs reproduce
those failures and show the repaired read-only and category contracts passing.
The omitted PR diagnostics tests were also restored from the manuscript branch.

The unchanged complete discovery command was run with Python 3.14.7, Rust
1.98.1 and JDK 21. Its original result is retained in tests.log and
local-validation-summary.json. This local full run failed. Its socket and
fixed-/tmp ownership checks encounter execution-environment restrictions;
those checks have not been weakened. Missing local fixtures, generated Python
caches and an absent ShellCheck binary were corrected, and the affected 23
supplemental tests passed. Complete discovery then enumerated 4,054 tests.

All 471 methods in the CodeQL test modules completed without a failure or
error in the full run. The five modified source files retained the same hashes
through the full run and supplemental checks. The summary and failure ledger
separate these observations from the required full GitHub Actions result for
the subsequent repair commit.

The source snapshot is identified by the five SHA-256 values in the summary;
source_commit_before_fix is its parent, not a claim that the modified bytes
were already committed at that parent. No hosted result for a new commit is
asserted by this local record.
