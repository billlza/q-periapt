# Bounded CI download recovery and retained Android failure diagnostics

## Source and scope

| Change | Local implementation commit | Complete validation |
| --- | --- | --- |
| Same pinned Rust setup, at most three attempts | `c4eee8231d7e83bae500e8af845de15a2eb22822` | 20 tests, warnings as errors, no failures or skips |
| Same-origin Maven classpath HTTP 429 recovery | `b87d2278e65f4a61b4a5975ff796ff0f90c6cf28` | 72 tests, warnings as errors, no failures or skips |
| Completed nonzero instrumentation output retention | `74a55f02a0370dbe1312325d4fa5131b23c3b6b6` | 5 focused tests, warnings as errors, no failures or skips |
| Byte-exact deterministic gzip fixture storage | `5458845c496717b12fac1fbc98818a5ca0991233` | 13 SDK + 5 instrumentation tests, warnings as errors, no failures or skips |

Each JSON receipt binds its local implementation commit, tree, named test
selection and raw test-log SHA-256. The complete Android suite uses the real
JDK from the verified CodeQL bundle (`javac 25.0.5.1`) and the shared Rust
installation. An earlier invocation without the required tool paths is
retained separately under `environment-incomplete`; it is not a passing
validation result. The complete suite excludes no tests.

## Observed failures and admitted recovery

PR #220, policy-maintenance job `150741259023`, failed while fetching
`channel-rust-1.98.1.toml.sha256` from `https://static.rust-lang.org` with
`Network is unreachable (os error 101)`. The raw job log is retained as
deterministic gzip. The shared action preserves the upstream action commit,
fixed admitted toolchains/components/targets and original distribution; its
final gate still fails if every attempt fails. Workflow callers verify the
composite action's exact SHA-256 before invocation. No build or analysis gate
is retried or relaxed by this action.

The four archive identities in `maven-source-artifacts.json` were verified
before their original stdout/stderr members were read. Every record is an
HTTP 429 from Maven Central while configuring the root `classpath`, before
product Gradle tasks. All four pairs pass the narrow classifier. Recovery
uses the unchanged command and at most three attempts, with one shared
900-second deadline and the original aggregate stdout/stderr budgets.
Different origins, statuses, warnings, verification errors, compilation
errors, executed tasks, signals and other exit codes are not admitted.
Attempt logs are retained, and exhausted recovery remains a command failure.
The retained stdout members use deterministic gzip (`mtime=0`, empty filename)
so their original trailing spaces remain byte-exact without a whitespace-rule
exception. The manifest records both compressed and decompressed SHA-256.

## Independent Android 16K runtime interruption

PR #229, run `49009028101`, job `150752276396`, reached a 16,384-byte-page
emulator and then reported instrumentation failure. The retained original
failure-diagnostics archive (`16634572299`) records a guest `system_server`
SIGSEGV at `19:22:41.328`, followed by system-process restart. The host reports
instrumentation failure at `19:22:42.981`. This is independent of Maven
resolution; these records do not establish how many SDK tests completed or
which native SDK calls ran.

The workflow already requested `adb-instrumentation.txt`, but the output
transaction discarded completed nonzero instrumentation output. The focused
fix uses the existing retention facility for that exact fixed operation.
An actual child exit of 7 retains merged output and still returns 7. Output
limits, timeouts, interruption rules, process identity checks, the 110-second
instrumentation bound and 16K qualification are unchanged. No device crash
was deliberately reproduced. This packet verifies the recovery and
diagnostic code, not a successful Android runtime qualification or a fix for
the guest system-service crash.

`SHA256SUMS` covers every retained file except itself. These records are CI
engineering evidence; no performance or academic novelty claim is derived
from them.
