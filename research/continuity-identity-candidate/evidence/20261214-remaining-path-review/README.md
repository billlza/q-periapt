# Remaining PR #228 path findings: bounded source review

## Result

The remaining **20 original annotation locations** are accounted for individually
in `TRIAGE.json`: **13 can be classified as false positives within their actual
trusted fixture/output contract**, **4 have concrete name-reopening boundaries
worth a narrow hardening change**, and **3 need a separate live-process or failure
logging design**. These are review decisions, not counts from a new scan. No
production path-traversal exploit is established by this review.

The 13 classification candidates comprise 12 intentional negative-control
operations and one explicitly configured public-fixture output operation. No
remote disposition was made here. The six command-argument annotations handled
separately by the parent are outside these 20.

## Immutable source and evidence boundary

- Current published source: `95b6b870017c982462bb3e949cae7274c4adf258`.
- Current tree: `a5b4635fe51f71a9ac5041bfcd5c3f3d2662843f`.
- Local read-only equivalent: `e55dd651e990aef19d4fd8ebe382e80dc65555c5`, with that same tree. The GitHub commit response is preserved losslessly.
- Original scan source: `562b5de6a113d5482180f58c71a139cb8ff76b1e`; original annotation links use `5fbc4fccdb3b0b10c23b5e117338a10c3d13d02f`.
- Native artifact `16687955092` contributes 20 selected result objects; Windows artifact `16687476738` contributes 19. They contain **150 threadFlow paths** in total. The reference-app Unix creation sink has one result with four flows, not four annotations.

The two completed executable fixes, six completed-log annotations, and six
separately classified command arguments are excluded by their exact original
path/line/column identity. The full SARIF includes historical findings; it was
not used as a count of new regressions. All 20 remaining operation source lines
are unchanged between their original locations and the mapped current locations.

## Common admission and its limits

The candidate fixture's original sources are the configured
`QPERIAPT_PUBLIC_SERVICE_EVIDENCE` root and the Windows
`QPERIAPT_PRIVATE_FIXTURE_ROOT`. Current `owned_connection.rs:589-624` requires an
absolute explicit evidence path, authenticates its existing private parent,
creates a fresh root, canonicalizes it, and creates fixed initiator/responder
children. Windows temporary fixtures authenticate their parent and create a
fresh random child (`platform.rs:77-90`).

This is meaningful admission. Unix `OwnedPrivateDirectory::open` walks path
components descriptor-relative without following symlinks, then checks the final
directory's owner, exact 0700 mode and ACL. Windows uses non-reparse local-drive
traversal and validates the final private DACL. It does **not** follow that every
ancestor is permanently private or that a later absolute pathname access still
uses the original directory capability. `Setup` retains paths and cleanup
ownership; it does not retain the temporary parent capability used by setup.
Ordinary `std::fs` calls later resolve names again.

The documented host contract also matters: `DURABILITY.md:19-20` and
`SIGNING_OWNERS.md:52-58` trust same-UID host control;
`reference-app/DIRECTORY_LEASES.md:64` states that filesystem isolation is from
other principals. This review does not substitute that trust statement for
file admission, and it does not claim protection against arbitrary mutable
ancestor namespaces. None of the reviewed candidate suffixes is supplied by a
network request or protocol record: names are literals, a parsed `u8` attempt,
or locally restricted modes and labels.

## Group decisions

Original lines below refer to the old scan. Current lines are separately recorded
in `TRIAGE.json`; full current source, Git blobs and SHA-256 values are archived.

| Group | Original locations | Count | Decision |
| --- | --- | ---: | --- |
| Atomic marker publication controls | `owned_connection.rs:104,110,117,124,131` | 5 | Intentional negative controls; classify within the trusted fresh-fixture contract. |
| Missing enrollment record control | `enrollment.rs:96` twice, `98`, `99` twice | 5 | Intentional rename/absence/restore control; classify within that contract. |
| Role conflict and restoration | `owned_connection.rs:1383,1392` | 2 | Intentional mutation of the fixture's own role byte; classify within that contract. |
| Historical enrollment stdout comparison | `replacement.rs:268,343` | 2 | Concrete repeat pathname access after authenticated capture; narrow hardening is useful. |
| Retired signer terminal observation | `retirement.rs:570,774` | 2 | Use private bounded reads while preserving both observation times. |
| Native readiness marker | `owned_connection.rs:1144` | 1 | Legitimate cross-process name publication; optional-file and bounded-read semantics require a separate design. |
| Native failure diagnostic log | `owned_connection.rs:1152` | 1 | Reopened, unbounded failure-path read; preserve the primary error and child cleanup in a future scoped change. |
| Foreign live traffic output | `retirement.rs:14` | 1 | Bounded but repeatedly reopened while the child may run; retain the independent cursor requirement. |
| Explicit public fixture export | `reference-app/src/test_support/library.rs:13` | 1 | Authorized fresh public output under its actual caller contract; classify with the ancestor boundary recorded. |

### 1. Publication controls: five locations

Current `owned_connection.rs:94-133` writes a known original record, confirms
that a second immutable store fails with `AlreadyExists`, and reads the original
bytes. It then pauses inside the actual unpublished writer callback and checks
`NotFound` before and after writing the pending inode. Only after publication
may the fixed marker name expose `1`; an attempted replacement must fail while
the original remains visible.

These exact pathname observations are the property being tested. The sole
call is at current line 1397, immediately after a new setup and before this
fixture's first child spawn at 1412. Replacing these reads with a nonempty
configuration reader that hides `NotFound` would alter the control. There is no
user-selected leaf name here. Keep the assertions and classify the dataflow
within this test contract; do not add an identity/prefix comparison just to
change the analysis result.

### 2. Enrollment absence and role conflict: seven locations

`enrollment.rs:93-113` temporarily renames the fixed original `enrollment.redb`
to the fixed same-directory `enrollment-retained.redb`, attempts `Peer::open`,
observes genuine absence through `symlink_metadata`, restores the original name,
and requires `DurableError::Database(PrivateDatabaseError::File)`. This ensures
missing active enrollment cannot silently fall back to first installation.

Current lines 1400/1409 write role `[2]`, require the true `DurableError::Conflict`,
and restore role `[1]`. Setup's service/policy owners have closed before the
fixture returns; these controls precede the fixture's first child spawn. An
immutable publication operation would not preserve an intentional overwrite.

An independent reviewer checked these seven operations and the export operation
below. Its complete eight-finding packet is archived in
`INDEPENDENT_EIGHT_REVIEW.tar.gz`, including original/current source identities.

### 3. Two later reads of enrollment stdout

Current `replacement.rs:271,346` reopens `successor-{label}.stdout` after
`foreign_enrollment` has already waited for that child, read its authenticated
original output handle with the 8192-byte bound, decoded it, and checked its
shape. The later comparisons tie those reported phase/identity/journal values
to the independently reopened enrollment state. Labels are hardcoded, so this
is not an attacker-selected suffix; the real boundary is losing the captured
object and later performing an unbounded name-based read.

A narrow proposal is for `foreign_enrollment` to return the already-captured
stdout and for `prepare_with_client` to retain it by its fixed label for these
later assertions. All operations, waits, independently reopened state, exact
expected bytes, phase checks, and trace emission must remain at their current
logical positions. The helper is private to this file. If a separate contract
requires observing the persisted log again later, keep that as an authenticated
bounded comparison against the retained original; do not silently remove such
a contract. No such separate late-log durability assertion was identified here.

### 4. Two signer terminal observations: retain both times

`retirement.rs:570` checks the original signer's terminal bytes after the cleanup
and reopen stages. `retirement.rs:774` observes the file again near the end and
exports `signer-terminal`. The separate consumer
`artifact/continuity_device_retirement.py:161` requires the exported eight bytes
to equal `QPSRET01`. The later observation therefore has verification value.

Do **not** replace it with an earlier cached marker. The minimal proposal is to
use existing `array::<8>(&s.responder, "signer.key")` (which uses the private,
bounded configuration reader) independently at both current locations. Preserve
the early assertion, the late export time, and the separate public readback gate.
Missing, empty or wrong-width files remain failures; no optional-file semantics
are needed for this group.

The production retirement implementation already uses an admitted, locked file,
a retained parent and file-identity checks (`crypto/persistence/retirement.rs`).
These two findings concern fixture observations and do not demonstrate a bypass
of that production erasure protocol.

### 5. Readiness and failure logs: three pending lifecycle boundaries

Current `owned_connection.rs:1161` polls `ready-{attempt}`. The child publishes a
known socket-address string atomically (`publish_ready` and `finish_observation`),
and `attempt` is a `u8`. `NotFound` must remain a normal not-yet-ready result.
The current read is unbounded by the reader, although the intended writer emits
a short address. A future authenticated bounded read must distinguish absence
from failed admission; the existing nonempty private reader hides this distinction.

Current line 1169 reads `peer-{attempt}.log` when the child exits early or the
readiness deadline expires. This read reopens the pathname, is unbounded, and
can return its own I/O/UTF-8 error instead of constructing the intended readiness
error. A scoped follow-up should keep the readiness error primary and capture
bounded diagnostics from the correct object while preserving child cleanup and
the existing deadline. This review did not execute that failure path.

`retirement.rs:11-23` opens foreign traffic logs, checks the opened file type and
bounds bytes to 8193/8192. Its callers use only bootstrap/message and stdout/stderr.
Empty output is normal before readiness. The function is used both while the
child runs and after `wait` in `finish_traffic`. The creation handle currently
passes to `Stdio`, so later reads resolve the name afresh. The type check is after
open; it is not a retained-object guarantee.

Do not reuse `read_completed_log` for a live child. A cloned file handle shares
its cursor, and Windows `FileExt::seek_read` changes that cursor even with an
explicit offset. A viable retained-object live reader needs an independently
positioned read capability on each platform, or an independently authenticated
read object whose identity is tied to the original. The exact platform API and
lifecycle should be reviewed before implementation. Official documentation links
and observed versions are recorded in `PLATFORM_REFERENCES.json`.

### 6. The reference-app public export is a different source chain

Three flows into Unix `create_file` originate at
`QPERIAPT_INDEPENDENT_ROOT_REGISTRY_FIXTURE`. The driver selects a fresh absolute
output directory; the exporter creates private directories and writes a static
list of public protocol inputs and signed results. A fourth flow originates at
`QPERIAPT_ROOT_OPERATOR_CLI_OUTPUT`: `cli_fixture` deliberately permits selection
of the entire output filename for its public manifest. The real Python driver
chooses `fixture.json` inside a newly created 0700 profile directory.

`create_new(true)` with mode 0600 prevents replacement of an existing leaf,
including an existing leaf symlink. The returned handle receives the serialized
bytes. This is an explicit authorized output location, not a request attempting
to escape an application-selected output base. The Unix helper does not
authenticate the ancestor chain; it must not be described as inheriting the
candidate fixture's separate parent-capability admission. No new fixed-directory
restriction is justified by these actual caller contracts.

## Why a taint result remains possible

The verified official filesystem model registers the relevant `std::fs`
arguments as sinks. The query treats canonicalization as normalization followed
by an unchecked state; it does not model fixture ownership, the meaning of a
negative test, or authorization to choose a public export destination. The
copied query/model files retain their original license and were read without
modification. This explains why classification needs source review; it does not
make every private-looking path safe.

## Retained evidence and validation

`TRIAGE.json` maps all 20 original locations to current source and individual
profile flow counts. The selected SARIF files preserve full original result
objects and run metadata, with only their result lists filtered. Source snapshots
are JSON inside mtime=0 gzip, so no `.rs` file is added. `INPUTS.json` binds original
scan/tool identities and current source; `SOURCE_IDENTITIES.json` binds 19 current
supporting sources. The independent packet includes its own 33 snapshots across
original scan, annotation and current identities.

The review validates location accounting, unchanged operation lines, matching
source trees, compressed-byte integrity and packet checksums. It runs no new
CodeQL scan, network lifecycle test or vulnerability reproduction. No branch,
query, gate, deadline or remote alert was modified during this classification
phase. The parent has separately authorized preparing the two narrowly scoped
prospective changes; those belong to a separate implementation receipt and do
not change this review's fixed 95b6 source identity.
