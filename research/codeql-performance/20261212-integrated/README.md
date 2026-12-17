# Combined CodeQL qualification

The combined implementation passes 503 local regression controls with Python
warnings treated as errors: 497 CodeQL tests and six workflow-boundary tests.
There are zero failures, errors, skips, expected failures or unexpected successes.
The six workflow methods are named in `combined-tests.json`; the retained runner
selects them explicitly after discovering every `test_codeql*.py` module.

## Validated source

| Identity | Value |
| --- | --- |
| Local source commit | `18a10e194a2dd1f7b63b6a4c6bbca93e2eb802c8` |
| Complete source tree | `0c2d6c23f20201730c902e16b5072928e709ddd2` |
| Base commit | `a0f4d3bccd960288c9c43040a3e429fe04bb6415` |
| Python | 3.12.16, as recorded verbatim in the receipt |
| Warning policy | `python3 -W error` |

The validated tree includes the native consumer build reuse, the CodeQL 2.27.6
update and both original evidence packets. This qualification packet is a
separate evidence-only descendant. Its own commit is not the source commit
recorded in the test receipt. The original cache measurement and upgrade
qualification retain their separate source identities.

`combined-tests.json` and `combined-tests.log` preserve the original receipt and
complete output. `run-regressions.py` is an exact copy of the runner used for
this invocation. `SHA256SUMS` binds these files and this description.

## Reproduction

Use a standalone checkout whose complete Git tree matches the identity above.
The source-provenance tests require a `.git` directory. A linked worktree is
not sufficient. A sparse checkout must also materialize the exact tracked
Rust sources, Cargo manifests and lockfiles, and `SOURCE_PINS.json` files under
`paper/continuity/artifacts`, together with
`artifact/codeql-summary-dynamic-plan.zip` and
`artifact/codeql-summary-projection-plan.zip`.

Run from that checkout, keeping the retained packet outside the checked-out
source tree and writing new output paths:

```sh
python3 -W error /absolute/path/to/this-packet/run-regressions.py \
  --receipt /absolute/path/to/new-combined-tests.json \
  > /absolute/path/to/new-combined-tests.log 2>&1
```

The recorded invocation used the standalone checkout
`/workspace/scratch/1b265faa3518/q-periapt-codeql-integrated-verify` and the
following command:

```sh
python3 -W error /workspace/scratch/1b265faa3518/codeql-2276-inputs/run-regressions.py \
  --receipt /workspace/scratch/1b265faa3518/codeql-integrated-validation/combined-tests.json \
  > /workspace/scratch/1b265faa3518/codeql-integrated-validation/combined-tests.log 2>&1
```

This result validates the combined local contracts. It does not replace the
hosted four-target CodeQL cohort or measure its elapsed time. The separate
native reuse packet contains the measured preparation and compilation timings;
the upgrade packet contains its official runtime and query qualification.

## Published source

The public source is [e7497bedd9ee2ca3d6bf1617fba34a0e96870dd1](https://github.com/billlza/q-periapt/commit/e7497bedd9ee2ca3d6bf1617fba34a0e96870dd1). Its complete Git tree is `0c2d6c23f20201730c902e16b5072928e709ddd2`, identical to the original local source recorded above. Use this public commit when checking out the source for reproduction. `published-source.json` records the mapping; original measurement and validation records retain their original local source identifiers.
