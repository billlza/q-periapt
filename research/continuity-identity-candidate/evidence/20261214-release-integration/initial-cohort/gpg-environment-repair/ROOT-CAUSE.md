# APT fixture validation: executor socket restriction

The local executor prevents gpg-agent from creating its required AF_UNIX socket. A direct independent agent launch exits 2 and logs `can't create socket: Operation not permitted`; a separate Python AF_UNIX socket probe in the same short, uid-1000-owned 0700 temporary directory reports EPERM. GnuPG/gpg-agent 2.4.7 execute normally, and all linked shared libraries resolve. This excludes a long socket path, directory ownership/mode, a missing binary, or a missing dynamic library as the immediate cause. The diagnostic does not identify which kernel or platform policy enforces the rejection.

The original 146-test run and its complete output remain unchanged: 134 passed; 12 APT fixture setups errored while generating the temporary signing key. Those 12 tests remain **unverified**, and no acquisition or signature assertion result is claimed. No checks were skipped, no threshold was weakened, and no repository file was modified for this diagnosis. Both APT source files still exactly match cohort commit `4ae999b19674415ac5dd92eaf686bcc55803b1b4`; hashes are recorded in ROOT-CAUSE.json.

No attempt was made to bypass the executor restriction. The parent requested that the same 12 blocked tests not be rerun; the existing raw 146-test log plus the two minimal independent diagnostics are retained. The unchanged full APT test suite will run in GitHub CI.

Evidence: `agent-direct-diagnostic.json`, `host-inventory.json`, `ROOT-CAUSE.json`, and the original `../validation/python-focused.log`, `../validation/python-focused-summary.json`, and `../validation/gpg-environment.json`.
