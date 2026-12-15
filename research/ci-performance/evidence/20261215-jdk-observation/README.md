# Runtime evidence for PR 244 alert 3611

The two observations use CPython 3.14.7, the original and revised helper blobs, the unchanged repository evidence reader and Temurin 21.0.13.1+2. The test records the actual Python calls during a single seed identity computation. The Python profiler observes calls and audit hooks report descriptor flags. The test leaves the standard library and the repository reader in place.

The original helper resolved the environment's JDK path once. The revised helper made no path resolution calls during the same operation. Both opened the release file under a 1 MiB bound with no-follow flags on each path component and returned the same release digest. The revision also used a metadata callback to check link count and nonzero length. Changing only the ambient home made the revised helper refuse the request before resolution or a JDK snapshot. This additional check applies only to the revision.

The source identities are assigned by verified Git blob. The two calculations share fixture inputs for run, commit and AAR fields to keep the JDK comparison isolated. Those fields supply syntactically valid values and do not qualify a package or a hosted run. For each checkout select the same canonical JDK installation in both JAVA_HOME and SETUP_JAVA_HOME. With QPERIAPT_PYTHON pointing to an absolute CPython 3.14.7 executable, run the following from the checkout root, substituting the packet location.

```sh
export GITHUB_SHA=cc6e921690ecc6ade3791842650af0aba41f6944 GITHUB_RUN_ID=49427818260
export EXPECTED_AAR_SHA256="$(printf '%064d' 1)" EXPECTED_MANIFEST_SHA256="$(printf '%064d' 2)"
sh artifact/python-run.sh - < /path/to/packet/record.py.txt
```

The two log entries are behavioral checks. The hosted CodeQL result and its source identity establish the status of the original annotation.
