# Reproduce the standalone Witness study from the public 0.2.1 source

The 0.3.0 Witness study measures `83fea9ef4c5524d5740cbbb2a8b8ed22eed1d81a`. Its source is four Git commits above the product used to qualify 0.2.1. The public annotated tag `v0.2.1` points to an evidence commit whose parent is that product, `189463d2eb15cb536f8760231a7c60b075f5da29`. [Public source tag](https://github.com/billlza/q-periapt/tree/v0.2.1)

Unpack the public-source replay ZIP. From the extracted directory, run the following command with Git, Python 3.11 or later, and HTTPS access to GitHub.

```sh
python3 -I -S -B public_source_replay.py
```

The reader verifies the SHA-256 of the original research ZIP. It fetches the annotated tag into a new temporary Git object store, checks its tag, commit, parent and tree, then imports the research Git bundle. The evidence reader checks the reconstructed source, the original timing records and application readbacks, the two program replacements and the native test transcripts. This last step runs with network Git protocols disabled. The temporary checkout is removed when the command finishes.

The JSON output includes both execution orders, original operation times in seconds, source identifiers and the digest of the offline replay. A fresh performance experiment requires running the native workload operators on the measurement platform. The original research ZIP contains those operators, platform-specific transcripts and the two service workload comparisons.

Python 3.11.18 and 3.14.10 each performed the public reconstruction independently on macOS arm64. Both produced the same offline measurement digest, `1f8804b4fa3740b0d9d51ff191144edc6f770d903d4b49039c430bd57be42ec7`.
