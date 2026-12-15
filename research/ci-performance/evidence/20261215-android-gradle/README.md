# Android Gradle dependency transfer

This packet records local checks for the four candidate source files in `inputs.json`. The base is `cbd9a1593302378f09815933f763c035d0080ae0`. The checkout used selected files verified against that Git tree. The input list identifies the candidate bytes, Gradle distribution, JDK and Python interpreter.

## Observed failures

The three failed jobs in `incidents.json` all stopped while configuring the full consumer classpath. Each of their three attempts reported 15 explicit Maven Central HTTP 429 responses before any Gradle task started. The final attempt on PR 228 also reported a terminated TLS handshake. The original retry predicate rejected the mixed stream. It accepted the other eight streams. The third attempt is the existing limit.

The incident records identify the Actions runs, jobs, immutable artifacts, checkout commits, artifact digests and original stream digests. The original ZIPs were checked against the logged SHA-256 values. They contain SDK packages and remain separate from this evidence.

## Scope of the change

A dedicated preparation job uses the same Android SDK package command and original repositories. It stages the Gradle module artifacts and metadata after both installed consumers build. The two runtime jobs still install the SDK and assemble both variants independently with offline dependency resolution. They check the producing job's artifact ID and SHA-256, the source commit and run, the AAR and manifest pins, the JDK release metadata, Gradle project and wrapper inputs, and the per-file digests. The Gradle distribution keeps its independent checksum pin. The cache excludes initialization files, build outputs, locks and cleanup files. [Gradle documents the relocatable cache format](https://docs.gradle.org/9.7.1/userguide/dependency_caching.html#sec:cache_copy).

Each workflow now has one online dependency preparation job. Cold preparation can still encounter an upstream rate limit. The change retains the three-attempt bound, original cumulative command and output limits, and strict failure classifier.

## Local results and reproduction

- `alltests.log` retains 102 passing focused tests, including the exact CI dependencies and downloads, package retry rules, cache admission, archive and public replay tests. The test command is in `test-command.sh.txt`.
- `negative-controls.json` records nine independent restore failures. Each used a fresh fixture. Changed run, commit, AAR, manifest, JDK, repository configuration, wrapper properties, module bytes or external archive digest prevented creation of the consumer cache. The contents case repacked the data and supplied its new outer digest while leaving the original per-file receipt unchanged.
- `gradle-relocation.json` and `gradle-log.json` record builds using Gradle 9.7.1 and Temurin JDK 21.0.13.1. A disposable loopback Maven fixture provided a Java library for one online compile. The server stopped, and the repository and producer cache were removed. Two fresh consumers then each ran `compileJava --offline` with build and configuration caching disabled. Both produced exactly the online class bytes. The JSON log preserves line endings and the SHA-256 of the original stream.
- `workflow-lint.json` retains both default actionlint 1.7.12 reports. Both exited 1 with the same two existing unknown-runner diagnostics for `ubuntu-26.04`. Neither diagnostic targets the new job.

To repeat these checks, place the candidate checkout in `src` under a temporary working directory. Copy the three command files there, with the pinned Gradle distribution archive and extracted `gradle-9.7.1` and `jdk21` directories. Run the following from that directory.

```sh
sh test-command.sh.txt
(cd src && sh artifact/python-run.sh - < ../negative-controls.py.txt)
python3 -I -S -B relocation-probe.py.txt
```

The local Gradle probe uses a synthetic Java dependency. A local attempt to configure the real Android plugin could not reach the Google repository through the runner proxy. Hosted AGP builds, both ART targets, the independent replay jobs and the same-run Actions transfer still require their own results. These local records establish no Android release qualification.

## Independent plugin and AAR relocation check

A second review used the same frozen helper to transfer a Gradle 9.7.1 cache containing a plugin marker POM, its plugin JAR and a remote Java dependency. Each consumer staged a fresh exclusive local `dev.qperiapt` AAR at a different absolute path. With the original producer cache and remote repository removed, two fresh offline builds loaded the plugin, selected their own exact local AAR path and reproduced the online class hash. The probe source, original log and result are retained as `independent-plugin.py`, `independent-plugin.log` and `independent-plugin-relocation.json`. This check uses synthetic dependencies; the real Android plugin and runtime gates still require hosted CI.
